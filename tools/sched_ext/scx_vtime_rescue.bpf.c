// SPDX-License-Identifier: GPL-2.0
/*
 * vtime rescue scheduler for sched_ext.
 *
 * - Per-CPU PRIQ DSQs keyed by vtime = enqueue_ts + SLA budget.
 * - Local dispatch prioritises earliest vtime.
 * - When local queues drain, steal head task from the most overdue peer
 *   on the same NUMA node, subject to lateness thresholds and rate limits.
 *
 * Designed for memcached-like traffic: small / fast service time, queueing
 * dominates tail latency, NUMA locality valued.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

#define VTIME_MAX_CPUS	1024
#define DSQ_NORM_BASE	(1ULL << 32)

/* runq metadata flags */
#define HEAD_INVALID	0
#define HEAD_VALID	1

/* tunables (ns unless stated otherwise) */
const volatile u64 sla_budget_ns		= 250 * 1000;	/* 250us */
const volatile u64 lateness_threshold_ns	= 50 * 1000;	/*  50us */
const volatile u64 steal_rate_limit_ns		= 1 * 1000 * 1000;	/* 1ms */
const volatile u64 donor_cooldown_ns		= 100 * 1000;	/* 100us */
const volatile u32 steal_min_len		= 2;

struct runq_meta {
	s64	head_v;
	u64	last_head_refresh_ns;
	u64	last_donor_steal_ns;
	u32	rq_len;
	u32	head_valid;
};

struct steal_state {
	u64	last_steal_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct runq_meta));
	__uint(max_entries, VTIME_MAX_CPUS);
} runqs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct steal_state));
	__uint(max_entries, 1);
} steal_ctl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(s32));
	__uint(max_entries, 131072);
} select_hints SEC(".maps");

/* High offset for hygiene */
static __always_inline u64 norm_dsq_id(s32 cpu)
{
	return DSQ_NORM_BASE + (__u64)cpu;
}

static __always_inline struct runq_meta *lookup_runq(s32 cpu)
{
	u32 key = cpu;

	return bpf_map_lookup_elem(&runqs, &key);
}

static __always_inline struct steal_state *lookup_steal_state(void)
{
	u32 key = 0;

	return bpf_map_lookup_elem(&steal_ctl, &key);
}

/* Update the metadata based on the latest DSQ head */
static __always_inline void refresh_head_after_pop(s32 cpu,
						   struct runq_meta *meta)
{
	u32 len;

	len = meta->rq_len;
	if (!len) {
		meta->head_valid = HEAD_INVALID;
		return;
	}

	struct bpf_iter_scx_dsq it;
	if (bpf_iter_scx_dsq_new(&it, norm_dsq_id(cpu), 0))
		return;

	struct task_struct *next = bpf_iter_scx_dsq_next(&it);
	if (next) {
		meta->head_v = next->scx.dsq_vtime;
		meta->head_valid = HEAD_VALID;
		meta->last_head_refresh_ns = scx_bpf_now();
	} else {
		meta->head_valid = HEAD_INVALID;
	}
	bpf_iter_scx_dsq_destroy(&it);
}

static __always_inline bool consume_local(s32 cpu, struct runq_meta *meta)
{
	if (!scx_bpf_dsq_move_to_local(norm_dsq_id(cpu)))
		return false;

	__sync_fetch_and_sub(&meta->rq_len, 1);
	refresh_head_after_pop(cpu, meta);
	return true;
}

static __always_inline s32 cpu_node_id(s32 cpu)
{
	s32 node = scx_bpf_cpu_node(cpu);

	if (node < 0)
		return -1;
	return node;
}

static __always_inline s32 pick_random_cpu_in_node(const struct cpumask *mask,
						   s32 node, s32 avoid)
{
	u32 nr_cpu_ids = scx_bpf_nr_cpu_ids();
	u32 start = bpf_get_prandom_u32();
	s32 i;

	if (!nr_cpu_ids)
		return -1;

	bpf_for(i, 0, nr_cpu_ids) {
		s32 cpu = (start + i) % nr_cpu_ids;

		if (cpu == avoid)
			continue;
		if (cpu < 0 || cpu >= (s32)nr_cpu_ids)
			continue;
		if (mask && !bpf_cpumask_test_cpu(cpu, mask))
			continue;
		if (node >= 0 && cpu_node_id(cpu) != node)
			continue;

		return cpu;
	}

	return -1;
}

static __always_inline u32 rq_len_read(s32 cpu)
{
	struct runq_meta *meta = lookup_runq(cpu);

	if (!meta)
		return (u32)~0U;
	return meta->rq_len;
}

/* Update the metadata based on the latest DSQ head */
static __always_inline void update_head_on_enqueue(struct runq_meta *meta,
						   s64 vtime, u64 now)
{
	if (!meta)
		return;

	if (meta->head_valid == HEAD_INVALID ||
	    (__s64)meta->head_v > vtime) {
		meta->head_v = vtime;
		meta->head_valid = HEAD_VALID;
		meta->last_head_refresh_ns = now;
	}
}

struct donor_candidate {
	s32	cpu;
	s64	metric;
	u32	rq_len;
	/* If we know the vtime of current DSQ head task */
	bool	head_valid;
	/* If the candidate passed the basic exams (DSQ length, migeration rate) */
	bool	valid;
};

static __always_inline void describe_candidate(struct donor_candidate *cand,
					       s32 cpu, u64 now)
{
	struct runq_meta *meta;

	*cand = (struct donor_candidate){
		.cpu	= cpu,
	};

	meta = lookup_runq(cpu);
	if (!meta)
		return;

	cand->rq_len = meta->rq_len;
	if (cand->rq_len < steal_min_len)
		return;

	if (now - meta->last_donor_steal_ns < donor_cooldown_ns)
		return;

	if (meta->head_valid == HEAD_VALID) {
		s64 lateness = (__s64)now - (__s64)meta->head_v;

		cand->metric = lateness;
		cand->head_valid = true;
	} else {
		cand->metric = (__s64)cand->rq_len;
		cand->head_valid = false;
	}

	/* Passed basic exams */
	cand->valid = true;
}

static __always_inline const struct donor_candidate *
pick_better(const struct donor_candidate *a, const struct donor_candidate *b)
{
	if (!a->valid)
		return b;
	if (!b->valid)
		return a;

	if (a->head_valid && b->head_valid)
		return a->metric >= b->metric ? a : b;

	if (a->head_valid != b->head_valid)
		return a->head_valid ? a : b;

	return a->metric >= b->metric ? a : b;
}

static __always_inline s32 choose_rescue_donor(s32 self_cpu, u64 now)
{
	const struct cpumask *online = scx_bpf_get_online_cpumask();
	s32 node = cpu_node_id(self_cpu);
	struct donor_candidate first = {}, second = {};
	s32 cpu;
	const struct donor_candidate *best;
	s32 chosen = -1;

	if (!online)
		return -1;

	cpu = pick_random_cpu_in_node(online, node, self_cpu);
	if (cpu >= 0)
		describe_candidate(&first, cpu, now);

	cpu = pick_random_cpu_in_node(online, node,
				      first.valid ? first.cpu : self_cpu);
	if (cpu >= 0)
		describe_candidate(&second, cpu, now);

	best = pick_better(&first, &second);

	if (!best || !best->valid)
		goto out;
	if (best->cpu < 0)
		goto out;
	if (best->head_valid && best->metric <= (__s64)lateness_threshold_ns)
		goto out;

	chosen = best->cpu;

out:
	scx_bpf_put_cpumask(online);

	return chosen;
}

static __always_inline bool try_rescue(s32 cpu, u64 now)
{
	struct steal_state *state = lookup_steal_state();
	struct runq_meta *meta;
	s32 donor;

	if (!state)
		return false;

	/* Limit the rate */
	if (now - state->last_steal_ns < steal_rate_limit_ns)
		return false;

	donor = choose_rescue_donor(cpu, now);
	if (donor < 0)
		return false;

	if (!scx_bpf_dsq_move_to_local(norm_dsq_id(donor)))
		return false;

	meta = lookup_runq(donor);
	if (meta) {
		__sync_fetch_and_sub(&meta->rq_len, 1);
		meta->head_valid = HEAD_INVALID;
		meta->last_donor_steal_ns = now;
		refresh_head_after_pop(donor, meta);
	}

	state->last_steal_ns = now;
	return true;
}

static __always_inline s32 sanitize_cpu(s32 cpu)
{
	u32 nr = scx_bpf_nr_cpu_ids();

	if (cpu < 0 || cpu >= (s32)nr)
		return -1;
	return cpu;
}

/* P2C */
static __always_inline s32 pick_select_cpu(struct task_struct *p, s32 prev_cpu)
{
	const struct cpumask *allowed = p->cpus_ptr;
	s32 first = -1, second = -1, best = -1;
	u32 len_first = ~0U, len_second = ~0U;
	s32 node = -1;

	if (allowed)
		node = cpu_node_id(prev_cpu >= 0 ? prev_cpu :
				   bpf_get_smp_processor_id());

	if (prev_cpu >= 0 && (!allowed ||
			      bpf_cpumask_test_cpu(prev_cpu, allowed))) {
		first = prev_cpu;
		len_first = rq_len_read(first);
	}

	if (first < 0)
		first = pick_random_cpu_in_node(allowed, node, -1);
	if (first >= 0 && len_first == ~0U)
		len_first = rq_len_read(first);

	second = pick_random_cpu_in_node(allowed, node, first);
	if (second >= 0)
		len_second = rq_len_read(second);

	best = first;
	if (second >= 0 && len_second < len_first)
		best = second;

	if (best < 0)
		best = bpf_get_smp_processor_id();

	return best;
}

s32 BPF_STRUCT_OPS(vtime_rescue_select_cpu, struct task_struct *p,
		   s32 prev_cpu, u64 wake_flags)
{
	s32 cpu = pick_select_cpu(p, prev_cpu);
	u32 pid = p->pid;

	if (cpu >= 0) {
		scx_bpf_kick_cpu(cpu, 0);
		bpf_map_update_elem(&select_hints, &pid, &cpu, BPF_ANY);
	} else {
		bpf_map_delete_elem(&select_hints, &pid);
	}

	return cpu >= 0 ? cpu : prev_cpu;
}

void BPF_STRUCT_OPS(vtime_rescue_enqueue, struct task_struct *p, u64 enq_flags)
{
	u32 pid = p->pid;
	s32 cpu = -1;
	u64 now = scx_bpf_now();
	u64 vtime = now + sla_budget_ns;
	struct runq_meta *meta;
	s32 *hint;

	hint = bpf_map_lookup_elem(&select_hints, &pid);
	if (hint)
		cpu = sanitize_cpu(*hint);
	if (cpu < 0)
		cpu = sanitize_cpu(scx_bpf_task_cpu(p));
	if (cpu < 0)
		cpu = bpf_get_smp_processor_id();

	meta = lookup_runq(cpu);
	scx_bpf_dsq_insert_vtime(p, norm_dsq_id(cpu), 0, vtime, enq_flags);

	if (meta) {
		__sync_fetch_and_add(&meta->rq_len, 1);
		update_head_on_enqueue(meta, (__s64)vtime, now);
	}
}

void BPF_STRUCT_OPS(vtime_rescue_dispatch, s32 cpu, struct task_struct *prev)
{
	struct runq_meta *meta = lookup_runq(cpu);

	if (!meta) {
		/* Should never happen, but fail safe. */
		scx_bpf_dsq_move_to_local(SCX_DSQ_GLOBAL);
		return;
	}

	if (consume_local(cpu, meta))
		return;

	try_rescue(cpu, scx_bpf_now());
}

void BPF_STRUCT_OPS(vtime_rescue_running, struct task_struct *p)
{
	/* No-op: kept for future instrumentation */
}

s32 BPF_STRUCT_OPS_SLEEPABLE(vtime_rescue_init)
{
	u32 nr_cpu_ids = scx_bpf_nr_cpu_ids();
	s32 cpu;

	if (nr_cpu_ids > VTIME_MAX_CPUS)
		return -EINVAL;

	/* Prime per-CPU DSQs */
	bpf_for(cpu, 0, (s32)nr_cpu_ids) {
		s32 node = cpu_node_id(cpu);

		if (scx_bpf_create_dsq(norm_dsq_id(cpu), node)) {
			scx_bpf_error("Failed to create DSQ for cpu %d", cpu);
			return -EINVAL;
		}
	}

	return 0;
}

void BPF_STRUCT_OPS(vtime_rescue_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(vtime_rescue_ops,
	       .select_cpu	= (void *)vtime_rescue_select_cpu,
	       .enqueue		= (void *)vtime_rescue_enqueue,
	       .dispatch	= (void *)vtime_rescue_dispatch,
	       .running		= (void *)vtime_rescue_running,
	       .init		= (void *)vtime_rescue_init,
	       .exit		= (void *)vtime_rescue_exit,
	       .name		= "vtime_rescue",
	       .dispatch_max_batch = 1);
