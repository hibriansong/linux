/* SPDX-License-Identifier: GPL-2.0 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

/* Enable per-select event emission when true (set by userspace). */
const volatile bool verbose_events;

#define P2C_MAX_CPUS	4096

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, 1);			/* [local] */
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, P2C_MAX_CPUS);
} rq_len SEC(".maps");

struct p2c_event {
	u64 ts;
	s32 cpu;
	u32 pid;
	char comm[TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Helpers */
static void stat_inc(u32 idx)
{
	u64 *cnt_p = bpf_map_lookup_elem(&stats, &idx);
	if (cnt_p)
		(*cnt_p)++;
}

static __always_inline u32 *rq_len_entry(s32 cpu)
{
	u32 key = cpu;

	if (cpu < 0 || cpu >= P2C_MAX_CPUS)
		return NULL;

	return bpf_map_lookup_elem(&rq_len, &key);
}

static __always_inline u32 rq_len_read(s32 cpu)
{
	u32 *len = rq_len_entry(cpu);

	return len ? *len : (u32)~0U;
}

static __always_inline void rq_len_inc(s32 cpu)
{
	u32 *len = rq_len_entry(cpu);

	if (len)
		__sync_fetch_and_add(len, 1);
}

static __always_inline void rq_len_dec(s32 cpu)
{
	u32 *len = rq_len_entry(cpu);

	if (len)
		__sync_fetch_and_sub(len, 1);
}

static __always_inline s32 pick_random_cpu(const struct cpumask *mask,
					   u32 nr_cpu_ids, s32 avoid_cpu)
{
	s32 candidate = -1;
	u32 start = bpf_get_prandom_u32();

	if (!nr_cpu_ids)
		return -1;

    s32 i;
    bpf_for(i, 0, nr_cpu_ids) {
        u32 idx = (start + i) % nr_cpu_ids;

		if (avoid_cpu >= 0 && idx == (u32)avoid_cpu)
			continue;
		if (mask && !bpf_cpumask_test_cpu(idx, mask))
			continue;

		candidate = idx;
		break;
	}

	if (candidate < 0 && mask)
		candidate = scx_bpf_pick_any_cpu(mask, 0);

	return candidate;
}

/* Scheduler Funcs */
s32 BPF_STRUCT_OPS(p2c_select_cpu, struct task_struct *p, s32 prev_cpu,
                    u64 wake_flags)
{
	const struct cpumask *allowed = p->cpus_ptr;
	u32 nr_cpu_ids = scx_bpf_nr_cpu_ids();
	s32 first, second, target;
	u32 len_first, len_second;

	first = pick_random_cpu(allowed, nr_cpu_ids, -1);
	if (first < 0)
		first = prev_cpu >= 0 ? prev_cpu : scx_bpf_task_cpu(p);
	if (first < 0)
		first = 0;

	second = pick_random_cpu(allowed, nr_cpu_ids, first);
	if (second < 0)
		second = first;

	len_first = rq_len_read(first);
	len_second = rq_len_read(second);

	target = (len_second < len_first) ? second : first;

	stat_inc(0);	/* count total local enqueues */
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | target, SCX_SLICE_DFL, 0);
	rq_len_inc(target);

	/* Optionally emit a selection event for verbose userspace logging. */
	if (verbose_events) {
		struct p2c_event *e;

		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			e->ts = bpf_ktime_get_ns();
			e->cpu = target;
			e->pid = p->pid;
			bpf_core_read_str(&e->comm, sizeof(e->comm), p->comm);
            bpf_ringbuf_submit(e, 0);
        }
    }

	return target;
}

void BPF_STRUCT_OPS(p2c_running, struct task_struct *p)
{
	rq_len_dec(bpf_get_smp_processor_id());
}

s32 BPF_STRUCT_OPS_SLEEPABLE(p2c_init)
{
	u32 nr_cpu_ids = scx_bpf_nr_cpu_ids();

	if (nr_cpu_ids > P2C_MAX_CPUS)
		return -EINVAL;

	return 0;
}

void BPF_STRUCT_OPS(p2c_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(p2c_ops,
	       .select_cpu		= (void *)p2c_select_cpu,
	       .running			= (void *)p2c_running,
	       .init			= (void *)p2c_init,
	       .exit			= (void *)p2c_exit,
	       .name			= "p2c");
