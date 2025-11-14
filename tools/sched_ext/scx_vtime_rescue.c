// SPDX-License-Identifier: GPL-2.0
/*
 * Userspace harness for the vtime_rescue sched_ext scheduler.
 */
#include <errno.h>
#include <libgen.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <scx/common.h>

#include "scx_vtime_rescue.bpf.skel.h"

#define VTIME_MAX_CPUS	4096

static volatile sig_atomic_t exit_req;
static bool show_stats;
static bool libbpf_verbose;

struct runq_meta_user {
	long long head_v;
	unsigned long long last_head_refresh_ns;
	unsigned long long last_donor_steal_ns;
	unsigned int rq_len;
	unsigned int head_valid;
};

static const char help_fmt[] =
"vtime_rescue sched_ext scheduler.\n"
"\n"
"Usage: %s [options]\n"
"\n"
"Options:\n"
"  -b <us>    SLA budget (default 250)\n"
"  -l <us>    Lateness threshold (default 50)\n"
"  -r <us>    Steal rate limit interval (default 1000)\n"
"  -c <us>    Donor cooldown (default 100)\n"
"  -m <len>   Minimum queue length before stealing (default 2)\n"
"  -s         Periodically print aggregate queue stats\n"
"  -v         Enable libbpf debug output\n"
"  -h         Show this help message\n";

static void sig_handler(int sig)
{
	exit_req = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level,
			   const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG && !libbpf_verbose)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void maybe_print_stats(struct scx_vtime_rescue *skel)
{
	static struct timespec last = { 0 };
	struct timespec now;
	struct runq_meta_user meta;
	unsigned long long rq_total = 0;
	unsigned int active = 0;
	int map_fd, nr_cpus, i;

	if (!show_stats)
		return;

	clock_gettime(CLOCK_MONOTONIC, &now);
	if (now.tv_sec == last.tv_sec)
		return;
	last = now;

	map_fd = bpf_map__fd(skel->maps.runqs);
	if (map_fd < 0)
		return;

	nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0)
		return;
	if (nr_cpus > VTIME_MAX_CPUS)
		nr_cpus = VTIME_MAX_CPUS;

	for (i = 0; i < nr_cpus; i++) {
		if (bpf_map_lookup_elem(map_fd, &i, &meta))
			continue;
		rq_total += meta.rq_len;
		if (meta.head_valid && meta.rq_len)
			active++;
	}

	printf("[vtime_rescue] avg_rq_len=%.2f active_runqs=%u\n",
	       nr_cpus ? (double)rq_total / nr_cpus : 0.0,
	       active);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct scx_vtime_rescue *skel;
	struct bpf_link *link;
	struct timespec ts_prev = { 0 }, ts_now;
	unsigned long long budget_ns = 250ULL * 1000ULL;
	unsigned long long lateness_ns = 50ULL * 1000ULL;
	unsigned long long steal_rate_ns = 1000ULL * 1000ULL;
	unsigned long long cooldown_ns = 100ULL * 1000ULL;
	unsigned int min_len = 2;
	int opt;

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	while ((opt = getopt(argc, argv, "b:l:r:c:m:svh")) != -1) {
		switch (opt) {
		case 'b':
			budget_ns = strtoull(optarg, NULL, 0) * 1000ULL;
			break;
		case 'l':
			lateness_ns = strtoull(optarg, NULL, 0) * 1000ULL;
			break;
		case 'r':
			steal_rate_ns = strtoull(optarg, NULL, 0) * 1000ULL;
			break;
		case 'c':
			cooldown_ns = strtoull(optarg, NULL, 0) * 1000ULL;
			break;
		case 'm':
			min_len = strtoul(optarg, NULL, 0);
			break;
		case 's':
			show_stats = true;
			break;
		case 'v':
			libbpf_verbose = true;
			break;
		default:
			fprintf(stderr, help_fmt, basename(argv[0]));
			return opt != 'h';
		}
	}

	libbpf_set_print(libbpf_print_fn);

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

restart:
	skel = SCX_OPS_OPEN(vtime_rescue_ops, scx_vtime_rescue);

	skel->rodata->sla_budget_ns = budget_ns;
	skel->rodata->lateness_threshold_ns = lateness_ns;
	skel->rodata->steal_rate_limit_ns = steal_rate_ns;
	skel->rodata->donor_cooldown_ns = cooldown_ns;
	skel->rodata->steal_min_len = min_len;

	SCX_OPS_LOAD(skel, vtime_rescue_ops, scx_vtime_rescue, uei);
	link = SCX_OPS_ATTACH(skel, vtime_rescue_ops, scx_vtime_rescue);

	clock_gettime(CLOCK_MONOTONIC, &ts_prev);
	while (!exit_req && !UEI_EXITED(skel, uei)) {
		usleep(100 * 1000);
		clock_gettime(CLOCK_MONOTONIC, &ts_now);
		if (ts_now.tv_sec != ts_prev.tv_sec) {
			maybe_print_stats(skel);
			ts_prev = ts_now;
		}
	}

	if (link)
		bpf_link__destroy(link);

	{
		__u64 ecode = UEI_REPORT(skel, uei);

		scx_vtime_rescue__destroy(skel);
		if (UEI_ECODE_RESTART(ecode) && !exit_req)
			goto restart;
	}

	return 0;
}
