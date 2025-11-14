/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace component for the p2c (power-of-two-choices) sched_ext scheduler.
 *
 * - Loads and attaches the BPF scx_p2c scheduler
 * - Periodically prints aggregate stats
 * - In verbose mode, prints each selection's target CPU and task
 */
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <libgen.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_p2c.bpf.skel.h"

static bool verbose;      /* libbpf debug */
static bool vselect;      /* per-select verbose events */
static volatile int exit_req;

static const char help_fmt[] =
"p2c sched_ext scheduler.\n"
"\n"
"Usage: %s [-V] [-v]\n"
"\n"
"  -V            Verbose: print per-select CPU and task\n"
"  -v            Print libbpf debug messages\n"
"  -h            Display this help and exit\n";

struct p2c_event {
    __u64 ts;
    __s32 cpu;
    __u32 pid;
    char comm[16];
};

static int
libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG && !verbose)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static void sigint_handler(int sig)
{
    exit_req = 1;
}

static void read_stats(struct scx_p2c *skel, __u64 *local)
{
    int nr_cpus = libbpf_num_possible_cpus();
    __u64 cnts[nr_cpus];
    __u32 idx = 0;
    int ret, cpu;

    *local = 0;

    ret = bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats), &idx, cnts);
    if (ret < 0)
        return;

    for (cpu = 0; cpu < nr_cpus; cpu++)
        *local += cnts[cpu];
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct p2c_event *e = data;

    printf("select: cpu=%d pid=%u comm=%s\n", e->cpu, e->pid, e->comm);
    fflush(stdout);

    return 0;
}

int main(int argc, char **argv)
{
    struct scx_p2c *skel;
    struct bpf_link *link;
    struct ring_buffer *rb = NULL;
    __u64 ecode;
    __u64 opt;

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

restart:
    skel = SCX_OPS_OPEN(p2c_ops, scx_p2c);

    while ((opt = getopt(argc, argv, "Vvh")) != -1) {
        switch (opt) {
        case 'V':
            vselect = true;
            break;
        case 'v':
            verbose = true;
            break;
        default:
            fprintf(stderr, help_fmt, basename(argv[0]));
            return opt != 'h';
        }
    }

    skel->rodata->verbose_events = vselect;

    SCX_OPS_LOAD(skel, p2c_ops, scx_p2c, uei);
    link = SCX_OPS_ATTACH(skel, p2c_ops, scx_p2c);

    if (vselect) {
        rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
                              NULL, NULL);
        if (!rb) {
            fprintf(stderr, "Failed to create ring buffer for events; \
                    disabling -V output\n");
            vselect = false;
        }
    }

    struct timespec ts_prev = {0}, ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_prev);

    while (!exit_req && !UEI_EXITED(skel, uei)) {
        if (vselect && rb)
            ring_buffer__poll(rb, 500); /* ms */
        else
            usleep(100 * 1000);

        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        if ((ts_now.tv_sec - ts_prev.tv_sec) >= 1) {    /* sec */
            __u64 local = 0;    /* Total enqueues across all local DSQs */
            read_stats(skel, &local);
            printf("local=%llu\n", (unsigned long long)local);
            fflush(stdout);
            ts_prev = ts_now;
        }
    }

    if (rb)
        ring_buffer__free(rb);
    bpf_link__destroy(link);
    ecode = UEI_REPORT(skel, uei);
    scx_p2c__destroy(skel);

    if (UEI_ECODE_RESTART(ecode))
        goto restart;
    return 0;
}
