#include <signal.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#include "bpu_trace_loader.h"
#include "flamegraph_loader.h"
#include "mem_trace_loader.h"
#include "sched_trace_loader.h"

static int mem_poll_count;

static void wait_one_interval(void)
{
#ifdef _WIN32
    Sleep(1100);
#else
    struct timespec request = { .tv_sec = 1, .tv_nsec = 100000000L };

    nanosleep(&request, NULL);
#endif
}

int scan_asw_pids(const char *asw_dir, __u32 *out, int max)
{
    (void)asw_dir;
    (void)out;
    (void)max;
    return 0;
}

int cpu_collector_init(struct cpu_collector *collector,
                       const char *bpf_obj_path)
{
    (void)bpf_obj_path;
    collector->initialized = 1;
    return 0;
}

int cpu_collector_set_filter_pids(struct cpu_collector *collector,
                                  const __u32 *pids, size_t count)
{
    (void)collector;
    (void)pids;
    (void)count;
    return 0;
}

void cpu_collector_destroy(struct cpu_collector *collector)
{
    collector->initialized = 0;
}

int flamegraph_collector_init(struct flamegraph_collector *collector,
                              const char *bpf_obj_path)
{
    (void)bpf_obj_path;
    collector->initialized = 1;
    return 0;
}

int flamegraph_collector_collect(struct flamegraph_collector *collector,
                                 __u32 pid, int duration_sec, int frequency,
                                 int log_enabled)
{
    (void)collector;
    (void)pid;
    (void)duration_sec;
    (void)frequency;
    (void)log_enabled;
    return 0;
}

void flamegraph_collector_destroy(struct flamegraph_collector *collector)
{
    collector->initialized = 0;
}

int mem_trace_collector_init(struct mem_trace_collector *collector,
                             const char *bpf_obj_path,
                             void (*leak_cb)(struct mem_leak_event *))
{
    (void)bpf_obj_path;
    memset(collector, 0, sizeof(*collector));
    collector->on_leak_cb = leak_cb;
    return 0;
}

int mem_trace_collector_add_pid(struct mem_trace_collector *collector,
                                __u32 pid)
{
    (void)collector;
    (void)pid;
    return 0;
}

int mem_trace_collector_add_pid_recursive(
    struct mem_trace_collector *collector, __u32 pid)
{
    (void)collector;
    (void)pid;
    return 0;
}

int mem_trace_collector_del_pid(struct mem_trace_collector *collector,
                                __u32 pid)
{
    (void)collector;
    (void)pid;
    return 0;
}

int mem_trace_collector_enable_uprobes(
    struct mem_trace_collector *collector, const char *libc_path)
{
    (void)collector;
    (void)libc_path;
    return 0;
}

int mem_trace_collector_disable_uprobes(
    struct mem_trace_collector *collector)
{
    (void)collector;
    return 0;
}

int mem_trace_collector_poll(struct mem_trace_collector *collector,
                             int timeout_ms)
{
    (void)collector;
    (void)timeout_ms;
    mem_poll_count++;
    if (mem_poll_count == 1)
        wait_one_interval();
    else
        raise(SIGINT);
    return 0;
}

int mem_trace_collector_get_stats(struct mem_trace_collector *collector,
                                  __u32 pid, struct mem_stat *stat)
{
    (void)collector;
    (void)pid;
    memset(stat, 0, sizeof(*stat));
    return -1;
}

int mem_trace_collector_destroy(struct mem_trace_collector *collector)
{
    (void)collector;
    return 0;
}

int mem_trace_collector_dump_leaks(struct mem_trace_collector *collector)
{
    (void)collector;
    return 0;
}

int bpu_trace_collector_init(struct bpu_trace_collector *collector,
                             const char *bpf_obj_path,
                             bpu_event_callback event_cb, void *event_ctx)
{
    (void)bpf_obj_path;
    memset(collector, 0, sizeof(*collector));
    collector->on_event = event_cb;
    collector->event_ctx = event_ctx;
    puts("STUB_BPU_INIT");
    return 0;
}

int bpu_trace_collector_add_pid_recursive(
    struct bpu_trace_collector *collector, __u32 tgid)
{
    (void)collector;
    printf("STUB_BPU_ADD_RECURSIVE tgid=%u\n", tgid);
    return 0;
}

int bpu_trace_collector_poll(struct bpu_trace_collector *collector,
                             int timeout_ms)
{
    (void)collector;
    (void)timeout_ms;
    puts("STUB_BPU_POLL");
    return 0;
}

int bpu_trace_collector_dump_stats(struct bpu_trace_collector *collector,
                                   const __u32 *tgids, int tgid_count)
{
    (void)collector;
    (void)tgids;
    (void)tgid_count;
    puts("STUB_BPU_STATS");
    return 0;
}

int bpu_trace_collector_dump_sysfs(struct bpu_trace_collector *collector,
                                   __u64 sample_ts_ns)
{
    (void)collector;
    (void)sample_ts_ns;
    puts("STUB_BPU_SYSFS");
    return 0;
}

int bpu_trace_collector_dump_quality(struct bpu_trace_collector *collector)
{
    (void)collector;
    puts("STUB_BPU_QUALITY");
    return 0;
}

void bpu_trace_collector_destroy(struct bpu_trace_collector *collector)
{
    (void)collector;
    puts("STUB_BPU_DESTROY");
}
