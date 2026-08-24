#ifndef __HOST_TEST_SCHED_TRACE_LOADER_H__
#define __HOST_TEST_SCHED_TRACE_LOADER_H__

#include <stddef.h>

#include "data.h"

struct cpu_collector {
    int initialized;
};

struct cpu_metrics {
    __u32 pid;
    __u64 p99_us;
    double cpu_percent;
};

int scan_asw_pids(const char *asw_dir, __u32 *out, int max);
int cpu_collector_init(struct cpu_collector *collector,
                       const char *bpf_obj_path);
int cpu_collector_set_filter_pids(struct cpu_collector *collector,
                                  const __u32 *pids, size_t count);
void cpu_collector_destroy(struct cpu_collector *collector);

#endif /* __HOST_TEST_SCHED_TRACE_LOADER_H__ */

