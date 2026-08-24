#ifndef __CPU_BPU_TRACE_LOADER_H__
#define __CPU_BPU_TRACE_LOADER_H__

#include <libbpf.h>
#include <bpf.h>

#include "data.h"

typedef void (*cpu_sched_event_callback)(
    void *ctx, const struct cpu_sched_event *event);

struct cpu_bpu_trace_collector {
    struct bpf_object *obj;
    struct bpf_link *wakeup_link;
    struct bpf_link *switch_link;
    struct ring_buffer *events_rb;
    int monitored_threads_fd;
    int cpu_sched_quality_fd;
    int cpu_sched_events_fd;
    cpu_sched_event_callback on_event;
    void *event_ctx;
    int active;
};

int cpu_bpu_trace_collector_init(
    struct cpu_bpu_trace_collector *collector, const char *bpf_obj_path,
    cpu_sched_event_callback event_cb, void *event_ctx);
int cpu_bpu_trace_collector_add_pid_recursive(
    struct cpu_bpu_trace_collector *collector, __u32 pid);
int cpu_bpu_trace_collector_poll(
    struct cpu_bpu_trace_collector *collector, int timeout_ms);
int cpu_bpu_trace_collector_get_quality(
    struct cpu_bpu_trace_collector *collector,
    struct cpu_sched_quality *quality);
void cpu_bpu_trace_collector_destroy(
    struct cpu_bpu_trace_collector *collector);

#endif /* __CPU_BPU_TRACE_LOADER_H__ */
