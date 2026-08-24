#ifndef __CPU_BPU_CORRELATOR_H__
#define __CPU_BPU_CORRELATOR_H__

#include <stddef.h>

#include "data.h"

#define CPU_BPU_MAX_TRACKED_THREADS 2048
#define CPU_BPU_MAX_TRACKED_JOBS 4096
#define CPU_BPU_RECENT_SCHED_POINTS 32
#define CPU_BPU_COMPLETED_RETENTION_NS (5ULL * 1000000000ULL)
#define CPU_BPU_INDEX_NONE 0xffffffffU

typedef void (*cpu_bpu_timeline_callback)(
    void *ctx, const struct cpu_bpu_timeline *timeline);

struct cpu_bpu_recent_sched_point {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 cpu;
};

struct cpu_bpu_thread_state {
    __u32 slot_state;
    __u32 tgid;
    __u32 tid;
    __u32 last_cpu;
    __u32 state_flags;
    __u32 completed_head;
    __u32 recent_next;
    __u32 recent_count;
    __u64 last_wakeup_ns;
    __u64 last_run_ns;
    __u64 last_event_ns;
    __u64 migrations;
    char comm[TASK_COMM_LEN];
    struct cpu_bpu_recent_sched_point recent[CPU_BPU_RECENT_SCHED_POINTS];
};

struct cpu_bpu_job_state {
    __u32 slot_state;
    __u32 completed;
    __u32 next_completed;
    __u32 reserved;
    __u64 last_update_ns;
    struct cpu_bpu_timeline timeline;
};

struct cpu_bpu_correlator {
    cpu_bpu_timeline_callback on_timeline;
    void *timeline_ctx;
    __u64 next_timeline_id;
    __u64 current_window_id;
    struct cpu_bpu_correlation_quality quality;
    struct cpu_bpu_thread_state threads[CPU_BPU_MAX_TRACKED_THREADS];
    struct cpu_bpu_job_state jobs[CPU_BPU_MAX_TRACKED_JOBS];
};

void cpu_bpu_correlator_init(struct cpu_bpu_correlator *correlator,
                             cpu_bpu_timeline_callback timeline_cb,
                             void *timeline_ctx);
void cpu_bpu_correlator_set_window_id(
    struct cpu_bpu_correlator *correlator, __u64 window_id);
void cpu_bpu_correlator_on_cpu(struct cpu_bpu_correlator *correlator,
                               const struct cpu_sched_event *event);
void cpu_bpu_correlator_on_bpu(struct cpu_bpu_correlator *correlator,
                               const struct bpu_event *event);
size_t cpu_bpu_correlator_flush(struct cpu_bpu_correlator *correlator,
                                __u64 now_ns, int force);
void cpu_bpu_correlator_get_quality(
    const struct cpu_bpu_correlator *correlator,
    struct cpu_bpu_correlation_quality *quality);

#endif /* __CPU_BPU_CORRELATOR_H__ */
