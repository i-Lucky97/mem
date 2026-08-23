#ifndef __TARGET_ARCH_arm64
#define __TARGET_ARCH_arm64 1
#endif

#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>

#include "data.h"
#include "bpu_lifecycle.h"

#define BPU_MAX_INFLIGHT 8192

struct bpu_inflight_state {
    __u64 submit_ns;
    __u64 start_ns;
    __u64 job_id;
    __u32 tgid;
    __u32 tid;
    __u32 submit_cpu;
    __u32 bpu_core;
    __u32 priority;
    __u32 valid_mask;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PIDS);
    __type(key, __u32);
    __type(value, __u8);
} monitored_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, BPU_MAX_INFLIGHT);
    __type(key, __u64);
    __type(value, struct bpu_inflight_state);
} bpu_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PIDS);
    __type(key, __u32);
    __type(value, struct bpu_stat);
} bpu_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct bpu_quality);
} bpu_quality SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} bpu_events SEC(".maps");

static __always_inline struct bpu_quality *get_quality(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&bpu_quality, &key);
}

static __always_inline int is_monitored(__u32 tgid, __u32 tid)
{
    return bpf_map_lookup_elem(&monitored_pids, &tgid) ||
           bpf_map_lookup_elem(&monitored_pids, &tid);
}

static __always_inline struct bpu_stat *get_stat(__u32 tgid,
                                                 const char *comm,
                                                 __u64 now_ns)
{
    struct bpu_stat *stat = bpf_map_lookup_elem(&bpu_stats, &tgid);

    if (!stat) {
        struct bpu_stat initial = {};
        struct bpu_quality *quality;

        initial.last_event_ts = now_ns;
        initial.last_bpu_core = BPU_CORE_UNKNOWN;
        __builtin_memcpy(initial.comm, comm, TASK_COMM_LEN);
        if (bpf_map_update_elem(&bpu_stats, &tgid, &initial, BPF_NOEXIST)) {
            quality = get_quality();
            if (quality)
                __sync_fetch_and_add(&quality->map_update_failures, 1);
            return 0;
        }
        stat = bpf_map_lookup_elem(&bpu_stats, &tgid);
    }

    return stat;
}

static __always_inline void update_max(__u64 *target, __u64 value)
{
    if (value > *target)
        *target = value;
}

static __always_inline __u64 get_job_id(struct pt_regs *ctx,
                                        __u64 pid_tgid,
                                        __u32 *valid_mask)
{
    __u64 job_id = (__u64)PT_REGS_PARM1(ctx);

    if (job_id) {
        *valid_mask |= BPU_VALID_JOB_ID;
        return job_id;
    }

    *valid_mask |= BPU_VALID_FALLBACK_JOB_ID;
    return pid_tgid;
}

static __always_inline void emit_event(__u32 event_type,
                                       const struct bpu_inflight_state *state,
                                       __u64 now_ns,
                                       __u64 queue_wait_ns,
                                       __u64 runtime_ns,
                                       __u64 total_ns,
                                       __u32 valid_mask)
{
    struct bpu_event *event;

    event = bpf_ringbuf_reserve(&bpu_events, sizeof(*event), 0);
    if (!event) {
        struct bpu_quality *quality = get_quality();

        if (quality)
            __sync_fetch_and_add(&quality->ringbuf_drops, 1);
        return;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = now_ns;
    event->submit_ns = state->submit_ns;
    event->start_ns = state->start_ns;
    if (event_type == BPU_EVENT_DONE)
        event->done_ns = now_ns;
    event->queue_wait_ns = queue_wait_ns;
    event->runtime_ns = runtime_ns;
    event->total_ns = total_ns;
    event->job_id = state->job_id;
    event->tgid = state->tgid;
    event->tid = state->tid;
    event->event_type = event_type;
    event->cpu = bpf_get_smp_processor_id();
    event->bpu_core = state->bpu_core;
    event->priority = state->priority;
    event->valid_mask = state->valid_mask | valid_mask;
    __builtin_memcpy(event->comm, state->comm, TASK_COMM_LEN);
    bpf_ringbuf_submit(event, 0);
}

SEC("kprobe/bpu_fc_submit")
int trace_bpu_submit(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    __u64 now_ns = bpf_ktime_get_ns();
    struct bpu_inflight_state state = {};
    struct bpu_inflight_state *existing;
    struct bpu_quality *quality;
    struct bpu_stat *stat;
    int was_present;

    if (!is_monitored(tgid, tid))
        return 0;

    state.submit_ns = now_ns;
    state.tgid = tgid;
    state.tid = tid;
    state.submit_cpu = bpf_get_smp_processor_id();
    state.bpu_core = BPU_CORE_UNKNOWN;
    state.job_id = get_job_id(ctx, pid_tgid, &state.valid_mask);
    bpf_get_current_comm(state.comm, sizeof(state.comm));

    quality = get_quality();
    if ((state.valid_mask & BPU_VALID_FALLBACK_JOB_ID) && quality)
        __sync_fetch_and_add(&quality->fallback_job_keys, 1);

    existing = bpf_map_lookup_elem(&bpu_inflight, &state.job_id);
    was_present = existing != 0;
    if (bpf_map_update_elem(&bpu_inflight, &state.job_id, &state, BPF_ANY)) {
        if (quality)
            __sync_fetch_and_add(&quality->map_update_failures, 1);
        return 0;
    }
    if (!was_present && quality)
        __sync_fetch_and_add(&quality->inflight_count, 1);

    stat = get_stat(tgid, state.comm, now_ns);
    if (stat) {
        __sync_fetch_and_add(&stat->submitted, 1);
        stat->last_event_ts = now_ns;
        stat->last_job_id = state.job_id;
        stat->last_cpu = state.submit_cpu;
        stat->last_bpu_core = BPU_CORE_UNKNOWN;
        __builtin_memcpy(stat->comm, state.comm, TASK_COMM_LEN);
    }

    emit_event(BPU_EVENT_SUBMIT, &state, now_ns, 0, 0, 0, 0);
    return 0;
}

SEC("kprobe/bpu_fc_start")
int trace_bpu_start(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 valid_mask = 0;
    __u64 job_id = get_job_id(ctx, pid_tgid, &valid_mask);
    __u64 now_ns = bpf_ktime_get_ns();
    __u64 queue_wait_ns = 0;
    struct bpu_inflight_state *state;
    struct bpu_quality *quality = get_quality();
    struct bpu_stat *stat;

    state = bpf_map_lookup_elem(&bpu_inflight, &job_id);
    if (!state) {
        if (quality)
            __sync_fetch_and_add(&quality->orphan_starts, 1);
        return 0;
    }

    state->start_ns = now_ns;
    if (bpu_duration_ns(state->submit_ns, now_ns, &queue_wait_ns))
        valid_mask |= BPU_VALID_QUEUE_WAIT;

    stat = get_stat(state->tgid, state->comm, now_ns);
    if (stat) {
        __sync_fetch_and_add(&stat->started, 1);
        if (valid_mask & BPU_VALID_QUEUE_WAIT) {
            __sync_fetch_and_add(&stat->total_queue_wait_ns, queue_wait_ns);
            stat->last_queue_wait_ns = queue_wait_ns;
            update_max(&stat->max_queue_wait_ns, queue_wait_ns);
        }
        stat->last_event_ts = now_ns;
        stat->last_job_id = state->job_id;
        stat->last_cpu = bpf_get_smp_processor_id();
    }

    emit_event(BPU_EVENT_START, state, now_ns, queue_wait_ns, 0, 0,
               valid_mask);
    return 0;
}

SEC("kprobe/bpu_fc_done")
int trace_bpu_done(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 valid_mask = 0;
    __u64 job_id = get_job_id(ctx, pid_tgid, &valid_mask);
    __u64 now_ns = bpf_ktime_get_ns();
    __u64 queue_wait_ns = 0;
    __u64 runtime_ns = 0;
    __u64 total_ns = 0;
    struct bpu_inflight_state *state;
    struct bpu_quality *quality = get_quality();
    struct bpu_stat *stat;

    state = bpf_map_lookup_elem(&bpu_inflight, &job_id);
    if (!state) {
        if (quality)
            __sync_fetch_and_add(&quality->orphan_completions, 1);
        return 0;
    }

    if (state->start_ns &&
        bpu_duration_ns(state->submit_ns, state->start_ns, &queue_wait_ns))
        valid_mask |= BPU_VALID_QUEUE_WAIT;
    if (state->start_ns && bpu_duration_ns(state->start_ns, now_ns, &runtime_ns))
        valid_mask |= BPU_VALID_RUNTIME;
    if (bpu_duration_ns(state->submit_ns, now_ns, &total_ns))
        valid_mask |= BPU_VALID_TOTAL;

    stat = get_stat(state->tgid, state->comm, now_ns);
    if (stat) {
        __sync_fetch_and_add(&stat->completed, 1);
        if (valid_mask & BPU_VALID_RUNTIME) {
            __sync_fetch_and_add(&stat->total_runtime_ns, runtime_ns);
            stat->last_runtime_ns = runtime_ns;
            update_max(&stat->max_runtime_ns, runtime_ns);
        }
        if (valid_mask & BPU_VALID_TOTAL) {
            __sync_fetch_and_add(&stat->total_bpu_ns, total_ns);
            stat->last_bpu_ns = total_ns;
            update_max(&stat->max_bpu_ns, total_ns);
        }
        stat->last_event_ts = now_ns;
        stat->last_job_id = state->job_id;
        stat->last_cpu = bpf_get_smp_processor_id();
    }

    emit_event(BPU_EVENT_DONE, state, now_ns, queue_wait_ns, runtime_ns,
               total_ns, valid_mask);
    if (bpf_map_delete_elem(&bpu_inflight, &job_id)) {
        if (quality)
            __sync_fetch_and_add(&quality->map_update_failures, 1);
    } else if (quality && quality->inflight_count > 0) {
        __sync_fetch_and_sub(&quality->inflight_count, 1);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";