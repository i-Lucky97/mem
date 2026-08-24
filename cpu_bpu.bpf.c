#ifndef __TARGET_ARCH_arm64
#define __TARGET_ARCH_arm64 1
#endif

#include <linux/bpf.h>
#include <bpf_helpers.h>

#include "data.h"

struct cpu_bpu_thread_bpf_state {
    __u64 enqueue_ns;
    __u64 run_start_ns;
    __u32 last_cpu;
    __u32 valid_mask;
};

enum cpu_bpu_thread_bpf_valid_bits {
    THREAD_BPF_VALID_ENQUEUE = 1U << 0,
    THREAD_BPF_VALID_RUN_START = 1U << 1,
    THREAD_BPF_VALID_LAST_CPU = 1U << 2,
};

/* Expected raw layout; verify against the target tracefs format. */
struct cpu_bpu_sched_wakeup_ctx {
    __u64 common;
    char comm[TASK_COMM_LEN];
    __u32 pid;
    __u32 prio;
};

/* Expected arm64 raw layout; verify against the target tracefs format. */
struct cpu_bpu_sched_switch_ctx {
    __u64 common;
    char prev_comm[TASK_COMM_LEN];
    __u32 prev_pid;
    __u32 prev_prio;
    __u64 prev_state;
    char next_comm[TASK_COMM_LEN];
    __u32 next_pid;
    __u32 next_prio;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PIDS);
    __type(key, __u32);
    __type(value, __u32);
} monitored_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PIDS);
    __type(key, __u32);
    __type(value, struct cpu_bpu_thread_bpf_state);
} cpu_thread_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct cpu_sched_quality);
} cpu_sched_quality SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} cpu_sched_events SEC(".maps");

static __always_inline struct cpu_sched_quality *get_cpu_quality(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&cpu_sched_quality, &key);
}

static __always_inline void note_map_failure(void)
{
    struct cpu_sched_quality *quality = get_cpu_quality();

    if (quality)
        __sync_fetch_and_add(&quality->map_update_failures, 1);
}

static __always_inline struct cpu_bpu_thread_bpf_state *get_thread_state(
    __u32 tid)
{
    struct cpu_bpu_thread_bpf_state *state;

    state = bpf_map_lookup_elem(&cpu_thread_states, &tid);
    if (!state) {
        struct cpu_bpu_thread_bpf_state initial = {};

        if (bpf_map_update_elem(&cpu_thread_states, &tid, &initial,
                                BPF_NOEXIST)) {
            note_map_failure();
            return 0;
        }
        state = bpf_map_lookup_elem(&cpu_thread_states, &tid);
    }
    return state;
}

static __always_inline void emit_cpu_event(
    __u32 event_type, __u32 tgid, __u32 tid, __u32 cpu,
    const char *comm, __u64 now_ns,
    const struct cpu_bpu_thread_bpf_state *state,
    __u64 sched_delay_ns, __u64 runtime_ns, __u32 valid_mask)
{
    struct cpu_sched_event *event;

    event = bpf_ringbuf_reserve(&cpu_sched_events, sizeof(*event), 0);
    if (!event) {
        struct cpu_sched_quality *quality = get_cpu_quality();

        if (quality)
            __sync_fetch_and_add(&quality->ringbuf_drops, 1);
        return;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp_ns = now_ns;
    event->enqueue_ns = state->enqueue_ns;
    event->run_start_ns = state->run_start_ns;
    event->sched_delay_ns = sched_delay_ns;
    event->runtime_ns = runtime_ns;
    event->tgid = tgid;
    event->tid = tid;
    event->event_type = event_type;
    event->cpu = cpu;
    event->previous_cpu = state->last_cpu;
    event->valid_mask = valid_mask;
    if (state->valid_mask & THREAD_BPF_VALID_LAST_CPU)
        event->valid_mask |= CPU_SCHED_VALID_PREVIOUS_CPU;
    __builtin_memcpy(event->comm, comm, TASK_COMM_LEN);
    bpf_ringbuf_submit(event, 0);
}

SEC("tracepoint/sched/sched_wakeup")
int trace_cpu_bpu_wakeup(struct cpu_bpu_sched_wakeup_ctx *ctx)
{
    __u32 tid = ctx->pid;
    __u32 *tgid = bpf_map_lookup_elem(&monitored_threads, &tid);
    __u32 tgid_value;
    struct cpu_bpu_thread_bpf_state *state;
    __u64 now_ns;

    if (!tgid)
        return 0;
    tgid_value = *tgid;
    state = get_thread_state(tid);
    if (!state)
        return 0;

    now_ns = bpf_ktime_get_ns();
    state->enqueue_ns = now_ns;
    state->valid_mask |= THREAD_BPF_VALID_ENQUEUE;
    emit_cpu_event(CPU_SCHED_WAKEUP, tgid_value, tid,
                   bpf_get_smp_processor_id(),
                   ctx->comm, now_ns, state, 0, 0,
                   CPU_SCHED_VALID_ENQUEUE);
    return 0;
}

SEC("tracepoint/sched/sched_switch")
int trace_cpu_bpu_switch(struct cpu_bpu_sched_switch_ctx *ctx)
{
    __u64 now_ns = bpf_ktime_get_ns();
    __u32 cpu = bpf_get_smp_processor_id();
    __u32 prev_tid = ctx->prev_pid;
    __u32 next_tid = ctx->next_pid;
    __u32 *prev_tgid =
        bpf_map_lookup_elem(&monitored_threads, &prev_tid);
    __u32 *next_tgid =
        bpf_map_lookup_elem(&monitored_threads, &next_tid);
    __u32 prev_tgid_value = prev_tgid ? *prev_tgid : 0;
    __u32 next_tgid_value = next_tgid ? *next_tgid : 0;

    if (prev_tgid) {
        struct cpu_bpu_thread_bpf_state *state =
            get_thread_state(prev_tid);

        if (state) {
            __u64 runtime_ns = 0;
            __u32 valid_mask = 0;

            if ((state->valid_mask & THREAD_BPF_VALID_RUN_START) &&
                now_ns >= state->run_start_ns) {
                runtime_ns = now_ns - state->run_start_ns;
                valid_mask |= CPU_SCHED_VALID_RUNTIME;
            } else {
                struct cpu_sched_quality *quality = get_cpu_quality();

                if (quality)
                    __sync_fetch_and_add(&quality->missing_run_starts, 1);
            }
            emit_cpu_event(CPU_SCHED_SWITCH_OUT, prev_tgid_value,
                           prev_tid, cpu, ctx->prev_comm, now_ns,
                           state, 0, runtime_ns, valid_mask);
            state->last_cpu = cpu;
            state->valid_mask |= THREAD_BPF_VALID_LAST_CPU;
            state->valid_mask &= ~THREAD_BPF_VALID_RUN_START;
        }
    }

    if (next_tgid) {
        struct cpu_bpu_thread_bpf_state *state =
            get_thread_state(next_tid);

        if (state) {
            __u64 delay_ns = 0;
            __u32 valid_mask = 0;

            if ((state->valid_mask & THREAD_BPF_VALID_ENQUEUE) &&
                now_ns >= state->enqueue_ns) {
                delay_ns = now_ns - state->enqueue_ns;
                valid_mask |= CPU_SCHED_VALID_ENQUEUE |
                              CPU_SCHED_VALID_DELAY;
            } else {
                struct cpu_sched_quality *quality = get_cpu_quality();

                if (quality)
                    __sync_fetch_and_add(&quality->missing_wakeups, 1);
            }
            emit_cpu_event(CPU_SCHED_SWITCH_IN, next_tgid_value,
                           next_tid, cpu, ctx->next_comm, now_ns,
                           state, delay_ns, 0, valid_mask);
            state->run_start_ns = now_ns;
            state->last_cpu = cpu;
            state->valid_mask |= THREAD_BPF_VALID_RUN_START |
                                 THREAD_BPF_VALID_LAST_CPU;
            state->valid_mask &= ~THREAD_BPF_VALID_ENQUEUE;
        }
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
