#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "cpu_bpu_correlator.h"

static struct cpu_bpu_timeline captured;
static size_t captured_count;

static void capture_timeline(void *ctx,
                             const struct cpu_bpu_timeline *timeline)
{
    (void)ctx;
    captured = *timeline;
    captured_count++;
}

static void send_cpu(struct cpu_bpu_correlator *correlator,
                     __u32 event_type, __u64 timestamp_ns, __u32 cpu)
{
    struct cpu_sched_event event = {};

    event.event_type = event_type;
    event.timestamp_ns = timestamp_ns;
    event.tgid = 42;
    event.tid = 43;
    event.cpu = cpu;
    memcpy(event.comm, "worker", 7);
    cpu_bpu_correlator_on_cpu(correlator, &event);
}

static void send_bpu_source(struct cpu_bpu_correlator *correlator,
                            __u32 event_type, __u64 job_id,
                            __u64 timestamp_ns, __u32 tgid, __u32 tid)
{
    struct bpu_event event = {};

    event.event_type = event_type;
    event.timestamp_ns = timestamp_ns;
    event.job_id = job_id;
    event.tgid = tgid;
    event.tid = tid;
    event.cpu = 1;
    event.bpu_core = 0;
    event.valid_mask = BPU_VALID_JOB_ID;
    memcpy(event.comm, "worker", 7);
    cpu_bpu_correlator_on_bpu(correlator, &event);
}

static void send_bpu(struct cpu_bpu_correlator *correlator,
                     __u32 event_type, __u64 job_id, __u64 timestamp_ns)
{
    send_bpu_source(correlator, event_type, job_id, timestamp_ns, 42, 43);
}

int main(void)
{
    static struct cpu_bpu_correlator correlator;
    const __u64 expected_valid =
        CPU_BPU_VALID_CPU_WAKEUP |
        CPU_BPU_VALID_CPU_RUN |
        CPU_BPU_VALID_BPU_SUBMIT |
        CPU_BPU_VALID_BPU_START |
        CPU_BPU_VALID_BPU_DONE |
        CPU_BPU_VALID_CALLBACK_WAKEUP |
        CPU_BPU_VALID_CALLBACK_RUN |
        CPU_BPU_VALID_NEXT_SUBMIT |
        CPU_BPU_VALID_CPU_SCHED_DELAY |
        CPU_BPU_VALID_CPU_RUN_BEFORE_SUBMIT |
        CPU_BPU_VALID_BPU_WAIT |
        CPU_BPU_VALID_BPU_RUN |
        CPU_BPU_VALID_BPU_TOTAL |
        CPU_BPU_VALID_DONE_TO_CALLBACK_RUN |
        CPU_BPU_VALID_DONE_TO_NEXT_SUBMIT |
        CPU_BPU_VALID_SUBMIT_GAP;

    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);

    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 7, 1500);
    send_bpu(&correlator, BPU_EVENT_START, 7, 2000);
    send_bpu(&correlator, BPU_EVENT_DONE, 7, 5000);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 5200, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 5600, 1);

    assert(captured_count == 0);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 8, 7000);

    assert(captured_count == 1);
    assert(captured.window_id == 1);
    assert(captured.job_id == 7);
    assert(captured.tgid == 42);
    assert(captured.origin_tid == 43);
    assert((captured.valid_mask & expected_valid) == expected_valid);
    assert(captured.cpu_sched_delay_ns == 200);
    assert(captured.cpu_run_before_submit_ns == 300);
    assert(captured.bpu_wait_ns == 500);
    assert(captured.bpu_run_ns == 3000);
    assert(captured.bpu_total_ns == 3500);
    assert(captured.done_to_callback_run_ns == 600);
    assert(captured.done_to_next_submit_ns == 2000);
    assert(captured.submit_gap_ns == 5500);

    /* CPU and BPU ring buffers may be drained in different orders. */
    captured_count = 0;
    memset(&captured, 0, sizeof(captured));
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 5200, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 5600, 1);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 7, 1500);
    send_bpu(&correlator, BPU_EVENT_START, 7, 2000);
    send_bpu(&correlator, BPU_EVENT_DONE, 7, 5000);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 8, 7000);

    assert(captured_count == 1);
    assert(captured.cpu_sched_delay_ns == 200);
    assert(captured.cpu_run_before_submit_ns == 300);
    assert(captured.done_to_callback_run_ns == 600);
    assert(captured.done_to_next_submit_ns == 2000);

    /* A BPU next-submit may arrive before an older CPU callback record. */
    captured_count = 0;
    memset(&captured, 0, sizeof(captured));
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 30, 1500);
    send_bpu(&correlator, BPU_EVENT_START, 30, 2000);
    send_bpu(&correlator, BPU_EVENT_DONE, 30, 5000);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 31, 7000);
    assert(captured_count == 0);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 32, 8000);
    assert(captured_count == 0);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 5200, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 5600, 1);
    assert(captured_count == 1);
    assert(captured.job_id == 30);
    assert(captured.done_to_callback_run_ns == 600);
    assert(captured.done_to_next_submit_ns == 2000);
    /* Shutdown emits completed jobs even when no next submit arrived. */
    captured_count = 0;
    memset(&captured, 0, sizeof(captured));
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    cpu_bpu_correlator_set_window_id(&correlator, 3);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 11, 1000);
    send_bpu(&correlator, BPU_EVENT_START, 11, 1500);
    send_bpu(&correlator, BPU_EVENT_DONE, 11, 3000);
    assert(cpu_bpu_correlator_flush(&correlator, 4000, 1) == 1);
    assert(captured_count == 1);
    assert(captured.job_id == 11);
    assert(captured.window_id == 3);
    assert(captured.bpu_wait_ns == 500);
    assert(captured.bpu_run_ns == 1500);
    assert(captured.bpu_total_ns == 2000);
    assert((captured.valid_mask & CPU_BPU_VALID_NEXT_SUBMIT) == 0);
    assert(captured.quality_flags & CPU_BPU_QUALITY_FORCED_FLUSH);
    /* Missing and reversed stages keep unsupported durations invalid. */
    captured_count = 0;
    memset(&captured, 0, sizeof(captured));
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 50, 1000);
    send_bpu(&correlator, BPU_EVENT_DONE, 50, 3000);
    assert(cpu_bpu_correlator_flush(&correlator, 4000, 1) == 1);
    assert(captured.bpu_total_ns == 2000);
    assert(captured.valid_mask & CPU_BPU_VALID_BPU_TOTAL);
    assert((captured.valid_mask &
            (CPU_BPU_VALID_BPU_WAIT | CPU_BPU_VALID_BPU_RUN)) == 0);

    captured_count = 0;
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 51, 2000);
    send_bpu(&correlator, BPU_EVENT_START, 51, 3000);
    send_bpu(&correlator, BPU_EVENT_DONE, 51, 2500);
    assert(cpu_bpu_correlator_flush(&correlator, 4000, 1) == 1);
    assert((captured.valid_mask & CPU_BPU_VALID_BPU_RUN) == 0);
    {
        struct cpu_bpu_correlation_quality quality = {};

        cpu_bpu_correlator_get_quality(&correlator, &quality);
        assert(quality.reversed_timestamps > 0);
    }

    /* Switch-in on another CPU is counted between submit and next submit. */
    captured_count = 0;
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 60, 1500);
    send_bpu(&correlator, BPU_EVENT_START, 60, 2000);
    send_bpu(&correlator, BPU_EVENT_DONE, 60, 5000);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 5200, 2);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 5600, 2);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 61, 7000);
    assert(captured_count == 1);
    assert(captured.valid_mask & CPU_BPU_VALID_CPU_MIGRATIONS);
    assert(captured.cpu_migrations == 1);

    /* Fixed job capacity records pressure instead of growing memory. */
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    {
        __u32 index;
        struct cpu_bpu_correlation_quality quality = {};

        for (index = 0; index <= CPU_BPU_MAX_TRACKED_JOBS; index++)
            send_bpu(&correlator, BPU_EVENT_SUBMIT,
                     1000ULL + index, 10000ULL + index);
        cpu_bpu_correlator_get_quality(&correlator, &quality);
        assert(quality.job_capacity_evictions == 1);
        assert(quality.incomplete_job_drops == 1);
    }
    /* A reused TID must not inherit scheduling history from another TGID. */
    captured_count = 0;
    memset(&captured, 0, sizeof(captured));
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_bpu_source(&correlator, BPU_EVENT_SUBMIT, 40, 1500, 99, 43);
    send_bpu_source(&correlator, BPU_EVENT_START, 40, 2000, 99, 43);
    send_bpu_source(&correlator, BPU_EVENT_DONE, 40, 3000, 99, 43);
    assert(cpu_bpu_correlator_flush(&correlator, 4000, 1) == 1);
    assert(captured_count == 1);
    assert(captured.tgid == 99);
    assert((captured.valid_mask &
            (CPU_BPU_VALID_CPU_WAKEUP |
             CPU_BPU_VALID_CPU_RUN |
             CPU_BPU_VALID_CPU_SCHED_DELAY |
             CPU_BPU_VALID_CPU_RUN_BEFORE_SUBMIT)) == 0);
    /* Concurrent completions on one TID invalidate heuristic callbacks. */
    cpu_bpu_correlator_init(&correlator, capture_timeline, NULL);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 1000, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 1200, 1);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 20, 1500);
    send_bpu(&correlator, BPU_EVENT_SUBMIT, 21, 1600);
    send_bpu(&correlator, BPU_EVENT_START, 20, 2000);
    send_bpu(&correlator, BPU_EVENT_START, 21, 2100);
    send_bpu(&correlator, BPU_EVENT_DONE, 20, 4000);
    send_cpu(&correlator, CPU_SCHED_WAKEUP, 4200, 1);
    send_cpu(&correlator, CPU_SCHED_SWITCH_IN, 4300, 1);
    send_bpu(&correlator, BPU_EVENT_DONE, 21, 4100);
    {
        int found = 0;
        __u32 index;

        for (index = 0; index < CPU_BPU_MAX_TRACKED_JOBS; index++) {
            const struct cpu_bpu_job_state *job = &correlator.jobs[index];

            if (!job->completed ||
                (job->timeline.job_id != 20 &&
                 job->timeline.job_id != 21))
                continue;
            assert(job->timeline.quality_flags &
                   CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK);
            assert((job->timeline.valid_mask &
                    (CPU_BPU_VALID_CALLBACK_WAKEUP |
                     CPU_BPU_VALID_CALLBACK_RUN |
                     CPU_BPU_VALID_DONE_TO_CALLBACK_RUN)) == 0);
            found++;
        }
        assert(found == 2);
    }
    puts("cpu_bpu_correlator_test: PASS");
    return 0;
}
