#include "cpu_bpu_correlator.h"

#include <string.h>

enum slot_state {
    SLOT_EMPTY = 0,
    SLOT_USED = 1,
    SLOT_TOMBSTONE = 2,
};

enum thread_state_flags {
    THREAD_HAS_WAKEUP = 1U << 0,
    THREAD_HAS_RUN = 1U << 1,
    THREAD_HAS_CPU = 1U << 2,
};

static __u32 hash_thread(__u32 tgid, __u32 tid)
{
    __u64 key = ((__u64)tgid << 32) | tid;

    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    return (__u32)key;
}

static __u32 hash_job(__u64 job_id)
{
    job_id ^= job_id >> 33;
    job_id *= 0xff51afd7ed558ccdULL;
    job_id ^= job_id >> 33;
    return (__u32)job_id;
}

static __u32 find_thread_slot(const struct cpu_bpu_correlator *correlator,
                              __u32 tgid, __u32 tid, int for_insert)
{
    __u32 first_tombstone = CPU_BPU_INDEX_NONE;
    __u32 start = hash_thread(tgid, tid) % CPU_BPU_MAX_TRACKED_THREADS;
    __u32 offset;

    for (offset = 0; offset < CPU_BPU_MAX_TRACKED_THREADS; offset++) {
        __u32 index = (start + offset) % CPU_BPU_MAX_TRACKED_THREADS;
        const struct cpu_bpu_thread_state *thread =
            &correlator->threads[index];

        if (thread->slot_state == SLOT_EMPTY)
            return for_insert && first_tombstone != CPU_BPU_INDEX_NONE
                       ? first_tombstone
                       : (for_insert ? index : CPU_BPU_INDEX_NONE);
        if (thread->slot_state == SLOT_TOMBSTONE) {
            if (first_tombstone == CPU_BPU_INDEX_NONE)
                first_tombstone = index;
            continue;
        }
        if (thread->tgid == tgid && thread->tid == tid)
            return index;
    }

    return for_insert ? first_tombstone : CPU_BPU_INDEX_NONE;
}

static struct cpu_bpu_thread_state *get_thread(
    struct cpu_bpu_correlator *correlator, __u32 tgid, __u32 tid,
    int create)
{
    __u32 index;

    if (!tid)
        return NULL;

    index = find_thread_slot(correlator, tgid, tid, create);
    if (index == CPU_BPU_INDEX_NONE && create) {
        __u64 oldest_timestamp = ~0ULL;
        __u32 oldest = CPU_BPU_INDEX_NONE;
        __u32 candidate;

        for (candidate = 0; candidate < CPU_BPU_MAX_TRACKED_THREADS;
             candidate++) {
            struct cpu_bpu_thread_state *thread =
                &correlator->threads[candidate];

            if (thread->slot_state != SLOT_USED ||
                thread->completed_head != CPU_BPU_INDEX_NONE)
                continue;
            if (thread->last_event_ns <= oldest_timestamp) {
                oldest_timestamp = thread->last_event_ns;
                oldest = candidate;
            }
        }
        if (oldest == CPU_BPU_INDEX_NONE)
            return NULL;

        correlator->threads[oldest].slot_state = SLOT_TOMBSTONE;
        correlator->quality.thread_capacity_evictions++;
        index = find_thread_slot(correlator, tgid, tid, 1);
    }
    if (index == CPU_BPU_INDEX_NONE)
        return NULL;

    if (correlator->threads[index].slot_state != SLOT_USED) {
        memset(&correlator->threads[index], 0,
               sizeof(correlator->threads[index]));
        correlator->threads[index].slot_state = SLOT_USED;
        correlator->threads[index].tid = tid;
        correlator->threads[index].tgid = tgid;
        correlator->threads[index].completed_head = CPU_BPU_INDEX_NONE;
    }

    return &correlator->threads[index];
}

static __u32 find_job_slot(const struct cpu_bpu_correlator *correlator,
                           __u64 job_id, int for_insert)
{
    __u32 first_tombstone = CPU_BPU_INDEX_NONE;
    __u32 start = hash_job(job_id) % CPU_BPU_MAX_TRACKED_JOBS;
    __u32 offset;

    for (offset = 0; offset < CPU_BPU_MAX_TRACKED_JOBS; offset++) {
        __u32 index = (start + offset) % CPU_BPU_MAX_TRACKED_JOBS;
        const struct cpu_bpu_job_state *job = &correlator->jobs[index];

        if (job->slot_state == SLOT_EMPTY)
            return for_insert && first_tombstone != CPU_BPU_INDEX_NONE
                       ? first_tombstone
                       : (for_insert ? index : CPU_BPU_INDEX_NONE);
        if (job->slot_state == SLOT_TOMBSTONE) {
            if (first_tombstone == CPU_BPU_INDEX_NONE)
                first_tombstone = index;
            continue;
        }
        if (job->timeline.job_id == job_id)
            return index;
    }

    return for_insert ? first_tombstone : CPU_BPU_INDEX_NONE;
}

static void unlink_completed_job(struct cpu_bpu_correlator *correlator,
                                 __u32 job_index)
{
    struct cpu_bpu_job_state *job = &correlator->jobs[job_index];
    __u32 thread_index;
    __u32 *link;

    thread_index = find_thread_slot(correlator, job->timeline.tgid,
                                    job->timeline.origin_tid, 0);
    if (thread_index == CPU_BPU_INDEX_NONE)
        return;

    link = &correlator->threads[thread_index].completed_head;
    while (*link != CPU_BPU_INDEX_NONE) {
        struct cpu_bpu_job_state *linked_job;

        if (*link >= CPU_BPU_MAX_TRACKED_JOBS)
            break;
        linked_job = &correlator->jobs[*link];
        if (*link == job_index) {
            *link = linked_job->next_completed;
            return;
        }
        if (linked_job->slot_state != SLOT_USED)
            break;
        link = &linked_job->next_completed;
    }
}

static void remove_job(struct cpu_bpu_correlator *correlator,
                       __u32 job_index)
{
    struct cpu_bpu_job_state *job = &correlator->jobs[job_index];

    if (job->slot_state != SLOT_USED)
        return;
    if (job->completed)
        unlink_completed_job(correlator, job_index);
    memset(job, 0, sizeof(*job));
    job->slot_state = SLOT_TOMBSTONE;
}

static void record_duration(struct cpu_bpu_correlator *correlator,
                            struct cpu_bpu_timeline *timeline,
                            __u64 begin_bit, __u64 end_bit,
                            __u64 begin_ns, __u64 end_ns,
                            __u64 *duration_ns, __u64 duration_bit)
{
    if ((timeline->valid_mask & begin_bit) == 0 ||
        (timeline->valid_mask & end_bit) == 0)
        return;
    if (end_ns < begin_ns) {
        correlator->quality.reversed_timestamps++;
        return;
    }

    *duration_ns = end_ns - begin_ns;
    timeline->valid_mask |= duration_bit;
}

static int recent_history_covers(const struct cpu_bpu_thread_state *thread,
                                 __u64 begin_ns)
{
    __u32 oldest;

    if (thread->recent_count < CPU_BPU_RECENT_SCHED_POINTS)
        return 1;
    oldest = thread->recent_next % CPU_BPU_RECENT_SCHED_POINTS;
    return thread->recent[oldest].timestamp_ns <= begin_ns;
}

static int count_recent_migrations(
    const struct cpu_bpu_thread_state *thread,
    const struct cpu_bpu_timeline *timeline, __u64 end_ns,
    __u32 *migration_count)
{
    __u32 count = 0;
    __u32 previous_cpu = timeline->submit_cpu;
    __u32 oldest;
    __u32 offset;

    if ((timeline->valid_mask & CPU_BPU_VALID_BPU_SUBMIT) == 0 ||
        (timeline->valid_mask & CPU_BPU_VALID_SUBMIT_CPU) == 0 ||
        !recent_history_covers(thread, timeline->bpu_submit_ts))
        return 0;

    oldest = (thread->recent_next + CPU_BPU_RECENT_SCHED_POINTS -
              thread->recent_count) % CPU_BPU_RECENT_SCHED_POINTS;
    for (offset = 0; offset < thread->recent_count; offset++) {
        const struct cpu_bpu_recent_sched_point *point =
            &thread->recent[(oldest + offset) %
                            CPU_BPU_RECENT_SCHED_POINTS];

        if (point->event_type != CPU_SCHED_SWITCH_IN ||
            point->timestamp_ns <= timeline->bpu_submit_ts ||
            point->timestamp_ns > end_ns)
            continue;
        if (point->cpu != previous_cpu)
            count++;
        previous_cpu = point->cpu;
    }

    *migration_count = count;
    return 1;
}

static void derive_timeline(struct cpu_bpu_correlator *correlator,
                            struct cpu_bpu_timeline *timeline)
{
    __u32 thread_index;
    __u64 migration_end;

    record_duration(correlator, timeline,
                    CPU_BPU_VALID_CPU_WAKEUP, CPU_BPU_VALID_CPU_RUN,
                    timeline->cpu_wakeup_ts, timeline->cpu_run_ts,
                    &timeline->cpu_sched_delay_ns,
                    CPU_BPU_VALID_CPU_SCHED_DELAY);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_CPU_RUN, CPU_BPU_VALID_BPU_SUBMIT,
                    timeline->cpu_run_ts, timeline->bpu_submit_ts,
                    &timeline->cpu_run_before_submit_ns,
                    CPU_BPU_VALID_CPU_RUN_BEFORE_SUBMIT);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_SUBMIT, CPU_BPU_VALID_BPU_START,
                    timeline->bpu_submit_ts, timeline->bpu_start_ts,
                    &timeline->bpu_wait_ns, CPU_BPU_VALID_BPU_WAIT);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_START, CPU_BPU_VALID_BPU_DONE,
                    timeline->bpu_start_ts, timeline->bpu_done_ts,
                    &timeline->bpu_run_ns, CPU_BPU_VALID_BPU_RUN);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_SUBMIT, CPU_BPU_VALID_BPU_DONE,
                    timeline->bpu_submit_ts, timeline->bpu_done_ts,
                    &timeline->bpu_total_ns, CPU_BPU_VALID_BPU_TOTAL);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_DONE, CPU_BPU_VALID_CALLBACK_RUN,
                    timeline->bpu_done_ts, timeline->callback_run_ts,
                    &timeline->done_to_callback_run_ns,
                    CPU_BPU_VALID_DONE_TO_CALLBACK_RUN);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_DONE, CPU_BPU_VALID_NEXT_SUBMIT,
                    timeline->bpu_done_ts, timeline->next_submit_ts,
                    &timeline->done_to_next_submit_ns,
                    CPU_BPU_VALID_DONE_TO_NEXT_SUBMIT);
    record_duration(correlator, timeline,
                    CPU_BPU_VALID_BPU_SUBMIT, CPU_BPU_VALID_NEXT_SUBMIT,
                    timeline->bpu_submit_ts, timeline->next_submit_ts,
                    &timeline->submit_gap_ns, CPU_BPU_VALID_SUBMIT_GAP);

    thread_index = find_thread_slot(correlator, timeline->tgid,
                                    timeline->origin_tid, 0);
    if (thread_index == CPU_BPU_INDEX_NONE)
        return;
    if (timeline->valid_mask & CPU_BPU_VALID_NEXT_SUBMIT)
        migration_end = timeline->next_submit_ts;
    else if (timeline->valid_mask & CPU_BPU_VALID_CALLBACK_RUN)
        migration_end = timeline->callback_run_ts;
    else if (timeline->valid_mask & CPU_BPU_VALID_BPU_DONE)
        migration_end = timeline->bpu_done_ts;
    else
        return;

    if (count_recent_migrations(&correlator->threads[thread_index], timeline,
                                migration_end,
                                &timeline->cpu_migrations))
        timeline->valid_mask |= CPU_BPU_VALID_CPU_MIGRATIONS;
}

static void emit_job(struct cpu_bpu_correlator *correlator,
                     __u32 job_index)
{
    struct cpu_bpu_job_state *job = &correlator->jobs[job_index];

    if (job->slot_state != SLOT_USED || !job->completed)
        return;

    derive_timeline(correlator, &job->timeline);
    if (!job->timeline.timeline_id)
        job->timeline.timeline_id = correlator->next_timeline_id++;
    if (correlator->on_timeline)
        correlator->on_timeline(correlator->timeline_ctx,
                                &job->timeline);
    correlator->quality.timelines_emitted++;
    remove_job(correlator, job_index);
}

static int evict_job_for_capacity(struct cpu_bpu_correlator *correlator)
{
    __u64 oldest_completed_ts = ~0ULL;
    __u64 oldest_any_ts = ~0ULL;
    __u32 oldest_completed = CPU_BPU_INDEX_NONE;
    __u32 oldest_any = CPU_BPU_INDEX_NONE;
    __u32 index;

    for (index = 0; index < CPU_BPU_MAX_TRACKED_JOBS; index++) {
        struct cpu_bpu_job_state *job = &correlator->jobs[index];

        if (job->slot_state != SLOT_USED)
            continue;
        if (job->last_update_ns <= oldest_any_ts) {
            oldest_any_ts = job->last_update_ns;
            oldest_any = index;
        }
        if (job->completed && job->last_update_ns <= oldest_completed_ts) {
            oldest_completed_ts = job->last_update_ns;
            oldest_completed = index;
        }
    }

    correlator->quality.job_capacity_evictions++;
    if (oldest_completed != CPU_BPU_INDEX_NONE) {
        correlator->jobs[oldest_completed].timeline.quality_flags |=
            CPU_BPU_QUALITY_CAPACITY_EVICTION;
        emit_job(correlator, oldest_completed);
        return 1;
    }
    if (oldest_any != CPU_BPU_INDEX_NONE) {
        correlator->quality.incomplete_job_drops++;
        remove_job(correlator, oldest_any);
        return 1;
    }
    return 0;
}

static __u32 allocate_job(struct cpu_bpu_correlator *correlator,
                          __u64 job_id)
{
    __u32 index = find_job_slot(correlator, job_id, 1);

    if (index == CPU_BPU_INDEX_NONE) {
        if (!evict_job_for_capacity(correlator))
            return CPU_BPU_INDEX_NONE;
        index = find_job_slot(correlator, job_id, 1);
    }
    if (index == CPU_BPU_INDEX_NONE)
        return CPU_BPU_INDEX_NONE;

    memset(&correlator->jobs[index], 0,
           sizeof(correlator->jobs[index]));
    correlator->jobs[index].slot_state = SLOT_USED;
    correlator->jobs[index].next_completed = CPU_BPU_INDEX_NONE;
    correlator->jobs[index].timeline.job_id = job_id;
    correlator->jobs[index].timeline.window_id =
        correlator->current_window_id;
    correlator->jobs[index].timeline.bpu_core = BPU_CORE_UNKNOWN;
    return index;
}

static void record_recent_point(struct cpu_bpu_thread_state *thread,
                                const struct cpu_sched_event *event)
{
    struct cpu_bpu_recent_sched_point *point;

    if (event->event_type != CPU_SCHED_WAKEUP &&
        event->event_type != CPU_SCHED_SWITCH_IN)
        return;

    point = &thread->recent[thread->recent_next];
    point->timestamp_ns = event->timestamp_ns;
    point->event_type = event->event_type;
    point->cpu = event->cpu;
    thread->recent_next = (thread->recent_next + 1) %
                          CPU_BPU_RECENT_SCHED_POINTS;
    if (thread->recent_count < CPU_BPU_RECENT_SCHED_POINTS)
        thread->recent_count++;
}

static int find_recent_point(const struct cpu_bpu_thread_state *thread,
                             __u32 event_type, __u64 lower_bound,
                             __u64 upper_bound, int earliest,
                             struct cpu_bpu_recent_sched_point *result)
{
    int found = 0;
    __u32 offset;

    for (offset = 0; offset < thread->recent_count; offset++) {
        const struct cpu_bpu_recent_sched_point *point =
            &thread->recent[offset];

        if (point->event_type != event_type ||
            point->timestamp_ns < lower_bound ||
            point->timestamp_ns > upper_bound)
            continue;
        if (!found ||
            (earliest && point->timestamp_ns < result->timestamp_ns) ||
            (!earliest && point->timestamp_ns > result->timestamp_ns)) {
            *result = *point;
            found = 1;
        }
    }
    return found;
}

static void snapshot_pre_submit(struct cpu_bpu_thread_state *thread,
                                struct cpu_bpu_timeline *timeline)
{
    struct cpu_bpu_recent_sched_point run;
    struct cpu_bpu_recent_sched_point wakeup;

    if (find_recent_point(thread, CPU_SCHED_SWITCH_IN, 0,
                          timeline->bpu_submit_ts, 0, &run)) {
        timeline->cpu_run_ts = run.timestamp_ns;
        timeline->valid_mask |= CPU_BPU_VALID_CPU_RUN;
        if (find_recent_point(thread, CPU_SCHED_WAKEUP, 0,
                              run.timestamp_ns, 0, &wakeup)) {
            timeline->cpu_wakeup_ts = wakeup.timestamp_ns;
            timeline->valid_mask |= CPU_BPU_VALID_CPU_WAKEUP;
        }
        return;
    }

    if ((thread->state_flags & THREAD_HAS_RUN) &&
        thread->last_run_ns <= timeline->bpu_submit_ts) {
        timeline->cpu_run_ts = thread->last_run_ns;
        timeline->valid_mask |= CPU_BPU_VALID_CPU_RUN;
    }
    if ((thread->state_flags & THREAD_HAS_WAKEUP) &&
        thread->last_wakeup_ns <= timeline->bpu_submit_ts) {
        timeline->cpu_wakeup_ts = thread->last_wakeup_ns;
        timeline->valid_mask |= CPU_BPU_VALID_CPU_WAKEUP;
    }
}

static void set_callback_event(struct cpu_bpu_job_state *job,
                               const struct cpu_sched_event *event)
{
    struct cpu_bpu_timeline *timeline = &job->timeline;

    timeline->quality_flags |= CPU_BPU_QUALITY_CALLBACK_BY_SOURCE_TID;
    if (event->event_type == CPU_SCHED_WAKEUP) {
        timeline->callback_wakeup_ts = event->timestamp_ns;
        timeline->valid_mask |= CPU_BPU_VALID_CALLBACK_WAKEUP;
    } else if (event->event_type == CPU_SCHED_SWITCH_IN) {
        timeline->callback_run_ts = event->timestamp_ns;
        timeline->callback_cpu = event->cpu;
        timeline->valid_mask |= CPU_BPU_VALID_CALLBACK_RUN |
                                CPU_BPU_VALID_CALLBACK_CPU;
    }
}

static void clear_callback_attribution(struct cpu_bpu_timeline *timeline)
{
    timeline->callback_wakeup_ts = 0;
    timeline->callback_run_ts = 0;
    timeline->callback_cpu = 0;
    timeline->done_to_callback_run_ns = 0;
    timeline->valid_mask &= ~(CPU_BPU_VALID_CALLBACK_WAKEUP |
                              CPU_BPU_VALID_CALLBACK_RUN |
                              CPU_BPU_VALID_CALLBACK_CPU |
                              CPU_BPU_VALID_DONE_TO_CALLBACK_RUN);
}
static void assign_callback_from_history(
    struct cpu_bpu_job_state *job,
    const struct cpu_bpu_thread_state *thread)
{
    struct cpu_bpu_recent_sched_point wakeup;
    struct cpu_bpu_recent_sched_point run;
    struct cpu_sched_event event = {};
    __u64 run_lower_bound = job->timeline.bpu_done_ts;

    if (find_recent_point(thread, CPU_SCHED_WAKEUP,
                          job->timeline.bpu_done_ts, ~0ULL, 1, &wakeup)) {
        event.event_type = CPU_SCHED_WAKEUP;
        event.timestamp_ns = wakeup.timestamp_ns;
        event.cpu = wakeup.cpu;
        set_callback_event(job, &event);
        run_lower_bound = wakeup.timestamp_ns;
    }
    if (find_recent_point(thread, CPU_SCHED_SWITCH_IN,
                          run_lower_bound, ~0ULL, 1, &run)) {
        event.event_type = CPU_SCHED_SWITCH_IN;
        event.timestamp_ns = run.timestamp_ns;
        event.cpu = run.cpu;
        set_callback_event(job, &event);
    }
}

static void mark_ambiguous_candidates(
    struct cpu_bpu_correlator *correlator,
    const struct cpu_bpu_thread_state *thread,
    const struct cpu_sched_event *event)
{
    __u32 index = thread->completed_head;

    while (index != CPU_BPU_INDEX_NONE) {
        struct cpu_bpu_job_state *job = &correlator->jobs[index];

        if (job->slot_state != SLOT_USED)
            break;
        if (job->timeline.bpu_done_ts <= event->timestamp_ns) {
            job->timeline.quality_flags |=
                CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK;
            clear_callback_attribution(&job->timeline);
        }
        index = job->next_completed;
    }
    correlator->quality.ambiguous_callbacks++;
}

static void assign_callback_event(struct cpu_bpu_correlator *correlator,
                                  struct cpu_bpu_thread_state *thread,
                                  const struct cpu_sched_event *event)
{
    __u32 candidate = CPU_BPU_INDEX_NONE;
    __u32 candidate_count = 0;
    __u32 index = thread->completed_head;

    while (index != CPU_BPU_INDEX_NONE) {
        struct cpu_bpu_job_state *job = &correlator->jobs[index];
        struct cpu_bpu_timeline *timeline;
        int needs_event;

        if (job->slot_state != SLOT_USED)
            break;
        timeline = &job->timeline;
        needs_event = event->event_type == CPU_SCHED_WAKEUP
                          ? !(timeline->valid_mask &
                              CPU_BPU_VALID_CALLBACK_WAKEUP)
                          : !(timeline->valid_mask &
                              CPU_BPU_VALID_CALLBACK_RUN);
        if (needs_event && timeline->bpu_done_ts <= event->timestamp_ns &&
            (event->event_type != CPU_SCHED_SWITCH_IN ||
             !(timeline->valid_mask & CPU_BPU_VALID_CALLBACK_WAKEUP) ||
             timeline->callback_wakeup_ts <= event->timestamp_ns)) {
            candidate = index;
            candidate_count++;
        }
        index = job->next_completed;
    }

    if (candidate_count == 1) {
        struct cpu_bpu_job_state *job = &correlator->jobs[candidate];

        set_callback_event(job, event);
        if (event->event_type == CPU_SCHED_SWITCH_IN &&
            (job->timeline.valid_mask & CPU_BPU_VALID_NEXT_SUBMIT))
            emit_job(correlator, candidate);
    } else if (candidate_count > 1) {
        mark_ambiguous_candidates(correlator, thread, event);
    }
}

static void append_completed_job(struct cpu_bpu_correlator *correlator,
                                 struct cpu_bpu_thread_state *thread,
                                 __u32 job_index)
{
    struct cpu_bpu_job_state *job = &correlator->jobs[job_index];

    if (thread->completed_head == CPU_BPU_INDEX_NONE) {
        assign_callback_from_history(job, thread);
    } else {
        __u32 existing = thread->completed_head;

        correlator->quality.ambiguous_callbacks++;
        job->timeline.quality_flags |= CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK;
        clear_callback_attribution(&job->timeline);
        while (existing != CPU_BPU_INDEX_NONE) {
            struct cpu_bpu_job_state *existing_job =
                &correlator->jobs[existing];

            if (existing_job->slot_state != SLOT_USED)
                break;
            existing_job->timeline.quality_flags |=
                CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK;
            clear_callback_attribution(&existing_job->timeline);
            existing = existing_job->next_completed;
        }
    }

    job->next_completed = thread->completed_head;
    thread->completed_head = job_index;
    job->completed = 1;
}

static void finalize_completed_before_submit(
    struct cpu_bpu_correlator *correlator,
    struct cpu_bpu_thread_state *thread, __u64 submit_ns)
{
    __u32 index = thread->completed_head;

    while (index != CPU_BPU_INDEX_NONE) {
        struct cpu_bpu_job_state *job = &correlator->jobs[index];
        __u32 next;

        if (job->slot_state != SLOT_USED)
            break;
        next = job->next_completed;
        if (submit_ns >= job->timeline.bpu_done_ts) {
            if (!(job->timeline.valid_mask & CPU_BPU_VALID_NEXT_SUBMIT)) {
                job->timeline.next_submit_ts = submit_ns;
                job->timeline.valid_mask |= CPU_BPU_VALID_NEXT_SUBMIT;
            }
            if ((job->timeline.valid_mask & CPU_BPU_VALID_CALLBACK_RUN) ||
                (job->timeline.quality_flags &
                 CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK))
                emit_job(correlator, index);
        } else {
            correlator->quality.reversed_timestamps++;
        }
        index = next;
    }
}

static void populate_job_identity(struct cpu_bpu_job_state *job,
                                  const struct bpu_event *event)
{
    if (!job->timeline.tgid)
        job->timeline.tgid = event->tgid;
    if (!job->timeline.origin_tid)
        job->timeline.origin_tid = event->tid;
    if (job->timeline.comm[0] == '\0')
        memcpy(job->timeline.comm, event->comm, TASK_COMM_LEN);
    if (event->valid_mask & BPU_VALID_FALLBACK_JOB_ID)
        job->timeline.quality_flags |= CPU_BPU_QUALITY_FALLBACK_JOB_ID;
    if (event->valid_mask & BPU_VALID_CORE) {
        job->timeline.bpu_core = event->bpu_core;
        job->timeline.valid_mask |= CPU_BPU_VALID_BPU_CORE;
    }
}

static struct cpu_bpu_job_state *create_partial_job(
    struct cpu_bpu_correlator *correlator, const struct bpu_event *event,
    __u32 *job_index)
{
    *job_index = allocate_job(correlator, event->job_id);
    if (*job_index == CPU_BPU_INDEX_NONE) {
        correlator->quality.incomplete_job_drops++;
        return NULL;
    }
    populate_job_identity(&correlator->jobs[*job_index], event);
    correlator->quality.unmatched_bpu_events++;
    return &correlator->jobs[*job_index];
}

static void handle_bpu_submit(struct cpu_bpu_correlator *correlator,
                              const struct bpu_event *event)
{
    struct cpu_bpu_thread_state *thread;
    struct cpu_bpu_job_state *job;
    __u32 existing;
    __u32 index;

    thread = get_thread(correlator, event->tgid, event->tid, 1);
    if (thread)
        finalize_completed_before_submit(correlator, thread,
                                         event->timestamp_ns);

    existing = find_job_slot(correlator, event->job_id, 0);
    if (existing != CPU_BPU_INDEX_NONE) {
        correlator->quality.duplicate_job_ids++;
        if (correlator->jobs[existing].completed) {
            correlator->jobs[existing].timeline.quality_flags |=
                CPU_BPU_QUALITY_FORCED_FLUSH;
            correlator->quality.forced_flushes++;
            emit_job(correlator, existing);
        } else {
            correlator->quality.incomplete_job_drops++;
            remove_job(correlator, existing);
        }
    }

    index = allocate_job(correlator, event->job_id);
    if (index == CPU_BPU_INDEX_NONE) {
        correlator->quality.incomplete_job_drops++;
        return;
    }
    job = &correlator->jobs[index];
    populate_job_identity(job, event);
    job->timeline.bpu_submit_ts = event->timestamp_ns;
    job->timeline.submit_cpu = event->cpu;
    job->timeline.valid_mask |= CPU_BPU_VALID_BPU_SUBMIT |
                                CPU_BPU_VALID_SUBMIT_CPU;
    job->last_update_ns = event->timestamp_ns;

    if (thread) {
        snapshot_pre_submit(thread, &job->timeline);
        thread->last_event_ns = event->timestamp_ns;
        if (thread->comm[0] == '\0')
            memcpy(thread->comm, event->comm, TASK_COMM_LEN);
    }
}

static void handle_bpu_start(struct cpu_bpu_correlator *correlator,
                             const struct bpu_event *event)
{
    __u32 index = find_job_slot(correlator, event->job_id, 0);
    struct cpu_bpu_job_state *job;

    if (index == CPU_BPU_INDEX_NONE) {
        job = create_partial_job(correlator, event, &index);
        if (!job)
            return;
        if (event->submit_ns) {
            job->timeline.bpu_submit_ts = event->submit_ns;
            job->timeline.valid_mask |= CPU_BPU_VALID_BPU_SUBMIT;
        }
    } else {
        job = &correlator->jobs[index];
        populate_job_identity(job, event);
    }

    job->timeline.bpu_start_ts = event->timestamp_ns;
    job->timeline.valid_mask |= CPU_BPU_VALID_BPU_START;
    job->last_update_ns = event->timestamp_ns;
}

static void handle_bpu_done(struct cpu_bpu_correlator *correlator,
                            const struct bpu_event *event)
{
    __u32 index = find_job_slot(correlator, event->job_id, 0);
    struct cpu_bpu_thread_state *thread;
    struct cpu_bpu_job_state *job;

    if (index == CPU_BPU_INDEX_NONE) {
        job = create_partial_job(correlator, event, &index);
        if (!job)
            return;
        if (event->submit_ns) {
            job->timeline.bpu_submit_ts = event->submit_ns;
            job->timeline.valid_mask |= CPU_BPU_VALID_BPU_SUBMIT;
        }
        if (event->start_ns) {
            job->timeline.bpu_start_ts = event->start_ns;
            job->timeline.valid_mask |= CPU_BPU_VALID_BPU_START;
        }
    } else {
        job = &correlator->jobs[index];
        populate_job_identity(job, event);
    }
    if (job->completed) {
        correlator->quality.unmatched_bpu_events++;
        return;
    }

    job->timeline.bpu_done_ts = event->timestamp_ns;
    job->timeline.valid_mask |= CPU_BPU_VALID_BPU_DONE;
    job->last_update_ns = event->timestamp_ns;
    thread = get_thread(correlator, job->timeline.tgid,
                        job->timeline.origin_tid, 1);
    if (!thread) {
        correlator->quality.incomplete_job_drops++;
        remove_job(correlator, index);
        return;
    }
    append_completed_job(correlator, thread, index);
}

void cpu_bpu_correlator_init(struct cpu_bpu_correlator *correlator,
                             cpu_bpu_timeline_callback timeline_cb,
                             void *timeline_ctx)
{
    if (!correlator)
        return;
    memset(correlator, 0, sizeof(*correlator));
    correlator->on_timeline = timeline_cb;
    correlator->timeline_ctx = timeline_ctx;
    correlator->next_timeline_id = 1;
    correlator->current_window_id = 1;
}

void cpu_bpu_correlator_set_window_id(
    struct cpu_bpu_correlator *correlator, __u64 window_id)
{
    if (correlator && window_id)
        correlator->current_window_id = window_id;
}

void cpu_bpu_correlator_on_cpu(struct cpu_bpu_correlator *correlator,
                               const struct cpu_sched_event *event)
{
    struct cpu_bpu_thread_state *thread;

    if (!correlator || !event || !event->tid)
        return;
    correlator->quality.cpu_events++;
    thread = get_thread(correlator, event->tgid, event->tid, 1);
    if (!thread)
        return;

    if (event->event_type == CPU_SCHED_WAKEUP) {
        thread->last_wakeup_ns = event->timestamp_ns;
        thread->state_flags |= THREAD_HAS_WAKEUP;
        assign_callback_event(correlator, thread, event);
    } else if (event->event_type == CPU_SCHED_SWITCH_IN) {
        if ((thread->state_flags & THREAD_HAS_CPU) &&
            thread->last_cpu != event->cpu)
            thread->migrations++;
        thread->last_cpu = event->cpu;
        thread->last_run_ns = event->timestamp_ns;
        thread->state_flags |= THREAD_HAS_RUN | THREAD_HAS_CPU;
        assign_callback_event(correlator, thread, event);
    }

    record_recent_point(thread, event);
    if (event->timestamp_ns > thread->last_event_ns)
        thread->last_event_ns = event->timestamp_ns;
    memcpy(thread->comm, event->comm, TASK_COMM_LEN);
}

void cpu_bpu_correlator_on_bpu(struct cpu_bpu_correlator *correlator,
                               const struct bpu_event *event)
{
    if (!correlator || !event)
        return;
    correlator->quality.bpu_events++;

    if (event->event_type == BPU_EVENT_SUBMIT)
        handle_bpu_submit(correlator, event);
    else if (event->event_type == BPU_EVENT_START)
        handle_bpu_start(correlator, event);
    else if (event->event_type == BPU_EVENT_DONE)
        handle_bpu_done(correlator, event);
}

size_t cpu_bpu_correlator_flush(struct cpu_bpu_correlator *correlator,
                                __u64 now_ns, int force)
{
    size_t emitted = 0;
    __u32 index;

    if (!correlator)
        return 0;

    for (index = 0; index < CPU_BPU_MAX_TRACKED_JOBS; index++) {
        struct cpu_bpu_job_state *job = &correlator->jobs[index];
        int stale;

        if (job->slot_state != SLOT_USED || !job->completed)
            continue;
        stale = now_ns >= job->last_update_ns &&
                now_ns - job->last_update_ns >=
                    CPU_BPU_COMPLETED_RETENTION_NS;
        if (!force && !stale)
            continue;

        if (force) {
            job->timeline.quality_flags |= CPU_BPU_QUALITY_FORCED_FLUSH;
            correlator->quality.forced_flushes++;
        } else {
            job->timeline.quality_flags |= CPU_BPU_QUALITY_STALE_FLUSH;
            correlator->quality.stale_flushes++;
        }
        emit_job(correlator, index);
        emitted++;
    }
    return emitted;
}

void cpu_bpu_correlator_get_quality(
    const struct cpu_bpu_correlator *correlator,
    struct cpu_bpu_correlation_quality *quality)
{
    if (!quality)
        return;
    if (!correlator) {
        memset(quality, 0, sizeof(*quality));
        return;
    }
    *quality = correlator->quality;
}
