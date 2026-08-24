#include "cpu_bpu_trace_loader.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int handle_cpu_sched_event(void *ctx, void *data, size_t size)
{
    struct cpu_bpu_trace_collector *collector = ctx;

    if (!collector || size < sizeof(struct cpu_sched_event))
        return 0;
    if (collector->on_event)
        collector->on_event(collector->event_ctx,
                            (const struct cpu_sched_event *)data);
    return 0;
}

static void reset_fds(struct cpu_bpu_trace_collector *collector)
{
    collector->monitored_threads_fd = -1;
    collector->cpu_sched_quality_fd = -1;
    collector->cpu_sched_events_fd = -1;
}

static void release_resources(struct cpu_bpu_trace_collector *collector)
{
    if (collector->wakeup_link) {
        bpf_link__destroy(collector->wakeup_link);
        collector->wakeup_link = NULL;
    }
    if (collector->switch_link) {
        bpf_link__destroy(collector->switch_link);
        collector->switch_link = NULL;
    }
    if (collector->events_rb) {
        ring_buffer__free(collector->events_rb);
        collector->events_rb = NULL;
    }
    if (collector->obj) {
        bpf_object__close(collector->obj);
        collector->obj = NULL;
    }
    collector->active = 0;
    reset_fds(collector);
}

static int attach_tracepoint(struct cpu_bpu_trace_collector *collector,
                             const char *program_name,
                             const char *tracepoint_name,
                             struct bpf_link **link)
{
    struct bpf_program *program;
    struct bpf_link *new_link;
    long error;

    program = bpf_object__find_program_by_name(collector->obj,
                                                program_name);
    if (!program)
        return -ENOENT;
    new_link = bpf_program__attach_tracepoint(program, "sched",
                                               tracepoint_name);
    error = libbpf_get_error(new_link);
    if (error)
        return (int)error;
    *link = new_link;
    return 0;
}

static int resolve_maps(struct cpu_bpu_trace_collector *collector)
{
    collector->monitored_threads_fd =
        bpf_object__find_map_fd_by_name(collector->obj,
                                        "monitored_threads");
    collector->cpu_sched_quality_fd =
        bpf_object__find_map_fd_by_name(collector->obj,
                                        "cpu_sched_quality");
    collector->cpu_sched_events_fd =
        bpf_object__find_map_fd_by_name(collector->obj,
                                        "cpu_sched_events");

    if (collector->monitored_threads_fd < 0 ||
        collector->cpu_sched_quality_fd < 0 ||
        collector->cpu_sched_events_fd < 0)
        return -ENOENT;
    return 0;
}

int cpu_bpu_trace_collector_init(
    struct cpu_bpu_trace_collector *collector, const char *bpf_obj_path,
    cpu_sched_event_callback event_cb, void *event_ctx)
{
    long error;
    int result;

    if (!collector || !bpf_obj_path)
        return -EINVAL;

    memset(collector, 0, sizeof(*collector));
    reset_fds(collector);
    collector->on_event = event_cb;
    collector->event_ctx = event_ctx;

    collector->obj = bpf_object__open_file(bpf_obj_path, NULL);
    error = libbpf_get_error(collector->obj);
    if (error) {
        collector->obj = NULL;
        return (int)error;
    }
    result = bpf_object__load(collector->obj);
    if (result < 0)
        goto error;
    result = resolve_maps(collector);
    if (result < 0)
        goto error;

    collector->events_rb = ring_buffer__new(
        collector->cpu_sched_events_fd, handle_cpu_sched_event,
        collector, NULL);
    if (!collector->events_rb) {
        result = -ENOMEM;
        goto error;
    }

    result = attach_tracepoint(collector, "trace_cpu_bpu_wakeup",
                               "sched_wakeup", &collector->wakeup_link);
    if (result < 0)
        goto error;
    result = attach_tracepoint(collector, "trace_cpu_bpu_switch",
                               "sched_switch", &collector->switch_link);
    if (result < 0)
        goto error;

    collector->active = 1;
    printf("[cpu_bpu] scheduler collector ready\n");
    return 0;

error:
    release_resources(collector);
    return result;
}

static int read_tgid(__u32 pid, __u32 *tgid)
{
    char path[128];
    char line[256];
    FILE *stream;
    int length;
    int saved_errno;

    length = snprintf(path, sizeof(path), "/proc/%u/status", pid);
    if (length < 0 || (size_t)length >= sizeof(path))
        return -ENAMETOOLONG;
    stream = fopen(path, "r");
    if (!stream)
        return -errno;

    while (fgets(line, sizeof(line), stream)) {
        unsigned int value;

        if (sscanf(line, "Tgid:%u", &value) == 1 && value > 0) {
            *tgid = (__u32)value;
            fclose(stream);
            return 0;
        }
    }
    saved_errno = ferror(stream) && errno ? errno : ENOENT;
    fclose(stream);
    return -saved_errno;
}

static int register_thread(struct cpu_bpu_trace_collector *collector,
                           __u32 tgid, __u32 tid)
{
    if (bpf_map_update_elem(collector->monitored_threads_fd,
                            &tid, &tgid, BPF_ANY) < 0)
        return -errno;
    return 0;
}

int cpu_bpu_trace_collector_add_pid_recursive(
    struct cpu_bpu_trace_collector *collector, __u32 pid)
{
    char task_path[128];
    struct dirent *entry;
    DIR *directory;
    __u32 tgid = pid;
    int first_error = 0;
    int registered = 0;

    if (!collector || !pid)
        return -EINVAL;
    if (!collector->active)
        return -ENODEV;

    {
        int result = read_tgid(pid, &tgid);

        if (result < 0) {
            fprintf(stderr, "[cpu_bpu] cannot resolve tgid for pid=%u: %s\n",
                    pid, strerror(-result));
            return result;
        }
    }
    {
        int result = register_thread(collector, tgid, tgid);

        if (result == 0)
            registered++;
        else
            first_error = result;
    }

    snprintf(task_path, sizeof(task_path), "/proc/%u/task", tgid);
    directory = opendir(task_path);
    if (directory) {
        while ((entry = readdir(directory)) != NULL) {
            char *end;
            unsigned long tid;
            int result;

            if (entry->d_name[0] == '.')
                continue;
            errno = 0;
            tid = strtoul(entry->d_name, &end, 10);
            if (errno || *end != '\0' || !tid || tid > 0xffffffffUL)
                continue;
            if ((__u32)tid == tgid)
                continue;
            result = register_thread(collector, tgid, (__u32)tid);
            if (result < 0 && first_error == 0)
                first_error = result;
            if (result == 0)
                registered++;
        }
        closedir(directory);
    } else {
        int task_error = -errno;

        if (pid != tgid) {
            int result = register_thread(collector, tgid, pid);

            if (result < 0 && first_error == 0)
                first_error = result;
            if (result == 0)
                registered++;
        }
        if (first_error == 0)
            first_error = task_error;
        fprintf(stderr, "[cpu_bpu] cannot enumerate /proc/%u/task: %s\n",
                tgid, strerror(-task_error));
    }

    printf("[cpu_bpu] registered tgid=%u threads=%d\n", tgid,
           registered);
    if (first_error < 0)
        fprintf(stderr,
                "[cpu_bpu] thread registration incomplete for tgid=%u: %s\n",
                tgid, strerror(-first_error));
    return first_error;
}

int cpu_bpu_trace_collector_poll(
    struct cpu_bpu_trace_collector *collector, int timeout_ms)
{
    if (!collector)
        return -EINVAL;
    if (!collector->events_rb)
        return -ENODEV;
    return ring_buffer__poll(collector->events_rb, timeout_ms);
}

int cpu_bpu_trace_collector_get_quality(
    struct cpu_bpu_trace_collector *collector,
    struct cpu_sched_quality *quality)
{
    __u32 key = 0;

    if (!collector || !quality)
        return -EINVAL;
    if (!collector->active)
        return -ENODEV;
    if (bpf_map_lookup_elem(collector->cpu_sched_quality_fd,
                            &key, quality) < 0) {
        memset(quality, 0, sizeof(*quality));
        return -errno;
    }
    return 0;
}

void cpu_bpu_trace_collector_destroy(
    struct cpu_bpu_trace_collector *collector)
{
    if (!collector)
        return;
    release_resources(collector);
}
