#include "bpu_trace_loader.h"

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bpu_sysfs.h"

#define DEFAULT_BPU_SYSFS_ROOT "/sys/devices/system/bpu"
#define DEFAULT_BPU_SUBMIT_SYMBOL "bpu_fc_submit"
#define DEFAULT_BPU_START_SYMBOL "bpu_fc_start"
#define DEFAULT_BPU_DONE_SYMBOL "bpu_fc_done"

static int handle_bpu_event(void *ctx, void *data, size_t size)
{
    struct bpu_trace_collector *collector = ctx;

    if (!collector || size < sizeof(struct bpu_event))
        return 0;
    if (collector->on_event)
        collector->on_event(collector->event_ctx,
                            (const struct bpu_event *)data);
    return 0;
}

static void reset_bpf_fds(struct bpu_trace_collector *collector)
{
    collector->monitored_pids_fd = -1;
    collector->bpu_stats_fd = -1;
    collector->bpu_quality_fd = -1;
    collector->bpu_events_fd = -1;
}

static void release_bpf_resources(struct bpu_trace_collector *collector)
{
    if (collector->submit_link) {
        bpf_link__destroy(collector->submit_link);
        collector->submit_link = NULL;
    }
    if (collector->start_link) {
        bpf_link__destroy(collector->start_link);
        collector->start_link = NULL;
    }
    if (collector->done_link) {
        bpf_link__destroy(collector->done_link);
        collector->done_link = NULL;
    }
    if (collector->events_rb) {
        ring_buffer__free(collector->events_rb);
        collector->events_rb = NULL;
    }
    if (collector->obj) {
        bpf_object__close(collector->obj);
        collector->obj = NULL;
    }

    collector->attach_mask = 0;
    collector->bpf_active = 0;
    reset_bpf_fds(collector);
}

static int try_attach_kprobe(struct bpu_trace_collector *collector,
                             const char *program_name,
                             const char *symbol,
                             struct bpf_link **link)
{
    struct bpf_program *program;
    struct bpf_link *new_link;
    long error;

    program = bpf_object__find_program_by_name(collector->obj,
                                                program_name);
    if (!program)
        return -ENOENT;

    new_link = bpf_program__attach_kprobe(program, false, symbol);
    error = libbpf_get_error(new_link);
    if (error)
        return (int)error;

    *link = new_link;
    return 0;
}

static int attach_probe(struct bpu_trace_collector *collector,
                        const char *program_name, const char *env_name,
                        const char *default_symbol, struct bpf_link **link,
                        char *attached_symbol, __u32 attach_bit)
{
    const char *configured = getenv(env_name);
    int result;

    if (configured && configured[0] != '\0') {
        result = try_attach_kprobe(collector, program_name, configured, link);
        if (result == 0) {
            snprintf(attached_symbol, BPU_SYMBOL_NAME_MAX, "%s", configured);
            collector->attach_mask |= attach_bit;
            return 0;
        }
        fprintf(stderr, "[bpu] attach %s to %s failed: %s\n",
                program_name, configured, strerror(-result));
    }

    if (!configured || configured[0] == '\0' ||
        strcmp(configured, default_symbol) != 0) {
        result = try_attach_kprobe(collector, program_name, default_symbol,
                                   link);
        if (result == 0) {
            snprintf(attached_symbol, BPU_SYMBOL_NAME_MAX, "%s",
                     default_symbol);
            collector->attach_mask |= attach_bit;
            return 0;
        }
    }

    attached_symbol[0] = '\0';
    fprintf(stderr, "[bpu] no usable symbol for %s\n", program_name);
    return -ENOENT;
}

static int resolve_maps(struct bpu_trace_collector *collector)
{
    collector->monitored_pids_fd =
        bpf_object__find_map_fd_by_name(collector->obj, "monitored_pids");
    collector->bpu_stats_fd =
        bpf_object__find_map_fd_by_name(collector->obj, "bpu_stats");
    collector->bpu_quality_fd =
        bpf_object__find_map_fd_by_name(collector->obj, "bpu_quality");
    collector->bpu_events_fd =
        bpf_object__find_map_fd_by_name(collector->obj, "bpu_events");

    if (collector->monitored_pids_fd < 0 || collector->bpu_stats_fd < 0 ||
        collector->bpu_quality_fd < 0 || collector->bpu_events_fd < 0)
        return -ENOENT;
    return 0;
}

static int load_bpf(struct bpu_trace_collector *collector,
                    const char *bpf_obj_path)
{
    long error;
    int result;

    collector->obj = bpf_object__open_file(bpf_obj_path, NULL);
    error = libbpf_get_error(collector->obj);
    if (error) {
        collector->obj = NULL;
        return (int)error;
    }

    result = bpf_object__load(collector->obj);
    if (result < 0)
        return result;
    result = resolve_maps(collector);
    if (result < 0)
        return result;

    collector->events_rb = ring_buffer__new(collector->bpu_events_fd,
                                             handle_bpu_event, collector,
                                             NULL);
    if (!collector->events_rb)
        return -ENOMEM;

    attach_probe(collector, "trace_bpu_submit", "BPU_SUBMIT_SYMBOL",
                 DEFAULT_BPU_SUBMIT_SYMBOL, &collector->submit_link,
                 collector->submit_symbol, BPU_PROBE_ATTACHED_SUBMIT);
    attach_probe(collector, "trace_bpu_start", "BPU_START_SYMBOL",
                 DEFAULT_BPU_START_SYMBOL, &collector->start_link,
                 collector->start_symbol, BPU_PROBE_ATTACHED_START);
    attach_probe(collector, "trace_bpu_done", "BPU_DONE_SYMBOL",
                 DEFAULT_BPU_DONE_SYMBOL, &collector->done_link,
                 collector->done_symbol, BPU_PROBE_ATTACHED_DONE);

    collector->bpf_active = 1;
    if (collector->attach_mask != (BPU_PROBE_ATTACHED_SUBMIT |
                                   BPU_PROBE_ATTACHED_START |
                                   BPU_PROBE_ATTACHED_DONE)) {
        fprintf(stderr,
                "[bpu] incomplete event coverage attach_mask=0x%x; "
                "sysfs sampling remains available\n",
                collector->attach_mask);
    }
    return 0;
}

int bpu_trace_collector_init(struct bpu_trace_collector *collector,
                             const char *bpf_obj_path,
                             bpu_event_callback event_cb,
                             void *event_ctx)
{
    const char *sysfs_root;
    int result;

    if (!collector || !bpf_obj_path)
        return -EINVAL;

    memset(collector, 0, sizeof(*collector));
    reset_bpf_fds(collector);
    collector->on_event = event_cb;
    collector->event_ctx = event_ctx;

    sysfs_root = getenv("BPU_SYSFS_ROOT");
    if (!sysfs_root || sysfs_root[0] == '\0')
        sysfs_root = DEFAULT_BPU_SYSFS_ROOT;
    snprintf(collector->sysfs_root, sizeof(collector->sysfs_root), "%s",
             sysfs_root);

    result = load_bpf(collector, bpf_obj_path);
    if (result < 0) {
        collector->bpf_load_error = result;
        fprintf(stderr,
                "[bpu] BPF unavailable (%s); continuing with sysfs only\n",
                strerror(-result));
        release_bpf_resources(collector);
        return 0;
    }

    printf("[bpu] collector ready attach_mask=0x%x submit=%s start=%s done=%s\n",
           collector->attach_mask,
           collector->submit_symbol[0] ? collector->submit_symbol : "none",
           collector->start_symbol[0] ? collector->start_symbol : "none",
           collector->done_symbol[0] ? collector->done_symbol : "none");
    return 0;
}

static int add_filter_pid(struct bpu_trace_collector *collector, __u32 pid)
{
    __u8 enabled = 1;

    if (!collector->bpf_active)
        return 0;
    if (bpf_map_update_elem(collector->monitored_pids_fd, &pid, &enabled,
                            BPF_ANY) < 0)
        return -errno;
    return 0;
}

static int initialize_stat(struct bpu_trace_collector *collector, __u32 tgid)
{
    struct bpu_stat stat = {};

    if (!collector->bpf_active)
        return 0;
    stat.last_bpu_core = BPU_CORE_UNKNOWN;
    if (bpf_map_update_elem(collector->bpu_stats_fd, &tgid, &stat,
                            BPF_NOEXIST) < 0 && errno != EEXIST)
        return -errno;
    return 0;
}

int bpu_trace_collector_add_pid(struct bpu_trace_collector *collector,
                                __u32 pid)
{
    int result;

    if (!collector || pid == 0)
        return -EINVAL;
    result = add_filter_pid(collector, pid);
    if (result < 0)
        return result;
    return initialize_stat(collector, pid);
}

int bpu_trace_collector_add_pid_recursive(
    struct bpu_trace_collector *collector, __u32 tgid)
{
    char task_path[256];
    struct dirent *entry;
    DIR *directory;
    int first_error = 0;
    int count = 0;

    if (!collector || tgid == 0)
        return -EINVAL;
    if (!collector->bpf_active)
        return 0;

    first_error = add_filter_pid(collector, tgid);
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
            if (errno || *end != '\0' || tid == 0 || tid > 0xffffffffUL)
                continue;

            result = add_filter_pid(collector, (__u32)tid);
            if (result < 0 && first_error == 0)
                first_error = result;
            if (result == 0)
                count++;
        }
        closedir(directory);
    }

    {
        int result = initialize_stat(collector, tgid);
        if (result < 0 && first_error == 0)
            first_error = result;
    }
    printf("[bpu] registered tgid=%u tids=%d\n", tgid, count);
    return first_error;
}

int bpu_trace_collector_del_pid(struct bpu_trace_collector *collector,
                                __u32 pid)
{
    if (!collector || pid == 0)
        return -EINVAL;
    if (!collector->bpf_active)
        return 0;
    if (bpf_map_delete_elem(collector->monitored_pids_fd, &pid) < 0 &&
        errno != ENOENT)
        return -errno;
    return 0;
}

int bpu_trace_collector_poll(struct bpu_trace_collector *collector,
                             int timeout_ms)
{
    if (!collector)
        return -EINVAL;
    if (!collector->events_rb)
        return 0;
    return ring_buffer__poll(collector->events_rb, timeout_ms);
}

int bpu_trace_collector_get_stats(struct bpu_trace_collector *collector,
                                  __u32 tgid, struct bpu_stat *stat)
{
    if (!collector || !stat || tgid == 0)
        return -EINVAL;
    if (!collector->bpf_active)
        return -ENODATA;
    if (bpf_map_lookup_elem(collector->bpu_stats_fd, &tgid, stat) < 0) {
        memset(stat, 0, sizeof(*stat));
        return -errno;
    }
    return 0;
}

int bpu_trace_collector_get_quality(struct bpu_trace_collector *collector,
                                    struct bpu_quality *quality)
{
    __u32 key = 0;

    if (!collector || !quality)
        return -EINVAL;
    if (!collector->bpf_active)
        return -ENODATA;
    if (bpf_map_lookup_elem(collector->bpu_quality_fd, &key, quality) < 0) {
        memset(quality, 0, sizeof(*quality));
        return -errno;
    }
    return 0;
}

int bpu_trace_collector_read_sysfs(
    struct bpu_trace_collector *collector, __u64 sample_ts_ns,
    struct bpu_sysfs_core_stat *samples, size_t capacity,
    size_t *sample_count)
{
    size_t count = 0;
    __u32 core;

    if (!collector || !samples || !sample_count || capacity == 0)
        return -EINVAL;

    for (core = 0; core < BPU_MAX_CORES; core++) {
        struct bpu_sysfs_core_stat sample;

        if (bpu_sysfs_read_core(collector->sysfs_root, core, sample_ts_ns,
                                &sample) < 0)
            continue;
        if (count >= capacity) {
            *sample_count = count;
            return -ENOSPC;
        }
        samples[count++] = sample;
    }

    *sample_count = count;
    return count ? 0 : -ENOENT;
}

int bpu_trace_collector_dump_stats(struct bpu_trace_collector *collector,
                                   const __u32 *tgids, int tgid_count)
{
    int printed = 0;
    int index;

    if (!collector || !tgids || tgid_count < 0)
        return -EINVAL;
    if (!collector->bpf_active)
        return 0;

    for (index = 0; index < tgid_count; index++) {
        struct bpu_stat stat;
        __u64 average_wait = 0;
        __u64 average_run = 0;
        __u64 average_total = 0;

        if (bpu_trace_collector_get_stats(collector, tgids[index], &stat) < 0)
            continue;
        if (stat.started)
            average_wait = stat.total_queue_wait_ns / stat.started;
        if (stat.completed) {
            average_run = stat.total_runtime_ns / stat.completed;
            average_total = stat.total_bpu_ns / stat.completed;
        }

        printf("[BPU_STAT] tgid=%u comm=%s submit=%llu start=%llu done=%llu "
               "avg_wait_us=%llu max_wait_us=%llu avg_run_us=%llu "
               "max_run_us=%llu avg_total_us=%llu max_total_us=%llu "
               "last_job=0x%llx last_cpu=%u last_core=%u\n",
               tgids[index], stat.comm,
               (unsigned long long)stat.submitted,
               (unsigned long long)stat.started,
               (unsigned long long)stat.completed,
               (unsigned long long)(average_wait / 1000),
               (unsigned long long)(stat.max_queue_wait_ns / 1000),
               (unsigned long long)(average_run / 1000),
               (unsigned long long)(stat.max_runtime_ns / 1000),
               (unsigned long long)(average_total / 1000),
               (unsigned long long)(stat.max_bpu_ns / 1000),
               (unsigned long long)stat.last_job_id, stat.last_cpu,
               stat.last_bpu_core);
        printed++;
    }
    return printed;
}

int bpu_trace_collector_dump_sysfs(struct bpu_trace_collector *collector,
                                   __u64 sample_ts_ns)
{
    struct bpu_sysfs_core_stat samples[BPU_MAX_CORES];
    size_t count = 0;
    size_t index;
    int result;

    result = bpu_trace_collector_read_sysfs(collector, sample_ts_ns, samples,
                                            BPU_MAX_CORES, &count);
    if (result < 0)
        return result;

    for (index = 0; index < count; index++) {
        printf("[BPU_SYSFS] sample_ns=%llu core=%u valid=0x%x ratio=%llu "
               "queue=%llu cur_freq=%llu\n",
               (unsigned long long)samples[index].sample_ts_ns,
               samples[index].core_id, samples[index].valid_mask,
               (unsigned long long)samples[index].ratio,
               (unsigned long long)samples[index].queue,
               (unsigned long long)samples[index].cur_freq);
    }
    return (int)count;
}

int bpu_trace_collector_dump_quality(struct bpu_trace_collector *collector)
{
    struct bpu_quality quality;

    if (!collector)
        return -EINVAL;
    if (!collector->bpf_active) {
        printf("[BPU_QUALITY] bpf_active=0 load_error=%d attach_mask=0x0\n",
               collector->bpf_load_error);
        return 0;
    }
    if (bpu_trace_collector_get_quality(collector, &quality) < 0)
        return -ENODATA;

    printf("[BPU_QUALITY] bpf_active=1 attach_mask=0x%x ringbuf_drops=%llu "
           "map_update_failures=%llu orphan_starts=%llu "
           "orphan_completions=%llu fallback_job_keys=%llu inflight=%llu\n",
           collector->attach_mask,
           (unsigned long long)quality.ringbuf_drops,
           (unsigned long long)quality.map_update_failures,
           (unsigned long long)quality.orphan_starts,
           (unsigned long long)quality.orphan_completions,
           (unsigned long long)quality.fallback_job_keys,
           (unsigned long long)quality.inflight_count);
    return 0;
}

void bpu_trace_collector_destroy(struct bpu_trace_collector *collector)
{
    if (!collector)
        return;
    release_bpf_resources(collector);
}
