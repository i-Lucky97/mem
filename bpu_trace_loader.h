#ifndef __BPU_TRACE_LOADER_H__
#define __BPU_TRACE_LOADER_H__

#include <stddef.h>
#include <libbpf.h>
#include <bpf.h>

#include "data.h"

#define BPU_SYMBOL_NAME_MAX 128
#define BPU_SYSFS_ROOT_MAX 256

enum bpu_probe_attach_bits {
    BPU_PROBE_ATTACHED_SUBMIT = 1U << 0,
    BPU_PROBE_ATTACHED_START = 1U << 1,
    BPU_PROBE_ATTACHED_DONE = 1U << 2,
};

typedef void (*bpu_event_callback)(void *ctx,
                                   const struct bpu_event *event);

struct bpu_trace_collector {
    struct bpf_object *obj;
    struct bpf_link *submit_link;
    struct bpf_link *start_link;
    struct bpf_link *done_link;
    struct ring_buffer *events_rb;

    int monitored_pids_fd;
    int bpu_stats_fd;
    int bpu_quality_fd;
    int bpu_events_fd;

    bpu_event_callback on_event;
    void *event_ctx;

    char sysfs_root[BPU_SYSFS_ROOT_MAX];
    char submit_symbol[BPU_SYMBOL_NAME_MAX];
    char start_symbol[BPU_SYMBOL_NAME_MAX];
    char done_symbol[BPU_SYMBOL_NAME_MAX];

    __u32 attach_mask;
    int bpf_active;
    int bpf_load_error;
};

int bpu_trace_collector_init(struct bpu_trace_collector *collector,
                             const char *bpf_obj_path,
                             bpu_event_callback event_cb,
                             void *event_ctx);
int bpu_trace_collector_add_pid(struct bpu_trace_collector *collector,
                                __u32 pid);
int bpu_trace_collector_add_pid_recursive(
    struct bpu_trace_collector *collector, __u32 tgid);
int bpu_trace_collector_del_pid(struct bpu_trace_collector *collector,
                                __u32 pid);
int bpu_trace_collector_poll(struct bpu_trace_collector *collector,
                             int timeout_ms);
int bpu_trace_collector_get_stats(struct bpu_trace_collector *collector,
                                  __u32 tgid, struct bpu_stat *stat);
int bpu_trace_collector_get_quality(struct bpu_trace_collector *collector,
                                    struct bpu_quality *quality);
int bpu_trace_collector_read_sysfs(
    struct bpu_trace_collector *collector, __u64 sample_ts_ns,
    struct bpu_sysfs_core_stat *samples, size_t capacity,
    size_t *sample_count);
int bpu_trace_collector_dump_stats(struct bpu_trace_collector *collector,
                                   const __u32 *tgids, int tgid_count);
int bpu_trace_collector_dump_sysfs(struct bpu_trace_collector *collector,
                                   __u64 sample_ts_ns);
int bpu_trace_collector_dump_quality(struct bpu_trace_collector *collector);
void bpu_trace_collector_destroy(struct bpu_trace_collector *collector);

#endif /* __BPU_TRACE_LOADER_H__ */
