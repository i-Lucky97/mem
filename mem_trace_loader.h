#ifndef __MEM_TRACE_LOADER_H__
#define __MEM_TRACE_LOADER_H__

#include <libbpf.h>
#include <bpf.h>
#include "data.h"

/* 内存跟踪收集器句柄 */
struct mem_trace_collector {
    struct bpf_object *obj;

    /* 阶段一：常态 Tracepoint 链接 */
    struct bpf_link *tp_pf_link;      /* exceptions/page_fault_user */
    struct bpf_link *tp_mmap_link;    /* syscalls/sys_enter_mmap */

    /* 阶段二：按需动态 Uprobe 链接 (异常时才挂载) */
    struct bpf_link *up_malloc_enter_link;
    struct bpf_link *up_malloc_exit_link;
    struct bpf_link *up_free_enter_link;

    /* Map 文件描述符 (与 mem.bpf.c 完全对齐) */
    int monitored_pids_fd;     /* Hash Map: 监控目标 PID 白名单 */
    int mem_stats_fd;          /* Hash Map: 常态指标统计 (struct mem_stat) */
    // int mem_events_fd;         /* RingBuffer: 阶段一 异常告警事件 */
    int leak_events_fd;        /* RingBuffer: 阶段二 泄漏排查事件流 */

    /* Ring Buffer 消费句柄 */
    struct ring_buffer *leak_events_rb;

    /* 回调函数指针暂存 */
    // void (*on_alarm_cb)(struct mem_event *);
    void (*on_leak_cb)(struct mem_leak_event *);
};

/* 初始化收集器：加载 BPF、获取 Map FD、默认挂载阶段一 Tracepoint */
int mem_trace_collector_init(struct mem_trace_collector *collector,
                             const char *bpf_obj_path,
                             void (*leak_cb)(struct mem_leak_event *));

/* 添加/移除监控的目标 PID */
int mem_trace_collector_add_pid(struct mem_trace_collector *collector, __u32 pid);
int mem_trace_collector_add_pid_recursive(struct mem_trace_collector *collector,
                                          __u32 pid);
int mem_trace_collector_del_pid(struct mem_trace_collector *collector, __u32 pid);

/* 阶段二：按需挂载/卸载 Uprobe (malloc/free 探针) */
int mem_trace_collector_enable_uprobes(struct mem_trace_collector *collector, const char *libc_path);
int mem_trace_collector_disable_uprobes(struct mem_trace_collector *collector);

/* 轮询消费 RingBuffer 事件 (非阻塞或带超时) */
int mem_trace_collector_poll(struct mem_trace_collector *collector, int timeout_ms);

/* 读取指定 PID 的常态统计指标 (struct mem_stat) */
int mem_trace_collector_get_stats(struct mem_trace_collector *collector,
                                  __u32 pid,
                                  struct mem_stat *stat);

/* 释放资源并安全退出 */
int mem_trace_collector_destroy(struct mem_trace_collector *collector);
  /* 释放资源并安全退出 */
  int mem_trace_collector_destroy(struct mem_trace_collector *collector);

  /* 打印当前所有未释放的内存分配（用于泄漏诊断） */
int mem_trace_collector_dump_leaks(struct mem_trace_collector *collector);

#endif /* __MEM_TRACE_LOADER_H__ */
