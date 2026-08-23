
#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <bpf_tracing.h>
#include "data.h"

#ifndef __TARGET_ARCH_arm64
#define __TARGET_ARCH_arm64 1
#endif
struct user_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};

// libbpf 标准的系统调用进入上下文结构（所有架构通用）
struct trace_event_raw_sys_enter {
    __u64 unused;          /* common fields */
    long id;               /* syscall id */
    unsigned long args[6]; /* 传入参数数组 */
};

/* ---------------- Maps 定义 ---------------- */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);     // PID (tgid)
    __type(value, __u8);    // 1 表示开启监控
} monitored_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);     // PID (tgid)
    __type(value, struct mem_stat);
} mem_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 100000);
    __type(key, __u64);     // ptr
    __type(value, struct alloc_info);
} active_allocs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);     // tid
    __type(value, __u64);   // size
} malloc_flight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} leak_events SEC(".maps");


static __always_inline struct mem_stat *get_or_init_stat(__u32 tgid, __u64 now)
{
    struct mem_stat *stat = bpf_map_lookup_elem(&mem_stats, &tgid);
    if (!stat) {
        struct mem_stat init_stat = {};
        init_stat.window_start_ts = now;
        bpf_map_update_elem(&mem_stats, &tgid, &init_stat, BPF_ANY);
        stat = bpf_map_lookup_elem(&mem_stats, &tgid);
    }
    return stat;
}

/* ---------------- 阶段一：保留 Tracepoint 常态监控 ---------------- */

// 1. 监控虚拟内存申请 (mmap)
SEC("tracepoint/syscalls/sys_enter_mmap")
int trace_sys_enter_mmap(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid  = (__u32)pid_tgid;  /* 线程 ID */
    
// 🚀 调试神器：无论命不命中白名单，都把 tgid 打印到 trace_pipe 里
    bpf_printk("[mem_debug] incoming tgid: %u, tid: %u\n", tgid, tid);

    // 如果白名单查不到，先不急着 return，看看输出什么
    if (!bpf_map_lookup_elem(&monitored_pids, &tgid) && 
        !bpf_map_lookup_elem(&monitored_pids, &tid))
        return 0;

    bpf_printk("[mem_debug] ===> HIT monitored tgid: %u\n", tgid);
    // 规范安全地读取 mmap 的第 2 个参数 (len)
    unsigned long len = 0;
    bpf_probe_read_kernel(&len, sizeof(len), &ctx->args[1]);

    __u64 now = bpf_ktime_get_ns();
    struct mem_stat *stat = get_or_init_stat(tgid, now);
    if (!stat)
        return 0;

    __sync_fetch_and_add(&stat->mmap_bytes, (__u64)len);
    __sync_fetch_and_add(&stat->mmap_count, 1);
    return 0;
}

// 2. 监控堆扩展 (brk)
SEC("tracepoint/syscalls/sys_enter_brk")
int trace_sys_enter_brk(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;

    
    if (!bpf_map_lookup_elem(&monitored_pids, &tgid))
        return 0;
    bpf_printk("[mem] brk triggered for tgid=%u\n", tgid);
    __u64 now = bpf_ktime_get_ns();
    struct mem_stat *stat = get_or_init_stat(tgid, now);
    if (stat) {
        __sync_fetch_and_add(&stat->mmap_count, 1);
    }
    return 0;
}

// 3. 监控物理页分配 (mm_page_alloc)
SEC("tracepoint/kmem/mm_page_alloc")
int trace_page_fault_user(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    
    if (!bpf_map_lookup_elem(&monitored_pids, &tgid))
        return 0;
    bpf_printk("[mem] page_fault triggered for tgid=%u\n", tgid);
    __u64 now = bpf_ktime_get_ns();
    struct mem_stat *stat = get_or_init_stat(tgid, now);
    if (!stat)
        return 0;

    __sync_fetch_and_add(&stat->page_fault_count, 1);
    return 0;
}

/* ---------------- 阶段二：Uprobe 内存泄漏排查 (按需启动) ---------------- */

SEC("uprobe/libc.so.6:malloc")
int trace_malloc_enter(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    if (!bpf_map_lookup_elem(&monitored_pids, &pid))
        return 0;

    __u64 size = PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&malloc_flight, &tid, &size, BPF_ANY);
    return 0;
}

SEC("uretprobe/libc.so.6:malloc")
int trace_malloc_exit(struct pt_regs *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    if (!bpf_map_lookup_elem(&monitored_pids, &pid))
        return 0;

    __u64 ptr = PT_REGS_RC(ctx);
    if (!ptr)
        return 0;

    __u64 *size_ptr = bpf_map_lookup_elem(&malloc_flight, &tid);
    if (!size_ptr)
        return 0;
    __u64 size = *size_ptr;
    bpf_map_delete_elem(&malloc_flight, &tid);

    __u64 now = bpf_ktime_get_ns();

    struct alloc_info info = {
        .size = size,
        .timestamp_ns = now,
        .pid = pid,
        .tid = tid,
    };
    bpf_map_update_elem(&active_allocs, &ptr, &info, BPF_ANY);

    struct mem_leak_event *event;
    event = bpf_ringbuf_reserve(&leak_events, sizeof(*event), 0);
    if (!event)
        return 0;

    event->timestamp_ns = now;
    event->ptr = ptr;
    event->size = size;
    event->pid = pid;
    event->tid = tid;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    long stack_len = bpf_get_stack(ctx, event->user_stack, 
                                   sizeof(event->user_stack), 
                                   BPF_F_USER_STACK);
    if (stack_len > 0) {
        __u32 depth = stack_len / sizeof(__u64);
        event->stack_depth = (depth > MAX_STACK_DEPTH) ? MAX_STACK_DEPTH : depth;
    } else {
        event->stack_depth = 0;
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("uprobe/libc.so.6:free")
  int trace_free_enter(struct pt_regs *ctx)
  {
      __u64 pid_tgid = bpf_get_current_pid_tgid();
      __u32 pid = pid_tgid >> 32;

      if (!bpf_map_lookup_elem(&monitored_pids, &pid))
          return 0;

      __u64 ptr = PT_REGS_PARM1(ctx);
      if (!ptr)
          return 0;

      // 查找分配信息
      struct alloc_info *info = bpf_map_lookup_elem(&active_allocs, &ptr);
      if (!info)
          return 0;

      // 🚀 方案一：大分配告警
      // 如果分配大小 >= 1MB，立即报告（定位泄漏点）
      if (info->size >= LARGE_ALLOC_THRESHOLD) {
          struct mem_leak_event *event;
          event = bpf_ringbuf_reserve(&leak_events, sizeof(*event), 0);
          if (!event)
              return 0;

          event->timestamp_ns = bpf_ktime_get_ns();
          event->ptr = ptr;
          event->size = info->size;
          event->pid = pid;
          event->tid = (__u32)pid_tgid;
          bpf_get_current_comm(&event->comm, sizeof(event->comm));

          // 尝试获取调用栈（free 时的调用栈是释放点，不是分配点）
          long stack_len = bpf_get_stack(ctx, event->user_stack,
                                         sizeof(event->user_stack),
                                         BPF_F_USER_STACK);
          if (stack_len > 0) {
              __u32 depth = stack_len / sizeof(__u64);
              event->stack_depth = (depth > MAX_STACK_DEPTH) ? MAX_STACK_DEPTH : depth;
          } else {
              event->stack_depth = 0;
          }

          bpf_ringbuf_submit(event, 0);
          bpf_printk("[mem] LARGE FREE detected: ptr=0x%llx, size=%llu, pid=%u\n",
                     ptr, info->size, pid);
      }

      // 无论是否告警，都要删除记录
      bpf_map_delete_elem(&active_allocs, &ptr);
      return 0;
}

char LICENSE[] SEC("license") = "GPL";