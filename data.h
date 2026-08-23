#ifndef __DATA_H__
#define __DATA_H__

#include <linux/types.h>

#define TASK_COMM_LEN 16
#define MAX_SLOTS 26
#define MAX_PIDS 10240
#define MAX_CPU 6
#define MAX_STACK_DEPTH 64
#define LARGE_ALLOC_THRESHOLD   (1024 * 1024)  // 1MB
#define STACK_PAIR_TABLE_SIZE 16384
#define FLAMEGRAPH_COOLDOWN_SEC 15

#define MEM_ANOMALY_WATERMARK   1  /* 1: 水位/单次分配超限 */
#define MEM_ANOMALY_FAST_GROW   2  /* 2: 增速过快 (斜率超标) */

#define HUGE_MMAP_THRESHOLD     (50ULL * 1024 * 1024)   /* 单次 mmap 超过 50MB 告警 */
#define FAULT_THRESHOLD_PER_SEC 500                     /* 1秒内缺页中断超过 500 次告警 */
#define ALARM_COOLDOWN_NS       (1000000000ULL)         /* 告警冷却时间: 1秒 */

static __u64 latency_threshold_ns = 5000000; // 5ms

struct pid_cpu_stat {
    __u32 tgid; // 进程组 ID (tgid)
    __u32 pid;  // 线程 ID (pid)
    __u64 run_start; // 上次开始运行时间戳 (ns)
    __u64 cummulative_delay_ns; // 累计排队延迟时间 (ns)
    char comm[TASK_COMM_LEN]; // 进程名 (comm)
    __u64 enqueue_ts; // 入队时间戳 (ns)
    __u64 cummulative_runtime_ns; // 累计运行时间 (ns)
    __u64 runtime_ns[MAX_CPU];
    __u64 switch_count[MAX_CPU];
    __u64 delay_ns[MAX_CPU];
    __u64 cpu_percent[MAX_CPU];
    __u64 max_delay_ns[MAX_CPU];
    __u64 pid_cpu_bitmap; // 运行过的 CPU 位图（每位代表一个 CPU）
    
};

struct hist_key {
    __u32 tid;      // 线程 TID
    __u32 cpu;      // CPU 核心号 (0 ~ MAX_CPU-1)
};

struct latency_hist {
    __u64 slots[MAX_SLOTS];
};

struct latency_event {
    __u64 timestamp_ns;   // 异常发生的绝对时间戳 (bpf_ktime_get_ns)
    __u64 delay_ns;       // 实际排队延迟耗时 (纳秒)
    __u32 pid;            // 触发异常的线程 ID (TID)
    __u32 tgid;           // 所属进程 ID (TGID)
    __u32 cpu;            // 发生切换的 CPU 核心号
    char  comm[TASK_COMM_LEN]; // 线程/进程名
};

//**************************************************************************************// */
//mem相关数据结构

/* 阶段一：常态指标与滑动窗口统计 */
struct mem_stat {
    __u64 page_fault_count;     // 累计缺页中断次数
    __u64 mmap_count;           // 累计 mmap 次数
    __u64 mmap_bytes;           // 累计 mmap 申请总大小 (Bytes)
    __u64 last_alarm_ts;        // 上次告警时间戳 (ns，用于防抖)

    __u64 window_start_ts;      // 当前采样窗口起点时间戳 (ns)
    __u64 window_start_faults;  // 窗口起点缺页基准
    __u64 window_start_bytes;   // 窗口起点 mmap 字节基准
};

/* 阶段一：异常告警事件 (Ring Buffer: mem_events) */
// struct mem_event {
//     __u32 tgid;
//     __u32 tid;
//     __u32 event_type;        // 1: 水位超限, 2: 增速过快
//     __u64 current_rss_pages; // 当前缺页数/估算物理页
//     __u64 delta_bytes;       // 采样周期增量
//     __u64 timestamp_ns;      // 触发时间
//     char  comm[TASK_COMM_LEN];
// };

/* 阶段二：未释放指针临时生命周期管理 (active_allocs Map，删除了多余的 stack_id) */
struct alloc_info {
    __u64 size;
    int   stack_id;       
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
};

/* 阶段二：Ring Buffer 传递的泄漏诊断事件 (Ring Buffer: leak_events) */
struct mem_leak_event {
    __u64 timestamp_ns;                 // 分配时间戳 (ns)
    __u64 ptr;                          // 虚拟内存起始地址
    __u64 size;                         // 分配大小 (字节)
    __u32 pid;                          // 进程 PID (tgid)
    __u32 tid;                          // 线程 TID
    __u32 stack_depth;                  // 实际栈深度
    __u64 user_stack[MAX_STACK_DEPTH];  // 用户态调用栈 IP 地址数组
    char  comm[TASK_COMM_LEN];          // 进程名
};

//**************************************************************************************// */

#endif // __DATA_H__
