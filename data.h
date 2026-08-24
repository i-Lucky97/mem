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

#define BPU_MAX_CORES 8
#define BPU_CORE_UNKNOWN 0xffffffffU

enum bpu_event_type {
    BPU_EVENT_SUBMIT = 1,
    BPU_EVENT_START = 2,
    BPU_EVENT_DONE = 3,
};

enum bpu_valid_bits {
    BPU_VALID_JOB_ID = 1U << 0,
    BPU_VALID_QUEUE_WAIT = 1U << 1,
    BPU_VALID_RUNTIME = 1U << 2,
    BPU_VALID_TOTAL = 1U << 3,
    BPU_VALID_CORE = 1U << 4,
    BPU_VALID_PRIORITY = 1U << 5,
    BPU_VALID_FALLBACK_JOB_ID = 1U << 6,
};

enum bpu_sysfs_valid_bits {
    BPU_SYSFS_VALID_RATIO = 1U << 0,
    BPU_SYSFS_VALID_QUEUE = 1U << 1,
    BPU_SYSFS_VALID_FREQ = 1U << 2,
};

struct bpu_event {
    __u64 timestamp_ns;
    __u64 submit_ns;
    __u64 start_ns;
    __u64 done_ns;
    __u64 queue_wait_ns;
    __u64 runtime_ns;
    __u64 total_ns;
    __u64 job_id;
    __u32 tgid;
    __u32 tid;
    __u32 event_type;
    __u32 cpu;
    __u32 bpu_core;
    __u32 priority;
    __u32 valid_mask;
    char comm[TASK_COMM_LEN];
};

struct bpu_stat {
    __u64 submitted;
    __u64 started;
    __u64 completed;
    __u64 total_queue_wait_ns;
    __u64 max_queue_wait_ns;
    __u64 last_queue_wait_ns;
    __u64 total_runtime_ns;
    __u64 max_runtime_ns;
    __u64 last_runtime_ns;
    __u64 total_bpu_ns;
    __u64 max_bpu_ns;
    __u64 last_bpu_ns;
    __u64 last_event_ts;
    __u64 last_job_id;
    __u32 last_cpu;
    __u32 last_bpu_core;
    char comm[TASK_COMM_LEN];
};

struct bpu_quality {
    __u64 ringbuf_drops;
    __u64 map_update_failures;
    __u64 orphan_starts;
    __u64 orphan_completions;
    __u64 fallback_job_keys;
    __u64 inflight_count;
};

struct bpu_sysfs_core_stat {
    __u64 sample_ts_ns;
    __u64 ratio;
    __u64 queue;
    __u64 cur_freq;
    __u32 core_id;
    __u32 valid_mask;
};

enum cpu_sched_event_type {
    CPU_SCHED_WAKEUP = 1,
    CPU_SCHED_SWITCH_IN = 2,
    CPU_SCHED_SWITCH_OUT = 3,
};

enum cpu_sched_valid_bits {
    CPU_SCHED_VALID_ENQUEUE = 1U << 0,
    CPU_SCHED_VALID_DELAY = 1U << 1,
    CPU_SCHED_VALID_RUNTIME = 1U << 2,
    CPU_SCHED_VALID_PREVIOUS_CPU = 1U << 3,
};

struct cpu_sched_event {
    __u64 timestamp_ns;
    __u64 enqueue_ns;
    __u64 run_start_ns;
    __u64 sched_delay_ns;
    __u64 runtime_ns;
    __u32 tgid;
    __u32 tid;
    __u32 event_type;
    __u32 cpu;
    __u32 previous_cpu;
    __u32 valid_mask;
    char comm[TASK_COMM_LEN];
};

struct cpu_sched_quality {
    __u64 ringbuf_drops;
    __u64 map_update_failures;
    __u64 missing_wakeups;
    __u64 missing_run_starts;
};

enum cpu_bpu_timeline_valid_bits {
    CPU_BPU_VALID_CPU_WAKEUP = 1U << 0,
    CPU_BPU_VALID_CPU_RUN = 1U << 1,
    CPU_BPU_VALID_BPU_SUBMIT = 1U << 2,
    CPU_BPU_VALID_BPU_START = 1U << 3,
    CPU_BPU_VALID_BPU_DONE = 1U << 4,
    CPU_BPU_VALID_CALLBACK_WAKEUP = 1U << 5,
    CPU_BPU_VALID_CALLBACK_RUN = 1U << 6,
    CPU_BPU_VALID_NEXT_SUBMIT = 1U << 7,
    CPU_BPU_VALID_CPU_SCHED_DELAY = 1U << 8,
    CPU_BPU_VALID_CPU_RUN_BEFORE_SUBMIT = 1U << 9,
    CPU_BPU_VALID_BPU_WAIT = 1U << 10,
    CPU_BPU_VALID_BPU_RUN = 1U << 11,
    CPU_BPU_VALID_BPU_TOTAL = 1U << 12,
    CPU_BPU_VALID_DONE_TO_CALLBACK_RUN = 1U << 13,
    CPU_BPU_VALID_DONE_TO_NEXT_SUBMIT = 1U << 14,
    CPU_BPU_VALID_SUBMIT_GAP = 1U << 15,
    CPU_BPU_VALID_SUBMIT_CPU = 1U << 16,
    CPU_BPU_VALID_CALLBACK_CPU = 1U << 17,
    CPU_BPU_VALID_BPU_CORE = 1U << 18,
    CPU_BPU_VALID_CPU_MIGRATIONS = 1U << 19,
};

enum cpu_bpu_timeline_quality_bits {
    CPU_BPU_QUALITY_FALLBACK_JOB_ID = 1U << 0,
    CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK = 1U << 1,
    CPU_BPU_QUALITY_STALE_FLUSH = 1U << 2,
    CPU_BPU_QUALITY_FORCED_FLUSH = 1U << 3,
    CPU_BPU_QUALITY_CAPACITY_EVICTION = 1U << 4,
    CPU_BPU_QUALITY_CALLBACK_BY_SOURCE_TID = 1U << 5,
};

struct cpu_bpu_timeline {
    __u64 timeline_id;
    __u64 window_id;
    __u64 job_id;
    __u64 cpu_wakeup_ts;
    __u64 cpu_run_ts;
    __u64 bpu_submit_ts;
    __u64 bpu_start_ts;
    __u64 bpu_done_ts;
    __u64 callback_wakeup_ts;
    __u64 callback_run_ts;
    __u64 next_submit_ts;
    __u64 cpu_sched_delay_ns;
    __u64 cpu_run_before_submit_ns;
    __u64 bpu_wait_ns;
    __u64 bpu_run_ns;
    __u64 bpu_total_ns;
    __u64 done_to_callback_run_ns;
    __u64 done_to_next_submit_ns;
    __u64 submit_gap_ns;
    __u64 valid_mask;
    __u32 tgid;
    __u32 origin_tid;
    __u32 submit_cpu;
    __u32 callback_cpu;
    __u32 bpu_core;
    __u32 cpu_migrations;
    __u32 quality_flags;
    char comm[TASK_COMM_LEN];
};

struct cpu_bpu_correlation_quality {
    __u64 cpu_events;
    __u64 bpu_events;
    __u64 timelines_emitted;
    __u64 unmatched_bpu_events;
    __u64 duplicate_job_ids;
    __u64 ambiguous_callbacks;
    __u64 reversed_timestamps;
    __u64 thread_capacity_evictions;
    __u64 job_capacity_evictions;
    __u64 incomplete_job_drops;
    __u64 stale_flushes;
    __u64 forced_flushes;
};
//**************************************************************************************// */

#endif // __DATA_H__
