#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <signal.h>
#include <errno.h>
#include <dirent.h>
#include <time.h>
#include <sys/wait.h>
#include <libbpf.h>
#include <bpf.h>
#include "data.h"
#include "sched_trace_loader.h"
#include "flamegraph_loader.h"
#include "mem_trace_loader.h"
#include "bpu_trace_loader.h"

#define MEM_DIAGNOSE_DURATION_SEC   30   /* 动态诊断持续时间: 30 秒 */
#define LIBC_PATH                   "/usr/lib/aarch64-linux-gnu/libc.so.6"

#define MEM_THRESHOLD_DELTA_BYTES   (20ULL * 1024 * 1024) /* 周期内 mmap 增长超过 20MB 触发诊断 */
#define MEM_THRESHOLD_DELTA_FAULTS  300
static volatile int g_stop = 0;
static void sig_handler(int sig) { (void)sig; g_stop = 1; }

static void trigger_flamegraph(struct flamegraph_collector *fg_collector,
                               __u32 pid, int duration_sec, int freq,
                               int log_enabled)
{
    if (!fg_collector) {
        fprintf(stderr, "[flamegraph] collector not initialized\n");
        return;
    }

    if (flamegraph_collector_collect(fg_collector, pid, duration_sec, freq,
                                     log_enabled) < 0) {
        fprintf(stderr, "[flamegraph] collection failed for PID %u\n", pid);
        return;
    }

    if (log_enabled)
        printf("[ALERT] flamegraph collection completed for target=%u, "
               "duration=%ds\n", pid, duration_sec);
}

static time_t get_monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static __u64 get_monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static struct mem_trace_collector *g_mem_collector = NULL;
static int g_mem_diagnosing = 0;
static time_t g_mem_diag_start_ts = 0;

static struct mem_stat g_prev_stats[MAX_PIDS];

static void handle_mem_leak_event(struct mem_leak_event *event)
{
    printf("[MEM_LEAK_EVENT] PID:%u TID:%u | 地址:0x%llx | 大小:%llu Bytes | 进程名:%s\n",
           event->pid, event->tid, event->ptr, event->size, event->comm);
    
    printf("  调用栈 (Stack Frames - %u 层):\n", event->stack_depth);
    for (__u32 i = 0; i < event->stack_depth; i++) {
        if (event->user_stack[i] == 0)
            break;
        /* 输出指令地址，后续可用 addr2line / 符号表直接定位源码行 */
        printf("    #%02u  0x%016llx\n", i, event->user_stack[i]);
    }
}

struct bpu_app_context {
    int log_events;
};

static const char *bpu_event_name(__u32 event_type)
{
    if (event_type == BPU_EVENT_SUBMIT)
        return "submit";
    if (event_type == BPU_EVENT_START)
        return "start";
    if (event_type == BPU_EVENT_DONE)
        return "done";
    return "unknown";
}

static void handle_bpu_event(void *ctx, const struct bpu_event *event)
{
    struct bpu_app_context *context = ctx;

    if (!context || !context->log_events || !event)
        return;

    printf("[BPU_EVENT] event=%s ts_ns=%llu job=0x%llx tgid=%u tid=%u "
           "comm=%s cpu=%u bpu_core=%u valid=0x%x wait_us=%llu "
           "run_us=%llu total_us=%llu\n",
           bpu_event_name(event->event_type),
           (unsigned long long)event->timestamp_ns,
           (unsigned long long)event->job_id, event->tgid, event->tid,
           event->comm, event->cpu, event->bpu_core, event->valid_mask,
           (unsigned long long)(event->queue_wait_ns / 1000),
           (unsigned long long)(event->runtime_ns / 1000),
           (unsigned long long)(event->total_ns / 1000));
}
int main(int argc, char **argv)
{
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    const char *asw_dir = "/asw";
    __u64 thresh_us = 5000;
    double thresh_cpu = 15.0;
    int interval = 5;
    __u32 target_pids[MAX_PIDS] = {};
    int pids_count = 0;
    int enable_fg_log = 0;
    int enable_cpu_log = 0;
    int enable_mem_log = 0;
    int enable_bpu_log = 0;
    int bpu_enabled = 0;
    int opt;
    struct cpu_collector collector;
    struct flamegraph_collector fg_collector;
    struct cpu_metrics *metrics = NULL;
    struct mem_trace_collector mem_collector;
    struct bpu_trace_collector bpu_collector;
    struct bpu_app_context bpu_context = {};
    size_t metric_count = 0;
    static time_t last_trigger_time = 0;

while ((opt = getopt(argc, argv, "d:t:c:i:p:LFCLMB")) != -1) {
        switch (opt) {
            case 'd': asw_dir = optarg; break;
            case 't': thresh_us = strtoull(optarg, NULL, 10); break;
            case 'c': thresh_cpu = strtod(optarg, NULL); break;
            case 'i': interval = atoi(optarg); break;
            case 'p': target_pids[0] = atoi(optarg); break;
            case 'L': enable_fg_log = 1; enable_cpu_log = 1; enable_mem_log = 1; enable_bpu_log = 1; break;
            case 'F': enable_fg_log = 1; break;
            case 'C': enable_cpu_log = 1; break;
            case 'M': enable_mem_log = 1; break;
            case 'B': enable_bpu_log = 1; break;
            default:
                fprintf(stderr, "Usage: %s [-d asw_dir] [-t thresh_us] [-c thresh_cpu] [-i interval] [-p target_pid] [-F] [-C] [-M] [-B] [-L]\n", argv[0]);
                return 1;
        }
    }
    if (interval <= 0) {
        fprintf(stderr, "interval must be greater than zero\n");
        return 1;
    }
    bpu_context.log_events = enable_bpu_log;

    metrics = calloc(MAX_PIDS, sizeof(*metrics));
    if (!metrics) {
        fprintf(stderr, "failed to allocate metrics buffer\n");
        return 1;
    }
    int ret = cpu_collector_init(&collector, "sched_trace.bpf.o");
    if (ret < 0) {
        fprintf(stderr, "failed to initialize CPU collector: %s\n", strerror(-ret));
        free(metrics);
        return 1;
    }

    ret = flamegraph_collector_init(&fg_collector, "flamegraph.bpf.o");
    if (ret < 0) {
        fprintf(stderr, "failed to initialize flamegraph collector: %s\n", strerror(-ret));
        cpu_collector_destroy(&collector);
        free(metrics);
        return 1;
    }

    ret = mem_trace_collector_init(&mem_collector, "mem.bpf.o",handle_mem_leak_event);
    if (ret < 0) {
        fprintf(stderr, "failed to initialize memory collector: %s\n", strerror(-ret));
        flamegraph_collector_destroy(&fg_collector);
        cpu_collector_destroy(&collector);
        free(metrics);
        return 1;
    }
    g_mem_collector = &mem_collector;

    ret = bpu_trace_collector_init(&bpu_collector, "bpu.bpf.o",
                                   handle_bpu_event, &bpu_context);
    if (ret < 0) {
        fprintf(stderr, "[bpu] initialization failed: %s; BPU disabled\n",
                strerror(-ret));
    } else {
        bpu_enabled = 1;
    }
    if (target_pids[0] > 0) {
        pids_count = 1;
        ret = cpu_collector_set_filter_pids(&collector, target_pids, 1);
        printf("[INFO] monitoring specific PID: %d\n", target_pids[0]);

        // mem_trace_collector_add_pid(&mem_collector, target_pids[0]);
        mem_trace_collector_add_pid_recursive(&mem_collector, target_pids[0]);
        if (bpu_enabled)
            bpu_trace_collector_add_pid_recursive(&bpu_collector, target_pids[0]);
        printf("[INFO] monitoring specific PID: %d (with all its threads)\n", target_pids[0]);
    } else {
        pids_count = scan_asw_pids(asw_dir, target_pids, MAX_PIDS);
        ret = cpu_collector_set_filter_pids(&collector, target_pids,
                                            (size_t)pids_count);
        for (int i = 0; i < pids_count; i++) {
            // mem_trace_collector_add_pid(&mem_collector, target_pids[i]);
            mem_trace_collector_add_pid_recursive(&mem_collector, target_pids[i]);
            if (bpu_enabled)
                bpu_trace_collector_add_pid_recursive(&bpu_collector, target_pids[i]);
        printf("[INFO] monitoring scanned %d PIDs from %s\n", pids_count, asw_dir);
    }
    }
    if (ret < 0) {
        fprintf(stderr, "failed to configure initial PID filter: %s\n",
                strerror(-ret));
        if (bpu_enabled)
            bpu_trace_collector_destroy(&bpu_collector);
        mem_trace_collector_destroy(&mem_collector);
        flamegraph_collector_destroy(&fg_collector);
        cpu_collector_destroy(&collector);
        free(metrics);
        return 1;
    }
    time_t last_print_stat = get_monotonic_sec();
    printf("[INFO] starting CPU and memory monitoring loop (interval=%ds, thresh_us=%llu, thresh_cpu=%.2f%%)\n", interval, thresh_us, thresh_cpu);
    while (!g_stop) {
        // sleep((unsigned int)interval);
        if (g_stop)
            break;
        time_t now = get_monotonic_sec();

        // ret = cpu_monitor(target_pids, pids_count, &collector, metrics, &metric_count, enable_cpu_log);
        // if (ret < 0) {
        //     fprintf(stderr, "CPU collection failed: %s\n", strerror(-ret));
        //     continue;
        // }
        // for (size_t i = 0; i < metric_count; i++) {
        //     if (metrics[i].p99_us > thresh_us || metrics[i].cpu_percent > thresh_cpu) {
        //         if (now - last_trigger_time >= FLAMEGRAPH_COOLDOWN_SEC) {
        //             trigger_flamegraph(&fg_collector, metrics[i].pid, 15, 99, enable_fg_log);
        //             last_trigger_time = now;
        //         }
        //         break;
        //     }
        // }

        /* A. 阶段二诊断超时自动退出检查 (30 秒后卸载 Uprobe) */
        if (g_mem_diagnosing && (now - g_mem_diag_start_ts >= MEM_DIAGNOSE_DURATION_SEC)) {
            printf("\n[INFO] 30 秒诊断窗口结束，自动卸载 Uprobe 探针，恢复常态低开销监控...\n");
            mem_trace_collector_dump_leaks(&mem_collector);
            mem_trace_collector_disable_uprobes(&mem_collector);
            g_mem_diagnosing = 0;
        }

        /* B. 轮询消费阶段二 RingBuffer (100ms 超时) */
        mem_trace_collector_poll(&mem_collector, 100);
        if (bpu_enabled)
            bpu_trace_collector_poll(&bpu_collector, 0);

        /* C. 定时统计与异常判定引擎 (每 interval 秒执行一次) */
        if (now - last_print_stat >= interval) {
            last_print_stat = now;

            if (bpu_enabled && enable_bpu_log) {
                __u64 sample_ts_ns = get_monotonic_ns();

                bpu_trace_collector_dump_stats(&bpu_collector, target_pids,
                                               pids_count);
                bpu_trace_collector_dump_sysfs(&bpu_collector, sample_ts_ns);
                bpu_trace_collector_dump_quality(&bpu_collector);
            }
            for (int i = 0; i < pids_count; i++) {
                __u32 pid = target_pids[i];
                struct mem_stat cur_stat;

                if (mem_trace_collector_get_stats(&mem_collector, pid, &cur_stat) == 0) {
                    if (enable_mem_log) {
                        // printf("[MEM_STAT] PID:%u | mmap :%.2f MB (counts: %llu) | page faults: %llu\n",
                        //        pid,
                        //        (double)cur_stat.mmap_bytes / (1024.0 * 1024.0),
                        //        cur_stat.mmap_count,
                        //        cur_stat.page_fault_count);
                    }

                    /* 🚀 用户态异常判定：计算本周期增量 */
                    __u64 delta_bytes = cur_stat.mmap_bytes - g_prev_stats[i].mmap_bytes;
                    __u64 delta_faults = cur_stat.page_fault_count - g_prev_stats[i].page_fault_count;

                    // 第一次初始化基准
                    if (g_prev_stats[i].mmap_bytes == 0 && g_prev_stats[i].page_fault_count == 0) {
                        g_prev_stats[i] = cur_stat;
                        continue;
                    }
                    g_prev_stats[i] = cur_stat;

                    /* 触发异常条件：虚拟内存暴增 > 20MB 或 缺页暴增 > 300 次 */
                    if ((delta_bytes >= MEM_THRESHOLD_DELTA_BYTES || delta_faults >= MEM_THRESHOLD_DELTA_FAULTS) && !g_mem_diagnosing) {
                        printf("\n[⚠️ 内存异常触发] PID:%u 周期内虚拟内存增长: %.2f MB, 缺页增加: %llu 次! 启动阶段二精细排查 30 秒...\n",
                               pid, (double)delta_bytes / (1024.0 * 1024.0), delta_faults);
                        // mem_trace_collector_dump_leaks(&mem_collector);
                        if (mem_trace_collector_enable_uprobes(&mem_collector, LIBC_PATH) == 0) {
                            g_mem_diagnosing = 1;
                            g_mem_diag_start_ts = now;
                            printf("[mem] Uprobe attached, start monitoring malloc/free...\n");
                        }
                    }
                }
            }
        }
    }
    g_mem_collector = NULL;
    if (bpu_enabled)
        bpu_trace_collector_destroy(&bpu_collector);
    mem_trace_collector_destroy(&mem_collector);
    flamegraph_collector_destroy(&fg_collector);
    cpu_collector_destroy(&collector);
    free(metrics);
    return 0;
}
