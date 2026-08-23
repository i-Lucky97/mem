#include "mem_trace_loader.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>

static int handle_leak_event(void *ctx, void *data, size_t size)
{
    struct mem_trace_collector *collector = ctx;
    if (collector && collector->on_leak_cb) {
        collector->on_leak_cb((struct mem_leak_event *)data);
    }
    return 0;
}

/* 挂载阶段一 Tracepoint (常态常驻，开销 < 0.5%) */
static int attach_tracepoints(struct mem_trace_collector *collector)
{
    struct bpf_program *prog;

    /* 1. 挂载 page_fault_user */
    prog = bpf_object__find_program_by_name(collector->obj, "trace_page_fault_user");
    if (!prog) {
        fprintf(stderr, "[mem] failed to find trace_page_fault_user\n");
        return -1;
    }
    collector->tp_pf_link = bpf_program__attach(prog);
    if (!collector->tp_pf_link) {
        fprintf(stderr, "[mem] failed to attach page_fault_user\n");
        return -1;
    }

    /* 2. 挂载 sys_enter_mmap */
    prog = bpf_object__find_program_by_name(collector->obj, "trace_sys_enter_mmap");
    if (!prog) {
        fprintf(stderr, "[mem] failed to find trace_sys_enter_mmap\n");
        return -1;
    }
    collector->tp_mmap_link = bpf_program__attach(prog);
    if (!collector->tp_mmap_link) {
        fprintf(stderr, "[mem] failed to attach sys_enter_mmap\n");
        return -1;
    }

    return 0;
}

/* 动态挂载阶段二 Uprobe (异常时按需启动) */
int mem_trace_collector_enable_uprobes(struct mem_trace_collector *collector, const char *libc_path)
{
    struct bpf_program *prog;
    const char *target_libc = libc_path ? libc_path : "/usr/lib/aarch64-linux-gnu/libc.so.6";

    if (!collector || !collector->obj)
        return -EINVAL;

    /* 若已挂载则先卸载，防止重复挂载 */
    mem_trace_collector_disable_uprobes(collector);

    /* 1. malloc entry */
    prog = bpf_object__find_program_by_name(collector->obj, "trace_malloc_enter");
    if (prog) {
        collector->up_malloc_enter_link = bpf_program__attach_uprobe(prog, false, -1, target_libc, 0);
        if (!collector->up_malloc_enter_link) {
            fprintf(stderr, "[mem] failed to attach trace_malloc_enter uprobe\n");
            goto err;
        }
    }

    /* 2. malloc exit (uretprobe) */
    prog = bpf_object__find_program_by_name(collector->obj, "trace_malloc_exit");
    if (prog) {
        collector->up_malloc_exit_link = bpf_program__attach_uprobe(prog, true, -1, target_libc, 0);
        if (!collector->up_malloc_exit_link) {
            fprintf(stderr, "[mem] failed to attach trace_malloc_exit uretprobe\n");
            goto err;
        }
    }

    /* 3. free entry */
    prog = bpf_object__find_program_by_name(collector->obj, "trace_free_enter");
    if (prog) {
        collector->up_free_enter_link = bpf_program__attach_uprobe(prog, false, -1, target_libc, 0);
        if (!collector->up_free_enter_link) {
            fprintf(stderr, "[mem] failed to attach trace_free_enter uprobe\n");
            goto err;
        }
    }

    printf("[mem] Dynamic Uprobes attached successfully on %s\n", target_libc);
    return 0;

err:
    mem_trace_collector_disable_uprobes(collector);
    return -1;
}

/* 动态卸载阶段二 Uprobe */
int mem_trace_collector_disable_uprobes(struct mem_trace_collector *collector)
{
    if (!collector)
        return -EINVAL;

    if (collector->up_malloc_enter_link) {
        bpf_link__destroy(collector->up_malloc_enter_link);
        collector->up_malloc_enter_link = NULL;
    }
    if (collector->up_malloc_exit_link) {
        bpf_link__destroy(collector->up_malloc_exit_link);
        collector->up_malloc_exit_link = NULL;
    }
    if (collector->up_free_enter_link) {
        bpf_link__destroy(collector->up_free_enter_link);
        collector->up_free_enter_link = NULL;
    }
    return 0;
}

/* 初始化收集器 */
int mem_trace_collector_init(struct mem_trace_collector *collector,
                             const char *bpf_obj_path,
                             void (*leak_cb)(struct mem_leak_event *))
{
    if (!collector || !bpf_obj_path)
        return -EINVAL;

    memset(collector, 0, sizeof(*collector));
    collector->on_leak_cb = leak_cb;

    /* 1. 打开并加载 BPF 字节码 */
    collector->obj = bpf_object__open_file(bpf_obj_path, NULL);
    if (libbpf_get_error(collector->obj)) {
        fprintf(stderr, "[mem] failed to open bpf object: %s\n", bpf_obj_path);
        collector->obj = NULL;
        return -1;
    }

    if (bpf_object__load(collector->obj) < 0) {
        fprintf(stderr, "[mem] failed to load bpf object\n");
        bpf_object__close(collector->obj);
        collector->obj = NULL;
        return -1;
    }

    /* 2. 获取 Map FDs (与 mem.bpf.c 严格对齐) */
    collector->monitored_pids_fd = bpf_object__find_map_fd_by_name(collector->obj, "monitored_pids");
    collector->mem_stats_fd      = bpf_object__find_map_fd_by_name(collector->obj, "mem_stats");
    collector->leak_events_fd    = bpf_object__find_map_fd_by_name(collector->obj, "leak_events");

    if (collector->monitored_pids_fd < 0 || collector->mem_stats_fd < 0 ||
         collector->leak_events_fd < 0) {
        fprintf(stderr, "[mem] failed to find required maps in mem.bpf.c\n");
        goto err_close;
    }

    /* 3. 创建持久的 Ring Buffer 消费器 */
    collector->leak_events_rb = ring_buffer__new(collector->leak_events_fd, handle_leak_event, collector, NULL);

    if (!collector->leak_events_rb) {
        fprintf(stderr, "[mem] failed to create ringbuffer consumers\n");
        goto err_close;
    }

    /* 4. 挂载阶段一常态 Tracepoints */
    if (attach_tracepoints(collector) < 0)
        goto err_close;

    printf("[mem] memory trace collector initialized successfully\n");
    return 0;

err_close:
    mem_trace_collector_destroy(collector);
    return -1;
}

/* 添加监控 PID */
int mem_trace_collector_add_pid(struct mem_trace_collector *collector, __u32 pid)
{
    if (!collector || collector->monitored_pids_fd < 0 || collector->mem_stats_fd < 0)
        return -EINVAL;

    __u8 enable = 1;
    bpf_map_update_elem(collector->monitored_pids_fd, &pid, &enable, BPF_ANY);

    /* 必须同时向 mem_stats 插入一条初始记录，确保用户态能正常 lookup */
    struct mem_stat init_stat;
    memset(&init_stat, 0, sizeof(init_stat));
    bpf_map_update_elem(collector->mem_stats_fd, &pid, &init_stat, BPF_NOEXIST);

    return 0;
}

/* 删除监控 PID */
int mem_trace_collector_del_pid(struct mem_trace_collector *collector, __u32 pid)
{
    if (!collector || collector->monitored_pids_fd < 0)
        return -EINVAL;

    bpf_map_delete_elem(collector->monitored_pids_fd, &pid);
    bpf_map_delete_elem(collector->mem_stats_fd, &pid);
    return 0;
}

/* 轮询消费事件 */
int mem_trace_collector_poll(struct mem_trace_collector *collector, int timeout_ms)
{
    if (!collector || !collector->leak_events_rb)
        return 0;
    return ring_buffer__poll(collector->leak_events_rb, timeout_ms);
}

/* 获取 PID 的常态统计值 */
int mem_trace_collector_get_stats(struct mem_trace_collector *collector,
                                  __u32 pid,
                                  struct mem_stat *stat)
{
    if (!collector || !stat || collector->mem_stats_fd < 0)
        return -EINVAL;

    struct mem_stat val;
    if (bpf_map_lookup_elem(collector->mem_stats_fd, &pid, &val) == 0) {
        *stat = val;
        return 0;
    }

    memset(stat, 0, sizeof(*stat));
    return -1; // 即使内核还没来得及累加，也返回 0 正常打印
}

/* 优雅销毁并释放所有资源 */
int mem_trace_collector_destroy(struct mem_trace_collector *collector)
{
    if (!collector)
        return -EINVAL;

    /* 卸载阶段二 Uprobes */
    mem_trace_collector_disable_uprobes(collector);

    /* 卸载阶段一 Tracepoints */
    if (collector->tp_pf_link) {
        bpf_link__destroy(collector->tp_pf_link);
        collector->tp_pf_link = NULL;
    }
    if (collector->tp_mmap_link) {
        bpf_link__destroy(collector->tp_mmap_link);
        collector->tp_mmap_link = NULL;
    }

    /* 释放 Ring Buffers */
    if (collector->leak_events_rb) {
        ring_buffer__free(collector->leak_events_rb);
        collector->leak_events_rb = NULL;
    }

    /* 关闭 BPF 对象 */
    if (collector->obj) {
        bpf_object__close(collector->obj);
        collector->obj = NULL;
    }

    return 0;
}

int mem_trace_collector_add_pid_recursive(struct mem_trace_collector *collector, __u32 pid)
{
    if (!collector || collector->monitored_pids_fd < 0 || collector->mem_stats_fd < 0)
        return -EINVAL;

    char task_path[256];
    snprintf(task_path, sizeof(task_path), "/proc/%u/task", pid);

    DIR *dir = opendir(task_path);
    if (!dir) {
        /* 如果该进程只有单线程，或者进程刚退出，退化为直接添加主 PID/TGID */
        __u8 enable = 1;
        bpf_map_update_elem(collector->monitored_pids_fd, &pid, &enable, BPF_ANY);
        
        struct mem_stat init_stat = {0};
        bpf_map_update_elem(collector->mem_stats_fd, &pid, &init_stat, BPF_NOEXIST);
        return 0;
    }

    struct dirent *entry;
    int count = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.')
            continue;

        __u32 tid = (__u32)atoi(entry->d_name);
        if (tid > 0) {
            __u8 enable = 1;
            /* 1. 将每一个子线程 TID 写入 monitored_pids Map */
            bpf_map_update_elem(collector->monitored_pids_fd, &tid, &enable, BPF_ANY);
            count++;
        }
    }
    closedir(dir);

    /* 2. 同时为主进程 TGID 初始化一份 mem_stat 统计条目（用于用户态按 PID 读取） */
    struct mem_stat init_stat = {0};
    bpf_map_update_elem(collector->mem_stats_fd, &pid, &init_stat, BPF_NOEXIST);

    printf("[mem] 成功为 PID %u 扫描并绑定了 %d 个子线程 TID 到 eBPF 过滤网\n", pid, count);
    return 0;
}

int mem_trace_collector_dump_leaks(struct mem_trace_collector *collector)
{
    if (!collector || collector->obj == NULL) {
        fprintf(stderr, "[mem] invalid collector for dump_leaks\n");
        return -1;
    }

    // 1. 获取 active_allocs (活跃内存分配表) 的文件描述符
    int active_allocs_fd = bpf_object__find_map_fd_by_name(collector->obj, "active_allocs");
    if (active_allocs_fd < 0) {
        fprintf(stderr, "[mem] failed to find active_allocs map\n");
        return -1;
    }

    // 2. 获取 stack_traces (调用栈存储 Map) 的文件描述符
    int stack_traces_fd = bpf_object__find_map_fd_by_name(collector->obj, "stack_traces");
    if (stack_traces_fd < 0) {
        fprintf(stderr, "[mem] warning: failed to find stack_traces map, callstacks will be omitted\n");
    }

    printf("\n[mem] ========== DUMPING ACTIVE ALLOCATIONS (MEMORY LEAKS) ==========\n");
    printf("%-8s %-8s %-18s %-10s %-10s\n", "PID", "TID", "ADDR", "SIZE(Bytes)", "AGE(sec)");
    printf("-----------------------------------------------------------------------\n");

    __u64 current_key = 0;
    __u64 next_key = 0;
    struct alloc_info value;
    int leak_count = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now_ns = ts.tv_sec * 1000000000ULL + ts.tv_nsec; // 用于计算存活时间 (Age)

    // 3. 正确以 __u64 (ptr) 作为 Key 进行迭代遍历
    while (bpf_map_get_next_key(active_allocs_fd, &current_key, &next_key) == 0) {
        if (bpf_map_lookup_elem(active_allocs_fd, &next_key, &value) == 0) {
            
            // 计算内存块存活时间（秒）
            __u64 age_sec = (value.timestamp_ns > 0) ? (now_ns - value.timestamp_ns) / 1000000000ULL : 0;

            printf("%-8u %-8u 0x%016llx %-10llu %-10llu\n",
                   value.pid,
                   value.tid,
                   next_key,    // 内存指针地址 ptr
                   value.size,  // 申请大小
                   age_sec      // 存活时间
            );

            // 4. 如果有 stack_traces map 且 stack_id 有效，反解出调用栈指令地址
            if (stack_traces_fd >= 0 && value.stack_id >= 0) {
                __u64 ip[MAX_STACK_DEPTH] = {};
                if (bpf_map_lookup_elem(stack_traces_fd, &value.stack_id, ip) == 0) {
                    printf("      [Callstack Frames] (Stack ID: %d):\n", value.stack_id);
                    for (int j = 0; j < MAX_STACK_DEPTH; j++) {
                        if (ip[j] == 0) break;
                        printf("        #%02d  0x%016llx\n", j, ip[j]);
                    }
                }
            }
            leak_count++;
        }
        // 推进到下一个哈希桶 Key
        current_key = next_key;
    }

    printf("-----------------------------------------------------------------------\n");
    printf("[mem] 统计完成：当前残留未释放的孤儿内存块共 %d 个。\n", leak_count);
    printf("=======================================================================\n\n");

    return 0;
}