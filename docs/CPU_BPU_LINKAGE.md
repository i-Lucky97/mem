# J6M CPU-BPU 联合监控说明

## 1. 阶段目标

`cpu_bpu` 分支继承 `bpu` 分支的全部功能，在不删除原 CPU、内存、火焰图和 BPU 监控逻辑的前提下，增加目标线程 CPU 调度事件与 BPU 任务生命周期的关联。

本阶段只输出事件、时间戳、时延和数据质量，不判断这些数据属于哪一种性能问题。

## 2. 模块与数据流

| 文件 | 职责 |
| --- | --- |
| `cpu_bpu.bpf.c` | 采集目标 TID 的 `sched_wakeup`、`sched_switch`，输出 wakeup/switch-in/switch-out |
| `cpu_bpu_trace_loader.c/.h` | 加载调度 BPF、挂载 tracepoint、建立 `tid -> tgid` 白名单、消费调度事件 |
| `cpu_bpu_correlator.c/.h` | 用固定容量状态表关联 CPU 与 BPU 事件并生成时间线 |
| `data.h` | CPU 调度事件、联合时间线、有效位和质量计数 ABI |
| `main.c` | 增量加入 `-X`、初始化、线程注册、轮询、flush、输出和逆序销毁 |
| `tests/cpu_bpu_correlator_test.c` | 完整时间线、跨 Ring Buffer 乱序和强制 flush 行为测试 |

```text
sched tracepoints -> cpu_sched_events --+
                                        |
BPU kprobes       -> bpu_events --------+-> cpu_bpu_correlator
                                                |
                                                +-> CPU_BPU_TIMELINE
                                                +-> CPU_BPU_QUALITY
```

BPU collector 保持第一阶段接口不变。它的标准化事件回调同时支持原始 `-B` 输出和 `-X` 关联；CPU 调度 collector 是独立对象，`-X` 未开启时不会加载 `cpu_bpu.bpf.o`。

## 3. CPU 调度采集

### 3.1 过滤键

用户态先从 `/proc/<pid>/status` 读取真实 TGID，再枚举 `/proc/<tgid>/task`。BPF map `monitored_threads` 的键是 TID，值是 TGID：

```text
monitored_threads[tid] = tgid
```

因此 tracepoint 不需要读取私有 `task_struct` 字段，也能在事件中携带进程维度和线程维度身份。当前线程集在启动时登记；运行期间新建的线程需要后续重新登记，当前实现不会自动追踪线程创建。TGID 解析或 `/proc/<tgid>/task` 枚举失败会返回错误并输出不完整注册日志，不会静默声称全部线程已经登记。

### 3.2 事件定义

| 事件 | 记录内容 |
| --- | --- |
| `CPU_SCHED_WAKEUP` | 线程进入可运行状态的时间、事件发生 CPU |
| `CPU_SCHED_SWITCH_IN` | 线程实际获得 CPU 的时间、调度等待时间、当前/前一 CPU |
| `CPU_SCHED_SWITCH_OUT` | 线程离开 CPU 的时间和本次运行片段 |

BPF map `cpu_thread_states` 按 TID 保存最近的 enqueue、run-start 和 CPU。Ring Buffer 只输出已登记线程。质量 map `cpu_sched_quality` 记录：

- `ringbuf_drops`：Ring Buffer 预留失败。
- `map_update_failures`：线程状态 map 创建失败。
- `missing_wakeups`：switch-in 前没有可用 wakeup。
- `missing_run_starts`：switch-out 前没有可用 run-start。

### 3.3 tracepoint ABI 前提

`cpu_bpu.bpf.c` 使用 J6M ARM64 原始 tracepoint 上下文布局，不硬编码 `task_struct`。部署前必须在目标内核核对字段顺序：

```sh
sudo cat /sys/kernel/tracing/events/sched/sched_wakeup/format
sudo cat /sys/kernel/tracing/events/sched/sched_switch/format
```

代码只读取 `sched_wakeup` 前部稳定的 `comm/pid/prio`，不依赖其后的 `success/target_cpu`；`sched_switch` 预期依次包含 `prev_comm/prev_pid/prev_prio/prev_state/next_comm/next_pid/next_prio`。如果 J6M BSP 的 tracefs 格式不同，应同步修改两个 `cpu_bpu_*_ctx`，否则字段偏移错误会造成无事件或错误 TID。目标机若有可用 BTF，后续可改成 BTF tracepoint 以降低布局依赖。

## 4. 联合时间线

### 4.1 事件顺序

```text
CPU wakeup -> CPU switch-in -> BPU submit -> BPU start -> BPU done
                                                        |
                                                        +-> callback wakeup
                                                            -> callback switch-in
                                                            -> next BPU submit
```

每个 BPU 任务以 `job_id` 为主键。submit 时冻结 `tgid + origin_tid`；start/done 即使发生在驱动工作线程中，也不能覆盖来源身份。BPU 任务键的驱动 ABI 前提见 `docs/BPU_MONITORING.md`。

`window_id` 在 submit 时冻结，按 `main.c` 的 `-i` 周期递增；`timeline_id` 是本次进程运行内的单调记录编号。跨窗口完成的任务仍归属其提交窗口。

CPU tracepoint 先用 TID 查询内核白名单中的 TGID，用户态线程状态再以 `TGID + TID` 复合键保存。这样 TID 被另一个进程复用时不会继承旧进程的调度历史。一个来源线程可以有多个在途 BPU 任务；实现不使用“每进程单任务”假设。

### 4.2 原始时间戳

`struct cpu_bpu_timeline` 保留以下单调时钟纳秒时间戳：

| 字段 | 含义 |
| --- | --- |
| `cpu_wakeup_ts` | 提交前最近一次有效 wakeup |
| `cpu_run_ts` | 提交前最近一次 switch-in |
| `bpu_submit_ts` | BPU 提交 |
| `bpu_start_ts` | BPU 开始执行 |
| `bpu_done_ts` | BPU 完成 |
| `callback_wakeup_ts` | 完成后来源线程首次可唯一关联的 wakeup |
| `callback_run_ts` | 完成后来源线程首次可唯一关联的 switch-in |
| `next_submit_ts` | 同一来源线程的下一次 BPU submit |

CPU 与 BPU 使用 `bpf_ktime_get_ns()`；用户态 flush 使用 `CLOCK_MONOTONIC`，属于同一单调时间基准。

### 4.3 派生数据

内部单位均为纳秒，文本输出换算为微秒：

| 输出字段 | 公式 |
| --- | --- |
| `sched_us` | `(cpu_run_ts - cpu_wakeup_ts) / 1000` |
| `cpu_before_submit_us` | `(bpu_submit_ts - cpu_run_ts) / 1000` |
| `bpu_wait_us` | `(bpu_start_ts - bpu_submit_ts) / 1000` |
| `bpu_run_us` | `(bpu_done_ts - bpu_start_ts) / 1000` |
| `bpu_total_us` | `(bpu_done_ts - bpu_submit_ts) / 1000` |
| `done_to_cb_us` | `(callback_run_ts - bpu_done_ts) / 1000` |
| `done_to_next_us` | `(next_submit_ts - bpu_done_ts) / 1000` |
| `submit_gap_us` | `(next_submit_ts - bpu_submit_ts) / 1000` |

只有两个端点都存在且时间顺序不逆转时才设置对应有效位。合法的零时延仍是有效数据；缺事件不会被填成“有效的 0”。

`migrations` 统计 submit 到 next-submit（没有 next-submit 时到 callback-run 或 done）之间来源线程 switch-in CPU 发生变化的次数。

## 5. 有效位与质量位

`valid_mask` 逐字段说明哪些原始时间戳和派生值可用：

| 位名 | 数据 |
| --- | --- |
| `CPU_BPU_VALID_CPU_WAKEUP` | `cpu_wakeup_ts` |
| `CPU_BPU_VALID_CPU_RUN` | `cpu_run_ts` |
| `CPU_BPU_VALID_BPU_SUBMIT/START/DONE` | 三个 BPU 阶段时间戳 |
| `CPU_BPU_VALID_CALLBACK_WAKEUP/RUN` | 回调 CPU 时间戳 |
| `CPU_BPU_VALID_NEXT_SUBMIT` | 下一次提交时间戳 |
| `CPU_BPU_VALID_CPU_SCHED_DELAY` | CPU 调度等待时延 |
| `CPU_BPU_VALID_CPU_RUN_BEFORE_SUBMIT` | CPU 运行到 BPU 提交时延 |
| `CPU_BPU_VALID_BPU_WAIT/RUN/TOTAL` | BPU 三类时延 |
| `CPU_BPU_VALID_DONE_TO_CALLBACK_RUN` | 完成到回调运行时延 |
| `CPU_BPU_VALID_DONE_TO_NEXT_SUBMIT` | 完成到下一次提交时延 |
| `CPU_BPU_VALID_SUBMIT_GAP` | 相邻提交间隔 |
| `CPU_BPU_VALID_SUBMIT_CPU/CALLBACK_CPU/BPU_CORE` | 对应核心编号 |
| `CPU_BPU_VALID_CPU_MIGRATIONS` | 迁核计数覆盖完整 |

`quality_flags` 描述该条时间线的关联条件：

- `CPU_BPU_QUALITY_FALLBACK_JOB_ID`：BPU 使用了回退任务键。
- `CPU_BPU_QUALITY_AMBIGUOUS_CALLBACK`：同一 TID 有多个已完成任务，无法唯一分配回调事件。
- `CPU_BPU_QUALITY_STALE_FLUSH`：完成后超过 5 秒仍无下一次提交，按超时输出。
- `CPU_BPU_QUALITY_FORCED_FLUSH`：程序退出或任务键复用时强制输出。
- `CPU_BPU_QUALITY_CAPACITY_EVICTION`：固定状态表容量压力导致输出。
- `CPU_BPU_QUALITY_CALLBACK_BY_SOURCE_TID`：回调按来源 TID 的首次调度候选关联，不是驱动提供的直接 job-to-callback 关系。

## 6. 并发、乱序与内存边界

关联器不做无限内存分配：

| 状态 | 固定容量 |
| --- | --- |
| 活跃来源线程 | 2048 |
| 活跃/已完成任务 | 4096 |
| 每线程最近调度点 | 32 |

线程和任务使用开放寻址表。容量满时优先输出最旧的已完成任务；没有已完成任务可淘汰时丢弃最旧的不完整任务，并增加质量计数。

CPU 和 BPU 是两个独立 Ring Buffer，用户态收到事件的先后顺序不一定等于时间戳顺序。每线程保留最近 32 个 wakeup/switch-in 点：

1. submit 到达时选择时间戳不晚于 submit 的最近 switch-in/wakeup。
2. done 到达时可从历史中选择时间戳不早于 done 的首次回调 wakeup/switch-in。
3. 历史已覆盖且顺序有效时才设置迁核有效位。
4. next-submit 已到但 callback switch-in 尚未消费时，旧 job 保留到 callback 到达；若始终缺失，则在 5 秒超时或退出时输出。

同一 TID 同时存在多个已完成任务时，单个 CPU 回调无法证明属于哪个 job。实现增加 `ambiguous_callbacks` 并保留对应派生字段无效，不制造确定性关联。
当前实现还假设提交线程会处理完成后的工作。如果业务把 BPU 完成通知交给另一个专用线程，来源 TID 上的 wakeup/switch-in 不能代表真实回调；这时应依据应用队列、futex、eventfd 或驱动完成事件增加显式的跨线程关联键。在此之前，必须结合 `CPU_BPU_QUALITY_CALLBACK_BY_SOURCE_TID` 解释相关时延。

## 7. 命令行与输出

```sh
sudo ./monitor -p <TGID> -X -i 5
```

- `-X`：加载 CPU 调度联动并输出完整时间线与质量数据。
- `-B`：额外输出第一阶段原始 BPU 事件和 BPU 周期数据。
- `-L`：打开原有全部日志，同时包含 `-B` 和 `-X`。

时间线示例：

```text
[CPU_BPU_TIMELINE] id=1 window=1 job=0xffff... tgid=120 tid=128 valid=0xfffff quality=0x0 wake_ns=... run_ns=... submit_ns=... start_ns=... done_ns=... cb_run_ns=... next_submit_ns=... sched_us=... bpu_wait_us=... bpu_run_us=... bpu_total_us=...
```

质量示例：

```text
[CPU_BPU_QUALITY] cpu_ringbuf_drops=0 cpu_map_failures=0 missing_wakeups=0 missing_run_starts=0 cpu_events=... bpu_events=... timelines=... unmatched_bpu=... duplicate_jobs=... ambiguous_callbacks=... reversed_ts=... thread_evictions=... job_evictions=... incomplete_drops=... stale_flushes=... forced_flushes=...
```

周期质量行在原 `-i` 间隔输出；退出时先强制 flush 已完成任务，再输出一次质量并销毁调度 collector，最后销毁 BPU collector。

## 8. 构建

使用 J6M SDK 和目标内核 UAPI 编译新增 BPF 对象：

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
  -I<libbpf-include> -I<kernel-uapi-include> \
  -c cpu_bpu.bpf.c -o cpu_bpu.bpf.o
```

用户态构建需在第一阶段源文件基础上加入：

```text
cpu_bpu_trace_loader.c
cpu_bpu_correlator.c
```

并继续链接原工程使用的 `libbpf`、`libelf` 和 `zlib`。运行目录必须同时存在 `bpu.bpf.o` 与 `cpu_bpu.bpf.o`。

## 9. J6M 验收步骤

1. 核对 sched tracepoint format 与 `cpu_bpu.bpf.c` 上下文结构一致。
2. 按第一阶段文档确认 BPU 三个驱动符号和首参任务键。
3. 启动 `sudo ./monitor -p <TGID> -X -B -i 5`。
4. 确认 `[cpu_bpu] scheduler collector ready`，且目标线程登记数量合理。
5. 业务运行后确认 `cpu_events`、`bpu_events` 和 `timelines` 均增长。
6. 对同一条记录检查原始时间戳单调关系，再根据 `valid_mask` 检查派生值。
7. 对照 `perf sched`、tracefs 或 ftrace 抽样核对 wakeup/switch-in 时间。
8. 并发提交压力下观察 Ring Buffer 丢弃、歧义、容量淘汰和不完整任务计数。
9. 发送 SIGINT，确认剩余已完成任务带 forced-flush 质量位输出，程序正常释放。

Windows 主机测试验证了纯 C 关联逻辑、接口编译和主循环调用顺序；它不验证 eBPF verifier、J6M tracepoint 布局、驱动符号或板端真实时延。这些项目必须在目标机完成。
