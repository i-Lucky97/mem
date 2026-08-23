# J6M BPU/CPU 资源监控三阶段设计

## 1. 目标

在现有监控程序上增量增加 J6M BPU 资源观测能力，并按三个连续 Git 分支交付：

1. `bpu`：只实现 BPU 事件、BPU 核心状态和进程级累计数据。
2. `cpu_bpu`：从 `bpu` 继承，增加 CPU 调度事件与 BPU 任务事件的同一时间线关联。
3. `cpu_bpu_stats`：从 `cpu_bpu` 继承，增加窗口统计和退出时汇总，只输出数据，不做问题类型判断。

现有 `main.c`、内存监控、CPU 监控和火焰图代码必须保留。对 `main.c` 的修改只允许增加头文件、参数、初始化、轮询、输出和销毁调用，不删除原有流程。

## 2. 非目标

- 不在第三阶段判断“CPU 饥饿”“BPU 拥塞”“频率异常”等问题类型。
- 不改变现有内存异常触发、CPU 采集或火焰图策略。
- 不把板端私有内核结构体布局硬编码进公共数据结构。
- 不承诺在缺少 J6M 内核符号、BTF 或 BPU sysfs 节点时生成不存在的数据；缺失项必须显式标记为不可用。

## 3. 分支和提交关系

```text
main
  └── bpu
        └── cpu_bpu
              └── cpu_bpu_stats
```

每个分支都包含可独立阅读的说明文档：

| 分支 | 说明文档 | 内容 |
| --- | --- | --- |
| `bpu` | `docs/BPU_MONITORING.md` | BPU 探针、sysfs、字段、参数、部署和验证 |
| `cpu_bpu` | `docs/CPU_BPU_LINKAGE.md` | CPU/BPU 时间线、关联键、派生时延和数据质量 |
| `cpu_bpu_stats` | `docs/CPU_BPU_STATISTICS.md` | 统计口径、窗口、分位数、输出格式和示例 |

后续分支通过继承保留前一阶段的源码和文档。每一阶段至少包含一个功能提交；文档与对应阶段代码一起验证。

## 4. 总体架构

```text
J6M kernel
  ├── BPU submit/start/done kprobe
  ├── sched_wakeup/sched_switch tracepoint
  └── /sys/devices/system/bpu/bpu*/...
          │
          ▼
eBPF maps + ring buffers
          │
          ▼
loader/collector
  ├── PID/TID filter
  ├── event correlation
  ├── periodic sysfs sampling
  └── attachment/data-quality status
          │
          ▼
main.c polling loop
  ├── event output
  ├── interval output
  └── final statistics output
```

所有时间戳统一使用 `bpf_ktime_get_ns()` 对应的单调时钟域。sysfs 样本在用户态读取时记录单调时间戳。持续时间以纳秒保存，输出时统一换算为微秒；频率保留 sysfs 原始单位并在文档中说明。

## 5. 第一阶段：BPU 监控

### 5.1 文件边界

- `bpu.bpf.c`：BPU 内核事件采集、在途任务状态和累计计数。
- `bpu_trace_loader.h`：BPU collector 的稳定用户态接口。
- `bpu_trace_loader.c`：对象加载、探针挂载、PID/TID 过滤、ring buffer 消费和 sysfs 采样。
- `data.h`：内核态与用户态共享的 BPU 事件和统计结构。
- `main.c`：增量加入 BPU 初始化、过滤、轮询、周期输出和释放。
- `tests/bpu_static_check.py`：验证文件、公共 API、BPF map/program 和 `main.c` 接入契约。

### 5.2 BPU 事件

采集三种生命周期事件：

| 事件 | 含义 | 必要字段 |
| --- | --- | --- |
| `SUBMIT` | CPU 线程向 BPU 提交任务 | 时间戳、来源 PID/TID、CPU、任务键 |
| `START` | BPU 开始执行任务 | 时间戳、任务键、BPU 核、排队时延 |
| `DONE` | BPU 完成任务 | 时间戳、任务键、BPU 核、执行时延 |

优先使用驱动传入的任务对象地址或驱动任务编号作为 `job_id`，因为 `START/DONE` 可能运行在内核工作线程上下文中，不能仅使用当前 `pid_tgid` 关联。若板端钩子不能提供稳定任务键，允许退化为来源 PID/TID 关联，但事件必须设置数据质量标志，不能把退化数据伪装成精确关联结果。

探针符号采用“环境变量覆盖 + 已知候选符号”的装载策略：

- `BPU_SUBMIT_SYMBOL`
- `BPU_START_SYMBOL`
- `BPU_DONE_SYMBOL`

用户显式配置优先；未配置时尝试候选符号。初始化日志输出每类探针最终挂载到的符号。某类探针挂载失败时，其对应时延不输出有效值，但 sysfs 采样仍可继续。

### 5.3 BPU 聚合数据

按目标进程累计以下字段：

- `submitted`、`started`、`completed`
- `total/last/max_queue_wait_ns`
- `total/last/max_runtime_ns`
- `last_event_ts`、`last_cpu`、`last_bpu_core`
- ring buffer 丢弃计数、无法关联计数和在途任务数量

排队时延定义为 `start_ts - submit_ts`；执行时延定义为 `done_ts - start_ts`；端到端 BPU 时延定义为 `done_ts - submit_ts`。只有前后事件存在且时间顺序有效时才更新对应时延。

### 5.4 BPU 核心状态

默认从 `/sys/devices/system/bpu` 读取，测试或不同 BSP 可通过 `BPU_SYSFS_ROOT` 覆盖。每个核心采集：

- `ratio`：BPU 利用率
- `queue`：队列深度
- `cur_freq`：当前频率
- `sample_ts_ns`：用户态采样时间
- `valid_mask`：逐字段标记节点是否存在且解析成功

数值 `0` 是合法样本，不能用“全部为 0”判断节点不存在。读取失败应保留错误码或有效位，输出 `valid_mask`，从而区分“真实为 0”和“无数据”。

### 5.5 第一阶段命令行和降级

- `-B`：输出 BPU 事件与周期 BPU 数据。
- `-L`：沿用“打开全部日志”的语义，同时打开 BPU 日志。
- BPU collector 初始化失败不终止原有 CPU/内存监控。
- 没有 BPU kprobe 时保留 sysfs 采样，并输出探针覆盖状态。
- 未指定 `-B` 时不输出高频 BPU 事件，避免改变原程序默认日志量。

## 6. 第二阶段：CPU-BPU 联动

### 6.1 文件边界

- `cpu_bpu.bpf.c`：目标线程的 `sched_wakeup`、`sched_switch` 状态和 CPU 运行片段。
- `cpu_bpu_trace_loader.h/.c`：消费 CPU 与 BPU 事件，维护任务时间线并输出关联记录。
- `data.h`：增加 CPU-BPU 事件、阶段时间戳和数据质量位。
- `main.c`：增量加入 `-X`、collector 初始化、轮询和释放。

第二阶段不改写第一阶段 collector。BPU collector 通过事件回调把标准化事件交给 CPU-BPU correlator；CPU trace collector 独立产生调度事件。这样 BPU 单独监控仍可使用，联动功能也能独立关闭。

### 6.2 时间线

```text
CPU wakeup → CPU scheduled-in → BPU submit → BPU start → BPU done
                                                        │
                                                        └→ CPU wakeup/callback
                                                              → CPU scheduled-in
                                                              → next BPU submit
```

对每个来源任务记录以下时间戳：

- `cpu_wakeup_ts`
- `cpu_run_ts`
- `bpu_submit_ts`
- `bpu_start_ts`
- `bpu_done_ts`
- `callback_wakeup_ts`
- `callback_run_ts`
- `next_submit_ts`

### 6.3 关联键和边界

主关联键为 `job_id`；来源维度为 `tgid + origin_tid`。在 BPU 提交时冻结来源 PID/TID，后续 BPU 工作线程只负责携带 `job_id`，不能覆盖来源身份。

CPU 调度事件按 TID 关联。一个进程允许多个并发 BPU 任务，因此不得只用 PID 保存单一在途状态。状态表达到容量上限时记录丢弃计数，并优先淘汰已完成或超时记录。

### 6.4 派生数据

| 指标 | 计算方式 | 含义 |
| --- | --- | --- |
| `cpu_sched_delay_us` | `cpu_run_ts - cpu_wakeup_ts` | 提交前或回调后的 CPU 就绪等待 |
| `cpu_run_before_submit_us` | `bpu_submit_ts - cpu_run_ts` | CPU 获得运行到提交 BPU 的时间 |
| `bpu_wait_us` | `bpu_start_ts - bpu_submit_ts` | BPU 排队时间 |
| `bpu_run_us` | `bpu_done_ts - bpu_start_ts` | BPU 执行时间 |
| `bpu_total_us` | `bpu_done_ts - bpu_submit_ts` | 单个 BPU 任务端到端时间 |
| `done_to_callback_run_us` | `callback_run_ts - bpu_done_ts` | BPU 完成到 CPU 实际处理回调的时间 |
| `done_to_next_submit_us` | `next_submit_ts - bpu_done_ts` | 流水线下一次提交间隔 |
| `submit_gap_us` | `next_submit_ts - bpu_submit_ts` | 相邻提交节奏 |
| `cpu_migrations` | 相邻运行片段 CPU 不同的次数 | 来源线程迁核次数 |

每个派生字段都带有效位。事件缺失、顺序异常或关联退化时保留原始事件并输出质量标志，不计算无依据的负时延或零时延。

### 6.5 第二阶段输出

- `-X`：输出完整 CPU-BPU 关联时间线。
- `-L`：同时打开联动日志。
- 每条记录包含 `window_id`、`job_id`、PID/TID、各阶段时间戳、派生时延、CPU/BPU 核和 `valid_mask`。
- 输出只陈述事件与时延，不添加问题结论。

## 7. 第三阶段：数据统计

### 7.1 文件边界

- `stats_window.h/.c`：与 eBPF 无关的固定内存统计模块。
- `cpu_bpu_trace_loader.c`：把已验证的派生时延送入统计模块。
- `bpu_trace_loader.c`：把 sysfs 样本送入统计模块。
- `main.c`：增量加入 `-S`、周期快照和退出时最终汇总。

### 7.2 统计口径

时延类指标输出：

- `count`
- `sum`
- `min`
- `max`
- `avg`
- `last`
- `p50`
- `p90`
- `p95`
- `p99`

统计对象包括：`cpu_sched_delay_us`、`cpu_run_before_submit_us`、`bpu_wait_us`、`bpu_run_us`、`bpu_total_us`、`done_to_callback_run_us`、`done_to_next_submit_us` 和 `submit_gap_us`。

状态类指标 `ratio`、`queue`、`cur_freq` 按 BPU 核输出 `sample_count`、`min`、`max`、`avg` 和 `last`。

分位数使用固定桶直方图计算，保证内存不会随运行时长增长。输出值是命中桶的上界，文档和输出元数据标记 `quantile_method=histogram_upper_bound`。只把有效样本纳入统计；缺失样本只增加对应的 `invalid_count`。

### 7.3 窗口和最终汇总

- 窗口长度沿用 `main.c` 的 `-i interval`。
- 每个窗口输出独立 `window_id`、开始/结束单调时间和有效样本数。
- 窗口输出后重置窗口统计，但全程统计继续累计。
- 收到 `SIGINT`/`SIGTERM` 后，在释放 collector 前输出最终汇总。
- 最终输出包含探针挂载状态、事件丢弃数、关联失败数和各字段无效样本数，便于判断数据可信度。

### 7.4 第三阶段输出约束

- `-S`：打开周期统计和最终统计。
- `-L`：同时打开统计输出。
- 统一使用单行 `key=value` 格式，便于重定向后由脚本解析。
- 输出包含数据，不包含“属于哪一种问题”的标签、告警或推断。

## 8. 错误处理与数据质量

错误分为三层：

1. 致命错误：共享对象无法初始化且会破坏原有流程时，按原程序规则退出。
2. BPU 功能错误：BPU 对象加载或全部探针挂载失败时禁用相应事件功能，原 CPU/内存功能继续运行。
3. 单样本错误：sysfs 节点缺失、事件不完整或时间顺序异常时，丢弃该派生值并累计错误计数。

数据质量至少输出：

- 每类探针是否挂载和实际符号
- ring buffer reserve 失败计数
- 在途表更新失败计数
- 未找到 submit/start 的事件计数
- 超时清理的在途任务数
- sysfs 各字段有效位和读取失败数

## 9. 测试与验收

### 9.1 主机侧测试

- 静态契约测试：文件、函数、map、program、命令行参数和 `main.c` 生命周期调用存在。
- 统计单元测试：空样本、单样本、边界值、分位桶、窗口重置和全程累计。
- sysfs fixture 测试：正常值、真实零值、节点缺失、格式错误和路径覆盖。
- 关联逻辑测试：完整事件、缺失 start、done 早于 start、并发 job 和来源线程迁核。

### 9.2 J6M 板端验收

1. 使用板端内核头文件和 libbpf 编译所有 BPF/loader 对象。
2. 检查 loader 日志，确认 submit/start/done 实际挂载符号。
3. 指定一个会提交 BPU 任务的 PID，确认三类事件计数增长。
4. 确认 `submitted >= started >= completed` 在稳定窗口内符合并发在途任务关系。
5. 确认 BPU sysfs 的零值和缺失值可区分。
6. 打开联动功能，确认同一 `job_id` 的时间戳单调递增。
7. 打开统计功能，确认窗口计数与原始有效事件数一致，退出时存在最终汇总。
8. 关闭所有新增日志参数，确认原 CPU/内存流程行为不变。

主机缺少 J6M 内核、libbpf 或原项目未提供的 loader 文件时，只能完成静态和纯用户态测试；板端编译与真实探针挂载必须在 J6M 环境执行，并在说明文档中记录实际命令和结果。

## 10. 完成定义

每个阶段完成必须同时满足：

- 位于正确分支，并继承前一阶段。
- 源码、测试和该阶段详细说明文档齐全。
- `main.c` 只做增量接入，没有删除原流程。
- 可在当前环境执行的测试全部通过。
- 当前环境不能执行的板端验证被明确列出，不把静态检查声称为板端运行成功。
- 提交记录清晰，工作区没有遗漏的本阶段文件。
