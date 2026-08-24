# J6M BPU 第一阶段监控说明

## 1. 目标与边界

本分支在原有 CPU、内存和火焰图监控代码上增量加入 BPU 监控，不删除原有功能。第一阶段只采集和输出事实数据，不根据阈值判断具体问题类型。

监控由两条数据链组成：

1. eBPF kprobe 记录 BPU 任务的提交、开始执行和完成事件。
2. 用户态周期读取 BPU sysfs，记录设备利用率、排队深度和当前频率。

当 BPF 对象无法加载或驱动符号无法挂载时，程序保留 sysfs 采样能力，并通过质量数据说明当前有效能力。

## 2. 文件职责

| 文件 | 职责 |
| --- | --- |
| `bpu.bpf.c` | BPU 驱动函数 kprobe、任务生命周期关联、累计统计与 Ring Buffer 事件输出 |
| `bpu_lifecycle.h` | 可在宿主机测试的时间差计算逻辑 |
| `bpu_sysfs.c/.h` | sysfs 数值解析及各 BPU 核心采样 |
| `bpu_trace_loader.c/.h` | 加载 BPF、挂载探针、维护 PID/TID 过滤、消费事件、读取并打印统计 |
| `data.h` | BPF 和用户态共享的数据结构、事件类型和有效位 |
| `main.c` | 在原监控主循环中增量初始化、注册、轮询和释放 BPU collector |
| `tests/bpu_lifecycle_test.c` | 生命周期时间计算宿主机单元测试 |
| `tests/bpu_sysfs_test.c` | sysfs 解析、字段缺失和合法零值宿主机单元测试 |

## 3. BPU 任务生命周期

默认挂载点如下：

| 阶段 | BPF 程序 | 默认驱动符号 |
| --- | --- | --- |
| 提交 | `trace_bpu_submit` | `bpu_fc_submit` |
| 开始 | `trace_bpu_start` | `bpu_fc_start` |
| 完成 | `trace_bpu_done` | `bpu_fc_done` |

提交事件创建 `bpu_inflight[job_id]`。开始事件补充 `start_ns`，完成事件计算时间并删除在途记录：

```text
queue_wait_ns = start_ns  - submit_ns
runtime_ns    = done_ns   - start_ns
total_ns      = done_ns   - submit_ns
```

`bpu_stats[tgid]` 累计提交数、开始数、完成数、总耗时、最大耗时和最近任务信息。`bpu_events` Ring Buffer 输出每个生命周期事件。

### 3.1 任务键 ABI 假设

当前实现把三个驱动函数的第一个参数 `PT_REGS_PARM1(ctx)` 当作任务对象地址或稳定任务 ID，以此关联 submit/start/done。这是必须在 J6M 目标内核上验证的驱动 ABI 假设。

若第一个参数不是稳定任务键，需要根据目标驱动函数原型修改 `bpu.bpf.c` 的 `get_job_id()`，改读正确参数或从任务结构体读取 ID。在 ABI 未确认前，不能把 `job_id` 的含义解释为驱动公开编号。

当首参为 0 时，代码使用当前 `pid_tgid` 作为回退键，并设置 `BPU_VALID_FALLBACK_JOB_ID`。驱动工作线程中的 start/done 通常无法与这种回退键可靠关联，因此应同时观察 `fallback_job_keys`、`orphan_starts` 和 `orphan_completions`。

## 4. PID 与线程过滤

`main.c` 仍使用原来的目标进程选择方式。BPU loader 在 `/proc/<tgid>/task` 下枚举线程，将 TGID 和现存 TID 写入 `monitored_pids`。

过滤只发生在提交入口。只要提交事件建立了在途记录，后续 start/done 即使运行在内核工作线程中，也通过任务键继续关联。目标进程运行期间新创建的线程目前不会被自动补录；若业务会动态创建提交线程，需要周期刷新 PID/TID 或增加进程生命周期探针。

## 5. sysfs 采样

默认根目录为 `/sys/devices/system/bpu`，依次尝试 `bpu0` 到 `bpu7`：

```text
/sys/devices/system/bpu/bpuN/ratio
/sys/devices/system/bpu/bpuN/queue
/sys/devices/system/bpu/bpuN/devfreq/devfreq*/cur_freq
```

每个样本包含 `sample_ts_ns`、`core_id`、`ratio`、`queue`、`cur_freq` 和 `valid_mask`。字段文件不存在、不可读或内容非法时，仅清除对应有效位；数值 0 是合法数据，不代表字段缺失。

J6M BSP 的目录布局如不同，可用环境变量覆盖根目录：

```sh
export BPU_SYSFS_ROOT=/实际的/bpu/sysfs/根目录
```

## 6. 可观测数据

### 6.1 事件数据

启用 `-B` 后输出：

```text
[BPU_EVENT] event=done ts_ns=... job=0x... tgid=... tid=... cpu=... valid=0x... wait_us=... run_us=... total_us=...
```

`valid` 必须与数值一起解释。主要有效位：

| 位 | 含义 |
| --- | --- |
| `BPU_VALID_JOB_ID` | 驱动参数提供了非零任务键 |
| `BPU_VALID_QUEUE_WAIT` | 可计算提交到开始耗时 |
| `BPU_VALID_RUNTIME` | 可计算开始到完成耗时 |
| `BPU_VALID_TOTAL` | 可计算提交到完成耗时 |
| `BPU_VALID_CORE` | BPU 核心编号有效；当前驱动 ABI 未确认，默认无效 |
| `BPU_VALID_PRIORITY` | 优先级有效；当前驱动 ABI 未确认，默认无效 |
| `BPU_VALID_FALLBACK_JOB_ID` | 使用了回退任务键 |

### 6.2 周期统计

```text
[BPU_STAT] tgid=... submit=... start=... done=... avg_wait_us=... max_wait_us=... avg_run_us=... max_run_us=... avg_total_us=... max_total_us=...
[BPU_SYSFS] sample_ns=... core=... valid=0x... ratio=... queue=... cur_freq=...
```

### 6.3 数据质量

```text
[BPU_QUALITY] bpf_active=1 attach_mask=0x7 ringbuf_drops=... map_update_failures=... orphan_starts=... orphan_completions=... fallback_job_keys=... inflight=...
```

`attach_mask` 的 0、1、2 位分别代表 submit、start、done 探针。只有 `attach_mask=0x7` 才表示三段生命周期均已挂载。`bpf_active=0` 表示当前仅有 sysfs 数据。

## 7. 目标机符号适配

先在 J6M 上检查实际驱动符号：

```sh
sudo grep -Ei 'bpu.*(submit|start|done)|(submit|start|done).*bpu' /proc/kallsyms
```

若名称不同，通过环境变量覆盖，无需修改用户态代码：

```sh
export BPU_SUBMIT_SYMBOL=实际提交函数
export BPU_START_SYMBOL=实际开始函数
export BPU_DONE_SYMBOL=实际完成函数
```

还应结合对应 BSP 驱动源码、带 BTF 的 `vmlinux` 或调试符号确认三个函数的参数原型。仅找到同名符号并不足以证明任务键读取正确。

## 8. 构建与运行

本仓库没有完整的 J6M SDK、内核头文件和最终构建脚本。BPF 对象应在目标 SDK 环境中按 ARM64 目标生成，例如：

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
  -I<libbpf-include> -I<kernel-uapi-include> \
  -c bpu.bpf.c -o bpu.bpf.o
```

将 `bpu_trace_loader.c` 和 `bpu_sysfs.c` 加入原用户态程序构建，并链接原工程所需的 `libbpf`、`libelf`、`zlib`。运行示例：

```sh
sudo ./monitor -p <TGID> -B -i 5
```

`-L` 仍表示开启全部日志，现在也包含 BPU；`-B` 只开启 BPU 事件与周期数据输出。BPU 初始化失败不会删除或中止原有 CPU、内存和火焰图监控。

## 9. J6M 验收清单

1. `bpu.bpf.o` 成功加载，启动日志中的 `attach_mask` 为 `0x7`。
2. 业务提交任务时出现 submit/start/done，三类计数趋势一致。
3. 同一任务的 `job` 在三个阶段一致，孤儿事件不持续增长。
4. `wait_us`、`run_us`、`total_us` 满足 `total` 约等于 `wait + run`。
5. sysfs 的 `ratio`、`queue`、`cur_freq` 与目标机直接读取结果一致。
6. 压测时检查 `ringbuf_drops` 和 `map_update_failures` 是否增长。
7. 停止业务后 `inflight` 最终回落；未回落时核对完成探针和任务键。

Windows 主机上的单元测试只验证纯 C 生命周期计算和 sysfs 解析。BPF verifier、J6M 驱动符号、任务参数 ABI 和真实数据必须在目标机验证。
