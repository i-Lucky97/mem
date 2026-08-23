# J6M BPU/CPU Monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the J6M BPU monitor from the original source baseline, then deliver BPU-only monitoring, CPU-BPU correlation, and data-only statistics on three successive branches.

**Architecture:** Keep BPU event capture, CPU scheduling capture, userspace correlation, and statistics in separate modules connected by typed callbacks. Preserve the existing CPU, memory, and flamegraph flows in `main.c`; all new behavior is opt-in and degrades independently when J6M probes or sysfs nodes are unavailable.

**Tech Stack:** C11, eBPF, libbpf, Linux kprobes and scheduler tracepoints, sysfs, host-side C behavior tests, GCC syntax-contract builds with test headers, Git branches.

**Spec:** `docs/superpowers/specs/2026-08-23-bpu-cpu-monitoring-design.md`

## Global Constraints

- Branch order is exactly `main -> bpu -> cpu_bpu -> cpu_bpu_stats`.
- Rebuild from the six source files under `D:\codetest`; remove the previously generated BPU implementation before writing new tests or production code.
- Preserve every existing CPU, memory, and flamegraph path; edits to `main.c` are additive lifecycle integration only.
- BPU failures never terminate the existing CPU or memory collectors.
- All duration fields use nanoseconds internally and microseconds in text output.
- Missing data is represented through validity bits and counters; numeric zero remains a valid sample.
- Stage three outputs measurements and quality counters only, without diagnosis labels or problem classification.
- Each branch contains a detailed stage document and passes every verification command available on the current host.

---

### Task 1: Restore and Commit the Original Source Baseline

**Files:**
- Delete: `bpu.bpf.c`
- Delete: `bpu_trace_loader.c`
- Delete: `bpu_trace_loader.h`
- Delete: `tests/bpu_static_check.py`
- Restore: `main.c` from `D:\codetest\main.c`
- Restore: `data.h` from `D:\codetest\data.h`
- Restore: `mem_trace_loader.h` from `D:\codetest\mem_trace_loader.h`
- Preserve unchanged: `basic.h`, `mem.bpf.c`, `mem_trace_loader.c`

**Interfaces:**
- Consumes: the exact original files in `D:\codetest`.
- Produces: a committed baseline against which all BPU-related additions can be audited.

- [ ] **Step 1: Remove only the previously generated BPU files**

Use `apply_patch` delete operations for the four listed generated files. Do not remove the six original source files.

- [ ] **Step 2: Reverse only the previous BPU additions to shared files**

Patch `main.c`, `data.h`, and `mem_trace_loader.h` until each is byte-equivalent in content to its corresponding `D:\codetest` file, ignoring line-ending differences.

- [ ] **Step 3: Verify the baseline**

Run for each of the six files:

```powershell
git diff --no-index --ignore-space-at-eol --exit-code -- D:\codetest\main.c D:\monitor\main.c
git diff --no-index --ignore-space-at-eol --exit-code -- D:\codetest\data.h D:\monitor\data.h
git diff --no-index --ignore-space-at-eol --exit-code -- D:\codetest\mem_trace_loader.h D:\monitor\mem_trace_loader.h
```

Expected: exit code `0` for all six comparisons and no `bpu*.c` or `bpu*.h` implementation file in `rg --files`.

- [ ] **Step 4: Commit the baseline import**

```powershell
git add -- basic.h data.h main.c mem.bpf.c mem_trace_loader.c mem_trace_loader.h
git commit -m "chore: import original monitor sources"
```

### Task 2: Define BPU Duration Behavior with a Failing Test

**Files:**
- Create: `tests/bpu_lifecycle_test.c`
- Create: `tests/.gitignore`

**Interfaces:**
- Consumes: hand-derived timestamp pairs.
- Produces: an executable contract for `int bpu_duration_ns(__u64 begin, __u64 end, __u64 *duration)`.

- [ ] **Step 1: Write the failing behavior test**

The test names the defect it catches: reversed timestamps must not become a large unsigned duration. It includes the wished-for production header and asserts literal results:

```c
__u64 value = 99;
assert(bpu_duration_ns(100, 150, &value) == 1 && value == 50);
assert(bpu_duration_ns(100, 100, &value) == 1 && value == 0);
assert(bpu_duration_ns(150, 100, &value) == 0 && value == 0);
```

- [ ] **Step 2: Ignore host test binaries**

Write `tests/.gitignore` with:

```gitignore
*.exe
*.out
```

- [ ] **Step 3: Compile and confirm the red state**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. tests\bpu_lifecycle_test.c -o tests\bpu_lifecycle_test.exe
```

Expected: compile failure naming missing `bpu_lifecycle.h`.

### Task 3: Implement Shared BPU Data and Kernel Event Capture

**Files:**
- Modify: `data.h`
- Create: `bpu_lifecycle.h`
- Create: `bpu.bpf.c`
- Test: `tests/bpu_lifecycle_test.c`

**Interfaces:**
- Consumes: `TASK_COMM_LEN` and Linux integer types from `data.h`.
- Produces: `struct bpu_event`, `struct bpu_stat`, `struct bpu_quality`, `struct bpu_sysfs_core_stat`, and BPF maps consumed by `bpu_trace_loader.c`.

- [ ] **Step 1: Add exact shared event and validity contracts**

Append BPU definitions before the existing final include guard in `data.h`. Define:

```c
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
};
```

`struct bpu_event` must carry `timestamp_ns`, `submit_ns`, `start_ns`, `done_ns`, three derived durations, `job_id`, source `tgid/tid`, event type, CPU, BPU core, priority, validity bits, and command name. `struct bpu_quality` must carry ring-buffer drops, map-update failures, orphan starts, orphan completions, fallback job keys, and current inflight count.

Create `bpu_lifecycle.h` with a verifier-safe `static __always_inline` implementation of `bpu_duration_ns`. It sets the output to zero first, returns false for a null output or reversed timestamps, and otherwise returns true with `end - begin`. Both `bpu.bpf.c` and the host behavior test include this same production helper.

- [ ] **Step 2: Implement BPF maps and source filtering**

Create maps with these exact key contracts:

```c
/* monitored_pids: key is either TGID or a registered TID */
/* bpu_inflight: key is opaque 64-bit job_id from PT_REGS_PARM1(ctx) */
/* bpu_stats: key is source TGID */
/* bpu_quality: one-element array */
/* bpu_events: ring buffer */
```

At submit, filter on the current TGID/TID, derive the opaque job key from argument one, and fall back to `pid_tgid` only when the argument is zero. Save source identity in `bpu_inflight` so start/done events running in worker context retain the original process.

- [ ] **Step 3: Implement event state transitions**

Use these rules:

```c
queue_wait_ns = start_ns >= submit_ns ? start_ns - submit_ns : 0;
runtime_ns = done_ns >= start_ns ? done_ns - start_ns : 0;
total_ns = done_ns >= submit_ns ? done_ns - submit_ns : 0;
```

Start and done handlers look up `job_id` before applying any current-task filter. Missing state increments the corresponding orphan counter and emits no fabricated duration. Ring-buffer reservation failure increments `ringbuf_drops`; successful done removes the inflight entry and decrements the gauge.

- [ ] **Step 4: Run the lifecycle behavior test**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. tests\bpu_lifecycle_test.c -o tests\bpu_lifecycle_test.exe
.\tests\bpu_lifecycle_test.exe
```

Expected: pass. Mutating the helper to subtract without checking timestamp order must make the reversed-timestamp assertion fail.

- [ ] **Step 5: Commit the kernel contract**

```powershell
git add -- data.h bpu_lifecycle.h bpu.bpf.c tests/bpu_lifecycle_test.c tests/host_stubs/linux/types.h tests/.gitignore
git commit -m "feat: capture BPU task lifecycle events"
```

### Task 4: Implement and Test Zero-Safe BPU Sysfs Sampling

**Files:**
- Create: `bpu_sysfs.h`
- Create: `bpu_sysfs.c`
- Create: `tests/bpu_sysfs_test.c`
- Create: `tests/fixtures/bpu_sysfs/bpu0/ratio`
- Create: `tests/fixtures/bpu_sysfs/bpu0/queue`
- Create: `tests/fixtures/bpu_sysfs/bpu0/devfreq/devfreq0/cur_freq`
- Create: `tests/fixtures/bpu_sysfs/bpu1/ratio`

**Interfaces:**
- Consumes: `struct bpu_sysfs_core_stat` and sysfs validity flags from `data.h`.
- Produces: `int bpu_parse_u64_text(const char *, __u64 *)` and `int bpu_sysfs_read_core(const char *, __u32, __u64, struct bpu_sysfs_core_stat *)`.

- [ ] **Step 1: Write fixture values and a failing unit test**

Use fixture values `37`, `4`, `800000000`, and `0`. The C test must assert:

```c
assert(core0.ratio == 37);
assert(core0.queue == 4);
assert(core0.cur_freq == 800000000ULL);
assert(core0.valid_mask == (BPU_SYSFS_VALID_RATIO |
                            BPU_SYSFS_VALID_QUEUE |
                            BPU_SYSFS_VALID_FREQ));
assert(core1.ratio == 0);
assert(core1.valid_mask == BPU_SYSFS_VALID_RATIO);
```

- [ ] **Step 2: Run the unit test and confirm the red state**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\bpu_sysfs_test.c bpu_sysfs.c -o tests\bpu_sysfs_test.exe
```

Expected: compile failure because `bpu_sysfs.c` and its API do not exist.

- [ ] **Step 3: Implement the parser and reader**

`bpu_parse_u64_text` rejects an empty string, a negative sign, overflow, and trailing non-whitespace. `bpu_sysfs_read_core` tests each node independently, sets `sample_ts_ns` and `core_id`, and returns success when at least one validity bit is set. Discover `cur_freq` by scanning the `devfreq` directory for a `devfreq*` child; do not use a numeric-zero sentinel.

- [ ] **Step 4: Run the unit test**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\bpu_sysfs_test.c bpu_sysfs.c -o tests\bpu_sysfs_test.exe
.\tests\bpu_sysfs_test.exe tests\fixtures\bpu_sysfs
```

Expected: pass. Mutating the reader to treat zero as missing must fail the core-one validity assertion.

- [ ] **Step 5: Commit sysfs sampling**

```powershell
git add -- bpu_sysfs.c bpu_sysfs.h tests/bpu_sysfs_test.c tests/fixtures/bpu_sysfs
git commit -m "feat: sample BPU core sysfs metrics"
```

### Task 5: Complete the `bpu` Branch Loader, Main Integration, and Documentation

**Files:**
- Create: `bpu_trace_loader.h`
- Create: `bpu_trace_loader.c`
- Create: `tests/compile_stage1.ps1`
- Create: `tests/main_stage1_test.ps1`
- Create: `tests/host_stubs/libbpf.h`
- Create: `tests/host_stubs/bpf.h`
- Create: `tests/host_stubs/sched_trace_loader.h`
- Create: `tests/host_stubs/flamegraph_loader.h`
- Create: `tests/host_stubs/sys/wait.h`
- Create: `tests/host_stubs/runtime_stubs.c`
- Modify: `main.c`
- Create: `docs/BPU_MONITORING.md`
- Modify: `mem_trace_loader.h` to declare the already-existing recursive PID registration function used by the original `main.c`.

**Interfaces:**
- Consumes: maps/programs from `bpu.bpf.c`, sysfs API from `bpu_sysfs.h`, and shared structs from `data.h`.
- Produces:

```c
typedef void (*bpu_event_callback)(void *ctx, const struct bpu_event *event);
int bpu_trace_collector_init(struct bpu_trace_collector *, const char *,
                             bpu_event_callback, void *);
int bpu_trace_collector_add_pid_recursive(struct bpu_trace_collector *, __u32);
int bpu_trace_collector_poll(struct bpu_trace_collector *, int);
int bpu_trace_collector_read_sysfs(struct bpu_trace_collector *, __u64,
                                   struct bpu_sysfs_core_stat *, size_t, size_t *);
int bpu_trace_collector_get_quality(struct bpu_trace_collector *, struct bpu_quality *);
int bpu_trace_collector_dump_stats(struct bpu_trace_collector *, const __u32 *, int);
int bpu_trace_collector_dump_sysfs(struct bpu_trace_collector *, __u64);
void bpu_trace_collector_destroy(struct bpu_trace_collector *);
```

- [ ] **Step 1: Write and run a failing compile contract**

Create minimal host headers that declare only the external libbpf and missing original collector types/functions used by production sources. `tests/compile_stage1.ps1` runs:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. -fsyntax-only bpu_trace_loader.c
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. -fsyntax-only main.c
```

`tests/main_stage1_test.ps1` builds the real `main.c` with boundary stubs, runs it with `-B -p 1 -i 1`, and requires observable stub markers for BPU init, recursive PID registration, poll, interval dump, and destroy. The memory-poll stub waits through one interval and raises `SIGINT` on its second call so the real main loop exits normally.

Run both scripts and confirm the compile contract fails because the new loader files/API do not exist and the integration test lacks the required BPU lifecycle markers. These tests catch incompatible signatures and missing orchestration behavior without matching source text.

- [ ] **Step 2: Implement explicit kprobe attachment**

Find programs by `trace_bpu_submit`, `trace_bpu_start`, and `trace_bpu_done`; attach each with `bpf_program__attach_kprobe`. Try an environment override first, then the default symbols `bpu_fc_submit`, `bpu_fc_start`, and `bpu_fc_done`. Save the actual attached symbol and attachment bit. If no event probe attaches, retain sysfs capability and print one coverage warning.

- [ ] **Step 3: Implement collector lifecycle and PID registration**

Open/load `bpu.bpf.o`, resolve all required maps, create the ring buffer, recursively register `/proc/<tgid>/task` entries, expose quality lookup, and release each link/ring/object exactly once. Event callbacks receive the caller-supplied context.

- [ ] **Step 4: Add BPU integration to `main.c`**

Add only these behaviors to the original flow:

```text
- `-B` enables BPU event and interval output.
- `-L` additionally enables BPU output.
- initialize after the existing memory collector.
- register every target PID and TID when BPU is active.
- poll after the existing memory ring-buffer poll.
- print process stats and sysfs samples at the existing interval.
- destroy BPU state on every post-initialization error path and normal exit.
```

BPU initialization failure sets `bpu_enabled = 0` and continues. Do not remove or uncomment existing CPU/memory/flamegraph logic.

Add this missing declaration without changing the existing implementation:

```c
int mem_trace_collector_add_pid_recursive(struct mem_trace_collector *collector,
                                          __u32 pid);
```

- [ ] **Step 5: Write the detailed first-stage document**

`docs/BPU_MONITORING.md` must explain architecture, every event field, every sysfs validity bit, symbol override examples, build prerequisites, CLI usage, output examples, degradation behavior, data quality counters, and J6M board verification commands.

- [ ] **Step 6: Run first-stage verification**

Run:

```powershell
powershell -ExecutionPolicy Bypass -File tests\compile_stage1.ps1
powershell -ExecutionPolicy Bypass -File tests\main_stage1_test.ps1
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. tests\bpu_lifecycle_test.c -o tests\bpu_lifecycle_test.exe
.\tests\bpu_lifecycle_test.exe
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\bpu_sysfs_test.c bpu_sysfs.c -o tests\bpu_sysfs_test.exe
.\tests\bpu_sysfs_test.exe tests\fixtures\bpu_sysfs
git diff --check
```

Expected: all commands pass. Also compare `main.c` with `D:\codetest\main.c` and manually confirm every deletion line is either an indentation-only correction required to place added calls inside the original loop or absent.

- [ ] **Step 7: Commit and audit the `bpu` branch**

```powershell
git add -- bpu_trace_loader.c bpu_trace_loader.h main.c mem_trace_loader.h docs/BPU_MONITORING.md tests/compile_stage1.ps1 tests/main_stage1_test.ps1 tests/host_stubs
git commit -m "feat: add first-stage BPU monitoring"
git status --short
```

Expected: no untracked stage-one source or documentation files.

### Task 6: Create `cpu_bpu` and Define Correlation Contracts with Failing Tests

**Files:**
- Create branch: `cpu_bpu` from `bpu`
- Create: `tests/compile_stage2.ps1`
- Create: `tests/main_stage2_test.ps1`
- Modify: `tests/host_stubs/runtime_stubs.c`
- Create: `tests/cpu_bpu_correlator_test.c`

**Interfaces:**
- Consumes: `struct bpu_event` callback stream from stage one.
- Produces: failing compile and behavior contracts for scheduler capture, fixed-memory correlation, timeline callbacks, and `-X` integration.

- [ ] **Step 1: Create the branch**

```powershell
git switch -c cpu_bpu
```

- [ ] **Step 2: Write the failing stage-two compile contract**

Build on the stage-one host stubs. `tests/compile_stage2.ps1` first invokes stage one, then syntax-checks the new scheduler loader and `main.c` against the wished-for public interfaces:

```powershell
powershell -ExecutionPolicy Bypass -File tests\compile_stage1.ps1
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. -fsyntax-only cpu_bpu_trace_loader.c
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -Itests\host_stubs -I. -fsyntax-only main.c
```

The compile must fail before production files exist. Later it catches incompatible callback signatures, incomplete collector types, and lifecycle calls made with the wrong arguments. Extend the boundary stubs and add `tests/main_stage2_test.ps1`; running the real main with `-X -p 1 -i 1` must eventually emit stub markers for scheduler init, recursive registration, polling, BPU-event forwarding into correlation, flush, and reverse-order destruction.

- [ ] **Step 3: Write the correlation unit test**

Feed a deterministic sequence:

```c
wakeup(1000), switch_in(1200), submit(job=7, 1500),
start(job=7, 2000), done(job=7, 5000),
wakeup(5200), switch_in(5600), submit(job=8, 7000)
```

Assert the finalized job-7 record reports scheduling delay `200`, CPU run-before-submit `300`, BPU wait `500`, BPU run `3000`, BPU total `3500`, done-to-callback-run `600`, done-to-next-submit `2000`, and all corresponding validity bits.

- [ ] **Step 4: Run both tests and confirm the red state**

Run:

```powershell
powershell -ExecutionPolicy Bypass -File tests\compile_stage2.ps1
powershell -ExecutionPolicy Bypass -File tests\main_stage2_test.ps1
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_correlator_test.c cpu_bpu_correlator.c -o tests\cpu_bpu_correlator_test.exe
```

Expected: missing-file and compile failures.

### Task 7: Implement CPU Scheduler Capture and Loader

**Files:**
- Modify: `data.h`
- Create: `cpu_bpu.bpf.c`
- Create: `cpu_bpu_trace_loader.h`
- Create: `cpu_bpu_trace_loader.c`
- Test: `tests/compile_stage2.ps1`

**Interfaces:**
- Consumes: monitored `{tid -> tgid}` registrations from userspace.
- Produces: `struct cpu_sched_event` callbacks for wakeup, switch-in, and switch-out events.

- [ ] **Step 1: Add scheduler event contracts**

Define event types `CPU_SCHED_WAKEUP`, `CPU_SCHED_SWITCH_IN`, `CPU_SCHED_SWITCH_OUT`; carry timestamp, runtime/delay, TGID, TID, CPU, previous CPU, validity bits, and command name. Define quality counters for ring-buffer drops and map-update failures.

- [ ] **Step 2: Implement scheduler tracepoints**

`sched_wakeup` records enqueue time for registered TIDs. `sched_switch` records switch-out runtime for a registered previous TID and scheduling delay for a registered next TID. Use the userspace-populated `monitored_threads` map value to recover TGID without reading arbitrary task structures.

- [ ] **Step 3: Implement the loader**

Expose:

```c
typedef void (*cpu_sched_event_callback)(void *, const struct cpu_sched_event *);
int cpu_bpu_trace_collector_init(struct cpu_bpu_trace_collector *, const char *,
                                 cpu_sched_event_callback, void *);
int cpu_bpu_trace_collector_add_pid_recursive(struct cpu_bpu_trace_collector *, __u32);
int cpu_bpu_trace_collector_poll(struct cpu_bpu_trace_collector *, int);
void cpu_bpu_trace_collector_destroy(struct cpu_bpu_trace_collector *);
```

Use the same `/proc/<tgid>/task` registration rule as BPU stage one and attach tracepoints via `bpf_program__attach`.

- [ ] **Step 4: Run the compile contract**

Run `powershell -ExecutionPolicy Bypass -File tests\compile_stage2.ps1`.

Expected: scheduler loader syntax passes; `main.c` remains red until Task 8 adds the declared integration.

- [ ] **Step 5: Commit scheduler capture**

```powershell
git add -- data.h cpu_bpu.bpf.c cpu_bpu_trace_loader.c cpu_bpu_trace_loader.h tests/compile_stage2.ps1
git commit -m "feat: capture CPU scheduling for BPU tasks"
```

### Task 8: Implement Correlation, Main Integration, and `cpu_bpu` Documentation

**Files:**
- Create: `cpu_bpu_correlator.h`
- Create: `cpu_bpu_correlator.c`
- Modify: `main.c`
- Create: `docs/CPU_BPU_LINKAGE.md`
- Test: `tests/cpu_bpu_correlator_test.c`

**Interfaces:**
- Consumes: `struct bpu_event` and `struct cpu_sched_event`.
- Produces:

```c
typedef void (*cpu_bpu_timeline_callback)(void *, const struct cpu_bpu_timeline *);
void cpu_bpu_correlator_init(struct cpu_bpu_correlator *,
                             cpu_bpu_timeline_callback, void *);
void cpu_bpu_correlator_on_cpu(struct cpu_bpu_correlator *,
                               const struct cpu_sched_event *);
void cpu_bpu_correlator_on_bpu(struct cpu_bpu_correlator *,
                               const struct bpu_event *);
size_t cpu_bpu_correlator_flush(struct cpu_bpu_correlator *, __u64, int force);
```

- [ ] **Step 1: Implement fixed-memory state**

Use bounded arrays for thread state and concurrent jobs. Key jobs by `job_id`, retain source `tgid/tid`, finalize a completed prior job on the same source TID when the next submit arrives, and force-finalize all remaining completed records during shutdown. Capacity pressure increments eviction/drop counters; it never allocates unbounded memory.

Track the last switch-in CPU for each source TID. Increment its migration count whenever a later switch-in uses a different CPU, snapshot the count at submit, and emit the delta in `struct cpu_bpu_timeline` with its validity bit.

- [ ] **Step 2: Implement validity-aware derivation**

Compute only when both timestamps exist and the later timestamp is greater than or equal to the earlier timestamp. Preserve raw timestamps and set a bit for each valid derived metric. First wakeup/switch-in after completion becomes callback wakeup/run. Multiple ambiguous completions for one TID increment an ambiguity counter.

- [ ] **Step 3: Run the unit test**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_correlator_test.c cpu_bpu_correlator.c -o tests\cpu_bpu_correlator_test.exe
.\tests\cpu_bpu_correlator_test.exe
```

Expected: pass with the exact durations from Task 6.

- [ ] **Step 4: Add `-X` integration to `main.c`**

Initialize scheduler capture independently from BPU stage one. A main-level BPU callback prints raw events when `-B` is active and forwards every event to the correlator when `-X` is active. Scheduler callbacks feed the correlator. Poll without extending the existing memory collector timeout; interval-flush stale completed records and force-flush before shutdown.

- [ ] **Step 5: Write the detailed linkage document**

Document the full event sequence, job and TID keys, every raw and derived field, validity bits, concurrency behavior, timeout/eviction behavior, `-X` usage, sample output, and board-side verification procedure. State explicitly that linkage records are measurements, not diagnoses.

- [ ] **Step 6: Verify and commit `cpu_bpu`**

Run:

```powershell
powershell -ExecutionPolicy Bypass -File tests\compile_stage2.ps1
powershell -ExecutionPolicy Bypass -File tests\main_stage2_test.ps1
.\tests\bpu_sysfs_test.exe tests\fixtures\bpu_sysfs
.\tests\cpu_bpu_correlator_test.exe
git diff --check
```

Then commit:

```powershell
git add -- cpu_bpu_correlator.c cpu_bpu_correlator.h main.c docs/CPU_BPU_LINKAGE.md tests/cpu_bpu_correlator_test.c tests/main_stage2_test.ps1 tests/host_stubs/runtime_stubs.c
git commit -m "feat: correlate CPU and BPU timelines"
```

### Task 9: Create `cpu_bpu_stats` and Define Statistics with Failing Tests

**Files:**
- Create branch: `cpu_bpu_stats` from `cpu_bpu`
- Create: `tests/stats_window_test.c`
- Create: `tests/cpu_bpu_stats_test.c`
- Create: `tests/compile_stage3.ps1`
- Create: `tests/main_stage3_test.ps1`
- Modify: `tests/host_stubs/runtime_stubs.c`

**Interfaces:**
- Consumes: valid timeline records and valid BPU sysfs samples.
- Produces: failing behavior and compile contracts for bounded histograms, window reset, total accumulation, `-S`, and final summaries.

- [ ] **Step 1: Create the branch**

```powershell
git switch -c cpu_bpu_stats
```

- [ ] **Step 2: Write the generic statistics test**

Add samples `1`, `2`, `4`, `8` and one invalid sample. Assert `count=4`, `invalid_count=1`, `sum=15`, `min=1`, `max=8`, `last=8`, `avg=3`, and monotonic `p50 <= p90 <= p95 <= p99`. Reset the window and assert all counters are zero while a separate total series remains unchanged.

- [ ] **Step 3: Write the statistics output behavior test**

Feed one complete literal timeline and one literal sysfs sample to the wished-for `cpu_bpu_stats` API, dump window and total data to a temporary stream, and assert exact `scope=window`, `scope=total`, metric names, counts, averages, and `quantile_method=histogram_upper_bound`. Assert emitted labels contain only measurement names and none of the diagnosis labels excluded by the design.

Create `tests/compile_stage3.ps1` to invoke stage two and syntax-check `cpu_bpu_stats.c` plus the real `main.c`. Extend the boundary stubs and create `tests/main_stage3_test.ps1`; running the real main with `-S -p 1 -i 1` must produce window and total stub markers before reverse-order destruction.

- [ ] **Step 4: Run tests and confirm the red state**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -I. tests\stats_window_test.c stats_window.c -o tests\stats_window_test.exe
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_stats_test.c cpu_bpu_stats.c stats_window.c -o tests\cpu_bpu_stats_test.exe
powershell -ExecutionPolicy Bypass -File tests\compile_stage3.ps1
powershell -ExecutionPolicy Bypass -File tests\main_stage3_test.ps1
```

Expected: missing-file failures.

### Task 10: Implement Bounded Window and Total Statistics

**Files:**
- Create: `stats_window.h`
- Create: `stats_window.c`
- Create: `cpu_bpu_stats.h`
- Create: `cpu_bpu_stats.c`
- Test: `tests/stats_window_test.c`

**Interfaces:**
- Consumes: unsigned microsecond values, timeline validity bits, and sysfs validity bits.
- Produces:

```c
void metric_series_add(struct metric_series *, int valid, __u64 value);
__u64 metric_series_percentile(const struct metric_series *, unsigned, unsigned);
void metric_series_reset(struct metric_series *);
void cpu_bpu_stats_add_timeline(struct cpu_bpu_stats *, const struct cpu_bpu_timeline *);
void cpu_bpu_stats_add_sysfs(struct cpu_bpu_stats *, const struct bpu_sysfs_core_stat *);
void cpu_bpu_stats_dump_window(struct cpu_bpu_stats *, FILE *, __u64);
void cpu_bpu_stats_dump_total(const struct cpu_bpu_stats *, FILE *, __u64);
```

- [ ] **Step 1: Implement a 64-bucket histogram**

Bucket zero represents value zero; later buckets use powers-of-two upper bounds. Keep count, invalid count, saturating sum, min, max, last, and 64 bucket counts. Percentiles return the selected bucket upper bound and never inspect raw samples.

- [ ] **Step 2: Run the generic test**

Compile and run `tests\stats_window_test.exe` as defined in Task 9.

Expected: pass.

- [ ] **Step 3: Implement CPU-BPU metric aggregation**

Maintain separate window and total series for scheduling delay, CPU run-before-submit, BPU wait, BPU run, BPU total, completion-to-callback-run, completion-to-next-submit, and submit gap. Maintain per-core window/total scalar series for ratio, queue, and frequency. Add invalid counts when a field's validity bit is absent.

- [ ] **Step 4: Implement data-only output**

Emit one `key=value` line per metric with scope, window ID, timestamps, count, invalid count, sum, min, max, average, last, p50, p90, p95, p99, and `quantile_method=histogram_upper_bound`. Sysfs lines omit percentiles only if the document states that choice; otherwise use the same series format. Labels describe metric names only and contain no diagnosis.

- [ ] **Step 5: Run the statistics output behavior test**

Run:

```powershell
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_stats_test.c cpu_bpu_stats.c stats_window.c -o tests\cpu_bpu_stats_test.exe
.\tests\cpu_bpu_stats_test.exe
```

Expected: pass with literal window/total counts and no diagnosis labels.

- [ ] **Step 6: Commit the statistics modules**

```powershell
git add -- stats_window.c stats_window.h cpu_bpu_stats.c cpu_bpu_stats.h tests/stats_window_test.c tests/cpu_bpu_stats_test.c
git commit -m "feat: aggregate CPU BPU monitoring data"
```

### Task 11: Integrate Statistics, Document Stage Three, and Perform Final Verification

**Files:**
- Modify: `main.c`
- Modify: `bpu_trace_loader.c`
- Create: `docs/CPU_BPU_STATISTICS.md`
- Test: `tests/cpu_bpu_stats_test.c`
- Test: `tests/main_stage3_test.ps1`

**Interfaces:**
- Consumes: finalized timelines from the correlator and arrays returned by `bpu_trace_collector_read_sysfs`.
- Produces: interval snapshots and a shutdown summary under option `-S`.

- [ ] **Step 1: Add `-S` without changing existing defaults**

`-S` initializes the stats object, timeline callback forwards valid and invalid measurements, and each existing interval samples BPU sysfs once before dumping/resetting the window. `-L` enables `-S`. When `-S` is absent, no statistics lines are emitted.

- [ ] **Step 2: Add deterministic shutdown output**

Force-flush completed correlation records, feed them to totals, sample quality counters, dump total metrics, then destroy stats/correlation/BPU collectors in reverse dependency order.

- [ ] **Step 3: Write the detailed statistics document**

Explain every metric formula, units, valid/invalid sample rules, histogram approximation, interval behavior, total behavior, output schema, parser example, CLI examples, quality counters, and board validation. State that the output deliberately contains no problem classification.

- [ ] **Step 4: Run all host verification**

Run:

```powershell
powershell -ExecutionPolicy Bypass -File tests\compile_stage3.ps1
powershell -ExecutionPolicy Bypass -File tests\main_stage3_test.ps1
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\bpu_sysfs_test.c bpu_sysfs.c -o tests\bpu_sysfs_test.exe
.\tests\bpu_sysfs_test.exe tests\fixtures\bpu_sysfs
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_correlator_test.c cpu_bpu_correlator.c -o tests\cpu_bpu_correlator_test.exe
.\tests\cpu_bpu_correlator_test.exe
gcc -std=c11 -Wall -Wextra -Werror -I. tests\stats_window_test.c stats_window.c -o tests\stats_window_test.exe
.\tests\stats_window_test.exe
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-variable -I. tests\cpu_bpu_stats_test.c cpu_bpu_stats.c stats_window.c -o tests\cpu_bpu_stats_test.exe
.\tests\cpu_bpu_stats_test.exe
git diff --check
```

Expected: every command passes.

- [ ] **Step 5: Record target-only verification limits**

Attempt syntax/build commands only when the host has the required Linux headers and libbpf. If unavailable, record the exact missing headers in the final report and do not claim a J6M build or runtime result.

- [ ] **Step 6: Commit and audit all branches**

```powershell
git add -- main.c bpu_trace_loader.c docs/CPU_BPU_STATISTICS.md tests/compile_stage3.ps1 tests/main_stage3_test.ps1 tests/host_stubs/runtime_stubs.c
git commit -m "feat: report CPU BPU window statistics"
git status --short
git log --oneline --decorate --graph --all
```

Expected: `bpu`, `cpu_bpu`, and `cpu_bpu_stats` form a linear history; every stage document is present in its branch; no stage source remains untracked.
