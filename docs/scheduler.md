# Scheduler

Weight-based CFS. One run queue **per CPU**, holding a vruntime-sorted task
array.

## Model

- `nice` runs from **-20 to +19** (`MIN_NICE`/`MAX_NICE`). `NICE_TO_IDX(n)` is
  `n + 20`, indexing a 40-entry `nice_to_weight[]` table.
- Each task has `weight` (derived from nice), `vruntime`, and a `prio` in
  `0..SCHED_PRIO_LEVELS-1` (0 = highest).
- On every tick the running task's `vruntime` advances inversely to its weight,
  so a low-nice (heavy) task accrues virtual time slowly and is picked more often.

## The run queue

```c
typedef struct {
    task_t  *tasks[256];   /* Sorted by vruntime (min-heap style) */
    u32      count;
    u64      min_vruntime;
    u64      load_weight;
    u64      nr_switches;
    u64      last_pick_id;
    spinlock_t lock;
} runqueue_t;

static runqueue_t per_cpu_rq[MAX_CPUS];   /* MAX_CPUS = 8 */
```

Despite the comment, `tasks[]` is a **sorted array, not a heap**: `rq_pick_next()`
takes `tasks[0]` (lowest vruntime) and shifts the rest left. That is O(n) per
pick, which is fine at this scale and worth knowing before you profile.

**There is one queue per CPU, not one per priority level.** `SCHED_PRIO_LEVELS`
is 4, but it is a per-task field used for slice length, not a queue count. An
earlier description of this subsystem said otherwise and was wrong.

## Slice length

```
base = SCHED_LATENCY_TICKS / runnable_tasks
base = clamp(base, SCHED_MIN_GRANULARITY_TICKS, SCHED_MAX_GRANULARITY_TICKS)
```

with `SCHED_LATENCY_TICKS` 8, min granularity 1, max 6. This is the classic CFS
`sched_latency` / `sched_min_granularity` pair: with many runnable tasks the
slice shrinks until it hits the floor.

## Task lifecycle

`sched_spawn(name, entry, arg)` allocates a task, a kernel stack
(`SCHED_STACK_SIZE`, 16 KB), a `task_t`, and inserts it. A task ends by returning
from its entry function or calling `sched_exit()`; `sched_waitpid()` blocks a
parent until a child is reaped.

The orphan path matters: a parent that exits without waiting must not leave the
child pointing at a dead `task_t`. `src/os/apps/orphan_test.c` exists solely to
prove detaching and reaping work, and the boot log reports
`Orphan cleanup probe PASS`.

## Preemption

`YAM_PREEMPTIVE` gates the whole thing. When on, `apic_timer_start(100)` starts
the LAPIC timer at 100 Hz on vector `0x20` and `sched_enable()` lets the timer
interrupt call into the scheduler.

The PIT is **not** the tick source — IRQ0 is never delivered on this build. See
[boot-and-cpu.md](boot-and-cpu.md#interrupts-the-one-thing-that-is-broken).

## Context switching

`src/sched/context.asm` saves and restores callee-saved state for kernel tasks.
`enter_user.asm` performs the ring-3 transition for user tasks: it loads the
user page table and builds the `iretq` frame. Kernel-to-kernel and
kernel-to-user switches therefore take different paths.

## Wait queues

`src/sched/wait.c` provides the wait queues used by pipes, poll and IPC. A waiter
is woken by an explicit `wait_wake_*` from whatever completes the operation.
There is no automatic wakeup on timer expiry, so a missed wakeup is a permanent
hang — worth remembering when adding a blocking path.

## Cgroups

`src/sched/cgroup.c` groups tasks for accounting and proportional CPU sharing.
This is weight-based grouping, **not** the Linux cgroup hierarchy: there is no
controller stack and no enforcement beyond CPU weight.

## Files

| File | Role |
| --- | --- |
| `src/sched/sched.c` | Run queues, vruntime, pick, spawn/exit/wait |
| `src/sched/sched.h` | `task_t`, `runqueue_t`, states, nice range |
| `src/sched/context.asm` | Kernel context switch |
| `src/sched/enter_user.asm` | Ring-3 entry |
| `src/sched/wait.c` | Wait queues |
| `src/sched/cgroup.c` | Group weights and accounting |
