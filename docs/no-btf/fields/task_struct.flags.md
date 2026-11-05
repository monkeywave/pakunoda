---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/population.py
  - src/pakunoda/recovery/layout/leg.py
  - src/pakunoda/recovery/layout/merge.py
tests:
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/recovery/layout/test_merge.py
---

# `task_struct.flags`

`flags` holds the task's `PF_*` bits, among them whether it is a kernel thread or a workqueue
worker. `linux.kthreads.Kthreads` reads it.

## At a glance

| | |
|---|---|
| Kernel object | [`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) in `struct task_struct` |
| Used when | no BTF; leg A population, after [`mm`](task_struct.mm.md) is pinned |
| Architectures | x86_64, aarch64 and x86_32; the slot is a 4-byte `unsigned int` on every port |
| Kernel versions | every supported kernel; the rule has no version gate, but its bits exist only from 2.6.27 (`PF_KTHREAD`) and 2.6.36 (`PF_WQ_WORKER`), as the constants' comments in the code say |
| Tier | POPULATION |
| Emitted to the ISF | yes, typed as `unsigned int` |
| Pakunoda function | `recovery.layout.population._pin_flags` |

## What it is in the kernel

[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) sits near the top of `struct task_struct`. The static
initialiser of `init_task` sets [`flags`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L73) to `PF_KTHREAD`. At fork,
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) sets [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2209) exactly
for a kernel thread, and [`set_pf_worker`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L3314) sets
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L3318) on a workqueue worker. Pakunoda relies on three
bits:

| Bit | Value | Meaning |
|---|---|---|
| [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682) | `0x00200000` | a kernel thread, one with no `mm` |
| [`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665) | `0x00000020` | a workqueue worker, named `kworker/…`, or a rescuer thread |
| [`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693) | `0x80000000` | the one task driving a suspend |

## How Pakunoda finds it

The rule is the `flags` invariant of [Leg A: population](../leg-a-population.md#the-pins); it
is not an anchor rule. It needs the [`mm`](task_struct.mm.md) slot, because it reads which
tasks are kernel threads from it, and runs over the slots the `pid` and `mm` pins left
unclaimed.

1. **Enumerate.** Every 4-aligned, unclaimed 4-byte offset in the sampled window is a candidate.
2. **Test two known tasks.** kthreadd must have `PF_KTHREAD` set there, and PID 1 must not.
3. **Reject pointer halves.** The slot is refused when the aligned pointer-sized word holding it
   is a kernel address on more than `EPSILON` of the ring (1 %, at least one task).
4. **Test the top bit.** `PF_SUSPEND_TASK` may be set on no more than the tolerance.
5. **Test the bits against the ring.** `PF_KTHREAD` must be set exactly on the tasks whose
   `mm` is NULL. Every task whose `comm` opens with `kworker/` must carry `PF_WQ_WORKER`,
   and only kernel threads may carry it. Each rule forgives the tolerance.
6. **Decide.** Exactly one surviving offset is pinned, `POPULATION`, witnessed by every ring
   task. The evidence reads *"flags: PF_KTHREAD set iff mm == NULL on <k>/<n> tasks,
   PF_WQ_WORKER on every kworker/\* and only on kthreads on <w>/<n>"*.

```mermaid
flowchart TD
    M{mm pinned?} -->|no| Z[not tried]
    M -->|yes| A["4-aligned free slot"]
    A --> K{"PF_KTHREAD on kthreadd, not on PID 1?"}
    K -->|no| D[drop slot]
    K -->|yes| W{"inside a pointer word?"}
    W -->|yes| D
    W -->|no| T{"top bit clear, PF_KTHREAD iff mm NULL, kworker bit?"}
    T -->|no| D
    T -->|yes| S[survivor]
    S --> N{exactly one survivor?}
    N -->|yes| P[pin flags]
    N -->|no| R[refused]
```

Leg B can claim `flags` too on x86_64 and aarch64; the accessor model names it in 14 x86_64 and
13 aarch64 functions ([accessor members](../reference/accessor-members.md)). When both legs
claim it, the [merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both
sources if they agree, and drops the member if they disagree.

## Why the answer is unique

One bit that follows the kernel threads is too thin a signature. The code's docstring names
three slots that carry bit 21 in step with them: the upper half of `thread.sp0`, the lower half
of `files` while every kernel thread shares `init_files`, and an all-ones word such as
`addr_limit` under `KERNEL_DS`. A kernel address and an all-ones word both have the top bit
set, so the `PF_SUSPEND_TASK` test rejects all three, and the pointer-word test rejects any slot
that is plainly part of a pointer. What survives must also carry `PF_WQ_WORKER` on exactly the
workqueue workers. The rule pins only when exactly one offset passes; it never prefers one
survivor over another.

### When it declines

- Two or more offsets survive: *"'flags' was withheld: <n> slots survive its population
  invariant (…)."*, naming every surviving offset.
- No offset survives: *"'flags' was not recovered: no slot satisfies its population invariant
  over <n> tasks."* The rule's premise does not hold on a kernel older than 2.6.27, which has
  no `PF_KTHREAD` bit.
- `mm` was not pinned: the rule is not tried and records no refusal of its own; the `mm`
  refusal explains the gap.
- The population leg did not run at all, for a ring-level reason; see
  [its refusals](../leg-a-population.md#when-it-declines).

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
