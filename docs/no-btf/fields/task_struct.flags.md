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

The rule is the `flags` invariant of [Leg A: population](../leg-a-population.md#pin-flags); it
is not an anchor rule. It needs the [`mm`](task_struct.mm.md) slot, because it reads which
tasks are kernel threads from it, and runs over the slots the `pid` and `mm` pins left
unclaimed.

1. **Enumerate.** Every 4-aligned, unclaimed 4-byte offset in the sampled window is a candidate.
2. **Test two known tasks.** kthreadd must have `PF_KTHREAD` set there, and PID 1 must not.
3. **Reject pointer halves.** The slot is refused when the aligned pointer-sized word holding it
   is a kernel address on more than `EPSILON` of the sampled tasks (1 %, at least one task).
4. **Test the top bit.** `PF_SUSPEND_TASK` can be set on no more than the tolerance.
5. **Test the bits against the ring.** `PF_KTHREAD` must be set exactly on the tasks whose
   `mm` is NULL. Every task whose `comm` opens with `kworker/` must carry `PF_WQ_WORKER`,
   and a task that carries it must also carry `PF_KTHREAD`. Each rule forgives the tolerance.
6. **Decide.** Exactly one surviving offset is pinned, `POPULATION`, witnessed by every sampled
   task. The evidence reads *"flags: PF_KTHREAD set iff mm == NULL on <k>/<n> tasks,
   PF_WQ_WORKER on every kworker/\* and only on kthreads on <w>/<n>"*.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    M{mm pinned?} -->|no: not tried| X[declined]
    M -->|yes| A(4-aligned free u32)
    A --> B(PF_KTHREAD on kthreadd, not PID 1)
    B --> C(not inside a pointer word)
    C --> D(bit 31 rare, bits 21 and 5 match)
    D --> N{one survivor?}
    N -->|yes| P[pin flags]
    N -->|0 or 2+| X
```

Leg B can claim `flags` too on x86_64 and aarch64; the accessor model names it in 14 x86_64 and
13 aarch64 functions ([accessor members](../reference/accessor-members.md)). When both legs
claim it, the [merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both
sources if they agree, and drops the member if they disagree.

## Details

Each subsection walks one step of the chart. The ring walk, the sample window and the tolerance are shared by every population rule and are explained once on the leg page, under [walking and sampling the ring](../leg-a-population.md#ring-walk). The rule is [`flags`](../leg-a-population.md#pin-flags)
there; what follows is specific to this member.

### The candidate slots

**What is read.** One `u32` at every 4-aligned offset of each sampled task. In the kernel this is
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800), an `unsigned int`; 2.6.26 declares it the
same way near the top of the struct ([`flags`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1030)).

**The check.** The rule runs only when `mm` was pinned, and `ring.slots(4)` skips every byte the
anchors, `pid`/`tgid` and `mm`/`active_mm` already claimed ([`_pin_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L708),
[`recover_population_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1000)).

**Why this value.** The rule reads which tasks are kernel threads from the `mm` slot, so it cannot
run without it.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284),
which finds `flags` at `0x10` on four ports. No test pins the `mm` gate or the skipped `pid` and
`mm` bytes.

### kthreadd and PID 1, then the containing word

**What is read.** The candidate on kthreadd and PID 1; then the pointer-aligned word that holds the
candidate, on every sampled task.

**The check.** [`_flags_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L665): kthreadd's word has `PF_KTHREAD` set and PID 1's does
not (exact). Then [`_inside_a_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L701): the slot is refused when its containing word
reads as a kernel address on more than `ceil(n × EPSILON)` tasks.

**Why this value.** [`PF_KTHREAD`](../../reference/thresholds.md#pf-kthread) is the kernel's
[`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682), `0x00200000`; it is present in
2.6.28 ([`PF_KTHREAD`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1559)), and the code's comment
dates it to 2.6.27. kthreadd is a kernel thread and PID 1 is not.

**Discriminator and decoys.** Half of a pointer can carry bit 21 in step with the kernel threads:
the lower half of `files`, while every kernel thread shares `init_files`. The containing-word test
refuses it whatever its bits.

**Pinned by.** [`test_half_of_a_kthread_tracking_pointer_is_no_flags_word`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L442).
That decoy also fails the `PF_WQ_WORKER` count, so no test pins the containing-word check or the
kthreadd and PID 1 test on its own.

### The three bits against the ring

**What is read.** The candidate on every sampled task, the pinned `mm` word and each task's `comm`.

**The check.** `PF_SUSPEND_TASK` (bit 31) can be set on at most the tolerance of tasks. Then
[`_flags_bit_mismatches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L691) counts tasks where `PF_KTHREAD` is set but `mm` is not NULL or
the reverse, and tasks whose `comm` starts with `kworker/` without `PF_WQ_WORKER`, or that carry
`PF_WQ_WORKER` without `PF_KTHREAD`. Each count must stay within `ceil(n × EPSILON)`.

**Why this value.** [`PF_WQ_WORKER`](../../reference/thresholds.md#pf-wq-worker) is
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665), `0x00000020`, present in 3.10
([`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1615)) and dated by the code to 2.6.36.
Workers name themselves `kworker/…`; rescuer threads carry the bit under their workqueue's name,
so the bit is required on `kworker/` tasks but not limited to them.
[`PF_SUSPEND_TASK`](../../reference/thresholds.md#pf-suspend-task) is
[`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693), `0x80000000`, set only on the
task that called `freeze_processes()`. A kernel address and an all-ones word both carry bit 31.
[`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not calibrated.

**Discriminator and decoys.** The code names three slots that track bit 21: the upper half of
`thread.sp0`, the lower half of `files`, and an all-ones word such as `addr_limit` under
`KERNEL_DS`. The bit-31 test refuses all three, even when the containing word is no kernel
address.

![A flags word with bits 31, 21 and 5 marked, and five tasks showing the true flags slot beside the lower half of files and an all-ones word, both refused for bit 31](../../assets/diagrams/population-flags-bits.svg)

**Worked example.** The synthetic kernel of the unit tests ([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)) lays 35
tasks on x86_64 with `flags` at `0x10`: kernel threads read `PF_KTHREAD`, plus `PF_WQ_WORKER` on
`kworker/` and rescuer threads, user tasks read `0x00400100`. An all-ones word laid at `0x700` on
every kernel thread fails the bit-31 test. With one task caught mid-exit (its `mm` already NULL),
the evidence reads *"flags: PF_KTHREAD set iff mm == NULL on 34/35 tasks, PF_WQ_WORKER on every
kworker/\* and only on kthreads on 35/35"*; two such tasks exceed the tolerance of 1.

**Pinned by.** [`test_an_all_ones_word_on_every_kthread_is_no_flags_word`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L429),
[`test_one_exiting_task_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L387) and
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399).
No test pins the `PF_WQ_WORKER` count or the tolerance on bit 31.

### Exactly one survivor

**The check.** [`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390) pins a single survivor as `flags`, 4 bytes, tier
`POPULATION`, witnesses the sampled tasks; two or more are [withheld](../../reference/glossary.md#withheld); none is
refused.

**Pinned by.** [`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292) (the evidence on a clean
ring reads 35/35 for both counts),
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
(the tier) and
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399)
(no survivor).

## Why the answer is unique

One bit that follows the kernel threads is too thin a signature. The code's docstring names
three slots that carry bit 21 in step with them: the upper half of `thread.sp0`, the lower half
of `files` while every kernel thread shares `init_files`, and an all-ones word such as
`addr_limit` under `KERNEL_DS`. A kernel address and an all-ones word both have the top bit
set, so the `PF_SUSPEND_TASK` test rejects all three, and the pointer-word test rejects any slot
that is plainly part of a pointer. What survives must also carry `PF_WQ_WORKER` on every
`kworker/` task and on no task without `PF_KTHREAD`. The rule pins only when exactly one offset passes; it never prefers one
survivor over another.

### When it declines

- Two or more offsets survive: *"'flags' was withheld: <n> slots survive its population
  invariant (…)."*, naming every surviving offset.
- No offset survives: *"'flags' was not recovered: no slot satisfies its population invariant
  over <n> tasks."* The rule's premise does not hold on a kernel older than 2.6.27, which has
  no `PF_KTHREAD` bit.
- `mm` was not pinned: the rule is not tried and records no refusal of its own; the `mm`
  refusal explains the gap.
- The population leg did not run: the page-table walk declined, or the
  [order witness](../../reference/glossary.md#order-witness) fired. See
  [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population leg stopped for a ring-level reason; see
  [its refusals](../leg-a-population.md#when-it-declines).

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
