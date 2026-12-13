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

The member `flags` holds the `PF_*` bits of a task. They indicate, among other properties,
whether the task is a kernel thread or a workqueue worker. The plugin `linux.kthreads.Kthreads`
reads this member.

## At a glance

| | |
|---|---|
| Kernel object | [`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) in `struct task_struct` |
| Used when | Without BTF, the population stage of leg A checks `flags` after it has located [`mm`](task_struct.mm.md). |
| Architectures | On x86_64, aarch64 and x86_32, the `unsigned int` occupies 4 bytes. |
| Kernel versions | All supported releases. The rule has no version limits. The comments in the code date `PF_KTHREAD` to v2.6.27 and `PF_WQ_WORKER` to v2.6.36. |
| Tier | POPULATION |
| Emitted to the ISF | Yes, as an `unsigned int`. |
| Pakunoda function | `recovery.layout.population._pin_flags` |

## What it is in the kernel

The kernel declares
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) near the
beginning of `struct task_struct`. The static initialiser of `init_task` sets
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L73) to `PF_KTHREAD`.
At fork, [`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118)
sets [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2209) for
kernel threads. For a workqueue worker,
[`set_pf_worker`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L3314) sets
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/workqueue.c#L3318).
Pakunoda examines three bits.

| Bit | Value | Meaning |
|---|---|---|
| [`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682) | `0x00200000` | The task is a kernel thread and has no `mm` of its own. |
| [`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665) | `0x00000020` | The task is a workqueue worker named `kworker/…` or a rescuer thread. |
| [`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693) | `0x80000000` | The task initiates a suspend. |

## How Pakunoda finds it

The rule belongs to [Leg A: population](../leg-a-population.md#pin-flags). It uses
[`mm`](task_struct.mm.md) to distinguish kernel threads from user tasks. Once the solver knows
this offset, it examines the bytes that remain free after the anchor, `pid` and `mm` checks.

1. **Find candidates.** Examine each 4-byte-aligned offset where four unclaimed bytes fit within
   the sample window.
2. **Check two known tasks.** The word in kthreadd must have `PF_KTHREAD` set. In PID 1, the bit
   must be clear.
3. **Exclude parts of pointers.** Count the tasks in which the aligned pointer-sized word
   containing the candidate is a kernel address. Reject the candidate if this count exceeds the
   tolerance of `EPSILON` (1 % of the sample, rounded up to at least one task).
4. **Check the top bit.** The number of tasks with `PF_SUSPEND_TASK` set must also stay within
   the tolerance.
5. **Compare the bits across the sample.** Compare `PF_KTHREAD` with `mm == NULL`. A name in
   `comm` that starts with `kworker/` requires `PF_WQ_WORKER`, and `PF_WQ_WORKER` requires
   `PF_KTHREAD`. Apply the tolerance separately to the two mismatch counts.
6. **Require one offset.** If exactly one candidate passes, the solver issues a `POPULATION`
   claim with one witness per sampled task. The evidence reads
   `flags: PF_KTHREAD set iff mm == NULL on <k>/<n> tasks, PF_WQ_WORKER on every kworker/* and only on kthreads on <w>/<n>`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    M{mm pinned?} -->|no, skip rule| X[no claim]
    M -->|yes| A("free u32 at a 4-byte boundary")
    A --> B(PF_KTHREAD on kthreadd, not PID 1)
    B --> C("count kernel pointers within tolerance")
    C --> D("check bits 31, 21 and 5 within tolerance")
    D --> N{one survivor?}
    N -->|yes| P[pin flags]
    N -->|0 or 2+| X
```

Leg B can also locate `flags`. The accessor model lists 14 x86_64 and 13 aarch64 functions (see
[accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) records both sources and retains tier `POPULATION`. A
disagreement removes the member.

## Details

For the sample window and the tolerance, see
[walking and sampling the ring](../leg-a-population.md#ring-walk). The section on
[`flags`](../leg-a-population.md#pin-flags) describes the complete rule. Here we examine why one
bit alone cannot identify the member.

### The candidate slots

**What is read.** For each sampled task, the solver examines one `u32` at each 4-byte-aligned
candidate offset. The kernel declares
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L800) as an
`unsigned int`. The same declaration occurs near the beginning of the structure in v2.6.26 (see
[`flags`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1030)).

**The check.** The solver calls
[`_pin_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L708)
only if the population stage has located `mm` (see
[`recover_population_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L1000)).
The iterator `ring.slots(4)` skips any candidate that overlaps the bytes reserved for the
anchors, `mm`, `active_mm` and, when available, `pid` and `tgid`.

**Why this value.** The rule uses the value of `mm` in each task to check the kernel-thread bit.
Without the offset of `mm`, it cannot make this comparison.

**Pinned by.** The test
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
locates `flags` at `0x10` on four architectures. No population test directly checks that the
solver skips `flags` when it cannot locate `mm`. These tests also leave the exclusion of bytes
reserved by the `pid` and `mm` rules unchecked.

### kthreadd and PID 1, then the containing word

**What is read.** The solver first examines the candidate in kthreadd and PID 1. For each task,
it then reads the aligned pointer-sized word that contains the candidate.

**The check.** The function
[`_flags_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L665)
requires `PF_KTHREAD` to be set in kthreadd and clear in PID 1. Neither condition permits an
exception. Next,
[`_inside_a_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L701)
rejects the candidate if the containing word is a kernel address in more than
`ceil(n × EPSILON)` of the `n` sampled tasks.

**Why this value.** Pakunoda uses [`PF_KTHREAD`](../../reference/thresholds.md#pf-kthread) with
the value `0x00200000`, as defined by the kernel
([`PF_KTHREAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1682)). We
find this definition in v2.6.28 (see
[`PF_KTHREAD`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1559)),
and the code comment dates it to v2.6.27. The kernel thread kthreadd has this bit set, whereas
the user process with PID 1 has it clear.

**Discriminator and decoys.** Consider the lower half of `files` when all kernel threads share
`init_files`. Bit 21 can then follow the same pattern as `PF_KTHREAD`. Checking the full
pointer-sized word allows the solver to exclude this candidate regardless of the lower bits.

**Pinned by.** The test
[`test_half_of_a_kthread_tracking_pointer_is_no_flags_word`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L442)
also exceeds the permitted number of `PF_WQ_WORKER` mismatches. It therefore cannot isolate the
effect of the pointer check. No population test independently checks the initial comparison of
kthreadd and PID 1.

### The three bits against the ring

**What is read.** In each sampled task, the solver uses the candidate word, the pointer at the
known offset of `mm` and the name in `comm`.

**The check.** The solver first counts tasks with `PF_SUSPEND_TASK` (bit 31) set. The function
[`_flags_bit_mismatches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L691)
then counts two types of mismatch separately.

A kernel-thread mismatch occurs if `PF_KTHREAD` is set with a non-NULL `mm` or clear with a NULL
`mm`. A worker mismatch occurs if a `kworker/` task lacks `PF_WQ_WORKER` or a task has
`PF_WQ_WORKER` set without `PF_KTHREAD`. None of the three counts may exceed
`ceil(n × EPSILON)`.

**Why this value.** The value of [`PF_WQ_WORKER`](../../reference/thresholds.md#pf-wq-worker) is
`0x00000020` in the kernel
([`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1665)).
This bit occurs in v3.10 (see
[`PF_WQ_WORKER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1615)),
and the code comment dates it to v2.6.36. Workers use names that start with `kworker/`. Rescuer
threads can carry the same bit under their workqueue's name. Consequently, the prefix implies
the bit, but the bit alone does not imply the prefix.

Only the task that called `freeze_processes()` sets
[`PF_SUSPEND_TASK`](../../reference/thresholds.md#pf-suspend-task), which the kernel defines as
`0x80000000`
([`PF_SUSPEND_TASK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1693)).
Kernel addresses can set this bit, as does a word of all ones. The tolerance
[`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not
calibrated.

**Discriminator and decoys.** The code describes three cases in which bit 21 can follow the
kernel threads. These are the upper half of `thread.sp0`, the lower half of `files` and a word
with all bits set, e.g. `addr_limit` under `KERNEL_DS`. If bit 31 occurs too often, the solver
can exclude the candidate even when the containing word does not look like a kernel address.

![The figure marks bits 31, 21 and 5 in flags. For the five tasks shown, both alternative columns have bit 31 set too often.](../../assets/diagrams/population-flags-bits.svg)

The figure illustrates the frequency of bit 31. An earlier check can already exclude a
candidate. For example, the last column contains `0xfffff000` in PID 1. This value has bit 21
set. The solver rejects the candidate because this bit must be clear in PID 1.

**Worked example.** In the synthetic x86_64 kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
all 35 tasks have `flags` at `0x10`. Kernel threads carry `PF_KTHREAD`. Workers named
`kworker/…` and rescuer threads also carry `PF_WQ_WORKER`. User tasks contain `0x00400100`.

The test sets all bits at `0x700` in each kernel thread. Bit 31 occurs too often at this offset.
In a separate test, a user task has already cleared `mm` during exit. The evidence reads
`flags: PF_KTHREAD set iff mm == NULL on 34/35 tasks, PF_WQ_WORKER on every kworker/* and only on kthreads on 35/35`.
A second such task exceeds the tolerance of one.

**Pinned by.** The test
[`test_an_all_ones_word_on_every_kthread_is_no_flags_word`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L429)
covers a word with all bits set. For one and two tasks in the process of exiting, see
[`test_one_exiting_task_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L387)
and
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399).
No population test isolates the worker mismatch count or the tolerance for bit 31.

### Exactly one survivor

**The check.** For a single candidate,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
returns its offset. The function `_pin_flags` then issues the claim for `flags`. It spans 4
bytes, has tier `POPULATION` and counts one witness per sampled task. If several candidates
pass, the claim is [withheld](../../reference/glossary.md#withheld). If none pass, the solver
reports that no offset satisfies the rule.

**Pinned by.** On an intact ring,
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292)
checks that both counts read 35/35. For the tier, see
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284).
In
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399),
no candidate survives.

## Why the answer is unique

A word can reproduce the pattern of `PF_KTHREAD` without containing `flags`. For example, when
kernel threads share `init_files`, the lower half of `files` can have bit 21 set on the same
tasks. The upper half of `thread.sp0` and `addr_limit` under `KERNEL_DS` can give similar
results.

The solver therefore checks the containing pointer-sized word and the frequency of bit 31. It
also compares `PF_WQ_WORKER` with the task name and the kernel-thread bit. Within the tolerance,
every `kworker/` task must have the worker bit and only kernel threads may carry it. The solver
requires exactly one offset to pass all checks.

### When it declines

- Several offsets can pass. The solver names each one in
  `'flags' was withheld: <n> slots survive its population invariant (…).`
- If no offset passes, the solver reports
  `'flags' was not recovered: no slot satisfies its population invariant over <n> tasks.`
  Kernels before v2.6.27 lack `PF_KTHREAD`, so the premise of the rule does not hold.
- Without an offset for `mm` from the population stage, the solver skips `flags`. The refusal
  for `mm` explains the missing result. There is no separate refusal for `flags`.
- With no valid page-table walk or a contradiction reported by the
  [order witness](../../reference/glossary.md#order-witness), the solver skips the population
  checks. See [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population stage stops if it lacks an anchor for `tasks` or `comm`, if the ring is broken
  or too short, or if it cannot identify kthreadd. See
  [its refusals](../leg-a-population.md#when-it-declines).

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
