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

# `task_struct.mm`

The pointer `mm` refers to the `struct mm_struct` that describes a task's own address space. For
kernel threads, this pointer is NULL. Process-listing plugins such as `linux.pslist.PsList` read
`mm`. Pakunoda locates it together with [`active_mm`](task_struct.active_mm.md) in the tasks
sampled from the ring.

## At a glance

| | |
|---|---|
| Kernel object | [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) in `struct task_struct` |
| Used when | Without BTF, the population stage of leg A requires a Tier B page-table walk. |
| Architectures | Each pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All supported releases. The population rules have no version limits. |
| Tier | POPULATION |
| Emitted to the ISF | Yes, as a pointer to `struct mm_struct`. |
| Pakunoda function | `recovery.layout.population._pin_mm` |

## What it is in the kernel

In `struct task_struct`, the pointers
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) are
adjacent. The first refers to the task's own address space and the second to the one it
currently uses. The static initialiser of `init_task` sets
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) to NULL and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`.

At fork, [`copy_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1697) leaves
both [`mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1708) and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1709) NULL for a
kernel thread. For a user task, it stores the same address in
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1729) and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1730). A running
kernel thread borrows the previous task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297). When the
scheduler switches the thread out, it clears the thread's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301). We
therefore usually find two NULL pointers in a captured kernel thread.

## How Pakunoda finds it

As described in [Leg A: population](../leg-a-population.md#pin-mm), the population stage
examines `mm` and `active_mm` as a pair. Neither member has its own static anchor rule. After
the [`pid`](task_struct.pid.md) check, the solver examines the remaining unclaimed bytes.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Find candidate pairs.** At each pointer-aligned offset, check that two consecutive pointers
   fit in the sample window and that all their bytes are free.
2. **Check the three known tasks.** The first pointer must be NULL in `init_task` and kthreadd.
   The second pointer in `init_task` may be NULL or a kernel address. In PID 1, a user process,
   both words must contain the same kernel address.
3. **Exclude pointers into the task.** Reject the pair if either pointer in any task refers to a
   location within that task's sampled bytes. This check excludes a saved register area on some
   x86_64 kernels that can pass the other checks.
4. **Check the sample.** All non-NULL `mm` values must be kernel addresses, and at least two
   distinct addresses must occur. Where `mm` is NULL, `active_mm` must be NULL or a kernel
   address. For tasks with a non-NULL `mm`, count each unequal pair as one mismatch. Allow 1 %
   of the entire sample (`EPSILON`), rounded up to a whole task.
5. **Check the page tables.** If the anchors located `mm_struct.pgd` in `init_mm`, examine each
   distinct non-NULL `mm` target. Its `pgd` must be a page-aligned kernel address with a
   readable first word. The same tolerance applies to the number of failing targets.
6. **Require one pair.** If only offset `p` passes, record `p` for `mm` and `p + pointer size`
   for `active_mm`. Both claims have tier `POPULATION` and one witness per sampled task.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(pointer-aligned free pair) --> B(trio test, no self-pointer)
    B --> C("at least two mm objects, count active_mm mismatches")
    C --> G{pgd anchored?}
    G -->|yes| H("check page tables within tolerance")
    G -->|no| N{one survivor?}
    H --> N
    N -->|yes| P[pin mm, active_mm at +1 word]
    N -->|0 or 2+| X[declined]
```

The lower offset belongs to `mm`. Its evidence starts with
`mm: NULL on <k>/<n> tasks (init, kthreadd), non-NULL on pid1 with active_mm == mm, …`. The line
also describes `init_task.active_mm` as `NULL`, `&init_mm` or `live`. If the solver checked
`pgd`, it includes the number of targets that passed.

Leg B can also locate `mm`. The accessor model lists 12 functions on each of x86_64 and aarch64
(see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) records both sources and retains tier `POPULATION`. A
disagreement removes the member.

## Details

For the sample window and the tolerance, see
[walking and sampling the ring](../leg-a-population.md#ring-walk). The section on
[`mm` and `active_mm`](../leg-a-population.md#pin-mm) describes the complete rule. Here we
examine how the solver identifies `mm` from the values of the first pointer and the objects to
which it refers.

### The candidate pairs

**What is read.** At each pointer-aligned offset `p`, the solver examines two consecutive
pointers in each sampled task. It applies the architecture's pointer mask to non-NULL values.
The kernel declares
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) immediately
before [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922).
In v3.10, both declarations share one line (see
[`active_mm`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1099)). In
v4.19, [`mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L688) and
[`active_mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L689) appear
on separate lines in the same order and layout.

**The check.** The function
[`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)
uses `ring.slots(ptr, 2 * ptr)` to select offsets `p` where both words fit within the window and
are free. The solver has already reserved the bytes used by the anchors and, if it found `pid`
and `tgid`, the eight bytes of that pair.

**Why this value.** The declaration places `active_mm` one pointer after `mm`. A single
candidate offset therefore covers both members.

**Pinned by.** For the offsets on each architecture, see
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284).
The test
[`test_slots_are_width_aligned_and_fit_the_claim_span`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L825)
checks that both words fit. No population test directly checks the bytes reserved for `pid` and
`tgid`.

### The trio and the self-pointer test

**What is read.** The solver checks the values in `init_task`, kthreadd and PID 1 before
examining the full sample.

**The check.** The function
[`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482)
requires a NULL first word in `init_task` and kthreadd. The second word in `init_task` must be
NULL or a kernel address. In PID 1, the first word must be a kernel address and the second must
repeat it.

For each sampled task,
[`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500)
then checks that neither pointer lies in `[task, task + sample length)`. Both checks are exact.

**Why this value.** The initialiser sets
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) to NULL and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`.
Kernel threads have no address space of their own. PID 1 is a user process and runs in its own
address space, so its two pointers agree. A `task_struct` never contains an embedded
`mm_struct`.

**Discriminator and decoys.** The code describes two cases. A pair such as `splice_pipe` and
`task_frag.page` may contain a pointer only in tasks that own a pipe. A NULL or different second
word in PID 1 excludes it.

On x86_64 with v5.15, a saved XSAVE area can contain `task + slot` on most of the ring. This
candidate can pass every other check. The address inside the task excludes it.

**Pinned by.** The tests
[`test_a_splice_like_pair_with_a_null_second_word_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L573)
and
[`test_a_pair_that_differs_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L584)
cover a NULL or different second word in PID 1. The tests
[`test_a_self_pointing_pair_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L592)
and
[`test_a_single_word_inside_its_own_task_is_enough_to_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L605)
check pointers into the task, including a case where only the second pointer falls within it. No
population test separately checks the second word of `init_task`, the kernel address in PID 1 or
each of the two NULL requirements.

### The population test

**What is read.** The solver reads both pointers in each sampled task.

**The check.** The function
[`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554)
requires at least two distinct non-NULL values of `mm`, all kernel addresses. Where `mm` is
NULL, `active_mm` must be NULL or a kernel address. Where `mm` is set, the solver permits
`active_mm` to differ from it in at most `ceil(n × EPSILON)` tasks out of the `n` sampled.

**Why this value.** A user task runs in its own address space. A kernel thread borrows the
previous task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297) while it
runs, and the scheduler clears its
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301) when it
switches the thread out. Both NULL and a borrowed address are therefore valid in the second
word.

Requiring two distinct objects excludes a pair that contains a pointer only in PID 1. The
tolerance [`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound,
not calibrated. With too little tolerance, an unusual task can invalidate the pair. Too much can
admit an unrelated pair whose values agree on most tasks.

![Three pointer pairs in five tasks. The second pair fails in PID 1 and the register area points back into its task. The lower part shows how the solver checks pgd for the mm and active_mm pair.](../../assets/diagrams/population-mm-pair.svg)

**Pinned by.** The tests
[`test_one_shared_mm_is_too_few`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L884)
and
[`test_a_user_space_mm_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L891)
check the minimum number of objects and a user-space value for `mm`. For a NULL first word
followed by a user-space address, see
[`test_a_kthread_borrowing_a_user_space_word_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L897).
The test
[`test_active_mm_mismatches_beyond_tolerance_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L903)
checks the tolerance.

### The `pgd` shape and the decision

**What is read.** If the anchors located `mm_struct.pgd`, the solver reads
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) in every
distinct non-NULL `mm` target. For a valid, aligned address it also reads the first word of the
page.

**The check.** Without the anchor,
[`_mm_pgd_shape_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L533)
accepts the candidate at this step. Otherwise a valid `pgd` must be a non-NULL kernel address
aligned to the architecture's page size. Its first word must be readable. At most
`ceil(n × EPSILON)` targets may fail, where `n` is the number of sampled tasks.

For a single surviving pair,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
returns the offset `p`. The function `_pin_mm` assigns `mm` to `p` and `active_mm` to
`p + pointer size`. Both `POPULATION` claims have one witness per sampled task. If several
offsets pass, the pair is [withheld](../../reference/glossary.md#withheld). If none pass, the
solver refuses the pair.

**Why this value.** Each live `mm_struct` refers to a page-aligned top-level page table. An
unrelated object, such as a pipe or a page, rarely contains a suitable pointer at the same
offset.

**Worked example.** In the synthetic x86_64 kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
the sample contains 35 tasks. The pair in `init_task` reads NULL and `&init_mm`. For the
remaining kernel threads, those at odd ring indices borrow PID 1's `mm` and those at even
indices have two NULL pointers. The solver places `mm` at `0x400` and `active_mm` at `0x408`.
The evidence includes *"init_task.active_mm &init_mm"*.

**Pinned by.** For the offsets and evidence, see
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
and
[`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292).
The `TestMmPgdShape` cases include
[`test_misaligned_pgds_beyond_tolerance_refuse_the_slot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L642).
No population test supplies a user-space `pgd` or leaves two surviving pairs.

## Why the answer is unique

Several adjacent pointers can resemble `mm` and `active_mm` on most tasks. The pair must also
match the three known tasks and satisfy the checks across the sample. If the solver knows the
offset of `pgd`, it can examine the page tables as well.

A pair such as `splice_pipe` and `task_frag.page` can fail on PID 1. The saved register area
fails because it points into the task itself. The solver makes a claim only if exactly one
offset passes all applicable checks.

### When it declines

- Several offsets can pass. The solver names each one in
  `'mm' was withheld: <n> slots survive its population invariant (…).`
- If no offset passes, the solver reports
  `'mm' was not recovered: no slot satisfies its population invariant over <n> tasks.`
- With no valid page-table walk or a contradiction reported by the
  [order witness](../../reference/glossary.md#order-witness), the solver skips the population
  checks. See [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population stage stops if it lacks an anchor for `tasks` or `comm`, if the ring is broken
  or too short, or if it cannot identify kthreadd. See
  [its refusals](../leg-a-population.md#when-it-declines).

Both diagnostics name `mm`. The population stage accepts or refuses the two members together. If
it cannot locate `mm`, it skips the [`flags`](task_struct.flags.md) rule.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
