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

# `task_struct.active_mm`

The pointer `active_mm` identifies the address space in which a task runs. For a user task, this
is its own `mm`. A kernel thread can borrow an address space or have a NULL `active_mm`.

For every task listed by `linux.pslist.PsList`, Volatility's `task_struct.is_valid` compares
`active_mm` with `mm`. The `LinuxStacker` also requires this member. Pakunoda locates
`active_mm` and [`mm`](task_struct.mm.md) together in the tasks sampled from the ring.

## At a glance

| | |
|---|---|
| Kernel object | [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) in `struct task_struct` |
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

The declaration places `active_mm` one pointer after `mm`. Both claims share the same evidence,
except that the line for the second member starts with `active_mm:` in place of `mm:`.

Leg B can also locate `active_mm`. The accessor model lists three x86_64 and four aarch64
functions (see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) records both sources and retains tier `POPULATION`. A
disagreement removes the member.

## Details

For the sample window and the tolerance, see
[walking and sampling the ring](../leg-a-population.md#ring-walk). The section on
[`mm` and `active_mm`](../leg-a-population.md#pin-mm) describes the complete rule. Here we
examine how the second pointer distinguishes the pair from other adjacent words in
`task_struct`.

### The word one pointer past `mm`

**What is read.** For each candidate `mm` offset `p`, the solver reads the pointer at
`p + pointer size`. It applies the architecture's pointer mask to non-NULL values. The kernel
declares [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921)
immediately before
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922). In
v3.10, both declarations share one line (see
[`active_mm`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1099)). In
v4.19, [`mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L688) and
[`active_mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L689) appear
on separate lines in the same order and layout.

**The check.** The function
[`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)
uses `ring.slots(ptr, 2 * ptr)` to select offsets at which both words fit within the window and
are free. The claim for `active_mm` spans one pointer at `p + pointer size`.

**Why this value.** The two members are adjacent on all supported architectures. Their distance
therefore equals the pointer size.

**Pinned by.** The test
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
verifies `active_mm == mm + pointer size` for the offsets on four architectures.

### What the second word may read

**What is read.** The solver examines both pointers in `init_task`, PID 1 and the other sampled
tasks.

**The check.** In `init_task`, the second word must be NULL or a kernel address. In PID 1, it
must equal the first word
([`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482)).

If `mm` is NULL, `active_mm` must be NULL or a kernel address. Otherwise,
[`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554)
allows `active_mm` to differ from `mm` in at most `ceil(n × EPSILON)` tasks out of the `n`
sampled. Neither word may point into the task's own sampled bytes
([`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500)).

**Why this value.** The initialiser sets
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`.
At capture, the idle task may still hold this address or refer to a live address space. A user
task runs in its own address space. A kernel thread borrows the previous task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297) while it
runs, and the scheduler clears its
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301) when it
switches the thread out. This explains why either NULL or a borrowed kernel address is valid.

The tolerance [`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic
bound, not calibrated. With too little tolerance, an unusual task can invalidate the pair. Too
much can admit an unrelated pair whose values agree on most tasks.

Consider a task partway through exit. Its `mm` is already NULL, but `active_mm` still refers to
its old address space. Since this is a kernel address, the solver counts no mismatch.

**Discriminator and decoys.** A pair such as `splice_pipe` and `task_frag.page` may contain a
pointer only in tasks that own a pipe. If the second word in PID 1 is NULL, the pair fails the
first check. A user-space address in the second word of a kernel thread fails the population
check. On x86_64 with v5.15, the saved XSAVE area can point back into the task itself.

![Three pointer pairs in five tasks. The second pair fails in PID 1 and the register area points back into its task. The lower part shows how the solver checks pgd for the mm and active_mm pair.](../../assets/diagrams/population-mm-pair.svg)

**Worked example.** In the synthetic x86_64 kernel
([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
`mm` lies at `0x400`. In `init_task`, the two words contain `0` and `&init_mm`. For the other
kernel threads, the first word is `0`. At odd ring indices the second word holds PID 1's `mm`,
and at even indices it is `0`.

In the exit tests, a task can also hold `0` and its old `mm`. All these pairs are valid. The
solver assigns `0x408` to `active_mm` and starts the evidence with `active_mm:`.

**Pinned by.** The tests
[`test_a_pair_that_differs_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L584)
and
[`test_a_kthread_borrowing_a_user_space_word_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L897)
check the values in PID 1 and a kernel thread. For mismatches above the tolerance and a second
word that points inside the task, see
[`test_active_mm_mismatches_beyond_tolerance_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L903)
and
[`test_a_single_word_inside_its_own_task_is_enough_to_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L605).

The exit cases in
[`test_one_exiting_task_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L387)
and
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399)
show why an old address space with a NULL `mm` does not count as a mismatch. In the second case,
the refusal for `flags` requires the solver to have located `mm` first. No population test
isolates the condition on `init_task.active_mm`.

### Exactly one survivor

**The check.** The rule for [`mm`](task_struct.mm.md#details) checks the page tables only if the
anchors located `mm_struct.pgd`. If
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
returns a single surviving offset, `_pin_mm` issues both claims. If several pass, the pair is
[withheld](../../reference/glossary.md#withheld) and the diagnostic lists the offsets under
`mm`. With no remaining offset, the solver refuses the pair.

**Pinned by.** The test
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
checks both offsets. In
[`test_misaligned_pgds_beyond_tolerance_refuse_the_slot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L642),
misaligned page tables leave no candidate for `mm`. No population test leaves two surviving
offsets or checks the evidence line for `active_mm`.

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
