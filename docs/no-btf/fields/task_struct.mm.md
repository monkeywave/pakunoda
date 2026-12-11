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

`mm` points at the task's own address space, its `struct mm_struct`, and is NULL on kernel threads. The process-listing plugins read it, `linux.pslist.PsList` among them. Pakunoda pins it together with [`active_mm`](task_struct.active_mm.md), as one pair, from the
whole task ring.

## At a glance

| | |
|---|---|
| Kernel object | [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) in `struct task_struct` |
| Used when | no BTF; leg A population, which needs the Tier B page-table walk |
| Architectures | x86_64, aarch64 and x86_32; the slot is one pointer wide |
| Kernel versions | every supported kernel (no population rule is version-gated) |
| Tier | POPULATION |
| Emitted to the ISF | yes, typed as a pointer to `struct mm_struct` |
| Pakunoda function | `recovery.layout.population._pin_mm` |

## What it is in the kernel

`struct task_struct` declares [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and then
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922), two adjacent pointers. `mm` is the task's own
address space and is NULL on every kernel thread; `active_mm` is the address space the task
runs on. The static initialiser of `init_task` sets [`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) to NULL
and [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`. At fork,
[`copy_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1697) leaves a kernel thread with
[`mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1708) and [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1709) NULL, and gives a user
task the same object in [`mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1729) and [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1730).
A kernel thread borrows the previous task's [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297) only
while it runs, and the scheduler sets its [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301) back to NULL
when the thread is switched out. A captured kernel thread therefore usually reads NULL in both
words.

## How Pakunoda finds it

The rule is the `mm`/`active_mm` invariant of
[Leg A: population](../leg-a-population.md#pin-mm); it is not an anchor rule. It runs after
the [`pid`](task_struct.pid.md) pin, over the slots that pin left unclaimed.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Enumerate.** Every pointer-aligned offset where two unclaimed pointers fit is a candidate:
   `mm` at the offset, `active_mm` one pointer later.
2. **Test the three known tasks.** The first word is NULL on `init_task` and on kthreadd.
   `init_task`'s second word is NULL or a kernel address. On PID 1, a user process on every
   kernel, the first word is a kernel address and the second repeats it.
3. **Reject self-pointers.** The slot is refused when a word of the pair, on any task, points
   inside that task's own sampled bytes. A saved register area on some x86_64 kernels reads such
   an address and passes every other test.
4. **Test the population.** At least two distinct non-NULL `mm` values, all kernel addresses;
   `active_mm == mm` on every task that has an `mm`, forgiving `EPSILON` (1 %, at least one
   task); where `mm` is NULL, the second word is NULL or a kernel address.
5. **Test the pointees.** When the anchors pinned `mm_struct.pgd` in `init_mm`, each distinct
   `mm` pointee's `pgd` must be a page-aligned kernel address whose first word reads, again
   within the tolerance.
6. **Decide.** Exactly one surviving offset is pinned: `mm` there and `active_mm` one pointer
   on, both `POPULATION`, witnessed by every sampled task.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(pointer-aligned free pair) --> B(trio test, no self-pointer)
    B --> C(2+ mms, active_mm == mm where set)
    C --> G{pgd anchored?}
    G -->|yes| H(each pointee's pgd well-formed)
    G -->|no| N{one survivor?}
    H --> N
    N -->|yes| P[pin mm, active_mm at +1 word]
    N -->|0 or 2+| X[declined]
```

`mm` is the lower of the two words. Its evidence line opens *"mm: NULL on <k>/<n> tasks (init, kthreadd), non-NULL on pid1 with active_mm == mm, …"*, says whether `init_task.active_mm` read NULL, `&init_mm` or a live address, and, when `pgd` was anchored, how many pointees had a well-formed `pgd`.

Leg B can claim `mm` too on x86_64 and aarch64; the accessor model names it in 12 functions on each
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

## Details

Each subsection walks one step of the chart. The ring walk, the sample window and the tolerance are shared by every population rule and are explained once on the leg page, under [walking and sampling the ring](../leg-a-population.md#ring-walk). The pair rule is
[`mm` and `active_mm`](../leg-a-population.md#pin-mm) there; what follows is specific to `mm`, the lower word.

### The candidate pairs

**What is read.** Two pointer words at every pointer-aligned offset `p` of each sampled task, masked
with the architecture's tag mask. In the kernel these are [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922), two adjacent pointers. 3.10 declares both on one line ([`active_mm`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1099)); 4.19 splits them ([`mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L688), [`active_mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L689)), with the same order and layout.

**The check.** `ring.slots(ptr, 2 * ptr)` offers `p` only when both words are inside the window and
unclaimed ([`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)). By now the anchors' bytes are claimed, and so are the
`pid`/`tgid` bytes when that rule pinned.

**Why this value.** The declaration fixes `active_mm` one pointer after `mm`, so one candidate
covers both members.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
and [`test_slots_are_width_aligned_and_fit_the_claim_span`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L825),
which pins the two-word span. No test pins the claimed `pid`/`tgid` bytes.

### The trio and the self-pointer test

**What is read.** The pair on `init_task`, kthreadd and PID 1, then on every sampled task.

**The check.** [`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482): the first word is NULL on `init_task` and on
kthreadd; `init_task`'s second word is NULL or a kernel address; on PID 1 the first word is a
kernel address and the second repeats it. [`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500): on no task
does either word fall inside `[task, task + sample length)`. Neither test forgives a task.

**Why this value.** The initialiser sets [`mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) NULL and
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`; kernel threads own no address
space; PID 1 is a user process, so its `active_mm` is its own `mm`. An `mm_struct` is never
embedded in a `task_struct`.

**Discriminator and decoys.** The code names two. A `splice_pipe`/`task_frag.page`-like pair
carries a pointer only on tasks that own a pipe, so it is NULL or different on PID 1 and fails the
trio. A saved XSAVE area on 5.15 x86_64 reads `task + slot` on most of the ring and passes every
other test; the self-pointer test removes it.

**Pinned by.** [`test_a_splice_like_pair_with_a_null_second_word_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L573),
[`test_a_pair_that_differs_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L584),
[`test_a_self_pointing_pair_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L592) and
[`test_a_single_word_inside_its_own_task_is_enough_to_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L605)
(shown on the second word). No test pins the `init_task` second-word clause, PID 1's
kernel-address clause or either NULL clause alone.

### The population test

**What is read.** The pair on every sampled task.

**The check.** [`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554): the non-NULL first words name at least two
distinct objects, all kernel addresses; where the first word is NULL, the second is NULL or a
kernel address; where it is set, the second differs from it on at most `ceil(n × EPSILON)` tasks.

**Why this value.** A user task runs on its own `mm`. A kernel thread takes the previous task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297) only while it runs, and the scheduler clears its
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301) as it is switched out, so the kernel-thread word is free to be NULL or
borrowed. Two distinct objects keep out a pair that is NULL everywhere but on PID 1.
[`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not calibrated: too small and one odd task refuses the
slot, too large and a pair that only mostly repeats survives.

![Three candidate pointer pairs on five tasks: the true mm/active_mm pair, a two-pointer decoy that is NULL on PID 1, and a saved register area that points into its own task; below, the pgd shape check](../../assets/diagrams/population-mm-pair.svg)

**Pinned by.** [`test_one_shared_mm_is_too_few`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L884),
[`test_a_user_space_mm_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L891),
[`test_a_kthread_borrowing_a_user_space_word_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L897)
(a NULL first word with a user-space second word) and
[`test_active_mm_mismatches_beyond_tolerance_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L903).

### The `pgd` shape and the decision

**What is read.** Only when the anchors pinned `mm_struct.pgd`: the
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) word of each distinct `mm` pointee, and the
first word of the page it names.

**The check.** [`_mm_pgd_shape_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L533): a pointee is well-formed when its `pgd` is a
non-NULL kernel address aligned to the architecture's page size and its first word reads. At
most `ceil(n × EPSILON)` pointees can fail, with `n` the number of sampled tasks. Without the
anchor the test passes. [`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390) then
pins a single survivor: `mm` at `p`, `active_mm` at `p + pointer size`, tier `POPULATION`, witnesses
the sampled tasks. Two or more are [withheld](../../reference/glossary.md#withheld); none is refused.

**Why this value.** Every live `mm_struct` holds a page-aligned top-level page table; a decoy
pointee such as a pipe or a page almost never does.

**Worked example.** The synthetic kernel of the unit tests ([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)) lays 35
tasks on x86_64 with `mm` at `0x400`. `init_task` reads NULL and `&init_mm`; every second kernel
thread borrows PID 1's `mm` in the second word, the others read NULL twice. The claim is `mm` at
`0x400` and `active_mm` at `0x408`, and its evidence includes *"init_task.active_mm &init_mm"*.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
(the offsets), [`test_evidence_names_the_trio_and_the_ring`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L292)
(the evidence) and the `TestMmPgdShape` cases, for example
[`test_misaligned_pgds_beyond_tolerance_refuse_the_slot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L642).
No test feeds a user-space `pgd` or leaves two `mm` survivors.

## Why the answer is unique

The pair has a signature no neighbouring pair shares: NULL on kernel threads, a pointer on user
tasks that the next word repeats, and a pointee shaped like an `mm_struct`. Pairs that look
alike on most tasks fail one test. A `splice_pipe`/`task_frag.page`-like pair carries a
pointer only on the few tasks that own a pipe and so fails on PID 1; a saved register area
points into its own task. The rule pins only when exactly one offset passes all tests; it never
prefers one survivor over another.

### When it declines

- Two or more offsets survive: *"'mm' was withheld: <n> slots survive its population invariant
  (…)."*, naming every surviving offset.
- No offset survives: *"'mm' was not recovered: no slot satisfies its population invariant over
  <n> tasks."*
- The population leg did not run: the page-table walk declined, or the
  [order witness](../../reference/glossary.md#order-witness) fired. See
  [why it needs Tier B](../leg-a-population.md#why-it-needs-tier-b).
- The population leg stopped for a ring-level reason; see
  [its refusals](../leg-a-population.md#when-it-declines).

Both refusals name `mm` only, but the population leg never pins `active_mm` without it, and
without `mm` the [`flags`](task_struct.flags.md) rule is not tried. See
[regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
