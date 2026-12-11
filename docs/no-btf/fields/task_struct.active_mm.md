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

`active_mm` points at the address space the task runs on: its own `mm` on a user task, a borrowed one or NULL on a kernel thread. Volatility's `task_struct.is_valid`, called on every task `linux.pslist.PsList` lists, compares it with `mm`, and Volatility's `LinuxStacker` requires the member. Pakunoda pins it together with [`mm`](task_struct.mm.md), as one pair, from the
whole task ring.

## At a glance

| | |
|---|---|
| Kernel object | [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922) in `struct task_struct` |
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

`active_mm` is not searched for on its own. It is the word one pointer past `mm`, as declared, and it carries the same evidence line with `active_mm:` in place of `mm:`.

Leg B can claim `active_mm` too on x86_64 and aarch64; the accessor model names it in 3 x86_64 and 4 aarch64 functions
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

## Details

`active_mm` has no search of its own: it is the second word of the `mm` pair, so every step of the
chart reads it too. The ring walk, the sample window and the tolerance are shared by every population rule and are explained once on the leg page, under [walking and sampling the ring](../leg-a-population.md#ring-walk). The pair rule is [`mm` and `active_mm`](../leg-a-population.md#pin-mm); the
subsections below cover the tests in which `active_mm` itself is the discriminator.

### The word one pointer past `mm`

**What is read.** The pointer word at `p + pointer size` for every candidate `mm` offset `p`,
masked with the architecture's tag mask. In the kernel these are [`mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L921) and [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L922), two adjacent pointers. 3.10 declares both on one line ([`active_mm`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1099)); 4.19 splits them ([`mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L688), [`active_mm`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L689)), with the same order and layout.

**The check.** `ring.slots(ptr, 2 * ptr)` offers `p` only when both words are free
([`_pin_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L575)); the claim puts `active_mm` at `p + pointer size`, one pointer wide.

**Why this value.** The declaration order fixes the distance on every port.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284) asserts
`active_mm == mm + pointer size` on four ports.

### What the second word may read

**What is read.** The pair on `init_task`, PID 1 and every sampled task.

**The check.** On `init_task` the second word is NULL or a kernel address
([`_mm_trio_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L482)). On PID 1 it equals the first word. On a task whose first word is
NULL it is NULL or a kernel address; on a task whose first word is set it equals it, on all but
`ceil(n × EPSILON)` tasks ([`_mm_population_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L554)). It must never point inside the
task's own sampled bytes ([`_mm_points_outside_own_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L500)).

**Why this value.** The initialiser writes [`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84)
`= &init_mm`, and the idle task may still read that or a live `mm` when captured. A user task runs
on its own address space. A kernel thread takes the previous task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297) while it runs, and the scheduler clears its
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301) when it is switched out, so NULL and a borrowed kernel address are both
legal there. [`EPSILON`](../../reference/thresholds.md#population-epsilon) is a heuristic bound, not calibrated: too small and one odd task
whose `active_mm` differs from a set `mm` refuses the slot, too large and a pair that only mostly
repeats survives. A task caught mid-exit, with `mm` already NULL and `active_mm` still naming its
old `mm`, is not counted at all, because a NULL `mm` allows any kernel address there.

**Discriminator and decoys.** A pair whose second word is NULL on PID 1, such as the
`splice_pipe`/`task_frag.page`-like pair the code names, fails the trio. A kernel thread whose
second word is a user-space value fails the population test. The saved XSAVE area of 5.15 x86_64
fails the self-pointer test.

![Three candidate pointer pairs on five tasks: the true mm/active_mm pair, a two-pointer decoy that is NULL on PID 1, and a saved register area that points into its own task; below, the pgd shape check](../../assets/diagrams/population-mm-pair.svg)

**Worked example.** In the synthetic kernel of the unit tests ([`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)),
`mm` sits at `0x400` on x86_64. `init_task` reads `0` and `&init_mm` there; a kernel thread at an
odd ring index reads `0` and PID 1's `mm`, an even one `0` and `0`; an exiting task reads `0` and
its old `mm`. All of these are legal. The claim puts `active_mm` at `0x408`, with the `mm`
evidence line under `active_mm:`.

**Pinned by.** [`test_a_pair_that_differs_on_pid1_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L584),
[`test_a_kthread_borrowing_a_user_space_word_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L897),
[`test_active_mm_mismatches_beyond_tolerance_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L903),
[`test_a_single_word_inside_its_own_task_is_enough_to_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L605)
(shown on the second word),
[`test_one_exiting_task_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L387) and
[`test_two_exiting_tasks_exceed_one_percent_of_35`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L399).
The second exiting-task test pins that an exiting task is not counted: its `flags` refusal needs
`mm` pinned. No test pins the `init_task` clause.

### Exactly one survivor

**The check.** The `pgd` shape test (only with `mm_struct.pgd` anchored) and the decision are the
`mm` rule's; see [`mm`](task_struct.mm.md#details). [`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390) pins one survivor and
emits both claims; two or more are [withheld](../../reference/glossary.md#withheld) under the name `mm`, none is refused.

**Pinned by.** [`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
(both claims) and
[`test_misaligned_pgds_beyond_tolerance_refuse_the_slot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L642)
(no survivor, shown on `mm`). No test leaves two `mm` survivors, and none checks the
`active_mm` evidence line.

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
