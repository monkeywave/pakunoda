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
[Leg A: population](../leg-a-population.md#the-pins); it is not an anchor rule. It runs after
the [`pid`](task_struct.pid.md) pin, over the slots that pin left unclaimed.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

1. **Enumerate.** Every pointer-aligned offset where two unclaimed pointers fit is a candidate:
   `mm` at the offset, `active_mm` one pointer later.
2. **Test the three known tasks.** The first word is NULL on `init_task` and on kthreadd.
   `init_task`'s second word is NULL or a kernel address. On PID 1, a user process on every
   kernel, the first word is a kernel address and the second repeats it.
3. **Reject self-pointers.** No word of the pair, on any task, may point inside that task's own
   `task_struct`. A saved register area on some x86_64 kernels reads such an address and passes
   every other test.
4. **Test the population.** At least two distinct non-NULL `mm` values, all kernel addresses;
   `active_mm == mm` on every task that has an `mm`, forgiving `EPSILON` (1 %, at least one
   task); where `mm` is NULL, the second word is NULL or a kernel address.
5. **Test the pointees.** When the anchors pinned `mm_struct.pgd` in `init_mm`, each distinct
   `mm` pointee's `pgd` must be a page-aligned kernel address whose first word reads, again
   within the tolerance.
6. **Decide.** Exactly one surviving offset is pinned: `mm` there and `active_mm` one pointer
   on, both `POPULATION`, witnessed by every ring task.

```mermaid
flowchart TD
    A["pointer-aligned slot, 2 free words"] --> T{"NULL on init and kthreadd, PID 1 mm == active_mm?"}
    T -->|no| D[drop slot]
    T -->|yes| I{"any word inside its own task?"}
    I -->|yes| D
    I -->|no| P{"2+ distinct mms, active_mm == mm where set?"}
    P -->|no| D
    P -->|yes| G{"pgd anchored: pointees well-formed?"}
    G -->|no| D
    G -->|yes| S[survivor]
    S --> N{exactly one survivor?}
    N -->|yes| PIN["pin mm, active_mm = mm + 1 word"]
    N -->|no| R[refused]
```

`active_mm` is not searched for on its own. It is the word one pointer past `mm`, as declared, and it carries the same evidence line with `active_mm:` in place of `mm:`.

Leg B can claim `active_mm` too on x86_64 and aarch64; the accessor model names it in 3 x86_64 and 4 aarch64 functions
([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they
agree, and drops the member if they disagree.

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
- The population leg did not run at all, for a ring-level reason; see
  [its refusals](../leg-a-population.md#when-it-declines).

Both refusals name `mm` only, but `active_mm` is never pinned without it, and without `mm`
the [`flags`](task_struct.flags.md) rule is not tried. See
[regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
