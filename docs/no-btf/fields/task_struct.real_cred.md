---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.real_cred`

`real_cred` points at the task's objective credentials, the ones other tasks see when they act on it. Pakunoda pins it together with [`task_struct.cred`](task_struct.cred.md) from one rule.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32. The rule compares pointer-sized words; the width follows the pointer size. |
| Kernel versions | every kernel with `struct cred` (the rule has no `since` or `until`); a kernel without `init_cred` refuses it |
| Tier | ORDINAL, the first name of the ordered pair `CRED_PAIR = ("real_cred", "cred")` |
| Emitted to the ISF | run metadata only: the claim is recorded in the run's layout result but is not written as a `task_struct` member of the profile |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=2`, `ordinal=CRED_PAIR`) |

## What it is in the kernel

`struct task_struct` declares
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and
then [`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114), a few
lines before `comm`. The static initialiser of `init_task` sets both,
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122), to
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). The idle task
never changes its credentials, so both words still read `&init_cred` in a memory image.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "cred", "init_task", "symbol", ("init_cred",),
expect=2, ordinal=CRED_PAIR)`; see the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Resolve the target.** The address of `init_cred` comes from kallsyms. On a text-only table
   (`CONFIG_KALLSYMS_ALL=n`) the layout leg derives it from `init_task` first (rule C in
   `derived.py`), and the evidence marks the name `(derived)`.
2. **Count hits.** Every word of `init_task` equal to `&init_cred` is a hit. Exactly two are
   required.
3. **Assign in order.** Sorted by offset, the lower hit is `real_cred` and the higher is
   `cred`. Each claim is one pointer wide and `ORDINAL`.

```mermaid
flowchart TD
    A{init_cred in kallsyms?} -->|yes| C[words of init_task equal to &init_cred]
    A -->|no| D{derived from init_task?}
    D -->|yes| C
    D -->|no| U[refused: target not in kallsyms]
    C --> E{exactly two hits?}
    E -->|no| X[refused: count mismatch]
    E -->|yes| F[lower offset: real_cred]
    E -->|yes| G[higher offset: cred]
```

The derivation looks for the same shape: adjacent equal in-image pointers below `comm` whose
pointee opens with a counter (`cred.usage`). When the target was derived, the anchor count
therefore confirms the derived address rather than measuring something independent of it.

Leg B can claim `real_cred` too on x86_64 and aarch64; the accessor model names it in 6 aarch64 and 7 x86_64
functions ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `ORDINAL` tier with both sources if they agree
and drops the member if they disagree.

## Why the answer is unique

`init_task` holds exactly two pointers to `init_cred`, and the rule demands exactly that set.
Which hit is which follows from declaration order alone: `real_cred` is declared before `cred`.
That assumption is why both claims are `ORDINAL`. When the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins of `task_struct` out
of declaration order, as `CONFIG_RANDSTRUCT` would leave them, the leg withholds both.

### When it declines

- kallsyms does not name `init_cred` and the derivation failed: *"task_struct.{real_cred,cred}:
  target(s) init_cred not in kallsyms"*. A pre-cred kernel such as 2.6.26 has no `init_cred`
  at all, and the derivation refuses with the hint *"pre-cred kernel (< 2.6.29)?"*.
- A hit count other than two: *"task_struct.{real_cred,cred}: expected 2 symbol hit(s) in
  init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.

The refusal names both members, so `real_cred` is never claimed without `cred`.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, the
[`init_cred`](../../no-kallsyms/symbols/init_cred.md) page for the derivation, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
