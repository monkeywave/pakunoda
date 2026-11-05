---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/population.py
  - src/pakunoda/recovery/layout/merge.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/recovery/layout/test_merge.py
---

# `task_struct.parent`

`parent` points at the task that receives `SIGCHLD` and `wait4()` reports for this one: the real parent, or a tracer while the task is ptraced. Pakunoda pins it together with [`real_parent`](task_struct.real_parent.md) and
[`group_leader`](task_struct.group_leader.md) from one rule. `linux.pstree.PsTree` reads it, as does the `pslist` of the arm64 Volatility checkout.

## At a glance

| | |
|---|---|
| Kernel object | [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035) in `struct task_struct` |
| Used when | no BTF; leg A anchors on `init_task`, confirmed over the task ring |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer wide |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | ORDINAL, the second name of `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")` |
| Emitted to the ISF | yes, typed as a pointer to `struct task_struct` |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

`struct task_struct` declares [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032) and then
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035), directly before the
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) list head. The static initialiser of `init_task`
sets [`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) to `&init_task`. [`ptrace_init_task`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L200) starts every new task with [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L206) equal to `real_parent`. Attaching a tracer repoints it ([`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L74) in `__ptrace_link`), and detaching restores it ([`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L127)).

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3,
ordinal=PARENT_TRIPLE)`; see the [anchor rules](../reference/anchor-rules.md) table. The long
explanation is on [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Place the slot.** Once the kthreadd hop has pinned `children`, declaration order puts
   `parent` one word before `children`.
2. **Check it in `init_task`.** The word there must equal `&init_task`.
3. **Check it in the children.** kthreadd's task, and PID 1 (the task `init_task.tasks.next`
   names, once `tasks` is pinned), must each read `&init_task` in that slot: both are
   children of the idle task.
4. **Claim.** The slot is pinned `ORDINAL`, with one witness per instance checked.
5. **Fallback.** When `children` or `sibling` is not pinned, the rule is counted instead:
   exactly three words of `init_task` must equal `&init_task`, and they are named
   `real_parent`, `parent`, `group_leader` by ascending offset, all `ORDINAL`.
6. **Confirm over the ring.** The population leg follows the slot on every ring task. When it
   names a ring task every time, it re-emits the claim, still `ORDINAL`, with source
   `anchor+population`. The [merge](../index.md#the-merge-rule) folds it into the anchor claim
   and sums the witnesses.

```mermaid
flowchart TD
    H{children pinned by the hop?} -->|yes| P["slot = children - 1 word"]
    H -->|no| C{"exactly 3 words == &init_task?"}
    C -->|no| X1[refused: count mismatch]
    C -->|yes| O["second hit by offset"]
    P --> S{"&init_task in init_task, kthreadd and PID 1?"}
    S -->|no| X2[refused: triple]
    S -->|yes| Q[ORDINAL]
    O --> Q
    Q --> R{"names a ring task on every task?"}
    R -->|yes| M["anchor+population, ORDINAL"]
    R -->|no| K[anchor claim stands alone]
```

Leg B can claim `parent` too on x86_64 and aarch64; the accessor model names it in 5 x86_64 and 4 aarch64 functions ([accessor members](../reference/accessor-members.md)). An agreeing leg B claim joins the sources and never changes the tier; a disagreeing one
drops the member.

## Why the answer is unique

The slot is not chosen among candidates: declaration order fixes it next to `children`, which
the hop pinned uniquely, and three instances have to read `&init_task` there. What the checks
cannot prove is which of the two adjacent parent words is which. In `init_task` and in both
witnesses `real_parent` and `parent` hold the same value, and they differ only on a traced
task. The name therefore comes from declaration order, `real_parent` first, and the claim is
`ORDINAL`. When the [order witness](../index.md#the-randstruct-check) finds the `EXACT`
`task_struct` pins out of declaration order, as `CONFIG_RANDSTRUCT` would leave them, every
`ORDINAL` claim is withheld, this one included.

### When it declines

- A placed slot is not a self-pointer, or a child disagrees: *"task_struct.{real_parent,parent,group_leader}:
  declared around children/sibling at …; self-pointers in init_task at …; …"*, listing every
  failed check. No counted fallback follows.
- In the fallback, a self-pointer count other than three: *"task_struct.{real_parent,parent,group_leader}:
  expected 3 self hit(s) in init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.
- The population leg does not confirm a slot that leaves the ring on some task; it records no
  refusal, and the anchor claim stands on its own.

Every refusal names the whole triple, so the three members stand or fall together. See
[regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
