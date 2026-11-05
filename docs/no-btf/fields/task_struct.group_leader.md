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

# `task_struct.group_leader`

`group_leader` points at the first thread of the task's thread group, the task whose PID is the
group's TGID. Pakunoda pins it together with [`real_parent`](task_struct.real_parent.md) and
[`parent`](task_struct.parent.md), and uses it to sharpen the [`pid`](task_struct.pid.md) rule.

## At a glance

| | |
|---|---|
| Kernel object | [`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042) in `struct task_struct` |
| Used when | no BTF; leg A anchors on `init_task`, confirmed over the task ring |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer wide |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | EXACT when the kthreadd hop or the ring confirms it; ORDINAL from the counted fallback alone |
| Emitted to the ISF | yes, typed as a pointer to `struct task_struct` |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

`struct task_struct` declares `group_leader` right after the
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) and [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041)
list heads. The static initialiser of `init_task` sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to `&init_task`. At fork,
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) makes a new process its own
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2445), and a new thread inherits
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2442) from the thread that created it. So on every task the
pointer names a task, and the leader's own pointer names itself.

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3,
ordinal=PARENT_TRIPLE)`, with `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")`; see the
[anchor rules](../reference/anchor-rules.md) table. The long explanation is on
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Place the slot.** Once the kthreadd hop has pinned `children` and `sibling`, declaration
   order puts `group_leader` two words past `sibling`.
2. **Check it in `init_task`.** The word there must equal `&init_task`.
3. **Check it in the children.** kthreadd's task, and PID 1 (the task `init_task.tasks.next`
   names, once `tasks` is pinned), must each read *itself* in that slot.
4. **Claim.** The slot is pinned `EXACT`, with one witness per instance checked. Any other
   self-pointer in `init_task` is named in the evidence as excluded.
5. **Fallback.** When `children` or `sibling` is not pinned (for example, kthreadd's task did
   not read), the rule is counted instead: exactly three words of `init_task` must equal
   `&init_task`, and the highest is `group_leader`, `ORDINAL`.
6. **Promote.** The population leg follows the slot on every ring task. When it names a ring task
   every time and is idempotent (the leader's leader is the leader), it re-emits the claim as
   `EXACT` with source `anchor+population`. The [merge](../index.md#the-merge-rule) takes the
   stronger tier, so a counted `ORDINAL` claim becomes `EXACT`.

```mermaid
flowchart TD
    H{children and sibling pinned?} -->|yes| P["slot = sibling + 2 words"]
    H -->|no| C{"exactly 3 words == &init_task?"}
    C -->|no| X1[refused: count mismatch]
    C -->|yes| O["highest hit, ORDINAL"]
    P --> S{"self-pointer in init_task, self in kthreadd and PID 1?"}
    S -->|no| X2[refused: triple]
    S -->|yes| E[EXACT]
    O --> R{"on the ring and idempotent on every task?"}
    E --> R
    R -->|yes| M["anchor+population, EXACT"]
    R -->|no| K[anchor claim stands alone]
```

Leg B can claim `group_leader` too on x86_64 and aarch64; the accessor model names it in 3
functions on each ([accessor members](../reference/accessor-members.md)). An agreeing leg B
claim joins the sources and never changes the tier; a disagreeing one drops the member.

## Why the answer is unique

The slot is not chosen among candidates; declaration order fixes it next to `sibling`, which the
hop pinned uniquely. Three independent instances then have to agree: `init_task` reads
`&init_task` there, and kthreadd and PID 1 each read their own address. Only a pointer to the
task itself passes that test in each child. On arm64 the saved `current` in the thread context
also reads `&init_task` in `init_task` and itself in every child; it sits away from
`sibling` and is excluded by position, never counted. In the fallback, the count of exactly
three self-pointers and the declaration order of the triple make the assignment; that is why it
is only `ORDINAL` until the ring confirms it.

### When it declines

- A placed slot is not a self-pointer, or a child disagrees: *"task_struct.{real_parent,parent,group_leader}:
  declared around children/sibling at …; self-pointers in init_task at …; …"*, listing every
  failed check (for example *"\*kthreadd_task+… != itself"* for the leader slot). No counted fallback follows.
- In the fallback, a self-pointer count other than three: *"task_struct.{real_parent,parent,group_leader}:
  expected 3 self hit(s) in init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.
- The population leg does not promote a slot that leaves the ring or is not idempotent on some
  task; it records no refusal, and the anchor claim stands at its own tier.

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
