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
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.tasks`

`tasks` links every task on the system into one ring that starts and ends at `init_task`.
The Volatility 3 stacker and `linux.pslist.PsList` walk it, so it is one of the members
without which the layout leg emits no profile.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task`, with Tier B reads and kthreadd's task |
| Architectures | x86_64, aarch64 and x86_32. The claim is two pointer widths wide. |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | EXACT |
| Emitted to the ISF | yes, typed as a `list_head` |
| Pakunoda function | `recovery.layout.anchors._resolve_tasks` (rule kind `deref_hop`) |

## What it is in the kernel

The static initialiser of `init_task` makes
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) self-pointing
with [`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23).
`copy_process` appends every new task to the ring with
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572), so
after boot the list head in `init_task` is live: both words point at task structures in slab.

The first two tasks are PID 1 and then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725). The ring therefore
reads `init_task`, PID 1, `kthreadd`, and `kthreadd` sits two hops along `next` from `init_task`.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "tasks", "init_task", "deref_hop", ("kthreadd_task",))`,
resolved by `_resolve_tasks` after `_resolve_children`; see the
[anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Find kthreadd.** As for [`children`](task_struct.children.md): the task `kthreadd_task`
   points at, or the derived [`kthreadd`](../../no-kallsyms/symbols/kthreadd.md).
2. **Collect live lists.** A list head in `init_task` is live when both its words are kernel
   virtual addresses outside the kernel image and at least one pointee links back
   (`next->prev` or `prev->next` equals the head). Self-pointing lists and the pinned `children`
   are left out.
3. **One live list.** It is `tasks`, `EXACT`. When kthreadd sits on its ring, that adds a
   witness; a torn ring without it is still accepted with the back-link witnesses alone.
4. **Several live lists.** This happens when a text-only table bounds no window and list heads
   of unrelated objects fall inside it. Only a list kthreadd sits two hops along survives: the
   `prev` of kthreadd's node at that offset must equal `init_task`'s `next` there, the PID 1 node
   between them. Exactly one must survive. The evidence names the rejected offsets.

```mermaid
flowchart TD
    A{kthreadd task readable?} -->|no| H[refused: kthreadd_task unreadable]
    A -->|yes| B[live list heads besides children]
    B --> C{how many?}
    C -->|none| Z[refused: 0 live list_head]
    C -->|one| D[tasks, EXACT]
    D --> W{kthreadd on its ring?}
    W -->|yes| P[one more witness]
    C -->|several| E[keep lists with kthreadd two hops along]
    E --> F{exactly one?}
    F -->|yes| D2[tasks, EXACT, others rejected]
    F -->|no| R[refused: names survivors and candidates]
```

The live test reads the pointees, which live in slab, so it needs Tier B reads through the
page tables. Through Tier A no back-link is readable, no list counts as live, and the rule
refuses with a count of zero.

Leg B can claim `tasks` too on x86_64 and aarch64; the accessor model names it in 3 functions
on each ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops
the member if they disagree.

## Why the answer is unique

`init_task` has two live list heads of its own after boot: `children` and `tasks`. `children`
is pinned first and excluded, which leaves `tasks`. When the window holds more live lists than
`init_task` itself, the ring test separates them by measured membership: only `init_task.tasks`
has PID 1 at the first hop and kthreadd's node linking back to it at the second. Zero survivors
or two are refusals, never a pick.

### When it declines

- No kthreadd task: *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task
  unreadable or not in kallsyms"*.
- No live list besides `children`: *"task_struct.tasks: expected 1 live list_head besides
  children in init_task, found 0 (none)"*. This is the Tier A case.
- Several live lists, and kthreadd two hops along none or more than one of them:
  *"task_struct.tasks: expected 1 live list_head besides children in init_task with kthreadd
  two hops along it, found … (…) among … live (…)"*.

Without `tasks` the emitter declines the profile with *"load-bearing layout not pinned: …"*.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
