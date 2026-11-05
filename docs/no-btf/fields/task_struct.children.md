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

# `task_struct.children`

`children` is the head of the list of a task's children, linked through each child's [`task_struct.sibling`](task_struct.sibling.md) node. Pakunoda pins it together with `sibling` from one dereference of kthreadd's task.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task` and needs kthreadd's task |
| Architectures | x86_64, aarch64 and x86_32. The claim is two pointer widths wide. |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded in the run's layout result but is not written as a `task_struct` member of the profile |
| Pakunoda function | `recovery.layout.anchors._resolve_children` (rule kind `deref_hop`) |

## What it is in the kernel

`struct task_struct` declares
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) and
then [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041).
The static initialiser of `init_task` makes both self-pointing with
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
([`children`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L118),
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119)).
`copy_process` links each new task into its parent's list with
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571).

After boot `init_task` has two children, PID 1 and
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36), created
in that order. So `init_task.children` is live and its `prev` points at kthreadd's `sibling`
node. `init_task` is nobody's child, so its own `sibling` stays self-pointing.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "children", "init_task", "deref_hop", ("kthreadd_task",))`,
resolved by `_resolve_children`; see the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Find kthreadd.** Read the pointer at `kthreadd_task`, or take the kthreadd task the layout
   leg derived when the table does not name it (see [`kthreadd`](../../no-kallsyms/symbols/kthreadd.md)).
   It must be a kernel virtual address.
2. **List the self-lists.** Collect every offset in `init_task` whose two words both point at
   that offset.
3. **Subtract.** For each word of `init_task`, compute `word − kthreadd`. A word whose result
   is one of the self-list offsets is `children.prev` pointing at kthreadd's `sibling`.
4. **Require one.** Exactly one word may land that way. `children` is the offset one word
   before it, `sibling` the self-list offset it landed on. Both are `EXACT`, two words wide.

```mermaid
flowchart TD
    A{kthreadd task readable?} -->|no| H[refused: kthreadd_task unreadable]
    A -->|yes| B[self-list offsets in init_task]
    B --> C[each word minus kthreadd]
    C --> D{lands on a self-list offset?}
    D --> E{exactly one such word?}
    E -->|no| X[refused: no unique landing]
    E -->|yes| F[children = that word minus one word]
    E -->|yes| G[sibling = the landing offset]
```

Leg B can claim `children` too on x86_64 and aarch64; the accessor model names it in 7 aarch64 functions and 1 x86_64 function ([accessor members](../reference/accessor-members.md)). Leg B claims a member only when two functions agree, so on x86_64 the one modelled function cannot claim it alone. When both legs claim it, the [merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops the member if they disagree.

## Why the answer is unique

The landing test joins two facts. The word must point exactly `sibling` bytes into kthreadd's
task, and `sibling` must be a self-pointing list in `init_task`, as the static initialiser
leaves it. Only `children.prev` points into kthreadd at an offset that is also a self-list in
`init_task`. A count other than one is a refusal, never a pick. The
[order witness](../index.md#the-randstruct-check) then checks both `EXACT` pins against
declaration order with the other pins.

### When it declines

- No kthreadd task: *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task
  unreadable or not in kallsyms"*. This also covers a derived kthreadd that is not a kernel
  virtual address.
- No word or several words land: *"task_struct.{children,sibling}: expected 1 word ==
  *kthreadd_task + a self-list offset, found … (…)"*.

Either refusal drops `children` and `sibling` together, and with them the
[`ptraced`](task_struct.ptraced.md) and [`ptrace_entry`](task_struct.ptrace_entry.md) pair, which
is placed relative to `sibling`. The parent triple then falls back to its counted `self` rule.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
