---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
---

# `task_struct.ptraced`

`ptraced` is the head of the list of tasks this task is tracing, linked through each tracee's [`task_struct.ptrace_entry`](task_struct.ptrace_entry.md) node. `linux.pstree.PsTree` reads it. Pakunoda places it by declaration order after
`sibling`, together with `ptrace_entry`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task`, after `children` and `sibling` are pinned |
| Architectures | x86_64, aarch64 and x86_32. Offsets step in pointer-sized words; the claim is two words wide. |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | ORDINAL |
| Emitted to the ISF | yes, typed as a `list_head` |
| Pakunoda function | `recovery.layout.anchors._resolve_ptrace_pair` (rule kind `deref_hop`) |

## What it is in the kernel

`struct task_struct` declares, in this order,
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041),
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051).
The lines between `group_leader` and `ptraced` are comments, so the fields are adjacent:
`group_leader` sits two words after `sibling`, `ptraced` three and `ptrace_entry` five.

The static initialiser of `init_task` makes both lists self-pointing with
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
([`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114),
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115)) and sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`. Attaching a tracer links the tracee in with
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L73). Nobody traces
the idle task, so both lists in `init_task` stay self-pointing.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "ptraced", "init_task", "deref_hop", ("kthreadd_task",))`.
`_resolve_ptrace_pair` runs only after `_resolve_children` pinned
[`sibling`](task_struct.sibling.md); see the [anchor rules](../reference/anchor-rules.md) table
and [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Start from `sibling`.** Take the offset the kthreadd hop pinned.
2. **Check the leader slot.** The word at `sibling` + 2 words must equal `&init_task`, as
   `group_leader` does.
3. **Check the lists.** The list heads at `sibling` + 3 words and `sibling` + 5 words must both
   be self-pointing.
4. **Claim.** `ptraced` is `sibling` + 3 words and `ptrace_entry` `sibling` + 5 words, each
   two words wide and `ORDINAL`.

```mermaid
flowchart TD
    A{children and sibling pinned?} -->|no| N[not attempted]
    A -->|yes| B{word at sibling+2w is &init_task?}
    B -->|no| L[refused: not a self-pointer]
    B -->|yes| C{self-lists at sibling+3w and +5w?}
    C -->|no| S[refused: not self-lists]
    C -->|yes| D[ptraced at +3w, ptrace_entry at +5w, ORDINAL]
```

Leg B can claim `ptraced` too on x86_64 and aarch64; the accessor model names it in 4 aarch64 and 3 x86_64
functions ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `ORDINAL` tier with both sources if they agree
and drops the member if they disagree.

## Why the answer is unique

No candidates are counted. The offset is the one declaration order puts at `sibling` +
three words, and the resolver only checks that the words there look as the initialiser left
them. Because the placement rests on declaration order, the claim is `ORDINAL`: when the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins out of order, as
`CONFIG_RANDSTRUCT` would leave them, the leg withholds it.

### When it declines

- The kthreadd hop failed, so `sibling` is not pinned: the refusal for `children` and
  `sibling` covers this pair too (*"…: kthreadd_task unreadable or not in kallsyms"* or
  *"task_struct.{children,sibling}: expected 1 word == *kthreadd_task + a self-list offset, …"*).
- The leader slot is wrong: *"task_struct.{ptraced,ptrace_entry}: init_task+… is not a
  self-pointer"*.
- Either list is not self-pointing: *"task_struct.{ptraced,ptrace_entry}: init_task+…/+… are
  not self-lists"*.

Every refusal drops both members together.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
