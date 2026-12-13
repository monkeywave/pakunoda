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

# `task_struct.sibling`

The node `sibling` links a task into its parent's
[`task_struct.children`](task_struct.children.md) list. Pakunoda uses the address of kthreadd's
task structure to locate both `sibling` and `children`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | Without BTF, leg A needs `init_task` and the address of kthreadd's task structure. |
| Architectures | The list head occupies two pointers, i.e. 16 bytes on x86_64 and aarch64 and 8 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim in the layout results but omits this member from the `task_struct` type in the profile. |
| Pakunoda function | `recovery.layout.anchors._resolve_children` (rule kind `deref_hop`) |

## What it is in the kernel

In `struct task_struct`, the kernel declares
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040)
immediately before
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041). The
static initialiser of `init_task` uses
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23) for
both [`children`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L118) and
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119). Each list
initially points to itself.

For a new thread-group leader, `copy_process` calls
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571) to append
the task to its parent's list (see
[`thread_group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2553)).

The idle task has two children. It creates PID 1 first and kthreadd second. The pointer
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) identifies
the second child. After boot, `init_task.children.prev` therefore points to the `sibling` node
in kthreadd. Since the idle task is never a child, its own `sibling` node still points to
itself.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The function `_resolve_children` handles the rule
`AnchorRule("task_struct", "sibling", "init_task", "deref_hop", ("kthreadd_task",))`. See the
[anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Find kthreadd.** Read the pointer stored in `kthreadd_task`. If the symbol table omits this
   name, use the address derived for [`kthreadd`](../../no-kallsyms/symbols/kthreadd.md). The
   result must be a kernel virtual address.
2. **Locate the self-pointing lists.** In `init_task`, record each offset at which both words of
   a list head contain the address of that head.
3. **Subtract the base address.** Starting with the second word of `init_task`, compute
   `word − kthreadd`. A difference that matches one of the recorded offsets identifies a
   candidate for `children.prev`.
4. **Require one match.** The list head `children` starts one word before the matching word. The
   difference gives the offset of `sibling`. Both `EXACT` claims span two pointers.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read kthreadd's base) --> B{kernel VA?}
    B -->|yes| C(self-list offsets in init_task)
    C --> D("subtract kthreadd's base from each word after the first")
    D --> E{exactly one lands?}
    E -->|yes| F[sibling = landing offset, EXACT]
    F --> G(ptrace pair, order witness)
    B -->|no| X[refused]
    E -->|0 or 2+| X
```

The accessor model has no entry for `task_struct.sibling` (see
[accessor members](../reference/accessor-members.md)), so leg B cannot supply this offset.

## Details

The page for [`children`](task_struct.children.md#details) explains how the solver obtains the
address of kthreadd's task. The same calculation gives both member offsets. See
[`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop) for the general procedure. Here we
examine why the same offset identifies a live node in one task and an empty list in another.

### kthreadd's base

**What is read.** The solver uses the derived address of
[`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details) or reads the pointer stored in
`kthreadd_task` (see
[`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491)).

**The check.** The address must be a non-NULL kernel virtual address. Otherwise
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63)
applies to all five members that require the hop. See
[kthreadd's base](task_struct.children.md#kthreadds-base).

**Why this value.** The last child of `init_task` is kthreadd. The rule needs no threshold.

**Pinned by.** The test
[`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740)
covers a missing symbol. In
[`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374),
`kthreadd_task` contains NULL.

### The landing offset is `sibling`

**What is read.** The member
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041) is a
[`list_head`](../../reference/glossary.md#list-head) immediately after `children`. This order
also occurs in v3.10 (see
[`sibling`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1145)). In
`init_task`, the initialiser leaves the node
[self-pointing](../../reference/glossary.md#detached-list-head) (see
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119)).

The solver can locate the corresponding node in kthreadd without reading it. The pointer
`init_task.children.prev` already contains its address.

**The check.** The function
[`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501)
collects the offsets of the self-pointing lists in `init_task`
([`self_list_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L134)).
Starting one pointer from the base of `init_task`, it subtracts the address of kthreadd's task
structure from each word. Exactly one difference must belong to this set.

The difference gives the offset of `sibling`. The `EXACT` claim spans two pointers and shares
the evidence `init_task+0x… == *kthreadd_task+0x…` with `children`. For any other count,
[`CHILDREN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L67)
applies to both members.

**Why this value.** The node `sibling` in kthreadd belongs to the list `init_task.children`. At
the same offset in `init_task`, the node is empty. This difference allows us to check the offset
obtained from `children.prev`.

Other empty list heads in `init_task` include `ptraced` and `ptrace_entry`. In the expected
layout, no word in `init_task` points to either node in kthreadd, which is not a tracee. If two
words pass the check, the solver rejects both candidates (see
[decoys](../leg-a-anchors.md#decoys)).

**Illustration.** ![init_task's words from +0x5a0: children.prev holds kthreadd's base plus 0x5c0, a self-list offset, so sibling is +0x5c0 and children +0x5b0](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (synthetic x86_64 kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
Subtracting the base address `0xffff888010020000` of kthreadd's task from the value at
`init_task+0x80` gives `0x88`. Both words of the list head at `init_task+0x88` contain
`init_task+0x88`. This identifies `sibling` at `+0x88` with a width of 16 bytes and tier
`EXACT`.

**Pinned by.** The tests
[`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
and
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
check the offset and tier. The test
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709)
introduces a second match.

### What `sibling` anchors

**What is read.** Starting from `sibling` in `init_task`, the solver reads the word two pointer
widths further on and the list heads at distances of three and five pointer widths.

**The check.** The function
[`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)
uses `sibling` to place [`ptraced`](task_struct.ptraced.md#details) and
[`ptrace_entry`](task_struct.ptrace_entry.md#details). The hop also places the three pointers
around `children` and `sibling` (see [`self` rules](../leg-a-anchors.md#kind-self)).

In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`sibling` follows `children`. The [order witness](../../reference/glossary.md#order-witness)
compares this offset with the other `EXACT` offsets. Leg B makes no claim for `sibling`.

**Why this value.** In declaration order,
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042)
follows the `list_head` of `sibling`. The pages for the two ptrace members give their offsets
relative to this node.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_ptrace_pair_refuses_when_group_leader_does_not_follow_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L388).

## Why the answer is unique

The pointer in `children.prev` refers to a node in kthreadd's task structure. At the same offset
in `init_task`, the two words of `sibling` still point to the node itself. Only one word in the
window may satisfy both conditions.

If the count is one, the [order witness](../index.md#the-randstruct-check) compares the two
`EXACT` offsets with those of the other listed `EXACT` members in declaration order. Otherwise
the solver refuses the pair.

### When it declines

- *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or not
  in kallsyms"* The solver cannot obtain a valid address for kthreadd's task. This also covers a
  derived address outside the kernel's virtual address space.
- *"task_struct.{children,sibling}: expected 1 word == \*kthreadd_task + a self-list offset,
  found … (…)"* Either no word or several words satisfy the offset check.

In either case, the anchor rule refuses both `children` and `sibling`. Without the offset of
`sibling`, the solver cannot place [`ptraced`](task_struct.ptraced.md) or
[`ptrace_entry`](task_struct.ptrace_entry.md). It then uses the counted `self` rule for the
three pointers `real_parent`, `parent` and `group_leader`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
