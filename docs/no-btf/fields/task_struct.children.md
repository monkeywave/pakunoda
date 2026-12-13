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

The list head `children` links a task to its children through the
[`task_struct.sibling`](task_struct.sibling.md) node of each child. Pakunoda locates both
members from the address of kthreadd's task structure.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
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
`AnchorRule("task_struct", "children", "init_task", "deref_hop", ("kthreadd_task",))`. See the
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
    E -->|yes| F[children and sibling, EXACT]
    F --> G(ptrace pair, order witness, merge)
    B -->|no| X[refused]
    E -->|0 or 2+| X
```

The accessor model lists seven aarch64 functions and one x86_64 function for `children` (see
[accessor members](../reference/accessor-members.md)). Since leg B requires two functions to
agree, the single x86_64 function cannot establish an offset on its own. On aarch64, the
[merge](../index.md#the-merge-rule) combines agreeing claims from both legs and drops the member
if the offsets differ.

## Details

The section on [`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop) explains the hop and
illustrates the words around `children` in `init_task`. Here we follow the diagram to see how
one word identifies two list heads.

### kthreadd's base

**What is read.** The solver uses the derived address of
[`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details) or reads the pointer at the symbol
address of
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36). In
`task_struct`, the member
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) is a
[`list_head`](../../reference/glossary.md#list-head) immediately before `sibling`. The same
order occurs in v3.10 (see
[`children`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1144)).

**The check.** The function
[`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491)
requires a kernel virtual address. If it reads the pointer from memory, it also checks for NULL.
Without a valid address,
[`_resolve_task_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L481)
stops before it examines any of the five members. The diagnostic
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63)
reads *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or
not in kallsyms"*.

**Why this value.** During boot, `rest_init` creates
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second. This places
kthreadd last on the list of children of `init_task`. No threshold applies.

**Pinned by.** The tests
[`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740)
and
[`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
cover a missing symbol and a NULL pointer. The tests
[`test_an_explicit_kthreadd_drives_the_hop_without_kthreadd_task`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L857)
and
[`test_an_explicit_kthreadd_that_is_not_a_kernel_va_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L866)
check a supplied task address and an address outside the kernel's virtual address space.

### One word lands on a self-list

**What is read.** The solver examines the words of the `init_task`
[instance window](../../reference/glossary.md#instance-window). It records each offset at which
both words of a list head contain the address of that head
([`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129)).
Such a head is [self-pointing](../../reference/glossary.md#detached-list-head).

**The check.** Starting at an offset of one pointer,
[`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501)
subtracts the base address of kthreadd's task structure from each word. Exactly one difference
must match the offset of a self-pointing list in `init_task`.

The matching word is `children.prev`. Subtract one pointer width from its offset to obtain
`children`. The difference calculated from the word's value gives `sibling`. Both `EXACT` claims
span two pointers
([`_link_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L732))
and carry the evidence `init_task+0x… == *kthreadd_task+0x…`.

For any other count,
[`CHILDREN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L67)
lists the candidate offsets of `children` in *"task_struct.{children,sibling}: expected 1 word
== \*kthreadd_task + a self-list offset, found N (…)"*.

**Why this value.** For each new thread-group leader, `copy_process` calls
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571) to append
the task to its parent's list. The head's `prev` pointer therefore refers to the last child's
`sibling` node. The idle tasks of other CPUs skip this step (see
[`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)).

The pointer must refer to a node in kthreadd's task structure. At the same offset in
`init_task`, [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119)
points to itself because the idle task has no parent list. The solver skips the first word of
the window, since a match there would place `children` before the structure.

Consider two other pointers. The first, `children.next`, refers to PID 1. The second,
`tasks.prev`, can refer to kthreadd when it is the newest task. However, `tasks` is a live list
in `init_task`, so its offset fails the second condition. If two words satisfy both conditions,
the solver rejects both candidates (see [decoys](../leg-a-anchors.md#decoys)).

**Illustration.** ![init_task's words from +0x5a0: children.prev holds kthreadd's base plus 0x5c0, a self-list offset, so sibling is +0x5c0 and children +0x5b0](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (synthetic x86_64 kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
The task structure of kthreadd starts at `0xffff888010020000`. The word at `init_task+0x80`
contains `0xffff888010020088`. Subtracting the base address gives `0x88`, the offset of a
self-pointing list in `init_task`.

The result places `children` at `+0x78` and `sibling` at `+0x88`. Each occupies 16 bytes. The
evidence reads `init_task+0x80 == *kthreadd_task+0x88`.

**Pinned by.** The test
[`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
checks the two offsets. In
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709),
an additional word gives *"found 2 (+0x78, +0x1e8)"*.

### What follows the pair

**What is read.** The solver uses the offset of `children` without reading this member again.

**The check.** In the same call,
[`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)
places [`ptraced`](task_struct.ptraced.md) and [`ptrace_entry`](task_struct.ptrace_entry.md)
relative to `sibling`. The function
[`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544)
excludes the known offset of `children` from its list of candidates.

In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`children` lies between `parent` and `sibling`. The
[order witness](../../reference/glossary.md#order-witness) compares its offset with the other
`EXACT` offsets
([`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)).
If leg B also locates `children`, the [merge](../leg-b-code-offsets.md#merge-with-leg-a)
combines agreeing claims and drops both on disagreement.

**Why this value.** If the solver cannot locate the pair, the live head of `children` can remain
a candidate for `tasks`. When several candidates remain, the position of kthreadd on the ring
distinguishes them.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** The test
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
checks the `EXACT` tier. In
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709),
the solver refuses the pair but still locates `tasks`. Its evidence lists `+0x78` as a rejected
offset.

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
