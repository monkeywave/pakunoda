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

`sibling` is a task's node in its parent's [`task_struct.children`](task_struct.children.md) list. Pakunoda pins it together with `children` from the address of kthreadd's task.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task` and needs the address of kthreadd's task |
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
`copy_process` links each new thread-group leader into its parent's list with
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571), under
[`thread_group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2553).

After boot `init_task` has two children, PID 1 and
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36), created
in that order. So `init_task.children` is live and its `prev` points at kthreadd's `sibling`
node. `init_task` is nobody's child, so its own `sibling` stays self-pointing.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "sibling", "init_task", "deref_hop", ("kthreadd_task",))`,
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
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read kthreadd's base) --> B{kernel VA?}
    B -->|yes| C(self-list offsets in init_task)
    C --> D(each word minus kthreadd)
    D --> E{exactly one lands?}
    E -->|yes| F[sibling = landing offset, EXACT]
    F --> G(ptrace pair, order witness)
    B -->|no| X[refused]
    E -->|0 or 2+| X
```

Leg B does not claim this member: the accessor model names no `task_struct.sibling` ([accessor members](../reference/accessor-members.md)).

## Details

The steps follow the chart. `sibling` and [`children`](task_struct.children.md#details) come from
one deduction, so the kthreadd step is described once, on the `children` page. The shared
mechanism is on the leg A page: [`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop). This
section covers what is specific to `sibling`.

### kthreadd's base

**What is read.** kthreadd's `task_struct` address: the derived task
([`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details)) or the word at `kthreadd_task`
([`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491)).

**The check.** It must be a non-NULL kernel virtual address; otherwise
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63) refuses all five hop members together. See
[kthreadd's base](task_struct.children.md#kthreadds-base).

**Why this value.** No threshold; kthreadd is the last child of `init_task`.

**Pinned by.** [`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740)
and [`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
(a NULL `kthreadd_task`).

### The landing offset is `sibling`

**What is read.** The member is [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041),
a [`list_head`](../../reference/glossary.md#list-head) declared directly after `children`, as in
3.10 ([`sibling`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1145)).
Pakunoda reads it in `init_task`, where the initialiser leaves it
[self-pointing](../../reference/glossary.md#detached-list-head)
([`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119)). It never reads
kthreadd's `sibling` node: it takes the offset from `init_task.children.prev`, which points there.

**The check.** [`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501) collects the self-list offsets of `init_task`
([`self_list_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L134)), subtracts kthreadd's base from every word at offset ≥ one
pointer, and needs exactly one result that is in that set. The result is `sibling`'s offset: an
`EXACT` claim two pointers wide, with the same evidence as `children`,
`init_task+0x… == *kthreadd_task+0x…`. A count other than one is
[`CHILDREN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L67), which drops `children` and `sibling` together.

**Why this value.** `sibling`'s offset is read from where `children.prev` points inside kthreadd,
and it must also be a self-pointing list in `init_task`. The second condition is the
discriminator: kthreadd's `sibling` is linked into `init_task.children`, while `init_task`'s own
`sibling` is empty, so the same offset reads live in kthreadd and self-pointing in `init_task`.
Other self-pointing heads in `init_task`, such as `ptraced` and `ptrace_entry`, are in the set
too, but no `init_task` word points into kthreadd at those offsets: kthreadd is nobody's tracee.
Two landing words are refused, never ranked ([decoys](../leg-a-anchors.md#decoys)).

**Illustration.** ![init_task's words from +0x5a0: children.prev holds kthreadd's base plus 0x5c0, a self-list offset, so sibling is +0x5c0 and children +0x5b0](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)). The word at
`init_task+0x80` minus kthreadd's base `0xffff888010020000` is 0x88, and `init_task+0x88` holds
`init_task+0x88` in both words. `sibling` is +0x88, 16 bytes, `EXACT`.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351),
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111) and
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709).

### What `sibling` anchors

**What is read.** The word two pointers after `sibling` in `init_task`, and the list heads three
and five pointers after it.

**The check.** `sibling` is the base for the [`ptraced`](task_struct.ptraced.md#details) and
[`ptrace_entry`](task_struct.ptrace_entry.md#details) pair ([`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)),
and the hop places the parent triple around `children` and `sibling`
([`self` rules](../leg-a-anchors.md#kind-self)). `sibling` follows `children` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34), so the
[order witness](../../reference/glossary.md#order-witness) checks it with the other `EXACT` pins.
Leg B does not claim `sibling`.

**Why this value.** Declaration order puts
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042) one
`list_head` after `sibling`; the pair's own page gives the offsets.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_ptrace_pair_refuses_when_group_leader_does_not_follow_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L388).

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

Either anchor refusal drops `children` and `sibling` together, and with them the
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
