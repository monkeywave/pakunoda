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

`children` is the head of the list of a task's children, linked through each child's [`task_struct.sibling`](task_struct.sibling.md) node. Pakunoda pins it together with `sibling` from the address of kthreadd's task.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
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
    E -->|yes| F[children and sibling, EXACT]
    F --> G(ptrace pair, order witness, merge)
    B -->|no| X[refused]
    E -->|0 or 2+| X
```

Leg B can claim `children` too on x86_64 and aarch64; the accessor model names it in 7 aarch64 functions and 1 x86_64 function ([accessor members](../reference/accessor-members.md)). Leg B claims a member only when two functions agree, so on x86_64 the one modelled function cannot claim it alone. When both legs claim it, the [merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops the member if they disagree.

## Details

The three steps below follow the chart. The hop every `deref_hop` rule shares is on the leg A
page: [`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop), with the figure of `init_task`'s
words around `children`. This section covers what is specific to `children`.

### kthreadd's base

**What is read.** One pointer: the task the layout leg derived for kthreadd
([`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details)), or else the word at the kallsyms
address of [`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36).
The member itself is [`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040),
a [`list_head`](../../reference/glossary.md#list-head) declared directly before `sibling`; 3.10
declares the same pair in the same order ([`children`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1144)).

**The check.** [`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491) keeps the derived value only when it is a kernel
virtual address, and the read value only when it is non-NULL and a kernel virtual address.
Otherwise [`_resolve_task_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L481) stops with
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63), *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}:
kthreadd_task unreadable or not in kallsyms"*, and none of the five members is tried.

**Why this value.** kthreadd is the second child `rest_init` creates, after
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712)
([`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725)), so it is the
last entry of `init_task`'s children list. No threshold is involved.

**Pinned by.** [`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740),
[`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
(a NULL `kthreadd_task`),
[`test_an_explicit_kthreadd_drives_the_hop_without_kthreadd_task`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L857) and
[`test_an_explicit_kthreadd_that_is_not_a_kernel_va_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L866).

### One word lands on a self-list

**What is read.** Every word of the `init_task` [instance window](../../reference/glossary.md#instance-window),
and the set of offsets whose two words both hold the address of that offset
([`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129), a [self-pointing](../../reference/glossary.md#detached-list-head) head).

**The check.** [`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501) keeps each word at offset ≥ one pointer whose value
minus kthreadd's base is one of those self-list offsets. Exactly one word may qualify. That word is
`children.prev`, so `children` is its offset minus one pointer, and the self-list it lands on is
`sibling`. Both claims are `EXACT` and two pointers wide ([`_link_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L732)), with the
evidence `init_task+0x… == *kthreadd_task+0x…`. No word, or two and more, give
[`CHILDREN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L67), *"task_struct.{children,sibling}: expected 1 word ==
*kthreadd_task + a self-list offset, found N (…)"*, which names each candidate `children` offset.

**Why this value.** `copy_process` appends each new thread-group leader to its parent's list with
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571), so the
head's `prev` names the last child's `sibling` node. The idle tasks of other CPUs skip that step
([`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)).

The discriminator joins two facts: the word points into kthreadd's task at some offset, and that offset is a
self-pointing list in `init_task`, because `init_task` is nobody's child
([`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119)). The decoys:
`children.next` points at PID 1, not kthreadd. A word that points into kthreadd at a live offset,
such as `tasks.prev` when kthreadd happens to be the newest task, does not land, because `tasks` is
live in `init_task`. A second word that does land is a refusal, never a pick
([decoys](../leg-a-anchors.md#decoys)). The offset-0 word is skipped, since `children` cannot start
one pointer before the struct.

**Illustration.** ![init_task's words from +0x5a0: children.prev holds kthreadd's base plus 0x5c0, a self-list offset, so sibling is +0x5c0 and children +0x5b0](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)). On x86_64
kthreadd's base is `0xffff888010020000`. The word at `init_task+0x80` holds `0xffff888010020088`;
minus the base that is 0x88, and `init_task+0x88` points at itself. So `children` is +0x78 and
`sibling` +0x88, each 16 bytes, with the evidence `init_task+0x80 == *kthreadd_task+0x88`.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351) and
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709)
(a planted second word gives *"found 2 (+0x78, +0x1e8)"*).

### What follows the pair

**What is read.** No new memory for `children` itself.

**The check.** The same call places [`ptraced`](task_struct.ptraced.md) and
[`ptrace_entry`](task_struct.ptrace_entry.md) relative to `sibling`
([`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)), and [`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544) leaves the pinned `children`
offset out of its live candidates. `children` then sits between `parent` and `sibling` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34), so the
[order witness](../../reference/glossary.md#order-witness) tests it with the other `EXACT` pins
([`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)). Leg B may also claim
it, and the [merge](../leg-b-code-offsets.md#merge-with-leg-a) keeps agreeing claims and drops both
on a disagreement.

**Why this value.** No threshold. When the pair is refused, `children`'s own live head becomes a
`tasks` candidate, and only kthreadd's ring test removes it.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111) (`children` is `EXACT`) and
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709)
(with the pair refused, `tasks` is still pinned and +0x78 is named as rejected).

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
