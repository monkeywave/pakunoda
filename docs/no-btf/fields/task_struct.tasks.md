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

`tasks` links every process on the system, through its thread-group leader, into one ring that
starts and ends at `init_task`. `linux.pslist.PsList` walks it, and the Volatility 3 stacker
compares its two words when it tests an `init_task` candidate
([`find_aslr`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L166)).
It is one of the members without which the layout leg emits no profile.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task`, with slab reads (Tier B on x86_64 and aarch64) and kthreadd's task |
| Architectures | x86_64, aarch64 and x86_32. The claim is two pointer widths wide. |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | EXACT |
| Emitted to the ISF | yes, typed as a `list_head` |
| Pakunoda function | `recovery.layout.anchors._resolve_tasks` (rule kind `deref_hop`) |

## What it is in the kernel

The static initialiser of `init_task` makes
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) self-pointing
with [`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23).
`copy_process` appends every new thread-group leader to the ring with
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572) (under
[`thread_group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2553)). So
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
4. **Several live lists.** This happens when the
   [instance window](../../reference/glossary.md#instance-window) runs past `init_task` into list
   heads of unrelated objects, as it can on a text-only table. It also happens when `children` and
   `sibling` were refused. Only a list kthreadd sits two hops along survives: the
   `prev` of kthreadd's node at that offset must equal `init_task`'s `next` there, the PID 1 node
   between them. Exactly one must survive. The evidence names the rejected offsets.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(kthreadd base from the hop) --> B(live heads besides children)
    B --> C{how many?}
    C -->|one| E[tasks, EXACT]
    C -->|several| F(keep heads on kthreadd's ring)
    F --> G{one left?}
    G -->|yes| E
    C -->|none| X[refused]
    G -->|0 or 2+| X
```

The live test reads the pointees, which live in slab. On x86_64 and aarch64 it therefore needs
[Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) reads through the page tables.
Through Tier A no back-link is readable there, no list counts as live, and the rule refuses with a
count of zero. On x86_32 the [kernel-image window](../../reference/glossary.md#kernel-image-window)
covers the [direct map](../../reference/glossary.md#direct-map) past the image end
([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)),
so Tier A also reads a pointee there.

Leg B can claim `tasks` too on x86_64 and aarch64; the accessor model names it in 3 functions
on each ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps one claim with both sources if they agree and drops
the member if they disagree.

## Details

The steps follow the chart. kthreadd's base comes from the same hop as `children`
([kthreadd's base](task_struct.children.md#kthreadds-base)); without it the
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63) covers `tasks` too and no list is examined. The shared mechanism is on the
leg A page ([`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop)); this section covers what is
specific to `tasks`.

### Live heads besides `children`

**What is read.** The member [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915),
a [`list_head`](../../reference/glossary.md#list-head) declared early in `task_struct` on every
release (3.10: [`tasks`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1094)).
For each offset of the `init_task` [instance window](../../reference/glossary.md#instance-window)
the two words there, and, through the page tables, the `prev` word of the node `next` names and the
`next` word of the node `prev` names ([`_back_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L407)).

**The check.** [`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394) accepts a head as [live](../../reference/glossary.md#live-list-head)
when both words are kernel virtual addresses outside the kernel image span
([`off_image_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L166): non-zero, a kernel VA, not between the lowest and highest
address in the run's symbol table) and at least one pointee links back: `next->prev` or `prev->next` equals the
head. Each back-link found is one witness. [`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544) then drops the pinned
`children` offset and every self-pointing head. With no live head left it refuses with
[`TASKS_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L77), *"task_struct.tasks: expected 1 live list_head besides children in
init_task, found 0 (none)"*.

**Why this value.** `copy_process` appends each new thread-group leader to `init_task.tasks` with
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572).
Tasks live in slab, so after boot both words of `init_task.tasks` point outside the image. The
out-of-image test is the discriminator against in-image links: `init_task`'s
[`thread_node`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L144) points at
`init_signals.thread_head`, a static, and is never a candidate. The back-link test rejects words
that only look like two slab pointers. Only the back-link test reads slab memory. On x86_64 and
aarch64 only [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) serves it: through
Tier A nothing is live there and the count is 0.

**Pinned by.** [`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748) (the zero-count
refusal) and [`test_torn_tasks_ring_is_accepted_with_one_witness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L364).

### One head, or the one on kthreadd's ring

**What is read.** For each live offset, one word of kthreadd's task: the `prev` of kthreadd's node
at that offset.

**The check.** [`_kthreadd_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L570) is true when that word equals `init_task`'s `next`
at the same offset. With one live head, `tasks` is that head, `EXACT`, two pointers wide, and
kthreadd on its ring adds one witness. With several, [`_tasks_on_kthreadds_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L575) keeps
those that pass. Exactly one must survive; its evidence ends *"; kthreadd on the ring, N other live
list(s) rejected (…)"*. None or two and more give [`TASKS_RING_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L81), which names the
survivors and every live candidate.

**Why this value.** The ring starts `init_task`, PID 1, kthreadd, because `rest_init` creates
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) before
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725). So kthreadd's
`tasks.prev` is PID 1's node, which is `init_task.tasks.next`: kthreadd is two hops along. The
decoys are live heads of other objects that fall inside a window a text-only table can leave at the
16 KiB cap, and `children` itself when the pair was refused. kthreadd's node at those offsets does
not point back at the same node ([decoys](../leg-a-anchors.md#decoys)). A lone live head is
accepted even when kthreadd's back-link is missing (a torn ring), with only its back-link
witnesses.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)). On x86_64
`init_task+0x40` holds `0xffff888010010040` (PID 1's node) and `0xffff888010030040` (the last
task's node). Both link back, so the evidence is *"init_task+0x40 list_head: next->prev ==
&init_task+0x40, prev->next == &init_task+0x40"*. kthreadd's word at +0x48 holds
`0xffff888010010040`, so it is on the ring: `tasks` is +0x40, `EXACT`, 3 witnesses. A second live
head planted at +0x1f0 is rejected and named in the evidence.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
(3 witnesses), [`test_a_second_live_list_off_kthreadds_ring_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L439),
[`test_two_live_lists_with_kthreadd_on_neither_refuse_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L453),
[`test_two_live_lists_both_on_kthreadds_ring_refuse_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L464) and
[`test_kthreadd_on_ring_is_true_when_its_prev_equals_init_tasks_next`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L423).

### What `tasks` carries

**What is read.** No memory.

**The check.** `tasks` is one of [`LOAD_BEARING_TASK_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L48)
(`comm`, `pid`, `tasks`); without it the stage declines with *"load-bearing layout not pinned:
…"* ([`layout_leg.py#L329`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L329)). The population
leg walks the ring from this offset ([ring walk](../leg-a-population.md#ring-walk)). `tasks` is
the first `list_head` in [`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34).
As an `EXACT` pin it joins the [order witness](../../reference/glossary.md#order-witness), and leg B's claim, if
any, is [merged](../leg-b-code-offsets.md#merge-with-leg-a).

**Why this value.** Volatility 3's `linux.pslist.PsList` walks `init_task.tasks`; a profile
without the offset cannot list a process.

**Pinned by.** [`test_missing_load_bearing_members_decline_but_keep_the_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L772)
(no `tasks` claim: the stage declines and names `task_struct.tasks`) and
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709)
(with `children` refused, its live head is rejected off kthreadd's ring and `tasks` still pins).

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
  children in init_task, found 0 (none)"*. This is the Tier A case on x86_64 and aarch64.
- Several live lists, and kthreadd two hops along none or more than one of them:
  *"task_struct.tasks: expected 1 live list_head besides children in init_task with kthreadd
  two hops along it, found … (…) among … live (…)"*.

Without `tasks` the layout stage declines the profile with *"load-bearing layout not pinned: …"*.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
