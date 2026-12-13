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

The list head `tasks` links the thread-group leaders of all processes into a ring that starts
and ends at `init_task`. The plugin `linux.pslist.PsList` walks this ring. When the Volatility 3
stacker checks a candidate for `init_task`, it compares the two words of the list head (see
[`find_aslr`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L166)).
The layout leg needs the offset of `tasks` to emit a profile.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | Without BTF, leg A needs `init_task`, the address of kthreadd's task and access to slab memory (Tier B on x86_64 and aarch64). |
| Architectures | The list head occupies two pointers, i.e. 16 bytes on x86_64 and aarch64 and 8 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | Yes, as a `list_head`. |
| Pakunoda function | `recovery.layout.anchors._resolve_tasks` (rule kind `deref_hop`) |

## What it is in the kernel

In the static initialiser of `init_task`, both words of
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) point to the head
itself
([`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)).
For each new thread-group leader, `copy_process` calls
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572) to
append the task to the ring (see
[`thread_group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2553)).
After boot, both pointers in `init_task.tasks` refer to nodes in task structures in the slab.

The kernel creates PID 1 first and
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) second. Following
`next` from `init_task` therefore takes us to PID 1 in one step and to kthreadd in two.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

After `_resolve_children`, the solver calls `_resolve_tasks` for the rule
`AnchorRule("task_struct", "tasks", "init_task", "deref_hop", ("kthreadd_task",))`. See the
[anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Find kthreadd.** As for [`children`](task_struct.children.md), use the pointer stored in
   `kthreadd_task` or the address derived for
   [`kthreadd`](../../no-kallsyms/symbols/kthreadd.md).
2. **Collect the live list heads.** Both words must be kernel virtual addresses outside the
   image. At least one neighbouring node must link back to the head through `next->prev` or
   `prev->next`. Exclude self-pointing heads and the known offset of `children`.
3. **One live head.** Assign the offset to `tasks` with tier `EXACT`. If the check for kthreadd
   succeeds, count one more witness. A torn ring can still supply enough evidence through the
   links back to the head.
4. **Several live heads.** The [instance window](../../reference/glossary.md#instance-window)
   can extend into other objects, particularly with a text-only symbol table. The head of
   `children` can also remain a candidate if the solver could not locate `children` and
   `sibling`. At each candidate offset, compare `prev` in kthreadd with `next` in `init_task`.
   Both should point to the node of PID 1. Exactly one candidate must pass. The evidence lists
   the rejected offsets.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(kthreadd base from the hop) --> B("collect live heads and exclude children if located")
    B --> C{how many?}
    C -->|one| E[tasks, EXACT]
    C -->|several| F(keep heads on kthreadd's ring)
    F --> G{one left?}
    G -->|yes| E
    C -->|none| X[refused]
    G -->|0 or 2+| X
```

To check the links back to the head, the solver must read nodes in slab memory. On x86_64 and
aarch64, this requires a page-table walk
([Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads)). With Tier A alone, the solver
cannot read these links and the count of live heads is zero.

On x86_32, the [kernel-image window](../../reference/glossary.md#kernel-image-window) includes
part of the [direct map](../../reference/glossary.md#direct-map) beyond the end of the image
(see
[`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)).
Tier A can read a node in that range.

Leg B can also locate `tasks`. The accessor model lists three functions on x86_64 and three on
aarch64 (see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) combines their claims and records both sources. A
disagreement removes the member.

## Details

The solver obtains the address of kthreadd's task in the same way as for `children` (see
[kthreadd's base](task_struct.children.md#kthreadds-base)). Without this address,
[`HOP_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L63)
also applies to `tasks` and the solver examines no list heads. See
[`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop) for the general procedure. Here we
examine how the links between tasks identify the ring.

### Live heads besides `children`

**What is read.** The kernel declares
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915), a
[`list_head`](../../reference/glossary.md#list-head), near the beginning of `task_struct`. This
also applies to older kernels such as v3.10 (see
[`tasks`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1094)).

At each pointer-aligned offset in the `init_task`
[instance window](../../reference/glossary.md#instance-window), the solver examines two words.
For a candidate with two pointers outside the image, it reads `prev` in the node addressed by
`next` and `next` in the node addressed by `prev`
([`_back_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L407)).

**The check.** The function
[`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394)
considers a list head [live](../../reference/glossary.md#live-list-head) only if both words are
non-zero kernel virtual addresses outside the range from the lowest to the highest indexed
symbol address
([`off_image_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L166)).
In addition, `next->prev` or `prev->next` must equal the address of the head. Each link back to
the head contributes one witness.

The function
[`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544)
excludes the known offset of `children` and all self-pointing heads. If no live head remains,
[`TASKS_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L77)
reads *"task_struct.tasks: expected 1 live list_head besides children in init_task, found 0
(none)"*.

**Why this value.** The function `copy_process` appends each new thread-group leader to
`init_task.tasks` with
[`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572). Since
the kernel allocates the tasks from the slab, both words of `init_task.tasks` point outside the
image after boot.

This condition excludes links to static objects. For example,
[`thread_node`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L144) in
`init_task` refers to `init_signals.thread_head` within the image. Two words can also resemble
slab pointers by chance. The links back to the head allow the solver to reject such candidates.

Only the latter check requires slab reads at this step. On x86_64 and aarch64 these reads
require [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads). With Tier A alone, the
solver finds no live list.

**Pinned by.** The test
[`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748)
gives a count of zero. In
[`test_torn_tasks_ring_is_accepted_with_one_witness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L364),
one link back to the head suffices.

### One head, or the one on kthreadd's ring

**What is read.** For each remaining offset, the solver reads one word in kthreadd's task
structure, the `prev` pointer of the candidate node.

**The check.** The function
[`_kthreadd_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L570)
compares this word with `next` at the same list offset in `init_task`. If only one live head
remains, the solver assigns its offset to `tasks`. The `EXACT` claim spans two pointers. A match
for kthreadd contributes an additional witness.

With several live heads,
[`_tasks_on_kthreadds_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L575)
requires exactly one match. The evidence ends in *"; kthreadd on the ring, N other live list(s)
rejected (…)"*. If none or several pass,
[`TASKS_RING_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L81)
lists both the surviving offsets and all live candidates.

**Why this value.** During boot, `rest_init` creates
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) before
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725). The ring therefore
starts with `init_task`, PID 1 and kthreadd, in that order. Both `init_task.tasks.next` and
`tasks.prev` in kthreadd point to the node of PID 1.

With a text-only table, the window can extend to the 16 KiB limit and include live lists in
other objects. The head of `children` can also remain in the set if the solver refused the pair.
At these offsets, we do not expect kthreadd's `prev` pointer to refer to the same node (see
[decoys](../leg-a-anchors.md#decoys)).

If a torn ring lacks this link and only one live head remains, the solver accepts the head on
the evidence of the links back to `init_task`.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (synthetic x86_64 kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
At `init_task+0x40`, the two words contain `0xffff888010010040` and `0xffff888010030040`. These
addresses identify the nodes of PID 1 and the last task. Both link back to the head. The
evidence reads *"init_task+0x40 list_head: next->prev == &init_task+0x40, prev->next ==
&init_task+0x40"*.

At `+0x48` in kthreadd, the word contains `0xffff888010010040`. This confirms the link to PID 1
and gives a third witness for the `EXACT` offset `+0x40`. If the test adds a second live head at
`+0x1f0`, the solver rejects this candidate and lists its offset in the evidence.

**Pinned by.** The test
[`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351)
checks the three witnesses. With two live lists,
[`test_a_second_live_list_off_kthreadds_ring_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L439),
[`test_two_live_lists_with_kthreadd_on_neither_refuse_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L453)
and
[`test_two_live_lists_both_on_kthreadds_ring_refuse_tasks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L464)
cover one, zero and two matches for kthreadd. The test
[`test_kthreadd_on_ring_is_true_when_its_prev_equals_init_tasks_next`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L423)
checks the pointer comparison.

### What `tasks` carries

**What is read.** This step needs no additional memory reads.

**The check.** The three members in
[`LOAD_BEARING_TASK_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L48)
are `comm`, `pid` and `tasks`. If the final layout lacks `tasks`, the stage reports
*"load-bearing layout not pinned: …"*
([`layout_leg.py#L329`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L329)).

The population stage uses the anchor offset to walk the ring (see
[ring walk](../leg-a-population.md#ring-walk)). The first `list_head` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34)
is `tasks`, so its `EXACT` offset contributes to the
[order witness](../../reference/glossary.md#order-witness). If leg B supplies an offset, the two
claims are [merged](../leg-b-code-offsets.md#merge-with-leg-a).

**Why this value.** Volatility 3's `linux.pslist.PsList` needs the offset to walk
`init_task.tasks` and list the processes.

**Pinned by.** In
[`test_missing_load_bearing_members_decline_but_keep_the_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L772),
the stage declines to emit a profile and identifies the missing member `task_struct.tasks`. In
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709),
the solver cannot locate `children` but excludes its live head by checking the position of
kthreadd. It still locates `tasks`.

## Why the answer is unique

After boot, we expect two live heads in `init_task`, namely `children` and `tasks`. If the
solver identifies `children` first, only `tasks` remains.

With several candidates, the position of kthreadd on the ring distinguishes them. The first node
after `init_task` belongs to PID 1. The second belongs to kthreadd and links back to the first.
Exactly one candidate must satisfy this check.

### When it declines

- *"task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or not
  in kallsyms"* The solver cannot obtain a valid address for kthreadd's task. This also covers a
  derived address outside the kernel's virtual address space.
- *"task_struct.tasks: expected 1 live list_head besides children in init_task, found 0 (none)"*
  No live head remains. This occurs with Tier A alone on x86_64 and aarch64.
- *"task_struct.tasks: expected 1 live list_head besides children in init_task with kthreadd two
  hops along it, found … (…) among … live (…)"* Several live heads remain, but the check for
  kthreadd gives zero or multiple matches.

Without `tasks` in the final layout, the stage declines to emit a profile and reports
*"load-bearing layout not pinned: …"*. See [regimes](../../how-it-works/regimes.md) for the
conditions under which the layout leg runs. The list of [recovered fields](index.md) covers the
other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
