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

The pointer `group_leader` refers to the first thread of a thread group. Its PID is the TGID of
the group. Pakunoda locates this pointer together with
[`real_parent`](task_struct.real_parent.md) and [`parent`](task_struct.parent.md). The
[`pid`](task_struct.pid.md) rule uses the result to narrow the set of candidates.

## At a glance

| | |
|---|---|
| Kernel object | [`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042) in `struct task_struct` |
| Used when | Without BTF, leg A uses `init_task` as the anchor. The population stage can confirm the offset on the task ring. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT if the kthreadd hop or the task ring confirms the offset. The counted fallback alone gives ORDINAL. |
| Emitted to the ISF | Yes, as a pointer to `struct task_struct`. |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

In `struct task_struct`, the declaration of `group_leader` immediately follows the two list
heads [`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040)
and [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041). The
static initialiser of `init_task` sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`.

At fork, [`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118)
makes a new process its own
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2445). A new
thread inherits
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2442) from its
creator. Every task therefore points to a group leader, and this leader points to itself.

## How Pakunoda finds it

The entry in the [anchor rules](../reference/anchor-rules.md) table is
`AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE)`.
The order is `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")`. For the two stages of
the analysis, see [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Locate the pointer.** Once the kthreadd hop identifies `children` and `sibling`, the
   declaration order places `group_leader` two pointer-sized words after the start of `sibling`.
2. **Check `init_task`.** The word at this offset must contain `&init_task`.
3. **Check the children.** Read the same word in kthreadd and, if `tasks` supplies a valid
   address, in PID 1. In each child the word must hold that child's own address.
4. **Record the offset.** The `EXACT` claim has one witness per task checked. Its evidence lists
   any other self-pointers that the solver excluded.
5. **Apply the fallback if necessary.** If the hop cannot locate `children` and `sibling`, for
   example because the address of kthreadd's task is unknown, exactly three words in `init_task`
   must contain `&init_task`. Assign the highest offset to `group_leader` with tier `ORDINAL`.
6. **Check the task ring.** For every sampled task, the pointer must refer to a sampled task
   that in turn points to itself. If this condition holds throughout the sample, the population
   stage issues an `EXACT` claim with source `anchor+population`. The
   [merge](../index.md#the-merge-rule) keeps the stronger tier, so an `ORDINAL` claim from the
   fallback becomes `EXACT`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H{hop placed slots?} -->|yes| P("slot = sibling + 2 words")
    P --> S("self in init_task, kthreadd and PID 1 if available")
    H -->|no| C("count: exactly 3 self-pointers")
    S -->|EXACT| R{ring agrees?}
    C -->|ORDINAL, highest| R
    R -->|yes| M["anchor+population, EXACT"]
    R -->|no| K["anchor claim stands"]
    S -->|a check fails| X[declined]
    C -->|not 3| X
```

On x86_64 and aarch64, leg B can also locate `group_leader`. The accessor model lists three
functions on each architecture (see [accessor members](../reference/accessor-members.md)). If
leg B agrees with leg A, the merge combines the sources and retains the tier assigned by leg A.
A disagreement removes the member.

## Details

The three pointers share the rule described in
[Leg A: `self` rules](../leg-a-anchors.md#kind-self). See
[Leg A: the kthreadd hop](../leg-a-anchors.md#kind-deref-hop) for the initial offsets and
[Leg A: population](../leg-a-population.md#promote-parents) for the checks on the ring. Here we
examine why the child structures distinguish `group_leader` from both parent pointers. Of the
three members, only `group_leader` can reach tier `EXACT`.

### Placing the slot after `sibling` {#leader-slot}

**What is read.** The solver uses the offsets of `children` and `sibling` from the kthreadd hop.
In `struct task_struct`, the kernel declares
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040),
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042) in
this order. The order was the same in v2.6.26 (see
[`sibling`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1114) and
[`group_leader`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1115)).

**The check.** The function
[`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)
places `group_leader` two pointer-sized words after the start of `sibling`. If the hop failed to
locate either `children` or `sibling`, the solver uses the
[counted fallback](#counted-fallback).

**Why this value.** The member `sibling` is a
[`list_head`](../../reference/glossary.md#list-head) and occupies two pointers. The declaration
places `group_leader` immediately after it.

![init_task's words around children and sibling: the two parent slots before children, the leader slot two words after sibling, kthreadd's confirming reads, and a stray self-pointer excluded](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (illustrative, x86_64). The hop places `children` at `+0x5b0` and `sibling`
at `+0x5c0`. With an 8-byte pointer, `group_leader` starts at `+0x5d0`.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351).

### Confirming it in `init_task`, kthreadd and PID 1

**What is read.** At the proposed offset, the solver reads one word in `init_task` and one in
the task structure of kthreadd. When the solver locates `tasks` and can recover a kernel address
for PID 1 from `init_task.tasks.next`, it also reads this word in PID 1 (see
[`_child_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L642)).

The kernel allocates the two child structures from the slab. On x86_64 and aarch64, the solver
needs [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) to read them. On x86_32,
Tier A can also read a child within the image window (see
[`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)).

**The check.** The function
[`_triple_failures`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L654)
requires a [self-pointer](../../reference/glossary.md#self-pointer) at this offset in
`init_task`. Each child must also point to itself. This is the decisive check. In a child, both
parent pointers contain `&init_task`, whereas `group_leader` contains the address of the child.

If any check fails, the solver rejects all three members and lists each failure, e.g.
*"\*kthreadd_task+0x5d0 != itself"*. This refusal settles the rule
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)),
so the solver does not count self-pointers as a fallback.

If all checks pass, the solver assigns tier `EXACT` to `group_leader`. The claim spans one
pointer and has two or three witnesses, one per task checked
([`_triple_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709)).

**Why this value.** The initialiser of `init_task` sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`. The function
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) creates PID 1 and
kthreadd as separate processes. Each new process leads its own thread group (see
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2445)).

**Decoys.** On arm64, the saved `current` in the thread context can also point to the task
itself in each structure. Its position excludes it. The evidence lists this offset under
*"self-pointers not adjacent to children/sibling, excluded: …"* (see
[`_excluded_self_pointers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L725)
and [decoys](../leg-a-anchors.md#decoys)).

**Illustration.** The [hop figure](#leader-slot) shows the child reads and the position of the
excluded self-pointer.

**Worked example** (illustrative). The task structure of kthreadd starts at
`0xffff888003a10000`. Its word at `+0x5d0` contains `0xffff888003a10000`. At the same offset,
PID 1 holds the address of its own structure. The evidence reads
`init_task+0x5d0 == &init_task, sibling+0x10; *kthreadd_task+0x5d0 == *kthreadd_task; pid1+0x5d0 == pid1`.

On x86_64 and aarch64, Tier A alone can leave the solver with a known `kthreadd_task` and no
access to the child structure. If the solver has already placed the three members, the failed
reads invalidate all three claims. The fallback does not run.

**Pinned by.** [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499)
and [`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520).

### The counted fallback {#counted-fallback}

**What is read.** The function
[`_self_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L358)
collects the offsets of all words in the `init_task` window that contain `&init_task`.

**The check.** The fallback applies only if the hop failed to locate `children` and `sibling`.
The solver may have no address for kthreadd's task. Even with this address, it may find zero or
several words in `init_task` that equal the address plus the offset of a self-pointing list in
`init_task`. These refusals concern the list members and leave the three pointers unresolved.

The rule
[`AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L187)
requires exactly three self-pointers. In ascending order of offset, the solver assigns the names
in
[`PARENT_TRIPLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L139).
The highest offset belongs to `group_leader`, and all three claims have tier `ORDINAL` (see
[ordinal sets](../leg-a-anchors.md#ordinal-sets)).

**Why this value.** In both v6.12 and v2.6.26 (see
[`group_leader`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L149)),
the initialiser sets `real_parent`, `parent` and `group_leader` to `&init_task`. Without the
child reads, only the declaration order distinguishes these three pointers. A fourth match, such
as the saved `current` on arm64, invalidates the count.

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). The solver finds self-pointers at `+0x5a0`, `+0x5a8` and
`+0x5d0`. It assigns `+0x5d0` to `group_leader` with tier `ORDINAL`. With a fourth self-pointer
at `+0x1a48`, the solver reports *"task_struct.{real_parent,parent,group_leader}: expected 3
self hit(s) in init_task, found 4 (…)"*.

**Pinned by.** [`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### Promotion over the ring

**What is read.** For each sampled task, the solver reads the word at the claimed offset (see
[ring walk](../leg-a-population.md#ring-walk)).

**The check.** The `group_leader` pointer must refer to a task in the sample. Following the
pointer a second time must yield the same address
([`_leader_idempotent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L915)).
If every task passes,
[`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
issues an `EXACT` claim with source `anchor+population`. The [merge](../index.md#the-merge-rule)
retains the stronger tier
([`merge.py#L118-L123`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L118-L123)),
which upgrades an `ORDINAL` claim from the fallback to `EXACT`.

A single failure prevents the promotion. In this case, the population stage issues neither a
claim nor a refusal for this member.

**Why this value.** Each thread group has one leader, and the leader points to itself. The
kernel adds only group leaders to the `tasks` ring
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572) under
`thread_group_leader(p)`). On an intact ring, we therefore expect each sampled task to point to
itself.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). All 40 sampled tasks contain their own address at `+0x5d0`.
The population claim has 40 witnesses. Its evidence reads *"group_leader: on the ring and
idempotent on all 40 tasks"*.

**Pinned by.** The test
[`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306)
checks the promotion. For `pid`,
[`test_stronger_tier_wins_regardless_of_which_leg_holds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L198)
verifies that the merge retains the stronger tier.

## Why the answer is unique

The position of `sibling` and the values in the children together identify `group_leader`. At
the first word after the `sibling` list head, `init_task` must point to itself. So must kthreadd
and, when available, PID 1. The saved `current` on arm64 can satisfy all these comparisons, but
it lies elsewhere in the thread context.

Without the hop, the solver needs exactly three self-pointers. Only their order identifies
`group_leader`, so the claim remains `ORDINAL` until the population stage confirms it.

### When it declines

- If a word in `init_task` fails the self-pointer check or a child contains an unexpected value,
  the solver reports *"task_struct.{real_parent,parent,group_leader}: declared around
  children/sibling at …; self-pointers in init_task at …; …"*. The message lists each failed
  check, e.g. *"\*kthreadd_task+… != itself"* for the leader. The fallback does not run.
- If the fallback finds fewer or more than three self-pointers, it reports
  *"task_struct.{real_parent,parent,group_leader}: expected 3 self hit(s) in init_task, found …
  (…)"*.
- *"init_task: not in kallsyms"* The solver has no address for `init_task`.
- If a pointer refers to a task outside the sample or following it twice gives a different
  result, the population stage records no refusal. The anchor claim retains its original tier.

The anchor rule accepts or refuses the three pointers together. If the
[order witness](../../reference/glossary.md#order-witness) detects a contradiction, the solver
keeps the `EXACT` claims, withholds the `ORDINAL` claims and skips the population stage and leg
B (see
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

The merge evaluates each member separately. A disagreement between sources or a member that
extends beyond the known structure size affects only that member (see
[`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)
and
[`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).
See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
