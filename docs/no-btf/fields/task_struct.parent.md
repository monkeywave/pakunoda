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

# `task_struct.parent`

The pointer `parent` identifies the task that receives `SIGCHLD` and the status reported by
`wait4()`. This is usually the real parent. While a tracer is attached, `parent` can refer to
the tracer.

Pakunoda uses one rule to locate `parent`, [`real_parent`](task_struct.real_parent.md) and
[`group_leader`](task_struct.group_leader.md). The plugin `linux.pstree.PsTree` reads `parent`.
In the arm64 fork of Volatility, `linux.pslist.PsList` also uses it for the PPID column (see
[`vol3_contract.py#L1167-L1169`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1167-L1169)).

## At a glance

| | |
|---|---|
| Kernel object | [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035) in `struct task_struct` |
| Used when | Without BTF, leg A uses `init_task` as the anchor. The population stage can confirm the offset on the task ring. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | ORDINAL. The second name in `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")` is `parent`. |
| Emitted to the ISF | Yes, as a pointer to `struct task_struct`. |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

In `struct task_struct`, the pointers
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032) and
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035)
immediately precede the
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) list
head. The static initialiser of `init_task` sets
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) to `&init_task`.
For each new task,
[`ptrace_init_task`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L200)
initially sets
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L206) to
`real_parent`. When a tracer attaches, `__ptrace_link` redirects
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L74) to the tracer.
Detaching restores
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L127).

## How Pakunoda finds it

The entry in the [anchor rules](../reference/anchor-rules.md) table is
`AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE)`.
For the two stages of the analysis, see
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Locate the pointer.** Once the kthreadd hop identifies `children` and `sibling`, the
   declaration order places `parent` one pointer-sized word before `children`.
2. **Check `init_task`.** The word at this offset must contain `&init_task`.
3. **Check the children.** Read the same word in kthreadd and, if `tasks` supplies a valid
   address, in PID 1. Both are children of the idle task, so each word must contain
   `&init_task`.
4. **Record the offset.** An `ORDINAL` claim has one witness per task checked.
5. **Apply the fallback if necessary.** If the hop cannot locate `children` and `sibling`,
   exactly three words in `init_task` must contain `&init_task`. In ascending order of offset,
   assign them to `real_parent`, `parent` and `group_leader`. All three claims have tier
   `ORDINAL`.
6. **Check the task ring.** The population stage follows `parent` in each sampled task. If every
   pointer refers to a sampled task, this stage issues an `ORDINAL` claim with source
   `anchor+population`. The [merge](../index.md#the-merge-rule) combines both claims and adds
   their witness counts.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H{hop placed slots?} -->|yes| P("slot = children - 1 word")
    P --> S("&init_task in init_task, kthreadd and PID 1 if available")
    H -->|no| C("count: exactly 3 self-pointers")
    S -->|ORDINAL| R{ring agrees?}
    C -->|ORDINAL, middle| R
    R -->|yes| M["anchor+population, ORDINAL"]
    R -->|no| K["anchor claim stands"]
    S -->|a check fails| X[declined]
    C -->|not 3| X
```

On x86_64 and aarch64, leg B can also locate `parent`. The accessor model lists five x86_64 and
four aarch64 functions (see [accessor members](../reference/accessor-members.md)). If leg B
agrees with leg A, the merge combines the sources and retains the tier assigned by leg A. A
disagreement removes the member.

## Details

The three members share the rule described in
[Leg A: `self` rules](../leg-a-anchors.md#kind-self). See
[Leg A: the kthreadd hop](../leg-a-anchors.md#kind-deref-hop) for the initial offsets and
[Leg A: population](../leg-a-population.md#promote-parents) for the checks on the ring. Here we
examine why the values in the three tasks cannot distinguish `parent` from `real_parent` and why
the claim remains [`ORDINAL`](../../reference/glossary.md#ordinal-set).

### Placing the slot before `children` {#parent-slot}

**What is read.** The solver uses the offset of `children` from the kthreadd hop. In
`struct task_struct`, the kernel declares
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035) and
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) in this
order. The comments in v2.6.26 describe the two pointers differently, but the order of
[`real_parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1107),
[`parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1108) and
[`children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1113) is the
same. Only the order matters for this step.

**The check.** The function
[`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)
requires both `children` and `sibling`. It places `parent` one pointer-sized word before
`children`. If either offset is missing, the solver uses the
[counted fallback](#counted-fallback).

**Why this value.** In v6.12, only comments separate the two pointers immediately before
`children`. The declaration fixes their positions.

![init_task's words around children and sibling: the two parent slots before children, the leader slot two words after sibling, kthreadd's confirming reads, and a stray self-pointer excluded](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (illustrative, x86_64). With `children` at `+0x5b0` and a pointer size of 8
bytes, the offset of `parent` is `+0x5a8`.

**Pinned by.** The test
[`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
checks that the offset of `real_parent` is smaller than that of `parent`.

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
`init_task`. In each child, the word must also contain `&init_task`. If any check fails, the
solver rejects all three members and lists each failure. This refusal settles the rule
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)),
so the solver does not count self-pointers as a fallback.

If all checks pass, the solver assigns tier `ORDINAL` to `parent`. The claim spans one pointer
and has two or three witnesses, one per task checked
([`_triple_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709-L711)).

**Why this value.** The initialiser of `init_task` sets
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) to `&init_task`.
When [`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) creates PID 1
and kthreadd from the idle task,
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) makes the
caller their [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2513).
The function
[`ptrace_init_task`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L200)
then sets [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L206)
to the same task.

**The discriminator, and its limit.** Each child points to itself through `group_leader`. Both
parent pointers refer to `init_task` in all three structures. Although `real_parent` and
`parent` can differ while a tracer is attached, their values here give no indication of which
pointer is which.

Only the declaration order supplies the names. The
[order witness](../../reference/glossary.md#order-witness) therefore withholds both `ORDINAL`
claims if the listed `EXACT` offsets contradict this order (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)).

**Decoys.** The position of the two words excludes other self-pointers, such as the saved
`current` on arm64. The evidence for `group_leader` lists these offsets (see
[decoys](../leg-a-anchors.md#decoys)).

**Illustration.** The [hop figure](#parent-slot) shows the values that the solver reads in the
child.

**Worked example** (illustrative). Both parent claims include one line of evidence for each
pointer. The line for `parent` reads
`init_task+0x5a8 == &init_task, children-0x8; *kthreadd_task+0x5a8 == &init_task; pid1+0x5a8 == &init_task`.

On x86_64 and aarch64, Tier A alone can leave the solver with a known `kthreadd_task` and no
access to the child structure. If the solver has already placed the three members, the failed
reads invalidate all three claims. The fallback does not run.

**Pinned by.** [`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520)
and [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499).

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
The middle offset belongs to `parent`, and all three claims have tier `ORDINAL` (see
[ordinal sets](../leg-a-anchors.md#ordinal-sets)).

**Why this value.** In both v6.12 and v2.6.26 (see
[`parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L146)), the
initialiser sets `real_parent`, `parent` and `group_leader` to `&init_task`. Without the child
reads, only the declaration order distinguishes these three pointers. A fourth match, such as
the saved `current` on arm64, invalidates the count.

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). The solver finds self-pointers at `+0x5a0`, `+0x5a8` and
`+0x5d0`. It assigns `+0x5a8` to `parent` with tier `ORDINAL`.

**Pinned by.** [`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### Confirmation over the ring

**What is read.** For each sampled task, the solver reads the word at the claimed offset (see
[ring walk](../leg-a-population.md#ring-walk)).

**The check.** If `parent` points to a sampled task in every case
([`_all_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L907)),
[`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
issues a second `ORDINAL` claim with source `anchor+population`. The
[merge](../index.md#the-merge-rule) adds the witnesses to those of the anchor claim and retains
the tier. If any pointer fails the check, the population stage issues neither a claim nor a
refusal for this member.

**Why this value.** A parent can be on the ring and still be absent from the sample. In this
case, the population stage cannot confirm the pointer and the anchor claim stands alone.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). At `+0x5a8` in each of 40 sampled tasks, the pointer refers
to a task in the sample. The population claim has 40 witnesses. Its evidence reads *"parent: on
the ring for all 40 tasks (ordinal by declaration order)"*.

**Pinned by.** [`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306).

## Why the answer is unique

Once the kthreadd hop identifies `children`, the declaration order fixes both parent offsets.
The solver checks for `&init_task` at these offsets in `init_task`, kthreadd and, when
available, PID 1.

These reads confirm the pair. They cannot distinguish the two members, since `real_parent` and
`parent` have the same value in the tasks under examination. The solver assigns the lower offset
to `real_parent` and the higher one to `parent`. Both claims have tier `ORDINAL`.

If the [order witness](../index.md#the-randstruct-check) detects a violation of the declaration
order among the listed `EXACT` offsets of `task_struct`, as can occur with `CONFIG_RANDSTRUCT`,
the solver withholds all `ORDINAL` claims.

### When it declines

- If a word in `init_task` fails the self-pointer check or a child contains an unexpected value,
  the solver reports *"task_struct.{real_parent,parent,group_leader}: declared around
  children/sibling at …; self-pointers in init_task at …; …"*. The message lists each failed
  check. The fallback does not run.
- If the fallback finds fewer or more than three self-pointers, it reports
  *"task_struct.{real_parent,parent,group_leader}: expected 3 self hit(s) in init_task, found …
  (…)"*.
- *"init_task: not in kallsyms"* The solver has no address for `init_task`.
- A single pointer to a task outside the sample prevents confirmation. The population stage
  records no refusal, and the anchor claim stands alone.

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
