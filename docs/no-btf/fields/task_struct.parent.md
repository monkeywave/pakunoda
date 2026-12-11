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

`parent` points at the task that receives `SIGCHLD` and `wait4()` reports for this one: the real parent, or a tracer while the task is ptraced. Pakunoda pins it together with [`real_parent`](task_struct.real_parent.md) and
[`group_leader`](task_struct.group_leader.md) from one rule. `linux.pstree.PsTree` reads it, as
does the PPID column of `linux.pslist.PsList` in the arm64 Volatility fork
([`vol3_contract.py#L1167-L1169`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1167-L1169)).

## At a glance

| | |
|---|---|
| Kernel object | [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035) in `struct task_struct` |
| Used when | no BTF; leg A anchors on `init_task`, confirmed over the task ring |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer wide |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | ORDINAL, the second name of `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")` |
| Emitted to the ISF | yes, typed as a pointer to `struct task_struct` |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

`struct task_struct` declares [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032) and then
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035), directly before the
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) list head. The static initialiser of `init_task`
sets [`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) to `&init_task`. [`ptrace_init_task`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L200) starts every new task with [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L206) equal to `real_parent`. Attaching a tracer repoints it ([`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L74) in `__ptrace_link`), and detaching restores it ([`parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L127)).

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3,
ordinal=PARENT_TRIPLE)`; see the [anchor rules](../reference/anchor-rules.md) table. The long
explanation is on [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Place the slot.** Once the kthreadd hop has pinned `children`, declaration order puts
   `parent` one word before `children`.
2. **Check it in `init_task`.** The word there must equal `&init_task`.
3. **Check it in the children.** kthreadd's task, and PID 1 (the task `init_task.tasks.next`
   names, once `tasks` is pinned), must each read `&init_task` in that slot: both are
   children of the idle task.
4. **Claim.** The slot is pinned `ORDINAL`, with one witness per instance checked.
5. **Fallback.** When `children` or `sibling` is not pinned, the rule is counted instead:
   exactly three words of `init_task` must equal `&init_task`, and they are named
   `real_parent`, `parent`, `group_leader` by ascending offset, all `ORDINAL`.
6. **Confirm over the ring.** The population leg follows the slot on every ring task. When it
   names a ring task every time, it re-emits the claim, still `ORDINAL`, with source
   `anchor+population`. The [merge](../index.md#the-merge-rule) folds it into the anchor claim
   and sums the witnesses.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H{hop placed slots?} -->|yes| P("slot = children - 1 word")
    P --> S("&init_task in init_task, kthreadd, PID 1")
    H -->|no| C("count: exactly 3 self-pointers")
    S -->|ORDINAL| R{ring agrees?}
    C -->|ORDINAL, middle| R
    R -->|yes| M["anchor+population, ORDINAL"]
    R -->|no| K["anchor claim stands"]
    S -->|a check fails| X[declined]
    C -->|not 3| X
```

Leg B can claim `parent` too on x86_64 and aarch64; the accessor model names it in 5 x86_64 and 4 aarch64 functions ([accessor members](../reference/accessor-members.md)). An agreeing leg B claim joins the sources and never changes the tier; a disagreeing one
drops the member.

## Details

The four subsections follow the chart. The triple's mechanism is shared by all three members and
explained once on [Leg A: `self` rules](../leg-a-anchors.md#kind-self), with the hop that places it
on [Leg A: the kthreadd hop](../leg-a-anchors.md#kind-deref-hop) and the ring confirmation on
[Leg A: population](../leg-a-population.md#promote-parents). This section covers what is specific
to `parent`: nothing in memory tells it from `real_parent`, so its name comes from declaration order and it
stays [`ORDINAL`](../../reference/glossary.md#ordinal-set).

### Placing the slot before `children` {#parent-slot}

**What is read.** The `children` offset the hop pinned. `struct task_struct` declares
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035) and then
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040). 2.6.26
declares the same order
([`real_parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1107),
[`parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1108),
[`children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1113)), though
its comments describe the pair differently; only the order is used.

**The check.** [`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)
puts `parent` at `children` − 1 pointer and requires the hop to have pinned `sibling` too. Without both it
places nothing, and the [counted fallback](#counted-fallback) runs instead.

**Why this value.** The two pointers are declared directly before `children`; v6.12 separates them
only by comments. No constant is tuned.

![init_task's words around children and sibling: the two parent slots before children, the leader slot two words after sibling, kthreadd's confirming reads, and a stray self-pointer excluded](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (illustrative, x86_64). The hop pins `children` at +0x5b0, so `parent` is +0x5a8.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
(`real_parent` below `parent`).

### Confirming it in `init_task`, kthreadd and PID 1

**What is read.** The word at the slot in `init_task`, in kthreadd's task, and in PID 1's task,
which is the task `init_task.tasks.next` names once `tasks` is pinned
([`_child_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L642)).
The two children live in slab, so on x86_64 and aarch64 these reads need [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads).
On x86_32, Tier A also reads a child that lies inside the image window
([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)).

**The check.** [`_triple_failures`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L654):
the slot must be a [self-pointer](../../reference/glossary.md#self-pointer) in `init_task`, and each
child must read `&init_task` there. Any failure refuses the whole triple with every failure named,
and the counted fallback does not run, because the refusal settles the rule
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)).
On a pass the claim is `ORDINAL`, one pointer wide, with one witness per task checked, 2 or 3
([`_triple_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709-L711)).

**Why this value.** Kernel facts. `init_task` sets
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) to itself.
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) creates PID 1 and
kthreadd from the idle task, and
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) makes the
caller their [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2513); [`ptrace_init_task`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L200)
then sets [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ptrace.h#L206) to the same task.

**The discriminator, and its limit.** The child test separates the parent slots from the leader
slot, which reads the child itself. It cannot separate `real_parent` from `parent`: both read
`&init_task` in all three tasks and differ only while a task is traced. The name comes from
declaration order alone, which is why the claim is `ORDINAL` and why the
[order witness](../../reference/glossary.md#order-witness) withholds it when the `EXACT` pins
contradict that order ([the RANDSTRUCT check](../index.md#the-randstruct-check)).

**Decoys.** A self-pointer elsewhere in `init_task`, such as arm64's saved `current`, is excluded
by position and named in the evidence ([decoys](../leg-a-anchors.md#decoys)).

**Illustration.** The [hop figure](#parent-slot) above shows the child reads.

**Worked example** (illustrative). The evidence for both parent claims holds one line per slot, for
`parent`: `init_task+0x5a8 == &init_task, children-0x8; *kthreadd_task+0x5a8 == &init_task; pid1+0x5a8 == &init_task`.
With only Tier A and a named `kthreadd_task`, the reads in kthreadd's task fail on x86_64 and
aarch64, and the triple is refused, not counted.

**Pinned by.** [`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520)
and [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499).

### The counted fallback {#counted-fallback}

**What is read.** Every word of the `init_task` window equal to `init_task`'s own address
([`_self_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L358)).

**The check.** It runs only when the hop did not place `children` and `sibling`: the address of
kthreadd's task can be neither read from `kthreadd_task` nor derived, or not exactly one word of
`init_task` reaches a self-list in it. Those refusals name the list members, not the triple, so the rule is still open.
The rule is
[`AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L187):
exactly three self-pointers, named by ascending offset after
[`PARENT_TRIPLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L139).
`parent` takes the middle ([ordinal sets](../leg-a-anchors.md#ordinal-sets)).

**Why this value.** Three is the count the initialiser writes, on v6.12 as on 2.6.26
([`parent`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L146)). A fourth self-pointer, arm64's saved `current`, makes the count 4 and the
rule refuses.

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). Self-pointers at +0x5a0, +0x5a8 and +0x5d0: `parent` is
`ORDINAL` at +0x5a8.

**Pinned by.** [`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### Confirmation over the ring

**What is read.** The word at the claimed offset on every sampled ring task
([ring walk](../leg-a-population.md#ring-walk)).

**The check.** [`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
re-emits `parent` as `ORDINAL`, source `anchor+population`, when on every task it names a sampled task
([`_all_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L907)).
The [merge](../index.md#the-merge-rule) folds it into the anchor claim and sums the witnesses; the
tier stays `ORDINAL`. If one task fails, nothing is re-emitted and no refusal is recorded.

**Why this value.** None is tuned. The target must be in the sample, not merely on the ring, so a
task whose parent was not sampled fails the test and the anchor claim stands alone.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). 40 sampled tasks, each naming a sampled task at +0x5a8: the
claim is re-emitted with 40 witnesses and evidence *"parent: on the ring for all 40 tasks (ordinal by
declaration order)"*.

**Pinned by.** [`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306).

## Why the answer is unique

The slot is not chosen among candidates: declaration order fixes it next to `children`, which
the hop pinned uniquely. Two or three instances (PID 1 once `tasks` is pinned) then have to read
`&init_task` there. What the checks
cannot prove is which of the two adjacent parent words is which. In `init_task` and in each
child `real_parent` and `parent` hold the same value, and they differ only on a traced
task. The name therefore comes from declaration order, `real_parent` first, and the claim is
`ORDINAL`. When the [order witness](../index.md#the-randstruct-check) finds the `EXACT`
`task_struct` pins out of declaration order, as `CONFIG_RANDSTRUCT` would leave them, every
`ORDINAL` claim is withheld, this one included.

### When it declines

- A placed slot is not a self-pointer, or a child disagrees: *"task_struct.{real_parent,parent,group_leader}:
  declared around children/sibling at …; self-pointers in init_task at …; …"*, listing every
  failed check. No counted fallback follows.
- In the fallback, a self-pointer count other than three: *"task_struct.{real_parent,parent,group_leader}:
  expected 3 self hit(s) in init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.
- The population leg does not confirm a slot that leaves the ring on some task; it records no
  refusal, and the anchor claim stands on its own.

Every anchor refusal names the whole triple, so leg A claims the three members together or not at
all. The [order witness](../../reference/glossary.md#order-witness) then withholds the `ORDINAL`
claims and skips population and leg B, but keeps every `EXACT` pin
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).
The merge drops only a member that disagrees with another leg or does not fit the struct size
([`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144),
[`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)). See
[regimes](../../how-it-works/regimes.md) for when the layout leg runs and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
