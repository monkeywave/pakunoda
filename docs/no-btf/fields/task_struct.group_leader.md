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

`group_leader` points at the first thread of the task's thread group, the task whose PID is the
group's TGID. Pakunoda pins it together with [`real_parent`](task_struct.real_parent.md) and
[`parent`](task_struct.parent.md), and uses it to sharpen the [`pid`](task_struct.pid.md) rule.

## At a glance

| | |
|---|---|
| Kernel object | [`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042) in `struct task_struct` |
| Used when | no BTF; leg A anchors on `init_task`, confirmed over the task ring |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer wide |
| Kernel versions | every supported kernel (the rule has no `since` or `until`) |
| Tier | EXACT when the kthreadd hop or the ring confirms it; ORDINAL from the counted fallback alone |
| Emitted to the ISF | yes, typed as a pointer to `struct task_struct` |
| Pakunoda function | `recovery.layout.anchors._resolve_parent_triple`, then `recovery.layout.population._promote_anchors` |

## What it is in the kernel

`struct task_struct` declares `group_leader` right after the
[`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040) and [`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041)
list heads. The static initialiser of `init_task` sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to `&init_task`. At fork,
[`copy_process`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2118) makes a new process its own
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2445), and a new thread inherits
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2442) from the thread that created it. So on every task the
pointer names a task, and the leader's own pointer names itself.

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3,
ordinal=PARENT_TRIPLE)`, with `PARENT_TRIPLE = ("real_parent", "parent", "group_leader")`; see the
[anchor rules](../reference/anchor-rules.md) table. The long explanation is on
[Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members) and
[Leg A: population](../leg-a-population.md#promoting-the-anchors-parent-pointers).

1. **Place the slot.** Once the kthreadd hop has pinned `children` and `sibling`, declaration
   order puts `group_leader` two words past `sibling`.
2. **Check it in `init_task`.** The word there must equal `&init_task`.
3. **Check it in the children.** kthreadd's task, and PID 1 (the task `init_task.tasks.next`
   names, once `tasks` is pinned), must each read *itself* in that slot.
4. **Claim.** The slot is pinned `EXACT`, with one witness per instance checked. Any other
   self-pointer in `init_task` is named in the evidence as excluded.
5. **Fallback.** When `children` or `sibling` is not pinned (for example, the address of
   kthreadd's task is unknown), the rule is counted instead: exactly three words of `init_task` must equal
   `&init_task`, and the highest is `group_leader`, `ORDINAL`.
6. **Promote.** The population leg follows the slot on every ring task. When it names a ring task
   every time and is idempotent (the leader's leader is the leader), it re-emits the claim as
   `EXACT` with source `anchor+population`. The [merge](../index.md#the-merge-rule) takes the
   stronger tier, so a counted `ORDINAL` claim becomes `EXACT`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H{hop placed slots?} -->|yes| P("slot = sibling + 2 words")
    P --> S("self in init_task, kthreadd, PID 1")
    H -->|no| C("count: exactly 3 self-pointers")
    S -->|EXACT| R{ring agrees?}
    C -->|ORDINAL, highest| R
    R -->|yes| M["anchor+population, EXACT"]
    R -->|no| K["anchor claim stands"]
    S -->|a check fails| X[declined]
    C -->|not 3| X
```

Leg B can claim `group_leader` too on x86_64 and aarch64; the accessor model names it in 3
functions on each ([accessor members](../reference/accessor-members.md)). An agreeing leg B
claim joins the sources and never changes the tier; a disagreeing one drops the member.

## Details

The four subsections follow the chart. The triple's mechanism is shared by all three members and
explained once on [Leg A: `self` rules](../leg-a-anchors.md#kind-self), with the hop that places it
on [Leg A: the kthreadd hop](../leg-a-anchors.md#kind-deref-hop) and the ring promotion on
[Leg A: population](../leg-a-population.md#promote-parents). This section covers what is specific
to `group_leader`: it is the one member of the triple that the children tell apart, so it is the
one that reaches `EXACT`.

### Placing the slot after `sibling` {#leader-slot}

**What is read.** The `children` and `sibling` offsets the hop pinned. `struct task_struct`
declares [`children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1040),
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041) and then
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042). The
order is the same on 2.6.26
([`sibling`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1114),
[`group_leader`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1115)).

**The check.** [`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)
puts `group_leader` at `sibling` + 2 pointers. Without both `children` and `sibling` it places
nothing, and the [counted fallback](#counted-fallback) runs instead.

**Why this value.** `sibling` is a [`list_head`](../../reference/glossary.md#list-head), two
pointers wide, and `group_leader` is declared directly after it. No constant is tuned.

![init_task's words around children and sibling: the two parent slots before children, the leader slot two words after sibling, kthreadd's confirming reads, and a stray self-pointer excluded](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (illustrative, x86_64). The hop pins `children` at +0x5b0 and `sibling` at
+0x5c0, so the leader slot is +0x5d0.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351).

### Confirming it in `init_task`, kthreadd and PID 1

**What is read.** The word at the slot in `init_task`, in kthreadd's task, and in PID 1's task,
which is the task `init_task.tasks.next` names once `tasks` is pinned
([`_child_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L642)).
The two children live in slab, so on x86_64 and aarch64 these reads need [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads).
On x86_32, Tier A also reads a child that lies inside the image window
([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)).

**The check.** [`_triple_failures`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L654):
the slot must be a [self-pointer](../../reference/glossary.md#self-pointer) in `init_task`, and each
child must read its own base there. This is the discriminator: in the two parent slots each child
reads `&init_task`, in the leader slot it reads itself. Any failure refuses the whole triple, with
every failure named (for example *"\*kthreadd_task+0x5d0 != itself"*), and the counted fallback
does not run, because the refusal settles the rule
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)).
On a pass the claim is `EXACT`, one pointer wide, with one witness per task checked, 2 or 3
([`_triple_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709)).

**Why this value.** Kernel facts. `init_task` sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to itself.
[`rest_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L701) creates PID 1 and kthreadd
as new processes, not threads, and a new process leads its own group
([`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2445)).

**Decoys.** A self-pointer elsewhere in `init_task`, such as arm64's saved `current` in the thread
context, also reads itself in each child. It is not counted: the slot is fixed by position, and the
stray is named in the evidence as *"self-pointers not adjacent to children/sibling, excluded:
…"* ([`_excluded_self_pointers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L725);
[decoys](../leg-a-anchors.md#decoys)).

**Illustration.** The [hop figure](#leader-slot) above shows the child reads and
the excluded stray.

**Worked example** (illustrative). kthreadd's task is at `0xffff888003a10000`; the word at its
+0x5d0 reads `0xffff888003a10000`, and PID 1's does the same with its own base. The evidence is
`init_task+0x5d0 == &init_task, sibling+0x10; *kthreadd_task+0x5d0 == *kthreadd_task; pid1+0x5d0 == pid1`.
With only Tier A and a named `kthreadd_task`, the reads in kthreadd's task fail on x86_64 and
aarch64, and the triple is refused, not counted.

**Pinned by.** [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499)
and [`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520).

### The counted fallback {#counted-fallback}

**What is read.** Every word of the `init_task` window equal to `init_task`'s own address
([`_self_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L358)).

**The check.** It runs only when the hop did not place `children` and `sibling`: the address of
kthreadd's task can be neither read from `kthreadd_task` nor derived, or not exactly one word of
`init_task` reaches a self-list in it. Those refusals name the list members, not the triple, so the rule is still open. The rule is
[`AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L187):
exactly three self-pointers, named by ascending offset after
[`PARENT_TRIPLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L139).
`group_leader` takes the highest, `ORDINAL` like the other two
([ordinal sets](../leg-a-anchors.md#ordinal-sets)).

**Why this value.** Three is the count the initialiser writes: `real_parent`, `parent` and
`group_leader` all read `&init_task`, on v6.12 as on 2.6.26
([`group_leader`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L149)). Without the children nothing separates the three, so only
declaration order names them. A fourth self-pointer, arm64's saved `current`, makes the count 4
and the rule refuses.

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). Self-pointers at +0x5a0, +0x5a8 and +0x5d0: `group_leader` is
`ORDINAL` at +0x5d0. With a fourth at +0x1a48 the refusal reads *"task_struct.{real_parent,parent,group_leader}:
expected 3 self hit(s) in init_task, found 4 (…)"*.

**Pinned by.** [`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### Promotion over the ring

**What is read.** The word at the claimed offset on every sampled ring task
([ring walk](../leg-a-population.md#ring-walk)).

**The check.** [`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)
re-emits `group_leader` as `EXACT`, source `anchor+population`, when on every task, with no
tolerance, it names a sampled task whose own `group_leader` names itself
([`_leader_idempotent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L915)).
The [merge](../index.md#the-merge-rule) keeps the stronger tier
([`merge.py#L118-L123`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L118-L123)),
so a counted `ORDINAL` claim ends `EXACT`. If one task fails, nothing is re-emitted and no refusal
is recorded.

**Why this value.** None is tuned: a thread group has one leader, and the leader leads itself.
Only group leaders are linked on the `tasks` ring
([`list_add_tail_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572), under
`thread_group_leader(p)`), so on a healthy ring every sampled task names itself.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). 40 sampled tasks, each reading its own base at +0x5d0. The claim is re-emitted with 40 witnesses and evidence *"group_leader: on the
ring and idempotent on all 40 tasks"*.

**Pinned by.** [`test_promotes_group_leader_to_exact_and_parents_to_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L306),
and for the stronger tier winning in the merge,
[`test_stronger_tier_wins_regardless_of_which_leg_holds_it`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L198)
(shown on `pid`).

## Why the answer is unique

The slot is not chosen among candidates; declaration order fixes it next to `sibling`, which the
hop pinned uniquely. Two or three instances then have to agree: `init_task` reads
`&init_task` there, and kthreadd and PID 1 (once `tasks` is pinned) read their own addresses. Only a pointer to the
task itself passes that test in each child. On arm64 the saved `current` in the thread context
also reads `&init_task` in `init_task` and itself in every child; it sits away from
`sibling` and is excluded by position, never counted. In the fallback, the count of exactly
three self-pointers and the declaration order of the triple make the assignment; that is why it
is only `ORDINAL` until the ring confirms it.

### When it declines

- A placed slot is not a self-pointer, or a child disagrees: *"task_struct.{real_parent,parent,group_leader}:
  declared around children/sibling at …; self-pointers in init_task at …; …"*, listing every
  failed check (for example *"\*kthreadd_task+… != itself"* for the leader slot). No counted fallback follows.
- In the fallback, a self-pointer count other than three: *"task_struct.{real_parent,parent,group_leader}:
  expected 3 self hit(s) in init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.
- The population leg does not promote a slot that leaves the ring or is not idempotent on some
  task; it records no refusal, and the anchor claim stands at its own tier.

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
