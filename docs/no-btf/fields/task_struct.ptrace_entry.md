---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
---

# `task_struct.ptrace_entry`

The node `ptrace_entry` links a traced task into its tracer's
[`task_struct.ptraced`](task_struct.ptraced.md) list. The Volatility 3 plugin
`linux.ptrace.Ptrace` reads `ptrace_entry` (see
[`get_ptrace_tracee_tids`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L628)).
Pakunoda uses the declaration order after `sibling` to locate both members.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | Without BTF, leg A uses `init_task` once it has located `children` and `sibling`. |
| Architectures | The list head occupies two pointers, i.e. 16 bytes on x86_64 and aarch64 and 8 bytes on x86_32. |
| Kernel versions | The rule has no `since` or `until` limit. It assumes the layout introduced in v2.6.27. On v2.6.26, we expect the solver to refuse both members (see [Two self-lists](#two-self-lists)). |
| Tier | ORDINAL |
| Emitted to the ISF | Yes, as a `list_head`. |
| Pakunoda function | `recovery.layout.anchors._resolve_ptrace_pair` (rule kind `deref_hop`) |

## What it is in the kernel

In `struct task_struct`, the kernel declares
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041),
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051) in
this order. Only comments separate `group_leader` and `ptraced`. Measured from the start of
`sibling`, the offsets are two pointer-sized words for `group_leader`, three for `ptraced` and
five for `ptrace_entry`.

The static initialiser of `init_task` uses
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23) for
both [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115). Each head
points to itself. The initialiser also sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`.

When a tracer attaches to a task,
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L73) links the task
into the tracer's list. The idle task neither traces another task nor has a tracer. Both list
heads therefore retain their initial values.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is
`AnchorRule("task_struct", "ptrace_entry", "init_task", "deref_hop", ("kthreadd_task",))`. The
solver calls `_resolve_ptrace_pair` only after `_resolve_children` has located
[`sibling`](task_struct.sibling.md). See the [anchor rules](../reference/anchor-rules.md) table
and [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Start at `sibling`.** Use the offset from the kthreadd hop. Measure all distances from this
   offset in pointer-sized words.
2. **Check `group_leader`.** At `sibling` plus two words, verify that the pointer equals
   `&init_task`.
3. **Check both lists.** At distances of three and five words, each list head must point to
   itself.
4. **Record the offsets.** Assign the first head to `ptraced` and the second to `ptrace_entry`.
   Each `ORDINAL` claim spans two pointers.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(sibling from the hop) --> B{leader slot ok?}
    B -->|yes| C{two self-lists?}
    C -->|yes| D[ptrace_entry at sibling+5w, ORDINAL]
    D --> E(order witness and merge)
    B -->|no| X[refused]
    C -->|no| X
```

Leg B can also locate `ptrace_entry`. The accessor model lists four x86_64 and five aarch64
functions (see [accessor members](../reference/accessor-members.md)). If the two legs agree, the
[merge](../index.md#the-merge-rule) retains tier `ORDINAL` and records both sources. Different
offsets cause the merge to drop this member.

## Details

The function
[`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)
places the two list heads immediately after the kthreadd hop identifies
[`sibling`](task_struct.sibling.md#details). If the hop fails, the refusal for `children` and
`sibling` also explains why the solver skips this pair. See
[`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop) and
[ordinal sets](../leg-a-anchors.md#ordinal-sets) for the general procedure. Here we examine the
position of `ptrace_entry` and the checks on the surrounding words.

### The leader slot

**What is read.** In `init_task`, the solver reads the word two pointer widths after the start
of `sibling`. In v6.12, this is
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042). The
initialiser sets it to `&init_task` (see
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120)).

**The check.** The word must contain the base address of `init_task`. Otherwise the solver
refuses both members. The diagnostic
[`LEADER_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L71)
reads *"task_struct.{ptraced,ptrace_entry}: init_task+0x… is not a self-pointer"*.

**Why this value.** The member `sibling` occupies one
[`list_head`](../../reference/glossary.md#list-head), i.e. two pointers. The declaration places
`group_leader` immediately after it. Before accepting either list, the solver checks for a
[self-pointer](../../reference/glossary.md#self-pointer) at this position.

**Pinned by.** [`test_ptrace_pair_refuses_when_group_leader_does_not_follow_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L388).

### Two self-lists

**What is read.** The solver examines
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051) at
distances of three and five pointer widths from the start of `sibling`. Only a comment separates
the pair from `group_leader`. The kernel declares
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051) as a
`list_head`. In `init_task`, the initialiser makes
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115)
[self-pointing](../../reference/glossary.md#detached-list-head).

**The check.** In each head, both words must contain the address of that head
([`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129)).
On a 64-bit architecture, a successful check gives the evidence *"self-lists at sibling+0x18 and
sibling+0x28 after group_leader"*. Each `ORDINAL` claim spans two pointers.

If either head fails the check, the solver rejects both members. The diagnostic
[`PTRACE_LISTS_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L74)
reads *"task_struct.{ptraced,ptrace_entry}: init_task+0x…/+0x… are not self-lists"*.

**Why this value.** The kernel links a tracee into a tracer's list with
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L73). Since the idle
task plays neither role, both lists in `init_task` remain empty.

The two heads lie two pointer widths apart and satisfy the same check. Their contents cannot
distinguish them. Only the declaration order assigns the lower offset to `ptraced` and the
higher one to `ptrace_entry`. Both claims therefore have tier `ORDINAL` (see
[ordinal set](../../reference/glossary.md#ordinal-set)).

The declaration in v2.6.27
([`ptrace_entry`](https://elixir.bootlin.com/linux/v2.6.27/source/include/linux/sched.h#L1118))
already places both lists immediately after `group_leader`, as does v2.6.28
([`ptrace_entry`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1166)).
In v2.6.26, the kernel calls these lists
[`ptrace_children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1082)
and [`ptrace_list`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1083)
and places them after `tasks`. In that version,
[`pids`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1118) follows
`group_leader`.

Three pointer widths from the start of `sibling`, the solver would read `pids[0].node.next`. The
initialiser leaves this pointer NULL, so we expect the refusal *"… are not self-lists"*. We
infer this result from the source. No test in the repository covers this case.

**Illustration.** ![init_task's words from +0x5a0: sibling at +0x5c0, group_leader two words after it, and ptraced and ptrace_entry as the self-lists after that](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (synthetic x86_64 kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
The node `sibling` starts at `+0x88`. At `init_task+0x98`, we find `&init_task`. Both list heads
at `+0xa0` and `+0xb0` point to themselves. The solver assigns `+0xa0` to `ptraced` and `+0xb0`
to `ptrace_entry`. Each member occupies 16 bytes and has tier `ORDINAL`.

**Pinned by.** The test
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
checks the `ORDINAL` tier for both members. For a failed list check, see
[`test_ptrace_pair_refuses_when_the_lists_after_group_leader_are_not_self_lists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L728).

### Order witness and merge

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** If
[`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
detects a contradiction,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds all `ORDINAL` claims, including `ptrace_entry`. The diagnostic
[`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)
lists the withheld members in *"task_struct.{…}: withheld -- declaration order contradicted"*.
The solver then skips the population stage and leg B
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).

If the order check passes, a claim from leg B can be
[merged](../leg-b-code-offsets.md#merge-with-leg-a) with the anchor claim. Agreement preserves
both sources. A disagreement removes both claims for the member.

**Why this value.** The placement assumes that this build preserves the declaration order. The
[order witness](../../reference/glossary.md#order-witness) checks the available `EXACT` offsets
for evidence of reordering.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** The test
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
shows the effect on `real_parent` and `parent`. For the effect on leg B, see
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

## Why the answer is unique

The declaration places `ptrace_entry` five pointer-sized words after the start of `sibling`.
This gives a single offset to check. The solver compares the words there with the values from
the initialiser, so it has no candidates to count.

The name depends on the declaration order. If the
[order witness](../index.md#the-randstruct-check) detects a violation among the listed `EXACT`
offsets, as can occur with `CONFIG_RANDSTRUCT`, the solver withholds this `ORDINAL` claim.

### When it declines

- Without `sibling`, the solver cannot place either member. The hop reports *"…: kthreadd_task
  unreadable or not in kallsyms"* or *"task_struct.{children,sibling}: expected 1 word ==
  \*kthreadd_task + a self-list offset, …"*.
- *"task_struct.{ptraced,ptrace_entry}: init_task+… is not a self-pointer"* The word at the
  expected offset of `group_leader` differs from `&init_task`.
- *"task_struct.{ptraced,ptrace_entry}: init_task+…/+… are not self-lists"* At least one list
  head fails the check.

The anchor rule accepts or refuses the pair together. See
[regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs. The
list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
