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

`ptrace_entry` is a traced task's node in its tracer's [`task_struct.ptraced`](task_struct.ptraced.md) list. Volatility 3's `linux.ptrace.Ptrace` reads it ([`get_ptrace_tracee_tids`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L628)). Pakunoda places it by declaration order after
`sibling`, together with `ptraced`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051), a [`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) |
| Used when | no BTF; leg A anchors on `init_task`, after `children` and `sibling` are pinned |
| Architectures | x86_64, aarch64 and x86_32. Offsets step in pointer-sized words; the claim is two words wide. |
| Kernel versions | the rule has no `since` or `until`; the layout it assumes holds from 2.6.27, and on 2.6.26 the pair is refused (see [Two self-lists](#two-self-lists)) |
| Tier | ORDINAL |
| Emitted to the ISF | yes, typed as a `list_head` |
| Pakunoda function | `recovery.layout.anchors._resolve_ptrace_pair` (rule kind `deref_hop`) |

## What it is in the kernel

`struct task_struct` declares, in this order,
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041),
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051).
The lines between `group_leader` and `ptraced` are comments, so the fields are adjacent:
`group_leader` sits two words after `sibling`, `ptraced` three and `ptrace_entry` five.

The static initialiser of `init_task` makes both lists self-pointing with
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
([`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114),
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115)) and sets
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`. Attaching a tracer links the tracee in with
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L73). Nobody traces
the idle task, so both lists in `init_task` stay self-pointing.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "ptrace_entry", "init_task", "deref_hop", ("kthreadd_task",))`.
`_resolve_ptrace_pair` runs only after `_resolve_children` pinned
[`sibling`](task_struct.sibling.md); see the [anchor rules](../reference/anchor-rules.md) table
and [Leg A: static anchors](../leg-a-anchors.md#resolving-the-list-members).

1. **Start from `sibling`.** Take the offset the kthreadd hop pinned.
2. **Check the leader slot.** The word at `sibling` + 2 words must equal `&init_task`, as
   `group_leader` does.
3. **Check the lists.** The list heads at `sibling` + 3 words and `sibling` + 5 words must both
   be self-pointing.
4. **Claim.** `ptraced` is `sibling` + 3 words and `ptrace_entry` `sibling` + 5 words, each
   two words wide and `ORDINAL`.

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

Leg B can claim `ptrace_entry` too on x86_64 and aarch64; the accessor model names it in 5 aarch64 and 4 x86_64
functions ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `ORDINAL` tier with both sources if they agree
and drops the member if they disagree.

## Details

The steps follow the chart. `ptraced` and `ptrace_entry` are one placement, made by
[`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523) right after the kthreadd hop pinned
[`sibling`](task_struct.sibling.md#details); if the hop fails, the pair is never tried and the
refusal for `children` and `sibling` covers it. The shared mechanism is on the leg A page:
[`deref_hop` rules](../leg-a-anchors.md#kind-deref-hop) and
[ordinal sets](../leg-a-anchors.md#ordinal-sets). This section covers what is specific to
`ptrace_entry`.

### The leader slot

**What is read.** The word two pointers after `sibling` in `init_task`. In v6.12 that is
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
which the initialiser sets to `&init_task`
([`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120)).

**The check.** The word must equal `init_task`'s own base. Otherwise the pair is refused with
[`LEADER_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L71), *"task_struct.{ptraced,ptrace_entry}: init_task+0x… is not a
self-pointer"*.

**Why this value.** The offset is declaration order, not a tuned number: `sibling` is one
[`list_head`](../../reference/glossary.md#list-head) (two pointers), and `group_leader` follows
it. A [self-pointer](../../reference/glossary.md#self-pointer) there confirms that the slots after
`sibling` are laid out as upstream declares them before any list is claimed.

**Pinned by.** [`test_ptrace_pair_refuses_when_group_leader_does_not_follow_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L388).

### Two self-lists

**What is read.** The two heads at `sibling` + 3 and + 5 pointers:
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051). The lines between `group_leader` and
`ptraced` are a comment, so the pair follows the leader directly. `ptrace_entry` is declared at
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051) and initialised
[self-pointing](../../reference/glossary.md#detached-list-head) at
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115).

**The check.** Both heads must point at themselves with both words
([`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129)). Then `ptraced` is `sibling` + 3 pointers and `ptrace_entry`
`sibling` + 5, each two pointers wide and `ORDINAL`, with the evidence *"self-lists at
sibling+0x18 and sibling+0x28 after group_leader"* on a 64-bit port. Either head not
self-pointing gives [`PTRACE_LISTS_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L74), *"task_struct.{ptraced,ptrace_entry}:
init_task+0x…/+0x… are not self-lists"*, and both members are dropped.

**Why this value.** Nobody traces the idle task and it traces nobody; a tracee is linked in only by
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/ptrace.c#L73). So in `init_task` both heads stay empty and
point at themselves. The test confirms the layout; it does not tell the two heads apart. `ptraced`, two pointers lower, is read the same way.
The claim is therefore `ORDINAL` (an [ordinal set](../../reference/glossary.md#ordinal-set)): only
declaration order names the lower head `ptraced`.

The layout is older than v6.12: 2.6.27 declares the pair right after `group_leader`
([`ptrace_entry`](https://elixir.bootlin.com/linux/v2.6.27/source/include/linux/sched.h#L1118)), as 2.6.28 does
([`ptrace_entry`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1166)). 2.6.26 does not. It names
the two lists [`ptrace_children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1082) and
[`ptrace_list`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1083) and declares them after `tasks`,
while `group_leader` is followed by
[`pids`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1118). There `sibling` + 3 pointers is
`pids[0].node.next`, which the initialiser leaves NULL, so the rule as written refuses the pair
with *"… are not self-lists"*. This is read from the source; no tracked test runs it.

**Illustration.** ![init_task's words from +0x5a0: sibling at +0x5c0, group_leader two words after it, and ptraced and ptrace_entry as the self-lists after that](../../assets/diagrams/anchor-children-hop.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)). On x86_64
`sibling` is +0x88. `init_task+0x98` holds `&init_task`; +0xa0 and +0xb0 point at themselves. So
`ptraced` is +0xa0 and `ptrace_entry` +0xb0, each 16 bytes, `ORDINAL`; `ptrace_entry` is +0xb0.

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111) (both `ORDINAL`) and
[`test_ptrace_pair_refuses_when_the_lists_after_group_leader_are_not_self_lists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L728).

### Order witness and merge

**What is read.** No memory: the `EXACT` `task_struct` pins of the run.

**The check.** When [`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
finds the `EXACT` pins out of declaration order, [`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim, this one included, and names them with
[`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86),
*"task_struct.{…}: withheld -- declaration order contradicted"*. The leg then skips population and
leg B ([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)). Otherwise leg B's claim, if any,
is [merged](../leg-b-code-offsets.md#merge-with-leg-a): agreement keeps one claim with both
sources, disagreement drops both.

**Why this value.** The placement assumes upstream order, so the
[order witness](../../reference/glossary.md#order-witness) is the check that the assumption holds
on this build.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
(shown on `real_parent` and `parent`) and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(leg B skipped).

## Why the answer is unique

No candidates are counted. The offset is the one declaration order puts at `sibling` +
five words, and the resolver only checks that the words there look as the initialiser left
them. Because the placement rests on declaration order, the claim is `ORDINAL`: when the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins out of order, as
`CONFIG_RANDSTRUCT` would leave them, the leg withholds it.

### When it declines

- The kthreadd hop failed, so `sibling` is not pinned: the refusal for `children` and
  `sibling` covers this pair too (*"…: kthreadd_task unreadable or not in kallsyms"* or
  *"task_struct.{children,sibling}: expected 1 word == *kthreadd_task + a self-list offset, …"*).
- The leader slot is wrong: *"task_struct.{ptraced,ptrace_entry}: init_task+… is not a
  self-pointer"*.
- Either list is not self-pointing: *"task_struct.{ptraced,ptrace_entry}: init_task+…/+… are
  not self-lists"*.

Every anchor refusal drops both members together.
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
