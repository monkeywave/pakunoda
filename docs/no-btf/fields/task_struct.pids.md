---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `task_struct.pids`

`pids` is the array of PID links a task carried before 4.19, one per PID type, each holding a
pointer to the task's `struct pid`. Pakunoda pins the start of the array on those kernels.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) (v4.18; the member does not exist at v6.12) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32. The offsets step in pointer-sized words. |
| Kernel versions | before 4.19 (rule `until=(4, 19)`); from 4.19 the same fact pins [`task_struct.thread_pid`](task_struct.thread_pid.md) |
| Tier | ORDINAL |
| Emitted to the ISF | run metadata only: the claim is recorded in the run's layout result but is not written as a `task_struct` member of the profile |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=3`, `inner_words=2`) |

## What it is in the kernel

4.19 replaced the array with `thread_pid` and `pid_links`, so the last version that has it is
v4.18. There, each element is a
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70): an
`hlist_node` of two words (`next`, `pprev`) followed by the `pid` pointer. The array has one
element per PID type: PID, PGID and SID.

`init_task` fills all three with
[`INIT_PID_LINK`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/init_task.h#L49)
([`pids`](https://elixir.bootlin.com/linux/v4.18/source/init/init_task.c#L114)), which sets the
node to `NULL` and `pid` to
[`init_struct_pid`](https://elixir.bootlin.com/linux/v4.18/source/kernel/pid.c#L44). So
`init_task` holds three words equal to `&init_struct_pid`, each two words into its element.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "pids", "init_task", "symbol", ("init_struct_pid",),
until=(4, 19), expect=3, ordinal=("pids", None, None), inner_words=2)`; see the
[anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Check the version.** The rule applies only below 4.19.
2. **Count hits.** Every word of `init_task` equal to `&init_struct_pid` is a hit. Exactly
   three are required.
3. **Name the first.** In offset order the ordinal set is `("pids", None, None)`: only the
   first hit is named. The other two are `pids[1].pid` and `pids[2].pid` and claim nothing.
4. **Step back.** The first hit is `pids[0].pid`, two words into the array, so the claim is the
   hit offset minus two pointer widths. It is `ORDINAL` and carries no width.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{below 4.19?} -->|yes| B(read the init_task window)
    A -->|4.19 or later| T[thread_pid rule instead]
    A -->|unknown| X[refused]
    B --> C(look up &init_struct_pid, count equal words)
    C --> D{named, three hits?}
    D -->|yes| E(first hit minus two words)
    E --> F[pids, ORDINAL]
    D -->|no| X
```

Leg B does not claim this member: the accessor model names no `task_struct.pids`
([accessor members](../reference/accessor-members.md)).

## Details

The steps follow the chart. The mechanism every `symbol` rule shares is on the leg A page:
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and
[ordinal sets](../leg-a-anchors.md#ordinal-sets). This section covers what is specific to `pids`.

### Below 4.19 only

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)). The member is
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) in 4.18 and
[`pids`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1157) in 3.10. 4.19 replaced it with
[`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) and an array of bare `hlist_node`s,
which v6.12 still declares ([`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054),
[`pid_links`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1055)).

**The check.** The rule is
[`AnchorRule("task_struct", "pids", "init_task", "symbol", ("init_struct_pid",), until=(4, 19), expect=3, ordinal=("pids", None, None), inner_words=2)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L173-L183).
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90) keeps it only for a release below 4.19. From 4.19 it is not evaluated
and leaves no refusal; the [`thread_pid`](task_struct.thread_pid.md) rule, bounded `since=(4, 19)`,
applies instead. With no release both are refused, *"task_struct.pids: kernel version unknown"*
([`VERSION_UNKNOWN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L60), emitted at [`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).

**Why this value.** 4.19 is the release where the member changed; the bound is the kernel's own,
not a tuned value. Guessing across it could pin `pids` on a kernel that has no such member.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57) and
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Three words equal `&init_struct_pid`

**What is read.** Every word of the `init_task` [instance window](../../reference/glossary.md#instance-window),
compared with the kallsyms address of
[`init_struct_pid`](https://elixir.bootlin.com/linux/v4.18/source/kernel/pid.c#L44). No port lists an alias for it and the
leg derives none, so a table without the name ends in *"task_struct.pids: target(s)
init_struct_pid not in kallsyms"* before any word is counted
([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly 3. Any other count gives *"task_struct.pids:
expected 3 symbol hit(s) in init_task, found N (…)"* with the offsets, and nothing is claimed.

**Why this value.** `expect` 3 is `PIDTYPE_MAX` on these kernels: PID, PGID and SID
([`PIDTYPE_MAX`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L12)). The initialiser fills all three
elements ([`pids`](https://elixir.bootlin.com/linux/v4.18/source/init/init_task.c#L114)) with
[`INIT_PID_LINK`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/init_task.h#L49), whose `pid` is
`&init_struct_pid`, so exactly three words hold the address. The discriminator is address
equality. On 2.6.26 the node's `pprev` is
[`pprev`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L92) `= &init_struct_pid.tasks[type].first`,
a pointer into the struct: [`tasks`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/pid.h#L61) follows the
`count` word, so no `pprev` equals the struct's first byte and none is a hit. On 4.18 `pprev` is
NULL. The decoys every window shares are in the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Pinned by.** [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241) (the
count refusal, shown on `cred`) and [`test_ordinal_rules_name_exactly_expect_positions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L31).

### Stepping back two words

**What is read.** No memory: the three hits, sorted by offset.

**The check.** The ordinal tuple `("pids", None, None)` names the lowest hit and lets the other two
name nothing. [`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451) subtracts `inner_words` (2) pointer widths from the hit's
offset, and [`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468) leaves the width unknown because `inner_words` is set. The
claim is `ORDINAL`, with the evidence `init_task+0x… == &init_struct_pid`.

**Why this value.** `inner_words` 2 is the layout of a
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70): a two-word `hlist_node` (`next`, `pprev`)
and then the `pid` pointer. So `pids[0].pid` is two words into `pids`. The width is the array's
three elements, which the rule does not claim. The lowest hit is `pids[0]` only by declaration
order of the array, hence `ORDINAL`.

**Illustration.** ![The pre-4.19 pids array in init_task: three pid_link elements, each a two-word hlist_node then a pid pointer equal to init_struct_pid; the lowest hit minus two words is the pids claim](../../assets/diagrams/anchor-pids-links.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py), run as 3.10 on
x86_64). The hits are at +0xd0, +0xe8 and +0x100. The lowest minus 2 × 8 gives `pids` at +0xc0,
`ORDINAL`, width unknown; `thread_pid` is not claimed.

**Pinned by.** [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188).

### Order witness

**What is read.** No memory: the `EXACT` `task_struct` pins of the run.

**The check.** `pids` sits after `ptrace_entry` in
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34). When the
`EXACT` pins contradict that order, [`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim, `pids` included
([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)). The leg then skips
population and leg B ([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
Leg B does not claim `pids`.

**Why this value.** See the [order witness](../../reference/glossary.md#order-witness): the
assignment of the lowest hit assumes upstream order.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
(shown on `real_parent` and `parent`) and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(leg B skipped).

## Why the answer is unique

The rule asks for the full set the initialiser writes, three pointers to `init_struct_pid`,
and nothing more. Two hits or four are refusals. Declaration order then makes the lowest hit
`pids[0].pid`. Because the claim rests on that order, it is `ORDINAL`: when the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins out of declaration
order, the leg withholds it.

### When it declines

- No kernel version: *"task_struct.pids: kernel version unknown"*.
- kallsyms does not name `init_struct_pid`: *"task_struct.pids: target(s) init_struct_pid not in
  kallsyms"*.
- A hit count other than three: *"task_struct.pids: expected 3 symbol hit(s) in init_task,
  found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.

See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
