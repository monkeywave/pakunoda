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
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.cred`

`cred` points at the task's effective credentials, the ones the task acts with. `linux.pslist.PsList` reads it for the UID, GID, EUID and EGID columns ([`vol3_contract.py#L1399-L1404`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1399-L1404)). Pakunoda pins it together with [`task_struct.real_cred`](task_struct.real_cred.md) from one rule.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32. The rule compares pointer-sized words; the width follows the pointer size. |
| Kernel versions | every kernel with `struct cred` (the rule has no `since` or `until`); a kernel without `init_cred` refuses it |
| Tier | ORDINAL, the second name of the ordered pair `CRED_PAIR = ("real_cred", "cred")` |
| Emitted to the ISF | yes, typed as a pointer to `struct cred` |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=2`, `ordinal=CRED_PAIR`) |

## What it is in the kernel

`struct task_struct` declares
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and
then [`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114), a few
lines before `comm`. The static initialiser of `init_task` sets both,
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122), to
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). The idle task
never changes its credentials, so both words still read `&init_cred` in a memory image.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "cred", "init_task", "symbol", ("init_cred",),
expect=2, ordinal=CRED_PAIR)`; see the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Resolve the target.** The address of `init_cred` comes from kallsyms. On a text-only table
   (`CONFIG_KALLSYMS_ALL=n`) the layout leg derives it from `init_task` first (rule C in
   `derived.py`), and the evidence marks the name `(derived)`.
2. **Count hits.** Every word of `init_task` equal to `&init_cred` is a hit. Exactly two are
   required.
3. **Assign in order.** Sorted by offset, the lower hit is `real_cred` and the higher is
   `cred`. Each claim is one pointer wide and `ORDINAL`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{init_cred named?} -->|"kallsyms or derived"| C("match init_task words to &init_cred")
    C --> E{two hits?}
    E -->|yes| F["lower: real_cred, higher: cred, ORDINAL"]
    F --> W("order witness, merge")
    A -->|no| X[declined]
    E -->|no| X
```

The derivation looks for the same shape: adjacent equal in-image pointers below `comm` whose
pointee opens with a counter (`cred.usage`). When the target was derived, the anchor count
therefore confirms the derived address rather than measuring something independent of it.

Leg B can claim `cred` too on x86_64 and aarch64; the accessor model names it in 11 aarch64 and 11 x86_64
functions ([accessor members](../reference/accessor-members.md)). When both legs claim it, the
[merge](../index.md#the-merge-rule) keeps the `ORDINAL` tier with both sources if they agree
and drops the member if they disagree.

## Details

The three subsections follow the chart. The `symbol` kind is explained once on
[Leg A: `symbol` rules](../leg-a-anchors.md#kind-symbol) and the pair on
[Leg A: ordinal sets](../leg-a-anchors.md#ordinal-sets); the derivation of `init_cred` on a
text-only table is on the [`init_cred`](../../no-kallsyms/symbols/init_cred.md#details) page. This
section covers what is specific to `cred`: nothing in memory tells it from `real_cred`, so it is
named by declaration order and stays `ORDINAL`.

### Resolving `&init_cred` {#cred-target}

**What is read.** The address kallsyms gives
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44), or the one the
layout leg derived from `init_task` when a text-only table
([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) does not name it (rule C,
[`derive_init_cred`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L265)).
A derived name is marked `(derived)` in the evidence
([`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)).

**The check.** [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
turns the target names, widened by the architecture's aliases
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)),
into addresses. With none it refuses *"task_struct.{real_cred,cred}: target(s) init_cred not in
kallsyms"* before counting.

**Why this value.** `struct cred` and `init_cred` exist from 2.6.29
([`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L114)). Before it,
`task_struct` held the ids itself
([`uid`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1189) on 2.6.28),
so a pre-cred kernel has no target. When the derivation finds no candidate pair, its refusal adds
the hint *"pre-cred kernel (< 2.6.29)?"*
([`_cred_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L256)).

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). On a text-only table, rule C finds the pair at +0x7d0/+0x7d8
pointing at `0xffffffff82a5d260`; the anchor rule then matches that address, and the `cred`
claim's evidence reads `init_task+0x7d8 == &init_cred (derived)`.

**Pinned by.** [`test_init_cred_is_the_counter_pair`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L295)
and [`test_pre_cred_kernel_has_no_pair_and_says_so`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L347).

### Two hits, named in declaration order

**What is read.** Every pointer-sized word of the `init_task` window, masked, compared with
`&init_cred` ([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).
`struct task_struct` declares
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and then
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114); 2.6.29
introduced both in the same order
([`real_cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1241),
[`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1243)).

**The check.** The rule is
[`AnchorRule("task_struct", "cred", "init_task", "symbol", ("init_cred",), expect=2, ordinal=CRED_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L184-L186).
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
sorts the hits by offset and requires exactly two. The lower is `real_cred`, the higher `cred`
([`CRED_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L142)),
each `ORDINAL` and one pointer wide. Any other count refuses both with the candidates listed
([counting](../leg-a-anchors.md#counting)).

**Why this value.** Two is the count the initialiser writes:
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) both read
`&init_cred`. The member declared just before them,
[`ptracer_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1108), is
not initialised and reads 0, so it is no third hit.

**The discriminator, and its limit.** The count separates the pair from every other word. Nothing
separates `real_cred` from `cred`: the idle task never changes its credentials, so both words hold
the same pointer. Only declaration order names them, and a
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct) build could swap them; that is what
the next step guards against.

**Decoys.** A word of the next object that also points at `init_cred`, inside a window a text-only
table can leave at the 16 KiB cap, makes the count 3 and refuses both
([decoys](../leg-a-anchors.md#decoys)). When the target was derived, rule C looked for the same
adjacent pair below `comm`, so this count confirms the derivation rather than testing it
independently.

**Illustration.** The [words figure](#cred-target) above shows symbol hits in `init_task`.

**Worked example** (illustrative). Hits at +0x7d0 and +0x7d8: `real_cred` is `ORDINAL` at +0x7d0,
`cred` at +0x7d8. A stray third hit at +0x1f0 gives *"task_struct.{real_cred,cred}: expected 2
symbol hit(s) in init_task, found 3 (+0x1f0, +0x7d0, +0x7d8)"*.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241).

### Order witness and merge

**What is read.** Nothing new: the claim's offset and the `EXACT` pins of `task_struct`.

**The check.** When the `EXACT` pins of `task_struct` are out of declaration order, the
[order witness](../../reference/glossary.md#order-witness) withholds the `ORDINAL` claims, this one
included ([the RANDSTRUCT check](../index.md#the-randstruct-check)). It also skips population and
leg B ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).
An agreeing leg B claim joins the
sources but never promotes the tier
([`merge.py#L214-L222`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L214-L222));
a disagreeing one drops the member ([merge with leg A](../leg-b-code-offsets.md#merge-with-leg-a)).
Without a contradiction, the population leg reads each task's credentials through this slot
([`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729);
[cred ids](../leg-a-population.md#pin-cred-ids)).

**Why this value.** No constant: the rule is all-or-nothing by design.

**Illustration.** ![Four members meeting leg B in the merge: an agreeing code claim joins the sources without raising the tier, a code-only member stays CODE, and a disagreement drops both claims](../../assets/diagrams/accessor-merge-outcomes.svg)

**Worked example** (illustrative). Leg B reads `cred` at +0x7d8 in two functions and agrees: the
claim keeps tier `ORDINAL` with source `anchor+code`.

**Pinned by.** [`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
(an `ORDINAL` `cred` claim withheld);
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(the skipped stages);
[`test_a_code_claim_never_promotes_an_ordinal_claim`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L132)
(shown on an `ORDINAL` `fs` claim); and
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284)
(the population leg given the anchored `cred` slot).

## Why the answer is unique

`init_task` holds exactly two pointers to `init_cred`, and the rule demands exactly that set.
Which hit is which follows from declaration order alone: `real_cred` is declared before `cred`.
That assumption is why both claims are `ORDINAL`. When the
[order witness](../index.md#the-randstruct-check) finds the `EXACT` pins of `task_struct` out
of declaration order, as `CONFIG_RANDSTRUCT` would leave them, the leg withholds both.

### When it declines

- kallsyms does not name `init_cred` and the derivation failed: *"task_struct.{real_cred,cred}:
  target(s) init_cred not in kallsyms"*. A pre-cred kernel such as 2.6.26 has no `init_cred`
  at all. When the derivation finds no candidate pair there, it adds the hint
  *"pre-cred kernel (< 2.6.29)?"*.
- A hit count other than two: *"task_struct.{real_cred,cred}: expected 2 symbol hit(s) in
  init_task, found … (…)"*.
- `init_task` has no address: *"init_task: not in kallsyms"*.

The anchor refusal names both members, so leg A never claims `cred` without `real_cred`. The
merge drops only a member that disagrees with another leg or does not fit the struct size
([`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144),
[`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).
See [regimes](../../how-it-works/regimes.md) for when the layout leg runs, the
[`init_cred`](../../no-kallsyms/symbols/init_cred.md) page for the derivation, and the
[recovered fields](index.md) for the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
