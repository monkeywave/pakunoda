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

The pointer `cred` refers to the effective credentials a task uses when it acts. The plugin
`linux.pslist.PsList` reads the UID, GID, EUID and EGID from this object (see
[`vol3_contract.py#L1399-L1404`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1399-L1404)).
Pakunoda uses one rule to locate `cred` and [`task_struct.real_cred`](task_struct.real_cred.md).

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) |
| Used when | Without BTF, leg A uses `init_task` as the anchor. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases with `struct cred`. The rule has no `since` or `until` limit. It reports a missing target on kernels without `init_cred`. |
| Tier | ORDINAL. The second name in `CRED_PAIR = ("real_cred", "cred")` is `cred`. |
| Emitted to the ISF | Yes, as a pointer to `struct cred`. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`, `expect=2`, `ordinal=CRED_PAIR`) |

## What it is in the kernel

A few lines before `comm`, `struct task_struct` declares
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111)
followed by [`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114).
The static initialiser of `init_task` points both
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) to
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). Since the idle
task never changes its credentials, both words still contain `&init_cred` at capture.

![The words of init_task: pointer-sized slots, some equal to the address of a named static](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is
`AnchorRule("task_struct", "cred", "init_task", "symbol", ("init_cred",), expect=2, ordinal=CRED_PAIR)`.
See the [anchor rules](../reference/anchor-rules.md) table and
[Leg A: static anchors](../leg-a-anchors.md).

1. **Resolve the target.** Look up `init_cred` in kallsyms. With a text-only table
   (`CONFIG_KALLSYMS_ALL=n`), the layout leg first tries to derive this address from `init_task`
   (rule C in `derived.py`). If it succeeds, the evidence marks the name with `(derived)`.
2. **Count hits.** Exactly two words in the `init_task` window must contain `&init_cred`.
3. **Assign in order.** Sort the matches by offset. Assign the lower offset to `real_cred` and
   the higher one to `cred`. Each `ORDINAL` claim spans one pointer.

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

Rule C looks for two adjacent, equal pointers before `comm`. Their target must lie in the kernel
image outside the `init_task` window. Its first word must be readable and must not be a kernel
address, as expected for the counter `cred.usage`. When rule C supplies the address, the anchor
count checks the consistency of this result. It provides no independent evidence for the
derivation.

On x86_64 and aarch64, leg B can also supply the offset of `cred`. The accessor model lists 11
functions on each architecture (see [accessor members](../reference/accessor-members.md)). If
the offsets agree, the [merge](../index.md#the-merge-rule) records both sources and retains tier
`ORDINAL`. If they differ, it drops both claims for this member.

## Details

See [Leg A: `symbol` rules](../leg-a-anchors.md#kind-symbol) for the address comparison and
[Leg A: ordinal sets](../leg-a-anchors.md#ordinal-sets) for the assignment of names to a pair.
The [`init_cred`](../../no-kallsyms/symbols/init_cred.md#details) page explains how the solver
derives the target with a text-only table. Here we examine why the two pointer values cannot
distinguish `cred` from `real_cred` and how the declaration order determines the offset.

### Resolving `&init_cred` {#cred-target}

**What is read.** Kallsyms supplies the address of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). If a text-only
table ([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) omits this name, rule C can
derive the address from `init_task`
([`derive_init_cred`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L265)).
In the evidence,
[`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
appends `(derived)` to the name.

**The check.** The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
looks up the addresses of the target names, including any aliases that the architecture supplies
through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
If the set is empty, the solver reports *"task_struct.{real_cred,cred}: target(s) init_cred not
in kallsyms"* before counting matches.

**Why this value.** The kernel introduced `struct cred` and `init_cred` in v2.6.29 (see
[`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L114)). Earlier
kernels stored the IDs directly in `task_struct` (see
[`uid`](https://elixir.bootlin.com/linux/v2.6.28/source/include/linux/sched.h#L1189) in
v2.6.28). They have no `init_cred` target. If rule C finds no candidate pair,
[`_cred_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L256)
adds the hint *"pre-cred kernel (< 2.6.29)?"*.

**Illustration.** ![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). With a text-only table, rule C finds equal pointers at
`+0x7d0` and `+0x7d8`. Both refer to `0xffffffff82a5d260`. The anchor rule uses this address as
its target. The evidence for `cred` reads `init_task+0x7d8 == &init_cred (derived)`.

**Pinned by.** [`test_init_cred_is_the_counter_pair`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L295)
and [`test_pre_cred_kernel_has_no_pair_and_says_so`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L347).

### Two hits, named in declaration order

**What is read.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
compares each masked, pointer-sized word in the `init_task` window with `&init_cred`. The kernel
declares
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) before
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) in
`struct task_struct`. It introduced the two members in this order in v2.6.29 (see
[`real_cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1241) and
[`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1243)).

**The check.** For
[`AnchorRule("task_struct", "cred", "init_task", "symbol", ("init_cred",), expect=2, ordinal=CRED_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L184-L186),
the function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
sorts the matches by offset and requires exactly two. Following
[`CRED_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L142),
it assigns the lower offset to `real_cred` and the higher one to `cred`. Each `ORDINAL` claim
spans one pointer. For any other count, the solver refuses both members and lists the candidate
offsets (see [counting](../leg-a-anchors.md#counting)).

**Why this value.** The initialiser writes `&init_cred` to two members,
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). In the reference
layout, the preceding member
[`ptracer_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1108)
receives no explicit initial value. It remains zero and cannot produce a third match.

**The discriminator, and its limit.** The count identifies the pair. Since the idle task retains
its credentials, the two words hold identical pointers. Only the declaration order distinguishes
`real_cred` from `cred`. A build with
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct) can reverse the order. The next
step checks for evidence of reordering.

**Decoys.** With a text-only table, the window can extend to the 16 KiB limit and include the
next static object. If a word in that object also points to `init_cred`, the count increases to
three and the solver rejects the pair (see [decoys](../leg-a-anchors.md#decoys)).

If rule C supplied the target, it already required an adjacent pair before `comm`. The count can
confirm this result, but the two checks use the same pointers.

**Illustration.** The [words figure](#cred-target) shows which words in `init_task` match symbol
addresses.

**Worked example** (illustrative). With matches at `+0x7d0` and `+0x7d8`, the solver assigns
`+0x7d0` to `real_cred` and `+0x7d8` to `cred`. Both claims have tier `ORDINAL`. A third match
at `+0x1f0` gives the refusal *"task_struct.{real_cred,cred}: expected 2 symbol hit(s) in
init_task, found 3 (+0x1f0, +0x7d0, +0x7d8)"*.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241).

### Order witness and merge

**What is read.** The solver uses the offset of `cred` and the `EXACT` offsets of the listed
`task_struct` members. It reads no further bytes.

**The check.** If the `EXACT` offsets contradict the declaration order, the
[order witness](../../reference/glossary.md#order-witness) withholds all `ORDINAL` claims,
including `cred` (see [the RANDSTRUCT check](../index.md#the-randstruct-check)). The solver also
skips the population stage and leg B
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

If the order check passes, leg B can supply a second offset. Agreement combines the two sources
and leaves the tier unchanged
([`merge.py#L214-L222`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L214-L222)).
If the offsets differ, the merge drops the member (see
[merge with leg A](../leg-b-code-offsets.md#merge-with-leg-a)). When checking credential IDs,
the population stage uses the anchor offset of `cred` if available (see
[`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729)
and [cred ids](../leg-a-population.md#pin-cred-ids)).

**Why this value.** A violation of the declaration order invalidates the assumption behind all
ordinal assignments. The solver therefore withholds them together.

**Illustration.** ![Four members meeting leg B in the merge: an agreeing code claim joins the sources without raising the tier, a code-only member stays CODE, and a disagreement drops both claims](../../assets/diagrams/accessor-merge-outcomes.svg)

**Worked example** (illustrative). Leg B finds two kernel functions that access `cred` at
`+0x7d8`. This agrees with the anchor. The merged claim retains tier `ORDINAL` and records
`anchor+code` as its source.

**Pinned by.** The test
[`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
shows how the solver withholds an `ORDINAL` claim for `cred`. The tests
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
cover the skipped stages. For an `ORDINAL` claim for `fs`,
[`test_a_code_claim_never_promotes_an_ordinal_claim`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L132)
checks that agreement leaves the tier unchanged. In
[`test_pins_every_population_member_on_each_architecture`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L284),
the population stage receives the anchored offset of `cred`.

## Why the answer is unique

The solver requires exactly two pointers to `init_cred` in the `init_task` window. Only their
order distinguishes the members. The kernel declares `real_cred` before `cred`, and both claims
have tier `ORDINAL` because the solver assumes that the build preserves this order.

If the [order witness](../index.md#the-randstruct-check) finds that the `EXACT` offsets of the
listed `task_struct` members contradict their declaration order, as can occur with
`CONFIG_RANDSTRUCT`, the solver withholds both claims.

### When it declines

- *"task_struct.{real_cred,cred}: target(s) init_cred not in kallsyms"* Kallsyms lacks
  `init_cred` and rule C could not derive it. Kernels such as v2.6.26 predate `init_cred`. If
  the derivation finds no candidate pair, it adds the hint *"pre-cred kernel (< 2.6.29)?"*.
- *"task_struct.{real_cred,cred}: expected 2 symbol hit(s) in init_task, found … (…)"* The
  number of matches differs from two.
- *"init_task: not in kallsyms"* The solver has no address for `init_task`.

The anchor rule accepts or refuses both members together. The merge then considers each member
separately. A disagreement between sources or a member that extends beyond the known structure
size affects only that member (see
[`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)
and
[`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).

See [regimes](../../how-it-works/regimes.md) for the conditions under which the layout leg runs.
The [`init_cred`](../../no-kallsyms/symbols/init_cred.md) page explains the derivation, and the
list of [recovered fields](index.md) covers the other members.

## Source and tests

- [`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
