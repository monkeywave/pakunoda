---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/leg.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_leg.py
---

# `nsproxy.time_ns_for_children`

A pointer to the time namespace that the task's next children will start in. Pakunoda pins it
from 5.6 on as the second of the two words of `init_nsproxy` that hold the address of
`init_time_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_time_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 5.6 (rule `since=(5, 6)`); the kernel fills the member only with `CONFIG_TIME_NS` |
| Tier | ORDINAL, shared with [`nsproxy.time_ns`](nsproxy.time_ns.md) |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The member was added in 5.6 directly after `time_ns`
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39))
and still follows it at v6.12
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40)).
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets it, like
`time_ns`, to `&init_time_ns`
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48)),
under `CONFIG_TIME_NS`. It is the member `unshare(CLONE_NEWTIME)` writes:
`create_new_namespaces` stores the new namespace in
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L116) and
only copies `time_ns`. [`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
later moves `time_ns` over when the two differ. In `init_nsproxy` they never differ, so both words
read [`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

This member has no rule of its own. It is the second name in the ordinal pair of the `time_ns`
rule: `AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",),
since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. At release 5.6 or later, read `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB)
   as masked pointer-sized words.
2. Count the words equal to `&init_time_ns`; the rule needs exactly two.
3. Sort the two hits by offset. The higher one is `time_ns_for_children`, an `ORDINAL` claim one
   pointer wide, with the evidence `init_nsproxy+0x… == &init_time_ns`.
4. If the order witness fires, the leg withholds the claim with every other `ORDINAL` one.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{5.6 or later?} -->|yes| C("count init_nsproxy words equal to &init_time_ns")
    A -->|"before 5.6"| S[rule not run]
    A -->|unknown| X[declined]
    C -->|not in kallsyms| X
    C --> E{two hits?}
    E -->|yes| F("higher offset: time_ns_for_children, ORDINAL")
    E -->|other count| X
    F -->|order witness fires| X
```

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads this member.

## Details

This member has no rule of its own, so every step is the `time_ns` rule's. The gate, the count
and the witness are walked in full on [`nsproxy.time_ns`](nsproxy.time_ns.md#details); the shared
mechanism is on the leg A page ([`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), [`since` and `until`](../leg-a-anchors.md#version-bounds),
[ordinal sets](../leg-a-anchors.md#ordinal-sets), [decoys](../leg-a-anchors.md#decoys)). The
instance page is [`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md). This section covers
what is specific to the second name: it is the higher of two equal words.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The shared gate {#time-ns-children-gate}

**What is read.** The kernel version and the table's address for `init_time_ns`.

**The check.** The [`time_ns` rule](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230)
runs from release `(5, 6)`, is skipped silently below it, and is refused as
*"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"* without a release. A table
with no `init_time_ns` refuses *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns
not in kallsyms"*. Each refusal names both members, because they come from one rule
([`describe`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L104)).

**Why this value.** The member first appears at v5.6
([`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39));
details on the [`time_ns` page](nsproxy.time_ns.md#time-ns-release).

**Pinned by.** [`test_describe_names_the_set_for_ordinal_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L111)
(the braced rule name, shown on `cred`) and
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
(a 4.18 run that expects no refusal; it does not check that the pair is unclaimed). The bound
itself is pinned by the rule-table snapshot
[`test_anchor_rules_snapshot_in_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py#L980).

### The higher of two hits {#time-ns-children-pair}

**What is read.** The words of the `init_nsproxy`
[instance window](../../reference/glossary.md#instance-window) equal to `&init_time_ns`. The
initialiser writes [`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48)
`= &init_time_ns`, the same value as `time_ns` one line above.

**The check.** [`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
sorts the hits by offset, needs exactly two, and pairs them with
[`TIME_NS_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L149):
the second name goes to the higher hit, as an `ORDINAL` claim one pointer wide with the evidence
`init_nsproxy+0x… == &init_time_ns`.

**Why this value.** `struct nsproxy` declares
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40)
directly after `time_ns`, as it did at v5.6. In `init_nsproxy` the two never differ:
`create_new_namespaces` writes the new namespace into
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L116) of a
fresh `nsproxy`, never into the static one.

**The discriminator, and its limit.** Only position names this member. A layout that put
`time_ns_for_children` first would swap the two names without changing the count; the claim is
`ORDINAL` for that reason ([ordinal set](../../reference/glossary.md#ordinal-set)).

**Decoys.** The `time_ns` word is not a decoy but the other half of the set; a third equal word
from a following object refuses both ([decoys](../leg-a-anchors.md#decoys)).

**Worked example** (from the tests). The synthetic kernel puts the pair at +0x38 and +0x40 on
x86_64, so `time_ns_for_children` is `ORDINAL` at +0x40, 8 bytes. On the real v6.12 layout it
would be +0x38 (the figure).

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178).

### Order witness {#time-ns-children-witness}

**What is read.** No memory: the `EXACT` `task_struct` pins.

**The check.** When those pins contradict declaration order,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim, this one with `time_ns`, under
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*. The leg
then also skips population and leg B, but keeps every `EXACT` pin
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
The [order witness](../../reference/glossary.md#order-witness) tests `task_struct` only; the
[`time_ns` page](nsproxy.time_ns.md#time-ns-witness) explains why the pair is withheld even
though `struct nsproxy` is not randomised.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** [`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490).
The skips: [`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

`init_nsproxy` holds `&init_time_ns` in exactly two words, and nowhere else. The two cannot be told
apart by value; the rule tells them apart by position, giving the later word to the member declared
later. That holds on every release since 5.6, where `time_ns_for_children` directly follows
`time_ns`, but it is a declaration-order assumption. A build that shuffles `struct nsproxy` would
swap the two names without changing the count, so the claim stays `ORDINAL` and the
[order witness](../index.md#the-randstruct-check) can withhold it.

### When it declines

The member shares every refusal with `time_ns`, under the rule name
`nsproxy.{time_ns,time_ns_for_children}`:

- *"…: kernel version unknown"*: no release could be parsed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs; the usual outcome on a text-only
  kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"…: target(s) init_time_ns not in kallsyms"*: on a full table, a kernel without `CONFIG_TIME_NS`.
- *"…: expected 2 symbol hit(s) in init_nsproxy, found N (…)"*: the pair is refused together.
- *"…: withheld -- declaration order contradicted"*: the order witness fired.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
