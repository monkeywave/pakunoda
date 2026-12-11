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

# `cred.user_ns`

`user_ns` points at the user namespace the task's capabilities and keyrings are relative to. Pakunoda pins its offset from the one word of `init_cred` that holds the address of `init_user_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139) |
| Used when | no BTF; leg A anchors on `init_cred`, and the run's symbol table names `init_user_ns` (kallsyms or the `__ksymtab` carve) |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel whose `struct cred` has `user_ns`; the rule has no `since` or `until`, so an older cred is refused by its hit count (0), not by a version gate |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types` in the run metadata, but the emitter does not write it as a member of `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139) follows [`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) in
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60) to the address of the static
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37), the initial user namespace. The member is not in the
2.6.29 `struct cred`; it was added in 2.6.39
([`user_ns`](https://elixir.bootlin.com/linux/v2.6.39/source/include/linux/cred.h#L149)).

![init_task's words matched against named symbol addresses; init_cred is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("cred", "user_ns", "init_cred", "symbol", ("init_user_ns",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_cred` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP`, and takes every pointer-sized word, each masked by `arch.mask_pointer`.
   On a text-only table the `init_cred` address can come from the layout leg's derivation
   (see [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. `rule_targets` resolves `init_user_ns` to its addresses in the run's symbol table.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_cred+0x… == &init_user_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_cred window) --> B{init_user_ns?}
    B -->|named| C(count words equal to init_user_ns)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|not named| X[refused]
    D -->|0 or 2+| X
```

The same target anchors [`mm_struct.user_ns`](mm_struct.user_ns.md) in `init_mm`; the two rules scan different instances and do not interact. See the [`init_user_ns`](../../no-kallsyms/symbols/init_user_ns.md) page for the symbol itself.

[Leg B](../leg-b-code-offsets.md) can also claim `cred.user_ns` on x86_64 and aarch64: the accessor model names it in 4 aarch64 and 6 x86_64 functions ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (tier stays `EXACT`, both sources listed) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where the instance address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the shared
[decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `cred.user_ns`.

### Reading `init_cred` and naming `init_user_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_cred`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The base is the table's `init_cred`, else the one rule C derives from `init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
The member is [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139),
a `struct user_namespace *`. It is younger than `struct cred`: 2.6.38 reached the namespace through
`cred->user->user_ns`, and 2.6.39 added the cached pointer
([`user_ns`](https://elixir.bootlin.com/linux/v2.6.39/source/include/linux/cred.h#L149)). The
initialiser writes [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60)
`= &init_user_ns`, as it did in 3.0 ([`user_ns`](https://elixir.bootlin.com/linux/v3.0/source/kernel/cred.c#L57)).

**The check.** The rule is
[`AnchorRule("cred", "user_ns", "init_cred", "symbol", ("init_user_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L235):
target `init_user_ns`, `expect` 1, `inner_words` 0, no `since` or `until`. A kernel from 2.6.29 to
2.6.38 is therefore not skipped by a version gate: the rule runs, finds no word, and is refused by
its count. When the run's symbol table has no address for the target, the rule stops with
*"cred.user_ns: target(s) init_user_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
The leg derives no `init_user_ns`, but [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37)
is [`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84)ed, so on a
[text-only table](../../reference/glossary.md#kallsyms-all) the
[`__ksymtab` carve](../../no-kallsyms/index.md#ksymtab-carve) can name it. With rule C placing
`init_cred`, this rule can then pin `user_ns` on a text-only table, where its two `cred` neighbours
cannot.

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_without_derived_the_missing_name_stays_a_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L837)
(no `init_user_ns`, the unnamed refusal) and
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(no `init_cred`, no `cred` claim).

### One word equals `&init_user_ns`

**What is read.** Every word of the window, compared with the address of `init_user_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at the hit's offset, one pointer wide, with the
evidence `init_cred+0x… == &init_user_ns`. Zero hits or two and more give
*"cred.user_ns: expected 1 symbol hit(s) in init_cred, found N (…)"* with the candidate offsets.
The evidence marks a target `(derived)` only when the name came from the leg's own derivations
([`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350));
those are `init_cred`, `init_files`, `init_mm` and `swapper_pg_dir`, never `init_user_ns`, so in
a real run this evidence is unmarked.

**Why this value.** `expect` is 1 because the initialiser writes `&init_user_ns` into one member of
`init_cred`: the other pointers read `&root_user`, `&init_groups` and, from 5.14, `&init_ucounts`
([`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)). The discriminator
is address equality, which holds whatever the layout; `struct cred` is `__randomize_layout`, and
the [order witness](../../reference/glossary.md#order-witness) does not test `cred` pins. One decoy
is specific to this target. Other static objects also hold `&init_user_ns`, for example
`init_mm.user_ns` (from 4.10). With a derived `init_cred` on a text-only table the next named
symbol can be far away, so the window can run to the 16 KiB cap into such an object; the count
then reaches two and the rule refuses rather than choose. The shared
[decoys](../leg-a-anchors.md#decoys) list covers the rest.

**Illustration.** The figure under *What it is in the kernel*: `init_cred` is read like `init_task`,
one word against one named address.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
on x86_64, `user`, `user_ns` and `group_info` sit at words 16, 17 and 18 of `init_cred`. The word
at +0x88 is the only one equal to `&init_user_ns`, so the claim is `cred.user_ns` at +0x88,
8 bytes, `EXACT`, with the evidence `init_cred+0x88 == &init_user_ns`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_without_derived_names_the_evidence_is_unmarked`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L831)
and [`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
(the marking itself, with `init_user_ns` passed as derived by the test).

### Merge with leg B

**What is read.** No memory: this run's claims.

**The check.** [Leg B](../leg-b-code-offsets.md) can claim `user_ns` from 6 x86_64 or 4 aarch64
modelled functions, and the [merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing
claims (source `anchor+code`) or drops both on
*"cred.user_ns: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** Neither leg is preferred: two measurements that disagree mean one of them read
the wrong word, and the merge cannot tell which.

**Illustration.** ![Claims from leg A and leg B for three task_struct members: agreeing offsets merge into one claim, disagreeing offsets drop both, a lone anchor claim is kept](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). The anchor pins `user_ns` at +0x88 and two x86_64 functions
vote +0x88: one claim, `anchor+code`. Had they voted +0x90, both would be dropped and named.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(both shown on `task_struct.comm`).

## Why the answer is unique

The kernel writes `&init_user_ns` into exactly one member of `init_cred`, so exactly one word of the window
equals that address. The rule demands one hit and takes no tie-break: two such words refuse it.
The [order witness](../index.md#the-randstruct-check) checks only `task_struct` pins, so this
`EXACT` claim is not subject to it.

### When it declines

- *"cred.user_ns: target(s) init_user_ns not in kallsyms"*: the symbol table has no address for
  `init_user_ns`. A text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_user_ns`; the rule
  still runs there when the `__ksymtab` carve names the exported `init_user_ns`.
- *"cred.user_ns: expected 1 symbol hit(s) in init_cred, found N (…)"*: no word, or more than
  one, equals the target. The candidate offsets are listed. A 2.6.29 to 2.6.38 kernel, whose
  `struct cred` has no `user_ns`, ends here with N = 0.
- *"init_cred: not in kallsyms"*: `init_cred` has no address, named or derived, so no `init_cred`
  rule runs. A kernel before 2.6.29 has no `init_cred`.
- *"cred.user_ns: offset disagreement, …; both dropped"*: the merge found leg B placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
