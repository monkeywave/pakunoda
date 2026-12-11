---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.end_code`

The end of the kernel's text, as the address space of kernel threads records it. Pakunoda pins its offset from the one word of `init_mm` that equals the address of the
linker label `_etext`.

## At a glance

| | |
|---|---|
| Kernel object | [`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names `_etext` |
| Architectures | x86_64, aarch64 and x86_32; one `unsigned long`, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `end_code` zero.
Early in boot each port's `setup_arch` fills it in. Since 5.14 it calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50), which stores
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54), and both
x86 ([`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)) and arm64
([`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)) pass `_etext`. Before 5.14 the ports
assigned it directly: [`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L874) on x86 and
[`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L302) on arm64 at v5.13, the same on x86 at
[`end_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L938) in v3.10. x86_32 shares
`arch/x86/kernel/setup.c`. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md)
covers the instance, and the [`_etext` symbol page](../../no-kallsyms/symbols/_etext.md) covers the label.

The same word is what the no-BTF derivation of `init_mm` (rule F) looks for near the `pgd` hit. When no root is named, the walker can also search backwards from it to find the page-table root. It does so when `init_mm` is not named or its words give no candidate ([`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)).

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "end_code", "init_mm", "symbol", ("_etext",))`: kind `symbol`,
expect 1, no inner words, no version window ([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md) explains the solver in full.

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` resolves `_etext` to its kallsyms address. No port declares an alias for it.
3. `_symbol_hits` collects every word equal to that address.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &_etext` (plus any other name at the same address).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_mm window) --> B{_etext named?}
    B -->|yes| C(count words equal to _etext)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|no| X[declined]
    D -->|0 or 2+| X
```

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.end_code`: the accessor model names 1
x86_64 and 2 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
Leg B needs two independent functions, so on x86_64 it can only refuse. The
[merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Details

The steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `end_code`.

### Reading `init_mm` and naming `_etext`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_mm`: its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922), an
`unsigned long` declared on one line with `start_code`, `start_data` and `end_data`, the same in
3.10 ([`end_code`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365)).
The static initialiser leaves it zero; boot code writes `_etext` into it, through
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54) in
`setup_initial_init_mm` since 5.14 and by a direct
[`end_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L938) store
before. So the rule reads a value that exists only in a booted image.

**The check.** The rule is
[`AnchorRule("mm_struct", "end_code", "init_mm", "symbol", ("_etext",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L198):
`expect` 1, `inner_words` 0, no `since` or `until`. No port declares an alias for `_etext`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)). When `_etext` has no address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290) refuses *"mm_struct.end_code: target(s) _etext not in kallsyms"*
before any word is counted. `_etext` ends the text range that `scripts/kallsyms.c` keeps
([`text_ranges`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L51)), so a
[text-only table](../../reference/glossary.md#kallsyms-all) still names it.

**Why this value.** No threshold is tuned here: the target is the label boot code stores.

**Illustration.** The `end_code` row of the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657) (the
no-alias case, shown on `fs`) and [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`).

### One word equals `_etext`

**What is read.** Every word of the window, compared with the address of `_etext`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one. One hit is an `EXACT` claim at that offset, one
pointer wide, with the evidence `init_mm+0x… == &_etext` (plus any other name the run's symbol
table has at the same address). Zero or several hits give *"mm_struct.end_code: expected 1 symbol hit(s) in
init_mm, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because boot code stores `_etext` in one member. The
discriminator is the label itself: the neighbouring words hold other labels
(`start_code` holds `_text` on x86 and `_stext` on arm64, `end_data` holds `_edata`, `brk`
`_brk_end` or `_end`), and neither `setup_initial_init_mm` nor the older x86 store writes
`start_data`, so it stays zero. On a derived `init_mm`
(rule F), the derivation already required `_etext` among the
[64 words](../../reference/thresholds.md#derived-end-code-words) that start at the `pgd` word
([rule F](../../no-kallsyms/symbols/init_mm.md#rule-f-the-pgd-word)), so this rule finds at
least that word; it still refuses if the window holds a second one.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64,
`end_code` is word 32 of `init_mm`. The word at +0x100 is the only one equal to `&_etext`, so the
claim is `mm_struct.end_code` at +0x100, 8 bytes, `EXACT`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104) and
[`test_init_mm_refused_without_an_end_code_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L757)
(rule F's use of the same word).

### Merge with leg B

**What is read.** No memory: this claim and leg B's code-offset claim for the same member.

**The check.** [Leg B](../leg-b-code-offsets.md#merge-with-leg-a) can claim `end_code`: the
[accessor model](../../reference/glossary.md#accessor-model) names 2 aarch64 functions and 1 x86_64 function that touch it
([accessor members](../reference/accessor-members.md)). Leg B needs two independent functions, so on x86_64 it refuses and only leg A's claim remains. Agreeing claims join as
`anchor+code`; different offsets drop both with *"mm_struct.end_code: offset disagreement, …; both
dropped"* ([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)). The
[order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
On a contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but
keeps every `EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent routes to one offset either agree or neither is trusted.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(both shown on `comm`). For the witness: [`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
(shown on `pgd` and `owner`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

`setup_arch` writes `_etext` into exactly one member of `init_mm`. The neighbouring boundary
members hold other labels (`start_code` holds `_text` or `_stext`, `brk` holds `_end` or
`_brk_end`), and the kernel image's end-of-section labels are distinct addresses, so exactly one
word matches. The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.end_code: target(s) _etext not in kallsyms"*: the table does not name `_etext`.
- *"mm_struct.end_code: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `_etext`. The candidate offsets are listed.
- *"mm_struct.end_code: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
