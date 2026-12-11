---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
  - src/pakunoda/arch/x86_64.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.pgd`

The virtual address of an address space's top-level page table. Pakunoda pins its offset from the
one word of `init_mm` that equals the address of the kernel's own page-table root.

The `linux.proc.Maps`, `linux.malware.malfind.Malfind`, `linux.psaux.PsAux`,
`linux.elfs.Elfs` and `linux.bash.Bash` contracts in `core/vol3_contract.py` list
`mm_struct.pgd`: each builds a process layer from it.

## At a glance

| | |
|---|---|
| Kernel object | [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, and the page-table root has a name |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) is the kernel's static `mm_struct`. Its
initialiser sets [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to `swapper_pg_dir`, and nothing
changes it afterwards. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers
the instance, and the [`swapper_pg_dir` symbol page](../../no-kallsyms/symbols/swapper_pg_dir.md)
covers the root and its spellings. On x86_64 `swapper_pg_dir` is a `#define` for
`init_top_pgt` (`init_level4_pgt` before 4.13), so kallsyms never carries the generic name there.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "pgd", "init_mm", "symbol", (PGD_SYMBOL,))`, with
`PGD_SYMBOL = "swapper_pg_dir"`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` widens `swapper_pg_dir` by the port's `required_symbol_aliases`. x86_64
   adds `init_top_pgt` and `init_level4_pgt`; aarch64 and x86_32 keep the one name.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &init_top_pgt` (or whichever name kallsyms gives the address).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_mm window) --> B{root named?}
    B -->|yes| C(count words equal to the root)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|no| X[declined]
    D -->|0 or 2+| X
```

On a text-only table (`CONFIG_KALLSYMS_ALL=n`) the leg can derive both `init_mm` and
`swapper_pg_dir`; evidence that uses a derived name marks it `(derived)`.

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.pgd`: the accessor model names 3
x86_64 and 3 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
The [merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `pgd`.

### Reading `init_mm` and naming the root

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_mm`: its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817),
a `pgd_t *`, declared the same way in 3.10 ([`pgd`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L340)).
The initialiser writes [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34)
`= swapper_pg_dir`, and did so already in 3.10 ([`pgd`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L18)).
On x86_64 [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
is a `#define` for `init_top_pgt`, so kallsyms carries only the x86 spelling.

**The check.** The rule is
[`AnchorRule("mm_struct", "pgd", "init_mm", "symbol", (PGD_SYMBOL,))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L196)
with [`PGD_SYMBOL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L132)
`= "swapper_pg_dir"`: `expect` 1, `inner_words` 0, no `since` or `until`. The table names no
port-specific spelling; [`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
adds the port's `required_symbol_aliases`. x86_64 maps `swapper_pg_dir` to `init_top_pgt` and
`init_level4_pgt` ([`x86_64.py#L89-L91`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L89-L91));
aarch64 and x86_32 declare no alias, so they match `swapper_pg_dir` alone. When none of the names
has an address, [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
refuses *"mm_struct.pgd: target(s) init_level4_pgt/init_top_pgt/swapper_pg_dir not in kallsyms"*
(on x86_64; the list follows the port) before any word is counted.

When the symbol table names no spelling of the root
([`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602)),
the leg hands on the root that the page-table walker derived
([`_derive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L268)).
That root carries the name `swapper_pg_dir`, so the rule still has a target, marked `(derived)` in
the evidence. A [text-only table](../../reference/glossary.md#kallsyms-all) lacks every spelling of
the root, which is data, unless another source adds one, such as the vmcoreinfo note's
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146).

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member; the aliases are the kernel's own `#define`
([`swapper_pg_dir` symbol page](../../no-kallsyms/symbols/swapper_pg_dir.md#the-x86_64-alias)).

**Illustration.** The `pgd` row of the figure: one word equal to `init_top_pgt`, which x86_64
declares as a spelling of `swapper_pg_dir`.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_the_table_spells_no_port_specific_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L144),
[`test_x86_64_resolves_the_alias_sets_the_table_used_to_spell`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L635)
and [`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640).

### One word equals the root

**What is read.** Every word of the window, compared with the root's address.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at that offset, one pointer wide, with the
evidence `init_mm+0x… == &init_top_pgt/swapper_pg_dir` (every name kallsyms has at the address).
Zero or several hits give *"mm_struct.pgd: expected 1 symbol hit(s) in init_mm, found N (…)"*
with the candidate offsets.

**Why this value.** `expect` is 1 because the initialiser writes the root into one member. The
discriminator is address equality with a page-aligned table that only `pgd` refers to. The one
known decoy, x86's [`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97),
also has [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L99)
`= swapper_pg_dir`, but it is a separate static: its word lands in the window only if the window
runs past `init_mm`'s end, and then the count is 2 and the rule refuses. When `init_mm` itself was
derived (rule F, a text-only table), its base was chosen as the struct that holds this very word
with `_etext` among the [64 words](../../reference/thresholds.md#derived-end-code-words) that start
at it ([`init_mm` rule F](../../no-kallsyms/symbols/init_mm.md#rule-f-the-pgd-word)). The pin then agrees
with the derivation by construction; it is a consistency check, not independent evidence. The same
holds when the walker derived the root from the words of a named `init_mm`
([`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)).

**Illustration.** ![Rule F: init_mm's pgd word with _etext within 64 words, candidate bases back to the first kernel VA, and tboot_mm's pgd without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
on x86_64, `pgd` is word 10 of `init_mm`. The word at +0x50 is the only one equal to the root, so
the claim is `mm_struct.pgd` at +0x50, 8 bytes, `EXACT`, with the evidence
`init_mm+0x50 == &init_top_pgt/swapper_pg_dir`.

**Pinned by.** [`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137)
(width 8), [`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
(the evidence) and [`test_pgd_hits_drop_the_tboot_decoy`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L655)
(rule F's side of the decoy).

### Merge with leg B

**What is read.** No memory: this claim and leg B's code-offset claim for the same member.

**The check.** [Leg B](../leg-b-code-offsets.md#merge-with-leg-a) can claim `pgd` from 3 x86_64 and
3 aarch64 accessor functions ([accessor members](../reference/accessor-members.md)). Agreeing
claims join as `anchor+code`; different offsets drop both with *"mm_struct.pgd: offset
disagreement, …; both dropped"* ([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
The [order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only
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

The root is a page-aligned table in the image, and `init_mm` stores its address in exactly one
member. No other word of `init_mm` points at the page-table root, so exactly one word matches.
The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.pgd: target(s) init_level4_pgt/init_top_pgt/swapper_pg_dir not in kallsyms"* (the
  name list follows the port): no spelling of the root is named.
- *"mm_struct.pgd: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals the root. The candidate offsets are listed.
- *"mm_struct.pgd: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py) (`required_symbol_aliases`)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
