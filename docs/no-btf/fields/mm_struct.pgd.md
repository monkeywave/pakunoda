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

The pointer `pgd` holds the virtual address of the top-level page table for an address space. To
recover its offset, Pakunoda searches `init_mm` for the one word that points to the kernel's
page-table root.

The contracts in `core/vol3_contract.py` list `mm_struct.pgd` for `linux.proc.Maps`,
`linux.malware.malfind.Malfind`, `linux.psaux.PsAux`, `linux.elfs.Elfs` and `linux.bash.Bash`.
Each plugin uses this pointer to construct a process layer.

## At a glance

| | |
|---|---|
| Kernel object | [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A uses `init_mm` and a name for the page-table root. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The kernel uses a static `mm_struct`,
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32). Its initialiser
sets [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to
`swapper_pg_dir`. The pointer retains this value.

On x86_64, `swapper_pg_dir` is a macro for `init_top_pgt` (`init_level4_pgt` before v4.13). When
kallsyms lists the root, it uses the architecture-specific name. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) describes the instance and the
[`swapper_pg_dir` symbol page](../../no-kallsyms/symbols/swapper_pg_dir.md) explains the
different names of the root.

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "pgd", "init_mm", "symbol", (PGD_SYMBOL,))` specifies
`PGD_SYMBOL = "swapper_pg_dir"`. This `symbol` rule requires one match, uses the matching word
itself (`inner_words = 0`) and has no release limits (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) describes
the complete procedure.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. The function `rule_targets` adds any names in `required_symbol_aliases` to `swapper_pg_dir`.
   On x86_64, these are `init_top_pgt` and `init_level4_pgt`. The other two ports, aarch64 and
   x86_32, use only the generic name.
3. `_symbol_hits` collects the words that contain any of the corresponding addresses.
4. A single match gives an `EXACT` claim with the width of one pointer. The evidence uses the
   name at the matching address, e.g. `init_mm+0x… == &init_top_pgt`.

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

With a text-only table (`CONFIG_KALLSYMS_ALL=n`), the layout leg can derive both `init_mm` and
`swapper_pg_dir`. The evidence marks a derived target name with `(derived)`.

For `mm_struct.pgd`, the model for [Leg B](../leg-b-code-offsets.md) lists three functions on
x86_64 and three on aarch64 (see [accessor members](../reference/accessor-members.md)). The
[merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code` and retains the
`EXACT` tier. If the offsets differ, it drops both claims.

## Details

The leg A page explains
[where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine which names identify the root and how the
solver verifies the offset of `pgd`.

### Reading `init_mm` and naming the root

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

As in v3.10
([`pgd`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L340)), the
kernel declares
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) as a
`pgd_t *`. The initialiser sets
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to `swapper_pg_dir`, as
it did for [`pgd`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L18) in v3.10. On
x86_64 in v6.12, the macro
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
expands to `init_top_pgt`. If kallsyms lists the root, it uses this name.

**The check.** The rule
[`AnchorRule("mm_struct", "pgd", "init_mm", "symbol", (PGD_SYMBOL,))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L196)
specifies
[`PGD_SYMBOL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L132)
as `"swapper_pg_dir"`, sets `expect` to 1 and `inner_words` to 0, and has no `since` or `until`
limit. Although the rule table lists only the generic name,
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
adds the names from `required_symbol_aliases`.

On x86_64, `init_top_pgt` and `init_level4_pgt` are aliases of `swapper_pg_dir`
([`x86_64.py#L89-L91`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L89-L91)).
Neither aarch64 nor x86_32 defines an alias. If none of the names has an address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops before counting matches. On x86_64, it reports *"mm_struct.pgd: target(s)
init_level4_pgt/init_top_pgt/swapper_pg_dir not in kallsyms"*. The list depends on the port.

When the table lacks all names for the root
([`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602)),
the layout leg can use the address that the page-table walker derived
([`_derive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L268)).
It assigns this address to `swapper_pg_dir` and marks the name with `(derived)` in the evidence.

Since the root is a data symbol, a [text-only table](../../reference/glossary.md#kallsyms-all)
omits it. Another source can supply a name, e.g. the
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146)
entry in the vmcoreinfo note.

**Why this value.** The kernel initialiser specifies the target. Its `#define` directives
account for the aliases (see the
[`swapper_pg_dir` symbol page](../../no-kallsyms/symbols/swapper_pg_dir.md#the-x86_64-alias)).
No threshold applies.

**Illustration.** The `pgd` row shows one word that contains the address of `init_top_pgt`, an
x86_64 alias of `swapper_pg_dir`.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** The test
[`test_the_table_spells_no_port_specific_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L144)
checks that the rule table uses generic names. The tests
[`test_x86_64_resolves_the_alias_sets_the_table_used_to_spell`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L635)
and
[`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640)
cover the names on x86_64 and aarch64.

### One word equals the root

**What is read.** The solver compares each word in the window with the address of the page-table
root.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `pgd`. This `EXACT` claim spans one pointer. The evidence lists every name
at that address, e.g. `init_mm+0x… == &init_top_pgt/swapper_pg_dir`.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.pgd: expected 1 symbol hit(s) in init_mm, found N (…)"*.

**Why this value.** In `init_mm`, only `pgd` points to the page-aligned root. Thus, the rule
specifies `expect = 1`. On x86, the separate static object
[`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97) also
sets [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L99) to
`swapper_pg_dir`. If the window extends past `init_mm` and includes this second pointer, the
count increases to two and the rule refuses the assignment.

With a text-only table,
[`init_mm` rule F](../../no-kallsyms/symbols/init_mm.md#rule-f-the-pgd-word) uses the same
pointer to derive `init_mm`. It requires `_etext` among the
[64 words](../../reference/thresholds.md#derived-end-code-words) starting with the word that
points to the root. In this case, the anchor verifies the consistency of the derivation. It
supplies no independent evidence. The same applies if the walker derived the root from the words
of a named `init_mm`
([`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)).

**Illustration.** ![Rule F: init_mm's pgd word with _etext within 64 words, candidate bases back to the first kernel VA, and tboot_mm's pgd without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
only word 10 of `init_mm` points to the root. The solver assigns `mm_struct.pgd` an offset of
`+0x50`, a width of 8 bytes and tier `EXACT`. Both names appear in the evidence
`init_mm+0x50 == &init_top_pgt/swapper_pg_dir`.

**Pinned by.** The tests
[`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137)
and
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
check the width of 8 bytes and the evidence, respectively. The test
[`test_pgd_hits_drop_the_tboot_decoy`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L655)
shows how rule F excludes `tboot_mm`.

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** The model for [Leg B](../leg-b-code-offsets.md#merge-with-leg-a) lists three
x86_64 and three aarch64 functions that access `pgd` (see
[accessor members](../reference/accessor-members.md)).

If both legs find the same offset, the merge records `anchor+code`. If the offsets differ, it
reports *"mm_struct.pgd: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
If they contradict the declaration order, the solver withholds all `ORDINAL` claims and skips
the population stage and leg B. It keeps every `EXACT` claim, including `pgd`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the solver
accepts the result only if they agree.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

**Pinned by.** The tests
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
cover agreement and disagreement for `comm`. The test
[`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
shows why the witness ignores `pgd` and `owner`. For `task_struct`,
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
check the effect of an order violation.

## Why the answer is unique

The page-table root lies on a page boundary in the kernel image. Only `pgd` in `init_mm` refers
to it. If the window contains a second word with this value, the solver rejects both candidates.

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.pgd: target(s) init_level4_pgt/init_top_pgt/swapper_pg_dir not in kallsyms"* None
  of the names for the root has an address. The list depends on the port.
- *"mm_struct.pgd: expected 1 symbol hit(s) in init_mm, found N (…)"* Either no word or several
  words point to the root. The diagnostic lists the candidate offsets.
- *"mm_struct.pgd: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py) (`required_symbol_aliases`)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
