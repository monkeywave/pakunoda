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

In `init_mm`, `end_code` marks the end of the kernel's text in the address space that kernel
threads use. Pakunoda searches for the one word that contains the address of the linker label
`_etext`.

## At a glance

| | |
|---|---|
| Kernel object | [`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A uses `init_mm` and the kallsyms address of `_etext`. |
| Architectures | x86_64, aarch64 and x86_32. An `unsigned long` occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `end_code` at
zero. Early in boot, `setup_arch` supplies the address. Since v5.14, it has called
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) to set
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54). The two x86 ports
pass [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843) in
their shared `arch/x86/kernel/setup.c`. The arm64 code passes the same label
([`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)).

Earlier kernels assigned the value directly. In v5.13, see
[`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L874) on x86
and [`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L302)
on arm64. The x86 code used the same assignment for
[`end_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L938) in
v3.10. For details of the instance and its target, see the
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) and the
[`_etext` symbol page](../../no-kallsyms/symbols/_etext.md).

Rule F uses the same value to derive `init_mm` without BTF. It looks for `_etext` near the word
that matches `pgd`. If the root has no name and `init_mm` is either missing from the table or
yields no candidate, the walker can search backwards from the `_etext` word for the page-table
root (see
[`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)).

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "end_code", "init_mm", "symbol", ("_etext",))` requires one
match and applies to all supported releases (see [anchor rules](../reference/anchor-rules.md)).
This `symbol` rule uses the matching word itself (`inner_words = 0`). The
[leg A page](../leg-a-anchors.md) describes the complete procedure.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. The function `rule_targets` supplies `_etext`. No port defines an alias for this label.
3. `_symbol_hits` collects the words that contain the kallsyms address of `_etext`.
4. A single match gives an `EXACT` claim with the width of one pointer. The evidence
   `init_mm+0x… == &_etext` includes any other name at the same address.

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

For `mm_struct.end_code`, the accessor model lists two aarch64 functions and one x86_64 function
(see [accessor members](../reference/accessor-members.md)). Since
[Leg B](../leg-b-code-offsets.md) requires two independent functions, it can supply a claim only
on aarch64. The [merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code`
and retains the `EXACT` tier. If the offsets differ, it drops both claims.

## Details

The leg A page explains
[where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine `end_code`.

### Reading `init_mm` and naming `_etext`

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

As in v3.10, the kernel declares
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) as an
`unsigned long` on the same line as `start_code`, `start_data` and `end_data` (see the earlier
declaration of
[`end_code`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365)). The
static initialiser leaves this member at zero. During boot, the kernel assigns `_etext` to
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54) in
`setup_initial_init_mm` (since v5.14). Earlier releases assigned this value to
[`end_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L938)
directly.

**The check.** The rule
[`AnchorRule("mm_struct", "end_code", "init_mm", "symbol", ("_etext",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L198)
specifies `expect = 1` and `inner_words = 0`. It has no `since` or `until` limit. No port
supplies an alias for `_etext` (see
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)).

If the symbol table lacks the address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"mm_struct.end_code: target(s) _etext not in kallsyms"* before counting matches. In
`scripts/kallsyms.c`, `_etext` marks the end of the retained text range
([`text_ranges`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L51)). Thus,
even a [text-only table](../../reference/glossary.md#kallsyms-all) contains this name.

**Why this value.** The boot code stores the address of `_etext`. The solver compares addresses
directly, so no threshold applies.

**Illustration.** See the `end_code` row in the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** For a target without an alias, see
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)
(`fs`). The test
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
covers a missing target (`sched_class`).

### One word equals `_etext`

**What is read.** The solver compares each word in the window with the address of `_etext`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `end_code`. This `EXACT` claim spans one pointer. The evidence
`init_mm+0x… == &_etext` includes any other names at that address.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.end_code: expected 1 symbol hit(s) in init_mm, found N (…)"*.

**Why this value.** Only one member receives `_etext` at boot. Thus, `expect` is 1. The
neighbouring fields hold other addresses. On x86, `start_code` contains `_text`. On arm64, it
contains `_stext`. The member `end_data` holds `_edata`, and `brk` holds the value of `_brk_end`
or the address of `_end`. Both `setup_initial_init_mm` and the earlier x86 code leave
`start_data` at zero.

When [rule F](../../no-kallsyms/symbols/init_mm.md#rule-f-the-pgd-word) derives `init_mm`, it
already requires `_etext` among the
[64 words](../../reference/thresholds.md#derived-end-code-words) starting with the `pgd` word.
If the window includes the word containing `_etext`, the solver has at least one match. A second
occurrence still causes a refusal.

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`end_code` occupies word 32 of `init_mm`. Only the word at `+0x100` contains `&_etext`. This
gives `mm_struct.end_code` an offset of `+0x100`, a width of 8 bytes and tier `EXACT`.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offset. For the use of this word in rule F, see
[`test_init_mm_refused_without_an_end_code_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L757).

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** For [Leg B](../leg-b-code-offsets.md#merge-with-leg-a), the
[accessor model](../../reference/glossary.md#accessor-model) lists two aarch64 functions and one
x86_64 function that access `end_code` (see
[accessor members](../reference/accessor-members.md)). Two independent functions must agree. On
x86_64, only the anchor can supply an offset.

If both legs find the same offset, the merge records `anchor+code`. If the offsets differ, it
reports *"mm_struct.end_code: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
If they contradict the declaration order, the solver withholds all `ORDINAL` claims and skips
the population stage and leg B. It keeps every `EXACT` claim, including `end_code`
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

During boot, `setup_arch` writes `_etext` to one member of `init_mm`. The other section
boundaries have distinct addresses. For example, `start_code` contains `_text` or `_stext`,
whereas `brk` holds `_end` or the value of `_brk_end`. If a second word matches, the solver
rejects both candidates.

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.end_code: target(s) _etext not in kallsyms"* The table has no address for
  `_etext`.
- *"mm_struct.end_code: expected 1 symbol hit(s) in init_mm, found N (…)"* Either no word or
  several words match `_etext`. The diagnostic lists the candidate offsets.
- *"mm_struct.end_code: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
