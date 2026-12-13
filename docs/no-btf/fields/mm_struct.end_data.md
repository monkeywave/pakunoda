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

# `mm_struct.end_data`

In `init_mm`, `end_data` marks the end of the kernel's initialised data in the address space
that kernel threads use. Pakunoda searches for the one word that contains the address of the
linker label `_edata`.

## At a glance

| | |
|---|---|
| Kernel object | [`end_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A uses `init_mm` and the kallsyms address of `_edata`. |
| Architectures | x86_64, aarch64 and x86_32. An `unsigned long` occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `end_data` at
zero. Early in boot, `setup_arch` supplies the address. Since v5.14, it has called
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) to set
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L55). The two x86 ports
pass [`_edata`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843) in
their shared `arch/x86/kernel/setup.c`. The arm64 code passes the same label
([`_edata`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)).

Earlier kernels assigned the value directly. In v5.13, see
[`end_data`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L875) on x86
and [`end_data`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L303)
on arm64. The x86 code used the same assignment for
[`end_data`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L939) in
v3.10. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) describes the instance.

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "end_data", "init_mm", "symbol", ("_edata",))` requires one
match and applies to all supported releases (see [anchor rules](../reference/anchor-rules.md)).
This `symbol` rule uses the matching word itself (`inner_words = 0`). The
[leg A page](../leg-a-anchors.md) describes the complete procedure.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. The function `rule_targets` supplies `_edata`. No port defines an alias for this label.
3. `_symbol_hits` collects the words that contain the kallsyms address of `_edata`.
4. A single match gives an `EXACT` claim with the width of one pointer. The evidence
   `init_mm+0x… == &_edata` includes any other name at the same address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read the init_mm window) --> B{_edata named?}
    B -->|yes| C(count words equal to _edata)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    B -->|no| X[declined]
    D -->|0 or 2+| X
```

For `mm_struct.end_data`, the accessor model lists one aarch64 function and no x86_64 function
(see [accessor members](../reference/accessor-members.md)). Since
[Leg B](../leg-b-code-offsets.md) requires two independent functions to agree, a single vote
results in a refusal.

## Details

The leg A page explains
[where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine `end_data`. No merge is possible with the
bundled [accessor model](../../reference/glossary.md#accessor-model). Only one aarch64 function
accesses this member, and no x86_64 function does. A single vote cannot establish an offset
([`accessors.py#L15-L19`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L15-L19)).

### Reading `init_mm` and naming `_edata`

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The kernel declares
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) as an
`unsigned long` alongside `start_code`, `end_code` and `start_data`. In v3.10, the same four
members already appeared on one line (see
[`end_data`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365)). The
static initialiser leaves this member at zero. During boot, the kernel assigns `_edata` to
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L55) in
`setup_initial_init_mm` (since v5.14). Earlier releases assigned this value to
[`end_data`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L939)
directly.

**The check.** The rule
[`AnchorRule("mm_struct", "end_data", "init_mm", "symbol", ("_edata",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L199)
specifies `expect = 1` and `inner_words = 0`. It has no `since` or `until` limit. No port
supplies an alias for `_edata` (see
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)).

If the symbol table lacks the address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"mm_struct.end_data: target(s) _edata not in kallsyms"* before counting matches.

**Why this value.** The boot code stores the address of `_edata`. The solver compares addresses
directly, so no threshold applies.

**Illustration.** See the `end_data` row in the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** For a target without an alias, see
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)
(`fs`). The test
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
covers a missing target (`sched_class`).

### One word equals `_edata`

**What is read.** The solver compares each word in the window with the address of `_edata`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `end_data`. This `EXACT` claim spans one pointer. The evidence
`init_mm+0x… == &_edata` includes any other names at that address.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.end_data: expected 1 symbol hit(s) in init_mm, found N (…)"*.

**Why this value.** The kernel stores `_edata` in one member, so `expect` is 1. Two words
earlier, `end_code` holds `_etext`. The value in `brk` comes from `_brk_end` on x86 or `_end` on
arm64.

Between `end_code` and `end_data` lies `start_data`. Neither `setup_initial_init_mm` nor the
earlier x86 code assigns a value to this member. It remains zero and cannot match a kernel
address.

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`end_data` occupies word 34 of `init_mm`. Only the word at `+0x110` contains `&_edata`. This
gives `mm_struct.end_data` an offset of `+0x110`, a width of 8 bytes and tier `EXACT`.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offset. In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for `cred`.

## Why the answer is unique

During boot, `setup_arch` writes `_edata` to one member of `init_mm`. The other section
boundaries have distinct addresses. For example, `start_code` contains `_text` or `_stext`,
whereas `brk` holds `_end` or the value of `_brk_end`. If a second word matches, the solver
rejects both candidates.

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.end_data: target(s) _edata not in kallsyms"* The table has no address for
  `_edata`.
- *"mm_struct.end_data: expected 1 symbol hit(s) in init_mm, found N (…)"* Either no word or
  several words match `_edata`. The diagnostic lists the candidate offsets.
- *"mm_struct.end_data: offset disagreement, …; both dropped"* The two legs reported different
  offsets. With the bundled accessor model, leg B cannot claim `end_data`, so this refusal does
  not occur.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
