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

The end of the kernel's initialised data, as the address space of kernel threads records it. Pakunoda pins its offset from the one word of `init_mm` that equals the address of the
linker label `_edata`.

## At a glance

| | |
|---|---|
| Kernel object | [`end_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names `_edata` |
| Architectures | x86_64, aarch64 and x86_32; one `unsigned long`, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `end_data` zero.
Early in boot each port's `setup_arch` fills it in. Since 5.14 it calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50), which stores
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L55), and both
x86 ([`_edata`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)) and arm64
([`_edata`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)) pass `_edata`. Before 5.14 the ports
assigned it directly: [`end_data`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L875) on x86 and
[`end_data`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L303) on arm64 at v5.13, the same on x86 at
[`end_data`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L939) in v3.10. x86_32 shares
`arch/x86/kernel/setup.c`. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md)
covers the instance.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "end_data", "init_mm", "symbol", ("_edata",))`: kind `symbol`,
expect 1, no inner words, no version window ([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md) explains the solver in full.

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` resolves `_edata` to its kallsyms address. No port declares an alias for it.
3. `_symbol_hits` collects every word equal to that address.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &_edata` (plus any other name at the same address).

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

[Leg B](../leg-b-code-offsets.md) cannot claim `mm_struct.end_data` on its own: the accessor model
names it in 1 aarch64 function and no x86_64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

## Details

The steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `end_data`.
There is no merge step: leg B never claims `end_data`, because the
[accessor model](../../reference/glossary.md#accessor-model) names one aarch64 function and no
x86_64 function for it, and a lone function only ever refuses
([`accessors.py#L15-L19`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L15-L19)).

### Reading `init_mm` and naming `_edata`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_mm`: its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922), an
`unsigned long` declared on one line with `start_code`, `end_code` and `start_data`, the same in
3.10 ([`end_data`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365)).
The static initialiser leaves it zero; boot code writes `_edata` into it, through
[`end_data`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L55) in
`setup_initial_init_mm` since 5.14 and by a direct
[`end_data`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L939) store
before. So the rule reads a value that exists only in a booted image.

**The check.** The rule is
[`AnchorRule("mm_struct", "end_data", "init_mm", "symbol", ("_edata",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L199):
`expect` 1, `inner_words` 0, no `since` or `until`. No port declares an alias for `_edata`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)). When `_edata` has no address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290) refuses *"mm_struct.end_data: target(s) _edata not in kallsyms"*
before any word is counted.

**Why this value.** No threshold is tuned here: the target is the label boot code stores.

**Illustration.** The `end_data` row of the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657) (the
no-alias case, shown on `fs`) and [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`).

### One word equals `_edata`

**What is read.** Every word of the window, compared with the address of `_edata`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one. One hit is an `EXACT` claim at that offset, one
pointer wide, with the evidence `init_mm+0x… == &_edata` (plus any other name the run's symbol
table has at the same address). Zero or several hits give *"mm_struct.end_data: expected 1 symbol hit(s) in
init_mm, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because boot code stores `_edata` in one member. The
discriminator is the label: `end_code` two words earlier holds `_etext`, `brk` holds `_brk_end`
on x86 or `_end` on arm64, and `start_data`, between `end_code` and `end_data`, is written neither
by `setup_initial_init_mm` nor by the older x86 store, so it stays zero. A zero word cannot equal a kernel address, so the empty neighbour is no decoy.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64,
`end_data` is word 34 of `init_mm`. The word at +0x110 is the only one equal to `&_edata`, so the
claim is `mm_struct.end_data` at +0x110, 8 bytes, `EXACT`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104) and
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241) (a stray word breaks
the count, shown on `cred`).

## Why the answer is unique

`setup_arch` writes `_edata` into exactly one member of `init_mm`. The neighbouring boundary
members hold other labels (`start_code` holds `_text` or `_stext`, `brk` holds `_end` or
`_brk_end`), and the kernel image's end-of-section labels are distinct addresses, so exactly one
word matches. The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.end_data: target(s) _edata not in kallsyms"*: the table does not name `_edata`.
- *"mm_struct.end_data: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `_edata`. The candidate offsets are listed.
- *"mm_struct.end_data: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere. With the bundled accessor model leg B never claims `end_data`, so this
  refusal does not occur.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
