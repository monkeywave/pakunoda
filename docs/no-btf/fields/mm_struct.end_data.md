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

1. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` resolves `_edata` to its kallsyms address. No port declares an alias for it.
3. `_symbol_hits` collects every word equal to that address.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &_edata` (plus any other name at the same address).

```mermaid
flowchart TD
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> D{kallsyms names _edata?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to _edata]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

[Leg B](../leg-b-code-offsets.md) cannot claim `mm_struct.end_data` on its own: the accessor model
names it in 1 aarch64 function and no x86_64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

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
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
