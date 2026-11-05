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

1. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` widens `swapper_pg_dir` by the port's `required_symbol_aliases`. x86_64
   adds `init_top_pgt` and `init_level4_pgt`; aarch64 and x86_32 keep the one name.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &init_top_pgt` (or whichever name kallsyms gives the address).

```mermaid
flowchart TD
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> C[widen swapper_pg_dir by the port's aliases]
    C --> D{kallsyms names any of them?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to the root]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

On a text-only table (`CONFIG_KALLSYMS_ALL=n`) the leg may have derived both `init_mm` and
`swapper_pg_dir`; evidence that uses a derived name marks it `(derived)`.

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.pgd`: the accessor model names 3
x86_64 and 3 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
The [merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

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
