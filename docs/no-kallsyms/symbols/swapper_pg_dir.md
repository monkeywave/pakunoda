---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/symbol_synthesis/init_mm.py
  - src/pakunoda/symbol_synthesis/init_mm_scan.py
  - src/pakunoda/pipeline_stages/symbol_table.py
  - src/pakunoda/arch/x86_64.py
  - src/pakunoda/recovery/layout/reads.py
  - src/pakunoda/recovery/layout/leg.py
tests:
  - tests/unit/test_pipeline_symbol_aliases.py
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/test_data_symbols_init_mm.py
  - tests/unit/recovery/layout/test_reads.py
---

# `swapper_pg_dir`

`swapper_pg_dir` is the kernel's top-level page table, the root every kernel virtual address is
translated from; Volatility 3's `LinuxStacker` takes its address (or one of its x86_64 spellings)
as the DTB (`core/vol3_contract.py`, `_DTB_ANSWERS`).

## At a glance

| | |
|---|---|
| Kernel object | `pgd_t swapper_pg_dir[]`, placed in [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223) on arm64; on x86_64 a `#define` for [`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L612) |
| Used when | Every regime on x86_64, because the name never appears in kallsyms there. On other architectures, when kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table (`KALLSYMS=n`). It is never exported. |
| Architectures | x86_64 (alias), aarch64 and x86_32 (a real symbol) |
| Kernel versions | No release range. On x86_64 the source spelling is `init_top_pgt` from 4.13 and `init_level4_pgt` before. |
| Pakunoda function | `init_mm.SwapperPgDirStep` / `_publish_swapper_pg_dir`; `symbol_table._apply_symbol_aliases`; `layout.reads._dtb_from_init_mm` |

## What it is in the kernel

The kernel's page-table root is a static, page-aligned table in the image. On arm64 the linker
script defines [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223)
and the header declares it as
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable.h#L740).
On 32-bit x86 it is the label [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L440).

On x86_64 the table is [`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L27),
and [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
is only a preprocessor alias for it. Before 4.13 the alias named
[`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/include/asm/pgtable_64.h#L25).
A `#define` emits no symbol, so no kallsyms table on x86_64 ever contains `swapper_pg_dir`.

Two other kernel records name the root.
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) is initialised to
`swapper_pg_dir` (see [`init_mm`](init_mm.md)). The vmcoreinfo note publishes
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146) on
every architecture, and x86_64 adds
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13).

![The kernel page-table walk from the root](../../assets/diagrams/page-walk.svg)

## How Pakunoda finds it

Four routes can supply the value. Each fills a gap only and never replaces an entry already
present.

1. **The x86_64 alias.** `X86_64Arch.required_symbol_aliases` declares that `swapper_pg_dir`
   takes the value of `init_top_pgt`, else `init_level4_pgt`. `_apply_symbol_aliases` copies the
   first source present in the symbol table, which kallsyms or vmcoreinfo may have filled.
2. **vmcoreinfo.** An accepted note's `SYMBOL(swapper_pg_dir)` line is merged into the symbol table
   (see [vmcoreinfo](../../how-it-works/vmcoreinfo.md)).
3. **`init_mm.pgd`, with BTF.** `SwapperPgDirStep` reads `pgd` from the `mm_struct` that
   `init_task.active_mm` names. If that `pgd` is inside the kernel-image window, it is published.
   Otherwise the `.data` scan identifies the real `init_mm` and its `pgd` is published.
4. **`init_mm.pgd`, without BTF.** When kallsyms names `init_mm` but no root,
   `_dtb_from_init_mm` reads the first 48 words of `init_mm`. Each page-aligned word that Tier A
   can place becomes a candidate root. The one candidate whose walk reproduces `init_task`'s known
   mapping is handed on by the layout leg as `swapper_pg_dir`.

```mermaid
flowchart TD
    K{x86_64 and init_top_pgt named?} -->|yes| P[swapper_pg_dir published]
    K -->|no| V{vmcoreinfo SYMBOL swapper_pg_dir?}
    V -->|yes| P
    V -->|no| B{BTF present?}
    B -->|yes| M{init_mm identified?}
    M -->|yes| P
    M -->|no| D[refused for this route]
    B -->|no| L{init_mm named and one word walks init_task?}
    L -->|yes| P
    L -->|no| D
```

## Why the answer is unique

The alias is exact by the kernel's own definition: one `#define`, and at most one of the two
spellings exists in a kernel, so "first present" selects a version and never breaks a tie.

The synthesis route never names a root on its own evidence. It reports `swapper_pg_dir` only as the
`pgd` of an `init_mm` it has confirmed: a borrowed `mm_struct` whose `pgd` lies in the image, or a
scan candidate whose `pgd` matched vmcoreinfo's value and which heads its own `mmlist`, or the one
candidate root whose walk reproduced `init_task`'s mapping. It never assigns vmcoreinfo's value
directly. That value already reaches the profile through route 2.

The no-BTF route believes only a unique survivor of the page-table self-test. Other page-aligned
image addresses inside `init_mm`, such as code boundaries, are candidates too, but they do not walk
to `init_task`'s physical address.

### When it declines

- `SWAPPER_PG_DIR_DECLINED_WARNING`: "'swapper_pg_dir' was not produced by this recovery: it is
  derived from init_mm.pgd, and init_mm could not be identified here because …". The text says
  only that this route produced nothing. vmcoreinfo or the alias may still have supplied the
  symbol.
- The layout leg's walker report says why no root was derived: "no DTB symbol placed by Tier A"
  (`NO_DTB_REASON`, when kallsyms names neither a root nor `init_mm`), or "no DTB symbol in
  kallsyms; N page-aligned words in init_mm, M pass the init_task self-test" when zero or several
  candidates walk.
- A named root that fails the self-test is reported with `SELF_TEST_FAILED_REASON`, "the
  {levels}-level walk from {name} did not reproduce init_task's mapping". 32-bit x86 PAE images end here
  (see [page tables](../../how-it-works/page-tables.md)).

See [regimes](../../how-it-works/regimes.md) for when each route runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py)
- [`symbol_synthesis/init_mm_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py)
- [`pipeline_stages/symbol_table.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/symbol_table.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py)
- [`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py),
  [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- Tests: [`test_pipeline_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py),
  [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`test_data_symbols_init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py),
  [`recovery/layout/test_reads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py)
