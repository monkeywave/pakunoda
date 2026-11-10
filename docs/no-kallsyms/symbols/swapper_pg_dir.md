---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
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
| Pakunoda function | `init_mm.SwapperPgDirStep` / `_publish_swapper_pg_dir`; `symbol_table._apply_symbol_aliases`; `layout.reads._dtb_from_init_mm` / `_dtb_from_data_words` |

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

Five routes can supply the value. Each fills a gap only and never replaces an entry already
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
5. **The data side, without BTF.** When kallsyms names neither a root nor `init_mm`, or names an
   `init_mm` that yields no candidate (and no
   vmcoreinfo note supplied one), `derived.init_mm_pgd_shaped_words` collects every in-image word
   up to 63 words before a data word equal to `_etext`, which is where `init_mm.pgd` sits relative
   to `init_mm.end_code`. `_dtb_from_data_words` keeps the page-aligned ones Tier A can place and
   runs each through the same `init_task` self-test. The one root that walks is handed on as
   `swapper_pg_dir`, and rule F of [`init_mm`](init_mm.md) then derives `init_mm` from it.

```mermaid
flowchart TD
    K{x86_64 and init_top_pgt named?} -->|yes| P[swapper_pg_dir published]
    K -->|no| V{vmcoreinfo SYMBOL swapper_pg_dir?}
    V -->|yes| P
    V -->|no| B{BTF present?}
    B -->|yes| M{init_mm identified?}
    M -->|yes| P
    M -->|no| D[refused for this route]
    B -->|no| N{init_mm named?}
    N -->|yes| L{one init_mm word walks init_task?}
    L -->|yes| P
    L -->|no| D
    N -->|no| F{one word before an _etext data word walks init_task?}
    F -->|yes| P
    F -->|no| D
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

The data-side route adds two filters before the self-test, because the self-test alone proves only
that a table maps the kernel image the way the kernel does, and other tables can do that too. A
per-process `pgd` shares the kernel half. On x86_64 it is allocated in the direct map, outside the
image window, so the in-image filter drops it. On x86_32 the window runs 32 MiB from `_text` and so
also covers allocatable low memory past `_end`; there only the `_etext` filter keeps such a table
out (on Debian 10 4.19 i686, 0 pages between `_end` and the window's end walk as a root). A static
boot table inside the image could pass the walk in principle, but nothing in `.data` stores one
beside `_etext`; on S2 6.8 x86_64 none of `early_top_pgt`, `level4_kernel_pgt`,
`level3_kernel_pgt` or the PTI user half of `init_top_pgt` walks to `init_task` anyway. x86_64's `tboot_mm` stores the real root without `_etext`, so the
adjacency filter skips it and only `init_mm.pgd` remains. Measured on 2026-11-05, with the root
names and `init_mm` hidden from the layout leg, exactly one root walks on each of two beds:
`init_top_pgt` on S2 `KALLSYMS_ALL=n` 6.8 x86_64 and `swapper_pg_dir` on Debian 10 4.19 i686.
On both, the derivations, the claim offsets and the emitted ISF match the unablated run, and
`init_mm` equals System.map. On
buildroot 4.19.91 i386 PAE, which has no vmcoreinfo note, the route yields two candidates. One of
them is the recorded ground-truth `CR3` (`0x2fd0000`), but neither passes, because the 2-level
walk cannot read a PAE root (roadmap OD-2). That image still declines visibly.

arm64 keeps more page tables inside the image than x86 does: `init_pg_dir`, `reserved_pg_dir`,
`tramp_pg_dir`, `idmap_pg_dir` and `init_idmap_pg_dir` sit beside `swapper_pg_dir`. The same
ablation, measured on 2026-11-05 on four arm64 images, picks `swapper_pg_dir` on every one. Each
image yields two candidates, a low text page (`_text+0x10000` where `_text` is named) and
`swapper_pg_dir`, and only `swapper_pg_dir` walks. The images are Ubuntu 24.04 6.8.0-106
(`0xffff80008271d000`), Fedora 40 6.8.5-301 (`0xffff8000823aa000`), SONiC 6.1.0-29-2 with KASLR
(`0xffffa0aa64508000`) and Debian 12 6.1.0-44-cloud `KALLSYMS_ALL=n` (`0xffff8000093ba000`). Each
derived root equals the value the run's own symbol table held before the names were hidden. On
Ubuntu 24.04 and Fedora 40 it also equals the dwarf2json ground truth after the KASLR slide. No
other in-image table is a candidate, because nothing in `.data` stores one beside `_etext`. The
adjacency filter does real work here: on SONiC, `init_pg_dir` walks to `init_task` too, so the
self-test alone would not have been unique. On Ubuntu 24.04 and Fedora 40 none of the other five
tables walks.

### When it declines

- `SWAPPER_PG_DIR_DECLINED_WARNING`: "'swapper_pg_dir' was not produced by this recovery: it is
  derived from init_mm.pgd, and init_mm could not be identified here because …". The text says
  only that this route produced nothing. vmcoreinfo or the alias may still have supplied the
  symbol.
- The layout leg's walker report says why no root was derived: "no DTB symbol placed by Tier A"
  (`NO_DTB_REASON`, when kallsyms names neither a root nor `init_mm` and the caller passed no
  data-side candidates; the layout leg always passes them), or "no DTB symbol in
  kallsyms; N page-aligned words in init_mm, M pass the init_task self-test" when zero or several
  candidates walk. That `init_mm` refusal is final once `init_mm` yields at least one candidate.
  When `init_mm` is named but yields none (it does not read, or holds no placed page-aligned word),
  the data side runs as if `init_mm` were not named. The data-side route reports "no DTB symbol in
  kallsyms and no init_mm word to read one from; N page-aligned image VA(s) sit where init_mm.pgd
  would (_etext among the words after it), M pass the init_task self-test (… roots: …)"
  (`DATA_SIDE_ROOT_REASON`), naming the candidate or passing roots. Candidates are deduplicated
  after canonicalisation, so one root spelt with and without an arm64 pointer tag counts once.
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
