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
  - src/pakunoda/pipeline_stages/layout_leg.py
tests:
  - tests/unit/test_pipeline_symbol_aliases.py
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/test_data_symbols_init_mm.py
  - tests/unit/recovery/layout/test_reads.py
  - tests/unit/test_pipeline_ksymtab_carve_delta.py
---

# `swapper_pg_dir`

`swapper_pg_dir` is the kernel's top-level page table, the root of the kernel's virtual address
translation. Volatility 3's `LinuxStacker` takes its address, or one of its x86_64 spellings,
as the DTB (`core/vol3_contract.py`, `_DTB_ANSWERS`).

## At a glance

| | |
|---|---|
| Kernel object | `pgd_t swapper_pg_dir[]`, placed in [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223) on arm64; on x86_64 a `#define` for [`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L612) |
| Used when | Every regime on x86_64, because the name never appears in kallsyms there. On other architectures, when kallsyms holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers (`KALLSYMS_ALL=n`) or there is no table (`KALLSYMS=n`). No kernel exports the name itself. On x86_64 up to 2.6.34 the kernel exports the table as [`init_level4_pgt`](https://elixir.bootlin.com/linux/v2.6.34/source/arch/x86/kernel/x8664_ksyms_64.c#L57), which the `__ksymtab` carve can name. |
| Architectures | x86_64 (alias), aarch64 and x86_32 (a real symbol) |
| Kernel versions | No release range. On x86_64 the source spelling is `init_top_pgt` from 4.13 and `init_level4_pgt` before. |
| Pakunoda function | `init_mm.SwapperPgDirStep` / `_publish_swapper_pg_dir`; `symbol_table._apply_symbol_aliases`; `layout.reads._derived_root` / `_dtb_from_data_words` |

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
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) holds
`swapper_pg_dir` after boot (see [`init_mm`](init_mm.md)). On arm64 from v4.20 to v6.8 its
initialiser names the boot table `init_pg_dir`, and `paging_init` sets
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/mm/mmu.c#L803) to
`swapper_pg_dir` later. The vmcoreinfo note publishes
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146) on
every architecture. On x86_64 it adds
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13),
or [`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/kernel/machine_kexec_64.c#L350)
before 4.13.

![The kernel page-table walk from the root](../../assets/diagrams/page-walk.svg)

## How Pakunoda finds it

Five routes can supply the value. Each fills a gap only and never replaces an entry already
present. Other gap-filling tiers can supply it too, such as a [donor](../../reference/glossary.md#donor)
or a System.map found in the image.

1. **The x86_64 alias.** `X86_64Arch.required_symbol_aliases` declares that `swapper_pg_dir`
   takes the value of `init_top_pgt`, else `init_level4_pgt`. `_apply_symbol_aliases` copies the
   first source present in the symbol table, which kallsyms or vmcoreinfo can fill.
2. **vmcoreinfo.** Pakunoda merges an accepted note's `SYMBOL(swapper_pg_dir)` line into the
   symbol table (see [vmcoreinfo](../../how-it-works/vmcoreinfo.md)).
3. **`init_mm.pgd`, with BTF.** `SwapperPgDirStep` reads `pgd` from the `mm_struct` that
   `init_task.active_mm` (else `init_task.mm`) names. If that `pgd` is inside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window), the step publishes it.
   Otherwise the `.data` scan looks for the real `init_mm`, and the step publishes its `pgd` only
   when it confirms that `init_mm`.
4. **`init_mm.pgd`, without BTF.** When the symbol table names `init_mm` but no root that Tier A
   can place, `_derived_root` reads the first 48 words of `init_mm`. Each page-aligned word that Tier A
   can place becomes a candidate root. The layout leg hands on the one candidate whose walk
   reproduces `init_task`'s known mapping as `swapper_pg_dir`.
5. **The data side, without BTF.** This route runs when the symbol table, vmcoreinfo included,
   names no such root. The table must also name no `init_mm`, or one that yields no candidate.
   `derived.init_mm_pgd_shaped_words` then collects every in-image word 1 to 63 words before a data
   word equal to `_etext`, which is where `init_mm.pgd` sits relative to `init_mm.end_code`.
   `_dtb_from_data_words` keeps the page-aligned ones Tier A can place and runs each through the
   same `init_task` [self-test](../../reference/glossary.md#self-test). The layout leg hands on the
   one root that walks as `swapper_pg_dir`, and rule F of [`init_mm`](init_mm.md) then derives
   `init_mm` from it.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(alias or vmcoreinfo) -->|named| P[swapper_pg_dir published]
    A -->|unnamed| B{BTF parsed?}
    B -->|yes| M(init_mm.pgd: borrowed in image, or confirmed)
    B -->|no| W(roots: init_mm words, else _etext side)
    M -->|found| P
    W --> T{one root walks?}
    T -->|yes| P
    M -->|neither| X[declined]
    T -->|no| X
```

## Details

Each subsection below is one box of the chart. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### The x86_64 alias

**What is read.** The symbol table right after Pakunoda decodes kallsyms, and again after the
System.map tiers, which run after the symbol synthesis.

**The check.** `swapper_pg_dir` takes the value of `init_top_pgt`, else `init_level4_pgt`
([`_X86_64_REQUIRED_SYMBOL_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L89), exposed by
[`required_symbol_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L349)).
[`_apply_symbol_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/symbol_table.py#L93) copies the first
source present and is [gap-only](../../reference/glossary.md#gap-only). x86_32 declares no alias,
because its kernel links `swapper_pg_dir` itself; arm64 neither aliases nor excuses it.

**Why.** On x86_64 [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
is a `#define` for [`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L27),
so the two are one address by definition, and vmcoreinfo publishes
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13)
as well. No threshold is involved.

**Pinned by.** [`TestApplySymbolAliases`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py#L56) and
[`TestAliasingIsAppliedAfterTheLastGapFillingTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py#L443).

### From init_mm.pgd, with BTF {#from-a-confirmed-init_mm-with-btf}

**What is read.** The `pgd` member of the borrowed `mm_struct` that `init_task.active_mm` (else
`init_task.mm`) names, or of the `init_mm` that the scan found.

**The check.** `SwapperPgDirStep` publishes that `pgd`
([`_publish_swapper_pg_dir`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L319)) only in two cases.
The first is a borrowed `mm_struct` whose `pgd` lies inside the image window. The second is a
scan candidate that vmcoreinfo or the walker confirmed and that heads its own `mmlist`. The
[`init_mm` Details](init_mm.md#details) list every check. When the scan confirms no `init_mm`, the route files
`SWAPPER_PG_DIR_DECLINED_WARNING` instead. Without a BTF offset for `mm_struct.pgd`, the step
reads nothing and files nothing.

**Why.** After boot [`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34)
holds `swapper_pg_dir`, and nothing repoints it later. On arm64 from v4.20 to v6.8,
[`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/include/asm/mmu.h#L76)
sets the boot table `init_pg_dir` instead, and
[`paging_init`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/mm/mmu.c#L790) sets
`init_mm.pgd` to `swapper_pg_dir` during boot.

![init_task's active_mm to init_mm to pgd to swapper_pg_dir, and a borrowed mm_struct whose pgd lies outside the image window on x86_64 and arm64](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** [`TestVmcoreinfoPgdFallbackAnchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L585),
[`TestProvableSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L112),
[`TestConfirmByWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py#L34),
[`TestConfirmedCandidateIsPublished`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L971) and
[`TestSwapperPgDirAndInitMmDeclineWording`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L727).

### Candidate roots without BTF

**What is read.** The layout leg reads the run's whole symbol table, shifted to the
[live frame](../../reference/glossary.md#link-frame). A name from kallsyms, vmcoreinfo or the
`__ksymtab` carve therefore counts. When that table names
`init_mm`, its first
[48 words](../../reference/thresholds.md#dtb-probe-words), read through
[Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads) in one request
([`_dtb_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L421)). Otherwise, the data-side
words that [`init_mm_pgd_shaped_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L532) collects:
in-image words 1 to [63 words](../../reference/thresholds.md#derived-end-code-words) before a data
word equal to `_etext`. That data word must be pointer-aligned and lie within
[64 MiB](../../reference/thresholds.md#derived-data-scan-cap) past `_etext`, inside the image
window. The data side needs `_etext`, and `_stext` or `_text`, in the table.

**The check.** A word is a candidate root when it is page-aligned and Tier A can place it
([`_placed_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L447)). Data-side words are first
canonicalised and deduplicated, so one root spelt with and without an arm64 pointer tag counts
once ([`_data_word_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L542)). A named `init_mm`
with at least one candidate ends the search there; one that yields none hands
over to the data side ([`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575),
[`_dtb_from_data_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L556)).

**Why these values.** `pgd` sits among the first members of `struct mm_struct`, so 48 words reach
it on every layout the row lists. On the data side, `end_code` follows `pgd` and holds `_etext`
once boot code writes it
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) from
v5.14, `setup_arch` before). That is what makes a word *shaped like* `init_mm.pgd`. Page alignment is a hardware fact: every
page-table root is a page.

![Rule F words: the pgd word, with _etext among the 64 words that start at it, and tboot_mm's pgd word without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Pinned by.** [`TestDtbCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L583),
[`TestDtbFromInitMm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L607),
[`TestDataWordCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L764) and
[`TestDerivedRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L835).

### The walker self-test

**What is read.** The page tables below each candidate root, in the architecture's paging format.

**The check.** [`walker_reads_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L638) asks the
architecture for its paging format at one VA width and the note's page size, and declines when it
states none. The layout leg tries vmcoreinfo's width, then the inferred width, then the default,
and keeps the first walk that passes
([`_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L186)).
Each candidate then gets a walker, and
[`_self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L672) requires the walk of
`init_task_phys + va_pa_delta` to land on `init_task_phys`.
[`_sole_walking_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L496) accepts a derived root only
when exactly one candidate passes. A named root is self-tested once in
[`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602); if it fails, the report
gives `SELF_TEST_FAILED_REASON` and no derivation runs.

**Why.** `init_task`'s physical address and its
[image delta](../../reference/glossary.md#image-delta) are already known independently (see
[`init_task`](init_task.md#details)). A root that maps it back therefore maps the kernel image the
way the running kernel does. The two filters before this step exist because other tables pass the
self-test too. On x86, for example, a per-process `pgd` copies the kernel half of the root
([`clone_pgd_range`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/pgtable.c#L134)).

The architecture sets the number of levels and the bits per level. The walk has 4 levels on
x86_64 (5 with [LA57](../../reference/glossary.md#la57)) and 2 on non-[PAE](../../reference/glossary.md#pae)
x86_32; on arm64 the VA width and page size set both. A PAE root needs a 2/9/9 split that the
paging format cannot express. When the release names PAE,
[`X86_32Arch.paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L214)
states no format, so no walk runs. A PAE image that Pakunoda does not identify as PAE gets the
2-level walk, which fails the self-test. Either way the image declines.

![The page-table walk from a root down to init_task's physical page](../../assets/diagrams/page-walk.svg)

**Pinned by.** [`TestWalkerReadsFor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L394),
[`TestWalkerFromInitMm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L643),
[`TestWalkerFromDataWords`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L706) and
[`TestSoleWalkingRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L798).

### Into the link frame

**What is read.** The derived root's runtime virtual address and the measured
[slide](../../reference/glossary.md#slide).

**The check.** [`_adopt_derived_pgd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L482) runs only
when the table names no root spelling at all. It [de-shifts](../../reference/glossary.md#de-shift)
the root with [`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830), fills the gap, and records the
evidence *"page-table root derived from {derived_from} at runtime VA …"*. On the BTF route, the
comparison the other way, a link-frame vmcoreinfo value against a runtime `pgd` read from memory,
uses [`reshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L843)
([`_expected_pgd_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L278)).

**Why.** Volatility's stacker reads the root from the ISF in the
[link frame](../../reference/glossary.md#link-frame) and applies its own shift.

**Worked example** (illustrative values). The walker accepts the root at runtime VA
`0xffffffff8340a000` with a slide of `0x600000`; the ISF records `swapper_pg_dir` at
`0xffffffff82e0a000`.

**Pinned by.** [`TestAdoptLayoutDerivations`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L326)
(`test_the_derived_pgd_fills_swapper_pg_dir_when_no_dtb_name_exists`,
`test_a_dtb_name_in_the_table_keeps_the_derived_pgd_out`).

## Why the answer is unique

The alias is exact by the kernel's own definition: one `#define`. At most one of the two
spellings exists in a kernel, so "first present" selects a version and never breaks a tie.

The synthesis route never names a root on its own evidence. It reports `swapper_pg_dir` only as the
`pgd` of an `mm_struct` it accepted. The first case is a borrowed `mm_struct` whose `pgd` lies in
the image window. The second is a scan candidate whose `pgd` matched vmcoreinfo's value and which
heads its own `mmlist`. When vmcoreinfo gave no root, the third is the one scan candidate whose
`pgd` alone walks and which heads its own `mmlist`. The route never assigns vmcoreinfo's value
directly, because that value already reaches the profile through route 2.

The no-BTF route believes only a unique survivor of the page-table self-test. Other page-aligned
image addresses inside `init_mm`, such as code boundaries, are candidates too. If one of them also
walks to `init_task`'s physical address, no root is believed.

The data-side route adds two filters before the self-test. The self-test alone proves only that a
table maps the kernel image the way the kernel does, and other tables can do that too. On x86 a
per-process `pgd` shares the kernel half. On x86_64 the kernel allocates it in the
[direct map](../../reference/glossary.md#direct-map), outside the image window, so the in-image
filter drops it.

On x86_32 the window runs 32 MiB from `_text` and so also covers allocatable low memory past
`_end`. There only the `_etext` filter keeps such a table out. On Debian 10 4.19 i686, 0 pages
between `_end` and the window's end walk as a root. A static boot table inside the image can pass
the walk in principle, but nothing in `.data` stores one beside `_etext`. On a 6.8 x86_64 build
none of `early_top_pgt`, `level4_kernel_pgt`, `level3_kernel_pgt` or the PTI user half of
`init_top_pgt` walks to `init_task` anyway.

On an x86 kernel with `CONFIG_INTEL_TXT`, `tboot_mm` stores the real root without `_etext`, so the
adjacency filter skips it. `init_mm.start_code`, a page-aligned text address, passes both filters
too, so only the self-test separates it from `init_mm.pgd`. Measured on 2026-11-05, with the root
names and `init_mm` hidden from the layout leg, exactly one root walks on each of two beds. They
are `init_top_pgt` on a `KALLSYMS_ALL=n` 6.8 x86_64 image and `swapper_pg_dir` on Debian 10 4.19
i686. On both, the derivations, the claim offsets and the emitted ISF match the unablated run, and
`init_mm` equals System.map.

On buildroot 4.19.91 i386 PAE, which has no vmcoreinfo note, the route yields two candidates. One
of them translates to physical `0x2fd0000`, the recorded ground-truth `CR3`. Neither passes,
because the 2-level walk cannot read a PAE root (see
[page tables](../../how-it-works/page-tables.md)). That image still declines visibly.

arm64 keeps more page tables inside the image than x86 does: `init_pg_dir`, `reserved_pg_dir`,
`tramp_pg_dir`, `idmap_pg_dir` and `init_idmap_pg_dir` sit beside `swapper_pg_dir`. The same
ablation, measured on 2026-11-05 on four arm64 images, picks `swapper_pg_dir` on every one. Each
image yields two candidates, a low text page (`_text+0x10000` where `_text` is named) and
`swapper_pg_dir`, and only `swapper_pg_dir` walks. The images are Ubuntu 24.04 6.8.0-106
(`0xffff80008271d000`), Fedora 40 6.8.5-301 (`0xffff8000823aa000`), SONiC 6.1.0-29-2 with KASLR
(`0xffffa0aa64508000`) and Debian 12 6.1.0-44-cloud `KALLSYMS_ALL=n` (`0xffff8000093ba000`). Each
derived root equals the value the run's own symbol table held before the names were hidden. On
Ubuntu 24.04 and Fedora 40 it also equals the dwarf2json ground truth after the KASLR slide.

No other in-image table is a candidate, because nothing in `.data` stores one beside `_etext`. The
adjacency filter does real work here: on SONiC, `init_pg_dir` walks to `init_task` too, so the
self-test alone would not have been unique. On Ubuntu 24.04 and Fedora 40 none of the other five
tables walks.

### When it declines

- `SWAPPER_PG_DIR_DECLINED_WARNING`: "'swapper_pg_dir' was not produced by this recovery: it is
  derived from init_mm.pgd, and init_mm could not be identified here because …". The text says
  only that this route produced nothing. vmcoreinfo or the alias can still supply the
  symbol.
- The layout leg's walker report says why no root was derived. "no DTB symbol placed by Tier A"
  (`NO_DTB_REASON`) has two causes. In the first, the table names neither a root nor `init_mm`,
  and the caller passed no data-side candidates. In the second, the architecture states no paging
  format, and no root is placed. The layout leg always passes data-side candidates, so there only
  the second cause applies, for example on an i386 image whose release names PAE.
- "no DTB symbol in kallsyms; N page-aligned words in init_mm, M pass the init_task self-test
  (… offsets: …)" (`INIT_MM_ROOT_REASON`) means that zero or several `init_mm` candidates walk. That `init_mm` refusal is final once `init_mm` yields at least one candidate.
  A named `init_mm` that yields none (no read, or no placed page-aligned word) lets the data side
  run as if it were not named. The data-side route reports "no DTB symbol in
  kallsyms and no init_mm word to read one from; N page-aligned image VA(s) sit where init_mm.pgd
  would (_etext among the words after it), M pass the init_task self-test (… roots: …)"
  (`DATA_SIDE_ROOT_REASON`), naming the candidate or passing roots. Candidates are deduplicated
  after canonicalisation, so one root spelt with and without an arm64 pointer tag counts once.
- A named root that fails the self-test is reported with `SELF_TEST_FAILED_REASON`, "the
  {levels}-level walk from {name} did not reproduce init_task's mapping". A 32-bit x86 PAE image
  whose release names PAE gets no walk. Its report is `NO_DTB_REASON`, or *"x86_32 states no
  paging format at these parameters"* when a root is placed. When Pakunoda does not identify PAE,
  the 2-level walk runs and fails. A named root ends here, and a derived one reports zero passing
  roots (see [page tables](../../how-it-works/page-tables.md)).

See [regimes](../../how-it-works/regimes.md) for when each route runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py)
- [`symbol_synthesis/init_mm_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py)
- [`pipeline_stages/symbol_table.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/symbol_table.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py)
- [`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py),
  [`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- Tests: [`test_pipeline_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py),
  [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`test_data_symbols_init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py),
  [`recovery/layout/test_reads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py),
  [`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py)
