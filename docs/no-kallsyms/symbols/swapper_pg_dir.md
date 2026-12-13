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

The top-level page table `swapper_pg_dir` is the starting point for translating kernel virtual
addresses. Volatility 3's `LinuxStacker` uses the address of this table, under its own name or
an x86_64 alias, as the DTB (see `_DTB_ANSWERS` in `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | On arm64, the linker script defines [`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223) for the array `pgd_t swapper_pg_dir[]`. On x86_64 from 4.13 onwards, the macro expands to [`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L612). |
| Used when | On x86_64, kallsyms omits `swapper_pg_dir` in every regime. On other architectures, recovery is necessary if kallsyms contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_` (`KALLSYMS_ALL=n`), or if no table exists (`KALLSYMS=n`). The kernel does not export the name itself. Through 2.6.34, x86_64 exports the table as [`init_level4_pgt`](https://elixir.bootlin.com/linux/v2.6.34/source/arch/x86/kernel/x8664_ksyms_64.c#L57), so the `__ksymtab` carve can supply this name. |
| Architectures | On x86_64, `swapper_pg_dir` is an alias. On aarch64 and x86_32, it is a symbol in its own right. |
| Kernel versions | All releases. On x86_64, the kernel uses `init_top_pgt` from 4.13 onwards and `init_level4_pgt` in earlier releases. |
| Pakunoda function | `init_mm.SwapperPgDirStep` and `_publish_swapper_pg_dir`, `symbol_table._apply_symbol_aliases`, `layout.reads._derived_root` and `_dtb_from_data_words` |

## What it is in the kernel

The kernel image contains a static, page-aligned table at the root of the kernel page tables. On
arm64, the linker script defines
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223)
and the header declares
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable.h#L740).
On 32-bit x86, the assembly label is
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L440).

On x86_64, the table is
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L27).
The preprocessor replaces
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
with this name. Before 4.13, the macro expanded to
[`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/include/asm/pgtable_64.h#L25).
Since a `#define` emits no symbol, `swapper_pg_dir` has no entry in the x86_64 kallsyms table.

Two other records give the address. After boot,
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) points to
`swapper_pg_dir` (see [`init_mm`](init_mm.md)). On arm64 from v4.20 through v6.8, the
initialiser first refers to `init_pg_dir`. During boot, `paging_init` changes
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/mm/mmu.c#L803) to
`swapper_pg_dir`.

The vmcoreinfo note publishes
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146) on
all architectures. On x86_64, it also gives
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13)
or, before 4.13,
[`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/kernel/machine_kexec_64.c#L350).

![The kernel page-table walk from the root](../../assets/diagrams/page-walk.svg)

## How Pakunoda finds it

Pakunoda can obtain the address in five ways. Each method fills a gap in the table and preserves
an existing entry. Other sources include a [donor](../../reference/glossary.md#donor) and a
System.map found in the image.

1. **Resolve the x86_64 alias.** The property `X86_64Arch.required_symbol_aliases` lists
   `init_top_pgt` first and `init_level4_pgt` second. The function `_apply_symbol_aliases`
   copies the address of the first name present in the table. Either kallsyms or vmcoreinfo can
   supply that name.
2. **Read vmcoreinfo.** If Pakunoda accepts the note, it merges the `SYMBOL(swapper_pg_dir)`
   entry into the symbol table (see [vmcoreinfo](../../how-it-works/vmcoreinfo.md)).
3. **Read `init_mm.pgd` with BTF.** The step `SwapperPgDirStep` reads `pgd` in the `mm_struct`
   that `init_task.active_mm` or, failing that, `init_task.mm` points to. If the address lies
   within the [kernel-image window](../../reference/glossary.md#kernel-image-window), the step
   publishes it. Otherwise, a scan of `.data` must identify `init_mm` before the step can
   publish its `pgd`.
4. **Examine `init_mm` without BTF.** If Tier A cannot translate a named root but the table
   contains `init_mm`, `_derived_root` examines the first 48 words of this object. Each
   page-aligned address that Tier A can translate is a candidate. Exactly one candidate must
   reproduce the known mapping of `init_task`. The walker uses this root. The layout leg
   publishes it as `swapper_pg_dir` only if the table contains no name for the root, even one
   that Tier A cannot translate.
5. **Examine the data after kernel text without BTF.** This method applies when the table,
   including vmcoreinfo entries, supplies no root that Tier A can translate and `init_mm` is
   either missing or yields no candidate. The function `derived.init_mm_pgd_shaped_words`
   collects the in-image addresses 1 to 63 words before a word containing `_etext`. This is the
   expected position of `init_mm.pgd` relative to `init_mm.end_code`. The function
   `_dtb_from_data_words` retains the page-aligned addresses that Tier A can translate. Exactly
   one must pass the `init_task` [self-test](../../reference/glossary.md#self-test). As in
   method 4, the layout leg publishes the derived root only if the table lacks every root name.
   If the table also lacks [`init_mm`](init_mm.md), rule F derives it using the first named root
   or, if none is present, the derived root.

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

The following sections explain the checks in the chart. See
[Thresholds](../../reference/thresholds.md) for the constants.

### The x86_64 alias

**What is read.** Pakunoda examines the symbol table after decoding kallsyms. It repeats the
check after the System.map steps that follow symbol synthesis.

**The check.** The table
[`_X86_64_REQUIRED_SYMBOL_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L89),
available through
[`required_symbol_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L349),
gives the order of the aliases. If `init_top_pgt` is present,
[`_apply_symbol_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/symbol_table.py#L93)
uses it. Otherwise, it tries `init_level4_pgt`. The operation is
[gap-only](../../reference/glossary.md#gap-only). On x86_32, the kernel defines `swapper_pg_dir`
directly. Arm64 also requires this symbol and declares no alias.

**Why.** On x86_64, the macro
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
expands to
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L27).
By definition, both names refer to the same address. The vmcoreinfo note also supplies
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13).
This method needs no threshold.

**Pinned by.** See
[`TestApplySymbolAliases`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py#L56)
and
[`TestAliasingIsAppliedAfterTheLastGapFillingTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_symbol_aliases.py#L443).

### From init_mm.pgd, with BTF {#from-a-confirmed-init_mm-with-btf}

**What is read.** The step reads `pgd` in the object identified by `init_task.active_mm` or
`init_task.mm`. If necessary, it examines the `pgd` of each `init_mm` candidate found by the
scan.

**The check.** The step `SwapperPgDirStep` calls
[`_publish_swapper_pg_dir`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L319)
with an address in two cases. It can accept a borrowed `mm_struct` whose `pgd` lies within the
image window. Alternatively, vmcoreinfo or a page-table walk must confirm a scan candidate. When
BTF supplies the `mmlist` offset, this candidate must also head its own list. See
[`init_mm` Details](init_mm.md#details) for the full procedure.

If the scan cannot identify `init_mm`, the step reports `SWAPPER_PG_DIR_DECLINED_WARNING`.
Without a BTF offset for `mm_struct.pgd`, the step reads no `pgd` and records no refusal of its
own.

**Why.** After boot,
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) continues to
point to `swapper_pg_dir`. On arm64 from v4.20 through v6.8,
[`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/include/asm/mmu.h#L76)
initially selects `init_pg_dir`. The function
[`paging_init`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/mm/mmu.c#L790) sets
`init_mm.pgd` to `swapper_pg_dir` during boot.

![init_task's active_mm to init_mm to pgd to swapper_pg_dir, and a borrowed mm_struct whose pgd lies outside the image window on x86_64 and arm64](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** See
[`TestVmcoreinfoPgdFallbackAnchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L585),
[`TestProvableSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L112),
[`TestConfirmByWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py#L34),
[`TestConfirmedCandidateIsPublished`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L971)
and
[`TestSwapperPgDirAndInitMmDeclineWording`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L727).

### Candidate roots without BTF

**What is read.** The layout leg converts the merged symbol table to the
[live frame](../../reference/glossary.md#link-frame). Thus, it can use names from kallsyms,
vmcoreinfo and the `__ksymtab` carve. If the table contains `init_mm`,
[`_dtb_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L421)
requests the first [48 words](../../reference/thresholds.md#dtb-probe-words) of the structure in
a single [Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads) read.

If `init_mm` supplies no candidates,
[`init_mm_pgd_shaped_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L532)
looks for pointer-aligned words that contain `_etext`. The search starts at `_etext`, stays
within the image window and covers at most
[64 MiB](../../reference/thresholds.md#derived-data-scan-cap). For each match, it collects
in-image addresses from 1 to [63 words](../../reference/thresholds.md#derived-end-code-words)
before the match. The table must contain `_etext` and either `_stext` or `_text`.

**The check.** The function
[`_placed_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L447)
requires page alignment and a physical address that Tier A can determine. For addresses from the
data scan,
[`_data_word_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L542)
converts the pointers to their canonical form before removing duplicates. Thus, an arm64 address
with and without a pointer tag counts once.

Once a named `init_mm` yields a candidate, the result of testing its candidates is final. Only
if the name is missing or the read yields no candidate does
[`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)
call
[`_dtb_from_data_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L556).

**Why these values.** In all layouts listed in the threshold entry, `pgd` lies within the first
48 words of `struct mm_struct`. The member `end_code` follows `pgd`. During boot,
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) writes
`_etext` to `end_code`, a task that `setup_arch` performed directly before v5.14. Thus, the
position of `_etext` limits the possible locations of `pgd`. The page-table roots that the
walker supports start on a page boundary.

![Rule F words: the pgd word, with _etext among the 64 words that start at it, and tboot_mm's pgd word without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Pinned by.** See
[`TestDtbCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L583),
[`TestDtbFromInitMm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L607),
[`TestDataWordCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L764)
and
[`TestDerivedRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L835).

### The walker self-test

**What is read.** Starting at each proposed root, the walker reads the page tables in the paging
format of the architecture.

**The check.** For each virtual address width,
[`walker_reads_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L638)
requests a paging format that also accounts for the page size in the note. Without such a
format, the walker cannot run at this width. The layout leg considers the width in vmcoreinfo,
the inferred width and the default, in this order. A missing width stands for the default.
Pakunoda removes duplicates and keeps the first width for which the walk succeeds (see
[`_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L186)).

For each candidate,
[`_self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L672)
requires that the walk translate `init_task_phys + va_pa_delta` to `init_task_phys`. The
function
[`_sole_walking_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L496)
accepts a derived root only if exactly one candidate passes. If Tier A can translate a named
root,
[`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602)
tests that root once for the current width. On failure, it reports `SELF_TEST_FAILED_REASON` and
skips derivation.

**Why.** Pakunoda already knows the physical address of `init_task` and the
[image delta](../../reference/glossary.md#image-delta) independently of the proposed root (see
[`init_task`](init_task.md#details)). A successful walk therefore reproduces a known kernel
mapping. This alone does not identify the root. On x86, for instance, a process's `pgd` also
contains a copy of the kernel half of the root (see
[`clone_pgd_range`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/pgtable.c#L134)).
The two preceding filters limit the candidates that reach this step.

The number of levels and the number of index bits per level depend on the architecture. On
x86_64, the walk uses 4 levels or 5 with [LA57](../../reference/glossary.md#la57). An x86_32
kernel without [PAE](../../reference/glossary.md#pae) needs only 2 levels. For arm64, the walker
supports 4 KiB pages with 9 index bits per level. It uses 4 levels for 48-bit addresses and 3
for 39-bit addresses.

PAE requires a 2/9/9 split, which the current paging format cannot express. If the architecture
configuration or release identifies PAE,
[`X86_32Arch.paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L214)
returns no format. If PAE goes undetected, the 2-level walk fails the self-test. In both cases,
the walker declines.

![The page-table walk from a root down to init_task's physical page](../../assets/diagrams/page-walk.svg)

**Pinned by.** See
[`TestWalkerReadsFor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L394),
[`TestWalkerFromInitMm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L643),
[`TestWalkerFromDataWords`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L706)
and
[`TestSoleWalkingRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L798).

### Into the link frame

**What is read.** Pakunoda uses the runtime virtual address of the derived root and the measured
[slide](../../reference/glossary.md#slide).

**The check.** The function
[`_adopt_derived_pgd`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L482)
adds `swapper_pg_dir` only if the table lacks every name for the root. It
[de-shifts](../../reference/glossary.md#de-shift) the address with
[`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)
and records *"page-table root derived from {derived_from} at runtime VA …"*.

The BTF method also needs the reverse conversion. To compare the link address in the accepted
vmcoreinfo facts with a `pgd` read from memory,
[`_expected_pgd_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L278)
calls
[`reshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L843).

**Why.** Volatility's stacker expects the ISF to give the address in the
[link frame](../../reference/glossary.md#link-frame) and applies its own shift.

**Worked example** (illustrative values). The walker accepts the runtime address
`0xffffffff8340a000`. Subtracting the slide of `0x600000` gives `0xffffffff82e0a000`, the
address of `swapper_pg_dir` in the ISF.

**Pinned by.** In
[`TestAdoptLayoutDerivations`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L326),
see `test_the_derived_pgd_fills_swapper_pg_dir_when_no_dtb_name_exists` and
`test_a_dtb_name_in_the_table_keeps_the_derived_pgd_out`.

## Why the answer is unique

On x86_64, the preprocessor defines the alias. At most one of the two source names occurs in a
given kernel, so the first available name identifies the spelling for that release.

Symbol synthesis publishes `swapper_pg_dir` only as the `pgd` of an accepted `mm_struct`. It can
retain the borrowed object if its `pgd` lies in the image window. Otherwise, the scan requires a
match with the root from vmcoreinfo or, in the absence of that value, the sole root that passes
the walk. When the type table describes `mmlist`, the candidate must also head its own list.
Exactly one candidate with the confirmed root must remain.

Synthesis uses the vmcoreinfo value for comparison. Method 2 can already add it to the profile
directly.

Without BTF, a derived root must be the only candidate that reproduces the mapping of
`init_task`. Other page-aligned image addresses within `init_mm`, e.g. code boundaries, can
enter the candidate set. A second successful walk prevents recovery.

Why does the data scan apply two filters before the walk? A successful walk establishes only
that the proposed table reproduces the kernel mapping under examination. On x86, a process's
`pgd` shares the kernel half of the page tables. On x86_64, the kernel allocates it in the
[direct map](../../reference/glossary.md#direct-map) outside the image window. The first filter
excludes it.

On x86_32, the window extends 32 MiB from the lowest available `_text` or `_stext` address and
can include allocatable low memory beyond `_end`. Here, only the proximity to `_etext`
distinguishes a potential root from such an allocation before the walk. On Debian 10 4.19 i686,
none of the pages between `_end` and the end of the window reproduced the mapping.

A static boot table in the image could also pass the walk. In the images we examined, no word in
`.data` near a copy of `_etext` pointed to such a table. On a 6.8 x86_64 build, we also tested
`early_top_pgt`, `level4_kernel_pgt`, `level3_kernel_pgt` and the PTI user half of
`init_top_pgt`. None reproduced the mapping of `init_task`.

With `CONFIG_INTEL_TXT` on x86, `tboot_mm` contains the real root but lacks `_etext`. The second
filter therefore excludes this occurrence. The page-aligned text address `init_mm.start_code`
passes both filters. Only the walk distinguishes it from `init_mm.pgd`.

On 2026-11-05, we hid the names of the root and `init_mm` from the layout leg. On each of two
x86 images, exactly one candidate passed the walk. This was `init_top_pgt` on a 6.8 x86_64 image
with `KALLSYMS_ALL=n` and `swapper_pg_dir` on Debian 10 4.19 i686. In both cases, the
derivations, claimed offsets and emitted ISF agreed with the run in which the names were
available. The recovered `init_mm` also agreed with System.map.

On buildroot 4.19.91 i386 PAE without a vmcoreinfo note, we obtained two candidates. One
translated to physical address `0x2fd0000`, the recorded ground-truth value of `CR3`. Neither
passed the self-test because a 2-level walk cannot read a PAE root (see
[page tables](../../how-it-works/page-tables.md)). Pakunoda reported the failure.

Arm64 keeps more page tables in the image than x86. Besides `swapper_pg_dir`, the kernel image
contains `init_pg_dir`, `reserved_pg_dir`, `tramp_pg_dir`, `idmap_pg_dir` and
`init_idmap_pg_dir`. On 2026-11-05, we repeated the experiment on four arm64 images. In every
case, two candidates remained, a low text page (`_text+0x10000` where `_text` was available) and
`swapper_pg_dir`. Only `swapper_pg_dir` reproduced the mapping.

We obtained `0xffff80008271d000` on Ubuntu 24.04 6.8.0-106, `0xffff8000823aa000` on Fedora 40
6.8.5-301, `0xffffa0aa64508000` on SONiC 6.1.0-29-2 with KASLR and `0xffff8000093ba000` on
Debian 12 6.1.0-44-cloud with `KALLSYMS_ALL=n`. Each address agreed with the symbol table before
we hid the names. On Ubuntu 24.04 and Fedora 40, it also agreed with the dwarf2json ground truth
after application of the KASLR slide.

In these images, none of the 63 words before a stored `_etext` value in `.data` pointed to any
of the other five tables. The SONiC image illustrates why this check matters. A walk from
`init_pg_dir` also reached `init_task`, so the self-test alone would have given at least two
answers. On Ubuntu 24.04 and Fedora 40, none of the five alternatives passed the walk.

### When it declines

- The warning `SWAPPER_PG_DIR_DECLINED_WARNING` reads "'swapper_pg_dir' was not produced by this
  recovery: it is derived from init_mm.pgd, and init_mm could not be identified here because …".
  This message concerns only this method. The alias or vmcoreinfo can still supply the symbol.
- The walker reports "no DTB symbol placed by Tier A" (`NO_DTB_REASON`) in two cases. The table
  can lack both the root and `init_mm` when the caller provides no way to search the data.
  Alternatively, the architecture can supply no paging format when Tier A cannot place a root.
  The layout leg always supplies the data search, so only the second case applies there, e.g.
  for an i386 release that identifies PAE.
- The message "no DTB symbol in kallsyms; N page-aligned words in init_mm, M pass the init_task
  self-test (… offsets: …)" (`INIT_MM_ROOT_REASON`) indicates that zero or several candidates
  from `init_mm` passed. If the object supplied any candidates, this result is final. If the
  read failed or supplied no page-aligned image address, the data scan proceeds as it would
  without `init_mm`. Its report reads "no DTB symbol in kallsyms and no init_mm word to read one
  from; N page-aligned image VA(s) sit where init_mm.pgd would (_etext among the words after
  it), M pass the init_task self-test (… roots: …)" (`DATA_SIDE_ROOT_REASON`). It lists the
  passing roots or, if none passed, all candidates. After canonicalisation, the tagged and
  untagged forms of an arm64 pointer count once.
- If a named root fails, `SELF_TEST_FAILED_REASON` gives the reason "the {levels}-level walk
  from {name} did not reproduce init_task's mapping". On x86_32, a release that identifies PAE
  prevents the walk. The report then contains `NO_DTB_REASON` or, if Tier A placed a root,
  *"x86_32 states no paging format at these parameters"*. If PAE goes undetected, the 2-level
  walk fails. For a named root, the search ends there. For derived candidates, the report lists
  zero passing roots (see [page tables](../../how-it-works/page-tables.md)).

See [regimes](../../how-it-works/regimes.md) for the conditions under which each method runs.
The [symbol index](index.md) lists the other symbols.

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
