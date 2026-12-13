# Page tables

To walk the kernel's page tables, Pakunoda must first locate the root in physical memory. It
verifies a candidate by translating an address whose physical location it already knows.

Many kernel pointers can be translated arithmetically. For an address in the kernel image,
subtract the [image delta](../reference/glossary.md#image-delta) to obtain the physical address
(see [KASLR](kaslr.md)). The [direct-map](../reference/glossary.md#direct-map) places RAM at a
fixed offset for a given boot.

Other regions, including vmalloc, module space and some per-CPU areas, require a page-table
walk. To follow these pointers, Pakunoda reads the page tables in the same order as the memory
management unit (MMU).

## A virtual address is a list of indexes

The MMU divides a virtual address into index fields and a page offset. Each index selects a
descriptor in one table. A table descriptor gives the physical address of the next table. A leaf
descriptor identifies the physical page. The low bits of the virtual address specify the
position within that page.

![A 48-bit virtual address split into four 9-bit indexes and a 12-bit offset, walking PGD, PUD, PMD and PTE tables to a 4 KiB page, or stopping at a PMD descriptor with the PS bit set, which maps a 2 MiB page](../assets/diagrams/page-walk.svg)

On x86_64 with four levels, a 4 KiB table contains 512 descriptors of 8 bytes each
([`PTRS_PER_PTE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L97)).
Each index therefore occupies 9 bits. The shifts are 12, 21
([`PMD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L91)),
30
([`PUD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L84))
and 39
([`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L75)).
If the `PS` bit is set in a PUD or PMD entry, the walk ends at that level. The entry maps a 1
GiB or 2 MiB page, respectively.

## One format, described as data

Pakunoda uses one walker for all supported paging formats. A port describes each format in a
frozen
[`PagingFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py)
record with the following fields.

| Field | Meaning |
|---|---|
| `levels` | number of table levels |
| `page_shift` | Number of bits in the page offset (12 for 4 KiB pages) |
| `index_bits` | Number of bits in each index |
| `descriptor_size` | 4 or 8 bytes |
| `pa_mask` | Descriptor bits that encode the next physical address |
| `leaf_flag_mask`, `leaf_when_set` | Mask and condition for identifying a block or large page above the final level |
| `leaf_required_bits` | Bits that must be set in a final-level descriptor |
| `nx_leaf_mask`, `nx_table_mask` | No-execute bits for leaves and tables, if defined |

The format determines the virtual address width through
`va_bits = page_shift + index_bits * levels`. The number of levels, page shift and index width
must each be at least 1. Descriptors must occupy 4 or 8 bytes, and `pa_mask` cannot include bits
below the page shift. Pakunoda rejects any format that violates these conditions.

Starting at the root, `PageTableWalker.walk(va)` reads one descriptor per level until it reaches
a leaf. A clear valid bit stops the walk. Failure returns `None` so that callers can distinguish
an unmapped address from a mapping to physical address 0.

## The formats Pakunoda models

| Architecture | Levels | Index bits | Descriptor | VA width | Notes |
|---|---|---|---|---|---|
| x86_64 | 4 | 9 | 8 bytes | 48 | `PS` (bit 7) identifies a 2 MiB or 1 GiB leaf. Bit 63 is NX. |
| x86_64 LA57 | 5 | 9 | 8 bytes | 57 | The additional level is P4D ([`P4D_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L62)). |
| aarch64, 4 KiB granule | 4 or 3 | 9 | 8 bytes | 48 or 39 | A block descriptor has bit 1 clear. Bit 53 is PXN. |
| x86_32, non-PAE | 2 | 10 | 4 bytes | 32 | `PS` identifies a 4 MiB leaf. There is no NX bit. |

On x86_64, kernels from v4.14 to v4.16 determined the paging depth at build time
([`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v4.16/source/arch/x86/include/asm/pgtable_64_types.h#L32)).
From v4.17 to v6.15, the kernel could enable [LA57](../reference/glossary.md#la57) at boot if
the CPU supported it and the build enabled
[`X86_5LEVEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1506). This
runtime choice explains why
[`pgdir_shift`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L44)
is a variable. Version 6.16 removed the option and made support unconditional at build time.

Since v4.17, the kernel has recorded the depth in the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) entry
`NUMBER(`[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14)`)`
([`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v4.17/source/arch/x86/kernel/machine_kexec_64.c#L357)).
The exported variables
[`pgdir_shift`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head64.c#L57) and
`ptrs_per_p4d` also reflect the depth. Of these sources, Pakunoda reads only the note (see
[vmcoreinfo](vmcoreinfo.md)).

Volatility 3 lacks a five-level translation layer. Pakunoda therefore warns when the note
explicitly reports five levels. If an LA57 image lacks this information in the note, the warning
does not appear
([`volatility_paging_warning`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/paging_mode.py#L61)).

On aarch64,
[`ARM64_HW_PGTABLE_LEVEL_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L41)
calculates the shift for each level from the translation granule. Pakunoda models only the 4 KiB
granule. For 16 KiB and 64 KiB, the port supplies no format and identifies the granule as
unsupported.

Pakunoda obtains the width from `NUMBER(VA_BITS)` or, if that field is absent, from the
[kallsyms](../reference/glossary.md#kallsyms) decode. The value in the note specifies the
configured maximum
([`VA_BITS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L43)).
A kernel built for 52 bits uses a 48-bit layout on a CPU without 52-bit support. Consequently,
Pakunoda [declines](../reference/glossary.md#decline-refusal) a reported width of 52 bits
([`aarch64.py#L246`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L246)).
It does not read
[`TCR_EL1_T1SZ`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L33),
which indicates the actual width on kernels from v5.9 onwards.

On 32-bit x86 without [PAE](../reference/glossary.md#pae), each table contains 1024 entries of 4
bytes
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-2level_types.h#L30)).
The address therefore has a 10/10/12 split.

### Why PAE declines

PAE retains 32-bit virtual addresses but divides them into 2/9/9/12 bits and uses 8-byte
descriptors. The top-level page directory pointer table (PDPT) contains only four entries
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-3level_types.h#L38)).

A `PagingFormat` specifies one `index_bits` value for all levels. For three levels and a 12-bit
page offset, the equation `12 + 3n = 32` has no integer solution. Treating the 32-byte PDPT as a
4 KiB directory would cause the walker to interpret unrelated bytes as descriptors.

When the image indicates PAE, `X86_32Arch.paging_format` therefore returns `None`. The
architecture reports the `page_table_walk` capability gap as *"no page-table walk: virtual
addresses outside the linear map cannot be translated"*.

The run records `PAGE_TABLE_WALK` in the `gaps` list under `arch_caveats`. The CLI displays this
caveat separately from warnings. For runs that write a profile, the `--json` output includes it
in `metadata.arch_caveats`.

PSE-36 has a related limitation. It stores physical address bits 39..32 below the leaf's own
shift. A single contiguous `pa_mask` cannot express this layout
([`leaf_pa_mask`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L111)).
Pakunoda therefore has no PSE-36 format. The format supplied by `X86_32Arch.paging_format`
applies only when physical addresses fit in 32 bits.

!!! note
    The PAE caveat identifies a limitation of the paging model. It gives no indication that the
    image is defective.

## Finding the root

On x86_64, `CR3` identifies the physical address of the page-table root. On aarch64, `TTBR1`
serves this purpose. The kernel's root is a static table in the image. Its name is
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L638)
on x86_64
([`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/kernel/head_64.S#L430)
through v4.12),
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223)
on aarch64 and
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L440)
on 32-bit x86.

Three parts of Pakunoda search for a root. Each considers the candidates in a specific order
(see [Root candidates, in order](#root-candidates-in-order)). For example, the reporting code in
[`paging_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py)
collects `swapper_pg_dir` and its architecture-specific aliases from the supplied symbol tables.
Data-symbol synthesis first checks `init_mm.pgd`.

Each candidate is a virtual address in the image. The
[image delta](../reference/glossary.md#image-delta) gives the corresponding physical address
through `phys = va - image_delta`. For the report,
[`image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L282)
selects the first available value in the following order.

1. The VA-to-PA difference measured at `init_task` (see [init_task](init-task.md)).
2. The delta obtained from vmcoreinfo. On x86_64, `NUMBER(phys_base)` has been available since
   v4.10. On aarch64, the note includes `NUMBER(kimage_voffset)` from v4.12 onwards
   ([`kimage_voffset`](https://elixir.bootlin.com/linux/v4.12/source/arch/arm64/kernel/machine_kexec.c#L360)).
3. A fixed delta, e.g. `PAGE_OFFSET` on [x86_32](../reference/glossary.md#x86-32).

Synthesis uses the delta from `init_task`. Layout recovery determines the delta separately and
also gives preference to `init_task`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    C[root candidates, in order] --> P(place: PA = VA - image delta)
    P --> D(settle depth and format)
    D --> W{self-test passes?}
    W -->|"yes (Tier B: the only one)"| V[verified root]
    W -->|no, next candidate| P
    W -->|"none left, or Tier B: several pass"| X[no verified root]
```

### Proving the root

A walk can return a plausible address even if the root is incorrect. To test a candidate,
`PageTableWalker.self_test` translates a virtual address with a known physical location. The
result must match that location exactly.

The strongest check uses `init_task` because both addresses are available independently of the
page tables. The root's own mapping provides a weaker check since its two addresses depend on
the same image delta.

If neither the caller nor the note specifies a width, the report can also use this test to
determine the depth. If the architecture offers several widths, e.g. 48 and 57 bits on x86_64,
Pakunoda tries each one. It adopts a width only if exactly one reproduces the known mapping.
Otherwise, it retains the default and marks the width as assumed.

The resulting `PagingResult` contains `pgd_phys`, `levels`, `va_bits`, `page_size`, `source`,
`la57_source` and `verified`. The value of `la57_source` is `vmcoreinfo`, `caller`, `self_test`
or `assumed`.

!!! tip
    Use [`find_page_table_root`](../library/probes.md) to obtain this report through the
    library. It returns `None` if Pakunoda cannot locate a root, has no image delta or lacks a
    paging format for the architecture. The extraction pipeline builds its own walkers
    independently of the report.

## Details

The five steps below follow the diagram. Each describes the input, the check and the tests that
verify it. For the constants and their origin, see [Thresholds](../reference/thresholds.md).

### Root candidates, in order

**What is read.** Two kernel objects identify the root. The static table is `swapper_pg_dir`. On
x86_64 from v4.13 onwards, the macro
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
expands to `init_top_pgt`, so only the latter name appears in kallsyms on these builds.

In `init_mm`, the kernel's own `mm_struct`, the
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) member
contains the same address. The initialiser sets
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) `= swapper_pg_dir`. In
its note, the kernel also records this address as
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146) (see
[vmcoreinfo](../reference/glossary.md#vmcoreinfo)).

**The check.** Each of the three callers examines the candidates in a fixed order. Synthesis and
reporting select the first candidate that passes the
[self-test](../reference/glossary.md#self-test). In
[Tier B](../reference/glossary.md#tier-a-and-tier-b-reads), a named root takes precedence. If
this root fails, Tier B can try another width but cannot derive a replacement root for the
current width. When Tier B must derive the root, exactly one candidate must pass.

| Caller | Order of candidates |
|---|---|
| Data-symbol synthesis on the BTF path ([`_walker_anchor_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L257), [`hinted_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L187)) | 1. The value of `init_mm.pgd` from [`SwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L332). First check the `pgd` of the `mm_struct` referenced by `init_task.active_mm`. Use it only if it lies within the [kernel-image window](../reference/glossary.md#kernel-image-window). Otherwise, scan `.data` for `init_mm` within [`_INIT_MM_SCAN_RADIUS`](../reference/thresholds.md#init-mm-scan-radius) (8 MiB) of `init_task`. 2. The address of `swapper_pg_dir` from vmcoreinfo, shifted to the live frame. 3. The highest-ranked unconfirmed `init_mm.pgd` from the scan. |
| Tier B of no-BTF layout recovery ([`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602), [`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)) | 1. Use the first available name that Tier A can locate. The order is `swapper_pg_dir` followed on x86_64 by `init_top_pgt` and `init_level4_pgt`. 2. If the table names `init_mm` but no usable root, examine the first [`DTB_PROBE_WORDS`](../reference/thresholds.md#dtb-probe-words) (48) words of `init_mm`. Test each page-aligned address that Tier A can locate. 3. If `init_mm` is unavailable or none of its words is a candidate, search the data for values consistent with `init_mm.pgd`. Each must be a page-aligned image address followed by `_etext` (`init_mm.end_code`) 1 to 63 words later. The [`END_CODE_WORDS`](../reference/thresholds.md#derived-end-code-words) window of 64 words includes the candidate. |
| Report (`PipelineResult.paging`, [`find_page_table_root`](../library/probes.md)) via [`root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L126) | Check each table in turn for `swapper_pg_dir` and then the architecture's aliases. The pipeline supplies the run's symbol table followed by the root derived during layout recovery. The probe supplies the caller's symbols and then those from the vmcoreinfo note. Skip physical addresses already considered. |

**Why this order.** Checking `active_mm` costs one read. Its value alone is insufficient because
the idle task can borrow the previous process's `mm` during a lazy context switch
([`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297)
`= prev->active_mm`). A user `pgd` lies in the direct map and fails the image-window check. Tier
B prefers an explicit root name to a root inferred from the layout.

Synthesis never publishes a fallback anchor as `swapper_pg_dir`. A successful self-test
establishes only that the root maps kernel space. On x86, each process `pgd` also maps kernel
space because it copies the kernel half
([`clone_pgd_range`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/pgtable.c#L134)).
On arm64, a process `pgd` starts empty and serves only `TTBR0`
([`pgd_alloc`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/mm/pgd.c#L31)).

**Pinned by.** [`TestFallbackAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L201),
[`TestVmcoreinfoPgdFallbackAnchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L585),
[`TestRootSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L81)
and [`TestWalkerReadsFor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L394).

### Placing a candidate through the image delta

**What is read.** At this point, the candidate is a runtime virtual address. The calculation
requires no additional memory read.

**The check.** For the report,
[`root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L126)
computes `phys = (va - image_delta) & mask`, where `mask` retains the bits of a pointer. The
function
[`image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L282)
first checks for a delta from `init_task`. It then considers vmcoreinfo and finally the
architecture's fixed delta. Without a delta, the report returns `None`.

Synthesis uses the arithmetic translator to locate the anchor
([`_self_tested_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L269)).
Tier B relies on the image reads available to Tier A. Both skip a candidate if they cannot
obtain its physical address.

**Why the image delta.** The expected root is a static object in the kernel image, e.g. in
`.data` on x86_64 or `.bss` on x86_32
([`__PAGE_ALIGNED_BSS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L424)).
Hence, the [image regime](../reference/glossary.md#map-regime) applies. The hardware needs the
physical root address (`CR3` or `TTBR1`). Using a page-table walk to find this address would
require the very root we are trying to locate. No numerical threshold applies.

### Settling the depth and format

**What is read.** Pakunoda obtains the
[`PagingFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L46)
for the selected address width from the architecture. The vmcoreinfo fields that describe the
width are `NUMBER(pgtable_l5_enabled)` on x86_64 and `NUMBER(VA_BITS)` on arm64.

**The check.** The following constants describe how the hardware interprets each descriptor.

| Format | Levels × index bits | Leaf above the last level | No-execute | Address bits |
|---|---|---|---|---|
| x86_64 ([`_x86_64_paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L116)) | 4 × 9 (48-bit) or 5 × 9 (57-bit) | bit 7 set ([`_PAGE_BIT_PSE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L17)) | bit 63 ([`_PAGE_BIT_NX`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L30)) | 51:12 |
| arm64, 4 KiB granule ([`_aarch64_4k_paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L262)) | 4 × 9 (48-bit) or 3 × 9 (39-bit) | bit 1 clear ([`PTE_TABLE_BIT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L161) marks a table) | bit 53 ([`PTE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L170)), bit 59 in a table ([`PMD_TABLE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L146)) | 47:12 |
| x86_32, non-PAE ([`paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L214)) | 2 × 10 (32-bit) | bit 7 set | none | 31:12 |

Bit 0 indicates a valid or present descriptor in all supported formats. On arm64, the final
level also requires bit 1 because `0b01` is reserved at that level. The format checks in
[`_reject_unreadable_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L123)
require at least one level, a page shift and `index_bits` of at least 1 each, and 4-byte or
8-byte descriptors. The check in
[`_reject_sub_page_address_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L146)
rejects any `pa_mask` that includes bits below the page shift.

For the report,
[`prove_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L206)
gives priority to the caller's width (`caller`) and then to the width in the note
(`vmcoreinfo`). If neither is available, a single width that reproduces the known mapping
determines the result (`self_test`,
[`self_tested_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L181)).
An inconclusive test leaves the default in place (`assumed`). Only x86_64 supplies two widths
for this test, first 48 and then 57 bits
([`self_tested_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L421)).

Synthesis builds a single format using the width from the note or, if absent, the inferred
width. An incorrect width causes the walk to fail. Tier B forms an ordered list from the stated
width, the inferred width and the default. A missing width stands for the default. Pakunoda
removes repetitions, keeping the first occurrence. Thus, if the note gives no width, Tier B
tries the default first. It keeps the first width for which the walk succeeds
([`_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L186),
[`_layout_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L279)).

**Why these values.** On x86_64, the kernel defines shifts of 21
([`PMD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L91)),
30
([`PUD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L84))
and 39
([`P4D_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L62)).
On arm64,
[`ARM64_HW_PGTABLE_LEVEL_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L41)
gives nine index bits per level only for a granule of 4 KiB.

Consider a four-level walk of a five-level x86_64 root. For the known mapping, the first lookup
selects the correct PML5 slot. The next lookup uses the PUD index of 510 in the P4D, where 511
is required. Each subsequent lookup uses the index of the wrong level. This explains why the
48-bit and 57-bit walks differ in this case.

On x86_32, a
[`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-2level_types.h#L29)
of 22 and 1024 entries per table give the 10/10/12 split. Since `PagingFormat` uses a single
`index_bits` value, the total width for a 4 KiB page is `12 + index_bits × levels`. PAE uses
2/9/9 index bits
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-3level_types.h#L38)
= 4). No integer satisfies `12 + 3n = 32`. When the image explicitly indicates PAE,
`X86_32Arch.paging_format` therefore returns `None` and Pakunoda reports the `page_table_walk`
gap (see [Why PAE declines](#why-pae-declines)).

**Pinned by.** [`TestPagingFormatRejectsUnwalkableConstants`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L116),
[`TestArchDeclinesWhatItCannotState`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L224),
[`TestProveRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L160)
and the PAE decline in [`test_x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L123).

### The self-test walk

**What is read.** Starting at the candidate's physical address, the walker reads one descriptor
at each level.

**The check.** At each level,
[`walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L199)
calculates `index = (va >> shift) & (2^index_bits - 1)` and reads the descriptor at
`table + index × descriptor_size`. If bit 0 is clear, the walk returns `None`. A leaf yields
`(descriptor & leaf_pa_mask) | (va & (2^shift - 1))`
([`_leaf_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L257)).
The method
[`self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L267)
requires an exact match with the known physical address.

For `init_task`, the physical address is the location of the structure in the dump. Adding the
image delta gives its runtime VA, `phys + va_to_pa_delta`
([`KnownMapping.of_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L98)).
If Pakunoda cannot locate `init_task`, only the reporting code can use a weaker check. It
compares the walk of the root's own VA with the physical address calculated from the image delta
([`of_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L103)).

**Why `init_task`.** Both addresses can be obtained independently of the page tables. The `comm`
scan or a symbol identifies the physical location, and the self-referencing
[list heads](../reference/glossary.md#list-head) give the delta (see [init_task](init-task.md)).
A wrong root, depth or granule can still lead to valid descriptors at unrelated locations. The
test therefore requires equality down to the last byte.

![A 48-bit virtual address split into four 9-bit indexes and a 12-bit offset, walking PGD, PUD, PMD and PTE tables to a 4 KiB page, or stopping at a PMD descriptor with the PS bit set, which maps a 2 MiB page](../assets/diagrams/page-walk.svg)

**Worked example** (illustrative values, x86_64 with four levels). Suppose the physical address
of `init_task` is `0x11a0c140` and the delta is `0xffffffff71000000`. Its runtime VA is then
`0xffffffff82a0c140`. The candidate `init_top_pgt` at VA `0xffffffff8340a000` maps to physical
address `0x1240a000`.

For the `init_task` address `0xffffffff82a0c140`, the first three indices are 511 (PGD), 510
(PUD) and 21 (PMD). Bit 7 is set in the PMD descriptor. The walk therefore stops at a 2 MiB leaf
with base `0x11a00000`. Adding the offset gives `0x11a00000 | 0xc140 = 0x11a0c140`. This matches
the known physical address and verifies the root.

**Pinned by.** [`TestSelfTest`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L518),
[`TestWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L287)
and [`TestBuildVerifiedWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L157).

### When no root verifies

**The check.** Each caller handles failure differently. None uses an unverified root for
subsequent reads.

- Synthesis creates no walker
  ([`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  The translator can still use arithmetic for the kernel image and the direct map. It cannot
  walk vmalloc or module mappings. For each candidate that Pakunoda locates but cannot verify,
  it logs *"Page-table walk rejected: anchored at … it could not reproduce init_task's known
  mapping …"*.
- Tier B declines the reads if no width succeeds. A named root that fails rules out derivation
  at that width. The refusal identifies the root, e.g. *"the 4-level walk from init_top_pgt did
  not reproduce init_task's mapping"*. For a derived root, exactly one candidate must pass.
  Otherwise, the refusal gives both the number of candidates and the number that passed.
- The report returns the first candidate it could locate with `verified = False`
  ([`first_proven_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L247)).
  If it found none, it returns `None`. Do not use an unverified result for a walk.

**Why.** An incorrect root can yield plausible physical addresses for unrelated data. Without a
verified walker, some objects remain inaccessible, but the caller can detect the failure.

**Pinned by.** See `test_every_candidate_fails_declines` in
[`TestFallbackAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L201)
and the tests in
[`TestFirstProvenRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L221).
The Tier B cases appear in
[`test_pipeline_layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1202),
[`test_self_test_failure_names_the_levels_and_the_root`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L440),
[`TestSoleWalkingRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L798)
and
[`TestDerivedRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L835).

## Related pages

- [Address frames](address-frames.md) relates file offsets to physical and virtual addresses.
- [KASLR](kaslr.md) explains how Pakunoda determines the image delta.
- [init_task](init-task.md) describes the known mapping used to verify a page-table root.
