# Page tables

How Pakunoda finds the kernel page-table root, proves it, and walks it.

Most kernel pointers can be translated without a page table. An address inside the kernel image
is the [image delta](../reference/glossary.md#image-delta) away from its physical copy
([KASLR](kaslr.md)). A [direct-map](../reference/glossary.md#direct-map) address is a fixed
distance from physical address 0. Everything else (vmalloc, module space, per-CPU areas on
some kernels) is mapped only by the page tables. To follow those pointers, Pakunoda walks the
tables the way the MMU does.

## A virtual address is a list of indexes

The MMU splits a virtual address into fixed-width index fields. Each field selects one
descriptor in one table. The descriptor holds the physical address of the next table. The last
descriptor, the leaf, holds the physical address of the page. The low bits are the offset inside
that page.

![A 48-bit virtual address split into four 9-bit indexes and a 12-bit offset, walking PGD, PUD, PMD and PTE tables to a 4 KiB page, or stopping at a PMD descriptor with the PS bit set, which maps a 2 MiB page](../assets/diagrams/page-walk.svg)

On x86_64 with four levels each index is 9 bits wide, because a 4 KiB table holds 512 eight-byte
descriptors ([`PTRS_PER_PTE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L97)).
The shifts are 12, 21 ([`PMD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L91)),
30 ([`PUD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L84))
and 39 ([`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L75)).
A walk can stop early. A PUD or PMD entry with the `PS` bit set is itself a leaf, and maps a
1 GiB or 2 MiB page.

## One format, described as data

Pakunoda's walker is generic. It knows nothing about any architecture. Each architecture hands
it a [`PagingFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py),
a frozen record with these fields:

| Field | Meaning |
|---|---|
| `levels` | number of table levels |
| `page_shift` | width of the page offset (12 for 4 KiB pages) |
| `index_bits` | width of every index field |
| `descriptor_size` | 4 or 8 bytes |
| `pa_mask` | bits of a descriptor that hold the next physical address |
| `leaf_flag_mask`, `leaf_when_set` | how a block or large-page leaf is recognised above the last level |
| `leaf_required_bits` | bits a last-level descriptor must carry |
| `nx_leaf_mask`, `nx_table_mask` | the no-execute bits, when the format states them |

The virtual-address width follows from the record: `va_bits = page_shift + index_bits * levels`.
The record rejects shapes it cannot read. It rejects a level count, page shift or index width
below 1, and a descriptor that is not 4 or 8 bytes. It also rejects a `pa_mask` with bits below
the page shift.

`PageTableWalker.walk(va)` starts at the root, reads one descriptor per level, and stops at the
first leaf. A clear valid bit ends the walk. Every failure returns `None`, so a caller cannot
mistake an unmapped address for physical address 0.

## The formats Pakunoda models

| Architecture | Levels | Index bits | Descriptor | VA width | Notes |
|---|---|---|---|---|---|
| x86_64 | 4 | 9 | 8 bytes | 48 | `PS` (bit 7) marks a 2 MiB or 1 GiB leaf; NX is bit 63 |
| x86_64 LA57 | 5 | 9 | 8 bytes | 57 | adds the P4D level ([`P4D_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L62)) |
| aarch64, 4 KiB granule | 4 or 3 | 9 | 8 bytes | 48 or 39 | a block descriptor has bit 1 clear; PXN is bit 53 |
| x86_32, non-PAE | 2 | 10 | 4 bytes | 32 | `PS` marks a 4 MiB leaf; no NX bit |

On x86_64 from v4.17 the kernel chooses the depth at boot. [LA57](../reference/glossary.md#la57)
is a CPU feature the kernel turns on when
[`X86_5LEVEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1506) is built in
and the CPU has it. This is why the kernel keeps
[`pgdir_shift`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L44)
as a variable. From v6.16 the option is gone and the support is always built in. From v4.14 to
v4.16 the option fixed five levels at build time
([`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v4.16/source/arch/x86/include/asm/pgtable_64_types.h#L32)).

The kernel states the depth in [vmcoreinfo](../reference/glossary.md#vmcoreinfo)'s
`NUMBER(`[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14)`)`
from v4.17
([`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v4.17/source/arch/x86/kernel/machine_kexec_64.c#L357)) and in the
exported variables [`pgdir_shift`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head64.c#L57) and
`ptrs_per_p4d`. Pakunoda reads only the note ([vmcoreinfo](vmcoreinfo.md)). Volatility 3 has no five-level
layer, so Pakunoda warns when the note states five-level paging. An LA57 image whose note
does not state the depth raises no such warning
([`volatility_paging_warning`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/paging_mode.py#L61)).

On aarch64 the shift of each level is a formula of the granule,
[`ARM64_HW_PGTABLE_LEVEL_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L41).
Pakunoda models only the 4 KiB granule. The 16 KiB and 64 KiB granules return no format, and
the code states the granule dimension as unmodelled.

The width comes from `NUMBER(VA_BITS)`, else from the width the
[kallsyms](../reference/glossary.md#kallsyms) decode inferred. `NUMBER(VA_BITS)` states the configured
maximum ([`VA_BITS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L43)). A kernel built for
52 bits runs a 48-bit layout on a CPU without 52-bit support, so Pakunoda
[declines](../reference/glossary.md#decline-refusal) a stated 52
([`aarch64.py#L246`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L246)).
It does not read [`TCR_EL1_T1SZ`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L33), which
states the live width from v5.9.

On 32-bit x86 without [PAE](../reference/glossary.md#pae) the split is 10/10/12: 1024 four-byte entries per table
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-2level_types.h#L30)).

### Why PAE declines

PAE keeps 32-bit virtual addresses but changes the split to 2/9/9/12 with 8-byte descriptors.
The top level is a four-entry PDPT
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-3level_types.h#L38)).
`PagingFormat` carries one `index_bits` for every level, and `12 + 3n = 32` has no integer
solution. No uniform-stride format even approximates PAE. Guessing would index a 32-byte
PDPT as if it were a 4 KiB directory and read arbitrary bytes as descriptors.

So `X86_32Arch.paging_format` returns `None` when PAE is stated, and the architecture reports the
`page_table_walk` capability gap: *"no page-table walk: virtual addresses outside the linear map
cannot be translated"*. The run records the gap under `arch_caveats`, with `PAGE_TABLE_WALK` in
its `gaps` list. It is deliberately not a warning. The CLI shows it on the terminal, and the
`--json` payload of a run that writes a profile carries it as `metadata.arch_caveats`.

A neighbour is blocked for a similar reason: PSE-36 stores physical-address bits 39..32 below the
leaf's own shift, which one contiguous `pa_mask` cannot express
([`leaf_pa_mask`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L111)).
`X86_32Arch.paging_format` is therefore valid only while physical addresses fit 32 bits.
Pakunoda has no PSE-36 format.

!!! note
    The PAE decline is visible on purpose. It is a modelling limit, not a defect in the image.

## Finding the root

The root is a physical address: `CR3` on x86_64, `TTBR1` on aarch64. The kernel's own root is a
static table in the image. It is called
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L638)
on x86_64 (up to v4.12
[`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/kernel/head_64.S#L430)) and
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223)
on aarch64. On 32-bit x86 it is also
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L440).

Pakunoda looks for the root in three places, and each tries its candidates in a fixed order
(see [Root candidates, in order](#root-candidates-in-order)). The reporting surface,
[`paging_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py), collects every name for the root,
`swapper_pg_dir` plus the architecture's aliases, from the symbol tables it is given. The
data-symbol synthesis tries `init_mm.pgd` first. Each candidate is a virtual address in the
image, so it becomes physical through the [image delta](../reference/glossary.md#image-delta):
`phys = va - image_delta`. The reporting surface takes the image delta from the first of these
that is known
([`image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L282)):

1. the VA-to-PA delta measured at `init_task` ([init_task](init-task.md)),
2. the architecture's reading of vmcoreinfo (`NUMBER(phys_base)` on x86_64 from v4.10,
   `NUMBER(kimage_voffset)` on aarch64 from v4.12,
   [`kimage_voffset`](https://elixir.bootlin.com/linux/v4.12/source/arch/arm64/kernel/machine_kexec.c#L360)),
3. a fixed delta ([x86_32](../reference/glossary.md#x86-32), where it is `PAGE_OFFSET`).

The synthesis uses `init_task`'s delta. The layout leg derives its own and also prefers
`init_task`'s.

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

A walk from a wrong root still returns numbers. So Pakunoda proves the root the way it proves
everything else. It walks a virtual address whose physical address it already knows by other
means, and requires the walk to land exactly there (`PageTableWalker.self_test`).

The strong known mapping is `init_task`: its virtual address and its physical address are both
measured. A weaker one is the root's own address, where both ends come from the one image delta.
Pakunoda proves the depth the same way. When the architecture lists several widths (48 and 57 on
x86_64), Pakunoda walks the root at each. It keeps a width only when exactly one reproduces the
known mapping. Otherwise the default stands, and the result says the width was assumed.

The result is a `PagingResult` with `pgd_phys`, `levels`, `va_bits`, `page_size`, `source`,
`la57_source` (`vmcoreinfo`, `caller`, `self_test` or `assumed`) and `verified`.

!!! tip
    The library exposes this as [`find_page_table_root`](../library/probes.md). It returns `None`
    when no root is found, when the image delta is unknown, or when the architecture declines.
    The extraction pipeline's own walkers do not consult it; it is a reporting surface.

## Details

The five steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. Constants link to their rows in
[Thresholds](../reference/thresholds.md).

### Root candidates, in order

**What is read.** The kernel keeps its own root in two places. The static table is
`swapper_pg_dir`; on x86_64 that name is a macro for
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
→ `init_top_pgt`, so kallsyms carries only the alias. The kernel's own `mm_struct`, `init_mm`,
holds the same address in its
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L817) member,
initialised to [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34)
`= swapper_pg_dir`. The vmcoreinfo note prints it as
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146)
([vmcoreinfo](../reference/glossary.md#vmcoreinfo)).

**The check.** Three consumers look for a root, and each tries its candidates in a fixed order.
In the synthesis and the reporting surface, the first candidate that passes the
[self-test](../reference/glossary.md#self-test) wins.
[Tier B](../reference/glossary.md#tier-a-and-tier-b-reads) takes a named root or nothing, and a
derived root only when exactly one candidate passes.

| Consumer | Candidates, in the order tried |
|---|---|
| Data-symbol synthesis (BTF leg) ([`_walker_anchor_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L257), [`hinted_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L187)) | 1. `init_mm.pgd`, identified by [`SwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L332): first the `pgd` of the `mm_struct` that `init_task.active_mm` points at, kept only when it lies in the [kernel-image window](../reference/glossary.md#kernel-image-window); otherwise the `init_mm` scan of `.data` within [`_INIT_MM_SCAN_RADIUS`](../reference/thresholds.md#init-mm-scan-radius) (8 MiB) of `init_task`. 2. vmcoreinfo's `swapper_pg_dir`, re-shifted to the live frame. 3. The scan's best but unconfirmed `init_mm.pgd`. |
| No-BTF layout leg, Tier B ([`_anchored_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L602), [`_derived_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L575)) | 1. The first of `swapper_pg_dir`, `init_top_pgt`, `init_level4_pgt` that kallsyms names and Tier A can place. 2. Only without such a name, and when kallsyms names `init_mm`: every page-aligned, placeable word among its first [`DTB_PROBE_WORDS`](../reference/thresholds.md#dtb-probe-words) (48) words. 3. Without `init_mm` either, or when its words yield no candidate: every data word shaped like `init_mm.pgd`, a page-aligned image address with `_etext` (`init_mm.end_code`) among the next [`END_CODE_WORDS`](../reference/thresholds.md#derived-end-code-words) (64) words. |
| Report (`PipelineResult.paging`, [`find_page_table_root`](../library/probes.md)) ([`root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L126)) | Each table in turn, and in each table `swapper_pg_dir`, then the architecture's aliases. The pipeline passes the run's symbol table, then the root the layout leg derived. The probe passes the caller's symbols, then the vmcoreinfo note's. A physical address already offered is not repeated. |

**Why this order.** `active_mm` is tried first because it costs one read. It is not trusted on
its own: the idle task borrows the last process's `mm` when the scheduler switches to it lazily
([`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5297)
`= prev->active_mm`). A user `pgd` is a direct-map address, so the image-window test rejects it.
A named root comes before a derived one in Tier B because a name is a statement and a
derivation is an inference.

The synthesis never publishes a fallback anchor as `swapper_pg_dir`: the self-test only shows
that a root maps kernel space. On x86 every process's
root does that too, because each process `pgd` copies the kernel half
([`clone_pgd_range`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/pgtable.c#L134)). On arm64 a process `pgd`
serves only `TTBR0` and starts empty
([`pgd_alloc`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/mm/pgd.c#L31)).

**Pinned by.** [`TestFallbackAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L201),
[`TestVmcoreinfoPgdFallbackAnchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L585),
[`TestRootSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L81)
and [`TestWalkerReadsFor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L394).

### Placing a candidate through the image delta

**What is read.** Nothing yet: the candidate is a live-frame virtual address.

**The check.** The report computes `phys = (va - image_delta) & mask`, where `mask` is the
pointer width ([`root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L126)).
The image delta is `init_task`'s, else the one vmcoreinfo states, else the architecture's
fixed one ([`image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L282)).
With none of them the report returns `None`.

The synthesis places its anchor through the arithmetic translator
([`_self_tested_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L269));
Tier B places it through its Tier A image reads. An anchor that does not place is skipped.

**Why the image delta.** Every root candidate is a static object inside the kernel image, such as
`.data` on x86_64 or `.bss` on x86_32
([`__PAGE_ALIGNED_BSS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L424)).
So the [image regime](../reference/glossary.md#map-regime) applies. The root must be physical
because the hardware holds it as one (`CR3`, `TTBR1`); finding it virtually would need the walk
it enables. No threshold is involved.

### Settling the depth and format

**What is read.** The architecture's [`PagingFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L46)
for the width in force, and, for the width, vmcoreinfo's `NUMBER(pgtable_l5_enabled)`
(x86_64) or `NUMBER(VA_BITS)` (arm64).

**The check.** The format's constants come from the hardware definitions:

| Format | Levels × index bits | Leaf above the last level | No-execute | Address bits |
|---|---|---|---|---|
| x86_64 ([`_x86_64_paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L116)) | 4 × 9 (48-bit) or 5 × 9 (57-bit) | bit 7 set ([`_PAGE_BIT_PSE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L17)) | bit 63 ([`_PAGE_BIT_NX`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L30)) | 51:12 |
| arm64, 4 KiB granule ([`_aarch64_4k_paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L262)) | 4 × 9 (48-bit) or 3 × 9 (39-bit) | bit 1 clear ([`PTE_TABLE_BIT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L161) marks a table) | bit 53 ([`PTE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L170)), bit 59 in a table ([`PMD_TABLE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L146)) | 47:12 |
| x86_32, non-PAE ([`paging_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L214)) | 2 × 10 (32-bit) | bit 7 set | none | 31:12 |

All formats read bit 0 as valid (present). On arm64 a last-level descriptor must also carry
bit 1, because `0b01` there is a reserved encoding. The format rejects shapes it cannot read
([`_reject_unreadable_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L123)).
It rejects a level count or page shift below 1, a descriptor that is not 4 or 8 bytes and an
`index_bits` below 1. It also rejects a `pa_mask` with bits below the page shift
([`_reject_sub_page_address_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L146)).

The report settles the width in this order
([`prove_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L206)).
It takes a width the caller passes (`caller`), else the one vmcoreinfo states (`vmcoreinfo`).
Otherwise it takes the one width that alone walks the known mapping (`self_test`,
[`self_tested_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L181)),
else the architecture's default (`assumed`). Only x86_64 offers two widths to test, 48 then 57
([`self_tested_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L421)).

The synthesis does not test widths. It builds one format at the width in force, the note's
or else the inferred one, and a wrong width simply fails the walk. Tier B tries the note's
width, then the inferred width, then the default, and keeps the first whose walk passes
([`_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L186),
[`_layout_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L279)).

**Why these values.** The shifts are kernel constants:
[`PMD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L91) 21,
[`PUD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L84) 30,
[`P4D_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L62) 39 on x86_64, and
[`ARM64_HW_PGTABLE_LEVEL_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L41)
on arm64, which gives nine bits per level only with 4 KiB pages. 48 and 57 cannot both pass
the self-test. A four-level walk of a five-level root reads the right PML5 slot. It then indexes
the P4D with the PUD index (510, not 511) and every later level at the wrong stride.

[`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-2level_types.h#L29)
22 and 1024 entries per table make x86_32's 10/10/12 split. Pakunoda declines PAE.
`PagingFormat` has one `index_bits` for every level, so the width is always
`12 + index_bits × levels`. PAE's 2/9/9 split
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-3level_types.h#L38) = 4)
has no uniform stride: `12 + 3n = 32` has no integer solution. `X86_32Arch.paging_format`
therefore returns `None` when PAE is stated, and the run reports the `page_table_walk` gap
([Why PAE declines](#why-pae-declines)).

**Pinned by.** [`TestPagingFormatRejectsUnwalkableConstants`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L116),
[`TestArchDeclinesWhatItCannotState`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L224),
[`TestProveRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L160)
and the PAE decline in [`test_x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L123).

### The self-test walk

**What is read.** One descriptor per level, starting at the candidate's physical address.

**The check.** [`walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L199)
reads, at each level, the descriptor at `table + index × descriptor_size`, where
`index = (va >> shift) & (2^index_bits - 1)`. A clear bit 0 ends the walk with `None`. A leaf
returns `(descriptor & leaf_pa_mask) | (va & (2^shift - 1))`
([`_leaf_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L257)).
[`self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L267)
passes only when the result equals the known physical address exactly.

The known mapping is
`init_task`: its runtime VA is `phys + va_to_pa_delta`, and its physical address is where the
struct was found ([`KnownMapping.of_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L98)).
Only the report has a weaker fallback when no `init_task` was placed: the root's own VA and its
image-delta PA ([`of_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L103)).

**Why `init_task`.** Its two ends come from outside the tables. The physical address comes from
the `comm` scan or a symbol, and the delta comes from the self-pointing
[list heads](../reference/glossary.md#list-head) ([init_task](init-task.md)).
A wrong root, depth or granule indexes real descriptors at the wrong place and returns some
address, but not that one. Exact equality is the only check; there is no tolerance to tune.

![A 48-bit virtual address split into four 9-bit indexes and a 12-bit offset, walking PGD, PUD, PMD and PTE tables to a 4 KiB page, or stopping at a PMD descriptor with the PS bit set, which maps a 2 MiB page](../assets/diagrams/page-walk.svg)

**Worked example** (illustrative values, x86_64, four levels). `init_task` was found at physical
`0x11a0c140` with a delta of `0xffffffff71000000`, so its runtime VA is `0xffffffff82a0c140`.
The candidate `init_top_pgt` at VA `0xffffffff8340a000` places at physical `0x1240a000`.
`init_task`'s VA `0xffffffff82a0c140` splits into indexes 511 (PGD), 510 (PUD) and 21 (PMD). The PMD descriptor has bit 7 set, so it
is a 2 MiB leaf with address `0x11a00000`. The walk returns `0x11a00000 | 0xc140 = 0x11a0c140`,
which equals the known physical address, so the root is verified.

**Pinned by.** [`TestSelfTest`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L518),
[`TestWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_pagetable.py#L287)
and [`TestBuildVerifiedWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L157).

### When no root verifies

**The check.** Each consumer fails differently, and none walks from an unproven root:

- The synthesis builds no walker
  ([`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  Its translator keeps the image and direct-map arithmetic, so vmalloc and module addresses do
  not translate. The log says *"Page-table walk rejected: anchored at … it could not
  reproduce init_task's known mapping …"* for each candidate that places and then fails.
- Tier B refuses its reads. A named root that fails is final, with a reason such as *"the
  4-level walk from init_top_pgt did not reproduce init_task's mapping"*. The reason names the
  root's own symbol. A derived root needs exactly one surviving candidate; otherwise the
  refusal counts the candidates and the survivors.
- The report returns the first located candidate with `verified = False`
  ([`first_proven_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L247)),
  or `None` when no candidate was located. Do not walk with an unverified result.

**Why.** A walk from a wrong root returns plausible wrong addresses, which is worse than no
walk. Withholding the walker costs reach, not correctness.

**Pinned by.** `test_every_candidate_fails_declines` in
[`TestFallbackAnchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L201),
[`TestFirstProvenRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_paging_root.py#L221)
and the Tier B refusals in [`test_pipeline_layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L1202),
[`test_self_test_failure_names_the_levels_and_the_root`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L440),
[`TestSoleWalkingRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L798)
and [`TestDerivedRoot`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L835).

## Related pages

- [Address frames](address-frames.md): file offsets, physical and virtual addresses.
- [KASLR](kaslr.md): where the image delta comes from.
- [init_task](init-task.md): the mapping every proof walks.
