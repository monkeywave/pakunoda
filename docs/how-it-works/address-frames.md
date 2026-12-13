# Address frames

A file offset, a physical address and a kernel virtual address can have the same numerical value
and still refer to different bytes. To avoid reading the wrong data, Pakunoda distinguishes
these three address frames in the code and documentation.

| Frame | Meaning | Defined by |
|---|---|---|
| **File offset** | Byte position in the dump file | The acquisition tool's container format |
| **Physical address** | Position in the machine's RAM | The hardware memory map |
| **Kernel virtual address** | The address kernel code uses | The kernel's page tables |

![The container relates file offsets to physical addresses. The direct map and kernel image mapping relate physical addresses to kernel virtual addresses. Access to vmalloc and module space requires a page-table walk.](../assets/diagrams/address-frames.svg)

The diagram shows a [LiME](../reference/glossary.md#lime) file with two segments. Each header
specifies where the corresponding data resides in physical memory. A gap in RAM therefore
occupies no space in the file.

On a 64-bit kernel, the [direct map](../reference/glossary.md#direct-map) covers all RAM. The
physical pages that contain the kernel image can also have a second mapping for the image
itself.

## From file offset to physical address

The `MemoryDump` class in
[`core/memory_dump.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py)
maps the dump for read-only access. Scanners and parsers request bytes at physical addresses.
For each read, a `DumpFormat` adapter determines the corresponding file offset. Its methods
provide three kinds of information.

- `physical_to_file_offset` and `file_offset_to_physical` convert individual addresses between
  the two frames.
- `segment_extent` gives the number of bytes available before the end of a contiguous segment in
  the file. Two adjacent physical ranges can have a header between them on disk. In this case,
  the first file read ends at the segment boundary and `MemoryDump.read` continues in the next
  segment, skipping the header.
- `physical_ranges` lists the ranges that the adapter identifies as RAM. The list from
  `readable_ranges` includes all data that the file can supply. These lists differ only if the
  format also maps data outside RAM.

Format detection follows a fixed order
([`_detect_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L944)).
First, Pakunoda checks for a `.vmem` file with a `.vmss` or `.vmsn` checkpoint of the same base
name in the same directory
([`format_from_path`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L756)).
If the path does not determine the format, it examines the first four bytes for the LiME magic
(`EMiL` on disk, or `0x4C694D45` in little-endian order) and the ELF magic `\x7fELF`. If neither
matches, it treats the image as raw
([`detect_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L775)).

In Python, you can bypass detection by specifying the format in `MemoryDump(path, fmt)`
([`__enter__`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L901)).
The CLI always detects the format.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    P{.vmem, checkpoint?} -->|"yes, with a split"| V[VMware vmem]
    P -->|"no, or no split"| M{magic bytes?}
    P -->|unparsable| X[error, no raw fallback]
    M -->|LiME magic| L[LiME]
    M -->|ELF magic| E[ELF core]
    M -->|anything else| R[raw]
```

### Raw

In a raw dump, the file offset equals the physical address. Pakunoda also uses this
interpretation for any file whose format it cannot identify.

The `RawFormat` adapter treats the entire file as one segment starting at physical address 0
([`RawFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L312)).
Every byte represents memory. If the acquisition tool filled a gap with zeros, the reader cannot
distinguish these bytes from zeros in RAM. The first out-of-range address equals the file size.

In a LiME or ELF image, an address in a gap between physical segments has no corresponding byte
in the file. Pakunoda never inserts zeros there. A read that starts in a gap raises
`OutOfBoundsError` with *"Physical address … is not mapped in this dump"*. A read that starts in
a segment and extends into a gap also raises `OutOfBoundsError`, this time with *"… leaves the
physical range …"*
([`MemoryDump.read`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L1095),
[`_unmapped`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L992),
[`_span_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L1078)).

A read can cross adjacent physical segments. Both `read` and `read_chunk` skip any intervening
file header. At a gap or the end of the file, `read_chunk` returns the available bytes, provided
that the starting address is mapped. An unmapped start still raises an exception. Callers that
can continue without these bytes use
[`read_or_empty`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L730),
which returns `b""` on failure.

![In a raw file, zeros remain readable at the same physical address. The LiME file has two segments with headers and a gap in physical memory. A read starting in the gap or extending into it from A raises OutOfBoundsError. Starting in A, read_chunk returns the bytes up to its end.](../assets/diagrams/address-frames-raw-vs-segments.svg)

**Pinned by.** See
[`TestRawFormat`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L178),
[`TestDetectFormat`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L444)
and
[`TestReadStopsAtTheEndOfItsPhysicalRange`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L1214)
for format detection and read limits. The tests
[`test_read_chunk_crosses_a_seam`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump_seams.py#L214)
and
[`test_read_chunk_still_clamps_at_a_gap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump_seams.py#L217)
cover segment boundaries. The VMware cases are
[`test_vmem_with_checkpoint_maps_regions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L174),
[`test_flat_checkpoint_is_raw`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L194)
and
[`test_explicit_format_skips_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L212).
For the optional read, see
[`TestReadOrEmpty`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L1690).

### LiME

A LiME file stores a sequence of segments. Each starts with a 32-byte little-endian header that
contains the magic, version, physical start address and inclusive physical end address. The data
follows immediately. For each segment, the adapter records
`(physical start, physical end, file offset)`.

AVML can split a contiguous range of RAM into many adjacent segments. The method
`physical_ranges` merges them into one physical range, although the adapter still translates
addresses one segment at a time.

In a truncated capture, the last header can declare more bytes than the file contains. The
adapter limits the segment to the available bytes and logs a warning. A completed scan then
covers only the memory that the reader could access.

### ELF core

An [ELF core](../reference/glossary.md#elf-core) describes memory in `PT_LOAD` program headers.
Each header gives a file offset, a size, a virtual address
([`p_vaddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L264)) and a
physical address
([`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L265)). The
adapter uses the `p_paddr` values supplied by kexec and makedumpfile. It supports both 32-bit
and 64-bit ELF files in either [byte order](../reference/glossary.md#byte-order).

The file `/proc/kcore` describes the kernel's *virtual* address space. Before v4.11, the kernel
left every [`p_paddr`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L376) at
zero. Using these values directly would map all segments to physical address 0, so the first
segment would supply every read.

From v4.11 onwards, the kernel sets
[`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L405-L409) for RAM and
kernel text and writes `-1` for the other segments (see
[`p_paddr`](https://elixir.bootlin.com/linux/v4.11/source/fs/proc/kcore.c#L377-L380) in v4.11).
The adapter uses these `p_paddr` values as supplied. Consequently, it also reports segments
marked `-1` as physical memory.

If all segments have virtual addresses but none has a physical address, `ELFCoreFormat` uses the
**lowest `p_vaddr`** in the file as the base of the direct map. Subtracting this base from a
direct-map VA gives an inferred physical address. The adapter obtains the base from the file
without consulting an architecture table.

Only the contiguous sequence of segments starting at this base counts as RAM. Other segments,
e.g. those containing vmalloc or module data, remain accessible through `readable_ranges`. Their
inferred physical addresses depend on the assumed base, so the adapter excludes them from the
reported RAM ranges. A warning identifies the base used for this calculation.

This assumption holds if kcore maps low memory in a single segment starting at
[`__va`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L152)`(0)`, as it does
with `CONFIG_HIGHMEM`. Two cases illustrate where it fails.

Since v2.6.32, kernels without `CONFIG_HIGHMEM` have listed each System RAM range as a separate
segment in kcore
([`walk_system_ram_range`](https://elixir.bootlin.com/linux/v2.6.32/source/fs/proc/kcore.c#L257)).
On x86, the kernel has excluded page 0 and the BIOS area from 640 KiB to 1 MiB from RAM since
v2.6.34
([`trim_bios_range`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/setup.c#L746)).
On x86_64, the lowest mapped address therefore exceeds the direct-map base. The first gap also
ends the contiguous sequence that the adapter reports as RAM.

On arm64 before v4.11, vmalloc space ends below the direct map
([`VMALLOC_END`](https://elixir.bootlin.com/linux/v4.10/source/arch/arm64/include/asm/pgtable.h#L34)).
In this case, the lowest virtual address belongs to module or vmalloc space.

### VMware vmem

A VMware `.vmem` file contains guest RAM without a header or gaps. For a guest with more than
approximately 3 GiB of RAM, the PCI hole below 4 GiB divides physical memory into separate
ranges. VMware writes these ranges consecutively. From the first gap onwards, the file offset
differs from the physical address.

Only the accompanying `.vmsn` or `.vmss` checkpoint records the placement of these ranges. The
module `core/vmware_format.py` reads the region table, and `VMwareFormat` maps each region to a
segment.

If there is no checkpoint, Pakunoda checks the magic bytes. A `.vmem` file normally has neither
LiME nor ELF magic, so the detector selects raw. A checkpoint without region entries leads to
the same check. Even one region entry selects `VMwareFormat`.

If a checkpoint exists but cannot be parsed, Pakunoda reports an error. For a split image, a raw
interpretation would give the wrong address for every byte above the first gap.

## From physical address to kernel virtual address

The kernel can map the same physical page at several virtual addresses. To translate a kernel VA
to a physical address, `VirtualTranslator` in
[`core/translate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py)
first determines which of three [map regimes](../reference/glossary.md#map-regime) (`MapRegime`)
applies.

| Regime | Covers | Rule |
|---|---|---|
| `LINEAR` | The direct map of RAM | `phys = (va - linear_map_base) + phys_offset` |
| `IMAGE` | The statically linked kernel image | `phys = va - image_delta` |
| `VMALLOC` | vmalloc, modules and other non-linear mappings | Requires a page-table walk. |

Pakunoda obtains the range boundaries from `ArchDefinition` or the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note. The translator uses `None` for an
unknown value. If a translation needs that value, only a verified page-table walk can supply the
address. The translator never substitutes a constant from another regime.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(mask tag bits) --> B{in linear window?}
    B -->|yes| L[LINEAR: base arithmetic]
    B -->|no| C{in image window?}
    C -->|yes| I[IMAGE: va - image delta]
    C -->|no| V[VMALLOC: walk only]
```

A non-kernel address has no regime, a case omitted from the diagram. For this input, `translate`
returns `None`. If a regime has known constants whose values remain unverified, the translator
first tries a verified page-table walk. See [Details](#details) for each decision.

### The direct map

On a 64-bit kernel, the direct map (or linear map) covers all physical memory at a fixed offset.
On [x86-32](../reference/glossary.md#x86-32), it covers only low memory up to
[`MAXMEM`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L51).

- **x86-64.** With 4-level paging, the default base is
  [`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L42)
  (`0xffff888000000000` since v4.20 and `0xffff880000000000` on earlier kernels). With 5-level
  paging, it is
  [`__PAGE_OFFSET_BASE_L5`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L41).
  A dynamic memory layout stores the base in
  [`page_offset_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L45),
  which
  [`RANDOMIZE_MEMORY`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2227) can
  change at each boot. The kernel adds no physical offset because the direct map begins at
  physical address 0. Pakunoda can still use a non-zero `phys_offset` (see
  [The linear window, tested first](#the-linear-window-tested-first)).
- **AArch64.** The value of
  [`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L45)
  depends on `VA_BITS`. Since RAM can start above physical address 0, the kernel's
  [`__lm_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L335)
  subtracts `PAGE_OFFSET` and adds
  [`PHYS_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L240)
  (`memstart_addr`).

The default x86-64 base is *known but unproven* because the actual base can change at boot. An
incorrect base can still yield a plausible physical address. If a verified walker is available,
the translator therefore tries it before using the default. See [Page tables](page-tables.md).

### The kernel image mapping

On architectures with a separate image mapping, the kernel maps its code and static data a
second time. The link address and any displacement at boot determine their runtime addresses.

- **x86-64.** The mapping begins at
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50)
  (`0xffffffff80000000`). The kernel links the image at
  [`__START_KERNEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_types.h#L39)
  (`0xffffffff81000000` by default) and adds the [KASLR](../reference/glossary.md#kaslr)
  [slide](../reference/glossary.md#slide) at runtime. To obtain a physical address,
  [`__phys_addr_symbol`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L37-L38)
  subtracts `__START_KERNEL_map` and adds `phys_base`. The function
  [`__phys_addr_nodebug`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L22)
  handles both mappings by checking on which side of `__START_KERNEL_map` the address lies.
- **AArch64.** Since v4.6, the image begins at
  [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46)
  just above module space. The function
  [`__kimg_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L336)
  subtracts
  [`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L243)
  to obtain the physical address. Earlier kernels place the image in the linear map, as on
  x86-32
  ([`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v4.5/source/arch/arm64/include/asm/memory.h#L42)).
- **x86-32.** The kernel defines
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L20)
  as `__PAGE_OFFSET`. The image therefore shares the direct mapping, and the
  [image delta](../reference/glossary.md#image-delta) equals the build's `PAGE_OFFSET`.

The *image delta* is the difference between the virtual address of a byte in the kernel image
and its physical address. On AArch64, the vmcoreinfo note reports this difference as
`kimage_voffset`. On x86-64, it equals `__START_KERNEL_map - phys_base`.

In addition to the note, the `__ksymtab` carve, the fixed x86-32 build value and the selected
[banner](../reference/glossary.md#banner-linux-banner) can supply candidate deltas. Pakunoda
tries the carve first. It accepts the first delta that locates the running kernel's `init_task`
([`_image_delta_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L310)).
If no candidate succeeds, a scan uses the self-referencing `list_head` fields of `init_task` to
infer the delta. See [KASLR](kaslr.md) and [vmcoreinfo](vmcoreinfo.md).

A candidate banner must yield a page-aligned delta to qualify for selection by symbol agreement.
If exactly one copy places `init_task` at the running kernel's idle task, Pakunoda selects that
copy. If none or several do, the highest-ranked banner remains selected. See
[Linux banner](banner.md).

### vmalloc and module space

The kernel maps module code, `struct module` and other vmalloc allocations one page at a time.
The translator needs a page-table walker to locate these pages. Without one, it returns `None`.
An explicit failure prevents callers from using a plausible but incorrect address.

Module memory that falls within a derived image window is an exception. The translator
classifies it as image memory (see
[The image window, tested second](#the-image-window-tested-second)).

## Details

In the first four steps, we follow a single address through the diagram in
[From physical address to kernel virtual address](#from-physical-address-to-kernel-virtual-address).
Step 5 explains when Pakunoda compares two translations. The remaining steps describe how
addresses move between frames before they enter the [ISF](../reference/glossary.md#isf). Each
step includes the relevant checks and tests. The numerical limits link to their entries in
[Thresholds](../reference/thresholds.md).

The following distinctions are important when interpreting a result.

- The **[link frame](../reference/glossary.md#link-frame)** contains the addresses that the
  linker assigned to the symbols. Both `System.map` and the ISF use these addresses
  (`FRAME_LINK` in
  [`deshift.py#L63`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L63)).
- The **live frame** (`FRAME_RUNTIME`) contains the addresses used by the running kernel. The
  difference between a runtime address and its link address is the
  [slide](../reference/glossary.md#slide).
- A **physical address** identifies a location in RAM. Subtract the
  [image delta](../reference/glossary.md#image-delta) from a live image address to obtain the
  physical address. The slide relates two virtual addresses. The image delta also depends on
  where the kernel image resides in RAM.

### Masking and the kernel-address test

**What is read.** This check uses only the supplied address.

**The check.** The method
[`regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L502)
first applies `ArchDefinition.mask_pointer` to the address and then calls `is_kernel_va`. On
x86, `mask_pointer` leaves the value unchanged. On arm64, it sets bits 56–63 to one
([`mask_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L729)).
If the resulting address lies outside kernel space, it has no regime and `translate` returns
`None`.

**Why this value.** Both `CONFIG_KASAN_SW_TAGS` and MTE use the top byte for a tag. The CPU's
Top Byte Ignore feature allows tagged and untagged pointers to refer to the same location.
Testing the address range before removing the tag can therefore exclude a valid pointer.

**Worked example** (illustrative). On arm64, masking `0x3fff000001234568` gives
`0xffff000001234568`. On a kernel from v5.4 onwards, this address falls in the 48-bit linear
window from `0xffff000000000000` to `0xffff7fffffffffff`.

**Pinned by.** [`TestTaggedPointers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L503)
and [`TestDeclining`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L474).

### The linear window, tested first

**What is read.** When Pakunoda creates the translator, it determines the
[direct-map](../reference/glossary.md#direct-map) window once for the selected architecture and
address width.

**The check.** An address that satisfies `linear[0] <= va <= linear[1]` belongs to `LINEAR`
([`translate.py#L521`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L521)).
The method `translate` normally computes `(va − linear_map_base) + phys_offset`. If the base
remains unverified and a verified walker is available, the walk takes precedence. Only if the
walk fails does the translator try the calculation
([`_walked_unless_proven`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L491)).
The method `for_dump` always marks the link-time default base as unverified.

| Architecture | Window | Base used for the calculation |
|---|---|---|
| x86_64, 4-level | `0xffff880000000000`–`0xffffc87fffffffff` | Pakunoda uses the v4.20 default `0xffff888000000000` for every release. `RANDOMIZE_MEMORY` can change the actual base at boot. |
| x86_64, LA57 | `0xff11000000000000`–`0xff90ffffffffffff` | No default base. Only a walk can supply the address. |
| arm64, 48 or 39 bits | `PAGE_OFFSET` to `PAGE_END − 1` | `PAGE_OFFSET` |
| x86_32 | `0xc0000000` up to [`0xcfff0000`](../reference/thresholds.md#x86-32-lowmem-ceiling), exclusive | `PAGE_OFFSET`, `0xc0000000` |

Where a base is available, the calculation also adds `phys_offset`. Only arm64 notes can provide
`PHYS_OFFSET`. If this field is absent, Pakunoda uses the lowest physical address in the dump on
every architecture
([`_dump_translator`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L107)).

On x86, the kernel adds no offset. If an x86 dump starts above address 0, the calculation
therefore differs from the correct address by the start of the first range. A verified walker
still takes precedence because the base is unverified.

**Why these bounds.** The lower bound for 4-level x86_64 paging is the value of
[`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v4.19/source/arch/x86/include/asm/page_64_types.h#L41)
before v4.20. This includes kernels such as 3.10
([`translate.py#L51`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L51)).
The [LA57](../reference/glossary.md#la57) window extends from `__PAGE_OFFSET_BASE_L5` to that
base plus `2**55 − 1`
([`translate.py#L57`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L57)).
Its lower bound uses the v4.20 value. Through v4.19, the constant was `0xff10000000000000`
([`__PAGE_OFFSET_BASE_L5`](https://elixir.bootlin.com/linux/v4.19/source/arch/x86/include/asm/page_64_types.h#L40)),
which lies below this window.

Every LA57 kernel can randomise the base. Since the wrong value can yield a plausible address,
Pakunoda supplies no default base for LA57. On x86_32, the upper limit is the lowest
`high_memory` value measured in the corpus. At or above this limit, translation requires a walk
or fails.

The translator tests the linear range first. On arm64, the linear map lies below the image. On
x86_64, it lies between the direct-map lower bound and the image. The same test order therefore
works for both architectures.

The arm64 values in the table apply to layouts from v5.4 onwards. On earlier kernels, the linear
map occupies the upper half of kernel space, above the image
([`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v5.3/source/arch/arm64/include/asm/memory.h#L42)).
Pakunoda does not model this layout.

**Worked example** (illustrative). On x86_64 with 4-level paging, `0xffff888012345678` lies in
`LINEAR`. With the default base, a physical offset of 0 and no walker, the result is
`0x12345678`. If the kernel randomised `page_offset_base` to `0xffff9a0000000000`, this
calculation would be incorrect. This is why a verified walk takes precedence.

**Pinned by.** [`TestTheDefect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L132),
[`TestTheLA57Defect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L154)
and [`TestUnprovenLinearDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L774).

### The image window, tested second

**What is read.** Pakunoda determines the base of the
[kernel-image window](../reference/glossary.md#kernel-image-window) if the vmcoreinfo note
specifies the arm64 module region. Otherwise, it derives the window from the architecture. In
either case, Pakunoda shifts the window only if the port declares a KASLR ceiling and the slide
is positive, correctly aligned and strictly below that ceiling
([`runtime_kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L731)).

**The check.** The inclusive condition `image[0] <= va <= image[1]` identifies an `IMAGE`
address
([`translate.py#L525`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L525)).
To obtain a physical address, `translate` subtracts the image delta (`va − image_delta`). A
verified walk takes precedence if Pakunoda derived the window or if the address lies at or above
the measured image end
([`translate.py#L559`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L559)).
The translator rejects a negative result.

On x86_32, the linear window contains the entire image window. Since `regime` checks the linear
window first, it classifies image addresses as `LINEAR`. To determine image membership
separately, callers use `in_image_window` or
[`in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L475).

**Why these bounds.** The x86_64 window starts at
[`0xffffffff80000000`](../reference/thresholds.md#x86-64-text-window-low) and ends just before
[`0xffffffffc0000000`](../reference/thresholds.md#x86-64-text-window-high). Its lower bound is
[`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50),
and its length equals the 1 GiB
[`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96)
of a `CONFIG_RANDOMIZE_BASE` build. KASLR moves the image within this fixed range. The
[`init_cred` window table](../no-kallsyms/symbols/init_cred.md#the-residency-gate) lists the
bounds for other architectures.

!!! warning "The x86_64 overlap between image and module space"
    Module space begins at
    [`MODULES_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L194),
    i.e. `__START_KERNEL_map + KERNEL_IMAGE_SIZE`. For a build with a 512 MiB
    [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L98),
    the first module address is
    [`0xffffffffa0000000`](../reference/thresholds.md#x86-64-modules-low). The range from
    `0xffffffffa0000000` up to but excluding `0xffffffffc0000000` therefore belongs to module
    space on this build and to image space on a 1 GiB build.

    In `regime`, `in_image_window` and module-list recovery, Pakunoda treats the overlap as
    **image space first**. None of these three checks consults a walker for this classification.

    Two other checks do use the walker. For every address in a derived window, `translate` first
    tries a verified walk. The method `in_image_by_walk` excludes an address from the image if
    the walk yields a physical address different from `va − image_delta`.

    The classification is correct for a `KERNEL_IMAGE_SIZE` of 1 GiB. This includes all
    `CONFIG_RANDOMIZE_BASE` builds from v4.7 onwards
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.7/source/arch/x86/include/asm/page_64_types.h#L51)).
    The classification fails if the build defines a smaller `KERNEL_IMAGE_SIZE`. In mainline
    3.10–3.13, the size was always 512 MiB
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v3.13/source/arch/x86/include/asm/page_64_types.h#L45)).
    In 3.14–4.6, the affected builds have a
    [`CONFIG_RANDOMIZE_BASE_MAX_OFFSET`](https://elixir.bootlin.com/linux/v4.6/source/arch/x86/include/asm/page_64_types.h#L53)
    below 1 GiB. Builds without `CONFIG_RANDOMIZE_BASE` also use a smaller size.

    The release alone cannot establish the size. For example, a KASLR backport can give a 3.10
    kernel a 1 GiB window. Since v4.10, the vmcoreinfo note has included
    `NUMBER(KERNEL_IMAGE_SIZE)`
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L340)),
    but Pakunoda does not yet read this value
    ([`x86_64.py#L79`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L79)).

![On x86_64, the 1 GiB window starts at __START_KERNEL_map. Its upper half is module space on a 512 MiB build. The arm64 window begins at KIMAGE_VADDR. The x86_32 window lies within the direct map below vmalloc.](../assets/diagrams/kernel-image-window.svg)

**Worked example** (illustrative). Assume an x86_64 kernel with a slide of `0x18200000` and
`phys_base` of `0x5c000000`. The image delta is
`0xffffffff80000000 − 0x5c000000 = 0xffffffff24000000`. The link address of `init_task` is
`0xffffffff82a0c140`. Adding the slide gives `0xffffffff9ac0c140` at runtime. Subtracting the
image delta gives the physical address `0xffffffff9ac0c140 − 0xffffffff24000000 = 0x76c0c140`.

The translator also classifies the module pointer `0xffffffffa0123000` as `IMAGE`. On a 512 MiB
build, an attached walker maps this pointer to a different address from the one obtained by
subtraction. Consequently, `in_image_by_walk` excludes it from the image.

**Pinned by.** [`TestInImageByWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L102),
the overlap test in
[`test_module_va_range.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_module_va_range.py#L99)
and [`TestInferredImageDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L738).

### Everything else: vmalloc, walk only

**What is read.** The translator uses the attached walker and, if available, both vmalloc bounds
from the note. Only arm64 notes from v5.18 to v6.8 provide both values
([`VMALLOC_START`](https://elixir.bootlin.com/linux/v5.18/source/arch/arm64/kernel/crash_core.c#L25)).
From v6.9 onwards, the note reports only
[`VMALLOC_END`](https://elixir.bootlin.com/linux/v6.9/source/arch/arm64/kernel/vmcore_info.c#L26).

**The check.** A kernel address outside the linear and image windows normally falls in
`VMALLOC`. If both vmalloc bounds are available, an address outside them has no regime
([`translate.py#L529`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L529)).
In either case, `translate` can obtain the physical address only through `walker.walk`. Without
a walker, it returns `None`.

The method
[`with_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L396)
performs no verification itself. The pipeline attaches only a walker that has passed
`PageTableWalker.self_test`
([`_with_measured_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L198)).

**Why.** The kernel maps module code, `struct module` and vmalloc allocations page by page. No
single displacement applies to all of them. Before attaching a walker, the pipeline uses the
image and linear mappings to recover `swapper_pg_dir`, the root of the walk.

![x86_64 four-level page walk from the root through four table levels to a 4 KiB page, or to a 2 MiB page when the PMD descriptor has the PS bit set](../assets/diagrams/page-walk.svg)

**Pinned by.** [`TestWalkerMakesVmallocAnswerable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L661).

### Comparing a translation with an established one {#comparing-translations}

**What is read.** This step needs no additional input. It addresses a question left open by the
diagram. Does Pakunoda check each result against an independent translation before using it?

**The check.** The method
[`translate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L534)
returns at most one physical address for a given virtual address. It makes no independent
comparison.

With verified constants, `translate` uses arithmetic. Otherwise,
[`_walked_unless_proven`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L491)
tries a verified walk first. If the walk succeeds, the translator returns that result without
computing a second address. It falls back to arithmetic only if the walk declines and the
required constants are available. Consequently, `translate` cannot detect disagreement between
the two methods.

Two other operations in the translator compare the walk with the calculated address. The first
is `in_image_by_walk`, which the `modules` recovery uses as shown in the table below. The
second,
[`_agreeing_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L629),
tests `walk(va) == va − image_delta` within
[`with_measured_image_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L410)
after the walker has been attached
([`translation.py#L204`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L204)).
This check requires both a measured image window and a known image delta
([`_contiguous_image_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L421)).
Only the module region in an arm64 note supplies the required window.

The comparison begins at the page containing `init_task`. If the paging format describes execute
permission, the check advances one leaf mapping at a time. Otherwise, it advances by one page.
The first page for which the results differ defines `image_end`. This boundary determines where
the walk takes precedence. It does not decide whether an individual address is valid.

![After masking tag bits, translate rejects non-kernel addresses and checks the linear, image and vmalloc ranges in order. With verified constants it uses arithmetic. Otherwise it tries a walker first without comparing results. On arm64 a separate check starts at the page containing init_task and advances by leaf mapping until the walk differs from va − image_delta. This page defines image_end.](../assets/diagrams/address-frames-translate-order.svg)

The remaining comparisons occur in individual recovery methods. Each linked page describes the
corresponding check.

| Route | What is compared | On a mismatch |
|---|---|---|
| [`modules`](../no-kallsyms/symbols/modules.md#the-ring-walk) ring members | For an address in the image window, [`in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L475) checks `walk(va) == va − image_delta`. If the address is unmapped, the window alone determines membership. | The address lies outside the image. The image residency check therefore permits it as a possible ring member. |
| [`idt_table`](../no-kallsyms/symbols/idt_table.md#the-page-carve) carve and the `idt_descr` table page | The function [`_image_round_trip`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L270) tests `translate(phys + image_delta) == phys`. | The carve supplies no result. The descriptor method rejects the page because it lies outside the kernel image. |
| [`module_kset`](../no-kallsyms/symbols/module_kset.md#the-ring-test-and-the-image-round-trip) slots | The function [`_is_the_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L261) checks the raw walk with `walk(slot.va) == slot.phys`. | Discard the slot. Exactly one slot must pass. |
| [Walker self-test](page-tables.md#the-self-test-walk) | The method [`self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L267) tests `walk(init_task VA) == init_task phys` ([`translation.py#L289`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L289), [`paging_root.py#L160`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L160), [`layout/reads.py#L675`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L675)). | Synthesis omits the walker, leaving vmalloc inaccessible. The paging-root report marks the root as unverified. Layout recovery refuses a named root and discards a derived candidate. |

The round trip for `idt_table` calls `translate`. The code therefore describes it as a test of
regime membership
([`_recover_hardware_anchor_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L90)).
Below `image_end` in a measured window, the same arithmetic converts the address in both
directions. The equality then holds by construction. The check can fail if `phys + image_delta`
falls outside the image or if a walk maps the address elsewhere.

A scan of `.data` also yields no direct comparison with a walk. The checks that establish the
result depend on the symbol.

- For [`iomem_resource`](../no-kallsyms/symbols/iomem_resource.md#corroboration),
  [`init_pid_ns`](../no-kallsyms/symbols/init_pid_ns.md#two-agreeing-readings) and
  [`init_user_ns`](../no-kallsyms/symbols/init_user_ns.md#the-residency-gate-and-two-agreeing-readings),
  at least two independent readings must agree and no other available reading may contradict
  them
  ([`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)).
  Each reading must first pass the [residency gate](../reference/glossary.md#residency-gate).
- For [`init_mm`](../no-kallsyms/symbols/init_mm.md#confirming-a-candidate), the `pgd` member
  must equal the runtime address of `swapper_pg_dir` published in the vmcoreinfo note. If that
  symbol is unavailable, only one candidate root may pass the walker's
  [self-test](../reference/glossary.md#self-test). In either case, exactly one candidate with
  that `pgd` must head its own `mmlist`.
- For [`modules`](../no-kallsyms/symbols/modules.md#confirming-a-nomination), Pakunoda verifies
  the ring. It uses the walker to reach module space while traversing the list.
- For a value published solely through
  [`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187),
  the only check at publication is image residency
  ([`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)).
  Examples include `init_nsproxy`, `init_fs` and `init_cred` obtained from pointers in
  `init_task`, as well as the reconciled `idt_table`.

Before assigning addresses to names from `__ksymtab`, Pakunoda checks the image delta by reading
known values at `init_task` and the release strings. If none of these names can be checked, it
uses the delta without verification. See
[The vetted carve delta](kaslr.md#the-vetted-carve-delta).

**Why.** An independent comparison requires two results. In most cases, `translate` has only one
reliable source. It uses the walk where the arithmetic is uncertain and the calculation where
the constants are verified.

The additional checks address specific ambiguities. A module can occupy part of a derived image
window, and a reused `__init` page can have two virtual addresses. A walker can also depend on
an assumed root and depth.

**Worked example.** We measured the values in
[`test_translate_past_image_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate_past_image_end.py#L18)
on an arm64 v6.1 image. Here, the module region in the note determines the window. The image
delta is `0xffff7ffe34400000`, and the walk places `image_end` at `0xffff800009ae0000`.

The address `0xffff800009898c80` of `init_task` lies below this boundary. Subtraction alone
gives `0x1d5498c80`. A `bpf_prog` at `0xffff800009b4d000` lies above `image_end`. The translator
first tries the walk, which yields `0x101ce3000`. Only if the walk failed would `translate` use
the calculated value `0x1d574d000`. It never compares the two results.

On x86_64, Pakunoda always derives the window. An attached walker therefore takes precedence for
every image address. With the illustrative delta of `0xffffffff24000000` from the previous
example, a `module_kset` slot at `0xffffffff9b1e4a80` passes its separate check only if the raw
walk returns `0x771e4a80`.

**Pinned by.** [`TestTranslatePastImageEnd` and `TestMeasuredImageEnd`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate_past_image_end.py#L78),
[`TestInImageByWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L102),
[`TestHardwareAnchorTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L286),
[`test_a_slot_that_fails_the_image_round_trip_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L395),
[`TestBuildVerifiedWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L157)
and [`TestCorroborate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L258).

### Into the ISF: de-shift to the link frame

**What is read.** Pakunoda uses the decoded [kallsyms](../reference/glossary.md#kallsyms) table
in its original frame and the slide.

**The check.** The function
[`deshift_and_report`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L224)
obtains the [link base](../reference/glossary.md#link-base) from the architecture through
`resolve_kimage`. It subtracts the slide from each kernel address
([`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)),
wraps the result to the pointer width and applies the mask. Other values, e.g. per-CPU offsets,
remain unchanged. The inverse operation,
[`reshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L843),
allows Pakunoda to compare a link address with a pointer in memory.

Three separate metadata fields describe the base and the displacement.

| Key | Meaning |
|---|---|
| `kallsyms_base_frame` | The frame of the kallsyms base word (`link`, `runtime` or `unknown`). |
| `kallsyms_kaslr_shift` | The slide reported when converting kallsyms addresses to the link frame. A runtime-frame table gives a measurement. A link-frame table gives an assumed `0` or the note's `KERNELOFFSET` if accepted. A value of `null` means that `resolve_kimage` declined. |
| `kaslr_shift` | The slide adopted for the run. It can come from kallsyms, the vmcoreinfo `KERNELOFFSET` or, during donor selection, the donor witnesses. |

If kallsyms uses a link-time base, the addresses are already in the link frame. The
[de-shift](../reference/glossary.md#de-shift) then yields an assumed zero. Pakunoda reports
*"Symbol addresses come from a link-time base, so the reported KASLR shift of 0 is an
assumption, not a measurement"*
([`base_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L179)).

For such a table, Pakunoda leaves the link addresses unchanged. If the checks on the
[vmcoreinfo page](vmcoreinfo.md#gates-each-consumer-adds) pass, it can adopt the note's
`KERNELOFFSET`
([`_external_slide_on_offer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L279)).
Before publishing kernel addresses recovered from memory, Pakunoda removes the slide. All symbol
addresses thus use the same frame. Physical scan results, e.g. the location of a banner, remain
physical.

**Why.** Volatility expects link-time addresses and adds the same displacement to each symbol.
On x86, Volatility 3 v2.28.0 first tries the VMCOREINFO stacker, which reads `KERNELOFFSET` from
the note
([`LinuxIntelVMCOREINFOStacker`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L222-L223)).
Otherwise, the Intel stacker measures the displacement from `init_task`
([`find_aslr`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L116),
[`#L176-L184`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L176-L184)).
If a profile mixes address frames, Volatility can read the wrong locations without reporting an
error.

![On x86_64, the slide relates link-time and runtime addresses. The image delta relates runtime and physical addresses. RANDOMIZE_MEMORY independently moves the direct map of all RAM.](../assets/diagrams/kaslr-slide.svg)

**Worked example** (illustrative). The decoded kallsyms table gives runtime addresses of
`0xffffffff9ac0c140` for `init_task` and `0xffffffff99200000` for `_text`. Subtracting the
x86_64 link base of `0xffffffff81000000` from `_text` gives a slide of `0x18200000`. Pakunoda
therefore writes `0xffffffff82a0c140` for `init_task` in the ISF. The physical address
`0x76c0c140` remains outside the profile.

**Where the frame appears in Volatility output.** Pakunoda uses `_stext` or `_text` only to
determine the slide. Neither `deshift_and_report` nor `deshift_va` makes an exception for a
particular symbol, including `sys_call_table`. For a recovered symbol, Pakunoda removes the
slide at publication
([`_adopt_recovered`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/reporting.py#L109)).
Consequently, the kernel addresses in the profile differ from the corresponding runtime
addresses by the slide.

Compare Pakunoda's profile, which uses link addresses, with one that records runtime addresses.
Assume that both profiles contain the same symbols and that Volatility measures the displacement
from `init_task` separately for each profile. Plugins that only access data through these
symbols see the same bytes because Volatility adds the measured displacement before reading
memory.

The `check_syscall` plugin exposes the difference in one column. It reads the unshifted profile
address with `get_symbol(...).address`
([`_get_table_info`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L125-L137))
and prints it as *Table Address*
([`check_syscall.py#L198`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L198),
[`#L209`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L209)).

To read the table itself, the plugin calls `vmlinux.object`
([`#L170-L175`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L170-L175)).
The method `Module.object` adds the module offset
([`contexts/__init__.py#L258-L259`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/contexts/__init__.py#L258-L259)),
so both profiles give the same table contents. The handler addresses come from these bytes. To
look up the handler names, Volatility subtracts the offset again
([`#L335`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/contexts/__init__.py#L335)).
All columns therefore agree except *Table Address*, which differs by exactly the slide.

![check_syscall with a link-frame profile and a running-kernel profile, when Volatility measures each profile's offset from init_task: the Table Address column differs by the slide, while the table read, the handler addresses and the handler names agree](../assets/diagrams/address-frames-syscall-column.svg)

**Pinned by.** [`test_deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_deshift.py)
and [`test_live_symbol_frame.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_live_symbol_frame.py).

### Per-CPU symbols: a section offset or a link address

**What is read.** Both the [BTF](../reference/glossary.md#btf) `DATASEC` and the `__ksymtab`
carve can identify [Per-CPU variables](../reference/glossary.md#per-cpu-variable) by their byte
offsets in `.data..percpu`. Pakunoda compares these offsets with the symbol table available at
this stage.

**The check.** On x86_64 SMP kernels through v6.14, the linker places this section at virtual
address zero
([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)).
Its offsets therefore correspond to the values required in the profile. From v6.15 onwards,
x86_64 places the section inside the image
([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333)).
If the symbol table places `__per_cpu_start` at a kernel address on x86_64, Pakunoda declines to
add the new DATASEC offsets
([`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)).

On other architectures, each link address is `__per_cpu_start + offset`. To determine the base,
[`establish_percpu_link_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L140)
uses the declared kernel address of `__per_cpu_start`, if available, and every per-CPU variable
for which the symbol table independently supplies a kernel address. Each such variable implies a
base of `VA − offset`.

All evidence must agree on one page-aligned base. Pakunoda requires at least
[`MIN_EVIDENCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L43)
(2) pieces of evidence, including the declaration if available
([`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118)).
If the check fails, it discards all pending per-CPU names and issues a single warning
([`_drop_unplaced_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L303)).

**Why these values.** The kernel aligns the section to a page
([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)),
so an unaligned base is invalid. Requiring two observations prevents one coincidental name match
from determining the frame. The code explains this choice but gives no calibration.

**Pinned by.** [`TestSettleBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_settle.py#L21).

### What "normalise" means

Pakunoda uses specific terms for operations on addresses. To *mask* a pointer is to remove its
tag bits (`mask_pointer`). We *de-shift* an address by subtracting the slide and *re-shift* it
by adding the slide. To *translate* a virtual address is to obtain its physical address.

In the frame code, "normalise" occurs only in the docstring of `_external_slide_on_offer`
([`deshift.py#L288`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L288)).
Here, "as `base_provenance` normalised it" refers to the frame label. The function
`base_provenance` reads the scan's `base_frame` entry as a string and supplies `unknown` for a
missing entry
([`deshift.py#L191`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L191)).

Elsewhere in the code, normalisation applies to text or instruction encodings. For example,
`normalise_banner` decodes the banner, removes NUL bytes and trims whitespace before comparison
([`profile_selector.py#L368`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L368)).
For a [donor](../reference/glossary.md#donor) candidate, `normalised_release` contains the
release string without the architecture suffix
([`profile_selector.py#L476`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L476)).
In this documentation, "normalise" refers only to the frame entry and to text.

The ISF generator preserves the sizes and field offsets supplied by the source. When it
encounters duplicate definitions, forward declarations, anonymous types or typedefs, it follows
fixed rules to select or add entries. These rules leave the layouts unchanged (see
[Types are not normalised](isf-output.md#types-are-not-normalised)).
