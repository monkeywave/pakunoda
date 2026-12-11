# Address frames

Every number Pakunoda handles is an address in one of three frames. Mixing them
up is the most common way to read the wrong bytes. For this reason, the code and
these docs always say which frame a number is in.

| Frame | Means | Who defines it |
|---|---|---|
| **File offset** | Byte position in the dump file | The acquisition tool's container format |
| **Physical address** | Position in the machine's RAM | The hardware memory map |
| **Kernel virtual address** | The address kernel code uses | The kernel's page tables |

![File offsets map to physical addresses through the container; physical addresses map to kernel virtual addresses through the direct map or the kernel image mapping; vmalloc and module space need a page-table walk](../assets/diagrams/address-frames.svg)

The diagram shows a [LiME](../reference/glossary.md#lime) file with two segments. Each
segment header places its data in physical memory, so a hole in RAM costs no file space.
Physical memory then appears twice in kernel space. It appears once in the
[direct map](../reference/glossary.md#direct-map), which on a 64-bit kernel covers all of RAM.
It appears once more for the kernel image, which has a mapping of its own.

## From file offset to physical address

`MemoryDump` in
[`core/memory_dump.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py)
maps the dump read-only and hands every read to a `DumpFormat` adapter. Every
scanner and parser asks for a physical address, and the adapter answers with
the file offset. The protocol has three questions:

- `physical_to_file_offset` and `file_offset_to_physical` translate one
  address.
- `segment_extent` says how far a read can go before it reaches the end of a
  file-contiguous segment. Two segments can touch in physical space while the
  file holds a header between them, so one file read stops at that seam.
  `MemoryDump.read` then continues in the next segment and leaves the header out.
- `physical_ranges` lists what is believed to be RAM. `readable_ranges` lists
  everything the file can serve. They differ only for a format that maps
  something other than RAM.

Format detection looks at the path first, then at the magic bytes, and falls
back to raw. The order is fixed
([`_detect_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L944)).
A `.vmem` with a `.vmss` or `.vmsn` beside it comes first
([`format_from_path`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L756)).
The LiME magic in the first four bytes (`EMiL` on disk, read as the little-endian
value `0x4C694D45`) comes next, then `\x7fELF`, then raw
([`detect_format`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L775)).
A format passed explicitly, `MemoryDump(path, fmt)`, skips detection altogether
([`__enter__`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L901)).
That is a Python API argument only: no command-line option sets it, so the CLI always
detects.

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

Pakunoda reads a raw image as RAM byte for byte: file offset equals physical address. A file
the detector does not recognise is also treated as raw.

`RawFormat` is a single segment from physical 0 to the file size
([`RawFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L312)).
Every byte in it is read as memory, zero runs included. Pakunoda gives zero bytes no
special meaning and has no notion of padding. A hole that an acquisition tool filled
with zeros therefore reads exactly like RAM that held zeros. Only an address at or past the end of
the file is out of range.

The segmented formats behave differently at a gap. A physical address that falls between
two LiME or ELF segments is not in the file, and nothing is zero-filled in its place. A
read that starts there raises `OutOfBoundsError` (*"Physical address … is not mapped in
this dump"*). A read that starts inside a segment and runs past its end also raises
`OutOfBoundsError` (*"… leaves the physical range …"*)
([`MemoryDump.read`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L1095),
[`_unmapped`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L992),
[`_span_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L1078)).

Two segments that touch in physical space are read across the seam, without the header
between them. `read_chunk` also crosses such a seam, but at a gap or the end of the file it
returns a short answer instead of raising. It still raises for a start that is not mapped.
Callers that can work without the bytes use
[`read_or_empty`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L730),
which turns any failed read into `b""`.

![Raw: the whole file is one segment and a zero run reads back as zeros at the same physical address. LiME: two segments behind headers with a physical gap between them; a read that starts in the gap, or runs from segment A into it, raises OutOfBoundsError, and read_chunk returns the bytes up to the end of A](../assets/diagrams/address-frames-raw-vs-segments.svg)

Pinned by [`TestRawFormat`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L178),
[`TestDetectFormat`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L444),
[`TestReadStopsAtTheEndOfItsPhysicalRange`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump.py#L1214),
[`test_read_chunk_crosses_a_seam`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump_seams.py#L214),
[`test_read_chunk_still_clamps_at_a_gap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_memory_dump_seams.py#L217),
[`test_vmem_with_checkpoint_maps_regions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L174),
[`test_flat_checkpoint_is_raw`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L194),
[`test_explicit_format_skips_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmware_format.py#L212)
and [`TestReadOrEmpty`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L1690).

### LiME

A LiME file is a sequence of segments. Each starts with a 32-byte little-endian
header: magic, version, physical start and inclusive physical end. The segment
data follows the header directly. The adapter walks the headers and records
`(physical start, physical end, file offset)` for each.

Two details matter in practice. AVML writes RAM as many back-to-back segments
whose physical extents touch exactly. `physical_ranges` reports those merged
into one range, because the machine had one contiguous range, while translation
still goes segment by segment. And a truncated capture declares more than the
file holds. The adapter clamps the last segment to the bytes actually present
and logs a warning, so a scan never "completes" over memory it never read.

### ELF core

An [ELF core](../reference/glossary.md#elf-core) describes memory with `PT_LOAD` program
headers. Each carries a
file offset, a size, a virtual address
([`p_vaddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L264))
and a physical address
([`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L265)).
Cores written by kexec or makedumpfile fill in `p_paddr`, and the adapter
trusts it. The adapter reads both 32-bit and 64-bit ELF classes and either
[byte order](../reference/glossary.md#byte-order).

`/proc/kcore` describes the kernel's *virtual* space. Before v4.11 it leaves every
[`p_paddr`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L376)
at zero. Trusting a zero `p_paddr` maps every segment onto physical 0, where the first one
wins every read. From v4.11 the kernel fills
[`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L405-L409)
for RAM and kernel-text segments, and writes `-1` for every other segment
([`p_paddr`](https://elixir.bootlin.com/linux/v4.11/source/fs/proc/kcore.c#L377-L380) at v4.11).
The adapter uses such `p_paddr` values as given, so it also reports the `-1` segments as
physical memory.

When no segment has a physical address but all have a virtual one,
`ELFCoreFormat` anchors the core on the **lowest `p_vaddr`**. It takes that address as the base
of the direct map, so that subtracting it turns direct-map virtual addresses back into physical
addresses. The anchor is read from the file, not from an architecture table.

Only the segments contiguous with the anchor are reported as RAM. Others, such as a vmalloc
or module segment, stay readable through `readable_ranges`. The adapter does not claim that
they are RAM, because their derived physical addresses are an artefact of the anchoring. The
adapter logs a warning naming the anchor whenever it does this.

The assumption holds when kcore maps low memory as one segment from
[`__va`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L152)`(0)`, as a kernel
built with `CONFIG_HIGHMEM` does. It fails in two cases.

Without `CONFIG_HIGHMEM`, kcore lists each System RAM range as its own segment from v2.6.32
([`walk_system_ram_range`](https://elixir.bootlin.com/linux/v2.6.32/source/fs/proc/kcore.c#L257)).
From v2.6.34, x86 never counts page 0 or the BIOS area from 640 KiB to 1 MiB as RAM
([`trim_bios_range`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/setup.c#L746)).
So on x86_64 the anchor lies above the base of the direct map. In addition, the first gap
between RAM ranges ends the run of segments that count as RAM. On arm64 before v4.11, vmalloc
space ends below the direct map
([`VMALLOC_END`](https://elixir.bootlin.com/linux/v4.10/source/arch/arm64/include/asm/pgtable.h#L34)),
so the anchor lands in module or vmalloc space.

### VMware vmem

A VMware `.vmem` has no header. It is guest RAM with the holes left out. On a
guest with more than about 3 GiB, RAM is split around the PCI hole below 4 GiB.
VMware stores the pieces back to back. File offset therefore stops being
physical address at the first split.

Where the pieces go is recorded only in
the sibling `.vmsn` or `.vmss` checkpoint. `core/vmware_format.py` reads that
region table, and `VMwareFormat` turns each region into one segment.

Without a checkpoint beside it, a `.vmem` goes to the magic-byte sniff. It has no LiME or
ELF magic, so it is read as raw. A checkpoint that records no split leads to the same sniff and
to raw, because such a `.vmem` is flat. A checkpoint that
cannot be parsed is an error rather than a silent fallback to raw, because raw
mistranslates every address above the split.

## From physical address to kernel virtual address

The kernel maps physical memory into its address space in more than one way.
`VirtualTranslator` in
[`core/translate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py)
classifies each kernel virtual address into one of three
[map regimes](../reference/glossary.md#map-regime) (`MapRegime`) and translates it with that
regime's rule.

| Regime | Covers | Rule |
|---|---|---|
| `LINEAR` | The direct map of all RAM | `phys = (va - linear_map_base) + phys_offset` |
| `IMAGE` | The statically linked kernel image | `phys = va - image_delta` |
| `VMALLOC` | vmalloc, modules, anything non-linear | No formula. Only a page-table walk answers. |

The window boundaries come from the `ArchDefinition` or from what the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note publishes, not from architecture names
in the code. A field the run does not
know is `None`. The regime that needs it declines unless a verified walk answers,
and it never borrows another regime's constant.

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

The chart leaves out one exit: an address that is not a kernel address has no regime, and
`translate` returns `None` for it. Where a regime's constants are known but unproven, a
verified page-table walk answers before the arithmetic. The [Details](#details) walk through
each step.

### The direct map

The direct map (also called the linear map) shows all physical memory at a
fixed offset on a 64-bit kernel. On [x86-32](../reference/glossary.md#x86-32) it shows only
low memory, up to
[`MAXMEM`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L51).

- **x86-64.** It starts at
  [`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L42)
  (`0xffff888000000000`; `0xffff880000000000` before v4.20) with 4-level paging, or
  [`__PAGE_OFFSET_BASE_L5`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L41)
  with 5-level paging. With a dynamic memory layout the base is the variable
  [`page_offset_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L45),
  which
  [`RANDOMIZE_MEMORY`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2227)
  moves per boot. The kernel adds no physical offset, because the direct map
  starts at physical 0. Pakunoda's `phys_offset` is not fixed at zero, though:
  see [The linear window, tested first](#the-linear-window-tested-first).
- **AArch64.**
  [`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L45)
  depends on `VA_BITS`, and RAM need not start at physical 0. The kernel's own
  rule is
  [`__lm_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L335):
  subtract `PAGE_OFFSET`, add
  [`PHYS_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L240)
  (`memstart_addr`).

Because the x86-64 base moves per boot, the link-time default is *known but
unproven*. Arithmetic with a wrong base still returns a number that looks like
an address. So where a verified page-table walk is attached, the translator
prefers the walk over the default. See [Page tables](page-tables.md).

### The kernel image mapping

The kernel's code and static data are mapped a second time, at the link
address of the image.

- **x86-64.** The image mapping starts at
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50)
  (`0xffffffff80000000`). The image itself is linked at
  [`__START_KERNEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_types.h#L39),
  `0xffffffff81000000` by default, and runs there plus the [KASLR](../reference/glossary.md#kaslr)
  [slide](../reference/glossary.md#slide). The kernel converts a symbol
  address with
  [`__phys_addr_symbol`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L37-L38):
  subtract `__START_KERNEL_map`, add `phys_base`. One function,
  [`__phys_addr_nodebug`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L22),
  handles both mappings by testing which side of `__START_KERNEL_map` the
  address is on.
- **AArch64.** From v4.6 the image starts at
  [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46),
  just above module space, and the kernel converts with
  [`__kimg_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L336):
  subtract
  [`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L243).
  Before v4.6 the image sits inside the linear map, as on x86-32
  ([`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v4.5/source/arch/arm64/include/asm/memory.h#L42)).
- **x86-32.** There is no separate image mapping:
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L20)
  is defined as `__PAGE_OFFSET`, so the [image delta](../reference/glossary.md#image-delta) is
  the build's `PAGE_OFFSET`.

Pakunoda calls the difference between an image virtual address and its
physical address the *image delta*. On AArch64 the vmcoreinfo note publishes it
as `kimage_voffset`. On x86-64 it is `__START_KERNEL_map - phys_base`.

The note's delta is one candidate. The run also holds the `__ksymtab` carve's delta, a fixed
build-time delta on x86-32 and the delta the settled
[banner](../reference/glossary.md#banner-linux-banner) implies. It tries them
carve first and keeps the first that places a running `init_task`
([`_image_delta_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L310)).
If none does, a sweep infers the delta from `init_task`'s self-referential
`list_head` fields. See [KASLR](kaslr.md) and [vmcoreinfo](vmcoreinfo.md).

To choose among banner copies, a copy's delta must be page-aligned, and the one copy
whose delta places a running `init_task` wins. With no such copy or several, the
best-ranked copy stands. See [Linux banner](banner.md).

### vmalloc and module space

Module code, `struct module` and other vmalloc allocations are mapped page by
page. No formula reaches them. The translator recognises the region and
returns `None` unless a page-table walker is attached. The exception is module
memory inside a derived image window, which is classified as image memory; see
[The image window, tested second](#the-image-window-tested-second). A plausible-looking
wrong address is worse than none. A reader that gets `None` knows it cannot
reach the object, while a reader that gets a number believes it.

## Details

The chart in [From physical address to kernel virtual address](#from-physical-address-to-kernel-virtual-address)
classifies one address. The four steps below follow it. The fifth says whether Pakunoda ever
compares the answer with a second translation. The rest say how Pakunoda moves the answer
between frames on the way into the [ISF](../reference/glossary.md#isf). Each step names what
is read, the exact check,
where every bound comes from, and which test pins it. The constants link to their rows in
[Thresholds](../reference/thresholds.md).

Three words recur, and the code uses each in one sense only:

- The **[link frame](../reference/glossary.md#link-frame)** is where the linker placed a
  symbol, as `System.map` and the ISF record it (`FRAME_LINK`,
  [`deshift.py#L63`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L63)).
- The **live frame**, called `FRAME_RUNTIME` in the code, is where the running kernel uses
  the symbol. It differs from the link frame by the [slide](../reference/glossary.md#slide).
- A **physical address** is a position in RAM. A live image address becomes one by
  subtracting the [image delta](../reference/glossary.md#image-delta). The slide and the
  image delta are different numbers. The slide moves virtual addresses only, while the
  delta also absorbs where the image was loaded in RAM.

### Masking and the kernel-address test

**What is read.** The address alone.

**The check.** [`regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L502)
first strips tag bits with `ArchDefinition.mask_pointer`, then asks `is_kernel_va`. An
address that is not a kernel address has no regime, and `translate` returns `None`.
`mask_pointer` is the identity on x86. On arm64 it forces bits 56–63 to ones
([`mask_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L729)).

**Why this value.** `CONFIG_KASAN_SW_TAGS` and MTE store a tag in the top byte, which the
CPU's Top Byte Ignore skips. As a result, a tagged and an untagged pointer name the same
memory. Comparing a tagged pointer with a window rejects a valid address.

**Worked example** (illustrative). On arm64, `0x3fff000001234568` masks to
`0xffff000001234568`, which then lies in the 48-bit linear window of a v5.4 or later kernel,
`0xffff000000000000`–`0xffff7fffffffffff`.

**Pinned by.** [`TestTaggedPointers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L503)
and [`TestDeclining`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L474).

### The linear window, tested first

**What is read.** The architecture's [direct-map](../reference/glossary.md#direct-map)
window for the run's address width, settled once when the translator is built.

**The check.** `linear[0] <= va <= linear[1]` gives `LINEAR`
([`translate.py#L521`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L521)).
`translate` then computes `(va − linear_map_base) + phys_offset`, unless a verified walker
is attached and the base is unproven. In that case the walk answers first, and `translate`
uses the arithmetic only when the walk declines
([`_walked_unless_proven`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L491)).
`for_dump` always marks the base unproven, because it is the link-time default.

| Architecture | Window | Base the arithmetic uses |
|---|---|---|
| x86_64, 4-level | `0xffff880000000000`–`0xffffc87fffffffff` | `0xffff888000000000`, the v4.20 default, for every release; `RANDOMIZE_MEMORY` moves it per boot |
| x86_64, LA57 | `0xff11000000000000`–`0xff90ffffffffffff` | none: only a walk answers |
| arm64, 48 or 39 bits | `PAGE_OFFSET` to `PAGE_END − 1` | `PAGE_OFFSET` |
| x86_32 | `0xc0000000` up to [`0xcfff0000`](../reference/thresholds.md#x86-32-lowmem-ceiling), exclusive | `PAGE_OFFSET`, `0xc0000000` |

Every row then adds `phys_offset`. It is the note's `PHYS_OFFSET` where the note publishes
one, which only arm64 notes do. Otherwise it is the lowest physical address in the dump, on
every architecture
([`_dump_translator`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L107)).
The x86 kernels add nothing, so on an x86 dump whose first range starts above 0 the
arithmetic is off by that start. An attached verified walker still answers first, because
the base is unproven.

**Why these bounds.** The x86_64 floor is the 4-level
[`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v4.19/source/arch/x86/include/asm/page_64_types.h#L41)
of kernels before v4.20, so 3.10 kernels are covered
([`translate.py#L51`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L51)).
The [LA57](../reference/glossary.md#la57) window is `__PAGE_OFFSET_BASE_L5` plus `2**55 − 1`
([`translate.py#L57`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L57)).
That floor is the value from v4.20; up to v4.19 the constant is `0xff10000000000000`
([`__PAGE_OFFSET_BASE_L5`](https://elixir.bootlin.com/linux/v4.19/source/arch/x86/include/asm/page_64_types.h#L40)),
below the window.
LA57 has no default base because every LA57 kernel can randomise it, and arithmetic with a
wrong base still returns a number that looks right. The x86_32 ceiling is the lowest
`high_memory` measured across the corpus; above it an address is walked or declined.

Linear goes first because on arm64 the linear map sits below the image and on x86_64 between
the direct-map floor and the image. Ordering by range therefore serves both. The arm64 rows are
the layout from v5.4. Before v5.4 the linear map is the upper half of kernel space, above the image
([`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v5.3/source/arch/arm64/include/asm/memory.h#L42)), and Pakunoda does not
model that layout.

**Worked example** (illustrative). `0xffff888012345678` on a 4-level x86_64 kernel is
`LINEAR`. With no walker it translates to `0x12345678`. On a kernel whose
`page_offset_base` was randomised to `0xffff9a0000000000`, that arithmetic is wrong,
which is why a verified walk goes first.

**Pinned by.** [`TestTheDefect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L132),
[`TestTheLA57Defect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L154)
and [`TestUnprovenLinearDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L774).

### The image window, tested second

**What is read.** The [kernel-image window](../reference/glossary.md#kernel-image-window).
Pakunoda measures it when the note publishes the arm64 module region. Otherwise it derives
the window from the architecture and moves it by a known slide where the port declares a
KASLR ceiling
([`runtime_kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L731)).

**The check.** `image[0] <= va <= image[1]`, both bounds inclusive, gives `IMAGE`
([`translate.py#L525`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L525)).
`translate` computes `va − image_delta`. However, a verified walk goes first when the window
was derived or the address lies at or above the measured end of the image
([`translate.py#L559`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L559)).
A negative result is not an answer.

On x86_32 the linear window contains the image window,
so `regime` calls image addresses `LINEAR`. Consumers that need "is this in the image" ask
`in_image_window` or
[`in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L475)
instead.

**Why these bounds.** On x86_64 the window is
[`0xffffffff80000000`](../reference/thresholds.md#x86-64-text-window-low) up to
[`0xffffffffc0000000`](../reference/thresholds.md#x86-64-text-window-high), exclusive:
[`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50)
plus the 1 GiB
[`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96)
of a `CONFIG_RANDOMIZE_BASE` build. KASLR moves the image inside that range, so the window
does not move. The other architectures' bounds are in the
[`init_cred` window table](../no-kallsyms/symbols/init_cred.md#the-residency-gate).

!!! warning "The x86_64 overlap between image and module space"
    Module space starts at
    [`MODULES_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L194),
    `__START_KERNEL_map + KERNEL_IMAGE_SIZE`. On a build with a 512 MiB
    [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L98),
    that address is [`0xffffffffa0000000`](../reference/thresholds.md#x86-64-modules-low). The
    range `0xffffffffa0000000`–`0xffffffffc0000000` is therefore module space there but image
    space on a 1 GiB build. Pakunoda classifies that range as **image first**, in `regime`,
    `in_image_window` and the module-list recovery, and none of the three asks a walk.

    Two consumers do. `translate` asks a verified walk first for every address in a
    derived window. `in_image_by_walk` rejects an address that the walk maps anywhere
    other than `va − image_delta`.

    The image-first rule is correct on every build whose `KERNEL_IMAGE_SIZE`
    is 1 GiB, which is every `CONFIG_RANDOMIZE_BASE` build from v4.7 on
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.7/source/arch/x86/include/asm/page_64_types.h#L51)).
    It is wrong on every build with a smaller size. Those are 3.10–3.13, where the size is
    512 MiB unconditionally
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v3.13/source/arch/x86/include/asm/page_64_types.h#L45)),
    and 3.14–4.6 builds whose
    [`CONFIG_RANDOMIZE_BASE_MAX_OFFSET`](https://elixir.bootlin.com/linux/v4.6/source/arch/x86/include/asm/page_64_types.h#L53)
    is below 1 GiB. Kernels built without `CONFIG_RANDOMIZE_BASE` also have a smaller size.

    The release is not evidence of the size: a backported KASLR can give a 3.10 kernel 1 GiB. From v4.10
    the kernel states the size as `NUMBER(KERNEL_IMAGE_SIZE)` in vmcoreinfo
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L340)), but nothing reads it yet
    ([`x86_64.py#L79`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L79)).

![Three schematic address lines: the x86_64 1 GiB window from __START_KERNEL_map, whose upper half is module space on a 512 MiB build; the arm64 window from KIMAGE_VADDR; and the x86_32 window inside the direct map, below vmalloc](../assets/diagrams/kernel-image-window.svg)

**Worked example** (illustrative). An x86_64 kernel with slide `0x18200000` and
`phys_base` `0x5c000000` has image delta
`0xffffffff80000000 − 0x5c000000 = 0xffffffff24000000`. `init_task` links at
`0xffffffff82a0c140` and runs at `0xffffffff9ac0c140`; its physical address is
`0xffffffff9ac0c140 − 0xffffffff24000000 = 0x76c0c140`. The translator also classifies a
module pointer `0xffffffffa0123000` as `IMAGE`. With a walker attached the walk decides,
and on a 512 MiB build it maps elsewhere, so `in_image_by_walk` answers no.

**Pinned by.** [`TestInImageByWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L102),
the overlap test in
[`test_module_va_range.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_module_va_range.py#L99)
and [`TestInferredImageDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L738).

### Everything else: vmalloc, walk only

**What is read.** The published vmalloc bounds when the note states both, and the attached
walker. Only arm64 notes from v5.18 to v6.8 state both
([`VMALLOC_START`](https://elixir.bootlin.com/linux/v5.18/source/arch/arm64/kernel/crash_core.c#L25)); from v6.9 the note
states only [`VMALLOC_END`](https://elixir.bootlin.com/linux/v6.9/source/arch/arm64/kernel/vmcore_info.c#L26).

**The check.** A kernel address in neither window is `VMALLOC`. With published bounds, an
address outside them has no regime at all
([`translate.py#L529`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L529)).
`translate` answers only through `walker.walk`, and returns `None` without a walker.
[`with_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L396)
itself checks nothing. The pipeline hands it only a walker that has passed
`PageTableWalker.self_test`
([`_with_measured_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L198)).

**Why.** Module code, `struct module` and vmalloc allocations are mapped page by page, so
no formula reaches them. The walk's root is `swapper_pg_dir`, which the pipeline recovers
with the image-and-linear translator, so the walk can only be added afterwards.

![x86_64 four-level page walk from the root through four table levels to a 4 KiB page, or to a 2 MiB page when the PMD descriptor has the PS bit set](../assets/diagrams/page-walk.svg)

**Pinned by.** [`TestWalkerMakesVmallocAnswerable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L661).

### Comparing a translation with an established one {#comparing-translations}

**What is read.** Nothing beyond what the three steps above read. This step answers a
question the chart leaves open: is a translated address checked against a second,
established translation before it is used?

**The check.** Not inside
[`translate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L534).
It returns one physical address per virtual address and compares it with nothing.

In each regime `translate` picks one source.
Where the regime's constants are proven it uses the arithmetic.
Where they are not, [`_walked_unless_proven`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L491)
asks the verified walker first, and the arithmetic answers only when the walk declines. The
walked answer replaces the arithmetic one, so a disagreement between the two is never seen
there.

The translator compares a walk with the arithmetic in two places, and neither is inside
`translate`. `in_image_by_walk` does it for the `modules` route in the table below.
[`_agreeing_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L629)
tests `walk(va) == va − image_delta` inside
[`with_measured_image_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L410),
once a walker is attached
([`translation.py#L204`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L204)).
It runs only when the image window was measured and the image delta is known
([`_contiguous_image_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L421)).
Only an arm64 note's module region measures the window.

The comparison starts at `init_task`'s page. Where the paging format states execute
permission it steps one leaf mapping at a time, otherwise one page. The first page where the
two disagree becomes `image_end`. That comparison decides where walking starts. It accepts or
rejects no address.

![translate masks the tag bits, returns None for a non-kernel address, then tests the linear window, the image window and vmalloc in order; proven constants use the arithmetic, unproven ones ask an attached walker first, and the two answers are never compared. Below, an arm64 run measures image_end from init_task's page, one leaf mapping at a time, as the first page where the walk and va − image_delta disagree](../assets/diagrams/address-frames-translate-order.svg)

Every other comparison belongs to one recovery route and is described on that route's page:

| Route | What is compared | On a mismatch |
|---|---|---|
| [`modules`](../no-kallsyms/symbols/modules.md#the-ring-walk) ring members | [`in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L475): for an address in the image window, `walk(va) == va − image_delta`; an unmapped address keeps the window's answer | the address is not image memory, so image residency does not reject it as a ring member |
| [`idt_table`](../no-kallsyms/symbols/idt_table.md#the-page-carve) carve and the `idt_descr` table page | [`_image_round_trip`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L270): `translate(phys + image_delta) == phys` | the carve is silent; the descriptor route rejects the page as not in the kernel image |
| [`module_kset`](../no-kallsyms/symbols/module_kset.md#the-ring-test-and-the-image-round-trip) slots | [`_is_the_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L261): the raw walk, `walk(slot.va) == slot.phys` | the slot is rejected; exactly one must survive |
| [Walker self-test](page-tables.md#the-self-test-walk) | [`self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py#L267): `walk(init_task VA) == init_task phys` ([`translation.py#L289`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L289), [`paging_root.py#L160`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py#L160), [`layout/reads.py#L675`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L675)) | in synthesis the walker is not attached, and vmalloc stays unanswerable; the paging-root report marks the root unverified; the layout leg refuses a named root and drops a derived candidate |

The `idt_table` round trip goes through `translate`, so the code calls it a regime-membership
test, not a second reading
([`_recover_hardware_anchor_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L90)).
Below `image_end` in a measured window, `translate` is the same arithmetic and the round trip
holds by construction. It fails when `phys + image_delta` is not an image address, or when
`translate` walks there and the walk maps it elsewhere.

An address found by scanning `.data` is not compared with a walk either. It is gated in other
ways, and the strength of the gate depends on the symbol:

- [`iomem_resource`](../no-kallsyms/symbols/iomem_resource.md#corroboration),
  [`init_pid_ns`](../no-kallsyms/symbols/init_pid_ns.md#two-agreeing-readings) and
  [`init_user_ns`](../no-kallsyms/symbols/init_user_ns.md#the-residency-gate-and-two-agreeing-readings)
  need at least two independent readings that agree, and no answering reading disagrees
  ([`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)),
  each first passing the [residency gate](../reference/glossary.md#residency-gate).
- [`init_mm`](../no-kallsyms/symbols/init_mm.md#confirming-a-candidate) is confirmed when its
  `pgd` equals vmcoreinfo's `swapper_pg_dir`. Without the note, it is confirmed when its `pgd`
  is the only candidate root a walker [self-test](../reference/glossary.md#self-test) accepts. In both
  cases exactly one candidate with that `pgd` must head its own `mmlist`.
- [`modules`](../no-kallsyms/symbols/modules.md#confirming-a-nomination) needs a ring proof,
  and the ring walk reaches module space through the walker.
- A value published through
  [`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187)
  alone has image residency as its only gate there
  ([`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)).
  Such values include `init_nsproxy`, `init_fs` and `init_cred` read from `init_task`'s
  pointers, and the reconciled `idt_table`.

Pakunoda vets the image delta itself before it uses the delta to name the `__ksymtab` carve.
It does so by reading known values back at `init_task` and the release strings. When none of
those names is
checkable, the delta is used unvetted; see
[The vetted carve delta](kaslr.md#the-vetted-carve-delta).

**Why.** A comparison needs two independent answers, and `translate` rarely has both. It
trusts the walk exactly where the arithmetic is unproven, and the arithmetic where it is
proven. The routes that do compare are the ones whose objects defeat the arithmetic in a
known way. Two such cases are module memory inside a derived image window and a recycled
`__init` page with two virtual identities. The third case is a walker whose depth and root are
assumptions.

**Worked example** (measured on an arm64 6.1 image; the values are the constants of
[`test_translate_past_image_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate_past_image_end.py#L18)).
The note's module region measures the window, the image delta is `0xffff7ffe34400000` and
the walk measures `image_end` at `0xffff800009ae0000`. `init_task` at `0xffff800009898c80`
translates by arithmetic alone to `0x1d5498c80`; no walk is asked. A `bpf_prog` at
`0xffff800009b4d000` lies above `image_end`, so the walk answers first and returns
`0x101ce3000`. `translate` uses the arithmetic value `0x1d574d000` only if the walk declines,
and the two are never compared.

On x86_64 the window is always derived, so every image address is walked first. With the
illustrative delta `0xffffffff24000000` from the image window step, a `module_kset` slot at
`0xffffffff9b1e4a80` survives only if the raw walk returns `0x771e4a80`.

**Pinned by.** [`TestTranslatePastImageEnd` and `TestMeasuredImageEnd`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate_past_image_end.py#L78),
[`TestInImageByWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L102),
[`TestHardwareAnchorTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L286),
[`test_a_slot_that_fails_the_image_round_trip_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L395),
[`TestBuildVerifiedWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_walker.py#L157)
and [`TestCorroborate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L258).

### Into the ISF: de-shift to the link frame

**What is read.** The [kallsyms](../reference/glossary.md#kallsyms) table in whichever frame
it decoded, and the slide.

**The check.** [`deshift_and_report`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L224)
asks the architecture for the [link base](../reference/glossary.md#link-base)
(`resolve_kimage`) and subtracts the slide from
every kernel address
([`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)),
wrapping to pointer width and masking. A value that is not a kernel address, such as a
per-CPU offset, is returned unchanged. [`reshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L843)
is the inverse, used to compare link-frame symbols with pointers read from memory. The run
records three different answers, and keeps them apart:

| Key | Means |
|---|---|
| `kallsyms_base_frame` | where the kallsyms base word came from: `link`, `runtime` or `unknown` |
| `kallsyms_kaslr_shift` | the slide the de-shift reports: measured for a runtime-frame table, an assumed `0` for a link-frame table, or the note's `KERNELOFFSET` once a link-frame table adopts it; `null` means `resolve_kimage` declined |
| `kaslr_shift` | the slide the run adopted, from kallsyms, from vmcoreinfo's `KERNELOFFSET` or, on the donor leg, from the donor witnesses |

A table decoded against a link-time base is already in the link frame. Its
[de-shift](../reference/glossary.md#de-shift) measures zero, and that zero is an assumption,
not a measurement. The run therefore says
*"Symbol addresses come from a link-time base, so the reported KASLR shift of 0 is an
assumption, not a measurement"*
([`base_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L179)).
Such a table can adopt the note's `KERNELOFFSET` as its slide, under the gates on the
[vmcoreinfo page](vmcoreinfo.md#gates-each-consumer-adds)
([`_external_slide_on_offer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L279)).
Every address carved from memory is de-shifted the same way, so both halves of the table
share one frame. Scan results, such as a banner hit, stay physical.

**Why.** Volatility expects link-time addresses and applies one displacement to every
symbol. On x86, Volatility 3 v2.28.0 first tries its VMCOREINFO stacker, which takes the
note's `KERNELOFFSET`
([`LinuxIntelVMCOREINFOStacker`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L222-L223)).
Otherwise its Intel stacker measures the displacement from `init_task`
([`find_aslr`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L116),
[`#L176-L184`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/automagic/linux.py#L176-L184)).
A table that mixes frames therefore mislocates silently.

![KASLR on x86_64: the kernel image at its link-time, runtime and physical addresses, with the slide between the first two and the image delta between the last two; RANDOMIZE_MEMORY separately moves the direct map, which maps all of RAM](../assets/diagrams/kaslr-slide.svg)

**Worked example** (illustrative). kallsyms decodes `init_task` at the live
`0xffffffff9ac0c140` and `_text` at `0xffffffff99200000`. The x86_64 link base is
`0xffffffff81000000`, so the slide is `0x18200000` and `init_task` is written to the ISF as
`0xffffffff82a0c140`. Its physical address, `0x76c0c140`, never enters the ISF.

**Where the frame shows in Volatility output.** Every symbol goes through the same
de-shift, `sys_call_table` included. Neither `deshift_and_report` nor `deshift_va` exempts any
symbol, and Pakunoda reads `_stext` or `_text` only to measure the slide. A recovered symbol is
de-shifted on publication
([`_adopt_recovered`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/reporting.py#L109)).
Compared with a profile built from the running kernel's addresses, every symbol therefore
differs by the slide.

The comparison below assumes two things. Volatility measures its offset
from `init_task`, so each profile gets the offset that fits it, and both profiles name the
same symbols. A plugin that only reads through a symbol then never shows the difference,
because Volatility adds its measured offset before it reads.

The `check_syscall` plugin shows the difference in one column. It takes the table address
from the profile with `get_symbol(...).address`, unshifted
([`_get_table_info`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L125-L137)),
and prints that value as *Table Address*
([`check_syscall.py#L198`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L198),
[`#L209`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L209)).
It reads the table through `vmlinux.object`
([`#L170-L175`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L170-L175)),
and `Module.object` adds the module's offset
([`contexts/__init__.py#L258-L259`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/contexts/__init__.py#L258-L259)),
so both profiles read the same bytes. The handler addresses come from those bytes, and the
handler names are looked up after the same offset is subtracted again
([`#L335`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/contexts/__init__.py#L335)).
So the two profiles agree in every column except *Table Address*, which differs by exactly
the slide.

![check_syscall with a link-frame profile and a running-kernel profile, when Volatility measures each profile's offset from init_task: the Table Address column differs by the slide, while the table read, the handler addresses and the handler names agree](../assets/diagrams/address-frames-syscall-column.svg)

**Pinned by.** [`test_deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_deshift.py)
and [`test_live_symbol_frame.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_live_symbol_frame.py).

### Per-CPU symbols: a section offset or a link address

**What is read.** [Per-CPU variables](../reference/glossary.md#per-cpu-variable) named by
their byte offset into `.data..percpu`, from the [BTF](../reference/glossary.md#btf)
`DATASEC` or the `__ksymtab` carve, and the symbol table built so far.

**The check.** On x86_64 SMP kernels up to v6.14 the section is linked at virtual address zero
([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)),
so the offset is already what the profile carries. From v6.15 x86_64 links it inside the image
([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333)).
If the table declares a kernel-address `__per_cpu_start` on x86_64, the run adopts no per-CPU
offset at all
([`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)).

Elsewhere the value is `__per_cpu_start + offset`.
[`establish_percpu_link_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L140)
settles `__per_cpu_start` from a declared kernel-address `__per_cpu_start` and every per-CPU
variable already at a kernel address, each implying `VA − offset`. All evidence must name
one base, there must be at least
[`MIN_EVIDENCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L43),
2 pieces, and the base must be page-aligned
([`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118)).
After a refusal no per-CPU offset is published: every pending name is dropped under one
warning
([`_drop_unplaced_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L303)).

**Why these values.** [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
aligns the section to a page, so an unaligned base is wrong. Two pieces of evidence, so one
name collision cannot set the frame on its own; the code gives that reason and no
calibration.

**Pinned by.** [`TestSettleBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_settle.py#L21).

### What "normalise" means

Pakunoda never normalises an address. The address operations have their own names:
*mask* (strip tag bits, `mask_pointer`), *de-shift* and *re-shift* (remove or add the slide)
and *translate* (to physical). In the frame code the word appears once, in the docstring of
`_external_slide_on_offer`
([`deshift.py#L288`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L288)):
the frame is used "as `base_provenance` normalised it". That means `base_provenance` reads the
scan's `base_frame` entry as a string and turns a missing entry into `unknown`
([`deshift.py#L191`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L191)).

Elsewhere "normalise" applies to text or instruction encodings, never to addresses. For
example, `normalise_banner` decodes a banner,
drops NUL bytes and trims whitespace before two banners are compared
([`profile_selector.py#L368`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L368)).
Similarly, a [donor](../reference/glossary.md#donor) candidate's `normalised_release` is its
release string with the architecture suffix stripped
([`profile_selector.py#L476`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L476)).
These docs use the word only in those two senses: the frame entry and text.

Types are not normalised either. The ISF generator copies every size and field offset as its
source states it. Where a name has several definitions, a forward declaration, no name or a
typedef, a fixed rule adds or picks an entry instead. It never edits a layout
([Types are not normalised](isf-output.md#types-are-not-normalised)).
