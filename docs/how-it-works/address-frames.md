# Address frames

Every number Pakunoda handles is an address in one of three frames. Mixing them
up is the most common way to read the wrong bytes, so the code and these docs
always say which frame a number is in.

| Frame | Means | Who defines it |
|---|---|---|
| **File offset** | Byte position in the dump file | The acquisition tool's container format |
| **Physical address** | Position in the machine's RAM | The hardware memory map |
| **Kernel virtual address** | The address kernel code uses | The kernel's page tables |

![File offsets map to physical addresses through the container; physical addresses map to kernel virtual addresses through the direct map or the kernel image mapping](../assets/diagrams/address-frames.svg)

The diagram shows a LiME file with two segments. Each segment header places
its data in physical memory, so a hole in RAM costs no file space. Physical
memory then appears twice in kernel space: once in the direct map, which covers
all of RAM, and once more for the kernel image, which has a mapping of its own.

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
  file holds a header between them, so a read must not cross that seam.
- `physical_ranges` lists what is believed to be RAM. `readable_ranges` lists
  everything the file can serve. They differ only for a format that maps
  something other than RAM.

Format detection looks at the path first, then at the magic bytes, and falls
back to raw.

```mermaid
flowchart TD
    path{".vmem with a .vmsn or .vmss<br/>checkpoint beside it?"} -- yes --> vmw["VMware vmem"]
    path -- no --> lime{"starts with LiME magic?"}
    lime -- yes --> l["LiME"]
    lime -- no --> elf{"starts with \x7fELF?"}
    elf -- yes --> e["ELF core"]
    elf -- no --> raw["raw"]
```

### Raw

A raw image is RAM byte for byte: file offset equals physical address. A file
the detector does not recognise is also treated as raw.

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

An ELF core describes memory with `PT_LOAD` program headers. Each carries a
file offset, a size, a virtual address
([`p_vaddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L264))
and a physical address
([`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L265)).
Cores written by kexec or makedumpfile fill in `p_paddr`, and the adapter
trusts it. The adapter reads both 32-bit and 64-bit ELF classes and either byte
order.

`/proc/kcore` is different on older kernels. It describes the kernel's
*virtual* space and leaves every
[`p_paddr`](https://elixir.bootlin.com/linux/v4.6/source/fs/proc/kcore.c#L376)
at zero. Current kernels fill
[`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L405)
for RAM segments. Trusting a zero `p_paddr` would map every segment onto
physical 0, where the first one would win every read.

So when no segment has a physical address but all have a virtual one,
`ELFCoreFormat` anchors the core on the **lowest `p_vaddr`**. On every Linux
port that is the base of the direct map, so subtracting it turns direct-map
virtual addresses back into offsets from the start of RAM. The anchor is read
from the file, not from an architecture table. Only the segments contiguous
with the anchor are reported as RAM. Others, such as a vmalloc or module
segment, stay readable through `readable_ranges` but are not claimed to be RAM,
because their derived physical addresses are an artefact of the anchoring. The
adapter logs a warning naming the anchor whenever it does this.

### VMware vmem

A VMware `.vmem` has no header. It is guest RAM with the holes left out: on a
guest with more than about 3 GiB, RAM is split around the PCI hole below 4 GiB,
and the pieces are stored back to back. File offset therefore stops being
physical address at the first split. Where the pieces go is recorded only in
the sibling `.vmsn` or `.vmss` checkpoint. `core/vmware_format.py` reads that
region table, and `VMwareFormat` turns each region into one segment.

Without a checkpoint beside it, a `.vmem` is read as raw. A checkpoint that
cannot be parsed is an error rather than a silent fallback to raw, because raw
would mistranslate every address above the split.

## From physical address to kernel virtual address

The kernel maps physical memory into its address space in more than one way.
`VirtualTranslator` in
[`core/translate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py)
classifies each kernel virtual address into one of three regimes (`MapRegime`)
and translates it with that regime's rule.

| Regime | Covers | Rule |
|---|---|---|
| `LINEAR` | The direct map of all RAM | `phys = (va - linear_map_base) + phys_offset` |
| `IMAGE` | The statically linked kernel image | `phys = va - image_delta` |
| `VMALLOC` | vmalloc, modules, anything non-linear | No formula. Only a page-table walk answers. |

The window boundaries come from the `ArchDefinition`, not from architecture
names in the code. A field the run does not know is `None`, and the regime that
needs it declines rather than borrowing another regime's constant.

### The direct map

The direct map (also called the linear map) shows all physical memory at a
fixed offset.

- **x86-64.** It starts at
  [`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L42)
  (`0xffff888000000000`) with 4-level paging, or
  [`__PAGE_OFFSET_BASE_L5`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L41)
  with 5-level paging. With a dynamic memory layout the base is the variable
  [`page_offset_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L45),
  which
  [`RANDOMIZE_MEMORY`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2227)
  moves per boot. Physical memory starts at 0, so `phys_offset` is zero.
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

- **x86-64.** The image lives at
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50)
  (`0xffffffff80000000`) plus the KASLR slide. The kernel converts a symbol
  address with
  [`__phys_addr_symbol`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L37-L38):
  subtract `__START_KERNEL_map`, add `phys_base`. One function,
  [`__phys_addr_nodebug`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L22),
  handles both mappings by testing which side of `__START_KERNEL_map` the
  address is on.
- **AArch64.** The image starts at
  [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46),
  just above module space, and the kernel converts with
  [`__kimg_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L336):
  subtract
  [`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L243).
- **x86-32.** There is no separate image mapping:
  [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L20)
  is defined as `__PAGE_OFFSET`, so the image delta is the build's
  `PAGE_OFFSET`.

Pakunoda calls the difference between an image virtual address and its
physical address the *image delta*. On AArch64 the vmcoreinfo note publishes it
as `kimage_voffset`. On x86-64 it is `__START_KERNEL_map - phys_base`. Without a note it is inferred, for example from `init_task`'s
self-referential `list_head`, or measured from the banner: the delta a banner
copy implies must be page-aligned and must place a running `init_task`. See
[KASLR](kaslr.md), [vmcoreinfo](vmcoreinfo.md) and [Linux banner](banner.md).

### vmalloc and module space

Module code, `struct module` and other vmalloc allocations are mapped page by
page. No formula reaches them. The translator recognises the region and
returns `None` unless a page-table walker is attached. A plausible-looking
wrong address is worse than none: a reader that gets `None` knows it cannot
reach the object, while a reader that gets a number believes it.

## Frames in Pakunoda's output

Symbol tables are kept in the **link-time frame** inside the run: the kallsyms
de-shift removes the KASLR slide, and every address carved from memory is
de-shifted the same way so the two halves can be compared. The emitted ISF
keeps that frame, because Volatility expects link-time addresses. Scan results, such as a banner hit, are **physical**
addresses. When a log line or metadata record quotes an address, it names the
frame.
