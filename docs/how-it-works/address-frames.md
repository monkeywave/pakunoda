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
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    P{.vmem, checkpoint?} -->|yes| V[VMware vmem]
    P -->|no| M(read magic bytes)
    M -->|LiME magic| L[LiME]
    M -->|ELF magic| E[ELF core]
    M -->|anything else| R[raw]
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

Where a regime's constants are known but unproven, a verified page-table walk answers
before the arithmetic. The [Details](#details) walk through each step.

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

## Details

The chart in [From physical address to kernel virtual address](#from-physical-address-to-kernel-virtual-address)
classifies one address. The five steps below follow it, then say how the answer is moved
between frames on the way into the ISF. Each step names what is read, the exact check,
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
  image delta are different numbers: the slide moves virtual addresses only, while the
  delta also absorbs where the image was loaded in RAM.

### Masking and the kernel-address test

**What is read.** The address alone.

**The check.** [`regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L502)
first strips tag bits with `ArchDefinition.mask_pointer`, then asks `is_kernel_va`. An
address that is not a kernel address has no regime, and `translate` returns `None`.
`mask_pointer` is the identity on x86. On arm64 it forces bits 56–63 to ones
([`mask_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L729)).

**Why this value.** `CONFIG_KASAN_SW_TAGS` and MTE store a tag in the top byte, which the
CPU's Top Byte Ignore skips, so a tagged and an untagged pointer name the same memory.
Comparing a tagged pointer with a window would reject a valid address.

**Worked example** (illustrative). On arm64, `0x3fff800001234568` masks to
`0xffff800001234568`, which then lies in the 48-bit linear window.

**Pinned by.** [`TestTaggedPointers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L503)
and [`TestDeclining`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L474).

### The linear window, tested first

**What is read.** The architecture's [direct-map](../reference/glossary.md#direct-map)
window for the run's address width, settled once when the translator is built.

**The check.** `linear[0] <= va <= linear[1]` gives `LINEAR`
([`translate.py#L521`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L521)).
`translate` then computes `(va − linear_map_base) + phys_offset`, unless a verified walker
is attached and the base is unproven: then the walk answers first, and the arithmetic is
used only when the walk declines
([`_walked_unless_proven`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L491)).
`for_dump` always marks the base unproven, because it is the link-time default.

| Architecture | Window | Base the arithmetic uses |
|---|---|---|
| x86_64, 4-level | `0xffff880000000000`–`0xffffc87fffffffff` | `0xffff888000000000`; `RANDOMIZE_MEMORY` moves it per boot |
| x86_64, LA57 | `0xff11000000000000`–`0xff90ffffffffffff` | none: only a walk answers |
| arm64, 48 or 39 bits | `PAGE_OFFSET` to `PAGE_END` | `PAGE_OFFSET`, plus the note's `PHYS_OFFSET` |
| x86_32 | `0xc0000000` to [`0xcfff0000`](../reference/thresholds.md#x86-32-lowmem-ceiling) | `PAGE_OFFSET`, `0xc0000000` |

**Why these bounds.** The x86_64 floor is the pre-4.15 fixed `PAGE_OFFSET`, so 3.10 kernels
are covered, and the LA57 window is `__PAGE_OFFSET_BASE_L5` plus `2**55 − 1`
([`translate.py#L51`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L51)).
LA57 has no default base because every LA57 kernel can randomise it, and arithmetic with a
wrong base still returns a number that looks right. The x86_32 ceiling is the lowest
`high_memory` measured across the corpus; above it an address is walked or declined.
Linear goes first because on arm64 the linear map sits below the image and on x86_64 between
the direct-map floor and the image, so ordering by range serves both.

**Worked example** (illustrative). `0xffff888012345678` on a 4-level x86_64 kernel is
`LINEAR`. With no walker it translates to `0x12345678`. On a kernel whose
`page_offset_base` was randomised to `0xffff9a0000000000`, that arithmetic would be wrong,
which is why a verified walk goes first.

**Pinned by.** [`TestTheDefect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L132),
[`TestTheLA57Defect`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L154)
and [`TestUnprovenLinearDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L774).

### The image window, tested second

**What is read.** The [kernel-image window](../reference/glossary.md#kernel-image-window):
measured when the note publishes the arm64 module region, otherwise derived from the
architecture and moved by a known slide where the port declares a KASLR ceiling
([`runtime_kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L731)).

**The check.** `image[0] <= va <= image[1]`, both bounds inclusive, gives `IMAGE`
([`translate.py#L525`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L525)).
`translate` computes `va − image_delta`, but a verified walk goes first when the window was
derived or the address lies at or above the measured end of the image
([`translate.py#L559`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L559)).
A negative result is not an answer. On x86_32 the linear window contains the image window,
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
    [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L98)
    that is [`0xffffffffa0000000`](../reference/thresholds.md#x86-64-modules-low), so
    `0xffffffffa0000000`–`0xffffffffc0000000` is module space there but image space on a
    1 GiB build. Pakunoda classifies that range as **image first**, in `regime`,
    `in_image_window` and the module-list recovery. Only a verified walk overrides it: a
    walk that maps the address anywhere other than `va − image_delta` proves it is not
    image memory. This is correct on every build whose `KERNEL_IMAGE_SIZE` is 1 GiB, which
    is every `CONFIG_RANDOMIZE_BASE` build from v4.8 on. It is wrong only on 512 MiB builds:
    3.10–3.13, where the size is 512 MiB unconditionally
    ([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v3.13/source/arch/x86/include/asm/page_64_types.h#L45)),
    and later kernels built without `CONFIG_RANDOMIZE_BASE`. The release is not evidence of
    the size: a backported KASLR can give a 3.10 kernel 1 GiB. The kernel states the size
    as `NUMBER(KERNEL_IMAGE_SIZE)` in vmcoreinfo, but nothing reads it yet
    ([`x86_64.py#L54`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L54)).

![Three schematic address lines: the x86_64 1 GiB window from __START_KERNEL_map, the arm64 window from KIMAGE_VADDR, and the x86_32 window inside the direct map](../assets/diagrams/kernel-image-window.svg)

**Worked example** (illustrative). An x86_64 kernel with slide `0x18200000` and
`phys_base` `0x5c000000` has image delta
`0xffffffff80000000 − 0x5c000000 = 0xffffffff24000000`. `init_task` links at
`0xffffffff82a0c140` and runs at `0xffffffff9ac0c140`; its physical address is
`0xffffffff9ac0c140 − 0xffffffff24000000 = 0x76c0c140`. A module pointer
`0xffffffffa0123000` is also classified `IMAGE`; with a walker attached the walk decides,
and on a 512 MiB build it maps elsewhere, so `in_image_by_walk` answers no.

**Pinned by.** [`TestInImageByWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L102),
the overlap test in
[`test_module_va_range.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_module_va_range.py#L99)
and [`TestInferredImageDefersToTheWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L738).

### Everything else: vmalloc, walk only

**What is read.** The published vmalloc bounds when the note states them (arm64), and the
attached walker.

**The check.** A kernel address in neither window is `VMALLOC`. With published bounds, an
address outside them has no regime at all
([`translate.py#L529`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L529)).
`translate` answers only through `walker.walk`, and returns `None` without a walker. A
walker is attached only after `PageTableWalker.self_test` has confirmed it
([`with_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L396)).

**Why.** Module code, `struct module` and vmalloc allocations are mapped page by page, so
no formula reaches them. The walk's root is `swapper_pg_dir`, which the pipeline recovers
with the image-and-linear translator, so the walk can only be added afterwards.

![x86_64 four-level page walk from the root through four table levels to the page](../assets/diagrams/page-walk.svg)

**Pinned by.** [`TestWalkerMakesVmallocAnswerable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L661).

### Into the ISF: de-shift to the link frame

**What is read.** The kallsyms table in whichever frame it decoded, and the slide.

**The check.** [`deshift_and_report`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L224)
asks the architecture for the link base (`resolve_kimage`) and subtracts the slide from
every kernel address
([`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)),
wrapping to pointer width and masking. A value that is not a kernel address, such as a
per-CPU offset, is returned unchanged. [`reshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L843)
is the inverse, used to compare link-frame symbols with pointers read from memory. The run
records three different answers, and keeps them apart:

| Key | Means |
|---|---|
| `kallsyms_base_frame` | where the kallsyms base word came from: `link`, `runtime` or `unknown` |
| `kallsyms_kaslr_shift` | the slide the de-shift measured; `0` is a measurement, `null` means nothing was measured |
| `kaslr_shift` | the slide the run adopted, from kallsyms or from vmcoreinfo's `KERNELOFFSET` |

A table decoded against a link-time base is already in the link frame. Its de-shift
measures zero, and that zero is an assumption, not a measurement, so the run says
*"Symbol addresses come from a link-time base, so the reported KASLR shift of 0 is an
assumption, not a measurement"*
([`base_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L179)).
Such a table may adopt the note's `KERNELOFFSET` as its slide, under the gates on the
[vmcoreinfo page](vmcoreinfo.md#gates-each-consumer-adds)
([`_external_slide_on_offer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L279)).
Every address carved from memory is de-shifted the same way, so both halves of the table
share one frame. Scan results, such as a banner hit, stay physical.

**Why.** Volatility expects link-time addresses and applies one displacement, measured at
`init_task`, to every symbol. A table that mixes frames therefore mislocates silently.

![KASLR on x86_64: link-time, runtime and physical addresses of the kernel image](../assets/diagrams/kaslr-slide.svg)

**Worked example** (illustrative). kallsyms decodes `init_task` at the live
`0xffffffff9ac0c140` and `_text` at `0xffffffff99200000`. The x86_64 link base is
`0xffffffff81000000`, so the slide is `0x18200000` and `init_task` is written to the ISF as
`0xffffffff82a0c140`. Its physical address, `0x76c0c140`, never enters the ISF.

**Pinned by.** [`test_deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_deshift.py)
and [`test_live_symbol_frame.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_live_symbol_frame.py).

### Per-CPU symbols: a section offset or a link address

**What is read.** Per-CPU variables named by their byte offset into `.data..percpu`, from
the BTF `DATASEC` or the `__ksymtab` carve, and the symbol table built so far.

**The check.** On x86_64 the section is linked at virtual address zero
([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)),
so the offset is already what the profile carries. Elsewhere the value is
`__per_cpu_start + offset`, and
[`establish_percpu_link_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L140)
settles `__per_cpu_start` from a declared kernel-address `__per_cpu_start` and every per-CPU
variable already at a kernel address, each implying `VA − offset`. All evidence must name
one base, there must be at least
[`MIN_EVIDENCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L43),
2 pieces, and the base must be page-aligned
([`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118)).
A refusal emits nothing.

**Why these values.** [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
aligns the section to a page, so an unaligned base is wrong. Two pieces of evidence, so one
name collision cannot set the frame on its own; the code gives that reason and no
calibration.

**Pinned by.** [`TestSettleBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_settle.py#L21).

### What "normalise" means

Pakunoda never normalises an address. The address operations have their own names:
*mask* (strip tag bits, `mask_pointer`), *de-shift* and *re-shift* (remove or add the slide)
and *translate* (to physical). In the frame code the word appears once: `base_provenance`
"normalises" the scan's `base_frame` entry, which means it reads it as a string and turns a
missing entry into `unknown`
([`deshift.py#L191`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L191)).
Elsewhere "normalise" applies to text, not addresses: `normalise_banner` decodes a banner,
drops NUL bytes and trims whitespace before two banners are compared
([`profile_selector.py#L368`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L368)).
These docs use the word only in those two senses.
