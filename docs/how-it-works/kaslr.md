# KASLR

Kernel address space layout randomisation (KASLR) can change where the kernel image resides at
boot. To use symbols recovered from memory, Pakunoda must distinguish the displacement of the
image in virtual memory from its placement in physical memory.

Volatility 3 expects the symbol addresses in the [ISF](../reference/glossary.md#isf) to be the
*link-time* addresses recorded in `System.map` and `vmlinux`. Pointers in the running kernel use
*runtime* addresses. To read the corresponding bytes in a physical memory image, Pakunoda also
needs the *physical* addresses.

The following sections explain how to determine the two differences between these addresses. See
[Address frames](address-frames.md) for the corresponding frames and for dumps such as
`/proc/kcore`, where a file offset can differ from a physical address.

## What the kernel randomises

![Link-time, runtime and physical address columns on x86_64, with the KASLR slide, the image delta and the randomised direct map](../assets/diagrams/kaslr-slide.svg)

On x86_64, two configuration options control separate randomisation decisions.

The option
[`RANDOMIZE_BASE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2154)
relocates the kernel image. In the decompressor,
[`choose_random_location`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L817)
selects a physical load address with
[`find_random_phys_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L767)
and a virtual address with
[`find_random_virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L796).
The [*slide*](../reference/glossary.md#slide) measures the displacement of the image in virtual
memory. Since v4.8, the physical load address alone cannot establish this displacement.

Through v4.7,
[`choose_random_location`](https://elixir.bootlin.com/linux/v4.7/source/arch/x86/boot/compressed/kaslr.c#L466)
returned a single address for both choices. The virtual and physical displacements were
therefore equal.

The option
[`RANDOMIZE_MEMORY`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2227)
affects other regions of kernel memory and
[`depends on RANDOMIZE_BASE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2230).
Since v4.9,
[`kernel_randomize_memory`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L75)
has selected new bases for three regions. These are
[`page_offset_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L54) for
the [direct map](../reference/glossary.md#direct-map) of physical memory,
[`vmalloc_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L58) and
[`vmemmap_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L61). In
v4.8, [`kaslr_regions`](https://elixir.bootlin.com/linux/v4.8/source/arch/x86/mm/kaslr.c#L63)
listed only the first two. The image mapping itself still begins at the fixed address
[`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50).

On aarch64,
[`kaslr_early_init`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L42)
selects the slide early in the boot process. The kernel records the difference between the
virtual and physical addresses of the image in
[`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L243).
It uses this value in
[`__kimg_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L336)
to translate image addresses.

On 32-bit x86, the image lies in the linear map. Its base is
[`__PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L18),
usually `0xc0000000`. The difference between the virtual and physical addresses of a byte in the
image remains equal to this constant wherever the kernel loads the image.

## Two numbers Pakunoda needs

| Quantity | Definition | Use |
|---|---|---|
| KASLR slide (shift) | runtime image VA − link-time image VA | Subtract the slide to obtain the link address for the ISF. |
| Image delta | runtime image VA − physical address | Locate the bytes of an image symbol with `PA = VA − delta`. |

The [image delta](../reference/glossary.md#image-delta) describes the running image. On x86_64,
the kernel calculates the physical address of a symbol as `x - __START_KERNEL_map + phys_base`
([`__phys_addr_symbol`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L37-L38)).
The corresponding delta is therefore `__START_KERNEL_map − phys_base`. This relation holds for
all supported paging widths, including [LA57](../reference/glossary.md#la57).

## Measuring the slide

Pakunoda first tries to determine the [slide](../reference/glossary.md#slide) from the
[kallsyms](../reference/glossary.md#kallsyms) [de-shift](../reference/glossary.md#de-shift). The
second source is `KERNELOFFSET` in an accepted [vmcoreinfo](../reference/glossary.md#vmcoreinfo)
note.

The distinction matters when the result is zero. A *measured* zero indicates that the running
kernel uses its link address. Decoding a table in the
[link frame](../reference/glossary.md#link-frame) also gives zero, even if the kernel moved at
boot. Pakunoda treats the latter result as an
[*assumed* zero](../reference/glossary.md#assumed-zero) and can replace it with the offset from
the note.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    K(kallsyms de-shift) --> M{reading?}
    M -->|measured, even 0| A[publish it]
    M -->|none: offset ≠ 0| V{note usable?}
    M -->|assumed 0: offset ≠ 0 and gates| V
    V -->|yes| B[publish KERNELOFFSET]
    V -->|no| Z[publish the assumed 0 with a warning, or nothing]
```

**First source.** The kallsyms calculation uses one symbol from the recovered table. On x86_64,
Pakunoda subtracts the link-time address of `_stext` from its recovered address. If `_stext` is
absent, it uses `_text`. Both symbols have the same address from v4.10 onwards.

On [x86_32](../reference/glossary.md#x86-32) and arm64, Pakunoda prefers `_text`. It tests the
candidate [link base](../reference/glossary.md#link-base) values and selects the smallest valid
shift. The shift must be non-negative and correctly aligned. On arm64, it must also fall below
the KASLR ceiling for the address width. The common step in
[`core/deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py)
removes the shift from kernel addresses and records the frame of the table's base. See
[kallsyms](kallsyms.md) for table recovery and [Details](#details) for the architecture-specific
values.

**Second source.** On x86_64, the kernel writes
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21)
to the vmcoreinfo note. The aarch64 implementation records the same field
([`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35)).
Pakunoda uses only an accepted note (see [vmcoreinfo](vmcoreinfo.md)). If kallsyms supplies no
reading, Pakunoda accepts a non-zero offset from this note directly.

To replace an assumed zero from a link-frame table, a non-zero offset must pass the following
checks
([`pipeline_stages/kaslr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)).

1. The note must agree with kallsyms on at least two shared symbols to establish its frame.
2. The offset must be non-negative and satisfy the KASLR alignment of the architecture.
3. If the image delta of the kallsyms table implies a slide, that slide must agree with the
   offset. Missing evidence leaves this check inconclusive.

On both the [BTF](../reference/glossary.md#btf) and no-BTF paths, a refusal produces a warning
beginning with *"Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol table"*.
Structural recovery (`ws8_structural_recovery`) performs its own kallsyms scan without supplying
a link-frame slide to the decoder. Only checks 1 and 2 apply in this case, and a refusal
produces no warning. See [The note's gates](#the-notes-gates).

**What [hardware anchors](../reference/glossary.md#hardware-anchor) establish.** The module
[`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
locates the x86_64 IDT (256 gates of 16 bytes each) and the aarch64 exception vectors (16 slots
of 128 bytes each). On x86_64, rounding the lowest handler address down to the KASLR alignment
gives an estimate of the text base. The displacement derived from this estimate is an *upper
bound* on the slide.

The lowest handler lies in `.entry.text` above `_stext`. The distance between them depends on
the build and cannot be established from the handler alone. Consequently,
[`_established_kaslr_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L289)
uses only kallsyms and the note to establish the slide.

On aarch64, the branches in the exception vectors are PC-relative. They locate text in physical
memory without establishing a slide. On x86_64, Pakunoda uses the estimated text base only when
kallsyms supplies neither `_stext` nor `_text`. It then limits the distance between an
[`init_task`](../reference/glossary.md#init-task) candidate and the start of text
([`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)).

!!! note "Zero and unknown are different"
    A measured slide of `0` means that the running kernel uses its link address. If neither
    source yields a reading, Pakunoda publishes no slide from these sources. Whenever it reports
    an assumed zero, a warning identifies the assumption.

Pakunoda records the adopted slide as `kaslr_shift` under `metadata.producer.pakunoda` in the
ISF (see [ISF output](isf-output.md)).

## Measuring the image delta

The slide alone is insufficient to determine the image delta. Pakunoda can obtain the delta from
the following sources.

| Source | Architecture | Delta |
|---|---|---|
| vmcoreinfo [`NUMBER(phys_base)`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L12) since v4.10. Through v4.9, [`SYMBOL(phys_base)`](https://elixir.bootlin.com/linux/v4.9/source/arch/x86/kernel/machine_kexec_64.c#L331) gives only the address of the variable, which is insufficient to calculate the delta. | x86_64 | `__START_KERNEL_map − phys_base` |
| vmcoreinfo [`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L29) | aarch64 | The value in the note |
| Build-time constant | x86_32 | `PAGE_OFFSET` for any load address |
| `init_task` | all | Runtime VA minus the physical address of the recovered object (see [init_task](init-task.md)) |

On 32-bit x86, Pakunoda assumes the default
[`PAGE_OFFSET`](../reference/glossary.md#page-offset) of `0xc0000000`. If the build uses a
different [`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1482),
the error is `0x10000000` for `VMSPLIT_3G_OPT`, `0x40000000` for `VMSPLIT_2G`, `0x48000000` for
`VMSPLIT_2G_OPT` or `0x80000000` for `VMSPLIT_1G`.

Whenever possible, callers check the delta by reading known data, as in the `init_task` search
and the [vetted carve delta](#the-vetted-carve-delta). If the carve has no values to check, it
uses the proposed delta without verification.

### The vetted carve delta

When kallsyms is incomplete or absent, the export table
[`__ksymtab`](../reference/glossary.md#ksymtab) can supply missing symbols (see
[Without kallsyms](../no-kallsyms/index.md)). For this search, Pakunoda first requests an image
delta from the accepted note. If the note supplies no usable delta, it tries the architecture's
fixed delta. In particular, if the note states a non-zero `KERNELOFFSET` and Pakunoda has
established no positive slide, the note's delta is unusable. To verify the proposed value,
Pakunoda reads up to three locations whose contents it can predict.

- The first 16 KiB of `init_task` must contain `swapper/`, the prefix of the idle task's `comm`.
  The string `swapper` alone is insufficient. Only SMP kernels from v3.2 onwards append the
  slash and CPU number (see
  [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) and
  [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) in v3.2).
  This check cannot confirm the delta on a uniprocessor build or a kernel up to v3.1.
- If the release is known, Pakunoda also searches the first 512 bytes at `init_uts_ns` and
  `linux_proc_banner` for that string. The former contains the release. The latter is a format
  string without the release
  ([`linux_proc_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L35)). It
  can yield a match only if a nearby object such as
  [`linux_banner`](../reference/glossary.md#banner-linux-banner) contains the release within
  those 512 bytes.

The run metadata records the result under `ksymtab_delta_vet`.

| Outcome | Meaning |
|---|---|
| `agreed` | At least one check confirmed the expected contents. The carve uses the delta. |
| `withheld` | At least one check was possible, but none confirmed the delta. Without a supplied delta, the carve can locate a PREL32 table and count its entries, but it cannot assign addresses to the exported names. For an `abs64` table, it derives a delta independently. The run warns *"__ksymtab: image delta ... withheld: nothing reads back at ..."*. |
| `unchecked` | No check was possible. The carve uses the proposed delta without verification. |

## The direct map

Pakunoda does not currently measure the direct-map base for this translation. With 4-level
paging on x86_64, the link-time default is
[`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L42)
(`0xffff888000000000`). The kernel can move it upwards in increments of 1 GiB with
`RANDOMIZE_MEMORY`.

This default dates from v4.20. Through v4.19, the value was `0xffff880000000000`
([`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v4.19/source/arch/x86/include/asm/page_64_types.h#L41)).
The method
[`default_linear_map_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L264)
uses the v4.20 value for every release.

For LA57, Pakunoda supplies no default. Every LA57 kernel can randomise the base, and using the
wrong value can yield an apparently valid address. All six measured LA57 bases differed from the
default
([`test_every_measured_la57_base_classifies_linear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L178)).

Since the default base remains unverified, the translator first tries a verified
[page-table walk](page-tables.md) whenever one is available. If there is no base, only the walk
can supply the address.

## Details

The four steps below follow the diagram in [Measuring the slide](#measuring-the-slide). They
describe the inputs and checks, explain the numerical limits and identify the tests that verify
each decision.

### Kallsyms gives a reading

**What is read.** Pakunoda compares one symbol from the recovered kallsyms table with its
link-time address for the selected architecture. This step requires no further reads from the
image.

| Architecture | Symbol read | Link-time address | Kernel source |
|---|---|---|---|
| x86_64 | `_stext`, otherwise `_text` | `0xffffffff81000000` | The linker calculates [`__START_KERNEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_types.h#L39) by adding the aligned load address to [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50) (`0xffffffff80000000`). It rounds the load address up from [`PHYSICAL_START`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2096), whose default has been 16 MiB since v2.6.31. Through v2.6.30, the default x86_64 [`PHYSICAL_START`](https://elixir.bootlin.com/linux/v2.6.30/source/arch/x86/Kconfig#L1467) was 2 MiB. Pakunoda does not model that base. From v4.10 onwards, [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) and [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123) share the link address. Through upstream v4.9, [`_stext`](https://elixir.bootlin.com/linux/v4.9/source/arch/x86/kernel/vmlinux.lds.S#L97) followed the head code, giving a shift outside the 2 MiB alignment and thus no reading. |
| x86_32 | `_text`, otherwise `_stext` | `0xc1000000` or `0xc0100000` | The kernel derives `__START_KERNEL` from [`__PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L18) (`0xc0000000`) and a `PHYSICAL_START` of 16 MiB or, on older builds, 1 MiB. For releases from 4.19 onwards, the kallsyms scanner offers only the 16 MiB base. The slide calculation still tests both. |
| arm64 | `_text`, otherwise `_stext − 0x10000` | One of four `KIMAGE_VADDR` values | The value of [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46) equals `MODULES_END` and depends on the address width and [`MODULES_VSIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L49) (2 GiB in v6.12, 128 MiB for [`MODULES_VSIZE`](https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/include/asm/memory.h#L49) in v6.1). At 48 bits, the bases are `0xffff800008000000` and `0xffff800080000000`. At 39 bits, they are `0xffffffc008000000` and `0xffffffc080000000`. Pakunoda models only these layouts from v5.17 onwards ([`_KIMAGE_CANDIDATES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L206)). In v5.16, a preceding 128 MiB region at [`BPF_JIT_REGION_START`](https://elixir.bootlin.com/linux/v5.16/source/arch/arm64/include/asm/memory.h#L47) placed `KIMAGE_VADDR` 128 MiB higher. A v5.16 `_text` can therefore match a v5.17 base of the same width with a shift that exceeds the actual offset by 128 MiB. The linker places [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170) at `KIMAGE_VADDR` and [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174) at the next `SEGMENT_ALIGN` boundary after the 64 KiB header. |

If a table built with [`CONFIG_KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) omits
`_text`, x86_32 and arm64 use `_stext`. On arm64, Pakunoda assumes a distance of 64 KiB between
`_text` and `_stext`
([`_TEXT_OFFSET`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L519)).
This holds from v5.10 onwards
([`.balign SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v5.10/source/arch/arm64/kernel/efi-header.S#L150)).
Through v5.9, the header ended on a 4 KiB boundary
([`.align 12`](https://elixir.bootlin.com/linux/v5.9/source/arch/arm64/kernel/efi-header.S#L150)),
so this calculation yields no aligned shift.

On x86_32 kernel 2.6.26, `_stext` lies `0x10e8` above the base. If the table contains `_stext`
but omits `_text`, the calculation [declines](../reference/glossary.md#decline-refusal) to
supply a slide
([`test_text_is_preferred_over_stext`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L368)).

**The check.** On x86_64,
[`resolve_kaslr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L785)
calculates `_stext − 0xffffffff81000000`. The result must satisfy both `shift >= 0` and
`shift % 0x200000 == 0`. On x86_32,
[`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L397)
applies the same conditions to both link bases and selects the smallest accepted shift.

On arm64,
[`KimageCandidate.read`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L181)
requires a non-negative multiple of `0x10000` below the KASLR ceiling for the address width. The
limit is `2^(VA_BITS_MIN−3) + 2^(VA_BITS_MIN−2)`, i.e. 96 TiB at 48 bits and 192 GiB at 39 bits.
The kernel used this ceiling through v6.8
([`BIT(VA_BITS_MIN - 3)`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/kernel/pi/kaslr_early.c#L109)).
Since v6.9, its maximum has been lower
([`range`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L64)).
Where possible,
[`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L621)
narrows the candidates by release before selecting the smallest valid shift.

If no candidate satisfies the conditions, the calculation yields no reading. The de-shift step
reports *"KASLR shift is undeterminable from these symbols; reported as 0, which is not the same
as a kernel loaded at its link address"*.

**Why these values.** The alignment requirements follow from the kernel's placement of the
image. See [Thresholds](../reference/thresholds.md) for the corresponding constants.

- **x86_64 ([2 MiB](../reference/thresholds.md#kaslr-alignment-x86-64)).** The decompressor
  selects virtual addresses in increments of
  [`CONFIG_PHYSICAL_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L806)
  in
  [`find_random_virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L796).
  The default for
  [`PHYSICAL_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2194) is
  `0x200000`.
- **x86_32 ([2 MiB](../reference/thresholds.md#kaslr-alignment-x86-32)).** The decompressor
  passes the selected physical address directly to
  [`virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L863),
  so the slide changes in increments of `CONFIG_PHYSICAL_ALIGN`. Since the difference of
  `0xf00000` between the link bases is not divisible by 2 MiB, at most one base can yield an
  aligned shift. Although x86_32 supports `PHYSICAL_ALIGN` values as small as `0x2000`, Pakunoda
  rejects a shift that is not a multiple of 2 MiB.
- **arm64 ([64 KiB](../reference/thresholds.md#kaslr-alignment-arm64)).** The function
  `early_map_kernel` obtains the low 21 bits of
  [`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/map_kernel.c#L208)
  from the physical load address. It derives the high bits from the seed
  ([`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/map_kernel.c#L245),
  masked with
  [`MIN_KIMG_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/boot.h#L18)).
  With KASLR enabled, the EFI stub places the image on
  [`EFI_KIMG_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/efi.h#L70)
  boundaries. This alignment equals
  [`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L163)
  (64 KiB) unless the thread stacks require a larger value. A 2 MiB check would therefore reject
  valid slides aligned to 64 KiB.

If several link bases satisfy these requirements, Pakunoda chooses the one that implies the
smallest displacement. This selection rule is specific to Pakunoda.

![On x86_64, the displacement of _stext from its link address must be a multiple of 2 MiB. On x86_32, the two candidate bases for _text differ in alignment by half a slot. On arm64, both 48-bit KIMAGE_VADDR bases give 64 KiB-aligned shifts for _text. Pakunoda selects the smaller shift.](../assets/diagrams/kaslr-alignment-grid.svg)

**Worked example.** The addresses in the figure are illustrative. The arm64 values show the
alignment only. On a 48-bit kernel with KASLR enabled, the actual offset can be tens of TiB
([`range`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L64)).

- **x86_64.** For `_stext` at `0xffffffff86000000`, the shift is `0x5000000`, or 40 increments
  of 2 MiB. This shift passes. At `0xffffffff83100000`, the shift of `0x2100000` corresponds to
  16.5 increments. The calculation yields no reading.
- **x86_32.** For `_text` at `0xc5000000`, the base `0xc1000000` gives a shift of `0x4000000`
  (32 increments). The second base, `0xc0100000`, gives `0x4f00000` (39.5 increments). Only the
  first value satisfies the alignment requirement.
- **arm64.** For `_text` at `0xffff80008b6a0000`, the two 48-bit bases give shifts of
  `0x0b6a0000` and `0x836a0000`. Both are multiples of 64 KiB. Pakunoda selects the smaller
  shift and thus the base `0xffff800080000000`. With a 6.8 release string, the candidates are
  this base and the 39-bit base `0xffffffc080000000`. The latter exceeds `_text`, so only
  `0xffff800080000000` gives a valid shift.

**Pinned by.** [`TestAArch64KaslrShift`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_arch.py#L738) (64 KiB
granularity, smallest shift, `_stext` fallback, misaligned and negative shifts),
[`test_the_alignment_is_what_separates_the_two_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L335) and [`TestKaslrCeiling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_kimage_candidates.py#L209).

### Measured, assumed or none

**What is read.** Pakunoda uses the result of the previous step and the frame in which the
scanner decoded the kallsyms base (`kallsyms_base_frame` in the run metadata).

**The check.** The function
[`_publish_report_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L528)
stores the result in `kallsyms_kaslr_shift`. Interpret this value together with the base frame.

- An integer normally represents a *measured* slide. This includes a measured zero
  ([`measured_kaslr_shift`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L387)).
- A zero from a table with base frame `link` is *assumed*
  ([`kaslr_shift_is_assumed`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L397)).
  Decoding the table against the link-time text base gives zero by construction. The run reports
  *"Symbol addresses come from a link-time base, so the reported KASLR shift of 0 is an
  assumption, not a measurement"*.
- `None` indicates that the calculation yielded no reading.

**Why.** No numerical threshold applies. Only a measured zero establishes that the link and
runtime addresses agree. Using an assumed zero after the kernel has moved would displace all
kernel symbols by the slide.

**Illustration.** The [slide figure](#what-the-kernel-randomises) shows the two columns of
virtual addresses that a measured slide relates. With an assumed zero, the only available
addresses are those in the left column.

**Worked example** (illustrative). A runtime-frame table gives `_stext = 0xffffffff81000000`.
The measured shift is 0, so the kernel runs at its link address. A self-relative table decoded
against `0xffffffff81000000` gives the same `_stext`. Since the base frame is `link`, this zero
is an assumption. The offset in the note can still replace it.

**Pinned by.**
[`TestTellingAnAssumedZeroFromAMeasuredOne`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L113)
and [`TestApplyReportPublishesTheReading`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L72).

### The note's gates

**What is read.** From the accepted vmcoreinfo note, Pakunoda obtains `KERNELOFFSET`, the
information needed for the image delta (`phys_base` on x86_64 from v4.10 or `kimage_voffset` on
arm64, see [Measuring the image delta](#measuring-the-image-delta)) and the number of symbols
shared with kallsyms. The scan supplies the link address used to express the self-relative
`kallsyms_offsets` array (`kallsyms_offsets_va`) and the physical address of that array.

The offset calculated by the kernel is the slide. On x86_64,
[`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/setup.h#L95)
gives `_text − __START_KERNEL`. On arm64,
[`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L245)
gives `_text − KIMAGE_VADDR`.

**The check.** If kallsyms provides no reading, Pakunoda accepts a non-zero offset from the note
directly. To replace an assumed zero, a non-zero offset must pass three checks in order
([`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)).

1. The
   [overlap](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L131)
   check requires agreement between the note and kallsyms on at least 2 shared symbols.
2. For
   [alignment](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L147),
   both `KERNELOFFSET >= 0` and `KERNELOFFSET % kaslr_alignment == 0` must hold.
3. The
   [image delta](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L162)
   check compares `note_delta − (kallsyms_offsets_va − table_phys)` with `KERNELOFFSET`. The
   values must agree. If an input is missing, this check cannot confirm or reject the offset.

On both the BTF and no-BTF paths, the link-frame decoder applies all three checks
([`_link_frame_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L266))
and records a refusal if a check fails. The publication step
([`_note_slide_stands`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L272))
respects this refusal. Otherwise, it repeats checks 1 and 2 without a warning. By this point,
the kallsyms metadata is unavailable and check 3 has no result.

Structural recovery runs its own kallsyms scan without offering a link-frame slide to the
decoder. In this case, the publication step alone determines whether to use the offset.

**Why these values.** The minimum number of shared symbols is 2
([`_MIN_PROMOTION_OVERLAP`](../reference/thresholds.md#kaslr-promotion-overlap)). If the note
omits `KERNELOFFSET`, Pakunoda derives the displacement from the shared symbols. With only one
symbol, the result must agree with the value used to derive it. Two symbols are the minimum
needed to detect different displacements.

If the note explicitly states an offset, Pakunoda can check it against a single shared symbol
([`vmcoreinfo.py#L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L218)).
Replacing an assumed zero still requires two. The alignment follows from the kernel behaviour
described in the first step.

The third check compares two differences. From the note, we obtain the
[image delta](../reference/glossary.md#image-delta) in the runtime frame. In the frame of the
symbol table, the corresponding value is `kallsyms_offsets_va − table_phys`. Since both refer to
the same physical bytes, subtracting the second value from the first gives the slide. Only this
check needs both the slide and the image delta.

**Illustration.** The [slide figure](#what-the-kernel-randomises) labels the displacement
between virtual addresses as `+ slide` and the conversion to physical memory as `− image delta`.

**Worked example** (illustrative, x86_64). Suppose the note contains `phys_base = 0x1a200000`
and `KERNELOFFSET = 0x5000000`. Its image delta is
`0xffffffff80000000 − 0x1a200000 = 0xffffffff65e00000`.

The array `kallsyms_offsets` uses the link address `0xffffffff82a00000` and lies at physical
address `0x21c00000`. This gives a table delta of `0xffffffff60e00000`. The implied slide,
`0xffffffff65e00000 − 0xffffffff60e00000 = 0x5000000`, agrees with the note. If the note
specified `0x5200000`, Pakunoda would warn *"the note states 0x5200000 but the kallsyms table's
own image delta implies 0x5000000"*.

**Pinned by.** [`TestTheGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L220),
[`TestTheImageDeltaCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L195),
[`TestTheCorroborationAbstainsRatherThanVetoes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L160)
and [`TestTheAssumedZeroRungDemandsCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L285).

### Publishing and de-shifting

**What is read.** The final step uses the selected slide and every address in the symbol table.

**The check.** The function
[`_publish_kaslr_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L248)
uses `setdefault` to record `kaslr_shift`. This preserves a slide that another step has already
established, e.g. from [donor](../reference/glossary.md#donor) witnesses for a text-only table.
If no slide is available, this step writes nothing.

If the decoder adopted the offset from the note, the table already contains link addresses.
Pakunoda copies these addresses unchanged
([`_external_slide_on_offer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L279)).
Every other table is [de-shifted](../reference/glossary.md#de-shift) one address at a time by
[`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830).
The method retains the value if the slide is `<= 0` or if the value is outside the kernel VA
range. Otherwise, it wraps `value − slide` to the pointer width and converts the result to
canonical form.

**Why.** Tables with
[`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849)
store per-CPU symbols as small section offsets. This option was enabled by default on x86_64 SMP
kernels through v6.14. These offsets already represent the required link-frame values, so the
kernel address check prevents the slide from being subtracted from them.

**Illustration.** In the [slide figure](#what-the-kernel-randomises), removing the slide moves
an address from the runtime column back along the `+ slide` arrow.

**Worked example** (illustrative). With a slide of `0x5000000`, the runtime address
`0xffffffff87a0c940` of `init_task` becomes `0xffffffff82a0c940` in the ISF. A per-CPU offset of
`0x1f000` remains `0x1f000`.

**Pinned by.** [`TestDeshiftVa`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_deshift.py#L63),
[`TestPercpuOffsetIsNotAKernelVa`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_deshift.py#L164) and
[`TestPipelinePublishesTheConclusion`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L177).

## Related pages

- [Address frames](address-frames.md) describes the three address frames and the differences
  between them.
- [Page tables](page-tables.md) explains how Pakunoda translates addresses outside the image.
- [vmcoreinfo](vmcoreinfo.md) describes the note that supplies `KERNELOFFSET` and `phys_base`.
