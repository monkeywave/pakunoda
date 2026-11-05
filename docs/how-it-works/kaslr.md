# KASLR

How Pakunoda measures the kernel's randomised load address, and how it turns image virtual
addresses into physical ones.

Volatility 3 reads symbol addresses from the ISF and expects them in the *link-time* frame: the
addresses `System.map` and `vmlinux` carry. A running kernel with KASLR does not sit there. Every
pointer in the dump is in the *runtime* frame, and every byte in the dump file is at a *physical*
address. Pakunoda has to measure both distances before a symbol table read out of memory is
usable. [Address frames](address-frames.md) names the frames; this page explains the distances.

## What the kernel randomises

![Link-time, runtime and physical address columns on x86_64, with the KASLR slide, the image delta and the randomised direct map](../assets/diagrams/kaslr-slide.svg)

On x86_64 there are two independent options.

[`RANDOMIZE_BASE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2154) moves the
kernel image. The decompressor's
[`choose_random_location`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L817)
picks a physical load address with
[`find_random_phys_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L767)
and, separately, a virtual one with
[`find_random_virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L796).
So the *slide* (how far the image moved in virtual space) and the *physical load address* are two
different numbers. Knowing one does not give the other.

[`RANDOMIZE_MEMORY`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2227) moves the
large kernel regions instead.
[`kernel_randomize_memory`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L75)
draws new bases for three of them:
[`page_offset_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L54) (the
direct map of all physical memory),
[`vmalloc_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L58) and
[`vmemmap_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/kaslr.c#L61).
The image's own mapping is not one of them. It still starts at the fixed
[`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50).

On aarch64 the slide is chosen early in boot by
[`kaslr_early_init`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L42).
The kernel records the image's VA-to-PA distance in
[`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L243)
and translates image addresses with
[`__kimg_to_phys`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L336).

On 32-bit x86 the image lives inside the linear map, which starts at
[`__PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L18),
normally `0xc0000000`. Wherever the image is loaded, its virtual and physical addresses differ by
that constant.

## Two numbers Pakunoda needs

| Number | Definition | Used for |
|---|---|---|
| KASLR slide (shift) | runtime image VA − link-time image VA | de-shifting symbol addresses to the link-time frame the ISF needs |
| Image delta | runtime image VA − physical address | reading the bytes behind an image symbol: `PA = VA − delta` |

The image delta is a runtime fact. On x86_64 the kernel itself uses it in
[`__phys_addr_symbol`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64.h#L37-L38):
the physical address of an image symbol is `x - __START_KERNEL_map + phys_base`. So Pakunoda's
x86_64 delta is `__START_KERNEL_map − phys_base`. The code notes that this holds exactly at every
paging width, LA57 included.

## Measuring the slide

The slide comes from a ladder of two rungs, strongest first: the kallsyms de-shift, then the
`KERNELOFFSET` of an accepted vmcoreinfo note. The ladder has to treat zero with care. A
measured zero is a result: this kernel sits at its link address. But a table decoded in the
link-time frame also reads exactly zero, and that zero measured nothing. Pakunoda calls it an
*assumed* zero and lets the note rung answer instead.

```mermaid
flowchart TD
    K[kallsyms de-shift] --> M{reading?}
    M -->|measured slide, including a measured 0| A[publish it]
    M -->|none| N1{accepted note states a non-zero KERNELOFFSET?}
    M -->|assumed 0| N2{accepted note's KERNELOFFSET corroborated?}
    N1 -->|yes| B[publish KERNELOFFSET]
    N1 -->|no| U[publish nothing]
    N2 -->|yes| B
    N2 -->|no| Z[publish 0 and warn that it is an assumption]
```

**Rung 1: the kallsyms de-shift.** The default rule in
[`ArchDefinition.resolve_kaslr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py)
takes `_stext` (or `_text`) from the recovered table and subtracts the architecture's link-time
`_stext`. The result is accepted only if it is non-negative and a multiple of the architecture's
KASLR alignment (2 MiB by default; aarch64 overrides it). The shared step in
[`core/deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py)
then removes the shift from every symbol and records how the table's base was framed. See
[kallsyms](kallsyms.md) for how the table and its base are recovered.

**Rung 2: vmcoreinfo `KERNELOFFSET`.** The kernel writes
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21)
into its vmcoreinfo note on x86_64, and
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35)
on aarch64. Pakunoda reads it only from the note it accepted (see [vmcoreinfo](vmcoreinfo.md)),
never from a rejected candidate. When kallsyms gave no reading at all, the note is the only
source, and any non-zero offset it carries is taken. When it would replace an assumed zero, the
symbol table is already sitting in the link frame, so the offset must first pass the same three
gates that guard the link-frame table itself
([`pipeline_stages/kaslr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py)):

1. the note agrees with kallsyms about enough shared symbols (at least two) to have confirmed its
   own frame;
2. the offset is non-negative and aligned to the architecture's KASLR alignment;
3. the offset does not contradict the slide implied by the kallsyms table's own image delta (an
   absent reading abstains rather than vetoes).

A refused note produces a warning that begins *"Vmcoreinfo KERNELOFFSET not adopted for the
link-frame symbol table"*.

**Not a rung: hardware anchors.**
[`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
carves the x86_64 IDT (256 sixteen-byte gates) and the aarch64 exception vectors (16 slots of
128 bytes). The lowest handler, rounded down to the KASLR alignment, estimates where kernel text
starts. On x86_64 that reading is an upper bound on the slide, not the slide, and the code says
the anchor is deliberately not a third rung. It serves as a plausibility bound only.

!!! note "Zero and unknown are different"
    Pakunoda keeps "measured zero" and "nothing measured" apart. A slide of `0` means this kernel
    sits at its link address. When no rung measured anything, no slide is published. When an
    assumed zero is published, a warning says the reported shift of 0 is an assumption, not a
    measurement.

The adopted slide is stamped into the ISF as `kaslr_shift` under `metadata.producer.pakunoda`
([ISF output](isf-output.md)).

## Measuring the image delta

The image delta has its own sources, because the slide alone does not give it:

| Source | Architecture | Delta |
|---|---|---|
| vmcoreinfo [`phys_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L12) | x86_64 | `__START_KERNEL_map − phys_base` |
| vmcoreinfo [`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L29) | aarch64 | the stated value |
| fixed at build time | x86_32 | `PAGE_OFFSET` at every load base |
| `init_task` | all | its runtime VA minus the physical address where it was found ([init_task](init-task.md)) |

The 32-bit x86 constant carries a caveat in the code: a `CONFIG_VMSPLIT` 2G/2G kernel would be
mistranslated by exactly `0x40000000`, so every consumer verifies the delta against the image
before trusting it.

### The vetted carve delta

Without a full kallsyms, Pakunoda names symbols by carving `__ksymtab`
([Without kallsyms](../no-kallsyms/index.md)). That carve needs an image delta. The proposal comes
from the accepted note first, then from the architecture's fixed delta. Before the carve uses it,
Pakunoda reads it back at three places whose content it can predict:

- `init_task`, which must read `swapper/0` at its `comm`;
- `init_uts_ns` and `linux_proc_banner`, which must hold the kernel release.

The outcome is recorded under `ksymtab_delta_vet` in the run metadata:

| Outcome | Meaning |
|---|---|
| `agreed` | at least one check read back correctly; the delta stands |
| `withheld` | checks were possible but none agreed; the carve runs located-only and warns *"image delta ... withheld: nothing reads back at ..."* |
| `unchecked` | nothing was checkable; the delta is used unvetted |

## The direct map

The direct-map base is the one distance Pakunoda does not measure today. On a four-level x86_64
kernel the link-time default is
[`__PAGE_OFFSET_BASE_L4`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L42),
`0xffff888000000000`, and `RANDOMIZE_MEMORY` moves it upward at 1 GiB granularity. Under LA57 the
code returns no default at all, on purpose: a constant that is wrong on every dump that reaches
that branch is worse than "unknown". When the linear-map base is unknown, translation of direct-map
pointers prefers a verified [page-table walk](page-tables.md).

## Related pages

- [Address frames](address-frames.md): the frames these distances connect.
- [Page tables](page-tables.md): translating addresses outside the image.
- [vmcoreinfo](vmcoreinfo.md): the note that states `KERNELOFFSET` and `phys_base`.
