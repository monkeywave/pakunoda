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

The [slide](../reference/glossary.md#slide) comes from a ladder of two rungs, strongest first:
the kallsyms de-shift, then the `KERNELOFFSET` of an accepted vmcoreinfo note. The ladder has to
treat zero with care. A measured zero is a result: this kernel sits at its link address. But a
table decoded in the [link frame](../reference/glossary.md#link-frame) also reads exactly zero,
and that zero measured nothing. Pakunoda calls it an *assumed* zero and lets the note rung answer
instead.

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

**Rung 1: the kallsyms de-shift.** Each architecture reads its slide off one symbol of the
recovered table. x86_64 subtracts its link-time `_stext` from `_stext` (or `_text`, the same
address there). x86_32 and arm64 prefer `_text` and measure it against every link base they know,
keeping the smallest shift that lands on the alignment grid. A shift that is negative or off the
grid is no reading at all. The shared step in
[`core/deshift.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py)
then removes the shift from every symbol and records how the table's base was framed. See
[kallsyms](kallsyms.md) for how the table and its base are recovered, and
[Details](#details) for the per-architecture numbers.

**Rung 2: vmcoreinfo `KERNELOFFSET`.** The kernel writes
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21)
into its vmcoreinfo note on x86_64, and
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35)
on aarch64. Pakunoda reads it only from the note it accepted (see [vmcoreinfo](vmcoreinfo.md)),
never from a rejected candidate. When kallsyms gave no reading at all, the note is the only
source, and any non-zero offset it carries is taken. When it would replace an assumed zero, the
symbol table is already sitting in the link frame, so the offset must first pass the gates that
guard the link-frame table itself
([`pipeline_stages/kaslr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)):

1. the note agrees with kallsyms about enough shared symbols (at least two) to have confirmed its
   own frame;
2. the offset is non-negative and aligned to the architecture's KASLR alignment;
3. the offset does not contradict the slide implied by the kallsyms table's own image delta (an
   absent reading abstains rather than vetoes).

On the BTF and no-BTF legs, a refused note produces a warning that begins *"Vmcoreinfo
KERNELOFFSET not adopted for the link-frame symbol table"*. Structural recovery
(`ws8_structural_recovery`) runs its own kallsyms scan, which offers no link-frame slide. There
only gates 1 and 2 run, and a refusal is silent; see [The note's gates](#the-notes-gates).

**Not a rung: hardware anchors.**
[`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
carves the x86_64 IDT (256 sixteen-byte gates) and the aarch64 exception vectors (16 slots of
128 bytes). On x86_64 the lowest handler, rounded down to the KASLR alignment, gives a text base,
and from it a slide. That slide is an *upper bound*, not the slide: the lowest handler sits in
`.entry.text`, some way above `_stext`, and the gap is a per-build fact no symbol-free reading can
correct. The code therefore never adopts it
([`_established_kaslr_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L289)
reads kallsyms and the note only). On aarch64 the vector branches are PC-relative, so the anchor
locates text only physically and yields no slide at all. The x86_64 text base has one use: when
kallsyms names neither `_stext` nor `_text`, it bounds how far an `init_task` candidate may sit
from the start of text
([`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)).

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
mistranslated by exactly `0x40000000`, and a 1G/3G kernel by `0x80000000`. Consumers that can
read the delta back verify it first, such as the `init_task` anchor and the
[vetted carve delta](#the-vetted-carve-delta). When nothing is checkable, the carve uses the
delta unvetted.

### The vetted carve delta

Without a full kallsyms, Pakunoda names symbols by carving `__ksymtab`
([Without kallsyms](../no-kallsyms/index.md)). That carve needs an image delta. The proposal comes
from the accepted note first, then from the architecture's fixed delta. Before the carve uses it,
Pakunoda reads it back at three places whose content it can predict:

- `init_task`, whose first 16 KiB must contain `swapper/`, the start of an idle task's `comm`
  (a bare `swapper` does not count);
- `init_uts_ns` and `linux_proc_banner`, which must hold the kernel release within 512 bytes.
  These two are checked only when the run knows the release.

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
code returns no default at all, on purpose. Every LA57 kernel can randomise the base, and
arithmetic with a wrong base returns an address that looks right. Six measured LA57 bases all
differ from the default
([`test_every_measured_la57_base_classifies_linear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_translate.py#L178)).
Because no base is ever proven, translation of a direct-map pointer always asks an attached,
verified [page-table walk](page-tables.md) first. With no base, the walk is the only route.

## Details

The four steps below follow the chart under [Measuring the slide](#measuring-the-slide). Each
says what is read, the exact check, where every number comes from, and which test pins it.

### Kallsyms gives a reading

**What is read.** One symbol of the recovered kallsyms table, and the architecture's link-time
address for it. No bytes of the image are read in this step.

| Architecture | Symbol read | Link-time address | Kernel source |
|---|---|---|---|
| x86_64 | `_stext`, else `_text` | `0xffffffff81000000` | [`__START_KERNEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_types.h#L39) is [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50) (`0xffffffff80000000`) plus the load address rounded up from [`PHYSICAL_START`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2096) (default 16 MiB). The linker script places [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) and [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123) both at that address. |
| x86_32 | `_text`, else `_stext` | `0xc1000000` or `0xc0100000` | The same `__START_KERNEL`, built on [`__PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_32_types.h#L18) (`0xc0000000`) with a 16 MiB or the old 1 MiB `PHYSICAL_START`. From release 4.19 the kallsyms scanner offers only the 16 MiB base; the slide reading still tries both. |
| arm64 | `_text`, else `_stext − 0x10000` | one of four `KIMAGE_VADDR` values | [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46) is `MODULES_END`, so it depends on the width and on [`MODULES_VSIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L49): 2 GiB at v6.12, 128 MiB at [`MODULES_VSIZE`](https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/include/asm/memory.h#L49) in v6.1. That gives `0xffff800008000000` and `0xffff800080000000` at 48 bits, `0xffffffc008000000` and `0xffffffc080000000` at 39. The linker puts [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170) at `KIMAGE_VADDR` and [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174) on the next `SEGMENT_ALIGN` boundary after the 64 KiB header. |

A `CONFIG_KALLSYMS_ALL=n` table can lack `_text`, so x86_32 and arm64 fall back to `_stext`. On arm64 that works because `_stext` sits a fixed 64 KiB above `_text`. On x86_32
2.6.26 `_stext` sits `0x10e8` above the base, so an `_stext`-only table declines rather than
yielding a wrong slide
([`test_text_is_preferred_over_stext`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L368)).

**The check.** On x86_64
([`resolve_kaslr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L785)) the shift is `_stext − 0xffffffff81000000`,
accepted when `shift >= 0` and `shift % 0x200000 == 0`. On x86_32
([`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L397)) the same test runs against both link
bases, and the smallest accepted shift wins. On arm64
([`KimageCandidate.read`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L181)) the shift must also be a multiple
of `0x10000` and lie below the width's KASLR ceiling, `2^(VA_BITS_MIN−3) + 2^(VA_BITS_MIN−2)`
(96 TiB at 48 bits, 192 GiB at 39). Again the smallest accepted shift wins, after the kernel
release has narrowed the candidates where it can
([`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L621)). Any other outcome is no reading, and
the de-shift warns *"KASLR shift is undeterminable from these symbols; reported as 0, which is not
the same as a kernel loaded at its link address"*.

**Why these values.** The alignments are kernel facts, each with its row in
[Thresholds](../reference/thresholds.md):

- x86_64, [2 MiB](../reference/thresholds.md#kaslr-alignment-x86-64): the decompressor picks the
  virtual slot in steps of
  [`CONFIG_PHYSICAL_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L806) in
  [`find_random_virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L796), and
  [`PHYSICAL_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L2194) defaults to `0x200000`.
- x86_32, [2 MiB](../reference/thresholds.md#kaslr-alignment-x86-32): there is no separate
  virtual choice. The decompressor hands the physical slot straight to
  [`virt_addr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L863), so the slide moves in
  `CONFIG_PHYSICAL_ALIGN` steps too. The two link bases sit `0xf00000` apart, not a multiple of
  2 MiB, so at most one of them gives an aligned shift. x86_32 allows `PHYSICAL_ALIGN` as fine as
  `0x2000`; a slide finer than 2 MiB is declined.
- arm64, [64 KiB](../reference/thresholds.md#kaslr-alignment-arm64): `early_map_kernel` takes the
  low 21 bits of
  [`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/map_kernel.c#L208) from the physical load address and
  the high bits from the seed
  ([`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/map_kernel.c#L245), masked with
  [`MIN_KIMG_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/boot.h#L18)). With KASLR on, the EFI stub places the image
  physically on [`EFI_KIMG_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/efi.h#L70) boundaries, which is
  [`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L163) (64 KiB) unless thread stacks need
  more. Real slides are therefore 64 KiB multiples, not 2 MiB ones, and a 2 MiB test would refuse
  them.

The smallest-shift rule is the code's choice: every candidate is a real link base, and the
least displacement consistent with one of them is taken.

![Three address lines: on x86_64 the recovered _stext must land on the 2 MiB grid from the link-time _stext; on x86_32 _text is tried against two link bases whose grids are half a slot apart; on arm64 _text is tried against two KIMAGE_VADDR candidates on a 64 KiB grid and the smallest shift is chosen](../assets/diagrams/kaslr-alignment-grid.svg)

**Worked example** (illustrative addresses, the ones in the figure).

- x86_64: `_stext` reads `0xffffffff86000000`. The shift is `0x5000000`, 40 slots of 2 MiB:
  accepted. A table whose `_stext` reads `0xffffffff83100000` gives `0x2100000`, 16.5 slots: no
  reading.
- x86_32: `_text` reads `0xc5000000`. Against `0xc1000000` the shift is `0x4000000`, 32 slots:
  accepted. Against `0xc0100000` it is `0x4f00000`, 39.5 slots: refused.
- arm64: `_text` reads `0xffff80008b6a0000`. Both 48-bit bases give 64 KiB-aligned shifts,
  `0x0b6a0000` and `0x836a0000`. The smaller wins, with base `0xffff800080000000`. A 6.8 release
  string keeps that base and the 39-bit `0xffffffc080000000`. The 39-bit base lies above this
  `_text`, so only `0xffff800080000000` gives a shift.

**Pinned by.** [`TestAArch64KaslrShift`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_arch.py#L738) (64 KiB
granularity, smallest shift, `_stext` fallback, misaligned and negative shifts),
[`test_the_alignment_is_what_separates_the_two_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L335) and [`TestKaslrCeiling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_kimage_candidates.py#L209).

### Measured, assumed or none

**What is read.** The reading from the previous step, and the frame the kallsyms table's base was
decoded in (`kallsyms_base_frame` in the run metadata).

**The check.** [`_publish_report_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L528) stores the
reading as `kallsyms_kaslr_shift`, or `None` when there was no reading. Then:

- a stored integer is a *measured* slide, zero included
  ([`measured_kaslr_shift`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L387));
- a zero from a table whose base frame is `link` is *assumed*
  ([`kaslr_shift_is_assumed`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L397)). Such a table was decoded
  against the link-time text base, so it reads zero by construction. The run warns *"Symbol
  addresses come from a link-time base, so the reported KASLR shift of 0 is an assumption, not a
  measurement"*;
- `None` is *none*.

**Why.** No threshold is involved. The split exists because only a measured zero licenses
arithmetic on link addresses. An assumed zero on a kernel that did slide would place every symbol
by the wrong amount.

**Illustration.** The [slide figure](#what-the-kernel-randomises) at the top of this page shows
the two virtual columns a measured slide connects. An assumed zero is a table read in the left
column only.

**Worked example** (illustrative). A runtime-frame table yields `_stext = 0xffffffff81000000`:
shift 0, measured, and this kernel sits at its link address. A self-relative table decoded
against `0xffffffff81000000` yields the same `_stext`, but its base frame is `link`: shift 0,
assumed, and the note rung may still replace it.

**Pinned by.**
[`TestTellingAnAssumedZeroFromAMeasuredOne`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L113)
and [`TestApplyReportPublishesTheReading`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L72).

### The note's gates

**What is read.** From the accepted vmcoreinfo note: `KERNELOFFSET`, the image delta it states
(x86_64 `phys_base`, arm64 `kimage_voffset`; see [Measuring the image delta](#measuring-the-image-delta)),
and how many symbols it shares with kallsyms. From the kallsyms scan: the virtual address the
self-relative `kallsyms_offsets` array is expressed against (`kallsyms_offsets_va`, link frame)
and the physical address it was found at. The kernel computes the offset as
[`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/setup.h#L95) on x86_64 (`_text − __START_KERNEL`) and
[`kaslr_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L245) on arm64 (`_text − KIMAGE_VADDR`): the
same quantity as the slide.

**The check.** With no kallsyms reading, the note's offset is taken when it is non-zero, ungated.
To replace an assumed zero it must pass three gates, in order
([`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)):

1. [overlap](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L131):
   the note cross-validated against kallsyms on at least 2 shared symbols;
2. [alignment](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L147): `KERNELOFFSET >= 0` and
   `KERNELOFFSET % kaslr_alignment == 0`;
3. [image delta](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L162): the slide the table implies,
   `note_delta − (kallsyms_offsets_va − table_phys)`, equals `KERNELOFFSET`. If any input is
   missing the gate abstains.

On the BTF and no-BTF legs, the link-frame decode runs all three gates
([`_link_frame_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L266)) and records a refusal.
The publishing rung ([`_note_slide_stands`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L272)) honours
that refusal and otherwise re-runs gates 1 and 2 without a warning; it no longer holds the
kallsyms metadata, so gate 3 abstains there. Structural recovery's own kallsyms scan offers the
decode no link-frame slide, so there the publishing rung decides alone.

**Why these values.** The overlap floor is
[`_MIN_PROMOTION_OVERLAP`](../reference/thresholds.md#kaslr-promotion-overlap), 2. A note that
states no `KERNELOFFSET` has its offset derived from the shared names, so one shared symbol
cannot disagree with it. A note that does state one is still checked against a single shared
symbol
([`vmcoreinfo.py#L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L218)).
Two is the smallest set whose per-symbol displacements can disagree with each other. The alignment is the kernel fact of the first
step. Gate 3 rests on the difference between two numbers. The
[image delta](../reference/glossary.md#image-delta) of the frame the kernel ran in is the note's;
the delta of the frame the table is written in is `kallsyms_offsets_va − table_phys`. Both
describe the same physical bytes, so they differ by exactly the slide. The slide and the image
delta are therefore different numbers, and gate 3 is the one place that needs both.

**Illustration.** The [slide figure](#what-the-kernel-randomises) shows the two arrows: `+ slide`
between the virtual columns and `− image delta` down to physical memory.

**Worked example** (illustrative, x86_64). The note states `phys_base = 0x1a200000`, so its delta
is `0xffffffff80000000 − 0x1a200000 = 0xffffffff65e00000`, and `KERNELOFFSET = 0x5000000`.
`kallsyms_offsets` is expressed against `0xffffffff82a00000` and was found at physical
`0x21c00000`, a table delta of `0xffffffff60e00000`. The implied slide is
`0xffffffff65e00000 − 0xffffffff60e00000 = 0x5000000`. It matches, so gate 3 passes. Had the note
said `0x5200000`, the run would warn *"the note states 0x5200000 but the kallsyms table's own image
delta implies 0x5000000"*.

**Pinned by.** [`TestTheGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L220),
[`TestTheImageDeltaCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L195),
[`TestTheCorroborationAbstainsRatherThanVetoes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py#L160)
and [`TestTheAssumedZeroRungDemandsCorroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L285).

### Publishing and de-shifting

**What is read.** The settled slide, and every address in the symbol table.

**The check.** [`_publish_kaslr_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L248) writes the
slide under `kaslr_shift` with `setdefault`, so a slide another leg already established (the donor
witnesses on a text-only table) is kept. With no slide nothing is written. A link-frame table that
adopted the note's offset is copied unchanged, because it is already in the link frame
([`_external_slide_on_offer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/deshift.py#L279)). Every other table is
[de-shifted](../reference/glossary.md#de-shift) one address at a time by
[`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830): an address is returned unchanged when the slide
is `<= 0` or the value is not a kernel virtual address. Otherwise `value − slide` is wrapped to
pointer width and canonicalised.

**Why.** The not-a-kernel-address guard is for `CONFIG_ABSOLUTE_PERCPU` tables, which store
per-CPU symbols as small section offsets. Those offsets are already their own link-frame value.

**Illustration.** In the [slide figure](#what-the-kernel-randomises), de-shifting moves an address
from the runtime column back along the `+ slide` arrow.

**Worked example** (illustrative). With slide `0x5000000`, a runtime `init_task` at
`0xffffffff87a0c940` is written to the ISF as `0xffffffff82a0c940`. A per-CPU symbol stored as
`0x1f000` stays `0x1f000`.

**Pinned by.** [`TestDeshiftVa`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_deshift.py#L63),
[`TestPercpuOffsetIsNotAKernelVa`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_deshift.py#L164) and
[`TestPipelinePublishesTheConclusion`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L177).

## Related pages

- [Address frames](address-frames.md): the frames these distances connect.
- [Page tables](page-tables.md): translating addresses outside the image.
- [vmcoreinfo](vmcoreinfo.md): the note that states `KERNELOFFSET` and `phys_base`.
