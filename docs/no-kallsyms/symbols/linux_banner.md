---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [anchor]
source:
  - src/pakunoda/init_task.py
  - src/pakunoda/pipeline_stages/layout_leg.py
  - src/pakunoda/pipeline_stages/synthesis_stage.py
  - src/pakunoda/pipeline_stages/layout_stage.py
  - src/pakunoda/profile_selector.py
  - src/pakunoda/recovery/layout/reads.py
  - src/pakunoda/core/constants.py
  - src/pakunoda/generators/isf_generator.py
  - src/pakunoda/generators/vmcoreinfo_types.py
tests:
  - tests/unit/test_pipeline_banner_va_zero.py
  - tests/unit/test_pipeline_ksymtab_carve_delta.py
  - tests/unit/test_data_symbols_runtime_image_window.py
  - tests/unit/core/test_constants.py
---

# `linux_banner`

[`linux_banner`](../../reference/glossary.md#banner-linux-banner) is the "Linux version …" string in `.rodata`. Volatility 3's `LinuxStacker`
takes its address, and its profile matcher reads the symbol's `constant_data`
(`core/vol3_contract.py`). On ARM64, Volatility also derives `VA_BITS` from the address.
This page covers the address. The [banner explainer](../../how-it-works/banner.md) covers how
Pakunoda finds and reads the string itself.

## At a glance

| | |
|---|---|
| Kernel object | `const char linux_banner[]` defined in [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) does not name it: a `CONFIG_KALLSYMS_ALL=n` table does not name `linux_banner`, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64, aarch64 and [x86_32](../../reference/glossary.md#x86-32), wherever the architecture can state its [kernel-image window](../../reference/glossary.md#kernel-image-window) |
| Kernel versions | all, with one gap: on arm64 6.5–6.7, or a newer arm64 kernel whose release is unknown, no copy lands (see [the kernel-image window](#the-kernel-image-window)). Since v6.1 the definition sits in `init/version-timestamp.c`, with the same shape |
| Pakunoda function | `init_task.compute_banner_va`, called from `pipeline_stages.synthesis_stage._banner_va_stage` ([BTF](../../reference/glossary.md#btf) leg) and `pipeline_stages.layout_leg._synthesise_layout_banner` (no-BTF layout leg, through `_pick_banner_va` and `_image_banner_va`) |

## What it is in the kernel

[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
is a constant string built from the release, the build user and host, the compiler and the
build version, ending in `"\n"`. Being `const`, it sits in `.rodata`, linked into the kernel
image. Kernels before v6.1 define
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44) once, in
`init/version.c`.

From v6.1 `.rodata` holds two copies. `init/version.c` declares
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) weak and
includes the definition, with a temporary build version
([`UTS_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L40)). The final
link adds
[`init/version-timestamp.o`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L75)
last, and its copy is the strong one that the symbol names. The two copies are byte-identical
only when the build sets both
[`KBUILD_BUILD_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L31) and
[`KBUILD_BUILD_TIMESTAMP`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L32).

The same text can appear elsewhere in memory. `start_kernel` prints the banner in an early log
line, so the log buffer holds a copy, and page-cache pages can hold more. Only the strong
`.rodata` copy has the address that the symbol table gives `linux_banner`.

## How Pakunoda finds it

Both routes turn a physical banner copy into a virtual address with an [image delta](../../reference/glossary.md#image-delta)
(`VA − PA`) from [`init_task`](../../reference/glossary.md#init-task). They keep a copy only if its address lands in the
architecture's kernel-image window.

1. **Collect copies.** The banner scanner's hits whose bytes equal the settled banner.
2. **Translate.** Each copy's runtime address is `phys + delta`, masked as a kernel pointer
   (`runtime_image_va`).
3. **Window test.** The address must lie in the runtime kernel-image window for the inferred
   `VA_BITS` and the kernel release (`_banner_image_window`). Copies outside are spurious.
4. **Pick.** In the BTF leg, `compute_banner_va` keeps the surviving copy physically nearest
   `init_task`. The layout leg first tries only the copy the run settled on
   (`settled_banner_phys`). When that copy does not land, it tries copies whose address lies
   below `init_task`, nearest first.
5. **[De-shift](../../reference/glossary.md#de-shift).** The [KASLR](../../reference/glossary.md#kaslr) [slide](../../reference/glossary.md#slide) is removed, so the stored address is in the link frame.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(copies matching the settled bytes) --> B(phys + init_task image delta)
    B --> C{in image window?}
    C -->|no| X[not stored]
    C -->|yes| D{which leg?}
    D -->|BTF leg| E(nearest copy to init_task)
    D -->|layout leg| F(settled copy, else nearest below init_task)
    E --> R[linux_banner, de-shifted]
    F --> R
    F -->|neither lands| X
```

The layout leg records each adoption under `layout_types.synthesised_symbols`, with an
evidence line that names the physical copy and the validated delta, so the run says the name
did not come from kallsyms.

## Details

The five steps below follow the chart: which copies are considered, how a physical copy becomes
an address, the window test, the choice among copies, and what is published. Finding and
ranking the banner text itself, decoys included, is explained once in
[Banner, Details](../../how-it-works/banner.md#details); this section starts from the banner the
run settled on.

![Three banner copies on an x86_32 physical line: B1 in .rodata below init_task, B2 in the log buffer in .bss above it, and B3 in a page-cache page; the image window covers the whole image and the RAM above it, B3 maps outside the window and is dropped, B2 is nearer init_task, and the layout leg takes B1 because it lies below init_task](../../assets/diagrams/banner-image-copy.svg)

### The copies and the settled banner

**What is read.** The banner scanner's hits (`ScanResult`s named `linux_banner`), each with its
physical address and its bytes, and the run's settled banner: `banner_bytes`, and on the layout leg
also its physical address.

**The check.** A hit is a candidate only when its bytes equal `banner_bytes` exactly
([`_kernel_image_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2523);
[`matching_banner_scans`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1867)
on the layout leg). On 6.1 and later that keeps out the weak `.rodata` copy when its temporary
build version differs from the settled banner. The settled address is
[`settled_banner_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1745):
the recorded `banner_phys` when there is one, else the first matching hit in scan order, else the
sole hit when no bytes were settled, else None. With no settled bytes the BTF leg does not run
([`_banner_va_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L279)),
and with no settled address the layout leg adds nothing.

**Why this value.** No threshold. Equality of bytes is what makes copies interchangeable for
the name: a stale page-cache copy can be byte-identical to the `.rodata` one, which is why the
next two steps exist.

**Pinned by.** `test_no_settled_banner_adds_nothing` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L234).

### From a physical copy to a runtime address

**What is read.** One number per run: `init_task`'s [image delta](../../reference/glossary.md#image-delta),
`VA − PA` for the kernel image. The BTF leg takes it from its `init_task` result
(`va_to_pa_delta`; see [init_task, Details](../../how-it-works/init-task.md#details)). The layout
leg takes the delta that placed the table's `init_task`. It tries each delta the run holds in
order: the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve's, the VMCOREINFO note's,
then the architecture's build-time delta, such as [`PAGE_OFFSET`](../../reference/glossary.md#page-offset) on x86_32. A delta qualifies when
its image reads pass their [self-test](../../reference/glossary.md#self-test) and show an idle comm
at `init_task`. The first that shows the running `swapper/0` wins, else the first that shows bare
`swapper`. A banner-implied delta exists only when the table already names `linux_banner`, so it
never places `init_task` in a run that synthesises the banner
([`_place_init_task_for_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_stage.py#L171)).

**The check.** [`runtime_image_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2498)
computes `(phys + delta) mod 2^64`, then masks it as a kernel pointer. The result is a runtime
address: it already includes the [slide](../../reference/glossary.md#slide).

**Why this value.** `linux_banner` is a `const` array linked into `.rodata`, inside the kernel
image, and the image is mapped at one constant distance from its physical copy. One delta
therefore serves every image object; see [KASLR, the image delta](../../how-it-works/kaslr.md#measuring-the-image-delta).
On x86_32 the delta is `PAGE_OFFSET`, because the image lives in the [direct map](../../reference/glossary.md#direct-map).

**Worked example** (from the unit test). An i386 layout-leg run with delta `0xc0000000` and the
settled copy at physical `0x5900000` gives the runtime address `0xc5900000`.

**Pinned by.** `test_the_image_copy_fills_both_frames_and_the_record` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L212).

### The kernel-image window

**What is read.** The architecture's runtime [kernel-image window](../../reference/glossary.md#kernel-image-window)
for this run: `ArchDefinition.runtime_kernel_image_va_range(slide, va_bits, kernel_version)`
([`_banner_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2506)).
`va_bits` is the address width the run inferred; `kernel_version` picks the link-base generation
within a width. The arm64 image base moved when `MODULES_VSIZE` grew from 128 MiB to 2 GiB in
v6.5. The code treats 6.2–6.7 as ambiguous and takes the older, lower base there, so a copy from
a 6.5–6.7 kernel does not land.

**The check.** A candidate survives when `low <= runtime address <= high`, both ends inclusive.
A window the architecture cannot state (None) admits nothing. The window is resolved once per
`compute_banner_va` call, because it is the same for every copy.

**Why these bounds.** They are architecture data, not tuning: the table and the figure in
[`init_cred`, the residency gate](init_cred.md#the-residency-gate) give each bound and its kernel
source. The window moves with the slide only where the architecture declares a KASLR ceiling and
the slide is legal. A window drawn at the wrong width admits nothing. On arm64 an unknown width
takes the default of 48 bits, and an unknown or ambiguous release takes the lowest [link base](../../reference/glossary.md#link-base),
never the union of both windows. The window is wider than the image: a copy whose `phys + delta`
falls outside it is dropped, but a page-cache copy near the image can still land, and the pick
below decides.

![Three schematic address lines showing the kernel-image window on x86_64, arm64 and x86_32](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** [`test_data_symbols_runtime_image_window.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_runtime_image_window.py#L83)
(`TestComputeBannerVa`: a slid copy is found and de-shifted; a slide above the ceiling finds
nothing) and `test_no_copy_in_the_image_window_adds_nothing` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L205).

### Choosing among copies that land

**What is read.** The surviving copies' physical addresses and `init_task`'s physical address.

**The check.** The BTF leg's
[`compute_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2447)
keeps the copy with the smallest `|phys − init_task.phys|`; ties keep the first in scan order. The
layout leg's [`_pick_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L403)
runs the same function up to twice over narrower lists: first only the settled copy; if that does
not land, every matching copy whose runtime address is below `init_task`'s, nearest first.

**Why this order.** `start_kernel` prints the banner in an early log line
([`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L924)), so the printk
buffer holds a copy, and that buffer
([`__log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L527)) is in
`.bss`, inside the image window too. The x86 and arm64 linker scripts place `.rodata` first, then
`.data`, then `.bss`
([`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L159) to
[`.bss`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L390) on x86,
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L190) to
[`BSS_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L317)
on arm64). With that order, `linux_banner` lies below `init_task`, and the log-buffer copy above
it. Nearest-copy alone can therefore pick the log buffer. A layout-leg test models this 2.6.26
x86_32 case with synthetic addresses. Trying the settled copy first matters because the banner ranking
already chose it on its own evidence.

**Worked example** (from the unit tests, x86_32, delta `0xc0000000`). `init_task` is at physical
`0x5600000`. The settled copy at `0x5900000` lands and wins, although a log-buffer copy at
`0x5601000` is nearer. When the settled copy is at `0x10` (outside the window), the copies at
`0x5601000` (above `init_task`), `0x5500000` (different text) and `0x5000000` are passed over for
the same-text copy below `init_task` at `0x5200000`, the nearest of those below.

**Pinned by.** `test_the_settled_copy_wins_over_a_log_buffer_copy_nearer_init_task`
([`TestSynthesiseLayoutBanner`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L226)),
`TestSynthesiseLayoutBannerFallback` (`test_the_same_text_copy_below_init_task_is_taken`,
`test_no_same_text_copy_below_init_task_adds_nothing`,
`test_a_landed_settled_copy_wins_over_a_nearer_copy_below_init_task`) in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L278).

### Publication: frame, provenance and `constant_data`

**What is read.** The chosen runtime address and the slide.

**The check.** The address is [de-shifted](../../reference/glossary.md#de-shift) to the
[link frame](../../reference/glossary.md#link-frame): `(runtime − slide) mod 2^64`, masked. It is
stored only if it is non-zero and the table does not already name `linux_banner`
([gap-only](../../reference/glossary.md#gap-only)). The BTF leg writes it into the merged table. The
layout leg ([`_synthesise_layout_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L361))
writes the link-frame address to the table and the runtime one to the leg's runtime map. The
leg's banner self-test
([`_banner_check`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L263))
does not check it: that test ran at placement, before this step, and skipped for lack of a
`linux_banner`. Nothing re-runs it. The step also returns the entry for
[`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols), with one of two evidence
lines ([`_banner_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L427)):

```text
settled .rodata banner at phys 0x5900000 + validated image delta 0xc0000000
running image's .rodata banner at phys 0x5200000 + validated image delta 0xc0000000 (settled copy at 0x10 lands outside the image window; 2 other same-text copies rejected)
```

In the unit test's i386 run the slide is `0x4000000`, so the runtime `0xc5900000` is stored as
`0xc1900000`.

**Why it is recorded as synthesised.** A `CONFIG_KALLSYMS_ALL=n` table keeps the symbols in the
text ranges and, from v6.10, the
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and `__stop_`
section markers. It never names `linux_banner`. Volatility 3's `LinuxStacker` still needs
`linux_banner` before any plugin runs. It scans memory for the symbol's `constant_data` to match
the profile, and on arm64 it derives `VA_BITS` from the address's sign extension
(`core/vol3_contract.py`). The record tells the reader that the name was derived, not read from
kallsyms.

**`constant_data`.** Both emitters of a synthesised `linux_banner` write the run's banner bytes,
not the address's bytes, as
`constant_data` through
[`encode_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L489):
the banner with trailing newlines and NULs stripped, plus `"\n\0"`
([`BANNER_CONSTANT_DATA_SUFFIX`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L486)),
base64-encoded. That matches the kernel's array, whose string ends in
[`"\n"`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L30) followed by the
terminating NUL. The BTF leg's [`ISFGenerator`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L808)
and the layout leg's [`_emit_banner_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L284)
both use it. A doubled suffix matches nothing, which is why the encoder strips first. The
[donor](../../reference/glossary.md#donor) path is the exception: `profile_selector.stamp_banner_constant_data` encodes the raw bytes
without this step.

**Why a zero is never stored.** When no copy lands, `compute_banner_va` returns 0 and nothing is
stored. A stored zero would shadow later tiers, such as a System.map, that could supply the
name, and would give arm64 Volatility a `VA_BITS` of 65.

**Pinned by.** [`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py#L136)
(a zero never reaches the table; a real address is stored; a System.map supplies the banner a
failed synthesis could not; a successful synthesis still wins),
`test_a_banner_kallsyms_named_is_left_untouched` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L199),
and `test_the_decoded_value_is_the_banner_plus_the_rodata_suffix` in
[`core/test_constants.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_constants.py#L544).

## Why the answer is unique

The window test drops every copy whose `phys + delta` falls outside the image window, such as a
copy far from the image. A copy inside the window can still be the wrong one: the log buffer is in
`.bss`, inside the image too. The layout leg's rule handles that by order. On x86 and arm64
`.rodata` comes first, then `.data`, then `.bss`, so `linux_banner` sits below `init_task` and
the log buffer above it. On a 2.6.26 x86_32 image `init_task` is at physical `0x34e300` and the
`.rodata` copy at `0x2bf000` (both recorded in the i386 donor tests,
`test_i386_donor_manifest.py` and `test_init_task_donor_layout.py`); a log-buffer copy above
`init_task` can be nearer, as the figure above shows with an illustrative address.

From v6.1 one tie remains. A build that sets both `KBUILD_BUILD_VERSION` and
`KBUILD_BUILD_TIMESTAMP` leaves two identical `.rodata` copies, both inside the window and below
`init_task`. The strong copy is the last `.rodata` input
([`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L449-L453)),
so it lies nearer `init_task`, and the BTF leg's nearest-copy rule prefers it. The banner ranking
holds the lower, weak copy, and the layout leg takes it first, at an address the symbol does not
have.

### When it declines

- No banner was settled, or no copy lands in the window. Nothing is stored. A stored zero would
  shadow later tiers, such as a System.map, that could supply the name, and would give ARM64
  Volatility a `VA_BITS` of 65. On the BTF leg, when a banner was settled but no copy lands, the
  debug log reads *"Not storing linux_banner: no kernel-image copy of the banner was located, and
  a zero would shadow the later gap-filling tiers"*.
- There is no `init_task` result or no architecture: `compute_banner_va` returns 0.
- The architecture cannot state its image window: no copy is accepted.
- A name kallsyms already gave is never replaced, on either route.

See [regimes](../../how-it-works/regimes.md), [Address frames](../../how-it-works/address-frames.md),
the [init_task explainer](../../how-it-works/init-task.md) for the delta, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py)
- [`pipeline_stages/synthesis_stage.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`pipeline_stages/layout_stage.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_stage.py)
- [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
- [`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py)
- [`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py)
- [`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py)
- [`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py)
- [`test_data_symbols_runtime_image_window.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_runtime_image_window.py)
- [`core/test_constants.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_constants.py)
