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

A memory dump can contain several copies of the string "Linux version …". Which address belongs
to [`linux_banner`](../../reference/glossary.md#banner-linux-banner)? Volatility 3 needs the
address of the array in `.rodata` for `LinuxStacker` and the symbol's `constant_data` to match a
profile (`core/vol3_contract.py`). On arm64, Volatility also derives `VA_BITS` from this
address.

Here we describe how Pakunoda recovers the address. For the scan and the string itself, see the
[banner explainer](../../how-it-works/banner.md).

## At a glance

| | |
|---|---|
| Kernel object | `const char linux_banner[]` defined in [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) omits `linux_banner`. A table built with `CONFIG_KALLSYMS_ALL=n` excludes this symbol. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | x86_64, aarch64 and [x86_32](../../reference/glossary.md#x86-32), provided that the architecture specifies a [kernel-image window](../../reference/glossary.md#kernel-image-window). |
| Kernel versions | All releases, with a limitation on arm64. On v6.5–v6.7 and on newer kernels of unknown release, [the kernel-image window](#the-kernel-image-window) excludes the banner. In v6.1, the definition moved to `init/version-timestamp.c`. The format stayed the same. |
| Pakunoda function | Both legs call `init_task.compute_banner_va`. The [BTF](../../reference/glossary.md#btf) leg calls it from `pipeline_stages.synthesis_stage._banner_va_stage`. Without BTF, `pipeline_stages.layout_leg._synthesise_layout_banner` calls it through `_pick_banner_va` and `_image_banner_va`. |

## What it is in the kernel

The kernel stores
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
in a constant character array in `.rodata`. The string contains the release, the user and host
that built the kernel, the compiler and the build version. It ends in `"\n"`. Before v6.1,
`init/version.c` contained the only definition of
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44).

From v6.1 onwards, `.rodata` contains two copies. In `init/version.c`, the kernel declares
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) as a weak
symbol and includes its definition with a temporary build version
([`UTS_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L40)). The linker
adds
[`init/version-timestamp.o`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L75)
last. This object supplies the strong definition, and the symbol refers to this second copy.

The two strings have identical bytes only if the build specifies both
[`KBUILD_BUILD_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L31) and
[`KBUILD_BUILD_TIMESTAMP`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L32).

Other copies can occur outside `.rodata`. Early in the boot process, `start_kernel` prints the
banner. The log buffer therefore contains a copy, and the page cache can contain several more.
Only the strong definition gives the address of `linux_banner` in the symbol table.

## How Pakunoda finds it

Both methods use the [image delta](../../reference/glossary.md#image-delta) (`VA − PA`) of
[`init_task`](../../reference/glossary.md#init-task) to translate each physical address into a
virtual address. Only addresses in the kernel-image window qualify.

1. **Compare the bytes.** Keep the scan results that match the banner selected earlier in the
   run.
2. **Translate each address.** The function `runtime_image_va` adds the delta to the physical
   address and masks the result as a kernel pointer.
3. **Check the range.** Discard addresses outside the runtime kernel-image window that
   `_banner_image_window` determines from `VA_BITS` and the kernel release.
4. **Select a copy.** On the BTF leg, `compute_banner_va` selects the copy physically closest to
   `init_task`. The layout leg first tries the copy at `settled_banner_phys`. If this fails, it
   selects the closest match whose runtime address is below that of `init_task`.
5. **[De-shift](../../reference/glossary.md#de-shift) the address.** Subtract the
   [KASLR](../../reference/glossary.md#kaslr) [slide](../../reference/glossary.md#slide) to
   obtain the address in the link frame.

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

The layout leg records the result under `layout_types.synthesised_symbols`. The evidence gives
the physical address of the selected copy and the validated delta. Thus, the reader can
distinguish a derived address from one that kallsyms supplied.

## Details

The chart starts with the banner that Pakunoda has already selected. For the scan, the ranking
and the treatment of decoys, see [Banner, Details](../../how-it-works/banner.md#details). In the
following, we examine how Pakunoda translates the addresses, checks the range, selects a copy
and records the result.

![Three copies of the same banner in physical memory on x86_32. The window covers the image and part of the RAM above it. B3 in the page cache lies outside this window. B2 in the log buffer in .bss is closest to init_task, but only B1 in .rodata lies below init_task and qualifies for the layout fallback.](../../assets/diagrams/banner-image-copy.svg)

### The copies and the settled banner

**What is read.** Each `ScanResult` from the `linux_banner` scanner contains a physical address
and the bytes at that address. Both legs use the selected string (`banner_bytes`). The layout
leg also needs its physical address.

**The check.** The bytes must match `banner_bytes` exactly (see
[`_kernel_image_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2523)
and, for the layout leg,
[`matching_banner_scans`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1867)).
On v6.1 and later, this test excludes the weak definition if its temporary build version differs
from the selected version.

The function
[`settled_banner_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1745)
returns `banner_phys` if the run recorded it. Otherwise, it returns the first matching address
in scan order. If the run selected no bytes, the function can still return the address of a
single hit. In all other cases it returns `None`.

Without `banner_bytes`, the BTF leg skips synthesis of the banner address
([`_banner_va_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L279))
and the layout leg has no matching copies to examine. The latter also requires a settled
address.

**Why this value.** The comparison needs no threshold. However, the page cache can contain a
stale copy that matches the array in `.rodata` byte for byte. To distinguish these copies,
Pakunoda also checks their addresses.

**Pinned by.** `test_no_settled_banner_adds_nothing` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L234).

### From a physical copy to a runtime address

**What is read.** Both legs need the [image delta](../../reference/glossary.md#image-delta) of
`init_task`, i.e. `VA − PA` for the kernel image. On the BTF leg, the result for `init_task`
supplies `va_to_pa_delta` (see [init_task, Details](../../how-it-works/init-task.md#details)).
The layout leg uses the delta with which it located the table's `init_task` in physical memory.

In order, the layout leg tries the delta from the
[`__ksymtab`](../../reference/glossary.md#ksymtab) carve, the VMCOREINFO note and the
architecture's build-time mapping, e.g. [`PAGE_OFFSET`](../../reference/glossary.md#page-offset)
on x86_32. The delta must permit Tier A reads, and no applicable
[self-test](../../reference/glossary.md#self-test) may fail. At this point the banner check is
skipped, and `kimage_voffset` can be absent.

To identify the idle task, `_idle_comm_in_window` searches the first 16 KiB at the proposed base
for `swapper/0` or `swapper`, each followed by a NUL byte. This search does not require the
offset of `comm`. Pakunoda accepts the first delta that gives `swapper/0`. If none does, it uses
the first that gives `swapper`.

A delta derived from the banner requires a table entry for `linux_banner`. Thus,
[`_place_init_task_for_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_stage.py#L171)
cannot use this delta when Pakunoda has to recover the symbol itself.

**The check.** The function
[`runtime_image_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2498)
computes `(phys + delta) mod 2^64` and masks the result as a kernel pointer. This runtime
address already includes the [slide](../../reference/glossary.md#slide).

**Why this value.** The distance between the physical and virtual addresses is constant
throughout the kernel image. As `linux_banner` is a `const` array in `.rodata`, the same delta
applies to `init_task` and `linux_banner` (see
[KASLR, the image delta](../../how-it-works/kaslr.md#measuring-the-image-delta)). On x86_32, the
image lies in the [direct map](../../reference/glossary.md#direct-map). The delta is
`PAGE_OFFSET`.

**Worked example.** In the i386 unit test, the layout leg adds `0xc0000000` to the physical
address `0x5900000` of the selected copy. Its runtime address is `0xc5900000`.

**Pinned by.** `test_the_image_copy_fills_both_frames_and_the_record` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L212).

### The kernel-image window

**What is read.** To obtain the runtime
[kernel-image window](../../reference/glossary.md#kernel-image-window),
[`_banner_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2506)
calls `ArchDefinition.runtime_kernel_image_va_range` with the slide and the keyword arguments
`va_bits` and `kernel_version`. The inferred address width (`va_bits`) determines the layout.
Within that layout, the release (`kernel_version`) determines the link base.

In v6.5, `MODULES_VSIZE` on arm64 increased from 128 MiB to 2 GiB. This moved the image base.
Pakunoda treats v6.2–v6.7 as ambiguous and uses the older, lower base throughout this interval.
Consequently, the window excludes the actual banner on v6.5–v6.7.

**The check.** The bounds are inclusive. A copy qualifies if `low <= runtime address <= high`.
If the architecture returns `None`, no copy qualifies. All candidates share the same window, so
`compute_banner_va` obtains it once per call.

**Why these bounds.** The architecture specifies both limits. The table and figure in
[`init_cred`, the residency gate](init_cred.md#the-residency-gate) give the values and the
corresponding kernel sources. Pakunoda moves the window with the slide only if the architecture
specifies a KASLR ceiling and the slide is valid.

A window for the wrong address width can exclude every candidate. On arm64, the default width is
48 bits. If the release is unknown or ambiguous, Pakunoda uses the lowest
[link base](../../reference/glossary.md#link-base). It never combines the two windows.

The window extends beyond the kernel image. It excludes distant copies, but a page in the cache
can be close enough to the image for `phys + delta` to fall within the bounds. We therefore also
consider the position of each copy relative to `init_task`.

![Three schematic address lines showing the kernel-image window on x86_64, arm64 and x86_32](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** In
[`test_data_symbols_runtime_image_window.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_runtime_image_window.py#L83),
`TestComputeBannerVa` checks that the function finds a relocated copy and subtracts the slide. A
slide above the ceiling leaves the window in its original position, so the relocated copy in the
test falls outside it. See also `test_no_copy_in_the_image_window_adds_nothing` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L205).

### Choosing among copies that land

**What is read.** Pakunoda uses the physical addresses of `init_task` and of each copy that
passed the window test.

**The check.** On the BTF leg,
[`compute_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2447)
minimises `|phys − init_task.phys|`. For equal distances, the first match in scan order takes
precedence.

On the layout leg,
[`_pick_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L403)
calls the same function at most twice. The first call considers only the copy at the settled
address. If this call fails, the second considers all matches with a runtime address below that
of `init_task` and selects the physically closest one in the window.

**Why this order.** An early call to `printk` in `start_kernel` copies the banner
([`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L924)) into the log
buffer
([`__log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L527)). This
buffer lies in `.bss`, which is also part of the kernel image. Selecting the closest copy can
therefore give the address of a log entry.

The linker scripts for x86 and arm64 place `.rodata` before `.data` and `.bss` after it (see
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L159) to
[`.bss`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L390) on
x86 and
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L190)
to
[`BSS_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L317)
on arm64). Thus, `linux_banner` lies below `init_task`, whereas the copy in the log buffer lies
above it. The layout leg applies this ordering only as a fallback, since the earlier ranking
already provided evidence for the selected copy.

**Worked example.** The x86_32 unit test models the risk of a closer log entry in the 2.6.26
figure. Its fixture uses `4.19.0-12-686`, a delta of `0xc0000000` and synthetic addresses. Here
the selected copy at `0x5900000` lies *above* `init_task` at physical address `0x5600000`. The
layout leg accepts it even though the log entry at `0x5601000` is closer.

Now suppose the selected copy is at `0x10`. Its runtime address falls outside the window. The
layout leg excludes `0x5601000` because it lies above `init_task` and `0x5500000` because the
text differs. Both `0x5200000` and `0x5000000` qualify. Of these two, `0x5200000` is closer to
`init_task`.

**Pinned by.** In `test_pipeline_ksymtab_carve_delta.py`, see
[`test_the_settled_copy_wins_over_a_log_buffer_copy_nearer_init_task`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L226)
in `TestSynthesiseLayoutBanner`. The class
[`TestSynthesiseLayoutBannerFallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L278)
includes `test_the_same_text_copy_below_init_task_is_taken`,
`test_no_same_text_copy_below_init_task_adds_nothing` and
`test_a_landed_settled_copy_wins_over_a_nearer_copy_below_init_task`.

### Publication: frame, provenance and `constant_data`

**What is read.** The inputs are the runtime address of the selected copy and the slide.

**The check.** Pakunoda computes `(runtime − slide) mod 2^64` and masks the result as a kernel
pointer. This gives the [de-shifted](../../reference/glossary.md#de-shift) address in the
[link frame](../../reference/glossary.md#link-frame). It must be non-zero, and the table must
have no entry for `linux_banner` ([gap-only](../../reference/glossary.md#gap-only)).

The BTF leg inserts this address into the merged table. On the layout leg,
[`_synthesise_layout_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L361)
stores the link-frame address in the table and the runtime address in a separate map. The
self-test
[`_banner_check`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L263)
ran earlier, when Pakunoda located `init_task`. It skipped the banner check because
`linux_banner` was missing. The test does not run again.

The layout leg also returns an entry for
[`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols). The function
[`_banner_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L427)
supplies one of the following two messages.

```text
settled .rodata banner at phys 0x5900000 + validated image delta 0xc0000000
running image's .rodata banner at phys 0x5200000 + validated image delta 0xc0000000 (settled copy at 0x10 lands outside the image window; 2 other same-text copies rejected)
```

In the i386 unit test, the slide is `0x4000000`. Subtracting it from `0xc5900000` gives the
stored address `0xc1900000`.

**Why it is recorded as synthesised.** With `CONFIG_KALLSYMS_ALL=n`, kallsyms retains text
symbols and, from v6.10 onwards, the
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers. It omits `linux_banner`. The record identifies the address as a
result of synthesis.

Volatility 3 needs `linux_banner` before it can run any plugin. To match a profile,
`LinuxStacker` scans memory for the symbol's `constant_data`. On arm64, Volatility also infers
`VA_BITS` from the sign extension of the address (`core/vol3_contract.py`).

**`constant_data`.** Both emitters encode the banner bytes selected during the run. Neither
reads the bytes again at the recovered address. The function
[`encode_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L489)
removes all trailing newlines and NUL bytes, appends `"\n\0"`
([`BANNER_CONSTANT_DATA_SUFFIX`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L486))
and encodes the result in base64. This reproduces the kernel array, which ends in
[`"\n"`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L30) and a
terminating NUL. A second suffix would prevent a match.

Both
[`ISFGenerator`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L808)
on the BTF leg and
[`_emit_banner_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L284)
on the layout leg use this encoder. The [donor](../../reference/glossary.md#donor) path is an
exception. Here, `profile_selector.stamp_banner_constant_data` encodes the raw bytes directly.

**Why a zero is never stored.** If no copy qualifies, `compute_banner_va` returns 0. Storing
this value would prevent later sources such as System.map from supplying the address. On arm64,
Volatility would also infer a `VA_BITS` value of 65.

**Pinned by.** The tests in
[`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py#L136)
verify that only a non-zero address enters the table, that System.map can supply a missing
address and that a successful synthesis takes precedence. See also
`test_a_banner_kallsyms_named_is_left_untouched` in
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L199)
and `test_the_decoded_value_is_the_banner_plus_the_rodata_suffix` in
[`core/test_constants.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_constants.py#L544).

## Why the answer is unique

The window test alone cannot identify `linux_banner`. It excludes copies for which
`phys + delta` lies outside the window, but the log buffer in `.bss` also belongs to the image.
On x86 and arm64, the order of `.rodata`, `.data` and `.bss` lets the layout leg exclude the log
entry when it has to select a replacement.

Consider the x86_32 image of kernel 2.6.26 in the figure. The i386 donor tests
(`test_i386_donor_manifest.py` and `test_init_task_donor_layout.py`) record `0x34e300` for
`init_task` and `0x2bf000` for the banner in `.rodata`. Both are physical addresses. The figure
uses an illustrative address for the log entry to show how a copy above `init_task` can be
closer.

From v6.1 onwards, even the section order can leave two candidates. When the build sets both
`KBUILD_BUILD_VERSION` and `KBUILD_BUILD_TIMESTAMP`, the two identical copies in `.rodata` lie
below `init_task` and inside the window. The strong definition comes last in `.rodata`
([`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L449-L453)).
Of these two copies, the BTF leg prefers the strong one because it is closer to `init_task`.

The earlier banner ranking selects the weak definition at the lower address. In this case, the
layout leg accepts that copy and records an address that differs from the one in the symbol
table.

### When it declines

- If the run selected no banner or no copy qualifies, Pakunoda leaves the entry absent. A zero
  would prevent a later source such as System.map from filling the gap and would give Volatility
  a `VA_BITS` value of 65 on arm64. If the run selected a banner but no copy qualifies, the BTF
  leg logs *"Not storing linux_banner: no kernel-image copy of the banner was located, and a
  zero would shadow the later gap-filling tiers"* at debug level.
- Without an `init_task` result or an architecture, `compute_banner_va` returns 0.
- If the architecture cannot specify a window, the function rejects all copies.
- Both legs retain an address that kallsyms already supplied.

See [regimes](../../how-it-works/regimes.md) and
[Address frames](../../how-it-works/address-frames.md) for the conditions and address
conversions. For the delta, see the [init_task explainer](../../how-it-works/init-task.md). The
[symbol index](index.md) lists the other symbols.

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
