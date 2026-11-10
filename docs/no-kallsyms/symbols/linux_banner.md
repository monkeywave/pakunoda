---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [anchor]
source:
  - src/pakunoda/init_task.py
  - src/pakunoda/pipeline_stages/layout_leg.py
  - src/pakunoda/pipeline_stages/synthesis_stage.py
  - src/pakunoda/profile_selector.py
tests:
  - tests/unit/test_pipeline_banner_va_zero.py
  - tests/unit/test_pipeline_ksymtab_carve_delta.py
  - tests/unit/test_data_symbols_runtime_image_window.py
---

# `linux_banner`

`linux_banner` is the "Linux version …" string in `.rodata`. Volatility 3's `LinuxStacker`
takes its address, and its profile matcher reads the symbol's `constant_data`
(`core/vol3_contract.py`). On ARM64, Volatility also derives `VA_BITS` from the address.
This page covers the address. The [banner explainer](../../how-it-works/banner.md) covers how
Pakunoda finds and reads the string itself.

## At a glance

| | |
|---|---|
| Kernel object | `const char linux_banner[]` defined in [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64, aarch64 and x86_32, wherever the architecture can state its kernel-image window |
| Kernel versions | all; since v6.1 the definition moved to `init/version-timestamp.c` with the same shape |
| Pakunoda function | `init_task.compute_banner_va`, called from `pipeline_stages.synthesis_stage._banner_va_stage` (BTF leg) and `pipeline_stages.layout_leg._synthesise_layout_banner` (no-BTF layout leg) |

## What it is in the kernel

[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
is a constant string built from the release, the build host, the compiler and the build
version, ending in `"\n"`. `init/version.c` declares a weak
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) and
includes the strong definition. Older kernels define
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44) there
directly. Being `const`, it sits in `.rodata`, linked into the kernel image.

The same text can appear elsewhere in memory. The first printk line is the banner, so the log
buffer holds a copy, and page-cache pages can hold more. Only the `.rodata` copy has the
address the symbol table would give.

## How Pakunoda finds it

Both routes turn a physical banner copy into a virtual address with an image delta
(`VA − PA`) from `init_task`, then keep a copy only if its address lands in the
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
5. **De-shift.** The KASLR slide is removed, so the stored address is in the link frame.

```mermaid
flowchart TD
    A[banner copies matching the settled bytes] --> B[phys + init_task image delta]
    B --> C{inside the kernel-image window?}
    C -->|no| X[copy dropped]
    C -->|yes| D{which leg?}
    D -->|BTF leg| E[nearest copy to init_task]
    D -->|layout leg| F{settled copy lands?}
    F -->|yes| G[settled copy]
    F -->|no| H[nearest copy below init_task]
    E --> R[linux_banner VA, de-shifted]
    G --> R
    H --> R
```

The layout leg records each adoption under `layout_types.synthesised_symbols`, with an
evidence line that names the physical copy and the validated delta, so the run says the name
did not come from kallsyms.

## Why the answer is unique

The window test drops every copy outside the kernel image, such as copies in the page cache or
module space. A copy inside the image window can still be the wrong one: the log buffer is in
`.bss`, inside the image too. The layout leg's rule handles that by order. Every port lays
out `.rodata` before `.data` before `.bss`, so `linux_banner` sits below `init_task` and the
log buffer above it. The code's own example is 2.6.26 on x86_32, where `init_task` is at
physical `0x34e300`, the `.rodata` copy at `0x2bf000` and the log-buffer copy at `0x3d3c77`,
nearer (`_synthesise_layout_banner` docstring).

### When it declines

- No banner was settled, or no copy lands in the window. Nothing is stored. A stored zero would
  shadow later tiers, such as a System.map, that could supply the name, and would give ARM64
  Volatility a `VA_BITS` of 65. The debug log reads *"Not storing linux_banner: no
  kernel-image copy of the banner was located"*.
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
- [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
- [`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py)
- [`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py)
- [`test_data_symbols_runtime_image_window.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_runtime_image_window.py)
