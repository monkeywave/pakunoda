---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [post-merge]
source:
  - src/pakunoda/symbol_synthesis/text_bounds.py
  - src/pakunoda/pipeline_stages/post_merge.py
  - src/pakunoda/arch/x86_64.py
  - src/pakunoda/arch/aarch64.py
  - src/pakunoda/arch/base.py
tests:
  - tests/unit/test_text_symbol_gap.py
  - tests/unit/arch/test_text_from_stext.py
---

# `_text`

The linker symbol at the start of the kernel image, Volatility's lower kernel-text bound.
Volatility 3's `linux.kthreads` requires it, and `linux.check_syscall`, `linux.check_idt` and
`linux.lsmod` read it when present (`core/vol3_contract.py`). They use only its address.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _text[]` declared in [`_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | the symbol table names `_stext` but not `_text`, which is the usual state of a `CONFIG_KALLSYMS_ALL=n` table |
| Architectures | x86_64 and aarch64. x86_32 declines: `_stext` does not sit at `_text` there |
| Kernel versions | every release with `_stext` in the table |
| Pakunoda function | `text_bounds.recover_text_symbol` through `ArchDefinition.text_from_stext` |

## What it is in the kernel

`_text` and [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35)
are addresses, not objects. The linker script defines them.

- On x86_64 they are the same address:
  [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) and
  [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123)
  are assigned on consecutive lines.
- On aarch64 [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)
  opens `.head.text`, which holds the Image header, and
  [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)
  opens `.text` at the next `SEGMENT_ALIGN` boundary. The header begins with
  [`struct arm64_image_header`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L44),
  whose magic is
  [`ARM64_IMAGE_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L6)
  and whose [`image_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L48)
  is the effective image size.

Without `CONFIG_KALLSYMS_ALL`, `scripts/kallsyms.c` keeps only symbols whose address falls in its
[`text_ranges`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L51-L53), which
open at `_stext`. On aarch64 `_text` lies below `_stext` and is dropped, while `_stext` survives.
On x86_64 the two share an address, so the range test alone does not explain a missing `_text`;
the code records only that no `CONFIG_KALLSYMS_ALL=n` kernel in its test corpus carries `_text`
(`recovery/fingerprints.py`). Either way the tier below fills the gap only when it exists.

## How Pakunoda finds it

The post-merge tier runs after every other source has filled the merged symbol table. It is a
no-op unless `_text` is missing and `_stext` is present (`text_bound_gap`). Under
`CONFIG_KALLSYMS=n` an earlier source has to supply `_stext`, for example the VMCOREINFO note,
which exports [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148).

1. **Reshift.** `_stext`, and `_end` when known, move into the runtime frame so the architecture
   hook reads live memory.
2. **Ask the architecture.** `text_from_stext` answers or declines.
   - x86_64 returns `_stext` itself. Nothing is read.
   - aarch64 proposes `_stext − 0x10000`. If the Image magic is there, the candidate is accepted
     when `_end` is unknown or `image_size` equals `_end − candidate`, and declined when it does not.
     If the header cannot confirm (magic absent or unreadable), the candidate is accepted only when
     `_stext` is 64 KiB-aligned.
   - The default, used by x86_32, declines.
3. **De-shift and adopt.** The answer moves back to the link frame and fills the gap with
   provenance `text-from-stext`. The tier records its outcome under `text_from_stext_tier`.

```mermaid
flowchart TD
    A{_text missing and _stext named?} -->|no| X[no-op]
    A -->|yes| B{architecture}
    B -->|x86_64| R[_text = _stext]
    B -->|aarch64| C[candidate = _stext - 64 KiB]
    C --> D{Image magic at candidate?}
    D -->|yes| E{image_size matches _end, or _end unknown?}
    E -->|yes| R2[_text = candidate]
    E -->|no| N[declined]
    D -->|no| F{_stext 64 KiB-aligned?}
    F -->|yes| R2
    F -->|no| N
    B -->|other| N
```

## Why the answer is unique

There is no search, so there is no second candidate. The answer is a linker-script fact for the
architecture. On aarch64 the Image header confirms it when present: its size must reach exactly to
`_end`. When the header contradicts `_end`, the evidence is present and disagrees, and it is never
overridden by the alignment rule. Pakunoda does not assume identity generically, because the
default hook's docstring records a 32-bit x86 counter-example: on 2.6.26-2-686 `_stext` sits `0x10e8`
above `_text`.

### When it declines

- The table already names `_text`, or does not name `_stext`: the tier does nothing.
- The architecture cannot confirm: *"the architecture could not confirm '_text' from '_stext'"*,
  recorded as the tier's refusal. This covers aarch64 when the header's `image_size` contradicts
  `_end`, or `_stext` is not 64 KiB-aligned without a header, and every architecture without a
  hook.
- A read error inside the hook is reported as *"_text recovery failed: …"*.

See [`_etext`](_etext.md) for the upper bound, [regimes](../../how-it-works/regimes.md) for when
the tier runs, and the [symbol index](index.md) for the other recovered names.

## Source and tests

- [`symbol_synthesis/text_bounds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py)
- [`pipeline_stages/post_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py)
- [`arch/aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py)
- [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py)
- [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py)
- [`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py)
