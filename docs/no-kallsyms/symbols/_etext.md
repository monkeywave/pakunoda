---
kernel_ref: v6.12
regimes: [KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored, post-merge]
source:
  - src/pakunoda/recovery/etext.py
  - src/pakunoda/symbol_synthesis/text_bounds.py
  - src/pakunoda/pipeline_stages/post_merge.py
  - src/pakunoda/recovery/text_extent.py
tests:
  - tests/unit/recovery/test_etext.py
  - tests/unit/test_text_symbol_gap.py
---

# `_etext`

The linker symbol at the end of the kernel's `.text`, Volatility's upper kernel-text bound.
Volatility 3's `linux.kthreads` requires it, and `linux.check_syscall`, `linux.check_idt` and
`linux.lsmod` read it when present (`core/vol3_contract.py`). The module docstring of
`recovery/etext.py` adds `netfilter`, `keyboard_notifiers` and `tty_check` through Volatility's
kernel handler info.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _etext[]` declared in [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | the symbol table names `_stext` but not `_etext`. A `CONFIG_KALLSYMS_ALL=n` table keeps `_etext`; a `CONFIG_KALLSYMS=n` kernel has no table to keep it in |
| Architectures | x86_64 and aarch64. It needs a page-table text extent, which needs a page format that states execute permission |
| Kernel versions | every release where `core_kernel_text` compares against `_stext` and `_etext` |
| Pakunoda function | `etext.recover_etext`, through `text_bounds.recover_etext_symbol` |

## What it is in the kernel

The linker script sets `_etext` after the last text section:
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L155) on
x86_64 and [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L187)
on aarch64. The kernel uses it as a bound in
[`__is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L211),
`addr >= _stext && addr < _etext`. That helper is inlined through
[`is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kallsyms.h#L27)
into [`core_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/kernel/extable.c#L66),
which then also tests the init-text range `_sinittext` to `_einittext`. So the compiled body of
`core_kernel_text` carries the linked addresses of `_stext`, `_etext` and the init-text bounds as
operands. It is not exported, but the exported
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793) calls
[`core_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L798).

## How Pakunoda finds it

The post-merge tier runs only when `_etext` is missing and `_stext` is present
(`text_bound_gap`). It needs a function reader, built from an `init_task` anchor.

1. **Find the body.** Decode `core_kernel_text` by name. Without that name, start at
   `symbol_put_addr` and follow its callees one and two calls deep, decoding at most 32 bodies.
2. **Keep bodies that carry `_stext`.** A body whose address operands include the runtime `_stext`
   is taken to be `core_kernel_text`. Its address values are collected: address-of references and
   pointer-wide compare immediates (`cmp r64, imm32` sign-extended on x86_64, `adrp` + `add` on
   arm64).
3. **Measure the text extent.** The verified page-table walker walks from `_stext` until the first
   page that is not executable. That end is the hint. On x86_64 it is `_etext` rounded up to a page.
4. **Pick `_etext`.** Exactly one candidate above `_stext` must fall in `(hint − 2 MiB, hint]`
   (`TEXT_END_HINT_SLACK`). The init-text bounds lie elsewhere and fall out.
5. **De-shift and adopt** with provenance `etext-from-core_kernel_text`. The tier records its
   outcome under `etext_tier`.

```mermaid
flowchart TD
    A{_etext missing and _stext named?} -->|no| X[no-op]
    A -->|yes| B{function reader?}
    B -->|no| N[declined]
    B -->|yes| C[core_kernel_text by name, else callees of symbol_put_addr]
    C --> D{a body carries _stext?}
    D -->|no| N
    D -->|yes| E{page-table text end measured?}
    E -->|no| N
    E -->|yes| F{exactly one address in hint - 2 MiB to hint?}
    F -->|yes| R[_etext]
    F -->|no| N
```

## Why the answer is unique

The compiled `core_kernel_text` compares against only a handful of addresses: `_stext`, `_etext`,
`_sinittext` and `_einittext`. Requiring `_stext` among a body's operands singles out that function
among the callees. The page-table extent then tells `_etext` from the init-text bounds, because
the end of executable text sits at `_etext` rounded up, within a page on x86_64 and exactly on
arm64. The 2 MiB slack also admits a walk that ends on a large-page leaf. The extent alone is not
used as `_etext`: on x86_64 it is the page-aligned value, not the true symbol.

### When it declines

- No function reader: *"'_etext' was not recovered: no function reader could be built."*, or no
  `init_task` anchor to build it from: *"no init_task anchor could be computed to read
  core_kernel_text"*.
- No page-table text extent: *"… no page-table text extent was measured, so '_etext' cannot be
  told from '_sinittext'/'_einittext'."*
- No decoded body carries `_stext`: *"… no decoded body of core_kernel_text (by name or through
  symbol_put_addr) carries '_stext' (…)."*
- Zero or several candidates in the window: *"… candidate(s) in (…, …] beside '_stext' (…),
  where exactly one is required."*

32-bit x86 does not reach this route in practice: a non-PAE 32-bit page table has no execute-permission
bit, so the text extent cannot be measured. See [`_text`](_text.md) for the lower bound,
[page tables](../../how-it-works/page-tables.md) for the walker,
[regimes](../../how-it-works/regimes.md), and the [symbol index](index.md).

## Source and tests

- [`recovery/etext.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py)
- [`symbol_synthesis/text_bounds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py)
- [`pipeline_stages/post_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py)
- [`recovery/text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py)
- [`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py)
- [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py)
