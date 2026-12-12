---
kernel_ref: v6.12
regimes: [KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored, post-merge]
source:
  - src/pakunoda/recovery/etext.py
  - src/pakunoda/symbol_synthesis/text_bounds.py
  - src/pakunoda/pipeline_stages/post_merge.py
  - src/pakunoda/pipeline_stages/merged_tiers.py
  - src/pakunoda/recovery/text_extent.py
tests:
  - tests/unit/recovery/test_etext.py
  - tests/unit/recovery/test_text_extent.py
  - tests/unit/test_text_symbol_gap.py
---

# `_etext`

The linker symbol at the end of the kernel's `.text`, Volatility's upper kernel-text bound.
Volatility 3's `linux.kthreads` requires it. `core/vol3_contract.py` lists it as optional for
`linux.check_syscall`, `linux.check_idt`, `linux.kallsyms` and `linux.lsmod`; `lsmod` never reads
it. The module docstring of `recovery/etext.py` adds `netfilter`, `keyboard_notifiers` and
`tty_check` through Volatility's kernel handler info, and says that these and `check_idt` fail
without it.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _etext[]` declared in [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | the symbol table names `_stext` but not `_etext`. A `CONFIG_KALLSYMS_ALL=n` table keeps `_etext`; a `CONFIG_KALLSYMS=n` kernel has no table to keep it in |
| Architectures | x86_64 and aarch64. It needs an instruction decoder, [BTF](../../reference/glossary.md#btf) to anchor the reader, and a page-table [text extent](../../reference/glossary.md#text-extent). The extent needs a declared text ceiling and a page format that states execute permission |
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
Older kernels spell the same compare out in the function itself: v4.18's
[`core_kernel_text`](https://elixir.bootlin.com/linux/v4.18/source/kernel/extable.c#L75) tests
[`_etext`](https://elixir.bootlin.com/linux/v4.18/source/kernel/extable.c#L78) directly, and its
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v4.18/source/kernel/module.c#L1073) makes the
same call.

## How Pakunoda finds it

The [post-merge tier](../../reference/glossary.md#post-merge-tier) runs on the BTF leg, right after the [`_text`](_text.md) tier
([`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L446)),
and only when `_etext` is missing and `_stext` is present (`text_bound_gap`). It needs a
function reader, built from an [`init_task`](../../reference/glossary.md#init-task) anchor, which in turn needs the kernel's BTF.

1. **Measure the text extent.** The verified page-table walker steps up from `_stext` until the
   first page the kernel may not execute. That end is the hint. On x86_64 it is `_etext`
   rounded up to a page; on aarch64 it is `_etext` itself.
2. **Find the body.** Decode `core_kernel_text` by name. Without that name, start at
   `symbol_put_addr` and follow its callees one and two calls deep, listing at most 32 callee
   bodies.
3. **Keep bodies that carry `_stext`.** A body whose address values include the runtime `_stext`
   is taken to be `core_kernel_text`. Its address values are collected: address-of and
   immediate-address references and pointer-wide compare immediates (`cmp r64, imm32` sign-extended on x86_64, `adrp` + `add` on
   arm64).
4. **Pick `_etext`.** Exactly one value above `_stext` must fall in `(hint − 2 MiB, hint]`
   (`TEXT_END_HINT_SLACK`). The init-text bounds lie elsewhere and fall out.
5. **[De-shift](../../reference/glossary.md#de-shift) and adopt** with provenance `etext-from-core_kernel_text`. The tier records its
   outcome under `etext_tier`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{_etext gap?} -->|no| Z[no-op]
    A -->|yes| B(text extent from _stext)
    B -->|end measured| C(core_kernel_text bodies)
    C -->|one or more carry _stext| D{one in window?}
    D -->|yes| R[_etext, de-shifted]
    A -->|yes, no reader| X[declined]
    B -->|no extent| X
    C -->|none carries _stext| X
    D -->|0 or 2+| X
```

## Details

The four steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![Two runtime address lines: on x86_64 the text extent ends at PFN_ALIGN(_etext), a gap follows up to the 2 MiB-aligned .rodata, and the pick window is the 2 MiB below the extent end; on aarch64 the extent ends exactly at the SEGMENT_ALIGN-ed _etext](../../assets/diagrams/text-bounds-layout.svg)

### The reader and the frames

**What is read.** The merged table's [link-frame](../../reference/glossary.md#link-frame) `_stext`,
moved into the live frame by the measured [slide](../../reference/glossary.md#slide), and the run's `PostMergeContext`: the
function reader and the verified page-table walker, both anchored on `init_task`.

**The check.** [`_merge_etext_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py#L113)
writes `{"provenance": "etext-from-core_kernel_text", "symbols": []}` under `etext_tier` once the
gap test passes, then asks for the context. The context is built only from a `BTFTypeTable` and
an `init_task` anchor
([`_post_merge_context`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L399)).
That table is the real `.BTF` one, or the research table under `--research`. Without either, the
[refusal](../../reference/glossary.md#decline-refusal) is *"no init_task anchor could be computed to read core_kernel_text"*. A context without a
body reader gives *"'_etext' was not recovered: no function reader could be built."*
([`recover_etext_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L60)).
Only a hand-built context lacks one: the pipeline's context always has a body reader.
Every address in the steps below is a runtime address; only the answer is
[de-shifted](../../reference/glossary.md#de-shift).

**Why this value.** No threshold. The reader is the one every
[code-anchored](../../reference/glossary.md#code-anchored) recovery uses; see
[the shared decode step](tty_drivers.md#code-anchored-step).

**Pinned by.** `test_refuses_without_btf_anchor` and `test_noop_on_complete_table` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L226).

### The page-table text extent

**What is read.** Page-table descriptors only: one permission-aware walk per leaf, from
`_stext` upward, through the walker that has already passed its
[self-test](../../reference/glossary.md#self-test) (see
[Page tables, Details](../../how-it-works/page-tables.md#details)). A leaf is executable when no
no-execute bit is set on it or on any table descriptor above it: bit 63,
[`_PAGE_BIT_NX`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L30),
at every level on x86_64; on arm64
[`PTE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L170)
(bit 53) on a page or block and
[`PMD_TABLE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L146)
(bit 59, `PXNTable`) on a table descriptor.

**The check** ([`kernel_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py#L96)),
in order:

1. the architecture declares a text ceiling (`max_kernel_text_span`), else *"kernel text extent
   not measured: this architecture declares no max_kernel_text_span …"*;
2. the paging format declares both no-execute masks (`states_execute_permission`), else *"… the
   paging format does not state its no-execute bits …"*;
3. `_stext` itself walks to an executable leaf, else *"kernel text extent refused: _stext (…)
   does not walk to an executable page …"*;
4. from the end of `_stext`'s leaf, step one leaf at a time
   ([`_first_non_executable`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py#L137)).
   The first leaf boundary that does not resolve, or resolves without execute permission, is the
   end. A 2 MiB or 1 GiB leaf costs one walk;
5. the end must come before `_stext + max_kernel_text_span` (and the top of the address space),
   else *"… pages stay executable for … bytes or more above _stext …"*;
6. the end must be page-aligned, else *"… the measured end … is not page-aligned."*

The result is `[_stext, end)`. The [`__ksymtab`](../../reference/glossary.md#ksymtab) cross-checks that `kernel_text_extent` can apply
are not passed on this route
([`_page_table_text_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L120)).
With no walker, or any refusal above, the hint is None and the tier refuses with *"'_etext' was
not recovered: no page-table text extent was measured, so '_etext' cannot be told from
'_sinittext'/'_einittext'."*

**Why the end is a page bound.** On x86_64 `_etext` is set where text stops
([`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L155)),
the linker then pads to
[`PAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L156),
and `.rodata` starts at the next huge page
([`X86_ALIGN_RODATA_BEGIN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L59)).
`mark_rodata_ro` takes [`text_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1374)
as `PFN_ALIGN(_etext)` and marks everything from there non-executable with
[`set_memory_nx`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1397). It
also frees the gap up to `.rodata` with
[`free_kernel_image_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1409),
which unmaps it only when page-table isolation (PTI) or `debug_pagealloc` is on. So the walk stops
at the first non-executable page: `PFN_ALIGN(_etext)`, not `_etext`.

Older x86_64 kernels differ in two ways. `free_kernel_image_pages` exists from v4.19. Up to v4.18,
[`free_init_pages`](https://elixir.bootlin.com/linux/v4.18/source/arch/x86/mm/init_64.c#L1286)
frees the gap by its direct-map address, and only `debug_pagealloc` unmaps it. Up to v5.4 the
`.notes` section and the exception table still follow `.text`. There
[`text_end`](https://elixir.bootlin.com/linux/v5.4/source/arch/x86/mm/init_64.c#L1304) is
`PFN_ALIGN(&__stop___ex_table)`, so the extent also covers those two sections.

On arm64 the linker aligns to
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L186)
before it sets [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L187),
and everything from there is mapped read-only and execute-never
([`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L189-L190)),
so the extent ends at `_etext` exactly. That is why the extent is never published as `_etext`. On
x86_64 it is off by up to a page, and up to v5.4 also by the `.notes` section and the exception
table. It is the [text extent](../../reference/glossary.md#text-extent) other recoveries use to
place `.rodata`, for example [`vdso_mapping`](vdso_mapping.md#details).

**Why the ceiling.** [`_X86_64_MAX_KERNEL_TEXT_SPAN`](../../reference/thresholds.md#x86-64-max-text-span)
and [`_AARCH64_MAX_KERNEL_TEXT_SPAN`](../../reference/thresholds.md#arm64-max-text-span) are both
64 MiB, twice the largest kernel `.text` seen. A smaller ceiling would refuse a large build; a
larger one would let a walk that ran into module space or through a misread table pass.

**Architectures.** [x86_32](../../reference/glossary.md#x86-32) declares no ceiling, so the first check refuses. Its non-PAE format
has no no-execute bit to declare either, and it has no instruction decoder for the next step.

**Pinned by.** [`test_text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_text_extent.py#L110)
(ends at the first execute-never page and at the first unmapped page; an execute-never or
unmapped `_stext` refuses; a text longer than the ceiling refuses and one just under it is
accepted; no ceiling and no
no-execute bits decline; a sub-page leaf end refuses) and `test_no_hint_refuses` in
[`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L98).

### The body that carries `_stext`

**What is read.** Swept function bodies, decoded as in
[the shared decode step](tty_drivers.md#code-anchored-step): from the function's start to the
next text symbol, at most 4 KiB. The candidates come from
[`_candidate_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L122):
`core_kernel_text` by name when the table names it; otherwise every body reachable from
`symbol_put_addr` by direct calls, [`MAX_CALL_DEPTH`](../../reference/thresholds.md#etext-call-depth)
= 2 levels deep and at most [`MAX_CALLEE_BODIES`](../../reference/thresholds.md#etext-callee-bodies)
= 32 bodies ([`reachable_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L64),
depth first in instruction order). Under `CONFIG_KALLSYMS=n` `symbol_put_addr` is named through
the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve, because it is exported.

**The check.** For each body,
[`address_values`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L137)
collects the address-of and immediate-address targets, plus every compare immediate as wide as a
pointer, wrapped to the word and kept only in the upper (kernel) half
([`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266)).
Loads are not address values, and a 32-bit compare of a small count is not either. A body counts
only if its values contain the runtime `_stext`; the values of every such body are pooled
([`_values_beside_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L108)).
With no such body the tier refuses with *"'_etext' was not recovered: no decoded body of
core_kernel_text (by name or through symbol_put_addr) carries '_stext' (…)."*

**Why this function.** [`__is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L211)
compares against [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L214)
and is inlined into `core_kernel_text`, which `symbol_put_addr` calls first. On x86_64 a kernel
address fits a sign-extended 32-bit immediate (`mcmodel=kernel`), so the compiler emits
`cmp r64, imm32`; on arm64 it builds the address with `adrp` + `add`. Requiring `_stext` among a
body's values is what picks `core_kernel_text` out of the callees: an unrelated callee does not
compare against the start of text. The depth of 2 is a heuristic bound, and the code gives no
derivation for it. A `core_kernel_text` that is not inlined is a direct callee of
`symbol_put_addr`, met at the first level. The budget of 32 is enough
because `symbol_put_addr` calls `core_kernel_text` before anything else and the walk is depth
first.

**Worked example** (illustrative, live frame). `symbol_put_addr` at `0xffffffff8113c2a0` calls
`0xffffffff81118e40`. That body holds `cmp rdi, -0x7f000000` (wraps to `0xffffffff81000000`, the
runtime `_stext`), `cmp rdi, -0x7dffd06f` (`0xffffffff82002f91`), and compares against
`0xffffffff8355a000` and `0xffffffff835d71e5`. It carries `_stext`, so its four values are
pooled, and the three above `_stext` are the candidates.

**Pinned by.** [`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L69)
(`test_by_name`, `test_through_symbol_put_addr`, `test_two_levels_deep`, `test_arm64_address_of`,
`test_callee_without_stext_is_ignored`, `test_no_bodies`) and `TestAddressValues` (loads and a
small 32-bit compare excluded, sign-extended compare immediates wrapped, an immediate address
kept).

### Picking `_etext` in the window

**What is read.** The pooled values and the extent end, `hint`.

**The check** ([`recover_etext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L82)).
`low = hint − TEXT_END_HINT_SLACK`. The candidates are the values `v` with `_stext < v` and
`low < v <= hint`. Exactly one must remain, else *"'_etext' was not recovered: N candidate(s) in
(low, hint] beside '_stext' (…), where exactly one is required."* The one is de-shifted and
fills the gap through `_adopt_gap_symbols`; the record's `symbols` becomes `["_etext"]`.

**Why this value.** [`TEXT_END_HINT_SLACK`](../../reference/thresholds.md#etext-hint-slack) is
2 MiB. From v5.5 the extent is `PFN_ALIGN(_etext)` on x86_64, and it is `_etext` on arm64, so one
page of slack would do there. The 2 MiB slack also admits a walk that ends on a 2 MiB leaf. Up to
v5.4 the x86_64 extent also covers the `.notes` section and the exception table, so `_etext` lies
further below the hint by their size. The upper bound is inclusive because on arm64, and on an
x86_64 build from v5.5 whose `_etext` is page-aligned, `_etext` equals the hint.

The init-text bounds fall out at the top: `_sinittext` and `_einittext` bound `.init.text`,
which both linker scripts place after `.rodata`, so both lie above the first non-executable page
and therefore above `hint`. The 2 MiB floor keeps out any lower address a body happens to
build. If two values ever share the window, the uniqueness rule refuses rather than
guesses.

**Worked example** (illustrative, continued). The extent ends at `hint = 0xffffffff82003000`, so
the window is `(0xffffffff81e03000, 0xffffffff82003000]`. Of the four values, only
`0xffffffff82002f91` lies in it. `_etext` is that value minus the slide.

**Pinned by.** [`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L79)
(`test_page_aligned_etext_equals_hint`, `test_hint_far_above_refuses`,
`test_two_values_in_window_refuses`) and `test_adopts_recovered_value`, `test_records_refusal` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L240).

## Why the answer is unique

The compiled `core_kernel_text` compares against only a handful of addresses: `_stext`, `_etext`,
`_sinittext` and `_einittext`. Requiring `_stext` among a body's operands singles out that function
among the callees. The page-table extent then tells `_etext` from the init-text bounds, because
the end of executable text sits at `_etext` rounded up, within a page on x86_64 and exactly on
arm64. The 2 MiB slack also admits a walk that ends on a large-page leaf. The extent alone is not
used as `_etext`: on x86_64 it is the page-aligned value, not the true symbol.

### When it declines

- No function reader (only a hand-built context lacks one): *"'_etext' was not recovered: no
  function reader could be built."*, or no `init_task` anchor to build it from: *"no init_task anchor could be computed to read
  core_kernel_text"*.
- No page-table text extent: *"… no page-table text extent was measured, so '_etext' cannot be
  told from '_sinittext'/'_einittext'."*
- No decoded body carries `_stext`: *"… no decoded body of core_kernel_text (by name or through
  symbol_put_addr) carries '_stext' (…)."*
- Zero or several candidates in the window: *"… candidate(s) in (…, …] beside '_stext' (…),
  where exactly one is required."*
- A `PakunodaError` while the context is built or read: *"_etext recovery failed: …"*, recorded
  as the tier's refusal.

32-bit x86 declines at the extent step: it declares no text ceiling, its non-PAE page format
states no no-execute bit, and it has no instruction decoder. See [`_text`](_text.md) for the lower bound,
[page tables](../../how-it-works/page-tables.md) for the walker,
[regimes](../../how-it-works/regimes.md), and the [symbol index](index.md).

## Source and tests

- [`recovery/etext.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py)
- [`symbol_synthesis/text_bounds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py)
- [`pipeline_stages/post_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py)
- [`pipeline_stages/merged_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py)
- [`recovery/text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py)
- [`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py)
- [`test_text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_text_extent.py)
- [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py)
