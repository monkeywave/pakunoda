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

The linker symbol `_etext` marks the end of kernel text. Volatility 3 uses its address as the
upper bound. The plugin `linux.kthreads` requires the symbol. In `core/vol3_contract.py`, it is
optional for `linux.check_syscall`, `linux.check_idt`, `linux.kallsyms` and `linux.lsmod`. The
last of these never reads it.

The docstring of `recovery/etext.py` also describes a dependency through Volatility's kernel
handler information. It reports that `check_idt`, `netfilter`, `keyboard_notifiers` and
`tty_check` fail without `_etext`.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _etext[]` declared in [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | The symbol table contains `_stext` but lacks `_etext`. With `CONFIG_KALLSYMS_ALL=n`, kallsyms retains `_etext`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | x86_64 and aarch64. The method requires an instruction decoder, a type table on the [BTF](../../reference/glossary.md#btf) path to locate the reader's anchor and a [text extent](../../reference/glossary.md#text-extent) measured from the page tables. This measurement requires an upper limit on the size of kernel text and a paging format that describes execute permissions. |
| Kernel versions | All releases in which `core_kernel_text` compares addresses with `_stext` and `_etext`. |
| Pakunoda function | `etext.recover_etext`, through `text_bounds.recover_etext_symbol` |

## What it is in the kernel

The linker script assigns `_etext` after the last text section (see
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L155) on
x86_64 and
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L187)
on aarch64). To determine whether an address lies in kernel text,
[`__is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L211)
tests `addr >= _stext && addr < _etext`. The compiler inlines this check through
[`is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kallsyms.h#L27)
into [`core_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/kernel/extable.c#L66),
which also tests the init-text range between `_sinittext` and `_einittext`. Thus, the
instructions contain the addresses of both pairs of bounds.

The kernel does not export `core_kernel_text`. However, the exported function
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793)
calls
[`core_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L798).
Older kernels perform the comparison directly. In v4.18, for example,
[`core_kernel_text`](https://elixir.bootlin.com/linux/v4.18/source/kernel/extable.c#L75) tests
[`_etext`](https://elixir.bootlin.com/linux/v4.18/source/kernel/extable.c#L78) itself and
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v4.18/source/kernel/module.c#L1073) makes
the same call.

## How Pakunoda finds it

On the BTF path, the [post-merge tier](../../reference/glossary.md#post-merge-tier) for `_etext`
follows the [`_text`](_text.md) tier (see
[`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L446)).
The check `text_bound_gap` requires `_stext` to be present and `_etext` to be absent. To read
the function bodies, Pakunoda needs an [`init_task`](../../reference/glossary.md#init-task)
anchor and the corresponding type information.

1. **Measure the extent of kernel text.** Starting at `_stext`, the verified walker locates the
   first page on which the kernel cannot execute instructions. This boundary gives a hint. On
   x86_64 from v5.5 onwards, it is `_etext` rounded up to a page boundary. On aarch64, it equals
   `_etext`.
2. **Locate the function.** Try to decode `core_kernel_text` by name. If this fails, follow
   direct calls from `symbol_put_addr` to a depth of two. Examine at most 32 callee bodies.
3. **Select the bodies that refer to `_stext`.** The runtime address of `_stext` identifies
   possible implementations of `core_kernel_text`. Collect their address values, including
   address-of references, immediate addresses and the immediate operands of pointer-width
   comparisons. Examples are `cmp r64, imm32` with sign extension on x86_64 and an `adrp` and
   `add` pair on arm64.
4. **Identify `_etext`.** Exactly one distinct value above `_stext` must lie in
   `(hint − 2 MiB, hint]` (see `TEXT_END_HINT_SLACK`). The bounds of init text lie above this
   interval.
5. **[De-shift](../../reference/glossary.md#de-shift) and publish.** Add the address with
   provenance `etext-from-core_kernel_text`. The tier records the result under `etext_tier`.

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

The four steps below explain how Pakunoda obtains the reader, measures the extent of kernel text
and uses the operands of `core_kernel_text` to identify `_etext`. See
[Thresholds](../../reference/thresholds.md) for the constants.

![Two runtime address lines: on x86_64 the text extent ends at PFN_ALIGN(_etext), a gap follows up to the 2 MiB-aligned .rodata, and the pick window is the 2 MiB below the extent end. On aarch64, the extent ends at _etext on a SEGMENT_ALIGN boundary](../../assets/diagrams/text-bounds-layout.svg)

### The reader and the frames

**What is read.** Pakunoda adds the measured [slide](../../reference/glossary.md#slide) to the
[link-frame](../../reference/glossary.md#link-frame) address of `_stext` in the merged table.
The run's `PostMergeContext` supplies a function reader and, when available, a verified
page-table walker. Both use `init_task` as their anchor.

**The check.** Once the gap test passes,
[`_merge_etext_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py#L113)
records `{"provenance": "etext-from-core_kernel_text", "symbols": []}` under `etext_tier`. It
then requests the context. To build it,
[`_post_merge_context`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L399)
needs both a `BTFTypeTable` and an `init_task` anchor. The table can come from `.BTF` or from
`--research`. If either prerequisite is missing, the
[refusal](../../reference/glossary.md#decline-refusal) reads *"no init_task anchor could be
computed to read core_kernel_text"*.

A context constructed by hand can lack a function reader. In this case,
[`recover_etext_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L60)
reports *"'_etext' was not recovered: no function reader could be built."* The pipeline always
includes a reader when it builds the context. The following steps use runtime addresses. Only
the result is [de-shifted](../../reference/glossary.md#de-shift).

**Why this value.** This step has no threshold. Other
[code-anchored](../../reference/glossary.md#code-anchored) recovery methods use the same reader
(see [the shared decode step](tty_drivers.md#code-anchored-step)).

**Pinned by.** See `test_refuses_without_btf_anchor` and `test_noop_on_complete_table` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L226).

### The page-table text extent

**What is read.** Only the page-table descriptors are necessary. The walker has already passed
its [self-test](../../reference/glossary.md#self-test) (see
[Page tables, Details](../../how-it-works/page-tables.md#details)). Starting at `_stext`, it
checks execute permissions once per leaf. A leaf permits execution only if neither the leaf nor
any table descriptor above it prohibits execution.

On x86_64, bit 63
([`_PAGE_BIT_NX`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_types.h#L30))
applies at every level. Arm64 uses
[`PTE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L170)
(bit 53) for a page or block and
[`PMD_TABLE_PXN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L146)
(bit 59, `PXNTable`) for a table descriptor.

**The check.** The function
[`kernel_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py#L96)
applies the following checks in order.

1. The architecture must specify a limit for the size of kernel text. Otherwise, the function
   reports *"kernel text extent not measured: this architecture declares no max_kernel_text_span
   …"*.
2. The paging format must specify both no-execute masks (`states_execute_permission`). The
   reason for failure is *"… the paging format does not state its no-execute bits …"*.
3. The walk for `_stext` must reach an executable leaf. Otherwise, the reason is *"kernel text
   extent refused: _stext (…) does not walk to an executable page …"*.
4. Start at the end of the leaf containing `_stext`. The function
   [`_first_non_executable`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py#L137)
   advances one leaf at a time until an address has no mapping or lacks execute permission. This
   address marks the end of the extent. A 2 MiB or 1 GiB leaf requires a single walk.
5. The end must precede both `_stext + max_kernel_text_span` and the end of the virtual address
   space. A failure gives *"… pages stay executable for … bytes or more above _stext …"*.
6. The end must also lie on a page boundary. Otherwise, the function reports *"… the measured
   end … is not page-aligned."*

The result is the interval `[_stext, end)`. The caller
[`_page_table_text_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L120)
supplies no [`__ksymtab`](../../reference/glossary.md#ksymtab) values for the optional
cross-checks in `kernel_text_extent`. If the walker is missing or any check fails, the hint is
`None`. The tier then reports *"'_etext' was not recovered: no page-table text extent was
measured, so '_etext' cannot be told from '_sinittext'/'_einittext'."*

**Why the end is a page bound.** On x86_64, the linker sets
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L155)
where kernel text ends. It pads the section to
[`PAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L156)
and starts `.rodata` at the next huge-page boundary (see
[`X86_ALIGN_RODATA_BEGIN`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L59)).
The function `mark_rodata_ro` sets
[`text_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1374) to
`PFN_ALIGN(_etext)` and calls
[`set_memory_nx`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1397) to
mark memory from this point as non-executable.

The call to
[`free_kernel_image_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init_64.c#L1409)
also frees the gap up to `.rodata`. Only page-table isolation (PTI) or `debug_pagealloc` causes
this operation to unmap the gap. In either case, the walk stops at `PFN_ALIGN(_etext)`.

Two differences matter on older x86_64 kernels. Linux v4.19 introduced
`free_kernel_image_pages`. Through v4.18,
[`free_init_pages`](https://elixir.bootlin.com/linux/v4.18/source/arch/x86/mm/init_64.c#L1286)
frees the gap via its direct-map address and only `debug_pagealloc` unmaps it. Through v5.4, the
`.notes` section and the exception table follow `.text`. The kernel sets
[`text_end`](https://elixir.bootlin.com/linux/v5.4/source/arch/x86/mm/init_64.c#L1304) to
`PFN_ALIGN(&__stop___ex_table)`, so the measured extent includes these sections.

On arm64, the linker aligns the location counter to
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L186)
before it assigns
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L187).
The read-only, non-executable mapping starts at this address (see
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L189-L190)).
Thus, the extent ends exactly at `_etext`.

Pakunoda uses the measured end only as a hint for this symbol. On x86_64, page alignment can
introduce a difference of up to one page, and through v5.4 the extent includes the two
additional sections. Other methods use the
[text extent](../../reference/glossary.md#text-extent) to locate `.rodata`, e.g. the recovery of
[`vdso_mapping`](vdso_mapping.md#details).

**Why the ceiling.** Both
[`_X86_64_MAX_KERNEL_TEXT_SPAN`](../../reference/thresholds.md#x86-64-max-text-span) and
[`_AARCH64_MAX_KERNEL_TEXT_SPAN`](../../reference/thresholds.md#arm64-max-text-span) are 64 MiB,
twice the largest observed size of kernel `.text`. A smaller limit could exclude a large build.
A larger one could admit a walk into module space or a walk based on an incorrectly read table.

**Architectures.** The [x86_32](../../reference/glossary.md#x86-32) implementation specifies no
ceiling, so the first check fails. Its non-PAE paging format also lacks a no-execute bit, and
the next step has no instruction decoder for this architecture.

**Pinned by.** The tests in
[`test_text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_text_extent.py#L110)
cover the first non-executable or unmapped page. They also check an unmapped or non-executable
`_stext`, extents just below and above the limit, an absent ceiling, missing no-execute masks
and an end within a page. For the case without a hint, see `test_no_hint_refuses` in
[`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L98).

### The body that carries `_stext`

**What is read.** As in [the shared decode step](tty_drivers.md#code-anchored-step), Pakunoda
decodes from the start of a function up to the next text symbol, with a limit of 4 KiB. The
function
[`_candidate_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L122)
first requests `core_kernel_text` by name. If the reader cannot supply that body, the search
starts at `symbol_put_addr` and follows direct calls.

The limits are two levels ([`MAX_CALL_DEPTH`](../../reference/thresholds.md#etext-call-depth))
and 32 callee bodies ([`MAX_CALLEE_BODIES`](../../reference/thresholds.md#etext-callee-bodies)).
The function
[`reachable_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L64)
visits calls depth first in instruction order. Even with `CONFIG_KALLSYMS=n`, the
[`__ksymtab`](../../reference/glossary.md#ksymtab) carve can supply `symbol_put_addr` because
the kernel exports it.

**The check.** For each body,
[`address_values`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L137)
collects the targets of address-of and immediate-address references. The function
[`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266)
also takes the immediate operands of pointer-width comparisons, represents them as unsigned
words and retains those in the upper half of the address space. The result excludes loads and,
on a 64-bit kernel, 32-bit comparisons of small counts.

The function
[`_values_beside_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L108)
combines the distinct addresses from all bodies whose operands include the runtime address of
`_stext`. If no body qualifies, the tier reports *"'_etext' was not recovered: no decoded body
of core_kernel_text (by name or through symbol_put_addr) carries '_stext' (…)."*

**Why this function.** The function
[`__is_kernel_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L211)
compares the supplied address with `_stext` and
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L214).
The compiler inlines this check into `core_kernel_text`. On x86_64, a kernel address fits in a
sign-extended 32-bit immediate (`mcmodel=kernel`). The resulting instruction is
`cmp r64, imm32`. On arm64, an `adrp` and `add` pair constructs the address. The reference to
`_stext` helps distinguish `core_kernel_text` from unrelated callees.

The code gives no derivation for the heuristic depth limit of 2. When `symbol_put_addr` calls
`core_kernel_text` directly, the search reaches it at the first level. This call precedes the
others. Since the search proceeds depth first, it reaches the function within the limit of 32
bodies.

**Worked example** (illustrative runtime addresses). At `0xffffffff8113c2a0`, `symbol_put_addr`
calls `0xffffffff81118e40`. The callee contains `cmp rdi, -0x7f000000` and
`cmp rdi, -0x7dffd06f`. As unsigned 64-bit words, the operands are `0xffffffff81000000` and
`0xffffffff82002f91`. The same body also compares addresses with `0xffffffff8355a000` and
`0xffffffff835d71e5`.

The first value equals the runtime address of `_stext`. Thus, all four values enter the set. The
three above `_stext` are candidates for `_etext`.

**Pinned by.** In
[`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L69),
see `test_by_name`, `test_through_symbol_put_addr`, `test_two_levels_deep`,
`test_arm64_address_of`, `test_callee_without_stext_is_ignored` and `test_no_bodies`. The tests
in `TestAddressValues` check the conversion of sign-extended operands, the inclusion of
immediate addresses and the exclusion of loads and narrow comparisons.

### Picking `_etext` in the window

**What is read.** The last step uses the set of addresses and the measured end of the extent,
`hint`.

**The check.** The function
[`recover_etext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py#L82)
computes `low = hint − TEXT_END_HINT_SLACK`. A value `v` qualifies if `_stext < v` and
`low < v <= hint`. Exactly one value must qualify. Otherwise, the tier reports *"'_etext' was
not recovered: N candidate(s) in (low, hint] beside '_stext' (…), where exactly one is
required."*

On success, the caller subtracts the slide and uses `_adopt_gap_symbols` to add the missing
address. The metadata record then contains `["_etext"]` in `symbols`.

**Why this value.** The constant
[`TEXT_END_HINT_SLACK`](../../reference/thresholds.md#etext-hint-slack) is 2 MiB. On x86_64 from
v5.5 onwards, the extent ends at `PFN_ALIGN(_etext)`. On arm64, it ends at `_etext`. One page of
tolerance would therefore suffice in these cases. The interval of 2 MiB also accommodates a walk
that ends on a 2 MiB leaf. Through v5.4, the x86_64 extent includes `.notes` and the exception
table, increasing the distance between `_etext` and the hint.

The upper bound must be inclusive. On arm64 and on an x86_64 kernel from v5.5 with a
page-aligned `_etext`, the symbol address equals the hint.

Both linker scripts place `.init.text` after `.rodata`. Its bounds, `_sinittext` and
`_einittext`, therefore lie above the first non-executable page and above `hint`. The lower
bound excludes addresses at least 2 MiB below the hint. If two distinct values remain in the
interval, the method declines.

**Worked example** (illustrative values, continued). With `hint = 0xffffffff82003000`, the
interval is `(0xffffffff81e03000, 0xffffffff82003000]`. Of the four values, only
`0xffffffff82002f91` lies in this interval. Subtracting the slide gives the link address of
`_etext`.

**Pinned by.** See `test_page_aligned_etext_equals_hint`, `test_hint_far_above_refuses` and
`test_two_values_in_window_refuses` in
[`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py#L79).
The tests `test_adopts_recovered_value` and `test_records_refusal` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L240)
check the two outcomes.

## Why the answer is unique

The body of `core_kernel_text` contains the bounds `_stext`, `_etext`, `_sinittext` and
`_einittext`. The first of these identifies the relevant bodies. Of the remaining three, only
`_etext` lies at or below the measured end of executable text and within the 2 MiB interval. The
test also covers walks that end on a large page.

Although the extent gives the exact address on arm64, page alignment on x86_64 can put the
measured end above `_etext`. For this reason, Pakunoda uses the measurement to select an operand
and publishes the address from that operand.

### When it declines

- Without an `init_task` anchor, the tier reports *"no init_task anchor could be computed to
  read core_kernel_text"*. A manually constructed context can also yield *"'_etext' was not
  recovered: no function reader could be built."*
- If the walker gives no text extent, the reason is *"… no page-table text extent was measured,
  so '_etext' cannot be told from '_sinittext'/'_einittext'."*
- If the search finds no body with `_stext`, the message reads *"… no decoded body of
  core_kernel_text (by name or through symbol_put_addr) carries '_stext' (…)."*
- For zero or multiple candidates in the interval, the tier reports *"… candidate(s) in (…, …]
  beside '_stext' (…), where exactly one is required."*
- If building or reading the context raises `PakunodaError`, the tier records *"_etext recovery
  failed: …"* as the refusal.

On 32-bit x86, the extent check fails because the architecture specifies no upper limit for
kernel text. The non-PAE page format also lacks a no-execute bit, and no instruction decoder is
available. See [`_text`](_text.md) for the lower bound and
[page tables](../../how-it-works/page-tables.md) for the walker. The sections on
[regimes](../../how-it-works/regimes.md) and the [symbol index](index.md) describe the other
recovery methods.

## Source and tests

- [`recovery/etext.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/etext.py)
- [`symbol_synthesis/text_bounds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py)
- [`pipeline_stages/post_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py)
- [`pipeline_stages/merged_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py)
- [`recovery/text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/text_extent.py)
- [`test_etext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_etext.py)
- [`test_text_extent.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_text_extent.py)
- [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py)
