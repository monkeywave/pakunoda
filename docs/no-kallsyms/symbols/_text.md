---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [post-merge]
source:
  - src/pakunoda/symbol_synthesis/text_bounds.py
  - src/pakunoda/pipeline_stages/post_merge.py
  - src/pakunoda/pipeline_stages/merged_tiers.py
  - src/pakunoda/pipeline_stages/keys.py
  - src/pakunoda/arch/x86_64.py
  - src/pakunoda/arch/aarch64.py
  - src/pakunoda/arch/base.py
tests:
  - tests/unit/test_text_symbol_gap.py
  - tests/unit/arch/test_text_from_stext.py
---

# `_text`

The linker symbol `_text` marks the start of the kernel image. Volatility 3 uses only its
address, which gives the lower bound of kernel text. While `linux.kthreads` requires this
symbol, the file `core/vol3_contract.py` lists `_text` as optional for `linux.check_syscall`,
`linux.check_idt` and `linux.lsmod`. In practice, `linux.lsmod` never reads `_text`.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _text[]` declared in [`_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | The symbol table contains `_stext` but lacks `_text`. This is the usual case on aarch64 with `CONFIG_KALLSYMS_ALL=n`. |
| Architectures | x86_64 and aarch64. The [x86_32](../../reference/glossary.md#x86-32) implementation [declines](../../reference/glossary.md#decline-refusal) because `_stext` can lie above `_text`, e.g. by `0x10e8` bytes on 2.6.26. |
| Kernel versions | All releases with `_stext` in the table. On x86_64, `_text` and `_stext` have the same address from v4.10 onwards. |
| Pakunoda function | `text_bounds.recover_text_symbol` through `ArchDefinition.text_from_stext` |

## What it is in the kernel

The linker script assigns addresses to `_text` and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35).
Neither symbol denotes an object.

- On x86_64 from v4.10 onwards, the script assigns
  [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122)
  and
  [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123)
  on consecutive lines. Both have the same address. Through upstream v4.9, `HEAD_TEXT` and an
  8-byte alignment directive separated the two assignments (see
  [`_stext`](https://elixir.bootlin.com/linux/v4.9/source/arch/x86/kernel/vmlinux.lds.S#L97)).
- On aarch64,
  [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)
  marks the start of `.head.text`, which contains the Image header. The symbol
  [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)
  marks the start of `.text` at the next `SEGMENT_ALIGN` boundary. At the start of the image,
  [`struct arm64_image_header`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L44)
  contains the magic value
  [`ARM64_IMAGE_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L6).
  Its
  [`image_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L48)
  field gives the effective size of the image.

With `CONFIG_KALLSYMS_ALL=n`, `scripts/kallsyms.c` filters symbols by address. The kernel text
range in
[`text_ranges`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L51-L53) starts
at `_stext`. On aarch64, `_text` lies below this address, so the table retains `_stext` and
omits `_text`. On x86_64 from v4.10 onwards, both pass the same range check. The recovery step
runs only if the table still lacks `_text`.

## How Pakunoda finds it

On the [BTF](../../reference/glossary.md#btf) path, the
[post-merge tier](../../reference/glossary.md#post-merge-tier) for `_text` runs after all other
symbol sources except the `_etext` tier (see
[`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L445)).
Since the latter supplies neither `_stext` nor `_end`, the values of both symbols are final at
this stage.

The check `text_bound_gap` requires `_stext` to be present and `_text` to be absent. With
`CONFIG_KALLSYMS=n`, an earlier source must supply `_stext`. For example, the VMCOREINFO note
includes [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148).

1. **Add the slide.** Convert `_stext` and, if available, `_end` to the
   [live frame](../../reference/glossary.md#link-frame). The architecture-specific method can
   then use these addresses if it needs to read memory.
2. **Determine the address.** The result of `text_from_stext` depends on the architecture.
    - On x86_64, the method returns `_stext` without reading memory.
    - On aarch64, the proposed address is `_stext − 0x10000`. If the Image magic matches and
      `_end` is unknown, the method accepts this address. With matching magic, a known `_end`
      and a readable size, `image_size` must equal `_end − candidate`. When the magic is missing
      or unreadable, or the required size is unreadable, the method accepts the candidate only
      if `_stext` is 64 KiB-aligned.
    - On x86_32, the default implementation returns no address.
3. **[De-shift](../../reference/glossary.md#de-shift) and publish.** Convert the result back to
   the link frame and add it to the table with provenance `text-from-stext`. Pakunoda records
   the outcome under `text_from_stext_tier`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{_text gap?} -->|no| Z[no-op]
    A -->|yes| B{architecture}
    B -->|x86_64: = _stext| D[_text, de-shifted]
    B -->|aarch64| C(Image header at _stext - 64 KiB)
    C -->|header confirms, or cannot say and aligned| D
    C -->|header contradicts, or cannot say and misaligned| X[declined]
    B -->|other| X
```

## Details

We first examine when the recovery runs and how it converts addresses between frames. The
remaining sections explain the architecture-specific checks and the conditions for publication.
See [Thresholds](../../reference/thresholds.md) for the constants.

![Two runtime address lines: on x86_64 _text and _stext share one address and the text extent ends at PFN_ALIGN(_etext). On aarch64 _text opens .head.text with the Image header, _stext sits 64 KiB higher and the text extent ends at _etext](../../assets/diagrams/text-bounds-layout.svg)

### The gap test and the frames

**What is read.** Pakunoda looks up `_text`, `_stext` and `_end` in the merged table. Each entry
gives a [link-frame](../../reference/glossary.md#link-frame) address. With `CONFIG_KALLSYMS=n`,
for example, the `SYMBOL(_stext)` entry in the
[VMCOREINFO](../../reference/glossary.md#vmcoreinfo) note can supply `_stext` (see
[VMCOREINFO, Details](../../how-it-works/vmcoreinfo.md#details)).

**The check.** The function
[`text_bound_gap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L20)
evaluates `"_text" not in symbols and "_stext" in symbols`. If the condition is false,
[`_merge_text_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L94)
returns without creating a record. Thus, the tier is
[gap-only](../../reference/glossary.md#gap-only). When kallsyms already supplies `_text`, a
single membership test suffices.

When `text_bound_gap` is true,
[`recover_text_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L30)
uses `_KaslrFrame.reshift` to add the measured [slide](../../reference/glossary.md#slide) to
`_stext` and, if present, `_end`. Any memory reads by the architecture-specific method require
runtime addresses. Pakunoda then [de-shifts](../../reference/glossary.md#de-shift) the result
because the [ISF](../../reference/glossary.md#isf) stores link addresses.

**Why this value.** The conversion uses the slide measured during this run (see
[KASLR, Details](../../how-it-works/kaslr.md#details)). It requires no threshold. Without
[KASLR](../../reference/glossary.md#kaslr), the slide is 0 and neither conversion changes the
address.

**Worked example** (illustrative values). The table contains `_stext = 0xffff800080010000`.
Adding the slide of `0x2a40000` gives the runtime address `0xffff800082a50000`. The
architecture-specific method returns `0xffff800082a40000`. Subtracting the slide gives
`0xffff800080000000` for `_text`.

**Pinned by.** In
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L70),
see `TestTextSymbolGap`, `TestRecoverTextSymbol.test_aarch64_reads_runtime_frame_and_deshifts`
and `TestMergeTextSymbol.test_noop_on_complete_table`.

### x86_64: `_text` is `_stext`

**What is read.** The x86_64 method requires no memory read. At the start of `.text`, the linker
script assigns
[`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123) on
consecutive lines before
[`HEAD_TEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L125).
The boot code at
[`startup_64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L38)
starts at this same address.

**The check.** The method
[`X86_64Arch.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L305)
always returns the address passed to it.

**Why this value.** From v4.10 onwards, no section or alignment directive separates the two
assignments. Through upstream v4.9, `HEAD_TEXT` occupied the space between them, placing
`_stext` above `_text`.

The method does not check the release. The tier runs on the BTF path, and upstream kernels first
supported
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223) in v5.2.
A kernel from v4.9 or earlier would therefore normally require the type table available under
`--research` to reach this step. The method
[`link_text_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L296)
relies on the same equality. The
[`_stext` bound on `init_task`](../../how-it-works/init-task.md#details) accepts either name.

**Pinned by.** In
[`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L61),
`test_x86_64_returns_stext` uses a reader that raises an exception on any read. The test
`test_x86_64_adopts_without_building_reads` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L141)
verifies that Pakunoda adopts the answer and records it without constructing the reader.

### aarch64: one 64 KiB step, checked against the Image header

**What is read.** At the proposed address of `_text`, the aarch64 method examines up to two
fields of the Image header. The 4-byte
[`magic`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L53) at
offset `0x38`
([`_IMAGE_HEADER_MAGIC_OFFSET`](../../reference/thresholds.md#aarch64-image-header-magic-offset))
must equal
[`ARM64_IMAGE_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L6),
i.e. `"ARM\x64"`. When the method needs the size, it reads the 8-byte
[`image_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L48)
at offset `0x10`
([`_IMAGE_HEADER_SIZE_OFFSET`](../../reference/thresholds.md#aarch64-image-header-size-offset))
in the architecture's [byte order](../../reference/glossary.md#byte-order).

The layout of
[`struct arm64_image_header`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L44)
gives both offsets. Two 32-bit code words and the 64-bit `text_offset` precede `image_size`. The
field `flags` and three reserved 64-bit words follow it, placing `magic` at `0x38`.

**The check.** The method
[`AArch64Arch.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L641)
computes `text = _stext − 0x10000` (see
[`_TEXT_OFFSET`](../../reference/thresholds.md#arm64-text-offset)). The following table shows
how
[`_image_header_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L662)
evaluates this address.

| Bytes at `text` | `_end` | Verdict | Result |
|---|---|---|---|
| Magic present | Unknown | Header confirms the address | `text` |
| Magic present, `image_size` readable | Known | Compare `image_size` with `_end − text` | `text` if equal, **declined** otherwise |
| Magic present, `image_size` incomplete or unreadable | Known | Inconclusive | Apply the layout rule |
| Magic missing or unreadable | Either | Inconclusive | Apply the layout rule |

The first page in memory can lose the Image header. If the header check is inconclusive, the
layout rule accepts `text` only if `_stext % 0x10000 == 0`. The method reads `image_size` only
when the magic matches and `_end` is known. In this case, a size mismatch always causes a
refusal.

**Why this value.** In v6.12,
[`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)
marks the start of `.head.text`. The linker places `.text` at the next
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L173)
boundary and assigns
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)
there. Since the first section contains only the Image and PE headers, the distance is one
alignment interval, i.e. 64 KiB for every page size (see
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L163)).
This also explains the alignment check on `_stext`. The effective image size gives a second
relation, `_text + image_size == _end`.

Earlier kernels differ. Through v5.9, `.text` follows `.head.text` directly. The EFI header ends
the latter section on a 4 KiB boundary (see
[`.align 12`](https://elixir.bootlin.com/linux/v5.9/source/arch/arm64/kernel/efi-header.S#L150)).
In v5.7 to v5.9, for example, the image starts at `KIMAGE_VADDR + TEXT_OFFSET` (see
[`TEXT_OFFSET`](https://elixir.bootlin.com/linux/v5.7/source/arch/arm64/kernel/vmlinux.lds.S#L108)).
The default value of
[`TEXT_OFFSET`](https://elixir.bootlin.com/linux/v5.7/source/arch/arm64/Makefile#L121) was
`0x80000` through v5.7. In v5.8 and v5.9,
[`TEXT_OFFSET`](https://elixir.bootlin.com/linux/v5.8/source/arch/arm64/Makefile#L124) was 0.

Linux v5.10 pads the first section to
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v5.10/source/arch/arm64/kernel/efi-header.S#L150).
From v5.11 onwards, the linker aligns `.text` itself to
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v5.11/source/arch/arm64/kernel/vmlinux.lds.S#L132).

With a 4 KiB header section, the proposed address 64 KiB before `_stext` contains no Image
header. The result then depends on the layout rule. For either default value of `TEXT_OFFSET`,
`_stext` lies 4 KiB beyond a 64 KiB boundary. The rule therefore declines.

Through v5.7,
[`CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET`](https://elixir.bootlin.com/linux/v5.7/source/arch/arm64/Makefile#L116)
could select a random page multiple below 2 MiB. With 4 KiB pages, one offset in 16 places
`_stext` on a 64 KiB boundary. In this case, the rule accepts an address 60 KiB below the actual
`_text`.

When [kallsyms](../../reference/glossary.md#kallsyms) lacks `_text`,
[`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L621)
uses the same calculation, `_stext − _TEXT_OFFSET`, to locate the image. Both procedures
therefore propose the same address.

**Worked example** (illustrative runtime addresses). Let `_stext = 0xffff800082a50000` and
`_end = 0xffff800085090000`. The proposed address is `0xffff800082a40000`. At `+0x38`, we read
the four bytes `41 52 4d 64` (`"ARM\x64"`). The eight bytes at `+0x10` give `0x2650000`.

Since `_end − candidate` also equals `0x2650000`, the method accepts the candidate. A size of
`0x2640000` would cause a refusal even though `_stext` has the required alignment.

**Pinned by.** In
[`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L66),
`TestAArch64` checks a matching header and size, a valid magic value without `_end` and the
rejection of a size mismatch (`test_size_mismatch_beats_the_layout`). It also covers missing
magic, short or failed reads and the alignment check. See
`test_aarch64_without_btf_reads_nothing_and_falls_back_to_the_layout` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L180)
for the case without BTF.

### Every other architecture declines, and adoption

**What is read.** The default method
[`ArchDefinition.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L862)
returns `None` without reading memory.

**The check.** The function
[`_merge_text_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py#L81)
calls `_merge_text_bound`. Before it runs the architecture-specific method, the latter records
`{"provenance": "text-from-stext", "symbols": []}` under `text_from_stext_tier`. A result of
`None` adds `"refusal": "the architecture could not confirm '_text' from '_stext'"`.

A `PakunodaError` adds *"_text recovery failed: …"* to the warnings and produces the same
refusal. If the reader returns `None` or too few bytes, the header check is inconclusive. On
success, `_adopt_gap_symbols` adds the missing name to the symbol table. The function
`_merge_text_bound` sets `symbols` in the metadata record to `["_text"]`. Existing entries
retain their values.

**Why this value.** No threshold applies. The default method cannot assume that both symbols
have the same address. Its docstring gives a counterexample on i386 2.6.26, where `_stext` lies
`0x10e8` bytes above `_text`.

**Pinned by.** See `test_base_declines` and `test_x86_32_declines_because_stext_can_differ` in
[`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L53)
and `test_records_refusal_when_declined` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L172).

## Why the answer is unique

Each architecture proposes at most one address. On aarch64, a readable header with the expected
magic confirms it when `_end` is unknown. If the magic matches and both `_end` and `image_size`
are available, the image must end exactly at `_end`. Alignment cannot override a mismatch.

The relationship depends on the architecture and release. In particular, equating `_text` and
`_stext` on all architectures would fail on i386 2.6.26, where the difference is `0x10e8`.

### When it declines

- If `_text` is already present or `_stext` is missing, the tier takes no action.
- The refusal *"the architecture could not confirm '_text' from '_stext'"* applies to
  architectures with the default method. On aarch64, it also applies if the magic matches but
  `image_size` contradicts `_end`, or if an inconclusive header check leaves a misaligned
  `_stext`.
- If the architecture-specific method raises `PakunodaError`, Pakunoda adds *"_text recovery
  failed: …"* to the warnings and records the same refusal. An unreadable header alone does not
  raise this error.

See [`_etext`](_etext.md) for the upper bound, [regimes](../../how-it-works/regimes.md) for the
conditions under which the tier runs and the [symbol index](index.md) for other symbols.

## Source and tests

- [`symbol_synthesis/text_bounds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py)
- [`pipeline_stages/post_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py)
- [`pipeline_stages/merged_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py)
- [`pipeline_stages/keys.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py)
- [`arch/aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py)
- [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py)
- [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py)
- [`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py)
