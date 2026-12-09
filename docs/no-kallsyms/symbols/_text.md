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

The linker symbol at the start of the kernel image, Volatility's lower kernel-text bound.
Volatility 3's `linux.kthreads` requires it, and `linux.check_syscall` and `linux.check_idt` read
it when present (`core/vol3_contract.py`). The contract also lists it for `linux.lsmod`, which
never reads it. They use only its address.

## At a glance

| | |
|---|---|
| Kernel object | `extern char _text[]` declared in [`_text`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/sections.h#L35), set by the linker script |
| Used when | the symbol table names `_stext` but not `_text`, which is the usual state of a `CONFIG_KALLSYMS_ALL=n` table |
| Architectures | x86_64 and aarch64. x86_32 declines: `_stext` can sit above `_text` there (`0x10e8` above it on 2.6.26) |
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
On x86_64 the two share an address, so the range test alone does not explain a missing `_text`.
Either way the tier below fills the gap only when it exists.

## How Pakunoda finds it

The post-merge tier runs on the BTF leg, after every other source except the `_etext` tier
([`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L445)).
That tier supplies neither `_stext` nor `_end`, so both are final when this tier reads them.
It is a no-op unless `_text` is missing and `_stext` is present (`text_bound_gap`). Under
`CONFIG_KALLSYMS=n` an earlier source has to supply `_stext`, for example the VMCOREINFO note,
which exports [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148).

1. **Reshift.** `_stext`, and `_end` when known, move into the runtime frame so the architecture
   hook reads live memory.
2. **Ask the architecture.** `text_from_stext` answers or declines.
   - x86_64 returns `_stext` itself. Nothing is read.
   - aarch64 proposes `_stext − 0x10000`. If the Image magic is there, the candidate is accepted
     when `_end` is unknown or `image_size` equals `_end − candidate`, and declined when it does not.
     If the header cannot say (magic absent or unreadable, or `image_size` unreadable while `_end`
     is known), the candidate is accepted only when `_stext` is 64 KiB-aligned.
   - The default, used by x86_32, declines.
3. **De-shift and adopt.** The answer moves back to the link frame and fills the gap with
   provenance `text-from-stext`. The tier records its outcome under `text_from_stext_tier`.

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

The three steps below follow the chart: the gap test and the frames, the per-architecture
answer, and adoption. Each says what is read, the exact check, where every number comes from,
and which test pins it. The constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![Two runtime address lines: on x86_64 _text and _stext share one address and the text extent ends at PFN_ALIGN(_etext); on aarch64 _text opens .head.text with the Image header, _stext sits 64 KiB higher and the text extent ends at _etext](../../assets/diagrams/text-bounds-layout.svg)

### The gap test and the frames

**What is read.** Only the merged symbol table: `_text`, `_stext` and `_end`, all
[link-frame](../../reference/glossary.md#link-frame) addresses. The table is the result of every
earlier source, so under `CONFIG_KALLSYMS=n` `_stext` can come from the
[VMCOREINFO](../../reference/glossary.md#vmcoreinfo) note's `SYMBOL(_stext)` line (see
[VMCOREINFO, Details](../../how-it-works/vmcoreinfo.md#details)).

**The check.** [`text_bound_gap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L20)
is `"_text" not in symbols and "_stext" in symbols`. When it is false the tier returns before it
writes any record
([`_merge_text_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L94)),
so a kallsyms-complete table costs one set lookup and the tier is [gap-only](../../reference/glossary.md#gap-only).
When it is true,
[`recover_text_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/text_bounds.py#L30)
moves `_stext` and `_end` into the runtime frame by adding the measured
[slide](../../reference/glossary.md#slide) (`_KaslrFrame.reshift`), calls the architecture hook,
and [de-shifts](../../reference/glossary.md#de-shift) its answer back. The hook reads live memory,
so it must see runtime addresses; the ISF stores link-frame ones.

**Why this value.** No threshold is involved. The slide is the one the run measured
([KASLR, Details](../../how-it-works/kaslr.md#details)); with no KASLR it is 0 and both moves are
the identity.

**Worked example** (illustrative). The table holds `_stext = 0xffff800080010000` and the slide is
`0x2a40000`. The hook sees `_stext = 0xffff800082a50000`. It answers `0xffff800082a40000`, which
is de-shifted to `0xffff800080000000`.

**Pinned by.** [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L70)
(`TestTextSymbolGap`; `TestRecoverTextSymbol.test_aarch64_reads_runtime_frame_and_deshifts`;
`TestMergeTextSymbol.test_noop_on_complete_table`).

### x86_64: `_text` is `_stext`

**What is read.** Nothing. The x86_64 linker script assigns
[`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123) on
consecutive lines at the start of `.text`, before
[`HEAD_TEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L125).
The bootstrapping code [`startup_64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L38) lives in that head text, so it sits at the same address
rather than below it.

**The check.** [`X86_64Arch.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L305)
returns its argument. It never declines.

**Why this value.** A linker-script fact: no section or alignment separates the two
assignments. [`link_text_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L296)
relies on the same identity, and the [`_stext` bound on `init_task`](../../how-it-works/init-task.md#details)
reads either name.

**Pinned by.** [`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L61)
(`test_x86_64_returns_stext`, whose reader raises on any read, so the hook reads nothing and the
tier never builds the reader) and `test_x86_64_adopts_without_building_reads` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L141),
which pins the adoption and its record.

### aarch64: one 64 KiB step, checked against the Image header

**What is read.** Up to two fields of the arm64 Image header at the candidate `_text`: the
4-byte [`magic`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L53)
at offset `0x38`
([`_IMAGE_HEADER_MAGIC_OFFSET`](../../reference/thresholds.md#aarch64-image-header-magic-offset)),
which must equal
[`ARM64_IMAGE_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L6),
`"ARM\x64"`, and the 8-byte
[`image_size`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L48)
at offset `0x10`
([`_IMAGE_HEADER_SIZE_OFFSET`](../../reference/thresholds.md#aarch64-image-header-size-offset)),
read in the architecture's byte order. Both offsets follow from
[`struct arm64_image_header`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/image.h#L44):
two 32-bit code words and the 64-bit `text_offset` come first, then `image_size`; `flags` and
three reserved 64-bit words put `magic` at `0x38`.

**The check.** [`AArch64Arch.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L641)
sets `text = _stext − 0x10000`
([`_TEXT_OFFSET`](../../reference/thresholds.md#arm64-text-offset)) and asks
[`_image_header_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L662):

| Bytes at `text` | `_end` | Verdict | Result |
|---|---|---|---|
| magic present | unknown | confirms | `text` |
| magic present, `image_size` readable | known | `image_size == _end − text` | `text` if equal, **declined** if not |
| magic present, `image_size` short or unreadable | known | cannot say | layout rule |
| magic absent or unreadable | any | cannot say | layout rule |

The layout rule accepts `text` only when `_stext % 0x10000 == 0`. A header that contradicts
`_end` is never overridden by the layout rule. The live first page may have lost its header,
which is why "cannot say" falls through rather than declining.

**Why this value.** In v6.12 `_text` opens `.head.text`
([`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)) and
`.text` starts at the next
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L173)
boundary, where [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)
is set. The head holds only the Image and PE headers, so the distance is one `SEGMENT_ALIGN`, 64 KiB with
4 KiB and 16 KiB pages. That also makes `_stext` 64 KiB-aligned, which is what the layout rule
tests. `image_size` is the effective Image size, so `_text + image_size` is `_end`.

The distance is version-dependent. Up to v5.9 `.text` follows `.head.text` directly, and the
EFI header ends the head at a 4 KiB boundary
([`.align 12`](https://elixir.bootlin.com/linux/v5.9/source/arch/arm64/kernel/efi-header.S#L150));
the image itself sits at `KIMAGE_VADDR + TEXT_OFFSET`
([`TEXT_OFFSET`](https://elixir.bootlin.com/linux/v5.7/source/arch/arm64/kernel/vmlinux.lds.S#L108)),
0x80000 by default. v5.10 pads the head to
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v5.10/source/arch/arm64/kernel/efi-header.S#L150)
instead, and from v5.15 `.text` is itself
[`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v5.15/source/arch/arm64/kernel/vmlinux.lds.S#L150)-aligned.
On a kernel where the head is 4 KiB, the candidate 64 KiB below `_stext` holds no header, so
the answer rests on the layout rule; with the default `TEXT_OFFSET` `_stext` is 4 KiB past a
64 KiB boundary and the tier declines.

The same `_stext − _TEXT_OFFSET` reading places the image when kallsyms lacks `_text`
([`resolve_kimage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L621)),
so the two uses cannot disagree.

**Worked example** (illustrative, runtime frame). `_stext = 0xffff800082a50000`, `_end =
0xffff800085090000`. The candidate is `0xffff800082a40000`. The four bytes at `+0x38` read
`41 52 4d 64` (`"ARM\x64"`), and the eight at `+0x10` read `0x2650000`. `_end − candidate` is
also `0x2650000`, so `_text` is the candidate. Had `image_size` read `0x2640000`, the tier
would decline even though `_stext` is aligned.

**Pinned by.** [`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L66)
(`TestAArch64`: header and size match, missing magic falls back to the layout, misaligned
`_stext` declines, size mismatch declines, magic without `_end` confirms, unreadable and short
reads fall back,
`test_size_mismatch_beats_the_layout`) and `test_aarch64_without_btf_reads_nothing_and_falls_back_to_the_layout`
in [`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L180).

### Every other architecture declines, and adoption

**What is read.** Nothing. [`ArchDefinition.text_from_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L862)
returns None.

**The check.** [`_merge_text_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/merged_tiers.py#L81)
hands the hook to `_merge_text_bound`, which records
`{"provenance": "text-from-stext", "symbols": []}` under `text_from_stext_tier` before the
hook runs. A None answer adds `"refusal": "the architecture could not confirm '_text' from
'_stext'"`. A `PakunodaError` raised while the hook runs adds *"_text recovery failed: …"* to the
warnings, and the recorded refusal is the same decline text. A failed read is not an error: it
returns None or short bytes, which the header check treats as "cannot say". A value fills the gap through `_adopt_gap_symbols`, so a name
another tier supplied is never replaced, and `symbols` becomes `["_text"]`.

**Why this value.** No threshold. Identity is not assumed generically because it fails on 32-bit
x86: the base hook's docstring records i386 2.6.26, where `_stext` sits `0x10e8` above `_text`.

**Pinned by.** [`test_text_from_stext.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_text_from_stext.py#L53)
(`test_base_declines`, `test_x86_32_declines_because_stext_can_differ`) and
`test_records_refusal_when_declined` in
[`test_text_symbol_gap.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_text_symbol_gap.py#L172).

## Why the answer is unique

There is no search, so there is no second candidate. The answer is a linker-script fact for the
architecture. On aarch64 the Image header confirms it when present: when `_end` is known, its size
must reach exactly to `_end`. When the header contradicts `_end`, the evidence is present and disagrees, and it is never
overridden by the alignment rule. Pakunoda does not assume identity generically, because the
default hook's docstring records a 32-bit x86 counter-example: on i386 2.6.26 `_stext` sits
`0x10e8` above `_text`.

### When it declines

- The table already names `_text`, or does not name `_stext`: the tier does nothing.
- The architecture cannot confirm: *"the architecture could not confirm '_text' from '_stext'"*,
  recorded as the tier's refusal. This covers aarch64 when the header's `image_size` contradicts
  `_end`, or `_stext` is not 64 KiB-aligned without a header, and every architecture without a
  hook.
- A `PakunodaError` inside the hook adds *"_text recovery failed: …"* to the warnings, and the
  tier records the decline text above as its refusal. An unreadable header is not an error.

See [`_etext`](_etext.md) for the upper bound, [regimes](../../how-it-works/regimes.md) for when
the tier runs, and the [symbol index](index.md) for the other recovered names.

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
