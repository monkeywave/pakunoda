# Architecture and byte order

Before Pakunoda can interpret kernel structures in an unknown image, it must identify the
architecture and determine the [byte order](../reference/glossary.md#byte-order).

Both properties affect every subsequent read. A pointer occupies 4 or 8 bytes, and the reader
needs either `<` or `>` to unpack a `u32`. The architecture also determines the page-table
format, the [kernel-image window](../reference/glossary.md#kernel-image-window) and the
[KASLR](../reference/glossary.md#kaslr) alignment.

Pakunoda collects the available evidence, ranks it by strength and selects one
[`ArchDefinition`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py).
All readers obtain their byte order and pointer width from this object.

## What the image says about itself

Five sources can help identify the architecture of a Linux memory image. To interpret each one,
consider who wrote the data and what that source can establish.

- **The container header.** In an [ELF core](../reference/glossary.md#elf-core), the field
  [`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L229)
  identifies the machine (e.g.
  [`EM_386`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L9) = 3,
  [`EM_X86_64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L31) =
  62 and
  [`EM_AARCH64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L46)
  = 183). The fields `EI_CLASS` and `EI_DATA` specify the width and byte order, respectively. A
  core from `/proc/kcore` contains the running kernel's own
  [`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L365). For
  example, a 32-bit x86 kernel produces an ELF32 core with `EM_386`. Other capture tools can
  describe the capture environment even when the guest uses a different architecture. Neither a
  [LiME](../reference/glossary.md#lime) file nor a raw image has a machine field.
- **The [banner](../reference/glossary.md#banner-linux-banner).** The text of
  [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
  includes the release, build user, host and compiler. Distributions often identify the target
  in the release string, e.g. `4.19.0-12-686`, `6.1.0-28-amd64` or `5.14.0-427.el9.x86_64`. A
  cross-compiler can also specify a target triple (`i686-linux-gnu-gcc`). The same tokens can
  occur in the name of the build host, as in `buildd@lcy02-amd64-116`. See
  [Linux banner](banner.md).
- **`uname -m`.** The
  [`machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/utsname.h#L30)
  field of
  [`new_utsname`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/utsname.h#L25)
  initially contains
  [`UTS_MACHINE`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L17).
  The architecture-specific Makefiles set this value to
  [`x86_64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Makefile#L153),
  [`i386`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Makefile#L119) for
  32-bit x86 or
  [`aarch64`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Makefile#L134).
  During boot, a 32-bit x86 kernel adjusts the second character to the CPU family
  ([`machine`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/cpu/common.c#L2374)).
  The running kernel can therefore report `i486` through `i686`.
- **The embedded `.config`.** With `CONFIG_IKCONFIG`, the kernel stores its configuration
  between [`IKCFG_ST`](https://elixir.bootlin.com/linux/v6.12/source/kernel/configs.c#L25) and
  `IKCFG_ED`. Relevant options include `CONFIG_64BIT`, `CONFIG_CPU_BIG_ENDIAN` and
  `CONFIG_X86_PAE`.
- **The byte order of the data.** The first field in [BTF](../reference/glossary.md#btf) is
  [`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8)
  (`0xeB9F`), a `u16` in the kernel's byte order. A little-endian kernel stores `9f eb` and a
  big-endian kernel stores `eb 9f`. The 256 increasing `u16` values in the
  [kallsyms](../reference/glossary.md#kallsyms) table
  [`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms_internal.h#L14)
  use the same byte order. Neither structure identifies the architecture on its own.

## Claim strength

Each of these checks forms a [*rung*](../reference/glossary.md#rung) of the evidence cascade. A
rung can identify an architecture or establish only the width or byte order. It reports this
claim with the counts that support it. If the check is inconclusive, it reports the reason.

Pakunoda ranks the claims by [claim strength](../reference/glossary.md#claim-strength)
([`ClaimStrength`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L40)).
This ranking reflects how directly a source establishes a property. Repeated observations alone
cannot increase its rank.

| Strength | Meaning | Rungs |
|---|---|---|
| `EXPLICIT` (4) | The operator specifies the architecture. | None. `--arch` selects the architecture outside the [cascade](../reference/glossary.md#evidence-cascade) and produces no claim. |
| `DECISIVE` (3) | The kernel or the container explicitly identifies the machine. | `elf_header` (`e_machine`), `utsname` (`new_utsname.machine`) |
| `STRONG` (2) | A structural property distinguishes one ABI or byte order. | `kernel_config` (`.config`), `btf_orientation` (byte order only) |
| `MODERATE` (1) | A rule identifies an anchored token, e.g. a target triple or a complete release component. | `banner` |
| `WEAK` (0) | A substring or a byte pattern can match more than one interpretation. | `banner`, `token_index` (byte order only) |

![The rungs placed on the five strength levels, split into the cheap tier and the escalation tier, with an ELF64 core whose e_machine says x86-64 around an i686 guest as the example](../assets/diagrams/arch-claim-strength.svg)

## How Pakunoda decides

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(ELF header rung) --> B(banner rung)
    B --> C(byte-order probes)
    C --> D{settled?}
    D -->|no| E(escalate: .config, utsname)
    D -->|yes| F{who answered?}
    E --> F
    F -->|"--arch, banner or verdict"| G[bind the ArchDefinition]
    F -->|nobody| X[x86_64, with a warning]
```

The first three steps form the inexpensive tier. They run for every image and examine the header
and the regions around the highest-ranked banner. The escalation tier scans the entire image if
the initial checks are inconclusive, if claims conflict or if only WEAK claims identify the
selected architecture. The metadata field `arch_verdict` records the verdict, all claims and all
conflicts, even if another source determines the architecture used for the run.

## Why a container's machine field is not the answer

The field `e_machine` provides DECISIVE evidence because the capture tool explicitly identifies
a machine. However, that machine can differ from the guest. Our corpus includes an ELF64 core
with `e_machine` = 62 (x86-64) that contains an i686 guest. Inferring the guest architecture
from this header gives the wrong result.

A core from `/proc/kcore` on kernels before v4.11 identifies the kernel's own machine, but each
`p_paddr` is 0. See [Raw dumps](../usage/raw-dumps.md) and [Address frames](address-frames.md).

Two decisions matter in this example. First, the banner takes precedence over the cascade when
Pakunoda selects the architecture for the run. The release `4.19.0-12-686` identifies
[x86_32](../reference/glossary.md#x86-32), so Pakunoda uses x86_32. Second, the cascade retains
evidence that contradicts its strongest claim. In this case it records *"elf_header says x86_64
(DECISIVE), but banner says x86_32 (MODERATE)"*. This conflict triggers the escalation tier.

## Byte order

All architectures with complete support in Pakunoda use little-endian byte order. The probes can
confirm the byte order but cannot identify an architecture. If no other source identifies one,
the verdict [declines](../reference/glossary.md#decline-refusal) to select a port and reports
the byte order it could establish. Without `--arch`, the run then uses x86_64. A big-endian BTF
claim conflicts with a little-endian verdict and can indicate an incorrect classification.

Once Pakunoda selects the byte order, subsequent steps use it without further probing. The
values of
[`Endianness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L47)
correspond to the `struct` prefixes `<` and `>`. Scanners and parsers obtain these prefixes from
`arch.endianness.value`, e.g. when checking `token_index` in the kallsyms scanner
([`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1127)).

The device-tree reader
([`DTBScanner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/dtb_scanner.py#L62))
always uses `>` because the FDT format specifies big-endian values on every port. For the base
types in the [ISF](../reference/glossary.md#isf), the generator derives `endian` from the
selected architecture
([`isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L296)).

## Supported architectures

| Architecture | Registry name | Pointer | Byte order | `e_machine` | `uname -m` | Banner release component | Support |
|---|---|---|---|---|---|---|---|
| x86-64 | `x86_64` (alias `amd64`) | 8 | little | 62 | `x86_64` | `amd64` | complete at the default VA width |
| AArch64 | `aarch64` (alias `arm64`) | 8 | little | 183 | `aarch64` | `arm64` | complete at the default VA width |
| IA-32 | `x86_32` (aliases `i386`, `i686`, `x86`) | 4 | little | 3 | `i386`–`i686` | `386`, `486`, `586`, `686` | complete without [PAE](../reference/glossary.md#pae) and partial with PAE |

Each architecture definition specifies `elf_machines`, `uname_machines` and `release_flavours`
([`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L146),
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L293),
[`x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L111)).
To add a port, supply a definition and an entry in
[`_PORTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/registry.py#L34).
The readers for ELF headers, `uname -m` and release flavours use these tables directly. For a
new banner spelling, add an entry to
[`_BANNER_RULES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L451).
The `.config` reader also requires the port's family in
[`_FAMILIES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/kernel_config.py#L128).

The result of
[`capability_gaps`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L689)
depends on the VA width. Pakunoda reports the result for the default width. At 57 bits
([LA57](../reference/glossary.md#la57)), x86-64 lacks `LINEAR_MAP_BASE`. At 36, 42, 47 or 52
bits, AArch64 lacks four capabilities.

Pakunoda detects [x86_32](../reference/glossary.md#x86-32) with PAE but cannot walk its page
tables. If the banner determines the architecture ([step 2](#binding-the-architecture)), a
Debian `-686-pae` or `-686-bigmem` release selects `X86_32Arch(pae=True)`. The setting
`CONFIG_X86_PAE=y` in `.config` selects this instance only if the cascade determines the
architecture (step 3).

The `capability_gaps` result includes `PAGE_TABLE_WALK`. Pakunoda reports *"no page-table walk:
virtual addresses outside the linear map cannot be translated"*. See
[Why PAE declines](page-tables.md#why-pae-declines).

For both byte orders, the registry also contains definitions for ARM32 and MIPS. These ports
have partial support because they lack `LINEAR_MAP_BASE`, `LINEAR_MAP_WINDOW` and
`PAGE_TABLE_WALK`.

If no rung identifies a supported port, the verdict can still name a Linux architecture for
which Pakunoda has no definition. For example, it reports *"'riscv64' is a Linux architecture
this build does not model (reported by utsname)"* for `riscv64`. The run continues. Without
`--arch`, Pakunoda issues a warning and selects x86_64 (step 4 of
[Binding the architecture](#binding-the-architecture)).

The banner string `aarch64_be` matches the `aarch64` rule. Similarly, `e_machine` 183 identifies
`aarch64` in either byte order. In the absence of `--arch`, either reading can cause Pakunoda to
use little-endian aarch64.

## Details

The following six steps explain which bytes each check examines and how it contributes to the
decision. The links to [Thresholds](../reference/thresholds.md) give the constants and their
origin. Each step also lists the corresponding tests.

### The ELF header rung

**What is read.** For an ELF core, Pakunoda reads the first 64 bytes. Byte 4 contains `EI_CLASS`
and byte 5 contains `EI_DATA`. The reader interprets
[`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L212) at
bytes 18–19 in the byte order specified by `EI_DATA`.

**The check.** For other formats,
[`claim_from_dump_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L167)
reports *"the capture has no ELF header to read"*. For an ELF core,
[`_arch_from_elf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L674)
collects all ports with the specified `e_machine` value. It first compares widths (`ELFCLASS64`
means 8 bytes), then byte orders. A comparison is necessary only if the remaining ports differ
in that property.

A unique port determines the result. Otherwise,
[`detect_arch_from_dump_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L642)
checks the `image_header_magics` of each port. Only arm64 declares a value (`ARM\x64` at offset
56).

If this check also fails, the rung reports *"the ELF core's e_machine names no architecture this
build recognises"*. A successful check produces a DECISIVE claim with the port's width and byte
order.

**Why this value.** The `e_machine` values are psABI constants in the kernel's `elf-em.h`. No
numerical threshold applies. Since only x86_64 declares 62, the value of `EI_CLASS` cannot
change that result.

**Illustration.** The [ladder figure](#claim-strength) places `elf_header` at DECISIVE.

**Worked example** (illustrative). An ELF64 core with `EI_DATA` = 1 and `e_machine` = 62
identifies `x86_64`. The recorded evidence includes `elf_e_machine` and `ei_data=little`. For a
LiME file, the rung reports *"the capture has no ELF header to read"*.

**Pinned by.** [`TestElfCoresAreRead`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L166),
[`TestNonElfCapturesAbstain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L218)
and [`TestDetectArchFromDumpHeader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L321).

### The banner rung

**What is read.** The discovery scan supplies the text of the highest-ranked banner, if
available.

**The check.** The function
[`read_banner_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L554)
uses up to three passes. The first and third use
[`_BANNER_RULES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L451).

1. Check for an IA-32 target triple (`i686-linux-gnu`), an RPM release component (`.i686`) or a
   complete release flavour (`686`, `amd64`, `arm64`). The anchored rules also cover
   `aarch64`/`arm64`, `x86_64`/`x86-64` and `mips64`. If two *positional* rules identify
   different architectures, the check stops without selecting either. Passes 2 and 3 do not run.
2. If no anchored rule matches, an `i386`–`i686` token anywhere in the banner prevents a
   decision. The reason is *"an i386/i686 token appears but in no position that makes it an
   architecture"*.
3. Check for unanchored substrings. These include `amd64`, `arm` without `64`, `mips` and
   `intel` with `64` anywhere in the banner.

For an anchored result,
[`claim_from_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L252)
reports MODERATE evidence. For an unanchored result, it reports WEAK evidence. Since a MIPS
banner gives no byte order, the claim specifies only the width.

The release flavour also determines the `pae` value, independently of the matching rule
([`_release_flavour_pae`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L191)).
A `pae` or `bigmem` suffix after an IA-32 family gives True. The family alone gives False. The
reader skips a purely numeric ABI component. Thus, the 686 in Ubuntu's `4.4.0-686-generic`
denotes an ABI number and gives no evidence of IA-32.

**Why this value.** The banner describes the build and can include the build host. A banner
claim therefore never reaches DECISIVE. The position of a token distinguishes the target
`i686-linux-gnu` from the host `i686-builder-03`. A bare `amd64` is ambiguous because a 32-bit
kernel can be cross-compiled on a Debian or Ubuntu build host whose name contains this string.
No numerical threshold applies.

**Illustration.** The two banner entries in the [ladder figure](#claim-strength) show the
MODERATE and WEAK cases.

**Worked example** (illustrative). In
`Linux version 4.19.0-12-686-pae (debian-kernel@...) (gcc version 8.3.0 (Debian 8.3.0-6))`, the
`release-flavour` rule matches `686`. The resulting claim is x86_32 at MODERATE strength. The
evidence records `banner.rule=release-flavour`, `banner.anchored=True` and `banner.pae=True`.

**Pinned by.** [`TestAnAnchoredBannerAnswerIsModerate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L649),
[`TestAReleaseFlavourOutranksAnAmd64BuildHost`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L687),
[`TestAnUnanchoredBannerAnswerIsWeak`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L726),
[`TestAnUndecidableBannerDeclinesWithItsReason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L879)
and [`TestThePaeFlavourSuffixesArePinned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L1130).

### The byte-order probes

**What is read.** Each probe examines a region of
[`ORIENTATION_RADIUS`](../reference/thresholds.md#orientation-radius) (8 MiB) on either side of
the physical address of the highest-ranked banner. The reader limits these windows to the
physical ranges in the dump and splits them at gaps
([`banner_local_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L194)).
It rounds each start address up to a multiple of 8. This preserves even alignment for the
`token_index` probe, which examines only even offsets.

**The check.** For each byte order, both probes count structures that satisfy their internal
consistency checks. The same [*exclusivity rule*](../reference/glossary.md#exclusivity-rule)
applies to both
([`_reading`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L315)).
At least one structure must satisfy the checks in one byte order and none in the other. The
probes add the counts across all windows without concatenating the underlying bytes
([`combine_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L358)).

- **BTF.** The function
  [`read_btf_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L388)
  searches for a 4-byte pattern comprising the magic, version 1 and flags 0 in each byte order
  ([`btf_magic_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L202)).
  A match counts only if it passes
  [`is_self_consistent_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L238).
  The value of
  [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15) must
  lie between 24 and [`BTF_HDR_MAX_SIZE`](../reference/thresholds.md#btf-header-max-size) (280).
  Sections must follow one another with at most 3 bytes of padding between them. The header must
  specify non-zero lengths for both the type and string sections, and the total size cannot
  exceed [`BTF_MAX_SIZE`](../reference/thresholds.md#btf-max-size) (32 MiB). This STRONG claim
  specifies only the byte order.
- **`token_index`.** The probe
  [`read_token_index_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L476)
  checks the structure of each 512-byte candidate
  ([`_has_token_index_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L281)).
  Entry 0 must be 0, entry 1 must lie between
  [1](../reference/thresholds.md#token-index-first-min) and
  [31](../reference/thresholds.md#token-index-first-max), and entry 255 between
  [200](../reference/thresholds.md#token-index-last-min) and
  [4000](../reference/thresholds.md#token-index-last-max). Successive values must increase by 1
  to 48. This claim is WEAK.

**Why these values.** In practice, the size checks usually distinguish the two byte orders.
Reversing the bytes of a BTF section size of about 10^6 bytes often yields 10^8 to 10^9 bytes,
well above the 32 MiB limit. Similarly, a `hdr_len` of 24 becomes 0x18000000, which exceeds 280.
Section placement alone cannot make this distinction. If `type_off` is 0 and `str_off` equals
`type_len`, the sections still follow one another after byte reversal.

Since the kernel stores successive tokens without gaps, the maximum step of 48 corresponds to
[`KALLSYMS_MAX_TOKEN_LEN`](../reference/thresholds.md#kallsyms-max-token-len) plus the
terminating NUL. The `token_index` check provides only WEAK evidence. In some cases, more tables
satisfy the sequence of small increments in the wrong byte order than in the correct one. For
this reason, neither probe uses a majority vote. If both byte orders yield matches, the probe
abstains.

We use an 8 MiB radius because the banner, vmlinux BTF and kallsyms tables lie close together in
read-only kernel data. The banner and kallsyms tables reside in `.rodata`. The kernel places
[`BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L534) in
a separate `.BTF` section within the same
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L449)
block. See [`orientation-radius`](../reference/thresholds.md#orientation-radius) for the basis
of this value.

**Illustration.**

![Reading a 24-byte BTF header as little-endian gives the expected magic and contiguous sections. Reading it as big-endian gives no magic match and an hdr_len of 0x18000000.](../assets/diagrams/arch-btf-byte-order.svg)

The diagram in [kallsyms](kallsyms.md) shows the structure of `token_index`.
![kallsyms_token_index as 256 increasing u16 offsets into kallsyms_token_table, with the checked bounds marked](../assets/diagrams/kallsyms-token-index-shape.svg)

**Worked example** (illustrative). Consider a window with the header shown in the figure. The
little-endian probe finds one magic value and one consistent header, whereas the big-endian
probe finds neither. Pakunoda records a LITTLE claim with `w0.btf.self_consistent.little=1` and
`w0.btf.self_consistent.big=0`.

Now assume that the window also contains two `token_index` tables, one valid in each byte order.
The `token_index` probe abstains, leaving only the BTF claim. The reason for abstaining begins
*"structures in these windows are self-consistent under both byte orders once the counts are
summed"*.

**Pinned by.** [`TestABtfHeaderIsSelfConsistentInExactlyOneByteOrder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L86),
[`TestTheTokenIndexProbeDeclinesWhereBothOrdersValidate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L253),
[`TestTheSeparationRuleIsTheSameForBothProbes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L715),
[`TestCombiningWindowsSumsRatherThanConcatenates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L741)
and [`TestTheTokenIndexOrientationRungIsWeakByMeasurement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L1299).

### Settling the verdict

**What is read.** Pakunoda first considers the claims from the inexpensive tier. After
escalation, it also considers the additional claims.

**The check.** Among the claims that identify an architecture,
[`resolve_architecture`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L348)
selects those with the highest strength.

- If all these claims identify one architecture, the verdict uses its byte order and width. A
  claim that specifies another architecture, byte order or width creates a conflict
  ([`_contradicts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L288)).
  Pakunoda retains the strongest result and records each disagreement, e.g. *"X says A
  (DECISIVE), but Y says B (MODERATE)"*.
- If claims of equal highest strength identify different architectures, the verdict declines
  with *"architecture is undecidable: …"*
  ([`_tie_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L369)).
- If no claim identifies a supported architecture, the verdict declines
  ([`_no_winner_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L405)).
  It names an unmodelled port if a rung identified one. Otherwise, it lists the reasons why the
  individual rungs could not identify an architecture.

The function
[`needs_escalation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L464)
determines whether the result is final (the *settled?* decision in the diagram). A return value
of True corresponds to *no*. Escalation is necessary if the verdict is unresolved, a conflict
exists or all claims that identify the selected architecture are WEAK.

**Why this rule.** No numerical threshold applies. A kernel's `uname -m` value outweighs even
repeated occurrences of a substring. If equally strong claims disagree, the order in which the
checks run provides no basis for choosing between them.

**Illustration.** The right side of the [ladder figure](#claim-strength) shows how the DECISIVE
header determines the verdict while the MODERATE banner remains visible as a conflict.

**Worked example.** For the ELF64 core with an i686 guest, `elf_header` reports x86_64
(DECISIVE) and `banner` reports x86_32 (MODERATE). The initial verdict is x86_64. The conflict
*"elf_header says x86_64 (DECISIVE), but banner says x86_32 (MODERATE)"* causes
`needs_escalation` to return true.

**Pinned by.** [`TestResolution`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L81),
[`TestPartialClaimsFilterRatherThanCompete`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L149),
[`TestTheAbiRanksByStrengthNotByListOrder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L200),
[`TestDeclineNamesWhatItCan`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L281),
[`TestEscalation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L361)
and [`TestADecisiveRungOutranksTheConfigButTheClashIsRecorded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L572).

### The escalation tier

**What is read.** Pakunoda scans the entire image twice. One scan examines the `IKCFG_ST` blobs
up to [`MAX_CONFIG_HITS`](../reference/thresholds.md#kernel-config-hits) (64). The other
examines the `struct new_utsname` records found in memory up to
[`_MAX_SWEEP_HITS`](../reference/thresholds.md#utsname-sweep-hits).

**The check.** The function
[`_escalation_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L166)
adds one `kernel_config` claim for each distinct configuration reading and one `utsname` claim.
Pakunoda then evaluates all claims again.

- The result of
  [`claim_from_kernel_config`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L193)
  is STRONG. If both the configuration header and the banner give a version, Pakunoda compares
  their dotted-decimal prefixes. For example, `6.19.11` matches `6.19.11-arch1-1`. If the
  versions differ, the check abstains because the page cache can contain a configuration for a
  different build. The claim also records `CONFIG_X86_PAE`.
- The result of
  [`claim_from_utsname`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L361)
  is DECISIVE. Pakunoda counts the occurrences of each `(release, version, machine)` tuple in
  the recovered copies. A tie yields no claim. The token `i686` identifies x86_32. A MIPS token
  establishes the width only.

**Why this value.** This decision requires no additional threshold. A full scan is expensive, so
Pakunoda escalates only if the initial checks cannot settle the result. For the same reason, the
first tier limits the `token_index` probe to windows. The code estimates a cost of approximately
20 s per gigabyte for this probe.

The `.config` file provides STRONG evidence because Pakunoda infers the architecture from the
build options. This inference cannot reach DECISIVE strength, particularly since the page cache
can contain configurations for other kernels.

**Illustration.** The middle column of the [ladder figure](#claim-strength) shows the escalation
tier.

**Worked example.** Suppose the scan of the ELF64 core also finds `i686` in `utsname`. Two
DECISIVE claims now disagree. The verdict reads *"architecture is undecidable: elf_header says
x86_64 (DECISIVE); utsname says x86_32 (DECISIVE)"*. The run continues to the final selection
step.

**Pinned by.** [`TestTheEscalationTierRunsOnlyWhenTheCheapOneCannotSettleIt`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L569),
[`TestAConfigForAnotherKernelIsNotEvidenceAboutThisImage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L361)
and [`TestAUtsnameTokenIsDecisive`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L987).

### Binding the architecture

**What is read.** Pakunoda considers `--arch`, the architecture identified by the highest-ranked
banner and the verdict of the cascade.

**The check.** The function
[`_discovery_wave`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L59)
selects the first available architecture in the following order.

1. Pakunoda resolves `--arch` before opening the dump. An unknown name stops the run with
   *"Unknown architecture: … Supported: …"*
   ([`_resolve_explicit_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L270)).
   With a valid name, the cascade still runs and records `explicit_arch` alongside its own
   verdict.
2. If the highest-ranked banner identifies the architecture, use that result. A `-pae` flavour
   selects the PAE instance
   ([`_adopt_best_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L449)).
3. Use the verdict of the cascade and apply the `CONFIG_X86_PAE` reading
   ([`_bind_cascade_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L489)).
4. If none of these sources identifies the architecture, use x86_64 and issue the warning
   *"Could not detect architecture; defaulting to x86_64. Specify --arch if this is wrong."*

The field `arch_caveats` records the capability gaps of the selected architecture. If the image
contains banners for several releases, the running kernel's
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note can later identify a different banner.
Pakunoda reads the architecture from the replacement only if the original banner determined the
initial choice. A selection made via `--arch` or the cascade remains in effect
([`_arch_for_adopted_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L172)).

**Why this order.** The decision follows a fixed precedence without a numerical threshold. Only
if neither the operator nor the banner supplies the architecture does the verdict determine the
selection. A conflicting verdict remains visible in `arch_verdict` even when the banner takes
precedence.

**Illustration.** At the bottom right of the [ladder figure](#claim-strength), Pakunoda selects
x86_32 from the banner even though the initial verdict is x86_64.

**Worked example** (illustrative). Consider an Android arm64 image analysed without `--arch`. If
the banner omits the architecture but `.config` identifies it, the escalated verdict supplies
aarch64 and the run proceeds without a warning.

In a raw image with no banner, no `.config` and no `utsname` record, none of the rungs
identifies the architecture. Pakunoda uses x86_64 and warns the operator to specify `--arch`.

**Pinned by.** [`TestTheCascadeBindsOnlyWhereNothingElseAnswered`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L663),
[`TestTheTierMovesNothingOperatorFacing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L329),
[`TestTheWaveBindsAndPublishes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_arch_caveat_publication.py#L257),
[`TestTheCascadeRungsPublishTooNow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_arch_caveat_publication.py#L402),
[`TestFinding5ArchFollowsTheAdoptedBanner`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_running_kernel_review.py#L176)
and [`TestTheVerdictPublishesThePaeGap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L759).

## Related pages

- [Linux banner](banner.md) explains how Pakunoda selects a banner.
- [BTF](btf.md) and [kallsyms](kallsyms.md) describe the structures used in the byte-order
  checks.
- [Page tables](page-tables.md) covers the paging formats and explains why Pakunoda declines the
  PAE walk.
- [Address frames](address-frames.md) describes ELF cores, LiME and raw images.
- [Kernel regimes](regimes.md) identifies the kernels in which BTF and kallsyms can provide
  evidence.
