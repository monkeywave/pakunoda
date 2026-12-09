# Architecture and byte order

How Pakunoda decides which architecture an unknown image belongs to, and in which
[byte order](../reference/glossary.md#byte-order) to read it, before it reads a single kernel structure.

Every later step needs both answers. A pointer is 4 or 8 bytes, and a reader unpacks a `u32`
with `<` or `>`. The page-table format, the [kernel-image window](../reference/glossary.md#kernel-image-window) and
the [KASLR](../reference/glossary.md#kaslr) alignment all belong to one architecture. Pakunoda therefore collects every statement the image makes about itself,
ranks each by how hard it is, and binds one
[`ArchDefinition`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py).
From then on every reader takes its byte order and pointer width from that object.

## What the image says about itself

A Linux memory image can carry five kinds of evidence about its architecture. They differ in
who wrote them and in what they can be wrong about.

- **The container header.** An [ELF core](../reference/glossary.md#elf-core) opens with an ELF
  header whose [`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L229)
  names a machine ([`EM_386`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L9) = 3,
  [`EM_X86_64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L31) = 62,
  [`EM_AARCH64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf-em.h#L46) = 183).
  `EI_CLASS` gives the width and `EI_DATA` the byte order. `/proc/kcore` writes the
  running kernel's own [`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L365),
  so a 32-bit kernel's kcore is an ELF32 core with `EM_386`. Other tools write the header for
  the capture, not for the guest. A [LiME](../reference/glossary.md#lime) file and a raw image
  have no machine field at all.
- **The [banner](../reference/glossary.md#banner-linux-banner).** [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
  is free text: the release, the build user and host, and the compiler. Distributions put the
  target into the release (`4.19.0-12-686`, `6.1.0-28-amd64`, `5.14.0-427.el9.x86_64`), and
  cross compilers name it in a target triple (`i686-linux-gnu-gcc`). But the same tokens also
  name build hosts, such as `buildd@lcy02-amd64-116`. See [Linux banner](banner.md).
- **`uname -m`.** [`new_utsname`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/utsname.h#L25)
  holds the [`machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/utsname.h#L30)
  field, initialised to [`UTS_MACHINE`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L17).
  The arch Makefile sets it: [`UTS_MACHINE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Makefile#L153)
  is `x86_64`, [`UTS_MACHINE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Makefile#L119)
  is `i386` for 32-bit x86, and [`UTS_MACHINE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Makefile#L134)
  is `aarch64`. A 32-bit x86 kernel rewrites the second character at boot from the CPU family
  ([`machine`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/cpu/common.c#L2374)),
  so a running one reads `i486` to `i686`.
- **The embedded `.config`.** A kernel built with `CONFIG_IKCONFIG` keeps its configuration
  between the markers [`IKCFG_ST`](https://elixir.bootlin.com/linux/v6.12/source/kernel/configs.c#L25)
  and `IKCFG_ED`. `CONFIG_64BIT`, `CONFIG_CPU_BIG_ENDIAN` and `CONFIG_X86_PAE` are there.
- **Byte order in the data.** [BTF](../reference/glossary.md#btf) opens with
  [`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8)
  `0xeB9F`, a `u16` in the kernel's own byte order. A little-endian kernel stores it as
  `9f eb`, a big-endian one as `eb 9f`. [kallsyms](../reference/glossary.md#kallsyms) holds
  [`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms_internal.h#L14),
  256 increasing `u16` values, also in the kernel's byte order. Neither names an architecture.

## Claim strength

Each source above is a [*rung*](../reference/glossary.md#rung). A rung that speaks reports a claim: the architecture it names, or
only the byte order or width it pinned, with the evidence as counts. A rung that cannot speak
says why. Rungs rank by [claim strength](../reference/glossary.md#claim-strength)
([`ClaimStrength`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L40)),
which asks how hard an answer is, not how many votes backed it:

| Strength | Meaning | Rungs |
|---|---|---|
| `EXPLICIT` (4) | The operator said so | none: `--arch` binds outside the [cascade](../reference/glossary.md#evidence-cascade) and makes no claim (see below) |
| `DECISIVE` (3) | The kernel or its container states it in its own words | `elf_header` (`e_machine`), `utsname` (`new_utsname.machine`) |
| `STRONG` (2) | A structural invariant only one ABI satisfies | `kernel_config` (`.config`), `btf_orientation` (byte order only) |
| `MODERATE` (1) | An anchored text rule: a target triple or a whole release component | `banner` |
| `WEAK` (0) | An unanchored substring, known to fire both ways | `banner`, `token_index` (byte order only) |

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

The cheap tier (the first three steps) always runs and reads one header and the windows around
the best banner. The escalation tier reads the whole image, so it runs only when the cheap
verdict is not settled. The run records the verdict under the `arch_verdict` metadata key,
with every claim and every conflict, whether or not it binds that verdict.

## Why a container's machine field is not the answer

`e_machine` is DECISIVE because it is a statement, not a guess. But it is the capture tool's
statement. The corpus holds an ELF64 core whose header says `e_machine` = 62 (x86-64) around an
i686 guest, so every architecture read off that container is wrong. A `/proc/kcore` from a
kernel before v4.11 states its own machine, but it leaves every `p_paddr` at 0 (see
[Raw dumps](../usage/raw-dumps.md) and [Address frames](address-frames.md)).

Pakunoda copes with this in two ways. First, when the run binds an architecture, it consults
the banner *before* the cascade's verdict. On the ELF64 core above, the banner's
`4.19.0-12-686` release reads [x86_32](../reference/glossary.md#x86-32), and the run binds x86_32. Second, the
cascade never drops a lower rung that contradicts the winner. The cascade still records *"elf_header says x86_64 (DECISIVE), but
banner says x86_32 (MODERATE)"*, and that conflict makes the escalation tier run.

## Byte order

Every architecture Pakunoda models fully is little-endian, so on those the byte-order probes
confirm the answer. The probes name no architecture. On an image whose other rungs say nothing,
the verdict [declines](../reference/glossary.md#decline-refusal) and states the byte order they established, and
without `--arch` the run binds x86_64. The cascade records a big-endian BTF header under a
little-endian winner as a conflict, because that is the shape a wrong answer takes.

Once the run binds the byte order, no step probes it again. [`Endianness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L47)
values are the `struct` prefixes `<` and `>`. The scanners and parsers build their formats from
`arch.endianness.value`, for example the kallsyms scanner's `token_index` check
([`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1127)).
The device-tree reader ([`DTBScanner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/dtb_scanner.py#L62))
is the exception: the FDT is big-endian on every port, so it always reads with `>`.
The [ISF](../reference/glossary.md#isf)'s base types take their `endian` field from the same object
([`isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L296)).

## Supported architectures

| Architecture | Registry name | Pointer | Byte order | `e_machine` | `uname -m` | Banner release component | Support |
|---|---|---|---|---|---|---|---|
| x86-64 | `x86_64` (alias `amd64`) | 8 | little | 62 | `x86_64` | `amd64` | complete at the default VA width |
| AArch64 | `aarch64` (alias `arm64`) | 8 | little | 183 | `aarch64` | `arm64` | complete at the default VA width |
| IA-32 | `x86_32` (aliases `i386`, `i686`, `x86`) | 4 | little | 3 | `i386`–`i686` | `386`, `486`, `586`, `686` | complete without [PAE](../reference/glossary.md#pae); partial with it |

The values come from each definition's `elf_machines`, `uname_machines` and `release_flavours`
([`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L146),
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L293),
[`x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L111)).
Adding a port adds a definition and one
[`_PORTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/registry.py#L34)
entry. The ELF, `uname -m` and release-flavour readers read the definition's tables and need no
new code. A new banner spelling needs a
[`_BANNER_RULES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L451)
row, and the `.config` reader needs the port's family in
[`_FAMILIES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/kernel_config.py#L128).

[`capability_gaps`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L689)
answers per VA width, and the run publishes the default width's answer. At 57 bits
([LA57](../reference/glossary.md#la57)),
x86-64 lacks `LINEAR_MAP_BASE`; at 36, 42, 47 or 52 bits, AArch64 lacks four capabilities.

Pakunoda detects [x86_32](../reference/glossary.md#x86-32) with PAE but does not walk its
page tables. A Debian
`-686-pae` or `-686-bigmem` release binds the PAE instance `X86_32Arch(pae=True)` when the
banner names the architecture ([step 2](#binding-the-architecture)). A `CONFIG_X86_PAE=y`
reading in the `.config` binds it only when the cascade binds the architecture (step 3).
Its `capability_gaps` report `PAGE_TABLE_WALK`, and the run
publishes the caveat *"no page-table walk: virtual addresses outside the linear map cannot be
translated"*. See [Why PAE declines](page-tables.md#why-pae-declines).

The registry also holds ARM32 and MIPS definitions, in both byte orders. They report
`LINEAR_MAP_BASE`, `LINEAR_MAP_WINDOW` and `PAGE_TABLE_WALK` gaps, so a run on them is partial.

The verdict declines a real Linux port with no definition, such as `riscv64`, by name. It does
so when no rung names a modelled architecture:
*"'riscv64' is a Linux architecture this build does not model (reported by utsname)"*.
That decline is the evidence verdict, not the end of the run. Without `--arch`, the run still
binds x86_64 with a warning ([Binding the architecture](#binding-the-architecture), step 4).

An `aarch64_be` banner fires the `aarch64` rule, and `e_machine` 183 reads `aarch64` in either
byte order. Without `--arch`, either one binds little-endian aarch64.

## Details

The six steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The constants link to their rows in
[Thresholds](../reference/thresholds.md).

### The ELF header rung

**What is read.** The first 64 bytes of the file, and only when the format adapter opened an
ELF core. `EI_CLASS` (byte 4), `EI_DATA` (byte 5) and
[`e_machine`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L212)
(bytes 18–19, read in the `EI_DATA` byte order).

**The check.** [`claim_from_dump_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L167)
abstains on anything but an ELF core, with *"the capture has no ELF header to read"*.
[`_arch_from_elf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L674)
collects every port that declares the `e_machine` value. It narrows them by width
(`ELFCLASS64` = 8 bytes) and then by byte order, but each only where the candidates differ in
it. It answers when exactly one port is left; otherwise
[`detect_arch_from_dump_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L642)
tries each port's `image_header_magics`, which only arm64 declares (`ARM\x64` at offset 56).

If that also fails, the rung abstains with *"the ELF core's e_machine names no architecture this
build recognises"*. A claim is DECISIVE and pins the
port's own byte order and width.

**Why this value.** No threshold is involved. The `e_machine` numbers are the psABI constants
in the kernel's `elf-em.h`. Because x86_64 alone declares 62, `EI_CLASS` cannot overrule it: the
narrowing only separates ports that share a value.

**Illustration.** In the [ladder figure](#claim-strength), the `elf_header` box at DECISIVE.

**Worked example** (illustrative). An ELF64 core with `EI_DATA` = 1 and `e_machine` = 62 gives
`x86_64` with evidence `elf_e_machine`, `ei_data=little`. On a LiME file the rung abstains with
*"the capture has no ELF header to read"*.

**Pinned by.** [`TestElfCoresAreRead`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L166),
[`TestNonElfCapturesAbstain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L218)
and [`TestDetectArchFromDumpHeader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L321).

### The banner rung

**What is read.** The text of the best-ranked banner from the discovery scan, or nothing.

**The check.** [`read_banner_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L554)
runs three passes; passes 1 and 3 use the rules in
[`_BANNER_RULES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L451):

1. Anchored rules: an IA-32 target triple (`i686-linux-gnu`), an RPM release component
   (`.i686`) and a whole release-flavour component (`686`, `amd64`, `arm64`). Then come the
   spellings `aarch64`/`arm64`, `x86_64`/`x86-64` and `mips64`. If two *positional* rules name
   different architectures, the banner rung abstains rather than let table order decide, and
   passes 2 and 3 do not run.
2. If no anchored rule fires, an `i386`–`i686` token anywhere makes the banner undecidable:
   *"an i386/i686 token appears but in no position that makes it an architecture"*.
3. Unanchored substrings: `amd64`, `arm` with no `64`, `mips`, and `intel` with `64` anywhere
   in the banner.

[`claim_from_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L252)
publishes an anchored answer as MODERATE and an unanchored one as WEAK. A MIPS banner publishes
only its width, because no MIPS banner states a byte order. Every banner reading also carries
`pae` from the release flavour, whichever rule fired
([`_release_flavour_pae`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py#L191)).
It is True for a `pae` or `bigmem` suffix after an IA-32 family, and False for a bare family.
The reader skips a purely numeric ABI component, so Ubuntu's `4.4.0-686-generic` (ABI 686) is
not IA-32.

**Why this value.** No threshold is involved. The banner describes the build, so it is never
DECISIVE. Anchoring is what separates the target `i686-linux-gnu` from the build host
`i686-builder-03`. A bare `amd64` substring is unanchored: Debian and Ubuntu name build hosts
with it, so a 32-bit kernel cross-built on one carries it.

**Illustration.** The [ladder figure](#claim-strength): the two banner boxes at MODERATE and WEAK.

**Worked example** (illustrative). `Linux version 4.19.0-12-686-pae (debian-kernel@...)
(gcc version 8.3.0 (Debian 8.3.0-6))` fires `release-flavour` on `686`: x86_32, MODERATE, with
evidence `banner.rule=release-flavour`, `banner.anchored=True`, `banner.pae=True`.

**Pinned by.** [`TestAnAnchoredBannerAnswerIsModerate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L649),
[`TestAReleaseFlavourOutranksAnAmd64BuildHost`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L687),
[`TestAnUnanchoredBannerAnswerIsWeak`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L726),
[`TestAnUndecidableBannerDeclinesWithItsReason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L879)
and [`TestThePaeFlavourSuffixesArePinned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_detection.py#L1130).

### The byte-order probes

**What is read.** Windows of
[`ORIENTATION_RADIUS`](../reference/thresholds.md#orientation-radius) (8 MiB) on each side of the
best banner's physical address, clipped to the dump's physical ranges and split at gaps
([`banner_local_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L194)).
The reader rounds each window start up to a multiple of 8, so it stays even, because the
`token_index` probe keeps only even offsets.

**The check.** Both probes count self-consistent structures under each order. Both apply one
[*exclusivity rule*](../reference/glossary.md#exclusivity-rule) ([`_reading`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L315)):
an order is established when it counts at least one and the other counts exactly zero.
The probes sum the counts over windows and never splice them
([`combine_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L358)).

- **BTF** ([`read_btf_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L388)).
  It searches for the 4-byte pattern magic, version 1, flags 0 in each order
  ([`btf_magic_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L202)).
  A hit counts when [`is_self_consistent_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L238)
  holds. That needs a [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15)
  of 24 to [`BTF_HDR_MAX_SIZE`](../reference/thresholds.md#btf-header-max-size) (280), and
  sections that tile with at most 3 bytes of padding between them. It also needs non-empty
  type and string sections, and a total of at most [`BTF_MAX_SIZE`](../reference/thresholds.md#btf-max-size)
  (32 MiB). The claim is STRONG and names byte order only.
- **`token_index`** ([`read_token_index_orientation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L476)).
  A 512-byte candidate counts when it has the right shape
  ([`_has_token_index_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L281)).
  Entry 0 is 0, entry 1 lies in
  [1](../reference/thresholds.md#token-index-first-min) to [31](../reference/thresholds.md#token-index-first-max),
  and entry 255 lies in [200](../reference/thresholds.md#token-index-last-min) to
  [4000](../reference/thresholds.md#token-index-last-max). Every step lies in 1 to 48.
  The claim is WEAK.

**Why these values.** The BTF header is decisive in practice: byte-swapping usually turns
section sizes of order 10^6 into order 10^8 to 10^9. Those sizes exceed the 32 MiB ceiling, and a swapped
`hdr_len` of 24 reads as 0x18000000, far above 280. Tiling alone does not separate the orders:
with `type_off` 0 and `str_off` equal to `type_len`, swapped values still tile.

The step bound 48 is [`KALLSYMS_MAX_TOKEN_LEN`](../reference/thresholds.md#kallsyms-max-token-len)
plus the NUL, because the tokens are written back to back. The code itself rates the
`token_index` predicate WEAK. Byte-swapped data satisfies the chain of small steps often enough
that the wrong order can validate more tables than the right one. Exclusivity is why neither
probe reports a majority: a window where both orders score abstains.

The 8 MiB radius rests on
the banner, the vmlinux BTF and the kallsyms tables lying close together in the kernel's
read-only data. The banner and the kallsyms tables are in `.rodata`, and
[`BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L534) is
its own `.BTF` section in the same
[`RO_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L449)
block. The [`orientation-radius`](../reference/thresholds.md#orientation-radius) row gives the
basis.

**Illustration.**

![The 24 bytes of a little-endian BTF header read in both orders: little-endian matches the magic pattern and its sections tile; big-endian has no magic hit and an hdr_len of 0x18000000](../assets/diagrams/arch-btf-byte-order.svg)

The `token_index` shape is drawn in
[kallsyms](kallsyms.md): ![kallsyms_token_index as 256 increasing u16 offsets into kallsyms_token_table, with the checked bounds marked](../assets/diagrams/kallsyms-token-index-shape.svg)

**Worked example** (illustrative). One window holds the header in the figure. Little-endian:
1 magic hit, 1 self-consistent. Big-endian: 0 hits. The claim reads
`w0.btf.self_consistent.little=1`, `w0.btf.self_consistent.big=0`, LITTLE.

If the same window also held one `token_index` table valid little-endian and another valid big-endian, that rung
abstains, and the BTF claim stands alone. Its reason begins *"structures in these windows are
self-consistent under both byte orders once the counts are summed"*.

**Pinned by.** [`TestABtfHeaderIsSelfConsistentInExactlyOneByteOrder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L86),
[`TestTheTokenIndexProbeDeclinesWhereBothOrdersValidate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L253),
[`TestTheSeparationRuleIsTheSameForBothProbes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L715),
[`TestCombiningWindowsSumsRatherThanConcatenates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L741)
and [`TestTheTokenIndexOrientationRungIsWeakByMeasurement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L1299).

### Settling the verdict

**What is read.** The claims of the cheap tier, and later those of the escalation tier too.

**The check.** [`resolve_architecture`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L348)
takes the claims that name an architecture at the highest strength present.

- One architecture among them: it wins. Every other speaking claim that names another
  architecture, or pins another byte order or width, becomes a conflict
  ([`_contradicts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L288)).
  The cascade resolves each conflict to the winner and records it as
  *"X says A (DECISIVE), but Y says B (MODERATE)"*.
  The verdict's byte order and width are always the winner's architecture's.
- Two architectures at the same strength: the verdict declines with *"architecture is
  undecidable: …"* rather than pick by order
  ([`_tie_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L369)).
- No claim names one: the verdict declines
  ([`_no_winner_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L405)).
  It names an unmodelled port when a rung reported one, and otherwise lists every rung's own
  reason for silence.

[`needs_escalation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L464)
then decides the chart's *settled?*. It returns True, meaning *settled?* is no, when nothing
resolved, when any conflict exists, or when every rung naming the winner is WEAK.

**Why this rule.** No threshold is involved. Strength, not vote count, decides. A kernel that
states its own `uname -m` outranks a substring that occurs many times. An equal-strength tie
declines, because the order in which the code lists the rungs is not evidence.

**Illustration.** The [ladder figure](#claim-strength), right-hand side: the DECISIVE header
wins the verdict and the MODERATE banner is kept as a conflict.

**Worked example.** The ELF64 core with an i686 guest gives `elf_header` x86_64 (DECISIVE)
and `banner` x86_32 (MODERATE). The verdict is x86_64 with the conflict *"elf_header says x86_64
(DECISIVE), but banner says x86_32 (MODERATE)"*, so `needs_escalation` is true.

**Pinned by.** [`TestResolution`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L81),
[`TestPartialClaimsFilterRatherThanCompete`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L149),
[`TestTheAbiRanksByStrengthNotByListOrder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L200),
[`TestDeclineNamesWhatItCan`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L281),
[`TestEscalation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L361)
and [`TestADecisiveRungOutranksTheConfigButTheClashIsRecorded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L572).

### The escalation tier

**What is read.** The whole image, twice: every `IKCFG_ST` blob, up to
[`MAX_CONFIG_HITS`](../reference/thresholds.md#kernel-config-hits) (64), and every
`struct new_utsname` record the carve finds, up to
[`_MAX_SWEEP_HITS`](../reference/thresholds.md#utsname-sweep-hits).

**The check.** [`_escalation_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L166)
adds one `kernel_config` claim per distinct config reading and one `utsname` claim. The
cascade then resolves the verdict again over all claims.

- [`claim_from_kernel_config`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L193)
  is STRONG. It abstains when the blob's own header version disagrees with the banner's release,
  compared as a dotted-decimal prefix, so `6.19.11` matches `6.19.11-arch1-1`. Such a blob is a
  page-cached config for another build. The claim carries `CONFIG_X86_PAE`.
- [`claim_from_utsname`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/claims.py#L361)
  is DECISIVE. The carve votes over `(release, version, machine)` across the copies it finds,
  and a tied vote abstains. An `i686` token reads x86_32. A MIPS token states its width but no
  byte order.

**Why this value.** No new threshold decides here. These rungs read the whole image, so they run
only when the cheap verdict is unsettled. The cheap tier reads windows for the same reason: by
the code's own estimate, the `token_index` probe costs about 20 s per gigabyte. `.config` is STRONG and not
DECISIVE, because the rung derives the architecture from build options, and the page cache can
hold configs for other kernels.

**Illustration.** The [ladder figure](#claim-strength), middle column.

**Worked example.** Continuing the ELF64 core: if the carve reads `i686`, the verdict holds
x86_64 and x86_32, both at DECISIVE. It declines with *"architecture is undecidable: elf_header
says x86_64 (DECISIVE); utsname says x86_32 (DECISIVE)"*. This does not stop the run; the
next step decides.

**Pinned by.** [`TestTheEscalationTierRunsOnlyWhenTheCheapOneCannotSettleIt`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L569),
[`TestAConfigForAnotherKernelIsNotEvidenceAboutThisImage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L361)
and [`TestAUtsnameTokenIsDecisive`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_claims.py#L987).

### Binding the architecture

**What is read.** `--arch`, the best banner's own reading, and the verdict.

**The check.** [`_discovery_wave`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L59)
binds the first of these that names an architecture:

1. `--arch`, which the run resolves before it opens the dump. An unknown name aborts with *"Unknown
   architecture: … Supported: …"*
   ([`_resolve_explicit_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L270)).
   The cascade still runs, and the block records `explicit_arch` beside its own verdict.
2. The best banner's architecture, including the PAE instance for a `-pae` flavour
   ([`_adopt_best_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L449)).
3. The cascade's verdict, with its `CONFIG_X86_PAE` reading applied
   ([`_bind_cascade_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L489)).
4. Otherwise x86_64, with the warning *"Could not detect architecture; defaulting to x86_64.
   Specify --arch if this is wrong."*

The run publishes the bound architecture's capability gaps under `arch_caveats`. Later, on a dump
whose banners name two or more releases, the running kernel's
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note can select another release's banner.
The run then re-reads the architecture from that banner, but only if the replaced banner
supplied it, never over `--arch` or the cascade
([`_arch_for_adopted_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L172)).

**Why this order.** No threshold is involved. The cascade answers only where nothing above it
did. It never overrules a banner that already named the architecture, even when it resolves to
something else. That disagreement stays visible in `arch_verdict` and does not
change the run.

**Illustration.** The [ladder figure](#claim-strength), bottom right: x86_32 is bound from the
banner although the cheap-tier verdict says x86_64.

**Worked example** (illustrative). On an Android arm64 image whose banner names no
architecture but whose `.config` does, steps 1 and 2 are silent. The escalated verdict says
aarch64, and the run binds aarch64 with no warning. On a raw image with no banner, no `.config`
and no `utsname` record, every rung abstains. The run binds x86_64, and the warning tells the
operator to pass `--arch`.

**Pinned by.** [`TestTheCascadeBindsOnlyWhereNothingElseAnswered`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L663),
[`TestTheTierMovesNothingOperatorFacing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_arch_evidence.py#L329),
[`TestTheWaveBindsAndPublishes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_arch_caveat_publication.py#L257),
[`TestTheCascadeRungsPublishTooNow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_arch_caveat_publication.py#L402),
[`TestFinding5ArchFollowsTheAdoptedBanner`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_running_kernel_review.py#L176)
and [`TestTheVerdictPublishesThePaeGap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_evidence.py#L759).

## Related pages

- [Linux banner](banner.md): how the best banner is chosen.
- [BTF](btf.md) and [kallsyms](kallsyms.md): the structures the byte-order probes test.
- [Page tables](page-tables.md): the paging formats each architecture defines, and the PAE decline.
- [Address frames](address-frames.md): ELF cores, LiME and raw images.
- [Kernel regimes](regimes.md): which images have BTF or kallsyms to probe.
