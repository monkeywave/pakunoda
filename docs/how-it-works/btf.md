# BTF

Pakunoda can recover the kernel's type information directly from memory. It first locates the
BTF blob, checks its structure and parses the types.

The BPF Type Format (BTF) encodes C types in a compact form. A kernel built with
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)
contains descriptions of its structures, unions, enumerations and typedefs. A Volatility profile
generated from DWARF contains the same type information. Consequently, if Pakunoda can parse the
kernel's BTF, it can construct the type definitions of an [ISF](../reference/glossary.md#isf)
from the dump alone.

The figure shows how BTF records become entries in the ISF type sections.

![Four BTF type records, an INT, a STRUCT list_head with two members, a PTR and an ENUM, linked by type id, and the base_types, user_types and enums entries they become in the ISF, with bit offsets divided by eight into byte offsets](../assets/diagrams/btf-types-to-isf.svg)

## Where BTF lives

The linker places BTF in a separate read-only section,
[`.BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L639),
between `__start_BTF` and `__stop_BTF`. Since the kernel neither compresses nor relocates this
section at runtime, its bytes in physical memory match those written during the build.

On a running system, you can read the same bytes from `/sys/kernel/btf/vmlinux`. The function
[`btf_vmlinux_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/sysfs_btf.c#L31)
creates the file, and
[`bin_attr_btf_vmlinux`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/sysfs_btf.c#L24)
copies the contents from `__start_BTF`. At boot, the kernel parses this blob with
[`btf_parse_vmlinux`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L6198).
Pakunoda reads it from a raw memory image.

## The blob: header, types, strings

The header of a BTF blob describes the sections that follow it. For each section, it specifies
an offset and a length. The two main sections contain the type records and their names.

![BTF blob layout: header, type section and string section](../assets/diagrams/btf-blob.svg)

The kernel defines the header as
[`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11).

| Field | Size | Meaning |
|---|---|---|
| `magic` | u16 | [`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8), `0xEB9F`, stored in the kernel's byte order |
| `version` | u8 | [`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L9), currently 1 |
| `flags` | u8 | unused, 0 |
| [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15) | u32 | Size of the header in bytes. Section offsets start at its end. |
| [`type_off`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L18), `type_len` | u32, u32 | Offset of the type section from the end of the header and its length in bytes |
| [`str_off`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L20), `str_len` | u32, u32 | Offset of the string section from the end of the header and its length in bytes |

To locate a section, first read `hdr_len` as an unsigned value. Add the section offset to the
*end* of the header. Using the position of the magic as the origin would shift every section by
the header length.

The header can grow as new kernels append `(offset, length)` pairs. Pakunoda decodes as many
pairs as `hdr_len` permits (`decode_btf_sections` in
[`parsers/btf/header.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py)).
Linux 7.1 introduced a third pair for the kind-layout section
([`layout_off`](https://elixir.bootlin.com/linux/v7.1/source/include/uapi/linux/btf.h#L32)).
Pakunoda retains any additional pairs without interpreting them.

The string section contains a sequence of NUL-terminated names. In vmlinux BTF, the first byte
is NUL. A name offset of 0 therefore denotes an anonymous type. Each type record specifies its
name as an offset into this section.

## The type section is a graph of type ids

The type section consists of consecutive records of variable length. Each starts with
[`struct btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31),
which contains `name_off`, the `info` word and a union holding either `size` or `type`. A
record's position determines its ID. In vmlinux BTF, the first record has ID 1, the second has
ID 2 and so on. ID 0 denotes `void`.

Three fields share the `info` word.

- In v7.2, bits 24 to 30 encode the kind
  ([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v7.2/source/include/uapi/linux/btf.h#L70)).
  Version 6.12 uses bits 24 to 28
  ([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L55)).
- Bits 0 to 23 encode `vlen` in v7.2
  ([`BTF_INFO_VLEN`](https://elixir.bootlin.com/linux/v7.2/source/include/uapi/linux/btf.h#L71)).
  This value gives the number of trailing elements, e.g. structure members. Version 6.12 uses
  bits 0 to 15
  ([`BTF_INFO_VLEN`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L56)).
  Pakunoda reads the wider field.
- Bit 31 contains `kind_flag`
  ([`BTF_INFO_KFLAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L57)).

Many records refer to other types by ID. A pointer identifies its target, a typedef identifies
the type it aliases and a member identifies its own type. These references form the edges of a
directed graph.

A reference can point to a later record. Pointers also allow cycles, as in `struct list_head`,
which contains pointers to its own type. Pakunoda therefore reads all records before resolving
the references.

### Kinds

| Kind | Value | Trailing data | Use in Pakunoda |
|---|---|---|---|
| [`BTF_KIND_INT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L61) | 1 | one u32 for encoding, offset and bit count | ISF base type |
| [`BTF_KIND_PTR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L62) | 2 | none | `pointer` with a subtype |
| [`BTF_KIND_ARRAY`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L63) | 3 | [`struct btf_array`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L111) | `array` with subtype and count |
| [`BTF_KIND_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L64) | 4 | `vlen` x [`struct btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122) | ISF user type |
| [`BTF_KIND_UNION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L65) | 5 | `vlen` x `struct btf_member` | ISF user type |
| [`BTF_KIND_ENUM`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L66) | 6 | `vlen` x [`struct btf_enum`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L105) | ISF enum |
| [`BTF_KIND_FWD`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L67) | 7 | none | Size-zero tombstone if no definition exists |
| [`BTF_KIND_TYPEDEF`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L68) | 8 | none | Resolve the target. Retain the alias for a structure or union if its name is available. |
| [`BTF_KIND_VOLATILE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L69) | 9 | none | Follow the reference to the qualified type. |
| [`BTF_KIND_CONST`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L70) | 10 | none | Follow the reference to the qualified type. |
| [`BTF_KIND_RESTRICT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L71) | 11 | none | Follow the reference to the qualified type. |
| [`BTF_KIND_FUNC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L72) | 12 | none | Parse the record and omit it from the emitted types. |
| [`BTF_KIND_FUNC_PROTO`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L73) | 13 | `vlen` x [`struct btf_param`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L145) | `function` (target of function pointers) |
| [`BTF_KIND_VAR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L74) | 14 | [`struct btf_var`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L165) | Identify the type of a kernel global by name. |
| [`BTF_KIND_DATASEC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L75) | 15 | `vlen` x [`struct btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173) | Locate globals relative to the start of their section. |
| [`BTF_KIND_FLOAT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L76) | 16 | none | ISF base type |
| [`BTF_KIND_DECL_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L77) | 17 | one s32 component index | Parse the record and omit it from the output. |
| [`BTF_KIND_TYPE_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L78) | 18 | none | Follow the reference to the qualified type. |
| [`BTF_KIND_ENUM64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L79) | 19 | `vlen` x `struct btf_enum64` | ISF enum with a 64-bit base |

Pakunoda treats `TYPEDEF`, `VOLATILE`, `CONST`, `RESTRICT` and `TYPE_TAG` as qualifiers
(`QUALIFIER_KINDS` in
[`parsers/btf/kinds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py)).
The method `BTFTypeTable.resolve_type` follows the chain to the first type that is not a
qualifier. It records the IDs it has visited and limits the depth of the search. An invalid ID
or a cycle produces `void`.

Omitting `TYPE_TAG` would leave every tagged pointer with an unresolved reference. Kernels built
with clang can tag `__user` pointers and, since v6.2, `__rcu` pointers (see
[`__user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L57),
[`__rcu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L61) and
[`PAHOLE_HAS_BTF_TAG`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L395)).
In v6.1,
[`__rcu`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/compiler_types.h#L52) adds
no tag. The C qualifier `restrict` produces `RESTRICT` records, which the resolver also follows.

In an `INT` record, the low byte of the trailing u32 specifies the bit width
([`BTF_INT_BITS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L94),
mask `0xFF`). Higher bits contain the signed, char and bool flags
([`BTF_INT_ENCODING`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L92)).

### A kind Pakunoda has never seen

To locate the next record, a sequential parser must know the size of the current one. A single
incorrect length affects every subsequent record. Linux 7.1 introduced an optional kind-layout
section
([`btf_layout`](https://elixir.bootlin.com/linux/v7.1/source/include/uapi/linux/btf.h#L15)). For
each kind, it specifies the fixed number of bytes after the 12-byte record header and the number
of bytes per `vlen` element.

Pakunoda uses these sizes only for unknown kinds
([`parsers/btf/layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/layout.py)).
A malformed or deliberately modified blob therefore cannot override the size of a known kind
such as `struct`. If the blob describes an unknown kind, Pakunoda can skip the payload and
insert a `void` placeholder. Otherwise, parsing fails with `CorruptedDataError`.

### Member offsets and the kind_flag

Each `struct btf_member` contains `name_off`, `type` and `offset`. The `kind_flag` of the
enclosing structure determines how to interpret `offset`.

- With `kind_flag = 0`, the entire `offset` value gives the position of the member in bits.
- With `kind_flag = 1`, bits 24 to 31 specify the bitfield size
  ([`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138))
  and bits 0 to 23 specify the bit offset
  ([`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139)).
  A size of 0 identifies an ordinary member.

An incorrect interpretation can place bitfields at the wrong offsets without producing an error.
For a set flag, `_TypeWalk._decode_members` in
[`parsers/btf/parser.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py)
calculates `bit_size = offset >> 24` and `bit_offset = offset & 0x00FFFFFF`.

With `kind_flag = 0`, Pakunoda records no bitfield. It does not use the width and offset in an
`INT` record to reconstruct a member's bitfield. Such a member occupies the entire `INT` in the
resulting layout.

## Finding BTF in raw memory

A raw memory image contains no section table. The `BTFScanner` in
[`scanners/btf_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py)
therefore searches for the BTF magic and checks the structure at each matching offset.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A[magic 0xEB9F at a 4-byte boundary] --> B(header and size)
    B --> C(string section probe)
    C --> D(type walk)
    D --> E{all checks pass?}
    E -->|no| X[dropped]
    E -->|yes| F{parses?}
    F -->|no| X
    F -->|yes| G(rank the copies)
```

The [Details](#details) section describes each step in the diagram.

The [banner](../reference/glossary.md#banner-linux-banner), BTF and
[kallsyms](../reference/glossary.md#kallsyms) reside close together in read-only kernel data.
The scanner first examines regions within 4, 32 and 128 MiB of each banner. In a normal scan, it
extends the search to the entire dump only if these regions yield no readable
[kernel-sized](../reference/glossary.md#kernel-sized-btf) blob. The method
`ArchDefinition.btf_magic_bytes()` supplies the magic in the architecture's
[byte order](../reference/glossary.md#byte-order).

Pakunoda checks each candidate in the following order.

- **Header.** The unsigned `hdr_len` must lie between 24 and 280 bytes. Starting at payload
  offset 0, the non-empty sections must follow one another in offset order with at most 3 bytes
  of alignment padding.
- **Size.** The total size must be within the configured limits. Both the type and string
  sections must have a non-zero length. The scanner then checks that the version is 1.
- **Strings.** The string section must start with NUL. In the first 4 KiB, at least 90 % of the
  bytes must be printable ASCII or NUL. A different first byte can indicate
  [split (module) BTF](../reference/glossary.md#split-btf), which requires a separate base BTF.
  The scanner rejects these candidates.
- **Type walk.** Each record must have a non-zero kind with a known or computable size. The last
  record must end exactly at the section boundary (`find_type_section_defect` in
  [`parsers/btf/shape.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/shape.py)).

A valid string section increases the confidence score. The scanner also counts eleven
characteristic kernel type names in the sample, namely `task_struct`, `mm_struct`, `file`,
`inode`, `dentry`, `socket`, `module`, `net_device`, `sk_buff`, `super_block` and `cred`. It
identifies duplicate candidates solely by physical offset.

### Choosing between copies

A memory image can contain several valid BTF blobs. Two copies of the vmlinux `.BTF` section can
be identical. Freed pages can also retain BTF from an older kernel. If a single search stage
reaches two identical copies, both pass the same checks. The scanner retains both for the
pipeline to compare.

The code in
[`pipeline_stages/btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py)
attempts to parse each candidate. The function `select_btf` first favours the table with the
most named structures and unions. If the counts agree, it prefers the blob closest to a banner
of the *running* kernel.

To use the second criterion, Pakunoda needs the running kernel's
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note. At this stage, it looks for the note
only if the dump contains at least two releases and uses it only if the notes unambiguously
identify one of them.

Without a usable note, every distance is 0. For equal counts, the scanner's order then
determines the result. Higher confidence takes precedence. If the confidence scores also agree,
the first candidate encountered during the search wins.

A kernel-sized decoy can stop a normal scan before it reaches the actual BTF. If the scanner
found at least one kernel-sized candidate but none of that size parsed, the pipeline repeats the
scan beyond the original candidates. A release older than 4.18 in the banner prevents this
second scan. The limit accounts for the RHEL 8 backport of BTF to 4.18, although upstream
introduced `CONFIG_DEBUG_INFO_BTF` in 5.2.

If the search yields no candidates, Pakunoda tries the no-BTF steps. If all fail, the error
describes the available evidence. When the image contains other kernel artefacts, the message
suggests a build without `CONFIG_DEBUG_INFO_BTF=y`. If the scanner found nothing, the message
points to a possible problem with the capture.

## Details

The six steps below follow the diagram. Each explains the input, the criteria and the tests that
verify the behaviour. The constants link to their entries in
[Thresholds](../reference/thresholds.md).

The figure shows the first two search radii around an illustrative banner. Of the six matches
for the magic value, only some reach the parser. The figure indicates where each check stops a
candidate.

![The 4 MiB and 32 MiB search radii around the running banner with six BTF magic hits. Inside 4 MiB: random data dropped at the header, a struct btf header copy dropped at the type walk, split module BTF dropped at the string probe, and a small program BTF that is parsed but ranked last. Between 4 and 32 MiB: two identical vmlinux copies. The nearer one is selected when the running kernel's vmcoreinfo note was read, and the lower one when it was not](../assets/diagrams/btf-candidate-filter.svg)

### The magic match

**What is read.** The first field of
[`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11)
contains the two-byte value
[`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8)
(`0xEB9F`). The scanner uses the architecture's byte order
([`btf_magic_bytes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L961)).
For a little-endian image, it therefore searches for `9f eb`. If the architecture is unknown,
the initial search assumes little-endian byte order
([`_blind_sweep_setup`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L429)).

**The check.** The function
[`_collect_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L342)
examines matches at 4-byte-aligned physical offsets. All three search stages share a `seen` set.
If the full scan reaches an offset already checked near the banner, it skips that offset.

The search pattern **excludes the version and flags**. Most two-byte matches occur in ordinary
data. The scanner can interpret the version only after checking the header
([`_read_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L498)).

The byte-order probe uses a different pattern. It searches for all four bytes, e.g.
`9f eb 01 00` for little-endian magic, version 1 and flags 0
([`btf_magic_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L202)).
This filter reduces the number of candidates for which the probe must check header consistency
in the corresponding byte order.

**Why these values.** The kernel defines the magic as a `__u16` at the start of the header.
Pakunoda checks only 4-byte boundaries (`alignment=4`), so a blob at an unaligned offset escapes
detection. The code provides no derivation for this choice.

The entries in [Thresholds](../reference/thresholds.md#btf-banner-radius-1) describe the search
stages, radii and limits on matches. The scanner searches within 4, 32 and 128 MiB of each
banner before scanning the entire dump. Across 24 kernels, the largest measured distance from
`linux_banner` to `__start_BTF` was 9,159,304 bytes (8.7 MiB, `banner_to_btf` in
`docs/_tools/measurements.json`). The second radius therefore covers every kernel in this
sample.

**Worked example** (illustrative values). The banner starts at physical address `0x02a00000`.
The first window extends from `0x02600000` to `0x02e00000` and contains hits A to D. Only D
passes the checks below. Since D is smaller than the threshold for kernel-sized BTF, the scanner
widens the search.

The second window spans `0x00a00000` to `0x04a00000`. The scanner skips A to D because their
offsets are already in `seen`. It first reaches F at `0x00e00000` and then E at `0x03000000`.
Both are kernel-sized, so the search ends after the second window.

**Pinned by.** See
[`TestBannerRadiusFallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L154)
and
[`TestBlindScanCapPlacement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L416)
in `test_btf_scanner.py` and the byte-order tests in
[`test_btf_endianness.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_endianness.py).

### Header and size

**What is read.** The scanner starts with the 24-byte prefix of
[`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11).
The magic, `version` and `flags` precede the unsigned 32-bit field
[`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15). If
`hdr_len` exceeds 24, the scanner reads the entire declared header again. This permits a 32-byte
header, which Linux 7.1 introduced to include a third `(off, len)` pair for the kind-layout
section.

**The check.** The scanner applies all five checks in order. A candidate must pass each one.

1. The header length must satisfy `24 <= hdr_len <= 280`
   ([`_read_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L517)).
2. The remaining `hdr_len - 8` bytes must contain at least two complete 8-byte `(off, len)`
   pairs with no trailing bytes
   ([`_decode_section_pairs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L85)).
   A 28-byte header fails this check.
3. The scanner sorts the non-empty sections by offset and sets the cursor to payload offset 0.
   Each section must start at the cursor or up to 3 bytes after it. The scanner then advances
   the cursor to the end of that section
   ([`_tiled_payload_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L100),
   [`_is_alignment_gap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L118)).
   The blob's `total_size` equals `hdr_len` plus the final cursor position.
4. The size must satisfy `min_btf_size_bytes <= total_size <= max_btf_size_bytes`. The defaults
   are 1 KiB and 32 MiB. Both `type_len` and `str_len` must be non-zero
   ([`_checked_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L544)).
5. The scanner requires `version == 1`. For a higher version, it logs a warning before rejecting
   the candidate. Non-zero flags produce only a log entry
   ([`_header_fields_accepted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L553)).

**Why these values.** Some limits follow from the kernel format. Others restrict the number of
candidates that require further checks.

- **Header length (`hdr_len`).** In v6.12, `sizeof(struct btf_header)` gives the minimum of 24
  bytes. Pakunoda allows up to 280 bytes
  ([`BTF_HDR_MAX_SIZE`](../reference/thresholds.md#btf-header-max-size)) for the 32-byte header
  and future pairs. The kernel sets no corresponding upper bound. Its
  [`btf_parse_hdr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5447)
  accepts a larger
  [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5469) if the
  additional bytes are zero. The limit of 280 bytes is therefore a heuristic bound, not
  calibrated. A smaller value could exclude future extensions. A larger value would admit more
  random length fields and cause reads at unrelated offsets.
- **Section boundaries.** The kernel rejects gaps and overlaps in v6.12
  ([`btf_check_sec_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5394))
  and in v7.1 with the layout section
  ([`btf_check_sec_info`](https://elixir.bootlin.com/linux/v7.1/source/kernel/bpf/btf.c#L5607)).
  Pakunoda allows up to 3 padding bytes in case an encoder appends a section after the string
  section, whose size can be any number of bytes. In v7.1, libbpf avoids this problem by placing
  the layout between the type and string sections
  ([`btf_get_raw_data`](https://elixir.bootlin.com/linux/v7.1/source/tools/lib/bpf/btf.c#L1793)).
  The 3-byte allowance is a heuristic bound, not calibrated. A uniformly random 32-bit offset
  falls within the four permitted positions with a probability of approximately 2^-30.
- **Size range.** The default upper limit,
  [`max_btf_size_bytes`](../reference/thresholds.md#config-max-btf-size), is twice the kernel's
  [`BTF_MAX_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L192) of 16
  MiB. The kernel applies this limit to BTF loaded from user space (see
  [`BTF_MAX_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5725) in
  `btf_parse`). Its own `.BTF` section is exempt. The code gives no reason for the factor of
  two.

    We measured `.BTF` as `__stop_BTF - __start_BTF` for 24 kernels (`btf_section_size` in
    `docs/_tools/measurements.json`). Sizes ranged from 3,367,610 bytes (3.2 MiB, 5.10 x86_64)
    to 6,964,484 bytes (6.6 MiB, 6.8 arm64). The 32 MiB limit is approximately 4.8 times the
    largest measured size.

    The lower limit of 1 KiB
    ([`min_btf_size_bytes`](../reference/thresholds.md#config-min-btf-size)) is a heuristic
    bound, not calibrated. Even the smallest measured `.BTF` exceeds it by a large margin, so
    small program BTF can still reach the later checks. Raising this limit could exclude small
    blobs that a caller requested. Lowering it would admit more coincidental matches.

- **Version.** The kernel defines
  [`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L9) as
  1 and rejects all other values
  ([`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5493)).

The 256 KiB threshold
[`KERNEL_BTF_MIN_TOTAL_SIZE`](../reference/thresholds.md#kernel-btf-min-size)
**does not reject candidates**. Since eBPF programs typically have much smaller type tables,
Pakunoda uses this threshold to identify *kernel-sized* blobs that could contain vmlinux BTF.
Only a readable candidate of at least this size can stop a normal scan from widening
([`_may_stop_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L331)).
The smallest measured `.BTF` (3.2 MiB) is approximately 12.8 times this threshold.

![BTF blob layout: a 24-byte header whose offsets, counted from the end of the header, point at the type section and the string section](../assets/diagrams/btf-blob.svg)

**Worked example** (illustrative values). Hit E starts with the following 24 bytes in
little-endian order.

```text
9f eb 01 00  18 00 00 00  00 00 00 00  bc ae 33 00  bc ae 33 00  22 91 24 00
magic v  fl  hdr_len 24   type_off 0   type_len     str_off      str_len
```

A `hdr_len` of 24 allows two pairs. The type section spans `[0, 0x33aebc)` and the strings start
at `0x33aebc`, immediately after the types. Adding the lengths gives `total_size` = 24 +
3,387,068 + 2,396,450 = 5,783,542 bytes (5.5 MiB). This size lies within the permitted range of
1 KiB to 32 MiB and exceeds 256 KiB. E therefore qualifies as kernel-sized.

For hit A, `hdr_len` is `0x3c1a02ff`. Since this exceeds 280, the first check rejects A.

A v7.1 kernel built with pahole 1.31 or later also contains a layout section
([`layout`](https://elixir.bootlin.com/linux/v7.1/source/scripts/Makefile.btf#L21)) and uses a
32-byte header. For 20 kinds at 4 bytes each, the layout occupies 80 bytes. The library libbpf
places the types at `[0, 0x33aebc)`, the layout at `[0x33aebc, 0x33af0c)` and the strings at
`0x33af0c`. All three sections are contiguous.

**Pinned by.** The cases in
[`TestRejectedContainers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_header.py#L110)
cover overlapping sections, excessive padding and a 28-byte header. The tests in
[`TestModernContainerIsScanned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L606)
verify that a 32-byte header passes if the sections satisfy the same placement rules.

The cases in
[`test_r251_btf_scanner_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_btf_scanner_characterization.py)
check that the scanner rejects `hdr_len` values of 8, 28 and 999, inconsistent section
boundaries, a size below the minimum, a zero `type_len` and versions 0 and 2. They also verify
that non-zero `flags` produce a log entry without rejection. No test exercises the exact upper
limit of 280 or the exact size limits.

### The string section probe

**What is read.** Starting at `offset + hdr_len + str_off`, the scanner reads the first 4 KiB of
the string section or the entire section if it is shorter.

**The check.** The function
[`_string_section_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L611)
requires a NUL in the first byte
([line 628](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L628)).
At least 90 % of the sample must consist of printable ASCII (`0x20` to `0x7e`) or NUL bytes
([line 637](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L637)).
If the sample is unreadable, the scanner rejects the candidate.

The scanner then checks for eleven NUL-terminated names in `KERNEL_BTF_FINGERPRINTS`
([`_count_fingerprints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L663)).
These names are `task_struct`, `mm_struct`, `file`, `inode`, `dentry`, `socket`, `module`,
`net_device`, `sk_buff`, `super_block` and `cred`.

The number of distinct names affects confidence only. A valid header contributes 0.3 and a valid
string section adds 0.2. At each of the counts 1, 3, 5 and 8, the score increases by 0.1.
Although
[`_confidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L681)
limits the score to 0.99, these contributions add up to at most 0.9.

**Why these values.** In base BTF, the string section begins with the empty string. Offset 0
therefore denotes an anonymous name. If no
[`base_btf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5373) exists, the
kernel's
[`btf_parse_str_sec`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5350)
rejects a section whose first byte differs from NUL.

For a module,
[`btf_parse_module`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L6240)
parses *split BTF* relative to a base, usually the vmlinux BTF. The module's string offsets
continue those of the base. Without that base, the references cannot be resolved. Since the
header has no flag for split BTF, the scanner uses the first string byte to distinguish the two
cases.

The 90 % limit is
[a heuristic bound, not calibrated](../reference/thresholds.md#btf-string-printable-ratio). At a
higher value, the scanner could reject a candidate with a few damaged string bytes. A lower one
would admit more binary data that happens to begin with NUL. The code also gives no derivation
for the 4 KiB sample or the fingerprint thresholds.

An older check tests for a 28-byte header with a non-zero additional word
([`_is_marked_split`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L586)).
No producer writes such a header, and the check for complete pairs already excludes it. In
practice, the string probe rejects split BTF.

**The probe can accept BTF from an eBPF program.** The kernel loads it through `btf_parse` as a
complete base BTF with its own NUL-prefixed string section. Such a blob can pass all checks.
Size and rank help distinguish it later.

**Worked example** (illustrative values). The string sample for E starts with `00 69 6e 74 00`
(`"\0int\0"`). Of 4,096 bytes, 4,051 (98.9 %) are printable or NUL. Ten of the eleven names
occur, giving a confidence of 0.9. The sample for C starts with `61 6c 6c 6f 63 00`
(`"alloc\0"`). The missing initial NUL causes the scanner to reject C as split BTF.

**Pinned by.** See
[`test_split_module_btf_is_rejected_by_the_string_probe`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L676)
in `test_btf_scanner.py` and the `string_not_nul`, `string_not_printable` and fingerprint cases
in
[`test_r251_btf_scanner_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_btf_scanner_characterization.py).
The parser has its own check, covered by
[`TestSplitBTF`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_layout.py#L364)
in `test_btf_layout.py`. No test exercises the exact 90 % threshold.

### The type walk

**What is read.** The scanner attempts to read all `total_size` bytes of the blob. Within this
buffer, the type section starts at `hdr_len + type_off` and occupies `type_len` bytes.

**The check.** The function
[`find_type_section_defect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/shape.py#L63)
walks the section one record at a time. Each record starts with a 12-byte
[`btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31) header.
The expression `(info >> 24) & 0x7f` gives the kind, and `info & 0xffffff` gives `vlen`.

The payload size equals a fixed length plus `vlen` times the size of one element. For a known
kind, the parser obtains both values from `TRAILING_FIXED` and `TRAILING_PER_VLEN` in
[`kinds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py#L46).
For an unknown kind, it consults the layout section of the blob.

The walk stops at the first kind 0, a kind of unknown size or a payload that extends beyond the
section. A partial record at the end also fails the check. A successful walk therefore ends
exactly at the section boundary. The walker leaves name offsets unchecked because split BTF can
refer to strings in the base blob.

A rejection appears at log level INFO for a kernel-sized blob and DEBUG for a smaller one
([`_type_walk_rejects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L705)).
If the scanner cannot read the complete blob, it retains the candidate without data. Such a
candidate cannot stop the search.

**Why this check.** The kernel also walks the records sequentially
([`btf_check_all_metas`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5192)).
It rejects kind 0
([`BTF_KIND_UNKN`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5171)) and
records that extend beyond the end of the section
([`meta_left`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5157)).

The walk excludes a specific false positive. Each live
[`struct btf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L252) contains a
copy of the header in
[`btf.hdr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L259). Its magic,
`hdr_len` and section offsets are valid, so the header can pass the initial checks. If its
declared size reaches the kernel threshold, the scanner could stop before locating the actual
`.BTF` section. The bytes after the copied header reveal the difference.

Through v6.19, with `type_off` equal to 0, the scanner interprets
[`nr_types`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L260),
[`types_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L261) and
[`data_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L262) as the first
type record. The field `types_size` occupies the position of `info`. It counts type slots and
cannot exceed
[`BTF_MAX_TYPE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L25)
(`0x000fffff`, see
[`BTF_MAX_TYPE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L1598) in
`btf_add_type`). Its high byte is therefore 0, which gives kind 0.

As of v7.0,
[`named_start_id`](https://elixir.bootlin.com/linux/v7.0/source/kernel/bpf/btf.c#L263) lies
between `nr_types` and `types_size`. This type ID now occupies the position of `info`. Its high
byte is also 0, so the same check rejects the copy.

**Worked example** (illustrative values). In hit E, the first record is an `INT` (12 + 4 bytes).
A `PTR` (12 bytes) and a `STRUCT` with `vlen` 2 (12 + 2 × 12 = 36 bytes) follow. The reader
advances to offsets 16, 28 and 64 and eventually reaches `0x33aebc` exactly.

In hit B, the first `info` word is `0x00020000`, the `types_size` of the enclosing structure.
Since `0x00020000 >> 24` equals 0, the walk stops with *"type_id 1 at type-section offset 0x0:
kind 0 (BTF_KIND_UNKN) is never a type record"*.

**Pinned by.** In `test_btf_shape.py`,
[`TestDefectsAreReported`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_shape.py#L154)
covers kind 0, kind 127 without a layout section, a truncated payload, trailing bytes and the
copied header in `struct btf`. The class
[`TestTypeSectionWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L727)
in `test_btf_scanner.py` also verifies that such a copy near the banner cannot conceal the
actual BTF.

### Parsing every candidate {#parsing-the-chosen-blob}

**What is read.** For each readable candidate that passes the scanner, the parser reads the
string section and all type records in order. This step precedes the final ranking because the
ranking depends on the number of parsed types
([`_parse_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L66)).

**The check.** The method
[`BTFParser.parse`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L274)
verifies the magic and version again and decodes the section boundaries as described above. It
requires a leading NUL in the string section
([`_require_base_string_section`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L413))
and walks the type records
([`_TypeWalk.run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L469)).

The parser reads the kind from bits 24 to 30 of `info`, `vlen` from bits 0 to 23 and `kind_flag`
from bit 31. It assigns consecutive IDs starting at 1 and reserves ID 0 for `void`. The kind
determines how to interpret the remaining bytes.

- **`INT`.** The trailing word specifies the bit width (`& 0xff`), bit offset (`>> 16 & 0xff`)
  and encoding flags (`>> 24 & 0x0f`) as shown in
  [`_decode_int`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L578).
- **`STRUCT` and `UNION`.** The value of `size_or_type` gives the size in bytes. Each of the
  `vlen` records of type
  [`btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122)
  contains three words for the name offset, type ID and
  [`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L131). If
  `kind_flag` is 0, the last word gives the bit offset. If the flag is 1, `offset >> 24 & 0xff`
  gives the bitfield size and `offset & 0x00ffffff` the bit offset
  ([line 619](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L619)).
  The parser assigns `unnamed_field_<n>` to an unnamed member and marks it as anonymous.
- **Qualifiers.** For `TYPEDEF`, `VOLATILE`, `CONST`, `RESTRICT` and `TYPE_TAG`, Pakunoda stores
  the target ID
  ([`QUALIFIER_KINDS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py#L34)).
  The method
  [`resolve_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L228)
  follows these references to the first type that is not a qualifier. It returns `void` for an
  invalid ID, a previously visited ID or a chain longer than
  [`MAX_RESOLVE_DEPTH`](../reference/thresholds.md#btf-max-resolve-depth) (32 steps).

After the walk,
[`_check_integrity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L367)
applies three additional checks if the table contains at least 50 types **or** the type section
occupies at least 1 KiB. The walk must have consumed the entire section, all name offsets in the
type records must lie within the string section and at least 3 types must have names. A failed
check raises `CorruptedDataError` and excludes the candidate from the parsed tables. The
corresponding constants are
[`_INTEGRITY_MIN_TYPES`](../reference/thresholds.md#btf-integrity-min-types),
[`_INTEGRITY_MIN_TYPE_BYTES`](../reference/thresholds.md#btf-integrity-min-type-bytes) and
[`_INTEGRITY_MIN_NAMED`](../reference/thresholds.md#btf-integrity-min-named).

**Why these values.** The kernel calculates
[`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138)
as `val >> 24` and
[`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139)
as `val & 0xffffff`. For the width of an INT,
[`BTF_INT_BITS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L94)
applies the mask `0xff`. The kernel's
[`btf_type_is_modifier`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L472)
identifies the same set of qualifiers. Determining their sizes requires following the references
to their targets.

Version 6.12 uses bits 24 to 28 for
[`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L55)
and bits 0 to 15 for `vlen`. Version 7.2 widened both fields. Pakunoda uses the wider masks
because they also decode the older records correctly.

The depth limit of 32 is a heuristic bound, not calibrated. A lower value can truncate a valid
chain of typedefs. A higher value increases the cost of following a long chain in corrupt data.
In either case, the first repeated ID terminates a cycle.

![The task_struct record in .BTF, the cred member's offset word split by kind_flag into bitfield size and bit offset, divided by eight into a byte offset, the member's type id resolved through CONST to STRUCT cred, and the read at init_task plus that offset](../assets/diagrams/btf-member-resolution.svg)

**Worked example** (illustrative values). A structure with `kind_flag` set to 1 has a member
whose offset word is `0x03000005`. The size is `0x03000005 >> 24 = 3` and the offset is
`0x03000005 & 0xffffff = 5`. The member thus occupies 3 bits starting at bit 5.

For `task_struct.cred`, the word `0x00003ec0` gives a bitfield size of 0. This ordinary member
starts at byte offset `0x3ec0 / 8 = 0x7d8`. Assume its type ID identifies a `PTR` to a `CONST`
of `STRUCT cred`. When applied to the target of the `PTR`, `resolve_type` skips `CONST` and
returns the structure.

**Pinned by.** The relevant tests in
[`test_btf_parser.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py)
include
[`test_parse_bitfield_kflag1`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L113),
[`TestQualifierChainResolution`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L540)
(`RESTRICT` → `INT`, `TYPE_TAG` → `CONST` → `INT` and `VOLATILE` → `STRUCT`),
[`test_resolve_cycle_detection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L184),
[`TestBTFParserCorruptionDetection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L230)
and
[`TestTypeSectionExactConsumption`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L322).
The test
[`test_resolve_type_depth_limit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L521)
ends its chain at `void` and would therefore also pass without the depth limit. No test
establishes the exact limit.

### Ranking the copies

**What is read.** Pakunoda collects the parsed candidates and the physical offsets of all
banners for the running release. The vmcoreinfo note identifies this release
([`running_release_banner_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L241)).
At this stage, Pakunoda looks for the note only if the dump contains at least two releases.
Without a usable note, the list of banner offsets is empty.

**The check.** The function
[`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48)
sorts the candidates by `(-named, distance)`
([line 56](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L56)).
Here, `named` counts the named structures and unions in the parsed table. For `distance`,
Pakunoda takes the absolute distance to the nearest banner of the running release, or 0 if no
such banner is available.

The sort is stable. If both keys agree, the parse order determines the result. It follows the
scanner's order of decreasing confidence and, for equal confidence, the order in which the
scanner encountered the candidates.

The function
[`select_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L205)
takes the first candidate and issues a warning if it has no named structures or unions. Since
the scanner removes duplicates only at identical physical offsets, two byte-for-byte identical
copies at different addresses both enter the parser and the ranking.

A kernel-sized candidate can cause the first scan to stop prematurely. If the scanner found such
candidates but none of them parsed
([`_btf_parse_needs_rescan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L120)),
the pipeline repeats the scan with all stages enabled. It excludes the offsets of the candidates
returned by the first scan
([`_rescan_btf_after_parse_failure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L306)).
A banner identifying a release older than 4.18 prevents this second scan.

**Why this order.** A vmlinux BTF typically describes thousands of named structures, whereas a
program BTF contains only a few. The first key distinguishes these cases independently of size.

Distance matters only when the counts agree. For two identical copies, the choice has no effect
on the type table. Two different kernels, e.g. the running kernel and one prepared for the next
boot, can also have the same count. In this case, proximity to a banner of the *running* release
can distinguish them.

The minimum release of 4.18 accounts for a backport. The option
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377) first
appeared upstream in 5.2
([`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)), but
RHEL 8 included it in its 4.18 kernels
([`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L63)).
Our corpus contains such a kernel, `4.18.0-553.16.1.el8_10`. Its `.BTF` section occupies 4.1 MiB
(`btf_section_size` in `docs/_tools/measurements.json`).

**Worked example** (illustrative values). D contains 2 named structures. E and F each contain
4,120, placing D last. Since E and F have equal confidence and the second search window reached
the lower address of F first, Pakunoda parsed F before E.

Suppose the note identifies the running release and the only banner of that release lies at
`0x02a00000`. E is 6 MiB away and F is 28 MiB away. Pakunoda selects E. Without the note, both
distances are 0 and the stable sort keeps F first. The resulting type table is identical because
E and F contain the same bytes.

**Pinned by.** The cases in
[`TestRankBtfCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_running_kernel.py#L75)
verify that a higher count takes precedence over distance, that the running kernel's banner
resolves equal counts and that, without an anchor, the comparison uses only the count. For the
second scan,
[`TestRescanOptions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L831)
checks the scanner options and
[`TestRescanGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_rescan.py#L204)
covers the decision to repeat the search. The minimum release of 4.18 is covered by
[`TestVersionGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_rescan.py#L110).

## From BTF types to ISF user types

The parser represents the type graph as a `BTFTypeTable`. It stores records by ID, indexes their
names and records variable offsets from DATASEC. The `ISFGenerator` in
[`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py)
converts this table to ISF. It emits base types, user types, enumerations and symbols in that
order.

- **Base types use the architecture's byte order.** Pakunoda first emits the base types required
  by Volatility. It then adds each named BTF `INT` or `FLOAT` whose name is still available. The
  architecture determines `endian` for all base types. The required set includes a signed `long`
  of pointer width. BTF enumerations use other base types. An `ENUM` uses `int` or
  `unsigned int` and an `ENUM64` uses `long long int` or `long long unsigned int`
  ([`_enum_base_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L399)).
- **A complete definition takes precedence over a forward declaration.** For structures of the
  same name, Pakunoda selects the one with more fields. If the counts agree, it prefers the
  larger structure. An exact tie preserves the first definition.
- **Forward declarations become tombstones.** If the table contains no definition for a named
  `FWD`, Pakunoda emits a structure of size 0 or a union if `kind_flag` indicates one. This
  placeholder lets Volatility resolve pointers to the type.
- **Anonymous members remain accessible.** For an unnamed structure, union or enumeration,
  Pakunoda derives `unnamed_<hash>` from the kind, size and members. The hash includes each
  member's type ID. The name is therefore stable within one BTF blob but can vary across builds.
  An unnamed member receives the name `unnamed_field_<n>` and the attribute `"anonymous": true`.
  Without this entry, Volatility could not access the fields nested in an anonymous structure or
  union.
- **Bitfields retain their position.** If a member has a bitfield size and its type resolves to
  a base type or an enumeration, Pakunoda emits an ISF `bitfield`. It stores `bit_length` and
  `bit_position = bit_offset % 8` at the byte offset `bit_offset // 8`. For other types, it
  emits an ordinary field at the same byte offset.
- **Typedefs can preserve aliases.** For a structure or union, Pakunoda retains the typedef
  unless a structure, union, `FWD` or earlier typedef already uses the name. The alias is a
  second entry in `user_types` with a copy of the aggregate definition. A member declared with
  that typedef refers to the alias. Other typedefs resolve to their target. In particular, a
  typedef of an enumeration adds no alias to `enums`. The BTF records determine the result.
  Before 6.3, `kernel_cap_t` produces `kernel_cap_struct` and `kernel_cap_t`. From 6.3 onwards,
  it produces `unnamed_<hash>` and `kernel_cap_t`
  ([Typedef copies](isf-output.md#typedef-copies)). These rules preserve the original layout
  ([Types are not normalised](isf-output.md#types-are-not-normalised)).
- **Global variables retain type information.** Pakunoda first looks up each symbol in the
  Volatility contract. If it finds no type there, it uses a BTF `VAR` of the same name, provided
  that all referenced types appear in the ISF. Remaining symbols, including functions without a
  type, receive `void`.

Most symbol addresses come from [kallsyms](kallsyms.md). BTF identifies global variables by
name, but a `DATASEC` record gives only the offset of each variable within its section. Two
recovery steps use these offsets to supply missing names.

The function
[`_merge_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L490)
adds [per-CPU variables](../reference/glossary.md#per-cpu-variable) from `.data..percpu`,
including `runqueues`. The function
[`_merge_datasec_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L361)
locates the globals in whole-image DATASECs, which pahole generates only with the non-default
`global_var` feature. See [ISF output](isf-output.md) for the rest of the profile and
[Regimes](regimes.md) for kernels without BTF.
