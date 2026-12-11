# BTF

How Pakunoda locates and parses the kernel's embedded BTF type information.

BTF (BPF Type Format) is a compact encoding of C types. A kernel built with
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)
carries a full description of its own structs, unions, enums and typedefs. That is
the same information a DWARF-derived Volatility profile contains. When BTF is present,
Pakunoda can therefore build the type half of an [ISF](../reference/glossary.md#isf) from the
dump alone.

## Where BTF lives

The linker places the blob in a section of its own,
[`.BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L639),
bounded by `__start_BTF` and `__stop_BTF`. The section is read-only data inside the
kernel image. It is never compressed or relocated at run time, so the bytes in
physical memory are the bytes the build wrote.

On a live system the kernel exposes the same bytes as `/sys/kernel/btf/vmlinux`.
[`btf_vmlinux_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/sysfs_btf.c#L31)
creates that file, and
[`bin_attr_btf_vmlinux`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/sysfs_btf.c#L24)
simply copies from `__start_BTF`. The kernel's own reader,
[`btf_parse_vmlinux`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L6198),
parses the same blob at boot. Pakunoda does what that function does, but from a raw
memory image.

## The blob: header, types, strings

A BTF blob has three parts. A fixed header comes first. A type section and a string
section follow. The header records where each section starts and how long it is.

![BTF blob layout: header, type section and string section](../assets/diagrams/btf-blob.svg)

The header is
[`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11):

| Field | Size | Meaning |
|---|---|---|
| `magic` | u16 | [`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8), `0xEB9F`, stored in the kernel's byte order |
| `version` | u8 | [`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L9), currently 1 |
| `flags` | u8 | unused, 0 |
| [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15) | u32 | size of the header itself; sections start after it |
| [`type_off`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L18), `type_len` | u32, u32 | type section, relative to the end of the header |
| [`str_off`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L20), `str_len` | u32, u32 | string section, relative to the end of the header |

Two details matter for a scanner. First, `hdr_len` is unsigned and every offset is
relative to the *end* of the header, not to the magic. Second, the header can grow:
newer kernels append further `(offset, length)` pairs. Pakunoda reads `hdr_len`
first and decodes as many pairs as the header holds
(`decode_btf_sections` in
[`parsers/btf/header.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py)).
A third pair is the kind-layout section that Linux 7.1 added
([`layout_off`](https://elixir.bootlin.com/linux/v7.1/source/include/uapi/linux/btf.h#L32)); extra
pairs beyond that are kept but not interpreted.

The string section is a run of NUL-terminated names. In vmlinux BTF its first byte is NUL,
so name offset 0 means "anonymous". Every record in the type section names itself
by an offset into this section.

## The type section is a graph of type ids

The type section is a flat array of variable-length records. Each starts with
[`struct btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31):
a `name_off`, an `info` word and a `size`-or-`type` union. Records have no explicit
id. In vmlinux BTF the first record is type id 1, the next is id 2, and so on; id 0 is `void`.

The `info` word packs three things:

- bits 24 to 30: the kind, as v7.2 defines it
  ([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v7.2/source/include/uapi/linux/btf.h#L70));
  v6.12 uses bits 24 to 28
  ([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L55));
- bits 0 to 23: `vlen`, the number of trailing elements such as struct members, as v7.2
  defines it ([`BTF_INFO_VLEN`](https://elixir.bootlin.com/linux/v7.2/source/include/uapi/linux/btf.h#L71));
  v6.12 uses bits 0 to 15
  ([`BTF_INFO_VLEN`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L56));
  Pakunoda reads the wider field;
- bit 31: `kind_flag`
  ([`BTF_INFO_KFLAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L57)).

Many kinds refer to another type by id: a pointer names its target, a typedef names
what it aliases, a member names its type. So the type section is a directed graph
whose edges are type ids. Edges can point forward, to a record not yet read, and the
graph can contain cycles through pointers (`struct list_head` points at itself).
Pakunoda therefore reads every record first and resolves references afterwards.

### Kinds

| Kind | Value | Trailing data | What Pakunoda does with it |
|---|---|---|---|
| [`BTF_KIND_INT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L61) | 1 | one u32: encoding, offset, bits | ISF base type |
| [`BTF_KIND_PTR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L62) | 2 | none | `pointer` with a subtype |
| [`BTF_KIND_ARRAY`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L63) | 3 | [`struct btf_array`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L111) | `array` with subtype and count |
| [`BTF_KIND_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L64) | 4 | `vlen` x [`struct btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122) | ISF user type |
| [`BTF_KIND_UNION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L65) | 5 | `vlen` x `struct btf_member` | ISF user type |
| [`BTF_KIND_ENUM`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L66) | 6 | `vlen` x [`struct btf_enum`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L105) | ISF enum |
| [`BTF_KIND_FWD`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L67) | 7 | none | size-0 tombstone if never defined |
| [`BTF_KIND_TYPEDEF`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L68) | 8 | none | resolved through, except that a typedef of a struct or union keeps its name |
| [`BTF_KIND_VOLATILE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L69) | 9 | none | qualifier: resolved through |
| [`BTF_KIND_CONST`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L70) | 10 | none | qualifier: resolved through |
| [`BTF_KIND_RESTRICT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L71) | 11 | none | qualifier: resolved through |
| [`BTF_KIND_FUNC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L72) | 12 | none | parsed, not emitted as a type |
| [`BTF_KIND_FUNC_PROTO`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L73) | 13 | `vlen` x [`struct btf_param`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L145) | `function` (target of function pointers) |
| [`BTF_KIND_VAR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L74) | 14 | [`struct btf_var`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L165) | types a kernel global by name |
| [`BTF_KIND_DATASEC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L75) | 15 | `vlen` x [`struct btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173) | section-relative offsets of globals |
| [`BTF_KIND_FLOAT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L76) | 16 | none | ISF base type |
| [`BTF_KIND_DECL_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L77) | 17 | one s32 component index | parsed, not emitted |
| [`BTF_KIND_TYPE_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L78) | 18 | none | qualifier: resolved through |
| [`BTF_KIND_ENUM64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L79) | 19 | `vlen` x `struct btf_enum64` | ISF enum with a 64-bit base |

The qualifier chain is `TYPEDEF`, `VOLATILE`, `CONST`, `RESTRICT` and `TYPE_TAG`
(`QUALIFIER_KINDS` in
[`parsers/btf/kinds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py)).
`BTFTypeTable.resolve_type` follows it to the first non-qualifier, with a visited
set and a depth limit, and returns `void` on a cycle or a bad id. Leaving `TYPE_TAG` out
of that chain turns every tagged pointer into a dangling reference. A kernel built with
clang tags `__user` pointers, and from v6.2 also `__rcu` pointers
([`__user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L57),
[`__rcu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L61),
[`PAHOLE_HAS_BTF_TAG`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L395); in v6.1
[`__rcu`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/compiler_types.h#L52) adds no tag). `RESTRICT`
records come from the C `restrict` qualifier. Both kinds are in the chain.

For an `INT`, the trailing u32 holds the bit width in its low byte
([`BTF_INT_BITS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L94),
mask `0xFF`). It holds the signed, char and bool flags in higher bits
([`BTF_INT_ENCODING`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L92)).

### A kind Pakunoda has never seen

A linear walk must know how many bytes follow each record, or every later record
is misread. Linux 7.1 added an optional kind-layout section that records, per
kind, the fixed bytes after the 12-byte header and the bytes per `vlen` element
([`btf_layout`](https://elixir.bootlin.com/linux/v7.1/source/include/uapi/linux/btf.h#L15)).
Pakunoda consults that table only for kinds it does not know
([`parsers/btf/layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/layout.py)),
so a hostile blob cannot make it mis-measure a `struct`. An unknown kind that the
blob does describe becomes a `void` placeholder. One it does not describe is refused
with `CorruptedDataError`.

### Member offsets and the kind_flag

A `struct btf_member` holds `name_off`, `type` and `offset`. What `offset` means
depends on the parent struct's `kind_flag`:

- `kind_flag = 0`: `offset` is the member's bit offset, nothing else.
- `kind_flag = 1`: `offset` packs two values.
  Bits 24 to 31 are the bitfield size
  ([`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138)),
  and bits 0 to 23 are the bit offset
  ([`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139)).
  A bitfield size of 0 means "not a bitfield".

Getting this backwards is silent: every offset still looks like a number, but each
bitfield lands in the wrong place. Pakunoda decodes it in `_TypeWalk._decode_members`
([`parsers/btf/parser.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py))
as `bit_size = offset >> 24` and `bit_offset = offset & 0x00FFFFFF`. In a `kind_flag = 0`
struct it records no bitfield. It never reads the bit width and offset stored in an `INT`, so
such a bitfield becomes a plain field of the whole `INT`.

## Finding BTF in raw memory

A raw dump has no section table, so `BTFScanner`
([`scanners/btf_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py))
searches for the magic and then proves each hit is a real blob.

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

Each step is explained in [Details](#details) below.

The search runs in widening stages. It first looks near the
[banner](../reference/glossary.md#banner-linux-banner), at radii of 4,
32 and 128 MiB. It looks there first because the banner, BTF and
[kallsyms](../reference/glossary.md#kallsyms) all sit in the
kernel's read-only data. Only if that finds no readable
[kernel-sized](../reference/glossary.md#kernel-sized-btf) blob does it sweep the whole dump. The magic
is packed in the architecture's [byte order](../reference/glossary.md#byte-order)
(`ArchDefinition.btf_magic_bytes()`).

Each hit is validated in order:

- **Header.** `hdr_len` is read unsigned and must lie between 24 and 280 bytes. The
  non-empty sections, sorted by offset, must tile the payload from 0, with gaps of at
  most 3 alignment bytes. The version must equal 1.
- **Size.** The total size must lie within the configured minimum and maximum, and
  both the type and string sections must be non-empty.
- **Strings.** The first 4 KiB of the string section must start with NUL and be at
  least 90 % printable ASCII or NUL. A string section that does not start with NUL
  belongs to [split (module) BTF](../reference/glossary.md#split-btf), which only makes
  sense on top of its base BTF. The scanner rejects split BTF.
- **Type walk.** Every record must have a non-zero kind that can be sized. The walk must
  also land exactly on the end of the type section (`find_type_section_defect` in
  [`parsers/btf/shape.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/shape.py)).

A candidate's confidence rises with a valid string section and with how many
kernel fingerprint names it contains. The fingerprint names are `task_struct`, `mm_struct`,
`file`, `inode`, `dentry`, `socket`, `module`, `net_device`, `sk_buff`, `super_block` and
`cred`.
Candidates are deduplicated by physical offset only.

### Choosing between copies

A dump often holds more than one valid blob. The vmlinux `.BTF` can appear twice,
byte for byte, and stale copies of an older kernel's BTF can survive in freed
pages. Both copies of a duplicate pass every check. If one search stage reaches both, the
scanner keeps both and the pipeline decides.

[`pipeline_stages/btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py)
parses every candidate, and `select_btf` ranks the parsed ones by two keys. The first key
prefers the most named structs and unions. The second prefers the one nearest a copy of the
*running* kernel's banner.

The second key needs the running kernel's [vmcoreinfo](../reference/glossary.md#vmcoreinfo)
note. At this point Pakunoda reads that note only on a dump with two or more kernel releases.
It uses a note only when the notes it finds name exactly one of them. The ranking then orders two
copies with equal counts by distance, and the copy nearest the running kernel's banner wins.
Without the note every distance is 0. The scanner's order then decides: higher confidence first and, on equal
confidence, the hit that the search reached first.

The search stops widening at the first kernel-sized candidate, so a decoy can end it early. If
a kernel-sized candidate was found but no kernel-sized candidate parsed, the pipeline re-scans
past it. It does not re-scan when the banner names a release older than 4.18, because no such
kernel can carry BTF. RHEL 8 backported BTF to its 4.18 kernels, which is why the gate is not
at 5.2.

When no candidate is found, the no-BTF legs run. If none of them completes, the run's error
says what the run located. When it located other kernel artefacts, the error suggests a kernel
built without `CONFIG_DEBUG_INFO_BTF=y`. When it located nothing, the error points at the
capture.

## Details

The six steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. Constants link to their rows in
[Thresholds](../reference/thresholds.md). The figure shows the first two search radii around one
illustrative banner and the six magic hits in them. It also shows the step at which each hit stops.

![The 4 MiB and 32 MiB search radii around the running banner with six BTF magic hits. Inside 4 MiB: random data dropped at the header, a struct btf header copy dropped at the type walk, split module BTF dropped at the string probe, and a small program BTF that is parsed but ranked last. Between 4 and 32 MiB: two identical vmlinux copies. The nearer one is selected when the running kernel's vmcoreinfo note was read, and the lower one when it was not](../assets/diagrams/btf-candidate-filter.svg)

### The magic match

**What is read.** Two bytes:
[`BTF_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L8), `0xEB9F`, the
first field of [`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11).
The scanner packs it in the architecture's byte order
([`btf_magic_bytes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L961)), so on a
little-endian image it searches for `9f eb`. With no architecture it assumes little-endian
([`_blind_sweep_setup`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L429)).

**The check.** [`_collect_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L342)
takes every match at a 4-byte-aligned physical offset and validates each offset once. A shared
`seen` set of offsets carries across the three search stages. The scanner therefore does not
validate a hit found near the banner again in the full sweep.

The version and flags bytes are **not** part of the sweep
pattern. With a two-byte magic most hits are ordinary data, and the version byte means nothing
until the header has passed ([`_read_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L498)).
The four-byte pattern `9f eb 01 00` (magic, version 1, flags 0) is used elsewhere, in the byte-order
probe ([`btf_magic_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L202)).
That probe counts self-consistent headers under each order and needs the cheaper filter.

**Why these values.** The magic is the kernel's: the header starts with a `__u16` magic. The
4-byte step is the scanner's own choice (`alignment=4`); the code gives no derivation for it.
The scanner misses a blob that starts off that step.

The search stages, the radii and the match
caps are rows in [Thresholds](../reference/thresholds.md#btf-banner-radius-1): 4, 32 and 128 MiB
around each banner, then the whole dump. The largest distance from `linux_banner` to
`__start_BTF` in the ground-truth corpus is 8.7 MiB (9,159,304 bytes, across 24 kernels;
`banner_to_btf` in `docs/_tools/measurements.json`). The second radius therefore already covers
every measured kernel.

**Worked example** (illustrative values). The banner sits at physical `0x02a00000`. Radius 1 spans
`0x02600000` to `0x02e00000` and holds hits A to D in the figure. Only D survives the checks
below, and D is not kernel-sized, so the search widens.

Radius 2, from `0x00a00000` to
`0x04a00000`, skips A to D, which are already in `seen`. It reaches F at `0x00e00000` first, then
E at `0x03000000`. E and F are kernel-sized, so the search stops after radius 2.

**Pinned by.** [`TestBannerRadiusFallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L154)
and [`TestBlindScanCapPlacement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L416)
in `test_btf_scanner.py`, and the byte-order cases in
[`test_btf_endianness.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_endianness.py).

### Header and size

**What is read.** The 24-byte prefix of
[`struct btf_header`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L11):
magic, `version`, `flags`, then [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L15)
as an unsigned 32-bit value. If `hdr_len` is larger than 24, the scanner reads the whole declared
header again. It does so because from Linux 7.1 the header is 32 bytes and the third `(off, len)`
pair locates the kind-layout section.

**The check.** A candidate passes only if every one of these holds, in this order:

1. `24 <= hdr_len <= 280`
   ([`_read_btf_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L517)).
2. `hdr_len - 8` is a whole number of 8-byte `(off, len)` pairs, and there are at least two
   ([`_decode_section_pairs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L85)).
   A 28-byte header fails here.
3. The non-empty sections, sorted by offset, tile the payload from offset 0. Each one starts 0 to
   3 bytes after the previous one ends
   ([`_tiled_payload_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L100),
   [`_is_alignment_gap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/header.py#L118)).
   The blob's `total_size` is `hdr_len` plus the end of the last section.
4. `min_btf_size_bytes <= total_size <= max_btf_size_bytes`, 1 KiB to 32 MiB by default, and
   neither `type_len` nor `str_len` is 0
   ([`_checked_header`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L544)).
5. `version == 1`. Non-zero flags are only logged, and a version above 1 is logged as a warning
   before the candidate is refused
   ([`_header_fields_accepted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L553)).

**Why these values.** Every bound has a different source:

- **`hdr_len` of 24 and 280.** The lower bound is `sizeof(struct btf_header)` at v6.12. The upper
  bound is [`BTF_HDR_MAX_SIZE`](../reference/thresholds.md#btf-header-max-size): the 32-byte
  header plus room for future pairs. The kernel sets no upper bound of its own:
  [`btf_parse_hdr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5447) accepts a
  longer [`hdr_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5469) as long as
  the extra bytes are zero. So 280 is a heuristic bound, not calibrated. Smaller, and a future
  header extension is rejected as corrupt. Larger, and more random words pass as a
  header length and send the section reads elsewhere.
- **Tiling.** The kernel refuses gaps and overlaps between sections, at v6.12
  ([`btf_check_sec_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5394))
  and at v7.1 with the layout section
  ([`btf_check_sec_info`](https://elixir.bootlin.com/linux/v7.1/source/kernel/bpf/btf.c#L5607)).
  Pakunoda still allows up to 3 bytes of padding, for an encoder that appends a section after the
  byte-granular string section. libbpf does not do that: at v7.1 it writes the layout section
  between the type and string sections
  ([`btf_get_raw_data`](https://elixir.bootlin.com/linux/v7.1/source/tools/lib/bpf/btf.c#L1793)).
  So the 3 bytes are a heuristic bound, not calibrated. A random 32-bit offset lands in that
  4-byte window with probability about 2^-30.
- **The size range.** The upper bound is
  [`max_btf_size_bytes`](../reference/thresholds.md#config-max-btf-size), twice the kernel's
  [`BTF_MAX_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L192) of 16 MiB.
  The kernel applies that limit to BTF loaded from user space
  ([`BTF_MAX_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5725)
  in `btf_parse`), not to its own `.BTF`. The code gives no reason for the factor of two.

    Measured `.BTF` sections
    (`__stop_BTF - __start_BTF`, `btf_section_size` in `docs/_tools/measurements.json`) come from
    24 kernels. They range from 3.2 MiB (3,367,610 bytes, a 5.10 x86_64 kernel) to 6.6 MiB
    (6,964,484 bytes, a 6.8 arm64 kernel). That is a headroom of about 4.8 under 32 MiB.

    The lower bound,
    [`min_btf_size_bytes`](../reference/thresholds.md#config-min-btf-size), is 1 KiB. It is a
    heuristic bound, not calibrated. It lies far below the smallest measured `.BTF`, so small
    program BTF still reaches the later checks. Larger, and small blobs a caller asks for are
    dropped. Smaller, and more random matches pass on size alone.

- **Version 1.** [`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L9)
  is 1, and the kernel refuses any other
  ([`BTF_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5493)).

A separate size, [`KERNEL_BTF_MIN_TOTAL_SIZE`](../reference/thresholds.md#kernel-btf-min-size) of
256 KiB, does **not** reject anything. It decides whether a passing candidate counts as
*kernel-sized*, meaning the vmlinux BTF rather than an eBPF program's. Only a kernel-sized
candidate whose bytes could be read ends the widening of the search
([`_may_stop_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L331)).
The smallest measured `.BTF` above, 3.2 MiB, is about 12.8 times that threshold.

![BTF blob layout: a 24-byte header whose offsets, counted from the end of the header, point at the type section and the string section](../assets/diagrams/btf-blob.svg)

**Worked example** (illustrative values). Hit E's first 24 bytes read, little-endian:

```text
9f eb 01 00  18 00 00 00  00 00 00 00  bc ae 33 00  bc ae 33 00  22 91 24 00
magic v  fl  hdr_len 24   type_off 0   type_len     str_off      str_len
```

`hdr_len` is 24, so there are two pairs. The type section covers `[0, 0x33aebc)` and the string
section starts at `0x33aebc`, exactly where the type section ends. `total_size` is
24 + 3,387,068 + 2,396,450 = 5,783,542 bytes (5.5 MiB). That is inside 1 KiB to 32 MiB and above
256 KiB, so the hit is kernel-sized. Hit A's
`hdr_len` reads `0x3c1a02ff`, above 280, so it is dropped at the first check.

A v7.1 kernel built with pahole 1.31 or later also carries a layout section
([`layout`](https://elixir.bootlin.com/linux/v7.1/source/scripts/Makefile.btf#L21)), and its
header is 32 bytes. libbpf puts the 80-byte layout section, 20 kinds of 4 bytes, between the
other two: types at `[0, 0x33aebc)`, layout at `[0x33aebc, 0x33af0c)` and strings from
`0x33af0c`. The three sections tile with no gap.

**Pinned by.** [`TestRejectedContainers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_header.py#L110)
(a gap wider than padding, overlap, a 28-byte header) and
[`TestModernContainerIsScanned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L606),
which proves a 32-byte header is accepted because its sections still tile.

[`test_r251_btf_scanner_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_btf_scanner_characterization.py)
fixes the scanner's own refusals case by case. Those are a `hdr_len` of 8, 28 and 999,
sections that do not tile, and a blob below the minimum size. They also include a zero
`type_len` and versions 0 and 2. The same file fixes a non-zero `flags` case, which the scanner accepts and only logs.
No test sets the ceiling of 280 or the size bounds at their exact edges.

### The string section probe

**What is read.** The first 4 KiB of the string section, or all of it if it is shorter, at
`offset + hdr_len + str_off`.

**The check** ([`_string_section_sample`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L611)).
The sample's first byte must be NUL
([line 628](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L628)).
At least 90 % of its bytes must be printable ASCII (`0x20` to `0x7e`) or NUL
([line 637](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L637)).
An unreadable string section drops the candidate. The sample is then searched for eleven kernel
type names, each NUL-terminated (`KERNEL_BTF_FINGERPRINTS`: `task_struct`, `mm_struct`, `file`,
`inode`, `dentry`, `socket`, `module`, `net_device`, `sk_buff`, `super_block`, `cred`;
[`_count_fingerprints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L663)).

The count does not reject anything. It only sets the candidate's confidence. The confidence is
0.3 for the header, plus 0.2 for a valid string section, plus 0.1 at each of 1, 3, 5 and 8
fingerprints. It is capped at
0.99 ([`_confidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L681)).
The sum is at most 0.9, so the cap never applies.

**Why these values.** The NUL test is the kernel's own. A base BTF's string section opens with the
empty string, so name offset 0 means "anonymous".
[`btf_parse_str_sec`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5350) refuses a
blob without a
[`base_btf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5373) whose first string
byte is not NUL.

*Split BTF*, the per-module BTF that
[`btf_parse_module`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L6240) parses on
top of a base BTF, usually vmlinux's, continues the base blob's string offsets instead. There is no
header flag for split BTF, so the scanner tells the two apart by this byte. Split BTF cannot be
resolved without its base.

The 90 % ratio is
[a heuristic bound, not calibrated](../reference/thresholds.md#btf-string-printable-ratio).
Higher, and a capture with a few damaged bytes in the strings is rejected. Lower, and binary data
that happens to open with NUL passes as a string section. The 4 KiB sample size and the
fingerprint tiers are not derived either.

Pakunoda also carries an older split-BTF probe for a 28-byte header whose extra word is non-zero
([`_is_marked_split`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L586)).
No producer writes a 28-byte header, and the pair check above already refuses one, so the string
probe is what rejects split BTF in practice.

eBPF program BTF is **not** rejected here. A program's BTF, loaded through `btf_parse`, is a whole
base BTF with its own NUL-led string table. It passes every check and is told apart later, by
size and by rank.

**Worked example** (illustrative values). Hit E's sample opens `00 69 6e 74 00` (`"\0int\0"`), and
4,051 of its 4,096 bytes are printable or NUL: 98.9 %. Ten of the eleven fingerprints appear, so
its confidence is 0.9. Hit C's sample opens `61 6c 6c 6f 63 00` (`"alloc\0"`): its first byte is
not NUL, so it is dropped as split BTF.

**Pinned by.** [`test_split_module_btf_is_rejected_by_the_string_probe`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L676)
in `test_btf_scanner.py`; the `string_not_nul`, `string_not_printable` and fingerprint cases in
[`test_r251_btf_scanner_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_btf_scanner_characterization.py);
and the parser's own guard,
[`TestSplitBTF`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_layout.py#L364)
in `test_btf_layout.py`. No test sets the printable ratio at its exact edge.

### The type walk

**What is read.** The whole blob, `total_size` bytes, and in it the type section from
`hdr_len + type_off` for `type_len` bytes.

**The check** ([`find_type_section_defect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/shape.py#L63)).
The section is walked as a run of 12-byte
[`btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31) records. For
each one the kind is `(info >> 24) & 0x7f` and `vlen` is `info & 0xffffff`. The record is followed
by a fixed payload plus `vlen` times a per-element size. Both sizes come from the kind's row in the
layout table (`TRAILING_FIXED` and `TRAILING_PER_VLEN` in
[`kinds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py#L46)).
Pakunoda sizes a kind it does not know from the blob's own layout section.

The walk fails on
the first record that has kind 0, a kind no table can size, or a payload that runs past the end.
Trailing bytes too short for a record also fail it. A walk that finishes therefore lands exactly
on the end of the section. Name offsets are not checked here, because split BTF names strings in
its base blob. A kernel-sized rejection is logged at INFO, a small one at DEBUG
([`_type_walk_rejects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L705)).
If the blob cannot be read at all, the candidate is kept with no data, and it cannot end the
search.

**Why this check.** The kernel walks the section the same way
([`btf_check_all_metas`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5192)). It refuses kind 0
([`BTF_KIND_UNKN`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5171)) and a record that
runs past the end of the section
([`meta_left`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L5157)).

The walk exists for one decoy. Every live
[`struct btf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L252) keeps a copy of
its header in [`btf.hdr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L259). That
copy has a real magic, a real `hdr_len` and sections that tile, so it passes every cheap check.
A kernel-sized copy would end the banner-radius search before the real `.BTF` was reached. But
what follows the copy in memory is not a type section.

Up to v6.19, with `type_off` 0, the first "record" is
[`nr_types`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L260),
[`types_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L261) and
[`data_size`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L262), so its `info`
word is `types_size`. That field counts type slots, and the kernel never lets it grow past
[`BTF_MAX_TYPE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L25),
`0x000fffff`
([`BTF_MAX_TYPE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L1598) in
`btf_add_type`). Its top byte is therefore always 0, so the kind reads 0. From v7.0
[`named_start_id`](https://elixir.bootlin.com/linux/v7.0/source/kernel/bpf/btf.c#L263), a type id, sits between `nr_types`
and `types_size` and becomes the `info` word, so the kind still reads 0.

**Worked example** (illustrative values). Hit E's section opens with an `INT` (12 + 4 bytes), a
`PTR` (12) and a `STRUCT` with `vlen` 2 (12 + 2 × 12 = 36). The walk moves to offsets 16, 28 and
64, and so on to exactly `0x33aebc`. Hit B's first record reads `info` = `0x00020000`, the
`types_size` of the struct it lives in. `0x00020000 >> 24` is 0, so the walk stops with
*"type_id 1 at type-section offset 0x0: kind 0 (BTF_KIND_UNKN) is never a type record"*.

**Pinned by.** [`TestDefectsAreReported`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_shape.py#L154)
in `test_btf_shape.py` (kind 0, kind 127 without a layout section, truncated payload, trailing
slack, the `struct btf` lookalike) and
[`TestTypeSectionWalk`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L727)
in `test_btf_scanner.py`. That test also proves a lookalike near the banner does not hide the real
BTF.

### Parsing every candidate {#parsing-the-chosen-blob}

**What is read.** Every record of the type section, in order, and the string section. This
happens for every candidate that passed the scanner and whose bytes could be read. It happens
before any ranking, because the rank counts parsed types
([`_parse_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L66)).

**The check.** [`BTFParser.parse`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L274)
re-checks magic and version and decodes the sections the same way. It refuses a string section that
does not open with NUL
([`_require_base_string_section`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L413))
and walks the records ([`_TypeWalk.run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L469)).
Each record's `info` word gives the kind (bits 24 to 30), `vlen` (bits 0 to 23) and `kind_flag`
(bit 31). The record's id is its position: the first record is id 1, and id 0 is `void`. Per
kind:

- **`INT`.** The trailing word gives the bit width (`& 0xff`), the bit offset (`>> 16 & 0xff`) and
  the encoding flags (`>> 24 & 0x0f`)
  ([`_decode_int`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L578)).
- **`STRUCT` and `UNION`.** `size_or_type` is the size in bytes. Each of the `vlen`
  [`btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122)
  records is three words: name offset, type id and
  [`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L131). With
  `kind_flag` 0 the offset is a bit offset. With `kind_flag` 1 the bitfield size is
  `offset >> 24 & 0xff` and the bit offset is `offset & 0x00ffffff`
  ([line 619](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L619)).
  An unnamed member becomes `unnamed_field_<n>` and is flagged anonymous.
- **Qualifiers.** `TYPEDEF`, `VOLATILE`, `CONST`, `RESTRICT` and `TYPE_TAG` record only the id
  they refer to ([`QUALIFIER_KINDS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py#L34)).
  [`resolve_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L228)
  follows them to the first other kind. It returns `void` on an id out of range, on a cycle (an id
  already visited), or after more than [`MAX_RESOLVE_DEPTH`](../reference/thresholds.md#btf-max-resolve-depth)
  = 32 steps.

After the walk, a table of at least 50 types or 1 KiB of type section must pass three integrity
gates ([`_check_integrity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L367)).
They check that the walk consumed the section exactly, no name offset points past the string
section, and at least 3 types are named. Any failure raises `CorruptedDataError`, and the candidate counts as
not parsed. The thresholds are [`_INTEGRITY_MIN_TYPES`](../reference/thresholds.md#btf-integrity-min-types),
[`_INTEGRITY_MIN_TYPE_BYTES`](../reference/thresholds.md#btf-integrity-min-type-bytes) and
[`_INTEGRITY_MIN_NAMED`](../reference/thresholds.md#btf-integrity-min-named).

**Why these values.** The bit split is the kernel's:
[`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138)
is `val >> 24` and
[`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139)
is `val & 0xffffff`. The INT width mask is
[`BTF_INT_BITS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L94), `0xff`.
The qualifier set is the kernel's own
[`btf_type_is_modifier`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L472): the
kinds whose size cannot be known without following their target.

The kind and `vlen` masks are
wider than v6.12's
([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L55) uses
bits 24 to 28 and `vlen` bits 0 to 15). They are wider because v7.2 widened both and every older
blob reads the same under the wider masks.

The depth of 32 is a heuristic bound, not calibrated. Too small, and a long typedef chain is cut. Too large, and a long qualifier chain in corrupt BTF
costs more work before it stops. A cycle stops at its first repeated id in any case.

![The task_struct record in .BTF, the cred member's offset word split by kind_flag into bitfield size and bit offset, divided by eight into a byte offset, the member's type id resolved through CONST to STRUCT cred, and the read at init_task plus that offset](../assets/diagrams/btf-member-resolution.svg)

**Worked example** (illustrative values). A struct with `kind_flag` 1 has a member whose offset
word is `0x03000005`. The bitfield size is `0x03000005 >> 24 = 3` and the bit offset is
`0x03000005 & 0xffffff = 5`: a 3-bit field starting at bit 5. For `task_struct.cred` the word is
`0x00003ec0`: bitfield size 0, so not a bitfield, and byte offset `0x3ec0 / 8 = 0x7d8`. Suppose that
member's type id names a `PTR` whose target is a `CONST` of `STRUCT cred`. Then `resolve_type` on the
`PTR`'s target skips the `CONST` and returns the struct.

**Pinned by.** In [`test_btf_parser.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py):
[`test_parse_bitfield_kflag1`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L113),
[`TestQualifierChainResolution`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L540)
(`RESTRICT` → `INT`, `TYPE_TAG` → `CONST` → `INT`, `VOLATILE` → `STRUCT`),
[`test_resolve_cycle_detection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L184),
[`TestBTFParserCorruptionDetection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L230)
and [`TestTypeSectionExactConsumption`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L322).
No test pins the depth limit:
[`test_resolve_type_depth_limit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L521)
ends its chain at `void`, so it passes without the limit.

### Ranking the copies

**What is read.** Every candidate that passed, parsed in full, and the physical offsets of every
banner copy that names the running release. The running release comes from the
vmcoreinfo note
([`running_release_banner_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L241)).
Pakunoda reads that note at this point only on a dump that holds two or more kernel releases.
Without a usable note the list of offsets is empty.

**The check.** [`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48)
sorts the parsed candidates by the key `(-named, distance)`
([line 56](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L56)).
`named` is the number of named structs and unions in the parsed table. `distance` is the
absolute distance from the candidate's offset to the nearest running-banner copy, or 0 when
there is no such copy. The sort is stable, so on a full tie the parse order wins. That is the
scanner's order: higher confidence first, then the order in which the search reached the hits.

[`select_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L205)
takes the first, and warns if it has no named types. There is no deduplication by content. The
scanner deduplicates by physical offset only, so two byte-identical copies are both parsed and
ranked.

If a kernel-sized candidate was found but no kernel-sized candidate parsed
([`_btf_parse_needs_rescan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L120)),
a decoy can have ended the first scan early. The pipeline then scans again with every stage
enabled and the tried offsets excluded
([`_rescan_btf_after_parse_failure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L306)),
unless the banner names a release older than 4.18.

**Why this order.** A vmlinux BTF describes thousands of named structs and a program BTF a
handful, so the first key separates them whatever their sizes. The second key only matters on a
tie. A byte-identical second copy ties, but it parses to the same table. The tie that matters is
between two kernel images with equal counts, such as the running kernel and a build staged for
the next boot. Only distance to the *running* kernel's banner tells the two apart.

The 4.18 floor is a kernel-history fact:
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377) arrived
upstream in 5.2 ([`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)),
but RHEL 8 backported it to its 4.18 kernels
([`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L63)).
The ground-truth corpus holds such a kernel, `4.18.0-553.16.1.el8_10`, whose `.BTF` section is
4.1 MiB (`btf_section_size` in `docs/_tools/measurements.json`).

**Worked example** (illustrative values). D parses to 2 named structs, and E and F to 4,120 each,
so D ranks last. E and F tie on confidence, and the radius-2 window reached F first, at the lower
address, so F was parsed before E.

With the running kernel's note, E lies 6 MiB from the banner
at `0x02a00000`, and F lies 28 MiB from it. E is therefore selected. Without the note both distances are
0, the stable sort keeps the parse order, and F is selected. E and F are byte-identical, so
either choice gives the same type table.

**Pinned by.** [`TestRankBtfCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_running_kernel.py#L75)
covers the rank: equal counts prefer the running image, more named structs beat proximity, and
no anchor keeps the plain count order.
[`TestRescanOptions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_btf_scanner.py#L831)
covers the scanner's re-scan options.
[`TestRescanGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_rescan.py#L204)
covers when the pipeline re-scans, and
[`TestVersionGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_btf_rescan.py#L110)
covers the 4.18 floor.

## From BTF types to ISF user types

The parser produces a `BTFTypeTable`, Pakunoda's internal form of the graph: every
record by id, a name index, and the DATASEC variable offsets. Only `ISFGenerator`
([`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py))
turns it into ISF. It emits base types, then user types, then enums, then symbols.
The rules that matter:

- **Base types use the architecture's byte order.** Pakunoda first writes the base types
  that Volatility requires. Then every named BTF `INT` and `FLOAT` whose name is not
  already taken becomes an ISF base type. Every base type takes its `endian` from the
  architecture. The required set includes `long`, sized to the pointer width and signed.
  The BTF leg's own enums do not use it. An `ENUM` names `int` or `unsigned int`, and an
  `ENUM64` names `long long int` or `long long unsigned int`
  ([`_enum_base_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L399)).
- **A full definition beats a forward declaration.** When two structs share a name,
  the one with more fields, then the larger size, wins. A tie keeps the first.
- **Forward declarations become tombstones.** A named `FWD` with no definition
  anywhere is emitted as a size-0 struct (or union, if its `kind_flag` says so).
  The type is then known to exist, and a pointer to it still resolves.
- **Anonymous members are kept.** An unnamed struct, union or enum gets a name,
  `unnamed_<hash>`, from a hash of its kind, size and members. The hash covers each
  member's type id, so the name is stable for one BTF blob but not across builds. An unnamed member gets
  `unnamed_field_<n>` and `"anonymous": true`, so Volatility can reach the fields
  nested inside it. Dropping these hides every field nested in an anonymous
  struct or union.
- **Bitfields carry their position.** A member with a bitfield size becomes an ISF
  `bitfield` when its type resolves to a base type or an enum. It gets `bit_length` and
  `bit_position = bit_offset % 8`, at byte offset `bit_offset // 8`. Any other member with
  a bitfield size becomes a plain field at that byte offset.
- **Typedefs are chased.** A typedef of a struct or union is kept as a named alias, unless
  a struct, union, `FWD` or earlier typedef already has its name.
  Others resolve to their target. The alias is a second `user_types` entry, a copy of the
  aggregate's, and a member declared with the typedef names the typedef. The BTF shape
  decides, not the kernel version: before 6.3 `kernel_cap_t` gives `kernel_cap_struct` plus
  `kernel_cap_t`, from 6.3 it gives `unnamed_<hash>` plus `kernel_cap_t`
  ([Typedef copies](isf-output.md#typedef-copies)). A typedef of an enum resolves to the
  enum, and no `enums` entry carries the typedef's name. None of these rules rewrites a layout
  ([Types are not normalised](isf-output.md#types-are-not-normalised)).
- **Globals get real types.** A kernel symbol is typed from Volatility's contract
  first, then from a BTF `VAR` of the same name whose types are all emitted. Anything
  else, functions included, is typed `void`.

Most symbols come from [kallsyms](kallsyms.md), not from BTF. BTF names global variables
but gives no addresses: a `DATASEC` gives only each variable's offset inside its section.
Two tiers still turn those offsets into symbols, and only for names that no other source
gave. [`_merge_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L490)
adopts the [per-CPU variables](../reference/glossary.md#per-cpu-variable) of `.data..percpu`, `runqueues` among them.
[`_merge_datasec_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L361)
places the globals of whole-image DATASECs, which pahole emits only behind its non-default
`global_var` feature. See [ISF output](isf-output.md) for the rest of the file, and
[Regimes](regimes.md) for what happens when there is no BTF at all.
