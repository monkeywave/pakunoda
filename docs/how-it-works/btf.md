# BTF

How Pakunoda locates and parses the kernel's embedded BTF type information.

BTF (BPF Type Format) is a compact encoding of C types. A kernel built with
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)
carries a full description of its own structs, unions, enums and typedefs. That is
the same information a DWARF-derived Volatility profile contains, so when BTF is
present Pakunoda can build the type half of an ISF from the dump alone.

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
A third pair is the kind-layout section that Linux 7.1 added; extra pairs beyond that
are kept but not interpreted.

The string section is a run of NUL-terminated names. Its first byte is always NUL,
so name offset 0 means "anonymous". Every record in the type section names itself
by an offset into this section.

## The type section is a graph of type ids

The type section is a flat array of variable-length records. Each starts with
[`struct btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31):
a `name_off`, an `info` word and a `size`-or-`type` union. Records have no explicit
id. The first record is type id 1, the next is id 2, and so on; id 0 is `void`.

The `info` word packs three things:

- bits 24 to 30: the kind (v6.12 uses bits 24 to 28)
  ([`BTF_INFO_KIND`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L55));
- bits 0 to 23: `vlen`, the number of trailing elements such as struct members
  (v6.12 uses bits 0 to 15; Pakunoda reads the wider field newer kernels define)
  ([`BTF_INFO_VLEN`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L56));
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
| [`BTF_KIND_TYPEDEF`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L68) | 8 | none | qualifier: resolved through |
| [`BTF_KIND_VOLATILE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L69) | 9 | none | qualifier: resolved through |
| [`BTF_KIND_CONST`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L70) | 10 | none | qualifier: resolved through |
| [`BTF_KIND_RESTRICT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L71) | 11 | none | qualifier: resolved through |
| [`BTF_KIND_FUNC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L72) | 12 | none | parsed, not emitted as a type |
| [`BTF_KIND_FUNC_PROTO`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L73) | 13 | `vlen` x [`struct btf_param`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L145) | `function` (target of function pointers) |
| [`BTF_KIND_VAR`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L74) | 14 | [`struct btf_var`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L165) | types a kernel global by name |
| [`BTF_KIND_DATASEC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L75) | 15 | `vlen` x [`struct btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173) | section-relative offsets of globals |
| [`BTF_KIND_FLOAT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L76) | 16 | none | ISF base type |
| [`BTF_KIND_DECL_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L77) | 17 | one u32 component index | parsed, not emitted |
| [`BTF_KIND_TYPE_TAG`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L78) | 18 | none | qualifier: resolved through |
| [`BTF_KIND_ENUM64`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L79) | 19 | `vlen` x `struct btf_enum64` | ISF enum with a 64-bit base |

The qualifier chain is `TYPEDEF`, `VOLATILE`, `CONST`, `RESTRICT` and `TYPE_TAG`
(`QUALIFIER_KINDS` in
[`parsers/btf/kinds.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/kinds.py)).
`BTFTypeTable.resolve_type` follows it to the first non-qualifier, with a visited
set and a depth limit, and returns `void` on a cycle or a bad id. Leaving `RESTRICT`
or `TYPE_TAG` out of that chain would turn every `__rcu` or `__user` pointer into a
dangling reference, so both are in it.

For an `INT`, the trailing u32 holds the bit width in its low byte
([`BTF_INT_BITS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L94),
mask `0xFF`), and the signed, char and bool flags higher up
([`BTF_INT_ENCODING`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L92)).

### A kind Pakunoda has never seen

A linear walk must know how many bytes follow each record, or every later record
is misread. Linux 7.1 added an optional kind-layout section that records, per
kind, the fixed bytes after the 12-byte header and the bytes per `vlen` element.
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
as `bit_size = offset >> 24` and `bit_offset = offset & 0x00FFFFFF`.

## Finding BTF in raw memory

A raw dump has no section table, so `BTFScanner`
([`scanners/btf_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py))
searches for the magic and then proves each hit is a real blob.

```mermaid
flowchart TD
    A[Magic 0xEB9F at a 4-byte boundary] --> B{Header: version 1,<br/>hdr_len 24..280,<br/>sections tile the payload}
    B -- no --> X[Drop candidate]
    B -- yes --> C{Size within bounds,<br/>type_len and str_len non-zero}
    C -- no --> X
    C -- yes --> D{String section starts with NUL<br/>and is mostly printable}
    D -- no --> X
    D -- yes --> E{Type walk lands exactly<br/>on the end of the section}
    E -- no --> X
    E -- yes --> F[Candidate with confidence<br/>from kernel fingerprints]
```

The search runs in widening stages. It first looks near the banner, at radii of 4,
32 and 128 MB, because banner, BTF and kallsyms all sit in the kernel's read-only
data. Only if that finds no kernel-sized blob does it sweep the whole dump. The magic
is packed in the architecture's byte order (`ArchDefinition.btf_magic_bytes()`).

Each hit is validated in order:

- **Header.** `hdr_len` is read unsigned and must lie between 24 and 280 bytes. The
  non-empty sections, sorted by offset, must tile the payload from 0, with gaps of at
  most 3 alignment bytes. The version must equal 1.
- **Size.** The total size must lie within the configured minimum and maximum, and
  both the type and string sections must be non-empty.
- **Strings.** The first 4 KiB of the string section must start with NUL and be at
  least 90 % printable ASCII or NUL. A string section that does not start with NUL
  belongs to split (module) BTF, which only makes sense on top of vmlinux BTF; it is
  rejected.
- **Type walk.** Every record must have a kind that can be sized, and the walk must
  land exactly on the end of the type section (`find_type_section_defect` in
  [`parsers/btf/shape.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/shape.py)).

A candidate's confidence rises with a valid string section and with how many
kernel fingerprint names it contains (`task_struct`, `mm_struct`, `file`, `inode`,
`dentry`, `socket`, `module`, `net_device`, `sk_buff`, `super_block`, `cred`).
Candidates are deduplicated by physical offset only.

### Choosing between copies

A dump often holds more than one valid blob. The vmlinux `.BTF` can appear twice,
byte for byte, and stale copies of an older kernel's BTF can survive in freed
pages. Both copies of a duplicate pass every check, so the scanner keeps both and
the pipeline decides.

`select_btf` in
[`pipeline_stages/btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py)
parses every candidate and ranks them by two keys: most named structs and unions
first, then the one nearest a copy of the *running* kernel's banner. On identical
duplicates the first key ties and the second picks the copy in the live image. The search stops widening at
the first kernel-sized candidate, so a decoy can end it early. If a kernel-sized
candidate was found but none parsed, the pipeline re-scans past it, unless the
banner names a release older than 4.18: no such kernel can carry BTF (RHEL 8
backported BTF to its 4.18 kernels, which is why the gate is not at 5.2). When nothing is
found, the run says so and suggests the kernel may have been built without
`CONFIG_DEBUG_INFO_BTF=y`.

## From BTF types to ISF user types

The parser produces a `BTFTypeTable`, Pakunoda's internal form of the graph: every
record by id, a name index, and the DATASEC variable offsets. Only `ISFGenerator`
([`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py))
turns it into ISF. It emits base types, then user types, then enums, then symbols.
The rules that matter:

- **Base types use the architecture's byte order.** Every BTF `INT` and `FLOAT`
  becomes an ISF base type whose `endian` comes from the architecture. Pakunoda also
  emits `long`, sized to the pointer width and signed, because ISF enums name
  `"base": "long"`.
- **A full definition beats a forward declaration.** When two structs share a name,
  the one with more fields, then the larger size, wins. A tie keeps the first.
- **Forward declarations become tombstones.** A named `FWD` with no definition
  anywhere is emitted as a size-0 struct (or union, if its `kind_flag` says so).
  The type is then known to exist, and a pointer to it still resolves.
- **Anonymous members are kept.** An unnamed struct, union or enum gets a stable name,
  `unnamed_<hash>`, from a hash of its kind, size and members. An unnamed member gets
  `unnamed_field_<n>` and `"anonymous": true`, so Volatility can reach the fields
  nested inside it. Dropping these would hide every field nested in an anonymous
  struct or union.
- **Bitfields carry their position.** A member with a bitfield size becomes an ISF
  `bitfield` with `bit_length` and `bit_position`, at byte offset `bit_offset // 8`.
- **Typedefs are chased.** A typedef of a struct or union is kept as a named alias.
  Others resolve to their target.
- **Globals get real types.** A kernel symbol is typed from Volatility's contract
  first, then from a BTF `VAR` of the same name; functions are typed `void`.

The symbols themselves come from [kallsyms](kallsyms.md), not from BTF. BTF names
global variables but does not give their addresses. See [ISF output](isf-output.md)
for the rest of the file, and [Regimes](regimes.md) for what happens when there is
no BTF at all.
