"""Programmatic fixture generation for pakunoda tests.

Generates synthetic BTF blobs, kallsyms data, and micro-dumps
for unit and integration testing. Run directly to regenerate:
    python tests/fixtures/generate_fixtures.py

Every byte-order-sensitive generator here takes a :class:`SyntheticAbi`, and
that parameter exists because the project's validation corpus cannot supply the
evidence the architecture cascade needs. Counted from
``experiments/ground_truth/harness_results.json``, it holds **twenty-six**
images -- nineteen x86_64, five aarch64, two i386, one of those the Windows
negative control -- and not one is big-endian, so no corpus run can distinguish
a rung that answers a big-endian image *correctly* from one that answers it
*wrongly*. A synthesised image is the only possible witness for that property,
which makes these builders part of the argument rather than a convenience.
Pointer width is the narrower gap: the two i386 images do exercise a 32-bit
read, so the width half of this table broadens an existing sample rather than
creating one -- but both are little-endian, so *crossing* width with order
remains something only these fixtures can do.

The default ABI is little-endian x86_64 -- exactly what every generator here
produced before it was parametrised -- so a caller that passes no ABI gets
byte-identical output and no existing suite changes behaviour.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, NoReturn

from pakunoda.arch.base import Endianness
from pakunoda.arch.orientation import (
    BTF_HEADER_LAYOUT,
    BTF_HEADER_LAYOUT_WITH_LAYOUT,
)
from pakunoda.core.constants import (
    BANNER_CONSTANT_DATA_SUFFIX,
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
    KALLSYMS_TOKEN_COUNT,
    KERNEL_BTF_FINGERPRINTS,
)
from pakunoda.parsers.btf.header import decode_btf_sections
from pakunoda.parsers.btf.layout import BUILTIN_KIND_LAYOUTS
from pakunoda.recovery.utsname import FIELD_LEN, FIELD_NAMES

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

__all__ = [
    "ABI_AARCH64",
    "ABI_MIPS32BE",
    "ABI_MIPS64BE",
    "ABI_X86_32",
    "ABI_X86_64",
    "DEFAULT_ABI",
    "DEFAULT_BANNER_OFFSET",
    "DEFAULT_BTF_OFFSET",
    "DEFAULT_DUMP_SIZE",
    "DEFAULT_TOKEN_INDEX_OFFSET",
    "DEFAULT_UTSNAME_OFFSET",
    "ELF_CORE_PAYLOAD",
    "PROBE_FILLER",
    "SYNTHETIC_ABIS",
    "SYNTHETIC_BTF_MIN_SIZE",
    "SyntheticAbi",
    "SyntheticDump",
    "btf_header_is_self_consistent",
    "build_synthetic_dump",
    "builtin_layout_section",
    "byteswapped_btf_header",
    "generate_bitfield_btf",
    "generate_enum_btf",
    "generate_micro_dump",
    "generate_minimal_btf",
    "generate_modern_btf",
    "generate_struct_btf",
    "make_btf_blob",
    "make_btf_type",
    "opposite_order",
    "probe_btf",
    "probe_token_index",
    "synthetic_abi",
    "synthetic_banner",
    "synthetic_btf",
    "synthetic_elf_core",
    "synthetic_release",
    "synthetic_token_index",
    "synthetic_utsname",
]

FIXTURE_DIR = Path(__file__).parent


# ---------------------------------------------------------------------------
# The ABI a fixture is built for
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SyntheticAbi:
    """The four facts a fixture needs to be built for one target ABI.

    Deliberately not an `ArchDefinition`. That class answers questions about
    *reading* a dump -- scan regions, VA windows, paging -- and a fixture
    builder needs the opposite direction: what to write, and how a kernel for
    this target spells itself. Reusing `ArchDefinition` here would also make
    every fixture depend on the very code under test, so a scan region drifting
    would silently move the bytes the test plants.

    `name` is a canonical `pakunoda.arch.registry` spelling on purpose, so one
    string serves both this builder and the `--arch` flag a test forces.
    """

    #: Canonical registry name, e.g. ``"x86_64"``, ``"mips32be"``. The same
    #: string ``get_arch`` accepts, so a test can build for an ABI and then
    #: force the pipeline to that ABI without a translation table.
    name: str

    #: Byte order every multi-byte field of a generated structure is packed in.
    endianness: Endianness

    #: Pointer width in bytes, 4 or 8.
    pointer_size: int

    #: The ``uname -m`` token, which is also ``new_utsname.machine``. Not
    #: derivable from `name`: ``x86_32`` reports itself as ``i686`` and
    #: ``mips32be`` as a bare ``mips``.
    machine: str

    #: The GNU target triple a cross-compiler for this ABI carries, spliced
    #: into a synthetic banner's compiler clause. Byte order is invisible here
    #: -- ``mips-linux-gnu`` names no endianness -- which is precisely why a
    #: banner alone cannot settle the question these fixtures exist to test.
    gnu_triple: str

    def __post_init__(self) -> None:
        if self.pointer_size not in (4, 8):
            raise ValueError(f"pointer_size must be 4 or 8, got {self.pointer_size}")

    def pack(self, fmt: str, *values: int) -> bytes:
        """Pack *values* in this ABI's byte order.

        Every generator goes through here rather than writing its own prefixed
        format string, so there is one place a byte order can be got wrong and
        one place a test can prove it is not.
        """
        return struct.pack(f"{self.endianness.value}{fmt}", *values)


ABI_X86_64 = SyntheticAbi(
    name="x86_64",
    endianness=Endianness.LITTLE,
    pointer_size=8,
    machine="x86_64",
    gnu_triple="x86_64-linux-gnu",
)

ABI_X86_32 = SyntheticAbi(
    name="x86_32",
    endianness=Endianness.LITTLE,
    pointer_size=4,
    machine="i686",
    gnu_triple="i686-linux-gnu",
)

ABI_AARCH64 = SyntheticAbi(
    name="aarch64",
    endianness=Endianness.LITTLE,
    pointer_size=8,
    machine="aarch64",
    gnu_triple="aarch64-linux-gnu",
)

ABI_MIPS32BE = SyntheticAbi(
    name="mips32be",
    endianness=Endianness.BIG,
    pointer_size=4,
    machine="mips",
    gnu_triple="mips-linux-gnu",
)

ABI_MIPS64BE = SyntheticAbi(
    name="mips64be",
    endianness=Endianness.BIG,
    pointer_size=8,
    machine="mips64",
    gnu_triple="mips64-linux-gnuabi64",
)

#: Both byte orders crossed with both pointer widths, which is the smallest set
#: that can show a rung answering correctly or abstaining across the whole
#: space rather than only where the corpus happens to sit.
SYNTHETIC_ABIS: tuple[SyntheticAbi, ...] = (
    ABI_X86_64,
    ABI_X86_32,
    ABI_AARCH64,
    ABI_MIPS32BE,
    ABI_MIPS64BE,
)

#: What every generator here emitted before it was parametrised. Keeping the
#: default explicit rather than inlining `ABI_X86_64` at each call site says
#: that little-endian x86_64 is a backwards-compatibility commitment, not a
#: preference.
DEFAULT_ABI = ABI_X86_64


def synthetic_abi(name: str) -> SyntheticAbi:
    """Look up a `SyntheticAbi` by its canonical registry name."""
    for abi in SYNTHETIC_ABIS:
        if abi.name == name:
            return abi
    raise KeyError(f"no synthetic ABI named {name!r}")


def opposite_order(endianness: Endianness) -> Endianness:
    """The other byte order.

    Exists so a test can spell "read this the wrong way" once. A fixture is
    only evidence if it is *inconsistent* under the opposite order, and that
    negative half has to be as easy to write as the positive one or it does not
    get written.
    """
    return Endianness.BIG if endianness is Endianness.LITTLE else Endianness.LITTLE


# ---------------------------------------------------------------------------
# BTF
# ---------------------------------------------------------------------------


def make_btf_type(
    name_off: int,
    kind: int,
    vlen: int,
    size_or_type: int,
    kflag: int = 0,
    *,
    abi: SyntheticAbi = DEFAULT_ABI,
) -> bytes:
    # Linux 7.2 widened `vlen` to 24 bits and `kind` to 7, leaving `kflag`
    # at bit 31.  Both widenings are backward compatible, so this stays
    # byte-identical for every caller here (kind <= 19, vlen <= 3) while
    # letting a fixture express a container only a 7.2 kernel emits.
    info = (vlen & 0xFFFFFF) | ((kind & 0x7F) << 24) | ((kflag & 1) << 31)
    return abi.pack("III", name_off, info, size_or_type)


def filler_btf_types(type_len: int, *, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """Exactly *type_len* bytes of well-formed, anonymous type records.

    For a test that needs a type section of a given size and does not care
    what is in it. Zeros used to serve, but a zero record is kind 0, which
    `BTFScanner` now refuses as structurally impossible -- so the filler is
    16-byte INTs, topped up with up to three 12-byte PTRs to hit any multiple
    of 4 the pair can express (every one from 24 up, plus 12 and 16).
    """
    ptr_count = {0: 0, 4: 3, 8: 2, 12: 1}.get(type_len % 16)
    int_bytes = type_len - 12 * (ptr_count or 0)
    if ptr_count is None or int_bytes < 0:
        raise ValueError(f"no run of INT/PTR records is exactly {type_len} bytes")
    int_record = make_btf_type(0, 1, 0, 4, abi=abi) + abi.pack("I", 32)
    ptr_record = make_btf_type(0, 2, 0, 1, abi=abi)
    return int_record * (int_bytes // 16) + ptr_record * ptr_count


#: The fields that follow the header copy inside a live `struct btf`, as
#: measured on a kernel 7.0.12 image (the cfg80211 module's BTF): nr_types,
#: named_start_id, types_size, data_size, then two small counters.
STRUCT_BTF_LOOKALIKE_FIELDS: tuple[int, ...] = (5405, 0x29D59, 5481, 327805, 1, 44)

#: The kernel pointer that follows a run of zeros in that same object.
STRUCT_BTF_LOOKALIKE_POINTER = 0xFFFF8B91C130BA00


def struct_btf_lookalike_types(type_len: int, *, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """*type_len* bytes of in-memory `struct btf` fields posing as a type section.

    What a BTF header copy found inside a kernel `struct btf` is followed by:
    counts, zeros, and a kernel pointer -- no type records at all. Read as
    records, the first decodes as kind 0.
    """
    fields = b"".join(abi.pack("I", value) for value in STRUCT_BTF_LOOKALIKE_FIELDS)
    pointer = abi.pack("Q", STRUCT_BTF_LOOKALIKE_POINTER)
    zeros = b"\x00" * (type_len - len(fields) - len(pointer))
    return fields + zeros + pointer


def builtin_layout_section(
    abi: SyntheticAbi = DEFAULT_ABI, *, extra: Sequence[tuple[int, int]] = ()
) -> bytes:
    """The kind-layout section a Linux 7.2 kernel would emit for this parser.

    The rows come from the production `BUILTIN_KIND_LAYOUTS` rather than being
    restated here, because a fixture that spells the sizes out again would
    agree with a bug in that table instead of catching it.

    *extra* appends ``(info_sz, elem_sz)`` rows for kinds past the last one
    this parser knows -- the only way to synthesise a container newer than the
    reader, which is the whole point of the section.
    """
    rows = [(entry.info_sz, entry.elem_sz) for entry in BUILTIN_KIND_LAYOUTS]
    rows.extend(extra)
    # flags is reserved upstream and always zero; it is a u16, which is why
    # this has to go through `abi.pack` rather than a fixed byte order.
    return b"".join(abi.pack("BBH", info_sz, elem_sz, 0) for info_sz, elem_sz in rows)


def make_btf_blob(
    types_data: bytes,
    strings_data: bytes,
    *,
    abi: SyntheticAbi = DEFAULT_ABI,
    layout_data: bytes | None = None,
) -> bytes:
    """Assemble ``| header | types | layout? | strings |``.

    Passing *layout_data* produces the Linux 7.1+ container: a 32-byte header
    whose third ``(off, len)`` pair describes a kind-layout section sitting
    *between* the type and string sections.  The offsets follow libbpf's own
    finalisation order -- ``layout_off = type_off + type_len`` and
    ``str_off = layout_off + layout_len`` -- so the sections tile with no gap,
    which is the identity every reader of this container checks.

    Omitting it keeps the historical 24-byte header byte for byte, so no
    existing fixture moves.
    """
    if layout_data is None:
        hdr_len = BTF_HDR_MIN_SIZE
        header = abi.pack(
            "HBBI IIII",
            BTF_MAGIC,
            BTF_VERSION,
            0,
            hdr_len,
            0,
            len(types_data),
            len(types_data),
            len(strings_data),
        )
        return header + types_data + strings_data

    layout_off = len(types_data)
    str_off = layout_off + len(layout_data)
    header = abi.pack(
        "HBBI IIIIII",
        BTF_MAGIC,
        BTF_VERSION,
        0,
        BTF_HDR_WITH_LAYOUT_SIZE,
        0,
        len(types_data),
        str_off,
        len(strings_data),
        layout_off,
        len(layout_data),
    )
    return header + types_data + layout_data + strings_data


def btf_header_is_self_consistent(blob: bytes, endianness: Endianness) -> bool:
    """Whether *blob*'s header reads as a whole BTF header under *endianness*.

    Four properties, and all four are needed. The section **tiling** is the one
    the layout turns on, but on its own it survives a byte swap whenever
    ``type_off`` is zero -- which it is in every real vmlinux BTF -- because
    ``0 + x == x`` holds under any order. The magic, the version and the header
    length are what actually break, so a byte-order claim about a BTF blob has
    to rest on all of them together.

    The tiling half is delegated to the production `decode_btf_sections` rather
    than spelled out as ``str_off == type_off + type_len``. That spelling is
    only correct for the 24-byte header: from Linux 7.1 a kind-layout section
    sits between the two being compared, so a fixture asserting it directly
    would declare every modern blob it generates malformed.
    """
    if len(blob) < BTF_HDR_MIN_SIZE:
        return False
    magic, version, _flags, hdr_len = struct.unpack_from(f"{endianness.value}HBBI", blob, 0)
    if magic != BTF_MAGIC or version != BTF_VERSION:
        return False
    if hdr_len not in (BTF_HDR_MIN_SIZE, BTF_HDR_WITH_LAYOUT_SIZE):
        return False
    if len(blob) < hdr_len:
        return False
    sections = decode_btf_sections(blob[:hdr_len], hdr_len, endianness.value)
    # `total_size` is the end of the last section, so this is the old
    # ``hdr_len + str_off + str_len == len(blob)`` for a 24-byte header and the
    # same statement one section later for a 32-byte one.
    return sections is not None and sections.total_size == len(blob)


def generate_minimal_btf(*, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """BTF with just an INT type."""
    strings = b"\x00int\x00"
    types = make_btf_type(1, 1, 0, 4, abi=abi)  # INT
    types += abi.pack("I", (0x01 << 24) | 32)  # signed, 32 bits
    return make_btf_blob(types, strings, abi=abi)


def generate_struct_btf(*, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """BTF with task_struct-like struct, INT, PTR types."""
    types, strings = _struct_btf_parts(abi)
    return make_btf_blob(types, strings, abi=abi)


def _struct_btf_parts(abi: SyntheticAbi) -> tuple[bytes, bytes]:
    """The type and string sections `generate_struct_btf` assembles.

    Split out so `synthetic_btf` can extend the string section without
    re-deriving the type graph or reaching into an assembled blob's header.
    """
    strings = b"\x00task_struct\x00pid\x00tgid\x00comm\x00int\x00char\x00mm_struct\x00mm\x00"
    types = b""
    # type 1: INT "int" (name_off=38)
    types += make_btf_type(38, 1, 0, 4, abi=abi)
    types += abi.pack("I", (0x01 << 24) | 32)
    # type 2: INT "char" (name_off=42)
    types += make_btf_type(42, 1, 0, 1, abi=abi)
    types += abi.pack("I", (0x03 << 24) | 8)  # SIGNED|CHAR
    # type 3: ARRAY of char[16] for comm
    types += make_btf_type(0, 3, 0, 0, abi=abi)
    types += abi.pack("III", 2, 1, 16)  # elem=char, idx=int, count=16
    # type 4: STRUCT "mm_struct" (name_off=47, empty placeholder)
    types += make_btf_type(47, 4, 0, 0, abi=abi)
    # type 5: PTR to mm_struct
    types += make_btf_type(0, 2, 0, 4, abi=abi)
    # type 6: STRUCT "task_struct" (name_off=1) with 4 members
    types += make_btf_type(1, 4, 4, 32, abi=abi)
    types += abi.pack("III", 13, 1, 0)  # pid: int @ offset 0
    types += abi.pack("III", 17, 1, 32)  # tgid: int @ offset 32
    types += abi.pack("III", 22, 3, 64)  # comm: char[16] @ offset 64
    types += abi.pack("III", 56, 5, 192)  # mm: ptr to mm_struct @ offset 192
    return types, strings


#: `BTFScanner` refuses any blob under `PakunodaConfig.min_btf_size_bytes`
#: (1 KiB), on the sound grounds that a real vmlinux BTF is megabytes and
#: anything that small belongs to an eBPF program. `generate_struct_btf`'s blob
#: is about 150 bytes, so a dump built from it would hold a BTF no scanner will
#: ever report -- a fixture that looks complete and proves nothing. Padding the
#: string section past the floor is the one change that buys admission without
#: altering any other property of the blob.
SYNTHETIC_BTF_MIN_SIZE = 4096


def synthetic_btf(
    abi: SyntheticAbi = DEFAULT_ABI,
    *,
    min_size: int = SYNTHETIC_BTF_MIN_SIZE,
    layout: bool = False,
) -> bytes:
    """A `generate_struct_btf` blob padded until `BTFScanner` will report it.

    The padding leads with the names a kernel BTF is fingerprinted by, so the
    blob earns its ``strong_kernel_fingerprint`` the way a real one does rather
    than by a threshold this module talked down. Everything after those names
    is inert filler: unreferenced strings cost a BTF parser nothing, and the
    header `make_btf_blob` writes keeps the sections tiling whatever the
    section lengths become.

    Passing ``layout=True`` emits the Linux 7.1+ container instead: a 32-byte
    header and a kind-layout section between the types and the strings. The
    padding target is the whole blob either way, so the two forms are the same
    size to within one pad string and a test can swap one for the other.
    """
    types, strings = _struct_btf_parts(abi)
    layout_data = builtin_layout_section(abi) if layout else None
    # Everything that is not the string section, so the loop below pads against
    # the real total rather than assuming a 24-byte header and no third section.
    fixed_size = (
        (BTF_HDR_MIN_SIZE if layout_data is None else BTF_HDR_WITH_LAYOUT_SIZE)
        + len(types)
        + len(layout_data or b"")
    )
    sections = [strings, *(name + b"\x00" for name in KERNEL_BTF_FINGERPRINTS)]
    # Accumulated and joined once rather than concatenated in the loop: `bytes`
    # is immutable, so `strings += pad` reallocates and copies the whole buffer
    # each time and the padding is quadratic in *min_size*. At the 4 KiB default
    # that is 0.17 ms and invisible; at the 1 MiB a realistically-sized fixture
    # would want it is 0.9 s per blob. The output is byte-identical because the
    # pad text is derived from the running length either way.
    filled = len(strings) + sum(len(section) for section in sections[1:])
    while fixed_size + filled < min_size:
        pad = f"pad_{filled:06d}".encode("ascii") + b"\x00"
        sections.append(pad)
        filled += len(pad)
    return make_btf_blob(types, b"".join(sections), abi=abi, layout_data=layout_data)


def generate_bitfield_btf(*, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """BTF with struct containing bitfields (kflag=1)."""
    strings = b"\x00bitfield_struct\x00flags\x00mode\x00int\x00"
    types = b""
    # type 1: INT "int"
    types += make_btf_type(30, 1, 0, 4, abi=abi)
    types += abi.pack("I", (0x01 << 24) | 32)
    # type 2: STRUCT with kflag=1, 2 bitfield members
    types += make_btf_type(1, 4, 2, 4, kflag=1, abi=abi)
    types += abi.pack("III", 17, 1, (3 << 24) | 0)  # flags: 3 bits at offset 0
    types += abi.pack("III", 23, 1, (5 << 24) | 3)  # mode: 5 bits at offset 3
    return make_btf_blob(types, strings, abi=abi)


def generate_enum_btf(*, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """BTF with ENUM and ENUM64 types."""
    strings = b"\x00my_enum\x00A\x00B\x00C\x00my_enum64\x00X\x00Y\x00"
    types = b""
    # type 1: ENUM "my_enum" (3 values)
    types += make_btf_type(1, 6, 3, 4, abi=abi)
    types += abi.pack("Ii", 9, 0)  # A=0
    types += abi.pack("Ii", 11, 1)  # B=1
    types += abi.pack("Ii", 13, 2)  # C=2
    # type 2: ENUM64 "my_enum64" (2 values)
    types += make_btf_type(15, 19, 2, 8, abi=abi)
    types += abi.pack("III", 25, 0xFFFF_FFFF, 1)  # X = 0x1_FFFFFFFF
    types += abi.pack("III", 27, 0, 0)  # Y = 0
    return make_btf_blob(types, strings, abi=abi)


def generate_modern_btf(*, abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """The `generate_struct_btf` type graph in a Linux 7.1+ container.

    Checked in alongside the four legacy fixtures so at least one on-disk blob
    really has a 32-byte header and a kind-layout section. A synthesised one
    proves the same arithmetic, but only a file can catch a reader that opens
    fixtures by path and never goes through `make_btf_blob`.
    """
    types, strings = _struct_btf_parts(abi)
    return make_btf_blob(types, strings, abi=abi, layout_data=builtin_layout_section(abi))


def generate_micro_dump(btf_blob: bytes | None = None) -> bytes:
    """Generate a ~4MB synthetic memory dump with embedded artifacts.

    Left un-parametrised, and superseded rather than extended: this materialises
    four dense megabytes of zeros for two blobs, and its banner is an x86_64
    literal that would be a lie in any other ABI's image. `build_synthetic_dump`
    is the multi-ABI replacement -- sparse, optionally incomplete, and placed
    where the caller says.
    """
    dump = bytearray(4 * 1024 * 1024)

    # Place banner at offset 0x100
    banner = (
        b"Linux version 6.1.0-test (gcc (Debian 12.2.0) 12.2.0, GNU ld) x86_64-linux-gnu #1 SMP\x00"
    )
    dump[0x100 : 0x100 + len(banner)] = banner

    # Place BTF at offset 0x100000 (1MB, within test range)
    if btf_blob is None:
        btf_blob = generate_struct_btf()
    dump[0x10_0000 : 0x10_0000 + len(btf_blob)] = btf_blob

    return bytes(dump)


# ---------------------------------------------------------------------------
# The four evidence structures the architecture cascade reads
# ---------------------------------------------------------------------------

#: A fixed build date, so two runs of the same builder produce the same bytes
#: and a fixture can be compared against itself.
_BUILD_DATE = "Tue Sep  1 00:00:00 UTC 2026"

#: Steps between consecutive `token_index` entries. Any value in 1..15 keeps
#: the table valid; 8 is the neighbourhood a real table sits in, since kallsyms
#: tokens are a byte or two of text plus a terminator.
_TOKEN_INDEX_STEP = 8


def synthetic_release(abi: SyntheticAbi) -> str:
    """A `UTS_RELEASE` for *abi*, shaped the way both readers of one demand.

    Three dotted components because the banner scanner's pattern requires them,
    and the ABI name as the local suffix so a test reading a carved release can
    tell which image it came from without a second lookup.
    """
    return f"6.6.0-2-{abi.name}"


def synthetic_banner(
    abi: SyntheticAbi = DEFAULT_ABI, *, release: str | None = None, build: int = 1
) -> bytes:
    """The `linux_banner` a kernel for *abi* would carry, terminated ``\\n\\x00``.

    The termination is the point. A version digit does not separate the real
    banner from the copies beside it -- the corpus's CentOS 7 image holds three
    digit-qualified 163-byte candidates and the true one is the middle -- and
    only the live `linux_banner` ends with a newline before its NUL. A fixture
    that omitted it would let a scanner pass this image while failing the dump
    the rule was written for.
    """
    release = synthetic_release(abi) if release is None else release
    text = (
        f"Linux version {release} (builder@pakunoda) "
        f"({abi.gnu_triple}-gcc-12 (GCC) 12.2.0, GNU ld (GNU Binutils) 2.40) "
        f"#{build} SMP PREEMPT_DYNAMIC {_BUILD_DATE}"
    )
    return text.encode("ascii") + BANNER_CONSTANT_DATA_SUFFIX


def synthetic_token_index(
    abi: SyntheticAbi = DEFAULT_ABI, *, step: int = _TOKEN_INDEX_STEP
) -> bytes:
    """A `kallsyms_token_index` (``u16[256]``) valid under *abi*'s byte order.

    The scanner accepts a table on four properties: it opens at zero, its
    second entry lies in 1..31, its last in 200..4000, and no step exceeds 48.
    A constant step satisfies all four, and it is what makes this table a
    byte-order probe rather than a lucky one: read the wrong way every entry
    becomes its own byte swap, entry 1 reads 2048, and the second rule refuses
    the table outright. The permitted *step* range is what those bounds leave
    -- below 1 the table stops ascending, above 15 its last entry passes 4000.
    """
    if not 1 <= step <= 15:
        raise ValueError(f"step must be in 1..15 to keep the table valid, got {step}")
    return abi.pack(f"{KALLSYMS_TOKEN_COUNT}H", *_token_index_values(first=step, step=step))


def _token_index_values(*, first: int, step: int) -> list[int]:
    """``[0, first, first + step, ...]``, the 256 entries of a valid table.

    The one place the table's arithmetic lives, shared by the ABI-driven
    `synthetic_token_index` and the endian-driven `probe_token_index`. Passing
    ``first == step`` gives the plain ``index * step`` ramp the former wants.
    """
    values = [0, first]
    while len(values) < KALLSYMS_TOKEN_COUNT:
        values.append(values[-1] + step)
    return values


# ---------------------------------------------------------------------------
# Windows for the byte-order probes
# ---------------------------------------------------------------------------
#
# `arch.orientation` takes a window of raw bytes rather than a dump, so its
# tests -- and the tests of the two claim constructors wrapping it -- build
# windows instead of images. Both suites need the same four pieces, and both
# had grown their own copy; a probe fixture that is subtly wrong makes a
# big-endian test pass for the wrong reason, which is the one failure this
# fixture layer exists to prevent, so it gets built once.

#: Filler for a probe window: it holds neither BTF magic in either byte order
#: nor a run of two zero bytes, so padding with it contributes no candidate to
#: either probe and a count in a test is a count of what the test planted.
PROBE_FILLER = b"\x41" * 4096


def probe_btf(abi: SyntheticAbi = DEFAULT_ABI) -> bytes:
    """A blob whose header is self-consistent read in *abi*'s byte order.

    Deliberately not `synthetic_btf`: that one pads past `BTFScanner`'s 1 KiB
    floor, and `is_self_consistent_btf_header` drops exactly that floor on
    purpose -- the probe counts a 32-byte eBPF program's header as readily as a
    vmlinux one, because their arithmetic discriminates byte order equally
    well. The size here is therefore arbitrary and says nothing.
    """
    return make_btf_blob(b"\x00" * 800, b"\x00" * 400, abi=abi)


def byteswapped_btf_header(blob: bytes) -> bytes:
    """*blob* with every header field rewritten in the opposite byte order.

    The only way to reach the big-endian path at all: every image in the
    validation corpus is little-endian, so a big-endian header has to be
    manufactured from one known good in the other order. The layout comes from
    `arch.orientation.BTF_HEADER_LAYOUT` rather than being spelled here, so a
    fixture cannot drift from the header the probe reads.

    Which of the two layouts applies is read out of *blob*'s own ``hdr_len``.
    Assuming the 24-byte one silently corrupted a modern blob: it left
    ``layout_off``/``layout_len`` little-endian while every field before them
    was swapped, producing a header that is not a valid reading in *either*
    order -- a fixture that fails the probe for a reason unrelated to byte
    order, which is exactly the drift this function exists to prevent.
    """
    hdr_len = struct.unpack_from("<I", blob, 4)[0]
    layout = (
        BTF_HEADER_LAYOUT_WITH_LAYOUT if hdr_len == BTF_HDR_WITH_LAYOUT_SIZE else BTF_HEADER_LAYOUT
    )
    header_size = struct.calcsize(f"<{layout}")
    fields = struct.unpack_from(f"<{layout}", blob, 0)
    return struct.pack(f">{layout}", *fields) + blob[header_size:]


def probe_token_index(endian: str, first: int = 5, *, step: int = 4) -> bytes:
    """512 bytes satisfying the token_index predicate read as *endian*.

    Takes a `struct` byte-order character rather than a `SyntheticAbi`, which
    is what separates it from `synthetic_token_index`: a probe test asks what
    one window says under each of the two orders, and never has an ABI in hand
    -- deciding the order is the question, so assuming one would beg it.

    *first* is free because ``1 <= values[1] <= 31`` is the bound the sweep has
    to cover in full, and a table whose first token is above 15 is one the
    predicate accepts but a narrower sweep would never offer.
    """
    values = _token_index_values(first=first, step=step)
    return struct.pack(f"{endian}{KALLSYMS_TOKEN_COUNT}H", *values)


def synthetic_utsname(
    abi: SyntheticAbi = DEFAULT_ABI,
    *,
    release: str | None = None,
    nodename: str = "pakunoda",
    version: str | None = None,
    domainname: str = "(none)",
) -> bytes:
    """A `struct new_utsname`: six NUL-padded 65-byte fields, no padding between.

    Takes an ABI only to fill `machine` and `release`. The record itself holds
    no integer and no pointer, so it reads identically at either byte order --
    which is exactly why a big-endian test that only checks this field passes
    for the wrong reason, and why the negative control has to look at BTF and
    kallsyms instead.
    """
    fields = (
        "Linux",
        nodename,
        synthetic_release(abi) if release is None else release,
        f"#1 SMP PREEMPT_DYNAMIC {_BUILD_DATE}" if version is None else version,
        abi.machine,
        domainname,
    )
    _refuse_oversized_fields(fields)
    return b"".join(field.encode("ascii").ljust(FIELD_LEN, b"\x00") for field in fields)


def _refuse_oversized_fields(fields: Sequence[str]) -> None:
    """Fail loudly on a field that would run into its neighbour.

    A field of 65 characters or more never terminates inside its own slot, and
    the carve then reads it joined to the next one and rejects the whole record
    -- as an abstention, indistinguishable from the ones the cascade is
    supposed to produce. A fixture that silently becomes uncarvable would make
    an abstention test pass without testing anything.
    """
    for name, value in zip(FIELD_NAMES, fields, strict=True):
        if len(value.encode("ascii")) >= FIELD_LEN:
            raise ValueError(f"{name} must be under {FIELD_LEN} bytes: {value!r}")


# ---------------------------------------------------------------------------
# Whole synthetic dumps
# ---------------------------------------------------------------------------

#: Placements chosen to sit inside every architecture's BTF scan regions at
#: once. The intersection over x86_64, x86_32, aarch64, arm32 and the MIPS
#: family within a 64 MiB image is [16 MiB, 32 MiB), so a default outside it
#: would make a cross-ABI comparison measure region coverage rather than byte
#: order. The banner sits 1 MiB below the BTF blob, inside the cascade's cheap
#: ±4 MiB window; a test that wants BTF outside that window passes its own
#: offset.
DEFAULT_BANNER_OFFSET = 0x0100_0000
DEFAULT_BTF_OFFSET = 0x0110_0000
DEFAULT_TOKEN_INDEX_OFFSET = 0x0108_0000
DEFAULT_UTSNAME_OFFSET = 0x0120_0000
DEFAULT_DUMP_SIZE = 64 * 1024 * 1024


@dataclass(frozen=True)
class SyntheticDump:
    """A written image, and where each structure went.

    Reports the offsets rather than leaving the caller to remember its own
    arguments, because the defaults are the common case and a test asserting
    "the banner is at the expected physical offset" should read that offset
    from the builder rather than restate a constant.
    """

    #: The image on disk. A real `Path`, because `MemoryDump` stats and mmaps
    #: it and has no from-bytes constructor.
    path: Path

    #: The ABI every structure in the image was built for.
    abi: SyntheticAbi

    #: Length of the image, holes included.
    size: int

    #: The kernel release the banner and the utsname record agree on.
    release: str

    #: Physical offset of each structure, or None where it was omitted.
    banner_offset: int | None
    btf_offset: int | None
    token_index_offset: int | None
    utsname_offset: int | None


def build_synthetic_dump(
    path: Path,
    abi: SyntheticAbi = DEFAULT_ABI,
    *,
    banner_offset: int | None = DEFAULT_BANNER_OFFSET,
    btf_offset: int | None = DEFAULT_BTF_OFFSET,
    token_index_offset: int | None = DEFAULT_TOKEN_INDEX_OFFSET,
    utsname_offset: int | None = DEFAULT_UTSNAME_OFFSET,
    btf_blob: bytes | None = None,
    release: str | None = None,
    nodename: str = "pakunoda",
    size: int = DEFAULT_DUMP_SIZE,
) -> SyntheticDump:
    """Write a raw image for *abi* holding the cascade's four evidence structures.

    Each structure is placed where the caller says and omitted by passing None
    for its offset, because the cascade's interesting behaviour is what it does
    with *incomplete* evidence -- a banner with no BTF beside it, a BTF blob
    outside the cheap window -- and an image that always holds everything can
    only test the easy rung.

    The file is sparse: seek to each blob, write only the blob, truncate to
    *size*. A 64 MiB image therefore costs a few kilobytes of disk, which is
    what makes a default large enough to place a structure outside a ±4 MiB
    window affordable in a unit test.
    """
    release = synthetic_release(abi) if release is None else release
    blobs = _evidence_blobs(
        abi,
        release=release,
        nodename=nodename,
        btf_blob=btf_blob,
        offsets=(banner_offset, btf_offset, token_index_offset, utsname_offset),
    )
    _write_sparse(path, blobs, size)
    return SyntheticDump(
        path=path,
        abi=abi,
        size=size,
        release=release,
        banner_offset=banner_offset,
        btf_offset=btf_offset,
        token_index_offset=token_index_offset,
        utsname_offset=utsname_offset,
    )


def _evidence_blobs(
    abi: SyntheticAbi,
    *,
    release: str,
    nodename: str,
    btf_blob: bytes | None,
    offsets: tuple[int | None, int | None, int | None, int | None],
) -> list[tuple[int, bytes]]:
    """Pair each requested structure with its offset, dropping the omitted ones."""
    banner_offset, btf_offset, token_index_offset, utsname_offset = offsets
    requested: tuple[tuple[int | None, Callable[[], bytes]], ...] = (
        (banner_offset, lambda: synthetic_banner(abi, release=release)),
        (btf_offset, lambda: synthetic_btf(abi) if btf_blob is None else btf_blob),
        (token_index_offset, lambda: synthetic_token_index(abi)),
        (utsname_offset, lambda: synthetic_utsname(abi, release=release, nodename=nodename)),
    )
    return [(offset, build()) for offset, build in requested if offset is not None]


def _write_sparse(path: Path, blobs: Sequence[tuple[int, bytes]], size: int) -> None:
    """Write *blobs* at their offsets into a *size*-byte file, holes left unwritten."""
    _refuse_bad_placement(sorted(blobs), size)
    with path.open("wb") as image:
        for offset, blob in blobs:
            image.seek(offset)
            image.write(blob)
        image.truncate(size)


def _refuse_bad_placement(ordered: Sequence[tuple[int, bytes]], size: int) -> None:
    """Reject overlapping structures, or any that runs past the image's end.

    Two structures written over each other corrupt both, and the sweep that
    then finds neither reports the same abstention a correct refusal does. The
    builder has to fail here instead, where the offsets are still visible.
    """
    filled_to = 0
    for offset, blob in ordered:
        if offset < filled_to:
            raise ValueError(f"structure at {offset:#x} overlaps the one ending at {filled_to:#x}")
        filled_to = offset + len(blob)
    if filled_to > size:
        raise ValueError(
            f"dump of {size:#x} bytes cannot hold a structure ending at {filled_to:#x}"
        )


# ---------------------------------------------------------------------------
# ELF cores
# ---------------------------------------------------------------------------

#: ``e_machine`` per synthetic ABI, from the ELF psABI assignments. A table
#: keyed on the ABI's name rather than a sixth `SyntheticAbi` field, so the
#: dataclass's constructor stays exactly what every existing caller passes and
#: `TestTheExistingGeneratorsAreUnchangedWithoutAnAbi` keeps its meaning.
#:
#: MIPS shares one value across all four of its variants: ``ei_class`` and
#: ``ei_data`` are what separate ``mips32be`` from ``mips64`` here. That is why
#: `claims.claim_from_dump_header` can reach a big-endian definition from a
#: container header alone, where no ``uname -m`` token can -- ``UTS_MACHINE``
#: carries no byte-order component. It is not the only such rung:
#: `claims.claim_from_kernel_config` resolves ``mips32be``/``mips64be`` outright
#: from ``CONFIG_CPU_BIG_ENDIAN`` (see `arch.kernel_config._FAMILY_ARCHS`).
_ELF_MACHINES: Mapping[str, int] = MappingProxyType(
    {
        "x86_64": 62,  # EM_X86_64
        "x86_32": 3,  # EM_386
        "aarch64": 183,  # EM_AARCH64
        "mips32be": 8,  # EM_MIPS
        "mips64be": 8,  # EM_MIPS
    }
)

#: Zeroed bytes behind the single PT_LOAD. Large enough that `MemoryDump` opens
#: the file and small enough to build five of them per test without noticing.
ELF_CORE_PAYLOAD = 0x2000


def synthetic_elf_core(abi: SyntheticAbi, *, payload: int = ELF_CORE_PAYLOAD) -> bytes:
    """A minimal ``ET_CORE`` ELF whose header states *abi* and nothing else.

    The one container in this module, and the reason it is here rather than in
    a suite: ``e_machine`` alone does not name an ABI. ``EM_MIPS`` is the same
    number for all four MIPS variants, so the pointer width comes from
    ``ei_class`` and the byte order from ``ei_data``, and a builder that took
    those from anywhere but the ABI it was handed would let a big-endian test
    pass on a little-endian header. That pair is also what lets this rung reach
    a big-endian definition **on a container that carries an ELF header**, which
    no ``uname -m`` token can do. It is not the only rung that can get there:
    `claims.claim_from_kernel_config` resolves the big-endian MIPS definitions
    from ``CONFIG_CPU_BIG_ENDIAN`` without any container at all.

    One PT_LOAD, ``p_paddr`` and ``p_vaddr`` both zero, which keeps
    `ELFCoreFormat` on its `p_paddr` path rather than the ``/proc/kcore``
    anchoring path -- this fixture is evidence about a *header*, and a segment
    map that varied with the ABI would be a second variable. The zero that
    decides it is ``p_vaddr``, not ``p_paddr``: `_direct_map_base`
    (``core/memory_dump.py:249``) declines to anchor as soon as *any* segment
    reports ``virtual_addr == 0``, and it is the ``p_paddr``-zero-but-
    ``p_vaddr``-set shape that would select the anchoring path instead.
    """
    is_64 = abi.pointer_size == 8
    ei_data = 2 if abi.endianness is Endianness.BIG else 1
    ident = bytes([0x7F, *b"ELF", 2 if is_64 else 1, ei_data, 1]).ljust(16, b"\x00")
    ehsize, phentsize = (64, 56) if is_64 else (52, 32)
    machine = _ELF_MACHINES[abi.name]
    # `e_ehdr` holds the same thirteen values at both widths; only the widths of
    # `e_entry`/`e_phoff`/`e_shoff` differ, so one call with a chosen format
    # string says that. The program header does *not* collapse the same way:
    # `p_flags` sits at field 2 in the 64-bit layout and field 7 in the 32-bit
    # one, and merging those would hide the move.
    header = ident + abi.pack(
        "HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH",
        4,
        machine,
        1,
        0,
        ehsize,
        0,
        0,
        ehsize,
        phentsize,
        1,
        0,
        0,
        0,
    )
    if is_64:
        program = abi.pack(
            "IIQQQQQQ",
            1,
            5,
            ehsize + phentsize,
            0,
            0,
            payload,
            payload,
            0x1000,
        )
    else:
        program = abi.pack(
            "IIIIIIII",
            1,
            ehsize + phentsize,
            0,
            0,
            payload,
            payload,
            5,
            0x1000,
        )
    return header + program + bytes(payload)


def main() -> None:
    """Generate all fixture files."""
    btf_dir = FIXTURE_DIR / "btf"
    dumps_dir = FIXTURE_DIR / "dumps"

    btf_dir.mkdir(exist_ok=True)
    dumps_dir.mkdir(exist_ok=True)

    (btf_dir / "minimal.btf").write_bytes(generate_minimal_btf())
    (btf_dir / "struct.btf").write_bytes(generate_struct_btf())
    (btf_dir / "bitfield.btf").write_bytes(generate_bitfield_btf())
    (btf_dir / "enum.btf").write_bytes(generate_enum_btf())
    (btf_dir / "modern.btf").write_bytes(generate_modern_btf())
    (dumps_dir / "micro.raw").write_bytes(generate_micro_dump())

    print(f"Generated fixtures in {FIXTURE_DIR}")
    for f in sorted(FIXTURE_DIR.rglob("*.btf")):
        print(f"  {f.relative_to(FIXTURE_DIR)} ({f.stat().st_size} bytes)")
    for f in sorted(FIXTURE_DIR.rglob("*.raw")):
        print(f"  {f.relative_to(FIXTURE_DIR)} ({f.stat().st_size} bytes)")


if __name__ == "__main__":
    main()


# ---------------------------------------------------------------------------
# Whole kallsyms containers
# ---------------------------------------------------------------------------
#
# Both shapes the address array can take come out of one builder on purpose.
# The suites that need them are about telling the two apart, and a pair of
# independently written builders is exactly how a "these are disjoint" test
# comes to pass because the fixtures disagree rather than because the readers
# do.

#: `_text`'s link VA in a generated container, and the value
#: `X86_64Arch.link_text_bases` answers -- the frame a self-relative table has
#: to be anchored in, since it stores no absolute reference of its own.
SYNTHETIC_LINK_TEXT_BASE = 0xFFFF_FFFF_8100_0000

#: `_text`'s link VA in a generated **32-bit** container. The 64-bit constant
#: above is not usable there: it does not fit in the `u32` elements of a
#: `forward_absolute_u32` array, and 0xc1000000 is where a default
#: CONFIG_VMSPLIT_3G i386 kernel links -- 16 MiB above the 0xc0000000 floor
#: `X86_32Arch.kernel_text_vaddr_range` reports, which is the floor
#: `_mostly_in_kernel` checks the generated addresses against.
SYNTHETIC_LINK_TEXT_BASE_32 = 0xC100_0000

#: Which of the three forward containers a builder call asks for. Spelled with
#: the same strings as `KallsymsScanner.ContainerShape` and deliberately *not*
#: imported from it: these builders must not depend on the code under test, or
#: a shape renamed there would move the bytes a test plants rather than failing
#: the test. The overlap is what lets a decode's published container be
#: compared against the fixture's own statement of what it built.
SyntheticContainerShape = Literal[
    "forward_base_relative",
    "forward_self_relative",
    "forward_absolute_u32",
]


def _assert_never_shape(unhandled: NoReturn) -> NoReturn:
    """Fail *at type-check time* on a `SyntheticContainerShape` nobody handled.

    Mirrored from `KallsymsScanner._assert_never` rather than imported, for the
    same reason `SyntheticContainerShape` restates its members: a builder that
    imported from the module under test would let a change there move the bytes
    a test plants instead of failing the test. Four lines duplicated is the
    price of keeping the fixture an independent witness.

    `typing.assert_never` is 3.11 and this project targets 3.10, so a parameter
    annotated `NoReturn` is the pre-3.11 spelling; mypy treats the two
    identically. Without it the shape dispatch below is an `if`/`elif` ladder
    over a closed `Literal` with an implicit `else`, and a fourth member added
    to that `Literal` type-checks clean while falling silently into the
    `forward_base_relative` arm -- the fixture would then build a
    base-relative container *under the new shape's name*, and any test
    asserting "the decode recognised something" would pass for the wrong
    reason. That is not hypothetical: R160's reader first passed its suite only
    because this builder wrote zeroes where `kallsyms_seqs_of_names` belongs.

    Raising keeps the runtime honest for the case mypy cannot see, which is a
    shape string built at runtime rather than written as a literal.
    """
    raise AssertionError(f"unhandled synthetic container shape: {unhandled!r}")


#: Notional physical address of `_text`. Only the *difference* from the tables'
#: own offsets matters: a kernel image is one linear map, so fixing this fixes
#: ``va - pa`` for every byte of the container and makes the physical-offset
#: cross-check the reader applies meaningful rather than vacuous.
SYNTHETIC_TEXT_PHYS = 0x1000

#: The `kallsyms_*` names a generated container seeds at the addresses its own
#: tables land at, so `_self_relative_phys_agrees`' cross-check is exercised
#: rather than passing vacuously. Ordered to match the offsets they are zipped
#: against below. It must stay a subset of what
#: `KallsymsScanner._forward_container_plan` puts in `anchors_phys`: the
#: gate only fires on names present in *both*, so a name dropped from either
#: side silently turns a rejection test into a no-op.
SELF_DESCRIBING_KALLSYMS_SYMBOLS = (
    "kallsyms_num_syms",
    "kallsyms_names",
    "kallsyms_token_table",
    "kallsyms_token_index",
)

#: Bytes between consecutive synthetic symbols. Large enough that the span of a
#: default-sized container clears the self-relative reader's `_MIN_IMAGE_SPAN`
#: (1 MiB) -- below that a table is too compact to be describing a kernel.
_SYNTHETIC_SYMBOL_STRIDE = 0x100


@dataclass(frozen=True)
class KallsymsContainer:
    """One generated container: its bytes, and where everything in it landed.

    Offsets are relative to the start of `data`, so a test that writes the blob
    at physical *P* adds *P* to each. `symbols` is the ground truth the decode
    has to reproduce, in the link frame.
    """

    data: bytes
    num_syms_phys: int
    names_phys: int
    markers_phys: int
    token_table_phys: int
    token_index_phys: int
    offsets_phys: int
    tokens: list[str]
    symbols: dict[str, int]
    #: `kallsyms_relative_base`'s offset, or None on the two layouts that have
    #: no such word -- the self-relative one and the absolute-u32 one.
    relative_base_phys: int | None
    #: Which container was built. This is the fixture's own statement of that,
    #: and it used to be read off `relative_base_phys is None`; two shapes now
    #: answer None there, so the statement has to be made rather than inferred.
    shape: SyntheticContainerShape = "forward_base_relative"
    #: Every symbol as ``(kallsyms type letter, name)`` in the address order
    #: the tables use -- what a decode of `kallsyms_names` produces, and what
    #: the scanner calls `all_decoded`. It has to be the *whole* list, not just
    #: `symbols`, because the readers' physical cross-checks index it in
    #: parallel with the address array; a filtered list would pair every name
    #: with the wrong address.
    decoded: tuple[tuple[str, str], ...] = ()


def _single_char_tokens() -> list[str]:
    """256 one-character tokens, so a token byte *is* its character.

    Makes `kallsyms_names` readable as plain text in a hex dump and removes the
    compression table from everything these fixtures are actually testing.
    """
    return [chr(i) if 32 <= i <= 126 else "z" for i in range(256)]


def _kallsyms_names_blob(names: Sequence[str]) -> bytes:
    """`kallsyms_names`: each entry one length byte then its token bytes."""
    blob = bytearray()
    for text in names:
        encoded = text.encode("ascii")
        if len(encoded) > 0x7F:
            raise ValueError(f"name {text!r} needs the big-symbol encoding")
        blob.append(len(encoded))
        blob.extend(encoded)
    return bytes(blob)


def _kallsyms_markers(names: Sequence[str]) -> list[int]:
    """Byte offset into `kallsyms_names` of every 256th entry."""
    markers: list[int] = []
    offset = 0
    for index, text in enumerate(names):
        if index % 256 == 0:
            markers.append(offset)
        offset += 1 + len(text.encode("ascii"))
    return markers


def _seqs_of_names(num_syms: int) -> bytes:
    """`kallsyms_seqs_of_names`: a permutation, three **big-endian** bytes each.

    Big-endian regardless of the kernel's own order: `get_symbol_seq` in
    kernel/kallsyms.c builds each value with ``seq = (seq << 8) | byte``, so
    the encoding is fixed by that loop. A little-endian fixture here would let
    a reader that guessed wrong pass.

    The permutation is a rotation rather than the identity, because the
    identity is also what a reader would produce by accident from an index
    counter and would not distinguish a real read from a fabricated one.
    """
    blob = bytearray()
    for index in range(num_syms):
        value = (index * 7 + 1) % num_syms
        blob.extend(value.to_bytes(3, "big"))
    return bytes(blob)


def _synthetic_token_tables(endian: str) -> tuple[list[str], bytes, bytes]:
    """The token list, `kallsyms_token_table` and `kallsyms_token_index`.

    Independent of which address-array shape is being built, so it is settled
    before the branch rather than inside it.
    """
    tokens = _single_char_tokens()
    encoded = [tok.encode("ascii") for tok in tokens]
    token_table = b"".join(tok + b"\x00" for tok in encoded)
    index_values: list[int] = []
    cursor = 0
    for tok in encoded:
        index_values.append(cursor)
        cursor += len(tok) + 1
    token_index = struct.pack(f"{endian}{KALLSYMS_TOKEN_COUNT}H", *index_values)
    return tokens, token_table, token_index


def _synthetic_layout(
    container_phys: int,
    names_blob_len: int,
    num_syms: int,
    token_table_len: int,
    token_index_len: int,
) -> tuple[int, int, int, int, int, int, int]:
    """Where each table lands, given the sizes of the ones before it.

    Depends on the names blob's *length* only, never on its contents, which is
    what lets the caller settle the name multiset first and then permute it into
    address order without any offset moving.
    """
    num_syms_phys = container_phys
    names_phys = num_syms_phys + 4
    markers_phys = (names_phys + names_blob_len + 3) & ~3
    marker_count = (num_syms + 255) // 256
    token_table_phys = markers_phys + 4 * marker_count
    token_index_phys = token_table_phys + token_table_len
    offsets_phys = token_index_phys + token_index_len
    return (
        num_syms_phys,
        names_phys,
        markers_phys,
        marker_count,
        token_table_phys,
        token_index_phys,
        offsets_phys,
    )


def synthetic_link_text_base(abi: SyntheticAbi = DEFAULT_ABI) -> int:
    """`_text`'s link VA for *abi*, which a 32-bit target cannot share.

    One function rather than a constant because `forward_absolute_u32` stores
    whole addresses in `u32` elements, so on a 32-bit ABI the 64-bit
    `SYNTHETIC_LINK_TEXT_BASE` would not merely be unrealistic -- it would not
    fit in the container being built.
    """
    return SYNTHETIC_LINK_TEXT_BASE if abi.pointer_size == 8 else SYNTHETIC_LINK_TEXT_BASE_32


def _synthetic_symbol_entries(
    seeded_at: Mapping[str, int],
    va_minus_pa: int,
    placeholders: Sequence[str],
    link_text_base: int = SYNTHETIC_LINK_TEXT_BASE,
) -> list[tuple[int, str]]:
    """`(address, name)` for every symbol, in the address order kallsyms uses."""
    entries: list[tuple[int, str]] = [
        (link_text_base, "T_text"),
        (link_text_base, "T_stext"),
    ]
    entries += [(phys + va_minus_pa, "R" + name) for name, phys in seeded_at.items()]
    entries += [
        (link_text_base + (index + 1) * _SYNTHETIC_SYMBOL_STRIDE, text)
        for index, text in enumerate(placeholders)
    ]
    entries.sort(key=lambda entry: entry[0])
    return entries


def synthetic_kallsyms_container(
    *,
    num_syms: int = 12_000,
    shape: SyntheticContainerShape = "forward_base_relative",
    container_phys: int = 0x2000,
    abi: SyntheticAbi = DEFAULT_ABI,
) -> KallsymsContainer:
    """Build one kallsyms container, in any of the three address-array shapes.

    ``forward_base_relative`` is the layout the kernel gained in 6.4: the
    offsets are distances from a `kallsyms_relative_base` word stored after
    them. ``forward_self_relative`` is Linux 7.0's: each entry is the distance
    from its own slot, there is no base word anywhere, and
    `kallsyms_seqs_of_names` occupies the bytes where the older layout keeps
    one. ``forward_absolute_u32`` is 7.0's `!CONFIG_64BIT && !CONFIG_RELOCATABLE`
    arm: each entry is a whole virtual address, so it needs a 32-bit *abi* and
    is built against `SYNTHETIC_LINK_TEXT_BASE_32`.

    *shape* replaced a ``self_relative: bool``; the two spellings it had map to
    the first two members above, and every existing caller's bytes are
    unchanged.

    Everything else is shared, which is the point -- the shapes differ in
    exactly the bytes the readers have to tell apart, so a test that passes for
    one and fails for another is testing the readers rather than the builder.

    ``forward_absolute_u32`` writes `kallsyms_seqs_of_names` after its array,
    exactly as the self-relative shape does and exactly as a real 7.0 kernel
    does. It briefly did not: it wrote a pointer-sized run of zeroes there,
    which concealed that the classifier could not reach R160's reader at all.
    With a valid seqs array every gate inside
    `KallsymsScanner._self_relative_offsets` is satisfied by an absolute array
    read as `i32` -- sorted, image-sized span, real bijection -- so while the
    self-relative arm was tried first it claimed the container and the
    absolute-u32 reader never ran. The fix was to the classifier, which now
    tries the strictly narrower absolute arm first; the fixture's job is to
    hold the shape a real kernel holds, so that ordering is what it tests. The
    seqs blob also gives the classifier's first rung a word
    `_is_acceptable_base` refuses by construction -- its leading entries are
    small indices, nowhere near a kernel VA -- which is what an absolute
    container, having no base word, needs it to see.

    `_text` and `_stext` open the table so a self-relative decode has its link
    anchor, and four ``kallsyms_*`` names are seeded at the addresses their own
    tables land at, so the reader's physical cross-check is exercised instead
    of passing vacuously. *container_phys* is where the caller will write
    `data`; every returned offset is absolute in that frame. Its default is
    deliberately small: the *backward* address reader looks ``4 * num_syms``
    bytes below `kallsyms_num_syms`, and leaving a large run of filler there
    gives it something to adopt as a pre-4.6 `kallsyms_addresses` array -- which
    would let a container the forward readers correctly refused come back
    through a third path and make a rejection test pass for the wrong reason.

    The name list is permuted into address order rather than patched in place,
    because `kallsyms_names`' length is invariant under permutation and the
    section offsets below are computed from it. Substituting a longer name into
    a shorter slot would move every table after it.
    """
    if num_syms < 512:
        raise ValueError("a container below 512 symbols cannot fill two markers")
    if shape == "forward_absolute_u32" and abi.pointer_size != 4:
        raise ValueError(
            "forward_absolute_u32 exists only for !CONFIG_64BIT; build it "
            "against a 32-bit SyntheticAbi"
        )
    endian = abi.endianness.value
    link_text_base = synthetic_link_text_base(abi)
    tokens, token_table, token_index = _synthetic_token_tables(endian)

    placeholders = [
        f"tsym_{index:06d}" for index in range(num_syms - 2 - len(SELF_DESCRIBING_KALLSYMS_SYMBOLS))
    ]
    unordered = (
        ["T_text", "T_stext"]
        + ["R" + name for name in SELF_DESCRIBING_KALLSYMS_SYMBOLS]
        + placeholders
    )
    blob_len = len(_kallsyms_names_blob(unordered))

    (
        num_syms_phys,
        names_phys,
        markers_phys,
        marker_count,
        token_table_phys,
        token_index_phys,
        offsets_phys,
    ) = _synthetic_layout(container_phys, blob_len, num_syms, len(token_table), len(token_index))

    # One linear map for the whole image fixes ``va - pa`` everywhere in it.
    va_minus_pa = link_text_base - SYNTHETIC_TEXT_PHYS
    seeded_at = dict(
        zip(
            SELF_DESCRIBING_KALLSYMS_SYMBOLS,
            (num_syms_phys, names_phys, token_table_phys, token_index_phys),
            strict=True,
        )
    )
    entries = _synthetic_symbol_entries(seeded_at, va_minus_pa, placeholders, link_text_base)
    addresses = [address for address, _ in entries]
    names = [text for _, text in entries]

    names_blob = _kallsyms_names_blob(names)
    assert len(names_blob) == blob_len
    markers = _kallsyms_markers(names)
    assert len(markers) == marker_count

    # The one shape dispatch, exhaustive on purpose. Every shape-dependent
    # decision this builder makes is settled here in a single `match` whose
    # `case _` arm is a mypy error the moment `SyntheticContainerShape` gains a
    # member -- rather than in three separate ladders with three implicit
    # `else` arms, each of which would silently answer "base-relative" for a
    # shape nobody had thought about. See `_assert_never_shape`.
    #
    # `element` is `I` on the absolute shape because its entries are whole
    # unsigned addresses and a 32-bit kernel VA does not fit an `i32`; the
    # other two store signed distances. `keeps_seqs_of_names` is what both 7.0
    # containers put in the bytes a 6.4 container gives its
    # `kallsyms_relative_base`.
    element: str
    keeps_seqs_of_names: bool
    match shape:
        case "forward_self_relative":
            offsets = [
                addresses[index] - (offsets_phys + va_minus_pa + 4 * index)
                for index in range(num_syms)
            ]
            element = "i"
            keeps_seqs_of_names = True
        case "forward_absolute_u32":
            offsets = list(addresses)
            element = "I"
            keeps_seqs_of_names = True
        case "forward_base_relative":
            offsets = [address - link_text_base for address in addresses]
            element = "i"
            keeps_seqs_of_names = False
        case _:
            _assert_never_shape(shape)

    body = bytearray()
    body += struct.pack(f"{endian}I", num_syms)
    body += names_blob
    body += b"\x00" * (markers_phys - num_syms_phys - len(body))
    body += struct.pack(f"{endian}{marker_count}I", *markers)
    body += token_table
    body += token_index
    assert len(body) == offsets_phys - num_syms_phys
    body += struct.pack(f"{endian}{num_syms}{element}", *offsets)
    relative_base_phys: int | None = None
    if keeps_seqs_of_names:
        # The absolute shape used to get a pointer-sized run of zeroes here
        # instead; see this function's docstring for what that concealed.
        body += _seqs_of_names(num_syms)
    else:
        body += b"\x00" * ((-len(body)) % abi.pointer_size)
        relative_base_phys = num_syms_phys + len(body)
        pointer = "Q" if abi.pointer_size == 8 else "I"
        body += struct.pack(f"{endian}{pointer}", link_text_base)

    return KallsymsContainer(
        data=bytes(body),
        num_syms_phys=num_syms_phys,
        names_phys=names_phys,
        markers_phys=markers_phys,
        token_table_phys=token_table_phys,
        token_index_phys=token_index_phys,
        offsets_phys=offsets_phys,
        tokens=tokens,
        symbols={text[1:]: address for address, text in entries if text.startswith(("T", "R"))},
        relative_base_phys=relative_base_phys,
        shape=shape,
        decoded=tuple((text[0], text[1:]) for _, text in entries),
    )


#: Filler for the bytes before a container written by
#: `write_kallsyms_container_dump`. Deliberately not zero: a zero run reads as a
#: flat, non-descending array of offsets, and the *backward* address reader will
#: happily adopt it as `kallsyms_addresses` -- so a zero-padded fixture lets a
#: table the forward readers correctly refused come back through a third path
#: and makes every rejection test pass vacuously. This pattern is constant (so
#: not ascending), negative as an ``i32``, and below every kernel VA floor as a
#: pointer.
KALLSYMS_DUMP_PREFIX_FILLER = b"\xde\xad\xbe\xef"


#: Filler after the container. `_read_forward_address_table` reads
#: ``4 * num_syms`` bytes plus a margin, sized from the *markers* estimate --
#: which rounds up to the next whole block -- so it asks for more bytes than
#: the container holds. `MemoryDump.read` refuses a short read rather than
#: truncating it, so a file ending at the container makes the reader decline
#: for a reason that has nothing to do with the layout under test. Real dumps
#: do not end at kallsyms either.
KALLSYMS_DUMP_TRAILER_BYTES = 64 * 1024


def write_kallsyms_container_dump(tmp_path: Path, container: KallsymsContainer) -> Path:
    """Place *container* at its own `num_syms_phys`, between non-zero filler.

    Lives beside `synthetic_kallsyms_container` because it is the other half
    of that builder: the blob is only a dump once it sits at the physical
    address its own anchors claim, with the filler above explaining why the
    padding cannot be zeroes. Two scanner suites place these containers, so
    neither owns it.
    """

    def _filler(size: int) -> bytes:
        repeats = size // len(KALLSYMS_DUMP_PREFIX_FILLER) + 1
        return (KALLSYMS_DUMP_PREFIX_FILLER * repeats)[:size]

    body = bytearray(_filler(container.num_syms_phys))
    body += container.data
    body += _filler(KALLSYMS_DUMP_TRAILER_BYTES)
    path = tmp_path / "container.raw"
    path.write_bytes(bytes(body))
    return path
