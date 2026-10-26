"""Tests for the ``__kcrctab`` modversions-CRC carve.

The property pinned here is positional pairing with refusal: given the
``__ksymtab`` carve's names in table order and a correctly encoded CRC array
laid down at the physical offset the kernel's linker script puts it, the carve
must recover exactly ``{export_name: crc}`` for both runs -- and it must
decline, never trim or guess, when the table is the wrong size for the export
count, its contents do not look like the encoding it claims, or an anchor a
donor rung depends on went unpaired.

The carve reads no ``__ksymtab`` bytes of its own: the export array is
described to it entirely by `KsymtabFacts` (stride through ``layout``, start,
names, the run boundary, the strings blob's start). So the fixture here is a
hand-built facts object plus a planted CRC array in a raw dump, which is
enough to exercise every gate against a genuine ``MemoryDump``.

Three things carry the weight. First, the three encodings decode
differently: ``abs32`` and ``abs64`` are read in place, ``rel32`` is a
self-relative displacement followed to a ``.rodata`` word, and the port's own
data plus the release decide which of the two 4-byte encodings applies.
Second, the two bounds sources place names differently: ``kallsyms`` bounds
place every carved entry by its *address*, so a carve that covers only part
of the table still pairs its names into the right slots, while ``adjacent``
bounds are believed only when the gap between the export array and the
strings blob is exactly one CRC per export. Third, an empty table is a valid
outcome (``CONFIG_MODVERSIONS=n``) and reports ``modversions=False`` rather
than declining.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.symbol_invariants import align_up as _align_up
from pakunoda.recovery._reads import SegmentIndex
from pakunoda.recovery.kcrctab import (
    _MAX_TABLE_BYTES,
    BOUND_NAMES,
    BOUNDS_ADJACENT,
    BOUNDS_KALLSYMS,
    KCRCTAB_ANCHOR_UNPAIRED_WARNING,
    KCRCTAB_COUNT_MISMATCH_WARNING,
    KCRCTAB_DELTA_UNVOUCHED_WARNING,
    KCRCTAB_DUPLICATE_HEAVY_WARNING,
    KCRCTAB_LAYOUT_UNDECIDED_WARNING,
    KCRCTAB_LOOKS_RELATIVE_WARNING,
    KCRCTAB_MISALIGNED_WARNING,
    KCRCTAB_NAMES_DISAGREE_WARNING,
    KCRCTAB_NO_BOUNDARY_WARNING,
    KCRCTAB_NO_DELTA_WARNING,
    KCRCTAB_NO_NAMES_WARNING,
    KCRCTAB_NOT_ADJACENT_WARNING,
    KCRCTAB_NOT_RELATIVE_WARNING,
    KCRCTAB_STRIDE_WARNING,
    KCRCTAB_TOO_LARGE_WARNING,
    KCRCTAB_UNREADABLE_WARNING,
    KCRCTAB_UNRESOLVED_WARNING,
    KCRCTAB_WIDE_VALUES_WARNING,
    KCRCTAB_WIDTH_DISAGREES_WARNING,
    KCRCTAB_ZERO_HEAVY_WARNING,
    LAYOUT_ABS32,
    LAYOUT_ABS64,
    LAYOUT_NONE,
    LAYOUT_REL32,
    NAMES_KALLSYMS,
    NAMES_KSYMTAB_CARVE,
    NAMES_NONE,
    PROVENANCE,
    KcrctabFacts,
    _as_s32,
    _crc_widths,
    _entry_names,
    _entry_width,
    _export_symbols,
    _facts,
    _kallsyms_slots,
    _layout_for,
    _name_candidates,
    _read_in_segment,
    _read_words,
    _Run,
    _strides_by_layout,
    _Table,
    carve_kcrctab,
)
from pakunoda.recovery.ksymtab import LAYOUT_ABS64 as KSYMTAB_LAYOUT_ABS64
from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V2, LAYOUT_PREL32_V3, KsymtabFacts
from tests.conftest import image_va_floor

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

#: Physical placement inside a 1 MiB raw dump: the export array, the
#: ``.rodata`` words a ``rel32`` table points at, and the dump size.
_ARRAY_PHYS = 0x4_0000
_RODATA_PHYS = 0x8_0000
#: Where the export name strings sit when the fixture plants a real array.
_NAMES_PHYS = 0xC_0000
_DUMP_SIZE = 0x10_0000

#: The export array's stride: the facts claim ``prel32_v3`` (12 bytes). The
#: carve never reads the array, so no array bytes are planted -- only its
#: geometry matters, and that is what the facts carry.
_STRIDE = 12

_N_PLAIN = 20
_N_GPL = 12

_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]


class _RelCrcArch(AArch64Arch):
    """A port that selected ``CONFIG_MODULE_REL_CRCS`` until 5.19.

    No modelled port does (see `ArchDefinition.modversions_relative_crcs_before`),
    so the ``rel32`` decoder is reached only through a port declared here.
    """

    @property
    def modversions_relative_crcs_before(self) -> str | None:
        return "5.19"


def _names() -> tuple[str, ...]:
    """Both runs' names: the plain run carries the two required anchors."""
    plain = sorted(["init_task", "module_layout"] + [f"a_{i:03d}" for i in range(_N_PLAIN - 2)])
    gpl = [f"b_{i:03d}" for i in range(_N_GPL)]
    return tuple(plain + gpl)


def _crc_values(n: int, seed: int = 1) -> list[int]:
    """*n* distinct non-zero 32-bit values, uniform like real CRCs."""
    rng = random.Random(seed)
    values: dict[int, None] = {}
    while len(values) < n:
        value = rng.getrandbits(32)
        if value:
            values.setdefault(value, None)
    return list(values)


@dataclass(frozen=True)
class _Fixture:
    """A planted CRC table, the facts describing its export array, and the answer."""

    patches: dict[int, bytes]
    ksymtab: KsymtabFacts
    symbols: dict[str, int]
    delta: int
    expected: dict[str, int]
    crc_phys: int
    width: int


def _fixture(
    arch: ArchDefinition,
    *,
    width: int = 4,
    relative: bool = False,
    names: Sequence[str] | None = None,
    boundary: int | None = None,
    values: Sequence[int] | None = None,
    strings_gap: int = 0,
    exports: bool = False,
) -> _Fixture:
    """Lay the CRC table where the linker puts it and describe the array to it.

    The table starts at the first *width*-aligned byte after the export array
    and the strings blob starts right after the table (plus *strings_gap*),
    which is the geometry both bounds sources rest on. *relative* plants the
    CRC words in a scrambled ``.rodata`` run and stores displacements instead.
    *exports* additionally plants a real PREL32 v3 ``kernel_symbol`` array
    at the facts' ``table_start`` -- each entry's name field resolving to its
    own name string -- and publishes a ``__ksymtab_<name>`` kallsyms symbol
    per entry, which is what the carve-free name source and the delta vouch
    read.
    """
    names = tuple(_names() if names is None else names)
    boundary = _N_PLAIN if boundary is None else boundary
    n = len(names)
    values = list(_crc_values(n) if values is None else values)
    array_end = _ARRAY_PHYS + n * _STRIDE
    crc_phys = _align_up(array_end, width)
    crc_end = crc_phys + n * width
    delta = image_va_floor(arch) - _ARRAY_PHYS
    patches = _plant(arch, crc_phys, width, values, relative=relative)
    export_symbols: dict[str, int] = {}
    if exports:
        patches.update(_plant_array(arch, names))
        export_symbols = {
            f"__ksymtab_{name}": _ARRAY_PHYS + i * _STRIDE + delta
            for i, name in enumerate(names)
            if name
        }
    ksymtab = KsymtabFacts(
        symbols={},
        entry_count=n,
        layout=LAYOUT_PREL32_V3,
        strings_start=crc_end + strings_gap,
        strings_end=crc_end + strings_gap + 4096,
        table_start=_ARRAY_PHYS,
        va_pa_delta=delta,
        ordered_names=names,
        gpl_boundary=boundary,
    )
    symbols = {**_bounds(delta, boundary, n, crc_phys, width), **export_symbols}
    expected = {name: value for name, value in zip(names, values, strict=True) if name}
    return _Fixture(patches, ksymtab, symbols, delta, expected, crc_phys, width)


def _plant(
    arch: ArchDefinition, crc_phys: int, width: int, values: Sequence[int], *, relative: bool
) -> dict[int, bytes]:
    """The table bytes, and for *relative* the ``.rodata`` words they point at."""
    endian = arch.endianness.value
    if not relative:
        code = "Q" if width == 8 else "I"
        return {crc_phys: b"".join(struct.pack(f"{endian}{code}", v) for v in values)}
    # Reversed rather than shuffled: every displacement ``slot - index`` is
    # then distinct, so the duplicate gate cannot fire on a relative table
    # that is merely being read under the wrong encoding.
    order = list(reversed(range(len(values))))
    rodata = bytearray(4 * len(values))
    stored = []
    for index, slot in enumerate(order):
        target = _RODATA_PHYS + slot * 4
        rodata[slot * 4 : slot * 4 + 4] = struct.pack(f"{endian}I", values[index])
        stored.append(struct.pack(f"{endian}i", target - (crc_phys + index * width)))
    return {crc_phys: b"".join(stored), _RODATA_PHYS: bytes(rodata)}


def _plant_array(arch: ArchDefinition, names: Sequence[str]) -> dict[int, bytes]:
    """A PREL32 v3 ``kernel_symbol`` array whose name fields hit planted strings."""
    endian = arch.endianness.value
    blob = bytearray(b"\x00")
    starts: list[int] = []
    for name in names:
        starts.append(_NAMES_PHYS + len(blob))
        blob += (name or "unnamed").encode("ascii") + b"\x00"
    table = b"".join(
        struct.pack(f"{endian}iii", 0, starts[i] - (_ARRAY_PHYS + i * _STRIDE + 4), 0)
        for i in range(len(names))
    )
    return {_ARRAY_PHYS: table, _NAMES_PHYS: bytes(blob)}


def _bounds(delta: int, boundary: int, n: int, crc_phys: int, width: int) -> dict[str, int]:
    """The eight bounding symbols in the runtime frame, as kallsyms publishes them."""
    array = _ARRAY_PHYS + delta
    crc = crc_phys + delta
    return {
        "__start___ksymtab": array,
        "__stop___ksymtab": array + boundary * _STRIDE,
        "__start___ksymtab_gpl": array + boundary * _STRIDE,
        "__stop___ksymtab_gpl": array + n * _STRIDE,
        "__start___kcrctab": crc,
        "__stop___kcrctab": crc + boundary * width,
        "__start___kcrctab_gpl": crc + boundary * width,
        "__stop___kcrctab_gpl": crc + n * width,
    }


def _write_dump(tmp_path: Path, patches: Mapping[int, bytes]) -> Path:
    buf = bytearray(_DUMP_SIZE)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    return path


#: "Take the fixture's own value": distinct from None, which the carve reads
#: as "no kallsyms" / "no delta" and which several cases pass on purpose.
_FROM_FIXTURE: Any = object()


def _carve(
    tmp_path: Path,
    fx: _Fixture,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = _FROM_FIXTURE,
    ksymtab: KsymtabFacts = _FROM_FIXTURE,
    va_pa_delta: int | None = _FROM_FIXTURE,
    version_hint: str | None = "5.15.0",
) -> tuple[KcrctabFacts | None, str | None]:
    """Run the carve on *fx*; its own kallsyms bounds and delta unless overridden."""
    path = _write_dump(tmp_path, fx.patches)
    with MemoryDump(path) as dump:
        return carve_kcrctab(
            dump,
            arch,
            ksymtab=fx.ksymtab if ksymtab is _FROM_FIXTURE else ksymtab,
            symbols=fx.symbols if symbols is _FROM_FIXTURE else symbols,
            va_pa_delta=fx.delta if va_pa_delta is _FROM_FIXTURE else va_pa_delta,
            version_hint=version_hint,
        )


class TestAbs32Pairing:
    """A plain 4-byte table under kallsyms bounds pairs every export."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_every_export_is_paired(self, tmp_path: Path, arch: ArchDefinition) -> None:
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.layout == LAYOUT_ABS32
        assert facts.bounds_source == BOUNDS_KALLSYMS
        assert facts.entry_count == _N_PLAIN + _N_GPL
        assert facts.unpaired == 0
        assert facts.modversions is True
        assert facts.table_start_phys == fx.crc_phys
        assert facts.provenance == PROVENANCE

    def test_the_provenance_tag_is_stable(self) -> None:
        assert PROVENANCE == "__kcrctab carve"
        assert len(BOUND_NAMES) == 8

    def test_a_partial_carve_is_placed_by_address(self, tmp_path: Path) -> None:
        # The ksymtab carve covered only the last 27 entries: its names must
        # land in slots 5.. by address, the first 5 CRCs stay unpaired, and
        # the anchors (late in the plain run) are still paired.
        arch = _ARCHES[0]
        fx = _fixture(arch)
        names = fx.ksymtab.ordered_names
        partial = replace(
            fx.ksymtab,
            table_start=_ARRAY_PHYS + 5 * _STRIDE,
            entry_count=len(names) - 5,
            ordered_names=names[5:],
            gpl_boundary=_N_PLAIN - 5,
        )

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=partial)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == {k: v for k, v in fx.expected.items() if k in names[5:]}
        assert facts.unpaired == 5
        assert facts.entry_count == len(names)

    def test_an_unreadable_name_counts_as_unpaired(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        names = list(_names())
        names[3] = ""
        fx = _fixture(arch, names=names)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert facts.unpaired == 1
        assert len(facts.crcs) == len(names) - 1

    def test_a_carved_grid_off_the_kallsyms_grid_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        shifted = {**fx.symbols}
        for name in ("__start___ksymtab", "__stop___ksymtab", "__start___ksymtab_gpl"):
            shifted[name] += 4

        facts, reason = _carve(tmp_path, fx, arch, symbols=shifted)

        assert facts is None
        assert reason is not None
        assert reason.startswith(KCRCTAB_MISALIGNED_WARNING.split("{")[0])


class TestRel32Pairing:
    """A self-relative table is followed to its ``.rodata`` words, on the port's say-so."""

    def test_displacements_resolve_to_the_planted_crcs(self, tmp_path: Path) -> None:
        arch = _RelCrcArch()
        fx = _fixture(arch, relative=True)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="5.15.0")

        assert reason is None
        assert facts is not None
        assert facts.layout == LAYOUT_REL32
        assert dict(facts.crcs) == fx.expected

    def test_the_same_port_reads_plain_crcs_from_5_19(self, tmp_path: Path) -> None:
        arch = _RelCrcArch()
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="5.19.0")

        assert reason is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS32
        assert dict(facts.crcs) == fx.expected

    def test_an_unknown_release_on_such_a_port_declines(self, tmp_path: Path) -> None:
        arch = _RelCrcArch()
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, version_hint=None)

        assert facts is None
        assert reason == KCRCTAB_LAYOUT_UNDECIDED_WARNING.format("5.19")

    def test_a_port_without_the_option_ignores_the_release(self, tmp_path: Path) -> None:
        fx = _fixture(_ARCHES[1])

        facts, reason = _carve(tmp_path, fx, _ARCHES[1], version_hint=None)

        assert reason is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS32

    def test_a_relative_table_read_as_absolute_declines(self, tmp_path: Path) -> None:
        # The release says plain CRCs, the bytes are displacements: the
        # absolute gate sees nothing but small values and refuses.
        arch = _RelCrcArch()
        fx = _fixture(arch, relative=True)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="6.1.0")

        assert facts is None
        assert reason == KCRCTAB_LOOKS_RELATIVE_WARNING.format(_N_PLAIN + _N_GPL, _N_PLAIN + _N_GPL)

    def test_an_absolute_table_read_as_relative_declines(self, tmp_path: Path) -> None:
        arch = _RelCrcArch()
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="5.15.0")

        assert facts is None
        assert reason is not None
        assert reason.startswith(KCRCTAB_NOT_RELATIVE_WARNING.split("{")[0])

    def test_a_displacement_outside_the_dump_declines(self, tmp_path: Path) -> None:
        arch = _RelCrcArch()
        fx = _fixture(arch, relative=True)
        endian = arch.endianness.value
        table = bytearray(fx.patches[fx.crc_phys])
        # Entry 2 now points 2 MiB past the end of the 1 MiB dump.
        table[8:12] = struct.pack(f"{endian}i", _DUMP_SIZE * 2)
        fx = replace(fx, patches={**fx.patches, fx.crc_phys: bytes(table)})

        facts, reason = _carve(tmp_path, fx, arch, version_hint="5.15.0")

        assert facts is None
        assert reason == KCRCTAB_UNRESOLVED_WARNING.format(2, fx.crc_phys + 8 + _DUMP_SIZE * 2)


class TestAbs64:
    """Pre-4.10 ``unsigned long`` CRCs: 8-byte entries, high half zero."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_eight_byte_entries_pair(self, tmp_path: Path, arch: ArchDefinition) -> None:
        fx = _fixture(arch, width=8)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="3.10.0")

        assert reason is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS64
        assert dict(facts.crcs) == fx.expected
        assert facts.table_start_phys == fx.crc_phys

    def test_a_value_wider_than_32_bits_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        values = _crc_values(_N_PLAIN + _N_GPL)
        values[4] |= 1 << 40
        fx = _fixture(arch, width=8, values=values)

        facts, reason = _carve(tmp_path, fx, arch, version_hint="3.10.0")

        assert facts is None
        assert reason == KCRCTAB_WIDE_VALUES_WARNING.format(1, _N_PLAIN + _N_GPL)


class TestCountGates:
    """The CRC span must be exactly one 4- or 8-byte entry per export."""

    def test_a_short_crc_run_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        short = {**fx.symbols, "__stop___kcrctab": fx.symbols["__stop___kcrctab"] - 4}

        facts, reason = _carve(tmp_path, fx, arch, symbols=short)

        assert facts is None
        assert reason == KCRCTAB_COUNT_MISMATCH_WARNING.format(
            _N_PLAIN * 4 - 4, _N_PLAIN, "kcrctab"
        )

    def test_runs_of_different_widths_decline(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        wide_gpl = {
            **fx.symbols,
            "__stop___kcrctab_gpl": fx.symbols["__start___kcrctab_gpl"] + _N_GPL * 8,
        }

        facts, reason = _carve(tmp_path, fx, arch, symbols=wide_gpl)

        assert facts is None
        assert reason == KCRCTAB_WIDTH_DISAGREES_WARNING.format(4, 8)

    def test_an_export_span_off_the_stride_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        ragged = {**fx.symbols, "__stop___ksymtab_gpl": fx.symbols["__stop___ksymtab_gpl"] + 2}

        facts, reason = _carve(tmp_path, fx, arch, symbols=ragged)

        assert facts is None
        assert reason is not None
        assert reason.startswith("__kcrctab rejected: kallsyms ksymtab_gpl span")


class TestEmptyTable:
    """``CONFIG_MODVERSIONS=n`` leaves an empty table: a fact, not a decline."""

    def test_kallsyms_bounds_with_start_equal_to_stop(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        empty = {**fx.symbols}
        for name in ("__stop___kcrctab", "__start___kcrctab_gpl", "__stop___kcrctab_gpl"):
            empty[name] = fx.symbols["__start___kcrctab"]

        facts, reason = _carve(tmp_path, fx, arch, symbols=empty)

        assert reason is None
        assert facts is not None
        assert facts.modversions is False
        assert dict(facts.crcs) == {}
        assert facts.entry_count == 0
        assert facts.layout == LAYOUT_NONE
        assert facts.bounds_source == BOUNDS_KALLSYMS
        assert facts.table_start_phys == fx.crc_phys

    def test_adjacent_bounds_with_the_strings_right_after_the_array(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        array_end = _ARRAY_PHYS + len(fx.ksymtab.ordered_names) * _STRIDE
        touching = replace(fx.ksymtab, strings_start=array_end + 1)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=touching, symbols=None)

        assert reason is None
        assert facts is not None
        assert facts.modversions is False
        assert facts.bounds_source == BOUNDS_ADJACENT
        assert facts.entry_count == 0


class TestAdjacentBounds:
    """Without kallsyms the table is the gap up to the strings blob, exactly."""

    @pytest.mark.parametrize("width", [4, 8], ids=["u32", "ulong"])
    def test_a_gap_of_one_crc_per_export_is_accepted(self, tmp_path: Path, width: int) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, width=width)

        facts, reason = _carve(tmp_path, fx, arch, symbols=None, version_hint="3.10.0")

        assert reason is None
        assert facts is not None
        assert facts.bounds_source == BOUNDS_ADJACENT
        assert facts.layout == (LAYOUT_ABS64 if width == 8 else LAYOUT_ABS32)
        assert dict(facts.crcs) == fx.expected
        assert facts.table_start_phys == fx.crc_phys

    def test_a_blob_start_swept_a_few_bytes_early_is_tolerated(self, tmp_path: Path) -> None:
        # The blob regex can glue a trailing CRC byte onto the first name, so
        # the recorded blob start may sit a little *before* the table's end.
        arch = _ARCHES[0]
        fx = _fixture(arch, strings_gap=-3)

        facts, reason = _carve(tmp_path, fx, arch, symbols=None)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected

    def test_a_gap_that_is_not_one_crc_per_export_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, strings_gap=100)
        array_end = _ARRAY_PHYS + (_N_PLAIN + _N_GPL) * _STRIDE

        facts, reason = _carve(tmp_path, fx, arch, symbols=None)

        assert facts is None
        assert reason == KCRCTAB_NOT_ADJACENT_WARNING.format(
            fx.ksymtab.strings_start - array_end, _N_PLAIN + _N_GPL
        )

    def test_no_run_boundary_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        unsplit = replace(fx.ksymtab, gpl_boundary=None)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=unsplit, symbols=None)

        assert facts is None
        assert reason == KCRCTAB_NO_BOUNDARY_WARNING

    def test_bounds_without_a_delta_fall_back_to_adjacent(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, va_pa_delta=None)

        assert reason is None
        assert facts is not None
        assert facts.bounds_source == BOUNDS_ADJACENT

    def test_incomplete_bounds_fall_back_to_adjacent(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        seven = {k: v for k, v in fx.symbols.items() if k != "__stop___kcrctab_gpl"}

        facts, reason = _carve(tmp_path, fx, arch, symbols=seven)

        assert reason is None
        assert facts is not None
        assert facts.bounds_source == BOUNDS_ADJACENT


class TestContentGates:
    """What is read has to look like a CRC table before it is believed."""

    def test_a_zero_heavy_table_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        values = _crc_values(_N_PLAIN + _N_GPL)
        values[0] = values[1] = 0
        fx = _fixture(arch, values=values)

        facts, reason = _carve(tmp_path, fx, arch)

        assert facts is None
        assert reason == KCRCTAB_ZERO_HEAVY_WARNING.format(2, _N_PLAIN + _N_GPL, 0.99)

    def test_a_duplicate_heavy_table_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        values = _crc_values(_N_PLAIN + _N_GPL)
        values[5] = values[6] = values[7] = values[0]
        fx = _fixture(arch, values=values)

        facts, reason = _carve(tmp_path, fx, arch)

        assert facts is None
        assert reason == KCRCTAB_DUPLICATE_HEAVY_WARNING.format(3, _N_PLAIN + _N_GPL, 0.01)

    def test_a_hole_at_an_unexported_slot_is_merely_unpaired(self, tmp_path: Path) -> None:
        # The anchor's slot reads back as "" -- so as far as the facts know it
        # is not exported at all. No anchor rule can fire on a name the
        # export table does not carry; the slot is one unpaired CRC.
        arch = _ARCHES[0]
        names = list(_names())
        names[names.index("init_task")] = ""
        fx = _fixture(arch, names=names)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert facts.unpaired == 1
        assert "init_task" not in facts.crcs

    def test_an_exported_anchor_left_unpaired_declines(self, tmp_path: Path) -> None:
        # The facts name `init_task`, but at an address outside both
        # kallsyms-bounded runs, so no CRC slot receives it: decline, because
        # a table that cannot certify `task_struct` is not evidence.
        arch = _ARCHES[0]
        fx = _fixture(arch)
        outside = replace(
            fx.ksymtab,
            table_start=_ARRAY_PHYS - 64 * _STRIDE,
            ordered_names=("init_task",) + ("",) * 63,
            entry_count=64,
            gpl_boundary=None,
        )

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=outside)

        assert facts is None
        assert reason == KCRCTAB_ANCHOR_UNPAIRED_WARNING.format("init_task")

    def test_an_absent_module_layout_is_not_a_decline(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        names = tuple(n if n != "module_layout" else "a_zzz" for n in _names())
        fx = _fixture(arch, names=names)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert "module_layout" not in facts.crcs

    def test_no_ordered_names_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        unnamed = replace(fx.ksymtab, ordered_names=(), gpl_boundary=None)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=unnamed)

        assert facts is None
        assert reason == KCRCTAB_NO_NAMES_WARNING


class TestPrimitives:
    """The two arithmetic helpers, pinned directly."""

    def test_as_s32(self) -> None:
        assert _as_s32(0) == 0
        assert _as_s32(0x7FFF_FFFF) == 0x7FFF_FFFF
        assert _as_s32(0x8000_0000) == -(1 << 31)
        assert _as_s32(0xFFFF_FFFF) == -1
        assert _as_s32(0x1_0000_0005) == 5

    def test_align_up(self) -> None:
        assert _align_up(0, 4) == 0
        assert _align_up(1, 4) == 4
        assert _align_up(4, 4) == 4
        assert _align_up(9, 8) == 16


class TestKallsymsNames:
    """``__ksymtab_<name>`` symbols name the slots with no carve at all.

    This is the regime the step exists for: ``KALLSYMS_ALL=y`` and no
    ``__ksymtab`` carve (cost-gated away) or an unnamed one (no delta). The
    symbols are placed by index within each kallsyms-bounded run, the
    stride is derived from them when no carve says otherwise, and the delta
    is vouched for by reading the entries back before any CRC is read.
    """

    def test_kallsyms_names_pair_every_export_without_a_carve(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.names_source == NAMES_KALLSYMS
        assert facts.bounds_source == BOUNDS_KALLSYMS
        assert facts.unpaired == 0

    def test_an_unnamed_located_carve_lends_its_stride(self, tmp_path: Path) -> None:
        # The ksymtab rung located a table but named nothing: its layout
        # still fixes the stride, and kallsyms names the slots.
        arch = _ARCHES[1]
        fx = _fixture(arch, exports=True)
        unnamed = replace(fx.ksymtab, ordered_names=(), gpl_boundary=None)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=unnamed)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.names_source == NAMES_KALLSYMS

    def test_both_sources_agree_and_the_carve_is_preferred(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.names_source == NAMES_KSYMTAB_CARVE

    def test_kallsyms_fills_a_hole_the_carve_left(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        names = list(fx.ksymtab.ordered_names)
        names[3] = ""
        holed = replace(fx.ksymtab, ordered_names=tuple(names))

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=holed)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.unpaired == 0
        assert facts.names_source == NAMES_KSYMTAB_CARVE

    def test_a_disagreement_between_the_sources_refuses(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        names = list(fx.ksymtab.ordered_names)
        names[2] = "not_the_export"
        wrong = replace(fx.ksymtab, ordered_names=tuple(names))

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=wrong)

        assert facts is None
        assert reason == KCRCTAB_NAMES_DISAGREE_WARNING.format(
            2, "ksymtab", "not_the_export", fx.ksymtab.ordered_names[2]
        )

    def test_a_symbol_off_the_stride_refuses(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        off = {**fx.symbols, "__ksymtab_a_003": fx.symbols["__ksymtab_a_003"] + 3}
        expected = KCRCTAB_STRIDE_WARNING.format(_N_PLAIN, "ksymtab", _N_PLAIN * _STRIDE)

        # Stride derived from the symbols (no carve), and stride fixed by a carve.
        assert _carve(tmp_path, fx, arch, ksymtab=None, symbols=off) == (None, expected)
        assert _carve(tmp_path, fx, arch, symbols=off) == (None, expected)

    def test_a_wrong_delta_is_refused_before_anything_is_read(self, tmp_path: Path) -> None:
        # Off by one page: the content gates would pass whatever random words
        # sit there, so the entries themselves have to vouch for the delta.
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        wrong = fx.delta + 0x1000

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None, va_pa_delta=wrong)

        assert facts is None
        # The first sampled entry (lowest name) already fails to read back.
        assert reason == KCRCTAB_DELTA_UNVOUCHED_WARNING.format(wrong, "ksymtab", "a_000")

    def test_names_without_a_delta_decline_rather_than_read(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None, va_pa_delta=None)

        assert facts is None
        assert reason == KCRCTAB_NO_DELTA_WARNING.format(_N_PLAIN + _N_GPL)

    def test_no_carve_and_no_symbols_is_no_names(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None)

        assert facts is None
        assert reason == KCRCTAB_NO_NAMES_WARNING

    def test_an_empty_table_names_nothing(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        empty = {**fx.symbols}
        for name in ("__stop___kcrctab", "__start___kcrctab_gpl", "__stop___kcrctab_gpl"):
            empty[name] = fx.symbols["__start___kcrctab"]

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None, symbols=empty)

        assert reason is None
        assert facts is not None
        assert facts.modversions is False
        assert facts.names_source == NAMES_NONE


# ---------------------------------------------------------------------------
# The classic pointer-pair export array, the two read refusals, and the
# helpers that replaced the width and stride literals with the port's data.
# ---------------------------------------------------------------------------


def _bounds_at_stride(
    delta: int, boundary: int, n: int, crc_phys: int, width: int, stride: int
) -> dict[str, int]:
    """`_bounds` for an export array of *stride*-byte entries."""
    array = _ARRAY_PHYS + delta
    crc = crc_phys + delta
    return {
        "__start___ksymtab": array,
        "__stop___ksymtab": array + boundary * stride,
        "__start___ksymtab_gpl": array + boundary * stride,
        "__stop___ksymtab_gpl": array + n * stride,
        "__start___kcrctab": crc,
        "__stop___kcrctab": crc + boundary * width,
        "__start___kcrctab_gpl": crc + boundary * width,
        "__stop___kcrctab_gpl": crc + n * width,
    }


def _plant_pointer_pairs(
    arch: ArchDefinition, names: Sequence[str], delta: int
) -> dict[int, bytes]:
    """An ``abs64`` ``kernel_symbol`` array: ``(value, name)`` pointers in the runtime frame."""
    ptr = struct.Struct(arch.pointer_format)
    blob = bytearray(b"\x00")
    table = b""
    for name in names:
        table += ptr.pack(0) + ptr.pack(_NAMES_PHYS + len(blob) + delta)
        blob += name.encode("ascii") + b"\x00"
    return {_ARRAY_PHYS: table, _NAMES_PHYS: bytes(blob)}


def _abs64_fixture(arch: ArchDefinition, *, width: int = 4) -> _Fixture:
    """`_fixture` for a pre-4.19 export array: two pointers per entry.

    The array is planted for real, because the pointer-pair stride is only
    reached through the delta vouch and the kallsyms name source, both of
    which read the entries back through the ``abs64`` decoder.
    """
    names = _names()
    n, stride = len(names), arch.pointer_size * 2
    crc_phys = _align_up(_ARRAY_PHYS + n * stride, width)
    delta = image_va_floor(arch) - _ARRAY_PHYS
    values = _crc_values(n)
    patches = _plant(arch, crc_phys, width, values, relative=False)
    patches.update(_plant_pointer_pairs(arch, names, delta))
    symbols = {
        **_bounds_at_stride(delta, _N_PLAIN, n, crc_phys, width, stride),
        **{f"__ksymtab_{name}": _ARRAY_PHYS + i * stride + delta for i, name in enumerate(names)},
    }
    ksymtab = KsymtabFacts(
        symbols={},
        entry_count=n,
        layout=KSYMTAB_LAYOUT_ABS64,
        strings_start=crc_phys + n * width,
        strings_end=crc_phys + n * width + 4096,
        table_start=_ARRAY_PHYS,
        va_pa_delta=delta,
        ordered_names=names,
        gpl_boundary=_N_PLAIN,
    )
    expected = dict(zip(names, values, strict=True))
    return _Fixture(patches, ksymtab, symbols, delta, expected, crc_phys, width)


class TestPointerPairStride:
    """The pre-4.19 ``(value, name)`` pointer-pair export array, two pointers wide."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_kallsyms_names_vouch_the_delta_through_the_name_pointer(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        fx = _abs64_fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.names_source == NAMES_KALLSYMS
        assert facts.bounds_source == BOUNDS_KALLSYMS

    def test_a_located_abs64_carve_lends_the_same_stride(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _abs64_fixture(arch)

        facts, reason = _carve(tmp_path, fx, arch)

        assert reason is None
        assert facts is not None
        assert dict(facts.crcs) == fx.expected
        assert facts.names_source == NAMES_KSYMTAB_CARVE

    def test_a_wrong_delta_fails_the_pointer_reading_too(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _abs64_fixture(arch)
        wrong = fx.delta + 0x1000

        facts, reason = _carve(tmp_path, fx, arch, ksymtab=None, va_pa_delta=wrong)

        assert facts is None
        assert reason == KCRCTAB_DELTA_UNVOUCHED_WARNING.format(wrong, "ksymtab", "a_000")


class TestReadRefusals:
    """A table is bounded before it is read, and an unreadable one declines."""

    def test_a_table_past_the_size_bound_is_not_read(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        run = _Run(names=("",) * (_MAX_TABLE_BYTES // 4 + 1), table_phys=0, entry_size=4)

        with MemoryDump(_write_dump(tmp_path, {})) as dump:
            words, reason = _read_words(dump, arch, LAYOUT_ABS32, run)

        assert words is None
        assert reason == KCRCTAB_TOO_LARGE_WARNING.format(run.span, _MAX_TABLE_BYTES)

    def test_a_table_past_the_end_of_the_dump_declines(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch)
        end_phys = _DUMP_SIZE - 16
        crc = end_phys + fx.delta
        moved = {
            **fx.symbols,
            "__start___kcrctab": crc,
            "__stop___kcrctab": crc + _N_PLAIN * 4,
            "__start___kcrctab_gpl": crc + _N_PLAIN * 4,
            "__stop___kcrctab_gpl": crc + (_N_PLAIN + _N_GPL) * 4,
        }

        facts, reason = _carve(tmp_path, fx, arch, symbols=moved)

        assert facts is None
        assert reason == KCRCTAB_UNREADABLE_WARNING.format(_N_PLAIN * 4, end_phys)


class TestArchDerivedWidths:
    """Entry widths and strides are the port's data, never literals."""

    def test_crc_widths_are_u32_and_the_pointer(self) -> None:
        assert _crc_widths(X86_64Arch()) == (4, 8)
        assert _crc_widths(AArch64Arch()) == (4, 8)
        assert _crc_widths(X86_32Arch()) == (4,)

    def test_strides_by_layout_come_from_kernel_symbol_size(self) -> None:
        assert _strides_by_layout(X86_64Arch()) == {
            LAYOUT_PREL32_V2: 8,
            LAYOUT_PREL32_V3: 12,
            KSYMTAB_LAYOUT_ABS64: 16,
        }
        assert _strides_by_layout(X86_32Arch()) == {
            LAYOUT_PREL32_V2: 8,
            LAYOUT_PREL32_V3: 12,
            KSYMTAB_LAYOUT_ABS64: 8,
        }

    def test_entry_width_accepts_only_the_port_widths(self) -> None:
        arch = X86_64Arch()
        assert _entry_width(arch, 0, 5, "kcrctab") == (0, None)
        assert _entry_width(arch, 20, 5, "kcrctab") == (4, None)
        assert _entry_width(arch, 40, 5, "kcrctab") == (8, None)
        mismatch = KCRCTAB_COUNT_MISMATCH_WARNING.format(30, 5, "kcrctab")
        assert _entry_width(arch, 30, 5, "kcrctab") == (0, mismatch)
        # Eight bytes per export is no width at all on a 32-bit port.
        wide = KCRCTAB_COUNT_MISMATCH_WARNING.format(40, 5, "kcrctab_gpl")
        assert _entry_width(X86_32Arch(), 40, 5, "kcrctab_gpl") == (0, wide)

    def test_layout_for_reads_the_ulong_width_off_the_port(self) -> None:
        assert _layout_for(8, X86_64Arch(), None) == (LAYOUT_ABS64, None)
        assert _layout_for(4, X86_64Arch(), None) == (LAYOUT_ABS32, None)
        # On a 32-bit port a 4-byte entry is both widths and decodes as abs32.
        assert _layout_for(4, X86_32Arch(), None) == (LAYOUT_ABS32, None)


class TestNameCandidates:
    """Where a ``kernel_symbol`` keeps its name, per stride, via the ksymtab decoders."""

    def test_a_prel32_stride_resolves_the_name_self_relatively(self) -> None:
        arch = X86_64Arch()
        v3 = struct.pack(arch.struct_format("iii"), -100, 0x40, 0)
        assert _name_candidates(arch, v3, 0x1000, 12, 0) == [0x1000 + 4 + 0x40]
        v2 = struct.pack(arch.struct_format("ii"), -100, -8)
        assert _name_candidates(arch, v2, 0x1000, 8, 0) == [0x1000 + 4 - 8]

    def test_a_pointer_pair_stride_resolves_the_name_through_the_delta(self) -> None:
        arch = X86_64Arch()
        ptr = struct.Struct(arch.pointer_format)
        raw = ptr.pack(0xFFFF_FFFF_8100_0000) + ptr.pack(0xFFFF_FFFF_8120_0000)
        delta = 0xFFFF_FFFF_8000_0000
        assert _name_candidates(arch, raw, 0x1000, 16, delta) == [0x120_0000]

    def test_on_a_32_bit_port_eight_bytes_is_read_both_ways(self) -> None:
        arch = X86_32Arch()
        raw = struct.pack(arch.struct_format("ii"), 0, 0x10)
        assert _name_candidates(arch, raw, 0x1000, 8, 8) == [0x1000 + 4 + 0x10, 0x10 - 8]

    def test_an_unknown_stride_offers_nothing(self) -> None:
        assert _name_candidates(X86_64Arch(), b"\x00" * 20, 0x1000, 20, 0) == []

    def test_an_entry_outside_the_dump_names_nothing(self, tmp_path: Path) -> None:
        with MemoryDump(_write_dump(tmp_path, {})) as dump:
            assert _entry_names(dump, X86_64Arch(), _DUMP_SIZE, 12, 0, "init_task") is False


class TestSplitHelpers:
    """The pieces `_resolve` and `_locate_by_kallsyms` were split into."""

    def test_facts_records_the_pairing(self) -> None:
        table = _Table((_Run(("a", ""), 0x40, 4),), 4, 0x40)

        facts = _facts(table, LAYOUT_ABS32, BOUNDS_KALLSYMS, {"a": 7}, 1)

        assert dict(facts.crcs) == {"a": 7}
        assert (facts.entry_count, facts.layout) == (2, LAYOUT_ABS32)
        assert facts.bounds_source == BOUNDS_KALLSYMS
        assert (facts.names_source, facts.table_start_phys) == (NAMES_KSYMTAB_CARVE, 0x40)
        assert (facts.unpaired, facts.modversions, facts.provenance) == (1, True, PROVENANCE)

    def test_kallsyms_slots_name_a_run_and_count_its_entries(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        gpl = ("__start___ksymtab_gpl", "__stop___ksymtab_gpl")

        with MemoryDump(_write_dump(tmp_path, fx.patches)) as dump:
            slots, reason = _kallsyms_slots(
                dump, arch, None, fx.symbols, fx.delta, _export_symbols(fx.symbols), gpl
            )

        assert reason is None
        assert slots == (fx.ksymtab.ordered_names[_N_PLAIN:], NAMES_KALLSYMS, _N_GPL)

    def test_kallsyms_slots_refuse_a_wrong_delta(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        fx = _fixture(arch, exports=True)
        plain = ("__start___ksymtab", "__stop___ksymtab")
        wrong = fx.delta + 0x1000

        with MemoryDump(_write_dump(tmp_path, fx.patches)) as dump:
            slots, reason = _kallsyms_slots(
                dump, arch, None, fx.symbols, wrong, _export_symbols(fx.symbols), plain
            )

        assert slots is None
        assert reason == KCRCTAB_DELTA_UNVOUCHED_WARNING.format(wrong, "ksymtab", "a_000")

    def test_read_in_segment_answers_from_the_snapshot(self, tmp_path: Path) -> None:
        with MemoryDump(_write_dump(tmp_path, {0x100: b"\x01\x02\x03\x04"})) as dump:
            segments = SegmentIndex.of(dump)
            assert _read_in_segment(dump, segments, 0x100, 4) == b"\x01\x02\x03\x04"
            assert _read_in_segment(dump, segments, -4, 4) is None
            assert _read_in_segment(dump, segments, _DUMP_SIZE + 0x100, 4) is None
