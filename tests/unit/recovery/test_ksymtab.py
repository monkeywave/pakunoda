"""Tests for the profile-free ``__ksymtab`` carve.

The property pinned here is round-trip recovery of exported symbols from raw
bytes with no BTF, no kallsyms, and no page-table translator: given a strings
blob and a correctly encoded ``__ksymtab`` array laid out at chosen physical
offsets, the carve must recover exactly the ``{name: value_va}`` pairs that
were encoded, and it must decline -- never guess -- when the evidence is short.

Three things carry the weight, one test class each. First, the three historical
``struct kernel_symbol`` layouts each decode differently, and the carve must
pick whichever gives the longest run; every happy-path case is parametrized over
all three layouts and both supported architectures so the self-relative
arithmetic is exercised for real against a genuine ``MemoryDump``. Second, an
entry is real only when its resolved name lands exactly on a token boundary and
its value points into the kernel image, so a name that lands mid-token and a
run one entry short of the floor must both be refused. Third, the two PREL32
layouts cannot name an address without an external delta, so with none supplied
the carve reports the table's existence and declines to emit -- while the
absolute layout self-derives its delta and emits in full.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.ksymtab import (
    KSYMTAB_NO_DELTA_WARNING,
    KSYMTAB_NO_STRINGS_WARNING,
    KSYMTAB_NO_TABLE_WARNING,
    LAYOUT_ABS64,
    LAYOUT_PREL32_V2,
    LAYOUT_PREL32_V3,
    PROVENANCE,
    KsymtabFacts,
    carve_ksymtab,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

# Physical placement of the synthetic kernel image inside a raw dump. The table
# sits a little before the strings blob, both well inside a 1 MiB dump, so the
# 16 MiB table-search window clamps to the dump start and still contains both.
_TABLE_PHYS = 0x4_0000
_STRINGS_PHYS = 0x8_0000
_DUMP_SIZE = 0x10_0000

#: Entry size in bytes per layout (abs64 is two pointers, filled in per arch).
_PREL32_ENTRY = {LAYOUT_PREL32_V2: 8, LAYOUT_PREL32_V3: 12}

_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]
_PREL32_LAYOUTS = [LAYOUT_PREL32_V2, LAYOUT_PREL32_V3]
_ALL_LAYOUTS = [LAYOUT_ABS64, LAYOUT_PREL32_V2, LAYOUT_PREL32_V3]


@dataclass(frozen=True)
class _Built:
    """A synthetic dump plus what the carve should recover from it."""

    patches: dict[int, bytes]
    delta: int
    expected: dict[str, int]
    entry_count: int


def _tokens(count: int) -> list[str]:
    """A token list opening with real export anchors, padded to *count* names."""
    names = ["jiffies", "printk", "system_wq", "module_layout"]
    names += [f"exported_sym_{i}" for i in range(count - len(names))]
    return names


def _build_strings(tokens: list[str]) -> tuple[bytes, list[int]]:
    """Encode a ``__ksymtab_strings`` blob and the physical start of each token.

    A single leading NUL precedes the first token so its anchor is framed by a
    NUL on both sides, exactly as it sits in a real ``.rodata`` run.
    """
    data = bytearray(b"\x00")
    starts: list[int] = []
    for token in tokens:
        starts.append(_STRINGS_PHYS + len(data))
        data += token.encode("ascii") + b"\x00"
    return bytes(data), starts


def _encode_entry(
    layout: str, arch: ArchDefinition, endian: str, *, value_va: int, name_va: int,
    value_phys: int, name_phys: int, entry_phys: int,
) -> bytes:
    """Encode one ``struct kernel_symbol`` in *layout*, self-relative where needed."""
    if layout == LAYOUT_ABS64:
        return struct.pack(f"{endian}QQ", value_va, name_va)
    value_off = value_phys - entry_phys
    name_off = name_phys - (entry_phys + 4)
    if layout == LAYOUT_PREL32_V2:
        return struct.pack(f"{endian}ii", value_off, name_off)
    return struct.pack(f"{endian}iii", value_off, name_off, 0)


def _build(
    layout: str,
    arch: ArchDefinition,
    *,
    n: int = 10,
    endian: str = "<",
    mid_token_entry: int | None = None,
    trailing_valid: int = 0,
) -> _Built:
    """Lay out a strings blob and a ``__ksymtab`` array for *n* exports.

    The image delta is fixed so the lowest export value maps to the kernel-image
    floor. *mid_token_entry*, when set, aims that entry's name one byte past a
    token start so the carve must reject it; *trailing_valid* adds well-formed
    entries after it to prove the run stops at the rejection rather than resuming.
    """
    floor = arch.kernel_image_va_floor
    delta = floor - _TABLE_PHYS  # value_va == floor  <=>  value_phys == _TABLE_PHYS
    entry_size = arch.pointer_size * 2 if layout == LAYOUT_ABS64 else _PREL32_ENTRY[layout]

    tokens = _tokens(max(64, n + 4))
    blob, token_starts = _build_strings(tokens)
    patches: dict[int, bytes] = {_STRINGS_PHYS: blob}

    expected: dict[str, int] = {}
    table = bytearray()
    total = n + (0 if mid_token_entry is None else trailing_valid)
    for i in range(total):
        entry_phys = _TABLE_PHYS + i * entry_size
        value_va = floor + (i + 1) * 0x1000
        value_phys = value_va - delta
        name_phys = token_starts[i]
        if mid_token_entry is not None and i == mid_token_entry:
            name_phys += 1  # one byte into the token: not a token start
        name_va = name_phys + delta
        table += _encode_entry(
            layout, arch, endian, value_va=value_va, name_va=name_va,
            value_phys=value_phys, name_phys=name_phys, entry_phys=entry_phys,
        )
        if mid_token_entry is None or i < mid_token_entry:
            expected[tokens[i]] = value_va
    patches[_TABLE_PHYS] = bytes(table)
    entry_count = n if mid_token_entry is None else mid_token_entry
    return _Built(patches, delta, expected, entry_count)


def _write_dump(tmp_path: Path, patches: dict[int, bytes]) -> Path:
    """Write a zero-filled raw dump with *patches* applied by physical offset."""
    buf = bytearray(_DUMP_SIZE)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    return path


def _carve(
    tmp_path: Path, patches: dict[int, bytes], arch: ArchDefinition,
    *, va_pa_delta: int | None,
) -> tuple[KsymtabFacts | None, str | None]:
    path = _write_dump(tmp_path, patches)
    with MemoryDump(path) as dump:
        return carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=va_pa_delta)


class TestRoundTripRecovery:
    """A correctly encoded table round-trips to its exact ``{name: value_va}``."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_a_valid_table_recovers_every_export_on_each_arch_and_layout(
        self, tmp_path: Path, arch: ArchDefinition, layout: str,
    ) -> None:
        built = _build(layout, arch, n=12)
        # abs64 self-derives its delta; the PREL32 layouts are handed one.
        passed = None if layout == LAYOUT_ABS64 else built.delta

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=passed)

        assert refusal is None
        assert facts is not None
        assert facts.layout == layout
        assert facts.entry_count == 12
        assert dict(facts.symbols) == built.expected
        # The blob's token run starts one byte past the leading NUL framing its
        # first anchor -- that boundary, not the NUL, is the recorded start.
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.table_start == _TABLE_PHYS
        assert facts.va_pa_delta == built.delta

    def test_the_provenance_tag_is_stable(self) -> None:
        assert PROVENANCE == "__ksymtab carve"


class TestValidationGates:
    """Token-boundary and run-length gates refuse rather than guess."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_name_landing_mid_token_stops_the_run(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # Eight valid entries, then one whose name lands one byte into a token,
        # then three more valid ones: the run must stop at eight, not resume.
        built = _build(
            LAYOUT_PREL32_V2, arch, n=8, mid_token_entry=8, trailing_valid=3,
        )
        facts, refusal = _carve(
            tmp_path, built.patches, arch, va_pa_delta=built.delta,
        )
        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 8
        assert dict(facts.symbols) == built.expected

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_seven_valid_entries_then_garbage_is_below_the_floor(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # A run of seven is one short of the eight-entry acceptance floor.
        built = _build(
            LAYOUT_PREL32_V2, arch, n=7, mid_token_entry=7, trailing_valid=0,
        )
        facts, refusal = _carve(
            tmp_path, built.patches, arch, va_pa_delta=built.delta,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    def test_no_strings_blob_declines_with_the_no_strings_warning(
        self, tmp_path: Path,
    ) -> None:
        # A dump with no exported-symbol anchors anywhere: nothing to carve.
        facts, refusal = _carve(
            tmp_path, {0x1000: b"no kernel strings here\x00" * 4},
            X86_64Arch(), va_pa_delta=None,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_STRINGS_WARNING.format(64)


class TestDeltaHandling:
    """The delta decides whether names can be emitted or only counted."""

    @pytest.mark.parametrize("layout", _PREL32_LAYOUTS)
    def test_prel32_without_a_delta_reports_the_table_but_emits_nothing(
        self, tmp_path: Path, layout: str,
    ) -> None:
        arch = X86_64Arch()
        built = _build(layout, arch, n=10)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal == KSYMTAB_NO_DELTA_WARNING.format(10, layout)
        assert facts is not None
        assert facts.symbols == {}
        assert facts.entry_count == 10
        assert facts.va_pa_delta is None
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_abs64_self_derives_its_delta_with_none_supplied(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        built = _build(LAYOUT_ABS64, arch, n=12)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS64
        assert facts.va_pa_delta == built.delta
        assert dict(facts.symbols) == built.expected


class TestEndiannessIsThreaded:
    """Byte order flows from the arch, not from a hardcoded prefix."""

    def test_struct_format_prefix_is_little_endian_for_both_arches(self) -> None:
        assert X86_64Arch().struct_format("i") == "<i"
        assert AArch64Arch().struct_format("i") == "<i"

    def test_a_big_endian_table_is_not_accepted_by_a_little_endian_carve(
        self, tmp_path: Path,
    ) -> None:
        # The strings blob is ASCII and endian-agnostic, so it is still located;
        # the PREL32 offsets, packed big-endian, decode to nonsense little-endian
        # and land off every token boundary, so no run validates.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=12, endian=">")

        facts, refusal = _carve(
            tmp_path, built.patches, arch, va_pa_delta=built.delta,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)
