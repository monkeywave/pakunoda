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
absolute layout self-derives its delta and emits in full. Fourth, a delta that
is merely *self-consistent* is not yet correct: one that folds many entries onto
a single token passes every per-entry test while spelling one symbol, so the
names a run really reads back must clear a floor of their own before any of them
is published -- and when the run's own location was computed through that delta,
as an absolute-layout name gate always is, the extent falls with the names.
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
    KSYMTAB_BAD_DELTA_WARNING,
    KSYMTAB_NO_DELTA_WARNING,
    KSYMTAB_NO_STRINGS_WARNING,
    KSYMTAB_NO_TABLE_WARNING,
    KSYMTAB_UNSOUND_DELTA_WARNING,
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
_RIVAL_TABLE_PHYS = 0x5_0000  # a second table in the same search window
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


def _tokens(count: int, *, repeated_from: int | None = None) -> list[str]:
    """A token list opening with real export anchors, padded to *count* names.

    *repeated_from*, when set, makes every token from that index on spell one
    identifier. The tokens keep their own distinct offsets in the blob, so the
    entries pointing at them look distinct to any test done on addresses alone
    and collapse only once the names are actually read back. The anchors must
    stay unique or the blob would no longer be findable.
    """
    names = ["jiffies", "printk", "system_wq", "module_layout"]
    names += [f"exported_sym_{i}" for i in range(count - len(names))]
    if repeated_from is not None:
        names[repeated_from:] = ["repeated_name"] * (count - repeated_from)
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
    off_ram_entry: int | None = None,
    trailing_valid: int = 0,
    collapse_names_from: int | None = None,
    repeated_from: int | None = None,
    table_phys: int = _TABLE_PHYS,
) -> _Built:
    """Lay out a strings blob and a ``__ksymtab`` array for *n* exports.

    The image delta is fixed so the lowest export value maps to the kernel-image
    floor. Two knobs break a single entry, one per half of what an entry must
    satisfy: *mid_token_entry* aims its name one byte past a token start, and
    *off_ram_entry* gives it a value that is a perfectly plausible kernel-image
    address but resolves to a physical offset past the end of the dump. Either
    way *trailing_valid* adds well-formed entries after the broken one, to prove
    the run stops at the rejection rather than resuming past it.

    The two degenerate shapes a wrong delta produces each get a knob, because
    they fail different tests. *collapse_names_from* aims every entry from that
    index at the *first* token, so the entries stay individually valid while the
    addresses they name stop being distinct -- the shape that put one glibc
    symbol into a CentOS profile from a fifteen-entry run. *repeated_from* keeps
    the addresses distinct and repeats the token *text* instead, which no test
    done on addresses alone can see. *table_phys* moves the array so two rival
    tables can share one dump.
    """
    floor = arch.kernel_image_va_floor
    delta = floor - _TABLE_PHYS  # value_va == floor  <=>  value_phys == _TABLE_PHYS
    entry_size = arch.pointer_size * 2 if layout == LAYOUT_ABS64 else _PREL32_ENTRY[layout]

    tokens = _tokens(max(64, n + 4), repeated_from=repeated_from)
    blob, token_starts = _build_strings(tokens)
    patches: dict[int, bytes] = {_STRINGS_PHYS: blob}

    expected: dict[str, int] = {}
    table = bytearray()
    # Whichever knob is set names the index at which the run must stop.
    stop_at = mid_token_entry if mid_token_entry is not None else off_ram_entry
    total = n + (0 if stop_at is None else trailing_valid)
    for i in range(total):
        entry_phys = table_phys + i * entry_size
        value_va = floor + (i + 1) * 0x1000
        if off_ram_entry is not None and i == off_ram_entry:
            value_va = floor + _DUMP_SIZE  # in the image window, past real RAM
        value_phys = value_va - delta
        collapsed = collapse_names_from is not None and i >= collapse_names_from
        name_index = 0 if collapsed else i
        name_phys = token_starts[name_index]
        if mid_token_entry is not None and i == mid_token_entry:
            name_phys += 1  # one byte into the token: not a token start
        name_va = name_phys + delta
        table += _encode_entry(
            layout, arch, endian, value_va=value_va, name_va=name_va,
            value_phys=value_phys, name_phys=name_phys, entry_phys=entry_phys,
        )
        if stop_at is None or i < stop_at:
            expected[tokens[name_index]] = value_va
    patches[table_phys] = bytes(table)
    entry_count = n if stop_at is None else stop_at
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
    def test_a_value_outside_real_memory_stops_the_run(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # Eight valid entries, then one whose value is a perfectly good
        # kernel-image virtual address that resolves to a physical offset past
        # the end of the dump, then three more valid ones. A plausible virtual
        # address is not on its own evidence of an export: the byte it names
        # has to exist. The known-delta gate used to test only the virtual half,
        # which let a delta place every export outside memory unchallenged.
        built = _build(
            LAYOUT_PREL32_V2, arch, n=8, off_ram_entry=8, trailing_valid=3,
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


class TestNamingFloor:
    """A self-consistent delta must also be able to name what it found.

    Every test in this class encodes entries that individually pass every
    per-entry gate -- each name resolves onto a real token boundary, each value
    lands in the kernel image -- and differ only in how many distinct symbols
    the run finally spells. That is the one axis on which a correct delta and a
    coincidental one separate: the kernel gives every export a unique name, so a
    real table names nearly every entry, while a wrong delta either folds them
    together or catches only a scattered handful.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_delta_folding_every_name_onto_one_token_is_not_a_table(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # The measured failure, reproduced: fifteen entries whose names all
        # resolve to one token. Every entry validates, the run clears the
        # eight-entry floor, and the whole thing spells a single symbol. The
        # delta search must reject the hypothesis outright rather than let an
        # arbitrarily long run of one repeated name win on length.
        built = _build(LAYOUT_ABS64, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_self_derived_delta_spelling_too_few_names_publishes_nothing(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # Distinct token addresses, repeated token text: the arithmetic
        # pre-filter inside the delta search cannot see this collapse, so the
        # names actually read back are what refuses it. Nothing survives --
        # a self-derived delta was confirmed by the very run it cannot name,
        # so its extent and layout are no more trustworthy than the delta.
        built = _build(LAYOUT_ABS64, arch, n=15, repeated_from=4)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_UNSOUND_DELTA_WARNING.format(15, LAYOUT_ABS64, 5)

    def test_a_supplied_delta_that_names_one_symbol_keeps_only_the_extent(
        self, tmp_path: Path,
    ) -> None:
        # A PREL32 entry's *name* resolves self-relatively and never touches the
        # delta, so a bad supplied delta discredits the names without taking the
        # location with them: the extent is still reported, with nothing named.
        # The delta does reach the value half of the gate, so the reported count
        # is only as good as the refused delta made it -- see
        # `_extent_rests_on_delta`.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert facts.entry_count == 15
        assert facts.layout == LAYOUT_PREL32_V2
        assert facts.table_start == _TABLE_PHYS
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(15, LAYOUT_PREL32_V2, 1)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_abs64_run_located_by_a_supplied_delta_falls_with_it(
        self, tmp_path: Path, arch: ArchDefinition,
    ) -> None:
        # The counterpart of the case above, on the layout that has no delta-free
        # half: an abs64 name gate is `name_va - delta` tested against the token
        # set, so the supplied delta that cannot name this run is also the only
        # reason the run was ever located. Nothing may be published -- least of
        # all the refuted delta itself, which the pipeline carries on into
        # `_attempt_modules_symbol` whenever `va_pa_delta` is set.
        built = _build(LAYOUT_ABS64, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is None
        assert refusal == KSYMTAB_UNSOUND_DELTA_WARNING.format(15, LAYOUT_ABS64, 1)

    def test_a_table_naming_exactly_half_its_entries_is_still_published(
        self, tmp_path: Path,
    ) -> None:
        # The floor must not be quietly tightened later: eight distinct names
        # out of sixteen entries is the least a table may name and still be
        # believed, and this pins that boundary from the passing side.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=16, collapse_names_from=8)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 16
        assert len(facts.symbols) == 8
        assert dict(facts.symbols) == built.expected

    def test_one_entry_past_the_majority_fails_the_fractional_half(
        self, tmp_path: Path,
    ) -> None:
        # The same eight names, one more unnamed entry: 8 of 17 is no longer a
        # majority, so this is the failing side of the boundary above.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=17, collapse_names_from=8)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(17, LAYOUT_PREL32_V2, 8)

    def test_the_absolute_half_refuses_a_majority_that_is_only_seven_names(
        self, tmp_path: Path,
    ) -> None:
        # Seven names out of fourteen entries clears the fractional half exactly
        # and still fails, because a handful of coincidental hits is what a
        # scattering wrong delta looks like however short the run around it is.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=14, collapse_names_from=7)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(14, LAYOUT_PREL32_V2, 7)


class TestCrossLayoutVote:
    """Two decodable layouts in one image: the longer run takes the record."""

    def test_the_longer_of_two_competing_layouts_wins(
        self, tmp_path: Path,
    ) -> None:
        # A nine-entry v3 table and a twenty-entry v2 table share one dump and
        # one strings blob, both inside the table-search window. Run length is
        # the only thing that separates them, and the record must follow it.
        arch = X86_64Arch()
        short = _build(LAYOUT_PREL32_V3, arch, n=9, table_phys=_TABLE_PHYS)
        long_run = _build(LAYOUT_PREL32_V2, arch, n=20, table_phys=_RIVAL_TABLE_PHYS)
        patches = {**short.patches, **long_run.patches}

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=short.delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_PREL32_V2
        assert facts.entry_count == 20
        assert facts.table_start == _RIVAL_TABLE_PHYS
        assert dict(facts.symbols) == long_run.expected

    def test_the_vote_follows_run_length_and_not_the_order_layouts_are_tried(
        self, tmp_path: Path,
    ) -> None:
        # The same two tables with their sizes swapped. Layouts are checked in a
        # fixed internal order, so if that order leaked into the verdict one of
        # this pair would fail; both must name the twenty-entry table.
        arch = X86_64Arch()
        long_run = _build(LAYOUT_PREL32_V3, arch, n=20, table_phys=_TABLE_PHYS)
        short = _build(LAYOUT_PREL32_V2, arch, n=9, table_phys=_RIVAL_TABLE_PHYS)
        patches = {**short.patches, **long_run.patches}

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=short.delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_PREL32_V3
        assert facts.entry_count == 20
        assert facts.table_start == _TABLE_PHYS
