"""Tests for the profile-free ``__bug_table`` build-fingerprint carve.

The property pinned here is round-trip recovery of a build fingerprint from raw
bytes with no BTF, no kallsyms, and -- for the relative layout -- no page-table
translator: given a ``.rodata`` region of NUL-separated source paths and a
correctly encoded ``struct bug_entry`` array laid out at chosen physical
offsets, the carve must recover exactly the ``(path, line)`` set that was
planted, and it must decline -- never fabricate a fingerprint -- when the
evidence is short, mid-string, non-source, or non-verbose.

Four things carry the weight. First, the relative-verbose layout is the common
real case and is fully delta-free; every happy-path case is parametrized over
both supported architectures so the self-relative PREL32 arithmetic is exercised
for real against a genuine ``MemoryDump``. Second, an entry is real only when
its file displacement lands on the start of a NUL-preceded source path, so a
displacement one byte into a path and a run whose targets are not source paths
must both be refused rather than fingerprinted. Third, the absolute layout can
be located from its pointers' VA ranges but its ``__FILE__`` strings can only be
read with a delta, so it recovers with one and declines without. Fourth, a
non-verbose table carries no file or line, so its existence is recorded while
its fingerprint is refused.

The module's second carve, ``__tracepoints_ptrs``, is pinned by the same
round-trip-or-decline property: a planted element array, fake ``struct
tracepoint`` records and name literals must come back as exactly the
``__tracepoint_<name>`` anchors that were planted, at their runtime struct VAs
-- and a run that is short, misaligned, badly named, or read through a wrong
delta must be declined (located-only or not-found), never partially or
fabricatedly named.
"""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.kernel_tables import (
    BUG_TABLE_NO_BUGVERBOSE_WARNING,
    BUG_TABLE_NO_DELTA_WARNING,
    BUG_TABLE_NOT_FOUND_WARNING,
    LAYOUT_ABS_VERBOSE,
    LAYOUT_REL_NONVERBOSE,
    LAYOUT_REL_VERBOSE,
    PROVENANCE,
    TP_LAYOUT_ABS,
    TP_LAYOUT_PREL32,
    TRACEPOINTS_BAD_DELTA_WARNING,
    TRACEPOINTS_NO_DELTA_WARNING,
    TRACEPOINTS_NOT_FOUND_WARNING,
    TRACEPOINTS_PROVENANCE,
    BugTableFacts,
    TracepointFacts,
    carve_bug_table,
    carve_tracepoint_anchors,
)
from tests.conftest import ARM64_39BIT_IMAGE_FLOOR, image_va_floor

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

# Physical placement of the synthetic kernel image inside a raw dump. Text, the
# bug table, and the string blob all sit well inside a 1 MiB dump so the whole
# image is one mapped segment and the self-relative arithmetic is real.
_TEXT_PHYS = 0x2_0000
_TABLE_PHYS = 0x4_0000
_STRINGS_PHYS = 0x8_0000
_DUMP_SIZE = 0x10_0000

_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]

#: A run of plausible kernel source paths, deliberately mixing build-root
#: prefixes and bare paths so the basename reduction has something to reduce.
_ENTRIES: list[tuple[str, int, int]] = [
    ("kernel/sched/core.c", 4210, 0x000),
    ("/build/linux-6.8/mm/slub.c", 3901, 0x001),
    ("fs/inode.c", 122, 0x900),  # a WARN with TAINT in the high flags byte
    ("include/linux/fs.h", 88, 0x000),
    ("net/core/dev.c", 10456, 0x002),
    ("kernel/rcu/tree.c", 2044, 0x004),
    ("drivers/base/core.c", 512, 0x000),
    ("kernel/sched/fair.c", 6001, 0x001),
    ("mm/page_alloc.c", 3, 0x000),
    ("lib/vsprintf.c", 777, 0x100),
]


def _delta_for(arch: ArchDefinition) -> int:
    """A VA/PA delta mapping ``_TEXT_PHYS`` to the kernel-image floor.

    Every planted instruction target then lands in the image window, so the
    delta-aware gates and the virtual-address keys can be exercised.
    """
    return image_va_floor(arch) - _TEXT_PHYS


def _build_strings(paths: list[str]) -> tuple[bytes, dict[str, int]]:
    """Encode a ``.rodata`` string blob and the physical start of each path.

    A single leading NUL precedes the first path so its start is framed by a NUL
    on both sides, exactly as a string sits in a real dense ``.rodata`` run.
    """
    data = bytearray(b"\x00")
    starts: dict[str, int] = {}
    for path in paths:
        if path not in starts:
            starts[path] = _STRINGS_PHYS + len(data)
            data += path.encode("ascii") + b"\x00"
    return bytes(data), starts


def _build_rel_verbose(
    entries: list[tuple[str, int, int]],
    *,
    mid_path_entry: int | None = None,
) -> dict[int, bytes]:
    """Lay out a string blob and a 12-byte relative-verbose ``bug_entry`` array.

    Each entry's displacements are self-relative on physical offsets, so the
    carve recovers them with no delta. *mid_path_entry*, when set, aims that
    entry's file displacement one byte past a path start so the NUL-preceded gate
    must reject it and stop the run there.
    """
    paths = [path for path, _, _ in entries]
    blob, path_phys = _build_strings(paths)
    table = bytearray()
    for i, (path, line, flags) in enumerate(entries):
        entry_phys = _TABLE_PHYS + i * 12
        insn_phys = _TEXT_PHYS + i * 8
        file_phys = path_phys[path]
        if mid_path_entry is not None and i == mid_path_entry:
            file_phys += 1  # one byte into the path: not a string start
        bug_disp = insn_phys - entry_phys
        file_disp = file_phys - (entry_phys + 4)
        table += struct.pack("<iiHH", bug_disp, file_disp, line, flags)
    return {_STRINGS_PHYS: blob, _TABLE_PHYS: bytes(table)}


def _build_abs_verbose(
    entries: list[tuple[str, int, int]], delta: int
) -> dict[int, bytes]:
    """Lay out a 24-byte absolute-verbose ``bug_entry`` array plus its strings.

    The instruction and file pointers are absolute VAs (physical offset plus
    *delta*), so the table is locatable from VA ranges but its strings are only
    readable by subtracting the same delta.
    """
    paths = [path for path, _, _ in entries]
    blob, path_phys = _build_strings(paths)
    table = bytearray()
    for i, (path, line, flags) in enumerate(entries):
        insn_phys = _TEXT_PHYS + i * 8
        bug_addr = insn_phys + delta
        file_va = path_phys[path] + delta
        table += struct.pack("<QQHHI", bug_addr, file_va, line, flags, 0)
    return {_STRINGS_PHYS: blob, _TABLE_PHYS: bytes(table)}


def _build_rel_nonverbose(n: int) -> dict[int, bytes]:
    """Lay out an 8-byte non-verbose relative array: displacement, flags, pad."""
    table = bytearray()
    for i in range(n):
        entry_phys = _TABLE_PHYS + i * 8
        insn_phys = _TEXT_PHYS + i * 8
        bug_disp = insn_phys - entry_phys
        table += struct.pack("<iHH", bug_disp, i % 3, 0)
    return {_TABLE_PHYS: bytes(table)}


def _write_dump(
    tmp_path: Path, patches: dict[int, bytes], size: int = _DUMP_SIZE
) -> Path:
    """Write a zero-filled raw dump with *patches* applied by physical offset."""
    buf = bytearray(size)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    return path


def _carve(
    tmp_path: Path,
    patches: dict[int, bytes],
    arch: ArchDefinition,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
) -> tuple[BugTableFacts | None, str | None]:
    path = _write_dump(tmp_path, patches)
    with MemoryDump(path) as dump:
        return carve_bug_table(
            dump, arch, PakunodaConfig(),
            va_pa_delta=va_pa_delta, va_bits=va_bits,
        )


def _planted_fingerprint(
    entries: list[tuple[str, int, int]],
) -> set[tuple[str, int]]:
    return {(path, line) for path, line, _ in entries}


class TestRelativeVerboseRoundTrip:
    """A correct relative-verbose table round-trips to its exact fingerprint."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_valid_table_recovers_every_source_line_on_each_arch(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches = _build_rel_verbose(_ENTRIES)

        facts, refusal = _carve(tmp_path, patches, arch)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_REL_VERBOSE
        assert facts.entry_count == len(_ENTRIES)
        assert set(facts.fingerprint) == _planted_fingerprint(_ENTRIES)
        assert facts.table_start == _TABLE_PHYS
        assert facts.va_pa_delta is None

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_basename_fingerprint_reduces_build_root_prefixes(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches = _build_rel_verbose(_ENTRIES)

        facts, _ = _carve(tmp_path, patches, arch)

        assert facts is not None
        # The full path keeps the /build/linux-6.8 prefix; the basename drops it.
        assert ("/build/linux-6.8/mm/slub.c", 3901) in facts.fingerprint
        assert ("slub.c", 3901) in facts.basename_fingerprint
        assert ("core.c", 4210) in facts.basename_fingerprint

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_digest_is_deterministic_across_two_carves(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches = _build_rel_verbose(_ENTRIES)

        first, _ = _carve(tmp_path, patches, arch)
        second, _ = _carve(tmp_path, patches, arch)

        assert first is not None and second is not None
        assert first.digest != ""
        assert first.digest == second.digest

    def test_the_provenance_tag_is_stable(self) -> None:
        assert PROVENANCE == "__bug_table carve"


class TestAddressToFileMap:
    """The instruction map is keyed physically, and virtually only with a delta."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_without_a_delta_only_physical_addresses_are_keyed(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches = _build_rel_verbose(_ENTRIES)

        facts, _ = _carve(tmp_path, patches, arch)

        assert facts is not None
        assert facts.address_to_file[_TEXT_PHYS] == "kernel/sched/core.c"
        # No virtual-address key exists when no delta was supplied.
        assert all(key < _DUMP_SIZE for key in facts.address_to_file)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_with_a_delta_both_physical_and_virtual_addresses_are_keyed(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        delta = _delta_for(arch)
        patches = _build_rel_verbose(_ENTRIES)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert facts.va_pa_delta == delta
        assert facts.address_to_file[_TEXT_PHYS] == "kernel/sched/core.c"
        assert facts.address_to_file[_TEXT_PHYS + delta] == "kernel/sched/core.c"


class TestValidationGatesRefuseRatherThanGuess:
    """A mid-path target, a short run, and non-source targets each refuse."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_file_displacement_landing_mid_path_stops_the_run(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Eight valid entries, then one whose file target lands one byte into a
        # path; the run must stop at eight, not swallow the mid-path entry.
        patches = _build_rel_verbose(_ENTRIES, mid_path_entry=8)

        facts, refusal = _carve(tmp_path, patches, arch)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 8
        assert set(facts.fingerprint) == _planted_fingerprint(_ENTRIES[:8])

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_seven_valid_entries_are_below_the_run_floor(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # A run of seven is one short of the eight-entry acceptance floor: the
        # eighth entry lands mid-path, leaving only seven before it.
        patches = _build_rel_verbose(_ENTRIES[:8], mid_path_entry=7)

        facts, refusal = _carve(tmp_path, patches, arch)

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_run_whose_targets_are_not_source_paths_is_not_a_fingerprint(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Every displacement is well-formed and every target is a NUL-preceded
        # string, but none ends in .c/.h, so the run is refused, not published.
        non_source = [
            (f"not_a_source_string_{i}", 100 + i, 0) for i in range(len(_ENTRIES))
        ]
        patches = _build_rel_verbose(non_source)

        facts, refusal = _carve(tmp_path, patches, arch)

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)

    def test_an_empty_dump_declines_with_the_not_found_warning(
        self, tmp_path: Path
    ) -> None:
        patches = {0x1000: b"no kernel bug table here\x00" * 4}

        facts, refusal = _carve(tmp_path, patches, X86_64Arch())

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)


class TestNonVerboseIsLocatedButNotFingerprinted:
    """A non-verbose table records existence with an empty fingerprint."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_non_verbose_table_declines_the_fingerprint_but_records_it(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        n = 20
        patches = _build_rel_nonverbose(n)

        facts, refusal = _carve(tmp_path, patches, arch)

        assert refusal == BUG_TABLE_NO_BUGVERBOSE_WARNING.format(n)
        assert facts is not None
        assert facts.layout == LAYOUT_REL_NONVERBOSE
        assert facts.fingerprint == frozenset()
        assert facts.digest == ""
        assert facts.entry_count == n
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_short_non_verbose_run_is_not_even_located(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # The non-verbose gate is weaker (no source path to anchor on), so its
        # run floor is higher: fewer than _MIN_RUN_NONVERBOSE entries is not a
        # table, and with no verbose layout to match either the carve declines
        # outright rather than record a phantom existence.
        patches = _build_rel_nonverbose(10)  # below the 16-entry non-verbose floor

        facts, refusal = _carve(tmp_path, patches, arch)

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)


class TestAbsoluteLayoutNeedsADelta:
    """The absolute layout recovers with a delta and declines without one."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_absolute_layout_recovers_the_fingerprint_with_a_delta(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        delta = _delta_for(arch)
        patches = _build_abs_verbose(_ENTRIES, delta)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS_VERBOSE
        assert facts.entry_count == len(_ENTRIES)
        assert set(facts.fingerprint) == _planted_fingerprint(_ENTRIES)
        assert facts.address_to_file[_TEXT_PHYS] == "kernel/sched/core.c"
        assert facts.address_to_file[_TEXT_PHYS + delta] == "kernel/sched/core.c"

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_absolute_layout_without_a_delta_reports_but_declines(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        delta = _delta_for(arch)
        patches = _build_abs_verbose(_ENTRIES, delta)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == BUG_TABLE_NO_DELTA_WARNING.format(len(_ENTRIES))


#: The floor of the 39-bit aarch64 kernel-image window, from `tests.conftest`'s
#: measured-landmarks block. See `tests.unit.recovery.test_ksymtab` for why it
#: is a literal there rather than a call to `kernel_image_va_range`.
_ARM64_39BIT_IMAGE_FLOOR = ARM64_39BIT_IMAGE_FLOOR

#: The VA/PA delta a 39-bit build's image implies for this fixture's placement.
_ARM64_39BIT_DELTA = _ARM64_39BIT_IMAGE_FLOOR - _TEXT_PHYS


class TestBugTableAddressWidthWindow:
    """The address width picks the window the absolute layout gates on.

    An absolute ``bug_entry``'s ``bug_addr`` is text, so it is tested against
    the kernel-image window and nothing else. On aarch64 that window moves
    ``0x7fc000000000`` between a 39-bit and a 48-bit build, so a width-less
    carve refuses every genuine entry of an Android GKI image -- the release
    cannot rescue it, because the release only chooses a generation *within* a
    width.
    """

    def test_a_39_bit_table_is_recovered_when_the_width_is_supplied(
        self, tmp_path: Path
    ) -> None:
        arch = AArch64Arch()
        patches = _build_abs_verbose(_ENTRIES, _ARM64_39BIT_DELTA)

        facts, refusal = _carve(
            tmp_path, patches, arch,
            va_pa_delta=_ARM64_39BIT_DELTA, va_bits=39,
        )

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS_VERBOSE
        assert set(facts.fingerprint) == _planted_fingerprint(_ENTRIES)

    def test_the_same_table_is_invisible_without_the_width(
        self, tmp_path: Path
    ) -> None:
        """Today's behaviour, and the capability the width restores."""
        arch = AArch64Arch()
        patches = _build_abs_verbose(_ENTRIES, _ARM64_39BIT_DELTA)

        facts, refusal = _carve(
            tmp_path, patches, arch, va_pa_delta=_ARM64_39BIT_DELTA,
        )

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)

    def test_a_48_bit_table_is_refused_when_39_is_supplied(
        self, tmp_path: Path
    ) -> None:
        """The width cuts both ways, so it is not a widening of the window."""
        arch = AArch64Arch()
        delta = _delta_for(arch)
        patches = _build_abs_verbose(_ENTRIES, delta)

        facts, refusal = _carve(
            tmp_path, patches, arch, va_pa_delta=delta, va_bits=39,
        )

        assert facts is None
        assert refusal == BUG_TABLE_NOT_FOUND_WARNING.format(8)


class TestEndiannessIsThreaded:
    """Byte order flows from the arch, not from a hardcoded prefix."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_struct_format_prefix_is_little_endian_for_both_arches(
        self, arch: ArchDefinition
    ) -> None:
        assert arch.struct_format("i") == "<i"
        assert arch.struct_format("H") == "<H"


class TestReadSourcePathProbeRungs:
    """The NUL-probe refusal rungs that stayed behind the shared ASCII ladder."""

    def test_the_dump_origin_and_an_unmapped_probe_both_refuse(
        self, tmp_path: Path
    ) -> None:
        from pakunoda.recovery import kernel_tables

        path = _write_dump(tmp_path, {})
        with MemoryDump(path) as dump:
            # Physical 0 and 1 can never start a NUL-preceded string: the
            # preceding-byte probe would need a byte before the dump begins.
            assert kernel_tables._read_source_path(dump, 0) is None
            assert kernel_tables._read_source_path(dump, 1) is None
            # A probe whose preceding byte lies past the dump's end is caught
            # as OutOfBoundsError and refused, never raised.
            assert kernel_tables._read_source_path(dump, _DUMP_SIZE + 8) is None


# ── __tracepoints_ptrs carve ──────────────────────────────────────────────────

# Physical placement of the synthetic tracepoint machinery: the element array,
# the fake ``struct tracepoint`` records, and their name literals, all inside
# the same one-segment dump the bug-table cases use. The table and name-blob
# aliases reuse the bug-table addresses, renamed for this section's readability.
_TP_TABLE_PHYS = _TABLE_PHYS
_TP_STRUCTS_PHYS = 0x6_0000
_TP_NAMES_PHYS = _STRINGS_PHYS
_TP_STRUCT_STRIDE = 0x40
_TP_COUNT = 40


def _tp_names(n: int) -> list[str]:
    """*n* distinct C-identifier tracepoint names."""
    return [f"tp_event_{i:03d}" for i in range(n)]


def _build_tp_dump(
    arch: ArchDefinition,
    delta: int,
    *,
    n: int = _TP_COUNT,
    absolute: bool = False,
    names: list[str] | None = None,
    struct_base: int = _TP_STRUCTS_PHYS,
    name_ptr_override: int | None = None,
    extra_target: int | None = None,
) -> dict[int, bytes]:
    """Lay out an element array, its structs, and their name literals.

    Each struct's first member is its name pointer, an absolute VA built from
    *delta* -- which is why the builder takes a delta even for the no-delta
    carve cases: the name pointers must be kernel-image VAs for the locate
    gate regardless of whether the carve is later allowed to follow them.
    *name_ptr_override* replaces every name pointer (to plant non-image
    values); *struct_base* moves the structs (to plant misaligned targets);
    *extra_target* appends one PREL32 element aimed at that physical address
    (to plant a bounds-edge candidate).
    """
    names = _tp_names(n) if names is None else names
    blob = bytearray()
    starts: list[int] = []
    for name in names:
        starts.append(_TP_NAMES_PHYS + len(blob))
        blob += name.encode("ascii") + b"\x00"

    structs = bytearray(_TP_STRUCT_STRIDE * n)
    for i in range(n):
        name_va = starts[i] + delta if name_ptr_override is None else name_ptr_override
        packed = struct.pack(arch.pointer_format, name_va)
        structs[i * _TP_STRUCT_STRIDE : i * _TP_STRUCT_STRIDE + len(packed)] = packed

    table = bytearray()
    for i in range(n):
        struct_phys = struct_base + i * _TP_STRUCT_STRIDE
        if absolute:
            table += struct.pack(arch.pointer_format, struct_phys + delta)
        else:
            entry_phys = _TP_TABLE_PHYS + i * 4
            table += struct.pack("<i", struct_phys - entry_phys)
    if extra_target is not None:
        if absolute:
            table += struct.pack(arch.pointer_format, extra_target + delta)
        else:
            entry_phys = _TP_TABLE_PHYS + len(table)
            table += struct.pack("<i", extra_target - entry_phys)

    return {
        _TP_NAMES_PHYS: bytes(blob),
        struct_base: bytes(structs),
        _TP_TABLE_PHYS: bytes(table),
    }


def _carve_tp(
    tmp_path: Path,
    patches: dict[int, bytes],
    arch: ArchDefinition,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    dump_size: int = _DUMP_SIZE,
) -> tuple[TracepointFacts | None, str | None]:
    path = _write_dump(tmp_path, patches, size=dump_size)
    with MemoryDump(path) as dump:
        return carve_tracepoint_anchors(
            dump, arch, PakunodaConfig(),
            va_pa_delta=va_pa_delta, va_bits=va_bits,
        )


def _tp_struct_va(arch: ArchDefinition, index: int) -> int:
    """The runtime VA the *index*-th planted struct occupies under `_delta_for`."""
    return _TP_STRUCTS_PHYS + index * _TP_STRUCT_STRIDE + _delta_for(arch)


class TestTracepointPrel32RoundTrip:
    """A correct PREL32 element array round-trips to its exact anchor set."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_valid_table_names_every_tracepoint_on_each_arch(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == TP_LAYOUT_PREL32
        assert facts.entry_count == _TP_COUNT
        assert facts.table_start == _TP_TABLE_PHYS
        assert facts.va_pa_delta == delta
        assert len(facts.anchors) == _TP_COUNT
        assert facts.anchors["__tracepoint_tp_event_000"] == _tp_struct_va(arch, 0)
        assert facts.anchors["__tracepoint_tp_event_039"] == _tp_struct_va(arch, 39)
        assert all(key.startswith("__tracepoint_") for key in facts.anchors)

    def test_the_tracepoints_provenance_tag_is_stable(self) -> None:
        assert TRACEPOINTS_PROVENANCE == "__tracepoints_ptrs carve"


class TestTracepointAddressWidthWindow:
    """The address width picks the window both tracepoint layouts gate on.

    A ``struct tracepoint``'s ``name`` pointer is the one content check either
    decode makes, so the image window is the whole locate gate. On aarch64 that
    window moves ``0x7fc000000000`` between a 39-bit and a 48-bit build, which
    is why the width has to travel with the release rather than behind it.
    """

    def test_a_39_bit_table_is_named_when_the_width_is_supplied(
        self, tmp_path: Path
    ) -> None:
        arch = AArch64Arch()
        patches = _build_tp_dump(arch, _ARM64_39BIT_DELTA)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch,
            va_pa_delta=_ARM64_39BIT_DELTA, va_bits=39,
        )

        assert refusal is None
        assert facts is not None
        assert facts.layout == TP_LAYOUT_PREL32
        assert facts.entry_count == _TP_COUNT
        assert len(facts.anchors) == _TP_COUNT
        assert facts.anchors["__tracepoint_tp_event_000"] == (
            _TP_STRUCTS_PHYS + _ARM64_39BIT_DELTA
        )

    def test_the_same_table_is_invisible_without_the_width(
        self, tmp_path: Path
    ) -> None:
        """Today's behaviour, and the capability the width restores."""
        arch = AArch64Arch()
        patches = _build_tp_dump(arch, _ARM64_39BIT_DELTA)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=_ARM64_39BIT_DELTA,
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    def test_a_48_bit_table_is_refused_when_39_is_supplied(
        self, tmp_path: Path
    ) -> None:
        """The width cuts both ways, so it is not a widening of the window."""
        arch = AArch64Arch()
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=delta, va_bits=39,
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)


class TestTracepointNamingDeclinesRatherThanGuesses:
    """No delta and a wrong delta each yield located-only facts, never names."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_without_a_delta_the_table_is_reported_but_unnamed(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches = _build_tp_dump(arch, _delta_for(arch))

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=None)

        assert refusal == TRACEPOINTS_NO_DELTA_WARNING.format(_TP_COUNT)
        assert facts is not None
        assert facts.layout == TP_LAYOUT_PREL32
        assert facts.anchors == {}
        assert facts.entry_count == _TP_COUNT
        assert facts.table_start == _TP_TABLE_PHYS
        assert facts.va_pa_delta is None

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_wrong_delta_declines_the_names_it_cannot_validate(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # A wrong delta shifts every name read into the zero-filled bytes just
        # before the literals; the table's extent is still real, but no name
        # validates, so the naming is refused wholesale -- nothing fabricated.
        wrong = _delta_for(arch) + 0x1000
        patches = _build_tp_dump(arch, _delta_for(arch))

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=wrong)

        assert refusal == TRACEPOINTS_BAD_DELTA_WARNING.format(_TP_COUNT)
        assert facts is not None
        assert facts.anchors == {}
        assert facts.entry_count == _TP_COUNT
        assert facts.va_pa_delta == wrong

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_minority_of_named_entries_fails_the_fractional_floor(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Eight of forty entries read back as identifiers -- past the absolute
        # eight-name floor, but a genuine table under a correct delta names
        # essentially every entry, so a minority is the coincidental-read-back
        # signature of a false table or wrong delta. Eight scattered hits must
        # not publish fabricated __tracepoint_* symbols: the naming is refused
        # wholesale, nothing partial.
        names = _tp_names(_TP_COUNT)
        for i in range(8, _TP_COUNT):
            names[i] = f"not an identifier {i}"  # spaces: fails the name gate

        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, names=names)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal == TRACEPOINTS_BAD_DELTA_WARNING.format(_TP_COUNT)
        assert facts is not None
        assert facts.anchors == {}
        assert facts.entry_count == _TP_COUNT

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_non_identifier_name_contributes_no_anchor(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        names = _tp_names(_TP_COUNT)
        names[5] = "bad name"  # a space is not an identifier character

        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, names=names)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert len(facts.anchors) == _TP_COUNT - 1
        assert not any("bad" in key for key in facts.anchors)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_overlong_name_contributes_no_anchor(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # 150 identifier characters: the bounded read returns 129 of them with
        # no terminator in sight, so the length cap -- not the identifier gate,
        # which the all-'x' prefix passes -- is what refuses this one.
        names = _tp_names(_TP_COUNT)
        names[5] = "x" * 150

        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, names=names)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert len(facts.anchors) == _TP_COUNT - 1
        assert not any("x" * 10 in key for key in facts.anchors)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_duplicate_name_keeps_the_first_struct(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        names = _tp_names(_TP_COUNT)
        names[1] = names[0]

        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, names=names)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert len(facts.anchors) == _TP_COUNT - 1
        assert facts.anchors["__tracepoint_tp_event_000"] == _tp_struct_va(arch, 0)
        assert _tp_struct_va(arch, 1) not in facts.anchors.values()


class TestTracepointAbsoluteLayout:
    """The pre-4.19 layout names with a delta; without one it is not attempted."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_absolute_layout_names_every_tracepoint_with_a_delta(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, absolute=True)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == TP_LAYOUT_ABS
        assert facts.entry_count == _TP_COUNT
        assert facts.table_start == _TP_TABLE_PHYS
        assert facts.anchors["__tracepoint_tp_event_000"] == _tp_struct_va(arch, 0)
        assert facts.anchors["__tracepoint_tp_event_039"] == _tp_struct_va(arch, 39)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_absolute_layout_without_a_delta_declines_outright(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Without a delta an absolute candidate cannot pass any conclusive
        # memory-content check -- the struct behind its pointer is unreadable
        # -- leaving only "an aligned kernel-image VA" as a gate, which any
        # longer pointer array in the image satisfies and out-runs. Per the
        # decline-don't-guess rule the layout is not attempted at all, so the
        # carve answers not-found rather than publish a hijackable locate.
        patches = _build_tp_dump(arch, _delta_for(arch), absolute=True)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_longer_plain_pointer_array_cannot_hijack_the_locate(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Regression for the pre-content-gate locate: a longer array of
        # aligned kernel-image VAs (sys_call_table, initcall arrays, pre-4.6
        # kallsyms_addresses) used to out-run the real table in the
        # longest-run vote, publishing a wrong extent and blaming a correct
        # delta when naming then failed. The hijacker's targets here lead
        # with zero words, not name pointers, so every one of its entries
        # must now fail the first-word content gate and the real 40-entry
        # table must name in full.
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, absolute=True)
        hijacker = bytearray()
        for i in range(64):  # longer than the real table's 40 entries
            target_va = 0xA_0000 + i * 0x40 + delta  # zero-filled region
            hijacker += struct.pack(arch.pointer_format, target_va)
        patches[0x3_0000] = bytes(hijacker)

        facts, refusal = _carve_tp(tmp_path, patches, arch, va_pa_delta=delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == TP_LAYOUT_ABS
        assert facts.entry_count == _TP_COUNT
        assert facts.table_start == _TP_TABLE_PHYS
        assert len(facts.anchors) == _TP_COUNT
        assert facts.anchors["__tracepoint_tp_event_000"] == _tp_struct_va(arch, 0)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_delta_that_grounds_structs_outside_the_dump_declines(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # A wrong delta grounds every candidate struct outside the mapped
        # segment (here past the dump's end), so no element passes the content
        # gate and the layout declines outright -- the honest answer for a
        # delta that cannot be checked, rather than a located extent that
        # would blame the delta for a table it never validated.
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, absolute=True)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=delta - _DUMP_SIZE
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_absolute_element_aimed_at_the_dump_edge_is_rejected_not_fatal(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # The absolute analogue of the PREL32 edge case below: the 41st
        # element's struct grounds inside the segment, but its first-word read
        # runs past the end of the dump; the OutOfBoundsError is caught, the
        # element is rejected, and the run stops at the 40 real ones.
        delta = _delta_for(arch)
        patches = _build_tp_dump(
            arch, delta, absolute=True, extra_target=_DUMP_SIZE
        )

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=delta, dump_size=_DUMP_SIZE + 4
        )

        assert refusal is None
        assert facts is not None
        assert facts.layout == TP_LAYOUT_ABS
        assert facts.entry_count == _TP_COUNT
        assert len(facts.anchors) == _TP_COUNT


class TestTracepointLocateGatesRefuse:
    """A short, misaligned, badly-pointed, or edge-clipped run never fabricates."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_run_below_the_floor_is_not_a_table(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # One element short of the 32-element acceptance floor.
        patches = _build_tp_dump(arch, _delta_for(arch), n=31)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=_delta_for(arch)
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_misaligned_struct_target_is_rejected(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # ``struct tracepoint`` is pointer-aligned; displacements landing 4
        # bytes off must fail the alignment gate on every element.
        patches = _build_tp_dump(
            arch, _delta_for(arch), struct_base=_TP_STRUCTS_PHYS + 4
        )

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=_delta_for(arch)
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_name_pointer_outside_the_image_rejects_at_locate_time(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # Every struct's first word is a well-formed small integer, not a
        # kernel-image VA, so no element passes the locate gate at all.
        patches = _build_tp_dump(arch, _delta_for(arch), name_ptr_override=0x1234)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=_delta_for(arch)
        )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_element_aimed_at_the_dump_edge_is_rejected_not_fatal(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        # The 41st element targets a pointer-aligned address whose first-word
        # read runs past the end of the dump: the OutOfBoundsError is caught,
        # the element is rejected, and the run stops at the 40 real ones.
        delta = _delta_for(arch)
        patches = _build_tp_dump(arch, delta, extra_target=_DUMP_SIZE)

        facts, refusal = _carve_tp(
            tmp_path, patches, arch, va_pa_delta=delta, dump_size=_DUMP_SIZE + 4
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == _TP_COUNT
        assert len(facts.anchors) == _TP_COUNT


class TestSeedCapIsLogged:
    """Hitting the sweep's seed cap warns, so truncation is not silent absence."""

    def test_the_cap_warning_fires_when_the_sweep_is_truncated(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # With the cap forced below the 40 planted elements the PREL32 sweep
        # returns early with a clipped seed list; the run then falls below the
        # acceptance floor and the carve declines. The warning is what tells a
        # reader that decline came from truncation, not from a clean sweep
        # that found nothing.
        from pakunoda.recovery import kernel_tables

        monkeypatch.setattr(kernel_tables, "_MAX_SEEDS", 4)
        arch = X86_64Arch()
        patches = _build_tp_dump(arch, _delta_for(arch))
        path = _write_dump(tmp_path, patches)

        with (
            caplog.at_level(logging.WARNING, logger=kernel_tables.__name__),
            MemoryDump(path) as dump,
        ):
            facts, refusal = carve_tracepoint_anchors(
                dump, arch, PakunodaConfig(), va_pa_delta=_delta_for(arch)
            )

        assert facts is None
        assert refusal == TRACEPOINTS_NOT_FOUND_WARNING.format(32)
        assert any(
            "seed cap" in record.getMessage() for record in caplog.records
        )
