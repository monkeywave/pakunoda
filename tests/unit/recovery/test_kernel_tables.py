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
"""

from __future__ import annotations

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
    BugTableFacts,
    carve_bug_table,
)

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
    return arch.kernel_image_va_floor - _TEXT_PHYS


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


def _write_dump(tmp_path: Path, patches: dict[int, bytes]) -> Path:
    """Write a zero-filled raw dump with *patches* applied by physical offset."""
    buf = bytearray(_DUMP_SIZE)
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
) -> tuple[BugTableFacts | None, str | None]:
    path = _write_dump(tmp_path, patches)
    with MemoryDump(path) as dump:
        return carve_bug_table(dump, arch, PakunodaConfig(), va_pa_delta=va_pa_delta)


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


class TestEndiannessIsThreaded:
    """Byte order flows from the arch, not from a hardcoded prefix."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_struct_format_prefix_is_little_endian_for_both_arches(
        self, arch: ArchDefinition
    ) -> None:
        assert arch.struct_format("i") == "<i"
        assert arch.struct_format("H") == "<H"
