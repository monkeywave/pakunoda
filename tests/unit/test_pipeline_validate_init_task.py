"""A6 regression tests for validate_init_task_at and init_task module coverage.

The previous implementation used a hardcoded ``pid_deltas`` tuple that
"happened to work" on a handful of kernel versions. These tests build
synthetic task_struct prefixes for kernels 3.10, 4.19, 5.4, 5.15, and
6.8 (covering the layout drift across the kernel lifespan) and assert
the new window-scan-with-list_head-validation finds PID=0 in each.

Extended with tests for btf_member_offset, find_init_task_blind,
compute_banner_va, and synthesize_init_task_va.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.scan_result import ScanResult
from pakunoda.init_task import (
    MAX_STEXT_TO_INIT_TASK,
    VALIDATOR_BACKWARD_SPAN,
    InitTaskResult,
    _implausibility_reason,
    _is_plausible_init_task_va,
    btf_member_offset,
    btf_member_path_offset,
    compute_banner_va,
    disambiguate_init_task_candidates,
    find_init_task_blind,
    sweep_window,
    synthesize_init_task_va,
    validate_init_task_at,
)
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

if TYPE_CHECKING:
    from collections.abc import Sequence

# Kernel canonical pointers we use as plausible tasks.next/prev values.
_KVA_X86 = 0xFFFF_8800_0000_1000
_KVA_X86_2 = 0xFFFF_8800_0000_2000
_KVA_ARM64 = 0xFFFF_0001_2345_6000
_KVA_ARM64_TAGGED = 0x3FFF_0001_2345_7000  # KASAN_SW_TAGS top-byte tag


@dataclass
class _StubDump:
    """In-memory MemoryDump stub: only ``read`` is exercised by A6."""

    data: bytes

    def __len__(self) -> int:
        return len(self.data)

    def read(self, phys_offset: int, size: int) -> bytes:
        return self.data[phys_offset : phys_offset + size]


def _build_task_struct_window(
    *,
    pid_offset: int,
    tasks_offset: int,
    comm_offset: int,
    tasks_next: int,
    tasks_prev: int,
    pad: int = 1024,
) -> tuple[bytes, int]:
    """Build a synthetic memory image with a task_struct + leading padding.

    Returns ``(data, comm_phys)`` — the absolute address of the comm field
    in the synthetic dump.
    """
    if not (pid_offset < tasks_offset < comm_offset):
        raise ValueError("offsets must be ordered: pid < tasks < comm")

    struct_size = comm_offset + 16
    buf = bytearray(b"\xcc" * (pad + struct_size + pad))
    base = pad
    # Pid = 0
    struct.pack_into("<I", buf, base + pid_offset, 0)
    # Tasks list_head = (next, prev) both kernel pointers
    struct.pack_into("<QQ", buf, base + tasks_offset, tasks_next, tasks_prev)
    # Comm = "swapper/0\x00"
    comm_bytes = b"swapper/0\x00\x00\x00\x00\x00\x00\x00"
    buf[base + comm_offset : base + comm_offset + 16] = comm_bytes
    return bytes(buf), base + comm_offset


# Layouts roughly mirror real task_struct field offsets across kernel
# versions. tasks_offset must be 8-byte aligned (list_head holds two
# pointers); pid_offset must be 4-byte aligned (u32). Real layouts
# satisfy both — these stay realistic.
_LAYOUTS = {
    # kernel ~3.10 — small task_struct, pid near offset 200
    "3.10": (200, 600, 856),
    # kernel ~4.19 — pid offset grew slightly
    "4.19": (304, 696, 1056),
    # kernel ~5.4 — modern range
    "5.4": (1192, 1496, 1904),
    # kernel ~5.15 — same family
    "5.15": (1192, 1520, 1928),
    # kernel ~6.8 — wider
    "6.8": (1320, 1800, 2208),
}


class TestValidateInitTaskAtAcrossKernels:
    """A6: no hardcoded pid_deltas — works on every layout in _LAYOUTS."""

    def test_all_kernel_versions_x86_64(self) -> None:
        arch = X86_64Arch()
        for label, (pid_off, tasks_off, comm_off) in _LAYOUTS.items():
            data, comm_phys = _build_task_struct_window(
                pid_offset=pid_off,
                tasks_offset=tasks_off,
                comm_offset=comm_off,
                tasks_next=_KVA_X86,
                tasks_prev=_KVA_X86_2,
            )
            dump = _StubDump(data)
            pid_phys = validate_init_task_at(
                dump,
                comm_phys,
                arch,  # type: ignore[arg-type]
            )
            assert pid_phys is not None, f"failed on layout {label}"
            # The returned address must be the PID field — i.e., comm - pid_delta.
            expected_delta = comm_off - pid_off
            assert pid_phys == comm_phys - expected_delta, (
                f"layout {label}: returned wrong pid_phys"
            )

    def test_arm64_canonical_pointers(self) -> None:
        arch = AArch64Arch()
        pid_off, tasks_off, comm_off = _LAYOUTS["6.8"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_ARM64,
            tasks_prev=_KVA_ARM64 + 0x1000,
        )
        pid_phys = validate_init_task_at(
            _StubDump(data),
            comm_phys,
            arch,  # type: ignore[arg-type]
        )
        assert pid_phys == comm_phys - (comm_off - pid_off)

    def test_arm64_kasan_tagged_pointers(self) -> None:
        """A7 + A6: tagged tasks pointers must validate via arch.is_kernel_va."""
        arch = AArch64Arch()
        pid_off, tasks_off, comm_off = _LAYOUTS["6.8"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_ARM64_TAGGED,
            tasks_prev=_KVA_ARM64_TAGGED + 0x1000,
        )
        pid_phys = validate_init_task_at(
            _StubDump(data),
            comm_phys,
            arch,  # type: ignore[arg-type]
        )
        assert pid_phys is not None, "A7 mask_pointer failed: tagged ARM64 pointers should validate"

    def test_no_pid_zero_in_window_returns_none(self) -> None:
        """Window has no zero u32 → no PID candidate → None."""
        arch = X86_64Arch()
        # Build a window with all-0xCC bytes (unpacks to large nonzero u32s),
        # then plant comm at a fixed address. PID=0 is absent.
        pad = 1024
        comm_off = 1500
        struct_size = comm_off + 16
        buf = bytearray(b"\xcc" * (pad + struct_size + pad))
        base = pad
        comm_phys = base + comm_off
        buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
        # Sanity: ensure there's no accidental u32==0 in the window.
        # 0xCC fill guarantees this.
        pid_phys = validate_init_task_at(
            _StubDump(bytes(buf)),
            comm_phys,
            arch,  # type: ignore[arg-type]
        )
        assert pid_phys is None

    def test_pid_zero_without_list_head_rejected(self) -> None:
        """Window has u32==0 but no following list_head pair → reject.

        Prevents false positives from random zero-valued u32s scattered
        in memory (which would have fooled the old hardcoded delta loop).
        """
        arch = X86_64Arch()
        pad = 1024
        comm_off = 1500
        struct_size = comm_off + 16
        buf = bytearray(b"\xcc" * (pad + struct_size + pad))
        base = pad
        # PID=0 candidates everywhere, but no kernel-VA pointers anywhere
        for off in range(0, comm_off - 16, 4):
            struct.pack_into("<I", buf, base + off, 0)
        comm_phys = base + comm_off
        buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
        pid_phys = validate_init_task_at(
            _StubDump(bytes(buf)),
            comm_phys,
            arch,  # type: ignore[arg-type]
        )
        assert pid_phys is None, "Random PID=0 without list_head must NOT validate as init_task"

    def test_window_too_small_returns_none(self) -> None:
        """comm_phys < 56 bytes from start → not enough room → None."""
        arch = X86_64Arch()
        data = b"\x00" * 60 + b"swapper/0\x00\x00\x00\x00\x00\x00\x00"
        dump = _StubDump(data)
        # comm_phys = 60, window_size = min(2400, 60) = 60 — too tight
        # for the >=56 minimum, but exact boundary; explicitly test 30
        pid_phys = validate_init_task_at(
            dump,
            30,
            arch,  # type: ignore[arg-type]
        )
        assert pid_phys is None

    def test_arch_none_uses_default_x86_64_kernel_va(self) -> None:
        """A6 fallback: arch=None must still work for x86_64 dumps."""
        pid_off, tasks_off, comm_off = _LAYOUTS["5.15"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_X86,
            tasks_prev=_KVA_X86_2,
        )
        pid_phys = validate_init_task_at(
            _StubDump(data),
            comm_phys,
            None,  # type: ignore[arg-type]
        )
        assert pid_phys == comm_phys - (comm_off - pid_off)


class TestDisambiguateInitTaskCandidates:
    """A12: init_task disambiguation, anchor-based since R69.

    When multiple ``swapper/0`` windows validate, pick the real init_task
    deterministically:

    1. empty list → None
    2. single candidate → that candidate (no change)
    3. an ``anchor_phys`` is given (the task_struct base's physical address,
       derived independently of any candidate -- see
       ``profile_probe.resolve_init_task_phys``) → the one candidate
       falling inside ``[anchor_phys - VALIDATOR_BACKWARD_SPAN, anchor_phys +
       MAX_TASK_STRUCT_SIZE)`` wins -- the window reaches backwards too,
       because the validator returns a proxy that usually precedes the base.
       Zero or several candidates inside that window is not a win and
       falls through to rule 4 with a distinct, truthful cause.
    4. rule 3 didn't settle it → lowest VA wins. ``container_host`` is
       flagged ONLY when there was no anchor at all: that is the one case
       where "this might be an unrelated kernel entirely" is still open.
       An anchor that existed but didn't resolve things already rules that
       out, so it must not be mislabeled a container guest.
    """

    def _make_result(self) -> object:
        """Build a minimal PipelineResult-like object exercised by the helper."""
        from pakunoda.pipeline import PipelineResult

        return PipelineResult(success=False)

    def test_empty_candidates_returns_none(self) -> None:
        assert disambiguate_init_task_candidates([], None, None, None) is None

    def test_single_candidate_short_circuits(self) -> None:
        result = self._make_result()
        chosen = disambiguate_init_task_candidates(
            [0x1_0000_0000],
            None,
            None,
            result,  # type: ignore[arg-type]
        )
        assert chosen == 0x1_0000_0000
        # Single-candidate path must NOT flag container_host.
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]

    def test_anchor_match_wins_over_lowest_va(self) -> None:
        """The one candidate inside the anchor's task_struct window must
        win, even if a decoy candidate sits lower in memory but outside it.

        Uses a realistic ``offsetof(task_struct, pid)`` gap (1192, the 5.4
        layout from ``_LAYOUTS`` above) between the anchor and the winning
        candidate -- the R69 defect this replaces compared a PID-field
        physical address's low 12 bits against a struct-base virtual
        address's low 12 bits, which only agree when that offset is a
        multiple of 4096, true of no measured kernel.
        """
        result = self._make_result()
        anchor_phys = 0x8270_0000  # task_struct base (resolve_init_task_phys)
        pid_offset = 1192
        in_window = anchor_phys + pid_offset
        decoy = 0x8200_0000  # lower address, but nowhere near this struct
        chosen = disambiguate_init_task_candidates(
            [decoy, in_window],
            None,
            None,
            result,  # type: ignore[arg-type]
            anchor_phys=anchor_phys,
        )
        assert chosen == in_window
        # A resolved anchor match must NOT set container_host.
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]

    def test_a_candidate_below_the_anchor_still_corroborates(self) -> None:
        """The real-world case, and the one a non-negative window rejected.

        `validate_init_task_at` returns the first zero word with a downstream
        `list_head`, reading *backwards* from `comm` -- so the address it hands
        back can precede the struct base, and in practice does. Measured on
        both no-BTF x86_64 dumps that reach this rule, the correct candidate
        sits 744 bytes below its anchor -- though note that figure is an
        artifact of `VALIDATOR_BACKWARD_SPAN`, not a layout fact: both dumps
        have `offsetof(comm) == 1656` and `1656 - 2400 == -744`, i.e. the
        window's own start reached with `pid_off == 0`. The direction is what
        this test pins; the magnitude would move if the constant did.

            centos-7    anchor 0x1e6418480, candidate 0x1e6418198
            debian-10   anchor 0x4b413740,  candidate 0x4b413458

        A window admitting only non-negative offsets therefore rejected the
        right answer on both dumps that reach this rule -- though not on
        every no-BTF dump: `ubuntu-18.04` has `offsetof(comm) = 2640 > 2400`, so
        its candidate sits at +240 and a non-negative window would have taken
        it. That is why `VALIDATOR_BACKWARD_SPAN`
        bounds how far back the search may legitimately have reached. The
        decoys on those dumps are 2.5 GB and 5.7 GB away, so reaching backwards
        costs no discrimination.

        The decoy is placed *below* the winner on purpose. Rule 4 breaks ties by
        lowest address, so if the window rejected the negative offset this test
        would still see the right answer by accident -- which is exactly how the
        first version of it passed against a window that could not work.
        """
        result = self._make_result()
        anchor_phys = 0x1E64_1848_0
        below = anchor_phys - 744
        decoy = anchor_phys - 0x1000_0000  # LOWER than the winner, outside the window

        chosen = disambiguate_init_task_candidates(
            [decoy, below],
            None,
            None,
            result,  # type: ignore[arg-type]
            anchor_phys=anchor_phys,
        )

        assert chosen == below, "the anchor must beat Rule 4's lowest-address tiebreak"
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]

    def test_a_candidate_further_back_than_the_validator_could_reach_is_refused(
        self,
    ) -> None:
        """The backward reach is bounded, not unlimited.

        One byte beyond `VALIDATOR_BACKWARD_SPAN` cannot be a zero word the
        validator found while scanning back from this struct's `comm`, so it is
        not corroborated by this anchor. The candidate exactly *at* the span is,
        and it is the higher of the two, so Rule 4's lowest-address tiebreak
        would pick the other one -- which is what makes this discriminating in
        both directions at once.
        """
        result = self._make_result()
        anchor_phys = 0x8270_0000
        at_limit = anchor_phys - VALIDATOR_BACKWARD_SPAN
        too_far = at_limit - 1

        chosen = disambiguate_init_task_candidates(
            [too_far, at_limit],
            None,
            None,
            result,  # type: ignore[arg-type]
            anchor_phys=anchor_phys,
        )

        assert chosen == at_limit, "the span is inclusive, and beats lowest-address"

    def test_lowest_physical_wins_without_anchor(self) -> None:
        """No anchor at all: lowest PHYSICAL address wins, container_host.

        This is the one state where that reading is still genuinely open,
        so the assertion is pinned to the specific "no kallsyms anchor
        available" wording rather than any mention of "container_host".

        The candidates rule 4 sorts are physical addresses -- the same ones
        ``validate_init_task_at`` returns -- so the emitted warning must not
        call them virtual. That label was wrong until R78; the second
        assertion block keeps it from silently reverting.
        """
        result = self._make_result()
        candidates = [0x8270_0000, 0x8200_0000, 0x82FF_0000]
        chosen = disambiguate_init_task_candidates(
            candidates,
            None,
            None,
            result,  # type: ignore[arg-type]
        )
        assert chosen == 0x8200_0000
        assert result.metadata["container_host"] is True  # type: ignore[attr-defined]
        assert any(
            "no kallsyms anchor available" in w
            for w in result.warnings  # type: ignore[attr-defined]
        )
        for warning in result.warnings:  # type: ignore[attr-defined]
            lowered = warning.lower()
            assert "lowest-va" not in lowered
            assert "virtual" not in lowered

    def test_anchor_miss_falls_through_without_container_host(self) -> None:
        """Anchor present but no candidate falls inside its window: falls
        through to lowest VA, but must NOT claim container_host -- the
        anchor already rules out "this is some unrelated kernel"."""
        result = self._make_result()
        anchor_phys = 0x8270_0000
        # Neither candidate lands in [anchor, anchor + MAX_TASK_STRUCT_SIZE).
        candidates = [0x8200_0100, 0x9000_0000]
        chosen = disambiguate_init_task_candidates(
            candidates,
            None,
            None,
            result,  # type: ignore[arg-type]
            anchor_phys=anchor_phys,
        )
        assert chosen == 0x8200_0100  # lowest
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]
        assert any(
            "matched none of them" in w
            for w in result.warnings  # type: ignore[attr-defined]
        )

    def test_anchor_ambiguous_when_multiple_fall_inside_window(self) -> None:
        """Two candidates both fall inside the anchor's window: ambiguous,
        not a win. Falls through to lowest VA without container_host."""
        result = self._make_result()
        anchor_phys = 0x8270_0000
        in_window_a = anchor_phys + 200
        in_window_b = anchor_phys + 1192
        chosen = disambiguate_init_task_candidates(
            [in_window_b, in_window_a],
            None,
            None,
            result,  # type: ignore[arg-type]
            anchor_phys=anchor_phys,
        )
        assert chosen == in_window_a  # lower of the two ambiguous candidates
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]
        assert any(
            "ambiguous" in w
            for w in result.warnings  # type: ignore[attr-defined]
        )


# ---------------------------------------------------------------------------
# Stubs for find_init_task_blind and synthesize_init_task_va
# ---------------------------------------------------------------------------


@dataclass
class _StubFormat:
    """Minimal DumpFormat stub that reports a single physical range."""

    size: int

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self.size)]

    def physical_to_file_offset(self, phys: int) -> int | None:
        if 0 <= phys < self.size:
            return phys
        return None

    def file_offset_to_physical(self, off: int) -> int:
        return off


@dataclass
class _ScanDump:
    """MemoryDump stub with read + scan_pattern for init_task tests."""

    data: bytes
    format: Any = None

    def __post_init__(self) -> None:
        if self.format is None:
            self.format = _StubFormat(len(self.data))

    def __len__(self) -> int:
        return len(self.data)

    def read(self, phys_offset: int, size: int) -> bytes:
        return self.data[phys_offset : phys_offset + size]

    def scan_pattern(
        self,
        pattern: bytes,
        regions: Sequence[ScanRegion],
        max_results: int = 1024,
    ) -> list[int]:
        """Simple in-memory scan matching MemoryDump.scan_pattern semantics."""
        results: list[int] = []
        for region in regions:
            start = max(region.start, 0)
            end = min(region.end, len(self.data))
            pos = start
            while pos < end:
                idx = self.data.find(pattern, pos, end)
                if idx == -1:
                    break
                results.append(idx)
                if len(results) >= max_results:
                    return results
                pos = idx + len(pattern)
        return results


# ---------------------------------------------------------------------------
# btf_member_offset tests
# ---------------------------------------------------------------------------


def _make_btf_table(types: list[BTFType]) -> BTFTypeTable:
    """Build a BTFTypeTable from a flat list of BTFType objects."""
    return BTFTypeTable(types)


class TestBtfMemberOffset:
    """Tests for btf_member_offset: direct, anonymous, missing, bitfield."""

    def test_direct_member_found(self) -> None:
        """Direct member lookup returns correct byte offset."""
        members = [
            BTFMember(name="pid", type_id=1, bit_offset=0),
            BTFMember(name="comm", type_id=2, bit_offset=128 * 8),
        ]
        ts = BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=members)
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        table = _make_btf_table([void, ts])
        assert btf_member_offset(table, "task_struct", "pid") == 0
        assert btf_member_offset(table, "task_struct", "comm") == 128

    def test_anonymous_struct_lookup(self) -> None:
        """Member inside an anonymous inner struct is found (one level deep)."""
        inner_members = [
            BTFMember(name="flags", type_id=1, bit_offset=0),
            BTFMember(name="count", type_id=1, bit_offset=32),
        ]
        inner = BTFType(
            id=2,
            kind=BTFKind.STRUCT,
            name="",
            members=inner_members,
        )
        outer_members = [
            BTFMember(name="", type_id=2, bit_offset=64, is_anonymous=True),
        ]
        outer = BTFType(
            id=3,
            kind=BTFKind.STRUCT,
            name="mm_struct",
            members=outer_members,
        )
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        placeholder = BTFType(id=1, kind=BTFKind.INT, name="int")
        table = _make_btf_table([void, placeholder, inner, outer])
        # flags is at parent_off(64) + inner_off(0) = 64 bits = 8 bytes
        assert btf_member_offset(table, "mm_struct", "flags") == 8
        # count is at parent_off(64) + inner_off(32) = 96 bits = 12 bytes
        assert btf_member_offset(table, "mm_struct", "count") == 12

    def test_missing_struct_returns_none(self) -> None:
        """Struct not in BTF table returns None."""
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        table = _make_btf_table([void])
        assert btf_member_offset(table, "nonexistent_struct", "field") is None

    def test_missing_field_returns_none(self) -> None:
        """Field not present in struct returns None."""
        members = [
            BTFMember(name="pid", type_id=1, bit_offset=0),
        ]
        ts = BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=members)
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        table = _make_btf_table([void, ts])
        assert btf_member_offset(table, "task_struct", "nosuchfield") is None

    def test_bitfield_member_rejected(self) -> None:
        """Member with bit_size > 0 (bitfield) is skipped."""
        members = [
            BTFMember(name="flags", type_id=1, bit_offset=0, bit_size=3),
            BTFMember(name="normal", type_id=1, bit_offset=64),
        ]
        ts = BTFType(id=1, kind=BTFKind.STRUCT, name="my_struct", members=members)
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        table = _make_btf_table([void, ts])
        assert btf_member_offset(table, "my_struct", "flags") is None
        assert btf_member_offset(table, "my_struct", "normal") == 8

    def test_non_struct_type_ignored(self) -> None:
        """A UNION named the same as the target struct is skipped (only STRUCT matches)."""
        members = [BTFMember(name="field", type_id=1, bit_offset=64)]
        union = BTFType(id=1, kind=BTFKind.UNION, name="task_struct", members=members)
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        table = _make_btf_table([void, union])
        assert btf_member_offset(table, "task_struct", "field") is None

    def test_unnamed_prefix_anonymous_lookup(self) -> None:
        """Members named 'unnamed0' also count as anonymous containers."""
        inner_members = [
            BTFMember(name="val", type_id=1, bit_offset=0),
        ]
        inner = BTFType(id=2, kind=BTFKind.STRUCT, name="", members=inner_members)
        outer_members = [
            BTFMember(name="unnamed0", type_id=2, bit_offset=0),
        ]
        outer = BTFType(
            id=3,
            kind=BTFKind.STRUCT,
            name="wrapper",
            members=outer_members,
        )
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        placeholder = BTFType(id=1, kind=BTFKind.INT, name="int")
        table = _make_btf_table([void, placeholder, inner, outer])
        assert btf_member_offset(table, "wrapper", "val") == 0


# ---------------------------------------------------------------------------
# find_init_task_blind tests
# ---------------------------------------------------------------------------


def _build_synthetic_dump_with_swapper(
    *,
    task_base: int = 4096,
    pid_offset: int = 1192,
    tasks_offset: int = 1496,
    comm_offset: int = 1904,
    total_size: int = 8192,
    tasks_next: int = _KVA_X86,
    tasks_prev: int = _KVA_X86_2,
) -> bytes:
    """Create a synthetic dump with a valid task_struct containing swapper/0."""
    buf = bytearray(b"\xcc" * total_size)
    # PID = 0
    struct.pack_into("<I", buf, task_base + pid_offset, 0)
    # list_head pair (two kernel VAs)
    struct.pack_into(
        "<QQ",
        buf,
        task_base + tasks_offset,
        tasks_next,
        tasks_prev,
    )
    # comm = "swapper/0\0"
    comm_phys = task_base + comm_offset
    buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
    return bytes(buf)


class TestFindInitTaskBlind:
    """Tests for find_init_task_blind: the full blind scan entry point."""

    def test_finds_valid_init_task(self) -> None:
        """Dump with a valid swapper/0 + PID=0 + list_head returns phys."""
        data = _build_synthetic_dump_with_swapper()
        dump = _ScanDump(data)
        arch = X86_64Arch()
        result = find_init_task_blind(
            dump,
            arch,
            symbols=None,
            result=None,  # type: ignore[arg-type]
        )
        assert result is not None
        # Should return task_base + pid_offset = 4096 + 1192 = 5288
        assert result == 4096 + 1192

    def test_no_swapper_returns_none(self) -> None:
        """Dump without swapper/0 string returns None."""
        data = b"\xcc" * 8192
        dump = _ScanDump(data)
        result = find_init_task_blind(
            dump,
            X86_64Arch(),
            symbols=None,
            result=None,  # type: ignore[arg-type]
        )
        assert result is None

    def test_swapper_without_valid_struct_returns_none(self) -> None:
        """Dump with swapper/0 but no PID=0 + list_head returns None."""
        buf = bytearray(b"\xcc" * 8192)
        # Place swapper/0 at offset 5000 with no surrounding PID=0
        buf[5000:5010] = b"swapper/0\x00"
        dump = _ScanDump(bytes(buf))
        result = find_init_task_blind(
            dump,
            X86_64Arch(),
            symbols=None,
            result=None,  # type: ignore[arg-type]
        )
        assert result is None

    def test_deduplication_of_candidates(self) -> None:
        """Two swapper patterns at same struct position yield one candidate."""
        # Build dump with "swapper\x00\x00" variant
        buf = bytearray(b"\xcc" * 16384)
        task_base = 4096
        pid_off = 1192
        tasks_off = 1496
        comm_off = 1904
        # PID = 0
        struct.pack_into("<I", buf, task_base + pid_off, 0)
        # list_head
        struct.pack_into("<QQ", buf, task_base + tasks_off, _KVA_X86, _KVA_X86_2)
        # Place "swapper/0\0" (first pattern)
        comm_phys = task_base + comm_off
        buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
        # Place "swapper\0\0" (second pattern) at a DIFFERENT location
        # that does NOT validate (no PID=0 nearby) to test pattern fallback
        buf[12000:12009] = b"swapper\x00\x00"

        dump = _ScanDump(bytes(buf))
        result = find_init_task_blind(
            dump,
            X86_64Arch(),
            symbols=None,
            result=None,  # type: ignore[arg-type]
        )
        assert result is not None


# ---------------------------------------------------------------------------
# compute_banner_va tests
# ---------------------------------------------------------------------------


class TestComputeBannerVa:
    """Tests for compute_banner_va: linux_banner VA synthesis."""

    def test_no_init_task_result_returns_zero(self) -> None:
        """Without init_task_result, banner VA cannot be computed."""
        assert compute_banner_va([], None, None, None, 0) == 0

    def test_no_arch_returns_zero(self) -> None:
        """Without arch, banner VA cannot be computed."""
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000, phys=0x100_0000, va_to_pa_delta=0xFFFF_FFFE_8000_0000
        )
        assert compute_banner_va([], None, itr, None, 0) == 0

    def test_no_matching_banner_returns_zero(self) -> None:
        """Scan results with no linux_banner entries returns 0."""
        arch = X86_64Arch()
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000,
            phys=0x100_0000,
            va_to_pa_delta=0xFFFF_FFFE_8000_0000,
        )
        sr = ScanResult(
            offset=0x200_0000,
            scanner_name="btf",  # not linux_banner
            confidence=0.9,
            evidence=("test",),
            artifact_type="btf",
            data=b"Linux version 6.14",
        )
        result = compute_banner_va([sr], b"Linux version 6.14", itr, arch, 0)
        assert result == 0

    def test_banner_data_mismatch_skipped(self) -> None:
        """Banner ScanResult whose data doesn't match banner_bytes is skipped."""
        arch = X86_64Arch()
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000,
            phys=0x100_0000,
            va_to_pa_delta=0xFFFF_FFFE_8000_0000,
        )
        sr = ScanResult(
            offset=0x100_0000,
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=("test",),
            artifact_type="banner",
            data=b"Linux version 5.15",  # doesn't match
        )
        result = compute_banner_va([sr], b"Linux version 6.14", itr, arch, 0)
        assert result == 0

    def test_valid_banner_in_kernel_image_range(self) -> None:
        """Banner at a physical offset that produces a kernel-image VA succeeds."""
        arch = X86_64Arch()
        # delta = __START_KERNEL_map with phys_base = 0, so phys 0x100_0000 maps
        # to 0xFFFF_FFFF_8100_0000 -- which is what `itr.va` below already
        # claims, and what the comment here always said it wanted.
        #
        # The delta used to be 0xFFFF_FFFE_8000_0000, one 4 GiB step too low, so
        # `itr.phys + delta` did not equal `itr.va` and the banner VA landed
        # below x86_64's real image floor. It passed anyway because the floor
        # being compared against was the ARM64 literal 0xFFFF_8000_0000_0000,
        # applied to every architecture. With `arch.kernel_image_va_range()` the
        # fixture has to be internally consistent.
        delta = 0xFFFF_FFFF_8000_0000
        banner_phys = 0x100_5000
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000,
            phys=0x100_0000,
            va_to_pa_delta=delta,
        )
        banner_data = b"Linux version 6.14.0"
        sr = ScanResult(
            offset=banner_phys,
            scanner_name="linux_banner",
            confidence=0.95,
            evidence=("matched",),
            artifact_type="banner",
            data=banner_data,
        )
        kaslr_shift = 0
        result = compute_banner_va([sr], banner_data, itr, arch, kaslr_shift)
        assert result != 0
        # The result should be arch.mask_pointer((banner_phys + delta - kaslr_shift) & mask)
        expected = arch.mask_pointer((banner_phys + delta) & ((1 << 64) - 1))
        assert result == expected

    def test_banner_below_kimage_floor_skipped(self) -> None:
        """Banner whose VA falls below the kernel-image floor is skipped (spurious copy)."""
        arch = X86_64Arch()
        # Use a small delta so that phys + delta < 0xFFFF_8000_0000_0000
        delta = 0x1000  # very small — result won't be in kernel image range
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000,
            phys=0x100_0000,
            va_to_pa_delta=delta,
        )
        banner_data = b"Linux version 6.14.0"
        sr = ScanResult(
            offset=0x200_0000,
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=("test",),
            artifact_type="banner",
            data=banner_data,
        )
        result = compute_banner_va([sr], banner_data, itr, arch, 0)
        assert result == 0

    def test_closest_banner_to_init_task_wins(self) -> None:
        """When multiple valid banners exist, the one closest to init_task wins."""
        arch = X86_64Arch()
        # __START_KERNEL_map with phys_base = 0; see the note on the previous
        # test for why the old 0xFFFF_FFFE_8000_0000 was inconsistent.
        delta = 0xFFFF_FFFF_8000_0000
        init_phys = 0x100_0000
        itr = InitTaskResult(
            va=0xFFFF_FFFF_8100_0000,
            phys=init_phys,
            va_to_pa_delta=delta,
        )
        banner_data = b"Linux version 6.14.0"
        kaslr_shift = 0

        sr_far = ScanResult(
            offset=0x500_0000,  # far from init_task
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=("far",),
            artifact_type="banner",
            data=banner_data,
        )
        sr_near = ScanResult(
            offset=0x100_1000,  # close to init_task
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=("near",),
            artifact_type="banner",
            data=banner_data,
        )
        result = compute_banner_va(
            [sr_far, sr_near],
            banner_data,
            itr,
            arch,
            kaslr_shift,
        )
        expected_near = arch.mask_pointer((0x100_1000 + delta) & ((1 << 64) - 1))
        assert result == expected_near


# ---------------------------------------------------------------------------
# synthesize_init_task_va tests
# ---------------------------------------------------------------------------


def _build_synth_dump_for_va_synthesis(
    *,
    task_base: int = 0x1000_0000,
    pid_offset: int = 1320,
    tasks_offset: int = 1800,
    comm_offset: int = 2208,
    self_ref_offsets: tuple[int, ...] = (2400, 2416, 2480),
    delta: int = 0xFFFF_FFFE_8000_0000,
    total_size: int = 0x1001_0000,
) -> bytes:
    """Build a synthetic dump for synthesize_init_task_va tests.

    Places a task_struct with swapper/0, PID=0, a list_head pair,
    and multiple self-referential list_head pairs at known offsets
    within the struct.
    """
    buf = bytearray(b"\x00" * total_size)
    # Fill the task_struct region with non-zero to avoid spurious PID=0 hits
    fill_start = max(0, task_base - 4096)
    fill_end = min(total_size, task_base + comm_offset + 2048)
    for i in range(fill_start, fill_end):
        buf[i] = 0xCC

    # PID = 0
    struct.pack_into("<I", buf, task_base + pid_offset, 0)

    # tasks list_head — two kernel VAs (not self-referential; points to other tasks)
    struct.pack_into(
        "<QQ",
        buf,
        task_base + tasks_offset,
        _KVA_X86,
        _KVA_X86_2,
    )

    # comm = "swapper/0\0"
    comm_phys = task_base + comm_offset
    buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"

    # Self-referential list_head pairs: next == prev, both kernel VAs
    # These simulate thread_group, ptraced, ptrace_entry
    for sr_off in self_ref_offsets:
        field_phys = task_base + sr_off
        self_ref_va = field_phys + delta
        struct.pack_into("<QQ", buf, field_phys, self_ref_va, self_ref_va)

    return bytes(buf)


class TestSynthesizeInitTaskVa:
    """Tests for synthesize_init_task_va: VA synthesis from self-ref list_heads."""

    def test_heuristic_path_finds_init_task(self) -> None:
        """Without BTF, heuristic fallback derives init_task VA."""
        # Use a task_base aligned to 64 bytes (cache line)
        task_base = 0x100_0000  # 16 MB, 64-byte aligned
        # delta must place VA near _stext (within 256 MB for the heuristic)
        delta = 0xFFFF_FFFF_8000_0000
        pid_offset = 1344  # must be 4-byte aligned (u32)
        tasks_offset = 1800
        comm_offset = 2208
        # self-ref offsets within the struct (must be > comm to fall in window)
        sr_offsets = (2400, 2416, 2480)

        data = _build_synth_dump_for_va_synthesis(
            task_base=task_base,
            pid_offset=pid_offset,
            tasks_offset=tasks_offset,
            comm_offset=comm_offset,
            self_ref_offsets=sr_offsets,
            delta=delta,
            total_size=task_base + comm_offset + 4096,
        )
        dump = _ScanDump(data)
        arch = X86_64Arch()
        # Provide _stext so the heuristic can score candidates
        stext_va = 0xFFFF_FFFF_8100_0000
        symbols: dict[str, int] = {"_stext": stext_va}

        result = synthesize_init_task_va(
            dump,
            arch,  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols=symbols,
            btf_table=None,
        )
        assert result is not None
        assert result.va_to_pa_delta == delta
        assert result.phys >= 0
        # The VA should be a valid kernel VA
        assert arch.is_kernel_va(result.va + 0)  # mask_pointer already applied

    def test_btf_guided_path_finds_init_task(self) -> None:
        """With BTF providing self-ref field offsets, BTF path computes VA."""
        task_base = 0x100_0000  # 64-byte aligned
        delta = 0xFFFF_FFFF_8000_0000
        pid_offset = 1344
        tasks_offset = 1800
        comm_offset = 2208
        # BTF-known self-referential fields
        ptraced_offset = 2400
        ptrace_entry_offset = 2416
        thread_group_offset = 2480

        data = _build_synth_dump_for_va_synthesis(
            task_base=task_base,
            pid_offset=pid_offset,
            tasks_offset=tasks_offset,
            comm_offset=comm_offset,
            self_ref_offsets=(ptraced_offset, ptrace_entry_offset, thread_group_offset),
            delta=delta,
            total_size=task_base + comm_offset + 4096,
        )
        dump = _ScanDump(data)
        arch = X86_64Arch()
        symbols: dict[str, int] = {"_stext": 0xFFFF_FFFF_8100_0000}

        # Build a BTF table with task_struct having the self-ref fields
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        ts_members = [
            BTFMember(name="pid", type_id=0, bit_offset=pid_offset * 8),
            BTFMember(name="comm", type_id=0, bit_offset=comm_offset * 8),
            BTFMember(name="ptraced", type_id=0, bit_offset=ptraced_offset * 8),
            BTFMember(name="ptrace_entry", type_id=0, bit_offset=ptrace_entry_offset * 8),
            BTFMember(name="thread_group", type_id=0, bit_offset=thread_group_offset * 8),
        ]
        ts = BTFType(
            id=1,
            kind=BTFKind.STRUCT,
            name="task_struct",
            members=ts_members,
        )
        btf_table = _make_btf_table([void, ts])

        result = synthesize_init_task_va(
            dump,
            arch,  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols=symbols,
            btf_table=btf_table,
        )
        assert result is not None
        assert result.va_to_pa_delta == delta
        # BTF path should compute exact base: base_phys == task_base
        assert result.phys == task_base
        expected_va = arch.mask_pointer((task_base + delta) & ((1 << 64) - 1))
        assert result.va == expected_va

    def test_no_swapper_returns_none(self) -> None:
        """Dump with no swapper/0 string returns None."""
        data = b"\xcc" * 8192
        dump = _ScanDump(data)
        arch = X86_64Arch()
        result = synthesize_init_task_va(
            dump,
            arch,
            kaslr_shift=0,  # type: ignore[arg-type]
            symbols={},
            btf_table=None,
        )
        assert result is None

    def test_no_physical_ranges_returns_none(self) -> None:
        """Dump format returning empty physical_ranges yields None."""

        @dataclass
        class _EmptyFormat:
            def physical_ranges(self) -> list[tuple[int, int]]:
                return []

        dump = _ScanDump(b"\x00" * 100, format=_EmptyFormat())
        arch = X86_64Arch()
        result = synthesize_init_task_va(
            dump,
            arch,
            kaslr_shift=0,  # type: ignore[arg-type]
            symbols={},
            btf_table=None,
        )
        assert result is None

    def test_insufficient_self_ref_pairs_skipped(self) -> None:
        """Task_struct with only one self-referential pair is skipped (need >= 2)."""
        task_base = 0x100_0000
        delta = 0xFFFF_FFFF_8000_0000
        pid_offset = 1344
        tasks_offset = 1800
        comm_offset = 2208

        # Only ONE self-referential pair — should not be enough
        data = _build_synth_dump_for_va_synthesis(
            task_base=task_base,
            pid_offset=pid_offset,
            tasks_offset=tasks_offset,
            comm_offset=comm_offset,
            self_ref_offsets=(2400,),  # only one
            delta=delta,
            total_size=task_base + comm_offset + 4096,
        )
        dump = _ScanDump(data)
        arch = X86_64Arch()
        result = synthesize_init_task_va(
            dump,
            arch,
            kaslr_shift=0,  # type: ignore[arg-type]
            symbols={"_stext": 0xFFFF_FFFF_8100_0000},
            btf_table=None,
        )
        assert result is None


# ---------------------------------------------------------------------------
# R25 — the anchor everything else is built on
# ---------------------------------------------------------------------------


class TestPlausibilityGuard:
    """`init_task` is in `.data`, so it follows `_stext` by a bounded amount.

    The cheapest true statement about the symbol that a wrong answer cannot
    satisfy. It existed only on the heuristic strategy, which almost never
    runs; the BTF-guided strategy accepted any two agreeing votes in the kernel
    VA range, and that is how a VA derived against a *different copy of the
    kernel image* was published as `init_task` and then used to anchor every
    pointer-following recovery in the pipeline.
    """

    _STEXT = 0xFFFF_FFFF_8100_0000

    def _symbols(self) -> dict[str, int]:
        return {"_stext": self._STEXT}

    def test_a_realistic_distance_is_accepted(self) -> None:
        """26 MiB past `_stext` is what a real corpus dump measures."""
        va = self._STEXT + 26 * 1024 * 1024
        assert _is_plausible_init_task_va(va, self._symbols(), X86_64Arch())

    def test_the_largest_corpus_distance_is_accepted(self) -> None:
        """51.2 MiB, ubuntu-24.04-arm64 — the bound must not exclude reality."""
        va = self._STEXT + 52 * 1024 * 1024
        assert _is_plausible_init_task_va(va, self._symbols(), X86_64Arch())

    def test_a_whole_kaslr_shift_away_is_rejected(self) -> None:
        """The R25 signature: derived against the wrong copy of the image.

        The three measured wrong answers sat 256, 398 and 441 MiB from
        `_stext`, and the tightest cleared the previous 256 MiB test exactly.
        """
        for megabytes in (256, 398, 441):
            va = self._STEXT + megabytes * 1024 * 1024
            assert not _is_plausible_init_task_va(va, self._symbols(), X86_64Arch()), megabytes

    def test_preceding_stext_is_rejected(self) -> None:
        """`.data` follows `.text`; a candidate below `_stext` is not it."""
        va = self._STEXT - 4096
        assert not _is_plausible_init_task_va(va, self._symbols(), X86_64Arch())

    def test_a_non_kernel_va_is_rejected(self) -> None:
        assert not _is_plausible_init_task_va(0x1000, self._symbols(), X86_64Arch())

    def test_without_stext_nothing_can_be_judged(self) -> None:
        """Absence of evidence must not be read as evidence of absence.

        A `CONFIG_KALLSYMS_ALL=n` dump that also lost `_stext` gets no guard —
        the alternative is refusing every such dump on no information at all.
        """
        va = self._STEXT + 900 * 1024 * 1024
        assert _is_plausible_init_task_va(va, {}, X86_64Arch())

    def test_the_bound_has_headroom_over_the_corpus(self) -> None:
        """Pins the margin: 51.2 MiB measured, and the bound is well past it."""
        assert MAX_STEXT_TO_INIT_TASK >= 100 * 1024 * 1024


class TestImplausibilityReason:
    """A rejection that cannot name its cause is the R24 defect in miniature."""

    _STEXT = 0xFFFF_FFFF_8100_0000

    def test_names_the_distance_when_too_far(self) -> None:
        va = self._STEXT + 441 * 1024 * 1024
        reason = _implausibility_reason(va, {"_stext": self._STEXT}, X86_64Arch())
        assert "441.0 MiB" in reason

    def test_names_the_direction_when_below_stext(self) -> None:
        va = self._STEXT - 2 * 1024 * 1024
        reason = _implausibility_reason(va, {"_stext": self._STEXT}, X86_64Arch())
        assert "precedes _stext" in reason

    def test_names_the_range_when_not_a_kernel_va(self) -> None:
        reason = _implausibility_reason(0x1000, {"_stext": self._STEXT}, X86_64Arch())
        assert "not a kernel virtual address" in reason

    def test_names_the_hardware_anchor_when_that_is_what_it_judged(self) -> None:
        """The message must not imply kallsyms answered when it did not."""
        va = self._STEXT + 441 * 1024 * 1024
        reason = _implausibility_reason(va, {}, X86_64Arch(), text_base=self._STEXT)
        assert "hardware-anchor text base" in reason
        assert "441.0 MiB" in reason
        assert "_stext" not in reason

    def test_says_nothing_can_judge_when_no_source_answers(self) -> None:
        reason = _implausibility_reason(self._STEXT + 900 * 1024 * 1024, {}, X86_64Arch())
        assert "neither kallsyms nor a hardware anchor" in reason


class TestPlausibilityWithoutKallsyms:
    """The R25 guard under `CONFIG_KALLSYMS=n`, where it used to fail open.

    With no `_stext` and no `_text` the distance test was unreachable, so
    `_is_plausible_init_task_va` degraded to `arch.is_kernel_va()` on every
    candidate -- and published the first address that looked like a kernel VA.
    The kallsyms-free hardware anchor closes that: the bound binds whenever any
    source can state where text starts, and only when *nothing* can does the
    fail-open survive.
    """

    _TEXT_BASE = 0xFFFF_FFFF_8100_0000

    def test_the_anchor_rejects_an_out_of_range_candidate(self) -> None:
        """The R25 distances, judged with no kallsyms in the symbol table."""
        for megabytes in (256, 398, 441):
            va = self._TEXT_BASE + megabytes * 1024 * 1024
            assert not _is_plausible_init_task_va(
                va, {}, X86_64Arch(), text_base=self._TEXT_BASE
            ), megabytes

    def test_the_anchor_accepts_a_realistic_distance(self) -> None:
        va = self._TEXT_BASE + 26 * 1024 * 1024
        assert _is_plausible_init_task_va(va, {}, X86_64Arch(), text_base=self._TEXT_BASE)

    def test_the_anchor_rejects_a_candidate_below_text(self) -> None:
        assert not _is_plausible_init_task_va(
            self._TEXT_BASE - 4096, {}, X86_64Arch(), text_base=self._TEXT_BASE
        )

    def test_the_same_candidate_would_have_been_accepted_before(self) -> None:
        """Pins the defect itself: without the anchor the guard says yes."""
        va = self._TEXT_BASE + 441 * 1024 * 1024
        assert _is_plausible_init_task_va(va, {}, X86_64Arch())

    def test_kallsyms_still_wins_over_the_anchor(self) -> None:
        """A candidate near `_stext` is accepted even if the anchor is stale."""
        stext = 0xFFFF_FFFF_9000_0000
        va = stext + 8 * 1024 * 1024
        assert _is_plausible_init_task_va(
            va, {"_stext": stext}, X86_64Arch(), text_base=self._TEXT_BASE
        )

    def test_still_fails_open_when_neither_source_answers(self) -> None:
        """Refusing every kallsyms-free, anchor-free dump is worse than this."""
        va = self._TEXT_BASE + 900 * 1024 * 1024
        assert _is_plausible_init_task_va(va, {}, X86_64Arch(), text_base=None)

    def test_text_stands_in_for_stext(self) -> None:
        """`_text` is the fallback name, and it outranks the anchor too."""
        va = self._TEXT_BASE + 441 * 1024 * 1024
        assert not _is_plausible_init_task_va(va, {"_text": self._TEXT_BASE}, X86_64Arch())


def _task_struct_btf(
    *,
    pid_offset: int,
    comm_offset: int,
    self_ref: dict[str, int],
) -> BTFTypeTable:
    """A `task_struct` BTF table naming exactly the fields given."""
    void = BTFType(id=0, kind=BTFKind.VOID, name="")
    members = [
        BTFMember(name="pid", type_id=0, bit_offset=pid_offset * 8),
        BTFMember(name="comm", type_id=0, bit_offset=comm_offset * 8),
    ]
    members += [
        BTFMember(name=name, type_id=0, bit_offset=off * 8) for name, off in self_ref.items()
    ]
    ts = BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=members)
    return _make_btf_table([void, ts])


class TestMisalignedPidCandidate:
    """R25 cause (i): the read window inherited a 4-byte-aligned candidate.

    `validate_init_task_at` returns the first zero u32 with a downstream
    list_head, which is only 4-byte aligned and in practice is not `pid` at
    all. `read_start = task_phys - 4096` inherited that parity, and since
    Stage A walks the buffer at pointer stride from offset 0, every "pointer"
    it read straddled two real ones. No self-referential pair survived, the
    majority vote collapsed below its own threshold, and the correct
    `init_task` was discarded — after which execution fell through to the
    `b"swapper\\x00\\x00"` pattern, which on a LEMON-acquired dump matches a
    never-booted copy of the kernel image.
    """

    def test_an_odd_word_aligned_candidate_still_resolves(self) -> None:
        task_base = 0x100_0000
        delta = 0xFFFF_FFFF_8000_0000
        # 1340 % 8 == 4, so task_phys lands off the pointer grid — the exact
        # condition that separated the failing dumps from the working ones.
        pid_offset = 1340
        comm_offset = 2208
        assert (task_base + pid_offset) % 8 == 4

        data = _build_synth_dump_for_va_synthesis(
            task_base=task_base,
            pid_offset=pid_offset,
            tasks_offset=1800,
            comm_offset=comm_offset,
            self_ref_offsets=(2400, 2416, 2480),
            delta=delta,
            total_size=task_base + comm_offset + 4096,
        )
        arch = X86_64Arch()
        result = synthesize_init_task_va(
            _ScanDump(data),
            arch,  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols={"_stext": 0xFFFF_FFFF_8100_0000},
            btf_table=_task_struct_btf(
                pid_offset=pid_offset,
                comm_offset=comm_offset,
                self_ref={"ptraced": 2400, "ptrace_entry": 2416, "thread_group": 2480},
            ),
        )
        assert result is not None
        assert result.phys == task_base
        assert result.va_to_pa_delta == delta


class TestSynthesisConsumesTheHardwareAnchor:
    """`text_base` reaches every strategy's guard, not just the predicate.

    The parameter is keyword-only and defaults to None, so nothing forces the
    threading to be complete; these drive the whole of
    `synthesize_init_task_va` to prove it is. The synthetic dump resolves to
    `0xFFFF_FFFF_8100_0000`, so an anchor placed 285 MiB below it is the R25
    signature and must be refused with no kallsyms present at all.
    """

    _TASK_BASE = 0x100_0000
    _DELTA = 0xFFFF_FFFF_8000_0000
    _PID = 1340
    _COMM = 2208
    _RESOLVED_VA = 0xFFFF_FFFF_8100_0000

    def _synthesize(self, **kwargs: Any) -> InitTaskResult | None:
        data = _build_synth_dump_for_va_synthesis(
            task_base=self._TASK_BASE,
            pid_offset=self._PID,
            tasks_offset=1800,
            comm_offset=self._COMM,
            self_ref_offsets=(2400, 2416, 2480),
            delta=self._DELTA,
            total_size=self._TASK_BASE + self._COMM + 4096,
        )
        return synthesize_init_task_va(
            _ScanDump(data),
            X86_64Arch(),  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols={},
            btf_table=_task_struct_btf(
                pid_offset=self._PID,
                comm_offset=self._COMM,
                self_ref={"ptraced": 2400, "ptrace_entry": 2416, "thread_group": 2480},
            ),
            **kwargs,
        )

    def test_no_kallsyms_and_no_anchor_still_publishes(self) -> None:
        """The control: this is the fail-open the anchor exists to close."""
        result = self._synthesize()
        assert result is not None
        assert result.va == self._RESOLVED_VA

    def test_an_agreeing_anchor_publishes_the_same_answer(self) -> None:
        result = self._synthesize(text_base=self._RESOLVED_VA)
        assert result is not None
        assert result.va == self._RESOLVED_VA

    def test_an_anchor_285_mib_below_refuses_the_candidate(self) -> None:
        assert self._synthesize(text_base=0xFFFF_FFFF_7000_0000) is None


class TestModernKernelTie:
    """R25 cause (ii): two voters cannot outvote a decoy that ties them.

    `thread_group` left `task_struct` in 6.7, leaving `ptraced` and
    `ptrace_entry` — two votes. Two adjacent self-referential list_heads
    0x100 lower produce two votes for a base 0x100 low, and
    `Counter.most_common` broke the tie by insertion order, which is ascending
    address. Every kernel >= 6.7 in the corpus came out exactly 0x100 low.
    """

    _TASK_BASE = 0x100_0000
    _DELTA = 0xFFFF_FFFF_8000_0000
    _COMM = 2208
    _PTRACED, _PTRACE_ENTRY = 2400, 2416
    #: Decoys placed so that each maps, through the *other* field's offset,
    #: onto a 64-byte-aligned base exactly 0x100 below the real one.
    _DECOYS = (2400 - 256, 2416 - 256)

    def _dump(self) -> bytes:
        return _build_synth_dump_for_va_synthesis(
            task_base=self._TASK_BASE,
            pid_offset=1344,
            tasks_offset=1800,
            comm_offset=self._COMM,
            self_ref_offsets=(*self._DECOYS, self._PTRACED, self._PTRACE_ENTRY),
            delta=self._DELTA,
            total_size=self._TASK_BASE + self._COMM + 4096,
        )

    def test_comm_anchors_the_base_past_the_tie(self) -> None:
        """The matched string is arithmetic, so there is nothing to tie."""
        result = synthesize_init_task_va(
            _ScanDump(self._dump()),
            X86_64Arch(),  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols={"_stext": 0xFFFF_FFFF_8100_0000},
            btf_table=_task_struct_btf(
                pid_offset=1344,
                comm_offset=self._COMM,
                self_ref={"ptraced": self._PTRACED, "ptrace_entry": self._PTRACE_ENTRY},
            ),
        )
        assert result is not None
        assert result.phys == self._TASK_BASE

    def test_an_unbreakable_tie_is_never_resolved_by_address_order(self) -> None:
        """Without `comm` the vote ties, and picking the lower one is the bug.

        BTF here names the two self-referential fields but not `comm`, so the
        exact strategy cannot run. What must not happen is the decoy winning
        because it was inserted first.
        """
        void = BTFType(id=0, kind=BTFKind.VOID, name="")
        ts = BTFType(
            id=1,
            kind=BTFKind.STRUCT,
            name="task_struct",
            members=[
                BTFMember(name="ptraced", type_id=0, bit_offset=self._PTRACED * 8),
                BTFMember(name="ptrace_entry", type_id=0, bit_offset=self._PTRACE_ENTRY * 8),
            ],
        )
        result = synthesize_init_task_va(
            _ScanDump(self._dump()),
            X86_64Arch(),  # type: ignore[arg-type]
            kaslr_shift=0,
            symbols={"_stext": 0xFFFF_FFFF_8100_0000},
            btf_table=_make_btf_table([void, ts]),
        )
        assert result is None or result.phys != self._TASK_BASE - 256


# ---------------------------------------------------------------------------
# R79: pointer width in `validate_init_task_at` comes from the architecture.
#
# The pipeline admits only x86_64 and aarch64 today (pipeline.py), both 64-bit,
# so the parameterisation must be byte-identical on 64 bits. There is no 32-bit
# architecture to run a regression against, so byte-identity is proven
# differentially: `_validate_init_task_at_v0` below is the pre-R79 body,
# verbatim, and the two are asserted to agree over thousands of windows.
#
# NOTE: `_validate_init_task_at_v0` is a ONE-RELEASE differential fixture.
# Delete it (and `TestPointerWidthByteIdentity`) once R79 has shipped and the
# 64-bit behaviour is no longer in question.
# ---------------------------------------------------------------------------


def _validate_init_task_at_v0(
    dump: Any,
    comm_phys: int,
    arch: ArchDefinition | None,
) -> int | None:
    """The pre-R79 body of `validate_init_task_at`, copied verbatim.

    Hardcodes an 8-byte pointer in pass 2 (`& ~7`, stride 8, ``Q``) and a
    literal 16-byte end margin in both passes.
    """
    window_size = min(VALIDATOR_BACKWARD_SPAN, comm_phys)
    if window_size < 56:
        return None
    window_start = comm_phys - window_size
    try:
        window = dump.read(window_start, window_size)
    except Exception:
        return None
    if len(window) != window_size:
        return None

    endian = "<"
    if arch is not None and arch.endianness.value == ">":
        endian = ">"

    def is_kernel_va(value: int) -> bool:
        if arch is not None:
            return arch.is_kernel_va(value)
        return 0xFFFF_8000_0000_0000 <= value <= 0xFFFF_FFFF_FFFF_FFFF

    pid_candidates: list[int] = []
    for off in range(0, window_size - 16, 4):
        val = struct.unpack_from(f"{endian}I", window, off)[0]
        if val == 0:
            pid_candidates.append(off)
    if not pid_candidates:
        return None

    for pid_off in pid_candidates:
        search_start = ((pid_off + 4) + 7) & ~7  # round up to 8
        for lh_off in range(search_start, window_size - 16, 8):
            p1 = struct.unpack_from(f"{endian}Q", window, lh_off)[0]
            p2 = struct.unpack_from(f"{endian}Q", window, lh_off + 8)[0]
            if is_kernel_va(p1) and is_kernel_va(p2):
                return window_start + pid_off
    return None


#: Window sizes sampled by the differential. Includes sizes below
#: `VALIDATOR_BACKWARD_SPAN` so the `min()` clamp and the `< 56` early return
#: are exercised too, and a few full-span windows for realism.
_DIFFERENTIAL_SIZES = (56, 57, 60, 64, 96, 200, 512, 1024, 2400)

#: Kernel-VA generators. The second lands in x86_64's LA57 range, which the
#: `arch is None` fallback rejects -- both implementations share the predicate,
#: so they must still agree, but via the other branch.
_VA_RANGES = (
    (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFF8),
    (0xFF00_0000_0000_0000, 0xFFFF_7FFF_FFFF_FFF8),
)


def _random_window(rng: random.Random, size: int) -> bytes:
    """A window of mostly-nonzero noise with planted zeros and VA pairs."""
    buf = bytearray(bytes(rng.randrange(1, 256) for _ in range(size)))
    for _ in range(rng.randrange(0, 5)):
        off = rng.randrange(0, size // 4) * 4
        buf[off : off + 4] = b"\x00\x00\x00\x00"
    for _ in range(rng.randrange(0, 4)):
        # 8-aligned pairs, as a real 64-bit list_head would be.
        off = rng.randrange(0, max(1, size // 8 - 1)) * 8
        lo, hi = rng.choice(_VA_RANGES)
        for slot in (off, off + 8):
            if slot + 8 <= size:
                buf[slot : slot + 8] = struct.pack("<Q", rng.randrange(lo, hi))
    for _ in range(rng.randrange(0, 3)):
        # 4-aligned-but-not-8-aligned pairs: invisible to an 8-byte stride,
        # visible to a 4-byte one. This is the case the parameterisation is
        # for, and on 64-bit it must stay invisible.
        off = rng.randrange(0, max(1, size // 4 - 1)) * 4 | 4
        lo, hi = rng.choice(_VA_RANGES)
        for slot in (off, off + 8):
            if slot + 8 <= size:
                buf[slot : slot + 8] = struct.pack("<Q", rng.randrange(lo, hi))
    return bytes(buf)


def _adversarial_windows() -> list[tuple[str, bytes, int]]:
    """(name, dump bytes, comm_phys) triples that sit on the edge cases."""
    span = VALIDATOR_BACKWARD_SPAN
    va = struct.pack("<Q", _KVA_X86) + struct.pack("<Q", _KVA_X86_2)

    all_zero = bytes(span)

    no_zeros = bytes((i % 255) + 1 for i in range(span))

    # A zero u32 plus a list_head pair starting exactly at the pass-2 stop
    # bound `window_size - 16`: out of reach for both implementations.
    at_margin = bytearray(no_zeros)
    at_margin[span - 32 : span - 28] = b"\x00\x00\x00\x00"
    at_margin[span - 16 : span] = va

    # The same pair one slot earlier, at `window_size - 24`: in reach.
    inside_margin = bytearray(no_zeros)
    inside_margin[span - 40 : span - 36] = b"\x00\x00\x00\x00"
    inside_margin[span - 24 : span - 8] = va

    return [
        ("all_zero", all_zero, span),
        ("no_zeros", no_zeros, span),
        ("pair_at_margin", bytes(at_margin), span),
        ("pair_inside_margin", bytes(inside_margin), span),
        ("comm_phys_below_56", no_zeros, 55),
        ("comm_phys_below_56_zero", all_zero, 40),
        ("comm_phys_below_span", no_zeros[:1024] + va, 1024 + 16),
        ("comm_phys_zero", b"", 0),
    ]


class TestPointerWidthByteIdentity:
    """R79: the parameterised reader agrees with the pre-R79 one on 64 bits."""

    _ARCHES: tuple[ArchDefinition | None, ...] = (None, X86_64Arch())

    @pytest.mark.parametrize("arch", _ARCHES, ids=["arch_none", "x86_64"])
    def test_agrees_on_seeded_random_windows(self, arch: ArchDefinition | None) -> None:
        rng = random.Random(79_2026)  # fixed seed: reproducible corpus
        disagreements: list[tuple[int, int, int | None, int | None]] = []
        for i in range(2000):
            size = rng.choice(_DIFFERENTIAL_SIZES)
            window = _random_window(rng, size)
            dump = _StubDump(window)
            got = validate_init_task_at(dump, size, arch)  # type: ignore[arg-type]
            want = _validate_init_task_at_v0(dump, size, arch)
            if got != want:
                disagreements.append((i, size, want, got))
        assert disagreements == []

    @pytest.mark.parametrize("arch", _ARCHES, ids=["arch_none", "x86_64"])
    @pytest.mark.parametrize("case", _adversarial_windows(), ids=lambda c: c[0])
    def test_agrees_on_adversarial_windows(
        self,
        arch: ArchDefinition | None,
        case: tuple[str, bytes, int],
    ) -> None:
        _name, data, comm_phys = case
        dump = _StubDump(data)
        assert validate_init_task_at(
            dump,
            comm_phys,
            arch,  # type: ignore[arg-type]
        ) == _validate_init_task_at_v0(dump, comm_phys, arch)

    @pytest.mark.parametrize("ptr_size", [4, 8])
    def test_pass_one_tail_candidates_can_never_return(self, ptr_size: int) -> None:
        """Why pass 1's margin may stay at `2 * ptr_size`.

        The principled margin is `4 + 2 * ptr_size`; the looser one in the
        code admits four extra bytes of PID candidates. Those candidates are
        unreachable: each rounds up to a `search_start` at or past pass 2's
        stop bound, so pass 2's range is empty and they return nothing. The
        equality is therefore a property of pass 2's bound, not of pass 1 --
        which is exactly why the code keeps the literal value rather than
        relying on this.
        """
        for window_size in _DIFFERENTIAL_SIZES:
            stop = window_size - 2 * ptr_size
            tail = range(max(0, stop - 4), stop)
            for pid_off in (o for o in tail if o % 4 == 0):
                search_start = ((pid_off + 4) + ptr_size - 1) & ~(ptr_size - 1)
                assert len(range(search_start, stop, ptr_size)) == 0

    def test_the_margin_case_is_not_vacuous(self) -> None:
        """The two margin windows must actually differ, or they prove nothing."""
        cases = {name: (data, cp) for name, data, cp in _adversarial_windows()}
        at_data, at_cp = cases["pair_at_margin"]
        in_data, in_cp = cases["pair_inside_margin"]
        arch = X86_64Arch()
        assert (
            validate_init_task_at(
                _StubDump(at_data),
                at_cp,
                arch,  # type: ignore[arg-type]
            )
            is None
        )
        assert (
            validate_init_task_at(
                _StubDump(in_data),
                in_cp,
                arch,  # type: ignore[arg-type]
            )
            == VALIDATOR_BACKWARD_SPAN - 40
        )


class _Stub32BitArch(ArchDefinition):
    """A 32-bit little-endian architecture, for R79's positive case only.

    `ArchDefinition` is a plain ABC, so this needs no registry entry.
    `pointer_format` and `is_kernel_va` are inherited and derive themselves
    from `pointer_size` / `endianness` / `kernel_text_vaddr_range`.
    """

    @property
    def name(self) -> str:
        return "stub32"

    @property
    def pointer_size(self) -> int:
        return 4

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        return (0xC000_0000, 0xFFFF_FFFF)


class TestThirtyTwoBitListHead:
    """R79's payload: a 32-bit `list_head` that the 8-byte reader cannot see."""

    _PID_OFF = 1000
    _VA1 = 0xC000_1000
    _VA2 = 0xC000_2000

    def _window(self) -> bytes:
        # 0x5A filler: no zero u32 anywhere else, and no qword in
        # `0xC000_0000..0xFFFF_FFFF` either.
        buf = bytearray(b"\x5a" * VALIDATOR_BACKWARD_SPAN)
        buf[self._PID_OFF : self._PID_OFF + 4] = b"\x00\x00\x00\x00"
        buf[self._PID_OFF + 4 : self._PID_OFF + 8] = struct.pack("<I", self._VA1)
        buf[self._PID_OFF + 8 : self._PID_OFF + 12] = struct.pack("<I", self._VA2)
        return bytes(buf)

    def test_stub_arch_derives_a_32_bit_pointer_format(self) -> None:
        assert _Stub32BitArch().pointer_format == "<I"

    def test_a_32_bit_list_head_is_found(self) -> None:
        arch = _Stub32BitArch()
        dump = _StubDump(self._window())
        found = validate_init_task_at(
            dump,
            VALIDATOR_BACKWARD_SPAN,
            arch,  # type: ignore[arg-type]
        )
        assert found == self._PID_OFF

    def test_the_pre_r79_reader_misses_it(self) -> None:
        """The 8-byte stride straddles the pair; neither qword is a kernel VA.

        `((1000 + 4) + 7) & ~7 == 1008`, so the first qword read spans
        bytes 1008..1015 -- the second 32-bit pointer glued to filler.
        """
        arch = _Stub32BitArch()
        dump = _StubDump(self._window())
        straddled = struct.unpack_from("<Q", self._window(), 1008)[0]
        assert not arch.is_kernel_va(straddled)
        assert _validate_init_task_at_v0(dump, VALIDATOR_BACKWARD_SPAN, arch) is None


class TestSweepWindow:
    """`sweep_window`, the pointer-sweep read extents, on its own.

    Extracted from `synthesize_init_task_va` so the two spans, the alignment
    and the ceiling stay one unit; tested here so that unit has assertions of
    its own rather than only the indirect ones its callers make.
    """

    _COMM = 0x10_0400

    def test_it_returns_the_window_the_sweep_reads(self) -> None:
        task_phys = 0x10_0000
        assert sweep_window(task_phys, self._COMM, X86_64Arch()) == (
            task_phys - 4096,
            self._COMM + 2048,
        )

    def test_the_start_rounds_down_to_a_pointer_boundary(self) -> None:
        """R25: a candidate at ``phys % 8 == 4`` must not skew the stride.

        `validate_init_task_at` returns the first zero u32 with a downstream
        `list_head`, which is only 4-byte aligned, and Stage A walks the buffer
        at pointer stride from offset 0 -- so an un-rounded start made every
        pointer read straddle two real ones and discarded the correct
        `init_task`. Rounding *down* rather than up, because reading four bytes
        early is free and reading four late loses the field.
        """
        read_start, _ = sweep_window(0x10_0004, self._COMM, X86_64Arch())
        assert read_start == 0x0FF000
        assert read_start % 8 == 0

    def test_the_boundary_comes_from_the_architecture_not_from_eight(self) -> None:
        """A 4-byte-pointer architecture rounds to 4, not to 8.

        `_Stub32BitArch` stands in for the x86-32/ARM32 ports: an 8 hardcoded
        here would move this start down to ``0x0FF000`` and read four bytes
        that are not part of any pointer the sweep goes on to unpack.
        """
        read_start, _ = sweep_window(0x10_0006, self._COMM, _Stub32BitArch())
        assert read_start == 0x0FF004

    def test_a_window_past_the_ceiling_is_declined(self) -> None:
        """Not reachable from `synthesize_init_task_va`, and still a guard.

        Its one caller passes a `task_phys` that `validate_init_task_at`
        returned, so `comm_phys - task_phys` is bounded by
        `VALIDATOR_BACKWARD_SPAN` and the window is always ~4.4-8.6 KB. The
        ceiling therefore never decides against a real candidate today; it
        decides against a *second* caller, which is the point of returning
        `None` rather than asserting. Without this the constant could be set to
        any value at all and the suite would stay green.
        """
        assert sweep_window(0, 40_000, X86_64Arch()) is None

    def test_a_window_that_runs_backwards_is_declined(self) -> None:
        """`comm` below the validated base: the other half of the same guard."""
        assert sweep_window(0x2_0000, 1000, X86_64Arch()) is None


# ---------------------------------------------------------------------------
# btf_member_path_offset tests
# ---------------------------------------------------------------------------


def _path_offset_table() -> BTFTypeTable:
    """``struct outer { long pad; path_t root; union { struct { long a; long deep; }; }; }``.

    ``path`` is reached through a TYPEDEF to prove qualifier chasing; ``deep``
    sits two anonymous levels down (a union wrapping a struct), the
    ``ctl_table_header.ctl_table`` shape.
    """
    void = BTFType(id=0, kind=BTFKind.VOID, name="")
    long_t = BTFType(id=1, kind=BTFKind.INT, name="long", size=8)
    path = BTFType(
        id=2,
        kind=BTFKind.STRUCT,
        name="path",
        size=16,
        members=[
            BTFMember(name="mnt", type_id=1, bit_offset=0),
            BTFMember(name="dentry", type_id=1, bit_offset=64),
        ],
    )
    path_td = BTFType(id=3, kind=BTFKind.TYPEDEF, name="path_t", type_id=2)
    inner = BTFType(
        id=4,
        kind=BTFKind.STRUCT,
        name="",
        size=16,
        members=[
            BTFMember(name="a", type_id=1, bit_offset=0),
            BTFMember(name="deep", type_id=1, bit_offset=64),
        ],
    )
    anon_union = BTFType(
        id=5,
        kind=BTFKind.UNION,
        name="",
        size=16,
        members=[
            BTFMember(name="", type_id=4, bit_offset=0),
        ],
    )
    outer = BTFType(
        id=6,
        kind=BTFKind.STRUCT,
        name="outer",
        size=48,
        members=[
            BTFMember(name="pad", type_id=1, bit_offset=0),
            BTFMember(name="root", type_id=3, bit_offset=64),
            BTFMember(name="", type_id=5, bit_offset=192),
            BTFMember(name="flags", type_id=1, bit_offset=320, bit_size=3),
        ],
    )
    return _make_btf_table([void, long_t, path, path_td, inner, anon_union, outer])


class TestBtfMemberPathOffset:
    """Dotted-path offsets: nesting, typedefs, anonymous depth, refusals."""

    def test_single_component_matches_member_offset(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "root") == 8

    def test_nested_component_through_typedef(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "root.dentry") == 16

    def test_member_two_anonymous_levels_down(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "deep") == 32

    def test_missing_component_is_none(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "root.nope") is None

    def test_scalar_in_middle_of_path_is_none(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "pad.x") is None

    def test_bitfield_is_none(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "outer", "flags") is None

    def test_unknown_struct_is_none(self) -> None:
        assert btf_member_path_offset(_path_offset_table(), "nope", "root") is None
