"""The self-referencing-base strategy of `synthesize_init_task_va` and `rank_init_task_bases`.

``init_task`` is referenced by its own ``real_parent``/``parent``/``group_leader``
and by the children of PID 0, so the true base is the candidate with the most
pointers to itself inside the struct *and* the most from outside it. The
synthetic images here reproduce the arista 5.10 shape: an object before
``init_task`` with self-pointing pairs, a non-zero first word at the true base,
three self-base pointers, and (for the multi-copy cases) kernel copies of which
only one is referenced from outside.
"""

from __future__ import annotations

import dataclasses
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda import init_task as it
from pakunoda.arch.mips import MIPS32BEArch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.errors import OutOfBoundsError
from pakunoda.init_task import (
    InitTaskCandidate,
    TaskStructLayout,
    rank_init_task_bases,
    synthesize_init_task_va,
)
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from tests.unit.test_pipeline_validate_init_task import _ScanDump

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

_PID_OFFSET = 1344
_TASKS_OFFSET = 1800
_COMM_OFFSET = 2208
_PAIR_OFFSETS = (2400, 2432, 2480)
_SELF_BASE_OFFSETS = (1008, 1040, 1080)
_FILL = 0x5A
_EXTERNAL_STRIDE = 0x100
_EXTERNAL_START = 0x8000

_X86_64 = X86_64Arch()
_ARCHES: tuple[tuple[ArchDefinition, int], ...] = (
    (_X86_64, 0xFFFF_FFFF_8000_0000),
    (X86_32Arch(), 0xC000_0000),
    (MIPS32BEArch(), 0x8000_0000),
)
_ARCH_IDS = ("x86_64", "x86_32", "mips32_be")


@dataclass(frozen=True)
class _Copy:
    """One kernel copy to plant in a synthetic image."""

    base: int
    delta: int
    self_base_offsets: tuple[int, ...] = _SELF_BASE_OFFSETS
    external_refs: int = 3
    previous_object: bool = True
    comm: bytes = b"swapper/0"


def _word(arch: ArchDefinition, value: int) -> bytes:
    return struct.pack(arch.pointer_format, value & ((1 << (8 * arch.pointer_size)) - 1))


def _put(buf: bytearray, at: int, data: bytes) -> None:
    buf[at : at + len(data)] = data


def _plant(buf: bytearray, arch: ArchDefinition, copy: _Copy) -> None:
    """Write one ``init_task`` into *buf*: pid, tasks, comm, pairs, pointers to itself."""
    base, delta = copy.base, copy.delta
    va = base + delta
    _put(buf, base - 4096, bytes([_FILL]) * (4096 + _COMM_OFFSET + 2048))
    _put(buf, base + _PID_OFFSET, struct.pack(arch.struct_format("I"), 0))
    _put(buf, base + _TASKS_OFFSET, _word(arch, va + 16) + _word(arch, va + 32))
    _put(buf, base + _COMM_OFFSET, copy.comm.ljust(16, b"\x00"))
    for offset in _PAIR_OFFSETS:
        _put(buf, base + offset, 2 * _word(arch, base + offset + delta))
    if copy.previous_object:
        for before in (0x200, 0x1C0):
            _put(buf, base - before, 2 * _word(arch, base - before + delta))
    _put(buf, base, _word(arch, va))  # an empty list_head: must not count
    for offset in copy.self_base_offsets:
        _put(buf, base + offset, _word(arch, va))
    for index in range(copy.external_refs):
        _put(buf, base + _EXTERNAL_START + index * _EXTERNAL_STRIDE, _word(arch, va))


def _image(arch: ArchDefinition, copies: list[_Copy]) -> _ScanDump:
    size = max(c.base for c in copies) + _EXTERNAL_START + 0x4000
    buf = bytearray(size)
    for copy in copies:
        _plant(buf, arch, copy)
    return _ScanDump(bytes(buf))


def _base_for(arch: ArchDefinition) -> int:
    return 0x0010_0000


def _synth(dump: _ScanDump, arch: ArchDefinition, **kwargs: object) -> it.InitTaskResult | None:
    return synthesize_init_task_va(dump, arch, 0, {}, **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------


def _score(phys: int, self_ptrs: int, external: int) -> it._SelfBaseScore:
    return it._SelfBaseScore(
        phys=phys, comm_phys=phys + 2208, self_ptrs=self_ptrs, external_refs=external
    )


class TestDecideSelfBase:
    def test_unique_argmax_of_both_is_accepted(self) -> None:
        winner = _score(0x1000, 3, 10)
        assert it._decide_self_base([_score(0x1100, 1, 2), winner, _score(0x1200, 2, 1)]) == winner

    def test_empty_is_no_decision(self) -> None:
        assert it._decide_self_base([]) is None

    def test_low_self_pointer_count_is_no_decision(self) -> None:
        assert it._decide_self_base([_score(0x1000, 2, 10), _score(0x1100, 1, 0)]) is None

    def test_tie_on_self_pointers_is_no_decision(self) -> None:
        assert it._decide_self_base([_score(0x1000, 3, 10), _score(0x1100, 3, 2)]) is None

    def test_tie_on_external_refs_is_no_decision(self) -> None:
        assert it._decide_self_base([_score(0x1000, 3, 5), _score(0x1100, 1, 5)]) is None

    def test_argmaxes_on_different_candidates_is_no_decision(self) -> None:
        assert it._decide_self_base([_score(0x1000, 3, 1), _score(0x1100, 2, 9)]) is None

    def test_no_external_reference_is_no_decision(self) -> None:
        assert it._decide_self_base([_score(0x1000, 3, 0)]) is None


class TestScoring:
    def test_score_orders_self_pointers_before_external_refs(self) -> None:
        assert _score(0, 3, 0).score > _score(0, 2, 10_000).score
        assert _score(0, 3, 5).score > _score(0, 3, 4).score

    def test_checks_name_the_evidence(self) -> None:
        assert _score(0x1000, 3, 10).checks == (
            "self_base_ptrs=3",
            "external_refs=10",
            "comm@+2208",
        )

    def test_word_at_base_is_not_a_self_pointer(self) -> None:
        score = it._score_self_base(0x1000, 0x2000, [0x1000, 0x1010, 0x1020])
        assert (score.self_ptrs, score.external_refs) == (2, 0)

    def test_hits_beyond_the_size_bound_are_external(self) -> None:
        edge = 0x1000 + it.SELF_BASE_SIZE_BOUND
        score = it._score_self_base(0x1000, 0x2000, [0x1008, edge - 8, edge, edge + 64])
        assert (score.self_ptrs, score.external_refs) == (2, 2)


@pytest.mark.parametrize("ptr_size", [4, 8])
class TestCandidateRange:
    def test_bounds_and_alignment(self, ptr_size: int) -> None:
        comm = 0x10_0000 + 0x2A
        bases = it._self_base_candidates(comm, ptr_size)
        assert all(b % ptr_size == 0 for b in bases)
        assert min(bases) >= comm - it.SELF_BASE_SEARCH_BACKWARD
        assert max(bases) <= comm - it.SELF_BASE_SEARCH_FORWARD
        assert max(bases) > comm - it.SELF_BASE_SEARCH_FORWARD - ptr_size

    def test_clamped_at_physical_zero(self, ptr_size: int) -> None:
        assert min(it._self_base_candidates(2208, ptr_size)) == 0


@pytest.mark.parametrize(("arch", "delta"), _ARCHES, ids=_ARCH_IDS)
class TestWordPositions:
    def test_finds_only_aligned_words_of_the_arch_width_and_order(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        ps = arch.pointer_size
        target = 0xC100_1000 if ps == 4 else 0xFFFF_FFFF_8100_1000
        data = bytearray(16 * ps)
        _put(data, 2 * ps, _word(arch, target))
        _put(data, 5 * ps + 1, _word(arch, target))  # misaligned: must not match
        _put(data, 9 * ps, _word(arch, target))
        found = it._word_positions(0x1000, bytes(data), [target], arch)
        assert found == {target: [0x1000 + 2 * ps, 0x1000 + 9 * ps]}


class _ReadFake:
    """Dump stub: refuses reads wider than *limit*, answers *size* bytes at most."""

    def __init__(self, size: int, limit: int | None = None) -> None:
        self.size, self.limit, self.reads = size, limit, []

    def read(self, phys: int, length: int) -> bytes:
        self.reads.append((phys, length))
        if self.limit is not None and length > self.limit:
            raise OutOfBoundsError("crosses a range")
        return bytes(max(0, min(length, self.size - phys)))


class TestReadWordWindow:
    def test_full_window_when_allowed(self) -> None:
        start, data = it._read_word_window(_ReadFake(1 << 24), 0x80_0000, 8)  # type: ignore[arg-type]
        assert start == 0x80_0000 - it.SELF_BASE_EXTERNAL_SPAN
        assert len(data) == 2 * it.SELF_BASE_EXTERNAL_SPAN

    def test_narrows_when_the_read_crosses_a_range_boundary(self) -> None:
        fake = _ReadFake(1 << 24, limit=512 * 1024)
        window = it._read_word_window(fake, 0x80_0000, 8)  # type: ignore[arg-type]
        assert window is not None
        assert len(window[1]) <= 512 * 1024
        assert len(fake.reads) > 1

    def test_declines_when_even_the_narrowest_window_is_refused(self) -> None:
        assert it._read_word_window(_ReadFake(1 << 24, limit=1024), 0x80_0000, 8) is None  # type: ignore[arg-type]

    def test_short_read_is_whole_words_and_starts_aligned(self) -> None:
        start, data = it._read_word_window(_ReadFake(0x1_0013), 0x1_0000, 8)  # type: ignore[arg-type]
        assert start % 8 == 0
        assert len(data) % 8 == 0

    def test_nothing_up_to_the_hit_is_declined(self) -> None:
        assert it._read_word_window(_ReadFake(0), 0x1000, 8) is None  # type: ignore[arg-type]


class TestCandidateBookkeeping:
    def _cand(self, phys: int, score: float = 1.0) -> InitTaskCandidate:
        return InitTaskCandidate(phys, phys + 1, score, "self_reference", ())

    def test_merge_puts_chosen_first_and_drops_its_duplicate(self) -> None:
        merged = it._merge_candidates(self._cand(2), [self._cand(1), self._cand(2), self._cand(3)])
        assert [c.phys for c in merged] == [2, 1, 3]

    def test_merge_is_bounded(self) -> None:
        many = [self._cand(i) for i in range(100, 140)]
        assert len(it._merge_candidates(self._cand(1), many)) == it.MAX_REPORTED_CANDIDATES

    def test_pick_among_copies_takes_unique_most_referenced(self) -> None:
        rank = it._HitRanking(0, 0, ())
        low, high = (rank, _score(0x1000, 3, 2)), (rank, _score(0x9000, 3, 9))
        assert it._pick_among_copies([low, high]) == high

    def test_pick_among_copies_tie_or_empty_is_none(self) -> None:
        rank = it._HitRanking(0, 0, ())
        tied = [(rank, _score(0x1000, 3, 4)), (rank, _score(0x9000, 3, 4))]
        assert it._pick_among_copies(tied) is None
        assert it._pick_among_copies([]) is None

    def test_ranked_candidates_best_first_and_per_hit_bounded(self) -> None:
        scores = tuple(_score(0x1000 + 8 * i, 3 - i, i) for i in range(3))
        ranking = it._HitRanking(0x2000, 0x1000, scores)
        ranked = it._ranked_candidates([ranking], lambda p, d: p + d, 2)
        assert [c.phys for c in ranked] == [0x1000, 0x1008]
        assert ranked[0].va == 0x2000
        assert ranked[0].source == "self_reference"


# ---------------------------------------------------------------------------
# rank_init_task_bases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("arch", "delta"), _ARCHES, ids=_ARCH_IDS)
class TestRankInitTaskBases:
    def test_true_base_ranks_first_with_replayable_checks(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        base = _base_for(arch)
        ranked = rank_init_task_bases(_image(arch, [_Copy(base, delta)]), arch)
        best = ranked[0]
        assert best.phys == base
        assert best.va == (base + delta) & ((1 << (8 * arch.pointer_size)) - 1)
        assert best.source == "self_reference"
        assert best.checks == ("self_base_ptrs=3", "external_refs=3", f"comm@+{_COMM_OFFSET}")
        assert all(a.score >= b.score for a, b in zip(ranked, ranked[1:], strict=False))

    def test_given_delta_is_used_for_every_hit(self, arch: ArchDefinition, delta: int) -> None:
        base = _base_for(arch)
        dump = _image(arch, [_Copy(base, delta)])
        assert rank_init_task_bases(dump, arch, delta=delta)[0].phys == base

    def test_wrong_delta_finds_no_self_pointers(self, arch: ArchDefinition, delta: int) -> None:
        dump = _image(arch, [_Copy(_base_for(arch), delta)])
        wrong = rank_init_task_bases(dump, arch, delta=delta - 0x10_0000)
        assert all(c.score < it.SELF_BASE_MIN_SELF_POINTERS for c in wrong)

    def test_bare_swapper_comm_is_ranked(self, arch: ArchDefinition, delta: int) -> None:
        base = _base_for(arch)
        ranked = rank_init_task_bases(_image(arch, [_Copy(base, delta, comm=b"swapper")]), arch)
        assert ranked[0].phys == base


class TestRankEdges:
    def test_no_physical_ranges_is_empty(self) -> None:
        dump = _ScanDump(b"\x00" * 64)
        dump.format.physical_ranges = lambda: []  # type: ignore[method-assign]
        assert rank_init_task_bases(dump, _X86_64) == ()

    def test_two_copies_are_judged_copy_by_copy(self) -> None:
        delta2 = 0xFFFF_FFFF_8000_0000 + 0x40_0000
        dump = _image(
            _X86_64,
            [_Copy(0x10_0000, 0xFFFF_FFFF_8000_0000, external_refs=0), _Copy(0x30_0000, delta2)],
        )
        ranked = rank_init_task_bases(dump, _X86_64)
        assert ranked[0].phys == 0x30_0000
        assert 0x10_0000 in {c.phys for c in ranked}

    def test_max_hits_bounds_the_hits_scored(self) -> None:
        delta = 0xFFFF_FFFF_8000_0000
        copies = [_Copy(0x10_0000 * (i + 1), delta + 0x40_0000 * i) for i in range(3)]
        dump = _image(_X86_64, copies)
        assert max(c.phys for c in rank_init_task_bases(dump, _X86_64, max_hits=1)) < 0x18_0000
        assert 0x30_0000 in {c.phys for c in rank_init_task_bases(dump, _X86_64, max_hits=3)}


# ---------------------------------------------------------------------------
# synthesize_init_task_va
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("arch", "delta"), _ARCHES, ids=_ARCH_IDS)
class TestSynthesizeSelfReference:
    def test_arista_shape_returns_the_true_base_verified(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        base = _base_for(arch)
        result = _synth(_image(arch, [_Copy(base, delta)]), arch)
        assert result is not None
        assert result.phys == base
        assert result.va_to_pa_delta == delta
        assert result.source == "self_reference"
        assert result.verified is True
        assert result.checks == ("self_base_ptrs=3", "external_refs=3", f"comm@+{_COMM_OFFSET}")
        assert result.candidates[0].phys == base
        assert len(result.candidates) <= it.MAX_REPORTED_CANDIDATES

    def test_bare_swapper_comm(self, arch: ArchDefinition, delta: int) -> None:
        base = _base_for(arch)
        result = _synth(_image(arch, [_Copy(base, delta, comm=b"swapper")]), arch)
        assert result is not None
        assert (result.phys, result.source) == (base, "self_reference")

    def test_two_copies_only_the_referenced_one_wins(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        far = 0x30_0000
        dump = _image(
            arch,
            [_Copy(_base_for(arch), delta, external_refs=0), _Copy(far, delta + 0x40_0000)],
        )
        result = _synth(dump, arch)
        assert result is not None
        assert (result.phys, result.verified) == (far, True)

    def test_two_equally_referenced_copies_are_no_decision(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        dump = _image(
            arch,
            [_Copy(_base_for(arch), delta), _Copy(0x30_0000, delta + 0x40_0000)],
        )
        result = _synth(dump, arch)
        assert result is not None
        assert result.source == "heuristic"
        assert result.verified is False

    def test_two_self_pointers_is_no_decision_and_never_verified(
        self, arch: ArchDefinition, delta: int
    ) -> None:
        copy = _Copy(_base_for(arch), delta, self_base_offsets=_SELF_BASE_OFFSETS[:2])
        result = _synth(_image(arch, [copy]), arch)
        assert result is not None
        assert result.source == "heuristic"
        assert result.verified is False
        assert result.checks
        assert result.candidates and result.candidates[0].source == "heuristic"

    def test_no_external_reference_is_not_verified(self, arch: ArchDefinition, delta: int) -> None:
        result = _synth(_image(arch, [_Copy(_base_for(arch), delta, external_refs=0)]), arch)
        assert result is not None
        assert result.verified is False


class TestSynthesizeProvenance:
    @staticmethod
    def _btf() -> BTFTypeTable:
        members = [
            BTFMember(name=name, type_id=0, bit_offset=off * 8)
            for name, off in (("pid", _PID_OFFSET), ("comm", _COMM_OFFSET))
        ]
        return BTFTypeTable(
            [
                BTFType(id=0, kind=BTFKind.VOID, name=""),
                BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=members),
            ]
        )

    def test_btf_comm_offset_is_verified_and_skips_self_reference(self) -> None:
        delta = 0xFFFF_FFFF_8000_0000
        dump = _image(_X86_64, [_Copy(0x10_0000, delta)])
        result = _synth(dump, _X86_64, btf_table=self._btf())
        assert result is not None
        assert (result.phys, result.source, result.verified) == (0x10_0000, "btf_comm", True)
        assert result.checks == (f"comm@+{_COMM_OFFSET}",)
        assert result.candidates[0].phys == 0x10_0000

    def test_comm_offset_source_names_btf_or_donor(self) -> None:
        assert it._comm_offset_source(self._btf()) == "btf_comm"
        assert it._comm_offset_source(None) == "donor_layout"
        no_comm = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="")])
        assert it._comm_offset_source(no_comm) == "donor_layout"

    def test_donor_layout_comm_anchor_is_labelled_and_verified(self) -> None:
        evidence = it._BaseEvidence(
            agreeing=[(0x10_0000 + 2400, 0)],
            delta=0xFFFF_FFFF_8000_0000,
            task_phys=0x10_0000 + _PID_OFFSET,
            read_start=0,
            data=b"",
            btf_field_offsets={},
            comm_phys=0x10_0000 + _COMM_OFFSET,
            comm_offset=_COMM_OFFSET,
            comm_source="donor_layout",
        )
        context = it._BaseContext(arch=_X86_64, kaslr_shift=0, symbols={})
        resolved = it._resolve_base_with_provenance(evidence, context)
        assert resolved is not None
        assert (resolved.source, resolved.verified) == ("donor_layout", True)
        assert resolved.phys == 0x10_0000

    def test_no_comm_offset_resolution_is_never_verified(self) -> None:
        delta = 0xFFFF_FFFF_8000_0000
        base = 0x10_0000
        pairs = [(base + off, 0) for off in _PAIR_OFFSETS]
        data = bytes([_FILL]) * 8192
        evidence = it._BaseEvidence(
            agreeing=pairs,
            delta=delta,
            task_phys=base + _PID_OFFSET,
            read_start=base - 4096,
            data=data,
            btf_field_offsets={},
            comm_phys=base + _COMM_OFFSET,
            comm_offset=None,
        )
        context = it._BaseContext(arch=_X86_64, kaslr_shift=0, symbols={})
        resolved = it._resolve_base_with_provenance(evidence, context)
        assert resolved is not None
        assert (resolved.source, resolved.verified) == ("heuristic", False)

    def test_layout_without_comm_offset_still_reaches_self_reference(self) -> None:
        delta = 0xFFFF_FFFF_8000_0000
        dump = _image(_X86_64, [_Copy(0x10_0000, delta)])
        result = _synth(dump, _X86_64, layout=TaskStructLayout(pid_offset=_PID_OFFSET))
        assert result is not None
        assert (result.source, result.verified) == ("self_reference", True)

    def test_frozen_result_keeps_its_shape(self) -> None:
        names = [f.name for f in dataclasses.fields(it.InitTaskResult)]
        assert names == [
            "va",
            "phys",
            "va_to_pa_delta",
            "source",
            "verified",
            "checks",
            "candidates",
        ]


# ---------------------------------------------------------------------------
# heuristic admissibility
# ---------------------------------------------------------------------------


class TestHeuristicAdmissibility:
    def test_pairs_below_the_base_belong_to_the_previous_object(self) -> None:
        base = 0x10_0000
        pairs = [(base - 0x200, 0), (base - 0x1C0, 0), (base + 2400, 0)]
        assert it._pairs_fit_struct_at(base, pairs)

    def test_no_pair_above_the_base_is_inadmissible(self) -> None:
        assert not it._pairs_fit_struct_at(0x10_0000, [(0x10_0000 - 64, 0)])
        assert not it._pairs_fit_struct_at(0x10_0000, [])

    def test_pair_beyond_one_struct_is_inadmissible(self) -> None:
        base = 0x10_0000
        assert not it._pairs_fit_struct_at(base, [(base + it.MAX_TASK_STRUCT_SIZE, 0)])
        assert it._pairs_fit_struct_at(base, [(base + it.MAX_TASK_STRUCT_SIZE - 16, 0)])

    def test_true_base_is_scored_when_a_previous_object_has_lower_pairs(self) -> None:
        base, delta = 0x10_0000, 0xFFFF_FFFF_8000_0000
        dump = _image(_X86_64, [_Copy(base, delta)])
        start = base - 4096
        data = dump.data[start : base + _COMM_OFFSET + 2048]
        pairs = it._vote_on_delta(data, start, _X86_64)
        assert pairs is not None
        resolver = it._BaseResolver(_X86_64, delta, 0, {}, None)
        score = it._heuristic_base_score(resolver, base, pairs[1], start, data, "<Q")
        assert score is not None


# ---------------------------------------------------------------------------
# real corpus (opt-in)
# ---------------------------------------------------------------------------

_ACQUIRED = Path(__file__).resolve().parents[2] / "experiments" / "dumps" / "acquired"
_REAL = (
    ("arista-eos-4.36.1F_5.10.165.Ar-48367454.4361F.lime", 0x2A1_3940),
    ("cumulus-5.10.0_6.1.0-cl-1-amd64_avml.lime", 0x5061_AA40),
)


@pytest.mark.skipif(not os.environ.get("PAKUNODA_TEST_DUMP"), reason="PAKUNODA_TEST_DUMP not set")
@pytest.mark.parametrize(("name", "truth"), _REAL, ids=[n.split("-")[0] for n, _ in _REAL])
def test_real_dump_base_is_exact_and_verified(name: str, truth: int) -> None:
    from pakunoda.core.memory_dump import MemoryDump

    path = _ACQUIRED / name
    if not path.exists():
        pytest.skip(f"{name} not acquired")
    with MemoryDump(path) as dump:
        result = synthesize_init_task_va(dump, _X86_64, 0, {})
    assert result is not None
    assert (result.phys, result.source, result.verified) == (truth, "self_reference", True)
