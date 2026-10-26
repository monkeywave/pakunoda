"""The acceptance rule behind `probes.find_init_task`: never ``verified`` with a wrong base.

The page-table oracle here is a REAL walk over a real 4-level x86_64 table
written into a raw image file -- not a patched ``_walk_va`` -- so "mapped"
means what it means in production: a linear kernel mapping maps every base
that shares its delta.
"""

from __future__ import annotations

import dataclasses
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda import init_task as it
from pakunoda import probes
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.scan_result import ScanResult
from pakunoda.init_task import InitTaskCandidate, InitTaskResult
from pakunoda.paging_root import PagingResult
from pakunoda.recovery.layout.reads import Check, ImageReadsReport, _explicit_fallback
from pakunoda.scanners.linux_banner_scanner import (
    SELECTED_BY_AGREEMENT,
    SELECTED_BY_RANK,
    _chosen_by_agreement,
)
from tests.unit.test_probes_init_task_symbols import (
    DECOY_BANNER,
    DELTA,
    INIT_PHYS,
    REAL_BANNER,
    SYMBOLS,
    TABLES_PHYS,
    _image,
    _map_2mib,
)

if TYPE_CHECKING:
    from pathlib import Path

ARCH = X86_64Arch()
OTHER_DELTA = DELTA + 0x20_0000
ROOT = PagingResult(TABLES_PHYS, 4, 48, 4096, "symbols:init_top_pgt", "caller", True)


def _cand(
    phys: int,
    *,
    trusted: bool = False,
    delta: int = DELTA,
    ext: int = 1,
    score: float = 3.5,
) -> InitTaskCandidate:
    return InitTaskCandidate(
        phys, delta + phys, score, "self_reference", (), trusted=trusted, external_refs=ext
    )


@pytest.fixture
def mapped_dump(tmp_path: Path):  # type: ignore[no-untyped-def]
    """An image whose live tables linearly map ``DELTA + [0, 2 MiB)`` to ``[0, 2 MiB)``."""
    with probes.open_dump(_image(tmp_path, linear_map_delta=DELTA)) as d:
        yield d


class TestSameHitTieIsNeverResolvedByPageTables:
    """The reproduced CRITICAL: two bases of ONE hit share a delta; a linear map maps both."""

    def test_real_walk_maps_both_bases_of_the_same_hit(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        a, b = _cand(0x10_0000 // 0x10, trusted=False), _cand(0x10_0040 // 0x10, trusted=False)
        assert probes._live_maps(mapped_dump, ARCH, ROOT, a)
        assert probes._live_maps(mapped_dump, ARCH, ROOT, b)

    def test_tie_stays_unverified_with_a_root(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        tie = (_cand(0x1000, trusted=False), _cand(0x1040, trusted=False))
        ordered, verified = probes._prefer_mapped(tie, mapped_dump, ARCH, ROOT)
        assert ordered == tie and not verified
        ordered, verified = probes._decide_ranked(tie, mapped_dump, ARCH, lambda: ROOT)
        assert ordered == tie and not verified

    def test_two_trusted_bases_sharing_a_delta_both_map_so_none_is_chosen(  # type: ignore[no-untyped-def]
        self, mapped_dump
    ) -> None:
        same_delta = (
            _cand(0x1000, trusted=True, ext=2),
            _cand(0x1040, trusted=True, ext=2),
        )
        ordered, verified = probes._prefer_mapped(same_delta, mapped_dump, ARCH, ROOT)
        assert ordered == same_delta and not verified


class TestPreferMappedSelectsBetweenKernelCopies:
    def test_exactly_one_mapped_copy_is_chosen_first_and_marked(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        unmapped = _cand(0x1000, trusted=True, delta=OTHER_DELTA, ext=2)
        mapped = _cand(0x2000, trusted=True, ext=2)
        ordered, verified = probes._prefer_mapped((unmapped, mapped), mapped_dump, ARCH, ROOT)
        assert verified and ordered[0].phys == 0x2000
        assert probes.CHECK_PAGE_TABLE_MAPS in ordered[0].checks
        assert ordered[1] == unmapped

    def test_no_mapped_copy_or_no_root_chooses_nothing(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        far = (
            _cand(0x1000, trusted=True, delta=OTHER_DELTA),
            _cand(0x2000, trusted=True, delta=OTHER_DELTA + 0x20_0000),
        )
        assert probes._prefer_mapped(far, mapped_dump, ARCH, ROOT) == (far, False)
        assert probes._prefer_mapped(far, mapped_dump, ARCH, None) == (far, False)

    def test_a_mapped_candidate_that_leads_nothing_is_never_chosen(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        weak = _cand(0x1000, score=2.0)  # mapped, but below the leading score
        far = _cand(0x2000, delta=OTHER_DELTA)
        assert probes._prefer_mapped((weak, far), mapped_dump, ARCH, ROOT) == ((weak, far), False)

    def test_a_tied_copy_leaves_one_leader_so_the_page_tables_decide_nothing(  # type: ignore[no-untyped-def]
        self, mapped_dump
    ) -> None:
        tied = (_cand(0x1000), _cand(0x1040))  # one hit, equal scores, both mapped
        other = _cand(0x2000, delta=OTHER_DELTA)
        cands = (*tied, other)
        assert probes._prefer_mapped(cands, mapped_dump, ARCH, ROOT) == (cands, False)


class TestDecideRanked:
    def test_a_trusted_copy_is_not_verified_while_another_copy_leads(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        # fedora-40 shape: the most-referenced copy is trusted, yet is not the running one
        trusted = _cand(0x1000, trusted=True, delta=OTHER_DELTA, ext=8)
        running = _cand(0x2000, ext=1)
        no_root = probes._decide_ranked((trusted, running), mapped_dump, ARCH, lambda: None)
        assert no_root == ((trusted, running), False)
        ordered, verified = probes._decide_ranked(
            (trusted, running), mapped_dump, ARCH, lambda: ROOT
        )
        assert verified and ordered[0].phys == 0x2000  # the tables map the running copy

    def test_two_leading_copies_are_decided_by_the_one_the_tables_map(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        # ubuntu-24.04 shape: two kernel copies, each a clear leader, neither trusted
        unmapped, mapped = _cand(0x1000, delta=OTHER_DELTA), _cand(0x2000)
        ordered, verified = probes._decide_ranked(
            (unmapped, mapped), mapped_dump, ARCH, lambda: ROOT
        )
        assert verified and ordered[0].phys == 0x2000

    def test_trusted_candidate_leads_even_when_ranked_second(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        weak, strong = _cand(0x1000, trusted=False), _cand(0x2000, trusted=True)
        ordered, verified = probes._decide_ranked((weak, strong), mapped_dump, ARCH, lambda: None)
        assert verified and ordered == (strong, weak)

    def test_root_is_not_computed_unless_two_copies_are_trusted(self, mapped_dump) -> None:  # type: ignore[no-untyped-def]
        def boom() -> PagingResult:
            raise AssertionError("root computed needlessly")

        cands = (_cand(0x1000, trusted=False), _cand(0x2000, trusted=False))
        assert probes._decide_ranked(cands, mapped_dump, ARCH, boom) == (cands, False)


class TestAgainstSymbol:
    def _result(self, va: int = DELTA + INIT_PHYS) -> InitTaskResult:
        return InitTaskResult(va, INIT_PHYS, DELTA, "self_reference", True, ("c",))

    def test_equal_va_is_untouched(self) -> None:
        result = self._result()
        assert probes._against_symbol(result, DELTA + INIT_PHYS, ARCH) is result

    def test_valid_kaslr_slide_stays_verified_and_is_noted(self) -> None:
        slide = 0x18E0_0000  # arch_6.19.10: a link-frame kallsyms, runtime slide 0x18e00000
        checked = probes._against_symbol(self._result(), DELTA + INIT_PHYS - slide, ARCH)
        assert checked.verified
        assert checked.checks[-1] == f"symbol_frame=link slide={slide:#x}"

    def test_a_slide_the_symbols_own_placement_contradicts_is_demoted(self) -> None:
        # fedora-40 shape: the symbol reads back at ANOTHER copy; 0x10000000 is a legal slide
        checked = probes._against_symbol(
            self._result(), DELTA + INIT_PHYS - 0x1000_0000, ARCH, INIT_PHYS + 0x1000
        )
        assert not checked.verified and not any(
            c.startswith("symbol_frame") for c in checked.checks
        )
        agreeing = probes._against_symbol(
            self._result(), DELTA + INIT_PHYS - 0x1000_0000, ARCH, INIT_PHYS
        )
        assert agreeing.verified

    def test_any_other_difference_is_demoted_with_both_vas(self) -> None:
        checked = probes._against_symbol(self._result(), DELTA + INIT_PHYS - 0x1000, ARCH)
        assert not checked.verified
        assert f"symbol_va={DELTA + INIT_PHYS - 0x1000:#x}" in checked.checks
        assert f"ranked_va={DELTA + INIT_PHYS:#x}" in checked.checks

    def test_find_init_task_demotes_a_ranked_base_the_symbol_contradicts(  # type: ignore[no-untyped-def]
        self, tmp_path: Path, monkeypatch
    ) -> None:
        trusted = (_cand(INIT_PHYS, trusted=True),)
        monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: trusted)
        symbols = {"init_task": DELTA + INIT_PHYS + 0x1000}
        with probes.open_dump(_image(tmp_path)) as d:
            result = probes.find_init_task(d, "x86_64", runtime_symbols=symbols)
        assert result is not None and not result.verified
        assert any(c.startswith("symbol_va=") for c in result.checks)

    def test_find_init_task_keeps_a_link_frame_symbol_verified(  # type: ignore[no-untyped-def]
        self, tmp_path: Path, monkeypatch
    ) -> None:
        trusted = (_cand(INIT_PHYS, trusted=True),)
        monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: trusted)
        symbols = {"init_task": DELTA + INIT_PHYS - 0x18E0_0000}
        with probes.open_dump(_image(tmp_path)) as d:
            result = probes.find_init_task(d, "x86_64", runtime_symbols=symbols)
        assert result is not None and result.verified and result.phys == INIT_PHYS
        assert "symbol_frame=link slide=0x18e00000" in result.checks


class TestLegacySweep:
    def test_never_verified_even_when_the_sweep_says_so(self, mapped_dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        swept = InitTaskResult(1, 2, 3, "self_reference", True, ("x",))
        monkeypatch.setattr(probes, "synthesize_init_task_va", lambda *a, **k: swept)
        result = probes._legacy_sweep(mapped_dump, ARCH, 0, None)
        assert result is not None and not result.verified and result.phys == 2

    def test_nothing_swept_is_none(self, mapped_dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.setattr(probes, "synthesize_init_task_va", lambda *a, **k: None)
        assert probes._legacy_sweep(mapped_dump, ARCH, 0, None) is None


class TestPlacedWithDeltas:
    def _stub(self, monkeypatch, exact_for, weak=None, voted=None) -> list:  # type: ignore[no-untyped-def]
        calls: list[tuple[tuple[int, ...], bool]] = []

        def placed(dump, arch, init_va, deltas, *, exact=False, hits=None):  # type: ignore[no-untyped-def]
            calls.append((tuple(deltas), exact))
            if exact:
                hit = next((d for d in deltas if d in exact_for), None)
                return None if hit is None else (hit, ["exact"])
            return weak

        monkeypatch.setattr(probes, "_placed_by_symbol", placed)
        monkeypatch.setattr(probes, "_voted_delta", lambda *a, **k: voted)
        return calls

    def test_an_exactly_agreeing_candidate_delta_is_confirmed(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        calls = self._stub(monkeypatch, exact_for={5})
        assert probes._placed_with_deltas(None, ARCH, 0, 1, [4, 5]) == ((5, ["exact"]), True)  # type: ignore[arg-type]
        assert len(calls) == 1  # the vote is tried only when no candidate agrees

    def test_the_voted_delta_is_the_second_chance(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        self._stub(monkeypatch, exact_for={9}, voted=9)
        assert probes._placed_with_deltas(None, ARCH, 0, 1, [4]) == ((9, ["exact"]), True)  # type: ignore[arg-type]

    def test_a_read_back_only_delta_comes_back_unconfirmed(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        self._stub(monkeypatch, exact_for=set(), weak=(4, ["weak"]))
        assert probes._placed_with_deltas(None, ARCH, 0, 1, [4]) == ((4, ["weak"]), False)  # type: ignore[arg-type]

    def test_nothing_reads_back_is_none(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        self._stub(monkeypatch, exact_for=set())
        assert probes._placed_with_deltas(None, ARCH, 0, 1, [4]) is None  # type: ignore[arg-type]


class TestSingleScanAndCap:
    def test_one_pass_finds_both_comm_patterns_in_priority_order(self, tmp_path: Path) -> None:
        path = tmp_path / "comm.raw"
        data = bytearray(0x20000)
        data[0x9000:0x900A] = b"swapper/0\x00"
        data[0x2000:0x2009] = b"swapper\x00\x00"
        data[0x5000:0x500A] = b"swapper/0\x00"
        path.write_bytes(bytes(data))
        with probes.open_dump(path) as d:
            scanned = it.scan_swapper_comm_hits(d)
        assert scanned.hits == (0x5000, 0x9000, 0x2000) and scanned.bare_dropped == 0

    def test_bare_hits_are_capped_and_counted_but_swapper_0_is_never_dropped(  # type: ignore[no-untyped-def]
        self, tmp_path: Path, monkeypatch
    ) -> None:
        monkeypatch.setattr(it, "MAX_BARE_COMM_HITS", 4)
        path = tmp_path / "many.raw"
        data = bytearray(0x20000)
        for i in range(10):
            data[0x1000 + 0x40 * i : 0x1009 + 0x40 * i] = b"swapper\x00\x00"
        for i in range(3):
            data[0x8000 + 0x40 * i : 0x800A + 0x40 * i] = b"swapper/0\x00"
        path.write_bytes(bytes(data))
        with probes.open_dump(path) as d:
            scanned = it.scan_swapper_comm_hits(d)
        assert len(scanned.hits) == 3 + 4 and scanned.bare_dropped == 6
        assert {0x8000, 0x8040, 0x8080} <= set(scanned.hits)

    def test_capped_hits_are_visible_on_the_result(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        result = InitTaskResult(1, 2, 3, "self_reference", True, ("a",))
        monkeypatch.setattr(
            probes, "scan_swapper_comm_hits", lambda dump: it.SwapperCommHits((1,), 44)
        )
        comm = probes._LazyCommHits(None)  # type: ignore[arg-type]
        assert comm.bare_dropped == 0 and probes._with_cap_check(result, comm) is result
        assert list(comm) == [1]  # the first use scans
        capped = probes._with_cap_check(result, comm)
        assert capped is not None and capped.checks[-1] == "comm_hits_capped=44"
        assert probes._with_cap_check(None, comm) is None

    def test_a_symbol_the_page_tables_confirm_never_scans_for_comm(  # type: ignore[no-untyped-def]
        self, tmp_path: Path, monkeypatch
    ) -> None:
        def boom(dump):  # type: ignore[no-untyped-def]
            raise AssertionError("swapper scan was not needed")

        monkeypatch.setattr(probes, "scan_swapper_comm_hits", boom)
        monkeypatch.setattr(probes, "_symbol_delta_candidates", lambda *a, **k: [])
        with probes.open_dump(_image(tmp_path, linear_map_delta=DELTA)) as d:
            root = PagingResult(TABLES_PHYS, 4, 48, 4096, "symbols:init_top_pgt", "caller", True)
            result = probes.find_init_task(
                d, "x86_64", runtime_symbols=SYMBOLS, page_table_root=root
            )
        assert result is not None and result.verified
        assert probes.CHECK_PAGE_TABLE_MAPS in result.checks

    def test_find_init_task_scans_for_comm_once(self, tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        with probes.open_dump(_image(tmp_path)) as d:
            counts = {"scan_pattern": 0, "scan_patterns": 0}
            for name in counts:
                real = getattr(d, name)

                def counted(patterns, *a, _name=name, _real=real, **k):  # type: ignore[no-untyped-def]
                    pats = patterns if isinstance(patterns, (list, tuple)) else [patterns]
                    counts[_name] += any(b"swapper" in p for p in pats)
                    return _real(patterns, *a, **k)

                monkeypatch.setattr(d, name, counted)
            result = probes.find_init_task(d, "x86_64", runtime_symbols=SYMBOLS)
        assert result is not None and result.verified
        assert counts["scan_patterns"] == 1  # swapper comm: one pass per call
        assert counts["scan_pattern"] == 0

    def test_passing_hits_matches_scanning_for_them(self, tmp_path: Path) -> None:
        with probes.open_dump(_image(tmp_path)) as d:
            hits = it.scan_swapper_comm_hits(d).hits
            assert it.rank_init_task_bases(d, ARCH, delta=DELTA, hits=hits) == (
                it.rank_init_task_bases(d, ARCH, delta=DELTA)
            )


class TestRankMarksTheDecisionRule:
    def test_the_true_base_is_trusted_with_its_external_refs(self, tmp_path: Path) -> None:
        with probes.open_dump(_image(tmp_path)) as d:
            ranked = it.rank_init_task_bases(d, ARCH, delta=DELTA)
            picked = it.trusted_candidate(ranked)
        assert picked is not None and picked.phys == INIT_PHYS and picked.external_refs == 1

    def test_no_external_reference_means_no_trust(self, tmp_path: Path) -> None:
        with probes.open_dump(_image(tmp_path, external_refs=0)) as d:
            ranked = it.rank_init_task_bases(d, ARCH, delta=DELTA)
        assert ranked and it.trusted_candidate(ranked) is None  # score is 3.0, rule says no

    def test_trusted_candidate_ties_on_external_refs_are_no_decision(self) -> None:
        tie = (_cand(1, trusted=True, ext=2), _cand(2, trusted=True, ext=2))
        assert it.trusted_candidate(tie) is None
        more = (_cand(1, trusted=True, ext=2), _cand(2, trusted=True, ext=5))
        assert it.trusted_candidate(more) == more[1]


class TestAcceptedSelfBases:
    def _ranking(self, delta: int) -> it._HitRanking:
        score = it._SelfBaseScore(phys=0x1000, comm_phys=0x1600, self_ptrs=3, external_refs=2)
        return it._HitRanking(0x1600, delta, (score,))

    def _sweep(self, symbols: dict[str, int]) -> it._SweepContext:
        return it._SweepContext(  # type: ignore[call-arg]
            None,
            ARCH,
            0,
            symbols,
            None,
            {},
            None,
            None,
            "btf",  # type: ignore[arg-type]
        )

    def test_a_decided_plausible_base_is_accepted(self) -> None:
        accepted = it._accepted_self_bases(self._sweep({}), [self._ranking(DELTA)])
        assert [s.phys for _, s in accepted] == [0x1000]

    def test_an_implausible_va_is_rejected(self) -> None:
        # a VA below the kernel range is not init_task at any delta
        assert it._accepted_self_bases(self._sweep({}), [self._ranking(0x1000)]) == []

    def test_an_undecided_hit_is_skipped(self) -> None:
        undecided = it._HitRanking(0x1600, DELTA, ())
        assert it._accepted_self_bases(self._sweep({}), [undecided]) == []


class TestHitsWithoutDelta:
    def _rank(self, comm: int) -> it._HitRanking:
        return it._HitRanking(comm, 0, ())

    def test_skipped_hits_are_those_examined_but_unranked(self) -> None:
        assert it._hits_without_delta([1, 2, 3], [self._rank(2)]) == frozenset({1, 3})

    def test_duplicates_collapse(self) -> None:
        assert it._hits_without_delta([5, 5, 6], [self._rank(6)]) == frozenset({5})

    def test_a_full_ranking_list_means_the_tail_was_never_examined(self) -> None:
        ranked = [self._rank(h) for h in range(2, 2 * it.DEFAULT_MAX_HITS + 1, 2)]
        hits = list(range(1, 2 * it.DEFAULT_MAX_HITS + 6))
        skipped = it._hits_without_delta(hits, ranked)
        assert max(skipped) < ranked[-1].comm_phys  # nothing after the last ranking
        assert 1 in skipped


class TestExplicitFallback:
    def _report(self, **overrides) -> ImageReadsReport:  # type: ignore[no-untyped-def]
        fields = {
            "va_pa_delta": 0x1000,
            "delta_source": "init_task",
            "window": (0, 1),
            "banner": Check.FAILED,
            "kimage_voffset": Check.SKIPPED,
        }
        fields.update(overrides)
        return ImageReadsReport(**fields)  # type: ignore[arg-type]

    def test_retries_with_the_explicit_delta_when_the_derived_one_failed(self) -> None:
        assert _explicit_fallback(self._report(), 0x2000) == 0x2000

    def test_no_retry_without_an_explicit_delta_or_when_nothing_failed(self) -> None:
        assert _explicit_fallback(self._report(), None) is None
        assert _explicit_fallback(self._report(banner=Check.PASSED), 0x2000) is None

    def test_no_retry_when_the_delta_did_not_come_from_init_task(self) -> None:
        assert _explicit_fallback(self._report(delta_source="explicit"), 0x2000) is None

    def test_no_retry_with_the_same_delta(self) -> None:
        assert _explicit_fallback(self._report(), 0x1000) is None


class TestChosenByAgreement:
    def _copy(self, offset: int) -> ScanResult:
        return ScanResult(offset, "banner", 0.9, (), "banner")

    def test_the_copy_whose_delta_reads_back_wins(self, tmp_path: Path) -> None:
        with probes.open_dump(_image(tmp_path)) as d:
            copies = [self._copy(DECOY_BANNER), self._copy(REAL_BANNER)]
            chosen = _chosen_by_agreement(d, copies, SYMBOLS)
        assert chosen.offset == REAL_BANNER
        assert chosen.metadata["selected_by"] == SELECTED_BY_AGREEMENT

    def test_no_agreement_falls_back_to_the_best_ranked_copy(self, tmp_path: Path) -> None:
        symbols = {**SYMBOLS, "linux_banner": 0x10}
        with probes.open_dump(_image(tmp_path)) as d:
            copies = [self._copy(DECOY_BANNER), self._copy(REAL_BANNER)]
            chosen = _chosen_by_agreement(d, copies, symbols)
        assert chosen.offset == DECOY_BANNER
        assert chosen.metadata["selected_by"] == SELECTED_BY_RANK


def test_word_positions_canonicalises_words_like_every_other_pointer_read() -> None:
    class Tagged(X86_64Arch):
        def mask_pointer(self, value: int) -> int:
            return value & 0x00FF_FFFF_FFFF_FFFF

    target = 0x0000_1234_5678_9ABC
    data = struct.pack("<2Q", 0xAA00_1234_5678_9ABC, 7)
    found = it._word_positions(0x100, data, [target], Tagged())
    assert found == {target: [0x100]}
    assert it._word_positions(0x100, data, [target], X86_64Arch()) == {target: []}


def test_map_helper_builds_a_real_walkable_linear_table(tmp_path: Path) -> None:
    data = bytearray(0x40000)
    _map_2mib(data, DELTA, 0)
    path = tmp_path / "t.raw"
    path.write_bytes(bytes(data))
    with probes.open_dump(path) as d:
        assert probes._walk_va(d, ARCH, ROOT, DELTA + 0x1234) == 0x1234
        assert probes._walk_va(d, ARCH, ROOT, OTHER_DELTA + 0x1234) is None
    assert dataclasses.is_dataclass(ROOT)


class TestLeadingCandidates:
    def test_one_strict_leader_per_delta(self) -> None:
        a, b = _cand(1, score=4.0), _cand(2, score=3.2)
        c = _cand(3, delta=OTHER_DELTA, score=3.1)
        assert it.leading_candidates([a, b, c]) == [a, c]

    def test_a_tie_or_a_low_top_leaves_the_copy_leaderless(self) -> None:
        assert it.leading_candidates([_cand(1, score=4.0), _cand(2, score=4.0)]) == []
        assert it.leading_candidates([_cand(1, score=2.9)]) == []
        assert it.leading_candidates([]) == []

    def test_no_external_reference_never_leads(self) -> None:
        assert it.leading_candidates([_cand(1, score=3.0, ext=0)]) == []


class TestContestedSymbolPlacement:
    def test_a_ranked_page_table_base_elsewhere_demotes_an_agreement_only_symbol(  # type: ignore[no-untyped-def]
        self, tmp_path: Path, monkeypatch
    ) -> None:
        # fedora-40 shape: the symbol agrees with copy 2; the live tables map copy 1.
        copy1 = _cand(0x2000, trusted=True, ext=8)
        copy2 = _cand(INIT_PHYS, delta=OTHER_DELTA, ext=1)
        monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: (copy1, copy2))
        monkeypatch.setattr(probes, "_symbol_delta_candidates", lambda *a, **k: [OTHER_DELTA])
        root = ROOT
        symbols = {"init_task": OTHER_DELTA + INIT_PHYS}
        with probes.open_dump(_image(tmp_path, linear_map_delta=DELTA)) as d:
            monkeypatch.setattr(probes, "_agrees_exactly", lambda *a, **k: True)
            result = probes.find_init_task(
                d, "x86_64", runtime_symbols=symbols, page_table_root=root
            )
        assert result is not None and not result.verified
        assert {c.phys for c in result.candidates} == {0x2000, INIT_PHYS}
