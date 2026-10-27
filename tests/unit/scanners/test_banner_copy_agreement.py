"""Which ``linux_banner`` copy a symbol table vouches for (N5-22).

A never-booted kernel image in page cache carries the running release string
and keeps its data intact, so its banner copy scores both release read-backs.
Only the idle task's comm -- ``swapper/0`` once SMP boot has run, bare
``swapper`` in an image that never ran -- says which copy belongs to the
running kernel. ``choose_banner_copy`` therefore filters on it: exactly one
survivor wins, and anything else leaves the best-ranked copy standing.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.core.translate import AGREEMENT_INIT_TASK_COMM, AGREEMENT_INIT_TASK_WINDOW
from pakunoda.scanners.linux_banner_scanner import (
    SELECTED_BY_AGREEMENT,
    SELECTED_BY_RANK,
    banner_agreements,
    choose_banner_copy,
    copy_agreement,
)
from tests.unit.synthetic_banner_copies import (
    COMM_OFFSET,
    DUMP_SIZE,
    RUNNING,
    STALE,
    SYMBOLS,
    THIRD,
    WINDOW_COMM_OFF,
    banner_copy,
    comm_at,
    releases_at,
)

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from tests.conftest import RawFactory


def _choose(dump: MemoryDump, *offsets: int, **kwargs: Any) -> ScanResult:
    return choose_banner_copy(dump, [banner_copy(o) for o in offsets], SYMBOLS, **kwargs)


class TestChooseBannerCopy:
    def test_the_one_survivor_wins_and_carries_every_copys_evidence(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump(DUMP_SIZE, {**releases_at(STALE), **comm_at(RUNNING)})
        chosen = _choose(dump, STALE, RUNNING, comm_offset=COMM_OFFSET)
        assert chosen.offset == RUNNING
        assert chosen.metadata["selected_by"] == SELECTED_BY_AGREEMENT
        assert chosen.metadata["agreements"] == (AGREEMENT_INIT_TASK_COMM,)
        assert chosen.metadata["survivors"] == (RUNNING,)
        assert chosen.metadata["copy_agreements"] == (
            (STALE, ("init_uts_ns:release", "linux_proc_banner:release")),
            (RUNNING, (AGREEMENT_INIT_TASK_COMM,)),
        )

    def test_exact_comm_offset_separates_what_the_window_cannot(self, raw_dump: RawFactory) -> None:
        # The stale copy's window holds another CPU's idle comm; only the
        # running copy has swapper/0 exactly at task_struct.comm.
        stale_window = comm_at(STALE, b"swapper/1\x00", WINDOW_COMM_OFF)
        dump = raw_dump(DUMP_SIZE, {**stale_window, **comm_at(RUNNING)})
        by_window = _choose(dump, STALE, RUNNING)
        assert (by_window.offset, by_window.metadata["selected_by"]) == (STALE, SELECTED_BY_RANK)
        assert by_window.metadata["survivors"] == (STALE, RUNNING)
        assert _choose(dump, STALE, RUNNING, comm_offset=COMM_OFFSET).offset == RUNNING

    def test_bare_swapper_is_no_survivor(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(DUMP_SIZE, {**comm_at(STALE, b"swapper\x00\x00"), **comm_at(RUNNING)})
        for kwargs in ({}, {"comm_offset": COMM_OFFSET}):
            assert _choose(dump, STALE, RUNNING, **kwargs).offset == RUNNING

    def test_release_read_backs_do_not_rank(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(DUMP_SIZE, releases_at(RUNNING))
        chosen = _choose(dump, STALE, RUNNING)
        assert (chosen.offset, chosen.metadata["selected_by"]) == (STALE, SELECTED_BY_RANK)
        assert chosen.metadata["survivors"] == ()
        assert banner_agreements(dump, banner_copy(RUNNING), SYMBOLS) == [
            "init_uts_ns:release",
            "linux_proc_banner:release",
        ]

    def test_several_survivors_keep_the_best_ranked_copy(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(DUMP_SIZE, {**comm_at(RUNNING), **comm_at(THIRD)})
        chosen = _choose(dump, STALE, RUNNING, THIRD, comm_offset=COMM_OFFSET)
        assert (chosen.offset, chosen.metadata["selected_by"]) == (STALE, SELECTED_BY_RANK)
        assert chosen.metadata["survivors"] == (RUNNING, THIRD)
        assert chosen.metadata["agreements"] == ()

    def test_an_unaligned_copy_is_no_candidate(self, raw_dump: RawFactory) -> None:
        unaligned = RUNNING + 0x10
        dump = raw_dump(DUMP_SIZE, {**releases_at(unaligned), **comm_at(unaligned)})
        agreement = copy_agreement(dump, banner_copy(unaligned), SYMBOLS)
        assert not agreement.places_running_init_task and agreement.labels == ()
        chosen = _choose(dump, STALE, unaligned)
        assert (chosen.offset, chosen.metadata["selected_by"]) == (STALE, SELECTED_BY_RANK)

    def test_the_window_label_without_a_comm_offset(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(DUMP_SIZE, comm_at(RUNNING))
        assert _choose(dump, STALE, RUNNING).metadata["agreements"] == (AGREEMENT_INIT_TASK_WINDOW,)
