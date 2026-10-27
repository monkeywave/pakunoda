"""`profile_selector.settle_banner_copy`: keep the copy the table vouches for (N5-22).

Discovery keeps the rank-best copy, and a stale image in page cache carries
the running release string. The settle filters the same-release copies
against the run's own symbol table and moves the run only when exactly one
copy's delta places a running ``init_task``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from pakunoda.core.translate import AGREEMENT_INIT_TASK_COMM, AGREEMENT_INIT_TASK_WINDOW
from pakunoda.pipeline_stages.keys import BANNER_COPY_KEY, BANNER_COPY_RESELECTED_WARNING
from pakunoda.pipeline_stages.result import PipelineResult
from pakunoda.profile_selector import (
    KallsymsExtraction,
    _publish_live_extraction,
    settle_banner_copy,
)
from tests.unit.synthetic_banner_copies import (
    BANNER_VA,
    COMM_OFFSET,
    DUMP_SIZE,
    INIT_TASK_OFF,
    OTHER_RELEASE,
    RELEASE,
    RUNNING,
    RUNNING_TEXT,
    STALE,
    STALE_TEXT,
    SYMBOLS,
    THIRD,
    banner_copy,
    comm_at,
    releases_at,
)

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from tests.conftest import RawFactory

_RELEASES = ["init_uts_ns:release", "linux_proc_banner:release"]


def _result(*copies: ScanResult, held: ScanResult | None = None) -> PipelineResult:
    """A run holding *held* (default: the first copy) as its banner."""
    held = held or copies[0]
    result = PipelineResult(kernel_version=RELEASE)
    result.scan_results = list(copies)
    result.banner_bytes, result.banner_phys = held.data, held.offset
    return result


def _stale_then_running() -> PipelineResult:
    return _result(banner_copy(STALE, STALE_TEXT), banner_copy(RUNNING))


def _running_at(raw_dump: RawFactory, *copies: int) -> MemoryDump:
    """A dump with ``swapper/0`` at each named copy's ``init_task.comm``."""
    writes: dict[int, bytes] = {}
    for copy in copies:
        writes.update(comm_at(copy))
    return raw_dump(DUMP_SIZE, writes)


def _reselections(result: PipelineResult) -> list[str]:
    return [w for w in result.warnings if w.startswith("Banner copy re-selected")]


class TestTheOneSurvivorIsAdopted:
    def test_moves_and_warns(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        settle_banner_copy(result, _running_at(raw_dump, RUNNING), SYMBOLS, comm_offset=COMM_OFFSET)
        assert (result.banner_phys, result.banner_bytes) == (RUNNING, RUNNING_TEXT)
        assert result.kernel_version == RELEASE
        expected = BANNER_COPY_RESELECTED_WARNING.format(STALE, RUNNING, AGREEMENT_INIT_TASK_COMM)
        assert _reselections(result) == [expected]
        assert expected == (
            f"Banner copy re-selected from {STALE:#x} to {RUNNING:#x}: only its delta "
            f"reads back {AGREEMENT_INIT_TASK_COMM} (symbol agreement)"
        )

    def test_record_names_the_kept_copy_and_every_rejected_one(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        dump = raw_dump(DUMP_SIZE, {**comm_at(RUNNING), **releases_at(STALE)})
        settle_banner_copy(result, dump, SYMBOLS, comm_offset=COMM_OFFSET)
        assert result.metadata[BANNER_COPY_KEY] == {
            "selected_by": "symbol_agreement",
            "banner_phys": RUNNING,
            "previous": STALE,
            "agreements": [AGREEMENT_INIT_TASK_COMM],
            "comm_offset": COMM_OFFSET,
            "rejected": [{"banner_phys": STALE, "agreements": _RELEASES}],
        }

    def test_same_bytes_move_only_the_offset(self, raw_dump: RawFactory) -> None:
        result = _result(banner_copy(STALE), banner_copy(RUNNING))
        settle_banner_copy(result, _running_at(raw_dump, RUNNING), SYMBOLS)
        assert (result.banner_phys, result.banner_bytes) == (RUNNING, RUNNING_TEXT)

    def test_the_held_survivor_stays_without_a_warning(self, raw_dump: RawFactory) -> None:
        running = banner_copy(RUNNING)
        result = _result(banner_copy(STALE, STALE_TEXT), running, held=running)
        settle_banner_copy(result, _running_at(raw_dump, RUNNING), SYMBOLS)
        assert result.banner_phys == RUNNING and _reselections(result) == []
        record = result.metadata[BANNER_COPY_KEY]
        assert record["selected_by"] == "symbol_agreement"
        assert record["banner_phys"] == record["previous"] == RUNNING


class TestTheHeldCopyStands:
    """Zero or several survivors: the held copy stays and the record says why."""

    @pytest.mark.parametrize(
        ("survivors", "reason"),
        [
            pytest.param((), {"candidates": 0}, id="none"),
            pytest.param((STALE, RUNNING), {"ambiguous": [STALE, RUNNING]}, id="two"),
        ],
    )
    def test_record_and_no_warning(
        self, raw_dump: RawFactory, survivors: tuple[int, ...], reason: dict[str, object]
    ) -> None:
        result = _stale_then_running()
        settle_banner_copy(result, _running_at(raw_dump, *survivors), SYMBOLS)
        assert result.banner_phys == STALE and _reselections(result) == []
        record = result.metadata[BANNER_COPY_KEY]
        assert (record["selected_by"], record["banner_phys"]) == ("rank", STALE)
        assert {k: record[k] for k in reason} == reason
        assert record["comm_offset"] is None

    def test_release_read_backs_do_not_move_the_run(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        settle_banner_copy(result, raw_dump(DUMP_SIZE, releases_at(RUNNING)), SYMBOLS)
        record = result.metadata[BANNER_COPY_KEY]
        assert result.banner_phys == STALE and record["candidates"] == 0
        assert record["rejected"] == [{"banner_phys": RUNNING, "agreements": _RELEASES}]

    def test_two_survivors_besides_the_held_copy_are_ambiguous(self, raw_dump: RawFactory) -> None:
        result = _result(banner_copy(STALE), banner_copy(RUNNING), banner_copy(THIRD))
        settle_banner_copy(result, _running_at(raw_dump, RUNNING, THIRD), SYMBOLS)
        assert result.banner_phys == STALE
        assert result.metadata[BANNER_COPY_KEY]["ambiguous"] == [RUNNING, THIRD]
        running_labels = result.metadata[BANNER_COPY_KEY]["rejected"][0]["agreements"]
        assert running_labels == [AGREEMENT_INIT_TASK_WINDOW]


class TestOtherReleases:
    @pytest.mark.parametrize("with_running_copy", [False, True])
    def test_another_release_is_never_a_candidate(
        self, raw_dump: RawFactory, with_running_copy: bool
    ) -> None:
        other = banner_copy(THIRD, release=OTHER_RELEASE)
        same = [banner_copy(RUNNING)] if with_running_copy else []
        result = _result(banner_copy(STALE, STALE_TEXT), *same, other)
        settle_banner_copy(result, _running_at(raw_dump, RUNNING, THIRD), SYMBOLS)
        if not with_running_copy:  # one same-release copy: nothing to settle
            assert result.banner_phys == STALE and BANNER_COPY_KEY not in result.metadata
            return
        rejected = result.metadata[BANNER_COPY_KEY]["rejected"]
        assert [r["banner_phys"] for r in rejected] == [STALE]
        assert result.banner_phys == RUNNING


class TestNoOpsAndRepeats:
    def test_a_repeat_with_the_same_comm_offset_is_skipped(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        dump = _running_at(raw_dump, RUNNING)
        settle_banner_copy(result, dump, SYMBOLS)
        record = result.metadata[BANNER_COPY_KEY]
        with patch("pakunoda.profile_selector.choose_banner_copy") as choose:
            settle_banner_copy(result, dump, SYMBOLS)
        choose.assert_not_called()
        assert result.metadata[BANNER_COPY_KEY] is record
        assert result.banner_phys == RUNNING and len(_reselections(result)) == 1

    def test_a_new_comm_offset_re_vets_the_held_copy(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        dump = _running_at(raw_dump, RUNNING)
        settle_banner_copy(result, dump, SYMBOLS)
        settle_banner_copy(result, dump, SYMBOLS, comm_offset=COMM_OFFSET)
        record = result.metadata[BANNER_COPY_KEY]
        assert record["comm_offset"] == COMM_OFFSET and record["previous"] == RUNNING
        assert result.banner_phys == RUNNING and len(_reselections(result)) == 1

    @pytest.mark.parametrize(
        "symbols",
        [
            {"linux_banner": BANNER_VA},  # CONFIG_KALLSYMS_ALL=n: no init_task
            {"init_task": BANNER_VA + INIT_TASK_OFF},
            {},
        ],
    )
    def test_no_op_without_both_symbols(
        self, raw_dump: RawFactory, symbols: dict[str, int]
    ) -> None:
        result = _stale_then_running()
        settle_banner_copy(result, _running_at(raw_dump, RUNNING), symbols)
        assert result.banner_phys == STALE and BANNER_COPY_KEY not in result.metadata

    def test_no_op_without_a_held_banner(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        result.banner_phys, result.banner_bytes = None, None
        settle_banner_copy(result, _running_at(raw_dump, RUNNING), SYMBOLS)
        assert result.banner_phys is None and BANNER_COPY_KEY not in result.metadata


class TestPublishLiveExtractionSettlesFirst:
    """The donor/no-BTF leg hands `merge_kallsyms_anchors` the vetted copy."""

    def test_the_anchors_see_the_settled_copy(self, raw_dump: RawFactory) -> None:
        result = _stale_then_running()
        extraction = KallsymsExtraction(symbols=dict(SYMBOLS), kaslr_shift=0)
        with patch("pakunoda.profile_selector.merge_kallsyms_anchors") as merge:
            _publish_live_extraction(_running_at(raw_dump, RUNNING), None, result, extraction, None)
        assert merge.call_args.args[4] == RUNNING
        assert result.metadata[BANNER_COPY_KEY]["banner_phys"] == RUNNING
