"""`extract_isf` as a background job: progress, cancel and timeout_s.

The pipeline's `_execute` is replaced by a stub that walks named stages
through the real `_RunClock`, so these tests pin the job-control contract
without depending on any scanner.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda
from pakunoda.errors import ScanCancelledError, ScanTimeoutError
from pakunoda.pipeline import Pipeline, PipelineResult, _RunClock

if TYPE_CHECKING:
    from collections.abc import Callable

STAGES = ("viability", "discovery_wave", "btf_scan", "isf_generation")


def _stub_execute(checks_per_stage: int = 2) -> Callable[..., None]:
    """An `_execute` that begins each of `STAGES` and checks mid-stage."""

    def execute(
        dump_path: Path,
        config: Any,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        for stage in STAGES:
            clock.begin(stage)
            for i in range(checks_per_stage):
                clock.check(f"{stage} window {i}")
        result.success = True

    return execute


def _run(**kwargs: Any) -> PipelineResult:
    with patch.object(Pipeline, "_execute", side_effect=_stub_execute(), autospec=False):
        return pakunoda.extract_isf(Path("/fake/dump.lime"), **kwargs)


def _cancel_after(n: int) -> Callable[[], bool]:
    """A predicate that turns true on its *n*-th poll and stays true."""
    polls = [0]

    def cancel() -> bool:
        polls[0] += 1
        return polls[0] >= n

    return cancel


class TestScanCancelledError:
    def test_is_a_timeout_so_every_reraise_arm_stops_the_scan(self) -> None:
        assert issubclass(ScanCancelledError, ScanTimeoutError)


class TestRunClockCancel:
    def test_cancel_before_start_refuses_first_stage(self) -> None:
        clock = _RunClock(None, None, PipelineResult(), lambda: True)
        with pytest.raises(ScanCancelledError, match="before stage 'btf_scan'"):
            clock.begin("btf_scan")

    def test_cancel_is_polled_by_in_scan_check(self) -> None:
        clock = _RunClock(None, None, PipelineResult(), _cancel_after(3))
        clock.check("sweep")
        clock.check("sweep")
        with pytest.raises(ScanCancelledError, match="during 'sweep'"):
            clock.check("sweep")

    def test_sealed_clock_never_raises_even_when_cancelled_and_expired(self) -> None:
        clock = _RunClock(0.0, None, PipelineResult(), lambda: True)
        clock.seal()
        clock.begin("isf_validation")
        clock.check("anything")

    def test_stored_profile_seals_against_cancel(self) -> None:
        result = PipelineResult()
        result.isf_json = {"metadata": {}}
        _RunClock(None, None, result, lambda: True).check("late")

    def test_cancel_wins_over_an_expired_deadline(self) -> None:
        clock = _RunClock(0.0, None, PipelineResult(), lambda: True)
        with pytest.raises(ScanCancelledError):
            clock.begin("btf_scan")

    def test_no_cancel_keeps_old_behaviour(self) -> None:
        _RunClock(None, None, PipelineResult()).check("sweep")


class TestRunClockProgressIsolation:
    def test_raising_progress_is_logged_not_propagated(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        def broken(stage: str, elapsed: float) -> None:
            raise RuntimeError("progress bar exploded")

        clock = _RunClock(None, broken, PipelineResult())
        with caplog.at_level(logging.WARNING, logger="pakunoda.pipeline"):
            clock.begin("btf_scan")
        assert "progress callback raised at stage 'btf_scan'" in caplog.text


class TestExtractIsfProgress:
    def test_progress_forwarded_with_stage_names_in_order(self) -> None:
        seen: list[tuple[str, float]] = []
        result = _run(progress=lambda s, e: seen.append((s, e)))
        assert result.success
        assert [s for s, _ in seen] == list(STAGES)
        elapsed = [e for _, e in seen]
        assert elapsed == sorted(elapsed) and elapsed[0] >= 0.0

    def test_raising_progress_does_not_fail_the_run(self) -> None:
        calls: list[str] = []

        def flaky(stage: str, elapsed: float) -> None:
            calls.append(stage)
            raise ValueError("ui gone")

        result = _run(progress=flaky)
        assert result.success and result.errors == []
        assert calls == list(STAGES)


class TestExtractIsfCancel:
    def test_cancel_before_start(self) -> None:
        seen: list[str] = []
        result = _run(cancel=lambda: True, progress=lambda s, e: seen.append(s))
        assert not result.success
        assert not result.timed_out
        assert result.errors[0].startswith("Cancelled by the caller")
        assert "before stage 'viability'" in result.errors[0]
        assert seen == []
        assert "total" in result.timings

    def test_cancel_mid_run_stops_at_next_checkpoint(self) -> None:
        seen: list[str] = []
        # 3 polls per stage (begin + 2 checks), so poll 5 is the first
        # in-scan check of the second stage.
        result = _run(cancel=_cancel_after(5), progress=lambda s, e: seen.append(s))
        assert not result.success and not result.timed_out
        assert "during 'discovery_wave window 0'" in result.errors[0]
        assert seen == ["viability", "discovery_wave"]

    def test_timeout_still_marks_timed_out(self) -> None:
        result = _run(timeout_s=0.0)
        assert not result.success
        assert result.timed_out
        assert result.errors[0].startswith("Timed out")


class TestExtractIsfConfigMapping:
    @staticmethod
    def _captured_config(**kwargs: Any) -> Any:
        with patch.object(Pipeline, "run", return_value=PipelineResult()) as run:
            pakunoda.extract_isf(Path("/d.lime"), **kwargs)
        return run.call_args

    def test_timeout_s_maps_to_scan_timeout_seconds(self) -> None:
        call = self._captured_config(timeout_s=12.5)
        assert call.args[1].scan_timeout_seconds == 12.5

    def test_equal_timeout_and_override_accepted(self) -> None:
        call = self._captured_config(timeout_s=7.0, scan_timeout_seconds=7.0)
        assert call.args[1].scan_timeout_seconds == 7.0

    def test_conflicting_timeouts_rejected(self) -> None:
        with pytest.raises(ValueError, match="conflicts"):
            self._captured_config(timeout_s=7.0, scan_timeout_seconds=8.0)

    def test_kwargs_overrides_and_callbacks_forwarded(self) -> None:
        def progress(stage: str, elapsed: float) -> None:
            return None

        def cancel() -> bool:
            return False

        call = self._captured_config(
            arch="x86_64",
            progress=progress,
            cancel=cancel,
            max_scan_results_per_scanner=7,
        )
        config = call.args[1]
        assert config.arch == "x86_64"
        assert config.max_scan_results_per_scanner == 7
        assert config.scan_timeout_seconds is None
        assert call.kwargs == {"progress": progress, "cancel": cancel, "checks": ()}
