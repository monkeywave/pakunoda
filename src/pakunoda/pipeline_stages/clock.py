"""The run's stage-boundary clock: deadline checks and progress heartbeats.

`pakunoda.pipeline` re-exports these names and instantiates `_RunClock`
through its own global, so patching ``pakunoda.pipeline._RunClock`` reaches
every run.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.errors import ScanCancelledError, ScanTimeoutError

if TYPE_CHECKING:
    from pakunoda.pipeline_stages.result import PipelineResult


#: Called once per stage boundary with the stage about to start and the seconds
#: the run has spent so far. Formatting belongs to the caller
#: (`cli._echo_progress`). Deliberately not named ``ProgressCallback``:
#: Volatility 3's ``framework.constants.ProgressCallback`` takes
#: ``(float, str)``, the arguments the other way round.
StageProgress = Callable[[str, float], None]

#: Polled at every deadline checkpoint (stage boundaries and the in-scan
#: checkpoints); returning true stops the run with `ScanCancelledError`. Must be
#: cheap, because `btf_scanner` can poll it 100,000 times in one sweep
#: (``threading.Event().is_set`` is the intended shape), and must not raise.
CancelRequested = Callable[[], bool]


class _RunClock:
    """The two things every stage boundary owes: a deadline check and a heartbeat.

    `Pipeline._execute` announces each boundary with `begin`. The clock is also
    handed to the BTF and kallsyms scanners (directly and through
    `profile_selector.extract_and_deshift_kallsyms`) as a
    `core.deadline.Deadline`, and they call `check` from their sweep loops.

    The bound is soft. One `MemoryDump.scan_pattern` call runs to completion in
    C (``mmap.find`` over the whole window, materialised eagerly), which costs
    seconds warm and tens of seconds cold on a multi-GB image. Donor downloads
    are bounded by their own socket timeout in `donor_fetch`, not by this clock.

    The mechanism is a monotonic deadline, deliberately not `signal.alarm`:
    ``SIGALRM`` installs a process-global handler inside Volatility 3's
    process, `signal.signal` raises `ValueError` off the main thread, and
    CPython defers handlers to bytecode boundaries, so an alarm could not
    interrupt an in-flight ``mmap.find`` either.

    The clock holds the run's `PipelineResult` so that once a profile exists
    `begin` stops refusing stages by mechanism, not convention; see `seal`.
    """

    def __init__(
        self,
        timeout_seconds: float | None,
        report: StageProgress | None,
        result: PipelineResult,
        cancel: CancelRequested | None = None,
    ) -> None:
        self._started = time.monotonic()
        self._timeout = timeout_seconds
        self._report = report
        self._result = result
        self._cancel = cancel
        self._sealed = False

    def seal(self) -> None:
        """Stop refusing stages: this run has built a document.

        Called as soon as a profile exists, which is before
        `PipelineResult.isf_json` is assigned (validation runs in between), so
        a deadline cannot discard a profile the run has already paid for. A
        sealed clock still reports heartbeats; only the refusal stops.
        """
        self._sealed = True

    def begin(self, stage: str) -> None:
        """Announce *stage*, and refuse to start it past the deadline.

        Raises `ScanTimeoutError` rather than returning a verdict, so a caller
        cannot forget to act on it. A sealed clock never refuses -- see `seal`.
        """
        self._refuse_if_expired("before stage", stage)
        if self._report is not None:
            self._heartbeat(self._report, stage)

    def _heartbeat(self, report: StageProgress, stage: str) -> None:
        """Call the progress callback, never letting it fail the run.

        The callback is the caller's display code, not extraction, so an
        exception from it is logged with its traceback and the run continues.
        To stop a run, pass ``cancel``; raising from here does not.
        """
        try:
            report(stage, time.monotonic() - self._started)
        except Exception:
            pipeline_logger.warning(
                "progress callback raised at stage '%s'; ignored",
                stage,
                exc_info=True,
            )

    def check(self, activity: str) -> None:
        """Refuse to let *activity* continue past the deadline, mid-stage.

        The `core.deadline.Deadline` half of the clock: the scanners call it
        from their own loops, so one long stage cannot overrun the limit by its
        full length. No heartbeat, because a scanner's inner windows are not
        stages. Like `begin`, it seals the clock once `isf_json` is stored.
        """
        self._refuse_if_expired("during", activity)

    def _refuse_if_expired(self, where: str, what: str) -> None:
        """Raise `ScanTimeoutError` naming ``{where} '{what}'``, or return.

        Cancellation is decided first and raises `ScanCancelledError` (a
        `ScanTimeoutError`), so it shares the checkpoints and the sealed
        exemption. Seals the clock when the run has already stored a profile.
        This is the one place the sealed-or-expired rule is written down.
        *where* and *what* are joined only once a refusal is certain, because
        `btf_scanner` can reach this check 100,000 times in one sweep.
        """
        if self._result.isf_json is not None:
            # Backstop for the emitting legs `_execute` cannot see into
            # (`_try_vmcoreinfo_types`, `_try_ws8_recovery`), which assign
            # `isf_json` without calling `seal`.
            self._sealed = True
        if self._sealed:
            return
        if self._cancel is not None and self._cancel():
            raise ScanCancelledError(
                f"Cancelled by the caller after "
                f"{time.monotonic() - self._started:.1f}s, {where} '{what}'. "
                f"No profile was written."
            )
        if self._timeout is None:
            return
        elapsed = time.monotonic() - self._started
        if elapsed < self._timeout:
            return
        raise ScanTimeoutError(
            f"Timed out after {elapsed:.1f}s (limit {self._timeout:.1f}s), "
            f"{where} '{what}'. The deadline is checked at every stage boundary "
            f"and at the checkpoints the scanners take inside a stage, so the "
            f"overrun is whatever ran since the last one. No profile was written."
        )
