"""The run's stage-boundary clock: deadline checks and progress heartbeats.

Moved verbatim out of `pakunoda.pipeline`, which re-exports both names.
`Pipeline.run` instantiates `_RunClock` through that module's global, so a test
that patches ``pakunoda.pipeline._RunClock`` still reaches every run.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from pakunoda.errors import ScanCancelledError, ScanTimeoutError
from pakunoda.pipeline_stages._log import LOGGER

if TYPE_CHECKING:
    from pakunoda.pipeline_stages.result import PipelineResult


#: Called once per stage boundary with the stage about to start and the seconds
#: the run has spent so far. Formatting belongs to the caller: the pipeline
#: reports the fact, `cli._echo_progress` decides how it looks.
#:
#: Named `StageProgress`, NOT `ProgressCallback`. Volatility 3 defines its own
#: `ProgressCallback` in `framework.constants` -- and it is
#: ``Callable[[float, str], None]``, the arguments the other way round. The
#: Vol3 automagic adapter in this package already imports that one, so two
#: reversed callables under one name in one package is a swap that would read
#: plausibly at both ends. Different name, no trap.
StageProgress = Callable[[str, float], None]

#: Polled at every checkpoint the deadline is (stage boundaries and the
#: in-scan checkpoints); returning true stops the run with `ScanCancelledError`.
#: Must be cheap -- `btf_scanner` can poll it ~100,000 times in one sweep, so
#: ``threading.Event().is_set`` is the intended shape -- and must not raise.
CancelRequested = Callable[[], bool]


class _RunClock:
    """The two things every stage boundary owes: a deadline check and a heartbeat.

    Both happen at the same instant -- immediately before a stage starts -- so
    they live in one object and one call, rather than in two families of
    scattered inline code. `Pipeline._execute` announces each boundary with
    `begin`; nothing else calls it.

    **The deadline is also observed inside the two long stages.** The clock is
    handed to the BTF and kallsyms scanners as a `core.deadline.Deadline`, and
    they call `check` from their own sweep loops -- per 4 MB window on the
    kallsyms slow path, per candidate and per hint window on both. So the
    overrun is no longer the length of a whole stage.

    What remains is one `MemoryDump.scan_pattern` call, which cannot be
    interrupted: on a miss its inner ``mmap.find`` scans the whole window in a
    single descent into C, and it materialises an eager list, so the sweep is
    over before the caller's loop body runs once. A whole-image miss is the
    widest window any scanner passes, and measured it costs 1.34 s over the
    3.22 GB of the ubuntu-22.04 x86 LiME and 2.71 s over the 6.44 GB of
    ``x86_64_ipsec_dump.lime`` -- 0.42 s per GB, warm. **Quote that as a warm
    figure.** The same sweep on a cold page cache measured 10.51 s on the
    6.44 GB image, 1.63 s per GB, and this module is not the only place that
    has found the gap: `volatility3.automagic` records 6.9 s over 4 GB cold and
    `vmcoreinfo_scanner` 14.2 s over 8.5 GB. So the residual is single-digit
    seconds warm and tens of seconds cold -- either way not the minutes a whole
    stage was, and still a bound on when a run gives up rather than a hard kill.

    **The donor and structural-recovery legs are now covered too** (R163).
    They reach `KallsymsScanner` through
    `profile_selector.extract_and_deshift_kallsyms`, which took no deadline, so
    every checkpoint inside the scan `profile_selector` records as having once
    run 256 s was an unconditional no-op there. That function now takes one and
    every production caller threads this clock into it: step 5 on the no-BTF
    branch, `no_btf_fallback` and `no_btf_best_effort_fallback` beneath it, and
    both WS8 entry points. The only callers left passing ``None`` are
    `_inject_live_kallsyms` -- a back-compat wrapper with no production caller
    -- and the tests.

    **What the bound still does not cover**, and the help text is written to
    match: the single `scan_pattern` call described above, which runs to
    completion in C; and donor *downloads*, which are bounded by their own
    per-request socket timeout in `donor_fetch` and never see this clock.

    The mechanism is a monotonic deadline and deliberately not `signal.alarm`.
    `SIGALRM` installs a process-global handler, which is unacceptable here
    because Pakunoda runs inside Volatility 3's process. `signal.signal` also
    raises `ValueError` off the main thread and nothing guarantees a host
    application calls a plugin on it. And CPython defers signal handlers to
    bytecode boundaries anyway, so an alarm cannot interrupt an in-flight
    ``mmap.find`` any better than this can. Do not "improve" this into a signal.

    The clock holds the run's `PipelineResult` so that the one rule a deadline
    must never break is enforced by the mechanism rather than by convention:
    once a profile exists, `begin` stops refusing stages. See `seal`.

    Known duplication, deliberately left: 18 of the stage names passed to
    `begin` also appear as `result.timings` keys written by a hand-rolled
    ``t0 = time.monotonic()`` pair, so those names are spelled twice with
    nothing linking them. Folding both into a ``stage()`` context manager is
    the right next step and is a task of its own -- 14 of those writes live in
    helper methods reachable from more than one leg, four of them writing on
    two or three separate exit paths, and two of the spans in `_execute` are
    115 and 150 lines. Doing it here would have re-indented the hottest path in
    the tool for a readability gain, in a change whose whole point was to be
    behaviourally inert.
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

        Called the moment a profile exists, which is *earlier* than the moment
        `PipelineResult.isf_json` is assigned -- validation runs in between and
        costs 1.6-2.7 s on the donor legs. A deadline landing in that window
        would throw away a profile the run had already paid for in full, and
        one landing between generating a document and storing it is how a
        half-emitted run would happen at all.

        A sealed clock still reports. The heartbeat is about visibility, and
        the stages after this point are the ones a watcher most wants to see
        reached; only the refusal stops.
        """
        self._sealed = True

    def begin(self, stage: str) -> None:
        """Announce *stage*, and refuse to start it past the deadline.

        Raises `ScanTimeoutError` rather than returning a verdict, so a caller
        cannot forget to act on it. A sealed clock never refuses -- see `seal`.
        """
        self._refuse_if_expired("before stage", stage)
        # A second clock read, where the old inline form shared one with the
        # comparison above. Measured at ~1.1 us per run across all 28 stage
        # boundaries, and only when a timeout is set at all; the reported value
        # reaches `cli._echo_progress`, which prints it to 0.1 s.
        if self._report is not None:
            self._heartbeat(self._report, stage)

    def _heartbeat(self, report: StageProgress, stage: str) -> None:
        """Call the progress callback, never letting it fail the run.

        The callback is the caller's display code, not extraction. Before this
        guard an exception from it reached `Pipeline.run`'s handler and was
        recorded as the run's failure ("Unexpected error: ..."), discarding a
        scan over a progress-bar bug. It is logged with its traceback and the
        run continues; the callback is still called at the next boundary.
        To stop a run, pass ``cancel`` -- raising from here does not.
        """
        try:
            report(stage, time.monotonic() - self._started)
        except Exception:
            LOGGER.warning(
                "progress callback raised at stage '%s'; ignored",
                stage,
                exc_info=True,
            )

    def check(self, activity: str) -> None:
        """Refuse to let *activity* continue past the deadline, mid-stage.

        The `core.deadline.Deadline` half of the clock, and the reason a single
        long stage no longer overruns the limit by its own full length: the
        scanners call this from their own loops. No heartbeat, because a
        scanner's inner windows are not stages a watcher tracks, and one line
        per 4 MB would bury the ones that are.

        Not a pure query: like `begin`, it promotes a stored `isf_json` to a
        seal on the way past. That backstop now fires from inside a scan too,
        which is the safer direction -- a checkpoint can stop refusing once a
        profile exists, never start.
        """
        self._refuse_if_expired("during", activity)

    def _refuse_if_expired(self, where: str, what: str) -> None:
        """Raise `ScanTimeoutError` naming ``{where} '{what}'``, or return.

        Cancellation is decided here too, ahead of the deadline, and raises
        `ScanCancelledError` (a `ScanTimeoutError`): the same checkpoints, the
        same sealed exemption, the same re-raising arms in the scanners.

        Mutates `_sealed` when the run has stored a profile; see the backstop
        comment below. Both callers inherit that, so neither is a pure query.

        The single place the sealed-or-expired rule is written down, which is
        what makes "a sealed clock never refuses" a property of the clock
        rather than a convention `begin` and `check` must each remember.

        *where* and *what* stay separate until the refusal is certain. Joining
        them at the call site would format a message on every checkpoint and
        discard it -- 42 ns of the 99 ns a live-clock check costs, on a path
        `btf_scanner` can reach 100,000 times in one sweep.
        """
        if self._result.isf_json is not None:
            # Backstop for the emitting legs `_execute` cannot see into
            # (`_try_vmcoreinfo_types`, `_try_ws8_recovery`), which assign
            # `isf_json` internally without calling `seal`. Nothing follows
            # them today, so this is insurance against a future edit rather
            # than a live path.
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
