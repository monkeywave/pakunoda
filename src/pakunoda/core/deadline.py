"""The one question a long-running scan asks the run's clock."""

from __future__ import annotations

from typing import Protocol


class Deadline(Protocol):
    """Permission to keep going, and nothing else.

    `pipeline_stages.clock._RunClock` satisfies this; typing a scanner's
    parameter as this protocol keeps the run's `PipelineResult` and heartbeat
    out of its reach. Structural, and in `core`, because `pipeline` imports
    `scanners` and so `scanners` cannot import `pipeline`.
    """

    def check(self, activity: str) -> None:
        """Raise `errors.ScanTimeoutError` if *activity* may not continue.

        Returns ``None`` when it may, so a call site is a bare statement.
        *activity* names what is running and reaches the operator in the error
        message. An implementation that has sealed (`_RunClock.seal`) must
        never raise, so no deadline can discard a profile already built.
        """
