"""The one question a long-running scan asks the run's clock."""

from __future__ import annotations

from typing import Protocol


class Deadline(Protocol):
    """Permission to keep going, and nothing else.

    `pipeline._RunClock` satisfies this, and handing a scanner the clock itself
    would hand it the run's `PipelineResult` and its stderr heartbeat too.
    Typing the parameter as this protocol
    is what narrows the scanners' reach to exactly the question they have to
    ask, without inventing a second object that then has to be kept in step
    with the clock's own ``seal`` state.

    Structural rather than inherited, because the dependency only runs one way:
    `pipeline` imports `scanners`, so `scanners` cannot import `pipeline`.
    Living in `core` lets both sides name the type without either importing the
    other.
    """

    def check(self, activity: str) -> None:
        """Raise `errors.ScanTimeoutError` if *activity* may not continue.

        Returns ``None`` when it may, so a call site is a bare statement rather
        than a branch a caller can forget to act on. *activity* names what is
        running, and reaches the operator in the error message.

        An implementation that has sealed -- see `pipeline._RunClock.seal` --
        must never raise, so no deadline can discard a profile the run has
        already paid for.
        """
