"""Refusal reporting and publication for the data-symbol synthesis."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping


from pakunoda._logging import synthesis_logger as logger

#: The backstop's message, for a symbol that went missing with nothing to say.
#:
#: Its presence in ``metadata["symbol_refusals"]`` is a defect report about
#: this module rather than a finding about the dump: it means a precondition
#: declined without naming itself, and the fix is to make that branch speak.
UNEXPLAINED_ABSENCE_WARNING = (
    "'{}' was not recovered and no step recorded why. This is a gap in this "
    "module's own reporting rather than a statement about the dump: some "
    "precondition -- a BTF member that is absent, a pointer that did not "
    "translate -- declined without naming itself."
)


@dataclass(frozen=True)
class _RefusalReporter:
    """Where a deliberate refusal goes, and who is allowed to hear about it.

    *warning_sink* is the production channel, optional and filtered by
    *needed*: scans run whether or not kallsyms already answered, and a caller
    that has the symbol must not be told it was withheld. *refusal_sink* is the
    diagnostic channel and deliberately unfiltered, so a verification run on a
    dump whose kallsyms already names every symbol under test still sees why a
    recovery abstained.
    """

    warning_sink: list[str] | None = None
    needed: Collection[str] | None = None
    refusal_sink: dict[str, str] | None = None
    #: Every name this reporter has already said something about. Tracked here
    #: rather than read back out of `refusal_sink`, because the sink is
    #: optional and the backstop must behave identically without it.
    _explained: set[str] = field(default_factory=set)
    #: The warning lines filed per name, so `supersede` can take them back.
    _warned: dict[str, list[str]] = field(default_factory=dict)

    def refuse(self, name: str, refusal: str) -> None:
        """Record that *name* was declined, telling a caller that wanted it."""
        self._record(name, refusal, warn=self._wants(name))

    def refuse_if_unexplained(self, name: str, refusal: str) -> None:
        """Record *refusal* only if nothing has already accounted for *name*.

        The backstop's method. A specific reason always beats this one, so a
        recovery that already refused keeps its own wording.
        """
        if name in self._explained:
            return
        self.refuse(name, refusal)

    def excuse(self, name: str) -> None:
        """Account for *name* without refusing it: it was deliberately not sought.

        Neither channel hears anything; the backstop just stops sweeping
        *name*. A later `refuse` or `supersede` still applies as usual.
        """
        self._explained.add(name)

    def withdraw(self, name: str, refusal: str) -> None:
        """Record that a value already produced for *name* was retracted.

        Unlike a refusal, a withdrawal always reaches the warning channel,
        whatever *needed* says: it takes back a value this synthesis produced.
        """
        self._record(name, refusal, warn=True)

    def _wants(self, name: str) -> bool:
        """Whether the caller asked about *name*, or asked about nothing."""
        return self.needed is None or name in self.needed

    def _record(self, name: str, refusal: str, *, warn: bool) -> None:
        """Write to the diagnostic channel always, the warning channel if told."""
        self._explained.add(name)
        if self.refusal_sink is not None:
            self.refusal_sink[name] = refusal
        if not warn or self.warning_sink is None:
            return
        logger.warning(refusal)
        self.warning_sink.append(refusal)
        self._warned.setdefault(name, []).append(refusal)

    def supersede(self, name: str) -> None:
        """Take back what was filed for *name*: a later route has answered it.

        A refusal is a claim that the symbol was not produced; once a later
        route publishes it, leaving the refusal in either channel would
        contradict the result.
        """
        self._explained.discard(name)
        if self.refusal_sink is not None:
            self.refusal_sink.pop(name, None)
        for line in self._warned.pop(name, []):
            if self.warning_sink is not None and line in self.warning_sink:
                self.warning_sink.remove(line)


def _adopt_recovered(
    recovered: Mapping[str, int],
    refusals: Mapping[str, str],
    *,
    de_shift: Callable[[int], int],
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """De-shift every recovered runtime VA into *synthesized*; file every refusal."""
    for name, runtime_va in recovered.items():
        synthesized[name] = de_shift(runtime_va)
        logger.debug(
            "%s=%#x (runtime VA %#x)",
            name,
            synthesized[name],
            runtime_va,
        )
    for name, refusal in refusals.items():
        reporter.refuse(name, refusal)


@dataclass(frozen=True)
class _Publication:
    """Where a recovery's answer goes: de-shifted into the result, or refused."""

    synthesized: dict[str, int]
    reporter: _RefusalReporter
    de_shift: Callable[[int], int]
    #: The caller's *metadata_sink*: run records that are neither symbols nor
    #: refusals (static-object provenance, capture-specific /proc/net).
    metadata: dict[str, Any] | None = None

    def one(self, name: str, runtime_va: int | None, refusal: str) -> None:
        """Publish *runtime_va* under *name*, or file *refusal* when it is None.

        A non-empty *refusal* beside a published address is a note, not a
        refusal: the value was accepted with a caveat (a smeared live-capture
        ring, say) that a reader should see. It is logged and never reaches
        the refusal channels, so it cannot be mistaken for an abstention.
        """
        if runtime_va is not None and refusal:
            logger.info(refusal)
        self.adopt(
            {} if runtime_va is None else {name: runtime_va},
            {name: refusal} if runtime_va is None else {},
        )

    def adopt(self, recovered: Mapping[str, int], refusals: Mapping[str, str]) -> None:
        """Publish a recovery's ``(runtime VAs, refusals)`` pair through `_adopt_recovered`."""
        _adopt_recovered(
            recovered,
            refusals,
            de_shift=self.de_shift,
            synthesized=self.synthesized,
            reporter=self.reporter,
        )
