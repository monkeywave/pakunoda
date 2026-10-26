"""Refusal reporting and publication for the data-symbol synthesis.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping


from pakunoda.symbol_synthesis._log import logger

#: The backstop's message, for a symbol that went missing with nothing to say.
#:
#: Its presence in ``metadata["symbol_refusals"]`` is a defect report about
#: this module rather than a finding about the dump: it means a precondition
#: declined without naming itself, and the fix is to make that branch speak,
#: not to reword this. Roadmap R26.
UNEXPLAINED_ABSENCE_WARNING = (
    "'{}' was not recovered and no step recorded why. This is a gap in this "
    "module's own reporting rather than a statement about the dump: some "
    "precondition -- a BTF member that is absent, a pointer that did not "
    "translate -- declined without naming itself."
)


@dataclass(frozen=True)
class _RefusalReporter:
    """Where a deliberate refusal goes, and who is allowed to hear about it.

    Two sinks, because they answer different questions.

    *warning_sink* is the production channel and stays filtered by *needed*.
    Both guards matter and both used to be written out at each call site. The
    sink may be absent, and every scan here runs whether or not kallsyms
    already answered -- so a caller that already has the symbol must not be
    told the symbol it has was withheld.

    *refusal_sink* is the diagnostic channel and is deliberately unfiltered.
    That filter silences exactly the population a reproduction gate probes: a
    gate runs the recoveries on the dumps where kallsyms already knows the
    answer, so ``needed`` excludes every symbol under test and no refusal
    survives to explain an abstention. Roadmap R24(b). Keeping the two channels
    separate is what lets the gate see everything without production warnings
    changing behaviour with a config flag.

    Binding the three together once beats threading them as three parallel
    parameters through every recovery and its helpers: the trio was identical
    at four of five call sites, and a third sink would otherwise be a five-site
    edit plus another parameter on `_fingerprint_tables`.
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

    def withdraw(self, name: str, refusal: str) -> None:
        """Record that a value already produced for *name* was retracted.

        Named rather than expressed as ``needed=None`` at the call site, which
        is what this used to be. A withdrawal is not a decline: the other
        recoveries refuse to answer a question kallsyms may already have
        answered, so reporting them is rightly gated on the caller missing the
        symbol. This one takes back a value this module itself produced, and
        every caller has to hear that regardless of what it holds. Encoding
        that by lying about the caller's state gave ``needed=None`` two
        meanings in one function and left the invariant living in a comment.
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
        """Take back what was filed for *name*: a later route has answered it (R249).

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
    """De-shift every recovered address and file every refusal, once.

    `recover_table_symbols` and `recover_array_symbols` return the identical
    ``(runtime VAs, refusals-by-symbol)`` pair, deliberately, so that one
    caller can de-shift both. Naming that consumption here is what makes the
    second recovery a four-line call rather than a second copy of this loop --
    which is exactly how the first copy would have drifted from it.
    """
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
    #: refusals (static-object provenance, capture-specific /proc/net). R251.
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
        """The ``(found, refused)`` shape every new recovery returns."""
        _adopt_recovered(
            recovered,
            refusals,
            de_shift=self.de_shift,
            synthesized=self.synthesized,
            reporter=self.reporter,
        )
