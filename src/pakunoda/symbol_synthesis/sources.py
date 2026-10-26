"""Derivation sources and their corroboration for the data-symbol synthesis.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.symbol_synthesis._log import logger

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.symbol_synthesis.reporting import _Publication


#: Said of one derivation that read something outside the kernel image.
#:
#: Phrased as a bare evidence clause, like the ``_scan_for_init_mm`` causes
#: above, because every consumer embeds it in a sentence that has already named
#: the symbol and the derivation.
#:
#: ``init_nsproxy``, ``init_fs``, ``init_cred``, ``init_pid_ns`` and
#: ``init_user_ns`` are statically linked globals, so their addresses are image
#: addresses by construction. The pointer fields that reach them are not:
#: ``active_mm`` already taught this module what a borrowed slab address does
#: when it is published under a static symbol's name -- Volatility reads a live
#: process's object as the kernel's, which is the R16 defect. Residency is the
#: cheapest test that separates the two, and it is a *rejection* rather than a
#: selector: it can only remove an answer, never promote one.
OFF_IMAGE_SILENCE = (
    "it read as {value:#x}, which is outside the kernel-image window "
    "[{low:#x}, {high:#x}]; a statically linked global is an image address by "
    "construction, so this pointer is holding some other object"
)


#: Said of one derivation whose answer could not be residency-tested at all.
#:
#: `ArchDefinition.kernel_image_va_range` returns None when it cannot place the
#: image at this address width, and a caller must refuse rather than fall
#: through -- accepting an address the architecture cannot place is the failure
#: that None exists to prevent. Distinct from
#: :data:`OFF_IMAGE_SILENCE`, which is a measured rejection.
NO_IMAGE_WINDOW_SILENCE = (
    "it read as {value:#x}, and the architecture declines to place the kernel "
    "image at this address width, so no residency test could be applied"
)


#: Filed against a one-hop static global that no step could produce.
#:
#: The whole reason lives in the composed *source* and *silence*: which
#: derivation was walked, and what it hit. Naming the route matters because the
#: three symbols on this path fail for three different reasons on real dumps --
#: a pre-BTF kernel has no ``task_struct.fs`` member described, a truncated
#: dump has the member and no readable pointer, and an over-wide window has
#: both and an address it cannot place.
STATIC_GLOBAL_WITHHELD_WARNING = (
    "'{symbol}' was withheld, not merely absent: {source} -- {silence}."
)


#: Filed when every independent derivation of a corroborated symbol was silent.
#:
#: Distinct from :data:`CORROBORATION_SINGLE_SOURCE_WARNING` in what it says
#: about the dump: nothing was read, so nothing was rejected. The silences are
#: listed in full because they are the only content -- "this kernel predates
#: ``task_struct.thread_pid``" and "the nsproxy pointer was NULL" are different
#: findings and a summary count would erase both.
CORROBORATION_NO_SOURCE_WARNING = (
    "'{symbol}' was not recovered: none of its {total} independent "
    "derivations produced an address. {silences}"
)


#: Filed when exactly one derivation answered and nothing could confirm it.
#:
#: The acceptance rule here is two agreeing sources, and this is the refusal
#: that rule generates most often. One reading is not a recovery: a single
#: wrong BTF offset, or one stale pointer in a crash-time dump, publishes the
#: wrong object under a static symbol's name with nothing to contradict it --
#: and ``init_pid_ns`` is a *hard* requirement of ``linux.pidhashtable``, so a
#: wrong value there is not a missing plugin but a lying one.
CORROBORATION_SINGLE_SOURCE_WARNING = (
    "'{symbol}' was withheld, not merely absent: only one of its {total} "
    "independent derivations answered ({reading}), and one reading is not a "
    "recovery -- nothing here could contradict a wrong BTF offset or a stale "
    "pointer. {silences}"
)


#: Filed when two or more derivations answered and disagreed.
#:
#: Loudly, and without a tie-break. Proximity, source order and "prefer the
#: exported one" are all available and all wrong: two structural routes to one
#: static global that return different addresses mean either this tool reads a
#: member incorrectly or the dump is inconsistent, and both are defects that a
#: silently chosen winner would hide. This is the one refusal in this module
#: that reports a bug rather than a limit.
CORROBORATION_DISAGREEMENT_WARNING = (
    "'{symbol}' was withheld, not merely absent: {answered} independent "
    "derivations answered and they do not agree ({readings}). A disagreement "
    "between independent derivations is a defect signal about this tool or "
    "about the dump, not a tie to be broken on proximity or on source order."
)


@dataclass(frozen=True)
class DerivationSource:
    """One independent answer to "where does this static global live?".

    Corroboration has to report *silence* as precisely as it reports an
    address. "BTF does not describe ``task_struct.thread_pid`` on this kernel"
    and "the member is there and the pointer was NULL" are different findings
    about a dump, and a bare ``int | None`` per source throws the difference
    away -- which is the same reporting hole `UNEXPLAINED_ABSENCE_WARNING`
    exists to backstop, reintroduced one level down.

    ``va`` is always a *runtime* VA, never a de-shifted one, so sources derived
    by walking memory and sources restated from an already-de-shifted symbol
    table are comparable at all. The single caller de-shifts once, at the end.
    """

    #: The route walked, e.g. ``"init_task.nsproxy -> nsproxy.net_ns"``. It
    #: appears verbatim in refusals, and `_dereference` extends it one arrow at
    #: a time so a failure three hops down still prints the whole route.
    name: str
    va: int | None = None
    #: Why this source did not answer. Empty exactly when ``va`` is not None.
    silence: str = ""


def _only_if_image_resident(
    source: DerivationSource,
    image_window: tuple[int, int] | None,
) -> DerivationSource:
    """Silence *source* unless its answer lies inside the kernel image.

    A rejection gate, never a selector. It can only move a source from the
    answering population to the silent one, so it cannot promote a lone reading
    into an accepted symbol and cannot break a disagreement in favour of
    whichever address happens to be resident. A disqualified source keeps
    reporting, under :data:`OFF_IMAGE_SILENCE`, because an off-image pointer is
    positive evidence that this derivation found something other than the
    static global it was aiming at -- the most informative silence there is.
    """
    if source.va is None:
        return source
    if image_window is None:
        return DerivationSource(
            source.name,
            None,
            NO_IMAGE_WINDOW_SILENCE.format(value=source.va),
        )
    low, high = image_window
    if low <= source.va <= high:
        return source
    return DerivationSource(
        source.name,
        None,
        OFF_IMAGE_SILENCE.format(value=source.va, low=low, high=high),
    )


def _partition_sources(
    sources: Sequence[DerivationSource],
) -> tuple[list[tuple[str, int]], str]:
    """Split *sources* into the answers and one rendered line of silences."""
    answered: list[tuple[str, int]] = []
    silences: list[str] = []
    for source in sources:
        if source.va is None:
            silences.append(f"{source.name}: {source.silence}.")
        else:
            answered.append((source.name, source.va))
    return answered, " ".join(silences)


def _corroborate(
    symbol: str,
    sources: Sequence[DerivationSource],
) -> tuple[int | None, str]:
    """Return the address every answering derivation agrees on, or refuse.

    Two independent derivations that agree is the acceptance rule, and the
    three ways it fails are three different findings, so each gets its own
    refusal: nothing answered, exactly one answered, or several answered and
    disagreed. Collapsing them would make the one that reports a *defect* --
    the disagreement -- indistinguishable from the two that report a limit.

    Deliberately has no tie-break. Preferring the exported reading, or the
    first source in the list, is available and wrong: the sources are
    independent by construction, so a disagreement is evidence that one of them
    is misreading memory, and a silently chosen winner hides it.
    """
    answered, silences = _partition_sources(sources)
    if not answered:
        return None, CORROBORATION_NO_SOURCE_WARNING.format(
            symbol=symbol,
            total=len(sources),
            silences=silences,
        )
    if len({va for _, va in answered}) > 1:
        readings = "; ".join(f"{name} = {va:#x}" for name, va in answered)
        return None, CORROBORATION_DISAGREEMENT_WARNING.format(
            symbol=symbol,
            answered=len(answered),
            readings=readings,
        )
    if len(answered) == 1:
        return None, CORROBORATION_SINGLE_SOURCE_WARNING.format(
            symbol=symbol,
            total=len(sources),
            silences=silences,
            reading=f"{answered[0][0]} = {answered[0][1]:#x}",
        )
    return answered[0][1], ""


def adopt_static_global(
    out: _Publication,
    image_window: tuple[int, int] | None,
    symbol: str,
    source: DerivationSource,
    *,
    withheld: str = STATIC_GLOBAL_WITHHELD_WARNING,
) -> DerivationSource:
    """Publish *source* under *symbol* through *out*, or refuse it, applying residency.

    Returns the (possibly silenced) source rather than the address, so a
    later derivation that builds on this one inherits the reason it failed
    instead of inventing a new one.

    *withheld* is the sentence a refusal is composed into. It is a
    parameter for one caller, the hardware-carved table, whose
    dominant silence is "the carve never ran" -- an abstention that the
    default's "was withheld, not merely absent" would misreport as a
    refusal. Everything else keeps the default, and the composition itself
    (symbol, source, silence) stays in one place. Formerly a closure inside
    `synthesize_data_symbols` (R251); it keeps its own debug line, which
    differs from `_Publication.one`'s.
    """
    resident = _only_if_image_resident(source, image_window)
    if resident.va is None:
        out.reporter.refuse(
            symbol,
            withheld.format(
                symbol=symbol,
                source=resident.name,
                silence=resident.silence,
            ),
        )
        return resident
    out.synthesized[symbol] = out.de_shift(resident.va)
    logger.debug(
        "%s=%#x (runtime VA %#x) via %s",
        symbol,
        out.synthesized[symbol],
        resident.va,
        resident.name,
    )
    return resident
