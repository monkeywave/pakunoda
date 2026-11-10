"""Derivation sources and their corroboration for the data-symbol synthesis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda._logging import synthesis_logger as logger

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.symbol_synthesis.reporting import _Publication


#: Said of one derivation that read something outside the kernel image; a bare
#: evidence clause, because every consumer embeds it in a sentence that already
#: names the symbol and the derivation.
#:
#: The one-hop globals are statically linked, so their addresses are image
#: addresses by construction; the pointer fields that reach them are not (a
#: borrowed ``active_mm`` is a slab object). Residency separates the two.
OFF_IMAGE_SILENCE = (
    "it read as {value:#x}, which is outside the kernel-image window "
    "[{low:#x}, {high:#x}]; a statically linked global is an image address by "
    "construction, so this pointer is holding some other object"
)


#: Said of one derivation whose answer could not be residency-tested at all.
#:
#: `ArchDefinition.kernel_image_va_range` returns None when it cannot place the
#: image at this address width, and a caller must then refuse rather than accept
#: an address it cannot place. Distinct from :data:`OFF_IMAGE_SILENCE`, which
#: rejects an address that was tested.
NO_IMAGE_WINDOW_SILENCE = (
    "it read as {value:#x}, and the architecture declines to place the kernel "
    "image at this address width, so no residency test could be applied"
)


#: Filed against a one-hop static global that no step could produce.
#:
#: The whole reason lives in the composed *source* and *silence*: which
#: derivation was walked, and what it hit (a member BTF lacks, an unreadable
#: pointer, an address outside the image).
STATIC_GLOBAL_WITHHELD_WARNING = (
    "'{symbol}' was withheld, not merely absent: {source} -- {silence}."
)


#: Filed when every independent derivation of a corroborated symbol was silent.
#:
#: Distinct from :data:`CORROBORATION_SINGLE_SOURCE_WARNING`: nothing was read,
#: so nothing was rejected. The silences are listed in full because they are
#: the only content, and they differ in kind (a member BTF lacks, a NULL pointer).
CORROBORATION_NO_SOURCE_WARNING = (
    "'{symbol}' was not recovered: none of its {total} independent "
    "derivations produced an address. {silences}"
)


#: Filed when exactly one derivation answered and nothing could confirm it.
#:
#: The acceptance rule is two agreeing sources. One reading is not a recovery:
#: a single wrong BTF offset, or one stale pointer in a crash-time dump, would
#: publish the wrong object under a static symbol's name with nothing to
#: contradict it.
CORROBORATION_SINGLE_SOURCE_WARNING = (
    "'{symbol}' was withheld, not merely absent: only one of its {total} "
    "independent derivations answered ({reading}), and one reading is not a "
    "recovery -- nothing here could contradict a wrong BTF offset or a stale "
    "pointer. {silences}"
)


#: Filed when two or more derivations answered and disagreed.
#:
#: Without a tie-break: two independent routes to one static global that
#: disagree mean this tool misreads a member or the dump is inconsistent, and a
#: silently chosen winner would hide either. The one refusal in this module that
#: reports a defect rather than a limit.
CORROBORATION_DISAGREEMENT_WARNING = (
    "'{symbol}' was withheld, not merely absent: {answered} independent "
    "derivations answered and they do not agree ({readings}). A disagreement "
    "between independent derivations is a defect signal about this tool or "
    "about the dump, not a tie to be broken on proximity or on source order."
)


@dataclass(frozen=True)
class DerivationSource:
    """One independent answer to "where does this static global live?".

    A silent source carries why it did not answer, because a member BTF lacks
    and a NULL pointer are different findings about a dump. ``va`` is always a
    *runtime* VA, so sources walked from memory and sources restated from a
    symbol table compare directly; the caller de-shifts once, at the end.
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

    A rejection gate, never a selector: it only moves a source from answering
    to silent, so it cannot promote a lone reading or break a disagreement. A
    disqualified source reports :data:`OFF_IMAGE_SILENCE` (or
    :data:`NO_IMAGE_WINDOW_SILENCE` when *image_window* is None).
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
    """The address at least two answering derivations agree on, or ``(None, refusal)``.

    Each failure gets its own refusal: nothing answered, exactly one answered,
    or several answered and disagreed. There is deliberately no tie-break: the
    sources are independent, so a disagreement means one of them misreads memory.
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

    Returns the (possibly silenced) source, so a later derivation that builds
    on this one inherits the reason it failed. *withheld* is the sentence a
    refusal is composed into; the hardware-carved table overrides it, because
    its usual silence ("the carve never ran") is an abstention, not a withholding.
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
