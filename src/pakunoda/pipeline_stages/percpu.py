"""The per-CPU symbol tiers and the BTF DATASEC global placement.

The BTF ``.data..percpu`` tier, the one per-CPU frame step both per-CPU tiers
share, their verification records, and the whole-image DATASEC globals. Moved
verbatim out of `pakunoda.pipeline`, which re-exports every name; none of
these calls a name the tests patch on that module. The tier's entry point,
`_merge_percpu_datasec`, stays there: a test reads that module's source to
pin that the tier never runs the frame step itself.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.core.datasec_globals import (
    adopt_datasec_globals,
    adopted_counts,
    anchor_datasec_bases,
    candidate_datasecs,
)
from pakunoda.core.percpu_frame import (
    PERCPU_START_SYMBOL,
    declared_percpu_start,
    establish_percpu_link_base,
    rebase_percpu_offsets,
)
from pakunoda.core.symbol_invariants import AddressClass, is_percpu_encoded
from pakunoda.parsers.btf.parser import BTFDataSec, ambiguous_datasec_vars
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import (
    BTF_DATASEC_GLOBALS_PROVENANCE,
    BTF_DATASEC_GLOBALS_PROVENANCE_KEY,
    BTF_PERCPU_ADOPTED_KEY,
    BTF_PERCPU_PROVENANCE,
    BTF_PERCPU_VERIFICATION_KEY,
    KSYMTAB_ADOPTED_KEY,
    PERCPU_DATASEC_NAME,
    PERCPU_SYMBOL_FRAME_KEY,
    VERIFICATION_FRAME_LINK,
)
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _disagreement_strings,
    _kallsyms_only,
    _tier_supplied_names,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.pipeline_stages.result import PipelineResult


def _percpu_datasec(btf_table: object | None) -> BTFDataSec | None:
    """The `.data..percpu` DATASEC this run's BTF carries, or None.

    Read through `getattr` because `btf_table` is not always a `BTFTypeTable`:
    the Mode C leg substitutes a `ResearchTypeTable`, which has no DATASECs and
    never will -- structural analysis recovers layouts, not section maps. A
    BTF blob that carries no `.data..percpu` (a module's BTF, or a kernel built
    without `CONFIG_SMP`) answers None the same way.
    """
    datasecs = getattr(btf_table, "datasecs", None)
    if not datasecs:
        return None
    section = datasecs.get(PERCPU_DATASEC_NAME)
    return section if isinstance(section, BTFDataSec) else None


def _percpu_oracle(
    candidates: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    arch: ArchDefinition,
) -> tuple[dict[str, int], list[str]]:
    """kallsyms' per-CPU answers, and the names whose frame forbids comparing.

    A name is an oracle only where the kernel itself said the value is not an
    address: kallsyms type ``A`` on an architecture with `has_absolute_percpu`,
    which `symbol_invariants._classify_one` has already turned into
    `AddressClass.PERCPU_OFFSET`. Selecting by class rather than by value is
    what keeps a wrong answer reportable -- a per-CPU name carrying a kernel VA
    is a *frame* conflict, and scoring it as a plain disagreement would blame
    the carve for a defect one tier upstream.

    The class map is consulted where it has an opinion and only there. A name
    it does not mention is not thereby a conflict -- the no-BTF branch passes
    no map at all, and even on the BTF branch a name reaches here only because
    kallsyms had it, so an unrecorded letter is missing information rather than
    contradicting information. Those fall through to the same predicate
    `_classify_one` itself applies once the letter is out of the way: an
    architecture with `CONFIG_KALLSYMS_ABSOLUTE_PERCPU` and a value that is not
    a kernel VA. Calling an unclassed name a frame conflict would report a
    silence as a contradiction.
    """
    oracle: dict[str, int] = {}
    conflicts: list[str] = []
    for name, value in candidates.items():
        classed = None if classes is None else classes.get(name)
        if classed is not None:
            is_percpu = classed is AddressClass.PERCPU_OFFSET
        else:
            is_percpu = is_percpu_encoded(value, arch)
        if is_percpu:
            oracle[name] = value
        else:
            conflicts.append(name)
    return oracle, sorted(conflicts)


def _percpu_section_is_linked_at_zero(
    symbols: Mapping[str, int], arch: ArchDefinition
) -> bool:
    """Whether raw DATASEC offsets share a frame with the table's own symbols.

    DATASEC offsets are section-relative on every kernel, but the *value* a
    profile is expected to carry for a per-CPU variable is not. Measured across
    39 corpus profiles: x86_64 3.10 through 6.8 link `.data..percpu` at zero, so
    an offset is the whole answer, and the ground-truth ISF for the stripped
    target agrees exactly -- `current_task` is `0x1ad00`, `runqueues` is
    `0x2bc40`, unrebased. Every aarch64 profile and the two newest x86_64 ones
    (openSUSE 6.14, Arch 6.19) instead put `__per_cpu_start` at a real kernel
    VA, and there the same offset is short by that base.

    BTF alone cannot tell the two apart, so this asks the symbol table that is
    already assembled. A `__per_cpu_start` that is a kernel VA is the section
    saying outright that it is not linked at zero, and adopting offsets beside
    it would leave one profile carrying two frames for one section -- the exact
    defect `find_base_disagreements` exists to catch, manufactured on purpose.
    An absent `__per_cpu_start` is not evidence of a base: it is the
    `CONFIG_KALLSYMS_ALL=n` regime, where nothing contradicts the offsets and
    they are the only answer available.

    Asked through `percpu_frame.declared_percpu_start`, the same predicate the
    link-VA branch reads its declared evidence through, so "is
    `__per_cpu_start` a kernel VA" has one answer in the codebase.
    """
    return declared_percpu_start(symbols, None, arch) is None


class _PercpuConvention(Enum):
    """How a profile carries per-CPU symbol values on this run.

    *ZERO*: ``.data..percpu`` is linked at zero, so a section offset is the
    profile value as it stands. *LINK*: the profile carries link VAs, so every
    offset waits for one established ``__per_cpu_start``
    (`_resolve_percpu_frame`). *DECLINE*: the architecture expects offsets but
    the table states a kernel-VA ``__per_cpu_start``, so offsets would put two
    frames in one section and the BTF tier adopts nothing.
    """

    ZERO = "zero"
    LINK = "link"
    DECLINE = "decline"


def _percpu_convention(
    arch: ArchDefinition, symbols: Mapping[str, int]
) -> _PercpuConvention:
    """The one answer every per-CPU step reads its convention from.

    Exactly what `ArchDefinition.percpu_symbols_zero_based` and
    `_percpu_section_is_linked_at_zero` imply, and asked once here so the
    adoption, its decline and the frame step cannot drift apart.

    TODO(R237): x86_64 >= 6.14 (openSUSE 6.14, Arch 6.19) links
    `.data..percpu` at a kernel VA, so its per-CPU symbols want *LINK*, the
    convention aarch64 already gets. Until R237 decides it, x86_64 answers
    *DECLINE* there, unchanged.
    """
    if not arch.percpu_symbols_zero_based:
        return _PercpuConvention.LINK
    if _percpu_section_is_linked_at_zero(symbols, arch):
        return _PercpuConvention.ZERO
    return _PercpuConvention.DECLINE


def _adopt_percpu_datasec(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    datasec: BTFDataSec,
    *,
    verify: bool,
) -> None:
    """The BTF per-CPU tier proper: adopt section offsets, classed, gaps only.

    Offsets under every convention but *DECLINE*. Under *LINK* they are
    rebased -- or dropped -- by `_resolve_percpu_frame`, which the caller runs
    right after, and the verification record waits for it because only it
    knows the base.
    """
    convention = _percpu_convention(arch, symbols)
    if convention is _PercpuConvention.DECLINE:
        _decline_percpu_datasec(result, arch, symbols, classes, datasec, verify=verify)
        return
    # Above the adoption, for the reason spelled out in `ADOPTED_SYMBOL_KEYS`:
    # taken afterwards this tier would read its own freshly merged offsets back
    # out of `symbols` and grade itself against them.
    if verify and convention is _PercpuConvention.ZERO:
        _record_percpu_datasec_verification(
            result, arch, symbols, classes, datasec, convention=convention
        )
    adopted = _adopt_gap_symbols(symbols, datasec.variables, BTF_PERCPU_PROVENANCE)
    for name in adopted:
        classes[name] = AddressClass.PERCPU_OFFSET
    _publish_percpu_adopted(result, datasec, adopted)


def _publish_percpu_adopted(
    result: PipelineResult, datasec: BTFDataSec, adopted: list[str]
) -> None:
    """Publish the BTF per-CPU tier's adopted record, empty or not."""
    # Recorded even when nothing was adopted, exactly as SYSTEM_MAP_ADOPTED_KEY
    # and KSYMTAB_ADOPTED_KEY are: a DATASEC that was present and wholly
    # redundant is a distinct, meaningful state from one that was absent, and
    # Phase 2's mechanism column needs to tell them apart.
    result.metadata[BTF_PERCPU_ADOPTED_KEY] = {
        "provenance": BTF_PERCPU_PROVENANCE,
        "section_size": datasec.size,
        "variables": len(datasec.variables),
        "symbols": sorted(adopted),
    }


def _decline_percpu_datasec(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass],
    datasec: BTFDataSec,
    *,
    verify: bool,
) -> None:
    """The *DECLINE* convention: the table states a kernel-VA start.

    Reached only when `_percpu_convention` answers *DECLINE*; see its
    TODO(R237) for the x86_64 kernels that land here today.
    """
    LOGGER.info(
        "BTF %s not adopted: %s=%#x is a kernel VA, so this "
        "kernel does not link the section at zero and section-relative "
        "offsets would contradict the table's own frame",
        PERCPU_DATASEC_NAME, PERCPU_START_SYMBOL, symbols[PERCPU_START_SYMBOL],
    )
    if verify:
        _record_percpu_datasec_verification(
            result, arch, symbols, classes, datasec,
            convention=_PercpuConvention.DECLINE,
        )


def _resolve_percpu_frame(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    datasec: BTFDataSec | None,
    *,
    verify: bool,
) -> None:
    """The one per-CPU frame step: rebase every pending offset, or drop them all.

    Both per-CPU tiers -- the ``__ksymtab`` per-CPU exports (step 5.4d) and
    the BTF DATASEC (step 5.4e) -- merge section offsets classed
    `AddressClass.PERCPU_OFFSET`. Under the *LINK* convention this
    establishes ``__per_cpu_start`` once (`establish_percpu_link_base`) and
    moves every offset-classed name to ``base + offset``, clearing the class:
    a kernel-image address now, which is exactly what the step 5.9 default
    checks it as. Without a base every one of them is dropped under a single
    warning -- offsets beside the link VAs the table already holds would put
    two frames in one section (A6). Any other convention keeps offsets as
    they are, and this is a no-op.

    Called explicitly by each leg, after the last per-CPU tier it runs: step
    5.4e's adoption on the BTF leg, the ksymtab rung on the no-BTF leg. The
    evidence is the declared ``__per_cpu_start`` and per-CPU names the table
    placed at a kernel VA *independently* of these tiers: their own outputs
    are still offset-classed here, so neither can witness the other's base.
    One `PERCPU_SYMBOL_FRAME_KEY` record, whichever tiers ran.
    """
    if _percpu_convention(arch, symbols) is not _PercpuConvention.LINK:
        return
    pending = _pending_percpu_offsets(symbols, classes)
    evidence = _percpu_offset_evidence(result, datasec, pending)
    if not evidence:
        return
    # Held out of the metadata while the frame is settled, so the verification
    # record reads the table exactly as it stood before this tier adopted, and
    # re-inserted only when a base keeps the names it lists.
    held = result.metadata.pop(BTF_PERCPU_ADOPTED_KEY, None)
    frame = establish_percpu_link_base(symbols, classes, evidence, arch)
    result.metadata[PERCPU_SYMBOL_FRAME_KEY] = frame.as_record()
    if verify and datasec is not None and datasec.variables:
        _record_link_frame_verification(result, arch, symbols, datasec, held, frame.base)
    if frame.base is None:
        _drop_unplaced_percpu(result, symbols, classes, pending, frame.refusal)
    else:
        _rebase_pending_percpu(result, symbols, classes, pending, held, frame.base)


def _pending_percpu_offsets(
    symbols: Mapping[str, int], classes: Mapping[str, AddressClass]
) -> dict[str, int]:
    """Every name the table holds as a section offset, awaiting its frame."""
    return {
        name: symbols[name]
        for name, address_class in classes.items()
        if address_class is AddressClass.PERCPU_OFFSET and name in symbols
    }


def _percpu_offset_evidence(
    result: PipelineResult, datasec: BTFDataSec | None, pending: Mapping[str, int]
) -> dict[str, int]:
    """``{name: offset}`` for every per-CPU name either tier knows.

    The DATASEC's variables and the carve's per-CPU exports, adopted or not --
    a name kallsyms already placed at a kernel VA is a witness precisely
    because the tier did *not* adopt it -- plus whatever is pending.
    """
    carved = {} if result.ksymtab is None else result.ksymtab.percpu_symbols
    return {**(datasec.variables if datasec else {}), **carved, **pending}


def _rebase_pending_percpu(
    result: PipelineResult,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    pending: Mapping[str, int],
    held: Mapping[str, Any] | None,
    base: int,
) -> None:
    """Move every pending offset onto *base*, unclass it, and restore *held*.

    The success half of `_resolve_percpu_frame`, mirroring
    `_drop_unplaced_percpu`. *held* is the BTF tier's adopted record, popped
    while the frame was settled; it goes back stamped with the base its names
    now sit on.
    """
    symbols.update(rebase_percpu_offsets(pending, base))
    for name in pending:
        del classes[name]
    if held is not None:
        result.metadata[BTF_PERCPU_ADOPTED_KEY] = {**held, "link_base": hex(base)}


def _drop_unplaced_percpu(
    result: PipelineResult,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    pending: Mapping[str, int],
    refusal: str | None,
) -> None:
    """Drop every pending offset under one warning, and unclaim it."""
    if not pending:
        LOGGER.info("per-CPU frame not established (%s); nothing to drop", refusal)
        return
    for name in pending:
        del symbols[name]
        del classes[name]
    # The carve's record listed these as contributed; `_tier_supplied_names`
    # reads it, so it must stop claiming names the table no longer holds.
    ksymtab = result.metadata.get(KSYMTAB_ADOPTED_KEY)
    if isinstance(ksymtab, dict) and isinstance(ksymtab.get("percpu_symbols"), list):
        ksymtab["percpu_symbols"] = [
            name for name in ksymtab["percpu_symbols"] if name not in pending
        ]
    message = (
        f"{len(pending)} per-CPU symbols dropped: no {PERCPU_START_SYMBOL} "
        f"established ({refusal})"
    )
    result.warnings.append(message)
    LOGGER.warning(message)


def _record_link_frame_verification(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    datasec: BTFDataSec,
    held: Mapping[str, Any] | None,
    link_base: int | None,
) -> None:
    """The BTF tier's verification record, against the pre-adoption table.

    *held* is the tier's adopted record, already out of the metadata; the
    names it lists are left out of the table handed on, so the record sees it
    exactly as it stood before step 5.4e -- the discipline
    `ADOPTED_SYMBOL_KEYS` states. Only the DATASEC's own names are copied:
    under *LINK* the record reads *symbols* for nothing else (`supplied_here`
    and `_kallsyms_only` both look up `datasec.variables` and only those), so
    copying the whole table bought nothing.
    """
    adopted = set(held.get("symbols", ())) if held is not None else set()
    before = {
        name: symbols[name]
        for name in datasec.variables
        if name in symbols and name not in adopted
    }
    _record_percpu_datasec_verification(
        result, arch, before, None, datasec,
        convention=_PercpuConvention.LINK, link_base=link_base,
    )


def _merge_datasec_globals(
    result: PipelineResult,
    symbols: dict[str, int],
    classes: Mapping[str, AddressClass],
    btf_table: object | None,
) -> None:
    """Place every global a whole-image BTF DATASEC lists, filling gaps only.

    A no-op beyond one dict pass unless the BTF carries a DATASEC other than
    `.data..percpu` with variables. Bases come from names *symbols* already
    holds (link frame); per-CPU offsets are not VAs and never anchor.
    """
    datasecs = candidate_datasecs(getattr(btf_table, "datasecs", None) or {})
    if not datasecs:
        return
    ambiguous = ambiguous_datasec_vars(getattr(btf_table, "types", ()))
    known = {
        n: a for n, a in symbols.items()
        if classes.get(n) is not AddressClass.PERCPU_OFFSET
    }
    bases = anchor_datasec_bases(datasecs, known, ambiguous=ambiguous)
    placed = adopt_datasec_globals(datasecs, bases, known, ambiguous=ambiguous)
    adopted = _adopt_gap_symbols(symbols, placed, BTF_DATASEC_GLOBALS_PROVENANCE)
    counts = adopted_counts(bases, datasecs, set(adopted))
    result.metadata[BTF_DATASEC_GLOBALS_PROVENANCE_KEY] = {
        "provenance": BTF_DATASEC_GLOBALS_PROVENANCE,
        "sections": {
            name: verdict.as_record(counts.get(name, 0))
            for name, verdict in sorted(bases.items())
        },
    }


def _record_percpu_datasec_verification(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    datasec: BTFDataSec,
    *,
    convention: _PercpuConvention,
    link_base: int | None = None,
) -> None:
    """Record the DATASEC's offsets beside kallsyms', in the profile's frame.

    The contamination this guards against is not hypothetical and is the one
    that actually bites. The `__ksymtab` rung runs before this tier, and under
    `CONFIG_KALLSYMS_ALL=n` it supplies precisely the per-CPU names kallsyms
    stripped. Without `_kallsyms_only` those names come straight back out of
    the shared `symbols` dict and this tier scores itself `exact` against its
    own predecessor. They are named in `supplied_by_ksymtab` rather than merely
    dropped, so the exclusion is visible in the artifact instead of being a
    property only the source shows.

    The one builder for every *convention* (`_percpu_convention`). Under
    *ZERO* the comparison is in section offsets
    (`AddressClass.PERCPU_OFFSET.value`). Under *LINK* it is in the link
    frame (`VERIFICATION_FRAME_LINK`) against *link_base*, the base
    `_resolve_percpu_frame` established, or None on its refusal -- with
    nothing carved then. Both halves are link VAs there, so kallsyms' answers
    compare directly and no per-CPU frame test applies; a kallsyms answer that
    contradicts the base is also a witness, so it refuses the base rather than
    surfacing here as a disagreement, and the refusal lives in
    `PERCPU_SYMBOL_FRAME_KEY`. Under *DECLINE* nothing is compared.
    """
    # Hoisted: inside the comprehension this rebuilt the set once per variable,
    # 296 times on a real DATASEC.
    supplied = _tier_supplied_names(result)
    supplied_here = sorted(
        name
        for name in datasec.variables
        if name in symbols and name in supplied
    )
    record = _empty_percpu_verification_record(datasec, convention, supplied_here)
    if convention is _PercpuConvention.LINK:
        _fill_link_frame_comparison(record, result, symbols, datasec, supplied, link_base)
    elif convention is _PercpuConvention.ZERO:
        _fill_offset_frame_comparison(
            record, result, arch, symbols, classes, datasec, supplied
        )
    result.metadata[BTF_PERCPU_VERIFICATION_KEY] = record


def _empty_percpu_verification_record(
    datasec: BTFDataSec, convention: _PercpuConvention, supplied_here: list[str]
) -> dict[str, Any]:
    """The verification record with every key present and the comparison empty."""
    # The decline path publishes the same key set with the comparison fields
    # empty -- "this tier ran and adopted nothing" has to be distinguishable
    # from "this tier never ran", and an absent key would say the latter. Built
    # empty and filled in only where the section is comparable, so a declining
    # image does not pay for a `_percpu_oracle` pass whose result it discards.
    record: dict[str, Any] = {
        "provenance": BTF_PERCPU_PROVENANCE,
        "frame": AddressClass.PERCPU_OFFSET.value,
        "section_linked_at_zero": convention is _PercpuConvention.ZERO,
        "section_size": datasec.size,
        "variables": len(datasec.variables),
        "carved": {},
        "oracle": {},
        "frame_conflicts": [],
        "supplied_by_ksymtab": supplied_here,
        "disagreements": [],
    }
    return record


def _fill_offset_frame_comparison(
    record: dict[str, Any],
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    datasec: BTFDataSec,
    supplied: frozenset[str],
) -> None:
    """The zero-based comparison: DATASEC offsets against kallsyms' offsets."""
    candidates = _kallsyms_only(
        result, symbols, datasec.variables.keys(), supplied=supplied
    )
    oracle, frame_conflicts = _percpu_oracle(candidates, classes, arch)
    record["frame_conflicts"] = frame_conflicts
    _fill_percpu_comparison(record, oracle, dict(datasec.variables))


def _fill_link_frame_comparison(
    record: dict[str, Any],
    result: PipelineResult,
    symbols: Mapping[str, int],
    datasec: BTFDataSec,
    supplied: frozenset[str],
    link_base: int | None,
) -> None:
    """The link-VA comparison: rebased DATASEC offsets against kallsyms' VAs."""
    oracle = _kallsyms_only(result, symbols, datasec.variables.keys(), supplied=supplied)
    carved = (
        {} if link_base is None
        else rebase_percpu_offsets(datasec.variables, link_base)
    )
    record["frame"] = VERIFICATION_FRAME_LINK
    _fill_percpu_comparison(record, oracle, carved)


def _fill_percpu_comparison(
    record: dict[str, Any], oracle: dict[str, int], carved: dict[str, int]
) -> None:
    """The fields both frames publish alike: the two halves and their diff.

    Every key already exists in *record*, so filling them in this order
    leaves the record's key order -- and so its serialised bytes -- as built.
    """
    record["carved"] = carved
    record["oracle"] = oracle
    record["disagreements"] = _disagreement_strings(
        oracle, carved, BTF_PERCPU_PROVENANCE
    )
