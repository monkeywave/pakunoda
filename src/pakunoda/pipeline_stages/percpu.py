"""The per-CPU symbol tiers and the BTF DATASEC global placement.

The BTF ``.data..percpu`` tier (`_merge_percpu_datasec`), the one per-CPU
frame step both per-CPU tiers share (`_resolve_percpu_frame`), their
verification records, and the whole-image DATASEC globals. The tier never runs
the frame step itself; each leg calls it after its last per-CPU tier.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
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

    Read through `getattr` because *btf_table* may be a `ResearchTypeTable`,
    which has no DATASECs. A blob without ``.data..percpu`` (a module's BTF, or
    a kernel built without ``CONFIG_SMP``) also answers None.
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

    A name is an oracle only where the kernel said the value is not an
    address (`AddressClass.PERCPU_OFFSET`), so a per-CPU name carrying a kernel
    VA is reported as a frame conflict, not a carve disagreement. A name the
    class map omits (or with no map) is missing information, not a conflict:
    it falls through to `is_percpu_encoded`, as `_classify_one` would.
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


def _percpu_section_is_linked_at_zero(symbols: Mapping[str, int], arch: ArchDefinition) -> bool:
    """Whether raw DATASEC offsets share a frame with the table's own symbols.

    BTF cannot tell a section linked at zero from one at a kernel VA, so the
    table decides: a kernel-VA ``__per_cpu_start`` (`declared_percpu_start`)
    means offsets would put two frames in one section. An absent one
    (``CONFIG_KALLSYMS_ALL=n``) contradicts nothing.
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


def _percpu_convention(arch: ArchDefinition, symbols: Mapping[str, int]) -> _PercpuConvention:
    """The one answer every per-CPU step reads its convention from.

    Asked once so the adoption, its decline and the frame step cannot drift.
    TODO: x86_64 kernels that link ``.data..percpu`` at a kernel VA want
    *LINK*, as aarch64 gets; until that is decided they answer *DECLINE*.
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
    # Before the adoption (see `ADOPTED_SYMBOL_KEYS`): afterwards the tier
    # would grade itself against its own freshly merged offsets.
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
    # Recorded even when nothing was adopted, as SYSTEM_MAP_ADOPTED_KEY and
    # KSYMTAB_ADOPTED_KEY are: a present but wholly redundant DATASEC is a
    # different state from an absent one.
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

    Reached only when `_percpu_convention` answers *DECLINE*; see its TODO.
    """
    pipeline_logger.info(
        "BTF %s not adopted: %s=%#x is a kernel VA, so this "
        "kernel does not link the section at zero and section-relative "
        "offsets would contradict the table's own frame",
        PERCPU_DATASEC_NAME,
        PERCPU_START_SYMBOL,
        symbols[PERCPU_START_SYMBOL],
    )
    if verify:
        _record_percpu_datasec_verification(
            result,
            arch,
            symbols,
            classes,
            datasec,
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

    Both per-CPU tiers (the ``__ksymtab`` per-CPU exports and the BTF
    DATASEC) merge offsets classed `AddressClass.PERCPU_OFFSET`. Under *LINK*
    this establishes ``__per_cpu_start`` once (`establish_percpu_link_base`)
    and moves each to ``base + offset``, unclassed, so the symbol invariant
    check reads it as a kernel-image address; without a base all are dropped
    under one warning, since offsets beside link VAs would put two frames in
    one section. Other conventions make this a no-op.

    Each leg calls it after its last per-CPU tier. The tiers' own outputs are
    still offset-classed here, so the base rests only on what the table held
    independently. One `PERCPU_SYMBOL_FRAME_KEY` record, whichever tiers ran.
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

    *held* is the BTF tier's adopted record, popped while the frame was
    settled; it goes back stamped with the base its names now sit on.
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
        pipeline_logger.info("per-CPU frame not established (%s); nothing to drop", refusal)
        return
    for name in pending:
        del symbols[name]
        del classes[name]
    # The carve's record listed these as contributed; `_tier_supplied_names`
    # reads it, so it must not claim names just dropped from the table.
    ksymtab = result.metadata.get(KSYMTAB_ADOPTED_KEY)
    if isinstance(ksymtab, dict) and isinstance(ksymtab.get("percpu_symbols"), list):
        ksymtab["percpu_symbols"] = [
            name for name in ksymtab["percpu_symbols"] if name not in pending
        ]
    message = (
        f"{len(pending)} per-CPU symbols dropped: no {PERCPU_START_SYMBOL} established ({refusal})"
    )
    result.warnings.append(message)
    pipeline_logger.warning(message)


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
    names it lists are left out, so the record sees the table as it stood
    before the tier adopted (`ADOPTED_SYMBOL_KEYS`). Only the DATASEC's own
    names are copied, the only ones the *LINK* record reads.
    """
    adopted = set(held.get("symbols", ())) if held is not None else set()
    before = {
        name: symbols[name] for name in datasec.variables if name in symbols and name not in adopted
    }
    _record_percpu_datasec_verification(
        result,
        arch,
        before,
        None,
        datasec,
        convention=_PercpuConvention.LINK,
        link_base=link_base,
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
    known = {n: a for n, a in symbols.items() if classes.get(n) is not AddressClass.PERCPU_OFFSET}
    bases = anchor_datasec_bases(datasecs, known, ambiguous=ambiguous)
    placed = adopt_datasec_globals(datasecs, bases, known, ambiguous=ambiguous)
    adopted = _adopt_gap_symbols(symbols, placed, BTF_DATASEC_GLOBALS_PROVENANCE)
    counts = adopted_counts(bases, datasecs, set(adopted))
    result.metadata[BTF_DATASEC_GLOBALS_PROVENANCE_KEY] = {
        "provenance": BTF_DATASEC_GLOBALS_PROVENANCE,
        "sections": {
            name: verdict.as_record(counts.get(name, 0)) for name, verdict in sorted(bases.items())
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

    The ``__ksymtab`` rung runs first and, under ``CONFIG_KALLSYMS_ALL=n``,
    supplies exactly the per-CPU names kallsyms stripped; `_kallsyms_only`
    keeps them out of the oracle so the tier does not score itself against
    its predecessor, and ``supplied_by_ksymtab`` names them. Under *ZERO* the
    comparison is in section offsets; under *LINK* in the link frame against
    *link_base* (None on refusal, with nothing carved), where a contradicting
    kallsyms answer refuses the base in `PERCPU_SYMBOL_FRAME_KEY` instead of
    appearing as a disagreement. Under *DECLINE* nothing is compared.
    """
    # Hoisted so the set is not rebuilt once per variable.
    supplied = _tier_supplied_names(result)
    supplied_here = sorted(
        name for name in datasec.variables if name in symbols and name in supplied
    )
    record = _empty_percpu_verification_record(datasec, convention, supplied_here)
    if convention is _PercpuConvention.LINK:
        _fill_link_frame_comparison(record, result, symbols, datasec, supplied, link_base)
    elif convention is _PercpuConvention.ZERO:
        _fill_offset_frame_comparison(record, result, arch, symbols, classes, datasec, supplied)
    result.metadata[BTF_PERCPU_VERIFICATION_KEY] = record


def _empty_percpu_verification_record(
    datasec: BTFDataSec, convention: _PercpuConvention, supplied_here: list[str]
) -> dict[str, Any]:
    """The verification record with every key present and the comparison empty."""
    # The decline path publishes the same key set, empty, so "ran and adopted
    # nothing" differs from "never ran"; filled only where comparable, so a
    # declining image skips the `_percpu_oracle` pass.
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
    candidates = _kallsyms_only(result, symbols, datasec.variables.keys(), supplied=supplied)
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
    carved = {} if link_base is None else rebase_percpu_offsets(datasec.variables, link_base)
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
    record["disagreements"] = _disagreement_strings(oracle, carved, BTF_PERCPU_PROVENANCE)


def _merge_percpu_datasec(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    datasec: BTFDataSec | None,
    *,
    verify: bool = False,
) -> None:
    """Adopt the BTF `.data..percpu` variables as symbols, filling gaps only.

    Needs neither kallsyms nor ``EXPORT_SYMBOL``, so it reaches `runqueues`,
    which no other tier does. Adopted names are classed
    `AddressClass.PERCPU_OFFSET`; the caller settles their frame. *verify*
    (`PakunodaConfig.verify_data_symbol_recovery`) only adds a record.
    """
    if datasec is not None and datasec.variables:
        _adopt_percpu_datasec(result, arch, symbols, classes, datasec, verify=verify)
