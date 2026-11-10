"""Kernel tables: the ``__ksymtab``/``__kcrctab``/``__bug_table`` records and gates.

The records the table carves publish, the runtime-frame bounds the
``__kcrctab`` carve reads, and the ``__ksymtab`` verification record. The
carve stages that use them live in `pipeline_stages.table_carves`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.symbol_invariants import AddressClass, exported_names_from_kallsyms
from pakunoda.core.translate import image_delta_agreements
from pakunoda.donor_crc_index import CRC_ANCHOR_NAMES
from pakunoda.init_task import text_anchor
from pakunoda.pipeline_stages.kaslr import _carve_image_delta
from pakunoda.pipeline_stages.keys import (
    _VERIFY_SAMPLE,
    BUG_TABLE_KEY,
    HARDWARE_ANCHOR_KEY,
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_DELTA_AGREED,
    KSYMTAB_DELTA_UNCHECKED,
    KSYMTAB_DELTA_VET_KEY,
    KSYMTAB_DELTA_WITHHELD,
    KSYMTAB_DELTA_WITHHELD_WARNING,
    KSYMTAB_PERCPU_PROVENANCE,
    KSYMTAB_VERIFICATION_KEY,
    TRACEPOINTS_ADOPTED_KEY,
    VERIFICATION_FRAME_LINK,
)
from pakunoda.pipeline_stages.layout_leg import _runtime_frame_symbols
from pakunoda.pipeline_stages.percpu import _percpu_oracle
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _disagreement_strings,
    _kallsyms_only,
    _tier_supplied_names,
    _warn_and_log,
)
from pakunoda.pipeline_stages.synthesis import _record_forced_ksymtab
from pakunoda.profile_selector import settled_banner_phys
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.recovery.kcrctab import BOUND_NAMES as KCRCTAB_BOUND_NAMES
from pakunoda.recovery.kcrctab import EXPORT_SYMBOL_PREFIX as KCRCTAB_EXPORT_PREFIX
from pakunoda.recovery.kcrctab import KCRCTAB_KEY, KcrctabFacts
from pakunoda.recovery.kcrctab import PROVENANCE as KCRCTAB_PROVENANCE
from pakunoda.recovery.kernel_tables import PROVENANCE as BUG_TABLE_PROVENANCE
from pakunoda.recovery.kernel_tables import (
    TP_LAYOUT_PREL32,
    TP_PREL32_ENTRY_SIZE,
    TRACEPOINTS_PROVENANCE,
)
from pakunoda.recovery.ksymtab import PROVENANCE as KSYMTAB_PROVENANCE
from pakunoda.recovery.ksymtab import KsymtabFacts

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import DeltaAgreement
    from pakunoda.parsers.btf.parser import BTFDataSec
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.recovery.hardware_anchors import AnchorResult
    from pakunoda.recovery.kernel_tables import BugTableFacts, TracepointFacts

#: Logged, not warned, when `table_carves._BUG_TABLE_FINGERPRINT_HAS_CONSUMER`
#: holds the carve off. A
#: `result.warnings` entry describes something about the *image*; this describes
#: the state of the tree and would read identically on every run, so it belongs
#: in the log rather than in a per-image findings list.
_BUG_TABLE_NO_CONSUMER_SKIP = (
    "__bug_table skipped: the build fingerprint has no consumer yet "
    "(_BUG_TABLE_FINGERPRINT_HAS_CONSUMER is False)"
)


def _runtime_frame_bounds(
    arch: ArchDefinition, symbols: Mapping[str, int], kaslr_shift: int
) -> dict[str, int] | None:
    """The ``__kcrctab`` carve's kallsyms inputs, re-shifted to the runtime frame.

    Only `KCRCTAB_BOUND_NAMES` and the ``__ksymtab_<name>`` export symbols
    travel; None when *symbols* holds none, which the carve reads as "use the
    adjacent bounds". A filtered `_runtime_frame_symbols`, so both re-shift alike.
    """
    wanted = {
        name: va
        for name, va in symbols.items()
        if name in KCRCTAB_BOUND_NAMES or name.startswith(KCRCTAB_EXPORT_PREFIX)
    }
    return _runtime_frame_symbols(arch, wanted, kaslr_shift) or None


def _kcrctab_record(facts: KcrctabFacts) -> dict[str, Any]:
    """The `KCRCTAB_KEY` metadata record for *facts*."""
    return {
        "provenance": KCRCTAB_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "bounds_source": facts.bounds_source,
        "names_source": facts.names_source,
        "modversions": facts.modversions,
        "anchors": {name: facts.crcs[name] for name in CRC_ANCHOR_NAMES if name in facts.crcs},
    }


def _record_kcrctab_outcome(
    result: PipelineResult, facts: KcrctabFacts | None, reason: str | None
) -> None:
    """Record a carve's outcome: the facts under `KCRCTAB_KEY`, or the rejection."""
    if facts is None:
        _warn_and_log(result, f"__kcrctab rejected: {reason}")
        return
    result.kcrctab = facts
    result.metadata[KCRCTAB_KEY] = _kcrctab_record(facts)
    pipeline_logger.debug(
        "__kcrctab carved: %d %s entries (%s bounds), %d paired, modversions=%s",
        facts.entry_count,
        facts.layout,
        facts.bounds_source,
        len(facts.crcs),
        facts.modversions,
    )


def _record_ksymtab_verification(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    facts: KsymtabFacts,
    link_frame: Mapping[str, int],
) -> None:
    """Record the carve's answers beside kallsyms', in two frames.

    Called only under `PakunodaConfig.verify_data_symbol_recovery`, before the
    adoptions. Exports compare as link-frame VAs, per-CPU exports as raw
    `.data..percpu` offsets; recall comes from kallsyms' ``__ksymtab_<name>``
    slots, which ``CONFIG_KALLSYMS_ALL=n`` strips, so it is stated as a count.
    """
    # Built once and passed to both comparisons, as
    # `_record_percpu_datasec_verification` does.
    supplied = _tier_supplied_names(result)
    result.metadata[KSYMTAB_VERIFICATION_KEY] = {
        "provenance": KSYMTAB_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "exports": _ksymtab_export_verification(result, symbols, link_frame, supplied),
        "percpu": _ksymtab_percpu_verification(result, arch, symbols, classes, facts, supplied),
    }


def _ksymtab_export_verification(
    result: PipelineResult,
    symbols: Mapping[str, int],
    link_frame: Mapping[str, int],
    supplied: frozenset[str],
) -> dict[str, Any]:
    """The link-frame half: the carved exports against kallsyms' own."""
    export_oracle = _kallsyms_only(result, symbols, link_frame.keys(), supplied=supplied)
    carved_exports = dict(link_frame)
    expected = exported_names_from_kallsyms(symbols)
    missed = sorted(expected - link_frame.keys())
    return {
        "frame": VERIFICATION_FRAME_LINK,
        "carved": carved_exports,
        "oracle": export_oracle,
        "disagreements": _disagreement_strings(export_oracle, carved_exports, KSYMTAB_PROVENANCE),
        "expected_total": len(expected),
        "missed_total": len(missed),
        "missed_sample": missed[:_VERIFY_SAMPLE],
    }


def _ksymtab_percpu_verification(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    facts: KsymtabFacts,
    supplied: frozenset[str],
) -> dict[str, Any]:
    """The per-CPU half: raw `.data..percpu` offsets on both sides."""
    percpu_candidates = _kallsyms_only(
        result, symbols, facts.percpu_symbols.keys(), supplied=supplied
    )
    percpu_oracle, frame_conflicts = _percpu_oracle(percpu_candidates, classes, arch)
    carved_percpu = dict(facts.percpu_symbols)
    return {
        "frame": AddressClass.PERCPU_OFFSET.value,
        "carved": carved_percpu,
        "oracle": percpu_oracle,
        "frame_conflicts": frame_conflicts,
        "disagreements": _disagreement_strings(
            percpu_oracle, carved_percpu, KSYMTAB_PERCPU_PROVENANCE
        ),
    }


def _ksymtab_gate_open(
    result: PipelineResult,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
    *,
    require_suppliable: bool,
) -> bool:
    """`table_carves._merge_ksymtab`'s two cost gates; True when the carve may run.

    The demand gate opens when a required symbol is missing, and the
    *require_suppliable* gate only when one of those is an export the carve
    can supply (`KSYMTAB_SUPPLIABLE`). Verification and ``--force-recovery
    ksymtab`` (`PakunodaConfig.lifts_demand_gate`) lift both: under
    verification ``missing`` is routinely empty, so lifting only the demand
    gate would leave the suppliable gate shut on exactly the kallsyms-complete
    dumps the comparison exists for.
    """
    from pakunoda.core.constants import (
        KSYMTAB_SUPPLIABLE,
        unsatisfied_required_symbols,
    )

    missing = unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    forcing = config.lifts_demand_gate("ksymtab")
    if not missing and not forcing:
        return False
    if require_suppliable and not forcing and not KSYMTAB_SUPPLIABLE.intersection(missing):
        pipeline_logger.debug(
            "__ksymtab skipped: none of the %d unsatisfied required "
            "symbols is EXPORT_SYMBOL'd (%s)",
            len(missing),
            ", ".join(missing),
        )
        return False
    return True


def _ksymtab_carve_inputs(
    result: PipelineResult,
    kaslr_shift: int,
    percpu: BTFDataSec | None,
    *,
    image_delta: int | None,
) -> dict[str, Any]:
    """The keyword inputs `carve_ksymtab` takes, read off the run so far.

    The banner hint is only the vetted `.rodata` copy (`settled_banner_phys`):
    a wrong hint locates a stale blob's table and stops the carve before the
    whole-image tier. *image_delta* is already vetted; None runs the carve
    delta-free (locates a PREL32 table, names nothing).
    """
    banner_phys = settled_banner_phys(result)
    return {
        "va_pa_delta": image_delta,
        "va_bits": inferred_va_bits(result.metadata),
        "version_hint": result.kernel_version or None,
        "kaslr_shift": kaslr_shift,
        "banner_phys_hints": () if banner_phys is None else (banner_phys,),
        "percpu_span": None if percpu is None else percpu.size,
        "percpu_vars": None if percpu is None else percpu.variables,
    }


def _vetted_carve_image_delta(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
) -> int | None:
    """The image delta the ``__ksymtab`` carve may name under, or None.

    `_carve_image_delta` proposes it; this reads it back at ``init_task`` and,
    when the release is known, at ``init_uts_ns`` / ``linux_proc_banner``.
    Some agreement: the delta stands. Names checkable but none agreeing:
    withheld, so the carve runs located-only, and a warning says so. Nothing
    checkable: used unvetted. Recorded under `KSYMTAB_DELTA_VET_KEY` whenever
    a delta was proposed. PREL32 names decode relative to the entry, so a
    constant delta error would still name every export; this vet is what
    catches it.
    """
    proposed = _carve_image_delta(result, arch, kaslr_shift)
    if proposed is None:
        return None
    delta = proposed.value
    release = str(result.kernel_version or "")
    checked = _delta_vet_symbols(arch, symbols, kaslr_shift, release=release)
    agreement = image_delta_agreements(dump, delta, checked, release=release)
    outcome = _delta_vet_outcome(checked, agreement)
    result.metadata[KSYMTAB_DELTA_VET_KEY] = {
        "delta": delta,
        "source": proposed.source,
        "checked": sorted(checked),
        "agreements": list(agreement.labels),
        "outcome": outcome,
    }
    if outcome != KSYMTAB_DELTA_WITHHELD:
        return delta
    _warn_and_log(result, KSYMTAB_DELTA_WITHHELD_WARNING.format(delta, ", ".join(sorted(checked))))
    return None


def _delta_vet_symbols(
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    *,
    release: str,
) -> dict[str, int]:
    """The checkable vet names, moved into the runtime frame the carve delta names.

    *symbols* is link frame, gap-filled with the vmcoreinfo ``SYMBOL()`` names,
    which is how a ``CONFIG_KALLSYMS=n`` table still offers ``init_uts_ns``; the
    delta is runtime (``phys = runtime_va - delta``). A release name is
    checkable only when the run knows its release.
    """
    link_frame = {"init_task": symbols.get("init_task")}
    if release:
        link_frame["init_uts_ns"] = symbols.get("init_uts_ns")
        link_frame["linux_proc_banner"] = symbols.get("linux_proc_banner")
    return _runtime_frame_symbols(arch, {n: va for n, va in link_frame.items() if va}, kaslr_shift)


def _delta_vet_outcome(checked: Mapping[str, int], agreement: DeltaAgreement) -> str:
    """`KSYMTAB_DELTA_VET_KEY`'s ``outcome`` for *agreement* over *checked*."""
    if not checked:
        return KSYMTAB_DELTA_UNCHECKED
    return KSYMTAB_DELTA_AGREED if agreement.labels else KSYMTAB_DELTA_WITHHELD


def _take_ksymtab_facts(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    facts: KsymtabFacts,
) -> dict[str, int]:
    """Keep *facts* on *result* and return its exports in the link frame.

    Runtime frame -> link frame happens once, so the frames cannot mix;
    `deshift_symbols` is the identity when no slide was established. The
    caller records verification before any line writes to *symbols*, so the
    carve is never scored against its own merged names.
    """
    result.ksymtab = facts
    link_frame = arch.deshift_symbols(facts.symbols, kaslr_shift)
    _record_forced_ksymtab(result, symbols, link_frame, facts.percpu_symbols)
    return link_frame


def _adopt_ksymtab_symbols(
    result: PipelineResult,
    symbols: dict[str, int],
    classes: dict[str, AddressClass] | None,
    facts: KsymtabFacts,
    link_frame: Mapping[str, int],
) -> None:
    """Gap-fill *symbols* from the carve, and record what it adopted.

    The per-CPU exports are a separate merge and are not de-shifted: each is a
    byte offset into `.data..percpu`, which a KASLR slide does not move. Only
    names this tier adopted are classed `PERCPU_OFFSET`, which keeps
    `symbol_invariants.omit_anomalous_symbols` from dropping them and marks
    them for `_resolve_percpu_frame`, run by each caller after this tier; a
    caller with no class map gets them classed in a scratch map and left as
    offsets. The record is written even when nothing was adopted: a located
    but unnamed table (PREL32 with no delta) is distinct from a rejected one.
    """
    adopted = _adopt_gap_symbols(symbols, link_frame, KSYMTAB_PROVENANCE)
    percpu_classes = classes if classes is not None else {}
    percpu_adopted = _adopt_gap_symbols(symbols, facts.percpu_symbols, KSYMTAB_PERCPU_PROVENANCE)
    for name in percpu_adopted:
        percpu_classes[name] = AddressClass.PERCPU_OFFSET
    result.metadata[KSYMTAB_ADOPTED_KEY] = {
        "provenance": KSYMTAB_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "named_count": len(facts.symbols),
        "symbols": sorted(adopted),
        "percpu_provenance": KSYMTAB_PERCPU_PROVENANCE,
        "percpu_symbols": sorted(percpu_adopted),
    }


def _tracepoints_gate_open(
    result: PipelineResult,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
) -> bool:
    """`table_carves._merge_tracepoints`' demand gate; True when the carve may run.

    ``--force-recovery tracepoints`` opens it unconditionally. Otherwise it
    opens only when a *still missing* required symbol is one the carve can
    supply (`TRACEPOINTS_SUPPLIABLE`), mirroring `_ksymtab_gate_open`'s
    ``require_suppliable`` question.

    Verification (`config.verify_data_symbol_recovery`) does not lift this
    gate, unlike the ksymtab one: no ``_record_tracepoints_verification``
    exists, so a lifted sweep would record nothing to compare.
    """
    from pakunoda.core.constants import (
        TRACEPOINTS_SUPPLIABLE,
        unsatisfied_required_symbols,
    )

    if config.forces("tracepoints"):
        return True
    missing = unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    if not TRACEPOINTS_SUPPLIABLE.intersection(missing):
        pipeline_logger.debug(
            "__tracepoints_ptrs skipped: none of the %d unsatisfied required "
            "symbols is a table bound the carve supplies (%s)",
            len(missing),
            ", ".join(missing),
        )
        return False
    return True


def _tracepoint_bounds(
    arch: ArchDefinition, facts: TracepointFacts, reason: str | None
) -> dict[str, int]:
    """The carve's anchors, plus the table bounds when the carve named it.

    The bounds are the two symbols ``linux.tracing.tracepoints.CheckTracepoints``
    requires (see `core.vol3_contract.PLUGIN_CONTRACTS`). ``table_start`` is
    physical, so adding the delta that named the table yields the anchors'
    runtime frame. A located-only or naming-refused carve adopts nothing.
    """
    adoptable = dict(facts.anchors)
    if reason is None and facts.va_pa_delta is not None:
        entry_size = TP_PREL32_ENTRY_SIZE if facts.layout == TP_LAYOUT_PREL32 else arch.pointer_size
        start_runtime = facts.table_start + facts.va_pa_delta
        adoptable["__start___tracepoints_ptrs"] = start_runtime
        adoptable["__stop___tracepoints_ptrs"] = start_runtime + facts.entry_count * entry_size
    return adoptable


def _adopt_tracepoint_facts(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: dict[str, int],
    kaslr_shift: int,
    facts: TracepointFacts,
    reason: str | None,
) -> None:
    """Keep *facts*, gap-fill *symbols* from them, and record what was adopted.

    A located-but-unnamed table returns facts AND a warning (the tri-state
    contract). The caller skips the carve when there is no delta, so here the
    warning means the names refused the delta (`TRACEPOINTS_BAD_DELTA_WARNING`);
    it is appended verbatim, since it already opens with "__tracepoints_ptrs
    located (...)". Runtime frame -> link frame happens once, so the frames
    cannot mix; `deshift_symbols` is the identity when no slide is known. The
    record is written even when nothing was adopted: a located but unnamed
    table is a distinct state from a rejected one.
    """
    result.tracepoints = facts
    if reason is not None:
        _warn_and_log(result, reason)
    link_frame = arch.deshift_symbols(_tracepoint_bounds(arch, facts, reason), kaslr_shift)
    result.forced_recovery.record("tracepoints", link_frame, present=symbols)
    adopted = _adopt_gap_symbols(symbols, link_frame, TRACEPOINTS_PROVENANCE)
    result.metadata[TRACEPOINTS_ADOPTED_KEY] = {
        "provenance": TRACEPOINTS_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "named_count": len(facts.anchors),
        "symbols": sorted(adopted),
    }
    pipeline_logger.debug(
        "__tracepoints_ptrs carved: %d entries, %d named, %d adopted",
        facts.entry_count,
        len(facts.anchors),
        len(adopted),
    )


def _record_bug_table_outcome(
    result: PipelineResult, facts: BugTableFacts | None, reason: str | None
) -> None:
    """Record a ``__bug_table`` carve's outcome: its facts, or the rejection.

    A non-verbose table returns facts AND a warning (the tri-state contract);
    the warning is surfaced because it explains the empty fingerprint. The
    record is written even when the fingerprint is empty: a located but
    unbuildable table is a distinct state from a rejected carve.
    """
    if facts is None:
        _warn_and_log(result, f"__bug_table rejected: {reason}")
        return
    result.bug_table = facts
    if reason is not None:
        _warn_and_log(result, f"__bug_table located but unbuildable: {reason}")
    result.metadata[BUG_TABLE_KEY] = {
        "provenance": BUG_TABLE_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "digest": facts.digest,
        "fingerprint_size": len(facts.fingerprint),
    }
    pipeline_logger.debug(
        "__bug_table carved: %d entries, %d fingerprint pairs, digest %s",
        facts.entry_count,
        len(facts.fingerprint),
        facts.digest[:12],
    )


def _record_hardware_anchor(
    result: PipelineResult, arch: ArchDefinition, anchor: AnchorResult | None
) -> None:
    """Record a hardware-anchor carve: the anchor and its facts, or an abstention."""
    if anchor is None:
        pipeline_logger.info(
            "Hardware-anchor carving found no CPU-mandated table for %s",
            arch.name,
        )
        return
    result.hardware_anchor = anchor
    result.metadata[HARDWARE_ANCHOR_KEY] = {
        "text_base": anchor.text_base,
        "text_base_phys": anchor.text_base_phys,
        "kaslr_slide": anchor.kaslr_slide,
        "confidence": anchor.confidence,
        "provenance": anchor.provenance,
    }
    _log_hardware_anchor(anchor)


def _log_hardware_anchor(anchor: AnchorResult) -> None:
    """Log a recorded hardware anchor's facts, hex where they are addresses."""
    pipeline_logger.info(
        "Hardware anchor (%s): text_base=%s text_base_phys=%s "
        "kaslr_slide=%s confidence=%.2f via %s",
        anchor.arch,
        None if anchor.text_base is None else hex(anchor.text_base),
        None if anchor.text_base_phys is None else hex(anchor.text_base_phys),
        None if anchor.kaslr_slide is None else hex(anchor.kaslr_slide),
        anchor.confidence,
        anchor.provenance,
    )


def _table_needs_sweep(symbols: Mapping[str, int], unsatisfied: frozenset[str]) -> bool:
    """Whether a missing CPU-mandated table alone justifies the hardware sweep.

    Normally it does not: the synthesis tries the cheap `idt_descr` route first
    and carves on demand (`table_carves._on_demand_table_carver`). It does when
    no kallsyms text symbol exists, because then the carve's text base is the
    only text bound for `synthesize_init_task_va`, which runs first.
    """
    needs_table = bool(HARDWARE_ANCHOR_SYMBOLS & unsatisfied)
    needs_text_base = text_anchor(symbols, None) is None
    return needs_table and needs_text_base
