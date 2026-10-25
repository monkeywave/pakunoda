"""Kernel tables: the ``__ksymtab``/``__kcrctab``/``__bug_table`` records and gates.

The records the table carves publish, the runtime-frame bounds the
``__kcrctab`` carve reads, and the ``__ksymtab`` verification record. Moved
out of `pakunoda.pipeline`, which re-exports every name; the carves themselves
(`carve_ksymtab`, `carve_kcrctab`, `carve_bug_table`, ...) stay there because
the tests patch them on that module.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.symbol_invariants import AddressClass, exported_names_from_kallsyms
from pakunoda.donor_crc_index import CRC_ANCHOR_NAMES
from pakunoda.errors import PakunodaError
from pakunoda.init_task import text_anchor
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.kaslr import _carve_image_delta, _usable_note_image_delta
from pakunoda.pipeline_stages.keys import (
    _VERIFY_SAMPLE,
    BUG_TABLE_KEY,
    HARDWARE_ANCHOR_KEY,
    KSYMTAB_ADOPTED_KEY,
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
    _reject_tier,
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
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFDataSec
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.recovery.hardware_anchors import AnchorResult
    from pakunoda.recovery.kernel_tables import BugTableFacts, TracepointFacts

    #: `pakunoda.recovery.ksymtab.name_located_ksymtab`'s shape, injected so
    #: the tests can stub it exactly as they patch the carves on `pipeline`.
    KsymtabNamer = Callable[..., tuple[KsymtabFacts | None, str | None]]

#: Logged, not warned, when `pakunoda.pipeline._BUG_TABLE_FINGERPRINT_HAS_CONSUMER`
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
    travel, and only those *symbols* holds; None when it holds none, which
    the carve reads as "use the adjacent bounds". A filtered view of
    `_runtime_frame_symbols`, so the two re-shift one way.
    """
    wanted = {
        name: va for name, va in symbols.items()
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
        "anchors": {
            name: facts.crcs[name] for name in CRC_ANCHOR_NAMES if name in facts.crcs
        },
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
    LOGGER.debug(
        "__kcrctab carved: %d %s entries (%s bounds), %d paired, modversions=%s",
        facts.entry_count, facts.layout, facts.bounds_source,
        len(facts.crcs), facts.modversions,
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

    Called only under `PakunodaConfig.verify_data_symbol_recovery`, and only
    from above the adoptions -- see the comment at the call site for why the
    position is load bearing rather than incidental.

    The two populations are scored separately because they are addresses in
    different spaces. `link_frame` has been de-shifted, and kallsyms' half
    was de-shifted long before this rung, so both are link-frame virtual
    addresses. `facts.percpu_symbols` is deliberately not de-shifted, and
    `arch.deshift_va` is the identity on a per-CPU value anyway, so both
    halves of that comparison are raw byte offsets into `.data..percpu`.
    Adding `__per_cpu_start` to either would be a silent no-op on x86_64
    below 6.14 and wrong on aarch64 and above it.

    Recall is reported from kallsyms' own `__ksymtab_<name>` slots rather
    than from a corpus constant. Those slots are data symbols, so
    `CONFIG_KALLSYMS_ALL=n` strips them and the set is empty -- which the
    record states as a count so a reader cannot mistake "no opinion" for
    "the carve found nothing".
    """
    # Built once and passed to both comparisons, the way
    # `_record_percpu_datasec_verification` does it. Left to
    # `_kallsyms_only`'s default this walked the adopted blocks twice, and
    # on an image whose System.map tier fired that is 86,767 names re-read
    # for a set that cannot have changed between the two lines.
    supplied = _tier_supplied_names(result)
    result.metadata[KSYMTAB_VERIFICATION_KEY] = {
        "provenance": KSYMTAB_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "exports": _ksymtab_export_verification(result, symbols, link_frame, supplied),
        "percpu": _ksymtab_percpu_verification(
            result, arch, symbols, classes, facts, supplied
        ),
    }


def _ksymtab_export_verification(
    result: PipelineResult,
    symbols: Mapping[str, int],
    link_frame: Mapping[str, int],
    supplied: frozenset[str],
) -> dict[str, Any]:
    """The link-frame half: the carved exports against kallsyms' own.

    ``carved_exports`` is bound once for the same reason `carved_percpu` is:
    the record and the disagreement scan want the same twelve-thousand-entry
    mapping, and `deshift_symbols` already returned a dict this frame owns.
    """
    export_oracle = _kallsyms_only(
        result, symbols, link_frame.keys(), supplied=supplied
    )
    carved_exports = dict(link_frame)
    expected = exported_names_from_kallsyms(symbols)
    missed = sorted(expected - link_frame.keys())
    return {
        "frame": VERIFICATION_FRAME_LINK,
        "carved": carved_exports,
        "oracle": export_oracle,
        "disagreements": _disagreement_strings(
            export_oracle, carved_exports, KSYMTAB_PROVENANCE
        ),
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
    percpu_oracle, frame_conflicts = _percpu_oracle(
        percpu_candidates, classes, arch
    )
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
    """`Pipeline._merge_ksymtab`'s two cost gates; True when the carve may run.

    Verification is the one caller that wants the sweep on a table that
    needs nothing from it. Both gates are correct for production and
    neither moves: the flag is False by default and is exposed by
    neither `cli.py` nor the Volatility adapter. The two are lifted
    separately on purpose -- under verification `missing` is routinely
    empty, `KSYMTAB_SUPPLIABLE.intersection([])` is empty with it, and
    lifting only the cost gate would leave the BTF branch shut on
    exactly the kallsyms-complete dumps the comparison exists for.
    """
    from pakunoda.core.constants import (
        KSYMTAB_SUPPLIABLE,
        unsatisfied_required_symbols,
    )

    missing = unsatisfied_required_symbols(
        symbols, arch=arch, kernel_version=result.kernel_version
    )
    forcing = config.lifts_demand_gate("ksymtab")
    if not missing and not forcing:
        return False
    if require_suppliable and not forcing and not KSYMTAB_SUPPLIABLE.intersection(missing):
        LOGGER.debug(
            "__ksymtab skipped: none of the %d unsatisfied required "
            "symbols is EXPORT_SYMBOL'd (%s)",
            len(missing), ", ".join(missing),
        )
        return False
    return True


def _ksymtab_carve_inputs(
    result: PipelineResult,
    arch: ArchDefinition,
    kaslr_shift: int,
    percpu: BTFDataSec | None,
) -> dict[str, Any]:
    """The keyword inputs `carve_ksymtab` takes, read off the run so far.

    The banner hint is the verified `.rodata` banner copy only, and never a
    guess: the carve sweeps banner-local windows before the image, and
    `settled_banner_phys` returns None rather than naming an unmatched
    candidate. A wrong hint would cost the two narrow tiers and then be
    corrected by the whole-image one, so this is a speed input, not an
    evidence one.

    *kaslr_shift* travels because the value gates test runtime addresses, so
    the image window has to sit where this slide put the image (R233).
    """
    banner_phys = settled_banner_phys(result)
    image_delta = _carve_image_delta(result, arch, kaslr_shift)
    return {
        "va_pa_delta": image_delta,
        "va_bits": inferred_va_bits(result.metadata),
        "version_hint": result.kernel_version or None,
        "kaslr_shift": kaslr_shift,
        "banner_phys_hints": () if banner_phys is None else (banner_phys,),
        "percpu_span": None if percpu is None else percpu.size,
        "percpu_vars": None if percpu is None else percpu.variables,
    }


def _take_ksymtab_facts(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    facts: KsymtabFacts,
) -> dict[str, int]:
    """Keep *facts* on *result* and return its exports in the link frame.

    Runtime frame -> link frame, once, so the two frames cannot mix;
    `deshift_symbols` is the identity when no slide was established.

    The caller records the verification right after this, above every line
    that writes to `symbols`, so "what kallsyms had" is a property of where
    that sits rather than a claim a later reader has to re-verify. Below the
    adoptions it would score the carve's own freshly merged names against
    themselves and report a perfect run. `KALLSYMS_PRE_MERGE_KEY` states the
    same discipline for the tier below.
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

    The per-CPU exports are deliberately not de-shifted, and deliberately a
    separate merge. A per-CPU export's value is a byte offset into
    `.data..percpu`, not an address, so a KASLR slide does not apply to it and
    subtracting one would corrupt every entry. `PERCPU_OFFSET` is what stops
    step 5.9 deleting them for not being kernel virtual addresses; only names
    this tier actually adopted are classed, so a name kallsyms already
    answered keeps both kallsyms' value and kallsyms' class.
    On an architecture whose profile carries link VAs for per-CPU
    symbols the class is also what marks them pending: the one per-CPU
    frame step (`_resolve_percpu_frame`), which each caller runs after
    this rung, rebases them or drops them when no base can be
    established, so this tier cannot mix frames either (A6). A caller
    with no class map has no settle to hand them to, so they are classed
    in a scratch map and left as offsets.

    Recorded even when adopted is empty: a table located but not yet named
    (a PREL32 carve with no delta, whose entry_count is still real) is a
    distinct, meaningful state from a rejected one, exactly as
    SYSTEM_MAP_ADOPTED_KEY records for its tier.
    """
    adopted = _adopt_gap_symbols(symbols, link_frame, KSYMTAB_PROVENANCE)
    percpu_classes = classes if classes is not None else {}
    percpu_adopted = _adopt_gap_symbols(
        symbols, facts.percpu_symbols, KSYMTAB_PERCPU_PROVENANCE
    )
    for name in percpu_adopted:
        percpu_classes[name] = AddressClass.PERCPU_OFFSET
    result.metadata[KSYMTAB_ADOPTED_KEY] = {
        "provenance": KSYMTAB_PROVENANCE,
        "layout": facts.layout,
        "entry_count": facts.entry_count,
        "symbols": sorted(adopted),
        "percpu_provenance": KSYMTAB_PERCPU_PROVENANCE,
        "percpu_symbols": sorted(percpu_adopted),
    }


#: Warned when a located-but-unnamed ``__ksymtab`` still cannot be named once
#: the vmcoreinfo note's delta has arrived.
KSYMTAB_LATE_NAMING_DECLINED = "__ksymtab late naming declined: {}"


def _late_naming_delta(
    result: PipelineResult, arch: ArchDefinition, kaslr_shift: int
) -> int | None:
    """The delta to name a located-but-unnamed table with, or None to leave it.

    Every precondition is its own early return. The table must exist and be
    *located-only*: entries counted, none named, and no delta echoed back --
    a set delta beside empty symbols is a refused naming
    (``KSYMTAB_BAD_DELTA_WARNING``), not a missing one, and is not retried.
    The delta itself comes through `_usable_note_image_delta`, so the frame
    guard that withholds a runtime delta without a slide applies here too.
    """
    facts = result.ksymtab
    if facts is None or facts.entry_count <= 0:
        return None
    if facts.symbols or facts.va_pa_delta is not None:
        return None
    return _usable_note_image_delta(result, arch, kaslr_shift)


def _name_ksymtab_late(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kaslr_shift: int,
    *,
    classes: dict[str, AddressClass] | None,
    namer: KsymtabNamer,
) -> None:
    """Name the no-BTF branch's located ``__ksymtab`` once the note's delta exists.

    That branch carves before it merges the vmcoreinfo note, so a PREL32
    table is located and named nowhere: measured on S2 6.8 x86_64 and Debian
    12 arm64 6.1 ``CONFIG_KALLSYMS_ALL=n``, ``ksymtab_adopted.symbols`` was
    empty while ``init_task`` sat among the exports, and the layout leg
    declined at its gate. Run right after the note merge; adoption goes
    through the same two steps `Pipeline._merge_ksymtab` uses, so the record
    under `KSYMTAB_ADOPTED_KEY` is re-written, not appended to. A refusal
    keeps the located facts and says why in one warning.
    """
    delta = _late_naming_delta(result, arch, kaslr_shift)
    if delta is None or result.ksymtab is None:
        return
    named, reason = _timed_late_naming(result, dump, arch, config, delta, kaslr_shift, namer)
    if named is None or not named.symbols:
        _warn_and_log(result, KSYMTAB_LATE_NAMING_DECLINED.format(reason))
        return
    link_frame = _take_ksymtab_facts(result, arch, symbols, kaslr_shift, named)
    _adopt_ksymtab_symbols(result, symbols, classes, named, link_frame)
    LOGGER.info(
        "__ksymtab late naming: %d of %d exports named under the note's delta %#x",
        len(named.symbols), named.entry_count, delta,
    )


def _timed_late_naming(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    delta: int,
    kaslr_shift: int,
    namer: KsymtabNamer,
) -> tuple[KsymtabFacts | None, str | None]:
    """Call *namer* on the run's located facts, timed under ``ksymtab_naming``.

    A `PakunodaError` from the reads is a refusal with its message as the
    reason, exactly as `Pipeline._carve_ksymtab_facts` treats the carve's.
    """
    t0 = time.monotonic()
    try:
        return namer(
            dump, arch, config, result.ksymtab, va_pa_delta=delta, kaslr_shift=kaslr_shift,
            va_bits=inferred_va_bits(result.metadata),
            version_hint=result.kernel_version or None,
        )
    except PakunodaError as exc:
        return None, str(exc)
    finally:
        result.timings["ksymtab_naming"] = time.monotonic() - t0


def _tracepoints_gate_open(
    result: PipelineResult,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
) -> bool:
    """`Pipeline._merge_tracepoints`' demand gate; True when the carve may run.

    ``--force-recovery tracepoints`` opens it unconditionally. Otherwise it
    opens only when a *still missing* required symbol is one the carve can
    supply -- `TRACEPOINTS_SUPPLIABLE`, the two table bounds -- mirroring
    `_ksymtab_gate_open`'s ``require_suppliable`` question. The old "any
    required symbol missing" test opened a 196--283 s full-dump sweep on
    every gapped no-BTF run for ``__tracepoint_*`` names nothing reads.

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
    missing = unsatisfied_required_symbols(
        symbols, arch=arch, kernel_version=result.kernel_version
    )
    if not TRACEPOINTS_SUPPLIABLE.intersection(missing):
        LOGGER.debug(
            "__tracepoints_ptrs skipped: none of the %d unsatisfied required "
            "symbols is a table bound the carve supplies (%s)",
            len(missing), ", ".join(missing),
        )
        return False
    return True


def _skip_tracepoints(result: PipelineResult, message: str) -> None:
    """Record a ``__tracepoints_ptrs`` sweep that never ran, in *message*'s words.

    The timing key stays present at ``0.0``: downstream readers of
    ``timings["tracepoints"]`` take a missing key as "the rung never
    existed", and a zero says "reached, cost nothing". `_reject_tier` then
    tells the ledger, the operator and the log why.
    """
    result.timings["tracepoints"] = 0.0
    _reject_tier(result, "tracepoints", message)


def _tracepoint_bounds(
    arch: ArchDefinition, facts: TracepointFacts, reason: str | None
) -> dict[str, int]:
    """The carve's anchors, plus the table bounds when the carve named it.

    __start___tracepoints_ptrs / __stop___tracepoints_ptrs are the
    two symbols linux.tracing.tracepoints.CheckTracepoints requires
    (core/vol3_contract.py:1883-1886) -- no Vol3 contract references
    __tracepoint_<name> itself. A fully-named carve holds exactly the
    validated bounds: table_start is physical, so adding the delta
    that named the table yields the same runtime frame the anchors
    are in, de-shifted alongside them. A located-only or
    naming-refused carve adopts nothing.
    """
    adoptable = dict(facts.anchors)
    if reason is None and facts.va_pa_delta is not None:
        entry_size = (
            TP_PREL32_ENTRY_SIZE
            if facts.layout == TP_LAYOUT_PREL32
            else arch.pointer_size
        )
        start_runtime = facts.table_start + facts.va_pa_delta
        adoptable["__start___tracepoints_ptrs"] = start_runtime
        adoptable["__stop___tracepoints_ptrs"] = (
            start_runtime + facts.entry_count * entry_size
        )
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
    contract): the facts record its existence, the warning explains why no
    anchor could be named. Reaching here that means a delta the names
    refused (`TRACEPOINTS_BAD_DELTA_WARNING`) and no longer the delta-free
    case -- the caller's guard returns before the carve when there is no
    delta, so `TRACEPOINTS_NO_DELTA_WARNING` is unreachable from this call
    site. Surface that explanation rather than dropping it -- the empty
    symbols list below is the fact, this is the reason. Appended verbatim: the
    carve's warnings already open with "__tracepoints_ptrs located
    (...)", so any prefix here would only stutter.

    Runtime frame -> link frame, once, so the two frames cannot mix;
    `deshift_symbols` is the identity when no slide was established.

    Recorded even when adopted is empty: a table located but not yet named
    (a carve with no delta, whose entry_count is still real) is a
    distinct, meaningful state from a rejected one, exactly as
    KSYMTAB_ADOPTED_KEY records for its rung.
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
    LOGGER.debug(
        "__tracepoints_ptrs carved: %d entries, %d named, %d adopted",
        facts.entry_count, len(facts.anchors), len(adopted),
    )


def _record_bug_table_outcome(
    result: PipelineResult, facts: BugTableFacts | None, reason: str | None
) -> None:
    """Record a ``__bug_table`` carve's outcome: its facts, or the rejection.

    A non-verbose table returns facts AND a warning (the tri-state contract):
    the facts record its existence, the warning explains why no fingerprint
    could be built. Surface that explanation rather than dropping it -- the
    empty fingerprint_size below is the fact, this is the reason.

    Recorded even when the fingerprint is empty: a non-verbose table located
    but unbuildable (its entry_count still real) is a distinct, meaningful
    state from a rejected carve, exactly as SYSTEM_MAP_ADOPTED_KEY records
    for its tier.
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
    LOGGER.debug(
        "__bug_table carved: %d entries, %d fingerprint pairs, digest %s",
        facts.entry_count, len(facts.fingerprint), facts.digest[:12],
    )


def _record_hardware_anchor(
    result: PipelineResult, arch: ArchDefinition, anchor: AnchorResult | None
) -> None:
    """Record a hardware-anchor carve: the anchor and its facts, or an abstention."""
    if anchor is None:
        LOGGER.info(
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
    LOGGER.info(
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

    The table on its own no longer justifies a sweep *here*: the
    synthesis tries the cheap `idt_descr` route first and carves on
    demand (`_on_demand_table_carver`). It still does when no kallsyms
    text symbol exists, because then the carve's text base is the only
    R25 bound `synthesize_init_task_va` gets, and that runs first.
    """
    needs_table = bool(HARDWARE_ANCHOR_SYMBOLS & unsatisfied)
    needs_text_base = text_anchor(symbols, None) is None
    return needs_table and needs_text_base
