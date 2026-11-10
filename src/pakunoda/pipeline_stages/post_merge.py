"""Helpers for the recoveries that run on the merged table, and the layout check.

The anchors, records and gates around the /proc/net, timekeeping, static-object,
text-bound, page-cache ``System.map`` and residue tiers. The spec-driven runner
for the object tiers is `post_merge_tiers`; the init_task anchor that positions
them (`synthesis_stage._post_merge_context`) lives with the synthesis stage,
whose ``swapper/0`` sweep it shares. `_check_and_omit_layout_anomalies` is the
layout check every symbol table ends on.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Container, Mapping
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.constants import names_outside_release_window
from pakunoda.core.deshift import format_anomaly_warnings, format_drop_warnings, inferred_va_bits
from pakunoda.core.symbol_invariants import (
    AddressClass,
    find_layout_anomalies,
    omit_anomalous_symbols,
)
from pakunoda.core.vol3_contract import CHECK_AFINFO_SEQ_OPS
from pakunoda.errors import PakunodaError
from pakunoda.init_task import reads_swapper_comm
from pakunoda.pipeline_stages.keys import (
    PROC_NET_OBJECTS_KEY,
    SYSTEM_MAP_ADOPTED_KEY,
    SYSTEM_MAP_RESIDUE_KEY,
)
from pakunoda.pipeline_stages.symbol_table import _adopt_gap_symbols
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    capture_specific_warning,
    missing_names,
)
from pakunoda.recovery.system_map import PROVENANCE as SYSTEM_MAP_PROVENANCE
from pakunoda.recovery.system_map_residue import residue_can_supply
from pakunoda.symbol_synthesis.mod_tree import published_module_window as _published_module_window
from pakunoda.symbol_synthesis.proc_net import ProcNetAnchors
from pakunoda.symbol_synthesis.symbol_sets import PROC_NET_OPTIONAL
from pakunoda.symbol_synthesis.text_bounds import text_bound_gap

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.symbol_invariants import SymbolAnomaly
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.recovery.system_map import SystemMapFacts


def _reads_swapper_comm(dump: MemoryDump, comm_phys: int) -> bool:
    """Whether *comm_phys* holds init_task's ``comm`` (`reads_swapper_comm`)."""
    if comm_phys < 0:
        return False
    try:
        comm = dump.read(comm_phys, 16)
    except PakunodaError:
        return False
    return reads_swapper_comm(comm)


def _proc_net_tier_missing(
    symbols: Mapping[str, int],
    kernel_version: str | None,
) -> frozenset[str]:
    """The `check_afinfo` seq_ops the merged table lacks on a >= 4.18 kernel.

    The predicate `PROC_NET_TIER` runs behind: four membership tests, then the
    release. ">= 4.18" is read off `SYMBOL_RELEASE_RANGES` (the release that
    retired the four ``*_seq_afinfo`` is the one whose Volatility reads
    ``*_seq_ops``), so an unknown release runs nothing.
    """
    missing = CHECK_AFINFO_SEQ_OPS - symbols.keys()
    if not missing or not names_outside_release_window(SEQ_AFINFO_SYMBOLS, kernel_version):
        return frozenset()
    return missing


#: The page-table root a post-merge tier anchors its verified walker at.
_WALKER_ROOT = "swapper_pg_dir"


#: The link-frame anchors the /proc/net tier reads out of the merged table.
_PROC_NET_ANCHOR_NAMES: tuple[str, ...] = ("init_net", "modules", _WALKER_ROOT)


def _merge_text_bound(
    result: PipelineResult,
    symbols: dict[str, int],
    bound: str,
    provenance: str,
    metadata_key: str,
    recover: Callable[[], tuple[int | None, str]],
) -> None:
    """Gap-fill the text *bound* (`_text`, `_etext`) with what *recover* returns.

    A no-op unless `text_bound_gap`, so a kallsyms-complete table costs a set
    lookup. Otherwise records ``{"provenance", "symbols", "refusal"?}`` under
    *metadata_key* before *recover* runs; *recover* answers ``(link-frame
    value | None, refusal)``.
    """
    if not text_bound_gap(symbols.keys(), bound):
        return
    record: dict[str, Any] = {"provenance": provenance, "symbols": []}
    result.metadata[metadata_key] = record
    value, refusal = recover()
    if value is None:
        record["refusal"] = refusal
        return
    record["symbols"] = sorted(_adopt_gap_symbols(symbols, {bound: value}, provenance))


def _walker_root(symbols: Mapping[str, int]) -> int | None:
    """The merged table's link-frame ``swapper_pg_dir``, or None.

    Read from the merged table after the synthesis, as a walker anchor only;
    the timekeeping tier publishes nothing derived from its value.
    """
    return symbols.get(_WALKER_ROOT)


def _proc_net_anchors(symbols: Mapping[str, int]) -> ProcNetAnchors | None:
    """``init_net`` (required), ``modules`` and the walker root from the table."""
    # Read through the name tuple, not by literal key: both names are
    # completion targets, and this post-merge read is the reviewed one in
    # `REVIEWED_VARIABLE_KEY_READS`, which `--audit-leaks` holds it to.
    init_net, modules, root = (symbols.get(name) for name in _PROC_NET_ANCHOR_NAMES)
    if init_net is None:
        return None
    return ProcNetAnchors(init_net=init_net, modules=modules, swapper_pg_dir=root)


def _module_resident_classes(
    metadata: Mapping[str, Any],
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
) -> dict[str, AddressClass]:
    """`AddressClass.MODULE` for every capture-specific name still at its address.

    Both producers of module-resident addresses (the synthesis' /proc/net step
    and the post-merge /proc/net tier) record them under
    `CAPTURE_SPECIFIC_PROVENANCE_KEY` with the runtime VA they read. A name is
    classed only while the table still holds that VA de-shifted by
    *kaslr_shift*; a name another tier answered keeps the default class.
    """
    provenance = metadata.get(CAPTURE_SPECIFIC_PROVENANCE_KEY) or {}
    classes: dict[str, AddressClass] = {}
    for name, entry in provenance.items():
        runtime_va = _provenance_runtime_va(entry)
        held = symbols.get(name)
        if runtime_va is None or held is None:
            continue
        published = arch.mask_pointer(arch.deshift_va(runtime_va, kaslr_shift))
        if arch.mask_pointer(held) == published:
            classes[name] = AddressClass.MODULE
    return classes


def _provenance_runtime_va(entry: object) -> int | None:
    """The ``runtime_va`` hex string of one provenance entry, or None if unreadable."""
    value = entry.get("runtime_va") if isinstance(entry, Mapping) else None
    if not isinstance(value, str):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def _forget_omitted_capture_specific(
    result: PipelineResult,
    kept: Container[str],
) -> None:
    """Drop every capture-specific record of a name the layout check omitted.

    Module-resident /proc/net objects are recorded (provenance, the warning,
    `PROC_NET_OBJECTS_KEY`) when they are adopted, before
    `post_merge._check_and_omit_layout_anomalies` judges them. The check classes
    them `AddressClass.MODULE`, but a genuine conviction must not leave a record
    describing an address the profile lacks. The /proc/net tier's own
    ``symbols`` list is pruned the same way, vmlinux ``*_seq_ops`` included.
    """
    record = result.metadata.get(PROC_NET_OBJECTS_KEY)
    provenance: dict[str, Any] = result.metadata.get(CAPTURE_SPECIFIC_PROVENANCE_KEY) or {}
    surviving = {n: p for n, p in provenance.items() if n in kept}
    if len(surviving) != len(provenance):
        proc_net_adopted = () if record is None else record.get("symbols", ())
        _rewrite_capture_specific_warning(
            result.warnings,
            provenance,
            proc_net_adopted,
            surviving,
        )
        if surviving:
            result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY] = surviving
        else:
            del result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]
    if record is not None:
        record["symbols"] = [n for n in record.get("symbols", ()) if n in kept]


def _rewrite_capture_specific_warning(
    warnings: list[str],
    provenance: Mapping[str, object],
    proc_net_adopted: Collection[str],
    surviving: Mapping[str, object],
) -> None:
    """Replace every capture-specific warning with one naming *surviving* only.

    The warnings to replace are regenerated, not recognised by their text:
    each adopting tier emitted `capture_specific_warning` over its own share
    of *provenance* -- the /proc/net tier over the names it adopted
    (*proc_net_adopted*), the synthesis over the rest -- so formatting those
    shares again through the same constant yields exactly the strings it
    appended. The union is included for a run whose tiers' shares coincide.
    """
    proc_net = {n: p for n, p in provenance.items() if n in proc_net_adopted}
    synthesis = {n: p for n, p in provenance.items() if n not in proc_net}
    emitted = {capture_specific_warning(share) for share in (provenance, proc_net, synthesis)}
    warnings[:] = [w for w in warnings if w not in emitted]
    warning = capture_specific_warning(surviving)
    if warning is not None:
        warnings.append(warning)


def _proc_net_targets(symbols: Container[str], *, forced: bool) -> frozenset[str]:
    """The /proc/net names to recover: those missing, or every one when *forced*."""
    return missing_names(PROC_NET_OPTIONAL, None if forced else symbols)


def _page_cache_map_wanted(
    result: PipelineResult,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
) -> bool:
    """Whether the page-cache ``System.map`` sweep should run at all.

    It runs while a required symbol is still unsatisfied, or when
    ``--force-recovery page-cache-map`` asks for it.
    """
    from pakunoda.core.constants import unsatisfied_required_symbols

    missing = unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    return bool(missing) or config.forces("page-cache-map")


def _absorb_page_cache_map(
    result: PipelineResult,
    symbols: dict[str, int],
    facts: SystemMapFacts,
) -> None:
    """Record an accepted page-cache ``System.map`` and gap-fill *symbols*.

    Recorded even when nothing is adopted: a map that was accepted but
    contributed nothing is a different state from a refused one.
    """
    result.system_map = facts
    result.forced_recovery.record("page-cache-map", facts.symbols, present=symbols)
    adopted = _adopt_gap_symbols(symbols, facts.symbols, SYSTEM_MAP_PROVENANCE)
    result.metadata[SYSTEM_MAP_ADOPTED_KEY] = {
        "provenance": SYSTEM_MAP_PROVENANCE,
        "symbols": sorted(adopted),
    }


def _residue_missing(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
) -> list[str]:
    """The unsatisfied required symbols ``System.map`` residue could supply."""
    from pakunoda.core.constants import unsatisfied_required_symbols

    return residue_can_supply(
        unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    )


def _residue_inputs(
    result: PipelineResult,
    config: PakunodaConfig,
    kallsyms_results: Sequence[ScanResult],
) -> tuple[dict[str, Any], list[str], dict[str, int] | None]:
    """The kallsyms type letters, the window tier's names, and the offer sink.

    The window-based tier's adoptions are kept out of the oracle -- they
    read the same kind of residue and must not vouch for it. The offer sink
    is a dict only under ``--force-recovery residue``.
    """
    types = kallsyms_results[0].metadata.get("symbol_types") if kallsyms_results else None
    window_tier = result.metadata.get(SYSTEM_MAP_ADOPTED_KEY, {}).get("symbols", [])
    offered: dict[str, int] | None = {} if config.forces("residue") else None
    return (types if isinstance(types, dict) else {}), window_tier, offered


def _record_residue(
    result: PipelineResult,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
    record: dict[str, Any],
    missing: list[str],
    offered: dict[str, int] | None,
) -> None:
    """Publish the residue tier's record and its forced-recovery offers."""
    record["missing_before"] = missing
    if offered is not None:
        adopted = set(record["symbols"])
        result.forced_recovery.record(
            "residue",
            offered,
            present={name for name in offered if name in symbols and name not in adopted},
        )
    record["forced_by_verify"] = not missing and config.verify_data_symbol_recovery
    result.metadata[SYSTEM_MAP_RESIDUE_KEY] = record


def _report_and_omit_anomalies(
    result: PipelineResult,
    symbols: dict[str, int],
    anomalies: Sequence[SymbolAnomaly],
    already_reported: frozenset[str],
) -> dict[str, int]:
    """Warn about *anomalies* not yet reported, drop the convicted, return the kept.

    Drop warnings are never suppressed: a symbol being *removed* is new
    information that whoever reported the anomaly did not have.
    """
    for warning in format_anomaly_warnings(
        tuple(a for a in anomalies if a.symbol not in already_reported)
    ):
        result.warnings.append(warning)
        pipeline_logger.warning("%s", warning)
    kept, dropped = omit_anomalous_symbols(symbols, anomalies)
    for warning in format_drop_warnings(dropped):
        result.warnings.append(warning)
        pipeline_logger.warning("%s", warning)
    _forget_omitted_capture_specific(result, kept)
    return kept


def _check_and_omit_layout_anomalies(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    *,
    classes: Mapping[str, AddressClass],
    already_reported: frozenset[str] = frozenset(),
    percpu_span: int | None = None,
    kaslr_shift: int = 0,
) -> dict[str, int]:
    """Judge every symbol against its own class's layout; drop the convicted.

    An address in the linear map means a recovery returned a heap object
    instead of a static symbol; per-symbol classes (per-CPU offsets, module
    addresses) keep that question specific. Run after every recovery, so
    "still violating" means "nothing replaced it". Anomalies with no class are
    reported and kept: "one of two sources is wrong" does not say which.

    *already_reported* names symbols an earlier `apply_report` already warned
    about; drop warnings are never suppressed. *percpu_span* is the BTF
    `.data..percpu` DATASEC width, bounding PERCPU_OFFSET where
    `__per_cpu_start` / `__per_cpu_end` are absent (``CONFIG_KALLSYMS_ALL=n``).
    *kaslr_shift* is the slide *symbols* were de-shifted by; module-resident
    names are judged in the running frame, so a table holding them needs it.
    """
    anomalies = find_layout_anomalies(
        symbols,
        arch,
        classes={
            **classes,
            **_module_resident_classes(result.metadata, arch, symbols, kaslr_shift),
        },
        physical_ranges=tuple(dump.format.physical_ranges()),
        kernel_version=result.kernel_version or None,
        percpu_span=percpu_span,
        va_bits=inferred_va_bits(result.metadata),
        kaslr_shift=kaslr_shift,
        published_module_window=_published_module_window(result.vmcoreinfo),
    )
    return _report_and_omit_anomalies(result, symbols, anomalies, already_reported)
