"""The spec-driven post-merge object tiers: /proc/net, timekeeping and static objects.

Each tier gap-fills the merged table only when the synthesis did not already
decide its names, and records ``{"provenance", ["missing_before"], "symbols",
"refusals", ...}`` under its metadata key when it ran. `run_post_merge_tier`
is the one sequence they share; a `TierSpec` holds what differs.

The recover adapters call `recover_proc_net_symbols` and its siblings by this
module's global names, so tests patch them here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.pipeline_stages.keys import (
    PROC_NET_NO_ANCHOR,
    PROC_NET_NO_INIT_NET,
    PROC_NET_OBJECTS_KEY,
    PROC_NET_PROVENANCE,
    STATIC_OBJECTS_KEY,
    STATIC_OBJECTS_NO_ANCHOR,
    STATIC_OBJECTS_PROVENANCE,
    SYNTHESIZED_SYMBOLS_KEY,
    TIMEKEEPING_NO_ANCHOR,
    TIMEKEEPING_OBJECTS_KEY,
    TIMEKEEPING_PROVENANCE,
)
from pakunoda.pipeline_stages.post_merge import (
    _proc_net_anchors,
    _proc_net_targets,
    _proc_net_tier_missing,
    _walker_root,
)
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_tier_recovery,
    _run_timed_tier,
    _translation_facts,
)
from pakunoda.symbol_synthesis.config_gate import static_objects_missing
from pakunoda.symbol_synthesis.proc_net import recover_proc_net_symbols, report_capture_specific
from pakunoda.symbol_synthesis.static_objects import recover_static_objects
from pakunoda.symbol_synthesis.symbol_sets import TIMEKEEPING_SYMBOLS
from pakunoda.symbol_synthesis.timekeeping import (
    recover_timekeeping_symbols,
    timekeeping_group_missing,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.init_task import InitTaskResult
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.symbol_synthesis.families import OptionalSet
    from pakunoda.symbol_synthesis.post_merge import PostMergeContext


def forces_nothing(_tier: str) -> bool:
    """The `TierInputs.forces` of a run without ``--force-recovery``."""
    return False


@dataclass(frozen=True)
class TierInputs:
    """What every post-merge tier reads: the run, the merged table and its anchors.

    *symbols* is the merged table, gap-filled in place. *anchor* and *context*
    are the run's memoised init_task anchor and `PostMergeContext` (None when
    none can be found); *forces* says whether ``--force-recovery`` named a tier.
    """

    result: PipelineResult
    dump: MemoryDump
    arch: ArchDefinition
    symbols: dict[str, int]
    btf_table: BTFTypeTable | None
    kaslr_shift: int
    anchor: Callable[[], InitTaskResult | None]
    context: Callable[[], PostMergeContext | None]
    forces: Callable[[str], bool] = forces_nothing


@dataclass(frozen=True)
class TierAnswer:
    """One tier's recovery: link-frame symbols, per-name refusals and optional extras.

    *routes*, when not None, is recorded for the adopted names only;
    *capture_specific* is what `report_capture_specific` warns about.
    """

    symbols: Mapping[str, int]
    refusals: Mapping[str, str]
    routes: Mapping[str, str] | None = None
    capture_specific: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class TierSpec:
    """What distinguishes one post-merge tier; `run_post_merge_tier` does the rest.

    *optional_set* is the `families.OptionalSet` whose names the tier seeks.
    *missing* names what the table lacks (empty closes the demand gate unless
    forced); *recover* returns a `TierAnswer`, or why the tier could not start.
    *force_flag* is the ``--force-recovery`` tier that lifts both the demand
    gate and the synthesis-already-ran skip.
    """

    optional_set: OptionalSet
    metadata_key: str
    timing_key: str
    ledger_tier: str
    provenance: str
    failure: str
    missing: Callable[[TierInputs], frozenset[str]]
    recover: Callable[[TierInputs, frozenset[str]], TierAnswer | str]
    real_btf_only: bool = False
    record_missing_before: bool = False
    ledger_refuses_start_failure: bool = False
    force_flag: str | None = None
    after_adopt: Callable[[TierInputs, TierAnswer, list[str]], None] | None = None


def _btf(inputs: TierInputs) -> BTFTypeTable:
    """The tier's BTF table; the BTF gate has already ruled out None."""
    return cast("BTFTypeTable", inputs.btf_table)


def _proc_net_missing(inputs: TierInputs) -> frozenset[str]:
    return _proc_net_tier_missing(inputs.symbols, inputs.result.kernel_version or None)


def _recover_proc_net(inputs: TierInputs, _missing: frozenset[str]) -> TierAnswer | str:
    """Walk /proc/net under init_net for the wanted seq_ops (every one when forced)."""
    anchors = _proc_net_anchors(inputs.symbols)
    if anchors is None:
        return PROC_NET_NO_INIT_NET
    anchor = inputs.anchor()
    if anchor is None:
        return PROC_NET_NO_ANCHOR
    recovery = recover_proc_net_symbols(
        inputs.dump,
        inputs.arch,
        anchor,
        inputs.kaslr_shift,
        _btf(inputs),
        inputs.symbols,
        anchors,
        wanted=_proc_net_targets(inputs.symbols, forced=inputs.forces("proc-net")),
        facts=_translation_facts(inputs.result),
    )
    return TierAnswer(
        recovery.symbols, recovery.refusals, capture_specific=recovery.capture_specific
    )


def _report_adopted_capture_specific(
    inputs: TierInputs, answer: TierAnswer, adopted: list[str]
) -> None:
    """Warn on the module-resident /proc/net answers that were adopted."""
    report_capture_specific(
        {n: p for n, p in answer.capture_specific.items() if n in adopted},
        inputs.result.warnings,
        inputs.result.metadata,
    )


def _timekeeping_missing(inputs: TierInputs) -> frozenset[str]:
    if not timekeeping_group_missing(inputs.symbols.keys()):
        return frozenset()
    return TIMEKEEPING_SYMBOLS


def _recover_timekeeping(inputs: TierInputs, _missing: frozenset[str]) -> TierAnswer | str:
    """Read the core timekeeper through the run's init_task anchor."""
    anchor = inputs.anchor()
    if anchor is None:
        return TIMEKEEPING_NO_ANCHOR
    recovery = recover_timekeeping_symbols(
        inputs.dump,
        inputs.arch,
        anchor,
        inputs.kaslr_shift,
        _btf(inputs),
        inputs.symbols,
        swapper_pg_dir=_walker_root(inputs.symbols),
        facts=_translation_facts(inputs.result),
    )
    return TierAnswer(recovery.symbols, recovery.refusals)


def _static_objects_missing(inputs: TierInputs) -> frozenset[str]:
    return static_objects_missing(inputs.btf_table, inputs.symbols.keys())


def _recover_static_objects(inputs: TierInputs, missing: frozenset[str]) -> TierAnswer | str:
    """Read the missing static objects through the run's `PostMergeContext`."""
    context = inputs.context()
    if context is None:
        return STATIC_OBJECTS_NO_ANCHOR
    recovery = recover_static_objects(context, _btf(inputs), inputs.symbols, wanted=missing)
    return TierAnswer(recovery.symbols, recovery.refusals, routes=recovery.routes)


PROC_NET_TIER = TierSpec(
    optional_set="proc_net",
    metadata_key=PROC_NET_OBJECTS_KEY,
    timing_key="proc_net_objects",
    ledger_tier="proc-net",
    provenance=PROC_NET_PROVENANCE,
    failure="/proc/net object recovery failed",
    missing=_proc_net_missing,
    recover=_recover_proc_net,
    record_missing_before=True,
    ledger_refuses_start_failure=True,
    force_flag="proc-net",
    after_adopt=_report_adopted_capture_specific,
)


TIMEKEEPING_TIER = TierSpec(
    optional_set="timekeeping",
    metadata_key=TIMEKEEPING_OBJECTS_KEY,
    timing_key="timekeeping_objects",
    ledger_tier="synthesis",
    provenance=TIMEKEEPING_PROVENANCE,
    failure="timekeeper recovery failed",
    missing=_timekeeping_missing,
    recover=_recover_timekeeping,
)


STATIC_OBJECTS_TIER = TierSpec(
    optional_set="static_objects",
    metadata_key=STATIC_OBJECTS_KEY,
    timing_key="static_objects",
    ledger_tier="synthesis",
    provenance=STATIC_OBJECTS_PROVENANCE,
    failure="static-object recovery failed",
    missing=_static_objects_missing,
    recover=_recover_static_objects,
    real_btf_only=True,
    record_missing_before=True,
)

#: The post-merge object tiers, in run order. Adding a post-merge tier: write
#: a `missing` predicate and a `recover` adapter (calling the recovery by this
#: module's global name, so tests can patch it), define its `TierSpec` above,
#: append it here, and document its metadata key in `pakunoda.pipeline_stages.keys`.
POST_MERGE_TIERS: tuple[TierSpec, ...] = (PROC_NET_TIER, TIMEKEEPING_TIER, STATIC_OBJECTS_TIER)


def _btf_admits(spec: TierSpec, btf_table: BTFTypeTable | None) -> bool:
    """Whether *btf_table* can drive *spec*: any table, or real BTF when it asks."""
    if spec.real_btf_only:
        return isinstance(btf_table, BTFTypeTable)
    return btf_table is not None


def _tier_demand(spec: TierSpec, inputs: TierInputs) -> frozenset[str] | None:
    """The names *spec* lacks, or None when a gate keeps the tier from running.

    Gates, in order: BTF (real BTF only when *spec* asks), the synthesis having
    already decided the names, and an empty `missing`; forcing lifts the last two.
    """
    if not _btf_admits(spec, inputs.btf_table):
        return None
    forced = spec.force_flag is not None and inputs.forces(spec.force_flag)
    if SYNTHESIZED_SYMBOLS_KEY in inputs.result.metadata and not forced:
        return None
    missing = spec.missing(inputs)
    return missing if missing or forced else None


def _recover_and_adopt(
    spec: TierSpec, inputs: TierInputs, missing: frozenset[str], record: dict[str, Any]
) -> str | None:
    """Recover, ledger and gap-fill one tier, filling *record*; why it could not start, or None."""
    answer = spec.recover(inputs, missing)
    if isinstance(answer, str):
        if spec.ledger_refuses_start_failure:
            inputs.result.forced_recovery.refuse_tier(spec.ledger_tier, answer)
        return answer
    adopted = _adopt_tier_recovery(
        inputs.result,
        inputs.symbols,
        answer.symbols,
        answer.refusals,
        ledger_tier=spec.ledger_tier,
        provenance=spec.provenance,
        record=record,
    )
    if answer.routes is not None:
        record["routes"] = {n: answer.routes[n] for n in adopted if n in answer.routes}
    if spec.after_adopt is not None:
        spec.after_adopt(inputs, answer, adopted)
    return None


def run_post_merge_tier(spec: TierSpec, inputs: TierInputs) -> None:
    """Gap-fill *inputs.symbols* through one post-merge tier when its gates open.

    Publishes the tier's record under ``spec.metadata_key`` and its time under
    ``spec.timing_key``; a `PakunodaError` is rejected under ``spec.ledger_tier``.
    """
    missing = _tier_demand(spec, inputs)
    if missing is None:
        return
    record: dict[str, Any] = {"provenance": spec.provenance}
    if spec.record_missing_before:
        record["missing_before"] = sorted(missing)
    record["symbols"] = []
    _run_timed_tier(
        inputs.result,
        record,
        lambda: _recover_and_adopt(spec, inputs, missing, record),
        metadata_key=spec.metadata_key,
        timing_key=spec.timing_key,
        ledger_tier=spec.ledger_tier,
        failure=spec.failure,
    )
