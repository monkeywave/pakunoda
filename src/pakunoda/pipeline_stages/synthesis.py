"""Synthesis: the recovery demand gate, the init_task anchor and the data-symbol absorb.

The predicates deciding whether the init_task anchor and the
pointer-following synthesis run at all (`_symbols_absent_entirely`,
`_symbols_needing_recovery`, `_synthesizable_here`), the verification
hold-back (`_blind_to_completion_targets`), the ``--force-recovery`` ledger
recorders, and the bookkeeping on either side of the two synthesis calls --
the anchor record, the pre-merge oracle published by reference before the
synthesis runs, and the absorb of what it returned. Both synthesis calls
(`synthesize_init_task_va`, `synthesize_data_symbols`) are made by
`synthesis_stage`, where the tests patch them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.constants import names_outside_release_window
from pakunoda.core.symbol_invariants import find_base_disagreements, isf_symbol_addresses
from pakunoda.forced_recovery import FORCED_RECOVERY_CROSSCHECK_KEY, disagreement_warnings
from pakunoda.pipeline_stages.keys import (
    COMPLETION_BLINDED_NAMES_KEY,
    FORCED_HARDWARE_CARVE_EMPTY,
    FORCED_HARDWARE_TABLE_UNNAMED,
    INIT_TASK_ANCHOR_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    POINTER_FOLLOWING_PROVENANCE,
    PRE_MERGE_TIER_SUPPLIED_KEY,
    SYMBOL_REFUSALS_KEY,
    SYNTHESIZED_SYMBOLS_KEY,
)
from pakunoda.pipeline_stages.state import Demand
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _reject_tier,
    _tier_supplied_names,
)
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.symbol_synthesis import config_gate
from pakunoda.symbol_synthesis.symbol_sets import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    SYNTHESIZABLE_SYMBOLS,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Container, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.pipeline_stages.result import PipelineResult


def _hardware_anchor_text_base(result: PipelineResult, kaslr_shift: int) -> int | None:
    """The carved kernel-text base in the de-shifted symbol frame, or None.

    `AnchorResult.text_base` is a *runtime* VA (it carries the KASLR slide);
    symbols downstream are de-shifted, and a consumer cannot tell the frames
    apart, so the conversion happens here where *kaslr_shift* is in scope. None
    when nothing was carved or text was located only physically (aarch64).
    """
    anchor = result.hardware_anchor
    if anchor is None or anchor.text_base is None:
        return None
    return anchor.text_base - kaslr_shift


def _synthesizable_here(
    arch: ArchDefinition | None,
    *,
    kernel_version: str | None = None,
    include_optional: bool = False,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """`SYNTHESIZABLE_SYMBOLS`, minus the names this kernel cannot have.

    *arch* drops `ArchDefinition.inapplicable_required_symbols` (ARM64 has no
    ``idt_table``), *kernel_version* names outside `SYMBOL_RELEASE_RANGES`, and
    *btf_table* names whose BTF witness is absent (`config_gate`). Each None
    excludes nothing, the safe direction. *include_optional* adds
    `OPTIONAL_SYNTHESIZABLE_SYMBOLS`, unnarrowed: what the synthesis can
    produce rather than what holds the demand gate open.
    """
    applicable = SYNTHESIZABLE_SYMBOLS - config_gate.config_inapplicable_symbols(btf_table)
    if arch is not None:
        applicable = applicable - arch.inapplicable_required_symbols
    applicable = applicable - names_outside_release_window(applicable, kernel_version)
    return applicable | OPTIONAL_SYNTHESIZABLE_SYMBOLS if include_optional else applicable


def _completion_alias_sources(
    targets: Collection[str],
    arch: ArchDefinition | None,
) -> frozenset[str]:
    """Alias source names that restate one of *targets* under another spelling.

    On x86_64 ``init_top_pgt``/``init_level4_pgt`` carry ``swapper_pg_dir``'s
    address, so hiding a target alone leaves its value one lookup away. Shared
    with the verification harness's oracle-read tripwire, so what the pipeline
    withholds and what the harness watches cannot drift apart.
    """
    if arch is None:
        return frozenset()
    return frozenset(
        source
        for target, sources in arch.required_symbol_aliases.items()
        if target in targets
        for source in sources
    )


def _completion_blinded_names(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
) -> frozenset[str]:
    """The names present in *symbols* that a verification run hides.

    Every synthesizable name -- the optional `*_seq_ops` included, which the
    synthesis also derives -- plus every alias source that restates one. Only
    names actually present are returned, so the stamped record says what was
    withheld rather than what could have been.
    """
    targets = _synthesizable_here(arch, include_optional=True)
    return (targets | _completion_alias_sources(targets, arch)) & symbols.keys()


def _blind_to_completion_targets(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
) -> tuple[dict[str, int], frozenset[str]]:
    """*symbols* without the completion targets, and the names withheld.

    `synthesize_data_symbols` reads its *symbols* argument as corroboration
    (`_published_derivation`), so under ``verify_data_symbol_recovery`` the
    oracle would vote on the answer it later scores. Only the argument is
    blinded; the shared table, demand gate, alias pass and merge see every name.
    """
    hidden = _completion_blinded_names(symbols, arch)
    view = {name: va for name, va in symbols.items() if name not in hidden}
    return view, hidden


def _symbols_needing_recovery(
    symbols: Mapping[str, int],
    aliased: Mapping[str, str],
    *,
    arch: ArchDefinition | None = None,
    kernel_version: str | None = None,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """Which `SYNTHESIZABLE_SYMBOLS` still want an independent derivation.

    Aliased names stay in: an alias restates a value kallsyms already holds,
    and keeping it preserves the independent derivation (``init_task.active_mm
    -> init_mm.pgd``) and its cross-check, while the merge still lets the
    existing value win. Scoped by `_synthesizable_here`.
    """
    applicable = _synthesizable_here(arch, kernel_version=kernel_version, btf_table=btf_table)
    return applicable - (symbols.keys() - aliased.keys())


def _symbols_absent_entirely(
    symbols: Mapping[str, int],
    *,
    arch: ArchDefinition | None = None,
    kernel_version: str | None = None,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """Which `SYNTHESIZABLE_SYMBOLS` the run holds no value for, under any name.

    The *demand* half of the recovery gate. Unlike `_symbols_needing_recovery`
    an aliased name counts as had (`_apply_symbol_aliases` already put it in
    *symbols*); counting it would hold the gate open on every x86_64 dump, where
    ``swapper_pg_dir`` is a preprocessor alias. Scoped by `_synthesizable_here`.
    """
    applicable = _synthesizable_here(arch, kernel_version=kernel_version, btf_table=btf_table)
    return applicable - symbols.keys()


def _data_symbol_demand(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kernel_version: str | None,
    witness: BTFTypeTable | None,
) -> Demand:
    """What the data-symbol recovery is asked for, read off the table the earlier tiers left.

    Read before the init_task synthesis may write `init_task` into *symbols*.
    `symbol_table_present` (empty on a `CONFIG_KALLSYMS=n` kernel) lets the
    fingerprints abstain with `FINGERPRINTS_NO_SYMBOLS_WARNING` instead of miss.
    """
    init_task_known = "init_task" in symbols
    running_release = kernel_version or None
    return Demand(
        running_release=running_release,
        init_task_known=init_task_known,
        absent=_symbols_absent_entirely(
            symbols,
            arch=arch,
            kernel_version=running_release,
            btf_table=witness,
        ),
        symbol_table_present=bool(symbols),
    )


def _forces_synthesis(config: PakunodaConfig) -> bool:
    """Whether the init_task anchor and the synthesis run regardless of demand.

    ``hardware`` counts: its ``idt_descr`` route lives inside the synthesis.
    """
    return config.lifts_demand_gate("synthesis") or config.forces("hardware")


def _record_forced_anchor(
    result: PipelineResult,
    anchor: InitTaskResult | None,
    symbols: Container[str],
) -> None:
    """The init_task anchor is the synthesis tier's first answer."""
    if anchor is None:
        result.forced_recovery.record(
            "synthesis",
            {},
            {"init_task": "anchor synthesis failed"},
            present=symbols,
        )
    else:
        result.forced_recovery.record("synthesis", {"init_task": anchor.va}, present=symbols)


def _seeks_hardware_tables(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    config: PakunodaConfig,
) -> bool:
    """Whether the synthesis should look for the `HARDWARE_ANCHOR_SYMBOLS` tables.

    True when one is still unsatisfied, or when the ``hardware`` demand gate is
    lifted (by ``verify_data_symbol_recovery`` or ``--force-recovery``). Gates
    both the ``idt_descr`` window scan and the deferred page carve.
    """
    if config.lifts_demand_gate("hardware"):
        return True
    return bool(HARDWARE_ANCHOR_SYMBOLS & _unsatisfied_required(result, arch, symbols))


def _unsatisfied_required(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
) -> frozenset[str]:
    """`unsatisfied_required_symbols` for this run's architecture and release.

    Shared by the two hardware-table gates (`_seeks_hardware_tables` and
    `table_carves._maybe_carve_hardware_anchor`), so "a CPU-mandated table is
    still missing" means the same thing at both.
    """
    from pakunoda.core.constants import unsatisfied_required_symbols

    return frozenset(
        unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    )


def _record_forced_hardware_carve(result: PipelineResult, symbols: Container[str]) -> None:
    """The ``hardware`` tier's entry where no synthesis follows the forced carve.

    The synthesis is what turns the carved page into ``idt_table`` and records
    it (`_record_forced_synthesis`); without one -- the no-BTF leg, or a BTF run
    whose init_task anchor failed -- the ledger would report the carve as never
    run. No-op unless ``hardware`` was forced.
    """
    if not result.forced_recovery.wants("hardware"):
        return
    anchor = result.hardware_anchor
    if anchor is None:
        _reject_tier(result, "hardware", FORCED_HARDWARE_CARVE_EMPTY)
        return
    unnamed = (
        {} if anchor.table_symbol is None else {anchor.table_symbol: FORCED_HARDWARE_TABLE_UNNAMED}
    )
    result.forced_recovery.record("hardware", {}, unnamed, present=symbols)


def _record_forced_synthesis(
    result: PipelineResult,
    data_syms: Mapping[str, int],
    refusals: Mapping[str, str],
    symbols: Container[str],
) -> None:
    """Split the synthesis' answers between the ``synthesis`` and ``hardware`` tiers.

    No-op unless one of the two was forced: the split copies both tables.
    """
    ledger = result.forced_recovery
    if not (ledger.wants("synthesis") or ledger.wants("hardware")):
        return

    def part(table: Mapping[str, Any], hardware: bool) -> dict[str, Any]:
        return {n: v for n, v in table.items() if (n in HARDWARE_ANCHOR_SYMBOLS) == hardware}

    for tier, hardware in (("synthesis", False), ("hardware", True)):
        result.forced_recovery.record(
            tier,
            part(data_syms, hardware),
            part(refusals, hardware),
            present=symbols,
        )


def _record_forced_ksymtab(
    result: PipelineResult,
    symbols: Mapping[str, int],
    exports: Mapping[str, int],
    percpu: Mapping[str, int],
) -> None:
    """The carve's exports, plus the per-CPU names it is about to supply.

    Per-CPU offsets are compared with nothing: a table's per-CPU value can sit
    in another frame (`_percpu_oracle`), so only the gaps they fill are listed.
    No-op unless ``ksymtab`` was forced, before the merged copy is built.
    """
    if not result.forced_recovery.wants("ksymtab"):
        return
    gaps = {name: value for name, value in percpu.items() if name not in symbols}
    result.forced_recovery.record("ksymtab", {**exports, **gaps}, present=symbols)


def _report_forced_recovery(result: PipelineResult) -> None:
    """Compare every forced tier with the emitted ISF and publish the cross-check."""
    if not result.forced_recovery.active:
        return
    isf_symbols = (result.isf_json or {}).get("symbols", {})
    report = result.forced_recovery.report(isf_symbol_addresses(isf_symbols))
    result.metadata[FORCED_RECOVERY_CROSSCHECK_KEY] = report
    for warning in disagreement_warnings(report):
        result.warnings.append(warning)
        pipeline_logger.warning("%s", warning)


def absorb_init_task_anchor(
    result: PipelineResult,
    symbols: dict[str, int],
    init_task_result: InitTaskResult | None,
    *,
    init_task_known: bool,
) -> None:
    """Record the init_task anchor, then adopt it where kallsyms names none."""
    if init_task_result is not None:
        _record_init_task_anchor(result, init_task_result)
    _record_forced_anchor(result, init_task_result, symbols)
    if init_task_known:
        pass  # kallsyms wins; the anchor is for the recoveries only
    elif init_task_result is not None:
        symbols["init_task"] = init_task_result.va
        pipeline_logger.info(
            "Synthesized init_task VA: %#x (CONFIG_KALLSYMS_ALL=n workaround)",
            init_task_result.va,
        )
    else:
        result.warnings.append(
            "init_task absent from kallsyms and VA synthesis "
            "failed. Vol3 will lack process listing."
        )


def _record_init_task_anchor(result: PipelineResult, init_task_result: InitTaskResult) -> None:
    """The anchor's own answer, recorded before kallsyms wins.

    On a dump whose kallsyms names init_task the synthesized value is otherwise
    discarded uncompared, yet every memory-content recovery is positioned by it.
    """
    result.metadata[INIT_TASK_ANCHOR_KEY] = {
        "va": init_task_result.va,
        "phys": init_task_result.phys,
        "va_to_pa_delta": init_task_result.va_to_pa_delta,
    }


@dataclass(frozen=True)
class SynthesisDemand:
    """What the data-symbol synthesis is asked for, computed once per run.

    *needed* is release-scoped: it opens the synthesis, filters operator
    warnings and is handed to `synthesize_data_symbols`, so a name the running
    release never asks for (`*_seq_afinfo` on >= 4.18) does neither.
    *needed_any_release* is release-blind and draws the pre-merge oracle, which
    records what kallsyms *had*; dropping a name there would read as "no
    oracle". *applicable_here* is `_synthesizable_here` for this architecture
    and BTF witness, the set both are drawn from.
    """

    needed: frozenset[str]
    needed_any_release: frozenset[str]
    applicable_here: frozenset[str]


def synthesis_demand(
    symbols: Mapping[str, int],
    aliased: Mapping[str, str],
    arch: ArchDefinition | None,
    *,
    kernel_version: str | None,
    btf_table: BTFTypeTable | None,
) -> SynthesisDemand:
    """The run's `SynthesisDemand`, from the merged table and its aliases."""
    needed_any_release = _symbols_needing_recovery(
        symbols,
        aliased,
        arch=arch,
        btf_table=btf_table,
    )
    needed = _symbols_needing_recovery(
        symbols,
        aliased,
        arch=arch,
        kernel_version=kernel_version,
        btf_table=btf_table,
    )
    return SynthesisDemand(
        needed=needed,
        needed_any_release=needed_any_release,
        applicable_here=_synthesizable_here(arch, btf_table=btf_table),
    )


def publish_pre_merge_oracle(
    result: PipelineResult,
    symbols: Mapping[str, int],
    demand: SynthesisDemand,
) -> dict[str, str]:
    """Publish the pre-merge oracle and the refusal sink; return the sink.

    The sink holds every refusal, unfiltered by `needed`: the warnings stay
    quiet about symbols the caller already has, and this diagnostic record must
    cover exactly those. Both are published by reference *before* the
    synthesis runs, so a synthesis that raises still leaves what it recorded
    and still reads as attempted rather than "never looked".
    """
    supplied = _tier_supplied_names(result)
    kallsyms_pre_merge = _kallsyms_pre_merge(
        symbols, demand.applicable_here, demand.needed_any_release, supplied
    )
    symbol_refusals: dict[str, str] = {}
    result.metadata[SYMBOL_REFUSALS_KEY] = symbol_refusals
    result.metadata[KALLSYMS_PRE_MERGE_KEY] = kallsyms_pre_merge
    # The names the oracle excludes because a lower tier supplied them; see
    # `PRE_MERGE_TIER_SUPPLIED_KEY`.
    result.metadata[PRE_MERGE_TIER_SUPPLIED_KEY] = sorted(
        (demand.applicable_here - demand.needed_any_release) & supplied
    )
    return symbol_refusals


def _kallsyms_pre_merge(
    symbols: Mapping[str, int],
    applicable_here: frozenset[str],
    needed_any_release: frozenset[str],
    supplied: frozenset[str],
) -> dict[str, int]:
    """What kallsyms held of the completion targets, before any merge.

    Addresses, so a comparison need not trust the merge under test. Aliased
    names are excluded by construction; *supplied* excludes what the tiers
    ahead of this stamp (vmcoreinfo, the ``__ksymtab`` carve) gap-filled.
    Optional targets join whenever kallsyms carries them.
    """
    oracle_names = (applicable_here - needed_any_release) | (
        OPTIONAL_SYNTHESIZABLE_SYMBOLS & symbols.keys()
    )
    # Unguarded on purpose: `applicable_here - needed_any_release` is a subset of
    # `symbols` by construction, so a drift between the two `_synthesizable_here`
    # calls raises here. A guard such as `_kallsyms_only`'s would silently drop
    # the name, which reads downstream as "kallsyms did not have it".
    return {name: symbols[name] for name in oracle_names - supplied}


def synthesis_symbol_view(
    result: PipelineResult,
    symbols: dict[str, int],
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    symbol_table_present: bool,
) -> Mapping[str, int] | None:
    """The recoveries' view of the table.

    Production passes it whole; a verification run withholds every target so
    the oracle cannot vote on its own score -- see
    `_blind_to_completion_targets`. None when no tier supplied a table.
    """
    synthesis_symbols: Mapping[str, int] | None = symbols if symbol_table_present else None
    if synthesis_symbols is not None and config.verify_data_symbol_recovery:
        synthesis_symbols, hidden = _blind_to_completion_targets(symbols, arch)
        result.metadata[COMPLETION_BLINDED_NAMES_KEY] = sorted(hidden)
    return synthesis_symbols


def absorb_data_symbols(
    result: PipelineResult,
    symbols: dict[str, int],
    data_syms: dict[str, int],
    symbol_refusals: Mapping[str, str],
    synthesis_warnings: list[str],
) -> None:
    """Record, cross-check and gap-fill what `synthesize_data_symbols` returned."""
    _record_forced_synthesis(result, data_syms, symbol_refusals, symbols)
    result.warnings.extend(synthesis_warnings)
    result.metadata[SYNTHESIZED_SYMBOLS_KEY] = dict(data_syms)
    _warn_base_disagreements(result, symbols, data_syms)
    _adopt_synthesized_symbols(symbols, data_syms)


def _warn_base_disagreements(
    result: PipelineResult, symbols: dict[str, int], data_syms: dict[str, int]
) -> None:
    """Warn on every name kallsyms and the synthesis place at different bases.

    The halves are based independently (kallsyms' `relative_base`, a runtime VA
    less the KASLR shift) and kallsyms wins the merge, so a disagreement would
    otherwise pass silently. Behind the demand gates a dump missing nothing
    never reaches this; `config.verify_data_symbol_recovery` runs it regardless.
    """
    for anomaly in find_base_disagreements(symbols, data_syms):
        result.warnings.append(f"Symbol base disagreement: {anomaly}")
        pipeline_logger.warning("Symbol base disagreement: %s", anomaly)


def _adopt_synthesized_symbols(symbols: dict[str, int], data_syms: Mapping[str, int]) -> None:
    """Gap-fill the synthesis' answers into the table, logging each adoption.

    Same tier discipline as every other gap-filling merge; see
    `research._adopt_research_symbols`.
    """
    for name in _adopt_gap_symbols(symbols, data_syms, POINTER_FOLLOWING_PROVENANCE):
        pipeline_logger.info(
            "Synthesized %s via pointer-following: %#x",
            name,
            symbols[name],
        )
