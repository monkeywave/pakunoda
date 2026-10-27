"""Sequential pipeline orchestrator.

Ties all components together: scan -> parse -> generate.
NOT threaded (mmap is not thread-safe; scanning is CPU-bound).

Error handling follows abort/skip/degrade decision table:
- MemoryMapError: ABORT
- ArchDetectionError + no override: ABORT (checked first, before any I/O)
- UnusableDumpError (every page identical): ABORT (the capture holds nothing)
- BTF scan no candidates: ABORT (ISF without types is useless)
- BTF parse corrupted: SKIP candidate, try next
- Kallsyms not found: DEGRADE (types-only ISF + warning)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path

    from pakunoda.arch.evidence import ArchClaim, ArchVerdict

    # `_RunClock` satisfies this structurally. Named here so the helpers that
    # merely forward a clock to a scanner can be typed against the one method
    # a scanner may use, rather than against the clock's whole surface.
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.scan_result import BTFHint
    from pakunoda.core.type_store import TypeStore
    from pakunoda.pipeline_stages.btf import _ParsedBTF
    from pakunoda.recovery.kernel_tables import TracepointFacts
    from pakunoda.recovery.ksymtab import KsymtabFacts

from pakunoda.arch.base import (
    ArchDefinition,
    Endianness,
    banner_local_regions,
)
from pakunoda.arch.claims import (
    HintAccounting,
    claim_from_banner,
    claim_from_btf_orientation_windows,
    claim_from_dump_header,
    claim_from_kernel_config,
    claim_from_token_index_orientation_windows,
    claim_from_utsname,
)
from pakunoda.arch.evidence import needs_escalation, resolve_architecture
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
)
from pakunoda.core.deshift import (
    KALLSYMS_BASE_FRAME_KEY,
    KALLSYMS_CONTAINER_KEY,
    DeshiftReport,
    apply_report,
    base_frame_is_link,
    base_provenance,
    container_from_metadata,
    deshift_and_report,
    inferred_va_bits,
)
from pakunoda.core.layout_claims import RecoveredLayout
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult, btf_hint
from pakunoda.core.symbol_invariants import (
    AddressClass,
    find_layout_anomalies,
)
from pakunoda.core.vmcoreinfo import (
    VMCoreinfoFacts,
    note_declares_task_layout,
    running_kernel_note,
    select_vmcoreinfo,
)
from pakunoda.data_symbols import (
    PostMergeContext,
    post_merge_context,
    recover_etext_symbol,
    recover_proc_net_symbols,
    recover_static_objects,
    recover_text_symbol,
    recover_timekeeping_symbols,
    report_capture_specific,
    static_objects_missing,
    synthesize_data_symbols,
    timekeeping_group_missing,
)
from pakunoda.errors import (
    MemoryAccessError,
    PakunodaError,
    ScanTimeoutError,
)
from pakunoda.forced_recovery import (
    ForcedRecoveryLedger,
)
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.generators.isf_validator import (
    ValidationResult,
    Verdict,
    document_plugin_readiness,
    isf_pointer_size,
    validate_isf,
)
from pakunoda.generators.vmcoreinfo_types import (
    build_layout_type_store,
    build_vmcoreinfo_type_store,
)
from pakunoda.init_task import (
    InitTaskResult,
    _known_comm_offset,
    btf_member_offset,
    compute_banner_va,
    find_init_task_blind,
    synthesize_init_task_va,
    validate_init_task_at,
)
from pakunoda.kallsyms_anchors import merge_kallsyms_anchors
from pakunoda.parsers.btf.parser import (
    BTFDataSec,
    BTFParser,
    BTFTypeTable,
)
from pakunoda.pipeline_stages import discovery as _discovery_stage
from pakunoda.pipeline_stages import kaslr as _kaslr_stage
from pakunoda.pipeline_stages import kernel_tables as _kernel_tables_stage
from pakunoda.pipeline_stages import vmcoreinfo as _vmcoreinfo_stage
from pakunoda.pipeline_stages import ws8 as _ws8_stage
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.btf import (
    _btf_parse_needs_rescan,
    _btf_results_after_rescan,
    _kernel_predates_btf,
    _no_btf_diagnosis,
    _parse_btf_candidates,
    _rescan_pointless,
    rank_btf_candidates,
    select_btf,
)
from pakunoda.pipeline_stages.clock import (
    CancelRequested,
    StageProgress,
    _RunClock,
)
from pakunoda.pipeline_stages.discovery import (
    _adopt_running_kernel_banner,
    _arch_for_adopted_banner,
    _arch_verdict_block,
    _best_banner_for_release,
    _check_dump_viability,
    _current_banner,
    _distinct_config_readings,
    _kernel_config_options,
    _kernel_config_version,
    _publish_arch_caveats,
    _resolve_explicit_arch,
    _revalidation_candidates,
    _symbol_banner_phys_candidates,
    _warn_if_not_running_kernel_table,
    btf_banner_hints,
    running_release_banner_phys,
)
from pakunoda.pipeline_stages.kallsyms import (
    _banner_hints_per_version,
    _KallsymsProgress,
    _warn_unsatisfied_required_symbols,
)
from pakunoda.pipeline_stages.kaslr import (
    _MIN_PROMOTION_OVERLAP,
    _NO_KALLSYMS_METADATA,
    _kallsyms_implied_slide,
    _ksymtab_va_pa_delta,
    _note_slide_is_corroborated,
    _usable_note_image_delta,
)
from pakunoda.pipeline_stages.kernel_tables import (
    _BUG_TABLE_NO_CONSUMER_SKIP,
    _kcrctab_record,
    _record_kcrctab_outcome,
    _runtime_frame_bounds,
)
from pakunoda.pipeline_stages.keys import (
    ADOPTED_SYMBOL_KEYS,
    ARCH_CAVEATS_KEY,
    ARCH_VERDICT_KEY,
    BTF_DATASEC_GLOBALS_PROVENANCE,
    BTF_DATASEC_GLOBALS_PROVENANCE_KEY,
    BTF_PERCPU_ADOPTED_KEY,
    BTF_PERCPU_PROVENANCE,
    BTF_PERCPU_VERIFICATION_KEY,
    BUG_TABLE_KEY,
    COMPLETION_BLINDED_NAMES_KEY,
    DONOR_PROVENANCE_KEY,
    ETEXT_KEY,
    ETEXT_NO_ANCHOR,
    FORCED_HARDWARE_CARVE_EMPTY,
    FORCED_HARDWARE_TABLE_UNNAMED,
    HARDWARE_ANCHOR_KEY,
    INIT_TASK_ANCHOR_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    KASLR_PROVENANCE_KEY,
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_PERCPU_PROVENANCE,
    KSYMTAB_VERIFICATION_KEY,
    LAYOUT_LEG_REGIME,
    LAYOUT_STAGE1_PLUGINS,
    LAYOUT_TYPES_KEY,
    LAYOUT_TYPES_PROBE_KEY,
    LAYOUT_TYPES_PROVENANCE,
    LINK_FRAME_NOTE_DECLINED_KEY,
    MODULES_SYMBOL_KEY,
    PERCPU_DATASEC_NAME,
    PERCPU_SYMBOL_FRAME_KEY,
    POINTER_FOLLOWING_PROVENANCE,
    PRE_MERGE_TIER_SUPPLIED_KEY,
    PROC_NET_NO_ANCHOR,
    PROC_NET_NO_INIT_NET,
    PROC_NET_OBJECTS_KEY,
    PROC_NET_PROVENANCE,
    RANDSTRUCT_DECLINE,
    RESEARCH_PROVENANCE,
    STATIC_OBJECTS_KEY,
    STATIC_OBJECTS_NO_ANCHOR,
    STATIC_OBJECTS_PROVENANCE,
    SYMBOL_ALIASES_KEY,
    SYMBOL_REFUSALS_KEY,
    SYNTHESIZED_SYMBOLS_KEY,
    SYNTHETIC_SYMBOL_ALIASES_KEY,
    SYSTEM_MAP_ADOPTED_KEY,
    SYSTEM_MAP_RESIDUE_KEY,
    TEXT_FROM_STEXT_DECLINED,
    TEXT_FROM_STEXT_KEY,
    TEXT_FROM_STEXT_PROVENANCE,
    TIMEKEEPING_NO_ANCHOR,
    TIMEKEEPING_OBJECTS_KEY,
    TIMEKEEPING_PROVENANCE,
    TRACEPOINTS_ADOPTED_KEY,
    TRACEPOINTS_SKIPPED_NO_DELTA_WARNING,
    TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING,
    VERIFICATION_FRAME_LINK,
    VMCOREINFO_ADOPTED_KEY,
    VMCOREINFO_LAYOUT_KEY,
    VMCOREINFO_PROVENANCE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
    VOL3_COMPAT_TOMBSTONES_KEY,
)
from pakunoda.pipeline_stages.layout_leg import (
    _claims_by_tier,
    _decline_layout_leg,
    _describe_refused_delta,
    _idle_comm_in_window,
    _InitTaskPlacement,
    _JudgedProfile,
    _layout_leg_gate,
    _layout_leg_record,
    _layout_va_bits,
    _log_layout_leg_accepted,
    _note_page_size,
    _record_layout_run,
    _runtime_frame_symbols,
    _swapper_in_window,
    _synthesise_layout_banner,
    _synthesized_profile_refusal,
    _task_struct_size_record,
    _unwalkable_reason,
)
from pakunoda.pipeline_stages.library_view import placed_init_task, record_library_view
from pakunoda.pipeline_stages.percpu import (
    _adopt_percpu_datasec,
    _decline_percpu_datasec,
    _drop_unplaced_percpu,
    _fill_link_frame_comparison,
    _fill_percpu_comparison,
    _merge_datasec_globals,
    _pending_percpu_offsets,
    _percpu_convention,
    _percpu_datasec,
    _percpu_offset_evidence,
    _percpu_section_is_linked_at_zero,
    _PercpuConvention,
    _rebase_pending_percpu,
    _record_link_frame_verification,
    _resolve_percpu_frame,
)
from pakunoda.pipeline_stages.post_merge import (
    _absorb_page_cache_map,
    _absorb_proc_net_recovery,
    _merge_text_bound,
    _module_resident_classes,
    _page_cache_map_wanted,
    _proc_net_anchors,
    _proc_net_targets,
    _proc_net_tier_missing,
    _provenance_runtime_va,
    _reads_swapper_comm,
    _record_residue,
    _report_and_omit_anomalies,
    _residue_inputs,
    _residue_missing,
    _walker_root,
)
from pakunoda.pipeline_stages.provenance import (
    _publish_paging_levels,
    _publish_synthetic_symbol_aliases,
    _publish_vol3_compat_tombstones,
    _stamp_published_records,
    _stamp_run_record,
    stamp_reconstructed_provenance,
    stamp_selected_donor_provenance,
)
from pakunoda.pipeline_stages.research import (
    _research_symbol_class,
    research_accelerate,
    research_mode_c,
    run_research_tier,
)
from pakunoda.pipeline_stages.result import (
    VOL3_LOAD_GATE_CONTRACTS,
    BrokenGate,
    PipelineResult,
    Vol3Loadability,
    _broken_gate,
    _record_run_failure,
    _surface_validation,
)
from pakunoda.pipeline_stages.state import (
    Anchored,
    BtfTypes,
    Demand,
    Discovery,
    KernelFrame,
)
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _adopt_tier_recovery,
    _apply_symbol_aliases,
    _kallsyms_only,
    _physical_pointer_reader,
    _reject_tier,
    _run_timed_tier,
    _skip_tier,
    _translation_facts,
    _unaliased_symbols,
)
from pakunoda.pipeline_stages.synthesis import (
    SynthesisDemand,
    _blind_to_completion_targets,
    _completion_alias_sources,
    _completion_blinded_names,
    _data_symbol_demand,
    _forces_synthesis,
    _hardware_anchor_text_base,
    _record_forced_hardware_carve,
    _record_forced_ksymtab,
    _record_forced_synthesis,
    _report_forced_recovery,
    _seeks_hardware_tables,
    _symbols_absent_entirely,
    _symbols_needing_recovery,
    _synthesizable_here,
    _unsatisfied_required,
    absorb_data_symbols,
    absorb_init_task_anchor,
    publish_pre_merge_oracle,
    synthesis_demand,
    synthesis_symbol_view,
)
from pakunoda.pipeline_stages.vmcoreinfo import (
    _absorb_vmcoreinfo_facts,
    _agreed_contract_config,
    _blind_note_usable,
    _contract_config_would_settle,
    _record_vmcoreinfo_scan_failure,
    _vmcoreinfo_types_provenance,
    _warn_vmcoreinfo_rejections,
)
from pakunoda.pipeline_stages.ws8 import (
    collect_ws8_types,
    record_ws8_success,
    run_ws8_research,
    ws8_type_table,
)
from pakunoda.profile_probe import probe_profile
from pakunoda.profile_selector import (
    _scan_live_kallsyms,
    banner_scans,
    extract_and_deshift_kallsyms,
    no_btf_fallback,
    running_kernel_hints,
    settle_banner_copy,
    settled_banner_phys,
    vmcoreinfo_note_hint,
)
from pakunoda.recovery.etext import ETEXT_PROVENANCE
from pakunoda.recovery.hardware_anchors import (
    AnchorResult,
    carve_hardware_anchors,
)
from pakunoda.recovery.kcrctab import (
    BOUND_NAMES as KCRCTAB_BOUND_NAMES,
)
from pakunoda.recovery.kcrctab import (
    KCRCTAB_KEY,
    KcrctabFacts,
    carve_kcrctab,
)
from pakunoda.recovery.kcrctab import (
    PROVENANCE as KCRCTAB_PROVENANCE,
)
from pakunoda.recovery.kernel_tables import (
    PROVENANCE as BUG_TABLE_PROVENANCE,
)
from pakunoda.recovery.kernel_tables import (
    TRACEPOINTS_PROVENANCE,
    carve_bug_table,
    carve_tracepoint_anchors,
)
from pakunoda.recovery.ksymtab import (
    PROVENANCE as KSYMTAB_PROVENANCE,
)
from pakunoda.recovery.ksymtab import (
    carve_ksymtab,
    name_located_ksymtab,
)
from pakunoda.recovery.layout.leg import LayoutLegRun, run_layout_legs
from pakunoda.recovery.layout.merge import BoundedSizeOracle
from pakunoda.recovery.layout.reads import image_reads_for
from pakunoda.recovery.module_list import (
    PROVENANCE as MODULE_LIST_PROVENANCE,
)
from pakunoda.recovery.module_list import (
    recover_modules_symbol,
)
from pakunoda.recovery.system_map import (
    recover_page_cache_system_map,
)
from pakunoda.recovery.system_map_residue import (
    adopt_system_map_residue,
)
from pakunoda.recovery.utsname import carve_utsname
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kallsyms_directed import (
    TABLE_PROVENANCE_KEY as KALLSYMS_TABLE_PROVENANCE_KEY,
)
from pakunoda.scanners.kallsyms_scanner import (
    KallsymsScanner,
)
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner
from pakunoda.symbol_synthesis.mod_tree import (
    published_module_window as _published_module_window,
)
from pakunoda.taint_flags_settle import retract_taint_flags, settle_dump_taint_flags

#: The module logger under its HEAD name, kept for importers of ``pipeline.logger``.
logger = LOGGER

__all__ = [
    "logger",
    "running_release_banner_phys",
    "ADOPTED_SYMBOL_KEYS",
    "ARCH_CAVEATS_KEY",
    "ARCH_VERDICT_KEY",
    "BTFParser",
    "BTFScanner",
    "BTFTypeTable",
    "BTF_DATASEC_GLOBALS_PROVENANCE",
    "BTF_DATASEC_GLOBALS_PROVENANCE_KEY",
    "BTF_PERCPU_ADOPTED_KEY",
    "BTF_PERCPU_PROVENANCE",
    "BTF_PERCPU_VERIFICATION_KEY",
    "BUG_TABLE_KEY",
    "BUG_TABLE_PROVENANCE",
    "BrokenGate",
    "COMPLETION_BLINDED_NAMES_KEY",
    "CancelRequested",
    "DONOR_PROVENANCE_KEY",
    "DTBScanner",
    "ETEXT_KEY",
    "ETEXT_NO_ANCHOR",
    "FORCED_HARDWARE_CARVE_EMPTY",
    "FORCED_HARDWARE_TABLE_UNNAMED",
    "HARDWARE_ANCHOR_KEY",
    "INIT_TASK_ANCHOR_KEY",
    "ISFGenerator",
    "KALLSYMS_PRE_MERGE_KEY",
    "KASLR_PROVENANCE_KEY",
    "KCRCTAB_BOUND_NAMES",
    "KCRCTAB_KEY",
    "KCRCTAB_PROVENANCE",
    "KSYMTAB_ADOPTED_KEY",
    "KSYMTAB_PERCPU_PROVENANCE",
    "KSYMTAB_PROVENANCE",
    "KSYMTAB_VERIFICATION_KEY",
    "KallsymsScanner",
    "KernelConfigScanner",
    "LAYOUT_LEG_REGIME",
    "LAYOUT_STAGE1_PLUGINS",
    "LAYOUT_TYPES_KEY",
    "LAYOUT_TYPES_PROBE_KEY",
    "LAYOUT_TYPES_PROVENANCE",
    "LINK_FRAME_NOTE_DECLINED_KEY",
    "LinuxBannerScanner",
    "MODULES_SYMBOL_KEY",
    "MODULE_LIST_PROVENANCE",
    "MemoryDump",
    "PAKUNODA_PROVENANCE_KEY",
    "PERCPU_DATASEC_NAME",
    "PERCPU_SYMBOL_FRAME_KEY",
    "POINTER_FOLLOWING_PROVENANCE",
    "PRE_MERGE_TIER_SUPPLIED_KEY",
    "PROC_NET_NO_ANCHOR",
    "PROC_NET_NO_INIT_NET",
    "PROC_NET_OBJECTS_KEY",
    "PROC_NET_PROVENANCE",
    "PROFILE_MODE_KEY",
    "PROFILE_MODE_RECONSTRUCTED",
    "PROFILE_MODE_SELECTED",
    "PakunodaError",
    "Pipeline",
    "PipelineResult",
    "RANDSTRUCT_DECLINE",
    "RESEARCH_PROVENANCE",
    "STATIC_OBJECTS_KEY",
    "STATIC_OBJECTS_NO_ANCHOR",
    "STATIC_OBJECTS_PROVENANCE",
    "SYMBOL_ALIASES_KEY",
    "SYMBOL_REFUSALS_KEY",
    "SYNTHESIZED_SYMBOLS_KEY",
    "SYNTHETIC_SYMBOL_ALIASES_KEY",
    "SYSTEM_MAP_ADOPTED_KEY",
    "SYSTEM_MAP_RESIDUE_KEY",
    "StageProgress",
    "TEXT_FROM_STEXT_DECLINED",
    "TEXT_FROM_STEXT_KEY",
    "TEXT_FROM_STEXT_PROVENANCE",
    "TIMEKEEPING_NO_ANCHOR",
    "TIMEKEEPING_OBJECTS_KEY",
    "TIMEKEEPING_PROVENANCE",
    "TRACEPOINTS_ADOPTED_KEY",
    "TRACEPOINTS_PROVENANCE",
    "TRACEPOINTS_SKIPPED_NO_DELTA_WARNING",
    "TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING",
    "VERIFICATION_FRAME_LINK",
    "VMCOREINFO_ADOPTED_KEY",
    "VMCOREINFO_LAYOUT_KEY",
    "VMCOREINFO_PROVENANCE",
    "VMCOREINFO_TYPES_PROVENANCE_KEY",
    "VMCoreinfoScanner",
    "VOL3_COMPAT_TOMBSTONES_KEY",
    "VOL3_LOAD_GATE_CONTRACTS",
    "Vol3Loadability",
    "_BUG_TABLE_FINGERPRINT_HAS_CONSUMER",
    "_JudgedProfile",
    "_MIN_PROMOTION_OVERLAP",
    "_NO_KALLSYMS_METADATA",
    "_PercpuConvention",
    "_RunClock",
    "_adopt_gap_symbols",
    "_adopt_percpu_datasec",
    "_adopt_running_kernel_banner",
    "_adopt_tier_recovery",
    "_apply_symbol_aliases",
    "_attempt_modules_after_ksymtab",
    "_best_banner_for_release",
    "_blind_to_completion_targets",
    "_btf_parse_needs_rescan",
    "_btf_results_after_rescan",
    "_carve_kcrctab_over_deltas",
    "_claims_by_tier",
    "_completion_alias_sources",
    "_completion_blinded_names",
    "_decline_percpu_datasec",
    "_drop_unplaced_percpu",
    "_escalation_claims",
    "_fill_link_frame_comparison",
    "_fill_percpu_comparison",
    "_finalize_emitted_isf",
    "_hardware_anchor_text_base",
    "_image_delta_candidates",
    "_kallsyms_implied_slide",
    "_kallsyms_only",
    "_kcrctab_record",
    "_kernel_config_options",
    "_kernel_config_version",
    "_kernel_predates_btf",
    "_known_init_task_anchor",
    "_ksymtab_va_pa_delta",
    "_layout_va_bits",
    "_link_frame_slide",
    "_log_layout_leg_accepted",
    "_merge_datasec_globals",
    "_merge_percpu_datasec",
    "_module_resident_classes",
    "_no_btf_diagnosis",
    "_note_slide_is_corroborated",
    "_pending_percpu_offsets",
    "_percpu_convention",
    "_percpu_datasec",
    "_percpu_offset_evidence",
    "_percpu_section_is_linked_at_zero",
    "_physical_pointer_reader",
    "_post_merge_context",
    "_proc_net_anchors",
    "_proc_net_tier_missing",
    "_provenance_runtime_va",
    "_publish_arch_caveats",
    "_publish_paging_levels",
    "_published_module_window",
    "_rebase_pending_percpu",
    "_record_forced_ksymtab",
    "_record_forced_synthesis",
    "_record_kcrctab_outcome",
    "_record_link_frame_verification",
    "_reject_tier",
    "_research_symbol_class",
    "_resolve_percpu_frame",
    "_run_timed_tier",
    "_skip_tier",
    "_runtime_frame_bounds",
    "_runtime_frame_symbols",
    "_scan_live_kallsyms",
    "_seal_emitted_isf",
    "_seeks_hardware_tables",
    "_stamp_published_records",
    "_stamp_run_record",
    "_swapper_in_window",
    "_symbols_absent_entirely",
    "_symbols_needing_recovery",
    "_synthesizable_here",
    "_synthesized_profile_refusal",
    "_task_struct_size_record",
    "_translation_facts",
    "_unaliased_symbols",
    "_unsatisfied_required",
    "_unwalkable_reason",
    "_layout_leg_record",
    "_usable_note_image_delta",
    "_warn_if_not_running_kernel_table",
    "adopt_system_map_residue",
    "apply_report",
    "assess_vol3_loadability",
    "banner_local_regions",
    "btf_banner_hints",
    "btf_member_offset",
    "carve_bug_table",
    "carve_hardware_anchors",
    "carve_kcrctab",
    "carve_ksymtab",
    "name_located_ksymtab",
    "carve_tracepoint_anchors",
    "compute_banner_va",
    "deshift_and_report",
    "document_plugin_readiness",
    "extract_and_deshift_kallsyms",
    "find_init_task_blind",
    "image_reads_for",
    "no_btf_fallback",
    "post_merge_context",
    "probe_profile",
    "rank_btf_candidates",
    "recover_etext_symbol",
    "recover_modules_symbol",
    "recover_page_cache_system_map",
    "recover_proc_net_symbols",
    "recover_static_objects",
    "recover_text_symbol",
    "recover_timekeeping_symbols",
    "report_capture_specific",
    "run_layout_legs",
    "select_vmcoreinfo",
    "settle_dump_taint_flags",
    "stamp_reconstructed_provenance",
    "stamp_selected_donor_provenance",
    "synthesize_data_symbols",
    "synthesize_init_task_va",
    "validate_init_task_at",
    "validate_isf",
]


def assess_vol3_loadability(
    isf: dict[str, Any],
    validation: ValidationResult,
    arch: str | None = None,
) -> Vol3Loadability:
    """Judge whether Volatility 3 can load `isf`, given its already-run checks.

    *arch* is the architecture this run measured, and it is not decorative
    here. The stacker gate's page-table question is `_DTB_ANSWERS`, two of
    whose three answers -- ``init_top_pgt`` and ``init_level4_pgt`` -- are
    x86_64-only. Without the architecture those two are unanswerable rather
    than inapplicable, so the reason a gate failure carries names symbols no
    aarch64 kernel could ever have had.

    Takes `validation` instead of calling `validate_isf` itself. The schema
    half of that call costs 1.64 s on debian-10, 2.37 s on ubuntu-18.04 and
    2.71 s on centos-7 (measured; see `Pipeline._record_validation`), and every
    emitting leg has paid it once already by the time this runs. The
    `document_plugin_readiness` half is structural only and costs milliseconds.
    """
    broken = tuple(
        _broken_gate(report)
        for report in document_plugin_readiness(isf, arch=arch)
        if report.plugin in VOL3_LOAD_GATE_CONTRACTS and report.verdict is Verdict.BROKEN
    )
    return Vol3Loadability(
        document_valid=validation.is_valid,
        document_errors=tuple(validation.errors),
        broken_gates=broken,
    )


#: Whether anything consumes the ``__bug_table`` build fingerprint.
#:
#: Nothing in ``src/`` does: `Pipeline._carve_bug_table` writes
#: `result.bug_table` and `BUG_TABLE_KEY`, and no other module in the package
#: reads either, because donor selection ranks on the banner -- donor profiles
#: carry no fingerprint to rank against.
#:
#: One consumer does exist outside the package, and it is not incidental:
#: ``experiments/ground_truth_harness.py``, the paper's measurement instrument,
#: declares this rung at its line 572 and derives *fired* from the mere presence
#: of the key (``fired = rung.metadata_key in metadata``, line 1087). Its `Rung`
#: docstring says why: the pipeline records these blocks even when the rung
#: adopted nothing, "precisely so 'located but contributed nothing' can be told
#: apart from 'never ran'". Gating the carve off therefore makes that rung report
#: "never ran" rather than "fired, contributed nothing" -- a real loss of
#: observability, accepted deliberately here. The cost is latent rather than
#: current: on all four corpus images that reach this carve, ``bug_table`` is
#: already ``fired=False``, so no row's reported status changes today.
#:
#: The harness hardcodes the string ``"bug_table"``, not this module's constant,
#: which is why a search for the Python names found no reader. **For a consumer
#: across a process boundary the literal is the contract, not the symbol** --
#: check the literal before concluding something is write-only.
#:
#: The carve is a full-dump sweep costing three to six minutes on a multi-GB
#: image, and on a kernel built without ``CONFIG_DEBUG_BUGVERBOSE`` -- the
#: measured CentOS 7 case -- it pays that to record an empty fingerprint.
#:
#: **To re-enable when a real consumer lands: flip this to True.** Nothing else
#: needs to change -- `carve_bug_table` and its wiring are intact and tested, and
#: the real `va_pa_delta` is passed through unconditionally, so every layout the
#: carve supports is reachable. This is deliberately a build-time constant rather
#: than a `PakunodaConfig` flag: it describes what exists in the tree, not a
#: choice a run may make.
_BUG_TABLE_FINGERPRINT_HAS_CONSUMER = False


# PROFILE_MODE_SELECTED and PROFILE_MODE_RECONSTRUCTED are re-exported from
# `core.constants`, where they had to move so `generators.isf_validator` could
# read them without importing this module back. Kept importable from here
# because that is where every existing caller looks for them.


def _finalize_emitted_isf(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: PipelineResult,
    isf: dict[str, Any],
) -> None:
    """Settle what the emitted *isf* must measure from the image, pre-stamp.

    The one chokepoint every emitting leg -- BTF, vmcoreinfo, donor, WS8 --
    passes immediately before its provenance stamp (both via
    `_seal_emitted_isf`), so that the stamp records the counts the emitted
    dict carries. Today that is `taint_flags`'s element
    count: a donor's own count belongs to the donor's build and must never
    survive unverified, so it is overwritten with the measured one, or 0.

    Without an architecture the pointer width comes from the ISF's own
    ``pointer`` base type; with neither, nothing can be laid out and nothing
    is settled.

    Any record an earlier leg published is retracted first, with its refusal
    warning: a leg that settled and then fell through must not have its record
    stamped onto a later leg's profile, which may carry no `taint_flags` at
    all, nor leave a warning that contradicts the count that profile carries.
    """
    retract_taint_flags(result)
    pointer_size = arch.pointer_size if arch is not None else isf_pointer_size(isf)
    if pointer_size is None:
        LOGGER.debug("taint_flags: no pointer width known; count left unsettled")
        return
    settle_dump_taint_flags(dump, result, isf, pointer_size)


def _seal_emitted_isf(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: PipelineResult,
    isf: dict[str, Any],
    stamp: Callable[[PipelineResult, dict[str, Any]], None],
) -> None:
    """Finalize the emitted *isf*, then *stamp* its provenance -- in that order.

    Every emitting leg ends on this pair, and bundling it means a new leg cannot
    stamp a record the finalization has not yet settled. *stamp* is
    `stamp_reconstructed_provenance` or `stamp_selected_donor_provenance`.
    """
    _finalize_emitted_isf(dump, arch, result, isf)
    stamp(result, isf)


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

    The last symbol source in the ladder and the only one that needs neither
    kallsyms nor an `EXPORT_SYMBOL`: the DATASEC is compiled into the BTF blob
    from the kernel's own debug info, so a kernel built with
    `CONFIG_DEBUG_INFO_BTF=y` names every per-CPU variable it has whatever else
    was stripped out of it. `runqueues` is the case that matters -- it is in
    `VOL3_REQUIRED_SYMBOLS`, it is not exported, and no other tier reaches it.

    Through `_adopt_gap_symbols` like every tier below kallsyms, so a dump
    whose kallsyms already names these keeps kallsyms' answer and this tier
    contributes nothing at all. That is the intended outcome on every
    kallsyms-present dump in the corpus, and it is what keeps a change that
    touches every BTF-carrying image from moving any of them.

    Only names this tier actually adopted are classed. `AddressClass.
    PERCPU_OFFSET` is what stops step 5.9 deleting them: an offset like
    `0x1ad00` is not a kernel virtual address, and the KERNEL_IMAGE default
    that every unclassed name is read through convicts exactly that.

    The frame is not settled here. The caller runs the one per-CPU frame step
    (`_resolve_percpu_frame`) right after this tier, as a step of its own, so
    every offset this tier *and* the ``__ksymtab`` rung (step 5.4d) left
    classed is settled once, whether or not this run's BTF carries the
    section at all.

    *verify* carries `PakunodaConfig.verify_data_symbol_recovery` -- one bit,
    because that is all this needs and the function has never taken a config.
    It adds a record and changes nothing else; the decline paths record too,
    since "the tier declined, and here is why" is a measurement where an absent
    key reads as "never ran".
    """
    if datasec is not None and datasec.variables:
        _adopt_percpu_datasec(result, arch, symbols, classes, datasec, verify=verify)


def _attempt_modules_symbol(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    va_pa_delta: int,
    kaslr_shift: int,
) -> None:
    """Recover the ``modules`` head from a carved image delta, and record the outcome.

    Reached whenever the ksymtab rung ended up holding a VA/PA delta, from
    either of its two sources: the ``abs64`` self-derive, and -- since the
    vmcoreinfo note reaches that rung -- a PREL32 carve on a dump whose note
    published ``phys_base`` or ``kimage_voffset``. The head sits in the
    kernel-image window that delta can translate, while the ring's ``struct
    module`` nodes live in vmalloc, which no delta reaches -- so ``va_to_phys``
    answers None there and the walk-less branch refuses honestly rather than
    guessing. The outcome is recorded whether the head was adopted or refused;
    a refusal is a distinct recorded state, like System.map's, and never bears
    on the ksymtab carve that reached here.

    The recovery is a whole-dump pointer-aligned sweep, so widening the gate
    widened the population that pays for it: a PREL32 dump with a note now
    spends that sweep where it previously spent nothing. It is still reached
    only behind `_merge_ksymtab`'s own cost gate: the no-BTF branch calls it
    right after that rung and only when `_ksymtab_va_pa_delta` answers, which
    needs a carve that already committed to a full-dump scan. The BTF branch
    never calls it -- it owns ``modules`` through its own BTF-typed,
    walker-backed route (`synthesize_data_symbols`), and on
    ``debian-12_6.1.0-28-arm64`` this sweep cost 71 s (34 s -> 115 s) there
    only to refuse.

    `recover_modules_symbol` returns a runtime VA and documents that the single
    caller de-shifts it once, alongside every other recovered symbol; that
    de-shift happens here, so ``modules`` joins *symbols* in the same link frame
    as the rest of the table (`deshift_va` is the identity when no slide was
    established).
    """
    modules_va, reason = recover_modules_symbol(
        dump,
        arch,
        config,
        read_ptr=_physical_pointer_reader(dump, arch),
        va_to_phys=lambda _va: None,
        va_pa_delta=va_pa_delta,
        va_bits=inferred_va_bits(result.metadata),
        version_hint=result.kernel_version,
    )
    if modules_va is None:
        result.metadata[MODULES_SYMBOL_KEY] = {"refused": reason}
        return
    link_frame_va = arch.deshift_va(modules_va, kaslr_shift)
    _adopt_gap_symbols(symbols, {"modules": link_frame_va}, MODULE_LIST_PROVENANCE)
    result.metadata[MODULES_SYMBOL_KEY] = {
        "address": link_frame_va,
        "provenance": MODULE_LIST_PROVENANCE,
    }


def _carve_kcrctab_over_deltas(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int] | None,
    deltas: Sequence[int],
) -> tuple[KcrctabFacts | None, str | None]:
    """`carve_kcrctab` under each candidate delta in turn; the first accepted wins.

    A run with no delta at all still carves once, with None, so the
    ``adjacent`` bounds source and the no-delta refusals stay reachable.
    """
    facts, reason = None, None
    candidates: list[int | None] = list(deltas) or [None]
    for delta in candidates:
        facts, reason = carve_kcrctab(
            dump,
            arch,
            ksymtab=result.ksymtab,
            symbols=symbols,
            va_pa_delta=delta,
            version_hint=result.kernel_version or None,
        )
        if facts is not None:
            break
    return facts, reason


def _attempt_modules_after_ksymtab(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kaslr_shift: int,
) -> None:
    """The no-BTF leg's ``modules`` follow-up to the ``__ksymtab`` rung.

    A delta is what translates the ``modules`` list head, which sits in the
    kernel-image window, and the carve is its only source this early -- so
    the sweep (`_attempt_modules_symbol`) runs only when `_ksymtab_va_pa_delta`
    answers. A modules refusal is recorded in its own key and never bears on
    the ksymtab success before it. Named so the leg and the tests that stand
    in for it run the same two statements; the BTF leg never calls it, for
    the reason `_attempt_modules_symbol` gives.
    """
    delta = _ksymtab_va_pa_delta(result)
    if delta is not None:
        _attempt_modules_symbol(result, dump, arch, config, symbols, delta, kaslr_shift)


def _link_frame_slide(
    arch: ArchDefinition,
    note: VMCoreinfoFacts | None,
    kallsyms_metadata: Mapping[str, Any],
    result: PipelineResult,
) -> int | None:
    """The slide a link-frame kallsyms decode may adopt from the note, or None.

    A self-relative kallsyms container is decoded against the architecture's
    link text base, so the table it yields is already in the link frame and the
    de-shift measures a slide of exactly zero -- truthfully, because it has
    nothing to measure against. The dump still states the real slide, in the
    kernel's own vmcoreinfo note, and this is the gate deciding whether that
    stated number is trustworthy enough to become the run's answer.

    The gates themselves live in `_note_slide_is_corroborated`, because
    `Pipeline._publish_kaslr_slide` has to apply the same predicate to the
    same note and must not drift from this one. "Same predicate" is not "same
    number of gates that fire": this call holds the kallsyms scan's metadata,
    so all three of `_note_slide_is_corroborated`'s gates run for real, where
    `_publish_kaslr_slide`'s route through `Pipeline._note_slide_stands` calls
    later, without that metadata, and gets only two -- see
    `_NO_KALLSYMS_METADATA` for why that is safe rather than a drift.

    Cross-validation is required rather than preferred. The whole reason this
    function exists is that the table carries no measurement of its own, so
    there is nothing here to catch a wrong note; publishing an unconfirmed line
    of text under a key whose documentation says *measured* would replace an
    honest `LINK_FRAME_WARNING` with a confident and possibly wrong number,
    which is strictly worse than the warning it removes.

    A refusal is recorded under `LINK_FRAME_NOTE_DECLINED_KEY` rather than only
    warned about: the reporting rung downstream cannot reconstruct the kallsyms
    metadata this call holds, so a verdict that turned on it has to be carried
    forward rather than recomputed.
    """
    if note is None:
        return None
    if not note.kernel_offset:
        # A stated zero is a KASLR-disabled kernel: the link frame *is* the
        # runtime frame, there is no slide to adopt, and `LINK_FRAME_WARNING`
        # is then the honest report rather than a gap to be filled. Not a
        # refusal of a stated slide, so nothing is recorded: there is no slide.
        return None
    if not _note_slide_is_corroborated(arch, note, kallsyms_metadata, result, warn=True):
        result.metadata[LINK_FRAME_NOTE_DECLINED_KEY] = True
        return None
    return note.kernel_offset


def _image_delta_candidates(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
) -> list[int]:
    """Every image VA/PA delta the run already holds, most direct first.

    The ``__ksymtab`` rung's delta, the vmcoreinfo note's (gated by
    `_usable_note_image_delta`), the port's build-time delta
    (`ArchDefinition.fixed_image_delta`, i386's ``PAGE_OFFSET``) and the one
    the settled banner implies against the table's ``linux_banner``. The
    build-time delta matters on a ``CONFIG_KALLSYMS_ALL=n`` image, which names
    no ``linux_banner`` and so offers no banner delta. Unverified: callers
    validate each against the bytes before trusting it.
    """
    deltas = [
        _ksymtab_va_pa_delta(result),
        _usable_note_image_delta(result, arch, kaslr_shift),
        arch.fixed_image_delta,
    ]
    banner_va, banner_phys = symbols.get("linux_banner"), settled_banner_phys(result)
    if banner_va and banner_phys is not None:
        deltas.append(arch.mask_pointer(arch.reshift_va(banner_va, kaslr_shift)) - banner_phys)
    return list(dict.fromkeys(d for d in deltas if d is not None))


def _known_init_task_anchor(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    btf_table: BTFTypeTable,
    kaslr_shift: int,
) -> InitTaskResult | None:
    """Anchor on the table's own ``init_task`` instead of sweeping the dump.

    When the merged table already names ``init_task``, the whole-dump
    ``swapper/0`` sweep in `synthesize_init_task_va` would only rediscover it.
    Each delta from `_image_delta_candidates` places the struct physically; the
    first whose ``comm`` reads ``swapper`` and passes `validate_init_task_at`
    wins. None (the caller falls back to the sweep) when nothing validates.
    """
    va = symbols.get("init_task")
    comm_offset = btf_member_offset(btf_table, "task_struct", "comm")
    if not va or comm_offset is None:
        return None
    runtime_va = arch.mask_pointer(arch.reshift_va(va, kaslr_shift))
    for delta in _image_delta_candidates(result, arch, symbols, kaslr_shift):
        comm_phys = runtime_va - delta + comm_offset
        if (
            _reads_swapper_comm(dump, comm_phys)
            and validate_init_task_at(dump, comm_phys, arch) is not None
        ):
            return InitTaskResult(va=va, phys=runtime_va - delta, va_to_pa_delta=delta)
    return None


def _record_btf_leg_library_view(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition | None,
    types: BtfTypes,
    frame: KernelFrame,
    init_task: InitTaskResult | None,
) -> None:
    """Publish `PipelineResult.init_task` / `.paging` for the BTF leg; the table is only read.

    The anchor is whichever this leg already holds -- the synthesis', else the
    post-merge tiers' -- and only failing both, the table's ``init_task``
    validated in place (`_known_init_task_anchor`, a few reads). Never the
    whole-dump ``swapper/0`` sweep: a library field is not worth that cost.
    """
    if arch is None:
        return
    symbols, kaslr_shift = frame.table.symbols, frame.kaslr_shift
    anchor = init_task or result.post_merge_anchor
    if anchor is None and isinstance(types.table, BTFTypeTable):
        anchor = _known_init_task_anchor(result, dump, arch, symbols, types.table, kaslr_shift)
    record_library_view(result, dump, arch, anchor, symbols, kaslr_shift)


# ----------------------------------------------------------------------
# Layout-recovery leg (no-BTF branch): gates, init_task placement, records
# ----------------------------------------------------------------------


def _place_init_task_for_layout(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    syms: Mapping[str, int],
    runtime: Mapping[str, int],
    kaslr_shift: int,
) -> _InitTaskPlacement:
    """``init_task``'s physical base from the deltas the run already holds.

    Each `_image_delta_candidates` delta (ksymtab, note, settled banner)
    places the table's ``init_task`` and is acceptable when `image_reads_for`'s
    self-tests pass and `_idle_comm_in_window` finds an idle comm. The first
    delta showing the running ``swapper/0`` wins, else the first showing bare
    ``swapper``, with every delta refused or passed over noted in ``tried``.
    The blind ``swapper/0`` finder is not consulted: without a ``comm`` offset
    `find_init_task_blind` returns a pid-proxy, not the base.
    """
    tried: list[str] = []
    fallback: _InitTaskPlacement | None = None
    for delta in _image_delta_candidates(result, arch, syms, kaslr_shift):
        placed, refusal = _placement_at(dump, arch, runtime, delta)
        if placed is None:
            tried.extend([refusal] if refusal else [])
            continue
        if placed.running:
            return replace(placed, tried=tuple(tried))
        outcome = "kept as fallback" if fallback is None else "an earlier fallback is kept"
        tried.append(
            f"delta {delta:#x} -> init_task phys {placed.phys:#x}: bare swapper comm, {outcome}"
        )
        fallback = fallback or placed
    if fallback is not None:
        return replace(fallback, tried=tuple(tried))
    return _InitTaskPlacement(None, None, None, tuple(tried) or ("no image delta held by the run",))


def _placement_at(
    dump: MemoryDump, arch: ArchDefinition, runtime: Mapping[str, int], delta: int
) -> tuple[_InitTaskPlacement | None, str | None]:
    """The placement *delta* yields with its idle comm, else None and why (None when skipped)."""
    phys = runtime["init_task"] - delta
    if phys < 0:
        return None, None
    image, report = image_reads_for(dump, arch, runtime, phys)
    idle_comm = _idle_comm_in_window(dump, phys) if image is not None else None
    if idle_comm is None:
        return None, _describe_refused_delta(delta, phys, report)
    return _InitTaskPlacement(image, report, phys, (), idle_comm), None


def _unready_plugins(isf: dict[str, Any], arch: str, plugins: tuple[str, ...]) -> tuple[str, ...]:
    """One line per required plugin whose contract the document does not satisfy."""
    return tuple(
        f"{report.plugin} contract unmet: "
        + ", ".join(item.name for item in report.required_missing)
        for report in document_plugin_readiness(isf, arch=arch)
        if report.plugin in plugins and report.required_missing
    )


def _post_merge_init_task_anchor(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable,
    kaslr_shift: int,
    init_task: InitTaskResult | None,
) -> InitTaskResult | None:
    """The anchor a post-merge tier translates through: known, table-placed, or swept.

    The synthesis' own anchor when it computed one; else the table's
    ``init_task`` validated in place (`_known_init_task_anchor`); else the
    whole-dump ``swapper/0`` sweep. Shared by the /proc/net and timekeeping
    tiers so both start from the same anchor; the fallback is computed once
    per run and memoised on *result* (`PipelineResult.post_merge_anchor`).
    """
    if init_task is not None:
        return init_task
    if not result.post_merge_anchor_settled:
        result.post_merge_anchor = _known_init_task_anchor(
            result, dump, arch, symbols, btf_table, kaslr_shift
        ) or synthesize_init_task_va(
            dump,
            arch,
            kaslr_shift,
            symbols,
            btf_table=btf_table,
            text_base=_hardware_anchor_text_base(result, kaslr_shift),
        )
        result.post_merge_anchor_settled = True
    return result.post_merge_anchor


def _post_merge_context(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None,
    kaslr_shift: int,
    init_task: InitTaskResult | None,
) -> PostMergeContext | None:
    """The run's `PostMergeContext`, built on first use and memoised on *result*.

    None, and nothing memoised, when there is no real BTF to anchor through or
    no anchor (`_post_merge_init_task_anchor`, itself memoised) is found.
    """
    if result.post_merge_context is None:
        anchor = (
            None
            if not isinstance(btf_table, BTFTypeTable)
            else (
                _post_merge_init_task_anchor(
                    result, dump, arch, symbols, btf_table, kaslr_shift, init_task
                )
            )
        )
        if anchor is None:
            return None
        result.post_merge_context = post_merge_context(
            dump,
            arch,
            anchor,
            kaslr_shift,
            symbols,
            swapper_pg_dir=_walker_root(symbols),
            facts=_translation_facts(result),
        )
    return result.post_merge_context


def _orientation_windows(
    dump: MemoryDump, hints: Sequence[int]
) -> tuple[tuple[bytes, ...], str | None]:
    """The banner-local windows the byte-order probes read, and why not.

    Every read goes through `banner_local_regions` and none through a computed
    offset. That is not tidiness: the regions it returns are clipped to
    ``physical_ranges`` and split at every gap, so a window from here holds bytes
    that were physically contiguous, where `MemoryDump.read` over a computed span
    splices across a hole in silence. It also means a dump reporting no ranges
    yields no regions, so nothing is read at all and the two probe rungs abstain
    with "no window was probed" rather than raising.

    The reason a read failed is returned rather than swallowed, and the caught
    set is deliberately narrow: this project abstains with a named reason, so an
    unexpected failure must still reach the operator as an exception.
    `MemoryAccessError` is in the set because `MemoryDump.read` raises
    `OutOfBoundsError` under it, and that is a `PakunodaError` rather than an
    `OSError` or a `ValueError`.
    """
    try:
        regions = banner_local_regions(dump, hints)
        windows = tuple(dump.read(region.start, region.end - region.start) for region in regions)
    except (OSError, ValueError, MemoryAccessError) as exc:
        return (), f"{type(exc).__name__}: {exc}"
    return windows, None


def _escalation_claims(
    dump: MemoryDump,
    config: PakunodaConfig,
    banner: str | None,
    sink: list[ScanResult] | None = None,
) -> list[ArchClaim]:
    """The expensive rungs, run only when the cheap tier could not settle it.

    Both read the whole image -- the ``IKCFG_ST`` sweep is a full linear pass
    at roughly 0.5 GB/s, and the utsname record sweep is another -- so this is
    an escalation tier by cost, not by preference. `carve_utsname` is asked
    with *locate_static* False because the caller wants the identity and not
    the address, and True pays a second full sweep in `find_image_anchors` for
    an address no rung here reads.

    **There is no config-blob selection policy, and none is needed.** A dump
    can hold several ``IKCFG_ST`` blobs: most hits are page-cached copies of
    `scripts/extract-ikconfig`, whose source contains the literal, and a real
    config need not belong to the running kernel. So every blob that
    decompressed speaks for itself and `resolve_architecture` settles them.
    Agreement resolves; disagreement is an equal-strength tie, which declines
    rather than picking by physical order. Ranking them here would be inventing
    an oracle, and the cascade already owns that judgement -- a contested image
    falls back to exactly what it did before this tier existed.

    **There is now an attribution filter, which is a different thing.** Ranking
    two configs against each other needs an oracle; checking one against the
    banner needs only the release the kernel already published. *banner* is the
    top-ranked banner text `_resolve_arch_evidence` already holds, threaded
    through so `claim_from_kernel_config` can decline a blob whose own preamble
    names another kernel -- the ``/boot/config-*`` case, which no counting
    argument over the blobs can reach because such a config is perfectly
    self-consistent. None when no banner was found, and then the rung reads
    every blob exactly as it did before.

    A scan finding nothing still speaks, as an abstention naming the reason:
    an absent rung reads as "the tier never ran", which is the distinction
    `ARCH_VERDICT_KEY` exists to keep.

    Nothing is caught here. `Scanner.scan` re-raises deliberately, and
    `Pipeline.run` already records `MemoryAccessError`, `PakunodaError` and the
    rest into `result.errors`, so a failure reaches the operator rather than
    arriving as an abstention that reads like a finding about the image.

    *sink* is how the sweep gets paid once. This rung reads the whole image
    to answer an architecture question; `Pipeline._recover_contract_config`
    reads it again, later, to answer a plugin-applicability one. Handing the
    hits on rather than dropping them saves a second full pass -- 3.8 s on
    the 8.2 GB Pixel 7 image -- on exactly the runs that need both, which is
    not a coincidence: a banner too thin to name an architecture is the same
    banner that leaves the readiness check without one.

    The ``or [(None, None)]`` is on the readings, not on the claims: no blob
    is still a reading, and saying so once beats naming the factory a second
    time. `_distinct_config_readings` owns the dedup.
    """
    config_hits = KernelConfigScanner().scan(dump, None, config)
    if sink is not None:
        sink.extend(config_hits)
    readings = _distinct_config_readings(config_hits)
    return [
        *(
            claim_from_kernel_config(options, config_version=version, banner=banner)
            for options, version in readings or [(None, None)]
        ),
        claim_from_utsname(carve_utsname(dump, locate_static=False)),
    ]


def _cheap_arch_claims(
    dump: MemoryDump, banner_results: Sequence[ScanResult]
) -> tuple[list[ArchClaim], str | None, str | None]:
    """The cheap tier's claims, the top banner's text, and any window read error.

    Only the top-ranked banner becomes a hint; `HintAccounting` publishes the
    used-out-of-offered cap into both window rungs' evidence.
    """
    best_banner = banner_results[0] if banner_results else None
    if best_banner is None:
        hints: list[int] = []
        banner_text: str | None = None
    else:
        hints = [best_banner.offset]
        banner_text = str(best_banner.metadata.get("banner_text", ""))
    windows, window_error = _orientation_windows(dump, hints)
    accounting = HintAccounting(used=len(hints), offered=len(banner_results))
    claims = [
        claim_from_dump_header(dump),
        claim_from_banner(banner_text),
        claim_from_btf_orientation_windows(windows, hints=accounting),
        claim_from_token_index_orientation_windows(windows, hints=accounting),
    ]
    return claims, banner_text, window_error


@dataclass
class _LinkFrameNoteProbe:
    """The slide a link-frame decode may adopt from the note, for the no-BTF leg.

    The no-BTF half of step 5.4a, and a thin adapter over
    `Pipeline._early_note_slide`, which owns the step and its safety argument.
    `_scan_live_kallsyms` owns the de-shift on this branch, so the note has to
    be read from inside it -- hence a callable rather than a block of
    straight-line code, and hence the stored *candidates*, which is the only
    thing this adapter does that the helper does not. `profile_selector`
    calls it only when the winning scan reports `FRAME_LINK`, and only ever to
    read one number off the note.

    Inert in exactly the way the BTF branch's step is: it selects but does not
    publish, so `result.vmcoreinfo` is still None when `_merge_ksymtab` runs
    and the carve cannot reach `_usable_note_image_delta`. That ordering is
    load-bearing -- see `_no_btf_vmcoreinfo` -- and this step preserves it
    rather than quietly repairing it.

    *candidates* are the vmcoreinfo scan's candidates; see
    `_merge_vmcoreinfo`'s `candidates` parameter for the contract. None means
    no scan has run yet, which is not the same as an empty list -- a scan that
    ran and found nothing -- and the leg's vmcoreinfo step scans only on None.
    Mutable on purpose: it replaces a ``nonlocal`` store in a closure.
    """

    result: PipelineResult
    dump: MemoryDump
    arch: ArchDefinition | None
    config: PakunodaConfig
    clock: _RunClock
    candidates: list[ScanResult] | None = None

    def __call__(
        self,
        live_symbols: Mapping[str, int],
        kallsyms_metadata: Mapping[str, Any],
    ) -> int | None:
        """Read the note's slide for *live_symbols*, keeping the candidates it read.

        No aliases to withhold here: this branch applies
        `_apply_symbol_aliases` nowhere before the de-shift, so the table is
        the scan's own and every name in it is an independent observation --
        which is exactly the premise the withholding on the BTF branch
        protects.
        """
        if self.arch is None:
            return None
        (
            self.candidates,
            slide,
        ) = Pipeline._early_note_slide(
            self.result,
            self.dump,
            self.arch,
            self.config,
            self.clock,
            symbols=live_symbols,
            kallsyms_metadata=kallsyms_metadata,
        )
        return slide


class Pipeline:
    """Sequential extraction pipeline: scan -> parse -> generate."""

    def run(
        self,
        dump_path: Path,
        config: PakunodaConfig | None = None,
        progress: StageProgress | None = None,
        cancel: CancelRequested | None = None,
    ) -> PipelineResult:
        """Run the full extraction pipeline.

        *progress* is called once per stage boundary; see `StageProgress`.
        An exception it raises is logged and ignored, never a run failure.
        The deadline comes from ``config.scan_timeout_seconds``, which is
        ``None`` -- no limit -- unless the caller asked for one.

        *cancel* is polled wherever the deadline is checked; once it returns
        true the run stops the way a timeout does -- it returns, it does not
        raise -- with ``success`` False, the reason in ``errors`` (starting
        "Cancelled by the caller") and ``timed_out`` left False. Neither stop
        applies once a profile exists; see `_RunClock.seal`.
        """
        if config is None:
            config = PakunodaConfig()

        result = PipelineResult()
        result.forced_recovery = ForcedRecoveryLedger(config.force_recovery_tiers)
        total_start = time.monotonic()

        try:
            self._execute(
                dump_path,
                config,
                result,
                _RunClock(config.scan_timeout_seconds, progress, result, cancel),
            )
        except Exception as e:
            _record_run_failure(result, e)

        _report_forced_recovery(result)
        result.timings["total"] = time.monotonic() - total_start
        return result

    def _execute(
        self,
        dump_path: Path,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Internal pipeline execution.

        Every stage is preceded by ``clock.begin(name)``, which is both the
        heartbeat and the deadline check. See `_RunClock` for what that does
        and does not guarantee, including why a boundary reached after a
        profile exists is a no-op rather than a hazard.

        A typed sequence of stages, each handing the next a frozen record
        (`pakunoda.pipeline_stages.state`): discovery, the type table, the
        kallsyms frame, the note and hardware anchor, the ``__ksymtab`` rung and
        the per-CPU step, the symbol tiers, then the profile. A stage that
        finishes the run on another leg returns None and the run ends there.

        Step 0 rejects an unknown --arch before any I/O. It is a statement
        about the request, not about the file, so it should not queue behind
        checks that read gigabytes to reach the same verdict.
        The return is deliberately discarded: `_discovery_wave` owns arch
        resolution and resolves it again from the same pure function. This
        call exists only so a name that does not exist fails here, before
        the pre-flight reads the dump, rather than after. Step 1 opens the dump.

        Step 5.4d (Ladder B rung 3 on the BTF branch): carve ``__ksymtab``
        exports and gap-fill the shared table.

        `EXPORT_SYMBOL` is gated on `CONFIG_MODULES`, not on `CONFIG_KALLSYMS`,
        so the export table is the one symbol source that survives a fully
        stripped kernel -- and a stripped kernel built with
        `CONFIG_DEBUG_INFO_BTF=y` lands on *this* branch, which is precisely
        where the rung used to be unreachable. The 6.14 ground-truth ISF
        carries 14,073 ``__ksymtab_*`` entries, among them `init_task`,
        `init_pid_ns`, `init_net`, `net_namespace_list`, `iomem_resource` and
        `init_user_ns`.

        Same method as the no-BTF branch calls, not a second copy, but gated
        harder, because this branch is the one with a time budget.
        `unsatisfied_required_symbols` alone closes only on a *fully* satisfied
        kallsyms table; intersecting it with `KSYMTAB_SUPPLIABLE` also closes
        it when everything still missing is a name no kernel exports. That is
        not a corner case -- on `debian-12_6.1.0-28-arm64` the leftovers were
        `_text`, `clear_idx` and `log_buf`, and the carve burned 81.7 s
        (34.95 s -> 121.80 s) to reject and adopt nothing. `require_suppliable`
        is passed only here; the no-BTF branch keeps the looser gate on
        purpose, having no budget to protect and nothing else left when
        CONFIG_KALLSYMS=n.

        Ordered after the anchor for the same reason the no-BTF branch orders
        them that way: the anchor's second gate is "required symbols still
        unsatisfied", so a carve that ran first and gap-filled the table could
        close that gate and deny `synthesize_init_task_va` the `text_base` its
        R25 bound needs. `kaslr_shift` de-shifts carved runtime VAs into the
        link frame the shared table is kept in.

        No `_attempt_modules_symbol` here, unlike the no-BTF branch: `modules`
        belongs to `synthesize_data_symbols`' BTF route, and the no-BTF sweep
        would cost a whole dump only to refuse.

        Step 5.4e: adopt the per-CPU variables BTF names outright.

        Ordered after the ksymtab rung on purpose. That rung's cost gate reads
        `unsatisfied_required_symbols`, and this tier supplies `runqueues`,
        which is one of them: adopting first would close the gate on some
        dumps and silence a carve that has nothing to do with per-CPU data. It
        also lets the carve's own per-CPU decode -- which is corroborated entry
        by entry against these same variables -- have first refusal on the
        names both can supply. Costs nothing (the DATASEC was parsed with the
        rest of the blob) and is a no-op on every dump whose kallsyms already
        names these, `_adopt_gap_symbols` being fill-gaps-only.

        Then the one per-CPU frame step, right after the last per-CPU tier this
        leg runs: on an architecture whose profile carries link VAs, every
        offset this tier and step 5.4d left classed `PERCPU_OFFSET` is rebased
        onto one established `__per_cpu_start`, or all are dropped under one
        warning. Run whether or not the BTF carries the section, so the carve's
        per-CPU exports are settled even without one. A step of its own rather
        than the tier's tail, so neither leg's settle hides inside a tier.

        Neither of those two reads memory nor needs a slide, but both need the
        architecture to ask whether `__per_cpu_start` is a kernel VA, so they
        are guarded on it -- the same `arch is not None` guard as steps
        5.4b-5.4d, which used to be a separate block of its own.
        """
        _resolve_explicit_arch(config)
        with MemoryDump(dump_path) as dump:
            found = self._discover(dump_path, dump, config, result, clock)
            if (types := self._btf_types(dump, found, config, result, clock)) is None:
                return
            frame = self._kallsyms_frame(dump, arch := found.arch, types, config, result, clock)
            if arch is not None:
                frame = self._note_and_hardware(dump, arch, frame, config, result, clock)
                clock.begin("ksymtab")
                symbols, classes = frame.table.symbols, frame.table.classes
                self._merge_ksymtab(
                    result,
                    dump,
                    arch,
                    config,
                    symbols,
                    frame.kaslr_shift,
                    classes=classes,
                    percpu=types.percpu,
                    require_suppliable=True,
                )
                verify = config.verify_data_symbol_recovery
                _merge_percpu_datasec(result, arch, symbols, classes, types.percpu, verify=verify)
                _resolve_percpu_frame(result, arch, symbols, classes, types.percpu, verify=verify)
            anchored = self._symbol_tiers(dump, arch, types, frame, config, result, clock)
            self._emit_btf_profile(dump, types, anchored, config, result, clock)

    def _symbol_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Anchored:
        """Steps 5.4f-5.9: every symbol tier after the per-CPU step, then the layout check."""
        self._pre_synthesis_tiers(dump, arch, types, frame, config, result, clock)
        demand = _data_symbol_demand(
            frame.table.symbols, arch, result.kernel_version, types.witness
        )
        init_task = self._init_task_stage(dump, arch, types, frame, demand, config, result, clock)
        self._data_symbol_stage(dump, arch, types, frame, demand, init_task, config, result, clock)
        self._banner_va_stage(arch, frame, init_task, result)
        self._post_synthesis_tiers(dump, arch, types, frame, init_task, config, result, clock)
        _record_btf_leg_library_view(result, dump, arch, types, frame, init_task)
        return self._layout_check(dump, arch, types, frame, init_task, result, clock)

    def _pre_synthesis_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Steps 5.4f-5.6: DATASEC globals, the banner revalidation, the research tier.

        Step 5.4f: place whole-image DATASEC globals (pahole `global_var`),
        anchored on the names gathered so far. After the per-CPU tier so its
        offsets are classed and kept out of the anchors; a dict check and
        nothing more on every current kernel.

        Step 5.5 (A10): Revalidate banner against BTF/kallsyms anchors. On
        ARM64 or when stale banners are in page cache, the highest-confidence
        banner may be >128 MB from .rodata anchors. If a closer candidate
        exists, switch to it.

        Step 5.6: Run research algorithms if enabled.
        """
        table = frame.table
        _merge_datasec_globals(result, table.symbols, table.classes, types.table)
        clock.begin("banner_revalidate")
        self._revalidate_banner_proximity(
            result,
            types.results,
            frame.kallsyms_results,
            symbols=table.symbols,
            arch=arch,
            kaslr_shift=frame.kaslr_shift,
        )
        run_research_tier(
            dump,
            arch,
            config,
            result,
            clock,
            btf_table=types.table,
            symbols=table.symbols,
            symbol_classes=table.classes,
        )

    def _init_task_stage(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        demand: Demand,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> InitTaskResult | None:
        """Synthesize init_task VA if absent from kallsyms, or None when not attempted.

        CONFIG_KALLSYMS_ALL=n kernels lack data symbols like init_task. Vol3
        requires init_task to walk the process list.

        Normally a fallback, computed only when kallsyms has no init_task. It
        is computed anyway when some other synthesizable symbol is missing,
        because it is the anchor every recovery below is positioned by and
        gating it on `init_task` alone silently denied a recovery to any dump
        whose kallsyms happened to carry that one name. Under verification it
        is computed regardless, because the whole point of verifying is to run
        the recoveries on the dumps where kallsyms already knows the answer
        they should produce.

        The R25 bound needs *some* statement of where text starts, hence
        `text_base`. When kallsyms supplied `_stext` this is ignored; when it
        did not, it is the only thing standing between the guard and
        `arch.is_kernel_va()`.
        """
        if arch is None or not (
            not demand.init_task_known or demand.absent or _forces_synthesis(config)
        ):
            return None
        clock.begin("init_task_synthesis")
        t0 = time.monotonic()
        symbols, kaslr_shift = frame.table.symbols, frame.kaslr_shift
        init_task_result = synthesize_init_task_va(
            dump,
            arch,
            kaslr_shift,
            symbols,
            btf_table=types.table,
            text_base=_hardware_anchor_text_base(result, kaslr_shift),
        )
        absorb_init_task_anchor(
            result, symbols, init_task_result, init_task_known=demand.init_task_known
        )
        result.timings["init_task_synthesis"] = time.monotonic() - t0
        return init_task_result

    def _data_symbol_stage(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        demand: Demand,
        init_task: InitTaskResult | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Synthesize data symbols via pointer-following from init_task.

        When CONFIG_KALLSYMS_ALL=n, data symbols like init_files are absent
        from kallsyms. Vol3 ARM64 automagic requires init_files (ASLR shift)
        and swapper_pg_dir (DTB).

        `swapper_pg_dir` is a special case and the older wording here got it
        wrong: on x86_64 it is absent from kallsyms *always*, not only under
        CONFIG_KALLSYMS_ALL=n, because `#define swapper_pg_dir init_top_pgt` is
        a preprocessor alias and emits no entry at any config. The alias step
        supplies its value; the `needed` exclusion is what keeps this recovery
        deriving it anyway. We follow pointers: init_task.files -> init_files,
        init_task.active_mm -> init_mm -> pgd -> swapper_pg_dir,
        init_task.nsproxy -> nsproxy.net_ns -> init_net. Also scans .data near
        init_task for the modules list_head.

        What is needed is asked of the module that produces them, rather than
        restated here. The literal that used to sit here named five symbols
        and was never updated when the synthesis learned three more, so those
        three were skipped on every dump whose kallsyms already carried the
        older five. Aliased names stay in `needed` -- see
        `_symbols_needing_recovery` for why. It also keeps
        `KALLSYMS_PRE_MERGE_KEY` ("what kallsyms already had") honest:
        recording an alias there would invert the provenance that stamp exists
        to make legible. The two scopes `needed` comes in are described on
        `SynthesisDemand`.

        With no synthesis to name the forced carve's table, the carve is
        recorded on its own; see `_record_forced_hardware_carve`.
        """
        symbols, aliased = frame.table.symbols, frame.table.aliased
        if init_task is None or types.table is None:
            _record_forced_hardware_carve(result, symbols)
            return
        demanded = synthesis_demand(
            symbols,
            aliased,
            arch,
            kernel_version=demand.running_release,
            btf_table=types.witness,
        )
        if demanded.needed or _forces_synthesis(config):
            assert arch is not None  # guaranteed by init_task gate
            self._synthesize_data_symbols(
                dump,
                arch,
                types.table,
                frame,
                demand,
                init_task,
                config,
                result,
                clock,
                demanded=demanded,
            )

    def _synthesize_data_symbols(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        btf_table: BTFTypeTable,
        frame: KernelFrame,
        demand: Demand,
        init_task: InitTaskResult,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        *,
        demanded: SynthesisDemand,
    ) -> None:
        """Run the data-symbol synthesis and absorb what it found, refused and warned.

        The refusals are published by reference before the synthesis runs (see
        `publish_pre_merge_oracle`), and the timing is recorded only when the
        synthesis returns.

        The warning sink carries a symbol the synthesis deliberately withheld,
        which the returned dict cannot express -- an absent key reads the same
        as a symbol never looked for. Asked for only when `modules` is
        genuinely missing, because the scan runs whether or not it is needed
        and a kernel whose kallsyms already supplied `modules` must not be told
        the symbol it has was refused.
        """
        clock.begin("data_symbol_synthesis")
        t0 = time.monotonic()
        symbols = frame.table.symbols
        symbol_refusals = publish_pre_merge_oracle(result, symbols, demanded)
        synthesis_warnings: list[str] = []
        synthesis_symbols = synthesis_symbol_view(
            result,
            symbols,
            arch,
            config,
            symbol_table_present=demand.symbol_table_present,
        )
        seek_hardware_tables = _seeks_hardware_tables(result, arch, symbols, config)
        data_syms = self._call_data_symbol_synthesis(
            dump,
            arch,
            init_task,
            frame.kaslr_shift,
            btf_table,
            config,
            result,
            warnings=synthesis_warnings,
            refusals=symbol_refusals,
            needed=demanded.needed,
            symbols=synthesis_symbols,
            seek_tables=seek_hardware_tables,
        )
        absorb_data_symbols(result, symbols, data_syms, symbol_refusals, synthesis_warnings)
        result.timings["data_symbol_synthesis"] = time.monotonic() - t0

    def _call_data_symbol_synthesis(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        init_task: InitTaskResult,
        kaslr_shift: int,
        btf_table: BTFTypeTable,
        config: PakunodaConfig,
        result: PipelineResult,
        *,
        warnings: list[str],
        refusals: dict[str, str],
        needed: frozenset[str],
        symbols: Mapping[str, int] | None,
        seek_tables: bool,
    ) -> dict[str, int]:
        """The `synthesize_data_symbols` call itself, with what each input is for.

        *needed*: `SynthesisDemand.needed`; see that record for why the
        caller passes it.

        ``vmcoreinfo``: the kernel's own `kimage_voffset` and `PHYS_OFFSET` beat
        the ones inferred from init_task and from the dump's physical extents,
        and its module/vmalloc bounds are what let the translator recognise an
        address it must decline rather than mistranslate.

        *symbols*: de-shifted, because that is the frame everything downstream
        of `apply_report` holds. The table fingerprints need `_etext` for their
        bound and the `sock_*` text symbols for their expected contents; the
        pointer chains ignore this entirely. None, not the dict, when no tier
        supplied a symbol table. `synthesize_data_symbols` distinguishes the
        two: None means "not attempted, and here is why"
        (`FINGERPRINTS_NO_SYMBOLS_WARNING`), while a dict means "attempted".
        Passing the dict unconditionally made the refusal unreachable, so a
        `CONFIG_KALLSYMS=n` kernel -- the one regime where the fingerprints
        genuinely cannot be run -- was told its fingerprints had missed.
        `symbol_table_present` rather than `bool(symbols)` because by this
        point the init_task synthesis may have written the one key that makes
        an empty table look populated.

        ``inferred_va_bits``: the width the de-shift's winning link base
        implied, published by `apply_report`. Read back out of metadata rather
        than from the report itself, which is bound inside the kallsyms stage
        and does not exist on every path through it. Used only where
        vmcoreinfo published no width -- which on an Android GKI kernel is
        every dump, since it writes no note at all.

        ``hardware_anchor``: the CPU-mandated table carve, whose own address is
        `idt_table`. Passed straight through rather than reduced to a text base
        as `_hardware_anchor_text_base` does for the R25 bound: that helper
        answers "where does text start", and this recovery asks "where is the
        table itself", which is a different field of the same result and is
        exact where the text base is rounded. None on every run where
        `_maybe_carve_hardware_anchor` declined the sweep, which the synthesis
        reports as an abstention rather than a miss.

        ``carve_hardware_anchor``: the table-only sweep, deferred: the
        synthesis tries the `idt_descr` pointer route first and calls this
        only when that route is silent. None where nothing asks for the table
        -- see `_on_demand_table_carver`.

        ``ksymtab_values`` and ``ksymtab_table_va``: runtime frame, both:
        `facts.symbols` is the carve's pre-de-shift reading (`_merge_ksymtab`
        de-shifts a copy for adoption), and the table VA is its physical start
        plus the same image delta. They only gate the page-table text extent;
        None without a named carve.
        """
        ksymtab = result.ksymtab
        return synthesize_data_symbols(
            dump,
            arch,
            init_task,
            kaslr_shift,
            btf_table,
            warning_sink=warnings,
            refusal_sink=refusals,
            needed=needed,
            vmcoreinfo=result.vmcoreinfo,
            symbols=symbols,
            inferred_va_bits=inferred_va_bits(result.metadata),
            kernel_version=result.kernel_version or None,
            hardware_anchor=result.hardware_anchor,
            carve_hardware_anchor=self._on_demand_table_carver(
                dump,
                arch,
                result,
                seek_tables=seek_tables,
            ),
            seek_hardware_tables=seek_tables,
            metadata_sink=result.metadata,
            force_proc_net=config.forces("proc-net"),
            force_timekeeping=config.forces("synthesis"),
            ksymtab_values=None if ksymtab is None else tuple(ksymtab.symbols.values()),
            ksymtab_table_va=None if ksymtab is None else ksymtab.runtime_table_va,
        )

    @staticmethod
    def _banner_va_stage(
        arch: ArchDefinition | None,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        result: PipelineResult,
    ) -> None:
        """Synthesize linux_banner VA if kallsyms missed it.

        Vol3 ARM64 automagic uses linux_banner.address to compute VA_BITS:
        va_bits = (addr ^ (2^64 - 1)).bit_length() + 1. With address=0 this
        gives VA_BITS=65 → translation fails. We compute the real VA from the
        banner's physical scan address + the kernel-image VA-to-PA delta from
        init_task.

        Complication: the dump may contain multiple copies of the banner string
        (dmesg log buffer, /proc/version, loaded modules).  Only the copy in
        the kernel image's .rodata section has the correct VA.  We identify it
        by checking that phys + delta lands in the kernel-image VA range
        (≥ 0xffff_8000… on ARM64 VA_BITS=48).

        The width is not optional here. The floor test this function used to
        apply became a full window test, which fails closed where the old one
        failed open: without a width a 39-bit ARM64 kernel is measured against
        the 48-bit window, every banner copy lands outside it, and the function
        returns address 0 -- the exact value this step exists to avoid. The
        release is the generation half of the same key, and picks between the
        128 MiB and 2 GiB module regions that move the window.

        Only a real VA is stored. `compute_banner_va` returns 0 when it finds
        no kernel-image copy, and a stored 0 is worse than no entry at all:
        `adopt_gap_symbols` keys on name presence, so the zero shadows the
        /boot/System.map tier below -- which does carry `linux_banner` -- and
        the layout-anomaly gate (`_check_and_omit_layout_anomalies`) then
        deletes the zero anyway, leaving the profile with neither. Measured:
        with `{"linux_banner": 0}` in hand, `adopt_gap_symbols` adopts nothing
        and `unsatisfied_required_symbols` reports the name as satisfied.
        """
        symbols = frame.table.symbols
        if not result.banner_bytes or "linux_banner" in symbols:
            return
        banner_va = compute_banner_va(
            result.scan_results,
            result.banner_bytes,
            init_task,
            arch,
            frame.kaslr_shift,
            va_bits=inferred_va_bits(result.metadata),
            kernel_version=result.kernel_version or None,
        )
        if banner_va:
            symbols["linux_banner"] = banner_va
        else:
            LOGGER.debug(
                "Not storing linux_banner: no kernel-image copy of the "
                "banner was located, and a zero would shadow the "
                "later gap-filling tiers"
            )

    def _post_synthesis_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Steps 5.8b-5.8b'''': the kallsyms anchors, the System.map tiers, aliases, objects.

        Step 5.8b: publish the kallsyms tables the scan located. Placed after
        the banner synthesis and not before it, because the kernel-image delta
        these addresses are computed with is measured against `linux_banner`
        -- so a dump whose kallsyms omitted the banner gains the anchors from
        the VA just synthesized for it. Gap-filling only: a kernel whose
        kallsyms does name these keeps its own answer, and the two are
        cross-checked where both exist.

        Not a recovery, despite sitting among them: the decode had to find
        every one of these tables to expand a single symbol name, so this
        publishes a measurement rather than making a new one, and it costs no
        further scan. It exists because `scripts/kallsyms.c` omits the whole
        `kallsyms_*` family from the table it generates on older kernels, which
        leaves `linux.kallsyms.Kallsyms` unusable on every profile built from
        one. A scan that found no table has nothing to publish and no metadata
        to read, hence the guard: a refusal that was never attempted is not
        worth reporting.

        The alias pass after the System.map tiers is not redundant with the
        call inside the kallsyms stage, which is the only place aliasing used
        to happen. That step is skipped entirely when the kallsyms scan finds
        nothing or returns a non-dict -- and on exactly that path the two tiers
        since then can still supply `init_top_pgt` (x86_64 kernels emit
        `VMCOREINFO_SYMBOL(init_top_pgt)`, and a /boot/System.map carries it as
        a real `nm` entry) while NEITHER can ever supply `swapper_pg_dir`, for
        the same reason kallsyms cannot: a `#define` emits no symbol. Without
        this second pass the page table walker is starved on precisely the
        dumps that need it most.

        On the normal path this is a no-op: `_apply_symbol_aliases` fills gaps
        only, so every target is already present and nothing is reported.
        Merged in place rather than reassigned because
        `result.metadata[SYMBOL_ALIASES_KEY]` holds a *reference* to this same
        dict -- verified: it is stored, never copied -- so `.update()` keeps the
        published record correct and a rebinding would silently leave it
        stale.
        """
        symbols = frame.table.symbols
        if frame.kallsyms_results:
            merge_kallsyms_anchors(
                dump,
                arch,
                frame.kallsyms_results[0].metadata,
                symbols,
                settled_banner_phys(result),
                result,
            )
        if arch is not None:
            self._system_map_tiers(dump, arch, frame, config, result, clock)
        frame.table.aliased.update(_apply_symbol_aliases(symbols, arch))
        assert arch is not None
        self._post_merge_object_tiers(dump, arch, types, frame, init_task, config, result)

    def _system_map_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Steps 5.8c-5.8d: a stale /boot/System.map in the page cache, then its residue.

        Step 5.8c: consult a stale /boot/System.map left in the page cache.
        This is the lowest-priority symbol-filling tier and it runs last of all
        -- after kallsyms, vmcoreinfo, the pointer-following recoveries and the
        banner synthesis -- so it only ever adopts names nothing else could
        supply. That ordering is not cosmetic, and it is not where this call
        first sat.

        Merging it earlier, beside `_merge_vmcoreinfo`, was measurably wrong
        twice over. It pre-empted the pointer-following recoveries instead of
        backing them up, so on a `CONFIG_KALLSYMS_ALL=n` kernel the structural
        `module_kset` recovery would not run at all; and because
        `kallsyms_symbols_pre_merge` is stamped further up, every symbol this
        tier supplied was then recorded as having come from kallsyms --
        inverting the provenance this tier exists to make legible. The corpus
        gate caught both at once: `module_kset` on `debian-12-arm64`, the one
        dump in twenty that gains a working plugin from a structural recovery,
        flipped from `recovered_new` to `reproduced`, and corpus-wide
        `recovered_new` fell to zero -- with every address still correct, every
        failure axis still empty and no test failing. Nothing but the gate saw
        it.

        The cost gate still reads *symbols* as everything before it left it, so
        a dump with no remaining gap skips the full-dump scan.

        Step 5.8d: the per-page-verified residue tier, last of all so it only
        fills what every verified recovery before it left open.
        """
        symbols = frame.table.symbols
        clock.begin("system_map")
        self._merge_page_cache_system_map(result, dump, arch, config, symbols)
        clock.begin("system_map_residue")
        self._merge_system_map_residue(
            result,
            dump,
            arch,
            config,
            symbols,
            frame.kallsyms_results,
            frame.kaslr_shift,
        )

    def _post_merge_object_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> None:
        """Steps 5.8b-5.8b'''' on the merged table: proc_net, timekeeping, static, text, etext.

        Step 5.8b: the /proc/net objects Volatility's check_afinfo reads on
        >= 4.18, when the merged table still lacks one -- typically a
        CONFIG_KALLSYMS_ALL=y kernel with ipv6 or af_packet as a module, where
        the synthesis never runs. Below the alias pass so x86_64's
        `swapper_pg_dir` (an alias of `init_top_pgt`) can anchor the walk.

        Step 5.8b': the core timekeeper (`linux.boottime`'s anchor) when the
        merged table names neither `tk_core` nor `timekeeper_data` and the
        synthesis, whose own step decides the group, never ran.

        Step 5.8b'': R242's optional static objects (prog_idr, the tty and
        keyboard heads, the ftrace pair, the sched classes) the merged table
        lacks while the synthesis, whose own step decides them, never ran. A
        set check first, so a complete table costs nothing.

        Step 5.8b''': R243's `_text`, which KALLSYMS_ALL=n drops while keeping
        `_stext`; last, so `_stext` and `_end` are final.

        Step 5.8b'''': `_etext`, which KALLSYMS=n drops; read off
        core_kernel_text's bound compares, after `_stext` is final.
        """
        tier_inputs = (
            result,
            dump,
            arch,
            frame.table.symbols,
            types.table,
            frame.kaslr_shift,
            init_task,
        )
        self._merge_proc_net_objects(*tier_inputs, forced=config.forces("proc-net"))
        self._merge_timekeeping_objects(*tier_inputs)
        self._merge_static_objects(*tier_inputs)
        self._merge_text_symbol(*tier_inputs)
        self._merge_etext_symbol(*tier_inputs)

    def _layout_check(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Anchored:
        """Step 5.9: check the assembled table against each symbol's class, drop what it convicts.

        The DATASEC's own `size` bounds the per-CPU class where
        `__per_cpu_start`/`__per_cpu_end` are absent, which is the regime whose
        per-CPU symbols came from BTF in the first place. Measured agreement on
        the target build: 184,104, which is `__per_cpu_end` (`0x2cf28`)
        exactly. The check returns a new table, which the anchored frame
        carries from here on.
        """
        assert arch is not None
        clock.begin("layout_anomalies")
        table = frame.table
        symbols = self._check_and_omit_layout_anomalies(
            result,
            dump,
            arch,
            table.symbols,
            classes=table.classes,
            percpu_span=None if types.percpu is None else types.percpu.size,
            kaslr_shift=frame.kaslr_shift,
        )
        frame = replace(frame, table=replace(table, symbols=symbols))
        return Anchored(frame, init_task, arch)

    def _kallsyms_frame(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> KernelFrame:
        """Step 5: Scan for kallsyms and settle the frame the symbol table is kept in.

        BTF candidate offsets are additional search anchors besides the banner
        hints. On ARM64 with full physical KASLR the canonical .rodata can sit
        hundreds of MB away from any non-canonical banner copy, so banner hints
        alone miss kallsyms. The vmlinux BTF blob is unambiguous and co-located
        with kallsyms in .rodata, so it's a much stronger anchor.

        `BTFHint`s, not offsets: both the *rank* -- kernel-sized blobs lead,
        because a small program BTF is a real BTF blob and a useless kallsyms
        anchor -- and the *bound* are applied by `KallsymsScanner`, the one
        place every hint source converges. The rank used to be applied here,
        which left the WS8 leg and `profile_selector` truncating in confidence
        order (R162); `btf_results` is already confidence-sorted and the
        scanner's sort is stable, so that order still decides within each size
        group.

        `ScanTimeoutError` is re-raised ahead of the `PakunodaError` arm
        because it is a `ScanError` and would otherwise be caught there. It is
        not a scan failure: the scan was working when the run ran out of time
        it had been given. Downgrading it to a warning let the run continue to
        emit a profile with no symbols, reporting the deadline as "Kallsyms
        scan failed" and `timed_out` as False -- the exact outcome `_RunClock`
        exists to prevent. This is the only broad handler in `_execute` that
        wraps a scan the clock is passed to; the BTF leg has none. Any other
        `PakunodaError` leaves the run with what `_KallsymsProgress` had settled.

        `SYMBOL_ALIASES_KEY` is written unconditionally, including the empty
        case: see SYMBOL_ALIASES_KEY. Outside the guarded scan rather than
        beside the alias step so a run whose kallsyms scan found nothing still
        records the state explicitly, the way `VMCOREINFO_ADOPTED_KEY` does.

        The table then settles which banner copy the run holds
        (`settle_banner_copy`, exact ``task_struct.comm`` from BTF), before
        `_note_and_hardware` and `_merge_ksymtab` read it as their banner hint
        and delta. A10 runs later and finds the vetted copy already held.
        """
        if arch is not None:
            self._settle_kallsyms_directing_note(result, dump, arch, config, clock)
        clock.begin("kallsyms")
        banner_hints = _banner_hints_per_version(banner_scans(result))
        btf_phys_hints = [btf_hint(scan) for scan in types.results]
        progress = _KallsymsProgress()
        t0 = time.monotonic()
        try:
            self._scan_btf_leg_kallsyms(
                dump, arch, config, result, clock, progress, banner_hints, btf_phys_hints
            )
        except ScanTimeoutError:
            raise
        except PakunodaError as e:
            result.warnings.append(f"Kallsyms scan failed: {e}")
            LOGGER.warning("Kallsyms failed: %s", e)
        result.timings["kallsyms"] = time.monotonic() - t0
        result.metadata[SYMBOL_ALIASES_KEY] = progress.aliased
        frame = progress.frame()
        comm_offset = _known_comm_offset(types.table, None)
        settle_banner_copy(result, dump, frame.table.symbols, comm_offset=comm_offset)
        return frame

    def _scan_btf_leg_kallsyms(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        progress: _KallsymsProgress,
        banner_hints: list[int],
        btf_phys_hints: list[BTFHint],
    ) -> None:
        """The guarded body of step 5: scan, then adopt the best table into *progress*.

        The release decides between ARM64 link bases that are 2 GB apart and
        otherwise indistinguishable. It is set by `_discovery_wave`, long
        before this scan; note that `_revalidate_banner_proximity` may later
        replace it, so the scan result records the version the decision used
        in `base_kernel_version` rather than leaving it to be re-derived from
        `result.kernel_version` afterwards.
        """
        kallsyms_scanner = KallsymsScanner(
            banner_phys_hints=banner_hints,
            btf_phys_hints=btf_phys_hints,
            kernel_version=result.kernel_version,
            vmcoreinfo_note=vmcoreinfo_note_hint(result),
            **running_kernel_hints(result),
        )
        if kallsyms_scanner.can_run(dump, arch):
            progress.kallsyms_results = kallsyms_scanner.scan(dump, arch, config, clock)
            result.scan_results.extend(progress.kallsyms_results)
            if progress.kallsyms_results:
                self._adopt_btf_kallsyms(dump, arch, config, result, clock, progress)
            else:
                result.warnings.append("Kallsyms not found. ISF will lack symbol addresses.")

    def _adopt_btf_kallsyms(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        progress: _KallsymsProgress,
    ) -> None:
        """Adopt the best kallsyms table: its provenance, its symbols, their aliases.

        The provenance records which path located the table: the vmcoreinfo
        note or the memory search (and why not the note).

        The symbols are copied, not aliased. The scan's ``symbols`` *is* the
        scan result's own metadata dict, and the alias step is the first thing
        in this pipeline that would write into the table before
        `deshift_and_report` replaces it with a fresh dict. Writing
        `swapper_pg_dir` back into the scan result would make
        `ScanResult.metadata["symbols"]` -- the record of what kallsyms
        actually decoded -- claim a name kallsyms cannot contain, which is the
        same provenance inversion `KALLSYMS_PRE_MERGE_KEY` exists to prevent
        one level up.

        Supply the names the kernel defines as other symbols before asking
        what is still missing -- otherwise x86_64 reports `swapper_pg_dir` on
        every dump, since `#define swapper_pg_dir init_top_pgt` emits no
        kallsyms entry and no scan can ever find it.

        Here specifically, and not a line later: at this point the table is
        still the raw pre-de-shift table, and the very next step hands the
        whole dict to `deshift_and_report`. Alias and source therefore go
        through one de-shift with one shift, and cannot end up expressed in
        different frames -- which is exactly what would happen if the alias
        were written after that call.
        """
        best = progress.kallsyms_results[0]
        _warn_if_not_running_kernel_table(result, best)
        result.metadata[KALLSYMS_TABLE_PROVENANCE_KEY] = best.metadata.get(
            KALLSYMS_TABLE_PROVENANCE_KEY
        )
        syms = best.metadata.get("symbols", {})
        if not isinstance(syms, dict):
            return
        progress.symbols = dict(syms)
        LOGGER.info("Found %d kallsyms symbols", len(progress.symbols))
        progress.aliased = _apply_symbol_aliases(progress.symbols, arch)
        _warn_unsatisfied_required_symbols(progress.symbols, arch, result.kernel_version)
        if arch is not None:
            self._deshift_btf_kallsyms(dump, arch, config, result, clock, progress, best)

    def _deshift_btf_kallsyms(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        progress: _KallsymsProgress,
        best: ScanResult,
    ) -> None:
        """De-shift KASLR: Vol3 expects un-randomized addresses.

        Anomalies are not reported here: step 5.9 checks the merged table, a
        superset of these symbols, so reporting at both points would emit
        every anomaly twice.

        Step 5.4a: read the note early, but only to ask it one question.
        `_early_note_slide` owns the step and the whole safety argument for
        pulling the sweep forward; this branch and its no-BTF twin are its two
        callers. The symbols it is handed are byte-identical to the filter
        5.4b applies, because it is that filter; see `_unaliased_symbols` and
        property (b) of the helper.
        """
        note_slide: int | None = None
        if base_frame_is_link(best.metadata):
            candidates, note_slide = self._early_note_slide(
                result,
                dump,
                arch,
                config,
                clock,
                symbols=_unaliased_symbols(progress.symbols, progress.aliased),
                kallsyms_metadata=best.metadata,
            )
            progress.vmcoreinfo_candidates = candidates
        report = deshift_and_report(
            progress.symbols,
            arch,
            best.metadata,
            link_frame_slide=note_slide,
        )
        apply_report(result, report)
        progress.symbols = report.symbols
        progress.classes.update(report.symbol_classes)
        progress.kaslr_shift = report.kaslr_shift

    def _note_and_hardware(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> KernelFrame:
        """Steps 5.4b-5.4c: the kernel's own note, the run's slide, the hardware anchor.

        Step 5.4b: consult the note the kernel wrote about itself.

        Runs unconditionally -- there used to be a cost gate here ("skip when
        kallsyms left nothing missing"), but it was a category error: this
        scan's product is layout facts (kimage_voffset, PHYS_OFFSET, VA_BITS,
        ...), not only symbols, and a symbol-completeness predicate cannot see
        facts that are not symbols. See `_merge_vmcoreinfo`'s docstring for the
        measured collapse that gating it caused. Roadmap R34. The candidates
        handed over are step 5.4a's when it ran, None otherwise; see
        `_merge_vmcoreinfo`'s `candidates` parameter.

        Step 5.4b': adopt the note's slide when kallsyms had none.

        `kaslr_shift` is this branch's statement of which frame the run is
        reasoning in, and until here only the kallsyms de-shift could set it.
        Under `CONFIG_KALLSYMS=n` it therefore stays zero while
        `_merge_vmcoreinfo` has just filled `symbols` with link-frame addresses
        -- `select_vmcoreinfo` subtracts the note's `KERNELOFFSET` from
        everything it adopts. Every candidate carved from memory content below
        is a runtime VA de-shifted by `kaslr_shift`, so a zero slide leaves the
        two halves one KASLR slide apart and they collide wherever they are
        compared: the R25 `_stext` bound reads a correct `init_task` as 194 MiB
        further from `_stext` than it is and rejects the only right answer in
        the dump.

        `_established_kaslr_slide` returns the kallsyms slide unchanged
        whenever there is one and never answers with zero, so this speaks only
        for the dump that has no other source.

        Step 5.4b'': say so in the run's own metadata.

        The slide settles which frame this branch reasons in, and until now
        that conclusion lived only in a local. The de-shift published its
        *reading* through `apply_report` and the note published its
        `KERNELOFFSET`, but nothing turned either into the run's answer, so
        `extract --json` reported no slide for every BTF-leg dump -- including
        ones that measured a real one (`ubuntu2204` 0x8800000, `tumbleweed`
        0x2fc00000).

        Placed *after* `_merge_vmcoreinfo` rather than beside the de-shift,
        because the second rung reads `result.vmcoreinfo` and that field is
        assigned by the merge: hoisting this to the `apply_report` call at step
        5.4 would leave the note rung permanently starved on this branch. It
        runs before 5.4c and 5.4d for the same reason the no-BTF branch
        publishes before its donor leg -- a consumer must never read the key
        before it is written -- although neither of those two reads it today;
        both take the `kaslr_shift` local instead.

        This also reaches the emitted ISF: the BTF branch stamps
        `stamp_reconstructed_provenance`, which since R166 ends on
        `_stamp_kaslr_slide` and so reads whatever this publishes.

        Step 5.4c (Ladder C on the BTF branch): the profile-free hardware
        anchor. Placed after the note, not before it, so the first cost gate
        declines on a `KERNELOFFSET` the note just supplied. It sees that
        offset as `kaslr_shift` rather than as a note: step 5.4b' has already
        folded it in, and `_established_kaslr_slide` answers from `kaslr_shift`
        before it ever looks at the note.

        BTF describes types; it says nothing about where the kernel was
        loaded. A kernel with `CONFIG_DEBUG_INFO_BTF=y` and `CONFIG_KALLSYMS=n`
        therefore arrives here with a full type table and no `_stext` at all,
        and until now the only carve that could supply one lived on the branch
        this dump does not take. The gates inside keep the ordinary
        BTF+kallsyms dump from paying for the sweep.
        """
        table = frame.table
        clock.begin("vmcoreinfo")
        self._merge_vmcoreinfo(
            result,
            dump,
            arch,
            config,
            table.symbols,
            aliases=table.aliased,
            deadline=clock,
            candidates=frame.vmcoreinfo_candidates,
        )
        kaslr_shift = frame.kaslr_shift
        established_slide = self._established_kaslr_slide(kaslr_shift, result.vmcoreinfo)
        if established_slide is not None:
            kaslr_shift = established_slide
        self._publish_kaslr_slide(result)
        self._maybe_carve_hardware_anchor(
            dump,
            arch,
            result,
            table.symbols,
            kaslr_shift,
            clock,
            forced=config.forces("hardware"),
        )
        return replace(frame, kaslr_shift=kaslr_shift)

    def _discover(
        self,
        dump_path: Path,
        dump: MemoryDump,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Discovery:
        """Steps 1.5-2.5: viability, the discovery wave, the running kernel, Mode A.

        Opens with the one line that reports the dump just opened.

        Step 2.1: when RAM holds more than one kernel release, ask the
        running kernel's own vmcoreinfo note which one is live, before
        anything downstream anchors on the banner.
        """
        LOGGER.info("Opened dump: %s (%d bytes)", dump_path, len(dump))
        # Step 1.5: Does this dump hold any memory content?
        _check_dump_viability(dump, config, result, clock)
        # Step 2: Discovery wave — banner + DTB + arch detection
        clock.begin("discovery_wave")
        t0 = time.monotonic()
        arch = self._discovery_wave(dump, config, result, clock)
        result.timings["discovery_wave"] = time.monotonic() - t0
        result.architecture = arch
        if arch is not None:
            arch = self._settle_running_kernel(result, dump, arch, config, clock)
            result.architecture = arch
        # Step 2.5: Run Mode A (ACCELERATE) research if enabled
        return Discovery(arch, research_accelerate(dump, arch, config, result, clock))

    def _btf_types(
        self,
        dump: MemoryDump,
        found: Discovery,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> BtfTypes | None:
        """Steps 3-4: the run's type table, or None once another leg has finished the run.

        With no BTF blob at all the no-BTF legs run, and when none of them
        completes the run the terminal error states what was observed, not a
        cause nothing measured. "The kernel may not have
        CONFIG_DEBUG_INFO_BTF=y" was asserted from a single fact -- no BTF
        blob -- and was wrong for every dump whose capture, not whose kernel,
        was the problem. The pre-flight catches the one repeated page; a
        placeholder that varies per frame still arrives here, and so does any
        BTF-less kernel the fallbacks miss for an unrelated reason. The
        surrounding evidence separates them, so report it.

        The per-CPU section BTF describes is resolved here, once, for the three
        places that consume it: the ``__ksymtab`` carve reads its `size` and
        `variables` to name the per-CPU exports it can otherwise only count,
        step 5.4e adopts the variables themselves as symbols, and step 5.9 uses
        the `size` to bound the per-CPU class. Resolved with the table rather
        than beside the first of those so that all three see one value however
        the branches fall -- and it is None whenever the blob carries no such
        DATASEC, including the Mode C `ResearchTypeTable`, which has none by
        construction.

        The BTF witness excuses a name only where the table is real BTF; a
        structural (research) table answers no `get_by_name`.
        """
        arch, banner_hints = found.arch, btf_banner_hints(result)
        scan = self._scan_btf(dump, arch, config, result, clock, banner_hints, found)
        if not scan:
            if not self._run_no_btf_legs(dump, arch, config, result, clock):
                result.errors.append(_no_btf_diagnosis(result, config))
            return None
        scan, parsed = self._parse_btf(dump, arch, config, result, clock, scan, banner_hints, found)
        btf_table = select_btf(parsed, result)
        if not parsed:
            btf_table = self._types_without_parsed_btf(dump, arch, config, result, clock)
            if btf_table is None:
                return None
        witness = btf_table if isinstance(btf_table, BTFTypeTable) else None
        return BtfTypes(scan, btf_table, witness, _percpu_datasec(btf_table))

    def _scan_btf(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        banner_hints: list[int],
        found: Discovery,
    ) -> list[ScanResult]:
        """Step 3: Scan for BTF (skipped if --no-btf / skip_btf)."""
        btf_results: list[ScanResult] = []
        if not config.skip_btf:
            clock.begin("btf_scan")
            t0 = time.monotonic()
            btf_scanner = BTFScanner(
                banner_phys_hints=banner_hints,
                narrowed_scan_regions=(found.narrowed_regions if found.narrowed_regions else None),
            )
            btf_results = btf_scanner.scan(dump, arch, config, clock)
            result.scan_results.extend(btf_results)
            result.timings["btf_scan"] = time.monotonic() - t0
        else:
            LOGGER.info("BTF scanning skipped (--no-btf mode)")
        return btf_results

    def _parse_btf(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        btf_results: list[ScanResult],
        banner_hints: list[int],
        found: Discovery,
    ) -> tuple[list[ScanResult], list[_ParsedBTF]]:
        """Step 4: Parse BTF — try candidates in confidence order.

        A failed parse may be a decoy that ended the scan early; see
        `_rescan_btf_after_parse_failure`. Healthy runs never enter this.
        Returns the candidates as the re-scan left them and those that parsed.
        """
        clock.begin("btf_parse")
        t0 = time.monotonic()
        endianness = arch.endianness if arch else Endianness.LITTLE
        parser = BTFParser(endianness=endianness)
        parsed_candidates = _parse_btf_candidates(parser, btf_results, result)
        result.timings["btf_parse"] = time.monotonic() - t0
        if _btf_parse_needs_rescan(btf_results, parsed_candidates):
            fresh, fresh_parsed = self._rescan_btf_after_parse_failure(
                dump,
                arch,
                config,
                result,
                clock,
                parser,
                tried=btf_results,
                banner_hints=banner_hints,
                narrowed_scan_regions=found.narrowed_regions,
            )
            btf_results = _btf_results_after_rescan(btf_results, parsed_candidates, fresh)
            parsed_candidates.extend(fresh_parsed)
        return btf_results, parsed_candidates

    def _types_without_parsed_btf(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> BTFTypeTable | None:
        """Mode C, then WS8, then the no-BTF legs, when no BTF candidate parsed.

        Mode C tries research structural analysis as BTF alternative.

        Nothing has scanned for kallsyms on this branch -- step 5 is
        downstream of it -- so WS8 does it here rather than emit a symbol-less
        profile, which is what the no-BTF branch used to do. Treated the same
        way for the same reason; it just has to pay for the scan itself.

        Candidates existed but none parsed, even after the re-scan. That
        leaves the run exactly where an empty scan leaves it, so take the same
        legs rather than abort: a kernel whose BTF is unreadable still has
        kallsyms, a vmcoreinfo note and possibly a donor. WS8 just declined, so
        running it again at the end of the legs would repeat the same attempt.
        """
        btf_table = research_mode_c(dump, arch, config, result, clock)
        if btf_table is None:
            clock.begin("ws8_structural_recovery")
            if self._try_ws8_recovery(dump, arch, config, result, deadline=clock):
                return None
            if not self._run_no_btf_legs(
                dump,
                arch,
                config,
                result,
                clock,
                ws8_already_tried=True,
            ):
                result.errors.append("All BTF candidates failed to parse and recovery failed")
        return btf_table

    def _emit_btf_profile(
        self,
        dump: MemoryDump,
        types: BtfTypes,
        anchored: Anchored,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Steps 6-7: generate the ISF, then seal, validate and publish it."""
        type_store = self._generate_btf_isf(types, anchored, result, clock)
        # Step 7: Validate
        clock.begin("isf_validate")
        isf_dict = type_store.to_isf_dict()
        _seal_emitted_isf(dump, anchored.arch, result, isf_dict, stamp_reconstructed_provenance)
        self._accept_profile(result, dump, isf_dict, config)

    @staticmethod
    def _generate_btf_isf(
        types: BtfTypes,
        anchored: Anchored,
        result: PipelineResult,
        clock: _RunClock,
    ) -> TypeStore:
        """Step 6: Generate ISF (arch guaranteed non-None by _discovery_wave).

        The emitter's synthetic aliases are published before its tombstones;
        see `_publish_synthetic_symbol_aliases`.
        """
        clock.begin("isf_generate")
        t0 = time.monotonic()
        assert types.table is not None
        generator = ISFGenerator(
            btf_table=types.table,
            arch=anchored.arch,
            symbols=anchored.frame.table.symbols or None,
            banner_bytes=result.banner_bytes,
            kernel_release=result.kernel_version,
        )
        type_store = generator.generate()
        clock.seal()
        _publish_synthetic_symbol_aliases(result, generator)
        _publish_vol3_compat_tombstones(result, generator)
        result.type_store = type_store
        result.timings["isf_generate"] = time.monotonic() - t0
        return type_store

    def _accept_profile(
        self,
        result: PipelineResult,
        dump: MemoryDump,
        isf: dict[str, Any],
        config: PakunodaConfig,
    ) -> None:
        """Record the kernel's build options and the validation, then publish *isf*."""
        self._recover_contract_config(result, dump, isf, config)
        self._record_validation(result, isf)
        result.isf_json = isf
        result.success = True

    @staticmethod
    def _recover_contract_config(
        result: PipelineResult,
        dump: MemoryDump,
        isf: Mapping[str, Any],
        config: PakunodaConfig,
    ) -> None:
        """Read the kernel's own build options, but only when they would settle something.

        `generators.isf_validator.document_plugin_readiness` reports a plugin
        BROKEN when the profile lacks a symbol it dereferences, and on a kernel
        built without that plugin's subject -- ``CONFIG_VT``, ``CONFIG_FB``,
        ``CONFIG_FUNCTION_TRACER`` -- the symbol is in no profile of that
        kernel and there is nothing to fix. Telling the two apart needs the
        kernel's own configuration, which the image carries whenever
        ``CONFIG_IKCONFIG`` is set.

        Lazy, because the sweep is not free: 3.8 s on the 8.2 GB Pixel 7 image,
        against a 33.7 s run. It is paid only when the answer can change a
        verdict -- see `_contract_config_would_settle` -- and not at all when
        the architecture tier already swept and left its hits behind.

        Silent on failure by design. A dump with no config blob, one whose blob
        will not decompress, and one whose blobs disagree all leave
        `PipelineResult.kernel_config` None, and the readiness check then
        excuses nothing: ignorance is not evidence that a kernel was built
        without something.
        """
        if not _contract_config_would_settle(isf):
            return
        hits = [hit for hit in result.scan_results if hit.artifact_type == "kernel_config"]
        if not hits:
            t0 = time.monotonic()
            try:
                hits = list(KernelConfigScanner().scan(dump, None, config))
            except (MemoryAccessError, PakunodaError) as exc:
                LOGGER.info("contract config unavailable: %s", exc)
                return
            finally:
                result.timings["contract_config"] = time.monotonic() - t0
        recovered = _agreed_contract_config(hits, result.kernel_version)
        if recovered:
            result.kernel_config = recovered
            LOGGER.info("Recovered build options from the kernel's own config: %s", recovered)

    @staticmethod
    def _record_validation(
        result: PipelineResult,
        isf: dict[str, Any],
        *,
        check_schema: bool = True,
        validation: ValidationResult | None = None,
        loadability: Vol3Loadability | None = None,
    ) -> None:
        """Run ISF validation, surface it, and judge Vol3 loadability.

        The loadability judgement lives here rather than in the CLI for two
        reasons. It is the only point that already holds a computed
        `ValidationResult`, so putting it anywhere else pays the schema check
        twice. And it makes the verdict a property of the *result* rather than
        of one front end, so the Volatility adapter and the `experiments/`
        harnesses can read the same answer the CLI exits on instead of each
        re-deriving it from `isf_json`.

        A leg that already validated the profile to gate its own accept/reject
        passes that `validation` in, so the schema check -- 1.6-2.7 s -- is not
        paid a second time; if it also already judged loadability from that same
        validation, it passes that too and the judgement is not repeated either.

        The vmcoreinfo layout report runs after the loadability judgement, and
        never feeds it. The source order is the point: that check reports, and
        a reader has to be able to see at the call site that a contradiction
        cannot withdraw a profile. See `core.vmcoreinfo_layout` for why that
        restraint is deliberate rather than timid.
        """
        t0 = time.monotonic()
        if validation is None:
            validation = validate_isf(isf, check_schema=check_schema)
        result.timings["isf_validate"] = time.monotonic() - t0
        _surface_validation(result, validation)
        if loadability is None:
            loadability = assess_vol3_loadability(isf, validation, result.measured_arch)
        result.loadability = loadability
        _vmcoreinfo_stage._report_vmcoreinfo_layout(result, isf)

    def _discovery_wave(
        self,
        dump: MemoryDump,
        config: PakunodaConfig,
        result: PipelineResult,
        deadline: Deadline | None = None,
    ) -> ArchDefinition | None:
        """Run discovery scanners: banner + DTB -> arch detection.

        *deadline* reaches the two scanners only as `Scanner.scan`'s entry
        check: neither has a Python loop worth interrupting, and the sweep that
        does cost them seconds is inside `MemoryDump.scan_pattern`, which
        cannot be interrupted at all. So this bounds when they *start*, not how
        long they run -- which is the whole of what a scanner without inner
        loops can offer.

        A user-specified architecture is taken first. The banner scan always
        runs (it is needed for kernel_version and banner_bytes); the DTB scan
        is useful for ARM64 and skipped on x86. The evidence cascade then runs
        the cheap tier, escalates when that cannot settle the question, and
        returns what it resolved -- before the x86_64 fall-through,
        deliberately; see `_resolve_arch_evidence`. The arch caveats are
        published last, so they speak for the architecture the run actually
        bound -- whichever of the four sources supplied it.
        """
        arch = _resolve_explicit_arch(config)
        banner_results = LinuxBannerScanner().scan(dump, arch, config, deadline)
        result.scan_results.extend(banner_results)
        arch = _discovery_stage._adopt_best_banner(result, banner_results, arch)
        dtb_scanner = DTBScanner()
        if dtb_scanner.can_run(dump, arch):
            result.scan_results.extend(dtb_scanner.scan(dump, arch, config, deadline))
        verdict = self._resolve_arch_evidence(dump, config, banner_results, result)
        bound = _discovery_stage._bind_cascade_arch(result, arch, verdict)
        _publish_arch_caveats(result, bound)
        return bound

    @staticmethod
    def _resolve_arch_evidence(
        dump: MemoryDump,
        config: PakunodaConfig,
        banner_results: list[ScanResult],
        result: PipelineResult,
    ) -> ArchVerdict:
        """Resolve the architecture from evidence, and record how.

        Runs the cheap tier always; when `needs_escalation` says the cheap tier
        could not settle the question, runs the expensive one
        (`_escalation_claims`) and re-resolves over both.

        Returns the whole `ArchVerdict` rather than just its ``arch``, to keep
        ``support`` and ``caveats`` reachable: S7 has to decide whether a
        resolved-but-PARTIAL verdict may bind at all, and that question cannot
        be asked of a bare `ArchDefinition`. The caller reads ``verdict.arch``
        directly rather than the `resolved` property, for the typing reason
        given at that call site.

        **Changed at S6: it now decides, where it previously only recorded.**
        The caller binds the returned architecture *only* where nothing above it
        answered, so `detect_arch_from_banner`'s reading and the x86_64
        fall-through both survive untouched -- replacing the fall-through is
        S7's. A verdict that contradicts a banner reading is therefore recorded
        and not acted on, which is deliberate: re-deciding an already-answered
        image is a larger change than this one, on 22 rows this one must not
        disturb.

        Still nothing here reaches `result.warnings`, `result.errors` or
        `result.timings`. The first is diffed by the corpus gate, and an
        architecture declaring capability gaps would fail two Debian i386 rows on
        prose alone; the third is asserted empty by
        `test_warnings_errors_and_timings_are_unchanged_by_the_tier` on a fixture
        that escalates. The escalation tier's cost is therefore not recorded
        separately -- it lands in the `discovery_wave` bucket the caller already
        brackets, which is where it should be measured from.

        *escalate* keeps its pre-S6 meaning and is computed on the **cheap**
        verdict, so the recorded ``needs_escalation`` still answers "could the
        cheap tier settle this?" rather than "did the expensive one run?". That
        the expensive rungs ran is recorded by their own entries in ``claims``,
        which `resolve_architecture` retains whether they spoke or abstained.

        Called *before* the fall-through, which is the whole of the ordering
        argument: after it, the verdict would be recorded beside an architecture
        the run invented, and this tier's byte order would arrive as a second
        opinion on a constant rather than as evidence about the image.

        *banner_results* is the ranked local list from `_discovery_wave`, never
        `result.scan_results`: that list is extended before the sort and stays in
        the scanner's own order, so its element 0 is not the best banner.

        Only the top-ranked banner becomes a hint, and the cap is published
        rather than kept: `HintAccounting` carries used-out-of-offered into both
        window rungs' evidence, so a reader can see that three candidates were
        available and one was probed. Graduating to top-3 is this caller's
        decision to make later, not the rung's.

        The **cheap tier** is cheap by construction: one 64-byte ELF read that a
        non-ELF capture declines outright, a handful of substring tests over a
        banner already in hand, and two sweeps over a window bounded by
        `ORIENTATION_RADIUS` rather than over the image. **The escalation tier is
        not, and that asymmetry is the reason for the gate** -- it pays a full
        `IKCFG_ST` pass *and* a full utsname carve, both over the whole image.
        Measured page-cache-warm over a 4.3-8.6 GB sample: **+4.3 to +8.7 wall
        seconds** on rows that escalate and 0 s on rows that do not, of which
        the config sweep alone is 1.8-3.6 s. Do not reconcile that against the
        ~0.5 GB/s rate `scanners.kernel_config_scanner` publishes -- that figure
        is the cold, first-touch one, and these are warm.

        How many corpus rows escalate is **not settled**; see the escalation
        census in `dfrws_roadmap.md`, which S6 measured as contested. Four of a
        six-image sample escalated. No count is restated here, because three
        documents restating one unmeasured number is how the last such figure
        went stale.

        Corrected at S6: this paragraph previously claimed the whole method read
        "rather than over the image", which the escalation tier makes false.
        """
        cheap_claims, banner_text, window_error = _cheap_arch_claims(dump, banner_results)
        verdict = resolve_architecture(cheap_claims)
        escalate = needs_escalation(verdict)
        if escalate:
            verdict = resolve_architecture(
                cheap_claims + _escalation_claims(dump, config, banner_text, result.scan_results)
            )
        result.metadata[ARCH_VERDICT_KEY] = _arch_verdict_block(
            verdict,
            escalate=escalate,
            # Recorded, not consumed: see `_arch_verdict_block`.
            explicit_arch=config.arch if config.arch != "auto" else None,
            window_error=window_error,
        )
        return verdict

    @staticmethod
    def _scan_vmcoreinfo(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult] | None:
        """Run the vmcoreinfo scan and return its candidates, or None.

        The scan half of `_merge_vmcoreinfo`, lifted out unchanged so a caller
        that needs to *look* at the note before the merge -- to read the slide
        a link-frame kallsyms decode could not measure -- does not have to run
        the scan a second time to do it. The scan is a whole-dump sweep and
        `result.timings["vmcoreinfo"]` is a single number, so two runs would
        cost twice and report once.

        Returns None when the scanner declines to run or the scan failed, which
        are the two cases `_merge_vmcoreinfo` returns early on. Deliberately
        inert otherwise: it neither extends `result.scan_results` nor selects a
        note, because a caller may run it, read one fact off the candidates and
        still leave the publishing and the selection to the merge.

        A successful sweep is memoised on `result.vmcoreinfo_candidates` and
        returned from there on every later call, so the sweep runs -- and
        `result.timings["vmcoreinfo"]` is written -- once per run even when
        `_settle_running_kernel` needed it before any caller that threads
        ``candidates`` through by hand. A failed sweep is memoised too
        (`result.vmcoreinfo_scan_failed`): it is attempted and warned about
        once, and every later call returns None. A deadline is not memoised --
        it is re-raised, and ends the run.

        A deadline is not a scan failure, as in the kallsyms leg:
        `ScanTimeoutError` is a `ScanError`, so without its own arm the
        `PakunodaError` arm would record it as one and let the run continue.

        The ``vmcoreinfo`` timing is once per run, and non-overlapping with
        every other key -- but on a link-frame decode this sweep runs from
        inside `profile_selector._scan_live_kallsyms`, so its cost is also
        inside that function's `no_btf_live_kallsyms` figure. See the note at
        that timer: the two keys deliberately do not sum to wall-clock there.
        """
        cached = result.vmcoreinfo_candidates
        if isinstance(cached, list):
            return cached
        if result.vmcoreinfo_scan_failed:
            return None
        t0 = time.monotonic()
        try:
            return Pipeline._sweep_vmcoreinfo(result, dump, arch, config, deadline)
        except ScanTimeoutError:
            raise
        except PakunodaError as exc:
            _record_vmcoreinfo_scan_failure(result, exc)
            return None
        finally:
            result.timings["vmcoreinfo"] = time.monotonic() - t0

    @staticmethod
    def _sweep_vmcoreinfo(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> list[ScanResult] | None:
        """Run `VMCoreinfoScanner` once and memoise its candidates, or None."""
        scanner = VMCoreinfoScanner()
        if not scanner.can_run(dump, arch):
            return None
        candidates = scanner.scan(dump, arch, config, deadline)
        result.vmcoreinfo_candidates = candidates
        return candidates

    @staticmethod
    def _settle_running_kernel(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        clock: _RunClock,
    ) -> ArchDefinition:
        """Step 2.1: let the running kernel's note pick between kernel images.

        A dump can hold more than one kernel image -- the running one and, say,
        an un-relocated image of a newer build staged for the next boot. The
        banner scan then reports two releases and `_discovery_wave` breaks the
        tie by rank and address, which knows nothing about which one runs.
        Measured on ``arch_6.19.10-arch1-1.lime``: the 6.19.11 image sits lower
        and won, its link-frame kallsyms followed, and `select_vmcoreinfo`
        then *rejected* the genuine 6.19.10 note as describing a kernel that
        was "not running" -- inverted authority, since only the running
        kernel writes that note.

        So on a multi-release dump only, the vmcoreinfo sweep is pulled forward
        (memoised, so the merge at 5.4b reuses it at no extra cost) and a note
        naming exactly one of the banner releases re-selects that release's
        banner and is recorded as `result.running_kernel` for the kallsyms
        search. No such note -- or notes naming different releases -- leaves
        every choice as it was, and a single-release dump never runs this.

        Returns the architecture the run binds from here on: *arch*, unless it
        was read off the banner just set aside and the adopted banner reads
        differently (`_arch_for_adopted_banner`).
        """
        banners = banner_scans(result)
        releases = {str(sr.metadata.get("kernel_version", "")) for sr in banners}
        releases.discard("")
        if len(releases) < 2:
            return arch
        clock.begin("vmcoreinfo")
        candidates = Pipeline._scan_vmcoreinfo(result, dump, arch, config, clock)
        note = running_kernel_note(candidates or [], arch=arch, releases=releases)
        if note is None:
            return arch
        result.running_kernel = note
        chosen = _best_banner_for_release(banners, note.osrelease)
        if chosen is None or chosen.offset == result.banner_phys:
            return arch
        set_aside = _current_banner(result, banners)
        _adopt_running_kernel_banner(result, note, chosen)
        return _arch_for_adopted_banner(result, arch, config, set_aside, chosen)

    @staticmethod
    def _settle_kallsyms_directing_note(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        clock: _RunClock,
    ) -> None:
        """Settle the note the kallsyms scanner may decode its table from.

        `running_kernel` when Step 2.1 found one; otherwise the note naming the
        single release the banner reports. The vmcoreinfo sweep this needs is
        the one both legs run unconditionally after kallsyms anyway, memoised
        by `_scan_vmcoreinfo`, so pulling it forward costs nothing in total.
        """
        if result.running_kernel is not None:
            result.kallsyms_directing_note = result.running_kernel
            return
        if not result.kernel_version:
            return
        clock.begin("vmcoreinfo")
        candidates = Pipeline._scan_vmcoreinfo(result, dump, arch, config, clock)
        result.kallsyms_directing_note = running_kernel_note(
            candidates or [], arch=arch, releases={result.kernel_version}
        )

    @staticmethod
    def _early_note_slide(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        clock: _RunClock,
        *,
        symbols: Mapping[str, int],
        kallsyms_metadata: Mapping[str, Any],
    ) -> tuple[list[ScanResult], int | None]:
        """Step 5.4a: read the note early, but only to ask it one question.

        Returns the candidates the sweep produced -- for the caller to hand to
        the merge, so the sweep is not paid twice -- and the slide a link-frame
        kallsyms decode may adopt, which is None whenever `_link_frame_slide`
        refuses or there is no note.

        A self-relative kallsyms container -- the Linux 7.0 shape -- is decoded
        against the architecture's link text base, so the table is already in
        the link frame and the de-shift measures a slide of exactly zero. That
        is truthful and useless: the kernel had moved, and the only thing in
        the dump that says by how much is the kernel's own vmcoreinfo note. The
        note is merged at step 5.4b, which is *after* the de-shift, so the
        number arrives one step too late to be used. Hence this: the scan is
        pulled forward, the note is selected, and the slide is offered to the
        de-shift.

        Both branches of `_execute` need exactly this, and the no-BTF one needs
        it from inside `_scan_live_kallsyms`, which owns the de-shift there --
        hence one helper with a callback adapter rather than two copies of the
        same four steps.

        Four properties make pulling the scan forward safe, and each is the
        reason one obvious hazard is not one:

        (a) Selection only. Nothing here assigns `result.vmcoreinfo`, extends
            `result.scan_results` or surfaces a rejection -- `_scan_vmcoreinfo`
            is inert by construction and the selection's output is dropped on
            the floor except for the one slide. So no consumer downstream can
            reach a note this step has not merged; `result.vmcoreinfo` stays
            None until 5.4b publishes it, exactly as before.

        (b) The two selections see the same symbols. `deshift_symbols` is the
            identity on a link-frame table -- that is what `FRAME_LINK`
            *means*, and the promotion branch in `deshift_and_report` copies
            the table through unchanged rather than round-tripping it -- so the
            map handed to `select_vmcoreinfo` here and the one handed to it at
            5.4b are equal. Same candidates, same symbols, same release: the
            two selections accept the same note, and the slide this step
            believed is the slide the run publishes. `_unaliased_symbols` is
            what makes the withholding on the BTF branch provably the same
            filter the merge applies rather than a second spelling of it.

        (c) The release is stable across the window. `select_vmcoreinfo`
            matches OSRELEASE against `result.kernel_version`, which
            `_discovery_wave` set long before this and which only
            `_revalidate_banner_proximity` may replace -- and that runs several
            hundred lines below 5.4b. Both selections therefore judge against
            one release.

        (d) Cost-neutral. The scan is a whole-dump sweep, and it still happens
            exactly once per run: the candidates are returned to the caller,
            which hands them on under `_merge_vmcoreinfo`'s `candidates`
            contract. It happens earlier, and only on a link-frame decode --
            every runtime-frame run skips this step entirely and pays precisely
            what it paid before.

        The rejections are deliberately discarded. 5.4b appends them to
        `result.warnings`, and surfacing them here as well would print every
        `Vmcoreinfo rejected:` line twice for one scan.
        """
        # A second boundary under the same name as 5.4b's. `_RunClock.begin` is
        # stateless in the stage name -- it checks the deadline and forwards the
        # name to `StageProgress`, which is a bare callback -- so a repeated
        # name costs one extra heartbeat line and nothing else. That is the
        # honest report: the sweep really does happen here, and the merge at
        # 5.4b really is a second stage worth refusing past a deadline.
        clock.begin("vmcoreinfo")
        # `or []` rather than leaving None: a scan that ran and failed has
        # already warned once, and handing None to 5.4b would make it sweep the
        # whole dump a second time and warn again.
        candidates = Pipeline._scan_vmcoreinfo(result, dump, arch, config, clock) or []
        note, _rejections = select_vmcoreinfo(
            candidates,
            arch=arch,
            kernel_release=result.kernel_version or "",
            kallsyms_symbols=symbols,
        )
        return candidates, _link_frame_slide(arch, note, kallsyms_metadata, result)

    @staticmethod
    def _merge_vmcoreinfo(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
        *,
        aliases: Mapping[str, str] = MappingProxyType({}),
        deadline: Deadline | None = None,
        candidates: Sequence[ScanResult] | None = None,
    ) -> None:
        """Find, validate and merge the kernel's own vmcoreinfo note.

        *aliases* is `_apply_symbol_aliases`' report, and the names in it are
        withheld from the note's consistency check below. See the last
        paragraphs here for why, and `_warn_alias_disagreements` for the
        agreement check that replaces it.

        Mutates *symbols* in place, filling gaps only -- kallsyms outranks the
        note wherever both speak, because kallsyms is the table Volatility's
        own tooling is calibrated against and a silent override would make the
        two halves of the profile disagree invisibly.

        Records the note on *result* whether or not it contributed a symbol:
        its ``NUMBER()`` constants are the point, and a note that adds nothing
        to the symbol table can still be the only thing in the dump that states
        ``VA_BITS``, ``PHYS_OFFSET`` or whether LA57 is on.

        Deliberately ungated -- unlike its two sibling merges, this scan
        cannot be skipped just because ``symbols`` already looks complete.
        ``unsatisfied_required_symbols`` can only ever see symbol names, but
        this scan's real product is layout facts (``kimage_voffset``,
        ``PHYS_OFFSET``/``memstart_addr``, ``VA_BITS``, ``page_size``,
        ``VMALLOC_START``/``END``) that are not symbols at all and get
        assigned to ``result.vmcoreinfo`` below, which
        `synthesize_data_symbols` later depends on. A symbol-completeness
        gate here is a category error: it answers "do we have enough
        symbols?" when the thing at risk of being skipped is the note that
        supplies the facts a symbol table can't express. Measured on
        `fedora-40-aarch64` by reintroducing the gate: `module_kset`,
        `modules` and `net_namespace_list` recovery all go from a correct
        address to `None`, `swapper_pg_dir` goes from correct to wrong by
        `+0x7ffe7dc56000`, and `node_online_map` plus the `kallsyms_*`
        metadata symbols are lost outright -- the whole memory-content
        recovery class collapsing behind a gate that looked safe because it
        was already true for symbols. `node_online_map` is the same symbol
        roadmap R31's rejected first fix lost: the scan being skipped is the
        one supplying what the skipper needs. Roadmap R34.

        *candidates* is the scan's output when the caller has already run
        `_scan_vmcoreinfo` itself -- and it is then, by construction, the very
        list that caller selected a note out of, so the note this merge accepts
        and the note that supplied the caller its slide are the same note read
        from the same bytes. Left None the merge runs the scan itself, which is
        what every caller that needs nothing before the merge does.

        This is the one statement of that contract; the four call sites point
        here rather than restate it.

        Handing the list across is what keeps the dump-wide ``OSRELEASE=``
        sweep -- 13.3-15.2 s cold on the 8.5 GB images -- and its single
        `result.timings["vmcoreinfo"]` entry to once per run. That is an
        invariant every call site has to maintain, not one this method can
        enforce: `_execute` calls this twice on a ``--research`` no-BTF run
        whose donor attempt fails, once for the run's shared table and again
        from `_ws8_symbol_table` for WS8's own, and the second call is passed
        the first call's list precisely so the sweep is not repeated and the
        timing not overwritten. A future third caller must do the same.

        Aliased names are withheld from `select_vmcoreinfo`'s
        ``kallsyms_symbols``. PRECAUTIONARY, not a fix for an observed
        failure: `core.vmcoreinfo._resolve_kernel_offset`
        computes one delta per shared name and rejects the whole note
        when `len(deltas) > 1`, and in the expected case the alias's
        delta equals `init_top_pgt`'s, so nothing changes.

        The reason to withhold anyway is a category error rather than a
        measured break. That parameter is documented as observations
        *from kallsyms*, and an alias is a restatement of another entry
        in the same table, not an independent observation. Feeding a
        derived value into a check whose premise is independence lets our
        own derivation veto a real note -- and losing the note is
        measured: see above, where gating the scan took
        `module_kset`, `modules` and `net_namespace_list` from a correct
        address to None and lost `node_online_map` outright.

        Withholding one name cannot cost cross-validation:
        `cross_validated` is `compared > 0`, and a vmcoreinfo note shares
        many symbols with kallsyms.
        """
        if candidates is None:
            candidates = Pipeline._scan_vmcoreinfo(result, dump, arch, config, deadline)
            if candidates is None:
                return

        result.scan_results.extend(candidates)
        facts, rejections = select_vmcoreinfo(
            candidates,
            arch=arch,
            kernel_release=result.kernel_version or "",
            kallsyms_symbols=_unaliased_symbols(symbols, aliases),
        )
        _warn_vmcoreinfo_rejections(result, rejections)
        if facts is None:
            return
        _absorb_vmcoreinfo_facts(result, symbols, aliases, facts)

    @staticmethod
    def _merge_page_cache_system_map(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
    ) -> None:
        """Find, validate and merge a stale ``/boot/System.map`` from the page cache.

        Mutates *symbols* in place, filling gaps only -- this is the
        lowest-priority of the three symbol-filling tiers (kallsyms, then
        vmcoreinfo, then this one), so whatever the earlier two already
        answered is left untouched.

        Gated on *symbols* as it stands after `_merge_vmcoreinfo` has already
        run, not on a snapshot taken before that call: a dump whose only gap
        was `swapper_pg_dir`, which vmcoreinfo supplies, has nothing left
        unsatisfied by the time this gate is checked, so it skips the scan.
        On x86_64 that gap now closes earlier still -- in the kallsyms block,
        where `_apply_symbol_aliases` supplies it from `init_top_pgt` -- so
        vmcoreinfo is the fallback there rather than the first answer, and
        this gate sees it already filled either way.
        That is also the cost gate -- the region this module looks for has no
        bounded location, so finding it costs a full-dump scan when it fires.
        """
        if not _page_cache_map_wanted(result, arch, config, symbols):
            return
        t0 = time.monotonic()
        try:
            facts, reason = recover_page_cache_system_map(dump, arch, config, symbols)
        except PakunodaError as exc:
            result.warnings.append(f"System.map recovery failed: {exc}")
            LOGGER.warning("System.map recovery failed: %s", exc)
            return
        finally:
            result.timings["system_map"] = time.monotonic() - t0
        if facts is None:
            _reject_tier(result, "page-cache-map", f"System.map rejected: {reason}")
            return
        _absorb_page_cache_map(result, symbols, facts)

    @staticmethod
    def _merge_proc_net_objects(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable | None,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
        *,
        forced: bool = False,
    ) -> None:
        """Gap-fill the >= 4.18 ``*_seq_ops`` the merged table lacks from /proc/net.

        Runs only when `_proc_net_tier_missing` names a `check_afinfo` seq_ops
        -- a set check, so every dump with a complete table returns at once --
        and only when the synthesis did not already walk /proc/net. Module-
        resident objects are published with their module handlers and the
        capture-specific warning. Records `PROC_NET_OBJECTS_KEY` when it ran.

        *forced* (``--force-recovery proc-net``) lifts both the demand gate and
        the "synthesis already walked /proc/net" skip, and asks for every name.
        """
        missing = _proc_net_tier_missing(symbols, result.kernel_version or None)
        skipped = not missing or SYNTHESIZED_SYMBOLS_KEY in result.metadata
        if btf_table is None or (skipped and not forced):
            return
        record: dict[str, Any] = {
            "provenance": PROC_NET_PROVENANCE,
            "missing_before": sorted(missing),
            "symbols": [],
        }

        def run() -> str | None:
            refusal = Pipeline._run_proc_net_tier(
                result,
                dump,
                arch,
                symbols,
                btf_table,
                kaslr_shift,
                init_task,
                record,
                forced=forced,
            )
            if refusal is not None:
                result.forced_recovery.refuse_tier("proc-net", refusal)
            return refusal

        _run_timed_tier(
            result,
            record,
            run,
            metadata_key=PROC_NET_OBJECTS_KEY,
            timing_key="proc_net_objects",
            ledger_tier="proc-net",
            failure="/proc/net object recovery failed",
        )

    @staticmethod
    def _run_proc_net_tier(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
        record: dict[str, Any],
        *,
        forced: bool = False,
    ) -> str | None:
        """Anchor, walk and adopt for `_merge_proc_net_objects`, filling *record*.

        Returns why the tier could not start, or None once it ran.
        """
        anchors = _proc_net_anchors(symbols)
        if anchors is None:
            return PROC_NET_NO_INIT_NET
        anchor = _post_merge_init_task_anchor(
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task
        )
        if anchor is None:
            return PROC_NET_NO_ANCHOR
        recovery = recover_proc_net_symbols(
            dump,
            arch,
            anchor,
            kaslr_shift,
            btf_table,
            symbols,
            anchors,
            wanted=_proc_net_targets(symbols, forced=forced),
            facts=_translation_facts(result),
        )
        _absorb_proc_net_recovery(result, symbols, recovery, record)
        return None

    @staticmethod
    def _merge_timekeeping_objects(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable | None,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
    ) -> None:
        """Gap-fill ``tk_core``/``timekeeper_data`` when the merged table has neither.

        Runs only when the synthesis did not -- its own step already decided
        the group -- and only with BTF, which every route's layout comes from.
        Answers also go to the ``synthesis`` ledger entry (a no-op unless that
        tier was forced). Records `TIMEKEEPING_OBJECTS_KEY` when it ran.
        """
        if (
            btf_table is None
            or SYNTHESIZED_SYMBOLS_KEY in result.metadata
            or not timekeeping_group_missing(symbols.keys())
        ):
            return
        record: dict[str, Any] = {"provenance": TIMEKEEPING_PROVENANCE, "symbols": []}
        _run_timed_tier(
            result,
            record,
            lambda: Pipeline._run_timekeeping_tier(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task, record
            ),
            metadata_key=TIMEKEEPING_OBJECTS_KEY,
            timing_key="timekeeping_objects",
            ledger_tier="synthesis",
            failure="timekeeper recovery failed",
        )

    @staticmethod
    def _run_timekeeping_tier(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
        record: dict[str, Any],
    ) -> str | None:
        """Anchor, recover and adopt for `_merge_timekeeping_objects`, filling *record*.

        Returns why the tier could not start, or None once it ran.
        """
        anchor = _post_merge_init_task_anchor(
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task
        )
        if anchor is None:
            return TIMEKEEPING_NO_ANCHOR
        recovery = recover_timekeeping_symbols(
            dump,
            arch,
            anchor,
            kaslr_shift,
            btf_table,
            symbols,
            swapper_pg_dir=_walker_root(symbols),
            facts=_translation_facts(result),
        )
        _adopt_tier_recovery(
            result,
            symbols,
            recovery.symbols,
            recovery.refusals,
            ledger_tier="synthesis",
            provenance=TIMEKEEPING_PROVENANCE,
            record=record,
        )
        return None

    @staticmethod
    def _merge_static_objects(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable | None,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
    ) -> None:
        """Gap-fill the R242 static objects the merged table lacks.

        Runs only with real BTF (every route's layout and the config witnesses
        come from it), only when the synthesis did not run, and only when
        `static_objects_missing` names something -- so a kallsyms-complete
        table, or one missing only objects its build lacks, returns at once.
        Records `STATIC_OBJECTS_KEY` when it ran.
        """
        if not isinstance(btf_table, BTFTypeTable) or SYNTHESIZED_SYMBOLS_KEY in result.metadata:
            return
        missing = static_objects_missing(btf_table, symbols.keys())
        if not missing:
            return
        record: dict[str, Any] = {
            "provenance": STATIC_OBJECTS_PROVENANCE,
            "missing_before": sorted(missing),
            "symbols": [],
        }
        _run_timed_tier(
            result,
            record,
            lambda: Pipeline._run_static_objects_tier(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task, record, missing
            ),
            metadata_key=STATIC_OBJECTS_KEY,
            timing_key="static_objects",
            ledger_tier="synthesis",
            failure="static-object recovery failed",
        )

    @staticmethod
    def _run_static_objects_tier(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
        record: dict[str, Any],
        missing: frozenset[str],
    ) -> str | None:
        """Anchor, recover and adopt for `_merge_static_objects`, filling *record*.

        Returns why the tier could not start, or None once it ran.
        """
        context = _post_merge_context(
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task
        )
        if context is None:
            return STATIC_OBJECTS_NO_ANCHOR
        recovery = recover_static_objects(context, btf_table, symbols, wanted=missing)
        adopted = _adopt_tier_recovery(
            result,
            symbols,
            recovery.symbols,
            recovery.refusals,
            ledger_tier="synthesis",
            provenance=STATIC_OBJECTS_PROVENANCE,
            record=record,
        )
        record["routes"] = {n: recovery.routes[n] for n in adopted if n in recovery.routes}
        return None

    @staticmethod
    def _merge_text_symbol(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable | None,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
    ) -> None:
        """Gap-fill `_text` from `_stext` through `ArchDefinition.text_from_stext`.

        Reads build the run's `PostMergeContext` lazily: x86_64 answers
        without reading, so it never pays for an init_task anchor. Records
        `TEXT_FROM_STEXT_KEY`.
        """

        def read_va(va: int, length: int) -> bytes | None:
            context = _post_merge_context(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task
            )
            return None if context is None else context.reader.raw(va, length)

        def recover() -> tuple[int | None, str]:
            try:
                text = recover_text_symbol(arch, symbols, kaslr_shift, read_va)
            except PakunodaError as exc:
                result.warnings.append(f"_text recovery failed: {exc}")
                text = None
            return text, TEXT_FROM_STEXT_DECLINED

        _merge_text_bound(
            result, symbols, "_text", TEXT_FROM_STEXT_PROVENANCE, TEXT_FROM_STEXT_KEY, recover
        )

    @staticmethod
    def _merge_etext_symbol(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: dict[str, int],
        btf_table: BTFTypeTable | None,
        kaslr_shift: int,
        init_task: InitTaskResult | None,
    ) -> None:
        """Gap-fill `_etext` from core_kernel_text's bounds (`recover_etext_symbol`).

        Records `ETEXT_KEY`.
        """

        def recover() -> tuple[int | None, str]:
            try:
                context = _post_merge_context(
                    result, dump, arch, symbols, btf_table, kaslr_shift, init_task
                )
                if context is None:
                    return None, ETEXT_NO_ANCHOR
                return recover_etext_symbol(context, symbols)
            except PakunodaError as exc:
                return None, f"_etext recovery failed: {exc}"

        _merge_text_bound(result, symbols, "_etext", ETEXT_PROVENANCE, ETEXT_KEY, recover)

    @staticmethod
    def _merge_system_map_residue(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
        kallsyms_results: Sequence[ScanResult],
        kaslr_shift: int,
    ) -> None:
        """Gap-fill *symbols* from build-verified ``System.map`` residue pages.

        Demand-gated like `_merge_page_cache_system_map`: the sweep runs only
        while a required symbol is still unsatisfied, or when
        ``verify_data_symbol_recovery`` asks every recovery to run so it can
        be compared with kallsyms. The window-based tier's adoptions are kept
        out of the oracle -- they read the same kind of residue and must not
        vouch for it. Records `SYSTEM_MAP_RESIDUE_KEY` only when it ran.
        """
        missing = _residue_missing(result, arch, symbols)
        if not missing and not config.lifts_demand_gate("residue"):
            return
        types, window_tier, offered = _residue_inputs(result, config, kallsyms_results)
        t0 = time.monotonic()
        try:
            record = adopt_system_map_residue(
                dump,
                arch,
                symbols,
                symbol_types=types,
                kaslr_shift=kaslr_shift,
                exclude=window_tier,
                offered_sink=offered,
            )
        except PakunodaError as exc:
            result.warnings.append(f"System.map residue recovery failed: {exc}")
            return
        finally:
            result.timings["system_map_residue"] = time.monotonic() - t0
        _record_residue(result, config, symbols, record, missing, offered)

    @staticmethod
    def _merge_ksymtab(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
        kaslr_shift: int,
        *,
        classes: dict[str, AddressClass] | None,
        percpu: BTFDataSec | None = None,
        require_suppliable: bool = False,
    ) -> None:
        """Carve ``__ksymtab`` exports and gap-fill *symbols* (Ladder B rung 3).

        Called from both branches -- the no-BTF one and, since A4, the BTF one
        (step 5.4d) -- filling gaps in *symbols* through `_adopt_gap_symbols` so
        a symbol kallsyms already answered is left untouched. Cost-gated on
        `unsatisfied_required_symbols`: a satisfied table -- the
        no-BTF-but-kallsyms-present regime, and equally the BTF+kallsyms happy
        path -- skips the full-dump scan entirely, the region having no bounded
        location. That gate, not the branch, is what protects the ~24 s budget,
        which is why reaching the BTF branch costs the happy path nothing.

        *require_suppliable* narrows that gate to names the export table could
        actually produce, and the BTF branch passes it. "Something is still
        missing" is not a reason to sweep a whole dump for ``__ksymtab``,
        because ``__ksymtab`` holds only what the kernel ``EXPORT_SYMBOL``s:
        on ``debian-12_6.1.0-28-arm64`` the unsatisfied set was ``_text``,
        ``clear_idx``, ``log_buf`` and friends -- measured across 18
        ground-truth ISFs as exported by no kernel at all -- and the carve
        spent 81.7 s (34.95 s -> 121.80 s) before rejecting and adopting zero
        symbols. Intersecting with `KSYMTAB_SUPPLIABLE` asks the honest
        question instead: is some *still missing* required symbol one the
        export table could supply.

        It defaults to False so the no-BTF branch keeps the looser gate, which
        is deliberate and not an oversight. That branch has already committed
        to a full-dump scan and has no happy-path budget to protect, so a
        speculative carve there is free -- and it is the branch where
        ``CONFIG_KALLSYMS=n`` leaves the export table as the only symbol
        source, so it must not be talked out of trying.

        Reaching the BTF branch matters because `EXPORT_SYMBOL` is gated on
        `CONFIG_MODULES` and not on `CONFIG_KALLSYMS`: the export table is the
        only symbol source that survives a fully stripped kernel, and a
        stripped kernel built with `CONFIG_DEBUG_INFO_BTF=y` takes the BTF
        branch. Confined to the no-BTF branch the rung was therefore absent
        from the one regime that has nothing else left.

        `va_pa_delta` comes from the vmcoreinfo note when the run has merged
        one, and is None otherwise. That is the only image delta in existence
        this early: the ``abs64`` (< 4.19) layout self-derives its own, but the
        PREL32 layouts cannot, and `init_task`'s self-referential `list_head` --
        the other source of a delta -- is not carved until a later rung. Without
        a delta the PREL32 layouts locate the table and name nothing, reporting
        only its existence and extent. The no-BTF branch reaches this rung
        before any vmcoreinfo scan, so `result.vmcoreinfo` is None there and it
        keeps exactly the delta-free behaviour it always had.

        Whether the note's delta may be used at all is a question of its own,
        asked and reasoned about in `_usable_note_image_delta`. The delta the
        carve ends up with is left on `result.ksymtab`, and the no-BTF caller
        reads it back through `_ksymtab_va_pa_delta` to attempt the
        modules-symbol recovery (`_attempt_modules_symbol`) right after this
        rung. That recovery is not run from here: the BTF branch owns
        ``modules`` through its own BTF-typed, walker-backed route
        (`synthesize_data_symbols`, via `data_symbols._recover_modules`), so
        the whole-dump ``struct module`` sweep could only duplicate it there
        -- and could not even succeed, its translator reaching nothing outside
        the image window where every ring node lives.

        *classes* is the run's address-class map, and it is what keeps the
        per-CPU exports alive. Step 5.9 reads a name absent from that map as
        `AddressClass.KERNEL_IMAGE` -- deliberately, since weakening the
        default would excuse every genuinely misplaced symbol -- and a
        `CONFIG_ABSOLUTE_PERCPU` export arrives as a small section-relative
        offset like ``0x1ad00``, which is not a kernel virtual address. Without
        a class stamped here every per-CPU name this rung adopts would be
        carved, merged, judged and then silently deleted before the ISF was
        written. It is a required keyword. The no-BTF branch passes a map of
        its own, local to the leg, because nothing on that leg layout-checks
        the table this rung fills -- `profile_selector._check_merged_anchors`
        runs inside `_scan_live_kallsyms`, before this rung, and judges only
        the anchors that merge added -- yet its per-CPU frame step
        (`_resolve_percpu_frame`) still needs to see which names are pending.
        The map is empty when the verification record reads it, which
        `_percpu_oracle` answers exactly as it answers None. None is still
        accepted and means "no settle follows": per-CPU names are then
        classed in a scratch map and kept as offsets.

        *percpu* is the BTF `.data..percpu` DATASEC, and it is what lets the
        carve name the per-CPU exports rather than merely count them. Its
        `size` bounds the ``s32`` wrap the PREL32 layouts store such an entry
        through, and its `variables` corroborate each decoded name. Both are
        None-able together and None is the pre-existing behaviour exactly: the
        no-BTF branch has no DATASEC to pass and those entries stay counted in
        `entry_count` and named nowhere, as they always were.

        Both gates answer to `config.verify_data_symbol_recovery`. Off -- the
        default, and the only thing `cli.py` and the Volatility adapter can
        reach -- production is byte-identical. On, the carve runs on a table
        that needs nothing from it, because the alternative is that this rung
        is never once compared against kallsyms: the gate that protects the
        budget is the same gate that guarantees the comparison can never
        happen on a dump where an oracle exists. What that buys is measured on
        an ablation corpus of three kernels from one v6.1.128 tree differing
        only in `CONFIG_KALLSYMS*`, so a result verified against the
        `kallsymsall` build transfers to the stripped one by construction.

        The sweep it buys is not cheap -- a full-dump `__ksymtab_strings`
        scan, 96 s measured on `debian-10_4.19.0-27-amd64`. That cost is the
        reason the gate exists and the reason lifting it is confined to a flag.

        `_merge_tracepoints` and the hardware-anchor rung are deliberately *not*
        lifted here: they would multiply the sweep cost and the review surface
        (the tracepoints rationale lives on `_tracepoints_gate_open`). The
        asymmetry is a scope decision, not an oversight.
        """
        if not _kernel_tables_stage._ksymtab_gate_open(
            result, arch, config, symbols, require_suppliable=require_suppliable
        ):
            return
        facts = Pipeline._carve_ksymtab_facts(result, dump, arch, config, kaslr_shift, percpu)
        if facts is None:
            return
        link_frame = _kernel_tables_stage._take_ksymtab_facts(
            result, arch, symbols, kaslr_shift, facts
        )
        if config.verify_data_symbol_recovery:
            _kernel_tables_stage._record_ksymtab_verification(
                result, arch, symbols, classes, facts, link_frame
            )
        _kernel_tables_stage._adopt_ksymtab_symbols(result, symbols, classes, facts, link_frame)

    @staticmethod
    def _carve_ksymtab_facts(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        kaslr_shift: int,
        percpu: BTFDataSec | None,
    ) -> KsymtabFacts | None:
        """Run the ``__ksymtab`` carve, timed; its facts, or None once refused."""
        inputs = _kernel_tables_stage._ksymtab_carve_inputs(result, arch, kaslr_shift, percpu)
        t0 = time.monotonic()
        try:
            facts, reason = carve_ksymtab(dump, arch, config, **inputs)
        except PakunodaError as exc:
            result.warnings.append(f"__ksymtab carve failed: {exc}")
            LOGGER.warning("__ksymtab carve failed: %s", exc)
            return None
        finally:
            result.timings["ksymtab"] = time.monotonic() - t0
        if facts is None:
            _reject_tier(result, "ksymtab", f"__ksymtab rejected: {reason}")
        return facts

    @staticmethod
    def _merge_tracepoints(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
        kaslr_shift: int,
    ) -> None:
        """Carve ``__tracepoints_ptrs`` anchors and gap-fill *symbols* (Ladder B).

        Runs on the no-BTF branch only, filling gaps in *symbols* through
        `_adopt_gap_symbols` so a symbol kallsyms already answered is left
        untouched. Runs after `_merge_ksymtab` by design, so gaps that carve
        already filled count as satisfied here.

        Skips, recording why via `_skip_tier`: first when no table bound is
        demanded (`_tracepoints_gate_open`), then when no delta exists.

        The delta comes from `result.ksymtab`:
        the ``abs64`` self-derive (N2) is the one image delta that can exist at
        this point in the branch, and coherently so -- pre-4.19 kernels are
        the absolute-tracepoint era. Without it the carve can only locate a
        table it cannot name, adopting no symbol and changing no emitted
        profile while still paying the sweep, so a delta-free run skips too,
        leaving the naming to the page-table tier (N4) that will supply one.
        """
        if not _kernel_tables_stage._tracepoints_gate_open(result, arch, config, symbols):
            _skip_tier(result, "tracepoints", TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING)
            return
        delta = _ksymtab_va_pa_delta(result)
        if delta is None:
            _skip_tier(result, "tracepoints", TRACEPOINTS_SKIPPED_NO_DELTA_WARNING)
            return
        carved = Pipeline._carve_tracepoints(result, dump, arch, config, delta)
        if carved is not None:
            _kernel_tables_stage._adopt_tracepoint_facts(
                result, arch, symbols, kaslr_shift, *carved
            )

    @staticmethod
    def _carve_tracepoints(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        delta: int,
    ) -> tuple[TracepointFacts, str | None] | None:
        """Run the ``__tracepoints_ptrs`` carve, timed; facts and reason, or None."""
        t0 = time.monotonic()
        try:
            facts, reason = carve_tracepoint_anchors(
                dump,
                arch,
                config,
                va_pa_delta=delta,
                va_bits=inferred_va_bits(result.metadata),
                version_hint=result.kernel_version or None,
            )
        except PakunodaError as exc:
            result.warnings.append(f"__tracepoints_ptrs carve failed: {exc}")
            LOGGER.warning("__tracepoints_ptrs carve failed: %s", exc)
            return None
        finally:
            result.timings["tracepoints"] = time.monotonic() - t0
        if facts is None:
            _reject_tier(result, "tracepoints", f"__tracepoints_ptrs rejected: {reason}")
            return None
        return facts, reason

    @staticmethod
    def _carve_bug_table(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> None:
        """Carve the ``__bug_table`` build fingerprint on the donor path (N3).

        The fingerprint is the ``(source_file, line)`` set every ``BUG()``/
        ``WARN()`` site embeds -- a build identity far sharper than the banner,
        which two differently configured kernels of one release share. It feeds
        no symbols: this carve records facts, never merges into *symbols*.

        One precondition gates the sweep: `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER`,
        which is False while the fingerprint has no real reader. Flipping that
        constant is the whole re-enablement; every line below it is intact and
        tested.

        The delta is an input, not a gate. It comes from `result.ksymtab` -- the
        ``abs64`` self-derive (N2), the one delta that can exist at this point in
        the branch -- and was previously hardcoded to None here, so an
        absolute-layout table could never be read even on a run whose ksymtab
        rung had derived a delta; passing the real one closes that. It is
        deliberately not a precondition: only `_resolve_absolute` needs a delta,
        while the common ``rel_verbose`` fingerprint is delta-free, so refusing
        the whole rung for want of one would turn a layout-specific refusal into
        a rung-wide skip and leave the reachable layouts unreachable.

        Records `result.bug_table` and `BUG_TABLE_KEY` whether the fingerprint
        was buildable (``rel_verbose``) or only the table's existence was
        (non-verbose, an empty fingerprint) -- both are distinct recorded states,
        exactly as `SYSTEM_MAP_ADOPTED_KEY` records for its tier. Donor selection
        cannot consume the fingerprint yet -- donors carry none -- so today it is
        kept for forensic reporting and future donor ranking.
        """
        t0 = time.monotonic()
        if not _BUG_TABLE_FINGERPRINT_HAS_CONSUMER:
            result.timings["bug_table"] = time.monotonic() - t0
            LOGGER.info("%s", _BUG_TABLE_NO_CONSUMER_SKIP)
            return
        delta = _ksymtab_va_pa_delta(result)
        try:
            facts, reason = carve_bug_table(
                dump,
                arch,
                config,
                va_pa_delta=delta,
                va_bits=inferred_va_bits(result.metadata),
                version_hint=result.kernel_version or None,
            )
        except PakunodaError as exc:
            result.warnings.append(f"__bug_table carve failed: {exc}")
            LOGGER.warning("__bug_table carve failed: %s", exc)
            return
        finally:
            result.timings["bug_table"] = time.monotonic() - t0
        _kernel_tables_stage._record_bug_table_outcome(result, facts, reason)

    @staticmethod
    def _carve_kcrctab(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        symbols: Mapping[str, int],
        kaslr_shift: int,
    ) -> None:
        """Carve the ``__kcrctab`` modversions CRCs on the no-BTF branch.

        Pairs each CRC with its export by the linker's ``SORT`` order, from
        two name sources: the names `_merge_ksymtab` just recorded on
        `result.ksymtab` -- which is why this sits right after that rung --
        and the kallsyms ``__ksymtab_<name>`` symbols, which name the slots
        on their own when that rung was cost-gated away or ran without a
        delta (``KALLSYMS_ALL=y``). It feeds no symbols: this carve records
        facts under `result.kcrctab` and `KCRCTAB_KEY`, never merges into
        *symbols*. Evidence for the CRC-certified donor rung: the selector's
        ``kcrctab_anchors`` reads the record's anchors.

        *symbols* is the shared table in the **link** frame, as every caller
        on this branch holds it; the carve compares addresses against the
        dump's own bytes, so the bounding ``R`` symbols and the ``__ksymtab_*``
        symbols it reads are re-shifted into the runtime frame here with
        `reshift_va`, the same inverse every other memory comparison on this
        branch uses. The delta is each candidate the run already holds
        (`_image_delta_candidates`, most direct first), tried in turn; the
        carve vouches for one against the bytes before reading anything
        through it, so a wrong candidate is refused rather than read. The
        read is bounded (one CRC per export, ~70 KB at most), so there is no
        cost gate.
        """
        t0 = time.monotonic()
        try:
            facts, reason = _carve_kcrctab_over_deltas(
                result,
                dump,
                arch,
                _runtime_frame_bounds(arch, symbols, kaslr_shift),
                _image_delta_candidates(result, arch, symbols, kaslr_shift),
            )
        except PakunodaError as exc:
            result.warnings.append(f"__kcrctab carve failed: {exc}")
            LOGGER.warning("__kcrctab carve failed: %s", exc)
            return
        finally:
            result.timings["kcrctab"] = time.monotonic() - t0
        _record_kcrctab_outcome(result, facts, reason)

    # ------------------------------------------------------------------
    # Ladder C: profile-free hardware-anchor KASLR (no-BTF branch only)
    # ------------------------------------------------------------------

    @staticmethod
    def _carve_hardware_anchor(
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
    ) -> None:
        """Carve the kernel-text anchor from a CPU-mandated table, and record it.

        Called once, only on the no-BTF branch: `carve_hardware_anchors` sweeps
        every aligned frame in the dump, so it must not run on the BTF happy
        path. Records the `AnchorResult` on `result.hardware_anchor` and its
        numeric facts under `HARDWARE_ANCHOR_KEY`, or logs and leaves both unset
        when nothing validates as the architecture's table -- abstention is the
        package rule when memory does not prove the answer.
        """
        t0 = time.monotonic()
        result.hardware_anchor_swept = True
        anchor = carve_hardware_anchors(dump, arch)
        result.timings["hardware_anchor"] = time.monotonic() - t0
        _kernel_tables_stage._record_hardware_anchor(result, arch, anchor)

    def _maybe_carve_hardware_anchor(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        symbols: dict[str, int],
        kaslr_shift: int,
        clock: _RunClock,
        *,
        forced: bool = False,
    ) -> None:
        """Carve the hardware anchor when, and only when, it can pay for itself.

        `carve_hardware_anchors` sweeps every aligned frame in the whole dump,
        so it is never unconditional: on a multi-gigabyte image that sweep is
        the single most expensive thing a run could do, and the BTF happy
        path's ~24 s budget has no room for it. Two cost gates decide, and both
        must open.

        The first is "no slide established yet" (`_established_kaslr_slide`).
        kallsyms and vmcoreinfo both outrank the anchor, so when either has
        answered the sweep can only produce a coarser duplicate of a sharper
        number. A run that already carved an anchor is short-circuited on
        *result* directly rather than through that predicate: the anchor is not
        one of its rungs (its slide is an upper bound, not a measurement -- see
        `_established_kaslr_slide`), so "already carved" has to be asked as its
        own question, and asking it keeps a second call in one run a no-op
        instead of a repeat sweep.

        The second is "required symbols still unsatisfied"
        (`unsatisfied_required_symbols`, the same predicate `_merge_ksymtab`
        and `_merge_tracepoints` gate on -- one definition of "the symbol table
        is complete", not a private restatement per tier). A run whose table
        already answers everything Volatility needs has nothing left for a
        text-base anchor to position.

        Those two gates, not the branch it sits on, are what keep the happy
        path fast, which is why this may now run with BTF present. The carve
        used to be reachable only from the no-BTF branch, and that made it a
        dead end for the one regime that needs it most: a kernel built with
        ``CONFIG_DEBUG_INFO_BTF=y`` *and* ``CONFIG_KALLSYMS=n`` takes the BTF
        branch, so it reached `synthesize_init_task_va` with no text anchor at
        all and the R25 plausibility guard failing open on every candidate.
        On a dump with BTF *and* kallsyms the second gate is already closed, so
        the happy path pays nothing.

        The slide gate has one exception, and it exists because the sweep has
        two products rather than one. Its slide is the coarser duplicate the
        paragraph above describes, but the table it carves -- ``idt_table`` on
        x86-64 -- is a *symbol*, and no sharper rung produces it: kallsyms
        names it, vmcoreinfo does not. So a run whose slide came from
        vmcoreinfo's ``KERNELOFFSET`` while kallsyms found nothing used to skip
        the one thing that could still recover it, and `linux.check_idt` was
        unreachable by construction. When a `HARDWARE_ANCHOR_SYMBOLS` name is
        itself among the unsatisfied ones, the sweep is therefore still worth
        its cost and the slide gate stands aside. It cannot re-open on the
        happy path: a kallsyms table names ``idt_table``, so the exception
        tests false exactly where the slide gate used to do the work.

        Since W3 that exception is narrowed to runs with no kallsyms text
        symbol (``_stext``/``_text``). Where one exists the table alone no
        longer sweeps here: the synthesis tries the ``idt_descr`` pointer route
        first and carves on demand only when it is silent
        (`_on_demand_table_carver`). Where none exists the carve still runs
        before the synthesis, because its text base is then the only R25 bound
        `synthesize_init_task_va` has, and the synthesis compares the two
        routes instead of carving again.

        *forced* (``--force-recovery hardware``) skips both cost gates, so the
        synthesis compares the ``idt_descr`` route with the carve.
        """
        if result.hardware_anchor_settled:
            return
        if forced:
            clock.begin("hardware_anchor")
            self._carve_hardware_anchor(dump, arch, result)
            return
        unsatisfied = _unsatisfied_required(result, arch, symbols)
        if not unsatisfied:
            return
        needs_slide = self._established_kaslr_slide(kaslr_shift, result.vmcoreinfo) is None
        if not (needs_slide or _kernel_tables_stage._table_needs_sweep(symbols, unsatisfied)):
            return
        clock.begin("hardware_anchor")
        self._carve_hardware_anchor(dump, arch, result)

    def _on_demand_table_carver(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        *,
        seek_tables: bool,
    ) -> Callable[[], AnchorResult | None] | None:
        """A deferred hardware-anchor carve for the synthesis, or None.

        Offered only when *seek_tables* (`_seeks_hardware_tables`) and the run
        has not swept yet: a held anchor is compared rather than re-carved, and
        a sweep that already found nothing would only find nothing again.
        """
        if result.hardware_anchor_settled:
            return None
        if not seek_tables:
            return None

        def carve() -> AnchorResult | None:
            self._carve_hardware_anchor(dump, arch, result)
            return result.hardware_anchor

        return carve

    @staticmethod
    def _publish_kaslr_slide(result: PipelineResult) -> None:
        """Publish the slide this run holds under `KASLR_SHIFT_KEY`.

        The body is `pipeline_stages.kaslr._publish_kaslr_slide`, whose
        docstring carries the reasoning; the note rung's corroboration is
        `_note_slide_stands`, handed over so it resolves here.
        """
        _kaslr_stage._publish_kaslr_slide(result, note_stands=Pipeline._note_slide_stands)

    @staticmethod
    def _note_slide_stands(result: PipelineResult, note: VMCoreinfoFacts) -> bool:
        """Whether this run's own gates leave the note's ``KERNELOFFSET`` standing.

        Two questions, because the evidence is in two places. A refusal
        `_link_frame_slide` already reached is authoritative and recorded under
        `LINK_FRAME_NOTE_DECLINED_KEY` -- it saw the kallsyms scan metadata,
        which is out of scope by the time the run publishes its conclusion, so
        its verdict on the image-delta gate cannot be recomputed here. Absence
        of that key is "not judged", not "approved", so the gates that *can* be
        re-applied are re-applied, through the same predicate rather than a
        second spelling of it; passing `_NO_KALLSYMS_METADATA` below makes
        `_kallsyms_implied_slide` abstain for want of inputs, which is the
        abstention that gate already documents. In plain terms:
        `_note_slide_is_corroborated` runs three gates for `_link_frame_slide`
        and only the first two here -- the symbol-overlap gate and the
        KASLR-alignment gate -- with the image-delta gate's verdict supplied
        separately, above, from `LINK_FRAME_NOTE_DECLINED_KEY`.

        No architecture means no `kaslr_alignment` to test against and so no
        corroboration -- which cannot happen past step 2 of a real run, where
        `result.architecture` is assigned, and is the conservative answer if it
        ever does.
        """
        if result.metadata.get(LINK_FRAME_NOTE_DECLINED_KEY):
            return False
        arch = result.architecture
        if arch is None:
            return False
        return _note_slide_is_corroborated(arch, note, _NO_KALLSYMS_METADATA, result, warn=False)

    #: The body and its reasoning live in `pipeline_stages.kaslr`.
    _established_kaslr_slide = staticmethod(_kaslr_stage._established_kaslr_slide)

    @staticmethod
    def _report_base_frame(
        result: PipelineResult,
        kallsyms_result: ScanResult,
        kaslr_shift: int,
    ) -> None:
        """Record the frame the kallsyms addresses are expressed in.

        Symbols based on a stored `relative_base` are runtime addresses, and
        the de-shift that follows turns them into the link addresses Volatility
        expects. Symbols based on a link-time constant are already in the link
        frame, so the de-shift correctly does nothing -- but the KASLR shift
        then reads as zero for a kernel that may well have been randomised, and
        that number must not be presented as a measurement.

        Retained as the `Pipeline`-level seam for this rule, and as the home of
        its regression tests, although `_execute` now reaches the same logic
        through `deshift_and_report`. Both share `base_provenance`, so the two
        cannot drift apart.
        """
        frame, strategy, warnings = base_provenance(kallsyms_result.metadata, kaslr_shift)
        result.metadata[KALLSYMS_BASE_FRAME_KEY] = frame
        result.metadata["kallsyms_base_strategy"] = strategy
        # Mirrored from the scan under the scanner's own key, exactly as
        # `apply_report` does it, so the two seams cannot answer the container
        # question differently. Deliberately unrenamed: this key is *not* an
        # instance of the `kallsyms_base_frame` naming trap the line above it
        # belongs to -- see `core.deshift.KALLSYMS_CONTAINER_KEY`.
        result.metadata[KALLSYMS_CONTAINER_KEY] = container_from_metadata(kallsyms_result.metadata)
        result.warnings.extend(warnings)

    # ------------------------------------------------------------------
    # A10: Banner proximity revalidation
    # ------------------------------------------------------------------

    _BANNER_ISOLATION_RADIUS = 128 * 1024 * 1024  # 128 MB

    def _revalidate_banner_proximity(
        self,
        result: PipelineResult,
        btf_results: list[ScanResult],
        kallsyms_results: list[ScanResult],
        *,
        symbols: Mapping[str, int] | None = None,
        arch: ArchDefinition | None = None,
        kaslr_shift: int = 0,
    ) -> None:
        """A10: reject the selected banner if it is isolated from anchors.

        **A symbol table that names ``linux_banner`` settles the question
        first.** When that VA translates to the physical offset of a banner
        candidate, that candidate is the kernel's own ``.rodata`` copy and is
        selected outright; proximity is not asked. Proximity is a heuristic
        and loses to page-cached copies that happen to sit beside a *second*
        BTF blob -- measured on ``arch_newest_x86_64__avml.lime``, where it
        chose a 159-byte stale copy 0.6 MB from a BTF duplicate over the real
        banner at the translated address. When the table has no
        ``linux_banner``, no translation is available, or the translated
        offset holds no banner candidate, the proximity rule below runs
        unchanged.

        After BTF and kallsyms scans complete, their physical addresses
        serve as ground-truth .rodata anchors. If the highest-confidence
        banner is >128 MB from every anchor AND another banner candidate
        is closer, switch to that candidate and update the result's
        banner_bytes and kernel_version, and append a warning naming both
        addresses. ``result.scan_results`` is deliberately NOT reordered,
        so a later reader of that list still sees the confidence-sorted
        order the scanner produced, not this method's pick.

        When all banners are equally isolated (e.g. no BTF / no kallsyms),
        the original selection stands — this filter only acts when
        proximity evidence is available AND contradicts the initial pick.

        "The selected banner" is the one the run holds (`result.banner_phys`),
        not scan order's first hit: Step 2.1 may have moved the selection to
        the running kernel's banner. And once the running kernel's note has
        named a release, only that release's hits are candidates here -- a
        proximity heuristic must not overrule the kernel's own note by
        re-selecting another image's banner.
        """
        banner_candidates = _revalidation_candidates(result)
        if len(banner_candidates) < 2:
            return  # nothing to revalidate

        translated = _symbol_banner_phys_candidates(
            result, kallsyms_results, symbols or {}, arch, kaslr_shift
        )
        if _discovery_stage._select_translated_banner(result, banner_candidates, translated):
            return

        anchors = [sr.offset for sr in btf_results] + [sr.offset for sr in kallsyms_results]
        switch = _discovery_stage._isolated_banner_switch(
            result, banner_candidates, anchors, self._BANNER_ISOLATION_RADIUS
        )
        if switch is not None:
            _discovery_stage._switch_to_closer_banner(result, *switch)

    @staticmethod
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

        A uniform base error is invisible from inside the profile, but an
        address in the linear map is not: it means a recovery path returned a
        heap object instead of a static symbol. Asking that question of every
        symbol alike is what flagged a few hundred correct per-CPU offsets on
        x86_64; the per-symbol classes are what make the question specific
        enough to act on.

        Omit rather than emit. Callers must run this after every recovery has
        had its turn, so that "still violating" means "nothing replaced it"
        rather than "not recovered yet". Anomalies with no class are reported
        and kept: "one of these two sources is wrong" does not say which, and is
        no grounds for deleting either.

        *already_reported* names the symbols whose anomaly an earlier
        `apply_report(..., report_anomalies=True)` has already turned into a
        warning. The WS8 leg is such a caller -- its kallsyms table arrives from
        `profile_selector`, which reports as it de-shifts -- and without this
        the same anomaly would be warned about twice in one run. Drop warnings
        are never suppressed: a symbol being *removed* is new information that
        whoever reported the anomaly did not have.

        *percpu_span* is the BTF `.data..percpu` DATASEC width when this run
        parsed one, and it bounds the PERCPU_OFFSET class where the
        `__per_cpu_start`/`__per_cpu_end` pair is absent -- which is every
        `CONFIG_KALLSYMS_ALL=n` kernel, exactly the regime whose per-CPU
        symbols now come from BTF in the first place.

        *kaslr_shift* is the slide *symbols* were de-shifted by. Every
        capture-specific module address still at its published value is
        classed `AddressClass.MODULE` here (`_module_resident_classes`), and
        that class is judged in the running frame, so it needs the slide to
        get back there. The default 0 is right for a caller whose table holds
        no module addresses, which is every caller but the BTF leg's step 5.9.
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

    # ------------------------------------------------------------------
    # Tier 1: vmcoreinfo-driven type synthesis (exact metadata)
    # ------------------------------------------------------------------

    def _try_vmcoreinfo_types(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
    ) -> bool:
        """Synthesize a profile from a cross-validated vmcoreinfo note; True if used.

        Ordered above the donor `no_btf_fallback` because exact metadata beats a
        near match: the note carries this build's own ``OFFSET()``/``SIZE()``
        lines, where a donor carries a neighbour's. The leg is gated three ways
        and falls through unchanged on any miss -- there must be a note that
        could describe ``task_struct`` at all, it must cross-validate against
        kallsyms (so its KASLR frame is confirmed, not merely its OSRELEASE),
        and the synthesized profile must pass schema/gate loadability and not be
        contradicted by the structural probe.

        The probe is the project's usual gate: it *refuses* on positive
        evidence -- a claimed offset that reads the wrong bytes -- but returns
        accepted when it cannot resolve an anchor (no banner_phys, or ``syms``
        without ``init_task``), so a pass is "not contradicted", not "confirmed
        against real memory". The stronger guarantee is that the offsets are the
        kernel's own, not that the probe re-derived them.

        *syms*/*kaslr_shift* are the shared live-kallsyms scan, done once by the
        caller and handed to the donor path too, so the note's KASLR frame is
        cross-validated without this leg paying for a second scan.

        The first gate only became answerable when `_merge_vmcoreinfo` started
        running on this branch: before that, nothing put a vmcoreinfo candidate
        into ``result.scan_results`` on a donor run, so
        `note_declares_task_layout` was False for a structural reason and this
        whole method was unreachable. It is still False on all four donor
        corpus images -- 3.10, 4.15 and 4.19 notes publish no
        ``SIZE(task_struct)`` -- so the leg keeps declining. The difference is
        that it now declines on the evidence rather than on the plumbing.

        A note that did not cross-validate goes to Tier 1b: no kallsyms
        overlap, so the note's KASLR frame came from its own KERNELOFFSET
        rather than being confirmed against symbols. That regime cannot
        cross-validate, so acceptance rests on a conclusive memory-content
        check against the dump's own init_task (`_try_vmcoreinfo_types_blind`).
        """
        if arch is None or not note_declares_task_layout(result.scan_results):
            return False
        facts, _rejections = select_vmcoreinfo(
            result.scan_results,
            arch=arch,
            kernel_release=result.kernel_version or "",
            kallsyms_symbols=syms,
        )
        if facts is None:
            return False
        if not facts.cross_validated:
            return self._try_vmcoreinfo_types_blind(dump, arch, result, facts)
        return self._accept_cross_validated_note(dump, arch, result, syms, kaslr_shift, facts)

    def _accept_cross_validated_note(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
        facts: VMCoreinfoFacts,
    ) -> bool:
        """Build a cross-validated note's store and accept it through the shared tail."""
        store = build_vmcoreinfo_type_store(
            facts, arch, symbols=syms, banner_bytes=result.banner_bytes
        )
        if store is None:
            return False
        return (
            self._accept_synthesized_profile(
                dump,
                arch,
                result,
                syms,
                kaslr_shift,
                store,
                probe_key="vmcoreinfo_types_probe",
                provenance_key=VMCOREINFO_TYPES_PROVENANCE_KEY,
                provenance=_vmcoreinfo_types_provenance(facts, "cross_validated"),
            )
            is None
        )

    def _accept_synthesized_profile(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
        store: TypeStore,
        *,
        probe_key: str,
        provenance_key: str,
        provenance: dict[str, Any],
        init_task_phys: int | None = None,
        required_plugins: tuple[str, ...] = (),
    ) -> str | None:
        """Seal, validate, judge loadability, probe, and record a synthesized profile.

        The one tail every exact-metadata leg ends on, so the vmcoreinfo and
        layout legs cannot drift in what "accepted" means: the profile is
        stamped reconstructed before it is checked (so the checked dict is
        the emitted dict), it must pass schema and Vol3 loadability, and the
        structural probe must not contradict it against the dump. None on
        acceptance, with ``result`` carrying the store, the ISF, the
        validation and *provenance* under *provenance_key*; otherwise the
        reason, with only the probe verdict recorded under *probe_key* --
        a rejected candidate leaves no profile state for the donor path.

        *init_task_phys* anchors the probe when the leg placed ``init_task``
        itself; the vmcoreinfo leg leaves it to the probe's own anchoring.
        A supplied anchor is one the leg placed and self-tested (banner
        self-test plus ``swapper`` in-window), so it outranks the banner
        delta there -- which otherwise lands on a stale second image copy
        on some dumps. *required_plugins* names the plugin contracts the document must also
        satisfy (`LAYOUT_STAGE1_PLUGINS` for the layout leg); the vmcoreinfo
        leg passes none, which leaves its gate exactly as it was.
        """
        judged = self._judge_synthesized_profile(
            dump,
            arch,
            result,
            syms,
            kaslr_shift,
            store,
            init_task_phys=init_task_phys,
            prefer_supplied_anchor=init_task_phys is not None,
        )
        result.metadata[probe_key] = judged.verdict.to_metadata()
        unready = _unready_plugins(judged.isf, arch.name, required_plugins)
        if not judged.loadability.loadable or not judged.verdict.accepted or unready:
            return _synthesized_profile_refusal(judged.loadability, judged.verdict, unready)
        self._commit_synthesized_profile(result, store, judged, provenance_key, provenance)
        return None

    @staticmethod
    def _judge_synthesized_profile(
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
        store: TypeStore,
        *,
        init_task_phys: int | None = None,
        prefer_supplied_anchor: bool = False,
    ) -> _JudgedProfile:
        """Seal, validate, judge loadability and probe *store*; records nothing.

        The profile is stamped reconstructed before it is checked, so the
        checked dict is the emitted dict. *prefer_supplied_anchor* is the
        probe's verified-anchor opt-in, passed through unchanged because the
        two callers answer it differently for the same *init_task_phys*.
        """
        isf = store.to_isf_dict()
        _seal_emitted_isf(dump, arch, result, isf, stamp_reconstructed_provenance)
        validation = validate_isf(isf, check_schema=True)
        loadability = assess_vol3_loadability(isf, validation, arch.name)
        verdict = probe_profile(
            dump,
            arch,
            isf,
            settled_banner_phys(result),
            syms,
            kaslr_shift,
            init_task_phys=init_task_phys,
            prefer_supplied_anchor=prefer_supplied_anchor,
        )
        return _JudgedProfile(isf, validation, loadability, verdict)

    def _commit_synthesized_profile(
        self,
        result: PipelineResult,
        store: TypeStore,
        judged: _JudgedProfile,
        provenance_key: str,
        provenance: dict[str, Any],
    ) -> None:
        """Make *judged* the run's profile: store, ISF, validation, provenance, success."""
        result.type_store = store
        result.metadata[provenance_key] = provenance
        self._record_validation(
            result, judged.isf, validation=judged.validation, loadability=judged.loadability
        )
        result.isf_json = judged.isf
        result.success = True

    def _try_vmcoreinfo_types_blind(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        facts: VMCoreinfoFacts,
    ) -> bool:
        """Accept a kallsyms-free note, gated on a memory-content check; True if used.

        The kallsyms-free regime -- no BTF and no kallsyms, only a banner and a
        vmcoreinfo note carrying KERNELOFFSET plus ``task_struct`` offsets --
        cannot cross-validate the note's KASLR frame against symbols, so the fast
        path's confirmation is unavailable here. Acceptance instead rests on a
        conclusive memory-content validation: locate ``init_task`` by a
        symbol-free ``swapper/0`` scan, then read ``comm`` and ``pid`` at the
        note's own offsets and require the kernel's known idle-task values. If
        any required piece is missing or a read is inconclusive, this declines
        and the donor path handles the dump -- an unvalidated profile is never
        emitted.

        The structural probe (`probe_profile`) is run for its record but is not
        the gate here: it anchors through ``linux_banner``'s VA, which a note
        does not carry, so it comes back inconclusive-accepted. The
        memory-content check above is what authorizes acceptance.

        The steps, in order: 1-2 the preconditions (`_blind_note_usable`);
        3. anchor without symbols -- init_task's physical address via a
        symbol-free "swapper/0" structural scan; 4. the conclusive
        memory-content validation, the safety gate, where both reads must run
        and both must match, or decline; 5-6 the note's store, judged
        (`_loadable_blind_profile`); 7. accept.
        """
        if not _blind_note_usable(result, facts):
            return False
        base = find_init_task_blind(dump, arch)
        if base is None or not self._blind_init_task_matches(dump, arch, facts, base):
            return False
        loadable = self._loadable_blind_profile(dump, arch, result, facts, base)
        if loadable is None:
            return False
        store, judged = loadable
        result.metadata["vmcoreinfo_types_probe"] = judged.verdict.to_metadata()
        self._commit_synthesized_profile(
            result,
            store,
            judged,
            VMCOREINFO_TYPES_PROVENANCE_KEY,
            _vmcoreinfo_types_provenance(facts, "blind_probe"),
        )
        return True

    def _loadable_blind_profile(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        facts: VMCoreinfoFacts,
        base: int,
    ) -> tuple[TypeStore, _JudgedProfile] | None:
        """Steps 5-6 of the kallsyms-free leg: the note's store, judged; None unless loadable.

        5. Build the store from the note's own layout.

        6. Seal, validate and probe through the shared judge, then gate on
           Vol3 loadability alone. The probe is recorded but not the gate:
           step 4's memory-content check is what authorized acceptance. It is
           anchored all the same -- a vmcoreinfo note carries no linux_banner
           VA, so the probe used to abstain here and record an accept backed
           by nothing, while step 3's own `base` sat in scope. Passing it
           costs no I/O worth naming and turns that empty record into five
           real checks against the note's own offsets, three of which
           (`tgid`, `mm`, `tasks_pointers`) step 4 does not make. An anchored
           refutation is recorded but still not gated on; gating it would
           change this leg's answers and wants its own measured decision.
        """
        note_symbols = dict(facts.symbols)
        store = build_vmcoreinfo_type_store(
            facts, arch, symbols=note_symbols, banner_bytes=result.banner_bytes
        )
        if store is None:
            return None
        judged = self._judge_synthesized_profile(
            dump,
            arch,
            result,
            note_symbols,
            0,
            store,
            init_task_phys=base,
        )
        if not judged.loadability.loadable:
            return None
        return store, judged

    @staticmethod
    def _blind_init_task_matches(
        dump: MemoryDump,
        arch: ArchDefinition,
        facts: VMCoreinfoFacts,
        base: int,
    ) -> bool:
        """Whether the dump's init_task matches the note's offsets at ``base``.

        The conclusive memory-content gate for the kallsyms-free path: using the
        note's own ``OFFSET(task_struct.comm)`` and ``OFFSET(task_struct.pid)``,
        read ``comm`` and require it start with ``b"swapper/0"`` (the idle task's
        name once secondary CPUs are up), and read the 4-byte ``pid`` and require
        it be zero. Both checks must actually run and pass; any missing offset or
        read error is a decline, never a pass. This is what separates a note that
        describes this exact running kernel from one whose frame happens to look
        plausible.
        """
        comm_offset = facts.member_offset("task_struct", "comm")
        pid_offset = facts.member_offset("task_struct", "pid")
        if comm_offset is None or pid_offset is None:
            return False
        try:
            comm = dump.read(base + comm_offset, len(b"swapper/0"))
            pid = dump.read_u32(base + pid_offset, arch.endianness)
        except MemoryAccessError:
            return False
        return comm.startswith(b"swapper/0") and pid == 0

    def _try_layout_types(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
    ) -> bool:
        """Recover the pslist/pstree layout from the image itself; True if used.

        Ladder A rung 4 (roadmap N5): the regime with kallsyms but neither
        BTF, DWARF nor a note that publishes ``task_struct``. Sits between
        the vmcoreinfo-types leg and the donor rung because its facts are
        this build's own, read out of ``init_task`` and the task ring, where
        a donor's are a neighbour's. Gated in `_layout_leg_gate` (config,
        architecture, a kallsyms table naming ``init_task`` -- the decline
        names the regime -- and RANDSTRUCT), then ``init_task`` is placed
        physically from the deltas the run already holds, the solvers run
        (`run_layout_legs`), the merged claims are emitted through the same
        `build_layout_type_store` the note leg uses, and the profile ends on
        the shared `_accept_synthesized_profile` tail. Every outcome is
        recorded under `LAYOUT_TYPES_KEY`; a decline keeps the claims on
        ``result.layout_claims`` for the rungs below and falls through.

        A `PakunodaError` inside the leg is recorded as its decline rather
        than ending the run: the donor rung below is still a valid answer.
        """
        t0 = time.monotonic()
        try:
            return self._run_layout_leg(dump, arch, config, result, syms, kaslr_shift)
        except PakunodaError as exc:
            LOGGER.warning("Layout-recovery leg failed: %s", exc)
            return _decline_layout_leg(result, f"leg failed: {exc}")
        finally:
            result.timings["layout_types"] = time.monotonic() - t0

    def _run_layout_leg(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
    ) -> bool:
        """`_try_layout_types` without the timing and error envelope."""
        reason = _layout_leg_gate(result, config, arch, syms)
        if reason is not None or arch is None:
            return _decline_layout_leg(result, reason or "no architecture resolved")
        runtime = _runtime_frame_symbols(arch, syms, kaslr_shift)
        placed = _place_init_task_for_layout(result, dump, arch, syms, runtime, kaslr_shift)
        if placed.image is None or placed.report is None or placed.phys is None:
            return _decline_layout_leg(
                result, "init_task could not be placed physically: " + "; ".join(placed.tried)
            )
        synthesised = _synthesise_layout_banner(result, arch, syms, runtime, kaslr_shift, placed)
        run = run_layout_legs(
            image=placed.image,
            image_report=placed.report,
            arch=arch,
            symbols=runtime,
            init_task_phys=placed.phys,
            kernel_version=result.kernel_version,
            va_bits=_layout_va_bits(result, arch),
            page_size=_note_page_size(result),
        )
        record = _record_layout_run(
            result, arch, syms, kaslr_shift, run, synthesised, placement=placed
        )
        record_library_view(
            result,
            dump,
            arch,
            placed_init_task(arch, placed.phys, placed.image.va_pa_delta, kaslr_shift),
            syms,
            kaslr_shift,
            derived_root_va=run.walker_report.derived_pgd_va,
        )
        return self._emit_layout_profile(
            dump, arch, result, syms, kaslr_shift, run, record, placed.phys
        )

    def _emit_layout_profile(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        syms: dict[str, int],
        kaslr_shift: int,
        run: LayoutLegRun,
        record: dict[str, Any],
        init_task_phys: int,
    ) -> bool:
        """Emit the merged claims as a profile through the shared tail; True if accepted."""
        oracle = BoundedSizeOracle(RecoveredLayout(run.claims, regime=LAYOUT_LEG_REGIME))
        store = build_layout_type_store(
            oracle,
            arch,
            symbols=syms,
            banner_bytes=result.banner_bytes,
            provenance=LAYOUT_TYPES_PROVENANCE,
        )
        if store is None:
            return _decline_layout_leg(result, _unwalkable_reason(oracle, run.walker_report))
        record["task_struct_size"] = _task_struct_size_record(oracle)
        refusal = self._accept_synthesized_profile(
            dump,
            arch,
            result,
            syms,
            kaslr_shift,
            store,
            probe_key=LAYOUT_TYPES_PROBE_KEY,
            provenance_key=LAYOUT_TYPES_KEY,
            provenance=record,
            init_task_phys=init_task_phys,
            required_plugins=LAYOUT_STAGE1_PLUGINS,
        )
        if refusal is not None:
            return _decline_layout_leg(result, refusal)
        _log_layout_leg_accepted(run, record)
        return True

    def _run_no_btf_legs(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        *,
        ws8_already_tried: bool = False,
    ) -> bool:
        """Run every leg that builds a profile without parsed BTF.

        Kallsyms, vmcoreinfo types, the donor fallback and WS8, in that order.
        Returns True as soon as one of them completes the run, and False when
        none did -- leaving the terminal error to the caller, because the two
        call sites know different things: one found no BTF blob at all, the
        other found candidates that would not parse.

        *ws8_already_tried* skips the closing WS8 call, for the parse-failure
        caller, which has already run WS8 before falling through to here.

        No-BTF fallback: try profile selection via struct detection. The sink
        (*reports*, made by `_no_btf_kallsyms`) collects the kallsyms table the
        donor attempt scans for.
        It is filled whether or not a donor is found, and that is the point:
        when `no_btf_fallback` returns None the next move is WS8, which sits
        upstream of step 5 and so has no other way to obtain a symbol table.
        Before this it dropped a fully recovered, de-shifted kallsyms on the
        floor metres from the code that needed it, and emitted an ISF with no
        symbols at all -- which Volatility cannot load, since without
        `init_task` automagic cannot even build a layer. Scan live kallsyms
        once here, shared by the vmcoreinfo-types leg (which cross-validates
        its note against it) and the donor path. Both need it, and
        `no_btf_fallback` scans on this branch regardless, so scanning here
        instead is not an added cost -- it removes the second scan the two legs
        used to run back to back, which also re-printed every de-shift
        warning.

        Ladder B rung 3: carve __ksymtab exports (survives CONFIG_KALLSYMS=n,
        byte-identical on ARM64) and gap-fill the shared symbol table before
        the type legs consume it, so the vmcoreinfo-types leg, the donor
        fallback and WS8 all see the enriched table. Cost-gated: a satisfied
        kallsyms table skips it. `kaslr_shift` de-shifts carved runtime VAs
        into the link frame the shared table is kept in. Guarded on `arch`,
        which `_discovery_wave` always resolves to a concrete definition; the
        hardware anchor before it shares the guard.

        The leg owns a class map of its own, handed to the rung and then to
        the one per-CPU frame step, which runs here because this leg has no
        step 5.4e: the rung is its last per-CPU tier. Nothing else on this leg
        reads the map. No DATASEC either, so the step has no BTF record to
        verify. The modules sweep that follows is still timed under "ksymtab",
        as when the sweep ran inside the rung.

        Leg C evidence: pair every export's modversions CRC with its name, by
        the linker's SORT order, against the names the ksymtab rung just
        recorded. Bounded read, no cost gate; records facts only, merges
        nothing. Placed after the rung because it needs `result.ksymtab`, and
        before the tracepoints carve so a deadline hit in that full-dump sweep
        cannot cost it.

        Ladder B: carve __tracepoints_ptrs into __tracepoint_* named anchors and
        gap-fill the shared table the same way. Cost-gated on the table the
        ksymtab rung may have just enriched; consumes the ksymtab abs64
        self-derived delta when one exists, locates-only otherwise (the
        page-table tier supplies a delta later).
        """
        probe = _LinkFrameNoteProbe(result, dump, arch, config, clock)
        syms, kaslr_shift, reports = self._no_btf_kallsyms(dump, arch, config, result, clock, probe)
        classes: dict[str, AddressClass] = {}
        if arch is not None:
            self._no_btf_hardware_anchor(dump, arch, config, result, clock, syms, kaslr_shift)
            clock.begin("ksymtab")
            self._merge_ksymtab(result, dump, arch, config, syms, kaslr_shift, classes=classes)
            _resolve_percpu_frame(result, arch, syms, classes, None, verify=False)
            _attempt_modules_after_ksymtab(result, dump, arch, config, syms, kaslr_shift)
            clock.begin("kcrctab")
            self._carve_kcrctab(result, dump, arch, syms, kaslr_shift)
            clock.begin("tracepoints")
            self._merge_tracepoints(result, dump, arch, config, syms, kaslr_shift)
            self._no_btf_vmcoreinfo(dump, arch, config, result, clock, syms, probe)
        if self._no_btf_type_legs(dump, arch, config, result, clock, syms, kaslr_shift, classes):
            return True
        return self._no_btf_donor_or_ws8(
            dump,
            arch,
            config,
            result,
            clock,
            syms,
            kaslr_shift,
            reports,
            probe,
            ws8_already_tried,
        )

    def _no_btf_kallsyms(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        probe: _LinkFrameNoteProbe,
    ) -> tuple[dict[str, int], int, list[DeshiftReport]]:
        """The no-BTF leg's one live kallsyms scan: its table, its slide, its report sink.

        The stage boundary is named for what an operator sees, not for which
        leg reached it: the BTF leg's Step 5 boundary is called "kallsyms" too,
        and the two legs are mutually exclusive, so one name cannot appear
        twice in a run.

        The clock is the run's `Deadline`. Until R163 this leg reached
        `KallsymsScanner` through a function that took none, so every
        checkpoint inside the scan was a no-op and a scan measured at 256 s
        could not be interrupted.
        """
        ks_reports: list[DeshiftReport] = []
        if arch is not None:
            self._settle_kallsyms_directing_note(result, dump, arch, config, clock)
        clock.begin("kallsyms")
        syms, kaslr_shift = _scan_live_kallsyms(
            dump,
            arch,
            config,
            result,
            report_sink=ks_reports,
            link_frame_slide=probe,
            deadline=clock,
        )
        return syms, kaslr_shift, ks_reports

    def _no_btf_hardware_anchor(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        syms: dict[str, int],
        kaslr_shift: int,
    ) -> None:
        """Ladder C: profile-free KASLR from a CPU-mandated table, and its forced record.

        The x86-64 IDT or the aarch64 exception vectors. It is a full-dump
        aligned-frame scan, so `_maybe_carve_hardware_anchor` owns the cost
        gates that decide whether it runs at all -- an established slide, or
        an already-satisfied symbol table, and either one closes it. The same
        call is made on the BTF branch (step 5.4c); the gates, not the branch,
        are what protect the happy path's ~24s budget.

        This leg runs no synthesis, so nothing else records the carve.
        """
        self._maybe_carve_hardware_anchor(
            dump,
            arch,
            result,
            syms,
            kaslr_shift,
            clock,
            forced=config.forces("hardware"),
        )
        _record_forced_hardware_carve(result, syms)

    def _no_btf_vmcoreinfo(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        syms: dict[str, int],
        probe: _LinkFrameNoteProbe,
    ) -> None:
        """Consult the note the kernel wrote about itself, on this branch too.

        Until now `_merge_vmcoreinfo` was called only from the BTF branch and
        from WS8, and `VMCoreinfoScanner` is instantiated nowhere else -- so a
        donor run left `result.vmcoreinfo` at None, the emitted profile was
        never cross-checked against the kernel's own layout lines, and
        `_try_vmcoreinfo_types`' first gate,
        `note_declares_task_layout(result.scan_results)`, was unconditionally
        False because nothing had ever put a vmcoreinfo candidate in
        `scan_results`. That leg was dead for a structural reason rather than
        an evidential one.

        All four donor/no-BTF corpus images do carry a real, acceptable note --
        `centos7_dump_mem`, `centos-7_3.10.0-1160.el7`,
        `debian-10_4.19.0-27-amd64` and `ubuntu-18.04_4.15.0-213-generic` --
        each with 13 `SYMBOL()`, 24-27 `OFFSET()`, 8 `SIZE()` and 11-12
        `NUMBER()` lines, all accepted by `select_vmcoreinfo` with zero
        rejections. The harness reported `fired: false` for them because
        nothing ever looked, not because no note exists.

        Cost: one full-dump `OSRELEASE=` sweep, measured at 13.3-15.2 s cold
        and ~3 s warm on the 8.6 GB images and 1.8 s on the 1.07 GB `dump.mem`
        -- 1-2 % of a warm donor run, up to 11 % cold. That is the same order
        as `isf_validate`, which this leg already pays. Value: the layout
        cross-check gains 134 checkable facts across the four images
        (measured: 0 contradictions), and the same sweep yields `SYMBOL()`
        names the donor leg has no other way to obtain -- `swapper_pg_dir`,
        `init_level4_pgt`, `node_data`, `mem_section`, `vmap_area_list` -- plus
        `NUMBER()` values such as CentOS 7's `phys_base`.

        Placed *after* `_merge_ksymtab`, not before it as the BTF branch does,
        and that is deliberate: the earlier slot would hand the carve
        `_usable_note_image_delta`. A wrong delta on a leg with no oracle
        produces correctly-named, uniformly-wrong symbols and exits 0 -- the
        failure the 2026-09-08 work recorded -- so giving the carve a delta
        here is a separate, measured change and is not part of this one.

        Trap: `ubuntu-18.04_4.15.0-213-generic`'s image_id is a stale label.
        The dump actually runs 4.15.0-212-generic, which is what its banner,
        its `run.kernel_version` and its note all say. Match a note against
        the image_id's release and it is spuriously rejected; match against
        the detected release, as `result.kernel_version` does here, and it is
        accepted.

        The scan is owned here rather than left to `_merge_vmcoreinfo`, which
        would otherwise scan for itself. The WS8 leg merges the note a second
        time -- into its own symbol table, which is a different dict and
        really does need filling -- and without a list to hand it, that merge
        pays a second whole-dump `OSRELEASE=` sweep (13.3-15.2 s cold on the
        8.5 GB images) and then overwrites `result.timings["vmcoreinfo"]` with
        it, so the duplicate does not even show up in the run's own record.
        Splitting the scan out restores the "once per run" property both
        docstrings claim.

        The merge stays exactly where it is -- after `_merge_ksymtab`, for the
        reason spelt out above -- and the probe cannot have moved it: nothing
        before it assigns `result.vmcoreinfo`. Skipping it on a None is what
        the merge's own early return did.
        """
        clock.begin("vmcoreinfo")
        if probe.candidates is None:
            probe.candidates = self._scan_vmcoreinfo(result, dump, arch, config, clock)
        if probe.candidates is not None:
            self._merge_vmcoreinfo(
                result,
                dump,
                arch,
                config,
                syms,
                deadline=clock,
                candidates=probe.candidates,
            )

    @staticmethod
    def _name_ksymtab_late(
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        syms: dict[str, int],
        kaslr_shift: int,
        classes: dict[str, AddressClass],
    ) -> None:
        """Name the located ``__ksymtab`` under the note's delta (N5-12 part i).

        Here rather than inside `_merge_ksymtab` because the no-BTF branch
        merges the note only after that rung; see
        `kernel_tables._name_ksymtab_late` for the preconditions. The namer is
        looked up on this module, where the tests patch the carves.
        """
        _kernel_tables_stage._name_ksymtab_late(
            result,
            dump,
            arch,
            config,
            syms,
            kaslr_shift,
            classes=classes,
            namer=name_located_ksymtab,
        )

    def _no_btf_type_legs(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        syms: dict[str, int],
        kaslr_shift: int,
        classes: dict[str, AddressClass] | None = None,
    ) -> bool:
        """The exact-metadata legs, before any donor: True once one completes the run.

        Tier 1: exact metadata beats a near match. When the dump carries a
        cross-validated vmcoreinfo note with task_struct offsets, synthesize
        the profile from the kernel's own layout before reaching for a donor.
        Declines cleanly to the donor path on any miss.

        Ladder A rung 4: the image's own layout, read out of its static
        instances and task ring, before any donor. Declines keep their facts
        on the result for the rungs below.

        First, the late ``__ksymtab`` naming (N5-12): the note the branch just
        merged carries the image delta a PREL32 carve located-but-unnamed table
        was waiting for, and both type legs read the names it adopts.
        *classes* is the ksymtab rung's address-class map.
        """
        if arch is not None:
            self._name_ksymtab_late(result, dump, arch, config, syms, kaslr_shift, classes or {})
        clock.begin("vmcoreinfo_types")
        if self._try_vmcoreinfo_types(dump, arch, config, result, syms, kaslr_shift):
            return True
        clock.begin("layout_types")
        return bool(self._try_layout_types(dump, arch, config, result, syms, kaslr_shift))

    def _no_btf_donor_or_ws8(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        syms: dict[str, int],
        kaslr_shift: int,
        ks_reports: list[DeshiftReport],
        probe: _LinkFrameNoteProbe,
        ws8_already_tried: bool,
    ) -> bool:
        """The donor leg, then WS8 unless the caller already ran it.

        Ladder A / donor-selection input: carve the __bug_table build
        fingerprint before reaching for a donor. Runs only here, on the donor
        path -- the sweep is not paid when an exact-metadata leg already
        returned. The fingerprint is sharper than the banner but donor
        selection cannot consume it yet (donors carry none), so the carve is
        held off by `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` until one can.

        Publish the slide before the leg that consumes it. The de-shift
        measured one and `apply_report` recorded it, but nothing turned that
        reading into the run's own conclusion -- so on `debian32-memdump3.raw`
        a measured 0x4000000 sat in the report while every consumer downstream
        had to assume zero. `donor_data_symbols` is the first consumer that
        must not.

        The sink goes across as-is, empty or not: an empty one here means the
        scan ran and found nothing, which is a different fact from "nobody has
        scanned" and must not be answered by re-running the most expensive
        step in the run. Named the same on both legs for the same reason
        `kallsyms` is: `isf_validate` and this one each appear at two call
        sites, on branches that cannot both run, so one name still means one
        stage in any given run. The vmcoreinfo candidates were already swept;
        WS8 merges the note again into its own table, and handing the list
        across is what keeps the sweep to one per run.
        """
        if arch is not None:
            clock.begin("bug_table")
            self._carve_bug_table(result, dump, arch, config)
        self._publish_kaslr_slide(result)
        isf_json = self._select_donor(
            dump, arch, config, result, clock, syms, kaslr_shift, ks_reports
        )
        if isf_json is not None:
            self._emit_donor_profile(dump, arch, config, result, clock, isf_json)
            return True
        if ws8_already_tried:
            return False
        clock.begin("ws8_structural_recovery")
        return self._try_ws8_recovery(
            dump,
            arch,
            config,
            result,
            kallsyms_sink=ks_reports,
            deadline=clock,
            vmcoreinfo_candidates=probe.candidates,
        )

    def _select_donor(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        syms: dict[str, int],
        kaslr_shift: int,
        ks_reports: list[DeshiftReport],
    ) -> dict[str, Any] | None:
        """The donor profile, or None when none was found or none was considered.

        The donor leg is skippable, and the skip is recorded rather than
        silent. An operator who switched it off must be able to see in the
        `--json` report that no donor was considered, otherwise "no profile"
        reads as "the corpus had nothing" when it really means "nobody looked".

        Deliberately NOT an early return: the structural leg after it is a
        separate answer to the same question and does not depend on anything
        this step sets. Its symbol table comes from the kallsyms scan further
        up, through `ks_reports`, and `no_btf_fallback` does not touch that
        sink when it is handed `prescanned_kallsyms`. Skipping the donor
        removes a consumer of that scan, never the scan. A skip answers None,
        the same value as a search that found nothing, so the caller's one
        test reads the same on both paths and the fall-through stays one
        statement.
        """
        if config.skip_donor:
            LOGGER.info(
                "Donor profile selection skipped (--no-donor); "
                "falling through to structural recovery"
            )
            result.warnings.append(
                "Donor profile selection skipped (--no-donor): no "
                "donor was considered for this dump."
            )
            return None
        clock.begin("donor_fallback")
        return no_btf_fallback(
            dump,
            arch,
            config,
            result,
            kallsyms_sink=ks_reports,
            prescanned_kallsyms=(syms, kaslr_shift),
            deadline=clock,
        )

    def _emit_donor_profile(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        isf_json: dict[str, Any],
    ) -> None:
        """Seal, validate and publish the donor profile.

        The profile is built. Nothing from here on may be refused for time:
        see `_RunClock.seal`. Stamp before validating, so the dict that gets
        checked is byte-for-byte the dict that gets emitted.

        Validate borrowed profiles too: they are the ones most likely to be
        missing something Vol3 needs. Schema checks included (R80). This is the
        pre-BTF leg, one of the thesis's three, and its schema conformance was
        previously asserted rather than measured: neither the pipeline nor the
        corpus gate ever ran schema 6.2.0 against a donor. Measured on all
        three donor dumps, not just the cheapest: the `isf_validate` stage
        costs +1.64 s on debian-10, +2.37 s on ubuntu-18.04 and +2.71 s on
        centos-7, against whole-run totals of 23-35 s. That is 5 % at the low
        end and about 10.5 % on centos-7, whose 25.8 s run is the fallback
        maximum the paper quotes -- so "single-digit percent", which an earlier
        version of this comment claimed from the debian-10 number alone, is
        wrong. The cost is worth it either way: this leg emitted profiles whose
        schema conformance nothing had ever checked. Note
        `experiments/tier1_results/pub/timing.json` and the paper's fallback
        timings predate this stage and need regenerating before they are
        quoted again.
        """
        clock.seal()
        _seal_emitted_isf(dump, arch, result, isf_json, stamp_selected_donor_provenance)
        clock.begin("isf_validate")
        self._accept_profile(result, dump, isf_json, config)

    def _rescan_btf_after_parse_failure(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
        parser: BTFParser,
        *,
        tried: Sequence[ScanResult],
        banner_hints: Sequence[int],
        narrowed_scan_regions: Sequence[tuple[int, int]],
    ) -> tuple[list[ScanResult], list[_ParsedBTF]]:
        """Scan again, exhaustively, for BTF candidates not yet *tried*.

        The first scan stops at the first kernel-sized candidate, and a header
        copy that survives validation but not parsing can be that candidate --
        hiding the real vmlinux BTF a few MB further out. Skipped on a banner
        release older than any that can carry BTF, where no candidate can be real;
        an unknown release is re-scanned. Returns the new candidates and those
        of them that parsed.

        `exclude_offsets` pre-seeds the scanner's dedup set, so nothing
        already tried comes back and no filter is needed here.
        """
        if _rescan_pointless(result):
            return [], []
        clock.begin("btf_rescan")
        t0 = time.monotonic()
        scanner = BTFScanner(
            banner_phys_hints=banner_hints,
            narrowed_scan_regions=narrowed_scan_regions or None,
            exhaustive=True,
            exclude_offsets=frozenset(scan.offset for scan in tried),
        )
        fresh = scanner.scan(dump, arch, config, clock)
        result.scan_results.extend(fresh)
        result.warnings.append(
            f"No kernel-sized BTF candidate parsed ({len(tried)} tried); exhaustive BTF "
            f"re-scan found {len(fresh)} new candidate(s)"
        )
        parsed = _parse_btf_candidates(parser, fresh, result)
        result.timings["btf_rescan"] = time.monotonic() - t0
        return fresh, parsed

    # ------------------------------------------------------------------
    # WS8: Structural type recovery (last-resort fallback)
    # ------------------------------------------------------------------

    def _try_ws8_recovery(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        *,
        kallsyms_sink: list[DeshiftReport] | None = None,
        vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
        deadline: Deadline | None = None,
    ) -> bool:
        """Attempt WS8 structural recovery; return True if successful.

        *vmcoreinfo_candidates* is the no-BTF branch's already-swept candidate
        list, threaded through so `_ws8_symbol_table`'s merge does not repeat
        the dump-wide `OSRELEASE=` sweep that branch has already paid for.
        None on the corrupt-BTF entry point, which sits upstream of every
        vmcoreinfo scan and so has nothing to hand over.

        *kallsyms_sink* is the same sink `no_btf_fallback` fills, and its three
        states are what the two WS8 entry points need to say. `None` means
        nobody has scanned -- the corrupt-BTF branch, which sits upstream of
        step 5 like its sibling but has no donor attempt in front of it -- so
        the leg scans for itself, lazily, once it knows it recovered types. An
        empty list means a scan already ran and found nothing, and repeating the
        run's single most expensive step cannot change that answer. A filled
        list is the recovered table. Encoding all three in one list beats a
        report plus a "did anyone scan?" boolean, which has two meaningless
        states, and it reuses the sink this leg already threads.

        *deadline* is the run's clock, and this method only passes it on. It
        has to: the lazy scan two calls below is a full dump sweep, and the
        corrupt-BTF entry point reaches it at step 3, before any other scan has
        had the chance to run out of time. A `None` here is the leg's own
        tests, never a production caller.
        """
        if arch is None:
            # No architecture, so `--research` would have declined here too.
            # Recording eligibility would advertise a leg that cannot run.
            return False
        if not config.research_enabled:
            result.research_leg_untried = True
            return False
        isf_json = self._ws8_structural_recovery(
            dump,
            arch,
            config,
            result,
            kallsyms_sink=kallsyms_sink,
            vmcoreinfo_candidates=vmcoreinfo_candidates,
            deadline=deadline,
        )
        if isf_json is not None:
            self._accept_ws8_profile(dump, arch, result, isf_json)
            return True
        return False

    def _accept_ws8_profile(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        result: PipelineResult,
        isf_json: dict[str, Any],
    ) -> None:
        """Seal, validate and adopt WS8's emitted profile.

        Structural recovery borrows no donor: it is a reconstruction.
        WS8 infers `taint_flag` rarely, so the settle is normally a no-op.

        Stamp first, then validate, so the dict that gets checked is
        byte-for-byte the dict that gets emitted -- and so the dangling
        check reads `reconstructed` and holds WS8 to authorship. This is
        the third emission path and the one the check bites hardest on:
        every type here was inferred rather than read, so there is no
        donor to inherit an unresolvable reference from. It went
        unvalidated while the other two were checked, which also left
        `isf_validate` missing from `result.timings` on WS8 runs.
        """
        _seal_emitted_isf(dump, arch, result, isf_json, stamp_reconstructed_provenance)
        self._record_validation(result, isf_json)
        result.isf_json = isf_json
        result.success = True

    @staticmethod
    def _scan_kallsyms_for_ws8(
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        *,
        deadline: Deadline | None = None,
    ) -> DeshiftReport | None:
        """Run, for a WS8 entry point, the kallsyms scan step 5 would have run.

        The reasoning lives on `pipeline_stages.ws8.scan_kallsyms_for_ws8`.
        """
        return _ws8_stage.scan_kallsyms_for_ws8(
            dump,
            arch,
            config,
            result,
            deadline=deadline,
            extract=extract_and_deshift_kallsyms,
            apply=apply_report,
        )

    @staticmethod
    def _ws8_kallsyms_from_scan_results(
        result: PipelineResult, arch: ArchDefinition
    ) -> DeshiftReport | None:
        """De-shift a kallsyms `ScanResult` already sitting in *result*, if any.

        No WS8 entry point can have produced one -- step 5 is downstream of both
        -- so this serves a caller that drove the pipeline differently. Kept
        because a table already in hand beats no table: this is where WS8's
        symbols used to come from, exclusively, which is why it emitted none.
        Anomalies are left for `_check_and_omit_layout_anomalies`, for the
        reason given in `pipeline_stages.ws8.scan_kallsyms_for_ws8`.
        """
        first = next(
            (sr for sr in result.scan_results if sr.scanner_name == "kallsyms"),
            None,
        )
        if first is None:
            return None
        syms = first.metadata.get("symbols", {})
        if not isinstance(syms, dict) or not syms:
            return None
        report = deshift_and_report(syms, arch, first.metadata)
        apply_report(result, report)
        return report

    def _ws8_symbol_table(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        kallsyms_sink: list[DeshiftReport] | None,
        *,
        vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
        deadline: Deadline | None = None,
    ) -> dict[str, int]:
        """The symbol table WS8 emits, post-processed the way any other one is.

        WS8 used to read symbols only from a `kallsyms` `ScanResult`, which no
        WS8 entry point can ever have produced, so the leg emitted an ISF with
        zero symbols. That is not a thin profile, it is an unloadable one:
        without `init_task` Volatility automagic cannot build a layer, and a
        real run fails before any plugin sees the profile. The table does exist
        by then -- on the no-BTF branch `no_btf_fallback` recovers a full,
        de-shifted kallsyms during the donor attempt -- and now reaches here.

        What is applied and what is not matters more here than anywhere else in
        the pipeline, because a wrong address in a profile that now *loads* is a
        worse failure than the honest emptiness it replaces.

        Applied: the KASLR de-shift and its anomaly report (both already done by
        whoever produced *kallsyms*); `_apply_symbol_aliases`, once before the
        vmcoreinfo merge and once after, exactly as `_execute` does it, which is
        what supplies x86_64's `swapper_pg_dir` from `init_top_pgt` and so gives
        the page-table walker its DTB; the vmcoreinfo merge itself, gap-filling
        only, whose real product is the layout facts a symbol table cannot
        express; and the step 5.9 layout check with its omissions, over the same
        classes read off the same kallsyms type letters.

        Not applied, each for a reason about correctness rather than cost.
        `synthesize_init_task_va`, `synthesize_data_symbols` and
        `compute_banner_va` all follow pointers using `task_struct` field
        offsets read out of a real type table, and WS8's type table is precisely
        the one with no `task_struct`: its types are anonymous
        ``chain_0x<off>_<n>nodes`` entries whose fields are named
        ``ptr_0x0018``. Run against that they would either abstain or, worse,
        read the wrong offsets and produce a confidently wrong address.
        `_merge_page_cache_system_map` is skipped as well: it is the lowest of
        the symbol-filling tiers, its only unique contribution is names the
        tiers above cannot supply, and it costs a full-dump scan on exactly the
        runs that have already spent one. Its absence costs names, never
        correctness.

        *deadline* is the run's clock, and it reaches exactly one call from
        here: `_scan_kallsyms_for_ws8`, the lazy full-dump sweep the
        corrupt-BTF entry point cannot avoid. That is where this leg spends
        nearly all of its time, and without a clock every checkpoint inside
        `KallsymsScanner` is a no-op, so an unclocked call is a ``--timeout``
        honoured everywhere except the place it was needed. The
        `_merge_vmcoreinfo` below is deliberately *not* given it -- `_execute`
        clocks its own merge and this one is left as it was found; changing
        that is a behaviour change, not a docstring.
        """
        kallsyms, already_reported = self._ws8_kallsyms(
            dump, arch, config, result, kallsyms_sink, deadline=deadline
        )
        if kallsyms is None or not kallsyms.symbols:
            result.warnings.append(
                "WS8: no kallsyms symbols recovered, so the emitted profile "
                "carries no symbol table and Volatility will not load it."
            )
            return {}

        symbols = dict(kallsyms.symbols)
        self._ws8_merge_and_publish(result, dump, arch, config, symbols, vmcoreinfo_candidates)
        return self._check_and_omit_layout_anomalies(
            result,
            dump,
            arch,
            symbols,
            classes=kallsyms.symbol_classes,
            already_reported=already_reported,
        )

    def _ws8_kallsyms(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        kallsyms_sink: list[DeshiftReport] | None,
        *,
        deadline: Deadline | None,
    ) -> tuple[DeshiftReport | None, frozenset[str]]:
        """Obtain WS8's kallsyms table and the anomalies already warned about.

        Deliberately the last thing WS8 does, and the reason the scan is
        deferred all the way down here rather than run in `_try_ws8_recovery`:
        `_ws8_structural_recovery` has two early exits above this call, and on
        a branch where nothing has scanned yet an eager scan would pay for a
        full-dump pass and then discard it on the leg most likely to abstain.
        `already_reported` has to name what was actually warned about, not
        what the report merely contains. The two paths this method scans for
        itself leave `apply_report`'s flag off, so their anomalies are still
        unreported here and the layout check below must report them. Only the
        sink arrives pre-reported: `profile_selector._scan_live_kallsyms`
        warns as it de-shifts, unconditionally, because on the donor-success
        leg no layout check runs afterwards and it cannot know which leg it
        is feeding.
        """
        if kallsyms_sink is not None:
            kallsyms = kallsyms_sink[0] if kallsyms_sink else None
            if kallsyms is None:
                return None, frozenset()
            return kallsyms, frozenset(a.symbol for a in kallsyms.anomalies)
        found = self._ws8_kallsyms_from_scan_results(result, arch)
        if found is None:
            found = self._scan_kallsyms_for_ws8(dump, arch, config, result, deadline=deadline)
        return found, frozenset()

    def _ws8_merge_and_publish(
        self,
        result: PipelineResult,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        symbols: dict[str, int],
        vmcoreinfo_candidates: Sequence[ScanResult] | None,
    ) -> None:
        """Alias, merge the vmcoreinfo note, re-alias, and publish the slide.

        The vmcoreinfo merge's `candidates` is None on the corrupt-BTF entry
        point, which has nothing swept yet (see `_merge_vmcoreinfo`).

        Second aliasing pass, for the reason `_execute` runs one: the note can
        supply `init_top_pgt` where kallsyms had none, and nothing but this
        aliasing can ever supply `swapper_pg_dir`, which is a `#define` and
        emits no symbol at any config.

        Publish the run's conclusion, the way both other legs do. WS8's two
        kallsyms entry points each call `apply_report`, which records the
        de-shift's *reading* -- and on the corrupt-BTF entry point (called at
        step 3, upstream of everything) nothing downstream ever turned that
        reading into `KASLR_SHIFT_KEY`, so a WS8 run reported no slide even
        when its kallsyms had measured one.

        Here rather than in the two entry points above, although the gap is
        theirs: this is the one place all three ways of obtaining `kallsyms`
        converge, so one call covers them without a second copy, and it is
        downstream of the `_merge_vmcoreinfo` above -- which assigns
        `result.vmcoreinfo` and is therefore what makes the second rung
        answerable at all. Published from an entry point instead, the call
        would `setdefault` an assumed zero and lock out the note that arrives
        eight lines later.

        `setdefault` inside makes this a no-op on the no-BTF branch, which
        published at its own step 5 before falling through to WS8.
        """
        aliased = _apply_symbol_aliases(symbols, arch)
        self._merge_vmcoreinfo(
            result,
            dump,
            arch,
            config,
            symbols,
            aliases=aliased,
            candidates=vmcoreinfo_candidates,
        )
        aliased.update(_apply_symbol_aliases(symbols, arch))
        result.metadata[SYMBOL_ALIASES_KEY] = aliased
        self._publish_kaslr_slide(result)

    def _ws8_structural_recovery(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
        *,
        kallsyms_sink: list[DeshiftReport] | None = None,
        vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
        deadline: Deadline | None = None,
    ) -> dict[str, Any] | None:
        """Reconstruct types structurally when both BTF and profile fail.

        Runs the full structural pipeline (PointerOracle -> ChainClassifier
        -> FieldProber) combined with ProfileHMM in COMPLEMENT mode, then
        uses TypeLabeler and FieldMapper to name recovered types.

        Returns ISF JSON dict, or None on failure.

        *deadline* is the run's clock and is only passed on, to
        `_ws8_symbol_table`. The research pipeline above it observes no clock
        of its own, so a deadline landing inside `run_research` is noticed at
        the next stage boundary rather than where it fell -- the kallsyms sweep
        below is the long step this parameter exists to bound.
        """
        LOGGER.info("WS8: attempting structural recovery (no BTF, no profile)")
        t0 = time.monotonic()

        fp_types, hmm_types = collect_ws8_types(run_ws8_research(dump, arch, config, result))
        rtt = ws8_type_table(result, fp_types, hmm_types, t0)
        if rtt is None:
            return None

        symbols = self._ws8_symbol_table(
            dump,
            arch,
            config,
            result,
            kallsyms_sink,
            vmcoreinfo_candidates=vmcoreinfo_candidates,
            deadline=deadline,
        )
        isf_dict = self._emit_ws8_profile(result, arch, rtt, symbols)
        record_ws8_success(result, rtt, symbols, t0)
        return isf_dict

    @staticmethod
    def _emit_ws8_profile(
        result: PipelineResult,
        arch: ArchDefinition,
        rtt: BTFTypeTable,
        symbols: dict[str, int],
    ) -> dict[str, Any]:
        """Generate WS8's ISF from the labelled types and the symbol table."""
        generator = ISFGenerator(
            btf_table=rtt,
            arch=arch,
            symbols=symbols,
            banner_bytes=result.banner_bytes,
            kernel_release=result.kernel_version,
        )
        type_store = generator.generate()
        _publish_vol3_compat_tombstones(result, generator)
        return type_store.to_isf_dict()

    # NOTE: The following methods have been extracted to separate modules:
    # - init_task finding/synthesis: pakunoda.init_task
    # - data symbol synthesis: pakunoda.data_symbols
    # - profile selection: pakunoda.profile_selector
