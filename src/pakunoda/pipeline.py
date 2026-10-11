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

import copy
import hashlib
import logging
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Collection, Container, Iterable, Sequence

    from pakunoda.arch.evidence import ArchClaim, ArchVerdict

    # `_RunClock` satisfies this structurally. Named here so the helpers that
    # merely forward a clock to a scanner can be typed against the one method
    # a scanner may use, rather than against the clock's whole surface.
    from pakunoda.core.deadline import Deadline

from pakunoda.arch.base import (
    ArchDefinition,
    Endianness,
    banner_local_regions,
    describe_capability_gaps,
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
from pakunoda.arch.detection import (
    configured_arch_for,
    detect_configured_arch_from_banner,
)
from pakunoda.arch.evidence import needs_escalation, resolve_architecture
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    MAX_BANNER_HINTS_PER_VERSION,
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
    names_outside_release_window,
    pakunoda_provenance,
    producer_metadata,
)
from pakunoda.core.datasec_globals import (
    adopt_datasec_globals,
    adopted_counts,
    anchor_datasec_bases,
    candidate_datasecs,
)
from pakunoda.core.deshift import (
    KALLSYMS_BASE_FRAME_KEY,
    KALLSYMS_CONTAINER_KEY,
    KASLR_SHIFT_KEY,
    DeshiftReport,
    adopted_kaslr_shift,
    apply_report,
    base_frame_is_link,
    base_provenance,
    container_from_metadata,
    deshift_and_report,
    format_anomaly_warnings,
    format_drop_warnings,
    inferred_va_bits,
    kaslr_shift_is_assumed,
    measured_kaslr_shift,
)
from pakunoda.core.dump_viability import (
    DumpViability,
    assess_dump_viability,
)
from pakunoda.core.layout_claims import LayoutClaim, RecoveredLayout
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.paging_mode import (
    PAGING_LEVELS_KEY,
    paging_levels_record,
    volatility_paging_warning,
)
from pakunoda.core.percpu_frame import (
    PERCPU_START_SYMBOL,
    declared_percpu_start,
    establish_percpu_link_base,
    rebase_percpu_offsets,
)
from pakunoda.core.scan_result import ScanResult, btf_hint
from pakunoda.core.symbol_invariants import (
    AddressClass,
    exported_names_from_kallsyms,
    find_base_disagreements,
    find_layout_anomalies,
    is_percpu_encoded,
    isf_symbol_addresses,
    omit_anomalous_symbols,
)
from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.core.taint_flags import TAINT_FLAGS_COUNT_KEY
from pakunoda.core.translate import image_displaced_phys, published_image_delta
from pakunoda.core.type_store import TypeStore
from pakunoda.core.version_utils import (
    VERSION_UNAVAILABLE,
    Release,
    parse_kernel_version,
)
from pakunoda.core.vmcoreinfo import (
    LOAD_BEARING_TASK_MEMBERS,
    RunningKernelNote,
    VMCoreinfoFacts,
    note_declares_task_layout,
    running_kernel_note,
    select_vmcoreinfo,
)
from pakunoda.core.vmcoreinfo_layout import check_vmcoreinfo_layout
from pakunoda.core.vol3_contract import CHECK_AFINFO_SEQ_OPS, PLUGIN_CONTRACTS
from pakunoda.data_symbols import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    PROC_NET_OPTIONAL,
    SYNTHESIZABLE_SYMBOLS,
    PostMergeContext,
    ProcNetAnchors,
    TranslationFacts,
    config_inapplicable_symbols,
    post_merge_context,
    recover_etext_symbol,
    recover_proc_net_symbols,
    recover_static_objects,
    recover_text_symbol,
    recover_timekeeping_symbols,
    report_capture_specific,
    static_objects_missing,
    synthesize_data_symbols,
    text_bound_gap,
    timekeeping_group_missing,
)
from pakunoda.donor_crc_index import CRC_ANCHOR_NAMES
from pakunoda.errors import (
    ArchDetectionError,
    MemoryAccessError,
    OutOfBoundsError,
    PakunodaError,
    ParseError,
    ScanTimeoutError,
    UnusableDumpError,
)
from pakunoda.forced_recovery import (
    FORCED_RECOVERY_CROSSCHECK_KEY,
    ForcedRecoveryLedger,
    disagreement_warnings,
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
    btf_member_offset,
    compute_banner_va,
    find_init_task_blind,
    reads_swapper_comm,
    synthesize_init_task_va,
    text_anchor,
    validate_init_task_at,
)
from pakunoda.kallsyms_anchors import merge_kallsyms_anchors
from pakunoda.parsers.btf.parser import (
    BTFDataSec,
    BTFParser,
    BTFTypeTable,
    ambiguous_datasec_vars,
)
from pakunoda.profile_probe import ProbeVerdict, probe_profile
from pakunoda.profile_selector import (
    PROFILE_FETCHED_SHA256_KEY,
    PROFILE_SELECTION_TIER_KEY,
    PROFILE_SOURCE_URL_KEY,
    SELECTION_TIER_UNKNOWN,
    _scan_live_kallsyms,
    banner_scans,
    extract_and_deshift_kallsyms,
    no_btf_fallback,
    resolve_profile_isf_path,
    running_kernel_hints,
    settled_banner_phys,
    vmcoreinfo_note_hint,
)
from pakunoda.recovery.etext import ETEXT_PROVENANCE
from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
    AnchorResult,
    carve_hardware_anchors,
)
from pakunoda.recovery.kcrctab import (
    BOUND_NAMES as KCRCTAB_BOUND_NAMES,
)
from pakunoda.recovery.kcrctab import (
    EXPORT_SYMBOL_PREFIX as KCRCTAB_EXPORT_PREFIX,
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
    TP_LAYOUT_PREL32,
    TP_PREL32_ENTRY_SIZE,
    TRACEPOINTS_PROVENANCE,
    BugTableFacts,
    TracepointFacts,
    carve_bug_table,
    carve_tracepoint_anchors,
)
from pakunoda.recovery.ksymtab import (
    PROVENANCE as KSYMTAB_PROVENANCE,
)
from pakunoda.recovery.ksymtab import (
    KsymtabFacts,
    carve_ksymtab,
)
from pakunoda.recovery.layout.leg import LayoutLegRun, run_layout_legs
from pakunoda.recovery.layout.merge import BoundedSizeOracle
from pakunoda.recovery.layout.reads import ImageReads, ImageReadsReport, image_reads_for
from pakunoda.recovery.layout.rules import WINDOW_CAP as LAYOUT_WINDOW_CAP
from pakunoda.recovery.module_list import (
    PROVENANCE as MODULE_LIST_PROVENANCE,
)
from pakunoda.recovery.module_list import (
    recover_modules_symbol,
)
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    capture_specific_warning,
)
from pakunoda.recovery.system_map import (
    PROVENANCE as SYSTEM_MAP_PROVENANCE,
)
from pakunoda.recovery.system_map import (
    SystemMapFacts,
    recover_page_cache_system_map,
)
from pakunoda.recovery.system_map_residue import (
    adopt_system_map_residue,
    residue_can_supply,
)
from pakunoda.recovery.utsname import carve_utsname
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.scanners.btf_scanner import BTFScanner, has_kernel_sized_btf
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kallsyms_directed import (
    TABLE_PROVENANCE_KEY as KALLSYMS_TABLE_PROVENANCE_KEY,
)
from pakunoda.scanners.kallsyms_regime import KALLSYMS_REGIME_KEY
from pakunoda.scanners.kallsyms_scanner import (
    ANCHOR_PHYS_KEY,
    CONTRADICTS_RUNNING_KERNEL_KEY,
    KallsymsScanner,
)
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner, banner_rank_key
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner
from pakunoda.taint_flags_settle import retract_taint_flags, settle_dump_taint_flags

logger = logging.getLogger(__name__)

#: Research-discovered symbols that name a physical address rather than a
#: virtual one. `research.structural.init_task_finder` reports where in the dump
#: it found "swapper/0", which is a file-frame location, so the kernel-image
#: floor is not a question that can be asked of it. It is the only such producer,
#: and one named entry here beats a field on `ResearchResult` for one case.
_PHYSICAL_RESEARCH_SYMBOLS = frozenset({"init_task_comm"})


def _research_symbol_class(name: str) -> AddressClass:
    """Return the address class of a research-discovered symbol."""
    if name in _PHYSICAL_RESEARCH_SYMBOLS:
        return AddressClass.PHYSICAL
    return AddressClass.KERNEL_IMAGE


#: The two `vol3_contract` entries that name no plugin at all. They are the
#: gates Volatility passes through *before* any plugin code runs:
#: `LinuxKernelIntermedSymbols.__init__` calls `set_type_class` for each of its
#: required types and raises when one is absent (intermed.py:442-447), so the
#: symbol table never constructs; and `automagic.LinuxStacker` decides the DTB
#: and the KASLR shift, so a profile it cannot satisfy produces no layer and
#: therefore no rows, for anything.
#:
#: These, and only these, decide whether a profile is *loadable*. Every other
#: contract in `PLUGIN_CONTRACTS` names one real plugin, and a BROKEN verdict
#: there describes a profile that loads and runs the other thirty.
VOL3_LOAD_GATE_CONTRACTS: frozenset[str] = frozenset({
    "volatility3.LinuxKernelIntermedSymbols",
    "volatility3.automagic.LinuxStacker",
})


@dataclass(frozen=True)
class BrokenGate:
    """One pre-plugin Volatility gate this profile fails, and its first gap.

    `first_missing` is carried rather than the whole `missing` tuple because
    the prose that quotes it has room for one item and the full list is already
    in the `--json` payload under ``plugin_readiness`` -- the key keeps that
    spelling even though the function producing it is now
    `document_plugin_readiness`, because the key is a machine contract.
    `missing_count` is what tells the reader whether the one they are shown is
    the only problem.
    """

    contract: str
    missing_count: int
    first_missing: str


@dataclass(frozen=True)
class Vol3Loadability:
    """Whether Volatility 3 can load a finished profile *at all*.

    Not a quality score. A profile passes here when Volatility will construct a
    symbol table from it and build a layer over the dump; what fraction of the
    plugin set then runs is a separate question that
    `document_plugin_readiness` already answers per plugin.

    MEASURED over the three profiles the thesis rests on, 2026-08-25:

        leg                        document_valid  ctor       stacker
        BTF (fedora-41)            True            ready      ready
        donor (centos-7 --no-btf)  True            DEGRADED   ready
        WS8 (structural)           True            broken     broken

    That middle row is why only BROKEN counts. The donor leg's constructor
    contract is DEGRADED -- it is missing optional types -- and that leg
    measurably produces 101 correct processes under Vol3 `pslist` on CentOS 7.
    A predicate demanding READY would fail a known-good, thesis-critical leg.
    """

    #: `validate_isf(...).is_valid`: schema 6.2.0 conformance *and* the
    #: structural checks, folded into the one verdict that call returns. The
    #: two are kept together here because they fail the same way from the
    #: user's side -- Volatility refuses the document -- and are told apart in
    #: `reason` by the error text itself.
    document_valid: bool
    document_errors: tuple[str, ...]
    broken_gates: tuple[BrokenGate, ...]

    @property
    def loadable(self) -> bool:
        """True when nothing stops Volatility 3 from loading this profile."""
        return self.document_valid and not self.broken_gates

    @property
    def reason(self) -> str:
        """Why Volatility cannot load it, in prose. Empty when it can.

        Both causes are spelled out when both apply. "Unusable" has two
        distinct fixes -- a malformed document is a generator bug, a broken
        gate is a missing type -- and a reader who is told only that it failed
        has to guess which one they are looking at.
        """
        if self.loadable:
            return ""
        causes = [c for c in (self._document_cause(), self._gate_cause()) if c]
        return "Volatility 3 cannot load this profile: " + "; ".join(causes) + "."

    def _document_cause(self) -> str:
        """The malformed-document half of `reason`, or empty."""
        if self.document_valid:
            return ""
        head = f"the ISF document fails validation ({len(self.document_errors)} error(s)"
        if self.document_errors:
            head += f", first: {self.document_errors[0]}"
        return head + ")"

    def _gate_cause(self) -> str:
        """The failed-gate half of `reason`, or empty."""
        return "; ".join(
            f"{gate.contract} is BROKEN ({gate.missing_count} required item(s) "
            f"missing, first: {gate.first_missing})"
            for gate in self.broken_gates
        )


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
        BrokenGate(
            contract=report.plugin,
            missing_count=len(report.required_missing),
            # A BROKEN verdict always carries at least one required gap, but
            # the fallback keeps a contract-shape change from turning this
            # into an IndexError inside the error path of all places.
            first_missing=(
                str(report.required_missing[0])
                if report.required_missing
                else "no item recorded"
            ),
        )
        for report in document_plugin_readiness(isf, arch=arch)
        if report.plugin in VOL3_LOAD_GATE_CONTRACTS
        and report.verdict is Verdict.BROKEN
    )
    return Vol3Loadability(
        document_valid=validation.is_valid,
        document_errors=tuple(validation.errors),
        broken_gates=broken,
    )


@dataclass
class PipelineResult:
    """Result of a complete extraction pipeline run."""

    #: The pipeline reached an emitting leg and produced an ISF document.
    #:
    #: Deliberately NOT "the profile is usable": see `loadability` for that.
    #: The two facts are separate because the unusable profile still has to be
    #: written -- it is the research artifact the with/without-HMM ablation
    #: measures type coverage from, and a run that refuses to emit destroys the
    #: experiment. Folding loadability into this flag would also change the
    #: meaning of a field the Volatility adapter
    #: (`volatility3/automagic.py:94`, `volatility3/plugin.py:70`) and
    #: `experiments/socket_symbol_gate.py:448` already read as "is there a
    #: profile here", silently, at a distance.
    success: bool = False
    isf_json: dict[str, Any] | None = None
    type_store: TypeStore | None = None
    scan_results: list[ScanResult] = field(default_factory=list)
    architecture: ArchDefinition | None = None
    kernel_version: str | None = None
    banner_bytes: bytes | None = None
    #: Physical offset of the scan hit ``banner_bytes`` was taken from. Kept
    #: because a stale page-cache copy can be byte-identical to the kernel's
    #: ``.rodata`` banner, so the bytes alone cannot say which copy was chosen
    #: (measured: ``arch_newest_x86_64__avml.lime``). None when no banner was
    #: selected by the pipeline; readers then fall back to byte matching.
    banner_phys: int | None = None
    research_results: list[ResearchResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    #: The accepted vmcoreinfo note, when one was found and cross-validated.
    #: Carries the layout constants -- ``kimage_voffset``, ``PHYS_OFFSET``,
    #: ``VA_BITS``, ``pgtable_l5_enabled``, the module and vmalloc bounds --
    #: that the translation layer otherwise infers from init_task or guesses
    #: from the dump's physical extents.
    vmcoreinfo: VMCoreinfoFacts | None = None
    #: The accepted page-cache ``System.map``, when a stale one was found and
    #: cross-validated against kallsyms. Carries the region bounds and the
    #: agreement/ambiguity counts that judged whether it belongs to this dump
    #: -- data no ISF field has room for, but exactly what a reader needs to
    #: judge how much to trust the data symbols it filled in.
    system_map: SystemMapFacts | None = None
    #: The kernel's own ``CONFIG_`` options, projected to
    #: `core.vol3_contract.CONFIG_GATED_OPTIONS`, when the image carried a
    #: config blob and some contract's verdict turned on one. None means the
    #: question was never asked or could not be answered -- never that an
    #: option is off. See `Pipeline._recover_contract_config`.
    kernel_config: dict[str, str] | None = None
    #: The running kernel's own vmcoreinfo note, read right after the banner
    #: scan when the banner scan found more than one release -- i.e. when RAM
    #: holds more than one kernel image and address order would otherwise
    #: pick between them. Steers the banner choice and the kallsyms search to
    #: the running kernel. None on every single-release dump. See
    #: `Pipeline._settle_running_kernel`.
    running_kernel: RunningKernelNote | None = None
    #: The note whose ``SYMBOL(kallsyms_*)`` lines let the kallsyms scanner
    #: decode the table without searching for it. Unlike `running_kernel` it
    #: is settled on single-release dumps too, because it only points the
    #: scanner at tables and never re-ranks its search. See
    #: `Pipeline._settle_kallsyms_directing_note`.
    kallsyms_directing_note: RunningKernelNote | None = None
    #: The vmcoreinfo sweep's candidates, memoised by `Pipeline._scan_vmcoreinfo`
    #: so the running-kernel step and the later merge share one sweep.
    vmcoreinfo_candidates: list[ScanResult] | None = None
    #: True once that sweep has failed in this run, so a later caller gets the
    #: same None -- and the run the same single warning -- without a re-sweep.
    vmcoreinfo_scan_failed: bool = False
    #: The post-merge tiers' shared ``init_task`` anchor when the synthesis
    #: supplied none, memoised by `_post_merge_init_task_anchor` so the
    #: /proc/net and timekeeping tiers pay at most one ``swapper/0`` sweep.
    post_merge_anchor: InitTaskResult | None = None
    #: True once that anchor was computed in this run -- found or not -- so a
    #: second tier reuses a None too instead of sweeping again.
    post_merge_anchor_settled: bool = False
    #: The static-object, `_text` and `_etext` tiers' shared translation and
    #: readers, built on first use by `_post_merge_context` and kept for the run.
    post_merge_context: PostMergeContext | None = None

    @property
    def measured_arch(self) -> str | None:
        """The architecture this run resolved, spelled as the contract table spells it.

        `arch.base.ArchDefinition.name` and `core.vol3_contract.ARCH_X86_64` /
        `ARCH_AARCH64` are the same strings by construction, so no translation
        is needed -- only a name. It lives here rather than beside any one
        consumer because three of them had written the conditional out by hand
        and a fourth defaulted it to ``"unknown"``.
        """
        return self.architecture.name if self.architecture else None

    @property
    def hardware_anchor_settled(self) -> bool:
        """Whether this run's hardware-anchor carve has an answer, found or not.

        A held anchor and a sweep that found nothing are equally final (see
        `hardware_anchor_swept`), so either one means no further carve.
        """
        return self.hardware_anchor is not None or self.hardware_anchor_swept

    #: The kernel-text anchor carved from a CPU-mandated table (x86-64 IDT or
    #: aarch64 exception vectors), when one validated. Carried only on the
    #: no-BTF branch -- the carve is a full-dump aligned-frame scan and must not
    #: be paid on the BTF happy path's budget. Profile-free: on x86-64 it gives
    #: a virtual ``text_base``, on aarch64 only a physical ``text_base_phys``
    #: (the virtual slide needs a second anchor). What is consumed is the
    #: *text base*, as a plausibility bound; the ``kaslr_slide`` field is an
    #: upper bound published for audit and is deliberately never read as a
    #: slide -- see `AnchorResult.kaslr_slide`.
    hardware_anchor: AnchorResult | None = None
    #: True once `Pipeline._carve_hardware_anchor` has swept this run, whatever
    #: it found. The sweep reads every aligned frame of the dump, so an empty
    #: answer is as final as a carved one: a later caller -- the second gate
    #: call, or the synthesis' on-demand carver -- gets the same None without
    #: paying for the sweep again.
    hardware_anchor_swept: bool = False
    #: The ``__ksymtab`` export table carved from ``.rodata``, when one was
    #: located. Present whenever the carve found the table -- even when it could
    #: not name the entries (a PREL32 table with no image delta yet: existence
    #: and extent are still recorded). Carried on the no-BTF branch only. See
    #: recovery/ksymtab.py.
    ksymtab: KsymtabFacts | None = None
    #: The ``__bug_table`` build fingerprint, when one was carved on the donor
    #: path. The set of (source_file, line) pairs every BUG()/WARN() site embeds
    #: -- a build identity sharper than the banner. Present whether or not the
    #: source paths were readable (a non-verbose table records its existence with
    #: an empty fingerprint). Not yet consumed by donor selection (donors carry
    #: no fingerprint); recorded for forensic reporting and future donor ranking.
    bug_table: BugTableFacts | None = None
    #: The ``__kcrctab``/``__kcrctab_gpl`` modversions CRC table, when one was
    #: carved on the no-BTF branch: each export's CRC paired by ``SORT`` order
    #: against the ``__ksymtab`` carve's names. Present on the empty
    #: ``CONFIG_MODVERSIONS=n`` outcome too (``modversions=False``). Evidence
    #: for the CRC-certified donor rung: the selector's ``kcrctab_anchors``
    #: reads the anchors recorded under `KCRCTAB_KEY`. See recovery/kcrctab.py.
    kcrctab: KcrctabFacts | None = None
    #: The layout-recovery leg's merged claims, kept whether or not the leg
    #: emitted a profile: a declined run still pinned facts about
    #: ``task_struct`` that the donor rung can hold a candidate against.
    #: None when the leg never ran. See `Pipeline._try_layout_types`.
    layout_claims: tuple[LayoutClaim, ...] | None = None
    #: The ``__tracepoints_ptrs`` carve, when the table was located. Present
    #: whenever the carve found the table -- even when it could not name the
    #: anchors (no image delta yet to follow the ``name`` pointers: existence
    #: and extent are still recorded). Carried on the no-BTF branch only. The
    #: anchors here are recorded facts in the *runtime* frame; adoption into
    #: the shared symbol table happens de-shifted into the link frame. See
    #: recovery/kernel_tables.py.
    tracepoints: TracepointFacts | None = None
    #: What the pre-flight found in the dump's own pages. Present on success as
    #: well as failure: a distinct-page count is the evidence that a run which
    #: recovered nothing was at least looking at a real image.
    viability: DumpViability | None = None
    #: Whether Volatility 3 can load the emitted profile at all. Set by
    #: `Pipeline._record_validation`, so every leg that emits an ISF also
    #: judges it.
    #:
    #: `None` means *not assessed*, which is not the same as unusable and must
    #: not be reported as one: a hand-built `PipelineResult` (a test double, a
    #: third-party driver) carries no evidence either way, and manufacturing a
    #: failure out of absent evidence is the mistake `PluginReadiness`
    #: separates `indeterminate` from `missing` to avoid.
    loadability: Vol3Loadability | None = None
    #: The run reached the structural-recovery leg, found it switched off, and
    #: would otherwise have been allowed to run it -- ``--research`` was absent
    #: *and* an architecture had been resolved, which is the leg's other
    #: precondition. Set by `Pipeline._try_ws8_recovery`, the single guard both
    #: entry points pass through, so the CLI can mention the leg without
    #: string-matching error prose to work out whether it was even eligible.
    #:
    #: Emphatically not "this would have worked". The leg is unvalidated
    #: end-to-end on a real dump; all this records is that it was never asked.
    #: Deliberately absent from every ``--json`` payload: an untried,
    #: unvalidated suggestion is advice for the operator at the terminal, not a
    #: finding about the image, and putting it in the machine-readable artifact
    #: would let a consumer score it as one.
    research_leg_untried: bool = False
    #: The run passed the ``--timeout`` deadline at a stage boundary and was
    #: abandoned there. The reason is also in `errors`; this flag exists so the
    #: CLI can pick an exit code and refuse to write a profile without
    #: string-matching that prose.
    #:
    #: Deliberately absent from every ``--json`` payload, for the same reason
    #: `research_leg_untried` is: the exit code already records the failure,
    #: and the ground-truth artifact compares the payload key set.
    timed_out: bool = False
    #: Per-tier answers of an ``extract --force-recovery`` run, collected before
    #: gap-fill and reported under `FORCED_RECOVERY_CROSSCHECK_KEY`. Empty, and
    #: so a no-op that reports nothing, on every run that forced nothing.
    forced_recovery: ForcedRecoveryLedger = field(default_factory=ForcedRecoveryLedger)


#: ``PipelineResult.metadata`` key holding the architecture cascade's verdict:
#: ``{"arch", "support", "endianness", "pointer_size", "machine", "resolved",
#: "needs_escalation", "decline_reason", "window_error", "conflicts", "caveats",
#: "explicit_arch", "claims"}``, every value a JSON-native primitive --
#: `cli._extract_payload` hands ``result.metadata`` to ``json.dumps(...,
#: default=str)`` unchanged, so an enum or a dataclass left in here would reach a
#: reader as an unparseable repr.
#:
#: Without it a run records only the architecture it *used*, and since S6 that
#: has three possible sources: `_resolve_explicit_arch`, `detect_arch_from_banner`,
#: and -- where neither answered -- this verdict's own ``arch``, with the x86_64
#: fall-through below catching whatever is left. None of them says what the
#: evidence was, whether any rung contradicted it, or whether the fall-through
#: invented it -- and the byte order, the pointer width and each rung's own prose
#: for its silence appear in no other key and in no part of the emitted ISF.
#:
#: Corrected at S6: this note previously named only two sources and said the run
#: records "only the architecture it *used*" as though that were never this
#: block's answer. On a banner-silent image it now is.
#:
#: Recorded on every discovery wave, the one where every rung abstains included:
#: "nothing could speak, and here is each rung's reason" is the finding, where an
#: absent key would read as "the tier never ran".
ARCH_VERDICT_KEY = "arch_verdict"

#: ``PipelineResult.metadata`` key holding the capability gaps of the
#: architecture the run **bound**, as ``{"arch", "detail", "gaps", "caveats"}``.
#:
#: `ARCH_VERDICT_KEY` already carries a ``caveats`` list, and this is not that
#: one. Those are the gaps of the *cascade's* architecture, which the wave binds
#: only where nothing above it answered -- so on every image whose banner spoke,
#: the recorded caveats describe an architecture the run did not use. This key
#: is the one an operator can act on: it names the object that translated
#: addresses, and it is written on every discovery wave so an absent key means
#: the wave never ran rather than "no gaps".
#:
#: ``gaps`` is empty for ``x86_64``, ``aarch64`` and ``x86_32`` at their default
#: widths and non-empty for ``mips32be`` (measured), so this is a record and not
#: a verdict: a gap here says a profile carries a caveat, never that the
#: architecture is unusable. The configuration the key exists for is
#: ``X86_32Arch(pae=True)``, reached through
#: `arch.detection.detect_configured_arch_from_banner`, whose declined
#: `X86_32Arch.paging_format` was previously unreachable from any run.
ARCH_CAVEATS_KEY = "arch_caveats"

#: ``PipelineResult.metadata`` key holding every data symbol recovered from
#: memory content, before the merge that lets kallsyms win.
#:
#: The merge is what makes this necessary. Where both halves answer, the emitted
#: profile shows only kallsyms', so the recovered value -- the one whose
#: correctness is in question -- is unobservable from the ISF alone. Keeping it
#: here is what lets the two be compared on the dumps where kallsyms already
#: knows the answer, which is the only way to earn trust in the dumps where it
#: does not.
SYNTHESIZED_SYMBOLS_KEY = "synthesized_symbols"

#: ``PipelineResult.metadata`` key holding ``{symbol: reason}`` for every data
#: symbol the memory-content recovery deliberately declined to produce.
#:
#: ``result.warnings`` cannot serve this purpose. A refusal only reaches the
#: warnings when the caller was missing the symbol, which is never true of a run
#: that deliberately re-derives symbols kallsyms already carries -- so on exactly
#: the dumps a reproduction gate uses, an abstention arrives with no recorded
#: cause. Roadmap R24(b).
SYMBOL_REFUSALS_KEY = "symbol_refusals"

#: ``PipelineResult.metadata`` key holding the kallsyms addresses of the
#: synthesizable symbols *as they stood before the merge below*.
#:
#: Without it, "the recovery reproduced kallsyms' answer" cannot be told apart
#: from "kallsyms had nothing and the merge copied the recovery's own answer
#: into the emitted table" -- the two produce an identical emitted address. On
#: a dump whose kallsyms carries none of these, every comparison against the
#: emitted profile is a comparison with itself. Roadmap R24(c).
KALLSYMS_PRE_MERGE_KEY = "kallsyms_symbols_pre_merge"

#: ``PipelineResult.metadata`` key holding the synthesizable names a tier
#: *below* kallsyms had already written into the shared table when
#: `KALLSYMS_PRE_MERGE_KEY` was stamped -- that is, precisely the names the
#: snapshot beside it deliberately excludes.
#:
#: Empty on every corpus image measured so far. Published anyway, because the
#: alternative is a comment asserting that contamination does not happen: with
#: this key a future contamination is a number the corpus reports, rather than
#: a claim someone has to re-derive by hand from two other metadata blocks.
PRE_MERGE_TIER_SUPPLIED_KEY = "pre_merge_tier_supplied"

#: ``PipelineResult.metadata`` key holding the sorted names withheld from the
#: symbol table handed to `synthesize_data_symbols` -- see
#: `_blind_to_completion_targets`. Written only under
#: `PakunodaConfig.verify_data_symbol_recovery`, so its presence is the record
#: that a verification run's recoveries ran blind; a result without it predates
#: the blinding and its corroborated symbols may have voted with the oracle.
COMPLETION_BLINDED_NAMES_KEY = "completion_blinded_names"

#: ``PipelineResult.metadata`` key holding what `synthesize_init_task_va`
#: produced: ``{"va", "phys", "va_to_pa_delta"}``.
#:
#: Present whenever the anchor was computed, including under
#: ``verify_data_symbol_recovery`` on a dump whose kallsyms already carries
#: ``init_task`` -- which is the case that needs it. Every memory-content
#: recovery is positioned by this VA and this delta, so a wrong anchor makes all
#: of them read the wrong bytes, and comparing it against kallsyms is the only
#: way to notice. R25 was found because five dumps abstained on a recovery whose
#: mechanism was fine; the anchor beneath it was pointing at a different copy of
#: the kernel image, and nothing in the result recorded that.
INIT_TASK_ANCHOR_KEY = "init_task_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a page-cache System.map -- as opposed to
#: `SystemMapFacts.symbols`, which holds every name the map resolved whether
#: or not the merge used it. Without this, Phase 2's mechanism column has no
#: way to attribute a symbol to the System.map tier rather than to kallsyms:
#: both end up at the same address in the emitted profile, and only this key
#: says which recovery actually supplied it.
SYSTEM_MAP_ADOPTED_KEY = "system_map_adopted"

#: ``PipelineResult.metadata`` key for the per-page-verified System.map residue
#: tier (`recovery.system_map_residue`): its ``symbols`` are the names adopted,
#: the rest is the carve's account (pages scanned / validated / rejected as
#: another build, refusals, seconds). Present only when the tier ran.
SYSTEM_MAP_RESIDUE_KEY = "system_map_residue_provenance"

#: The provenance label `_adopt_gap_symbols` logs and `VMCOREINFO_ADOPTED_KEY`
#: records for the vmcoreinfo tier. A named constant rather than a literal at
#: the call site so the label used in the log line and the one used in the
#: metadata cannot drift apart -- the failure mode `SYSTEM_MAP_PROVENANCE`
#: (imported from its recovery module) already avoids for the tier below this
#: one. vmcoreinfo has no separate recovery module of its own to host it, so
#: it lives here instead.
VMCOREINFO_PROVENANCE = "vmcoreinfo"

#: The same label for the two synthesis tiers that have no recovery module of
#: their own: the `--research` algorithms, and the pointer-following data-symbol
#: synthesis. Both fill gaps through `_adopt_gap_symbols` like every tier below
#: kallsyms, so both need a name for the tier log line.
RESEARCH_PROVENANCE = "research"
POINTER_FOLLOWING_PROVENANCE = "pointer-following"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: /proc/net tier (`Pipeline._merge_proc_net_objects`): ``{"provenance",
#: "missing_before", "symbols", "refusals"}``, present only when the tier ran.
#: Not in `ADOPTED_SYMBOL_KEYS`: it runs after the synthesis and its pre-merge
#: oracle snapshot, so it cannot contaminate either.
PROC_NET_PROVENANCE = "proc-net-walk"
PROC_NET_OBJECTS_KEY = "proc_net_objects_provenance"

#: Recorded under `PROC_NET_OBJECTS_KEY` when the tier was wanted but could
#: not start.
PROC_NET_NO_INIT_NET = "the merged table holds no 'init_net' to start the /proc/net walk from"
PROC_NET_NO_ANCHOR = "no init_task anchor could be computed to translate the walk"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: timekeeper tier (`Pipeline._merge_timekeeping_objects`): ``{"provenance",
#: "symbols", "refusals"}`` (plus ``"refusal"`` when it could not start),
#: present only when the tier ran. Like `PROC_NET_OBJECTS_KEY` it runs after
#: the synthesis and its oracle snapshot, so it contaminates neither.
TIMEKEEPING_PROVENANCE = "timekeeping-routes"
TIMEKEEPING_OBJECTS_KEY = "timekeeping_objects_provenance"
TIMEKEEPING_NO_ANCHOR = "no init_task anchor could be computed to read the timekeeper"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge R242
#: static-object tier (`Pipeline._merge_static_objects`): ``{"provenance",
#: "missing_before", "symbols", "refusals", "routes"}`` (plus ``"refusal"``
#: when it could not start), present only when the tier ran. Like
#: `TIMEKEEPING_OBJECTS_KEY` it runs after the synthesis and its oracle
#: snapshot, so it contaminates neither.
STATIC_OBJECTS_PROVENANCE = "static-object-routes"
STATIC_OBJECTS_KEY = "static_objects_tier"
STATIC_OBJECTS_NO_ANCHOR = "no init_task anchor could be computed to read the static objects"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge R243
#: `_text` tier (`Pipeline._merge_text_symbol`): ``{"provenance", "symbols",
#: "refusal"?}``, present only when the table lacked `_text` but named `_stext`.
TEXT_FROM_STEXT_PROVENANCE = "text-from-stext"
TEXT_FROM_STEXT_KEY = "text_from_stext_tier"
TEXT_FROM_STEXT_DECLINED = "the architecture could not confirm '_text' from '_stext'"

#: The tier label and ``PipelineResult.metadata`` key of the post-merge
#: `_etext` tier (`Pipeline._merge_etext_symbol`): ``{"provenance", "symbols",
#: "refusal"?}``, present only when the table lacked `_etext` but named `_stext`.
ETEXT_KEY = "etext_tier"
ETEXT_NO_ANCHOR = "no init_task anchor could be computed to read core_kernel_text"

#: The BTF section that names the per-CPU variables. Every vmlinux built with
#: `CONFIG_DEBUG_INFO_BTF=y` carries it as a `BTF_KIND_DATASEC` whose secinfo
#: triples give each variable's offset from the start of the section, which is
#: how a Volatility ISF addresses a per-CPU symbol.
PERCPU_DATASEC_NAME = ".data..percpu"

#: The tier label for symbols taken from that DATASEC, and the
#: ``PipelineResult.metadata`` key recording which names it actually
#: contributed. Its own tier because it is the only symbol source that
#: survives *both* `CONFIG_KALLSYMS=n` and a kernel that exports nothing:
#: `runqueues` is not `EXPORT_SYMBOL`'d and is in `VOL3_REQUIRED_SYMBOLS`, so
#: on a stripped kernel BTF is the only place it comes from.
BTF_PERCPU_PROVENANCE = "btf-percpu-datasec"
BTF_PERCPU_ADOPTED_KEY = "btf_percpu_adopted"

#: ``PipelineResult.metadata`` key recording, on an architecture whose profile
#: addresses per-CPU variables by link VA (`ArchDefinition.
#: percpu_symbols_zero_based` False), the ``__per_cpu_start`` the one per-CPU
#: frame step (`_resolve_percpu_frame`) rebased both per-CPU tiers' offsets
#: onto -- or why none could be established, in which case every one of them
#: was dropped. One record per run, whichever tiers ran. See
#: `core.percpu_frame`.
PERCPU_SYMBOL_FRAME_KEY = "percpu_symbol_frame"

#: The tier label for globals placed through a whole-image DATASEC (pahole's
#: non-default ``global_var`` feature), and the ``PipelineResult.metadata`` key
#: recording, per section, the anchored base or the refusal. Written only when
#: the BTF carries such a section -- no shipped kernel does -- so every existing
#: profile stays byte-identical. See `core.datasec_globals`.
BTF_DATASEC_GLOBALS_PROVENANCE = "btf-datasec-globals"
BTF_DATASEC_GLOBALS_PROVENANCE_KEY = "datasec_globals_provenance"

#: The tier label for the per-CPU *exports* the ``__ksymtab`` carve names, as
#: distinct from `KSYMTAB_PROVENANCE` for the ordinary ones. Its own label
#: because the two are addresses in different spaces -- a kernel VA and a byte
#: offset into `.data..percpu` -- and a merge log that called both "__ksymtab
#: carve" would give a reader no way to tell which of the two a five-digit
#: value was meant to be.
KSYMTAB_PERCPU_PROVENANCE = "__ksymtab carve (per-CPU)"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "symbols"}`` for
#: the names actually adopted from a vmcoreinfo note -- the same shape
#: `SYSTEM_MAP_ADOPTED_KEY` records for the tier below this one, and for the
#: same reason: both tiers can land a symbol at the same address as kallsyms
#: in the emitted profile, and only this key says vmcoreinfo supplied it
#: rather than kallsyms. Recorded even when the adopted list is empty -- a
#: note that was accepted but contributed no symbol gaps is a distinct,
#: meaningful state from one that was rejected outright, and Phase 2's
#: mechanism column needs to tell them apart.
VMCOREINFO_ADOPTED_KEY = "vmcoreinfo_adopted"

#: ``PipelineResult.metadata`` key marking a profile whose *types* were
#: synthesized from a vmcoreinfo note's ``OFFSET()``/``SIZE()`` lines rather
#: than borrowed from a donor. Distinct from `VMCOREINFO_ADOPTED_KEY`, which
#: records symbols the note filled into an otherwise donor- or BTF-built table:
#: this key says the note supplied the struct layout itself. Present only when
#: the vmcoreinfo-type leg produced the emitted profile, so Phase 2's mechanism
#: column can attribute the whole profile to the note.
VMCOREINFO_TYPES_PROVENANCE_KEY = "vmcoreinfo_types"

#: ``PipelineResult.metadata`` key recording the layout-recovery leg
#: (`Pipeline._try_layout_types`): every claim with its tier, source,
#: witnesses and replayable evidence, every refusal, both read reports and
#: the per-stage timings. Written whether the leg accepted or declined --
#: on a decline it carries ``"declined": <reason>`` so a later rung (the
#: donor gate) and the ``--json`` report can see what was pinned anyway.
LAYOUT_TYPES_KEY = "layout_types"

#: The provenance name the layout leg stamps into ``metadata.linux`` and
#: records under `LAYOUT_TYPES_KEY`: the layout was recovered from the image's
#: own static instances and task ring, not read from a note or a donor.
LAYOUT_TYPES_PROVENANCE = "layout_recovery"

#: `core.layout_claims.RecoveredLayout.regime` for the leg's one regime today:
#: kallsyms present (naming ``init_task``), BTF and DWARF absent.
LAYOUT_LEG_REGIME = "kallsyms_no_btf"

#: ``PipelineResult.metadata`` key for the structural probe's verdict on the
#: layout leg's candidate profile, the counterpart of ``vmcoreinfo_types_probe``.
LAYOUT_TYPES_PROBE_KEY = "layout_types_probe"

#: The Stage 1 contract the layout leg must satisfy to emit: a profile that
#: loads but cannot list processes is not an answer in this regime. Measured
#: on the arm64 5.15 image: the leg's solvers refused ``parent`` and the
#: ``cred`` ids, loadability still passed, and both plugins raised on the
#: first task. Checked through `document_plugin_readiness`, so the gate is
#: the contract table and not a second list of member names. ``pstree`` is
#: deliberately not in the tuple: its contract lists ``task_struct.ptrace``,
#: which neither Volatility checkout's pstree reads (measured: 220/100/62/100
#: pstree rows on profiles without it), so requiring it would decline every
#: image for a member nothing consumes.
LAYOUT_STAGE1_PLUGINS: tuple[str, ...] = ("linux.pslist.PsList",)

#: ``PipelineResult.metadata`` key holding the agreement between the emitted
#: types and the ``OFFSET()``/``SIZE()`` lines of the accepted note -- the only
#: witness the type side has that does not come from an external profile.
#:
#: Recorded only when a note was accepted, which is a deliberate departure from
#: `VMCOREINFO_ADOPTED_KEY`'s "record even when empty". The emptiness that
#: precedent protects is "the tier ran and contributed nothing", and here that
#: state is `checked: 0` *with a note in hand* -- a note publishing no layout
#: line -- which is recorded. "No note was accepted" is a different tier's fact
#: and `vmcoreinfo_adopted`'s absence already states it; recording a
#: not-applicable block on every image would make the harness rung fire
#: everywhere and destroy the signal it exists to carry.
VMCOREINFO_LAYOUT_KEY = "vmcoreinfo_layout"

#: ``PipelineResult.metadata`` key holding ``{target: source}`` for every name
#: `_apply_symbol_aliases` materialised from `ArchDefinition.required_symbol_aliases`.
#:
#: Without it an x86_64 profile's ``swapper_pg_dir`` is indistinguishable from
#: one kallsyms genuinely supplied: both land at the same address, and on
#: x86_64 the first is the only case that can occur, because ``#define
#: swapper_pg_dir init_top_pgt`` emits no kallsyms entry at all. A reader
#: comparing the emitted profile against ground truth would otherwise credit
#: the scan for a name the scan can never see. Recorded even when empty, for
#: the reason `VMCOREINFO_ADOPTED_KEY` is: "this architecture aliased nothing"
#: is a distinct, meaningful state from "aliasing never ran".
#:
#: The *shape*, though, deliberately differs from those siblings. They store
#: ``{"provenance": ..., "symbols": sorted(...)}``; this stores a bare
#: ``{target: source}``, which carries strictly more -- one provenance for the
#: whole tier cannot say which symbol each target's value came from, and on
#: x86_64 the source names a kernel version (``init_top_pgt`` from 4.13,
#: ``init_level4_pgt`` before it) that the target's value alone cannot.
SYMBOL_ALIASES_KEY = "symbol_aliases"

#: ``PipelineResult.metadata`` key holding the numeric facts of the carved
#: hardware anchor (``text_base``, ``text_base_phys``, ``kaslr_slide``,
#: ``confidence``, ``provenance``). A named marker beside the richer
#: `AnchorResult` on `result.hardware_anchor`, so a ``--json`` reader that walks
#: `metadata` sees the anchor the way it sees the vmcoreinfo and System.map
#: tiers, without having to reach into a dataclass.
#:
#: The recorded ``kaslr_slide`` is an **upper bound, not a measurement**, and
#: nothing in the pipeline reads it back. It is published for audit only, and a
#: ``--json`` consumer must not de-shift with it: measured against
#: ``KERNELOFFSET`` on five x86-64 dumps it over-states the true slide by
#: 0--18 MiB, the error being the distance from ``_stext`` to the kernel's
#: interrupt-entry stubs, which is a per-build layout fact. See
#: `AnchorResult.kaslr_slide` for the table and
#: `Pipeline._established_kaslr_slide` for why it is not a rung.
HARDWARE_ANCHOR_KEY = "hardware_anchor"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "symbols"}`` for the ``__ksymtab`` carve -- the same
#: accepted-but-may-contribute-nothing record `SYSTEM_MAP_ADOPTED_KEY` keeps for
#: its tier, plus the layout and entry count, because a PREL32 table located
#: without a delta names no symbols yet still has a real extent worth recording.
#: Present whenever the carve found the table, so Phase 2's mechanism column can
#: tell a located-but-unnamed table apart from a rejected one.
KSYMTAB_ADOPTED_KEY = "ksymtab_adopted"

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "named_count", "symbols"}`` for the ``__tracepoints_ptrs``
#: carve -- the same accepted-but-may-contribute-nothing record
#: `KSYMTAB_ADOPTED_KEY` keeps for its rung, because a table located without a
#: delta names no anchors yet still has a real extent worth recording. Present
#: whenever the carve found the table, so Phase 2's mechanism column can tell a
#: located-but-unnamed table apart from a rejected one.
TRACEPOINTS_ADOPTED_KEY = "tracepoints_adopted"

#: ``PipelineResult.metadata`` key holding the ``__ksymtab`` carve's answers
#: beside kallsyms' own, for the two populations the carve produces. Written
#: only under `PakunodaConfig.verify_data_symbol_recovery`, so it is absent from
#: every production run.
#:
#: Its own key rather than a widening of `SYNTHESIZED_SYMBOLS_KEY` /
#: `KALLSYMS_PRE_MERGE_KEY` / `SYMBOL_REFUSALS_KEY`, for three reasons that each
#: suffice. Those three are written *after* this rung, so writing them here means
#: clobbering or being clobbered. They are scoped to `SYNTHESIZABLE_SYMBOLS` by
#: construction, and `experiments/socket_symbol_gate.py` and
#: `experiments/verify_symbol_recovery.py` both read them with that scope
#: assumed -- twelve thousand export names would break both. And they carry no
#: frame label, where this record needs two: `exports` is the link frame and
#: `percpu` is a byte offset into `.data..percpu`.
KSYMTAB_VERIFICATION_KEY = "ksymtab_verification"

#: The same, for the BTF `.data..percpu` DATASEC tier. Separate from
#: `KSYMTAB_VERIFICATION_KEY` because the two tiers answer independently and a
#: single record would hide which of them a disagreement belongs to. Written on
#: the `_percpu_section_is_linked_at_zero` decline path too: "the tier declined,
#: and here is why" is a measurement, where an absent key reads as "never ran".
BTF_PERCPU_VERIFICATION_KEY = "btf_percpu_verification"

#: The frame label for a comparison in the de-shifted link frame, as opposed to
#: `AddressClass.PERCPU_OFFSET.value` for one in section-relative offsets. Spelt
#: out in the record because the single most costly mistake available to this
#: comparison is scoring one frame against the other, which on x86_64 below 6.14
#: is a silent no-op and everywhere else is 36 fabricated mismatches.
VERIFICATION_FRAME_LINK = "link"

#: How many names a verification record samples in its `missed_sample` /
#: `frame_conflicts` style lists. The full `carved` and `oracle` dicts are
#: published whole -- the scorer needs a cell per name -- but an unbounded list
#: of *absences* is the one part that can run to five figures without carrying
#: five figures of information, and `ground_truth_harness._is_small` drops a
#: detail block that grows past its cap.
_VERIFY_SAMPLE = 64

#: Every ``(metadata key, field)`` naming symbols a tier *below* kallsyms
#: supplied. What a tier "already had from kallsyms" is the assembled table minus
#: these -- without the subtraction a tier reads its predecessor's answer back
#: out of the shared dict and scores itself `exact`. That is not a hypothetical:
#: the `__ksymtab` rung runs before the DATASEC tier, and under
#: `CONFIG_KALLSYMS_ALL=n` it supplies exactly the per-CPU names the DATASEC tier
#: would then grade itself against. It is `KALLSYMS_PRE_MERGE_KEY`'s R24(c)
#: argument, one tier over.
ADOPTED_SYMBOL_KEYS: tuple[tuple[str, str], ...] = (
    (VMCOREINFO_ADOPTED_KEY, "symbols"),
    (SYSTEM_MAP_ADOPTED_KEY, "symbols"),
    (SYSTEM_MAP_RESIDUE_KEY, "symbols"),
    (KSYMTAB_ADOPTED_KEY, "symbols"),
    (KSYMTAB_ADOPTED_KEY, "percpu_symbols"),
    (BTF_PERCPU_ADOPTED_KEY, "symbols"),
    (TRACEPOINTS_ADOPTED_KEY, "symbols"),
)

#: ``PipelineResult.metadata`` key holding ``{"provenance", "layout",
#: "entry_count", "digest", "fingerprint_size"}`` for the ``__bug_table`` carve.
#: Records the build fingerprint's facts whether or not it was buildable: a
#: non-verbose table located without source paths still has a real layout and
#: entry count and is recorded with ``fingerprint_size == 0``, a distinct,
#: meaningful state from a rejected carve -- exactly as `SYSTEM_MAP_ADOPTED_KEY`
#: keeps a distinct record for its tier. Present only on the donor path, where
#: the fingerprint's future consumer (donor ranking) lives.
BUG_TABLE_KEY = "bug_table"

#: The ``__kcrctab`` carve's record lives under `recovery.kcrctab.KCRCTAB_KEY`
#: (shared with the donor selector, which reads it) and is shaped by
#: `_kcrctab_record`; its ``anchors`` are `donor_crc_index.CRC_ANCHOR_NAMES`,
#: the one home for the eleven exports a CRC-certified donor rung matches on.

#: Recorded when the ``__tracepoints_ptrs`` carve was not attempted at all
#: because no image VA/PA delta existed to name anything it might find.
#:
#: Deliberately distinct from `TRACEPOINTS_NO_DELTA_WARNING`, which the carve
#: itself emits after locating a table and then declining to name it. That one
#: means "we swept the dump and rejected what we found"; this one means "we
#: never swept". The sweep is a full-dump scan costing minutes on a multi-GB
#: image, and a delta-free run provably adopts no symbol from it, so the two
#: states must not read alike in a run's warnings.
#:
#: The skip costs observability, on one measured corpus image. Because
#: `TRACEPOINTS_ADOPTED_KEY` is what tells the ground-truth harness this rung
#: fired (see `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` below for the mechanism),
#: skipping the sweep makes the rung report "never ran" where it used to report
#: "located a table, named nothing". That flip happens on exactly one image,
#: ``debian-10_4.19.0-27-amd64``, which today records ``fired=True,
#: answered=0`` with a real 426-entry PREL32 extent. It does not happen on the
#: two CentOS 7 images -- their ``abs64`` ksymtab self-derives a real delta, so
#: this guard never fires there -- nor on ``ubuntu-18.04_4.15.0-213-generic``,
#: whose carve already declined. Accepted deliberately: the extent named no
#: symbol and cost 264.8 seconds. Do not generalise this to "every PREL32-era
#: image"; it is one row, and the measurement says so.
TRACEPOINTS_SKIPPED_NO_DELTA_WARNING = (
    "__tracepoints_ptrs skipped: requires va_pa_delta"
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

#: Logged, not warned, when the gate above holds the carve off. A
#: `result.warnings` entry describes something about the *image*; this describes
#: the state of the tree and would read identically on every run, so it belongs
#: in the log rather than in a per-image findings list.
_BUG_TABLE_NO_CONSUMER_SKIP = (
    "__bug_table skipped: the build fingerprint has no consumer yet "
    "(_BUG_TABLE_FINGERPRINT_HAS_CONSUMER is False)"
)

#: ``PipelineResult.metadata`` key recording the module-list recovery's outcome:
#: ``{"address", "provenance"}`` when the ``modules`` head was adopted, or
#: ``{"refused": reason}`` when it declined. A refusal is the honest common case
#: on the no-BTF branch -- ``struct module`` lives in vmalloc, untranslatable
#: without a page-table walker this branch lacks -- so the refusal is a recorded
#: state, distinct from the recovery never having been attempted at all.
MODULES_SYMBOL_KEY = "modules_symbol"

# PROFILE_MODE_SELECTED and PROFILE_MODE_RECONSTRUCTED are re-exported from
# `core.constants`, where they had to move so `generators.isf_validator` could
# read them without importing this module back. Kept importable from here
# because that is where every existing caller looks for them.

#: Key inside the `PAKUNODA_PROVENANCE_KEY` block holding the donor's identity
#: and its original producer.
DONOR_PROVENANCE_KEY = "donor_profile"

#: Key inside the `PAKUNODA_PROVENANCE_KEY` block stating the KASLR slide the
#: run measured, as a hex string.
#:
#: On the donor leg the slide is what licenses every derived address in the
#: profile -- `donor_data_symbols` proves the stacker's five data symbols
#: against it -- so a reader of the emitted ISF has to be able to see which
#: displacement they were proved at. Written only when a slide was actually
#: measured: the key's absence means no source read one, which is a different
#: statement from a measured ``0x0`` and must not be spelled the same way.
KASLR_PROVENANCE_KEY = "kaslr_shift"

#: Key -- in `PipelineResult.metadata` and, verbatim, inside the
#: `PAKUNODA_PROVENANCE_KEY` block -- holding every synthetic symbol *name* the
#: ISF emitter proved, each with the in-image evidence that licensed it.
#:
#: Distinct from two neighbours, and the distinctions are the point.
#: `SYNTHESIZED_SYMBOLS_KEY` records address *recovery*: a name the kernel
#: still carries whose address had to be re-derived from memory content.
#: `SYMBOL_ALIASES_KEY` records the *architecture's* aliases, a static
#: ``{target: source}`` table `ArchDefinition.required_symbol_aliases` declares
#: ahead of any dump. This key records neither: it is a name the kernel dropped
#: -- `tk_core` became a CPP macro in 6.17 -- re-derived from facts that only
#: this image can supply, so no table could have predicted it and nothing was
#: carved. Merging it into either would leave a reader unable to tell a
#: re-derived address from a re-spelled one, or an image-proved alias from a
#: declared one; those are three claims with three failure modes.
#:
#: Written only when the run proved an alias: the key's absence means none
#: were, exactly as `KASLR_PROVENANCE_KEY`'s absence means no source measured a
#: slide. That is the opposite of `SYMBOL_ALIASES_KEY`'s convention, which
#: records an empty map, and deliberately so -- "this architecture aliased
#: nothing" is a fact about a table that always exists, while an image that
#: proves no alias has produced no record to write.
SYNTHETIC_SYMBOL_ALIASES_KEY = "synthetic_symbol_aliases"

#: Key -- in `PipelineResult.metadata` and, verbatim, inside the
#: `PAKUNODA_PROVENANCE_KEY` block -- holding ``{name: reason}`` for every
#: size-0 type `ISFGenerator._emit_vol3_compat_tombstones` emitted because the
#: kernel lacks a type one supported Volatility build demands and another asks
#: for optionally (``module_sect_attr`` on a ``CONFIG_KALLSYMS=n`` kernel).
#: Kept apart from `SYNTHETIC_SYMBOL_ALIASES_KEY`: that one is an image-proved
#: address, this one a type definition the kernel never had. Written only when
#: something was tombstoned, on the same absence-means-none convention.
VOL3_COMPAT_TOMBSTONES_KEY = "vol3_compat_tombstones"


def _banner_text(banner_bytes: bytes | None) -> str | None:
    """Decode a scanned banner into the string a reader can compare by eye."""
    if not banner_bytes:
        return None
    return banner_bytes.split(b"\x00")[0].decode("utf-8", "replace").rstrip("\n")


def _donor_file_sha256(filename: str, isf_path: str | None) -> str | None:
    """Hash the donor ISF exactly as it sits on disk.

    The cache stores some profiles ``lzma``-compressed, so this is the hash of
    the file on disk, not of the decoded JSON: it identifies the artefact a
    reviewer can actually re-fetch and re-hash. Resolution is shared with
    ``load_profile_isf`` via `resolve_profile_isf_path`, so the hashed file is
    by construction the file the selector loaded -- a harvest-manifest entry
    (the ARM64 DDEBs first) resolves outside the cache, where a filename-only
    lookup would miss and stamp ``sha256: null``.
    """
    path = resolve_profile_isf_path(filename, isf_path)
    if path is None:
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        logger.warning("Cannot hash donor profile %s: %s", path, exc)
        return None


def _selection_tier(result: PipelineResult) -> str:
    """Which tier of the profile selector chose the donor.

    Falls back to ``unknown`` rather than to the strongest tier: an unrecorded
    tier is exactly the case where nothing may be claimed.
    """
    tier = result.metadata.get(PROFILE_SELECTION_TIER_KEY)
    return tier if isinstance(tier, str) and tier else SELECTION_TIER_UNKNOWN


def _warn_if_fetched_hash_drifted(
    result: PipelineResult, on_disk: str | None
) -> None:
    """Compare the fetch's hash of the bytes it wrote against the file's own.

    They are two routes to one artefact: `donor_fetch` hashes the buffer it
    writes, `_donor_file_sha256` hashes the file the loader read. After the
    fetch's `os.replace` those are the same bytes, so a disagreement is not a
    provenance question -- it says something rewrote the cache entry between
    the download and this stamp, while the run was using it.

    Hence a warning rather than a second recorded hash. The emitted ISF keeps
    carrying exactly one sha256, of the file a reviewer can re-hash; a second
    field would only invite the reader to adjudicate between them.
    """
    fetched = result.metadata.get(PROFILE_FETCHED_SHA256_KEY)
    if not isinstance(fetched, str) or on_disk is None or fetched == on_disk:
        return
    logger.warning(
        "Donor profile hash changed after it was fetched: downloaded %s, on "
        "disk %s. The donor cache was rewritten during this run; the emitted "
        "profile records the file as it is now.",
        fetched, on_disk,
    )


def _donor_provenance(result: PipelineResult) -> dict[str, Any]:
    """Describe which donor profile was selected, and on what evidence."""
    filename = str(result.metadata.get("profile_selected", ""))
    isf_path = str(result.metadata.get("profile_isf_path", "") or "") or None
    sha256 = _donor_file_sha256(filename, isf_path)
    _warn_if_fetched_hash_drifted(result, sha256)
    return {
        "filename": filename or None,
        "sha256": sha256,
        "kernel_version": result.metadata.get("profile_version"),
        # The donor's own architecture as the selector derived it (declared
        # `arch` field, else a path sniff -- see `_profile_arch`). Null when
        # the entry names none: the dump's architecture must not stand in
        # for a claim the manifest never made.
        "arch": result.metadata.get("profile_arch"),
        # The *dump's* banner, not the donor's: it is what the emitted ISF gets
        # stamped with, and only the `exact_banner` tier proves the donor shares
        # it. `selection_tier` is what says whether it does.
        "matched_banner": _banner_text(result.banner_bytes),
        # Named rather than reduced to a boolean, because the selector has
        # three tiers and only the first compares banners at all: a release
        # token names dozens of package builds, and proximity scoring names a
        # build nobody claimed to be this one.
        "selection_tier": _selection_tier(result),
        # Where this run downloaded the donor from, and null when it did not:
        # absent means the file was already in the cache, which is a claim
        # about how the artefact got there rather than a missing value. Only
        # `_stamp_selected_donor` writes the key, and only for a transfer it
        # performed, so the two readings cannot be confused.
        "source_url": result.metadata.get(PROFILE_SOURCE_URL_KEY),
    }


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
        logger.debug("taint_flags: no pointer width known; count left unsettled")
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


def stamp_selected_donor_provenance(
    result: PipelineResult, isf: dict[str, Any]
) -> None:
    """Record that Pakunoda *selected* this ISF rather than reconstructing it.

    A donor profile arrives carrying its own ``metadata.producer`` -- usually
    dwarf2json -- and emitting it untouched leaves the run unauditable: no
    downstream gate can tell a Pakunoda selection from a human copying a
    dwarf2json file into the corpus. Pakunoda therefore names the donor file and
    its sha256, and nests all of that, plus its own identity and mode, under
    `PAKUNODA_PROVENANCE_KEY`.

    The donor's own producer block is left standing in the outer slot rather
    than displaced, which is the opposite of what this function used to do. A
    genuine dwarf2json block already satisfies the producer-name gate several
    Vol3 plugins apply (see `VOL3_PRODUCER_NAME`), so overwriting it with our
    own name was what broke `linux.malware.hidden_modules` on selected donors.
    A copy of it is still nested beneath `DONOR_PROVENANCE_KEY`, because that
    is where `isf_validator` attributes inherited dangles from and the nesting
    must survive a donor that carried no producer block at all.
    """
    metadata = isf.setdefault("metadata", {})
    provenance = _donor_provenance(result)
    donor_producer = metadata.get("producer")
    if donor_producer is not None:
        # A *deep* copy, not the object itself and not a shallow one: the
        # nested record must stay the donor's block as it arrived, and the
        # outer one is about to gain our own nested provenance. A shallow copy
        # shares the donor's own ``pakunoda`` sub-dict with `metadata`, which
        # is the dict the line below then writes this very ``provenance`` into
        # -- a cycle, and `json.dump` refuses it with "Circular reference
        # detected". Unreachable while every donor came from dwarf2json and so
        # carried no ``pakunoda`` key; reachable the moment a donor is itself
        # a Pakunoda-emitted profile, which is what
        # `generators.dwarfdump_isf` produces for the pre-BTF i386 leg.
        provenance["producer"] = (
            copy.deepcopy(donor_producer)
            if isinstance(donor_producer, dict)
            else donor_producer
        )
    if not isinstance(donor_producer, dict):
        # A donor with no usable producer block would otherwise emit an ISF
        # that fails the Vol3 producer gate outright, so supply the
        # compatibility identity in its place.
        metadata["producer"] = producer_metadata()
    pakunoda = metadata["producer"].setdefault(
        PAKUNODA_PROVENANCE_KEY, pakunoda_provenance()
    )
    # A Pakunoda-emitted donor arrives with its own run's identity and records
    # in this reused block -- its version, slide and synthetic aliases. They
    # are the donor's, kept above under `DONOR_PROVENANCE_KEY`, and must not
    # stand for this run's: this run's identity replaces the donor's, and a
    # record this run did not make is removed. Synthetic aliases are never
    # re-stamped here: they describe what `ISFGenerator` emitted, and a
    # selected donor was not emitted by it -- a BTF leg that published some
    # and then fell through to a donor must not attribute them to the donor.
    pakunoda.update(pakunoda_provenance())
    pakunoda[PROFILE_MODE_KEY] = PROFILE_MODE_SELECTED
    pakunoda[DONOR_PROVENANCE_KEY] = provenance
    pakunoda.pop(KASLR_PROVENANCE_KEY, None)
    pakunoda.pop(SYNTHETIC_SYMBOL_ALIASES_KEY, None)
    pakunoda.pop(VOL3_COMPAT_TOMBSTONES_KEY, None)
    _stamp_kaslr_slide(result, pakunoda)
    _stamp_published_records(result, pakunoda)


def _stamp_kaslr_slide(result: PipelineResult, pakunoda: dict[str, Any]) -> None:
    """Record the run's adopted KASLR slide in a provenance block.

    Reads the run's own conclusion rather than recomputing one, so the number
    in the profile is by construction the number the derivations were checked
    against. Writes nothing when no source measured a slide -- see
    `KASLR_PROVENANCE_KEY`.
    """
    slide = adopted_kaslr_shift(result.metadata)
    if slide is None:
        return
    pakunoda[KASLR_PROVENANCE_KEY] = f"{slide:#x}"


def stamp_reconstructed_provenance(
    result: PipelineResult, isf: dict[str, Any]
) -> None:
    """Mark an ISF Pakunoda built from the dump's own self-describing metadata.

    The counterpart of :func:`stamp_selected_donor_provenance`: without it the
    mode key would be present only on the donor path, and its absence would be
    ambiguous between "reconstructed" and "written by an older Pakunoda".

    Both reconstructed legs (BTF and WS8 structural recovery) build their ISF
    through `TypeStore.to_isf_dict`, so the outer producer block is already
    `producer_metadata`'s; the ``setdefault`` chain only covers a caller that
    hands in a bare dict.

    Takes the whole `PipelineResult` rather than just the dict because the
    block is a record of *this run*, not of the type table: the reconstructed
    legs measure a KASLR slide exactly as the donor leg does -- `ubuntu2204` at
    ``0x8800000``, `tumbleweed` at ``0x2fc00000`` -- and until this function
    could read the run, that number reached `extract --json` and never the
    emitted file. Roadmap R166. The donor counterpart already ends on the same
    `_stamp_kaslr_slide` call, so the two legs now stamp one block.
    """
    producer = isf.setdefault("metadata", {}).setdefault("producer", producer_metadata())
    pakunoda = producer.setdefault(PAKUNODA_PROVENANCE_KEY, pakunoda_provenance())
    pakunoda[PROFILE_MODE_KEY] = PROFILE_MODE_RECONSTRUCTED
    _stamp_run_record(result, pakunoda, SYNTHETIC_SYMBOL_ALIASES_KEY)
    _stamp_run_record(result, pakunoda, VOL3_COMPAT_TOMBSTONES_KEY)
    _stamp_kaslr_slide(result, pakunoda)
    _stamp_published_records(result, pakunoda)


#: Run records a leg publishes in `PipelineResult.metadata` that the
#: provenance block carries verbatim: `taint_flags`'s settled element count
#: (see `_finalize_emitted_isf`) and the paging depth the kernel stated (see
#: `_publish_paging_levels`).
_PUBLISHED_PROVENANCE_KEYS = (TAINT_FLAGS_COUNT_KEY, PAGING_LEVELS_KEY)


def _stamp_published_records(result: PipelineResult, pakunoda: dict[str, Any]) -> None:
    """Copy each record the run published into a provenance block.

    Reads what the legs put in the run's metadata rather than re-measuring, so
    the record is by construction the one the emitted profile was derived
    from. A key no leg published -- no `taint_flags` array, or a vmcoreinfo
    note that did not print ``pgtable_l5_enabled`` -- is removed rather than
    left alone: a donor that Pakunoda itself emitted arrives with its own
    run's records in the reused block, and `isf_validator._image_features`
    would read the donor's paging depth as the target's. The donor's copy
    survives under `DONOR_PROVENANCE_KEY`.
    """
    for key in _PUBLISHED_PROVENANCE_KEYS:
        record = result.metadata.get(key)
        if record is None:
            pakunoda.pop(key, None)
        else:
            pakunoda[key] = record


def _publish_paging_levels(result: PipelineResult) -> None:
    """Publish the accepted note's paging depth, and warn if Volatility cannot walk it.

    Idempotent: `Pipeline._merge_vmcoreinfo` can run twice in one run (see its
    docstring), and the warning must be stated once. See `core.paging_mode`.
    """
    record = paging_levels_record(result.vmcoreinfo)
    if record is None:
        return
    result.metadata[PAGING_LEVELS_KEY] = record
    warning = volatility_paging_warning(record)
    if warning is not None and warning not in result.warnings:
        logger.warning(warning)
        result.warnings.append(warning)


def _stamp_run_record(result: PipelineResult, pakunoda: dict[str, Any], key: str) -> None:
    """Copy the run's *key* record into a provenance block, or write nothing.

    Reads what the run published rather than re-proving anything, so the
    evidence in the profile is by construction the evidence the emitter acted
    on. An absent or empty record writes nothing -- see
    `SYNTHETIC_SYMBOL_ALIASES_KEY` and `VOL3_COMPAT_TOMBSTONES_KEY`. Unlike
    `_stamp_published_records` it never removes a key already in the block.
    """
    record = result.metadata.get(key)
    if record:
        pakunoda[key] = record


def _publish_vol3_compat_tombstones(
    result: PipelineResult, generator: ISFGenerator
) -> None:
    """Publish the emitter's tombstones into `result.metadata`, or nothing.

    Copied through `dict` so the record is the run's own, and so an empty
    record -- including a mocked generator's -- publishes no key.
    """
    tombstones = dict(generator.vol3_compat_tombstones)
    if tombstones:
        result.metadata[VOL3_COMPAT_TOMBSTONES_KEY] = tombstones


#: The gap-fill-only merge every tier below kallsyms uses. The body moved to
#: `core.symbol_merge` when `profile_selector` needed it too -- it cannot import
#: this module, which imports it -- and the private name is kept because six
#: call sites and their tests spell it this way.
_adopt_gap_symbols = adopt_gap_symbols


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


def _tier_supplied_names(result: PipelineResult) -> frozenset[str]:
    """Every name a tier *below* kallsyms has already written into the table.

    Read out of the ``*_ADOPTED_KEY`` records rather than recomputed, because
    those records are what each tier itself claimed to have contributed, and a
    reconstruction would have to trust the merge rule that is under test.
    """
    supplied: set[str] = set()
    for key, field_name in ADOPTED_SYMBOL_KEYS:
        block = result.metadata.get(key)
        if not isinstance(block, dict):
            continue
        names = block.get(field_name)
        # dict and list are the two shapes the adopted records actually use --
        # `Mapping` is a TYPE_CHECKING-only import in this module, so the test
        # has to name concrete types. Anything else is dropped rather than
        # coerced, the convention `core.symbol_invariants.isf_symbol_addresses`
        # follows for the same
        # reason: a value nobody measured is not defaulted into a comparison.
        if isinstance(names, (dict, list, tuple)):
            supplied.update(str(name) for name in names)
    return frozenset(supplied)


def _kallsyms_only(
    result: PipelineResult,
    symbols: Mapping[str, int],
    names: Iterable[str],
    *,
    supplied: frozenset[str] | None = None,
) -> dict[str, int]:
    """*names* that are in *symbols* and that no lower tier supplied.

    The oracle half of every comparison in this module. The subtraction is the
    whole point: `symbols` is one shared dict every tier merges into, so an
    intersection taken naively answers "does this tier agree with the table it
    just wrote to", which is always yes. See `ADOPTED_SYMBOL_KEYS`.

    *supplied* lets a caller that already computed the set pass it in rather
    than have it rebuilt.
    """
    if supplied is None:
        supplied = _tier_supplied_names(result)
    return {
        name: symbols[name]
        for name in names
        if name in symbols and name not in supplied
    }


def _disagreement_strings(
    oracle: dict[str, int], carved: dict[str, int], secondary_source: str
) -> list[str]:
    """Rendered `find_base_disagreements` findings for a verification record.

    Every verification block scores a carve against kallsyms and publishes the
    findings as strings; only the carve's provenance name differs. Kept as one
    helper so a change to how a disagreement reads reaches all three at once.
    """
    return [
        str(anomaly)
        for anomaly in find_base_disagreements(
            oracle,
            carved,
            primary_source="kallsyms",
            secondary_source=secondary_source,
        )
    ]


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
    logger.info(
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
        logger.info("per-CPU frame not established (%s); nothing to drop", refusal)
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
    logger.warning(message)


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
    if convention is _PercpuConvention.LINK:
        _fill_link_frame_comparison(record, result, symbols, datasec, supplied, link_base)
    elif convention is _PercpuConvention.ZERO:
        _fill_offset_frame_comparison(
            record, result, arch, symbols, classes, datasec, supplied
        )
    result.metadata[BTF_PERCPU_VERIFICATION_KEY] = record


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


def _apply_symbol_aliases(
    symbols: dict[str, int], arch: ArchDefinition | None
) -> dict[str, str]:
    """Materialise `arch.required_symbol_aliases` into *symbols*, filling gaps only.

    Enforces the same invariant `_adopt_gap_symbols` does, and for the same
    reason: an alias that overrode an existing entry would make the profile's
    two halves disagree invisibly. A target already present is left exactly as
    it stands and is not reported, so running this twice is a no-op -- the
    second pass finds every target filled and takes nothing.

    Returns ``{target: source_name_it_came_from}``, which is strictly more than
    a list of targets: on x86_64 the source names a version (``init_top_pgt``
    from 4.13, ``init_level4_pgt`` before it), and the value alone cannot say
    which spelling the kernel actually carried.

    Checked and safe against `omit_anomalous_symbols`, which runs much later
    over the assembled table. The alias name is absent from `symbol_classes`,
    so `find_layout_anomalies` reads it through its
    ``classes.get(name, AddressClass.KERNEL_IMAGE)`` default; ``init_top_pgt``
    carries kallsyms type ``D``, which `_classify_one` also maps to
    ``KERNEL_IMAGE``. Same class, same value, and `deshift_and_report` moves
    both in lockstep because the alias is written before it runs -- so the
    alias can be dropped only if its source is dropped too, which is the
    correct coupling rather than a coincidence.
    """
    if arch is None:
        return {}
    # Resolve first, adopt second. `_adopt_gap_symbols` is what makes the
    # gap-fill-only invariant enforceable rather than restated here, so the
    # only thing left for this function is deciding which source spelling each
    # target takes its value from. Targets already present are resolved too and
    # then declined by the adoption, which is why running this twice is a no-op
    # and why an already-present target never appears in the return value.
    resolved = {
        target: source
        for target, sources in arch.required_symbol_aliases.items()
        if (source := next((n for n in sources if n in symbols), None)) is not None
    }
    adopted = _adopt_gap_symbols(
        symbols,
        {target: symbols[source] for target, source in resolved.items()},
        f"{arch.name} symbol aliases",
    )
    return {target: resolved[target] for target in adopted}


def _unaliased_symbols(
    symbols: Mapping[str, int], aliases: Mapping[str, str]
) -> dict[str, int]:
    """*symbols* with every name `_apply_symbol_aliases` derived removed.

    The one statement of the filter both vmcoreinfo selections apply -- step
    5.4a's early read and `_merge_vmcoreinfo`'s own -- so the two are provably
    the same set rather than two comprehensions that happen to read alike. The
    early note and the merged note must be the same note, and that is only
    guaranteed while the symbol maps handed to `select_vmcoreinfo` are equal.

    See the long comment at `_merge_vmcoreinfo`'s call for *why* the derived
    names are withheld: `select_vmcoreinfo` documents that parameter as
    observations from kallsyms, and an alias is a restatement of another entry
    in the same table rather than an independent observation.
    """
    return {
        name: address
        for name, address in symbols.items()
        if name not in aliases
    }


def _physical_pointer_reader(
    dump: MemoryDump, arch: ArchDefinition
) -> Callable[[int], int | None]:
    """A ``read_ptr(phys) -> int | None`` over *dump* at the arch's pointer width.

    The no-BTF module-list recovery reads pointers at physical dump offsets;
    this adapts `MemoryDump`'s width-specific readers to the injected
    ``Callable`` it expects, answering None past the dump's end rather than
    raising, so a ring walk that steps off the image stops cleanly.
    """
    read = dump.read_u64 if arch.pointer_size == 8 else dump.read_u32
    endian = arch.endianness

    def read_ptr(phys: int) -> int | None:
        try:
            return read(phys, endian)
        except OutOfBoundsError:
            return None

    return read_ptr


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
            dump, arch, ksymtab=result.ksymtab, symbols=symbols,
            va_pa_delta=delta, version_hint=result.kernel_version or None,
        )
        if facts is not None:
            break
    return facts, reason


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
        result.warnings.append(f"__kcrctab rejected: {reason}")
        logger.info("__kcrctab rejected: %s", reason)
        return
    result.kcrctab = facts
    result.metadata[KCRCTAB_KEY] = _kcrctab_record(facts)
    logger.debug(
        "__kcrctab carved: %d %s entries (%s bounds), %d paired, modversions=%s",
        facts.entry_count, facts.layout, facts.bounds_source,
        len(facts.crcs), facts.modversions,
    )


def _ksymtab_va_pa_delta(result: PipelineResult) -> int | None:
    """The image VA/PA delta the ``__ksymtab`` rung came away with, or None.

    Two sources put a delta here. The ``abs64`` (< 4.19) layout self-derives
    one, and a PREL32 carve echoes back whatever delta it was handed -- which
    since the vmcoreinfo note reached this rung means a note-bearing dump has
    one too. Either way it is the only delta available before the page-table
    tier runs, so every later rung that needs one reads it from here. Named
    once because two rungs ask the same question and a duplicated conditional
    is a place for the two to drift apart.
    The two read it differently -- `Pipeline._merge_tracepoints` treats None as a
    precondition failure and skips, `Pipeline._carve_bug_table` passes None
    straight through as a legitimate input -- so this answers the question
    without deciding what the answer means.
    """
    return result.ksymtab.va_pa_delta if result.ksymtab is not None else None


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


#: How many symbols a vmcoreinfo note must share with kallsyms before its
#: stated ``KERNELOFFSET`` may be promoted onto a link-frame report.
#:
#: One is not enough, and not merely for comfort: `_resolve_kernel_offset`
#: derives the note's offset *from* the shared names, so with a single shared
#: symbol the displacement it reports is a restatement of that one symbol's
#: value and the agreement check cannot fail. Two is the smallest set in which
#: the two deltas can disagree, which is the smallest set in which agreeing
#: means anything.
_MIN_PROMOTION_OVERLAP = 2


def _kallsyms_implied_slide(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
) -> int | None:
    """The slide the kallsyms table's own frame implies, or None.

    The second corroboration of a note's ``KERNELOFFSET``, independent of the
    first. `VMCoreinfoFacts.cross_validated` compares *symbol values* the note
    and kallsyms both publish; this derives *where the kallsyms table
    physically sits* against where the note says the kernel image was loaded,
    and the two share no input beyond the note itself.

    The identity is::

        slide == published_image_delta(arch, note) - (offsets_va - table_phys)

    Read right to left. ``offsets_va - table_phys`` is the image ``VA - PA``
    delta the kallsyms decode itself implies: ``offsets_va`` is the virtual
    address the self-relative container is expressed against and
    ``table_phys`` is where that same array was found in the dump, so their
    difference is the delta of the frame the symbols are *in*. The note's
    `published_image_delta` is the delta of the frame the kernel actually ran
    in. The two frames differ by exactly the KASLR slide, so their difference
    is the slide -- which is the number the note states.

    Architecture-generic by construction: `published_image_delta` asks
    `ArchDefinition.image_delta_from_vmcoreinfo`, so x86_64's
    ``__START_KERNEL_map - phys_base`` and aarch64's ``kimage_voffset`` both
    arrive here as one number and no branch distinguishes them.

    ``None`` is *abstention*, not disagreement: the architecture published no
    delta, or the scan published no ``kallsyms_offsets_va`` / table offset, so
    the check had no inputs and says nothing. Every one of the older link-frame
    strategies is in exactly that position -- an inferred ``kimage_vaddr``
    publishes no ``kallsyms_offsets_va`` at all -- which is why a caller must
    not read abstention as a veto.

    The number rather than a bare "do they agree" verdict, so a refusal can
    name it. A caller wanting the comparison writes ``implied is not None and
    implied != note.kernel_offset``, which is the veto; ``implied is None`` is
    the abstention.
    """
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    offsets_va = kallsyms_metadata.get("kallsyms_offsets_va")
    if not isinstance(offsets_va, int):
        return None
    # `dict` rather than `Mapping`: `collections.abc` is a TYPE_CHECKING-only
    # import in this module, and `resolve_kallsyms_anchors` tests the same
    # value the same way.
    anchors = kallsyms_metadata.get(ANCHOR_PHYS_KEY)
    if not isinstance(anchors, dict):
        return None
    # A *physical* address: `ANCHOR_PHYS_KEY` records where each kallsyms
    # table was found in the dump, not where it is mapped.
    table_phys = anchors.get("kallsyms_offsets")
    if not isinstance(table_phys, int):
        return None
    return image_delta - (offsets_va - table_phys)


#: Set on `PipelineResult.metadata` when `_link_frame_slide` has judged a
#: truthy ``KERNELOFFSET`` and refused it.
#:
#: The verdict has to outlive the call because two consumers reach the same
#: note from different places. `_link_frame_slide` decides whether the note may
#: relocate a link-frame *symbol table*, and it holds the kallsyms scan's
#: metadata while it decides; `Pipeline._publish_kaslr_slide` decides whether
#: the same note may become the run's published ``kaslr_shift``, and by then
#: that metadata is long out of scope. Without this key the second consumer
#: could re-run only the gates that need no metadata, and a note the first
#: consumer had refused for disagreeing with the kallsyms table's own image
#: delta would sail through -- publishing a slide by which the run's symbols
#: were demonstrably *not* shifted.
#:
#: Absence means "not judged", never "approved": a run whose kallsyms decode
#: was in the runtime frame never calls `_link_frame_slide` at all.
LINK_FRAME_NOTE_DECLINED_KEY = "link_frame_note_declined"

#: The ``kallsyms_metadata`` a caller of `_note_slide_is_corroborated` passes
#: when the kallsyms scan's metadata is no longer in scope -- today, only
#: `Pipeline._note_slide_stands`.
#:
#: A bare ``{}`` at that call site would say nothing about *why* it is empty,
#: and it would look identical to a caller that simply forgot to plumb the
#: metadata through. Naming it makes the omission a deliberate, documented
#: choice: `_kallsyms_implied_slide` reads `kallsyms_offsets_va` and
#: `ANCHOR_PHYS_KEY` from this mapping to compute the image-delta gate, finds
#: neither key here, and abstains (returns `None`) rather than refuses -- see
#: its docstring and the "Only a *disagreeing* number refuses" comment in
#: `_note_slide_is_corroborated` below. That is why passing this constant
#: silently runs `_note_slide_is_corroborated` with two live gates instead of
#: three: the image-delta gate never fires. `_note_slide_stands` does not lose
#: that third gate's verdict -- it was already reached and recorded, while the
#: metadata was still in scope, under `LINK_FRAME_NOTE_DECLINED_KEY` above.
#: This constant only stands in for gates *added later* that would read
#: kallsyms metadata: such a gate would abstain here exactly as the
#: image-delta gate does, and -- unlike the image-delta gate -- would have no
#: `LINK_FRAME_NOTE_DECLINED_KEY`-style key backstopping it, so it would be
#: silently weaker on the `_note_slide_stands` leg. Anyone adding such a gate
#: must also decide how `_note_slide_stands` learns its verdict.
_NO_KALLSYMS_METADATA: Mapping[str, Any] = {}


def _note_slide_is_corroborated(
    arch: ArchDefinition,
    note: VMCoreinfoFacts,
    kallsyms_metadata: Mapping[str, Any],
    result: PipelineResult,
    *,
    warn: bool,
) -> bool:
    """Whether the note's truthy ``KERNELOFFSET`` is confirmed by this dump.

    The corroboration `_link_frame_slide` demands, factored out so that
    `Pipeline._publish_kaslr_slide` can demand exactly the same thing rather
    than a second spelling of it. Three gates: the note must agree with
    kallsyms about enough shared symbols to have confirmed its own frame, the
    offset must be a plausible KASLR displacement for this architecture, and it
    must not contradict the slide the kallsyms table's own image delta implies.

    That third gate is the one this function shares unevenly between its two
    callers. `_link_frame_slide` holds the kallsyms scan's metadata and runs
    all three gates for real. `Pipeline._note_slide_stands` calls this same
    function after that metadata has gone out of scope and passes
    `_NO_KALLSYMS_METADATA` in its place, so `_kallsyms_implied_slide` finds
    neither key it needs and abstains -- the third gate never fires there, and
    only the first two do the work. That is not a lost gate: the verdict the
    third gate would have reached was already recorded, while the metadata was
    still live, under `LINK_FRAME_NOTE_DECLINED_KEY`, and `_note_slide_stands`
    checks that key itself before ever calling here. See
    `_NO_KALLSYMS_METADATA`'s own docstring for the risk this leaves open: a
    *future* gate added below that reads kallsyms metadata would abstain the
    same way on the `_note_slide_stands` leg, but nothing would record its
    verdict the way `LINK_FRAME_NOTE_DECLINED_KEY` records this one's.

    Every gate is its own early return rather than one conjunction, so dropping
    one shows up in the return value and not only in a log line -- the shape
    `_usable_note_image_delta` below establishes, for the same reason.

    *warn* is False for the second caller, which is judging a note the first
    caller has usually already judged and warned about; a second copy of every
    refusal line would say nothing new. It is not a "quiet mode" for the gates
    themselves -- the verdict is identical either way.
    """
    if not note.cross_validated or note.compared_symbols < _MIN_PROMOTION_OVERLAP:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: the note shares {note.compared_symbols} symbol(s) with "
                f"kallsyms, below the {_MIN_PROMOTION_OVERLAP} needed to confirm "
                "its KASLR frame."
            )
        return False
    if note.kernel_offset < 0 or note.kernel_offset % arch.kaslr_alignment:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: {note.kernel_offset:#x} is not a non-negative multiple of "
                f"this architecture's KASLR alignment {arch.kaslr_alignment:#x}."
            )
        return False
    implied = _kallsyms_implied_slide(arch, note, kallsyms_metadata)
    # Only a *disagreeing* number refuses. `None` is abstention -- the check
    # had no inputs -- and vetoing on it would block every older link-frame
    # strategy, none of which publishes `kallsyms_offsets_va`.
    if implied is not None and implied != note.kernel_offset:
        if warn:
            result.warnings.append(
                "Vmcoreinfo KERNELOFFSET not adopted for the link-frame symbol "
                f"table: the note states {note.kernel_offset:#x} but the kallsyms "
                f"table's own image delta implies {implied:#x}."
            )
        return False
    return True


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
    if not _note_slide_is_corroborated(
        arch, note, kallsyms_metadata, result, warn=True
    ):
        result.metadata[LINK_FRAME_NOTE_DECLINED_KEY] = True
        return None
    return note.kernel_offset


def _usable_note_image_delta(
    result: PipelineResult, arch: ArchDefinition, kaslr_shift: int
) -> int | None:
    """The vmcoreinfo note's image VA/PA delta, or None when it is unsafe here.

    The note is the only source of an image delta at the ``__ksymtab`` rung on
    a PREL32 kernel -- the ``abs64`` (< 4.19) layout self-derives one, the
    PREL32 layouts cannot, and `init_task`'s self-referential `list_head` is
    not carved until a later rung. Without a delta the carve locates the export
    table and names nothing, so the default answer is "use it" and this
    function exists to name the one case where the answer is no.

    That case is a *frame* mismatch. The delta names runtime VAs, because
    ``phys_base`` and ``kimage_voffset`` state where the kernel was actually
    loaded, while the symbol table it feeds is kept in the link frame.
    `ArchDefinition.deshift_symbols` reconciles the two, but it is the identity
    when no slide was established -- so supplying the delta without one would
    adopt every carved address off by exactly the slide, and on a
    ``CONFIG_KALLSYMS=n`` dump nothing downstream holds the oracle to catch it.
    Measured on the CentOS capture this exists for: 2,136 addresses, each wrong
    by ``KERNELOFFSET`` = 0xc200000.

    All three conditions carry weight, and each is asked as its own early
    return so that dropping one is visible in the return value rather than
    only in a log line. A note that published no delta has nothing to
    withhold, and asking that first is what makes ``image_delta`` provably
    non-None at the ``%#x`` below -- inline in a conjunction the formatting
    hazard is real and silent, because `logging.Handler.handleError` swallows
    the ``TypeError`` onto stderr. A *falsy* ``KERNELOFFSET`` is not a missing
    slide but a stated zero -- a KASLR-disabled kernel whose runtime frame *is*
    its link frame -- so the delta is safe there and the test is on the note's
    own offset, not on the slide alone. And the slide test is ``<= 0`` because
    it mirrors `ArchDefinition.deshift_va`'s own identity condition, which is
    the predicate that actually decides whether any de-shifting happens;
    `Pipeline._established_kaslr_slide` asks a different question (truthiness)
    for a different purpose, and a negative slide counted as established there
    would still reach a de-shift that does nothing and publish runtime-frame
    addresses.
    """
    note = result.vmcoreinfo
    if note is None:
        return None
    image_delta = published_image_delta(arch, note)
    if image_delta is None:
        return None
    if note.kernel_offset and kaslr_shift <= 0:
        logger.debug(
            "__ksymtab: withholding the note's image delta %#x -- it "
            "names runtime VAs and no KASLR slide is established to "
            "de-shift them",
            image_delta,
        )
        return None
    return image_delta


def _image_delta_candidates(
    result: PipelineResult, arch: ArchDefinition, symbols: Mapping[str, int], kaslr_shift: int,
) -> list[int]:
    """Every image VA/PA delta the run already holds, most direct first.

    The ``__ksymtab`` rung's delta, the vmcoreinfo note's (gated by
    `_usable_note_image_delta`) and the one the settled banner implies against
    the table's ``linux_banner``. Unverified: callers validate each against the
    bytes before trusting it.
    """
    deltas = [_ksymtab_va_pa_delta(result), _usable_note_image_delta(result, arch, kaslr_shift)]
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
        if _reads_swapper_comm(dump, comm_phys) and validate_init_task_at(
            dump, comm_phys, arch
        ) is not None:
            return InitTaskResult(va=va, phys=runtime_va - delta, va_to_pa_delta=delta)
    return None


# ----------------------------------------------------------------------
# Layout-recovery leg (no-BTF branch): gates, init_task placement, records
# ----------------------------------------------------------------------


def _randstruct_enabled(result: PipelineResult) -> bool:
    """Whether a kernel-config blob in the run states ``CONFIG_RANDSTRUCT``.

    Read off the config scanner's hits in ``scan_results``; a run where the
    scanner never ran, or saw no IKCONFIG, answers False -- the leg then
    proceeds and the probes decide.
    """
    return any(
        hit.artifact_type == "kernel_config" and bool(hit.metadata.get("randstruct_enabled"))
        for hit in result.scan_results
    )


def _kallsyms_regime(result: PipelineResult, config: PakunodaConfig) -> str:
    """The run's kallsyms regime: the simulated one, else what the scan measured."""
    if config.kallsyms_regime != "full":
        return config.kallsyms_regime
    for hit in result.scan_results:
        regime = (hit.metadata.get(KALLSYMS_REGIME_KEY) or {}).get("regime")
        if hit.scanner_name == "kallsyms" and regime:
            return str(regime)
    return "full"


def _missing_init_task_reason(
    result: PipelineResult, config: PakunodaConfig, syms: Mapping[str, int]
) -> str:
    """Why the table cannot anchor the leg, naming the regime that caused it."""
    if not syms:
        return (
            "no kallsyms table (CONFIG_KALLSYMS=n or undecoded): the layout leg "
            "anchors on kallsyms' init_task"
        )
    if _kallsyms_regime(result, config) == "text_only":
        return (
            "kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not "
            "named, so the static-anchor leg has no instance to read"
        )
    return "kallsyms names no init_task"


RANDSTRUCT_DECLINE = (
    "CONFIG_RANDSTRUCT is enabled: struct layouts are randomised per build, so "
    "the anchor and population legs cannot pin them; a BTF-less RANDSTRUCT "
    "kernel needs its own build's debug info"
)


def _layout_leg_gate(
    result: PipelineResult,
    config: PakunodaConfig,
    arch: ArchDefinition | None,
    syms: Mapping[str, int],
) -> str | None:
    """The reason the layout leg cannot run on this result, or None."""
    if not config.layout_leg:
        return "disabled for this run (--no-layout-leg)"
    if arch is None:
        return "no architecture resolved"
    if "init_task" not in syms:
        return _missing_init_task_reason(result, config, syms)
    if _randstruct_enabled(result):
        return RANDSTRUCT_DECLINE
    return None


def _runtime_frame_symbols(
    arch: ArchDefinition, syms: Mapping[str, int], kaslr_shift: int
) -> dict[str, int]:
    """The link-frame table re-shifted to the frame the pointer words in memory use."""
    return {name: arch.mask_pointer(arch.reshift_va(va, kaslr_shift)) for name, va in syms.items()}


def _swapper_in_window(dump: MemoryDump, init_task_phys: int) -> bool:
    """Whether the idle task's name lies within the window at a candidate base."""
    try:
        blob = dump.read(init_task_phys, LAYOUT_WINDOW_CAP)
    except MemoryAccessError:
        return False
    return b"swapper" in blob


@dataclass(frozen=True)
class _InitTaskPlacement:
    """Where ``init_task`` was placed physically, with the Tier A reads proven there.

    *image* is None when no candidate delta validated; *tried* then names
    each one and what refused it.
    """

    image: ImageReads | None
    report: ImageReadsReport | None
    phys: int | None
    tried: tuple[str, ...]


def _describe_refused_delta(delta: int, phys: int, report: ImageReadsReport) -> str:
    why = report.reason or (
        f"banner {report.banner.name}, kimage_voffset {report.kimage_voffset.name}"
        if not report.accepted else "no swapper comm in the window"
    )
    return f"delta {delta:#x} -> init_task phys {phys:#x}: {why}"


def _place_init_task_for_layout(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    syms: Mapping[str, int],
    runtime: Mapping[str, int],
    kaslr_shift: int,
) -> _InitTaskPlacement:
    """``init_task``'s physical base from the deltas the run already holds.

    Each candidate of `_image_delta_candidates` (ksymtab, note, settled
    banner) places the table's ``init_task``; the first whose Tier A reads
    pass `image_reads_for`'s self-tests *and* show the idle task's name in
    the window wins. The second check is what rejects a decoy banner's
    delta on CentOS 7 1062, where three digit-qualified banners survive the
    version test. No ``swapper/0`` sweep is run: without a ``comm`` offset
    `find_init_task_blind` returns a pid-proxy rather than the base, which
    would derive a wrong delta.
    """
    tried: list[str] = []
    for delta in _image_delta_candidates(result, arch, syms, kaslr_shift):
        phys = runtime["init_task"] - delta
        if phys < 0:
            continue
        image, report = image_reads_for(dump, arch, runtime, phys)
        if image is not None and _swapper_in_window(dump, phys):
            return _InitTaskPlacement(image, report, phys, tuple(tried))
        tried.append(_describe_refused_delta(delta, phys, report))
    return _InitTaskPlacement(None, None, None, tuple(tried) or ("no image delta held by the run",))


@dataclass(frozen=True)
class _JudgedProfile:
    """A synthesized candidate after sealing, validation, loadability and the probe.

    Nothing here is recorded on the result yet: the callers decide what the
    verdicts mean (`Pipeline._accept_synthesized_profile` gates on all three,
    `Pipeline._try_vmcoreinfo_types_blind` on loadability alone) and then
    `Pipeline._commit_synthesized_profile` the same way.
    """

    isf: dict[str, Any]
    validation: ValidationResult
    loadability: Vol3Loadability
    verdict: ProbeVerdict


def _synthesized_profile_refusal(
    loadability: Vol3Loadability, verdict: ProbeVerdict, unready: tuple[str, ...] = ()
) -> str:
    """Why `_accept_synthesized_profile` refused: loadability, the probe, a contract, or several."""
    causes = []
    if not loadability.loadable:
        causes.append(loadability.reason)
    if not verdict.accepted:
        failed = ", ".join(check.name for check in verdict.failures) or "unspecified"
        causes.append(f"structural probe refused the candidate ({failed})")
    causes.extend(unready)
    return "; ".join(causes)


def _unready_plugins(isf: dict[str, Any], arch: str, plugins: tuple[str, ...]) -> tuple[str, ...]:
    """One line per required plugin whose contract the document does not satisfy."""
    return tuple(
        f"{report.plugin} contract unmet: "
        + ", ".join(item.name for item in report.required_missing)
        for report in document_plugin_readiness(isf, arch=arch)
        if report.plugin in plugins and report.required_missing
    )


def _layout_va_bits(result: PipelineResult, arch: ArchDefinition) -> tuple[int | None, ...]:
    """The address widths the layout leg's walk should try, in order, without repeats.

    The note's published width comes first, read the way `core.translate`
    reads it -- through `arch.va_bits_from_vmcoreinfo`, so x86_64's
    ``pgtable_l5_enabled`` maps to 57 and arm64's ``VA_BITS`` is taken as
    written -- then the width the KASLR de-shift inferred, then None for the
    architecture's default. `vmcoreinfo.va_bits` alone would read only the
    arm64 key and hand an LA57 x86_64 image a 4-level walk on a 5-level root.
    """
    published = None
    if result.vmcoreinfo is not None:
        published = arch.va_bits_from_vmcoreinfo(result.vmcoreinfo.numbers)
    return tuple(dict.fromkeys((published, inferred_va_bits(result.metadata), None)))


def _note_page_size(result: PipelineResult) -> int | None:
    return None if result.vmcoreinfo is None else result.vmcoreinfo.page_size


def _log_layout_leg_accepted(run: LayoutLegRun, record: Mapping[str, Any]) -> None:
    logger.info(
        "Layout-recovery leg accepted: %d claims (%s), %d refusals",
        len(run.claims), record["claims_by_tier"], len(run.refusals),
    )


def _decline_layout_leg(result: PipelineResult, reason: str) -> bool:
    """Record why the leg declined and return False so the caller falls through."""
    record = result.metadata.setdefault(LAYOUT_TYPES_KEY, {})
    record["declined"] = reason
    logger.info("Layout-recovery leg declined: %s", reason)
    return False


def _unwalkable_reason(oracle: BoundedSizeOracle) -> str:
    """Which load-bearing facts the merged layout lacks, by name."""
    missing = [
        f"task_struct.{member}"
        for member in LOAD_BEARING_TASK_MEMBERS
        if oracle.member_offset("task_struct", member) is None
    ]
    if oracle.struct_size("task_struct") is None:
        missing.append("sizeof(task_struct)")
    return "load-bearing layout not pinned: " + ", ".join(missing)


def _task_struct_size_record(oracle: BoundedSizeOracle) -> dict[str, Any]:
    """How the emitted ``sizeof(task_struct)`` was obtained: measured, or a bound."""
    bound = oracle.size_bound("task_struct")
    if bound is not None and oracle.layout.struct_size("task_struct") is None:
        return {"value": bound.width, "tier": bound.tier.value, "evidence": list(bound.evidence)}
    return {"value": oracle.struct_size("task_struct"), "tier": "exact"}


def _layout_leg_record(run: LayoutLegRun) -> dict[str, Any]:
    return {
        "provenance": LAYOUT_TYPES_PROVENANCE,
        "regime": LAYOUT_LEG_REGIME,
        "claims_by_tier": _claims_by_tier(run.claims),
        **run.to_metadata(),
    }


def _claims_by_tier(claims: tuple[LayoutClaim, ...]) -> dict[str, int]:
    """How many claims each tier established, keyed by tier value in first-seen order."""
    return dict(Counter(claim.tier.value for claim in claims))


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
        result.post_merge_anchor = (
            _known_init_task_anchor(result, dump, arch, symbols, btf_table, kaslr_shift)
            or synthesize_init_task_va(
                dump, arch, kaslr_shift, symbols, btf_table=btf_table,
                text_base=_hardware_anchor_text_base(result, kaslr_shift),
            )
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
        anchor = None if not isinstance(btf_table, BTFTypeTable) else (
            _post_merge_init_task_anchor(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task))
        if anchor is None:
            return None
        result.post_merge_context = post_merge_context(
            dump, arch, anchor, kaslr_shift, symbols,
            swapper_pg_dir=_walker_root(symbols), facts=_translation_facts(result))
    return result.post_merge_context


def _reads_swapper_comm(dump: MemoryDump, comm_phys: int) -> bool:
    """Whether *comm_phys* holds init_task's ``comm`` (`reads_swapper_comm`)."""
    if comm_phys < 0:
        return False
    try:
        comm = dump.read(comm_phys, 16)
    except PakunodaError:
        return False
    return reads_swapper_comm(comm)


def _symbol_banner_phys_candidates(
    result: PipelineResult,
    kallsyms_results: Sequence[ScanResult],
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kaslr_shift: int,
) -> set[int]:
    """Every physical offset the symbol table's ``linux_banner`` translates to.

    Two independent translations, both already used elsewhere in this module:
    the displacement device (`image_displaced_phys`) anchored on each kallsyms
    table the scan located *and* the table names -- slide-free, since both
    halves of every pair come from the same decode -- and the vmcoreinfo
    note's image delta, gated by `_usable_note_image_delta` and applied to the
    re-shifted runtime VA. A set because anchors need not agree (measured: a
    ``kallsyms_offsets`` anchor 0x4800 off the others); the caller decides
    which offsets actually hold a banner. Empty when ``linux_banner`` is
    absent or zero.
    """
    banner_va = symbols.get("linux_banner")
    if not banner_va:
        return set()
    table_phys = kallsyms_results[0].metadata.get(ANCHOR_PHYS_KEY) if kallsyms_results else None
    pairs = table_phys.items() if isinstance(table_phys, dict) else ()
    found = {
        image_displaced_phys(phys, symbols[name], banner_va)
        for name, phys in pairs
        if isinstance(phys, int) and symbols.get(name)
    }
    if arch is not None:
        delta = _usable_note_image_delta(result, arch, kaslr_shift)
        if delta is not None:
            found.add(arch.reshift_va(banner_va, kaslr_shift) - delta)
    return {phys for phys in found if phys is not None and phys >= 0}


def _warn_if_not_running_kernel_table(
    result: PipelineResult, table: ScanResult
) -> None:
    """Say so when the chosen kallsyms table contradicts the running kernel's note.

    The scan already demotes such a table, and records its verdict on the
    table (`CONTRADICTS_RUNNING_KERNEL_KEY`); reaching here with one means no
    other table was found, and the profile will carry another build's
    addresses. Volatility then misaligns ``init_task.files`` against
    ``init_files`` and lists no processes, so the run should say why.
    """
    note = result.running_kernel
    if note is None or table.metadata.get(CONTRADICTS_RUNNING_KERNEL_KEY) is not True:
        return
    message = (
        f"Kallsyms table at {table.offset:#x} contradicts the running "
        f"{note.osrelease} kernel's vmcoreinfo note at {note.note_phys:#x}; "
        "its symbols likely belong to another kernel image in RAM"
    )
    logger.warning("%s", message)
    result.warnings.append(message)


def _best_banner_for_release(
    banners: Sequence[ScanResult], release: str
) -> ScanResult | None:
    """The best-ranked banner hit reporting *release*, or None."""
    matching = [
        banner for banner in banners
        if str(banner.metadata.get("kernel_version", "")) == release
    ]
    return max(matching, key=banner_rank_key, default=None)


def _adopt_running_kernel_banner(
    result: PipelineResult, note: RunningKernelNote, chosen: ScanResult
) -> None:
    """Step 2.1: make the running kernel's banner the selected one, and say so."""
    logger.info(
        "Running kernel is %s per its vmcoreinfo note at %#x; banner "
        "re-selected from %#x (%s) to %#x",
        note.osrelease, note.note_phys, result.banner_phys or 0,
        result.kernel_version, chosen.offset,
    )
    result.warnings.append(
        f"Running kernel is {note.osrelease} per its vmcoreinfo note at "
        f"{note.note_phys:#x}; RAM also holds another kernel image "
        f"({result.kernel_version}), whose banner was set aside"
    )
    _select_banner(result, chosen, note.osrelease)


def _revalidation_candidates(result: PipelineResult) -> list[ScanResult]:
    """The banner hits A10 may choose between, in scan order.

    Every hit, unless `Pipeline._settle_running_kernel` found the running
    kernel's note: then only that release's hits, so A10 can move the
    selection between copies of the running kernel's banner but never back to
    another kernel image's.
    """
    banners = banner_scans(result)
    note = result.running_kernel
    if note is None:
        return banners
    return [
        sr for sr in banners
        if str(sr.metadata.get("kernel_version", "")) == note.osrelease
    ]


def _current_banner(
    result: PipelineResult, candidates: Sequence[ScanResult]
) -> ScanResult:
    """The candidate the run has selected; scan order's first when none is recorded.

    *candidates* must be non-empty. The fallback covers a run -- or a test
    stand-in -- that set banner bytes without recording an offset.
    """
    for candidate in candidates:
        if candidate.offset == result.banner_phys:
            return candidate
    return candidates[0]


def _arch_for_adopted_banner(
    result: PipelineResult,
    arch: ArchDefinition,
    config: PakunodaConfig,
    set_aside: ScanResult,
    chosen: ScanResult,
) -> ArchDefinition:
    """The architecture to bind once Step 2.1 has swapped the banner.

    `Pipeline._discovery_wave` may have read *arch* off the banner Step 2.1
    has just set aside -- and the banner carries build facts, not only the
    port: a Debian i386 ``-686-pae`` running kernel beside a page-cached
    ``-686`` image binds the non-PAE instance, whose page-table walk is the
    wrong one. So *arch* is re-read from the adopted banner, but only when it
    *is* what the set-aside banner reads: an ``--arch`` the user named, or one
    the evidence cascade resolved without the banner, is not the banner's to
    revise. The caveats record is republished for the new binding.

    Safe this early: nothing between the discovery wave and here has used
    *arch* beyond the vmcoreinfo sweep and note selection, and both answer
    identically for two configurations of one port.
    """
    if config.arch != "auto":
        return arch
    if _banner_arch(set_aside) is not arch:
        return arch
    adopted = _banner_arch(chosen)
    if adopted is None or adopted is arch:
        return arch
    message = (
        f"Architecture re-read from the running kernel's banner: {adopted!r} "
        f"replaces {arch!r}, which the set-aside banner implied"
    )
    logger.warning("%s", message)
    result.warnings.append(message)
    _publish_arch_caveats(result, adopted)
    return adopted


def _banner_arch(banner: ScanResult) -> ArchDefinition | None:
    """The configured architecture *banner*'s text states, as discovery reads it."""
    return detect_configured_arch_from_banner(
        str(banner.metadata.get("banner_text", ""))
    )


def _adopt_banner(
    result: PipelineResult, previous: ScanResult, chosen: ScanResult, reason: str
) -> None:
    """A10: make *chosen* the selected banner and record why it replaced *previous*."""
    _select_banner(result, chosen, str(chosen.metadata.get("kernel_version", "")))
    result.warnings.append(
        f"A10: banner re-selected from {previous.offset:#x} "
        f"to {chosen.offset:#x} ({reason})"
    )


def _select_banner(
    result: PipelineResult, chosen: ScanResult, kernel_version: str
) -> None:
    """Make *chosen* the run's selected banner, reporting *kernel_version*."""
    result.banner_bytes = chosen.data
    result.banner_phys = chosen.offset
    result.kernel_version = kernel_version


def _hardware_anchor_text_base(
    result: PipelineResult, kaslr_shift: int
) -> int | None:
    """The carved kernel-text base, brought into the de-shifted symbol frame.

    `AnchorResult.text_base` is a *runtime* virtual address: it comes from a
    gate descriptor the running kernel wrote, so it already carries the KASLR
    slide. Every symbol the pipeline hands downstream has had that slide taken
    back off. Consumers such as `init_task.synthesize_init_task_va` compare the
    two against each other, so the conversion has to happen once, here, where
    *kaslr_shift* is in scope -- not inside the consumer, which cannot tell a
    runtime-frame anchor from a link-frame one and would move the R25 bound by
    a whole slide if it guessed wrong.

    In the regime that motivates the anchor the subtraction is a no-op: no
    kallsyms means no de-shift means *kaslr_shift* is zero, and the anchor's
    frame and the symbol frame are the same runtime frame. It is written out
    anyway because "the two frames coincide" is a property of that regime, not
    an invariant of this function, and the day a caller passes a non-zero shift
    the silent version would be off by exactly the amount that matters.

    None when nothing was carved, or when the carve located text only
    physically (the aarch64 vector table's branches are PC-relative and reveal
    no absolute VA).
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

    Two exclusions, from two `ArchDefinition`/constants facts. The architecture
    one is described below. The release one is *kernel_version*'s: a name
    outside its `SYMBOL_RELEASE_RANGES` window -- the four ``*_seq_afinfo``
    names from 4.18 on -- is not something Volatility asks for there, so it
    must not hold the demand gate open on every modern dump. None (the
    default, and an unparseable release) excuses nothing, preserving the
    behaviour of every caller that does not pass it. The synthesis itself is
    not narrowed: whatever it recovers is still published.

    The same correction `unsatisfied_required_symbols` makes, applied to the
    recovery gate, and it became necessary the moment ``idt_table`` joined the
    synthesizable set: an ARM64 kernel has no IDT, so that name is absent from
    every ARM64 symbol table by construction. Without this subtraction
    `_symbols_absent_entirely` is *permanently* non-empty on ARM64, the demand
    gate can never close, and every ARM64 dump pays the full ``swapper/0``
    sweep and the pointer-following synthesis however complete its kallsyms is
    -- measured at 3.663 s on ``debian-12_6.1.0-28-arm64`` for the sweep alone.
    It also silenced a permanent user-facing warning: with the name in
    ``needed``, `data_symbols.py` reported ``idt_table`` as withheld on every
    ARM64 run, which is a statement about the architecture and not about the
    dump.

    ``arch`` may be None -- the caller has not always resolved one by this
    point -- and the default then excuses nothing. That over-reports demand,
    which costs a recovery that finds nothing, rather than under-reporting it,
    which would skip a recovery Volatility needed. The asymmetry is the same
    one `ArchDefinition.inapplicable_required_symbols` documents, and the safe
    direction is the same.

    *include_optional* adds `OPTIONAL_SYNTHESIZABLE_SYMBOLS` -- the
    ``*_seq_ops`` the synthesis derives without the demand gate waiting on
    them -- unnarrowed by either exclusion, for a caller asking "what can the
    synthesis produce" rather than "what holds the gate open".

    *btf_table*, when given, adds a third exclusion: a name whose BTF witness
    is absent (`data_symbols.config_inapplicable_symbols` -- ``mod_tree``
    without `struct mod_tree_root` is a ``CONFIG_MODULES=n`` build). None, the
    default, excuses nothing, in the same safe direction as *arch*.
    """
    applicable = SYNTHESIZABLE_SYMBOLS - config_inapplicable_symbols(btf_table)
    if arch is not None:
        applicable = applicable - arch.inapplicable_required_symbols
    applicable = applicable - names_outside_release_window(applicable, kernel_version)
    return applicable | OPTIONAL_SYNTHESIZABLE_SYMBOLS if include_optional else applicable


def _completion_alias_sources(
    targets: Collection[str], arch: ArchDefinition | None,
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
    symbols: Mapping[str, int], arch: ArchDefinition | None,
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
    symbols: Mapping[str, int], arch: ArchDefinition | None,
) -> tuple[dict[str, int], frozenset[str]]:
    """*symbols* without the completion targets, and the names withheld.

    The hold-back that makes ``verify_data_symbol_recovery`` a measurement.
    That mode keeps kallsyms' answers in the shared table as the oracle, but
    `synthesize_data_symbols` also reads its *symbols* argument --
    `_published_derivation` turns ``symbols.get(target)`` into a corroborating
    source for ``init_pid_ns``, ``init_user_ns`` and ``iomem_resource``. Handed
    the full table, the oracle votes on the answer it later scores.

    Only the argument is blinded: the shared table, the demand gate, the alias
    pass and the merge still see every name, so the measured control flow is
    the production one. Text symbols (``_etext``, ``sock_*``) are not targets
    and stay visible, as they do on a ``CONFIG_KALLSYMS_ALL=n`` kernel. The
    withheld set is returned beside the view so the stamp recording it is the
    set that was actually applied.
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

    Aliased names stay in the set. An alias is not a recovery: it restates a
    value kallsyms already holds under another name. Counting it as "already
    have" would suppress the only *independent* derivation of that value --
    `data_symbols.py` walking ``init_task.active_mm -> init_mm.pgd`` -- and
    with it the cross-check between the two. Keeping it is free, because
    `find_base_disagreements` compares every name present in both and warns on
    a mismatch, and the merge after it still lets the existing value win.

    Named rather than inlined because three tests and one metadata stamp all
    have to agree on the same predicate, and a set expression re-derived at
    four sites is one edit away from four different answers.

    *arch*, when given, drops the names it cannot have -- see
    `_synthesizable_here`. This is the *reporting* half of that correction: a
    name left in here is one `data_symbols.py` is allowed to warn about.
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

    The *demand* half of the recovery gate, and deliberately not
    `_symbols_needing_recovery`. The two answer different questions and the
    difference is the whole design of this gate:

    - `_symbols_needing_recovery` asks "which of these still want an
      independent derivation", and keeps aliased names because an alias
      restates a value rather than deriving it. It is the right input to the
      synthesis once the synthesis is running.
    - This asks "which of these does the run not have at all". An aliased name
      is *had*: `_apply_symbol_aliases` materialised x86_64's ``#define
      swapper_pg_dir init_top_pgt`` into *symbols* before this is asked, so the
      profile carries the value Volatility needs.

    Measured, because the naive choice is a serious regression rather than a
    style preference. Over the 19 BTF-branch images in
    ``experiments/ground_truth/harness_results.json`` (the corpus's 26 minus
    the four donor-path dumps, which return before this code, and the three
    that emit no profile):

    ==================================  =========  ================
    gate                                new fires  cost
    ==================================  =========  ================
    ``not init_task_known`` (old)       1 of 19    baseline
    ``not init_task_known or needed``   15 of 19   +14 dumps
    ``not init_task_known or absent``    1 of 19    none
    ==================================  =========  ================

    The naive middle row fires on all 14 x86_64 images for one reason:
    ``swapper_pg_dir`` is a preprocessor alias there and so is permanently in
    `_symbols_needing_recovery`'s answer. Each of those 14 would newly pay the
    full-dump ``swapper/0`` sweep in `synthesize_init_task_va` -- 3.663 s on
    ``debian-12_6.1.0-28-arm64`` -- plus the pointer-following synthesis, on a
    run whose headline figure is ~24 s.

    The bottom row costs nothing on today's corpus and still makes the claim
    true: every BTF-branch image either has `init_task` absent (``pixel7``,
    which already fired) or holds a value for all nine names. What changes is
    that the trigger is now *demand* rather than the accident that `init_task`
    and the other eight go missing together -- a dump whose kallsyms carries
    `init_task` but not `init_net` gets a recovery, where before it got none
    and the gate could not even see the question.

    *arch*, when given, drops the names it cannot have -- see
    `_synthesizable_here`, which also records what this gate costs on ARM64
    without it. This is the *demand* half of that correction, and the more
    expensive one: a name that can never be present keeps the gate open on
    every dump of that architecture.
    """
    applicable = _synthesizable_here(arch, kernel_version=kernel_version, btf_table=btf_table)
    return applicable - symbols.keys()


def _proc_net_tier_missing(
    symbols: Mapping[str, int], kernel_version: str | None,
) -> frozenset[str]:
    """The `check_afinfo` seq_ops the merged table lacks on a >= 4.18 kernel.

    The single predicate `Pipeline._merge_proc_net_objects` runs behind, and a
    cheap one: four membership tests, then the release. ">= 4.18" is read off
    `SYMBOL_RELEASE_RANGES` -- the release that retired the four
    ``*_seq_afinfo`` is the one whose Volatility reads ``*_seq_ops`` instead --
    so an unknown release, which excuses nothing there, runs nothing here.
    """
    missing = CHECK_AFINFO_SEQ_OPS - symbols.keys()
    if not missing or not names_outside_release_window(SEQ_AFINFO_SYMBOLS, kernel_version):
        return frozenset()
    return missing


def _forces_synthesis(config: PakunodaConfig) -> bool:
    """Whether the init_task anchor and the synthesis run regardless of demand.

    ``hardware`` counts: its ``idt_descr`` route lives inside the synthesis.
    """
    return config.lifts_demand_gate("synthesis") or config.forces("hardware")


def _record_forced_anchor(
    result: PipelineResult, anchor: InitTaskResult | None, symbols: Container[str],
) -> None:
    """The init_task anchor is the synthesis tier's first answer."""
    if anchor is None:
        result.forced_recovery.record(
            "synthesis", {}, {"init_task": "anchor synthesis failed"}, present=symbols,
        )
    else:
        result.forced_recovery.record("synthesis", {"init_task": anchor.va}, present=symbols)


def _seeks_hardware_tables(
    result: PipelineResult, arch: ArchDefinition, symbols: Mapping[str, int],
    config: PakunodaConfig,
) -> bool:
    """Whether the synthesis should look for the `HARDWARE_ANCHOR_SYMBOLS` tables.

    True when one is still unsatisfied, or when the ``hardware`` demand gate is
    lifted -- by ``verify_data_symbol_recovery`` (under verification the table
    names the unblinded kallsyms, and without the lift the matrix could never
    measure these routes on a kallsyms-ALL dump) or by ``--force-recovery``.
    Gates both the ``idt_descr`` window scan and the deferred page carve.
    """
    if config.lifts_demand_gate("hardware"):
        return True
    return bool(HARDWARE_ANCHOR_SYMBOLS & _unsatisfied_required(result, arch, symbols))


def _unsatisfied_required(
    result: PipelineResult, arch: ArchDefinition, symbols: Mapping[str, int],
) -> frozenset[str]:
    """`unsatisfied_required_symbols` for this run's architecture and release.

    Shared by the two hardware-table gates (`_seeks_hardware_tables` and
    `Pipeline._maybe_carve_hardware_anchor`), so "a CPU-mandated table is
    still missing" means the same thing at both.
    """
    from pakunoda.core.constants import unsatisfied_required_symbols

    return frozenset(unsatisfied_required_symbols(
        symbols, arch=arch, kernel_version=result.kernel_version
    ))


def _reject_tier(result: PipelineResult, tier: str, message: str) -> None:
    """A tier that produced nothing: tell the ledger, the operator and the log."""
    result.forced_recovery.refuse_tier(tier, message)
    result.warnings.append(message)
    logger.info("%s", message)


def _translation_facts(result: PipelineResult) -> TranslationFacts:
    """The run's facts a post-merge tier translates link-frame VAs with."""
    return TranslationFacts(result.vmcoreinfo, inferred_va_bits(result.metadata),
                            result.kernel_version or None)


def _adopt_tier_recovery(
    result: PipelineResult,
    symbols: dict[str, int],
    recovered: Mapping[str, int],
    refusals: Mapping[str, str],
    *,
    ledger_tier: str,
    provenance: str,
    record: dict[str, Any],
) -> list[str]:
    """Ledger, gap-fill and record one post-merge tier's answer; return what was adopted."""
    result.forced_recovery.record(ledger_tier, recovered, refusals, present=symbols)
    adopted = _adopt_gap_symbols(symbols, recovered, provenance)
    record["symbols"] = sorted(adopted)
    record["refusals"] = refusals
    return adopted


def _run_timed_tier(
    result: PipelineResult,
    record: dict[str, Any],
    run: Callable[[], str | None],
    *,
    metadata_key: str,
    timing_key: str,
    ledger_tier: str,
    failure: str,
) -> None:
    """Publish *record*, run a post-merge tier timed, and file a refusal or failure.

    *run* returns why the tier could not start, or None once it ran; a
    `PakunodaError` is rejected under *ledger_tier* as ``"<failure>: <exc>"``.
    """
    result.metadata[metadata_key] = record
    t0 = time.monotonic()
    try:
        refusal = run()
        if refusal is not None:
            record["refusal"] = refusal
    except PakunodaError as exc:
        _reject_tier(result, ledger_tier, f"{failure}: {exc}")
    finally:
        result.timings[timing_key] = time.monotonic() - t0


#: The ``hardware`` tier's refusal when its forced carve found no table.
FORCED_HARDWARE_CARVE_EMPTY = "forced hardware-anchor carve found no CPU-mandated table"

#: Why a carved table is not an answer where no synthesis follows the carve.
FORCED_HARDWARE_TABLE_UNNAMED = "the table was carved, but no synthesis ran to name it"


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
    unnamed = {} if anchor.table_symbol is None else {
        anchor.table_symbol: FORCED_HARDWARE_TABLE_UNNAMED}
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
            tier, part(data_syms, hardware), part(refusals, hardware), present=symbols,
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
        logger.warning("%s", warning)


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

    Both producers of module-resident addresses -- the synthesis' /proc/net
    step and the post-merge /proc/net tier -- record them under
    `CAPTURE_SPECIFIC_PROVENANCE_KEY` with the runtime VA they read, so that
    record is the one place to learn which names are module-resident. A name
    is classed only while the table still holds that VA de-shifted by
    *kaslr_shift*, the frame both producers published in: a name some other
    tier answered keeps the default class and the image-floor test.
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


def _published_module_window(
    vmcoreinfo: VMCoreinfoFacts | None,
) -> tuple[int, int] | None:
    """``[MODULES_VADDR, VMALLOC_END)`` as vmcoreinfo states it, inclusive, or None.

    The measured counterpart of `ArchDefinition.module_va_range`, built the
    way `core.translate` joins the same two ranges: module space and vmalloc
    are one page-table-mapped span. Both are required -- `MODULES_END` alone
    is not a ceiling on arm64, where modules may be placed above it.
    """
    if vmcoreinfo is None:
        return None
    modules, vmalloc = vmcoreinfo.modules_range, vmcoreinfo.vmalloc_range
    if modules is None or vmalloc is None:
        return None
    return (modules[0], vmalloc[1] - 1)


def _forget_omitted_capture_specific(
    result: PipelineResult, kept: Container[str],
) -> None:
    """Drop every capture-specific record of a name the layout check omitted.

    Module-resident /proc/net objects are recorded -- provenance, the warning,
    `PROC_NET_OBJECTS_KEY` -- when they are adopted, which is before
    `Pipeline._check_and_omit_layout_anomalies` judges them. Since that check
    classes them `AddressClass.MODULE` (`_module_resident_classes`) a real
    module address is no longer convicted, but a genuine conviction still
    must not leave the record describing an address the profile lacks. The
    /proc/net tier's own ``symbols`` list is pruned the same way, vmlinux
    ``*_seq_ops`` included: it names what the tier put in the profile.
    """
    record = result.metadata.get(PROC_NET_OBJECTS_KEY)
    provenance: dict[str, Any] = result.metadata.get(CAPTURE_SPECIFIC_PROVENANCE_KEY) or {}
    surviving = {n: p for n, p in provenance.items() if n in kept}
    if len(surviving) != len(provenance):
        proc_net_adopted = () if record is None else record.get("symbols", ())
        _rewrite_capture_specific_warning(
            result.warnings, provenance, proc_net_adopted, surviving,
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
    emitted = {
        capture_specific_warning(share) for share in (provenance, proc_net, synthesis)
    }
    warnings[:] = [w for w in warnings if w not in emitted]
    warning = capture_specific_warning(surviving)
    if warning is not None:
        warnings.append(warning)


#: (scan_result, type_table, named_struct_count) for one parsed BTF candidate.
_ParsedBTF = tuple[ScanResult, BTFTypeTable, int]


def btf_banner_hints(result: PipelineResult) -> list[int]:
    """Banner addresses the BTF scanner widens its search around.

    Every banner hit, unless `Pipeline._settle_running_kernel` found the running
    kernel's note: then only the running release's hits
    (`running_release_banner_phys`). A kernel's ``.BTF`` sits in the same
    image as its banner, a few MB away, and the scanner stops widening at the
    first kernel-sized candidate near *any* hint -- so a hint at a
    non-running image lets that image's BTF in, and the named-struct ranking
    cannot tell two builds one patch apart. Ordering the hints alone would not
    help: each radius visits every hint before the stop check. Without a note
    the list is exactly what it has always been.
    """
    running = running_release_banner_phys(result)
    if running:
        return running
    return [sr.offset for sr in banner_scans(result)]


def running_release_banner_phys(result: PipelineResult) -> list[int]:
    """Every banner hit of the running release, the selected copy first; [] without a note.

    All of them, not just the selected one: byte-identical copies of the
    running kernel's banner also sit in the printk buffer and the page cache,
    and rank cannot always tell which copy is the ``.rodata`` one. Keeping
    only one would aim the BTF search -- and the tie-break in
    `rank_btf_candidates` -- at a copy that may be nowhere near the real
    ``.BTF``. Every copy is of the running release, so none can let another
    image's BTF in. The rest follow in rank order.
    """
    note = result.running_kernel
    if note is None:
        return []
    matching = sorted(
        (
            sr for sr in banner_scans(result)
            if str(sr.metadata.get("kernel_version", "")) == note.osrelease
        ),
        key=banner_rank_key, reverse=True,
    )
    # Stable: the selected copy moves to the front, the rest keep rank order.
    matching.sort(key=lambda sr: sr.offset != result.banner_phys)
    offsets = [sr.offset for sr in matching]
    if not offsets and result.banner_phys is not None:
        offsets = [result.banner_phys]
    return offsets


def _distance_to(anchors: Sequence[int], offset: int) -> int:
    """How far *offset* is from the nearest of *anchors*; 0 when there are none."""
    return min((abs(offset - anchor) for anchor in anchors), default=0)


def rank_btf_candidates(
    parsed: list[_ParsedBTF], running_anchors: Sequence[int]
) -> None:
    """Sort *parsed* best first: most named structs, then nearest a running anchor.

    The anchors are the running kernel's banner copies
    (`running_release_banner_phys`), so on equal counts the BTF of the image
    that is live wins over a stale copy. With no anchor every distance is 0
    and the stable sort keeps the parse order on ties, exactly as the plain
    count sort did.
    """
    parsed.sort(key=lambda c: (-c[2], _distance_to(running_anchors, c[0].offset)))

#: The oldest kernel release that can carry BTF. Upstream introduced
#: CONFIG_DEBUG_INFO_BTF in 5.2, but RHEL/CentOS 8 backported it to its 4.18
#: kernels (4.18.0-193 onwards), so the gate sits at 4.18: a 4.18 banner may
#: well have a real vmlinux BTF behind a decoy, and only older ones cannot.
_EARLIEST_BTF_CAPABLE_RELEASE: Release = (4, 18)


def _parse_btf_candidates(
    parser: BTFParser, candidates: Sequence[ScanResult], result: PipelineResult
) -> list[_ParsedBTF]:
    """Parse every candidate carrying data, warning on kernel-sized failures."""
    parsed_candidates: list[_ParsedBTF] = []
    for btf_result in candidates:
        if btf_result.data is None:
            continue
        try:
            table = parser.parse(btf_result.data)
            n_named = len(table.structs) + len(table.unions)
            logger.info(
                "Parsed BTF at %#x: %d types, %d named structs/unions",
                btf_result.offset, len(table), n_named,
            )
            parsed_candidates.append((btf_result, table, n_named))
        except ParseError as e:
            # A candidate too small to be a kernel's own BTF is a false
            # positive of a two-byte magic sweep, not a corrupted
            # container, and reporting each one as an ISF warning
            # buried the real output: a 2.1 GB Ubuntu 26.04 capture
            # produced 22 of these for blobs spaced 0x100 apart, while
            # the vmlinux BTF beside them parsed perfectly. Kernel-sized
            # candidates still warn loudly -- there, a failed parse is
            # the news the operator needs.
            kernel_sized = has_kernel_sized_btf([btf_result])
            logger.log(
                logging.WARNING if kernel_sized else logging.DEBUG,
                "BTF at %#x parse failed: %s", btf_result.offset, e,
            )
            if kernel_sized:
                result.warnings.append(
                    f"BTF at {btf_result.offset:#x} corrupted: {e}"
                )
    return parsed_candidates


def _btf_parse_needs_rescan(
    candidates: Sequence[ScanResult], parsed: Sequence[_ParsedBTF]
) -> bool:
    """Whether the first scan may have stopped early on a candidate that failed.

    `BTFScanner` stops widening at a kernel-sized candidate, so a re-scan can
    only find something new when one existed and none of them parsed -- an
    unreadable one (no data) included, since it did not yield a parse either.
    With no kernel-sized candidate at all the first scan already ran its blind
    full-dump sweep, and repeating it cannot change the answer.
    """
    parsed_scans = [scan for scan, _, _ in parsed]
    return has_kernel_sized_btf(list(candidates)) and not has_kernel_sized_btf(parsed_scans)


def _btf_results_after_rescan(
    tried: Sequence[ScanResult],
    parsed: Sequence[_ParsedBTF],
    fresh: Sequence[ScanResult],
) -> list[ScanResult]:
    """The tried candidates that parsed plus the fresh ones, by confidence.

    A tried candidate that failed is the decoy the re-scan looked past; left in
    the list it would anchor the kallsyms hints and banner revalidation that
    read these results on a blob nothing could parse.
    """
    parsed_offsets = {scan.offset for scan, _, _ in parsed}
    kept = [scan for scan in tried if scan.offset in parsed_offsets]
    return sorted([*kept, *fresh], key=lambda r: r.confidence, reverse=True)


def _kernel_predates_btf(kernel_version: str | None) -> bool:
    """True only for a known release older than any that can carry BTF."""
    release = parse_kernel_version(kernel_version or "")
    return release != VERSION_UNAVAILABLE and release < _EARLIEST_BTF_CAPABLE_RELEASE


def _no_btf_diagnosis(
    result: PipelineResult, config: PakunodaConfig | None = None
) -> str:
    """Explain an empty BTF scan from what the rest of the run actually saw.

    A missing BTF blob has several causes and the scan cannot tell them apart
    alone. What the other stages found can: a dump with a banner and symbols is
    a kernel built without BTF, while one where nothing at all was located is
    far more likely a capture that holds nothing this pipeline can read.

    *config*, when given, adds the one cause this function cannot observe: a
    leg the operator switched off. Under ``--no-donor`` the sentence about the
    kernel or the capture is true but misleading -- it blames the dump for a
    fallback that never ran. Optional rather than required because the one
    caller has it in scope and a test double need not.
    """
    found = sorted({sr.scanner_name for sr in result.scan_results})
    observed = f"located {', '.join(found)}" if found else "located nothing"
    content = ""
    if result.viability is not None:
        content = (
            f"; {result.viability.distinct_pages} distinct pages in "
            f"{result.viability.pages_examined} examined"
        )
    hint = (
        "The kernel may have been built without CONFIG_DEBUG_INFO_BTF=y."
        if found
        else "No kernel artifact was found at all, which points at the "
        "capture rather than the kernel: verify the dump holds real memory."
    )
    skipped = (
        " The donor leg was disabled for this run (--no-donor), so no donor "
        "profile was considered."
        if config is not None and config.skip_donor
        else ""
    )
    layout = result.metadata.get(LAYOUT_TYPES_KEY, {}).get("declined")
    declined = f" The layout-recovery leg declined: {layout}." if layout else ""
    return (
        f"No BTF blob found and all fallbacks failed. This run {observed}"
        f"{content}. {hint}{skipped}{declined}"
    )


def _resolve_explicit_arch(config: PakunodaConfig) -> ArchDefinition | None:
    """The architecture the user named, or None when they asked for auto."""
    if config.arch == "auto":
        return None
    arch = get_arch(config.arch)
    if arch is None:
        raise ArchDetectionError(
            f"Unknown architecture: {config.arch}. "
            f"Supported: {', '.join(list_archs())}"
        )
    return arch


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
        windows = tuple(
            dump.read(region.start, region.end - region.start) for region in regions
        )
    except (OSError, ValueError, MemoryAccessError) as exc:
        return (), f"{type(exc).__name__}: {exc}"
    return windows, None


def _endianness_word(endianness: Endianness | None) -> str | None:
    """The byte order as the word ``little``, never the format character ``<``.

    ``str(Endianness.LITTLE)`` is the word where ``.value`` is the struct format
    prefix. The decline prose the same cascade writes already spells it as the
    word, and one block spelling one fact two ways is a block a reader cannot
    join up. Both records below carry the field, so the choice is made here once
    rather than restated at each of them.
    """
    return str(endianness) if endianness is not None else None


def _arch_claim_record(claim: ArchClaim) -> dict[str, Any]:
    """One rung's answer, as JSON-native primitives. See `ARCH_VERDICT_KEY`.

    `evidence` is copied into a list rather than left as the tuple it is, because
    ``json.dumps`` renders a tuple as an array and reads one back as a list: a
    consumer comparing the recorded block against a re-read of its own output
    would otherwise find them unequal for no reason it could act on.
    """
    return {
        "rung": claim.rung,
        "strength": claim.strength.name,
        "support": claim.support.name,
        "arch": claim.arch.name if claim.arch is not None else None,
        "endianness": _endianness_word(claim.endianness),
        "pointer_size": claim.pointer_size,
        "machine": claim.machine,
        "evidence": list(claim.evidence),
        "abstention": claim.abstention,
    }


def _contract_config_would_settle(isf: Mapping[str, Any]) -> bool:
    """Whether any contract's verdict actually turns on a recovered ``CONFIG_``.

    The gate in front of a whole-image sweep, so a healthy profile never pays
    for one. True only when some contract is missing *every* symbol its option
    compiles in -- the same all-or-nothing rule
    `generators.isf_validator._ContractCheck._check_config_gate` applies, asked
    one layer earlier so the sweep is not bought to answer a question that
    would be refused anyway.
    """
    symbols = isf.get("symbols") or {}
    return any(
        contract.unbuilt_subject(symbols) for contract in PLUGIN_CONTRACTS.values()
    )


def _agreed_contract_config(
    hits: Sequence[ScanResult], kernel_version: str | None
) -> dict[str, str] | None:
    """The build options every credible config blob agrees on, or None.

    Two filters, in the order that makes the second cheap.

    First attribution, the one a counting argument cannot reach: an image holds
    every config its page cache happens to hold, and a ``/boot/config-*`` left
    over from the previously installed kernel is *perfectly self-consistent*.
    Only its preamble betrays it, so a blob naming a release the running kernel
    does not is dropped -- the same defence `claim_from_kernel_config` mounts
    for the architecture rung. A blob with no preamble is kept: silence is not
    a contradiction.

    Then unanimity. What survives must agree, because ranking two credible
    configs would be inventing an oracle, which `_escalation_claims` refuses at
    length for the same reason. Declining costs a NOT_APPLICABLE that would
    have been earned; picking wrongly would excuse a real defect.
    """
    readings = set()
    for hit in hits:
        named = hit.metadata.get("config_kernel_version")
        if (
            isinstance(named, str)
            and kernel_version is not None
            and not kernel_version.startswith(named)
        ):
            logger.info(
                "contract config ignored: blob names kernel %s, this is %s",
                named,
                kernel_version,
            )
            continue
        options = hit.metadata.get("contract_config")
        if isinstance(options, dict):
            readings.add(tuple(sorted(options.items())))
    if len(readings) != 1:
        if readings:
            logger.info("contract config declined: %d distinct readings", len(readings))
        return None
    return dict(readings.pop())


def _kernel_config_options(found: ScanResult) -> Mapping[str, str] | None:
    """The projected ``CONFIG_`` mapping a config scan carries, or None.

    `KernelConfigScanner` has already parsed the blob and projected it to
    `ARCH_CONFIG_KEYS`, which is by construction every key
    `read_kernel_config` consults, so handing on the subset costs the rung
    nothing against the full option table. The narrowing is only that
    `ScanResult.metadata` is ``dict[str, object]``: the value is a
    ``dict[str, str]`` and the type says so at the point it was built and
    nowhere after. The *value* types are guaranteed by the producer rather than
    checked here -- `isinstance(x, dict)` inspects neither keys nor values, and
    a runtime walk of a mapping the same repository built one module away would
    cost more than it could catch.
    """
    options = found.metadata.get("arch_config")
    return options if isinstance(options, dict) else None


def _kernel_config_version(found: ScanResult) -> str | None:
    """The kernel version a config scan's own preamble named, or None.

    The sibling of `_kernel_config_options`, and the same narrowing for the same
    reason: `KernelConfigScanner` lifted the ``# Linux/... Kernel
    Configuration`` line and `ScanResult.metadata` is ``dict[str, object]``, so
    the type is lost at the boundary and recovered here. Absent whenever the
    blob carried no preamble, which is not a disagreement --
    `claim_from_kernel_config` reads such a config unchanged.
    """
    version = found.metadata.get("config_kernel_version")
    return version if isinstance(version, str) else None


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
    """
    config_hits = KernelConfigScanner().scan(dump, None, config)
    # *sink* is how the sweep gets paid once. This rung reads the whole image
    # to answer an architecture question; `Pipeline._recover_contract_config`
    # reads it again, later, to answer a plugin-applicability one. Handing the
    # hits on rather than dropping them saves a second full pass -- 3.8 s on
    # the 8.2 GB Pixel 7 image -- on exactly the runs that need both, which is
    # not a coincidence: a banner too thin to name an architecture is the same
    # banner that leaves the readiness check without one.
    if sink is not None:
        sink.extend(config_hits)
    # Several page-cached copies of one config are one fact, not several. The
    # dedup is on the projected *reading* rather than on the blob: identical
    # readings cannot disagree, so collapsing them cannot change a verdict, and
    # N identical STRONG claims say nothing the first did not. It also bounds
    # the recorded block, which `MAX_CONFIG_HITS` otherwise caps at 64 entries.
    readings: list[tuple[Mapping[str, str] | None, str | None]] = []
    for hit in config_hits:
        # The preamble version is part of the reading's identity, not a label on
        # it. Two blobs projecting to identical `CONFIG_` keys can still be
        # configs for different kernels -- a `/boot/config-*` for last week's
        # build differs from the running one's by a version and by nothing this
        # projection keeps -- and deduping on the options alone would collapse
        # the two, silently discarding whichever the loop saw second.
        reading = (_kernel_config_options(hit), _kernel_config_version(hit))
        if reading not in readings:
            readings.append(reading)
    # `or [(None, None)]` on the readings, not on the claims: no blob is still a
    # reading, and saying so once here beats naming the factory a second time.
    return [
        *(
            claim_from_kernel_config(options, config_version=version, banner=banner)
            for options, version in readings or [(None, None)]
        ),
        claim_from_utsname(carve_utsname(dump, locate_static=False)),
    ]


def _publish_arch_caveats(result: PipelineResult, arch: ArchDefinition) -> None:
    """Record what the architecture the run bound cannot do.

    Written unconditionally, gaps or none, so the key set does not depend on the
    answer -- the reason `_arch_verdict_block` always emits ``window_error``.
    `cli._echo_arch_caveats` is what turns a non-empty set into operator prose;
    nothing here formats, and nothing here appends to ``result.warnings``.

    **Deliberately not a warning.** The corpus gate diffs ``warnings``, and four
    of the six registry architectures declare a gap at their default width
    (measured: ``mips32be`` reports three), so routing this through that list
    would rewrite rows on prose about a capability the run never needed. The
    fact belongs where a reader asks for it, which is the ``--json`` payload and
    the terminal, not in a list whose contents are a regression baseline.

    `ArchDefinition.capability_gaps` is asked without a width, which answers for
    this build's default layout. That is deliberate and is the same question
    `arch.evidence.resolve_architecture` asks: the wave runs before vmcoreinfo
    has been read, so no measured width exists yet, and a caller that later
    learns one must ask again. What this cannot do is claim a gap has closed --
    it only ever reports the gaps the architecture declares as bound.

    ``detail`` is the `repr`, not the name: `arch.registry.X86_32` and
    ``X86_32Arch(pae=True)`` share the name ``x86_32``, so the name alone cannot
    tell a reader which of the two the run used, and that distinction is the
    whole content of this record on an IA-32 image.
    """
    gaps = arch.capability_gaps()
    result.metadata[ARCH_CAVEATS_KEY] = {
        "arch": arch.name,
        "detail": repr(arch),
        "gaps": sorted(gap.name for gap in gaps),
        "caveats": list(describe_capability_gaps(gaps)),
    }


def _arch_verdict_block(
    verdict: ArchVerdict,
    *,
    escalate: bool,
    explicit_arch: str | None,
    window_error: str | None,
) -> dict[str, Any]:
    """The cascade's verdict, as JSON-native primitives. See `ARCH_VERDICT_KEY`.

    *explicit_arch* is recorded because no rung constructs an EXPLICIT claim
    today: on a run where the operator named the architecture with ``--arch``,
    the cascade is never told, and its verdict can read UNKNOWN beside a run that
    had an answer all along. Carrying the name the operator gave keeps the two
    facts side by side rather than letting the first be read as a finding about
    the second.

    *window_error* is present on both outcomes, ``None`` when the windows were
    read, so the key set does not depend on the branch -- the reason
    `cli._extract_payload` gives for always emitting ``unusable_reason``.
    """
    return {
        "arch": verdict.arch.name if verdict.arch is not None else None,
        "support": verdict.support.name,
        "endianness": _endianness_word(verdict.endianness),
        "pointer_size": verdict.pointer_size,
        "machine": verdict.machine,
        "resolved": verdict.resolved,
        "needs_escalation": escalate,
        "decline_reason": verdict.decline_reason,
        "window_error": window_error,
        "conflicts": [conflict.detail for conflict in verdict.conflicts],
        "caveats": list(verdict.caveats),
        "explicit_arch": explicit_arch,
        "claims": [_arch_claim_record(claim) for claim in verdict.claims],
    }


#: Called once per stage boundary with the stage about to start and the seconds
#: the run has spent so far. Formatting belongs to the caller: the pipeline
#: reports the fact, `cli._echo_progress` decides how it looks.
#:
#: Named `StageProgress`, NOT `ProgressCallback`. Volatility 3 defines its own
#: `ProgressCallback` in `framework.constants` -- and it is
#: ``Callable[[float, str], None]``, the arguments the other way round. The
#: Vol3 automagic adapter in this package already imports that one, so two
#: reversed callables under one name in one package is a swap that would read
#: plausibly at both ends. Different name, no trap.
StageProgress = Callable[[str, float], None]


class _RunClock:
    """The two things every stage boundary owes: a deadline check and a heartbeat.

    Both happen at the same instant -- immediately before a stage starts -- so
    they live in one object and one call, rather than in two families of
    scattered inline code. `Pipeline._execute` announces each boundary with
    `begin`; nothing else calls it.

    **The deadline is also observed inside the two long stages.** The clock is
    handed to the BTF and kallsyms scanners as a `core.deadline.Deadline`, and
    they call `check` from their own sweep loops -- per 4 MB window on the
    kallsyms slow path, per candidate and per hint window on both. So the
    overrun is no longer the length of a whole stage.

    What remains is one `MemoryDump.scan_pattern` call, which cannot be
    interrupted: on a miss its inner ``mmap.find`` scans the whole window in a
    single descent into C, and it materialises an eager list, so the sweep is
    over before the caller's loop body runs once. A whole-image miss is the
    widest window any scanner passes, and measured it costs 1.34 s over the
    3.22 GB of the ubuntu-22.04 x86 LiME and 2.71 s over the 6.44 GB of
    ``x86_64_ipsec_dump.lime`` -- 0.42 s per GB, warm. **Quote that as a warm
    figure.** The same sweep on a cold page cache measured 10.51 s on the
    6.44 GB image, 1.63 s per GB, and this module is not the only place that
    has found the gap: `volatility3.automagic` records 6.9 s over 4 GB cold and
    `vmcoreinfo_scanner` 14.2 s over 8.5 GB. So the residual is single-digit
    seconds warm and tens of seconds cold -- either way not the minutes a whole
    stage was, and still a bound on when a run gives up rather than a hard kill.

    **The donor and structural-recovery legs are now covered too** (R163).
    They reach `KallsymsScanner` through
    `profile_selector.extract_and_deshift_kallsyms`, which took no deadline, so
    every checkpoint inside the scan `profile_selector` records as having once
    run 256 s was an unconditional no-op there. That function now takes one and
    every production caller threads this clock into it: step 5 on the no-BTF
    branch, `no_btf_fallback` and `no_btf_best_effort_fallback` beneath it, and
    both WS8 entry points. The only callers left passing ``None`` are
    `_inject_live_kallsyms` -- a back-compat wrapper with no production caller
    -- and the tests.

    **What the bound still does not cover**, and the help text is written to
    match: the single `scan_pattern` call described above, which runs to
    completion in C; and donor *downloads*, which are bounded by their own
    per-request socket timeout in `donor_fetch` and never see this clock.

    The mechanism is a monotonic deadline and deliberately not `signal.alarm`.
    `SIGALRM` installs a process-global handler, which is unacceptable here
    because Pakunoda runs inside Volatility 3's process. `signal.signal` also
    raises `ValueError` off the main thread and nothing guarantees a host
    application calls a plugin on it. And CPython defers signal handlers to
    bytecode boundaries anyway, so an alarm cannot interrupt an in-flight
    ``mmap.find`` any better than this can. Do not "improve" this into a signal.

    The clock holds the run's `PipelineResult` so that the one rule a deadline
    must never break is enforced by the mechanism rather than by convention:
    once a profile exists, `begin` stops refusing stages. See `seal`.

    Known duplication, deliberately left: 18 of the stage names passed to
    `begin` also appear as `result.timings` keys written by a hand-rolled
    ``t0 = time.monotonic()`` pair, so those names are spelled twice with
    nothing linking them. Folding both into a ``stage()`` context manager is
    the right next step and is a task of its own -- 14 of those writes live in
    helper methods reachable from more than one leg, four of them writing on
    two or three separate exit paths, and two of the spans in `_execute` are
    115 and 150 lines. Doing it here would have re-indented the hottest path in
    the tool for a readability gain, in a change whose whole point was to be
    behaviourally inert.
    """

    def __init__(
        self,
        timeout_seconds: float | None,
        report: StageProgress | None,
        result: PipelineResult,
    ) -> None:
        self._started = time.monotonic()
        self._timeout = timeout_seconds
        self._report = report
        self._result = result
        self._sealed = False

    def seal(self) -> None:
        """Stop refusing stages: this run has built a document.

        Called the moment a profile exists, which is *earlier* than the moment
        `PipelineResult.isf_json` is assigned -- validation runs in between and
        costs 1.6-2.7 s on the donor legs. A deadline landing in that window
        would throw away a profile the run had already paid for in full, and
        one landing between generating a document and storing it is how a
        half-emitted run would happen at all.

        A sealed clock still reports. The heartbeat is about visibility, and
        the stages after this point are the ones a watcher most wants to see
        reached; only the refusal stops.
        """
        self._sealed = True

    def begin(self, stage: str) -> None:
        """Announce *stage*, and refuse to start it past the deadline.

        Raises `ScanTimeoutError` rather than returning a verdict, so a caller
        cannot forget to act on it. A sealed clock never refuses -- see `seal`.
        """
        self._refuse_if_expired("before stage", stage)
        # A second clock read, where the old inline form shared one with the
        # comparison above. Measured at ~1.1 us per run across all 28 stage
        # boundaries, and only when a timeout is set at all; the reported value
        # reaches `cli._echo_progress`, which prints it to 0.1 s.
        if self._report is not None:
            self._report(stage, time.monotonic() - self._started)

    def check(self, activity: str) -> None:
        """Refuse to let *activity* continue past the deadline, mid-stage.

        The `core.deadline.Deadline` half of the clock, and the reason a single
        long stage no longer overruns the limit by its own full length: the
        scanners call this from their own loops. No heartbeat, because a
        scanner's inner windows are not stages a watcher tracks, and one line
        per 4 MB would bury the ones that are.

        Not a pure query: like `begin`, it promotes a stored `isf_json` to a
        seal on the way past. That backstop now fires from inside a scan too,
        which is the safer direction -- a checkpoint can stop refusing once a
        profile exists, never start.
        """
        self._refuse_if_expired("during", activity)

    def _refuse_if_expired(self, where: str, what: str) -> None:
        """Raise `ScanTimeoutError` naming ``{where} '{what}'``, or return.

        Mutates `_sealed` when the run has stored a profile; see the backstop
        comment below. Both callers inherit that, so neither is a pure query.

        The single place the sealed-or-expired rule is written down, which is
        what makes "a sealed clock never refuses" a property of the clock
        rather than a convention `begin` and `check` must each remember.

        *where* and *what* stay separate until the refusal is certain. Joining
        them at the call site would format a message on every checkpoint and
        discard it -- 42 ns of the 99 ns a live-clock check costs, on a path
        `btf_scanner` can reach 100,000 times in one sweep.
        """
        if self._result.isf_json is not None:
            # Backstop for the emitting legs `_execute` cannot see into
            # (`_try_vmcoreinfo_types`, `_try_ws8_recovery`), which assign
            # `isf_json` internally without calling `seal`. Nothing follows
            # them today, so this is insurance against a future edit rather
            # than a live path.
            self._sealed = True
        if self._sealed or self._timeout is None:
            return
        elapsed = time.monotonic() - self._started
        if elapsed < self._timeout:
            return
        raise ScanTimeoutError(
            f"Timed out after {elapsed:.1f}s (limit {self._timeout:.1f}s), "
            f"{where} '{what}'. The deadline is checked at every stage boundary "
            f"and at the checkpoints the scanners take inside a stage, so the "
            f"overrun is whatever ran since the last one. No profile was written."
        )


class Pipeline:
    """Sequential extraction pipeline: scan -> parse -> generate."""

    def run(
        self,
        dump_path: Path,
        config: PakunodaConfig | None = None,
        progress: StageProgress | None = None,
    ) -> PipelineResult:
        """Run the full extraction pipeline.

        *progress* is called once per stage boundary; see `StageProgress`.
        The deadline comes from ``config.scan_timeout_seconds``, which is
        ``None`` -- no limit -- unless the caller asked for one.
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
                _RunClock(config.scan_timeout_seconds, progress, result),
            )
        except ScanTimeoutError as e:
            # Ahead of the `PakunodaError` arm below only to set the flag; the
            # degradation is identical, and deliberately so. A timed-out run is
            # a partial result with its reason recorded, not a crash.
            result.timed_out = True
            result.errors.append(str(e))
            logger.error("Pipeline timed out: %s", e)
        except MemoryAccessError as e:
            result.errors.append(f"Fatal: {e}")
            logger.error("Pipeline aborted: %s", e)
        except PakunodaError as e:
            result.errors.append(str(e))
            logger.error("Pipeline error: %s", e)
        except Exception as e:
            result.errors.append(f"Unexpected error: {e}")
            logger.exception("Pipeline crashed")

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
        """

        # Step 0: Reject an unknown --arch before any I/O. It is a statement
        # about the request, not about the file, so it should not queue behind
        # checks that read gigabytes to reach the same verdict.
        # The return is deliberately discarded: `_discovery_wave` owns arch
        # resolution and resolves it again from the same pure function. This
        # call exists only so a name that does not exist fails here, before
        # the pre-flight reads the dump, rather than after.
        _resolve_explicit_arch(config)

        # Step 1: Open dump
        with MemoryDump(dump_path) as dump:
            logger.info("Opened dump: %s (%d bytes)", dump_path, len(dump))

            # Step 1.5: Does this dump hold any memory content? A capture whose
            # read path failed is the right size and covers the right physical
            # range, so every later stage treats it as a real image and reports
            # the artifact it could not find. Asking first turns "this kernel
            # may not have CONFIG_DEBUG_INFO_BTF=y" back into the true
            # statement: this file has no kernel in it. Real dumps answer in
            # milliseconds; only a dump that is one repeated page reads to the
            # end, and there the full pass is the whole point.
            if not config.skip_viability_check:
                # A boundary here and not only at Step 2: the pre-flight is
                # untimed and, on the one-repeated-page dump it exists to catch,
                # it is a full pass over the file.
                clock.begin("viability")
                result.viability = assess_dump_viability(dump)
                if not result.viability.is_viable:
                    assert result.viability.reason is not None
                    raise UnusableDumpError(result.viability.reason)

            # Step 2: Discovery wave — banner + DTB + arch detection
            clock.begin("discovery_wave")
            t0 = time.monotonic()
            arch = self._discovery_wave(dump, config, result, clock)
            result.timings["discovery_wave"] = time.monotonic() - t0
            result.architecture = arch

            # Step 2.1: when RAM holds more than one kernel release, ask the
            # running kernel's own vmcoreinfo note which one is live, before
            # anything downstream anchors on the banner.
            if arch is not None:
                arch = self._settle_running_kernel(result, dump, arch, config, clock)
                result.architecture = arch

            # Step 2.5: Run Mode A (ACCELERATE) research if enabled
            narrowed_scan_regions: list[tuple[int, int]] = []
            if config.is_research_active("pointer_oracle") and arch is not None:
                from pakunoda.research.structural.pointer_oracle import PointerOracle

                clock.begin("research_accelerate")
                t0 = time.monotonic()
                accel_context = ResearchContext(
                    dump=dump,
                    arch=arch,
                    config=config,
                    scan_results=list(result.scan_results),
                    banner_bytes=result.banner_bytes,
                    kernel_version=result.kernel_version,
                )
                oracle = PointerOracle()
                accel_results = oracle.execute(accel_context)
                result.research_results.extend(accel_results)
                result.timings["research_accelerate"] = time.monotonic() - t0

                # Extract narrowed regions from results
                for r in accel_results:
                    if r.narrowed_regions:
                        narrowed_scan_regions.extend(r.narrowed_regions)
                        logger.info(
                            "PointerOracle narrowed scan to %d regions",
                            len(r.narrowed_regions),
                        )

            # Step 3: Scan for BTF (skipped if --no-btf / skip_btf)
            banner_hints = btf_banner_hints(result)
            btf_results: list[ScanResult] = []
            if not config.skip_btf:
                clock.begin("btf_scan")
                t0 = time.monotonic()
                btf_scanner = BTFScanner(
                    banner_phys_hints=banner_hints,
                    narrowed_scan_regions=(
                        narrowed_scan_regions if narrowed_scan_regions else None
                    ),
                )
                btf_results = btf_scanner.scan(dump, arch, config, clock)
                result.scan_results.extend(btf_results)
                result.timings["btf_scan"] = time.monotonic() - t0
            else:
                logger.info("BTF scanning skipped (--no-btf mode)")

            if not btf_results:
                if not self._run_no_btf_legs(dump, arch, config, result, clock):
                    # State what was observed, not a cause nothing measured.
                    # "The kernel may not have CONFIG_DEBUG_INFO_BTF=y" was
                    # asserted from a single fact -- no BTF blob -- and was wrong
                    # for every dump whose capture, not whose kernel, was the
                    # problem. The pre-flight catches the one repeated page; a
                    # placeholder that varies per frame still arrives here, and so
                    # does any BTF-less kernel the fallbacks miss for an unrelated
                    # reason. The surrounding evidence separates them, so report it.
                    result.errors.append(_no_btf_diagnosis(result, config))
                return

            # Step 4: Parse BTF — try candidates in confidence order
            clock.begin("btf_parse")
            t0 = time.monotonic()
            btf_table = None
            endianness = arch.endianness if arch else Endianness.LITTLE
            parser = BTFParser(endianness=endianness)

            parsed_candidates = _parse_btf_candidates(parser, btf_results, result)
            result.timings["btf_parse"] = time.monotonic() - t0

            # A failed parse may be a decoy that ended the scan early; see
            # `_rescan_btf_after_parse_failure`. Healthy runs never enter this.
            if _btf_parse_needs_rescan(btf_results, parsed_candidates):
                fresh, fresh_parsed = self._rescan_btf_after_parse_failure(
                    dump, arch, config, result, clock, parser,
                    tried=btf_results,
                    banner_hints=banner_hints,
                    narrowed_scan_regions=narrowed_scan_regions,
                )
                btf_results = _btf_results_after_rescan(
                    btf_results, parsed_candidates, fresh
                )
                parsed_candidates.extend(fresh_parsed)

            if parsed_candidates:
                rank_btf_candidates(
                    parsed_candidates, running_release_banner_phys(result)
                )
                best_scan, btf_table, best_named = parsed_candidates[0]
                logger.info(
                    "Selected BTF at %#x: %d named structs/unions "
                    "(best of %d candidates)",
                    best_scan.offset, best_named, len(parsed_candidates),
                )
                if best_named == 0:
                    result.warnings.append(
                        "Best BTF candidate has 0 named types. "
                        "ISF will lack user types."
                    )
            if not parsed_candidates:
                # Mode C: Try research structural analysis as BTF alternative
                if config.research_enabled and arch is not None:
                    from pakunoda.research.research_type_table import ResearchTypeTable
                    from pakunoda.research.runner import run_research

                    logger.info("BTF parse failed; attempting Mode C structural analysis")
                    clock.begin("research_mode_c")
                    t0_mc = time.monotonic()
                    mode_c_context = ResearchContext(
                        dump=dump,
                        arch=arch,
                        config=config,
                        scan_results=list(result.scan_results),
                        banner_bytes=result.banner_bytes,
                        kernel_version=result.kernel_version,
                    )
                    # Pre-populate prior research from earlier Mode A
                    for r in result.research_results:
                        if r.algorithm_name not in mode_c_context.prior_research:
                            mode_c_context.prior_research[r.algorithm_name] = []
                        mode_c_context.prior_research[r.algorithm_name].append(r)

                    mode_c_results = run_research(mode_c_context)
                    result.research_results.extend(mode_c_results)
                    result.timings["research_mode_c"] = time.monotonic() - t0_mc

                    # Check if structural analysis discovered any types
                    for r in mode_c_results:
                        if r.discovered_types:
                            btf_table = ResearchTypeTable(r.discovered_types)
                            result.warnings.append(
                                f"Using research-discovered types ({len(btf_table.structs)} structs) — no BTF available"
                            )
                            logger.info(
                                "Mode C: ResearchTypeTable with %d types",
                                len(btf_table),
                            )
                            break

                if btf_table is None:
                    # Nothing has scanned for kallsyms on this branch -- step 5
                    # is downstream of it -- so WS8 does it here rather than
                    # emit a symbol-less profile, which is what the no-BTF
                    # branch used to do. Treated the same way for the same
                    # reason; it just has to pay for the scan itself.
                    clock.begin("ws8_structural_recovery")
                    if self._try_ws8_recovery(
                        dump, arch, config, result, deadline=clock
                    ):
                        return
                    # Candidates existed but none parsed, even after the
                    # re-scan. That leaves the run exactly where an empty scan
                    # leaves it, so take the same legs rather than abort: a
                    # kernel whose BTF is unreadable still has kallsyms, a
                    # vmcoreinfo note and possibly a donor.
                    if not self._run_no_btf_legs(
                        dump, arch, config, result, clock,
                        # WS8 just declined above; running it again at the end
                        # of the legs would repeat the same attempt.
                        ws8_already_tried=True,
                    ):
                        result.errors.append(
                            "All BTF candidates failed to parse and recovery failed"
                        )
                    return

            # Step 5: Scan for kallsyms
            if arch is not None:
                self._settle_kallsyms_directing_note(
                    result, dump, arch, config, clock
                )
            clock.begin("kallsyms")
            # Pass banner locations per unique kernel version so the scanner
            # searches near the actual kernel load address, which may be
            # outside the default [16MB, 1GB] region.
            #
            # Keep several offsets per version rather than only the first.
            # A dump holds many copies of the banner string, and the scan
            # results arrive in ascending physical order, so keeping just one
            # systematically anchored on the *lowest* copy -- which is
            # typically the un-relocated boot image, whose
            # kallsyms_relative_base is still zero. That bias is what led the
            # kallsyms scanner to adopt a stale copy and invent a base for it.
            # Bounded because each hint multiplies the graduated-radius search.
            version_hints: dict[str, list[int]] = {}
            for sr in banner_scans(result):
                ver = str(sr.metadata.get("kernel_version", ""))
                offsets = version_hints.setdefault(ver, [])
                if len(offsets) < MAX_BANNER_HINTS_PER_VERSION:
                    offsets.append(sr.offset)
            # Use BTF candidate offsets as additional search anchors.
            # On ARM64 with full physical KASLR the canonical .rodata can
            # sit hundreds of MB away from any non-canonical banner copy,
            # so banner hints alone miss kallsyms. The vmlinux BTF blob
            # is unambiguous and co-located with kallsyms in .rodata, so
            # it's a much stronger anchor.
            #
            # `BTFHint`s, not offsets: both the *rank* -- kernel-sized blobs
            # lead, because a small program BTF is a real BTF blob and a
            # useless kallsyms anchor -- and the *bound* are applied by
            # `KallsymsScanner`, the one place every hint source converges. The
            # rank used to be applied here, which left the WS8 leg and
            # `profile_selector` truncating in confidence order (R162);
            # `btf_results` is already confidence-sorted and the scanner's sort
            # is stable, so that order still decides within each size group.
            btf_phys_hints = [btf_hint(scan) for scan in btf_results]
            symbols: dict[str, int] = {}
            # What kind of address each symbol carries, accumulated alongside
            # `symbols` by the producers that know something the default does
            # not. An absent name reads as KERNEL_IMAGE, which is correct for
            # every synthesis path below -- they all recover statically linked
            # symbols -- so only kallsyms, which also carries per-CPU offsets and
            # absolute symbols, and the research merge, which reports one
            # physical address, need to write here.
            symbol_classes: dict[str, AddressClass] = {}
            # `{target: source}` for every name the architecture defines as
            # another symbol's value (x86_64's `#define swapper_pg_dir
            # init_top_pgt`). Initialised out here rather than in the kallsyms
            # block below because three later sites read it -- the vmcoreinfo
            # merge, the `needed` computation, and the metadata record -- and a
            # dump whose kallsyms scan finds nothing or raises must still reach
            # all three with a defined value.
            aliased: dict[str, str] = {}
            # The vmcoreinfo scan's candidates; see `_merge_vmcoreinfo`'s
            # `candidates` parameter for the contract. Initialised out here for
            # the same reason `aliased` is: a dump whose kallsyms scan finds
            # nothing or raises must still reach the merge with a defined value.
            vmcoreinfo_candidates: list[ScanResult] | None = None
            kaslr_shift = 0
            kallsyms_results: list[ScanResult] = []
            t0 = time.monotonic()
            try:
                kallsyms_scanner = KallsymsScanner(
                    banner_phys_hints=[
                        off for offsets in version_hints.values() for off in offsets
                    ],
                    btf_phys_hints=btf_phys_hints,
                    # The release decides between ARM64 link bases that are
                    # 2 GB apart and otherwise indistinguishable. It is set by
                    # `_discovery_wave` above, long before this scan; note that
                    # `_revalidate_banner_proximity` below may later replace it,
                    # so the scan result records the version the decision used
                    # in `base_kernel_version` rather than leaving it to be
                    # re-derived from `result.kernel_version` afterwards.
                    kernel_version=result.kernel_version,
                    vmcoreinfo_note=vmcoreinfo_note_hint(result),
                    **running_kernel_hints(result),
                )
                if kallsyms_scanner.can_run(dump, arch):
                    kallsyms_results = kallsyms_scanner.scan(dump, arch, config, clock)
                    result.scan_results.extend(kallsyms_results)
                    if kallsyms_results:
                        best = kallsyms_results[0]
                        _warn_if_not_running_kernel_table(result, best)
                        # Which path located the table: the vmcoreinfo note
                        # or the memory search (and why not the note).
                        result.metadata[KALLSYMS_TABLE_PROVENANCE_KEY] = (
                            best.metadata.get(KALLSYMS_TABLE_PROVENANCE_KEY)
                        )
                        syms = best.metadata.get("symbols", {})
                        if isinstance(syms, dict):
                            # Copied, not aliased. `syms` *is* the scan
                            # result's own metadata dict, and the alias step
                            # below is the first thing in this pipeline that
                            # would write into `symbols` before
                            # `deshift_and_report` replaces it with a fresh
                            # dict. Writing `swapper_pg_dir` back into the scan
                            # result would make `ScanResult.metadata["symbols"]`
                            # -- the record of what kallsyms actually decoded --
                            # claim a name kallsyms cannot contain, which is the
                            # same provenance inversion `KALLSYMS_PRE_MERGE_KEY`
                            # exists to prevent one level up.
                            symbols = dict(syms)
                            logger.info("Found %d kallsyms symbols", len(symbols))
                            # Check that critical Vol3 symbols are present.
                            # Uses unsatisfied_required_symbols(), not the raw
                            # tuple, because four names in VOL3_REQUIRED_SYMBOLS
                            # are mutually-exclusive alternatives (e.g.
                            # init_top_pgt vs. init_level4_pgt): the inline
                            # comprehension flagged them as "missing" on every
                            # single dump, since no kernel can ever have both.
                            # A warning that always fires trains the reader to
                            # ignore it, which is worse than not warning.
                            #
                            # The reported count is now narrower than the raw
                            # difference for four separate reasons, and a
                            # reader comparing against an older run should know
                            # which one applies: `SYMBOL_ALTERNATIVE_GROUPS`
                            # (mutually-exclusive spellings, above),
                            # `arch.inapplicable_required_symbols` (names this
                            # architecture has no such symbol for -- an
                            # excuse), `SYMBOL_RELEASE_RANGES` (names outside
                            # the release window in which they exist upstream),
                            # and `arch.required_symbol_aliases` immediately
                            # below, which is not an excuse at all -- it
                            # *supplies* the value before the question is
                            # asked.
                            from pakunoda.core.constants import (
                                unsatisfied_required_symbols,
                            )
                            # Supply the names the kernel defines as other
                            # symbols before asking what is still missing --
                            # otherwise x86_64 reports `swapper_pg_dir` on
                            # every dump, since `#define swapper_pg_dir
                            # init_top_pgt` emits no kallsyms entry and no
                            # scan can ever find it.
                            #
                            # Here specifically, and not a line later: at this
                            # point `symbols` is still the raw pre-de-shift
                            # table, and the very next block hands the whole
                            # dict to `deshift_and_report`. Alias and source
                            # therefore go through one de-shift with one
                            # shift, and cannot end up expressed in different
                            # frames -- which is exactly what would happen if
                            # the alias were written after that call.
                            aliased = _apply_symbol_aliases(symbols, arch)
                            missing = unsatisfied_required_symbols(
                                symbols, arch=arch, kernel_version=result.kernel_version
                            )
                            if missing:
                                logger.warning(
                                    "%d Vol3-required symbols missing: %s",
                                    len(missing), ", ".join(missing[:10]),
                                )
                            # De-shift KASLR: Vol3 expects un-randomized addresses.
                            # Anomalies are not reported here: step 5.9 below
                            # checks the merged table, a superset of these
                            # symbols, so reporting at both points would emit
                            # every anomaly twice.
                            if arch is not None:
                                # Step 5.4a: read the note early, but only
                                # to ask it one question. `_early_note_slide`
                                # owns the step and the whole safety argument
                                # for pulling the sweep forward; this branch
                                # and its no-BTF twin are its two callers.
                                note_slide: int | None = None
                                if base_frame_is_link(best.metadata):
                                    (
                                        vmcoreinfo_candidates, note_slide,
                                    ) = self._early_note_slide(
                                        result, dump, arch, config, clock,
                                        # Byte-identical to the filter 5.4b
                                        # applies, because it is that filter;
                                        # see `_unaliased_symbols` and property
                                        # (b) of the helper.
                                        symbols=_unaliased_symbols(
                                            symbols, aliased
                                        ),
                                        kallsyms_metadata=best.metadata,
                                    )
                                report = deshift_and_report(
                                    symbols, arch, best.metadata,
                                    link_frame_slide=note_slide,
                                )
                                apply_report(result, report)
                                symbols = report.symbols
                                symbol_classes.update(report.symbol_classes)
                                kaslr_shift = report.kaslr_shift
                    else:
                        result.warnings.append(
                            "Kallsyms not found. ISF will lack symbol addresses."
                        )
            except ScanTimeoutError:
                # Ahead of the arm below because `ScanTimeoutError` is a
                # `ScanError` and would otherwise be caught there. It is not a
                # scan failure: the scan was working when the run ran out of
                # time it had been given. Downgrading it to a warning let the
                # run continue to emit a profile with no symbols, reporting the
                # deadline as "Kallsyms scan failed" and `timed_out` as False
                # -- the exact outcome `_RunClock` exists to prevent. This is
                # the only broad handler in `_execute` that wraps a scan the
                # clock is passed to; the BTF leg above has none.
                raise
            except PakunodaError as e:
                result.warnings.append(f"Kallsyms scan failed: {e}")
                logger.warning("Kallsyms failed: %s", e)
            result.timings["kallsyms"] = time.monotonic() - t0
            # Written unconditionally, including the empty case: see
            # SYMBOL_ALIASES_KEY. Out here rather than beside the call above so
            # a run whose kallsyms scan found nothing still records the state
            # explicitly, the way `VMCOREINFO_ADOPTED_KEY` does.
            result.metadata[SYMBOL_ALIASES_KEY] = aliased

            # The per-CPU section BTF describes, resolved once for the three
            # places that consume it: the ``__ksymtab`` carve reads its `size`
            # and `variables` to name the per-CPU exports it can otherwise only
            # count, step 5.4e adopts the variables themselves as symbols, and
            # step 5.9 uses the `size` to bound the per-CPU class. Out here
            # rather than beside the first of those so that all three see one
            # value however the branches below fall -- and it is None whenever
            # the blob carries no such DATASEC, including the Mode C
            # `ResearchTypeTable`, which has none by construction.
            percpu_datasec = _percpu_datasec(btf_table)

            # Step 5.4b: consult the note the kernel wrote about itself.
            #
            # Runs unconditionally -- there used to be a cost gate here
            # ("skip when kallsyms left nothing missing"), but it was a
            # category error: this scan's product is layout facts
            # (kimage_voffset, PHYS_OFFSET, VA_BITS, ...), not only symbols,
            # and a symbol-completeness predicate cannot see facts that are
            # not symbols. See `_merge_vmcoreinfo`'s docstring for the
            # measured collapse that gating it caused. Roadmap R34.
            if arch is not None:
                clock.begin("vmcoreinfo")
                self._merge_vmcoreinfo(
                    result, dump, arch, config, symbols, aliases=aliased,
                    deadline=clock,
                    # Step 5.4a's candidates when it ran, None otherwise; see
                    # `_merge_vmcoreinfo`'s `candidates` parameter.
                    candidates=vmcoreinfo_candidates,
                )

                # Step 5.4b': adopt the note's slide when kallsyms had none.
                #
                # `kaslr_shift` is this branch's statement of which frame the
                # run is reasoning in, and until here only the kallsyms
                # de-shift could set it. Under `CONFIG_KALLSYMS=n` it therefore
                # stays zero while `_merge_vmcoreinfo` has just filled
                # `symbols` with link-frame addresses -- `select_vmcoreinfo`
                # subtracts the note's `KERNELOFFSET` from everything it
                # adopts. Every candidate carved from memory content below is a
                # runtime VA de-shifted by `kaslr_shift`, so a zero slide
                # leaves the two halves one KASLR slide apart and they collide
                # wherever they are compared: the R25 `_stext` bound reads a
                # correct `init_task` as 194 MiB further from `_stext` than it
                # is and rejects the only right answer in the dump.
                #
                # `_established_kaslr_slide` returns the kallsyms slide
                # unchanged whenever there is one and never answers with zero,
                # so this speaks only for the dump that has no other source.
                established_slide = self._established_kaslr_slide(
                    kaslr_shift, result.vmcoreinfo
                )
                if established_slide is not None:
                    kaslr_shift = established_slide

                # Step 5.4b'': say so in the run's own metadata.
                #
                # The line above settles which frame this branch reasons in,
                # and until now that conclusion lived only in a local. The
                # de-shift published its *reading* through `apply_report` and
                # the note published its `KERNELOFFSET`, but nothing turned
                # either into the run's answer, so `extract --json` reported no
                # slide for every BTF-leg dump -- including ones that measured
                # a real one (`ubuntu2204` 0x8800000, `tumbleweed` 0x2fc00000).
                #
                # Placed *after* `_merge_vmcoreinfo` rather than beside the
                # de-shift, because the second rung reads `result.vmcoreinfo`
                # and that field is assigned by the merge: hoisting this to the
                # `apply_report` call at step 5.4 would leave the note rung
                # permanently starved on this branch. It runs before 5.4c and
                # 5.4d for the same reason the no-BTF branch publishes before
                # its donor leg -- a consumer must never read the key before it
                # is written -- although neither of those two reads it today;
                # both take the `kaslr_shift` local instead.
                #
                # This also reaches the emitted ISF: the BTF branch stamps
                # `stamp_reconstructed_provenance`, which since R166 ends on
                # `_stamp_kaslr_slide` and so reads whatever this publishes.
                self._publish_kaslr_slide(result)

                # Step 5.4c (Ladder C on the BTF branch): the profile-free
                # hardware anchor. Placed after the note, not before it, so the
                # first cost gate declines on a `KERNELOFFSET` the note just
                # supplied. It sees that offset as `kaslr_shift` rather than as
                # a note: step 5.4b' above has already folded it in, and
                # `_established_kaslr_slide` answers from `kaslr_shift` before
                # it ever looks at the note.
                #
                # BTF describes types; it says nothing about where the kernel
                # was loaded. A kernel with `CONFIG_DEBUG_INFO_BTF=y` and
                # `CONFIG_KALLSYMS=n` therefore arrives here with a full type
                # table and no `_stext` at all, and until now the only carve
                # that could supply one lived on the branch this dump does not
                # take. The gates inside keep the ordinary BTF+kallsyms dump
                # from paying for the sweep.
                self._maybe_carve_hardware_anchor(
                    dump, arch, result, symbols, kaslr_shift, clock,
                    forced=config.forces("hardware"),
                )

                # Step 5.4d (Ladder B rung 3 on the BTF branch): carve
                # ``__ksymtab`` exports and gap-fill the shared table.
                #
                # `EXPORT_SYMBOL` is gated on `CONFIG_MODULES`, not on
                # `CONFIG_KALLSYMS`, so the export table is the one symbol
                # source that survives a fully stripped kernel -- and a
                # stripped kernel built with `CONFIG_DEBUG_INFO_BTF=y` lands on
                # *this* branch, which is precisely where the rung used to be
                # unreachable. The 6.14 ground-truth ISF carries 14,073
                # ``__ksymtab_*`` entries, among them `init_task`,
                # `init_pid_ns`, `init_net`, `net_namespace_list`,
                # `iomem_resource` and `init_user_ns`.
                #
                # Same method as the no-BTF branch calls, not a second copy,
                # but gated harder, because this branch is the one with a time
                # budget. `unsatisfied_required_symbols` alone closes only on a
                # *fully* satisfied kallsyms table; intersecting it with
                # `KSYMTAB_SUPPLIABLE` also closes it when everything still
                # missing is a name no kernel exports. That is not a corner
                # case -- on `debian-12_6.1.0-28-arm64` the leftovers were
                # `_text`, `clear_idx` and `log_buf`, and the carve burned
                # 81.7 s (34.95 s -> 121.80 s) to reject and adopt nothing.
                # `require_suppliable` is passed only here; the no-BTF branch
                # keeps the looser gate on purpose, having no budget to protect
                # and nothing else left when CONFIG_KALLSYMS=n.
                #
                # Ordered after the anchor for the same reason the no-BTF
                # branch orders them that way: the anchor's second gate is
                # "required symbols still unsatisfied", so a carve that ran
                # first and gap-filled the table could close that gate and deny
                # `synthesize_init_task_va` the `text_base` its R25 bound needs.
                # `kaslr_shift` de-shifts carved runtime VAs into the link frame
                # the shared table is kept in.
                clock.begin("ksymtab")
                self._merge_ksymtab(
                    result, dump, arch, config, symbols, kaslr_shift,
                    classes=symbol_classes,
                    percpu=percpu_datasec,
                    require_suppliable=True,
                )
                # No `_attempt_modules_symbol` here, unlike the no-BTF branch:
                # `modules` belongs to `synthesize_data_symbols`' BTF route, and
                # the no-BTF sweep would cost a whole dump only to refuse.

            # Step 5.4e: adopt the per-CPU variables BTF names outright.
            #
            # Ordered after the ksymtab rung on purpose. That rung's cost gate
            # reads `unsatisfied_required_symbols`, and this tier supplies
            # `runqueues`, which is one of them: adopting first would close the
            # gate on some dumps and silence a carve that has nothing to do
            # with per-CPU data. It also lets the carve's own per-CPU decode --
            # which is corroborated entry by entry against these same
            # variables -- have first refusal on the names both can supply.
            # Costs nothing (the DATASEC was parsed with the rest of the blob)
            # and is a no-op on every dump whose kallsyms already names these,
            # `_adopt_gap_symbols` being fill-gaps-only.
            #
            # Then the one per-CPU frame step, right after the last per-CPU
            # tier this leg runs: on an architecture whose profile carries
            # link VAs, every offset this tier and step 5.4d left classed
            # `PERCPU_OFFSET` is rebased onto one established
            # `__per_cpu_start`, or all are dropped under one warning. Run
            # whether or not the BTF carries the section, so the carve's
            # per-CPU exports are settled even without one. A step of its own
            # rather than the tier's tail, so neither leg's settle hides
            # inside a tier.
            #
            # Outside the `arch is not None` block above because neither reads
            # memory nor needs a slide, but both need the architecture to
            # ask whether `__per_cpu_start` is a kernel VA, so they are
            # guarded on their own.
            if arch is not None:
                _merge_percpu_datasec(
                    result, arch, symbols, symbol_classes, percpu_datasec,
                    verify=config.verify_data_symbol_recovery,
                )
                _resolve_percpu_frame(
                    result, arch, symbols, symbol_classes, percpu_datasec,
                    verify=config.verify_data_symbol_recovery,
                )

            # Step 5.4f: place whole-image DATASEC globals (pahole
            # `global_var`), anchored on the names gathered above. After the
            # per-CPU tier so its offsets are classed and kept out of the
            # anchors; a dict check and nothing more on every current kernel.
            _merge_datasec_globals(result, symbols, symbol_classes, btf_table)

            # Step 5.5 (A10): Revalidate banner against BTF/kallsyms anchors.
            # On ARM64 or when stale banners are in page cache, the
            # highest-confidence banner may be >128 MB from .rodata
            # anchors. If a closer candidate exists, switch to it.
            clock.begin("banner_revalidate")
            self._revalidate_banner_proximity(
                result, btf_results, kallsyms_results,
                symbols=symbols, arch=arch, kaslr_shift=kaslr_shift,
            )

            # Step 5.6: Run research algorithms if enabled
            if config.research_enabled and arch is not None:
                research_context = ResearchContext(
                    dump=dump,
                    arch=arch,
                    config=config,
                    btf_table=btf_table,
                    symbols=symbols,
                    scan_results=list(result.scan_results),
                    banner_bytes=result.banner_bytes,
                    kernel_version=result.kernel_version,
                )

                # Pre-populate results from Mode A algorithms that already ran
                for r in result.research_results:
                    if r.algorithm_name not in research_context.prior_research:
                        research_context.prior_research[r.algorithm_name] = []
                    research_context.prior_research[r.algorithm_name].append(r)

                clock.begin("research")
                t0 = time.monotonic()
                from pakunoda.research.runner import run_research
                research_results = run_research(research_context)
                result.research_results.extend(research_results)
                result.timings["research"] = time.monotonic() - t0

                # Merge any research-discovered symbols into symbols dict.
                # Through `_adopt_gap_symbols` like every other tier below
                # kallsyms: the gap-fill-only invariant is the one thing every
                # tier must agree on, and a hand-rolled `not in` restates it
                # where it cannot be enforced. The per-symbol line stays --
                # the tier's own log names at most ten symbols and no
                # addresses, and these are the addresses a recovery is debugged
                # from.
                for r in research_results:
                    for name in _adopt_gap_symbols(
                        symbols, r.discovered_symbols or {}, RESEARCH_PROVENANCE
                    ):
                        symbol_classes[name] = _research_symbol_class(name)
                        logger.info(
                            "Research discovered symbol: %s = %#x",
                            name, symbols[name],
                        )

            # Synthesize init_task VA if absent from kallsyms.
            # CONFIG_KALLSYMS_ALL=n kernels lack data symbols like init_task.
            # Vol3 requires init_task to walk the process list.
            init_task_result: InitTaskResult | None = None
            init_task_known = "init_task" in symbols
            # Whether anything downstream actually wants a recovery, asked
            # before the anchor is computed rather than after. The anchor is
            # not wanted for its own sake: it exists to position the
            # pointer-following synthesis below, so the question that decides
            # whether to pay for it is that synthesis's demand.
            #
            # Snapshotted here, above the block that may write `init_task` into
            # `symbols`, so it describes the table the earlier tiers left
            # behind. See `_symbols_absent_entirely` for the measurement that
            # chose this predicate over `_symbols_needing_recovery`, and for
            # why the naive choice would fire on every x86_64 dump.
            # Release-scoped too, so a name the running kernel never asks for
            # (the `*_seq_afinfo` four on >= 4.18) cannot hold the gate open.
            running_release = result.kernel_version or None
            # The BTF witnesses excuse a name only where the table is real BTF;
            # a structural (research) table answers no `get_by_name`.
            witness_btf = btf_table if isinstance(btf_table, BTFTypeTable) else None
            absent_data_symbols = _symbols_absent_entirely(
                symbols, arch=arch, kernel_version=running_release, btf_table=witness_btf,
            )
            # Whether the run holds a symbol table at all, distinct from
            # whether it holds these nine. `synthesize_data_symbols` refuses
            # the table fingerprints outright without one -- they need
            # kallsyms' `_etext` bound and the `sock_*` addresses each
            # signature member must contain -- and says so through
            # `FINGERPRINTS_NO_SYMBOLS_WARNING`. That refusal could never reach
            # an operator while the call site passed `symbols` unconditionally:
            # a `CONFIG_KALLSYMS=n` kernel with BTF arrives here with an empty
            # dict, and an empty dict is not None, so the fingerprints ran
            # against nothing and reported a miss instead of an abstention.
            # Read before the synthesis below writes `init_task`, because after
            # that write the dict is non-empty on exactly the dumps this is
            # meant to catch.
            symbol_table_present = bool(symbols)
            # Normally a fallback, computed only when kallsyms has no
            # init_task. It is computed anyway when some other synthesizable
            # symbol is missing, because it is the anchor every recovery below
            # is positioned by and gating it on `init_task` alone silently
            # denied a recovery to any dump whose kallsyms happened to carry
            # that one name. Under verification it is computed regardless,
            # because the whole point of verifying is to run the recoveries on
            # the dumps where kallsyms already knows the answer they should
            # produce.
            if arch is not None and (
                not init_task_known
                or absent_data_symbols
                or _forces_synthesis(config)
            ):
                clock.begin("init_task_synthesis")
                t0 = time.monotonic()
                init_task_result = synthesize_init_task_va(
                    dump, arch, kaslr_shift, symbols,
                    btf_table=btf_table,
                    # The R25 bound needs *some* statement of where text
                    # starts. When kallsyms supplied `_stext` this is ignored;
                    # when it did not, it is the only thing standing between
                    # the guard and `arch.is_kernel_va()`.
                    text_base=_hardware_anchor_text_base(result, kaslr_shift),
                )
                if init_task_result is not None:
                    # The anchor's own answer, recorded before kallsyms wins.
                    # Every memory-content recovery below is positioned by this
                    # VA and this delta, so an anchor that is wrong makes all of
                    # them read the wrong bytes -- and until R25 that failure
                    # was invisible, because on a dump whose kallsyms carries
                    # init_task the synthesized value is computed, used, and
                    # then discarded without ever being compared. It is the
                    # R24(c) blind spot one level further up.
                    result.metadata[INIT_TASK_ANCHOR_KEY] = {
                        "va": init_task_result.va,
                        "phys": init_task_result.phys,
                        "va_to_pa_delta": init_task_result.va_to_pa_delta,
                    }
                _record_forced_anchor(result, init_task_result, symbols)
                if init_task_known:
                    pass  # kallsyms wins; the anchor is for the recoveries only
                elif init_task_result is not None:
                    symbols["init_task"] = init_task_result.va
                    logger.info(
                        "Synthesized init_task VA: %#x "
                        "(CONFIG_KALLSYMS_ALL=n workaround)",
                        init_task_result.va,
                    )
                else:
                    result.warnings.append(
                        "init_task absent from kallsyms and VA synthesis "
                        "failed. Vol3 will lack process listing."
                    )
                result.timings["init_task_synthesis"] = time.monotonic() - t0

            # Synthesize data symbols via pointer-following from init_task.
            # When CONFIG_KALLSYMS_ALL=n, data symbols like init_files are
            # absent from kallsyms. Vol3 ARM64 automagic
            # requires init_files (ASLR shift) and swapper_pg_dir (DTB).
            #
            # `swapper_pg_dir` is a special case and the older wording here got
            # it wrong: on x86_64 it is absent from kallsyms *always*, not only
            # under CONFIG_KALLSYMS_ALL=n, because `#define swapper_pg_dir
            # init_top_pgt` is a preprocessor alias and emits no entry at any
            # config. The alias above supplies its value; the `needed`
            # exclusion below is what keeps this recovery deriving it anyway.
            # We follow pointers: init_task.files -> init_files,
            # init_task.active_mm -> init_mm -> pgd -> swapper_pg_dir,
            # init_task.nsproxy -> nsproxy.net_ns -> init_net.
            # Also scans .data near init_task for the modules list_head.
            if init_task_result is not None and btf_table is not None:
                # Asked of the module that produces them, rather than restated
                # here. The literal that used to sit at this line named five
                # symbols and was never updated when the synthesis learned
                # three more, so those three were skipped on every dump whose
                # kallsyms already carried the older five.
                # Aliased names stay in `needed` -- see
                # `_symbols_needing_recovery` for why. It also keeps
                # `KALLSYMS_PRE_MERGE_KEY` ("what kallsyms already had")
                # honest: recording an alias there would invert the provenance
                # that stamp exists to make legible.
                # Two scopes, deliberately. `needed` is release-scoped: it
                # opens the synthesis and filters operator warnings, and a
                # name the running release never asks for (`*_seq_afinfo` on
                # >= 4.18) must do neither. The pre-merge provenance stamp
                # below stays release-blind: it records what kallsyms *had*,
                # and dropping a name kallsyms did carry would later read as
                # "no oracle" -- the provenance inversion that stamp prevents.
                needed_any_release = _symbols_needing_recovery(
                    symbols, aliased, arch=arch, btf_table=witness_btf,
                )
                needed = _symbols_needing_recovery(
                    symbols, aliased, arch=arch, kernel_version=running_release,
                    btf_table=witness_btf,
                )
                applicable_here = _synthesizable_here(arch, btf_table=witness_btf)
                if needed or _forces_synthesis(config):
                    assert arch is not None  # guaranteed by init_task gate
                    clock.begin("data_symbol_synthesis")
                    t0 = time.monotonic()
                    # Snapshotted here, beside `needed` and above everything
                    # that can write to `symbols`, so "before the merge" is a
                    # property of where this line sits rather than a claim a
                    # later reader has to re-verify. `needed` is its complement;
                    # the addresses are kept rather than the names because they
                    # are what a comparison needs, and reconstructing them from
                    # the emitted profile requires trusting the merge rule that
                    # is itself under test.
                    #
                    # Aliased names cannot leak in here: `S - needed` is
                    # `S & (K - A)`, which excludes them by construction. That
                    # is the required behaviour, since an alias is precisely
                    # what kallsyms did *not* have.
                    #
                    # `_synthesizable_here` rather than the whole set, because
                    # `needed` is now drawn from it too: subtracting a smaller
                    # `needed` from the full set would put an
                    # architecture-inapplicable name in this comprehension and
                    # index `symbols` with a key that cannot be there.
                    #
                    # One expression on both paths, and the set difference is
                    # load-bearing: do NOT reach for `_kallsyms_only` here.
                    # `needed` is `S_arch - (symbols.keys() - aliased.keys())`,
                    # so `S_arch - needed` is a subset of `symbols.keys()` by
                    # construction and the unguarded `symbols[name]` is a live
                    # tripwire -- let `_symbols_needing_recovery` or either
                    # `_synthesizable_here(arch)` call drift apart and it
                    # raises on the spot. `_kallsyms_only` carries an
                    # `if name in symbols` guard that would swallow exactly
                    # that, and the swallowed failure is worse than the crash:
                    # a name silently dropped reads downstream as `no_oracle`,
                    # i.e. "kallsyms did not have it", which is the very
                    # provenance inversion this stamp exists to prevent.
                    # Subtracting `supplied` as a *set* keeps the lookup total
                    # for every name that remains.
                    #
                    # Which tiers can contaminate this, measured rather than
                    # assumed. Ahead of the stamp on the BTF branch run
                    # vmcoreinfo (step 5.4b), the `__ksymtab` carve (5.4d) and
                    # the BTF `.data..percpu` adoption (5.4e). System.map is
                    # not among them -- step 5.8c runs *after* this line -- but
                    # it once did, and the flip is on record beside that call:
                    # `module_kset` on `debian-12_6.1.0-28-arm64` went from
                    # `recovered_new` to `reproduced` and corpus-wide
                    # `recovered_new` fell to zero, with every address still
                    # correct and no test failing. That one was repaired by
                    # reordering, which does not generalise here: this
                    # synthesis consumes ksymtab's and vmcoreinfo's symbols, so
                    # neither can be moved below it. The DATASEC tier is not a
                    # source either -- no `SYNTHESIZABLE_SYMBOLS` name is
                    # per-CPU.
                    #
                    # So the reachable set today is `swapper_pg_dir` from
                    # vmcoreinfo on aarch64 only -- on x86_64
                    # `_apply_symbol_aliases` has already materialised it from
                    # `init_top_pgt` before vmcoreinfo runs, and aliased names
                    # deliberately stay in `needed` -- plus any
                    # `EXPORT_SYMBOL`'d synthesizable name the carve decodes:
                    # `KSYMTAB_SUPPLIABLE` is only a cost gate, not an adoption
                    # filter, so `_adopt_gap_symbols` takes the whole decoded
                    # export table. Measured over the 26-image corpus, the
                    # stamp is written on the default path for exactly one
                    # image, `debian-12_6.1.0-28-arm64`, and there it was not
                    # contaminated: its single oracle entry is
                    # `swapper_pg_dir`, kallsyms' own.
                    supplied = _tier_supplied_names(result)
                    # The optional completion targets (`*_seq_ops`) join the
                    # oracle whenever kallsyms itself carries them, so the
                    # matrix can score their recovery like any other row.
                    oracle_names = (
                        applicable_here - needed_any_release
                    ) | (OPTIONAL_SYNTHESIZABLE_SYMBOLS & symbols.keys())
                    kallsyms_pre_merge = {
                        name: symbols[name] for name in oracle_names - supplied
                    }
                    # The sink carries a symbol the synthesis deliberately
                    # withheld, which the returned dict cannot express -- an
                    # absent key reads the same as a symbol never looked for.
                    # Asked for only when `modules` is genuinely missing,
                    # because the scan runs whether or not it is needed and a
                    # kernel whose kallsyms already supplied `modules` must not
                    # be told the symbol it has was refused.
                    synthesis_warnings: list[str] = []
                    # Every refusal, unfiltered by `needed`. The sink above is
                    # the production channel and stays quiet about symbols the
                    # caller already has; this one is the diagnostic record, and
                    # it has to cover precisely those symbols or a verification
                    # run cannot say why a recovery abstained.
                    symbol_refusals: dict[str, str] = {}
                    # Published *before* the call, and both by reference, so a
                    # synthesis that raises still leaves behind what it managed
                    # to record and -- more importantly -- still reports as
                    # having been attempted. Written afterwards, an exception
                    # skipped both keys, `recovery_ran` went false, and the
                    # corpus gate filed the dump under "never looked" next to
                    # the donors that genuinely never enter this block. That is
                    # the one bucket a crash must not land in: it turns six
                    # unexplained absences into a green light. R26.
                    result.metadata[SYMBOL_REFUSALS_KEY] = symbol_refusals
                    result.metadata[KALLSYMS_PRE_MERGE_KEY] = kallsyms_pre_merge
                    # The complement of the line above, written beside it so
                    # the exclusion is measurable instead of asserted. See
                    # `PRE_MERGE_TIER_SUPPLIED_KEY`.
                    result.metadata[PRE_MERGE_TIER_SUPPLIED_KEY] = sorted(
                        (applicable_here - needed_any_release) & supplied
                    )
                    # The recoveries' view of the table. Production passes it
                    # whole; a verification run withholds every target so the
                    # oracle cannot vote on its own score -- see
                    # `_blind_to_completion_targets`.
                    synthesis_symbols: Mapping[str, int] | None = (
                        symbols if symbol_table_present else None
                    )
                    if (
                        synthesis_symbols is not None
                        and config.verify_data_symbol_recovery
                    ):
                        synthesis_symbols, hidden = _blind_to_completion_targets(
                            symbols, arch
                        )
                        result.metadata[COMPLETION_BLINDED_NAMES_KEY] = sorted(hidden)
                    seek_hardware_tables = _seeks_hardware_tables(result, arch, symbols, config)
                    data_syms = synthesize_data_symbols(
                        dump, arch, init_task_result, kaslr_shift, btf_table,
                        warning_sink=synthesis_warnings,
                        refusal_sink=symbol_refusals,
                        # Which refusals are worth reporting depends on what the
                        # caller was missing, and only the caller knows that.
                        # Passing the set beats gating the sink itself, which
                        # silenced every refusal to suppress one of them.
                        needed=needed,
                        # The kernel's own `kimage_voffset` and `PHYS_OFFSET`
                        # beat the ones inferred from init_task and from the
                        # dump's physical extents, and its module/vmalloc
                        # bounds are what let the translator recognise an
                        # address it must decline rather than mistranslate.
                        vmcoreinfo=result.vmcoreinfo,
                        # De-shifted, because that is the frame everything
                        # downstream of `apply_report` holds. The table
                        # fingerprints need `_etext` for their bound and the
                        # `sock_*` text symbols for their expected contents;
                        # the pointer chains ignore this entirely.
                        #
                        # None, not the dict, when no tier supplied a symbol
                        # table. `synthesize_data_symbols` distinguishes the
                        # two: None means "not attempted, and here is why"
                        # (`FINGERPRINTS_NO_SYMBOLS_WARNING`), while a dict
                        # means "attempted". Passing the dict unconditionally
                        # made the refusal unreachable, so a
                        # `CONFIG_KALLSYMS=n` kernel -- the one regime where
                        # the fingerprints genuinely cannot be run -- was told
                        # its fingerprints had missed. `symbol_table_present`
                        # rather than `bool(symbols)` because by this point the
                        # init_task synthesis above may have written the one
                        # key that makes an empty table look populated.
                        symbols=synthesis_symbols,
                        # The width the de-shift's winning link base implied,
                        # published by `apply_report` above. Read back out of
                        # metadata rather than from the report itself, which is
                        # bound inside the kallsyms block and does not exist on
                        # every path through it. Used only where vmcoreinfo
                        # published no width -- which on an Android GKI kernel
                        # is every dump, since it writes no note at all.
                        inferred_va_bits=inferred_va_bits(result.metadata),
                        kernel_version=result.kernel_version or None,
                        # The CPU-mandated table carve, whose own address is
                        # `idt_table`. Passed straight through rather than
                        # reduced to a text base as
                        # `_hardware_anchor_text_base` does for the R25 bound:
                        # that helper answers "where does text start", and this
                        # recovery asks "where is the table itself", which is a
                        # different field of the same result and is exact where
                        # the text base is rounded. None on every run where
                        # `_maybe_carve_hardware_anchor` declined the sweep,
                        # which the synthesis reports as an abstention rather
                        # than a miss.
                        hardware_anchor=result.hardware_anchor,
                        # The table-only sweep, deferred: the synthesis tries
                        # the `idt_descr` pointer route first and calls this
                        # only when that route is silent. None where nothing
                        # asks for the table -- see `_on_demand_table_carver`.
                        carve_hardware_anchor=self._on_demand_table_carver(
                            dump, arch, result, seek_tables=seek_hardware_tables,
                        ),
                        seek_hardware_tables=seek_hardware_tables,
                        metadata_sink=result.metadata,
                        force_proc_net=config.forces("proc-net"),
                        force_timekeeping=config.forces("synthesis"),
                        # Runtime frame, both: `facts.symbols` is the carve's
                        # pre-de-shift reading (`_merge_ksymtab` de-shifts a
                        # copy for adoption), and the table VA is its physical
                        # start plus the same image delta. They only gate the
                        # page-table text extent; None without a named carve.
                        ksymtab_values=(
                            None if result.ksymtab is None
                            else tuple(result.ksymtab.symbols.values())
                        ),
                        ksymtab_table_va=(
                            None if result.ksymtab is None
                            else result.ksymtab.runtime_table_va
                        ),
                    )
                    _record_forced_synthesis(result, data_syms, symbol_refusals, symbols)
                    result.warnings.extend(synthesis_warnings)
                    result.metadata[SYNTHESIZED_SYMBOLS_KEY] = dict(data_syms)
                    # The two halves are based independently: kallsyms symbols
                    # come from `relative_base`, these from a runtime VA less the
                    # KASLR shift. Where they overlap they must agree, or the
                    # profile carries two bases and Volatility reads garbage
                    # through one of them. kallsyms wins the merge below, so a
                    # disagreement is otherwise resolved silently.
                    #
                    # KNOWN GAP, now closable on demand rather than never. By
                    # default this still cannot fire on the case that needs it
                    # most: it sits behind `if needed:` and behind the anchor
                    # gate above, which asks for demand
                    # (`_symbols_absent_entirely`), so when kallsyms already
                    # supplied every synthesizable symbol -- at a wrong base,
                    # which is precisely the defect being hunted -- nothing is
                    # absent, no recovery runs, and there is nothing to compare
                    # against. Widening the gate from `init_task` alone to
                    # demand narrowed that blind spot without closing it: a
                    # dump missing *some* of the nine now reaches the
                    # comparison for all nine, but a dump missing none still
                    # does not.
                    #
                    # `config.verify_data_symbol_recovery` closes it: it runs
                    # both the recoveries and the init_task anchor they depend
                    # on regardless, which is the Fix (b) reordering tracked in
                    # SESSION_HANDOFF_2026-07-28.md, scoped to an opt-in flag
                    # rather than made unconditional -- the scans cost time a run
                    # that needs nothing from them should not pay. It stays off
                    # in production and on for corpus validation, and the first
                    # thing it found was a `modules` disagreement on x86-64 that
                    # a year of production runs could not have surfaced.
                    for anomaly in find_base_disagreements(symbols, data_syms):
                        result.warnings.append(f"Symbol base disagreement: {anomaly}")
                        logger.warning("Symbol base disagreement: %s", anomaly)
                    # Same tier discipline as every other gap-filling merge;
                    # see the research tier above for why the per-symbol line
                    # survives the move.
                    for name in _adopt_gap_symbols(
                        symbols, data_syms, POINTER_FOLLOWING_PROVENANCE
                    ):
                        logger.info(
                            "Synthesized %s via pointer-following: %#x",
                            name, symbols[name],
                        )
                    result.timings["data_symbol_synthesis"] = (
                        time.monotonic() - t0
                    )
            else:
                # No synthesis to name the forced carve's table; see
                # `_record_forced_hardware_carve`.
                _record_forced_hardware_carve(result, symbols)

            # Synthesize linux_banner VA if kallsyms missed it.
            # Vol3 ARM64 automagic uses linux_banner.address to compute
            # VA_BITS: va_bits = (addr ^ (2^64 - 1)).bit_length() + 1.
            # With address=0 this gives VA_BITS=65 → translation fails.
            # We compute the real VA from the banner's physical scan
            # address + the kernel-image VA-to-PA delta from init_task.
            #
            # Complication: the dump may contain multiple copies of the
            # banner string (dmesg log buffer, /proc/version, loaded
            # modules).  Only the copy in the kernel image's .rodata
            # section has the correct VA.  We identify it by checking
            # that phys + delta lands in the kernel-image VA range
            # (≥ 0xffff_8000… on ARM64 VA_BITS=48).
            if result.banner_bytes and "linux_banner" not in symbols:
                banner_va = compute_banner_va(
                    result.scan_results, result.banner_bytes,
                    init_task_result, arch, kaslr_shift,
                    # The width is not optional here. The floor test this
                    # function used to apply became a full window test, which
                    # fails closed where the old one failed open: without a
                    # width a 39-bit ARM64 kernel is measured against the
                    # 48-bit window, every banner copy lands outside it, and
                    # the function returns address 0 -- the exact value the
                    # block above exists to avoid. The release is the
                    # generation half of the same key, and picks between the
                    # 128 MiB and 2 GiB module regions that move the window.
                    va_bits=inferred_va_bits(result.metadata),
                    kernel_version=result.kernel_version or None,
                )
                # Only a real VA is stored. `compute_banner_va` returns 0 when
                # it finds no kernel-image copy, and a stored 0 is worse than
                # no entry at all: `adopt_gap_symbols` keys on name presence,
                # so the zero shadows the /boot/System.map tier below -- which
                # does carry `linux_banner` -- and the layout-anomaly gate
                # (`_check_and_omit_layout_anomalies`) then deletes the zero
                # anyway, leaving the profile with neither. Measured: with
                # `{"linux_banner": 0}` in hand, `adopt_gap_symbols` adopts
                # nothing and `unsatisfied_required_symbols` reports the name
                # as satisfied.
                if banner_va:
                    symbols["linux_banner"] = banner_va
                else:
                    logger.debug(
                        "Not storing linux_banner: no kernel-image copy of the "
                        "banner was located, and a zero would shadow the "
                        "later gap-filling tiers"
                    )

            # Step 5.8b: publish the kallsyms tables the scan located. Placed
            # after the banner synthesis above and not before it, because the
            # kernel-image delta these addresses are computed with is measured
            # against `linux_banner` -- so a dump whose kallsyms omitted the
            # banner gains the anchors from the VA just synthesized for it.
            # Gap-filling only: a kernel whose kallsyms does name these keeps
            # its own answer, and the two are cross-checked where both exist.
            #
            # Not a recovery, despite sitting among them: the decode had to
            # find every one of these tables to expand a single symbol name, so
            # this publishes a measurement rather than making a new one, and it
            # costs no further scan. It exists because `scripts/kallsyms.c`
            # omits the whole `kallsyms_*` family from the table it generates on
            # older kernels, which leaves `linux.kallsyms.Kallsyms` unusable on
            # every profile built from one. A scan that found no table has
            # nothing to publish and no metadata to read, hence the guard: a
            # refusal that was never attempted is not worth reporting.
            if kallsyms_results:
                merge_kallsyms_anchors(
                    dump, arch, kallsyms_results[0].metadata, symbols,
                    settled_banner_phys(result), result,
                )

            # Step 5.8c: consult a stale /boot/System.map left in the page
            # cache. This is the lowest-priority symbol-filling tier and it
            # runs last of all -- after kallsyms, vmcoreinfo, the
            # pointer-following recoveries and the banner synthesis -- so it
            # only ever adopts names nothing else could supply. That ordering
            # is not cosmetic, and it is not where this call first sat.
            #
            # Merging it earlier, beside `_merge_vmcoreinfo`, was measurably
            # wrong twice over. It pre-empted the pointer-following recoveries
            # instead of backing them up, so on a `CONFIG_KALLSYMS_ALL=n`
            # kernel the structural `module_kset` recovery would not run at
            # all; and because `kallsyms_symbols_pre_merge` is stamped further
            # up, every symbol this tier supplied was then recorded as having
            # come from kallsyms -- inverting the provenance this tier exists
            # to make legible. The corpus gate caught both at once:
            # `module_kset` on `debian-12-arm64`, the one dump in twenty that
            # gains a working plugin from a structural recovery, flipped from
            # `recovered_new` to `reproduced`, and corpus-wide `recovered_new`
            # fell to zero -- with every address still correct, every failure
            # axis still empty and no test failing. Nothing but the gate saw it.
            #
            # The cost gate still reads *symbols* as everything above left it,
            # so a dump with no remaining gap skips the full-dump scan.
            if arch is not None:
                clock.begin("system_map")
                self._merge_page_cache_system_map(
                    result, dump, arch, config, symbols
                )
                # Step 5.8d: the per-page-verified residue tier, last of all so
                # it only fills what every verified recovery above left open.
                clock.begin("system_map_residue")
                self._merge_system_map_residue(
                    result, dump, arch, config, symbols,
                    kallsyms_results, kaslr_shift,
                )

            # Not redundant with the call inside the kallsyms branch above,
            # which is the only place aliasing used to happen. That branch is
            # skipped entirely when the kallsyms scan finds nothing or returns
            # a non-dict -- and on exactly that path the two tiers since then
            # can still supply `init_top_pgt` (x86_64 kernels emit
            # `VMCOREINFO_SYMBOL(init_top_pgt)`, and a /boot/System.map carries
            # it as a real `nm` entry) while NEITHER can ever supply
            # `swapper_pg_dir`, for the same reason kallsyms cannot: a
            # `#define` emits no symbol. Without this second pass the page
            # table walker is starved on precisely the dumps that need it most.
            #
            # On the normal path this is a no-op: `_apply_symbol_aliases` fills
            # gaps only, so every target is already present and nothing is
            # reported. Merged in place rather than reassigned because
            # `result.metadata[SYMBOL_ALIASES_KEY]` above holds a *reference*
            # to this same dict -- verified: it is stored, never copied -- so
            # `.update()` keeps the published record correct and a rebinding
            # would silently leave it stale.
            aliased.update(_apply_symbol_aliases(symbols, arch))

            # Step 5.8b: the /proc/net objects Volatility's check_afinfo reads
            # on >= 4.18, when the merged table still lacks one -- typically a
            # CONFIG_KALLSYMS_ALL=y kernel with ipv6 or af_packet as a module,
            # where the synthesis never runs. Below the alias pass so x86_64's
            # `swapper_pg_dir` (an alias of `init_top_pgt`) can anchor the walk.
            assert arch is not None
            self._merge_proc_net_objects(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task_result,
                forced=config.forces("proc-net"),
            )
            # Step 5.8b': the core timekeeper (`linux.boottime`'s anchor) when
            # the merged table names neither `tk_core` nor `timekeeper_data`
            # and the synthesis, whose own step decides the group, never ran.
            self._merge_timekeeping_objects(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task_result,
            )
            # Step 5.8b'': R242's optional static objects (prog_idr, the tty and
            # keyboard heads, the ftrace pair, the sched classes) the merged
            # table lacks while the synthesis, whose own step decides them,
            # never ran. A set check first, so a complete table costs nothing.
            self._merge_static_objects(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task_result,
            )
            # Step 5.8b''': R243's `_text`, which KALLSYMS_ALL=n drops while
            # keeping `_stext`; last, so `_stext` and `_end` are final.
            self._merge_text_symbol(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task_result,
            )
            # Step 5.8b'''': `_etext`, which KALLSYMS=n drops; read off
            # core_kernel_text's bound compares, after `_stext` is final.
            self._merge_etext_symbol(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task_result,
            )

            # Step 5.9: Check the assembled table against the layout each
            # symbol's own class implies, and drop what it convicts.
            #
            # The DATASEC's own `size` bounds the per-CPU class where
            # `__per_cpu_start`/`__per_cpu_end` are absent, which is the regime
            # whose per-CPU symbols came from BTF in the first place. Measured
            # agreement on the target build: 184,104, which is `__per_cpu_end`
            # (`0x2cf28`) exactly.
            assert arch is not None
            clock.begin("layout_anomalies")
            symbols = self._check_and_omit_layout_anomalies(
                result, dump, arch, symbols, classes=symbol_classes,
                percpu_span=None if percpu_datasec is None else percpu_datasec.size,
                kaslr_shift=kaslr_shift,
            )

            # Step 6: Generate ISF (arch guaranteed non-None by _discovery_wave)
            clock.begin("isf_generate")
            t0 = time.monotonic()
            assert btf_table is not None
            generator = ISFGenerator(
                btf_table=btf_table,
                arch=arch,
                symbols=symbols if symbols else None,
                banner_bytes=result.banner_bytes,
                kernel_release=result.kernel_version,
            )
            type_store = generator.generate()
            clock.seal()
            # Publish the emitter's synthetic aliases the same way every other
            # run-level conclusion is published: into `result.metadata`, which
            # is both what `extract --json` dumps and what
            # `stamp_reconstructed_provenance` reads a few lines below.
            if generator.symbol_aliases:
                result.metadata[SYNTHETIC_SYMBOL_ALIASES_KEY] = [
                    alias.to_metadata() for alias in generator.symbol_aliases
                ]
            _publish_vol3_compat_tombstones(result, generator)
            result.type_store = type_store
            result.timings["isf_generate"] = time.monotonic() - t0

            # Step 7: Validate
            clock.begin("isf_validate")
            isf_dict = type_store.to_isf_dict()
            _seal_emitted_isf(dump, arch, result, isf_dict, stamp_reconstructed_provenance)
            self._recover_contract_config(result, dump, isf_dict, config)
            self._record_validation(result, isf_dict)

            result.isf_json = isf_dict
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
                logger.info("contract config unavailable: %s", exc)
                return
            finally:
                result.timings["contract_config"] = time.monotonic() - t0
        recovered = _agreed_contract_config(hits, result.kernel_version)
        if recovered:
            result.kernel_config = recovered
            logger.info("Recovered build options from the kernel's own config: %s", recovered)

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
        """
        t0 = time.monotonic()
        if validation is None:
            validation = validate_isf(isf, check_schema=check_schema)
        result.timings["isf_validate"] = time.monotonic() - t0
        for warning in validation.warnings:
            result.warnings.append(f"Validation: {warning}")
        for error in validation.errors:
            result.errors.append(f"Validation: {error}")
        result.loadability = (
            loadability
            if loadability is not None
            else assess_vol3_loadability(
                isf, validation, result.measured_arch
            )
        )
        # After the loadability judgement, and never feeding it. The source
        # order is the point: this check reports, and a reader has to be able
        # to see at the call site that a contradiction cannot withdraw a
        # profile. See `core.vmcoreinfo_layout` for why that restraint is
        # deliberate rather than timid.
        Pipeline._report_vmcoreinfo_layout(result, isf)

    @staticmethod
    def _report_vmcoreinfo_layout(
        result: PipelineResult, isf: dict[str, Any]
    ) -> None:
        """Cross-check the emitted types against the accepted note's layout lines.

        Sited in `_record_validation` because that is the one funnel every
        emitting leg passes through, and because it is the only place already
        holding both operands -- so this costs no signature change anywhere.
        """
        facts = result.vmcoreinfo
        if facts is None:
            return
        # A profile whose types were synthesized *from* the note agrees with
        # the note by construction, and a metric reporting perfect agreement
        # because it compared a document to its own source is worse than no
        # metric. Inert today -- that leg obtains its facts locally and never
        # assigns `result.vmcoreinfo` -- which is exactly why the guard has to
        # be written down before someone makes it reachable.
        if VMCOREINFO_TYPES_PROVENANCE_KEY in result.metadata:
            return
        user_types = isf.get("user_types")
        if not isinstance(user_types, dict):
            return
        agreement = check_vmcoreinfo_layout(facts, user_types)
        block = agreement.as_metadata()
        result.metadata[VMCOREINFO_LAYOUT_KEY] = block
        if not agreement.is_violated:
            return
        # The block's list is already rendered and already capped, so the
        # warnings are the same strings by construction rather than by two
        # call sites agreeing to slice at the same number.
        reported = block["contradictions"]
        for contradiction in reported:
            result.warnings.append(f"Vmcoreinfo layout: {contradiction}")
        hidden = agreement.contradicted - len(reported)
        if hidden > 0:
            result.warnings.append(
                f"Vmcoreinfo layout: {hidden} further contradictions not "
                f"listed; see metadata.{VMCOREINFO_LAYOUT_KEY}"
            )
        if agreement.systemic:
            result.warnings.append(
                f"Vmcoreinfo layout: {agreement.contradicted} of "
                f"{agreement.checked} layout facts the running kernel "
                f"published are contradicted by the emitted types -- the type "
                f"source may describe a different kernel"
            )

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
        """
        # User-specified architecture
        arch: ArchDefinition | None = _resolve_explicit_arch(config)

        # Always run banner scan (needed for kernel_version and banner_bytes)
        banner_scanner = LinuxBannerScanner()
        banner_results = banner_scanner.scan(dump, arch, config, deadline)
        result.scan_results.extend(banner_results)

        if banner_results:
            # Redundant against the real scanner -- LinuxBannerScanner._scan
            # applies a byte-identical key and ``Scanner.scan`` returns that
            # list untouched, so on the production path this re-sort provably
            # cannot move element 0 (verified empirically, R78). It is kept
            # because it is NOT redundant against the interface: nothing in
            # ``Scanner`` obliges an implementation to return sorted results,
            # and _discovery_wave is exercised against stubs that do not.
            # Note it does NOT reorder ``result.scan_results``, which was
            # extended above and holds its own references.
            banner_results.sort(key=banner_rank_key, reverse=True)
            best_banner = banner_results[0]
            banner_text = best_banner.metadata.get("banner_text", "")
            result.banner_bytes = best_banner.data
            result.banner_phys = best_banner.offset
            result.kernel_version = str(
                best_banner.metadata.get("kernel_version", "")
            )

            # Detect arch from banner (only if not explicitly specified)
            if arch is None:
                # `detect_configured_arch_from_banner`, not
                # `detect_arch_from_banner`: the two differ on exactly one
                # class of banner -- a Debian IA-32 ``-pae``/``-bigmem``
                # flavour -- where this one returns the `X86_32_PAE` instance
                # instead of the registry singleton. That instance is what
                # makes `X86_32Arch.paging_format`'s PAE decline reachable, and
                # therefore what makes `_publish_arch_caveats` below say so out
                # loud. Everywhere else the two return the same object, so the
                # 21 non-PAE corpus rows bind exactly what they bound before.
                detected = detect_configured_arch_from_banner(str(banner_text))
                if detected:
                    arch = detected
                    logger.info("Detected arch from banner: %s", arch.name)

        # DTB scan (useful for ARM64, skipped on x86)
        dtb_scanner = DTBScanner()
        if dtb_scanner.can_run(dump, arch):
            dtb_results = dtb_scanner.scan(dump, arch, config, deadline)
            result.scan_results.extend(dtb_results)

        # Runs the cheap tier, escalates when that cannot settle the question,
        # and returns what the cascade resolved. Before the fall-through below,
        # deliberately; see `_resolve_arch_evidence`.
        verdict = self._resolve_arch_evidence(dump, config, banner_results, result)

        # S6: the cascade answers where nothing above it did, and only there. A
        # verdict contradicting a banner reading is recorded and not acted on --
        # this binds the rows that reach here with no answer at all, which is the
        # Android image and the three the fall-through has been carrying, and it
        # cannot disturb the rows where the banner already spoke.
        # `verdict.arch is not None` *is* the definition of `ArchVerdict.resolved`
        # (`arch/evidence.py`), spelled out here rather than called: a property
        # does not narrow the Optional for the type checker, and an assert to
        # buy that back would be a worse trade than one inlined predicate.
        if arch is None and verdict.arch is not None:
            resolved = verdict.arch
            # `configured_arch_for`, not `verdict.arch` alone. The cascade's
            # claims carry the registry singleton by design -- `ArchClaim.arch`
            # is compared between rungs by identity -- so the ``CONFIG_X86_PAE``
            # reading travels beside it in `ArchClaim.pae` and is applied here,
            # at the one point where an architecture stops being evidence and
            # starts translating addresses. Without it a PAE i386 image bound
            # from ``uname -m`` or from its own ``.config`` bound the non-PAE
            # instance and `_publish_arch_caveats` reported a page-table walk
            # the run was never going to perform. `resolved` is bound first so
            # the name logged is the winner's own; both instances answer
            # ``x86_32``, so the line reads the same either way.
            arch = configured_arch_for(resolved, pae=verdict.pae)
            logger.info(
                "Resolved arch from the evidence cascade: %s", resolved.name
            )

        # Default to x86_64 if nothing detected
        if arch is None:
            from pakunoda.arch.registry import X86_64
            arch = X86_64
            result.warnings.append(
                "Could not detect architecture; defaulting to x86_64. "
                "Specify --arch if this is wrong."
            )

        # Last thing in the wave, so it speaks for the architecture the run
        # actually bound -- whichever of the four sources above supplied it.
        _publish_arch_caveats(result, arch)
        return arch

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
        best_banner = banner_results[0] if banner_results else None
        if best_banner is None:
            hints: list[int] = []
            banner_text: str | None = None
        else:
            hints = [best_banner.offset]
            banner_text = str(best_banner.metadata.get("banner_text", ""))
        windows, window_error = _orientation_windows(dump, hints)
        accounting = HintAccounting(used=len(hints), offered=len(banner_results))
        cheap_claims = [
            claim_from_dump_header(dump),
            claim_from_banner(banner_text),
            claim_from_btf_orientation_windows(windows, hints=accounting),
            claim_from_token_index_orientation_windows(windows, hints=accounting),
        ]
        verdict = resolve_architecture(cheap_claims)
        escalate = needs_escalation(verdict)
        if escalate:
            verdict = resolve_architecture(
                cheap_claims
                + _escalation_claims(dump, config, banner_text, result.scan_results)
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
        """
        cached = result.vmcoreinfo_candidates
        if isinstance(cached, list):
            return cached
        if result.vmcoreinfo_scan_failed:
            return None
        t0 = time.monotonic()
        try:
            scanner = VMCoreinfoScanner()
            if not scanner.can_run(dump, arch):
                return None
            candidates = scanner.scan(dump, arch, config, deadline)
            result.vmcoreinfo_candidates = candidates
            return candidates
        except ScanTimeoutError:
            # As in the kallsyms leg: a deadline is not a scan failure, and
            # `ScanTimeoutError` is a `ScanError`, so without this arm the arm
            # below would record it as one and let the run continue.
            raise
        except PakunodaError as exc:
            result.vmcoreinfo_scan_failed = True
            result.warnings.append(f"Vmcoreinfo scan failed: {exc}")
            logger.warning("Vmcoreinfo scan failed: %s", exc)
            return None
        finally:
            # Once per run, and non-overlapping with every other key -- but on
            # a link-frame decode this sweep runs from inside
            # `profile_selector._scan_live_kallsyms`, so its cost is also
            # inside that function's `no_btf_live_kallsyms` figure. See the
            # note at that timer: the two keys deliberately do not sum to
            # wall-clock there.
            result.timings["vmcoreinfo"] = time.monotonic() - t0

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
        withheld from the note's consistency check below. See the comment at
        that call for why, and for the agreement check that replaces it.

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
        """
        if candidates is None:
            candidates = Pipeline._scan_vmcoreinfo(
                result, dump, arch, config, deadline
            )
            if candidates is None:
                return

        result.scan_results.extend(candidates)
        facts, rejections = select_vmcoreinfo(
            candidates,
            arch=arch,
            kernel_release=result.kernel_version or "",
            # Aliased names withheld. PRECAUTIONARY, not a fix for an observed
            # failure: `core.vmcoreinfo._resolve_kernel_offset`
            # computes one delta per shared name and rejects the whole note
            # when `len(deltas) > 1`, and in the expected case the alias's
            # delta equals `init_top_pgt`'s, so nothing changes.
            #
            # The reason to withhold anyway is a category error rather than a
            # measured break. That parameter is documented as observations
            # *from kallsyms*, and an alias is a restatement of another entry
            # in the same table, not an independent observation. Feeding a
            # derived value into a check whose premise is independence lets our
            # own derivation veto a real note -- and losing the note is
            # measured: see this method's docstring, where gating the scan took
            # `module_kset`, `modules` and `net_namespace_list` from a correct
            # address to None and lost `node_online_map` outright.
            #
            # Withholding one name cannot cost cross-validation:
            # `cross_validated` is `compared > 0`, and a vmcoreinfo note shares
            # many symbols with kallsyms.
            kallsyms_symbols=_unaliased_symbols(symbols, aliases),
        )
        # Surfaced rather than logged away: a note that is plainly present in
        # the dump and still unused is the kind of thing a reader will ask
        # about, and the reason is always specific enough to state.
        for rejection in rejections:
            result.warnings.append(f"Vmcoreinfo rejected: {rejection}")
            logger.info("Vmcoreinfo rejected: %s", rejection)

        if facts is None:
            return
        result.vmcoreinfo = facts
        _publish_paging_levels(result)

        # The check the withholding above gave up, restored where it costs
        # nothing. The note is already accepted, so a disagreement here is
        # loud but non-fatal: it names one symbol instead of discarding every
        # layout fact the note carries, which is the tier collapse the
        # withholding exists to avoid.
        #
        # `find_base_disagreements` rather than a hand-rolled loop: this is
        # structurally the same question the kallsyms-vs-pointer-following
        # check asks, down to the skip-if-absent, skip-if-equal and
        # `secondary - primary` sign convention. The alias values are the
        # primary because they are what the emitted profile keeps.
        alias_values = {t: symbols[t] for t in aliases if t in symbols}
        published = {t: a for t, a in facts.symbols.items() if t in aliases}
        for anomaly in find_base_disagreements(
            alias_values,
            published,
            # Names the source spelling the value came from, which is the one
            # thing the symbol name itself cannot say (`init_top_pgt` from
            # 4.13, `init_level4_pgt` before it).
            primary_source=f"the {', '.join(sorted(set(aliases.values())))} alias",
            secondary_source="vmcoreinfo",
        ):
            result.warnings.append(f"Symbol alias disagreement: {anomaly}")
            logger.warning("Symbol alias disagreement: %s", anomaly)

        if not facts.cross_validated:
            result.warnings.append(
                "Vmcoreinfo accepted on its OSRELEASE alone: it shares no "
                "symbol with kallsyms, so its KASLR frame is unconfirmed."
            )

        adopted = _adopt_gap_symbols(symbols, facts.symbols, VMCOREINFO_PROVENANCE)
        # Recorded even when adopted is empty: see VMCOREINFO_ADOPTED_KEY.
        result.metadata[VMCOREINFO_ADOPTED_KEY] = {
            "provenance": VMCOREINFO_PROVENANCE,
            "symbols": sorted(adopted),
        }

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
        from pakunoda.core.constants import unsatisfied_required_symbols

        missing = unsatisfied_required_symbols(
            symbols, arch=arch, kernel_version=result.kernel_version
        )
        if not missing and not config.forces("page-cache-map"):
            return

        t0 = time.monotonic()
        try:
            facts, reason = recover_page_cache_system_map(
                dump, arch, config, symbols
            )
        except PakunodaError as exc:
            result.warnings.append(f"System.map recovery failed: {exc}")
            logger.warning("System.map recovery failed: %s", exc)
            return
        finally:
            result.timings["system_map"] = time.monotonic() - t0

        if facts is None:
            _reject_tier(result, "page-cache-map", f"System.map rejected: {reason}")
            return

        result.system_map = facts
        result.forced_recovery.record("page-cache-map", facts.symbols, present=symbols)
        adopted = _adopt_gap_symbols(symbols, facts.symbols, SYSTEM_MAP_PROVENANCE)
        # Recorded even when adopted is empty: a map that was accepted but
        # contributed nothing is a distinct, meaningful state from a refused
        # one, and Phase 2's mechanism column needs to tell them apart.
        result.metadata[SYSTEM_MAP_ADOPTED_KEY] = {
            "provenance": SYSTEM_MAP_PROVENANCE,
            "symbols": sorted(adopted),
        }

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
        record: dict[str, Any] = {"provenance": PROC_NET_PROVENANCE,
                                  "missing_before": sorted(missing), "symbols": []}

        def run() -> str | None:
            refusal = Pipeline._run_proc_net_tier(result, dump, arch, symbols, btf_table,
                                                  kaslr_shift, init_task, record, forced=forced)
            if refusal is not None:
                result.forced_recovery.refuse_tier("proc-net", refusal)
            return refusal

        _run_timed_tier(result, record, run, metadata_key=PROC_NET_OBJECTS_KEY,
                        timing_key="proc_net_objects", ledger_tier="proc-net",
                        failure="/proc/net object recovery failed")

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
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task)
        if anchor is None:
            return PROC_NET_NO_ANCHOR
        recovery = recover_proc_net_symbols(
            dump, arch, anchor, kaslr_shift, btf_table, symbols, anchors,
            wanted=frozenset(
                n for n in PROC_NET_OPTIONAL if forced or n not in symbols
            ),
            facts=_translation_facts(result),
        )
        adopted = _adopt_tier_recovery(
            result, symbols, recovery.symbols, recovery.refusals,
            ledger_tier="proc-net", provenance=PROC_NET_PROVENANCE, record=record,
        )
        report_capture_specific(
            {n: p for n, p in recovery.capture_specific.items() if n in adopted},
            result.warnings, result.metadata,
        )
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
        if (btf_table is None or SYNTHESIZED_SYMBOLS_KEY in result.metadata
                or not timekeeping_group_missing(symbols.keys())):
            return
        record: dict[str, Any] = {"provenance": TIMEKEEPING_PROVENANCE, "symbols": []}
        _run_timed_tier(
            result, record,
            lambda: Pipeline._run_timekeeping_tier(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task, record),
            metadata_key=TIMEKEEPING_OBJECTS_KEY, timing_key="timekeeping_objects",
            ledger_tier="synthesis", failure="timekeeper recovery failed",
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
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task)
        if anchor is None:
            return TIMEKEEPING_NO_ANCHOR
        recovery = recover_timekeeping_symbols(
            dump, arch, anchor, kaslr_shift, btf_table, symbols,
            swapper_pg_dir=_walker_root(symbols),
            facts=_translation_facts(result),
        )
        _adopt_tier_recovery(
            result, symbols, recovery.symbols, recovery.refusals,
            ledger_tier="synthesis", provenance=TIMEKEEPING_PROVENANCE, record=record,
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
        record: dict[str, Any] = {"provenance": STATIC_OBJECTS_PROVENANCE,
                                  "missing_before": sorted(missing), "symbols": []}
        _run_timed_tier(
            result, record,
            lambda: Pipeline._run_static_objects_tier(
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task, record,
                missing),
            metadata_key=STATIC_OBJECTS_KEY, timing_key="static_objects",
            ledger_tier="synthesis", failure="static-object recovery failed",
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
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task)
        if context is None:
            return STATIC_OBJECTS_NO_ANCHOR
        recovery = recover_static_objects(context, btf_table, symbols, wanted=missing)
        adopted = _adopt_tier_recovery(
            result, symbols, recovery.symbols, recovery.refusals,
            ledger_tier="synthesis", provenance=STATIC_OBJECTS_PROVENANCE, record=record,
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
                result, dump, arch, symbols, btf_table, kaslr_shift, init_task)
            return None if context is None else context.reader.raw(va, length)

        def recover() -> tuple[int | None, str]:
            try:
                text = recover_text_symbol(arch, symbols, kaslr_shift, read_va)
            except PakunodaError as exc:
                result.warnings.append(f"_text recovery failed: {exc}")
                text = None
            return text, TEXT_FROM_STEXT_DECLINED

        _merge_text_bound(result, symbols, "_text", TEXT_FROM_STEXT_PROVENANCE,
                          TEXT_FROM_STEXT_KEY, recover)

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
                    result, dump, arch, symbols, btf_table, kaslr_shift, init_task)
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
        from pakunoda.core.constants import unsatisfied_required_symbols

        missing = residue_can_supply(unsatisfied_required_symbols(
            symbols, arch=arch, kernel_version=result.kernel_version
        ))
        if not missing and not config.lifts_demand_gate("residue"):
            return
        types = kallsyms_results[0].metadata.get("symbol_types") if kallsyms_results else None
        window_tier = result.metadata.get(SYSTEM_MAP_ADOPTED_KEY, {}).get("symbols", [])
        offered: dict[str, int] | None = {} if config.forces("residue") else None
        t0 = time.monotonic()
        try:
            record = adopt_system_map_residue(
                dump, arch, symbols,
                symbol_types=types if isinstance(types, dict) else {},
                kaslr_shift=kaslr_shift, exclude=window_tier,
                offered_sink=offered,
            )
        except PakunodaError as exc:
            result.warnings.append(f"System.map residue recovery failed: {exc}")
            return
        finally:
            result.timings["system_map_residue"] = time.monotonic() - t0
        record["missing_before"] = missing
        if offered is not None:
            adopted = set(record["symbols"])
            result.forced_recovery.record("residue", offered, present={
                name for name in offered if name in symbols and name not in adopted
            })
        record["forced_by_verify"] = not missing and config.verify_data_symbol_recovery
        result.metadata[SYSTEM_MAP_RESIDUE_KEY] = record

    @staticmethod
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
        export_oracle = _kallsyms_only(
            result, symbols, link_frame.keys(), supplied=supplied
        )
        percpu_candidates = _kallsyms_only(
            result, symbols, facts.percpu_symbols.keys(), supplied=supplied
        )
        percpu_oracle, frame_conflicts = _percpu_oracle(
            percpu_candidates, classes, arch
        )
        # Bound once for the same reason `carved_percpu` is: the record and the
        # disagreement scan want the same twelve-thousand-entry mapping, and
        # `deshift_symbols` already returned a dict this frame owns.
        carved_exports = dict(link_frame)
        carved_percpu = dict(facts.percpu_symbols)
        expected = exported_names_from_kallsyms(symbols)
        missed = sorted(expected - link_frame.keys())
        result.metadata[KSYMTAB_VERIFICATION_KEY] = {
            "provenance": KSYMTAB_PROVENANCE,
            "layout": facts.layout,
            "entry_count": facts.entry_count,
            "exports": {
                "frame": VERIFICATION_FRAME_LINK,
                "carved": carved_exports,
                "oracle": export_oracle,
                "disagreements": _disagreement_strings(
                    export_oracle, carved_exports, KSYMTAB_PROVENANCE
                ),
                "expected_total": len(expected),
                "missed_total": len(missed),
                "missed_sample": missed[:_VERIFY_SAMPLE],
            },
            "percpu": {
                "frame": AddressClass.PERCPU_OFFSET.value,
                "carved": carved_percpu,
                "oracle": percpu_oracle,
                "frame_conflicts": frame_conflicts,
                "disagreements": _disagreement_strings(
                    percpu_oracle, carved_percpu, KSYMTAB_PERCPU_PROVENANCE
                ),
            },
        }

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

        `_merge_tracepoints` and the hardware-anchor rung have the same blind
        spot and are deliberately *not* lifted here: they would multiply the
        sweep cost and the review surface. The asymmetry is a scope decision,
        not an oversight.
        """
        from pakunoda.core.constants import (
            KSYMTAB_SUPPLIABLE,
            unsatisfied_required_symbols,
        )

        missing = unsatisfied_required_symbols(
            symbols, arch=arch, kernel_version=result.kernel_version
        )
        # Verification is the one caller that wants the sweep on a table that
        # needs nothing from it. Both gates are correct for production and
        # neither moves: the flag is False by default and is exposed by
        # neither `cli.py` nor the Volatility adapter. The two are lifted
        # separately on purpose -- under verification `missing` is routinely
        # empty, `KSYMTAB_SUPPLIABLE.intersection([])` is empty with it, and
        # lifting only the cost gate would leave the BTF branch shut on
        # exactly the kallsyms-complete dumps the comparison exists for.
        forcing = config.lifts_demand_gate("ksymtab")
        if not missing and not forcing:
            return
        if (
            require_suppliable
            and not forcing
            and not KSYMTAB_SUPPLIABLE.intersection(missing)
        ):
            logger.debug(
                "__ksymtab skipped: none of the %d unsatisfied required "
                "symbols is EXPORT_SYMBOL'd (%s)",
                len(missing), ", ".join(missing),
            )
            return

        # The verified `.rodata` banner copy only, and never a guess: the carve
        # sweeps banner-local windows before the image, and `settled_banner_phys`
        # returns None rather than naming an unmatched candidate. A wrong hint
        # would cost the two narrow tiers and then be corrected by the
        # whole-image one, so this is a speed input, not an evidence one.
        banner_phys = settled_banner_phys(result)

        image_delta = _usable_note_image_delta(result, arch, kaslr_shift)

        t0 = time.monotonic()
        try:
            facts, reason = carve_ksymtab(
                dump, arch, config, va_pa_delta=image_delta,
                va_bits=inferred_va_bits(result.metadata),
                version_hint=result.kernel_version or None,
                # The value gates test runtime addresses, so the image window
                # has to sit where this slide put the image (R233).
                kaslr_shift=kaslr_shift,
                banner_phys_hints=() if banner_phys is None else (banner_phys,),
                percpu_span=None if percpu is None else percpu.size,
                percpu_vars=None if percpu is None else percpu.variables,
            )
        except PakunodaError as exc:
            result.warnings.append(f"__ksymtab carve failed: {exc}")
            logger.warning("__ksymtab carve failed: %s", exc)
            return
        finally:
            result.timings["ksymtab"] = time.monotonic() - t0

        if facts is None:
            _reject_tier(result, "ksymtab", f"__ksymtab rejected: {reason}")
            return

        result.ksymtab = facts
        # Runtime frame -> link frame, once, so the two frames cannot mix;
        # `deshift_symbols` is the identity when no slide was established.
        link_frame = arch.deshift_symbols(facts.symbols, kaslr_shift)
        _record_forced_ksymtab(result, symbols, link_frame, facts.percpu_symbols)
        # Taken here, above every line that writes to `symbols`, so "what
        # kallsyms had" is a property of where this sits rather than a claim a
        # later reader has to re-verify. Below the adoptions it would score the
        # carve's own freshly merged names against themselves and report a
        # perfect run. `KALLSYMS_PRE_MERGE_KEY` states the same discipline for
        # the tier below.
        if config.verify_data_symbol_recovery:
            Pipeline._record_ksymtab_verification(
                result, arch, symbols, classes, facts, link_frame
            )
        adopted = _adopt_gap_symbols(symbols, link_frame, KSYMTAB_PROVENANCE)
        # Deliberately not de-shifted, and deliberately a separate merge. A
        # per-CPU export's value is a byte offset into `.data..percpu`, not an
        # address, so a KASLR slide does not apply to it and subtracting one
        # would corrupt every entry. `PERCPU_OFFSET` is what stops step 5.9
        # deleting them for not being kernel virtual addresses; only names this
        # tier actually adopted are classed, so a name kallsyms already
        # answered keeps both kallsyms' value and kallsyms' class.
        # On an architecture whose profile carries link VAs for per-CPU
        # symbols the class is also what marks them pending: the one per-CPU
        # frame step (`_resolve_percpu_frame`), which each caller runs after
        # this rung, rebases them or drops them when no base can be
        # established, so this tier cannot mix frames either (A6). A caller
        # with no class map has no settle to hand them to, so they are classed
        # in a scratch map and left as offsets.
        percpu_classes = classes if classes is not None else {}
        percpu_adopted = _adopt_gap_symbols(
            symbols, facts.percpu_symbols, KSYMTAB_PERCPU_PROVENANCE
        )
        for name in percpu_adopted:
            percpu_classes[name] = AddressClass.PERCPU_OFFSET
        # Recorded even when adopted is empty: a table located but not yet named
        # (a PREL32 carve with no delta, whose entry_count is still real) is a
        # distinct, meaningful state from a rejected one, exactly as
        # SYSTEM_MAP_ADOPTED_KEY records for its tier.
        result.metadata[KSYMTAB_ADOPTED_KEY] = {
            "provenance": KSYMTAB_PROVENANCE,
            "layout": facts.layout,
            "entry_count": facts.entry_count,
            "symbols": sorted(adopted),
            "percpu_provenance": KSYMTAB_PERCPU_PROVENANCE,
            "percpu_symbols": sorted(percpu_adopted),
        }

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
        untouched. Cost-gated on `unsatisfied_required_symbols`: a satisfied
        table -- the no-BTF-but-kallsyms-present regime -- skips the full-dump
        scan entirely, the region having no bounded location. Runs after
        `_merge_ksymtab` by design, so gaps that carve already filled count as
        satisfied here.

        The delta comes from `result.ksymtab`: the ``abs64`` self-derive (N2)
        is the one image delta that can exist at this point in the branch, and
        coherently so -- pre-4.19 kernels are the absolute-tracepoint era. It is
        also a precondition, not merely an input: without it the carve can only
        locate a table it cannot name, so it adopts no symbol and changes no
        emitted profile, while still paying a full-dump sweep that costs minutes
        on a multi-GB image. A delta-free run therefore skips the sweep and
        records why, leaving the naming to the page-table tier (N4) that will
        supply a delta.
        """
        from pakunoda.core.constants import unsatisfied_required_symbols

        missing = unsatisfied_required_symbols(
            symbols, arch=arch, kernel_version=result.kernel_version
        )
        if not missing and not config.forces("tracepoints"):
            return

        delta = _ksymtab_va_pa_delta(result)
        t0 = time.monotonic()
        if delta is None:
            result.timings["tracepoints"] = time.monotonic() - t0
            _reject_tier(result, "tracepoints", TRACEPOINTS_SKIPPED_NO_DELTA_WARNING)
            return
        try:
            facts, reason = carve_tracepoint_anchors(
                dump, arch, config, va_pa_delta=delta,
                va_bits=inferred_va_bits(result.metadata),
                version_hint=result.kernel_version or None,
            )
        except PakunodaError as exc:
            result.warnings.append(f"__tracepoints_ptrs carve failed: {exc}")
            logger.warning("__tracepoints_ptrs carve failed: %s", exc)
            return
        finally:
            result.timings["tracepoints"] = time.monotonic() - t0

        if facts is None:
            _reject_tier(result, "tracepoints", f"__tracepoints_ptrs rejected: {reason}")
            return

        result.tracepoints = facts
        # A located-but-unnamed table returns facts AND a warning (the tri-state
        # contract): the facts record its existence, the warning explains why no
        # anchor could be named. Reaching here that means a delta the names
        # refused (`TRACEPOINTS_BAD_DELTA_WARNING`) and no longer the delta-free
        # case -- the guard above returns before the carve when there is no
        # delta, so `TRACEPOINTS_NO_DELTA_WARNING` is unreachable from this call
        # site. Surface that explanation rather than dropping it -- the empty
        # symbols list below is the fact, this is the reason. Appended verbatim: the
        # carve's warnings already open with "__tracepoints_ptrs located
        # (...)", so any prefix here would only stutter.
        if reason is not None:
            result.warnings.append(reason)
            logger.info("%s", reason)
        adoptable = dict(facts.anchors)
        if reason is None and facts.va_pa_delta is not None:
            # __start___tracepoints_ptrs / __stop___tracepoints_ptrs are the
            # two symbols linux.tracing.tracepoints.CheckTracepoints requires
            # (core/vol3_contract.py:1883-1886) -- no Vol3 contract references
            # __tracepoint_<name> itself. A fully-named carve holds exactly the
            # validated bounds: table_start is physical, so adding the delta
            # that named the table yields the same runtime frame the anchors
            # are in, de-shifted below alongside them. A located-only or
            # naming-refused carve adopts nothing.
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
        # Runtime frame -> link frame, once, so the two frames cannot mix;
        # `deshift_symbols` is the identity when no slide was established.
        link_frame = arch.deshift_symbols(adoptable, kaslr_shift)
        result.forced_recovery.record("tracepoints", link_frame, present=symbols)
        adopted = _adopt_gap_symbols(symbols, link_frame, TRACEPOINTS_PROVENANCE)
        # Recorded even when adopted is empty: a table located but not yet named
        # (a carve with no delta, whose entry_count is still real) is a
        # distinct, meaningful state from a rejected one, exactly as
        # KSYMTAB_ADOPTED_KEY records for its rung.
        result.metadata[TRACEPOINTS_ADOPTED_KEY] = {
            "provenance": TRACEPOINTS_PROVENANCE,
            "layout": facts.layout,
            "entry_count": facts.entry_count,
            "named_count": len(facts.anchors),
            "symbols": sorted(adopted),
        }
        logger.debug(
            "__tracepoints_ptrs carved: %d entries, %d named, %d adopted",
            facts.entry_count, len(facts.anchors), len(adopted),
        )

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
            logger.info("%s", _BUG_TABLE_NO_CONSUMER_SKIP)
            return
        delta = _ksymtab_va_pa_delta(result)
        try:
            facts, reason = carve_bug_table(
                dump, arch, config, va_pa_delta=delta,
                va_bits=inferred_va_bits(result.metadata),
                version_hint=result.kernel_version or None,
            )
        except PakunodaError as exc:
            result.warnings.append(f"__bug_table carve failed: {exc}")
            logger.warning("__bug_table carve failed: %s", exc)
            return
        finally:
            result.timings["bug_table"] = time.monotonic() - t0

        if facts is None:
            result.warnings.append(f"__bug_table rejected: {reason}")
            logger.info("__bug_table rejected: %s", reason)
            return

        result.bug_table = facts
        # A non-verbose table returns facts AND a warning (the tri-state contract):
        # the facts record its existence, the warning explains why no fingerprint
        # could be built. Surface that explanation rather than dropping it -- the
        # empty fingerprint_size below is the fact, this is the reason.
        if reason is not None:
            result.warnings.append(f"__bug_table located but unbuildable: {reason}")
            logger.info("__bug_table located but unbuildable: %s", reason)
        # Recorded even when the fingerprint is empty: a non-verbose table located
        # but unbuildable (its entry_count still real) is a distinct, meaningful
        # state from a rejected carve, exactly as SYSTEM_MAP_ADOPTED_KEY records
        # for its tier.
        result.metadata[BUG_TABLE_KEY] = {
            "provenance": BUG_TABLE_PROVENANCE,
            "layout": facts.layout,
            "entry_count": facts.entry_count,
            "digest": facts.digest,
            "fingerprint_size": len(facts.fingerprint),
        }
        logger.debug(
            "__bug_table carved: %d entries, %d fingerprint pairs, digest %s",
            facts.entry_count, len(facts.fingerprint), facts.digest[:12],
        )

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
                result, dump, arch,
                _runtime_frame_bounds(arch, symbols, kaslr_shift),
                _image_delta_candidates(result, arch, symbols, kaslr_shift),
            )
        except PakunodaError as exc:
            result.warnings.append(f"__kcrctab carve failed: {exc}")
            logger.warning("__kcrctab carve failed: %s", exc)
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
        if anchor is None:
            logger.info(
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
        logger.info(
            "Hardware anchor (%s): text_base=%s text_base_phys=%s "
            "kaslr_slide=%s confidence=%.2f via %s",
            anchor.arch,
            None if anchor.text_base is None else hex(anchor.text_base),
            None if anchor.text_base_phys is None else hex(anchor.text_base_phys),
            None if anchor.kaslr_slide is None else hex(anchor.kaslr_slide),
            anchor.confidence,
            anchor.provenance,
        )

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
        needs_slide = (
            self._established_kaslr_slide(kaslr_shift, result.vmcoreinfo) is None
        )
        # The table on its own no longer justifies a sweep *here*: the
        # synthesis tries the cheap `idt_descr` route first and carves on
        # demand (`_on_demand_table_carver`). It still does when no kallsyms
        # text symbol exists, because then the carve's text base is the only
        # R25 bound `synthesize_init_task_va` gets, and that runs first.
        needs_table = bool(HARDWARE_ANCHOR_SYMBOLS & unsatisfied)
        needs_text_base = text_anchor(symbols, None) is None
        if not (needs_slide or (needs_table and needs_text_base)):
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

        The same two rungs `_established_kaslr_slide` ladders -- the kallsyms
        de-shift, then an *accepted* vmcoreinfo note's ``KERNELOFFSET`` -- and
        deliberately not that function itself, because the two questions differ
        on one value. `_established_kaslr_slide` answers by truthiness, so it
        reads a measured zero as "this rung did not answer", which is right for
        a cost gate deciding whether to go looking. Here zero is a *result*: a
        kernel at its link address is a fact about the image, and reporting it
        as "no slide known" is the reporting defect this key exists to fix. So
        the first rung is `measured_kaslr_shift`, which distinguishes them.

        ``setdefault``, so a leg that already established a slide from stronger
        evidence keeps it. Nothing is published when neither rung measured one,
        which leaves the run honestly without a slide rather than claiming zero.

        **Three rungs, because a zero on the first rung has two meanings.** A
        link-frame decode is de-shifted against a link-time constant, so
        `resolve_kimage` reads exactly zero and `apply_report` stores that zero
        -- a number that measured nothing, and the number `LINK_FRAME_WARNING`
        exists to disown. Read as a measurement it answers the first rung and
        starves the note rung one line below, on precisely the dumps whose note
        is the only source that knows the slide. `kaslr_shift_is_assumed` is
        that distinction, so an assumed zero steps aside for an accepted note.

        It steps aside rather than disappearing: with no note behind it -- or
        with one this run has not corroborated -- the assumed zero is still
        what it publishes, which is what every leg did before this rung
        existed. **No emitted profile changes.** That is unconditional, and
        `_note_slide_is_corroborated` is what makes it so: on the donor leg the
        only way to reach this rung through an assumed zero is for
        `_link_frame_slide` to have refused the note, because a note it accepts
        is folded into the de-shift and the reading then stops being zero. So
        the branch below is reached on the donor leg only with a note that
        fails the same gates, and the stamped value stays ``"0x0"``. The run
        says zero and warns, in the same breath, that its zero is an
        assumption. Reporting *nothing* there would be the sharper claim and is
        deliberately not made here -- it would drop `KASLR_PROVENANCE_KEY` out
        of a donor-leg ISF, which is an emitted-bytes change and belongs to
        whoever owns that baseline.

        **The two ways of reaching the note rung are gated differently, and the
        asymmetry is deliberate.** `_link_frame_slide` refuses to put an
        uncorroborated ``KERNELOFFSET`` into a link-frame *symbol table* -- the
        table measures nothing of its own, so nothing downstream could catch a
        wrong note. A reading of ``None`` means kallsyms produced no base at
        all, the note is then the only source there is, and this rung takes any
        truthy offset it carries, exactly as it always has. An *assumed zero*
        is the other case, and there the symbol table is sitting in the link
        frame right now: publishing a slide the table was not shifted by would
        be a wrong number in a forensic artifact, one warning apart from the
        refusal that produced it. So that path demands the corroboration
        `_link_frame_slide` demands -- the same predicate, plus
        `LINK_FRAME_NOTE_DECLINED_KEY` for the one gate whose inputs are out of
        scope here -- and falls through to the assumed zero when it is absent.
        """
        slide = measured_kaslr_shift(result.metadata)
        assumed = kaslr_shift_is_assumed(result.metadata)
        if slide is None or assumed:
            note = result.vmcoreinfo
            if note is not None and note.kernel_offset and (
                not assumed or Pipeline._note_slide_stands(result, note)
            ):
                slide = note.kernel_offset
        if slide is not None:
            result.metadata.setdefault(KASLR_SHIFT_KEY, slide)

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
        return _note_slide_is_corroborated(
            arch, note, _NO_KALLSYMS_METADATA, result, warn=False
        )

    @staticmethod
    def _established_kaslr_slide(
        kaslr_shift: int,
        note: VMCoreinfoFacts | None,
    ) -> int | None:
        """The KASLR slide this run already holds, or None if no source has one.

        Two rungs, strongest first, and a rung answers only with a non-zero
        slide: zero is ambiguous between a KASLR-disabled kernel and a source
        that could not resolve a base, so it is read as "this rung did not
        answer" and the next one is asked.

        The kallsyms de-shift is the primary source. A vmcoreinfo note's
        ``KERNELOFFSET`` (``kernel_offset``) is the second rung, and *note* is
        the note `select_vmcoreinfo` accepted -- `PipelineResult.vmcoreinfo` --
        never a raw scan result. `Pipeline._merge_vmcoreinfo` publishes *every*
        candidate note to ``result.scan_results`` before selection runs, so a
        note rejected for describing a different kernel, for disagreeing with
        kallsyms about its own displacement, or for stating a ``KERNELOFFSET``
        its symbols contradict is sitting in that list with its offset intact.
        Reading the list took the first entry that carried one, which on a
        two-note dump is a coin toss and on a dump whose only note was rejected
        is a number the run had just decided not to believe. The slide is
        adopted as the run's own frame and then de-shifts every symbol, so on a
        ``CONFIG_KALLSYMS=n`` dump -- where nothing downstream holds an oracle
        -- that is a whole symbol table uniformly misplaced with exit 0.
        Sourcing the rung from the accepted note is what makes "this run
        believes the note" and "this run uses the note's slide" one decision.

        **The hardware anchor is deliberately not a third rung.** It was wired
        in as one on the reasoning that under ``CONFIG_KALLSYMS=n`` with no
        vmcoreinfo note it is the only slide source that exists, and a coarse
        answer beats none. Measurement refutes the premise that it is merely
        coarse. `AnchorResult.kaslr_slide` is
        ``round_down(lowest_IDT_handler, 2 MiB) - link_time_stext``, and the
        lowest IDT handler is ``irq_entries_start``, which the linker places
        wherever the build's ``.entry.text`` lands inside ``.text`` -- at the
        very front on Ubuntu 6.14, but 14 MiB in on 6.1.128 and 18 MiB in on
        6.5.0-41. Against ``KERNELOFFSET`` on five x86-64 dumps the anchor
        over-stated the true slide by 0x0, 0xE00000, 0xE00000, 0xE00000 and
        0x1200000 respectively: right once, and only because that build happens
        to open ``.text`` with the entry stubs. The residual is a per-build
        layout fact, so it is neither constant nor recoverable without the
        symbol table whose absence is the whole premise -- there is no
        correction to apply. A slide is used to relocate *every* symbol, so a
        14 MiB over-statement is not a degraded answer, it is a wrong one, and
        returning None here leaves the stripped-kernel regime honestly without
        a slide rather than silently mis-placed. The anchor's *text base* is
        still consumed, as the plausibility bound `_hardware_anchor_text_base`
        feeds; a bound tolerates the same error a slide cannot.
        """
        if kaslr_shift:
            return kaslr_shift
        if note is not None and note.kernel_offset:
            return note.kernel_offset
        return None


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
        frame, strategy, warnings = base_provenance(
            kallsyms_result.metadata, kaslr_shift
        )
        result.metadata[KALLSYMS_BASE_FRAME_KEY] = frame
        result.metadata["kallsyms_base_strategy"] = strategy
        # Mirrored from the scan under the scanner's own key, exactly as
        # `apply_report` does it, so the two seams cannot answer the container
        # question differently. Deliberately unrenamed: this key is *not* an
        # instance of the `kallsyms_base_frame` naming trap the line above it
        # belongs to -- see `core.deshift.KALLSYMS_CONTAINER_KEY`.
        result.metadata[KALLSYMS_CONTAINER_KEY] = container_from_metadata(
            kallsyms_result.metadata
        )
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
        if self._select_translated_banner(result, banner_candidates, translated):
            return

        anchors = [sr.offset for sr in btf_results] + [
            sr.offset for sr in kallsyms_results
        ]
        if not anchors:
            return  # no ground-truth anchors to compare against

        def min_distance(banner_phys: int) -> int:
            return min(abs(banner_phys - a) for a in anchors)

        current_best = _current_banner(result, banner_candidates)
        current_dist = min_distance(current_best.offset)

        if current_dist <= self._BANNER_ISOLATION_RADIUS:
            return  # current selection is fine

        # Find the closest alternative.
        closest = min(banner_candidates, key=lambda sr: min_distance(sr.offset))
        closest_dist = min_distance(closest.offset)

        if closest_dist >= current_dist:
            return  # no better candidate available

        # Switch to the closer banner.
        logger.warning(
            "A10: re-selecting banner at phys %#x (%.1f MB from nearest anchor) "
            "over previous best at %#x (%.1f MB away)",
            closest.offset,
            closest_dist / (1024 * 1024),
            current_best.offset,
            current_dist / (1024 * 1024),
        )
        _adopt_banner(
            result, current_best, closest, "closer to .rodata anchors"
        )

    @staticmethod
    def _select_translated_banner(
        result: PipelineResult,
        banner_candidates: list[ScanResult],
        translated_phys: set[int],
    ) -> bool:
        """Select the banner candidate at a symbol-translated offset; True if one.

        Only an unambiguous match is authoritative: no candidate at any
        translated offset, or candidates at two different ones, both return
        False so the caller falls back to proximity. A scan hit at the exact
        offset is what "a banner-shaped string is there" means, because the
        banner scanner already validated every candidate it reported.
        """
        matches = [sr for sr in banner_candidates if sr.offset in translated_phys]
        matched_offsets = {sr.offset for sr in matches}
        if len(matched_offsets) != 1:
            if translated_phys:
                logger.info(
                    "A10: linux_banner translates to phys %s, where %d banner "
                    "candidates sit; falling back to proximity",
                    ", ".join(f"{p:#x}" for p in sorted(translated_phys)),
                    len(matched_offsets),
                )
            return False
        chosen, previous = matches[0], _current_banner(result, banner_candidates)
        logger.info(
            "A10: selecting banner at phys %#x, the translated address of the "
            "symbol table's linux_banner (previous best %#x)",
            chosen.offset, previous.offset,
        )
        if result.banner_bytes != chosen.data:
            _adopt_banner(
                result, previous, chosen, "translated address of linux_banner"
            )
        else:
            # Same bytes, possibly a different copy: only the offset moves,
            # and it is the offset every `settled_banner_phys` consumer anchors on.
            result.banner_phys = chosen.offset
        return True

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
        for warning in format_anomaly_warnings(
            tuple(a for a in anomalies if a.symbol not in already_reported)
        ):
            result.warnings.append(warning)
            logger.warning("%s", warning)

        kept, dropped = omit_anomalous_symbols(symbols, anomalies)
        for warning in format_drop_warnings(dropped):
            result.warnings.append(warning)
            logger.warning("%s", warning)
        _forget_omitted_capture_specific(result, kept)
        return kept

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
            # Tier 1b: no kallsyms overlap, so the note's KASLR frame came from
            # its own KERNELOFFSET rather than being confirmed against symbols.
            # This regime cannot cross-validate, so acceptance rests on a
            # conclusive memory-content check against the dump's own init_task.
            return self._try_vmcoreinfo_types_blind(dump, arch, result, facts)

        store = build_vmcoreinfo_type_store(
            facts, arch, symbols=syms, banner_bytes=result.banner_bytes
        )
        if store is None:
            return False
        provenance = {
            "provenance": VMCOREINFO_PROVENANCE,
            # Distinguishes the two acceptance paths: the fast path confirmed the
            # note's KASLR frame against kallsyms, where `_try_vmcoreinfo_types_blind`
            # instead reads init_task out of the dump. See that method.
            "validation": "cross_validated",
            "task_struct_size": facts.struct_size("task_struct"),
            "members": sorted(
                facts.struct_offsets.get("task_struct", {}).keys()
            ),
        }
        return self._accept_synthesized_profile(
            dump, arch, result, syms, kaslr_shift, store,
            probe_key="vmcoreinfo_types_probe",
            provenance_key=VMCOREINFO_TYPES_PROVENANCE_KEY,
            provenance=provenance,
        ) is None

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
            dump, arch, result, syms, kaslr_shift, store,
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
            dump, arch, isf, settled_banner_phys(result), syms, kaslr_shift,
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
        """
        # 1. The banner is required: for the OSRELEASE match Vol3 auto-selects
        #    on, and as a sanity input. Without it, decline.
        banner_phys = settled_banner_phys(result)
        if not result.kernel_version or banner_phys is None:
            return False

        # 2. init_task's link-frame VA for the ISF must exist before the work
        #    begins. Vol3 re-derives KASLR itself, so it must be the un-shifted
        #    link VA -- which the note carries as SYMBOL(init_task), already
        #    de-shifted by select_vmcoreinfo. Checked here, ahead of the
        #    expensive scan below, because a note without it can never be
        #    accepted no matter what the scan finds.
        # TODO Tier 1b+: derive init_task VA from phys + image delta.
        if facts.symbols.get("init_task") is None:
            return False

        # 3. Anchor without symbols: init_task's physical address via a
        #    symbol-free "swapper/0" structural scan.
        base = find_init_task_blind(dump, arch)
        if base is None:
            return False

        # 4. Conclusive memory-content validation -- the safety gate. Both reads
        #    must run and both must match, or decline.
        if not self._blind_init_task_matches(dump, arch, facts, base):
            return False

        # 5. Build the store from the note's own layout.
        note_symbols = dict(facts.symbols)
        store = build_vmcoreinfo_type_store(
            facts, arch, symbols=note_symbols, banner_bytes=result.banner_bytes
        )
        if store is None:
            return False

        # 6. Seal, validate and probe through the shared judge, then gate on
        #    Vol3 loadability alone. The probe is recorded but not the gate:
        #    step 4's memory-content check is what authorized acceptance. It is
        #    anchored all the same -- a vmcoreinfo note carries no linux_banner
        #    VA, so the probe used to abstain here and record an accept backed
        #    by nothing, while step 3's own `base` sat in scope. Passing it
        #    costs no I/O worth naming and turns that empty record into five
        #    real checks against the note's own offsets, three of which
        #    (`tgid`, `mm`, `tasks_pointers`) step 4 does not make. An anchored
        #    refutation is recorded but still not gated on; gating it would
        #    change this leg's answers and wants its own measured decision.
        judged = self._judge_synthesized_profile(
            dump, arch, result, note_symbols, 0, store, init_task_phys=base,
        )
        if not judged.loadability.loadable:
            return False
        result.metadata["vmcoreinfo_types_probe"] = judged.verdict.to_metadata()

        # 7. Accept.
        provenance = {
            "provenance": VMCOREINFO_PROVENANCE,
            "validation": "blind_probe",
            "task_struct_size": facts.struct_size("task_struct"),
            "members": sorted(
                facts.struct_offsets.get("task_struct", {}).keys()
            ),
        }
        self._commit_synthesized_profile(
            result, store, judged, VMCOREINFO_TYPES_PROVENANCE_KEY, provenance
        )
        return True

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
            logger.warning("Layout-recovery leg failed: %s", exc)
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
        run = run_layout_legs(
            image=placed.image, image_report=placed.report, arch=arch, symbols=runtime,
            init_task_phys=placed.phys, kernel_version=result.kernel_version,
            va_bits=_layout_va_bits(result, arch), page_size=_note_page_size(result),
        )
        result.layout_claims = run.claims
        record = _layout_leg_record(run)
        result.metadata[LAYOUT_TYPES_KEY] = record
        return self._emit_layout_profile(dump, arch, result, syms, kaslr_shift, run, record, placed.phys)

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
            oracle, arch, symbols=syms, banner_bytes=result.banner_bytes,
            provenance=LAYOUT_TYPES_PROVENANCE,
        )
        if store is None:
            return _decline_layout_leg(result, _unwalkable_reason(oracle))
        record["task_struct_size"] = _task_struct_size_record(oracle)
        refusal = self._accept_synthesized_profile(
            dump, arch, result, syms, kaslr_shift, store,
            probe_key=LAYOUT_TYPES_PROBE_KEY, provenance_key=LAYOUT_TYPES_KEY,
            provenance=record, init_task_phys=init_task_phys,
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
        """
        # No-BTF fallback: try profile selection via struct detection.
        # The sink collects the kallsyms table the donor attempt scans
        # for. It is filled whether or not a donor is found, and that
        # is the point: when `no_btf_fallback` returns None the next
        # move is WS8, which sits upstream of step 5 and so has no
        # other way to obtain a symbol table. Before this it dropped a
        # fully recovered, de-shifted kallsyms on the floor metres from
        # the code that needed it, and emitted an ISF with no symbols
        # at all -- which Volatility cannot load, since without
        # `init_task` automagic cannot even build a layer.
        # Scan live kallsyms once here, shared by the vmcoreinfo-types
        # leg (which cross-validates its note against it) and the donor
        # path below. Both need it, and `no_btf_fallback` scans on this
        # branch regardless, so scanning here instead is not an added
        # cost -- it removes the second scan the two legs used to run
        # back to back, which also re-printed every de-shift warning.
        ks_reports: list[DeshiftReport] = []
        # The vmcoreinfo scan's candidates; see `_merge_vmcoreinfo`'s
        # `candidates` parameter for the contract.
        no_btf_vmcoreinfo_candidates: list[ScanResult] | None = None

        def _note_slide_for_link_frame(
            live_symbols: Mapping[str, int],
            kallsyms_metadata: Mapping[str, Any],
        ) -> int | None:
            """The slide a link-frame decode may adopt from the note.

            The no-BTF half of step 5.4a, and a thin adapter over
            `_early_note_slide`, which owns the step and its safety
            argument. `_scan_live_kallsyms` owns the de-shift on this
            branch, so the note has to be read from inside it -- hence
            a callback rather than a block of straight-line code, and
            hence the `nonlocal` store, which is the only thing this
            adapter does that the helper does not.
            `profile_selector` calls this only when the winning scan
            reports `FRAME_LINK`, and only ever to read one number off
            the note.

            Inert in exactly the way the BTF branch's block is: it
            selects but does not publish, so `result.vmcoreinfo` is
            still None when `_merge_ksymtab` runs below and the carve
            cannot reach `_usable_note_image_delta`. That ordering is
            load-bearing -- see the long comment at the merge -- and
            this step preserves it rather than quietly repairing it.
            """
            nonlocal no_btf_vmcoreinfo_candidates
            if arch is None:
                return None
            (
                no_btf_vmcoreinfo_candidates, slide,
            ) = Pipeline._early_note_slide(
                result, dump, arch, config, clock,
                # No aliases to withhold here: this branch applies
                # `_apply_symbol_aliases` nowhere before the de-shift,
                # so the table is the scan's own and every name in it
                # is an independent observation -- which is exactly the
                # premise the withholding on the BTF branch protects.
                symbols=live_symbols,
                kallsyms_metadata=kallsyms_metadata,
            )
            return slide

        # Named for what an operator sees, not for which leg reached
        # it: the BTF leg's Step 5 boundary is called "kallsyms" too,
        # and the two legs are mutually exclusive, so one name cannot
        # appear twice in a run.
        if arch is not None:
            self._settle_kallsyms_directing_note(result, dump, arch, config, clock)
        clock.begin("kallsyms")
        syms, kaslr_shift = _scan_live_kallsyms(
            dump, arch, config, result, report_sink=ks_reports,
            link_frame_slide=_note_slide_for_link_frame,
            # The clock is the run's `Deadline`. Until R163 this leg
            # reached `KallsymsScanner` through a function that took
            # none, so every checkpoint inside the scan was a no-op and
            # a scan measured at 256 s could not be interrupted.
            deadline=clock,
        )

        # Ladder C: profile-free KASLR from a CPU-mandated table (the
        # x86-64 IDT or the aarch64 exception vectors). It is a
        # full-dump aligned-frame scan, so `_maybe_carve_hardware_anchor`
        # owns the cost gates that decide whether it runs at all -- an
        # established slide, or an already-satisfied symbol table, and
        # either one closes it. The same call is made on the BTF branch
        # (step 5.4c); the gates, not the branch, are what protect the
        # happy path's ~24s budget. Guarded on `arch`, which
        # `_discovery_wave` always resolves to a concrete definition;
        # the ksymtab rung below shares the guard.
        if arch is not None:
            self._maybe_carve_hardware_anchor(
                dump, arch, result, syms, kaslr_shift, clock,
                forced=config.forces("hardware"),
            )
            # This leg runs no synthesis, so nothing else records the carve.
            _record_forced_hardware_carve(result, syms)

            # Ladder B rung 3: carve __ksymtab exports (survives
            # CONFIG_KALLSYMS=n, byte-identical on ARM64) and gap-fill the
            # shared symbol table before the type legs consume it, so the
            # vmcoreinfo-types leg, the donor fallback and WS8 all see the
            # enriched table. Cost-gated: a satisfied kallsyms table skips
            # it. `kaslr_shift` de-shifts carved runtime VAs into the
            # link frame the shared table is kept in.
            #
            # The leg owns a class map of its own, handed to the rung and then
            # to the one per-CPU frame step, which runs here because this leg
            # has no step 5.4e: the rung is its last per-CPU tier. Nothing
            # else on this leg reads the map. No DATASEC either, so the step
            # has no BTF record to verify.
            clock.begin("ksymtab")
            percpu_classes: dict[str, AddressClass] = {}
            self._merge_ksymtab(
                result, dump, arch, config, syms, kaslr_shift,
                classes=percpu_classes,
            )
            _resolve_percpu_frame(
                result, arch, syms, percpu_classes, None, verify=False
            )
            # Still timed under "ksymtab", as when the sweep ran inside the
            # rung.
            _attempt_modules_after_ksymtab(
                result, dump, arch, config, syms, kaslr_shift
            )

            # Leg C evidence: pair every export's modversions CRC with
            # its name, by the linker's SORT order, against the names the
            # ksymtab rung just recorded. Bounded read, no cost gate;
            # records facts only, merges nothing. Placed here because it
            # needs `result.ksymtab`, and before the tracepoints carve so
            # a deadline hit in that full-dump sweep cannot cost it.
            clock.begin("kcrctab")
            self._carve_kcrctab(result, dump, arch, syms, kaslr_shift)

            # Ladder B: carve __tracepoints_ptrs into __tracepoint_*
            # named anchors and gap-fill the shared table the same way.
            # Cost-gated on the table the ksymtab rung above may have
            # just enriched; consumes the ksymtab abs64 self-derived
            # delta when one exists, locates-only otherwise (the
            # page-table tier supplies a delta later).
            clock.begin("tracepoints")
            self._merge_tracepoints(
                result, dump, arch, config, syms, kaslr_shift
            )

            # Consult the note the kernel wrote about itself, on this
            # branch too. Until now `_merge_vmcoreinfo` was called only
            # from the BTF branch and from WS8, and `VMCoreinfoScanner`
            # is instantiated nowhere else -- so a donor run left
            # `result.vmcoreinfo` at None, the emitted profile was
            # never cross-checked against the kernel's own layout
            # lines, and `_try_vmcoreinfo_types`' first gate,
            # `note_declares_task_layout(result.scan_results)`, was
            # unconditionally False because nothing had ever put a
            # vmcoreinfo candidate in `scan_results`. That leg was dead
            # for a structural reason rather than an evidential one.
            #
            # All four donor/no-BTF corpus images do carry a real,
            # acceptable note -- `centos7_dump_mem`,
            # `centos-7_3.10.0-1160.el7`, `debian-10_4.19.0-27-amd64`
            # and `ubuntu-18.04_4.15.0-213-generic` -- each with 13
            # `SYMBOL()`, 24-27 `OFFSET()`, 8 `SIZE()` and 11-12
            # `NUMBER()` lines, all accepted by `select_vmcoreinfo`
            # with zero rejections. The harness reported `fired: false`
            # for them because nothing ever looked, not because no note
            # exists.
            #
            # Cost: one full-dump `OSRELEASE=` sweep, measured at
            # 13.3-15.2 s cold and ~3 s warm on the 8.6 GB images and
            # 1.8 s on the 1.07 GB `dump.mem` -- 1-2 % of a warm donor
            # run, up to 11 % cold. That is the same order as
            # `isf_validate`, which this leg already pays. Value: the
            # layout cross-check gains 134 checkable facts across the
            # four images (measured: 0 contradictions), and the same
            # sweep yields `SYMBOL()` names the donor leg has no other
            # way to obtain -- `swapper_pg_dir`, `init_level4_pgt`,
            # `node_data`, `mem_section`, `vmap_area_list` -- plus
            # `NUMBER()` values such as CentOS 7's `phys_base`.
            #
            # Placed *after* `_merge_ksymtab`, not before it as the BTF
            # branch does, and that is deliberate: the earlier slot
            # would hand the carve `_usable_note_image_delta`. A wrong
            # delta on a leg with no oracle produces correctly-named,
            # uniformly-wrong symbols and exits 0 -- the failure the
            # 2026-09-08 work recorded -- so giving the carve a delta
            # here is a separate, measured change and is not part of
            # this one.
            #
            # Trap: `ubuntu-18.04_4.15.0-213-generic`'s image_id is a
            # stale label. The dump actually runs 4.15.0-212-generic,
            # which is what its banner, its `run.kernel_version` and
            # its note all say. Match a note against the image_id's
            # release and it is spuriously rejected; match against the
            # detected release, as `result.kernel_version` does here,
            # and it is accepted.
            clock.begin("vmcoreinfo")
            if no_btf_vmcoreinfo_candidates is None:
                # Owned here rather than left to `_merge_vmcoreinfo`,
                # which would otherwise scan for itself. The WS8 leg
                # below merges the note a second time -- into its own
                # symbol table, which is a different dict and really
                # does need filling -- and without a list to hand it,
                # that merge pays a second whole-dump `OSRELEASE=`
                # sweep (13.3-15.2 s cold on the 8.5 GB images) and
                # then overwrites `result.timings["vmcoreinfo"]` with
                # it, so the duplicate does not even show up in the
                # run's own record. Splitting the scan out restores the
                # "once per run" property both docstrings claim.
                no_btf_vmcoreinfo_candidates = self._scan_vmcoreinfo(
                    result, dump, arch, config, clock
                )
            if no_btf_vmcoreinfo_candidates is not None:
                # The merge stays exactly where it is -- after
                # `_merge_ksymtab`, for the reason spelt out above --
                # and the closure cannot have moved it: nothing before
                # this line assigns `result.vmcoreinfo`. Skipping it on
                # a None is what the merge's own early return did.
                self._merge_vmcoreinfo(
                    result, dump, arch, config, syms, deadline=clock,
                    candidates=no_btf_vmcoreinfo_candidates,
                )

        # Tier 1: exact metadata beats a near match. When the dump
        # carries a cross-validated vmcoreinfo note with task_struct
        # offsets, synthesize the profile from the kernel's own layout
        # before reaching for a donor. Declines cleanly to the donor
        # path below on any miss.
        clock.begin("vmcoreinfo_types")
        if self._try_vmcoreinfo_types(
            dump, arch, config, result, syms, kaslr_shift
        ):
            return True

        # Ladder A rung 4: the image's own layout, read out of its static
        # instances and task ring, before any donor. Declines keep their
        # facts on the result for the rungs below.
        clock.begin("layout_types")
        if self._try_layout_types(
            dump, arch, config, result, syms, kaslr_shift
        ):
            return True

        # Ladder A / donor-selection input: carve the __bug_table build
        # fingerprint before reaching for a donor. Runs only here, on the
        # donor path -- the sweep is not paid when an exact-metadata leg
        # above already returned. The fingerprint is sharper than the
        # banner but donor selection cannot consume it yet (donors carry
        # none), so the carve is held off by
        # `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` until one can.
        if arch is not None:
            clock.begin("bug_table")
            self._carve_bug_table(result, dump, arch, config)

        # Publish the slide before the leg that consumes it. The
        # de-shift measured one and `apply_report` recorded it, but
        # nothing turned that reading into the run's own conclusion --
        # so on `debian32-memdump3.raw` a measured 0x4000000 sat in the
        # report while every consumer downstream had to assume zero.
        # `donor_data_symbols` is the first consumer that must not.
        self._publish_kaslr_slide(result)

        # The donor leg is skippable, and the skip is recorded
        # rather than silent. An operator who switched it off must be
        # able to see in the `--json` report that no donor was
        # considered, otherwise "no profile" reads as "the corpus had
        # nothing" when it really means "nobody looked".
        #
        # Deliberately NOT an early return: the structural leg below
        # is a separate answer to the same question and does not
        # depend on anything this block sets. Its symbol table comes
        # from the kallsyms scan further up, through `ks_reports`, and
        # `no_btf_fallback` does not touch that sink when it is handed
        # `prescanned_kallsyms`. Skipping the donor removes a consumer
        # of that scan, never the scan.
        if config.skip_donor:
            logger.info(
                "Donor profile selection skipped (--no-donor); "
                "falling through to structural recovery"
            )
            result.warnings.append(
                "Donor profile selection skipped (--no-donor): no "
                "donor was considered for this dump."
            )
            # Set rather than left unbound, so the shared `if` below reads the
            # same variable on both branches and the fall-through stays one
            # statement instead of a second copy under an ``else``.
            isf_json = None
        else:
            clock.begin("donor_fallback")
            isf_json = no_btf_fallback(
                dump, arch, config, result,
                kallsyms_sink=ks_reports,
                prescanned_kallsyms=(syms, kaslr_shift),
                deadline=clock,
            )
        if isf_json is not None:
            # The profile is built. Nothing from here on may be
            # refused for time: see `_RunClock.seal`.
            clock.seal()
            # Stamp before validating, so the dict that gets checked is
            # byte-for-byte the dict that gets emitted.
            _seal_emitted_isf(dump, arch, result, isf_json, stamp_selected_donor_provenance)
            # Validate borrowed profiles too: they are the ones most
            # likely to be missing something Vol3 needs. Schema checks
            # included (R80). This is the pre-BTF leg, one of the
            # thesis's three, and its schema conformance was previously
            # asserted rather than measured: neither the pipeline nor
            # the corpus gate ever ran schema 6.2.0 against a donor.
            # Measured on all three donor dumps, not just the cheapest:
            # the `isf_validate` stage costs +1.64 s on debian-10,
            # +2.37 s on ubuntu-18.04 and +2.71 s on centos-7, against
            # whole-run totals of 23-35 s. That is 5 % at the low end
            # and about 10.5 % on centos-7, whose 25.8 s run is the
            # fallback maximum the paper quotes -- so "single-digit
            # percent", which an earlier version of this comment
            # claimed from the debian-10 number alone, is wrong. The
            # cost is worth it either way: this leg emitted profiles
            # whose schema conformance nothing had ever checked.
            # Note `experiments/tier1_results/pub/timing.json` and the
            # paper's fallback timings predate this stage and need
            # regenerating before they are quoted again.
            clock.begin("isf_validate")
            self._recover_contract_config(result, dump, isf_json, config)
            self._record_validation(result, isf_json)
            result.isf_json = isf_json
            result.success = True
            return True
        # The sink goes across as-is, empty or not: an empty one here
        # means the scan above ran and found nothing, which is a
        # different fact from "nobody has scanned" and must not be
        # answered by re-running the most expensive step in the run.
        # Named the same on both legs for the same reason `kallsyms`
        # is: `isf_validate` and this one each appear at two call
        # sites, on branches that cannot both run, so one name still
        # means one stage in any given run.
        if ws8_already_tried:
            return False
        clock.begin("ws8_structural_recovery")
        return self._try_ws8_recovery(
            dump, arch, config, result, kallsyms_sink=ks_reports,
            deadline=clock,
            # Already swept, just above. WS8 merges the note again into
            # its own table; handing the list across is what keeps the
            # sweep to one per run.
            vmcoreinfo_candidates=no_btf_vmcoreinfo_candidates,
        )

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
        """
        if _kernel_predates_btf(result.kernel_version):
            logger.info(
                "No kernel-sized BTF candidate parsed; kernel %s predates BTF, not re-scanning",
                result.kernel_version,
            )
            return [], []
        clock.begin("btf_rescan")
        t0 = time.monotonic()
        # `exclude_offsets` pre-seeds the scanner's dedup set, so nothing
        # already tried comes back and no filter is needed here.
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
            dump, arch, config, result, kallsyms_sink=kallsyms_sink,
            vmcoreinfo_candidates=vmcoreinfo_candidates,
            deadline=deadline,
        )
        if isf_json is not None:
            # Structural recovery borrows no donor: it is a reconstruction.
            # WS8 infers `taint_flag` rarely, so the settle is normally a no-op.
            _seal_emitted_isf(dump, arch, result, isf_json, stamp_reconstructed_provenance)
            # Stamp first, then validate, so the dict that gets checked is
            # byte-for-byte the dict that gets emitted -- and so the dangling
            # check reads `reconstructed` and holds WS8 to authorship. This is
            # the third emission path and the one the check bites hardest on:
            # every type here was inferred rather than read, so there is no
            # donor to inherit an unresolvable reference from. It went
            # unvalidated while the other two were checked, which also left
            # `isf_validate` missing from `result.timings` on WS8 runs.
            self._record_validation(result, isf_json)
            result.isf_json = isf_json
            result.success = True
            return True
        return False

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

        Both WS8 entry points sit upstream of step 5, so on the corrupt-BTF
        branch no kallsyms scan has happened at all. The banner hints are the
        ones step 5 uses. The BTF offsets are worth passing too and are
        available precisely on this branch: a BTF blob that failed to *parse* is
        still a blob at a known offset, and on ARM64 with full physical KASLR it
        is a far stronger .rodata anchor than a page-cached banner copy.

        The `except Exception` is deliberately as broad as its sibling in
        `profile_selector._scan_live_kallsyms`, and for the same reason: this is
        a last-resort leg, and a scanner that raises must degrade it to "no
        symbols" rather than abort the run that was already the fallback.

        **It now carries the sibling's `except ScanTimeoutError: raise` arm,
        because it now carries a clock.** Until R163 nothing inside this `try`
        did: the call below passes no `link_frame_slide`, and
        `extract_and_deshift_kallsyms` took no deadline of its own, so no
        `ScanTimeoutError` could reach the broad arm. *deadline* changed that,
        so the narrow arm goes ahead of the broad one -- without it a run that
        reached its limit would return None here, emit a symbol-less profile,
        and report `timed_out` False: a wrong answer presented as a complete
        one. The rule is stated once in `errors.py` beside `ScanTimeoutError`:
        any broad handler placed around a scan the clock is passed to needs
        this arm.

        *deadline* is optional, and every production caller supplies the run's
        clock. It stays optional for the tests that drive this leg directly,
        and for any future caller that genuinely has no clock in scope.
        """
        t0 = time.monotonic()
        try:
            extraction = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                [sr.offset for sr in banner_scans(result)],
                # `BTFHint`s, so `KallsymsScanner` ranks kernel-sized blobs
                # ahead of program BTFs before it applies `MAX_BTF_HINTS`. This
                # leg used to hand over bare offsets and truncate in confidence
                # order, which on a dump whose eBPF program BTFs outscore the
                # vmlinux blob dropped the `.rodata` anchor this argument
                # exists to supply (R162).
                [
                    btf_hint(sr) for sr in result.scan_results
                    if sr.scanner_name == "btf"
                ],
                kernel_version=result.kernel_version or "",
                deadline=deadline,
                vmcoreinfo_note=vmcoreinfo_note_hint(result),
                **running_kernel_hints(result),
            )
        except ScanTimeoutError:
            # A deadline is not a scan failure; see this method's docstring.
            raise
        except Exception as exc:  # noqa: BLE001 - see docstring
            result.warnings.append(f"WS8 kallsyms scan failed: {exc}")
            logger.warning("WS8 kallsyms scan failed: %s", exc)
            return None
        finally:
            result.timings["ws8_kallsyms"] = time.monotonic() - t0

        if extraction.report is None:
            return None
        # Flag off, per `apply_report`'s own rule: this report's symbols are a
        # subset of the table `_ws8_symbol_table` hands to
        # `_check_and_omit_layout_anomalies`, so the anomalies are reported
        # there, once, and against the merged and aliased table rather than
        # this pre-merge one. An anomaly vmcoreinfo goes on to repair is then
        # not reported at all, which is the right answer.
        apply_report(result, extraction.report)
        return extraction.report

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
        reason given in `_scan_kallsyms_for_ws8`.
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
        # Deliberately the last thing WS8 does, and the reason the scan is
        # deferred all the way down here rather than run in `_try_ws8_recovery`:
        # `_ws8_structural_recovery` has two early exits above this call, and on
        # a branch where nothing has scanned yet an eager scan would pay for a
        # full-dump pass and then discard it on the leg most likely to abstain.
        # `already_reported` has to name what was actually warned about, not
        # what the report merely contains. The two paths this method scans for
        # itself leave `apply_report`'s flag off, so their anomalies are still
        # unreported here and the layout check below must report them. Only the
        # sink arrives pre-reported: `profile_selector._scan_live_kallsyms`
        # warns as it de-shifts, unconditionally, because on the donor-success
        # leg no layout check runs afterwards and it cannot know which leg it
        # is feeding.
        already_reported: frozenset[str] = frozenset()
        if kallsyms_sink is None:
            kallsyms = self._ws8_kallsyms_from_scan_results(result, arch)
            if kallsyms is None:
                kallsyms = self._scan_kallsyms_for_ws8(
                    dump, arch, config, result, deadline=deadline
                )
        else:
            kallsyms = kallsyms_sink[0] if kallsyms_sink else None
            if kallsyms is not None:
                already_reported = frozenset(a.symbol for a in kallsyms.anomalies)
        if kallsyms is None or not kallsyms.symbols:
            result.warnings.append(
                "WS8: no kallsyms symbols recovered, so the emitted profile "
                "carries no symbol table and Volatility will not load it."
            )
            return {}

        symbols = dict(kallsyms.symbols)
        aliased = _apply_symbol_aliases(symbols, arch)
        self._merge_vmcoreinfo(
            result, dump, arch, config, symbols, aliases=aliased,
            # See `_merge_vmcoreinfo`'s `candidates` parameter. None on the
            # corrupt-BTF entry point, which has nothing swept yet.
            candidates=vmcoreinfo_candidates,
        )
        # Second pass, for the reason `_execute` runs one: the note can supply
        # `init_top_pgt` where kallsyms had none, and nothing but this aliasing
        # can ever supply `swapper_pg_dir`, which is a `#define` and emits no
        # symbol at any config.
        aliased.update(_apply_symbol_aliases(symbols, arch))
        result.metadata[SYMBOL_ALIASES_KEY] = aliased

        # Publish the run's conclusion, the way both other legs do. WS8's two
        # kallsyms entry points each call `apply_report`, which records the
        # de-shift's *reading* -- and on the corrupt-BTF entry point (called at
        # step 3, upstream of everything) nothing downstream ever turned that
        # reading into `KASLR_SHIFT_KEY`, so a WS8 run reported no slide even
        # when its kallsyms had measured one.
        #
        # Here rather than in the two entry points above, although the gap is
        # theirs: this is the one place all three ways of obtaining `kallsyms`
        # converge, so one call covers them without a second copy, and it is
        # downstream of the `_merge_vmcoreinfo` above -- which assigns
        # `result.vmcoreinfo` and is therefore what makes the second rung
        # answerable at all. Published from an entry point instead, the call
        # would `setdefault` an assumed zero and lock out the note that arrives
        # eight lines later.
        #
        # `setdefault` inside makes this a no-op on the no-BTF branch, which
        # published at its own step 5 before falling through to WS8.
        self._publish_kaslr_slide(result)

        return self._check_and_omit_layout_anomalies(
            result, dump, arch, symbols,
            classes=kallsyms.symbol_classes,
            already_reported=already_reported,
        )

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
        from pakunoda.research.research_type_table import ResearchTypeTable
        from pakunoda.research.runner import run_research
        from pakunoda.research.structural.field_mapper import FieldMapper
        from pakunoda.research.structural.type_labeler import TypeLabeler

        logger.info("WS8: attempting structural recovery (no BTF, no profile)")
        t0 = time.monotonic()

        ws8_context = ResearchContext(
            dump=dump,
            arch=arch,
            config=config,
            scan_results=list(result.scan_results),
            banner_bytes=result.banner_bytes,
            kernel_version=result.kernel_version,
        )
        # Carry forward prior research results.
        for r in result.research_results:
            ws8_context.prior_research.setdefault(r.algorithm_name, []).append(r)

        ws8_results = run_research(ws8_context)
        result.research_results.extend(ws8_results)

        # Collect FieldProber and ProfileHMM discovered types.
        fp_types: dict[str, dict[str, Any]] = {}
        hmm_types: dict[str, dict[str, Any]] = {}
        for r in ws8_results:
            if r.algorithm_name == "field_prober" and r.discovered_types:
                fp_types.update(r.discovered_types)
            elif r.algorithm_name == "profile_hmm" and r.discovered_types:
                hmm_types.update(r.discovered_types)

        if not fp_types and not hmm_types:
            logger.warning("WS8: no types recovered from structural analysis or HMM")
            result.warnings.append("WS8 structural recovery found no types")
            result.timings["ws8_structural_recovery"] = time.monotonic() - t0
            return None

        # TypeLabeler: match anonymous chains to HMM names.
        labeled = TypeLabeler().label(fp_types, hmm_types)

        # FieldMapper: assign real field names from conservation data.
        mapped, field_overrides = FieldMapper().map_fields(labeled)

        rtt = ResearchTypeTable(mapped, field_name_overrides=field_overrides)
        if not rtt.structs:
            logger.warning("WS8: ResearchTypeTable produced no structs")
            result.timings["ws8_structural_recovery"] = time.monotonic() - t0
            return None

        symbols = self._ws8_symbol_table(
            dump, arch, config, result, kallsyms_sink,
            vmcoreinfo_candidates=vmcoreinfo_candidates,
            deadline=deadline,
        )

        generator = ISFGenerator(
            btf_table=rtt,
            arch=arch,
            symbols=symbols,
            banner_bytes=result.banner_bytes,
            kernel_release=result.kernel_version,
        )
        type_store = generator.generate()
        _publish_vol3_compat_tombstones(result, generator)
        isf_dict = type_store.to_isf_dict()

        # Whole-leg, and it now nests `vmcoreinfo` and -- on the corrupt-BTF
        # branch -- `ws8_kallsyms`, both of which record their own key. A reader
        # summing `STAGE_ORDER` must not add those to this one, the way `total`
        # already must not be added to anything. Note also that the same
        # kallsyms scan is booked under `no_btf_live_kallsyms` on the no-BTF
        # branch, because there it is the donor attempt that pays for it.
        result.timings["ws8_structural_recovery"] = time.monotonic() - t0
        result.metadata["ws8_recovery"] = True
        result.warnings.append(
            f"WS8: Structural recovery produced {len(rtt.structs)} types and "
            f"{len(symbols)} symbols. Layouts are approximate."
        )
        logger.info(
            "WS8: structural recovery produced %d types and %d symbols in %.1fs",
            len(rtt.structs), len(symbols), time.monotonic() - t0,
        )
        return isf_dict

    # NOTE: The following methods have been extracted to separate modules:
    # - init_task finding/synthesis: pakunoda.init_task
    # - data symbol synthesis: pakunoda.data_symbols
    # - profile selection: pakunoda.profile_selector
