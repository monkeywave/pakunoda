"""The pipeline's output record and its Volatility-loadability verdict.

`pakunoda.pipeline` re-exports every name.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.checks import CheckContext, Severity, run_checks
from pakunoda.core.deshift import adopted_kaslr_shift
from pakunoda.errors import (
    MemoryAccessError,
    PakunodaError,
    ScanCancelledError,
    ScanTimeoutError,
)
from pakunoda.forced_recovery import ForcedRecoveryLedger

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.checks import Check, Finding
    from pakunoda.core.dump_viability import DumpViability
    from pakunoda.core.layout_claims import LayoutClaim
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.type_store import TypeStore
    from pakunoda.core.vmcoreinfo import RunningKernelNote, VMCoreinfoFacts
    from pakunoda.generators.isf_validator import PluginReadiness
    from pakunoda.init_task import InitTaskResult
    from pakunoda.paging_root import PagingResult
    from pakunoda.recovery.hardware_anchors import AnchorResult
    from pakunoda.recovery.kcrctab import KcrctabFacts
    from pakunoda.recovery.kernel_tables import BugTableFacts, TracepointFacts
    from pakunoda.recovery.ksymtab import KsymtabFacts
    from pakunoda.recovery.system_map import SystemMapFacts
    from pakunoda.research.base import ResearchResult
    from pakunoda.symbol_synthesis.post_merge import PostMergeContext


#: The two `vol3_contract` entries that name no plugin: the gates Volatility
#: passes *before* any plugin code runs. `LinuxKernelIntermedSymbols.__init__`
#: calls `set_type_class` for each required type and raises when one is absent,
#: so the symbol table never constructs; `automagic.LinuxStacker` decides the DTB
#: and KASLR shift, so a profile it cannot satisfy yields no layer and no rows.
#: These alone decide whether a profile is *loadable*; every other contract in
#: `PLUGIN_CONTRACTS` names one plugin and a BROKEN verdict there is local to it.
VOL3_LOAD_GATE_CONTRACTS: frozenset[str] = frozenset(
    {
        "volatility3.LinuxKernelIntermedSymbols",
        "volatility3.automagic.LinuxStacker",
    }
)


@dataclass(frozen=True)
class BrokenGate:
    """One pre-plugin Volatility gate this profile fails, and its first gap.

    Only the first gap is carried because the prose that quotes it has room for
    one; the full list is in the ``--json`` payload under ``plugin_readiness``.
    `missing_count` tells the reader whether it is the only problem.
    """

    contract: str
    missing_count: int
    first_missing: str


@dataclass(frozen=True)
class Vol3Loadability:
    """Whether Volatility 3 can load a finished profile *at all*.

    Not a quality score: a profile passes when Volatility will construct a
    symbol table from it and build a layer over the dump; per-plugin coverage
    is `document_plugin_readiness`'s question. Only a BROKEN gate counts
    against a profile. A DEGRADED constructor contract (optional types
    missing) is what a working profile can carry -- a donor-leg profile can be
    DEGRADED and still give a correct Vol3 `pslist`.
    """

    #: `validate_isf(...).is_valid`: schema 6.2.0 conformance *and* the
    #: structural checks. Kept as one flag because both fail the same way for
    #: the user -- Volatility refuses the document -- and `reason` tells them
    #: apart by the error text.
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

        Both causes are spelled out when both apply, because they have
        different fixes: a malformed document is a generator bug, a broken gate
        is a missing type.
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


def blocking_verdict(loadability: Vol3Loadability | None) -> Vol3Loadability | None:
    """The verdict that makes a profile unusable, or ``None`` when none does.

    ``None`` in (*not assessed*, e.g. a hand-built `PipelineResult`) maps to
    ``None`` out: absent evidence is not a defect. Every emitting leg assesses
    it (`emit._record_validation`). Lives in this light module so the CLI and
    both Volatility 3 front ends share one rule without importing ``click``.
    """
    if loadability is None or loadability.loadable:
        return None
    return loadability


@dataclass
class PipelineResult:
    """Result of a complete extraction pipeline run.

    `pakunoda.extract_isf` returns one for every run, including runs that stop
    early. The attributes below are the ones a library consumer reads; the
    remaining fields record intermediate findings for the CLI and reports.

    Attributes:
        success: The run produced an ISF document. Not the same as "usable":
            check `loadability` too.
        isf_json: The ISF document as a dict, or None.
        errors: Why the run failed or declined, in prose. A caller's cancel
            starts with ``"Cancelled by the caller"``.
        warnings: Non-fatal findings.
        timed_out: The run passed its ``timeout_s`` deadline.
        cancelled: The caller's ``cancel`` predicate stopped the run.
        kernel_version: Release string from the banner, e.g.
            ``"5.15.0-173-generic"``.
        banner_bytes: The chosen ``linux_banner`` bytes.
        architecture: The resolved `ArchDefinition` (see `measured_arch`).
        loadability: Whether Volatility 3 can load the profile at all, or
            None when not assessed.
        init_task: ``init_task`` as the run placed it (``phys``,
            ``va_to_pa_delta``, link-frame ``va``), or None. Report only.
        paging: The kernel page-table root as a `PagingResult`, or None.
            Report only.
        metadata: Free-form per-step details keyed by name. Not a stable
            schema.
        timings: Seconds spent per stage.
        validation_findings: One `pakunoda.checks.Finding` per
            ``"Validation: "`` line in `errors` and `warnings`, in the order
            the lines were surfaced; findings accumulate across every
            validation the run performed. Built-in checks are named ``isf.*``;
            any other name is a caller check passed to `pakunoda.extract_isf`,
            which is advisory (never touches ``success``). Empty when nothing
            was validated.
    """

    #: The pipeline reached an emitting leg and produced an ISF document.
    #: Deliberately NOT "the profile is usable" (see `loadability`): an unusable
    #: profile is still written, since it is a research artifact, and the
    #: Volatility adapter and experiment scripts read this flag as "is there a
    #: profile here".
    success: bool = False
    isf_json: dict[str, Any] | None = None
    type_store: TypeStore | None = None
    scan_results: list[ScanResult] = field(default_factory=list)
    architecture: ArchDefinition | None = None
    kernel_version: str | None = None
    banner_bytes: bytes | None = None
    #: Physical offset of the scan hit ``banner_bytes`` was taken from. A stale
    #: page-cache copy can be byte-identical to the kernel's ``.rodata`` banner,
    #: so the bytes alone cannot say which copy was chosen. None when the
    #: pipeline selected no banner; readers then fall back to byte matching.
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
    #: option is off. See `emit._recover_contract_config`.
    kernel_config: dict[str, str] | None = None
    #: The running kernel's own vmcoreinfo note, read right after the banner
    #: scan when the banner scan found more than one release -- i.e. when RAM
    #: holds more than one kernel image and address order would otherwise
    #: pick between them. Steers the banner choice and the kallsyms search to
    #: the running kernel. None on every single-release dump. See
    #: `vmcoreinfo._settle_running_kernel`.
    running_kernel: RunningKernelNote | None = None
    #: The note whose ``SYMBOL(kallsyms_*)`` lines let the kallsyms scanner
    #: decode the table without searching for it. Unlike `running_kernel` it
    #: is settled on single-release dumps too, because it only points the
    #: scanner at tables and never re-ranks its search. See
    #: `vmcoreinfo._settle_kallsyms_directing_note`.
    kallsyms_directing_note: RunningKernelNote | None = None
    #: The vmcoreinfo sweep's candidates, memoised by `vmcoreinfo._scan_vmcoreinfo`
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
        `ARCH_AARCH64` are the same strings by construction, so this is just the
        name, or None when no architecture was resolved.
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
    #: True once `table_carves._carve_hardware_anchor` has swept this run, whatever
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
    #: None when the leg never ran. See `layout_stage._try_layout_types`.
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
    #: `emit._record_validation`, so every leg that emits an ISF also
    #: judges it.
    #:
    #: `None` means *not assessed*, which is not the same as unusable and must
    #: not be reported as one: a hand-built `PipelineResult` (a test double, a
    #: third-party driver) carries no evidence either way, and manufacturing a
    #: failure out of absent evidence is the mistake `PluginReadiness`
    #: separates `indeterminate` from `missing` to avoid.
    loadability: Vol3Loadability | None = None
    #: The run reached the structural-recovery leg, found it switched off, and
    #: was otherwise eligible (``--research`` absent, an architecture resolved).
    #: Set by `ws8_leg._try_ws8_recovery`, the single guard both entry points
    #: pass, so the CLI can mention the leg without matching error prose. Not
    #: "this would have worked": the leg is unvalidated end-to-end. Absent from
    #: every ``--json`` payload, since it is operator advice, not a finding.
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
    #: The caller's ``cancel`` predicate stopped the run at a checkpoint. The
    #: reason is also in `errors`; like `timed_out`, a flag so a caller need not
    #: match prose, and absent from every ``--json`` payload for the same reason.
    cancelled: bool = False
    #: Per-tier answers of an ``extract --force-recovery`` run, collected before
    #: gap-fill and reported under `FORCED_RECOVERY_CROSSCHECK_KEY`. Empty, and
    #: so a no-op that reports nothing, on every run that forced nothing.
    forced_recovery: ForcedRecoveryLedger = field(default_factory=ForcedRecoveryLedger)
    #: ``init_task`` as this run placed it: ``phys``, ``va_to_pa_delta`` (runtime
    #: VA minus phys) and ``va`` in the link frame. The synthesis' own anchor,
    #: else the post-merge tiers' (`post_merge_anchor`), else the table's
    #: ``init_task`` validated in place, else the layout leg's placement.
    #: Library surface only -- nothing in the run reads it back. None when the
    #: run placed no ``init_task`` (e.g. the donor and WS8 legs).
    init_task: InitTaskResult | None = None
    #: The kernel page-table root (DTB) proven against `init_task`, its paging
    #: depth and where the depth came from -- see `pakunoda.paging_root`.
    #: Computed once, after the symbol tiers, from the run's own table and
    #: note; it reports and is never fed back into the profile, so the ISF is
    #: the same with or without it. None when `init_task` is None or the table
    #: names no root.
    paging: PagingResult | None = None
    #: The findings of the validation recorded for the published profile, then
    #: those of any caller checks. Each emitting leg records its validation just
    #: before publishing ``isf_json``, so the record replaces any earlier one and
    #: these are always the findings of the profile in ``isf_json``.
    #: Set by `emit._record_validation` and `_run_user_checks`.
    validation_findings: list[Finding] = field(default_factory=list)

    @property
    def kaslr_shift(self) -> int | None:
        """The virtual KASLR slide the run adopted (runtime minus link VA), or None.

        None means no step published one -- distinct from a published ``0``.
        """
        return adopted_kaslr_shift(self.metadata)


def _broken_gate(report: PluginReadiness) -> BrokenGate:
    """The `BrokenGate` for one BROKEN gate contract's readiness *report*.

    A BROKEN verdict always carries at least one required gap, but
    the fallback keeps a contract-shape change from turning this
    into an IndexError inside the error path of all places.
    """
    return BrokenGate(
        contract=report.plugin,
        missing_count=len(report.required_missing),
        first_missing=(
            str(report.required_missing[0]) if report.required_missing else "no item recorded"
        ),
    )


#: Prefix of every validation message surfaced in `PipelineResult.errors` / `warnings`.
VALIDATION_PREFIX = "Validation: "


def _surface_findings(result: PipelineResult, findings: Iterable[Finding]) -> None:
    """Record *findings* on *result* and surface each by severity, prefixed.

    The one surfacing path: every ``"Validation: "`` line in ``errors`` and
    ``warnings`` is appended here together with its `Finding`, so
    ``validation_findings`` backs exactly those lines, in order.
    """
    for finding in findings:
        result.validation_findings.append(finding)
        target = result.errors if finding.severity is Severity.ERROR else result.warnings
        target.append(VALIDATION_PREFIX + finding.message)


def _run_user_checks(result: PipelineResult, checks: Sequence[Check]) -> None:
    """Run the caller's *checks* over the published profile; advisory only.

    Skipped when there are no checks or no profile. Findings are surfaced like
    the built-in ones, but never touch ``success`` or ``loadability``; a check
    that raises becomes an ERROR finding (`pakunoda.checks.run_checks`). Checks
    receive a deep copy of the profile, so one that mutates it cannot change the
    returned ``isf_json`` after its loadability was judged.
    """
    if not checks or not result.success or result.isf_json is None:
        return
    started = time.monotonic()
    context = CheckContext(copy.deepcopy(result.isf_json), result.measured_arch)
    _surface_findings(result, run_checks(checks, context))
    result.timings["user_checks"] = time.monotonic() - started


def _record_run_failure(result: PipelineResult, exc: Exception) -> None:
    """Record why `Pipeline.run` stopped early; called from its ``except``.

    A timed-out run degrades exactly like a `PakunodaError` (a partial result
    with its reason recorded), plus the `timed_out` flag. A caller's cancel
    (`ScanCancelledError`, a `ScanTimeoutError` subclass) is tested first so it
    sets `cancelled` instead.
    """
    if isinstance(exc, ScanCancelledError):
        result.cancelled = True
        result.errors.append(str(exc))
        pipeline_logger.warning("Pipeline cancelled: %s", exc)
    elif isinstance(exc, ScanTimeoutError):
        result.timed_out = True
        result.errors.append(str(exc))
        pipeline_logger.error("Pipeline timed out: %s", exc)
    elif isinstance(exc, MemoryAccessError):
        result.errors.append(f"Fatal: {exc}")
        pipeline_logger.error("Pipeline aborted: %s", exc)
    elif isinstance(exc, PakunodaError):
        result.errors.append(str(exc))
        pipeline_logger.error("Pipeline error: %s", exc)
    else:
        result.errors.append(f"Unexpected error: {exc}")
        pipeline_logger.exception("Pipeline crashed")
