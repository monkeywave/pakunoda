"""Emitting a profile: seal, validate, judge Vol3 loadability, probe, commit.

The steps every emitting leg (BTF, vmcoreinfo, layout, donor, WS8) ends on:
`_seal_emitted_isf` settles counts read from the image and stamps provenance,
`_record_validation` validates the document and judges loadability, and the
exact-metadata legs share the `_accept_synthesized_profile` tail, so they
cannot drift in what "accepted" means.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.checks import Finding, Severity
from pakunoda.errors import MemoryAccessError, PakunodaError
from pakunoda.generators.isf_validator import (
    ValidationResult,
    Verdict,
    document_plugin_readiness,
    isf_pointer_size,
    validate_isf,
)
from pakunoda.pipeline_stages.provenance import stamp_reconstructed_provenance
from pakunoda.pipeline_stages.result import (
    VOL3_LOAD_GATE_CONTRACTS,
    PipelineResult,
    Vol3Loadability,
    _broken_gate,
    _surface_findings,
)
from pakunoda.pipeline_stages.vmcoreinfo import (
    _agreed_contract_config,
    _contract_config_would_settle,
    _report_vmcoreinfo_layout,
)
from pakunoda.profile_probe import probe_profile
from pakunoda.profile_selector import settled_banner_phys
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.taint_flags_settle import retract_taint_flags, settle_dump_taint_flags

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.type_store import TypeStore
    from pakunoda.profile_probe import ProbeVerdict


def assess_vol3_loadability(
    isf: dict[str, Any],
    validation: ValidationResult,
    arch: str | None = None,
) -> Vol3Loadability:
    """Judge whether Volatility 3 can load `isf`, given its already-run checks.

    *arch* is the run's architecture: two of the stacker gate's page-table
    answers are x86_64-only, and without it a gate failure would name them on
    aarch64. Takes *validation* rather than re-running the multi-second schema
    check every emitting leg has already paid for.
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


def _finalize_emitted_isf(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: PipelineResult,
    isf: dict[str, Any],
) -> None:
    """Settle what the emitted *isf* must measure from the image, pre-stamp.

    Runs just before the provenance stamp (`_seal_emitted_isf`), so the stamp
    records what the emitted dict carries: `taint_flags`'s element count, read
    from the image (or 0) because a donor's count belongs to the donor's build.
    The pointer width falls back to the ISF's own ``pointer`` type. An earlier
    leg's record is retracted first, so it cannot reach this leg's profile.
    """
    retract_taint_flags(result)
    pointer_size = arch.pointer_size if arch is not None else isf_pointer_size(isf)
    if pointer_size is None:
        pipeline_logger.debug("taint_flags: no pointer width known; count left unsettled")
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


#: The `Finding.check` name given to a message that arrived without a `Finding`.
UNATTRIBUTED_VALIDATION_CHECK = "isf.unattributed"


def _validation_findings(validation: ValidationResult) -> list[Finding]:
    """The findings to surface for *validation*, robust to a hand-built result.

    `validate_isf` files every message as a `Finding` too, so its ``findings``
    are returned as they are. A `ValidationResult` built by hand with only
    ``errors`` / ``warnings`` would otherwise surface nothing; its messages are
    synthesized into findings instead -- errors first, then warnings.
    """
    if validation.findings or not (validation.errors or validation.warnings):
        return validation.findings
    return [
        Finding(UNATTRIBUTED_VALIDATION_CHECK, severity, message)
        for severity, messages in (
            (Severity.ERROR, validation.errors),
            (Severity.WARNING, validation.warnings),
        )
        for message in messages
    ]


def _record_validation(
    result: PipelineResult,
    isf: dict[str, Any],
    *,
    check_schema: bool = True,
    validation: ValidationResult | None = None,
    loadability: Vol3Loadability | None = None,
) -> None:
    """Run ISF validation, surface it, and judge Vol3 loadability.

    The loadability judgement lives here, where a `ValidationResult` is already
    in hand, so the verdict is a property of the result that every front end
    (CLI, Volatility adapter, harnesses) reads alike. A leg that already
    validated or judged the profile passes *validation* / *loadability* in, so
    neither the multi-second schema check nor the judgement is repeated.

    The vmcoreinfo layout report runs after the judgement and never feeds it: a
    contradiction it finds cannot withdraw a profile (see `core.vmcoreinfo_layout`).
    """
    t0 = time.monotonic()
    if validation is None:
        validation = validate_isf(isf, check_schema=check_schema)
    result.timings["isf_validate"] = time.monotonic() - t0
    _surface_findings(result, _validation_findings(validation))
    if loadability is None:
        loadability = assess_vol3_loadability(isf, validation, result.measured_arch)
    result.loadability = loadability
    _report_vmcoreinfo_layout(result, isf)


def _unready_plugins(isf: dict[str, Any], arch: str, plugins: tuple[str, ...]) -> tuple[str, ...]:
    """One line per required plugin whose contract the document does not satisfy."""
    return tuple(
        f"{report.plugin} contract unmet: "
        + ", ".join(item.name for item in report.required_missing)
        for report in document_plugin_readiness(isf, arch=arch)
        if report.plugin in plugins and report.required_missing
    )


@dataclass(frozen=True)
class _JudgedProfile:
    """A synthesized candidate after sealing, validation, loadability and the probe.

    Nothing here is recorded on the result yet: the callers decide what the
    verdicts mean (`_accept_synthesized_profile` gates on all three,
    `vmcoreinfo_leg._try_vmcoreinfo_types_blind` on loadability alone) and then
    `_commit_synthesized_profile` the same way.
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


def _accept_synthesized_profile(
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

    The tail the vmcoreinfo and layout legs share: the stamped (emitted) dict
    must pass schema and Vol3 loadability, and the structural probe must not
    contradict it. Returns None on acceptance, with *result* holding the store,
    ISF, validation and *provenance* under *provenance_key*; otherwise the
    reason, with only the probe verdict under *probe_key*.

    *init_task_phys* is a physical ``init_task`` the leg placed and self-tested;
    it outranks the banner delta, which can land on a stale image copy.
    *required_plugins* are contracts the document must also satisfy.
    """
    judged = _judge_synthesized_profile(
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
    _commit_synthesized_profile(result, store, judged, provenance_key, provenance)
    return None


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
    result: PipelineResult,
    store: TypeStore,
    judged: _JudgedProfile,
    provenance_key: str,
    provenance: dict[str, Any],
) -> None:
    """Make *judged* the run's profile: store, ISF, validation, provenance, success."""
    result.type_store = store
    result.metadata[provenance_key] = provenance
    _record_validation(
        result, judged.isf, validation=judged.validation, loadability=judged.loadability
    )
    result.isf_json = judged.isf
    result.success = True


def _accept_profile(
    result: PipelineResult,
    dump: MemoryDump,
    isf: dict[str, Any],
    config: PakunodaConfig,
) -> None:
    """Record the kernel's build options and the validation, then publish *isf*."""
    _recover_contract_config(result, dump, isf, config)
    _record_validation(result, isf)
    result.isf_json = isf
    result.success = True


def _recover_contract_config(
    result: PipelineResult,
    dump: MemoryDump,
    isf: Mapping[str, Any],
    config: PakunodaConfig,
) -> None:
    """Read the kernel's own build options, but only when they would settle something.

    `generators.isf_validator.document_plugin_readiness` reports a plugin
    BROKEN when a dereferenced symbol is missing, but a kernel built without the
    plugin's subject (``CONFIG_VT``, ``CONFIG_FB``) has nothing to fix; the
    image's ``CONFIG_IKCONFIG`` blob tells the two apart. The sweep costs
    seconds, so it runs only when `_contract_config_would_settle` and no earlier
    sweep left hits. Silent on failure: `PipelineResult.kernel_config` stays
    None, which excuses nothing.
    """
    if not _contract_config_would_settle(isf):
        return
    hits = [hit for hit in result.scan_results if hit.artifact_type == "kernel_config"]
    if not hits:
        t0 = time.monotonic()
        try:
            hits = list(KernelConfigScanner().scan(dump, None, config))
        except (MemoryAccessError, PakunodaError) as exc:
            pipeline_logger.info("contract config unavailable: %s", exc)
            return
        finally:
            result.timings["contract_config"] = time.monotonic() - t0
    recovered = _agreed_contract_config(hits, result.kernel_version)
    if recovered:
        result.kernel_config = recovered
        pipeline_logger.info("Recovered build options from the kernel's own config: %s", recovered)
