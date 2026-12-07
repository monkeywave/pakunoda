"""The discovery wave and the banner proximity revalidation.

The banner and DTB scans, the architecture evidence cascade they feed (the
cheap tier, then the whole-image escalation tier), and the later check that
the selected banner is not isolated from the BTF and kallsyms anchors. The
banner selection helpers live in `pipeline_stages.discovery`; the rungs
themselves are `arch.claims`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, banner_local_regions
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
from pakunoda.errors import MemoryAccessError
from pakunoda.pipeline_stages.discovery import (
    _adopt_best_banner,
    _arch_verdict_block,
    _bind_cascade_arch,
    _distinct_config_readings,
    _isolated_banner_switch,
    _publish_arch_caveats,
    _resolve_explicit_arch,
    _revalidation_candidates,
    _select_translated_banner,
    _switch_to_closer_banner,
    _symbol_banner_phys_candidates,
)
from pakunoda.pipeline_stages.keys import ARCH_VERDICT_KEY
from pakunoda.recovery.utsname import carve_utsname
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.evidence import ArchClaim, ArchVerdict
    from pakunoda.config import PakunodaConfig

    # `_RunClock` satisfies this structurally; helpers that only forward a
    # clock to a scanner are typed against the one method a scanner may use.
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.pipeline_stages.result import PipelineResult


def _discovery_wave(
    dump: MemoryDump,
    config: PakunodaConfig,
    result: PipelineResult,
    deadline: Deadline | None = None,
) -> ArchDefinition | None:
    """Run the discovery scanners (banner, DTB) and bind the architecture.

    The order of precedence is a user-named ``--arch``, the best banner, the
    evidence cascade (`_resolve_arch_evidence`), then the x86_64 fall-through.
    The banner scan always runs (it sets ``kernel_version`` and
    ``banner_bytes``); the DTB scan runs where `DTBScanner.can_run` allows.
    *deadline* is only `Scanner.scan`'s entry check, so it bounds when the
    scanners start, not how long `MemoryDump.scan_pattern` runs. The caveats
    are published last, for the architecture actually bound.
    """
    arch = _resolve_explicit_arch(config)
    banner_results = LinuxBannerScanner().scan(dump, arch, config, deadline)
    result.scan_results.extend(banner_results)
    arch = _adopt_best_banner(result, banner_results, arch)
    dtb_scanner = DTBScanner()
    if dtb_scanner.can_run(dump, arch):
        result.scan_results.extend(dtb_scanner.scan(dump, arch, config, deadline))
    verdict = _resolve_arch_evidence(dump, config, banner_results, result)
    bound = _bind_cascade_arch(result, arch, verdict)
    _publish_arch_caveats(result, bound)
    return bound


def _resolve_arch_evidence(
    dump: MemoryDump,
    config: PakunodaConfig,
    banner_results: list[ScanResult],
    result: PipelineResult,
) -> ArchVerdict:
    """Resolve the architecture from evidence, and record how.

    The cheap tier always runs (an ELF header, the banner, banner-local
    windows); the whole-image `_escalation_claims` only when `needs_escalation`
    says the cheap verdict cannot settle it, and the recorded
    ``needs_escalation`` keeps that cheap-tier meaning. Runs before the x86_64
    fall-through, so the verdict is evidence about the image. *banner_results*
    is the ranked local list, not `result.scan_results`. Records the verdict
    under `ARCH_VERDICT_KEY` but never touches ``result.warnings``, the
    corpus gate's baseline.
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


def _orientation_windows(
    dump: MemoryDump, hints: Sequence[int]
) -> tuple[tuple[bytes, ...], str | None]:
    """The banner-local windows the byte-order probes read, and why not.

    Reads go through `banner_local_regions`, clipped to ``physical_ranges``
    and split at gaps, so no window splices across a hole. A failed read's
    reason is returned; the caught set is narrow (`MemoryAccessError` covers
    `MemoryDump.read`'s `OutOfBoundsError`) so anything else still raises.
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

    The ``IKCFG_ST`` sweep and the utsname carve (identity only, no
    *locate_static* sweep) each read the whole image. Every config blob speaks
    for itself and `resolve_architecture` settles disagreement as a declining
    tie; *banner* lets `claim_from_kernel_config` decline a blob naming another
    kernel. *sink* receives the config hits so `_emit._recover_contract_config`
    need not sweep again.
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


#: How far the selected banner may sit from every BTF and kallsyms anchor
#: before `_revalidate_banner_proximity` calls it isolated. Not derived; the
#: largest banner-to-kallsyms distance seen is 6.6 MiB on x86_64 (measurement
#: ``banner_to_kallsyms``).
_BANNER_ISOLATION_RADIUS = 128 * 1024 * 1024  # 128 MB


def _revalidate_banner_proximity(
    result: PipelineResult,
    btf_results: list[ScanResult],
    kallsyms_results: list[ScanResult],
    *,
    symbols: Mapping[str, int] | None = None,
    arch: ArchDefinition | None = None,
    kaslr_shift: int = 0,
) -> None:
    """Re-select the banner when it is isolated from the BTF and kallsyms anchors.

    A symbol table that names ``linux_banner`` settles it first: a candidate
    at that VA's translated physical offset is the ``.rodata`` copy and is
    selected outright, because proximity loses to page-cached copies beside a
    second BTF blob. Otherwise, if the selected banner (`result.banner_phys`)
    is more than `_BANNER_ISOLATION_RADIUS` from every anchor and another
    candidate is closer, that one is adopted with a warning. Once the running
    kernel's note named a release, only that release's hits are candidates.
    ``result.scan_results`` is never reordered.
    """
    banner_candidates = _revalidation_candidates(result)
    if len(banner_candidates) < 2:
        return  # nothing to revalidate

    translated = _symbol_banner_phys_candidates(
        result, kallsyms_results, symbols or {}, arch, kaslr_shift
    )
    if _select_translated_banner(result, banner_candidates, translated):
        return

    anchors = [sr.offset for sr in btf_results] + [sr.offset for sr in kallsyms_results]
    switch = _isolated_banner_switch(result, banner_candidates, anchors, _BANNER_ISOLATION_RADIUS)
    if switch is not None:
        _switch_to_closer_banner(result, *switch)
