"""Discovery: the dump pre-flight, banner selection and the architecture records.

The viability pre-flight, the banner helpers that pick the running kernel's
banner (for `vmcoreinfo._settle_running_kernel` and
`discovery_wave._revalidate_banner_proximity`), the banner hints the BTF scan
widens around, and the JSON records the architecture cascade publishes. The
wave and the cascade that call the scanners live in `discovery_wave`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.arch.base import describe_capability_gaps
from pakunoda.arch.detection import configured_arch_for, detect_configured_arch_from_banner
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.core.dump_viability import assess_dump_viability
from pakunoda.core.translate import image_displaced_phys
from pakunoda.errors import ArchDetectionError, UnusableDumpError
from pakunoda.pipeline_stages.kaslr import _usable_note_image_delta
from pakunoda.pipeline_stages.keys import ARCH_CAVEATS_KEY
from pakunoda.profile_selector import banner_scans
from pakunoda.scanners.kallsyms_scanner import (
    ANCHOR_PHYS_KEY,
    CONTRADICTS_RUNNING_KERNEL_KEY,
)
from pakunoda.scanners.linux_banner_scanner import banner_rank_key

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition, Endianness
    from pakunoda.arch.evidence import ArchClaim, ArchVerdict
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.vmcoreinfo import RunningKernelNote
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult


def _check_dump_viability(
    dump: MemoryDump, config: PakunodaConfig, result: PipelineResult, clock: _RunClock
) -> None:
    """Raise `UnusableDumpError` when the dump holds no memory content.

    A capture whose read path failed still has the right size and range, so
    later stages would report a missing artifact instead of an empty file.
    Real dumps answer in milliseconds; only a one-repeated-page dump is read
    to the end.
    """
    if not config.skip_viability_check:
        # Its own timing boundary: on the one-repeated-page dump it exists
        # to catch, the pre-flight is a full pass over the file.
        clock.begin("viability")
        result.viability = assess_dump_viability(dump)
        if not result.viability.is_viable:
            assert result.viability.reason is not None
            raise UnusableDumpError(result.viability.reason)


def _symbol_banner_phys_candidates(
    result: PipelineResult,
    kallsyms_results: Sequence[ScanResult],
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kaslr_shift: int,
) -> set[int]:
    """Every physical offset the symbol table's ``linux_banner`` translates to.

    Two independent translations: `image_displaced_phys` anchored on each
    kallsyms table the scan located and the table names (slide-free, since
    both halves of a pair come from one decode), and the note's image delta
    (`_usable_note_image_delta`) applied to the re-shifted runtime VA. A set,
    because anchors need not agree; the caller decides which offsets hold a
    banner. Empty when ``linux_banner`` is absent or zero.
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


def _warn_if_not_running_kernel_table(result: PipelineResult, table: ScanResult) -> None:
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
    pipeline_logger.warning("%s", message)
    result.warnings.append(message)


def _best_banner_for_release(banners: Sequence[ScanResult], release: str) -> ScanResult | None:
    """The best-ranked banner hit reporting *release*, or None."""
    matching = [
        banner for banner in banners if str(banner.metadata.get("kernel_version", "")) == release
    ]
    return max(matching, key=banner_rank_key, default=None)


def _adopt_running_kernel_banner(
    result: PipelineResult, note: RunningKernelNote, chosen: ScanResult
) -> None:
    """Make the running kernel's banner the selected one, and say so."""
    pipeline_logger.info(
        "Running kernel is %s per its vmcoreinfo note at %#x; banner "
        "re-selected from %#x (%s) to %#x",
        note.osrelease,
        note.note_phys,
        result.banner_phys or 0,
        result.kernel_version,
        chosen.offset,
    )
    result.warnings.append(
        f"Running kernel is {note.osrelease} per its vmcoreinfo note at "
        f"{note.note_phys:#x}; RAM also holds another kernel image "
        f"({result.kernel_version}), whose banner was set aside"
    )
    _select_banner(result, chosen, note.osrelease)


def _revalidation_candidates(result: PipelineResult) -> list[ScanResult]:
    """The banner hits the proximity revalidation may choose between, in scan order.

    Every hit, unless `vmcoreinfo._settle_running_kernel` found the running
    kernel's note: then only that release's hits, so revalidation can move
    between copies of the running kernel's banner but never to another image's.
    """
    banners = banner_scans(result)
    note = result.running_kernel
    if note is None:
        return banners
    return [sr for sr in banners if str(sr.metadata.get("kernel_version", "")) == note.osrelease]


def _current_banner(result: PipelineResult, candidates: Sequence[ScanResult]) -> ScanResult:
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
    """The architecture to bind once the running kernel's banner was adopted.

    The banner carries build facts, not only the port (an i386 ``-686-pae``
    kernel beside a cached ``-686`` image), so *arch* is re-read from the
    adopted banner -- but only when it is what the set-aside banner read; a
    user's ``--arch`` or a cascade answer is not the banner's to revise. Safe
    this early: only the vmcoreinfo sweep and note selection used *arch*, and
    both answer alike for two configurations of one port.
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
    pipeline_logger.warning("%s", message)
    result.warnings.append(message)
    _publish_arch_caveats(result, adopted)
    return adopted


def _banner_arch(banner: ScanResult) -> ArchDefinition | None:
    """The configured architecture *banner*'s text states, as discovery reads it."""
    return detect_configured_arch_from_banner(str(banner.metadata.get("banner_text", "")))


def _adopt_banner(
    result: PipelineResult, previous: ScanResult, chosen: ScanResult, reason: str
) -> None:
    """Make *chosen* the selected banner and record why it replaced *previous*."""
    _select_banner(result, chosen, str(chosen.metadata.get("kernel_version", "")))
    result.warnings.append(
        f"banner revalidation: banner re-selected from {previous.offset:#x} "
        f"to {chosen.offset:#x} ({reason})"
    )


def _select_banner(result: PipelineResult, chosen: ScanResult, kernel_version: str) -> None:
    """Make *chosen* the run's selected banner, reporting *kernel_version*."""
    result.banner_bytes = chosen.data
    result.banner_phys = chosen.offset
    result.kernel_version = kernel_version


def btf_banner_hints(result: PipelineResult) -> list[int]:
    """Banner addresses the BTF scanner widens its search around.

    Only the running release's hits (`running_release_banner_phys`) once its
    note is known: the scanner stops at the first kernel-sized candidate near
    any hint, so a hint at another image would let that image's BTF in.
    """
    running = running_release_banner_phys(result)
    if running:
        return running
    return [sr.offset for sr in banner_scans(result)]


def running_release_banner_phys(result: PipelineResult) -> list[int]:
    """Every banner hit of the running release, the selected copy first; [] without a note.

    All of them: byte-identical copies also sit in the printk buffer and the
    page cache, and rank cannot always tell which is the ``.rodata`` one, so
    keeping one could aim the BTF search (and `rank_btf_candidates`) away from
    the real ``.BTF``. Every copy is of the running release, so none lets
    another image's BTF in. The rest follow in rank order.
    """
    note = result.running_kernel
    if note is None:
        return []
    matching = sorted(
        (
            sr
            for sr in banner_scans(result)
            if str(sr.metadata.get("kernel_version", "")) == note.osrelease
        ),
        key=banner_rank_key,
        reverse=True,
    )
    # Stable: the selected copy moves to the front, the rest keep rank order.
    matching.sort(key=lambda sr: sr.offset != result.banner_phys)
    offsets = [sr.offset for sr in matching]
    if not offsets and result.banner_phys is not None:
        offsets = [result.banner_phys]
    return offsets


def _resolve_explicit_arch(config: PakunodaConfig) -> ArchDefinition | None:
    """The architecture the user named, or None when they asked for auto."""
    if config.arch == "auto":
        return None
    arch = get_arch(config.arch)
    if arch is None:
        raise ArchDetectionError(
            f"Unknown architecture: {config.arch}. Supported: {', '.join(list_archs())}"
        )
    return arch


def _endianness_word(endianness: Endianness | None) -> str | None:
    """The byte order as the word ``little``, never the format character ``<``.

    ``str(Endianness.LITTLE)`` is the word where ``.value`` is the struct
    format prefix; the cascade's decline prose spells it as the word too.
    """
    return str(endianness) if endianness is not None else None


def _arch_claim_record(claim: ArchClaim) -> dict[str, Any]:
    """One rung's answer, as JSON-native primitives. See `ARCH_VERDICT_KEY`.

    `evidence` is copied into a list so the record equals its own JSON
    round trip (a tuple reads back as a list).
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


def _kernel_config_options(found: ScanResult) -> Mapping[str, str] | None:
    """The projected ``CONFIG_`` mapping a config scan carries, or None.

    `KernelConfigScanner` projected the blob to `ARCH_CONFIG_KEYS`, every key
    `read_kernel_config` consults. Only the container type is checked: the
    ``str`` keys and values are the producer's guarantee, recovered here from
    ``ScanResult.metadata``'s ``dict[str, object]``.
    """
    options = found.metadata.get("arch_config")
    return options if isinstance(options, dict) else None


def _kernel_config_version(found: ScanResult) -> str | None:
    """The kernel version a config scan's own preamble named, or None.

    `KernelConfigScanner` lifted it from the ``# Linux/... Kernel
    Configuration`` line. None when the blob had no preamble, which is not a
    disagreement: `claim_from_kernel_config` reads such a config unchanged.
    """
    version = found.metadata.get("config_kernel_version")
    return version if isinstance(version, str) else None


def _publish_arch_caveats(result: PipelineResult, arch: ArchDefinition) -> None:
    """Record what the architecture the run bound cannot do.

    Written under `ARCH_CAVEATS_KEY` even without gaps; not a warning, since
    ``warnings`` is a regression baseline. Gaps are for the default width (none
    is known yet); ``detail`` is the `repr`, as ``X86_32Arch(pae=True)`` shares
    `arch.registry.X86_32`'s name.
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

    *explicit_arch* is the ``--arch`` the operator named, recorded because no
    rung makes an EXPLICIT claim, so the verdict may read UNKNOWN beside a run
    that had an answer. *window_error* is always present (None when the
    windows were read) so the key set does not depend on the branch.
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


def _select_translated_banner(
    result: PipelineResult,
    banner_candidates: list[ScanResult],
    translated_phys: set[int],
) -> bool:
    """Select the banner candidate at a symbol-translated offset; True if one.

    Only an unambiguous match counts: none, or candidates at two different
    offsets, return False so the caller falls back to proximity. A scan hit
    at the exact offset suffices because the scanner validated every hit.
    """
    matches = [sr for sr in banner_candidates if sr.offset in translated_phys]
    matched_offsets = {sr.offset for sr in matches}
    if len(matched_offsets) != 1:
        _log_ambiguous_translated_banner(translated_phys, len(matched_offsets))
        return False
    chosen, previous = matches[0], _current_banner(result, banner_candidates)
    _adopt_translated_banner(result, chosen, previous)
    return True


def _log_ambiguous_translated_banner(translated_phys: set[int], matched: int) -> None:
    """Say why revalidation falls back to proximity, when ``linux_banner`` translated."""
    if translated_phys:
        pipeline_logger.info(
            "banner revalidation: linux_banner translates to phys %s, where %d banner "
            "candidates sit; falling back to proximity",
            ", ".join(f"{p:#x}" for p in sorted(translated_phys)),
            matched,
        )


def _adopt_translated_banner(
    result: PipelineResult, chosen: ScanResult, previous: ScanResult
) -> None:
    """Make *chosen*, at the translated offset, the run's banner."""
    pipeline_logger.info(
        "banner revalidation: selecting banner at phys %#x, the translated address of the "
        "symbol table's linux_banner (previous best %#x)",
        chosen.offset,
        previous.offset,
    )
    if result.banner_bytes != chosen.data:
        _adopt_banner(result, previous, chosen, "translated address of linux_banner")
    else:
        # Same bytes, possibly a different copy: only the offset moves,
        # and it is the offset every `settled_banner_phys` consumer anchors on.
        result.banner_phys = chosen.offset


def _distinct_config_readings(
    config_hits: Sequence[ScanResult],
) -> list[tuple[Mapping[str, str] | None, str | None]]:
    """Each distinct ``(options, preamble version)`` reading among *config_hits*.

    Page-cached copies of one config are one fact. Identical readings cannot
    disagree, so collapsing them cannot change a verdict, and it bounds the
    recorded block. The preamble version is part of the identity: a
    ``/boot/config-*`` for another build can project to identical keys.
    """
    readings: list[tuple[Mapping[str, str] | None, str | None]] = []
    for hit in config_hits:
        reading = (_kernel_config_options(hit), _kernel_config_version(hit))
        if reading not in readings:
            readings.append(reading)
    return readings


def _adopt_best_banner(
    result: PipelineResult,
    banner_results: list[ScanResult],
    arch: ArchDefinition | None,
) -> ArchDefinition | None:
    """Rank *banner_results*, make the best the run's banner, and read its arch.

    Sorts *banner_results* in place (``Scanner`` does not promise sorted
    results, though `LinuxBannerScanner` sorts by the same key);
    ``result.scan_results`` is not reordered. Returns *arch* unchanged when one
    was given or the banner names none.
    """
    if not banner_results:
        return arch
    banner_results.sort(key=banner_rank_key, reverse=True)
    best_banner = banner_results[0]
    banner_text = best_banner.metadata.get("banner_text", "")
    result.banner_bytes = best_banner.data
    result.banner_phys = best_banner.offset
    result.kernel_version = str(best_banner.metadata.get("kernel_version", ""))
    if arch is None:
        arch = _arch_named_by_banner(str(banner_text))
    return arch


def _arch_named_by_banner(banner_text: str) -> ArchDefinition | None:
    """The architecture *banner_text* names, logged when it names one.

    `detect_configured_arch_from_banner`, not `detect_arch_from_banner`: on a
    Debian IA-32 ``-pae``/``-bigmem`` banner it returns the `X86_32_PAE`
    instance, which makes `X86_32Arch.paging_format`'s PAE decline reachable.
    Elsewhere the two return the same object.
    """
    detected = detect_configured_arch_from_banner(banner_text)
    if detected:
        pipeline_logger.info("Detected arch from banner: %s", detected.name)
        return detected
    return None


def _bind_cascade_arch(
    result: PipelineResult, arch: ArchDefinition | None, verdict: ArchVerdict
) -> ArchDefinition:
    """The architecture the run binds: *arch*, else the cascade's, else x86_64.

    The cascade answers only where nothing above it did. Claims carry the
    registry singleton (`ArchClaim.arch` is compared by identity), so
    `configured_arch_for` applies the ``CONFIG_X86_PAE`` reading here, where
    the architecture starts translating addresses.
    """
    if arch is None and verdict.arch is not None:
        resolved = verdict.arch
        arch = configured_arch_for(resolved, pae=verdict.pae)
        pipeline_logger.info("Resolved arch from the evidence cascade: %s", resolved.name)
    if arch is None:
        from pakunoda.arch.registry import X86_64

        arch = X86_64
        result.warnings.append(
            "Could not detect architecture; defaulting to x86_64. Specify --arch if this is wrong."
        )
    return arch


def _isolated_banner_switch(
    result: PipelineResult,
    candidates: Sequence[ScanResult],
    anchors: Sequence[int],
    radius: int,
) -> tuple[ScanResult, int, ScanResult, int] | None:
    """The proximity rule: the isolated current banner and a closer one, or None.

    Returns ``(current, current_dist, closest, closest_dist)`` only when the
    current selection is more than *radius* from every anchor and another
    candidate is closer; None when there are no anchors to compare against,
    the current selection is fine, or no better candidate is available.
    """
    if not anchors:
        return None

    def min_distance(banner_phys: int) -> int:
        return min(abs(banner_phys - a) for a in anchors)

    current_best = _current_banner(result, candidates)
    current_dist = min_distance(current_best.offset)
    if current_dist <= radius:
        return None
    closest = min(candidates, key=lambda sr: min_distance(sr.offset))
    closest_dist = min_distance(closest.offset)
    if closest_dist >= current_dist:
        return None
    return current_best, current_dist, closest, closest_dist


def _switch_to_closer_banner(
    result: PipelineResult,
    current_best: ScanResult,
    current_dist: int,
    closest: ScanResult,
    closest_dist: int,
) -> None:
    """Switch the run's banner to the closer candidate, logged and warned."""
    pipeline_logger.warning(
        "banner revalidation: re-selecting banner at phys %#x (%.1f MB from nearest anchor) "
        "over previous best at %#x (%.1f MB away)",
        closest.offset,
        closest_dist / (1024 * 1024),
        current_best.offset,
        current_dist / (1024 * 1024),
    )
    _adopt_banner(result, current_best, closest, "closer to .rodata anchors")
