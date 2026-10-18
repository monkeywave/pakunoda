"""Discovery: the dump pre-flight, banner selection and the architecture records.

The Step 1.5 viability pre-flight, the banner helpers Steps 2.1 and A10 use
to pick the running kernel's banner, the banner hints the BTF scan widens
around, and the JSON records the architecture cascade publishes. Moved
verbatim out of `pakunoda.pipeline`, which re-exports every name; none of
these calls a name the tests patch on that module. `_orientation_windows`
and `_escalation_claims` stay there because they call one.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import describe_capability_gaps
from pakunoda.arch.detection import configured_arch_for, detect_configured_arch_from_banner
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.core.dump_viability import assess_dump_viability
from pakunoda.core.translate import image_displaced_phys
from pakunoda.errors import ArchDetectionError, UnusableDumpError
from pakunoda.pipeline_stages._log import LOGGER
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
    """Step 1.5: Does this dump hold any memory content?

    A capture whose read path failed is the right size and covers the right
    physical range, so every later stage treats it as a real image and reports
    the artifact it could not find. Asking first turns "this kernel may not
    have CONFIG_DEBUG_INFO_BTF=y" back into the true statement: this file has
    no kernel in it. Real dumps answer in milliseconds; only a dump that is one
    repeated page reads to the end, and there the full pass is the whole point.
    """
    if not config.skip_viability_check:
        # A boundary here and not only at Step 2: the pre-flight is
        # untimed and, on the one-repeated-page dump it exists to catch,
        # it is a full pass over the file.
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
    LOGGER.warning("%s", message)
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
    LOGGER.info(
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
    LOGGER.warning("%s", message)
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
        _log_ambiguous_translated_banner(translated_phys, len(matched_offsets))
        return False
    chosen, previous = matches[0], _current_banner(result, banner_candidates)
    _adopt_translated_banner(result, chosen, previous)
    return True


def _log_ambiguous_translated_banner(translated_phys: set[int], matched: int) -> None:
    """Say why A10 falls back to proximity, when ``linux_banner`` translated at all."""
    if translated_phys:
        LOGGER.info(
            "A10: linux_banner translates to phys %s, where %d banner "
            "candidates sit; falling back to proximity",
            ", ".join(f"{p:#x}" for p in sorted(translated_phys)),
            matched,
        )


def _adopt_translated_banner(
    result: PipelineResult, chosen: ScanResult, previous: ScanResult
) -> None:
    """Make *chosen*, at the translated offset, the run's banner."""
    LOGGER.info(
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


def _distinct_config_readings(
    config_hits: Sequence[ScanResult],
) -> list[tuple[Mapping[str, str] | None, str | None]]:
    """Each distinct ``(options, preamble version)`` reading among *config_hits*.

    Several page-cached copies of one config are one fact, not several. The
    dedup is on the projected *reading* rather than on the blob: identical
    readings cannot disagree, so collapsing them cannot change a verdict, and
    N identical STRONG claims say nothing the first did not. It also bounds
    the recorded block, which `MAX_CONFIG_HITS` otherwise caps at 64 entries.

    The preamble version is part of the reading's identity, not a label on
    it. Two blobs projecting to identical `CONFIG_` keys can still be
    configs for different kernels -- a `/boot/config-*` for last week's
    build differs from the running one's by a version and by nothing this
    projection keeps -- and deduping on the options alone would collapse
    the two, silently discarding whichever the loop saw second.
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

    Sorts *banner_results* in place; returns *arch* unchanged when one was
    already given, or when the banner names none.

    The re-sort is redundant against the real scanner --
    LinuxBannerScanner._scan applies a byte-identical key and
    ``Scanner.scan`` returns that list untouched, so on the production path
    this re-sort provably cannot move element 0 (verified empirically, R78).
    It is kept because it is NOT redundant against the interface: nothing in
    ``Scanner`` obliges an implementation to return sorted results, and
    _discovery_wave is exercised against stubs that do not. Note it does NOT
    reorder ``result.scan_results``, which was extended by the caller and
    holds its own references.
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

    `detect_configured_arch_from_banner`, not `detect_arch_from_banner`: the
    two differ on exactly one class of banner -- a Debian IA-32
    ``-pae``/``-bigmem`` flavour -- where this one returns the `X86_32_PAE`
    instance instead of the registry singleton. That instance is what makes
    `X86_32Arch.paging_format`'s PAE decline reachable, and therefore what
    makes `_publish_arch_caveats` say so out loud. Everywhere else the two
    return the same object, so the 21 non-PAE corpus rows bind exactly what
    they bound before.
    """
    detected = detect_configured_arch_from_banner(banner_text)
    if detected:
        LOGGER.info("Detected arch from banner: %s", detected.name)
        return detected
    return None


def _bind_cascade_arch(
    result: PipelineResult, arch: ArchDefinition | None, verdict: ArchVerdict
) -> ArchDefinition:
    """The architecture the run binds: *arch*, else the cascade's, else x86_64.

    S6: the cascade answers where nothing above it did, and only there. A
    verdict contradicting a banner reading is recorded and not acted on --
    this binds the rows that reach here with no answer at all, which is the
    Android image and the three the fall-through has been carrying, and it
    cannot disturb the rows where the banner already spoke.
    `verdict.arch is not None` *is* the definition of `ArchVerdict.resolved`
    (`arch/evidence.py`), spelled out here rather than called: a property
    does not narrow the Optional for the type checker, and an assert to
    buy that back would be a worse trade than one inlined predicate.

    `configured_arch_for`, not `verdict.arch` alone. The cascade's
    claims carry the registry singleton by design -- `ArchClaim.arch`
    is compared between rungs by identity -- so the ``CONFIG_X86_PAE``
    reading travels beside it in `ArchClaim.pae` and is applied here,
    at the one point where an architecture stops being evidence and
    starts translating addresses. Without it a PAE i386 image bound
    from ``uname -m`` or from its own ``.config`` bound the non-PAE
    instance and `_publish_arch_caveats` reported a page-table walk
    the run was never going to perform. `resolved` is bound first so
    the name logged is the winner's own; both instances answer
    ``x86_32``, so the line reads the same either way.
    """
    if arch is None and verdict.arch is not None:
        resolved = verdict.arch
        arch = configured_arch_for(resolved, pae=verdict.pae)
        LOGGER.info("Resolved arch from the evidence cascade: %s", resolved.name)
    if arch is None:
        from pakunoda.arch.registry import X86_64
        arch = X86_64
        result.warnings.append(
            "Could not detect architecture; defaulting to x86_64. "
            "Specify --arch if this is wrong."
        )
    return arch


def _isolated_banner_switch(
    result: PipelineResult,
    candidates: Sequence[ScanResult],
    anchors: Sequence[int],
    radius: int,
) -> tuple[ScanResult, int, ScanResult, int] | None:
    """A10's proximity rule: the isolated current banner and a closer one, or None.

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
    LOGGER.warning(
        "A10: re-selecting banner at phys %#x (%.1f MB from nearest anchor) "
        "over previous best at %#x (%.1f MB away)",
        closest.offset,
        closest_dist / (1024 * 1024),
        current_best.offset,
        current_dist / (1024 * 1024),
    )
    _adopt_banner(result, current_best, closest, "closer to .rodata anchors")
