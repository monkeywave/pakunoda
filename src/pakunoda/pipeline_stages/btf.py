"""BTF selection: parse every candidate, re-scan past a decoy, rank, explain absence.

The stage steps are the scan (`_scan_btf`), the parse in confidence order
(`_parse_btf`) and the exhaustive re-scan after a decoy
(`_rescan_btf_after_parse_failure`). Alongside them: the ranking that picks the
running kernel's BTF and the diagnosis appended when no BTF and no fallback
produced a profile. The tests patch `BTFScanner` and `BTFParser` on this module.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.arch.base import Endianness
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version
from pakunoda.errors import ParseError
from pakunoda.parsers.btf.parser import BTFParser
from pakunoda.pipeline_stages.discovery import running_release_banner_phys
from pakunoda.pipeline_stages.keys import LAYOUT_TYPES_KEY
from pakunoda.scanners.btf_scanner import BTFScanner, has_kernel_sized_btf

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import TypeAlias

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.version_utils import Release
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.pipeline_stages.state import Discovery

    #: (scan_result, type_table, named_struct_count) for one parsed BTF candidate.
    _ParsedBTF: TypeAlias = tuple[ScanResult, BTFTypeTable, int]


def _distance_to(anchors: Sequence[int], offset: int) -> int:
    """How far *offset* is from the nearest of *anchors*; 0 when there are none."""
    return min((abs(offset - anchor) for anchor in anchors), default=0)


def rank_btf_candidates(parsed: list[_ParsedBTF], running_anchors: Sequence[int]) -> None:
    """Sort *parsed* best first: most named structs, then nearest a running anchor.

    The anchors are the running kernel's banner copies
    (`running_release_banner_phys`), so on equal counts the BTF of the image
    that is live wins over a stale copy. With no anchor every distance is 0
    and the stable sort keeps the parse order on ties.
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
        parsed = _parse_btf_candidate(parser, btf_result, btf_result.data, result)
        if parsed is not None:
            parsed_candidates.append(parsed)
    return parsed_candidates


def _parse_btf_candidate(
    parser: BTFParser, btf_result: ScanResult, data: bytes, result: PipelineResult
) -> _ParsedBTF | None:
    """One candidate's parse, or None after reporting why it failed."""
    try:
        table = parser.parse(data)
        n_named = len(table.structs) + len(table.unions)
        pipeline_logger.info(
            "Parsed BTF at %#x: %d types, %d named structs/unions",
            btf_result.offset,
            len(table),
            n_named,
        )
        return (btf_result, table, n_named)
    except ParseError as e:
        _report_btf_parse_failure(btf_result, e, result)
        return None


def _report_btf_parse_failure(
    btf_result: ScanResult, e: ParseError, result: PipelineResult
) -> None:
    """Log a failed parse; warn only when the candidate is kernel-sized.

    A candidate too small to be a kernel's own BTF is a false positive of a
    two-byte magic sweep, not a corrupted container, and a dump can hold many;
    warning on each would bury the real output. For a kernel-sized candidate
    a failed parse is the news the operator needs.
    """
    kernel_sized = has_kernel_sized_btf([btf_result])
    pipeline_logger.log(
        logging.WARNING if kernel_sized else logging.DEBUG,
        "BTF at %#x parse failed: %s",
        btf_result.offset,
        e,
    )
    if kernel_sized:
        result.warnings.append(f"BTF at {btf_result.offset:#x} corrupted: {e}")


def _btf_parse_needs_rescan(candidates: Sequence[ScanResult], parsed: Sequence[_ParsedBTF]) -> bool:
    """Whether the first scan may have stopped early on a candidate that failed.

    `BTFScanner` stops widening at a kernel-sized candidate, so a re-scan can
    only find something new when one existed and none parsed (an unreadable one
    included). With none at all the first scan already swept the whole dump.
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


def _no_btf_diagnosis(result: PipelineResult, config: PakunodaConfig | None = None) -> str:
    """Explain an empty BTF scan from what the rest of the run actually saw.

    What the other stages located tells the causes apart: a banner and symbols
    point at a kernel built without BTF, nothing at all at a capture holding
    nothing readable. *config*, when given, adds a leg the operator switched off
    (``--no-donor``), so the dump is not blamed for a fallback that never ran.
    """
    found = sorted({sr.scanner_name for sr in result.scan_results})
    observed = f"located {', '.join(found)}" if found else "located nothing"
    return (
        f"No BTF blob found and all fallbacks failed. This run {observed}"
        f"{_viability_content(result)}. {_no_btf_hint(found)}"
        f"{_donor_skipped(config)}{_layout_declined(result)}"
    )


def _viability_content(result: PipelineResult) -> str:
    """The pre-flight's page counts, as a clause of the diagnosis, or nothing."""
    if result.viability is None:
        return ""
    return (
        f"; {result.viability.distinct_pages} distinct pages in "
        f"{result.viability.pages_examined} examined"
    )


def _no_btf_hint(found: Sequence[str]) -> str:
    """Blame the kernel when something was located, the capture when nothing was."""
    return (
        "The kernel may have been built without CONFIG_DEBUG_INFO_BTF=y."
        if found
        else "No kernel artifact was found at all, which points at the "
        "capture rather than the kernel: verify the dump holds real memory."
    )


def _donor_skipped(config: PakunodaConfig | None) -> str:
    """The ``--no-donor`` sentence, when the operator switched that leg off."""
    return (
        " The donor leg was disabled for this run (--no-donor), so no donor profile was considered."
        if config is not None and config.skip_donor
        else ""
    )


def _layout_declined(result: PipelineResult) -> str:
    """The layout-recovery leg's recorded decline, as a sentence, or nothing."""
    layout = result.metadata.get(LAYOUT_TYPES_KEY, {}).get("declined")
    return f" The layout-recovery leg declined: {layout}." if layout else ""


def select_btf(parsed_candidates: list[_ParsedBTF], result: PipelineResult) -> BTFTypeTable | None:
    """Rank the parsed candidates and return the best table, or None if none parsed.

    Warns when even the best candidate names no struct or union: the ISF
    then lacks user types.
    """
    if not parsed_candidates:
        return None
    rank_btf_candidates(parsed_candidates, running_release_banner_phys(result))
    best_scan, btf_table, best_named = parsed_candidates[0]
    pipeline_logger.info(
        "Selected BTF at %#x: %d named structs/unions (best of %d candidates)",
        best_scan.offset,
        best_named,
        len(parsed_candidates),
    )
    if best_named == 0:
        result.warnings.append("Best BTF candidate has 0 named types. ISF will lack user types.")
    return btf_table


def _rescan_pointless(result: PipelineResult) -> bool:
    """True, and logged, when the banner's release predates any BTF-carrying kernel.

    An unknown release is re-scanned: only a release known to be too old
    proves no candidate can be real.
    """
    if not _kernel_predates_btf(result.kernel_version):
        return False
    pipeline_logger.info(
        "No kernel-sized BTF candidate parsed; kernel %s predates BTF, not re-scanning",
        result.kernel_version,
    )
    return True


def _scan_btf(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    banner_hints: list[int],
    found: Discovery,
) -> list[ScanResult]:
    """Scan for BTF candidates (none under ``--no-btf`` / ``skip_btf``)."""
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
        pipeline_logger.info("BTF scanning skipped (--no-btf mode)")
    return btf_results


def _parse_btf(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    btf_results: list[ScanResult],
    banner_hints: list[int],
    found: Discovery,
) -> tuple[list[ScanResult], list[_ParsedBTF]]:
    """Parse the BTF candidates in confidence order, re-scanning past a decoy.

    A failed parse may be a decoy that ended the scan early; see
    `_rescan_btf_after_parse_failure`, which healthy runs never enter.
    Returns the candidates as the re-scan left them and those that parsed.
    """
    clock.begin("btf_parse")
    t0 = time.monotonic()
    endianness = arch.endianness if arch else Endianness.LITTLE
    parser = BTFParser(endianness=endianness)
    parsed_candidates = _parse_btf_candidates(parser, btf_results, result)
    result.timings["btf_parse"] = time.monotonic() - t0
    if _btf_parse_needs_rescan(btf_results, parsed_candidates):
        fresh, fresh_parsed = _rescan_btf_after_parse_failure(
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


def _rescan_btf_after_parse_failure(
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
