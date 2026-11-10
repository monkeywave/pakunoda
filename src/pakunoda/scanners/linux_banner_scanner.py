"""Linux banner scanner with Android GKI detection.

Finds 'Linux version X.Y.Z ...' strings in memory dumps.
Also detects Android GKI kernels from the banner pattern.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScannerWave, physical_regions
from pakunoda.arch.detection import detect_android_gki, detect_arch_from_banner
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.translate import NO_AGREEMENT, DeltaAgreement, image_delta_agreements
from pakunoda.scanners.base import Scanner

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump

# Pattern matches: Linux version 6.1.0-21-amd64 (...) #1 SMP ...
_BANNER_PATTERN = rb"Linux version (\d+\.\d+\.\d+[^\x00\n]{0,496})"
_BANNER_RE = re.compile(_BANNER_PATTERN)

# Kernel release extraction.
#
# Captures the whole release token, not just the X.Y.Z prefix: the ABI/build
# number and the patch variant distinguish one build of a kernel line from
# another, and donor selection needs them. The separator class is "[-+.]":
# Debian backports use "+bpo", and a vendor (Arista EOS) may continue with a
# fourth dotted component, where stopping early would name a different kernel.
#
#     "4.15.0-212-generic (buildd@...)"   -> "4.15.0-212-generic"
#     "4.19.0-27-cloud-amd64 (deb...)"    -> "4.19.0-27-cloud-amd64"
#     "3.10.0-1160.el7.x86_64 (mock...)"  -> "3.10.0-1160.el7.x86_64"
#     "6.10.11+bpo-amd64 (deb...)"        -> "6.10.11+bpo-amd64"
#     "5.10.165.Ar-48367454.4361F (ara)"  -> "5.10.165.Ar-48367454.4361F"
_VERSION_RE = re.compile(r"^(\d+\.\d+\.\d+(?:[-+.][\w.+~-]+)?)")


def banner_rank_key(banner: ScanResult) -> tuple[float, bool, bool, bool]:
    """How banner hits are ranked against each other; higher is better."""
    return (
        banner.confidence,
        "has_build_number" in banner.evidence,
        "has_timestamp" in banner.evidence,
        "clean_termination" in banner.evidence,
    )


class LinuxBannerScanner(Scanner):
    """Scan for Linux kernel banner strings.

    The banner is always present in every Linux kernel and provides:
    - Exact kernel version
    - Compiler information (useful for arch detection)
    - Android GKI version (if applicable)
    """

    @property
    def name(self) -> str:
        return "linux_banner"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.DISCOVERY

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        # Locate "Linux version " prefixes with the C-speed pattern scan, then
        # apply the regex only at those offsets.
        regions = physical_regions(dump, "banner")
        offsets = dump.scan_pattern(b"Linux version ", regions, max_results=64)

        results = [r for off in offsets if (r := self._extract_at(dump, off)) is not None]
        results.sort(key=banner_rank_key, reverse=True)
        return results

    def _extract_at(self, dump: MemoryDump, phys_addr: int) -> ScanResult | None:
        """Extract and validate a banner at a known physical address."""
        located = _match_banner_at(dump, phys_addr)
        if located is None:
            return None
        match, chunk = located

        banner_bytes = match.group(0)
        banner_text = banner_bytes.decode("ascii", errors="replace")
        evidence, metadata = self._build_evidence(match, chunk, banner_text)

        confidence = min(0.5 + 0.1 * len(evidence), 0.99)
        return ScanResult(
            offset=phys_addr,
            scanner_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            artifact_type="banner",
            data=banner_bytes,
            metadata=metadata,
        )

    def _build_evidence(
        self, match: re.Match[bytes], chunk: bytes, banner_text: str
    ) -> tuple[list[str], dict[str, object]]:
        """Build evidence list and metadata from a banner match."""
        evidence = ["pattern_match"]
        metadata: dict[str, object] = {
            "banner_text": banner_text,
            "banner_bytes": match.group(0),
        }
        _add_identity_evidence(match, banner_text, evidence, metadata)
        evidence.extend(_shape_evidence(match, chunk))
        return evidence, metadata


def _match_banner_at(dump: MemoryDump, phys_addr: int) -> tuple[re.Match[bytes], bytes] | None:
    """The banner regex match at *phys_addr* and the 512-byte chunk it was read from.

    None when the chunk cannot be read or the regex does not match there.
    """
    try:
        chunk = dump.read_chunk(phys_addr, 512)
    except Exception:
        return None

    match = _BANNER_RE.match(chunk)
    if not match:
        return None
    return match, chunk


def _add_identity_evidence(
    match: re.Match[bytes],
    banner_text: str,
    evidence: list[str],
    metadata: dict[str, object],
) -> None:
    """Append version / architecture / Android-GKI evidence and metadata in place."""
    version_match = _VERSION_RE.match(match.group(1).decode("ascii", errors="replace"))
    if version_match:
        metadata["kernel_version"] = version_match.group(1)
        evidence.append("version_parsed")

    detected_arch = detect_arch_from_banner(banner_text)
    if detected_arch:
        metadata["detected_arch"] = detected_arch.name
        evidence.append("arch_detected")

    gki_info = detect_android_gki(banner_text)
    if gki_info:
        metadata.update(gki_info)
        evidence.append("android_gki")


def _shape_evidence(match: re.Match[bytes], chunk: bytes) -> list[str]:
    """Evidence items read off the banner's length, termination, build number and date."""
    evidence: list[str] = []
    if len(match.group(0)) >= 150:
        evidence.append("long_banner")
    if len(match.group(0)) >= 250:
        evidence.append("full_banner")
    if _has_clean_termination(chunk, match.end()):
        evidence.append("clean_termination")
    if _has_build_number(match.group(0)):
        evidence.append("has_build_number")
    if _has_timestamp(match.group(0)):
        evidence.append("has_timestamp")
    return evidence


def _has_clean_termination(chunk: bytes, end: int) -> bool:
    """True when the banner ends cleanly with \\n\\x00.

    The real ``linux_banner`` ends ``\\n\\x00``; decoy copies of identical
    length in page cache (and longer copies where the regex ran into an
    adjacent string) do not, so this evidence is what ranks the real symbol
    above them. A version-digit check alone does not separate them.
    """
    return len(chunk) > end + 1 and chunk[end : end + 2] == b"\n\x00"


def _has_build_number(banner: bytes) -> bool:
    """True when the banner carries a build number (#N SMP).

    "# SMP" without a number marks a secondary or truncated copy.
    """
    if b"#" in banner:
        after_hash = banner.split(b"#", 1)[1]
        if after_hash and after_hash[0:1].isdigit():
            return True
    return False


def _has_timestamp(banner: bytes) -> bool:
    """True when the banner includes a build timestamp.

    Since kernel 6.1, linux_banner (dateless) and linux_proc_banner (dated)
    are separate symbols; Vol3 needs the dated version for dump matching.
    """
    return bool(
        re.search(
            rb"(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w+\s+\d+\s+\d+:\d+:\d+",
            banner,
        )
    )


def kernel_release_from_banner(banner: str | bytes) -> str | None:
    """The release token a banner names, or None if it names none.

    Applies the scanner's `_VERSION_RE` to banner text a caller already holds
    (carved bytes, or text from a manifest or command line). Returns the whole
    release -- ABI number, flavour and patch variant -- because a donor chosen
    on the X.Y.Z prefix alone is a different kernel.
    """
    text = banner.decode("ascii", errors="replace") if isinstance(banner, bytes) else banner
    _, _, tail = text.partition("Linux version ")
    match = _VERSION_RE.match(tail.lstrip())
    return match.group(1) if match else None


def best_banner(
    dump: MemoryDump,
    *,
    symbols: Mapping[str, int] | None = None,
) -> ScanResult | None:
    """The best `linux_banner` in *dump*, or None if it holds none.

    One `LinuxBannerScanner` pass with ``arch=None`` (the banner establishes
    the architecture); `_scan` returns candidates best-first, ranking a copy
    ending ``\\n\\x00`` above otherwise equal decoys. This is the
    discovery-wave answer: `Pipeline.run` may later switch copies
    (`_revalidate_banner_proximity`), so a caller that must agree with
    `extract` has to run `extract`. No deadline is threaded, since the cost
    is one uninterruptible `MemoryDump.scan_pattern` call.

    With *symbols*, `choose_banner_copy` picks the copy instead
    (``selected_by`` is ``"symbol_agreement"`` or, failing a unique
    survivor, ``"rank"``) and ``metadata["agreements"]`` lists what read back.

    Args:
        dump: An open dump (see `pakunoda.probes.open_dump`).
        symbols: Optional runtime-frame table naming ``linux_banner``; it
            selects the copy that agrees with it.

    Returns:
        The chosen banner `ScanResult` (physical ``offset``; ``metadata`` with
        ``banner_text``, ``banner_bytes`` and ``selected_by``, plus
        ``kernel_version`` and ``detected_arch`` when present), or None.
    """
    results = LinuxBannerScanner().scan(dump, None, PakunodaConfig())
    if not results:
        return None
    if symbols and symbols.get("linux_banner"):
        return choose_banner_copy(dump, results, symbols)
    return _with_selection(results[0], SELECTED_BY_RANK)


#: Which rule `best_banner` chose by; stored in the result's ``metadata["selected_by"]``.
SELECTED_BY_RANK = "rank"
SELECTED_BY_AGREEMENT = "symbol_agreement"
#: Symbols whose neighbourhood must contain the kernel release when a copy's delta is right.
_RELEASE_SYMBOLS = ("init_uts_ns", "linux_proc_banner")
_INIT_TASK_SPAN = 16 * 1024
#: The smallest page every supported architecture maps; a VA-to-PA image delta is a multiple.
MIN_PAGE_SIZE = 0x1000
_SWAPPER = b"swapper/"


def _with_selection(banner: ScanResult, rule: str, **extra: object) -> ScanResult:
    """A copy of *banner* whose metadata records *rule* (and *extra*); the input is untouched."""
    metadata = {**banner.metadata, "selected_by": rule, **extra}
    return replace(banner, metadata=metadata)


def banner_agreements(
    dump: MemoryDump,
    banner: ScanResult,
    symbols: Mapping[str, int],
    *,
    comm_offset: int | None = None,
) -> list[str]:
    """What reads back correctly at other symbols under the delta *banner* implies.

    The labels of `copy_agreement`; empty when nothing reads back.
    """
    return list(copy_agreement(dump, banner, symbols, comm_offset=comm_offset).labels)


def copy_agreement(
    dump: MemoryDump,
    banner: ScanResult,
    symbols: Mapping[str, int],
    *,
    comm_offset: int | None = None,
) -> DeltaAgreement:
    """`core.translate.image_delta_agreements` under the delta *banner* implies.

    The delta is ``symbols['linux_banner'] - banner.offset`` (VA minus
    physical), so the check works whichever frame *symbols* is kept in -- the
    slide cancels. A delta that is not a multiple of `MIN_PAGE_SIZE` agrees
    with nothing, since every port's image delta is page-aligned.
    """
    delta = symbols["linux_banner"] - banner.offset
    if delta % MIN_PAGE_SIZE:
        return NO_AGREEMENT  # an image delta is page-aligned; this copy is some other string
    release = str(banner.metadata.get("kernel_version", ""))
    return image_delta_agreements(dump, delta, symbols, release=release, comm_offset=comm_offset)


def choose_banner_copy(
    dump: MemoryDump,
    copies: list[ScanResult],
    symbols: Mapping[str, int],
    *,
    comm_offset: int | None = None,
) -> ScanResult:
    """The one copy in *copies* (best-first, non-empty) whose delta places a running ``init_task``.

    Exactly one survivor of `copy_agreement`'s ``places_running_init_task``
    is returned as `SELECTED_BY_AGREEMENT`; with none or several,
    ``copies[0]`` stands as `SELECTED_BY_RANK`. Release read-backs never rank.
    The returned metadata carries ``agreements`` (its own labels),
    ``survivors`` (every survivor's offset) and ``copy_agreements`` (each
    copy's ``(offset, labels)``, in order), so no caller re-scores a copy.
    *symbols* must name ``linux_banner``.
    """
    agreements = [copy_agreement(dump, copy, symbols, comm_offset=comm_offset) for copy in copies]
    survivors = [i for i, agreement in enumerate(agreements) if agreement.places_running_init_task]
    unique = len(survivors) == 1
    index = survivors[0] if unique else 0
    return _with_selection(
        copies[index],
        SELECTED_BY_AGREEMENT if unique else SELECTED_BY_RANK,
        agreements=agreements[index].labels,
        survivors=tuple(copies[i].offset for i in survivors),
        copy_agreements=tuple(
            (copy.offset, agreement.labels)
            for copy, agreement in zip(copies, agreements, strict=True)
        ),
    )


#: Alias of `choose_banner_copy`.
_chosen_by_agreement = choose_banner_copy
