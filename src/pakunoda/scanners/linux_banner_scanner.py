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
# number and the patch variant are what distinguish one build of a kernel line
# from another, and the fallback profile selector cannot pick the right donor
# profile without them. The separator class is "[-+.]" rather than "-":
# Debian backports banners read "6.10.11+bpo-amd64", and a vendor is free to
# continue the release with a fourth dotted component instead of a dash.
# Arista EOS does exactly that, and stopping at the third component there
# does not merely shorten the token -- it yields "5.10.165", which names a
# different (upstream) kernel, and every consumer that compares a release
# then rejects the right answer. Measured before widening: across the 38
# banners in the corpus admitting "." changes exactly one of them, and takes
# release extraction from 37/38 to 38/38 agreeing with the recorded release.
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
        # Use C-speed mmap.find() to locate "Linux version " prefixes,
        # then apply regex only at the ~10 match locations.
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

    Prefer banners that end cleanly with \\n\\x00 — the canonical linux_banner
    termination sequence. Without this, longer-but-corrupt copies (where the
    regex reads into an adjacent string before hitting \\n) rank ahead of the
    real symbol. This evidence item raises confidence above length-equal copies.
    """
    return len(chunk) > end + 1 and chunk[end : end + 2] == b"\n\x00"


def _has_build_number(banner: bytes) -> bool:
    """True when the banner carries a build number (#N SMP).

    Prefer banners that include a build number (#N SMP) — the canonical
    linux_banner format. Banners with "# SMP" (missing number) are secondary
    copies or truncated strings and should rank lower.
    """
    if b"#" in banner:
        after_hash = banner.split(b"#", 1)[1]
        if after_hash and after_hash[0:1].isdigit():
            return True
    return False


def _has_timestamp(banner: bytes) -> bool:
    """True when the banner includes a build timestamp.

    Since kernel 6.1, linux_banner (dateless) and linux_proc_banner
    (dated) are separate symbols. Vol3 needs the dated version for
    dump matching. Prefer banners that include a build timestamp.
    """
    return bool(
        re.search(
            rb"(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w+\s+\d+\s+\d+:\d+:\d+",
            banner,
        )
    )


def kernel_release_from_banner(banner: str | bytes) -> str | None:
    """The release token a banner names, or None if it names none.

    The same `_VERSION_RE` the scanner applies to a carved banner, reached from
    a banner an operator typed. `_scan` can read the release out of its own
    regex group; a caller holding only the text cannot, and duplicating the
    pattern at that caller is how the two would drift.

    Returns the whole release -- ABI number, flavour and patch variant included
    -- because those are what distinguish one build of a kernel line from
    another, and a donor selected on the X.Y.Z prefix alone is a different
    kernel. See the worked examples above `_VERSION_RE`.

    Accepts `bytes` as well as `str` for `distro_from_banner`'s reason: a
    banner reaches a caller as bytes when it was carved from an image and as
    text when it was read from a manifest or a command line.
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

    One `LinuxBannerScanner` pass over an already-open dump. Lives here, beside
    the scanner, because its callers wanted the same three lines and the
    contract they share is not obvious from any of them: `arch` is None because
    the banner is architecture-independent and is in fact what *produces* the
    architecture, and element 0 is the answer because `_scan` returns candidates
    best-first under its own ordering key.

    **This is the discovery-wave answer, not the pipeline's final one.** A full
    `Pipeline.run` goes on to call `_revalidate_banner_proximity` once BTF and
    kallsyms have been located, and switches to a closer candidate when the
    highest-confidence banner sits more than 128 MB from those anchors -- the
    ARM64 case, and any image carrying a stale banner copy in page cache. So on
    such a dump this function and `extract` can name different kernels, and the
    difference is not a defect in either: reproducing the revalidation needs the
    BTF and kallsyms anchors, which is the work `extract` does and a caller who
    wants a cheap answer is explicitly declining. A caller that must agree with
    `extract` has to run `extract`.

    **No deadline is threaded, deliberately.** `_scan`'s cost is a single
    `MemoryDump.scan_pattern` call, which descends into C and returns an eager
    list; a `core.deadline.Deadline` could only be checked before that call
    began, never during it. A caller that must bound this has to bound the
    whole invocation, not pass a clock.

    **With *symbols*** (a **runtime**-frame table, e.g. a kallsyms scan's
    ``metadata["symbols"]``, naming ``linux_banner``) the copies are FILTERED
    by agreement instead (`choose_banner_copy`): the delta a copy implies
    (``symbols['linux_banner']`` - copy offset) must be page-aligned and place
    a running ``init_task`` (a ``swapper/`` comm near it). Exactly one such
    copy wins (``metadata["selected_by"] == "symbol_agreement"``); with none
    or several the scanner's choice stands (``"rank"``), so with no symbols
    the choice is unchanged (including the ``\\n\\x00`` termination rule).
    ``metadata["agreements"]`` lists what read back at the returned copy --
    the release at ``init_uts_ns`` / ``linux_proc_banner`` included, as
    evidence only.

    The cost is that one scan, plus the reads `choose_banner_copy` makes when
    *symbols* is given; none of the BTF or kallsyms location an `extract`
    does. That is why ``pakunoda info`` and `volatility3.automagic` call this
    rather than the pipeline.

    Args:
        dump: An open dump (see `pakunoda.probes.open_dump`).
        symbols: Optional runtime-frame table naming ``linux_banner``; used to
            pick the copy that agrees with it.

    Returns:
        The chosen banner `ScanResult` (physical ``offset``; ``metadata`` with
        ``banner_text``, ``banner_bytes`` and ``selected_by``, plus
        ``kernel_version`` and ``detected_arch`` when the banner yields them),
        or None when the image holds no banner.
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


def _reads_back(dump: MemoryDump, phys: int, size: int, needle: bytes) -> bool:
    """Whether *needle* occurs in the *size* bytes at *phys* (False when unreadable)."""
    if phys < 0:
        return False
    try:
        return needle in dump.read_chunk(phys, size)
    except Exception:
        return False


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

    The delta is ``symbols['linux_banner'] - banner.offset``: measured against
    the table's own ``linux_banner``, so the check works whichever frame
    *symbols* is kept in (link or runtime) -- the slide cancels. A delta that
    is not page-aligned agrees with nothing (an image delta is a multiple of
    `MIN_PAGE_SIZE` on every port: i386's ``PAGE_OFFSET``, x86_64's 2 MiB
    alignment, any KASLR slide).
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


#: The pre-existing spelling of `choose_banner_copy`, kept for its callers.
_chosen_by_agreement = choose_banner_copy
