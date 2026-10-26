"""Patterson function autocorrelation for struct sizing.

Computes autocorrelation of pointer-valued positions in a memory region.
Multiple instances of the same struct type create peaks in the distance
histogram at the struct size and at inter-field offsets.  This discovers
struct boundaries WITHOUT training data — a blind, unsupervised approach.

Named after X-ray crystallography's Patterson function, which finds
inter-atomic distances from diffraction patterns.
"""

from __future__ import annotations

import logging
import struct
from collections import Counter
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tunable constants
# ---------------------------------------------------------------------------

#: Default sample region size (8 MB).
DEFAULT_SAMPLE_SIZE = 8 * 1024 * 1024

#: Maximum distance (in bytes) between two pointers to record in the
#: histogram.  Kernel structs rarely exceed 8 KB.
MAX_DISTANCE = 8192

#: Minimum number of occurrences for a distance to be considered a peak.
#: Must stand out above the noise floor.
MIN_PEAK_COUNT = 5

#: How many multiples of the median count a peak must exceed.
PEAK_SIGMA_FACTOR = 3.0

#: Maximum number of peaks to report.
MAX_REPORTED_PEAKS = 30


# ---------------------------------------------------------------------------
# Pure helper functions
# ---------------------------------------------------------------------------


def scan_pointer_positions(
    data: bytes,
    is_kernel_va: object,
    pointer_size: int,
    endian_prefix: str,
) -> list[int]:
    """Return sorted list of byte offsets where kernel VA pointers live.

    Only pointer-aligned positions are checked.
    """
    fmt = f"{endian_prefix}Q" if pointer_size == 8 else f"{endian_prefix}I"
    positions: list[int] = []
    end = len(data) - pointer_size + 1
    for offset in range(0, end, pointer_size):
        value = struct.unpack_from(fmt, data, offset)[0]
        if is_kernel_va(value):  # type: ignore[operator]
            positions.append(offset)
    return positions


def compute_distance_histogram(
    positions: list[int],
    max_distance: int = MAX_DISTANCE,
) -> Counter[int]:
    """Build a histogram of pairwise distances between pointer positions.

    Uses a sliding window: for each position, measure the distance to
    every subsequent position until the distance exceeds *max_distance*.
    This is O(n * k) where k is the average number of neighbours within
    *max_distance*, NOT O(n**2).
    """
    histogram: Counter[int] = Counter()
    n = len(positions)
    for i in range(n):
        base = positions[i]
        for j in range(i + 1, n):
            dist = positions[j] - base
            if dist > max_distance:
                break
            histogram[dist] += 1
    return histogram


def find_peaks(
    histogram: Counter[int],
    min_count: int = MIN_PEAK_COUNT,
    sigma_factor: float = PEAK_SIGMA_FACTOR,
    max_peaks: int = MAX_REPORTED_PEAKS,
    pointer_size: int = 8,
) -> list[tuple[int, int, float]]:
    """Identify statistically significant peaks in the distance histogram.

    Returns a list of ``(distance, count, strength)`` tuples sorted by
    strength (descending).  *strength* is ``count / median_count``.

    Only distances that are multiples of *pointer_size* are considered
    (struct fields are pointer-aligned).
    """
    if not histogram:
        return []
    aligned = {d: c for d, c in histogram.items() if d % pointer_size == 0}
    if not aligned:
        return []
    peaks = _peaks_above_threshold(aligned, min_count, sigma_factor)
    peaks.sort(key=lambda p: p[2], reverse=True)
    return peaks[:max_peaks]


def _peaks_above_threshold(
    aligned: dict[int, int],
    min_count: int,
    sigma_factor: float,
) -> list[tuple[int, int, float]]:
    """Return ``(distance, count, count / median)`` for counts over threshold.

    The threshold is ``max(min_count, median * sigma_factor)``, the median
    being taken over the pointer-aligned distance counts.
    """
    counts = sorted(aligned.values())
    median = counts[len(counts) // 2] if counts else 1
    threshold = max(min_count, median * sigma_factor)
    peaks: list[tuple[int, int, float]] = []
    for dist, count in aligned.items():
        if count >= threshold:
            strength = count / max(median, 1)
            peaks.append((dist, count, strength))
    return peaks


def cross_validate_with_btf(
    peaks: list[tuple[int, int, float]],
    btf_table: BTFTypeTable,
) -> tuple[list[tuple[str, int]], int, int]:
    """Check how many discovered peak distances match known BTF struct sizes.

    Returns ``(matches, matched_count, total_btf_structs)`` where
    *matches* is a list of ``(struct_name, size)`` tuples whose sizes
    appeared in the peak set.
    """
    peak_distances = {dist for dist, _, _ in peaks}
    btf_sizes: dict[int, list[str]] = {}
    for s in btf_table.structs:
        if s.size > 0:
            btf_sizes.setdefault(s.size, []).append(s.name)

    matches: list[tuple[str, int]] = []
    for size, names in sorted(btf_sizes.items()):
        if size in peak_distances:
            for name in names:
                matches.append((name, size))

    total_structs = sum(len(v) for v in btf_sizes.values())
    return matches, len(matches), total_structs


def compute_confidence(
    peaks: list[tuple[int, int, float]],
    btf_match_ratio: float | None,
) -> float:
    """Derive a 0.0-1.0 confidence from peak quality and BTF agreement."""
    if not peaks:
        return 0.0

    # Base confidence from peak count and strength
    top_strength = peaks[0][2] if peaks else 0.0
    peak_score = min(0.5, 0.1 * len(peaks))
    strength_score = min(0.3, top_strength / 50.0)
    base = peak_score + strength_score

    # BTF agreement bonus
    if btf_match_ratio is not None and btf_match_ratio > 0:
        base += min(0.2, btf_match_ratio * 0.4)

    return min(1.0, max(0.0, base))


# ---------------------------------------------------------------------------
# Algorithm class
# ---------------------------------------------------------------------------


class Crystallography(ResearchAlgorithmBase):
    """Patterson function autocorrelation for struct sizing.

    Scans a sample region of memory for kernel VA pointers, computes a
    pairwise distance histogram, and identifies peaks that correspond
    to struct sizes and inter-field offsets.
    """

    def __init__(
        self,
        sample_size: int = DEFAULT_SAMPLE_SIZE,
        max_distance: int = MAX_DISTANCE,
    ) -> None:
        self._sample_size = sample_size
        self._max_distance = max_distance

    @property
    def name(self) -> str:
        return "crystallography"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def description(self) -> str:
        return "Patterson function autocorrelation for struct sizing"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        arch = context.arch
        if arch is None:
            return [self._result(0.0, "arch is None — cannot scan for pointers")]
        dump_size = len(context.dump)
        if dump_size == 0:
            return [self._result(0.0, "empty dump")]
        sample = self._read_sample(context, dump_size)
        if sample is None:
            return [self._result(0.0, "failed to read sample region")]
        sample_start, sample_len, data = sample
        positions = scan_pointer_positions(
            data,
            arch.is_kernel_va,
            arch.pointer_size,
            arch.endianness.value,
        )
        if len(positions) < 3:
            return [
                self._result(
                    0.0,
                    (
                        f"only {len(positions)} pointers found in sample — "
                        "insufficient for autocorrelation"
                    ),
                )
            ]
        return [self._analyse_positions(context, positions, sample_start, sample_len)]

    def _analyse_positions(
        self,
        context: ResearchContext,
        positions: list[int],
        sample_start: int,
        sample_len: int,
    ) -> ResearchResult:
        """Histogram distances, find peaks, cross-validate with BTF, score."""
        histogram = compute_distance_histogram(positions, self._max_distance)
        peaks = find_peaks(histogram, pointer_size=context.arch.pointer_size)
        report: dict[str, object] = {
            "pointer_count": len(positions),
            "sample_start": sample_start,
            "sample_size": sample_len,
            "histogram_size": len(histogram),
        }
        if not peaks:
            return self._result(
                0.1,
                (f"scanned {len(positions)} pointers but found no significant distance peaks"),
                report=report,
            )
        btf = _btf_cross_validation(context.btf_table, peaks)
        _add_peak_report(report, peaks, btf)
        return ResearchResult(
            algorithm_name=self.name,
            confidence=compute_confidence(peaks, btf[0]),
            evidence=tuple(_peak_evidence(len(positions), sample_len, peaks, btf)),
            validation_report=report,
        )

    def _result(
        self,
        confidence: float,
        reason: str,
        report: dict[str, object] | None = None,
    ) -> ResearchResult:
        """Build an early-exit result with a single evidence line."""
        if report is None:
            return ResearchResult(
                algorithm_name=self.name,
                confidence=confidence,
                evidence=(reason,),
            )
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(reason,),
            validation_report=report,
        )

    def _read_sample(
        self,
        context: ResearchContext,
        dump_size: int,
    ) -> tuple[int, int, bytes] | None:
        """Read the sample region as ``(start, length, data)``, or None on failure.

        Uses a region near known symbols if available, otherwise starts
        from offset 0.
        """
        sample_start = self._pick_sample_start(context, dump_size)
        sample_end = min(sample_start + self._sample_size, dump_size)
        sample_len = sample_end - sample_start
        try:
            data = context.dump.read_chunk(sample_start, sample_len)
        except Exception:
            logger.warning("crystallography: failed to read sample region")
            return None
        return sample_start, sample_len, data

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _pick_sample_start(
        self,
        context: ResearchContext,
        dump_size: int,
    ) -> int:
        """Choose the best offset to begin sampling.

        If prior PointerOracle results exist with narrowed regions, use
        the first region.  Otherwise start at offset 0.
        """
        oracle_results = context.prior_research.get("pointer_oracle", [])
        for result in oracle_results:
            if result.narrowed_regions:
                start = result.narrowed_regions[0][0]
                if start < dump_size:
                    return start
        return 0


#: ``(match_ratio, matches, matched_count, total)`` from BTF cross-validation.
_BTFCrossCheck = tuple[float | None, list[tuple[str, int]], int, int]


def _btf_cross_validation(
    btf_table: BTFTypeTable | None,
    peaks: list[tuple[int, int, float]],
) -> _BTFCrossCheck:
    """Cross-validate peaks with BTF struct sizes when a BTF table exists."""
    if btf_table is None:
        return None, [], 0, 0
    matches, matched_count, total = cross_validate_with_btf(peaks, btf_table)
    ratio = matched_count / total if total > 0 else None
    return ratio, matches, matched_count, total


def _peak_evidence(
    pointer_count: int,
    sample_len: int,
    peaks: list[tuple[int, int, float]],
    btf: _BTFCrossCheck,
) -> list[str]:
    """Human-readable evidence lines for a run that found peaks."""
    btf_match_ratio, _matches, btf_matched_count, btf_total = btf
    lines: list[str] = [
        f"scanned {pointer_count} kernel VA pointers in {sample_len} bytes",
        f"found {len(peaks)} significant distance peaks",
    ]
    if peaks:
        top = peaks[0]
        lines.append(
            f"strongest peak: distance={top[0]} bytes, "
            f"count={top[1]}, strength={top[2]:.1f}x median"
        )
    if btf_match_ratio is not None:
        lines.append(
            f"BTF cross-validation: {btf_matched_count}/{btf_total} "
            f"struct sizes matched ({btf_match_ratio:.1%})"
        )
    return lines


def _add_peak_report(
    report: dict[str, object],
    peaks: list[tuple[int, int, float]],
    btf: _BTFCrossCheck,
) -> None:
    """Add the discovered peaks and any BTF matches to the validation report."""
    btf_match_ratio, btf_matches = btf[0], btf[1]
    report["peaks"] = [{"distance": d, "count": c, "strength": round(s, 2)} for d, c, s in peaks]
    if btf_matches:
        report["btf_matches"] = [{"struct": name, "size": size} for name, size in btf_matches]
        report["btf_match_ratio"] = btf_match_ratio
