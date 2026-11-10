"""Scanner abstract base class."""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.errors import ScanTimeoutError

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult

logger = logging.getLogger(__name__)


def ordered_scan_regions(
    dump: MemoryDump,
    hints: Sequence[ScanRegion],
    description: str,
    *,
    alignment: int = 1,
) -> list[ScanRegion]:
    """*hints* in priority order, then everything else the dump can serve.

    Every readable byte lands in exactly one region: each hint is trimmed to
    what earlier hints did not reach, and *description* names the remainder.
    Hints set visiting **order**, never the set, so an `ArchDefinition`'s wide
    "everything mapped" hint does not re-scan narrower windows. Bounded by
    ``readable_ranges`` (unlike `arch.base.physical_regions`): every byte
    `MemoryDump.read` serves, never ``len(dump)``, a file length. Hints give
    extent and description; every region carries *alignment* (default 1),
    which belongs to what is searched for. Empty *hints* is a plain sweep.
    """
    ranges = dump.format.readable_ranges()
    regions: list[ScanRegion] = []
    for hint in hints:
        regions.extend(
            ScanRegion(start, end, alignment, hint.description)
            for start, end in _unreached_spans(ranges, regions, clip=hint)
        )
    regions.extend(
        ScanRegion(start, end, alignment, description)
        for start, end in _unreached_spans(ranges, regions, clip=None)
    )
    return regions


def _unreached_spans(
    ranges: Sequence[tuple[int, int]],
    reached: Sequence[ScanRegion],
    *,
    clip: ScanRegion | None,
) -> list[tuple[int, int]]:
    """The parts of *ranges* -- optionally narrowed to *clip* -- not in *reached*.

    ``cursor = max(cursor, span_end)`` guards against a *reached* that is not
    disjoint: `ordered_scan_regions` always passes disjoint regions, but a
    nested span would otherwise rewind the cursor and re-emit covered bytes.
    """
    spans: list[tuple[int, int]] = []
    for start, end in ranges:
        range_start = start if clip is None else max(start, clip.start)
        range_end = end if clip is None else min(end, clip.end)
        cursor = range_start
        for span_start, span_end in _clipped_spans(reached, range_start, range_end):
            if span_start > cursor:
                spans.append((cursor, span_start))
            cursor = max(cursor, span_end)
        if cursor < range_end:
            spans.append((cursor, range_end))
    return spans


def _clipped_spans(
    covered: Sequence[ScanRegion], range_start: int, range_end: int
) -> list[tuple[int, int]]:
    """*covered* intersected with one readable range, in ascending order.

    Empty intersections are dropped rather than kept as inverted spans: a
    region wholly above the range would otherwise sort first and swallow the
    range's whole prefix, reporting bytes as covered that nothing scans.
    """
    clipped = ((max(region.start, range_start), min(region.end, range_end)) for region in covered)
    return sorted(span for span in clipped if span[0] < span[1])


def has_min_metadata_value(results: Iterable[ScanResult], key: str, threshold: int) -> bool:
    """Return True if any result's ``metadata[key]`` meets ``threshold``.

    Shared sanity-gate used by scanners to reject tiny false-positive
    artifacts (e.g. eBPF program BTFs < 256 KB, or kallsyms fragments
    with < 10k symbols) without stopping a broader fallback search.
    """
    return any(int(r.metadata.get(key, 0)) >= threshold for r in results)


class Scanner(ABC):
    """Abstract base for memory dump scanners.

    Scanners locate artifacts (BTF blobs, kallsyms tables, banners, DTBs)
    in raw memory dumps. They return ScanResult objects with confidence
    scores but do NOT parse the found data — that is the parser's job.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Scanner identifier for logging and result attribution."""

    @property
    @abstractmethod
    def wave(self) -> ScannerWave:
        """Execution wave. Lower waves run first."""

    def can_run(self, dump: MemoryDump, arch: ArchDefinition | None) -> bool:
        """Check if this scanner can run given current context.

        Override to add preconditions (e.g., requires known architecture).
        Default: always runnable.
        """
        return True

    @abstractmethod
    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """Implementation of the scan logic. Override this.

        *deadline*, when given, must be checked from any loop that can run for
        seconds; a scanner whose only cost is one `MemoryDump.scan_pattern`
        call may ignore it.
        """

    def scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """Execute the scan with timing and error logging.

        *deadline* (``None`` means no limit) is checked once here under the
        label "startup", so a scanner reached after the limit never begins,
        and again by whatever loops `_scan` runs.
        """
        if deadline is not None:
            deadline.check(f"scanner {self.name} startup")
        logger.info("Running scanner: %s", self.name)
        start = time.monotonic()
        try:
            results = self._scan(dump, arch, config, deadline)
            self._log_completion(results, start)
            return results
        except ScanTimeoutError:
            self._log_deadline_stop(start)
            raise
        except Exception:
            elapsed = time.monotonic() - start
            logger.exception(
                "Scanner %s failed after %.2fs",
                self.name,
                elapsed,
            )
            raise

    def _log_completion(self, results: list[ScanResult], start: float) -> None:
        """Log a finished scan's result count and elapsed time."""
        elapsed = time.monotonic() - start
        logger.info(
            "Scanner %s: %d results in %.2fs",
            self.name,
            len(results),
            elapsed,
        )

    def _log_deadline_stop(self, start: float) -> None:
        """Log a scan stopped by the run's deadline.

        Logged without a traceback: reaching a limit the operator set is
        expected control flow, not a fault.
        """
        logger.info(
            "Scanner %s stopped at the deadline after %.2fs",
            self.name,
            time.monotonic() - start,
        )
