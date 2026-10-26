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

    Every readable byte lands in exactly one returned region: each hint is
    trimmed to what the hints before it did not already reach, and *description*
    names the regions that cover whatever none of them reached. So a hint
    decides the **order** bytes are visited in, and never the set -- which is
    the separation the two idioms this replaces failed to make.

    ``ScanRegion(start=0, end=len(dump))`` was the first of them, and it bounds
    a **physical** range by a **file** length. Those are different numbers on
    any dump whose physical space does not start at zero or is not contiguous:
    measured, it reaches **49.86 %** of the readable bytes of
    ``ubuntu-24.04-arm64_6.8.0-106-generic_lime.lime``, whose DRAM runs
    ``[0x40000000, 0xc0000000)``, and **91.66 %** of the 6 GB x86 capture, whose
    PCI hole pushes physical space past the file size. The second was a fixed
    table of likely windows used as a bound, which on that ARM64 image reached
    **25.07 %** -- half of what no heuristic at all managed.

    **``readable_ranges``, not ``physical_ranges``**, which is the opposite of
    the choice `arch.base.physical_regions` makes, and the difference is the
    caller's purpose rather than an inconsistency. That helper serves carves
    whose hits are decoded as facts about the machine, and an anchored
    ``/proc/kcore``'s vmalloc segment reports a physical address that is an
    artefact of the anchoring. A scan has no such stake, and `MemoryDump.read`
    serves those bytes anyway -- measured, ``read(0x10801000, 32)`` on
    ``victoria-v8.kcore.img`` returns data rather than raising. Bounding a scan
    on ``physical_ranges`` there would cover **25.39 %** where the idiom this
    replaces covers 100 %, and an optimisation that loses coverage is worse than
    no optimisation.

    **Trimming rather than appending is what keeps the widening free.** An
    `ArchDefinition` cannot consult a dump, so it states "everything mapped" as
    one very wide region -- and a caller that merely appended the gaps would
    then scan the narrow windows twice. On the ARM64 image that is 512 MB, a
    quarter of the image, on the one tier that runs only after every guided
    search has failed.

    A hint contributes its **extent and its description, not its alignment**.
    The returned regions all carry *alignment*, which defaults to 1 -- the
    no-assumption answer -- and a caller looking for an aligned magic states its
    own. An `ArchDefinition` that declared a per-window alignment would find it
    dropped here, which is deliberate: alignment belongs to what is being
    searched for, and only the caller knows that.

    Regions come back in **priority order, not address order**: each hint's
    regions precede the next hint's, and the fallback's follow all of them.
    Ascending order holds only within one hint's own batch, and within it by
    readable range in the order the format reports them. Empty *hints* is a
    sweep with nothing to prioritise, not an error.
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

    ``cursor = max(cursor, span_end)`` is an invariant guard, not a live branch,
    and is documented as such rather than simplified to ``cursor = span_end``.
    Every region `ordered_scan_regions` accumulates was itself trimmed against
    its predecessors, so *reached* is always disjoint and the two spellings
    agree on every input this module can construct -- a mutation between them
    kills no test, which is why the claim is written down instead of asserted.
    The guard is what keeps that true of a future caller that assembles
    *reached* some other way: without it, a span nested inside an earlier one
    rewinds the cursor and re-emits bytes already covered.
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
        seconds; see `scan`. An implementation whose only cost is a single
        `MemoryDump.scan_pattern` call has no such loop and ignores it, which
        is why the parameter carries a default here rather than being required
        of every scanner.
        """

    def scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """Execute the scan with timing and error logging.

        *deadline* is the run's clock, narrowed to `core.deadline.Deadline`,
        and ``None`` -- no limit -- for every caller that does not set one. It
        is checked once here, before the scan starts, and again by whatever
        loops `_scan` runs; a scanner reached after the limit has passed never
        begins at all.

        The deadline check is labelled "startup", so the message reads
        "during 'scanner kallsyms startup'" rather than blaming a scan that
        never began.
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

        Expected control flow, not a fault: the run was given a limit and
        reached it. Logged without a traceback so an operator reading
        `-v` output is not shown a crash for something they asked for.
        """
        logger.info(
            "Scanner %s stopped at the deadline after %.2fs",
            self.name,
            time.monotonic() - start,
        )
