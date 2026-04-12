"""Scanner abstract base class."""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable

from pakunoda.arch.base import ArchDefinition, ScannerWave
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult

logger = logging.getLogger(__name__)


def has_min_metadata_value(
    results: Iterable[ScanResult], key: str, threshold: int
) -> bool:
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

    def can_run(
        self, dump: MemoryDump, arch: ArchDefinition | None
    ) -> bool:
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
    ) -> list[ScanResult]:
        """Implementation of the scan logic. Override this."""

    def scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> list[ScanResult]:
        """Execute the scan with timing and error logging."""
        logger.info("Running scanner: %s", self.name)
        start = time.monotonic()
        try:
            results = self._scan(dump, arch, config)
            elapsed = time.monotonic() - start
            logger.info(
                "Scanner %s: %d results in %.2fs",
                self.name, len(results), elapsed,
            )
            return results
        except Exception:
            elapsed = time.monotonic() - start
            logger.exception(
                "Scanner %s failed after %.2fs", self.name, elapsed,
            )
            raise
