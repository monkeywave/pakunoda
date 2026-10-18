"""Research algorithm abstract base class and supporting types."""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ResearchMode(Enum):
    """When a research algorithm runs relative to the main pipeline.

    ACCELERATE — before BTF scan, narrows search regions.
    COMPLEMENT — after BTF parse, validates or augments results.
    REPLACE    — when BTF fails, provides an alternative path.
    VALIDATE   — post-parse validation layer.
    PARALLEL   — cross-validation, runs after all other results.
    """

    ACCELERATE = "accelerate"
    COMPLEMENT = "complement"
    REPLACE = "replace"
    VALIDATE = "validate"
    PARALLEL = "parallel"


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResearchResult:
    """Result from a single research algorithm invocation.

    Confidence scoring follows the same 0.0–1.0 model as ScanResult:
    - 0.0       — algorithm failed or produced no useful output
    - 0.0–0.3   — weak signal, treat as hint only
    - 0.3–0.6   — moderate signal, useful for narrowing
    - 0.6–0.8   — strong signal, can guide pipeline decisions
    - 0.8–1.0   — very strong signal, cross-validated
    """

    algorithm_name: str
    confidence: float
    evidence: tuple[str, ...]

    # Mode A: narrowed byte ranges (start, end)
    narrowed_regions: tuple[tuple[int, int], ...] = ()

    # Mode B/C: ISF-compatible type dicts keyed by type name
    discovered_types: dict[str, dict[str, Any]] = field(default_factory=dict)

    # Mode B/C: symbol addresses keyed by symbol name
    discovered_symbols: dict[str, int] = field(default_factory=dict)

    # Validation findings
    validation_report: dict[str, Any] = field(default_factory=dict)

    # Slab cross-check: type_name -> (btf_size, slab_size)
    size_mismatches: dict[str, tuple[int, int]] = field(default_factory=dict)

    # Constellation tier (1-4)
    isf_tier: int | None = None

    # Constellation per-cluster scores
    constellation_scores: dict[str, float] = field(default_factory=dict)

    elapsed_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"confidence must be 0.0-1.0, got {self.confidence}"
            )


# ---------------------------------------------------------------------------
# Context dataclass (mutable — accumulates state across algorithms)
# ---------------------------------------------------------------------------


@dataclass
class ResearchContext:
    """Mutable context passed through the research pipeline.

    Accumulates state so that later algorithms can build on the
    discoveries of earlier ones.
    """

    dump: MemoryDump
    arch: ArchDefinition
    config: PakunodaConfig

    btf_table: BTFTypeTable | None = None
    symbols: dict[str, int] = field(default_factory=dict)
    scan_results: list[ScanResult] = field(default_factory=list)
    banner_bytes: bytes | None = None
    kernel_version: str | None = None

    # algorithm_name -> list of results from that algorithm
    prior_research: dict[str, list[ResearchResult]] = field(
        default_factory=dict,
    )

    @property
    def page_offset_base(self) -> int | None:
        """Retrieve page_offset_base from DirectMappingCalibrator results.

        Returns None if direct_mapping has not run or found no value.
        """
        dm_results = self.prior_research.get("direct_mapping", [])
        if dm_results:
            return dm_results[0].discovered_symbols.get("page_offset_base")
        return None


# ---------------------------------------------------------------------------
# Algorithm ABC
# ---------------------------------------------------------------------------


class ResearchAlgorithmBase(ABC):
    """Abstract base for research algorithms.

    Research algorithms analyse memory dumps using techniques beyond
    the standard BTF/kallsyms pipeline.  They return ResearchResult
    objects with confidence scores and *never* abort the pipeline —
    exceptions are caught and converted to a failed result with
    confidence 0.0.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Algorithm identifier for logging and result attribution."""

    @property
    @abstractmethod
    def mode(self) -> ResearchMode:
        """When this algorithm runs relative to the main pipeline."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Human-readable one-liner describing the algorithm."""

    @property
    def dependencies(self) -> tuple[str, ...]:
        """Names of algorithms whose results must be present first.

        Default: no dependencies.
        """
        return ()

    def can_run(self, context: ResearchContext) -> bool:
        """Check whether all dependencies have prior results.

        Override to add extra preconditions.
        """
        for dep in self.dependencies:
            if dep not in context.prior_research:
                logger.debug(
                    "Algorithm %s skipped: dependency %s not yet available",
                    self.name,
                    dep,
                )
                return False
        return True

    @abstractmethod
    def _execute(
        self, context: ResearchContext
    ) -> list[ResearchResult]:
        """Implementation of the algorithm logic. Override this."""

    def execute(
        self, context: ResearchContext
    ) -> list[ResearchResult]:
        """Run the algorithm with timing, logging, and error handling.

        Unlike Scanner.scan(), this method catches exceptions and
        returns a single failed ResearchResult instead of re-raising.
        Research algorithms never abort the pipeline.
        """
        logger.info("Running research algorithm: %s", self.name)
        start = time.monotonic()
        try:
            results = self._execute(context)
            elapsed = time.monotonic() - start
            logger.info(
                "Algorithm %s: %d results in %.2fs",
                self.name,
                len(results),
                elapsed,
            )
            return results
        except Exception:
            elapsed = time.monotonic() - start
            logger.exception(
                "Algorithm %s failed after %.2fs", self.name, elapsed,
            )
            return [self._failure_result(elapsed)]

    def _failure_result(self, elapsed: float) -> ResearchResult:
        """Build the single zero-confidence result reported for a crash."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=(f"algorithm raised an exception after {elapsed:.2f}s",),
            elapsed_seconds=elapsed,
            warnings=[f"{self.name} failed with an unhandled exception"],
        )
