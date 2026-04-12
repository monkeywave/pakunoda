"""12-constellation matching + clustered Bayesian cross-validation."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


class ConstellationEngine(ResearchAlgorithmBase):
    """12-constellation matching + clustered Bayesian cross-validation."""

    @property
    def name(self) -> str:
        return "constellation"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def description(self) -> str:
        return "12-constellation matching + clustered Bayesian cross-validation"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        logger.info("%s: not yet implemented", self.name)
        return [ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=("algorithm not yet implemented",),
            warnings=[f"{self.name} is a stub — implementation pending"],
        )]
