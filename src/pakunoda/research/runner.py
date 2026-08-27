"""Research algorithm runner/orchestrator.

Runs all enabled research algorithms in dependency-safe order,
collecting results and feeding them back into the shared context
so that later algorithms can build on earlier discoveries.
"""

from __future__ import annotations

import logging

from pakunoda.research.base import ResearchAlgorithmBase, ResearchContext, ResearchResult
from pakunoda.research.registry import _CLI_NAME_TO_ALGO, ResearchAlgorithm

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Algorithm class registry (cli_name -> implementation class)
# ---------------------------------------------------------------------------

_ALGORITHM_CLASSES: dict[str, type[ResearchAlgorithmBase]] = {}


def _ensure_registry() -> None:
    """Lazily populate the algorithm class registry on first use."""
    if _ALGORITHM_CLASSES:
        return
    # Import implementations here to avoid circular imports
    # and allow graceful handling of not-yet-implemented algorithms.
    try:
        from pakunoda.research.structural.pointer_oracle import PointerOracle
        _ALGORITHM_CLASSES["pointer_oracle"] = PointerOracle
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.offset_graph import OffsetGraph
        _ALGORITHM_CLASSES["offset_graph"] = OffsetGraph
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.chain_classifier import ChainClassifier
        _ALGORITHM_CLASSES["chain_classifier"] = ChainClassifier
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.container_of_recovery import ContainerOfRecovery
        _ALGORITHM_CLASSES["container_of_recovery"] = ContainerOfRecovery
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.field_prober import FieldProber
        _ALGORITHM_CLASSES["field_prober"] = FieldProber
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.direct_mapping import DirectMappingCalibrator
        _ALGORITHM_CLASSES["direct_mapping"] = DirectMappingCalibrator
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.signatures.matcher import SSLMatcher
        _ALGORITHM_CLASSES["ssl_signatures"] = SSLMatcher
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.slab_validator import SlabValidator
        _ALGORITHM_CLASSES["slab_validator"] = SlabValidator
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.init_task_finder import InitTaskFinder
        _ALGORITHM_CLASSES["init_task_finder"] = InitTaskFinder
    except ImportError:
        pass
    try:
        from pakunoda.research.structural.structural_validator import StructuralValidator
        _ALGORITHM_CLASSES["structural_validator"] = StructuralValidator
    except ImportError:
        pass
    # Phase R4
    try:
        # Quarantined to attic/ (2026-08-27): the search half of the profile-HMM
        # apparatus is retained but no longer shipped. See attic/README.md.
        from pakunoda.research.hmm.profile_hmm import (  # type: ignore[import-not-found]
            ProfileHMM,
        )
        _ALGORITHM_CLASSES["profile_hmm"] = ProfileHMM
    except ImportError:
        pass
    # Phase R5
    try:
        from pakunoda.research.constellation.engine import ConstellationEngine
        _ALGORITHM_CLASSES["constellation"] = ConstellationEngine
    except ImportError:
        pass
    # Phase R6
    try:
        from pakunoda.research.cross_discipline.compressed_sensing import CompressedSensing
        _ALGORITHM_CLASSES["compressed_sensing"] = CompressedSensing
    except ImportError:
        pass
    try:
        from pakunoda.research.cross_discipline.crystallography import Crystallography
        _ALGORITHM_CLASSES["crystallography"] = Crystallography
    except ImportError:
        pass
    try:
        from pakunoda.research.cross_discipline.phylogenetics import Phylogenetics
        _ALGORITHM_CLASSES["phylogenetics"] = Phylogenetics
    except ImportError:
        pass
    try:
        from pakunoda.research.cross_discipline.bayesian_em import BayesianEM
        _ALGORITHM_CLASSES["bayesian_em"] = BayesianEM
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# Dependency depth helper
# ---------------------------------------------------------------------------


def _dependency_depth(cli_name: str) -> int:
    """Count transitive dependency depth for ordering."""
    algo = _CLI_NAME_TO_ALGO.get(cli_name)
    if algo is None:
        return 0
    deps = algo.meta.dependencies
    if not deps:
        return 0
    return 1 + max(_dependency_depth(d) for d in deps)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run_research(context: ResearchContext) -> list[ResearchResult]:
    """Run all enabled research algorithms in dependency-safe order.

    Algorithms are sorted by (phase, dependency_depth) to ensure
    dependencies run first.  Algorithms whose dependencies haven't
    been satisfied are skipped with a warning.

    Returns all ResearchResults collected across all algorithms.
    """
    _ensure_registry()

    enabled = context.config.research_algorithms
    if not enabled:
        logger.debug("No research algorithms enabled; skipping research phase")
        return []

    # Gather (cli_name, registry_entry) pairs for enabled algorithms.
    to_run: list[tuple[str, ResearchAlgorithm]] = []
    for cli_name in enabled:
        if cli_name not in _ALGORITHM_CLASSES:
            logger.warning(
                "Research algorithm %r not yet implemented; skipping",
                cli_name,
            )
            continue
        registry_entry = _CLI_NAME_TO_ALGO.get(cli_name)
        if registry_entry is None:
            logger.warning(
                "Research algorithm %r has no registry metadata; skipping",
                cli_name,
            )
            continue
        to_run.append((cli_name, registry_entry))

    # Sort by (phase, dependency_depth) so dependencies execute first.
    to_run.sort(key=lambda pair: (pair[1].meta.phase, _dependency_depth(pair[0])))

    all_results: list[ResearchResult] = []

    for cli_name, registry_entry in to_run:
        algo_cls = _ALGORITHM_CLASSES[cli_name]
        instance = algo_cls()

        if not instance.can_run(context):
            logger.warning(
                "Research algorithm %r cannot run (unmet dependencies); skipping",
                cli_name,
            )
            continue

        results = instance.execute(context)
        context.prior_research[instance.name] = results
        all_results.extend(results)

    return all_results
