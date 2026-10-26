"""Research algorithm runner/orchestrator.

Runs all enabled research algorithms in dependency-safe order,
collecting results and feeding them back into the shared context
so that later algorithms can build on earlier discoveries.
"""

from __future__ import annotations

import importlib
import logging
from typing import TYPE_CHECKING

from pakunoda.research.registry import _CLI_NAME_TO_ALGO, ResearchAlgorithm

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchAlgorithmBase, ResearchContext, ResearchResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Algorithm class registry (cli_name -> implementation class)
# ---------------------------------------------------------------------------

_ALGORITHM_CLASSES: dict[str, type[ResearchAlgorithmBase]] = {}


#: (cli_name, module, class) for every algorithm implementation, in
#: registration order. Imports happen lazily (see `_ensure_registry`) to
#: avoid circular imports and to tolerate not-yet-implemented algorithms.
_ALGORITHM_IMPORTS: tuple[tuple[str, str, str], ...] = (
    ("pointer_oracle", "pakunoda.research.structural.pointer_oracle", "PointerOracle"),
    ("offset_graph", "pakunoda.research.structural.offset_graph", "OffsetGraph"),
    ("chain_classifier", "pakunoda.research.structural.chain_classifier", "ChainClassifier"),
    (
        "container_of_recovery",
        "pakunoda.research.structural.container_of_recovery",
        "ContainerOfRecovery",
    ),
    ("field_prober", "pakunoda.research.structural.field_prober", "FieldProber"),
    (
        "direct_mapping",
        "pakunoda.research.structural.direct_mapping",
        "DirectMappingCalibrator",
    ),
    ("ssl_signatures", "pakunoda.research.structural.signatures.matcher", "SSLMatcher"),
    ("slab_validator", "pakunoda.research.structural.slab_validator", "SlabValidator"),
    ("init_task_finder", "pakunoda.research.structural.init_task_finder", "InitTaskFinder"),
    (
        "structural_validator",
        "pakunoda.research.structural.structural_validator",
        "StructuralValidator",
    ),
    # Phase R4. Quarantined to attic/ (2026-08-27): the search half of the
    # profile-HMM apparatus is retained but no longer shipped. See attic/README.md.
    ("profile_hmm", "pakunoda.research.hmm.profile_hmm", "ProfileHMM"),
    # Phase R5
    ("constellation", "pakunoda.research.constellation.engine", "ConstellationEngine"),
    # Phase R6
    (
        "compressed_sensing",
        "pakunoda.research.cross_discipline.compressed_sensing",
        "CompressedSensing",
    ),
    ("crystallography", "pakunoda.research.cross_discipline.crystallography", "Crystallography"),
    ("phylogenetics", "pakunoda.research.cross_discipline.phylogenetics", "Phylogenetics"),
    ("bayesian_em", "pakunoda.research.cross_discipline.bayesian_em", "BayesianEM"),
)


def _ensure_registry() -> None:
    """Lazily populate the algorithm class registry on first use."""
    if _ALGORITHM_CLASSES:
        return
    for cli_name, module_name, class_name in _ALGORITHM_IMPORTS:
        algo_cls = _import_algorithm_class(module_name, class_name)
        if algo_cls is not None:
            _ALGORITHM_CLASSES[cli_name] = algo_cls


def _import_algorithm_class(
    module_name: str,
    class_name: str,
) -> type[ResearchAlgorithmBase] | None:
    """Import *class_name* from *module_name*; None if either is unavailable.

    Mirrors ``from module import Class`` inside ``try/except ImportError``:
    a missing module and a missing name are both skipped.
    """
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        return None
    algo_cls: type[ResearchAlgorithmBase] | None = getattr(module, class_name, None)
    return algo_cls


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

    to_run = _collect_runnable(enabled)

    # Sort by (phase, dependency_depth) so dependencies execute first.
    to_run.sort(key=lambda pair: (pair[1].meta.phase, _dependency_depth(pair[0])))
    return _run_in_order(to_run, context)


def _collect_runnable(enabled: frozenset[str]) -> list[tuple[str, ResearchAlgorithm]]:
    """Gather (cli_name, registry_entry) pairs for enabled, implemented algorithms."""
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
    return to_run


def _run_in_order(
    to_run: list[tuple[str, ResearchAlgorithm]],
    context: ResearchContext,
) -> list[ResearchResult]:
    """Execute each algorithm in order, feeding results forward via prior_research."""
    all_results: list[ResearchResult] = []

    for cli_name, _registry_entry in to_run:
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
