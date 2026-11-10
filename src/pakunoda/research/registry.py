"""Research algorithm registry for pakunoda.

Defines the research phases (R3-R6), algorithm metadata, and a
spec-based resolver that maps CLI tokens (algorithm names and group
aliases) to concrete algorithm sets.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum

from pakunoda.research.structural.signatures.definitions import ALL_SIGNATURES

# ---------------------------------------------------------------------------
# Phase definitions
# ---------------------------------------------------------------------------


class ResearchPhase(IntEnum):
    """Research phases beyond the core pipeline; the value N is the ``rN`` group alias."""

    STRUCTURAL = 3  # R3 - Fossil-inspired structural analysis
    PROFILE_HMM = 4  # R4 - Profile HMMs from kernel profile DB
    CONSTELLATION = 5  # R5 - Constellation matching
    CROSS_DISCIPLINE = 6  # R6 - Cross-discipline validation


# ---------------------------------------------------------------------------
# Algorithm metadata
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AlgorithmMeta:
    """Immutable descriptor for a research algorithm."""

    phase: ResearchPhase
    description: str
    dependencies: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Algorithm enum
# ---------------------------------------------------------------------------


class ResearchAlgorithm(Enum):
    """Registry of all research algorithms.

    Each member's value is an ``AlgorithmMeta`` instance describing its
    phase, human-readable description, and dependency list.
    """

    # -- Phase R3: Structural ---------------------------------------------------
    POINTER_ORACLE = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Scan for kernel VA pointers (2^-16 FP rate on x86_64)",
    )
    OFFSET_GRAPH = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Build directed graphs from pointer offsets",
        dependencies=("pointer_oracle", "direct_mapping"),
    )
    CHAIN_CLASSIFIER = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Identify linked lists from offset graphs",
        dependencies=("offset_graph",),
    )
    CONTAINER_OF_RECOVERY = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Recover list_head-to-struct-base offsets (container_of)",
        dependencies=("chain_classifier",),
    )
    FIELD_PROBER = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Probe field types at consistent offsets",
        dependencies=("container_of_recovery", "direct_mapping"),
    )
    DIRECT_MAPPING = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="V2P self-calibration via page_offset_base discovery",
    )
    SSL_SIGNATURES = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description=f"Structure Signature Language matching ({len(ALL_SIGNATURES)} signatures)",
    )
    SLAB_VALIDATOR = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Slab allocator object size cross-validation",
        # Ordering only: SlabValidator runs without it, but needs its
        # page_offset_base to form the VA a kmem_cache.name pointer holds.
        dependencies=("direct_mapping",),
    )
    INIT_TASK_FINDER = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="String-anchored init_task discovery via swapper/0",
    )
    STRUCTURAL_VALIDATOR = AlgorithmMeta(
        phase=ResearchPhase.STRUCTURAL,
        description="Validate BTF against memory or recover types structurally",
    )

    # -- Phase R4: Profile HMM --------------------------------------------------
    PROFILE_HMM = AlgorithmMeta(
        phase=ResearchPhase.PROFILE_HMM,
        description="Profile HMMs trained on Oliveri's 2,298 kernel profiles",
    )

    # -- Phase R5: Constellation -------------------------------------------------
    CONSTELLATION = AlgorithmMeta(
        phase=ResearchPhase.CONSTELLATION,
        description=("12-constellation matching + clustered Bayesian cross-validation"),
    )

    # -- Phase R6: Cross-discipline ----------------------------------------------
    COMPRESSED_SENSING = AlgorithmMeta(
        phase=ResearchPhase.CROSS_DISCIPLINE,
        description="Constraint propagation on typed pointers",
        dependencies=("direct_mapping",),
    )
    CRYSTALLOGRAPHY = AlgorithmMeta(
        phase=ResearchPhase.CROSS_DISCIPLINE,
        description="Patterson function autocorrelation for struct sizing",
    )
    PHYLOGENETICS = AlgorithmMeta(
        phase=ResearchPhase.CROSS_DISCIPLINE,
        description="Version phylogenetics using profile database",
    )
    BAYESIAN_EM = AlgorithmMeta(
        phase=ResearchPhase.CROSS_DISCIPLINE,
        description="Bayesian EM inference for layout optimization",
        dependencies=("direct_mapping",),
    )

    # -- Properties -------------------------------------------------------------

    @property
    def cli_name(self) -> str:
        """Return the lowercase CLI token for this algorithm."""
        return self.name.lower()

    @property
    def meta(self) -> AlgorithmMeta:
        """Return the ``AlgorithmMeta`` descriptor for this algorithm."""
        return self.value


# ---------------------------------------------------------------------------
# Module-level lookup tables
# ---------------------------------------------------------------------------

_CLI_NAME_TO_ALGO: dict[str, ResearchAlgorithm] = {
    algo.cli_name: algo for algo in ResearchAlgorithm
}

_ALL_CLI_NAMES: frozenset[str] = frozenset(_CLI_NAME_TO_ALGO)

# ---------------------------------------------------------------------------
# Group aliases
# ---------------------------------------------------------------------------

GROUP_ALIASES: dict[str, frozenset[str]] = {
    "structural": frozenset(
        {
            "pointer_oracle",
            "offset_graph",
            "chain_classifier",
            "container_of_recovery",
            "field_prober",
            "direct_mapping",
            "init_task_finder",
            "structural_validator",
        }
    ),
    "r3": frozenset(
        {
            "pointer_oracle",
            "offset_graph",
            "chain_classifier",
            "container_of_recovery",
            "field_prober",
            "direct_mapping",
            "ssl_signatures",
            "slab_validator",
            "init_task_finder",
            "structural_validator",
        }
    ),
    "r4": frozenset({"profile_hmm"}),
    "r5": frozenset({"constellation"}),
    "r6": frozenset(
        {
            "compressed_sensing",
            "crystallography",
            "phylogenetics",
            "bayesian_em",
        }
    ),
    "all": _ALL_CLI_NAMES,
}


# ---------------------------------------------------------------------------
# Resolution helpers
# ---------------------------------------------------------------------------


def resolve_research_spec(spec: str) -> frozenset[str]:
    """Parse a comma-separated research spec into algorithm CLI names.

    Each token is an algorithm CLI name or a group alias (``"r3"``,
    ``"structural"``, ``"all"``); a ``-`` prefix excludes it
    (``"r3,-slab_validator"``). An empty spec, ``"all"`` or a spec of
    exclusions only starts from every algorithm.

    Raises:
        ValueError: If an unrecognized token is encountered.
    """
    stripped = spec.strip()
    if stripped == "" or stripped == "all":
        return _ALL_CLI_NAMES

    include, exclude = _partition_tokens(stripped)

    # If nothing was explicitly included, start from all algorithms.
    if not include:
        include = set(_ALL_CLI_NAMES)

    return frozenset(include - exclude)


def _partition_tokens(stripped: str) -> tuple[set[str], set[str]]:
    """Resolve each comma-separated token into the include or exclude set.

    A ``-`` prefix sends the token's algorithms to the exclude set; empty
    tokens are skipped.
    """
    include: set[str] = set()
    exclude: set[str] = set()

    for raw_token in stripped.split(","):
        token = raw_token.strip()
        if not token:
            continue

        negate = token.startswith("-")
        key = token.lstrip("-")

        resolved = _resolve_single_token(key)
        if negate:
            exclude.update(resolved)
        else:
            include.update(resolved)
    return include, exclude


def list_research_algorithms() -> list[str]:
    """Return a sorted list of all algorithm CLI names."""
    return sorted(_ALL_CLI_NAMES)


def list_research_groups() -> dict[str, frozenset[str]]:
    """Return the group alias mapping."""
    return dict(GROUP_ALIASES)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _resolve_single_token(token: str) -> frozenset[str]:
    """Resolve a single token to a set of algorithm CLI names.

    Raises:
        ValueError: If the token is neither a known algorithm nor a group alias.
    """
    if token in GROUP_ALIASES:
        return GROUP_ALIASES[token]
    if token in _CLI_NAME_TO_ALGO:
        return frozenset({token})
    raise ValueError(
        f"Unknown research spec token: {token!r}. "
        f"Valid algorithms: {sorted(_ALL_CLI_NAMES)}. "
        f"Valid groups: {sorted(GROUP_ALIASES)}."
    )
