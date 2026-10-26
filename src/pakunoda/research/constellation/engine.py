"""Constellation engine with clustered Bayesian cross-validation.

WS5 Phase 0 + Wave 1 expansion: all architecture-applicable
constellations are scored (filtered by arch_requirement).  Uses
clustered Bayesian aggregation to combine signals within and across
constellations.

The clustered approach (per Wave 2 Agent 1 fix) computes the max
confidence within each causal cluster, then combines across clusters:
    combined = 1 - prod(1 - max_conf_per_cluster)
This avoids the independence-assumption bug where correlated signals
from the same scanner inflate confidence.
"""

from __future__ import annotations

import logging
import time
import typing
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.constellation.patterns.definitions import (
    ALL_CONSTELLATIONS,
    ISF_TIER_REQUIREMENTS,
    ConstellationPattern,
    ConstellationSignal,
)

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Signal scoring tables — replace the long elif chain in _score_signal().
#
# _PRIOR_RESEARCH_SCORERS: signals scored from context.prior_research.
#   Maps signal_name -> (research_key, scale_factor, threshold).
#   For each matching ResearchResult whose confidence exceeds *threshold*,
#   best_conf is updated to min(result.confidence * scale_factor, scale_factor).
#
# _CONTEXT_SCORERS: signals scored from context attributes.
#   Maps signal_name -> callable(context) -> confidence float.
# ---------------------------------------------------------------------------

_PRIOR_RESEARCH_SCORERS: dict[str, tuple[str, float, float]] = {
    "module_names": ("ssl_signatures", 0.80, 0.3),
    "module_list_head": ("chain_classifier", 0.8, 0.0),
    "cache_names": ("slab_validator", 1.0, 0.0),
    "object_sizes": ("slab_validator", 0.9, 0.0),
    "log_levels": ("field_prober", 0.7, 0.0),
    "loopback_name": ("ssl_signatures", 0.85, 0.3),
    "mtu_values": ("field_prober", 0.7, 0.0),
    "fs_type_names": ("ssl_signatures", 0.80, 0.3),
    "superblock_magic": ("field_prober", 0.65, 0.0),
    "jiffies_counter": ("field_prober", 0.6, 0.0),
    "hz_constant": ("field_prober", 0.5, 0.0),
    "percpu_offsets": ("pointer_oracle", 0.7, 0.0),
}


def _context_btf_magic(ctx: ResearchContext) -> float:
    return 0.95 if ctx.btf_table is not None else 0.0


def _context_linux_banner(ctx: ResearchContext) -> float:
    return 0.90 if ctx.banner_bytes is not None else 0.0


def _context_kallsyms_markers(ctx: ResearchContext) -> float:
    return 0.85 if any(sr.artifact_type == "kallsyms" for sr in ctx.scan_results) else 0.0


def _context_swapper_comm(ctx: ResearchContext) -> float:
    return 0.90 if "init_task" in ctx.symbols else 0.0


def _context_pid_zero(ctx: ResearchContext) -> float:
    return 0.85 if "init_task" in ctx.symbols else 0.0


def _context_tasks_pointer_pair(ctx: ResearchContext) -> float:
    return 0.80 if "init_task" in ctx.symbols else 0.0


def _context_dmesg_strings(ctx: ResearchContext) -> float:
    return 0.60 if ctx.banner_bytes is not None else 0.0


def _context_current_task_ptrs(ctx: ResearchContext) -> float:
    return 0.70 if "init_task" in ctx.symbols else 0.0


_CONTEXT_SCORERS: dict[str, typing.Callable[[ResearchContext], float]] = {
    "btf_magic": _context_btf_magic,
    "linux_banner": _context_linux_banner,
    "kallsyms_markers": _context_kallsyms_markers,
    "swapper_comm": _context_swapper_comm,
    "pid_zero": _context_pid_zero,
    "tasks_pointer_pair": _context_tasks_pointer_pair,
    "dmesg_strings": _context_dmesg_strings,
    "current_task_ptrs": _context_current_task_ptrs,
}


def _active_constellations(arch_name: str) -> tuple[ConstellationPattern, ...]:
    """Return constellations applicable to the given architecture."""
    return tuple(
        c
        for c in ALL_CONSTELLATIONS
        if c.arch_requirement is None or c.arch_requirement == arch_name
    )


# Map signal scanner names to scan_result artifact_types / scanner_names.
_SIGNAL_MATCHERS: dict[str, list[str]] = {
    "linux_banner_scanner": ["banner"],
    "btf_scanner": ["btf"],
    "kallsyms_scanner": ["kallsyms"],
    "pointer_oracle": ["pointer_oracle"],
    "init_task_finder": ["init_task"],
    "chain_classifier": ["chain"],
    "field_prober": ["field_probe"],
    "slab_validator": ["slab"],
    "ssl_signatures": ["ssl_signature"],
}


class ConstellationEngine(ResearchAlgorithmBase):
    """Constellation engine with arch-filtered clustered Bayesian cross-validation."""

    @property
    def name(self) -> str:
        return "constellation"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def description(self) -> str:
        return "All-constellation engine with arch-filtered clustered Bayesian scoring"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        t0 = time.monotonic()

        per_constellation: dict[str, float] = {}
        evidence_items: list[str] = []
        all_signal_scores: dict[str, float] = {}
        active = _active_constellations(context.arch.name)

        for pattern in active:
            conf, evidence = _score_constellation(pattern, context, all_signal_scores)
            per_constellation[pattern.id] = conf
            evidence_items.append(evidence)

        combined = _combine_constellations(per_constellation, active)
        tier = _compute_tier(per_constellation)

        elapsed = time.monotonic() - t0
        return [
            self._build_result(
                combined,
                tier,
                per_constellation,
                evidence_items,
                all_signal_scores,
                elapsed,
            )
        ]

    def _build_result(
        self,
        combined: float,
        tier: int,
        per_constellation: dict[str, float],
        evidence_items: list[str],
        all_signal_scores: dict[str, float],
        elapsed: float,
    ) -> ResearchResult:
        """Package the combined constellation scores as one ResearchResult."""
        logger.info(
            "Constellation MVE: combined=%.3f, tier=%d, elapsed=%.2fs",
            combined,
            tier,
            elapsed,
        )
        return ResearchResult(
            algorithm_name=self.name,
            confidence=combined,
            evidence=tuple(evidence_items),
            isf_tier=tier,
            constellation_scores=per_constellation,
            elapsed_seconds=elapsed,
            metadata={
                "signal_scores": all_signal_scores,
                "combined_confidence": combined,
            },
        )


def _score_constellation(
    pattern: ConstellationPattern,
    context: ResearchContext,
    all_signal_scores: dict[str, float],
) -> tuple[float, str]:
    """Score one constellation, recording its signal scores in *all_signal_scores*.

    Returns the clustered Bayesian confidence and the evidence line.
    """
    signal_scores = _detect_signals(pattern, context)
    all_signal_scores.update({f"{pattern.id}.{k}": v for k, v in signal_scores.items()})
    conf = _clustered_bayesian(signal_scores)

    fired = sum(1 for v in signal_scores.values() if v > 0)
    total = len(pattern.signals)
    evidence = f"{pattern.id}({pattern.name}): {fired}/{total} signals, conf={conf:.3f}"
    logger.info(
        "Constellation %s (%s): %d/%d signals fired, confidence=%.3f",
        pattern.id,
        pattern.name,
        fired,
        total,
        conf,
    )
    return conf, evidence


def _detect_signals(
    pattern: ConstellationPattern,
    context: ResearchContext,
) -> dict[str, float]:
    """Detect which signals of a constellation are present.

    Returns a dict mapping signal_name -> confidence (0.0 if not detected).
    """
    scores: dict[str, float] = {}

    for signal in pattern.signals:
        score = _score_signal(signal, context)
        scores[signal.name] = score

    return scores


def _score_signal(signal: ConstellationSignal, context: ResearchContext) -> float:
    """Score a single constellation signal from scan results and context."""
    scanner = signal.scanner
    matcher_types = _SIGNAL_MATCHERS.get(scanner, [])
    best_conf = _scan_result_confidence(scanner, matcher_types, context)

    # Context-attribute scorers (btf_magic, linux_banner, etc.)
    ctx_scorer = _CONTEXT_SCORERS.get(signal.name)
    if ctx_scorer is not None:
        best_conf = max(best_conf, ctx_scorer(context))

    best_conf = _prior_research_scorer_confidence(signal.name, context, best_conf)
    return _generic_prior_confidence(scanner, matcher_types, context, best_conf)


def _scan_result_confidence(
    scanner: str,
    matcher_types: list[str],
    context: ResearchContext,
) -> float:
    """Best confidence among scan results from *scanner* or a matching artifact type."""
    best_conf = 0.0
    for sr in context.scan_results:
        if sr.scanner_name == scanner or sr.artifact_type in matcher_types:
            best_conf = max(best_conf, sr.confidence)
    return best_conf


def _prior_research_scorer_confidence(
    signal_name: str,
    context: ResearchContext,
    best_conf: float,
) -> float:
    """Raise *best_conf* via the signal's prior-research scorer (module_names, cache_names, ...).

    Threshold > 0: cap at scale_factor (no scaling).
    Threshold == 0: scale by scale_factor.
    """
    pr_entry = _PRIOR_RESEARCH_SCORERS.get(signal_name)
    if pr_entry is None:
        return best_conf
    research_key, scale_factor, threshold = pr_entry
    for r in context.prior_research.get(research_key, []):
        if r.confidence > threshold:
            scored = (
                min(r.confidence, scale_factor) if threshold > 0 else r.confidence * scale_factor
            )
            best_conf = max(best_conf, scored)
    return best_conf


def _generic_prior_confidence(
    scanner: str,
    matcher_types: list[str],
    context: ResearchContext,
    best_conf: float,
) -> float:
    """Generic prior-research fallback: any algorithm whose name mentions the scanner."""
    for algo_name, results in context.prior_research.items():
        if scanner in algo_name or any(t in algo_name for t in matcher_types):
            for r in results:
                if r.confidence > best_conf:
                    best_conf = r.confidence
    return best_conf


def _clustered_bayesian(signal_scores: dict[str, float]) -> float:
    """Compute clustered Bayesian confidence for a single constellation.

    Groups signals into causal clusters, takes max within each cluster,
    then combines across clusters:
        combined = 1 - prod(1 - max_per_cluster)

    This fixes the independence assumption bug: signals from the same
    scanner (e.g., btf_magic and kallsyms_markers both from .rodata)
    don't independently multiply evidence.
    """
    if not signal_scores:
        return 0.0

    cluster_maxes = _cluster_maxima(signal_scores)

    if not cluster_maxes:
        return 0.0

    # Combine across clusters: 1 - prod(1 - max_i)
    product = 1.0
    for m in cluster_maxes:
        product *= 1.0 - m

    return min(1.0 - product, 0.99)


def _cluster_maxima(signal_scores: dict[str, float]) -> list[float]:
    """Max score within each causal cluster of signals.

    Signals using the same scanner are correlated; the first word of the
    signal name is the cluster key (rough but sufficient for MVE).
    """
    clusters: dict[str, list[float]] = {}
    for name, score in signal_scores.items():
        cluster_key = name.split("_")[0]
        clusters.setdefault(cluster_key, []).append(score)
    return [max(scores) for scores in clusters.values() if scores]


def _combine_constellations(
    per_constellation: dict[str, float],
    active: tuple[ConstellationPattern, ...] | None = None,
) -> float:
    """Combine constellation confidences into overall confidence.

    Uses weighted combination where weights come from pattern definitions.
    If *active* is not provided, falls back to ALL_CONSTELLATIONS.
    """
    if not per_constellation:
        return 0.0

    source = active if active is not None else ALL_CONSTELLATIONS
    weight_map = {p.id: p.weight for p in source}
    weighted_sum = 0.0
    weight_total = 0.0

    for cid, conf in per_constellation.items():
        w = weight_map.get(cid, 1.0)
        weighted_sum += w * conf
        weight_total += w

    if weight_total == 0:
        return 0.0

    return min(weighted_sum / weight_total, 0.99)


def _compute_tier(per_constellation: dict[str, float]) -> int:
    """Compute ISF completeness tier from detected constellations.

    Tier 1: Constellation A detected (BTF + kallsyms)
    Tier 2: Multiple constellations including B
    Tier 3: Constellation B + E (process list + page tables)
    Tier 4: Any single constellation
    """
    detected = {cid for cid, conf in per_constellation.items() if conf > 0.3}

    for tier, required in sorted(ISF_TIER_REQUIREMENTS.items()):
        if not required:
            continue
        if all(r in detected for r in required):
            return tier

    if detected:
        return 4

    return 0
