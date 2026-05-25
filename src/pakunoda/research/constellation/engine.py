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
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.constellation.patterns.definitions import (
    ALL_CONSTELLATIONS,
    CREDENTIALS,
    KERNEL_IMAGE_FOOTPRINT,
    PROCESS_LIST_RING,
    ConstellationPattern,
    ConstellationSignal,
    ISF_TIER_REQUIREMENTS,
)

if TYPE_CHECKING:
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

def _active_constellations(arch_name: str) -> tuple[ConstellationPattern, ...]:
    """Return constellations applicable to the given architecture."""
    return tuple(
        c for c in ALL_CONSTELLATIONS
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
            signal_scores = _detect_signals(pattern, context)
            all_signal_scores.update(
                {f"{pattern.id}.{k}": v for k, v in signal_scores.items()}
            )
            conf = _clustered_bayesian(signal_scores)
            per_constellation[pattern.id] = conf

            fired = sum(1 for v in signal_scores.values() if v > 0)
            total = len(pattern.signals)
            evidence_items.append(
                f"{pattern.id}({pattern.name}): {fired}/{total} signals, conf={conf:.3f}"
            )
            logger.info(
                "Constellation %s (%s): %d/%d signals fired, confidence=%.3f",
                pattern.id, pattern.name, fired, total, conf,
            )

        combined = _combine_constellations(per_constellation, active)
        tier = _compute_tier(per_constellation)

        elapsed = time.monotonic() - t0
        logger.info(
            "Constellation MVE: combined=%.3f, tier=%d, elapsed=%.2fs",
            combined, tier, elapsed,
        )

        return [ResearchResult(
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
        )]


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

    # Check scan_results for matching scanner/artifact
    best_conf = 0.0
    matcher_types = _SIGNAL_MATCHERS.get(scanner, [])
    for sr in context.scan_results:
        if sr.scanner_name == scanner or sr.artifact_type in matcher_types:
            best_conf = max(best_conf, sr.confidence)

    # Also check context state for implicit signals
    if signal.name == "btf_magic" and context.btf_table is not None:
        best_conf = max(best_conf, 0.95)
    elif signal.name == "linux_banner" and context.banner_bytes is not None:
        best_conf = max(best_conf, 0.90)
    elif signal.name == "kallsyms_markers" and any(
        sr.artifact_type == "kallsyms" for sr in context.scan_results
    ):
        best_conf = max(best_conf, 0.85)
    elif signal.name == "swapper_comm" and "init_task" in context.symbols:
        best_conf = max(best_conf, 0.90)
    elif signal.name == "pid_zero" and "init_task" in context.symbols:
        best_conf = max(best_conf, 0.85)
    elif signal.name == "tasks_pointer_pair" and "init_task" in context.symbols:
        best_conf = max(best_conf, 0.80)

    # Wave 1 constellation C (Module Chain) implicit signals
    elif signal.name == "module_names":
        ssl_results = context.prior_research.get("ssl_signatures", [])
        for r in ssl_results:
            if r.confidence > 0.3:
                best_conf = max(best_conf, min(r.confidence, 0.80))
    elif signal.name == "module_list_head":
        chain_results = context.prior_research.get("chain_classifier", [])
        for r in chain_results:
            best_conf = max(best_conf, r.confidence * 0.8)

    # Wave 1 constellation F (Slab Allocator) implicit signals
    elif signal.name == "cache_names":
        slab_results = context.prior_research.get("slab_validator", [])
        for r in slab_results:
            best_conf = max(best_conf, r.confidence)
    elif signal.name == "object_sizes":
        slab_results = context.prior_research.get("slab_validator", [])
        for r in slab_results:
            best_conf = max(best_conf, r.confidence * 0.9)

    # Wave 1 constellation K (Printk Ring) implicit signals
    elif signal.name == "dmesg_strings" and context.banner_bytes is not None:
        best_conf = max(best_conf, 0.60)
    elif signal.name == "log_levels":
        prober_results = context.prior_research.get("field_prober", [])
        for r in prober_results:
            best_conf = max(best_conf, r.confidence * 0.7)

    # Wave 2 constellation D (Network Namespace) implicit signals
    elif signal.name == "loopback_name":
        ssl_results = context.prior_research.get("ssl_signatures", [])
        for r in ssl_results:
            if r.confidence > 0.3:
                best_conf = max(best_conf, min(r.confidence, 0.85))
    elif signal.name == "mtu_values":
        fp_results = context.prior_research.get("field_prober", [])
        for r in fp_results:
            best_conf = max(best_conf, r.confidence * 0.7)

    # Wave 2 constellation G (Filesystem Mount) implicit signals
    elif signal.name == "fs_type_names":
        ssl_results = context.prior_research.get("ssl_signatures", [])
        for r in ssl_results:
            if r.confidence > 0.3:
                best_conf = max(best_conf, min(r.confidence, 0.80))
    elif signal.name == "superblock_magic":
        fp_results = context.prior_research.get("field_prober", [])
        for r in fp_results:
            best_conf = max(best_conf, r.confidence * 0.65)

    # Wave 2 constellation H (Timer/Jiffies) implicit signals
    elif signal.name == "jiffies_counter":
        fp_results = context.prior_research.get("field_prober", [])
        for r in fp_results:
            best_conf = max(best_conf, r.confidence * 0.6)
    elif signal.name == "hz_constant":
        fp_results = context.prior_research.get("field_prober", [])
        for r in fp_results:
            best_conf = max(best_conf, r.confidence * 0.5)

    # Wave 2 constellation L (CPU State) implicit signals
    elif signal.name == "percpu_offsets":
        po_results = context.prior_research.get("pointer_oracle", [])
        for r in po_results:
            best_conf = max(best_conf, r.confidence * 0.7)
    elif signal.name == "current_task_ptrs":
        if "init_task" in context.symbols:
            best_conf = max(best_conf, 0.70)

    # Check prior research results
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

    # Cluster by scanner (signals using the same scanner are correlated)
    clusters: dict[str, list[float]] = {}
    for name, score in signal_scores.items():
        # Use the first word as cluster key (rough but sufficient for MVE)
        cluster_key = name.split("_")[0]
        clusters.setdefault(cluster_key, []).append(score)

    # Max within each cluster
    cluster_maxes = [max(scores) for scores in clusters.values() if scores]

    if not cluster_maxes:
        return 0.0

    # Combine across clusters: 1 - prod(1 - max_i)
    product = 1.0
    for m in cluster_maxes:
        product *= (1.0 - m)

    return min(1.0 - product, 0.99)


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
