"""Tests for WS5 Wave 2 constellation implicit signal scorers.

Verifies that constellations D (Network), G (Filesystem), H (Timer),
and L (CPU) fire their implicit signals when prior_research contains
results with sufficient confidence, and stay silent when it does not.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.constellation.engine import _score_signal
from pakunoda.research.constellation.patterns.definitions import ConstellationSignal


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(
    prior_research: dict[str, list[ResearchResult]] | None = None,
    symbols: dict[str, int] | None = None,
) -> ResearchContext:
    """Build a minimal ResearchContext with mocked heavy objects."""
    dump = MagicMock()
    arch = MagicMock()
    arch.name = "x86_64"
    config = MagicMock()
    config.research_algorithms = frozenset()

    ctx = ResearchContext(
        dump=dump,
        arch=arch,
        config=config,
    )
    if prior_research is not None:
        ctx.prior_research = prior_research
    if symbols is not None:
        ctx.symbols = symbols
    return ctx


def _make_result(algo: str, confidence: float) -> ResearchResult:
    """Build a minimal ResearchResult for a given algorithm and confidence."""
    return ResearchResult(
        algorithm_name=algo,
        confidence=confidence,
        evidence=(),
    )


# ===================================================================
# Constellation D: Network Namespace
# ===================================================================


class TestConstellationDNetwork:
    """Wave 2 implicit signal scorers for constellation D."""

    def test_loopback_name_fires_with_ssl_signatures(self) -> None:
        """loopback_name signal fires when ssl_signatures has confidence > 0.3."""
        signal = ConstellationSignal(
            name="loopback_name",
            description="lo interface name",
            scanner="network_scanner",
        )
        ctx = _make_context(
            prior_research={
                "ssl_signatures": [_make_result("ssl_signatures", 0.75)],
            },
        )
        score = _score_signal(signal, ctx)
        assert score > 0.0, "loopback_name should fire when ssl_signatures present"
        assert score <= 0.85

    def test_loopback_name_silent_without_prior_research(self) -> None:
        """loopback_name signal stays at 0.0 with no prior_research."""
        signal = ConstellationSignal(
            name="loopback_name",
            description="lo interface name",
            scanner="network_scanner",
        )
        ctx = _make_context()
        score = _score_signal(signal, ctx)
        assert score == 0.0


# ===================================================================
# Constellation G: Filesystem Mount
# ===================================================================


class TestConstellationGFilesystem:
    """Wave 2 implicit signal scorers for constellation G."""

    def test_fs_type_names_fires_with_ssl_signatures(self) -> None:
        """fs_type_names signal fires when ssl_signatures has confidence > 0.3."""
        signal = ConstellationSignal(
            name="fs_type_names",
            description="filesystem type strings",
            scanner="fs_scanner",
        )
        ctx = _make_context(
            prior_research={
                "ssl_signatures": [_make_result("ssl_signatures", 0.60)],
            },
        )
        score = _score_signal(signal, ctx)
        assert score > 0.0, "fs_type_names should fire when ssl_signatures present"
        assert score <= 0.80

    def test_fs_type_names_silent_without_prior_research(self) -> None:
        """fs_type_names signal stays at 0.0 with no prior_research."""
        signal = ConstellationSignal(
            name="fs_type_names",
            description="filesystem type strings",
            scanner="fs_scanner",
        )
        ctx = _make_context()
        score = _score_signal(signal, ctx)
        assert score == 0.0


# ===================================================================
# Constellation H: Timer / Jiffies
# ===================================================================


class TestConstellationHTimer:
    """Wave 2 implicit signal scorers for constellation H."""

    def test_jiffies_counter_fires_with_field_prober(self) -> None:
        """jiffies_counter signal fires when field_prober has results."""
        signal = ConstellationSignal(
            name="jiffies_counter",
            description="jiffies counter value",
            scanner="timer_scanner",
        )
        ctx = _make_context(
            prior_research={
                "field_prober": [_make_result("field_prober", 0.80)],
            },
        )
        score = _score_signal(signal, ctx)
        assert score > 0.0, "jiffies_counter should fire when field_prober present"
        # Multiplied by 0.6: 0.80 * 0.6 = 0.48
        assert score == pytest.approx(0.48, abs=0.01)

    def test_jiffies_counter_silent_without_prior_research(self) -> None:
        """jiffies_counter signal stays at 0.0 with no prior_research."""
        signal = ConstellationSignal(
            name="jiffies_counter",
            description="jiffies counter value",
            scanner="timer_scanner",
        )
        ctx = _make_context()
        score = _score_signal(signal, ctx)
        assert score == 0.0


# ===================================================================
# Constellation L: CPU State
# ===================================================================


class TestConstellationLCPU:
    """Wave 2 implicit signal scorers for constellation L."""

    def test_percpu_offsets_fires_with_pointer_oracle(self) -> None:
        """percpu_offsets signal fires when pointer_oracle has results."""
        signal = ConstellationSignal(
            name="percpu_offsets",
            description="per-CPU offset array",
            scanner="cpu_scanner",
        )
        ctx = _make_context(
            prior_research={
                "pointer_oracle": [_make_result("pointer_oracle", 0.90)],
            },
        )
        score = _score_signal(signal, ctx)
        assert score > 0.0, "percpu_offsets should fire when pointer_oracle present"
        # Multiplied by 0.7: 0.90 * 0.7 = 0.63
        assert score == pytest.approx(0.63, abs=0.01)

    def test_percpu_offsets_silent_without_prior_research(self) -> None:
        """percpu_offsets signal stays at 0.0 with no prior_research."""
        signal = ConstellationSignal(
            name="percpu_offsets",
            description="per-CPU offset array",
            scanner="cpu_scanner",
        )
        ctx = _make_context()
        score = _score_signal(signal, ctx)
        assert score == 0.0
