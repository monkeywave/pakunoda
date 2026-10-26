"""Integration tests for WS8 pipeline cascade (structural recovery).

Verifies:
1. WS8 is not attempted when research is disabled.
2. The _ws8_structural_recovery method exists and is callable.
3. WS8 returns None when run_research yields empty results.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import Pipeline, PipelineResult


class TestWS8NotAttemptedWhenResearchDisabled:
    """WS8 structural recovery must not run when research_enabled=False."""

    def test_ws8_not_attempted_when_research_disabled(self) -> None:
        """Pipeline with no research_algorithms never calls _ws8_structural_recovery."""
        config = PakunodaConfig(
            arch="x86_64",
            min_btf_size_bytes=32,
            # research_algorithms defaults to frozenset() -> research_enabled=False
        )
        assert not config.research_enabled

        # Build a minimal empty dump that will fail BTF scanning (no BTF present).
        # The pipeline should report failure but never reach WS8.
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
            # 4 MB of zeros -- no BTF, no banner, no kallsyms
            f.write(b"\x00" * (4 * 1024 * 1024))
            dump_path = Path(f.name)

        try:
            with patch.object(
                Pipeline,
                "_ws8_structural_recovery",
                wraps=Pipeline._ws8_structural_recovery,
            ) as mock_ws8:
                pipeline = Pipeline()
                result = pipeline.run(dump_path, config)

                # WS8 should never have been called
                mock_ws8.assert_not_called()

                # Pipeline fails (no BTF found) but does not crash
                assert not result.success
        finally:
            dump_path.unlink()


class TestWS8FallbackPathExists:
    """Verify that the structural recovery fallback exists on Pipeline."""

    def test_ws8_fallback_path_exists(self) -> None:
        """_ws8_structural_recovery is a callable method on Pipeline."""
        pipeline = Pipeline()
        assert hasattr(pipeline, "_ws8_structural_recovery")
        assert callable(pipeline._ws8_structural_recovery)


class TestWS8ReturnsNoneOnEmptyResults:
    """WS8 returns None when run_research produces no discovered types."""

    def test_ws8_returns_none_on_empty_results(self) -> None:
        """Calling _ws8_structural_recovery with mocked run_research that
        returns empty results should return None.
        """
        dump = MagicMock()
        dump.path = "/fake/dump.raw"

        arch = MagicMock()
        arch.name = "x86_64"
        arch.pointer_size = 8
        arch.endianness = MagicMock()
        arch.endianness.value = "<"

        config = PakunodaConfig(
            arch="x86_64",
            min_btf_size_bytes=32,
            research_algorithms=frozenset(["field_prober"]),
        )

        result = PipelineResult()

        pipeline = Pipeline()

        # Mock run_research to return empty results (no discovered types)
        with patch(
            "pakunoda.research.runner.run_research",
            return_value=[],
        ):
            isf_json = pipeline._ws8_structural_recovery(
                dump,
                arch,
                config,
                result,
            )

        assert isf_json is None
        # Should have recorded a warning about no types recovered
        assert any("ws8" in w.lower() or "no types" in w.lower() for w in result.warnings), (
            f"Expected WS8 warning, got: {result.warnings}"
        )
