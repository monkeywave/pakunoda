"""Tests for research config integration."""
from __future__ import annotations

import dataclasses

import pytest

from pakunoda.config import PakunodaConfig


class TestResearchConfig:
    def test_default_disabled(self) -> None:
        config = PakunodaConfig()
        assert not config.research_enabled
        assert config.research_algorithms == frozenset()

    def test_enabled_with_algorithms(self) -> None:
        config = PakunodaConfig(
            research_algorithms=frozenset({"pointer_oracle", "constellation"})
        )
        assert config.research_enabled
        assert config.is_research_active("pointer_oracle")
        assert config.is_research_active("constellation")
        assert not config.is_research_active("profile_hmm")

    def test_frozen(self) -> None:
        config = PakunodaConfig()
        with pytest.raises(dataclasses.FrozenInstanceError):
            config.research_algorithms = frozenset({"test"})  # type: ignore[misc]
