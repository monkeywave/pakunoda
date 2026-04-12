"""Shared test fixtures and factories for pakunoda tests."""

from __future__ import annotations

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.type_store import TypeStore


@pytest.fixture
def default_config() -> PakunodaConfig:
    """Default configuration for testing."""
    return PakunodaConfig()


@pytest.fixture
def empty_type_store() -> TypeStore:
    """Empty TypeStore for testing."""
    return TypeStore()
