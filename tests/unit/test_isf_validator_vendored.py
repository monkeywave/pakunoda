"""Unit tests for vendored ISF schema fallback in isf_validator.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pakunoda.generators.isf_validator import _VENDORED_SCHEMA_PATH, _load_isf_schema


class TestVendoredSchemaLoads:
    def test_vendored_schema_loads_successfully(self) -> None:
        """The vendored schema file should load without error."""
        schema = _load_isf_schema()
        assert schema is not None, (
            f"Failed to load ISF schema from {_VENDORED_SCHEMA_PATH}"
        )
        # Should be a dict with JSON Schema structure
        assert isinstance(schema, dict)
        # JSON Schema typically has a "$schema" or "type" key
        assert "$schema" in schema or "type" in schema or "properties" in schema

    def test_vendored_schema_is_valid_json(self) -> None:
        """The vendored schema file should be parseable as valid JSON."""
        assert _VENDORED_SCHEMA_PATH.is_file(), (
            f"Vendored schema not found at {_VENDORED_SCHEMA_PATH}"
        )
        content = _VENDORED_SCHEMA_PATH.read_text(encoding="utf-8")
        parsed = json.loads(content)  # raises JSONDecodeError if invalid
        assert isinstance(parsed, dict)
        assert len(parsed) > 0
