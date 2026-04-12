"""TypeStore: output accumulator for ISF-shaped data.

TypeStore mirrors the Volatility 3 ISF JSON schema 6.2.0 structure.
Only the ISFGenerator writes to TypeStore — parsers keep their own
internal representations (e.g., BTFTypeTable preserves the type_id DAG).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pakunoda.core.constants import ISF_FORMAT_VERSION


@dataclass
class TypeStore:
    """Accumulates ISF-shaped data for final JSON serialization."""

    base_types: dict[str, dict[str, Any]] = field(default_factory=dict)
    user_types: dict[str, dict[str, Any]] = field(default_factory=dict)
    enums: dict[str, dict[str, Any]] = field(default_factory=dict)
    symbols: dict[str, dict[str, Any]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_isf_dict(self) -> dict[str, Any]:
        """Serialize to a Volatility 3 ISF JSON schema 6.2.0 dict."""
        return {
            "metadata": self._build_metadata(),
            "base_types": dict(self.base_types),
            "user_types": dict(self.user_types),
            "enums": dict(self.enums),
            "symbols": dict(self.symbols),
        }

    def _build_metadata(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "format": ISF_FORMAT_VERSION,
            "producer": {
                "name": "pakunoda",
                "version": "0.1.0",
            },
        }
        meta.update(self.metadata)
        return meta

    @property
    def type_count(self) -> int:
        """Total number of user types (structs + unions)."""
        return len(self.user_types)

    @property
    def symbol_count(self) -> int:
        """Total number of symbols."""
        return len(self.symbols)

    @property
    def base_type_count(self) -> int:
        """Total number of base types."""
        return len(self.base_types)

    @property
    def enum_count(self) -> int:
        """Total number of enums."""
        return len(self.enums)
