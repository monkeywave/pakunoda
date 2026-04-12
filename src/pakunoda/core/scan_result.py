"""Scan result dataclass with confidence scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


@dataclass(frozen=True)
class ScanResult:
    """Result from a single scanner invocation.

    Confidence scoring model:
    - 0.0-0.3: Low confidence (magic match only, no validation)
    - 0.3-0.6: Medium confidence (header valid, basic checks pass)
    - 0.6-0.8: High confidence (content validated, some fingerprints found)
    - 0.8-1.0: Very high confidence (multiple fingerprints, cross-validated)

    Selection rule: highest confidence wins; tie-break by lowest offset
    in priority scan region. Minimum confidence to use: 0.5 (configurable).
    """

    offset: int
    scanner_name: str
    confidence: float
    evidence: tuple[str, ...]
    artifact_type: Literal["btf", "kallsyms", "banner", "dtb", "kernel_config", "vmcoreinfo"]
    data: bytes | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be 0.0-1.0, got {self.confidence}")
