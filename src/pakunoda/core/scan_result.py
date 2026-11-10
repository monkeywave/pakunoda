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


@dataclass(frozen=True)
class BTFHint:
    """A BTF blob offered to `KallsymsScanner` as a `.rodata` search anchor.

    The scanner ranks its hints kernel-sized-first and then caps the list, so
    a blob's *size* matters as much as its offset: a small eBPF program's BTF
    is a real blob and a useless kallsyms anchor. This type makes a hint
    without a size unrepresentable. It lives in `core` so that
    `profile_selector` can name the type it forwards without importing a
    scanner.
    """

    offset: int
    total_size: int


def btf_hint(result: ScanResult) -> BTFHint:
    """Convert a BTF `ScanResult` into a ranked-hint value.

    Raises `ValueError` when the result carries no ``total_size``, which
    `BTFScanner` publishes on every candidate it validates; without it the
    hints could only be ranked as all-equal.
    """
    if "total_size" not in result.metadata:
        raise ValueError(
            f"BTF ScanResult at {result.offset:#x} carries no 'total_size'; "
            "a kallsyms hint cannot be ranked without it"
        )
    return BTFHint(offset=result.offset, total_size=int(result.metadata["total_size"]))
