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


@dataclass(frozen=True)
class BTFHint:
    """A BTF blob offered to `KallsymsScanner` as a `.rodata` search anchor.

    The scanner ranks its hints kernel-sized-first and then caps the list, so
    the *size* of a blob is as load-bearing as its offset: a small eBPF program
    BTF is a real BTF blob and a useless kallsyms anchor. This type exists so
    that a producer cannot hand over a hint without stating the size. A hint
    list typed as offsets let the rank be bypassed; a hint list typed as
    `ScanResult` let it be bypassed just as quietly, because `metadata` is a
    plain `dict[str, Any]` and a producer that never wrote `total_size` ranked
    every entry equal (R162). Neither hole is expressible here.

    Lives beside `ScanResult` rather than in a scanner module because three
    producers build these -- `pipeline`'s BTF branch, its WS8 leg and
    `profile_selector` -- and `profile_selector` must not have to import a
    scanner to name the type it forwards.
    """

    offset: int
    total_size: int


def btf_hint(result: ScanResult) -> BTFHint:
    """Convert a BTF `ScanResult` into a ranked-hint value.

    Raises `ValueError` when the result carries no ``total_size``, which is the
    whole point of the adapter: `BTFScanner` publishes that key on every
    candidate it validates, and a producer synthesising results without it
    would otherwise feed the scanner a list it can only rank as all-equal.
    Failing loudly at the boundary is better than silently restoring the
    unranked truncation `BTFHint` was introduced to make unrepresentable.
    """
    if "total_size" not in result.metadata:
        raise ValueError(
            f"BTF ScanResult at {result.offset:#x} carries no 'total_size'; "
            "a kallsyms hint cannot be ranked without it"
        )
    return BTFHint(offset=result.offset, total_size=int(result.metadata["total_size"]))
