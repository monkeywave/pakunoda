"""Pakunoda — Volatility 3 ISF extractor from raw Linux memory dumps.

Extract BTF type information and kallsyms symbol tables from raw memory
dumps to generate Volatility 3 ISF JSON profiles for profile-less
Linux memory analysis.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.pipeline import PipelineResult

__version__ = "0.8.5"


def extract_isf(
    dump_path: Path,
    arch: str = "auto",
    **kwargs: object,
) -> PipelineResult:
    """Convenience function: run the full extraction pipeline.

    Args:
        dump_path: Path to the memory dump file.
        arch: Architecture ("auto", "x86_64", "aarch64").
        **kwargs: Additional PakunodaConfig overrides.

    Returns:
        PipelineResult with ISF JSON and metadata.
    """
    from pathlib import Path as _Path

    from pakunoda.config import PakunodaConfig
    from pakunoda.pipeline import Pipeline, PipelineResult

    config = PakunodaConfig(arch=arch, **kwargs)  # type: ignore[arg-type]
    return Pipeline().run(_Path(dump_path), config)


__all__ = [
    "__version__",
    "extract_isf",
]
