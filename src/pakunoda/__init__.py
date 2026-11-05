"""Pakunoda — Volatility 3 ISF extractor from raw Linux memory dumps.

Extract BTF type information and kallsyms symbol tables from raw memory
dumps to generate Volatility 3 ISF JSON profiles for profile-less
Linux memory analysis.
"""

from __future__ import annotations

import importlib
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda import probes
    from pakunoda.paging_root import PagingResult
    from pakunoda.pipeline_stages.clock import CancelRequested, StageProgress
    from pakunoda.pipeline_stages.result import PipelineResult

__version__ = "1.0.9"

# A library configures no logging of its own (the stdlib's advice for
# libraries). Without a handler anywhere on the chain, Python's last-resort
# handler prints every WARNING record to stderr, so a caller who configured no
# logging saw donor-selection prose on its stderr. Records still propagate to
# any handler the application installs -- the CLI's `logging.basicConfig` on
# the root logger among them -- and what a caller needs to act on is in
# `PipelineResult.warnings`.
logging.getLogger(__name__).addHandler(logging.NullHandler())


def extract_isf(
    dump_path: Path,
    arch: str = "auto",
    *,
    progress: StageProgress | None = None,
    cancel: CancelRequested | None = None,
    timeout_s: float | None = None,
    **kwargs: object,
) -> PipelineResult:
    """Run the full extraction pipeline on one memory image.

    Built to be run as a background job: it never raises for a run that
    stops early. A timeout, a cancel or an extraction failure all return a
    `PipelineResult` with ``success`` False and the reason in ``errors``.

    Args:
        dump_path: Path to the memory dump file.
        arch: Architecture ("auto", "x86_64", "aarch64", ...).
        progress: ``progress(stage, elapsed_seconds)``, called synchronously
            on the calling thread once per stage boundary, immediately before
            the named stage starts. The second argument is seconds since the
            run began, **not** a completion fraction: stages are skipped or
            repeated per dump, so no honest fraction exists. Exceptions it
            raises are logged and ignored -- they never fail the run.
        cancel: Zero-argument predicate polled at every deadline checkpoint
            (stage boundaries and inside the BTF/kallsyms sweeps; e.g.
            ``threading.Event().is_set``). Once it returns true the run
            returns with ``success`` False, ``timed_out`` False and an error
            starting "Cancelled by the caller". Must be cheap and must not
            raise. Ignored once a profile has been built, so a late cancel
            still returns that profile.
        timeout_s: Seconds before the run gives up; the same setting as the
            ``scan_timeout_seconds`` config override. Passing both with
            different values raises `ValueError`.
        **kwargs: Additional `PakunodaConfig` overrides, e.g.
            ``offline=True`` or ``skip_donor=True``.

    Returns:
        A `PipelineResult`. ``isf_json`` holds the profile when ``success``
        is True; ``errors`` says why when it is False.

    Raises:
        ValueError: *timeout_s* and ``scan_timeout_seconds`` are both given
            with different values.
        TypeError: A keyword in *kwargs* is not a `PakunodaConfig` field.
    """
    from pathlib import Path as _Path

    from pakunoda.config import PakunodaConfig
    from pakunoda.pipeline import Pipeline

    _merge_timeout(kwargs, timeout_s)
    config = PakunodaConfig(arch=arch, **kwargs)  # type: ignore[arg-type]
    return Pipeline().run(_Path(dump_path), config, progress=progress, cancel=cancel)


def _merge_timeout(overrides: dict[str, object], timeout_s: float | None) -> None:
    """Fold *timeout_s* into the config *overrides*; ValueError if they disagree."""
    if timeout_s is None:
        return
    configured = overrides.setdefault("scan_timeout_seconds", timeout_s)
    if configured != timeout_s:
        raise ValueError(
            f"timeout_s={timeout_s!r} conflicts with "
            f"scan_timeout_seconds={configured!r}; pass one of them"
        )


#: The library API, resolved on first access by `__getattr__`: ``probes`` pulls
#: in every scanner (~60 ms measured), which ``import pakunoda`` -- for
#: ``__version__`` or `extract_isf` -- should not pay. ``name -> (module,
#: attribute)``; attribute None means the module itself.
_LAZY_EXPORTS: dict[str, tuple[str, str | None]] = {
    "probes": ("pakunoda.probes", None),
    "PagingResult": ("pakunoda.paging_root", "PagingResult"),
    "PipelineResult": ("pakunoda.pipeline_stages.result", "PipelineResult"),
    "StageProgress": ("pakunoda.pipeline_stages.clock", "StageProgress"),
    "CancelRequested": ("pakunoda.pipeline_stages.clock", "CancelRequested"),
}


def __getattr__(name: str) -> object:
    """Import a `_LAZY_EXPORTS` name on first access and cache it on the package."""
    if name not in _LAZY_EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute = _LAZY_EXPORTS[name]
    module = importlib.import_module(module_name)
    value = module if attribute is None else getattr(module, attribute)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_LAZY_EXPORTS})


#: Spelled out, not built from `_LAZY_EXPORTS`: type checkers read only a
#: literal ``__all__``, and mypy strict refuses ``from pakunoda import
#: PipelineResult`` from a computed one (measured). `test_public_api` keeps
#: the two in step, sorted as `docs/library/stability.md` quotes it.
__all__ = [
    "CancelRequested",
    "PagingResult",
    "PipelineResult",
    "StageProgress",
    "__version__",
    "extract_isf",
    "probes",
]
