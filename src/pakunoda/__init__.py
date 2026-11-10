"""Pakunoda — Volatility 3 ISF extractor from raw Linux memory dumps.

Recovers type information (BTF, or a donor profile when the kernel has none)
and symbols (kallsyms and fallbacks) from a raw memory image and emits a
Volatility 3 ISF profile for it. `extract_isf` runs the whole pipeline; the
`probes`, `btf`, `isf` and `checks` modules expose its individual steps.
"""

from __future__ import annotations

import importlib
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from pakunoda import btf, checks, errors, isf, probes
    from pakunoda.checks import Check
    from pakunoda.config import PakunodaConfig
    from pakunoda.paging_root import PagingResult
    from pakunoda.pipeline_stages.clock import CancelRequested, StageProgress
    from pakunoda.pipeline_stages.result import PipelineResult

__version__ = "1.1.0"

# A library configures no logging of its own. The NullHandler keeps Python's
# last-resort handler from printing WARNING records to an unconfigured
# caller's stderr; records still propagate to any handler the application
# installs, and what a caller must act on is in `PipelineResult.warnings`.
logging.getLogger(__name__).addHandler(logging.NullHandler())


def extract_isf(
    dump_path: Path,
    arch: str = "auto",
    *,
    config: PakunodaConfig | None = None,
    progress: StageProgress | None = None,
    cancel: CancelRequested | None = None,
    timeout_s: float | None = None,
    checks: Sequence[Check] | None = None,
    **kwargs: object,
) -> PipelineResult:
    """Run the full extraction pipeline on one memory image.

    Never raises for a run that stops early: a timeout, a cancel or a failed
    extraction returns a result with ``success`` False and the reason in ``errors``.

    Args:
        dump_path: Path to the memory dump file.
        arch: "auto" or an architecture name ("x86_64", "aarch64", ...). With
            *config*, "auto" leaves ``config.arch`` in charge.
        config: A prepared `PakunodaConfig`, overridden by *kwargs*; None builds one.
        progress: ``progress(stage, elapsed_seconds)``, called on the calling thread
            just before each stage starts; exceptions it raises are logged and ignored.
        cancel: Cheap, non-raising predicate (e.g. ``threading.Event().is_set``)
            polled at every deadline checkpoint; once true the run stops with an
            error starting "Cancelled by the caller". Ignored once a profile exists.
        timeout_s: Seconds before the run gives up (``scan_timeout_seconds``).
        checks: `pakunoda.checks.Check`s run over the profile of a successful
            run; None runs the registered ones (`pakunoda.checks.registered_checks`).
            Advisory: findings go to ``validation_findings`` and, prefixed
            ``"Validation: "``, to ``errors``/``warnings``, never to ``success``.
        **kwargs: Further `PakunodaConfig` overrides, e.g. ``offline=True``.

    Returns:
        A `PipelineResult`; ``isf_json`` holds the profile when ``success`` is True.

    Raises:
        ValueError: *timeout_s* disagrees with ``scan_timeout_seconds``, or *arch*
            with ``config.arch``.
        TypeError: A keyword in *kwargs* is not a `PakunodaConfig` field.
    """
    from pathlib import Path as _Path

    from pakunoda.checks import registered_checks
    from pakunoda.pipeline import Pipeline

    run_config = _run_config(arch, config, timeout_s, kwargs)
    run_checks = registered_checks() if checks is None else tuple(checks)
    return Pipeline().run(
        _Path(dump_path), run_config, progress=progress, cancel=cancel, checks=run_checks
    )


def _run_config(
    arch: str,
    config: PakunodaConfig | None,
    timeout_s: float | None,
    overrides: dict[str, object],
) -> PakunodaConfig:
    """The run's config: *config* (or a fresh one) with *arch*, *timeout_s* and *overrides*."""
    import dataclasses  # here, not at the top: keeps `import pakunoda` cheap before 3.14

    from pakunoda.config import PakunodaConfig

    if config is None:
        _merge_timeout(overrides, timeout_s)
        return PakunodaConfig(arch=arch, **overrides)  # type: ignore[arg-type]
    _merge_arch(overrides, arch, config.arch)
    if config.scan_timeout_seconds is not None:
        overrides.setdefault("scan_timeout_seconds", config.scan_timeout_seconds)
    _merge_timeout(overrides, timeout_s)
    return dataclasses.replace(config, **overrides)  # type: ignore[arg-type]


def _merge_arch(overrides: dict[str, object], arch: str, configured: str) -> None:
    """Fold a non-auto *arch* into *overrides*; ValueError if *configured* names another."""
    if arch == "auto":
        return
    if configured not in ("auto", arch):
        raise ValueError(
            f"arch={arch!r} conflicts with config.arch={configured!r}; pass one of them"
        )
    overrides["arch"] = arch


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


#: The library API, resolved on first access by `__getattr__` so that
#: ``import pakunoda`` does not pay for importing every scanner. ``name ->
#: (module, attribute)``; attribute None means the module itself.
_LAZY_EXPORTS: dict[str, tuple[str, str | None]] = {
    "probes": ("pakunoda.probes", None),
    "btf": ("pakunoda.btf", None),
    "checks": ("pakunoda.checks", None),
    "errors": ("pakunoda.errors", None),
    "isf": ("pakunoda.isf", None),
    "PakunodaConfig": ("pakunoda.config", "PakunodaConfig"),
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
#: literal ``__all__``, and mypy strict rejects ``from pakunoda import
#: PipelineResult`` from a computed one. `test_public_api` keeps the two in
#: step, sorted as `docs/library/stability.md` quotes it.
__all__ = [
    "CancelRequested",
    "PagingResult",
    "PakunodaConfig",
    "PipelineResult",
    "StageProgress",
    "__version__",
    "btf",
    "checks",
    "errors",
    "extract_isf",
    "isf",
    "probes",
]
