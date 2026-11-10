"""Build and judge Volatility 3 ISF documents -- the library API.

`generate_isf` turns a parsed BTF table (`pakunoda.btf.parse_btf`) and an
optional symbol table into an ISF document. `validate` checks a document for
Volatility 3 compatibility, running the built-in checks and then any checks
registered through `pakunoda.checks`. `document_plugin_readiness` judges a
document against each Volatility plugin's contract::

    from pakunoda import isf

    profile = isf.generate_isf(table, "x86_64", symbols=kallsyms)
    result = isf.validate(profile, check_schema=False)
    if not result.is_valid:
        print(result.errors)
    summary = isf.readiness_summary(isf.document_plugin_readiness(profile))
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.checks import registered_checks
from pakunoda.generators.isf_validator import (
    MissingRequirement,
    PluginReadiness,
    ValidationResult,
    Verdict,
    document_plugin_readiness,
    readiness_summary,
    validate_isf,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.checks import Check
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.probes import ArchLike

__all__ = [
    "MissingRequirement",
    "PluginReadiness",
    "ValidationResult",
    "Verdict",
    "document_plugin_readiness",
    "generate_isf",
    "readiness_summary",
    "validate",
]


def generate_isf(
    table: BTFTypeTable,
    arch: ArchLike,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
    kernel_release: str | None = None,
) -> dict[str, Any]:
    """Generate an ISF document from a parsed BTF table.

    This is the BTF leg's generator alone: no symbol recovery, no donor, no
    post-processing. `pakunoda.extract_isf` runs the whole pipeline.

    Args:
        table: The kernel's types, from `pakunoda.btf.parse_btf`.
        arch: Architecture name or definition (see `pakunoda.probes.resolve_arch`).
        symbols: Symbol name to address, e.g. from a kallsyms scan. None emits
            no addressed symbols.
        banner_bytes: The image's ``linux_banner`` bytes, emitted as the
            symbol's ``constant_data`` that Volatility matches the profile on.
        kernel_release: The banner's release string, e.g. ``"6.1.0-21-amd64"``;
            it narrows how version-dependent symbols are typed.

    Returns:
        The ISF document as a JSON-ready dict.

    Raises:
        ValueError: *arch* is an unknown name.
    """
    # Imported here: `pakunoda.probes` pulls in the scanners, which validating a
    # document never needs.
    from pakunoda.generators.isf_generator import ISFGenerator
    from pakunoda.probes import resolve_arch

    generator = ISFGenerator(
        table,
        resolve_arch(arch),
        symbols=None if symbols is None else dict(symbols),
        banner_bytes=banner_bytes,
        kernel_release=kernel_release,
    )
    return generator.generate().to_isf_dict()


def validate(
    isf: dict[str, Any],
    *,
    check_schema: bool = True,
    checks: Iterable[Check] | None = None,
    arch: str | None = None,
) -> ValidationResult:
    """Validate an ISF document for Volatility 3 compatibility.

    The built-in checks run first, then *checks* -- the latter only when every
    required top-level section is present. A check that raises becomes an
    ERROR finding instead of stopping the run.

    Args:
        isf: The ISF document.
        check_schema: Also validate against the Volatility 3 JSON schema. That
            costs seconds on a full profile; the other checks cost milliseconds.
        checks: Extra checks to run. None runs every check registered with
            `pakunoda.checks.register_check`; pass ``()`` for built-ins only.
        arch: Architecture name the checks see as `CheckContext.arch`.

    Returns:
        A `ValidationResult`: ``is_valid``, the ``errors`` and ``warnings``
        prose, and every `Finding` in ``findings``.
    """
    extra = registered_checks() if checks is None else tuple(checks)
    return validate_isf(isf, check_schema=check_schema, checks=extra, arch=arch)
