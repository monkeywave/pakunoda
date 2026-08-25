"""Shared test fixtures and factories for pakunoda tests.

Besides the pytest fixtures, this module holds the two families of builder that
the suite kept re-deriving: the minimal ISF skeleton (:func:`isf`,
:func:`isf_file`) and the mocked scan results a ``Pipeline`` run needs
(:func:`banner_result` and friends). Import them directly --
``from tests.conftest import isf`` -- rather than copying a skeleton, and keep a
thin local wrapper in the test module when a suite needs its own defaults.
"""

from __future__ import annotations

import json
import os
import struct
from datetime import datetime
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from pakunoda import __version__
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.type_store import TypeStore

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def default_config() -> PakunodaConfig:
    """Default configuration for testing."""
    return PakunodaConfig()


@pytest.fixture
def empty_type_store() -> TypeStore:
    """Empty TypeStore for testing."""
    return TypeStore()


# ---------------------------------------------------------------------------
# ISF builders
# ---------------------------------------------------------------------------

ISF_FORMAT = "6.2.0"
POINTER_BASE_TYPE: dict[str, Any] = {
    "size": 8,
    "signed": False,
    "kind": "int",
    "endian": "little",
}
DEFAULT_PRODUCER: dict[str, Any] = {"name": "pakunoda", "version": __version__}


def isf(
    *,
    producer: dict[str, Any] | None = None,
    user_types: dict[str, Any] | None = None,
    symbols: dict[str, Any] | None = None,
    base_types: dict[str, Any] | None = None,
    enums: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Smallest ISF satisfying schema 6.2.0, with the given sections merged in.

    The skeleton is ``format: 6.2.0``, a Pakunoda producer block, a single
    ``pointer`` base type and three empty sections. Every argument is merged
    into its section rather than replacing it, so the ``pointer`` base type
    survives a ``base_types`` override.
    """
    profile: dict[str, Any] = {
        "metadata": {
            "format": ISF_FORMAT,
            "producer": dict(producer if producer is not None else DEFAULT_PRODUCER),
        },
        "base_types": {"pointer": dict(POINTER_BASE_TYPE)},
        "user_types": {},
        "enums": {},
        "symbols": {},
    }
    for section, entries in (
        ("base_types", base_types),
        ("user_types", user_types),
        ("enums", enums),
        ("symbols", symbols),
    ):
        if entries:
            profile[section].update(entries)
    return profile


def isf_file(
    directory: Path,
    name: str,
    *,
    mtime: datetime | float | None = None,
    **isf_kwargs: Any,
) -> Path:
    """Write :func:`isf` to ``directory/name``, optionally back-dating its mtime."""
    path = directory / name
    path.write_text(json.dumps(isf(**isf_kwargs)), encoding="utf-8")
    if mtime is not None:
        stamp = mtime.timestamp() if isinstance(mtime, datetime) else float(mtime)
        os.utime(path, (stamp, stamp))
    return path


# ---------------------------------------------------------------------------
# Pipeline mocks
# ---------------------------------------------------------------------------


def banner_result(
    offset: int = 0x1000,
    confidence: float = 0.9,
    version: str = "6.1.0",
    arch_hint: str = "x86_64",
) -> ScanResult:
    """Create a minimal banner ScanResult."""
    banner_text = (
        f"Linux version {version} (gcc (test) 12.0, {arch_hint}-linux-gnu) #1"
    )
    return ScanResult(
        offset=offset,
        scanner_name="linux_banner",
        confidence=confidence,
        evidence=("has_build_number", "has_timestamp", "clean_termination"),
        artifact_type="banner",
        data=banner_text.encode(),
        metadata={
            "banner_text": banner_text,
            "kernel_version": version,
        },
    )


def btf_result(offset: int = 0x100_0000, confidence: float = 0.85) -> ScanResult:
    """Create a minimal BTF ScanResult with some fake data."""
    return ScanResult(
        offset=offset,
        scanner_name="btf",
        confidence=confidence,
        evidence=("magic_match", "header_valid"),
        artifact_type="btf",
        data=b"\x9f\xeb" + b"\x00" * 100,
        metadata={},
    )


def kallsyms_result(
    offset: int = 0x200_0000,
    symbols: dict[str, int] | None = None,
    symbol_types: dict[str, str] | None = None,
) -> ScanResult:
    """Create a minimal kallsyms ScanResult.

    *symbol_types* carries the kallsyms type letters a real scan now reports.
    Omitted by default, and then the key is absent rather than empty, so the
    pipeline classifies every symbol as KERNEL_IMAGE -- the behaviour before
    address classes existed. Tests that model a class other than that one, such
    as a `CONFIG_ABSOLUTE_PERCPU` offset, must pass the letters explicitly,
    because that is what the kernel's own table would have supplied.
    """
    if symbols is None:
        symbols = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "init_task": 0xFFFF_FFFF_8200_0000,
            "modules": 0xFFFF_FFFF_8300_0000,
            "linux_banner": 0xFFFF_FFFF_8400_0000,
        }
    metadata: dict[str, Any] = {"symbols": symbols}
    if symbol_types is not None:
        metadata["symbol_types"] = symbol_types
    return ScanResult(
        offset=offset,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=("token_table_valid",),
        artifact_type="kallsyms",
        data=None,
        metadata=metadata,
    )


def mock_type_table() -> MagicMock:
    """Create a mock BTFTypeTable with structs and unions."""
    table = MagicMock()
    table.structs = {"task_struct": MagicMock(), "mm_struct": MagicMock()}
    table.unions = {"some_union": MagicMock()}
    table.__len__ = lambda self: 10
    return table


def mock_type_store() -> TypeStore:
    """Create a minimal TypeStore that can produce an ISF dict."""
    store = TypeStore()
    store.base_types = {"pointer": dict(POINTER_BASE_TYPE)}
    store.user_types = {"task_struct": {"size": 4, "fields": {}}}
    return store


def mock_dump_context() -> MagicMock:
    """Create a mock MemoryDump context manager."""
    mock_dump = MagicMock()
    mock_dump.__len__ = lambda self: 0x1000_0000  # 256 MB
    mock_dump.__enter__ = lambda self: self
    mock_dump.__exit__ = lambda self, *a: None
    return mock_dump


def lime_header(phys_start: int, phys_end: int, version: int = 1) -> bytes:
    """One LiME segment header, for suites that build synthetic dumps.

    ``phys_end`` is inclusive, as the on-disk format has it. Kept here rather
    than re-derived per suite because the layout is spelled in several places
    already and a format change should be one edit.
    """
    header = struct.pack("<IIQQ", LIME_MAGIC, version, phys_start, phys_end)
    return header + b"\x00" * (LIME_HEADER_SIZE - len(header))
