"""Shared test fixtures and factories for pakunoda tests.

Besides the pytest fixtures, this module holds the two families of builder that
the suite kept re-deriving: the minimal ISF skeleton (:func:`isf`,
:func:`isf_file`) and the mocked scan results a ``Pipeline`` run needs
(:func:`banner_result` and friends). Import them directly --
``from tests.conftest import isf`` -- rather than copying a skeleton, and keep a
thin local wrapper in the test module when a suite needs its own defaults.

It also holds the measured ARM64 address landmarks several suites pin
independently, :func:`image_va_floor`, the guarded way to ask an
``ArchDefinition`` for its kernel-image floor, and
:func:`emitted_non_exempt_addresses`, the one statement of the frame-homogeneity
check the unit and integration suites both assert.
"""

from __future__ import annotations

import json
import os
import struct
from contextlib import ExitStack
from datetime import datetime
from itertools import count
from typing import TYPE_CHECKING, Any, Protocol
from unittest.mock import MagicMock

import pytest

from pakunoda import __version__
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.type_store import TypeStore
from pakunoda.donor_data_symbols import FRAME_EXEMPT_SYMBOLS

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition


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
# Emitted-symbol frame checks
# ---------------------------------------------------------------------------


def emitted_non_exempt_addresses(symbols: Mapping[str, Any]) -> set[int]:
    """Every address in an emitted ISF symbol table that is not frame-exempt.

    This is *the* statement of the frame-homogeneity check: a profile may hold
    addresses in exactly one frame, and the only names allowed to sit outside
    that rule are the ones `donor_data_symbols.FRAME_EXEMPT_SYMBOLS` names --
    symbols Volatility reads a declared property of and never dereferences.

    `FRAME_EXEMPT_SYMBOLS` is public precisely so that the unit suite and the
    real-dump integration suite share one exemption list, and this helper is
    public for the same reason one level up. A second copy of these four lines
    is how the two suites come to disagree about which names are exempt, and a
    disagreement there reads as a passing test rather than as a conflict.

    Entries with no ``address`` key are skipped: a symbol table may carry
    type-only entries, and those state no frame at all.
    """
    return {
        entry["address"]
        for name, entry in symbols.items()
        if name not in FRAME_EXEMPT_SYMBOLS and "address" in entry
    }


# ---------------------------------------------------------------------------
# Measured ARM64 address landmarks
# ---------------------------------------------------------------------------
#
# Three addresses that several suites pin independently. They live here so that
# correcting a measurement is one edit rather than a hunt across files under
# different names. Two are re-derivable from the ground-truth ISFs under
# `experiments/dumps/acquired/` and were checked against them; the third is a
# vmalloc allocation and appears in no ISF, so it is only ever a recorded
# measurement.

#: `_end` of `debian-12_6.1.0-28-arm64`, from `symbols._end.address` in that
#: image's `.gt.isf.json`. 26.6 MiB above its `KIMAGE_VADDR` of
#: 0xFFFF_8000_0800_0000, and so the measurement that says how far the image
#: window has to reach on a pre-6.6 arm64 kernel.
ARM64_DEBIAN_12_END = 0xFFFF_8000_09AA_0000

#: The lowest real `struct module` allocation measured on
#: `debian-12_6.1.0-28-arm64`, 385.5 MiB above that same `KIMAGE_VADDR`. The
#: upper half of the bracket the image reach was chosen inside, and a vmalloc
#: address, so it cannot be re-derived from any ISF.
ARM64_LOWEST_MODULE_ALLOCATION = 0xFFFF_8000_2018_00C8

#: The global `modules` list head of `fedora-40_6.8.5-301.fc40.aarch64`, from
#: `symbols.modules.address` in that image's `.gt.isf.json`. A post-6.6 kernel,
#: so it sits ~2 GiB above where a release-less window would put it -- which is
#: what makes it the address the version-keyed window exists to admit.
ARM64_FEDORA_40_MODULES_HEAD = 0xFFFF_8000_82E1_9640

#: `KIMAGE_VADDR` at `VA_BITS_MIN = 39`, the layout an Android GKI kernel runs,
#: whose image window is ``[0xffffffc008000000, 0xffffffc00fffffff]``. It sits
#: 0x7fc000000000 **above** the 48-bit `KIMAGE_VADDR` of 0xffff800008000000, not
#: below it: the 39-bit base is the larger number. Four docstrings -- two of
#: them in `src/` -- said "below" before this was measured.
#:
#: A literal rather than a call to `kernel_image_va_range`, deliberately: that
#: function is what the suites using this constant test, so deriving it would
#: make every one of their assertions agree with whatever the window happens to
#: say. That is the one case where this block's usual "derive it" instinct is
#: wrong.
ARM64_39BIT_IMAGE_FLOOR = 0xFFFF_FFC0_0800_0000


def image_va_floor(arch: ArchDefinition, version_hint: str | None = None) -> int:
    """The inclusive low bound of *arch*'s kernel-image window.

    `ArchDefinition.kernel_image_va_range` returns None when it cannot state a
    window at the requested width, and `mypy` does not cover `tests/`, so a bare
    ``[0]`` on it fails as a `TypeError` from inside whichever fixture builder
    happened to call it. This asserts instead, so a future architecture or a
    changed default width surfaces as a readable failure at the call site.

    The window is version-keyed on arm64, so the release a fixture is pretending
    to be must be the release the bound is derived from; passing None asks for
    the architecture's narrowest modelled window, which is what a recovery with
    no release in hand also gets.
    """
    window = arch.kernel_image_va_range(kernel_version=version_hint)
    assert window is not None, f"{arch.name} states no image window at its default width"
    return window[0]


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
    """Create a mock MemoryDump context manager.

    ``format.physical_ranges()`` is stubbed to the empty list rather than left
    as an unconfigured attribute. The two are not equivalent: an unconfigured
    `MagicMock` attribute is *truthy* yet iterates empty, a combination no real
    `DumpFormat` can produce, and every caller written as ``if not ranges:
    decline`` followed by ``max(end for _, end in ranges)`` -- which is how
    `init_task.synthesize_init_task_va` reads it -- sails past the guard and
    dies on ``ValueError: max() iterable argument is empty``. The double was
    only ever safe because no suite reached such a caller; the moment the
    data-symbol gate widened, ten orchestrator tests failed on the double
    rather than on the pipeline.

    The empty list is also the honest description of this double: it declares
    no physical extents, so a recovery that needs to sweep the dump declines,
    which is what a bare `MagicMock` cannot say. A real range is deliberately
    *not* used -- `core.dump_viability` reads the same call, and handing it an
    extent it can page through makes it abort every run with "all pages are
    byte-identical". Suites that need a sweep to succeed override this.
    """
    mock_dump = MagicMock()
    mock_dump.__len__ = lambda self: 0x1000_0000  # 256 MB
    mock_dump.__enter__ = lambda self: self
    mock_dump.__exit__ = lambda self, *a: None
    mock_dump.format.physical_ranges.return_value = []
    return mock_dump


def lime_header(phys_start: int, phys_end: int, version: int = 1) -> bytes:
    """One LiME segment header, for suites that build synthetic dumps.

    ``phys_end`` is inclusive, as the on-disk format has it. Kept here rather
    than re-derived per suite because the layout is spelled in several places
    already and a format change should be one edit.
    """
    header = struct.pack("<IIQQ", LIME_MAGIC, version, phys_start, phys_end)
    return header + b"\x00" * (LIME_HEADER_SIZE - len(header))


class LimeFactory(Protocol):
    """Builds a LiME dump from ``(physical_start, payload)`` segments."""

    def __call__(self, *segments: tuple[int, bytes]) -> MemoryDump: ...


@pytest.fixture
def lime_dump(tmp_path: Path) -> Iterator[LimeFactory]:
    """A factory for real LiME `MemoryDump`s with a gap between the segments.

    What makes the gap real is the declared extents, not the packing: each
    segment states its own physical start, so two segments whose extents do not
    touch produce a ``physical_ranges`` list with a hole in it -- the exact
    shape the CentOS 7 capture has, and the one `MemoryDump.read` now refuses
    to cross. The extents are arguments to `conftest.lime_header`, so this
    builds on that rather than re-deriving the layout, which that helper exists
    to keep in one place.
    """
    with ExitStack() as stack:
        counter = count()

        def build(*segments: tuple[int, bytes]) -> MemoryDump:
            path = tmp_path / f"lime-{next(counter)}.lime"
            with path.open("wb") as image:
                for phys_start, payload in segments:
                    image.write(
                        lime_header(phys_start, phys_start + len(payload) - 1)
                    )
                    image.write(payload)
            return stack.enter_context(MemoryDump(path))

        yield build


# ── donor-gate stubs ─────────────────────────────────────────────────
#
# The structural gate (`profile_selector._gate_selected_profile`) probes every
# donor against the dump, so selection and provenance suites that never meant
# to exercise the probe still have to hand it something it can read. These
# three encode that contract in one place: when the probe grows a check or
# reads another `task_struct` member, this is the only edit.


def probeable_task_struct() -> dict[str, Any]:
    """A `task_struct` complete enough for the structural gate to probe.

    An empty ``user_types`` is not a neutral stub: a profile with no
    ``task_struct`` contradicts the dump on its face, and the gate refuses it
    whether or not an anchor was found. Offsets are arbitrary -- a suite with
    no banner and no scan anchor reaches an inconclusive verdict before any of
    them is read.
    """
    return {
        "task_struct": {
            "kind": "struct",
            "size": 0x100,
            "fields": {
                "comm": {"offset": 0x40, "type": {"kind": "base", "name": "char"}},
                "pid": {"offset": 0x10, "type": {"kind": "base", "name": "int"}},
                "tgid": {"offset": 0x14, "type": {"kind": "base", "name": "int"}},
                "mm": {"offset": 0x20, "type": {"kind": "base", "name": "long"}},
                "tasks": {"offset": 0x30, "type": {"kind": "base", "name": "long"}},
            },
        }
    }


def probeable_dump() -> MagicMock:
    """A dump stand-in whose init_task reads back as a genuine one.

    Used where the leg under test supplies a real anchor, so the probe reads
    for real. The dump is made to *agree* with the donor rather than
    contradict it: the suite is testing selection, not the gate.
    """
    dump = MagicMock()
    dump.read_cstring.return_value = b"swapper/0"
    dump.read_u32.return_value = 0
    dump.read_u64.return_value = 0
    dump.read.return_value = b"\x00" * 8
    return dump


def probeable_arch(pointer_size: int = 8) -> MagicMock:
    """An arch stand-in whose pointer arithmetic is real.

    The probe renders the pointers it reads into its check details, and a bare
    MagicMock's `mask_pointer` result has no hex format.

    ``name`` is a string that is deliberately *not* ``"x86_64"``, so
    `profile_probe._calibrate_direct_map` declines on its first statement and
    the cycle check stays off the direct-map walk. That makes this stand-in
    "some architecture other than x86_64, at *pointer_size* bytes" -- a pairing
    no real `ArchDefinition` has, which is why the width is a parameter: a
    suite covering a 32-bit case must state 4 rather than inherit 8 and pass
    for the wrong reason.
    """
    arch = MagicMock()
    arch.name = "stub-arch"
    arch.pointer_size = pointer_size
    arch.mask_pointer.side_effect = lambda value: value
    arch.is_kernel_va.return_value = True
    return arch
