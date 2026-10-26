"""Characterization tests for `BTFScanner._validate_candidate` (R251).

Pinned before the function was split into helpers: each case feeds one
candidate through the validator and fixes the returned `ScanResult` (or None)
together with every log record it emitted, in order. The digests were taken
from the pre-refactor code; a change to any of them is a behaviour change.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import BTF_MAGIC, KERNEL_BTF_FINGERPRINTS
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.btf_scanner import BTFScanner
from tests.fixtures.generate_fixtures import (
    builtin_layout_section,
    filler_btf_types,
    make_btf_blob,
    struct_btf_lookalike_types,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.core.memory_dump import MemoryDump

_OFFSET = 0x100


class _FakeDump:
    """Serves *data* by offset; *fail* maps a read offset to an exception."""

    def __init__(
        self,
        data: bytes,
        fail: dict[int | tuple[int, int], BaseException] | None = None,
        *,
        truncate: bool = False,
    ) -> None:
        self._data = data
        self._fail = fail or {}
        self._truncate = truncate

    def read(self, offset: int, size: int) -> bytes:
        for key in (offset, (offset, size)):
            if key in self._fail:
                raise self._fail[key]
        if not self._truncate and offset + size > len(self._data):
            raise OutOfBoundsError(f"read {offset:#x}+{size:#x}")
        return self._data[offset : offset + size]


def _strings(count: int, *, pad_byte: bytes = b"\x00") -> bytes:
    body = b"\x00" + b"\x00".join(KERNEL_BTF_FINGERPRINTS[:count]) + b"\x00"
    return body + pad_byte * max(0, 2048 - len(body))


def _blob(count: int = 8, *, layout: bool = False) -> bytes:
    return make_btf_blob(
        filler_btf_types(2048),
        _strings(count),
        layout_data=builtin_layout_section() if layout else None,
    )


def _patch(blob: bytes, offset: int, fmt: str, *values: int) -> bytes:
    packed = struct.pack(fmt, *values)
    return blob[:offset] + packed + blob[offset + len(packed) :]


def _extra_section_blob() -> bytes:
    """A 40-byte header whose fourth pair is a zero-length extra section."""
    types, strings = filler_btf_types(2048), _strings(8)
    header = struct.pack(
        "<HBBI IIIIIIII",
        BTF_MAGIC,
        1,
        0,
        40,
        0,
        len(types),
        len(types),
        len(strings),
        0,
        0,
        0,
        0,
    )
    return header + types + strings


def _place(blob: bytes) -> bytes:
    return b"\x00" * _OFFSET + blob + b"\x00" * 64


def _case_dumps() -> dict[str, Callable[[], _FakeDump]]:
    good = _place(_blob())
    hdr_end = _OFFSET + 24
    return {
        "legacy_ok": lambda: _FakeDump(good),
        "layout_ok": lambda: _FakeDump(_place(_blob(layout=True))),
        "weak_fingerprints": lambda: _FakeDump(_place(_blob(2))),
        "no_fingerprints": lambda: _FakeDump(_place(_blob(0))),
        "header_read_fails": lambda: _FakeDump(good, {(_OFFSET, 24): RuntimeError("x")}),
        "short_header": lambda: _FakeDump(good[: _OFFSET + 10], truncate=True),
        "hdr_len_too_small": lambda: _FakeDump(_patch(good, _OFFSET + 4, "<I", 8)),
        "hdr_len_too_big": lambda: _FakeDump(_patch(good, _OFFSET + 4, "<I", 999)),
        "hdr_len_28": lambda: _FakeDump(_patch(good, _OFFSET + 4, "<I", 28)),
        "full_header_unreadable": lambda: _FakeDump(_place(_blob(layout=True))[: _OFFSET + 30]),
        "sections_do_not_tile": lambda: _FakeDump(_patch(good, hdr_end - 8, "<I", 77)),
        "too_small": lambda: _FakeDump(_place(make_btf_blob(filler_btf_types(64), b"\x00abc\x00"))),
        "zero_type_len": lambda: _FakeDump(
            _patch(_patch(good, _OFFSET + 12, "<I", 0), _OFFSET + 16, "<I", 0)
        ),
        "nonzero_flags": lambda: _FakeDump(_patch(good, _OFFSET + 3, "<B", 5)),
        "newer_version": lambda: _FakeDump(_patch(good, _OFFSET + 2, "<B", 2)),
        "older_version": lambda: _FakeDump(_patch(good, _OFFSET + 2, "<B", 0)),
        "extra_sections": lambda: _FakeDump(_place(_extra_section_blob())),
        "string_read_fails": lambda: _FakeDump(
            good, {_OFFSET + 24 + len(filler_btf_types(2048)): OSError("x")}
        ),
        "string_not_nul": lambda: _FakeDump(
            _patch(good, _OFFSET + 24 + len(filler_btf_types(2048)), "<B", 0x41)
        ),
        "string_not_printable": lambda: _FakeDump(
            _place(make_btf_blob(filler_btf_types(2048), _strings(8, pad_byte=b"\xff")))
        ),
        "blob_unreadable": lambda: _FakeDump(
            good, {(_OFFSET, len(_blob())): OutOfBoundsError("x")}
        ),
        "type_walk_rejects": lambda: _FakeDump(
            _place(make_btf_blob(struct_btf_lookalike_types(2048), _strings(8)))
        ),
    }


#: sha256[:16] of (repr(result), [(level, message), ...]) from the
#: pre-refactor `_validate_candidate`.
_EXPECTED: dict[str, str] = {
    "blob_unreadable": "8093f1d6b5ca93e6",
    "extra_sections": "483eb2a577354185",
    "full_header_unreadable": "a92e3928afea4947",
    "hdr_len_28": "a92e3928afea4947",
    "hdr_len_too_big": "a92e3928afea4947",
    "hdr_len_too_small": "a92e3928afea4947",
    "header_read_fails": "a92e3928afea4947",
    "layout_ok": "28d4821e8dd8927b",
    "legacy_ok": "4932b5060e185ab8",
    "newer_version": "e82a81e7a2e46170",
    "no_fingerprints": "02c50a1cfef50253",
    "nonzero_flags": "8dfe971a03e316e2",
    "older_version": "a92e3928afea4947",
    "sections_do_not_tile": "a92e3928afea4947",
    "short_header": "a92e3928afea4947",
    "string_not_nul": "29aa3bc3b8c6261e",
    "string_not_printable": "a92e3928afea4947",
    "string_read_fails": "a92e3928afea4947",
    "too_small": "a92e3928afea4947",
    "type_walk_rejects": "afca25fdfc5a6fd3",
    "weak_fingerprints": "641b64e63002ed04",
    "zero_type_len": "a92e3928afea4947",
}


def _observe(dump: _FakeDump, caplog: pytest.LogCaptureFixture) -> str:
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="pakunoda.scanners.btf_scanner"):
        result = BTFScanner()._validate_candidate(cast_dump(dump), _OFFSET, None, PakunodaConfig())
    logs = [(r.levelname, r.getMessage()) for r in caplog.records]
    return hashlib.sha256(repr((result, logs)).encode()).hexdigest()[:16]


def cast_dump(dump: _FakeDump) -> MemoryDump:
    return dump  # type: ignore[return-value]


@pytest.mark.parametrize("case", sorted(_case_dumps()))
def test_validate_candidate_is_unchanged(case: str, caplog: pytest.LogCaptureFixture) -> None:
    assert _observe(_case_dumps()[case](), caplog) == _EXPECTED[case]
