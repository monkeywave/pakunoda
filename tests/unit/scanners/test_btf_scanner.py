"""Tests for BTFScanner banner-radius fallback behaviour.

Regression coverage for the ARM64 finding: the banner-radius optimisation
must fall through to a full-dump scan when it finds only tiny program
BTFs (no kernel-sized vmlinux BTF) within the configured radii.
"""

from __future__ import annotations

import struct
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    BTF_HDR_MIN_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
    KERNEL_BTF_FINGERPRINTS,
    KERNEL_BTF_MIN_TOTAL_SIZE,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners import btf_scanner as btf_scanner_mod
from pakunoda.scanners.btf_scanner import BTFScanner, _has_kernel_sized_btf


def _make_btf_blob(type_len: int, fingerprints: tuple[bytes, ...]) -> bytes:
    """Build a minimum-viable BTF blob that passes the 4-stage validator.

    The BTF parser itself is not exercised here — we only need bytes that
    satisfy BTFScanner's header, string section, and fingerprint checks.
    """
    header_size = BTF_HDR_MIN_SIZE  # 24
    str_section = b"\x00" + b"\x00".join(fingerprints) + b"\x00"
    # Pad string section to a stable minimum (validator samples up to 4 KB).
    if len(str_section) < 128:
        str_section = str_section + b"\x00" * (128 - len(str_section))
    str_len = len(str_section)
    # type section is opaque to the scanner (only the parser inspects it).
    type_section = b"\x00" * type_len

    # Header layout: <HBB I I I I I
    # magic, version, flags, hdr_len, type_off, type_len, str_off, str_len
    header = struct.pack(
        "<HBBIIIII",
        BTF_MAGIC,
        BTF_VERSION,
        0,  # flags
        header_size,
        0,  # type_off
        type_len,
        type_len,  # str_off = type_off + type_len
        str_len,
    )
    return header + type_section + str_section


def _write_dump(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


@pytest.fixture
def kernel_fingerprints() -> tuple[bytes, ...]:
    # Use at least 8 of the real kernel fingerprint strings so validation
    # produces "strong_kernel_fingerprint" evidence.
    return KERNEL_BTF_FINGERPRINTS[:10]


class TestHasKernelSizedBtf:
    def test_empty_list_returns_false(self) -> None:
        assert _has_kernel_sized_btf([]) is False

    def test_tiny_only_returns_false(self) -> None:
        tiny = ScanResult(
            offset=0,
            scanner_name="btf",
            confidence=0.5,
            evidence=("magic_ok",),
            artifact_type="btf",
            data=None,
            metadata={"total_size": KERNEL_BTF_MIN_TOTAL_SIZE - 1},
        )
        assert _has_kernel_sized_btf([tiny]) is False

    def test_kernel_sized_returns_true(self) -> None:
        big = ScanResult(
            offset=0,
            scanner_name="btf",
            confidence=0.9,
            evidence=("magic_ok", "header_valid"),
            artifact_type="btf",
            data=None,
            metadata={"total_size": KERNEL_BTF_MIN_TOTAL_SIZE},
        )
        assert _has_kernel_sized_btf([big]) is True

    def test_mixed_tiny_and_big_returns_true(self) -> None:
        tiny = ScanResult(
            offset=0, scanner_name="btf", confidence=0.5, evidence=(),
            artifact_type="btf", data=None, metadata={"total_size": 1024},
        )
        big = ScanResult(
            offset=4096, scanner_name="btf", confidence=0.9, evidence=(),
            artifact_type="btf", data=None,
            metadata={"total_size": KERNEL_BTF_MIN_TOTAL_SIZE * 4},
        )
        assert _has_kernel_sized_btf([tiny, big]) is True


class TestBannerRadiusFallback:
    """The ARM64 regression: banner-radius finds only program BTFs; the
    scanner must still fall through to a full-dump scan and locate the
    kernel-sized vmlinux BTF placed outside every radius.
    """

    def test_falls_through_when_only_tiny_btf_in_radius(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> None:
        # Shrink the graduated radii so the test dump can be tiny.
        monkeypatch.setattr(
            btf_scanner_mod, "_BANNER_RADII", [1024, 2048, 4096]
        )

        # Layout:
        #   0x0000 :: banner (fake hint — we pass it directly)
        #   0x0200 :: tiny BTF (program-sized, inside 1 KB radius)
        #   0x8000 :: kernel-sized BTF (outside all radii → needs full scan)
        type_len_big = KERNEL_BTF_MIN_TOTAL_SIZE + 1024  # above the gate
        tiny = _make_btf_blob(type_len=512, fingerprints=kernel_fingerprints)
        big = _make_btf_blob(type_len=type_len_big, fingerprints=kernel_fingerprints)

        tiny_offset = 0x200
        big_offset = 0x8000

        total_size = big_offset + len(big) + 1024
        buf = bytearray(b"\x00" * total_size)
        buf[tiny_offset : tiny_offset + len(tiny)] = tiny
        buf[big_offset : big_offset + len(big)] = big

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(banner_phys_hints=[0])
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)

            # Must find the kernel-sized BTF despite the tiny program BTF
            # sitting inside the innermost banner radius.
            assert len(results) >= 1
            assert any(r.offset == big_offset for r in results), (
                f"Expected kernel-sized BTF at {big_offset:#x} to be found. "
                f"Got offsets: {[hex(r.offset) for r in results]}"
            )
            # The kernel-sized candidate should pass the gate.
            big_results = [r for r in results if r.offset == big_offset]
            assert _has_kernel_sized_btf(big_results)
        finally:
            path.unlink()

    def test_stops_widening_when_kernel_btf_found_at_first_radius(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> None:
        """When the heuristic works (x86_64 case) we must not degrade speed:
        a kernel-sized BTF inside the first radius should terminate the
        radius loop and never trigger the full-scan fallback.
        """
        monkeypatch.setattr(
            btf_scanner_mod, "_BANNER_RADII", [1 * 1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024]
        )

        big = _make_btf_blob(
            type_len=KERNEL_BTF_MIN_TOTAL_SIZE + 1024,
            fingerprints=kernel_fingerprints,
        )

        big_offset = 0x4000  # well within 1 MB of the "banner" at 0
        total = big_offset + len(big) + 4096
        buf = bytearray(b"\x00" * total)
        buf[big_offset : big_offset + len(big)] = big

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(banner_phys_hints=[0])
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
            assert _has_kernel_sized_btf(results)
            # Exactly one kernel-sized candidate expected (no duplicates from
            # a redundant full-scan pass).
            big_hits = [r for r in results if r.offset == big_offset]
            assert len(big_hits) == 1
        finally:
            path.unlink()
