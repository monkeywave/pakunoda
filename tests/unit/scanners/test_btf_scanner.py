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
from typing import TYPE_CHECKING, Any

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

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ScanRegion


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


#: Four bytes that match the BTF magic but fail stage-2 header validation.
#: The version byte is wrong, so _validate_candidate rejects the candidate
#: immediately — a raw magic match that never becomes a result.
_JUNK_MAGIC_RECORD = struct.pack("<HBB", BTF_MAGIC, BTF_VERSION + 1, 0)


def _scatter_junk_magics(buf: bytearray, start: int, count: int) -> None:
    """Write `count` 4-byte-aligned magic matches that all fail validation."""
    for i in range(count):
        off = start + i * 4
        buf[off : off + len(_JUNK_MAGIC_RECORD)] = _JUNK_MAGIC_RECORD


def _kernel_sized_blob(fingerprints: tuple[bytes, ...]) -> bytes:
    """A valid BTF blob just above the vmlinux-vs-program size gate."""
    return _make_btf_blob(
        type_len=KERNEL_BTF_MIN_TOTAL_SIZE, fingerprints=fingerprints
    )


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
    """The ARM64 regression: banner-radius finds no valid candidate at all
    (the in-radius blob is too small to pass _validate_candidate, so the
    radius yields nothing rather than a rejected program BTF); the scanner
    must still fall through to a full-dump scan and locate the kernel-sized
    vmlinux BTF placed outside every radius.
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


class TestNarrowedRegionKernelSizeGate:
    """Stage 0 (research-narrowed regions, Mode A) must gate its early
    return on _has_kernel_sized_btf exactly like stage 1's banner-radius
    loop does -- a tiny program BTF passing validation inside a narrowed
    region is not a hit, and returning on it would suppress the wider
    stages that exist to find the real vmlinux BTF.
    """

    def test_falls_through_when_only_tiny_btf_in_narrowed_region(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """A narrowed region holding only a program-sized BTF must not
        short-circuit the scan -- the kernel-sized BTF living outside every
        narrowed region must still be found via the full-dump fallback.

        The in-region candidate must be valid-but-program-sized for this
        test to bite: type_len=4096 (4248 bytes total) clears
        _validate_candidate's own size floor and becomes a real candidate,
        while staying ~60x below KERNEL_BTF_MIN_TOTAL_SIZE (262144) so it
        is not itself a kernel-sized hit. A blob below the validator's floor
        (e.g. type_len=512, 664 bytes) is rejected outright and never
        becomes a candidate at all -- with `results` empty, `if results:`
        and `if _has_kernel_sized_btf(results):` behave identically, making
        the test inert. Reverting the guard back to `if results:` makes
        this test fail: stage 0 would return immediately with only the
        tiny-but-valid candidate, never reaching the blind full-dump scan
        that finds the real one.
        """
        tiny = _make_btf_blob(type_len=4096, fingerprints=kernel_fingerprints)
        big = _kernel_sized_blob(kernel_fingerprints)

        tiny_offset = 0x200
        big_offset = 0x8000

        buf = bytearray(b"\x00" * (big_offset + len(big) + 4096))
        buf[tiny_offset : tiny_offset + len(tiny)] = tiny
        buf[big_offset : big_offset + len(big)] = big

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(narrowed_scan_regions=[(0x0, 0x400)])
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)

            assert any(r.offset == big_offset for r in results), (
                f"Expected kernel-sized BTF at {big_offset:#x} to be found "
                f"via the full-dump fallback. Got offsets: "
                f"{[hex(r.offset) for r in results]}"
            )
        finally:
            path.unlink()

    def test_narrowed_region_with_kernel_btf_returns_early(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> None:
        """The fast path must not regress: a narrowed region that already
        contains a kernel-sized BTF still returns immediately, without
        running the banner-radius or full-dump stages.
        """
        big = _kernel_sized_blob(kernel_fingerprints)
        big_offset = 0x200
        nr_start, nr_end = 0x0, 0x400 + len(big)

        buf = bytearray(b"\x00" * (nr_end + 4096))
        buf[big_offset : big_offset + len(big)] = big

        scanned_descriptions: list[str] = []
        original_scan_pattern = MemoryDump.scan_pattern

        def recording_scan_pattern(
            self: MemoryDump,
            pattern: bytes,
            regions: Sequence[ScanRegion],
            *args: Any,
            **kwargs: Any,
        ) -> list[int]:
            """Forwarding rather than restating the signature.

            Copying the real parameter list here meant copying its literal
            default too, so a change to `scan_pattern` would leave this spy
            silently disagreeing with the thing it wraps.
            """
            scanned_descriptions.extend(r.description for r in regions)
            return original_scan_pattern(self, pattern, regions, *args, **kwargs)

        monkeypatch.setattr(MemoryDump, "scan_pattern", recording_scan_pattern)

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(narrowed_scan_regions=[(nr_start, nr_end)])
                results = scanner.scan(dump, None, PakunodaConfig())

            assert _has_kernel_sized_btf(results)
            assert all(
                d.startswith("research-narrowed") for d in scanned_descriptions
            ), f"Wider stages ran: {scanned_descriptions}"
        finally:
            path.unlink()

    def test_narrowed_region_candidates_survive_the_fallthrough(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> None:
        """A tiny BTF found in a narrowed region is a valid candidate --
        falling through to the wider stages must keep it in the returned
        results, and must not re-run validation on it a second time.

        The no-double-validation half is checked directly by counting calls
        to `_validate_candidate` per offset, rather than left as an implicit
        assumption: `seen` is shared across stages precisely so the blind
        scan's re-yield of this offset is skipped, not re-read.
        """
        # type_len=512 (664 bytes total) is below _validate_candidate's own
        # floor and is rejected outright -- it never becomes a candidate, so
        # there is nothing here to survive the fall-through. type_len=4096
        # (4248 bytes) validates comfortably (conf=0.90) while staying ~60x
        # below KERNEL_BTF_MIN_TOTAL_SIZE (262144), so it is a real "tiny but
        # valid" program-sized candidate as the test name requires.
        tiny = _make_btf_blob(type_len=4096, fingerprints=kernel_fingerprints)
        big = _kernel_sized_blob(kernel_fingerprints)

        tiny_offset = 0x200
        big_offset = 0x8000

        buf = bytearray(b"\x00" * (big_offset + len(big) + 4096))
        buf[tiny_offset : tiny_offset + len(tiny)] = tiny
        buf[big_offset : big_offset + len(big)] = big

        validated_offsets: list[int] = []
        original_validate_candidate = BTFScanner._validate_candidate

        def counting_validate_candidate(
            self: BTFScanner,
            dump: MemoryDump,
            offset: int,
            *args: Any,
            **kwargs: Any,
        ) -> ScanResult | None:
            validated_offsets.append(offset)
            return original_validate_candidate(self, dump, offset, *args, **kwargs)

        monkeypatch.setattr(
            BTFScanner, "_validate_candidate", counting_validate_candidate
        )

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(narrowed_scan_regions=[(0x0, 0x400)])
                results = scanner.scan(dump, None, PakunodaConfig())

            assert any(r.offset == tiny_offset for r in results), (
                f"Tiny BTF at {tiny_offset:#x} found in the narrowed region "
                f"was dropped after falling through. Got offsets: "
                f"{[hex(r.offset) for r in results]}"
            )
            assert any(r.offset == big_offset for r in results), (
                f"Expected kernel-sized BTF at {big_offset:#x} to also be "
                f"found via the full-dump fallback. Got offsets: "
                f"{[hex(r.offset) for r in results]}"
            )
            assert validated_offsets.count(tiny_offset) == 1, (
                "Tiny BTF candidate was validated more than once after "
                f"falling through: {validated_offsets.count(tiny_offset)} calls"
            )
        finally:
            path.unlink()


class TestBlindScanCapPlacement:
    """The blind full-dump fallback caps *validated candidates*, not raw
    magic matches.

    A cap handed to `scan_pattern` is a scan cut-off, not a limit: the scan
    returns as soon as it has that many two-byte magic hits, in ascending
    physical order, so everything past the cut-off is never validated, never
    ranked, and never returned.  On real dumps the intact copy of a kernel's
    BTF sits above the torn low-addressed one — magic match 1707 against 729
    on a 6.4 GB x86_64 image — so the cut-off discarded exactly the copy
    worth having.
    """

    def test_junk_magics_do_not_exhaust_the_cap(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """Junk magic matches below a valid BTF must not hide it.

        Reverting the fix — passing `max_results=config.max_scan_results_
        per_scanner` to `scan_pattern` again — makes this test fail: the scan
        stops after the first four junk matches, all of which are rejected in
        stage 2, and returns nothing.
        """
        junk_start = 0x1000
        junk_count = 64  # comfortably above the cap of 4 set below
        big = _kernel_sized_blob(kernel_fingerprints)
        big_offset = 0x4000

        buf = bytearray(b"\x00" * (big_offset + len(big) + 4096))
        _scatter_junk_magics(buf, junk_start, junk_count)
        buf[big_offset : big_offset + len(big)] = big

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                # No banner hints → the blind full-dump path is the only path.
                scanner = BTFScanner()
                config = PakunodaConfig(max_scan_results_per_scanner=4)
                results = scanner.scan(dump, None, config)

            assert [r.offset for r in results] == [big_offset], (
                f"Expected the valid BTF at {big_offset:#x} to survive "
                f"{junk_count} preceding junk magic matches. "
                f"Got offsets: {[hex(r.offset) for r in results]}"
            )
            assert _has_kernel_sized_btf(results)
        finally:
            path.unlink()

    def test_cap_still_bounds_the_result_list(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """Moving the cap onto validated candidates must not unbound it."""
        cap = 4
        blob = _make_btf_blob(type_len=2048, fingerprints=kernel_fingerprints)
        stride = 0x2000
        blob_count = cap + 4

        buf = bytearray(b"\x00" * (stride * (blob_count + 1)))
        for i in range(blob_count):
            off = stride * (i + 1)
            buf[off : off + len(blob)] = blob

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner()
                config = PakunodaConfig(max_scan_results_per_scanner=cap)
                results = scanner.scan(dump, None, config)

            assert len(results) == cap, (
                f"Expected the blind scan to stop at {cap} validated "
                f"candidates out of {blob_count} valid blobs, got "
                f"{len(results)}"
            )
        finally:
            path.unlink()

    def test_intact_copy_outranks_torn_low_address_copy(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """Ranking, not physical order, decides which candidate comes first.

        The low-addressed copy of a kernel's BTF is typically torn and carries
        fewer fingerprints, so it scores lower than the intact copy above it.
        """
        torn = _kernel_sized_blob(KERNEL_BTF_FINGERPRINTS[:1])
        intact = _kernel_sized_blob(kernel_fingerprints)

        torn_offset = 0x1000
        intact_offset = torn_offset + len(torn) + 0x1000

        buf = bytearray(b"\x00" * (intact_offset + len(intact) + 4096))
        buf[torn_offset : torn_offset + len(torn)] = torn
        buf[intact_offset : intact_offset + len(intact)] = intact

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)

            offsets = [r.offset for r in results]
            assert torn_offset in offsets and intact_offset in offsets
            by_offset = {r.offset: r for r in results}
            assert (
                by_offset[intact_offset].confidence
                > by_offset[torn_offset].confidence
            )
            assert results[0].offset == intact_offset, (
                "Highest-confidence candidate must rank first, got "
                f"{[hex(o) for o in offsets]}"
            )
        finally:
            path.unlink()

    def test_hinted_path_never_reaches_the_full_dump_fallback(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> None:
        """A kernel-sized BTF inside the banner radius short-circuits the
        blind scan entirely — the fix must not have widened the hinted path.
        """
        monkeypatch.setattr(btf_scanner_mod, "_BANNER_RADII", [1024 * 1024])

        big = _kernel_sized_blob(kernel_fingerprints)
        big_offset = 0x4000
        buf = bytearray(b"\x00" * (big_offset + len(big) + 4096))
        buf[big_offset : big_offset + len(big)] = big

        scanned_descriptions: list[str] = []
        original_scan_pattern = MemoryDump.scan_pattern

        def recording_scan_pattern(
            self: MemoryDump,
            pattern: bytes,
            regions: Sequence[ScanRegion],
            *args: Any,
            **kwargs: Any,
        ) -> list[int]:
            """Forwarding rather than restating the signature.

            Copying the real parameter list here meant copying its literal
            default too, so a change to `scan_pattern` would leave this spy
            silently disagreeing with the thing it wraps.
            """
            scanned_descriptions.extend(r.description for r in regions)
            return original_scan_pattern(self, pattern, regions, *args, **kwargs)

        monkeypatch.setattr(MemoryDump, "scan_pattern", recording_scan_pattern)

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(banner_phys_hints=[0])
                results = scanner.scan(dump, None, PakunodaConfig())

            assert _has_kernel_sized_btf(results)
            assert all(
                d.startswith("banner-adjacent") for d in scanned_descriptions
            ), f"Full-dump fallback ran: {scanned_descriptions}"
        finally:
            path.unlink()
