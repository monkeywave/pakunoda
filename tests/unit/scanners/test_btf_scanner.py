"""Tests for BTFScanner banner-radius fallback behaviour.

Regression coverage for the ARM64 finding: the banner-radius optimisation
must fall through to a full-dump scan when it finds only tiny program
BTFs (no kernel-sized vmlinux BTF) within the configured radii.
"""

from __future__ import annotations

import struct
import tempfile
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
from pakunoda.scanners.btf_scanner import BTFScanner, has_kernel_sized_btf
from tests.fixtures.generate_fixtures import (
    builtin_layout_section,
    filler_btf_types,
    make_btf_blob,
    make_btf_type,
    struct_btf_lookalike_types,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    from pakunoda.arch.base import ScanRegion


def _make_btf_blob(
    type_len: int, fingerprints: tuple[bytes, ...], *, layout: bool = False
) -> bytes:
    """Build a minimum-viable BTF blob that passes the 4-stage validator.

    The BTF parser itself is not exercised here — we only need bytes that
    satisfy BTFScanner's header, string section, and fingerprint checks.

    ``layout=True`` emits the Linux 7.1+ container instead: a 32-byte header
    and a kind-layout section between the types and the strings.

    The header itself comes from the shared `make_btf_blob` rather than being
    packed here, so a container change has one place to land and this file
    cannot drift into testing a header shape no generator produces.
    """
    str_section = b"\x00" + b"\x00".join(fingerprints) + b"\x00"
    # Pad string section to a stable minimum (validator samples up to 4 KB).
    if len(str_section) < 128:
        str_section = str_section + b"\x00" * (128 - len(str_section))
    # Well-formed anonymous records rather than zeros: the scanner now walks
    # the type section, and a zero record is kind 0, which it refuses.
    type_section = filler_btf_types(type_len)

    return make_btf_blob(
        type_section,
        str_section,
        layout_data=builtin_layout_section() if layout else None,
    )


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
        assert has_kernel_sized_btf([]) is False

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
        assert has_kernel_sized_btf([tiny]) is False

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
        assert has_kernel_sized_btf([big]) is True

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
        assert has_kernel_sized_btf([tiny, big]) is True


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
            assert has_kernel_sized_btf(big_results)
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
            assert has_kernel_sized_btf(results)
            # Exactly one kernel-sized candidate expected (no duplicates from
            # a redundant full-scan pass).
            big_hits = [r for r in results if r.offset == big_offset]
            assert len(big_hits) == 1
        finally:
            path.unlink()


class TestNarrowedRegionKernelSizeGate:
    """Stage 0 (research-narrowed regions, Mode A) must gate its early
    return on has_kernel_sized_btf exactly like stage 1's banner-radius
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
        and `if has_kernel_sized_btf(results):` behave identically, making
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

            assert has_kernel_sized_btf(results)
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
            assert has_kernel_sized_btf(results)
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

            assert has_kernel_sized_btf(results)
            assert all(
                d.startswith("banner-adjacent") for d in scanned_descriptions
            ), f"Full-dump fallback ran: {scanned_descriptions}"
        finally:
            path.unlink()


#: Byte offsets of the two u32s the corruption cases below move. ``str_off`` is
#: the fourth u32 after the 8-byte prefix; ``layout_off`` is the first u32 the
#: 7.1 header added, so it begins exactly where the legacy header ended.
_STR_OFF_OFFSET = 16
_LAYOUT_OFF_OFFSET = BTF_HDR_MIN_SIZE


def _with_u32_at(blob: bytes, offset: int, value: int) -> bytes:
    """*blob* with the little-endian u32 at *offset* replaced by *value*."""
    return blob[:offset] + struct.pack("<I", value) + blob[offset + 4 :]


def _u32_at(blob: bytes, offset: int) -> int:
    return int(struct.unpack_from("<I", blob, offset)[0])


def _scan_planted(blob: bytes, offset: int = 0x1000) -> list[ScanResult]:
    """Scan a dump holding nothing but *blob* at *offset*."""
    buf = bytearray(b"\x00" * (offset + len(blob) + 4096))
    buf[offset : offset + len(blob)] = blob

    path = _write_dump(bytes(buf))
    try:
        with MemoryDump(path) as dump:
            return BTFScanner().scan(dump, None, PakunodaConfig())
    finally:
        path.unlink()


class TestModernContainerIsScanned:
    """Linux 7.1 grew the header to 32 bytes; 7.2 fills in the layout section.

    The scanner's section check is the gate that decides whether a vmlinux BTF
    from such a kernel is seen at all, so it needs both halves proved: the
    modern container is accepted, and it is accepted because the sections still
    tile rather than because the check was loosened.
    """

    _OFFSET = 0x1000

    def _modern_blob(self, fingerprints: tuple[bytes, ...]) -> bytes:
        return _make_btf_blob(
            type_len=KERNEL_BTF_MIN_TOTAL_SIZE,
            fingerprints=fingerprints,
            layout=True,
        )

    def test_a_modern_blob_is_found_and_reports_its_layout_section(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        blob = self._modern_blob(kernel_fingerprints)

        results = _scan_planted(blob, self._OFFSET)

        hits = [r for r in results if r.offset == self._OFFSET]
        assert len(hits) == 1, (
            f"Expected the 32-byte-header BTF at {self._OFFSET:#x} to be "
            f"found. Got offsets: {[hex(r.offset) for r in results]}"
        )
        hit = hits[0]
        assert "header_valid" in hit.evidence
        assert "layout_section" in hit.evidence
        assert hit.metadata["layout_len"] == len(builtin_layout_section())
        assert hit.metadata["total_size"] == len(blob)

    @pytest.mark.parametrize(
        ("name", "offset", "corrupt"),
        [
            # A gap opens between the layout section and the strings.
            ("str_off_shifted", _STR_OFF_OFFSET, lambda v: v + 4),
            # A gap opens between the types and the layout section.
            ("layout_off_shifted", _LAYOUT_OFF_OFFSET, lambda v: v + 4),
            # Nudged off a u32 boundary. The section check tolerates 0-3
            # bytes of alignment padding (a trailing section after the
            # byte-granular string section would need it), so this is caught
            # one boundary later: the layout section then overruns into the
            # strings, and an overlap is always fatal.
            ("layout_off_misaligned", _LAYOUT_OFF_OFFSET, lambda v: v | 2),
        ],
    )
    def test_a_corrupted_modern_header_is_still_rejected(
        self,
        kernel_fingerprints: tuple[bytes, ...],
        name: str,
        offset: int,
        corrupt: Callable[[int], int],
    ) -> None:
        """Layout-awareness must not have bought acceptance with laxity.

        Each case leaves the magic, the version and ``hdr_len`` intact, so the
        candidate reaches the section check and is refused there or not at all.
        """
        blob = self._modern_blob(kernel_fingerprints)
        broken = _with_u32_at(blob, offset, corrupt(_u32_at(blob, offset)))

        results = _scan_planted(broken, self._OFFSET)

        assert results == [], f"{name} was accepted: {[hex(r.offset) for r in results]}"

    def test_split_module_btf_is_rejected_by_the_string_probe(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """This probe is now the only split-BTF test the scanner has.

        The old 28-byte `type_id_off` guard was neutralised because the field
        it read does not exist, and from Linux 7.1 that u32 is `layout_off`.
        Everything that guard claimed to do rests here: a base BTF's string
        section opens with the empty string so that ``name_off == 0`` reads as
        anonymous, while split (per-module) BTF continues the base blob's
        offsets and so does not. The kernel applies the same test in
        ``btf_parse_str_sec``.
        """
        blob = bytearray(self._modern_blob(kernel_fingerprints))
        hdr_len = _u32_at(blob, 4)
        str_off = _u32_at(blob, _STR_OFF_OFFSET)
        blob[hdr_len + str_off] = ord("a")  # no longer opens with NUL

        results = _scan_planted(bytes(blob), self._OFFSET)

        assert results == [], (
            "split BTF was accepted; the string-section probe is the only "
            "thing rejecting it now"
        )

    def test_a_legacy_24_byte_header_is_still_found(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """The pre-7.1 container has to keep working unchanged."""
        blob = _make_btf_blob(
            type_len=KERNEL_BTF_MIN_TOTAL_SIZE, fingerprints=kernel_fingerprints
        )

        results = _scan_planted(blob, self._OFFSET)

        hits = [r for r in results if r.offset == self._OFFSET]
        assert len(hits) == 1
        assert "header_valid" in hits[0].evidence
        assert "layout_section" not in hits[0].evidence
        assert hits[0].metadata["hdr_len"] == BTF_HDR_MIN_SIZE
        assert hits[0].metadata["total_size"] == len(blob)


def _struct_btf_lookalike_blob(
    type_len: int, fingerprints: tuple[bytes, ...] = ()
) -> bytes:
    """A header copy from a live `struct btf`, followed by that struct's fields.

    Its sections tile, its string section opens with NUL and is mostly zeros,
    so it passes every probe before the type walk -- which is exactly how the
    measured 7.0.12 false positive got through.
    """
    strings = b"\x00" + b"\x00".join(fingerprints) + b"\x00" * 4096
    return make_btf_blob(struct_btf_lookalike_types(type_len), strings)


class TestTypeSectionWalk:
    """Stage 5: a candidate whose type section is not type records is refused."""

    _OFFSET = 0x1000

    def test_struct_btf_lookalike_is_rejected_at_the_walk(
        self,
        kernel_fingerprints: tuple[bytes, ...],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        blob = _struct_btf_lookalike_blob(4096, kernel_fingerprints)

        with caplog.at_level("DEBUG", logger=btf_scanner_mod.__name__):
            results = _scan_planted(blob, self._OFFSET)

        assert results == []
        assert any(
            f"BTF at {self._OFFSET:#x}: rejected, type_id 1 at type-section "
            "offset 0x0: kind 0" in record.getMessage()
            and record.levelname == "DEBUG"
            for record in caplog.records
        ), caplog.messages

    def test_a_kernel_sized_rejection_is_logged_at_info(
        self,
        kernel_fingerprints: tuple[bytes, ...],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The decoy that once ended the search is worth an operator's attention."""
        blob = _struct_btf_lookalike_blob(KERNEL_BTF_MIN_TOTAL_SIZE, kernel_fingerprints)

        with caplog.at_level("INFO", logger=btf_scanner_mod.__name__):
            results = _scan_planted(blob, self._OFFSET)

        assert results == []
        assert any(
            record.levelname == "INFO"
            and f"BTF at {self._OFFSET:#x}: rejected" in record.getMessage()
            for record in caplog.records
        ), caplog.messages

    def test_kind_127_without_layout_is_rejected(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        types = filler_btf_types(4096) + make_btf_type(0, 127, 0, 0)
        strings = b"\x00" + b"\x00".join(kernel_fingerprints) + b"\x00"
        assert _scan_planted(make_btf_blob(types, strings), self._OFFSET) == []

    def test_trailing_slack_is_rejected(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        types = filler_btf_types(4096) + b"\x00" * 4
        strings = b"\x00" + b"\x00".join(kernel_fingerprints) + b"\x00"
        assert _scan_planted(make_btf_blob(types, strings), self._OFFSET) == []

    def test_a_layout_section_contradicting_the_builtin_table_is_rejected(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        layout = bytearray(builtin_layout_section())
        layout[4 * 4 + 1] = 16  # STRUCT members claimed 16 bytes apart
        strings = b"\x00" + b"\x00".join(kernel_fingerprints) + b"\x00" * 128
        blob = make_btf_blob(filler_btf_types(4096), strings, layout_data=bytes(layout))
        assert _scan_planted(blob, self._OFFSET) == []

    @pytest.mark.parametrize("layout", [False, True], ids=["classic", "modern"])
    def test_well_formed_blobs_still_pass(
        self, kernel_fingerprints: tuple[bytes, ...], layout: bool
    ) -> None:
        blob = _make_btf_blob(4096, kernel_fingerprints, layout=layout)
        assert [r.offset for r in _scan_planted(blob, self._OFFSET)] == [self._OFFSET]

    def test_lookalike_near_the_banner_does_not_hide_the_real_btf(
        self, kernel_fingerprints: tuple[bytes, ...]
    ) -> None:
        """The 7.0.12 regression, at the real radii and sizes.

        A kernel-sized look-alike inside the 4 MB banner radius used to satisfy
        `has_kernel_sized_btf`, stop the widening, and leave the real vmlinux
        BTF 8 MB away unscanned.
        """
        banner = b"Linux version 7.0.12-test (gcc) #1 SMP\n\x00"
        banner_offset = 0x10_0000
        fake_offset = banner_offset + 0x10_0000
        real_offset = banner_offset + 8 * 1024 * 1024
        fake = _struct_btf_lookalike_blob(KERNEL_BTF_MIN_TOTAL_SIZE)
        real = _kernel_sized_blob(kernel_fingerprints)
        assert fake_offset + len(fake) < banner_offset + btf_scanner_mod._BANNER_RADII[0]

        buf = bytearray(real_offset + len(real) + 4096)
        buf[banner_offset : banner_offset + len(banner)] = banner
        buf[fake_offset : fake_offset + len(fake)] = fake
        buf[real_offset : real_offset + len(real)] = real

        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = BTFScanner(banner_phys_hints=[banner_offset])
                results = scanner.scan(dump, None, PakunodaConfig())
        finally:
            path.unlink()

        offsets = [r.offset for r in results]
        assert real_offset in offsets, [hex(o) for o in offsets]
        assert fake_offset not in offsets


class TestRescanOptions:
    """`exhaustive` and `exclude_offsets` serve the pipeline's re-scan.

    Two kernel-sized blobs: one inside the only banner radius, which normally
    ends the search, and one outside it that only a search past that stop
    reaches.
    """

    _NEAR = 0x4000
    _FAR = 0x40_0000

    @pytest.fixture
    def planted(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kernel_fingerprints: tuple[bytes, ...],
    ) -> Iterator[MemoryDump]:
        monkeypatch.setattr(btf_scanner_mod, "_BANNER_RADII", [1024 * 1024])
        blob = _kernel_sized_blob(kernel_fingerprints)
        buf = bytearray(self._FAR + len(blob) + 4096)
        buf[self._NEAR : self._NEAR + len(blob)] = blob
        buf[self._FAR : self._FAR + len(blob)] = blob
        path = _write_dump(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                yield dump
        finally:
            path.unlink()

    @staticmethod
    def _offsets(dump: MemoryDump, **options: Any) -> list[int]:
        scanner = BTFScanner(banner_phys_hints=[0], **options)
        return sorted(r.offset for r in scanner.scan(dump, None, PakunodaConfig()))

    def test_default_stops_at_the_first_kernel_sized_candidate(
        self, planted: MemoryDump
    ) -> None:
        assert self._offsets(planted) == [self._NEAR]

    def test_exhaustive_finds_the_candidate_beyond_the_early_stop(
        self, planted: MemoryDump
    ) -> None:
        assert self._offsets(planted, exhaustive=True) == [self._NEAR, self._FAR]

    def test_exclude_offsets_hides_a_candidate(self, planted: MemoryDump) -> None:
        offsets = self._offsets(
            planted, exhaustive=True, exclude_offsets=frozenset({self._NEAR})
        )
        assert offsets == [self._FAR]

    def test_exclusion_alone_lets_the_search_widen(self, planted: MemoryDump) -> None:
        """An excluded hit is not a hit, so it cannot end the search either."""
        offsets = self._offsets(planted, exclude_offsets=frozenset({self._NEAR}))
        assert offsets == [self._FAR]

    def test_an_unreadable_kernel_sized_candidate_does_not_end_the_search(
        self, planted: MemoryDump, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No data means nothing can parse it, so it must not stop the widening."""
        real_read = planted.read

        def read(offset: int, size: int) -> bytes:
            if offset == self._NEAR and size >= KERNEL_BTF_MIN_TOTAL_SIZE:
                raise OSError("unreadable page")
            return real_read(offset, size)

        monkeypatch.setattr(planted, "read", read)
        scanner = BTFScanner(banner_phys_hints=[0])
        results = scanner.scan(planted, None, PakunodaConfig())

        by_offset = {r.offset: r for r in results}
        assert sorted(by_offset) == [self._NEAR, self._FAR]
        assert by_offset[self._NEAR].data is None
        assert by_offset[self._FAR].data is not None
