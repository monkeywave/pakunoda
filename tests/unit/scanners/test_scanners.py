"""Tests for Banner and DTB scanners."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

if TYPE_CHECKING:
    from pakunoda.core.scan_result import ScanResult

    # The `lime_dump` fixture itself resolves out of `conftest` without an
    # import; only the factory's type is named here.
    from tests.conftest import LimeFactory


def _write_temp(data: bytes) -> Path:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.write(data)
    return Path(f.name)


class TestLinuxBannerScanner:
    def test_find_banner(self) -> None:
        banner = (
            b"Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
            b"(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) "
            b"#1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)\x00"
        )
        data = b"\x00" * 1000 + banner + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].artifact_type == "banner"
                assert "6.1.0" in str(results[0].metadata.get("kernel_version", ""))
        finally:
            path.unlink()

    def test_find_android_banner(self) -> None:
        banner = (
            b"Linux version 6.6.30-android15-8-g1234abcdef (build-user@host) "
            b"(Android (12345678, +pgo, +bolt, +lto, +cfi) clang version 18.0.1) "
            b"#1 SMP PREEMPT\x00"
        )
        data = b"\x00" * 500 + banner + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].metadata.get("android_version") == "15"
                assert results[0].metadata.get("is_gki") == "true"
                assert "android_gki" in results[0].evidence
        finally:
            path.unlink()

    def test_no_banner(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_scanner_properties(self) -> None:
        scanner = LinuxBannerScanner()
        assert scanner.name == "linux_banner"
        assert scanner.wave == 0  # DISCOVERY


class TestDTBScanner:
    def _make_minimal_dtb(self, compatible: bytes = b"qcom,sm8550\x00") -> bytes:
        """Create a minimal valid DTB with a compatible property."""
        # Strings block: "compatible\x00"
        strings_block = b"compatible\x00"
        strings_block += b"\x00" * ((4 - len(strings_block) % 4) % 4)

        # Structure block
        struct_block = b""
        # FDT_BEGIN_NODE for root
        struct_block += struct.pack(">I", 0x01)
        struct_block += b"\x00\x00\x00\x00"  # empty name + padding
        # FDT_PROP for compatible
        struct_block += struct.pack(">I", 0x03)
        struct_block += struct.pack(">II", len(compatible), 0)  # len, name_off
        struct_block += compatible
        struct_block += b"\x00" * ((4 - len(struct_block) % 4) % 4)
        # FDT_END_NODE
        struct_block += struct.pack(">I", 0x02)
        # FDT_END
        struct_block += struct.pack(">I", 0x09)

        # Header (40 bytes)
        off_mem_rsvmap = 40
        off_dt_struct = off_mem_rsvmap + 16  # empty reservation map
        off_dt_strings = off_dt_struct + len(struct_block)
        totalsize = off_dt_strings + len(strings_block)

        header = struct.pack(
            ">IIIIIIIIII",
            0xD00DFEED,  # magic
            totalsize,  # totalsize
            off_dt_struct,  # off_dt_struct
            off_dt_strings,  # off_dt_strings
            off_mem_rsvmap,  # off_mem_rsvmap
            17,  # version
            16,  # last_comp_version
            0,  # boot_cpuid_phys
            len(strings_block),  # size_dt_strings
            len(struct_block),  # size_dt_struct
        )

        # Memory reservation map (empty: 16 zero bytes)
        mem_rsvmap = b"\x00" * 16

        return header + mem_rsvmap + struct_block + strings_block

    def test_find_dtb(self) -> None:
        dtb = self._make_minimal_dtb(b"qcom,sm8550\x00")
        data = b"\x00" * 4096 + dtb + b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].artifact_type == "dtb"
                assert results[0].metadata.get("soc_vendor") == "qcom"
                assert results[0].metadata.get("dram_base") == 0x8000_0000
        finally:
            path.unlink()

    def test_find_mediatek_dtb(self) -> None:
        dtb = self._make_minimal_dtb(b"mediatek,mt6983\x00")
        data = b"\x00" * 1024 + dtb + b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].metadata.get("soc_vendor") == "mediatek"
                assert results[0].metadata.get("dram_base") == 0x4000_0000
        finally:
            path.unlink()

    def test_no_dtb(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_invalid_dtb_wrong_version(self) -> None:
        # Create DTB with wrong version
        header = struct.pack(
            ">IIIIIIIIII",
            0xD00DFEED,
            100,
            56,
            80,
            40,
            99,
            99,
            0,
            0,
            0,
        )
        data = b"\x00" * 1024 + header + b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_scanner_properties(self) -> None:
        scanner = DTBScanner()
        assert scanner.name == "dtb"
        assert scanner.wave == 0  # DISCOVERY

    # ── the gate: `can_run` asks the architecture, not a name deny-list ──

    #: Every registered architecture, spelled out by name and answer. This is
    #: deliberately not derived from `boots_from_device_tree`, or the test
    #: would agree with any bug the capability contains; and not derived from
    #: a deny-list, or a tenth architecture would inherit an answer nobody
    #: chose. `tests/unit/arch/test_arch.py` holds the twin of this table and
    #: asserts the registry contains nothing outside it.
    _CAN_RUN_BY_ARCH: dict[str, bool] = {
        "x86_64": False,
        "x86_32": False,
        "aarch64": True,
        "arm32": True,
        "arm32be": True,
        "mips32": True,
        "mips32be": True,
        "mips64": True,
        "mips64be": True,
    }

    @pytest.mark.parametrize(("arch_name", "expected"), sorted(_CAN_RUN_BY_ARCH.items()))
    def test_can_run_follows_the_architecture_capability(
        self, arch_name: str, expected: bool
    ) -> None:
        """x86 leaves no FDT in RAM; every other supported platform may.

        `can_run` reads nothing from the dump, so an empty one is honest here
        rather than a stub.
        """
        path = _write_temp(b"\x00" * 4096)
        try:
            with MemoryDump(path) as dump:
                assert DTBScanner().can_run(dump, get_arch(arch_name)) is expected
        finally:
            path.unlink()

    def test_an_unknown_architecture_still_gets_scanned(self) -> None:
        """``arch is None`` is the DISCOVERY case, not a fallback.

        Identifying the SoC is one of the things that establishes the
        architecture, so this scanner cannot require an answer from the thing
        it is helping to determine.
        """
        path = _write_temp(b"\x00" * 4096)
        try:
            with MemoryDump(path) as dump:
                assert DTBScanner().can_run(dump, None) is True
        finally:
            path.unlink()


# ── banner termination evidence at a segment tail (T0.2) ─────────────


#: One banner, reused verbatim by both halves of the pair below, so the only
#: thing that differs between the two scans is where the segment ends.
_TERMINATION_BANNER = (
    b"Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
    b"(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) "
    b"2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)"
)

#: A second copy differing only in its build suffix, standing in for the two
#: digit-qualified 163-byte decoys `dump.mem` carries beside the real banner.
#: Same length, same evidence items, so nothing but the termination separates
#: them -- which is the whole of the ranking problem.
_DECOY_BANNER = _TERMINATION_BANNER.replace(b"6.1.94-1", b"6.1.94-2")

_BANNER_PHYS = 0x40


class TestBannerTerminationEvidenceAtASegmentTail:
    r"""A banner within 512 bytes of a segment tail loses `clean_termination`.

    `linux_banner_scanner.py:84` reads a fixed 512-byte chunk, and `:143-145`
    appends the `clean_termination` evidence item only when the two bytes after
    the match are ``\n\x00``.
    Why that item decides rankings: `dump.mem` holds three digit-qualified 163-byte banner
    candidates, and the real `linux_banner` -- confirmed by translating its
    delta against System.map -- is the middle one, distinguished from the other
    two by ending ``\n\x00`` where they end ``\x00\x00``. A version-qualified
    search does not kill those decoys, so on a capture where the real banner
    sat near a segment tail, a decoy could outrank it.

    That is a known and accepted consequence of `read_chunk` refusing to
    splice, and it is the cost, not the win: the item is missing under the old
    unclamped read as well, because the bytes past a LiME segment's payload are
    the container's own ``EMiL`` header and not the ``\n\x00`` the check wants.
    What the clamp buys is one level down -- the match itself no longer runs
    into that header -- so the old and new behaviours are separated by
    `result.data`, not by the evidence set. The corpus cannot show the hazard,
    because in `dump.mem` the real banner sits at 0x3bc00100, some 70 MB from
    its segment tail, so this pair is the only place it is written down.
    """

    def _scan_one(self, dump: MemoryDump) -> ScanResult:
        """The single banner the scanner's public path finds in *dump*."""
        results = LinuxBannerScanner().scan(dump, None, PakunodaConfig())
        assert len(results) == 1
        return results[0]

    def _with_room(self, lime_dump: LimeFactory) -> MemoryDump:
        r"""The banner mid-segment, with its ``\n\x00`` and 64 bytes to spare."""
        payload = b"\x00" * _BANNER_PHYS + _TERMINATION_BANNER + b"\n\x00" + b"\x00" * 64
        return lime_dump((0x0, payload), (0x9000, b"\x00" * 0x100))

    def _at_tail(self, lime_dump: LimeFactory) -> MemoryDump:
        r"""The same bytes, with the segment ending on the banner's last byte.

        The ``\n\x00`` opening the next segment is not what a spliced read
        would reach, and the pair does not turn on `clean_termination` at all.
        What follows a LiME segment's payload *in the file* is the container's
        next 32-byte ``EMiL`` header -- never the next segment's payload -- so
        an unclamped `read_chunk` puts ``b"EM"`` at ``chunk[end:end+2]``, the
        evidence item stays absent under the old code too, and the damage
        lands one level lower: the banner regex runs on past the banner and
        into the header. Measured by monkeypatching a pre-T0.2 `read_chunk`
        back in, the sibling test below fails on the *data*, not on the
        evidence::

            AssertionError: assert b'Linux versi...6-21)EMiL\x01'
                                == b'Linux versi... (2024-06-21)'

        Corrupting the banner is a worse failure than losing a ranking signal,
        and the clamp is what keeps `result.data` exactly the bytes that are
        really at that physical address.
        """
        payload = b"\x00" * _BANNER_PHYS + _TERMINATION_BANNER
        return lime_dump((0x0, payload), (0x9000, b"\n\x00" + b"\x00" * 0xFE))

    def test_a_banner_with_room_to_spare_keeps_its_clean_termination(
        self, lime_dump: LimeFactory
    ) -> None:
        """The control: the evidence item is reachable at all on a LiME dump."""
        result = self._scan_one(self._with_room(lime_dump))
        assert result.offset == _BANNER_PHYS
        assert result.data == _TERMINATION_BANNER
        assert "clean_termination" in result.evidence

    def test_a_banner_at_the_segment_tail_loses_it_rather_than_splicing(
        self, lime_dump: LimeFactory
    ) -> None:
        r"""The clamp keeps the banner intact; splicing corrupts it.

        `clean_termination` is not the discriminator here -- it is absent
        either way, because the bytes after the tail are the container's own
        ``EMiL`` header rather than the ``\n\x00`` the scanner wants. What the
        clamp actually saves is the match itself: against a monkeypatched
        pre-T0.2 `read_chunk` the regex ran on into that header and this test
        failed as::

            AssertionError: assert b'Linux versi...6-21)EMiL\x01'
                                == b'Linux versi... (2024-06-21)'

        `read_chunk` now stops at the tail, so the match ends on the banner's
        own last byte and the scan returns exactly the bytes that are there --
        not one more. The two data assertions below are what separate the old
        behaviour from the new one; the evidence assertion records the
        accepted cost.
        """
        result = self._scan_one(self._at_tail(lime_dump))
        assert result.data == _TERMINATION_BANNER
        assert b"EMiL" not in bytes(result.data or b"")
        assert "clean_termination" not in result.evidence

    def test_the_pair_differs_in_exactly_that_one_evidence_item(
        self, lime_dump: LimeFactory
    ) -> None:
        """Documents the residual hazard rather than merely exercising it.

        Same banner bytes, same everything the scanner scores on, one segment
        boundary moved. Confidence does not separate them -- `_extract_at` caps
        it at 0.99 and both copies carry enough evidence to reach the cap -- so
        the one differing item is the whole of the difference, and
        `_scan`'s sort key is where it takes effect.
        """
        with_room = self._scan_one(self._with_room(lime_dump))
        at_tail = self._scan_one(self._at_tail(lime_dump))
        assert set(with_room.evidence) - set(at_tail.evidence) == {"clean_termination"}
        assert set(at_tail.evidence) - set(with_room.evidence) == set()
        assert with_room.confidence == at_tail.confidence == 0.99

    def test_a_decoy_with_room_outranks_a_real_banner_at_a_tail(
        self, lime_dump: LimeFactory
    ) -> None:
        r"""The accepted consequence, stated as the wrong answer it produces.

        Two 163-byte digit-qualified copies in one image, as `dump.mem` has:
        the decoy sits mid-segment and keeps its ``\n\x00``, while the copy
        that would be the real `linux_banner` ends on its segment's last byte
        and cannot. `_scan` breaks the confidence tie on
        `clean_termination`, so the decoy is returned first. Nothing here is a
        defect to fix -- serving the two bytes past the tail would mean ranking
        on memory at a different physical address -- but the cost has to be on
        the record.
        """
        dump = lime_dump(
            (0x0, b"\x00" * _BANNER_PHYS + _DECOY_BANNER + b"\n\x00" + b"\x00" * 64),
            (0x9000, b"\x00" * _BANNER_PHYS + _TERMINATION_BANNER),
        )
        results = LinuxBannerScanner().scan(dump, None, PakunodaConfig())
        assert [r.data for r in results] == [_DECOY_BANNER, _TERMINATION_BANNER]
        assert results[0].offset == _BANNER_PHYS
        assert results[1].offset == 0x9000 + _BANNER_PHYS
