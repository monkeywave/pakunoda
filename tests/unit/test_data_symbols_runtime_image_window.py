"""R233: ``init_mm`` scan and ``compute_banner_va`` test runtime VAs against a runtime window.

sonic-master 6.1 arm64 runs at a KASLR slide of 0x20aa5ae00000; its
``init_mm.pgd`` reads 0xffffa0aa64508000, which the 128 MiB link-frame window
refuses outright. Measured on that capture under ``kallsyms_regime="none"``:
with the slide passed the scan confirms ``init_mm`` at the full-kallsyms run's
address.
"""

from __future__ import annotations

import struct

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.core.scan_result import ScanResult
from pakunoda.init_task import InitTaskResult, compute_banner_va
from pakunoda.symbol_synthesis.init_mm_scan import (
    _INIT_MM_SCAN_RADIUS,
    MmStructOffsets,
    _InitMmFrame,
    _scan_for_init_mm,
)

ARCH = AArch64Arch()
SLIDE = 0x20AA_5AE0_0000
RELEASE = "6.1.0-29-2-arm64"
RUNTIME_PGD = 0xFFFF_A0AA_6450_8000
PGD_OFF = 0x48
MM_COUNT_OFF = 0x50
MM_USERS_OFF = 0x54
INIT_TASK_PHYS = 0x0200_0000
CANDIDATE_PHYS = INIT_TASK_PHYS + 0x1_0000


class _BufferDump:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, phys_offset: int, size: int) -> bytes:
        if phys_offset + size > len(self._data):
            raise ValueError("short")
        return self._data[phys_offset : phys_offset + size]


def _dump() -> _BufferDump:
    buf = bytearray(INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024)
    struct.pack_into("<Q", buf, CANDIDATE_PHYS + PGD_OFF, RUNTIME_PGD)
    struct.pack_into("<i", buf, CANDIDATE_PHYS + MM_COUNT_OFF, 1)
    struct.pack_into("<i", buf, CANDIDATE_PHYS + MM_USERS_OFF, 2)
    return _BufferDump(bytes(buf))


def _scan(kaslr_shift: int | None):  # type: ignore[no-untyped-def]
    return _scan_for_init_mm(
        _dump(),
        ARCH,
        INIT_TASK_PHYS,
        MmStructOffsets(PGD_OFF, mm_count=MM_COUNT_OFF, mm_users=MM_USERS_OFF),
        frame=_InitMmFrame(
            image_delta=0,
            expected_pgd_va=RUNTIME_PGD,
            kernel_version=RELEASE,
            kaslr_shift=kaslr_shift,
        ),
    )


def test_slid_pgd_is_refused_against_the_link_window() -> None:
    assert _scan(None) is None


def test_slid_pgd_is_found_against_the_runtime_window() -> None:
    found = _scan(SLIDE)
    assert found is not None
    assert found.pgd_va == RUNTIME_PGD
    assert found.confirmed


def test_a_slide_above_the_ceiling_is_not_evidence() -> None:
    assert _scan(0x7000_0000_0000) is None


class TestComputeBannerVa:
    """`compute_banner_va` tests a runtime ``phys + delta`` before it de-shifts."""

    BANNER = b"Linux version 6.1.0-29-2-arm64"
    #: sonic: kimage_voffset, and linux_banner's link VA in the full-kallsyms ISF.
    DELTA = 0xFFFF_A0AA_22C0_0000
    LINK_BANNER = 0xFFFF_8000_08E9_9AD0

    def _va(self, kaslr_shift: int) -> int:
        phys = self.LINK_BANNER + kaslr_shift - self.DELTA
        hit = ScanResult(
            offset=phys,
            scanner_name="linux_banner",
            confidence=1.0,
            evidence=(),
            artifact_type="banner",
            data=self.BANNER,
        )
        init_task = InitTaskResult(va=0, phys=phys + 0x10_0000, va_to_pa_delta=self.DELTA)
        return compute_banner_va(
            [hit], self.BANNER, init_task, ARCH, kaslr_shift, kernel_version=RELEASE
        )

    def test_slid_banner_is_found_and_de_shifted(self) -> None:
        assert self._va(SLIDE) == self.LINK_BANNER

    def test_an_inadmissible_slide_finds_nothing(self) -> None:
        # Above the 96 TiB ceiling: the window stays link frame and the runtime
        # copy is refused, exactly as every slid copy was before R233.
        assert self._va(0x7000_0000_0000) == 0
