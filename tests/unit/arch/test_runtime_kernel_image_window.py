"""Tests for `max_kaslr_offset` and `runtime_kernel_image_va_range` (R233).

The runtime window is the link-frame image window moved by a measured KASLR
slide, and only by a slide the architecture can produce. The sonic-master 6.1
arm64 capture is the motivating case: its vmcoreinfo states
``KERNELOFFSET=20aa5ae00000``, 32.7 TiB above a 128 MiB link-frame window.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch

AARCH64 = AArch64Arch()
X86_64 = X86_64Arch()

#: Measured on sonic-master_6.1.0-29-2-arm64 (vmcoreinfo KERNELOFFSET).
SONIC_SLIDE = 0x20AA_5AE0_0000
SONIC_RELEASE = "6.1.0-29-2-arm64"
#: Measured on debian-12_6.1.0-28-arm64: a real but small slide.
DEBIAN_SLIDE = 0x4_0000


class TestMaxKaslrOffset:
    @pytest.mark.parametrize(
        ("va_bits", "ceiling"),
        [(None, 0x6000_0000_0000), (48, 0x6000_0000_0000), (39, 0x30_0000_0000)],
    )
    def test_aarch64_ceiling_is_three_eighths_of_the_width(
        self, va_bits: int | None, ceiling: int
    ) -> None:
        # kaslr_early.c: BIT(VA_BITS_MIN - 3) + (seed & GENMASK(VA_BITS_MIN - 3, 0)).
        assert AARCH64.max_kaslr_offset(va_bits=va_bits) == ceiling

    def test_aarch64_unmodelled_width_declines(self) -> None:
        assert AARCH64.max_kaslr_offset(va_bits=52) is None

    def test_sonic_slide_is_under_the_ceiling(self) -> None:
        ceiling = AARCH64.max_kaslr_offset()
        assert ceiling is not None and ceiling > SONIC_SLIDE

    @pytest.mark.parametrize("arch", [X86_64, X86_32Arch()])
    def test_default_is_none(self, arch: object) -> None:
        assert arch.max_kaslr_offset() is None  # type: ignore[attr-defined]


class TestRuntimeKernelImageVaRange:
    def test_sonic_slide_moves_the_window_onto_the_running_image(self) -> None:
        link = AARCH64.kernel_image_va_range(kernel_version=SONIC_RELEASE)
        runtime = AARCH64.runtime_kernel_image_va_range(
            SONIC_SLIDE, kernel_version=SONIC_RELEASE
        )
        assert link is not None and runtime is not None
        assert runtime == (link[0] + SONIC_SLIDE, link[1] + SONIC_SLIDE)
        # vmcoreinfo _stext on that capture.
        assert runtime[0] <= 0xFFFF_A0AA_62E1_0000 <= runtime[1]

    def test_small_slide_moves_the_window_too(self) -> None:
        link = AARCH64.kernel_image_va_range()
        runtime = AARCH64.runtime_kernel_image_va_range(DEBIAN_SLIDE)
        assert link is not None
        assert runtime == (link[0] + DEBIAN_SLIDE, link[1] + DEBIAN_SLIDE)

    @pytest.mark.parametrize(
        "slide",
        [None, 0, -0x1_0000, SONIC_SLIDE + 0x8000, 0x6000_0000_0000, 0x7000_0000_0000],
        ids=["none", "zero", "negative", "misaligned", "at-ceiling", "above-ceiling"],
    )
    def test_inadmissible_slide_keeps_the_link_window(self, slide: int | None) -> None:
        assert AARCH64.runtime_kernel_image_va_range(
            slide
        ) == AARCH64.kernel_image_va_range()

    def test_width_reaches_both_halves(self) -> None:
        link = AARCH64.kernel_image_va_range(va_bits=39)
        slide = 0x10_0000_0000
        assert link is not None
        assert AARCH64.runtime_kernel_image_va_range(slide, va_bits=39) == (
            link[0] + slide, link[1] + slide,
        )
        # Above the 39-bit ceiling (192 GiB): not a slide that width can make.
        assert AARCH64.runtime_kernel_image_va_range(
            SONIC_SLIDE, va_bits=39
        ) == link

    def test_unmodelled_width_stays_none(self) -> None:
        assert AARCH64.runtime_kernel_image_va_range(SONIC_SLIDE, va_bits=52) is None

    @pytest.mark.parametrize("slide", [None, 0, 0x0C20_0000, 0x3000_0000])
    def test_x86_64_window_already_spans_kaslr(self, slide: int | None) -> None:
        assert X86_64.runtime_kernel_image_va_range(
            slide
        ) == X86_64.kernel_image_va_range()
