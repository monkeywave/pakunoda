"""`ArchDefinition.module_va_range`: where loadable modules may live, per architecture."""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import _KIMAGE_CANDIDATES, AArch64Arch
from pakunoda.arch.mips import MIPS64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch

_TOP = (1 << 64) - 1


class TestAArch64:
    def test_48_bit_floor_is_modules_vaddr_below_the_image_floor(self) -> None:
        arch = AArch64Arch()
        floor, ceiling = arch.module_va_range()  # type: ignore[misc]
        assert floor == 0xFFFF_8000_0000_0000
        assert ceiling == _TOP
        image = arch.kernel_image_va_range(kernel_version="6.8.0-106-generic")
        assert image is not None and floor < image[0]

    def test_floor_is_kimage_minus_modules_vsize_for_every_candidate(self) -> None:
        """The module-space growth moved `KIMAGE_VADDR`, never `MODULES_VADDR`."""
        arch = AArch64Arch()
        for candidate in _KIMAGE_CANDIDATES:
            window = arch.module_va_range(va_bits=candidate.va_bits_min)
            assert window is not None
            assert window[0] == candidate.kimage_vaddr - candidate.modules_vsize

    @pytest.mark.parametrize("release", [None, "6.1.0-28-arm64", "6.8.0-106-generic", "junk"])
    def test_release_does_not_move_it(self, release: str | None) -> None:
        arch = AArch64Arch()
        assert arch.module_va_range(kernel_version=release) == arch.module_va_range()

    def test_39_bit(self) -> None:
        assert AArch64Arch().module_va_range(va_bits=39) == (0xFFFF_FFC0_0000_0000, _TOP)

    def test_unmodelled_width_declines(self) -> None:
        assert AArch64Arch().module_va_range(va_bits=52) is None

    def test_disjoint_from_the_linear_map(self) -> None:
        arch = AArch64Arch()
        for width in (48, 39):
            module = arch.module_va_range(va_bits=width)
            linear = arch.linear_map_va_range(va_bits=width)
            assert module is not None and linear is not None
            assert linear[1] < module[0]


class TestX86_64:  # noqa: N801 - mirrors the production class name X86_64Arch
    def test_modules_vaddr_to_modules_end(self) -> None:
        assert X86_64Arch().module_va_range() == (
            0xFFFF_FFFF_A000_0000, 0xFFFF_FFFF_FEFF_FFFF)

    @pytest.mark.parametrize("va_bits", [None, 48, 57])
    def test_width_does_not_move_it(self, va_bits: int | None) -> None:
        assert X86_64Arch().module_va_range(va_bits=va_bits) == X86_64Arch().module_va_range()


@pytest.mark.parametrize("arch", [X86_32Arch(), MIPS64Arch()])
def test_unmodelled_architectures_decline(arch: object) -> None:
    assert arch.module_va_range() is None  # type: ignore[attr-defined]
