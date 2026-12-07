"""`ArchDefinition.module_va_range`: where loadable modules may live, per architecture."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest

from pakunoda.arch.aarch64 import _KIMAGE_CANDIDATES, AArch64Arch
from pakunoda.arch.mips import MIPS64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.symbol_invariants import AddressClass, find_layout_anomalies
from pakunoda.core.translate import MapRegime, VirtualTranslator
from pakunoda.recovery import module_list

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PageTableWalker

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
        assert X86_64Arch().module_va_range() == (0xFFFF_FFFF_A000_0000, 0xFFFF_FFFF_FEFF_FFFF)

    @pytest.mark.parametrize("va_bits", [None, 48, 57])
    def test_width_does_not_move_it(self, va_bits: int | None) -> None:
        assert X86_64Arch().module_va_range(va_bits=va_bits) == X86_64Arch().module_va_range()


@pytest.mark.parametrize("arch", [X86_32Arch(), MIPS64Arch()])
def test_unmodelled_architectures_decline(arch: object) -> None:
    assert arch.module_va_range() is None  # type: ignore[attr-defined]


#: An address in ``[__START_KERNEL_map + 512 MiB, __START_KERNEL_map + 1 GiB)``: module
#: space on a 512 MiB ``KERNEL_IMAGE_SIZE`` build, image on a 1 GiB (KASLR) build.
_OVERLAP_VA = 0xFFFF_FFFF_A010_0000
#: A release that ran KASLR with a 1 GiB image (measured on CentOS 7 3.10.0-1062.el7):
#: a release below 3.14 is not evidence of a 512 MiB image.
_RHEL7_RELEASE = "3.10.0-1062.el7.x86_64"


class _MapsElsewhere:
    """A walker stub mapping every VA to one fixed physical page, as vmalloc would."""

    def walk(self, va: int) -> int:
        del va
        return 0x7000_0000


class TestX86_64ImageModuleOverlap:  # noqa: N801 - mirrors the production class name X86_64Arch
    """Pin who wins for an address both the image window and module space contain.

    The derived image window wins wherever both are asked by address; only a verified walk
    (`VirtualTranslator.in_image_by_walk`) overrides it. See `_X86_64_MODULES_VA_RANGE`.
    """

    @pytest.mark.parametrize("release", [None, _RHEL7_RELEASE, "6.8.0-106-generic"])
    def test_both_arch_windows_contain_the_overlap(self, release: str | None) -> None:
        arch = X86_64Arch()
        module = arch.module_va_range(kernel_version=release)
        image = arch.kernel_image_va_range(kernel_version=release)
        assert module is not None and module[0] <= _OVERLAP_VA <= module[1]
        assert image == (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_BFFF_FFFF)
        assert arch.is_kernel_image_va(_OVERLAP_VA, kernel_version=release)
        text_low, text_high = arch.kernel_text_vaddr_range
        assert text_low <= _OVERLAP_VA < text_high

    def test_translator_names_it_image_and_applies_the_image_delta(self) -> None:
        delta = 0xFFFF_FFFF_8000_0000 - 0x1000_0000
        translator = VirtualTranslator(arch=X86_64Arch(), image_delta=delta)
        assert translator.regime(_OVERLAP_VA) is MapRegime.IMAGE
        assert translator.in_image_window(_OVERLAP_VA)
        assert translator.translate(_OVERLAP_VA) == _OVERLAP_VA - delta

    def test_a_verified_walk_elsewhere_overrides_the_window(self) -> None:
        translator = VirtualTranslator(
            arch=X86_64Arch(),
            image_delta=0xFFFF_FFFF_8000_0000,
            walker=cast("PageTableWalker", _MapsElsewhere()),
        )
        assert translator.in_image_window(_OVERLAP_VA)
        assert not translator.in_image_by_walk(_OVERLAP_VA)
        assert translator.translate(_OVERLAP_VA) == 0x7000_0000

    def test_module_list_carve_rejects_it_as_a_ring_node(self) -> None:
        arch = X86_64Arch()
        assert module_list._in_image_window(arch, _OVERLAP_VA, version_hint=_RHEL7_RELEASE)
        verdict = module_list._follow_ring_node(
            cast("MemoryDump", None),
            arch,
            _OVERLAP_VA,
            0xFFFF_FFFF_8200_0000,
            module_list._ModuleLayout(state_off=0, list_off=8, name_off=24, name_len=56),
            lambda _phys: None,
            lambda _va: None,
            va_bits=None,
            version_hint=_RHEL7_RELEASE,
        )
        assert verdict is module_list._RingVerdict.UNCONFIRMED

    @pytest.mark.parametrize("address_class", [AddressClass.KERNEL_IMAGE, AddressClass.MODULE])
    def test_layout_invariants_convict_neither_class(self, address_class: AddressClass) -> None:
        classes = {"overlap_symbol": address_class}
        anomalies = find_layout_anomalies(
            {"overlap_symbol": _OVERLAP_VA}, X86_64Arch(), classes=classes
        )
        assert anomalies == ()
