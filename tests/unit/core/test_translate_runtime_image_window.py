"""R233: `VirtualTranslator` classifies runtime addresses against a runtime image window.

Numbers are sonic-master 6.1 arm64's, as its vmcoreinfo states them: a KASLR
slide of 0x20aa5ae00000, ``kimage_voffset`` 0xffffa0aa22c00000, and ``_stext``
running at 0xffffa0aa62e10000 -- 32.7 TiB above the 128 MiB link-frame window.
"""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.translate import VirtualTranslator

AARCH64 = AArch64Arch()
SLIDE = 0x20AA_5AE0_0000
KIMAGE_VOFFSET = 0xFFFF_A0AA_22C0_0000
RUNTIME_STEXT = 0xFFFF_A0AA_62E1_0000
LINK_STEXT = RUNTIME_STEXT - SLIDE
RELEASE = "6.1.0-29-2-arm64"


class _SonicNote:
    """The vmcoreinfo fields `for_dump` reads, as sonic publishes them."""

    kimage_voffset = KIMAGE_VOFFSET
    phys_offset = 0x4000_0000
    phys_base = None
    # Link-time constants: MODULES_END == KIMAGE_VADDR is not moved by KASLR.
    modules_range = (0xFFFF_8000_0000_0000, 0xFFFF_8000_0800_0000)
    vmalloc_range = (0xFFFF_8000_0800_0000, 0xFFFF_FBFF_F000_0000)
    numbers = {"kimage_voffset": KIMAGE_VOFFSET, "VA_BITS": 48}


def _translator(kaslr_shift: int | None, note: object | None = None) -> VirtualTranslator:
    return VirtualTranslator.for_dump(
        AARCH64,
        image_delta=KIMAGE_VOFFSET,
        vmcoreinfo=note,
        kernel_version=RELEASE,
        kaslr_shift=kaslr_shift,
    )


class TestDerivedWindow:
    def test_runtime_image_is_outside_without_the_slide(self) -> None:
        assert not _translator(None).in_image_window(RUNTIME_STEXT)

    def test_runtime_image_is_inside_with_the_slide(self) -> None:
        translator = _translator(SLIDE)
        assert translator.in_image_window(RUNTIME_STEXT)
        assert not translator.in_image_window(LINK_STEXT)

    def test_the_slide_survives_a_copy(self) -> None:
        copied = _translator(SLIDE).with_image_delta(KIMAGE_VOFFSET)
        assert copied.kaslr_shift == SLIDE
        assert copied.in_image_window(RUNTIME_STEXT)


class TestAnchoredWindow:
    def test_published_modules_end_is_moved_by_the_slide(self) -> None:
        translator = _translator(SLIDE, _SonicNote())
        assert translator.image_va_measured
        assert translator.image_va_range is not None
        assert translator.image_va_range[0] == 0xFFFF_8000_0800_0000 + SLIDE
        assert translator.in_image_window(RUNTIME_STEXT)
        assert translator.translate(RUNTIME_STEXT) == RUNTIME_STEXT - KIMAGE_VOFFSET

    def test_without_the_slide_the_anchor_stays_link_frame(self) -> None:
        translator = _translator(None, _SonicNote())
        assert translator.image_va_range == (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF)
        assert not translator.in_image_window(RUNTIME_STEXT)


def test_x86_64_window_is_untouched_by_a_slide() -> None:
    x86 = X86_64Arch()
    plain = VirtualTranslator.for_dump(x86)
    slid = VirtualTranslator.for_dump(x86, kaslr_shift=0x0C20_0000)
    assert slid.derived_image_window == plain.derived_image_window
