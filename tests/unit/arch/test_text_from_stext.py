"""Tests for `ArchDefinition.text_from_stext` (roadmap R243).

`_text` is dropped by scripts/kallsyms.c under ``CONFIG_KALLSYMS_ALL=n``; the
hook recovers it from `_stext`. The arm64 numbers are the Debian 6.1 dump's:
`_stext` 0xffff800008010000, `_text` 0xffff800008000000, ``image_size``
0x1aa0000.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS32Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch

if TYPE_CHECKING:
    from collections.abc import Callable

ARM64_TEXT = 0xFFFF_8000_0800_0000
ARM64_STEXT = 0xFFFF_8000_0801_0000
ARM64_IMAGE_SIZE = 0x1AA_0000
ARM64_END = ARM64_TEXT + ARM64_IMAGE_SIZE


def _image_header(*, magic: bytes = b"ARM\x64", image_size: int = ARM64_IMAGE_SIZE) -> bytes:
    """A 0x40-byte arm64 Image header with the fields the hook reads."""
    header = bytearray(0x40)
    header[0x08:0x10] = struct.pack("<Q", 0x10000)
    header[0x10:0x18] = struct.pack("<Q", image_size)
    header[0x38:0x3C] = magic
    return bytes(header)


def _reader(base: int, blob: bytes) -> Callable[[int, int], bytes | None]:
    """A `read_va` over *blob* mapped at *base*; None outside it."""

    def read_va(va: int, n: int) -> bytes | None:
        start = va - base
        if start < 0 or start + n > len(blob):
            return None
        return blob[start : start + n]

    return read_va


def _never_read(va: int, n: int) -> bytes | None:
    raise AssertionError("must not read")


class TestDefaults:
    def test_base_declines(self) -> None:
        assert MIPS32Arch().text_from_stext(0x8000_1000, read_va=_never_read, end=None) is None

    def test_x86_32_declines_because_stext_can_differ(self) -> None:
        # 2.6.26-2-686: _text 0xc0100000, _stext 0xc01010e8.
        assert X86_32Arch().text_from_stext(0xC010_10E8, read_va=_never_read, end=None) is None

    def test_x86_64_returns_stext(self) -> None:
        stext = 0xFFFF_FFFF_8100_0000
        assert X86_64Arch().text_from_stext(stext, read_va=_never_read, end=None) == stext


class TestAArch64:
    def test_header_and_size_match(self) -> None:
        read = _reader(ARM64_TEXT, _image_header())
        assert AArch64Arch().text_from_stext(ARM64_STEXT, read_va=read, end=ARM64_END) == ARM64_TEXT

    # R243 (2026-10-09): where the header cannot confirm, arm64's linker
    # layout answers -- `_stext` sits at the first 64 KiB SEGMENT_ALIGN
    # boundary after `_text` -- so an aligned `_stext` is accepted and a
    # misaligned one still declines. Measured on Debian arm64, whose live
    # first image page no longer holds the header.
    def test_missing_magic_falls_back_to_the_layout(self) -> None:
        read = _reader(ARM64_TEXT, _image_header(magic=b"\x00\x00\x00\x00"))
        assert AArch64Arch().text_from_stext(
            ARM64_STEXT, read_va=read, end=ARM64_END) == ARM64_TEXT

    def test_missing_magic_and_misaligned_stext_declines(self) -> None:
        read = _reader(ARM64_TEXT, _image_header(magic=b"\x00\x00\x00\x00"))
        assert AArch64Arch().text_from_stext(
            ARM64_STEXT + 0x8, read_va=read, end=ARM64_END) is None

    def test_image_size_mismatch_declines(self) -> None:
        read = _reader(ARM64_TEXT, _image_header(image_size=ARM64_IMAGE_SIZE + 0x1000))
        assert AArch64Arch().text_from_stext(ARM64_STEXT, read_va=read, end=ARM64_END) is None

    def test_magic_without_end_returns_candidate(self) -> None:
        read = _reader(ARM64_TEXT, _image_header(image_size=0))
        assert AArch64Arch().text_from_stext(ARM64_STEXT, read_va=read, end=None) == ARM64_TEXT

    def test_unreadable_falls_back_to_the_layout(self) -> None:
        def unreadable(va: int, n: int) -> bytes | None:
            return None

        arch = AArch64Arch()
        assert arch.text_from_stext(ARM64_STEXT, read_va=unreadable, end=ARM64_END) == ARM64_TEXT
        assert arch.text_from_stext(ARM64_STEXT + 0x1000, read_va=unreadable, end=ARM64_END) is None

    def test_short_size_read_falls_back_to_the_layout(self) -> None:
        header = _image_header()

        def magic_only(va: int, n: int) -> bytes | None:
            return header[0x38:0x3C] if va == ARM64_TEXT + 0x38 else b"\x00"

        assert AArch64Arch().text_from_stext(
            ARM64_STEXT, read_va=magic_only, end=ARM64_END) == ARM64_TEXT

    def test_size_mismatch_beats_the_layout(self) -> None:
        # Present but contradicting evidence: aligned `_stext` does not rescue it.
        read = _reader(ARM64_TEXT, _image_header(image_size=ARM64_IMAGE_SIZE - 0x10000))
        assert ARM64_STEXT % 0x10000 == 0
        assert AArch64Arch().text_from_stext(ARM64_STEXT, read_va=read, end=ARM64_END) is None
