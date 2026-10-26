"""R233: the ``__ksymtab`` value gates test runtime addresses against a runtime window.

sonic-master 6.1 arm64 runs at a KASLR slide of 0x20aa5ae00000, 32.7 TiB above
the 128 MiB link-frame image window. Before ``kaslr_shift`` reached the gates
every genuine export failed them and the carve declined; with it the carve named
10,885 of 10,885 entries, every one agreeing with the full-kallsyms run once
de-shifted.
"""

from __future__ import annotations

from struct import Struct

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.ksymtab import (
    _abs64_candidate_offsets,
    _StringsBlob,
    _value_gate,
)

AARCH64 = AArch64Arch()
SLIDE = 0x20AA_5AE0_0000
RELEASE = "6.1.0-29-2-arm64"
#: A link-frame export inside the 6.1 window, and where the slide puts it.
LINK_VALUE = 0xFFFF_8000_0812_3450
RUNTIME_VALUE = LINK_VALUE + SLIDE
SEGMENT = (0, 1 << 40)
BLOB = _StringsBlob(
    start=0x9000_0000,
    end=0x9000_1000,
    token_starts=frozenset(),
    ordered_token_starts=(),
    anchor_count=0,
)
PTR = Struct("<Q")


def _gate(kaslr_shift: int | None, arch: object = AARCH64):
    return _value_gate(
        SEGMENT,
        arch,
        BLOB,
        version_hint=RELEASE,
        kaslr_shift=kaslr_shift,  # type: ignore[arg-type]
    )


class TestValueGate:
    def test_slid_value_is_refused_without_the_slide(self) -> None:
        assert not _gate(None)(0x1000, RUNTIME_VALUE)

    def test_slid_value_is_accepted_with_the_slide(self) -> None:
        assert _gate(SLIDE)(0x1000, RUNTIME_VALUE)

    def test_link_value_is_refused_once_the_window_moved(self) -> None:
        # The window moved; it was not widened.
        assert not _gate(SLIDE)(0x1000, LINK_VALUE)

    def test_inadmissible_slide_keeps_the_link_window(self) -> None:
        gate = _gate(0x7000_0000_0000)  # above arm64's 96 TiB ceiling
        assert gate(0x1000, LINK_VALUE)
        assert not gate(0x1000, LINK_VALUE + 0x7000_0000_0000)

    def test_x86_64_is_untouched_by_the_slide(self) -> None:
        x86 = X86_64Arch()
        value = 0xFFFF_FFFF_8C20_0000
        assert _gate(None, x86)(0x1000, value) == _gate(0x0C20_0000, x86)(0x1000, value)


class TestAbs64CandidateOffsets:
    def _buf(self, value: int) -> bytes:
        return PTR.pack(value) + PTR.pack(0xFFFF_0000_1234_0000) + bytes(8)

    def test_slid_candidate_needs_the_slide(self) -> None:
        buf = self._buf(RUNTIME_VALUE)
        assert _abs64_candidate_offsets(AARCH64, PTR, buf, 16, version_hint=RELEASE) == []
        assert _abs64_candidate_offsets(
            AARCH64, PTR, buf, 16, version_hint=RELEASE, kaslr_shift=SLIDE
        ) == [0]
