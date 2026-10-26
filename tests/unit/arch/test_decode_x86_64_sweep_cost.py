"""The cost of `decode_x86_64.sweep_data_references` end detection (roadmap R247).

The sweep steps over every ``int3`` as a terminator and looks for the next
function entry after each one. On 6.8.12 the 4 KiB after
``__x86_return_thunk`` -- ``ret``, ``int3`` padding, the 8-byte ``__SCT__*``
static-call trampolines (``jmp rel32; ud1``), then thousands of ``int3`` of
section fill -- made every one of those scans rescan the rest of the fill:
12.6 million decodes and 25-32 s per sweep. `_EntryScan` settles each scan
state once, so the work is linear in the window. The bound below is pinned as
a decode count, which does not depend on the machine.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch import decode_x86_64
from pakunoda.arch.decode_x86_64 import MAX_SWEEP_BYTES, _EntryScan, sweep_data_references

if TYPE_CHECKING:
    import pytest

#: ``__x86_return_thunk`` on the 6.8.12 S2n vmlinux (link address).
RETURN_THUNK_VA = 0xFFFF_FFFF_8202_9B60
#: Its first 16 bytes: ``ret`` and 15 ``int3``.
RETURN_THUNK = b"\xc3" + b"\xcc" * 15
#: The trampoline count at the head of that window (66 ``jmp`` measured, minus slack).
TRAMPOLINES = 64
#: At most this many decodes per window byte: the sweep itself plus the two end scans.
DECODES_PER_BYTE = 4
BOUND = DECODES_PER_BYTE * MAX_SWEEP_BYTES


def trampoline(at: int, target: int) -> bytes:
    """A static-call trampoline at *at*: ``jmp target`` then ``ud1 esp, ecx`` (``0f b9 cc``)."""
    return b"\xe9" + struct.pack("<i", target - (at + 5)) + bytes.fromhex("0fb9cc")


def return_thunk_window() -> bytes:
    """The shape of the 6.8.12 window: thunk, trampolines, then ``int3`` fill to the sweep cap."""
    code = bytearray(RETURN_THUNK)
    for _ in range(TRAMPOLINES):
        code += trampoline(RETURN_THUNK_VA + len(code), RETURN_THUNK_VA - 0x100_0000)
    return bytes(code) + b"\xcc" * (MAX_SWEEP_BYTES - len(code))


def counted_decodes(monkeypatch: pytest.MonkeyPatch, code: bytes, va: int) -> int:
    """How many instructions `sweep_data_references` decodes over *code*."""
    calls = 0
    decode = decode_x86_64._decode_insn

    def counting(*args: object) -> object:
        nonlocal calls
        calls += 1
        return decode(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(decode_x86_64, "_decode_insn", counting)
    sweep_data_references(code, va)
    return calls


class TestWorstCase:
    def test_return_thunk_window_is_linear(self, monkeypatch: pytest.MonkeyPatch) -> None:
        decodes = counted_decodes(monkeypatch, return_thunk_window(), RETURN_THUNK_VA)
        assert decodes <= BOUND

    def test_int3_fill_alone_is_linear(self, monkeypatch: pytest.MonkeyPatch) -> None:
        code = b"\xc3" + b"\xcc" * (MAX_SWEEP_BYTES - 1)
        assert counted_decodes(monkeypatch, code, RETURN_THUNK_VA) <= BOUND

    def test_the_window_still_ends_at_the_cap(self) -> None:
        result = sweep_data_references(return_thunk_window(), RETURN_THUNK_VA)
        cap = f"sweep cap of {MAX_SWEEP_BYTES} bytes"
        assert (result.complete, result.stop_reason) == (False, cap)


#: Pieces an end scan meets: ``int3``, nops (1, 2, 3 and 5 bytes), ``endbr64``, a
#: ``__pfx_`` run, and the non-padding ``ret`` and ``push rbp``.
_PIECES = [
    b"\xcc",
    b"\x90",
    b"\x66\x90",
    bytes.fromhex("0f1f00"),
    bytes.fromhex("0f1f440000"),
    bytes.fromhex("f30f1efa"),
    b"\x90" * 16,
    b"\xc3",
    b"\x55",
]


def unmemoised_next_entry(code: bytes, off: int, va: int, signed: bool) -> int | None:
    """The pre-R247 `_next_entry` loop, kept here as the reference the memo must reproduce."""
    pos, saw_nop = off, False
    while pos < len(code):
        aligned = (va + pos) % decode_x86_64._FUNCTION_ALIGNMENT == 0
        if aligned and decode_x86_64._ends_at(code, pos, saw_nop, signed):
            return pos
        insn = decode_x86_64._decode_or_none(code, pos)
        if insn is None or not decode_x86_64._is_padding(insn):
            return None
        saw_nop |= insn.opcode != 0xCC
        pos += insn.length
    return None


class TestEntryScanMemo:
    def test_settled_states_are_reused(self) -> None:
        scan = _EntryScan(b"\xcc" * 64 + bytes.fromhex("f30f1efa"), 0)
        assert scan.next_entry(0, True) == 64
        assert (32, False, True) in scan.settled
        assert scan.next_entry(32, True) == 64

    def test_a_non_padding_byte_ends_the_scan_without_an_entry(self) -> None:
        assert _EntryScan(b"\xcc\xcc\x55" + b"\x90" * 16, 0).next_entry(0, True) is None

    @settings(max_examples=300, deadline=None)
    @given(
        st.lists(st.sampled_from(_PIECES), min_size=1, max_size=40),
        st.integers(0, 15),
        st.booleans(),
        st.lists(st.integers(0, 200), min_size=1, max_size=30),
    )
    def test_memoised_scans_equal_the_unmemoised_loop(
        self, pieces: list[bytes], va: int, signed: bool, offsets: list[int]
    ) -> None:
        """One shared scan, asked in any order, answers as the unmemoised loop does."""
        code = b"".join(pieces)
        shared = _EntryScan(code, va)
        for off in offsets:
            assert shared.next_entry(off, signed) == unmemoised_next_entry(code, off, va, signed)

    @settings(max_examples=100, deadline=None)
    @given(
        st.lists(st.sampled_from(_PIECES), min_size=1, max_size=40),
        st.integers(0, 15),
        st.booleans(),
    )
    def test_one_shot_next_entry_equals_the_unmemoised_loop(
        self, pieces: list[bytes], va: int, signed: bool
    ) -> None:
        code = b"".join(pieces)
        expected = unmemoised_next_entry(code, 0, va, signed)
        assert decode_x86_64._next_entry(code, 0, va, signed) == expected
