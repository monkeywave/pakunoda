"""Tests for the name-free ``sys_call_table`` validator.

The validator exists for kernels whose symbol table names no system-call
handler, so every test here is name-free too: a synthetic kernel image holds
text (one ``-ENOSYS`` stub and many distinct handler addresses) and, after the
measured end of text, one or more pointer arrays. What is pinned down is that
exactly the native table is found -- in the runtime frame -- and that every
decoy the corpus actually contains (the x32 twin, ``ia32_sys_call_table``, a
259-entry jump table, arm64's ``compat_sys_call_table``, a duplicate copy)
is either rejected or makes the answer ambiguous, never wrong.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery import sys_call_table_name_free as name_free
from pakunoda.recovery.fingerprints import (
    FINGERPRINT_ARRAY_NO_MATCH_WARNING,
    FINGERPRINT_NO_ABI_WARNING,
    NI_SYS_CALL_TABLE_AARCH64,
    NI_SYS_CALL_TABLE_X86_64,
    NeverAssignedSignature,
    PinnedSlots,
    slot_set,
)
from pakunoda.recovery.sys_call_table_name_free import (
    NAME_FREE_NO_MATCH_WARNING,
    NameFreeInputs,
    recover_never_assigned,
    returns_constant,
    with_name_free_tables,
)
from pakunoda.recovery.text_extent import TextExtent
from tests.unit.arch.synthetic_aarch64 import SYS_NI_SYSCALL, ni_syscall_wrapper, words

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

_SPAN = 0x100000  # the tests shrink the 32 MiB window to 1 MiB
_TEXT_SIZE = 0x10000
_X86_DELTA = 0xFFFF_FFFF_8000_0000
_ARM_DELTA = 0xFFFF_8000_0800_0000
_STUB_OFF = 0x100
_INNER_OFF = 0x200
_X86_RELEASE = "6.1.128-pakunoda-nokallsyms"
_ARM_RELEASE = "6.1.0-28-arm64"

#: Measured on 6.1.128: 451 entries; the 32 MiB window is shrunk for speed.
_X86_LENGTH = 451
_ARM_LENGTH = 451
#: ``-ENOSYS``, what the measured rows expect the stub to return.
_ENOSYS = NI_SYS_CALL_TABLE_X86_64.stub_return


@pytest.fixture(autouse=True)
def _small_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(name_free, "TABLE_SEARCH_SPAN", _SPAN)


# ---------------------------------------------------------------------------
# Synthetic kernel image
# ---------------------------------------------------------------------------


@dataclass
class _FakeDump:
    data: bytearray

    def read(self, phys: int, size: int) -> bytes:
        return bytes(self.data[phys : phys + size])


@dataclass
class _Image:
    """Text at physical 0, the window after it, VA = delta + physical."""

    arch: ArchDefinition
    delta: int
    release: str
    buf: bytearray = field(default_factory=lambda: bytearray(_TEXT_SIZE + _SPAN))

    @property
    def extent(self) -> TextExtent:
        return TextExtent(self.delta, self.delta + _TEXT_SIZE)

    @property
    def stub_va(self) -> int:
        return self.delta + _STUB_OFF

    def handler(self, index: int) -> int:
        return self.delta + 0x1000 + 16 * index

    def put(self, phys: int, data: bytes) -> None:
        self.buf[phys : phys + len(data)] = data

    def put_words(self, window_off: int, words: list[int]) -> int:
        """Place *words* at *window_off* past text; return their runtime VA."""
        packed = struct.pack(f"<{len(words)}Q", *words)
        self.put(_TEXT_SIZE + window_off, packed)
        return self.delta + _TEXT_SIZE + window_off

    def va_to_phys(self, va: int) -> int | None:
        phys = va - self.delta
        return phys if 0 <= phys < len(self.buf) else None

    def read_code(self, va: int, size: int) -> bytes | None:
        phys = self.va_to_phys(va)
        return None if phys is None else bytes(self.buf[phys : phys + size]) or None

    def inputs(self, *, release: str | None = None, extent: bool = True) -> NameFreeInputs:
        measured = self.extent if extent else None
        return NameFreeInputs(
            _FakeDump(self.buf),  # type: ignore[arg-type]
            self.arch,
            self.release if release is None else release,
            lambda: measured,
            self.read_code,
            self.va_to_phys,
        )


def _x86_image(stub: bytes = bytes.fromhex("48c7c0daffffffc3")) -> _Image:
    image = _Image(X86_64Arch(), _X86_DELTA, _X86_RELEASE)
    image.put(_STUB_OFF, stub)
    return image


def _arm_image() -> _Image:
    return _arm_image_with(ni_syscall_wrapper(_STUB_OFF, _INNER_OFF))


def _arm_image_with(wrapper: bytes) -> _Image:
    image = _Image(AArch64Arch(), _ARM_DELTA, _ARM_RELEASE)
    image.put(_STUB_OFF, wrapper)
    image.put(_INNER_OFF, words(*SYS_NI_SYSCALL))
    return image


def _table(
    image: _Image,
    stub_slots: frozenset[int] | set[int],
    length: int,
    *,
    seed: int = 0,
) -> list[int]:
    """A table of *length*: the stub at *stub_slots*, distinct text elsewhere."""
    return [
        image.stub_va if i in stub_slots else image.handler(seed + i)
        for i in range(length)
    ]


def _x86_pinned() -> frozenset[int]:
    return NI_SYS_CALL_TABLE_X86_64.pinned_at((6, 1))


def _arm_pinned() -> frozenset[int]:
    return NI_SYS_CALL_TABLE_AARCH64.pinned_at((6, 1))


def _x86_table(image: _Image) -> list[int]:
    # 6.1 also holds the stub at 335, which is not pinned (real on 6.11).
    return _table(image, _x86_pinned() | {335}, _X86_LENGTH) + [0]


def _recover(image: _Image, **kwargs: object) -> tuple[int | None, str]:
    rows = (NI_SYS_CALL_TABLE_X86_64, NI_SYS_CALL_TABLE_AARCH64)
    return recover_never_assigned(rows, image.extent, image.inputs(**kwargs))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# The rows are the measured data
# ---------------------------------------------------------------------------


class TestRows:
    def test_x86_pinned_counts_by_generation(self) -> None:
        assert len(NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 4))) == 103
        assert NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 10)) - \
            NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 4)) == {156}
        assert NI_SYS_CALL_TABLE_X86_64.pinned_at((6, 8)) - \
            NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 10)) == {212}

    def test_x86_slot_335_is_never_pinned(self) -> None:
        assert 335 not in NI_SYS_CALL_TABLE_X86_64.pinned_at((6, 11))

    def test_arm_pinned_counts_by_generation(self) -> None:
        assert len(NI_SYS_CALL_TABLE_AARCH64.pinned_at((5, 15))) == 146
        assert NI_SYS_CALL_TABLE_AARCH64.pinned_at((6, 8)) - \
            NI_SYS_CALL_TABLE_AARCH64.pinned_at((6, 1)) == {18}

    def test_below_the_floor_nothing_is_pinned(self) -> None:
        assert NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 3)) == frozenset()
        assert NI_SYS_CALL_TABLE_AARCH64.pinned_at((5, 10)) == frozenset()

    def test_slot_set_parses_ranges(self) -> None:
        assert slot_set("1,3-5,9") == {1, 3, 4, 5, 9}

    def test_a_row_without_a_floor_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="floor"):
            NeverAssignedSignature("t", (), stub_return=-38)

    def test_unordered_generations_are_rejected(self) -> None:
        with pytest.raises(ValueError, match="ascend"):
            NeverAssignedSignature(
                "t", (PinnedSlots((6, 1), frozenset({1})), PinnedSlots((5, 4), frozenset({2}))),
                stub_return=-38,
            )

    def test_a_pinned_native_only_slot_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="native-only"):
            NeverAssignedSignature(
                "t", (PinnedSlots((5, 4), frozenset({13})),), stub_return=-38, native_only=(13,),
            )


# ---------------------------------------------------------------------------
# The stub witness, one wrapper deep
# ---------------------------------------------------------------------------


class TestReturnsConstant:
    def test_x86_direct_stub(self) -> None:
        image = _x86_image()
        assert returns_constant(image.stub_va, image.read_code, image.arch) == _ENOSYS

    def test_x86_54_wrapper_is_followed_one_call_deep(self) -> None:
        # 5.4 __x64_sys_ni_syscall: nop5; push rbp; mov rbp,rsp; call; pop rbp; ret
        rel = (_INNER_OFF - (_STUB_OFF + 14)).to_bytes(4, "little", signed=True)
        image = _x86_image(bytes.fromhex("6666666690554889e5e8") + rel + b"\x5d\xc3")
        image.put(_INNER_OFF, bytes.fromhex("66666666905548c7c0daffffff4889e55dc3"))
        assert returns_constant(image.stub_va, image.read_code, image.arch) == _ENOSYS

    def test_x86_tail_jump_is_followed(self) -> None:
        rel = (_INNER_OFF - (_STUB_OFF + 5)).to_bytes(4, "little", signed=True)
        image = _x86_image(b"\xe9" + rel)
        image.put(_INNER_OFF, bytes.fromhex("48c7c0daffffffc3"))
        assert returns_constant(image.stub_va, image.read_code, image.arch) == _ENOSYS

    def test_x86_two_calls_are_not_a_wrapper(self) -> None:
        def call(at: int) -> bytes:
            return b"\xe8" + (_INNER_OFF - (_STUB_OFF + at + 5)).to_bytes(4, "little", signed=True)

        image = _x86_image(b"\x55" + call(1) + call(6) + b"\x5d\xc3")
        image.put(_INNER_OFF, bytes.fromhex("48c7c0daffffffc3"))
        assert returns_constant(image.stub_va, image.read_code, image.arch) is None

    def test_only_one_level_is_followed(self) -> None:
        rel = (_INNER_OFF - (_STUB_OFF + 5)).to_bytes(4, "little", signed=True)
        image = _x86_image(b"\xe9" + rel)
        rel2 = (0x300 - (_INNER_OFF + 5)).to_bytes(4, "little", signed=True)
        image.put(_INNER_OFF, b"\xe9" + rel2)
        image.put(0x300, bytes.fromhex("48c7c0daffffffc3"))
        assert returns_constant(image.stub_va, image.read_code, image.arch) is None

    def test_arm_wrapper_reaches_sys_ni_syscall(self) -> None:
        image = _arm_image()
        assert returns_constant(image.stub_va, image.read_code, image.arch) == _ENOSYS

    def test_arm_scs_wrapper_reaches_sys_ni_syscall(self) -> None:
        # ubuntu-24.04 arm64: adds the shadow-call-stack push and pop
        image = _arm_image_with(
            ni_syscall_wrapper(_STUB_OFF, _INNER_OFF, shadow_call_stack=True),
        )
        assert returns_constant(image.stub_va, image.read_code, image.arch) == _ENOSYS

    def test_unreadable_body_is_none(self) -> None:
        image = _x86_image()
        assert returns_constant(0x1234, image.read_code, image.arch) is None


# ---------------------------------------------------------------------------
# The validator
# ---------------------------------------------------------------------------


class TestX86Tables:
    def test_finds_the_native_table_in_the_runtime_frame(self) -> None:
        image = _x86_image()
        base = image.put_words(0x2A0, _x86_table(image))
        assert _recover(image) == (base, "")

    def test_the_x32_twin_is_rejected_by_native_only_slots(self) -> None:
        # ubuntu-20.04 5.4: x32 table 0x1120 below the native one, stub in
        # every pinned slot *and* in the native-only slots.
        image = _x86_image()
        x32 = _table(image, _x86_pinned() | {335, 13, 15, 16, 19, 20, 59, 101}, 548, seed=600)
        image.put_words(0x2A0, x32 + [0])
        native = image.put_words(0x2A0 + 0x1120 + 548 * 8, _x86_table(image))
        assert _recover(image, release="5.4.0-216-generic") == (native, "")

    def test_the_x32_twin_alone_is_no_match(self) -> None:
        image = _x86_image()
        x32 = _table(image, _x86_pinned() | {13, 15, 16, 19, 20, 59, 101}, 548)
        image.put_words(0x2A0, x32 + [0])
        base, reason = _recover(image)
        assert base is None and "found no table" in reason

    def test_an_ia32_like_table_is_not_a_candidate(self) -> None:
        image = _x86_image()
        ia32 = _table(image, slot_set("17,31-32,35,44,53,56,58,98,112-113,387-392,415"), 436)
        image.put_words(0x2400, ia32 + [0])
        base, reason = _recover(image)
        assert base is None and "0 run(s)" in reason

    def test_a_259_entry_jump_table_is_not_a_candidate(self) -> None:
        image = _x86_image()
        image.put_words(0x800, _table(image, set(), 259) + [0])
        assert _recover(image)[0] is None

    def test_two_identical_copies_are_ambiguous(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        image.put_words(0x8000, _x86_table(image))
        base, reason = _recover(image)
        assert base is None and "2 distinct bases" in reason

    def test_a_pad_slot_ends_the_table_and_it_still_matches(self) -> None:
        image = _x86_image()
        words = _x86_table(image) + [image.handler(9999)] * 3  # text after the zero pad
        base = image.put_words(0x2A0, words)
        assert _recover(image)[0] == base

    def test_a_table_running_past_the_window_is_rejected(self) -> None:
        image = _x86_image()
        words = _table(image, _x86_pinned(), 600)  # no terminator
        image.put_words(_SPAN - 600 * 8, words)
        assert _recover(image)[0] is None

    def test_a_tagged_value_below_the_last_pinned_slot_is_rejected(self) -> None:
        image = _x86_image()
        words = _x86_table(image)
        words[200] &= 0x00FF_FFFF_FFFF_FFFF  # a top-byte tag cleared/changed: not text
        image.put_words(0x2A0, words)
        assert _recover(image)[0] is None

    def test_an_unpinned_stub_slot_is_tolerated_but_a_missing_pinned_one_is_not(self) -> None:
        image = _x86_image()
        words = _x86_table(image)
        words[134] = image.handler(7777)
        image.put_words(0x2A0, words)
        assert _recover(image)[0] is None

    def test_duplicated_handlers_fail_the_distinctness_test(self) -> None:
        image = _x86_image()
        words = [image.stub_va if i in _x86_pinned() else image.handler(i % 100)
                 for i in range(_X86_LENGTH)] + [0]
        image.put_words(0x2A0, words)
        assert _recover(image)[0] is None

    def test_a_stub_that_does_not_return_enosys_is_rejected(self) -> None:
        image = _x86_image(bytes.fromhex("48c7c0eaffffffc3"))  # -22
        image.put_words(0x2A0, _x86_table(image))
        assert _recover(image)[0] is None

    def test_a_stub_outside_text_is_not_a_candidate(self) -> None:
        image = _x86_image()
        outside = image.delta + _TEXT_SIZE + 0x40
        words = [outside if i in _x86_pinned() else image.handler(i)
                 for i in range(_X86_LENGTH)] + [0]
        image.put_words(0x2A0, words)
        assert _recover(image)[0] is None

    def test_below_the_measured_floor_it_abstains(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        base, reason = _recover(image, release="4.19.0-12-amd64")
        assert base is None and "below every measured" in reason and "5.4" in reason

    def test_an_unknown_release_abstains(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        base, reason = _recover(image, release="")
        assert base is None and "release is unknown" in reason

    def test_a_non_linear_window_refuses(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        inputs = image.inputs()
        broken = NameFreeInputs(
            inputs.dump, inputs.arch, inputs.release, inputs.text_extent,
            inputs.read_code, lambda va: None if va > image.delta + _TEXT_SIZE else 0,
        )
        rows = (NI_SYS_CALL_TABLE_X86_64,)
        base, reason = recover_never_assigned(rows, image.extent, broken)
        assert base is None and "not a linear image" in reason


class TestArmTables:
    def _arm_table(self, image: _Image) -> list[int]:
        return _table(image, _arm_pinned(), _ARM_LENGTH) + [0]

    def test_finds_the_native_table(self) -> None:
        image = _arm_image()
        base = image.put_words(0x9F0, self._arm_table(image))
        assert _recover(image) == (base, "")

    def test_compat_table_with_the_same_stub_is_rejected(self) -> None:
        # compat_sys_call_table: 0x6500 above, same N, only scattered stub slots.
        image = _arm_image()
        native = image.put_words(0x9F0, self._arm_table(image))
        compat_ni = slot_set(
            "7,13,17-18,22,25,27-28,30-32,35,44,48,53,56,58-59,254-255,313,402,415",
        )
        image.put_words(0x9F0 + 0x6500, _table(image, compat_ni, 451, seed=500) + [0])
        assert _recover(image) == (native, "")

    def test_68_requires_slot_18(self) -> None:
        image = _arm_image()
        image.put_words(0x9F0, self._arm_table(image))  # 18 holds a real handler
        assert _recover(image, release="6.8.0-106-generic")[0] is None

    def test_below_515_it_abstains_but_the_x86_row_still_scores(self) -> None:
        image = _arm_image()
        image.put_words(0x9F0, self._arm_table(image))
        base, reason = _recover(image, release="5.10.0-36-arm64")
        assert base is None and "1 applicable" in reason


# ---------------------------------------------------------------------------
# The stub's expected value is row data
# ---------------------------------------------------------------------------


class TestStubReturn:
    def test_a_row_expecting_another_value_finds_a_stub_returning_it(self) -> None:
        image = _x86_image(bytes.fromhex("48c7c0eaffffffc3"))  # -22
        base = image.put_words(0x2A0, _x86_table(image))
        row = replace(NI_SYS_CALL_TABLE_X86_64, stub_return=-22)
        assert recover_never_assigned((row,), image.extent, image.inputs()) == (base, "")

    def test_the_default_row_rejects_that_stub(self) -> None:
        image = _x86_image(bytes.fromhex("48c7c0eaffffffc3"))
        image.put_words(0x2A0, _x86_table(image))
        rows = (NI_SYS_CALL_TABLE_X86_64,)
        assert recover_never_assigned(rows, image.extent, image.inputs())[0] is None

    def test_rows_of_one_symbol_are_witnessed_against_their_own_value(self) -> None:
        image = _x86_image()  # -38
        base = image.put_words(0x2A0, _x86_table(image))
        rows = (replace(NI_SYS_CALL_TABLE_X86_64, stub_return=-22), NI_SYS_CALL_TABLE_X86_64)
        assert recover_never_assigned(rows, image.extent, image.inputs()) == (base, "")

    def test_the_measured_rows_expect_enosys(self) -> None:
        assert NI_SYS_CALL_TABLE_X86_64.stub_return == -38
        assert NI_SYS_CALL_TABLE_AARCH64.stub_return == -38


# ---------------------------------------------------------------------------
# The gate: a missing symbol and a text extent, whatever the named refusal says
# ---------------------------------------------------------------------------


def _counting(image: _Image, calls: list[int], *, extent: bool = True) -> NameFreeInputs:
    """*image*'s inputs, with a text-extent thunk that records every call."""
    measured = image.extent if extent else None

    def thunk() -> TextExtent | None:
        calls.append(1)
        return measured

    return replace(image.inputs(), text_extent=thunk)


class TestGate:
    def _no_abi(self) -> str:
        return FINGERPRINT_NO_ABI_WARNING.format("sys_call_table", 2, 0, 8)

    def test_a_named_success_passes_through_without_walking(self) -> None:
        image = _x86_image()
        calls: list[int] = []
        assert with_name_free_tables({"sys_call_table": 5}, {}, _counting(image, calls)) == (
            {"sys_call_table": 5}, {},
        )
        assert calls == []

    def test_the_extent_is_measured_once(self) -> None:
        image = _x86_image()
        calls: list[int] = []
        with_name_free_tables({}, {}, _counting(image, calls))
        assert calls == [1]

    def test_no_extent_leaves_the_refusal_unchanged(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        result = with_name_free_tables(
            {}, {"sys_call_table": self._no_abi()}, image.inputs(extent=False),
        )
        assert result == ({}, {"sys_call_table": self._no_abi()})

    def test_no_extent_and_no_refusal_stays_silent(self) -> None:
        image = _x86_image()
        image.put_words(0x2A0, _x86_table(image))
        assert with_name_free_tables({}, {}, image.inputs(extent=False)) == ({}, {})

    @pytest.mark.parametrize("refusal", [
        FINGERPRINT_NO_ABI_WARNING.format("sys_call_table", 2, 0, 8),
        FINGERPRINT_ARRAY_NO_MATCH_WARNING.format("sys_call_table", 12, 8),
        "a refusal worded in a way no template spells",
    ], ids=["no_abi", "searched", "reworded"])
    def test_any_refusal_is_replaced_by_a_find(self, refusal: str) -> None:
        image = _x86_image()
        base = image.put_words(0x2A0, _x86_table(image))
        result = with_name_free_tables(
            {}, {"sys_call_table": refusal, "other": "x"}, image.inputs(),
        )
        assert result == ({"sys_call_table": base}, {"other": "x"})

    def test_without_a_named_refusal_a_find_is_published(self) -> None:
        image = _x86_image()
        base = image.put_words(0x2A0, _x86_table(image))
        assert with_name_free_tables({}, {}, image.inputs()) == ({"sys_call_table": base}, {})

    def test_a_name_free_refusal_extends_the_named_one(self) -> None:
        image = _x86_image()
        recovered, refusals = with_name_free_tables(
            {}, {"sys_call_table": self._no_abi()}, image.inputs(),
        )
        assert recovered == {}
        assert refusals["sys_call_table"].startswith(self._no_abi() + " The name-free")
        assert "name-free validator found no table" in refusals["sys_call_table"]

    def test_without_a_named_refusal_the_name_free_one_stands_alone(self) -> None:
        image = _x86_image()
        recovered, refusals = with_name_free_tables({}, {}, image.inputs())
        assert recovered == {}
        expected_start = NAME_FREE_NO_MATCH_WARNING.split("{}", 1)[0]
        assert refusals["sys_call_table"].startswith(expected_start)


def test_the_full_32_mib_window_scans_quickly(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real span, one table near its end: inside the < 2 s budget with room."""
    import time

    monkeypatch.setattr(name_free, "TABLE_SEARCH_SPAN", 32 * 1024 * 1024)
    image = _Image(X86_64Arch(), _X86_DELTA, _X86_RELEASE,
                   bytearray(_TEXT_SIZE + 32 * 1024 * 1024))
    image.put(_STUB_OFF, bytes.fromhex("48c7c0daffffffc3"))
    base = image.put_words(30 * 1024 * 1024, _x86_table(image))
    started = time.perf_counter()
    assert _recover(image)[0] == base
    assert time.perf_counter() - started < 2.0
