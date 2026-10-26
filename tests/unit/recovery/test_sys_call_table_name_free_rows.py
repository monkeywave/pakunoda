"""The name-free validator's row table and window sampling, pinned as invariants.

Covers what the row data now carries (one *optional* flag per symbol, the
pointer width of the x86_64 compat twins) and that `_Words.sampled` returns
exactly the words the former native-``array`` path did, in both byte orders
and both word sizes.
"""

from __future__ import annotations

import struct
import sys
from array import array
from dataclasses import replace

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.fingerprints import (
    NEVER_ASSIGNED_SIGNATURES,
    NI_IA32_SYS_CALL_TABLE,
    NI_SYS_CALL_TABLE_X86_64,
    NI_X32_SYS_CALL_TABLE,
    never_assigned_rows,
)
from pakunoda.recovery.sys_call_table_name_free import (
    _resolve_rows,
    _Words,
    recover_never_assigned,
    with_name_free_tables,
)
from tests.unit.recovery.synthetic_sys_call_table import (
    ia32_table,
    native_x86_table,
    small_window,  # noqa: F401 (autouse)
    x32_table,
    x86_image,
)

# ---------------------------------------------------------------------------
# _Words.sampled
# ---------------------------------------------------------------------------


def _array_sampled(words: _Words, stride: int) -> list[int]:
    """The pre-cleanup implementation: a native array, byteswapped when foreign."""
    typecode = next(code for code in "BHILQ" if array(code).itemsize == words.word.size)
    values = array(typecode, words.data[: words.count * words.word.size])
    byte_order = {"<": "little", ">": "big"}[words.word.format[0]]
    if byte_order != sys.byteorder:
        values.byteswap()
    return list(values[::stride])


@pytest.mark.parametrize("fmt", ["<Q", ">Q", "<I", ">I"])
@pytest.mark.parametrize("stride", [1, 2, 3, 7, 32])
@pytest.mark.parametrize("extra_bytes", [0, 3])
def test_sampled_matches_the_array_path(fmt: str, stride: int, extra_bytes: int) -> None:
    word = struct.Struct(fmt)
    count = 5 * stride + 2  # a partial tail record, so the last sample is a tail word
    data = bytes((i * 37 + 11) % 256 for i in range(count * word.size + extra_bytes))
    words = _Words(data, word, 0)
    assert list(words.sampled(stride)) == _array_sampled(words, stride)


@pytest.mark.parametrize("count", [0, 1, 31, 32, 33])
def test_sampled_handles_short_windows(count: int) -> None:
    word = struct.Struct("<Q")
    words = _Words(b"".join(word.pack(i) for i in range(count)), word, 0)
    assert list(words.sampled(32)) == list(range(count))[::32]


def test_sampled_is_unpacked_once_per_stride() -> None:
    word = struct.Struct("<Q")
    words = _Words(b"\x01" * 8 * 100, word, 0)
    assert words.sampled(3) is words.sampled(3)
    assert words.sampled(4) is not words.sampled(3)
    assert words == _Words(words.data, word, 0)  # the cache is not part of identity


# ---------------------------------------------------------------------------
# One optional flag per symbol
# ---------------------------------------------------------------------------


def test_mixed_optional_rows_for_one_symbol_are_refused() -> None:
    required = replace(NI_IA32_SYS_CALL_TABLE, optional=False)
    with pytest.raises(ValueError, match="ia32_sys_call_table: .* disagree on optional"):
        never_assigned_rows(NI_IA32_SYS_CALL_TABLE, required)


def test_agreeing_rows_pass_through_unchanged() -> None:
    rows = (NI_SYS_CALL_TABLE_X86_64, NI_IA32_SYS_CALL_TABLE, NI_X32_SYS_CALL_TABLE)
    assert never_assigned_rows(*rows) == rows


# ---------------------------------------------------------------------------
# The compat twins are 64-bit only
# ---------------------------------------------------------------------------


class _NarrowX86(X86_64Arch):
    """x86_64 in every way the validator reads, except a 4-byte pointer width."""

    @property
    def pointer_size(self) -> int:
        return 4

    @property
    def pointer_format(self) -> str:
        return "<Q"  # the same window words, so the width gate is the only difference


def test_compat_rows_carry_a_64_bit_width_and_native_rows_none() -> None:
    assert NI_IA32_SYS_CALL_TABLE.word_bytes == NI_X32_SYS_CALL_TABLE.word_bytes == 8
    assert {row.word_bytes for row in NEVER_ASSIGNED_SIGNATURES if not row.optional} == {None}


def test_a_32_bit_arch_resolves_no_compat_row() -> None:
    symbols = {row.signature.symbol for row in _resolve_rows(NEVER_ASSIGNED_SIGNATURES, (5, 4), 4)}
    assert symbols == {"sys_call_table"}


def test_a_32_bit_arch_never_selects_the_compat_tables() -> None:
    image = x86_image("5.4.0-216-generic")
    x32 = image.place(x32_table(image))
    native = image.place(native_x86_table(image, (5, 4), 436))
    ia32 = image.place(ia32_table(image, (5, 4), 436))
    wide = image.inputs()
    assert with_name_free_tables({}, {}, wide)[0] == {
        "sys_call_table": native,
        "ia32_sys_call_table": ia32,
        "x32_sys_call_table": x32,
    }
    narrow = replace(wide, arch=_NarrowX86())
    assert with_name_free_tables({}, {}, narrow) == ({"sys_call_table": native}, {})
    for row in (NI_IA32_SYS_CALL_TABLE, NI_X32_SYS_CALL_TABLE):
        assert recover_never_assigned((row,), image.extent, narrow)[0] is None
