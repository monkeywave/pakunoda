"""Tests for `sys_call_table_name_free._stub_runs` and `_in_text`.

A window of little-endian words holding a run of one in-text value at least
`MIN_STUB_RUN` long, among shorter runs, zeros and out-of-text runs.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.recovery.sys_call_table_name_free import (
    MIN_STUB_RUN,
    _in_text,
    _stub_runs,
    _Words,
)
from pakunoda.recovery.text_extent import TextExtent

TEXT = TextExtent(0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8200_0000)
STUB = TEXT.start + 0x1234
OTHER = TEXT.start + 0x5678
OUTSIDE = TEXT.end + 0x10
WORD = struct.Struct("<Q")


def _words(values: list[int], va_start: int = 0xFFFF_FFFF_8300_0000) -> _Words:
    return _Words(b"".join(WORD.pack(v) for v in values), WORD, va_start)


def _distinct(count: int, start: int = 0x100) -> list[int]:
    return [TEXT.start + start + i * 0x10 for i in range(count)]


@pytest.mark.parametrize(
    ("value", "inside"),
    [
        (TEXT.start, True),
        (TEXT.end - 1, True),
        (TEXT.end, False),
        (TEXT.start - 1, False),
        (0, False),
    ],
)
def test_in_text_is_half_open(value: int, inside: bool) -> None:
    assert _in_text(value, TEXT) is inside


def test_a_long_run_is_reported_with_exact_bounds() -> None:
    prefix, run = 37, MIN_STUB_RUN + 11
    values = _distinct(prefix) + [STUB] * run + _distinct(50, start=0x10000)
    assert _stub_runs(_words(values), TEXT) == [(STUB, prefix, prefix + run - 1)]


def test_a_run_exactly_min_long_is_kept_and_one_shorter_is_not() -> None:
    kept = [0] * 5 + [STUB] * MIN_STUB_RUN + [0] * 80
    assert _stub_runs(_words(kept), TEXT) == [(STUB, 5, 5 + MIN_STUB_RUN - 1)]
    short = [0] * 5 + [STUB] * (MIN_STUB_RUN - 1) + [0] * 80
    assert _stub_runs(_words(short), TEXT) == []


def test_zero_and_out_of_text_runs_cost_nothing() -> None:
    values = [0] * 300 + [OUTSIDE] * 300 + _distinct(40)
    assert _stub_runs(_words(values), TEXT) == []


def test_two_separate_runs_are_both_reported() -> None:
    values = [STUB] * 100 + _distinct(20) + [OTHER] * 90 + [0] * 40
    assert _stub_runs(_words(values), TEXT) == [(STUB, 0, 99), (OTHER, 120, 209)]


def test_empty_window() -> None:
    assert _stub_runs(_words([]), TEXT) == []
