"""Helpers factored out of `data_symbols` by the R249 /simplify pass.

Each one replaces an inline expression whose output had to stay identical, so
the tests below pin that equivalence rather than new behaviour: the layered
lookups answer exactly as the merged dict ``{**base, **overrides}`` did, the
root vote stops at the second working ``pgd`` without changing its verdict, and
the page-memoised image test answers exactly as `in_image_by_walk` does.
"""

from __future__ import annotations

import importlib
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.recovery.module_list import _MAX_MODULE_STATE, MAX_MODULE_STATE
from pakunoda.symbol_synthesis.code_reads import _has_at_least
from pakunoda.symbol_synthesis.init_mm import _sole_working_root
from pakunoda.symbol_synthesis.readers import _page_memo_in_image_by_walk
from pakunoda.symbol_synthesis.table_end import _end_marker, _layered_get, _layered_items

if TYPE_CHECKING:
    from pakunoda.core.translate import VirtualTranslator

_x86_64 = importlib.import_module("tests.unit.core.test_translate")._x86_64

PAGE = 0x1000


class TestHasAtLeast:
    @pytest.mark.parametrize(
        ("size", "count", "expected"),
        [
            (0, 1, False),
            (1, 1, True),
            (2, 3, False),
            (3, 3, True),
            (9, 3, True),
        ],
    )
    def test_counts_against_the_threshold(self, size: int, count: int, expected: bool) -> None:
        assert _has_at_least(iter(range(size)), count) is expected

    def test_a_none_element_still_counts(self) -> None:
        assert _has_at_least([None, None], 2) is True

    def test_consumes_no_more_than_count(self) -> None:
        items = iter(range(10))
        assert _has_at_least(items, 3)
        assert next(items) == 3


BASE = {"a": 1, "b": 2, "c": 3}
OVERRIDES = {"b": 20, "d": 40}


class TestLayered:
    def test_items_equal_the_merged_dict(self) -> None:
        assert dict(_layered_items(BASE, OVERRIDES)) == {**BASE, **OVERRIDES}

    def test_items_name_each_key_once(self) -> None:
        names = [name for name, _ in _layered_items(BASE, OVERRIDES)]
        assert sorted(names) == sorted({**BASE, **OVERRIDES})

    @pytest.mark.parametrize("name", ["a", "b", "d", "missing"])
    def test_get_equals_the_merged_dict(self, name: str) -> None:
        assert _layered_get(name, BASE, OVERRIDES) == {**BASE, **OVERRIDES}.get(name)


_TABLE = 0x1000_0000
_NR = 10


class TestEndMarkerOverrides:
    def test_an_override_moves_a_name_into_the_window(self) -> None:
        emitted = {"a": _TABLE - 8}
        assert _end_marker(_TABLE, _NR, 8, emitted) is None
        assert _end_marker(_TABLE, _NR, 8, emitted, {"a": _TABLE + _NR * 8}) == "a"

    def test_an_override_moves_a_name_out_of_the_window(self) -> None:
        emitted = {"a": _TABLE + _NR * 8, "b": _TABLE + (_NR + 1) * 8}
        assert _end_marker(_TABLE, _NR, 8, emitted, {"a": _TABLE - 8}) == "b"

    def test_matches_the_merged_dict(self) -> None:
        emitted = {"a": _TABLE + (_NR + 1) * 8, "b": _TABLE + _NR * 8}
        overrides = {"b": _TABLE - 8, "c": _TABLE + (_NR + 2) * 8}
        merged = _end_marker(_TABLE, _NR, 8, {**emitted, **overrides})
        assert _end_marker(_TABLE, _NR, 8, emitted, overrides) == merged == "a"


class TestSoleWorkingRoot:
    def test_one_root_is_returned_with_its_walk(self) -> None:
        assert _sole_working_root([1, 2, 3], lambda p: "w" if p == 2 else None) == (2, "w")

    def test_none_working_is_none(self) -> None:
        assert _sole_working_root([1, 2], lambda _p: None) is None

    def test_stops_at_the_second_working_root(self) -> None:
        asked: list[int] = []

        def walking(pgd: int) -> str | None:
            asked.append(pgd)
            return "w" if pgd in (1, 2) else None

        assert _sole_working_root([1, 2, 3, 4], walking) is None
        assert asked == [1, 2]


class _PageWalker:
    """A walker that maps whole pages, as every real one does."""

    def __init__(self, pages: dict[int, int]) -> None:
        self._pages = pages
        self.calls: list[int] = []

    def walk(self, va: int) -> int | None:
        self.calls.append(va)
        base = self._pages.get(va & ~(PAGE - 1))
        return None if base is None else base + (va & (PAGE - 1))


IMAGE_PAGE = 0xFFFF_FFFF_8100_0000
MODULE_PAGE = 0xFFFF_FFFF_A000_1000
UNMAPPED_PAGE = 0xFFFF_FFFF_A000_5000
LINEAR_VA = 0xFFFF_8880_0000_1000


def _walking(walker: _PageWalker) -> VirtualTranslator:
    translator: VirtualTranslator = replace(_x86_64(), walker=walker)
    return translator


def _pages() -> dict[int, int]:
    delta = _x86_64().image_delta
    return {IMAGE_PAGE: IMAGE_PAGE - delta, MODULE_PAGE: 0x7_3450_0000}


class TestPageMemoInImageByWalk:
    @pytest.mark.parametrize(
        "va",
        [
            IMAGE_PAGE,
            IMAGE_PAGE + 0x18,
            MODULE_PAGE,
            MODULE_PAGE + 0xFF8,
            UNMAPPED_PAGE + 8,
            LINEAR_VA,
            0x1000,
        ],
    )
    def test_answers_as_in_image_by_walk(self, va: int) -> None:
        translator = _walking(_PageWalker(_pages()))
        memo = _page_memo_in_image_by_walk(translator, PAGE)
        assert memo(va) is translator.in_image_by_walk(va)

    def test_walks_each_page_once(self) -> None:
        walker = _PageWalker(_pages())
        memo = _page_memo_in_image_by_walk(_walking(walker), PAGE)
        answers = [memo(MODULE_PAGE + off) for off in range(0, PAGE, 8)]
        assert not any(answers)
        assert walker.calls == [MODULE_PAGE]

    def test_without_a_walker_it_is_in_image_by_walk(self) -> None:
        translator = _x86_64()
        memo = _page_memo_in_image_by_walk(translator, PAGE)
        assert memo == translator.in_image_by_walk

    def test_without_an_image_delta_it_is_in_image_by_walk(self) -> None:
        translator: Any = replace(_walking(_PageWalker(_pages())), image_delta=None)
        memo = _page_memo_in_image_by_walk(translator, PAGE)
        assert memo(MODULE_PAGE) is translator.in_image_by_walk(MODULE_PAGE)


def test_the_public_module_state_bound_is_the_carves() -> None:
    assert MAX_MODULE_STATE == _MAX_MODULE_STATE == 3
