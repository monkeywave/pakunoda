"""`fingerprints._search_window` stops at ``_end`` (roadmap R249).

Everything the post-text routes look for is static image data, so the window
``[_etext, _etext + TABLE_SEARCH_SPAN)`` is cut at ``_end`` when that symbol
is known: past it lie module pages (Pixel 7 Android) or ftrace records (a
5.10 x86_64 kernel) that either break the linearity check or carry decoys.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.fingerprints import (
    TABLE_SEARCH_SPAN,
    _image_data_span,
    _search_window,
    search_window_bounds,
)

ETEXT = 0xFFFF_FFFF_8200_0000
DELTA = 0xFFFF_FFFF_8000_0000  # phys = va - DELTA inside the image
ARCH = X86_64Arch()

if TYPE_CHECKING:
    from collections.abc import Callable


def linear(va: int) -> int | None:
    """An image mapping that is linear everywhere."""
    return va - DELTA


def linear_until(limit: int) -> Callable[[int], int | None]:
    """Linear up to *limit* (exclusive), unmapped past it."""
    return lambda va: va - DELTA if va < limit else None


class TestImageDataSpan:
    def test_without_end_the_fixed_span_stands(self) -> None:
        assert _image_data_span({"_etext": ETEXT}, ETEXT) == TABLE_SEARCH_SPAN

    def test_end_inside_the_span_cuts_it(self) -> None:
        assert _image_data_span({"_end": ETEXT + 0x80_0000}, ETEXT) == 0x80_0000

    def test_end_past_the_span_does_not_widen_it(self) -> None:
        far = ETEXT + 2 * TABLE_SEARCH_SPAN
        assert _image_data_span({"_end": far}, ETEXT) == TABLE_SEARCH_SPAN

    def test_end_not_after_etext_is_ignored(self) -> None:
        assert _image_data_span({"_end": ETEXT}, ETEXT) == TABLE_SEARCH_SPAN


class TestSearchWindow:
    def test_window_stops_at_end(self) -> None:
        symbols = {"_etext": ETEXT, "_end": ETEXT + 0x40_0000}
        assert search_window_bounds(symbols, ARCH, 0, linear) == (ETEXT, ETEXT + 0x40_0000)

    def test_unmapped_past_end_no_longer_sinks_the_window(self) -> None:
        """The Pixel 7 android16 case: the fixed span ran into unmapped pages."""
        end = ETEXT + 0x40_0000
        window = _search_window({"_etext": ETEXT, "_end": end}, ARCH, 0, linear_until(end))
        assert window is not None and window.span == 0x40_0000

    def test_without_end_an_unmapped_tail_still_refuses(self) -> None:
        unmapped = linear_until(ETEXT + 0x40_0000)
        assert _search_window({"_etext": ETEXT}, ARCH, 0, unmapped) is None

    def test_without_end_the_full_span_is_used(self) -> None:
        window = _search_window({"_etext": ETEXT}, ARCH, 0, linear)
        assert window is not None and window.span == TABLE_SEARCH_SPAN
