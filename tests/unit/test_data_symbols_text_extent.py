"""When synthesis measures the page-table text extent, and in which frame.

`_measure_text_extent` returns a memoised thunk; the walk runs on its first
call, and only where nothing better bounds ``.text``: no ``_etext`` in the
table, and a verified walker to read permissions through. Its start is
VMCOREINFO's link-frame ``_stext``, re-shifted to runtime.
"""

from __future__ import annotations

import logging
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.recovery.text_extent import TextExtent
from pakunoda.symbol_synthesis.translation import _measure_text_extent as _lazy_text_extent
from tests.unit.core.synthetic_pagetables import SyntheticTables

if TYPE_CHECKING:
    from pakunoda.core.pagetable import PageTableWalker

_LINK_STEXT = 0xFFFF_FFFF_8100_0000
_SHIFT = 0xC20_0000
_RUNTIME_STEXT = _LINK_STEXT + _SHIFT
_NX = 1 << 63


def _note(symbols: dict[str, int]) -> VMCoreinfoFacts:
    return VMCoreinfoFacts(
        osrelease="6.1.128",
        kernel_offset=_SHIFT,
        symbols=MappingProxyType(symbols),
        numbers=MappingProxyType({}),
        page_size=4096,
        cross_validated=False,
        compared_symbols=0,
    )


def _walker() -> PageTableWalker:
    fmt = X86_64Arch().paging_format()
    assert fmt is not None
    tables = SyntheticTables(fmt)
    tables.map_range(_RUNTIME_STEXT, 0x4000_0000, 0x3000)
    tables.map(_RUNTIME_STEXT + 0x3000, 0x4000_3000, bits=_NX)
    return tables.walker()


def _reshift(link_va: int) -> int:
    return link_va + _SHIFT


def _measure_text_extent(*args: Any) -> TextExtent | None:
    """Build the thunk and force it, as a consumer would."""
    return _lazy_text_extent(*args)()


def test_measures_from_the_reshifted_vmcoreinfo_stext() -> None:
    extent = _measure_text_extent(
        _walker(),
        _note({"_stext": _LINK_STEXT}),
        {},
        X86_64Arch(),
        _reshift,
    )
    assert extent == TextExtent(_RUNTIME_STEXT, _RUNTIME_STEXT + 0x3000)


def test_no_symbol_table_still_measures() -> None:
    extent = _measure_text_extent(
        _walker(),
        _note({"_stext": _LINK_STEXT}),
        None,
        X86_64Arch(),
        _reshift,
    )
    assert extent is not None


def test_a_table_with_etext_skips_the_walk() -> None:
    symbols = {"_etext": _LINK_STEXT + 0x3000}
    assert (
        _measure_text_extent(
            _walker(),
            _note({"_stext": _LINK_STEXT}),
            symbols,
            X86_64Arch(),
            _reshift,
        )
        is None
    )


def test_no_verified_walker_skips() -> None:
    assert (
        _measure_text_extent(
            None,
            _note({"_stext": _LINK_STEXT}),
            {},
            X86_64Arch(),
            _reshift,
        )
        is None
    )


def test_no_note_or_no_stext_skips() -> None:
    walker = _walker()
    assert _measure_text_extent(walker, None, {}, X86_64Arch(), _reshift) is None
    assert _measure_text_extent(walker, _note({}), {}, X86_64Arch(), _reshift) is None


def test_a_refused_extent_is_none() -> None:
    """The link-frame value walks nowhere, which is the refusal path."""
    assert (
        _measure_text_extent(
            _walker(),
            _note({"_stext": _LINK_STEXT}),
            {},
            X86_64Arch(),
            lambda va: va,
        )
        is None
    )


class _CountingWalker:
    """Delegates to a real walker and counts permission walks."""

    def __init__(self, walker: PageTableWalker) -> None:
        self._walker = walker
        self.fmt = walker.fmt
        self.walks = 0

    def walk_with_permissions(self, va: int) -> object:
        self.walks += 1
        return self._walker.walk_with_permissions(va)


def test_building_the_thunk_walks_nothing_and_calling_it_walks_once() -> None:
    walker = _CountingWalker(_walker())
    thunk = _lazy_text_extent(
        walker,
        _note({"_stext": _LINK_STEXT}),
        {},
        X86_64Arch(),
        _reshift,  # type: ignore[arg-type]
    )
    assert walker.walks == 0
    first = thunk()
    walks = walker.walks
    assert walks > 0
    assert thunk() is first
    assert walker.walks == walks


class TestKsymtabGate:
    """The carved ``__ksymtab`` facts reach `kernel_text_extent` as its sanity gate."""

    _END = _RUNTIME_STEXT + 0x3000

    def _measure(self, **ksymtab: Any) -> TextExtent | None:
        return _lazy_text_extent(
            _walker(),
            _note({"_stext": _LINK_STEXT}),
            {},
            X86_64Arch(),
            _reshift,
            **ksymtab,
        )()

    def test_an_export_inside_and_a_table_after_text_accept(self) -> None:
        extent = self._measure(
            ksymtab_values=(_RUNTIME_STEXT + 0x10,), ksymtab_table_va=self._END + 0x1000
        )
        assert extent == TextExtent(_RUNTIME_STEXT, self._END)

    def test_no_export_inside_refuses(self) -> None:
        assert self._measure(ksymtab_values=(self._END + 0x10,)) is None

    def test_a_table_inside_text_refuses(self) -> None:
        assert self._measure(ksymtab_table_va=_RUNTIME_STEXT + 0x100) is None

    def test_the_log_says_whether_the_gate_was_applied(self, caplog: Any) -> None:
        with caplog.at_level(logging.DEBUG, logger="pakunoda.data_symbols"):
            self._measure()
            self._measure(ksymtab_values=(_RUNTIME_STEXT + 0x10,))
        lines = [r.getMessage() for r in caplog.records if "kernel text extent [" in r.getMessage()]
        assert [line.rsplit(", ", 1)[1] for line in lines] == [
            "__ksymtab gate not applied",
            "__ksymtab gate applied",
        ]
