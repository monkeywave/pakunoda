"""The kernel ``.text`` extent read off page-table execute permission.

Each test builds synthetic tables shaped like a hardened kernel image: text
executable from ``_stext`` -- partly by large pages or blocks, as the kernel
maps it -- and then, at the end of text, either an execute-never page
(``.rodata``) or an unmapped one (x86_64's text/rodata gap). The extent must
end exactly there, in the runtime frame, or refuse.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.pagetable import PermissionedMapping
from pakunoda.recovery.text_extent import (
    PTE_PROVENANCE,
    TEXT_EXTENT_KSYMTAB_INSIDE_WARNING,
    TEXT_EXTENT_NO_EXPORT_INSIDE_WARNING,
    TEXT_EXTENT_NO_NX_WARNING,
    TEXT_EXTENT_NO_SPAN_WARNING,
    TEXT_EXTENT_STEXT_NOT_EXECUTABLE_WARNING,
    TEXT_EXTENT_TOO_LONG_WARNING,
    TEXT_EXTENT_UNALIGNED_WARNING,
    TextExtent,
    kernel_text_extent,
    window_after_text,
)
from tests.unit.core.synthetic_pagetables import SyntheticTables

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.pagetable import PageTableWalker, PagingFormat

_MIB = 1 << 20
_PAGE = 0x1000
_NX = 1 << 63
_PXN = 1 << 53
_PHYS = 0x4000_0000


class _NoSpanX8664(X86_64Arch):
    @property
    def max_kernel_text_span(self) -> int | None:
        return None


class _SixtyFourKibPageX8664(X86_64Arch):
    @property
    def page_size(self) -> int:
        return 0x1_0000


class _SubPageLeafWalker:
    """Every VA maps by a 2 KiB leaf, executable below *executable_below*."""

    def __init__(self, fmt: PagingFormat, *, executable_below: int) -> None:
        self.fmt = fmt
        self._limit = executable_below

    def walk_with_permissions(self, va: int) -> PermissionedMapping:
        return PermissionedMapping(va, va < self._limit, 0x800)


def _fmt(arch: ArchDefinition, va_bits: int | None = None) -> PagingFormat:
    fmt = arch.paging_format(va_bits=va_bits)
    assert fmt is not None
    return fmt


def _image(
    fmt: PagingFormat,
    text_start: int,
    *,
    large_bytes: int,
    page_bytes: int,
    end_bits: int | None,
) -> tuple[PageTableWalker, int]:
    """Text as large leaves then 4 KiB pages; then *end_bits* page, or a hole.

    Returns the walker and the true end of text.
    """
    tables = SyntheticTables(fmt)
    large_level = fmt.levels - 2
    if large_bytes:
        tables.map_range(text_start, _PHYS, large_bytes, level=large_level)
    tail = text_start + large_bytes
    tables.map_range(tail, _PHYS + large_bytes, page_bytes)
    end = tail + page_bytes
    if end_bits is not None:
        tables.map_range(end, _PHYS + large_bytes + page_bytes, 4 * _PAGE, bits=end_bits)
    return tables.walker(), end


#: (arch, va_bits, a 2 MiB-aligned text base, no-execute leaf bit).
_ARCHES = [
    pytest.param(X86_64Arch(), 48, 0xFFFF_FFFF_8100_0000, _NX, id="x86_64-4level"),
    pytest.param(X86_64Arch(), 57, 0xFFFF_FFFF_8E20_0000, _NX, id="x86_64-5level"),
    pytest.param(AArch64Arch(), 48, 0xFFFF_8000_0800_0000, _PXN, id="aarch64-4level"),
    pytest.param(AArch64Arch(), 39, 0xFFFF_FFC0_0800_0000, _PXN, id="aarch64-3level"),
]


@pytest.mark.parametrize(("arch", "va_bits", "base", "nx"), _ARCHES)
class TestExtent:
    def test_ends_at_the_first_execute_never_page(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        walker, end = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=4 * _MIB,
            page_bytes=0x3000,
            end_bits=nx,
        )
        stext = base + 0x1_0000  # inside the first large leaf, not on its boundary
        extent, refusal = kernel_text_extent(walker, stext, arch)
        assert refusal is None
        assert extent == TextExtent(stext, end, PTE_PROVENANCE)
        assert extent.size == end - stext

    def test_ends_at_the_first_unmapped_page(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        walker, end = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=2 * _MIB,
            page_bytes=0x5000,
            end_bits=None,
        )
        extent, refusal = kernel_text_extent(walker, base, arch)
        assert (extent, refusal) == (TextExtent(base, end), None)

    def test_text_mapped_only_by_pages(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        walker, end = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=0,
            page_bytes=0x8000,
            end_bits=nx,
        )
        extent, _ = kernel_text_extent(walker, base + 0x234, arch)
        assert extent is not None and extent.end == end

    def test_an_execute_never_stext_refuses(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        walker, end = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=0,
            page_bytes=0x2000,
            end_bits=nx,
        )
        extent, refusal = kernel_text_extent(walker, end, arch)
        assert extent is None
        assert refusal == TEXT_EXTENT_STEXT_NOT_EXECUTABLE_WARNING.format(end)

    def test_an_unmapped_stext_refuses(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        walker, _ = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=0,
            page_bytes=0x2000,
            end_bits=None,
        )
        extent, refusal = kernel_text_extent(walker, base - _PAGE, arch)
        assert extent is None
        assert refusal == TEXT_EXTENT_STEXT_NOT_EXECUTABLE_WARNING.format(base - _PAGE)

    def test_text_longer_than_the_ceiling_refuses(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        span = arch.max_kernel_text_span
        assert span is not None
        walker, _ = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=span + 2 * _MIB,
            page_bytes=0,
            end_bits=nx,
        )
        extent, refusal = kernel_text_extent(walker, base, arch)
        assert extent is None
        assert refusal == TEXT_EXTENT_TOO_LONG_WARNING.format(span, base)

    def test_text_just_under_the_ceiling_is_accepted(
        self,
        arch: ArchDefinition,
        va_bits: int,
        base: int,
        nx: int,
    ) -> None:
        span = arch.max_kernel_text_span
        assert span is not None
        walker, end = _image(
            _fmt(arch, va_bits),
            base,
            large_bytes=span - 2 * _MIB,
            page_bytes=0x1000,
            end_bits=nx,
        )
        extent, _ = kernel_text_extent(walker, base, arch)
        assert extent is not None and extent.end == end


class TestRefusalsThatDoNotNeedAWalk:
    def _walker(self) -> tuple[PageTableWalker, int]:
        return _image(
            _fmt(X86_64Arch()),
            0xFFFF_FFFF_8100_0000,
            large_bytes=0,
            page_bytes=0x2000,
            end_bits=_NX,
        )

    def test_an_architecture_without_a_ceiling_declines(self) -> None:
        walker, _ = self._walker()
        assert kernel_text_extent(walker, 0xFFFF_FFFF_8100_0000, _NoSpanX8664()) == (
            None,
            TEXT_EXTENT_NO_SPAN_WARNING,
        )

    def test_the_base_definition_declares_no_ceiling(self) -> None:
        assert X86_32Arch().max_kernel_text_span is None

    def test_both_modelled_architectures_declare_64_mib(self) -> None:
        assert X86_64Arch().max_kernel_text_span == 64 * _MIB
        assert AArch64Arch().max_kernel_text_span == 64 * _MIB

    def test_a_format_without_no_execute_bits_declines(self) -> None:
        fmt = X86_32Arch().paging_format()
        assert fmt is not None
        walker = SyntheticTables(fmt).walker()
        assert kernel_text_extent(walker, 0xC100_0000, X86_64Arch()) == (
            None,
            TEXT_EXTENT_NO_NX_WARNING,
        )

    def test_alignment_is_judged_by_the_walked_format_not_the_arch_page(self) -> None:
        """An arch page size the tables do not use cannot refuse a page-aligned end."""
        walker, end = self._walker()
        assert end % 0x1_0000
        extent, refusal = kernel_text_extent(
            walker,
            0xFFFF_FFFF_8100_0000,
            _SixtyFourKibPageX8664(),
        )
        assert (extent, refusal) == (TextExtent(0xFFFF_FFFF_8100_0000, end), None)

    def test_a_sub_page_leaf_end_refuses(self) -> None:
        """Defensive: only a walker reporting sub-page leaves can reach it."""
        stext = 0xFFFF_FFFF_8100_0000
        walker = _SubPageLeafWalker(_fmt(X86_64Arch()), executable_below=stext + 0x1800)
        extent, refusal = kernel_text_extent(walker, stext, X86_64Arch())  # type: ignore[arg-type]
        assert extent is None
        assert refusal == TEXT_EXTENT_UNALIGNED_WARNING.format(stext + 0x1800)

    def test_the_walk_stops_at_the_top_of_the_address_space(self) -> None:
        """Text executable to the last page refuses instead of wrapping past 2**64."""
        fmt = _fmt(X86_64Arch())
        tables = SyntheticTables(fmt)
        top_leaf = (1 << 64) - 2 * _MIB
        tables.map(top_leaf, _PHYS, level=fmt.levels - 2)
        stext = top_leaf + 0x1000
        extent, refusal = kernel_text_extent(tables.walker(), stext, X86_64Arch())
        assert extent is None
        assert refusal == TEXT_EXTENT_TOO_LONG_WARNING.format(64 * _MIB, stext)


class TestKsymtabSanity:
    _BASE = 0xFFFF_FFFF_8100_0000

    def _measure(
        self,
        *,
        values: tuple[int, ...] | None = None,
        table_va: int | None = None,
    ) -> tuple[TextExtent | None, str | None]:
        walker, _ = _image(
            _fmt(X86_64Arch()),
            self._BASE,
            large_bytes=0,
            page_bytes=0x4000,
            end_bits=_NX,
        )
        return kernel_text_extent(
            walker,
            self._BASE,
            X86_64Arch(),
            ksymtab_values=values,
            ksymtab_table_va=table_va,
        )

    def test_an_export_inside_text_accepts(self) -> None:
        extent, refusal = self._measure(values=(self._BASE + 0x100, self._BASE + 0x9_0000))
        assert refusal is None and extent is not None

    def test_no_export_inside_text_refuses(self) -> None:
        extent, refusal = self._measure(values=(self._BASE + 0x9_0000, self._BASE - 8))
        assert extent is None
        assert refusal == TEXT_EXTENT_NO_EXPORT_INSIDE_WARNING.format(
            2,
            self._BASE,
            self._BASE + 0x4000,
        )

    def test_an_empty_export_list_is_no_evidence(self) -> None:
        extent, refusal = self._measure(values=())
        assert refusal is None and extent is not None

    def test_a_table_after_text_accepts(self) -> None:
        extent, refusal = self._measure(table_va=self._BASE + 0x4000)
        assert refusal is None and extent is not None

    def test_a_table_inside_text_refuses(self) -> None:
        extent, refusal = self._measure(table_va=self._BASE + 0x3FF8)
        assert extent is None
        assert refusal == TEXT_EXTENT_KSYMTAB_INSIDE_WARNING.format(
            self._BASE + 0x3FF8,
            self._BASE + 0x4000,
        )


class TestWindowAfterText:
    _EXTENT = TextExtent(0xFFFF_8000_0800_0000, 0xFFFF_8000_0A00_0000)
    _DELTA = 0xFFFF_8000_0000_0000 - 0x4000_0000

    def _linear(self, va: int) -> int | None:
        return va - self._DELTA

    def test_a_linear_window_starts_at_the_end_of_text(self) -> None:
        assert window_after_text(self._EXTENT, 32 * _MIB, self._linear) == (
            self._EXTENT.end,
            self._EXTENT.end + 32 * _MIB,
        )

    def test_the_window_is_not_reshifted(self) -> None:
        """Runtime in, runtime out: the bounds are the extent's own numbers."""
        lo, _ = window_after_text(self._EXTENT, _PAGE, self._linear) or (0, 0)
        assert lo == self._EXTENT.end

    def test_a_stitched_window_is_refused(self) -> None:
        def stitched(va: int) -> int | None:
            return self._linear(va) if va < self._EXTENT.end + _MIB else va - self._DELTA + _PAGE

        assert window_after_text(self._EXTENT, 2 * _MIB, stitched) is None

    @pytest.mark.parametrize("hole", ["low", "high"])
    def test_an_untranslatable_end_is_refused(self, hole: str) -> None:
        end = self._EXTENT.end

        def holed(va: int) -> int | None:
            missing = end if hole == "low" else end + _MIB - 1
            return None if va == missing else self._linear(va)

        assert window_after_text(self._EXTENT, _MIB, holed) is None
