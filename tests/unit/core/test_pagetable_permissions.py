"""Reading execute permission off a walk, folded over every level.

NX (x86_64) and PXN/PXNTable (AArch64) are hierarchical: a bit set on any
table descriptor above a leaf forbids execution of the leaf, whatever the
leaf says. These tests plant the bit at each level in turn, on both
architectures and at every modelled level count, including leaves at
intermediate levels -- x86_64 2 MiB / 1 GiB pages and AArch64 blocks -- whose
reported size a text-extent scan steps by.
"""

from __future__ import annotations

import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.pagetable import PageTableWalker, PagingFormat
from tests.unit.core.synthetic_pagetables import SyntheticTables
from tests.unit.core.test_pagetable import _TableDump as TableDump

_NX = 1 << 63
_PXN = 1 << 53
_UXN = 1 << 54
_PXN_TABLE = 1 << 59
_X86_TEXT = 0xFFFF_FFFF_8100_0000
_ARM_TEXT_48 = 0xFFFF_8000_0801_0000
_ARM_TEXT_39 = 0xFFFF_FFC0_0801_0000
_PHYS = 0x4000_0000


def _fmt(arch: X86_64Arch | AArch64Arch, va_bits: int) -> PagingFormat:
    fmt = arch.paging_format(va_bits=va_bits)
    assert fmt is not None
    return fmt


#: (format, a kernel-text VA it resolves, leaf no-execute bit, table bit).
_CASES = [
    pytest.param(_fmt(X86_64Arch(), 48), _X86_TEXT, _NX, _NX, id="x86_64-4level"),
    pytest.param(_fmt(X86_64Arch(), 57), _X86_TEXT, _NX, _NX, id="x86_64-5level"),
    pytest.param(_fmt(AArch64Arch(), 48), _ARM_TEXT_48, _PXN, _PXN_TABLE, id="aarch64-4level"),
    pytest.param(_fmt(AArch64Arch(), 39), _ARM_TEXT_39, _PXN, _PXN_TABLE, id="aarch64-3level"),
]


class TestDeclaredMasks:
    def test_x86_64_uses_nx_at_both_kinds_of_entry(self) -> None:
        for va_bits in (48, 57):
            fmt = _fmt(X86_64Arch(), va_bits)
            assert (fmt.nx_leaf_mask, fmt.nx_table_mask) == (_NX, _NX)

    def test_aarch64_uses_pxn_for_leaves_and_pxntable_for_tables(self) -> None:
        for va_bits in (48, 39):
            fmt = _fmt(AArch64Arch(), va_bits)
            assert (fmt.nx_leaf_mask, fmt.nx_table_mask) == (_PXN, _PXN_TABLE)

    def test_x86_32_without_pae_states_no_execute_bit(self) -> None:
        fmt = X86_32Arch().paging_format()
        assert fmt is not None
        assert fmt.nx_leaf_mask is None and fmt.nx_table_mask is None
        assert not fmt.states_execute_permission

    def test_a_format_stating_only_one_bit_does_not_state_permission(self) -> None:
        fmt = PagingFormat(
            levels=4,
            page_shift=12,
            index_bits=9,
            descriptor_size=8,
            pa_mask=0x000F_FFFF_FFFF_F000,
            leaf_flag_mask=0x80,
            leaf_when_set=True,
            nx_leaf_mask=_NX,
        )
        assert not fmt.states_execute_permission


@pytest.mark.parametrize(("fmt", "va", "leaf_nx", "table_nx"), _CASES)
class TestHierarchicalNx:
    def test_a_clean_page_is_executable_and_four_kib(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        tables = SyntheticTables(fmt)
        tables.map(va, _PHYS)
        mapping = tables.walker().walk_with_permissions(va + 0x123)
        assert mapping is not None
        assert (mapping.phys, mapping.executable, mapping.leaf_size) == (
            _PHYS + 0x123,
            True,
            0x1000,
        )

    def test_the_leaf_bit_forbids_execution(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        tables = SyntheticTables(fmt)
        tables.map(va, _PHYS, bits=leaf_nx)
        mapping = tables.walker().walk_with_permissions(va)
        assert mapping is not None and not mapping.executable

    def test_the_table_bit_at_any_level_forbids_execution(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        for level in range(fmt.levels - 1):
            tables = SyntheticTables(fmt)
            tables.map(va, _PHYS)
            tables.set_table_bits(va, level, table_nx)
            mapping = tables.walker().walk_with_permissions(va)
            assert mapping is not None, level
            assert not mapping.executable, level
            assert mapping.phys == _PHYS, level

    def test_a_large_leaf_reports_its_own_size(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        for level in (fmt.levels - 2, fmt.levels - 3):
            tables = SyntheticTables(fmt)
            size = tables.leaf_size(level)
            base = va & ~(size - 1)
            tables.map(base, _PHYS * 4, level=level)
            mapping = tables.walker().walk_with_permissions(va)
            assert mapping is not None, level
            assert mapping.leaf_size == size, level
            assert mapping.executable, level
            assert mapping.phys == _PHYS * 4 + (va - base), level

    def test_a_large_leaf_honours_the_leaf_bit(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        tables = SyntheticTables(fmt)
        level = fmt.levels - 2
        tables.map(va & ~(tables.leaf_size(level) - 1), _PHYS * 4, level=level, bits=leaf_nx)
        mapping = tables.walker().walk_with_permissions(va)
        assert mapping is not None and not mapping.executable

    def test_walk_and_the_permission_walk_agree_on_the_address(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        tables = SyntheticTables(fmt)
        tables.map(va, _PHYS, bits=leaf_nx)
        walker = tables.walker()
        mapping = walker.walk_with_permissions(va + 8)
        assert mapping is not None
        assert walker.walk(va + 8) == mapping.phys == _PHYS + 8

    def test_an_unmapped_address_declines_both_walks(
        self,
        fmt: PagingFormat,
        va: int,
        leaf_nx: int,
        table_nx: int,
    ) -> None:
        tables = SyntheticTables(fmt)
        tables.map(va, _PHYS)
        walker = tables.walker()
        assert walker.walk(va + 0x1000) is None
        assert walker.walk_with_permissions(va + 0x1000) is None


class TestAarch64BitsAreReadAtTheirOwnLevel:
    """PXN means nothing in a table descriptor, PXNTable nothing in a leaf."""

    def test_pxn_in_a_table_descriptor_is_not_pxntable(self) -> None:
        tables = SyntheticTables(_fmt(AArch64Arch(), 48))
        tables.map(_ARM_TEXT_48, _PHYS)
        tables.set_table_bits(_ARM_TEXT_48, 1, _PXN)
        mapping = tables.walker().walk_with_permissions(_ARM_TEXT_48)
        assert mapping is not None and mapping.executable

    def test_unprivileged_execute_never_does_not_forbid_the_kernel(self) -> None:
        tables = SyntheticTables(_fmt(AArch64Arch(), 48))
        tables.map(_ARM_TEXT_48, _PHYS, bits=_UXN)
        mapping = tables.walker().walk_with_permissions(_ARM_TEXT_48)
        assert mapping is not None and mapping.executable

    def test_a_reserved_final_descriptor_declines_both_walks(self) -> None:
        fmt = _fmt(AArch64Arch(), 48)
        tables = SyntheticTables(fmt)
        tables.map(_ARM_TEXT_48, _PHYS)
        table = tables._table_for(_ARM_TEXT_48, fmt.levels - 1)
        index = (_ARM_TEXT_48 >> 12) & 0x1FF
        tables.dump.write_entry(table, index, _PHYS | 0b01)
        walker = tables.walker()
        assert walker.walk(_ARM_TEXT_48) is None
        assert walker.walk_with_permissions(_ARM_TEXT_48) is None


class TestRefusesWithoutStatedBits:
    def test_a_format_without_nx_bits_refuses_rather_than_report_unmapped(self) -> None:
        fmt = X86_32Arch().paging_format()
        assert fmt is not None
        dump = TableDump()
        kernel_va = 0xC000_0000
        # A 2-level, 4-byte-descriptor chain: PDE 0x300 -> page table at
        # 0x2000, whose entry 0 maps frame 0x5000.
        struct.pack_into("<I", dump._buf, 0x1000 + 0x300 * 4, 0x2000 | 1)
        struct.pack_into("<I", dump._buf, 0x2000, 0x5000 | 1)
        walker = PageTableWalker(dump=dump, fmt=fmt, pgd_phys=0x1000, endian="<")  # type: ignore[arg-type]
        assert walker.walk(kernel_va) == 0x5000
        with pytest.raises(ValueError, match="no-execute"):
            walker.walk_with_permissions(kernel_va)


@settings(max_examples=60, deadline=None)
@given(
    page=st.integers(min_value=0, max_value=63),
    offset=st.integers(min_value=0, max_value=0xFFF),
    forbid=st.booleans(),
)
def test_permission_walk_address_always_equals_walk(page: int, offset: int, forbid: bool) -> None:
    """Exact-behaviour guard: `walk` and the permission walk reach the same address."""
    tables = SyntheticTables(_fmt(X86_64Arch(), 48))
    tables.map_range(_X86_TEXT, _PHYS, 64 * 0x1000, bits=_NX if forbid else 0)
    walker = tables.walker()
    va = _X86_TEXT + page * 0x1000 + offset
    mapping = walker.walk_with_permissions(va)
    assert mapping is not None
    assert walker.walk(va) == mapping.phys == _PHYS + page * 0x1000 + offset
    assert mapping.executable is not forbid
