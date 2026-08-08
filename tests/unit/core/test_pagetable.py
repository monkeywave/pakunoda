"""Walking a page table, and declining to when the layout is not known.

The walk is what makes vmalloc addressable, and vmalloc is where ``struct
module`` lives -- so everything Volatility's ``lsmod`` and ``check_modules``
report on a ``CONFIG_KALLSYMS_ALL=n`` kernel rests on these descriptors being
read the way the hardware reads them.

Every constant here comes either from the architecture manuals or from
``debian-12_6.1.0-28-arm64``, where the real ``swapper_pg_dir`` sits at physical
``0x1d4fba000`` and its first entry is ``0x180000023fff7003`` -- valid, a table
descriptor, pointing at ``0x23fff7000``.
"""
from __future__ import annotations

import struct

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.pagetable import PageTableWalker, PagingFormat

_PAGE = 0x1000
_ENTRIES = 512


class _TableDump:
    """A dump that is nothing but page tables, addressed physically."""

    def __init__(self, size: int = 0x40_0000) -> None:
        self._buf = bytearray(size)

    def write_entry(self, table_phys: int, index: int, entry: int) -> None:
        struct.pack_into("<Q", self._buf, table_phys + index * 8, entry)

    def read(self, phys: int, size: int) -> bytes:
        if phys < 0 or phys + size > len(self._buf):
            raise OSError(f"read [{phys:#x}, +{size}) outside the dump")
        return bytes(self._buf[phys : phys + size])


def _aarch64_fmt() -> PagingFormat:
    fmt = AArch64Arch().paging_format()
    assert fmt is not None
    return fmt


def _x86_64_fmt(va_bits: int | None = None) -> PagingFormat:
    fmt = X86_64Arch().paging_format(va_bits=va_bits)
    assert fmt is not None
    return fmt


def _build_linear_chain(
    dump: _TableDump, fmt: PagingFormat, va: int, leaf_entry: int
) -> int:
    """Lay out one full descriptor chain for *va*, returning the root table.

    Tables are placed one page apart starting at ``0x10000``, which keeps the
    arithmetic in the test readable and well inside the stub dump.
    """
    root = 0x1_0000
    table = root
    for level in range(fmt.levels):
        index = (va >> fmt.level_shift(level)) & ((1 << fmt.index_bits) - 1)
        if level == fmt.levels - 1:
            dump.write_entry(table, index, leaf_entry)
        else:
            nxt = table + _PAGE
            # A table descriptor: valid, and marked as *not* a leaf.
            table_bit = 0 if fmt.leaf_when_set else fmt.leaf_flag_mask
            dump.write_entry(table, index, nxt | table_bit | 0b1)
            table = nxt
    return root


def _walker(dump: _TableDump, fmt: PagingFormat, root: int) -> PageTableWalker:
    return PageTableWalker(dump=dump, fmt=fmt, pgd_phys=root, endian="<")


class TestPagingFormat:
    def test_aarch64_resolves_a_48_bit_address(self) -> None:
        assert _aarch64_fmt().va_bits == 48

    def test_x86_64_four_level_resolves_48_bits_and_five_level_57(self) -> None:
        assert _x86_64_fmt(48).va_bits == 48
        assert _x86_64_fmt(57).va_bits == 57

    def test_level_shift_walks_down_nine_bits_at_a_time(self) -> None:
        fmt = _aarch64_fmt()
        assert [fmt.level_shift(i) for i in range(4)] == [39, 30, 21, 12]

    def test_the_final_level_is_always_a_leaf(self) -> None:
        fmt = _aarch64_fmt()
        assert fmt.is_leaf(0b11, 3)
        assert fmt.is_leaf(0b01, 3)

    def test_aarch64_reads_a_clear_bit_one_as_a_block(self) -> None:
        """The opposite sense to x86_64, which is why it is data not code."""
        fmt = _aarch64_fmt()
        assert fmt.is_leaf(0b01, 1)
        assert not fmt.is_leaf(0b11, 1)

    def test_x86_64_reads_a_set_ps_bit_as_a_large_page(self) -> None:
        fmt = _x86_64_fmt()
        assert fmt.is_leaf(0x80 | 1, 2)
        assert not fmt.is_leaf(1, 2)


class TestArchDeclinesWhatItCannotState:
    def test_the_base_definition_declines_entirely(self) -> None:
        """An architecture that models no paging must fail the walk closed.

        Called unbound on a real subclass instance so the default is exercised
        without standing up a fourth ``ArchDefinition``: what is under test is
        the base implementation, and any instance is an adequate ``self`` for it.
        """
        assert ArchDefinition.paging_format(AArch64Arch()) is None

    @pytest.mark.parametrize("va_bits", [39, 42, 52])
    def test_aarch64_declines_any_width_but_48(self, va_bits: int) -> None:
        """A 39-bit VA is three levels, not four; approximating it is worse."""
        assert AArch64Arch().paging_format(va_bits=va_bits) is None

    @pytest.mark.parametrize("page_size", [16384, 65536])
    def test_aarch64_declines_the_larger_granules(self, page_size: int) -> None:
        assert AArch64Arch().paging_format(page_size=page_size) is None

    def test_x86_64_declines_a_width_that_is_neither_4_nor_5_level(self) -> None:
        assert X86_64Arch().paging_format(va_bits=39) is None

    def test_an_unstated_width_falls_back_to_the_architecture_default(self) -> None:
        assert _aarch64_fmt().levels == 4
        assert _x86_64_fmt(None).levels == 4


class TestWalk:
    def test_a_full_chain_resolves_to_the_page_offset(self) -> None:
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        leaf = 0x1_0382_E000 | 0b11
        root = _build_linear_chain(dump, fmt, va, leaf)

        assert _walker(dump, fmt, root).walk(va) == 0x1_0382_E0C8

    def test_an_invalid_descriptor_declines(self) -> None:
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        root = _build_linear_chain(dump, fmt, va, 0x1_0382_E000 | 0b11)
        # Clear the valid bit at the top level.
        dump.write_entry(root, (va >> fmt.level_shift(0)) & 0x1FF, 0)

        assert _walker(dump, fmt, root).walk(va) is None

    def test_an_aarch64_reserved_final_descriptor_declines(self) -> None:
        """``0b01`` at level 3 is reserved, not a page.

        Without the check the address would be computed from a descriptor the
        hardware would have faulted on -- a plausible wrong answer, which is
        strictly worse than declining.
        """
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        root = _build_linear_chain(dump, fmt, va, 0x1_0382_E000 | 0b01)

        assert _walker(dump, fmt, root).walk(va) is None

    def test_an_aarch64_block_descriptor_resolves_early(self) -> None:
        """A 2 MiB block at level 2 carries a 21-bit offset."""
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        root = 0x1_0000
        table = root
        for level in range(2):
            index = (va >> fmt.level_shift(level)) & 0x1FF
            dump.write_entry(table, index, (table + _PAGE) | 0b11)
            table += _PAGE
        dump.write_entry(table, (va >> 21) & 0x1FF, 0x4020_0000 | 0b01)

        assert _walker(dump, fmt, root).walk(va) == 0x4020_0000 | (va & 0x1F_FFFF)

    def test_an_x86_64_two_megabyte_page_resolves_early(self) -> None:
        dump = _TableDump()
        fmt = _x86_64_fmt()
        va = 0xFFFF_FFFF_8120_00C8
        root = 0x1_0000
        table = root
        for level in range(2):
            index = (va >> fmt.level_shift(level)) & 0x1FF
            dump.write_entry(table, index, (table + _PAGE) | 0b1)
            table += _PAGE
        dump.write_entry(table, (va >> 21) & 0x1FF, 0x0120_0000 | 0x80 | 0b1)

        assert _walker(dump, fmt, root).walk(va) == 0x0120_0000 | (va & 0x1F_FFFF)

    def test_a_five_level_walk_uses_the_extra_index(self) -> None:
        """LA57 arrives as a 57-bit VA, so the level count follows from it."""
        dump = _TableDump()
        fmt = _x86_64_fmt(57)
        assert fmt.levels == 5
        va = 0xFF00_0000_0020_00C8
        root = _build_linear_chain(dump, fmt, va, 0x0450_0000 | 0b1)

        assert _walker(dump, fmt, root).walk(va) == 0x0450_00C8

    def test_a_table_pointer_outside_the_dump_declines(self) -> None:
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        root = 0x1_0000
        dump.write_entry(root, (va >> 39) & 0x1FF, 0xFFFF_FFFF_F000 | 0b11)

        assert _walker(dump, fmt, root).walk(va) is None

    def test_an_unmapped_address_declines_rather_than_returning_zero(self) -> None:
        """A zeroed table is every descriptor invalid, which is not address 0."""
        dump = _TableDump()
        fmt = _aarch64_fmt()

        assert _walker(dump, fmt, 0x1_0000).walk(0xFFFF_8000_2018_00C8) is None

    def test_the_index_ignores_bits_above_the_resolved_width(self) -> None:
        """Kernel VAs are sign-extended above bit 47; that is not an index."""
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_2018_00C8
        root = _build_linear_chain(dump, fmt, va, 0x1_0382_E000 | 0b11)
        walker = _walker(dump, fmt, root)

        assert walker.walk(va) == walker.walk(va & ((1 << 48) - 1))


class TestSelfTest:
    """The check that turns an assumed granule into a measured one."""

    def test_a_reproduced_mapping_passes(self) -> None:
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_0985_8C80
        root = _build_linear_chain(dump, fmt, va, 0x1_D545_8000 | 0b11)

        assert _walker(dump, fmt, root).self_test(va, 0x1_D545_8C80)

    def test_a_wrong_answer_fails(self) -> None:
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_0985_8C80
        root = _build_linear_chain(dump, fmt, va, 0x1_D545_8000 | 0b11)

        assert not _walker(dump, fmt, root).self_test(va, 0xDEAD_0000)

    def test_an_unmapped_probe_fails_rather_than_raising(self) -> None:
        """A wrong granule assumption usually shows up as exactly this."""
        dump = _TableDump()

        assert not _walker(dump, _aarch64_fmt(), 0x1_0000).self_test(
            0xFFFF_8000_0985_8C80, 0x1_D545_8C80
        )
