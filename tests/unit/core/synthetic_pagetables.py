"""A sparse, multi-mapping page-table builder for walker and text-extent tests.

`test_pagetable._build_linear_chain` lays out one chain for one address. The
permission and text-extent tests need many leaves under shared tables, leaves
at intermediate levels (x86_64 large pages, AArch64 blocks), and bits planted
in the table descriptors on a path -- so this allocates tables on demand and
encodes every descriptor from the `PagingFormat` alone, never from an
architecture name.
"""

from __future__ import annotations

from pakunoda.core.pagetable import PageTableWalker, PagingFormat
from tests.unit.core.test_pagetable import _TableDump

_VALID = 0b1
_FIRST_TABLE = 0x1_0000


class SyntheticTables:
    """Page tables built leaf by leaf, sharing intermediate tables."""

    def __init__(self, fmt: PagingFormat) -> None:
        self.fmt = fmt
        self.dump = _TableDump()
        self.root = _FIRST_TABLE
        self._next_table = _FIRST_TABLE + (1 << fmt.page_shift)

    def walker(self) -> PageTableWalker:
        return PageTableWalker(
            dump=self.dump,
            fmt=self.fmt,
            pgd_phys=self.root,
            endian="<",  # type: ignore[arg-type]
        )

    def leaf_size(self, level: int) -> int:
        return 1 << self.fmt.level_shift(level)

    def map(self, va: int, phys: int, *, level: int | None = None, bits: int = 0) -> None:
        """Map *va* by a leaf at *level* (default: the final level) to *phys*."""
        leaf_level = self.fmt.levels - 1 if level is None else level
        table = self._table_for(va, leaf_level)
        entry = self._leaf(phys, leaf_level) | bits
        self.dump.write_entry(table, self._index(va, leaf_level), entry)

    def map_range(
        self,
        va: int,
        phys: int,
        size: int,
        *,
        level: int | None = None,
        bits: int = 0,
    ) -> None:
        """Map ``[va, va + size)`` contiguously with leaves at *level*."""
        step = self.leaf_size(self.fmt.levels - 1 if level is None else level)
        for offset in range(0, size, step):
            self.map(va + offset, phys + offset, level=level, bits=bits)

    def set_table_bits(self, va: int, level: int, bits: int) -> None:
        """OR *bits* into the table descriptor at *level* on *va*'s path."""
        self._table_for(va, level + 1)  # the descriptor must exist first
        parent, index = self._table_for(va, level), self._index(va, level)
        self.dump.write_entry(parent, index, self.dump.read_entry(parent, index) | bits)

    def _index(self, va: int, level: int) -> int:
        return (va >> self.fmt.level_shift(level)) & ((1 << self.fmt.index_bits) - 1)

    def _leaf(self, phys: int, level: int) -> int:
        if level == self.fmt.levels - 1:
            return phys | _VALID | self.fmt.leaf_required_bits
        large = self.fmt.leaf_flag_mask if self.fmt.leaf_when_set else 0
        return phys | _VALID | large

    def _table_descriptor(self, table_phys: int) -> int:
        marker = 0 if self.fmt.leaf_when_set else self.fmt.leaf_flag_mask
        return table_phys | _VALID | marker

    def _table_for(self, va: int, level: int) -> int:
        """The table holding *level*'s entry for *va*, creating tables above it."""
        table = self.root
        for upper in range(level):
            index = self._index(va, upper)
            entry = self.dump.read_entry(table, index)
            if not entry & _VALID:
                entry = self._table_descriptor(self._allocate())
                self.dump.write_entry(table, index, entry)
            table = entry & self.fmt.pa_mask
        return table

    def _allocate(self) -> int:
        table = self._next_table
        self._next_table += 1 << self.fmt.page_shift
        return table
