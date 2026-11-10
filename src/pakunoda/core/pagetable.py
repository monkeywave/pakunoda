"""Resolving a kernel VA the arithmetic regimes cannot reach, by walking the MMU's own tables.

``VirtualTranslator`` answers the two regimes that have a formula: the kernel
image is a constant delta from physical, and the linear map is a constant delta
from physical. vmalloc has neither. Its pages are wherever the allocator put
them, and the only record of that is the page table the hardware itself reads.

``struct module`` lives in the module's own vmalloc allocation, so without a
walk every entry on the ``modules`` ring reads as garbage and ``modules``
cannot be proven.

The format is data, not code. The formats in scope differ only in constants --
level count, index bits per level, descriptor size, which bit marks a leaf and
which bits hold the output address -- that :class:`PagingFormat` names and
:meth:`ArchDefinition.paging_format` supplies, so a new architecture is a new
``ArchDefinition``, not an edit here.

A walk that cannot be trusted is worse than no walk, so
:meth:`PageTableWalker.self_test` requires a VA whose physical address is known
by other means to come back exactly. Pipeline callers use a walker only on a
root that passed it, which turns the assumed granule and level count into
checked ones.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from pakunoda.errors import PakunodaError

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: Descriptor bit 0 on every format: AArch64 calls it *valid*, x86 calls it
#: *present*, and both mean read no further if clear.
_VALID_BIT = 0b1


@dataclass(frozen=True)
class PagingFormat:
    """How one architecture spells a page-table descriptor.

    *leaf_flag_mask* and *leaf_when_set* say how an intermediate level marks a
    large mapping rather than a pointer to the next table. AArch64 sets bit 1 on
    a *table* descriptor, so a clear bit means block; x86 sets bit 7 (``PS``)
    on a *large page*, so a set bit means leaf.

    *leaf_required_bits* are bits a final-level descriptor must additionally
    carry. AArch64 needs bit 1 there (``0b01`` at the last level is a reserved
    encoding, not a page); x86 passes zero.

    *nx_leaf_mask* and *nx_table_mask* are the no-execute bits in a leaf and in
    a table descriptor on the way to it; a set bit at any level makes everything
    beneath it non-executable. AArch64 uses ``PXN`` (53) and ``PXNTable`` (59),
    x86_64 uses ``NX`` (63) for both. ``None`` means the format does not state
    the bit, and :meth:`PageTableWalker.walk_with_permissions` then raises
    ValueError rather than report every page executable; non-PAE x86-32 has no
    NX bit and leaves both unset. Both masks have *deny* polarity, so a format
    with an *allow* bit (RISC-V's leaf ``X``) must also leave them unset.
    """

    levels: int
    page_shift: int
    index_bits: int
    descriptor_size: int
    pa_mask: int
    leaf_flag_mask: int
    leaf_when_set: bool
    leaf_required_bits: int = 0
    nx_leaf_mask: int | None = None
    nx_table_mask: int | None = None

    @property
    def states_execute_permission(self) -> bool:
        """Whether both no-execute bits are declared, so a walk can fold them."""
        return self.nx_leaf_mask is not None and self.nx_table_mask is not None

    def __post_init__(self) -> None:
        """Reject constants the walker would silently misread.

        The address field must begin at ``page_shift`` (the bits below are page
        offset from the VA); ``descriptor_size`` must be 4 or 8 and
        ``index_bits`` at least one, or every walk would silently decline.
        Raises ``ValueError``, not :class:`PakunodaError`, because a malformed
        format is a bug in an ``ArchDefinition``, not a fact about the image.
        """
        _reject_unreadable_shape(self)
        _reject_sub_page_address_bits(self)

    @property
    def va_bits(self) -> int:
        """Virtual address width this format resolves."""
        return self.page_shift + self.index_bits * self.levels

    def level_shift(self, level: int) -> int:
        """Bit position of *level*'s index within a virtual address."""
        return self.page_shift + self.index_bits * (self.levels - 1 - level)

    def is_leaf(self, descriptor: int, level: int) -> bool:
        """Whether *descriptor* maps memory rather than pointing at a table."""
        if level == self.levels - 1:
            return True
        return bool(descriptor & self.leaf_flag_mask) is self.leaf_when_set

    def leaf_pa_mask(self, level: int) -> int:
        """Which bits of a *leaf* descriptor at *level* are physical address.

        Bits below a large leaf's ``level_shift`` are attributes (x86 ``PAT`` at
        bit 12, AArch64 ``nT`` at 16) and come from the VA instead. AArch64
        FEAT_LPA with 64 KiB granules, x86-32 PSE-36 and ARM32 supersections put
        high address bits there, so admitting any of them means changing this
        method; today's formats exclude all three.
        """
        return self.pa_mask & ~((1 << self.level_shift(level)) - 1)


def _reject_unreadable_shape(fmt: PagingFormat) -> None:
    """`PagingFormat.__post_init__`'s level, page, descriptor and index checks."""
    if fmt.levels < 1 or fmt.page_shift < 1 or fmt.descriptor_size < 1:
        raise ValueError(
            "PagingFormat needs at least one level and a non-zero "
            f"page_shift and descriptor_size; got levels={fmt.levels}, "
            f"page_shift={fmt.page_shift}, "
            f"descriptor_size={fmt.descriptor_size}"
        )
    if fmt.descriptor_size not in (4, 8):
        raise ValueError(
            f"descriptor_size {fmt.descriptor_size} is neither 4 nor 8: "
            "the walker unpacks a descriptor as one 32- or 64-bit word, so "
            "any other width fails every read and declines every address."
        )
    if fmt.index_bits < 1:
        raise ValueError(
            f"index_bits {fmt.index_bits} leaves every level reading its "
            "own entry 0: a format must spend at least one virtual address "
            "bit per level."
        )


def _reject_sub_page_address_bits(fmt: PagingFormat) -> None:
    """`PagingFormat.__post_init__`'s check that the address field starts at ``page_shift``."""
    sub_page_bits = fmt.pa_mask & ((1 << fmt.page_shift) - 1)
    if sub_page_bits:
        raise ValueError(
            f"pa_mask {fmt.pa_mask:#x} sets bits {sub_page_bits:#x} below "
            f"page_shift {fmt.page_shift}: a PagingFormat's address field "
            "must start at page_shift, because every bit under it is page "
            "offset that the walker takes from the virtual address instead."
        )


@dataclass(frozen=True)
class PermissionedMapping:
    """Where one virtual address maps, and whether the kernel may execute it.

    *leaf_size* is the size of the page or block that maps it, so a scan can
    advance to the next leaf boundary instead of probing every 4 KiB.
    """

    phys: int
    executable: bool
    leaf_size: int


@dataclass(frozen=True)
class PageTableWalker:
    """Resolve virtual addresses through one page-table hierarchy.

    *pgd_phys* is the physical address of the top-level table -- ``TTBR1`` on
    AArch64, ``CR3`` on x86 -- which the pipeline recovers as
    ``swapper_pg_dir`` or ``init_top_pgt``. It is physical because the hardware
    holds it as one; resolving it virtually would need the walk it enables.
    """

    dump: MemoryDump
    fmt: PagingFormat
    pgd_phys: int
    endian: str

    @property
    def _descriptor_format(self) -> str:
        return f"{self.endian}Q" if self.fmt.descriptor_size == 8 else f"{self.endian}I"

    @cached_property
    def _descriptor_struct(self) -> struct.Struct:
        """`_descriptor_format` compiled once per walker, for the per-level unpack.

        Cached in the instance ``__dict__`` rather than held as a field, so it
        does not take part in the walker's equality or hash.
        """
        return struct.Struct(self._descriptor_format)

    def walk(self, va: int) -> int | None:
        """Return the physical address *va* maps to, or None if it does not.

        None covers every failure alike -- an invalid descriptor, a reserved
        encoding, a table outside the captured memory -- since a caller can do
        nothing different with the distinction.
        """
        table = self.pgd_phys
        for level in range(self.fmt.levels):
            descriptor = self._read_descriptor(table, va, level)
            if descriptor is None or not descriptor & _VALID_BIT:
                return None
            if self.fmt.is_leaf(descriptor, level):
                return self._leaf_address(descriptor, va, level)
            table = descriptor & self.fmt.pa_mask
        return None

    def walk_with_permissions(self, va: int) -> PermissionedMapping | None:
        """Resolve *va* and say whether the kernel may execute it.

        No-execute bits are folded over every descriptor on the path, since a
        table-level bit overrides the entries beneath it. Returns None when *va*
        does not resolve; raises ValueError when the format does not state its
        no-execute bits (check ``fmt.states_execute_permission`` first). The loop
        duplicates :meth:`walk`'s to keep that hot path allocation-free.
        """
        if not self.fmt.states_execute_permission:
            raise ValueError("paging format does not state its no-execute bits")
        nx_leaf, nx_table = self.fmt.nx_leaf_mask or 0, self.fmt.nx_table_mask or 0
        table, table_bits = self.pgd_phys, 0
        for level in range(self.fmt.levels):
            descriptor = self._read_descriptor(table, va, level)
            if descriptor is None or not descriptor & _VALID_BIT:
                return None
            if self.fmt.is_leaf(descriptor, level):
                phys = self._leaf_address(descriptor, va, level)
                if phys is None:
                    return None
                forbidden = bool(descriptor & nx_leaf or table_bits & nx_table)
                leaf_size = 1 << self.fmt.level_shift(level)
                return PermissionedMapping(phys, not forbidden, leaf_size)
            table_bits |= descriptor
            table = descriptor & self.fmt.pa_mask
        return None

    def _read_descriptor(self, table: int, va: int, level: int) -> int | None:
        """Read *level*'s descriptor for *va* out of the table at *table*."""
        index = (va >> self.fmt.level_shift(level)) & ((1 << self.fmt.index_bits) - 1)
        offset = table + index * self.fmt.descriptor_size
        try:
            raw = self.dump.read(offset, self.fmt.descriptor_size)
        except (PakunodaError, OSError, ValueError):
            return None
        try:
            return int(self._descriptor_struct.unpack(raw)[0])
        except struct.error:
            return None

    def _leaf_address(self, descriptor: int, va: int, level: int) -> int | None:
        """Combine a leaf descriptor's output address with *va*'s page offset."""
        if (
            level == self.fmt.levels - 1
            and (descriptor & self.fmt.leaf_required_bits) != self.fmt.leaf_required_bits
        ):
            return None
        shift = self.fmt.level_shift(level)
        return (descriptor & self.fmt.leaf_pa_mask(level)) | (va & ((1 << shift) - 1))

    def self_test(self, va: int, expected_phys: int) -> bool:
        """Whether the walk reproduces a mapping already known by other means.

        The granule and level count are assumptions: a wrong one indexes real
        descriptors at the wrong stride and can return a plausible wrong
        address. A VA whose physical address is known independently (a
        kernel-image VA through the image delta) checks both.
        """
        actual = self.walk(va)
        if actual == expected_phys:
            return True
        logger.debug(
            "Page-table self-test failed: %#x walked to %s, expected %#x",
            va,
            "None" if actual is None else f"{actual:#x}",
            expected_phys,
        )
        return False
