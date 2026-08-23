"""Resolving a kernel VA the arithmetic regimes cannot reach, by walking the MMU's own tables.

``VirtualTranslator`` answers the two regimes that have a formula: the kernel
image is a constant delta from physical, and the linear map is a constant delta
from physical. vmalloc has neither. Its pages are wherever the allocator put
them, and the only record of that is the page table the hardware itself reads.

This matters because ``struct module`` lives in the module's own vmalloc
allocation. Without a walk, every entry on the ``modules`` ring reads as
garbage, the scan cannot prove any candidate, and ``modules`` is withheld --
which is why Volatility's ``lsmod`` and ``check_modules`` both reported nothing
on the one dump in the corpus that needs this path.

The format is data, not code. Both architectures in scope use 8-byte
descriptors, 9 index bits per level and a 4 KiB granule, and differ only in
three constants: which bit distinguishes a leaf from a next-level table, which
bits of the descriptor hold the output address, and how many levels there are.
:class:`PagingFormat` names those three, :meth:`ArchDefinition.paging_format`
supplies them, and this walker knows about none of them -- so a new
architecture is a new ``ArchDefinition``, not an edit here.

A walk that cannot be trusted is worse than no walk, so
:meth:`PageTableWalker.self_test` exists: a VA whose physical address is already
known by other means must come back exactly. Every caller in the pipeline gates
on it, which is what turns the unverifiable assumption "this dump uses a 4 KiB
granule" into a checked one.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.errors import PakunodaError

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: Descriptor bit 0 on both architectures: AArch64 calls it *valid*, x86_64
#: calls it *present*, and both mean the same thing -- read no further if clear.
_VALID_BIT = 0b1


@dataclass(frozen=True)
class PagingFormat:
    """How one architecture spells a page-table descriptor.

    *leaf_flag_mask* and *leaf_when_set* say how an intermediate level marks a
    large mapping rather than a pointer to the next table. AArch64 sets bit 1 on
    a *table* descriptor, so a clear bit means block; x86_64 sets bit 7 (``PS``)
    on a *large page*, so a set bit means leaf. One boolean covers both, and it
    is the only place the two formats genuinely disagree about structure.

    *leaf_required_bits* are bits a final-level descriptor must additionally
    carry. AArch64 needs bit 1 there -- ``0b01`` at the last level is a reserved
    encoding, not a page -- and honouring it is the difference between declining
    and returning an address computed from a descriptor the hardware would have
    faulted on. x86_64 has no such requirement and passes zero.
    """

    levels: int
    page_shift: int
    index_bits: int
    descriptor_size: int
    pa_mask: int
    leaf_flag_mask: int
    leaf_when_set: bool
    leaf_required_bits: int = 0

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

        ``pa_mask`` describes a final-level entry, where the address field
        reaches down to ``page_shift``. A leaf at a higher level maps a larger
        page, so the low bits it vacated are re-used for attributes -- and the
        caller supplies them from the virtual address instead. Keeping them from
        the descriptor as well means OR-ing an attribute into a physical
        address.

        On x86_64 the bit that matters is 12: in a 4 KiB PTE it is a genuine
        address bit, but in a 2 MiB or 1 GiB entry bit 7 is ``PS``, so ``PAT``
        has to move to bit 12 -- the slot the larger page just freed. A
        write-combining huge mapping would therefore resolve 4 KiB too high. On
        AArch64 the analogue is the ``nT`` bit at 16 in a block descriptor.
        Neither is architecture-specific to *state*: for every format this
        module declares, "bits below this level's granularity are not address
        bits" follows from ``level_shift`` alone, which is why this lives here
        and needs no per-architecture data.

        That is not a universal truth, only a true one here, and the exception
        is worth naming because it is the same one the granule check guards.
        Under AArch64 FEAT_LPA with a **64 KiB** granule, output-address bits
        ``[51:48]`` are carried in descriptor bits ``[15:12]`` -- below a
        16-bit ``page_shift`` -- so this method would strip four real address
        bits, and the final-level identity below would break too, since
        ``pa_mask`` would no longer be clear under ``page_shift``.
        ``AArch64Arch.paging_format`` declines every granule but 4 KiB, which is
        what keeps this sound; anyone admitting 64 KiB must revisit both.

        The same caution applies to architectures this module does not yet
        describe. x86-32 **PSE-36** carries ``PA[39:32]`` in a 4 MiB leaf's
        descriptor bits ``[20:13]``, and ARM32 **supersections** carry
        ``PA[39:36]`` at bits ``[8:5]`` and ``PA[35:32]`` at ``[23:20]`` -- both
        below their level's shift. So if `x86_32` or `arm32` ever declares a
        ``paging_format``, this method is one of the places that must change. It
        does not create that limitation (a single contiguous ``pa_mask`` already
        cannot express those layouts) but it does carry the assumption into a
        second place.

        Measured across the eight dumps sampled -- six x86_64 (14,310 huge
        leaves, including one LA57 5-level kernel) and two AArch64 (437 block
        leaves) -- no descriptor carried any such stray bit, so this changes no
        answer on those. It closes the path, not a live defect. The other twelve
        dumps were not sampled, so read this as "not observed" rather than
        "cannot happen".
        """
        return self.pa_mask & ~((1 << self.level_shift(level)) - 1)


@dataclass(frozen=True)
class PageTableWalker:
    """Resolve virtual addresses through one page-table hierarchy.

    *pgd_phys* is the physical address of the top-level table -- ``TTBR1`` on
    AArch64, ``CR3`` on x86_64 -- which the pipeline recovers as
    ``swapper_pg_dir`` or ``init_top_pgt``. It is a physical address because the
    hardware holds it as one, and because resolving it virtually would require
    the very walk it enables.
    """

    dump: MemoryDump
    fmt: PagingFormat
    pgd_phys: int
    endian: str

    @property
    def _descriptor_format(self) -> str:
        return f"{self.endian}Q" if self.fmt.descriptor_size == 8 else f"{self.endian}I"

    def walk(self, va: int) -> int | None:
        """Return the physical address *va* maps to, or None if it does not.

        None is returned for every failure alike -- an invalid descriptor, a
        reserved encoding, a table outside the captured memory -- because a
        caller can do nothing different with the distinction and a partial
        answer here is indistinguishable from a wrong one.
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

    def _read_descriptor(self, table: int, va: int, level: int) -> int | None:
        """Read *level*'s descriptor for *va* out of the table at *table*."""
        index = (va >> self.fmt.level_shift(level)) & ((1 << self.fmt.index_bits) - 1)
        offset = table + index * self.fmt.descriptor_size
        try:
            raw = self.dump.read(offset, self.fmt.descriptor_size)
        except (PakunodaError, OSError, ValueError):
            return None
        try:
            return int(struct.unpack(self._descriptor_format, raw)[0])
        except struct.error:
            return None

    def _leaf_address(self, descriptor: int, va: int, level: int) -> int | None:
        """Combine a leaf descriptor's output address with *va*'s page offset."""
        if level == self.fmt.levels - 1 and (
            descriptor & self.fmt.leaf_required_bits
        ) != self.fmt.leaf_required_bits:
            return None
        shift = self.fmt.level_shift(level)
        return (descriptor & self.fmt.leaf_pa_mask(level)) | (va & ((1 << shift) - 1))

    def self_test(self, va: int, expected_phys: int) -> bool:
        """Whether the walk reproduces a mapping already known by other means.

        The granule and the level count are assumptions until something checks
        them: nothing in a memory image states the page size outright unless
        vmcoreinfo happens to carry it, and a wrong assumption produces indices
        that address real descriptors at the wrong stride, so the walk fails
        quietly or returns a plausible wrong address. Feeding it a kernel-image
        VA, whose physical address the image delta already gives, turns that into
        an answer.
        """
        actual = self.walk(va)
        if actual == expected_phys:
            return True
        logger.debug(
            "Page-table self-test failed: %#x walked to %s, expected %#x",
            va, "None" if actual is None else f"{actual:#x}", expected_phys,
        )
        return False
