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
from functools import cached_property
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

    *nx_leaf_mask* and *nx_table_mask* are the bits that forbid the kernel from
    executing a mapping: the first in a leaf (page or block) descriptor, the
    second in a table descriptor on the way to it. Both are hierarchical -- a
    set bit at *any* level makes everything beneath it non-executable -- which
    is why they are separate fields: AArch64 spells the leaf bit ``PXN`` (53)
    and the table bit ``PXNTable`` (59), while x86_64 uses ``NX`` (63) for
    both. ``None`` means the format does not state where the bit lives, and
    :meth:`PageTableWalker.walk_with_permissions` then refuses (ValueError)
    rather than report every page executable. x86-32 without PAE has no NX bit
    at all, so its format leaves both unset.

    Both masks have *deny* polarity: a set bit forbids execution. A format
    whose execute bit has *allow* polarity -- RISC-V's leaf ``X`` bit, set to
    permit -- cannot be expressed through them and must leave both unset, so
    it declines like the x86-32 one; naming its bit as a mask here would read
    every leaf's permission backwards.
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

        The address field has to begin at ``page_shift``. Everything below it is
        page offset, which :meth:`PageTableWalker._leaf_address` supplies from
        the virtual address, and the final-level identity
        ``leaf_pa_mask(levels - 1) == pa_mask`` holds only while that is true. A
        format carrying address bits under ``page_shift`` -- see
        :meth:`leaf_pa_mask` for the three real layouts that do -- cannot be
        expressed by a single contiguous mask, so it must fail here at
        declaration rather than mistranslate one leaf at a time.

        Two further constants fail the same way, silently and totally, rather
        than one leaf at a time. A ``descriptor_size`` outside ``{4, 8}`` is
        degraded to ``"I"`` by :attr:`PageTableWalker._descriptor_format`, and
        then ``struct.unpack`` rejects every buffer
        :meth:`PageTableWalker._read_descriptor` hands it, so ``walk`` declines
        every address. ``index_bits`` below one selects entry 0 at every level.
        Neither is distinguishable, from the caller's side, from a dump whose
        page tables are simply not present.

        ``ValueError``, not a :class:`PakunodaError`, because a
        ``PagingFormat`` is written in an ``ArchDefinition``, not read out of a
        dump: this is a bug in the architecture table rather than a fact about
        the image, and it should not be eligible for the degradation paths that
        exist to survive bad *dump* data.

        What that buys is narrower than an earlier version of this docstring
        claimed. It said the pipeline's ``except PakunodaError`` handlers "must
        not absorb it" -- but the pipeline also has a catch-all ``except
        Exception`` that turns this into a generic ``Unexpected error`` on the
        result, so the raise is genericised rather than propagated. The type
        choice still separates the two failure classes for every *other*
        reader, and the message still names the offending constant; it does not
        guarantee a loud crash. Note also that these guards fire when an
        ``ArchDefinition`` first builds a format -- at walk time, not at import
        -- so a mistyped arch table is caught on the first dump that needs a
        walker, not at startup.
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
        ``pa_mask`` would no longer be clear under ``page_shift``. That last
        condition is no longer merely documented: :meth:`__post_init__` enforces
        it, so such a format raises at construction rather than mistranslating.
        ``AArch64Arch.paging_format`` declines every granule but 4 KiB, which is
        what keeps this sound; anyone admitting 64 KiB must revisit both.

        The same caution applies to architectures this module does not yet
        describe. x86-32 **PSE-36** carries ``PA[39:32]`` in a 4 MiB leaf's
        descriptor bits ``[20:13]``, and ARM32 **supersections** carry
        ``PA[39:36]`` at bits ``[8:5]`` and ``PA[35:32]`` at ``[23:20]`` -- both
        below their level's shift. So if `x86_32` or `arm32` ever declares a
        ``paging_format``, this method is one of the places that must change.
        :meth:`__post_init__` catches only the ARM32 half of that: its ``[8:5]``
        bits fall under a 12-bit ``page_shift``, whereas PSE-36's ``[20:13]``
        sit above one and are stray only relative to a 4 MiB leaf's shift.
        The constructor guards the final-level identity, not every layout this
        method cannot express. It does not create that limitation (a single
        contiguous ``pa_mask`` already cannot express those layouts) but it does
        carry the assumption into a second place.

        Measured across the eight dumps sampled -- six x86_64 (14,310 huge
        leaves, including one LA57 5-level kernel) and two AArch64 (437 block
        leaves) -- no descriptor carried any such stray bit, so this changes no
        answer on those. It closes the path, not a live defect. The other twelve
        dumps were not sampled, so read this as "not observed" rather than
        "cannot happen".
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

    @cached_property
    def _descriptor_struct(self) -> struct.Struct:
        """`_descriptor_format` compiled once per walker, for the per-level unpack.

        Cached in the instance ``__dict__`` rather than held as a field, so
        the walker's equality, hash and weak-keyed memos are unchanged.
        """
        return struct.Struct(self._descriptor_format)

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

    def walk_with_permissions(self, va: int) -> PermissionedMapping | None:
        """Resolve *va* and say whether the kernel may execute it.

        The no-execute bits are folded over **every** descriptor on the path,
        not read off the leaf alone: a table descriptor's ``PXNTable`` (AArch64)
        or ``NX`` (x86_64) overrides whatever the entries beneath it say, so a
        leaf-only reading would call a page executable that the hardware
        refuses to fetch from. The leaf size reports how much address space the
        leaf covers -- 4 KiB, or a 2 MiB / 1 GiB block or large page -- so a
        caller stepping through a region can skip a whole block at once.

        None means only that *va* does not resolve, exactly as :meth:`walk`
        declines. A format that does not state its no-execute bits is a
        different answer -- an unknown bit position is not evidence that every
        page is executable -- so it raises ValueError instead; callers check
        ``fmt.states_execute_permission`` first. The descent repeats
        :meth:`walk`'s loop rather than sharing it so that the hot path there
        stays allocation-free; the Hypothesis guard in the tests holds the two
        to the same physical answer.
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
            va,
            "None" if actual is None else f"{actual:#x}",
            expected_phys,
        )
        return False
