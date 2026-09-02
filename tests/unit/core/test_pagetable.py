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

import dataclasses
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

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

    def read_entry(self, table_phys: int, index: int) -> int:
        return int(struct.unpack_from("<Q", self._buf, table_phys + index * 8)[0])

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


class TestPagingFormatRejectsUnwalkableConstants:
    """The address field must start at ``page_shift``, and it is checked.

    ``leaf_pa_mask(levels - 1) == pa_mask`` -- the identity the final level
    depends on -- holds only while ``pa_mask`` is clear under ``page_shift``. A
    format that breaks it mistranslates one leaf at a time instead of failing,
    so it is refused at construction.
    """

    def test_both_declared_formats_construct(self) -> None:
        """Taken from the arch definitions so the test tracks the real data."""
        assert _aarch64_fmt().pa_mask == 0x0000_FFFF_FFFF_F000
        assert _x86_64_fmt(48).pa_mask == 0x000F_FFFF_FFFF_F000
        assert _x86_64_fmt(57).pa_mask == 0x000F_FFFF_FFFF_F000

    def test_the_final_level_mask_is_the_whole_mask(self) -> None:
        """The identity the invariant exists to protect, on the real formats."""
        for fmt in (_aarch64_fmt(), _x86_64_fmt(48), _x86_64_fmt(57)):
            assert fmt.leaf_pa_mask(fmt.levels - 1) == fmt.pa_mask

    def test_an_address_bit_below_the_page_shift_is_refused(self) -> None:
        """Bit 8 set under a 12-bit shift: the AArch64 FEAT_LPA 64 KiB shape."""
        with pytest.raises(ValueError, match=r"pa_mask 0xffffffffff100 ") as excinfo:
            PagingFormat(
                levels=4,
                page_shift=12,
                index_bits=9,
                descriptor_size=8,
                pa_mask=0x000F_FFFF_FFFF_F100,
                leaf_flag_mask=0x80,
                leaf_when_set=True,
            )
        assert "0x100" in str(excinfo.value)
        assert "page_shift 12" in str(excinfo.value)

    def test_a_larger_granule_is_legal_when_the_mask_agrees(self) -> None:
        """The check must bound the mask, not the page size."""
        fmt = PagingFormat(
            levels=3,
            page_shift=16,
            index_bits=13,
            descriptor_size=8,
            pa_mask=0x0000_FFFF_FFFF_0000,
            leaf_flag_mask=0b10,
            leaf_when_set=False,
        )
        assert fmt.leaf_pa_mask(fmt.levels - 1) == fmt.pa_mask

    @pytest.mark.parametrize(
        ("levels", "page_shift", "descriptor_size"),
        [(0, 12, 8), (4, 0, 8), (4, 12, 0)],
    )
    def test_a_degenerate_count_is_refused(
        self, levels: int, page_shift: int, descriptor_size: int
    ) -> None:
        """A zero here makes every derived quantity meaningless, not merely odd."""
        with pytest.raises(ValueError, match="at least one level"):
            PagingFormat(
                levels=levels,
                page_shift=page_shift,
                index_bits=9,
                descriptor_size=descriptor_size,
                pa_mask=0x000F_FFFF_FFFF_F000,
                leaf_flag_mask=0x80,
                leaf_when_set=True,
            )

    def test_the_real_formats_satisfy_the_width_rules(self) -> None:
        """The guards below must not exclude any format actually declared."""
        for fmt in (_aarch64_fmt(), _x86_64_fmt(48), _x86_64_fmt(57)):
            assert fmt.descriptor_size in (4, 8)
            assert fmt.index_bits >= 1

    @pytest.mark.parametrize("descriptor_size", [1, 2, 3, 5, 6, 7, 12, 16])
    def test_a_descriptor_width_struct_cannot_read_is_refused(
        self, descriptor_size: int
    ) -> None:
        """Any width but 4 or 8 declines every address, not merely some.

        ``_descriptor_format`` degrades an unrecognised width to ``"I"`` while
        ``_read_descriptor`` still reads ``descriptor_size`` bytes, so
        ``struct.unpack`` raises on every descriptor and ``walk`` returns None
        for the whole address space -- a total failure indistinguishable from a
        dump with no page tables in it.
        """
        with pytest.raises(ValueError, match="neither 4 nor 8"):
            PagingFormat(
                levels=4,
                page_shift=12,
                index_bits=9,
                descriptor_size=descriptor_size,
                pa_mask=0x000F_FFFF_FFFF_F000,
                leaf_flag_mask=0x80,
                leaf_when_set=True,
            )

    def test_a_zero_index_width_is_refused(self) -> None:
        """Zero index bits read entry 0 at every level, for every address."""
        with pytest.raises(ValueError, match="index_bits 0"):
            PagingFormat(
                levels=4,
                page_shift=12,
                index_bits=0,
                descriptor_size=8,
                pa_mask=0x000F_FFFF_FFFF_F000,
                leaf_flag_mask=0x80,
                leaf_when_set=True,
            )


class TestArchDeclinesWhatItCannotState:
    def test_the_base_definition_declines_entirely(self) -> None:
        """An architecture that models no paging must fail the walk closed.

        Called unbound on a real subclass instance so the default is exercised
        without standing up a fourth ``ArchDefinition``: what is under test is
        the base implementation, and any instance is an adequate ``self`` for it.
        """
        assert ArchDefinition.paging_format(AArch64Arch()) is None

    @pytest.mark.parametrize("va_bits", [36, 42, 47, 52])
    def test_aarch64_declines_a_width_it_does_not_model(self, va_bits: int) -> None:
        """The width table is deliberately partial: 48 and 39, nothing else.

        52 is the one that must never be added. `ARM64_VA_BITS_52` falls back to
        48 at runtime on hardware without LVA, so a kernel can publish 52 and
        run a 48-bit layout. 36, 42 and 47 are 16 KiB- and 64 KiB-granule
        configurations whose index width this file does not model at all.
        """
        assert AArch64Arch().paging_format(va_bits=va_bits) is None

    def test_aarch64_answers_three_levels_at_39_bits(self) -> None:
        """39 == 12 + 3*9, so every index is still a full nine bits.

        Measured rather than inferred: the Pixel 7 kernel config carries
        `CONFIG_ARM64_VA_BITS=39` beside `CONFIG_PGTABLE_LEVELS=3`.
        """
        fmt = AArch64Arch().paging_format(va_bits=39)
        assert fmt is not None
        assert fmt.levels == 3
        assert fmt.page_shift == 12
        assert fmt.index_bits == 9

    def test_the_39_bit_format_differs_from_48_only_in_its_level_count(self) -> None:
        """The descriptor layout is a property of the granule, not of the width."""
        arch = AArch64Arch()
        three = arch.paging_format(va_bits=39)
        four = arch.paging_format(va_bits=48)
        assert three is not None and four is not None
        assert dataclasses.replace(three, levels=4) == four

    @pytest.mark.parametrize("page_size", [16384, 65536])
    @pytest.mark.parametrize("va_bits", [None, 39, 48])
    def test_aarch64_declines_the_larger_granules_at_every_width(
        self, page_size: int, va_bits: int | None
    ) -> None:
        """The granule is a precondition, and it outranks the width table.

        `39 == 12 + 3*9` holds only at 4 KiB: a 16 KiB-granule kernel at
        VA_BITS=47 is also three levels but indexes eleven bits at a time. The
        table is keyed on the width alone, so the granule test has to be the
        thing that stops a 16 KiB kernel being handed nine-bit indices.
        """
        assert AArch64Arch().paging_format(
            va_bits=va_bits, page_size=page_size
        ) is None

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

    def test_an_x86_64_one_gigabyte_page_resolves_at_the_pdpt(self) -> None:
        """The `PS` bit one level higher than the 2 MiB case, so a 30-bit offset."""
        dump = _TableDump()
        fmt = _x86_64_fmt()
        va = 0xFFFF_8880_4020_00C8
        root = 0x1_0000
        index = (va >> fmt.level_shift(0)) & 0x1FF
        dump.write_entry(root, index, (root + _PAGE) | 0b1)
        dump.write_entry(
            root + _PAGE, (va >> 30) & 0x1FF, 0x4000_0000 | 0x80 | 0b1
        )

        assert _walker(dump, fmt, root).walk(va) == 0x4000_0000 | (va & 0x3FFF_FFFF)

    def test_a_two_megabyte_leaf_ignores_the_pat_bit(self) -> None:
        """Bit 12 is an address bit in a PTE and the `PAT` bit in a `PS` entry.

        The 3-bit page-attribute index is `{PAT, PCD, PWT}`. `PCD`/`PWT` are
        always bits 4 and 3; in a 4 KiB PTE the third fits at bit 7, which is
        free because `PS` is meaningless at the last level. In a 2 MiB or 1 GiB
        entry bit 7 *is* `PS`, so `PAT` moves to bit 12 -- the slot the larger
        page just vacated from the address field. Keeping it would resolve a
        write-combining huge mapping exactly 4 KiB too high.

        No descriptor in the corpus sets it (0 of 14,310 huge leaves measured),
        so this pins a path rather than a live defect -- and before this test
        nothing would have caught it.
        """
        dump = _TableDump()
        fmt = _x86_64_fmt()
        va = 0xFFFF_FFFF_8120_00C8
        root = 0x1_0000
        table = root
        for level in range(2):
            index = (va >> fmt.level_shift(level)) & 0x1FF
            dump.write_entry(table, index, (table + _PAGE) | 0b1)
            table += _PAGE
        # Same leaf as the 2 MiB test above, plus PAT set.
        dump.write_entry(table, (va >> 21) & 0x1FF, 0x0120_0000 | 0x1000 | 0x80 | 0b1)

        assert _walker(dump, fmt, root).walk(va) == 0x0120_0000 | (va & 0x1F_FFFF)

    def test_a_one_gigabyte_leaf_ignores_the_pat_bit(self) -> None:
        """Same rule one level up, where 30 bits come from the virtual address."""
        dump = _TableDump()
        fmt = _x86_64_fmt()
        va = 0xFFFF_8880_4020_00C8
        root = 0x1_0000
        index = (va >> fmt.level_shift(0)) & 0x1FF
        dump.write_entry(root, index, (root + _PAGE) | 0b1)
        dump.write_entry(
            root + _PAGE, (va >> 30) & 0x1FF, 0x4000_0000 | 0x1000 | 0x80 | 0b1
        )

        assert _walker(dump, fmt, root).walk(va) == 0x4000_0000 | (va & 0x3FFF_FFFF)

    def test_an_aarch64_block_leaf_ignores_the_nt_bit(self) -> None:
        """The AArch64 analogue, fixed by the same generic rule.

        AArch64 puts its memory-type selector at bits 2-4, so there is no PAT at
        bit 12. What it does have is `nT` at bit 16 of a block descriptor
        (FEAT_BBM level 2), which sits below a level-2 block's 21-bit
        granularity and would otherwise be OR-ed into the address.
        """
        dump = _TableDump()
        fmt = _aarch64_fmt()
        va = 0xFFFF_8000_4020_00C8
        root = 0x1_0000
        table = root
        for level in range(2):
            index = (va >> fmt.level_shift(level)) & 0x1FF
            dump.write_entry(table, index, (table + _PAGE) | 0b11)
            table += _PAGE
        dump.write_entry(table, (va >> 21) & 0x1FF, 0x4020_0000 | 0x1_0000 | 0b01)

        assert _walker(dump, fmt, root).walk(va) == 0x4020_0000 | (va & 0x1F_FFFF)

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


@st.composite
def _mapped_address(
    draw: st.DrawFn,
) -> tuple[PagingFormat, _TableDump, int, int, int]:
    """Build a valid hierarchy for one arbitrary VA, at an arbitrary leaf frame.

    Returns `(fmt, dump, root, va, expected_phys)`. The point of generating
    rather than enumerating is that the index arithmetic has to hold for *every*
    virtual address, and hand-picked examples all happen to share the low-index
    tables that a stride bug would still resolve correctly.
    """
    fmt = draw(st.sampled_from([_aarch64_fmt(), _x86_64_fmt(48), _x86_64_fmt(57)]))
    va = draw(st.integers(min_value=0, max_value=(1 << fmt.va_bits) - 1))
    frame = draw(st.integers(min_value=1, max_value=0x3FF)) * _PAGE
    leaf_bits = 0b11 if fmt.leaf_required_bits else 0b1

    dump = _TableDump()
    root = _build_linear_chain(dump, fmt, va, frame | leaf_bits)
    return fmt, dump, root, va, frame | (va & (_PAGE - 1))


class TestWalkProperties:
    """Properties that must hold for every address, not just the measured ones."""

    @given(_mapped_address())
    @settings(max_examples=150, deadline=None)
    def test_any_mapped_address_resolves_to_its_frame_plus_offset(
        self, case: tuple[PagingFormat, _TableDump, int, int, int]
    ) -> None:
        fmt, dump, root, va, expected = case
        assert _walker(dump, fmt, root).walk(va) == expected

    @given(_mapped_address())
    @settings(max_examples=100, deadline=None)
    def test_clearing_any_level_makes_the_walk_decline(
        self, case: tuple[PagingFormat, _TableDump, int, int, int]
    ) -> None:
        """No level may be skipped: invalidating any one of them must be fatal."""
        fmt, dump, root, va, _ = case
        table = root
        for level in range(fmt.levels):
            index = (va >> fmt.level_shift(level)) & ((1 << fmt.index_bits) - 1)
            saved = dump.read_entry(table, index)
            dump.write_entry(table, index, saved & ~0b1)
            assert _walker(dump, fmt, root).walk(va) is None
            dump.write_entry(table, index, saved)
            table += _PAGE

    @given(
        st.integers(min_value=0, max_value=(1 << 48) - 1),
        st.sampled_from([_aarch64_fmt(), _x86_64_fmt(48)]),
    )
    @settings(max_examples=200, deadline=None)
    def test_an_all_zero_table_never_resolves_anything(
        self, va: int, fmt: PagingFormat
    ) -> None:
        """Unmapped must mean None, never physical address zero."""
        assert _walker(_TableDump(), fmt, 0x1_0000).walk(va) is None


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
