"""Tests for the measured x86-32 (i386/i686) architecture constants.

Every number asserted here was read off one of the two i386 images in the
corpus, or off its paired ``System.map``, and the docstrings in
`pakunoda.arch.x86_32` carry the derivation. The tests exist to keep the
constants from being "tidied" into round numbers that no longer match the
measurement:

* ``victoria-v8.memdump.img`` -- Debian lenny 2.6.26-2-686, 268 MB flat raw,
  no KASLR, ``_text`` linked and running at ``0xc0100000``.
* ``debian32-memdump3.raw`` -- Debian 4.19.0-12-686, ELF core of an i686
  guest, ``_text`` linked at ``0xc1000000`` and running at ``0xc5000000``,
  KASLR shift ``0x04000000``.

`TestThePagingFormatWalks` is the load-bearing one. It builds a real two-level
non-PAE hierarchy in a temporary file and drives the repo's own unmodified
`PageTableWalker` over it, exercising both leaf shapes the format claims -- a
4 MiB ``PS`` leaf at the directory level and a 4 KiB entry at the table level
-- because the format is only as good as the walk it produces. The same
constants were verified against both real images (9 of 9 addresses exact on
each, `PageTableWalker.self_test` True on each, and the ``modules`` ring
resolving through vmalloc to pages carrying readable module names); that run
needs the images and so lives outside this file.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import Capability, Endianness
from pakunoda.arch.registry import get_arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.pagetable import PageTableWalker

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

PAGE_OFFSET = 0xC000_0000

#: Link-time and running symbol values read from the two paired ``System.map``
#: files. Only the names the KASLR resolution actually consults are listed.
VICTORIA_SYMBOLS = {"_text": 0xC010_0000, "_stext": 0xC010_10E8}
DEBIAN32_LINK_SYMBOLS = {"_text": 0xC100_0000, "_stext": 0xC100_0000}
DEBIAN32_RUNNING_SYMBOLS = {"_text": 0xC500_0000, "_stext": 0xC500_0000}
DEBIAN32_KASLR_SHIFT = 0x0400_0000


@pytest.fixture
def arch() -> X86_32Arch:
    return X86_32Arch()


class TestTheArchIdentity:
    """The four bare facts, unchanged, guarded against an accidental edit."""

    def test_it_is_named_x86_32(self, arch: X86_32Arch) -> None:
        assert arch.name == "x86_32"

    def test_pointers_are_four_bytes(self, arch: X86_32Arch) -> None:
        assert arch.pointer_size == 4

    def test_it_is_little_endian(self, arch: X86_32Arch) -> None:
        assert arch.endianness is Endianness.LITTLE

    def test_pages_are_four_kilobytes(self, arch: X86_32Arch) -> None:
        assert arch.page_size == 4096

    def test_the_registry_still_serves_it_under_every_spelling(self) -> None:
        for spelling in ("x86_32", "i386", "i686", "x86"):
            served = get_arch(spelling)
            assert served is not None
            assert served.name == "x86_32"


class TestThePagingFormatConstants:
    """The format's own arithmetic, before any walk uses it."""

    def test_it_resolves_the_whole_thirty_two_bit_address(self, arch: X86_32Arch) -> None:
        fmt = arch.paging_format()
        assert fmt is not None
        assert fmt.va_bits == 32

    def test_it_is_two_levels_of_four_byte_descriptors(self, arch: X86_32Arch) -> None:
        fmt = arch.paging_format()
        assert fmt is not None
        assert (fmt.levels, fmt.index_bits, fmt.descriptor_size) == (2, 10, 4)

    def test_the_address_field_has_no_bits_above_thirty_one(self, arch: X86_32Arch) -> None:
        fmt = arch.paging_format()
        assert fmt is not None
        assert fmt.pa_mask == 0xFFFF_F000

    def test_a_set_ps_bit_means_leaf_as_on_x86_64(self, arch: X86_32Arch) -> None:
        fmt = arch.paging_format()
        assert fmt is not None
        assert (fmt.leaf_flag_mask, fmt.leaf_when_set) == (0x80, True)

    def test_the_directory_level_indexes_on_bits_thirty_one_to_twenty_two(
        self, arch: X86_32Arch
    ) -> None:
        fmt = arch.paging_format()
        assert fmt is not None
        assert (fmt.level_shift(0), fmt.level_shift(1)) == (22, 12)

    def test_a_four_megabyte_leaf_keeps_only_its_own_address_bits(self, arch: X86_32Arch) -> None:
        """The PSE-36 blockage: bits [20:13] are not address bits at level 0."""
        fmt = arch.paging_format()
        assert fmt is not None
        assert fmt.leaf_pa_mask(0) == 0xFFC0_0000
        assert fmt.leaf_pa_mask(1) == 0xFFFF_F000

    def test_the_stated_width_and_granule_are_accepted(self, arch: X86_32Arch) -> None:
        assert arch.paging_format(va_bits=32, page_size=4096) is not None

    def test_pae_declines_rather_than_approximating(self, arch: X86_32Arch) -> None:
        """PagingFormat cannot express 2/9/9, so PAE must answer None."""
        assert arch.paging_format(pae=True) is None
        assert arch.paging_format(va_bits=32, pae=True) is None

    def test_an_unstated_pae_flag_reads_as_non_pae(self, arch: X86_32Arch) -> None:
        assert arch.paging_format(pae=None) is not None
        assert arch.paging_format(pae=False) is not None

    @pytest.mark.parametrize("page_size", [16384, 65536, 2 * 1024 * 1024])
    def test_a_granule_this_file_does_not_model_declines(
        self, arch: X86_32Arch, page_size: int
    ) -> None:
        assert arch.paging_format(page_size=page_size) is None

    @pytest.mark.parametrize("va_bits", [39, 48, 52, 57])
    def test_a_width_this_file_does_not_model_declines(
        self, arch: X86_32Arch, va_bits: int
    ) -> None:
        assert arch.paging_format(va_bits=va_bits) is None


def _write_two_level_hierarchy(path: Path) -> None:
    """Build a real non-PAE hierarchy: one 4 MiB leaf and one 4 KiB entry.

    Laid out so both leaf shapes the format claims are exercised by a walk:

    * PGD at physical 0x1000.
    * PGD[0x300] (VA 0xC0000000): present + ``PS``, output 0x00400000 -- the
      4 MiB leaf the kernel's own linear map is built from.
    * PGD[0x340] (VA 0xD0000000): present, points at a page table at 0x2000.
    * PT[1] (VA 0xD0001000): present, output 0x00600000.
    * PGD[0x380] (VA 0xE0000000): absent, so the walk must decline.
    """
    with path.open("wb") as handle:
        handle.truncate(0x0080_0000)
        handle.seek(0x1000 + 0x300 * 4)
        handle.write(struct.pack("<I", 0x0040_0000 | 0x83))
        handle.seek(0x1000 + 0x340 * 4)
        handle.write(struct.pack("<I", 0x0000_2000 | 0x01))
        handle.seek(0x1000 + 0x380 * 4)
        handle.write(struct.pack("<I", 0x0070_0000 | 0x80))  # PS set, not present
        handle.seek(0x2000 + 1 * 4)
        handle.write(struct.pack("<I", 0x0060_0000 | 0x01))


class TestThePagingFormatWalks:
    """The format driven through the repo's own unmodified walker."""

    @pytest.fixture
    def walker(self, arch: X86_32Arch, tmp_path: Path) -> Iterator[PageTableWalker]:
        image = tmp_path / "i386.raw"
        _write_two_level_hierarchy(image)
        fmt = arch.paging_format()
        assert fmt is not None
        with MemoryDump(image) as dump:
            yield PageTableWalker(
                dump=dump,
                fmt=fmt,
                pgd_phys=0x1000,
                endian=arch.endianness.value,
            )

    def test_a_four_megabyte_leaf_supplies_the_low_twenty_two_bits(
        self, walker: PageTableWalker
    ) -> None:
        assert walker.walk(0xC000_1234) == 0x0040_1234
        assert walker.walk(0xC03F_FFFF) == 0x007F_FFFF

    def test_a_four_kilobyte_entry_supplies_the_low_twelve_bits(
        self, walker: PageTableWalker
    ) -> None:
        assert walker.walk(0xD000_1ABC) == 0x0060_0ABC

    def test_an_absent_directory_entry_declines(self, walker: PageTableWalker) -> None:
        assert walker.walk(0xE000_0000) is None

    def test_an_absent_table_entry_declines(self, walker: PageTableWalker) -> None:
        assert walker.walk(0xD002_0000) is None

    def test_the_self_test_passes_on_a_mapping_known_by_other_means(
        self, walker: PageTableWalker
    ) -> None:
        assert walker.self_test(0xC000_1234, 0x0040_1234) is True

    def test_the_self_test_fails_on_a_wrong_expectation(self, walker: PageTableWalker) -> None:
        assert walker.self_test(0xC000_1234, 0x0050_1234) is False


class TestTheLinearMapBase:
    """``PAGE_OFFSET``, which i386 does not randomise."""

    def test_it_is_the_three_gigabyte_split(self, arch: X86_32Arch) -> None:
        assert arch.default_linear_map_base() == PAGE_OFFSET

    def test_the_one_modelled_width_answers(self, arch: X86_32Arch) -> None:
        assert arch.default_linear_map_base(va_bits=32) == PAGE_OFFSET

    @pytest.mark.parametrize("va_bits", [39, 48, 57])
    def test_an_unmodelled_width_declines(self, arch: X86_32Arch, va_bits: int) -> None:
        assert arch.default_linear_map_base(va_bits=va_bits) is None


class TestTheImageDelta:
    """The image lives in the linear map, so the delta does not move with the base."""

    def test_the_two_measured_load_bases_give_the_same_delta(self, arch: X86_32Arch) -> None:
        victoria = arch.image_delta_from_phys_base(0x0010_0000)
        debian32 = arch.image_delta_from_phys_base(0x0500_0000)
        assert victoria == debian32 == PAGE_OFFSET

    def test_the_delta_reproduces_each_measured_text_address(self, arch: X86_32Arch) -> None:
        for phys_base, text_va in ((0x0010_0000, 0xC010_0000), (0x0500_0000, 0xC500_0000)):
            delta = arch.image_delta_from_phys_base(phys_base)
            assert delta is not None
            assert phys_base + delta == text_va

    def test_it_agrees_with_the_linear_map_base(self, arch: X86_32Arch) -> None:
        """The two answers are the same constant here, unlike on x86_64."""
        assert arch.image_delta_from_phys_base(0) == arch.default_linear_map_base()


class TestTheFixedImageDelta:
    """The delta the carve may use with no note, no banner and no load base."""

    def test_it_is_page_offset(self, arch: X86_32Arch) -> None:
        assert arch.fixed_image_delta == PAGE_OFFSET

    def test_it_agrees_with_every_load_base_reading(self, arch: X86_32Arch) -> None:
        for phys_base in (0x0010_0000, 0x0500_0000):
            assert arch.image_delta_from_phys_base(phys_base) == arch.fixed_image_delta


class TestTheKimageBases:
    """Two link bases, and the alignment that separates them."""

    def test_both_observed_link_bases_are_declared(self, arch: X86_32Arch) -> None:
        assert arch.kimage_vaddr_candidates == (0xC010_0000, 0xC100_0000)

    def test_default_stext_is_the_modern_sixteen_megabyte_convention(
        self, arch: X86_32Arch
    ) -> None:
        assert arch.default_stext == 0xC100_0000

    def test_a_modern_release_offers_the_sixteen_megabyte_base_alone(
        self, arch: X86_32Arch
    ) -> None:
        """4.19 and 6.1 were both measured at 0xC1000000; nothing else is offered.

        This is the whole point of the gate. Before it, the scanner path --
        which has no observed ``_text`` to run the alignment test against --
        took the first declared candidate, so a 0xC1000000-linked kernel was
        based at 0xC0100000 and every symbol came out 15 MiB low.
        """
        for release in ("4.19.0-12-686", "6.1.0-50-686-pae", "6.12.0"):
            assert arch.select_kimage_vaddr_candidates(release) == (0xC100_0000,)

    def test_a_modern_release_never_offers_the_one_megabyte_base(
        self, arch: X86_32Arch
    ) -> None:
        """The 15 MiB-low reading is not merely deprioritised, it is gone."""
        assert 0xC010_0000 not in arch.select_kimage_vaddr_candidates(
            "4.19.0-12-686"
        )

    def test_a_release_below_the_measured_floor_keeps_both_candidates(
        self, arch: X86_32Arch
    ) -> None:
        """The corpus dates the change only to somewhere in (2.6, 4.19].

        CONFIG_PHYSICAL_START is a build choice, so inside that decade-wide gap
        the release carries no information and the pre-gate answer stands.
        """
        for release in ("2.6.26-2-686", "3.16.0-4-686-pae", "4.9.0-8-686"):
            assert arch.select_kimage_vaddr_candidates(release) == (
                0xC010_0000,
                0xC100_0000,
            )

    def test_an_unreadable_release_falls_back_rather_than_declining(
        self, arch: X86_32Arch
    ) -> None:
        """Unlike arm64, an unknown release must not fail closed here.

        `KallsymsScanner` passes "" when the banner carried no version. On
        arm64 the fallback is itself the defect; here it is the behaviour i386
        has always had, so falling back costs nothing that was ever right.
        """
        for release in ("", "not-a-version"):
            assert arch.select_kimage_vaddr_candidates(release) == (
                0xC010_0000,
                0xC100_0000,
            )

    def test_the_gate_agrees_with_default_stext(self, arch: X86_32Arch) -> None:
        """One "modern convention", not two that could drift apart."""
        assert arch.select_kimage_vaddr_candidates("4.19.0-12-686") == (
            arch.default_stext,
        )

    def test_the_gate_never_invents_a_base(self, arch: X86_32Arch) -> None:
        for release in ("", "2.6.26-2-686", "4.19.0-12-686", "6.1.0-50-686-pae"):
            offered = arch.select_kimage_vaddr_candidates(release)
            assert offered
            assert set(offered) <= set(arch.kimage_vaddr_candidates)

    def test_resolve_kimage_still_sweeps_both_bases_on_a_modern_release(
        self, arch: X86_32Arch
    ) -> None:
        """The gate narrows the scanner's guesswork, not a measured reading.

        A 4.19-era kernel genuinely built at CONFIG_PHYSICAL_START=0x100000
        publishes a ``_text`` that says so, and `resolve_kimage` must believe
        it rather than the release.
        """
        reading = arch.resolve_kimage(
            {"_text": 0xC010_0000}, kernel_version="4.19.0-12-686"
        )
        assert reading is not None
        assert (reading.kaslr_shift, reading.kimage_vaddr) == (0, 0xC010_0000)

    def test_kaslr_alignment_is_two_megabytes(self, arch: X86_32Arch) -> None:
        assert arch.kaslr_alignment == 2 * 1024 * 1024

    def test_the_alignment_is_what_separates_the_two_candidates(self, arch: X86_32Arch) -> None:
        """Only the true base yields a 2 MB-aligned displacement for debian32.

        At a 1 MB granule both readings would be admissible and the
        smallest-shift rule would prefer the wrong, larger one.
        """
        running_text = DEBIAN32_RUNNING_SYMBOLS["_text"]
        low, high = arch.kimage_vaddr_candidates
        assert (running_text - low) % arch.kaslr_alignment != 0
        assert (running_text - high) % arch.kaslr_alignment == 0


class TestTheKaslrResolution:
    """Both measured kernels resolve, each to its own base."""

    def test_the_non_kaslr_kernel_resolves_to_the_old_base(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr(VICTORIA_SYMBOLS) == (0, 0xC010_0000)

    def test_the_unshifted_modern_kernel_resolves_to_the_new_base(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr(DEBIAN32_LINK_SYMBOLS) == (0, 0xC100_0000)

    def test_the_shifted_kernel_recovers_its_measured_shift(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr(DEBIAN32_RUNNING_SYMBOLS) == (
            DEBIAN32_KASLR_SHIFT,
            0xC100_0000,
        )

    def test_the_reading_infers_no_address_width(self, arch: X86_32Arch) -> None:
        """One width on this architecture, so choosing a base says nothing."""
        reading = arch.resolve_kimage(DEBIAN32_RUNNING_SYMBOLS)
        assert reading is not None
        assert reading.va_bits is None

    def test_text_is_preferred_over_stext(self, arch: X86_32Arch) -> None:
        """On 2.6.26 ``_stext`` is 0x10e8 above the base and would be rejected."""
        assert arch.resolve_kaslr({"_stext": 0xC010_10E8}) is None
        assert arch.resolve_kaslr(VICTORIA_SYMBOLS) == (0, 0xC010_0000)

    def test_a_stext_only_table_still_resolves_where_it_can(self, arch: X86_32Arch) -> None:
        """The CONFIG_KALLSYMS_ALL=n shape: 4.19 has ``_stext == _text``."""
        assert arch.resolve_kaslr({"_stext": 0xC500_0000}) == (
            DEBIAN32_KASLR_SHIFT,
            0xC100_0000,
        )

    def test_a_table_with_neither_name_declines(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr({"init_task": 0xC188_9380}) is None
        assert arch.resolve_kimage({"init_task": 0xC188_9380}) is None

    def test_an_address_below_every_candidate_declines(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr({"_text": 0xC000_0000}) is None

    def test_an_unaligned_displacement_declines(self, arch: X86_32Arch) -> None:
        assert arch.resolve_kaslr({"_text": 0xC100_1000}) is None

    def test_the_smallest_admissible_shift_wins(self, arch: X86_32Arch) -> None:
        """0xc1000000 is 0x00F00000 above the low base and 0 above the high one."""
        assert arch.resolve_kaslr({"_text": 0xC100_0000}) == (0, 0xC100_0000)

    def test_the_release_is_accepted_and_changes_nothing(self, arch: X86_32Arch) -> None:
        with_release = arch.resolve_kaslr(DEBIAN32_RUNNING_SYMBOLS, kernel_version="4.19.0-12-686")
        assert with_release == arch.resolve_kaslr(DEBIAN32_RUNNING_SYMBOLS)


class TestTheInapplicableRequiredSymbols:
    """Five names, and the sixth arm64 excuses that i386 must not."""

    def test_it_is_exactly_the_five_measured_names(self, arch: X86_32Arch) -> None:
        assert arch.inapplicable_required_symbols == frozenset(
            {
                "init_top_pgt",
                "init_level4_pgt",
                "page_offset_base",
                "vmalloc_base",
                "vmemmap_base",
            }
        )

    def test_idt_table_is_not_excused_because_i386_links_it(self, arch: X86_32Arch) -> None:
        """``c036c000`` on 2.6.26 and ``c1a11000`` on 4.19 -- excusing it would
        turn a missed recovery into an architectural absence."""
        assert "idt_table" not in arch.inapplicable_required_symbols

    def test_swapper_pg_dir_is_not_excused_because_i386_links_it(self, arch: X86_32Arch) -> None:
        assert "swapper_pg_dir" not in arch.inapplicable_required_symbols

    @pytest.mark.parametrize("name", ["prb", "vmap_nodes", "nr_vmap_nodes"])
    def test_a_release_absence_is_not_excused_as_an_architectural_one(
        self, arch: X86_32Arch, name: str
    ) -> None:
        """Absent from both old i386 maps, but a modern i386 kernel links them."""
        assert name not in arch.inapplicable_required_symbols

    def test_every_excused_name_is_one_volatility_asks_for(self, arch: X86_32Arch) -> None:
        assert arch.inapplicable_required_symbols <= set(VOL3_REQUIRED_SYMBOLS)

    def test_it_is_five_where_arm64_is_six(self, arch: X86_32Arch) -> None:
        from pakunoda.arch.aarch64 import AArch64Arch

        arm64 = AArch64Arch().inapplicable_required_symbols
        assert len(arch.inapplicable_required_symbols) == 5
        assert arm64 - arch.inapplicable_required_symbols == {"idt_table"}


class TestTheSymbolAliases:
    """``swapper_pg_dir`` is a real linked symbol here, so nothing is aliased."""

    def test_nothing_is_aliased(self, arch: X86_32Arch) -> None:
        assert dict(arch.required_symbol_aliases) == {}

    def test_it_does_not_borrow_the_x86_64_dtb_alias(self, arch: X86_32Arch) -> None:
        assert "swapper_pg_dir" not in arch.required_symbol_aliases


class TestTheCapabilityGaps:
    """What the profile may now claim, and what it still must caveat."""

    def test_the_page_table_walk_is_no_longer_a_gap(self, arch: X86_32Arch) -> None:
        assert Capability.PAGE_TABLE_WALK not in arch.capability_gaps()

    def test_the_linear_map_base_is_no_longer_a_gap(self, arch: X86_32Arch) -> None:
        assert Capability.LINEAR_MAP_BASE not in arch.capability_gaps()

    def test_the_linear_map_window_is_no_longer_a_gap(self, arch: X86_32Arch) -> None:
        """Closed by a measured window, not by widening one.

        `linear_map_va_range` publishes the *lowest* ``high_memory`` this
        corpus measured rather than the union of the two, which is the rule
        `ArchDefinition.kernel_image_va_range` states for an undecidable
        window. See `TestTheLinearMapWindow` for what that costs.
        """
        assert Capability.LINEAR_MAP_WINDOW not in arch.capability_gaps()

    def test_a_non_pae_kernel_now_has_no_gaps_at_all(self, arch: X86_32Arch) -> None:
        assert arch.capability_gaps() == frozenset()

    def test_an_unmodelled_width_reopens_every_gap(self, arch: X86_32Arch) -> None:
        """A width this file does not model declines all four, not some.

        `paging_format`, `default_linear_map_base`, `linear_map_va_range` and
        `kernel_image_va_range` each gate on 32 bits, so a 48-bit claim leaves
        nothing answerable rather than answering three questions from a layout
        that does not exist.
        """
        assert arch.capability_gaps(va_bits=48) == frozenset(Capability)


class TestThePaeDeclineIsVisible:
    """`paging_format` declining PAE is worth nothing if nobody is told.

    `PagingFormat` carries one ``index_bits`` for every level and PAE needs 2
    at the PDPT and 9 at each level below, with 8-byte descriptors instead of
    4, so the format cannot be stated and `paging_format` returns None. Until
    `capability_gaps` could see that, the decline was invisible: a PAE dump
    reported an empty gap set and the operator read no caveat, which is the
    fail-open shape the whole `Capability` enum exists to remove.

    Measured on ``debian-12_6.1.0-50-686-pae`` (Debian 12, ``CONFIG_X86_PAE=y``
    with ``CONFIG_HIGHMEM64G=y``, KASLR shift ``0x8000000``): the non-PAE
    two-level walk declines on 8 of 8 symbols and `PageTableWalker.self_test`
    is False, while a 2/9/9/12 walk with 8-byte descriptors resolves
    ``linux_banner`` exactly.
    """

    #: The real banner of that image, verbatim.
    PAE_BANNER = (
        "Linux version 6.1.0-50-686-pae (debian-kernel@lists.debian.org) "
        "(gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0, GNU ld (GNU Binutils for "
        "Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.176-1 (2026-07-02)"
    )

    #: The 4.19 image's banner, the non-PAE control on the same distro.
    NON_PAE_BANNER = (
        "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
        "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1"
    )

    def test_a_pae_instance_declines_the_format(self) -> None:
        assert X86_32Arch(pae=True).paging_format() is None

    def test_a_pae_instance_publishes_the_walk_gap_with_no_arguments(self) -> None:
        """Argument-free, because that is how the caveat actually reaches an operator.

        `arch.evidence.resolve_architecture` calls `capability_gaps()` with
        nothing, so an instance that could not carry the PAE reading would
        publish no caveat however well `paging_format` declined.
        """
        assert X86_32Arch(pae=True).capability_gaps() == frozenset({Capability.PAGE_TABLE_WALK})

    def test_the_argument_overrides_a_singleton_that_does_not_know(self, arch: X86_32Arch) -> None:
        """The escape hatch for a caller that learns PAE after choosing an instance."""
        assert arch.pae is None
        assert Capability.PAGE_TABLE_WALK in arch.capability_gaps(pae=True)
        assert arch.paging_format(pae=True) is None

    def test_the_argument_beats_the_instance_in_both_directions(self) -> None:
        """Later and more specific wins, so the two readings cannot deadlock."""
        assert X86_32Arch(pae=True).paging_format(pae=False) is not None
        assert X86_32Arch(pae=False).paging_format(pae=True) is None

    def test_the_gap_set_never_disagrees_with_the_format(self) -> None:
        """The regression that made `capability_gaps` re-derive rather than add.

        Delegating the walk probe to `super` and only ever adding to its answer
        left ``X86_32Arch(pae=True).capability_gaps(pae=False)`` reporting a
        gap while ``paging_format(pae=False)`` handed back a usable format --
        the two views of one fact disagreeing, which is the failure this whole
        override exists to prevent. Asserted over every instance/argument pair
        rather than the one that broke.
        """
        for instance_pae in (None, True, False):
            arch = X86_32Arch(pae=instance_pae)
            for argument_pae in (None, True, False):
                declined = arch.paging_format(pae=argument_pae) is None
                gapped = Capability.PAGE_TABLE_WALK in arch.capability_gaps(pae=argument_pae)
                assert declined == gapped, (instance_pae, argument_pae)

    def test_the_repr_distinguishes_the_two_instances(self, arch: X86_32Arch) -> None:
        """They differ only in `pae`, so the base repr printed them identically."""
        assert "pae" not in repr(arch)
        assert repr(X86_32Arch(pae=True)).endswith(", pae=True)")
        assert repr(X86_32Arch(pae=False)).endswith(", pae=False)")
        assert repr(X86_32Arch(pae=True)) != repr(arch)

    def test_non_pae_is_untouched_by_the_new_parameter(self, arch: X86_32Arch) -> None:
        assert arch.capability_gaps(pae=False) == frozenset()
        assert arch.capability_gaps(pae=None) == frozenset()

    def test_the_real_pae_banner_reaches_the_gap_through_the_flavour(self) -> None:
        """End to end, from the image's own bytes rather than a hand-passed flag.

        The Debian flavour token *is* the PAE determination -- ``686-pae``
        against ``686`` -- and `arch.detection` reads it off the same release
        component it reads the architecture from.
        """
        from pakunoda.arch.detection import read_banner_arch

        reading = read_banner_arch(self.PAE_BANNER)
        assert reading.arch is get_arch("x86_32")
        assert reading.pae is True
        configured = reading.configured_arch
        assert configured is not None
        assert configured.capability_gaps() == frozenset({Capability.PAGE_TABLE_WALK})

    #: Release tokens against the PAE reading their flavour states. The three
    #: values are three states: True is PAE, False is an i386 kernel positively
    #: read as non-PAE, None is a banner that said nothing about paging.
    FLAVOUR_READINGS = [
        ("6.1.0-50-686-pae", True, "the Debian 12 PAE image"),
        ("4.19.0-12-686", False, "the corpus non-PAE i386 image"),
        ("2.6.26-2-686", False, "the pre-KASLR corpus i386 image"),
        ("3.2.0-4-686-bigmem", True, "wheezy's old name for the same config"),
        ("2.6.32-5-486-pae", True, "the 486 family takes the suffix too"),
        ("6.1.0-28-amd64", None, "x86-64 has not said its kernel is non-PAE"),
        ("6.1.0-28-arm64", None, "nor has aarch64"),
        ("6.14.0-37-generic", None, "Ubuntu names no flavour this table knows"),
        ("5.10.0-armmp-lpae", None, "ends in a component containing 'pae', is ARM"),
        ("4.4.0-686-generic", None, "ABI 686, flavour generic -- names nothing"),
    ]

    @pytest.mark.parametrize(("release", "expected", "why"), FLAVOUR_READINGS)
    def test_the_flavour_reading_is_three_valued(
        self, release: str, expected: bool | None, why: str
    ) -> None:
        """``5.10.0-armmp-lpae`` is the decoy that makes this position-anchored.

        A loose search for a ``pae`` token in the release would read that ARM
        kernel as a PAE i386 one. The reading walks the same components
        `_release_flavour_arch` walks and answers only off a component one of
        the two flavour tables recognises.
        """
        from pakunoda.arch.detection import read_banner_arch

        banner = f"Linux version {release} (debian-kernel@lists.debian.org) #1 SMP"
        assert read_banner_arch(banner).pae is expected, why

    def test_the_non_pae_banner_of_the_same_distro_reaches_no_gap(self) -> None:
        from pakunoda.arch.detection import read_banner_arch

        reading = read_banner_arch(self.NON_PAE_BANNER)
        assert reading.pae is False
        configured = reading.configured_arch
        assert configured is not None
        assert configured is reading.arch
        assert configured.capability_gaps() == frozenset()


class TestTheLinearMapWindow:
    """``PAGE_OFFSET`` to the lowest ``high_memory`` measured, and why not wider.

    ``high_memory`` is ``PAGE_OFFSET + min(RAM, MAXMEM)`` and was read out of
    both images at the address their ``System.map`` gives the variable:
    ``0xcfff0000`` on ``victoria`` (256 MB, ``max_low_pfn == max_pfn ==
    0xfff0``, no highmem) and ``0xf6bfe000`` on ``debian32`` (``max_low_pfn
    0x36bfe`` against ``max_pfn 0xdfff0``, so ``CONFIG_HIGHMEM`` is live). 640
    MiB apart on one architecture, which is why no exact window exists.
    """

    def test_it_runs_from_page_offset_to_the_lowest_measured_high_memory(
        self, arch: X86_32Arch
    ) -> None:
        assert arch.linear_map_va_range() == (0xC000_0000, 0xCFFE_FFFF)

    def test_the_floor_is_shared_with_the_linear_map_base(self, arch: X86_32Arch) -> None:
        """One constant, so the window and the delta cannot drift apart."""
        window = arch.linear_map_va_range()
        assert window is not None
        assert window[0] == arch.default_linear_map_base()

    def test_it_refuses_the_naive_ceiling_that_swallows_vmalloc(self, arch: X86_32Arch) -> None:
        """``0xf7400000`` walks to ``0xdfff0000``; the linear delta claims 0x37400000.

        A window drawn to ``0xf7ffffff`` -- just under vmalloc on ``debian32``
        -- would answer that address by subtraction and be wrong by 2.5 GB. The
        hazard band such a window opens is 20 MiB on ``debian32`` and 640 MiB
        on ``victoria``.
        """
        window = arch.linear_map_va_range()
        assert window is not None
        assert not window[0] <= 0xF740_0000 <= window[1]
        assert not window[0] <= 0xF6BF_E000 <= window[1]

    def test_the_band_it_does_publish_is_lowmem_on_both_images(self, arch: X86_32Arch) -> None:
        """Which is what makes it a narrowing rather than a guess.

        Every address in the published window is below ``high_memory`` on both
        measured machines, so LINEAR is the correct label for all of it on
        both. ``debian32``'s 640 MiB of lowmem *above* the ceiling fails closed
        instead: it classifies VMALLOC and is answered by the verified walk or
        declined, never by arithmetic.
        """
        window = arch.linear_map_va_range()
        assert window is not None
        assert window[1] < 0xCFFF_0000, "below victoria's high_memory"
        assert window[1] < 0xF6BF_E000, "below debian32's high_memory"

    def test_an_unmodelled_width_declines(self, arch: X86_32Arch) -> None:
        assert arch.linear_map_va_range(va_bits=48) is None


class TestTheKernelImageWindow:
    """The image alone, not the 1 GiB kernel half the text range describes.

    The inherited default synthesised this from `kernel_text_vaddr_range`,
    which here is ``(0xc0000000, 0xffffffff)``, so
    ``is_kernel_image_va(0xd0800000)`` answered True -- and ``0xd0800000`` is
    ``victoria``'s vmalloc base, with its ``modules`` list head 2.3 MiB inside
    at ``0xd0a474c4``.
    """

    #: Every measured i386 image's running image span, link base plus shift.
    IMAGE_ADDRESSES = [
        (0xC010_0000, "victoria _text, shift 0"),
        (0xC041_F580, "victoria _end"),
        (0xC500_0000, "debian32 _text, shift 0x04000000"),
        (0xC5BA_3000, "debian32 _end"),
        (0xC900_0000, "debian-12 PAE _text, shift 0x8000000"),
        (0xC9A2_C180, "debian-12 PAE linux_banner"),
    ]

    #: Addresses measured to be module or vmalloc, never image.
    NON_IMAGE_ADDRESSES = [
        (0xD080_0000, "victoria VMALLOC_START"),
        (0xD0A4_74C4, "victoria's modules list head value"),
        (0xF8C5_D0C4, "debian32's modules list head value"),
        (0xF740_0000, "debian32 vmalloc, walks to 0xdfff0000"),
    ]

    def test_the_vmalloc_base_that_motivated_this_is_now_refused(self, arch: X86_32Arch) -> None:
        assert not arch.is_kernel_image_va(0xD080_0000)

    @pytest.mark.parametrize(("va", "why"), NON_IMAGE_ADDRESSES)
    def test_no_measured_module_or_vmalloc_address_reads_as_image(
        self, arch: X86_32Arch, va: int, why: str
    ) -> None:
        assert not arch.is_kernel_image_va(va), why

    @pytest.mark.parametrize(("va", "why"), IMAGE_ADDRESSES)
    def test_every_measured_image_address_is_accepted(
        self, arch: X86_32Arch, va: int, why: str
    ) -> None:
        """Including the KASLR'd ones, which is why the derived reach is wide.

        i386 KASLR moves the image above its link base -- 64 MiB on
        ``debian32`` and 128 MiB on the Debian 12 PAE image -- and only one
        caller in the tree supplies `image_base`, so the derived window is what
        nearly every consumer of `is_kernel_image_va` receives. A 32 MiB window
        floored at ``0xc0100000`` would refuse both kernels' entire text.
        """
        assert arch.is_kernel_image_va(va), why

    def test_it_is_a_strict_narrowing_of_the_inherited_default(self, arch: X86_32Arch) -> None:
        window = arch.kernel_image_va_range()
        assert window == (0xC010_0000, 0xCC0F_FFFF)
        text_lo, text_hi = arch.kernel_text_vaddr_range
        assert text_lo <= window[0] and window[1] < text_hi

    def test_a_measured_base_gets_the_tight_reach_and_no_kaslr_allowance(
        self, arch: X86_32Arch
    ) -> None:
        """A slide already read needs no allowance for a slide."""
        assert arch.kernel_image_va_range(image_base=0xC500_0000) == (
            0xC500_0000,
            0xC6FF_FFFF,
        )

    def test_the_floor_is_the_lowest_candidate_not_default_stext(self, arch: X86_32Arch) -> None:
        """``default_stext`` names the modern build and would refuse 2.6.26."""
        window = arch.kernel_image_va_range()
        assert window is not None
        assert window[0] == min(arch.kimage_vaddr_candidates)
        assert window[0] < arch.default_stext

    def test_an_unmodelled_width_declines(self, arch: X86_32Arch) -> None:
        assert arch.kernel_image_va_range(va_bits=48) is None


class TestTheDefaultKernelBase:
    """The second copy of the frame conflation `default_stext` closed first.

    ``kernel_text_vaddr_range[0]`` is ``PAGE_OFFSET`` here, so
    ``_text - default_kernel_base`` is the *physical load base* by construction
    and never the virtual slide. Measured: the 4.19 image reported a de-shifted
    offset of ``0x5000000`` where the true slide is ``0x4000000``, and the 16
    MiB difference put ``linux_banner`` at physical ``0x0667f160`` -- 72 zero
    bytes -- instead of ``0x0567f160``, which reads ``Linux version
    4.19.0-12-686``.
    """

    def test_it_is_an_image_base_not_page_offset(self, arch: X86_32Arch) -> None:
        assert arch.default_kernel_base == 0xC100_0000
        assert arch.default_kernel_base != arch.kernel_text_vaddr_range[0]

    def test_it_delegates_rather_than_restating_the_constant(self, arch: X86_32Arch) -> None:
        assert arch.default_kernel_base == arch.default_stext

    def test_the_measured_slide_is_recovered_not_the_load_base(self, arch: X86_32Arch) -> None:
        """``0x4000000``, and specifically not ``0x5000000``.

        The decisive bytes: with ``0x4000000`` the link address of
        ``linux_banner`` (``0xc167f160``) de-shifts to physical
        ``0x0567f160``, which carries the banner; with ``0x5000000`` it lands
        on ``0x0667f160``, which is zero.
        """
        reading = arch.resolve_kimage({"_text": 0xC500_0000})
        assert reading is not None
        assert reading.kaslr_shift == 0x0400_0000
        assert reading.kimage_vaddr == 0xC100_0000
        assert 0xC167_F160 + reading.kaslr_shift - 0xC000_0000 == 0x0567_F160


class TestTheScanRegions:
    """One region, low enough for the older kernel and high enough for the KASLR one."""

    def test_there_is_one_region_from_one_megabyte_to_two_hundred_fifty_six(
        self, arch: X86_32Arch
    ) -> None:
        regions = arch.btf_scan_regions
        assert len(regions) == 1
        assert (regions[0].start, regions[0].end) == (0x0010_0000, 0x1000_0000)

    def test_it_is_four_byte_aligned(self, arch: X86_32Arch) -> None:
        assert arch.btf_scan_regions[0].alignment == 4

    @pytest.mark.parametrize(
        ("physical", "why"),
        [
            (0x0030_0000, "victoria's kallsyms sits at roughly 3 MB"),
            (0x0500_0000, "debian32's KASLR'd load base is 80 MB"),
        ],
    )
    def test_both_measured_kernels_fall_in_the_one_region(
        self, arch: X86_32Arch, physical: int, why: str
    ) -> None:
        region = arch.btf_scan_regions[0]
        assert region.start <= physical < region.end, why

    def test_kallsyms_shares_the_region_rather_than_keeping_a_copy(self, arch: X86_32Arch) -> None:
        assert arch.kallsyms_scan_regions == arch.btf_scan_regions


class TestWhatWasLeftAlone:
    """Facts other waves own, pinned so this change cannot have moved them."""

    def test_the_kernel_text_range_is_unchanged(self, arch: X86_32Arch) -> None:
        assert arch.kernel_text_vaddr_range == (0xC000_0000, 0xFFFF_FFFF)

    def test_x86_leaves_no_device_tree(self, arch: X86_32Arch) -> None:
        assert arch.boots_from_device_tree is False

    def test_percpu_is_not_absolute_on_i386(self, arch: X86_32Arch) -> None:
        """CONFIG_KALLSYMS_ABSOLUTE_PERCPU is x86_64-only."""
        assert arch.has_absolute_percpu is False
