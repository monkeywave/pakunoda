"""The multi-ABI fixture builders, and the negative control that makes them evidence.

Every image in the twenty-five-dump validation corpus is little-endian and
every banner in it is a native x86_64 or aarch64 build, so nothing in that
corpus can distinguish a rung that reads a big-endian image *correctly* from
one that reads it *wrongly*. These fixtures are the only witness available for
that property, which puts the burden on this suite: a builder that quietly
produced byte-order-agnostic bytes would make every future big-endian test pass
without testing anything, so the byte-order claims below are asserted in both
directions -- consistent under the target order, refused under the other.
"""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import BANNER_CONSTANT_DATA_SUFFIX, KALLSYMS_TOKEN_COUNT
from pakunoda.core.memory_dump import ELFCoreFormat, MemoryDump
from pakunoda.recovery.utsname import FRAME_LEN, carve_utsname
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner
from tests.fixtures.generate_fixtures import (
    _ELF_MACHINES,
    ABI_MIPS32BE,
    ABI_MIPS64BE,
    ABI_X86_64,
    DEFAULT_ABI,
    DEFAULT_BANNER_OFFSET,
    ELF_CORE_PAYLOAD,
    SYNTHETIC_ABIS,
    SyntheticAbi,
    btf_header_is_self_consistent,
    build_synthetic_dump,
    generate_bitfield_btf,
    generate_enum_btf,
    generate_micro_dump,
    generate_minimal_btf,
    generate_struct_btf,
    make_btf_blob,
    make_btf_type,
    opposite_order,
    synthetic_abi,
    synthetic_banner,
    synthetic_btf,
    synthetic_elf_core,
    synthetic_token_index,
    synthetic_utsname,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

CONFIG = PakunodaConfig()

#: The little-endian BTF magic as a scanner searches for it, i.e. 0xEB9F
#: written low byte first. A big-endian blob must not contain this run
#: anywhere, or a little-endian scan could find it by accident and the negative
#: control would be measuring luck.
LITTLE_ENDIAN_BTF_MAGIC = b"\x9f\xeb"


def _abi_id(abi: SyntheticAbi) -> str:
    return abi.name


@pytest.fixture(params=SYNTHETIC_ABIS, ids=_abi_id)
def abi(request: pytest.FixtureRequest) -> SyntheticAbi:
    """Each synthetic ABI in turn, so a property is asserted across the whole table."""
    assert isinstance(request.param, SyntheticAbi)
    return request.param


class TestTheAbiTableSpansWhatTheCorpusCannot:
    def test_both_byte_orders_are_represented(self) -> None:
        orders = {entry.endianness for entry in SYNTHETIC_ABIS}
        assert orders == {Endianness.LITTLE, Endianness.BIG}

    def test_both_pointer_widths_are_represented(self) -> None:
        assert {entry.pointer_size for entry in SYNTHETIC_ABIS} == {4, 8}

    def test_every_combination_of_order_and_width_is_covered(self) -> None:
        combinations = {(e.endianness, e.pointer_size) for e in SYNTHETIC_ABIS}
        assert len(combinations) == 4

    def test_every_abi_name_is_one_the_architecture_registry_answers_to(self) -> None:
        # The name is the bridge between building an image and forcing the
        # pipeline to an architecture, so a typo here would silently turn a
        # cross-ABI test into a no-arch one.
        for entry in SYNTHETIC_ABIS:
            assert get_arch(entry.name) is not None, entry.name

    def test_the_declared_byte_order_matches_the_registrys(self, abi: SyntheticAbi) -> None:
        registered = get_arch(abi.name)
        assert registered is not None
        assert registered.endianness is abi.endianness

    def test_the_declared_pointer_width_matches_the_registrys(
        self, abi: SyntheticAbi
    ) -> None:
        registered = get_arch(abi.name)
        assert registered is not None
        assert registered.pointer_size == abi.pointer_size

    def test_an_abi_can_be_looked_up_by_its_canonical_name(self) -> None:
        assert synthetic_abi("mips64be") is ABI_MIPS64BE

    def test_an_unknown_name_is_refused_rather_than_defaulted(self) -> None:
        with pytest.raises(KeyError):
            synthetic_abi("riscv64")

    def test_a_nonsense_pointer_width_is_refused_at_construction(self) -> None:
        with pytest.raises(ValueError, match="pointer_size"):
            SyntheticAbi(
                name="fictional",
                endianness=Endianness.LITTLE,
                pointer_size=6,
                machine="fictional",
                gnu_triple="fictional-linux-gnu",
            )


class TestABtfHeaderReadsAsItselfOnlyUnderItsOwnByteOrder:
    def test_the_header_is_self_consistent_under_the_abis_own_order(
        self, abi: SyntheticAbi
    ) -> None:
        assert btf_header_is_self_consistent(generate_struct_btf(abi=abi), abi.endianness)

    def test_the_header_is_not_self_consistent_under_the_opposite_order(
        self, abi: SyntheticAbi
    ) -> None:
        blob = generate_struct_btf(abi=abi)
        assert not btf_header_is_self_consistent(blob, opposite_order(abi.endianness))

    def test_the_padded_blob_keeps_that_property(self, abi: SyntheticAbi) -> None:
        blob = synthetic_btf(abi)
        assert btf_header_is_self_consistent(blob, abi.endianness)
        assert not btf_header_is_self_consistent(blob, opposite_order(abi.endianness))

    def test_the_string_section_begins_exactly_where_the_types_end(
        self, abi: SyntheticAbi
    ) -> None:
        # The one relation the whole section layout turns on, asserted directly
        # rather than only through the composite predicate above.
        blob = synthetic_btf(abi)
        type_off, type_len, str_off, _ = struct.unpack_from(
            f"{abi.endianness.value}IIII", blob, 8
        )
        assert str_off == type_off + type_len

    def test_every_btf_generator_is_ordered_by_the_abi_it_was_given(
        self, abi: SyntheticAbi
    ) -> None:
        for generate in (
            generate_minimal_btf,
            generate_struct_btf,
            generate_bitfield_btf,
            generate_enum_btf,
        ):
            blob = generate(abi=abi)
            assert btf_header_is_self_consistent(blob, abi.endianness), generate.__name__


class TestASynthesisedTokenIndexIsAcceptedOnlyUnderItsOwnByteOrder:
    def test_the_table_validates_under_the_abis_own_order(self, abi: SyntheticAbi) -> None:
        index = synthetic_token_index(abi)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(
            index, 0, abi.endianness.value
        )
        assert valid

    def test_the_table_is_refused_under_the_opposite_order(
        self, abi: SyntheticAbi
    ) -> None:
        index = synthetic_token_index(abi)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(
            index, 0, opposite_order(abi.endianness).value
        )
        assert not valid

    def test_the_table_is_the_size_the_kernel_gives_it(self, abi: SyntheticAbi) -> None:
        assert len(synthetic_token_index(abi)) == KALLSYMS_TOKEN_COUNT * 2

    def test_a_step_that_would_break_the_validity_rules_is_refused(self) -> None:
        # 16 puts the last entry past 4000; the builder must not hand back a
        # table the scanner will reject for a reason the caller cannot see.
        with pytest.raises(ValueError, match="step"):
            synthetic_token_index(ABI_X86_64, step=16)


class TestTheSyntheticDumpBuilder:
    def test_the_image_opens_through_the_real_memory_dump(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{abi.name}.raw", abi)
        with MemoryDump(built.path) as dump:
            assert len(dump) == built.size

    def test_the_banner_is_readable_at_the_offset_the_builder_reports(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{abi.name}.raw", abi)
        assert built.banner_offset is not None
        expected = synthetic_banner(abi)
        with MemoryDump(built.path) as dump:
            assert dump.read(built.banner_offset, len(expected)) == expected

    def test_the_banner_scanner_finds_it_at_that_same_offset(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{abi.name}.raw", abi)
        with MemoryDump(built.path) as dump:
            hits = LinuxBannerScanner().scan(dump, get_arch(abi.name), CONFIG)
        assert [hit.offset for hit in hits] == [built.banner_offset]

    def test_the_banner_carries_the_termination_that_ranks_a_real_one(
        self, abi: SyntheticAbi
    ) -> None:
        # A version digit does not separate the true banner from its decoys;
        # only the newline before the NUL does.
        assert synthetic_banner(abi).endswith(BANNER_CONSTANT_DATA_SUFFIX)

    def test_the_banner_names_the_abis_compiler_triple(self, abi: SyntheticAbi) -> None:
        assert abi.gnu_triple.encode("ascii") in synthetic_banner(abi)

    def test_the_carved_utsname_reports_the_abis_machine_token(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{abi.name}.raw", abi)
        with MemoryDump(built.path) as dump:
            facts = carve_utsname(dump)
        assert facts.machine == abi.machine
        assert facts.release == built.release

    def test_the_utsname_record_is_one_whole_frame(self, abi: SyntheticAbi) -> None:
        assert len(synthetic_utsname(abi)) == FRAME_LEN

    def test_a_field_too_long_for_its_slot_is_refused(self) -> None:
        with pytest.raises(ValueError, match="nodename"):
            synthetic_utsname(ABI_X86_64, nodename="h" * 80)

    def test_the_btf_blob_is_reported_by_a_scanner_using_the_matching_arch(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{abi.name}.raw", abi)
        with MemoryDump(built.path) as dump:
            hits = BTFScanner().scan(dump, get_arch(abi.name), CONFIG)
        assert [hit.offset for hit in hits] == [built.btf_offset]

    def test_a_structure_is_left_out_when_its_offset_is_none(
        self, tmp_path: Path
    ) -> None:
        # The abstention paths need a banner with no BTF beside it, so omission
        # has to be expressible.
        built = build_synthetic_dump(tmp_path / "no-btf.raw", ABI_X86_64, btf_offset=None)
        assert built.btf_offset is None
        with MemoryDump(built.path) as dump:
            assert BTFScanner().scan(dump, get_arch("x86_64"), CONFIG) == []
            assert LinuxBannerScanner().scan(dump, get_arch("x86_64"), CONFIG) != []

    def test_the_caller_chooses_where_the_btf_blob_lands(self, tmp_path: Path) -> None:
        # The cascade's cheap tier is a +-4 MiB window around each banner hit,
        # so a test must be able to put the blob outside it.
        far = DEFAULT_BANNER_OFFSET + 8 * 1024 * 1024
        built = build_synthetic_dump(tmp_path / "far.raw", ABI_X86_64, btf_offset=far)
        assert built.banner_offset is not None
        assert abs(far - built.banner_offset) > 4 * 1024 * 1024
        with MemoryDump(built.path) as dump:
            hits = BTFScanner().scan(dump, get_arch("x86_64"), CONFIG)
        assert [hit.offset for hit in hits] == [far]

    def test_the_image_is_sparse_rather_than_megabytes_of_zeros(
        self, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / "sparse.raw", ABI_X86_64)
        allocated = built.path.stat().st_blocks * 512
        assert built.path.stat().st_size == built.size
        assert allocated < built.size // 4

    def test_overlapping_structures_are_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="overlaps"):
            build_synthetic_dump(
                tmp_path / "clash.raw",
                ABI_X86_64,
                banner_offset=0x1000,
                btf_offset=0x1010,
            )

    def test_a_structure_running_past_the_end_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="cannot hold"):
            build_synthetic_dump(
                tmp_path / "short.raw", ABI_X86_64, size=0x10_0000
            )


#: The psABI ``e_machine`` number for each synthetic ABI, written out by hand.
#: Deliberately *not* imported from `pakunoda.arch.detection`: that table is
#: what the ELF rung reads, so sourcing the expectation from it would make
#: every assertion below an identity that a wrong number satisfies too.
EXPECTED_E_MACHINE = {
    "x86_64": 62,
    "x86_32": 3,
    "aarch64": 183,
    "mips32be": 8,
    "mips64be": 8,
}


class TestTheSyntheticElfCoreStatesItsAbiInItsHeader:
    """The one fixture whose whole content is a claim about an ABI.

    `synthetic_elf_core` writes no banner, no BTF and no utsname -- its bytes
    are an ELF header and a zeroed PT_LOAD -- so if the header did not state
    the ABI it was built for, the fixture would carry no evidence at all and
    every test built on it would pass vacuously.
    """

    def _ident(self, abi: SyntheticAbi) -> bytes:
        return synthetic_elf_core(abi)[:16]

    def test_the_magic_and_version_are_a_well_formed_e_ident(
        self, abi: SyntheticAbi
    ) -> None:
        ident = self._ident(abi)
        assert ident[:4] == b"\x7fELF"
        assert ident[6] == 1  # EI_VERSION
        assert ident[7:] == bytes(9)  # EI_OSABI onward, all padding today

    def test_ei_class_states_the_abis_pointer_width(self, abi: SyntheticAbi) -> None:
        assert self._ident(abi)[4] == (2 if abi.pointer_size == 8 else 1)

    def test_ei_data_states_the_abis_byte_order(self, abi: SyntheticAbi) -> None:
        assert self._ident(abi)[5] == (2 if abi.endianness is Endianness.BIG else 1)

    def test_e_machine_is_the_psabi_number_for_that_abi(
        self, abi: SyntheticAbi
    ) -> None:
        core = synthetic_elf_core(abi)
        # e_type then e_machine, both 16-bit, read in the ABI's own order --
        # which is itself part of what is under test: a header packed in the
        # wrong order would not read back as ET_CORE here.
        e_type, e_machine = struct.unpack(
            f"{abi.endianness.value}HH", core[16:20]
        )
        assert e_type == 4  # ET_CORE
        assert e_machine == EXPECTED_E_MACHINE[abi.name]

    def test_the_two_mips_variants_are_indistinguishable_by_e_machine_alone(
        self,
    ) -> None:
        # The reason `ei_class` and `ei_data` have to be right: EM_MIPS is one
        # number for a 32-bit and a 64-bit big-endian kernel alike.
        assert EXPECTED_E_MACHINE["mips32be"] == EXPECTED_E_MACHINE["mips64be"]
        assert self._ident(ABI_MIPS32BE)[4] != self._ident(ABI_MIPS64BE)[4]

    def test_the_core_opens_as_an_elf_core_through_the_real_memory_dump(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """And maps its payload, which `isinstance` alone does not establish.

        The format is chosen from ``e_ident`` alone, so the class assertion
        passes on a core whose program header is nonsense. Measured: writing the
        ELF32 program header in the 64-bit field order -- the ``p_flags`` move
        this builder's own comment calls out -- leaves `physical_ranges()`
        **empty**, and every test in these two files still passed. So does
        zeroing ``p_filesz``/``p_memsz`` at either width. The range assertion is
        what makes those two mutations fail, and it pins the docstring's claim
        that both-zero addresses keep `ELFCoreFormat` on its ``p_paddr`` path:
        an anchored core would report the segment somewhere other than zero.
        """
        path = tmp_path / f"{abi.name}.core"
        path.write_bytes(synthetic_elf_core(abi))
        with MemoryDump(path) as dump:
            assert isinstance(dump.format, ELFCoreFormat)
            assert dump.format.physical_ranges() == [(0, ELF_CORE_PAYLOAD)]

    def test_the_payload_size_the_caller_asks_for_is_the_size_it_gets(
        self, abi: SyntheticAbi
    ) -> None:
        smaller = synthetic_elf_core(abi, payload=0x1000)
        assert len(synthetic_elf_core(abi)) - len(smaller) == ELF_CORE_PAYLOAD - 0x1000

    def test_every_synthetic_abi_has_an_e_machine_and_no_others_do(self) -> None:
        # A sixth ABI appended to SYNTHETIC_ABIS currently raises KeyError from
        # inside the fixture builder, at whichever test happens to reach it
        # first. This guard turns that into a named failure here instead.
        assert set(_ELF_MACHINES) == {a.name for a in SYNTHETIC_ABIS}
        assert set(EXPECTED_E_MACHINE) == {a.name for a in SYNTHETIC_ABIS}


class TestTheBigEndianNegativeControl:
    """A big-endian image forced to x86_64 must yield nothing byte-order-bearing.

    Without this the whole big-endian fixture set is decorative: banner and
    utsname are plain text and carry no byte order at all, so a big-endian test
    that only inspects those two passes on a little-endian reader and proves
    nothing about the cascade.
    """

    @pytest.fixture(params=(ABI_MIPS32BE, ABI_MIPS64BE), ids=_abi_id)
    def big_endian(self, request: pytest.FixtureRequest) -> SyntheticAbi:
        assert isinstance(request.param, SyntheticAbi)
        return request.param

    def test_the_forced_arch_would_have_looked_where_the_blob_was_planted(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        # Non-vacuity: if x86_64's BTF scan regions excluded the offset, the
        # empty result below would be region coverage rather than byte order.
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        forced = get_arch("x86_64")
        assert forced is not None
        assert built.btf_offset is not None
        assert any(
            region.start <= built.btf_offset < region.end
            for region in forced.btf_scan_regions
        )

    def test_no_btf_is_found_when_the_image_is_read_as_x86_64(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        with MemoryDump(built.path) as dump:
            assert BTFScanner().scan(dump, get_arch("x86_64"), CONFIG) == []

    def test_the_little_endian_magic_occurs_nowhere_in_the_image(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        # The scan above searches for this two-byte run. Proving it is absent
        # rules out the other way that test could pass -- a match found and
        # then rejected by header validation, which would leave the negative
        # control resting on a validator rather than on the magic itself.
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        assert LITTLE_ENDIAN_BTF_MAGIC not in built.path.read_bytes()

    def test_no_token_index_validates_when_the_image_is_read_as_little_endian(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        assert built.token_index_offset is not None
        with MemoryDump(built.path) as dump:
            index = dump.read(built.token_index_offset, KALLSYMS_TOKEN_COUNT * 2)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(index, 0, "<")
        assert not valid

    def test_the_banner_stays_readable_in_the_very_same_image(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        # The other half of the control: the image is not simply unreadable.
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        with MemoryDump(built.path) as dump:
            hits = LinuxBannerScanner().scan(dump, get_arch("x86_64"), CONFIG)
        assert [hit.offset for hit in hits] == [built.banner_offset]

    def test_the_utsname_stays_readable_in_the_very_same_image(
        self, big_endian: SyntheticAbi, tmp_path: Path
    ) -> None:
        built = build_synthetic_dump(tmp_path / f"{big_endian.name}.raw", big_endian)
        with MemoryDump(built.path) as dump:
            facts = carve_utsname(dump)
        assert facts.machine == big_endian.machine


class TestTheExistingGeneratorsAreUnchangedWithoutAnAbi:
    """Other suites call these with their old signatures and must see old bytes."""

    #: sha256 of each generator's output at commit `daf39e1`, before the ABI
    #: parameter existed. Pinned rather than recomputed so a byte-order
    #: regression in the default path fails here instead of somewhere downstream.
    DIGESTS = {
        "generate_minimal_btf": (
            "24d02eaddcd032ce9b2fbaa972588be541cf505f6b19bebe32a346a37dc6a887"
        ),
        "generate_struct_btf": (
            "17a28f578ef67bdf8531d3e29af95e5f49e16ecc8d909e92631ff10832928b41"
        ),
        "generate_bitfield_btf": (
            "d6f735332774c8d102c0c37dac6f3e6d308a3596ce5d53cbd9405a30d3779942"
        ),
        "generate_enum_btf": (
            "cfaca7424818382678d87d2039a291bad92b7bb2f6f0c1cb5b8f2bec7be56ed1"
        ),
        "generate_micro_dump": (
            "42f8075bcabb0977df811ff3abd8492627750e49f6de52a85875b5fb05f14ccd"
        ),
    }

    @pytest.mark.parametrize(
        "generate",
        (
            generate_minimal_btf,
            generate_struct_btf,
            generate_bitfield_btf,
            generate_enum_btf,
            generate_micro_dump,
        ),
        ids=lambda fn: str(fn.__name__),
    )
    def test_the_output_matches_the_bytes_recorded_before_parametrisation(
        self, generate: Callable[[], bytes]
    ) -> None:
        digest = hashlib.sha256(generate()).hexdigest()
        assert digest == self.DIGESTS[generate.__name__]

    def test_make_btf_type_still_packs_little_endian_by_default(self) -> None:
        # Re-derived rather than digested, so the expectation reads as the
        # layout it is asserting.
        info = (2 & 0xFFFF) | ((4 & 0x1F) << 24) | (1 << 31)
        assert make_btf_type(1, 4, 2, 8, 1) == struct.pack("<III", 1, info, 8)

    def test_make_btf_blob_still_packs_little_endian_by_default(self) -> None:
        types, strings = b"\x01\x02\x03\x04", b"\x00name\x00"
        header = struct.pack(
            "<HBBI IIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(strings)
        )
        assert make_btf_blob(types, strings) == header + types + strings

    def test_the_default_abi_is_the_little_endian_x86_64_one(self) -> None:
        assert DEFAULT_ABI is ABI_X86_64
        assert DEFAULT_ABI.endianness is Endianness.LITTLE

    def test_passing_the_default_abi_explicitly_changes_nothing(self) -> None:
        assert generate_struct_btf() == generate_struct_btf(abi=DEFAULT_ABI)
        assert make_btf_type(1, 4, 2, 8) == make_btf_type(1, 4, 2, 8, abi=DEFAULT_ABI)
