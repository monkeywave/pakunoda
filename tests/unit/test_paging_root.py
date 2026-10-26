"""Locating a page-table root and settling its depth by self-test, on synthetic tables.

The LA57 cases build real 4- and 5-level hierarchies with `SyntheticTables` and
check that the self-test picks the depth the tables were built with, that the
two are mutually exclusive for a kernel-image VA, and that an unsettled test
falls back to the default and says so.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.init_task import InitTaskResult
from pakunoda.paging_root import (
    WIDTH_ASSUMED,
    WIDTH_FROM_CALLER,
    WIDTH_FROM_SELF_TEST,
    WIDTH_FROM_VMCOREINFO,
    KnownMapping,
    PagingResult,
    RootCandidate,
    first_proven_root,
    image_delta,
    page_table_root,
    prove_root,
    root_candidates,
    root_symbol_names,
    self_tested_width,
)
from tests.unit.core.synthetic_pagetables import SyntheticTables

X86 = X86_64Arch()
#: A kernel-image VA (``__START_KERNEL_map`` + 16 MiB) and where it is mapped.
KERNEL_VA = 0xFFFF_FFFF_8100_0000
KERNEL_PHYS = 0x20_0000
DELTA = KERNEL_VA - KERNEL_PHYS
INIT_TASK = InitTaskResult(va=KERNEL_VA + 0x40, phys=KERNEL_PHYS + 0x40, va_to_pa_delta=DELTA)
KNOWN = KnownMapping.of_init_task(INIT_TASK)


def _tables(va_bits: int) -> SyntheticTables:
    """x86_64 tables at *va_bits* mapping the kernel page holding ``init_task``."""
    fmt = X86.paging_format(va_bits=va_bits)
    assert fmt is not None
    tables = SyntheticTables(fmt)
    tables.map(KERNEL_VA, KERNEL_PHYS)
    return tables


def _root(tables: SyntheticTables, source: str = "symbols:init_top_pgt") -> RootCandidate:
    return RootCandidate(source, tables.root)


class _NarrowArch(X86_64Arch):
    """x86_64 offering the same width twice, so every passing root is ambiguous."""

    @property
    def self_tested_va_bits(self) -> tuple[int, ...]:
        return (48, 48)


class _DecliningArch(X86_64Arch):
    """x86_64 that refuses to describe its paging at all."""

    def paging_format(self, *, va_bits: int | None = None, page_size: int | None = None) -> Any:
        return None


class TestArchCandidates:
    def test_x86_64_offers_four_then_five_levels(self) -> None:
        assert X86.self_tested_va_bits == (48, 57)

    def test_default_offers_no_choice(self) -> None:
        assert AArch64Arch().self_tested_va_bits == ()


class TestRootSymbols:
    def test_generic_name_first_then_the_arch_aliases(self) -> None:
        names = root_symbol_names(X86)
        assert names[0] == "swapper_pg_dir"
        assert "init_top_pgt" in names

    def test_candidates_are_placed_through_the_delta_in_table_order(self) -> None:
        found = root_candidates(
            X86,
            DELTA,
            [
                ("symbols", {"init_top_pgt": DELTA + 0x1000}),
                ("vmcoreinfo", {"swapper_pg_dir": DELTA + 0x2000}),
            ],
        )
        assert found == [
            RootCandidate("symbols:init_top_pgt", 0x1000, DELTA + 0x1000),
            RootCandidate("vmcoreinfo:swapper_pg_dir", 0x2000, DELTA + 0x2000),
        ]

    def test_a_physical_root_offered_twice_is_kept_once(self) -> None:
        found = root_candidates(
            X86,
            DELTA,
            [
                ("symbols", {"swapper_pg_dir": DELTA + 0x1000, "init_top_pgt": DELTA + 0x1000}),
                ("vmcoreinfo", {"swapper_pg_dir": DELTA + 0x1000}),
            ],
        )
        assert found == [RootCandidate("symbols:swapper_pg_dir", 0x1000, DELTA + 0x1000)]

    def test_unrelated_symbols_name_no_root(self) -> None:
        assert root_candidates(X86, DELTA, [("symbols", {"init_task": DELTA})]) == []


class TestKnownMapping:
    def test_init_task_runtime_va_maps_to_its_phys(self) -> None:
        assert KnownMapping(va=KERNEL_VA + 0x40, phys=KERNEL_PHYS + 0x40) == KNOWN

    def test_a_root_maps_its_own_va_to_its_phys(self) -> None:
        assert KnownMapping.of_root(RootCandidate("s", 0x1000, DELTA + 0x1000)) == KnownMapping(
            va=DELTA + 0x1000,
            phys=0x1000,
        )

    def test_a_root_without_a_va_offers_no_mapping(self) -> None:
        assert KnownMapping.of_root(RootCandidate("s", 0x1000)) is None


class TestSelfTestedWidth:
    @pytest.mark.parametrize("va_bits", [48, 57])
    def test_picks_the_depth_the_tables_were_built_with(self, va_bits: int) -> None:
        tables = _tables(va_bits)
        assert self_tested_width(tables.dump, X86, tables.root, KNOWN) == va_bits  # type: ignore[arg-type]

    def test_the_two_depths_are_mutually_exclusive_for_an_image_va(self) -> None:
        for built, other in ((48, 57), (57, 48)):
            tables = _tables(built)
            fmt = X86.paging_format(va_bits=other)
            assert fmt is not None
            walker = tables.walker()
            assert walker.self_test(KNOWN.va, KNOWN.phys)
            wrong = type(walker)(dump=tables.dump, fmt=fmt, pgd_phys=tables.root, endian="<")
            assert not wrong.self_test(KNOWN.va, KNOWN.phys)

    def test_no_width_walks_an_unmapped_root(self) -> None:
        tables = _tables(48)
        unmapped = KnownMapping(va=0xFFFF_FFFF_C000_0000, phys=0x1000)
        assert self_tested_width(tables.dump, X86, tables.root, unmapped) is None  # type: ignore[arg-type]

    def test_an_ambiguous_test_settles_nothing(self) -> None:
        tables = _tables(48)
        assert self_tested_width(tables.dump, _NarrowArch(), tables.root, KNOWN) is None  # type: ignore[arg-type]

    def test_an_arch_without_candidates_settles_nothing(self) -> None:
        tables = _tables(48)
        assert self_tested_width(tables.dump, AArch64Arch(), tables.root, KNOWN) is None  # type: ignore[arg-type]


class TestProveRoot:
    @pytest.mark.parametrize(("va_bits", "levels"), [(48, 4), (57, 5)])
    def test_an_unstated_depth_is_settled_by_self_test(self, va_bits: int, levels: int) -> None:
        tables = _tables(va_bits)
        result = prove_root(tables.dump, X86, _root(tables), KNOWN)  # type: ignore[arg-type]
        assert result == PagingResult(
            pgd_phys=tables.root,
            levels=levels,
            va_bits=va_bits,
            page_size=4096,
            source="symbols:init_top_pgt",
            la57_source=WIDTH_FROM_SELF_TEST,
            verified=True,
        )

    def test_a_stated_depth_is_used_as_stated_and_still_tested(self) -> None:
        tables = _tables(57)
        result = prove_root(
            tables.dump,
            X86,
            _root(tables),
            KNOWN,
            stated_va_bits=48,  # type: ignore[arg-type]
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (
            4,
            WIDTH_FROM_VMCOREINFO,
            False,
        )

    def test_the_stating_source_is_recorded(self) -> None:
        tables = _tables(57)
        result = prove_root(
            tables.dump,
            X86,
            _root(tables),
            KNOWN,  # type: ignore[arg-type]
            stated_va_bits=57,
            stated_by=WIDTH_FROM_CALLER,
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (5, WIDTH_FROM_CALLER, True)

    def test_without_a_known_mapping_the_default_is_assumed_unverified(self) -> None:
        tables = _tables(57)
        result = prove_root(tables.dump, X86, _root(tables), None)  # type: ignore[arg-type]
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (4, WIDTH_ASSUMED, False)

    def test_an_ambiguous_self_test_keeps_the_default_and_says_assumed(self) -> None:
        tables = _tables(48)
        result = prove_root(tables.dump, _NarrowArch(), _root(tables), KNOWN)  # type: ignore[arg-type]
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (4, WIDTH_ASSUMED, True)

    def test_an_arch_that_declines_its_paging_yields_none(self) -> None:
        tables = _tables(48)
        assert prove_root(tables.dump, _DecliningArch(), _root(tables), KNOWN) is None  # type: ignore[arg-type]


class TestFirstProvenRoot:
    def test_a_later_verified_root_beats_an_earlier_unverified_one(self) -> None:
        tables = _tables(57)
        bogus = RootCandidate("vmcoreinfo:swapper_pg_dir", 0x30_0000)
        result = first_proven_root(tables.dump, X86, [bogus, _root(tables)], KNOWN)  # type: ignore[arg-type]
        assert result is not None
        assert (result.source, result.verified, result.levels) == ("symbols:init_top_pgt", True, 5)

    def test_with_nothing_verified_the_first_located_root_is_returned(self) -> None:
        tables = _tables(48)
        first = RootCandidate("symbols:swapper_pg_dir", 0x30_0000)
        second = RootCandidate("vmcoreinfo:swapper_pg_dir", 0x31_0000)
        result = first_proven_root(tables.dump, X86, [first, second], KNOWN)  # type: ignore[arg-type]
        assert result is not None
        assert (result.pgd_phys, result.verified) == (0x30_0000, False)

    def test_self_mapped_roots_are_tested_on_their_own_va(self) -> None:
        tables = _tables(57)
        tables.map(tables.root + DELTA, tables.root)  # the root page in the image mapping
        candidate = RootCandidate("vmcoreinfo:swapper_pg_dir", tables.root, tables.root + DELTA)
        result = first_proven_root(
            tables.dump,
            X86,
            [candidate],
            None,
            self_mapped=True,  # type: ignore[arg-type]
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (
            5,
            WIDTH_FROM_SELF_TEST,
            True,
        )

    def test_no_candidates_yield_none(self) -> None:
        tables = _tables(48)
        assert first_proven_root(tables.dump, X86, [], KNOWN) is None  # type: ignore[arg-type]


class TestImageDelta:
    def test_init_task_wins(self) -> None:
        assert image_delta(X86, INIT_TASK, {"phys_base": 0x1000}) == DELTA

    def test_the_note_states_one_without_init_task(self) -> None:
        assert image_delta(X86, None, {"phys_base": 0x1000}) == 0xFFFF_FFFF_8000_0000 - 0x1000

    def test_none_when_nothing_states_one(self) -> None:
        assert image_delta(X86, None, {}) is None


class TestPageTableRoot:
    def test_locates_and_self_tests_an_la57_root(self) -> None:
        tables = _tables(57)
        result = page_table_root(
            tables.dump,
            X86,
            INIT_TASK,  # type: ignore[arg-type]
            [("symbols", {"init_top_pgt": tables.root + DELTA})],
            numbers={},
        )
        assert result is not None
        assert (result.pgd_phys, result.levels, result.va_bits) == (tables.root, 5, 57)
        assert (result.la57_source, result.verified) == (WIDTH_FROM_SELF_TEST, True)

    def test_the_note_states_the_depth(self) -> None:
        tables = _tables(57)
        result = page_table_root(
            tables.dump,
            X86,
            INIT_TASK,  # type: ignore[arg-type]
            [("vmcoreinfo", {"swapper_pg_dir": tables.root + DELTA})],
            numbers={"pgtable_l5_enabled": 1},
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (
            5,
            WIDTH_FROM_VMCOREINFO,
            True,
        )

    def test_an_explicit_width_is_the_callers(self) -> None:
        tables = _tables(48)
        result = page_table_root(
            tables.dump,
            X86,
            INIT_TASK,  # type: ignore[arg-type]
            [("symbols", {"init_top_pgt": tables.root + DELTA})],
            numbers={"pgtable_l5_enabled": 1},
            va_bits=48,
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (4, WIDTH_FROM_CALLER, True)

    def test_no_delta_means_no_root(self) -> None:
        tables = _tables(48)
        assert (
            page_table_root(
                tables.dump,
                X86,
                None,
                [("symbols", {"init_top_pgt": 1})],
                numbers={},  # type: ignore[arg-type]
            )
            is None
        )
