"""The two memory tiers of `pakunoda.recovery.layout.reads`.

One synthetic dump serves both tiers: Tier A reads it through the image
delta, Tier B through page tables built by `SyntheticTables` from the
architecture's own `PagingFormat`. The delta is chosen so physical 0 is
``_text``, which keeps every table and byte of the 4 MiB stub inside the
runtime image window; a ``vmalloc`` page outside that window is mapped only
by the tables, so it tells the two tiers apart.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.reads import canonical_pointer
from pakunoda.recovery.layout import (
    Check,
    ImageReads,
    ImageReadsReport,
    WalkerReads,
    WalkerReadsReport,
    image_reads_for,
    image_window,
    walker_reads_for,
)
from pakunoda.recovery.layout import reads as reads_module
from pakunoda.recovery.layout.reads import (
    DATA_SIDE_ROOT_LABEL,
    DTB_PROBE_WORDS,
    INIT_MM_ROOT_REASON,
    MAX_RAW_BYTES,
    NO_DTB_REASON,
    SELF_TEST_FAILED_REASON,
    _anchored_root,
    _data_word_candidates,
    _derived_root,
    _dtb_candidates,
    _dtb_from_data_words,
    _dtb_from_init_mm,
    _missing_format_reason,
    _placed_root,
    _RootCandidate,
    _rooted_walker,
    _sole_walking_root,
    dtb_symbols,
    first_named_dtb,
)
from tests.unit.core.synthetic_pagetables import SyntheticTables
from tests.unit.core.test_pagetable import _TableDump

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.pagetable import PagingFormat
    from pakunoda.core.reads import WordReads

_X86 = X86_64Arch()
_ARM = AArch64Arch()
_PAGE = 0x1000

#: Physical layout of the stub: tables from 0x1_0000 (`SyntheticTables`),
#: then the "image" data pages, then a page only the tables reach.
_INIT_TASK_PHYS = 0x20_0000
_BANNER_PHYS = 0x21_0000
_KIMAGE_VOFFSET_PHYS = 0x22_0000
_VMALLOC_PHYS = 0x30_0000

_X86_TEXT = 0xFFFF_FFFF_8100_0000
_ARM_TEXT = 0xFFFF_8000_1000_0000
_VMALLOC_VA = 0xFFFF_C900_0000_0000
_UNMAPPED_VA = 0xFFFF_C900_1000_0000
_COMM = b"swapper/0\x00"


@dataclass
class _Ranges:
    """Stand-in for ``DumpFormat``: only ``physical_ranges`` is touched."""

    ranges: list[tuple[int, int]]

    def physical_ranges(self) -> list[tuple[int, int]]:
        return list(self.ranges)


class _LayoutDump(_TableDump):
    """`_TableDump` with the `format` and byte writes the readers need."""

    def __init__(self, size: int = 0x40_0000) -> None:
        super().__init__(size)
        self.format = _Ranges([(0, size)])
        self.reads = 0

    def write_bytes(self, phys: int, data: bytes) -> None:
        self._buf[phys : phys + len(data)] = data

    def read(self, phys: int, size: int) -> bytes:
        self.reads += 1
        return super().read(phys, size)


class _NoWindowArch(X86_64Arch):
    """x86_64 that cannot say where its image is."""

    def kernel_image_va_range(self, **_: object) -> tuple[int, int] | None:  # type: ignore[override]
        return None


def _fmt(arch: ArchDefinition) -> PagingFormat:
    fmt = arch.paging_format()
    assert fmt is not None
    return fmt


@dataclass
class _Bed:
    """One synthetic image: its dump, tables, kallsyms and the true delta."""

    arch: ArchDefinition
    text: int
    dump: _LayoutDump
    tables: SyntheticTables

    @classmethod
    def build(cls, arch: ArchDefinition, text: int) -> _Bed:
        tables = SyntheticTables(_fmt(arch))
        dump = _LayoutDump()
        tables.dump = dump  # before any mapping, so every table lands in it
        bed = cls(arch, text, dump, tables)
        bed._populate()
        return bed

    @property
    def delta(self) -> int:
        """Physical 0 is ``_text``."""
        return self.text

    def va(self, phys: int) -> int:
        return phys + self.delta

    @property
    def kallsyms(self) -> dict[str, int]:
        return {
            "_text": self.text,
            "init_task": self.va(_INIT_TASK_PHYS),
            "linux_banner": self.va(_BANNER_PHYS),
            "swapper_pg_dir": self.va(self.tables.root),
        }

    def _populate(self) -> None:
        self.dump.write_bytes(_INIT_TASK_PHYS, _COMM)
        self.dump.write_bytes(_BANNER_PHYS, b"Linux version 6.6.51 (gcc)\n\x00")
        self.dump.write_bytes(_VMALLOC_PHYS, b"vmalloc!")
        for phys in (_INIT_TASK_PHYS, _BANNER_PHYS, _KIMAGE_VOFFSET_PHYS):
            self.tables.map(self.va(phys), phys)
        self.tables.map(_VMALLOC_VA, _VMALLOC_PHYS)

    def put_word(self, phys: int, value: int) -> None:
        self.dump.write_bytes(phys, struct.pack(self.arch.pointer_format, value))

    def image(self) -> ImageReads:
        reads, report = image_reads_for(
            self.dump,
            self.arch,
            self.kallsyms,
            _INIT_TASK_PHYS,  # type: ignore[arg-type]
        )
        assert reads is not None, report
        return reads

    def walker(self) -> WalkerReads:
        reads, report = walker_reads_for(self.image(), self.kallsyms, _INIT_TASK_PHYS)
        assert reads is not None, report
        return reads


@pytest.fixture
def x86() -> _Bed:
    return _Bed.build(_X86, _X86_TEXT)


@pytest.fixture
def arm() -> _Bed:
    return _Bed.build(_ARM, _ARM_TEXT)


def _report(
    bed: _Bed, kallsyms: dict[str, int], phys: int | None = _INIT_TASK_PHYS, **kw: int
) -> tuple[ImageReads | None, ImageReadsReport]:
    return image_reads_for(bed.dump, bed.arch, kallsyms, phys, **kw)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Tier A: delta and window derivation
# ---------------------------------------------------------------------------


class TestDeltaDerivation:
    def test_delta_is_init_task_va_minus_its_physical_address(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms)
        assert reads is not None
        assert reads.va_pa_delta == x86.delta
        assert report.delta_source == "init_task"
        assert report.accepted

    def test_explicit_delta_stands_in_when_init_task_is_unplaced(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms, None, va_pa_delta=x86.delta)
        assert reads is not None and reads.va_pa_delta == x86.delta
        assert report.delta_source == "explicit"

    def test_derived_delta_beats_an_explicit_one(self, x86: _Bed) -> None:
        """The owner's precedence: a self-tested init_task-derived delta wins."""
        reads, report = _report(x86, x86.kallsyms, va_pa_delta=x86.delta + 0x1000)
        assert reads is not None and reads.va_pa_delta == x86.delta
        assert report.delta_source == "init_task"
        assert report.delta_mismatch is not None
        assert "the init_task-derived one was used" in report.delta_mismatch

    def test_explicit_delta_is_the_fallback_when_the_derived_one_fails(self, x86: _Bed) -> None:
        """A wrong base (here 0x8C0 low, as pakunoda's old probe returned) fails the banner
        check; the caller's voted delta is right, so it is retried and named as a fallback."""
        wrong_phys = _INIT_TASK_PHYS - 0x8C0
        reads, report = _report(x86, x86.kallsyms, wrong_phys, va_pa_delta=x86.delta)
        assert reads is not None and reads.va_pa_delta == x86.delta
        assert report.delta_source == "explicit_fallback"
        assert report.delta_mismatch is not None
        assert f"{x86.delta:#x}" in report.delta_mismatch

    def test_a_failing_fallback_keeps_the_derived_report(self, x86: _Bed) -> None:
        wrong_phys = _INIT_TASK_PHYS - 0x8C0
        reads, report = _report(x86, x86.kallsyms, wrong_phys, va_pa_delta=x86.delta + 0x2000)
        assert reads is None and report.delta_source == "init_task"
        assert report.banner is Check.FAILED

    def test_agreeing_explicit_and_derived_deltas_report_no_mismatch(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms, va_pa_delta=x86.delta)
        assert reads is not None and report.delta_mismatch is None
        assert report.delta_source == "init_task"

    def test_wrong_base_alone_fails_the_banner_check(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms, _INIT_TASK_PHYS - 0x8C0)
        assert reads is None and report.banner is Check.FAILED

    def test_no_delta_declines_with_a_reason(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms, None)
        assert reads is None
        assert report.delta_source == "none"
        assert report.reason is not None and "delta" in report.reason
        assert (report.banner, report.kimage_voffset) == (Check.SKIPPED, Check.SKIPPED)
        assert not report.accepted

    def test_tagged_init_task_address_is_masked_before_subtraction(self, arm: _Bed) -> None:
        kallsyms = dict(arm.kallsyms, init_task=arm.kallsyms["init_task"] & 0x00FF_FFFF_FFFF_FFFF)
        reads, _ = _report(arm, kallsyms)
        assert reads is not None and reads.va_pa_delta == arm.delta


class TestImageWindow:
    def test_window_is_anchored_at_text(self, x86: _Bed) -> None:
        window = image_window(_X86, x86.kallsyms)
        assert window is not None and window[0] == _X86_TEXT

    def test_lowest_of_text_and_stext_anchors(self, arm: _Bed) -> None:
        window = image_window(_ARM, {"_stext": _ARM_TEXT + 0x1_0000, "_text": _ARM_TEXT})
        assert window is not None and window[0] == _ARM_TEXT

    def test_without_an_anchor_the_architecture_default_stands(self) -> None:
        assert image_window(_X86, {}) == _X86.kernel_image_va_range()

    def test_no_window_declines(self, x86: _Bed) -> None:
        reads, report = image_reads_for(
            x86.dump,
            _NoWindowArch(),
            x86.kallsyms,
            _INIT_TASK_PHYS,  # type: ignore[arg-type]
        )
        assert reads is None and report.window is None
        assert report.va_pa_delta == x86.delta
        assert report.reason is not None and "window" in report.reason


# ---------------------------------------------------------------------------
# Tier A: reads
# ---------------------------------------------------------------------------


class TestImageReads:
    def test_phys_subtracts_the_delta_inside_the_window(self, x86: _Bed) -> None:
        assert x86.image().phys(x86.va(_INIT_TASK_PHYS)) == _INIT_TASK_PHYS

    def test_phys_refuses_a_va_outside_the_window(self, x86: _Bed) -> None:
        image = x86.image()
        assert image.phys(_VMALLOC_VA) is None
        assert image.raw(_VMALLOC_VA, 8) is None

    def test_phys_refuses_a_negative_physical_address(self, x86: _Bed) -> None:
        image = ImageReads(x86.dump, _X86, x86.delta + 0x1000, (0, 2**64 - 1))  # type: ignore[arg-type]
        assert image.phys(x86.text) is None

    def test_raw_reads_init_task_comm(self, x86: _Bed) -> None:
        assert x86.image().raw(x86.va(_INIT_TASK_PHYS), len(_COMM)) == _COMM

    def test_raw_is_bounded(self, x86: _Bed) -> None:
        image = x86.image()
        assert image.raw(x86.va(_INIT_TASK_PHYS), MAX_RAW_BYTES + 1) is None
        assert image.raw(x86.va(_INIT_TASK_PHYS), 0) is None
        full = image.raw(x86.va(_INIT_TASK_PHYS), MAX_RAW_BYTES)
        assert full is not None and len(full) == MAX_RAW_BYTES

    def test_raw_is_none_past_the_dump(self, x86: _Bed) -> None:
        assert x86.image().raw(x86.va(len(x86.dump._buf)), 8) is None

    def test_u32_and_word(self, x86: _Bed) -> None:
        x86.put_word(_KIMAGE_VOFFSET_PHYS, 0x1122_3344_5566_7788)
        image = x86.image()
        assert image.u32(x86.va(_KIMAGE_VOFFSET_PHYS)) == 0x5566_7788
        assert image.word(x86.va(_KIMAGE_VOFFSET_PHYS)) == 0x1122_3344_5566_7788

    def test_ptr_masks_a_tagged_pointer(self, arm: _Bed) -> None:
        target = arm.va(_BANNER_PHYS)
        arm.put_word(_KIMAGE_VOFFSET_PHYS, (target & 0x00FF_FFFF_FFFF_FFFF) | (0x7F << 56))
        assert arm.image().ptr(arm.va(_KIMAGE_VOFFSET_PHYS)) == target

    def test_a_tagged_va_reads_the_same_bytes(self, arm: _Bed) -> None:
        tagged = (arm.va(_INIT_TASK_PHYS) & 0x00FF_FFFF_FFFF_FFFF) | (0x3F << 56)
        assert arm.image().raw(tagged, len(_COMM)) == _COMM

    def test_ptr_null_is_zero_and_garbage_is_none(self, x86: _Bed) -> None:
        x86.put_word(_KIMAGE_VOFFSET_PHYS, 0)
        image = x86.image()
        assert image.ptr(x86.va(_KIMAGE_VOFFSET_PHYS)) == 0
        x86.put_word(_KIMAGE_VOFFSET_PHYS, 0x1234)
        assert image.ptr(x86.va(_KIMAGE_VOFFSET_PHYS)) is None


# ---------------------------------------------------------------------------
# Tier A: self-tests
# ---------------------------------------------------------------------------


class TestBannerSelfTest:
    def test_passes_on_the_real_banner(self, x86: _Bed) -> None:
        assert _report(x86, x86.kallsyms)[1].banner is Check.PASSED

    def test_fails_when_the_delta_lands_elsewhere(self, x86: _Bed) -> None:
        reads, report = _report(x86, x86.kallsyms, _INIT_TASK_PHYS + 0x100)
        assert report.banner is Check.FAILED
        assert reads is None and not report.accepted

    def test_skipped_without_the_symbol(self, x86: _Bed) -> None:
        kallsyms = {k: v for k, v in x86.kallsyms.items() if k != "linux_banner"}
        reads, report = _report(x86, kallsyms)
        assert report.banner is Check.SKIPPED and reads is not None


class TestKimageVoffsetCrossCheck:
    def _with_symbol(self, arm: _Bed) -> dict[str, int]:
        return dict(arm.kallsyms, kimage_voffset=arm.va(_KIMAGE_VOFFSET_PHYS))

    def test_passes_when_the_stored_value_is_the_delta(self, arm: _Bed) -> None:
        arm.put_word(_KIMAGE_VOFFSET_PHYS, arm.delta)
        reads, report = _report(arm, self._with_symbol(arm))
        assert report.kimage_voffset is Check.PASSED and reads is not None

    def test_fails_when_the_stored_value_differs(self, arm: _Bed) -> None:
        arm.put_word(_KIMAGE_VOFFSET_PHYS, arm.delta + _PAGE)
        reads, report = _report(arm, self._with_symbol(arm))
        assert report.kimage_voffset is Check.FAILED
        assert report.banner is Check.PASSED
        assert reads is None and not report.accepted

    def test_skipped_where_the_symbol_is_absent(self, x86: _Bed) -> None:
        assert _report(x86, x86.kallsyms)[1].kimage_voffset is Check.SKIPPED

    def test_skipped_where_the_port_declares_no_witness(self, x86: _Bed) -> None:
        """A stray ``kimage_voffset`` name in an x86 table is not consulted: the arch decides."""
        x86.put_word(_KIMAGE_VOFFSET_PHYS, x86.delta + _PAGE)
        symbols = dict(x86.kallsyms, kimage_voffset=x86.va(_KIMAGE_VOFFSET_PHYS))
        reads, report = _report(x86, symbols)
        assert report.kimage_voffset is Check.SKIPPED and reads is not None


# ---------------------------------------------------------------------------
# Tier B
# ---------------------------------------------------------------------------


class TestWalkerReadsFor:
    def test_anchors_on_swapper_pg_dir_through_tier_a(self, x86: _Bed) -> None:
        reads, report = walker_reads_for(x86.image(), x86.kallsyms, _INIT_TASK_PHYS)
        assert reads is not None and report.accepted
        assert (report.dtb_symbol, report.pgd_phys) == ("swapper_pg_dir", x86.tables.root)
        assert report.levels == _fmt(_X86).levels
        assert report.self_test is Check.PASSED

    def test_x86_64_alias_names_are_accepted(self, x86: _Bed) -> None:
        kallsyms = {k: v for k, v in x86.kallsyms.items() if k != "swapper_pg_dir"}
        kallsyms["init_top_pgt"] = x86.va(x86.tables.root)
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is not None and report.dtb_symbol == "init_top_pgt"

    def test_declines_without_a_dtb_symbol(self, x86: _Bed) -> None:
        kallsyms = {k: v for k, v in x86.kallsyms.items() if k != "swapper_pg_dir"}
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is None and report.self_test is Check.SKIPPED
        assert report.reason is not None and "DTB" in report.reason

    def test_declines_a_dtb_outside_the_image_window(self, x86: _Bed) -> None:
        kallsyms = dict(x86.kallsyms, swapper_pg_dir=_VMALLOC_VA)
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is None and report.dtb_symbol is None

    def test_declines_a_paging_format_the_arch_does_not_state(self, x86: _Bed) -> None:
        reads, report = walker_reads_for(
            x86.image(),
            x86.kallsyms,
            _INIT_TASK_PHYS,
            page_size=16 * 1024,
        )
        assert reads is None and report.reason is not None and "paging" in report.reason

    def test_self_test_failure_declines(self, x86: _Bed) -> None:
        other = SyntheticTables(_fmt(_X86))
        other.dump = x86.dump
        other.root = x86.tables.root + 0x10_0000
        other._next_table = other.root + _PAGE
        other.map(x86.va(_INIT_TASK_PHYS), _INIT_TASK_PHYS + _PAGE)
        kallsyms = dict(x86.kallsyms, swapper_pg_dir=x86.va(other.root))
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is None
        assert report.self_test is Check.FAILED and not report.accepted
        assert report.pgd_phys == other.root

    def test_self_test_failure_names_the_levels_and_the_root(self, x86: _Bed) -> None:
        other = SyntheticTables(_fmt(_X86))
        other.dump = x86.dump
        other.root = x86.tables.root + 0x10_0000
        other._next_table = other.root + _PAGE
        other.map(x86.va(_INIT_TASK_PHYS), _INIT_TASK_PHYS + _PAGE)
        kallsyms = dict(x86.kallsyms, swapper_pg_dir=x86.va(other.root))
        _, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert report.reason == SELF_TEST_FAILED_REASON.format(
            levels=_fmt(_X86).levels, name="swapper_pg_dir"
        )
        assert report.reason == (
            "the 4-level walk from swapper_pg_dir did not reproduce init_task's mapping"
        )

    def test_a_passing_named_root_carries_no_reason(self, x86: _Bed) -> None:
        _, report = walker_reads_for(x86.image(), x86.kallsyms, _INIT_TASK_PHYS)
        assert report.accepted and report.reason is None


class TestWalkerReads:
    def test_reads_a_page_only_the_tables_map(self, x86: _Bed) -> None:
        assert x86.walker().raw(_VMALLOC_VA, 8) == b"vmalloc!"

    def test_agrees_with_tier_a_on_init_task(self, x86: _Bed) -> None:
        va = x86.va(_INIT_TASK_PHYS)
        assert x86.walker().raw(va, len(_COMM)) == x86.image().raw(va, len(_COMM)) == _COMM

    def test_none_on_an_unmapped_va(self, x86: _Bed) -> None:
        walker = x86.walker()
        assert walker.raw(_UNMAPPED_VA, 8) is None
        assert walker.ptr(_UNMAPPED_VA) is None
        assert walker.u32(_UNMAPPED_VA) is None
        assert walker.word(_UNMAPPED_VA) is None

    def test_raw_is_bounded(self, x86: _Bed) -> None:
        walker = x86.walker()
        assert walker.raw(_VMALLOC_VA, MAX_RAW_BYTES + 1) is None
        assert walker.raw(_VMALLOC_VA, -1) is None

    def test_ptr_masks_a_tagged_pointer(self, arm: _Bed) -> None:
        arm.put_word(_VMALLOC_PHYS, (_VMALLOC_VA & 0x00FF_FFFF_FFFF_FFFF) | (0xA5 << 56))
        assert arm.walker().ptr(_VMALLOC_VA) == _VMALLOC_VA

    def test_a_tagged_va_walks_as_its_canonical_form(self, arm: _Bed) -> None:
        tagged = (_VMALLOC_VA & 0x00FF_FFFF_FFFF_FFFF) | (0x3F << 56)
        assert arm.walker().raw(tagged, 8) == b"vmalloc!"

    def test_translations_are_memoised(self, x86: _Bed) -> None:
        """A revisited page is not walked again: one data read, no descriptors."""
        walker = x86.walker()
        walker.raw(_VMALLOC_VA, 8)
        before = x86.dump.reads
        assert walker.raw(_VMALLOC_VA + 2, 4) == b"allo"
        assert x86.dump.reads == before + 1

    def test_whole_pages_are_memoised(self, x86: _Bed) -> None:
        """After a full-page read, every read on that page is served from the memo."""
        walker = x86.walker()
        assert walker.raw(_VMALLOC_VA, _PAGE) is not None
        before = x86.dump.reads
        assert walker.word(_VMALLOC_VA) == int.from_bytes(b"vmalloc!", "little")
        assert x86.dump.reads == before

    def test_u32_and_word(self, x86: _Bed) -> None:
        walker = x86.walker()
        assert walker.u32(_VMALLOC_VA) == int.from_bytes(b"vmal", "little")
        assert walker.word(_VMALLOC_VA) == int.from_bytes(b"vmalloc!", "little")


def _accepts(reads: WordReads) -> WordReads:
    return reads


def test_both_tiers_satisfy_word_reads(x86: _Bed) -> None:
    """Structural: the four accessors are present with the protocol's shapes."""
    for reads in (_accepts(x86.image()), _accepts(x86.walker())):
        assert callable(reads.ptr) and callable(reads.raw)
        assert callable(reads.u32) and callable(reads.word)


# ---------------------------------------------------------------------------
# helpers shared by the layout solvers
# ---------------------------------------------------------------------------


class TestCanonicalPointer:
    def test_null_and_none_stay_zero(self) -> None:
        assert canonical_pointer(_ARM, 0) == 0
        assert canonical_pointer(_ARM, None) == 0

    def test_a_tagged_arm64_pointer_is_masked(self) -> None:
        tagged = (0x3F << 56) | _ARM_TEXT
        assert canonical_pointer(_ARM, tagged) == _ARM.mask_pointer(tagged) == _ARM_TEXT

    def test_x86_64_is_the_identity(self) -> None:
        assert canonical_pointer(_X86, _X86_TEXT) == _X86_TEXT


class TestDtbSymbols:
    def test_x86_64_lists_swapper_pg_dir_then_its_two_spellings(self) -> None:
        assert dtb_symbols(_X86) == ("swapper_pg_dir", "init_top_pgt", "init_level4_pgt")

    def test_aarch64_lists_only_the_real_symbol(self) -> None:
        assert dtb_symbols(_ARM) == ("swapper_pg_dir",)


class TestFirstNamedDtb:
    def test_the_real_symbol_wins_over_a_spelling(self) -> None:
        assert first_named_dtb(_X86, {"init_top_pgt": 2, "swapper_pg_dir": 1}) == 1

    def test_a_spelling_stands_in_for_the_real_symbol(self) -> None:
        assert first_named_dtb(_X86, {"init_level4_pgt": 3}) == 3

    def test_none_without_any_name(self) -> None:
        assert first_named_dtb(_ARM, {"init_top_pgt": 2}) is None


def test_walker_reads_dump_is_the_walkers_own(x86: _Bed) -> None:
    walker = x86.walker()
    bed_dump: object = x86.dump
    assert walker.dump is walker.walker.dump
    assert walker.dump is bed_dump


# ---------------------------------------------------------------------------
# The page-table root derived from init_mm (the 2.6.26 path)
# ---------------------------------------------------------------------------

_INIT_MM_PHYS = 0x23_0000
#: ``mm_struct.pgd`` at its 6.8 x86_64 offset; the boundary words sit around it.
_PGD_OFFSET = 0x80


def _init_mm_bed(bed: _Bed, words: dict[int, int]) -> dict[str, int]:
    """*bed*'s kallsyms with no DTB name, ``init_mm`` named and holding *words*."""
    for offset, value in words.items():
        bed.put_word(_INIT_MM_PHYS + offset, value)
    kallsyms = {k: v for k, v in bed.kallsyms.items() if k != "swapper_pg_dir"}
    kallsyms["init_mm"] = bed.va(_INIT_MM_PHYS)
    return kallsyms


class TestDtbCandidates:
    def test_keeps_page_aligned_image_vas_only(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(
            x86,
            {
                0x08: x86.va(_BANNER_PHYS) + 8,  # in the image, not page-aligned
                0x10: _VMALLOC_VA,  # page-aligned, outside the image window
                0x18: x86.va(_BANNER_PHYS),
                _PGD_OFFSET: x86.va(x86.tables.root),
            },
        )
        assert _dtb_candidates(x86.image(), kallsyms) == (
            (0x18, x86.va(_BANNER_PHYS), _BANNER_PHYS),
            (_PGD_OFFSET, x86.va(x86.tables.root), x86.tables.root),
        )

    def test_reads_no_further_than_the_probe_window(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {DTB_PROBE_WORDS * 8: x86.va(x86.tables.root)})
        assert _dtb_candidates(x86.image(), kallsyms) == ()

    def test_empty_without_init_mm(self, x86: _Bed) -> None:
        assert _dtb_candidates(x86.image(), x86.kallsyms) == ()


class TestDtbFromInitMm:
    def test_the_one_walking_candidate_is_the_root(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(
            x86,
            {
                0x18: x86.va(_BANNER_PHYS),
                _PGD_OFFSET: x86.va(x86.tables.root),
            },
        )
        derived = _dtb_from_init_mm(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86))
        assert derived == ("init_mm+0x80", x86.tables.root, x86.va(x86.tables.root))

    def test_two_walking_candidates_are_refused_with_their_offsets(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        kallsyms = _init_mm_bed(x86, {0x18: root, _PGD_OFFSET: root})
        derived = _dtb_from_init_mm(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86))
        assert derived == (
            "no DTB symbol in kallsyms; 2 page-aligned words in init_mm, 2 pass the "
            "init_task self-test (passing offsets: 0x18, 0x80)"
        )

    def test_no_candidate_is_refused_with_the_counts(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {})
        derived = _dtb_from_init_mm(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86))
        assert derived == (
            "no DTB symbol in kallsyms; 0 page-aligned words in init_mm, 0 pass the "
            "init_task self-test (candidate offsets: none)"
        )

    def test_candidates_that_all_fail_are_named(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {0x18: x86.va(_BANNER_PHYS)})
        derived = _dtb_from_init_mm(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86))
        assert isinstance(derived, str) and "1 page-aligned" in derived
        assert "0 pass" in derived and "candidate offsets: 0x18" in derived


class TestWalkerFromInitMm:
    def test_one_candidate_builds_an_accepted_walker(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        kallsyms = _init_mm_bed(x86, {_PGD_OFFSET: root})
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is not None and report.accepted
        assert report.dtb_symbol == "init_mm+0x80 (derived)"
        assert (report.pgd_phys, report.derived_pgd_va) == (x86.tables.root, root)
        assert reads.raw(_VMALLOC_VA, 8) == b"vmalloc!"

    def test_only_the_walking_candidate_of_two_is_accepted(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(
            x86,
            {
                0x18: x86.va(_BANNER_PHYS),
                _PGD_OFFSET: x86.va(x86.tables.root),
            },
        )
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is not None and report.pgd_phys == x86.tables.root

    def test_no_candidate_declines_with_the_derivations_reason(self, x86: _Bed) -> None:
        reads, report = walker_reads_for(x86.image(), _init_mm_bed(x86, {}), _INIT_TASK_PHYS)
        assert reads is None and report.self_test is Check.SKIPPED
        assert report.reason is not None and report.reason.startswith("no DTB symbol in kallsyms")
        assert report.derived_pgd_va is None

    def test_without_init_mm_the_old_reason_stands(self, x86: _Bed) -> None:
        kallsyms = {k: v for k, v in x86.kallsyms.items() if k != "swapper_pg_dir"}
        _, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert report.reason == NO_DTB_REASON

    def test_a_named_dtb_never_runs_the_derivation(
        self, x86: _Bed, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def forbidden(*_: object) -> None:
            raise AssertionError("derivation ran with a DTB name present")

        monkeypatch.setattr(reads_module, "_dtb_from_init_mm", forbidden)
        kallsyms = dict(x86.kallsyms, init_mm=x86.va(_INIT_MM_PHYS))
        reads, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS)
        assert reads is not None and report.dtb_symbol == "swapper_pg_dir"
        assert report.derived_pgd_va is None


#: A free image page the data-side tests copy the root into: a second kernel-mapping table.
_COPIED_ROOT_PHYS = 0x24_0000


def _no_root_names(bed: _Bed) -> dict[str, int]:
    """*bed*'s kallsyms with neither a DTB name nor ``init_mm``."""
    return {k: v for k, v in bed.kallsyms.items() if k not in {"swapper_pg_dir", "init_mm"}}


def _data_side_forbidden(named: str) -> Callable[[], tuple[int, ...]]:
    """A *data_words* provider that fails the test if the walker ever asks it."""

    def forbidden() -> tuple[int, ...]:
        raise AssertionError(f"data side scanned with {named} named")

    return forbidden


class TestWalkerFromDataWords:
    def test_the_one_walking_page_aligned_word_is_the_root(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        words = (x86.va(_BANNER_PHYS) + 8, x86.va(_BANNER_PHYS), root)
        reads, report = walker_reads_for(
            x86.image(), _no_root_names(x86), _INIT_TASK_PHYS, data_words=lambda: words
        )
        assert reads is not None and report.accepted
        assert report.dtb_symbol == f"{DATA_SIDE_ROOT_LABEL} (derived)"
        assert report.derived_from == DATA_SIDE_ROOT_LABEL
        assert (report.pgd_phys, report.derived_pgd_va) == (x86.tables.root, root)
        assert reads.raw(_VMALLOC_VA, 8) == b"vmalloc!"

    def test_two_walking_tables_are_refused_with_both_roots(self, x86: _Bed) -> None:
        x86.dump.write_bytes(_COPIED_ROOT_PHYS, x86.dump.read(x86.tables.root, _PAGE))
        words = (x86.va(x86.tables.root), x86.va(_COPIED_ROOT_PHYS))
        derived = _dtb_from_data_words(x86.image(), words, _INIT_TASK_PHYS, _fmt(_X86))
        assert derived == (
            "no DTB symbol in kallsyms and no init_mm word to read one from; 2 page-aligned "
            "image VA(s) sit where init_mm.pgd would (_etext among the words after it), "
            f"2 pass the init_task self-test (passing roots: {words[0]:#x}, {words[1]:#x})"
        )

    def test_unplaced_and_unaligned_words_are_not_candidates(self, x86: _Bed) -> None:
        words = (_VMALLOC_VA, x86.va(_BANNER_PHYS) + 8, x86.va(_BANNER_PHYS))
        derived = _dtb_from_data_words(x86.image(), words, _INIT_TASK_PHYS, _fmt(_X86))
        assert isinstance(derived, str)
        assert "; 1 page-aligned image VA(s)" in derived and "0 pass" in derived
        assert derived.endswith(f"(candidate roots: {x86.va(_BANNER_PHYS):#x})")

    def test_no_words_declines_with_the_counts(self, x86: _Bed) -> None:
        reads, report = walker_reads_for(
            x86.image(), _no_root_names(x86), _INIT_TASK_PHYS, data_words=tuple
        )
        assert reads is None and report.self_test is Check.SKIPPED
        assert report.reason is not None and report.reason.endswith("(candidate roots: none)")
        assert report.derived_pgd_va is None

    def test_a_named_init_mm_is_asked_first(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {_PGD_OFFSET: x86.va(x86.tables.root)})
        forbidden = _data_side_forbidden("init_mm")
        _, report = walker_reads_for(x86.image(), kallsyms, _INIT_TASK_PHYS, data_words=forbidden)
        assert report.dtb_symbol == "init_mm+0x80 (derived)"

    def test_a_named_dtb_is_never_second_guessed_by_the_data_side(self, x86: _Bed) -> None:
        forbidden = _data_side_forbidden("a DTB")
        _, report = walker_reads_for(
            x86.image(), x86.kallsyms, _INIT_TASK_PHYS, data_words=forbidden
        )
        assert report.dtb_symbol == "swapper_pg_dir" and report.accepted
        assert report.derived_pgd_va is None and report.derived_from is None


def _tagged(va: int, tag: int = 0x3F) -> int:
    """*va* with an arm64 MTE / KASAN_SW_TAGS tag in its top byte."""
    return (va & ~(0xFF << 56)) | (tag << 56)


class TestDataWordCandidates:
    def test_one_root_in_two_spellings_is_one_candidate(self, arm: _Bed) -> None:
        root = arm.va(arm.tables.root)
        candidates = _data_word_candidates(arm.image(), (root, _tagged(root)))
        assert candidates == [_RootCandidate(f"{root:#x}", f"{root:#x}", root, arm.tables.root)]

    def test_a_tagged_spelling_does_not_refuse_its_own_root(self, arm: _Bed) -> None:
        root = arm.va(arm.tables.root)
        derived = _dtb_from_data_words(
            arm.image(), (_tagged(root), root), _INIT_TASK_PHYS, _fmt(_ARM)
        )
        assert derived == (DATA_SIDE_ROOT_LABEL, arm.tables.root, root)

    def test_distinct_roots_stay_distinct(self, x86: _Bed) -> None:
        words = (x86.va(x86.tables.root), x86.va(_BANNER_PHYS), x86.va(x86.tables.root))
        candidates = _data_word_candidates(x86.image(), words)
        assert [c.va for c in candidates] == [x86.va(x86.tables.root), x86.va(_BANNER_PHYS)]


class TestPlacedRoot:
    def test_a_page_aligned_placed_va_gives_its_phys(self, x86: _Bed) -> None:
        assert _placed_root(x86.image(), x86.va(_BANNER_PHYS)) == _BANNER_PHYS

    def test_an_unaligned_va_is_no_root(self, x86: _Bed) -> None:
        assert _placed_root(x86.image(), x86.va(_BANNER_PHYS) + 8) is None

    def test_a_va_tier_a_cannot_place_is_no_root(self, x86: _Bed) -> None:
        assert _placed_root(x86.image(), _VMALLOC_VA) is None


def _candidate(bed: _Bed, phys: int, key: str) -> _RootCandidate:
    return _RootCandidate(key, f"name-{key}", bed.va(phys), phys)


class TestSoleWalkingRoot:
    def _sole(self, bed: _Bed, *candidates: _RootCandidate) -> _RootCandidate | str:
        return _sole_walking_root(
            bed.image(), _fmt(bed.arch), _INIT_TASK_PHYS, candidates, INIT_MM_ROOT_REASON
        )

    def test_the_one_walking_candidate_is_returned(self, x86: _Bed) -> None:
        root = _candidate(x86, x86.tables.root, "0x80")
        assert self._sole(x86, _candidate(x86, _BANNER_PHYS, "0x18"), root) == root

    def test_none_passing_lists_every_candidate(self, x86: _Bed) -> None:
        refusal = self._sole(x86, _candidate(x86, _BANNER_PHYS, "0x18"))
        assert refusal == (
            "no DTB symbol in kallsyms; 1 page-aligned words in init_mm, "
            "0 pass the init_task self-test (candidate offsets: 0x18)"
        )

    def test_no_candidates_fills_the_template_with_none(self, x86: _Bed) -> None:
        assert self._sole(x86) == (
            "no DTB symbol in kallsyms; 0 page-aligned words in init_mm, "
            "0 pass the init_task self-test (candidate offsets: none)"
        )

    def test_several_passing_lists_only_the_passing(self, x86: _Bed) -> None:
        x86.dump.write_bytes(_COPIED_ROOT_PHYS, x86.dump.read(x86.tables.root, _PAGE))
        refusal = self._sole(
            x86,
            _candidate(x86, x86.tables.root, "0x80"),
            _candidate(x86, _BANNER_PHYS, "0x18"),
            _candidate(x86, _COPIED_ROOT_PHYS, "0x90"),
        )
        assert refusal == (
            "no DTB symbol in kallsyms; 3 page-aligned words in init_mm, "
            "2 pass the init_task self-test (passing offsets: 0x80, 0x90)"
        )


class TestDerivedRoot:
    def _derive(
        self, bed: _Bed, kallsyms: dict[str, int], words: object = None
    ) -> tuple[str, int, int] | str:
        return _derived_root(bed.image(), kallsyms, _INIT_TASK_PHYS, _fmt(bed.arch), words)  # type: ignore[arg-type]

    def test_a_named_init_mm_with_a_walking_word_answers(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {_PGD_OFFSET: x86.va(x86.tables.root)})
        derived = self._derive(x86, kallsyms, _data_side_forbidden("init_mm"))
        assert derived == ("init_mm+0x80", x86.tables.root, x86.va(x86.tables.root))

    def test_neither_name_nor_words_is_the_old_reason(self, x86: _Bed) -> None:
        assert self._derive(x86, _no_root_names(x86)) == NO_DTB_REASON

    def test_neither_name_asks_the_data_side(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        derived = self._derive(x86, _no_root_names(x86), lambda: (root,))
        assert derived == (DATA_SIDE_ROOT_LABEL, x86.tables.root, root)

    def test_an_init_mm_without_candidates_falls_back_to_the_data_side(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        derived = self._derive(x86, _init_mm_bed(x86, {}), lambda: (root,))
        assert derived == (DATA_SIDE_ROOT_LABEL, x86.tables.root, root)

    def test_an_unreadable_init_mm_falls_back_to_the_data_side(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        kallsyms = dict(_no_root_names(x86), init_mm=_VMALLOC_VA)
        derived = self._derive(x86, kallsyms, lambda: (root,))
        assert derived == (DATA_SIDE_ROOT_LABEL, x86.tables.root, root)

    def test_an_init_mm_without_candidates_and_no_words_keeps_its_refusal(self, x86: _Bed) -> None:
        derived = self._derive(x86, _init_mm_bed(x86, {}))
        assert isinstance(derived, str) and "0 page-aligned words in init_mm" in derived

    def test_init_mm_candidates_none_walking_are_not_second_guessed(self, x86: _Bed) -> None:
        kallsyms = _init_mm_bed(x86, {0x18: x86.va(_BANNER_PHYS)})
        derived = self._derive(x86, kallsyms, _data_side_forbidden("init_mm"))
        assert derived == (
            "no DTB symbol in kallsyms; 1 page-aligned words in init_mm, "
            "0 pass the init_task self-test (candidate offsets: 0x18)"
        )

    def test_init_mm_candidates_several_walking_are_not_second_guessed(self, x86: _Bed) -> None:
        root = x86.va(x86.tables.root)
        kallsyms = _init_mm_bed(x86, {0x18: root, _PGD_OFFSET: root})
        derived = self._derive(x86, kallsyms, _data_side_forbidden("init_mm"))
        assert isinstance(derived, str) and "2 pass" in derived


class TestRootHelpers:
    def test_anchored_root_prefers_the_named_dtb(self, x86: _Bed) -> None:
        kallsyms = dict(x86.kallsyms, init_mm=x86.va(_INIT_MM_PHYS))
        root = _anchored_root(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86), 48)
        assert root == WalkerReadsReport(
            "swapper_pg_dir",
            x86.tables.root,
            _fmt(_X86).levels,
            Check.PASSED,
            va_bits=48,
        )

    def test_anchored_root_reports_a_derived_root(self, x86: _Bed) -> None:
        root_va = x86.va(x86.tables.root)
        kallsyms = _init_mm_bed(x86, {_PGD_OFFSET: root_va})
        root = _anchored_root(x86.image(), kallsyms, _INIT_TASK_PHYS, _fmt(_X86))
        assert root == WalkerReadsReport(
            "init_mm+0x80 (derived)",
            x86.tables.root,
            _fmt(_X86).levels,
            Check.PASSED,
            derived_pgd_va=root_va,
            derived_from="init_mm+0x80",
        )

    def test_anchored_root_skips_with_the_derivations_reason(self, x86: _Bed) -> None:
        root = _anchored_root(x86.image(), _init_mm_bed(x86, {}), _INIT_TASK_PHYS, _fmt(_X86))
        assert root.self_test is Check.SKIPPED and root.pgd_phys is None
        assert root.reason is not None and root.reason.startswith("no DTB symbol in kallsyms")

    def test_rooted_walker_walks_from_the_given_root(self, x86: _Bed) -> None:
        walker = _rooted_walker(x86.image(), _fmt(_X86), x86.tables.root)
        assert walker.walk(_VMALLOC_VA) == _VMALLOC_PHYS

    def test_missing_format_reason_names_the_missing_dtb_first(self, x86: _Bed) -> None:
        kallsyms = {k: v for k, v in x86.kallsyms.items() if k != "swapper_pg_dir"}
        assert _missing_format_reason(x86.image(), kallsyms) == NO_DTB_REASON
        assert "paging format" in _missing_format_reason(x86.image(), x86.kallsyms)
