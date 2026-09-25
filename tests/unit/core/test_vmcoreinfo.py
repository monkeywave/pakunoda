"""Selection and cross-validation of vmcoreinfo notes.

Numbers here are the ones measured on `debian-12_6.1.0-28-arm64.lime`, whose
filename says 6.1.0-28 while the kernel it captured is 6.1.0-44-cloud-arm64.
The note sits at file offset 3224363064 with 15 SYMBOL() entries, states
KERNELOFFSET=40000, and every one of its symbols is exactly +0x40000 from the
ground-truth link frame -- except mem_section, which is a pointer value rather
than a symbol address and is the reason the range filter exists.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import (
    VMCOREINFO_ARTIFACT,
    RunningKernelNote,
    VMCoreinfoFacts,
    _vmcoreinfo_notes,
    note_agrees_with_table,
    running_kernel_note,
    select_vmcoreinfo,
)

RELEASE = "6.1.0-44-cloud-arm64"
SHIFT = 0x40000

#: Runtime addresses exactly as the real note prints them.
NOTE_SYMBOLS = {
    "init_uts_ns": 0xFFFF8000099F0180,
    "swapper_pg_dir": 0xFFFF8000093BA000,
    "_stext": 0xFFFF800008050000,
    "vmap_area_list": 0xFFFF80000991BFB0,
    "kallsyms_names": 0xFFFF800008D8E3A8,
    # A pointer variable under SPARSEMEM_EXTREME: the kernel prints what it
    # points at, which lands in the linear map.
    "mem_section": 0xFFFF0001FEE30380,
}

#: What kallsyms already knows, in the link frame.
KALLSYMS = {
    "_stext": 0xFFFF800008010000,
    "kallsyms_names": 0xFFFF800008D4E3A8,
}


def _note(
    *,
    offset: int = 3224363064,
    osrelease: str = RELEASE,
    symbols: dict[str, int] | None = None,
    kernel_offset: int | None = SHIFT,
    numbers: dict[str, int] | None = None,
    pagesize: int | None = 4096,
    confidence: float = 0.95,
) -> ScanResult:
    metadata: dict[str, object] = {
        "osrelease": osrelease,
        "symbols": dict(NOTE_SYMBOLS if symbols is None else symbols),
    }
    if kernel_offset is not None:
        metadata["kernel_offset"] = kernel_offset
    if numbers is not None:
        metadata["numbers"] = numbers
    if pagesize is not None:
        metadata["pagesize"] = pagesize
    return ScanResult(
        offset=offset,
        scanner_name="vmcoreinfo",
        confidence=confidence,
        evidence=("osrelease_found",),
        artifact_type=VMCOREINFO_ARTIFACT,
        metadata=metadata,
    )


class TestSelection:
    def test_accepts_the_note_matching_the_running_kernel(self) -> None:
        facts, rejections = select_vmcoreinfo(
            [_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert rejections == ()
        assert facts is not None
        assert facts.osrelease == RELEASE
        assert facts.kernel_offset == SHIFT
        assert facts.cross_validated
        assert facts.compared_symbols == 2

    def test_symbols_are_returned_in_the_link_frame(self) -> None:
        """Every value must be de-shifted, and must agree with kallsyms where both know it."""
        facts, _ = select_vmcoreinfo(
            [_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        assert facts.symbols["_stext"] == KALLSYMS["_stext"]
        assert facts.symbols["kallsyms_names"] == KALLSYMS["kallsyms_names"]
        assert facts.symbols["swapper_pg_dir"] == 0xFFFF80000937A000

    def test_a_pointer_value_masquerading_as_a_symbol_is_dropped(self) -> None:
        """mem_section: the value is in the linear map, so it cannot be a static symbol.

        Emitting it would put a slab address in the profile under a symbol
        name -- the same defect `find_layout_anomalies` was written to catch,
        arriving through a different door.
        """
        facts, _ = select_vmcoreinfo(
            [_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        assert "mem_section" not in facts.symbols
        assert "init_uts_ns" in facts.symbols

    def test_rejects_a_note_from_a_different_kernel(self) -> None:
        """Page cache holds notes from kernels that are not running."""
        stale = _note(osrelease="5.15.0-173-generic")
        facts, rejections = select_vmcoreinfo(
            [stale],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is None
        assert len(rejections) == 1
        assert "5.15.0-173-generic" in rejections[0]

    def test_rejects_a_note_whose_symbols_do_not_share_one_displacement(self) -> None:
        """Two displacements mean two kernels, whatever the OSRELEASE says."""
        inconsistent = dict(NOTE_SYMBOLS)
        inconsistent["kallsyms_names"] += 0x1000
        facts, rejections = select_vmcoreinfo(
            [_note(symbols=inconsistent)],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is None
        assert "distinct displacements" in rejections[0]

    def test_rejects_a_note_whose_stated_offset_contradicts_the_measurement(self) -> None:
        facts, rejections = select_vmcoreinfo(
            [_note(kernel_offset=0x200000)],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is None
        assert "contradicts" in rejections[0]

    def test_derives_the_offset_when_the_kernel_does_not_print_it(self) -> None:
        """Pre-KERNELOFFSET kernels are handled by the same agreement check."""
        facts, rejections = select_vmcoreinfo(
            [_note(kernel_offset=None)],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert rejections == ()
        assert facts is not None
        assert facts.kernel_offset == SHIFT

    def test_refuses_a_note_it_can_neither_place_nor_check(self) -> None:
        """No KERNELOFFSET and no overlap: the frame is unknowable, so decline."""
        facts, rejections = select_vmcoreinfo(
            [_note(kernel_offset=None)],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols={},
        )
        assert facts is None
        assert "no symbol overlap" in rejections[0]

    def test_accepts_without_overlap_when_the_kernel_states_the_offset(self) -> None:
        facts, _ = select_vmcoreinfo(
            [_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols={},
        )
        assert facts is not None
        assert not facts.cross_validated
        assert facts.compared_symbols == 0

    def test_skips_a_stale_note_and_takes_the_live_one(self) -> None:
        facts, rejections = select_vmcoreinfo(
            [_note(osrelease="6.1.0-28-arm64", offset=0x1000), _note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        assert facts.osrelease == RELEASE
        assert len(rejections) == 1

    def test_no_banner_means_the_symbol_check_decides_alone(self) -> None:
        facts, _ = select_vmcoreinfo(
            [_note(osrelease="anything-at-all")],
            arch=AARCH64,
            kernel_release="",
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        assert facts.cross_validated

    def test_ignores_results_from_other_scanners(self) -> None:
        other = ScanResult(
            offset=0,
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=(),
            artifact_type="linux_banner",
            metadata={"osrelease": RELEASE},
        )
        facts, rejections = select_vmcoreinfo(
            [other],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is None
        assert rejections == ()


class TestFacts:
    def _facts(self, numbers: dict[str, int]) -> VMCoreinfoFacts:
        result, _ = select_vmcoreinfo(
            [_note(numbers=numbers)],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert result is not None
        return result

    def test_exposes_the_aarch64_layout_constants(self) -> None:
        facts = self._facts(
            {
                "kimage_voffset": 0xFFFF7FFE34400000,
                "PHYS_OFFSET": 0x40000000,
                "VA_BITS": 48,
                "MODULES_VADDR": 0xFFFF800000000000,
                "MODULES_END": 0xFFFF800008000000,
                "VMALLOC_START": 0xFFFF800008000000,
                "VMALLOC_END": 0xFFFFFBFFF0000000,
            }
        )
        assert facts.kimage_voffset == 0xFFFF7FFE34400000
        assert facts.phys_offset == 0x40000000
        assert facts.va_bits == 48
        assert facts.modules_range == (0xFFFF800000000000, 0xFFFF800008000000)
        assert facts.vmalloc_range == (0xFFFF800008000000, 0xFFFFFBFFF0000000)

    @pytest.mark.parametrize(
        ("numbers", "expected"),
        [
            ({"pgtable_l5_enabled": 1}, True),
            ({"pgtable_l5_enabled": 0}, False),
            ({}, None),
        ],
    )
    def test_la57_distinguishes_off_from_unstated(
        self, numbers: dict[str, int], expected: bool | None
    ) -> None:
        """A kernel that says nothing has not said "4-level"."""
        assert self._facts(numbers).la57_enabled is expected

    def test_ranges_are_absent_rather_than_empty_on_x86_64(self) -> None:
        """x86_64 notes carry no MODULES_VADDR at all -- verified across the corpus."""
        facts = self._facts({"phys_base": 9072279552})
        assert facts.modules_range is None
        assert facts.vmalloc_range is None
        assert facts.phys_base == 9072279552

    def test_symbols_cannot_be_mutated_by_a_consumer(self) -> None:
        facts = self._facts({})
        with pytest.raises(TypeError):
            facts.symbols["_stext"] = 0  # type: ignore[index]


def test_x86_64_floor_drops_direct_map_values() -> None:
    """The range filter is per-architecture, not an ARM64 literal."""
    note = _note(
        osrelease="6.1.0-44-cloud-amd64",
        symbols={
            "_stext": 0xFFFFFFFF81000000,
            "page_offset_base": 0xFFFF888000000000,
        },
        kernel_offset=0,
    )
    facts, _ = select_vmcoreinfo(
        [note],
        arch=X86_64,
        kernel_release="6.1.0-44-cloud-amd64",
        kallsyms_symbols={"_stext": 0xFFFFFFFF81000000},
    )
    assert facts is not None
    assert "_stext" in facts.symbols
    assert "page_offset_base" not in facts.symbols


class TestStructLayoutThreading:
    """OFFSET()/SIZE() lines must reach `VMCoreinfoFacts`, not be dropped.

    The scanner already parses them into ``metadata["offsets"]`` and
    ``metadata["sizes"]``; before Tier 1 those were discarded when the facts
    were built. These pin that they now surface, verbatim and immutable, since
    an intra-struct offset carries no KASLR frame and must not be shifted.
    """

    def _layout_note(self) -> ScanResult:
        return ScanResult(
            offset=3224363064,
            scanner_name="vmcoreinfo",
            confidence=0.95,
            evidence=("osrelease_found",),
            artifact_type=VMCOREINFO_ARTIFACT,
            metadata={
                "osrelease": RELEASE,
                "kernel_offset": SHIFT,
                "symbols": dict(NOTE_SYMBOLS),
                "offsets": {
                    "task_struct": {"comm": 3000, "pid": 2464, "tasks": 2000},
                    "cred": {"uid": 4},
                },
                "sizes": {"task_struct": 9088, "cred": 176},
            },
        )

    def _facts(self) -> VMCoreinfoFacts:
        facts, _ = select_vmcoreinfo(
            [self._layout_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        return facts

    def test_offsets_and_sizes_surface(self) -> None:
        facts = self._facts()
        assert facts.struct_offsets["task_struct"]["comm"] == 3000
        assert facts.struct_sizes["task_struct"] == 9088
        assert facts.struct_sizes["cred"] == 176

    def test_accessors_read_published_and_unpublished_alike(self) -> None:
        facts = self._facts()
        assert facts.member_offset("task_struct", "pid") == 2464
        assert facts.member_offset("task_struct", "nonexistent") is None
        assert facts.member_offset("no_such_struct", "x") is None
        assert facts.struct_size("task_struct") == 9088
        assert facts.struct_size("no_such_struct") is None

    def test_offsets_are_not_shifted(self) -> None:
        """A field offset is intra-struct; the KASLR shift applies to symbols only."""
        facts = self._facts()
        # tasks sits at 2000 in the struct regardless of the +0x40000 KASLR frame.
        assert facts.member_offset("task_struct", "tasks") == 2000

    def test_a_note_without_layout_lines_yields_empty_maps(self) -> None:
        """The fields default to empty, so every accepted note is fully formed."""
        facts, _ = select_vmcoreinfo(
            [_note()],
            arch=AARCH64,
            kernel_release=RELEASE,
            kallsyms_symbols=KALLSYMS,
        )
        assert facts is not None
        assert dict(facts.struct_offsets) == {}
        assert dict(facts.struct_sizes) == {}
        assert facts.member_offset("task_struct", "pid") is None
        assert facts.struct_size("task_struct") is None


class TestRunningKernelNote:
    """The note names the running kernel among the releases the banners carry."""

    def test_note_matching_a_banner_release_is_returned_in_runtime_frame(self) -> None:
        note = running_kernel_note(
            [_note()], arch=AARCH64, releases={RELEASE, "6.1.0-99-arm64"}
        )
        assert note is not None
        assert note.osrelease == RELEASE
        assert note.kernel_offset == SHIFT
        assert note.note_phys == 3224363064
        assert note.symbols["_stext"] == NOTE_SYMBOLS["_stext"]
        assert "mem_section" not in note.symbols  # pointer value, not a symbol

    def test_note_naming_no_banner_release_is_ignored(self) -> None:
        assert running_kernel_note(
            [_note(osrelease="%s")], arch=AARCH64, releases={RELEASE}
        ) is None

    def test_notes_naming_two_candidate_releases_cancel_out(self) -> None:
        other = "6.1.0-99-arm64"
        notes = [_note(), _note(offset=1, osrelease=other)]
        assert running_kernel_note(
            notes, arch=AARCH64, releases={RELEASE, other}
        ) is None

    def test_missing_kernel_offset_is_none(self) -> None:
        note = running_kernel_note(
            [_note(kernel_offset=None)], arch=AARCH64, releases={RELEASE}
        )
        assert note is not None and note.kernel_offset is None


class TestNoteAgreesWithTable:
    """A raw kallsyms decode is the running kernel's in either frame, never another build's."""

    @staticmethod
    def _running(kernel_offset: int | None = SHIFT) -> RunningKernelNote:
        note = running_kernel_note(
            [_note(kernel_offset=kernel_offset)], arch=AARCH64, releases={RELEASE}
        )
        assert note is not None
        return note

    def test_runtime_frame_table_agrees(self) -> None:
        runtime = {name: NOTE_SYMBOLS[name] for name in ("_stext", "kallsyms_names")}
        assert note_agrees_with_table(self._running(), runtime) is True

    def test_link_frame_table_agrees_at_kernel_offset(self) -> None:
        assert note_agrees_with_table(self._running(), KALLSYMS) is True

    def test_other_build_is_contradicted(self) -> None:
        other = dict(KALLSYMS, kallsyms_names=KALLSYMS["kallsyms_names"] + 0x40)
        assert note_agrees_with_table(self._running(), other) is False

    def test_single_displacement_off_frame_is_contradicted(self) -> None:
        moved = {name: address - 0x1000 for name, address in KALLSYMS.items()}
        assert note_agrees_with_table(self._running(), moved) is False

    def test_any_single_displacement_agrees_without_stated_offset(self) -> None:
        moved = {name: address - 0x1000 for name, address in KALLSYMS.items()}
        assert note_agrees_with_table(self._running(None), moved) is True

    def test_no_shared_symbol_is_unjudged(self) -> None:
        assert note_agrees_with_table(self._running(), {"unrelated": 1}) is None


class TestVmcoreinfoNotes:
    def test_yields_only_notes_with_their_release(self) -> None:
        note, unstated = _note(), _note(offset=0x10, osrelease="")
        banner = ScanResult(
            offset=0x20, scanner_name="linux_banner", confidence=0.9,
            evidence=(), artifact_type="banner", metadata={"osrelease": RELEASE},
        )
        assert list(_vmcoreinfo_notes([banner, note, unstated])) == [
            (note, RELEASE), (unstated, ""),
        ]
