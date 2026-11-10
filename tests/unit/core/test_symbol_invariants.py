"""Tests for the assembled-symbol-table consistency checks.

Every address here is measured from the corpus. The two defects being pinned
were emitted silently: a linear-map slab address published as `init_mm`, and a
profile carrying two independently-based symbol halves 0x50000 apart.
"""

from __future__ import annotations

import functools
import json
import pathlib
from typing import Any, NamedTuple

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.symbol_invariants import (
    AddressClass,
    InvariantStatus,
    _align_up,
    _padded_percpu_span,
    _prefixed_symbols,
    check_kallsyms_num_syms,
    check_kernel_text_ordering,
    check_ksymtab_bound_pairs,
    check_ksymtab_slot_symbols,
    check_ksymtab_stride,
    check_symbol_invariants,
    classify_kallsyms_symbols,
    find_base_disagreements,
    find_ksymtab_tables,
    find_layout_anomalies,
    find_unpaired_ksymtab_bounds,
    is_plausible_relative_base,
    omit_anomalous_symbols,
    percpu_offset_span,
    symbol_span,
)
from pakunoda.pipeline import _apply_symbol_aliases
from pakunoda.pipeline_stages.research import _research_symbol_class
from tests.conftest import image_va_floor

# --- debian-12_6.1.0-28-arm64, as actually emitted -------------------------
DEBIAN_12_ARM64 = {
    "_stext": 0xFFFF_8000_0800_0000,
    "_etext": 0xFFFF_8000_08BC_0000,
    "init_task": 0xFFFF_8000_0985_8C80,
    "swapper_pg_dir": 0xFFFF_8000_093B_A000,
    "linux_banner": 0xFFFF_8000_08D6_29B8,
    # A slab-allocated mm_struct in the linear map: the active_mm fallback in
    # the old init_mm pgd scan returned a user mm_struct instead of init_mm.
    "init_mm": 0xFFFF_0000_C4C3_70C0,
}

#: fedora-40 6.8.5 aarch64, ground-truth-correct values.
FEDORA_40_AARCH64 = {
    "_text": 0xFFFF_8000_8000_0000,
    "init_task": 0xFFFF_8000_82CE_40C0,
    "init_mm": 0xFFFF_8000_82E4_D000,
    "swapper_pg_dir": 0xFFFF_8000_8224_A000,
}

#: alma-8 x86_64, which agreed with dwarf2json exactly.
ALMA_8_X86_64 = {
    "_text": 0xFFFF_FFFF_8100_0000,
    "init_task": 0xFFFF_FFFF_82A1_8840,
    "init_mm": 0xFFFF_FFFF_82A0_D000,
}


class TestKernelImageFloor:
    def test_arm64_floor_excludes_module_space_as_well_as_the_linear_map(self) -> None:
        """Inverted deliberately: the floor is `KIMAGE_VADDR`, not `MODULES_VADDR`.

        This test used to pin 0xFFFF_8000_0000_0000, which is `MODULES_VADDR`
        == `_PAGE_END(48)`: the bottom of module space, a full 0x8000... above
        `PAGE_OFFSET` but `MODULES_VSIZE` below where the image is actually
        linked. The window now begins at `KIMAGE_VADDR == MODULES_END`, so it
        excludes module space as well as the linear map, and that is what every
        consumer of it asks for. Not one of them wants a module address to
        count as image, and `recovery.module_list` uses the exclusion of module
        space as its only discriminator: every `module.list` entry lives in a
        module's own allocation, and the single ring member inside the image
        window is the global list head in `.data`.

        The old literal is kept below as the thing the new floor is measured
        against, so this inversion reads as the deliberate change it is rather
        than as a mistyped constant: the two differ by exactly `MODULES_VSIZE`.
        """
        floor = image_va_floor(AArch64Arch())
        modules_vaddr = 0xFFFF_8000_0000_0000
        assert floor == 0xFFFF_8000_0800_0000
        assert floor - modules_vaddr == 128 * 1024 * 1024

    def test_arm64_floor_is_above_its_own_kernel_va_range_start(self) -> None:
        """The wide range must stay wide so pointer-following keeps working."""
        arch = AArch64Arch()
        assert arch.kernel_va_range[0] < image_va_floor(arch)

    def test_x86_64_inherits_a_correct_floor(self) -> None:
        arch = X86_64Arch()
        floor = image_va_floor(arch)
        assert floor == 0xFFFF_FFFF_8000_0000
        assert floor == arch.kernel_text_vaddr_range[0]


class TestLayoutAnomalies:
    def test_linear_map_address_is_flagged(self) -> None:
        anomalies = find_layout_anomalies(DEBIAN_12_ARM64, AArch64Arch())
        assert [a.symbol for a in anomalies] == ["init_mm"]
        assert "linear map" in anomalies[0].reason

    def test_correct_arm64_profile_is_clean(self) -> None:
        assert find_layout_anomalies(FEDORA_40_AARCH64, AArch64Arch()) == ()

    def test_correct_x86_64_profile_is_clean(self) -> None:
        assert find_layout_anomalies(ALMA_8_X86_64, X86_64Arch()) == ()

    def test_non_kernel_address_is_flagged(self) -> None:
        anomalies = find_layout_anomalies({"init_task": 0x40_0000}, AArch64Arch())
        assert anomalies[0].reason == "not a kernel virtual address"

    def test_zero_address_is_flagged(self) -> None:
        assert find_layout_anomalies({"linux_banner": 0}, AArch64Arch())

    def test_a_uniformly_shifted_profile_cannot_be_detected(self) -> None:
        """Documents the limit: this is why the shift bug needed the arch fix.

        Every fedora-40 symbol was 0x78000000 low, yet nothing inside the profile
        contradicted anything else, so no invariant over the table can see it.
        """
        shifted = {k: v - 0x7800_0000 for k, v in FEDORA_40_AARCH64.items()}
        assert find_layout_anomalies(shifted, AArch64Arch()) == ()

    def test_tagged_pointer_is_canonicalised_before_the_floor_test(self) -> None:
        """KASAN_SW_TAGS / MTE put an allocation tag in the top byte."""
        tagged = 0x3FFF_8000_8224_A000
        assert find_layout_anomalies({"swapper_pg_dir": tagged}, AArch64Arch()) == ()

    def test_anomalies_are_reported_in_symbol_order(self) -> None:
        anomalies = find_layout_anomalies({"zzz": 0, "aaa": 0, "mmm": 0}, AArch64Arch())
        assert [a.symbol for a in anomalies] == ["aaa", "mmm", "zzz"]


#: Four of the 355 per-CPU symbols a live `debian-12_6.1.0-28-amd64` run
#: flagged, with the section-relative offsets `CONFIG_ABSOLUTE_PERCPU` stores
#: instead of addresses, as measured. Every one is correct and every one was
#: reported as an anomaly, which is what buried the rest of the run's warnings.
#: All 355 carry `A`, and nothing else in that run's 81,957 symbols does.
X86_64_PERCPU = {
    "x86_cpu_to_apicid": 0x1_9178,
    "xen_vcpu": 0x1_E0E0,
    "xfd_state": 0x1_FB20,
    "xskmap_flush_list": 0x3_0DA0,
}
X86_64_PERCPU_TYPES = dict.fromkeys(X86_64_PERCPU, "A")

#: The section end from the same run. It is `A` too, and it sits at exactly the
#: width it defines.
X86_64_PERCPU_END = 0x3_4000


class TestClassifyKallsymsSymbols:
    def test_text_and_data_letters_are_kernel_image(self) -> None:
        symbols = {"a": 0xFFFF_FFFF_8100_0000, "b": 0xFFFF_FFFF_8200_0000}
        classes = classify_kallsyms_symbols({"a": "T", "b": "d"}, symbols, X86_64Arch())
        assert set(classes.values()) == {AddressClass.KERNEL_IMAGE}

    def test_absolute_percpu_offsets_are_classified_by_letter_and_encoding(
        self,
    ) -> None:
        classes = classify_kallsyms_symbols(X86_64_PERCPU_TYPES, X86_64_PERCPU, X86_64Arch())
        assert set(classes.values()) == {AddressClass.PERCPU_OFFSET}

    def test_an_absolute_symbol_that_is_a_kernel_va_is_not_percpu(self) -> None:
        """`A` says "not an address"; the encoding check is what says per-CPU."""
        classes = classify_kallsyms_symbols(
            {"odd": "A"}, {"odd": 0xFFFF_FFFF_8100_0000}, X86_64Arch()
        )
        assert classes["odd"] is AddressClass.UNKNOWN

    def test_arm64_has_no_percpu_encoding_so_absolute_stays_unknown(self) -> None:
        """ARM64 stores per-CPU symbols as real VAs, so `A` means something else."""
        arch = AArch64Arch()
        assert not arch.has_absolute_percpu
        classes = classify_kallsyms_symbols(
            {"a_sym": "A", "init_mm": "D"},
            {"a_sym": 0x100, "init_mm": 0xFFFF_8000_098D_C448},
            arch,
        )
        assert classes["a_sym"] is AddressClass.UNKNOWN
        assert classes["init_mm"] is AddressClass.KERNEL_IMAGE

    def test_a_data_symbol_holding_a_non_va_stays_kernel_image(self) -> None:
        """The letter is read before the encoding, so a broken `d` stays broken.

        Reading the encoding first would classify any data symbol whose recovery
        went wrong as a per-CPU offset and excuse it, which is the opposite of
        the point.
        """
        classes = classify_kallsyms_symbols(
            {"init_mm": "D", "start_kernel": "T"},
            {"init_mm": 0x100, "start_kernel": 0x100},
            X86_64Arch(),
        )
        assert set(classes.values()) == {AddressClass.KERNEL_IMAGE}

    def test_a_symbol_with_no_address_is_omitted(self) -> None:
        assert classify_kallsyms_symbols({"gone": "T"}, {}, X86_64Arch()) == {}


class TestSymbolSpan:
    """`symbol_span`'s own contract, independent of `percpu_offset_span`'s use of it."""

    def test_both_names_present_and_ordered_give_their_difference(self) -> None:
        symbols = {"a": 0x1000, "b": 0x9000}
        assert symbol_span(symbols, "a", "b") == 0x8000

    def test_a_missing_name_is_no_opinion(self) -> None:
        assert symbol_span({"a": 0x1000}, "a", "b") is None
        assert symbol_span({}, "a", "b") is None

    def test_an_inverted_pair_is_no_opinion_rather_than_a_negative_span(
        self,
    ) -> None:
        assert symbol_span({"a": 0x1000, "b": 0}, "a", "b") is None

    def test_equal_addresses_are_no_opinion_rather_than_a_zero_span(self) -> None:
        """`end` must come strictly after `start`; a zero span bounds nothing."""
        assert symbol_span({"a": 0x1000, "b": 0x1000}, "a", "b") is None

    def test_names_are_positional_not_hardcoded(self) -> None:
        """The pair is generic: any two symbol names bound the same way."""
        symbols = {"__bss_stop": 0x9000, "init_task": 0x1000}
        assert symbol_span(symbols, "init_task", "__bss_stop") == 0x8000


class TestPercpuOffsetSpan:
    def test_both_bounds_give_the_section_width(self) -> None:
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": 0x3_F000}
        assert percpu_offset_span(symbols) == 0x3_F000

    def test_a_missing_bound_is_no_opinion(self) -> None:
        """CONFIG_KALLSYMS_ALL=n, and the ARM64 dump in the corpus."""
        assert percpu_offset_span({"__per_cpu_start": 0}) is None
        assert percpu_offset_span({}) is None

    def test_an_inverted_pair_is_no_opinion_rather_than_a_negative_width(
        self,
    ) -> None:
        assert percpu_offset_span({"__per_cpu_start": 0x1000, "__per_cpu_end": 0}) is None


class TestPercpuSpanFromBTF:
    """The BTF `.data..percpu` DATASEC size wins over the symbol pair.

    Measured on the stripped target build: the DATASEC size is 184,104 and
    `__per_cpu_end` is `0x2cf28`, which is the same number, so preferring BTF
    changes no answer where both sources exist. It changes the answer where
    only BTF does -- every `CONFIG_KALLSYMS_ALL=n` kernel -- and that is the
    regime whose per-CPU symbols come from the DATASEC in the first place.
    """

    #: `__per_cpu_end` on the target vmlinux, and the DATASEC size beside it.
    _TARGET_END = 0x2CF28

    def test_the_btf_span_answers_where_the_bounds_are_absent(self) -> None:
        assert percpu_offset_span({}, self._TARGET_END) == self._TARGET_END

    def test_the_btf_span_is_preferred_over_the_symbol_pair(self) -> None:
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": 0x1000}
        assert percpu_offset_span(symbols, self._TARGET_END) == self._TARGET_END

    def test_no_btf_span_leaves_the_symbol_pair_answering(self) -> None:
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": self._TARGET_END}
        assert percpu_offset_span(symbols, None) == self._TARGET_END

    def test_a_zero_span_is_not_a_bound(self) -> None:
        """A DATASEC of size zero bounds nothing and must not convict.

        Zero would make every per-CPU offset but zero itself "outside the
        section", which deletes them -- the exact avalanche the class map
        exists to prevent, re-entered through the span instead.
        """
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": self._TARGET_END}
        assert percpu_offset_span(symbols, 0) == self._TARGET_END
        assert percpu_offset_span({}, 0) is None

    def test_it_reaches_find_layout_anomalies(self) -> None:
        """The span threads through, so a bound-less table is still judged."""
        symbols = {"current_task": 0x1AD00, "bogus": 0x9_0000}
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        anomalies = find_layout_anomalies(
            symbols, X86_64Arch(), classes=classes, percpu_span=self._TARGET_END
        )
        assert [a.symbol for a in anomalies] == ["bogus"]


class TestPercpuSpanPageAlignedEnd:
    """`__per_cpu_end` sits after the page padding the DATASEC size omits.

    Measured on RHEL 9 5.14: the DATASEC size is `0x36100` (the last variable,
    `apf_reason`, ends there) and `__per_cpu_end` is `0x37000`.
    """

    _DATASEC_SIZE = 0x3_6100
    _PADDED_END = 0x3_7000

    def test_a_page_padded_end_widens_the_btf_span(self) -> None:
        symbols = {"__per_cpu_end": self._PADDED_END}
        span = percpu_offset_span(symbols, self._DATASEC_SIZE, alignment=0x1000)
        assert span == self._PADDED_END

    @pytest.mark.parametrize(
        ("end", "alignment"),
        [
            pytest.param(0x3_8000, 0x1000, id="end-beyond-the-padding"),
            pytest.param(_PADDED_END, None, id="no-alignment"),
            pytest.param(0x3_6000, 0x1000, id="end-below-the-btf-span"),
        ],
    )
    def test_btf_still_answers(self, end: int, alignment: int | None) -> None:
        symbols = {"__per_cpu_end": end}
        span = percpu_offset_span(symbols, self._DATASEC_SIZE, alignment=alignment)
        assert span == self._DATASEC_SIZE

    def test_find_layout_anomalies_keeps_the_end_and_flags_past_it(self) -> None:
        symbols = {"__per_cpu_end": self._PADDED_END, "bogus": 0x3_8000}
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        anomalies = find_layout_anomalies(
            symbols, X86_64Arch(), classes=classes, percpu_span=self._DATASEC_SIZE
        )
        assert [a.symbol for a in anomalies] == ["bogus"]

    @pytest.mark.parametrize(
        ("end", "alignment", "expected"),
        [
            pytest.param(_PADDED_END, 0x1000, _PADDED_END, id="padded-end"),
            pytest.param(None, 0x1000, _DATASEC_SIZE, id="no-end-marker"),
            pytest.param(_PADDED_END, 0, _DATASEC_SIZE, id="zero-alignment"),
            pytest.param(_DATASEC_SIZE, 0x1000, _DATASEC_SIZE, id="end-equals-span"),
        ],
    )
    def test_padded_percpu_span(self, end: int | None, alignment: int, expected: int) -> None:
        assert _padded_percpu_span(self._DATASEC_SIZE, end, alignment) == expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(0x3_6100, 0x3_7000), (0x3_7000, 0x3_7000), (0, 0), (1, 0x1000)],
    )
    def test_align_up(self, value: int, expected: int) -> None:
        assert _align_up(value, 0x1000) == expected


class TestClassAwareLayoutAnomalies:
    def test_percpu_offsets_are_not_flagged_against_the_image_floor(self) -> None:
        """The avalanche, in one assertion."""
        arch = X86_64Arch()
        assert len(find_layout_anomalies(dict(X86_64_PERCPU), arch)) == 4
        classes = classify_kallsyms_symbols(X86_64_PERCPU_TYPES, X86_64_PERCPU, arch)
        assert find_layout_anomalies(dict(X86_64_PERCPU), arch, classes=classes) == ()

    def test_a_percpu_offset_past_the_section_end_is_flagged(self) -> None:
        symbols = {
            "__per_cpu_start": 0,
            "__per_cpu_end": 0x1000,
            "xen_vcpu": 0x2_A100,
        }
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        (anomaly,) = find_layout_anomalies(symbols, X86_64Arch(), classes=classes)
        assert anomaly.symbol == "xen_vcpu"
        assert "per-CPU section" in anomaly.reason

    def test_the_section_end_marker_is_not_flagged_by_its_own_bound(self) -> None:
        """`__per_cpu_end` sits at exactly the width it defines."""
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": X86_64_PERCPU_END}
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        assert find_layout_anomalies(symbols, X86_64Arch(), classes=classes) == ()

    def test_unknown_never_flags_whatever_the_address(self) -> None:
        classes = {"nonsense": AddressClass.UNKNOWN}
        assert find_layout_anomalies({"nonsense": 0x1}, AArch64Arch(), classes=classes) == ()

    def test_an_absent_name_defaults_to_kernel_image(self) -> None:
        """Back-compat: supplying a partial map must not weaken the check."""
        anomalies = find_layout_anomalies(
            DEBIAN_12_ARM64, AArch64Arch(), classes={"_stext": AddressClass.KERNEL_IMAGE}
        )
        assert [a.symbol for a in anomalies] == ["init_mm"]

    def test_a_physical_address_inside_the_dump_is_not_flagged(self) -> None:
        """`init_task_comm`, as `init_task_finder` reports it on the ARM64 dump.

        `init_task` is at phys `0x1d5458c80` and "swapper/0\\0" sits `0x778`
        into the struct. The kernel-image floor is simply not a question that
        can be asked of that number.
        """
        symbols = {"init_task_comm": 0x1D54_593F8}
        classes = {"init_task_comm": AddressClass.PHYSICAL}
        assert (
            find_layout_anomalies(
                symbols,
                AArch64Arch(),
                classes=classes,
                physical_ranges=((0x4000_0000, 0x2_3FFF_FFFF),),
            )
            == ()
        )

    def test_a_physical_address_outside_every_segment_is_flagged(self) -> None:
        anomalies = find_layout_anomalies(
            {"init_task_comm": 0x10},
            AArch64Arch(),
            classes={"init_task_comm": AddressClass.PHYSICAL},
            physical_ranges=((0x4000_0000, 0x2_3FFF_FFFF),),
        )
        assert anomalies[0].address_class is AddressClass.PHYSICAL
        assert "physical range" in anomalies[0].reason

    def test_physical_is_no_opinion_without_ranges(self) -> None:
        assert (
            find_layout_anomalies(
                {"init_task_comm": 0x10},
                AArch64Arch(),
                classes={"init_task_comm": AddressClass.PHYSICAL},
            )
            == ()
        )

    def test_a_module_address_is_judged_by_its_own_region(self) -> None:
        """MODULE is no longer the image-floor test with another noun.

        debian-12's lowest real `struct module` passes; a linear-map slab
        address does not, and the reason names the linear map.
        """
        arch = AArch64Arch()
        classes = {"a_mod_sym": AddressClass.MODULE}
        assert (
            find_layout_anomalies({"a_mod_sym": 0xFFFF_8000_2018_00C8}, arch, classes=classes) == ()
        )
        (anomaly,) = find_layout_anomalies(
            {"a_mod_sym": 0xFFFF_0000_C4C3_70C0}, arch, classes=classes
        )
        assert "a module symbol" in anomaly.reason
        assert "linear map" in anomaly.reason

    def test_the_anomaly_carries_the_class_that_rejected_it(self) -> None:
        (anomaly,) = find_layout_anomalies(DEBIAN_12_ARM64, AArch64Arch())
        assert anomaly.address_class is AddressClass.KERNEL_IMAGE


class TestModuleClass:
    """`AddressClass.MODULE`: kernel VA, not the linear map, inside the module region."""

    _MODULE = {"tcp6_seq_ops": AddressClass.MODULE}
    #: Post-6.6 arm64: module space `[0xffff800000000000, 0xffff800080000000)`
    #: lies wholly below `KIMAGE_VADDR`.
    _BELOW_IMAGE_FLOOR = 0xFFFF_8000_7A01_6000

    def test_aarch64_module_below_the_image_floor_is_kept(self) -> None:
        arch = AArch64Arch()
        table = {"tcp6_seq_ops": self._BELOW_IMAGE_FLOOR}
        assert (
            find_layout_anomalies(
                table, arch, classes=self._MODULE, kernel_version="6.8.0-106-generic"
            )
            == ()
        )

    def test_the_same_address_classed_kernel_image_is_convicted(self) -> None:
        """The defect this class fixes, pinned from the other side."""
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": self._BELOW_IMAGE_FLOOR},
            AArch64Arch(),
            kernel_version="6.8.0-106-generic",
        )
        assert anomaly.address_class is AddressClass.KERNEL_IMAGE

    def test_aarch64_linear_map_address_is_convicted(self) -> None:
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": 0xFFFF_0000_C4BF_70C0},
            AArch64Arch(),
            classes=self._MODULE,
        )
        assert anomaly.address_class is AddressClass.MODULE
        assert "linear map" in anomaly.reason

    def test_not_a_kernel_va_is_convicted(self) -> None:
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": 0x1000},
            AArch64Arch(),
            classes=self._MODULE,
        )
        assert anomaly.reason == "not a kernel virtual address"

    def test_39_bit_layout_is_keyed_by_va_bits(self) -> None:
        """At 39 bits `MODULES_VADDR` is 0xffffffc000000000; below it is linear map."""
        arch = AArch64Arch()
        assert (
            find_layout_anomalies(
                {"tcp6_seq_ops": 0xFFFF_FFC0_1000_0000},
                arch,
                classes=self._MODULE,
                va_bits=39,
            )
            == ()
        )
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": 0xFFFF_FF80_1000_0000},
            arch,
            classes=self._MODULE,
            va_bits=39,
        )
        assert "linear map" in anomaly.reason

    def test_the_test_runs_in_the_running_frame(self) -> None:
        """A de-shifted address is re-shifted before either window is consulted."""
        arch = AArch64Arch()
        shift = 0x1_0000_0000
        runtime = 0xFFFF_8000_2000_0000
        stored = arch.deshift_va(runtime, shift)
        table = {"tcp6_seq_ops": stored}
        assert find_layout_anomalies(table, arch, classes=self._MODULE, kaslr_shift=shift) == ()
        (anomaly,) = find_layout_anomalies(table, arch, classes=self._MODULE)
        assert "linear map" in anomaly.reason

    def test_a_published_window_replaces_the_derived_one(self) -> None:
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": self._BELOW_IMAGE_FLOOR},
            AArch64Arch(),
            classes=self._MODULE,
            published_module_window=(0xFFFF_8000_7B00_0000, 0xFFFF_FDFF_BFFF_FFFF),
        )
        assert "outside the module region" in anomaly.reason

    def test_x86_module_region_admits_a_real_module_and_refuses_the_image(self) -> None:
        arch = X86_64Arch()
        assert (
            find_layout_anomalies(
                {"tcp6_seq_ops": 0xFFFF_FFFF_C001_6000}, arch, classes=self._MODULE
            )
            == ()
        )
        (anomaly,) = find_layout_anomalies(
            {"tcp6_seq_ops": 0xFFFF_FFFF_8100_0000}, arch, classes=self._MODULE
        )
        assert "outside the module region" in anomaly.reason

    def test_x86_kernel_image_class_is_unchanged(self) -> None:
        """No new argument reaches the image test: a module VA passes it as before."""
        assert (
            find_layout_anomalies(
                {"tcp6_seq_ops": 0xFFFF_FFFF_C001_6000},
                X86_64Arch(),
                kaslr_shift=0x2A00_0000,
            )
            == ()
        )

    def test_an_architecture_without_a_window_keeps_the_weaker_tests(self) -> None:
        """A None window declines; kernel VA and the linear map still judge."""
        arch = AArch64Arch()
        assert arch.module_va_range(va_bits=52) is None
        assert (
            find_layout_anomalies(
                {"tcp6_seq_ops": self._BELOW_IMAGE_FLOOR},
                arch,
                classes=self._MODULE,
                va_bits=52,
            )
            == ()
        )


class TestResearchSymbolClass:
    """`init_task_comm` is the one producer that reports a physical address.

    `research/structural/init_task_finder` records where in the dump it found
    "swapper/0", which is a file-frame location. Judged as KERNEL_IMAGE it is a
    guaranteed anomaly, and under the drop rule a guaranteed deletion.
    """

    def test_init_task_comm_is_physical(self) -> None:
        assert _research_symbol_class("init_task_comm") is AddressClass.PHYSICAL

    def test_every_other_research_symbol_is_kernel_image(self) -> None:
        for name in ("init_task", "swapper_pg_dir", "some_future_symbol"):
            assert _research_symbol_class(name) is AddressClass.KERNEL_IMAGE

    def test_the_physical_address_survives_the_layout_check(self) -> None:
        """End to end: the class is what stops it being flagged and dropped."""
        symbols = {"init_task_comm": 0x1D54_593F8}
        classes = {"init_task_comm": _research_symbol_class("init_task_comm")}
        ranges = ((0x4000_0000, 0x2_3FFF_FFFF),)

        assert (
            find_layout_anomalies(symbols, AArch64Arch(), classes=classes, physical_ranges=ranges)
            == ()
        )
        assert find_layout_anomalies(symbols, AArch64Arch()) != ()


class TestOmitAnomalousSymbols:
    def test_a_classified_violation_is_dropped(self) -> None:
        symbols = dict(DEBIAN_12_ARM64)
        anomalies = find_layout_anomalies(symbols, AArch64Arch())
        kept, dropped = omit_anomalous_symbols(symbols, anomalies)
        assert "init_mm" not in kept
        assert len(kept) == len(symbols) - 1
        assert [a.symbol for a in dropped] == ["init_mm"]

    def test_an_unclassified_anomaly_reports_but_never_deletes(self) -> None:
        """A two-source disagreement says one of them is wrong, not which."""
        symbols = {"linux_banner": 0xFFFF_8000_08D6_29B8}
        anomalies = find_base_disagreements({"linux_banner": 0xFFFF_8000_08D2_29B8}, symbols)
        kept, dropped = omit_anomalous_symbols(symbols, anomalies)
        assert kept == symbols
        assert dropped == ()

    def test_a_symbol_a_recovery_replaced_is_kept(self) -> None:
        """The anomaly must still describe the address actually in the table."""
        stale = find_layout_anomalies(dict(DEBIAN_12_ARM64), AArch64Arch())
        recovered = dict(DEBIAN_12_ARM64, init_mm=0xFFFF_8000_098D_C448)
        kept, dropped = omit_anomalous_symbols(recovered, stale)
        assert kept == recovered
        assert dropped == ()

    def test_a_clean_table_is_returned_unchanged(self) -> None:
        kept, dropped = omit_anomalous_symbols(dict(FEDORA_40_AARCH64), ())
        assert kept == FEDORA_40_AARCH64
        assert dropped == ()

    def test_an_aliased_swapper_pg_dir_survives_the_drop(self) -> None:
        """x86_64's `swapper_pg_dir` is `init_top_pgt`'s value under a second
        name, and this is the last stage that can delete it.

        It carries no entry in `classes`, so `find_layout_anomalies` reads it
        through the `AddressClass.KERNEL_IMAGE` default; `init_top_pgt` has
        kallsyms type `D`, which `_classify_one` maps to the same class. Same
        class, same address, so the alias can only be dropped if its source is
        -- which is the correct coupling, not a coincidence, and this pins it.
        """
        symbols = {"_stext": 0xFFFF_FFFF_8100_0000, "init_top_pgt": 0xFFFF_FFFF_8202_2000}
        aliased = _apply_symbol_aliases(symbols, X86_64Arch())
        classes = classify_kallsyms_symbols(
            {"_stext": "T", "init_top_pgt": "D"}, symbols, X86_64Arch()
        )

        anomalies = find_layout_anomalies(symbols, X86_64Arch(), classes=classes)
        kept, dropped = omit_anomalous_symbols(symbols, anomalies)

        assert aliased == {"swapper_pg_dir": "init_top_pgt"}
        assert dropped == ()
        assert kept["swapper_pg_dir"] == kept["init_top_pgt"]


class TestBaseDisagreements:
    def test_disagreement_reports_the_signed_delta(self) -> None:
        """The real debian-12-arm64 gap between its two symbol halves."""
        kallsyms = {"linux_banner": 0xFFFF_8000_08D2_29B8}
        pointer = {"linux_banner": 0xFFFF_8000_08D6_29B8}
        (anomaly,) = find_base_disagreements(kallsyms, pointer)
        assert anomaly.symbol == "linux_banner"
        assert "+0x40000" in anomaly.reason

    def test_agreement_is_silent(self) -> None:
        shared = {"init_task": 0xFFFF_8000_82CE_40C0}
        assert find_base_disagreements(shared, dict(shared)) == ()

    def test_non_overlapping_halves_report_nothing(self) -> None:
        """The KALLSYMS_ALL=n case: absence of overlap is not agreement."""
        assert find_base_disagreements({"_stext": 1}, {"init_task": 2}) == ()

    def test_only_shared_symbols_are_compared(self) -> None:
        anomalies = find_base_disagreements({"a": 1, "b": 2}, {"b": 99, "c": 3})
        assert [a.symbol for a in anomalies] == ["b"]

    def test_source_names_appear_in_the_reason(self) -> None:
        (anomaly,) = find_base_disagreements(
            {"x": 1},
            {"x": 2},
            primary_source="kallsyms",
            secondary_source="pointer-following",
        )
        assert "kallsyms" in anomaly.reason
        assert "pointer-following" in anomaly.reason

    def test_disagreements_are_reported_in_symbol_order(self) -> None:
        anomalies = find_base_disagreements({"z": 1, "a": 1, "m": 1}, {"z": 2, "a": 2, "m": 2})
        assert [a.symbol for a in anomalies] == ["a", "m", "z"]


class TestIsPlausibleRelativeBase:
    """The acceptance gate that the kernel-VA floor alone could not provide.

    On ARM64 the floor sits at the linear map, 2 GB below the lower of the two
    link bases, so every candidate and a good deal of nonsense cleared it. The
    gate adds the two facts that do discriminate: the base is at or above a
    known link base, and their difference is a whole KASLR granule.
    """

    PRE_6_6_BASE = 0xFFFF_8000_0800_0000
    POST_6_6_BASE = 0xFFFF_8000_8000_0000

    def test_accepts_a_measured_arm64_base(self) -> None:
        """ubuntu-24.04 arm64: `_text` is exactly the post-6.6 link base."""
        assert is_plausible_relative_base(self.POST_6_6_BASE, AArch64Arch())

    def test_accepts_a_measured_kaslr_shifted_base(self) -> None:
        """ubuntu-22.04 5.15 arm64, offset 0x180000: 64 KiB- but not 2 MiB-aligned."""
        assert is_plausible_relative_base(0xFFFF_8000_0818_0000, AArch64Arch())

    def test_rejects_a_base_below_every_candidate(self) -> None:
        """The ARM64 linear-map floor clears every kernel-VA test and is wrong."""
        assert not is_plausible_relative_base(0xFFFF_0000_0000_0000, AArch64Arch())

    def test_rejects_a_misaligned_base(self) -> None:
        assert not is_plausible_relative_base(self.POST_6_6_BASE + 0x1234, AArch64Arch())

    def test_rejects_a_base_just_under_the_lower_candidate(self) -> None:
        assert not is_plausible_relative_base(self.PRE_6_6_BASE - 0x1_0000, AArch64Arch())

    def test_a_shift_off_the_high_candidate_is_accepted_via_the_low_one(self) -> None:
        """Candidates are 0x78000000 apart, itself a whole granule.

        Anything aligned above the high base is also aligned above the low one,
        so the gate cannot separate the two -- that is the release gate's job,
        not this one's. Pinned so the division of labour stays explicit.
        """
        assert is_plausible_relative_base(self.POST_6_6_BASE + 0x4_0000, AArch64Arch())

    def test_is_a_no_op_on_x86_64(self) -> None:
        """x86_64 models no candidates; an empty tuple means no opinion."""
        arch = X86_64Arch()
        assert arch.kimage_vaddr_candidates == ()
        for base in (0x0, 0xFFFF_FFFF_8100_0000, 0xDEAD_BEEF_DEAD_BEEF):
            assert is_plausible_relative_base(base, arch)


# --- cross-source correctness -------------------------------------------------

#: `debian-6.12.48+deb13`, measured. The span is exactly 5,138 x 12 under the
#: post-4.19 relative layout, and leaves 8 over under the pre-4.19 16.
DEBIAN_6_12_KSYMTAB = {
    "__start___ksymtab": 0xFFFF_FFFF_8266_31E0,
    "__stop___ksymtab": 0xFFFF_FFFF_8267_22B8,
    "__start___ksymtab_gpl": 0xFFFF_FFFF_8267_22B8,
    "__stop___ksymtab_gpl": 0xFFFF_FFFF_8268_42B8,
}

#: `centos-7_3.10.0-1160.el7`, measured. 3.10 predates the relative layout, so
#: `struct kernel_symbol` is two `unsigned long`s and the spans divide by 16.
#: It also still has the three tables 4.19 deleted, all three empty here.
CENTOS_7_KSYMTAB = {
    "__start___ksymtab": 0xFFFF_FFFF_81B1_F780,
    "__stop___ksymtab": 0xFFFF_FFFF_81B3_1D30,
    "__start___ksymtab_gpl": 0xFFFF_FFFF_81B3_1D30,
    "__stop___ksymtab_gpl": 0xFFFF_FFFF_81B4_0270,
    "__start___ksymtab_unused": 0xFFFF_FFFF_81B4_0270,
    "__stop___ksymtab_unused": 0xFFFF_FFFF_81B4_0270,
}

#: `debian-6.12`'s text markers, measured.
DEBIAN_6_12_TEXT = {
    "_stext": 0xFFFF_FFFF_8100_0000,
    "_etext": 0xFFFF_FFFF_8200_0000,
    "_sinittext": 0xFFFF_FFFF_8334_F000,
    "_einittext": 0xFFFF_FFFF_833D_C954,
    "_end": 0xFFFF_FFFF_83C3_0000,
}


class TestFindKsymtabTables:
    def test_both_tables_are_discovered_by_their_bound_names(self) -> None:
        tables = find_ksymtab_tables(DEBIAN_6_12_KSYMTAB)
        assert [table.suffix for table in tables] == ["", "_gpl"]
        assert [table.span for table in tables] == [61656, 73728]

    def test_the_pre_4_19_tables_are_discovered_too(self) -> None:
        """3.10's extra sections are found by shape, not by an enumeration."""
        tables = find_ksymtab_tables(CENTOS_7_KSYMTAB)
        assert [table.suffix for table in tables] == ["", "_gpl", "_unused"]

    def test_an_unpaired_bound_delimits_nothing(self) -> None:
        assert find_ksymtab_tables({"__start___ksymtab": 0x1000}) == ()

    def test_unrelated_symbols_are_ignored(self) -> None:
        assert find_ksymtab_tables({"init_task": 0x1000, "_stext": 0x2000}) == ()

    def test_discovery_is_deterministic_whatever_the_insertion_order(self) -> None:
        """The bounds are selected by prefix and only then sorted.

        Both `find_ksymtab_tables` and `_slot_symbols` filter before they sort,
        which is what keeps them off the whole six-figure symbol table. The
        observable half of that is the ordering, so it is pinned here against a
        mapping whose insertion order is the reverse of its sorted order.
        """
        reversed_table = dict(reversed(list(DEBIAN_6_12_KSYMTAB.items())))
        tables = find_ksymtab_tables(reversed_table)
        assert [table.suffix for table in tables] == ["", "_gpl"]

    def test_only_the_prefixed_names_are_looked_at(self) -> None:
        noise = {f"unrelated_symbol_{index}": index for index in range(1000)}
        assert _prefixed_symbols(noise | DEBIAN_6_12_KSYMTAB, "__start___ksymtab") == [
            ("__start___ksymtab", DEBIAN_6_12_KSYMTAB["__start___ksymtab"]),
            ("__start___ksymtab_gpl", DEBIAN_6_12_KSYMTAB["__start___ksymtab_gpl"]),
        ]


class TestKsymtabStride:
    def test_a_matching_size_divides_both_debian_tables_exactly(self) -> None:
        """BTF's 12 against two kallsyms bounds that never heard of it."""
        results = check_ksymtab_stride(DEBIAN_6_12_KSYMTAB, 12)
        assert [result.status for result in results] == [
            InvariantStatus.SATISFIED,
            InvariantStatus.SATISFIED,
        ]
        assert results[0].detail == "span 61656 = 5138 x 12"
        assert results[1].detail == "span 73728 = 6144 x 12"

    def test_the_pre_4_19_size_divides_the_centos_tables(self) -> None:
        results = check_ksymtab_stride(CENTOS_7_KSYMTAB, 16)
        assert all(result.status is InvariantStatus.SATISFIED for result in results)
        assert results[0].detail == "span 75184 = 4699 x 16"

    def test_an_empty_table_is_satisfied_rather_than_skipped(self) -> None:
        """`__ksymtab_unused` is empty on 3.10; zero divides by anything."""
        result = check_ksymtab_stride(CENTOS_7_KSYMTAB, 16)[2]
        assert result.status is InvariantStatus.SATISFIED
        assert result.detail == "span 0 = 0 x 16"

    def test_the_wrong_layout_size_is_caught_on_debian(self) -> None:
        """The check discriminates: 61,656 leaves 8 over the pre-4.19 16."""
        result = check_ksymtab_stride(DEBIAN_6_12_KSYMTAB, 16)[0]
        assert result.is_violated
        assert "remainder 8" in result.detail
        assert result.anomalies[0].symbol == "__start___ksymtab"

    def test_the_wrong_layout_size_is_caught_on_centos(self) -> None:
        """And in the other direction: 75,184 leaves 4 over the post-4.19 12."""
        result = check_ksymtab_stride(CENTOS_7_KSYMTAB, 12)[0]
        assert result.is_violated
        assert "remainder 4" in result.detail

    def test_inverted_bounds_are_a_violation_not_a_negative_stride(self) -> None:
        symbols = {"__start___ksymtab": 0x2000, "__stop___ksymtab": 0x1000}
        result = check_ksymtab_stride(symbols, 12)[0]
        assert result.is_violated
        assert "stop precedes start by 4096 bytes" == result.detail  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs

    def test_no_kernel_symbol_definition_is_not_applicable(self) -> None:
        for size in (None, 0):
            result = check_ksymtab_stride(DEBIAN_6_12_KSYMTAB, size)[0]
            assert result.status is InvariantStatus.NOT_APPLICABLE

    def test_no_bounds_is_not_applicable(self) -> None:
        result = check_ksymtab_stride({"init_task": 0x1000}, 12)[0]
        assert result.status is InvariantStatus.NOT_APPLICABLE


def _debian_slots(count: int, *, gpl: bool = False) -> dict[str, int]:
    """*count* slot symbols laid out on Debian 6.12's real 12-byte grid."""
    base = DEBIAN_6_12_KSYMTAB["__start___ksymtab_gpl" if gpl else "__start___ksymtab"]
    return {f"__ksymtab_sym{index}": base + index * 12 for index in range(count)}


class TestKsymtabSlotSymbols:
    def test_slots_on_the_grid_satisfy_the_invariant(self) -> None:
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(4)}
        result = check_ksymtab_slot_symbols(symbols, 12)
        assert result.status is InvariantStatus.SATISFIED
        assert "4/4 slot symbols aligned inside 2 ksymtab sections" in result.detail

    def test_gpl_slots_are_named_without_a_gpl_infix(self) -> None:
        """`___EXPORT_SYMBOL` labels every slot `__ksymtab_<name>` and varies
        only the section, so containment is against the union of the tables."""
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(3, gpl=True)}
        assert check_ksymtab_slot_symbols(symbols, 12).status is (InvariantStatus.SATISFIED)

    def test_a_slot_off_the_grid_is_flagged(self) -> None:
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(2)}
        symbols["__ksymtab_skewed"] = DEBIAN_6_12_KSYMTAB["__start___ksymtab"] + 4
        result = check_ksymtab_slot_symbols(symbols, 12)
        assert result.is_violated
        assert result.anomalies[0].symbol == "__ksymtab_skewed"
        assert "offset 4 into a 12-byte slot grid" in result.anomalies[0].reason

    def test_a_slot_outside_every_table_is_flagged(self) -> None:
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(2)}
        symbols["__ksymtab_stray"] = 0xFFFF_FFFF_8100_0000
        result = check_ksymtab_slot_symbols(symbols, 12)
        assert result.is_violated
        assert result.anomalies[0].reason == "outside every ksymtab section"

    def test_a_wrong_size_scatters_the_offsets(self) -> None:
        """The whole point: the grid only lines up under the true size."""
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(8)}
        result = check_ksymtab_slot_symbols(symbols, 16)
        assert result.is_violated
        assert len(result.anomalies) == 6

    def test_no_slot_symbols_is_not_applicable(self) -> None:
        """CONFIG_KALLSYMS_ALL=n keeps the bounds and drops the slot names."""
        result = check_ksymtab_slot_symbols(DEBIAN_6_12_KSYMTAB, 12)
        assert result.status is InvariantStatus.NOT_APPLICABLE

    def test_no_bounds_is_not_applicable(self) -> None:
        result = check_ksymtab_slot_symbols(_debian_slots(3), 12)
        assert result.status is InvariantStatus.NOT_APPLICABLE

    def test_no_kernel_symbol_definition_is_not_applicable(self) -> None:
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(3)}
        assert check_ksymtab_slot_symbols(symbols, None).status is (InvariantStatus.NOT_APPLICABLE)

    def test_a_missing_bound_does_not_convict_the_slots_it_orphaned(self) -> None:
        """`omit_anomalous_symbols` can drop exactly one bound of a pair. Every
        GPL slot is then outside the one section that could still be built --
        through no fault of its own, and the old verdict named all of them."""
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(3, gpl=True)}
        del symbols["__stop___ksymtab_gpl"]

        result = check_ksymtab_slot_symbols(symbols, 12)

        assert result.status is InvariantStatus.SATISFIED
        assert "a ksymtab bound has no partner" in result.detail

    def test_alignment_is_still_judged_inside_the_sections_that_survived(self) -> None:
        """The missing bound excuses placement, never alignment: a skewed slot
        inside a section that *was* delimited is still convicted."""
        symbols = {**DEBIAN_6_12_KSYMTAB, **_debian_slots(2)}
        symbols["__ksymtab_skewed"] = DEBIAN_6_12_KSYMTAB["__start___ksymtab"] + 4
        del symbols["__stop___ksymtab_gpl"]

        result = check_ksymtab_slot_symbols(symbols, 12)

        assert result.is_violated
        assert [anomaly.symbol for anomaly in result.anomalies] == ["__ksymtab_skewed"]


class TestKsymtabBoundPairs:
    """The condition a missing bound is, reported where it belongs."""

    def test_a_complete_profile_satisfies_the_check(self) -> None:
        result = check_ksymtab_bound_pairs(DEBIAN_6_12_KSYMTAB)
        assert result.status is InvariantStatus.SATISFIED
        assert result.detail == "2 complete bound pairs, 0 unpaired bounds"

    def test_a_lone_start_is_named_as_the_defect(self) -> None:
        symbols = {k: v for k, v in DEBIAN_6_12_KSYMTAB.items() if k != "__stop___ksymtab_gpl"}

        result = check_ksymtab_bound_pairs(symbols)

        assert result.is_violated
        assert [anomaly.symbol for anomaly in result.anomalies] == ["__start___ksymtab_gpl"]
        assert "delimits nothing" in result.anomalies[0].reason

    def test_a_lone_stop_is_caught_too(self) -> None:
        """The dropped bound can be either half of the pair."""
        symbols = {k: v for k, v in DEBIAN_6_12_KSYMTAB.items() if k != "__start___ksymtab"}

        assert [anomaly.symbol for anomaly in check_ksymtab_bound_pairs(symbols).anomalies] == [
            "__stop___ksymtab"
        ]

    def test_no_bound_symbols_at_all_is_not_applicable(self) -> None:
        """Absence of the whole family is not evidence of a defect."""
        assert check_ksymtab_bound_pairs({"init_task": 0x1000}).status is (
            InvariantStatus.NOT_APPLICABLE
        )


class TestFindUnpairedKsymtabBounds:
    def test_a_complete_profile_has_none(self) -> None:
        assert find_unpaired_ksymtab_bounds(DEBIAN_6_12_KSYMTAB) == ()
        assert find_unpaired_ksymtab_bounds(CENTOS_7_KSYMTAB) == ()

    def test_both_halves_are_reported_in_name_order(self) -> None:
        symbols = {"__start___ksymtab_gpl": 0x2000, "__stop___ksymtab": 0x1000}
        assert find_unpaired_ksymtab_bounds(symbols) == (
            "__start___ksymtab_gpl",
            "__stop___ksymtab",
        )

    def test_slot_symbols_are_not_mistaken_for_bounds(self) -> None:
        assert find_unpaired_ksymtab_bounds(_debian_slots(3)) == ()


class TestKernelTextOrdering:
    def test_the_measured_debian_markers_are_in_order(self) -> None:
        result = check_kernel_text_ordering(DEBIAN_6_12_TEXT)
        assert result.status is InvariantStatus.SATISFIED
        assert result.detail == "5 of 5 text markers present, 0 out of order"

    def test_init_text_may_abut_the_end_of_text(self) -> None:
        """`_etext <= _sinittext` is the one non-strict edge: nothing in the
        linker script forbids an empty rodata/data gap between them."""
        symbols = {**DEBIAN_6_12_TEXT, "_sinittext": DEBIAN_6_12_TEXT["_etext"]}
        assert check_kernel_text_ordering(symbols).status is InvariantStatus.SATISFIED

    def test_text_may_not_be_empty(self) -> None:
        """`_stext < _etext` is strict, so equality convicts."""
        symbols = {**DEBIAN_6_12_TEXT, "_etext": DEBIAN_6_12_TEXT["_stext"]}
        result = check_kernel_text_ordering(symbols)
        assert result.is_violated
        assert result.anomalies[0].symbol == "_etext"

    def test_a_marker_based_differently_is_caught(self) -> None:
        """The `_end` of one profile half, 0x50000 below the other half."""
        symbols = {**DEBIAN_6_12_TEXT, "_end": DEBIAN_6_12_TEXT["_stext"] - 0x5_0000}
        result = check_kernel_text_ordering(symbols)
        assert result.is_violated
        assert result.anomalies[0].symbol == "_end"
        assert "must lie after _einittext" in result.anomalies[0].reason

    def test_a_missing_marker_composes_the_relation_across_the_gap(self) -> None:
        """`_etext <= _sinittext < _einittext` composes to `_etext < _einittext`."""
        symbols = dict(DEBIAN_6_12_TEXT)
        del symbols["_sinittext"]
        symbols["_einittext"] = symbols["_etext"]
        result = check_kernel_text_ordering(symbols)
        assert result.is_violated
        assert result.detail.startswith("4 of 5 text markers present")

    def test_fewer_than_two_markers_is_not_applicable(self) -> None:
        assert check_kernel_text_ordering({"_stext": 0x1000}).status is (
            InvariantStatus.NOT_APPLICABLE
        )
        assert check_kernel_text_ordering({}).status is InvariantStatus.NOT_APPLICABLE


class TestKallsymsNumSyms:
    def test_agreement_satisfies(self) -> None:
        result = check_kallsyms_num_syms(85426, 85426)
        assert result.status is InvariantStatus.SATISFIED
        assert result.detail == "stored 85426, decoded 85426"

    def test_a_short_decode_is_a_violation(self) -> None:
        result = check_kallsyms_num_syms(85426, 85425)
        assert result.is_violated
        assert result.anomalies[0].reason == "decode differs by -1"

    def test_an_over_long_decode_is_a_violation(self) -> None:
        result = check_kallsyms_num_syms(85426, 85430)
        assert result.is_violated
        assert result.anomalies[0].reason == "decode differs by +4"

    def test_an_unread_count_is_not_applicable(self) -> None:
        """No dump in hand, or `kallsyms_num_syms` never located."""
        assert check_kallsyms_num_syms(None, 85426).status is (InvariantStatus.NOT_APPLICABLE)
        assert check_kallsyms_num_syms(85426, None).status is (InvariantStatus.NOT_APPLICABLE)


class TestCheckSymbolInvariants:
    def test_the_aggregate_runs_every_symbol_table_invariant(self) -> None:
        symbols = {**DEBIAN_6_12_KSYMTAB, **DEBIAN_6_12_TEXT, **_debian_slots(4)}
        results = check_symbol_invariants(symbols, 12)
        assert [result.name for result in results] == [
            "ksymtab-stride",
            "ksymtab-stride_gpl",
            "ksymtab-bounds",
            "ksymtab-slots",
            "kernel-text-order",
        ]
        assert not any(result.is_violated for result in results)

    def test_an_empty_table_yields_only_not_applicable_verdicts(self) -> None:
        results = check_symbol_invariants({}, None)
        assert all(result.status is InvariantStatus.NOT_APPLICABLE for result in results)


# --- the same invariants against real profiles --------------------------------

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

#: One profile per ksymtab layout and per architecture: the post-4.19 12-byte
#: layout on x86_64 and on AArch64, and the pre-4.19 16-byte layout on 3.10.
REAL_PROFILES = {
    "debian-6.12-x86_64": _REPO_ROOT.parent
    / "pakunoda_spielwiese/my-webserver-new_profile.isf.json",
    "centos-7-3.10-x86_64": _REPO_ROOT
    / "experiments/ground_truth/isf_cache/centos-7_3.10.0-1160.el7.isf.json",
    "ubuntu-24.04-6.8-arm64": _REPO_ROOT
    / "experiments/dumps/acquired/ubuntu-24.04-arm64_6.8.0-106-generic.isf.json",
}


class ProfileExpectation(NamedTuple):
    """What one real profile must report, measured before the checks existed.

    The counts are pinned so that a profile silently losing its ksymtab symbols
    cannot turn these tests green by making every invariant not-applicable.
    """

    kernel_symbol_size: int
    entries_per_table: tuple[int, ...]
    slot_symbols: int
    #: Whether the profile carries the `kallsyms_num_syms` anchor. All three
    #: profiles do, as of 2026-09-02c. Pakunoda's own two outputs carry it
    #: because they read kallsyms, and the regenerated CentOS 7 donor carries it
    #: too, along with five sibling anchors (`kallsyms_addresses`,
    #: `kallsyms_markers`, `kallsyms_names`, `kallsyms_token_index`,
    #: `kallsyms_token_table`); all six match the paired dwarf2json ground truth
    #: byte-exactly in both address and type.
    #:
    #: This field read `False` for CentOS 7 until 2026-09-02c. That expectation
    #: was authored in `b9436f2` — the commit that added `kallsyms_anchors.py` —
    #: but was measured against an ISF cache written 11.5 hours earlier that
    #: morning, so it never described the code it shipped with: it pinned
    #: wrong-but-actual behaviour rather than the anchor recovery the same
    #: commit introduced.
    has_num_syms_anchor: bool


REAL_PROFILE_EXPECTATIONS = {
    "debian-6.12-x86_64": ProfileExpectation(12, (5138, 6144), 11282, True),
    "centos-7-3.10-x86_64": ProfileExpectation(16, (4699, 3668, 0, 0, 0), 8367, True),
    "ubuntu-24.04-6.8-arm64": ProfileExpectation(12, (6465, 7873), 14338, True),
}


@functools.cache
def _load_profile(path: pathlib.Path) -> tuple[dict[str, int], int | None]:
    """Return a real profile's symbol addresses and its `kernel_symbol` size."""
    if not path.exists():
        pytest.skip(f"real profile not present: {path}")
    isf: dict[str, Any] = json.loads(path.read_text())
    symbols = {
        name: entry["address"] for name, entry in isf["symbols"].items() if "address" in entry
    }
    kernel_symbol = isf.get("user_types", {}).get("kernel_symbol")
    return symbols, kernel_symbol["size"] if kernel_symbol else None


@pytest.mark.parametrize("profile", sorted(REAL_PROFILES))
class TestRealProfileInvariants:
    """The part that proves the invariants are true of reality.

    Every number asserted here was measured from the profile first. Two of the
    three profiles are Pakunoda's own output and one is a dwarf2json donor, so
    an invariant that only held for the generator would show up as a split.
    """

    def test_no_invariant_is_violated(self, profile: str) -> None:
        symbols, size = _load_profile(REAL_PROFILES[profile])
        results = check_symbol_invariants(symbols, size)
        assert [str(result) for result in results if result.is_violated] == []

    def test_the_ksymtab_spans_divide_by_the_btf_struct_size(self, profile: str) -> None:
        symbols, size = _load_profile(REAL_PROFILES[profile])
        expected = REAL_PROFILE_EXPECTATIONS[profile]
        assert size == expected.kernel_symbol_size
        tables = find_ksymtab_tables(symbols)
        spans = tuple(table.span // size for table in tables)
        assert spans == expected.entries_per_table
        assert all(table.span % size == 0 for table in tables)

    def test_every_slot_symbol_is_contained_and_aligned(self, profile: str) -> None:
        symbols, size = _load_profile(REAL_PROFILES[profile])
        expected = REAL_PROFILE_EXPECTATIONS[profile]
        result = check_ksymtab_slot_symbols(symbols, size)
        assert result.status is InvariantStatus.SATISFIED
        slots = expected.slot_symbols
        assert result.detail.startswith(f"{slots}/{slots} slot symbols")
        # The union of the tables accounts for every slot name exactly, which is
        # only true because GPL slots are also spelled `__ksymtab_<name>`.
        assert sum(expected.entries_per_table) == slots

    def test_the_text_markers_are_in_link_order(self, profile: str) -> None:
        symbols, _ = _load_profile(REAL_PROFILES[profile])
        result = check_kernel_text_ordering(symbols)
        assert result.status is InvariantStatus.SATISFIED
        assert result.detail.startswith("5 of 5 text markers present")

    def test_num_syms_declines_without_a_dump(self, profile: str) -> None:
        """An ISF carries `kallsyms_num_syms`'s address, never its value, so
        the fourth invariant is only answerable where the dump is in hand."""
        symbols, _ = _load_profile(REAL_PROFILES[profile])
        expected = REAL_PROFILE_EXPECTATIONS[profile]
        assert ("kallsyms_num_syms" in symbols) is expected.has_num_syms_anchor
        assert check_kallsyms_num_syms(None, len(symbols)).status is (
            InvariantStatus.NOT_APPLICABLE
        )
