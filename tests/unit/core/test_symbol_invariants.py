"""Tests for the assembled-symbol-table consistency checks.

Every address here is measured from the corpus. The two defects being pinned
were emitted silently: a linear-map slab address published as `init_mm`, and a
profile carrying two independently-based symbol halves 0x50000 apart.
"""
from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.symbol_invariants import (
    AddressClass,
    classify_kallsyms_symbols,
    find_base_disagreements,
    find_layout_anomalies,
    is_plausible_relative_base,
    omit_anomalous_symbols,
    percpu_offset_span,
    symbol_span,
)
from pakunoda.pipeline import _apply_symbol_aliases, _research_symbol_class

# --- debian-12_6.1.0-28-arm64, as actually emitted -------------------------
DEBIAN_12_ARM64 = {
    "_stext": 0xFFFF_8000_0800_0000,
    "_etext": 0xFFFF_8000_08BC_0000,
    "init_task": 0xFFFF_8000_0985_8C80,
    "swapper_pg_dir": 0xFFFF_8000_093B_A000,
    "linux_banner": 0xFFFF_8000_08D6_29B8,
    # A slab-allocated mm_struct in the linear map: the active_mm fallback in
    # _scan_for_kernel_pgd returned a user mm_struct instead of init_mm.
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
    def test_arm64_floor_excludes_the_linear_map(self) -> None:
        """MODULES_VADDR = _PAGE_END(48); PAGE_OFFSET is a full 0x8000... lower."""
        assert AArch64Arch().kernel_image_va_floor == 0xFFFF_8000_0000_0000

    def test_arm64_floor_is_above_its_own_kernel_va_range_start(self) -> None:
        """The wide range must stay wide so pointer-following keeps working."""
        arch = AArch64Arch()
        assert arch.kernel_va_range[0] < arch.kernel_image_va_floor

    def test_x86_64_inherits_a_correct_floor(self) -> None:
        arch = X86_64Arch()
        assert arch.kernel_image_va_floor == 0xFFFF_FFFF_8000_0000
        assert arch.kernel_image_va_floor == arch.kernel_text_vaddr_range[0]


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
        anomalies = find_layout_anomalies(
            {"zzz": 0, "aaa": 0, "mmm": 0}, AArch64Arch()
        )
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
        classes = classify_kallsyms_symbols(
            {"a": "T", "b": "d"}, symbols, X86_64Arch()
        )
        assert set(classes.values()) == {AddressClass.KERNEL_IMAGE}

    def test_absolute_percpu_offsets_are_classified_by_letter_and_encoding(
        self,
    ) -> None:
        classes = classify_kallsyms_symbols(
            X86_64_PERCPU_TYPES, X86_64_PERCPU, X86_64Arch()
        )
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
        assert percpu_offset_span(
            {"__per_cpu_start": 0x1000, "__per_cpu_end": 0}
        ) is None


class TestClassAwareLayoutAnomalies:
    def test_percpu_offsets_are_not_flagged_against_the_image_floor(self) -> None:
        """The avalanche, in one assertion."""
        arch = X86_64Arch()
        assert len(find_layout_anomalies(dict(X86_64_PERCPU), arch)) == 4
        classes = classify_kallsyms_symbols(
            X86_64_PERCPU_TYPES, X86_64_PERCPU, arch
        )
        assert find_layout_anomalies(
            dict(X86_64_PERCPU), arch, classes=classes
        ) == ()

    def test_a_percpu_offset_past_the_section_end_is_flagged(self) -> None:
        symbols = {
            "__per_cpu_start": 0,
            "__per_cpu_end": 0x1000,
            "xen_vcpu": 0x2_A100,
        }
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        (anomaly,) = find_layout_anomalies(
            symbols, X86_64Arch(), classes=classes
        )
        assert anomaly.symbol == "xen_vcpu"
        assert "per-CPU section" in anomaly.reason

    def test_the_section_end_marker_is_not_flagged_by_its_own_bound(self) -> None:
        """`__per_cpu_end` sits at exactly the width it defines."""
        symbols = {"__per_cpu_start": 0, "__per_cpu_end": X86_64_PERCPU_END}
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        assert find_layout_anomalies(
            symbols, X86_64Arch(), classes=classes
        ) == ()

    def test_unknown_never_flags_whatever_the_address(self) -> None:
        classes = {"nonsense": AddressClass.UNKNOWN}
        assert find_layout_anomalies(
            {"nonsense": 0x1}, AArch64Arch(), classes=classes
        ) == ()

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
        assert find_layout_anomalies(
            symbols, AArch64Arch(), classes=classes,
            physical_ranges=((0x4000_0000, 0x2_3FFF_FFFF),),
        ) == ()

    def test_a_physical_address_outside_every_segment_is_flagged(self) -> None:
        anomalies = find_layout_anomalies(
            {"init_task_comm": 0x10}, AArch64Arch(),
            classes={"init_task_comm": AddressClass.PHYSICAL},
            physical_ranges=((0x4000_0000, 0x2_3FFF_FFFF),),
        )
        assert anomalies[0].address_class is AddressClass.PHYSICAL
        assert "physical range" in anomalies[0].reason

    def test_physical_is_no_opinion_without_ranges(self) -> None:
        assert find_layout_anomalies(
            {"init_task_comm": 0x10}, AArch64Arch(),
            classes={"init_task_comm": AddressClass.PHYSICAL},
        ) == ()

    def test_a_module_address_is_judged_by_the_same_floor_for_now(self) -> None:
        """MODULE and KERNEL_IMAGE differ only in a ceiling nothing can supply.

        `_end` is absent from every CONFIG_KALLSYMS_ALL=n kernel in the corpus,
        so until Phase 1.4's walker the honest bound is the floor alone. Pinned
        so that the day a ceiling arrives, this test is what has to change.
        """
        arch = AArch64Arch()
        classes = {"a_mod_sym": AddressClass.MODULE}
        assert find_layout_anomalies(
            {"a_mod_sym": 0xFFFF_8000_2018_00C8}, arch, classes=classes
        ) == ()
        (anomaly,) = find_layout_anomalies(
            {"a_mod_sym": 0xFFFF_0000_C4C3_70C0}, arch, classes=classes
        )
        assert "a module symbol" in anomaly.reason

    def test_the_anomaly_carries_the_class_that_rejected_it(self) -> None:
        (anomaly,) = find_layout_anomalies(DEBIAN_12_ARM64, AArch64Arch())
        assert anomaly.address_class is AddressClass.KERNEL_IMAGE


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

        assert find_layout_anomalies(
            symbols, AArch64Arch(), classes=classes, physical_ranges=ranges
        ) == ()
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
        anomalies = find_base_disagreements(
            {"linux_banner": 0xFFFF_8000_08D2_29B8}, symbols
        )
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
        anomalies = find_base_disagreements(
            {"a": 1, "b": 2}, {"b": 99, "c": 3}
        )
        assert [a.symbol for a in anomalies] == ["b"]

    def test_source_names_appear_in_the_reason(self) -> None:
        (anomaly,) = find_base_disagreements(
            {"x": 1}, {"x": 2}, primary_source="kallsyms",
            secondary_source="pointer-following",
        )
        assert "kallsyms" in anomaly.reason
        assert "pointer-following" in anomaly.reason

    def test_disagreements_are_reported_in_symbol_order(self) -> None:
        anomalies = find_base_disagreements(
            {"z": 1, "a": 1, "m": 1}, {"z": 2, "a": 2, "m": 2}
        )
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
        assert not is_plausible_relative_base(
            self.POST_6_6_BASE + 0x1234, AArch64Arch()
        )

    def test_rejects_a_base_just_under_the_lower_candidate(self) -> None:
        assert not is_plausible_relative_base(
            self.PRE_6_6_BASE - 0x1_0000, AArch64Arch()
        )

    def test_a_shift_off_the_high_candidate_is_accepted_via_the_low_one(self) -> None:
        """Candidates are 0x78000000 apart, itself a whole granule.

        Anything aligned above the high base is also aligned above the low one,
        so the gate cannot separate the two -- that is the release gate's job,
        not this one's. Pinned so the division of labour stays explicit.
        """
        assert is_plausible_relative_base(
            self.POST_6_6_BASE + 0x4_0000, AArch64Arch()
        )

    def test_is_a_no_op_on_x86_64(self) -> None:
        """x86_64 models no candidates; an empty tuple means no opinion."""
        arch = X86_64Arch()
        assert arch.kimage_vaddr_candidates == ()
        for base in (0x0, 0xFFFF_FFFF_8100_0000, 0xDEAD_BEEF_DEAD_BEEF):
            assert is_plausible_relative_base(base, arch)
