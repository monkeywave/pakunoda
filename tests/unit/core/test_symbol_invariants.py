"""Tests for the assembled-symbol-table consistency checks.

Every address here is measured from the corpus. The two defects being pinned
were emitted silently: a linear-map slab address published as `init_mm`, and a
profile carrying two independently-based symbol halves 0x50000 apart.
"""
from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.symbol_invariants import (
    find_base_disagreements,
    find_layout_anomalies,
)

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
