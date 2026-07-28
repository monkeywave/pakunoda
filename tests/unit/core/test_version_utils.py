"""Tests for kernel version parsing utilities (A11)."""

from __future__ import annotations

import pytest

from pakunoda.core.version_utils import (
    abi_distance,
    extract_abi_build,
    extract_patch_variant,
    split_kernel_version,
    strip_arch_suffix,
)


class TestExtractPatchVariant:
    @pytest.mark.parametrize(
        "version, expected",
        [
            ("5.4.0-42-generic", "generic"),
            ("5.15.0-106-lowlatency", "lowlatency"),
            ("6.1.0-18-rt-amd64", "rt"),
            ("5.10.0-0.bpo.11-amd64", "bpo"),
            ("6.8.0-52-generic", "generic"),
            ("5.10.0-39-cloud-amd64", "cloud"),
            ("5.15.0-106-lowlatency-hwe-5.15", "lowlatency"),
            ("5.4.0-42-generic-x86_64", "generic"),
            ("6.6.0-1-oem", "oem"),
            ("5.10.0-22-cloud-arm64", "cloud"),
        ],
    )
    def test_known_variants(self, version: str, expected: str) -> None:
        assert extract_patch_variant(version) == expected

    @pytest.mark.parametrize(
        "version",
        [
            "4.18.0-553.16.1.el8_10",
            "4.18.0-553.16.1.el8_10.x86_64",
            "3.10.0-1160.el7.x86_64",
            "6.12.0-arch1-1",
            "6.6.30-android15-8-g1234",
        ],
    )
    def test_no_variant(self, version: str) -> None:
        assert extract_patch_variant(version) is None

    def test_bpo_dot_notation(self) -> None:
        assert extract_patch_variant("5.10.0-0.bpo.11-amd64") == "bpo"

    def test_case_insensitive(self) -> None:
        assert extract_patch_variant("5.4.0-42-GENERIC") == "generic"

    def test_rt_is_preempt_rt(self) -> None:
        assert extract_patch_variant("6.1.0-18-rt-amd64") == "rt"
        assert extract_patch_variant("5.15.0-1-rt-arm64") == "rt"


class TestSplitKernelVersion:
    def test_generic_ubuntu(self) -> None:
        base, variant = split_kernel_version("5.4.0-42-generic")
        assert base == "5.4.0-42"
        assert variant == "generic"

    def test_rt_debian(self) -> None:
        base, variant = split_kernel_version("6.1.0-18-rt-amd64")
        assert base == "6.1.0-18"
        assert variant == "rt"

    def test_bpo_debian(self) -> None:
        base, variant = split_kernel_version("5.10.0-0.bpo.11-amd64")
        assert variant == "bpo"
        assert "bpo" not in base

    def test_rhel_no_variant(self) -> None:
        base, variant = split_kernel_version("4.18.0-553.16.1.el8_10")
        assert base == "4.18.0-553.16.1.el8_10"
        assert variant is None

    def test_cloud_amd64(self) -> None:
        base, variant = split_kernel_version("5.10.0-39-cloud-amd64")
        assert base == "5.10.0-39"
        assert variant == "cloud"


class TestStripArchSuffix:
    @pytest.mark.parametrize(
        "release, expected",
        [
            # Dotted separator: the CentOS banner spells the arch this way
            # while the profile corpus omits it entirely.
            ("3.10.0-1160.el7.x86_64", "3.10.0-1160.el7"),
            ("4.18.0-240.22.1.el8.x86_64", "4.18.0-240.22.1.el8"),
            ("4.19.0-27-cloud-amd64", "4.19.0-27-cloud"),
            ("6.1.0-18-rt-amd64", "6.1.0-18-rt"),
            ("6.8.0-31-generic", "6.8.0-31-generic"),
            ("5.15.0-1051-aws", "5.15.0-1051-aws"),
        ],
    )
    def test_strips_only_recognised_architectures(
        self, release: str, expected: str
    ) -> None:
        assert strip_arch_suffix(release) == expected

    def test_is_idempotent(self) -> None:
        once = strip_arch_suffix("3.10.0-1160.el7.x86_64")
        assert strip_arch_suffix(once) == once


class TestExtractAbiBuild:
    @pytest.mark.parametrize(
        "release, expected",
        [
            ("4.15.0-212-generic", (212,)),
            ("4.19.0-27-cloud-amd64", (27,)),
            ("3.10.0-1160.el7.x86_64", (1160, 7)),
            ("4.18.0-553.16.1.el8_10", (553, 16, 1, 8, 10)),
            ("5.10.0-0.bpo.11-amd64", (0, 11)),
            ("6.12.0-arch1-1", (1, 1)),
            # No ABI part at all.
            ("6.12.0", ()),
            ("6.10.11+bpo-amd64", ()),
            ("", ()),
        ],
    )
    def test_extracts_ordered_components(
        self, release: str, expected: tuple[int, ...]
    ) -> None:
        assert extract_abi_build(release) == expected

    def test_ignores_digits_in_the_arch_suffix(self) -> None:
        """The 64 of amd64 is not an ABI component."""
        assert 64 not in extract_abi_build("4.19.0-27-cloud-amd64")


class TestAbiDistance:
    def test_nearer_build_wins(self) -> None:
        """The failure this exists to prevent: build -1 beating build -212."""
        assert abi_distance((213,), (212,)) < abi_distance((213,), (1,))

    @pytest.mark.parametrize(
        "left, right, expected",
        [
            ((212,), (212,), 0),
            ((213,), (212,), 1),
            ((213,), (1,), 212),
            # Missing components count as zero.
            ((1160, 7), (1160,), 7),
            ((), (), 0),
        ],
    )
    def test_distances(
        self, left: tuple[int, ...], right: tuple[int, ...], expected: int
    ) -> None:
        assert abi_distance(left, right) == expected

    def test_is_symmetric(self) -> None:
        assert abi_distance((213,), (1,)) == abi_distance((1,), (213,))

    def test_reports_the_first_disagreement(self) -> None:
        """Leading components dominate, so 553.x sorts by 553 first."""
        assert abi_distance((553, 16), (554, 0)) == 1
