"""Tests for kernel version parsing utilities (A11)."""

from __future__ import annotations

import pytest

from pakunoda.core.version_utils import extract_patch_variant, split_kernel_version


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
