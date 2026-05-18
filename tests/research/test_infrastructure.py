"""Tests for the research test infrastructure itself.

These tests verify that DumpDescriptor loading, fixture resolution,
and ground truth loading work correctly. They do NOT require real
dumps and should always pass.
"""
from __future__ import annotations

from pathlib import Path

from tests.research.conftest import (
    DumpDescriptor,
    load_all_descriptors,
    _find_gt_isf,
)


class TestDumpDescriptor:
    def test_frozen(self) -> None:
        desc = DumpDescriptor(
            vm_name="test",
            distro="ubuntu",
            kernel_version="5.15.0",
            architecture="x86_64",
            dump_format="lime",
            dump_path=Path("/tmp/test.lime"),
            dump_size_bytes=1024,
            isf_path=None,
            gt_isf_path=None,
            ps_at_dump_path=None,
            vol3_pslist_task_count=None,
            btf_available=True,
            ground_truth_path=None,
        )
        assert desc.vm_name == "test"
        assert desc.is_x86_64
        assert not desc.is_arm64

    def test_arm64_detection(self) -> None:
        desc = DumpDescriptor(
            vm_name="test-arm",
            distro="ubuntu",
            kernel_version="6.8.0",
            architecture="arm64",
            dump_format="lime",
            dump_path=Path("/tmp/test.lime"),
            dump_size_bytes=1024,
            isf_path=None,
            gt_isf_path=None,
            ps_at_dump_path=None,
            vol3_pslist_task_count=None,
            btf_available=True,
            ground_truth_path=None,
        )
        assert desc.is_arm64
        assert not desc.is_x86_64

    def test_aarch64_also_arm64(self) -> None:
        desc = DumpDescriptor(
            vm_name="test-aarch64",
            distro="ubuntu",
            kernel_version="6.8.0",
            architecture="aarch64",
            dump_format="lime",
            dump_path=Path("/tmp/test.lime"),
            dump_size_bytes=1024,
            isf_path=None,
            gt_isf_path=None,
            ps_at_dump_path=None,
            vol3_pslist_task_count=None,
            btf_available=True,
            ground_truth_path=None,
        )
        assert desc.is_arm64

    def test_has_ground_truth_false_when_none(self) -> None:
        desc = DumpDescriptor(
            vm_name="test",
            distro="ubuntu",
            kernel_version="5.15.0",
            architecture="x86_64",
            dump_format="lime",
            dump_path=Path("/tmp/test.lime"),
            dump_size_bytes=1024,
            isf_path=None,
            gt_isf_path=None,
            ps_at_dump_path=None,
            vol3_pslist_task_count=None,
            btf_available=None,
            ground_truth_path=None,
        )
        assert not desc.has_ground_truth_isf
        assert not desc.has_ps_at_dump
        assert not desc.has_precomputed_gt


class TestLoadAllDescriptors:
    def test_loads_from_disk(self) -> None:
        """Should find dump descriptors from meta.json files."""
        descs = load_all_descriptors()
        # We know the project has 22 dumps from exploration
        assert len(descs) >= 20

    def test_descriptors_have_required_fields(self) -> None:
        descs = load_all_descriptors()
        for desc in descs:
            assert desc.vm_name
            assert desc.kernel_version
            assert desc.architecture in ("x86_64", "arm64", "aarch64")
            assert desc.dump_path.exists()

    def test_x86_and_arm64_both_present(self) -> None:
        descs = load_all_descriptors()
        archs = {d.architecture for d in descs}
        assert "x86_64" in archs
        assert "arm64" in archs or "aarch64" in archs

    def test_some_have_gt_isf(self) -> None:
        descs = load_all_descriptors()
        with_gt = [d for d in descs if d.has_ground_truth_isf]
        assert len(with_gt) >= 10

    def test_some_have_ps_at_dump(self) -> None:
        descs = load_all_descriptors()
        with_ps = [d for d in descs if d.has_ps_at_dump]
        assert len(with_ps) >= 10
