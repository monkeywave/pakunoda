"""Tests for the research test infrastructure itself.

These tests verify that DumpDescriptor loading, fixture resolution,
and ground truth loading work correctly. They do NOT require real
dumps and should always pass.
"""
from __future__ import annotations

from pathlib import Path

from pakunoda.arch.machine import KNOWN_UNMODELLED_MACHINES
from pakunoda.arch.registry import AARCH64, X86_64, list_archs
from tests.research.conftest import (
    DumpDescriptor,
    load_all_descriptors,
    _find_gt_isf,
)


def _bad_architecture_reason(desc: DumpDescriptor) -> str:
    """Explain why a descriptor's architecture claim did not resolve.

    Separates "a real Linux port this build does not model" from "not an
    architecture at all", which are different bugs: the first is answered by
    adding an `ArchDefinition`, the second by fixing the ``.meta.json``.
    """
    claim = desc.architecture
    if claim.strip().lower() in KNOWN_UNMODELLED_MACHINES:
        return (
            f"{desc.vm_name}: {claim!r} is a Linux architecture pakunoda does "
            f"not model; add an ArchDefinition and register it"
        )
    return (
        f"{desc.vm_name}: {claim!r} does not name an architecture "
        f"(registered: {', '.join(list_archs())})"
    )


def _descriptor(architecture: str) -> DumpDescriptor:
    """A minimal descriptor carrying only an architecture claim."""
    return DumpDescriptor(
        vm_name="probe",
        distro="ubuntu",
        kernel_version="5.15.0",
        architecture=architecture,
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
            assert desc.canonical_architecture is not None, (
                _bad_architecture_reason(desc)
            )
            assert desc.dump_path.exists()

    def test_x86_and_arm64_both_present(self) -> None:
        descs = load_all_descriptors()
        archs = {d.canonical_architecture for d in descs}
        assert X86_64.name in archs
        assert AARCH64.name in archs

    def test_some_have_gt_isf(self) -> None:
        descs = load_all_descriptors()
        with_gt = [d for d in descs if d.has_ground_truth_isf]
        assert len(with_gt) >= 10

    def test_some_have_ps_at_dump(self) -> None:
        descs = load_all_descriptors()
        with_ps = [d for d in descs if d.has_ps_at_dump]
        assert len(with_ps) >= 10


class TestArchitectureClaimValidation:
    """The architecture check must still reject a broken descriptor."""

    def test_recognised_spellings_resolve(self) -> None:
        for spelling, canonical in (
            ("x86_64", X86_64.name),
            ("amd64", X86_64.name),
            ("arm64", AARCH64.name),
            ("aarch64", AARCH64.name),
            ("x86_32", "x86_32"),
            ("i386", "x86_32"),
            ("i686", "x86_32"),
        ):
            assert _descriptor(spelling).canonical_architecture == canonical

    def test_typo_is_rejected(self) -> None:
        desc = _descriptor("x86_46")
        assert desc.canonical_architecture is None
        assert "does not name an architecture" in _bad_architecture_reason(desc)

    def test_empty_is_rejected(self) -> None:
        assert _descriptor("").canonical_architecture is None

    def test_non_architecture_string_is_rejected(self) -> None:
        assert _descriptor("lime").canonical_architecture is None
        assert _descriptor("ubuntu-22.04").canonical_architecture is None

    def test_unmodelled_port_is_rejected_but_named(self) -> None:
        """A real port with no ArchDefinition fails with an actionable reason."""
        desc = _descriptor("riscv64")
        assert desc.canonical_architecture is None
        assert "does not model" in _bad_architecture_reason(desc)
