"""Tests for ScanResult."""

from __future__ import annotations

import pytest

from pakunoda.core.scan_result import BTFHint, ScanResult, btf_hint


class TestScanResult:
    def test_create_basic(self) -> None:
        result = ScanResult(
            offset=0x1A4000,
            scanner_name="btf",
            confidence=0.95,
            evidence=("magic_ok", "header_valid", "task_struct_found"),
            artifact_type="btf",
        )
        assert result.offset == 0x1A4000
        assert result.confidence == 0.95
        assert len(result.evidence) == 3
        assert result.data is None

    def test_with_data(self) -> None:
        data = b"\x9f\xeb\x01\x00"
        result = ScanResult(
            offset=0,
            scanner_name="btf",
            confidence=0.5,
            evidence=("magic_ok",),
            artifact_type="btf",
            data=data,
        )
        assert result.data == data

    def test_with_metadata(self) -> None:
        result = ScanResult(
            offset=0,
            scanner_name="banner",
            confidence=0.99,
            evidence=("pattern_match",),
            artifact_type="banner",
            metadata={"kernel_version": "6.1.0", "android_version": "15"},
        )
        assert result.metadata["kernel_version"] == "6.1.0"

    def test_confidence_validation_low(self) -> None:
        with pytest.raises(ValueError, match="confidence must be 0.0-1.0"):
            ScanResult(
                offset=0,
                scanner_name="test",
                confidence=-0.1,
                evidence=(),
                artifact_type="btf",
            )

    def test_confidence_validation_high(self) -> None:
        with pytest.raises(ValueError, match="confidence must be 0.0-1.0"):
            ScanResult(
                offset=0,
                scanner_name="test",
                confidence=1.1,
                evidence=(),
                artifact_type="btf",
            )

    def test_frozen(self) -> None:
        result = ScanResult(
            offset=0,
            scanner_name="test",
            confidence=0.5,
            evidence=(),
            artifact_type="btf",
        )
        with pytest.raises(AttributeError):
            result.confidence = 0.9  # type: ignore[misc]

    def test_artifact_types(self) -> None:
        for artifact_type in ("btf", "kallsyms", "banner", "dtb", "kernel_config", "vmcoreinfo"):
            result = ScanResult(
                offset=0,
                scanner_name="test",
                confidence=0.5,
                evidence=(),
                artifact_type=artifact_type,  # type: ignore[arg-type]
            )
            assert result.artifact_type == artifact_type


class TestBTFHint:
    """The hint type exists so an unranked hint list is unrepresentable.

    `KallsymsScanner` ranks kernel-sized blobs ahead of eBPF program BTFs
    before it caps the list at `MAX_BTF_HINTS` (R162). While the hints were
    whole `ScanResult`s, that rank read `metadata["total_size"]` out of a plain
    `dict[str, Any]`, so a producer that never wrote the key ranked every entry
    equal and -- the sort being stable -- silently truncated in the caller's
    own order, with mypy green. `BTFHint` has nowhere to hide a missing size,
    and `btf_hint` refuses to invent one.
    """

    @staticmethod
    def _btf(metadata: dict[str, object]) -> ScanResult:
        return ScanResult(
            offset=0x100_0000,
            scanner_name="btf",
            confidence=0.9,
            evidence=("magic_match",),
            artifact_type="btf",
            metadata=metadata,
        )

    def test_a_sized_result_converts(self) -> None:
        hint = btf_hint(self._btf({"total_size": 0x40_0000}))
        assert hint == BTFHint(offset=0x100_0000, total_size=0x40_0000)

    def test_a_result_without_total_size_is_refused(self) -> None:
        """The guarantee, asserted rather than claimed."""
        with pytest.raises(ValueError, match="total_size"):
            btf_hint(self._btf({}))

    def test_a_zero_size_is_a_size(self) -> None:
        """Only an absent key is a defect; a blob measured at zero is data."""
        assert btf_hint(self._btf({"total_size": 0})).total_size == 0

    def test_the_hint_is_frozen(self) -> None:
        hint = BTFHint(offset=0, total_size=1)
        with pytest.raises(AttributeError):
            hint.total_size = 2  # type: ignore[misc]
