"""Tests for ScanResult."""

from __future__ import annotations

import pytest

from pakunoda.core.scan_result import ScanResult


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
