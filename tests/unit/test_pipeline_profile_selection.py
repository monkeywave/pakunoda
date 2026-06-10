"""W3.3 tests for select_profile_from_manifest and helpers.

Version-based profile selection from the manifest when BTF is absent.
"""

from __future__ import annotations

import base64
import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import pakunoda.profile_selector as _ps
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.profile_selector import (
    extract_and_deshift_kallsyms,
    load_profile_isf,
    no_btf_best_effort_fallback,
    no_btf_fallback,
    select_closest_profile,
    select_profile_from_manifest,
    stamp_banner_constant_data,
)


def _mock_manifest(profiles: list[dict]) -> dict:
    return {"total_count": len(profiles), "profiles": profiles}


def _profile(kv: str, distro: str = "Test", fn: str = "") -> dict:
    return {
        "kernel_version": kv,
        "distro": distro,
        "filename": fn or f"{distro}_{kv}.json.xz",
        "path": f"{distro}/{kv}",
        "banner": f"Linux version {kv} (test)",
    }


class TestSelectProfileFromManifest:
    def test_exact_match_short_circuits(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([
            _profile("5.4.0-42-generic"),
            _profile("3.10.0-1160.el7"),
        ])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("3.10.0-1160.el7")
        assert result is not None
        assert result["kernel_version"] == "3.10.0-1160.el7"

    def test_same_xyz_prefers_variant_match(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([
            _profile("5.4.0-42-generic"),
            _profile("5.4.0-42-lowlatency"),
            _profile("5.4.0-42-rt"),
        ])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("5.4.0-100-lowlatency")
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-lowlatency"

    def test_same_major_minor_fallback(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([
            _profile("5.10.0-100-generic"),
            _profile("4.18.0-200-generic"),
        ])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("5.10.0-999-generic")
        assert result is not None
        assert result["kernel_version"] == "5.10.0-100-generic"

    def test_no_match_returns_none(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([_profile("6.8.0-52-generic")])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("3.10.0-1160.el7")
        assert result is None

    def test_missing_manifest_returns_none(self, tmp_path: Path) -> None:
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", tmp_path / "nonexistent.json"):
            assert select_profile_from_manifest("5.4.0") is None

    def test_empty_profiles_returns_none(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({"profiles": []}))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            assert select_profile_from_manifest("5.4.0") is None


class TestLoadProfileIsf:
    def test_load_plain_json(self, tmp_path: Path) -> None:
        isf = {"user_types": {"task_struct": {}}, "symbols": {}}
        isf_path = tmp_path / "test.json"
        isf_path.write_text(json.dumps(isf))

        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            result = load_profile_isf({"filename": "test.json"})
        assert result is not None
        assert "task_struct" in result["user_types"]

    def test_load_xz_json(self, tmp_path: Path) -> None:
        import lzma

        isf = {"user_types": {"mm_struct": {}}, "symbols": {}}
        isf_path = tmp_path / "test.json.xz"
        with lzma.open(isf_path, "wt", encoding="utf-8") as f:
            json.dump(isf, f)

        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            result = load_profile_isf({"filename": "test.json.xz"})
        assert result is not None
        assert "mm_struct" in result["user_types"]

    def test_missing_file_returns_none(self, tmp_path: Path) -> None:
        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            assert load_profile_isf({"filename": "nope.json"}) is None


class TestStampBannerConstantData:
    def test_stamps_base64_encoded_banner(self) -> None:
        isf = {"symbols": {"linux_banner": {"address": 42}}}
        banner = b"Linux version 3.10.0 test\n\x00"
        stamp_banner_constant_data(isf, banner)

        expected = base64.b64encode(banner).decode("ascii")
        assert isf["symbols"]["linux_banner"]["constant_data"] == expected

    def test_no_linux_banner_symbol_is_noop(self) -> None:
        isf = {"symbols": {"init_task": {"address": 1}}}
        stamp_banner_constant_data(isf, b"test")
        assert "linux_banner" not in isf["symbols"] or \
               "constant_data" not in isf["symbols"].get("linux_banner", {})


# ------------------------------------------------------------------
# Stub result object (mirrors PipelineResult attributes)
# ------------------------------------------------------------------

@dataclass
class _StubResult:
    """Minimal stand-in for PipelineResult."""

    success: bool = False
    kernel_version: str | None = None
    banner_bytes: bytes | None = None
    scan_results: list[ScanResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------------
# extract_and_deshift_kallsyms
# ------------------------------------------------------------------


class TestExtractAndDeshiftKallsyms:
    """Tests for the DRY kallsyms extraction + KASLR de-shift helper."""

    def test_returns_empty_when_scanner_cannot_run(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = False
            syms, shift = extract_and_deshift_kallsyms(
                dump, arch, config, banner_hints=[0x1000],
            )
        assert syms == {}
        assert shift == 0

    def test_returns_empty_when_scan_yields_no_results(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = []
            syms, shift = extract_and_deshift_kallsyms(
                dump, arch, config, banner_hints=[0x1000],
            )
        assert syms == {}
        assert shift == 0

    def test_returns_empty_when_metadata_has_no_symbols(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {"other_key": 123}
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            syms, shift = extract_and_deshift_kallsyms(
                dump, arch, config, banner_hints=[],
            )
        assert syms == {}
        assert shift == 0

    def test_returns_symbols_without_kaslr(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        arch.compute_kaslr_shift.return_value = 0
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {
            "symbols": {"_stext": 0xFFFF_0000_1000_0000, "init_task": 0xFFFF_0000_2000_0000},
        }
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            syms, shift = extract_and_deshift_kallsyms(
                dump, arch, config, banner_hints=[0x1000],
            )
        assert syms == {"_stext": 0xFFFF_0000_1000_0000, "init_task": 0xFFFF_0000_2000_0000}
        assert shift == 0

    def test_deshifts_kaslr(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        kaslr = 0x1000_0000
        arch.compute_kaslr_shift.return_value = kaslr
        config = PakunodaConfig()
        raw_syms = {"_stext": 0xFFFF_0000_2000_0000, "init_task": 0xFFFF_0000_3000_0000}
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": dict(raw_syms)}
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            syms, shift = extract_and_deshift_kallsyms(
                dump, arch, config, banner_hints=[0x1000],
            )
        assert shift == kaslr
        for name, orig_va in raw_syms.items():
            assert syms[name] == orig_va - kaslr

    def test_no_arch_skips_kaslr(self) -> None:
        """When arch is None, no de-shifting occurs."""
        dump = MagicMock()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": {"foo": 42}}
        with patch("pakunoda.profile_selector.KallsymsScanner") as MockKS:
            instance = MockKS.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            syms, shift = extract_and_deshift_kallsyms(
                dump, None, config, banner_hints=[],
            )
        assert syms == {"foo": 42}
        assert shift == 0


# ------------------------------------------------------------------
# select_closest_profile
# ------------------------------------------------------------------


class TestSelectClosestProfile:
    """Tests for relaxed profile selection by version distance."""

    def test_returns_none_when_manifest_missing(self, tmp_path: Path) -> None:
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", tmp_path / "nope.json"):
            assert select_closest_profile("5.4.0-42-generic") is None

    def test_returns_none_for_empty_profiles(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({"profiles": []}))
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            assert select_closest_profile("5.4.0-42-generic") is None

    def test_returns_none_for_unparseable_version(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({"profiles": [_profile("5.4.0")]}))
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            assert select_closest_profile("not-a-version") is None

    def test_selects_closest_by_version_distance(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({
            "profiles": [
                _profile("4.18.0-200-generic"),
                _profile("5.10.0-100-generic"),
                _profile("6.1.0-10-generic"),
            ],
        }))
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            # 5.15 is closest to 5.10 (distance = 500) vs 4.18 (9200) vs 6.1 (8900)
            result = select_closest_profile("5.15.0-42-generic")
        assert result is not None
        assert result["kernel_version"] == "5.10.0-100-generic"

    def test_exact_version_is_zero_distance(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({
            "profiles": [
                _profile("5.4.0-42-generic"),
                _profile("5.10.0-100-generic"),
            ],
        }))
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_closest_profile("5.4.0-42-generic")
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-generic"

    def test_ignores_profiles_with_unparseable_versions(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({
            "profiles": [
                {"kernel_version": "garbage", "filename": "g.json.xz"},
                _profile("5.4.0-42-generic"),
            ],
        }))
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_closest_profile("5.10.0-100-generic")
        # Should skip the garbage profile and return the one parseable profile
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-generic"

    def test_returns_none_for_corrupt_json(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text("{invalid json!!!")
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            assert select_closest_profile("5.4.0") is None


# ------------------------------------------------------------------
# no_btf_fallback
# ------------------------------------------------------------------


class TestNoBtfFallback:
    """Tests for the top-level no-BTF fallback entry point."""

    def test_returns_none_when_init_task_not_found(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult()

        with patch("pakunoda.profile_selector.find_init_task_blind", return_value=None):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is None
        assert any("init_task not found" in w for w in result.warnings)

    def test_returns_none_when_no_kernel_version(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(kernel_version=None)

        with patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is None
        assert any("no kernel version" in w for w in result.warnings)

    def test_delegates_to_best_effort_when_no_manifest_match(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(kernel_version="5.4.0-42-generic")

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=None),
            patch("pakunoda.profile_selector.no_btf_best_effort_fallback", return_value={"symbols": {}}) as mock_best,
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is not None
        mock_best.assert_called_once()

    def test_loads_profile_and_returns_isf(self, tmp_path: Path) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")
        fake_isf = {"symbols": {"linux_banner": {"address": 1}}, "user_types": {}}

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch("pakunoda.profile_selector.extract_and_deshift_kallsyms", return_value=({}, 0)),
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is not None
        assert result.metadata["profile_selected"] == profile["filename"]
        # Banner should be stamped
        assert "constant_data" in isf["symbols"]["linux_banner"]

    def test_returns_none_when_profile_isf_load_fails(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(kernel_version="5.4.0-42-generic")
        profile = _profile("5.4.0-42-generic")

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=None),
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is None
        assert any("failed to load ISF" in w for w in result.warnings)

    def test_injects_live_kallsyms_into_profile(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": {}}
        live_syms = {"_stext": 0xFFFF_1000, "init_task": 0xFFFF_2000}

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch("pakunoda.profile_selector.extract_and_deshift_kallsyms", return_value=(live_syms, 0x1000)),
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is not None
        assert "_stext" in isf["symbols"]
        assert isf["symbols"]["_stext"]["address"] == 0xFFFF_1000


# ------------------------------------------------------------------
# no_btf_best_effort_fallback
# ------------------------------------------------------------------


class TestNoBtfBestEffortFallback:
    """Tests for the secondary best-effort fallback."""

    def test_returns_none_when_no_closest_profile(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult()

        with patch("pakunoda.profile_selector.select_closest_profile", return_value=None):
            isf = no_btf_best_effort_fallback(
                dump, arch, config, result, "5.4.0-42-generic",
            )

        assert isf is None
        assert any("no profile found" in w for w in result.warnings)

    def test_returns_none_when_isf_load_fails(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult()
        closest = _profile("5.4.0-40-generic")

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=None),
        ):
            isf = no_btf_best_effort_fallback(
                dump, arch, config, result, "5.4.0-42-generic",
            )

        assert isf is None

    def test_returns_isf_with_live_kallsyms(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
        )
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {
            "symbols": {"linux_banner": {"address": 1}},
            "user_types": {"task_struct": {}},
        }
        # Include linux_banner in live_syms so stamp_banner can find it
        live_syms = {"_stext": 0xFFFF_1000, "linux_banner": 0xFFFF_2000}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch("pakunoda.profile_selector.extract_and_deshift_kallsyms", return_value=(live_syms, 0)),
        ):
            isf = no_btf_best_effort_fallback(
                dump, arch, config, result, "5.4.0-42-generic",
            )

        assert isf is not None
        assert "_stext" in isf["symbols"]
        assert result.metadata["best_effort"] is True
        assert result.metadata["profile_selected"] == closest["filename"]
        # Banner should be stamped on the linux_banner symbol
        assert "constant_data" in isf["symbols"]["linux_banner"]

    def test_handles_kallsyms_extraction_failure(self) -> None:
        dump = MagicMock()
        arch = MagicMock()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {
            "symbols": {"init_task": {"address": 1}},
            "user_types": {},
        }

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch("pakunoda.profile_selector.extract_and_deshift_kallsyms", side_effect=RuntimeError("scan failed")),
        ):
            isf = no_btf_best_effort_fallback(
                dump, arch, config, result, "5.4.0-42-generic",
            )

        # Should still succeed — kallsyms failure is non-fatal
        assert isf is not None
        assert result.metadata["best_effort"] is True
