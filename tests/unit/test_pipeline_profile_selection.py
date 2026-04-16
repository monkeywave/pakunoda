"""W3.3 tests for Pipeline._select_profile_from_manifest and helpers.

Version-based profile selection from the manifest when BTF is absent.
"""

from __future__ import annotations

import base64
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from pakunoda.pipeline import Pipeline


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

        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = manifest_path
        result = pipeline._select_profile_from_manifest("3.10.0-1160.el7")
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

        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = manifest_path
        result = pipeline._select_profile_from_manifest("5.4.0-100-lowlatency")
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-lowlatency"

    def test_same_major_minor_fallback(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([
            _profile("5.10.0-100-generic"),
            _profile("4.18.0-200-generic"),
        ])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = manifest_path
        result = pipeline._select_profile_from_manifest("5.10.0-999-generic")
        assert result is not None
        assert result["kernel_version"] == "5.10.0-100-generic"

    def test_no_match_returns_none(self, tmp_path: Path) -> None:
        manifest = _mock_manifest([_profile("6.8.0-52-generic")])
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = manifest_path
        result = pipeline._select_profile_from_manifest("3.10.0-1160.el7")
        assert result is None

    def test_missing_manifest_returns_none(self, tmp_path: Path) -> None:
        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = tmp_path / "nonexistent.json"
        assert pipeline._select_profile_from_manifest("5.4.0") is None

    def test_empty_profiles_returns_none(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({"profiles": []}))

        pipeline = Pipeline()
        pipeline._PROFILE_MANIFEST_PATH = manifest_path
        assert pipeline._select_profile_from_manifest("5.4.0") is None


class TestLoadProfileIsf:
    def test_load_plain_json(self, tmp_path: Path) -> None:
        isf = {"user_types": {"task_struct": {}}, "symbols": {}}
        isf_path = tmp_path / "test.json"
        isf_path.write_text(json.dumps(isf))

        pipeline = Pipeline()
        pipeline._ISF_CACHE_DIR = tmp_path
        result = pipeline._load_profile_isf({"filename": "test.json"})
        assert result is not None
        assert "task_struct" in result["user_types"]

    def test_load_xz_json(self, tmp_path: Path) -> None:
        import lzma

        isf = {"user_types": {"mm_struct": {}}, "symbols": {}}
        isf_path = tmp_path / "test.json.xz"
        with lzma.open(isf_path, "wt", encoding="utf-8") as f:
            json.dump(isf, f)

        pipeline = Pipeline()
        pipeline._ISF_CACHE_DIR = tmp_path
        result = pipeline._load_profile_isf({"filename": "test.json.xz"})
        assert result is not None
        assert "mm_struct" in result["user_types"]

    def test_missing_file_returns_none(self, tmp_path: Path) -> None:
        pipeline = Pipeline()
        pipeline._ISF_CACHE_DIR = tmp_path
        assert pipeline._load_profile_isf({"filename": "nope.json"}) is None


class TestStampBannerConstantData:
    def test_stamps_base64_encoded_banner(self) -> None:
        isf = {"symbols": {"linux_banner": {"address": 42}}}
        banner = b"Linux version 3.10.0 test\n\x00"
        Pipeline._stamp_banner_constant_data(isf, banner)

        expected = base64.b64encode(banner).decode("ascii")
        assert isf["symbols"]["linux_banner"]["constant_data"] == expected

    def test_no_linux_banner_symbol_is_noop(self) -> None:
        isf = {"symbols": {"init_task": {"address": 1}}}
        Pipeline._stamp_banner_constant_data(isf, b"test")
        assert "linux_banner" not in isf["symbols"] or \
               "constant_data" not in isf["symbols"].get("linux_banner", {})
