"""W3.3 tests for select_profile_from_manifest and helpers.

Version-based profile selection from the manifest when BTF is absent.
"""

from __future__ import annotations

import base64
import json
import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator

import pakunoda.profile_selector as _ps
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.deshift import DeshiftReport
from pakunoda.core.scan_result import ScanResult
from pakunoda.generators.isf_validator import dangling_type_references
from pakunoda.pipeline_stages.keys import KALLSYMS_TABLE_CENSUS_KEY
from pakunoda.profile_selector import (
    PROFILE_SELECTION_TIER_KEY,
    SELECTION_TIER_UNKNOWN,
    KallsymsExtraction,
    extract_and_deshift_kallsyms,
    load_profile_isf,
    no_btf_best_effort_fallback,
    no_btf_fallback,
    no_kallsyms,
    resolve_profile_isf_path,
    select_closest_profile,
    select_profile_from_manifest,
    stamp_banner_constant_data,
)
from tests.conftest import isf_file
from tests.conftest import probeable_arch as _probeable_arch
from tests.conftest import probeable_dump as _probeable_dump
from tests.conftest import probeable_task_struct as _donor_types

#: x86_64 link-time _stext, for de-shift tests that need a real architecture.
X86_LINK_STEXT = 0xFFFF_FFFF_8100_0000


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
        manifest = _mock_manifest(
            [
                _profile("5.4.0-42-generic"),
                _profile("3.10.0-1160.el7"),
            ]
        )
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("3.10.0-1160.el7")
        assert result is not None
        assert result["kernel_version"] == "3.10.0-1160.el7"

    def test_same_xyz_prefers_variant_match(self, tmp_path: Path) -> None:
        manifest = _mock_manifest(
            [
                _profile("5.4.0-42-generic"),
                _profile("5.4.0-42-lowlatency"),
                _profile("5.4.0-42-rt"),
            ]
        )
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest))

        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_profile_from_manifest("5.4.0-100-lowlatency")
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-lowlatency"

    def test_same_major_minor_fallback(self, tmp_path: Path) -> None:
        manifest = _mock_manifest(
            [
                _profile("5.10.0-100-generic"),
                _profile("4.18.0-200-generic"),
            ]
        )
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


class TestResolveProfileIsfPath:
    """The one resolution both `load_profile_isf` and provenance hashing share.

    N6: two hand-rolled resolutions drifted into hashing a file other than
    the one loaded, so the branch order here is load-bearing.
    """

    def test_isf_path_wins_over_filename(self, tmp_path: Path) -> None:
        """An absolute ``isf_path`` must beat the cache-relative filename."""
        outside = tmp_path / "harvest" / "arm64.json.xz"
        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path / "cache"):
            resolved = resolve_profile_isf_path("cached.json", str(outside))
        assert resolved == outside

    def test_the_two_spellings_of_one_tail_disagree(self, tmp_path: Path) -> None:
        """One tail, spelled both ways, must name two different files.

        This is the whole behavioural content of the relative branch, so the
        other spellings are covered by the two tests below rather than by more
        of these. What it deliberately does *not* claim is to witness the
        source's explicit ``is_absolute()`` guard: mutation testing confirms
        that dropping the guard for a bare ``ISF_CACHE_DIR / candidate`` keeps
        every test here green, because ``Path.__truediv__`` discards the left
        operand when the right is absolute. That mutant is *equivalent*, not
        undetected -- the guard is documentation, enforced by review, and no
        test can defend it. What these tests do defend is the guard being
        dropped in the other direction, or inverted.
        """
        cache = tmp_path / "cache"
        tail = "arm64/donor.json.xz"
        with patch.object(_ps, "ISF_CACHE_DIR", cache):
            as_absolute = resolve_profile_isf_path("", f"/elsewhere/{tail}")
            as_relative = resolve_profile_isf_path("", tail)
        assert as_absolute == Path("/elsewhere") / tail
        assert as_relative == cache / tail

    def test_relative_isf_path_still_beats_filename(self, tmp_path: Path) -> None:
        """Relative does not demote ``isf_path`` back below ``filename``.

        Both names now resolve under the same root, so this is the only test
        that pins which of the two the branch order picks.
        """
        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            resolved = resolve_profile_isf_path("cached.json", "arm64/donor.json.xz")
        assert resolved == tmp_path / "arm64" / "donor.json.xz"

    def test_isf_path_is_tilde_expanded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``~`` expands before the absolute test, so it never hits the cache."""
        monkeypatch.setenv("HOME", str(tmp_path))
        assert resolve_profile_isf_path("", "~/donor.json") == tmp_path / "donor.json"

    def test_filename_alone_resolves_into_the_cache(self, tmp_path: Path) -> None:
        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            resolved = resolve_profile_isf_path("cached.json", None)
        assert resolved == tmp_path / "cached.json"

    def test_neither_name_resolves_to_none(self) -> None:
        assert resolve_profile_isf_path("", None) is None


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

    def test_isf_path_loads_plain_json_outside_the_cache(self, tmp_path: Path) -> None:
        """N6: harvest manifests point outside ISF_CACHE_DIR via ``isf_path``."""
        isf = {"user_types": {"task_struct": {}}, "symbols": {}}
        outside = tmp_path / "harvest" / "arm64.json"
        outside.parent.mkdir()
        outside.write_text(json.dumps(isf))

        empty_cache = tmp_path / "cache"
        empty_cache.mkdir()
        with patch.object(_ps, "ISF_CACHE_DIR", empty_cache):
            result = load_profile_isf(
                {"isf_path": str(outside), "filename": "not-in-cache.json"},
            )
        assert result is not None
        assert "task_struct" in result["user_types"]

    def test_isf_path_loads_xz_json(self, tmp_path: Path) -> None:
        import lzma

        isf = {"user_types": {"mm_struct": {}}, "symbols": {}}
        outside = tmp_path / "arm64.json.xz"
        with lzma.open(outside, "wt", encoding="utf-8") as f:
            json.dump(isf, f)

        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path / "cache"):
            result = load_profile_isf({"isf_path": str(outside)})
        assert result is not None
        assert "mm_struct" in result["user_types"]

    def test_corrupt_xz_warns_and_returns_none(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A truncated or corrupt ``.json.xz`` must degrade, not crash.

        Every one of the 168 harvested ARM64 donors is ``.json.xz``, so the
        ``lzma.LZMAError`` leg is the one a bad download or a torn write
        actually reaches.
        """
        corrupt = tmp_path / "donor.json.xz"
        corrupt.write_bytes(b"this is not an xz stream")

        with (
            patch.object(_ps, "ISF_CACHE_DIR", tmp_path / "cache"),
            caplog.at_level(logging.WARNING, logger="pakunoda.profile_selector"),
        ):
            result = load_profile_isf({"isf_path": str(corrupt)})
        assert result is None
        assert any("Failed to load profile ISF" in r.message for r in caplog.records)

    def test_isf_path_is_expanded_from_a_tilde(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Manifests written by hand or by tools may spell home as ``~``."""
        isf = {"user_types": {}, "symbols": {}}
        (tmp_path / "home.json").write_text(json.dumps(isf))
        monkeypatch.setenv("HOME", str(tmp_path))

        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path / "cache"):
            assert load_profile_isf({"isf_path": "~/home.json"}) is not None

    def test_missing_isf_path_file_warns_and_returns_none(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        with (
            patch.object(_ps, "ISF_CACHE_DIR", tmp_path),
            caplog.at_level(logging.WARNING, logger="pakunoda.profile_selector"),
        ):
            result = load_profile_isf(
                {"isf_path": str(tmp_path / "gone.json"), "filename": "x.json"},
            )
        assert result is None
        assert any("Profile ISF not found" in r.message for r in caplog.records)

    def test_empty_isf_path_falls_back_to_the_cache(self, tmp_path: Path) -> None:
        """An empty or null field must not shadow a loadable ``filename``."""
        isf = {"user_types": {}, "symbols": {"init_task": {}}}
        (tmp_path / "cached.json").write_text(json.dumps(isf))

        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            for empty in ("", None):
                result = load_profile_isf(
                    {"isf_path": empty, "filename": "cached.json"},
                )
                assert result is not None
                assert "init_task" in result["symbols"]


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
        assert "linux_banner" not in isf["symbols"] or "constant_data" not in isf["symbols"].get(
            "linux_banner", {}
        )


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


def _stub_arch() -> MagicMock:
    """A bare arch stand-in that states the one declaration selection reads off it.

    `profile_selector._flavour_uncertain_refusal` asks the architecture for
    `ArchDefinition.unsettled_build_flavour` -- i386 answers with its PAE
    clause, every other port answers None -- instead of testing ``arch.name``.
    A `MagicMock` answers an unset attribute with a truthy object, so a stub
    that left it unstated would refuse every donor matched at a scored tier,
    with the mock's repr quoted in the refusal. None is what the base class
    defaults to and what every port here means.
    """
    return MagicMock(unsettled_build_flavour=None)


class TestExtractAndDeshiftKallsyms:
    """Tests for the DRY kallsyms extraction + KASLR de-shift helper."""

    def test_returns_empty_when_scanner_cannot_run(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = False
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.symbols == {}
        assert scanned.kaslr_shift == 0

    def test_returns_empty_when_scan_yields_no_results(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = []
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.symbols == {}
        assert scanned.kaslr_shift == 0

    def test_returns_empty_when_metadata_has_no_symbols(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {"other_key": 123}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[],
            )
        assert scanned.symbols == {}
        assert scanned.kaslr_shift == 0

    def test_returns_symbols_without_kaslr(self) -> None:
        """A kernel at its link address: the de-shift is a genuine no-op.

        Uses a real `X86_64Arch` and real link-base addresses. A `MagicMock`
        arch with only `compute_kaslr_shift` stubbed used to pass here, but it
        could not distinguish "shift is zero" from "no shift is readable" --
        the exact distinction the de-shift path now reports on.
        """
        dump = MagicMock()
        arch = X86_64Arch()
        config = PakunodaConfig()
        link_syms = {
            "_stext": X86_LINK_STEXT,
            "init_task": X86_LINK_STEXT + 0x100_0000,
        }
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": dict(link_syms)}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.symbols == link_syms
        assert scanned.kaslr_shift == 0

    def test_deshifts_kaslr(self) -> None:
        dump = MagicMock()
        arch = X86_64Arch()
        kaslr = 0x1000_0000
        config = PakunodaConfig()
        raw_syms = {
            "_stext": X86_LINK_STEXT + kaslr,
            "init_task": X86_LINK_STEXT + kaslr + 0x100_0000,
        }
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": dict(raw_syms)}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.kaslr_shift == kaslr
        for name, orig_va in raw_syms.items():
            assert scanned.symbols[name] == orig_va - kaslr

    def test_percpu_offsets_survive_the_profile_path(self) -> None:
        """The R3 defect, on the third de-shift site.

        A per-CPU symbol is a section-relative offset, not an address, so
        subtracting the KASLR shift from it produced a negative number.
        """
        dump = MagicMock()
        arch = X86_64Arch()
        kaslr = 0x1A80_0000
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {
            "symbols": {"_stext": X86_LINK_STEXT + kaslr, "pcpu_hot": 0x100},
        }
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.kaslr_shift == kaslr
        assert scanned.symbols["_stext"] == X86_LINK_STEXT
        assert scanned.symbols["pcpu_hot"] == 0x100
        assert all(value >= 0 for value in scanned.symbols.values())

    def test_the_report_carries_provenance_and_anomalies(self) -> None:
        """Warnings leave a result-less path on the return value, not a sink."""
        dump = MagicMock()
        arch = X86_64Arch()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {
            "symbols": {"_stext": X86_LINK_STEXT, "pcpu_hot": 0x100},
            "base_frame": "link",
            "base_strategy": "forward_inferred_kimage_vaddr",
        }
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )

        assert scanned.report is not None
        assert scanned.report.base_frame == "link"
        assert scanned.report.base_strategy == "forward_inferred_kimage_vaddr"
        assert any("not a measurement" in w for w in scanned.report.warnings)
        assert [a.symbol for a in scanned.report.anomalies] == ["pcpu_hot"]

    def test_a_scan_without_anomalies_still_carries_its_report(self) -> None:
        """`report is None` means "no table", never "a table with nothing to say"."""
        dump = MagicMock()
        arch = X86_64Arch()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": {"_stext": X86_LINK_STEXT}}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                arch,
                config,
                banner_hints=[0x1000],
            )
        assert scanned.symbols == {"_stext": X86_LINK_STEXT}
        assert scanned.kaslr_shift == 0
        assert scanned.report is not None

    def test_no_arch_skips_kaslr(self) -> None:
        """When arch is None, no de-shifting occurs."""
        dump = MagicMock()
        config = PakunodaConfig()
        fake_result = MagicMock()
        fake_result.metadata = {"symbols": {"foo": 42}}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [fake_result]
            scanned = extract_and_deshift_kallsyms(
                dump,
                None,
                config,
                banner_hints=[],
            )
        assert scanned.symbols == {"foo": 42}
        assert scanned.kaslr_shift == 0
        assert scanned.report is None


# ------------------------------------------------------------------
# _inject_live_kallsyms timing (R57 residual)
# ------------------------------------------------------------------


class TestInjectLiveKallsymsTiming:
    """The no-BTF kallsyms scan used to burn 256s on failure with zero trace
    in the timing report, because nothing wrapped the call in a timer."""

    def test_records_timing_on_success(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        isf_dict: dict[str, Any] = {"symbols": {}}
        live_syms = {"_stext": 0xFFFF_1000}

        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            return_value=KallsymsExtraction(live_syms, 0x1000),
        ):
            syms, shift = _ps._inject_live_kallsyms(
                dump,
                arch,
                config,
                result,
                isf_dict,
            )

        assert syms == live_syms
        assert shift == 0x1000
        assert "no_btf_live_kallsyms" in result.timings
        assert result.timings["no_btf_live_kallsyms"] >= 0.0

    def test_records_timing_even_when_extraction_raises(self) -> None:
        """Pins the exception path specifically: the timer lives in ``finally``.

        Fails if the timer is ever moved into the happy path only -- which is
        precisely what made the incident in the class docstring invisible.
        """
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        isf_dict: dict[str, Any] = {"symbols": {}}

        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            side_effect=RuntimeError("scan failed"),
        ):
            syms, shift = _ps._inject_live_kallsyms(
                dump,
                arch,
                config,
                result,
                isf_dict,
            )

        assert syms == {}
        assert shift == 0
        assert "no_btf_live_kallsyms" in result.timings
        assert result.timings["no_btf_live_kallsyms"] >= 0.0

    def test_tail_errors_propagate_and_are_still_timed(self) -> None:
        """The inner except stays narrow: it must not swallow an error raised by
        the symbol-replacement tail, only by the kallsyms scan itself."""
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        isf_dict: dict[str, Any] = {"symbols": {}}
        live_syms = {"_stext": 0xFFFF_1000}

        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0x1000),
            ),
            patch(
                "pakunoda.profile_selector.applicable_forms",
                side_effect=RuntimeError("tail failure"),
            ),
            pytest.raises(RuntimeError, match="tail failure"),
        ):
            _ps._inject_live_kallsyms(dump, arch, config, result, isf_dict)

        assert "no_btf_live_kallsyms" in result.timings
        assert result.timings["no_btf_live_kallsyms"] >= 0.0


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
        manifest_path.write_text(
            json.dumps(
                {
                    "profiles": [
                        _profile("4.18.0-200-generic"),
                        _profile("5.10.0-100-generic"),
                        _profile("6.1.0-10-generic"),
                    ],
                }
            )
        )
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            # 5.15 is closest to 5.10 (distance = 500) vs 4.18 (9200) vs 6.1 (8900)
            result = select_closest_profile("5.15.0-42-generic")
        assert result is not None
        assert result["kernel_version"] == "5.10.0-100-generic"

    def test_exact_version_is_zero_distance(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "profiles": [
                        _profile("5.4.0-42-generic"),
                        _profile("5.10.0-100-generic"),
                    ],
                }
            )
        )
        with patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path):
            result = select_closest_profile("5.4.0-42-generic")
        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-generic"

    def test_ignores_profiles_with_unparseable_versions(self, tmp_path: Path) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "profiles": [
                        {"kernel_version": "garbage", "filename": "g.json.xz"},
                        _profile("5.4.0-42-generic"),
                    ],
                }
            )
        )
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
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult()

        with patch("pakunoda.profile_selector.find_init_task_blind", return_value=None):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is None
        assert any("init_task not found" in w for w in result.warnings)

    def test_returns_none_when_no_kernel_version(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(kernel_version=None)

        with patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is None
        assert any("no kernel version" in w for w in result.warnings)

    def test_delegates_to_best_effort_when_no_manifest_match(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(kernel_version="5.4.0-42-generic")

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=None),
            patch(
                "pakunoda.profile_selector.no_btf_best_effort_fallback",
                return_value={"symbols": {}},
            ) as mock_best,
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is not None
        mock_best.assert_called_once()

    def test_loads_profile_and_returns_isf(self, tmp_path: Path) -> None:
        dump = _probeable_dump()
        arch = _probeable_arch()
        config = PakunodaConfig()
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")
        fake_isf = {
            "symbols": {"linux_banner": {"address": 1}},
            "user_types": _donor_types(),
        }

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            isf = no_btf_fallback(dump, arch, config, result)

        assert isf is not None
        assert result.metadata["profile_selected"] == profile["filename"]
        # Banner should be stamped
        assert "constant_data" in isf["symbols"]["linux_banner"]

    def test_records_isf_path_and_arch_for_a_harvest_donor(self) -> None:
        """N6: a harvest entry's location and architecture reach provenance.

        Without ``profile_isf_path`` in the metadata, provenance stamping
        falls back to a cache lookup that misses and stamps ``sha256: null``
        for a donor that was loaded; ``profile_arch`` is the donor's own
        declared architecture, canonically spelled.
        """
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")
        profile["isf_path"] = "/harvest/arm64/donor.json.xz"
        profile["arch"] = "arm64"
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            isf = no_btf_fallback(
                _probeable_dump(),
                _probeable_arch(),
                PakunodaConfig(),
                result,
            )

        assert isf is not None
        assert result.metadata["profile_isf_path"] == "/harvest/arm64/donor.json.xz"
        assert result.metadata["profile_arch"] == "aarch64"

    def test_a_cache_only_donor_records_no_isf_path_and_a_null_arch(self) -> None:
        """The 8,588 pre-harvest x86 entries have neither field to record."""
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")  # no isf_path, arch-less path
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            isf = no_btf_fallback(
                _probeable_dump(),
                _probeable_arch(),
                PakunodaConfig(),
                result,
            )

        assert isf is not None
        assert "profile_isf_path" not in result.metadata
        assert result.metadata["profile_arch"] is None

    def test_the_kallsyms_sink_leaves_the_donor_leg_alone(self) -> None:
        """Adding the sink must not change what the donor leg returns.

        The sink exists so WS8 can have the table this scan recovers even when
        this function returns None. That is an addition; the donor leg works
        (measured: 90/90 processes on the Debian dump, 101 on CentOS 7) and
        must keep behaving identically with the sink attached.
        """
        profile = _profile("5.4.0-42-generic")
        fake_isf: dict[str, Any] = {
            "symbols": {"linux_banner": {"address": 1}},
            "user_types": _donor_types(),
        }
        report = DeshiftReport(
            symbols={"init_task": 0xFFFF_FFFF_8200_0000},
            kaslr_shift=0,
            kimage_vaddr=None,
            base_frame="link",
            base_strategy="link_base",
            warnings=(),
            anomalies=(),
        )

        def _run(sink: list[DeshiftReport] | None) -> dict[str, Any] | None:
            result = _StubResult(
                kernel_version="5.4.0-42-generic",
                banner_bytes=b"Linux version 5.4.0\n\x00",
                scan_results=[],
            )
            with (
                patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
                patch(
                    "pakunoda.profile_selector.select_profile_from_manifest", return_value=profile
                ),
                patch("pakunoda.profile_selector.load_profile_isf", return_value=dict(fake_isf)),
                patch("pakunoda.profile_selector.extract_and_deshift_kallsyms") as scan,
            ):

                def _scan(*_a: Any, **_kw: Any) -> KallsymsExtraction:
                    return KallsymsExtraction(dict(report.symbols), 0, report)

                scan.side_effect = _scan
                return no_btf_fallback(
                    _probeable_dump(),
                    _probeable_arch(),
                    PakunodaConfig(),
                    result,
                    kallsyms_sink=sink,
                )

        sink: list[DeshiftReport] = []
        with_sink = _run(sink)
        without_sink = _run(None)

        assert with_sink == without_sink
        assert with_sink is not None
        assert sink == [report]

    def test_returns_none_when_profile_isf_load_fails(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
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
        dump = _probeable_dump()
        arch = _probeable_arch()
        config = PakunodaConfig()
        result = _StubResult(
            kernel_version="5.4.0-42-generic",
            scan_results=[],
        )
        profile = _profile("5.4.0-42-generic")
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}
        live_syms = {"_stext": 0xFFFF_1000, "init_task": 0xFFFF_2000}

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0x1000),
            ),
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
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult()

        with patch("pakunoda.profile_selector.select_closest_profile", return_value=None):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
            )

        assert isf is None
        assert any("no profile found" in w for w in result.warnings)

    def test_returns_none_when_isf_load_fails(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult()
        closest = _profile("5.4.0-40-generic")

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=None),
        ):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
            )

        assert isf is None
        # Same warning the primary leg raises: a silent None here reported
        # "no profile found" for a profile that was found but unreadable.
        assert any("failed to load ISF" in w for w in result.warnings)

    def test_records_isf_path_and_arch_for_a_harvest_donor(self) -> None:
        """N6: the best-effort leg threads the same provenance metadata.

        The first ARM64 transplant landed on this leg, and without
        ``profile_isf_path`` its donor -- whose ISF lives outside the cache --
        was stamped ``sha256: null`` despite having been loaded.
        """
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")
        closest["isf_path"] = "/harvest/arm64/donor.json.xz"
        closest["arch"] = "arm64"
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}
        live_syms = {"_stext": 0xFFFF_1000}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0),
            ),
        ):
            isf = no_btf_best_effort_fallback(
                MagicMock(),
                _stub_arch(),
                PakunodaConfig(),
                result,
                "5.4.0-42-generic",
            )

        assert isf is not None
        assert result.metadata["profile_isf_path"] == "/harvest/arm64/donor.json.xz"
        assert result.metadata["profile_arch"] == "aarch64"

    def test_a_cache_only_donor_records_no_isf_path_and_a_null_arch(self) -> None:
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")  # no isf_path, arch-less path
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction({}, 0),
            ),
        ):
            isf = no_btf_best_effort_fallback(
                MagicMock(),
                _stub_arch(),
                PakunodaConfig(),
                result,
                "5.4.0-42-generic",
            )

        assert isf is not None
        assert "profile_isf_path" not in result.metadata
        assert result.metadata["profile_arch"] is None

    def test_returns_isf_with_live_kallsyms(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
        )
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {
            "symbols": {"linux_banner": {"address": 1}},
            "user_types": _donor_types(),
        }
        # Include linux_banner in live_syms so stamp_banner can find it
        live_syms = {"_stext": 0xFFFF_1000, "linux_banner": 0xFFFF_2000}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0),
            ),
        ):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
            )

        assert isf is not None
        assert "_stext" in isf["symbols"]
        assert result.metadata["best_effort"] is True
        assert result.metadata["profile_selected"] == closest["filename"]
        # Banner should be stamped on the linux_banner symbol
        assert "constant_data" in isf["symbols"]["linux_banner"]

    def test_handles_kallsyms_extraction_failure(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {
            "symbols": {"init_task": {"address": 1}},
            "user_types": _donor_types(),
        }

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                side_effect=RuntimeError("scan failed"),
            ),
        ):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
            )

        # Should still succeed — kallsyms failure is non-fatal
        assert isf is not None
        assert result.metadata["best_effort"] is True


# ------------------------------------------------------------------
# Tiered selection (A2)
# ------------------------------------------------------------------


def _banner(release: str, extra: str = "") -> str:
    return f"Linux version {release} (buildd@host){extra}"


def _rich_profile(kv: str, distro: str, banner: str, arch: str = "amd64") -> dict:
    """Manifest entry with the fields the tiered selector consults."""
    return {
        "kernel_version": kv,
        "distro": distro,
        "filename": f"{distro}_{kv}_{arch}.json.xz",
        "path": f"{distro}/{arch}/{kv}",
        "banner": banner,
    }


def _with_manifest(tmp_path: Path, profiles: list[dict]) -> Any:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(_mock_manifest(profiles)))
    return patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path)


class TestTieredSelection:
    """The two shipped failures both selected build -1 of the right line."""

    def test_abi_distance_beats_manifest_order(self, tmp_path: Path) -> None:
        """The regression itself: -1 must not win over -212 for a -213 dump."""
        profiles = [
            _rich_profile("4.15.0-1-amd64", "Debian", _banner("4.15.0-1-amd64")),
            _rich_profile("4.15.0-212-generic", "Ubuntu", _banner("4.15.0-212-generic")),
        ]
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest("4.15.0-213-generic")

        assert result is not None
        assert result["kernel_version"] == "4.15.0-212-generic"

    def test_exact_banner_match_wins(self, tmp_path: Path) -> None:
        """Release tokens can name many builds; the banner names exactly one."""
        wanted = _banner("4.19.0-27-cloud-amd64", " #1 SMP Debian 4.19.316-1")
        profiles = [
            _rich_profile(
                "4.19.0-27-cloud-amd64",
                "Debian",
                _banner("4.19.0-27-cloud-amd64", " #1 SMP Debian 4.19.304-1"),
            ),
            _rich_profile("4.19.0-27-cloud-amd64", "Debian", wanted),
        ]
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest(
                "4.19.0-27-cloud-amd64",
                dump_banner=wanted,
            )

        assert result is not None
        assert result["banner"] == wanted

    def test_exact_banner_match_accepts_bytes(self, tmp_path: Path) -> None:
        """The pipeline holds the banner as NUL-terminated bytes."""
        wanted = _banner("5.4.0-42-generic")
        profiles = [_rich_profile("5.4.0-42-generic", "Ubuntu", wanted)]
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest(
                "5.4.0-42-generic",
                dump_banner=wanted.encode() + b"\n\x00",
            )
        assert result is not None

    def test_arch_suffix_conventions_still_match(self, tmp_path: Path) -> None:
        """CentOS banners carry .x86_64; the corpus keys omit it."""
        profiles = [
            _rich_profile("3.10.0-1160.el7", "CentOS", _banner("3.10.0-1160.el7"), arch="x86_64")
        ]
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest("3.10.0-1160.el7.x86_64")

        assert result is not None
        assert result["kernel_version"] == "3.10.0-1160.el7"

    def test_distro_breaks_ties_between_identical_releases(self, tmp_path: Path) -> None:
        profiles = [
            _rich_profile("5.4.0-42-generic", "Debian", _banner("5.4.0-42-generic")),
            _rich_profile("5.4.0-42-generic", "Ubuntu", _banner("5.4.0-42-generic")),
        ]
        banner = _banner("5.4.0-42-generic", " #47-Ubuntu SMP")
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest("5.4.0-42-generic", dump_banner=banner)

        assert result is not None
        assert result["distro"] == "Ubuntu"

    def test_selection_is_independent_of_manifest_order(self, tmp_path: Path) -> None:
        profiles = [
            _rich_profile("4.15.0-1-amd64", "Debian", _banner("4.15.0-1-amd64")),
            _rich_profile("4.15.0-211-generic", "Ubuntu", _banner("4.15.0-211-generic")),
            _rich_profile("4.15.0-212-generic", "Ubuntu", _banner("4.15.0-212-generic")),
        ]
        with _with_manifest(tmp_path, profiles):
            forward = select_profile_from_manifest("4.15.0-213-generic")
        with _with_manifest(tmp_path, list(reversed(profiles))):
            backward = select_profile_from_manifest("4.15.0-213-generic")

        assert forward is not None and backward is not None
        assert forward["kernel_version"] == backward["kernel_version"] == "4.15.0-212-generic"

    def test_variant_is_preferred_but_not_required(self, tmp_path: Path) -> None:
        """No generic build available: still offer the nearest, for A3 to judge."""
        profiles = [_rich_profile("5.4.0-42-lowlatency", "Ubuntu", _banner("5.4.0-42-lowlatency"))]
        with _with_manifest(tmp_path, profiles):
            result = select_profile_from_manifest("5.4.0-42-generic")

        assert result is not None
        assert result["kernel_version"] == "5.4.0-42-lowlatency"

    def test_refuses_a_foreign_architecture(self, tmp_path: Path) -> None:
        """An x86_64-only corpus must not answer an ARM64 dump."""
        profiles = [_rich_profile("6.8.0-31-generic", "Ubuntu", _banner("6.8.0-31-generic"))]
        with _with_manifest(tmp_path, profiles):
            assert (
                select_profile_from_manifest(
                    "6.8.0-106-generic",
                    dump_arch="aarch64",
                )
                is None
            )

    def test_matching_architecture_is_accepted(self, tmp_path: Path) -> None:
        profiles = [_rich_profile("6.8.0-31-generic", "Ubuntu", _banner("6.8.0-31-generic"))]
        with _with_manifest(tmp_path, profiles):
            assert (
                select_profile_from_manifest(
                    "6.8.0-31-generic",
                    dump_arch="x86_64",
                )
                is not None
            )


class TestBannerArchInference:
    """DOC-F2 at the selector: a missing ``dump_arch`` is read from the banner.

    Without it the selector ranked donors of every architecture on version
    alone and handed an i386 image an amd64 donor. Inferring here, not in the
    CLI, gives library callers the same answer.
    """

    I386_BANNER = (
        "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
        "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)"
    )

    @staticmethod
    def _amd64_only() -> list[dict]:
        kv = "4.19.0-12-amd64"
        row = _rich_profile(kv, "Debian", _banner(kv), arch="amd64")
        row["arch"] = "amd64"
        return [row]

    def test_an_i386_banner_is_not_handed_an_amd64_donor(self, tmp_path: Path) -> None:
        """The control, with no banner, shows the amd64 row is otherwise selectable."""
        with _with_manifest(tmp_path, self._amd64_only()):
            assert select_profile_from_manifest("4.19.0-12-686") is not None
            assert (
                select_profile_from_manifest("4.19.0-12-686", dump_banner=self.I386_BANNER) is None
            )

    def test_an_explicit_arch_wins_over_the_banner(self, tmp_path: Path) -> None:
        with _with_manifest(tmp_path, self._amd64_only()):
            result = select_profile_from_manifest(
                "4.19.0-12-686", dump_banner=self.I386_BANNER, dump_arch="x86_64"
            )
        assert result is not None
        assert result["arch"] == "amd64"

    def test_arch_named_by_banner_is_the_reading_the_selector_filters_on(self) -> None:
        """The public helper ``donor fetch`` reports from: bytes, NULs and all."""
        from pakunoda.profile_selector import arch_named_by_banner

        padded = self.I386_BANNER.encode() + b"\n\x00\x00"
        assert arch_named_by_banner(self.I386_BANNER) == "x86_32"
        assert arch_named_by_banner(padded) == "x86_32"
        assert arch_named_by_banner("not a kernel banner") is None
        assert arch_named_by_banner(None) is None
        assert arch_named_by_banner(b"") is None


class TestMixedArchManifestSelection:
    """N6: one manifest now carries x86 and ARM64 entries side by side.

    Ubuntu names its ARM64 and x86 kernels identically (both ``-generic``), so
    the ``arch`` field is the only thing separating two entries for the same
    release token -- the version tiers alone would score them as twins.
    """

    @staticmethod
    def _mixed_profiles() -> list[dict]:
        kv = "6.8.0-31-generic"
        x86 = _rich_profile(kv, "Ubuntu", _banner(kv), arch="amd64")
        x86["arch"] = "amd64"
        arm = _rich_profile(kv, "Ubuntu", _banner(kv), arch="arm64")
        arm["arch"] = "arm64"
        return [x86, arm]

    def test_aarch64_dump_selects_the_arm64_twin(self, tmp_path: Path) -> None:
        with _with_manifest(tmp_path, self._mixed_profiles()):
            result = select_profile_from_manifest(
                "6.8.0-31-generic",
                dump_arch="aarch64",
            )
        assert result is not None
        assert result["arch"] == "arm64"

    def test_x86_dump_selects_the_x86_twin(self, tmp_path: Path) -> None:
        with _with_manifest(tmp_path, self._mixed_profiles()):
            result = select_profile_from_manifest(
                "6.8.0-31-generic",
                dump_arch="x86_64",
            )
        assert result is not None
        assert result["arch"] == "amd64"

    def test_x86_dump_refuses_an_arm64_only_corpus(self, tmp_path: Path) -> None:
        """The mirror of test_refuses_a_foreign_architecture: refusal must be
        symmetric, not a property of which corpus shipped first."""
        arm = _rich_profile(
            "6.8.0-31-generic",
            "Ubuntu",
            _banner("6.8.0-31-generic"),
            arch="arm64",
        )
        arm["arch"] = "arm64"
        with _with_manifest(tmp_path, [arm]):
            assert (
                select_profile_from_manifest(
                    "6.8.0-31-generic",
                    dump_arch="x86_64",
                )
                is None
            )


class TestMixedSchemaManifestLoads:
    """Selection *and* loading, on a manifest holding both real schemas.

    `TestMixedArchManifestSelection` above stops at selection, and its entries
    are x86-schema rows with an ``arch`` field bolted on -- no ``isf_path``, so
    the ARM64 schema the harvest actually writes has never been driven end to
    end. It differs where it matters: the ARM64 rows carry ``isf_path`` *and* a
    ``filename``, and the ``filename`` names a file that is not in the cache,
    so a resolver that preferred it would find nothing. These tests therefore
    run `select_profile_from_manifest` into `load_profile_isf` and assert the
    bytes come back, once per spelling of ``isf_path``.
    """

    KV = "6.8.0-31-generic"

    @staticmethod
    def _donor(directory: Path, name: str, marker: str) -> Path:
        """Write a schema-shaped donor whose one symbol names the file.

        The marker is a *symbol*, not a bare key, so `load_profile_isf` is
        handed a document of the shape it meets on disk; asserting on it
        answers "which file was opened", which is the only question here.
        """
        directory.mkdir(parents=True, exist_ok=True)
        return isf_file(directory, name, symbols={marker: {}})

    @staticmethod
    def _marker_of(loaded: dict[str, Any] | None) -> set[str]:
        assert loaded is not None
        return set(loaded["symbols"])

    def _x86_entry(self) -> dict:
        """The 8,588-entry schema: no ``isf_path``, so cache-relative ``filename``.

        ``arch`` is bolted on, which those rows do not carry, because
        `_arch_compatible` admits a profile that states no architecture -- an
        arch-less x86 row would stay selectable for an aarch64 dump and make
        every ARM64 assertion below ambiguous about which row it selected.
        """
        entry = _rich_profile(self.KV, "Ubuntu", _banner(self.KV), arch="amd64")
        entry["arch"] = "amd64"
        # Plain .json: compression is `TestLoadProfileIsf`'s subject, and these
        # tests are about which *name* gets resolved.
        entry["filename"] = f"Ubuntu_{self.KV}_amd64.json"
        return entry

    def _arm64_entry(self, isf_path: str) -> dict:
        """The 168-entry schema: ``arch``, ``isf_path``, and a decoy filename.

        Built by hand rather than from `_rich_profile` on purpose -- the real
        harvest rows carry no ``path`` key, and borrowing one would test a row
        shape the harvest never writes.
        """
        return {
            "kernel_version": self.KV,
            "distro": "Ubuntu",
            "arch": "arm64",
            "isf_path": isf_path,
            # Present in the real harvest rows and deliberately unresolvable:
            # nothing writes this name into the cache, so preferring it loses.
            "filename": f"Ubuntu_{self.KV}_arm64.json",
            "banner": _banner(self.KV),
        }

    def _select_and_load(
        self, tmp_path: Path, arm64_isf_path: str, dump_arch: str = "aarch64"
    ) -> tuple[dict | None, dict[str, Any] | None]:
        """Put both schemas in one manifest, then select and load from it.

        Returns both halves rather than asserting, so a failure reports at the
        test that cares. Writes no donor files: each test writes only the one
        it expects to be opened, which is what makes the assertion meaningful.
        """
        cache = tmp_path / "cache" / "isf_profiles"
        cache.mkdir(parents=True, exist_ok=True)
        profiles = [self._x86_entry(), self._arm64_entry(arm64_isf_path)]
        with _with_manifest(tmp_path, profiles), patch.object(_ps, "ISF_CACHE_DIR", cache):
            selected = select_profile_from_manifest(self.KV, dump_arch=dump_arch)
            loaded = load_profile_isf(selected) if selected is not None else None
        return selected, loaded

    def test_absolute_isf_path_loads(self, tmp_path: Path) -> None:
        """The legacy spelling the author's live 4.4 MB manifest records."""
        self._donor(tmp_path / "harvest", "arm64.json", "arm64_absolute")

        selected, loaded = self._select_and_load(
            tmp_path,
            str(tmp_path / "harvest" / "arm64.json"),
        )
        assert selected is not None and selected["arch"] == "arm64"
        assert "arm64_absolute" in self._marker_of(loaded)

    def test_relative_isf_path_loads_from_the_cache(self, tmp_path: Path) -> None:
        """The portable spelling: resolved under whatever cache root is live."""
        cache = tmp_path / "cache" / "isf_profiles"
        self._donor(cache / "arm64", "donor.json", "arm64_relative")

        selected, loaded = self._select_and_load(tmp_path, "arm64/donor.json")
        assert selected is not None and selected["arch"] == "arm64"
        assert "arm64_relative" in self._marker_of(loaded)

    def test_tilde_isf_path_loads(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """``~`` is expanded before the absolute test, so it stays absolute."""
        home = tmp_path / "home"
        self._donor(home / "donors", "arm64.json", "arm64_tilde")
        monkeypatch.setenv("HOME", str(home))

        selected, loaded = self._select_and_load(tmp_path, "~/donors/arm64.json")
        assert selected is not None and selected["arch"] == "arm64"
        assert "arm64_tilde" in self._marker_of(loaded)

    def test_the_x86_twin_in_the_same_manifest_still_loads(self, tmp_path: Path) -> None:
        """The other schema must keep resolving through ``filename``."""
        cache = tmp_path / "cache" / "isf_profiles"
        self._donor(cache, str(self._x86_entry()["filename"]), "x86_donor")

        selected, loaded = self._select_and_load(
            tmp_path,
            "arm64/donor.json",
            dump_arch="x86_64",
        )
        assert selected is not None and selected["arch"] == "amd64"
        assert "x86_donor" in self._marker_of(loaded)

    def test_relative_isf_path_beats_the_decoy_filename(self, tmp_path: Path) -> None:
        """Both names resolve into the cache now, so prove which one is read.

        The failure mode the relative spelling newly created, and the one thing
        here the resolver unit tests cannot reach: before it, an ARM64 row's
        ``filename`` never named a real file, so preferring it merely failed.
        """
        cache = tmp_path / "cache" / "isf_profiles"
        entry = self._arm64_entry("arm64/donor.json")
        self._donor(cache, str(entry["filename"]), "wrong_decoy")
        self._donor(cache / "arm64", "donor.json", "arm64_relative")

        with patch.object(_ps, "ISF_CACHE_DIR", cache):
            loaded = load_profile_isf(entry)
        assert "arm64_relative" in self._marker_of(loaded)


class TestDistroFromBanner:
    @pytest.mark.parametrize(
        "banner, expected",
        [
            ("Linux version 5.4.0-42-generic (b@h) #47-Ubuntu SMP", "Ubuntu"),
            ("Linux version 4.19.0-27-amd64 (d@l) #1 SMP Debian 4.19.316-1", "Debian"),
            # Kali is Debian-derived and its banner says so, so the more
            # specific needle has to win.
            (
                "Linux version 4.15.0-kali2-amd64 (devel@kali.org) #1 SMP Debian 4.15.11-1kali1",
                "KaliLinux",
            ),
            ("Linux version 3.10.0-1160.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org)", "CentOS"),
            (
                "Linux version 4.18.0-513.el8.x86_64 (mockbuild@koji.corp.cloudlinux.com)",
                "AlmaLinux",
            ),
            ("Linux version 5.14.0-362.el9.x86_64 (mockbuild@rocky-build)", "RockyLinux"),
        ],
    )
    def test_recognises_corpus_distros(self, banner: str, expected: str) -> None:
        assert _ps.distro_from_banner(banner) == expected

    @pytest.mark.parametrize("banner", [None, "", "Linux version 6.1.0 (nobody@nowhere)"])
    def test_unattributable_banners_yield_none(self, banner: str | None) -> None:
        """None forgoes a scoring bonus; guessing would actively mis-rank."""
        assert _ps.distro_from_banner(banner) is None


# ------------------------------------------------------------------
# Structural gate on fallback profiles (A3)
# ------------------------------------------------------------------


class TestProfileGate:
    """A near-miss profile must be refused, not silently returned."""

    @staticmethod
    def _run(config: PakunodaConfig, verdict: Any) -> tuple[Any, _StubResult]:
        result = _StubResult(
            kernel_version="4.19.0-27-cloud-amd64",
            banner_bytes=b"Linux version 4.19.0-27-cloud-amd64\n\x00",
            scan_results=[],
        )
        profile = _profile("4.19.0-27-cloud-amd64")
        fake_isf = {
            "symbols": {"linux_banner": {"address": 1}},
            "user_types": _donor_types(),
        }

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch("pakunoda.profile_selector.select_profile_from_manifest", return_value=profile),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
            patch("pakunoda.profile_selector.probe_profile", return_value=verdict),
        ):
            isf = no_btf_fallback(MagicMock(), _stub_arch(), config, result)
        return isf, result

    def test_rejected_profile_is_not_returned(self) -> None:
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "reads b'r/0\\x00\\x00'"),),
            init_task_phys=0x201000,
        )
        isf, result = self._run(PakunodaConfig(), verdict)

        assert isf is None
        assert any("refused" in w for w in result.warnings)
        assert result.metadata["profile_probe"]["accepted"] is False

    def test_override_keeps_a_rejected_profile(self) -> None:
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
        )
        isf, result = self._run(
            PakunodaConfig(allow_unvalidated_profile=True),
            verdict,
        )

        assert isf is not None
        assert any("allow-unvalidated-profile" in w for w in result.warnings)

    def test_accepted_profile_records_the_verdict(self) -> None:
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=True,
            checks=(ProbeCheck("comm", CheckOutcome.PASSED, "swapper/0"),),
            init_task_phys=0x201000,
        )
        isf, result = self._run(PakunodaConfig(), verdict)

        assert isf is not None
        assert result.metadata["profile_probe"]["accepted"] is True
        assert result.metadata["profile_probe"]["init_task_phys"] == 0x201000

    def test_a_refused_donor_is_not_recorded_as_the_selected_profile(self) -> None:
        """The metadata naming a donor is the run's claim that it fits.

        These keys used to be stamped *before* the gate and left behind on the
        refusal path, so a run that correctly declined still named the profile
        it had rejected -- and the corpus harness reads `profile_selected`'s
        mere presence as "the donor rung fired", so a refusal was reported as a
        successful selection.
        """
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
        )
        isf, result = self._run(PakunodaConfig(), verdict)

        assert isf is None
        assert "profile_selected" not in result.metadata
        assert "profile_arch" not in result.metadata
        assert "profile_version" not in result.metadata
        assert PROFILE_SELECTION_TIER_KEY not in result.metadata

    def test_an_evidence_free_accept_is_logged_where_an_operator_sees_it(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The operator-visible half of the change, and the easiest to lose.

        An accept backed by no check that read the dump is not a validation.
        The default log level is WARNING (`cli.py`), so recording it at INFO --
        as every accept used to be -- makes it invisible on exactly the runs
        where it matters most.
        """
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=True,
            checks=(ProbeCheck("anchor", CheckOutcome.INCONCLUSIVE, "no anchor available"),),
        )
        with caplog.at_level(logging.WARNING, logger="pakunoda.profile_selector"):
            isf, _result = self._run(PakunodaConfig(), verdict)

        assert isf is not None
        assert any(
            record.levelno == logging.WARNING
            and "accepted WITHOUT structural validation" in record.getMessage()
            for record in caplog.records
        )

    def test_an_accept_on_real_evidence_stays_quiet(self, caplog: pytest.LogCaptureFixture) -> None:
        """The other arm: a validated donor must not cry wolf at WARNING."""
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=True,
            checks=(ProbeCheck("comm", CheckOutcome.PASSED, "swapper/0"),),
        )
        with caplog.at_level(logging.WARNING, logger="pakunoda.profile_selector"):
            isf, _result = self._run(PakunodaConfig(), verdict)

        assert isf is not None
        assert not [
            record
            for record in caplog.records
            if record.levelno >= logging.WARNING and "structural validation" in record.getMessage()
        ]

    def test_a_refused_donor_is_still_recorded_under_its_own_key(self) -> None:
        """Refusing must not cost the audit trail, only the selection claim."""
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
        )
        _isf, result = self._run(PakunodaConfig(), verdict)

        refused = result.metadata["profile_refused"]
        assert refused["filename"] == "Test_4.19.0-27-cloud-amd64.json.xz"
        assert refused["kernel_version"] == "4.19.0-27-cloud-amd64"
        # The whole fact set, under `pipeline._donor_provenance`'s key names so
        # a refused record reads against a selected one without translation.
        # The stub selector reports no tier, so this is the unknown fallback --
        # which is itself worth pinning: a refusal must not invent a tier.
        assert refused["selection_tier"] == SELECTION_TIER_UNKNOWN
        # None-preserving: a donor that declared no architecture reports null
        # rather than borrowing the dump's.
        assert refused["arch"] is None

    def test_an_override_accept_still_records_the_selection(self) -> None:
        """Moving the stamp past the gate must not lose the override path."""
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
        )
        isf, result = self._run(
            PakunodaConfig(allow_unvalidated_profile=True),
            verdict,
        )

        assert isf is not None
        assert result.metadata["profile_selected"] == ("Test_4.19.0-27-cloud-amd64.json.xz")
        assert "profile_refused" not in result.metadata

    def test_best_effort_path_is_gated_too(self) -> None:
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
        )
        result = _StubResult(kernel_version="5.4.0-42-generic", scan_results=[])
        closest = _profile("5.4.0-99-generic")

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value={"symbols": {}, "user_types": {}},
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
            patch("pakunoda.profile_selector.probe_profile", return_value=verdict),
        ):
            isf = no_btf_best_effort_fallback(
                MagicMock(),
                MagicMock(),
                PakunodaConfig(),
                result,
                "5.4.0-42-generic",
            )

        assert isf is None
        assert any("refused" in w for w in result.warnings)
        # `best_effort` moved past the gate with the rest of the stamp: a
        # refused donor claims nothing, not even that a best-effort ISF exists.
        assert "best_effort" not in result.metadata
        assert "profile_selected" not in result.metadata


class TestTheGateGetsTheScanAnchor:
    """Both donor legs already know where init_task is; the gate must be told.

    `no_btf_fallback` returns None outright when `find_init_task_blind` fails,
    so reaching either gate guarantees a non-None anchor -- and the best-effort
    leg is only ever called from inside the primary one, so it inherits the
    same address at no extra cost.
    """

    @staticmethod
    def _captured_anchor(*, best_effort: bool) -> Any:
        seen: dict[str, Any] = {}

        def _probe(*args: Any, **kwargs: Any) -> Any:
            from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

            seen["init_task_phys"] = kwargs.get("init_task_phys")
            return ProbeVerdict(
                accepted=True,
                checks=(ProbeCheck("comm", CheckOutcome.PASSED, "swapper/0"),),
            )

        result = _StubResult(kernel_version="5.4.0-42-generic", scan_results=[])
        profile = _profile("5.4.0-42-generic")
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}

        with (
            patch(
                "pakunoda.profile_selector.find_init_task_blind",
                return_value=0x100_0000,
            ),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest",
                return_value=None if best_effort else profile,
            ),
            patch(
                "pakunoda.profile_selector.select_closest_profile",
                return_value=profile,
            ),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value=fake_isf,
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
            patch("pakunoda.profile_selector.probe_profile", side_effect=_probe),
        ):
            no_btf_fallback(
                _probeable_dump(),
                _probeable_arch(),
                PakunodaConfig(),
                result,
            )
        return seen["init_task_phys"]

    def test_the_primary_leg_hands_the_anchor_down(self) -> None:
        assert self._captured_anchor(best_effort=False) == 0x100_0000

    def test_the_best_effort_leg_hands_the_anchor_down(self) -> None:
        assert self._captured_anchor(best_effort=True) == 0x100_0000


class TestBannerPhys:
    """The probe must anchor on the .rodata banner, not linux_proc_banner."""

    @staticmethod
    def _banner_result(offset: int, data: bytes) -> ScanResult:
        return ScanResult(
            offset=offset,
            scanner_name="linux_banner",
            confidence=0.9,
            evidence=("pattern_match",),
            artifact_type="banner",
            data=data,
        )

    def test_prefers_the_scan_result_matching_the_chosen_banner(self) -> None:
        chosen = b"Linux version 6.1.0-21-amd64\n\x00"
        result = _StubResult(
            banner_bytes=chosen,
            scan_results=[
                self._banner_result(0x1000, b"Linux version 6.1.0 other\n\x00"),
                self._banner_result(0x2000, chosen),
            ],
        )
        assert _ps.settled_banner_phys(result) == 0x2000

    def test_prefers_the_recorded_offset_over_a_byte_identical_copy(self) -> None:
        chosen = b"Linux version 6.1.0-21-amd64\n\x00"
        result = _StubResult(
            banner_bytes=chosen,
            scan_results=[
                self._banner_result(0x1000, chosen),  # stale, earlier, same bytes
                self._banner_result(0x2000, chosen),
            ],
        )
        result.banner_phys = 0x2000  # type: ignore[attr-defined]
        assert _ps.settled_banner_phys(result) == 0x2000

    def test_falls_back_to_the_first_banner_result(self) -> None:
        result = _StubResult(
            banner_bytes=None,
            scan_results=[self._banner_result(0x3000, b"x")],
        )
        assert _ps.settled_banner_phys(result) == 0x3000

    def test_returns_none_without_any_banner(self) -> None:
        assert _ps.settled_banner_phys(_StubResult(scan_results=[])) is None

    def test_the_private_name_is_the_public_one(self) -> None:
        assert _ps.settled_banner_phys is _ps.settled_banner_phys


class TestMatchingBannerScans:
    """Every scan hit whose bytes are the settled banner's, in scan order."""

    CHOSEN = b"Linux version 6.1.0-21-amd64\n\x00"

    def test_returns_every_byte_identical_hit_in_scan_order(self) -> None:
        hits = [
            TestBannerPhys._banner_result(0x2000, self.CHOSEN),
            TestBannerPhys._banner_result(0x1000, b"Linux version other\n\x00"),
            TestBannerPhys._banner_result(0x3000, self.CHOSEN),
        ]
        result = _StubResult(banner_bytes=self.CHOSEN, scan_results=hits)
        assert [sr.offset for sr in _ps.matching_banner_scans(result)] == [0x2000, 0x3000]

    def test_ignores_hits_from_other_scanners(self) -> None:
        other = ScanResult(
            offset=0x1000,
            scanner_name="kallsyms",
            confidence=0.9,
            evidence=(),
            artifact_type="kallsyms",
            data=self.CHOSEN,
        )
        result = _StubResult(banner_bytes=self.CHOSEN, scan_results=[other])
        assert _ps.matching_banner_scans(result) == []

    def test_is_empty_without_settled_banner_bytes(self) -> None:
        hit = TestBannerPhys._banner_result(0x1000, self.CHOSEN)
        assert _ps.matching_banner_scans(_StubResult(scan_results=[hit])) == []


# ------------------------------------------------------------------
# R60: kallsyms scan split from application, so init_task selection can use
# the scan's output as a disambiguation anchor before a donor profile exists.
# ------------------------------------------------------------------


class TestScanLiveKallsymsTiming:
    """``_scan_live_kallsyms`` is the half of the old ``_inject_live_kallsyms``
    that owns the timer -- it must record ``no_btf_live_kallsyms`` on both the
    success and the failure path, same as the pre-split function did."""

    def test_records_timing_on_success(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        live_syms = {"_stext": 0xFFFF_1000}

        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            return_value=KallsymsExtraction(live_syms, 0x1000),
        ):
            syms, shift = _ps._scan_live_kallsyms(dump, arch, config, result)

        assert syms == live_syms
        assert shift == 0x1000
        assert "no_btf_live_kallsyms" in result.timings
        assert result.timings["no_btf_live_kallsyms"] >= 0.0

    def test_records_timing_on_failure(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])

        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            side_effect=RuntimeError("scan failed"),
        ):
            syms, shift = _ps._scan_live_kallsyms(dump, arch, config, result)

        assert syms == {}
        assert shift == 0
        assert "no_btf_live_kallsyms" in result.timings
        assert result.timings["no_btf_live_kallsyms"] >= 0.0


class TestScanLiveKallsymsCensus:
    """The live scan never publishes its `ScanResult`, so ``_scan_live_kallsyms``
    publishes the decoded table's census -- two counts, never the mapping --
    under ``KALLSYMS_TABLE_CENSUS_KEY``; nothing when the extraction has none."""

    def _scan(self, metadata: dict[str, Any]) -> _StubResult:
        result = _StubResult(scan_results=[])
        live_syms = {"_stext": 0xFFFF_1000}
        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            return_value=KallsymsExtraction(live_syms, 0x1000, metadata=metadata),
        ):
            _ps._scan_live_kallsyms(MagicMock(), _stub_arch(), PakunodaConfig(), result)
        return result

    def test_publishes_the_two_counts_of_the_decoded_table(self) -> None:
        types = {"_stext": "T", "schedule": "t", "init_mm": "D", "jiffies": "b"}
        result = self._scan({"symbol_types": types})
        assert result.metadata[KALLSYMS_TABLE_CENSUS_KEY] == {
            "num_symbols": 4,
            "data_type_letters": 2,
        }

    def test_publishes_nothing_without_a_census(self) -> None:
        result = self._scan({})
        assert KALLSYMS_TABLE_CENSUS_KEY not in result.metadata


class TestApplyLiveKallsyms:
    """``_apply_live_kallsyms`` merges a live kallsyms scan into a donor
    profile's symbol table: live addresses always win, but a donor's own
    dwarf2json type is kept when it beats the curated ``KNOWN_SYMBOL_TYPES``
    fallback (R68)."""

    def test_keeps_donor_non_void_type_with_live_address(self) -> None:
        """The donor's real dwarf2json type for a name outside the curated
        map must survive -- this is R68's actual regression."""
        isf_dict: dict[str, Any] = {
            "symbols": {
                "jiffies": {"type": {"kind": "base", "name": "long"}, "address": 1},
            },
        }
        syms = {"jiffies": 0xFFFF_9999}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["jiffies"] == {
            "address": 0xFFFF_9999,
            "type": {"kind": "base", "name": "long"},
        }

    def test_falls_back_to_curated_type_when_donor_lacks_name(self) -> None:
        isf_dict: dict[str, Any] = {
            "symbols": {},
            "user_types": {"task_struct": {"kind": "struct", "size": 8, "fields": {}}},
        }
        syms = {"init_task": 0xFFFF_1000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["init_task"]["type"] == {
            "kind": "struct",
            "name": "task_struct",
        }
        assert isf_dict["symbols"]["init_task"]["address"] == 0xFFFF_1000

    def test_falls_back_to_curated_type_when_donor_type_is_void(self) -> None:
        """dwarf2json types most function symbols as void; that is worse
        information than the curated map's real type for a known name."""
        isf_dict: dict[str, Any] = {
            "symbols": {
                "init_task": {
                    "type": {"kind": "base", "name": "void"},
                    "address": 1,
                },
            },
            "user_types": {"task_struct": {"kind": "struct", "size": 8, "fields": {}}},
        }
        syms = {"init_task": 0xFFFF_2000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["init_task"]["type"] == {
            "kind": "struct",
            "name": "task_struct",
        }
        assert isf_dict["symbols"]["init_task"]["type"] != {
            "kind": "base",
            "name": "void",
        }

    def test_copies_only_type_never_constant_data(self) -> None:
        """A donor entry may carry the donor kernel's own linux_banner bytes
        as constant_data -- shipping those alongside the dump's live address
        would silently claim the wrong kernel identity."""
        isf_dict: dict[str, Any] = {
            "symbols": {
                "linux_banner": {
                    "type": {
                        "kind": "array",
                        "subtype": {"kind": "base", "name": "char"},
                        "count": 0,
                    },
                    "address": 1,
                    "constant_data": "ZG9ub3Ita2VybmVsLWJhbm5lcg==",
                },
            },
        }
        syms = {"linux_banner": 0xFFFF_3000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert "constant_data" not in isf_dict["symbols"]["linux_banner"]
        assert isf_dict["symbols"]["linux_banner"]["address"] == 0xFFFF_3000

    def test_emitted_keys_equal_syms_keys_exactly(self) -> None:
        """A donor-only name must never reappear: re-adding it would carry
        the donor's stale address, which is the defect this replacement
        exists to fix in the first place.

        The claim is about *this function*, which knows neither the runtime
        displacement nor whether the donor is this build. A later step in
        ``_install_dump_symbols`` -- ``_carry_donor_symbols`` -- does widen
        the key set, on evidence this one does not have: a byte-identical
        banner and a measured slide. That is why the two live apart."""
        isf_dict: dict[str, Any] = {
            "symbols": {
                "donor_only": {"type": {"kind": "base", "name": "int"}, "address": 0xDEAD},
            },
        }
        syms = {"live_only": 0xFFFF_4000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert set(isf_dict["symbols"].keys()) == {"live_only"}

    def test_empty_syms_leaves_donor_symbols_untouched(self) -> None:
        donor_symbols = {
            "init_task": {"type": {"kind": "struct", "name": "task_struct"}, "address": 1},
        }
        isf_dict: dict[str, Any] = {"symbols": dict(donor_symbols)}

        _ps._apply_live_kallsyms(isf_dict, {}, _StubResult())

        assert isf_dict["symbols"] == donor_symbols


def _donor_isf(
    user_types: dict[str, Any] | None = None,
    symbols: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A donor profile shaped like the ones on disk, minus the 90k symbols.

    ``metadata.producer.name`` is Pakunoda's own because a selected donor is
    still stamped as a Pakunoda emission; the *mode* is what tells the
    validator this profile's types are dwarf2json's.
    """
    return {
        "metadata": {
            "format": "6.2.0",
            "producer": {"name": "pakunoda", "profile_mode": "donor"},
        },
        "base_types": {
            "void": {"size": 0, "signed": False, "kind": "void", "endian": "little"},
            "pointer": {"size": 8, "signed": False, "kind": "int", "endian": "little"},
        },
        "user_types": user_types if user_types is not None else {},
        "enums": {},
        "symbols": symbols if symbols is not None else {},
    }


def _empty_struct(size: int = 8) -> dict[str, Any]:
    return {"kind": "struct", "size": size, "fields": {}}


def _int_base(size: int) -> dict[str, Any]:
    """A `base_types` entry, so a contract answer naming it can resolve."""
    return {"size": size, "signed": False, "kind": "int", "endian": "little"}


class TestCuratedTypesMustResolveInTheDonor:
    """A curated type is never written into a donor namespace that cannot
    define it.

    ``KNOWN_SYMBOL_TYPES`` is derived from the ground-truth corpus, not from
    the donor in hand. Across a 150-donor sample of
    ``~/.cache/pakunoda/isf_profiles``, 49 % define no ``printk_ringbuffer``,
    17 % no ``taint_flag`` and 9 % no ``ftrace_ops``, so this is the common
    case rather than a corner. Volatility tolerates a void-typed symbol; a
    dangling struct reference loads fine and then raises inside the plugin.
    """

    def test_ubuntu_20_04_donor_with_5_10_era_kallsyms(self) -> None:
        """The real reproduction: a 5.4 donor has no ``printk_ringbuffer``,
        but the dump's own kallsyms carries ``prb`` (5.10+). This produced
        ``authored={"prb": ["printk_ringbuffer"]}`` and ``is_valid=False``."""
        isf_dict = _donor_isf(user_types={"task_struct": _empty_struct(4096)})
        syms = {"init_task": 0xFFFF_1000, "prb": 0xFFFF_2000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["prb"]["type"] == {
            "kind": "base",
            "name": "void",
        }
        assert isf_dict["symbols"]["prb"]["address"] == 0xFFFF_2000
        assert dangling_type_references(isf_dict).authored == {}

    def test_corpus_shaped_donor_keeps_the_curated_pointer_for_prb(self) -> None:
        """The non-vacuous negative, and the corpus-shaped case: a donor that
        *does* define ``printk_ringbuffer`` still gets the curated pointer."""
        isf_dict = _donor_isf(
            user_types={
                "task_struct": _empty_struct(4096),
                "printk_ringbuffer": _empty_struct(128),
            }
        )
        syms = {"prb": 0xFFFF_2000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["prb"]["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "struct", "name": "printk_ringbuffer"},
        }
        assert dangling_type_references(isf_dict).authored == {}

    def test_a_donor_defining_nothing_voids_every_curated_struct_type(
        self,
    ) -> None:
        isf_dict = _donor_isf()
        syms = {"init_task": 1, "modules": 2, "taint_flags": 3, "module_kset": 4}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        void = {"kind": "base", "name": "void"}
        assert [isf_dict["symbols"][n]["type"] for n in syms] == [void] * 4

    def test_curated_base_types_are_never_withheld(self) -> None:
        """The guard must not fire on a curated descriptor naming a base type
        the donor declares -- otherwise it voids nearly every curated entry."""
        isf_dict = _donor_isf()
        isf_dict["base_types"]["long unsigned int"] = {
            "size": 8,
            "signed": False,
            "kind": "int",
            "endian": "little",
        }
        syms = {"jiffies": 0xFFFF_6000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["jiffies"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }

    def test_a_donors_own_type_is_still_preferred_and_never_guarded(self) -> None:
        """Precedence is unchanged: the donor's non-void type wins outright,
        and the guard does not second-guess it. A donor referencing a type it
        does not define is that donor's long-standing defect, reported as an
        inherited warning -- turning it into a fallback here would rewrite
        types Pakunoda did not author."""
        isf_dict = _donor_isf(
            symbols={
                "init_task": {
                    "type": {"kind": "struct", "name": "task_struct_v2"},
                    "address": 1,
                },
            }
        )
        syms = {"init_task": 0xFFFF_7000}

        _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        assert isf_dict["symbols"]["init_task"]["type"] == {
            "kind": "struct",
            "name": "task_struct_v2",
        }
        report = dangling_type_references(isf_dict)
        assert report.authored == {}
        assert report.inherited == {"task_struct_v2": ["symbol init_task"]}

    def test_withheld_types_are_reported_once_not_per_symbol(self, caplog) -> None:
        isf_dict = _donor_isf()
        syms = {"prb": 1, "taint_flags": 2, "module_kset": 3}

        with caplog.at_level(logging.INFO, logger="pakunoda.profile_selector"):
            _ps._apply_live_kallsyms(isf_dict, syms, _StubResult())

        withheld_lines = [
            r.getMessage() for r in caplog.records if "withheld as void" in r.getMessage()
        ]
        assert len(withheld_lines) == 1
        assert "module_kset, prb, taint_flags" in withheld_lines[0]


#: The three answers WI-5 is measured on, spelled once so the donor leg and
#: the WS8 leg cannot drift onto different readings of them. `mod_tree` and
#: `tk_core` are symbols; `cred.cap_effective` is a *member* of a user type,
#: which no leg's symbol table can carry and which therefore has to be read
#: out of `user_types` on whichever leg supplied the struct.
MOD_TREE_TYPE = {"kind": "struct", "name": "mod_tree_root"}
TK_DATA_TYPE = {"kind": "struct", "name": "tk_data"}
VOID = {"kind": "base", "name": "void"}


def _cred_with_capabilities() -> dict[str, Any]:
    """A donor's ``cred``, carrying the member `linux.capabilities` reads."""
    return {
        "kind": "struct",
        "size": 176,
        "fields": {
            "cap_effective": {
                "offset": 48,
                "type": {"kind": "struct", "name": "kernel_cap_t"},
            },
        },
    }


class TestDonorScopeReachesTheContract:
    """WI-5: the donor leg types symbols with the donor's own release and
    architecture in hand, not with the corpus-head spelling.

    `core.vol3_contract` answers the same question differently per kernel and
    per architecture. The BTF path has asked it that way since WI-3; the donor
    path asked a flat map, so a 3.10 donor got 4.20's `kallsyms_num_syms` and an
    aarch64 donor got x86_64's `vmemmap_base`. `DonorScope` is what closes that
    gap, and `donor_scope` is where the manifest entry becomes one.
    """

    def test_scope_is_derived_from_the_manifest_entry(self) -> None:
        scope = _ps.donor_scope(_profile("3.10.0-1160.el7"))

        assert scope.release == (3, 10)

    def test_declared_profile_arch_wins_over_the_dumps(self) -> None:
        profile = dict(_profile("6.8.0-106-generic"), arch="arm64")

        assert _ps.donor_scope(profile, "x86_64").arch == "aarch64"

    def test_dump_arch_stands_in_for_a_silent_manifest_entry(self) -> None:
        """`_arch_compatible` already refused any donor declaring a different
        architecture, so the dump's own is a sound stand-in, not a guess."""
        assert _ps.donor_scope(_profile("5.4.0-42-generic"), "x86_64").arch == "x86_64"

    def test_an_unparseable_release_scopes_to_unknown(self) -> None:
        """Fail-open: every `KernelRange` contains an unknown release, so a
        donor whose version cannot be parsed still gets typed."""
        assert _ps.donor_scope({"kernel_version": "not-a-version"}).release == (0, 0)

    def test_release_scoped_alternative_is_chosen_for_an_old_donor(self) -> None:
        """`kallsyms_num_syms` narrowed to `unsigned int` at 4.20. A 3.10 donor
        must get the wide spelling, which the flat map could never give it."""
        isf_dict = _donor_isf()
        isf_dict["base_types"]["long unsigned int"] = _int_base(8)
        isf_dict["base_types"]["unsigned int"] = _int_base(4)

        _ps._apply_live_kallsyms(
            isf_dict,
            {"kallsyms_num_syms": 1},
            _StubResult(),
            scope=_ps.donor_scope(_profile("3.10.0-1160.el7"), "x86_64"),
        )

        assert isf_dict["symbols"]["kallsyms_num_syms"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }

    def test_the_same_symbol_narrows_on_a_modern_donor(self) -> None:
        """The non-vacuous counterpart: the scope is read, not ignored."""
        isf_dict = _donor_isf()
        isf_dict["base_types"]["long unsigned int"] = _int_base(8)
        isf_dict["base_types"]["unsigned int"] = _int_base(4)

        _ps._apply_live_kallsyms(
            isf_dict,
            {"kallsyms_num_syms": 1},
            _StubResult(),
            scope=_ps.donor_scope(_profile("6.8.0-106-generic"), "x86_64"),
        )

        assert isf_dict["symbols"]["kallsyms_num_syms"]["type"] == {
            "kind": "base",
            "name": "unsigned int",
        }

    def test_arch_scoped_alternative_is_chosen_for_an_aarch64_donor(self) -> None:
        """`vmemmap_base` is a `long unsigned int` on x86_64 and a pointer on
        aarch64. The head spelling is x86_64's, so this is the answer only a
        scoped call can reach."""
        isf_dict = _donor_isf()
        isf_dict["base_types"]["long unsigned int"] = _int_base(8)
        profile = dict(_profile("6.8.0-106-generic"), arch="arm64")

        _ps._apply_live_kallsyms(
            isf_dict,
            {"vmemmap_base": 1},
            _StubResult(),
            scope=_ps.donor_scope(profile),
        )

        assert isf_dict["symbols"]["vmemmap_base"]["type"] == {
            "kind": "pointer",
            "subtype": VOID,
        }

    def test_a_donors_own_type_still_wins_over_the_scoped_contract(self) -> None:
        """R68 is not regressed: only the *fallback* changed. A donor's
        non-void dwarf2json type is still preferred outright."""
        isf_dict = _donor_isf(
            symbols={
                "kallsyms_num_syms": {
                    "type": {"kind": "base", "name": "donor_spelling"},
                    "address": 1,
                },
            },
        )

        _ps._apply_live_kallsyms(
            isf_dict,
            {"kallsyms_num_syms": 0xFFFF_1000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("3.10.0-1160.el7"), "x86_64"),
        )

        assert isf_dict["symbols"]["kallsyms_num_syms"] == {
            "address": 0xFFFF_1000,
            "type": {"kind": "base", "name": "donor_spelling"},
        }


def _accepting_probe() -> MagicMock:
    """A `probe_profile` verdict that accepts, so the gate is not the subject."""
    verdict = MagicMock()
    verdict.accepted = True
    verdict.to_metadata.return_value = {}
    return verdict


class TestBothDonorEntryPointsPassTheScope:
    """The wiring. `_apply_live_kallsyms` accepts a scope, but a leg that
    never hands it one is back to the corpus-head spelling with no test
    noticing -- so both entry points are pinned on an answer only a scoped
    call can produce.

    `kallsyms_num_syms` is the probe: `unsigned int` from 4.20, the wider
    `long unsigned int` before it, and the wide one is *not* the head
    alternative.
    """

    _OLD_DONOR = "3.10.0-1160.el7"

    @staticmethod
    def _old_donor_isf() -> dict[str, Any]:
        isf_dict = _donor_isf()
        isf_dict["base_types"]["long unsigned int"] = _int_base(8)
        isf_dict["base_types"]["unsigned int"] = _int_base(4)
        return isf_dict

    def test_no_btf_fallback_scopes_to_the_selected_donor(self) -> None:
        result = _StubResult(kernel_version=self._OLD_DONOR, scan_results=[])
        isf_dict = self._old_donor_isf()

        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest",
                return_value=_profile(self._OLD_DONOR),
            ),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=isf_dict),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction({"kallsyms_num_syms": 0xFFFF_1000}, 0),
            ),
            patch(
                "pakunoda.profile_selector.probe_profile",
                return_value=_accepting_probe(),
            ),
        ):
            isf = no_btf_fallback(MagicMock(), X86_64Arch(), PakunodaConfig(), result)

        assert isf is not None
        assert isf["symbols"]["kallsyms_num_syms"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }

    def test_best_effort_fallback_scopes_to_the_closest_donor(self) -> None:
        """The best-effort leg is where donor and dump diverge *most*, so it
        is the one that most needs the donor's own release rather than the
        dump's."""
        result = _StubResult(scan_results=[])
        isf_dict = self._old_donor_isf()

        with (
            patch(
                "pakunoda.profile_selector.select_closest_profile",
                return_value=_profile(self._OLD_DONOR),
            ),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=isf_dict),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction({"kallsyms_num_syms": 0xFFFF_1000}, 0),
            ),
            patch(
                "pakunoda.profile_selector.probe_profile",
                return_value=_accepting_probe(),
            ),
        ):
            isf = no_btf_best_effort_fallback(
                MagicMock(),
                X86_64Arch(),
                PakunodaConfig(),
                result,
                "6.8.0-106-generic",
            )

        assert isf is not None
        assert isf["symbols"]["kallsyms_num_syms"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }


class TestDonorLegTypesTheThreeMeasuredAnswers:
    """The donor leg's half of WI-5's per-leg assertion: `mod_tree`, `tk_core`
    and `cred.cap_effective`, on the pre-BTF (CentOS 7) regime's own path."""

    def test_mod_tree_is_typed_when_the_donor_defines_the_struct(self) -> None:
        isf_dict = _donor_isf(user_types={"mod_tree_root": _empty_struct(16)})

        _ps._apply_live_kallsyms(
            isf_dict,
            {"mod_tree": 0xFFFF_1000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("6.8.0-106-generic"), "x86_64"),
        )

        assert isf_dict["symbols"]["mod_tree"]["type"] == MOD_TREE_TYPE

    def test_mod_tree_stays_void_when_the_donor_lacks_the_struct(self) -> None:
        """A 3.10 donor has no `mod_tree_root`; void beats a dangling
        reference that raises inside `linux.hidden_modules`."""
        isf_dict = _donor_isf()

        _ps._apply_live_kallsyms(
            isf_dict,
            {"mod_tree": 0xFFFF_1000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("3.10.0-1160.el7"), "x86_64"),
        )

        assert isf_dict["symbols"]["mod_tree"]["type"] == VOID
        assert dangling_type_references(isf_dict).authored == {}

    def test_anonymous_tk_core_degrades_to_void_without_a_shape_resolver(
        self,
    ) -> None:
        """The point of WI-5 item 2. `tk_core`'s only pre-6.13 answer is a
        member shape, and answering a shape needs a type table this leg does
        not have. It must skip the shape rather than crash or invent a name."""
        isf_dict = _donor_isf(
            user_types={"timekeeper": _empty_struct(184), "tk_data": _empty_struct(192)}
        )

        _ps._apply_live_kallsyms(
            isf_dict,
            {"tk_core": 0xFFFF_2000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("5.4.0-42-generic"), "x86_64"),
        )

        assert isf_dict["symbols"]["tk_core"]["type"] == VOID
        assert isf_dict["symbols"]["tk_core"]["address"] == 0xFFFF_2000

    def test_no_synthetic_shape_descriptor_ever_reaches_the_json(self) -> None:
        """Nothing carrying a shape's member tuple may be serialised, and no
        reference may dangle -- a `tk_data` the 5.4 donor defines is still the
        wrong answer for a 5.4 kernel and must not be borrowed."""
        isf_dict = _donor_isf(user_types={"tk_data": _empty_struct(192)})

        _ps._apply_live_kallsyms(
            isf_dict,
            {"tk_core": 0xFFFF_2000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("5.4.0-42-generic"), "x86_64"),
        )

        emitted = json.dumps(isf_dict["symbols"]["tk_core"])
        assert "seq" not in emitted
        assert "members" not in emitted
        assert dangling_type_references(isf_dict).authored == {}

    def test_tk_core_is_typed_on_a_donor_new_enough_to_name_it(self) -> None:
        """Non-vacuity: from 6.13 the object is a real `struct tk_data`, which
        is a `NamedDescriptor` and needs no resolver."""
        isf_dict = _donor_isf(user_types={"tk_data": _empty_struct(192)})

        _ps._apply_live_kallsyms(
            isf_dict,
            {"tk_core": 0xFFFF_2000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("6.14.0-37-generic"), "x86_64"),
        )

        assert isf_dict["symbols"]["tk_core"]["type"] == TK_DATA_TYPE

    def test_cred_cap_effective_survives_the_symbol_replacement(self) -> None:
        """`cred.cap_effective` is a member, so the donor is its only source
        on this leg. Replacing the symbol table must not touch `user_types` --
        `linux.capabilities` reads the member, never a global."""
        isf_dict = _donor_isf(user_types={"cred": _cred_with_capabilities()})

        _ps._apply_live_kallsyms(
            isf_dict,
            {"init_cred": 0xFFFF_3000},
            _StubResult(),
            scope=_ps.donor_scope(_profile("6.8.0-106-generic"), "x86_64"),
        )

        assert isf_dict["user_types"]["cred"]["fields"]["cap_effective"]["type"] == {
            "kind": "struct",
            "name": "kernel_cap_t",
        }
        assert isf_dict["symbols"]["init_cred"]["type"] == {
            "kind": "struct",
            "name": "cred",
        }


class TestInjectLiveKallsymsWrapperBackCompat:
    """``_inject_live_kallsyms`` must still scan-then-apply in one call."""

    def test_wrapper_scans_and_applies_preferring_donor_type(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        isf_dict: dict[str, Any] = {
            "symbols": {
                "jiffies": {"type": {"kind": "base", "name": "long"}, "address": 1},
            },
        }
        live_syms = {"jiffies": 0xFFFF_5000}

        with patch(
            "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            return_value=KallsymsExtraction(live_syms, 0),
        ):
            syms, shift = _ps._inject_live_kallsyms(
                dump,
                arch,
                config,
                result,
                isf_dict,
            )

        assert syms == live_syms
        assert shift == 0
        assert isf_dict["symbols"]["jiffies"] == {
            "address": 0xFFFF_5000,
            "type": {"kind": "base", "name": "long"},
        }
        assert "no_btf_live_kallsyms" in result.timings


class TestNoBtfFallbackKallsymsAnchor:
    """R60's actual regression: ``find_init_task_blind`` must receive the
    scanned kallsyms table, not ``None``, so Rule 3 of
    ``disambiguate_init_task_candidates`` can fire instead of falling
    through to the lowest-VA guess and a false ``container_host`` flag."""

    def test_init_task_lookup_receives_the_scanned_symbols(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(kernel_version="5.4.0-42-generic", scan_results=[])
        live_syms = {"init_task": 0xFFFF_1000}
        captured: dict[str, Any] = {}

        def _spy(
            dump_: Any,
            arch_: Any,
            symbols: Any,
            *,
            result: Any = None,
            anchor_phys: Any = None,
            layout: Any = None,
            comm_sink: Any = None,
        ) -> int:
            captured["symbols"] = symbols
            # V-3: the leg also hands down a sink for the ``comm`` string hits,
            # so a donor's ``comm`` offset can be applied after selection.
            captured["comm_sink"] = comm_sink
            return 0x100_0000

        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0),
            ),
            patch("pakunoda.profile_selector.find_init_task_blind", side_effect=_spy),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest",
                return_value=None,
            ),
            patch(
                "pakunoda.profile_selector.no_btf_best_effort_fallback",
                return_value={"symbols": {}},
            ),
        ):
            no_btf_fallback(dump, arch, config, result)

        assert captured["symbols"] == live_syms
        assert captured["comm_sink"] is not None
        assert captured["symbols"] is not None


class TestBestEffortAvoidsDoubleScan:
    """``no_btf_fallback`` already scans once (for the R60 anchor) before
    delegating to ``no_btf_best_effort_fallback`` on a manifest miss -- the
    latter must not scan a second time when handed that result."""

    def test_does_not_rescan_when_syms_are_supplied(self) -> None:
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}
        live_syms = {"_stext": 0xFFFF_1000}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
            ) as mock_extract,
        ):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
                syms=live_syms,
                kaslr_shift=0x2000,
            )

        mock_extract.assert_not_called()
        assert isf is not None
        assert isf["symbols"]["_stext"]["address"] == 0xFFFF_1000
        # No re-scan means no second (near-zero) timing entry overwriting the
        # real cost the caller already recorded for its own scan.
        assert "no_btf_live_kallsyms" not in result.timings

    def test_scans_for_itself_when_called_standalone(self) -> None:
        """Any other caller (or a direct test) must still get a working
        scan-for-itself when it does not supply ``syms``."""
        dump = MagicMock()
        arch = _stub_arch()
        config = PakunodaConfig()
        result = _StubResult(scan_results=[])
        closest = _profile("5.4.0-40-generic")
        fake_isf: dict[str, Any] = {"symbols": {}, "user_types": _donor_types()}
        live_syms = {"_stext": 0xFFFF_6000}

        with (
            patch("pakunoda.profile_selector.select_closest_profile", return_value=closest),
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(live_syms, 0),
            ) as mock_extract,
        ):
            isf = no_btf_best_effort_fallback(
                dump,
                arch,
                config,
                result,
                "5.4.0-42-generic",
            )

        mock_extract.assert_called_once()
        assert isf is not None
        assert isf["symbols"]["_stext"]["address"] == 0xFFFF_6000
        assert "no_btf_live_kallsyms" in result.timings


# ------------------------------------------------------------------
# kallsyms table anchors on the donor leg
# ------------------------------------------------------------------


class TestKallsymsExtractionCarriesTheMetadata:
    """The anchors ride in the winning `ScanResult`'s metadata, and this
    function is the only thing that ever holds it: it does not put the result
    into ``result.scan_results``, and the scan is far too expensive to repeat.
    """

    def _scan_returning(self, metadata: dict[str, Any]) -> Any:
        fake_result = MagicMock()
        fake_result.metadata = metadata
        return fake_result

    def test_the_metadata_rides_on_the_return_value(self) -> None:
        config = PakunodaConfig()
        metadata = {"symbols": {"_stext": 0xFFFF_FFFF_8100_0000}, "anchor_phys": {"x": 1}}
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            instance = mock_ks.return_value
            instance.can_run.return_value = True
            instance.scan.return_value = [self._scan_returning(metadata)]
            scanned = extract_and_deshift_kallsyms(
                MagicMock(),
                X86_64Arch(),
                config,
                banner_hints=[],
            )
        assert scanned.metadata["anchor_phys"] == {"x": 1}

    def test_a_scan_that_found_nothing_carries_empty_metadata(self) -> None:
        """An empty extraction has to be readable by the code that reads a hit."""
        config = PakunodaConfig()
        with patch("pakunoda.profile_selector.KallsymsScanner") as mock_ks:
            mock_ks.return_value.can_run.return_value = False
            scanned = extract_and_deshift_kallsyms(
                MagicMock(),
                X86_64Arch(),
                config,
                banner_hints=[],
            )
        assert scanned == no_kallsyms()
        assert scanned.metadata == {}

    def test_every_empty_result_owns_its_symbol_dict(self) -> None:
        """The shared-singleton defect: `_scan_live_kallsyms` gap-fills the
        `symbols` dict in place, so two failed scans that shared one instance
        would leak the first dump's anchors into the second's result."""
        first, second = no_kallsyms(), no_kallsyms()
        first.symbols["kallsyms_names"] = 0xFFFF_FFFF_8200_0000

        assert second.symbols == {}
        assert first.symbols is not second.symbols


class TestScanLiveKallsymsPublishesAnchors:
    """The donor leg must offer the anchors *before* ``_apply_live_kallsyms``.

    That function emits exactly ``syms.keys()`` and rebuilds the donor's symbol
    table from it, so an anchor added after it would be dropped on the floor --
    which is the defect that left CentOS 7 with no ``kallsyms_num_syms``.
    """

    def test_anchors_are_merged_into_the_returned_table(self) -> None:
        result = _StubResult(scan_results=[])
        anchor = {"kallsyms_num_syms": 0xFFFF_FFFF_8200_0000}

        def _publish(dump, arch, metadata, symbols, banner_phys, sink):  # type: ignore[no-untyped-def]
            symbols.update(anchor)
            return MagicMock()

        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction({"_stext": 0xFFFF_FFFF_8100_0000}, 0),
            ),
            patch("pakunoda.profile_selector.merge_kallsyms_anchors", _publish),
        ):
            syms, _ = _ps._scan_live_kallsyms(MagicMock(), X86_64Arch(), PakunodaConfig(), result)

        assert syms["kallsyms_num_syms"] == 0xFFFF_FFFF_8200_0000

    def test_a_bogus_anchor_is_layout_checked_like_any_other_symbol(self) -> None:
        """The gap between the two legs: the de-shift report is spent before
        the merge runs, so without a check of its own an anchor in the linear
        map reached the donor ISF unjudged."""
        result = _StubResult(scan_results=[])

        def _publish(  # type: ignore[no-untyped-def]
            dump, arch, metadata, symbols, banner_phys, sink
        ):
            symbols["kallsyms_names"] = 0xFFFF_8880_0000_1000
            return MagicMock()

        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction({"_stext": 0xFFFF_FFFF_8100_0000}, 0),
            ),
            patch("pakunoda.profile_selector.merge_kallsyms_anchors", _publish),
        ):
            syms, _ = _ps._scan_live_kallsyms(MagicMock(), X86_64Arch(), PakunodaConfig(), result)

        assert "kallsyms_names" not in syms
        assert any("kallsyms_names" in warning for warning in result.warnings)

    def test_the_symbols_the_deshift_already_reported_are_not_rejudged(self) -> None:
        """Only what the merge added is judged here. `apply_report` has already
        warned about the de-shifted table, and warning twice is the duplication
        `already_reported` exists to prevent on the BTF leg."""
        result = _StubResult(scan_results=[])
        report = DeshiftReport(
            symbols={"init_mm": 0xFFFF_8880_0000_1000},
            kaslr_shift=0,
            kimage_vaddr=None,
            base_frame="link",
            base_strategy="test",
            warnings=(),
            anomalies=(),
        )

        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=KallsymsExtraction(report.symbols, 0, report),
            ),
            patch("pakunoda.profile_selector.merge_kallsyms_anchors"),
        ):
            syms, _ = _ps._scan_live_kallsyms(MagicMock(), X86_64Arch(), PakunodaConfig(), result)

        assert syms == {"init_mm": 0xFFFF_8880_0000_1000}

    def test_a_failed_scan_never_reaches_the_anchor_step(self) -> None:
        result = _StubResult(scan_results=[])
        with (
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                side_effect=RuntimeError("scan failed"),
            ),
            patch("pakunoda.profile_selector.merge_kallsyms_anchors") as merge,
        ):
            syms, _ = _ps._scan_live_kallsyms(MagicMock(), X86_64Arch(), PakunodaConfig(), result)
        assert syms == {}
        merge.assert_not_called()


class TestUnmodelledDonorArchIsRefused:
    """A donor built for a port this build cannot serve must never be used.

    `_profile_arch` returning None conflates "this path carries no
    architecture token" with "this profile is for an architecture we do not
    model". The first has to stay permissive -- 8,588 of the 8,756 manifest
    entries declare no ``arch`` field at all -- so only the *declared* case
    fails closed.
    """

    def test_a_declared_unmodelled_arch_is_refused_for_every_dump(self) -> None:
        donor = {"arch": "riscv64", "kernel_version": "6.1.0"}
        assert _ps._declared_unmodelled_arch(donor) == "riscv64"
        assert not _ps._arch_compatible("x86_64", donor)
        assert not _ps._arch_compatible("aarch64", donor)

    def test_it_is_refused_even_when_the_dump_arch_is_unknown(self) -> None:
        """The fail-open on an unstated dump arch must not reopen this hole."""
        assert not _ps._arch_compatible(None, {"arch": "s390x"})

    def test_a_silent_manifest_entry_stays_permissive(self) -> None:
        """Failing closed on a bare None would empty the corpus."""
        donor = {"kernel_version": "5.4.0-42-generic"}
        assert _ps._declared_unmodelled_arch(donor) is None
        assert _ps._arch_compatible("x86_64", donor)
        assert _ps._arch_compatible(None, donor)

    def test_a_modelled_arch_is_unaffected(self) -> None:
        donor = {"arch": "arm64", "kernel_version": "6.1.0"}
        assert _ps._declared_unmodelled_arch(donor) is None
        assert _ps._arch_compatible("aarch64", donor)
        assert not _ps._arch_compatible("x86_64", donor)

    def test_only_the_declared_field_is_consulted_never_the_path(self) -> None:
        """A path component is a guess, and a guess must not refuse a donor."""
        donor = {"path": "/corpus/riscv64/vmlinux.json", "kernel_version": "6.1.0"}
        assert _ps._declared_unmodelled_arch(donor) is None
        assert _ps._arch_compatible("x86_64", donor)

    def test_a_non_string_arch_field_does_not_raise(self) -> None:
        assert _ps._declared_unmodelled_arch({"arch": 64}) is None
        assert _ps._declared_unmodelled_arch({}) is None


class TestDonorArchResolutionUsesTheFullVocabulary:
    """`canonical_arch_name` is a name table and does not know the ARM `l`/`b`
    suffix rule or the IA-32 family, so it answered None for `armv7b`, `armv6l`,
    `i486` and `i586` -- and that None reached `_arch_compatible`'s permissive
    branch, admitting a big-endian 32-bit ARM donor for an x86_64 dump.
    """

    @pytest.mark.parametrize(
        ("declared", "expected"),
        [
            ("armv7b", "arm32be"),
            ("armv6l", "arm32"),
            ("armv5tejl", "arm32"),
            ("i486", "x86_32"),
            ("i586", "x86_32"),
            # Spellings the registry already knew, which must not regress.
            ("aarch64", "aarch64"),
            ("arm64", "aarch64"),
            ("amd64", "x86_64"),
        ],
    )
    def test_a_declared_arch_resolves(self, declared: str, expected: str) -> None:
        assert _ps._profile_arch({"arch": declared}) == expected

    @pytest.mark.parametrize("declared", ["armv7b", "armv6l", "i486", "i586"])
    def test_such_a_donor_is_refused_for_an_x86_64_dump(self, declared: str) -> None:
        """The wrong-answer-that-looks-right this gate exists to stop."""
        assert not _ps._arch_compatible("x86_64", {"arch": declared})

    def test_a_path_component_still_uses_the_strict_lookup(self) -> None:
        """A path is a guess; only the declared field gets the full vocabulary."""
        assert _ps._profile_arch({"path": "/corpus/armv7b/vmlinux.json"}) is None
        assert _ps._arch_compatible("x86_64", {"path": "/corpus/armv7b/x.json"})

    def test_a_matching_declared_arch_is_still_accepted(self) -> None:
        assert _ps._arch_compatible("arm32be", {"arch": "armv7b"})
        assert _ps._arch_compatible("x86_32", {"arch": "i486"})


# ------------------------------------------------------------------
# T2.3: one unreadable donor must not end a run with 8,756 candidates
# ------------------------------------------------------------------


def _gate_passing_isf() -> dict[str, Any]:
    """A donor whose `task_struct` the structural gate can actually probe.

    `_donor_isf`'s defaults are deliberately empty, and an empty ``user_types``
    is not neutral here: the gate refuses a donor with no ``task_struct`` on
    its face, so every file written into a `_DonorCache` payload has to carry
    one or the retry under test would be masked by a refusal.
    """
    return _donor_isf(
        user_types=_donor_types(),
        symbols={"linux_banner": {"address": 1}},
    )


class _DonorCache:
    """A manifest plus a payload directory in which files may be missing.

    The retry has to be exercised through real selection: the candidate that
    replaces an unreadable donor is chosen by the tier machinery, and a
    `patch`ed selector returning one fixed profile cannot show that happening.
    """

    def __init__(self, tmp_path: Path, profiles: list[dict]) -> None:
        self.payload = tmp_path / "isf_profiles"
        self.payload.mkdir()
        self._manifest = _with_manifest(tmp_path, profiles)

    def materialise(self, *filenames: str) -> None:
        """Write a real donor file for each name; the rest stay missing."""
        for name in filenames:
            (self.payload / name).write_text(json.dumps(_gate_passing_isf()), encoding="utf-8")

    @contextmanager
    def applied(self) -> Iterator[None]:
        """Point the module's two cache constants at this fixture."""
        with self._manifest, patch.object(_ps, "ISF_CACHE_DIR", self.payload):
            yield


def _run_primary_leg(cache: _DonorCache) -> tuple[Any, _StubResult]:
    """Drive `no_btf_fallback` over *cache*, with the gate reading for real."""
    result = _StubResult(
        kernel_version="5.4.0-42-generic",
        banner_bytes=b"Linux version 5.4.0-42-generic\n\x00",
        scan_results=[],
    )
    with (
        cache.applied(),
        patch.object(_ps, "find_init_task_blind", return_value=0x100_0000),
        patch.object(_ps, "extract_and_deshift_kallsyms", return_value=no_kallsyms()),
    ):
        isf = no_btf_fallback(
            _probeable_dump(),
            _probeable_arch(),
            PakunodaConfig(),
            result,
        )
    return isf, result


class TestAnUnreadableDonorFallsThroughToTheNext:
    """T2.3: a load failure retries; the count and the wording change with it."""

    def test_the_next_ranked_donor_is_used_when_the_first_will_not_load(
        self, tmp_path: Path
    ) -> None:
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )
        cache.materialise("donor_b.json")

        isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert result.metadata["profile_selected"] == "donor_b.json"

    def test_the_tier_recorded_is_the_surviving_donors(self, tmp_path: Path) -> None:
        """The first selection's tier describes a donor this run is not using."""
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )
        cache.materialise("donor_b.json")

        _isf, result = _run_primary_leg(cache)

        assert result.metadata[PROFILE_SELECTION_TIER_KEY] == _ps.SELECTION_TIER_NEAREST_BUILD

    def test_all_donors_unreadable_names_how_many_were_tried(self, tmp_path: Path) -> None:
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )  # neither file materialised

        with patch.object(_ps, "no_btf_best_effort_fallback") as best_effort:
            isf, result = _run_primary_leg(cache)

        assert isf is None
        best_effort.assert_not_called()
        message = "\n".join(result.warnings)
        assert "donors matched this kernel but none could be loaded" in message
        assert "2 tried, all unreadable" in message
        assert "donor_a.json" in message and "donor_b.json" in message
        # The diagnosis the operator must not be given: a donor *did* match.
        assert "no profile found" not in message

    def test_a_single_unreadable_donor_reads_in_the_singular(self, tmp_path: Path) -> None:
        cache = _DonorCache(tmp_path, [_profile("5.4.0-42-generic", fn="a.json")])

        _isf, result = _run_primary_leg(cache)

        assert any("1 tried, all unreadable" in w for w in result.warnings)

    def test_the_walk_stops_at_the_bound_and_says_it_stopped(self, tmp_path: Path) -> None:
        cache = _DonorCache(
            tmp_path,
            [
                _profile(f"5.4.0-{40 - n}-generic", fn=f"donor_{n}.json")
                for n in range(_ps.MAX_DONOR_LOAD_ATTEMPTS + 2)
            ],
        )

        with patch.object(_ps, "load_profile_isf", return_value=None) as load:
            isf, result = _run_primary_leg(cache)

        assert isf is None
        # Hard numbers on both sides. Interpolating the constant into both the
        # expected count and the expected message would pass at any bound,
        # including a bound of one -- which is the behaviour this feature
        # exists to remove.
        assert _ps.MAX_DONOR_LOAD_ATTEMPTS == 5
        assert load.call_count == 5
        assert load.call_count < 7  # fewer than the manifest holds
        message = "\n".join(result.warnings)
        assert "Stopped at the 5-donor attempt limit" in message
        assert "lower-ranked candidates were not tried" in message

    def test_provenance_stamps_the_donor_that_was_actually_opened(self, tmp_path: Path) -> None:
        """The hash-what-was-opened invariant, across a retry.

        An `isf_path` donor resolves outside the payload directory, so a
        provenance stamp copied from the *selected* rather than the *loaded*
        entry names a file this run never read.
        """
        elsewhere = tmp_path / "harvest"
        elsewhere.mkdir()
        (elsewhere / "arm.json").write_text(json.dumps(_gate_passing_isf()), encoding="utf-8")
        second = _profile("5.4.0-41-generic", fn="donor_b.json")
        second["isf_path"] = str(elsewhere / "arm.json")
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                second,
            ],
        )  # donor_a's file is missing; donor_b lives outside the payload dir

        isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert result.metadata["profile_selected"] == "donor_b.json"
        assert result.metadata["profile_isf_path"] == str(elsewhere / "arm.json")

    def test_one_broken_file_is_not_reopened_under_its_other_spelling(self, tmp_path: Path) -> None:
        """Two entries can name one file, and the walk must spend one attempt.

        A relative ``isf_path`` and the absolute spelling of the same path are
        different strings and the same donor. Keying the exclusion on the two
        raw fields would let the bound be spent re-opening one corrupt file
        under each of its names.
        """
        broken = "nested/broken.json"
        relative = _profile("5.4.0-42-generic")
        relative["isf_path"] = broken
        absolute = _profile("5.4.0-42-generic")
        absolute["isf_path"] = str(tmp_path / "isf_profiles" / broken)
        cache = _DonorCache(
            tmp_path,
            [
                relative,
                absolute,
                _profile("5.4.0-41-generic", fn="donor_c.json"),
            ],
        )
        cache.materialise("donor_c.json")

        with patch.object(_ps, "load_profile_isf", side_effect=_ps.load_profile_isf) as load:
            isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert result.metadata["profile_selected"] == "donor_c.json"
        # The broken file, then the donor that works -- not the broken file twice.
        assert load.call_count == 2

    def test_a_relative_isf_path_retries_exactly_as_an_absolute_one_does(
        self, tmp_path: Path
    ) -> None:
        """Both spellings resolve through one function, so both must retry."""
        first = _profile("5.4.0-42-generic", fn="")
        first["isf_path"] = "nested/missing.json"
        second = _profile("5.4.0-41-generic", fn="")
        second["isf_path"] = "nested/present.json"
        cache = _DonorCache(tmp_path, [first, second])
        (cache.payload / "nested").mkdir()
        (cache.payload / "nested/present.json").write_text(
            json.dumps(_gate_passing_isf()), encoding="utf-8"
        )

        isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert result.metadata["profile_isf_path"] == "nested/present.json"

    def test_a_gate_refusal_still_ends_the_leg_without_trying_another_donor(
        self, tmp_path: Path
    ) -> None:
        """The scope boundary: only a *load* failure walks on.

        A refused donor was refused because the probe read the dump and the
        donor contradicted it. Retrying past that verdict would substitute a
        worse donor for one that was correctly declined -- the silent
        mispairing the gate exists to stop.
        """
        from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict

        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )
        cache.materialise("donor_a.json", "donor_b.json")
        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
            init_task_phys=0x201000,
        )

        with (
            patch.object(_ps, "load_profile_isf", side_effect=_ps.load_profile_isf) as load,
            patch.object(_ps, "probe_profile", return_value=verdict),
        ):
            isf, result = _run_primary_leg(cache)

        assert isf is None
        assert load.call_count == 1
        assert result.metadata["profile_refused"]["filename"] == "donor_a.json"
        assert "profile_selected" not in result.metadata
        assert any("refusing" in w or "refused" in w for w in result.warnings)

    def test_a_degraded_success_is_reported_where_a_consumer_can_see_it(
        self, tmp_path: Path
    ) -> None:
        """Falling to a worse donor must not be a log-only event.

        `cli` puts `result.warnings` in its JSON report; a `logger` line goes
        to the log stream alone. A run whose offsets came from a donor the
        ranking had already passed over needs to say so in the report.
        """
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )
        cache.materialise("donor_b.json")

        isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert any(
            "1 better-ranked donor could not be loaded" in w and "donor_a.json" in w
            for w in result.warnings
        )

    def test_a_clean_first_load_says_nothing_about_degradation(self, tmp_path: Path) -> None:
        cache = _DonorCache(tmp_path, [_profile("5.4.0-42-generic", fn="a.json")])
        cache.materialise("a.json")

        isf, result = _run_primary_leg(cache)

        assert isf is not None
        assert not any("better-ranked donor" in w for w in result.warnings)

    def test_a_selector_that_ignores_the_exclusion_ends_the_walk(self) -> None:
        """The guard that keeps a fixed-return selector off the bound.

        Every pre-existing test that patches the selector with a constant
        return value depends on this, so it gets a test of its own rather than
        resting on theirs.
        """
        profile = _profile("5.4.0-42-generic", fn="stuck.json")
        calls: list[Any] = []

        def ignores_exclude(exclude: Any) -> dict:
            calls.append(exclude)
            return profile

        with patch.object(_ps, "load_profile_isf", return_value=None) as load:
            attempt = _ps._load_first_loadable_donor(ignores_exclude)

        assert attempt.loaded is None
        assert load.call_count == 2  # tried once, offered again, stopped
        # Named once, not twice: the message counts donors, not attempts.
        assert attempt.unreadable == ("stuck.json",)
        assert not attempt.bound_reached


class TestDonorIdentityAndNaming:
    """`_donor_key` and `_donor_display_name` on entries that name no file."""

    def test_entries_naming_no_file_share_one_key(self) -> None:
        """They can never load, so one failure may exclude them all."""
        assert _ps._donor_key({}) == _ps._donor_key({"kernel_version": "5.4.0"})
        assert _ps._donor_key({}) != _ps._donor_key({"filename": "a.json"})

    def test_a_named_entry_is_keyed_by_its_resolved_path(self, tmp_path: Path) -> None:
        with patch.object(_ps, "ISF_CACHE_DIR", tmp_path):
            assert _ps._donor_key({"filename": "a.json"}) == str(tmp_path / "a.json")

    def test_a_filename_less_donor_is_named_by_its_isf_path(self) -> None:
        """A harvest entry carries its location instead of a file name."""
        assert (
            _ps._donor_display_name({"isf_path": "/harvest/arm64/donor.json.xz"})
            == "/harvest/arm64/donor.json.xz"
        )

    def test_an_entry_naming_nothing_is_still_printable(self) -> None:
        assert _ps._donor_display_name({}) == "?"

    def test_a_filename_wins_over_an_isf_path_for_display(self) -> None:
        assert (
            _ps._donor_display_name({"filename": "a.json", "isf_path": "/elsewhere/a.json"})
            == "a.json"
        )


class TestTheBestEffortLegRetriesToo:
    """The closest-version leg reaches `load_profile_isf` the same way."""

    @staticmethod
    def _run(cache: _DonorCache) -> tuple[Any, _StubResult]:
        result = _StubResult(scan_results=[])
        with (
            cache.applied(),
            patch.object(_ps, "extract_and_deshift_kallsyms", return_value=no_kallsyms()),
        ):
            isf = no_btf_best_effort_fallback(
                MagicMock(),
                _stub_arch(),
                PakunodaConfig(),
                result,
                "5.4.0-42-generic",
            )
        return isf, result

    def test_the_next_closest_donor_is_used(self, tmp_path: Path) -> None:
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )
        cache.materialise("donor_b.json")

        isf, result = self._run(cache)

        assert isf is not None
        assert result.metadata["profile_selected"] == "donor_b.json"

    def test_all_unreadable_reads_differently_from_no_donor_at_all(self, tmp_path: Path) -> None:
        cache = _DonorCache(
            tmp_path,
            [
                _profile("5.4.0-42-generic", fn="donor_a.json"),
                _profile("5.4.0-41-generic", fn="donor_b.json"),
            ],
        )  # neither materialised

        isf, result = self._run(cache)

        assert isf is None
        message = "\n".join(result.warnings)
        assert "donors matched this kernel but none could be loaded" in message
        assert "2 tried, all unreadable" in message
        assert "no profile found" not in message

    def test_an_empty_manifest_still_says_no_profile_found(self, tmp_path: Path) -> None:
        """The other diagnosis, unchanged: nothing matched, nothing was opened."""
        cache = _DonorCache(tmp_path, [])

        isf, result = self._run(cache)

        assert isf is None
        message = "\n".join(result.warnings)
        assert "no profile found" in message
        assert "could not be loaded" not in message
