"""Which selection tier chose a donor profile, and how it reaches the caller.

``select_profile_from_manifest`` has three tiers of decreasing certainty and
only the first compares banners. Until the tier was plumbed out it was written
to the log and dropped, so the provenance stamp had nothing to go on and
recorded ``exact_banner_match: true`` for a donor picked on a release token or
on proximity scoring alone -- a match claim beside the *dump's* banner that
nobody had established.

These tests pin the tier that each path reports and the metadata key the stamp
reads it from.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pakunoda.profile_selector as _ps
from pakunoda.config import PakunodaConfig
from pakunoda.profile_selector import (
    PROFILE_SELECTION_TIER_KEY,
    SELECTION_TIER_CLOSEST_VERSION,
    SELECTION_TIER_EXACT_BANNER,
    SELECTION_TIER_EXACT_RELEASE,
    SELECTION_TIER_NEAREST_BUILD,
    SELECTION_TIER_UNKNOWN,
    no_btf_best_effort_fallback,
    no_btf_fallback,
    no_kallsyms,
    select_profile_from_manifest,
)
from tests.conftest import probeable_arch as _probeable_arch
from tests.conftest import probeable_dump as _probeable_dump
from tests.conftest import probeable_task_struct as _donor_types

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.core.scan_result import ScanResult


@dataclass
class _StubResult:
    """Minimal stand-in for PipelineResult, as the sibling suite uses."""

    success: bool = False
    kernel_version: str | None = None
    banner_bytes: bytes | None = None
    scan_results: list[ScanResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


def _stub_arch() -> MagicMock:
    """A bare arch stand-in that states the one declaration selection reads off it.

    `profile_selector._flavour_uncertain_refusal` asks the architecture for
    `ArchDefinition.unsettled_build_flavour` instead of testing ``arch.name``,
    and a `MagicMock` answers an unset attribute with a truthy object -- which
    would refuse every donor matched at a scored tier, which is every donor
    these two tiers produce. None is the base class's default and what this
    stub means.
    """
    return MagicMock(unsettled_build_flavour=None)


def _profile(kv: str, *, banner: str | None = None, distro: str = "Test") -> dict:
    """A manifest entry, with a banner that can be made to match or differ."""
    return {
        "kernel_version": kv,
        "distro": distro,
        "filename": f"{distro}_{kv}.json.xz",
        "path": f"{distro}/{kv}",
        "banner": banner if banner is not None else f"Linux version {kv} (test)",
    }


def _manifest(tmp_path: Path, profiles: list[dict]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"total_count": len(profiles), "profiles": profiles}))
    return path


def _select(
    tmp_path: Path,
    profiles: list[dict],
    dump_version: str,
    dump_banner: bytes | str | None = None,
) -> tuple[dict | None, list[str]]:
    """Run a selection over *profiles*, returning the hit and the tiers sunk."""
    tiers: list[str] = []
    with patch.object(_ps, "PROFILE_MANIFEST_PATH", _manifest(tmp_path, profiles)):
        hit = select_profile_from_manifest(
            dump_version,
            dump_banner=dump_banner,
            tier_sink=tiers,
        )
    return hit, tiers


class TestTierSink:
    """Each tier names itself, so the caller can tell them apart."""

    def test_exact_banner_match_reports_the_banner_tier(self, tmp_path: Path) -> None:
        banner = "Linux version 5.4.0-42-generic (buildd@lgw01) #47-Ubuntu"
        hit, tiers = _select(
            tmp_path,
            [_profile("5.4.0-42-generic", banner=banner)],
            "5.4.0-42-generic",
            dump_banner=banner,
        )
        assert hit is not None
        assert tiers == [SELECTION_TIER_EXACT_BANNER]

    def test_release_token_match_reports_the_release_tier(self, tmp_path: Path) -> None:
        """The release token agrees; the banners do not, and were never compared."""
        hit, tiers = _select(
            tmp_path,
            [_profile("5.4.0-42-generic", banner="Linux version 5.4.0-42-generic #1")],
            "5.4.0-42-generic",
            dump_banner="Linux version 5.4.0-42-generic #99-Ubuntu SMP",
        )
        assert hit is not None
        assert tiers == [SELECTION_TIER_EXACT_RELEASE]

    def test_proximity_match_reports_the_nearest_build_tier(self, tmp_path: Path) -> None:
        """Neither the banner nor the release matched: this is a scored guess."""
        hit, tiers = _select(
            tmp_path,
            [_profile("5.4.0-100-generic")],
            "5.4.0-42-generic",
            dump_banner="Linux version 5.4.0-42-generic #99-Ubuntu SMP",
        )
        assert hit is not None
        assert hit["kernel_version"] == "5.4.0-100-generic"
        assert tiers == [SELECTION_TIER_NEAREST_BUILD]

    def test_a_refused_selection_sinks_no_tier(self, tmp_path: Path) -> None:
        """No donor means no claim: the sink stays empty rather than defaulting."""
        hit, tiers = _select(tmp_path, [_profile("6.8.0-52-generic")], "3.10.0-1160")
        assert hit is None
        assert tiers == []

    def test_exactly_one_tier_is_sunk_per_selection(self, tmp_path: Path) -> None:
        """The loop must stop at the tier that matched, not accumulate."""
        _hit, tiers = _select(
            tmp_path,
            [_profile("5.4.0-42-generic")],
            "5.4.0-42-generic",
        )
        assert len(tiers) == 1

    def test_the_sink_is_optional(self, tmp_path: Path) -> None:
        """Existing callers pass no sink and must keep working unchanged."""
        with patch.object(
            _ps,
            "PROFILE_MANIFEST_PATH",
            _manifest(tmp_path, [_profile("5.4.0-42-generic")]),
        ):
            hit = select_profile_from_manifest("5.4.0-42-generic")
        assert hit is not None


class TestFallbackRecordsTheTier:
    """The tier has to land in metadata, which is where the stamp reads it."""

    def _run_fallback(self, tier: str) -> _StubResult:
        result = _StubResult(kernel_version="5.4.0-42-generic")
        profile = _profile("5.4.0-42-generic")

        def _select_with_tier(
            *_args: Any, tier_sink: list[str] | None = None, **_kwargs: Any
        ) -> dict:
            if tier_sink is not None:
                tier_sink.append(tier)
            return profile

        with (
            patch(
                "pakunoda.profile_selector.find_init_task_blind",
                return_value=0x100_0000,
            ),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest",
                side_effect=_select_with_tier,
            ),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value={"symbols": {}, "user_types": _donor_types()},
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            assert (
                no_btf_fallback(
                    _probeable_dump(),
                    _probeable_arch(),
                    PakunodaConfig(),
                    result,
                )
                is not None
            )
        return result

    def test_the_matched_tier_lands_in_metadata(self) -> None:
        result = self._run_fallback(SELECTION_TIER_EXACT_BANNER)
        assert result.metadata[PROFILE_SELECTION_TIER_KEY] == (SELECTION_TIER_EXACT_BANNER)

    def test_a_release_tier_is_not_promoted_to_a_banner_match(self) -> None:
        """The defect: T1 used to be indistinguishable from T0 downstream."""
        result = self._run_fallback(SELECTION_TIER_EXACT_RELEASE)
        assert result.metadata[PROFILE_SELECTION_TIER_KEY] == (SELECTION_TIER_EXACT_RELEASE)

    def test_an_unreported_tier_is_recorded_as_unknown(self) -> None:
        """A selector that names no tier must not be read as the strongest one."""
        result = _StubResult(kernel_version="5.4.0-42-generic")
        with (
            patch(
                "pakunoda.profile_selector.find_init_task_blind",
                return_value=0x100_0000,
            ),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest",
                return_value=_profile("5.4.0-42-generic"),
            ),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value={"symbols": {}, "user_types": _donor_types()},
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            assert (
                no_btf_fallback(
                    _probeable_dump(),
                    _probeable_arch(),
                    PakunodaConfig(),
                    result,
                )
                is not None
            )
        assert result.metadata[PROFILE_SELECTION_TIER_KEY] == SELECTION_TIER_UNKNOWN


class TestBestEffortTier:
    """The best-effort path relaxes major.minor, which is its own tier."""

    def test_best_effort_records_the_closest_version_tier(self) -> None:
        result = _StubResult(kernel_version="5.4.0-42-generic")
        with (
            patch(
                "pakunoda.profile_selector.select_closest_profile",
                return_value=_profile("4.19.0-21-amd64"),
            ),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value={"symbols": {}, "user_types": _donor_types()},
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            assert (
                no_btf_best_effort_fallback(
                    MagicMock(),
                    _stub_arch(),
                    PakunodaConfig(),
                    result,
                    "5.4.0-42-generic",
                )
                is not None
            )
        assert result.metadata[PROFILE_SELECTION_TIER_KEY] == (SELECTION_TIER_CLOSEST_VERSION)

    def test_best_effort_still_flags_itself_as_best_effort(self) -> None:
        """The tier is additional to `best_effort`, not a replacement for it."""
        result = _StubResult(kernel_version="5.4.0-42-generic")
        with (
            patch(
                "pakunoda.profile_selector.select_closest_profile",
                return_value=_profile("4.19.0-21-amd64"),
            ),
            patch(
                "pakunoda.profile_selector.load_profile_isf",
                return_value={"symbols": {}, "user_types": _donor_types()},
            ),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            no_btf_best_effort_fallback(
                MagicMock(),
                _stub_arch(),
                PakunodaConfig(),
                result,
                "5.4.0-42-generic",
            )
        assert result.metadata["best_effort"] is True
