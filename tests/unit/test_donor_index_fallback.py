"""The shipped donor index as a last-resort source of selection candidates.

`profile_selector._selectable_profiles` is the one seam both selectors read
through: the local manifest when it holds anything for the dump's
architecture, and `donor_index`'s 11,123 bundled upstream rows only when it
holds nothing. Two properties are worth a suite of their own. The fallback
must be *inert* on a machine whose manifest already answers -- that is what
keeps the project's x86_64 and arm64 evaluation numbers reproducible -- and it
must not hand a 32-bit dump an i386 donor whose PAE flavour nobody
established.

Every other test module runs with the index hidden by the autouse
`bundled_donor_index_disabled` fixture in `tests/conftest.py`. This one
overrides that fixture to opt back in, and points the catalogue at a handful
of rows under ``tmp_path`` rather than at the real one: a test that asserts
against 11,123 upstream rows is asserting about whichever kernels Abyss-W4tcher
published this month.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda.donor_index as _di
import pakunoda.profile_selector as _ps
from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.profile_selector import (
    SELECTION_TIER_CLOSEST_VERSION,
    SELECTION_TIER_EXACT_BANNER,
    SELECTION_TIER_EXACT_RELEASE,
    SELECTION_TIER_NEAREST_BUILD,
    select_closest_profile,
    select_profile_from_manifest,
)
from tests.conftest import donor_catalogue as _catalogue
from tests.conftest import index_row as _index_row
from tests.conftest import manifest_row
from tests.conftest import probeable_arch as _probeable_arch
from tests.conftest import probeable_dump as _probeable_dump
from tests.conftest import probeable_task_struct as _donor_types

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def bundled_donor_index_disabled() -> Iterator[None]:
    """Override the suite-wide fixture: this module *is* the index's coverage.

    Only the cache hygiene is kept. `donor_index._load_index_rows` is an
    `lru_cache`, so a parse made by one test here would otherwise be served to
    the next -- and to the first test in whatever module runs after this one,
    whose own fixture clears on setup for exactly that reason.
    """
    _di.clear_index_cache()
    yield
    _di.clear_index_cache()


# ---------------------------------------------------------------------------
# Fixture catalogue and manifest builders
# ---------------------------------------------------------------------------


def _manifest_row(kv: str, *, arch: str, distro: str = "Ubuntu") -> dict[str, Any]:
    """One local manifest entry, declaring its architecture explicitly.

    `tests.conftest.manifest_row`'s default is the 8,588-row harvest shape,
    which declares no architecture at all; every property in this module is
    about a row that does, so ``arch`` is required here rather than defaulted.
    The ``local_`` filename prefix is what the cache-wins assertions read to
    say "the manifest answered, not the index".
    """
    return manifest_row(
        kv, arch=arch, distro=distro, filename=f"local_{distro}_{kv}_{arch}.json.xz"
    )


def _manifest(tmp_path: Path, rows: list[dict[str, Any]] | None) -> Any:
    """Patch ``PROFILE_MANIFEST_PATH``; None means the file does not exist."""
    if rows is None:
        return patch.object(_ps, "PROFILE_MANIFEST_PATH", tmp_path / "absent.json")
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"total_count": len(rows), "profiles": rows}))
    return patch.object(_ps, "PROFILE_MANIFEST_PATH", path)


# ---------------------------------------------------------------------------
# When the index is consulted at all
# ---------------------------------------------------------------------------


class TestIndexIsTheLastResort:
    """Cache-wins: a manifest that answers must make the index unreachable.

    This is the property that keeps the x86_64 and arm64 legs bit-for-bit
    identical on the author's 8,756-row machine. Counting the calls is the
    only way to state it -- both a consulted and an unconsulted index can
    return the same profile, so asserting on the *result* proves nothing.
    """

    KV = "5.4.0-42-generic"

    def _selection_with_counted_index(
        self, tmp_path: Path, manifest_rows: list[dict[str, Any]] | None
    ) -> tuple[dict[str, Any] | None, int]:
        with (
            _manifest(tmp_path, manifest_rows),
            patch.object(_di, "load_index_profiles", return_value=[]) as counted,
        ):
            selected = select_profile_from_manifest(self.KV, dump_arch="x86_64")
        return selected, counted.call_count

    def test_matching_arch_in_the_manifest_keeps_the_index_shut(
        self, tmp_path: Path
    ) -> None:
        rows = [_manifest_row(self.KV, arch="x86_64")]

        selected, calls = self._selection_with_counted_index(tmp_path, rows)

        assert selected is not None
        assert selected["filename"].startswith("local_")
        assert calls == 0

    def test_control_an_empty_manifest_does_reach_the_index(
        self, tmp_path: Path
    ) -> None:
        """Without this, the assertion above would pass on a broken patch."""
        _, calls = self._selection_with_counted_index(tmp_path, [])

        assert calls == 1

    def test_manifest_holding_only_another_arch_reaches_the_index(
        self, tmp_path: Path
    ) -> None:
        """The case the author's machine is actually in for every 32-bit dump."""
        rows = [_manifest_row(self.KV, arch="aarch64")]

        _, calls = self._selection_with_counted_index(tmp_path, rows)

        assert calls == 1

    def test_missing_manifest_reaches_the_index(self, tmp_path: Path) -> None:
        _, calls = self._selection_with_counted_index(tmp_path, None)

        assert calls == 1

    #: The catalogue row the two tests below expect the index to hand back.
    INDEX_KV = "5.15.0-91-generic"

    def test_foreign_arch_manifest_is_reported_as_consulting_the_index(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The warning must not still claim the run refused to select.

        The message is only half the property. What a reader needs to know is
        that the sentence "consulting the donor index instead" is *true* --
        that the call went on to return the index's rows rather than the
        manifest's foreign-architecture one -- so the rows come back asserted
        here beside the text.

        This test used to run without `_catalogue`, alone in this module: the
        module's autouse fixture overrides the suite-wide
        `bundled_donor_index_disabled` (`tests/conftest.py`) and rebinds
        neither `BUNDLED_INDEX_PATH` nor `CACHE_INDEX_PATH`, so
        `_selectable_profiles` reached the real shipped 11,123-row catalogue --
        and, on a machine where the operator has run ``donor sync``, that
        operator's own `CACHE_INDEX_PATH` copy, which wins over the bundled
        one. Asserting only on log text hid the fact completely: the text is
        emitted before `load_index_profiles` is ever called, so the test passed
        identically against an empty catalogue, a 9,870-row one and a corrupt
        one. Pointing it at ``tmp_path`` through `_catalogue` is what makes the
        assertion about the index *answering* rather than about whichever
        kernels Abyss-W4tcher published this month.
        """
        manifest_rows = [_manifest_row(self.KV, arch="aarch64")]
        index_rows = [_index_row(self.INDEX_KV, arch="x86_64")]

        with (
            caplog.at_level("WARNING"),
            _manifest(tmp_path, manifest_rows),
            _catalogue(tmp_path, index_rows),
        ):
            selectable = _ps._selectable_profiles("x86_64")

        assert "none matching" in caplog.text
        assert "shipped with pakunoda" in caplog.text
        assert "refusing to select" not in caplog.text
        assert [p["kernel_version"] for p in selectable] == [self.INDEX_KV]
        assert all(_di.is_fetchable(p) for p in selectable)

    def test_control_a_matching_manifest_reports_nothing_and_answers_itself(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The paired control for the warning above.

        Without it, a `_selectable_profiles` that logged the message and
        consulted the index unconditionally -- the exact regression the
        cache-wins rule exists to prevent -- would satisfy the assertions
        above and nothing else in this class would notice, because the other
        tests stub `load_index_profiles` out and never see the message at all.
        Same catalogue, same call, one row moved from the index to the
        manifest: the warning must vanish and the manifest row must win.
        """
        manifest_rows = [_manifest_row(self.KV, arch="x86_64")]
        index_rows = [_index_row(self.INDEX_KV, arch="x86_64")]

        with (
            caplog.at_level("WARNING"),
            _manifest(tmp_path, manifest_rows),
            _catalogue(tmp_path, index_rows),
        ):
            selectable = _ps._selectable_profiles("x86_64")

        assert "shipped with pakunoda" not in caplog.text
        assert [p["kernel_version"] for p in selectable] == [self.KV]
        assert selectable[0]["filename"].startswith("local_")


class TestIndexRowsReachBothSelectors:
    """One seam, both passes -- the bug that made `_selectable_profiles`.

    Patching only the tiered selector would leave a dump able to get T0--T2
    candidates from the index and then nothing at all from the last-resort
    ``closest_version`` pass, which is a worse state than having no index.
    """

    def test_tiered_selection_returns_an_index_row(self, tmp_path: Path) -> None:
        kv = "5.4.0-42-generic"
        with _manifest(tmp_path, []), _catalogue(tmp_path, [_index_row(kv)]):
            selected = select_profile_from_manifest(kv, dump_arch="x86_64")

        assert selected is not None
        assert selected["kernel_version"] == kv
        assert _di.is_fetchable(selected)

    def test_closest_version_returns_an_index_row(self, tmp_path: Path) -> None:
        """A kernel line the catalogue does not carry: only this pass can answer."""
        rows = [_index_row("4.15.0-99-generic")]
        with _manifest(tmp_path, []), _catalogue(tmp_path, rows):
            tiered = select_profile_from_manifest("5.15.0-42-generic",
                                                  dump_arch="x86_64")
            closest = select_closest_profile("5.15.0-42-generic", dump_arch="x86_64")

        assert tiered is None, "no shared major.minor, so T0-T2 must decline"
        assert closest is not None
        assert closest["kernel_version"] == "4.15.0-99-generic"


class TestIndexArchSeparation:
    """The index is mostly x86_64; its 1,253 i386 rows must stay on i386."""

    KV = "4.15.0-99-generic"

    def _both_arches(self) -> list[dict[str, Any]]:
        return [
            _index_row(self.KV, arch="x86_64"),
            _index_row(self.KV, arch="x86_32"),
        ]

    @pytest.mark.parametrize(
        ("dump_arch", "expected"),
        [("x86_64", "x86_64"), ("amd64", "x86_64"), ("i386", "x86_32")],
    )
    def test_selection_never_crosses_architectures(
        self, tmp_path: Path, dump_arch: str, expected: str
    ) -> None:
        with _manifest(tmp_path, []), _catalogue(tmp_path, self._both_arches()):
            selected = select_profile_from_manifest(self.KV, dump_arch=dump_arch)

        assert selected is not None
        assert selected["arch"] == expected

    def test_closest_version_never_crosses_architectures(
        self, tmp_path: Path
    ) -> None:
        with _manifest(tmp_path, []), _catalogue(tmp_path, self._both_arches()):
            selected = select_closest_profile("2.6.26-2-686", dump_arch="i386")

        assert selected is not None
        assert selected["arch"] == "x86_32"


# ---------------------------------------------------------------------------
# The x86_32 build-flavour guard
# ---------------------------------------------------------------------------


@dataclass
class _Result:
    """The four attributes `_gate_selected_profile` reads off a result.

    A real `PipelineResult` would drag a scan in; these tests are about which
    tier was used, and an empty ``scan_results`` is the honest way to say "no
    banner anchor", which is the state all three corpus i386 images reach.
    """

    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    scan_results: list[Any] = field(default_factory=list)
    banner_bytes: bytes | None = None


def _gate(tier: str, arch_name: str, *, allow_unvalidated: bool = False) -> _Result:
    """Run the donor gate for one tier on one architecture, and return the result."""
    arch = _probeable_arch(pointer_size=4 if arch_name == "x86_32" else 8)
    arch.name = arch_name
    # The guard asks the architecture for `unsettled_build_flavour` instead of
    # testing `arch.name`, and a `MagicMock` answers an unset attribute with a
    # truthy object -- which would make every port here refuse. Take the real
    # declaration from the real architecture this case names.
    real = get_arch(arch_name)
    arch.unsettled_build_flavour = real.unsettled_build_flavour if real else None
    result = _Result()
    profile = {"filename": "Ubuntu_4.15.0-99-generic_i386.json.xz",
               "kernel_version": "4.15.0-99-generic", "arch": arch_name}
    accepted = _ps._gate_selected_profile(
        _probeable_dump(), arch,
        PakunodaConfig(allow_unvalidated_profile=allow_unvalidated),
        result, {"user_types": _donor_types(), "symbols": {}}, profile, tier, {}, 0,
    )
    result.metadata["_accepted"] = accepted
    return result


class TestI386FlavourGuard:
    """An i386 donor picked on version proximity has an unknown PAE setting.

    `FLAVOUR_CERTAIN_TIERS` already argues the point: distributions put the
    flavour in the release token, so ``exact_release`` settles it and
    ``exact_banner`` settles it a fortiori, while the two scored tiers can
    cross the boundary. The structural probe cannot stand in for this -- it
    accepts on ``verdict.accepted`` and a no-evidence verdict is an accept.
    """

    @pytest.mark.parametrize(
        "tier", [SELECTION_TIER_NEAREST_BUILD, SELECTION_TIER_CLOSEST_VERSION]
    )
    def test_scored_tier_is_refused_and_recorded(self, tier: str) -> None:
        result = _gate(tier, "x86_32")

        assert result.metadata["_accepted"] is False
        assert result.metadata["profile_refused"]["selection_tier"] == tier
        assert "profile_selected" not in result.metadata
        assert any("build flavour" in w for w in result.warnings)

    @pytest.mark.parametrize(
        "tier", [SELECTION_TIER_EXACT_BANNER, SELECTION_TIER_EXACT_RELEASE]
    )
    def test_flavour_certain_tier_is_accepted(self, tier: str) -> None:
        result = _gate(tier, "x86_32")

        assert result.metadata["_accepted"] is True
        assert "profile_refused" not in result.metadata
        assert not any("build flavour" in w for w in result.warnings)

    def test_allow_unvalidated_profile_overrides_the_refusal(self) -> None:
        result = _gate(
            SELECTION_TIER_CLOSEST_VERSION, "x86_32", allow_unvalidated=True
        )

        assert result.metadata["_accepted"] is True
        assert result.metadata["profile_selected"].endswith(".json.xz")
        assert any("build flavour" in w and "--allow-unvalidated-profile" in w
                   for w in result.warnings)

    @pytest.mark.parametrize("arch_name", ["x86_64", "aarch64"])
    def test_guard_does_not_fire_on_64_bit_ports(self, arch_name: str) -> None:
        """64-bit ports have no PAE/non-PAE split for a tier to have missed."""
        result = _gate(SELECTION_TIER_CLOSEST_VERSION, arch_name)

        assert result.metadata["_accepted"] is True
        assert "profile_refused" not in result.metadata

    def test_helper_is_silent_without_an_architecture(self) -> None:
        """An unknown architecture is not an i386 claim, so it must not refuse."""
        assert _ps._flavour_uncertain_refusal(
            None, "x.json.xz", SELECTION_TIER_CLOSEST_VERSION
        ) is None
