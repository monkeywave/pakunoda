"""Provenance stamping on the no-BTF donor-profile path.

For a pre-BTF kernel Pakunoda finds no BTF, picks a donor profile from its
harvested profile database, structurally validates it against the dump and emits
it. Emitting the donor's metadata unchanged recorded
``metadata.producer.name == "dwarf2json"``, which made the run unauditable: no
downstream gate could tell a Pakunoda selection from a human copying a
dwarf2json file into the corpus. These tests pin the stamp that fixes it, and
its counterpart on the reconstruction path.
"""

from __future__ import annotations

import hashlib
import json
import logging
import lzma
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda import __version__
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
    VOL3_PRODUCER_NAME,
    VOL3_PRODUCER_VERSION,
)
from pakunoda.generators.isf_generator import SymbolAlias
from pakunoda.generators.isf_validator import ValidationResult, validate_isf
from pakunoda.pipeline import (
    SYMBOL_ALIASES_KEY,
    SYNTHESIZED_SYMBOLS_KEY,
    Pipeline,
    PipelineResult,
    stamp_reconstructed_provenance,
)
from pakunoda.pipeline_stages.keys import (
    DONOR_PROVENANCE_KEY,
    SYNTHETIC_SYMBOL_ALIASES_KEY,
    VOL3_COMPAT_TOMBSTONES_KEY,
)
from pakunoda.pipeline_stages.provenance import stamp_selected_donor_provenance
from pakunoda.profile_selector import (
    PROFILE_FETCHED_SHA256_KEY,
    PROFILE_SELECTION_TIER_KEY,
    PROFILE_SOURCE_URL_KEY,
    SELECTION_TIER_CLOSEST_VERSION,
    SELECTION_TIER_EXACT_BANNER,
    SELECTION_TIER_EXACT_RELEASE,
    SELECTION_TIER_NEAREST_BUILD,
    SELECTION_TIER_UNKNOWN,
)
from tests.conftest import (
    banner_result,
    btf_result,
    isf,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

DONOR_FILENAME = "centos-7-3.10.0-1160.el7.x86_64.json"
DONOR_BANNER = (
    b"Linux version 3.10.0-1160.el7.x86_64 "
    b"(mockbuild@kbuilder.bsys.centos.org) #1 SMP Mon Oct 19 16:18:59 UTC 2020\n\x00"
)
DONOR_PRODUCER = {"name": "dwarf2json", "version": "0.8.0"}

#: A payload URL shaped like the ones `donor_index.upstream_url_for` derives.
DONOR_URL = (
    "https://raw.githubusercontent.com/volatilityfoundation/volatility3/"
    "master/CentOS/x86_64/" + DONOR_FILENAME
)


def _donor_isf() -> dict[str, Any]:
    """A donor ISF as dwarf2json leaves it: its own producer, nothing of ours."""
    return isf(producer=DONOR_PRODUCER)


def _selected_result(**metadata: Any) -> PipelineResult:
    """A PipelineResult as the donor path leaves it before the stamp runs."""
    result = PipelineResult()
    result.banner_bytes = DONOR_BANNER
    result.metadata["no_btf_fallback"] = True
    result.metadata["profile_selected"] = DONOR_FILENAME
    result.metadata["profile_version"] = "3.10.0-1160.el7.x86_64"
    result.metadata.update(metadata)
    return result


@pytest.fixture()
def donor_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the profile cache at a tmp dir holding a real donor file."""
    cache = tmp_path / "isf_profiles"
    cache.mkdir()
    (cache / DONOR_FILENAME).write_text(json.dumps(_donor_isf()), encoding="utf-8")
    monkeypatch.setattr("pakunoda.profile_selector.ISF_CACHE_DIR", cache)
    return cache


def _outer_producer(isf: dict[str, Any]) -> dict[str, Any]:
    """``metadata.producer`` as Volatility reads it.

    On an emitted profile this is a compatibility identity, not an authorship
    claim: several Vol3 plugins gate on ``producer.name == "dwarf2json"`` and
    refuse to run against anything else, so that is what Pakunoda declares
    there and `_producer` below is where its real identity lives.
    """
    producer: dict[str, Any] = isf["metadata"]["producer"]
    return producer


def _producer(isf: dict[str, Any]) -> dict[str, Any]:
    """Pakunoda's own nested provenance block -- name, version, mode, donor."""
    producer: dict[str, Any] = _outer_producer(isf)[PAKUNODA_PROVENANCE_KEY]
    return producer


def _provenance(isf: dict[str, Any]) -> dict[str, Any]:
    provenance: dict[str, Any] = _producer(isf)[DONOR_PROVENANCE_KEY]
    return provenance


class TestSelectedDonorProducer:
    def test_producer_name_identifies_pakunoda_not_the_donor(self, donor_cache: Path) -> None:
        """The whole point: a selected profile must not claim to be dwarf2json's."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _producer(isf)["name"] == "pakunoda"

    def test_the_donor_keeps_the_outer_producer_slot(self, donor_cache: Path) -> None:
        """WI-4: the stamp no longer displaces the donor's own producer block.

        It used to, and that is what broke `linux.malware.hidden_modules`
        against selected donors: the plugin raises unless some loaded table
        declares `producer.name == "dwarf2json"` with a version >= 0.8.0, and
        a genuine donor block already says exactly that. Overwriting it with
        our own name destroyed the only thing the plugin looks at.
        """
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _outer_producer(isf)["name"] == DONOR_PRODUCER["name"]
        assert _outer_producer(isf)["version"] == DONOR_PRODUCER["version"]

    def test_producer_version_matches_the_package(self, donor_cache: Path) -> None:
        """Same version the BTF path stamps, so the two paths are comparable."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _producer(isf)["version"] == __version__

    def test_donor_producer_is_preserved_not_discarded(self, donor_cache: Path) -> None:
        """Taking the producer slot must not destroy who built the donor."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["producer"] == DONOR_PRODUCER

    def test_a_donor_without_a_producer_leaves_no_empty_nested_key(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        del isf["metadata"]["producer"]
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert "producer" not in _provenance(isf)
        assert _producer(isf)["name"] == "pakunoda"
        # Nothing to preserve, so the compatibility identity is supplied
        # instead: an emitted profile with no producer at all fails the Vol3
        # producer gate outright.
        assert _outer_producer(isf)["name"] == VOL3_PRODUCER_NAME
        assert _outer_producer(isf)["version"] == VOL3_PRODUCER_VERSION


class TestDonorIdentity:
    def test_donor_filename_is_recorded(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["filename"] == DONOR_FILENAME

    def test_donor_sha256_is_the_hash_of_the_file_on_disk(self, donor_cache: Path) -> None:
        """A reviewer must be able to re-hash the cached artefact and agree."""
        expected = hashlib.sha256((donor_cache / DONOR_FILENAME).read_bytes()).hexdigest()
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["sha256"] == expected

    def test_compressed_donor_is_hashed_as_stored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Some cached profiles are `.json.xz`; the hash is of the stored bytes."""
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        packed = cache / f"{DONOR_FILENAME}.xz"
        with lzma.open(packed, "wt", encoding="utf-8") as handle:
            json.dump(_donor_isf(), handle)
        monkeypatch.setattr("pakunoda.profile_selector.ISF_CACHE_DIR", cache)

        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(profile_selected=packed.name), isf)
        assert _provenance(isf)["sha256"] == hashlib.sha256(packed.read_bytes()).hexdigest()

    def test_an_isf_path_donor_is_hashed_from_its_recorded_location(
        self, donor_cache: Path, tmp_path: Path
    ) -> None:
        """A harvest-manifest donor lives outside the cache; the selector
        records `profile_isf_path`, and the hash must come from that file --
        the cache lookup would miss and stamp `sha256: null` for a donor that
        exists and was loaded (observed on the first ARM64 transplant)."""
        outside = tmp_path / "harvest" / "arm64_donor.json"
        outside.parent.mkdir()
        outside.write_text(json.dumps(_donor_isf()), encoding="utf-8")

        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(
                profile_selected="arm64_donor.json",
                profile_isf_path=str(outside),
            ),
            isf,
        )
        assert _provenance(isf)["sha256"] == hashlib.sha256(outside.read_bytes()).hexdigest()

    def test_missing_donor_file_yields_a_null_hash_not_a_crash(self, donor_cache: Path) -> None:
        """The dict is still emitted, so an unhashable donor must degrade."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(profile_selected="not-in-the-cache.json"), isf
        )
        assert _provenance(isf)["sha256"] is None
        assert _provenance(isf)["filename"] == "not-in-the-cache.json"

    def test_donor_kernel_version_is_recorded(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["kernel_version"] == "3.10.0-1160.el7.x86_64"

    def test_donor_arch_is_recorded_from_selection_metadata(self, donor_cache: Path) -> None:
        """The donor's own architecture, as the selector derived it.

        An ARM64 donor under an x86-trained reviewer's eye is exactly the
        transplant provenance exists to make visible."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(profile_arch="aarch64"), isf)
        assert _provenance(isf)["arch"] == "aarch64"

    def test_a_donor_with_no_recorded_arch_reports_null(self, donor_cache: Path) -> None:
        """A manifest entry that names no architecture yields null, not a crash
        and not the dump's architecture standing in for a claim never made."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["arch"] is None


class TestProvenanceKeySet:
    """The donor block's key set as a whole, pinned in one place.

    Every other test in this module asserts one key at a time, which pins what
    each key *means* but not that the block still has it: delete a line from
    `pipeline._donor_provenance` and only the one test that reads that key
    fails, while a whole reviewer-facing field can also be dropped by a
    refactor that moves the dict and rebuilds it, and nothing here would state
    that the block got smaller. The emitted block is the auditable record of a
    transplant -- which donor file, hashed how, matched on what evidence,
    downloaded from where -- so its shape is an interface to a human reader,
    not an implementation detail.

    The assertion is deliberately an *equality*, not a subset. A key added to
    `_donor_provenance` must be added to the literal below by hand, and that is
    the point: a new field in the provenance record is a new claim made to
    whoever audits the run, and it should cost one deliberate line in a test
    that spells out the whole record rather than appearing unremarked. The
    literal is written out rather than derived from the function under test:
    a set built from `_donor_provenance`'s own return value agrees with
    whatever that function currently emits, including after a key is deleted,
    and would pin nothing at all.

    ``producer`` is conditional and so is asserted as the pair of cases that
    `stamp_selected_donor_provenance` actually produces: a donor carrying its
    own ``metadata.producer`` gets a nested copy of it, a donor carrying none
    must leave no empty key behind (the invariant
    `test_a_donor_without_a_producer_leaves_no_empty_nested_key` states for
    that one key alone).
    """

    #: Exactly what `pipeline._donor_provenance` returns, spelled out.
    ALWAYS = frozenset(
        {
            "filename",
            "sha256",
            "kernel_version",
            "arch",
            "matched_banner",
            "selection_tier",
            "source_url",
        }
    )

    def test_the_block_carries_exactly_these_keys(self, donor_cache: Path) -> None:
        with_producer = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), with_producer)

        without_producer = _donor_isf()
        del without_producer["metadata"]["producer"]
        stamp_selected_donor_provenance(_selected_result(), without_producer)

        assert set(_provenance(with_producer)) == self.ALWAYS | {"producer"}
        assert set(_provenance(without_producer)) == self.ALWAYS


class TestMatchedBanner:
    def test_matched_banner_is_the_decoded_dump_banner(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        banner = _provenance(isf)["matched_banner"]
        assert banner is not None
        assert banner.startswith("Linux version 3.10.0-1160.el7.x86_64")
        assert "\x00" not in banner
        assert not banner.endswith("\n")

    def test_absent_banner_is_null_not_an_empty_string(self, donor_cache: Path) -> None:
        result = _selected_result()
        result.banner_bytes = None
        isf = _donor_isf()
        stamp_selected_donor_provenance(result, isf)
        assert _provenance(isf)["matched_banner"] is None


class TestFetchedFromUpstream:
    """``source_url`` records a transfer, and its absence records the lack of one.

    The provenance block carries exactly one hash, of the file as it sits on
    disk, because that is the artefact a reviewer can re-fetch and re-hash. The
    hash the download computed is kept in run metadata instead and used only to
    contradict it -- see `pipeline._warn_if_fetched_hash_drifted`.
    """

    def test_a_donor_this_run_downloaded_names_where_it_came_from(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(**{PROFILE_SOURCE_URL_KEY: DONOR_URL}), isf
        )
        assert _provenance(isf)["source_url"] == DONOR_URL

    def test_a_donor_already_on_disk_names_no_url(self, donor_cache: Path) -> None:
        """Null is the claim "nobody downloaded this", not a missing value."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["source_url"] is None
        # The artefact is still identified either way.
        assert _provenance(isf)["sha256"] is not None

    def test_a_matching_fetch_hash_says_nothing(
        self, donor_cache: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        on_disk = hashlib.sha256((donor_cache / DONOR_FILENAME).read_bytes()).hexdigest()
        isf = _donor_isf()
        with caplog.at_level(logging.WARNING, logger="pakunoda.pipeline"):
            stamp_selected_donor_provenance(
                _selected_result(**{PROFILE_FETCHED_SHA256_KEY: on_disk}), isf
            )
        assert "hash changed" not in caplog.text

    def test_a_disagreeing_fetch_hash_is_reported(
        self, donor_cache: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Only one thing makes them differ: the cache was rewritten mid-run."""
        isf = _donor_isf()
        with caplog.at_level(logging.WARNING, logger="pakunoda.pipeline"):
            stamp_selected_donor_provenance(
                _selected_result(**{PROFILE_FETCHED_SHA256_KEY: "00" * 32}), isf
            )
        assert "hash changed" in caplog.text
        # The recorded hash stays the file's own, not the download's.
        assert _provenance(isf)["sha256"] != "00" * 32


class TestSelectionTier:
    """`matched_banner` is the dump's banner; the tier says what it proves.

    The selector has three tiers and only T0 compares banners, so the stamp
    names the tier that matched instead of reducing all three to a boolean.
    """

    @pytest.mark.parametrize(
        "tier",
        [
            SELECTION_TIER_EXACT_BANNER,
            SELECTION_TIER_EXACT_RELEASE,
            SELECTION_TIER_NEAREST_BUILD,
            SELECTION_TIER_CLOSEST_VERSION,
        ],
    )
    def test_the_recorded_tier_is_reported_verbatim(self, donor_cache: Path, tier: str) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(**{PROFILE_SELECTION_TIER_KEY: tier}), isf)
        assert _provenance(isf)["selection_tier"] == tier

    def test_a_release_token_match_is_not_reported_as_a_banner_match(
        self, donor_cache: Path
    ) -> None:
        """The defect this replaced: T1 claimed an exact banner match.

        A release token names dozens of package builds, and the tier never
        looks at a banner, so beside a `matched_banner` holding the *dump's*
        banner a match claim here asserted something nobody established.
        """
        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(**{PROFILE_SELECTION_TIER_KEY: SELECTION_TIER_EXACT_RELEASE}),
            isf,
        )
        provenance = _provenance(isf)
        assert provenance["selection_tier"] != SELECTION_TIER_EXACT_BANNER
        assert provenance["matched_banner"] is not None

    def test_an_unrecorded_tier_claims_nothing(self, donor_cache: Path) -> None:
        """No tier in the metadata is the one case where nothing may be claimed."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _provenance(isf)["selection_tier"] == SELECTION_TIER_UNKNOWN

    def test_a_non_string_tier_degrades_to_unknown(self, donor_cache: Path) -> None:
        """Metadata is an untyped dict, so a junk value must not be echoed out."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(**{PROFILE_SELECTION_TIER_KEY: 0}), isf)
        assert _provenance(isf)["selection_tier"] == SELECTION_TIER_UNKNOWN

    def test_best_effort_selection_does_not_claim_an_exact_match(self, donor_cache: Path) -> None:
        """`no_btf_best_effort_fallback` relaxes version matching."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(
                best_effort=True,
                **{PROFILE_SELECTION_TIER_KEY: SELECTION_TIER_CLOSEST_VERSION},
            ),
            isf,
        )
        assert _provenance(isf)["selection_tier"] == SELECTION_TIER_CLOSEST_VERSION
        assert _provenance(isf)["selection_tier"] != SELECTION_TIER_EXACT_BANNER

    def test_no_boolean_conflates_the_tiers(self, donor_cache: Path) -> None:
        """The replaced field must be gone, not merely joined by the tier."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert "exact_banner_match" not in _provenance(isf)


class TestProfileMode:
    def test_selected_path_reports_the_selected_mode(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _producer(isf)[PROFILE_MODE_KEY] == PROFILE_MODE_SELECTED

    def test_reconstructed_path_reports_the_reconstructed_mode(self) -> None:
        isf = _donor_isf()
        isf["metadata"]["producer"] = {"name": "pakunoda", "version": __version__}
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert _producer(isf)[PROFILE_MODE_KEY] == PROFILE_MODE_RECONSTRUCTED

    def test_the_two_modes_are_distinguishable(self, donor_cache: Path) -> None:
        """The field is only useful if the two paths disagree on its value."""
        assert PROFILE_MODE_SELECTED != PROFILE_MODE_RECONSTRUCTED

        selected = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), selected)
        reconstructed = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), reconstructed)

        assert _producer(selected)[PROFILE_MODE_KEY] != _producer(reconstructed)[PROFILE_MODE_KEY]

    def test_reconstruction_stamp_keeps_the_existing_producer_identity(self) -> None:
        """The stamp records a mode; it never rewrites the outer identity."""
        isf = _donor_isf()
        isf["metadata"]["producer"] = {"name": VOL3_PRODUCER_NAME, "version": "0.3.0"}
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert _outer_producer(isf)["name"] == VOL3_PRODUCER_NAME
        assert _outer_producer(isf)["version"] == "0.3.0"

    def test_reconstruction_stamp_tolerates_a_missing_producer(self) -> None:
        """A bare dict gets the full block, compatibility identity included.

        Every real reconstruction path builds its ISF through
        `TypeStore.to_isf_dict`, which already carries `producer_metadata()`.
        This covers the caller that does not, and the invariant is that such a
        caller still ends up with a profile Volatility will accept.
        """
        isf: dict[str, Any] = {"metadata": {"format": "6.2.0"}}
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert _outer_producer(isf)["name"] == VOL3_PRODUCER_NAME
        assert _outer_producer(isf)["version"] == VOL3_PRODUCER_VERSION
        assert _producer(isf)[PROFILE_MODE_KEY] == PROFILE_MODE_RECONSTRUCTED
        assert _producer(isf)["name"] == "pakunoda"

    def test_donor_mode_is_not_reported_as_a_reconstruction(self, donor_cache: Path) -> None:
        """The selected stamp overwrites, so a re-stamp cannot leave both."""
        isf = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        stamp_selected_donor_provenance(_selected_result(), isf)
        assert _producer(isf)[PROFILE_MODE_KEY] == PROFILE_MODE_SELECTED


class TestSchemaConformance:
    """ISF 6.2.0 closes `metadata` but leaves `metadata.producer` open.

    `element_metadata` declares `additionalProperties: false`, so provenance
    beside `producer` would make every stamped profile fail schema validation.
    `metadata_producer` declares no such restriction, which is why the stamp
    nests everything inside it.
    """

    def test_a_stamped_donor_profile_still_passes_the_schema(self, donor_cache: Path) -> None:
        isf = _donor_isf()
        stamp_selected_donor_provenance(_selected_result(), isf)
        errors = validate_isf(isf, check_schema=True).errors
        assert not [e for e in errors if "schema" in e.lower()]

    def test_a_stamped_reconstruction_still_passes_the_schema(self) -> None:
        isf = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        errors = validate_isf(isf, check_schema=True).errors
        assert not [e for e in errors if "schema" in e.lower()]


class TestPipelineWiring:
    """The stamp is worthless if `_execute` does not reach it.

    Covers the call site, not the helper: `no_btf_fallback` is mocked so the
    donor ISF arrives exactly as the real fallback would hand it over.
    """

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_emitted_donor_isf_carries_the_stamp(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
        donor_cache: Path,
    ) -> None:
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [
            banner_result(version="3.10.0-1160.el7.x86_64")
        ]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []

        def _fallback(
            _dump: Any,
            _arch: Any,
            _config: Any,
            result: PipelineResult,
            **_kw: Any,
        ) -> dict[str, Any]:
            result.metadata["profile_selected"] = DONOR_FILENAME
            result.metadata["profile_version"] = "3.10.0-1160.el7.x86_64"
            return _donor_isf()

        mock_no_btf_fallback.side_effect = _fallback

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert result.isf_json is not None
        producer = _producer(result.isf_json)
        assert producer["name"] == "pakunoda"
        assert producer[PROFILE_MODE_KEY] == PROFILE_MODE_SELECTED
        provenance = producer[DONOR_PROVENANCE_KEY]
        assert provenance["filename"] == DONOR_FILENAME
        assert provenance["sha256"] is not None
        assert provenance["producer"] == DONOR_PRODUCER

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_btf_path_reports_a_reconstruction_not_a_selection(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """Without the counterpart stamp, an absent mode key would be ambiguous."""
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = mock_type_store()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        producer = _producer(result.isf_json)
        assert producer[PROFILE_MODE_KEY] == PROFILE_MODE_RECONSTRUCTED
        assert DONOR_PROVENANCE_KEY not in producer


class TestSyntheticSymbolAliasesAreStamped:
    """R166's second half: a synthetic *name* has to be declared, not smuggled.

    `tk_core` is emitted as an alias of `timekeeper_data` on 6.17+, where the
    kernel turned the name into a CPP macro. A profile stating an address under
    a name the kernel no longer has must say so, and say on what grounds.
    """

    ALIAS = {
        "alias": "tk_core",
        "source": "timekeeper_data",
        "address": "0xffffffff84501700",
        "justification": "timekeeper_ids.TIMEKEEPER_CORE == 0, sizeof(tk_data) == 576",
    }

    def _stamped(self) -> dict[str, Any]:
        isf = _donor_isf()
        result = PipelineResult(metadata={SYNTHETIC_SYMBOL_ALIASES_KEY: [self.ALIAS]})
        stamp_reconstructed_provenance(result, isf)
        return isf

    def test_the_record_reaches_the_pakunoda_block(self) -> None:
        assert _producer(self._stamped())[SYNTHETIC_SYMBOL_ALIASES_KEY] == [self.ALIAS]

    def test_a_run_that_proved_none_stamps_no_key(self) -> None:
        """Absence means none were proved, never "there were none to prove"."""
        isf = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in _producer(isf)

    def test_an_empty_list_stamps_no_key(self) -> None:
        """The publisher only writes a non-empty list; a stray empty one is absence."""
        isf = _donor_isf()
        stamp_reconstructed_provenance(
            PipelineResult(metadata={SYNTHETIC_SYMBOL_ALIASES_KEY: []}), isf
        )
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in _producer(isf)

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_btf_leg_publishes_no_key_when_it_proved_nothing(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """The counterpart of the test below: absence is published as absence.

        The stamp already refuses an empty list, but that only holds if the
        *publisher* never writes one. A 6.16 dump proves no alias, and its
        `metadata` must then carry no key rather than an empty list -- which
        would read as "the emitter considered aliases and found none applied".
        """
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = mock_type_store()
        # An unconfigured `MagicMock` attribute is truthy *and* iterates empty,
        # so a mocked run that leaves `symbol_aliases` alone takes the emitting
        # branch and writes `[]` -- masking the very branch under test. Pinned
        # here so a future reader does not drop the explicit `()` below.
        assert mock_isf_generator.return_value.symbol_aliases
        assert list(mock_isf_generator.return_value.symbol_aliases) == []
        mock_isf_generator.return_value.symbol_aliases = ()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in result.metadata
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in _producer(result.isf_json)

    def test_aliasing_is_not_filed_under_its_two_neighbours(self) -> None:
        """Three claims: a re-derived address, a declared alias, a proved one."""
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in (
            SYNTHESIZED_SYMBOLS_KEY,
            SYMBOL_ALIASES_KEY,
        )
        assert SYNTHESIZED_SYMBOLS_KEY not in _producer(self._stamped())
        assert SYMBOL_ALIASES_KEY not in _producer(self._stamped())

    def test_the_stamp_still_passes_the_schema(self) -> None:
        """`metadata.producer` is the open slot; everything nests inside it."""
        errors = validate_isf(self._stamped(), check_schema=True).errors
        assert not [e for e in errors if "schema" in e.lower()]

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_btf_leg_publishes_what_the_emitter_proved(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """The emitter's record has to survive the trip to both outputs.

        ``extract --json`` dumps `PipelineResult.metadata` and the stamp reads
        the same key, so one publication feeds both.
        """
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = mock_type_store()
        mock_isf_generator.return_value.symbol_aliases = (
            SymbolAlias(
                "tk_core",
                "timekeeper_data",
                "tk_data",
                0xFFFFFFFF84501700,
                "because",
            ),
        )
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert result.metadata[SYNTHETIC_SYMBOL_ALIASES_KEY] == [
            {
                "alias": "tk_core",
                "source": "timekeeper_data",
                "address": "0xffffffff84501700",
                "justification": "because",
            }
        ]
        assert (
            _producer(result.isf_json)[SYNTHETIC_SYMBOL_ALIASES_KEY]
            == (result.metadata[SYNTHETIC_SYMBOL_ALIASES_KEY])
        )


class TestVol3CompatTombstonesAreStamped:
    """A size-0 stand-in the kernel never defined has to be declared, not smuggled.

    On a ``CONFIG_KALLSYMS=n`` kernel `ISFGenerator` emits ``module_sect_attr``
    as a tombstone so pinned pip Volatility 2.27.0 constructs the symbol table.
    """

    RECORD = {"module_sect_attr": "absent from this kernel"}

    def test_the_record_reaches_the_pakunoda_block(self) -> None:
        isf = _donor_isf()
        stamp_reconstructed_provenance(
            PipelineResult(metadata={VOL3_COMPAT_TOMBSTONES_KEY: self.RECORD}), isf
        )
        assert _producer(isf)[VOL3_COMPAT_TOMBSTONES_KEY] == self.RECORD

    def test_a_run_that_tombstoned_nothing_stamps_no_key(self) -> None:
        isf = _donor_isf()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert VOL3_COMPAT_TOMBSTONES_KEY not in _producer(isf)

    def test_a_selected_donor_does_not_inherit_another_legs_record(self) -> None:
        """A BTF leg that published tombstones and fell through emitted nothing."""
        isf = _donor_isf()
        stamp_selected_donor_provenance(
            _selected_result(**{VOL3_COMPAT_TOMBSTONES_KEY: self.RECORD}), isf
        )
        assert VOL3_COMPAT_TOMBSTONES_KEY not in _producer(isf)

    def test_it_is_not_filed_under_the_synthetic_alias_key(self) -> None:
        assert VOL3_COMPAT_TOMBSTONES_KEY != SYNTHETIC_SYMBOL_ALIASES_KEY

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_btf_leg_publishes_what_the_emitter_tombstoned(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = mock_type_store()
        mock_isf_generator.return_value.symbol_aliases = ()
        mock_isf_generator.return_value.vol3_compat_tombstones = dict(self.RECORD)
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert result.metadata[VOL3_COMPAT_TOMBSTONES_KEY] == self.RECORD
        assert _producer(result.isf_json)[VOL3_COMPAT_TOMBSTONES_KEY] == self.RECORD

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_an_unconfigured_mock_generator_publishes_no_key(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """Absence is published as absence, even through a truthy `MagicMock`."""
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = mock_type_store()
        mock_isf_generator.return_value.symbol_aliases = ()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert VOL3_COMPAT_TOMBSTONES_KEY not in result.metadata


class TestStampRunRecord:
    """`_stamp_run_record`: copies a non-empty run record, never removes one."""

    @pytest.mark.parametrize("key", [SYNTHETIC_SYMBOL_ALIASES_KEY, VOL3_COMPAT_TOMBSTONES_KEY])
    def test_copies_a_published_record(self, key: str) -> None:
        from pakunoda.pipeline_stages.provenance import _stamp_run_record

        result = PipelineResult()
        result.metadata[key] = {"a": 1}
        block: dict[str, Any] = {}
        _stamp_run_record(result, block, key)
        assert block == {key: {"a": 1}}

    @pytest.mark.parametrize("record", [None, {}, []])
    def test_absent_or_empty_writes_nothing_and_keeps_existing(self, record: Any) -> None:
        from pakunoda.pipeline_stages.provenance import _stamp_run_record

        result = PipelineResult()
        if record is not None:
            result.metadata[SYNTHETIC_SYMBOL_ALIASES_KEY] = record
        block: dict[str, Any] = {SYNTHETIC_SYMBOL_ALIASES_KEY: "donor's"}
        _stamp_run_record(result, block, SYNTHETIC_SYMBOL_ALIASES_KEY)
        assert block == {SYNTHETIC_SYMBOL_ALIASES_KEY: "donor's"}
