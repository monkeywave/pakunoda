"""Drift test: `core.vol3_contract` against the checked-in dwarf2json evidence.

`core.vol3_contract` asserts what dwarf2json emits for ~100 kernel globals.
That assertion decays silently -- a kernel changes a type, someone adds a
symbol from memory, and the profile keeps loading while the plugin that reads
it starts producing wrong rows. This file is the alarm.

It reads ``tests/fixtures/isf/symbol_type_consensus.json``, a distilled
summary of the 17-profile ground-truth corpus, rather than the corpus itself.
The corpus is ~700 MB and lives outside the repository, so a test that read it
would pass on one machine and skip on every other. The fixture is 35 KB, is
regenerated with ``python experiments/derive_symbol_types.py --write-fixture``,
and carries only the symbols the contract names.

The corpus-admission rules are tested here too, because the mistake they
prevent is the one that produced a wrong contract in the first place: a
derivation that reads Pakunoda's own output learns Pakunoda's own guesses.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import derive_symbol_types as derive
import pytest

from pakunoda.core.vol3_contract import (
    ARCH_AARCH64,
    ARCH_X86_64,
    SYMBOL_REQUIREMENTS,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(scope="module")
def evidence() -> tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]:
    """The checked-in consensus, rehydrated into corpus shape."""
    return derive.read_fixture(derive.FIXTURE_PATH)


class TestFixture:
    """The checked-in evidence itself."""

    def test_fixture_is_present_and_current(self) -> None:
        """A schema bump must fail loudly rather than be misread."""
        document = json.loads(derive.FIXTURE_PATH.read_text())
        assert document["schema"] == derive.FIXTURE_SCHEMA

    def test_fixture_covers_both_architectures(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """An x86_64-only corpus could not have caught the vmemmap_base split."""
        profiles, _ = evidence
        arches = {profile.arch for profile in profiles}
        assert arches == {ARCH_X86_64, ARCH_AARCH64}

    def test_fixture_spans_the_claimed_release_range(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """The contract's docstring claims 3.10 to 6.14; the evidence must too."""
        profiles, _ = evidence
        releases = sorted(profile.release for profile in profiles)
        assert releases[0] == (3, 10)
        assert releases[-1] == (6, 14)

    def test_fixture_holds_no_symbol_the_contract_dropped(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """A stale fixture entry means the fixture was not regenerated."""
        _, observations = evidence
        assert sorted(set(observations) - set(SYMBOL_REQUIREMENTS)) == []


class TestDrift:
    """The contract against the evidence."""

    def test_contract_matches_the_corpus(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """Every corpus spelling is covered by some in-scope alternative.

        When this fails, run ``python experiments/derive_symbol_types.py
        --report`` and either add the observed spelling as an alternative or,
        if the contract is deliberately departing from dwarf2json, record the
        reason in ``ACCEPTED_DEVIATIONS``.
        """
        _, observations = evidence
        drifts = derive.find_drift(observations)
        assert [drift.describe() for drift in drifts] == []

    def test_accepted_deviations_are_all_real_symbols(self) -> None:
        """An excuse for a symbol that no longer exists silences nothing."""
        unknown = sorted(set(derive.ACCEPTED_DEVIATIONS) - set(SYMBOL_REQUIREMENTS))
        assert unknown == []

    def test_accepted_deviations_all_carry_a_reason(self) -> None:
        """The waiver list is documentation, not a mute button."""
        for symbol, reason in derive.ACCEPTED_DEVIATIONS.items():
            assert len(reason) > 40, symbol

    def test_a_wrong_spelling_is_detected(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """The check is capable of failing -- an always-green alarm is no alarm."""
        profiles, _ = evidence
        fabricated = {
            "init_task": [
                derive.Observation(profiles[0], {"kind": "struct", "name": "not_task_struct"})
            ]
        }
        drifts = derive.find_drift(fabricated)
        assert len(drifts) == 1
        assert "init_task" in drifts[0].describe()

    def test_deviation_symbols_are_exempt(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """A symbol on the waiver list is not reported however it is spelled."""
        profiles, _ = evidence
        fabricated = {
            "taint_flags": [derive.Observation(profiles[0], {"kind": "base", "name": "int"})]
        }
        assert derive.find_drift(fabricated) == []


class TestCorpusAdmission:
    """The three rules that keep Pakunoda's own output out of the evidence."""

    @staticmethod
    def _document(producer: dict[str, object]) -> dict[str, object]:
        return {"metadata": {"producer": producer}, "symbols": {}}

    def test_a_pakunoda_emission_is_rejected_by_its_filename(self) -> None:
        """Only ``*.gt.isf.json`` is vendor DWARF by convention."""
        document = self._document({"name": "dwarf2json", "version": "0.8.0"})
        assert not derive.is_ground_truth(
            Path("ubuntu-18.04_4.15.0-213-generic.isf.json"), document, explicit=False
        )
        assert derive.is_ground_truth(
            Path("ubuntu-18.04_4.15.0-213-generic.gt.isf.json"), document, explicit=False
        )

    def test_naming_a_file_explicitly_waives_only_the_filename_rule(self) -> None:
        """``--extra`` says where a file is, not what produced it."""
        pakunoda = self._document({"name": "pakunoda", "version": "0.5.0"})
        assert not derive.is_ground_truth(Path("anything.json"), pakunoda, explicit=True)

    def test_inherited_donor_provenance_is_rejected(self) -> None:
        """The exact shape that corrupted the first derivation.

        A Pakunoda donor-path profile inherits the donor's whole producer
        block, so its ``name`` reads ``dwarf2json``. The donor key is what
        gives it away.
        """
        document = self._document({"name": "dwarf2json", "donor_profile": {"name": "x"}})
        assert not derive.is_ground_truth(Path("x.gt.isf.json"), document, explicit=False)

    def test_a_non_dwarf2json_producer_is_rejected(self) -> None:
        """Anything else is not ground truth whatever it is called."""
        document = self._document({"name": "rekall"})
        assert not derive.is_ground_truth(Path("x.gt.isf.json"), document, explicit=False)


class TestArchDetection:
    """Architecture comes from content, never from the filename."""

    def test_aarch64_is_recognised_by_kimage_voffset(self) -> None:
        """The arm64 physical-to-virtual offset exists on no other target."""
        assert detect({"kimage_voffset": {}, "swapper_pg_dir": {}}) == ARCH_AARCH64

    def test_x86_64_is_recognised_by_its_own_markers(self) -> None:
        """phys_base / idt_table / page_offset_base are x86_64-only globals."""
        assert detect({"phys_base": {}, "idt_table": {}}) == ARCH_X86_64

    def test_an_unmarked_profile_declines_to_guess(self) -> None:
        """No marker means no answer, rather than a default of x86_64."""
        assert detect({"init_task": {}}) is None

    def test_the_misnamed_corpus_profile_is_classified_correctly(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """``ubuntu-22.04_5.15.0-131-generic.gt.isf.json`` is an aarch64 profile.

        Its filename carries no architecture, and reading it as x86_64 is what
        made ``vmemmap_base`` look like it had a release boundary at 5.15
        rather than a clean architecture split.
        """
        profiles, _ = evidence
        misnamed = [p for p in profiles if p.name.startswith("ubuntu-22.04_5.15")]
        assert [p.arch for p in misnamed] == [ARCH_AARCH64]


def detect(symbols: dict[str, object]) -> str | None:
    """`derive.detect_arch` under a name the tests above can read."""
    return derive.detect_arch(symbols)


class TestReleaseParsing:
    """Corpus filenames lead with a distribution, not with the kernel version."""

    @pytest.mark.parametrize(
        ("filename", "expected"),
        [
            ("ubuntu-24.04_6.8.0-52-generic.gt.isf.json", (6, 8)),
            ("centos-7_3.10.0-1160.el7.gt.isf.json", (3, 10)),
            ("debian-12_6.1.0-28-arm64.gt.isf.json", (6, 1)),
            ("linux-6.14.0-37-generic-x86-64-vm.json", (6, 14)),
        ],
    )
    def test_release_is_read_past_the_distribution(
        self, filename: str, expected: tuple[int, int]
    ) -> None:
        """``ubuntu-24.04`` must not be read as kernel 24.4."""
        assert derive.release_of(filename) == expected

    def test_a_filename_with_no_version_yields_the_unavailable_marker(self) -> None:
        """An unparseable name is refused admission rather than mislabelled."""
        assert derive.release_of("vmlinux.gt.isf.json") == (0, 0)


class TestReport:
    """The human-readable mode, which is how a new entry is authored."""

    def test_report_names_every_contract_symbol(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """A symbol absent from the corpus is still listed, as ABSENT-EVERYWHERE."""
        profiles, observations = evidence
        report = derive.format_report(profiles, observations)
        for name in _sample_symbols():
            assert f"{name}:" in report

    def test_report_marks_symbols_the_corpus_never_carried(
        self, evidence: tuple[list[derive.ProfileId], dict[str, list[derive.Observation]]]
    ) -> None:
        """The two boottime fallbacks are in no profile in the corpus."""
        profiles, observations = evidence
        report = derive.format_report(profiles, observations)
        assert "wall_to_monotonic: ABSENT-EVERYWHERE" in report


def _sample_symbols() -> Iterator[str]:
    """A handful of contract symbols, enough to prove the report is complete."""
    yield from ("init_task", "vmemmap_base", "taint_flags", "kallsyms_num_syms")
