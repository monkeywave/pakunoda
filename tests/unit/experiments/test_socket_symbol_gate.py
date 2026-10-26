"""The corpus reproduction gate, as a check that actually runs.

`experiments/socket_symbol_gate.py` holds the memory-content recovery of
``socket_file_ops``, ``sockfs_dentry_operations`` and ``net_namespace_list`` to
one premise: a mechanism that cannot reproduce kallsyms' own answer on the
dumps where kallsyms already knows it has no business being trusted on the dump
where it does not. It ran, and it passed with zero disagreements.

It was not, however, a gate. It is a standalone script over ~130 GB of dumps
that no one re-runs, CI selects ``-m "not real_dump and not slow"``, and the
dumps themselves ship via Zenodo rather than git -- so an edit to
`recovery/fingerprints.py` could break corpus-wide reproduction and nothing
would notice. Roadmap R24(a).

This closes that at the only cost a clone can pay: the committed artifact is
the evidence, and these tests are what make regressing it loud. Re-running the
script rewrites `socket_symbol_gate.json`; if any dump then does *worse* than
`socket_symbol_gate_expected.json` records, the suite fails until someone
accounts for it. What is being defended is the deliberateness, not the file —
a silently regressed artifact reads exactly like a good one.

`classify_symbol` is unit-tested here directly, because it is where R24(c)
lives and because the artifact cannot demonstrate the buckets it does not
currently contain.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from socket_symbol_gate import (
    DEFAULT_EXPECTED_OUTPUT,
    DEFAULT_OUTPUT,
    GATE_FAILURE_KEYS,
    GATED_SYMBOLS,
    TRACKED_SYMBOLS,
    build_expectations,
    classify_symbol,
    gate_failures,
    write_expectations,
)

#: Buckets in which the recovery produced an address it did not itself supply,
#: agreeing with one it had to match. Only these are evidence of anything.
_REPRODUCING = "reproduced"

#: Verdicts ordered worst to best. A dump moving *down* this list is the
#: regression the corpus check exists to catch; moving up is an improvement and
#: must not fail. `still_missing` sits above `not_attempted` because a recovery
#: that ran and found nothing has at least reported on the dump.
_QUALITY_ORDER = (
    "not_attempted",
    "DISAGREED",
    "still_missing",
    "abstained",
    "recovered_new",
    "reproduced",
)


@pytest.fixture(scope="module")
def artifact() -> dict[str, Any]:
    """The committed result of the last corpus run."""
    return json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    """The committed statement of what that run is supposed to say."""
    return json.loads(DEFAULT_EXPECTED_OUTPUT.read_text(encoding="utf-8"))


class TestClassifySymbol:
    """The five buckets, and the two distinctions R24(c) added.

    Both added distinctions are about *absence of evidence being reported as
    evidence*: an address that agrees because the merge copied it, and a
    recovery that never ran being counted as one that looked and declined.
    """

    def test_agreement_with_kallsyms_is_a_reproduction(self) -> None:
        assert classify_symbol(0x1000, 0x1000, recovery_ran=True) == "reproduced"

    def test_disagreement_with_kallsyms_fails(self) -> None:
        assert classify_symbol(0x1000, 0x2000, recovery_ran=True) == "DISAGREED"

    def test_kallsyms_had_nothing_is_not_a_reproduction(self) -> None:
        """R24(c). This is the bucket the emitted table could not express.

        Reading the emitted profile, this dump shows the recovery's own address
        under the symbol's name -- because the merge put it there -- so the
        comparison agreed with itself. It is a new recovery, not a reproduced
        one, and it carries no evidence that the mechanism is right.
        """
        assert classify_symbol(None, 0x1000, recovery_ran=True) == "recovered_new"

    def test_no_answer_where_kallsyms_had_one_is_an_abstention(self) -> None:
        assert classify_symbol(0x1000, None, recovery_ran=True) == "abstained"

    def test_no_answer_from_either_half_is_still_missing(self) -> None:
        assert classify_symbol(None, None, recovery_ran=True) == "still_missing"

    @pytest.mark.parametrize(
        ("kallsyms", "synthesized"),
        [(None, None), (0x1000, None), (0x1000, 0x1000), (None, 0x1000)],
    )
    def test_a_recovery_that_never_ran_is_not_an_abstention(
        self,
        kallsyms: int | None,
        synthesized: int | None,
    ) -> None:
        """ "Looked and declined" and "never looked" are different findings.

        A dump with no BTF and no ``init_task`` anchor never enters the
        synthesis block at all, and used to land in ``abstained`` -- which
        asserts the recovery examined the dump and refused it.
        """
        assert (
            classify_symbol(
                kallsyms,
                synthesized,
                recovery_ran=False,
            )
            == "not_attempted"
        )


class TestGateOutcome:
    """Zero disagreements, corpus-wide. The premise itself."""

    def test_no_gated_symbol_disagreed_with_kallsyms(
        self,
        artifact: dict[str, Any],
    ) -> None:
        assert artifact["summary"]["disagreed"] == []

    def test_no_recovered_value_contradicts_ground_truth(
        self,
        artifact: dict[str, Any],
    ) -> None:
        assert artifact["summary"]["gt_mismatches"] == []

    def test_every_dump_was_measured(self, artifact: dict[str, Any]) -> None:
        """A dump the gate could not run is not a dump the gate cleared."""
        assert artifact["summary"]["errored_dumps"] == []

    def test_the_pipeline_agrees_with_the_scripts_own_verdict(
        self,
        artifact: dict[str, Any],
    ) -> None:
        """`find_base_disagreements` is computed inside the pipeline, from the
        same two halves, and must reach the same conclusion on every dump."""
        assert artifact["summary"]["cross_check_failures"] == []

    def test_the_gated_set_is_exactly_what_the_expectation_pins(
        self,
        artifact: dict[str, Any],
        expected: dict[str, Any],
    ) -> None:
        """Narrowing the gated set would pass every test above vacuously.

        Named for the property rather than its members: the set was the three
        symbols ``sockstat`` fetches until ``module_kset`` joined it, which
        ``check_modules`` needs and ``sockstat`` never touches, and a test whose
        name enumerates its own fixture goes stale the first time the fixture
        grows. The floor in ``min_reproduced`` is per-symbol for the same
        reason -- ``module_kset``'s denominator is the dumps a verified
        page-table walk can be built for, not the whole corpus, so its number is
        not comparable to the others'.
        """
        assert artifact["symbols_gated"] == expected["symbols_gated"]
        assert list(GATED_SYMBOLS) == expected["symbols_gated"]

    def test_no_gated_symbol_has_a_disagreement_in_its_counts(
        self,
        artifact: dict[str, Any],
    ) -> None:
        """Belt and braces against `disagreed` being assembled wrongly."""
        for name in GATED_SYMBOLS:
            counts = artifact["summary"]["counts_by_symbol"][name]
            assert counts.get("DISAGREED", 0) == 0, name


class TestGateHasBite:
    """Passing by declining to answer is not passing.

    Every assertion above is satisfied by a gate that abstains on all twenty
    dumps, which is exactly the failure mode a broken `fingerprints.py` would
    produce. These pin the evidence the gate is supposed to have.
    """

    def test_the_reproduction_count_has_not_fallen(
        self,
        artifact: dict[str, Any],
        expected: dict[str, Any],
    ) -> None:
        for name in GATED_SYMBOLS:
            actual = artifact["summary"]["counts_by_symbol"][name].get(
                _REPRODUCING,
                0,
            )
            assert actual >= expected["min_reproduced"][name], name

    def test_the_init_task_anchor_agrees_with_kallsyms(
        self,
        artifact: dict[str, Any],
    ) -> None:
        """R25. Everything else is positioned by this one address.

        A wrong anchor does not announce itself: on the five dumps that had
        one, the only visible symptom was three unrelated recoveries abstaining
        while their mechanisms were perfectly sound and simply reading the
        wrong bytes. Where kallsyms carries `init_task`, the synthesized value
        must reproduce it exactly.
        """
        assert artifact["summary"]["init_task_anchor_disagreements"] == []

    def test_no_synthesizable_symbol_goes_missing_in_silence(
        self,
        artifact: dict[str, Any],
    ) -> None:
        """R26, and deliberately wider than `TRACKED_SYMBOLS`.

        The abstention check below covers the four symbols this gate reports
        on, which are mostly the ones that already knew how to refuse -- so on
        its own it passes vacuously for `init_files`, `init_mm`,
        `swapper_pg_dir` and `init_net`, the four that could not. This asserts
        the property over everything the synthesis can produce.
        """
        assert artifact["summary"]["unexplained_absences"] == {}

    def test_every_abstention_states_its_cause(
        self,
        artifact: dict[str, Any],
    ) -> None:
        """R24(b). An abstention with no recorded reason is unexplainable.

        A ``None`` here means a refusal path exists that does not report
        through the refusal reporter, which is how seven went unexplained.
        """
        assert artifact["summary"]["abstentions_without_recorded_cause"] == []


class TestCorpusHasNotDrifted:
    """The per-dump table, pinned by direction rather than by equality.

    Equality was the first instinct and it is the wrong one: adding a 21st dump
    to the Zenodo corpus would fail before it had demonstrated anything wrong,
    and the remedy would be `--write-expected` — training the maintainer to
    regenerate on red, which is precisely how a gate gets hollowed out. So a
    dump may join freely and may improve freely; what it may not do is get
    worse. Every regression this file exists to catch is a move *down*
    `_QUALITY_ORDER`, and `min_reproduced` above catches aggregate erosion.
    """

    def test_no_expected_dump_went_missing(
        self,
        artifact: dict[str, Any],
        expected: dict[str, Any],
    ) -> None:
        """Dropping a dump from the corpus must not be how the gate goes green."""
        assert not set(expected["classifications"]) - set(artifact["dumps"])

    def test_no_dump_moved_to_a_worse_verdict(
        self,
        artifact: dict[str, Any],
        expected: dict[str, Any],
    ) -> None:
        actual = build_expectations(artifact)["classifications"]
        regressions = [
            f"{dump_id}/{name}: {was} -> {now}"
            for dump_id, symbols in expected["classifications"].items()
            for name, was in symbols.items()
            if (now := actual[dump_id][name]) != was
            and _QUALITY_ORDER.index(now) < _QUALITY_ORDER.index(was)
        ]
        assert regressions == []

    def test_the_expectation_covers_every_tracked_symbol(
        self,
        expected: dict[str, Any],
    ) -> None:
        """A thinned expectation file would make the check above vacuous."""
        for symbols in expected["classifications"].values():
            assert set(symbols) == set(TRACKED_SYMBOLS)


class TestExpectationsCannotEnshrineARegression:
    """`--write-expected` must refuse a run the gate would call failing.

    Regenerating expectations from one's own regression makes the gate pass
    forever and mean nothing, and it is the natural reflex after a red test.
    The refusal used to cover only two of the failure axes: it checked
    `disagreed` and `errored_dumps` while the exit code also failed on
    `gt_mismatches`, so a run where kallsyms and the recovery agreed with each
    other but *both* disagreed with ground truth exited non-zero and still
    rewrote the file it was being judged against.
    """

    @staticmethod
    def _clean_summary() -> dict[str, Any]:
        summary: dict[str, Any] = {key: [] for key in GATE_FAILURE_KEYS}
        summary["unexplained_absences"] = {}
        summary["modules_disagreed"] = []
        return summary

    def test_a_clean_run_is_not_a_failure(self) -> None:
        assert gate_failures(self._clean_summary()) == {}

    @pytest.mark.parametrize("axis", GATE_FAILURE_KEYS)
    def test_every_failure_axis_refuses(self, axis: str, tmp_path: Any) -> None:
        summary = self._clean_summary()
        summary[axis] = ["some-dump/some-symbol"]
        report = {
            "summary": summary,
            "symbols_gated": list(GATED_SYMBOLS),
            "dumps": {},
        }
        target = tmp_path / "expected.json"
        with pytest.raises(SystemExit):
            write_expectations(report, target)
        assert not target.exists(), "a refused run must not leave a file behind"

    def test_unexplained_absences_also_refuses(self, tmp_path: Any) -> None:
        """It is a dict rather than a list, so it needs its own check."""
        summary = self._clean_summary()
        summary["unexplained_absences"] = {"some-dump": ["init_mm"]}
        target = tmp_path / "expected.json"
        with pytest.raises(SystemExit):
            write_expectations(
                {"summary": summary, "symbols_gated": [], "dumps": {}},
                target,
            )
        assert not target.exists()
