"""Unit tests for experiments/verdict_vs_outcome.py.

Every fixture here is synthetic. The real corpus is 21 dumps of multi-megabyte
ISFs and running the join against it is the script's job, not a unit test's:
these tests pin the arithmetic and the exclusion rules so a corpus change can
never quietly redefine them.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

_MODULE_PATH = Path(__file__).resolve().parents[3] / "experiments" / "verdict_vs_outcome.py"


def _load_module():
    """Load experiments/verdict_vs_outcome.py as a module (not on sys.path)."""
    spec = importlib.util.spec_from_file_location("pakunoda_verdict_vs_outcome", _MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["pakunoda_verdict_vs_outcome"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vvo():  # noqa: D401
    return _load_module()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run(row_count: int, returncode: int, status: str, plugin: str = "linux.pslist.PsList"):
    return {
        "plugin": plugin,
        "row_count": row_count,
        "returncode": returncode,
        "status": status,
        "stderr": "",
        "elapsed_s": 1.0,
    }


def _observation(
    vvo,
    verdict: str,
    produced: bool,
    *,
    clean_empty: bool = False,
    dump_id: str = "d1",
    plugin: str = "linux.pslist.PsList",
):
    return vvo.Observation(
        dump_id=dump_id,
        plugin=plugin,
        verdict=verdict,
        status="ok" if produced else "crash",
        row_count=7 if produced else 0,
        returncode=0 if produced or clean_empty else 1,
        produced_rows=produced,
        clean_empty=clean_empty,
        reason="",
        missing=("symbol _text: typed void",),
    )


def _isf(producer: str = "pakunoda") -> dict[str, Any]:
    """A minimal ISF that document_plugin_readiness will accept as input."""
    return {
        "metadata": {"producer": {"name": producer, "version": "0.1"}},
        "base_types": {},
        "user_types": {},
        "symbols": {},
        "enums": {},
    }


def _write_run(root: Path, name: str, results: list[dict[str, Any]], timestamp: str) -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    payload = {"timestamp": timestamp, "num_dumps": len(results), "plugins": [], "results": results}
    (directory / "plugin_coverage.json").write_text(json.dumps(payload), encoding="utf-8")
    return directory


def _result(
    tmp_path: Path,
    dump_id: str,
    *,
    suffix: str = ".isf.json",
    producer: str = "pakunoda",
    write: bool = True,
) -> dict[str, Any]:
    isf_path = tmp_path / f"{dump_id}{suffix}"
    if write:
        isf_path.write_text(json.dumps(_isf(producer)), encoding="utf-8")
    return {
        "dump_id": dump_id,
        "dump_path": str(tmp_path / f"{dump_id}.lime"),
        "architecture": "x86_64",
        "kernel_version": "6.1.0",
        "isf_path": str(isf_path),
        "plugin_runs": [_run(3, 0, "ok")],
    }


# ---------------------------------------------------------------------------
# Outcome predicate
# ---------------------------------------------------------------------------


class TestOutcomePredicate:
    """produced_rows is the single auditable definition of the binary outcome."""

    def test_clean_run_with_rows_produced_rows(self, vvo):
        assert vvo.produced_rows(_run(116, 0, "ok")) is True

    def test_crash_did_not_produce_rows(self, vvo):
        assert vvo.produced_rows(_run(0, 1, "crash")) is False

    def test_nonzero_rows_with_nonzero_exit_does_not_count(self, vvo):
        """A partial dump before a crash is not 'the plugin worked'."""
        assert vvo.produced_rows(_run(5, 1, "crash")) is False

    def test_clean_empty_is_not_produced_rows(self, vvo):
        assert vvo.produced_rows(_run(0, 0, "empty")) is False

    def test_clean_empty_is_its_own_case(self, vvo):
        assert vvo.ran_clean_but_empty(_run(0, 0, "empty")) is True
        assert vvo.ran_clean_but_empty(_run(0, 1, "crash")) is False
        assert vvo.ran_clean_but_empty(_run(3, 0, "ok")) is False

    def test_missing_fields_default_to_failure(self, vvo):
        assert vvo.produced_rows({}) is False
        assert vvo.ran_clean_but_empty({}) is False


# ---------------------------------------------------------------------------
# Confusion matrix
# ---------------------------------------------------------------------------


class TestConfusionMatrix:
    def test_every_verdict_gets_a_row_even_when_unused(self, vvo):
        matrix = vvo.confusion_matrix([])
        assert set(matrix) == {"not_applicable", "ready", "degraded", "broken"}
        assert all(row["total"] == 0 for row in matrix.values())

    def test_counts_split_by_outcome(self, vvo):
        observations = [
            _observation(vvo, "ready", True),
            _observation(vvo, "ready", True),
            _observation(vvo, "ready", False),
            _observation(vvo, "broken", True),
            _observation(vvo, "broken", False),
            _observation(vvo, "degraded", False, clean_empty=True),
        ]
        matrix = vvo.confusion_matrix(observations)
        assert matrix["ready"] == {"produced_rows": 2, "no_rows": 1, "clean_empty": 0, "total": 3}
        assert matrix["broken"] == {"produced_rows": 1, "no_rows": 1, "clean_empty": 0, "total": 2}
        assert matrix["degraded"]["clean_empty"] == 1
        assert matrix["degraded"]["no_rows"] == 1

    def test_not_applicable_kept_out_of_the_scored_rows(self, vvo):
        observations = [
            _observation(vvo, "not_applicable", False),
            _observation(vvo, "ready", True),
        ]
        matrix = vvo.confusion_matrix(observations)
        assert matrix["not_applicable"]["total"] == 1
        scores = vvo.predictor_scores(observations, vvo.Verdict.READY, predicts_rows=True)
        assert scores["actual_positives"] == 1, "NOT_APPLICABLE must not enter the denominator"


class TestPredictorScores:
    def test_broken_predicting_no_rows(self, vvo):
        observations = [
            _observation(vvo, "broken", False),  # true positive
            _observation(vvo, "broken", True),  # false positive
            _observation(vvo, "broken", True),  # false positive
            _observation(vvo, "ready", False),  # false negative
        ]
        scores = vvo.predictor_scores(observations, vvo.Verdict.BROKEN, predicts_rows=False)
        assert scores["true_positives"] == 1
        assert scores["false_positives"] == 2
        assert scores["false_negatives"] == 1
        assert scores["precision"] == pytest.approx(1 / 3)
        assert scores["recall"] == pytest.approx(1 / 2)

    def test_ready_predicting_rows(self, vvo):
        observations = [
            _observation(vvo, "ready", True),
            _observation(vvo, "ready", False),
            _observation(vvo, "broken", True),
        ]
        scores = vvo.predictor_scores(observations, vvo.Verdict.READY, predicts_rows=True)
        assert (scores["true_positives"], scores["false_positives"]) == (1, 1)
        assert scores["false_negatives"] == 1
        assert scores["precision"] == pytest.approx(0.5)
        assert scores["recall"] == pytest.approx(0.5)

    def test_empty_input_yields_zero_not_a_division_error(self, vvo):
        scores = vvo.predictor_scores([], vvo.Verdict.BROKEN, predicts_rows=False)
        assert scores["precision"] == 0.0
        assert scores["recall"] == 0.0


# ---------------------------------------------------------------------------
# Disagreements
# ---------------------------------------------------------------------------


class TestDisagreements:
    def test_broken_that_ran_is_a_disagreement(self, vvo):
        obs = _observation(vvo, "broken", True)
        assert obs.disagrees is True
        assert obs.disagreement_kind == "broken_but_ran"

    def test_ready_that_produced_nothing_is_a_disagreement(self, vvo):
        obs = _observation(vvo, "ready", False)
        assert obs.disagrees is True
        assert obs.disagreement_kind == "expected_rows_but_none"

    def test_degraded_is_not_a_failure_prediction(self, vvo):
        """DEGRADED asserts reduced fidelity, so no rows still contradicts it."""
        assert _observation(vvo, "degraded", False).disagrees is True
        assert _observation(vvo, "degraded", True).disagrees is False

    def test_not_applicable_never_disagrees(self, vvo):
        assert _observation(vvo, "not_applicable", False).disagrees is False
        assert _observation(vvo, "not_applicable", True).disagreement_kind == ""

    def test_listing_names_each_cell_with_its_evidence(self, vvo):
        listed = vvo.disagreements(
            [
                _observation(vvo, "broken", True, dump_id="alma-8", plugin="linux.lsmod.Lsmod"),
                _observation(vvo, "ready", True),
            ]
        )
        assert len(listed) == 1
        assert listed[0]["dump_id"] == "alma-8"
        assert listed[0]["plugin"] == "linux.lsmod.Lsmod"
        assert listed[0]["kind"] == "broken_but_ran"
        assert listed[0]["missing"] == ["symbol _text: typed void"]


# ---------------------------------------------------------------------------
# Run discovery and selection
# ---------------------------------------------------------------------------


class TestRunSelection:
    @pytest.fixture
    def coverage_root(self, vvo, tmp_path):
        root = tmp_path / "coverage"
        root.mkdir()
        _write_run(root, "pak_old", [_result(tmp_path, "d1")], "2026-05-01T00:00:00+00:00")
        _write_run(root, "pak_new", [_result(tmp_path, "d2")], "2026-05-18T00:00:00+00:00")
        _write_run(
            root,
            "gt_run",
            [_result(tmp_path, "d3", suffix=".gt.isf.json", producer="dwarf2json")],
            "2026-05-02T00:00:00+00:00",
        )
        (root / "no_report").mkdir()
        return root

    def test_discovery_reports_directories_without_a_report(self, vvo, coverage_root):
        candidates, unreadable = vvo.discover_runs(coverage_root)
        assert unreadable == ("no_report",)
        assert {c.name for c in candidates} == {"pak_old", "pak_new", "gt_run"}

    def test_arm_is_read_from_the_isf_paths_not_the_directory_name(self, vvo, coverage_root):
        candidates, _ = vvo.discover_runs(coverage_root)
        arms = {c.name: c.arm for c in candidates}
        assert arms == {"pak_old": "pakunoda", "pak_new": "pakunoda", "gt_run": "ground_truth"}

    def test_default_picks_the_newest_run_in_the_arm(self, vvo, coverage_root):
        candidates, _ = vvo.discover_runs(coverage_root)
        chosen, available = vvo.select_run(candidates, "pakunoda", None)
        assert chosen.name == "pak_new"
        assert sorted(available) == ["pak_new", "pak_old"], "the field must be disclosed"

    def test_explicit_name_overrides_the_default(self, vvo, coverage_root):
        candidates, _ = vvo.discover_runs(coverage_root)
        chosen, _available = vvo.select_run(candidates, "pakunoda", "pak_old")
        assert chosen.name == "pak_old"

    def test_unknown_name_is_fatal_rather_than_silently_defaulted(self, vvo, coverage_root):
        candidates, _ = vvo.discover_runs(coverage_root)
        with pytest.raises(SystemExit):
            vvo.select_run(candidates, "pakunoda", "does_not_exist")

    def test_empty_arm_is_fatal(self, vvo, coverage_root):
        candidates, _ = vvo.discover_runs(coverage_root)
        with pytest.raises(SystemExit):
            vvo.select_run(candidates, "no_such_arm", None)


# ---------------------------------------------------------------------------
# Corpus integrity
# ---------------------------------------------------------------------------


class TestForeignProducerExclusion:
    def _analyse(self, vvo, tmp_path, results, arm, *, allow_stale=True):
        """Join a synthetic run.

        `allow_stale=True` by default: fixtures write their ISFs now against a
        May payload timestamp, so the freshness gate would fire on every one of
        them. These cases are about which dumps are excluded and why, not about
        staleness, which `TestStalenessGate` covers directly.
        """
        root = tmp_path / "coverage"
        root.mkdir(exist_ok=True)
        directory = _write_run(root, f"run_{arm}", results, "2026-05-18T00:00:00+00:00")
        candidate = vvo.RunCandidate(
            name=directory.name,
            path=directory / "plugin_coverage.json",
            timestamp="2026-05-18T00:00:00+00:00",
            arm=arm,
        )
        return vvo.analyse_arm(candidate, arm, allow_stale=allow_stale)

    def test_constant_listed_dumps_are_excluded_and_reported(self, vvo, tmp_path):
        foreign = next(iter(vvo.FOREIGN_PRODUCER_DUMPS))
        results = [_result(tmp_path, foreign), _result(tmp_path, "clean-dump")]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_PAKUNODA)
        reasons = {s.dump_id: s.reason for s in analysis.skipped}
        assert reasons == {foreign: "foreign_producer_constant"}
        assert {o.dump_id for o in analysis.observations} == {"clean-dump"}

    def test_producer_metadata_catches_what_the_constant_misses(self, vvo, tmp_path):
        """Belt and braces: the constant may go stale, the ISF's own metadata may not."""
        results = [_result(tmp_path, "unlisted-foreign", producer="dwarf2json")]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_PAKUNODA)
        assert analysis.observations == ()
        assert analysis.skipped[0].reason == "foreign_producer_metadata"
        assert analysis.skipped[0].detail == "dwarf2json"

    def test_ground_truth_arm_keeps_dwarf2json_profiles(self, vvo, tmp_path):
        results = [_result(tmp_path, "gt-dump", suffix=".gt.isf.json", producer="dwarf2json")]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_GROUND_TRUTH)
        assert analysis.skipped == ()
        assert analysis.dumps_joined == 1

    def test_ground_truth_arm_rejects_a_reconstructed_profile(self, vvo, tmp_path):
        """The mirror of the Pakunoda-arm screen, and the one that was missing.

        `_classify_arm` votes by majority, so a run whose rows are mostly
        ground truth is labelled ground truth wholesale. In `gt_v2` four rows
        point at Pakunoda reconstructions, and every BROKEN verdict the arm
        reported sat on exactly those four -- a figure computed over zero
        ground-truth profiles. A per-dump screen is what makes the label true.
        """
        results = [
            _result(tmp_path, "gt-dump", suffix=".gt.isf.json", producer="dwarf2json"),
            _result(tmp_path, "reconstructed", suffix=".isf.json", producer="pakunoda"),
        ]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_GROUND_TRUTH)
        assert {s.dump_id: s.reason for s in analysis.skipped} == {
            "reconstructed": "not_ground_truth"
        }
        assert {o.dump_id for o in analysis.observations} == {"gt-dump"}

    def test_untestable_dumps_are_excluded_from_both_arms(self, vvo, tmp_path):
        """`android-api36` is a QEMU savevm snapshot, not a memory image."""
        untestable = next(iter(vvo.UNTESTABLE_DUMPS))
        for arm in (vvo.ARM_PAKUNODA, vvo.ARM_GROUND_TRUTH):
            results = [_result(tmp_path, untestable, suffix=".gt.isf.json")]
            analysis = self._analyse(vvo, tmp_path, results, arm)
            assert analysis.observations == ()
            assert analysis.skipped[0].reason == "untestable_dump"

    def test_producer_prefers_the_nested_pakunoda_provenance(self, vvo):
        """Since 0.5.0 the outer name is `dwarf2json` for Volatility's gate.

        Reading only the outer name would reject every profile the tool emits
        today, silently emptying the Pakunoda arm the moment the corpus is
        regenerated -- while legacy 0.3.0 files, which say `pakunoda` outright,
        would be the only ones accepted.
        """
        modern = {
            "metadata": {
                "producer": {
                    "name": "dwarf2json",
                    "version": "0.9.0",
                    vvo.PAKUNODA_PROVENANCE_KEY: {"name": "pakunoda", "version": "0.6.0"},
                }
            }
        }
        assert vvo.isf_producer(modern) == "pakunoda"
        assert vvo.isf_producer(_isf("dwarf2json")) == "dwarf2json"
        assert vvo.isf_producer(_isf("pakunoda")) == "pakunoda"

    def test_a_stale_run_is_refused_by_default(self, vvo, tmp_path):
        """The guard that was missing when this experiment first ran.

        Every ISF in `pakunoda_final11` was regenerated ~77 days after the
        coverage run the join was reading, so the first results paired today's
        verdicts with outcomes measured from different files. Failing closed is
        the only safe default; `coverage_staleness` already knew how to detect
        it and simply was not wired in.
        """
        results = [_result(tmp_path, "clean-dump")]
        with pytest.raises(vvo.StaleCoverageError) as excinfo:
            self._analyse(vvo, tmp_path, results, vvo.ARM_PAKUNODA, allow_stale=False)
        message = str(excinfo.value)
        assert "clean-dump" in message
        assert "run_plugin_coverage.py" in message

    def test_allow_stale_downgrades_the_refusal_to_a_join(self, vvo, tmp_path):
        results = [_result(tmp_path, "clean-dump")]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_PAKUNODA, allow_stale=True)
        assert analysis.dumps_joined == 1

    def test_missing_isf_is_skipped_with_a_reason(self, vvo, tmp_path):
        results = [_result(tmp_path, "absent-isf", write=False)]
        analysis = self._analyse(vvo, tmp_path, results, vvo.ARM_PAKUNODA)
        assert analysis.observations == ()
        assert analysis.skipped[0].reason == "isf_missing"

    def test_isf_producer_reads_the_name_or_reports_nothing(self, vvo):
        assert vvo.isf_producer(_isf("pakunoda")) == "pakunoda"
        assert vvo.isf_producer({"metadata": {}}) == ""
        assert vvo.isf_producer({}) == ""


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


class TestLatexRendering:
    def test_house_style_holds(self, vvo):
        arms = [
            {
                "arm": "pakunoda",
                "run": "pakunoda_final11",
                "confusion_matrix": vvo.confusion_matrix(
                    [
                        _observation(vvo, "ready", True),
                        _observation(vvo, "broken", True),
                    ]
                ),
            }
        ]
        tex = vvo.render_latex(arms)
        assert r"\toprule" in tex and r"\bottomrule" in tex
        assert "|" not in tex, "booktabs tables carry no vertical rules"
        assert r"\num{1}" in tex
        assert r"pakunoda\_final11" in tex, "underscores must be escaped"

    def test_unused_verdicts_are_not_rendered(self, vvo):
        arms = [
            {
                "arm": "gt",
                "run": "gt_v2",
                "confusion_matrix": vvo.confusion_matrix([_observation(vvo, "ready", True)]),
            }
        ]
        tex = vvo.render_latex(arms)
        assert "degraded" not in tex and "broken" not in tex

    def test_agreement_cell_is_a_dash_for_not_applicable(self, vvo):
        matrix = vvo.confusion_matrix([_observation(vvo, "not_applicable", True)])
        assert vvo._agreement_cell("not_applicable", matrix["not_applicable"]) == "--"

    def test_agreement_cell_scores_the_predicted_direction(self, vvo):
        matrix = vvo.confusion_matrix(
            [
                _observation(vvo, "broken", True),
                _observation(vvo, "broken", False),
            ]
        )
        assert vvo._agreement_cell("broken", matrix["broken"]) == r"\SI{50.0}{\percent}"
