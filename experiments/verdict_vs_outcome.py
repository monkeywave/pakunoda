#!/usr/bin/env python3
"""Does the profile contract's per-plugin verdict predict what Volatility did?

`generators.isf_validator.document_plugin_readiness` grades a finished ISF against every
entry in `core.vol3_contract.PLUGIN_CONTRACTS` and returns READY / DEGRADED /
BROKEN / NOT_APPLICABLE per plugin, reading nothing but the profile. The
coverage runs under ``experiments/plugin_coverage_results/`` record what those
same plugins actually did when Volatility was pointed at the same profile and
its dump. This script joins the two and reports whether the verdict predicted
the outcome. It runs no Volatility and touches no memory dump: every input is
already on disk.

**Outcome definition.** The binary outcome is *produced rows*:
``returncode == 0 and row_count > 0``. It is computed from the two recorded
primitives rather than from the ``status`` string, so it survives a change to
the runner's status vocabulary, and it lives in one named function,
:func:`produced_rows`, so a reviewer can audit it in one place. The three status
values present in the corpus are ``ok`` (which the runner assigns exactly when
``row_count > 0``), ``crash`` and ``symbol_fail``; the runner can also emit
``empty``, ``timeout``, ``n_a``, ``stack_fail``, ``producer_gate`` and
``plugin_absent``. A clean empty run -- ``returncode == 0`` with
``row_count == 0``, the runner's ``empty`` -- is *not* the same event as a
failure, so it is counted into the "no rows" column but also reported on its
own line: a plugin that ran correctly and found nothing to report is evidence
about the machine, not about the profile.

**Corpus integrity.** Three dumps ship an ``.isf.json`` that dwarf2json
produced, not Pakunoda (`pub_tables.FOREIGN_PRODUCER_DUMPS`). They are excluded
from the Pakunoda arm and the exclusion is reported in the output rather than
applied silently. Each remaining ISF's own ``metadata.producer.name`` is
checked too, so a stale constant cannot let a foreign profile back in.

Usage::

    python experiments/verdict_vs_outcome.py
    python experiments/verdict_vs_outcome.py --run pakunoda_final11 --gt-run gt_v2
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Mapping, Sequence
from typing import Any

from _shared import git_commit, ratio, sanitize_path, tex_escape, utc_timestamp
from coverage_staleness import audit_coverage_artifact, format_staleness_report
from pub_tables import (
    FOREIGN_PRODUCER_DUMPS,
    PAKUNODA_ISF_PRODUCER,
    UNTESTABLE_DUMPS,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY  # noqa: E402
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS  # noqa: E402
from pakunoda.generators.isf_validator import (  # noqa: E402
    PluginReadiness,
    Verdict,
    document_plugin_readiness,
)

#: Filename every coverage run directory carries. A directory without one is not
#: a run this script can read, and is reported as such rather than ignored.
COVERAGE_FILENAME = "plugin_coverage.json"

#: An ISF path ending here identifies a ground-truth arm. The arm is read off the
#: data rather than off the directory name, so a run named without the ``gt``
#: prefix convention still lands in the right arm.
GROUND_TRUTH_SUFFIX = ".gt.isf.json"

ARM_PAKUNODA = "pakunoda"
ARM_GROUND_TRUTH = "ground_truth"

#: The two pseudo-contracts that gate every plugin: if the symbol table will not
#: construct, or the stacker cannot build an address layer, no plugin can run
#: whatever its own contract says. Their verdicts are recorded per dump as
#: context for the matrix, not folded into it.
GATE_CONTRACTS = tuple(list(PLUGIN_CONTRACTS)[:2])

#: Verdicts that assert the plugin should work. DEGRADED is included because it
#: is explicitly not a failure prediction -- reduced fidelity, not no rows.
WORKING_VERDICTS = (Verdict.READY, Verdict.DEGRADED)


# ---------------------------------------------------------------------------
# Outcome predicate
# ---------------------------------------------------------------------------


def produced_rows(plugin_run: Mapping[str, Any]) -> bool:
    """True when this Volatility invocation exited cleanly and emitted rows.

    See the module docstring for why this reads ``returncode`` and ``row_count``
    instead of ``status``.
    """
    return int(plugin_run.get("returncode", 1)) == 0 and int(plugin_run.get("row_count", 0)) > 0


def ran_clean_but_empty(plugin_run: Mapping[str, Any]) -> bool:
    """True for a run that exited 0 and found nothing -- a real, distinct case."""
    return int(plugin_run.get("returncode", 1)) == 0 and int(plugin_run.get("row_count", 0)) == 0


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RunCandidate:
    """One coverage run directory that this script could read."""

    name: str
    path: Path
    timestamp: str
    arm: str


@dataclass(frozen=True)
class Observation:
    """One (dump, plugin) cell: what the contract said, and what happened."""

    dump_id: str
    plugin: str
    verdict: str
    status: str
    row_count: int
    returncode: int
    produced_rows: bool
    clean_empty: bool
    reason: str
    missing: tuple[str, ...]

    @property
    def disagrees(self) -> bool:
        """True when the verdict and the outcome tell different stories."""
        if self.verdict == Verdict.BROKEN.value:
            return self.produced_rows
        if self.verdict in {v.value for v in WORKING_VERDICTS}:
            return not self.produced_rows
        return False

    @property
    def disagreement_kind(self) -> str:
        """Which way the disagreement runs, or '' when there is none."""
        if not self.disagrees:
            return ""
        return "broken_but_ran" if self.verdict == Verdict.BROKEN.value else "expected_rows_but_none"


@dataclass(frozen=True)
class SkippedDump:
    """A dump result that could not be joined, and why."""

    dump_id: str
    reason: str
    detail: str = ""


@dataclass(frozen=True)
class ArmAnalysis:
    """The full join for one arm of the comparison."""

    arm: str
    run: RunCandidate
    observations: tuple[Observation, ...]
    skipped: tuple[SkippedDump, ...]
    gate_verdicts: dict[str, dict[str, str]] = field(default_factory=dict)

    @property
    def dumps_joined(self) -> int:
        return len({obs.dump_id for obs in self.observations})


# ---------------------------------------------------------------------------
# Run discovery and selection
# ---------------------------------------------------------------------------


def _classify_arm(payload: Mapping[str, Any]) -> str:
    """Read the arm off the ISF paths a run recorded, not off its directory name."""
    paths = [str(result.get("isf_path", "")) for result in payload.get("results", [])]
    ground_truth = sum(1 for path in paths if path.endswith(GROUND_TRUTH_SUFFIX))
    return ARM_GROUND_TRUTH if ground_truth * 2 > len(paths) else ARM_PAKUNODA


def discover_runs(root: Path) -> tuple[tuple[RunCandidate, ...], tuple[str, ...]]:
    """Return every readable run under *root*, plus the names of unreadable ones."""
    candidates: list[RunCandidate] = []
    unreadable: list[str] = []
    for directory in sorted(p for p in root.iterdir() if p.is_dir()):
        report = directory / COVERAGE_FILENAME
        if not report.is_file():
            unreadable.append(directory.name)
            continue
        payload = json.loads(report.read_text(encoding="utf-8"))
        candidates.append(
            RunCandidate(
                name=directory.name,
                path=report,
                timestamp=str(payload.get("timestamp", "")),
                arm=_classify_arm(payload),
            )
        )
    return tuple(candidates), tuple(unreadable)


def select_run(
    candidates: Sequence[RunCandidate], arm: str, requested: str | None
) -> tuple[RunCandidate, tuple[str, ...]]:
    """Pick the run for *arm*: the named one, else the newest by timestamp.

    Returns the choice and every candidate name that could have applied, so the
    output can state how wide the field was instead of implying there was one.
    """
    in_arm = [c for c in candidates if c.arm == arm]
    names = tuple(c.name for c in in_arm)
    if requested is not None:
        for candidate in candidates:
            if candidate.name == requested:
                return candidate, names
        raise SystemExit(f"No coverage run named {requested!r}; available: {names}")
    if not in_arm:
        raise SystemExit(f"No coverage run found for arm {arm!r}")
    return max(in_arm, key=lambda c: c.timestamp), names


# ---------------------------------------------------------------------------
# The join
# ---------------------------------------------------------------------------


def isf_producer(isf: Mapping[str, Any]) -> str:
    """Who really produced this ISF, preferring the nested Pakunoda provenance.

    Since 0.5.0 the generator stamps the OUTER ``metadata.producer.name`` as
    ``dwarf2json`` so Volatility's ``hidden_modules`` gate accepts the profile,
    and records its own identity under ``producer[PAKUNODA_PROVENANCE_KEY]``.
    Reading only the outer name would therefore reject every profile this tool
    emits today -- and legacy 0.3.0 files, which do say ``pakunoda`` outright,
    would be the only ones accepted. Nested first, outer as the fallback.
    """
    metadata = isf.get("metadata")
    producer = metadata.get("producer") if isinstance(metadata, dict) else None
    if not isinstance(producer, dict):
        return ""
    nested = producer.get(PAKUNODA_PROVENANCE_KEY)
    if isinstance(nested, dict) and nested.get("name"):
        return str(nested["name"])
    name = producer.get("name")
    return str(name) if name else ""


def _reject_reason(dump_id: str, isf_path: Path, arm: str) -> SkippedDump | None:
    """Why this dump cannot join the arm, or None when it can."""
    if dump_id in UNTESTABLE_DUMPS:
        return SkippedDump(dump_id, "untestable_dump", UNTESTABLE_DUMPS[dump_id].split(".")[0])
    if arm == ARM_PAKUNODA and dump_id in FOREIGN_PRODUCER_DUMPS:
        return SkippedDump(dump_id, "foreign_producer_constant", FOREIGN_PRODUCER_DUMPS[dump_id])
    # The ground-truth arm needs the mirror-image screen. `gt_v2` records four
    # rows whose ISF is a Pakunoda reconstruction, and every BROKEN verdict in
    # that arm sits on those four -- so an unscreened GT arm reports a figure
    # computed over zero ground-truth profiles.
    if arm == ARM_GROUND_TRUTH and not isf_path.name.endswith(GROUND_TRUTH_SUFFIX):
        return SkippedDump(dump_id, "not_ground_truth", sanitize_path(isf_path))
    if not isf_path.is_file():
        return SkippedDump(dump_id, "isf_missing", sanitize_path(isf_path))
    return None


def _observe(dump_id: str, plugin_run: Mapping[str, Any], report: PluginReadiness) -> Observation:
    """Pair one recorded Volatility invocation with the contract's verdict."""
    return Observation(
        dump_id=dump_id,
        plugin=str(plugin_run["plugin"]),
        verdict=report.verdict.value,
        status=str(plugin_run.get("status", "")),
        row_count=int(plugin_run.get("row_count", 0)),
        returncode=int(plugin_run.get("returncode", 1)),
        produced_rows=produced_rows(plugin_run),
        clean_empty=ran_clean_but_empty(plugin_run),
        reason=report.reason,
        missing=tuple(str(item) for item in report.missing),
    )


def _observe_dump(
    result: Mapping[str, Any], reports: Mapping[str, PluginReadiness]
) -> list[Observation]:
    """Every plugin cell for one dump whose contract report has been computed."""
    dump_id = str(result.get("dump_id", ""))
    observations = []
    for plugin_run in result.get("plugin_runs", []):
        report = reports.get(str(plugin_run.get("plugin", "")))
        if report is not None:
            observations.append(_observe(dump_id, plugin_run, report))
    return observations


class StaleCoverageError(RuntimeError):
    """A coverage run measured ISFs that have since changed on disk."""


def _require_fresh(run: RunCandidate, payload: dict[str, Any]) -> None:
    """Refuse to join a run whose ISFs were replaced after it was measured.

    Without this the join silently pairs today's verdicts with outcomes recorded
    from different files, which is exactly what happened on the first run of this
    script: every ISF in `pakunoda_final11` was regenerated ~77 days after the
    coverage run that this experiment was reading. The guard already existed in
    `coverage_staleness`; it simply was not wired in.
    """
    report = audit_coverage_artifact(run.path, payload)
    if report.is_stale:
        raise StaleCoverageError(
            format_staleness_report(report, run.name)
            + "\n\nRe-run experiments/run_plugin_coverage.py against the current "
            "corpus before joining. Pass --allow-stale only to inspect a known-"
            "invalid pairing; its numbers must not be published."
        )


def analyse_arm(run: RunCandidate, arm: str, *, allow_stale: bool = False) -> ArmAnalysis:
    """Join every dump in *run* against the contract, recording what was skipped."""
    payload = json.loads(run.path.read_text(encoding="utf-8"))
    if not allow_stale:
        _require_fresh(run, payload)
    observations: list[Observation] = []
    skipped: list[SkippedDump] = []
    gates: dict[str, dict[str, str]] = {}
    for result in payload.get("results", []):
        dump_id = str(result.get("dump_id", ""))
        isf_path = Path(str(result.get("isf_path", "")))
        rejection = _reject_reason(dump_id, isf_path, arm)
        if rejection is not None:
            skipped.append(rejection)
            continue
        isf = json.loads(isf_path.read_text(encoding="utf-8"))
        producer = isf_producer(isf)
        if arm == ARM_PAKUNODA and producer != PAKUNODA_ISF_PRODUCER:
            skipped.append(SkippedDump(dump_id, "foreign_producer_metadata", producer or "unknown"))
            continue
        reports = {r.plugin: r for r in document_plugin_readiness(isf)}
        gates[dump_id] = {name: reports[name].verdict.value for name in GATE_CONTRACTS}
        observations.extend(_observe_dump(result, reports))
    return ArmAnalysis(arm, run, tuple(observations), tuple(skipped), gates)


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def confusion_matrix(observations: Sequence[Observation]) -> dict[str, dict[str, int]]:
    """verdict -> {produced_rows, no_rows, clean_empty, total}, one row per verdict.

    NOT_APPLICABLE gets a row like any other so its counts are visible, but the
    scoring functions below exclude it; see :func:`predictor_scores`.
    """
    matrix = {
        verdict.value: {"produced_rows": 0, "no_rows": 0, "clean_empty": 0, "total": 0}
        for verdict in Verdict
    }
    for obs in observations:
        row = matrix[obs.verdict]
        row["produced_rows" if obs.produced_rows else "no_rows"] += 1
        row["clean_empty"] += int(obs.clean_empty)
        row["total"] += 1
    return matrix


def predictor_scores(
    observations: Sequence[Observation], verdict: Verdict, *, predicts_rows: bool
) -> dict[str, float | int]:
    """Precision and recall of one verdict as a predictor, with the raw counts.

    NOT_APPLICABLE cells are excluded from both the positive class and the
    negative one: the contract is not making a claim about them.
    """
    scored = [o for o in observations if o.verdict != Verdict.NOT_APPLICABLE.value]
    flagged = [o for o in scored if o.verdict == verdict.value]
    true_positives = sum(1 for o in flagged if o.produced_rows is predicts_rows)
    actual_positives = sum(1 for o in scored if o.produced_rows is predicts_rows)
    return {
        "true_positives": true_positives,
        "false_positives": len(flagged) - true_positives,
        "false_negatives": actual_positives - true_positives,
        "predicted_positives": len(flagged),
        "actual_positives": actual_positives,
        "precision": ratio(true_positives, len(flagged)),
        "recall": ratio(true_positives, actual_positives),
    }


def disagreements(observations: Sequence[Observation]) -> list[dict[str, Any]]:
    """Every cell where verdict and outcome disagree, named individually."""
    return [
        {
            "dump_id": obs.dump_id,
            "plugin": obs.plugin,
            "verdict": obs.verdict,
            "kind": obs.disagreement_kind,
            "status": obs.status,
            "row_count": obs.row_count,
            "returncode": obs.returncode,
            "reason": obs.reason,
            "missing": list(obs.missing),
        }
        for obs in observations
        if obs.disagrees
    ]


def summarise_arm(analysis: ArmAnalysis) -> dict[str, Any]:
    """The complete JSON payload for one arm."""
    observations = analysis.observations
    return {
        "arm": analysis.arm,
        "run": analysis.run.name,
        "run_timestamp": analysis.run.timestamp,
        "run_path": sanitize_path(analysis.run.path),
        "dumps_joined": analysis.dumps_joined,
        "cells": len(observations),
        "skipped_dumps": [
            {"dump_id": s.dump_id, "reason": s.reason, "detail": s.detail}
            for s in analysis.skipped
        ],
        "gate_verdicts": analysis.gate_verdicts,
        "confusion_matrix": confusion_matrix(observations),
        "broken_predicts_no_rows": predictor_scores(
            observations, Verdict.BROKEN, predicts_rows=False
        ),
        "ready_predicts_rows": predictor_scores(observations, Verdict.READY, predicts_rows=True),
        "degraded_predicts_rows": predictor_scores(
            observations, Verdict.DEGRADED, predicts_rows=True
        ),
        "disagreements": disagreements(observations),
        "statuses_observed": sorted({obs.status for obs in observations}),
    }


# ---------------------------------------------------------------------------
# LaTeX
# ---------------------------------------------------------------------------

_TABLE_HEADER = r"""\begin{table}[t]
\centering
\caption{Contract verdict computed from the ISF alone against whether the plugin
produced rows under Volatility, for the reconstruction and ground-truth arms}
\label{tab:verdict_vs_outcome}
\begin{tabular}{llrrr}
\toprule
\textbf{Arm} & \textbf{Verdict} & \textbf{Rows} & \textbf{No rows} & \textbf{Agreement} \\
\midrule"""

_TABLE_FOOTER = r"""\bottomrule
\end{tabular}
\end{table}"""

#: Which outcome each verdict predicts, for the agreement column. NOT_APPLICABLE
#: predicts nothing, so its agreement cell is rendered as a dash.
_PREDICTED_ROWS: dict[str, bool] = {
    Verdict.READY.value: True,
    Verdict.DEGRADED.value: True,
    Verdict.BROKEN.value: False,
}


def _agreement_cell(verdict: str, row: Mapping[str, int]) -> str:
    """The share of cells in this verdict row whose outcome the verdict predicted."""
    predicted = _PREDICTED_ROWS.get(verdict)
    if predicted is None or row["total"] == 0:
        return "--"
    agreed = row["produced_rows"] if predicted else row["no_rows"]
    return rf"\SI{{{100 * ratio(agreed, row['total']):.1f}}}{{\percent}}"


def _table_rows(label: str, matrix: Mapping[str, Mapping[str, int]]) -> list[str]:
    """One LaTeX row per non-empty verdict for one arm."""
    lines = []
    for verdict in Verdict:
        row = matrix[verdict.value]
        if row["total"] == 0:
            continue
        lines.append(
            f"{tex_escape(label)} & {tex_escape(verdict.value)} & "
            rf"\num{{{row['produced_rows']}}} & \num{{{row['no_rows']}}} & "
            f"{_agreement_cell(verdict.value, row)} \\\\"
        )
        label = ""
    return lines


def render_latex(arms: Sequence[Mapping[str, Any]]) -> str:
    """Render the verdict-versus-outcome table in the project's booktabs style."""
    body: list[str] = []
    for index, arm in enumerate(arms):
        if index:
            body.append(r"\midrule")
        body.extend(_table_rows(f"{arm['arm']} ({arm['run']})", arm["confusion_matrix"]))
    return "\n".join([_TABLE_HEADER, *body, _TABLE_FOOTER, ""])


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Test whether the profile contract's per-plugin verdict "
        "predicts whether that plugin produced rows under Volatility.",
    )
    parser.add_argument(
        "--coverage-root", type=Path, default=Path("experiments/plugin_coverage_results"),
        help="Directory holding one subdirectory per coverage run",
    )
    parser.add_argument(
        "--run", default=None,
        help="Coverage run directory for the Pakunoda arm (default: newest by timestamp)",
    )
    parser.add_argument(
        "--gt-run", default=None,
        help="Coverage run directory for the ground-truth arm (default: newest by timestamp)",
    )
    parser.add_argument(
        "--allow-stale", action="store_true",
        help=(
            "Join even when the coverage run's ISFs have changed since it ran. "
            "For inspecting a known-invalid pairing only; the numbers it prints "
            "must not be published"
        ),
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("experiments/verdict_vs_outcome_results"),
        help="Output directory for the JSON artifact and LaTeX table",
    )
    return parser.parse_args()


def _report_selection(arm: str, chosen: RunCandidate, available: Sequence[str]) -> None:
    """Say which run was used and how many others could have been."""
    print(f"  {arm}: {chosen.name} ({chosen.timestamp}); {len(available)} run(s) in this arm")


def _report_arm(summary: Mapping[str, Any]) -> None:
    """Print the headline counts for one arm to stderr-adjacent stdout."""
    print(f"\n{summary['arm']} arm -- run {summary['run']}")
    print(f"  dumps joined: {summary['dumps_joined']}, cells: {summary['cells']}")
    for skipped in summary["skipped_dumps"]:
        print(f"  skipped {skipped['dump_id']}: {skipped['reason']} ({skipped['detail']})")
    for verdict, row in summary["confusion_matrix"].items():
        if row["total"]:
            print(
                f"  {verdict:<15} rows={row['produced_rows']:<4} "
                f"no_rows={row['no_rows']:<4} clean_empty={row['clean_empty']}"
            )
    print(f"  disagreements: {len(summary['disagreements'])}")


def build_payload(arms: Sequence[Mapping[str, Any]], unreadable: Sequence[str]) -> dict[str, Any]:
    """Assemble the JSON artifact, stamped with provenance."""
    return {
        "timestamp": utc_timestamp(),
        "commit": git_commit(),
        "outcome_definition": "produced_rows := returncode == 0 and row_count > 0",
        "foreign_producer_dumps": dict(FOREIGN_PRODUCER_DUMPS),
        "gate_contracts": list(GATE_CONTRACTS),
        "runs_without_coverage_json": list(unreadable),
        "arms": list(arms),
    }


def main() -> None:
    args = parse_args()
    candidates, unreadable = discover_runs(args.coverage_root)
    print(f"Discovered {len(candidates)} coverage run(s) under {args.coverage_root}")
    if unreadable:
        print(f"  ignored (no {COVERAGE_FILENAME}): {', '.join(unreadable)}")

    arms = []
    for arm, requested in ((ARM_PAKUNODA, args.run), (ARM_GROUND_TRUTH, args.gt_run)):
        chosen, available = select_run(candidates, arm, requested)
        _report_selection(arm, chosen, available)
        summary = summarise_arm(analyse_arm(chosen, arm, allow_stale=args.allow_stale))
        summary["runs_available_in_arm"] = list(available)
        arms.append(summary)
        _report_arm(summary)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "verdict_vs_outcome.json"
    json_path.write_text(json.dumps(build_payload(arms, unreadable), indent=2) + "\n", encoding="utf-8")
    tex_path = args.output_dir / "verdict_vs_outcome.tex"
    tex_path.write_text(render_latex(arms), encoding="utf-8")
    print(f"\n  {json_path}\n  {tex_path}")


if __name__ == "__main__":
    main()
