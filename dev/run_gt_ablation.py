#!/usr/bin/env python3
"""Ground-truth ISF ablation: prove Vol3 plugin failures are Vol3 bugs.

Loads pre-existing plugin coverage results for both ground-truth (dwarf2json)
ISFs and Pakunoda-generated ISFs, then produces a side-by-side comparison that
classifies each dump x plugin cell as:

  - both_ok:     GT ok, Pak ok          (working)
  - both_fail:   GT fail, Pak fail      (Vol3 bug — not ISF's fault)
  - pak_only:    GT ok, Pak fail         (ISF defect in Pakunoda)
  - gt_only:     GT fail, Pak ok         (unlikely; GT ISF issue)

A ``both_ok`` verdict means both arms produced a table, not that they produced the
*same* table. The row-divergence column exists because of one historical cell: on
``debian-12_6.1.0-28-arm64``, ``lsmod`` scored ``both_ok`` while reporting GT 46
rows against Pakunoda 1293, a wrong ``modules`` symbol sending Volatility down the
``ftrace_events`` chain. That cell no longer reads that way. Pakunoda now
deliberately withholds ``modules`` on that kernel rather than emitting a symbol it
cannot trust, so ``lsmod`` fails outright there and the cell classifies as
``pak_only`` -- an honest ISF gap, not a silent row divergence. The column stays
because the failure mode it exposes is a property of the verdict rule and not of
that one symbol: any future cell where both arms answer and disagree would
otherwise read as a success. Divergent cells are therefore still counted and
marked alongside the verdict, and they deliberately do not change it -- the verdict
is a pure function of the two statuses, and published numbers depend on it. Read
``pak_only_fail == 0`` as necessary rather than sufficient, and check
``both_ok_row_divergent`` next to it.

Outputs:
  - JSON report with full cell-level data
  - LaTeX ablation table (booktabs, \num{}, paper style)
  - Summary statistics for the paper claim

Usage:
    python experiments/run_gt_ablation.py

    python experiments/run_gt_ablation.py \\
        --gt-results experiments/plugin_coverage_results/gt_v2/plugin_coverage.json \\
        --pak-results experiments/plugin_coverage_results/pakunoda_final10/plugin_coverage.json

    python experiments/run_gt_ablation.py --run-fresh --dumps-dir experiments/dumps/acquired/
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from _shared import cause_annotation, ratio, tex_escape, utc_timestamp
from coverage_staleness import (
    StalenessReport,
    audit_coverage_artifact,
    audit_to_dict,
    format_staleness_report,
)
from run_plugin_coverage import PLUGINS as _COVERAGE_PLUGINS
from run_plugin_coverage import _short_plugin_name

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Re-exported rather than restated. Both arms are measured by
#: ``run_plugin_coverage``, so a second list here compared eight columns of a
#: thirty-column measurement and silently dropped the rest.
PLUGINS: list[str] = _COVERAGE_PLUGINS

CellVerdict = Literal["both_ok", "both_fail", "pak_only", "gt_only"]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CellComparison:
    """Comparison of one plugin on one dump between GT and Pakunoda."""

    plugin: str
    gt_status: str
    gt_rows: int
    pak_status: str
    pak_rows: int
    verdict: CellVerdict
    #: ``failure_detail`` from the underlying coverage run: the unresolved symbol
    #: name for ``symbol_fail``, else a short cause. Carried through because the
    #: status alone says a cell failed but not *why*, and the recovery work is
    #: scoped by the symbol name rather than by the class. Empty on success, and
    #: on artifacts written before ``classify_failure`` recorded a cause.
    gt_detail: str = ""
    pak_detail: str = ""
    #: True when both arms succeeded and disagreed on how many rows they emitted.
    #: Reported, never gated: a divergence is evidence of a profile defect that a
    #: status-only verdict cannot see, but the verdict stays a function of the
    #: statuses alone. Always False when either arm failed -- see
    #: ``_row_divergence``.
    row_divergence: bool = False
    #: ``pak_rows - gt_rows``, or None when the two counts are not comparable.
    #: None is the comparability signal: on a failed cell Volatility emitted no
    #: table, so its 0 is an artefact of the failure rather than a measurement.
    row_delta: int | None = None
    #: ``pak_rows / gt_rows`` rounded to 3 places. None when the counts are not
    #: comparable *or* when the GT arm reported 0 rows, which admits no ratio;
    #: consumers should test ``row_delta is not None`` for comparability.
    row_ratio: float | None = None


@dataclass(frozen=True)
class DumpComparison:
    """All plugin comparisons for a single dump."""

    dump_id: str
    architecture: str
    kernel_version: str
    cells: tuple[CellComparison, ...]


@dataclass(frozen=True)
class AblationSummary:
    """Aggregate statistics across all dumps and plugins."""

    total_cells: int
    both_ok: int
    both_fail: int
    pak_only_fail: int
    gt_only_fail: int
    gt_ok_rate: float
    pak_ok_rate: float
    vol3_bug_count: int  # both_fail cells
    isf_defect_count: int  # pak_only cells
    #: Subset of ``both_ok`` whose two arms disagreed on row count. Not a verdict
    #: category and not subtracted from ``both_ok`` -- it sits beside the counts so
    #: that "both arms ran" cannot keep passing for "both arms agree" unnoticed.
    both_ok_row_divergent: int = 0


# ---------------------------------------------------------------------------
# Comparison logic
# ---------------------------------------------------------------------------


def _classify_cell(gt_status: str, pak_status: str) -> CellVerdict:
    """Classify a single cell based on GT and Pakunoda statuses."""
    gt_ok = gt_status == "ok"
    pak_ok = pak_status == "ok"

    if gt_ok and pak_ok:
        return "both_ok"
    if not gt_ok and not pak_ok:
        return "both_fail"
    if gt_ok and not pak_ok:
        return "pak_only"
    return "gt_only"


def _row_divergence(
    verdict: CellVerdict,
    gt_rows: int,
    pak_rows: int,
) -> tuple[bool, int | None, float | None]:
    """Compare the two arms' row counts, returning (divergent, delta, ratio).

    Only a ``both_ok`` cell has two real row counts. Anywhere else at least one
    arm produced no table at all and its ``row_count`` is 0 by construction, so
    comparing would manufacture a divergence out of a failure already reported as
    a verdict. Those cells are not comparable and report ``(False, None, None)``.

    This is deliberately separate from ``_classify_cell``: the verdict must stay a
    function of the two statuses alone.

    The local is named ``row_ratio`` rather than ``ratio`` so it cannot shadow the
    imported ``_shared.ratio``; a local rebinding of that name makes every later
    ``ratio(...)`` call in the same function an ``UnboundLocalError``.
    """
    if verdict != "both_ok":
        return False, None, None

    delta = pak_rows - gt_rows
    row_ratio = round(pak_rows / gt_rows, 3) if gt_rows else None
    return delta != 0, delta, row_ratio


def _failure_detail(run: dict[str, Any]) -> str:
    """Return a plugin run's recorded failure cause, normalised to a string.

    Coverage artifacts written before ``classify_failure`` split the failure
    classes store ``failure_detail: null``, so a plain ``get`` default is not
    enough: the key is present and its value is ``None``.
    """
    return run.get("failure_detail") or ""


def _build_run_index(
    results_data: dict[str, Any],
) -> dict[str, dict[str, dict[str, Any]]]:
    """Build dump_id -> plugin -> run_dict index from plugin_coverage JSON."""
    index: dict[str, dict[str, dict[str, Any]]] = {}
    for dr in results_data.get("results", []):
        dump_id = dr["dump_id"]
        run_map: dict[str, dict[str, Any]] = {}
        for pr in dr.get("plugin_runs", []):
            run_map[pr["plugin"]] = pr
        index[dump_id] = run_map
    return index


def _build_dump_meta(
    results_data: dict[str, Any],
) -> dict[str, dict[str, str]]:
    """Build dump_id -> {architecture, kernel_version} index."""
    meta: dict[str, dict[str, str]] = {}
    for dr in results_data.get("results", []):
        meta[dr["dump_id"]] = {
            "architecture": dr.get("architecture", "unknown"),
            "kernel_version": dr.get("kernel_version", "unknown"),
        }
    return meta


def compare_results(
    gt_data: dict[str, Any],
    pak_data: dict[str, Any],
    plugins: list[str] | None = None,
) -> list[DumpComparison]:
    """Compare GT and Pakunoda plugin coverage results."""
    if plugins is None:
        plugins = PLUGINS

    gt_index = _build_run_index(gt_data)
    pak_index = _build_run_index(pak_data)
    gt_meta = _build_dump_meta(gt_data)
    pak_meta = _build_dump_meta(pak_data)

    # Use the union of dump IDs, sorted for deterministic output
    all_dump_ids = sorted(set(gt_index) | set(pak_index))

    comparisons: list[DumpComparison] = []
    for dump_id in all_dump_ids:
        gt_runs = gt_index.get(dump_id, {})
        pak_runs = pak_index.get(dump_id, {})
        meta = gt_meta.get(dump_id, pak_meta.get(dump_id, {}))

        cells: list[CellComparison] = []
        for plugin in plugins:
            gt_run = gt_runs.get(plugin, {})
            pak_run = pak_runs.get(plugin, {})

            gt_status = gt_run.get("status", "n_a")
            gt_rows = gt_run.get("row_count", 0)
            pak_status = pak_run.get("status", "n_a")
            pak_rows = pak_run.get("row_count", 0)

            verdict = _classify_cell(gt_status, pak_status)
            divergent, delta, row_ratio = _row_divergence(verdict, gt_rows, pak_rows)
            cells.append(CellComparison(
                plugin=plugin,
                gt_status=gt_status,
                gt_rows=gt_rows,
                pak_status=pak_status,
                pak_rows=pak_rows,
                verdict=verdict,
                gt_detail=_failure_detail(gt_run),
                pak_detail=_failure_detail(pak_run),
                row_divergence=divergent,
                row_delta=delta,
                row_ratio=row_ratio,
            ))

        comparisons.append(DumpComparison(
            dump_id=dump_id,
            architecture=meta.get("architecture", "unknown"),
            kernel_version=meta.get("kernel_version", "unknown"),
            cells=tuple(cells),
        ))

    return comparisons


def compute_summary(comparisons: list[DumpComparison]) -> AblationSummary:
    """Compute aggregate statistics from all comparisons."""
    total = 0
    both_ok = 0
    both_fail = 0
    pak_only = 0
    gt_only = 0
    row_divergent = 0

    for dc in comparisons:
        for cell in dc.cells:
            total += 1
            if cell.row_divergence:
                row_divergent += 1
            if cell.verdict == "both_ok":
                both_ok += 1
            elif cell.verdict == "both_fail":
                both_fail += 1
            elif cell.verdict == "pak_only":
                pak_only += 1
            elif cell.verdict == "gt_only":
                gt_only += 1

    gt_ok_rate = ratio(both_ok + pak_only, total)
    pak_ok_rate = ratio(both_ok + gt_only, total)

    return AblationSummary(
        total_cells=total,
        both_ok=both_ok,
        both_fail=both_fail,
        pak_only_fail=pak_only,
        gt_only_fail=gt_only,
        gt_ok_rate=round(gt_ok_rate, 4),
        pak_ok_rate=round(pak_ok_rate, 4),
        vol3_bug_count=both_fail,
        isf_defect_count=pak_only,
        both_ok_row_divergent=row_divergent,
    )


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


def _short_plugin(plugin: str) -> str:
    """'linux.pslist.PsList' -> 'pslist'.

    Shared with ``run_plugin_coverage`` so the two tables cannot disagree about
    a column's name; see that function for why the middle components matter.
    """
    return _short_plugin_name(plugin)


def _verdict_cell(cell: CellComparison) -> str:
    """Render a LaTeX cell showing the verdict with row counts."""
    if cell.verdict == "both_ok":
        # Show Pakunoda row count (both work). A count the GT arm disagrees with
        # is still a both_ok cell, so it keeps the number and gains a mark; the
        # reader would otherwise read 1293 lsmod rows as a success.
        if cell.row_divergence:
            return (
                f"\\cellcolor{{yellow!25}}\\num{{{cell.pak_rows}}}"
                rf"$^\dagger$"
            )
        return f"\\num{{{cell.pak_rows}}}"
    if cell.verdict == "both_fail":
        return r"\cellcolor{gray!20}\ding{55}"
    if cell.verdict == "pak_only":
        return r"\cellcolor{red!15}\textbf{P}"
    if cell.verdict == "gt_only":
        return r"\cellcolor{blue!15}\textbf{G}"
    return r"\textit{n/a}"


def _short_dump_id(dump_id: str) -> str:
    """Shorten dump ID for table display."""
    # Keep it readable but compact
    return dump_id.replace("_", " ").replace("-", " ")


def emit_ablation_latex(
    comparisons: list[DumpComparison],
    summary: AblationSummary,
    plugins: list[str] | None = None,
) -> str:
    """Generate a booktabs LaTeX table for the GT ablation comparison."""
    if plugins is None:
        plugins = PLUGINS

    short_names = [_short_plugin(p) for p in plugins]
    n_plugins = len(plugins)

    col_spec = "l" + "c" * n_plugins
    header_cells = " & ".join(
        [r"\textbf{Dump}"]
        + [rf"\textbf{{\rotatebox{{70}}{{{tex_escape(n)}}}}}" for n in short_names]
    )

    rows: list[str] = []
    for dc in comparisons:
        cell_map = {c.plugin: c for c in dc.cells}
        cells = [tex_escape(dc.dump_id)]
        for plugin in plugins:
            cell = cell_map.get(plugin)
            if cell is None:
                cells.append(r"\textit{n/a}")
            else:
                cells.append(_verdict_cell(cell))
        rows.append("  " + " & ".join(cells) + r" \\")

    # Summary rows
    gt_ok_cells = [r"\textit{GT ok}"]
    pak_ok_cells = [r"\textit{Pak ok}"]
    for plugin in plugins:
        gt_ok = sum(
            1 for dc in comparisons
            for c in dc.cells
            if c.plugin == plugin and c.gt_status == "ok"
        )
        pak_ok = sum(
            1 for dc in comparisons
            for c in dc.cells
            if c.plugin == plugin and c.pak_status == "ok"
        )
        n = len(comparisons)
        gt_ok_cells.append(f"{gt_ok}/{n}")
        pak_ok_cells.append(f"{pak_ok}/{n}")

    gt_summary_row = "  " + " & ".join(gt_ok_cells) + r" \\"
    pak_summary_row = "  " + " & ".join(pak_ok_cells) + r" \\"

    legend = (
        r"\smallskip\noindent "
        r"\num{N} = both succeed (row count); "
        r"\cellcolor{yellow!25}\num{N}$^\dagger$ = both succeed but the row "
        r"counts disagree; "
        r"\cellcolor{gray!20}\ding{55} = both fail (Vol3 bug); "
        r"\cellcolor{red!15}\textbf{P} = only Pakunoda fails (ISF defect); "
        r"\cellcolor{blue!15}\textbf{G} = only GT fails."
    )

    return (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Ground-truth ISF ablation: dwarf2json vs.\\ Pakunoda ISFs "
        f"across \\num{{{len(comparisons)}}} dumps and \\num{{{n_plugins}}} "
        f"Vol3 plugins (\\num{{{summary.total_cells}}} cells). "
        f"\\num{{{summary.both_fail}}} cells fail with both ISF sources "
        "(Vol3 bugs); "
        f"\\num{{{summary.pak_only_fail}}} fail only with Pakunoda "
        "(ISF defects); "
        f"\\num{{{summary.both_ok_row_divergent}}} succeed on both sides while "
        "reporting different row counts.}\n"
        "\\label{tab:gt-ablation}\n"
        f"\\begin{{tabular}}{{{col_spec}}}\n"
        "\\toprule\n"
        f"{header_cells} \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\midrule\n"
        + gt_summary_row + "\n"
        + pak_summary_row + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\n"
        f"{legend}\n"
        "\\end{table*}\n"
    )


def emit_compact_latex(
    comparisons: list[DumpComparison],
    summary: AblationSummary,
) -> str:
    """Generate a compact summary table for inline paper use."""
    rows = [
        f"  Both succeed (working)     & \\num{{{summary.both_ok}}} "
        f"& {summary.both_ok / summary.total_cells * 100:.1f}\\% \\\\",
        f"  Both fail (Vol3 bug)       & \\num{{{summary.both_fail}}} "
        f"& {summary.both_fail / summary.total_cells * 100:.1f}\\% \\\\",
        f"  Only Pakunoda fails (ISF)  & \\num{{{summary.pak_only_fail}}} "
        f"& {summary.pak_only_fail / summary.total_cells * 100:.1f}\\% \\\\",
        f"  Only GT fails              & \\num{{{summary.gt_only_fail}}} "
        f"& {summary.gt_only_fail / summary.total_cells * 100:.1f}\\% \\\\",
    ]

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Ground-truth ablation summary: classifying "
        f"\\num{{{summary.total_cells}}} dump--plugin cells by failure mode."
        "}\n"
        "\\label{tab:gt-ablation-summary}\n"
        "\\begin{tabular}{lrr}\n"
        "\\toprule\n"
        r"\textbf{Category} & \textbf{Cells} & \textbf{Share} \\" + "\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\midrule\n"
        f"  Total & \\num{{{summary.total_cells}}} & 100\\% \\\\\n"
        "\\midrule\n"
        # Below the total on purpose: a row divergence is a subset of
        # "both succeed", not a fifth category, so it must not enter the shares
        # that sum to 100%. It still belongs in the table -- a cell where the two
        # arms disagree on row count is not a working cell.
        "  \\emph{of which row counts disagree} & "
        f"\\num{{{summary.both_ok_row_divergent}}} & "
        f"{ratio(summary.both_ok_row_divergent, summary.total_cells) * 100:.1f}\\% \\\\\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


# ---------------------------------------------------------------------------
# Detailed failure report
# ---------------------------------------------------------------------------


def emit_failure_details(
    comparisons: list[DumpComparison],
) -> str:
    """Generate a human-readable report of all non-both_ok cells."""
    lines: list[str] = []

    lines.append("=" * 72)
    lines.append("GROUND-TRUTH ABLATION: FAILURE DETAIL REPORT")
    lines.append("=" * 72)

    # Categorise failures
    vol3_bugs: list[str] = []
    isf_defects: list[str] = []
    gt_only_fails: list[str] = []
    row_divergences: list[str] = []

    for dc in comparisons:
        for cell in dc.cells:
            short = _short_plugin(cell.plugin)
            if cell.row_divergence:
                ratio_text = "n/a" if cell.row_ratio is None else f"{cell.row_ratio:g}x"
                row_divergences.append(
                    f"  {dc.dump_id:50s} | {short:16s} | "
                    f"GT={cell.gt_rows} rows, Pak={cell.pak_rows} rows "
                    f"(delta {cell.row_delta:+d}, {ratio_text})"
                )
            if cell.verdict == "both_fail":
                vol3_bugs.append(
                    f"  {dc.dump_id:50s} | {short:16s} | "
                    f"GT={cell.gt_status}{cause_annotation(cell.gt_detail)}, "
                    f"Pak={cell.pak_status}{cause_annotation(cell.pak_detail)}"
                )
            elif cell.verdict == "pak_only":
                isf_defects.append(
                    f"  {dc.dump_id:50s} | {short:16s} | "
                    f"GT={cell.gt_status} ({cell.gt_rows} rows), "
                    f"Pak={cell.pak_status}{cause_annotation(cell.pak_detail)}"
                )
            elif cell.verdict == "gt_only":
                gt_only_fails.append(
                    f"  {dc.dump_id:50s} | {short:16s} | "
                    f"GT={cell.gt_status}{cause_annotation(cell.gt_detail)}, "
                    f"Pak={cell.pak_status} ({cell.pak_rows} rows)"
                )

    lines.append("")
    lines.append(f"VOL3 BUGS (both GT and Pakunoda fail): {len(vol3_bugs)}")
    lines.append("-" * 72)
    lines.extend(vol3_bugs if vol3_bugs else ["  (none)"])

    lines.append("")
    lines.append(f"ISF DEFECTS (only Pakunoda fails): {len(isf_defects)}")
    lines.append("-" * 72)
    lines.extend(isf_defects if isf_defects else ["  (none)"])

    lines.append("")
    lines.append(f"GT-ONLY FAILURES (only GT fails): {len(gt_only_fails)}")
    lines.append("-" * 72)
    lines.extend(gt_only_fails if gt_only_fails else ["  (none)"])

    # Reported after the failure classes because these cells are not failures:
    # both arms ran and both returned a table. They are listed all the same,
    # because a verdict derived from the two statuses cannot see them.
    lines.append("")
    lines.append(
        "ROW DIVERGENCES (both ok, row counts differ): "
        f"{len(row_divergences)}"
    )
    lines.append("-" * 72)
    lines.extend(row_divergences if row_divergences else ["  (none)"])

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------


def results_to_dict(
    comparisons: list[DumpComparison],
    summary: AblationSummary,
    gt_source: str,
    pak_source: str,
    *,
    audits: dict[str, StalenessReport] | None,
    arm_asymmetry: str,
) -> dict[str, Any]:
    """Serialise ablation results to a JSON-friendly dict.

    The audits and the asymmetry warning are recorded, not merely printed. A
    report produced from superseded inputs would otherwise be indistinguishable
    from a clean one -- the same defect the staleness guard exists to catch, one
    level up in the artifact this script writes.
    """
    return {
        "timestamp": utc_timestamp(),
        "gt_source": gt_source,
        "pak_source": pak_source,
        #: None when the inputs were measured in this run; otherwise one audit
        #: per cached arm. The distinction matters -- an empty object would read
        #: as "audited, nothing wrong".
        "input_staleness": (
            None if audits is None
            else {label: audit_to_dict(a) for label, a in audits.items()}
        ),
        "arm_asymmetry": arm_asymmetry,
        "summary": asdict(summary),
        "comparisons": [asdict(dc) for dc in comparisons],
    }


# ---------------------------------------------------------------------------
# Fresh-run driver
# ---------------------------------------------------------------------------


def run_coverage_arm(
    label: str,
    *,
    isf_suffix: str,
    dumps_dir: Path,
    output_dir: Path,
    timeout: int,
    verify_ground_truth: bool = False,
) -> dict[str, Any]:
    """Run one coverage arm from scratch, persisting everything it observed.

    Both arms are evidence, not intermediate state. Without the per-run stderr
    sidecars and the arm's own coverage JSON, a reproduced gate confirms *that* a
    cell failed but not *which* symbol was missing -- and the symbol name is what
    the recovery work is scoped by.

    Args:
        label: Arm name used in progress output and artifact filenames.
        isf_suffix: ``.gt.isf.json`` for ground truth, ``.isf.json`` for the
            reconstruction arm. Passed on to ``evaluate_dump`` so the arm records
            the suffix it actually requested rather than that parameter's default.
        verify_ground_truth: Gate the discovered profiles on provenance and
            architecture before measuring them. On for the ground-truth arm: a
            donor-path output carries its donor's whole ``dwarf2json`` producer
            block, and one corpus profile is aarch64 despite an x86-looking
            filename, so an ungated reference arm compares against the wrong
            thing while claiming to be the reference.
    """
    from run_plugin_coverage import (
        _clear_vol3_cache,
        discover_dumps,
        discover_ground_truth,
        evaluate_corpus,
        results_to_dict as coverage_to_dict,
    )

    # A cache entry surviving from the previous arm resolves this banner to the
    # other arm's profile. See run_plugin_coverage._VOL3_IDENTIFIER_CACHE.
    print(f"Clearing Vol3 identifier cache before the {label} arm ...", file=sys.stderr)
    _clear_vol3_cache()

    print(f"Running {label} ISF evaluation ...", file=sys.stderr)
    entries = (
        discover_ground_truth(
            dumps_dir, discover_dumps(dumps_dir), isf_suffix=isf_suffix,
        )
        if verify_ground_truth
        else discover_dumps(dumps_dir, isf_suffix=isf_suffix)
    )
    results = evaluate_corpus(
        entries,
        PLUGINS,
        timeout=timeout,
        isf_suffix=isf_suffix,
        stderr_dir=output_dir / f"stderr_{label}",
    )

    data = coverage_to_dict(results, plugins=PLUGINS)
    arm_path = output_dir / f"plugin_coverage_{label}.json"
    arm_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"\n{label} coverage report: {arm_path}", file=sys.stderr)
    return data


def _guard_cached_results(
    audits: dict[str, StalenessReport],
    *,
    allow_stale: bool,
) -> None:
    """Refuse to compare cached artifacts that no longer describe the corpus.

    The defaults for ``--gt-results`` and ``--pak-results`` name result
    directories that were current when they were written and have been months old
    ever since, with nothing in the run announcing it. Failing closed is the
    point: a warning printed above a summary table is what let a superseded
    measurement stand in as the project's success criterion.
    """
    reported = [
        message for label, audit in audits.items()
        if (message := format_staleness_report(audit, label))
    ]
    if not reported:
        return

    print("\n" + "\n".join(reported), file=sys.stderr)
    if not any(audit.is_stale for audit in audits.values()):
        return
    if allow_stale:
        print(
            "\nProceeding anyway (--allow-stale-results). The numbers below "
            "describe superseded profiles and must not be published as current.",
            file=sys.stderr,
        )
        return
    print(
        "\nRefusing to report a stale comparison. Either re-measure with "
        "--run-fresh, point --gt-results/--pak-results at a current coverage "
        "run, or pass --allow-stale-results to reproduce a historical number "
        "deliberately.",
        file=sys.stderr,
    )
    sys.exit(1)


def describe_arm_asymmetry(
    gt_data: dict[str, Any],
    pak_data: dict[str, Any],
) -> str:
    """Name dumps that only one arm evaluated, or return an empty string.

    ``compare_results`` takes the *union* of dump IDs, so a dump missing from one
    arm still produces eight cells -- with the absent side scored ``n_a``, which
    classifies as a failure. On the full corpus that asymmetry is expected and
    benign: four dumps have no ground truth. On a staged one-dump corpus it means
    the arm silently found nothing, which reads as eight defects rather than as a
    staging error.
    """
    gt_ids = set(_build_run_index(gt_data))
    pak_ids = set(_build_run_index(pak_data))
    gt_only = sorted(gt_ids - pak_ids)
    pak_only = sorted(pak_ids - gt_ids)
    if not gt_only and not pak_only:
        return ""

    lines = [
        "WARNING: the two arms did not evaluate the same dumps. Cells for a "
        "dump only one arm saw are scored 'n_a' on the other side, which "
        "counts as a failure there.",
    ]
    if gt_only:
        lines.append(f"  GT arm only ({len(gt_only)}): " + ", ".join(gt_only))
    if pak_only:
        lines.append(f"  Pakunoda arm only ({len(pak_only)}): " + ", ".join(pak_only))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Ground-truth ISF ablation: compare dwarf2json GT plugin "
            "coverage against Pakunoda plugin coverage to prove Vol3 bugs."
        ),
    )
    parser.add_argument(
        "--gt-results",
        type=Path,
        default=Path(
            "experiments/plugin_coverage_results/gt_v2/plugin_coverage.json"
        ),
        help="Path to GT plugin_coverage.json",
    )
    parser.add_argument(
        "--pak-results",
        type=Path,
        default=Path(
            "experiments/plugin_coverage_results/pakunoda_final10/plugin_coverage.json"
        ),
        help="Path to Pakunoda plugin_coverage.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("experiments/plugin_coverage_results/gt_ablation"),
        help="Output directory for reports",
    )
    parser.add_argument(
        "--run-fresh",
        action="store_true",
        help=(
            "Run Vol3 plugins from scratch instead of loading cached results. "
            "Requires --dumps-dir."
        ),
    )
    parser.add_argument(
        "--dumps-dir",
        type=Path,
        default=Path("experiments/dumps/acquired"),
        help="Directory with dumps (only used with --run-fresh)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Per-plugin timeout in seconds (only used with --run-fresh)",
    )
    parser.add_argument(
        "--allow-stale-results",
        action="store_true",
        help=(
            "Compare cached artifacts even when an ISF they measured has since "
            "been regenerated. Off by default; use it only to reproduce a "
            "historical number deliberately."
        ),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # None, not {}: a fresh run has no cached inputs to audit, which is a
    # different fact from "audited, all clean" and must not serialise the same.
    audits: dict[str, StalenessReport] | None = None

    if args.run_fresh:
        dumps_dir = args.dumps_dir.resolve()

        gt_data = run_coverage_arm(
            "gt", isf_suffix=".gt.isf.json", dumps_dir=dumps_dir,
            output_dir=output_dir, timeout=args.timeout,
            verify_ground_truth=True,
        )
        pak_data = run_coverage_arm(
            "pak", isf_suffix=".isf.json", dumps_dir=dumps_dir,
            output_dir=output_dir, timeout=args.timeout,
        )

        gt_source = f"fresh run on {dumps_dir} (.gt.isf.json)"
        pak_source = f"fresh run on {dumps_dir} (.isf.json)"
    else:
        gt_path = args.gt_results.resolve()
        pak_path = args.pak_results.resolve()

        if not gt_path.exists():
            print(f"Error: GT results not found: {gt_path}", file=sys.stderr)
            sys.exit(1)
        if not pak_path.exists():
            print(
                f"Error: Pakunoda results not found: {pak_path}",
                file=sys.stderr,
            )
            sys.exit(1)

        print(f"Loading GT results: {gt_path}", file=sys.stderr)
        gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
        print(f"Loading Pakunoda results: {pak_path}", file=sys.stderr)
        pak_data = json.loads(pak_path.read_text(encoding="utf-8"))

        audits = {
            "GT": audit_coverage_artifact(gt_path, gt_data),
            "Pakunoda": audit_coverage_artifact(pak_path, pak_data),
        }
        _guard_cached_results(audits, allow_stale=args.allow_stale_results)

        gt_source = str(gt_path)
        pak_source = str(pak_path)

    # Both paths can produce mismatched arms: a fresh run when one arm discovers
    # nothing, a cached run when two independently chosen files cover different
    # dumps. Checked here rather than per-branch so neither is exempt.
    asymmetry = describe_arm_asymmetry(gt_data, pak_data)
    if asymmetry:
        print(f"\n{asymmetry}", file=sys.stderr)

    # Run comparison
    comparisons = compare_results(gt_data, pak_data)
    summary = compute_summary(comparisons)

    # Print summary to stderr
    print(f"\n{'=' * 60}", file=sys.stderr)
    print("GT ABLATION SUMMARY", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    print(
        f"  Total cells:      {summary.total_cells}",
        file=sys.stderr,
    )
    print(
        f"  Both ok:          {summary.both_ok} "
        f"({summary.both_ok / summary.total_cells * 100:.1f}%)",
        file=sys.stderr,
    )
    print(
        f"    of which rows differ: {summary.both_ok_row_divergent} "
        "<-- both ran, disagreed on row count",
        file=sys.stderr,
    )
    print(
        f"  Both fail:        {summary.both_fail} "
        f"({summary.both_fail / summary.total_cells * 100:.1f}%) "
        "<-- Vol3 bugs",
        file=sys.stderr,
    )
    print(
        f"  Only Pak fails:   {summary.pak_only_fail} "
        f"({summary.pak_only_fail / summary.total_cells * 100:.1f}%) "
        "<-- ISF defects",
        file=sys.stderr,
    )
    print(
        f"  Only GT fails:    {summary.gt_only_fail} "
        f"({summary.gt_only_fail / summary.total_cells * 100:.1f}%)",
        file=sys.stderr,
    )
    print(
        f"  GT ok rate:       {summary.gt_ok_rate:.1%}",
        file=sys.stderr,
    )
    print(
        f"  Pak ok rate:      {summary.pak_ok_rate:.1%}",
        file=sys.stderr,
    )
    print(f"{'=' * 60}", file=sys.stderr)
    if summary.both_ok_row_divergent:
        print(
            f"NOTE: {summary.both_ok_row_divergent} of the {summary.both_ok} "
            "'both ok' cells disagree on row count, so a Pakunoda-only failure "
            "count of 0 would still not prove the profiles equivalent. See the "
            "ROW DIVERGENCES section below.",
            file=sys.stderr,
        )

    # Write JSON report
    json_path = output_dir / "gt_ablation.json"
    json_path.write_text(
        json.dumps(
            results_to_dict(
                comparisons, summary, gt_source, pak_source,
                audits=audits, arm_asymmetry=asymmetry,
            ),
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"\nJSON report: {json_path}", file=sys.stderr)

    # Write full ablation LaTeX table
    ablation_tex_path = output_dir / "gt_ablation.tex"
    ablation_tex_path.write_text(
        emit_ablation_latex(comparisons, summary),
        encoding="utf-8",
    )
    print(f"LaTeX ablation table: {ablation_tex_path}", file=sys.stderr)

    # Write compact summary LaTeX table
    summary_tex_path = output_dir / "gt_ablation_summary.tex"
    summary_tex_path.write_text(
        emit_compact_latex(comparisons, summary),
        encoding="utf-8",
    )
    print(f"LaTeX summary table: {summary_tex_path}", file=sys.stderr)

    # Print failure details to stdout
    print(emit_failure_details(comparisons))


if __name__ == "__main__":
    main()
