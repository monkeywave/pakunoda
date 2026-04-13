#!/usr/bin/env python3
"""Generate publication-ready tables and figures from Tier 1 results.

Reads JSON results from experiments/tier1_results/ and produces:
- LaTeX tables (booktabs style) for the paper body
- Markdown tables for README/supplementary
- Summary statistics for the abstract

Usage:
    python experiments/pub_tables.py --results-dir experiments/tier1_results/
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any] | None:
    """Load JSON file, return None if missing."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# LaTeX table generators
# ---------------------------------------------------------------------------


def table_consensus(results_dir: Path) -> str:
    """Generate LaTeX table for multi-struct consensus results."""
    consensus = load_json(results_dir / "consensus.json")
    if not consensus:
        return "% No consensus results found\n"

    per_struct = consensus.get("per_struct", {})
    rows: list[str] = []
    for struct_name, data in per_struct.items():
        rank = data.get("ground_truth_rank", "?")
        eq_rank = data.get("ground_truth_equivalence_class_rank", "?")
        best = data.get("best_score", 0)
        gt_score = data.get("ground_truth_score", 0)
        total = data.get("total_profiles_scored", 0)
        rows.append(
            f"  {struct_name:<16} & {rank:>5} & {eq_rank:>5} "
            f"& {gt_score:>8} & {best:>8} & {total:>6} \\\\"
        )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Multi-struct consensus: per-struct profile ranking}\n"
        "\\label{tab:consensus}\n"
        "\\begin{tabular}{lrrrrr}\n"
        "\\toprule\n"
        "Struct Type & Rank & Eq. Rank & GT Score & Best & Total \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def _fmt_gap(disc: dict[str, Any], struct: str) -> str:
    """Render a discrimination gap cell, or '---' if absent."""
    entry = disc.get(struct) if isinstance(disc, dict) else None
    if not entry or "gap" not in entry:
        return "---"
    return f"{entry['gap']:+.1f}"


def table_cv(results_dir: Path) -> str:
    """Generate LaTeX table for cross-validation results.

    Reads the cv_results.json shape produced by cross_validate_hmm.py:
      {"lovo": [{"fold","train_profiles","test_profiles",
                 "discrimination":{struct:{"gap":...}},"train_time_s"}, ...],
       "temporal": {"fold","train_profiles","test_profiles",...}}
    """
    cv = load_json(results_dir / "cv.json")
    if not cv:
        return "% No CV results found\n"

    structs = ("task_struct", "cred", "module")

    lovo_rows: list[str] = []
    for fold in cv.get("lovo", []) or []:
        name = fold.get("fold", "?")
        n_train = fold.get("train_profiles", 0)
        n_test = fold.get("test_profiles", 0)
        disc = fold.get("discrimination", {}) or {}
        gap_cells = " & ".join(_fmt_gap(disc, s) for s in structs)
        train_s = fold.get("train_time_s", 0)
        lovo_rows.append(
            f"  {name:<8} & {n_train:>6} & {n_test:>5} & {gap_cells} & {train_s:>6.0f} \\\\"
        )
    if not lovo_rows:
        lovo_rows.append("  \\multicolumn{7}{l}{\\textit{No LOVO folds}} \\\\")

    temporal_block = ""
    temporal = cv.get("temporal") or {}
    if temporal and "error" not in temporal:
        n_train = temporal.get("train_profiles", 0)
        n_test = temporal.get("test_profiles", 0)
        disc = temporal.get("discrimination", {}) or {}
        gap_cells = " & ".join(_fmt_gap(disc, s) for s in structs)
        train_s = temporal.get("train_time_s", 0)
        split_at = temporal.get("split_at_major", "?")
        temporal_block = (
            "\\midrule\n"
            f"  \\textit{{temporal $\\leq${split_at}}} & {n_train:>6} & {n_test:>5} "
            f"& {gap_cells} & {train_s:>6.0f} \\\\\n"
        )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Leave-one-version-out and temporal cross-validation "
        "(discrimination gap in nats: correct $-$ wrong-struct log-likelihood)}\n"
        "\\label{tab:cv}\n"
        "\\begin{tabular}{lrrrrrr}\n"
        "\\toprule\n"
        "Fold & Train & Test & task\\_struct & cred & module & Time (s) \\\\\n"
        "\\midrule\n"
        + "\n".join(lovo_rows) + "\n"
        + temporal_block
        + "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def table_baselines(results_dir: Path) -> str:
    """Generate LaTeX table for baseline comparison across all three structs."""
    structs = ("task_struct", "cred", "module")
    per_struct: dict[str, dict[str, Any]] = {}
    for s in structs:
        data = load_json(results_dir / f"consensus_{s}.json")
        if data:
            per_struct[s] = data
    if not per_struct:
        return "% No baseline results found\n"

    rows: list[str] = []
    for struct_name, consensus in per_struct.items():
        baselines = consensus.get("baselines", {}) or {}
        for method, info in baselines.items():
            cand = info.get("candidates", "?")
            found = "Yes" if info.get("ground_truth_found") else "No"
            elapsed = info.get("elapsed_s", 0)
            elapsed_s = f"{elapsed:>6.3f}" if isinstance(elapsed, (int, float)) else str(elapsed)
            rows.append(
                f"  {struct_name:<12} & {method:<20} & {cand:>8} & {found:>4} & {elapsed_s} \\\\"
            )
        gt_rank = consensus.get("ground_truth_rank", "?")
        rows.append(
            f"  {struct_name:<12} & {'field-type scoring':<20} & {gt_rank:>8} & {'Yes':>4} & {'---':>6} \\\\"
        )
        rows.append("  \\midrule")
    if rows and rows[-1] == "  \\midrule":
        rows.pop()

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Baseline comparison for profile selection (all three structs)}\n"
        "\\label{tab:baselines}\n"
        "\\begin{tabular}{llrrr}\n"
        "\\toprule\n"
        "Struct & Method & Candidates & GT Found & Time (s) \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


# ---------------------------------------------------------------------------
# Markdown generators
# ---------------------------------------------------------------------------


def markdown_summary(results_dir: Path) -> str:
    """Generate a Markdown summary of all results."""
    lines = ["# Tier 1 Experiment Results\n"]

    summary = load_json(results_dir / "tier1_summary.json")
    if summary:
        lines.append(f"**Date**: {summary.get('timestamp', '?')}")
        lines.append(
            f"**Total runtime**: {summary.get('total_elapsed_s', 0):.0f}s\n"
        )

    consensus = load_json(results_dir / "consensus.json")
    if consensus:
        lines.append("## Multi-Struct Consensus\n")
        lines.append("| Struct | Rank | Eq. Class | GT Score | Best | N |")
        lines.append("|--------|------|-----------|----------|------|---|")
        for name, data in consensus.get("per_struct", {}).items():
            lines.append(
                f"| {name} | {data.get('ground_truth_rank', '?')} "
                f"| {data.get('ground_truth_equivalence_class_rank', '?')} "
                f"| {data.get('ground_truth_score', '?')} "
                f"| {data.get('best_score', '?')} "
                f"| {data.get('total_profiles_scored', '?')} |"
            )
        lines.append("")

    cv = load_json(results_dir / "cv.json")
    if cv:
        lines.append("## Cross-Validation\n")
        lovo = cv.get("lovo", []) or []
        lines.append(f"- LOVO folds: {len(lovo)}")
        lines.append(f"- Total profiles: {cv.get('num_profiles', '?')}")
        if lovo:
            lines.append("")
            lines.append("| Fold | Train | Test | task_struct gap | cred gap | module gap | Time (s) |")
            lines.append("|------|-------|------|-----------------|----------|------------|----------|")
            for fold in lovo:
                disc = fold.get("discrimination", {}) or {}
                lines.append(
                    f"| {fold.get('fold','?')} "
                    f"| {fold.get('train_profiles',0)} "
                    f"| {fold.get('test_profiles',0)} "
                    f"| {_fmt_gap(disc, 'task_struct')} "
                    f"| {_fmt_gap(disc, 'cred')} "
                    f"| {_fmt_gap(disc, 'module')} "
                    f"| {fold.get('train_time_s',0):.0f} |"
                )
        temporal = cv.get("temporal") or {}
        if temporal and "error" not in temporal:
            lines.append("")
            lines.append(f"- Temporal split at major={temporal.get('split_at_major','?')}: "
                         f"train={temporal.get('train_profiles',0)}, "
                         f"test={temporal.get('test_profiles',0)}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate publication tables from Tier 1 results.",
    )
    parser.add_argument(
        "--results-dir", type=Path,
        default=Path("experiments/tier1_results"),
        help="Directory containing result JSON files",
    )
    parser.add_argument(
        "--output-dir", type=Path,
        default=Path("experiments/tier1_results/pub"),
        help="Output directory for tables and figures",
    )
    parser.add_argument(
        "--format", choices=["latex", "markdown", "all"], default="all",
        help="Output format",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)

    print(f"Generating publication tables from {args.results_dir}")

    if args.format in ("latex", "all"):
        tables = [
            ("consensus.tex", table_consensus(args.results_dir)),
            ("cv.tex", table_cv(args.results_dir)),
            ("baselines.tex", table_baselines(args.results_dir)),
        ]
        for name, content in tables:
            path = out / name
            path.write_text(content, encoding="utf-8")
            print(f"  {path}")

    if args.format in ("markdown", "all"):
        md = markdown_summary(args.results_dir)
        path = out / "summary.md"
        path.write_text(md, encoding="utf-8")
        print(f"  {path}")

    print("Done.")


if __name__ == "__main__":
    main()
