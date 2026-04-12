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


def table_cv(results_dir: Path) -> str:
    """Generate LaTeX table for cross-validation results."""
    cv = load_json(results_dir / "cv.json")
    if not cv:
        return "% No CV results found\n"

    rows: list[str] = []
    for fold in cv.get("folds", []):
        version = fold.get("held_out_version", "?")
        n_train = fold.get("num_train", 0)
        n_test = fold.get("num_test", 0)
        metrics = fold.get("metrics", {})
        disc = metrics.get("discrimination_pass_rate", 0)
        rows.append(
            f"  {version:<12} & {n_train:>6} & {n_test:>5} "
            f"& {disc:>6.1%} \\\\"
        )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Leave-one-version-out cross-validation results}\n"
        "\\label{tab:cv}\n"
        "\\begin{tabular}{lrrr}\n"
        "\\toprule\n"
        "Held-out Version & Train & Test & Disc. Rate \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def table_baselines(results_dir: Path) -> str:
    """Generate LaTeX table for baseline comparison."""
    # Baselines are embedded in consensus results
    consensus = load_json(results_dir / "consensus_task_struct.json")
    if not consensus:
        return "% No baseline results found\n"

    baselines = consensus.get("baselines", {})
    if not baselines:
        return "% No baseline data in results\n"

    rows: list[str] = []
    for method, info in baselines.items():
        cand = info.get("candidates", "?")
        found = "Yes" if info.get("ground_truth_found") else "No"
        elapsed = info.get("elapsed_s", 0)
        rows.append(
            f"  {method:<20} & {cand:>8} & {found:>4} & {elapsed:>6.3f} \\\\"
        )

    # Add our method row
    gt_rank = consensus.get("ground_truth_rank", "?")
    total = consensus.get("total_profiles_scored", "?")
    rows.append(
        f"  {'field-type scoring':<20} & {gt_rank:>8} & {'Yes':>4} & {'—':>6} \\\\"
    )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Baseline comparison for profile selection}\n"
        "\\label{tab:baselines}\n"
        "\\begin{tabular}{lrrr}\n"
        "\\toprule\n"
        "Method & Candidates & GT Found & Time (s) \\\\\n"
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
        folds = cv.get("folds", [])
        if folds:
            lines.append(f"- Folds: {len(folds)}")
            lines.append(
                f"- Experiment type: {cv.get('experiment_type', '?')}\n"
            )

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
