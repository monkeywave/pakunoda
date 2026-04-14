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


def _tex_escape(s: str) -> str:
    """Escape characters that LaTeX interprets specially in text mode."""
    return s.replace("_", r"\_")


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
    """Render a discrimination gap cell, or '---' if absent.

    Prefers ``gap_neglog10e`` (Gumbel E-value mode) over ``gap`` (bit-score
    modes). Returns ``\\textit{N/A}`` when neither key is present and the
    entry simply exists — this mirrors graceful-degrade for partial reruns.
    """
    entry = disc.get(struct) if isinstance(disc, dict) else None
    if not entry:
        return "---"
    if "gap_neglog10e" in entry:
        return f"{entry['gap_neglog10e']:+.2f}"
    if "gap" in entry:
        return f"{entry['gap']:+.1f}"
    return "\\textit{N/A}"


def _detect_gap_unit(cv: dict[str, Any]) -> tuple[str, str]:
    """Return (unit_label, null_source) inferred from the first discrimination entry.

    unit_label is one of ``"neglog10e"`` or ``"bits"``.
    """
    for fold in cv.get("lovo", []) or []:
        disc = fold.get("discrimination", {}) or {}
        for entry in disc.values():
            if not isinstance(entry, dict):
                continue
            if "gap_neglog10e" in entry:
                return "neglog10e", str(entry.get("null_source", "?"))
            if "gap" in entry:
                return "bits", str(entry.get("null_source", "?"))
    temporal = cv.get("temporal") or {}
    if isinstance(temporal, dict):
        disc = temporal.get("discrimination", {}) or {}
        for entry in disc.values():
            if not isinstance(entry, dict):
                continue
            if "gap_neglog10e" in entry:
                return "neglog10e", str(entry.get("null_source", "?"))
            if "gap" in entry:
                return "bits", str(entry.get("null_source", "?"))
    return "bits", "unknown"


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

    unit_label, null_source = _detect_gap_unit(cv)
    if unit_label == "neglog10e":
        unit_desc = "discrimination gap in $-\\log_{10}$ E-value (HMMER convention)"
        footnote_text = (
            "Scores in $-\\log_{10}$ E-value (HMMER E-value convention). "
            f"Null source: {_tex_escape(null_source)}. "
            "LOVO folds share $\\geq$99\\% of training data; per-fold results "
            "show consistent positive direction rather than independent pass/fail."
        )
    else:
        unit_desc = "discrimination gap in bits (HMMER bit-score convention)"
        footnote_text = (
            "Scores in bits (log2). "
            f"Null source: {_tex_escape(null_source)}. "
            "LOVO folds share $\\geq$99\\% of training data; per-fold results "
            "show consistent positive direction rather than independent pass/fail."
        )
    footnote_row = (
        "  \\multicolumn{7}{l}{\\footnotesize " + footnote_text + "} \\\\\n"
    )

    bootstrap_block = _format_bootstrap_ci_block(cv, structs)
    top_k_block = _format_global_top_k_block(cv, structs)
    perm_block = _format_permutation_block(cv)

    top_k_ranking_note = (
        " Top-k under \\texttt{empirical\\_gumbel} null mode uses "
        "$-\\log_{10}$ E-value ranking; otherwise raw bit-score ranking."
    ) if unit_label == "neglog10e" else ""

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Leave-one-version-out and temporal cross-validation "
        "(" + unit_desc + ": correct $-$ "
        "null-baseline log-odds). Global top-k computed against the full "
        "15-struct HMM catalog trained on all profiles (non-LOVO); per-fold "
        "discrimination uses the standard LOVO protocol." + top_k_ranking_note + "}\n"
        "\\label{tab:cv}\n"
        "\\begin{tabular}{lrrrrrr}\n"
        "\\toprule\n"
        + footnote_row
        + "Fold & Train & Test & task\\_struct & cred & module & Time (s) \\\\\n"
        "\\midrule\n"
        + "\n".join(lovo_rows) + "\n"
        + temporal_block
        + bootstrap_block
        + top_k_block
        + perm_block
        + "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def _format_bootstrap_ci_block(cv: dict[str, Any], structs: tuple[str, ...]) -> str:
    """Render block-bootstrap CI rows, or a placeholder if the key is absent."""
    ci = cv.get("lovo_bootstrap_ci") or {}
    if not ci:
        return (
            "\\midrule\n"
            "  \\multicolumn{7}{l}{\\textit{block-bootstrap CI: N/A "
            "(rerun required)}} \\\\\n"
        )
    rows = ["\\midrule\n"]
    for struct in structs:
        entry = ci.get(struct) or {}
        if not entry:
            cell = "---"
        else:
            cell = (
                f"{entry.get('mean', 0):.2f} "
                f"[{entry.get('ci_low', 0):.2f}, {entry.get('ci_high', 0):.2f}]"
            )
        rows.append(
            f"  \\textit{{bootstrap {_tex_escape(struct)}}} & "
            f"\\multicolumn{{6}}{{l}}{{{cell}}} \\\\\n"
        )
    return "".join(rows)


def _format_global_top_k_block(cv: dict[str, Any], structs: tuple[str, ...]) -> str:
    """Render global top-k rank-1 fraction rows, or a placeholder if missing."""
    gtk = cv.get("global_top_k") or {}
    per_struct = gtk.get("per_struct") or {}
    if not per_struct:
        return (
            "\\midrule\n"
            "  \\multicolumn{7}{l}{\\textit{global top-k: N/A "
            "(rerun required)}} \\\\\n"
        )
    rows = ["\\midrule\n"]
    overall = gtk.get("overall") or {}
    overall_text = (
        f"global top-k (all {gtk.get('num_models', '?')} models): "
        f"rank-1 {overall.get('rank_1_fraction', 0):.3f} "
        f"on {overall.get('num_layouts_scored', 0)} layouts"
    )
    rows.append(
        "  \\multicolumn{7}{l}{\\textit{" + overall_text + "}} \\\\\n"
    )
    for struct in structs:
        stats = per_struct.get(struct) or {}
        if not stats:
            cell = "---"
        else:
            cell = (
                f"rank-1 {stats.get('rank_1_fraction', 0):.3f} "
                f"(tied class {stats.get('mean_tied_class_size', 0):.1f}, "
                f"n={stats.get('num_layouts_scored', 0)})"
            )
        rows.append(
            f"  \\textit{{top-k {_tex_escape(struct)}}} & "
            f"\\multicolumn{{6}}{{l}}{{{cell}}} \\\\\n"
        )
    return "".join(rows)


def _format_permutation_block(cv: dict[str, Any]) -> str:
    """Render the permutation-test p-value row, or a placeholder."""
    perm = cv.get("permutation_test") or {}
    if not perm:
        return (
            "\\midrule\n"
            "  \\multicolumn{7}{l}{\\textit{permutation test: N/A "
            "(rerun required)}} \\\\\n"
        )
    perm_text = (
        f"permutation test: observed rank-1 "
        f"{perm.get('observed_rank_1_fraction', 0):.3f}, "
        f"p-value {perm.get('p_value', 1.0):.4f} "
        f"({perm.get('num_permutations', 0)} permutations)"
    )
    return (
        "\\midrule\n"
        "  \\multicolumn{7}{l}{\\textit{" + perm_text + "}} \\\\\n"
    )


_LENGTH_NORM_ABLATION_VARIANTS: tuple[tuple[str, str, str], ...] = (
    # (filename, LaTeX label, Markdown label)
    ("cv.json", "raw", "raw"),
    ("cv_length_normalized.json", r"$\div M$", "÷M"),
    ("cv_length_normalized_sqrt.json", r"$\div \sqrt{M}$", "÷√M"),
)


def _collect_length_norm_ablation_rows(
    results_dir: Path,
) -> tuple[list[tuple[str, str, dict[str, Any]]], list[str]] | None:
    """Load the ablation variants and return loaded-list + sorted struct names.

    Returns ``None`` if fewer than 2 variants have usable ``global_top_k``
    payloads. Each loaded entry is ``(tex_label, md_label, cv_dict)``.
    """
    loaded: list[tuple[str, str, dict[str, Any]]] = []
    for filename, tex_label, md_label in _LENGTH_NORM_ABLATION_VARIANTS:
        data = load_json(results_dir / filename)
        if data and data.get("global_top_k"):
            loaded.append((tex_label, md_label, data))
    if len(loaded) < 2:
        return None

    all_structs: list[str] = []
    seen: set[str] = set()
    for _, _, data in loaded:
        for name in (data["global_top_k"].get("per_struct") or {}).keys():
            if name not in seen:
                seen.add(name)
                all_structs.append(name)
    all_structs.sort()
    return loaded, all_structs


def _struct_rank1_fraction(data: dict[str, Any], struct: str) -> float | None:
    per_struct = data["global_top_k"].get("per_struct") or {}
    stats = per_struct.get(struct) or {}
    return stats.get("rank_1_fraction")


def _overall_rank1_fraction(data: dict[str, Any]) -> float | None:
    return (data["global_top_k"].get("overall") or {}).get("rank_1_fraction")


def table_cv_length_norm_ablation(results_dir: Path) -> str:
    """Generate LaTeX table comparing per-struct rank-1 across ranking metrics.

    Reads the primary ``cv.json`` (raw_bits) plus two optional
    ``cv_length_normalized.json`` / ``cv_length_normalized_sqrt.json`` files.
    Returns a placeholder comment if fewer than two variants are present.
    """
    collected = _collect_length_norm_ablation_rows(results_dir)
    if collected is None:
        return "% length-norm ablation: not enough variants (need at least 2 cv_*.json files)\n"
    loaded, all_structs = collected

    col_spec = "l" + "r" * len(loaded)
    header_cells = " & ".join(["Struct"] + [tex_label for tex_label, _, _ in loaded])
    rows: list[str] = []
    for struct in all_structs:
        cells = [_tex_escape(struct)]
        for _, _, data in loaded:
            frac = _struct_rank1_fraction(data, struct)
            cells.append("---" if frac is None else f"{frac * 100:.2f}\\%")
        rows.append("  " + " & ".join(cells) + " \\\\")

    overall_cells = [r"\textit{overall}"]
    for _, _, data in loaded:
        ov = _overall_rank1_fraction(data)
        overall_cells.append("---" if ov is None else f"{ov * 100:.2f}\\%")
    overall_row = "  " + " & ".join(overall_cells) + " \\\\"

    caption = (
        "Length-bias ablation: per-struct rank-1 under three post-hoc transforms "
        "of the cached 128{,}229 $\\times$ 15 layout$\\times$model bit\\_score matrix. "
        "``raw'' is the paper primary; ``$\\div M$'' divides each column by its HMM's "
        "match-state count (naive length normalization); ``$\\div \\sqrt{M}$'' divides "
        "by the square root (milder correction). All three reruns share the same "
        "cached score matrix --- only the post-hoc transform differs. "
        "Empirically, no single correction recovers the 7 pointer-dominated structs "
        "(\\texttt{mm\\_struct}, \\texttt{list\\_head}, \\texttt{sk\\_buff}, "
        "\\texttt{net\\_device}, \\texttt{socket}, \\texttt{fs\\_struct}, "
        "\\texttt{mount}), which motivates the per-column distribution model in "
        "Section~\\ref{sec:hmm-calibration}."
    )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        f"\\caption{{{caption}}}\n"
        "\\label{tab:cv-length-norm-ablation}\n"
        f"\\begin{{tabular}}{{{col_spec}}}\n"
        "\\toprule\n"
        f"{header_cells} \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\midrule\n"
        f"{overall_row}\n"
        "\\bottomrule\n"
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

    collected = _collect_length_norm_ablation_rows(results_dir)
    if collected is not None:
        loaded, all_structs = collected
        lines.append("")
        lines.append("## Length-bias ablation\n")
        header = "| Struct | " + " | ".join(md for _, md, _ in loaded) + " |"
        sep = "|--------|" + "|".join("------" for _ in loaded) + "|"
        lines.append(header)
        lines.append(sep)
        for struct in all_structs:
            cells = [struct]
            for _, _, data in loaded:
                frac = _struct_rank1_fraction(data, struct)
                cells.append("---" if frac is None else f"{frac * 100:.2f}%")
            lines.append("| " + " | ".join(cells) + " |")
        overall_cells = ["**overall**"]
        for _, _, data in loaded:
            ov = _overall_rank1_fraction(data)
            overall_cells.append("---" if ov is None else f"**{ov * 100:.2f}%**")
        lines.append("| " + " | ".join(overall_cells) + " |")
        lines.append("")
        lines.append(
            "Naive ÷M over-corrects (smallest-M model dominates). "
            "÷√M is milder but still breaks 4 previously-good structs while "
            "recovering only 2. Neither single transform recovers the 7 "
            "pointer-dominated structs."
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
            ("cv_length_norm_ablation.tex",
             table_cv_length_norm_ablation(args.results_dir)),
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
