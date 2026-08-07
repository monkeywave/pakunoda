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

from _shared import ratio, tex_escape
from run_plugin_coverage import classify_failure


_json_cache: dict[Path, dict[str, Any] | None] = {}


def load_json(path: Path) -> dict[str, Any] | None:
    """Load JSON file, return None if missing. Results are cached."""
    resolved = path.resolve()
    if resolved in _json_cache:
        return _json_cache[resolved]
    if not path.exists():
        _json_cache[resolved] = None
        return None
    result = json.loads(path.read_text(encoding="utf-8"))
    _json_cache[resolved] = result
    return result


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
            f"Null source: {tex_escape(null_source)}. "
            "LOVO folds share $\\geq$99\\% of training data; per-fold results "
            "show consistent positive direction rather than independent pass/fail."
        )
    else:
        unit_desc = "discrimination gap in bits (HMMER bit-score convention)"
        footnote_text = (
            "Scores in bits (log2). "
            f"Null source: {tex_escape(null_source)}. "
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
            f"  \\textit{{bootstrap {tex_escape(struct)}}} & "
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
            f"  \\textit{{top-k {tex_escape(struct)}}} & "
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
        cells = [tex_escape(struct)]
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


# ---------------------------------------------------------------------------
# R6 design figures
# ---------------------------------------------------------------------------

#: Where ``measure_r6_targets.py`` writes its artifact. It lives beside the
#: results tree rather than inside it, like the plugin-coverage results, so the
#: lookup mirrors that one instead of assuming a sibling file.
R6_TARGETS_DIRNAME = "r6_targets"
R6_TARGETS_FILENAME = "r6_targets.json"

#: The recall rule quoted in the table, and the one deliberately left out.
#: ``by_address_any_name`` reaches 100 % only by crediting a name found at a
#: different address, which for a Volatility profile is not a recovery, so the
#: artifact marks it unquotable and this table honours that.
R6_QUOTED_RECALL_RULES: tuple[tuple[str, str], ...] = (
    ("by_name", "name present anywhere in the reconstruction"),
    ("by_address_exact", "name present at the ground-truth address"),
)

#: Fallback wording for a relocated profile, used when the artifact is older than
#: its own ``load_base_warning`` field. The table must be able to say this even for
#: an artifact that could not.
R6_LOAD_BASE_WARNING = (
    "the profiles do not share a load base, so the recall figures above describe "
    "one relocation rather than per-symbol misses; de-shift and re-measure before "
    "quoting them"
)


def _load_r6_targets(results_dir: Path) -> dict[str, Any] | None:
    """Load the R6 design-figure artifact, or None when it was never measured.

    An explicitly-passed results directory wins so a caller can stage the
    artifact alongside the other results; otherwise the canonical
    ``experiments/r6_targets/`` location is read. Returns None instead of
    raising, because an unmeasured figure must degrade to a placeholder rather
    than break the paper build.
    """
    candidates = (
        results_dir / R6_TARGETS_FILENAME,
        results_dir.parent / R6_TARGETS_DIRNAME / R6_TARGETS_FILENAME,
    )
    for candidate in candidates:
        data = load_json(candidate)
        if data is not None:
            return data
    return None


def _r6_recall_rows(text: dict[str, Any]) -> list[str]:
    """One row per quotable recall rule, naming the rule in the row itself."""
    figures = text.get("figures", {}) or {}
    rows: list[str] = []
    for key, gloss in R6_QUOTED_RECALL_RULES:
        figure = figures.get(key) or {}
        if not figure:
            continue
        rows.append(
            f"  text recall ({tex_escape(key)}) & {gloss} & "
            f"{figure.get('recovered', 0)}/{figure.get('total', 0)} "
            f"({figure.get('rate', 0) * 100:.4f}\\%) \\\\"
        )
    return rows


def _r6_load_base_delta(text: dict[str, Any]) -> int:
    """The recorded modal load-base delta, or 0 for an artifact predating it."""
    delta = text.get("load_base_delta", 0)
    return delta if isinstance(delta, int) else 0


def _r6_load_base_row(text: dict[str, Any]) -> str:
    """The row that says which base the recall figures above were measured on.

    Its own row rather than a clause in the caption: the recall figures compare
    absolute addresses, so at a nonzero delta they describe one relocation and not
    per-symbol misses, and a reader must not have to infer that from a residual of
    zero sitting beside a recall of zero.
    """
    delta = _r6_load_base_delta(text)
    rendered = "0 (same base)" if delta == 0 else f"\\texttt{{{delta:#x}}}"
    return (
        "  load-base delta & modal reconstruction-minus-ground-truth offset; "
        "removed before the residual below, not before the recall figures above "
        f"& {rendered} \\\\"
    )


def _r6_relocation_caveats(text: dict[str, Any]) -> list[str]:
    """The warning a nonzero load-base delta puts under the table, else nothing."""
    if _r6_load_base_delta(text) == 0:
        return []
    warning = text.get("load_base_warning") or R6_LOAD_BASE_WARNING
    return [str(warning)]


def table_r6_targets(results_dir: Path) -> str:
    """Generate the LaTeX table for the three R6 design figures.

    Reads the artifact ``experiments/measure_r6_targets.py`` writes, so every
    number in the paper's design-figure table is the one that command last
    derived, stamped with the commit it derived it at. Returns a placeholder
    comment when the artifact is absent.
    """
    data = _load_r6_targets(results_dir)
    if not data:
        return (
            "% No R6 design figures found "
            "(run: python experiments/measure_r6_targets.py)\n"
        )

    split = data.get("split", {}) or {}
    fops = data.get("fops", {}) or {}
    text = data.get("text", {}) or {}
    struct_name = fops.get("struct_name", "file_operations")

    rows = [
        f"  recovery targets & Vol3-required symbols absent from the "
        f"reconstruction but present in ground truth & "
        f"{split.get('derived_target_count', 0)} of "
        f"{split.get('required_total', 0)} \\\\",
        f"  {tex_escape(struct_name)} instances & instances in ground truth, "
        f"pointers to the struct excluded & {fops.get('instances', 0)} "
        f"({fops.get('pointers', 0)} pointers) \\\\",
        *_r6_recall_rows(text),
        _r6_load_base_row(text),
        f"  duplicate-name residual & text symbols resolved to a different "
        f"instance, on a common load base & "
        f"{text.get('duplicate_names_higher', 0)} of "
        f"{text.get('duplicate_name_total', 0)} above ground truth \\\\",
    ]

    caption = (
        "R6 design figures for "
        f"\\texttt{{{tex_escape(Path(str(data.get('dump_stem', '?'))).name)}}}, "
        f"re-derived at commit \\texttt{{{tex_escape(str(data.get('commit', '?')))}}}. "
        "Text recall is reported under the two rules that stand on their own; a "
        "third rule that credits a name found at a different address reaches "
        "100\\% and is recorded in the artifact as a diagnostic only. The recall "
        "figures compare absolute addresses, while the duplicate-name residual is "
        "measured after removing one constant load-base offset, so the two are "
        "independent populations rather than one derived from the other: the "
        "residual counts names and the recall rules count address groups. Every "
        "residual group falling on the same side of ground truth is evidence of a "
        "single resolution rule rather than independent ambiguities"
    )
    caveat_rows = "".join(
        "  \\multicolumn{3}{l}{\\footnotesize " + tex_escape(str(caveat)) + "} \\\\\n"
        for caveat in (
            *_r6_relocation_caveats(text),
            *(split.get("caveats", []) or []),
        )
    )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        f"\\caption{{{caption}}}\n"
        "\\label{tab:r6-targets}\n"
        "\\begin{tabular}{llr}\n"
        "\\toprule\n"
        "\\textbf{Figure} & \\textbf{Definition} & \\textbf{Value} \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        + (("\\midrule\n" + caveat_rows) if caveat_rows else "")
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


#: Number of dumps the paper's plugin-coverage table is expected to report on.
#: A mismatch means the results directory is not the corpus the text describes,
#: which previously let a stale summary from an earlier corpus be published.
EXPECTED_COVERAGE_DUMPS = 20

#: Coverage run the paper's tables are built from. Named explicitly because the
#: results directory accumulates one subdirectory per run, while the top-level
#: ``plugin_coverage.json`` is a stale 2026-04-30 artifact from an older corpus
#: (86/160) that the candidate search would otherwise silently prefer.
CANONICAL_COVERAGE_RUN = "pakunoda_final11"


def _load_plugin_coverage_summary(
    results_dir: Path,
    *,
    strict: bool = True,
) -> dict[str, Any] | None:
    """Load plugin-coverage summary for the golden-diff pipeline.

    Recomputes from the raw per-dump ``plugin_coverage.json`` whenever that
    file is present, and uses a pre-aggregated
    ``plugin_coverage_summary.json`` only as a fallback. The preference used
    to run the other way, which meant a summary frozen against an earlier
    corpus kept being published after the underlying results had been
    regenerated.

    With *strict* (the default) a summary is rejected rather than returned
    when it disagrees with the raw results, when the raw results contain
    mixed ISF provenance, or when the dump count is not
    ``EXPECTED_COVERAGE_DUMPS``.

    Raises:
        ValueError: on any of the strict conditions above.
    """
    # An explicitly-passed directory wins; otherwise only the canonical run is
    # accepted. The top-level plugin_coverage.json is deliberately NOT a
    # fallback: it is a stale 2026-04-30 artifact reporting 86/160, and it
    # passes every strict gate below (num_dumps is 20 and its provenance is
    # uniform), so treating it as a fallback meant a renamed or missing
    # canonical run would silently publish 86/160 instead of raising.
    coverage_root = results_dir.parent / "plugin_coverage_results"
    raw_candidates = [
        results_dir / "plugin_coverage.json",
        coverage_root / CANONICAL_COVERAGE_RUN / "plugin_coverage.json",
    ]
    raw: dict[str, Any] | None = None
    raw_path: Path | None = None
    for candidate in raw_candidates:
        raw = load_json(candidate)
        if raw is not None:
            raw_path = candidate
            break

    summary_candidates = [
        results_dir / "plugin_coverage_summary.json",
        coverage_root / CANONICAL_COVERAGE_RUN / "plugin_coverage_summary.json",
    ]
    frozen: dict[str, Any] | None = None
    frozen_path: Path | None = None
    for candidate in summary_candidates:
        frozen = load_json(candidate)
        if frozen is not None:
            frozen_path = candidate
            break

    if raw is None:
        if frozen is None:
            return None
        if strict:
            raise ValueError(
                f"{frozen_path} exists but the raw plugin_coverage.json it was "
                f"derived from does not. A frozen summary cannot be validated "
                f"on its own; regenerate the raw results or pass strict=False."
            )
        return frozen

    summary = _aggregate_plugin_coverage(raw)

    if strict:
        _check_coverage_provenance(raw, raw_path)

        if summary["num_dumps"] != EXPECTED_COVERAGE_DUMPS:
            raise ValueError(
                f"{raw_path}: plugin coverage reports "
                f"{summary['num_dumps']} testable dump(s), expected "
                f"{EXPECTED_COVERAGE_DUMPS}. Either the corpus changed (update "
                f"EXPECTED_COVERAGE_DUMPS and the paper text together) or the "
                f"results are incomplete."
            )

        if frozen is not None:
            drift = {
                key: (frozen.get(key), summary.get(key))
                for key in ("num_dumps", "total_ok", "total_runs")
                if frozen.get(key) != summary.get(key)
            }
            if drift:
                raise ValueError(
                    f"{frozen_path} is stale relative to {raw_path}: "
                    + ", ".join(
                        f"{k} frozen={f!r} recomputed={r!r}"
                        for k, (f, r) in drift.items()
                    )
                    + ". Delete the frozen summary so tables are built from the "
                      "raw results, or regenerate it."
                )

    return summary


def _check_coverage_provenance(raw: dict[str, Any], raw_path: Path | None) -> None:
    """Reject a coverage report whose rows do not share one ISF provenance.

    ``run_plugin_coverage.py`` records ``suffix_matched=False`` when a dump
    lacked the requested ISF and a differently-sourced one was substituted.
    A report mixing both cannot be labelled as either class.
    """
    mixed = [
        d.get("dump_id", "?")
        for d in raw.get("results", [])
        if d.get("suffix_matched") is False
    ]
    if mixed:
        raise ValueError(
            f"{raw_path}: {len(mixed)} dump(s) used a substituted ISF and are "
            f"flagged suffix_matched=false: {', '.join(sorted(mixed))}. This "
            f"report mixes ISF provenance and must not be published as a "
            f"single class. Re-run run_plugin_coverage.py without "
            f"--allow-suffix-fallback."
        )

    # Reports produced before provenance tracking existed carry no flag at
    # all. Infer provenance from the recorded ISF paths so those older
    # reports are still checked rather than silently trusted.
    suffixes = {
        ".gt.isf.json" if str(d.get("isf_path", "")).endswith(".gt.isf.json")
        else ".isf.json"
        for d in raw.get("results", [])
    }
    if len(suffixes) > 1:
        offenders = [
            f"{d.get('dump_id','?')} -> {Path(str(d.get('isf_path',''))).name}"
            for d in raw.get("results", [])
            if not str(d.get("isf_path", "")).endswith(".gt.isf.json")
        ]
        raise ValueError(
            f"{raw_path}: ISF paths mix ground-truth (.gt.isf.json) and "
            f"reconstructed (.isf.json) profiles within one report. "
            f"Non-ground-truth rows: {', '.join(sorted(offenders))}. "
            f"Split the run per provenance."
        )


def _aggregate_plugin_coverage(raw: dict[str, Any]) -> dict[str, Any]:
    """Compute plugin-coverage summary statistics from raw per-dump results.

    Excludes the dumps listed in :data:`UNTESTABLE_DUMPS` and names them in
    ``excluded_dumps``, so a shrunken denominator is visible in the summary
    instead of having to be inferred from the count. Only the ids appear here;
    the reasons live in :data:`UNTESTABLE_DUMPS` because this summary is a
    comparison baseline and prose that gets reworded would break it.
    """
    plugin_names: list[str] = raw.get("plugins", [])
    per_dump_results: list[dict[str, Any]] = raw.get("results", [])

    testable_dumps = [d for d in per_dump_results if not _is_untestable_dump(d)]
    excluded_dumps = sorted(
        d["dump_id"] for d in per_dump_results if _is_untestable_dump(d)
    )
    num_dumps = len(testable_dumps)

    # Aggregate per-plugin stats
    per_plugin: dict[str, dict[str, Any]] = {}
    total_ok = 0
    total_runs = 0
    for plugin in plugin_names:
        ok = 0
        total = 0
        for dump in testable_dumps:
            for run in dump.get("plugin_runs", []):
                if run.get("plugin") == plugin:
                    total += 1
                    if run.get("status") == "ok":
                        ok += 1
        per_plugin[plugin] = {
            "ok": ok,
            "total": total,
            "rate": ratio(ok, total),
        }
        total_ok += ok
        total_runs += total

    overall_pass_rate = ratio(total_ok, total_runs)

    # Failures grouped by class. ``stack_fail`` cells fail identically under
    # dwarf2json ground truth, so keeping them separate from ``symbol_fail``
    # (the class attributable to reconstruction) is what lets the paper state
    # which shortfalls are its own.
    failure_counts: dict[str, int] = {}
    for dump in testable_dumps:
        for run in dump.get("plugin_runs", []):
            status = _run_failure_class(run)
            if status:
                failure_counts[status] = failure_counts.get(status, 0) + 1

    return {
        "timestamp": raw.get("timestamp", ""),
        "num_dumps": num_dumps,
        "overall_pass_rate": overall_pass_rate,
        "total_ok": total_ok,
        "total_runs": total_runs,
        "per_plugin": per_plugin,
        "excluded_dumps": excluded_dumps,
        # Named distinctly from the raw report's ``failures_by_class``, which
        # maps a class to the list of failing cells rather than to a count.
        "failure_counts_by_class": dict(sorted(failure_counts.items())),
    }


def _run_failure_class(run: dict[str, Any]) -> str:
    """Return the failure class of one plugin run, or "" if it succeeded.

    Reports whose rows predate the ``stack_fail``/``symbol_fail`` taxonomy carry
    a bare ``crash`` for every failure. Because ``classify_failure`` is a pure
    function of the recorded stderr, it can be re-applied here to recover the
    split for the already-committed runs, instead of the paper having to wait on
    a full re-run of the corpus to obtain it.
    """
    status = run.get("status", "")
    if not status or status == "ok":
        return ""
    if status != "crash":
        return status
    refined, _cause = classify_failure(run.get("stderr", ""))
    return refined


#: Dumps excluded from the coverage denominator, each with the reason stated so
#: the exclusion is auditable rather than inferred.
#:
#: This was previously a substring test for "android", which was silent (no
#: record of what it dropped), wrong about the reason (the stated cause was
#: raw-format incompatibility, but ``run_plugin_coverage`` does pass
#: ``--single-location`` for ``.raw``), and would have swallowed a *working*
#: future Android dump along with the broken one.
#:
#: An entry here outlives the data files it names, and deliberately so. The
#: Android files were retired on 2026-07-31 to
#: ``experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/``, so
#: ``discover_dumps`` no longer finds them -- but the historical
#: ``plugin_coverage.json`` result files still carry the row, because they record
#: runs that actually happened and editing a measurement artifact is the same
#: class of act as fabricating one. Keeping the entry is what lets the aggregate
#: publish ``excluded_dumps`` in ``docker/golden/paper_tables_expected.json``,
#: making the shrunken denominator visible rather than inferred. Task R7
#: regenerates the corpus with those files already absent, at which point
#: ``excluded_dumps`` legitimately becomes empty and the golden file is
#: regenerated from a real run; ``EXPECTED_COVERAGE_DUMPS`` stays 20 either way.
UNTESTABLE_DUMPS: dict[str, str] = {
    "android-api36_6.6.66-android15": (
        "Not a physical memory image: the file is an Android emulator (QEMU "
        "savevm) compressed snapshot with a trailing RAMBlock index, carrying "
        "no linux_banner and no swapper/0. Its committed ISF was produced by "
        "an external btf2json run against a live /proc/kallsyms, not by this "
        "pipeline, so no row for it can be described as a reconstruction."
    ),
}


#: Dumps whose ``.isf.json`` -- the file every evaluation reads as the
#: *reconstruction* arm -- is a dwarf2json product rather than Pakunoda output,
#: mapped to the producer actually found on disk.
#:
#: Discovered 2026-07-31. No Pakunoda-produced ISF for any of these three exists
#: anywhere on disk, including ``acquired.bak/`` and ``isf_backup_pre_regen/``,
#: so this is a corpus defect of long standing rather than a regression. All
#: three are pre-BTF or early kernels, and they are exactly the three that
#: ``SESSION_HANDOFF_2026-07-29.md`` §2 item 9 records as having *zero* missing
#: ground-truth types -- which this explains as provenance rather than
#: capability.
#:
#: This is **not** latent: ``run_gt_ablation`` pairs ``.gt.isf.json`` against
#: ``.isf.json`` as ground truth versus reconstruction, so for these three dumps
#: the published comparison is dwarf2json against dwarf2json under a Pakunoda
#: label. Their agreement and missing-type figures are therefore tautological and
#: must not be quoted. Unlike :data:`UNTESTABLE_DUMPS` these rows are still
#: counted, because excluding them is a measurement decision that belongs with
#: the R7 remeasurement -- where every ISF is regenerated anyway, which is also
#: the fix. Tracked in ``dfrws_roadmap.md``.
FOREIGN_PRODUCER_DUMPS: dict[str, str] = {
    "centos-7_3.10.0-1160.el7": "dwarf2json",
    "debian-10_4.19.0-27-amd64": "dwarf2json",
    "ubuntu-18.04_4.15.0-213-generic": "dwarf2json",
}

#: The only ISF producer whose output may be reported as a Pakunoda
#: reconstruction.
PAKUNODA_ISF_PRODUCER = "pakunoda"


def _is_untestable_dump(dump: dict[str, Any]) -> bool:
    """Return True if a dump is excluded from the coverage denominator.

    Matches ``dump_id`` exactly against :data:`UNTESTABLE_DUMPS` so that adding
    a dump whose id merely resembles an excluded one cannot silently drop it.
    """
    return dump.get("dump_id", "") in UNTESTABLE_DUMPS


def generate_paper_tables_json(results_dir: Path) -> dict[str, Any]:
    """Collect paper-critical numbers into a hierarchical dict.

    Excludes timing/wall-clock values (not reproducibility claims).
    Includes: LOVO fold gaps, bootstrap CIs, top-k ranks, permutation
    p-value, and consensus scores.
    """
    result: dict[str, Any] = {}

    # -- table_consensus data --
    consensus = load_json(results_dir / "consensus.json")
    if consensus:
        per_struct_raw = consensus.get("per_struct", {})
        table_consensus_dict: dict[str, Any] = {}
        for struct_name, data in per_struct_raw.items():
            table_consensus_dict[struct_name] = {
                "ground_truth_rank": data.get("ground_truth_rank"),
                "ground_truth_equivalence_class_rank": data.get(
                    "ground_truth_equivalence_class_rank"
                ),
                "ground_truth_score": data.get("ground_truth_score"),
                "best_score": data.get("best_score"),
                "total_profiles_scored": data.get("total_profiles_scored"),
            }
        result["table_consensus"] = table_consensus_dict

    # -- table_cv data --
    cv = load_json(results_dir / "cv.json")
    if cv:
        cv_out: dict[str, Any] = {}

        # LOVO folds (exclude train_time_s — wall-clock)
        folds_out: list[dict[str, Any]] = []
        for fold in cv.get("lovo", []) or []:
            disc = fold.get("discrimination", {}) or {}
            fold_entry: dict[str, Any] = {
                "fold": fold.get("fold"),
                "train_profiles": fold.get("train_profiles"),
                "test_profiles": fold.get("test_profiles"),
                "discrimination": {},
            }
            for struct, entry in disc.items():
                if not isinstance(entry, dict):
                    continue
                gap_entry: dict[str, Any] = {}
                if "gap_neglog10e" in entry:
                    gap_entry["gap_neglog10e"] = entry["gap_neglog10e"]
                if "gap" in entry:
                    gap_entry["gap"] = entry["gap"]
                if "null_source" in entry:
                    gap_entry["null_source"] = entry["null_source"]
                if gap_entry:
                    fold_entry["discrimination"][struct] = gap_entry
            folds_out.append(fold_entry)
        cv_out["folds"] = folds_out

        # Temporal fold (exclude train_time_s)
        temporal = cv.get("temporal") or {}
        if temporal and "error" not in temporal:
            temporal_disc = temporal.get("discrimination", {}) or {}
            temporal_out: dict[str, Any] = {
                "fold": "temporal",
                "split_at_major": temporal.get("split_at_major"),
                "train_profiles": temporal.get("train_profiles"),
                "test_profiles": temporal.get("test_profiles"),
                "discrimination": {},
            }
            for struct, entry in temporal_disc.items():
                if not isinstance(entry, dict):
                    continue
                gap_entry_t: dict[str, Any] = {}
                if "gap_neglog10e" in entry:
                    gap_entry_t["gap_neglog10e"] = entry["gap_neglog10e"]
                if "gap" in entry:
                    gap_entry_t["gap"] = entry["gap"]
                if "null_source" in entry:
                    gap_entry_t["null_source"] = entry["null_source"]
                if gap_entry_t:
                    temporal_out["discrimination"][struct] = gap_entry_t
            cv_out["temporal"] = temporal_out

        # Bootstrap CI
        ci = cv.get("lovo_bootstrap_ci") or {}
        if ci:
            bootstrap_out: dict[str, Any] = {}
            for struct, entry in ci.items():
                if not isinstance(entry, dict):
                    continue
                bootstrap_out[struct] = {
                    "mean": entry.get("mean"),
                    "ci_low": entry.get("ci_low"),
                    "ci_high": entry.get("ci_high"),
                }
            cv_out["bootstrap_ci"] = bootstrap_out

        # Global top-k
        gtk = cv.get("global_top_k") or {}
        if gtk:
            top_k_out: dict[str, Any] = {
                "num_models": gtk.get("num_models"),
                "overall": {},
                "per_struct": {},
            }
            overall = gtk.get("overall") or {}
            if overall:
                top_k_out["overall"] = {
                    "rank_1_fraction": overall.get("rank_1_fraction"),
                    "num_layouts_scored": overall.get("num_layouts_scored"),
                }
            per_struct_gtk = gtk.get("per_struct") or {}
            for struct, stats in per_struct_gtk.items():
                if not isinstance(stats, dict):
                    continue
                top_k_out["per_struct"][struct] = {
                    "rank_1_fraction": stats.get("rank_1_fraction"),
                    "mean_tied_class_size": stats.get("mean_tied_class_size"),
                    "num_layouts_scored": stats.get("num_layouts_scored"),
                }
            cv_out["global_top_k"] = top_k_out

        # Permutation test
        perm = cv.get("permutation_test") or {}
        if perm:
            cv_out["permutation_test"] = {
                "observed_rank_1_fraction": perm.get("observed_rank_1_fraction"),
                "p_value": perm.get("p_value"),
                "num_permutations": perm.get("num_permutations"),
            }

        result["table_cv"] = cv_out

    # -- table_plugin_coverage data --
    plugin_cov = _load_plugin_coverage_summary(results_dir)
    if plugin_cov:
        result["table_plugin_coverage"] = plugin_cov

    return result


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
        "--format", choices=["latex", "markdown", "json", "all"], default="all",
        help="Output format",
    )
    parser.add_argument(
        "--output", type=Path, default=None,
        help="Output path for JSON format (default: <results-dir>/pub/paper_tables.json)",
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
            ("r6_targets.tex", table_r6_targets(args.results_dir)),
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

    if args.format in ("json", "all"):
        tables_dict = generate_paper_tables_json(args.results_dir)
        json_path = args.output or (out / "paper_tables.json")
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(tables_dict, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"  {json_path}")

    print("Done.")


if __name__ == "__main__":
    main()
