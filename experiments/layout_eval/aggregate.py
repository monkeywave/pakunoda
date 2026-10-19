#!/usr/bin/env python3
"""Aggregate ``experiments/layout_eval/<dump_id>/merged.json`` into one table.

Writes ``summary.md`` (GitHub table) and ``summary.tex`` (booktabs, siunitx)
beside this file. One row per dump; the false-pin column must read 0 on every
row for the sweep to pass (plan step 1.8 acceptance).

Usage::

    python experiments/layout_eval/aggregate.py [--eval-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _shared import tex_escape  # noqa: E402

TIERS = ("exact", "ordinal", "population", "code", "bound")
PSLIST, PSTREE = "linux.pslist.PsList", "linux.pstree.PsTree"

MD_HEADER = (
    "| dump | arch | kernel | BTF-ablated? | MODVERSIONS | anchors k/11 | leg | "
    "exact | ordinal | population | code | bound | code k/n functions | "
    "false pins | contract missing | "
    "pslist ours/GT | pstree ours/GT | leg s / run s | source | decline |"
)
#: Decline reasons are cut to this many characters in the Markdown table
#: (the ``leg`` and ``decline`` columns; the LaTeX table carries neither).
DECLINE_WIDTH = 60
TEX_COLUMNS = "l l l c c c l c c c c c c c c c c c"


def load_rows(eval_dir: Path) -> list[dict[str, Any]]:
    rows = []
    for merged in sorted(eval_dir.glob("*/merged.json")):
        rows.append(json.loads(merged.read_text(encoding="utf-8")))
    return rows


def tier_cell(row: dict[str, Any], tier: str) -> str:
    """``verified/claimed`` for one tier; ``-`` when the leg produced no claims."""
    scores = row.get("scores") or {}
    bucket = (scores.get("by_tier") or {}).get(tier)
    if not bucket or not bucket.get("claims"):
        return "-"
    ok = bucket.get("exact", 0) + bucket.get("bound_holds", 0) + bucket.get("stride_holds", 0)
    return f"{ok}/{bucket['claims']}"


def code_cell(row: dict[str, Any]) -> str:
    """``k/n`` code-leg functions: k aligned, n recorded; ``-`` when the row has no record."""
    records = (row.get("leg") or {}).get("code_functions")
    if not records:
        return "-"
    aligned = sum(1 for record in records if record.get("status") == "aligned")
    return f"{aligned}/{len(records)}"


def false_pins(row: dict[str, Any]) -> str:
    scores = row.get("scores")
    return "n/a" if scores is None else str(scores.get("false_pin_count", 0))


def contract_missing(row: dict[str, Any]) -> str:
    contract = row.get("contract")
    if not contract:
        return "n/a"
    # list_head is never a leg claim (the ISF generator supplies it), so it is
    # not a layout miss; it is still listed per plugin in merged.json.
    missing = sorted({m for rep in contract.values() for m in rep.get("missing", []) if not m.startswith("list_head.")})
    return str(len(missing)) if missing else "0"


def vol3_cell(row: dict[str, Any], plugin: str) -> str:
    vol3 = row.get("vol3") or {}
    ours = ((vol3.get("ours") or {}).get(plugin) or {}).get("rows")
    gt = ((vol3.get("gt") or {}).get(plugin) or {}).get("rows")
    fmt = lambda v: "-" if v is None else str(v)  # noqa: E731
    return f"{fmt(ours)}/{fmt(gt)}"


def leg_state(row: dict[str, Any]) -> str:
    leg = row["leg"]
    if leg["accepted"]:
        return "accepted"
    reason = leg.get("declined") or row["pipeline"].get("harness_error") or "no claims"
    return f"declined ({reason[:DECLINE_WIDTH]})"


def timing_cell(row: dict[str, Any]) -> str:
    t = row.get("timings") or {}
    leg = t.get("layout_types")
    run = t.get("total", row.get("wall_s"))
    fmt = lambda v: "-" if v is None else f"{v:.1f}"  # noqa: E731
    return f"{fmt(leg)} / {fmt(run)}"


def source_cell(row: dict[str, Any]) -> str:
    """The leg that produced the profile (``merged.json`` ``profile_leg``), ``-`` when none."""
    return row.get("profile_leg") or "-"


def decline_cell(row: dict[str, Any]) -> str:
    """The layout leg's ``leg.declined`` reason, truncated; empty when it did not decline.

    A row scored against a sibling build's ISF says so first, because its
    tier cells are then unverifiable rather than verified.
    """
    declined = (row["leg"].get("declined") or "")[:DECLINE_WIDTH]
    if not row.get("gt_build_mismatch"):
        return declined
    releases = row.get("gt_releases") or {}
    note = f"GT: sibling build ({releases.get('gt_release')} vs {releases.get('dump_release')})"
    return f"{note}; {declined}" if declined else note


def md_row(row: dict[str, Any]) -> str:
    kc = row["leg"]["kcrctab"]
    cells = [
        row["dump_id"], row["arch"], row["kernel"],
        "yes" if row.get("btf_ablated") else "no",
        {True: "y", False: "n"}.get(kc.get("modversions"), "-"),
        f"{kc.get('anchors_matched', 0)}/11" if kc.get("modversions") is not None else "-",
        leg_state(row),
        *(tier_cell(row, t) for t in TIERS), code_cell(row),
        false_pins(row), contract_missing(row),
        vol3_cell(row, PSLIST), vol3_cell(row, PSTREE), timing_cell(row),
        source_cell(row), decline_cell(row),
    ]
    return "| " + " | ".join(cells) + " |"


def write_markdown(rows: list[dict[str, Any]], path: Path) -> None:
    total_fp = sum((r.get("scores") or {}).get("false_pin_count", 0) for r in rows)
    lines = [
        "# Layout-leg BTF-ablation sweep",
        "",
        f"{len(rows)} dumps; false pins total: **{total_fp}**. "
        "Tier cells read verified/claimed (a BOUND claim is verified when the true size does not exceed it). "
        "A population size claim is the slab allocation stride (the runtime "
        "arch_task_struct_size, below the static sizeof on x86 >= 4.14 where thread.fpu "
        "is CPU-sized); it is verified when it covers every member the row pinned and "
        "exceeds sizeof by at most 64 bytes of slab alignment. "
        "Contract missing counts pslist/pstree task_struct and cred members the leg did not claim (list_head excluded: never a leg claim).",
        "",
        MD_HEADER,
        "|" + "---|" * (MD_HEADER.count("|") - 1),
        *(md_row(r) for r in rows),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _num(cell: str) -> str:
    """``a/b`` -> ``\\num{a}/\\num{b}``; plain integers wrapped; dashes kept."""
    if cell in ("-", "n/a"):
        return cell
    parts = cell.replace(" ", "").split("/")
    return "/".join(f"\\num{{{p}}}" if p.replace(".", "").isdigit() else tex_escape(p) for p in parts)


def tex_row(row: dict[str, Any]) -> str:
    kc = row["leg"]["kcrctab"]
    cells = [
        tex_escape(row["dump_id"]), tex_escape(row["arch"]), tex_escape(row["kernel"]),
        "yes" if row.get("btf_ablated") else "no",
        {True: "y", False: "n"}.get(kc.get("modversions"), "--"),
        _num(f"{kc.get('anchors_matched', 0)}/11") if kc.get("modversions") is not None else "--",
        tex_escape("accepted" if row["leg"]["accepted"] else "declined"),
        *(_num(tier_cell(row, t)) for t in TIERS), _num(code_cell(row)),
        _num(false_pins(row)), _num(contract_missing(row)),
        _num(vol3_cell(row, PSLIST)), _num(vol3_cell(row, PSTREE)), _num(timing_cell(row)),
    ]
    return " & ".join(cells) + r" \\"


def write_latex(rows: list[dict[str, Any]], path: Path) -> None:
    head = (
        r"\begin{tabular}{" + TEX_COLUMNS + "}\n\\toprule\n"
        r"\textbf{Dump} & \textbf{Arch} & \textbf{Kernel} & \textbf{BTF abl.} & \textbf{MODV.} & "
        r"\textbf{Anchors} & \textbf{Leg} & \textbf{Exact} & \textbf{Ordinal} & \textbf{Popul.} & "
        r"\textbf{Code} & \textbf{Bound} & \textbf{Code fns} & \textbf{False pins} & "
        r"\textbf{Missing} & \textbf{pslist} & \textbf{pstree} & "
        r"\textbf{Leg/run (s)} \\" "\n\\midrule\n"
    )
    body = "\n".join(tex_row(r) for r in rows)
    path.write_text(head + body + "\n\\bottomrule\n\\end{tabular}\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--eval-dir", type=Path, default=HERE)
    args = parser.parse_args(argv)
    rows = load_rows(args.eval_dir)
    write_markdown(rows, args.eval_dir / "summary.md")
    write_latex(rows, args.eval_dir / "summary.tex")
    print((args.eval_dir / "summary.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
