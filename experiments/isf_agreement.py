#!/usr/bin/env python3
"""Compare Pakunoda ISFs against dwarf2json ground-truth ISFs.

Loads two ISF JSON files and computes field-offset agreement, type
coverage, and symbol agreement metrics.  Classifies discrepancies into
categories (bitfield encoding, anonymous naming, forward-declaration
tombstones, padding, typedef resolution) for targeted debugging.

Outputs a structured JSON report and a publication-ready LaTeX table.

Usage:
    python experiments/isf_agreement.py \\
        --pairs pak1.json gt1.json pak2.json gt2.json

    python experiments/isf_agreement.py \\
        --dumps-dir experiments/dumps/acquired/
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from _shared import tex_escape, utc_timestamp


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

DiscrepancyKind = Literal[
    "bitfield_encoding",
    "anonymous_naming",
    "fwd_tombstone",
    "padding",
    "typedef_resolution",
    "size_mismatch",
    "type_mismatch",
    "offset_mismatch",
    "other",
]


@dataclass(frozen=True)
class FieldDiscrepancy:
    """A single field-level disagreement between Pakunoda and ground truth."""

    struct_name: str
    field_name: str
    kind: DiscrepancyKind
    detail: str


@dataclass(frozen=True)
class StructAgreement:
    """Per-struct comparison summary."""

    name: str
    total_fields: int
    matched: int
    mismatched: int
    pak_only_fields: int
    gt_only_fields: int


@dataclass(frozen=True)
class ISFComparison:
    """Top-level comparison between a Pakunoda ISF and a ground-truth ISF."""

    pak_path: str
    gt_path: str

    # Type-level metrics
    pak_type_count: int
    gt_type_count: int
    shared_structs: int
    type_coverage: float  # recall: shared / gt_type_count

    # Field-level metrics
    total_gt_fields: int
    total_shared_fields: int
    field_coverage: float  # shared_fields / total_gt_fields

    # Offset agreement (among shared fields)
    offset_matches: int
    offset_total: int
    offset_agreement: float

    # Symbol metrics
    pak_symbol_count: int
    gt_symbol_count: int
    shared_symbols: int
    symbol_address_matches: int
    symbol_agreement: float

    # Detailed struct-level breakdown
    struct_agreements: tuple[StructAgreement, ...]
    discrepancies: tuple[FieldDiscrepancy, ...]


# ---------------------------------------------------------------------------
# ISF loading helpers
# ---------------------------------------------------------------------------


def _load_isf(path: Path) -> dict[str, Any]:
    """Load an ISF JSON file and return the parsed dict."""
    return json.loads(path.read_text(encoding="utf-8"))


def _get_isf_section(isf: dict[str, Any], key: str) -> dict[str, Any]:
    """Extract a named section from an ISF dict, handling namespaced layouts."""
    if key in isf:
        return isf[key]
    for v in isf.values():
        if isinstance(v, dict) and key in v:
            return v[key]
    return {}


def _extract_fields(struct_def: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract field-name -> field-info mapping from a struct definition.

    Handles both Pakunoda and dwarf2json ISF field formats.
    """
    fields = struct_def.get("fields", {})
    if isinstance(fields, dict):
        return fields
    return {}


# ---------------------------------------------------------------------------
# Discrepancy classification
# ---------------------------------------------------------------------------


def _classify_discrepancy(
    struct_name: str,
    field_name: str,
    pak_field: dict[str, Any],
    gt_field: dict[str, Any],
) -> FieldDiscrepancy:
    """Classify a field disagreement into a discrepancy category."""
    pak_offset = pak_field.get("offset", -1)
    gt_offset = gt_field.get("offset", -1)

    pak_type = pak_field.get("type", {})
    gt_type = gt_field.get("type", {})

    # Bitfield encoding: same offset but different bit_position/bit_length
    if pak_offset == gt_offset:
        pak_bp = pak_type.get("bit_position")
        gt_bp = gt_type.get("bit_position")
        if pak_bp is not None or gt_bp is not None:
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="bitfield_encoding",
                detail=(
                    f"pak bit_position={pak_bp} vs gt bit_position={gt_bp}"
                ),
            )
        # Type name difference at same offset
        pak_kind = pak_type.get("kind", pak_type.get("type_name", ""))
        gt_kind = gt_type.get("kind", gt_type.get("type_name", ""))
        if pak_kind != gt_kind:
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="typedef_resolution",
                detail=f"pak type={pak_kind} vs gt type={gt_kind}",
            )

    # Offset mismatch
    if pak_offset != gt_offset:
        # Check if it looks like padding
        if "pad" in field_name.lower() or "__reserved" in field_name.lower():
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="padding",
                detail=f"pak offset={pak_offset} vs gt offset={gt_offset}",
            )
        return FieldDiscrepancy(
            struct_name=struct_name,
            field_name=field_name,
            kind="offset_mismatch",
            detail=f"pak offset={pak_offset} vs gt offset={gt_offset}",
        )

    return FieldDiscrepancy(
        struct_name=struct_name,
        field_name=field_name,
        kind="other",
        detail=f"pak={pak_field} vs gt={gt_field}",
    )


def _is_anonymous_naming_issue(
    struct_name: str,
    pak_fields: dict[str, Any],
    gt_fields: dict[str, Any],
    pak_only: set[str],
    gt_only: set[str],
) -> list[FieldDiscrepancy]:
    """Detect anonymous struct/union naming differences.

    Pakunoda and dwarf2json may name anonymous members differently
    (e.g. ``__anon_0`` vs ``field_0x10``).  Check if unmatched fields
    on each side have the same offset, suggesting a naming difference.
    """
    discrepancies: list[FieldDiscrepancy] = []
    gt_by_offset: dict[int, str] = {}
    for name in gt_only:
        off = gt_fields[name].get("offset", -1)
        if off >= 0:
            gt_by_offset[off] = name

    for pak_name in sorted(pak_only):
        pak_off = pak_fields[pak_name].get("offset", -1)
        if pak_off in gt_by_offset:
            gt_name = gt_by_offset[pak_off]
            discrepancies.append(FieldDiscrepancy(
                struct_name=struct_name,
                field_name=pak_name,
                kind="anonymous_naming",
                detail=f"pak '{pak_name}' vs gt '{gt_name}' at offset {pak_off}",
            ))
    return discrepancies


# ---------------------------------------------------------------------------
# Core comparison logic
# ---------------------------------------------------------------------------


def compare_structs(
    struct_name: str,
    pak_def: dict[str, Any],
    gt_def: dict[str, Any],
) -> tuple[StructAgreement, list[FieldDiscrepancy]]:
    """Compare one struct between Pakunoda and ground-truth ISFs."""
    pak_fields = _extract_fields(pak_def)
    gt_fields = _extract_fields(gt_def)

    pak_keys = set(pak_fields)
    gt_keys = set(gt_fields)
    shared_names = pak_keys & gt_keys
    pak_only = pak_keys - gt_keys
    gt_only = gt_keys - pak_keys

    discrepancies: list[FieldDiscrepancy] = []
    matched = 0
    mismatched = 0

    for fname in sorted(shared_names):
        pak_f = pak_fields[fname]
        gt_f = gt_fields[fname]

        pak_offset = pak_f.get("offset", -1)
        gt_offset = gt_f.get("offset", -1)

        if pak_offset == gt_offset:
            matched += 1
        else:
            mismatched += 1
            disc = _classify_discrepancy(struct_name, fname, pak_f, gt_f)
            discrepancies.append(disc)

    # Check for anonymous naming issues among unmatched fields
    anon_discs = _is_anonymous_naming_issue(
        struct_name, pak_fields, gt_fields, pak_only, gt_only,
    )
    discrepancies.extend(anon_discs)

    # Check for fwd tombstone issues (size-0 structs in Pakunoda)
    pak_size = pak_def.get("size", -1)
    gt_size = gt_def.get("size", -1)
    if pak_size == 0 and gt_size > 0:
        discrepancies.append(FieldDiscrepancy(
            struct_name=struct_name,
            field_name="<struct>",
            kind="fwd_tombstone",
            detail=f"Pakunoda emitted size-0 tombstone, GT size={gt_size}",
        ))

    agreement = StructAgreement(
        name=struct_name,
        total_fields=len(gt_fields),
        matched=matched,
        mismatched=mismatched,
        pak_only_fields=len(pak_only),
        gt_only_fields=len(gt_only),
    )
    return agreement, discrepancies


def compare_symbols(
    pak_symbols: dict[str, Any],
    gt_symbols: dict[str, Any],
) -> tuple[int, int, int]:
    """Compare symbol tables, returning (shared, address_matches, gt_total)."""
    shared = set(pak_symbols) & set(gt_symbols)
    address_matches = 0

    for sym_name in shared:
        pak_addr = pak_symbols[sym_name].get("address", -1)
        gt_addr = gt_symbols[sym_name].get("address", -1)
        if pak_addr == gt_addr:
            address_matches += 1

    return len(shared), address_matches, len(gt_symbols)


def compare_isfs(pak_path: Path, gt_path: Path) -> ISFComparison:
    """Load and compare two ISF files, returning structured metrics."""
    pak_isf = _load_isf(pak_path)
    gt_isf = _load_isf(gt_path)

    pak_types = _get_isf_section(pak_isf, "user_types")
    gt_types = _get_isf_section(gt_isf, "user_types")

    pak_symbols = _get_isf_section(pak_isf, "symbols")
    gt_symbols = _get_isf_section(gt_isf, "symbols")

    shared_type_names = set(pak_types) & set(gt_types)

    struct_agreements: list[StructAgreement] = []
    all_discrepancies: list[FieldDiscrepancy] = []
    total_gt_fields = 0
    total_shared_fields = 0
    offset_matches = 0
    offset_total = 0

    for type_name in sorted(shared_type_names):
        agreement, discrepancies = compare_structs(
            type_name, pak_types[type_name], gt_types[type_name],
        )
        struct_agreements.append(agreement)
        all_discrepancies.extend(discrepancies)

        total_gt_fields += agreement.total_fields
        total_shared_fields += agreement.matched + agreement.mismatched
        offset_matches += agreement.matched
        offset_total += agreement.matched + agreement.mismatched

    # Symbol comparison
    shared_syms, sym_addr_matches, gt_sym_total = compare_symbols(
        pak_symbols, gt_symbols,
    )

    gt_type_count = len(gt_types)
    type_coverage = (
        len(shared_type_names) / gt_type_count if gt_type_count > 0 else 0.0
    )
    field_coverage = (
        total_shared_fields / total_gt_fields if total_gt_fields > 0 else 0.0
    )
    offset_agreement = (
        offset_matches / offset_total if offset_total > 0 else 0.0
    )
    symbol_agreement = (
        sym_addr_matches / shared_syms if shared_syms > 0 else 0.0
    )

    return ISFComparison(
        pak_path=str(pak_path),
        gt_path=str(gt_path),
        pak_type_count=len(pak_types),
        gt_type_count=gt_type_count,
        shared_structs=len(shared_type_names),
        type_coverage=round(type_coverage, 4),
        total_gt_fields=total_gt_fields,
        total_shared_fields=total_shared_fields,
        field_coverage=round(field_coverage, 4),
        offset_matches=offset_matches,
        offset_total=offset_total,
        offset_agreement=round(offset_agreement, 4),
        pak_symbol_count=len(pak_symbols),
        gt_symbol_count=len(gt_symbols),
        shared_symbols=shared_syms,
        symbol_address_matches=sym_addr_matches,
        symbol_agreement=round(symbol_agreement, 4),
        struct_agreements=tuple(struct_agreements),
        discrepancies=tuple(all_discrepancies),
    )


# ---------------------------------------------------------------------------
# Auto-discovery of ISF pairs
# ---------------------------------------------------------------------------


def discover_pairs(dumps_dir: Path) -> list[tuple[Path, Path]]:
    """Find (pakunoda_isf, ground_truth_isf) pairs in a dumps directory.

    Convention: Pakunoda ISFs are ``<stem>.isf.json``, ground-truth ISFs
    are ``<stem>.gt.isf.json`` or found via the manifest.  Falls back to
    pairing ``.isf.json`` files that share a stem prefix with
    ``*_dwarf2json.isf.json`` or ``*_gt.isf.json``.
    """
    pairs: list[tuple[Path, Path]] = []
    seen_stems: set[str] = set()

    # Strategy 1: Look for explicit gt naming conventions
    for isf_path in sorted(dumps_dir.glob("*.isf.json")):
        name = isf_path.name
        if ".gt.isf.json" in name or "_dwarf2json.isf.json" in name:
            continue  # This is a ground truth file
        stem = name.replace(".isf.json", "")
        if stem in seen_stems:
            continue

        gt_candidates = [
            dumps_dir / f"{stem}.gt.isf.json",
            dumps_dir / f"{stem}_dwarf2json.isf.json",
        ]
        gt_path = next((p for p in gt_candidates if p.exists()), None)
        if gt_path is not None:
            pairs.append((isf_path, gt_path))
            seen_stems.add(stem)

    # Strategy 2: Use manifest.json if present
    manifest_path = dumps_dir.parent / "manifest.json"
    if manifest_path.exists() and not pairs:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for entry in manifest.get("pairs", []):
                pak_rel = entry.get("isf_path")
                # Manifest is relative to project root; adjust to absolute
                if pak_rel:
                    pak_abs = (dumps_dir.parent.parent / pak_rel).resolve()
                    # Look for a ground-truth ISF with matching stem
                    stem = pak_abs.stem.replace(".isf", "")
                    gt_candidates = [
                        pak_abs.parent / f"{stem}.gt.isf.json",
                        pak_abs.parent / f"{stem}_dwarf2json.isf.json",
                    ]
                    gt_path = next((p for p in gt_candidates if p.exists()), None)
                    if gt_path and pak_abs.exists():
                        pairs.append((pak_abs, gt_path))
        except (json.JSONDecodeError, OSError):
            pass

    return pairs


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


def _pct(val: float) -> str:
    """Format a fraction as a percentage string."""
    return f"{val * 100:.1f}\\%"


def emit_latex_table(comparisons: list[ISFComparison]) -> str:
    """Generate a booktabs-style LaTeX table summarising ISF agreement."""
    rows: list[str] = []
    for cmp in comparisons:
        pak_name = Path(cmp.pak_path).stem.replace(".isf", "")
        rows.append(
            f"  {tex_escape(pak_name)} "
            f"& {cmp.gt_type_count} "
            f"& {cmp.shared_structs} "
            f"& {_pct(cmp.type_coverage)} "
            f"& {cmp.total_gt_fields} "
            f"& {_pct(cmp.field_coverage)} "
            f"& {_pct(cmp.offset_agreement)} "
            f"& {cmp.gt_symbol_count} "
            f"& {_pct(cmp.symbol_agreement)} \\\\"
        )

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{ISF agreement: Pakunoda vs.\\ dwarf2json ground truth. "
        "Type coverage = fraction of GT structs present in Pakunoda ISF; "
        "field coverage = fraction of GT fields present in shared structs; "
        "offset agreement = fraction of shared fields with identical offsets.}\n"
        "\\label{tab:isf-agreement}\n"
        "\\begin{tabular}{lrrrrrrrr}\n"
        "\\toprule\n"
        r"\textbf{Dump} & \textbf{GT Types} & \textbf{Shared} & \textbf{Type Cov.} "
        r"& \textbf{GT Fields} & \textbf{Field Cov.} & \textbf{Offset Agr.} "
        r"& \textbf{GT Syms} & \textbf{Sym Agr.} \\" + "\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def emit_discrepancy_summary(comparisons: list[ISFComparison]) -> str:
    """Generate a LaTeX table summarising discrepancy categories."""
    kind_counts: Counter[str] = Counter(
        disc.kind for cmp in comparisons for disc in cmp.discrepancies
    )

    if not kind_counts:
        return "% No discrepancies found.\n"

    rows: list[str] = []
    for kind in sorted(kind_counts):
        rows.append(f"  {tex_escape(kind)} & {kind_counts[kind]} \\\\")

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Discrepancy classification across all ISF comparisons.}\n"
        "\\label{tab:discrepancy-classes}\n"
        "\\begin{tabular}{lr}\n"
        "\\toprule\n"
        r"\textbf{Category} & \textbf{Count} \\" + "\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------


def comparisons_to_dict(comparisons: list[ISFComparison]) -> dict[str, Any]:
    """Serialise comparisons to a JSON-friendly dict."""
    return {
        "timestamp": utc_timestamp(),
        "num_comparisons": len(comparisons),
        "comparisons": [asdict(cmp) for cmp in comparisons],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare Pakunoda ISFs against dwarf2json ground-truth ISFs.",
    )
    parser.add_argument(
        "--pairs",
        nargs="+",
        type=Path,
        default=None,
        help=(
            "Pairs of (pakunoda_isf, gt_isf) paths. "
            "Must be an even number of paths."
        ),
    )
    parser.add_argument(
        "--dumps-dir",
        type=Path,
        default=None,
        help=(
            "Auto-discover ISF pairs in this directory. "
            "Looks for <stem>.isf.json + <stem>.gt.isf.json naming."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("experiments/isf_agreement_results"),
        help="Output directory for JSON report and LaTeX tables",
    )
    parser.add_argument(
        "--top-discrepancies",
        type=int,
        default=20,
        help="Number of top discrepant structs to report in detail (default: 20)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    pairs: list[tuple[Path, Path]] = []

    if args.pairs:
        if len(args.pairs) % 2 != 0:
            print(
                "Error: --pairs requires an even number of paths "
                "(pakunoda_isf gt_isf pairs).",
                file=sys.stderr,
            )
            sys.exit(1)
        for i in range(0, len(args.pairs), 2):
            pairs.append((args.pairs[i], args.pairs[i + 1]))
    elif args.dumps_dir:
        pairs = discover_pairs(args.dumps_dir.resolve())
    else:
        # Default: try auto-discovery in standard location
        default_dir = Path("experiments/dumps/acquired").resolve()
        if default_dir.exists():
            pairs = discover_pairs(default_dir)

    if not pairs:
        print(
            "No ISF pairs found. Use --pairs or --dumps-dir to specify.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Comparing {len(pairs)} ISF pair(s) ...", file=sys.stderr)

    comparisons: list[ISFComparison] = []
    for pak_path, gt_path in pairs:
        print(f"  {pak_path.name} vs {gt_path.name} ...", file=sys.stderr)
        cmp = compare_isfs(pak_path, gt_path)
        comparisons.append(cmp)

        # Print per-pair summary to stderr
        print(
            f"    types: {cmp.shared_structs}/{cmp.gt_type_count} "
            f"({cmp.type_coverage:.1%}), "
            f"fields: {cmp.total_shared_fields}/{cmp.total_gt_fields} "
            f"({cmp.field_coverage:.1%}), "
            f"offset agreement: {cmp.offset_agreement:.1%}, "
            f"symbol agreement: {cmp.symbol_agreement:.1%}",
            file=sys.stderr,
        )

    # Write JSON report
    json_path = output_dir / "isf_agreement.json"
    json_path.write_text(
        json.dumps(comparisons_to_dict(comparisons), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"\nJSON report: {json_path}", file=sys.stderr)

    # Write LaTeX tables
    agreement_tex = output_dir / "isf_agreement.tex"
    agreement_tex.write_text(
        emit_latex_table(comparisons),
        encoding="utf-8",
    )
    print(f"LaTeX agreement table: {agreement_tex}", file=sys.stderr)

    discrepancy_tex = output_dir / "discrepancy_classes.tex"
    discrepancy_tex.write_text(
        emit_discrepancy_summary(comparisons),
        encoding="utf-8",
    )
    print(f"LaTeX discrepancy table: {discrepancy_tex}", file=sys.stderr)

    # Print top discrepant structs to stdout
    all_agreements = [
        sa for cmp in comparisons for sa in cmp.struct_agreements
    ]
    worst = sorted(all_agreements, key=lambda s: s.mismatched, reverse=True)
    top_n = worst[: args.top_discrepancies]

    if top_n and top_n[0].mismatched > 0:
        print(f"\nTop {len(top_n)} most discrepant structs:")
        for sa in top_n:
            if sa.mismatched == 0:
                break
            print(
                f"  {sa.name}: {sa.matched}/{sa.total_fields} matched, "
                f"{sa.mismatched} mismatched, "
                f"{sa.gt_only_fields} GT-only, "
                f"{sa.pak_only_fields} Pak-only"
            )
    else:
        print("\nAll shared fields have matching offsets.")


if __name__ == "__main__":
    main()
