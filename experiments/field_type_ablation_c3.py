#!/usr/bin/env python3
"""C3 Field Type Ablation Experiment.

Measures the discriminative contribution of each field type symbol
in the Profile HMM alphabet by zeroing out one type at a time and
measuring the impact on discrimination gap.

Approach: for each trained HMM model (task_struct, cred, module),
compute per-symbol contribution as the sum of log-odds emission
scores at positions where that symbol is the majority type.

No retraining needed — this is a post-hoc analysis of trained models.

Usage:
    python experiments/field_type_ablation_c3.py
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.research.hmm.alphabet import FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel

MODEL_DIR = Path("experiments/tier1_results/cv/global_models")
OUTPUT_PATH = Path("experiments/tier1_results/c3_field_type_ablation.json")
DISCRIMINATION_STRUCTS = ("task_struct", "cred", "module")


def analyze_model(model: ProfileHMMModel) -> dict:
    """Analyze per-symbol importance in a trained HMM model."""
    M = model.length
    bg = model.background

    # Per-symbol: sum of positive log-odds across all positions
    symbol_importance: dict[str, float] = {}
    symbol_dominant_positions: dict[str, int] = {}
    symbol_max_logodds: dict[str, float] = {}

    for sym in FieldTypeSymbol:
        sv = sym.value
        total_logodds = 0.0
        dominant_count = 0
        max_lo = float("-inf")

        for j in range(1, M + 1):
            emit = model.emissions[j].get(sv, float("-inf"))
            bg_val = bg.get(sv, float("-inf"))

            if math.isfinite(emit) and math.isfinite(bg_val):
                logodds = emit - bg_val
            else:
                logodds = 0.0

            if logodds > 0:
                total_logodds += logodds

            if logodds > max_lo:
                max_lo = logodds

            # Check if this symbol dominates this position
            best_sym_lo = float("-inf")
            for s2 in FieldTypeSymbol:
                e2 = model.emissions[j].get(s2.value, float("-inf"))
                b2 = bg.get(s2.value, float("-inf"))
                if math.isfinite(e2) and math.isfinite(b2):
                    lo2 = e2 - b2
                    if lo2 > best_sym_lo:
                        best_sym_lo = lo2
                        best_sym = s2.value

            if best_sym == sv:
                dominant_count += 1

        symbol_importance[sv] = round(total_logodds, 2)
        symbol_dominant_positions[sv] = dominant_count
        symbol_max_logodds[sv] = round(max_lo, 2) if math.isfinite(max_lo) else 0.0

    # Sort by importance
    ranked = sorted(symbol_importance.items(), key=lambda x: x[1], reverse=True)

    return {
        "model_length": M,
        "importance_ranked": [
            {
                "symbol": sv,
                "name": FieldTypeSymbol(sv).name,
                "total_positive_logodds": symbol_importance[sv],
                "dominant_positions": symbol_dominant_positions[sv],
                "dominant_fraction": round(symbol_dominant_positions[sv] / M, 3),
                "max_logodds": symbol_max_logodds[sv],
            }
            for sv, _ in ranked
            if symbol_importance[sv] > 0 or symbol_dominant_positions[sv] > 0
        ],
    }


def main() -> None:
    print("=" * 60)
    print("C3 FIELD TYPE ABLATION")
    print("=" * 60)

    results: dict[str, dict] = {}

    for struct_name in DISCRIMINATION_STRUCTS:
        model_path = MODEL_DIR / f"{struct_name}.json"
        if not model_path.exists():
            print(f"\n  {struct_name}: model not found at {model_path}")
            continue

        model = ProfileHMMModel.load(model_path)
        print(f"\n  {struct_name} (M={model.length}):")

        analysis = analyze_model(model)
        results[struct_name] = analysis

        # Print top contributors
        print(f"  {'Symbol':<20} {'Name':<18} {'Importance':>12} {'Dom.Pos':>8} {'Dom.%':>7}")
        print(f"  {'-' * 65}")
        for entry in analysis["importance_ranked"][:10]:
            print(
                f"  {entry['symbol']:<20} {entry['name']:<18} "
                f"{entry['total_positive_logodds']:>12.1f} "
                f"{entry['dominant_positions']:>8} "
                f"{entry['dominant_fraction']:>6.1%}"
            )

    # Save results
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nResults saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
