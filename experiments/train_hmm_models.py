#!/usr/bin/env python3
"""Train Profile HMM models from ISF profiles and run conservation analysis.

Combines extraction, MSA construction, conservation scoring, HMM training,
Gumbel calibration, and discrimination testing into a single pipeline.

Usage:
    python experiments/train_hmm_models.py --tier medium --calibrate --output-dir data/hmm_profiles
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running as standalone script from repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import argparse
import json
import time
from collections import defaultdict
from typing import Any

from pakunoda.research.hmm.alphabet import FieldTypeSymbol
from pakunoda.research.hmm.calibration import calibrate_model
from pakunoda.research.hmm.model import HMMTrainer, ProfileHMMModel
from pakunoda.research.hmm.training.alignment import MSABuilder, StructMSA
from pakunoda.research.hmm.training.conservation import ConservationScorer
from pakunoda.research.hmm.training.extractor import (
    ISFExtractor,
    StructLayout,
    TARGET_STRUCT_TYPES,
)
from pakunoda.research.hmm.viterbi import viterbi


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_MANIFEST = Path.home() / ".cache" / "pakunoda" / "profile_manifest.json"
DEFAULT_OUTPUT_DIR = Path("data/hmm_profiles")
DEFAULT_CONSERVATION_DIR = Path("experiments/conservation/results")

PADDING_SYMBOL = FieldTypeSymbol.PADDING

ISF_CACHE = Path.home() / ".cache" / "pakunoda" / "isf_profiles"
REPO_DIR = Path.home() / ".cache" / "pakunoda" / "volatility3-symbols"


def resolve_profile_path(profile: dict[str, Any]) -> Path:
    """Resolve a profile's path, trying flat cache first."""
    cached = ISF_CACHE / profile["filename"]
    if cached.exists():
        return cached
    repo_path = REPO_DIR / profile["path"]
    if repo_path.exists():
        return repo_path
    raise FileNotFoundError(f"Profile not found: {profile['filename']}")


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    """Load and validate the profile manifest JSON."""
    if not manifest_path.exists():
        print(f"ERROR: Manifest not found: {manifest_path}")
        sys.exit(1)

    with manifest_path.open(encoding="utf-8") as fh:
        manifest = json.load(fh)

    print(f"Loaded manifest: {manifest_path}")
    return manifest


def select_profiles(manifest: dict[str, Any], tier: str) -> list[dict[str, Any]]:
    """Select profiles matching the requested tier."""
    subsets = manifest.get("subsets", {})
    all_profiles = manifest.get("profiles", [])
    if tier not in subsets:
        available = list(subsets.keys())
        print(f"ERROR: Tier '{tier}' not found. Available: {available}")
        sys.exit(1)
    indices = subsets[tier]
    profiles = [all_profiles[i] for i in indices]
    print(f"Selected tier '{tier}': {len(profiles)} profiles")
    return profiles


# ---------------------------------------------------------------------------
# Phase 1: Extraction
# ---------------------------------------------------------------------------


def extract_layouts(
    profiles: list[dict[str, Any]],
) -> tuple[dict[str, list[StructLayout]], list[tuple[str, str]]]:
    """Extract struct layouts from all profiles.

    Returns a mapping of struct_name -> list of layouts, plus a list
    of (path, error_message) for any profiles that failed.
    """
    extractor = ISFExtractor()
    all_layouts: dict[str, list[StructLayout]] = defaultdict(list)
    failures: list[tuple[str, str]] = []

    for i, profile in enumerate(profiles):
        profile_path = resolve_profile_path(profile)
        try:
            layouts = extractor.extract_from_file(profile_path)
            for struct_name, layout in layouts.items():
                all_layouts[struct_name].append(layout)
        except Exception as e:
            failures.append((str(profile_path), str(e)))

        if (i + 1) % 10 == 0 or i == len(profiles) - 1:
            print(f"  Extracted {i + 1}/{len(profiles)} profiles...")

    return dict(all_layouts), failures


# ---------------------------------------------------------------------------
# Phase 2: MSA construction
# ---------------------------------------------------------------------------


def build_msas(
    all_layouts: dict[str, list[StructLayout]],
) -> dict[str, StructMSA]:
    """Build Multiple Struct Alignments for all struct types."""
    builder = MSABuilder()
    msas: dict[str, StructMSA] = {}

    for struct_name in TARGET_STRUCT_TYPES:
        layouts = all_layouts.get(struct_name, [])
        if not layouts:
            print(f"  {struct_name}: no layouts found, skipping")
            continue

        msa = builder.build(layouts)
        msas[struct_name] = msa
        print(f"  {struct_name}: {msa.width} columns x {msa.depth} versions")

    return msas


# ---------------------------------------------------------------------------
# Phase 3: Conservation scoring
# ---------------------------------------------------------------------------


def compute_conservation(
    msas: dict[str, StructMSA],
    conservation_dir: Path,
) -> None:
    """Compute and save conservation scores for all MSAs."""
    conservation_dir.mkdir(parents=True, exist_ok=True)
    scorer = ConservationScorer()
    overview: dict[str, Any] = {}

    for struct_name, msa in msas.items():
        scores = scorer.score(msa)
        summary = scorer.summarize(scores)

        # Save per-struct results.
        scores_data = [_conservation_to_dict(fc) for fc in scores]
        out_path = conservation_dir / f"{struct_name}_conservation.json"
        out_path.write_text(
            json.dumps({"struct_name": struct_name, "scores": scores_data, "summary": summary}, indent=2),
            encoding="utf-8",
        )

        # Print highlights.
        anchors = summary.get("anchors", [])
        tier_counts = summary.get("tier_counts", {})
        print(
            f"  {struct_name}: "
            f"core={tier_counts.get('core', 0)} "
            f"stable={tier_counts.get('stable', 0)} "
            f"variable={tier_counts.get('variable', 0)} "
            f"rare={tier_counts.get('rare', 0)} "
            f"| anchors: {anchors[:5]}"
        )

        overview[struct_name] = summary

    # Save combined summary.
    summary_path = conservation_dir / "conservation_summary.json"
    summary_path.write_text(json.dumps(overview, indent=2), encoding="utf-8")
    print(f"  Saved summary to {summary_path}")


def _conservation_to_dict(fc: Any) -> dict[str, Any]:
    """Serialize a FieldConservation to a plain dict."""
    return {
        "field_name": fc.field_name,
        "presence_ratio": fc.presence_ratio,
        "type_stability": fc.type_stability,
        "majority_type": fc.majority_type.value if fc.majority_type else None,
        "offset_mean": fc.offset_mean,
        "offset_std": fc.offset_std,
        "offset_cv": fc.offset_cv,
        "majority_size": fc.majority_size,
        "size_stability": fc.size_stability,
        "conservation_tier": fc.conservation_tier,
    }


# ---------------------------------------------------------------------------
# Phase 4: Training + Calibration
# ---------------------------------------------------------------------------


def train_models(
    msas: dict[str, StructMSA],
    output_dir: Path,
    calibrate: bool,
    calibration_samples: int,
    seed: int,
) -> dict[str, ProfileHMMModel]:
    """Train Profile HMMs for all struct types and optionally calibrate."""
    output_dir.mkdir(parents=True, exist_ok=True)
    trainer = HMMTrainer()
    models: dict[str, ProfileHMMModel] = {}

    for struct_name, msa in msas.items():
        model = trainer.train(msa)

        if calibrate:
            t0 = time.monotonic()
            model = calibrate_model(
                model, num_samples=calibration_samples, seed=seed,
            )
            dt = time.monotonic() - t0
            print(
                f"  {struct_name}: M={model.length}, "
                f"lambda={model.gumbel_lambda:.4f}, "
                f"mu={model.gumbel_mu:.4f} "
                f"(calibrated in {dt:.1f}s)"
            )
        else:
            print(f"  {struct_name}: M={model.length} (no calibration)")

        model_path = output_dir / f"{struct_name}.json"
        model.save(model_path)
        models[struct_name] = model

    return models


# ---------------------------------------------------------------------------
# Phase 5: Discrimination test
# ---------------------------------------------------------------------------


def run_discrimination_test(
    msas: dict[str, StructMSA],
    all_layouts: dict[str, list[StructLayout]],
    output_dir: Path,
) -> list[dict[str, Any]]:
    """Run correct-vs-wrong discrimination test for each trained model."""
    results: list[dict[str, Any]] = []

    for struct_name, msa in msas.items():
        model_path = output_dir / f"{struct_name}.json"
        if not model_path.exists():
            print(f"  {struct_name}: model file missing, skipping")
            continue

        model = ProfileHMMModel.load(model_path)

        # Build correct query from the first layout's non-padding fields.
        layouts = all_layouts.get(struct_name, [])
        if not layouts:
            print(f"  {struct_name}: no layouts for query, skipping")
            continue

        correct_symbols = [
            rec.symbol
            for rec in layouts[0].fields
            if rec.symbol != PADDING_SYMBOL
        ]
        # Truncate to model length to avoid overly long queries.
        correct_symbols = correct_symbols[: model.length]

        if not correct_symbols:
            print(f"  {struct_name}: empty query sequence, skipping")
            continue

        r_correct = viterbi(correct_symbols, model)

        # Build wrong query: all INT32 (unlikely to match any struct).
        wrong_symbols = [FieldTypeSymbol.INT32] * len(correct_symbols)
        r_wrong = viterbi(wrong_symbols, model)

        gap = r_correct.bit_score - r_wrong.bit_score
        passed = gap > 0.0
        status = "PASS" if passed else "FAIL"

        print(
            f"  {struct_name}: "
            f"correct={r_correct.bit_score:.1f}, "
            f"wrong={r_wrong.bit_score:.1f}, "
            f"gap={gap:.1f} [{status}]"
        )

        results.append({
            "struct_name": struct_name,
            "correct_score": r_correct.bit_score,
            "wrong_score": r_wrong.bit_score,
            "gap": gap,
            "passed": passed,
        })

    return results


# ---------------------------------------------------------------------------
# Summary table
# ---------------------------------------------------------------------------


def print_summary(
    all_layouts: dict[str, list[StructLayout]],
    msas: dict[str, StructMSA],
    discrimination_results: list[dict[str, Any]],
    phase_times: dict[str, float],
) -> None:
    """Print a final summary table."""
    print("\n" + "=" * 72)
    print("SUMMARY")
    print("=" * 72)

    # Struct coverage.
    print(f"\nStruct types with layouts: {len(all_layouts)}/{len(TARGET_STRUCT_TYPES)}")
    print(f"MSAs built: {len(msas)}")

    # Layout counts per struct.
    print(f"\n{'Struct':<20} {'Layouts':>8} {'MSA cols':>10} {'MSA depth':>10}")
    print("-" * 52)
    for name in TARGET_STRUCT_TYPES:
        n_layouts = len(all_layouts.get(name, []))
        msa = msas.get(name)
        cols = msa.width if msa else 0
        depth = msa.depth if msa else 0
        print(f"{name:<20} {n_layouts:>8} {cols:>10} {depth:>10}")

    # Discrimination results.
    if discrimination_results:
        print(f"\n{'Struct':<20} {'Correct':>10} {'Wrong':>10} {'Gap':>10} {'Status':>8}")
        print("-" * 62)
        for r in discrimination_results:
            status = "PASS" if r["passed"] else "FAIL"
            print(
                f"{r['struct_name']:<20} "
                f"{r['correct_score']:>10.1f} "
                f"{r['wrong_score']:>10.1f} "
                f"{r['gap']:>10.1f} "
                f"{status:>8}"
            )

        passed = sum(1 for r in discrimination_results if r["passed"])
        total = len(discrimination_results)
        print(f"\nDiscrimination: {passed}/{total} passed")

    # Phase timings.
    print(f"\n{'Phase':<30} {'Time (s)':>10}")
    print("-" * 42)
    total_time = 0.0
    for phase_name, elapsed in phase_times.items():
        print(f"{phase_name:<30} {elapsed:>10.1f}")
        total_time += elapsed
    print("-" * 42)
    print(f"{'Total':<30} {total_time:>10.1f}")
    print("=" * 72)


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Train Profile HMM models from ISF profiles.",
    )
    parser.add_argument(
        "--tier",
        default="medium",
        choices=["tiny", "medium", "full"],
        help="Profile tier to use (default: medium)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"Path to profile manifest JSON (default: {DEFAULT_MANIFEST})",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for trained models (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--calibrate",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Run Gumbel calibration (default: yes)",
    )
    parser.add_argument(
        "--calibration-samples",
        type=int,
        default=100,
        help="Number of random samples for calibration (default: 100)",
    )
    parser.add_argument(
        "--conservation-dir",
        type=Path,
        default=DEFAULT_CONSERVATION_DIR,
        help=f"Directory for conservation results (default: {DEFAULT_CONSERVATION_DIR})",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42)",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Run the full training pipeline."""
    args = parse_args()
    phase_times: dict[str, float] = {}

    print("=" * 72)
    print("Profile HMM Training Pipeline")
    print("=" * 72)
    print(f"  Tier:               {args.tier}")
    print(f"  Manifest:           {args.manifest}")
    print(f"  Output dir:         {args.output_dir}")
    print(f"  Calibrate:          {args.calibrate}")
    print(f"  Calibration samples:{args.calibration_samples}")
    print(f"  Conservation dir:   {args.conservation_dir}")
    print(f"  Seed:               {args.seed}")
    print()

    # Load manifest and select profiles.
    manifest = load_manifest(args.manifest)
    profiles = select_profiles(manifest, args.tier)

    # Phase 1: Extract layouts.
    print("\n--- Phase 1: Extract struct layouts ---")
    t0 = time.monotonic()
    all_layouts, failures = extract_layouts(profiles)
    phase_times["1. Extract layouts"] = time.monotonic() - t0

    print(f"  Extracted {sum(len(v) for v in all_layouts.values())} layouts "
          f"across {len(all_layouts)} struct types")
    if failures:
        print(f"  WARNING: {len(failures)} profiles failed:")
        for path, err in failures[:5]:
            print(f"    {path}: {err}")
        if len(failures) > 5:
            print(f"    ... and {len(failures) - 5} more")

    # Phase 2: Build MSAs.
    print("\n--- Phase 2: Build MSAs ---")
    t0 = time.monotonic()
    msas = build_msas(all_layouts)
    phase_times["2. Build MSAs"] = time.monotonic() - t0

    if not msas:
        print("ERROR: No MSAs could be built. Exiting.")
        sys.exit(1)

    # Phase 3: Conservation analysis.
    print("\n--- Phase 3: Conservation analysis ---")
    t0 = time.monotonic()
    compute_conservation(msas, args.conservation_dir)
    phase_times["3. Conservation analysis"] = time.monotonic() - t0

    # Phase 4: Train + Calibrate.
    print("\n--- Phase 4: Train models ---")
    t0 = time.monotonic()
    train_models(
        msas,
        args.output_dir,
        calibrate=args.calibrate,
        calibration_samples=args.calibration_samples,
        seed=args.seed,
    )
    phase_times["4. Train + calibrate"] = time.monotonic() - t0

    # Phase 5: Discrimination test.
    print("\n--- Phase 5: Discrimination test ---")
    t0 = time.monotonic()
    discrimination_results = run_discrimination_test(msas, all_layouts, args.output_dir)
    phase_times["5. Discrimination test"] = time.monotonic() - t0

    # Final summary.
    print_summary(all_layouts, msas, discrimination_results, phase_times)


if __name__ == "__main__":
    main()
