#!/usr/bin/env python3
"""Tier 1 experiment orchestrator with checkpoint/resume.

Runs all publication-blocking experiments in optimal order:
  1. Multi-struct consensus scoring (parallel per struct type)
  2. Cross-validation (LOVO + temporal)

Baselines run automatically inside profile_selection.py.

Uses subprocess.Popen for parallelism (not multiprocessing, because
mmap fork on macOS causes SIGBUS).

Usage:
    python experiments/run_tier1.py --dump path/to/dump --isf path/to/isf
    python experiments/run_tier1.py --only consensus
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from _shared import git_commit, sha256_file

EXPERIMENTS = ("consensus", "cv")
CONSENSUS_STRUCTS = ("task_struct", "cred", "module")
BOOTSTRAP_SEED = 20260413


def is_complete(output_dir: Path, name: str) -> bool:
    """Check if an experiment already has results (checkpoint)."""
    return (output_dir / f"{name}.json").exists()


def _assert_manifest_has_kernel_version() -> None:
    """Raise if the cached profile manifest has no kernel_version fields."""
    manifest_path = Path.home() / ".cache" / "pakunoda" / "profile_manifest.json"
    if not manifest_path.exists():
        return
    with open(manifest_path) as f:
        manifest = json.load(f)
    profiles = manifest.get("profiles", []) if isinstance(manifest, dict) else []
    if profiles and not any(p.get("kernel_version") for p in profiles):
        raise RuntimeError(
            f"Manifest {manifest_path} has zero profiles with 'kernel_version' populated. "
            "CV partitioning would produce empty folds."
        )


def save_result(output_dir: Path, name: str, data: dict[str, Any]) -> None:
    """Save experiment result as JSON."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{name}.json"
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print(f"  Saved: {path}")


def _build_profile_cmd(
    dump: Path, isf: Path, struct_name: str, out_path: Path,
    address: str, max_profiles: int,
) -> list[str]:
    """Build the profile_selection.py subprocess command."""
    cmd = [
        sys.executable, "experiments/profile_selection.py",
        "--dump", str(dump),
        "--isf", str(isf),
        "--struct", struct_name,
        "--output", str(out_path),
    ]
    if address != "0":
        cmd.extend(["--address", address])
    if max_profiles > 0:
        cmd.extend(["--max-profiles", str(max_profiles)])
    return cmd


def run_consensus(
    dump: Path, isf: Path, address: str, output_dir: Path,
    max_profiles: int = 0,
) -> dict[str, Any]:
    """Run profile selection for each struct type in parallel."""
    cwd = str(Path(__file__).parent.parent)
    results: dict[str, Any] = {}
    pending: dict[str, tuple[subprocess.Popen[bytes], Path]] = {}

    # Launch all struct types in parallel
    for struct_name in CONSENSUS_STRUCTS:
        result_key = f"consensus_{struct_name}"
        if is_complete(output_dir, result_key):
            print(f"  Skipping {struct_name} (already complete)")
            results[struct_name] = json.loads(
                (output_dir / f"{result_key}.json").read_text()
            )
            continue

        out_path = output_dir / f"{result_key}.json"
        cmd = _build_profile_cmd(
            dump, isf, struct_name, out_path, address, max_profiles,
        )
        print(f"  Launching: {struct_name}")
        proc = subprocess.Popen(cmd, cwd=cwd)
        pending[struct_name] = (proc, out_path)

    # Wait for all to complete
    for struct_name, (proc, out_path) in pending.items():
        t0 = time.monotonic()
        rc = proc.wait()
        elapsed = time.monotonic() - t0
        status = "OK" if rc == 0 else f"FAILED ({rc})"
        print(f"  [{status}] {struct_name} — {elapsed:.1f}s")
        if rc == 0 and out_path.exists():
            results[struct_name] = json.loads(out_path.read_text())

    summary: dict[str, Any] = {
        "struct_types": list(results.keys()),
        "per_struct": results,
    }
    save_result(output_dir, "consensus", summary)
    return summary


def run_cv(
    output_dir: Path,
    experiment: str = "all",
    min_fold_size: int = 100,
    calibration_dump: Path | None = None,
    legacy_null: bool = False,
    score_matrix_cache: Path | None = None,
) -> dict[str, Any]:
    """Run cross-validation experiments."""
    _assert_manifest_has_kernel_version()
    cmd = [
        sys.executable, "experiments/cross_validate_hmm.py",
        "--experiment", experiment,
        "--output-dir", str(output_dir / "cv"),
        "--skip-calibration",
        "--min-fold-size", str(min_fold_size),
        "--bootstrap-seed", str(BOOTSTRAP_SEED),
    ]
    if calibration_dump is not None:
        cmd.extend(["--calibration-dump", str(calibration_dump)])
    if legacy_null:
        cmd.append("--legacy-null")
    if score_matrix_cache is not None:
        cmd.extend(["--score-matrix-cache", str(score_matrix_cache)])
    print(f"\n{'=' * 60}")
    print(f"  Cross-validation ({experiment})")
    print(f"{'=' * 60}")
    t0 = time.monotonic()
    result = subprocess.run(cmd, cwd=str(Path(__file__).parent.parent))
    elapsed = time.monotonic() - t0
    status = "OK" if result.returncode == 0 else f"FAILED ({result.returncode})"
    print(f"  [{status}] CV — {elapsed:.1f}s")

    cv_out = output_dir / "cv" / "cv_results.json"
    if result.returncode == 0 and cv_out.exists():
        data: dict[str, Any] = json.loads(cv_out.read_text())
        save_result(output_dir, "cv", data)
        return data
    return {"error": f"CV failed with exit code {result.returncode}"}


MANIFEST_PATH = Path("experiments/dumps/manifest.json")


def load_dump_pairs() -> list[dict[str, Any]]:
    """Load dump/ISF pairs from manifest, filtering to pairs where both exist."""
    if not MANIFEST_PATH.exists():
        print(f"  WARNING: manifest not found at {MANIFEST_PATH}")
        return []
    with open(MANIFEST_PATH) as f:
        manifest = json.load(f)
    pairs = []
    for entry in manifest.get("pairs", []):
        dump_path = entry.get("dump_path")
        isf_path = entry.get("isf_path")
        if not dump_path or not isf_path:
            continue
        if not Path(dump_path).exists() or not Path(isf_path).exists():
            continue
        pairs.append(entry)
    return pairs


def run_all_dumps(
    output_dir: Path, max_profiles: int = 0,
) -> dict[str, Any]:
    """Run consensus scoring for all dumps in the manifest."""
    pairs = load_dump_pairs()
    if not pairs:
        print("  No valid dump/ISF pairs found in manifest.")
        return {"error": "no pairs"}

    print(f"\n  Found {len(pairs)} dump/ISF pairs in manifest")
    all_results: dict[str, Any] = {}

    for i, entry in enumerate(pairs, 1):
        dump_id = entry["id"]
        dump_path = Path(entry["dump_path"])
        isf_path = Path(entry["isf_path"])
        kernel = entry.get("kernel_version", "unknown")

        print(f"\n{'=' * 60}")
        print(f"  [{i}/{len(pairs)}] {dump_id} (kernel {kernel})")
        print(f"{'=' * 60}")

        dump_out = output_dir / "per_dump" / dump_id
        dump_out.mkdir(parents=True, exist_ok=True)

        result = run_consensus(
            dump_path, isf_path, "0", dump_out,
            max_profiles=max_profiles,
        )
        all_results[dump_id] = {
            "kernel_version": kernel,
            "architecture": entry.get("architecture", "unknown"),
            "stream_c_row": entry.get("stream_c_row", ""),
            "consensus": result,
        }

    aggregated = _aggregate_ranks(all_results)
    save_result(output_dir, "all_dumps_summary", {
        "num_dumps": len(all_results),
        "per_dump": all_results,
        "aggregated": aggregated,
    })
    _print_scoreboard(all_results, aggregated)
    return all_results


def _aggregate_ranks(all_results: dict[str, Any]) -> dict[str, Any]:
    """Compute MRR and Recall@K from per-dump consensus results."""
    ranks: dict[str, list[int]] = {s: [] for s in CONSENSUS_STRUCTS}
    for dump_id, dump_data in all_results.items():
        consensus = dump_data.get("consensus", {})
        per_struct = consensus.get("per_struct", {})
        for struct_name in CONSENSUS_STRUCTS:
            struct_result = per_struct.get(struct_name, {})
            gt_rank = struct_result.get("ground_truth_rank", -1)
            if gt_rank > 0:
                ranks[struct_name].append(gt_rank)

    aggregated: dict[str, Any] = {}
    for struct_name, rank_list in ranks.items():
        if not rank_list:
            aggregated[struct_name] = {"mrr": 0, "recall_at_1": 0, "n": 0}
            continue
        n = len(rank_list)
        mrr = sum(1.0 / r for r in rank_list) / n
        recall_1 = sum(1 for r in rank_list if r <= 1) / n
        recall_5 = sum(1 for r in rank_list if r <= 5) / n
        recall_10 = sum(1 for r in rank_list if r <= 10) / n
        aggregated[struct_name] = {
            "mrr": round(mrr, 4),
            "recall_at_1": round(recall_1, 4),
            "recall_at_5": round(recall_5, 4),
            "recall_at_10": round(recall_10, 4),
            "n": n,
            "ranks": rank_list,
            "mean_rank": round(sum(rank_list) / n, 1),
        }
    return aggregated


def _print_scoreboard(
    all_results: dict[str, Any], aggregated: dict[str, Any],
) -> None:
    """Print a summary scoreboard to stdout."""
    print(f"\n{'=' * 70}")
    print("  C2 MULTI-DUMP CONSENSUS SCOREBOARD")
    print(f"{'=' * 70}")
    header = f"  {'Dump':<40} {'task_struct':>12} {'cred':>8} {'module':>8}"
    print(header)
    print(f"  {'-' * 68}")
    for dump_id, dump_data in sorted(all_results.items()):
        per_struct = dump_data.get("consensus", {}).get("per_struct", {})
        row = f"  {dump_id:<40}"
        for s in CONSENSUS_STRUCTS:
            r = per_struct.get(s, {}).get("ground_truth_rank", -1)
            row += f" {'#' + str(r) if r > 0 else 'N/A':>12}"
        print(row)
    print(f"  {'-' * 68}")
    print(f"  {'AGGREGATED MRR':<40}", end="")
    for s in CONSENSUS_STRUCTS:
        mrr = aggregated.get(s, {}).get("mrr", 0)
        print(f" {mrr:>12.4f}", end="")
    print()
    print(f"  {'Recall@1':<40}", end="")
    for s in CONSENSUS_STRUCTS:
        r1 = aggregated.get(s, {}).get("recall_at_1", 0)
        print(f" {r1:>11.0%} ", end="")
    print()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Tier 1 experiment orchestrator",
    )
    parser.add_argument(
        "--dump", type=Path,
        help="Memory dump path (required for consensus)",
    )
    parser.add_argument(
        "--isf", type=Path,
        help="Ground truth ISF profile (required for consensus)",
    )
    parser.add_argument(
        "--all-dumps", action="store_true",
        help="Run consensus for all dumps in experiments/dumps/manifest.json",
    )
    parser.add_argument(
        "--address", default="0",
        help="Physical address of init_task (hex, 0 = auto-detect)",
    )
    parser.add_argument(
        "--output-dir", type=Path,
        default=Path("experiments/tier1_results"),
        help="Output directory for all results",
    )
    parser.add_argument(
        "--only", default="",
        help="Comma-separated list of experiments to run (default: all)",
    )
    parser.add_argument(
        "--max-profiles", type=int, default=0,
        help="Limit profiles per struct (0 = all, useful for quick tests)",
    )
    parser.add_argument(
        "--calibration-dump", type=Path, default=None,
        help="Linux raw/LiME memory dump for empirical-null CV calibration.",
    )
    parser.add_argument(
        "--legacy-null", action="store_true",
        help="Use legacy INT32 synthetic null baseline in CV (ablation mode).",
    )
    parser.add_argument(
        "--score-matrix-cache", type=Path, default=None,
        help=(
            "Path to .npz cache for the layout x model bit_score matrix. "
            "Threaded through to cross_validate_hmm.py to skip rebuilding the "
            "matrix on subsequent runs."
        ),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    selected = set(args.only.split(",")) if args.only else set(EXPERIMENTS)
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("TIER 1 EXPERIMENT ORCHESTRATOR")
    print("=" * 60)
    print(f"  Output dir: {output_dir}")
    print(f"  Experiments: {', '.join(sorted(selected))}")
    t_start = time.monotonic()

    tier1_results: dict[str, Any] = {}

    # 1. Multi-struct consensus (parallel, requires dump)
    if "consensus" in selected:
        if args.all_dumps:
            tier1_results["all_dumps"] = run_all_dumps(
                output_dir, max_profiles=args.max_profiles,
            )
        elif args.dump and args.isf:
            if is_complete(output_dir, "consensus"):
                print("\n  Skipping consensus (already complete)")
            else:
                tier1_results["consensus"] = run_consensus(
                    args.dump, args.isf, args.address, output_dir,
                    max_profiles=args.max_profiles,
                )
        else:
            print("\n  Skipping consensus (--dump and --isf, or --all-dumps required)")

    # 2. Cross-validation (no dump needed)
    if "cv" in selected:
        if is_complete(output_dir, "cv"):
            print("\n  Skipping CV (already complete)")
        else:
            tier1_results["cv"] = run_cv(
                output_dir,
                calibration_dump=args.calibration_dump,
                legacy_null=args.legacy_null,
                score_matrix_cache=args.score_matrix_cache,
            )

    total_elapsed = time.monotonic() - t_start
    print(f"\n{'=' * 60}")
    print(f"  Total time: {total_elapsed:.1f}s")
    print(f"{'=' * 60}")

    save_result(output_dir, "tier1_summary", {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "experiments_run": list(tier1_results.keys()),
        "total_elapsed_s": round(total_elapsed, 1),
        "reproducibility": _collect_reproducibility_block(
            args.dump, args.isf,
            calibration_dump=args.calibration_dump,
            legacy_null=args.legacy_null,
        ),
        "results": tier1_results,
    })

    if _cv_output_looks_ok(output_dir):
        _generate_pub_tables(output_dir)
    else:
        print("\n  Skipping pub_tables: CV output is missing or empty")


def _sha256_file(path: Path | None) -> str | None:
    """Digest of *path* for the run manifest, or None when there is nothing to hash.

    Thin adapter over ``_shared.sha256_file``: a manifest field is optional (the
    calibration dump and the legacy null are not always passed), and an absent
    input records a JSON ``null`` rather than aborting the manifest.
    """
    if path is None or not path.exists():
        return None
    return sha256_file(path)


def _read_layouts_cache_fingerprint(cache_pkl: Path) -> str | None:
    """Return stripped contents of the layouts cache fingerprint sidecar, or None."""
    sidecar = cache_pkl.with_suffix(cache_pkl.suffix + ".fingerprint")
    try:
        return sidecar.read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        return None


def _git_head() -> str | None:
    """Full HEAD sha for the run manifest, or None when git cannot answer.

    Thin adapter over ``_shared.git_commit``: the manifest has always recorded a
    JSON ``null`` rather than the string "unknown" for an unanswerable commit,
    and downstream readers key off that.
    """
    return git_commit(default="") or None


def _cv_output_looks_ok(output_dir: Path) -> bool:
    """Return True if cv.json exists, parses, and has a non-empty lovo list."""
    path = output_dir / "cv.json"
    if not path.exists():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False
    return bool(data.get("lovo")) or bool(data.get("temporal"))


def _collect_reproducibility_block(
    dump: Path | None,
    isf: Path | None,
    calibration_dump: Path | None = None,
    legacy_null: bool = False,
) -> dict[str, Any]:
    """Collect dump/isf/git/cache provenance for the tier1 summary."""
    cache_pkl = Path.home() / ".cache" / "pakunoda" / "extracted_layouts.pkl"
    manifest = Path.home() / ".cache" / "pakunoda" / "profile_manifest.json"
    try:
        pakunoda_version = subprocess.run(
            [sys.executable, "-c", "import pakunoda; print(pakunoda.__version__)"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip() or None
    except (subprocess.SubprocessError, OSError):
        pakunoda_version = None

    return {
        "dump_path": str(dump) if dump else None,
        "dump_sha256": _sha256_file(dump),
        "isf_path": str(isf) if isf else None,
        "isf_sha256": _sha256_file(isf),
        "calibration_dump_path": str(calibration_dump) if calibration_dump else None,
        "calibration_dump_sha256": _sha256_file(calibration_dump),
        "cv_legacy_null": legacy_null,
        "git_head": _git_head(),
        "pakunoda_version": pakunoda_version,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "host": platform.node(),
        "layout_cache_path": str(cache_pkl),
        "layout_cache_size": cache_pkl.stat().st_size if cache_pkl.exists() else None,
        "layout_cache_mtime": (
            time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(cache_pkl.stat().st_mtime))
            if cache_pkl.exists() else None
        ),
        "manifest_mtime": (
            time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(manifest.stat().st_mtime))
            if manifest.exists() else None
        ),
        "manifest_sha256": _sha256_file(manifest),
        "layouts_cache_fingerprint": _read_layouts_cache_fingerprint(cache_pkl),
        "bootstrap_seed": BOOTSTRAP_SEED,
        "numpy_seed": int(os.environ.get("PAKUNODA_NUMPY_SEED", BOOTSTRAP_SEED)),
        "python_hash_seed": os.environ.get("PYTHONHASHSEED"),
        "omp_num_threads": os.environ.get("OMP_NUM_THREADS"),
        "mkl_num_threads": os.environ.get("MKL_NUM_THREADS"),
        "veclib_maximum_threads": os.environ.get("VECLIB_MAXIMUM_THREADS"),
    }


def _generate_pub_tables(output_dir: Path) -> None:
    """Run pub_tables.py to regenerate LaTeX + Markdown artifacts."""
    cmd = [
        sys.executable, "experiments/pub_tables.py",
        "--results-dir", str(output_dir),
        "--output-dir", str(output_dir / "pub"),
    ]
    print(f"\n{'=' * 60}")
    print("  Publication artifacts")
    print(f"{'=' * 60}")
    result = subprocess.run(cmd, cwd=str(Path(__file__).parent.parent))
    status = "OK" if result.returncode == 0 else f"FAILED ({result.returncode})"
    print(f"  [{status}] pub_tables")


if __name__ == "__main__":
    main()
