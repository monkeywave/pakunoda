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
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

EXPERIMENTS = ("consensus", "cv")
CONSENSUS_STRUCTS = ("task_struct", "cred", "module")


def is_complete(output_dir: Path, name: str) -> bool:
    """Check if an experiment already has results (checkpoint)."""
    return (output_dir / f"{name}.json").exists()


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


def run_cv(output_dir: Path, experiment: str = "all") -> dict[str, Any]:
    """Run cross-validation experiments."""
    cmd = [
        sys.executable, "experiments/cross_validate_hmm.py",
        "--experiment", experiment,
        "--output-dir", str(output_dir / "cv"),
        "--skip-calibration",
    ]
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
        if args.dump and args.isf:
            if is_complete(output_dir, "consensus"):
                print("\n  Skipping consensus (already complete)")
            else:
                tier1_results["consensus"] = run_consensus(
                    args.dump, args.isf, args.address, output_dir,
                    max_profiles=args.max_profiles,
                )
        else:
            print("\n  Skipping consensus (--dump and --isf required)")

    # 2. Cross-validation (no dump needed)
    if "cv" in selected:
        if is_complete(output_dir, "cv"):
            print("\n  Skipping CV (already complete)")
        else:
            tier1_results["cv"] = run_cv(output_dir)

    total_elapsed = time.monotonic() - t_start
    print(f"\n{'=' * 60}")
    print(f"  Total time: {total_elapsed:.1f}s")
    print(f"{'=' * 60}")

    save_result(output_dir, "tier1_summary", {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "experiments_run": list(tier1_results.keys()),
        "total_elapsed_s": round(total_elapsed, 1),
        "results": tier1_results,
    })


if __name__ == "__main__":
    main()
