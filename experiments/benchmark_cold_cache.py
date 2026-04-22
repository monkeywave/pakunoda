#!/usr/bin/env python3
"""Cold-cache timing benchmark for Pakunoda extraction pipeline.

Measures extraction wall-clock time with OS page cache dropped between runs.
Requires Linux with root access (uses /proc/sys/vm/drop_caches).

Usage:
    sudo python3 experiments/benchmark_cold_cache.py --dump path/to/dump.lime
    sudo python3 experiments/benchmark_cold_cache.py --manifest experiments/dumps/manifest.json
    sudo python3 experiments/benchmark_cold_cache.py --manifest experiments/dumps/manifest.json --iterations 10

Output:
    experiments/tier1_results/pub/cold_cache.json
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Platform and privilege gates
# ---------------------------------------------------------------------------


def _check_platform() -> None:
    """Abort with a clear message if not running on Linux."""
    if sys.platform != "linux":
        print(
            f"ERROR: This benchmark requires Linux (current platform: {sys.platform}).\n"
            "Page-cache dropping via /proc/sys/vm/drop_caches is Linux-only.",
            file=sys.stderr,
        )
        sys.exit(1)


def _check_root() -> None:
    """Warn (but don't abort) if not running as root."""
    if os.geteuid() != 0:
        print(
            "WARNING: Not running as root. Cache dropping will fail.\n"
            "Re-run with: sudo python3 experiments/benchmark_cold_cache.py ...",
            file=sys.stderr,
        )


def _drop_caches() -> None:
    """Sync filesystems and drop OS page cache (requires root)."""
    subprocess.run(
        ["sh", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"],
        check=True,
    )


# ---------------------------------------------------------------------------
# Bootstrap confidence interval
# ---------------------------------------------------------------------------


def _bootstrap_ci(
    samples: list[float],
    *,
    confidence: float = 0.95,
    n_resamples: int = 1000,
    seed: int = 20260413,
) -> tuple[float, float]:
    """Compute bootstrap percentile confidence interval.

    Returns (ci_lower, ci_upper).
    """
    import random

    rng = random.Random(seed)
    n = len(samples)
    medians: list[float] = []
    for _ in range(n_resamples):
        resample = [rng.choice(samples) for _ in range(n)]
        resample.sort()
        medians.append(resample[n // 2])
    medians.sort()
    alpha = (1.0 - confidence) / 2.0
    lo_idx = max(0, int(alpha * len(medians)))
    hi_idx = min(len(medians) - 1, int((1.0 - alpha) * len(medians)))
    return medians[lo_idx], medians[hi_idx]


def _median(values: list[float]) -> float:
    """Return the median of a list of floats."""
    s = sorted(values)
    n = len(s)
    if n % 2 == 1:
        return s[n // 2]
    return (s[n // 2 - 1] + s[n // 2]) / 2.0


def _summarise(
    samples: list[float],
    *,
    n_resamples: int = 1000,
    seed: int = 20260413,
) -> dict[str, float]:
    """Return median + bootstrap 95% CI dict."""
    med = _median(samples)
    ci_lo, ci_hi = _bootstrap_ci(
        samples, n_resamples=n_resamples, seed=seed,
    )
    return {"median": round(med, 4), "ci_lower": round(ci_lo, 4), "ci_upper": round(ci_hi, 4)}


# ---------------------------------------------------------------------------
# Single-dump benchmark
# ---------------------------------------------------------------------------

# Timing keys we always report (in this order).
_STAGE_KEYS = [
    "total",
    "discovery_wave",
    "btf_scan",
    "btf_parse",
    "kallsyms",
    "isf_generate",
]


def _benchmark_dump(
    dump_path: Path,
    iterations: int,
    n_resamples: int,
    seed: int,
) -> dict[str, Any]:
    """Run *iterations* cold-cache extractions on *dump_path*.

    Returns a dict suitable for embedding in the output JSON.
    """
    # Lazy import so the platform gate runs before any pakunoda code.
    from pakunoda.pipeline import Pipeline

    dump_size = dump_path.stat().st_size

    # Collect per-iteration timing dicts.
    all_timings: list[dict[str, float]] = []

    for i in range(iterations):
        logging.info("  Iteration %d/%d for %s", i + 1, iterations, dump_path.name)
        _drop_caches()
        pipeline = Pipeline()
        result = pipeline.run(dump_path)
        if not result.success:
            logging.warning(
                "  Pipeline failed on iteration %d: %s",
                i + 1,
                "; ".join(result.errors),
            )
        all_timings.append(dict(result.timings))

    # Aggregate per-stage.
    stage_stats: dict[str, dict[str, float]] = {}
    # Collect all stage keys that appeared in any iteration.
    seen_keys: list[str] = []
    for key in _STAGE_KEYS:
        if any(key in t for t in all_timings):
            seen_keys.append(key)
    # Also include any extra keys not in the canonical list.
    for t in all_timings:
        for key in t:
            if key not in seen_keys:
                seen_keys.append(key)

    for key in seen_keys:
        values = [t[key] for t in all_timings if key in t]
        if values:
            stage_stats[key] = _summarise(
                values, n_resamples=n_resamples, seed=seed,
            )

    return {
        "dump_size_bytes": dump_size,
        "iterations_completed": len(all_timings),
        "timings": stage_stats,
    }


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------


def _load_manifest(manifest_path: Path) -> list[tuple[str, Path]]:
    """Load dump manifest and return (id, resolved_dump_path) pairs.

    Skips entries where dump_path is null or the file does not exist.
    """
    with open(manifest_path) as f:
        manifest = json.load(f)

    project_root = manifest_path.parent.parent  # experiments/dumps/../ = project root
    pairs: list[tuple[str, Path]] = []
    for entry in manifest.get("pairs", []):
        dump_rel = entry.get("dump_path")
        if dump_rel is None:
            continue
        dump_abs = (project_root / dump_rel).resolve()
        if not dump_abs.exists():
            logging.warning("Manifest entry %s: dump not found at %s", entry["id"], dump_abs)
            continue
        pairs.append((entry["id"], dump_abs))
    return pairs


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cold-cache timing benchmark for Pakunoda extraction pipeline.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--dump",
        type=Path,
        help="Path to a single memory dump file.",
    )
    group.add_argument(
        "--manifest",
        type=Path,
        help="Path to experiments/dumps/manifest.json (benchmarks all dumps with dump_path).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
        help="Number of cold-cache runs per dump (default: 5).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("experiments/tier1_results/pub/cold_cache.json"),
        help="Output JSON path (default: experiments/tier1_results/pub/cold_cache.json).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20260413,
        help="Bootstrap RNG seed (default: 20260413).",
    )
    parser.add_argument(
        "--resamples",
        type=int,
        default=1000,
        help="Number of bootstrap resamples (default: 1000).",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging.",
    )
    return parser


def main() -> None:
    _check_platform()

    parser = _build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-8s %(message)s",
    )

    _check_root()

    # Build list of (id, dump_path) to benchmark.
    targets: list[tuple[str, Path]] = []
    if args.dump is not None:
        dump = args.dump.resolve()
        if not dump.exists():
            print(f"ERROR: Dump file not found: {dump}", file=sys.stderr)
            sys.exit(1)
        dump_id = dump.stem
        targets.append((dump_id, dump))
    else:
        manifest = args.manifest.resolve()
        if not manifest.exists():
            print(f"ERROR: Manifest not found: {manifest}", file=sys.stderr)
            sys.exit(1)
        targets = _load_manifest(manifest)
        if not targets:
            print("ERROR: No valid dump paths in manifest.", file=sys.stderr)
            sys.exit(1)

    logging.info(
        "Benchmarking %d dump(s), %d iterations each",
        len(targets),
        args.iterations,
    )

    dumps_results: dict[str, Any] = {}
    for dump_id, dump_path in targets:
        logging.info("=== %s (%s) ===", dump_id, dump_path)
        dumps_results[dump_id] = _benchmark_dump(
            dump_path,
            iterations=args.iterations,
            n_resamples=args.resamples,
            seed=args.seed,
        )

    output = {
        "metadata": {
            "platform": sys.platform,
            "iterations_per_dump": args.iterations,
            "bootstrap_resamples": args.resamples,
            "seed": args.seed,
        },
        "dumps": dumps_results,
    }

    # Ensure output directory exists.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(output, f, indent=2)
        f.write("\n")

    logging.info("Results written to %s", args.output)

    # Print summary table to stdout.
    print(f"\n{'Dump':<50} {'Total (median)':<15} {'Iterations':<12}")
    print("-" * 77)
    for dump_id, data in dumps_results.items():
        total = data["timings"].get("total", {})
        med = total.get("median", "N/A")
        iters = data["iterations_completed"]
        if isinstance(med, float):
            print(f"{dump_id:<50} {med:>10.3f} s    {iters:>5}")
        else:
            print(f"{dump_id:<50} {'N/A':>10}      {iters:>5}")


if __name__ == "__main__":
    main()
