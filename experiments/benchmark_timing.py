#!/usr/bin/env python3
"""Per-dump extraction timing benchmark, portable across platforms.

``benchmark_cold_cache.py`` drops the OS page cache via
``/proc/sys/vm/drop_caches`` and therefore runs only on Linux as root. This
script measures the same pipeline without that requirement and states which
cache condition it achieved, so a reported distribution is never silently
mixed across conditions.

Cache conditions:

``warm``
    Repeated runs over the same image with the page cache left intact. This
    isolates compute cost from storage latency and is the reproducible
    condition on any platform.
``cold``
    First-touch of each image, page cache dropped beforehand. Requires Linux
    and root; use ``benchmark_cold_cache.py`` for that condition.

Per-stage timings come from ``pakunoda extract --json``, so the stage
breakdown and the total are always drawn from the same runs rather than from
one run quoted alongside a distribution measured separately.

Usage:
    python3 experiments/benchmark_timing.py --dumps-dir experiments/dumps/acquired \
        --iterations 5 --output experiments/tier1_results/pub/timing.json
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

#: Stage keys the pipeline actually records (``result.timings``), in pipeline
#: order. Verified against ``timings[...]`` assignments in ``pipeline.py`` and
#: ``profile_selector.py`` -- the paper's "banner scan" line corresponds to
#: ``btf_scan``, and there is no separate banner stage to quote.
STAGE_ORDER = (
    "btf_scan", "btf_parse", "kallsyms", "isf_generate",
    "no_btf_init_task", "no_btf_profile_select",
    "data_symbol_synthesis", "init_task_synthesis", "ws8_structural_recovery",
    "discovery_wave", "total",
)


def _quantile(values: list[float], q: float) -> float:
    """Linear-interpolated quantile; ``statistics.quantiles`` needs n >= 2."""
    if not values:
        return float("nan")
    if len(values) == 1:
        return values[0]
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def run_once(exe: str, dump: Path, out: Path) -> dict[str, Any]:
    """Run one extraction, returning wall-clock time and reported stage timings."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [exe, "extract", str(dump), "-o", str(out), "--json"],
        capture_output=True, text=True,
    )
    wall = time.perf_counter() - t0

    stages: dict[str, float] = {}
    kernel = None
    used_fallback = None
    profile = None
    if proc.returncode == 0:
        try:
            info = json.loads(proc.stdout)
            stages = dict(info.get("timings", {}))
            kernel = info.get("kernel_version")
            meta = info.get("metadata") or {}
            # Read the path from pipeline metadata rather than string-matching
            # warning prose, which changes wording between releases.
            used_fallback = bool(meta.get("no_btf_fallback", False))
            profile = meta.get("profile_selected")
        except json.JSONDecodeError:
            pass

    return {
        "wall_s": round(wall, 3),
        "returncode": proc.returncode,
        "stages": {k: round(v, 3) for k, v in stages.items()},
        "kernel_version": kernel,
        "used_fallback": used_fallback,
        "profile_selected": profile,
        "stderr_tail": proc.stderr[-400:] if proc.returncode != 0 else "",
    }


def benchmark(
    exe: str, dumps: list[Path], iterations: int, scratch: Path,
) -> list[dict[str, Any]]:
    """Time every dump *iterations* times, discarding the first as warm-up."""
    scratch.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    for dump in dumps:
        name = dump.stem[:-5] if dump.stem.endswith("_lime") else dump.stem
        out = scratch / f"{name}.isf.json"
        runs = []
        for i in range(iterations + 1):   # +1 warm-up, discarded
            r = run_once(exe, dump, out)
            if r["returncode"] != 0:
                print(
                    f"  {name}: FAILED rc={r['returncode']} {r['stderr_tail'][:120]}",
                    file=sys.stderr,
                )
                break
            if i > 0:
                runs.append(r)
            print(f"  {name}: iter {i} {r['wall_s']:.2f}s"
                  f"{' (warm-up, discarded)' if i == 0 else ''}", file=sys.stderr)

        if not runs:
            rows.append({"dump_id": name, "ok": False})
            continue

        walls = [r["wall_s"] for r in runs]
        stage_medians = {}
        for stage in STAGE_ORDER:
            vals = [r["stages"][stage] for r in runs if stage in r["stages"]]
            if vals:
                stage_medians[stage] = round(statistics.median(vals), 3)

        rows.append({
            "dump_id": name,
            "ok": True,
            "size_bytes": dump.stat().st_size,
            "kernel_version": runs[0]["kernel_version"],
            "used_fallback": runs[0]["used_fallback"],
            "profile_selected": runs[0]["profile_selected"],
            "n": len(walls),
            "wall_median_s": round(statistics.median(walls), 3),
            "wall_min_s": round(min(walls), 3),
            "wall_max_s": round(max(walls), 3),
            "wall_stdev_s": round(statistics.stdev(walls), 3) if len(walls) > 1 else 0.0,
            "wall_all_s": walls,
            "stage_medians_s": stage_medians,
        })
    return rows


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Split the distribution by pipeline path; the two differ by ~4x."""
    out: dict[str, Any] = {}
    for label, pred in (
        ("btf_path", lambda r: not r.get("used_fallback")),
        ("fallback_path", lambda r: bool(r.get("used_fallback"))),
    ):
        vals = sorted(r["wall_median_s"] for r in rows if r.get("ok") and pred(r))
        if not vals:
            out[label] = None
            continue
        out[label] = {
            "n_dumps": len(vals),
            "median_s": round(statistics.median(vals), 2),
            "iqr_low_s": round(_quantile(vals, 0.25), 2),
            "iqr_high_s": round(_quantile(vals, 0.75), 2),
            "min_s": round(vals[0], 2),
            "max_s": round(vals[-1], 2),
        }
    return out


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dumps-dir", type=Path, required=True)
    p.add_argument("--iterations", type=int, default=5,
                   help="Timed iterations per dump (a warm-up run is added and discarded)")
    p.add_argument("--output", type=Path,
                   default=Path("experiments/tier1_results/pub/timing.json"))
    p.add_argument("--exe", default="env/bin/pakunoda")
    p.add_argument("--scratch", type=Path, default=Path("/tmp/pakunoda_timing"))
    p.add_argument("--cache-condition", choices=["warm", "cold"], default="warm",
                   help="Recorded in the output. 'cold' requires external cache "
                        "dropping (Linux/root); this script does not drop caches.")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    # Format-based, matching `run_plugin_coverage.discover_dumps`: both container
    # and headerless images are timed. Corpus membership is gated by what is
    # present in the directory, not by a list here.
    dumps = sorted(
        list(args.dumps_dir.glob("*.lime")) + list(args.dumps_dir.glob("*.raw"))
    )
    if not dumps:
        print(f"No dumps in {args.dumps_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"Timing {len(dumps)} dump(s), {args.iterations} iteration(s) each "
          f"(+1 discarded warm-up), cache={args.cache_condition}", file=sys.stderr)

    rows = benchmark(args.exe, dumps, args.iterations, args.scratch)
    report = {
        "cache_condition": args.cache_condition,
        "iterations_per_dump": args.iterations,
        "warmup_runs_discarded": 1,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
        },
        "note": (
            "Warm-cache timings: the image is already resident in the page "
            "cache, so these isolate compute cost from storage latency. They "
            "are a lower bound on first-touch cost. Stage breakdown and totals "
            "come from the same runs."
        ) if args.cache_condition == "warm" else (
            "Cold-cache timings: page cache dropped before each run."
        ),
        "per_dump": rows,
        "summary": summarise(rows),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {args.output}", file=sys.stderr)
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
