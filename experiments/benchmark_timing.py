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

    Add ``--compare-to <baseline.json>`` to print a report-only per-dump
    comparison against a previous run (e.g. the committed reference record)
    after writing this run's own output.

    The executable to benchmark is resolved by ``_resolve_exe``: an explicit
    ``--exe``, then ``$PAKUNODA_BENCH_EXE``, then ``env/bin/pakunoda`` next to
    this repo checkout if it exists, then plain ``pakunoda`` from ``PATH``.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from _shared import sanitize_path

# Imported rather than restated: the CLI owns what its exit codes mean, and a
# literal 3 here would silently stop matching if it ever renumbered them.
from pakunoda.cli import _EXIT_UNUSABLE_PROFILE

#: Stage keys the pipeline records into ``result.timings``, in true pipeline
#: execution order. This tuple orders the report's ``stage_medians_s`` -- it
#: does NOT gate it (see the consumer in ``benchmark``, which emits every
#: observed key). ``discovery_wave`` *is* the banner scan: ``pipeline.py``
#: documents ``_discovery_wave`` as "banner + DTB + arch detection". The
#: ``no_btf_*`` trio is the mutually-exclusive fallback branch taken when
#: ``btf_scan`` finds nothing (executed by ``profile_selector.py``), not a
#: step that runs alongside the BTF path. The three ``research_*`` keys only
#: appear when research mode is enabled, which this harness never does (it
#: invokes ``extract ... --json`` with no research flag) -- they are listed
#: here for ordering completeness, not because a run is expected to produce
#: them.
STAGE_ORDER = (
    "discovery_wave",
    "research_accelerate",
    "btf_scan",
    "no_btf_live_kallsyms",
    "hardware_anchor",
    "ksymtab",
    "kcrctab",
    "tracepoints",
    "bug_table",
    "no_btf_init_task", "no_btf_profile_select",
    "btf_parse",
    # Only when no kernel-sized candidate parsed; includes parsing the new ones.
    "btf_rescan",
    "research_mode_c",
    "kallsyms",
    "vmcoreinfo",
    # No-BTF leg only: names a located-only __ksymtab once the note's delta exists.
    "ksymtab_naming",
    "layout_types",
    "research",
    "init_task_synthesis",
    "data_symbol_synthesis",
    "system_map",
    "system_map_residue",
    "proc_net_objects",
    "timekeeping_objects",
    "static_objects",
    "isf_generate",
    "contract_config",
    "isf_validate",
    "ws8_kallsyms",
    "ws8_structural_recovery",
    "total",
)


def _stage_order_key(stage: str) -> tuple[int, str]:
    """Sort key: known stages by their ``STAGE_ORDER`` position, then unknowns
    alphabetically after all known ones."""
    if stage in STAGE_ORDER:
        return (STAGE_ORDER.index(stage), stage)
    return (len(STAGE_ORDER), stage)


def _stage_medians(runs: list[dict[str, Any]]) -> dict[str, float]:
    """Median per stage across *runs*, for every stage key actually observed.

    Unlike a filter over ``STAGE_ORDER``, this never drops a stage the
    pipeline reported: a timer added to ``src/`` without touching this file
    still reaches the report, merely ordered after the known stages instead
    of appearing here by name.
    """
    observed = {stage for r in runs for stage in r["stages"]}
    stage_medians = {}
    for stage in sorted(observed, key=_stage_order_key):
        vals = [r["stages"][stage] for r in runs if stage in r["stages"]]
        stage_medians[stage] = round(statistics.median(vals), 3)
    return stage_medians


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
    # `_EXIT_UNUSABLE_PROFILE` (3) counts as a measurable run, `_EXIT_NO_PROFILE`
    # (2) does not. Since the CLI started failing runs whose profile Volatility
    # cannot load, a bare `== 0` here silently censored every WS8 structural
    # dump out of `per_dump` and out of both timing buckets -- and this harness
    # lists `ws8_structural_recovery` in STAGE_ORDER, so it exists partly to
    # time exactly the leg it was dropping. The distinction the two exit codes
    # draw is what makes this a one-line fix rather than a weakened gate: a run
    # that emitted a profile produced timings worth recording, whether or not
    # Volatility would go on to load it.
    if proc.returncode in (0, _EXIT_UNUSABLE_PROFILE):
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
            if r["returncode"] not in (0, _EXIT_UNUSABLE_PROFILE):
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
        stage_medians = _stage_medians(runs)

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


def _run_short(cmd: list[str]) -> str | None:
    """Run *cmd*, returning stripped stdout, or ``None`` on any failure.

    A short, never-raising subprocess wrapper used by the ``sysctl`` probe
    (``_sysctl``): a missing binary, a permission error, or a hang degrades
    to a fallback value instead of raising. This backs the paper's hardware
    statement, and a benchmark run that dies after 1-2 hours because a
    ``sysctl`` was missing would be a disaster.
    """
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=5, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None


def _sysctl(name: str) -> str | None:
    """``sysctl -n <name>``, or ``None`` if it fails or this is not macOS."""
    return _run_short(["sysctl", "-n", name])


def _proc_field(path: str, *keys: str) -> str | None:
    """First ``key: value`` line in *path* whose key matches one of *keys*."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() in keys:
            return value.strip() or None
    return None


def _proc_meminfo_bytes() -> int | None:
    """``MemTotal`` from ``/proc/meminfo``, converted from kB to bytes."""
    raw = _proc_field("/proc/meminfo", "MemTotal")
    fields = raw.split() if raw else []
    return int(fields[0]) * 1024 if fields and fields[0].isdigit() else None


def _describe_platform_macos() -> dict[str, Any]:
    """CPU/RAM identity via ``sysctl``, the only reliable source on macOS."""
    ncpu = _sysctl("hw.ncpu")
    memsize = _sysctl("hw.memsize")
    return {
        "cpu_brand": _sysctl("machdep.cpu.brand_string"),
        "machine_model": _sysctl("hw.model"),
        "cpu_count": int(ncpu) if ncpu and ncpu.isdigit() else None,
        "memory_bytes": int(memsize) if memsize and memsize.isdigit() else None,
        "os_version": platform.mac_ver()[0] or None,
    }


def _describe_platform_linux() -> dict[str, Any]:
    """CPU/RAM identity via ``/proc``, avoiding an ``lscpu`` dependency."""
    cpu_brand = _proc_field("/proc/cpuinfo", "model name") or _proc_field(
        "/proc/cpuinfo", "Hardware", "Model",
    )
    return {
        "cpu_brand": cpu_brand,
        "machine_model": None,
        "cpu_count": None,
        "memory_bytes": _proc_meminfo_bytes(),
        "os_version": None,
    }


def _describe_platform() -> dict[str, Any]:
    """The benchmark report's ``"platform"`` block.

    Keeps every ``platform.*`` field the report already had and adds a real
    CPU/RAM identification, so the paper's hardware sentence and this
    reproducibility artifact cannot drift apart. Never raises: each
    OS-specific probe swallows its own failures, and ``cpu_count`` falls back
    to ``os.cpu_count()`` here if the OS-specific probe came up empty.
    """
    system = platform.system()
    try:
        if system == "Darwin":
            extra = _describe_platform_macos()
        elif system == "Linux":
            extra = _describe_platform_linux()
        else:
            extra = {}
    except Exception:
        extra = {}

    return {
        "system": system,
        "release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_brand": extra.get("cpu_brand"),
        "machine_model": extra.get("machine_model"),
        "cpu_count": extra.get("cpu_count") or os.cpu_count(),
        "memory_bytes": extra.get("memory_bytes"),
        "os_version": extra.get("os_version"),
    }


def _load_baseline(path: Path) -> dict[str, Any] | None:
    """Load a ``--compare-to`` baseline report, or ``None`` if that fails.

    Comparison against a baseline is report-only -- see
    ``_format_timing_comparison`` for why absolute wall-clock cannot be a
    pass/fail gate across reviewer hardware. A missing, unreadable, or
    malformed baseline is therefore a printed notice here, never an
    exception, and the caller must not let it change the exit code.
    """
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"--compare-to: could not read baseline {path}: {exc}", file=sys.stderr)
        return None
    if not isinstance(loaded, dict):
        print(f"--compare-to: baseline {path} is not a JSON object, ignoring", file=sys.stderr)
        return None
    return loaded


def _dump_rows_by_id(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index a report's ``per_dump`` list by ``dump_id``, tolerating absence."""
    rows = report.get("per_dump") or []
    return {r["dump_id"]: r for r in rows if isinstance(r, dict) and "dump_id" in r}


def _platform_summary(platform_block: Any) -> str:
    """Compact one-line platform identity; tolerates missing/malformed input."""
    p = platform_block if isinstance(platform_block, dict) else {}
    bits = [p.get("system"), p.get("machine"), p.get("cpu_brand")]
    return " / ".join(str(b) for b in bits if b) or "unknown"


def _format_dump_row(dump_id: str, base: dict[str, Any] | None, cur: dict[str, Any] | None) -> str:
    """One comparison line; falls back to explicit placeholders, never raises."""
    if base is None:
        return f"{dump_id:<40} {'--':>12} {'--':>12} {'--':>10}  only in current run"
    if cur is None:
        return f"{dump_id:<40} {'--':>12} {'--':>12} {'--':>10}  only in baseline"
    bw, cw = base.get("wall_median_s"), cur.get("wall_median_s")
    if not isinstance(bw, (int, float)) or not isinstance(cw, (int, float)):
        return f"{dump_id:<40} {'n/a':>12} {'n/a':>12} {'--':>10}  no wall_median_s"
    delta, ratio = cw - bw, (cw / bw if bw else float("nan"))
    return f"{dump_id:<40} {bw:>12.3f} {cw:>12.3f} {delta:>+10.3f}  {ratio:.2f}x"


def _format_timing_comparison(baseline: dict[str, Any], current: dict[str, Any]) -> str:
    """Human-readable per-dump timing table for ``--compare-to``.

    Pure and total: takes two report dicts, returns a string, does no I/O,
    and never raises regardless of how incomplete either dict is. Carries no
    pass/fail threshold on purpose -- absolute wall-clock varies with
    reviewer hardware, so this is a table a human reads, not a gate a script
    trips. Do not "helpfully" add one; see ``_load_baseline``.
    """
    base_rows, cur_rows = _dump_rows_by_id(baseline), _dump_rows_by_id(current)
    lines = [
        "",
        "=== Timing comparison vs baseline (--compare-to) ===",
        f"baseline platform: {_platform_summary(baseline.get('platform'))}",
        f"current  platform: {_platform_summary(current.get('platform'))}",
        "",
        f"{'dump_id':<40} {'baseline_s':>12} {'current_s':>12} {'delta_s':>10}  ratio/note",
    ]
    for dump_id in sorted(set(base_rows) | set(cur_rows)):
        lines.append(_format_dump_row(dump_id, base_rows.get(dump_id), cur_rows.get(dump_id)))
    return "\n".join(lines)


def _resolve_exe(explicit: str | None) -> str:
    """Resolve the pakunoda executable to benchmark.

    Precedence: an explicit ``--exe`` value, then ``$PAKUNODA_BENCH_EXE``,
    then ``env/bin/pakunoda`` next to this repo checkout (derived from
    ``__file__`` so it is correct regardless of the caller's cwd), then
    plain ``"pakunoda"`` resolved from ``PATH``. This mirrors what the
    reproducibility container actually has: the Dockerfile installs the
    package with ``pip install -e ".[reproduce]"``, putting the entry point
    on ``PATH`` as plain ``pakunoda``, and ``.dockerignore`` excludes
    ``env/``, so ``env/bin/pakunoda`` never exists there.
    """
    if explicit:
        return explicit

    env_exe = os.environ.get("PAKUNODA_BENCH_EXE", "").strip()
    if env_exe:
        return env_exe

    repo_root = Path(__file__).resolve().parent.parent
    dev_venv_exe = repo_root / "env" / "bin" / "pakunoda"
    if dev_venv_exe.is_file() and os.access(dev_venv_exe, os.X_OK):
        return str(dev_venv_exe)

    return "pakunoda"


def _display_exe(exe: str) -> str:
    """Sanitize ``exe`` for display/recording so it never carries an author's home directory.

    This project targets a double-blind artifact submission, so a path like
    ``/Users/<author>/.../env/bin/pakunoda`` written into the committed
    ``timing.json`` is an anonymity break. This function is display-only: it
    never affects what gets executed (see ``_resolve_exe`` and the
    ``subprocess.run`` call site, which must keep using the real absolute
    path regardless of cwd). Delegates to ``_shared.sanitize_path``, the
    shared helper every path-recording generator uses (R63).
    """
    return sanitize_path(exe)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dumps-dir", type=Path, required=True)
    p.add_argument("--iterations", type=int, default=5,
                   help="Timed iterations per dump (a warm-up run is added and discarded)")
    p.add_argument("--output", type=Path,
                   default=Path("experiments/tier1_results/pub/timing.json"))
    p.add_argument("--exe", default=None,
                   help="Executable to benchmark. Default resolution order: "
                        "$PAKUNODA_BENCH_EXE, then env/bin/pakunoda next to "
                        "this checkout if present, then plain 'pakunoda' "
                        "from PATH (see _resolve_exe).")
    p.add_argument("--scratch", type=Path, default=Path("/tmp/pakunoda_timing"))
    p.add_argument("--cache-condition", choices=["warm", "cold"], default="warm",
                   help="Recorded in the output. 'cold' requires external cache "
                        "dropping (Linux/root); this script does not drop caches.")
    p.add_argument("--compare-to", type=Path, default=None,
                   help="Baseline timing.json to compare this run against. Prints "
                        "a report-only per-dump table to stdout; never affects "
                        "the exit code, even if the baseline is missing or "
                        "malformed (see _load_baseline).")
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

    exe = _resolve_exe(args.exe)
    exe_display = _display_exe(exe)
    print(f"Timing {len(dumps)} dump(s), {args.iterations} iteration(s) each "
          f"(+1 discarded warm-up), cache={args.cache_condition}, exe={exe_display}",
          file=sys.stderr)

    rows = benchmark(exe, dumps, args.iterations, args.scratch)
    report = {
        "exe": exe_display,
        "cache_condition": args.cache_condition,
        "iterations_per_dump": args.iterations,
        "warmup_runs_discarded": 1,
        "platform": _describe_platform(),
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

    if args.compare_to is not None:
        baseline = _load_baseline(args.compare_to)
        if baseline is not None:
            print(_format_timing_comparison(baseline, report))


if __name__ == "__main__":
    main()
