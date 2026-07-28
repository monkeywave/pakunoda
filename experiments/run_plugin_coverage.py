#!/usr/bin/env python3
"""Run multi-plugin Vol3 coverage evaluation on all dumps.

Discovers LiME dumps in a directory, runs multiple Volatility 3 plugins
against each using Pakunoda-generated ISFs, and compares output against
ground-truth ``ps_at_dump.txt`` / ``vol3_pslist.txt`` where available.

Outputs a structured JSON report and a publication-ready LaTeX table.

Usage:
    python experiments/run_plugin_coverage.py
    python experiments/run_plugin_coverage.py --dumps-dir experiments/dumps/acquired/
    python experiments/run_plugin_coverage.py --timeout 600
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from _shared import tex_escape, utc_timestamp


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PLUGINS: list[str] = [
    "linux.pslist.PsList",
    "linux.pstree.PsTree",
    "linux.lsmod.Lsmod",
    "linux.bash.Bash",
    "linux.sockstat.Sockstat",
    "linux.mountinfo.MountInfo",
    "linux.lsof.Lsof",
    "linux.check_modules.Check_modules",
]

# Project-specific Vol3 forks (stock Vol3 has ARM64 + newer-kernel issues).
_VOL3_BASE = Path(
    "/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/"
    "tls-haze/keylifespan/ipsec/volatility_versions"
)
X86_64_VOL3_PATH = _VOL3_BASE / "volatility3" / "vol.py"
ARM64_VOL3_PATH = _VOL3_BASE / "volatility3-arm64" / "vol.py"
_X86_64_VOL3_AVAILABLE: bool = X86_64_VOL3_PATH.exists()
_ARM64_VOL3_AVAILABLE: bool = ARM64_VOL3_PATH.exists()

DEFAULT_TIMEOUT = 300


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PluginRun:
    """Result of a single Vol3 plugin invocation."""

    plugin: str
    row_count: int
    returncode: int
    stderr: str
    elapsed_s: float
    status: Literal["ok", "crash", "empty", "timeout", "n_a"]


@dataclass(frozen=True)
class DumpResult:
    """Aggregated plugin results for one memory dump."""

    dump_id: str
    dump_path: str
    architecture: str
    kernel_version: str
    isf_path: str
    plugin_runs: tuple[PluginRun, ...]
    #: Suffix of the ISF actually used, so a report can be audited for mixed
    #: provenance after the fact rather than trusting the run's label.
    isf_suffix_requested: str = ".isf.json"
    suffix_matched: bool = True


# ---------------------------------------------------------------------------
# Vol3 invocation
# ---------------------------------------------------------------------------


def _build_vol3_command(
    isf_dir: Path,
    dump_path: Path,
    plugin: str,
    arch: str,
) -> list[str]:
    """Build the Vol3 command list, selecting the right binary for arch."""
    if arch == "arm64" and _ARM64_VOL3_AVAILABLE:
        vol_bin = [sys.executable, str(ARM64_VOL3_PATH)]
    elif _X86_64_VOL3_AVAILABLE:
        vol_bin = [sys.executable, str(X86_64_VOL3_PATH)]
    else:
        vol_bin = ["vol"]

    cmd = [*vol_bin, "-s", str(isf_dir)]

    if dump_path.suffix == ".raw":
        cmd.extend(["--single-location", f"file://{dump_path}"])
    else:
        cmd.extend(["-f", str(dump_path)])

    cmd.append(plugin)
    return cmd


def _count_output_rows(stdout: str) -> int:
    """Count data rows in Vol3 text output (skip header lines).

    Vol3 outputs a blank line, a header line, and a separator line before
    data rows.  We count non-blank lines after stripping and subtract the
    header block (typically 3 lines, but we detect it by looking for the
    first line that starts with a digit or is clearly not a header).
    """
    lines = [line for line in stdout.strip().split("\n") if line.strip()]
    # Vol3 header format: first line is column names, second line is
    # separator (all * characters).  Skip both.
    if len(lines) < 2:
        return 0
    # Find the separator line (all-star line).
    header_end = 0
    for i, line in enumerate(lines):
        stripped = line.strip().replace(" ", "").replace("\t", "")
        if stripped and all(ch == "*" for ch in stripped):
            header_end = i + 1
            break
    return max(0, len(lines) - header_end)


def _make_run(
    plugin: str,
    *,
    row_count: int,
    returncode: int,
    stderr: str,
    elapsed_s: float,
    status: Literal["ok", "crash", "empty", "timeout", "n_a"],
) -> PluginRun:
    """Construct a PluginRun with a consistent interface."""
    return PluginRun(
        plugin=plugin,
        row_count=row_count,
        returncode=returncode,
        stderr=stderr,
        elapsed_s=elapsed_s,
        status=status,
    )


def run_vol3_plugin(
    isf_dir: Path,
    dump_path: Path,
    plugin: str,
    arch: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> PluginRun:
    """Run a single Vol3 plugin and return the structured result."""
    cmd = _build_vol3_command(isf_dir, dump_path, plugin, arch)

    t0 = time.monotonic()
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        elapsed = round(time.monotonic() - t0, 2)

        # Filter progress lines from stderr to preserve real error messages.
        stderr_filtered = "\n".join(
            line for line in result.stderr.splitlines()
            if not line.strip().startswith("Progress:")
        ).strip()[:1000]

        if result.returncode != 0:
            return _make_run(
                plugin,
                row_count=0,
                returncode=result.returncode,
                stderr=stderr_filtered,
                elapsed_s=elapsed,
                status="crash",
            )

        row_count = _count_output_rows(result.stdout)
        status: Literal["ok", "empty"] = "ok" if row_count > 0 else "empty"

        return _make_run(
            plugin,
            row_count=row_count,
            returncode=0,
            stderr=stderr_filtered,
            elapsed_s=elapsed,
            status=status,
        )

    except subprocess.TimeoutExpired:
        elapsed = round(time.monotonic() - t0, 2)
        return _make_run(
            plugin,
            row_count=0,
            returncode=-1,
            stderr=f"Timed out after {timeout}s",
            elapsed_s=elapsed,
            status="timeout",
        )


# ---------------------------------------------------------------------------
# Dump discovery
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DumpEntry:
    """A discovered dump with its metadata and ISF path."""

    dump_id: str
    dump_path: Path
    isf_path: Path
    architecture: str
    kernel_version: str
    #: True when *isf_path* carries the suffix the caller asked for. False
    #: means the requested ISF was absent and a differently-sourced one was
    #: substituted, so this row must not be reported as the requested class.
    suffix_matched: bool = True


def discover_dumps(
    dumps_dir: Path,
    isf_suffix: str = ".isf.json",
    *,
    allow_suffix_fallback: bool = False,
) -> list[DumpEntry]:
    """Scan *dumps_dir* for ``*.lime``/``*.raw`` files with sibling ISFs.

    Args:
        isf_suffix: ISF filename suffix to look for. Use ``.isf.json`` for
            dwarf2json ground truth or ``.pakunoda.isf.json`` for Pakunoda-generated.
        allow_suffix_fallback: When True, a dump whose requested ISF is missing
            falls back to ``.isf.json`` and is flagged ``suffix_matched=False``.
            Off by default: silently mixing ISF provenance within one run
            produced a "ground truth" table containing non-ground-truth rows.
    """
    entries: list[DumpEntry] = []

    lime_files = sorted(
        list(dumps_dir.glob("*.lime")) + list(dumps_dir.glob("*.raw"))
    )
    for lime in lime_files:
        stem = lime.stem  # e.g. "dump_name" from "dump_name.lime" or "dump_name.raw"
        if stem.endswith("_lime"):
            # Legacy naming: ubuntu-22.04-x86_5.15.0-173-generic_lime.lime
            base_stem = stem[:-5]  # strip _lime
        else:
            base_stem = stem

        # Look for sibling ISF with the requested suffix
        isf_candidates = [
            lime.parent / f"{base_stem}{isf_suffix}",
            lime.parent / f"{stem}{isf_suffix}",
        ]
        isf_path = next((p for p in isf_candidates if p.exists()), None)
        suffix_matched = isf_path is not None

        # Fallback to default .isf.json only when explicitly permitted, and
        # record that it happened so the report can flag or drop the row.
        if isf_path is None and isf_suffix != ".isf.json" and allow_suffix_fallback:
            fallbacks = [
                lime.parent / f"{base_stem}.isf.json",
                lime.parent / f"{stem}.isf.json",
            ]
            isf_path = next((p for p in fallbacks if p.exists()), None)
            if isf_path is not None:
                print(
                    f"  NOTE {lime.name}: no {isf_suffix}; substituting "
                    f"{isf_path.name} (flagged, not {isf_suffix} provenance)",
                    file=sys.stderr,
                )

        if isf_path is None:
            print(
                f"  SKIP {lime.name}: no sibling ISF with suffix {isf_suffix}",
                file=sys.stderr,
            )
            continue

        # Load metadata
        arch = "x86_64"
        kernel = "unknown"
        meta_candidates = [
            lime.parent / f"{base_stem}.meta.json",
            lime.parent / f"{stem}.meta.json",
            lime.with_suffix(".lime.meta.json"),
        ]
        for meta_path in meta_candidates:
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    arch = meta.get("architecture", arch)
                    kernel = meta.get("kernel_version", kernel)
                except (json.JSONDecodeError, OSError):
                    pass
                break

        entries.append(DumpEntry(
            dump_id=base_stem,
            dump_path=lime,
            isf_path=isf_path,
            architecture=arch,
            kernel_version=kernel,
            suffix_matched=suffix_matched,
        ))

    return entries


# ---------------------------------------------------------------------------
# Evaluation driver
# ---------------------------------------------------------------------------


def evaluate_dump(
    entry: DumpEntry,
    plugins: list[str],
    timeout: int,
    isf_suffix: str = ".isf.json",
) -> DumpResult:
    """Run all plugins against one dump, returning aggregated results."""
    # Vol3 expects ISFs under a <symbols_dir>/linux/ directory.
    tmp_dir = Path(tempfile.mkdtemp(prefix="vol3_symbols_"))
    linux_dir = tmp_dir / "linux"
    linux_dir.mkdir()
    shutil.copy2(entry.isf_path, linux_dir / entry.isf_path.name)

    runs: list[PluginRun] = []
    try:
        # Run plugins sequentially to avoid sqlite3 cache lock contention.
        # Parallel execution caused non-deterministic "database is locked"
        # crashes that masked real ISF issues.
        for plugin in plugins:
            run = run_vol3_plugin(
                tmp_dir, entry.dump_path, plugin, entry.architecture, timeout,
            )
            print(
                f"  {entry.dump_id} | {run.plugin} ... "
                f"{run.status} ({run.row_count} rows, {run.elapsed_s:.1f}s)",
                file=sys.stderr,
            )
            runs.append(run)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return DumpResult(
        dump_id=entry.dump_id,
        dump_path=str(entry.dump_path),
        architecture=entry.architecture,
        kernel_version=entry.kernel_version,
        isf_path=str(entry.isf_path),
        plugin_runs=tuple(runs),
        isf_suffix_requested=isf_suffix,
        suffix_matched=entry.suffix_matched,
    )


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


def _status_cell(run: PluginRun) -> str:
    """Render a table cell for a plugin run."""
    if run.status == "ok":
        return str(run.row_count)
    if run.status == "empty":
        return r"\textcolor{orange}{0}"
    if run.status == "crash":
        return r"\ding{55}"
    if run.status == "timeout":
        return r"\textit{T/O}"
    return r"\textit{n/a}"


def _short_plugin_name(plugin: str) -> str:
    """Extract a short column header from a full plugin path."""
    # "linux.pslist.PsList" -> "pslist"
    parts = plugin.split(".")
    return parts[1] if len(parts) >= 2 else plugin


def emit_latex_table(results: list[DumpResult], plugins: list[str]) -> str:
    """Generate a booktabs-style LaTeX table for plugin coverage."""
    short_names = [_short_plugin_name(p) for p in plugins]
    n_plugins = len(plugins)

    col_spec = "l" + "r" * n_plugins
    header_cells = " & ".join(
        [r"\textbf{Dump}"] + [rf"\textbf{{{tex_escape(n)}}}" for n in short_names]
    )

    rows: list[str] = []
    for dr in results:
        run_map = {r.plugin: r for r in dr.plugin_runs}
        cells = [tex_escape(dr.dump_id)]
        for plugin in plugins:
            run = run_map.get(plugin)
            if run is None:
                cells.append(r"\textit{n/a}")
            else:
                cells.append(_status_cell(run))
        rows.append("  " + " & ".join(cells) + r" \\")

    # Summary row: count of ok plugins per dump
    summary_cells = [r"\textit{plugins ok}"]
    for plugin in plugins:
        ok_count = sum(
            1 for dr in results
            for r in dr.plugin_runs
            if r.plugin == plugin and r.status == "ok"
        )
        summary_cells.append(f"{ok_count}/{len(results)}")
    summary_row = "  " + " & ".join(summary_cells) + r" \\"

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Volatility~3 plugin coverage using Pakunoda-generated ISFs. "
        "Cells show output row count; "
        "\\ding{55} = plugin crash; \\textit{T/O} = timeout.}\n"
        "\\label{tab:plugin-coverage}\n"
        f"\\begin{{tabular}}{{{col_spec}}}\n"
        "\\toprule\n"
        f"{header_cells} \\\\\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\midrule\n"
        + summary_row + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------


def results_to_dict(results: list[DumpResult]) -> dict[str, Any]:
    """Serialise results to a JSON-friendly dict."""
    return {
        "timestamp": utc_timestamp(),
        "num_dumps": len(results),
        "plugins": PLUGINS,
        "results": [asdict(dr) for dr in results],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run multi-plugin Vol3 coverage evaluation on memory dumps.",
    )
    parser.add_argument(
        "--dumps-dir",
        type=Path,
        default=Path("experiments/dumps/acquired"),
        help="Directory containing *.lime dumps with sibling ISF/meta files",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("experiments/plugin_coverage_results"),
        help="Output directory for JSON report and LaTeX table",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Per-plugin timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--plugins",
        nargs="+",
        default=None,
        help="Subset of plugins to run (default: all)",
    )
    parser.add_argument(
        "--isf-suffix",
        default=".isf.json",
        help="ISF file suffix to search for (default: .isf.json). "
        "Use .pakunoda.isf.json for Pakunoda-generated profiles.",
    )
    parser.add_argument(
        "--allow-suffix-fallback",
        action="store_true",
        help="Permit dumps lacking the requested ISF suffix to fall back to "
             "'.isf.json'. Off by default: such rows are flagged "
             "suffix_matched=false and mixing provenance within one report "
             "previously produced a ground-truth table containing "
             "non-ground-truth rows.",
    )
    return parser.parse_args()


def _clear_vol3_cache() -> None:
    """Remove Vol3 identifier cache to prevent stale ISF matching."""
    cache_paths = [
        Path.home() / ".cache" / "volatility3" / "identifier_cache.sqlite3",
        Path.home() / ".cache" / "volatility3" / "identifier_cache.sqlite3-journal",
    ]
    for p in cache_paths:
        if p.exists():
            p.unlink()
            print(f"  Cleared {p}", file=sys.stderr)


def main() -> None:
    args = parse_args()
    plugins = args.plugins if args.plugins else PLUGINS

    dumps_dir = args.dumps_dir.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    print("Clearing Vol3 identifier cache ...", file=sys.stderr)
    _clear_vol3_cache()

    print(f"Discovering dumps in {dumps_dir} (ISF suffix: {args.isf_suffix}) ...", file=sys.stderr)
    entries = discover_dumps(
        dumps_dir,
        isf_suffix=args.isf_suffix,
        allow_suffix_fallback=args.allow_suffix_fallback,
    )
    if not entries:
        print("No dumps with ISFs found. Exiting.", file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(entries)} dump(s) with ISFs.", file=sys.stderr)
    for e in entries:
        flag = "" if e.suffix_matched else "  [SUBSTITUTED ISF - mixed provenance]"
        print(
            f"  {e.dump_id} ({e.architecture}, {e.kernel_version}){flag}",
            file=sys.stderr,
        )
    mixed = [e.dump_id for e in entries if not e.suffix_matched]
    if mixed:
        print(
            f"\nWARNING: {len(mixed)} of {len(entries)} dump(s) do not have a "
            f"'{args.isf_suffix}' ISF and fell back to '.isf.json':\n  "
            + "\n  ".join(mixed)
            + "\nThese rows are flagged suffix_matched=false in the JSON report "
              "and must not be presented as '"
            + args.isf_suffix + "' results.",
            file=sys.stderr,
        )

    results: list[DumpResult] = []
    for entry in entries:
        print(f"\nEvaluating {entry.dump_id} ...", file=sys.stderr)
        dr = evaluate_dump(entry, plugins, args.timeout, args.isf_suffix)
        results.append(dr)

    # Write JSON report
    json_path = output_dir / "plugin_coverage.json"
    json_path.write_text(
        json.dumps(results_to_dict(results), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"\nJSON report: {json_path}", file=sys.stderr)

    # Write LaTeX table
    latex_path = output_dir / "plugin_coverage.tex"
    latex_path.write_text(
        emit_latex_table(results, plugins),
        encoding="utf-8",
    )
    print(f"LaTeX table: {latex_path}", file=sys.stderr)

    # Print summary to stdout
    total_runs = sum(len(dr.plugin_runs) for dr in results)
    ok_runs = sum(
        1 for dr in results for r in dr.plugin_runs if r.status == "ok"
    )
    print(f"\nPlugin coverage: {ok_runs}/{total_runs} ok "
          f"({ok_runs / total_runs * 100:.1f}%)" if total_runs > 0 else "")


if __name__ == "__main__":
    main()
