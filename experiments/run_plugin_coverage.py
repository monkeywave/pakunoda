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
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from _shared import cause_annotation, sha256_file, tex_escape, utc_timestamp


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

#: Characters of stderr kept inline in the JSON report. The untruncated text
#: always goes to a sidecar file, so this is only the excerpt a reader sees in
#: the row. Kept from the *tail*: a Vol3 traceback names the failing symbol and
#: the exception class on its last lines.
STDERR_EXCERPT_CHARS = 1000

#: Substrings identifying a failure during automagic / layer stacking, i.e.
#: before the plugin was ever invoked. Vol3 reports these as an ordinary
#: non-zero exit, indistinguishable from a plugin crash without this check.
_STACK_FAIL_MARKERS = (
    "framework.automagic",
    "automagic/linux.py",
    "No suitable Linux banner",
    "kernel.layer_name",
    "kernel.symbol_table_name",
)

#: Vol3's wording when a plugin asks the symbol table for a name the ISF does
#: not define. This is the one failure class attributable to the profile.
_SYMBOL_FAIL_MARKER = "Unknown symbol:"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


#: Vol3 invocation outcomes. ``crash`` is reserved for a plugin that ran and
#: then failed. ``stack_fail`` and ``symbol_fail`` name the two failure classes
#: that belong to different owners -- an address-layer/automagic defect no
#: profile can fix, and a missing symbol that is a profile defect -- so a report
#: can attribute them separately. Without that split, one stacker bug on one
#: dump contributed eight indistinguishable "plugin failures", 42% of the
#: headline failure count.
PluginStatus = Literal[
    "ok", "crash", "empty", "timeout", "n_a", "stack_fail", "symbol_fail"
]


@dataclass(frozen=True)
class PluginRun:
    """Result of a single Vol3 plugin invocation."""

    plugin: str
    row_count: int
    returncode: int
    stderr: str
    elapsed_s: float
    status: PluginStatus
    #: Short machine-readable cause when the run failed: the unresolved symbol
    #: name for ``symbol_fail``, the exception class otherwise. Empty on success.
    failure_detail: str = ""
    #: Sidecar holding untruncated stderr, relative to the report directory.
    #: The inline ``stderr`` excerpt is capped, and capping it from the front
    #: previously discarded the exception class of 17 of 19 failures.
    stderr_path: str = ""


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
    #: sha256 of the ISF at the moment it was measured, so
    #: ``coverage_staleness`` can decide whether this row still describes the
    #: file on disk without trusting an mtime that any copy or Zenodo download
    #: rewrites. Empty only in artifacts written before this field existed.
    isf_sha256: str = ""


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

    # A headerless image carries no format metadata for Vol3 to sniff, so it has
    # to be handed to the file layer directly. This is a dump-format branch, not
    # a per-dump special case: `-f` drives automagic format detection, which
    # needs a container (LiME, ELF) to detect.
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
    status: PluginStatus,
    failure_detail: str = "",
    stderr_path: str = "",
) -> PluginRun:
    """Construct a PluginRun with a consistent interface."""
    return PluginRun(
        plugin=plugin,
        row_count=row_count,
        returncode=returncode,
        stderr=stderr,
        elapsed_s=elapsed_s,
        status=status,
        failure_detail=failure_detail,
        stderr_path=stderr_path,
    )


def _unresolved_symbol(stderr: str) -> str:
    """Return the symbol name Vol3 could not resolve, or an empty string."""
    for line in stderr.splitlines():
        _, marker, tail = line.partition(_SYMBOL_FAIL_MARKER)
        if marker:
            return tail.strip()
    return ""


def _exception_class(stderr: str) -> str:
    """Return the exception class named on the last traceback line, if any.

    Scans from the end because that is where Python names the exception, and
    because the CLI's friendly wrappers print prose above the traceback.

    Warning categories are skipped so that ``check_modules``, which emits a
    ``FutureWarning`` about its own rename on every invocation, is not reported
    as having failed because of the deprecation shim. Note the default
    ``warnings`` format is ``<file>:<lineno>: <Category>: <message>``, whose head
    is a path and is already rejected as such; the explicit check covers the
    bare ``<Category>: <message>`` form produced when a warning is logged rather
    than formatted by that default.
    """
    for line in reversed(stderr.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith(('File "', "Traceback")):
            continue
        head, marker, _ = stripped.partition(":")
        if not marker or not head or " " in head or not head[0].isupper():
            continue
        if head.endswith("Warning"):
            continue
        return head
    return ""


#: Vol3's CLI catches several exception families and prints prose instead of a
#: traceback, so for those the prose is the only diagnostic available. Prefixes
#: are kept short enough to also match the head-truncated stderr stored in
#: pre-2026-07-28 reports, where "...unable to read a requested page" was cut
#: after "read".
_CLI_MESSAGE_CAUSES: tuple[tuple[str, str], ...] = (
    ("Volatility was unable to read", "unreadable page"),
    ("Volatility experienced a layer-related issue", "layer error"),
    ("Volatility experienced a symbol-related issue", "symbol error"),
    ("Unable to validate the plugin requirements", "unsatisfied requirements"),
)


def _failure_cause(stderr: str) -> str:
    """Return a short cause: the exception class, else Vol3's CLI wording."""
    exception_class = _exception_class(stderr)
    if exception_class:
        return exception_class
    for prefix, cause in _CLI_MESSAGE_CAUSES:
        if prefix in stderr:
            return cause
    return ""


def classify_failure(stderr: str) -> tuple[PluginStatus, str]:
    """Attribute a non-zero Vol3 exit to a failure class and a short cause.

    Ordered most-specific first: an unresolved symbol is a profile defect and
    names itself, so it wins over the automagic markers that a symbol error
    raised inside the stacker would also match.
    """
    symbol = _unresolved_symbol(stderr)
    if symbol:
        return "symbol_fail", symbol
    if any(marker in stderr for marker in _STACK_FAIL_MARKERS):
        return "stack_fail", _failure_cause(stderr)
    return "crash", _failure_cause(stderr)


def _write_stderr_sidecar(sink: Path, stderr: str) -> str:
    """Persist untruncated *stderr* and return its report-relative path."""
    sink.parent.mkdir(parents=True, exist_ok=True)
    sink.write_text(stderr, encoding="utf-8")
    return f"{sink.parent.name}/{sink.name}"


def run_vol3_plugin(
    isf_dir: Path,
    dump_path: Path,
    plugin: str,
    arch: str,
    timeout: int = DEFAULT_TIMEOUT,
    stderr_sink: Path | None = None,
) -> PluginRun:
    """Run a single Vol3 plugin and return the structured result.

    Args:
        stderr_sink: When given, untruncated stderr is written here and its
            path recorded on the result. The inline excerpt is capped, so
            without a sink a long traceback is not fully recoverable.
    """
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
        ).strip()
        # Keep the tail: the exception class and the failing symbol are on the
        # last lines, and a head-anchored cap discarded both.
        stderr_excerpt = stderr_filtered[-STDERR_EXCERPT_CHARS:]

        if result.returncode != 0:
            status, failure_detail = classify_failure(stderr_filtered)
            # Sidecar only on failure: a successful run's stderr is warnings
            # (check_modules warns about its own rename on every invocation),
            # and recording a stderr_path on an ok row advertises an error
            # artifact for a run that succeeded.
            stderr_path = (
                _write_stderr_sidecar(stderr_sink, stderr_filtered)
                if stderr_sink and stderr_filtered
                else ""
            )
            return _make_run(
                plugin,
                row_count=0,
                returncode=result.returncode,
                stderr=stderr_excerpt,
                elapsed_s=elapsed,
                status=status,
                failure_detail=failure_detail,
                stderr_path=stderr_path,
            )

        row_count = _count_output_rows(result.stdout)

        return _make_run(
            plugin,
            row_count=row_count,
            returncode=0,
            stderr=stderr_excerpt,
            elapsed_s=elapsed,
            status="ok" if row_count > 0 else "empty",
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

#: Tools that acquire a running kernel's physical memory. An emulator or
#: hypervisor snapshot is a different artifact: it serialises device state, may
#: be compressed, and offers no guarantee that a page's file offset corresponds
#: to its physical address. Anything outside this set is warned about at
#: discovery and rejected by tests/unit/experiments/test_corpus_integrity.py.
PHYSICAL_ACQUISITION_TOOLS = frozenset(
    {"avml", "lime", "lemon", "lime-dkms-builtfromsource"}
)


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
    #: ``acquisition_tool`` from the sidecar ``.meta.json``, or None when the
    #: dump has no sidecar. Surfaced here rather than re-read by callers so the
    #: sidecar pairing rules live in one place: a second copy of them had already
    #: drifted to two candidates against this function's three, which silently
    #: exempted the one corpus dump that has no ``.meta.json``.
    acquisition_tool: str | None = None


def discover_dumps(
    dumps_dir: Path,
    isf_suffix: str = ".isf.json",
    *,
    allow_suffix_fallback: bool = False,
) -> list[DumpEntry]:
    """Scan *dumps_dir* for ``*.lime``/``*.raw`` files with sibling ISFs.

    The glob is deliberately format-based rather than a declared corpus list, so
    a newly captured dump is picked up without editing this file. Corpus
    *membership* is therefore gated downstream, in two places: by
    ``pub_tables.UNTESTABLE_DUMPS`` for the published denominator, and by
    ``tests/unit/experiments/test_corpus_integrity.py``, which rejects a dump
    acquired by emulator snapshot or paired with a foreign-producer ISF. A file
    that should not be in the corpus is removed from *dumps_dir*, not filtered
    here -- see ``experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/``.

    Args:
        isf_suffix: ISF filename suffix to look for. ``.gt.isf.json`` is the
            dwarf2json ground truth; ``.isf.json`` is the reconstruction arm,
            which is how ``run_gt_ablation`` pairs the two. Do not read
            ``.isf.json`` as "ground truth" -- an earlier version of this
            docstring did, and three corpus dumps still carry a dwarf2json
            product under that name (see ``pub_tables.FOREIGN_PRODUCER_DUMPS``),
            so those rows compare dwarf2json against dwarf2json.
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
        acquisition_tool = None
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
                    acquisition_tool = meta.get("acquisition_tool")
                except (json.JSONDecodeError, OSError):
                    pass
                break

        # Warn, never filter. A dump acquired by emulator or hypervisor snapshot
        # is not a physical memory image, and one such file was reported as a
        # covered corpus row for three months. Dropping the row here would move
        # a published denominator invisibly, so this only warns; the hard gate is
        # tests/unit/experiments/test_corpus_integrity.py.
        if acquisition_tool not in PHYSICAL_ACQUISITION_TOOLS:
            print(
                f"  WARN {lime.name}: acquisition_tool={acquisition_tool!r} is "
                f"not a physical-memory acquisition "
                f"({sorted(PHYSICAL_ACQUISITION_TOOLS)}); this may not be a "
                f"memory image",
                file=sys.stderr,
            )

        entries.append(DumpEntry(
            dump_id=base_stem,
            dump_path=lime,
            isf_path=isf_path,
            architecture=arch,
            kernel_version=kernel,
            suffix_matched=suffix_matched,
            acquisition_tool=acquisition_tool,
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
    stderr_dir: Path | None = None,
) -> DumpResult:
    """Run all plugins against one dump, returning aggregated results.

    Args:
        stderr_dir: Directory for per-run untruncated stderr sidecars. Omit to
            keep only the capped inline excerpt.
    """
    # Vol3 expects ISFs under a <symbols_dir>/linux/ directory.
    tmp_dir = Path(tempfile.mkdtemp(prefix="vol3_symbols_"))
    linux_dir = tmp_dir / "linux"
    linux_dir.mkdir()
    shutil.copy2(entry.isf_path, linux_dir / entry.isf_path.name)

    # Hashed before the plugins run, so the digest is of the bytes this row
    # actually measured rather than of whatever the file becomes later.
    isf_sha256 = sha256_file(entry.isf_path)

    runs: list[PluginRun] = []
    try:
        # Run plugins sequentially to avoid sqlite3 cache lock contention.
        # Parallel execution caused non-deterministic "database is locked"
        # crashes that masked real ISF issues.
        for plugin in plugins:
            sink = (
                stderr_dir / f"{entry.dump_id}__{plugin}.stderr.txt"
                if stderr_dir is not None
                else None
            )
            run = run_vol3_plugin(
                tmp_dir, entry.dump_path, plugin, entry.architecture, timeout,
                stderr_sink=sink,
            )
            print(
                f"  {entry.dump_id} | {run.plugin} ... "
                f"{run.status}{cause_annotation(run.failure_detail)} "
                f"({run.row_count} rows, {run.elapsed_s:.1f}s)",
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
        isf_sha256=isf_sha256,
    )


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


#: LaTeX rendering per failure class. Distinguishing ``stack_fail`` in the table
#: is the whole point of the class: those cells fail identically under
#: dwarf2json ground truth, so rendering them as an ordinary crash overstates
#: what the reconstructed profile got wrong.
_STATUS_CELLS: dict[str, str] = {
    "empty": r"\textcolor{orange}{0}",
    "crash": r"\ding{55}",
    "symbol_fail": r"\ding{55}",
    "stack_fail": r"\textit{stack}",
    "timeout": r"\textit{T/O}",
    "n_a": r"\textit{n/a}",
}


def _status_cell(run: PluginRun) -> str:
    """Render a table cell for a plugin run."""
    if run.status == "ok":
        return str(run.row_count)
    return _STATUS_CELLS.get(run.status, r"\textit{n/a}")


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
        "\\ding{55} = plugin failure; \\textit{stack} = address-layer stacking "
        "failed before the plugin ran; \\textit{T/O} = timeout.}\n"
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


def summarise_failures(results: list[DumpResult]) -> dict[str, list[str]]:
    """Group every non-ok run by failure class, for attribution.

    Returns ``status -> ["<dump> | <plugin> | <cause>", ...]``, so a report
    states *why* each cell failed rather than only how many did.
    """
    grouped: dict[str, list[str]] = {}
    for dr in results:
        for run in dr.plugin_runs:
            if run.status == "ok":
                continue
            cause = run.failure_detail or "cause not extracted"
            grouped.setdefault(run.status, []).append(
                f"{dr.dump_id} | {_short_plugin_name(run.plugin)} | {cause}"
            )
    return {status: sorted(lines) for status, lines in sorted(grouped.items())}


def emit_failure_inventory(results: list[DumpResult]) -> str:
    """Render the failure inventory as Markdown, grouped by failure class."""
    grouped = summarise_failures(results)
    total = sum(len(dr.plugin_runs) for dr in results)
    failed = sum(len(lines) for lines in grouped.values())

    lines = [
        "# Plugin-coverage failure inventory",
        "",
        f"Generated {utc_timestamp()} from {len(results)} dump(s); "
        f"{failed} of {total} run(s) did not return rows.",
        "",
        "`stack_fail` = automagic/layer stacking failed before the plugin ran, "
        "so no profile can fix it. `symbol_fail` = the ISF lacks a symbol the "
        "plugin requires, the one class attributable to reconstruction. "
        "`crash` = the plugin ran and then failed.",
        "",
    ]
    for status, entries in grouped.items():
        lines.append(f"## {status} ({len(entries)})")
        lines.append("")
        lines.append("| dump | plugin | cause |")
        lines.append("|---|---|---|")
        lines.extend(f"| {entry} |" for entry in entries)
        lines.append("")
    return "\n".join(lines) + "\n"


def results_to_dict(results: list[DumpResult]) -> dict[str, Any]:
    """Serialise results to a JSON-friendly dict."""
    return {
        "timestamp": utc_timestamp(),
        "num_dumps": len(results),
        "plugins": PLUGINS,
        "results": [asdict(dr) for dr in results],
        "failures_by_class": summarise_failures(results),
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


#: Volatility's banner -> symbol-file index, named after
#: ``constants.IDENTIFIERS_FILENAME`` in both checkouts. It maps a kernel banner
#: to the *path* of the ISF that satisfied it, and this harness stages every
#: profile in a ``mkdtemp`` it then deletes, so a surviving entry points at a
#: vanished directory -- or, across two arms of the same comparison, at the other
#: arm's profile. It is the only Vol3 cache that can go stale incorrectly:
#: ``valid_isf.hashcache`` is keyed by ISF content hash, so clearing it cannot
#: change a result and costs a ~37 s schema revalidation per profile.
_VOL3_IDENTIFIER_CACHE = "identifier.cache"


def _vol3_cache_dirs() -> list[Path]:
    """Return every directory Volatility might cache in, sorted for determinism.

    The x86_64 checkout resolves its cache root from ``XDG_CACHE_HOME`` while the
    ARM64 fork hardcodes ``~/.cache``, and this harness drives both -- one per
    dump architecture -- so a single hardcoded path can silently miss one.
    """
    roots = {Path.home() / ".cache"}
    if xdg := os.environ.get("XDG_CACHE_HOME"):
        roots.add(Path(xdg))
    return sorted(root / "volatility3" for root in roots)


def _clear_vol3_cache() -> None:
    """Remove Vol3's identifier cache so a stale ISF path cannot be reused.

    See ``_VOL3_IDENTIFIER_CACHE`` for why this cache and no other. The glob also
    takes sqlite's ``-journal``/``-wal``/``-shm`` siblings, which an enumerated
    filename list would miss.
    """
    for cache_dir in _vol3_cache_dirs():
        for path in sorted(cache_dir.glob(f"{_VOL3_IDENTIFIER_CACHE}*")):
            path.unlink()
            print(f"  Cleared {path}", file=sys.stderr)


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

    stderr_dir = output_dir / "stderr"
    results: list[DumpResult] = []
    for entry in entries:
        print(f"\nEvaluating {entry.dump_id} ...", file=sys.stderr)
        dr = evaluate_dump(
            entry, plugins, args.timeout, args.isf_suffix, stderr_dir=stderr_dir,
        )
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

    # Write the failure inventory, so every non-ok cell is named alongside the
    # pass rate rather than left as an anonymous count.
    inventory_path = output_dir / "failure_inventory.md"
    inventory_path.write_text(emit_failure_inventory(results), encoding="utf-8")
    print(f"Failure inventory: {inventory_path}", file=sys.stderr)

    # Print summary to stdout
    total_runs = sum(len(dr.plugin_runs) for dr in results)
    ok_runs = sum(
        1 for dr in results for r in dr.plugin_runs if r.status == "ok"
    )
    if total_runs == 0:
        print("\nPlugin coverage: no runs executed.")
        return
    print(
        f"\nPlugin coverage: {ok_runs}/{total_runs} ok "
        f"({ok_runs / total_runs * 100:.1f}%)"
    )
    for status, entries in summarise_failures(results).items():
        print(f"  {status}: {len(entries)}")


if __name__ == "__main__":
    main()
