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
    python experiments/run_plugin_coverage.py --with-ground-truth
    python experiments/run_plugin_coverage.py --vol3-path /path/to/volatility3
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from _shared import cause_annotation, sha256_file, tex_escape, utc_timestamp
from derive_symbol_types import GROUND_TRUTH_SUFFIX, detect_arch, is_ground_truth

from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Contracts describing framework machinery rather than a plugin the CLI can be
#: asked to run. ``LinuxKernelIntermedSymbols`` and ``LinuxStacker`` state what
#: every profile must satisfy before any plugin starts, so they carry a contract
#: but must never become a column.
_NON_PLUGIN_CONTRACT_PREFIX = "volatility3."


def contract_plugins() -> list[str]:
    """Every Volatility plugin ``vol3_contract`` declares a contract for.

    Derived from the contract rather than restated beside it. A hand-maintained
    second list is exactly what drifted: this harness measured eight plugins
    while the contract described thirty, so twenty-two of them could regress
    without any run noticing.
    """
    return sorted(
        plugin for plugin in PLUGIN_CONTRACTS
        if not plugin.startswith(_NON_PLUGIN_CONTRACT_PREFIX)
    )


PLUGINS: list[str] = contract_plugins()

# Project-specific Vol3 forks (stock Vol3 has ARM64 + newer-kernel issues).
_VOL3_BASE = Path(
    "/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/"
    "tls-haze/keylifespan/ipsec/volatility_versions"
)
X86_64_VOL3_PATH = _VOL3_BASE / "volatility3" / "vol.py"
ARM64_VOL3_PATH = _VOL3_BASE / "volatility3-arm64" / "vol.py"
_X86_64_VOL3_AVAILABLE: bool = X86_64_VOL3_PATH.exists()
_ARM64_VOL3_AVAILABLE: bool = ARM64_VOL3_PATH.exists()

#: Both spellings of AArch64 occur in the corpus ``.meta.json`` files. Matching
#: only ``arm64`` sent the one dump labelled ``aarch64`` through the x86_64
#: checkout, which has no AArch64 translation layer at all.
ARM64_ARCH_NAMES = frozenset({"arm64", "aarch64"})

#: Recorded in place of a checkout path when neither fork is present and ``vol``
#: on PATH is the fallback. Attribution still has to name something.
PATH_VOL_LABEL = "vol (PATH)"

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

#: Volatility refusing a profile on its *producer metadata* rather than on its
#: contents: ``hidden_modules`` demands dwarf2json 0.8.0 or later, ``kmsg`` a
#: version above 0.4.1. The gate never inspects a symbol, so a profile that
#: satisfies the plugin completely is still turned away. Naming the class keeps
#: that mechanism visible instead of letting it read as a generic failure.
_PRODUCER_GATE_MARKER = "please ensure the ISF table produced by dwarf2json"

#: argparse's refusal when the Volatility checkout has no such plugin. This is a
#: property of the checkout, not of the profile -- the ARM64 fork ships roughly
#: half the plugins the contract covers -- so scoring it as a failure would
#: charge a fork's age to the reconstruction.
_PLUGIN_ABSENT_MARKER = "argument plugin: invalid choice"

#: Cause recorded for ``plugin_absent``. Constant rather than parsed: the only
#: fact worth carrying is that the checkout lacks the plugin, and the plugin's
#: own name is already the row's first column.
_PLUGIN_ABSENT_DETAIL = "not in this Vol3 checkout"

#: Captures the dwarf2json version a producer gate demands, from either of the
#: two wordings ("version > 0.4.1", "version 0.8.0 or later").
_PRODUCER_GATE_VERSION = re.compile(r"version\s*>?\s*([0-9]+(?:\.[0-9]+)*)")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


#: Vol3 invocation outcomes. ``crash`` is reserved for a plugin that ran and
#: then failed. The other classes each name a different owner, so a report can
#: attribute them separately: ``stack_fail`` is an address-layer/automagic
#: defect no profile can fix, ``symbol_fail`` a missing symbol that is a profile
#: defect, ``producer_gate`` a refusal keyed on the ISF's producer metadata
#: rather than its contents, and ``plugin_absent`` a plugin the Volatility
#: checkout does not ship. Without that split, one stacker bug on one dump
#: contributed eight indistinguishable "plugin failures", 42% of the headline
#: failure count -- and the ARM64 fork's missing plugins would add thirteen more
#: per dump, none of them about the profile under test.
PluginStatus = Literal[
    "ok", "crash", "empty", "timeout", "n_a", "stack_fail", "symbol_fail",
    "producer_gate", "plugin_absent",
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
    #: The ``vol.py`` that produced these runs, or ``PATH_VOL_LABEL`` when
    #: neither fork was available. Recorded per dump because the checkout is
    #: chosen per architecture and can be overridden per run, so a row's numbers
    #: are only reproducible alongside the checkout that measured them.
    vol3_path: str = ""


# ---------------------------------------------------------------------------
# Vol3 invocation
# ---------------------------------------------------------------------------


def normalise_arch(arch: str) -> str:
    """Collapse the two AArch64 spellings so any two sources can be compared."""
    return "arm64" if arch in ARM64_ARCH_NAMES else arch


def resolve_vol3_path(arch: str, override: Path | None = None) -> Path | None:
    """The ``vol.py`` to drive for *arch*, or None to fall back to ``vol``.

    CLAUDE.md designates a different checkout per architecture, because the
    x86_64 one carries no AArch64 translation layer, so the default is derived
    from the dump. An override replaces both defaults: the published 31-plugin
    matrix was measured with a third checkout, and a number is only attributable
    if the checkout that produced it can be named on the command line.
    """
    if override is not None:
        return override
    if normalise_arch(arch) == "arm64" and _ARM64_VOL3_AVAILABLE:
        return ARM64_VOL3_PATH
    if _X86_64_VOL3_AVAILABLE:
        return X86_64_VOL3_PATH
    return None


def vol3_label(vol3_path: Path | None) -> str:
    """Name of the checkout holding *vol3_path*, for attribution in reports."""
    return vol3_path.parent.name if vol3_path is not None else PATH_VOL_LABEL


def normalise_vol3_override(raw: Path) -> Path:
    """Accept either a checkout directory or the ``vol.py`` inside it."""
    return raw / "vol.py" if raw.is_dir() else raw


def _build_vol3_command(
    isf_dir: Path,
    dump_path: Path,
    plugin: str,
    vol3_path: Path | None,
) -> list[str]:
    """Build the Vol3 command list for *vol3_path*, or for ``vol`` on PATH."""
    vol_bin = [sys.executable, str(vol3_path)] if vol3_path else ["vol"]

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


def _producer_gate_detail(stderr: str) -> str:
    """The dwarf2json version the plugin demanded, e.g. ``dwarf2json >= 0.8.0``."""
    match = _PRODUCER_GATE_VERSION.search(stderr)
    return f"dwarf2json >= {match.group(1)}" if match else "dwarf2json version"


def classify_failure(stderr: str) -> tuple[PluginStatus, str]:
    """Attribute a non-zero Vol3 exit to a failure class and a short cause.

    Ordered most-specific first. The two classes that say nothing about the ISF
    come first: an absent plugin never reached a profile at all, and a producer
    gate reaches Volatility's CLI as a *symbol*-related issue, so checking it
    later would file a metadata refusal against the reconstruction. After those,
    an unresolved symbol is a profile defect and names itself, so it wins over
    the automagic markers that a symbol error raised inside the stacker would
    also match.
    """
    if _PLUGIN_ABSENT_MARKER in stderr:
        return "plugin_absent", _PLUGIN_ABSENT_DETAIL
    if _PRODUCER_GATE_MARKER in stderr:
        return "producer_gate", _producer_gate_detail(stderr)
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
    vol3_path: Path | None = None,
) -> PluginRun:
    """Run a single Vol3 plugin and return the structured result.

    Args:
        stderr_sink: When given, untruncated stderr is written here and its
            path recorded on the result. The inline excerpt is capped, so
            without a sink a long traceback is not fully recoverable.
        vol3_path: The ``vol.py`` to drive. Omit to derive it from *arch*.
    """
    cmd = _build_vol3_command(
        isf_dir, dump_path, plugin, vol3_path or resolve_vol3_path(arch),
    )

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
    *,
    vol3_override: Path | None = None,
) -> DumpResult:
    """Run all plugins against one dump, returning aggregated results.

    Args:
        stderr_dir: Directory for per-run untruncated stderr sidecars. Omit to
            keep only the capped inline excerpt.
        vol3_override: A ``vol.py`` to use instead of the per-architecture
            default. Recorded on the result either way.
    """
    vol3_path = resolve_vol3_path(entry.architecture, vol3_override)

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
                stderr_sink=sink, vol3_path=vol3_path,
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
        vol3_path=str(vol3_path) if vol3_path is not None else PATH_VOL_LABEL,
    )


def evaluate_corpus(
    entries: Sequence[DumpEntry],
    plugins: list[str],
    *,
    timeout: int,
    isf_suffix: str,
    stderr_dir: Path,
    vol3_override: Path | None = None,
) -> list[DumpResult]:
    """Run every plugin against every entry, printing per-dump progress."""
    results: list[DumpResult] = []
    for entry in entries:
        print(f"\nEvaluating {entry.dump_id} ...", file=sys.stderr)
        results.append(evaluate_dump(
            entry, plugins, timeout, isf_suffix,
            stderr_dir=stderr_dir, vol3_override=vol3_override,
        ))
    return results


# ---------------------------------------------------------------------------
# Ground-truth arm
# ---------------------------------------------------------------------------


def _is_ground_truth_profile(isf_path: Path, document: dict[str, Any]) -> bool:
    """Whether *document* is vendor DWARF rather than a Pakunoda emission.

    Delegates to ``derive_symbol_types.is_ground_truth``, which tests for the
    *absence* of Pakunoda provenance in the producer block. A
    ``metadata.producer.name == "dwarf2json"`` test on its own is not enough:
    two donor-path outputs inherited their donor's whole producer block and
    would be admitted as ground truth by it.

    ``explicit=True`` waives only the filename convention -- never a provenance
    check -- and it has to, because the caller already selected these files by
    the suffix ``--gt-isf-suffix`` names. Leaving it False re-imposed
    ``derive_symbol_types``' own hardcoded ``.gt.isf.json``, so any other suffix
    rejected every candidate and blamed the rejection on provenance.
    """
    return is_ground_truth(isf_path, document, explicit=True)


def _profile_architecture(document: dict[str, Any]) -> str | None:
    """The architecture a profile describes, read from its symbols.

    Never from the filename: ``ubuntu-22.04_5.15.0-131-generic.gt.isf.json`` is
    an aarch64 profile. Returns None when no marker matches, which is not a
    mismatch -- an unrecognised architecture declines to be labelled rather than
    disqualifying the pairing.
    """
    return detect_arch(document.get("symbols") or {})


def discover_ground_truth(
    dumps_dir: Path,
    entries: Sequence[DumpEntry],
    *,
    isf_suffix: str = GROUND_TRUTH_SUFFIX,
) -> list[DumpEntry]:
    """The subset of *entries* that pairs with a genuine dwarf2json profile.

    Two content-based gates, because "identical to ground truth" is only a
    stronger claim than "did not crash" if the other arm really is ground truth:
    the profile must carry no Pakunoda provenance, and the architecture it
    describes must be the dump's. A profile that fails either is skipped loudly
    rather than compared, since comparing it manufactures failures on the arm
    that is supposed to be the reference.
    """
    paired = {
        gt.dump_id: gt
        for gt in discover_dumps(dumps_dir, isf_suffix=isf_suffix)
    }

    accepted: list[DumpEntry] = []
    for entry in entries:
        gt = paired.get(entry.dump_id)
        if gt is None:
            continue
        document = json.loads(gt.isf_path.read_text(encoding="utf-8"))
        if not _is_ground_truth_profile(gt.isf_path, document):
            print(
                f"  SKIP GT {gt.isf_path.name}: carries Pakunoda provenance, "
                f"so it is not dwarf2json ground truth",
                file=sys.stderr,
            )
            continue
        profile_arch = _profile_architecture(document)
        if (
            profile_arch is not None
            and normalise_arch(profile_arch) != normalise_arch(entry.architecture)
        ):
            print(
                f"  SKIP GT {gt.isf_path.name}: describes {profile_arch}, but "
                f"{entry.dump_id} is {entry.architecture}; the pair is wrong",
                file=sys.stderr,
            )
            continue
        accepted.append(gt)
    return accepted


#: Verdicts in which the two arms reached the same conclusion about a cell. A
#: cell dwarf2json also fails is a Volatility limitation, not an ISF defect, so
#: agreement -- not the raw pass count -- is what the ground-truth column claims.
_AGREEING_VERDICTS = frozenset({"both_ok", "both_fail"})


def gt_agreement(comparisons: Sequence[Any]) -> dict[str, tuple[int, int]]:
    """``dump_id -> (cells where the two arms agree, cells compared)``."""
    return {
        dc.dump_id: (
            sum(1 for cell in dc.cells if cell.verdict in _AGREEING_VERDICTS),
            len(dc.cells),
        )
        for dc in comparisons
    }


def compare_against_ground_truth(
    pak_results: list[DumpResult],
    gt_results: list[DumpResult],
    plugins: list[str],
) -> dict[str, Any]:
    """Classify every cell against ground truth, reusing ``run_gt_ablation``.

    Imported inside the function because ``run_gt_ablation`` imports this module
    for its own fresh-run driver; a module-level import in both directions is a
    cycle. The comparison is restricted to dumps the ground-truth arm actually
    evaluated -- ``compare_results`` takes the union of dump IDs, so an unpaired
    dump would otherwise contribute a full row of cells scored ``n_a`` on the
    reference side and read as defects.
    """
    from run_gt_ablation import compare_results, compute_summary

    compared = {dr.dump_id for dr in gt_results}
    pak_subset = [dr for dr in pak_results if dr.dump_id in compared]

    comparisons = compare_results(
        results_to_dict(gt_results),
        results_to_dict(pak_subset),
        plugins,
    )
    summary = compute_summary(comparisons)
    return {
        "summary": asdict(summary),
        "comparisons": [asdict(dc) for dc in comparisons],
        "agreement": {
            dump_id: list(counts)
            for dump_id, counts in gt_agreement(comparisons).items()
        },
    }


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


#: LaTeX rendering per failure class. Distinguishing ``stack_fail`` in the table
#: is the whole point of the class: those cells fail identically under
#: dwarf2json ground truth, so rendering them as an ordinary crash overstates
#: what the reconstructed profile got wrong.
_STATUS_CELLS: dict[str, str] = {
    "empty": r"\textcolor{orange}{\num{0}}",
    "crash": r"\ding{55}",
    "symbol_fail": r"\ding{55}",
    "stack_fail": r"\textit{stack}",
    "producer_gate": r"\textit{gate}",
    "plugin_absent": r"\textit{absent}",
    "timeout": r"\textit{T/O}",
    "n_a": r"\textit{n/a}",
}


def _status_cell(run: PluginRun) -> str:
    """Render a table cell for a plugin run."""
    if run.status == "ok":
        return rf"\num{{{run.row_count}}}"
    return _STATUS_CELLS.get(run.status, r"\textit{n/a}")


def _short_plugin_name(plugin: str) -> str:
    """Extract a short column header from a full plugin path.

    ``linux.pslist.PsList`` becomes ``pslist`` and
    ``linux.tracing.ftrace.CheckFtrace`` becomes ``tracing.ftrace``. The middle
    components have to survive: the contract covers two plugins under
    ``linux.tracing``, and keeping only the first component gave them -- along
    with ``linux.malware.modxview`` and ``linux.graphics.fbdev`` -- colliding
    column headers.
    """
    without_class = plugin.split(".")[:-1]
    if not without_class:
        return plugin
    # Drop the leading operating-system namespace, but only when something is
    # left beneath it: a top-level plugin such as ``banners.Banners`` has
    # nothing under ``banners``, and the old rule named it after its class.
    return ".".join(without_class[1:] or without_class)


#: Rendered in the ground-truth column when a dump has no paired dwarf2json
#: profile, or one that failed a provenance or architecture gate.
_NO_GT_CELL = r"\textit{n/a}"

#: Explains every non-numeric cell. Below the tabular rather than inside the
#: caption, which the house style keeps to one sentence.
_COVERAGE_LEGEND = (
    r"\smallskip\noindent "
    r"\ding{55} = plugin failure; "
    r"\textit{stack} = address-layer stacking failed before the plugin ran; "
    r"\textit{gate} = the plugin refused the profile on its producer metadata; "
    r"\textit{absent} = this Volatility checkout does not ship the plugin; "
    r"\textit{T/O} = timeout."
)

#: Appended to the legend only when the ground-truth column is present, so the
#: legend never explains a column the table does not have.
_GT_LEGEND = (
    r" \textbf{vs GT} counts the cells on which the reconstructed and "
    r"dwarf2json profiles reach the same verdict."
)


def _fraction(numerator: int, denominator: int) -> str:
    r"""Render ``m/n`` with both numbers in ``\num{}``, per the house style."""
    return rf"\num{{{numerator}}}/\num{{{denominator}}}"


def emit_latex_table(
    results: list[DumpResult],
    plugins: list[str],
    agreement: Mapping[str, tuple[int, int]] | None = None,
) -> str:
    """Generate a booktabs-style LaTeX table for plugin coverage.

    Args:
        agreement: ``dump_id -> (agreeing cells, compared cells)`` from
            ``gt_agreement``. When given, the table gains a ground-truth column
            and a per-plugin ground-truth summary row. Omit when no dwarf2json
            arm was run; the column is then absent rather than empty.
    """
    short_names = [_short_plugin_name(p) for p in plugins]
    n_plugins = len(plugins)

    col_spec = "l" + "r" * n_plugins + ("r" if agreement is not None else "")
    header_cells = " & ".join(
        [r"\textbf{Dump}"]
        + [
            rf"\textbf{{\rotatebox{{70}}{{{tex_escape(n)}}}}}"
            for n in short_names
        ]
        + ([r"\textbf{vs GT}"] if agreement is not None else [])
    )

    rows: list[str] = []
    for dr in results:
        run_map = {r.plugin: r for r in dr.plugin_runs}
        cells = [tex_escape(dr.dump_id)]
        for plugin in plugins:
            run = run_map.get(plugin)
            cells.append(_status_cell(run) if run else r"\textit{n/a}")
        if agreement is not None:
            counts = agreement.get(dr.dump_id)
            cells.append(_fraction(*counts) if counts else _NO_GT_CELL)
        rows.append("  " + " & ".join(cells) + r" \\")

    summary_row = _plugin_summary_row(
        results, plugins, r"\textit{plugins ok}", agreement=agreement,
    )

    return (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Volatility~3 plugin coverage using Pakunoda-generated ISFs, "
        "with per-cell output row counts and, where the dump pairs with a "
        "dwarf2json profile, the number of cells on which the two profiles "
        "agree}\n"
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
        "\n"
        + _COVERAGE_LEGEND
        + (_GT_LEGEND if agreement is not None else "")
        + "\n"
        "\\end{table*}\n"
    )


def _plugin_summary_row(
    results: list[DumpResult],
    plugins: list[str],
    label: str,
    *,
    agreement: Mapping[str, tuple[int, int]] | None,
) -> str:
    """One ``m/n`` cell per plugin counting the dumps it succeeded on.

    The denominator excludes dumps whose checkout does not ship the plugin, so a
    fork's age cannot depress a plugin's score. A plugin absent everywhere
    therefore reads ``0/0`` rather than ``0/N``.
    """
    cells = [label]
    for plugin in plugins:
        runs = [r for dr in results for r in dr.plugin_runs if r.plugin == plugin]
        applicable = [r for r in runs if r.status != "plugin_absent"]
        cells.append(_fraction(
            sum(1 for r in applicable if r.status == "ok"), len(applicable),
        ))
    if agreement is not None:
        agreeing = sum(counts[0] for counts in agreement.values())
        compared = sum(counts[1] for counts in agreement.values())
        cells.append(_fraction(agreeing, compared))
    return "  " + " & ".join(cells) + r" \\"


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
        "`producer_gate` = the plugin refused the profile on its producer "
        "metadata without inspecting a single symbol. `plugin_absent` = this "
        "Volatility checkout does not ship the plugin, which is a property of "
        "the checkout rather than of the profile. "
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


def coverage_counts(results: list[DumpResult]) -> tuple[int, int, int]:
    """``(ok, applicable, absent)`` run counts across every dump.

    ``applicable`` excludes ``plugin_absent`` runs. A plugin the checkout does
    not ship cannot pass or fail on the profile's account, so leaving it in the
    denominator would report a fork's age as a coverage shortfall.
    """
    runs = [run for dr in results for run in dr.plugin_runs]
    absent = sum(1 for run in runs if run.status == "plugin_absent")
    ok = sum(1 for run in runs if run.status == "ok")
    return ok, len(runs) - absent, absent


def results_to_dict(
    results: list[DumpResult],
    *,
    plugins: Sequence[str] | None = None,
    vol3_override: str | None = None,
    ground_truth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialise results to a JSON-friendly dict.

    Args:
        plugins: The plugin set actually measured. Defaults to the full
            contract-derived set; pass the run's own list when ``--plugins``
            narrowed it, or the artifact claims columns it never ran.
        vol3_override: ``--vol3-path`` as given, or None when the per-dump
            defaults applied. The per-dump ``vol3_path`` records what each row
            actually used; this records whether a human chose it.
        ground_truth: The dwarf2json comparison from
            ``compare_against_ground_truth``, or None when no such arm ran. None
            and an empty object must not serialise the same: one means "not
            compared", the other "compared, nothing matched".
    """
    return {
        "timestamp": utc_timestamp(),
        "num_dumps": len(results),
        "plugins": list(plugins) if plugins is not None else list(PLUGINS),
        "vol3_override": vol3_override,
        "vol3_checkouts": sorted({dr.vol3_path for dr in results if dr.vol3_path}),
        "results": [asdict(dr) for dr in results],
        "failures_by_class": summarise_failures(results),
        "ground_truth": ground_truth,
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
        "--vol3-path",
        type=Path,
        default=None,
        help="Volatility 3 checkout directory, or the vol.py inside it, to use "
             "for every dump instead of the per-architecture defaults "
             f"({vol3_label(X86_64_VOL3_PATH)} for x86_64, "
             f"{vol3_label(ARM64_VOL3_PATH)} for arm64). The checkout that "
             "produced each row is recorded in the JSON report either way.",
    )
    parser.add_argument(
        "--with-ground-truth",
        action="store_true",
        help="Also run every plugin against each dump's paired dwarf2json "
             "profile and classify each cell as both_ok/both_fail/pak_only/"
             "gt_only. Roughly doubles the runtime.",
    )
    parser.add_argument(
        "--gt-isf-suffix",
        default=GROUND_TRUTH_SUFFIX,
        help=f"Ground-truth ISF suffix (default: {GROUND_TRUTH_SUFFIX}). "
             "Provenance and architecture are still verified from the file's "
             "contents, never from its name.",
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


def _agreement_from_report(
    report: dict[str, Any] | None,
) -> dict[str, tuple[int, int]] | None:
    """Re-read the agreement counts from a serialised ground-truth report."""
    if report is None:
        return None
    return {
        dump_id: (int(agreeing), int(compared))
        for dump_id, (agreeing, compared) in report["agreement"].items()
    }


def _run_ground_truth_arm(
    results: list[DumpResult],
    entries: list[DumpEntry],
    plugins: list[str],
    args: argparse.Namespace,
    dumps_dir: Path,
    output_dir: Path,
    vol3_override: Path | None,
) -> dict[str, Any] | None:
    """Measure the dwarf2json arm and compare it against *results*.

    Returns None when no dump pairs with a profile that passes the provenance
    and architecture gates, which is a different fact from a comparison that
    found nothing and must not serialise as one.
    """
    gt_entries = discover_ground_truth(
        dumps_dir, entries, isf_suffix=args.gt_isf_suffix,
    )
    if not gt_entries:
        print(
            f"\nNo dump pairs with a verified '{args.gt_isf_suffix}' profile; "
            "skipping the ground-truth arm.",
            file=sys.stderr,
        )
        return None

    print(
        f"\nGround-truth arm: {len(gt_entries)} of {len(entries)} dump(s) "
        f"pair with a verified dwarf2json profile.",
        file=sys.stderr,
    )
    # A cache entry surviving from the reconstruction arm resolves this banner
    # to that arm's profile. See _VOL3_IDENTIFIER_CACHE.
    _clear_vol3_cache()

    gt_results = evaluate_corpus(
        gt_entries, plugins,
        timeout=args.timeout,
        isf_suffix=args.gt_isf_suffix,
        stderr_dir=output_dir / "stderr_gt",
        vol3_override=vol3_override,
    )
    gt_path = output_dir / "plugin_coverage_gt.json"
    gt_path.write_text(
        json.dumps(
            results_to_dict(
                gt_results,
                plugins=plugins,
                vol3_override=str(vol3_override) if vol3_override else None,
            ),
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    print(f"Ground-truth coverage report: {gt_path}", file=sys.stderr)

    return compare_against_ground_truth(results, gt_results, plugins)


def _resolve_override(raw: Path | None) -> Path | None:
    """Normalise ``--vol3-path`` and refuse a path with no ``vol.py``."""
    if raw is None:
        return None
    override = normalise_vol3_override(raw.expanduser().resolve())
    if not override.exists():
        print(f"Error: --vol3-path has no vol.py: {override}", file=sys.stderr)
        sys.exit(1)
    return override


def main() -> None:
    args = parse_args()
    plugins = args.plugins if args.plugins else PLUGINS
    vol3_override = _resolve_override(args.vol3_path)

    dumps_dir = args.dumps_dir.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Measuring {len(plugins)} plugin(s) from the Vol3 contract.", file=sys.stderr)
    if vol3_override is not None:
        print(f"Vol3 override: {vol3_override}", file=sys.stderr)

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

    results = evaluate_corpus(
        entries, plugins,
        timeout=args.timeout,
        isf_suffix=args.isf_suffix,
        stderr_dir=output_dir / "stderr",
        vol3_override=vol3_override,
    )

    ground_truth = (
        _run_ground_truth_arm(
            results, entries, plugins, args, dumps_dir, output_dir, vol3_override,
        )
        if args.with_ground_truth
        else None
    )
    agreement = _agreement_from_report(ground_truth)

    # Write JSON report
    json_path = output_dir / "plugin_coverage.json"
    json_path.write_text(
        json.dumps(
            results_to_dict(
                results,
                plugins=plugins,
                vol3_override=str(vol3_override) if vol3_override else None,
                ground_truth=ground_truth,
            ),
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    print(f"\nJSON report: {json_path}", file=sys.stderr)

    # Write LaTeX table
    latex_path = output_dir / "plugin_coverage.tex"
    latex_path.write_text(
        emit_latex_table(results, plugins, agreement),
        encoding="utf-8",
    )
    print(f"LaTeX table: {latex_path}", file=sys.stderr)

    # Write the failure inventory, so every non-ok cell is named alongside the
    # pass rate rather than left as an anonymous count.
    inventory_path = output_dir / "failure_inventory.md"
    inventory_path.write_text(emit_failure_inventory(results), encoding="utf-8")
    print(f"Failure inventory: {inventory_path}", file=sys.stderr)

    if ground_truth is not None:
        _write_ablation_tables(ground_truth, plugins, output_dir)

    # Print summary to stdout
    ok_runs, applicable_runs, absent_runs = coverage_counts(results)
    if applicable_runs == 0:
        print("\nPlugin coverage: no applicable runs executed.")
        return
    print(
        f"\nPlugin coverage: {ok_runs}/{applicable_runs} ok "
        f"({ok_runs / applicable_runs * 100:.1f}%)"
        + (
            f"; {absent_runs} run(s) excluded because the Vol3 checkout does "
            "not ship the plugin"
            if absent_runs
            else ""
        )
    )
    for status, failures in summarise_failures(results).items():
        print(f"  {status}: {len(failures)}")
    if ground_truth is not None:
        summary = ground_truth["summary"]
        print(
            f"  vs ground truth: {summary['both_ok']} both ok, "
            f"{summary['both_fail']} both fail, "
            f"{summary['pak_only_fail']} Pakunoda-only failures, "
            f"{summary['gt_only_fail']} ground-truth-only failures"
        )


def _write_ablation_tables(
    ground_truth: dict[str, Any],
    plugins: list[str],
    output_dir: Path,
) -> None:
    """Render ``run_gt_ablation``'s own tables from this run's comparison.

    Reconstructing its dataclasses from the serialised comparison keeps a single
    implementation of the verdict rendering rather than a second one here.
    """
    from run_gt_ablation import (
        AblationSummary,
        CellComparison,
        DumpComparison,
        emit_ablation_latex,
        emit_compact_latex,
    )

    comparisons = [
        DumpComparison(
            dump_id=dc["dump_id"],
            architecture=dc["architecture"],
            kernel_version=dc["kernel_version"],
            cells=tuple(CellComparison(**cell) for cell in dc["cells"]),
        )
        for dc in ground_truth["comparisons"]
    ]
    summary = AblationSummary(**ground_truth["summary"])

    ablation_path = output_dir / "gt_ablation.tex"
    ablation_path.write_text(
        emit_ablation_latex(comparisons, summary, plugins), encoding="utf-8",
    )
    print(f"LaTeX ablation table: {ablation_path}", file=sys.stderr)

    summary_path = output_dir / "gt_ablation_summary.tex"
    summary_path.write_text(
        emit_compact_latex(comparisons, summary), encoding="utf-8",
    )
    print(f"LaTeX ablation summary: {summary_path}", file=sys.stderr)


if __name__ == "__main__":
    # Running as a script registers this module under `__main__`, so
    # `run_gt_ablation`'s own `from run_plugin_coverage import ...` would load a
    # second, distinct copy of it -- with its own dataclasses, so any future
    # isinstance check across the two would fail on identical objects.
    sys.modules.setdefault("run_plugin_coverage", sys.modules[__name__])
    main()
