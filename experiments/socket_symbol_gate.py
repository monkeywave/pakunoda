#!/usr/bin/env python3
"""Reproduction gate for memory-content recovery of data symbols.

``src/pakunoda/recovery/fingerprints.py`` and ``list_sentinels.py`` recover
``socket_file_ops``, ``sockfs_dentry_operations`` (function-pointer-table
fingerprints), and ``net_namespace_list`` (a list-sentinel ring walk) from raw
memory content when kallsyms does not carry them. This gate holds that
mechanism to a simple premise: if it cannot reproduce kallsyms' own answer on
the dumps where kallsyms already knows the symbol, it has no business being
trusted on the dump where it does not.

Runs with ``PakunodaConfig(verify_data_symbol_recovery=True)``. Without that
flag the pipeline only runs these recoveries when kallsyms is missing the
symbol -- which is precisely the opposite of what a reproduction gate needs,
since it means the recoveries never even execute on the ~16 dumps whose
kallsyms already carries the answer, and every one of those dumps would
misreport as ``abstained``. The flag forces the recoveries to run regardless,
and forces the ``init_task`` anchor they depend on to be computed even when
kallsyms itself supplies ``init_task``.

For every dump in ``experiments/dumps/acquired/*.lime`` this runs the full
extraction pipeline, then compares two views of each tracked symbol:

* ``result.isf_json["symbols"]`` -- the merged, emitted table. kallsyms wins
  the merge, so this holds kallsyms' own address whenever kallsyms had one.
* ``result.metadata[SYNTHESIZED_SYMBOLS_KEY]`` -- the recovery's answer,
  captured before that merge. This is what the gate actually tests.

Ground truth, where available (``<dump>.gt.isf.json``, 16 of 20 dumps), gives
a third, independent check for symbols kallsyms never had. The pipeline's own
``find_base_disagreements`` additionally emits a "Symbol base disagreement"
warning whenever kallsyms and the recovery disagree on any overlapping
symbol; those warnings are captured per dump as a free, independent
cross-check against this script's own DISAGREED classification.

``modules`` is tracked as a fourth column alongside the three socket symbols,
because ``verify_data_symbol_recovery`` also exposes its page-table-walker
recovery to the same before/after comparison, and the gate is the tool that
can measure that mechanism's blast radius across the corpus. ``modules``
belongs to a different piece of work, though, so a ``modules`` disagreement
is reported prominently but never fails the exit code -- only the three
socket symbols do.

Usage:
    PYTHONPATH=src python3 experiments/socket_symbol_gate.py
    PYTHONPATH=src python3 experiments/socket_symbol_gate.py --dumps-dir experiments/dumps/acquired

Output:
    experiments/socket_symbol_gate.json
    Exit code 1 if any of the three socket symbols disagreed, any recovered
    socket-symbol value disagreed with ground truth, or any dump errored;
    0 otherwise. A ``modules`` disagreement is reported but does not affect
    the exit code.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _shared import utc_timestamp
from run_plugin_coverage import DumpEntry, discover_dumps

from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline, PipelineResult

#: The three symbols this gate holds to the reproduction premise. A
#: disagreement on any of these fails the exit code.
GATED_SYMBOLS: tuple[str, ...] = (
    "socket_file_ops",
    "sockfs_dentry_operations",
    "net_namespace_list",
)

#: ``modules`` rides along for visibility into the page-table-walker
#: recovery's blast radius, but it is a different mechanism's problem: it is
#: tracked and reported, never a reason to fail the exit code.
MODULES_SYMBOL = "modules"

#: Every symbol this gate builds a per-dump record for, in report-column order.
TRACKED_SYMBOLS: tuple[str, ...] = (*GATED_SYMBOLS, MODULES_SYMBOL)

_EXPERIMENTS_DIR = Path(__file__).resolve().parent
DEFAULT_DUMPS_DIR = _EXPERIMENTS_DIR / "dumps" / "acquired"
DEFAULT_OUTPUT = _EXPERIMENTS_DIR / "socket_symbol_gate.json"

GATE_NOTE = (
    "Reproduction gate for the memory-content recovery of socket_file_ops, "
    "sockfs_dentry_operations, and net_namespace_list "
    "(src/pakunoda/recovery/fingerprints.py, list_sentinels.py), run with "
    "PakunodaConfig(verify_data_symbol_recovery=True) so the recoveries "
    "execute even on dumps whose kallsyms already has the answer -- without "
    "that flag they only run when kallsyms is missing the symbol, which is "
    "the one case a reproduction gate cannot use. Compares the pre-merge "
    "synthesized address against kallsyms' own merged answer on every "
    "acquired dump, and against dwarf2json ground truth where available. "
    "classify_symbol() documents the one case the two exposed fields cannot "
    "fully separate: an emitted address equal to the synthesized one is "
    "consistent with either a true reproduction or a merge fill (kallsyms "
    "lacked the symbol, so the merge copied the synthesized value "
    "verbatim). That case is resolved as 'reproduced' and flagged "
    "'ambiguous_kallsyms_attribution', and its ground-truth check still "
    "runs regardless of which bucket it landed in. Each dump also carries "
    "the pipeline's own 'Symbol base disagreement' warnings verbatim "
    "(base_disagreement_warnings) plus a cross_check_agrees_with_pipeline_"
    "warnings flag, an independent corroboration of this script's own "
    "DISAGREED calls. A fourth symbol, modules, rides along for visibility "
    "into the page-table-walker recovery's blast radius across the corpus; "
    "it belongs to different work and is reported but never fails the exit "
    "code -- only socket_file_ops, sockfs_dentry_operations, and "
    "net_namespace_list do."
)


@dataclass(frozen=True)
class DiscoveredDump:
    """One acquired dump paired with its optional ground-truth ISF."""

    dump_id: str
    dump_path: Path
    architecture: str
    gt_path: Path | None


def discover_all_dumps(dumps_dir: Path) -> list[DiscoveredDump]:
    """Enumerate every ``*.lime`` dump, paired with its ground truth if any.

    Reuses ``run_plugin_coverage.discover_dumps`` for the glob-and-stem
    pairing logic and the architecture lookup rather than reimplementing
    either. Two passes are needed because ``discover_dumps`` silently skips
    a dump whose *requested* ISF suffix is missing: the first pass (against
    each dump's own reconstruction ISF, which all 20 dumps have) finds every
    dump and its architecture; the second finds which of those additionally
    carry a ground-truth ISF.
    """
    with_recon = {e.dump_path: e for e in discover_dumps(dumps_dir, ".isf.json")}
    with_gt = {e.dump_path: e for e in discover_dumps(dumps_dir, ".gt.isf.json")}
    discovered: list[DiscoveredDump] = []
    for dump_path in sorted(dumps_dir.glob("*.lime")):
        recon: DumpEntry | None = with_recon.get(dump_path)
        gt: DumpEntry | None = with_gt.get(dump_path)
        discovered.append(
            DiscoveredDump(
                dump_id=recon.dump_id if recon else dump_path.stem.removesuffix("_lime"),
                dump_path=dump_path,
                architecture=recon.architecture if recon else "unknown",
                gt_path=gt.isf_path if gt else None,
            )
        )
    return discovered


def load_gt_symbol_addresses(gt_path: Path | None) -> dict[str, int]:
    """Return ``{name: address}`` for the tracked symbols in a ground-truth ISF.

    Returns an empty dict when *gt_path* is None or unreadable: a missing or
    corrupt ground truth means this dump has no GT check, not that the gate
    should abort.
    """
    if gt_path is None:
        return {}
    try:
        isf = json.loads(gt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"  WARN: could not read GT {gt_path}: {exc}", file=sys.stderr)
        return {}
    symbols = isf.get("symbols", {})
    return {
        name: symbols[name]["address"]
        for name in TRACKED_SYMBOLS
        if name in symbols and "address" in symbols[name]
    }


def run_pipeline_safely(dump_path: Path) -> tuple[PipelineResult | None, str | None]:
    """Run the extraction pipeline, converting any escaping exception to text.

    ``verify_data_symbol_recovery=True`` is what makes this a reproduction
    gate rather than a no-op: without it the recoveries this gate exists to
    check only run when kallsyms is missing their symbol, so they would
    never execute on the dumps where kallsyms already has an answer to
    compare against.

    ``Pipeline.run()`` already folds its own internal failures into
    ``result.errors`` and never raises, but this is the gate's last line of
    defense: an error must be reported against its dump, never swallowed.
    """
    config = PakunodaConfig(verify_data_symbol_recovery=True)
    try:
        return Pipeline().run(dump_path, config), None
    except Exception as exc:  # noqa: BLE001 - top-level error boundary, must not skip
        return None, f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"


def extract_pipeline_symbols(result: PipelineResult) -> tuple[dict[str, int], dict[str, int]]:
    """Return (emitted addresses, pre-merge synthesized addresses), tracked names only."""
    isf_symbols = (result.isf_json or {}).get("symbols", {})
    emitted = {
        name: isf_symbols[name]["address"]
        for name in TRACKED_SYMBOLS
        if name in isf_symbols and "address" in isf_symbols[name]
    }
    synthesized_all = result.metadata.get(SYNTHESIZED_SYMBOLS_KEY, {})
    synthesized = {
        name: synthesized_all[name] for name in TRACKED_SYMBOLS if name in synthesized_all
    }
    return emitted, synthesized


def extract_base_disagreement_warnings(result: PipelineResult) -> list[str]:
    """Return this run's "Symbol base disagreement" warnings, verbatim.

    These come from the pipeline's own ``find_base_disagreements`` check, an
    independent cross-check computed inside the pipeline against the same
    pre-merge kallsyms/recovery values this script reads from the outside.
    Persisted per dump so this script's own DISAGREED classification can be
    checked against it -- the two are expected to agree.
    """
    return [w for w in result.warnings if "base disagreement" in w.lower()]


def _symbols_named_in_warnings(warnings: list[str]) -> set[str]:
    """Tracked symbol names that appear in at least one base-disagreement warning."""
    return {name for name in TRACKED_SYMBOLS if any(name in w for w in warnings)}


def classify_symbol(isf_addr: int | None, synthesized_addr: int | None) -> tuple[str, bool]:
    """Classify a (dump, symbol) pair into one of the gate's five buckets.

    Returns ``(bucket, ambiguous)``. The pipeline's merge only ever copies
    *synthesized_addr* into the emitted table when kallsyms lacked the
    symbol (kallsyms wins the merge otherwise), so an emitted address that
    disagrees with the synthesized one proves kallsyms held a different
    value: DISAGREED. When they agree, though, the two exposed fields alone
    cannot tell "kallsyms held this and recovery matched it" apart from
    "kallsyms lacked it and the merge copied recovery's value" -- both
    produce the same equality. This resolves the tie as ``reproduced`` and
    marks it *ambiguous*, rather than silently asserting which case it was.
    """
    if synthesized_addr is None:
        return ("abstained" if isf_addr is not None else "still_missing"), False
    if isf_addr is None:
        # Unreachable under the pipeline's current merge semantics (the merge
        # always fills a name absent from kallsyms), kept as a safe fallback.
        return "recovered_new", False
    if isf_addr != synthesized_addr:
        return "DISAGREED", False
    return "reproduced", True


def build_symbol_record(
    isf_addr: int | None, synthesized_addr: int | None, gt_addr: int | None
) -> dict[str, Any]:
    """Build one symbol's classification record for the JSON artifact."""
    bucket, ambiguous = classify_symbol(isf_addr, synthesized_addr)
    record: dict[str, Any] = {
        "kallsyms_address": _hex_or_none(isf_addr),
        "synthesized_address": _hex_or_none(synthesized_addr),
        "gt_address": _hex_or_none(gt_addr),
        "classification": bucket,
    }
    if ambiguous:
        record["ambiguous_kallsyms_attribution"] = True
    if synthesized_addr is not None and gt_addr is not None:
        record["matches_gt"] = synthesized_addr == gt_addr
    return record


def _hex_or_none(addr: int | None) -> str | None:
    """Render an address as hex for the JSON artifact, or None unchanged."""
    return None if addr is None else hex(addr)


def build_dump_record(
    dump: DiscoveredDump, result: PipelineResult | None, error: str | None
) -> dict[str, Any]:
    """Assemble one dump's full gate record: metadata plus per-symbol outcomes."""
    record: dict[str, Any] = {
        "dump_path": str(dump.dump_path),
        "architecture": dump.architecture,
        "gt_available": dump.gt_path is not None,
        "error": error,
    }
    if result is None:
        record["symbols"] = {}
        return record
    record["pipeline_success"] = result.success
    record["pipeline_errors"] = list(result.errors)
    emitted, synthesized = extract_pipeline_symbols(result)
    gt = load_gt_symbol_addresses(dump.gt_path)
    record["symbols"] = {
        name: build_symbol_record(emitted.get(name), synthesized.get(name), gt.get(name))
        for name in TRACKED_SYMBOLS
    }
    base_warnings = extract_base_disagreement_warnings(result)
    record["base_disagreement_warnings"] = base_warnings
    own_disagreed = {
        name for name in TRACKED_SYMBOLS if record["symbols"][name]["classification"] == "DISAGREED"
    }
    record["cross_check_agrees_with_pipeline_warnings"] = (
        own_disagreed == _symbols_named_in_warnings(base_warnings)
    )
    return record


def _outcome_label(result: PipelineResult | None, error: str | None) -> str:
    """One-line status label for a completed pipeline run, for progress logs."""
    if error is not None:
        return f"ERROR: {error.splitlines()[0]}"
    if result is not None:
        return f"success={result.success}"
    return "unknown"


def run_gate(discovered: list[DiscoveredDump]) -> dict[str, Any]:
    """Run the pipeline on every discovered dump and build its gate record."""
    dumps: dict[str, Any] = {}
    total = len(discovered)
    for i, dump in enumerate(discovered, start=1):
        print(f"[{i}/{total}] {dump.dump_id}: running ...", flush=True)
        t0 = time.monotonic()
        result, error = run_pipeline_safely(dump.dump_path)
        dumps[dump.dump_id] = build_dump_record(dump, result, error)
        elapsed = time.monotonic() - t0
        label = _outcome_label(result, error)
        print(f"[{i}/{total}] {dump.dump_id}: done in {elapsed:.1f}s ({label})", flush=True)
    return dumps


def _record_symbol_outcome(
    dump_id: str,
    name: str,
    sym: dict[str, Any],
    disagreed: list[str],
    gt_mismatches: list[str],
) -> None:
    """Append ``dump_id/name`` to *disagreed*/*gt_mismatches* if it lands there."""
    if sym["classification"] == "DISAGREED":
        disagreed.append(f"{dump_id}/{name}")
    if sym.get("matches_gt") is False:
        gt_mismatches.append(f"{dump_id}/{name}")


def summarize(dumps: dict[str, Any]) -> dict[str, Any]:
    """Aggregate per-symbol bucket counts and list the gate-failure rows.

    ``disagreed``/``gt_mismatches`` cover only the three socket symbols this
    gate exists to check -- those are what fail the exit code (see
    ``report_exit_code``). ``modules_disagreed``/``modules_gt_mismatches``
    report the identical signal for ``modules``, which belongs to a
    different mechanism (the page-table walker) and never fails the exit
    code, but is worth measuring now that ``verify_data_symbol_recovery``
    exposes it to the same comparison.
    """
    counts: dict[str, dict[str, int]] = {name: {} for name in TRACKED_SYMBOLS}
    disagreed: list[str] = []
    gt_mismatches: list[str] = []
    modules_disagreed: list[str] = []
    modules_gt_mismatches: list[str] = []
    cross_check_failures: list[str] = []
    errored = [dump_id for dump_id, record in dumps.items() if record.get("error")]
    for dump_id, record in dumps.items():
        if record.get("error"):
            continue
        if not record.get("cross_check_agrees_with_pipeline_warnings", True):
            cross_check_failures.append(dump_id)
        for name in TRACKED_SYMBOLS:
            sym = record["symbols"][name]
            counts[name][sym["classification"]] = counts[name].get(sym["classification"], 0) + 1
            targets = (
                (modules_disagreed, modules_gt_mismatches)
                if name == MODULES_SYMBOL
                else (disagreed, gt_mismatches)
            )
            _record_symbol_outcome(dump_id, name, sym, *targets)
    return {
        "counts_by_symbol": counts,
        "disagreed": disagreed,
        "gt_mismatches": gt_mismatches,
        "modules_disagreed": modules_disagreed,
        "modules_gt_mismatches": modules_gt_mismatches,
        "cross_check_failures": cross_check_failures,
        "errored_dumps": errored,
    }


def print_summary_table(dumps: dict[str, Any], summary: dict[str, Any]) -> None:
    """Print a compact per-dump, per-symbol classification table."""
    header = f"{'dump':40s} " + " ".join(f"{n:26s}" for n in TRACKED_SYMBOLS)
    print(header)
    print("-" * len(header))
    for dump_id, record in sorted(dumps.items()):
        if record.get("error"):
            print(f"{dump_id:40s} ERROR: {record['error'].splitlines()[0]}")
            continue
        cells = [record["symbols"][n]["classification"] for n in TRACKED_SYMBOLS]
        print(f"{dump_id:40s} " + " ".join(f"{c:26s}" for c in cells))
    print()
    for name, buckets in summary["counts_by_symbol"].items():
        print(f"{name}: {buckets}")
    if summary["modules_disagreed"]:
        print(
            f"\nmodules DISAGREEMENTS (page-table-walker mechanism, not gated "
            f"by this script's exit code): {summary['modules_disagreed']}"
        )
    if summary["cross_check_failures"]:
        print(
            f"\nCROSS-CHECK MISMATCH (this script's own classification vs the "
            f"pipeline's 'Symbol base disagreement' warnings): "
            f"{summary['cross_check_failures']}"
        )


def build_report(dumps: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any]:
    """Assemble the top-level JSON artifact in the house generated/note/body style."""
    return {
        "generated": utc_timestamp(),
        "note": GATE_NOTE,
        "symbols_gated": list(GATED_SYMBOLS),
        "symbols_tracked": list(TRACKED_SYMBOLS),
        "dumps": dumps,
        "summary": summary,
    }


def report_exit_code(summary: dict[str, Any]) -> int:
    """Non-zero when the three socket symbols disagreed, mismatched GT, or a dump errored.

    An errored dump counts as a failure too: the gate cannot clear a dump it
    could not measure, and a silent pass would hide that from the exit code.
    A ``modules`` disagreement never contributes here -- it is reported by
    ``print_summary_table`` instead, per the brief that only the three
    socket symbols gate the exit code.
    """
    failed = bool(summary["disagreed"] or summary["gt_mismatches"] or summary["errored_dumps"])
    if failed:
        print("\nGATE FAILED:", file=sys.stderr)
        print(f"  DISAGREED: {summary['disagreed']}", file=sys.stderr)
        print(f"  GT mismatches: {summary['gt_mismatches']}", file=sys.stderr)
        print(f"  Errored dumps: {summary['errored_dumps']}", file=sys.stderr)
    if summary["modules_disagreed"]:
        print(
            f"\nmodules disagreements (not gated): {summary['modules_disagreed']}",
            file=sys.stderr,
        )
    return 1 if failed else 0


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments for the gate's dump directory and output path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dumps-dir", type=Path, default=DEFAULT_DUMPS_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args()


def main() -> int:
    """Discover every acquired dump, run the gate, and write the JSON artifact."""
    args = parse_args()
    discovered = discover_all_dumps(args.dumps_dir)
    print(f"Discovered {len(discovered)} dumps in {args.dumps_dir}")

    dumps = run_gate(discovered)
    summary = summarize(dumps)
    report = build_report(dumps, summary)

    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"\nWrote {args.output}")
    print_summary_table(dumps, summary)
    return report_exit_code(summary)


if __name__ == "__main__":
    sys.exit(main())
