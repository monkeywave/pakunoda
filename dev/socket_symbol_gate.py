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
extraction pipeline, then compares three views of each tracked symbol:

* ``result.metadata[KALLSYMS_PRE_MERGE_KEY]`` -- what kallsyms itself held,
  captured before the merge. This is the answer the recovery has to match.
* ``result.metadata[SYNTHESIZED_SYMBOLS_KEY]`` -- the recovery's answer,
  captured before that same merge. This is what the gate actually tests.
* ``result.isf_json["symbols"]`` -- the merged, emitted table, kept for the
  reader. It cannot classify anything: kallsyms wins the merge where both
  answer, but where kallsyms had nothing the merge copies the recovery's own
  value in, so an emitted address equal to the synthesized one is evidence of
  nothing at all. Reading it as kallsyms' answer is what made every verdict
  on ``debian-12-arm64`` a comparison with itself (roadmap R24(c)).

``result.metadata[SYMBOL_REFUSALS_KEY]`` supplies the reason behind every
abstention. It is a separate channel from ``result.warnings`` because the
warnings are filtered to symbols the caller was missing, and under
``verify_data_symbol_recovery`` that set is empty by construction -- so the
warnings are silent about precisely the recoveries this gate runs (R24(b)).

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

The corpus itself ships via Zenodo rather than git, so a clone cannot re-run
this. `tests/unit/experiments/test_socket_symbol_gate.py` makes it a gate anyway:
it asserts over the committed artifact and over
`socket_symbol_gate_expected.json`, the reduction of a passing run written by
``--write-expected``. Re-running here and committing a regressed artifact
without regenerating that file fails the suite -- which is the point, since a
silently regressed artifact reads exactly like a good one.

Usage:
    PYTHONPATH=src python3 experiments/socket_symbol_gate.py
    PYTHONPATH=src python3 experiments/socket_symbol_gate.py --dumps-dir experiments/dumps/acquired
    PYTHONPATH=src python3 experiments/socket_symbol_gate.py --write-expected

Output:
    experiments/socket_symbol_gate.json
    experiments/socket_symbol_gate_expected.json (only with --write-expected)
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
from typing import TYPE_CHECKING, Any, TypeVar

from _shared import utc_timestamp
from run_plugin_coverage import DumpEntry, discover_dumps

from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline, PipelineResult
from pakunoda.pipeline_stages.keys import (
    INIT_TASK_ANCHOR_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    SYMBOL_REFUSALS_KEY,
)
from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS

if TYPE_CHECKING:
    from collections.abc import Mapping

#: The metadata maps narrowed by `_tracked_subset` hold addresses in two of
#: three cases and refusal text in the third, so the narrowing is generic.
_T = TypeVar("_T")

#: The four symbols this gate holds to the reproduction premise. A
#: disagreement on any of these fails the exit code.
#:
#: ``module_kset`` is gated rather than merely tracked, unlike ``modules``
#: below, because its recovery has no known-open soundness question: it
#: reproduces ground truth on every dump a verified page-table walk can be
#: built for, and abstains with a named reason on every dump that cannot. A
#: recovery only ever checked by hand once is the thing R24 exists to prevent,
#: so it is held here from the moment it lands rather than after it regresses.
GATED_SYMBOLS: tuple[str, ...] = (
    "socket_file_ops",
    "sockfs_dentry_operations",
    "net_namespace_list",
    "module_kset",
)

#: ``modules`` rides along for visibility into the page-table-walker
#: recovery's blast radius, but it is a different mechanism's problem: it is
#: tracked and reported, never a reason to fail the exit code.
MODULES_SYMBOL = "modules"

#: Every symbol this gate builds a per-dump record for, in report-column order.
TRACKED_SYMBOLS: tuple[str, ...] = (*GATED_SYMBOLS, MODULES_SYMBOL)

# dev/ holds the tracked script; its data stays in the untracked experiments/ working set.
_EXPERIMENTS_DIR = Path(__file__).resolve().parents[1] / "experiments"
DEFAULT_DUMPS_DIR = _EXPERIMENTS_DIR / "dumps" / "acquired"
DEFAULT_OUTPUT = _EXPERIMENTS_DIR / "socket_symbol_gate.json"
DEFAULT_EXPECTED_OUTPUT = _EXPERIMENTS_DIR / "socket_symbol_gate_expected.json"

EXPECTED_NOTE = (
    "What tests/unit/experiments/test_socket_symbol_gate.py holds socket_symbol_gate.json "
    "to. Derived from a passing run by `socket_symbol_gate.py "
    "--write-expected`, never edited by hand: it is a reduction of the "
    "artifact, and hand-editing it to match a regression is the failure it "
    "exists to prevent. The artifact is the evidence and this is the claim "
    "about it, kept apart so a corpus change shows up as a diff in a 20-row "
    "table rather than somewhere inside an 800-line report. Regenerating both "
    "together is a deliberate act that a reviewer sees; regenerating only the "
    "artifact fails the suite. min_reproduced is a floor rather than an "
    "equality because a recovery learning to answer on one more dump is an "
    "improvement, while one quietly falling back to abstention is the "
    "regression a zero-disagreement gate cannot otherwise detect. It carries no "
    "timestamp on purpose: a field that changes on every regeneration would "
    "put a diff in this file whether or not the corpus moved, which is the "
    "one "
    "thing it exists not to do -- the artifact already records when it was run."
)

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
    "Classification reads kallsyms' pre-merge address "
    "(metadata.kallsyms_symbols_pre_merge), not the emitted one, so a "
    "reproduction and a merge fill are separate verdicts -- 'reproduced' and "
    "'recovered_new' -- rather than one equality the artifact had to flag "
    "'ambiguous_kallsyms_attribution' because it could not tell them apart "
    "(roadmap R24(c); before it, every verdict on debian-12-arm64, the one "
    "dump whose kallsyms carries none of these symbols, compared the recovery "
    "against a copy of its own answer). A dump whose synthesis block never ran "
    "at all is 'not_attempted' rather than 'abstained'. Every abstention "
    "carries the recovery's own recorded reason in its 'refusal' field "
    "(metadata.symbol_refusals, roadmap R24(b)); that channel is deliberately "
    "unfiltered, because the warning channel suppresses refusals about "
    "symbols the caller already has and under this flag that is all of them. "
    "Each dump also carries "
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


@dataclass(frozen=True)
class SymbolViews:
    """The three views of one dump's tracked symbols the gate compares.

    Named rather than returned as a tuple because the whole point of R24(c) is
    that *emitted* and *kallsyms* are different things: the merge copies a
    synthesized value into the emitted table wherever kallsyms had none, so a
    comparison against ``emitted`` silently becomes a comparison against
    ``synthesized`` itself on exactly the dumps that most need checking.
    """

    emitted: dict[str, int]
    synthesized: dict[str, int]
    kallsyms: dict[str, int]
    #: Every symbol the synthesis produced, not only the tracked four. The
    #: R26 totality check needs it: comparing a full refusal map against a
    #: narrowed synthesized map reports every successfully recovered
    #: *untracked* symbol as unexplained, which is what the first run did.
    synthesized_all: dict[str, int]
    refusals: dict[str, str]
    recovery_ran: bool


def extract_pipeline_symbols(result: PipelineResult) -> SymbolViews:
    """Pull the emitted, synthesized and pre-merge kallsyms views out of a run.

    ``recovery_ran`` distinguishes "the recovery looked and declined" from "the
    recovery never ran", which look identical from the outside and have nothing
    in common as findings. The pre-merge snapshot is the pipeline's own record
    of having entered the synthesis block, so its presence is the signal.
    """
    isf_symbols = (result.isf_json or {}).get("symbols", {})
    emitted = {
        name: isf_symbols[name]["address"]
        for name in TRACKED_SYMBOLS
        if name in isf_symbols and "address" in isf_symbols[name]
    }
    return SymbolViews(
        emitted=emitted,
        synthesized=_tracked_subset(result.metadata.get(SYNTHESIZED_SYMBOLS_KEY, {})),
        synthesized_all=dict(result.metadata.get(SYNTHESIZED_SYMBOLS_KEY, {})),
        kallsyms=_tracked_subset(result.metadata.get(KALLSYMS_PRE_MERGE_KEY, {})),
        refusals=dict(result.metadata.get(SYMBOL_REFUSALS_KEY, {})),
        recovery_ran=KALLSYMS_PRE_MERGE_KEY in result.metadata,
    )


def _tracked_subset(mapping: Mapping[str, _T]) -> dict[str, _T]:
    """Narrow a pipeline metadata map to the symbols this gate reports on."""
    return {name: mapping[name] for name in TRACKED_SYMBOLS if name in mapping}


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


def classify_symbol(
    kallsyms_addr: int | None,
    synthesized_addr: int | None,
    *,
    recovery_ran: bool,
) -> str:
    """Classify a (dump, symbol) pair into one of the gate's five buckets.

    *kallsyms_addr* is the address kallsyms held **before** the merge, not the
    emitted one. That distinction is R24(c) and it is what makes this function
    total. The earlier version read the emitted table, where a symbol kallsyms
    never had shows the recovery's own answer copied in by the merge -- so a
    ``reproduced`` verdict on such a dump compared the recovery against itself
    and had to be flagged ``ambiguous_kallsyms_attribution`` rather than
    resolved. On ``debian-12-arm64``, the one dump where kallsyms carries none
    of these symbols, every verdict was that tautology. With the pre-merge
    snapshot the ambiguity does not arise: the two cases it could not separate
    are now ``reproduced`` and ``recovered_new``, and the flag is gone.

    ``not_attempted`` is likewise a distinction the old buckets could not draw.
    A dump whose synthesis block never ran -- no BTF, no ``init_task`` anchor --
    produced an empty synthesized map and read as ``abstained``, which claims
    the recovery looked and declined. It did not look.
    """
    if not recovery_ran:
        return "not_attempted"
    if synthesized_addr is None:
        return "abstained" if kallsyms_addr is not None else "still_missing"
    if kallsyms_addr is None:
        return "recovered_new"
    return "reproduced" if kallsyms_addr == synthesized_addr else "DISAGREED"


def build_symbol_record(
    name: str, views: SymbolViews, gt_addr: int | None
) -> dict[str, Any]:
    """Build one symbol's classification record for the JSON artifact.

    ``emitted_address`` is kept alongside the pre-merge ``kallsyms_address``
    even though nothing classifies on it any more: where the two differ, the
    merge rule this gate used to depend on did not hold, and a reader should be
    able to see that rather than infer it. ``refusal`` is the recorded cause of
    an abstention, which before R24(b) no artifact carried.
    """
    kallsyms_addr = views.kallsyms.get(name)
    synthesized_addr = views.synthesized.get(name)
    record: dict[str, Any] = {
        "kallsyms_address": _hex_or_none(kallsyms_addr),
        "emitted_address": _hex_or_none(views.emitted.get(name)),
        "synthesized_address": _hex_or_none(synthesized_addr),
        "gt_address": _hex_or_none(gt_addr),
        "classification": classify_symbol(
            kallsyms_addr, synthesized_addr, recovery_ran=views.recovery_ran,
        ),
        "refusal": views.refusals.get(name),
    }
    if synthesized_addr is not None and gt_addr is not None:
        record["matches_gt"] = synthesized_addr == gt_addr
    return record


def _hex_or_none(addr: int | None) -> str | None:
    """Render an address as hex for the JSON artifact, or None unchanged."""
    return None if addr is None else hex(addr)


def _init_task_anchor_record(result: PipelineResult) -> dict[str, Any] | None:
    """Compare the synthesized ``init_task`` anchor against kallsyms' own.

    Everything the recoveries do is positioned by this one address, so it is
    the first thing worth checking and was the last thing recorded. R25: on
    five x86_64 dumps the anchor pointed at a pristine, never-booted copy of
    the kernel image, and the only visible symptom was three *unrelated*
    recoveries abstaining -- their mechanisms were sound and reading the wrong
    bytes. ``agrees`` is None when kallsyms has no ``init_task`` to compare
    against, which is the regime where a wrong anchor is also unguarded.
    """
    anchor = result.metadata.get(INIT_TASK_ANCHOR_KEY)
    if anchor is None:
        return None
    kallsyms_va = (result.isf_json or {}).get("symbols", {}).get(
        "init_task", {},
    ).get("address")
    record: dict[str, Any] = {
        "synthesized_va": _hex_or_none(anchor["va"]),
        "kallsyms_va": _hex_or_none(kallsyms_va),
        "va_to_pa_delta": _hex_or_none(anchor["va_to_pa_delta"]),
        "agrees": None if kallsyms_va is None else kallsyms_va == anchor["va"],
    }
    if kallsyms_va is not None and kallsyms_va != anchor["va"]:
        record["delta_from_kallsyms"] = hex(anchor["va"] - kallsyms_va)
    return record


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
    views = extract_pipeline_symbols(result)
    gt = load_gt_symbol_addresses(dump.gt_path)
    record["recovery_ran"] = views.recovery_ran
    record["init_task_anchor"] = _init_task_anchor_record(result)
    # Every synthesizable symbol the recovery produced nothing for and said
    # nothing about. R26 makes this structurally empty; a name appearing here
    # is a reporting defect in `symbol_synthesis`, not a finding about the dump.
    record["symbol_refusals"] = dict(views.refusals)
    record["unexplained_absences"] = sorted(
        SYNTHESIZABLE_SYMBOLS
        - views.synthesized_all.keys()
        - views.refusals.keys()
    ) if views.recovery_ran else []
    record["symbols"] = {
        name: build_symbol_record(name, views, gt.get(name))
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


def _collect_abstentions(dumps: dict[str, Any]) -> dict[str, str | None]:
    """Map every ``dump_id/symbol`` that abstained to the reason it gave.

    An abstention is the gate's most informative non-failure and used to be its
    least legible: the artifact recorded that a recovery declined and nothing
    about why, so the only way to read seven of them was to guess. A ``None``
    here is now itself a defect -- it means a refusal path exists that does not
    report through the refusal reporter.
    """
    return {
        f"{dump_id}/{name}": sym["refusal"]
        for dump_id, record in sorted(dumps.items())
        if not record.get("error")
        for name, sym in sorted(record["symbols"].items())
        if sym["classification"] == "abstained"
    }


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
    abstentions = _collect_abstentions(dumps)
    return {
        "counts_by_symbol": counts,
        "disagreed": disagreed,
        "gt_mismatches": gt_mismatches,
        "modules_disagreed": modules_disagreed,
        "modules_gt_mismatches": modules_gt_mismatches,
        "cross_check_failures": cross_check_failures,
        "errored_dumps": errored,
        "abstentions": abstentions,
        "init_task_anchor_disagreements": [
            dump_id
            for dump_id, record in sorted(dumps.items())
            if (record.get("init_task_anchor") or {}).get("agrees") is False
        ],
        "unexplained_absences": {
            dump_id: record["unexplained_absences"]
            for dump_id, record in sorted(dumps.items())
            if record.get("unexplained_absences")
        },
        "abstentions_without_recorded_cause": [
            key for key, refusal in abstentions.items() if refusal is None
        ],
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


def build_expectations(report: dict[str, Any]) -> dict[str, Any]:
    """Reduce a passing gate report to the claim the pytest gate asserts.

    Only the parts a regression would move: which dumps were measured, what
    each said about each symbol, and how much reproducing evidence the gated
    symbols carry. Addresses are deliberately absent -- they are dump-specific
    and already checked against ground truth inside the artifact, and pinning
    them here would make every unrelated corpus change look like a failure.
    """
    counts = report["summary"]["counts_by_symbol"]
    return {
        "note": EXPECTED_NOTE,
        "symbols_gated": list(report["symbols_gated"]),
        "min_reproduced": {
            name: counts[name].get("reproduced", 0) for name in GATED_SYMBOLS
        },
        "classifications": {
            dump_id: {
                name: record["symbols"][name]["classification"]
                for name in TRACKED_SYMBOLS
            }
            for dump_id, record in report["dumps"].items()
        },
    }


#: Every summary key whose non-emptiness means this run is not a passing one.
#:
#: One list, because two hand-written copies is how they drift -- and they had:
#: `write_expectations` checked `disagreed` and `errored_dumps` while
#: `report_exit_code` also failed on `gt_mismatches`, so a run where kallsyms
#: and the recovery agreed with each other but *both* disagreed with ground
#: truth exited non-zero and still enshrined its own expectations. The other
#: three are the invariants the pytest gate asserts; a script that would write
#: an expectation file the test suite then rejects is worse than useless.
GATE_FAILURE_KEYS: tuple[str, ...] = (
    "disagreed",
    "gt_mismatches",
    "errored_dumps",
    "cross_check_failures",
    "abstentions_without_recorded_cause",
    "init_task_anchor_disagreements",
)


def gate_failures(summary: dict[str, Any]) -> dict[str, Any]:
    """Every reason this run does not count as passing, keyed by kind."""
    failures = {key: summary[key] for key in GATE_FAILURE_KEYS if summary.get(key)}
    if summary.get("unexplained_absences"):
        failures["unexplained_absences"] = summary["unexplained_absences"]
    return failures


def write_expectations(report: dict[str, Any], path: Path) -> None:
    """Write the expectation file, refusing to enshrine a failing run.

    A gate whose expectations were regenerated from its own regression passes
    forever and means nothing, and that is an easy mistake to make by reflex
    after a red test. The refusal is the point.
    """
    failures = gate_failures(report["summary"])
    if failures:
        raise SystemExit(
            f"refusing to write expectations from a failing run: {failures}"
        )
    expectations = build_expectations(report)
    path.write_text(json.dumps(expectations, indent=2, sort_keys=True), encoding="utf-8")


def report_exit_code(summary: dict[str, Any]) -> int:
    """Non-zero when the three socket symbols disagreed, mismatched GT, or a dump errored.

    An errored dump counts as a failure too: the gate cannot clear a dump it
    could not measure, and a silent pass would hide that from the exit code.
    A ``modules`` disagreement never contributes here -- it is reported by
    ``print_summary_table`` instead, per the brief that only the three
    socket symbols gate the exit code.
    """
    failures = gate_failures(summary)
    if failures:
        print("\nGATE FAILED:", file=sys.stderr)
        for kind, rows in failures.items():
            print(f"  {kind}: {rows}", file=sys.stderr)
    if summary["modules_disagreed"]:
        print(
            f"\nmodules disagreements (not gated): {summary['modules_disagreed']}",
            file=sys.stderr,
        )
    return 1 if failures else 0


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments for the gate's dump directory and output path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dumps-dir", type=Path, default=DEFAULT_DUMPS_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--write-expected",
        action="store_true",
        help=(
            "also rewrite socket_symbol_gate_expected.json, the claim the "
            "pytest gate asserts about this artifact. Off by default: "
            "regenerating it is how a regression gets enshrined, so it has to "
            "be asked for."
        ),
    )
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
    if args.write_expected:
        write_expectations(report, DEFAULT_EXPECTED_OUTPUT)
        print(f"Wrote {DEFAULT_EXPECTED_OUTPUT}")
    print_summary_table(dumps, summary)
    return report_exit_code(summary)


if __name__ == "__main__":
    sys.exit(main())
