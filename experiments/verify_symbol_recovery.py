#!/usr/bin/env python3
"""Measure the data-symbol recoveries against the answers kallsyms already has.

`paper/` claims the recovery procedures are "evaluated independently on kernels
that expose the corresponding symbols through kallsyms, allowing the recovered
addresses to be compared against ground truth".  This script is that evaluation.

`PakunodaConfig.verify_data_symbol_recovery` forces every memory-content
recovery to run even where kallsyms already answered, and records what kallsyms
held *before* the merge under `KALLSYMS_PRE_MERGE_KEY`, every produced value
under `SYNTHESIZED_SYMBOLS_KEY`, and every refusal under `SYMBOL_REFUSALS_KEY`.
Those three dictionaries are the whole measurement: an oracle, an answer, and a
reason for having none.

Two oracles are scored, never blended.  ``kallsyms`` is the primary one -- it is
independent of the recovery in the sense the paper means, since the two halves
are based differently (a `relative_base` table versus a runtime VA less the
KASLR shift).  The paired ISF or ``System.map``, when the corpus has one, is a
secondary oracle that covers the symbols kallsyms never carries -- notably
``swapper_pg_dir``, which on x86-64 is a preprocessor alias and has no kallsyms
entry at any config.

Usage::

    python experiments/verify_symbol_recovery.py              # whole corpus
    python experiments/verify_symbol_recovery.py --only alma-9_5.14.0-427.el9
    python experiments/verify_symbol_recovery.py --one <id> --raw-dir DIR
    python experiments/verify_symbol_recovery.py --aggregate-only

Each image runs in its own subprocess (``--one``) so a crash or a wedged scan
costs one row rather than the run, and so an 8 GB mmap is released between
images.  Per-image records land in ``--raw-dir`` as they complete; the artifact
is rebuilt from that directory at the end, which also makes ``--aggregate-only``
able to publish a partial corpus.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _shared import (  # noqa: E402
    REPO_ROOT,
    git_commit,
    sanitize_path,
    utc_timestamp,
)

DEFAULT_HARNESS = REPO_ROOT / "experiments" / "ground_truth" / "harness_results.json"
DEFAULT_ARTIFACT = (
    REPO_ROOT / "experiments" / "ground_truth" / "symbol_recovery_verification.json"
)
DEFAULT_RAW_DIR = REPO_ROOT / "experiments" / "ground_truth" / "recovery_raw"

#: Bumped whenever a key is removed or its meaning changes.
#:
#: 1.2.0 adds keys and removes none: every row gains ``tiers``, ``ksymtab_ran``
#: and ``percpu_datasec_present``, and the summary gains ``tiers``.  The
#: nine-symbol ``cells`` block and ``summary.per_symbol`` are untouched and mean
#: exactly what they did, so a 1.1.0 reader still parses a 1.2.0 artifact.
SCHEMA_VERSION = "1.2.0"

#: Same ceiling the ground-truth harness uses, and for the same reason: it
#: guards a wedged run, it is not a performance budget.
EXTRACT_TIMEOUT_SECONDS = 5400

#: The negative control carries no Linux kernel, so no recovery can be scored
#: on it.  The cascade declining is measured by `ground_truth_harness.py`.
SKIP_IMAGES = frozenset({"mem_raw_windows"})

#: Images the caller named as the mandatory representative subset; they run
#: first so a truncated sweep still answers the questions that motivated it.
PRIORITY_IMAGES = (
    # The ablation trio first: they are the only images in the working set
    # whose per-CPU and export tiers have an oracle at all, and they are one
    # `.config` block apart, so a tier verified on `kallsymsall` transfers to
    # `nokallsyms` by construction rather than by argument.
    "ubuntu-22.04_6.1.128-pakunoda-kallsymsall",
    "ubuntu-22.04_6.1.128-pakunoda-kallsymsn",
    "ubuntu-22.04_6.1.128-pakunoda-nokallsyms",
    "debian-12_6.1.0-28-arm64",
    "memory_vmem",
    "alma-8_4.18.0-553.16.1.el8_10",
    "alma-9_5.14.0-427.el9",
    "rocky-9_5.14.0-427.el9",
)

# --------------------------------------------------------------------------
# Corpus
# --------------------------------------------------------------------------


def load_corpus(harness_path: Path) -> list[dict[str, Any]]:
    """The harness's image rows, reduced to what this measurement needs."""
    payload = json.loads(harness_path.read_text())
    rows = []
    for image in payload["images"]:
        rows.append(
            {
                "image_id": image["image_id"],
                "banner_release": image.get("banner_release"),
                "description": image.get("description", ""),
                "dump_path": image["dump_path"],
                "ground_truth": image.get("ground_truth") or {"kind": "none"},
                "expected": image.get("expected") or {},
            }
        )
    return rows


def acquired_rows() -> list[dict[str, Any]]:
    """The on-disk acquired corpus, in `load_corpus`'s row shape.

    The committed `harness_results.json` is a snapshot, and images acquired
    after it was written are simply not in it -- the three
    `ubuntu-22.04_6.1.128-pakunoda-*` ablation builds among them, which are the
    only images in the working set whose export and per-CPU tiers have an
    oracle at all.  Reading the directory rather than the artifact is what
    reaches them without regenerating a 30-minute sweep.

    `ground_truth_harness.acquired_corpus` is a pure directory walk: the module
    runs no subprocess and writes nothing at import, and `PAKUNODA_BIN` is a
    `Path` that is never executed unless a run is asked for.  Importing it here
    therefore costs a stat of one directory.

    Both paths go out through `sanitize_path`, as every other row producer's do
    (`ground_truth_harness.measure_image`): these rows land in a committed
    artifact, and an absolute ``/Users/<author>/...`` path there is a
    double-blind anonymity break.  `resolve` expands the ``~``- and
    repo-relative forms back out again, so no I/O is affected.
    """
    from ground_truth_harness import acquired_corpus

    rows = []
    for image in acquired_corpus():
        ground_truth: dict[str, Any] = {"kind": image.ground_truth_kind}
        if image.ground_truth_path is not None:
            ground_truth["path"] = sanitize_path(image.ground_truth_path)
        rows.append(
            {
                "image_id": image.image_id,
                "banner_release": image.expected_release,
                "description": image.description,
                "dump_path": sanitize_path(image.dump_path),
                "ground_truth": ground_truth,
                "expected": {
                    "release": image.expected_release,
                    "architecture": image.expected_architecture,
                },
            }
        )
    return rows


def select_corpus(harness_path: Path, choice: str) -> list[dict[str, Any]]:
    """The rows a ``--corpus`` choice names, with harness rows taking priority.

    An image present in both is kept once, from the harness, because that row
    carries the curated ground-truth frame and decline expectations the
    directory walk cannot know.
    """
    rows = load_corpus(harness_path) if choice in ("harness", "both") else []
    if choice in ("acquired", "both"):
        seen = {row["image_id"] for row in rows}
        rows = rows + [r for r in acquired_rows() if r["image_id"] not in seen]
    return rows


def ordered_corpus(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Priority images first, the rest in harness order."""
    rank = {name: i for i, name in enumerate(PRIORITY_IMAGES)}
    return sorted(rows, key=lambda r: rank.get(r["image_id"], len(rank)))


def resolve(path_spec: str) -> Path:
    """A corpus path, whether it is ``~``-relative, absolute, or repo-relative."""
    expanded = Path(os.path.expanduser(path_spec))
    if expanded.is_absolute():
        return expanded
    return REPO_ROOT / expanded


# --------------------------------------------------------------------------
# Secondary oracle
# --------------------------------------------------------------------------


def load_reference_symbols(ground_truth: dict[str, Any]) -> dict[str, tuple[int, ...]]:
    """``{name: (address, ...)}`` from a paired ISF or a ``System.map``.

    Every address a name carries is kept, not one of them: a name the linker
    emitted twice has two correct answers, and picking one would score a right
    recovery as wrong.
    """
    kind = ground_truth.get("kind")
    spec = ground_truth.get("path")
    if not spec or kind in (None, "none"):
        return {}
    path = resolve(spec)
    if not path.exists():
        return {}
    if kind == "paired_isf":
        from _shared import get_isf_section

        isf = json.loads(path.read_text())
        out: dict[str, tuple[int, ...]] = {}
        for name, body in get_isf_section(isf, "symbols").items():
            if isinstance(body, dict) and isinstance(body.get("address"), int):
                out[name] = (body["address"],)
        return out
    if kind == "system_map":
        from system_map import load_system_map

        return dict(load_system_map(path).addresses_by_name)
    return {}


# --------------------------------------------------------------------------
# One image
# --------------------------------------------------------------------------


def classify(
    symbol: str,
    recovered: dict[str, int],
    oracle: dict[str, int] | dict[str, tuple[int, ...]],
    refusals: dict[str, str],
) -> dict[str, Any]:
    """One (symbol, oracle) cell: what the recovery did, and whether it was right."""
    truth = oracle.get(symbol)
    truths: tuple[int, ...]
    if truth is None:
        truths = ()
    elif isinstance(truth, tuple):
        truths = truth
    else:
        truths = (truth,)

    value = recovered.get(symbol)
    if not truths:
        verdict = "no_oracle"
    elif value is None:
        verdict = "abstained"
    elif value in truths:
        verdict = "exact"
    else:
        verdict = "wrong"
    cell: dict[str, Any] = {"verdict": verdict}
    if value is not None:
        cell["recovered"] = value
    if truths:
        cell["truth"] = list(truths)
    if value is None and symbol in refusals:
        cell["refusal"] = refusals[symbol]
    if verdict == "wrong":
        cell["delta"] = value - truths[0]  # type: ignore[operator]
    return cell


def score_tier(
    tier: str,
    *,
    frame: str,
    ran: bool,
    carved: dict[str, int],
    kallsyms: dict[str, int],
    reference: dict[str, Any],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One tier's verdict counts, against both oracles, using `classify` verbatim.

    The universe is what the tier produced plus what kallsyms knew about it --
    deliberately *not* the reference profile as well.  A paired ISF lists every
    symbol in the kernel, and a tier is answerable only for the names in its
    own domain: scoring the `__ksymtab` carve against all 180,660 rows of a
    ground-truth profile buried 11,992 real verdicts under 168,668 abstentions
    for symbols that are not exports at all.  Measured on
    `ubuntu-22.04_6.1.128-pakunoda-kallsymsall`, which is why the universe is
    written this way.  Recall against the full export set is reported instead
    by `expected_total`/`missed_total`, derived from kallsyms' own
    ``__ksymtab_<name>`` slots.  The reference stays a second oracle over the
    same universe, so it still catches a name kallsyms lacks.

    A name the tier produced that no oracle carries scores `no_oracle`, and a
    name kallsyms carries that the tier missed scores `abstained` -- neither
    silently vanishes into the denominator.  `classify` is called unchanged
    rather than reimplemented, because the whole value of these rows is that
    they are commensurable with the nine-symbol cells beside them.

    *ran* distinguishes "the tier abstained" from "the tier never ran", the same
    rewrite `run_one` applies to the synthesizable cells.  Reported without it,
    a carve the cost gate skipped would read as a carve that found nothing.
    """
    names = sorted(set(carved) | set(kallsyms))
    counts = {
        oracle: dict.fromkeys(VERDICTS, 0) for oracle in ("kallsyms", "reference")
    }
    wrong: dict[str, list[dict[str, Any]]] = {"kallsyms": [], "reference": []}
    absent: dict[str, list[str]] = {"kallsyms": [], "reference": []}
    for name in names:
        for oracle, truth in (("kallsyms", kallsyms), ("reference", reference)):
            cell = classify(name, carved, truth, {})
            verdict = cell["verdict"]
            if verdict == "abstained" and not ran:
                verdict = "not_attempted"
            counts[oracle][verdict] += 1
            if verdict == "wrong" and len(wrong[oracle]) < TIER_WRONG_CAP:
                wrong[oracle].append({"symbol": name, **cell})
            elif verdict in ("abstained", "not_attempted") and (
                len(absent[oracle]) < TIER_SAMPLE_CAP
            ):
                absent[oracle].append(name)
    return {
        "tier": tier,
        "frame": frame,
        "ran": ran,
        "carved_total": len(carved),
        "kallsyms_oracle_count": len(kallsyms),
        "reference_oracle_count": len(reference),
        "counts": counts,
        "wrong": wrong,
        "absent_sample": absent,
        **(extra or {}),
    }


def tier_records(
    ksymtab: dict[str, Any],
    percpu_datasec: dict[str, Any],
    reference: dict[str, Any],
    *,
    ksymtab_ran: bool,
    datasec_ran: bool,
) -> dict[str, Any]:
    """Score the three tiers from the pipeline's verification records.

    The two verification blocks and the two "did this tier run" bits arrive
    already read rather than as metadata key names to look up: this module
    inserts the measured `src_root` on `sys.path` inside `run_one`, so importing
    the key constants up here would load whichever copy happened to be
    importable and quietly defeat the pin `run_one` exists to hold.  Taking the
    values keeps the pin without threading four strings through the signature.
    """
    exports = ksymtab.get("exports") or {}
    percpu = ksymtab.get("percpu") or {}
    return {
        "ksymtab_exports": score_tier(
            "ksymtab_exports",
            frame=exports.get("frame", "link"),
            ran=ksymtab_ran,
            carved=dict(exports.get("carved") or {}),
            kallsyms=dict(exports.get("oracle") or {}),
            reference=reference,
            extra={
                "expected_total": exports.get("expected_total"),
                "missed_total": exports.get("missed_total"),
                "missed_sample": exports.get("missed_sample") or [],
                "pipeline_disagreements": exports.get("disagreements") or [],
                "layout": ksymtab.get("layout"),
                "entry_count": ksymtab.get("entry_count"),
            },
        ),
        "ksymtab_percpu": score_tier(
            "ksymtab_percpu",
            frame=percpu.get("frame", "percpu-offset"),
            ran=ksymtab_ran,
            carved=dict(percpu.get("carved") or {}),
            kallsyms=dict(percpu.get("oracle") or {}),
            # A per-CPU offset is not an address, and the reference oracles are
            # address tables -- a System.map lists these at their section-
            # relative value but a paired ISF need not, so scoring them against
            # it would manufacture verdicts. kallsyms is the oracle here.
            reference={},
            extra={"frame_conflicts": percpu.get("frame_conflicts") or []},
        ),
        "btf_percpu": score_tier(
            "btf_percpu",
            frame=percpu_datasec.get("frame", "percpu-offset"),
            ran=datasec_ran,
            carved=dict(percpu_datasec.get("carved") or {}),
            kallsyms=dict(percpu_datasec.get("oracle") or {}),
            reference={},
            extra={
                "section_linked_at_zero": percpu_datasec.get(
                    "section_linked_at_zero"
                ),
                "section_size": percpu_datasec.get("section_size"),
                "variables": percpu_datasec.get("variables"),
                "supplied_by_ksymtab": percpu_datasec.get("supplied_by_ksymtab")
                or [],
                "frame_conflicts": percpu_datasec.get("frame_conflicts") or [],
            },
        ),
    }


def summarise_tiers(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Corpus-wide verdict counts per tier, per oracle, plus every wrong answer."""
    summary: dict[str, Any] = {}
    for tier in TIERS:
        totals = {
            oracle: dict.fromkeys(VERDICTS, 0)
            for oracle in ("kallsyms", "reference")
        }
        wrong_on: list[dict[str, Any]] = []
        images_ran = 0
        for row in rows:
            record = (row.get("tiers") or {}).get(tier)
            if record is None:
                continue
            if record["ran"]:
                images_ran += 1
            for oracle, counts in record["counts"].items():
                for verdict, count in counts.items():
                    totals[oracle][verdict] += count
            for oracle, cells in record["wrong"].items():
                for cell in cells:
                    wrong_on.append(
                        {"image_id": row["image_id"], "oracle": oracle, **cell}
                    )
        summary[tier] = {
            "images_ran": images_ran,
            "totals": totals,
            "wrong_on": wrong_on,
        }
    return summary


def classify_package_source(package_file: Path, src_root: Path | None) -> str:
    """Name which copy of the package was imported, without naming where it lives.

    The importing interpreter knows an absolute path, but that path is machine-
    and session-specific and cannot be committed beside the artifact.  The fact
    it carried can: was the measured code a snapshot pinned for the duration of
    the sweep, or the working tree that was moving under it.  The answer is
    still read off the live import rather than inferred from *src_root*,
    because an editable install can put the working tree back on the path and
    silently undo the pin.  The working tree is therefore tested first, so an
    undone pin reports as `working-tree` instead of being flattered.
    """
    resolved = package_file.resolve()
    if resolved.is_relative_to((REPO_ROOT / "src").resolve()):
        return "working-tree"
    if src_root is not None and resolved.is_relative_to(src_root.resolve()):
        return "frozen-snapshot"
    return "unknown"


def run_one(image: dict[str, Any], src_root: Path | None = None) -> dict[str, Any]:
    """Run the cascade with verification on and score every synthesizable symbol.

    *src_root* pins which copy of the package is measured.  A sweep over 25
    multi-GB images runs for half an hour, and a working tree that changes under
    it produces an artifact whose rows were produced by different code -- which
    is unusable as evidence and, worse, indistinguishable from one that was not.
    Pointing this at a `git archive` of one commit makes the artifact say which
    code it measured.
    """
    sys.path.insert(0, str(src_root if src_root is not None else REPO_ROOT / "src"))
    # Recorded, not assumed: an editable install can put the live tree back on
    # the path and silently undo the pin above.
    import pakunoda
    from pakunoda.config import PakunodaConfig
    from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline
    from pakunoda.pipeline_stages.keys import (
        BTF_PERCPU_ADOPTED_KEY,
        BTF_PERCPU_VERIFICATION_KEY,
        INIT_TASK_ANCHOR_KEY,
        KALLSYMS_PRE_MERGE_KEY,
        KSYMTAB_ADOPTED_KEY,
        KSYMTAB_VERIFICATION_KEY,
        PRE_MERGE_TIER_SUPPLIED_KEY,
        SYMBOL_REFUSALS_KEY,
        VMCOREINFO_LAYOUT_KEY,
    )
    from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS

    package_source = classify_package_source(Path(pakunoda.__file__), src_root)

    dump = resolve(image["dump_path"])
    config = PakunodaConfig(
        verify_data_symbol_recovery=True,
        scan_timeout_seconds=EXTRACT_TIMEOUT_SECONDS,
    )
    started = time.monotonic()
    result = Pipeline().run(dump, config)
    wall = time.monotonic() - started

    meta = result.metadata
    recovered: dict[str, int] = dict(meta.get(SYNTHESIZED_SYMBOLS_KEY) or {})
    pre_merge: dict[str, int] = dict(meta.get(KALLSYMS_PRE_MERGE_KEY) or {})
    refusals: dict[str, str] = dict(meta.get(SYMBOL_REFUSALS_KEY) or {})
    reference = load_reference_symbols(image["ground_truth"])

    # `SYMBOL_REFUSALS_KEY` is published before the synthesis call, so its
    # presence -- not the presence of any recovered value -- is what says the
    # recovery block was entered at all.  Absent, no recovery ran, and the
    # reason is a missing precondition rather than an abstention.
    recovery_ran = SYMBOL_REFUSALS_KEY in meta
    anchor = meta.get(INIT_TASK_ANCHOR_KEY)
    # The adopted key is the witness that a tier ran at all -- it is written
    # whenever the carve located a table, including one it could not name.
    ksymtab_ran = KSYMTAB_ADOPTED_KEY in meta
    datasec_ran = BTF_PERCPU_ADOPTED_KEY in meta

    symbols = sorted(SYNTHESIZABLE_SYMBOLS)
    row: dict[str, Any] = {
        "image_id": image["image_id"],
        "banner_release": image.get("banner_release"),
        "dump_path": image["dump_path"],
        "wall_seconds": round(wall, 3),
        "pipeline_success": result.success,
        "kernel_version": result.kernel_version,
        "architecture": (
            result.architecture.name if result.architecture is not None else None
        ),
        # The recovery block is gated on a parsed BTF type table, so "did the
        # BTF parse stage run" is exactly the precondition, not a proxy for it.
        "btf_present": "btf_parse" in result.timings,
        "recovery_ran": recovery_ran,
        "precondition": recovery_precondition(result, recovery_ran, anchor),
        "init_task_anchor": anchor,
        "package_source": package_source,
        "ground_truth_kind": image["ground_truth"].get("kind"),
        "errors": list(result.errors)[:5],
        # `find_base_disagreements` is the pipeline's own cross-check between
        # the two independently based halves.  Whether it fires on a recovery
        # this measurement scores WRONG is the difference between a defect the
        # tool already reports and one it publishes in silence.
        "base_disagreements": [
            w for w in result.warnings if "base disagreement" in w.lower()
        ],
        "kallsyms_oracle_count": len(pre_merge),
        # The synthesizable names a tier below kallsyms had already written
        # into the table when the stamp was taken, and which the stamp
        # therefore excludes. Without this the subtraction is invisible: the
        # oracle count alone cannot distinguish "kallsyms had nothing" from
        # "a lower tier answered and was correctly held out".
        "pre_merge_tier_supplied": meta.get(PRE_MERGE_TIER_SUPPLIED_KEY),
        # Whether the two tiers below the synthesis ran at all, read from the
        # records they write when they locate their table -- not inferred from
        # whether they produced anything, which is the distinction between a
        # tier that found nothing and a tier that was skipped.
        "ksymtab_ran": ksymtab_ran,
        "percpu_datasec_present": datasec_ran,
        # The type side's only witness that needs no external profile: the
        # emitted types against the running kernel's own published layout.
        # Absent when no note was accepted, which is a different fact from
        # "checked nothing" and is left as an absent key to say so.
        "vmcoreinfo_layout": meta.get(VMCOREINFO_LAYOUT_KEY),
        "cells": {},
        # Scored beside the nine synthesizable symbols rather than mixed into
        # them: these are whole tiers, thousands of names, and folding them
        # into `per_symbol` would drown the nine cells this artifact was built
        # to publish.
        "tiers": tier_records(
            meta.get(KSYMTAB_VERIFICATION_KEY) or {},
            meta.get(BTF_PERCPU_VERIFICATION_KEY) or {},
            reference,
            ksymtab_ran=ksymtab_ran,
            datasec_ran=datasec_ran,
        ),
    }
    for symbol in symbols:
        row["cells"][symbol] = {
            "kallsyms": classify(symbol, recovered, pre_merge, refusals),
            "reference": classify(symbol, recovered, reference, refusals),
        }
    if not recovery_ran:
        for cell in row["cells"].values():
            for oracle_cell in cell.values():
                if oracle_cell["verdict"] == "abstained":
                    oracle_cell["verdict"] = "not_attempted"
    return row


def recovery_precondition(result: Any, recovery_ran: bool, anchor: Any) -> str:
    """Why the recovery block did not run, in the vocabulary of its two gates."""
    if recovery_ran:
        return "met"
    if anchor is None:
        return "init_task_anchor_absent"
    return "btf_absent"


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------

VERDICTS = ("exact", "wrong", "abstained", "not_attempted", "no_oracle")

#: The tiers scored beside the nine synthesizable symbols, in cascade order.
TIERS = ("ksymtab_exports", "ksymtab_percpu", "btf_percpu")

#: Wrong cells are listed in full up to here -- a wrong answer is the finding,
#: and truncating findings is how a measurement stops being one.  Absences and
#: abstentions are merely sampled: they run to five figures on a stripped kernel
#: without carrying five figures of information, and the untruncated count is
#: published beside the sample either way.
TIER_WRONG_CAP = 128
TIER_SAMPLE_CAP = 32


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-symbol and corpus-wide verdict counts, for each oracle."""
    per_symbol: dict[str, dict[str, dict[str, Any]]] = {}
    for oracle in ("kallsyms", "reference"):
        for row in rows:
            for symbol, cell in row["cells"].items():
                bucket = per_symbol.setdefault(symbol, {}).setdefault(
                    oracle,
                    dict.fromkeys(VERDICTS, 0)
                    | {"refusal_reasons": {}, "wrong_on": []},
                )
                verdict = cell[oracle]["verdict"]
                bucket[verdict] += 1
                reason = cell[oracle].get("refusal")
                if verdict == "abstained" and reason:
                    bucket["refusal_reasons"][reason] = (
                        bucket["refusal_reasons"].get(reason, 0) + 1
                    )
                if verdict == "wrong":
                    bucket["wrong_on"].append(
                        {
                            "image_id": row["image_id"],
                            "recovered": cell[oracle].get("recovered"),
                            "truth": cell[oracle].get("truth"),
                        }
                    )

    totals = {
        oracle: Counter(
            cell[oracle]["verdict"] for row in rows for cell in row["cells"].values()
        )
        for oracle in ("kallsyms", "reference")
    }
    return {
        "images_scored": len(rows),
        "images_with_recovery_run": sum(1 for r in rows if r["recovery_ran"]),
        "per_symbol": per_symbol,
        "totals": {o: dict(c) for o, c in totals.items()},
        "wrong_answers": [
            {
                "symbol": symbol,
                "oracle": oracle,
                "image_id": row["image_id"],
                "recovered": cell[oracle].get("recovered"),
                "truth": cell[oracle].get("truth"),
            }
            for row in rows
            for symbol, cell in row["cells"].items()
            for oracle in ("kallsyms", "reference")
            if cell[oracle]["verdict"] == "wrong"
        ],
    }


def name_wrong_answers(rows: list[dict[str, Any]], corpus: dict[str, Any]) -> None:
    """Say *what* a wrong recovery actually landed on, not just that it missed.

    A recovered address that is byte-exact on some other global is a decoy the
    recovery cannot tell from its target -- R23's ``init_mm``/``tboot_mm`` pair
    is the known case -- and that is a different defect from an address that is
    merely off.  Only the reference oracle can answer it: kallsyms pre-merge
    carries the nine synthesizable names and nothing else to collide with.
    """
    for row in rows:
        image = corpus.get(row["image_id"])
        if image is None or not row.get("cells"):
            continue
        reference = load_reference_symbols(image["ground_truth"])
        if not reference:
            continue
        by_address: dict[int, list[str]] = {}
        for name, addresses in reference.items():
            for address in addresses:
                by_address.setdefault(address, []).append(name)
        for cell in row["cells"].values():
            entry = cell["reference"]
            if entry["verdict"] != "wrong":
                continue
            collisions = by_address.get(entry.get("recovered"), [])
            entry["landed_on"] = sorted(collisions)


def flag_oracle_conflicts(rows: list[dict[str, Any]]) -> None:
    """Record where the two oracles contradict each other on the same symbol.

    They cannot both be right, and neither disagreement is about the recovery:
    it says the reference file is in a different frame from the dump's own
    kallsyms, or belongs to a different build.  ``pixel7_android16_6.1.134`` is
    the corpus case -- its reference is a ``kallsyms`` dump taken off the live
    device, so its addresses are runtime VAs while everything scored here is
    de-shifted.  A row carrying conflicts must have its ``reference`` verdicts
    discounted; its ``kallsyms`` verdicts are unaffected.
    """
    for row in rows:
        conflicts = []
        for symbol, cell in (row.get("cells") or {}).items():
            left = cell["kallsyms"].get("truth")
            right = cell["reference"].get("truth")
            if left and right and set(left).isdisjoint(right):
                conflicts.append(symbol)
        row["oracle_conflicts"] = sorted(conflicts)


def aggregate(
    raw_dir: Path,
    artifact: Path,
    skipped: list[dict[str, str]],
    corpus: dict[str, Any] | None = None,
    measured_commit: str | None = None,
) -> None:
    """Rebuild the artifact from whatever per-image records exist."""
    rows = [
        json.loads(path.read_text()) for path in sorted(raw_dir.glob("*.json"))
    ]
    rows.sort(key=lambda r: r["image_id"])
    if corpus:
        name_wrong_answers(rows, corpus)
    flag_oracle_conflicts(rows)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated": utc_timestamp(),
        "commit": git_commit(REPO_ROOT),
        # What was actually measured, which is not the same fact: the sweep
        # runs for half an hour against a tree other work is committing to.
        "measured_commit": measured_commit or git_commit(REPO_ROOT),
        "generator": "experiments/verify_symbol_recovery.py",
        "config": {"verify_data_symbol_recovery": True},
        "skipped": skipped,
        "summary": summarise(rows) | {"tiers": summarise_tiers(rows)},
        "images": rows,
    }
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(json.dumps(payload, indent=1) + "\n")
    print(f"wrote {artifact} ({len(rows)} images)")


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness", type=Path, default=DEFAULT_HARNESS)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT)
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--one", default=None, help="Run a single image in-process")
    parser.add_argument("--aggregate-only", action="store_true")
    parser.add_argument("--force", action="store_true", help="Ignore cached rows")
    parser.add_argument(
        "--src-root",
        type=Path,
        default=None,
        help="Package tree to measure; defaults to the live src/ (see run_one)",
    )
    parser.add_argument(
        "--corpus",
        choices=("harness", "acquired", "both"),
        default="both",
        help=(
            "Where the image list comes from. 'harness' is the committed "
            "artifact; 'acquired' walks experiments/dumps/acquired, which is "
            "what reaches images acquired after that artifact was written. "
            "Defaults to 'both' because the three ubuntu-22.04_6.1.128-"
            "pakunoda-* ablation builds in PRIORITY_IMAGES are the only "
            "images with an oracle for the export and per-CPU tiers and are "
            "absent from the committed artifact; select_corpus dedups with "
            "harness rows winning, so every curated ground-truth frame "
            "survives verbatim and this adds exactly those three."
        ),
    )
    parser.add_argument(
        "--measured-commit",
        default=None,
        help="Commit the --src-root snapshot was taken from, recorded verbatim",
    )
    args = parser.parse_args()

    corpus = {
        row["image_id"]: row
        for row in select_corpus(args.harness, args.corpus)
    }
    args.raw_dir.mkdir(parents=True, exist_ok=True)

    if args.one:
        row = run_one(corpus[args.one], args.src_root)
        (args.raw_dir / f"{args.one}.json").write_text(json.dumps(row, indent=1))
        return 0

    skipped = [
        {"image_id": image_id, "reason": "negative control, no Linux kernel"}
        for image_id in sorted(SKIP_IMAGES)
    ]
    if args.aggregate_only:
        aggregate(
            args.raw_dir, args.artifact, skipped, corpus, args.measured_commit
        )
        return 0

    wanted = [
        row
        for row in ordered_corpus(list(corpus.values()))
        if row["image_id"] not in SKIP_IMAGES
        and (not args.only or row["image_id"] in args.only)
    ]
    for index, row in enumerate(wanted, 1):
        image_id = row["image_id"]
        record = args.raw_dir / f"{image_id}.json"
        if record.exists() and not args.force:
            print(f"[{index}/{len(wanted)}] {image_id}: cached", flush=True)
            continue
        print(f"[{index}/{len(wanted)}] {image_id}: running", flush=True)
        started = time.monotonic()
        completed = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--one",
                image_id,
                "--raw-dir",
                str(args.raw_dir),
                "--harness",
                str(args.harness),
                "--corpus",
                args.corpus,
                *(["--src-root", str(args.src_root)] if args.src_root else []),
            ],
            capture_output=True,
            text=True,
            timeout=EXTRACT_TIMEOUT_SECONDS + 300,
            check=False,
        )
        elapsed = time.monotonic() - started
        status = "ok" if completed.returncode == 0 else f"rc={completed.returncode}"
        print(f"    {image_id}: {status} in {elapsed:.1f}s", flush=True)
        if completed.returncode != 0:
            record.write_text(
                json.dumps(
                    {
                        "image_id": image_id,
                        "banner_release": row.get("banner_release"),
                        "dump_path": row["dump_path"],
                        "crashed": True,
                        "returncode": completed.returncode,
                        "stderr_tail": completed.stderr[-2000:],
                        "recovery_ran": False,
                        "precondition": "runner_crashed",
                        "cells": {},
                    },
                    indent=1,
                )
            )
    aggregate(args.raw_dir, args.artifact, skipped, corpus, args.measured_commit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
