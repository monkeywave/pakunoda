#!/usr/bin/env python3
"""Emitted-bytes gate: did a code change alter the ISF profiles we emit, and where.

This is the instrument behind the claim the roadmap phrases as "zero differing
keys on every dump".  It had been re-written from scratch in a scratchpad by
every session that ran it, which is how a gate quietly acquires a different
strip list each time; it lives here so that the next refresh compares against
the same rules as the last one.

Distinct from `gate_compare.py`, which compares two `harness_results.json`
artifacts -- scored numbers about a run.  This one opens the emitted ISF
documents themselves.

**Exactly one key is stripped: `metadata.producer.datetime`.**  Nothing else.
That is a wall clock and differs between any two runs by construction; the
claim "sizes identical and zero differing keys" is then full byte identity
modulo a fixed-width timestamp.  The minimality is measured rather than
asserted: the two same-code runs stored as `isf_cache.baseline_2026-09-10` and
`isf_cache.baseline_b_2026-09-10` compare clean under this list alone.

`metadata.producer.pakunoda.version` is deliberately NOT stripped even though
it changes on every release bump and is therefore expected noise.  A baseline
refresh is the one moment at which a real defect can be laundered into
"expected", and a gate that hides its own predictable diffs is how that
happens.  Expected diffs are reported and waved through by a reader, not by
the tool.

`symbols` and `user_types` are the two sections large enough to bury a report,
so membership is summarised as added/removed NAMES with a count, and only names
present on both sides are walked leaf by leaf.  A symbol that moved is a very
different finding from a symbol that appeared, and a flat leaf diff conflates
them.

Usage::

    env/bin/python experiments/isf_bytes_gate.py BASELINE_DIR CANDIDATE_DIR
    env/bin/python experiments/isf_bytes_gate.py BASE CAND --json report.json

Both directories hold `<image_id>.isf.json`, as `ground_truth_harness.py`
writes them under `--cache-dir`.  Exit 0 when every profile is identical apart
from the stripped timestamp, 1 when any differs or appears or vanishes.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from _shared import sha256_file

#: The only key removed before comparison, and the reason it is the only one.
#: Widening this list is how a gate stops being evidence, so anything added
#: here needs the same kind of measurement the module docstring cites.
STRIPPED_PATHS = frozenset({"metadata.producer.datetime"})

#: Sections reported by membership rather than walked leaf by leaf.
MEMBERSHIP_SECTIONS = ("symbols", "user_types", "base_types", "enums")

#: Cap on leaf diffs printed per image.  One structural shift must not bury the
#: rest of the corpus; the full count is always reported beside the sample.
MAX_LEAVES_PRINTED = 40

#: Cap on the added/removed/changed NAMES printed per membership section.  A
#: section that gained a thousand symbols says so in its counts; the names are
#: a sample to start reading from, not the finding itself.
MAX_MEMBER_NAMES_PRINTED = 10

#: Verdicts that mean "this image did not change".  `DECLINED_IDENTICALLY` is
#: a pass, not an absence: the cascade refused the dump on both sides with the
#: same exit code, which is a measurement the gate is expected to make.
CLEAN_VERDICTS = frozenset({"BYTE_IDENTICAL", "KEY_IDENTICAL", "DECLINED_IDENTICALLY"})

#: Suffix `ground_truth_harness.py` writes emitted profiles under.
ISF_SUFFIX = ".isf.json"

#: Suffix it writes a run record under, for EVERY image it attempted --
#: including the ones that declined and emitted no profile.  Enumerating from
#: this rather than from `ISF_SUFFIX` is what lets the gate account for a dump
#: that declines on both sides; keyed on profiles alone, such a dump is absent
#: from the report and indistinguishable from one that was never in the corpus.
RUN_SUFFIX = ".run.json"


def drop_path(document: Any, dotted: str) -> None:
    """Remove *dotted* from *document* in place; a missing path is not an error."""
    head, _, tail = dotted.partition(".")
    if not isinstance(document, dict) or head not in document:
        return
    if tail:
        drop_path(document[head], tail)
    else:
        del document[head]


def leaf_diffs(before: Any, after: Any, path: str = "") -> list[str]:
    """Every leaf where *before* and *after* disagree, named by dotted path."""
    if isinstance(before, dict) and isinstance(after, dict):
        found: list[str] = []
        for key in sorted(set(before) | set(after)):
            child = f"{path}.{key}" if path else key
            if key not in before:
                found.append(f"{child}: ABSENT -> {after[key]!r}")
            elif key not in after:
                found.append(f"{child}: {before[key]!r} -> ABSENT")
            else:
                found.extend(leaf_diffs(before[key], after[key], child))
        return found
    if isinstance(before, list) and isinstance(after, list):
        if len(before) != len(after):
            return [f"{path}: list length {len(before)} -> {len(after)}"]
        found = []
        for index, (left, right) in enumerate(zip(before, after, strict=True)):
            found.extend(leaf_diffs(left, right, f"{path}[{index}]"))
        return found
    return [] if before == after else [f"{path}: {before!r} -> {after!r}"]


def _section_report(before: dict[str, Any], after: dict[str, Any], section: str) -> dict[str, Any]:
    """Added, removed and changed members of one name-keyed section."""
    changed: list[str] = []
    for name in sorted(set(before) & set(after)):
        changed.extend(leaf_diffs(before[name], after[name], f"{section}.{name}"))
    # Truncated where it is STORED, not only where it is printed: a change
    # that shifts every address on a 100k-symbol kernel would otherwise hold
    # 100k strings per image and write them all into `--json`, and the print
    # path's own cap makes that blow-up invisible until the file is written.
    return {
        "added": sorted(set(after) - set(before)),
        "removed": sorted(set(before) - set(after)),
        "count_before": len(before),
        "count_after": len(after),
        "changed_leaf_count": len(changed),
        "changed_leaves": changed[:MAX_LEAVES_PRINTED],
    }


def compare_documents(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Every difference between two ISF documents, membership reported apart.

    Both arguments are mutated: the stripped keys are removed and the
    membership sections popped.  Callers pass freshly parsed documents.
    """
    for dotted in STRIPPED_PATHS:
        drop_path(before, dotted)
        drop_path(after, dotted)

    membership: dict[str, Any] = {}
    leaves: list[str] = []
    for section in MEMBERSHIP_SECTIONS:
        left, right = before.pop(section, None), after.pop(section, None)
        if not isinstance(left, dict) or not isinstance(right, dict):
            # A section that is absent on both sides is not a difference; one
            # that changed shape is, and saying so beats walking it blindly.
            if left != right:
                leaves.append(f"{section}: shape changed, {type(left)} -> {type(right)}")
            continue
        report = _section_report(left, right, section)
        if report["added"] or report["removed"] or report["changed_leaf_count"]:
            membership[section] = report
    leaves.extend(leaf_diffs(before, after))
    return {"membership": membership, "leaves": leaves}


def compare_image(image_id: str, baseline: Path, candidate: Path) -> dict[str, Any]:
    """One row: did this image's emitted profile change, and how."""
    before, after = baseline / f"{image_id}{ISF_SUFFIX}", candidate / f"{image_id}{ISF_SUFFIX}"
    baseline_present, candidate_present = before.exists(), after.exists()
    row: dict[str, Any] = {
        "image_id": image_id,
        "baseline_present": baseline_present,
        "candidate_present": candidate_present,
        "exit_before": _exit_code(baseline, image_id),
        "exit_after": _exit_code(candidate, image_id),
    }

    if not (baseline_present or candidate_present):
        # Declined on both sides.  Still a row, and still an assertion: the
        # exit codes must match.  stderr is deliberately NOT compared -- it
        # carries the scratch cache path, which differs between the two legs by
        # construction, so comparing it would fail every correctly-run gate.
        row["verdict"] = (
            "DECLINED_IDENTICALLY" if row["exit_before"] == row["exit_after"] else "EXIT_CHANGED"
        )
        return row

    if not (baseline_present and candidate_present):
        # A profile that appeared or vanished is the finding a key diff can
        # never reach, so it short-circuits before anything is parsed.
        row["verdict"] = "PRESENCE_CHANGED"
        return row

    if row["exit_before"] != row["exit_after"]:
        # Both wrote a profile but the cascade disagreed about whether it
        # succeeded.  That outranks any key diff.
        row["verdict"] = "EXIT_CHANGED"
        return row

    row["size_before"], row["size_after"] = before.stat().st_size, after.stat().st_size
    row["sha_before"], row["sha_after"] = sha256_file(before), sha256_file(after)
    if row["sha_before"] == row["sha_after"]:
        row["verdict"] = "BYTE_IDENTICAL"
        return row

    diff = compare_documents(json.loads(before.read_text()), json.loads(after.read_text()))
    row["membership"] = diff["membership"]
    row["leaf_count"] = len(diff["leaves"])
    row["leaves"] = diff["leaves"][:MAX_LEAVES_PRINTED]
    row["verdict"] = "DIFFERS" if diff["membership"] or diff["leaves"] else "KEY_IDENTICAL"
    return row


def image_ids(*directories: Path) -> list[str]:
    """Every image ATTEMPTED in any of *directories*, as a sorted union.

    Both suffixes, because a declining dump writes a run record and no profile.
    """
    found: set[str] = set()
    for directory in directories:
        for suffix in (ISF_SUFFIX, RUN_SUFFIX):
            found.update(p.name.removesuffix(suffix) for p in directory.glob(f"*{suffix}"))
    return sorted(found)


def _exit_code(directory: Path, image_id: str) -> int | None:
    """The cascade's exit code for *image_id*, or None when no record exists."""
    record = directory / f"{image_id}{RUN_SUFFIX}"
    if not record.exists():
        return None
    parsed = json.loads(record.read_text())
    code = parsed.get("exit_code")
    return code if isinstance(code, int) else None


def _print_row(row: dict[str, Any]) -> None:
    print(f"\n=== {row['image_id']}  [{row['verdict']}]")
    if row["verdict"] in ("PRESENCE_CHANGED", "EXIT_CHANGED", "DECLINED_IDENTICALLY"):
        print(
            f"    profile present: baseline={row['baseline_present']}"
            f" candidate={row['candidate_present']};"
            f" exit {row['exit_before']} -> {row['exit_after']}"
        )
        return
    delta = row["size_after"] - row["size_before"]
    print(f"    size {row['size_before']} -> {row['size_after']} ({delta:+d} bytes)")
    for section, report in row.get("membership", {}).items():
        print(
            f"    {section}: {report['count_before']} -> {report['count_after']}"
            f"  (+{len(report['added'])} / -{len(report['removed'])},"
            f" {report['changed_leaf_count']} changed leaves)"
        )
        for name in report["added"][:MAX_MEMBER_NAMES_PRINTED]:
            print(f"        ADDED   {name}")
        for name in report["removed"][:MAX_MEMBER_NAMES_PRINTED]:
            print(f"        REMOVED {name}")
        for leaf in report["changed_leaves"][:MAX_MEMBER_NAMES_PRINTED]:
            print(f"        CHANGED {leaf}")
    if row.get("leaf_count"):
        print(f"    {row['leaf_count']} differing leaves outside the membership sections:")
        for leaf in row["leaves"]:
            print(f"        {leaf}")


def tally_of(rows: list[dict[str, Any]]) -> dict[str, int]:
    """How many images landed on each verdict."""
    return Counter(str(row["verdict"]) for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two directories of emitted ISF profiles.")
    parser.add_argument("baseline", type=Path, help="directory of baseline <id>.isf.json")
    parser.add_argument("candidate", type=Path, help="directory of candidate <id>.isf.json")
    parser.add_argument("--json", type=Path, default=None, help="also write the rows here")
    args = parser.parse_args(argv)

    # `Path.glob` on a directory that does not exist returns empty rather than
    # raising, so a mistyped `--cache-dir` would otherwise walk an empty row
    # set and report a clean gate.  A gate is evidence only if it compared
    # something, so both conditions are refused before any verdict is printed.
    for role, directory in (("baseline", args.baseline), ("candidate", args.candidate)):
        if not directory.is_dir():
            print(f"{role} directory does not exist: {directory}", file=sys.stderr)
            return 2

    rows = [compare_image(i, args.baseline, args.candidate)
            for i in image_ids(args.baseline, args.candidate)]
    if not rows:
        print(
            f"no {ISF_SUFFIX} or {RUN_SUFFIX} files in either directory;"
            " nothing was compared",
            file=sys.stderr,
        )
        return 2
    for row in rows:
        _print_row(row)

    counts = tally_of(rows)
    print("\n--- summary ---")
    print(f"images compared: {len(rows)}")
    for verdict in sorted(counts):
        print(f"  {verdict}: {counts[verdict]}")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2))
        print(f"wrote {args.json}")
    # KEY_IDENTICAL is the ordinary pass: `metadata.producer.datetime` is
    # stripped, so two honest runs of one commit are almost never byte-equal.
    # Treating it as a failure is how a gate starts crying wolf.
    return 0 if set(counts) <= CLEAN_VERDICTS else 1


if __name__ == "__main__":
    sys.exit(main())
