"""Set-identity comparator for two ground-truth harness artifacts.

The gate roadmap task 4.4 mandates, stated as set identity rather than as a delta
count: a delta count is satisfied by a row *dropping out* of the scored set, which
is the one failure it must not miss.  So this asserts three things:

  1. the row SET is identical (both directions -- added rows and vanished rows),
  2. every member's numbers are identical, and
  3. `mem.raw` still declines with exit 2 and writes no ISF.

Provenance is stripped rather than compared.  `wall_seconds`, `timings`,
`stderr_tail`, `generated` and `commit` differ between any two runs by
construction, and `isf_path` differs whenever the two runs used different
`--cache-dir` values -- which the fresh-execution method requires, so comparing it
would fail every correctly-run gate.  `from_cache` is stripped from the comparison
but REPORTED separately, because it is the only field with the power to detect a
partial run: `merge_entries` folds the previous artifact's rows back in, so "25
rows" proves nothing on its own.

Usage:
    env/bin/python gate_compare.py BASELINE.json CANDIDATE.json
Exit 0 when the two agree, 1 otherwise.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

#: Fields that differ between two honest runs of the same code.  Compared to
#: nothing; each is here for a stated reason, not because it was noisy.
STRIPPED_RUN_FIELDS = frozenset(
    {
        "wall_seconds",  # wall clock, differs run to run
        "timings",       # per-stage wall clock, same
        "stderr_tail",   # carries paths and timing-dependent chatter
        "isf_path",      # differs whenever --cache-dir differs, which the gate requires
        "from_cache",    # reported separately; see module docstring
        "timed_out",     # a timeout is a failure the exit code already records
    }
)


#: Keys stripped wherever they appear, at any depth.  `pak_path` names the ISF the
#: row was scored from, so it necessarily differs whenever the two runs used
#: different `--cache-dir` values -- which the fresh-execution method REQUIRES.
#: Comparing it fails every correctly-run gate on a path, which is exactly the
#: kind of noise that trains a reader to wave a red gate through.
STRIPPED_ANYWHERE = frozenset({"pak_path"})


def _prune(value: Any) -> Any:
    """*value* with `STRIPPED_ANYWHERE` keys removed at every depth."""
    if isinstance(value, dict):
        return {
            k: _prune(v) for k, v in value.items() if k not in STRIPPED_ANYWHERE
        }
    if isinstance(value, list):
        return [_prune(v) for v in value]
    return value


def _strip(entry: dict[str, Any]) -> dict[str, Any]:
    """One image's entry with provenance removed, ready to compare."""
    pruned = {k: _prune(v) for k, v in entry.items() if k != "run"}
    run = entry.get("run") or {}
    pruned["run"] = {
        k: _prune(v) for k, v in run.items() if k not in STRIPPED_RUN_FIELDS
    }
    return pruned


def _by_id(artifact: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {e["image_id"]: e for e in artifact["images"]}


def _differing_paths(a: Any, b: Any, path: str = "") -> list[str]:
    """Every leaf where *a* and *b* disagree, named by its dotted path."""
    if isinstance(a, dict) and isinstance(b, dict):
        out: list[str] = []
        for key in sorted(set(a) | set(b)):
            if key not in a:
                out.append(f"{path}{key}: MISSING in baseline -> {b[key]!r}")
            elif key not in b:
                out.append(f"{path}{key}: {a[key]!r} -> MISSING in candidate")
            else:
                out.extend(_differing_paths(a[key], b[key], f"{path}{key}."))
        return out
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return [f"{path}: length {len(a)} -> {len(b)}"]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out.extend(_differing_paths(x, y, f"{path}[{i}]."))
        return out
    return [] if a == b else [f"{path.rstrip('.')}: {a!r} -> {b!r}"]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    baseline = json.loads(Path(argv[1]).read_text())
    candidate = json.loads(Path(argv[2]).read_text())

    base_rows, cand_rows = _by_id(baseline), _by_id(candidate)
    print(f"baseline  commit={baseline.get('commit')}  rows={len(base_rows)}")
    print(f"candidate commit={candidate.get('commit')}  rows={len(cand_rows)}")

    failures: list[str] = []

    # (0) Did the candidate actually execute?  A cached row re-derives nothing.
    cached = sorted(
        i for i, e in cand_rows.items() if (e.get("run") or {}).get("from_cache")
    )
    if cached:
        failures.append(
            f"{len(cached)} candidate rows came FROM CACHE, so they prove nothing: {cached}"
        )

    # (1) Set identity, both directions.
    vanished = sorted(set(base_rows) - set(cand_rows))
    added = sorted(set(cand_rows) - set(base_rows))
    if vanished:
        failures.append(f"rows VANISHED from the scored set: {vanished}")
    if added:
        failures.append(f"rows APPEARED in the scored set: {added}")

    # (2) Every shared member's numbers identical.
    for image_id in sorted(set(base_rows) & set(cand_rows)):
        diffs = _differing_paths(_strip(base_rows[image_id]), _strip(cand_rows[image_id]))
        if diffs:
            failures.append(f"{image_id}: {len(diffs)} differing field(s)")
            for line in diffs[:40]:
                failures.append(f"    {line}")
            if len(diffs) > 40:
                failures.append(f"    ... and {len(diffs) - 40} more")

    # (3) The negative control must still decline.
    windows = (cand_rows.get("mem_raw_windows") or {}).get("run") or {}
    if windows.get("exit_code") != 2:
        failures.append(f"mem_raw_windows exit_code is {windows.get('exit_code')}, expected 2")
    if windows.get("isf_written"):
        failures.append("mem_raw_windows WROTE an ISF; it must decline")

    if failures:
        print("\nGATE FAILED\n")
        print("\n".join(failures))
        return 1
    print(
        f"\nGATE PASSED: {len(cand_rows)} rows, set identity holds, "
        "every scored number identical, mem.raw still declines with exit 2 and no ISF."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
