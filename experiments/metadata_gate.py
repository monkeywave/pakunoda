"""Compare two harness caches' `--json` run results, ignoring only wall-clock noise.

`isf_bytes_gate.py` compares the emitted ISF documents; this gate covers what the ISF
does not carry: `metadata` (provenance, refusals, forced-recovery cross-checks),
`warnings`, `errors`, `plugin_readiness` and the counts in each `<id>.stdout.json`.
Run-to-run noise is ignored: `timings`, any key ending in `seconds` or named
`timings` inside `metadata`, `output_path` (reduced to its file name), and dict key
order, which for some metadata dicts follows set iteration and therefore the
per-process string hash seed. Key-order changes are reported as INFO.

Usage: metadata_gate.py BASELINE_DIR CANDIDATE_DIR [--only IMAGE_ID ...]
Exit status 0 when every image compares identical, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

MAX_REPORTED = 25


def _without_timings(value: Any) -> Any:
    """*value* with every wall-clock entry removed, recursively."""
    if isinstance(value, dict):
        return {
            key: _without_timings(item)
            for key, item in value.items()
            if not (isinstance(key, str) and (key == "timings" or key.endswith("seconds")))
        }
    if isinstance(value, list):
        return [_without_timings(item) for item in value]
    return value


def normalised(result: dict[str, Any]) -> dict[str, Any]:
    """The run result with the run-to-run noise removed."""
    kept = _without_timings(result)
    if kept.get("output_path"):
        kept["output_path"] = Path(kept["output_path"]).name
    return kept


def differences(old: Any, new: Any, path: str = "") -> list[str]:
    """Human-readable paths where *old* and *new* differ."""
    if type(old) is not type(new):
        return [f"{path or '/'}: type {type(old).__name__} -> {type(new).__name__}"]
    if isinstance(old, dict):
        found = []
        for key in sorted(old.keys() | new.keys(), key=str):
            child = f"{path}/{key}"
            if key not in new:
                found.append(f"{child}: removed")
            elif key not in old:
                found.append(f"{child}: added")
            else:
                found += differences(old[key], new[key], child)
        if list(old) != list(new) and not found:
            found.append(f"INFO {path or '/'}: key order changed")
        return found
    if isinstance(old, list):
        if len(old) != len(new):
            return [f"{path}: length {len(old)} -> {len(new)}"]
        return [
            d
            for i, (a, b) in enumerate(zip(old, new, strict=True))
            for d in differences(a, b, f"{path}[{i}]")
        ]
    return [] if old == new else [f"{path}: {str(old)[:100]!r} -> {str(new)[:100]!r}"]


def image_ids(directory: Path) -> set[str]:
    """Image ids that have a `--json` result in *directory*."""
    return {path.name.removesuffix(".stdout.json") for path in directory.glob("*.stdout.json")}


def compare(baseline: Path, candidate: Path, only: set[str]) -> int:
    """Print a per-image verdict and return the exit status."""
    ids = (
        (image_ids(baseline) | image_ids(candidate)) & only
        if only
        else (image_ids(baseline) | image_ids(candidate))
    )
    failed = False
    for image in sorted(ids):
        old_path = baseline / f"{image}.stdout.json"
        new_path = candidate / f"{image}.stdout.json"
        if not old_path.exists() or not new_path.exists():
            print(f"MISSING   {image}")
            failed = True
            continue
        old = normalised(json.loads(old_path.read_text()))
        new = normalised(json.loads(new_path.read_text()))
        found = differences(old, new)
        real = [line for line in found if not line.startswith("INFO ")]
        print(f"{'IDENTICAL' if not real else 'DIFFERENT'} {image}")
        for line in found[:MAX_REPORTED]:
            print(f"    {line}")
        failed |= bool(real)
    return 1 if failed or not ids else 0


def main(argv: list[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--only", action="append", default=[], metavar="IMAGE_ID")
    args = parser.parse_args(argv)
    return compare(args.baseline, args.candidate, set(args.only))


if __name__ == "__main__":
    sys.exit(main())
