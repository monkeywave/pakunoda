#!/usr/bin/env python3
"""Append or update a Stream C dump pair in experiments/dumps/manifest.json.

Invoked after experiments/dumps/acquire_dump.sh lands a new pair. Reads the
.meta.json written by the acquire script, maps its fields onto the manifest
schema, and writes the result back atomically.

Usage:
    python3 experiments/dumps/update_manifest.py \\
        --meta experiments/dumps/acquired/<name>.meta.json \\
        --stream-c-row C1a

If an entry with the same `id` already exists, it is replaced (useful for
re-running a dump after fixing a validation failure).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "experiments" / "dumps" / "manifest.json"


def load_meta(meta_path: Path) -> dict:
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.exit(f"failed to load {meta_path}: {exc}")


def meta_to_pair(meta: dict, stream_c_row: str) -> dict:
    """Project a .meta.json into the manifest pair schema."""
    vm_name = meta.get("vm_name", "unknown")
    kernel = meta.get("kernel_version", "unknown")
    # vm_name already includes the kernel suffix (acquire_dump.sh builds
    # it as `${DISTRO}_${KERNEL}`). Don't double-append.
    pair_id = vm_name if kernel and kernel in vm_name else f"{vm_name}_{kernel}"
    return {
        "id": pair_id,
        "stream_c_row": stream_c_row,
        "distro": meta.get("distro") or meta.get("vm_name", "unknown"),
        # `kernel_version` is what the acquisition REQUESTED via --kernel, and
        # it is what the artifacts are named for -- it is not evidence of what
        # ran. `kernel_version_detected` is `uname -r` read from the guest and
        # is the authoritative value. They disagree on rows acquired before
        # acquire_dump.sh gained its Stage 4c cross-check, which is how
        # opensuse-tumbleweed came to be filed under 6.14.0-1-default while
        # actually running 6.19.12-1-default. Never read `kernel_version` as
        # ground truth when a detected value is present.
        "kernel_version": kernel,
        "kernel_version_detected": meta.get("kernel_version_detected"),
        "architecture": meta.get("architecture", "unknown"),
        "acquisition_tool": meta.get("acquisition_tool", "unknown"),
        "dump_path": meta.get("dump_path"),
        "isf_path": meta.get("isf_path"),
        "meta_path": str(Path(meta["dump_path"]).with_suffix("")) + ".meta.json"
            if meta.get("dump_path") else None,
        "ps_at_dump_path": meta.get("ps_at_dump_path"),
        "dump_sha256": meta.get("dump_sha256"),
        # Carried so a truncated capture can never again be described as a
        # dump. `dump_size_bytes` was previously dropped here entirely, which
        # is part of why three short captures went unnoticed for months.
        "dump_size_bytes": meta.get("dump_size_bytes"),
        "dump_complete": meta.get("dump_complete"),
        "isf_sha256": meta.get("isf_sha256"),
        "ps_at_dump_sha256": meta.get("ps_at_dump_sha256"),
        "btf_available": meta.get("btf_available"),
        "ebpf_available": meta.get("ebpf_available"),
        "randstruct": meta.get("randstruct"),
        "kaslr": meta.get("kaslr"),
        "la57": meta.get("la57"),
        "vol3_pslist_validated": meta.get("vol3_pslist_validated"),
        "notes": meta.get("notes", ""),
    }


def upsert_pair(manifest: dict, pair: dict) -> str:
    """Insert or replace the pair by ``id``. Returns 'inserted' or 'updated'."""
    pairs = manifest.setdefault("pairs", [])
    for i, existing in enumerate(pairs):
        if existing.get("id") == pair["id"]:
            pairs[i] = pair
            return "updated"
    pairs.append(pair)
    return "inserted"


def atomic_write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meta", type=Path, required=True,
                        help="Path to the .meta.json written by acquire_dump.sh")
    parser.add_argument("--stream-c-row", required=True,
                        help="Roadmap row slug (e.g. C1a, C1b, ..., C1j)")
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH,
                        help=f"Manifest path (default: {MANIFEST_PATH})")
    args = parser.parse_args()

    if not args.meta.exists():
        sys.exit(f"meta file does not exist: {args.meta}")

    manifest = json.loads(args.manifest.read_text(encoding="utf-8")) \
        if args.manifest.exists() else {"schema_version": 1, "pairs": []}

    pair = meta_to_pair(load_meta(args.meta), args.stream_c_row)
    action = upsert_pair(manifest, pair)
    atomic_write_json(args.manifest, manifest)
    print(f"{action}: {pair['id']} (row {args.stream_c_row}) -> {args.manifest}")


if __name__ == "__main__":
    main()
