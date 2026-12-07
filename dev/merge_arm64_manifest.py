#!/usr/bin/env python3
"""Merge the ARM64 harvest manifest into the donor profile cache manifest.

The donor cache at ``~/.cache/pakunoda/profile_manifest.json`` predates the
2026-04 Stream-H ARM64 harvest, so the profile selector could never offer an
ARM64 donor: every one of its 8,588 entries is x86-only. This tool (the N6
wiring) appends the harvest entries from
``experiments/profiles/arm64/manifest.json`` to the cache manifest so the
selector sees them through its normal load path. Entries keep their absolute
``isf_path`` -- the selector loads that path directly when present -- so no
multi-gigabyte profile copy into the cache directory is needed.

The merge is idempotent (dedup by ``filename``), refuses to add entries whose
``isf_path`` no longer exists on disk (a dangling entry would poison donor
selection much later, far from the cause), and writes atomically with a
one-per-run ``.bak`` of the previous cache manifest.

Usage:
    python experiments/merge_arm64_manifest.py
    python experiments/merge_arm64_manifest.py --dry-run
    python experiments/merge_arm64_manifest.py --source other/manifest.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.arch.registry import canonical_arch_name  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_SOURCE = PROJECT_ROOT / "experiments" / "profiles" / "arm64" / "manifest.json"
DEFAULT_CACHE_MANIFEST = Path.home() / ".cache" / "pakunoda" / "profile_manifest.json"

#: Fields the profile selector cannot rank, identify, or load an entry without.
REQUIRED_FIELDS = ("filename", "kernel_version", "banner", "isf_path")

#: Optional fields copied through verbatim when the harvest entry has them.
CARRIED_FIELDS = ("distro", "release", "variant")

#: Skip buckets ``normalize_entry`` sorts rejected entries into, matching the
#: `MergeReport` lists they feed. A missing ISF file is reported apart from a
#: malformed entry because the fixes differ: re-run the harvest vs. fix the
#: manifest.
SKIP_INVALID = "invalid"
SKIP_MISSING_FILE = "missing_file"


class ManifestError(Exception):
    """A manifest file that cannot be read or is not manifest-shaped."""


@dataclass
class MergeReport:
    """Outcome of one merge pass, for the summary and for tests."""

    skipped_invalid: list[str] = field(default_factory=list)
    skipped_missing_file: list[str] = field(default_factory=list)
    skipped_duplicate: list[str] = field(default_factory=list)
    appended: list[dict[str, Any]] = field(default_factory=list)

    @property
    def source_total(self) -> int:
        """Every source entry lands in exactly one bucket."""
        return (
            len(self.skipped_invalid)
            + len(self.skipped_missing_file)
            + len(self.skipped_duplicate)
            + len(self.appended)
        )


def load_manifest(path: Path) -> dict[str, Any]:
    """Load a manifest document, requiring the ``{"profiles": [...]}`` shape.

    A bare list is a hard error rather than a supported shape: the selector's
    ``_load_manifest_profiles`` reads ``manifest.get("profiles", [])`` and
    would crash on a bare list, so round-tripping one would preserve a shape
    the only consumer cannot read.
    """
    try:
        with path.open(encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ManifestError(f"cannot read manifest {path}: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("profiles"), list):
        raise ManifestError(
            f"manifest {path} is not {{\"profiles\": [...]}}-shaped; "
            f"the profile selector cannot read any other shape"
        )
    return raw


def normalize_entry(
    entry: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Reshape a harvest entry into the selector's manifest vocabulary.

    Returns ``(normalized, None, None)`` on success, or ``(None, bucket,
    reason)`` -- bucket one of `SKIP_INVALID` / `SKIP_MISSING_FILE` -- when
    the entry must be skipped. Skipping beats guessing: an entry missing a
    required field or pointing at a vanished ISF file would fail silently
    inside the selector, long after this merge ran.
    """
    missing = [f for f in REQUIRED_FIELDS if not entry.get(f)]
    if missing:
        return None, SKIP_INVALID, f"missing required field(s): {', '.join(missing)}"

    isf_path = Path(str(entry["isf_path"])).expanduser()
    if not isf_path.is_file():
        return None, SKIP_MISSING_FILE, f"isf_path does not exist: {isf_path}"

    # Canonical spelling only (e.g. "aarch64" for a declared "arm64"), so the
    # merged manifest speaks one vocabulary. Every real harvest entry declares
    # arch; an absent or unrecognized one is skipped, not guessed at.
    arch = canonical_arch_name(str(entry.get("arch") or ""))
    if arch is None:
        return None, SKIP_INVALID, "arch missing or unrecognized"

    normalized: dict[str, Any] = {
        "banner": entry["banner"],
        "kernel_version": entry["kernel_version"],
        "arch": arch,
        "isf_path": str(isf_path),
        "filename": entry["filename"],
    }
    for key in CARRIED_FIELDS:
        if entry.get(key) is not None:
            normalized[key] = entry[key]
    return normalized, None, None


def merge_profiles(
    source_profiles: list[dict[str, Any]],
    cache_profiles: list[dict[str, Any]],
) -> MergeReport:
    """Decide which source entries survive into the cache manifest.

    Dedup is by ``filename`` -- the one field both manifests are guaranteed to
    share -- against the cache and within the source itself (first wins), which
    is what makes a second run of this tool a no-op.
    """
    report = MergeReport()
    seen: set[str] = {
        str(p.get("filename")) for p in cache_profiles if p.get("filename")
    }
    for entry in source_profiles:
        normalized, bucket, reason = normalize_entry(entry)
        label = str(entry.get("filename") or entry.get("isf_path") or "<unnamed>")
        if normalized is None:
            target = (
                report.skipped_missing_file
                if bucket == SKIP_MISSING_FILE
                else report.skipped_invalid
            )
            target.append(f"{label}: {reason}")
            continue
        if normalized["filename"] in seen:
            report.skipped_duplicate.append(label)
            continue
        seen.add(normalized["filename"])
        report.appended.append(normalized)
    return report


def write_manifest_atomic(path: Path, document: Any) -> None:
    """Write the manifest via a same-directory tmp file and ``os.replace``.

    Same directory matters: ``os.replace`` is only atomic within one
    filesystem, and a reader (the selector) must never observe a
    half-written cache manifest.
    """
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2)  # indent=2 matches the harvest side
            f.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _refreshed_subsets(subsets: Any, profile_count: int) -> Any:
    """``subsets`` with ``full`` re-extended over every merged index.

    The harvest defines ``full`` as ``list(range(len(profiles)))``
    (``harvest_profiles.build_manifest``), so an append must extend it or
    every appended donor is silently excluded from anything that samples by
    subset -- which is how the first ARM64 merge left 168 donors outside
    ``full``. ``tiny`` and ``medium`` are deliberately left alone: they are
    curated samples of the original corpus, not "all indices", and re-drawing
    them here would silently change what the benchmarks measure. Same
    per-key discipline as the ``total_count`` refresh: a ``subsets`` block
    without ``full`` (or not dict-shaped) passes through untouched.
    """
    if not isinstance(subsets, dict) or "full" not in subsets:
        return subsets
    refreshed = dict(subsets)
    refreshed["full"] = list(range(profile_count))
    return refreshed


def _refreshed_stats(stats: Any, profiles: list[dict[str, Any]]) -> Any:
    """``stats`` recomputed over the merged list, already-present keys only.

    ``by_distro`` counts profiles per ``distro`` label (sorted by label) and
    ``unique_versions`` counts distinct non-empty ``kernel_version`` strings --
    close to ``harvest_profiles._compute_stats`` but deliberately not identical:
    the harvest files an unlabelled profile under a ``""`` key, and this tool
    leaves it uncounted rather than invent one (moot on real corpus entries,
    which all carry a label). Any other stats key -- the harvest-side
    ``version_range``, ``by_major_version`` -- is preserved as-is, and goes
    STALE after a merge. Those are derivable from ``kernel_version`` in
    principle; they are left untouched only because the harvest's version-parse
    helpers are not importable here (this is a standalone stdlib script), not
    because they are undefinable. A reader must not trust ``version_range``
    after an ARM64 merge until a harvest re-run rebuilds it.
    """
    if not isinstance(stats, dict):
        return stats
    refreshed = dict(stats)
    if "by_distro" in refreshed:
        counts = Counter(str(p["distro"]) for p in profiles if p.get("distro"))
        refreshed["by_distro"] = dict(sorted(counts.items()))
    if "unique_versions" in refreshed:
        refreshed["unique_versions"] = len(
            {str(p["kernel_version"]) for p in profiles if p.get("kernel_version")}
        )
    return refreshed


def updated_document(raw_cache: Any, merged_profiles: list[dict[str, Any]]) -> Any:
    """Cache document with the merged profile list, original shape kept.

    A dict manifest keeps every sibling top-level key; the derived figures
    among them -- ``total_count``, ``subsets["full"]``, ``stats`` -- are
    refreshed when present, because each is a claim about the profile list
    this function just replaced (see `_refreshed_subsets` and
    `_refreshed_stats` for what "refreshed" means per key). A bare-list
    manifest stays a bare list -- a defensive branch, not a supported input
    shape: ``load_manifest`` rejects that shape, so ``main`` can never reach
    it, and it is kept only for a direct caller.
    """
    if not isinstance(raw_cache, dict):
        return merged_profiles
    document = dict(raw_cache)
    document["profiles"] = merged_profiles
    if "total_count" in document:
        document["total_count"] = len(merged_profiles)
    if "subsets" in document:
        document["subsets"] = _refreshed_subsets(
            document["subsets"], len(merged_profiles)
        )
    if "stats" in document:
        document["stats"] = _refreshed_stats(document["stats"], merged_profiles)
    return document


def print_report(report: MergeReport, final_total: int, dry_run: bool) -> None:
    """Human-readable per-file skip lines plus the closing summary."""
    for line in report.skipped_invalid:
        print(f"SKIP (invalid)    {line}")
    for line in report.skipped_missing_file:
        print(f"SKIP (missing)    {line}")
    for line in report.skipped_duplicate:
        print(f"SKIP (duplicate)  {line}")
    for entry in report.appended:
        print(f"APPEND            {entry['filename']}")
    verb = "would append" if dry_run else "appended"
    print(
        f"source entries: {report.source_total} | "
        f"skipped missing-file: {len(report.skipped_missing_file)} | "
        f"skipped duplicate: {len(report.skipped_duplicate)} | "
        f"skipped invalid: {len(report.skipped_invalid)} | "
        f"{verb}: {len(report.appended)} | "
        f"final total: {final_total}"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """CLI surface. Defaults target the real harvest and cache manifests."""
    parser = argparse.ArgumentParser(
        description="Merge ARM64 harvest manifest entries into the donor cache manifest."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=DEFAULT_SOURCE,
        help="Harvest manifest to merge from (default: %(default)s)",
    )
    parser.add_argument(
        "--cache-manifest",
        type=Path,
        default=DEFAULT_CACHE_MANIFEST,
        help="Donor cache manifest to merge into (default: %(default)s)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change without writing anything",
    )
    parser.add_argument(
        "--backup",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write <cache-manifest>.bak before overwriting (default: on)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Merge, report, and write -- returning a process exit code."""
    args = parse_args(argv)
    try:
        source_document = load_manifest(args.source)
        raw_cache = load_manifest(args.cache_manifest)
    except ManifestError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    # ``load_manifest`` has already proved both documents carry a ``profiles``
    # list, so these lookups need no second validation.
    source_profiles: list[dict[str, Any]] = source_document["profiles"]
    cache_profiles: list[dict[str, Any]] = raw_cache["profiles"]

    report = merge_profiles(source_profiles, cache_profiles)
    merged = cache_profiles + report.appended
    print_report(report, final_total=len(merged), dry_run=args.dry_run)

    # Write when the document actually changes, not merely when a profile was
    # appended: a prior run (or an earlier tool version) can leave the derived
    # figures -- ``total_count``, ``subsets["full"]``, ``stats`` -- stale
    # against the profile list, and this heals them on the next run without a
    # separate normalize command. A fully consistent manifest still short-
    # circuits to a true no-op, so the tool stays idempotent and its identity
    # stays "append" rather than "normalize".
    document = updated_document(raw_cache, merged)
    if args.dry_run or document == raw_cache:
        return 0
    if args.backup:
        backup_path = args.cache_manifest.with_suffix(
            args.cache_manifest.suffix + ".bak"
        )
        backup_path.write_bytes(args.cache_manifest.read_bytes())
    write_manifest_atomic(args.cache_manifest, document)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
