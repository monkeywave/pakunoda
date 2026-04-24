#!/usr/bin/env python3
"""Index ISF profiles from volatility3-symbols and create subsampled tiers.

Walks a cloned volatility3-symbols repository looking for *.json.xz files,
filters for amd64/x86_64, and produces a manifest JSON with three subsampled
tiers (tiny/medium/full) suitable for Profile HMM training.

Usage:
    python experiments/harvest_profiles.py
    python experiments/harvest_profiles.py --repo-dir /path/to/symbols --arch-filter arm64
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Path setup for importing from src/
# ---------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.research.hmm.training.extractor import ISFExtractor

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_REPO_DIR = Path.home() / ".cache" / "pakunoda" / "volatility3-symbols"
DEFAULT_OUTPUT = Path.home() / ".cache" / "pakunoda" / "profile_manifest.json"

AMD64_ARCH_NAMES = frozenset({"amd64", "x86_64"})
ARM64_ARCH_NAMES = frozenset({"arm64", "aarch64"})

TINY_SIZE = 20
MEDIUM_SIZE = 200

# Regex: extract first version-like segment from a filename after the distro prefix.
# Matches patterns like 5.4.0-52-generic, 6.1.0, 3.10.0-1160.el7
_FILENAME_VERSION_RE = re.compile(
    r"^[A-Za-z]+_"  # distro prefix + underscore
    r"(\d+\.\d+\.\d+[^\s_]*)"  # version (digits.digits.digits + optional suffix)
)

# Major version: leading digit(s) before the first dot
_MAJOR_VERSION_RE = re.compile(r"^(\d+)\.")

# ---------------------------------------------------------------------------
# Profile record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProfileRecord:
    """Metadata for a single ISF profile."""

    distro: str
    kernel_version: str
    arch: str
    filename: str
    path: str


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------


def _parse_version_tuple(version: str) -> tuple[int, ...]:
    """Convert a version string to a sortable tuple of ints.

    Only numeric components are kept: '5.4.0-52-generic' -> (5, 4, 0, 52).
    """
    parts = re.split(r"[.\-]+", version)
    result: list[int] = []
    for part in parts:
        digits = re.match(r"^(\d+)", part)
        if digits:
            result.append(int(digits.group(1)))
        else:
            break
    return tuple(result) if result else (0,)


def _extract_major_version(version: str) -> str:
    """Return the major version number as a string (e.g. '5' from '5.4.0')."""
    match = _MAJOR_VERSION_RE.match(version)
    return match.group(1) if match else "0"


def _extract_version_from_filename(filename: str) -> str:
    """Extract kernel version from ISF filename.

    Example: 'Ubuntu_5.4.0-52-generic_5.4.0-52.58_amd64.json.xz' -> '5.4.0-52-generic'
    """
    match = _FILENAME_VERSION_RE.match(filename)
    return match.group(1) if match else ""


def _extract_version_from_path(path: Path) -> str:
    """Extract kernel version from path components.

    Example: Ubuntu/amd64/5.4.0/52/... -> '5.4.0'
    """
    parts = path.parts
    for part in parts:
        if re.match(r"^\d+\.\d+\.\d+$", part):
            return part
    return ""


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def discover_profiles(
    repo_dir: Path,
    arch_filter: str,
) -> list[ProfileRecord]:
    """Walk repo_dir and collect matching ISF profile metadata."""
    if arch_filter in AMD64_ARCH_NAMES:
        arch_names: frozenset[str] | set[str] = AMD64_ARCH_NAMES
    elif arch_filter in ARM64_ARCH_NAMES:
        arch_names = ARM64_ARCH_NAMES
    else:
        arch_names = {arch_filter}
    profiles: list[ProfileRecord] = []

    if not repo_dir.is_dir():
        logger.error("Repository directory does not exist: %s", repo_dir)
        return profiles

    for xz_path in repo_dir.rglob("*.json.xz"):
        relative = xz_path.relative_to(repo_dir)
        parts = relative.parts

        # Determine distro (first path component)
        if len(parts) < 2:
            continue
        distro = parts[0]

        # Check architecture in path components
        arch_in_path = _find_arch_in_path(parts, arch_names)
        if arch_in_path is None:
            continue

        # Extract kernel version (prefer filename, fall back to path)
        kernel_version = _extract_version_from_filename(xz_path.name)
        if not kernel_version:
            kernel_version = _extract_version_from_path(xz_path)

        profiles.append(ProfileRecord(
            distro=distro,
            kernel_version=kernel_version,
            arch=arch_in_path,
            filename=xz_path.name,
            path=str(xz_path),
        ))

    # Deterministic ordering by version then filename
    profiles.sort(key=lambda p: (_parse_version_tuple(p.kernel_version), p.filename))
    return profiles


def _normalize_arch(raw_arch: str) -> str:
    """Normalize an architecture string to a canonical name.

    Maps x86_64 -> amd64, aarch64 -> arm64, and passes through others.
    """
    if raw_arch in AMD64_ARCH_NAMES:
        return "amd64"
    if raw_arch in ARM64_ARCH_NAMES:
        return "arm64"
    return raw_arch


def _find_arch_in_path(
    parts: tuple[str, ...],
    arch_names: frozenset[str] | set[str],
) -> str | None:
    """Return the normalized arch string if found in path components."""
    for part in parts:
        if part in arch_names:
            return _normalize_arch(part)
    return None


# ---------------------------------------------------------------------------
# Subsampling
# ---------------------------------------------------------------------------


def _subsample_evenly(count: int, total: int) -> list[int]:
    """Pick `count` evenly spaced indices from range(total)."""
    if total <= count:
        return list(range(total))
    step = total / count
    return [int(i * step) for i in range(count)]


def _build_tiny_subset(profiles: list[ProfileRecord], size: int) -> list[int]:
    """Evenly spaced indices across the full sorted profile list."""
    return _subsample_evenly(size, len(profiles))


def _build_medium_subset(profiles: list[ProfileRecord], size: int) -> list[int]:
    """Stratified sampling: group by major version, ensure all distros appear."""
    if len(profiles) <= size:
        return list(range(len(profiles)))

    # Group indices by major version
    major_groups: dict[str, list[int]] = defaultdict(list)
    for idx, profile in enumerate(profiles):
        major = _extract_major_version(profile.kernel_version)
        major_groups[major].append(idx)

    # Allocate budget proportionally to group size
    selected: set[int] = set()
    budget_per_group = _allocate_budget(major_groups, size)

    for major, budget in budget_per_group.items():
        group_indices = major_groups[major]
        picked = _subsample_evenly(budget, len(group_indices))
        for pick in picked:
            selected.add(group_indices[pick])

    # Ensure every distro is represented
    distros_present = {profiles[i].distro for i in selected}
    all_distros = {p.distro for p in profiles}
    missing_distros = all_distros - distros_present

    for distro in missing_distros:
        for idx, profile in enumerate(profiles):
            if profile.distro == distro and idx not in selected:
                selected.add(idx)
                break

    return sorted(selected)


def _allocate_budget(
    groups: dict[str, list[int]],
    total_budget: int,
) -> dict[str, int]:
    """Proportionally allocate budget across groups, ensuring at least 1 each."""
    total_items = sum(len(v) for v in groups.values())
    result: dict[str, int] = {}
    remaining = total_budget

    for key, items in groups.items():
        share = max(1, round(len(items) / total_items * total_budget))
        result[key] = min(share, remaining, len(items))
        remaining -= result[key]
        if remaining <= 0:
            break

    return result


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def _compute_stats(profiles: list[ProfileRecord]) -> dict[str, Any]:
    """Compute summary statistics over the profile list."""
    by_distro: dict[str, int] = defaultdict(int)
    by_major: dict[str, int] = defaultdict(int)
    unique_versions: set[str] = set()

    for profile in profiles:
        by_distro[profile.distro] += 1
        major = _extract_major_version(profile.kernel_version)
        by_major[major] += 1
        if profile.kernel_version:
            unique_versions.add(profile.kernel_version)

    sorted_versions = sorted(unique_versions, key=_parse_version_tuple)
    version_range = (
        [sorted_versions[0], sorted_versions[-1]] if sorted_versions else []
    )

    return {
        "by_distro": dict(sorted(by_distro.items())),
        "by_major_version": dict(sorted(by_major.items())),
        "version_range": version_range,
        "unique_versions": len(unique_versions),
    }


# ---------------------------------------------------------------------------
# Manifest building
# ---------------------------------------------------------------------------


def build_manifest(
    profiles: list[ProfileRecord],
    arch_filter: str,
) -> dict[str, Any]:
    """Build the complete manifest dictionary.

    Emits both ``architectures`` (list of canonical arch names found in
    profiles) and ``arch_filter`` (the filter string used during discovery)
    for backward compatibility.
    """
    tiny_indices = _build_tiny_subset(profiles, TINY_SIZE)
    medium_indices = _build_medium_subset(profiles, MEDIUM_SIZE)
    full_indices = list(range(len(profiles)))

    # Collect the set of canonical architectures present in the profiles.
    architectures = sorted({p.arch for p in profiles})

    return {
        "total_count": len(profiles),
        "arch_filter": arch_filter,  # backward compat
        "architectures": architectures,
        "profiles": [asdict(p) for p in profiles],
        "subsets": {
            "tiny": tiny_indices,
            "medium": medium_indices,
            "full": full_indices,
        },
        "stats": _compute_stats(profiles),
    }


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def _verify_sample(profiles: list[ProfileRecord], indices: list[int]) -> None:
    """Spot-check a few profiles from the tiny set using ISFExtractor."""
    if not indices:
        print("\n[verify] No profiles to verify.")
        return

    sample_size = min(5, len(indices))
    sample_indices = random.sample(indices, sample_size)
    extractor = ISFExtractor()

    print(f"\n[verify] Spot-checking {sample_size} profiles from tiny set...")
    for idx in sample_indices:
        profile = profiles[idx]
        path = Path(profile.path)
        if not path.exists():
            print(f"  SKIP  {profile.filename} (file not found)")
            continue
        try:
            layouts = extractor.extract_from_file(path)
            task_fields = len(layouts["task_struct"].fields) if "task_struct" in layouts else 0
            struct_count = len(layouts)
            print(
                f"  OK    {profile.filename}: "
                f"{struct_count} structs extracted, "
                f"task_struct has {task_fields} fields"
            )
        except Exception as exc:
            print(f"  FAIL  {profile.filename}: {exc}")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def _print_summary(manifest: dict[str, Any]) -> None:
    """Print human-readable statistics to stdout."""
    stats = manifest["stats"]
    subsets = manifest["subsets"]

    print("=" * 60)
    print(f"Profile Manifest Summary (arch={manifest['arch_filter']})")
    print("=" * 60)
    print(f"  Total profiles:    {manifest['total_count']}")
    print(f"  Unique versions:   {stats['unique_versions']}")
    if stats["version_range"]:
        print(f"  Version range:     {stats['version_range'][0]} .. {stats['version_range'][1]}")
    print(f"  Tiny subset:       {len(subsets['tiny'])} profiles")
    print(f"  Medium subset:     {len(subsets['medium'])} profiles")
    print(f"  Full subset:       {len(subsets['full'])} profiles")
    print()
    print("  Profiles by distro:")
    for distro, count in sorted(stats["by_distro"].items()):
        print(f"    {distro:20s} {count:>5d}")
    print()
    print("  Profiles by major kernel version:")
    for major, count in sorted(stats["by_major_version"].items(), key=lambda x: int(x[0])):
        print(f"    {major:>3s}.x  {count:>5d}")
    print("=" * 60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Index ISF profiles and create subsampled tiers for HMM training.",
    )
    parser.add_argument(
        "--repo-dir",
        type=Path,
        default=DEFAULT_REPO_DIR,
        help=f"Path to cloned volatility3-symbols repository (default: {DEFAULT_REPO_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Output manifest JSON path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--arch-filter",
        type=str,
        default="amd64",
        help="Architecture to filter for (default: amd64)",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip the ISFExtractor spot-check verification step",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Entry point: discover profiles, build manifest, write output."""
    args = parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    repo_dir: Path = args.repo_dir.expanduser().resolve()
    output_path: Path = args.output.expanduser().resolve()

    if not repo_dir.is_dir():
        print(f"Error: repository directory not found: {repo_dir}", file=sys.stderr)
        sys.exit(1)

    # Discover
    print(f"Scanning {repo_dir} for *.json.xz profiles (arch={args.arch_filter})...")
    profiles = discover_profiles(repo_dir, args.arch_filter)

    if not profiles:
        print("No matching profiles found.", file=sys.stderr)
        sys.exit(1)

    # Build manifest
    manifest = build_manifest(profiles, args.arch_filter)

    # Write output
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Manifest written to {output_path}")

    # Report
    _print_summary(manifest)

    # Verify
    if not args.skip_verify:
        tiny_indices = manifest["subsets"]["tiny"]
        _verify_sample(profiles, tiny_indices)


if __name__ == "__main__":
    main()
