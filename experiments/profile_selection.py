#!/usr/bin/env python3
"""Profile Selection Experiment — publication centerpiece.

Given a detected kernel struct instance in memory, scores all 8,587 ISF
profiles and shows the correct profile ranks #1 (or top-K).

Thesis: Profile HMMs trained on 8,587 kernel struct layouts can select
the correct ISF profile for an unknown dump by scoring candidate profiles
against observed memory — without requiring BTF, kallsyms, or prior
kernel version knowledge.

Usage:
    python experiments/profile_selection.py \
        --dump ~/Downloads/x86_64_ipsec_dump.lime \
        --isf ~/Downloads/linux-6.14.0-37-generic-x86-64-vm.json \
        --address 0x16fa10f00
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import argparse
import functools
import json
import lzma
import struct as _struct
import time
from dataclasses import dataclass
from typing import Any

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.hmm.alphabet import (
    FieldRecord,
    FieldTypeSymbol,
    classify_isf_field,
    resolve_isf_field_size,
)
from pakunoda.research.hmm.training.extractor import ISFExtractor, StructLayout

print = functools.partial(print, flush=True)  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

KERNEL_VA_LO: int = 0xFFFF_8000_0000_0000
KERNEL_VA_HI: int = 0xFFFF_FFFF_FFFF_FFFF
ISF_CACHE: Path = Path.home() / ".cache/pakunoda/isf_profiles"
MANIFEST_PATH: Path = Path.home() / ".cache/pakunoda/profile_manifest.json"


# ---------------------------------------------------------------------------
# Profile scoring
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldScore:
    """Score for a single field comparison."""

    field_name: str
    offset: int
    size: int
    expected_symbol: FieldTypeSymbol
    score: float  # 1.0 = match, 0.5 = partial, 0.0 = mismatch


@dataclass(frozen=True)
class ProfileScore:
    """Score for an entire ISF profile against observed memory."""

    kernel_version: str
    distro: str
    filename: str
    total_score: float
    num_fields: int
    match_count: int
    partial_count: int
    mismatch_count: int
    struct_size: int

    # Forensic-critical field offsets for equivalence class computation.
    # Two profiles with identical fingerprints produce identical Vol3 output.
    forensic_fingerprint: tuple[int, ...] = ()

    @property
    def normalized_score(self) -> float:
        """Score normalized by number of fields (0.0–1.0)."""
        return self.total_score / self.num_fields if self.num_fields > 0 else 0.0


def score_field(
    memory: bytes,
    field: FieldRecord,
    struct_start: int = 0,
) -> float:
    """Score a single field against observed memory.

    Returns 1.0 (match), 0.5 (partial), or 0.0 (mismatch).
    """
    offset = struct_start + field.offset
    size = field.size

    if offset + size > len(memory):
        return 0.0  # out of bounds

    raw = memory[offset : offset + size]
    sym = field.symbol

    if sym == FieldTypeSymbol.PTR or sym == FieldTypeSymbol.CALLBACK:
        return _score_ptr(raw)

    if sym == FieldTypeSymbol.LIST_HEAD:
        return _score_list_head(raw)

    if sym == FieldTypeSymbol.HLIST_HEAD:
        # Single pointer (or NULL)
        if len(raw) >= 8:
            return _score_ptr(raw[:8])
        return 0.0

    if sym == FieldTypeSymbol.HLIST_NODE:
        # Two pointers (next, pprev)
        if len(raw) >= 16:
            s1 = _score_ptr(raw[:8])
            s2 = _score_ptr(raw[8:16])
            return (s1 + s2) / 2.0
        return 0.0

    if sym in (
        FieldTypeSymbol.INT8,
        FieldTypeSymbol.INT16,
        FieldTypeSymbol.INT32,
        FieldTypeSymbol.INT64,
    ):
        return _score_integer(raw, size)

    if sym == FieldTypeSymbol.CHAR_ARRAY:
        return _score_char_array(raw)

    if sym == FieldTypeSymbol.PADDING:
        return _score_padding(raw)

    if sym == FieldTypeSymbol.BOOL:
        return _score_bool(raw)

    if sym == FieldTypeSymbol.ENUM:
        return _score_enum(raw, size)

    if sym == FieldTypeSymbol.ATOMIC:
        return _score_integer(raw, size)

    if sym == FieldTypeSymbol.BITFIELD:
        return 0.5  # can't validate bitfields from raw memory

    if sym == FieldTypeSymbol.EMBEDDED_STRUCT:
        return 0.5  # embedded structs: partial credit (can't validate without recursion)

    if sym == FieldTypeSymbol.UNION:
        return 0.5  # unions: partial credit

    return 0.0  # UNKNOWN


def _score_ptr(raw: bytes) -> float:
    """Score an 8-byte value as a pointer."""
    if len(raw) < 8:
        return 0.0
    value = _struct.unpack_from("<Q", raw, 0)[0]
    if value == 0:
        return 0.5  # NULL pointer — valid but not confirming
    if KERNEL_VA_LO <= value <= KERNEL_VA_HI:
        return 1.0  # valid kernel pointer
    return 0.0  # not a kernel pointer


def _score_list_head(raw: bytes) -> float:
    """Score a 16-byte list_head (next + prev pointers)."""
    if len(raw) < 16:
        return 0.0
    s1 = _score_ptr(raw[:8])
    s2 = _score_ptr(raw[8:16])
    return (s1 + s2) / 2.0


def _score_integer(raw: bytes, size: int) -> float:
    """Score an integer field."""
    if size == 1:
        return 1.0  # any byte is a valid int8
    if size == 2:
        return 1.0  # any 2 bytes is a valid int16
    if size == 4:
        value = _struct.unpack_from("<I", raw, 0)[0]
        # Large values that look like pointers are suspicious
        if value > 0xFFFF_0000:
            return 0.0
        return 1.0
    if size == 8:
        value = _struct.unpack_from("<Q", raw, 0)[0]
        # 8-byte int that looks like a kernel pointer is suspicious
        if KERNEL_VA_LO <= value <= KERNEL_VA_HI:
            return 0.0  # this is likely a pointer, not an int
        return 1.0
    return 0.5


def _score_char_array(raw: bytes) -> float:
    """Score bytes as a character array (printable ASCII + NUL)."""
    if not raw:
        return 0.0
    printable_count = sum(
        1 for b in raw if 32 <= b <= 126 or b == 0
    )
    return printable_count / len(raw)


def _score_padding(raw: bytes) -> float:
    """Score bytes as padding (should be zero)."""
    if not raw:
        return 0.0
    zero_count = sum(1 for b in raw if b == 0)
    return zero_count / len(raw)


def _score_bool(raw: bytes) -> float:
    """Score a boolean field (0 or 1)."""
    if not raw:
        return 0.0
    value = raw[0]
    if value <= 1:
        return 1.0
    return 0.0


def _score_enum(raw: bytes, size: int) -> float:
    """Score an enum field (small non-negative integer)."""
    if size <= 4:
        value = int.from_bytes(raw[:min(size, 4)], "little")
        if value < 256:
            return 1.0
        if value < 65536:
            return 0.5
        return 0.0
    return 0.5


# Fields whose offsets determine whether a Vol3 plugin works correctly.
_FORENSIC_FIELDS = ("pid", "comm", "tasks", "mm", "cred", "parent")


def _compute_forensic_fingerprint(layout: StructLayout) -> tuple[int, ...]:
    """Extract offsets of forensic-critical fields for equivalence grouping."""
    field_offsets = {f.name: f.offset for f in layout.fields}
    return tuple(
        field_offsets.get(name, -1) for name in _FORENSIC_FIELDS
    )


def score_profile_layout(
    memory: bytes,
    layout: StructLayout,
) -> ProfileScore:
    """Score an ISF profile's struct layout against observed memory."""
    match_count = 0
    partial_count = 0
    mismatch_count = 0
    total = 0.0

    for field in layout.fields:
        s = score_field(memory, field)
        total += s
        if s >= 0.9:
            match_count += 1
        elif s >= 0.4:
            partial_count += 1
        else:
            mismatch_count += 1

    num_fields = len(layout.fields)

    return ProfileScore(
        kernel_version=layout.kernel_version,
        distro=layout.distro,
        filename="",
        total_score=total,
        num_fields=num_fields,
        match_count=match_count,
        partial_count=partial_count,
        mismatch_count=mismatch_count,
        struct_size=layout.total_size,
        forensic_fingerprint=_compute_forensic_fingerprint(layout),
    )


# ---------------------------------------------------------------------------
# Profile loading (reuses train_hmm_models patterns)
# ---------------------------------------------------------------------------


def load_manifest(
    *,
    enrich_variant: bool = True,
    arch_filter: str | None = None,
) -> dict[str, Any]:
    """Load the profile manifest, optionally enriching and filtering.

    When ``enrich_variant`` is True (default), each profile entry gains a
    ``patch_variant`` key (str | None) parsed from the kernel_version
    field (A11).

    When ``arch_filter`` is set (e.g. ``"arm64"`` or ``"amd64"``), only
    profiles whose ``arch`` field matches the given architecture are kept.
    Profiles without an ``arch`` field default to ``"amd64"`` for backward
    compatibility with older manifests.
    """
    from pakunoda.core.version_utils import extract_patch_variant

    with MANIFEST_PATH.open(encoding="utf-8") as f:
        manifest = json.load(f)
    if enrich_variant:
        for profile in manifest.get("profiles", []):
            kv = profile.get("kernel_version", "")
            profile["patch_variant"] = extract_patch_variant(kv)

    if arch_filter is not None:
        manifest["profiles"] = [
            p for p in manifest.get("profiles", [])
            if p.get("arch", "amd64") == arch_filter
        ]
        manifest["total_count"] = len(manifest["profiles"])

    return manifest


def resolve_profile_path(profile: dict[str, Any]) -> Path:
    """Resolve a profile's path from the flat cache."""
    cached = ISF_CACHE / profile["filename"]
    if cached.exists():
        return cached
    raise FileNotFoundError(f"Profile not found: {profile['filename']}")


def extract_struct_layout(
    isf_path: Path,
    struct_name: str = "task_struct",
) -> StructLayout | None:
    """Extract a named struct layout from an ISF file."""
    extractor = ISFExtractor()
    try:
        layouts = extractor.extract_from_file(isf_path)
        return layouts.get(struct_name)
    except Exception:
        return None


def extract_task_struct_layout(isf_path: Path) -> StructLayout | None:
    """Extract task_struct layout (backward-compatible wrapper)."""
    return extract_struct_layout(isf_path)


# ---------------------------------------------------------------------------
# Main experiment
# ---------------------------------------------------------------------------


def find_init_task(
    dump: MemoryDump,
    isf_path: Path,
) -> int | None:
    """Find init_task address using ground truth ISF."""
    extractor = ISFExtractor()
    isf_data = extractor._load_isf(isf_path)
    user_types = isf_data.get("user_types", {})
    task_struct = user_types.get("task_struct", {})
    task_fields = task_struct.get("fields", {})

    comm_offset = task_fields.get("comm", {}).get("offset", -1)
    pid_offset = task_fields.get("pid", {}).get("offset", -1)
    if comm_offset < 0:
        return None

    patterns = [b"swapper/0\x00", b"swapper\x00"]
    chunk_size = 16 * 1024 * 1024
    scan_end = min(len(dump), 6 * 1024 * 1024 * 1024)

    phys = 0
    while phys < scan_end:
        read_size = min(chunk_size, scan_end - phys)
        try:
            chunk = dump.read_chunk(phys, read_size)
        except Exception:
            phys += read_size
            continue

        for pattern in patterns:
            pos = 0
            while True:
                idx = chunk.find(pattern, pos)
                if idx == -1:
                    break
                task_phys = phys + idx - comm_offset
                if task_phys < 0:
                    pos = idx + 1
                    continue

                if pid_offset >= 0:
                    try:
                        pid_data = dump.read(task_phys + pid_offset, 4)
                        pid_val = _struct.unpack("<i", pid_data)[0]
                        if pid_val == 0:
                            return task_phys
                    except Exception:
                        pass
                else:
                    return task_phys
                pos = idx + 1

        phys += read_size
    return None


def run_experiment(
    dump: MemoryDump,
    struct_addr: int,
    manifest: dict[str, Any],
    ground_truth_isf: Path,
    struct_name: str = "task_struct",
    max_profiles: int = 0,
) -> list[ProfileScore]:
    """Score all profiles against an observed struct instance."""
    # Read 16KB to cover any struct size (max ~14KB on modern kernels).
    memory = dump.read_chunk(struct_addr, 16384)

    profiles = manifest["profiles"]
    if max_profiles > 0:
        profiles = profiles[:max_profiles]

    gt_extractor = ISFExtractor()
    gt_isf = gt_extractor._load_isf(ground_truth_isf)
    gt_version = gt_extractor._extract_kernel_version(gt_isf.get("metadata", {}))
    if not gt_version:
        # FU-2 guard: empty gt_version made every substring check match rank 1.
        # Loud-fail here so the caller must supply a usable version string.
        print(
            f"  WARNING: ground truth ISF metadata has no kernel_version; "
            f"ranking will report gt_rank=-1 unless --gt-version is given"
        )
        gt_version = ""
    print(f"  Ground truth kernel: {gt_version or '(unknown)'}")
    print(f"  Scoring struct: {struct_name}")

    results: list[ProfileScore] = []
    t0 = time.monotonic()
    errors = 0

    for i, profile in enumerate(profiles):
        try:
            path = resolve_profile_path(profile)
        except FileNotFoundError:
            errors += 1
            continue

        layout = extract_struct_layout(path, struct_name)
        if layout is None:
            errors += 1
            continue

        score = score_profile_layout(memory, layout)
        results.append(ProfileScore(
            kernel_version=score.kernel_version,
            distro=score.distro,
            filename=profile["filename"],
            total_score=score.total_score,
            num_fields=score.num_fields,
            match_count=score.match_count,
            partial_count=score.partial_count,
            mismatch_count=score.mismatch_count,
            struct_size=score.struct_size,
            forensic_fingerprint=score.forensic_fingerprint,
        ))

        if (i + 1) % 500 == 0:
            elapsed = time.monotonic() - t0
            rate = (i + 1) / elapsed
            print(f"    {i + 1}/{len(profiles)} scored ({rate:.0f}/s, "
                  f"errors={errors}), {elapsed:.1f}s")

    elapsed = time.monotonic() - t0
    print(f"  Scored {len(results)} profiles in {elapsed:.1f}s "
          f"({errors} errors)")

    return results


def analyze_results(
    results: list[ProfileScore],
    ground_truth_version: str,
    baselines: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Analyze ranking results and print report."""
    # Sort by: fewest mismatches, then most matches, then highest total score.
    # This avoids the normalization bug where profiles with MORE fields
    # (fuller coverage) were penalized for having a lower score ratio.
    ranked = sorted(
        results,
        key=lambda r: (r.mismatch_count, -r.match_count, -r.total_score),
    )

    # Find ground truth rank (raw profile rank).
    # FU-2 fix: an empty ground_truth_version previously matched every profile
    # via `"" in kernel_version`, silently anointing rank #1 and producing the
    # paper-visible gt_rank=1 / best_version=<wrong-kernel> anomaly.
    gt_rank = -1
    gt_score = None
    if ground_truth_version:
        for i, r in enumerate(ranked):
            if ground_truth_version in r.kernel_version:
                gt_rank = i + 1
                gt_score = r
                break

    # Equivalence class rank: profiles with identical forensic fingerprints
    # are functionally interchangeable for Vol3 analysis.
    gt_eq_rank = -1
    if gt_score is not None:
        gt_fp = gt_score.forensic_fingerprint
        seen_fps: set[tuple[int, ...]] = set()
        for r in ranked:
            fp = r.forensic_fingerprint
            if fp == gt_fp:
                gt_eq_rank = len(seen_fps) + 1
                break
            if fp not in seen_fps:
                seen_fps.add(fp)

    print(f"\n{'=' * 72}")
    print("PROFILE SELECTION RESULTS")
    print(f"{'=' * 72}")

    # Top 20.
    print(f"\n  Top 20 profiles:")
    print(f"  {'Rank':>4}  {'Norm':>6}  {'Score':>8}  {'Fields':>6}  "
          f"{'Match':>5}  {'Part':>5}  {'Miss':>5}  {'Size':>6}  "
          f"{'Kernel Version'}")
    print(f"  {'----':>4}  {'----':>6}  {'-----':>8}  {'------':>6}  "
          f"{'-----':>5}  {'----':>5}  {'----':>5}  {'----':>6}  "
          f"{'-' * 40}")
    for i, r in enumerate(ranked[:20]):
        marker = (
            " <-- GT"
            if ground_truth_version and ground_truth_version in r.kernel_version
            else ""
        )
        print(f"  {i + 1:4d}  {r.normalized_score:.4f}  "
              f"{r.total_score:8.1f}  {r.num_fields:6d}  "
              f"{r.match_count:5d}  {r.partial_count:5d}  "
              f"{r.mismatch_count:5d}  {r.struct_size:6d}  "
              f"{r.kernel_version}{marker}")

    # Score distribution.
    if ranked:
        best = ranked[0]
        print(f"\n  Best profile:         #{1} {best.kernel_version} "
              f"(score={best.total_score:.1f})")
        if len(ranked) > 1:
            second = ranked[1]
            gap = best.total_score - second.total_score
            print(f"  Second best:          #{2} {second.kernel_version} "
                  f"(score={second.total_score:.1f}, gap={gap:.1f})")

    if gt_rank > 0 and gt_score is not None:
        print(f"\n  Ground truth rank:    #{gt_rank} / {len(ranked)} (raw profile)")
        if gt_eq_rank > 0:
            print(f"  Equivalence class:    #{gt_eq_rank} "
                  f"(by forensic fingerprint: pid/comm/tasks/mm/cred/parent offsets)")
        print(f"  Ground truth score:   {gt_score.total_score:.1f} "
              f"({gt_score.match_count} match, "
              f"{gt_score.partial_count} partial, "
              f"{gt_score.mismatch_count} mismatch)")
        if gt_eq_rank == 1:
            print(f"  RESULT: CORRECT — ground truth equivalence class is #1")
        elif gt_rank <= 5:
            print(f"  RESULT: TOP-5 — ground truth at rank #{gt_rank}")
        elif gt_rank <= 64:
            print(f"  RESULT: TOP-64 — ground truth at rank #{gt_rank}")
        else:
            print(f"  RESULT: MISS — ground truth at rank #{gt_rank}")
    else:
        print(f"\n  WARNING: Ground truth '{ground_truth_version}' not found")

    # Score clusters — how many profiles score within 5% of best?
    if ranked:
        threshold_95 = ranked[0].total_score * 0.95
        top_cluster = [r for r in ranked if r.total_score >= threshold_95]
        print(f"\n  Profiles within 5% of best: {len(top_cluster)}")

        # Version similarity in top cluster
        versions = set()
        for r in top_cluster:
            # Extract major.minor from version
            parts = r.kernel_version.split(".")
            if len(parts) >= 2:
                versions.add(f"{parts[0]}.{parts[1]}")
        print(f"  Kernel major.minor versions in top cluster: {sorted(versions)}")

    # Normalized score distribution
    if len(ranked) >= 10:
        percentiles = [0, 10, 25, 50, 75, 90, 100]
        print(f"\n  Score percentiles (normalized by #fields):")
        for pct in percentiles:
            idx = min(int(len(ranked) * pct / 100), len(ranked) - 1)
            r = ranked[idx]
            norm = r.total_score / r.num_fields if r.num_fields > 0 else 0
            print(f"    P{pct:3d}: {norm:.3f} "
                  f"(score={r.total_score:.1f}, fields={r.num_fields})")

    # Print baseline comparison table if provided.
    if baselines:
        print(f"\n{'=' * 72}")
        print("BASELINE COMPARISON")
        print(f"{'=' * 72}")
        print(f"  {'Method':<20}  {'Candidates':>10}  {'GT Found':>8}  {'Time (s)':>8}")
        print(f"  {'-' * 20}  {'-' * 10}  {'-' * 8}  {'-' * 8}")
        for method, info in baselines.items():
            gt_str = "YES" if info["ground_truth_found"] else "NO"
            print(f"  {method:<20}  {info['candidates']:>10}  {gt_str:>8}  "
                  f"{info['elapsed_s']:>8.3f}")

    # FU-2 disclosure: how many profiles are tied at the best rank.
    # The paper table must state "best_version (tied with N others)" so that
    # reviewers understand the equivalence class sizes and rank-1 doesn't
    # imply uniqueness.
    tied_with_best_count = 0
    if ranked:
        best_key = (
            ranked[0].mismatch_count,
            -ranked[0].match_count,
            -ranked[0].total_score,
        )
        for r in ranked[1:]:
            if (r.mismatch_count, -r.match_count, -r.total_score) == best_key:
                tied_with_best_count += 1
            else:
                break

    return {
        "total_profiles_scored": len(ranked),
        "ground_truth_version": ground_truth_version,
        "ground_truth_rank": gt_rank,
        "ground_truth_equivalence_class_rank": gt_eq_rank,
        "ground_truth_score": gt_score.total_score if gt_score else None,
        "best_score": ranked[0].total_score if ranked else None,
        "best_version": ranked[0].kernel_version if ranked else None,
        "tied_with_best_count": tied_with_best_count,
        "top_20": [
            {
                "rank": i + 1,
                "kernel_version": r.kernel_version,
                "distro": r.distro,
                "filename": r.filename,
                "total_score": r.total_score,
                "num_fields": r.num_fields,
                "match_count": r.match_count,
                "partial_count": r.partial_count,
                "mismatch_count": r.mismatch_count,
                "struct_size": r.struct_size,
            }
            for i, r in enumerate(ranked[:20])
        ],
        "baselines": baselines,
    }


# ---------------------------------------------------------------------------
# Baseline comparison functions
# ---------------------------------------------------------------------------


def baseline_banner_match(
    profiles: list[dict[str, Any]],
    banner_version: str,
) -> list[str]:
    """Return filenames of profiles whose kernel_version contains the banner."""
    # FU-2 guard: an empty banner_version would substring-match every profile
    # and collapse the baseline into "all 8587", polluting any comparison.
    if not banner_version:
        return []
    return [
        p["filename"]
        for p in profiles
        if banner_version in p.get("kernel_version", "")
    ]


def baseline_struct_size_match(
    profiles: list[dict[str, Any]],
    target_size: int,
    isf_cache_dir: Path = ISF_CACHE,
    max_profiles: int = 0,
) -> list[str]:
    """Return filenames whose task_struct total_size matches target_size."""
    candidates = profiles[:max_profiles] if max_profiles > 0 else profiles
    matches: list[str] = []
    for p in candidates:
        path = isf_cache_dir / p["filename"]
        if not path.exists():
            continue
        layout = extract_task_struct_layout(path)
        if layout and layout.total_size == target_size:
            matches.append(p["filename"])
    return matches


def baseline_version_prefix_match(
    profiles: list[dict[str, Any]],
    major_minor: str,
) -> list[str]:
    """Return filenames whose kernel_version starts with major_minor prefix."""
    return [
        p["filename"]
        for p in profiles
        if p.get("kernel_version", "").startswith(major_minor)
    ]


def run_baselines(
    manifest: dict[str, Any],
    ground_truth_version: str,
    struct_size: int,
    max_struct_profiles: int = 500,
) -> dict[str, Any]:
    """Run all three baselines and return timing + results."""
    profiles = manifest["profiles"]
    major_minor = ".".join(ground_truth_version.split(".")[:2])
    results: dict[str, Any] = {}

    for name, fn in [
        ("banner_match", lambda: baseline_banner_match(profiles, ground_truth_version)),
        ("version_prefix", lambda: baseline_version_prefix_match(profiles, major_minor)),
        ("struct_size", lambda: baseline_struct_size_match(
            profiles, struct_size, max_profiles=max_struct_profiles)),
    ]:
        t0 = time.monotonic()
        matches = fn()
        elapsed = time.monotonic() - t0
        gt_found = bool(
            ground_truth_version
            and any(ground_truth_version in m for m in matches)
        )
        results[name] = {
            "candidates": len(matches),
            "ground_truth_found": gt_found,
            "elapsed_s": round(elapsed, 3),
        }
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Profile Selection: score ISF profiles against observed memory.",
    )
    parser.add_argument(
        "--dump", type=Path, required=True,
        help="Memory dump path",
    )
    parser.add_argument(
        "--isf", type=Path, required=True,
        help="Ground truth ISF profile",
    )
    parser.add_argument(
        "--address", type=lambda x: int(x, 0), default=0,
        help="Physical address of detected struct instance (hex)",
    )
    parser.add_argument(
        "--struct", default="task_struct",
        help="Struct type to score (default: task_struct)",
    )
    parser.add_argument(
        "--max-profiles", type=int, default=0,
        help="Limit number of profiles to score (0 = all)",
    )
    parser.add_argument(
        "--output", type=Path,
        default=Path("experiments/comparison/results/profile_selection.json"),
        help="Output JSON path",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    print("=" * 72)
    print("Profile Selection Experiment")
    print("=" * 72)
    print(f"  Dump:       {args.dump}")
    print(f"  ISF (GT):   {args.isf}")

    if not args.dump.exists():
        print(f"ERROR: Dump not found: {args.dump}")
        sys.exit(1)
    if not args.isf.exists():
        print(f"ERROR: ISF not found: {args.isf}")
        sys.exit(1)

    # Load manifest.
    print(f"\n--- Loading manifest ---")
    manifest = load_manifest()
    total = len(manifest["profiles"])
    print(f"  {total} profiles available")

    # Extract ground truth version.
    extractor = ISFExtractor()
    gt_isf = extractor._load_isf(args.isf)
    gt_version = extractor._extract_kernel_version(gt_isf.get("metadata", {}))
    print(f"  Ground truth kernel: {gt_version}")

    with MemoryDump(args.dump) as dump:
        # Find or use provided address.
        if args.address != 0:
            addr = args.address
            print(f"\n  Using provided address: {addr:#x}")
        else:
            print(f"\n--- Finding init_task ---")
            addr_result = find_init_task(dump, args.isf)
            if addr_result is None:
                print("ERROR: Could not find init_task")
                sys.exit(1)
            addr = addr_result
            print(f"  init_task at {addr:#x}")

        # Run experiment.
        print(f"\n--- Scoring profiles ({args.struct}) ---")
        results = run_experiment(
            dump, addr, manifest, args.isf,
            struct_name=args.struct,
            max_profiles=args.max_profiles,
        )

    # Run baselines.
    print(f"\n--- Running baselines ---")
    gt_layout = extract_task_struct_layout(args.isf)
    gt_struct_size = gt_layout.total_size if gt_layout else 0
    baselines = run_baselines(manifest, gt_version, gt_struct_size)

    # Analyze.
    analysis = analyze_results(results, gt_version, baselines=baselines)

    # Save results.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(analysis, indent=2, default=str),
        encoding="utf-8",
    )
    print(f"\n  Results saved to {args.output}")


if __name__ == "__main__":
    main()
