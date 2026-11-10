"""Version phylogenetics: BTF struct field sets against nearby-version profiles.

With a directory of ISF profiles, the profiles nearest the target kernel by a
weighted version distance are loaded and each key struct's BTF field-name set
is scored by Jaccard similarity against its best match. Without profiles, only
each key struct's BTF size is checked against a plausible range, and the
confidence is capped at 0.5.
"""

from __future__ import annotations

import json
import logging
import lzma
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.core.version_utils import parse_kernel_version_full
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.research.base import (
    ResearchAlgorithmBase,
    ResearchMode,
    ResearchResult,
)

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Key structs for phylogenetic validation
# ---------------------------------------------------------------------------

KEY_STRUCTS: tuple[str, ...] = (
    "task_struct",
    "mm_struct",
    "cred",
    "file",
    "dentry",
    "module",
)

# ---------------------------------------------------------------------------
# Plausible key-struct sizes in bytes, struct_name -> (min_size, max_size), for
# 64-bit and 32-bit kernels; the 64-bit ranges span x86_64 kernels 3.10 to 6.14.
# Used only when no profile database is available.
# ---------------------------------------------------------------------------

KNOWN_SIZE_RANGES_64: dict[str, tuple[int, int]] = {
    "task_struct": (4096, 16384),
    "mm_struct": (512, 2048),
    "cred": (128, 256),
    "file": (192, 384),
    "dentry": (128, 256),
    "module": (256, 2048),
}

KNOWN_SIZE_RANGES_32: dict[str, tuple[int, int]] = {
    "task_struct": (2048, 8192),
    "mm_struct": (256, 1024),
    "cred": (64, 160),
    "file": (96, 256),
    "dentry": (96, 192),
    "module": (128, 1024),
}


# ---------------------------------------------------------------------------
# Profile entry (lightweight)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProfileEntry:
    """Lightweight representation of a single ISF profile's struct data."""

    kernel_version: str
    version_tuple: tuple[int, int, int]
    struct_fields: dict[str, frozenset[str]]  # struct_name -> field names
    struct_sizes: dict[str, int]  # struct_name -> total size


# ---------------------------------------------------------------------------
# Pure functions for Jaccard and version distance
# ---------------------------------------------------------------------------


def jaccard_similarity(set_a: frozenset[str], set_b: frozenset[str]) -> float:
    """|A ∩ B| / |A ∪ B| of two field-name sets; 0.0 when both are empty."""
    if not set_a and not set_b:
        return 0.0
    intersection = len(set_a & set_b)
    union = len(set_a | set_b)
    return intersection / union if union > 0 else 0.0


def version_distance(
    v1: tuple[int, int, int],
    v2: tuple[int, int, int],
) -> float:
    """Weighted distance between two kernel versions: 1000 per major, 10 per minor, 1 per patch.

    Struct layouts change more across major and minor releases than across patches.
    """
    return abs(v1[0] - v2[0]) * 1000 + abs(v1[1] - v2[1]) * 10 + abs(v1[2] - v2[2])


def find_nearest_profiles(
    target: tuple[int, int, int],
    profiles: list[ProfileEntry],
    max_results: int = 5,
) -> list[ProfileEntry]:
    """Up to *max_results* profiles in ascending version distance from *target*."""
    if not profiles:
        return []
    ranked = sorted(profiles, key=lambda p: version_distance(target, p.version_tuple))
    return ranked[:max_results]


# ---------------------------------------------------------------------------
# Profile database loader
# ---------------------------------------------------------------------------


def load_profile_entries(
    db_path: Path,
    target_structs: tuple[str, ...] = KEY_STRUCTS,
) -> list[ProfileEntry]:
    """Profile entries for the ``*.json`` and ``*.json.xz`` ISFs directly in *db_path*.

    Only the version and the target structs' field names and sizes are kept;
    unreadable files and files with no version or no target struct are skipped.
    """
    entries: list[ProfileEntry] = []
    patterns = ("*.json", "*.json.xz")
    paths: list[Path] = []
    for pattern in patterns:
        paths.extend(db_path.glob(pattern))

    for path in paths:
        entry = _load_single_profile(path, target_structs)
        if entry is not None:
            entries.append(entry)

    logger.info("Loaded %d profile entries from %s", len(entries), db_path)
    return entries


def _load_single_profile(
    path: Path,
    target_structs: tuple[str, ...],
) -> ProfileEntry | None:
    """ProfileEntry for one ISF file, or None if unusable.

    The full ISF dict is dropped once the version and user_types are taken.
    """
    full_isf = _read_isf(path)
    if full_isf is None:
        return None
    kernel_version = _extract_version_from_isf(full_isf)
    user_types: dict[str, Any] = full_isf.get("user_types", {})
    del full_isf
    if not kernel_version:
        return None
    version_tuple = parse_kernel_version_full(kernel_version)
    struct_fields, struct_sizes = _target_struct_layouts(user_types, target_structs)
    if not struct_fields:
        return None
    return ProfileEntry(
        kernel_version=kernel_version,
        version_tuple=version_tuple,
        struct_fields=struct_fields,
        struct_sizes=struct_sizes,
    )


def _read_isf(path: Path) -> dict[str, Any] | None:
    """Read and parse an ISF file (``.xz`` is decompressed); None if unreadable.

    The raw bytes are released as soon as they are parsed, since an ISF can
    run to tens of megabytes.
    """
    try:
        raw: bytes = (
            lzma.decompress(path.read_bytes()) if path.suffix == ".xz" else path.read_bytes()
        )
        full_isf: dict[str, Any] = json.loads(raw)
        del raw
    except (OSError, json.JSONDecodeError, lzma.LZMAError):
        logger.debug("Skipping unreadable profile: %s", path)
        return None
    return full_isf


def _target_struct_layouts(
    user_types: dict[str, Any],
    target_structs: tuple[str, ...],
) -> tuple[dict[str, frozenset[str]], dict[str, int]]:
    """Return field-name sets and sizes of the target structs present in an ISF."""
    struct_fields: dict[str, frozenset[str]] = {}
    struct_sizes: dict[str, int] = {}
    for sname in target_structs:
        sdef = user_types.get(sname)
        if sdef is None:
            continue
        fields = sdef.get("fields", {})
        struct_fields[sname] = frozenset(fields.keys())
        struct_sizes[sname] = sdef.get("size", 0)
    return struct_fields, struct_sizes


def _extract_version_from_isf(isf: dict[str, Any]) -> str:
    """Kernel release from the ISF's ``metadata.linux.banner``, or ""."""
    metadata = isf.get("metadata", {})
    linux = metadata.get("linux")
    if isinstance(linux, dict):
        banner = str(linux.get("banner", ""))
        import re

        match = re.search(r"Linux version (\S+)", banner)
        if match:
            return match.group(1)
    return ""


# ---------------------------------------------------------------------------
# BTF field extraction helper
# ---------------------------------------------------------------------------


def extract_btf_struct_fields(
    btf_table: BTFTypeTable,
    struct_name: str,
) -> frozenset[str] | None:
    """Named member names of the first BTF struct called *struct_name*, or None."""
    matches: list[BTFType] = btf_table.get_by_name(struct_name)
    structs = [t for t in matches if t.kind == BTFKind.STRUCT]
    if not structs:
        return None
    target = structs[0]
    return frozenset(m.name for m in target.members if m.name)


def extract_btf_struct_size(
    btf_table: BTFTypeTable,
    struct_name: str,
) -> int | None:
    """Size in bytes of the first BTF struct called *struct_name*, or None."""
    matches: list[BTFType] = btf_table.get_by_name(struct_name)
    structs = [t for t in matches if t.kind == BTFKind.STRUCT]
    if not structs:
        return None
    return structs[0].size


# ---------------------------------------------------------------------------
# Per-struct validation result
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StructValidation:
    """Validation result for a single struct."""

    struct_name: str
    btf_field_count: int
    btf_size: int
    nearest_version: str | None
    jaccard_score: float | None
    expected_fields: tuple[str, ...]  # fields present in both BTF and nearest
    novel_fields: tuple[str, ...]  # fields in BTF but not in nearest profile
    missing_fields: tuple[str, ...]  # fields in nearest profile but not in BTF
    size_in_range: bool  # whether BTF size falls in known range

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict for validation_report."""
        return {
            "struct_name": self.struct_name,
            "btf_field_count": self.btf_field_count,
            "btf_size": self.btf_size,
            "nearest_version": self.nearest_version,
            "jaccard_score": self.jaccard_score,
            "expected_fields": list(self.expected_fields),
            "novel_fields": list(self.novel_fields),
            "missing_fields": list(self.missing_fields),
            "size_in_range": self.size_in_range,
        }


# ---------------------------------------------------------------------------
# Phylogenetics algorithm
# ---------------------------------------------------------------------------


class Phylogenetics(ResearchAlgorithmBase):
    """Scores BTF key-struct field sets against the nearest-version ISF profiles.

    Falls back to size-range checks when no profile database is found.
    """

    @property
    def name(self) -> str:
        return "phylogenetics"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def description(self) -> str:
        return "Version phylogenetics using profile database"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        """Validate key structs against nearest profiles (or size ranges).

        Returns early when there is no kernel version or BTF table.
        """
        start = time.monotonic()
        if context.kernel_version is None:
            return [self._no_data_result("kernel_version is None")]
        if context.btf_table is None:
            return [self._no_data_result("btf_table is None")]

        version_tuple = parse_kernel_version_full(context.kernel_version)
        pointer_size = context.arch.pointer_size if hasattr(context, "arch") else 8
        size_ranges = KNOWN_SIZE_RANGES_64 if pointer_size == 8 else KNOWN_SIZE_RANGES_32
        profiles = self._load_profiles(context)
        nearest = find_nearest_profiles(version_tuple, profiles) if profiles else []
        validations = self._validate_key_structs(context.btf_table, nearest, size_ranges)
        elapsed = time.monotonic() - start
        return [self._build_result(validations, nearest, elapsed, bool(profiles))]

    def _validate_key_structs(
        self,
        btf_table: BTFTypeTable,
        nearest: list[ProfileEntry],
        size_ranges: dict[str, tuple[int, int]],
    ) -> list[StructValidation]:
        """Validate each of KEY_STRUCTS that is present in the BTF table."""
        validations: list[StructValidation] = []
        for struct_name in KEY_STRUCTS:
            validation = self._validate_struct(
                btf_table,
                struct_name,
                nearest,
                size_ranges,
            )
            if validation is not None:
                validations.append(validation)
        return validations

    # ------------------------------------------------------------------ #
    # Profile loading
    # ------------------------------------------------------------------ #

    def _load_profiles(self, context: ResearchContext) -> list[ProfileEntry]:
        """Profile entries from the resolved database directory, or [] if none."""
        db_path = self._resolve_db_path(context)
        if db_path is not None and db_path.is_dir():
            return load_profile_entries(db_path)
        return []

    def _resolve_db_path(self, context: ResearchContext) -> Path | None:
        """``config.profile_db_path``, else the first existing well-known directory, or None."""
        config = context.config
        if hasattr(config, "profile_db_path") and config.profile_db_path:
            candidate = Path(config.profile_db_path)
            if candidate.is_dir():
                return candidate
        # Well-known paths
        well_known = [
            Path.home() / ".pakunoda" / "profiles",
            Path("/usr/share/pakunoda/profiles"),
        ]
        for p in well_known:
            if p.is_dir():
                return p
        return None

    # ------------------------------------------------------------------ #
    # Per-struct validation
    # ------------------------------------------------------------------ #

    def _validate_struct(
        self,
        btf_table: BTFTypeTable,
        struct_name: str,
        nearest_profiles: list[ProfileEntry],
        size_ranges: dict[str, tuple[int, int]],
    ) -> StructValidation | None:
        """Size and field-set check of one struct, or None when BTF lacks it."""
        btf_fields = extract_btf_struct_fields(btf_table, struct_name)
        if btf_fields is None:
            return None
        btf_size = extract_btf_struct_size(btf_table, struct_name) or 0
        size_in_range = _size_in_range(size_ranges.get(struct_name), btf_size)
        nearest_version, jaccard, expected, novel, missing = self._profile_comparison(
            btf_fields, struct_name, nearest_profiles
        )
        return StructValidation(
            struct_name=struct_name,
            btf_field_count=len(btf_fields),
            btf_size=btf_size,
            nearest_version=nearest_version,
            jaccard_score=jaccard,
            expected_fields=expected,
            novel_fields=novel,
            missing_fields=missing,
            size_in_range=size_in_range,
        )

    def _profile_comparison(
        self,
        btf_fields: frozenset[str],
        struct_name: str,
        nearest_profiles: list[ProfileEntry],
    ) -> tuple[str | None, float | None, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        """Compare BTF fields with the best-matching profile.

        Returns ``(nearest_version, jaccard, expected, novel, missing)``;
        all empty/None when no profile carries the struct.
        """
        if not nearest_profiles:
            return None, None, (), (), ()
        best_profile, best_jaccard = self._best_match_for_struct(
            btf_fields,
            struct_name,
            nearest_profiles,
        )
        if best_profile is None:
            return None, None, (), (), ()
        profile_fields = best_profile.struct_fields.get(struct_name, frozenset())
        return (
            best_profile.kernel_version,
            best_jaccard,
            tuple(sorted(btf_fields & profile_fields)),
            tuple(sorted(btf_fields - profile_fields)),
            tuple(sorted(profile_fields - btf_fields)),
        )

    def _best_match_for_struct(
        self,
        btf_fields: frozenset[str],
        struct_name: str,
        profiles: list[ProfileEntry],
    ) -> tuple[ProfileEntry | None, float]:
        """Profile with the highest Jaccard score for *struct_name*, first on ties."""
        best_profile: ProfileEntry | None = None
        best_score = -1.0

        for profile in profiles:
            profile_fields = profile.struct_fields.get(struct_name)
            if profile_fields is None:
                continue
            score = jaccard_similarity(btf_fields, profile_fields)
            if score > best_score:
                best_score = score
                best_profile = profile

        return best_profile, best_score if best_profile is not None else 0.0

    # ------------------------------------------------------------------ #
    # Result building
    # ------------------------------------------------------------------ #

    def _build_result(
        self,
        validations: list[StructValidation],
        nearest: list[ProfileEntry],
        elapsed: float,
        has_profiles: bool,
    ) -> ResearchResult:
        """Build the final ResearchResult from per-struct validations."""
        if not validations:
            return ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no key structs found in BTF",),
                elapsed_seconds=elapsed,
            )

        confidence = self._compute_confidence(validations, has_profiles)
        evidence = self._build_evidence(validations, has_profiles)
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            validation_report=_validation_report(validations, nearest, has_profiles),
            elapsed_seconds=elapsed,
        )

    def _compute_confidence(
        self,
        validations: list[StructValidation],
        has_profiles: bool,
    ) -> float:
        """Overall confidence from the per-struct validations.

        With profiles it is ``0.85 * mean Jaccard + 0.05`` (0.1 when no struct
        was found in any profile); without, half the fraction of in-range sizes.
        """
        if has_profiles:
            scored = [v for v in validations if v.jaccard_score is not None]
            if not scored:
                return 0.1
            avg_jaccard = sum(s for v in scored if (s := v.jaccard_score) is not None) / len(scored)
            return min(1.0, avg_jaccard * 0.85 + 0.05)
        else:
            in_range = sum(1 for v in validations if v.size_in_range)
            ratio = in_range / len(validations) if validations else 0.0
            # A size check alone is weak evidence, so it never exceeds 0.5.
            return min(0.5, ratio * 0.5)

    def _build_evidence(
        self,
        validations: list[StructValidation],
        has_profiles: bool,
    ) -> list[str]:
        """Build human-readable evidence strings."""
        evidence: list[str] = []
        if has_profiles:
            for v in validations:
                if v.jaccard_score is not None:
                    evidence.append(
                        f"{v.struct_name}: Jaccard={v.jaccard_score:.3f} "
                        f"vs {v.nearest_version} "
                        f"({v.btf_field_count} fields, "
                        f"{len(v.novel_fields)} novel, "
                        f"{len(v.missing_fields)} missing)"
                    )
        else:
            evidence.append("no profile database — size validation only")
            for v in validations:
                status = "in range" if v.size_in_range else "OUT OF RANGE"
                evidence.append(f"{v.struct_name}: size={v.btf_size} [{status}]")
        return evidence

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    def _no_data_result(self, reason: str) -> ResearchResult:
        """Return a zero-confidence result for missing prerequisites."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=(f"skipped: {reason}",),
            warnings=[f"{self.name} requires kernel_version and btf_table"],
        )


def _validation_report(
    validations: list[StructValidation],
    nearest: list[ProfileEntry],
    has_profiles: bool,
) -> dict[str, Any]:
    """Build the validation report from per-struct validations."""
    report: dict[str, Any] = {
        "mode": "profile_comparison" if has_profiles else "size_validation_only",
        "structs_validated": len(validations),
        "per_struct": {v.struct_name: v.to_dict() for v in validations},
    }
    if nearest:
        report["nearest_versions"] = [p.kernel_version for p in nearest]
    return report


def _size_in_range(size_range: tuple[int, int] | None, size: int) -> bool:
    """Whether *size* falls in the known range (True when none is known)."""
    return size_range[0] <= size <= size_range[1] if size_range else True
