"""No-BTF fallback profile selection.

When a memory dump lacks embedded BTF metadata, these functions select the
closest pre-built ISF profile from a local manifest, optionally augmenting
the profile's static symbols with live kallsyms extracted from the dump.
"""

from __future__ import annotations

import base64
import json
import logging
import lzma
import time
from pathlib import Path
from typing import Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.generators.known_symbols import get_symbol_type
from pakunoda.init_task import find_init_task_blind
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

logger = logging.getLogger(__name__)

PROFILE_MANIFEST_PATH = Path.home() / ".cache/pakunoda/profile_manifest.json"
ISF_CACHE_DIR = Path.home() / ".cache/pakunoda/isf_profiles"


# ------------------------------------------------------------------
# DRY helper: kallsyms extraction + KASLR de-shifting
# ------------------------------------------------------------------


def extract_and_deshift_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    banner_hints: list[int],
    btf_hints: list[int] | None = None,
) -> tuple[dict[str, int], int]:
    """Extract kallsyms from dump and de-shift KASLR.

    Returns (de_shifted_symbols, kaslr_shift).
    Returns ({}, 0) if kallsyms extraction fails.
    """
    ks = KallsymsScanner(
        banner_phys_hints=banner_hints,
        btf_phys_hints=btf_hints if btf_hints is not None else [],
    )
    if not ks.can_run(dump, arch):
        return {}, 0

    ks_results = ks.scan(dump, arch, config)
    if not ks_results:
        return {}, 0

    syms = ks_results[0].metadata.get("symbols", {})
    if not isinstance(syms, dict) or not syms:
        return {}, 0

    kaslr_shift = 0
    # De-shift KASLR: Vol3 expects base addresses
    if arch is not None:
        kaslr_shift = arch.compute_kaslr_shift(syms)
        if kaslr_shift > 0:
            syms = {k: v - kaslr_shift for k, v in syms.items()}
            logger.info("De-shifted KASLR offset: 0x%x", kaslr_shift)

    return syms, kaslr_shift


# ------------------------------------------------------------------
# Profile selection helpers
# ------------------------------------------------------------------


def select_profile_from_manifest(
    dump_version: str,
) -> dict[str, Any] | None:
    """Find the closest-version profile entry from the manifest.

    Scoring (A11-aware):
    - Exact kernel_version match: 100 points
    - Same X.Y.Z prefix: 50 points
    - Same X.Y major.minor: 30 points
    - Matching patch_variant (generic/rt/cloud/...): +20 points
    - Same base version (X.Y.Z-ABI): +15 points

    Returns the highest-scoring profile dict, or None if the manifest
    is missing or no profile scores above 0.
    """
    from pakunoda.core.version_utils import extract_patch_variant

    if not PROFILE_MANIFEST_PATH.exists():
        logger.warning(
            "Profile manifest not found at %s", PROFILE_MANIFEST_PATH
        )
        return None

    try:
        with PROFILE_MANIFEST_PATH.open(encoding="utf-8") as f:
            manifest = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        logger.warning("Failed to load profile manifest: %s", e)
        return None

    profiles: list[dict[str, Any]] = manifest.get("profiles", [])
    if not profiles:
        return None

    dump_mmp = dump_version.split("-")[0]  # "3.10.0"
    dump_mm = ".".join(dump_mmp.split(".")[:2])  # "3.10"
    dump_variant = extract_patch_variant(dump_version)

    best_score = 0.0
    best_profile: dict[str, Any] | None = None

    for profile in profiles:
        kv = profile.get("kernel_version", "")
        if not kv:
            continue

        if kv == dump_version:
            return profile  # exact match, short-circuit

        score = 0.0
        prof_mmp = kv.split("-")[0]
        prof_mm = ".".join(prof_mmp.split(".")[:2])

        if dump_mmp == prof_mmp:
            score += 50.0
        elif dump_mm == prof_mm:
            score += 30.0
        else:
            continue  # completely different version family

        prof_variant = extract_patch_variant(kv)
        if dump_variant == prof_variant:
            score += 20.0
        elif dump_variant is None or prof_variant is None:
            score += 10.0

        if score > best_score:
            best_score = score
            best_profile = profile

    if best_profile is not None:
        logger.info(
            "Profile selection: best match score %.1f for '%s'",
            best_score, best_profile.get("kernel_version", "?"),
        )
    return best_profile


def select_closest_profile(
    dump_version: str,
) -> dict[str, Any] | None:
    """Find the closest profile even without major.minor match.

    Relaxes select_profile_from_manifest by scoring ALL profiles
    based on version distance rather than requiring same X.Y.
    """
    if not PROFILE_MANIFEST_PATH.exists():
        return None

    try:
        with PROFILE_MANIFEST_PATH.open(encoding="utf-8") as f:
            manifest = json.load(f)
    except (json.JSONDecodeError, OSError):
        return None

    profiles: list[dict[str, Any]] = manifest.get("profiles", [])
    if not profiles:
        return None

    from pakunoda.core.version_utils import parse_kernel_version_full

    dump_parts = parse_kernel_version_full(dump_version)
    if dump_parts == (0, 0, 0):
        return None

    def version_distance(kv: str) -> float:
        parts = parse_kernel_version_full(kv)
        if parts == (0, 0, 0):
            return float("inf")
        return (
            abs(dump_parts[0] - parts[0]) * 10000
            + abs(dump_parts[1] - parts[1]) * 100
            + abs(dump_parts[2] - parts[2])
        )

    closest = min(profiles, key=lambda p: version_distance(p.get("kernel_version", "")))
    dist = version_distance(closest.get("kernel_version", ""))
    if dist == float("inf"):
        return None

    logger.info(
        "Closest profile: '%s' (distance %.0f from '%s')",
        closest.get("kernel_version", "?"), dist, dump_version,
    )
    return closest


def load_profile_isf(profile: dict[str, Any]) -> dict[str, Any] | None:
    """Load an ISF JSON dict from a cached profile file.

    Handles both ``.json`` and ``.json.xz`` (lzma-compressed) formats.
    """
    filename = profile.get("filename", "")
    if not filename:
        return None

    path = ISF_CACHE_DIR / filename
    if not path.exists():
        logger.warning("Profile ISF not found: %s", path)
        return None

    try:
        result: dict[str, Any]
        if path.suffix == ".xz" or filename.endswith(".json.xz"):
            with lzma.open(path, "rt", encoding="utf-8") as f:
                result = json.load(f)
        else:
            with path.open(encoding="utf-8") as f:
                result = json.load(f)
        return result
    except (json.JSONDecodeError, lzma.LZMAError, OSError) as e:
        logger.warning("Failed to load profile ISF %s: %s", path, e)
        return None


def stamp_banner_constant_data(
    isf_dict: dict[str, Any], banner_bytes: bytes
) -> None:
    """Stamp the dump's actual linux_banner as constant_data in the ISF.

    Vol3 uses linux_banner.constant_data for identifier matching.
    The profile's original banner may differ (different build of the
    same version), so we replace it with the dump's observed banner.
    """
    symbols = isf_dict.get("symbols", {})
    if "linux_banner" in symbols:
        symbols["linux_banner"]["constant_data"] = base64.b64encode(
            banner_bytes
        ).decode("ascii")


# ------------------------------------------------------------------
# Top-level no-BTF fallback entry points
# ------------------------------------------------------------------


def no_btf_fallback(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
) -> dict[str, Any] | None:
    """Fallback when BTF is absent: detect init_task, select profile.

    Uses InitTaskFinder (string search for "swapper/0") to locate
    init_task without any BTF or prior knowledge. Then selects the
    closest-version profile from the manifest and returns its ISF
    JSON dict.

    Returns the selected ISF JSON dict, or None on failure.
    """
    logger.info("No BTF found — attempting no-BTF fallback via profile selection")
    t0 = time.monotonic()

    init_task_phys = find_init_task_blind(dump, arch, result=result)
    if init_task_phys is None:
        logger.warning("No-BTF fallback: could not locate init_task")
        result.warnings.append(
            "No-BTF fallback failed: init_task not found via swapper/0 scan"
        )
        return None

    logger.info("No-BTF fallback: init_task at %#x", init_task_phys)
    result.timings["no_btf_init_task"] = time.monotonic() - t0

    # Store the detected address for downstream consumers
    result.metadata["init_task_phys"] = init_task_phys
    result.metadata["no_btf_fallback"] = True

    # Select and load the closest-version profile ISF.
    dump_version = result.kernel_version or ""
    if not dump_version:
        result.warnings.append(
            "No-BTF fallback: no kernel version detected from banner, "
            "cannot select profile."
        )
        return None

    t0 = time.monotonic()
    profile = select_profile_from_manifest(dump_version)
    if profile is None:
        # Secondary fallback: try closest profile + live kallsyms
        return no_btf_best_effort_fallback(
            dump, arch, config, result, dump_version,
        )

    logger.info(
        "No-BTF fallback: selected profile '%s' (version %s, distro %s)",
        profile.get("filename", "?"),
        profile.get("kernel_version", "?"),
        profile.get("distro", "?"),
    )

    isf_dict = load_profile_isf(profile)
    if isf_dict is None:
        result.warnings.append(
            f"No-BTF fallback: failed to load ISF for profile "
            f"'{profile.get('filename', '?')}'"
        )
        return None

    result.timings["no_btf_profile_select"] = time.monotonic() - t0

    # Try extracting live kallsyms to replace profile's static symbols.
    # Profile symbols have addresses from a reference vmlinux which may
    # differ from the running kernel (different patch version, KASLR).
    try:
        banner_hints = [
            sr.offset for sr in result.scan_results
            if sr.scanner_name == "linux_banner"
        ]
        syms, _kaslr_shift = extract_and_deshift_kallsyms(
            dump, arch, config, banner_hints,
        )
        if syms:
            isf_dict["symbols"] = {
                name: {"address": addr, "type": get_symbol_type(name)}
                for name, addr in syms.items()
            }
            logger.info(
                "No-BTF profile: %d live kallsyms symbols injected "
                "(replacing profile addresses)",
                len(syms),
            )
    except Exception as exc:
        logger.warning("Kallsyms extraction in profile path failed: %s", exc)

    # Stamp the dump's actual banner as constant_data so Vol3 can
    # match this ISF to the dump via linux_banner.
    if result.banner_bytes and "symbols" in isf_dict:
        stamp_banner_constant_data(isf_dict, result.banner_bytes)

    result.metadata["profile_selected"] = profile.get("filename", "?")
    result.metadata["profile_version"] = profile.get("kernel_version", "?")
    result.warnings.append(
        f"No BTF available. Using version-matched profile "
        f"'{profile.get('filename', '?')}' (version "
        f"{profile.get('kernel_version', '?')}). Struct layouts may "
        f"differ from the running kernel if CONFIG options differ."
    )
    return isf_dict


def no_btf_best_effort_fallback(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    dump_version: str,
) -> dict[str, Any] | None:
    """Secondary no-BTF fallback: closest profile types + live kallsyms.

    When exact profile selection fails, this method:
    1. Finds the closest profile (relaxed version matching)
    2. Extracts live kallsyms symbols from the dump
    3. Combines: profile types + live symbols + dump banner
    """
    logger.warning(
        "No exact profile match for '%s' — attempting best-effort ISF",
        dump_version,
    )

    # Find closest profile (relax major.minor requirement)
    closest = select_closest_profile(dump_version)
    if closest is None:
        result.warnings.append(
            f"No-BTF fallback: no profile found matching version "
            f"'{dump_version}' in manifest (not even approximate)."
        )
        return None

    isf_dict = load_profile_isf(closest)
    if isf_dict is None:
        return None

    # Try extracting kallsyms from the dump for live symbols.
    # Pass banner offsets as hints so the scanner searches near the
    # actual kernel .rodata (which may be outside the default scan
    # region, e.g. kernel at physical >1GB on large-RAM VMs).
    try:
        banner_hints = [
            sr.offset for sr in result.scan_results
            if sr.scanner_name == "linux_banner"
        ]
        syms, _kaslr_shift = extract_and_deshift_kallsyms(
            dump, arch, config, banner_hints,
        )
        if syms:
            # Replace profile symbols with live kallsyms
            isf_dict["symbols"] = {
                name: {"address": addr, "type": get_symbol_type(name)}
                for name, addr in syms.items()
            }
            logger.info(
                "Best-effort ISF: %d live kallsyms symbols injected",
                len(syms),
            )
    except Exception as exc:
        logger.warning("Kallsyms extraction failed in best-effort: %s", exc)

    # Stamp banner
    if result.banner_bytes and "symbols" in isf_dict:
        stamp_banner_constant_data(isf_dict, result.banner_bytes)

    result.metadata["profile_selected"] = closest.get("filename", "?")
    result.metadata["profile_version"] = closest.get("kernel_version", "?")
    result.metadata["best_effort"] = True
    result.warnings.append(
        f"Best-effort ISF: types from approximate profile "
        f"'{closest.get('kernel_version', '?')}', symbols from "
        f"live kallsyms. Struct layouts may not be exact."
    )
    return isf_dict
