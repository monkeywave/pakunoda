#!/usr/bin/env python3
"""Harvest ARM64 ISF profiles from Ubuntu DDEB debug symbol packages.

Downloads ARM64 linux-image-*-dbgsym DDEBs from ddebs.ubuntu.com,
extracts vmlinux, runs dwarf2json to produce Volatility 3 ISF profiles.

Supports two package discovery modes:
  - packages-gz: Parse Packages.gz index per release (default, ~17 packages)
  - pool: Scrape the pool directory listing (~288 packages, 171 unique versions)
  - both: Combine both sources, deduplicate by kernel version

Usage:
    python experiments/harvest_arm64_ddeb.py
    python experiments/harvest_arm64_ddeb.py --source pool --dry-run
    python experiments/harvest_arm64_ddeb.py --source both --variants generic
    python experiments/harvest_arm64_ddeb.py --releases focal,jammy,noble --variants generic,aws
    python experiments/harvest_arm64_ddeb.py --dry-run  # show what would be downloaded
"""

from __future__ import annotations

import argparse
import gzip
import json
import logging
import lzma
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DDEBS_BASE_URL = "http://ddebs.ubuntu.com"
PACKAGES_GZ_TEMPLATE = (
    "{base}/dists/{release}/main/binary-arm64/Packages.gz"
)

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "experiments" / "profiles" / "arm64"
DEFAULT_MANIFEST = DEFAULT_OUTPUT_DIR / "manifest.json"
DEFAULT_DWARF2JSON = PROJECT_ROOT / "experiments" / "dumps" / "tools" / "dwarf2json-darwin-arm64"

POOL_URL = "http://ddebs.ubuntu.com/pool/main/l/linux/"

DEFAULT_RELEASES = ["focal", "jammy", "noble"]
DEFAULT_VARIANTS = {"generic"}

# Regex matching linux-image debug symbol package names.
# Matches both linux-image-unsigned-*-dbgsym and linux-image-*-dbgsym.
_DBGSYM_RE = re.compile(
    r"^linux-image(?:-unsigned)?-(\d+\.\d+\.\d+-\d+-\w+)-dbgsym$"
)

# Regex for extracting kernel version from pool DDEB filenames.
# Example: linux-image-unsigned-5.15.0-100-generic-dbgsym_5.15.0-100.110_arm64.ddeb
_POOL_DDEB_RE = re.compile(
    r"^(linux-image-unsigned-(\d+\.\d+\.\d+-\d+-\w+)-dbgsym)_[^_]+_arm64\.ddeb$"
)

# Variant extraction: last component of kernel version string
# e.g. "6.8.0-106-generic" -> "generic"
_VARIANT_RE = re.compile(r"-(\w+)$")

# 64k page-size variant
_64K_RE = re.compile(r"64k", re.IGNORECASE)

TINY_SIZE = 20
MEDIUM_SIZE = 200

DWARF2JSON_TIMEOUT = 300  # seconds

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PackageInfo:
    """Metadata for a single DDEB package from Packages.gz."""

    name: str
    version: str
    filename: str  # pool path for download URL
    size: int
    release: str  # Ubuntu release codename (focal, jammy, noble)


@dataclass(frozen=True)
class ProfileResult:
    """Metadata for a successfully generated ISF profile."""

    kernel_version: str
    variant: str  # generic, aws, etc.
    distro: str  # Ubuntu
    arch: str  # arm64
    release: str  # focal, jammy, noble
    isf_path: str  # path to .json.xz
    filename: str
    banner: str  # extracted from ISF metadata if available


# ---------------------------------------------------------------------------
# Packages.gz parsing
# ---------------------------------------------------------------------------


def _download_bytes(url: str) -> bytes:
    """Download URL contents as bytes with a user-agent header."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "pakunoda-harvester/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except urllib.error.URLError as exc:
        logger.error("Failed to download %s: %s", url, exc)
        raise


def parse_packages_gz(release: str) -> list[PackageInfo]:
    """Download and parse Packages.gz for ARM64 debug packages.

    Returns a list of PackageInfo for linux-image dbgsym packages.
    """
    url = PACKAGES_GZ_TEMPLATE.format(base=DDEBS_BASE_URL, release=release)
    logger.info("Downloading Packages.gz for %s from %s", release, url)

    try:
        compressed = _download_bytes(url)
    except (urllib.error.URLError, OSError) as exc:
        logger.error("Cannot fetch Packages.gz for %s: %s", release, exc)
        return []

    raw_text = gzip.decompress(compressed).decode("utf-8", errors="replace")

    packages: list[PackageInfo] = []
    current: dict[str, str] = {}

    for line in raw_text.splitlines():
        if line == "":
            # End of stanza
            pkg = _maybe_build_package(current, release)
            if pkg is not None:
                packages.append(pkg)
            current = {}
        elif line.startswith(" ") or line.startswith("\t"):
            # Continuation line (not needed for our fields)
            continue
        elif ":" in line:
            key, _, value = line.partition(":")
            current[key.strip()] = value.strip()

    # Handle final stanza (no trailing blank line)
    pkg = _maybe_build_package(current, release)
    if pkg is not None:
        packages.append(pkg)

    logger.info("Found %d dbgsym packages for %s", len(packages), release)
    return packages


def _maybe_build_package(
    fields: dict[str, str],
    release: str,
) -> PackageInfo | None:
    """Build a PackageInfo if the stanza describes a linux-image dbgsym."""
    name = fields.get("Package", "")
    if not _DBGSYM_RE.match(name):
        return None

    version = fields.get("Version", "")
    filename = fields.get("Filename", "")
    size_str = fields.get("Size", "0")

    if not filename:
        return None

    try:
        size = int(size_str)
    except ValueError:
        size = 0

    return PackageInfo(
        name=name,
        version=version,
        filename=filename,
        size=size,
        release=release,
    )


# ---------------------------------------------------------------------------
# Pool directory parsing
# ---------------------------------------------------------------------------


class _PoolLinkParser(HTMLParser):
    """Extract href values from <a> tags in an HTML directory listing."""

    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            for attr_name, attr_value in attrs:
                if attr_name == "href" and attr_value:
                    self.hrefs.append(attr_value)


def parse_pool_directory(
    url: str = POOL_URL,
) -> list[PackageInfo]:
    """Scrape the pool directory listing for ARM64 DDEB packages.

    The pool at http://ddebs.ubuntu.com/pool/main/l/linux/ retains
    historical packages not listed in Packages.gz indexes. This function
    parses the HTML directory listing and filters for ARM64 unsigned
    debug symbol DDEBs.

    Returns a list of PackageInfo with release="pool" (the pool listing
    does not indicate which Ubuntu release a package belongs to).
    """
    logger.info("Fetching pool directory listing from %s", url)

    try:
        html = _download_bytes(url).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        logger.error("Cannot fetch pool directory: %s", exc)
        return []

    parser = _PoolLinkParser()
    parser.feed(html)

    packages: list[PackageInfo] = []
    for href in parser.hrefs:
        pkg = _maybe_build_pool_package(href, url)
        if pkg is not None:
            packages.append(pkg)

    logger.info(
        "Found %d unsigned ARM64 dbgsym DDEBs in pool directory",
        len(packages),
    )
    return packages


def _maybe_build_pool_package(href: str, pool_url: str) -> PackageInfo | None:
    """Build a PackageInfo from a pool directory href if it is a valid DDEB.

    Only accepts linux-image-unsigned-*-dbgsym ARM64 DDEBs — these contain
    the real debug symbols (~1.8 GB). Non-unsigned variants are tiny
    meta-packages without vmlinux.
    """
    match = _POOL_DDEB_RE.match(href)
    if not match:
        return None

    package_name = match.group(1)   # e.g. linux-image-unsigned-5.15.0-100-generic-dbgsym
    kernel_version = match.group(2) # e.g. 5.15.0-100-generic

    # Construct the pool-relative path for download_ddeb.
    # pool_url is e.g. "http://ddebs.ubuntu.com/pool/main/l/linux/"
    # We need filename relative to DDEBS_BASE_URL, i.e. "pool/main/l/linux/{href}"
    # Extract the path portion after the base URL
    if pool_url.startswith(DDEBS_BASE_URL):
        relative_base = pool_url[len(DDEBS_BASE_URL):].lstrip("/")
    else:
        relative_base = "pool/main/l/linux/"

    filename = relative_base + href

    return PackageInfo(
        name=package_name,
        version=kernel_version,
        filename=filename,  # relative to DDEBS_BASE_URL, e.g. pool/main/l/linux/...
        size=0,  # size unknown from HTML listing
        release="pool",
    )


def _deduplicate_packages(
    packages: list[PackageInfo],
) -> list[PackageInfo]:
    """Deduplicate packages by kernel version, preferring sized entries.

    When combining Packages.gz and pool sources, prefer the entry that
    has a known file size (from Packages.gz) over the size=0 pool entry.
    Among entries with known sizes, prefer the larger one.
    """
    best_by_version: dict[str, PackageInfo] = {}

    for pkg in packages:
        kernel_version = _extract_kernel_version(pkg)
        if not kernel_version:
            continue

        existing = best_by_version.get(kernel_version)
        if existing is None:
            best_by_version[kernel_version] = pkg
        elif pkg.size > 0 and (existing.size == 0 or pkg.size > existing.size):
            best_by_version[kernel_version] = pkg

    return list(best_by_version.values())


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------


def _extract_kernel_version(pkg: PackageInfo) -> str:
    """Extract kernel version string from package name.

    Example: 'linux-image-unsigned-6.8.0-106-generic-dbgsym' -> '6.8.0-106-generic'
    """
    match = _DBGSYM_RE.match(pkg.name)
    return match.group(1) if match else ""


def _extract_variant(kernel_version: str) -> str:
    """Extract variant from kernel version string.

    Example: '6.8.0-106-generic' -> 'generic'
    """
    match = _VARIANT_RE.search(kernel_version)
    return match.group(1) if match else "unknown"


def filter_packages(
    packages: list[PackageInfo],
    variants: set[str],
    skip_64k: bool = True,
    min_size: int = 1_000_000,
) -> list[PackageInfo]:
    """Filter packages by variant, skip 64k page-size, and deduplicate.

    Prefers linux-image-unsigned-*-dbgsym (real debug symbols, ~1.8 GB) over
    linux-image-*-dbgsym (tiny meta-packages, ~9 KB). The min_size filter
    (default 1 MB) removes meta-packages that lack actual vmlinux debug data.
    When two packages share a kernel version, the larger one wins.
    """
    # First pass: filter by variant, 64k, and minimum size
    candidates: list[PackageInfo] = []

    for pkg in packages:
        kernel_version = _extract_kernel_version(pkg)
        if not kernel_version:
            continue

        variant = _extract_variant(kernel_version)

        # Skip unwanted variants
        if variants and variant not in variants:
            logger.debug("Skipping %s (variant %s not in %s)", pkg.name, variant, variants)
            continue

        # Skip 64k page-size variants
        if skip_64k and _64K_RE.search(kernel_version):
            logger.debug("Skipping %s (64k page-size variant)", pkg.name)
            continue

        # Skip tiny meta-packages (real DDEBs are >1 MB).
        # Pool packages have size=0 (unknown) — these are pre-filtered to
        # unsigned variants only, so they pass through.
        if pkg.size > 0 and pkg.size < min_size:
            logger.debug(
                "Skipping %s (%s — likely meta-package, need unsigned variant)",
                pkg.name, _format_size(pkg.size),
            )
            continue

        candidates.append(pkg)

    # Second pass: deduplicate by kernel version, preferring larger packages
    best_by_version: dict[str, PackageInfo] = {}
    for pkg in candidates:
        kv = _extract_kernel_version(pkg)
        existing = best_by_version.get(kv)
        if existing is None or pkg.size > existing.size:
            best_by_version[kv] = pkg

    filtered = list(best_by_version.values())

    # Sort by version for deterministic processing
    filtered.sort(key=lambda p: _parse_version_tuple(_extract_kernel_version(p)))
    return filtered


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------


def _format_size(size_bytes: int) -> str:
    """Format byte count as human-readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def download_ddeb(pkg: PackageInfo, output_dir: Path) -> Path:
    """Download a DDEB package and return the local path.

    Raises OSError or urllib.error.URLError on failure.
    """
    url = f"{DDEBS_BASE_URL}/{pkg.filename}"
    local_name = Path(pkg.filename).name
    local_path = output_dir / local_name

    if local_path.exists():
        local_size = local_path.stat().st_size
        # For pool packages (size=0), accept any existing file > 1 MB
        if (pkg.size > 0 and local_size == pkg.size) or (
            pkg.size == 0 and local_size > 1_000_000
        ):
            size_display = _format_size(local_size)
            logger.info("Already downloaded: %s (%s)", local_name, size_display)
            return local_path

    size_display = _format_size(pkg.size) if pkg.size > 0 else "size unknown"
    logger.info("Downloading %s (%s)...", local_name, size_display)

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "pakunoda-harvester/1.0"},
    )

    with urllib.request.urlopen(request, timeout=600) as response:
        with open(local_path, "wb") as f:
            total = 0
            while True:
                chunk = response.read(1024 * 1024)  # 1 MB chunks
                if not chunk:
                    break
                f.write(chunk)
                total += len(chunk)
                # Log progress every 50 MB
                if total % (50 * 1024 * 1024) < 1024 * 1024:
                    logger.info("  ... %s downloaded", _format_size(total))

    logger.info("Downloaded %s (%s)", local_name, _format_size(total))
    return local_path


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------


def extract_vmlinux(ddeb_path: Path, tmp_dir: Path) -> Path | None:
    """Extract vmlinux from a DDEB package.

    DDEBs are Debian packages; use dpkg-deb to extract contents.
    vmlinux is typically at:
      - usr/lib/debug/boot/vmlinux-<version>
      - usr/lib/debug/lib/modules/<version>/vmlinux
    """
    extract_dir = tmp_dir / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)

    try:
        subprocess.run(
            ["dpkg-deb", "-x", str(ddeb_path), str(extract_dir)],
            check=True,
            capture_output=True,
            timeout=120,
        )
    except FileNotFoundError:
        # dpkg-deb not available — try ar + tar fallback
        logger.info("dpkg-deb not found, trying ar+tar fallback")
        return _extract_vmlinux_ar_fallback(ddeb_path, extract_dir)
    except subprocess.CalledProcessError as exc:
        logger.error("dpkg-deb extraction failed: %s", exc.stderr.decode(errors="replace"))
        return None
    except subprocess.TimeoutExpired:
        logger.error("dpkg-deb extraction timed out for %s", ddeb_path.name)
        return None

    return _find_vmlinux(extract_dir)


def _extract_vmlinux_ar_fallback(ddeb_path: Path, extract_dir: Path) -> Path | None:
    """Fallback extraction using ar and tar when dpkg-deb is unavailable.

    A .ddeb is an ar archive containing data.tar.{xz,zst,gz}.
    """
    try:
        # Extract the ar archive
        subprocess.run(
            ["ar", "x", str(ddeb_path)],
            check=True,
            capture_output=True,
            cwd=str(extract_dir),
            timeout=120,
        )

        # Find and extract the data tarball
        for suffix in ["data.tar.xz", "data.tar.zst", "data.tar.gz", "data.tar.bz2"]:
            data_tar = extract_dir / suffix
            if data_tar.exists():
                subprocess.run(
                    ["tar", "xf", str(data_tar), "-C", str(extract_dir)],
                    check=True,
                    capture_output=True,
                    timeout=120,
                )
                return _find_vmlinux(extract_dir)

        logger.error("No data.tar.* found in DDEB")
        return None

    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.error("ar/tar fallback failed: %s", exc)
        return None


def _find_vmlinux(extract_dir: Path) -> Path | None:
    """Locate vmlinux binary within extracted DDEB contents."""
    # Primary location: usr/lib/debug/boot/vmlinux-*
    for candidate in extract_dir.rglob("vmlinux-*"):
        if candidate.is_file() and candidate.stat().st_size > 1_000_000:
            logger.info("Found vmlinux: %s (%s)", candidate.name, _format_size(candidate.stat().st_size))
            return candidate

    # Secondary: usr/lib/debug/lib/modules/*/vmlinux
    for candidate in extract_dir.rglob("vmlinux"):
        if candidate.is_file() and candidate.stat().st_size > 1_000_000:
            logger.info("Found vmlinux: %s (%s)", candidate.name, _format_size(candidate.stat().st_size))
            return candidate

    logger.warning("No vmlinux found in extracted DDEB at %s", extract_dir)
    return None


# ---------------------------------------------------------------------------
# dwarf2json
# ---------------------------------------------------------------------------


def run_dwarf2json(
    vmlinux_path: Path,
    output_path: Path,
    dwarf2json_bin: Path,
) -> bool:
    """Run dwarf2json to produce ISF JSON from vmlinux.

    The dwarf2json binary (macOS native ARM64) can read cross-arch ELF files,
    so a macOS host can produce ISF for Linux ARM64 kernels.

    Returns True on success.
    """
    if not dwarf2json_bin.exists():
        logger.error("dwarf2json binary not found at %s", dwarf2json_bin)
        return False

    cmd = [
        str(dwarf2json_bin),
        "linux",
        "--elf", str(vmlinux_path),
    ]

    logger.info("Running dwarf2json (timeout=%ds)...", DWARF2JSON_TIMEOUT)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=DWARF2JSON_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        logger.error("dwarf2json timed out after %ds for %s", DWARF2JSON_TIMEOUT, vmlinux_path.name)
        return False

    if result.returncode != 0:
        stderr_text = result.stderr.decode(errors="replace").strip()
        logger.error("dwarf2json failed (rc=%d): %s", result.returncode, stderr_text[:500])
        return False

    if not result.stdout:
        logger.error("dwarf2json produced no output for %s", vmlinux_path.name)
        return False

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(result.stdout)

    size = output_path.stat().st_size
    logger.info("ISF JSON written: %s (%s)", output_path.name, _format_size(size))
    return True


# ---------------------------------------------------------------------------
# Compression
# ---------------------------------------------------------------------------


def compress_isf(json_path: Path) -> Path:
    """Compress ISF JSON with xz and return the .json.xz path.

    Removes the uncompressed file after successful compression.
    """
    xz_path = json_path.with_suffix(json_path.suffix + ".xz")

    with open(json_path, "rb") as f_in:
        with lzma.open(xz_path, "wb", preset=6) as f_out:
            shutil.copyfileobj(f_in, f_out)

    original_size = json_path.stat().st_size
    compressed_size = xz_path.stat().st_size
    ratio = compressed_size / original_size * 100 if original_size > 0 else 0

    logger.info(
        "Compressed %s -> %s (%.1f%% of original)",
        _format_size(original_size),
        _format_size(compressed_size),
        ratio,
    )

    # Remove uncompressed original
    json_path.unlink()

    return xz_path


# ---------------------------------------------------------------------------
# Banner extraction
# ---------------------------------------------------------------------------


def _extract_banner_from_isf(isf_path: Path) -> str:
    """Extract linux_banner string from an ISF JSON file.

    Tries metadata.linux.banner first, then symbols.linux_banner.constant_data.
    """
    try:
        if isf_path.suffix == ".xz":
            with lzma.open(isf_path, "rt") as f:
                data = json.load(f)
        else:
            with open(isf_path) as f:
                data = json.load(f)

        # Try metadata path
        banner = data.get("metadata", {}).get("linux", {}).get("banner", "")
        if banner:
            return banner

        # Try constant_data in symbols
        symbols = data.get("symbols", {})
        linux_banner = symbols.get("linux_banner", {})
        constant_data = linux_banner.get("constant_data", "")
        if constant_data:
            import base64
            return base64.b64decode(constant_data).decode("utf-8", errors="replace").strip("\x00")

    except (json.JSONDecodeError, OSError) as exc:
        logger.debug("Could not extract banner from %s: %s", isf_path.name, exc)

    return ""


# ---------------------------------------------------------------------------
# Per-package processing
# ---------------------------------------------------------------------------


def _load_banner_cache(manifest_path: Path) -> dict[str, str]:
    """Load banner strings from an existing manifest to avoid re-parsing ISFs.

    Returns a dict mapping ISF filename to banner string.
    """
    if not manifest_path.exists():
        return {}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        return {
            p["filename"]: p.get("banner", "")
            for p in manifest.get("profiles", [])
            if p.get("filename")
        }
    except (json.JSONDecodeError, OSError, KeyError) as exc:
        logger.debug("Could not load banner cache from %s: %s", manifest_path, exc)
        return {}


def process_one_package(
    pkg: PackageInfo,
    isf_dir: Path,
    dwarf2json_bin: Path,
    banner_cache: dict[str, str] | None = None,
) -> ProfileResult | None:
    """Orchestrate the full pipeline for a single DDEB package.

    download -> extract vmlinux -> dwarf2json -> compress -> cleanup

    Args:
        banner_cache: Optional dict mapping ISF filename to banner string,
            used to avoid re-parsing ISF files on re-runs.

    Returns ProfileResult on success, None on failure.
    """
    kernel_version = _extract_kernel_version(pkg)
    variant = _extract_variant(kernel_version)
    isf_name = f"Ubuntu_{kernel_version}_arm64.json"
    isf_xz_name = isf_name + ".xz"
    isf_xz_path = isf_dir / isf_xz_name

    # Skip if already generated
    if isf_xz_path.exists():
        logger.info("ISF already exists: %s, skipping", isf_xz_name)
        # Use cached banner if available, avoiding expensive ISF re-parse
        if banner_cache and isf_xz_name in banner_cache:
            banner = banner_cache[isf_xz_name]
        else:
            banner = _extract_banner_from_isf(isf_xz_path)
        return ProfileResult(
            kernel_version=kernel_version,
            variant=variant,
            distro="Ubuntu",
            arch="arm64",
            release=pkg.release,
            isf_path=str(isf_xz_path),
            filename=isf_xz_name,
            banner=banner,
        )

    tmp_dir = Path(tempfile.mkdtemp(prefix="pakunoda_ddeb_"))

    try:
        # Step 1: Download DDEB
        try:
            ddeb_path = download_ddeb(pkg, tmp_dir)
        except (urllib.error.URLError, OSError) as exc:
            logger.error("Download failed for %s: %s", pkg.name, exc)
            return None

        # Step 2: Extract vmlinux
        vmlinux_path = extract_vmlinux(ddeb_path, tmp_dir)
        if vmlinux_path is None:
            logger.error("No vmlinux found in %s", pkg.name)
            return None

        # Step 3: Run dwarf2json
        isf_json_path = isf_dir / isf_name
        success = run_dwarf2json(vmlinux_path, isf_json_path, dwarf2json_bin)
        if not success:
            logger.error("dwarf2json failed for %s", kernel_version)
            return None

        # Step 4: Compress ISF
        final_path = compress_isf(isf_json_path)

        # Step 5: Extract banner
        banner = _extract_banner_from_isf(final_path)

        return ProfileResult(
            kernel_version=kernel_version,
            variant=variant,
            distro="Ubuntu",
            arch="arm64",
            release=pkg.release,
            isf_path=str(final_path),
            filename=final_path.name,
            banner=banner,
        )

    finally:
        # Cleanup temporary files (DDEB + extracted contents)
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------


def _parse_version_tuple(version: str) -> tuple[int, ...]:
    """Convert a version string to a sortable tuple of ints.

    '6.8.0-106-generic' -> (6, 8, 0, 106)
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
    """Return the major version number as a string (e.g. '6' from '6.8.0')."""
    match = re.match(r"^(\d+)\.", version)
    return match.group(1) if match else "0"


# ---------------------------------------------------------------------------
# Subsampling (mirrors harvest_profiles.py)
# ---------------------------------------------------------------------------


def _subsample_evenly(count: int, total: int) -> list[int]:
    """Pick count evenly spaced indices from range(total)."""
    if total <= count:
        return list(range(total))
    step = total / count
    return [int(i * step) for i in range(count)]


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
# Manifest building
# ---------------------------------------------------------------------------


def _compute_stats(profiles: list[ProfileResult]) -> dict[str, Any]:
    """Compute summary statistics over the profile list."""
    by_distro: dict[str, int] = defaultdict(int)
    by_major: dict[str, int] = defaultdict(int)
    by_release: dict[str, int] = defaultdict(int)
    unique_versions: set[str] = set()

    for profile in profiles:
        by_distro[profile.distro] += 1
        major = _extract_major_version(profile.kernel_version)
        by_major[major] += 1
        by_release[profile.release] += 1
        if profile.kernel_version:
            unique_versions.add(profile.kernel_version)

    sorted_versions = sorted(unique_versions, key=_parse_version_tuple)
    version_range = (
        [sorted_versions[0], sorted_versions[-1]] if sorted_versions else []
    )

    return {
        "by_distro": dict(sorted(by_distro.items())),
        "by_major_version": dict(sorted(by_major.items())),
        "by_release": dict(sorted(by_release.items())),
        "version_range": version_range,
        "unique_versions": len(unique_versions),
    }


def build_manifest(
    profiles: list[ProfileResult],
    output_path: Path,
) -> None:
    """Build and write the manifest JSON with profiles, subsets, and stats."""
    # Sort profiles by version for deterministic output
    profiles_sorted = sorted(
        profiles,
        key=lambda p: (_parse_version_tuple(p.kernel_version), p.filename),
    )

    # Build subset indices
    total = len(profiles_sorted)
    tiny_indices = _subsample_evenly(TINY_SIZE, total)

    # Medium: stratified by major version
    major_groups: dict[str, list[int]] = defaultdict(list)
    for idx, profile in enumerate(profiles_sorted):
        major = _extract_major_version(profile.kernel_version)
        major_groups[major].append(idx)

    if total <= MEDIUM_SIZE:
        medium_indices = list(range(total))
    else:
        budget = _allocate_budget(major_groups, MEDIUM_SIZE)
        selected: set[int] = set()
        for major, alloc in budget.items():
            group = major_groups[major]
            for pick in _subsample_evenly(alloc, len(group)):
                selected.add(group[pick])
        medium_indices = sorted(selected)

    full_indices = list(range(total))

    manifest = {
        "total_count": total,
        "arch": "arm64",
        "source": "ddebs.ubuntu.com",
        "profiles": [asdict(p) for p in profiles_sorted],
        "subsets": {
            "tiny": tiny_indices,
            "medium": medium_indices,
            "full": full_indices,
        },
        "stats": _compute_stats(profiles_sorted),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2) + "\n")
    logger.info("Manifest written to %s", output_path)

    _print_summary(manifest)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def _print_summary(manifest: dict[str, Any]) -> None:
    """Print human-readable statistics to stdout."""
    stats = manifest["stats"]
    subsets = manifest["subsets"]

    print("=" * 60)
    print("ARM64 DDEB Profile Manifest Summary")
    print("=" * 60)
    print(f"  Total profiles:    {manifest['total_count']}")
    print(f"  Unique versions:   {stats['unique_versions']}")
    if stats["version_range"]:
        print(f"  Version range:     {stats['version_range'][0]} .. {stats['version_range'][1]}")
    print(f"  Tiny subset:       {len(subsets['tiny'])} profiles")
    print(f"  Medium subset:     {len(subsets['medium'])} profiles")
    print(f"  Full subset:       {len(subsets['full'])} profiles")
    print()
    print("  Profiles by release:")
    for release, count in sorted(stats.get("by_release", {}).items()):
        print(f"    {release:20s} {count:>5d}")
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
        description=(
            "Harvest ARM64 ISF profiles from Ubuntu DDEB debug symbol packages. "
            "Downloads DDEBs, extracts vmlinux, runs dwarf2json, compresses ISF."
        ),
    )
    parser.add_argument(
        "--source",
        type=str,
        choices=["packages-gz", "pool", "both"],
        default="packages-gz",
        help=(
            "Package discovery source: "
            "'packages-gz' parses Packages.gz per release (default, ~17 packages), "
            "'pool' scrapes the pool directory (~288 packages, 171 unique versions), "
            "'both' combines and deduplicates both sources"
        ),
    )
    parser.add_argument(
        "--releases",
        type=str,
        default=",".join(DEFAULT_RELEASES),
        help=(
            "Comma-separated Ubuntu release codenames "
            f"(default: {','.join(DEFAULT_RELEASES)})"
        ),
    )
    parser.add_argument(
        "--variants",
        type=str,
        default=",".join(sorted(DEFAULT_VARIANTS)),
        help=(
            "Comma-separated kernel variants to include "
            f"(default: {','.join(sorted(DEFAULT_VARIANTS))}). "
            "Options: generic, aws, gcp, azure, oracle, raspi"
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for ISF output files (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--manifest-out",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"Path for manifest JSON (default: {DEFAULT_MANIFEST})",
    )
    parser.add_argument(
        "--max-packages",
        type=int,
        default=0,
        help="Maximum number of packages to process (0 = unlimited, default: 0)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=1.0,
        help="Seconds to sleep between downloads (default: 1.0)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be downloaded without actually downloading",
    )
    parser.add_argument(
        "--dwarf2json-bin",
        type=Path,
        default=DEFAULT_DWARF2JSON,
        help=f"Path to dwarf2json binary (default: {DEFAULT_DWARF2JSON})",
    )
    parser.add_argument(
        "--include-64k",
        action="store_true",
        help="Include 64k page-size kernel variants (skipped by default)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging",
    )
    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> None:
    """Entry point: fetch package lists, download DDEBs, generate ISF profiles."""
    args = parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    releases = [r.strip() for r in args.releases.split(",") if r.strip()]
    variants = {v.strip() for v in args.variants.split(",") if v.strip()}
    output_dir: Path = args.output_dir.expanduser().resolve()
    manifest_path: Path = args.manifest_out.expanduser().resolve()
    dwarf2json_bin: Path = args.dwarf2json_bin.expanduser().resolve()
    skip_64k = not args.include_64k

    # Validate dwarf2json binary (unless dry run)
    if not args.dry_run and not dwarf2json_bin.exists():
        print(
            f"Error: dwarf2json binary not found at {dwarf2json_bin}\n"
            f"Download from https://github.com/volatilityfoundation/dwarf2json/releases",
            file=sys.stderr,
        )
        sys.exit(1)

    output_dir.mkdir(parents=True, exist_ok=True)

    # Phase 1: Collect and filter packages
    source = args.source
    all_packages: list[PackageInfo] = []

    if source in ("packages-gz", "both"):
        for release in releases:
            packages = parse_packages_gz(release)
            filtered = filter_packages(packages, variants, skip_64k)
            logger.info(
                "Release %s: %d total dbgsym packages, %d after filtering",
                release, len(packages), len(filtered),
            )
            all_packages.extend(filtered)

    if source in ("pool", "both"):
        pool_packages = parse_pool_directory()
        pool_filtered = filter_packages(pool_packages, variants, skip_64k, min_size=0)
        logger.info(
            "Pool: %d total DDEBs, %d after filtering",
            len(pool_packages), len(pool_filtered),
        )
        all_packages.extend(pool_filtered)

    if source == "both":
        before_dedup = len(all_packages)
        all_packages = _deduplicate_packages(all_packages)
        # Re-sort after deduplication
        all_packages.sort(
            key=lambda p: _parse_version_tuple(_extract_kernel_version(p))
        )
        logger.info(
            "Deduplicated: %d -> %d packages",
            before_dedup, len(all_packages),
        )

    if not all_packages:
        print("No matching packages found.", file=sys.stderr)
        sys.exit(1)

    # Apply max-packages limit
    if args.max_packages > 0:
        all_packages = all_packages[: args.max_packages]

    source_desc = {
        "packages-gz": f"Packages.gz across {len(releases)} release(s)",
        "pool": "pool directory",
        "both": f"Packages.gz ({len(releases)} releases) + pool directory",
    }[source]
    print(f"\nFound {len(all_packages)} packages to process from {source_desc}")
    if source in ("packages-gz", "both"):
        print(f"  Releases: {', '.join(releases)}")
    print(f"  Variants: {', '.join(sorted(variants))}")
    print(f"  Output:   {output_dir}")
    print()

    # Dry run: just list packages
    if args.dry_run:
        print("DRY RUN - packages that would be processed:")
        print("-" * 70)
        for i, pkg in enumerate(all_packages, 1):
            kver = _extract_kernel_version(pkg)
            size_str = _format_size(pkg.size) if pkg.size > 0 else "unknown"
            print(f"  {i:4d}. {kver:40s} {size_str:>10s}  ({pkg.release})")
        sized_pkgs = [p for p in all_packages if p.size > 0]
        unsized_count = len(all_packages) - len(sized_pkgs)
        total_size = sum(p.size for p in sized_pkgs)
        print("-" * 70)
        if unsized_count > 0:
            print(
                f"  Total download size (DDEBs): ~{_format_size(total_size)} "
                f"(+ {unsized_count} packages with unknown size)"
            )
        else:
            print(f"  Total download size (DDEBs): ~{_format_size(total_size)}")
        return

    # Phase 2: Process each package sequentially
    # Load cached banners from existing manifest to avoid re-parsing ISFs
    banner_cache = _load_banner_cache(manifest_path)
    if banner_cache:
        logger.info(
            "Loaded %d cached banners from existing manifest", len(banner_cache),
        )

    results: list[ProfileResult] = []
    failures: list[str] = []

    for i, pkg in enumerate(all_packages, 1):
        kernel_version = _extract_kernel_version(pkg)
        print(f"\n[{i}/{len(all_packages)}] Processing {kernel_version} ({pkg.release})...")

        result = process_one_package(pkg, output_dir, dwarf2json_bin, banner_cache)

        if result is not None:
            results.append(result)
            print(f"  -> OK: {result.filename}")
        else:
            failures.append(kernel_version)
            print(f"  -> FAILED: {kernel_version}")

        # Rate limit between downloads
        if i < len(all_packages) and args.rate_limit > 0:
            time.sleep(args.rate_limit)

    # Phase 3: Build manifest
    print(f"\n{'=' * 60}")
    print(f"Processing complete: {len(results)} succeeded, {len(failures)} failed")

    if failures:
        print(f"\nFailed packages:")
        for name in failures:
            print(f"  - {name}")

    if results:
        build_manifest(results, manifest_path)
    else:
        print("\nNo profiles generated — skipping manifest.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
