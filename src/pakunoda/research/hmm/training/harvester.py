"""Download and cache ISF profiles from the Abyss-W4tcher/volatility3-symbols repo.

Uses the GitHub API tree endpoint (single call) to discover profiles, then
downloads raw .json.xz files via raw.githubusercontent.com.  All network I/O
uses stdlib only (urllib.request).
"""
from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

_KERNEL_VERSION_RE = re.compile(
    r"_(\d+\.\d+\.\d+[-\w.]*?)_",
)


@dataclass(frozen=True)
class ProfileMetadata:
    """Metadata for a single ISF profile in the remote repository."""

    distro: str
    kernel_version: str
    arch: str
    filename: str
    repo_path: str
    local_path: Path


@dataclass
class HarvestManifest:
    """Tracks which profiles have been downloaded."""

    profiles: dict[str, ProfileMetadata] = field(default_factory=dict)
    last_updated: str = ""

    def save(self, path: Path) -> None:
        """Persist manifest as JSON."""
        data = {
            "last_updated": self.last_updated,
            "profiles": {
                k: _meta_to_dict(v) for k, v in self.profiles.items()
            },
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> HarvestManifest:
        """Load manifest from disk."""
        raw = json.loads(path.read_text(encoding="utf-8"))
        profiles = {
            k: _dict_to_meta(v) for k, v in raw.get("profiles", {}).items()
        }
        return cls(
            profiles=profiles,
            last_updated=raw.get("last_updated", ""),
        )


# ---------------------------------------------------------------------------
# Harvester
# ---------------------------------------------------------------------------


class ISFHarvester:
    """Download and cache ISF profiles from volatility3-symbols."""

    REPO_OWNER = "Abyss-W4tcher"
    REPO_NAME = "volatility3-symbols"
    GITHUB_API_TREE = (
        "https://api.github.com/repos/{owner}/{repo}/git/trees/master?recursive=1"
    )
    RAW_URL = (
        "https://raw.githubusercontent.com/{owner}/{repo}/master/{path}"
    )

    def __init__(self, cache_dir: Path, arch_filter: str = "amd64") -> None:
        self._cache_dir = cache_dir
        self._arch_filter = arch_filter
        self._manifest_path = cache_dir / "manifest.json"
        self._manifest = self._load_or_create_manifest()

    # -- public API ---------------------------------------------------------

    def discover_profiles(self) -> list[ProfileMetadata]:
        """Enumerate available profiles via the GitHub API tree endpoint.

        Returns ProfileMetadata for every profile matching *arch_filter*.
        Only one API call is needed (recursive tree).
        """
        tree_entries = self._fetch_tree()
        results: list[ProfileMetadata] = []
        for entry in tree_entries:
            if entry.get("type") != "blob":
                continue
            path: str = entry.get("path", "")
            if not path.endswith(".json.xz"):
                continue
            meta = self._parse_repo_path(path)
            if meta is not None:
                results.append(meta)
        logger.info("Discovered %d profiles (arch=%s)", len(results), self._arch_filter)
        return results

    def download_profile(self, meta: ProfileMetadata) -> Path:
        """Download a single profile if not already cached.

        Returns the local path to the cached .json.xz file.
        """
        if meta.filename in self._manifest.profiles:
            logger.debug("Already cached: %s", meta.filename)
            return meta.local_path

        meta.local_path.parent.mkdir(parents=True, exist_ok=True)
        url = self._raw_url(meta.repo_path)
        logger.info("Downloading %s", meta.filename)
        self._download_file(url, meta.local_path)
        self._record_downloaded(meta)
        return meta.local_path

    def download_batch(
        self,
        profiles: list[ProfileMetadata],
        max_count: int | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> list[Path]:
        """Download multiple profiles sequentially with optional progress.

        Skips individual failures without aborting the batch.
        """
        to_download = profiles[:max_count] if max_count is not None else profiles
        total = len(to_download)
        paths: list[Path] = []
        for idx, meta in enumerate(to_download, 1):
            try:
                path = self.download_profile(meta)
                paths.append(path)
            except OSError:
                logger.warning("Failed to download %s, skipping", meta.filename)
            if progress_callback is not None:
                progress_callback(idx, total)
        return paths

    def list_cached(self) -> list[ProfileMetadata]:
        """Return all profiles already cached locally."""
        return list(self._manifest.profiles.values())

    # -- internal -----------------------------------------------------------

    def _parse_repo_path(self, path: str) -> ProfileMetadata | None:
        """Parse a repo path into ProfileMetadata.

        Expected layout: ``{Distro}/{arch}/{...}/{filename}.json.xz``
        Returns None when the path does not match or the arch is filtered out.
        """
        parts = path.split("/")
        if len(parts) < 3:
            return None
        distro = parts[0]
        arch = parts[1]
        if arch != self._arch_filter:
            return None
        filename = parts[-1]
        kernel_version = self._extract_kernel_version(filename)
        local_path = self._cache_dir / distro / filename
        return ProfileMetadata(
            distro=distro,
            kernel_version=kernel_version,
            arch=arch,
            filename=filename,
            repo_path=path,
            local_path=local_path,
        )

    @staticmethod
    def _extract_kernel_version(filename: str) -> str:
        """Extract the kernel version string from an ISF filename.

        Filenames look like ``Ubuntu_5.4.0-42-generic_5.4.0-42.46_amd64.json.xz``.
        We grab the first ``X.Y.Z-…`` token.
        """
        match = _KERNEL_VERSION_RE.search(filename)
        return match.group(1) if match else "unknown"

    def _fetch_tree(self) -> list[dict[str, str]]:
        """GET the recursive tree listing from GitHub."""
        url = self.GITHUB_API_TREE.format(
            owner=self.REPO_OWNER, repo=self.REPO_NAME,
        )
        logger.debug("Fetching tree from %s", url)
        try:
            data = self._get_json(url)
        except OSError as exc:
            logger.error("Failed to fetch GitHub tree: %s", exc)
            return []
        return list(data.get("tree", []))

    def _raw_url(self, repo_path: str) -> str:
        return self.RAW_URL.format(
            owner=self.REPO_OWNER, repo=self.REPO_NAME, path=repo_path,
        )

    def _record_downloaded(self, meta: ProfileMetadata) -> None:
        self._manifest.profiles[meta.filename] = meta
        self._manifest.last_updated = datetime.now(timezone.utc).isoformat()
        self._manifest.save(self._manifest_path)

    def _load_or_create_manifest(self) -> HarvestManifest:
        if self._manifest_path.is_file():
            try:
                return HarvestManifest.load(self._manifest_path)
            except (json.JSONDecodeError, KeyError):
                logger.warning("Corrupt manifest; creating fresh one")
        return HarvestManifest()

    # -- low-level I/O (stdlib only) ----------------------------------------

    @staticmethod
    def _get_json(url: str) -> dict[str, Any]:
        """Fetch JSON from *url* using urllib."""
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return dict(json.loads(resp.read()))

    @staticmethod
    def _download_file(url: str, dest: Path) -> None:
        """Download a binary file to *dest* using urllib."""
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            dest.write_bytes(resp.read())


# ---------------------------------------------------------------------------
# Serialisation helpers (manifest ↔ dict)
# ---------------------------------------------------------------------------


def _meta_to_dict(meta: ProfileMetadata) -> dict[str, str]:
    return {
        "distro": meta.distro,
        "kernel_version": meta.kernel_version,
        "arch": meta.arch,
        "filename": meta.filename,
        "repo_path": meta.repo_path,
        "local_path": str(meta.local_path),
    }


def _dict_to_meta(d: dict[str, str]) -> ProfileMetadata:
    return ProfileMetadata(
        distro=d["distro"],
        kernel_version=d["kernel_version"],
        arch=d["arch"],
        filename=d["filename"],
        repo_path=d["repo_path"],
        local_path=Path(d["local_path"]),
    )
