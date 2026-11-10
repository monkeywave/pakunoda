"""Register a donor profile in the ISF cache manifest `profile_selector` reads.

The harvest scripts (`experiments/harvest_profiles.py`,
``experiments/merge_arm64_manifest.py``) run ``dwarf2json`` over distro packages,
which cannot register a Volatility 2 ``module.dwarf``: that file is ``dwarfdump``
*text*, not an ELF with DWARF sections. `generators.dwarfdump_isf` converts it, this
module writes the manifest row, and `cli.register_donor` joins the two. It lives in
``src`` because the operator holding the ``module.dwarf`` has an installed command,
not a harvest checkout, and because cache paths must come from the selector's single
resolution of ``PAKUNODA_CACHE_DIR`` (`cli.register_donor` defaults ``--manifest`` to
`profile_selector.PROFILE_MANIFEST_PATH`).

**Nothing here runs at extract time.** Registering a donor has a durable side effect
on a shared cache; a run that rewrote the manifest it was about to read would make
its result depend on how often it had run before.

The write discipline follows `experiments/merge_arm64_manifest.py`, copied rather
than imported because ``src`` must not depend on ``experiments``; the helpers differ
where it matters (`load_manifest` returns `empty_manifest` for a missing file). Dedup
is by ``isf_path`` + banner + ``kernel_version``, first wins, so a re-run is a no-op.
The write is atomic, so a concurrent selector never sees half a manifest.
``subsets["full"]`` is re-extended while the curated ``tiny`` and ``medium`` samples
are left alone, so subset-driven experiments keep measuring the same rows.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pakunoda.arch.registry import canonical_arch_name
from pakunoda.errors import PakunodaError
from pakunoda.profile_selector import distro_from_banner, normalise_banner
from pakunoda.scanners.linux_banner_scanner import kernel_release_from_banner

logger = logging.getLogger(__name__)

__all__ = [
    "DONOR_ROW_KEYS",
    "AppendOutcome",
    "DonorRegistryError",
    "append_donor",
    "build_donor_row",
    "conflicting_row",
    "empty_manifest",
    "load_manifest",
    "release_from_system_map_name",
    "write_manifest",
]

#: The keys a row needs before `profile_selector` can rank, gate and load it.
#:
#: ``kernel_version`` is the selector's only unconditional drop; ``filename``
#: and ``isf_path`` name the file; ``arch`` drives `_arch_compatible`, which is
#: **permissive** on a row whose architecture it cannot read; and ``banner`` plus
#: ``distro`` are what the tiers rank on -- tier T0 compares normalised banners
#: for equality and is the only tier that identifies a build uniquely.
#: `tests/unit/test_i386_donor_manifest.py` pins the same six keys.
DONOR_ROW_KEYS: tuple[str, ...] = (
    "banner",
    "kernel_version",
    "arch",
    "isf_path",
    "filename",
    "distro",
)


#: How Volatility 2 profile zips and distro ``/boot`` trees name the map, e.g.
#: ``System.map-4.19.0-12-686``.
_SYSTEM_MAP_PREFIX = "System.map-"


class DonorRegistryError(PakunodaError):
    """A manifest that cannot be read, or a row that must not be written."""


def release_from_system_map_name(path: Path) -> str | None:
    """The release a ``System.map-<release>`` filename names, or ``None``.

    This is the donor's **own** identity: a ``System.map``'s contents name no build,
    and every other ``register-donor`` input is read from the image. A name not in
    this form returns ``None`` so a renamed map still registers (the caller warns).
    The tail must parse back whole through `scanners.kernel_release_from_banner`, so
    ``System.map-old`` also yields ``None``.
    """
    name = path.name
    if not name.startswith(_SYSTEM_MAP_PREFIX):
        return None
    candidate = name[len(_SYSTEM_MAP_PREFIX) :]
    release = kernel_release_from_banner("Linux version " + candidate)
    return release if release == candidate else None


@dataclass(frozen=True)
class AppendOutcome:
    """What one `append_donor` call did, for the report and for tests.

    ``appended`` false is the idempotent case: the same donor was already there,
    under `_row_identity`'s key. A refusal raises instead.
    """

    #: The document to write. Identical to the input document when the row was
    #: already present *and* every derived figure was already consistent.
    document: dict[str, Any]
    #: Whether the row was new.
    appended: bool
    #: The row's index in ``profiles``, appended or pre-existing.
    index: int
    #: Rows in the merged document.
    total: int


def empty_manifest() -> dict[str, Any]:
    """The manifest a fresh cache directory needs, with no rows in it.

    Carries every key a harvest-written manifest has, so both are the same shape to
    every reader and to `append_donor`'s refresh. ``subsets`` is present with all
    three lists, because "no rows are in ``tiny``" is true here and "no notion of
    subsets" is not.
    """
    return {
        "total_count": 0,
        "profiles": [],
        "subsets": {"tiny": [], "medium": [], "full": []},
        "stats": {"by_distro": {}, "unique_versions": 0},
    }


def load_manifest(path: Path) -> dict[str, Any]:
    """Load the manifest at *path*, or `empty_manifest` when it does not exist.

    An absent file is the fresh-cache case, not an error. An existing file must be
    ``{"profiles": [...]}``-shaped, the only shape the selector reads; anything else,
    or an unreadable file, raises `DonorRegistryError`.
    """
    if not path.exists():
        logger.info("no manifest at %s; starting a new one", path)
        return empty_manifest()
    try:
        with path.open(encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise DonorRegistryError(f"cannot read manifest {path}: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("profiles"), list):
        raise DonorRegistryError(
            f'manifest {path} is not {{"profiles": [...]}}-shaped; '
            f"the profile selector cannot read any other shape"
        )
    return raw


def build_donor_row(
    *,
    banner: str,
    kernel_version: str,
    arch: str,
    isf_path: Path,
    distro: str | None = None,
    require_file: bool = True,
    donor_release: str | None = None,
) -> dict[str, Any]:
    """One manifest row for a donor ISF already written to *isf_path*.

    Raises `DonorRegistryError` on an empty banner or kernel version; an ``arch`` no
    registry alias recognises (it would make the compatibility gate permissive); an
    ``isf_path`` that is not a file; a *banner* not containing *kernel_version*; or a
    *donor_release* (`release_from_system_map_name`) other than *kernel_version* --
    the only check comparing the donor, not the image's own banner, to the image.

    ``arch`` is stored canonically and the banner verbatim (the selector normalises);
    ``distro`` defaults to `profile_selector.distro_from_banner`; no ``path`` key is
    written. *require_file* False is for ``--dry-run``, before the ISF exists.
    """
    _require_identity_fields(banner, kernel_version)
    canonical = _require_canonical_arch(arch)
    resolved = isf_path.expanduser()
    if require_file and not resolved.is_file():
        raise DonorRegistryError(f"isf_path is not a file: {resolved}")
    _require_consistent_release(banner, kernel_version, donor_release)
    return {
        "banner": banner,
        "kernel_version": kernel_version,
        "arch": canonical,
        # `resolve()` rather than `absolute()`: the selector takes an absolute
        # isf_path verbatim, so a row carrying ``..`` or a symlink would keep
        # working only from the directory it was registered in.
        "isf_path": str(resolved.resolve()),
        "filename": resolved.name,
        "distro": distro if distro is not None else distro_from_banner(banner),
    }


def _require_identity_fields(banner: str, kernel_version: str) -> None:
    """Refuse an empty banner or kernel version, banner first."""
    if not banner.strip():
        raise DonorRegistryError(
            "banner is empty; tier T0 matches a banner exactly, so a donor "
            "without one can never be selected by build"
        )
    if not kernel_version.strip():
        raise DonorRegistryError("kernel_version is empty; the selector drops such a row outright")


def _require_canonical_arch(arch: str) -> str:
    """*arch* in its canonical spelling, or a refusal if no alias names it."""
    canonical = canonical_arch_name(arch)
    if canonical is None:
        raise DonorRegistryError(
            f"{arch!r} is not an architecture any registry alias names; an "
            f"unreadable arch makes the donor compatibility gate permissive"
        )
    return canonical


def _require_consistent_release(
    banner: str, kernel_version: str, donor_release: str | None
) -> None:
    """Refuse a banner or donor release that names another build."""
    if kernel_version not in normalise_banner(banner):
        raise DonorRegistryError(
            f"banner does not name kernel version {kernel_version!r}; one of "
            f"the two is from a different build"
        )
    if donor_release is not None and donor_release != kernel_version:
        raise DonorRegistryError(
            f"the donor's own System.map names kernel {donor_release!r}, but "
            f"this row would claim {kernel_version!r}: the donor describes a "
            f"different build from the image. Registering it anyway makes it "
            f"a tier-0 exact-banner match for a kernel it does not describe. "
            f"To register a cross-build donor honestly, give it its own "
            f"identity instead of the image's: pass --banner with the donor "
            f"kernel's banner and --kernel-version {donor_release!r}, and "
            f"leave --dump off"
        )


def _row_identity(row: dict[str, Any]) -> tuple[str, str, str]:
    """What makes two manifest rows the same donor: ``isf_path``, banner, release.

    ``filename`` alone is not unique (a stock kernel and its ``+rt`` variant share
    one), harvest rows key ``isf_path`` as ``""``, and the banner is normalised so a
    trailing newline or NUL does not defeat dedup.
    """
    return (
        str(row.get("isf_path") or ""),
        normalise_banner(str(row.get("banner") or "")),
        str(row.get("kernel_version") or "").strip(),
    )


def conflicting_row(document: dict[str, Any], row: dict[str, Any]) -> dict[str, Any] | None:
    """A registered row already holding *row*'s ``isf_path`` for another build.

    The ISF file is written before any row is appended, so the manifest cannot stop a
    second ``module.dwarf`` overwriting the first one's ISF, but it can see it: the
    append would be a no-op while the manifest goes on describing the donor whose
    bytes are gone. ``None`` when the path is free or holds this same donor, so a
    re-registration stays a no-op.
    """
    target = str(row.get("isf_path") or "")
    if not target:
        return None
    identity = _row_identity(row)
    return next(
        (
            profile
            for profile in document.get("profiles", [])
            if str(profile.get("isf_path") or "") == target and _row_identity(profile) != identity
        ),
        None,
    )


def append_donor(document: dict[str, Any], row: dict[str, Any]) -> AppendOutcome:
    """*document* with *row* appended, unless the same donor is already there.

    Dedup is by `_row_identity`, first wins, so re-running the registering command is
    a no-op. The derived figures present in the document are refreshed on both
    paths, healing a stale ``total_count`` or ``subsets["full"]``; refreshing per key
    passes through any manifest shape this function does not model. Never mutates
    *document*.
    """
    profiles: list[dict[str, Any]] = list(document["profiles"])
    identity = _row_identity(row)
    existing = _first_position_of(profiles, identity)
    if existing is not None:
        index, appended = existing, False
        logger.info("%s is already registered at index %d", row["filename"], index)
    else:
        profiles.append(row)
        index, appended = len(profiles) - 1, True
    return AppendOutcome(
        document=_refreshed_document(document, profiles),
        appended=appended,
        index=index,
        total=len(profiles),
    )


def _first_position_of(
    profiles: list[dict[str, Any]], identity: tuple[str, str, str]
) -> int | None:
    """Index of the first row in *profiles* whose identity is *identity*."""
    return next(
        (
            position
            for position, profile in enumerate(profiles)
            if _row_identity(profile) == identity
        ),
        None,
    )


def _refreshed_document(document: dict[str, Any], profiles: list[dict[str, Any]]) -> dict[str, Any]:
    """*document* carrying *profiles*, with every derived figure it has redone.

    A derived key absent from the input stays absent, rather than inventing a figure
    the harvest did not produce.
    """
    refreshed = dict(document)
    refreshed["profiles"] = profiles
    if "total_count" in refreshed:
        refreshed["total_count"] = len(profiles)
    if "subsets" in refreshed:
        refreshed["subsets"] = _refreshed_subsets(refreshed["subsets"], len(profiles))
    if "stats" in refreshed:
        refreshed["stats"] = _refreshed_stats(refreshed["stats"], profiles)
    return refreshed


def _refreshed_subsets(subsets: Any, profile_count: int) -> Any:
    """``subsets`` with ``full`` re-extended over every row, and nothing else.

    ``full`` is every index, so an append that did not extend it would hide the new
    donor from subset sampling. ``tiny`` and ``medium`` are curated samples of the
    original corpus and are left alone, so a hand-registered donor joins no sample
    until a harvest redraws them; appending never invalidates an existing index. A
    non-dict ``subsets`` or one with no ``full`` passes through untouched.
    """
    if not isinstance(subsets, dict) or "full" not in subsets:
        return subsets
    refreshed = dict(subsets)
    refreshed["full"] = list(range(profile_count))
    return refreshed


def _refreshed_stats(stats: Any, profiles: list[dict[str, Any]]) -> Any:
    """``stats`` recounted over *profiles*, for the keys it already has.

    ``by_distro`` counts rows per non-null ``distro`` label, sorted by label;
    ``unique_versions`` counts distinct non-empty ``kernel_version`` strings. Other
    keys (``version_range``, ``by_major_version``) are preserved and go stale,
    because rebuilding them needs the harvest's version parsers.
    """
    if not isinstance(stats, dict):
        return stats
    refreshed = dict(stats)
    if "by_distro" in refreshed:
        counts = Counter(str(profile["distro"]) for profile in profiles if profile.get("distro"))
        refreshed["by_distro"] = dict(sorted(counts.items()))
    if "unique_versions" in refreshed:
        refreshed["unique_versions"] = len(
            {
                str(profile["kernel_version"])
                for profile in profiles
                if profile.get("kernel_version")
            }
        )
    return refreshed


def write_manifest(path: Path, document: dict[str, Any], *, backup: bool = True) -> None:
    """Write *document* to *path* atomically, keeping one ``.bak`` per run.

    Same-directory temp file plus ``os.replace``, so the selector never reads half a
    manifest; the parent directory is created when missing. The backup is written only
    when a file already exists. This does not use `core.atomic_write.atomic_replace`
    because of the ``.bak``: unlike the reproducible files written through that
    helper, the manifest holds rows an operator can only rebuild by re-registering
    every donor.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if backup and path.exists():
        path.with_suffix(path.suffix + ".bak").write_bytes(path.read_bytes())
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2)  # indent=2 matches the harvest side
            f.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
