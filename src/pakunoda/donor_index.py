"""The bundled donor index: which ISF profiles *exist* upstream, not which ones we hold.

``profile_manifest.json`` answers "which donor ISFs are on this machine?", which is
empty for an operator with a fresh ``PAKUNODA_CACHE_DIR``. This module answers which
donor ISFs exist in ``Abyss-W4tcher/volatility3-symbols``, from a gzipped catalogue
shipped *inside the wheel*, so a selector can say "the exact build is one download
away" instead of "no donor". It is kept apart from `profile_selector` because the
two silences differ: a missing manifest means no donors, while a missing index is a
packaging defect and must not look like "no donors exist".

**Rows are keyed on ``isf_path``, not filename.** Some upstream filenames name two
repository paths with *different* banners (AlmaLinux and RockyLinux realtime kernels,
``.../5.14.0/X.json.xz`` beside ``.../5.14.0/rt/X.json.xz``). The ISF cache stores a
payload under its path, so a filename key could put an ``rt`` donor where the
generic one is expected while tier T0 reports ``exact_banner``. The upstream tree
path under `UPSTREAM_ISF_PREFIX` keeps the rows distinct, and
`profile_selector.resolve_profile_isf_path` resolves it against ``ISF_CACHE_DIR``.

**No network on the read path.** Selection reads only local files, and this module
imports no socket at module scope; ``urllib`` lives in `donor_fetch`. An extraction
whose result depends on whether GitHub was reachable is not a reproducible forensic
measurement. The one exception is `build_catalogue`, an operator-invoked path that
reaches the network through a function-local import and raises where the read path
degrades.
"""

from __future__ import annotations

import base64
import functools
import gzip
import json
import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.arch.registry import canonical_arch_name
from pakunoda.core.atomic_write import atomic_replace
from pakunoda.errors import PakunodaError
from pakunoda.profile_selector import CACHE_ROOT
from pakunoda.scanners.linux_banner_scanner import kernel_release_from_banner

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.donor_fetch import Fetcher

logger = logging.getLogger(__name__)

__all__ = [
    "BUNDLED_INDEX_PATH",
    "CACHE_INDEX_PATH",
    "INDEX_SCHEMA_VERSION",
    "RAW_URL_BASE",
    "REPO_NAME",
    "REPO_OWNER",
    "REPO_REF",
    "UPSTREAM_ISF_PREFIX",
    "CollidingIndexError",
    "DonorIndexError",
    "UpstreamCatalogue",
    "build_catalogue",
    "clear_index_cache",
    "colliding_isf_paths",
    "index_document",
    "index_raw_base",
    "is_fetchable",
    "load_index_document",
    "load_index_profiles",
    "raw_base_for",
    "rows_from_upstream",
    "upstream_url_for",
    "write_index",
]

#: Bump when a reader would mis-read an older document rather than merely miss a
#: field. Adding a key is not a bump; changing what ``isf_path`` means is.
INDEX_SCHEMA_VERSION = 1

#: Marks an ``isf_path`` as "upstream tree path, nothing downloaded yet".
#:
#: It keeps the index's relative paths from colliding with anything an
#: operator's own tooling writes under ``ISF_CACHE_DIR``, and it is the whole
#: test `is_fetchable` performs.
UPSTREAM_ISF_PREFIX = "upstream/"

#: The upstream donor corpus. Abyss-W4tcher's, not the Volatility Foundation's:
#: ``volatilityfoundation/volatility3-symbols`` does not exist and every URL
#: built against it 404s.
REPO_OWNER = "Abyss-W4tcher"
REPO_NAME = "volatility3-symbols"

#: **``master``, never ``main``.** The repository has no ``main`` branch, so a
#: ``/main/`` URL 404s on every fetch.
REPO_REF = "master"


def raw_base_for(ref: str = REPO_REF) -> str:
    """The raw-content root for *ref*, ending with ``/``.

    The one place the URL template lives: `upstream_url_for` refuses a download whose
    base differs from the one the row's ``blob_sha1`` was taken against, so two drifting
    copies of this template would surface as a hash mismatch.
    """
    return f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{ref}/"


#: Raw-content root for the default ``master`` catalogue, used when the catalogue
#: in use names no base of its own. Only a default: a catalogue built with
#: ``--ref`` or ``--url`` carries its own base in the envelope (`index_raw_base`).
RAW_URL_BASE = raw_base_for()

#: The catalogue as shipped inside the wheel; a module-level `Path` so tests can
#: rebind it with ``patch.object``, like `profile_selector`'s cache paths.
#:
#: ``.json.gz`` and not ``.json.xz``: ``*.xz`` is gitignored and hatchling drops
#: gitignored files, so an ``.xz`` catalogue would silently be missing from the
#: wheel. Verify any move with ``git check-ignore -v``.
BUNDLED_INDEX_PATH = Path(__file__).parent / "vendor" / "donor_index.json.gz"

#: A refreshed catalogue under the donor cache root, written by ``donor sync``.
#:
#: The root is `profile_selector.CACHE_ROOT`, which resolves
#: ``PAKUNODA_CACHE_DIR`` once at import; importing it avoids a second, drifting
#: resolution. The cache copy **wins** over the bundled one when it exists: the
#: wheel's copy is frozen at release time and upstream keeps gaining kernels.
CACHE_INDEX_PATH = CACHE_ROOT / "donor_index.json.gz"


class DonorIndexError(PakunodaError):
    """Upstream data that cannot be turned into a row without guessing.

    Raised only by the generation path (`rows_from_upstream`, `write_index`). The
    *read* path never raises -- see `load_index_profiles`.
    """


def _index_path() -> Path | None:
    """Which catalogue to read, cache copy first, or None if there is none.

    Reads the module-level constants on every call so ``patch.object`` on either
    takes effect.
    """
    if CACHE_INDEX_PATH.is_file():
        return CACHE_INDEX_PATH
    if BUNDLED_INDEX_PATH.is_file():
        return BUNDLED_INDEX_PATH
    return None


@dataclass(frozen=True)
class _LoadedIndex:
    """One parsed catalogue: its rows and the upstream it was built against.

    The two travel together because a row's ``blob_sha1`` and ``size`` were taken
    against one raw-content base, and `upstream_url_for` must build its URL against
    that same base or the hash check refuses every correct download. The row dicts
    are shared through the cache and must be treated as read-only.
    """

    raw_base: str
    profiles: tuple[dict[str, Any], ...]


#: What every reader gets when there is no usable catalogue: no rows, and the
#: default upstream, so a fetchable row held without a catalogue still gets a URL.
_EMPTY_INDEX = _LoadedIndex(raw_base=RAW_URL_BASE, profiles=())


@functools.lru_cache(maxsize=1)
def _load_index() -> _LoadedIndex:
    """Parse the catalogue once per process, returning `_EMPTY_INDEX` on failure.

    Never raises: an unparseable catalogue is a wheel defect or a truncated download,
    and neither should abort an extraction. Every way of getting nothing logs, and an
    absent catalogue (packaging defect) is reported differently from an unreadable
    one. Rows dropped for not being objects are counted, so a catalogue that lost
    rows to a bad writer is not mistaken for a small one.
    """
    path = _index_path()
    if path is None:
        _warn_no_index()
        return _EMPTY_INDEX

    document = load_index_document(path, label="Donor index", schema_version=INDEX_SCHEMA_VERSION)
    if document is None:
        return _EMPTY_INDEX
    return _index_from_document(document, path)


def _warn_no_index() -> None:
    """Report an absent catalogue as the packaging defect it is."""
    logger.warning(
        "No donor index on this machine: neither %s nor %s exists. This is "
        "a packaging defect (the wheel ships one) or a cache that was "
        "emptied by hand -- it does not mean no donors exist upstream. "
        "Run 'pakunoda donor sync' to write one.",
        CACHE_INDEX_PATH,
        BUNDLED_INDEX_PATH,
    )


def _index_from_document(document: dict[str, Any], path: Path) -> _LoadedIndex:
    """The loaded index a parsed catalogue *document* at *path* describes."""
    profiles = document.get("profiles")
    if not isinstance(profiles, list):
        logger.warning("Donor index %s carries no 'profiles' list", path)
        return _EMPTY_INDEX

    rows = tuple(row for row in profiles if isinstance(row, dict))
    if len(rows) != len(profiles):
        logger.warning(
            "Donor index %s: dropped %d of %d entries that are not JSON objects",
            path,
            len(profiles) - len(rows),
            len(profiles),
        )
    return _LoadedIndex(raw_base=_document_raw_base(document, path), profiles=rows)


def load_index_document(path: Path, *, label: str, schema_version: int) -> dict[str, Any] | None:
    """The gzip-framed JSON catalogue at *path*, or None with a warning naming why.

    The read ladder shared by `_load_index` and `donor_crc_index._load_crc_index`.
    Three refusals, each logged rather than raised so a damaged catalogue costs a run
    its donors and not the run: bytes that are not a readable gzip JSON stream (a
    truncated copy raises ``EOFError``, not `gzip.BadGzipFile`), a top level that is
    not an object, and a ``schema_version`` other than *schema_version*. *label* names
    the catalogue in the warnings ("Donor index", "CRC index").
    """
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            document = json.load(f)
    except (
        OSError,
        EOFError,
        gzip.BadGzipFile,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ) as exc:
        logger.warning("%s %s exists but cannot be read: %s", label, path, exc)
        return None
    if not isinstance(document, dict):
        logger.warning("%s %s is not a JSON object", label, path)
        return None
    version = document.get("schema_version")
    if version != schema_version:
        logger.warning(
            "%s %s has schema_version %r, expected %d -- ignoring it",
            label,
            path,
            version,
            schema_version,
        )
        return None
    return document


def _document_raw_base(document: Mapping[str, Any], path: Path) -> str:
    """The raw-content root *document* was built against, or the default.

    A catalogue whose envelope names no ``raw_base`` could only have been built
    against `RAW_URL_BASE`, so falling back to it is not a guess. The trailing ``/``
    is restored rather than required, because callers concatenate.
    """
    raw_base = document.get("raw_base")
    if not isinstance(raw_base, str) or not raw_base:
        logger.debug("Donor index %s names no 'raw_base'; using %s", path, RAW_URL_BASE)
        return RAW_URL_BASE
    return raw_base if raw_base.endswith("/") else raw_base + "/"


def _load_index_rows() -> tuple[dict[str, Any], ...]:
    """The parsed catalogue's rows, without its envelope."""
    return _load_index().profiles


def clear_index_cache() -> None:
    """Forget the parsed catalogue.

    For tests that rebind `BUNDLED_INDEX_PATH` or `CACHE_INDEX_PATH`, and for callers
    that write a fresh `CACHE_INDEX_PATH` the same process should then see.
    """
    _load_index.cache_clear()


def index_raw_base() -> str:
    """The raw-content root the catalogue in use was built against.

    Answers "where would a fetch of this row go?", which an operator diagnosing a
    `donor_fetch.FetchReason.HASH_MISMATCH` on a mirrored catalogue needs.
    """
    return _load_index().raw_base


def load_index_profiles(dump_arch: str | None = None) -> list[dict[str, Any]]:
    """Catalogue rows, optionally narrowed to one architecture.

    *dump_arch* accepts any spelling `arch.registry` knows (``amd64``, ``i386``,
    ``x86_64`` ...) and is compared against the row's canonical ``arch``. An
    unrecognised value narrows to nothing: "I do not know that architecture" must not
    read as "all donors are compatible".

    The filter runs outside the cache, so rebinding the catalogue path between calls
    is never served a stale parse. Returns a fresh `list` the caller may mutate.
    """
    rows = _load_index_rows()
    if dump_arch is None:
        return list(rows)

    wanted = canonical_arch_name(dump_arch)
    if wanted is None:
        logger.warning("Unrecognised architecture %r -- no index rows match", dump_arch)
        return []
    return [row for row in rows if row.get("arch") == wanted]


def is_fetchable(row: Mapping[str, Any]) -> bool:
    """Whether *row* names a payload this tool may download.

    The `UPSTREAM_ISF_PREFIX` is the whole test. No operator-written row has that
    shape: `donor_registry.build_donor_row` stores an absolute ``isf_path`` and harvest
    rows carry none, so a merged candidate list can be handed to a fetcher without a
    second provenance field.
    """
    isf_path = row.get("isf_path")
    return isinstance(isf_path, str) and isf_path.startswith(UPSTREAM_ISF_PREFIX)


def upstream_url_for(row: Mapping[str, Any]) -> str | None:
    """Where *row*'s payload lives upstream, or None if it is not fetchable.

    Derived from ``isf_path`` rather than stored beside it, so the two cannot drift.
    The base comes from the loaded catalogue's envelope (`index_raw_base`), not from
    `RAW_URL_BASE`: a catalogue built with ``--ref`` or ``--url`` pins each row's
    ``blob_sha1`` and ``size`` to that source.
    """
    if not is_fetchable(row):
        return None
    repo_path = str(row["isf_path"])[len(UPSTREAM_ISF_PREFIX) :]
    return index_raw_base() + repo_path


def _repo_path_from_url(banner: str, urls: Sequence[str]) -> str:
    """The repository path a ``banners.json`` value names.

    Upstream stores a one-element list of ``https://github.com/<owner>/<repo>/
    raw/<ref>/<path>``. Any other length means one banner maps to two builds, which
    would make the banner key ambiguous, so it raises `DonorIndexError` rather than
    picking the first.
    """
    if len(urls) != 1:
        raise DonorIndexError(f"banner maps to {len(urls)} URLs, expected exactly 1: {banner!r}")
    prefix = f"https://github.com/{REPO_OWNER}/{REPO_NAME}/raw/{REPO_REF}/"
    url = urls[0]
    if not url.startswith(prefix):
        raise DonorIndexError(f"URL does not start with {prefix!r}: {url!r}")
    return url[len(prefix) :]


def rows_from_upstream(
    banners_doc: Mapping[str, Sequence[str]],
    tree_entries: Mapping[str, tuple[str, int]],
) -> list[dict[str, Any]]:
    """Convert upstream's two documents into catalogue rows, sorted by ``isf_path``.

    *banners_doc* is the ``"linux"`` half of ``banners/banners.json`` (base64 banner
    bytes, trailing ``\\n\\0`` included, mapped to a one-element URL list);
    *tree_entries* maps a repository path to its ``(blob_sha1, size)``. Shared by
    ``donor sync`` and the generator script so the writers cannot disagree. Every
    anomaly raises `DonorIndexError` rather than dropping a row, because it means
    upstream changed shape. The sort key is unique, so output is reproducible.
    """
    rows: list[dict[str, Any]] = []
    for encoded, urls in banners_doc.items():
        banner = _decode_banner(encoded)
        repo_path = _repo_path_from_url(banner, urls)
        rows.append(_build_row(banner, repo_path, tree_entries))
    rows.sort(key=lambda row: str(row["isf_path"]))
    return rows


def _decode_banner(encoded: str) -> str:
    """One base64 ``banners.json`` key as banner text, NUL dropped, newline kept.

    The newline is kept, as `donor_registry.build_donor_row` keeps it, because it
    helps tell the real ``linux_banner`` from copies; `profile_selector.normalise_banner`
    strips it before comparing anyway.
    """
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise DonorIndexError(f"banner key is not valid base64: {encoded!r}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DonorIndexError(f"banner is not UTF-8: {encoded!r}") from exc
    return text.rstrip("\x00")


def _build_row(
    banner: str, repo_path: str, tree_entries: Mapping[str, tuple[str, int]]
) -> dict[str, Any]:
    """One catalogue row from a banner and the repository path it names.

    ``distro`` is the repository's directory name, not
    `profile_selector.distro_from_banner`: some AlmaLinux and RockyLinux banners name
    no distributor. ``arch`` is the path's architecture segment, canonicalised
    (``amd64`` -> ``x86_64``), so `profile_selector._profile_arch` takes its declared
    branch; there is deliberately no ``path`` key to sniff instead. ``blob_sha1`` and
    ``size`` come from the trees API, so a download is checked against bytes pinned in
    the wheel; the blob SHA is git's (`donor_fetch.git_blob_sha1`), not the file's.
    """
    parts, arch = _path_parts_and_arch(repo_path)
    kernel_version = kernel_release_from_banner(banner)
    if not kernel_version:
        raise DonorIndexError(f"banner names no kernel release: {banner!r}")

    blob_sha1, size = _tree_entry(tree_entries, repo_path)

    return {
        "banner": banner,
        "kernel_version": kernel_version,
        "distro": parts[0],
        "arch": arch,
        "filename": parts[-1],
        "isf_path": UPSTREAM_ISF_PREFIX + repo_path,
        "blob_sha1": blob_sha1,
        "size": size,
    }


def _tree_entry(tree_entries: Mapping[str, tuple[str, int]], repo_path: str) -> tuple[str, int]:
    """``(blob_sha1, size)`` the trees API recorded for *repo_path*."""
    entry = tree_entries.get(repo_path)
    if entry is None:
        raise DonorIndexError(f"no tree blob for repository path {repo_path!r}")
    return entry


def _path_parts_and_arch(repo_path: str) -> tuple[list[str], str]:
    """*repo_path*'s ``/`` segments and its canonical architecture."""
    parts = repo_path.split("/")
    if len(parts) < 3:
        raise DonorIndexError(f"repository path is too shallow to read: {repo_path!r}")

    arch = canonical_arch_name(parts[1])
    if arch is None:
        raise DonorIndexError(f"unrecognised architecture segment {parts[1]!r} in {repo_path!r}")
    return parts, arch


@dataclass(frozen=True)
class UpstreamCatalogue:
    """One upstream read, converted, counted and checked for collisions.

    The rows and their raw-content base travel together for the reason `_LoadedIndex`
    gives. The two `Counter` censuses are computed once here so ``donor sync`` and the
    generator script report them identically. ``rows`` can be handed straight to
    `index_document`.
    """

    rows: list[dict[str, Any]]
    ref: str
    raw_base: str
    by_arch: Counter[str]
    by_distro: Counter[str]

    @property
    def census(self) -> str:
        """A human-readable report of what was built, including the two hazards.

        Reports ``isf_path`` uniqueness beside ``filename`` collisions, the reason the
        catalogue is keyed on the path. Reporting only: `colliding_isf_paths` decides
        whether the run fails, and `CollidingIndexError` carries this text.
        """
        filenames = Counter(str(row["filename"]) for row in self.rows)
        paths = {str(row["isf_path"]) for row in self.rows}
        collisions = sum(1 for count in filenames.values() if count > 1)
        unique = "unique" if len(paths) == len(self.rows) else "COLLIDING"
        return "\n".join(
            [
                f"rows: {len(self.rows)}",
                f"arch: {dict(sorted(self.by_arch.items()))}",
                f"distro: {dict(sorted(self.by_distro.items()))}",
                f"unique isf_path: {len(paths)} ({unique})",
                f"unique filename: {len(filenames)} ({collisions} names shared by >1 build)",
            ]
        )


class CollidingIndexError(DonorIndexError):
    """Two rows claim one ``isf_path``, so the catalogue must not be written.

    A `DonorIndexError` subclass so a caller's existing handler refuses on it; it
    carries the `census` so the operator sees the numbers beside the refusal.
    """

    def __init__(self, message: str, census: str) -> None:
        super().__init__(message)
        self.census = census


def colliding_isf_paths(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Every ``isf_path`` claimed by more than one row, sorted.

    A collision is the hazard the nested layout exists to prevent: the ISF cache
    stores payload at the path, so two rows sharing one could put an AlmaLinux
    realtime donor where the generic build is expected while tier T0 still reports
    ``exact_banner``.
    """
    counts = Counter(str(row["isf_path"]) for row in rows)
    return sorted(path for path, count in counts.items() if count > 1)


def build_catalogue(
    *,
    ref: str = REPO_REF,
    raw_base: str | None = None,
    fetcher: Fetcher | None = None,
) -> UpstreamCatalogue:
    """Read upstream's two documents, convert them, and refuse a colliding result.

    Derives a base from *ref*, reads ``banners/banners.json`` and the recursive git
    tree, converts with `rows_from_upstream`, and checks with `colliding_isf_paths`.
    *raw_base* overrides the derived base for a private mirror; *ref* still reaches
    the git tree, because a mirror of the raw content is not a mirror of the API.

    Raises `DonorIndexError` on any unreachable or incoherent document and
    `CollidingIndexError` when two rows share an ``isf_path``: this path is one
    operator-invoked command with nothing to fall back on. The fetchers are imported
    inside the function so `urllib` stays off the import path of read-only runs.
    """
    from pakunoda.donor_fetch import fetch_linux_banners, fetch_tree_blobs

    base = raw_base or raw_base_for(ref)
    banners = fetch_linux_banners(base, fetcher=fetcher)
    logger.info("linux banners: %d", len(banners))
    blobs = fetch_tree_blobs(REPO_OWNER, REPO_NAME, ref, fetcher=fetcher)
    logger.info("json.xz blobs: %d", len(blobs))
    rows = rows_from_upstream(banners, blobs)

    catalogue = UpstreamCatalogue(
        rows=rows,
        ref=ref,
        raw_base=base,
        by_arch=Counter(str(row.get("arch")) for row in rows),
        by_distro=Counter(str(row.get("distro")) for row in rows),
    )
    _refuse_collisions(catalogue)
    return catalogue


def _refuse_collisions(catalogue: UpstreamCatalogue) -> None:
    """Raise `CollidingIndexError` when two of *catalogue*'s rows share a path."""
    collisions = colliding_isf_paths(catalogue.rows)
    if collisions:
        raise CollidingIndexError(
            f"{len(collisions)} isf_path values are claimed by more than one "
            f"row, starting with {collisions[0]!r}; refusing to build an index "
            f"in which two builds share a cache path",
            catalogue.census,
        )


def index_document(
    rows: Sequence[Mapping[str, Any]],
    *,
    ref: str = REPO_REF,
    raw_base: str = RAW_URL_BASE,
) -> dict[str, Any]:
    """Wrap *rows* in the envelope `_load_index` expects.

    ``profiles`` matches ``profile_manifest.json``'s key. *ref* and *raw_base* record
    where the rows came from (`upstream_url_for` reads ``raw_base``), and neither is
    derived from the other because a ``--url`` mirror changes the host, not the ref.
    Nothing timestamped goes in, so the output is reproducible from its inputs.
    """
    return {
        "schema_version": INDEX_SCHEMA_VERSION,
        "repo": f"{REPO_OWNER}/{REPO_NAME}",
        "ref": ref,
        "raw_base": raw_base,
        "count": len(rows),
        "profiles": list(rows),
    }


def write_index(path: Path, document: Mapping[str, Any]) -> None:
    """Write *document* to *path* as reproducible, atomically-replaced gzip.

    ``mtime=0`` and ``filename=""`` keep the gzip header a pure function of the input;
    gzip would otherwise take FNAME from `core.atomic_write.atomic_replace`'s random
    temp name. No ``.bak``: this file is reproducible from upstream. Serialising
    before the temp file opens means an unencodable row leaves nothing behind.
    """
    payload = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with (
        atomic_replace(path) as tmp_path,
        tmp_path.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=9, mtime=0) as gz,
    ):
        gz.write(payload)
