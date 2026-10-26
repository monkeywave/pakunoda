"""The bundled donor index: which ISF profiles *exist* upstream, not which ones we hold.

``profile_manifest.json`` answers one question -- "which donor ISFs are on this
machine?" -- and `profile_selector` can only ever rank what it answers with.
That is the right question for a harvester and the wrong one for the operator
this tool is written for, who is holding a memory image of an unknown kernel and
an empty ``PAKUNODA_CACHE_DIR``. For that operator the manifest is empty, every
tier reports nothing, and the 15 GB corpus that would have matched their kernel
exactly is invisible because it was never downloaded.

This module owns the other question: which donor ISFs exist in
``Abyss-W4tcher/volatility3-symbols``, shipped as a ~700 KB gzipped catalogue
*inside the wheel*. It is a catalogue, not a cache -- 11,123 rows naming files
that are still on GitHub -- so a selector reading it can say "the exact build is
one download away" instead of "no donor". The payload itself is still fetched
later and by a different module; see the "No network here" note below.

**Why a separate module rather than more of `profile_selector`.** The selector
decides *ranking*; the index decides *existence*, and the two have different
failure modes. A missing manifest means the operator has no donors and
selection should decline. A missing index means this build of the wheel
shipped without its data file, which is a packaging defect and must not look
like "no donors exist". Keeping them apart keeps those two silences
distinguishable, and keeps the selector unaware of GitHub.

**The `isf_path` design is the point of the file.** 400 of the 11,123 upstream
filenames name two different repository paths carrying *different* banners --
the AlmaLinux and RockyLinux realtime kernels, ``.../5.14.0/X.json.xz`` beside
``.../5.14.0/rt/X.json.xz``. The ISF cache stores payload flat as
``ISF_CACHE_DIR/<filename>``, so a row keyed on filename alone cannot tell those
two builds apart: an ``rt`` donor could sit where the generic one is expected
while tier T0 reports ``exact_banner``, the strongest tier there is. Recording
the upstream tree path under `UPSTREAM_ISF_PREFIX` is what makes the two rows
distinct. `profile_selector.resolve_profile_isf_path` already resolves a
**relative** ``isf_path`` against ``ISF_CACHE_DIR`` and its own docstring calls
that branch "forward compatibility -- read support landing before any writer
emits it". This module is that writer.

**No network on the read path.** Every byte the *selection* path reads comes
from a local file, and this module imports no socket at module scope.
``urllib`` lives in `donor_fetch`, which both downloads a payload and reads the
two upstream documents `experiments/build_donor_index.py` regenerates the
bundled catalogue from. The reason is the
same one `donor_registry` gives for refusing to run at extract time: an
extraction whose result depends on whether GitHub was reachable is not a
reproducible forensic measurement. Reading a catalogue cannot fail that way;
fetching can.

The one exception is `build_catalogue`, which exists because ``donor sync``
and the generator script performed the same five-step upstream read in two
hand-written copies -- and only one of them refused a colliding ``isf_path``.
It reaches the network *through* `donor_fetch`, by a function-local import, so
the rule above still holds for every run that only reads: nothing here puts
``urllib`` on the import path, and no code reached during selection can call
it. It is also the operator-invoked half of the split this module and
`donor_fetch` both document -- it raises where the read path degrades.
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
#: Load-bearing in two directions. It keeps the index's relative paths from
#: colliding with anything an operator's own tooling might write under
#: ``ISF_CACHE_DIR``, and it is the whole test `is_fetchable` performs -- so the
#: question "may I download this?" has exactly one answer, stored in exactly one
#: field.
UPSTREAM_ISF_PREFIX = "upstream/"

#: The upstream donor corpus. Abyss-W4tcher's, not the Volatility Foundation's:
#: ``volatilityfoundation/volatility3-symbols`` does not exist and every URL
#: built against it 404s.
REPO_OWNER = "Abyss-W4tcher"
REPO_NAME = "volatility3-symbols"

#: **``master``, never ``main``.** The repository has no ``main`` branch. A
#: stale helper script still sitting in the operator's cache builds ``/main/``
#: URLs and therefore 404s on every single fetch, which reads as "the corpus is
#: gone" rather than "the branch name is wrong". Recorded here so nobody
#: re-derives it from a 404.
REPO_REF = "master"


#: Raw-content root for the default ``master`` catalogue: what
#: ``banners/banners.json`` is read from at generation time and what every
#: payload URL is built against when the catalogue in use names no base of its
#: own. Ends with ``/`` so callers concatenate rather than guess at separators.
#:
#: **It is the default, not the truth.** A catalogue built with ``--ref`` or
#: ``--url`` pins its rows' ``blob_sha1`` and ``size`` to *that* source, so
#: deriving payload URLs from this constant regardless would download
#: ``master``'s bytes and refuse them at the hash check -- which reads to an
#: operator as "GitHub served me an error page" rather than "the catalogue and
#: the download disagree about where upstream is". The base the index was built
#: against therefore travels *in the envelope*; see `index_document` and
#: `index_raw_base`.
def raw_base_for(ref: str = REPO_REF) -> str:
    """The raw-content root for *ref*, built the one way it is ever built.

    This f-string was spelled out three times -- here, in ``donor sync``, and
    in `experiments/build_donor_index.py` -- each deriving the same URL for a
    ref the operator chose. That is a worse duplication than it looks, because
    `upstream_url_for` refuses a download whose base disagrees with the base
    the row's ``blob_sha1`` was measured against, and the refusal surfaces as a
    hash mismatch. An operator reads that as "the server sent me an error
    page", not as "two copies of one URL template drifted".

    Ends with ``/`` for the same reason `RAW_URL_BASE` does: every caller
    concatenates a repository path onto it.
    """
    return f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{ref}/"


RAW_URL_BASE = raw_base_for()

#: The catalogue as shipped inside the wheel.
#:
#: A module-level `Path` object on purpose, exactly as `profile_selector` keeps
#: ``PROFILE_MANIFEST_PATH`` and ``ISF_CACHE_DIR``: `tests/unit/test_cache_paths.py`
#: pins that those constants stay rebindable with ``patch.object``, and 28 test
#: sites depend on it. Computing this inside a function, or making it a `str`,
#: would break that pattern for no gain.
#:
#: ``.json.gz`` and not ``.json.xz`` for a packaging reason that is invisible
#: until the wheel is built: ``.gitignore`` carries a bare ``.xz`` and ``*.xz``,
#: hatchling's only inclusion rule is ``packages = ["src/pakunoda"]``, and
#: hatchling drops gitignored files. An ``.xz`` catalogue would silently not be
#: in the wheel at all. Verify any move with ``git check-ignore -v``.
BUNDLED_INDEX_PATH = Path(__file__).parent / "vendor" / "donor_index.json.gz"

#: A refreshed catalogue under the donor cache root, written by ``donor sync``.
#:
#: The root comes from `profile_selector` rather than being re-derived: that
#: module resolves ``PAKUNODA_CACHE_DIR`` once at import, and its ``_cache_root``
#: docstring explains why re-reading the variable later is wrong. Importing the
#: root it already exports is how this module inherits that single resolution
#: instead of making a second, drifting one -- the same argument
#: `donor_registry` makes for importing from the selector rather than
#: rebuilding a cache path.
#:
#: It is `CACHE_ROOT` and not ``PROFILE_MANIFEST_PATH.parent``, which is what
#: this said until the dependency was stated honestly. The catalogue does not
#: sit beside the manifest because of anything about the manifest; both sit
#: under the cache root because that is what they are caches of, and deriving
#: one file's directory from another file's name makes a rename of the
#: manifest silently relocate the index.
#:
#: The cache copy **wins** over the bundled one when it exists: the wheel's copy
#: is frozen at release time and upstream gains kernels weekly, so a refreshed
#: catalogue is by construction the better answer.
CACHE_INDEX_PATH = CACHE_ROOT / "donor_index.json.gz"


class DonorIndexError(PakunodaError):
    """Upstream data that cannot be turned into a row without guessing.

    Raised only by the generation path (`rows_from_upstream`, `write_index`).
    The *read* path never raises -- see `load_index_profiles`.
    """


def _index_path() -> Path | None:
    """Which catalogue to read, cache copy first, or None if there is none.

    Read through the module-level constants on every call rather than captured
    at import, so ``patch.object`` on either constant takes effect.
    """
    if CACHE_INDEX_PATH.is_file():
        return CACHE_INDEX_PATH
    if BUNDLED_INDEX_PATH.is_file():
        return BUNDLED_INDEX_PATH
    return None


@dataclass(frozen=True)
class _LoadedIndex:
    """One parsed catalogue: its rows and the upstream it was built against.

    The two travel together because they are one fact. A row's ``blob_sha1``
    and ``size`` were measured against a particular ref on a particular host,
    and `upstream_url_for` must build its URL against the *same* one or the
    hash check refuses every correct download. Returning the rows alone -- as
    this did while `RAW_URL_BASE` was assumed to be the only source -- is what
    let ``--ref`` and ``--url`` produce a catalogue every fetch refused.

    Frozen, per the project's value-object rule, and holding a `tuple` rather
    than a `list` so a caller cannot mutate the cached parse for everybody
    else. The row dicts themselves are shared and must be treated as read-only;
    nothing in this module writes to them.
    """

    raw_base: str
    profiles: tuple[dict[str, Any], ...]


#: What every reader gets when there is no usable catalogue: no rows, and the
#: default upstream. `RAW_URL_BASE` rather than an empty string so a caller
#: that somehow holds a fetchable row without a catalogue behind it still
#: builds the URL it would have built before the envelope carried a base.
_EMPTY_INDEX = _LoadedIndex(raw_base=RAW_URL_BASE, profiles=())


@functools.lru_cache(maxsize=1)
def _load_index() -> _LoadedIndex:
    """Parse the catalogue once per process, returning `_EMPTY_INDEX` on failure.

    Cached because the cost is real and the input is not: 11,123 rows through
    gunzip plus `json.loads` is tens of milliseconds, and donor selection would
    otherwise pay it on every candidate walk. The file is fixed for the life of
    a run for the same reason `generators.isf_validator._load_isf_schema` caches
    the ISF schema.

    **Never raises**, mirroring `profile_selector._load_manifest_profiles` and
    `generators.isf_validator._load_isf_schema`. A catalogue that will not parse
    is a defect in the wheel or a truncated download, and neither is a reason to
    abort an extraction that has other donors -- or none, which is a fine
    answer.

    **Every way of getting nothing logs, and the two silences stay apart.** The
    module docstring's whole argument is that "the operator has no donors" and
    "this wheel shipped without its data file" must not read the same, so an
    absent catalogue is reported as the packaging defect it is, while a present
    one that will not parse names the file and the reason. Rows dropped for not
    being objects are counted rather than discarded in silence: a catalogue
    that lost half its rows to a bad writer would otherwise be indistinguishable
    from a small one.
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

    The read ladder every catalogue in the wheel shares: `_load_index` for the
    donor index and `donor_crc_index._load_crc_index` for the CRC index, which
    used to carry a second copy of it. Three refusals, each logged rather than
    raised because a damaged catalogue must cost a run its donors and not the
    run: bytes that are not a readable gzip JSON stream (a truncated copy
    raises ``EOFError``, not `gzip.BadGzipFile`), a top level that is not an
    object, and a ``schema_version`` the reader does not know. *label* is how
    the warnings name the catalogue ("Donor index", "CRC index"), so each
    reader's messages stay the ones its tests pin.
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

    A catalogue written before the envelope carried ``raw_base`` -- every one
    shipped up to that point -- names none, and for those `RAW_URL_BASE` is the
    right answer by construction: they could only have been built against it,
    because nothing else was ever used to build one. Falling back silently is
    therefore not a guess, and is why this did not need a
    `INDEX_SCHEMA_VERSION` bump: an older reader misses the field, it does not
    mis-read it.

    The trailing ``/`` is restored rather than required. Callers concatenate,
    and a base stored without one would silently glue the repository path onto
    the ref.
    """
    raw_base = document.get("raw_base")
    if not isinstance(raw_base, str) or not raw_base:
        logger.debug("Donor index %s names no 'raw_base'; using %s", path, RAW_URL_BASE)
        return RAW_URL_BASE
    return raw_base if raw_base.endswith("/") else raw_base + "/"


def _load_index_rows() -> tuple[dict[str, Any], ...]:
    """The parsed catalogue's rows, without its envelope.

    A thin accessor over `_load_index` so the row readers below do not each
    have to know that a catalogue carries a source as well as its rows.
    """
    return _load_index().profiles


def clear_index_cache() -> None:
    """Forget the parsed catalogue.

    Needed by exactly two callers: a test that rebinds `BUNDLED_INDEX_PATH` or
    `CACHE_INDEX_PATH` with ``patch.object``, and ``donor sync`` after it writes
    a fresh `CACHE_INDEX_PATH` that the same process should then see.
    """
    _load_index.cache_clear()


def index_raw_base() -> str:
    """The raw-content root the catalogue in use was built against.

    Exported because it is the answer to "where would a fetch of this row go?",
    which an operator diagnosing a `donor_fetch.FetchReason.HASH_MISMATCH` on a
    mirrored catalogue needs and cannot otherwise get. `upstream_url_for` is
    its one caller inside the tool.
    """
    return _load_index().raw_base


def load_index_profiles(dump_arch: str | None = None) -> list[dict[str, Any]]:
    """Catalogue rows, optionally narrowed to one architecture.

    *dump_arch* accepts any spelling `arch.registry` knows (``amd64``, ``i386``,
    ``x86_64`` ...) and is compared against the row's canonical ``arch``. An
    unrecognised value narrows to nothing rather than silently widening to
    everything: "I do not know that architecture" must not read as "all donors
    are compatible", which is the permissive-gate failure
    `profile_selector._profile_arch` documents at length.

    The filter is applied **outside** the cache deliberately. Caching
    ``load_index_profiles(arch)`` would key on the argument and look correct,
    but a test that switches architecture between calls would then be served a
    parse from a catalogue path it had since rebound. Cache the parse, filter
    per call: the parse is the expensive half anyway.

    A fresh `list` per call, so a caller may sort or filter it in place without
    corrupting the shared parse.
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

    The `UPSTREAM_ISF_PREFIX` is the **whole** test, as that constant's own
    comment says: one question, one answer, one field. A prefixed path is a
    shape no operator-written row has. `donor_registry.build_donor_row` stores
    an absolute ``isf_path`` via ``resolve()``; the 8,588 harvest rows carry no
    ``isf_path`` at all; the 168 ARM64 rows are absolute. So a row from the
    operator's own manifest can never be mistaken for something to fetch, and a
    fetcher can be handed the merged candidate list without a second provenance
    field to keep in sync.

    A prefixed path is relative by construction -- ``upstream/`` is not a root
    on any platform, and ``expanduser`` only expands a *leading* ``~`` -- so
    the ``is_absolute()`` test this used to end with could never fire. It was
    dropped rather than kept as a restatement, because a guard that reads as
    substance and is unconditionally true teaches the next reader that
    relative-ness is the rule; the prefix is.
    """
    isf_path = row.get("isf_path")
    return isinstance(isf_path, str) and isf_path.startswith(UPSTREAM_ISF_PREFIX)


def upstream_url_for(row: Mapping[str, Any]) -> str | None:
    """Where *row*'s payload lives upstream, or None if it is not fetchable.

    Derived from ``isf_path`` rather than stored beside it. One field, one
    truth: a stored ``url`` and a stored ``isf_path`` are two statements of the
    same fact, and `profile_selector.resolve_profile_isf_path` already makes
    this argument about two hand-rolled path resolutions drifting into a
    ``sha256: null``-for-a-loaded-donor bug. It also keeps the catalogue about
    11,123 URLs smaller, which is not the reason but is a pleasant consequence.

    The *base* comes from the loaded catalogue's envelope rather than from
    `RAW_URL_BASE`, and that is the half that was wrong: a catalogue built with
    ``--ref`` or ``--url`` pins each row's ``blob_sha1`` and ``size`` to that
    source, so building the URL from the constant downloaded ``master``'s bytes
    and refused them at the hash check. See `index_raw_base`.
    """
    if not is_fetchable(row):
        return None
    repo_path = str(row["isf_path"])[len(UPSTREAM_ISF_PREFIX) :]
    return index_raw_base() + repo_path


def _repo_path_from_url(banner: str, urls: Sequence[str]) -> str:
    """The repository path a ``banners.json`` value names.

    Upstream stores a one-element list of ``https://github.com/<owner>/<repo>/
    raw/<ref>/<path>``. A value with any other length means one banner maps to
    two builds, which would make the catalogue's banner key ambiguous at exactly
    the tier that claims to identify a build uniquely -- so it is refused, not
    resolved by picking the first.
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
    """Convert upstream's two documents into catalogue rows.

    *banners_doc* is the ``"linux"`` half of ``banners/banners.json``: base64 of
    the banner bytes (trailing ``\\n\\0`` included) mapped to a one-element list
    holding the payload URL. *tree_entries* maps a repository path to its
    ``(blob_sha1, size)`` from the git trees API.

    It lives here rather than in the generator script so that ``donor sync`` --
    which will do the same conversion against a live fetch -- cannot drift from
    the script that produced the bundled bytes. A catalogue whose two writers
    disagree about what ``arch`` or ``isf_path`` mean is worse than no catalogue.

    Every anomaly is a **hard error**, never a dropped row. All five were
    measured to occur zero times across all 11,123 rows, so any of them means
    upstream changed shape -- and a generator that quietly emits 11,000 rows
    instead of 11,123 hides that change until a selection mysteriously misses.

    Rows come back sorted by ``isf_path``, which is unique across the corpus, so
    two runs over the same inputs produce byte-identical output.
    """
    rows: list[dict[str, Any]] = []
    for encoded, urls in banners_doc.items():
        banner = _decode_banner(encoded)
        repo_path = _repo_path_from_url(banner, urls)
        rows.append(_build_row(banner, repo_path, tree_entries))
    rows.sort(key=lambda row: str(row["isf_path"]))
    return rows


def _decode_banner(encoded: str) -> str:
    """One base64 ``banners.json`` key as banner text.

    Upstream's keys decode to the banner bytes as they sit in ``.rodata``,
    terminating ``\\n\\0`` and all. The NUL is dropped and the **newline is
    kept**: `donor_registry.build_donor_row` stores banners verbatim for the
    same reason, and that byte is what identified the real ``linux_banner``
    among several copies of one version string in ``dump.mem``. Comparison goes
    through `profile_selector.normalise_banner`, which strips both, so keeping
    it costs nothing and discards no evidence.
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

    ``distro`` is the repository's own directory name and **not**
    `profile_selector.distro_from_banner`. The two agree on 8,324 of 8,356
    labelled rows and the directory is strictly more informative: 32 AlmaLinux
    and RockyLinux banners name no distributor at all, so the banner reading
    returns None where the directory says ``AlmaLinux``. The 8,588 existing
    harvest rows already carry the directory name, so this keeps one vocabulary
    across both halves of a merged candidate list.

    ``arch`` is the path's architecture segment through
    `arch.registry.canonical_arch_name`: ``amd64`` in, ``x86_64`` out; ``i386``
    in, ``x86_32`` out. That is the rule `donor_registry.build_donor_row`
    already applies, and storing the canonical spelling is what lets
    `profile_selector._profile_arch` take its declared branch instead of falling
    through to path sniffing.

    There is deliberately **no** ``path`` key. It feeds only that sniffing
    branch, which `donor_registry` calls the weaker one, and a second weaker
    statement of a fact already stated by ``arch`` can only drift from it.

    ``blob_sha1`` and ``size`` come from the trees API so a later download can be
    checked against bytes pinned in the wheel rather than trusted from the wire.
    The API's blob SHA is git's, not the file's: it is
    ``sha1(b"blob %d\\0" % len + content)``, confirmed against a real
    620,084-byte download.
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

    The rows and the source they came from travel together for the same reason
    `_LoadedIndex` keeps them together: a row's ``blob_sha1`` and ``size`` were
    measured against one raw-content base, and separating them is what let a
    ``--ref`` build produce a catalogue every fetch refused.

    The two `Counter` censuses are here rather than recomputed by each caller
    because both callers want exactly them -- ``donor sync`` prints them and
    the generator script prints them -- and a census computed twice from one
    list is a census that can be worded two ways.

    Frozen, per the project's value-object rule; ``rows`` is the `list` the
    conversion produced and the caller is free to hand it straight to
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

        ``isf_path`` uniqueness and ``filename`` collisions are both printed
        because they are the two halves of one argument: the catalogue is keyed
        on the path precisely because 400 filenames are shared by two different
        builds.

        Reporting only. `colliding_isf_paths` is what decides whether the run
        fails; this exists so the operator sees the whole census beside the
        refusal rather than a bare error with no numbers next to it, which is
        why `CollidingIndexError` carries it.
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

    A `DonorIndexError` subclass so both callers' existing single handler --
    ``donor sync``'s ``_fail`` and the generator's ``sys.exit(1)`` -- refuses
    on it without a second arm. The `census` it carries is the reason it is a
    type of its own: the generator printed the whole census *before* the
    refusal so the operator could see the numbers, and a plain error raised
    from inside `build_catalogue` would have taken that away.
    """

    def __init__(self, message: str, census: str) -> None:
        super().__init__(message)
        self.census = census


def colliding_isf_paths(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Every ``isf_path`` claimed by more than one row, sorted.

    A collision here is the **one hazard the whole nested layout exists to
    prevent**, not a cosmetic defect. The ISF cache stores payload at the path,
    so two rows sharing one would put an AlmaLinux realtime donor where the
    generic build is expected while tier T0 still reports ``exact_banner`` --
    the strongest tier there is, asserting a match nobody established.

    It used to live in `experiments/build_donor_index.py`, where the generator
    refused on it and ``donor sync`` -- writing the same catalogue from the
    same two documents into the cache, where it *wins* over the bundled copy --
    had no equivalent and wrote unchecked.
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

    Five steps in one order -- derive a base from a ref, read
    ``banners/banners.json``, read the recursive git tree, convert, check --
    which ``donor sync`` and `experiments/build_donor_index.py` each performed
    by hand. The *conversion* was already shared, deliberately, so the wheel's
    catalogue and a refreshed one cannot come to mean different things; the
    reads around it were not, and the collision check existed on only one side.

    *raw_base* overrides the base `raw_base_for` would derive, for a private
    mirror. *ref* still reaches the git tree in that case, because a mirror of
    the raw content is not a mirror of the API.

    Raises `DonorIndexError` on any unreachable or incoherent document and
    `CollidingIndexError` -- which is one -- when two rows share an
    ``isf_path``. Raising rather than degrading is this path's rule: both
    callers are one operator-invoked command with one thing to do and nothing
    to fall back on. See `donor_fetch`'s module docstring for the other half of
    that split.

    The two fetchers are imported **inside** the function. This module's own
    docstring promises that no byte it reads comes from the network, and an
    import at module scope would put `urllib` on the import path of every run
    that only ever reads the bundled catalogue.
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

    ``profiles`` rather than ``rows`` so the catalogue and
    ``profile_manifest.json`` name the same thing the same way; a reader holding
    either document can reach the list without knowing which one it has.

    *ref* and *raw_base* say **where these rows came from**, and both are
    written rather than assumed. ``ref`` was already in the envelope and was
    always the `REPO_REF` constant, so a ``donor sync --ref X`` reported ``X``
    over a document that claimed ``master``; ``raw_base`` is new and is the one
    `upstream_url_for` reads, so a catalogue built against a mirror or a
    non-default ref now fetches from the source its hashes were measured
    against. Keyword-only and defaulted, so the ordinary call -- and the four
    test sites that make one -- still says ``index_document(rows)``.

    Both default to the constants rather than being derived from each other. A
    ``raw_base`` computed from ``ref`` would be wrong for ``--url``, where the
    host changes and the ref does not, and a ``ref`` parsed back out of a
    mirror's URL would be a guess about somebody else's path layout.

    Nothing timestamped goes in. The generator's output must be reproducible
    byte for byte from its two inputs -- that is what makes "the wheel's
    catalogue is stale" answerable by regenerating and diffing, and it is why
    `write_index` pins the gzip mtime as well.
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

    ``mtime=0`` and ``compresslevel=9``: gzip stamps the source mtime into its
    header by default, so two runs over identical inputs would otherwise differ
    in eight bytes and every regeneration would look like a content change in
    ``git diff``. Pinning it makes the file a pure function of its inputs.

    Same-directory temp file plus `os.replace`, through
    `core.atomic_write.atomic_replace`: `os.replace` is atomic only within one
    filesystem, and a reader must never see half a catalogue. That rationale,
    written out here and in `donor_fetch._verify_and_store` and in
    `donor_registry.write_manifest`, now lives on the helper in full. No
    ``.bak`` here, unlike the manifest -- the manifest accumulates rows an
    operator can only regenerate by re-registering every donor by hand,
    whereas this file is reproducible from two URLs, which is also why
    `write_manifest` keeps its own copy of the discipline rather than adopting
    this one.

    ``filename=""`` belongs to the same reproducibility argument and is not
    decoration. `gzip.GzipFile` takes the name for its FNAME field from
    ``fileobj.name`` when it is not told one, and the fileobj here is opened
    from `core.atomic_write.atomic_replace`'s **temp** path -- a fresh
    ``donor_index.json.gz.<random>.tmp`` every run -- so the header would carry
    a different string each time and two runs over identical inputs would
    differ. The previous form wrote through `os.fdopen`, whose ``name`` is an
    integer that gzip ignores, so this was true by accident before and is
    stated now. `tests/unit/test_donor_index_refusals.py` catches it either
    way.

    The serialisation happens **before** the temp file exists. A document that
    will not serialise -- a row carrying something `json` cannot encode -- used
    to raise between `mkstemp` and `os.fdopen`, where the handler unlinks the
    temp file and leaks the descriptor it never wrapped. Nothing is opened
    until there are bytes to write, and that ordering is why the `json.dumps`
    below sits outside the ``with``.
    """
    payload = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with (
        atomic_replace(path) as tmp_path,
        tmp_path.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=9, mtime=0) as gz,
    ):
        gz.write(payload)
