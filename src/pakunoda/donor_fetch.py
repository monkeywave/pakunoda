"""Turning a catalogue row into a file in the donor cache, or refusing to.

`donor_index` says which donor ISFs exist upstream; this module puts a payload on
disk. It owns the only outbound connection the tool makes at selection time and the
atomic write that follows. Keeping the socket in one file makes ``--offline`` a
single early return and lets every unit test prove it opened nothing.

**The payload path never raises; the index path does.** `fetch_donor` runs during
selection, walking a ranked candidate list under
`profile_selector.MAX_DONOR_LOAD_ATTEMPTS`, so every failure -- a 404, a truncated
transfer, an error page served with HTTP 200, a full disk -- is an ``ok=False``
`FetchOutcome` with a reason constant rather than an exception that would abandon
the remaining candidates. `fetch_linux_banners` and `fetch_tree_blobs` serve
operator-invoked commands with nothing to fall back on, and raise
`donor_index.DonorIndexError`.

**The payload is parsed before it is kept.** A file in
`profile_selector.ISF_CACHE_DIR` is reused by every later run, and the load path
only warns on an unreadable donor, so a bad payload in the cache fails quietly
forever. GitHub serves rate-limit and not-found pages with HTTP 200, so the only
trustworthy test is whether `core.isf_io.read_isf` can read the bytes; it runs on
the temp file, which is removed unless it passes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from pakunoda import profile_selector
from pakunoda.core.atomic_write import atomic_replace
from pakunoda.core.isf_io import read_isf
from pakunoda.donor_index import DonorIndexError, upstream_url_for
from pakunoda.errors import NotAnISFError
from pakunoda.profile_selector import resolve_profile_isf_path

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "FETCH_REASONS",
    "INDEX_USER_AGENT",
    "FetchOutcome",
    "FetchReason",
    "Fetcher",
    "UrllibFetcher",
    "fetch_donor",
    "fetch_linux_banners",
    "fetch_tree_blobs",
]


#: Seconds any single download may take. Payloads run from a few hundred
#: kilobytes to a few megabytes, and upstream takes seconds to assemble the
#: recursive tree listing, so a minute is generous yet still notices a stall.
#:
#: **This is the only bound on a fetch**: ``extract --timeout`` does not reach a
#: download, so the worst case is `profile_selector.MAX_DONOR_LOAD_ATTEMPTS`
#: candidates each stalling for this long.
DEFAULT_TIMEOUT_SECONDS = 60.0


class FetchReason:
    """The vocabulary of fetch outcomes, as names rather than prose.

    Plain `str` constants rather than an `enum.Enum`, because the value is written
    into provenance JSON and compared in tests; the class gives them one namespace so
    a typo is an `AttributeError`.

    The reasons fall into groups that want different operator responses: refusals
    this tool chose (`NOT_FETCHABLE`, `ALREADY_CACHED`, `OFFLINE`) need none, a stale
    index (`HTTP_404`) needs ``donor sync``, and network or byte failures
    (`NETWORK_ERROR`, `SIZE_MISMATCH`, `HASH_MISMATCH`, `NOT_AN_ISF`) need a retry.
    """

    #: ``--offline`` was asked for. Refused before any socket work; the detail
    #: carries the URL and destination so the operator can fetch by hand.
    OFFLINE = "offline"

    #: `donor_index.is_fetchable` said no: an operator-registered donor with an
    #: absolute ``isf_path``, or a harvest row with none. Not a failure.
    NOT_FETCHABLE = "not_fetchable"

    #: The destination already exists. The only non-``OK`` reason that still
    #: reports ``ok=True``, because the caller's goal -- a readable file at that
    #: path -- is already met.
    ALREADY_CACHED = "already_cached"

    #: Upstream does not have it. Almost always a catalogue that has drifted
    #: from the repository, which ``donor sync`` fixes; the detail says so.
    HTTP_404 = "http_404"

    #: Any other HTTP status: a 500, a 403 rate limit, a redirect loop.
    HTTP_ERROR = "http_error"

    #: DNS failure, refused connection, TLS problem, or a timeout.
    NETWORK_ERROR = "network_error"

    #: The transfer completed but is not the length the catalogue recorded.
    SIZE_MISMATCH = "size_mismatch"

    #: The bytes are the right length and the wrong content.
    HASH_MISMATCH = "hash_mismatch"

    #: The bytes will not parse as an ISF -- an HTML error page served with
    #: HTTP 200 is the case this exists for.
    NOT_AN_ISF = "not_an_isf"

    #: The cache could not be written: full disk, read-only mount, a directory
    #: where a file should be -- or a destination that is not inside the cache
    #: at all, which `_containment_refusal` reports here because it is a refusal
    #: to write rather than a statement about the row or the bytes.
    WRITE_FAILED = "write_failed"

    #: Everything verified and the file is in place.
    OK = "ok"


#: Every reason a `FetchOutcome` may carry. Listed by hand rather than by
#: reflection, so a new constant must be added here deliberately.
FETCH_REASONS: frozenset[str] = frozenset(
    {
        FetchReason.OFFLINE,
        FetchReason.NOT_FETCHABLE,
        FetchReason.ALREADY_CACHED,
        FetchReason.HTTP_404,
        FetchReason.HTTP_ERROR,
        FetchReason.NETWORK_ERROR,
        FetchReason.SIZE_MISMATCH,
        FetchReason.HASH_MISMATCH,
        FetchReason.NOT_AN_ISF,
        FetchReason.WRITE_FAILED,
        FetchReason.OK,
    }
)


@dataclass(frozen=True)
class FetchOutcome:
    """What one `fetch_donor` call did, and why.

    `reason` is always one of `FETCH_REASONS`; `detail` is the human-readable half.
    Both are populated on success too. `sha256` is the hash of the bytes as written,
    computed from the same buffer, so it agrees by construction with the provenance
    hash `pipeline_stages.provenance._donor_file_sha256` later takes of the file.

    `document` is the parse that validated the payload, handed on so the caller does
    not decompress the file a second time. Only `FetchReason.OK` sets it;
    `ALREADY_CACHED` leaves it None, because nothing read that file. It is excluded
    from ``compare`` and ``repr``: it is a cache, not part of the outcome's identity.
    """

    ok: bool
    reason: str
    detail: str
    path: Path | None = None
    sha256: str | None = None
    url: str | None = None
    document: dict[str, Any] | None = field(default=None, compare=False, repr=False)


class Fetcher(Protocol):
    """The seam that keeps the test suite off the network.

    One call, bytes out: the verification chain needs the whole payload in memory to
    hash it anyway, and a bytes-returning protocol is trivial to substitute in tests.
    *timeout* is keyword-only so a substitute cannot misread it positionally.
    """

    def __call__(self, url: str, *, timeout: float) -> bytes:
        """Return the body at *url*, raising on any transport failure."""
        ...


class UrllibFetcher:
    """The real fetcher: stdlib `urllib`, no third-party HTTP client.

    Does not import the research harvester's download helper, which sits behind
    ``--research``. The ``# noqa: S310`` rests on the URL's scheme never coming
    from a row: it comes from the catalogue's raw-content base
    (`donor_index.index_raw_base`) or the fixed GitHub API URL in `fetch_tree_blobs`.

    *user_agent* defaults to sending none, as payload downloads do. The index
    documents send `INDEX_USER_AGENT`: GitHub's API rate-limits anonymous agentless
    requests harder, and some proxies reject them.
    """

    def __init__(self, *, user_agent: str | None = None) -> None:
        self.user_agent = user_agent

    def __call__(self, url: str, *, timeout: float) -> bytes:
        headers = {} if self.user_agent is None else {"User-Agent": self.user_agent}
        request = urllib.request.Request(url, headers=headers)  # noqa: S310
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return bytes(response.read())


#: The User-Agent sent when fetching the two upstream index documents.
INDEX_USER_AGENT = "pakunoda-donor-index/1"


def _fetch_json(url: str, *, fetcher: Fetcher | None = None, timeout: float) -> Any:
    """GET *url* and parse it as JSON, naming the URL in every failure.

    Raises `DonorIndexError` for both an unreachable host and a non-JSON answer, so
    its callers handle one exception type.
    """
    logger.info("GET %s", url)
    try:
        payload = (fetcher or UrllibFetcher(user_agent=INDEX_USER_AGENT))(url, timeout=timeout)
    except (urllib.error.URLError, OSError) as exc:
        raise DonorIndexError(f"could not reach {url}: {exc}") from exc
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DonorIndexError(f"{url} did not answer with JSON: {exc}") from exc


def fetch_linux_banners(
    raw_base: str,
    *,
    fetcher: Fetcher | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, list[str]]:
    """The ``"linux"`` half of upstream's ``banners/banners.json``.

    Raises `DonorIndexError` when the section is missing or empty. The macOS half
    is dropped because the catalogue only answers Linux donor questions.
    """
    document = _fetch_json(raw_base + "banners/banners.json", fetcher=fetcher, timeout=timeout)
    banners = document.get("linux") if isinstance(document, dict) else None
    if not isinstance(banners, dict) or not banners:
        raise DonorIndexError("banners.json carries no non-empty 'linux' section")
    return banners


def fetch_tree_blobs(
    owner: str,
    repo: str,
    ref: str,
    *,
    fetcher: Fetcher | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, tuple[str, int]]:
    """``{repository path: (blob_sha1, size)}`` for every ``.json.xz`` blob.

    A ``truncated`` response raises `DonorIndexError`: GitHub truncates silently
    mid-array, which would drop an arbitrary tail of the corpus and later fail
    `donor_index.rows_from_upstream` as if upstream had deleted files.
    """
    url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{ref}?recursive=1"
    document = _fetch_json(url, fetcher=fetcher, timeout=timeout)
    if not isinstance(document, dict):
        raise DonorIndexError("git trees response is not a JSON object")
    if document.get("truncated"):
        raise DonorIndexError(
            "git trees response is truncated; the index would silently be partial"
        )
    entries = document.get("tree")
    if not isinstance(entries, list):
        raise DonorIndexError("git trees response carries no 'tree' array")
    return {
        entry["path"]: (entry["sha"], int(entry["size"]))
        for entry in entries
        if entry.get("type") == "blob" and str(entry.get("path", "")).endswith(".json.xz")
    }


def fetch_donor(
    row: Mapping[str, Any],
    *,
    fetcher: Fetcher | None = None,
    offline: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> FetchOutcome:
    """Put *row*'s donor ISF in the cache, or say why that did not happen.

    The order of the checks is the contract: `NOT_FETCHABLE`, `ALREADY_CACHED` and
    `OFFLINE` are decided before anything that could open a connection, so an
    operator's own donor, a cached file and an air-gapped run contact nothing. The
    gate is `donor_index.is_fetchable`, asked once inside `upstream_url_for`. Then
    come the download, verification, and the write, last.

    *fetcher* defaults to `UrllibFetcher`. Never raises; see the module docstring.
    """
    url = upstream_url_for(row)
    if url is None:
        return _not_fetchable_outcome(row)

    destination = _cache_destination(row)
    if destination is None:  # pragma: no cover - unreachable past is_fetchable
        return _no_cache_path_outcome(row, url)

    local = _local_outcome(row, url, destination, offline)
    if local is not None:
        return local
    return _download_and_store(row, url, destination, fetcher, timeout)


def _not_fetchable_outcome(row: Mapping[str, Any]) -> FetchOutcome:
    """The refusal for a row that names no upstream payload."""
    return FetchOutcome(
        ok=False,
        reason=FetchReason.NOT_FETCHABLE,
        detail=(
            f"{_row_name(row)} names no upstream payload "
            f"(isf_path={row.get('isf_path')!r}); nothing to fetch"
        ),
    )


def _cache_destination(row: Mapping[str, Any]) -> Path | None:
    """Where *row*'s donor ISF lives in the cache.

    Goes through `resolve_profile_isf_path`, the single resolution the loader and
    `pipeline_stages.provenance._donor_file_sha256` also use. Its None arm is unreachable from
    `fetch_donor`: a URL from `upstream_url_for` proves ``isf_path`` is a non-empty
    relative string.
    """
    return resolve_profile_isf_path(str(row.get("filename") or ""), str(row["isf_path"]))


def _no_cache_path_outcome(  # pragma: no cover - unreachable past is_fetchable
    row: Mapping[str, Any], url: str
) -> FetchOutcome:
    """The refusal for a fetchable row that resolves to no cache path."""
    return FetchOutcome(
        ok=False,
        reason=FetchReason.NOT_FETCHABLE,
        detail=f"{_row_name(row)} resolves to no cache path",
        url=url,
    )


def _local_outcome(
    row: Mapping[str, Any], url: str, destination: Path, offline: bool
) -> FetchOutcome | None:
    """The answer that needs no connection, or None if a download is next.

    ``is_file`` and not ``exists``: a directory at the destination must not be
    reported as ``already_cached`` with ``ok=True``.
    """
    if destination.is_file():
        return FetchOutcome(
            ok=True,
            reason=FetchReason.ALREADY_CACHED,
            detail=f"{destination} is already in the donor cache",
            path=destination,
            url=url,
        )
    if offline:
        return FetchOutcome(
            ok=False,
            reason=FetchReason.OFFLINE,
            detail=(
                f"offline: {_row_name(row)} was not downloaded. "
                f"Fetch {url} by hand and save it as {destination}"
            ),
            url=url,
        )
    return None


def _download_and_store(
    row: Mapping[str, Any],
    url: str,
    destination: Path,
    fetcher: Fetcher | None,
    timeout: float,
) -> FetchOutcome:
    """Download *url*, then hand the bytes to `_verify_and_store`.

    `URLError`, `TimeoutError` and `socket.timeout` are all `OSError` subclasses, so
    the `OSError` arm covers them; `HTTPError` is a `URLError`, so its arm comes first.
    """
    try:
        payload = (fetcher or UrllibFetcher())(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return _refuse_http(row, url, exc)
    except OSError as exc:
        return _refuse(row, url, FetchReason.NETWORK_ERROR, f"could not reach {url}: {exc}")

    return _verify_and_store(row, url, destination, payload)


def _verify_and_store(
    row: Mapping[str, Any], url: str, destination: Path, payload: bytes
) -> FetchOutcome:
    """Check *payload* three ways, then move it into place atomically.

    Size, then git blob hash on the in-memory bytes, then a real parse of the written
    temp file (`core.isf_io.read_isf` detects compression by opening a file); the parse
    runs even with a pinned hash, which an error page could still match. The write
    goes through `core.atomic_write.atomic_replace`, and a parse failure skips the
    replace and removes the temp file. The parsed document is returned on the outcome.
    """
    refusal = _pre_write_refusal(row, url, destination, payload)
    if refusal is not None:
        return refusal

    try:
        document = _write_and_parse(destination, payload)
    except NotAnISFError as exc:
        return _refuse(
            row,
            url,
            FetchReason.NOT_AN_ISF,
            f"{url} returned {len(payload)} bytes that are not an ISF: {exc}",
        )
    except OSError as exc:
        return _refuse(row, url, FetchReason.WRITE_FAILED, f"cannot write {destination}: {exc}")
    return _stored_outcome(url, destination, payload, document)


def _pre_write_refusal(
    row: Mapping[str, Any], url: str, destination: Path, payload: bytes
) -> FetchOutcome | None:
    """Size, hash and containment refusals, in that order, before any write."""
    mismatch = _size_refusal(row, payload) or _hash_refusal(row, payload)
    if mismatch is not None:
        reason, detail = mismatch
        return _refuse(row, url, reason, detail)

    escape = _containment_refusal(destination)
    if escape is not None:
        return _refuse(row, url, FetchReason.WRITE_FAILED, escape)
    return None


def _write_and_parse(destination: Path, payload: bytes) -> dict[str, Any]:
    """Write *payload* to *destination* atomically, committing only if it parses."""
    with atomic_replace(destination) as tmp_path:
        tmp_path.write_bytes(payload)
        return read_isf(tmp_path)


def _stored_outcome(
    url: str, destination: Path, payload: bytes, document: dict[str, Any]
) -> FetchOutcome:
    """The success outcome for a payload now committed at *destination*."""
    return FetchOutcome(
        ok=True,
        reason=FetchReason.OK,
        detail=f"fetched {len(payload)} bytes from {url}",
        path=destination,
        sha256=hashlib.sha256(payload).hexdigest(),
        url=url,
        document=document,
    )


def _containment_refusal(destination: Path) -> str | None:
    """Refuse a destination that is not inside the donor cache.

    Defence in depth: a relative ``isf_path`` such as ``upstream/../../tmp/x`` would
    pass every size and hash gate, and only GitHub's tree format keeps ``..`` out.
    Both sides are ``resolve()``d so a symlinked cache compares equal; `ISF_CACHE_DIR`
    is read through the module on every call so tests can rebind it.
    """
    cache_root = profile_selector.ISF_CACHE_DIR
    try:
        destination.resolve().relative_to(cache_root.resolve())
    except (ValueError, OSError):
        return f"refusing to write {destination}: it is outside the donor cache {cache_root}"
    return None


def _size_refusal(row: Mapping[str, Any], payload: bytes) -> tuple[str, str] | None:
    """Refuse *payload* if the catalogue declared a different length.

    Skipped when the row declares no ``size`` (a catalogue built without the trees
    API), so a stale index does not look like a corrupt corpus. It catches a
    truncated transfer and nothing else; the hash catches wrong bytes of the right
    length.
    """
    declared = row.get("size")
    if not isinstance(declared, int):
        return None
    if len(payload) == declared:
        return None
    return (
        FetchReason.SIZE_MISMATCH,
        f"expected {declared} bytes, got {len(payload)}",
    )


def _hash_refusal(row: Mapping[str, Any], payload: bytes) -> tuple[str, str] | None:
    """Refuse *payload* if it is not the blob the catalogue pinned.

    The catalogue's ``blob_sha1`` is git's blob hash from the trees API, not a plain
    SHA-1 of the content (see `git_blob_sha1`); hashing the payload directly would
    refuse every correct download. Skipped when the row declares no hash.
    """
    declared = row.get("blob_sha1")
    if not isinstance(declared, str) or not declared:
        return None
    actual = git_blob_sha1(payload)
    if actual == declared.lower():
        return None
    return (
        FetchReason.HASH_MISMATCH,
        f"expected git blob {declared}, got {actual}",
    )


def git_blob_sha1(payload: bytes) -> str:
    """The hash git would store *payload* under.

    ``sha1(b"blob <len>\\0" + payload)``. ``usedforsecurity=False`` because this
    identifies a blob rather than authenticating it: hash and bytes arrive over the
    same channel, so it detects corruption and truncation, never tampering.
    """
    header = b"blob %d\0" % len(payload)
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def _refuse_http(row: Mapping[str, Any], url: str, exc: urllib.error.HTTPError) -> FetchOutcome:
    """Split an `HTTPError` into "the index is stale" and everything else.

    A 404 is the expected failure: the bundled catalogue is frozen at release time
    while upstream moves paths, so the detail names ``donor sync``, the command that
    fixes it.
    """
    if exc.code == 404:
        return _refuse(
            row,
            url,
            FetchReason.HTTP_404,
            f"{url} is gone (HTTP 404); the bundled donor index is stale for "
            f"this row -- run 'pakunoda donor sync' to refresh it",
        )
    return _refuse(
        row, url, FetchReason.HTTP_ERROR, f"{url} returned HTTP {exc.code}: {exc.reason}"
    )


def _refuse(row: Mapping[str, Any], url: str, reason: str, detail: str) -> FetchOutcome:
    """Build a failed outcome and log it exactly once.

    Every refusal goes through here, so the log gets one warning per failed donor.
    A warning rather than an error, since the caller may still have other
    candidates.
    """
    logger.warning("Donor fetch refused (%s) for %s: %s", reason, _row_name(row), detail)
    return FetchOutcome(ok=False, reason=reason, detail=detail, url=url)


def _row_name(row: Mapping[str, Any]) -> str:
    """How a row is named in a log line or a refusal.

    ``isf_path`` first, because filenames collide between the generic and ``rt``
    trees (see `donor_index`) and a filename could name the wrong build.
    """
    for key in ("isf_path", "filename", "banner"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return "<unnamed donor row>"
