"""Turning a catalogue row into a file in the donor cache, or refusing to.

`donor_index` answers "which donor ISFs *exist* upstream?" from 11,123 rows
shipped inside the wheel. That answer is only useful if something can then put
the payload on disk, and this module is that something: it owns the single
outbound connection this tool ever makes at selection time, and it owns the
atomic write that follows.

**Why the network lives here and nowhere else.** `donor_index`'s own module
docstring makes the argument -- an extraction whose result depends on whether
GitHub was reachable is not a reproducible forensic measurement -- and then
names this module as the one place that is allowed to depend on it. Keeping the
socket in one file is what makes ``--offline`` a single early return rather than
a property every caller has to remember to check, and what lets every unit test
in the suite prove it opened nothing.

**The payload path never raises; the index path does.** That split is the
rule, and it is the same one `donor_index` and `experiments/build_donor_index.py`
follow: code reached during *selection* degrades and returns data, code an
operator *invoked by name* raises. So `fetch_donor` answers every failure -- a
404, a truncated transfer, a GitHub error page served with HTTP 200, a full
disk -- with an ``ok=False`` `FetchOutcome` carrying a reason constant, because
its caller is walking a ranked candidate list under
`profile_selector.MAX_DONOR_LOAD_ATTEMPTS` and a raised exception there would
abandon an extraction that had four more donors to try. A refusal is data, not
an error.

`fetch_linux_banners` and `fetch_tree_blobs` are the other half and raise
`donor_index.DonorIndexError`, because their only callers are ``donor sync``
and the generator script, both of which are one operator-invoked command with
one thing to do and nothing to fall back to. A refusal there *is* an error, and
both already map that one type onto their refusal exit code.

**Why the payload is parsed before it is kept.** `os.replace` is the last step
on purpose. A file that reaches `profile_selector.ISF_CACHE_DIR` is indexed by
name and reused by every later run, and the load path *warns* rather than
raises when it cannot read a donor -- so a bad payload written into the cache
does not fail loudly once, it fails quietly forever. GitHub serves its rate
limit and its "not found" pages with HTTP 200 and an HTML body, which no status
check catches, so the only trustworthy test is whether `core.isf_io.read_isf`
can read the bytes. It runs against the temp file, and the temp file is removed
unless it passes.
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


#: Seconds any single donor download may take, matching the 60 the existing
#: harvester (`research.hmm.training.harvester._download_file`) already uses --
#: the corpus's payloads run from a few hundred kilobytes to a few megabytes,
#: so a minute is generous for the file and short enough to notice a stalled
#: socket.
#:
#: **This is the only bound on a fetch**, and R163 did not change that. What
#: R163 changed is the *scan*: the no-BTF donor leg now runs `KallsymsScanner`
#: under the run's deadline, so ``extract --timeout`` bounds that leg's
#: scanning. It still does not reach this code. The deadline is checked
#: between pipeline stages and inside the two scanners, and a download is
#: neither. So the worst case an operator can experience is still
#: `profile_selector.MAX_DONOR_LOAD_ATTEMPTS` (5) candidates each stalling for
#: this long -- five minutes -- and that product, not this number alone, is the
#: figure to quote when the bound is argued about.
#:
#: It is also the default for the two *index* documents below, where it was
#: measured independently and lands on the same number: the recursive tree
#: response is a single multi-megabyte JSON document that upstream takes about
#: ten seconds to assemble, and ``banners.json`` is comparable. A minute leaves
#: room for both and still fails rather than hanging when GitHub is
#: unreachable. (This paragraph is `experiments/build_donor_index.py`'s
#: former ``TIMEOUT_SECONDS`` rationale, moved here with the code it described.)
DEFAULT_TIMEOUT_SECONDS = 60.0


class FetchReason:
    """The vocabulary of fetch outcomes, as names rather than prose.

    A class of constants rather than an `enum.Enum` for the same reason
    `pipeline` stamps ``selection_tier`` as a plain string: the value is written
    into provenance JSON and compared in tests, and a bare `str` round-trips
    through both without anybody remembering ``.value``. The class exists only
    to give the names one namespace, so a caller writes
    ``FetchReason.HTTP_404`` and a typo is an `AttributeError` at the call site
    instead of a comparison that is quietly always false.

    The taxonomy separates refusals this tool *chose* (`NOT_FETCHABLE`,
    `ALREADY_CACHED`, `OFFLINE`) from failures the world imposed, and within
    the latter separates "the index is stale" (`HTTP_404`) from "the network
    misbehaved" (`NETWORK_ERROR`) from "the bytes are wrong"
    (`SIZE_MISMATCH`, `HASH_MISMATCH`, `NOT_AN_ISF`). Those three groups want
    three different operator responses -- none, ``donor sync``, and a retry --
    which is why they are not collapsed into a single ``failed``.
    """

    #: ``--offline`` was asked for. Refused before any socket work; the detail
    #: carries the URL and destination so the operator can fetch by hand.
    OFFLINE = "offline"

    #: `donor_index.is_fetchable` said no: an operator-registered donor with an
    #: absolute ``isf_path``, or one of the 8,588 harvest rows with no
    #: ``isf_path`` at all. Not a failure -- those rows are already on disk or
    #: are nobody's business to download.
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


#: Every reason a `FetchOutcome` may carry, for a caller that wants to assert
#: it is handling all of them. Derived by hand rather than by reflection so
#: adding a constant above without deciding whether callers must handle it is a
#: visible omission here.
FETCH_REASONS: frozenset[str] = frozenset({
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
})


@dataclass(frozen=True)
class FetchOutcome:
    """What one `fetch_donor` call did, and why.

    Frozen, per the project's "frozen dataclasses for all value objects" rule:
    a caller ranking candidates keeps outcomes around to report on afterwards,
    and one that could be edited in place would let a later loop iteration
    rewrite an earlier verdict.

    `reason` is the machine-readable half and always one of `FETCH_REASONS`;
    `detail` is the human half and may name paths, URLs and byte counts. Both
    are always populated, including on success, so a log line or a provenance
    record never has to special-case the happy path.

    `sha256` is the hash of the bytes **as written**, computed from the buffer
    that produced the file rather than from a second read of it. That is not an
    optimisation: `pipeline._donor_file_sha256` will later hash the same file
    to stamp provenance, and computing this from the same bytes makes the two
    agree by construction instead of by luck about what else touched the cache
    in between.

    `document` is the same argument applied to the payload itself. The parse
    below is a *validity check* -- it is what stops an HTML error page served
    with HTTP 200 from entering a cache that is then reused forever -- and its
    result used to be discarded, after which
    `profile_selector._load_first_loadable_donor` immediately called
    `load_profile_isf` on the file just written. Measured: 521 ms on the median
    1.87 MB donor and 1,226 ms on the largest, paid twice, for up to five
    candidates in one walk. Carrying the parse costs nothing that was not
    already paid and removes the second decompression entirely.

    It is populated **only** by `FetchReason.OK`; `ALREADY_CACHED` leaves it
    None, because nothing read that file and claiming otherwise would let a
    caller skip the read that proves it is still there. Excluded from
    ``compare`` and ``repr``: the field is a cache, not part of the outcome's
    identity, and a 22 MB document in a log line or in a frozen dataclass's
    hash would be a defect in both directions.

    Retention was checked rather than assumed. The walk keeps only *profiles*
    in its ``tried`` list and only the winning `FetchOutcome` -- through
    `DonorLoadAttempt.fetched` and on to `_stamp_selected_donor` -- so at most
    one document is ever reachable through an outcome, and it is the same
    document the caller is holding as ``isf_dict`` anyway. Peak memory is
    unchanged; a refused or declined candidate's outcome is dropped with its
    document.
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

    One call, bytes out. Deliberately not "open a stream" or "download to a
    path": the verification chain below needs the whole payload in memory to
    hash it anyway -- these files are kilobytes to a few megabytes -- and a
    protocol that hands back bytes is one a test can satisfy in three lines,
    which is why every test in `tests/unit/test_donor_fetch.py` can assert that
    no socket was opened rather than hoping.

    *timeout* is keyword-only so a call site cannot pass it positionally and
    have it silently mean something else in a substitute implementation.
    """

    def __call__(self, url: str, *, timeout: float) -> bytes:
        """Return the body at *url*, raising on any transport failure."""
        ...


class UrllibFetcher:
    """The real fetcher: stdlib `urllib`, no third-party HTTP client.

    Mirrors the shape `research.hmm.training.harvester._download_file` already
    uses -- an explicit `Request`, `urlopen` under a timeout, read in one go --
    without importing from it. That package is gated behind ``--research`` and
    excluded from the coverage gate, so a production path importing it would
    drag research code into every extraction and out of the measured scope.

    ``# noqa: S310`` for the same reason the harvester carries it: the rule
    flags ``urlopen`` on an unaudited scheme, and every URL reaching here was
    built by `donor_index.upstream_url_for` from the module's own
    ``https://raw.githubusercontent.com/`` constant, so the scheme is fixed at
    the source and not taken from the row.

    *user_agent* is keyword-only and defaults to sending no agent at all, which
    is what every payload download has always done. It exists for the two index
    documents `fetch_linux_banners` and `fetch_tree_blobs` read: GitHub's API
    answers an anonymous request without one but rate-limits it harder, and
    some proxies reject a request carrying no agent.
    """

    def __init__(self, *, user_agent: str | None = None) -> None:
        self.user_agent = user_agent

    def __call__(self, url: str, *, timeout: float) -> bytes:
        headers = {} if self.user_agent is None else {"User-Agent": self.user_agent}
        request = urllib.request.Request(url, headers=headers)  # noqa: S310
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return bytes(response.read())


#: Sent on the two index documents ``donor sync`` reads, matching the agent
#: `experiments/build_donor_index.py` has always sent. The generator script
#: keeps its own copy of these two downloads -- it predates this module and its
#: docstrings record what was measured against upstream -- but both sides now
#: agree on the agent, the timeout and, through
#: `donor_index.rows_from_upstream`, on the conversion that matters.
INDEX_USER_AGENT = "pakunoda-donor-index/1"


def _fetch_json(url: str, *, fetcher: Fetcher | None = None, timeout: float) -> Any:
    """GET *url* and parse it as JSON, naming the URL in every failure.

    `DonorIndexError` rather than a bare `OSError` or `ValueError`, because the
    one caller that matters -- ``donor sync`` -- already maps that type onto its
    refusal exit code, and a sync that dies differently depending on whether
    GitHub was unreachable or merely incoherent would need two handlers to say
    one thing.
    """
    logger.info("GET %s", url)
    try:
        payload = (fetcher or UrllibFetcher(user_agent=INDEX_USER_AGENT))(
            url, timeout=timeout
        )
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

    The macOS half is dropped here and not later: the catalogue exists to answer
    a Linux donor question, and a row that can never be selected is a row that
    can only confuse a census.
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

    ``truncated`` being true is a hard failure rather than a warning. GitHub
    truncates silently in the middle of the array, so a truncated response would
    drop an arbitrary tail of the corpus and then fail
    `donor_index.rows_from_upstream`'s "no tree blob" check for reasons that
    look like upstream deleting files. Measured on ``master``: 21,054 entries,
    ``truncated: false``.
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
        if entry.get("type") == "blob"
        and str(entry.get("path", "")).endswith(".json.xz")
    }


def fetch_donor(
    row: Mapping[str, Any],
    *,
    fetcher: Fetcher | None = None,
    offline: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> FetchOutcome:
    """Put *row*'s donor ISF in the cache, or say why that did not happen.

    The order of the checks is the contract. Two of them (`NOT_FETCHABLE`,
    `ALREADY_CACHED`) and then `OFFLINE` come **before** anything that could
    open a connection, so the common cases -- an operator's own donor, a file
    already on disk, an air-gapped run -- cost nothing and prove nothing was
    contacted. Everything after that is verification, and the write is last.

    *fetcher* defaults to `UrllibFetcher`; passing one is how a test, or a
    future mirror-aware caller, keeps this function's logic and its transport
    separable.

    Never raises. See the module docstring on why a refusal has to be data.

    `donor_index.is_fetchable` is the gate, and it is the whole provenance
    rule: an operator's own donors carry an absolute ``isf_path`` and the
    8,588 harvest rows carry none, so neither can ever reach a socket. It is
    asked **once**, inside `upstream_url_for`, whose first statement is that
    same call and whose None is exactly "the gate said no". Asking it here as
    well -- which this did, to name the rule at the call site -- ran the gate
    twice for one answer; the name belongs in this comment, not in a second
    call whose result is thrown away.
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

    Through `resolve_profile_isf_path` rather than by joining `ISF_CACHE_DIR`
    here, because that function is the single resolution the loader and
    `pipeline._donor_file_sha256` also go through, and its own docstring
    explains what a second hand-rolled copy drifts into. Its None arm cannot
    be reached from `fetch_donor` -- `upstream_url_for` returning a URL already
    proves ``isf_path`` is a non-empty relative string -- so it is unreachable,
    not untested.
    """
    return resolve_profile_isf_path(
        str(row.get("filename") or ""), str(row["isf_path"])
    )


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

    ``is_file`` and not ``exists``: a *directory* at that path exists, and
    reporting ``already_cached, ok=True`` for one would hand the walk a donor
    nothing can ever open, which `profile_selector` would then count as an
    unreadable file rather than as the misplaced directory it is.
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

    The `OSError` arm covers four documented failures. `urllib.error.URLError`
    (DNS, refused connection, TLS), `TimeoutError` and `socket.timeout` -- an
    alias for `TimeoutError` since 3.10 -- are all `OSError` subclasses, so
    naming them in the tuple as well would be redundant rather than explicit.
    `HTTPError` is also a `URLError`, which is why its arm has to come first.
    """
    try:
        payload = (fetcher or UrllibFetcher())(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return _refuse_http(row, url, exc)
    except OSError as exc:
        return _refuse(
            row, url, FetchReason.NETWORK_ERROR, f"could not reach {url}: {exc}"
        )

    return _verify_and_store(row, url, destination, payload)


def _verify_and_store(
    row: Mapping[str, Any], url: str, destination: Path, payload: bytes
) -> FetchOutcome:
    """Check *payload* three ways, then move it into place atomically.

    Size, then git blob hash, then a real parse -- cheapest test first, and
    each one strictly stronger than the last. The parse is the one that cannot
    be skipped even when the catalogue pinned a hash, because a row whose
    ``blob_sha1`` upstream itself computed over an error page would pass the
    hash and still poison the cache.

    **The first two tests run before anything is written.** They are pure
    functions of the in-memory bytes, so the temp file they used to be checked
    after bought nothing and cost a multi-megabyte write for every payload
    about to be refused. Only the parse needs a file, because
    `core.isf_io.read_isf` detects compression by opening one. The
    cheapest-first ordering is unchanged; what moved is where the file starts.

    The temp file lives in the destination *directory*, not in ``/tmp``, and
    the whole write goes through `core.atomic_write.atomic_replace`:
    `os.replace` is atomic only within one filesystem, and a cache relocated
    onto another volume by ``PAKUNODA_CACHE_DIR`` is exactly when a cross-device
    temp file would start failing. That rationale was written out here, in
    `donor_index.write_index` and in `donor_registry.write_manifest`; it now
    lives in full on the helper, which also records why the manifest keeps its
    own copy.

    **The parse is what commits the file.** A refusal is an exception out of
    the ``with`` block, which skips the replace and unlinks the temp file, so
    nothing that failed to parse can reach the destination. The parsed document
    is kept and returned on the outcome: it is the same dict
    `profile_selector._load_first_loadable_donor` was about to obtain by
    reading the file back, and handing it over removes a second decompression
    of up to 22 MB per fetched candidate.
    """
    refusal = _pre_write_refusal(row, url, destination, payload)
    if refusal is not None:
        return refusal

    try:
        document = _write_and_parse(destination, payload)
    except NotAnISFError as exc:
        return _refuse(
            row, url, FetchReason.NOT_AN_ISF,
            f"{url} returned {len(payload)} bytes that are not an ISF: {exc}",
        )
    except OSError as exc:
        return _refuse(
            row, url, FetchReason.WRITE_FAILED, f"cannot write {destination}: {exc}"
        )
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

    **Defence in depth, not a live hole.** Every path that reaches here came
    from a catalogue row's relative ``isf_path``, joined onto
    `profile_selector.ISF_CACHE_DIR` by `resolve_profile_isf_path`, and a row
    like ``upstream/../../../tmp/x.json`` would escape it and pass every other
    gate -- the size and hash tests say nothing about *where* the bytes land.
    What makes that unreachable today is that the paths come from GitHub's git
    tree listing, which cannot contain a ``..`` component. That is a third
    party's property of their own data format, checked by nobody here, and it
    is not the sort of thing this tool should rest a filesystem write on.

    ``resolve()`` on both sides rather than a string prefix test, so a cache
    reached through a symlink -- ``/tmp`` on macOS is one -- compares equal
    instead of reading as an escape. `ISF_CACHE_DIR` is read through the module
    on every call, because the whole test suite rebinds it with
    ``patch.object`` and a value captured at import would be the real cache.
    """
    cache_root = profile_selector.ISF_CACHE_DIR
    try:
        destination.resolve().relative_to(cache_root.resolve())
    except (ValueError, OSError):
        return (
            f"refusing to write {destination}: it is outside the donor cache "
            f"{cache_root}"
        )
    return None


def _size_refusal(
    row: Mapping[str, Any], payload: bytes
) -> tuple[str, str] | None:
    """Refuse *payload* if the catalogue declared a different length.

    Skipped when the row declares no ``size``. A row without one is not a row
    that may be trusted more loosely -- it is a row from a catalogue built
    before the trees API was consulted, and refusing it outright would make a
    stale index look like a corrupt corpus.

    Cheap and weak: it catches a truncated transfer and nothing else. The hash
    below is what catches wrong bytes of the right length; this exists so that
    the overwhelmingly common failure gets the accurate message.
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


def _hash_refusal(
    row: Mapping[str, Any], payload: bytes
) -> tuple[str, str] | None:
    """Refuse *payload* if it is not the blob the catalogue pinned.

    The catalogue's ``blob_sha1`` comes from GitHub's trees API, and that is
    **git's blob hash, not a plain SHA-1 of the content**: git prefixes the
    content with the header ``b"blob %d\\0" % len(content)`` before hashing.
    Confirmed against a real 620,084-byte download from this repository --
    `donor_index._build_row` records the same measurement on the other side of
    the wire. Hashing the payload directly yields a digest that matches nothing
    and would refuse every single correct download, so the header is not
    optional and is not a detail to be "simplified" away.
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

    ``sha1(b"blob <len>\\0" + payload)``. Exported rather than inlined because
    it is the one piece of this module a caller might legitimately want on its
    own -- verifying a hand-placed donor against the catalogue -- and because a
    named function is where the "this is not a plain SHA-1" fact can be stated
    once instead of at every call site.

    ``usedforsecurity=False`` because this identifies a blob, it does not
    authenticate one: the hash and the bytes arrive over the same channel from
    the same host, so it detects corruption and truncation, never tampering.
    """
    header = b"blob %d\0" % len(payload)
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def _refuse_http(
    row: Mapping[str, Any], url: str, exc: urllib.error.HTTPError
) -> FetchOutcome:
    """Split an `HTTPError` into "the index is stale" and everything else.

    A 404 is the one HTTP failure with an operator action attached, and it is
    the expected one: the bundled catalogue is frozen at release time while
    upstream rewrites paths, so a row naming a file that has since moved 404s.
    Naming ``donor sync`` in the detail is the difference between an operator
    concluding the corpus is gone and running the one command that fixes it.
    """
    if exc.code == 404:
        return _refuse(
            row, url, FetchReason.HTTP_404,
            f"{url} is gone (HTTP 404); the bundled donor index is stale for "
            f"this row -- run 'pakunoda donor sync' to refresh it",
        )
    return _refuse(
        row, url, FetchReason.HTTP_ERROR, f"{url} returned HTTP {exc.code}: {exc.reason}"
    )


def _refuse(
    row: Mapping[str, Any], url: str, reason: str, detail: str
) -> FetchOutcome:
    """Build a failed outcome and log it exactly once.

    Every refusal in this module goes through here so the log gets one warning
    per failed donor and never zero or three. Warning rather than error: the
    caller has four more candidates to try and the run may still succeed, so
    this is a thing worth seeing and not a thing that ended anything.
    """
    logger.warning("Donor fetch refused (%s) for %s: %s", reason, _row_name(row), detail)
    return FetchOutcome(ok=False, reason=reason, detail=detail, url=url)


def _row_name(row: Mapping[str, Any]) -> str:
    """How a row is named in a log line or a refusal.

    ``isf_path`` first because it is the field that distinguishes the 400
    AlmaLinux/RockyLinux rows whose *filenames* collide across the generic and
    ``rt`` trees -- the collision `donor_index`'s module docstring exists to
    explain. Naming a donor by filename in a message about those rows would
    identify the wrong build.
    """
    for key in ("isf_path", "filename", "banner"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return "<unnamed donor row>"
