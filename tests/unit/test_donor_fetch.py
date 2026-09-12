"""What `donor_fetch` is allowed to put in the donor cache, and what it refuses.

Three properties are worth pinning here, and the first two are the ones that
would fail silently.

**No socket is ever opened.** Every test drives `fetch_donor` through an
injected `Fetcher`, and the ones about `offline` and the pre-network refusals
assert a *call count of zero* rather than merely asserting the outcome -- an
outcome alone cannot tell "refused before connecting" from "connected, then
refused", and only the first is the property that makes `--offline` mean
anything. The module is additionally run with `urllib.request.urlopen`
monkeypatched to raise, which turns any accidental real request into a failure
rather than a slow test.

**Nothing lands in the cache unless it parses.** A bad payload written into
`ISF_CACHE_DIR` is permanent: the loader warns rather than raises, so a GitHub
error page served with HTTP 200 would poison every later run with no visible
error. Each refusal test therefore asserts the *absence of any file* in the
destination directory -- including the temp file -- and not just `ok is False`.
A test that only checked the flag would pass against an implementation that
left a half-written ``.tmp`` behind on every failure.

**The catalogue's hash is git's, not a plain SHA-1.** `TestGitBlobHash` builds
bytes, hashes them both ways and asserts that the git form is accepted and the
plain form refused. That pairing is the whole test: an implementation using
`hashlib.sha1(payload)` would reject all 11,123 real rows, and a test that only
supplied the correct hash could not tell the two implementations apart.

**A refusal about the two index documents has to stay a refusal.**
`fetch_linux_banners` and `fetch_tree_blobs` are the only other things in this
module that open a connection, and every way they can be disappointed -- an
unreachable host, a body that is not JSON, a document that changed shape, a
tree GitHub silently truncated -- is translated into `DonorIndexError` because
``donor sync`` maps that one type onto its refusal exit code. A coverage audit
found every one of those translations deletable with the whole suite still
green, which is the state in which a flaky mirror stops being a clean refusal
and becomes a traceback out of the CLI. `TestIndexTransportFailures`,
`TestIndexDocumentsThatChangedShape` and `TestTruncatedTreeIsRefused` below
each pin one of them, and each carries the control that proves the refusal was
about the input and not about the call being impossible to satisfy.

Every write goes to ``tmp_path`` with `profile_selector.ISF_CACHE_DIR` rebound
by `monkeypatch.setattr` -- the manoeuvre `tests/unit/test_cache_paths.py`
exists to keep working. Nothing here may touch ``~/.cache/pakunoda``.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda.profile_selector as _ps
from pakunoda.core.isf_io import read_isf
from pakunoda.donor_fetch import (
    DEFAULT_TIMEOUT_SECONDS,
    FETCH_REASONS,
    FetchOutcome,
    FetchReason,
    UrllibFetcher,
    fetch_donor,
    fetch_linux_banners,
    fetch_tree_blobs,
    git_blob_sha1,
)
from pakunoda.donor_index import DonorIndexError
from tests.conftest import index_row, isf

if TYPE_CHECKING:
    from pathlib import Path

# One real upstream shape: four path segments under the prefix, which is what
# makes the "parents are created" property non-trivial.
ISF_PATH = "upstream/Ubuntu/amd64/5.15.0-173-generic/ubuntu-5.15.0-173-generic.json"
FILENAME = "ubuntu-5.15.0-173-generic.json"
BANNER = (
    "Linux version 5.15.0-173-generic (buildd@lcy02-amd64-021) "
    "(x86_64-linux-gnu-gcc-11) #183-Ubuntu SMP\n"
)
EXPECTED_URL = (
    "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/"
    "Ubuntu/amd64/5.15.0-173-generic/ubuntu-5.15.0-173-generic.json"
)


def payload_bytes() -> bytes:
    """A genuinely parseable ISF, built by the shared skeleton rather than by hand.

    Going through `tests.conftest.isf` matters: the happy-path test asserts the
    written file loads through `core.isf_io.read_isf`, and a hand-rolled
    ``{"a": 1}`` would be rejected by the very check under test, making the
    test pass for the wrong reason.
    """
    return json.dumps(isf()).encode("utf-8")


def upstream_row(payload: bytes | None = None, **overrides: Any) -> dict[str, Any]:
    """A catalogue row shaped exactly as `donor_index._build_row` emits one.

    `tests.conftest.index_row` states that shape; this wrapper fixes the one
    real upstream path the module pins and decides what the row says about a
    payload. When *payload* is given, ``size`` and ``blob_sha1`` are filled in
    from it, so a test asking for a correct row cannot accidentally pin a stale
    number; when it is not, both keys are left out, which is the "a row without
    size or hash is still accepted" case and not a row declaring nothing.
    """
    row = index_row(
        "5.15.0-173-generic",
        distro="Ubuntu",
        arch="x86_64",
        banner=BANNER,
        filename=FILENAME,
        isf_path=ISF_PATH,
        size=len(payload) if payload is not None else None,
        blob_sha1=git_blob_sha1(payload) if payload is not None else None,
    )
    row.update(overrides)
    return row


class RecordingFetcher:
    """A `Fetcher` that hands back canned bytes and counts what it was asked.

    The call log is the point. Several properties below -- offline, already
    cached, not fetchable -- are about something *not* happening, and
    ``calls == []`` is the only direct evidence of that.
    """

    def __init__(self, payload: bytes | None = None, error: BaseException | None = None):
        self.payload = payload
        self.error = error
        self.calls: list[tuple[str, float]] = []

    def __call__(self, url: str, *, timeout: float) -> bytes:
        self.calls.append((url, timeout))
        if self.error is not None:
            raise self.error
        assert self.payload is not None
        return self.payload


@pytest.fixture(autouse=True)
def cache_in_tmp_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Relocate the donor cache for every test in this module.

    Autouse and unconditional: a single test that forgot it would write into
    the operator's real 15 GB corpus, and the failure would be invisible
    because the write would succeed.
    """
    cache = tmp_path / "isf_profiles"
    monkeypatch.setattr(_ps, "ISF_CACHE_DIR", cache)
    return cache


@pytest.fixture(autouse=True)
def no_real_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn any accidental real request into an immediate failure.

    Belt and braces on top of the injected fetcher: a future edit that reached
    for `urllib` directly would otherwise make these tests slow and
    network-dependent rather than red.
    """

    def _forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a test opened a real connection")

    monkeypatch.setattr(urllib.request, "urlopen", _forbidden)


def destination_for(cache: Path) -> Path:
    """Where `ISF_PATH` must land, spelled out rather than imported.

    Recomputing it from the module under test would make the assertion vacuous;
    this is the path an operator would look in.
    """
    return cache / ISF_PATH


def nothing_was_written(cache: Path) -> bool:
    """Whether the cache holds no file at all -- payload or leftover temp.

    Walks rather than checking the destination, because the failure this
    guards is an abandoned ``<name>.XXXX.tmp`` beside it, which a
    ``not dest.exists()`` assertion would happily miss.
    """
    return not any(p.is_file() for p in cache.rglob("*"))


class TestHappyPath:
    """One correct row, fetched, verified and stored."""

    def test_payload_lands_at_the_catalogue_path(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        outcome = fetch_donor(upstream_row(payload), fetcher=fetcher)

        assert outcome.ok
        assert outcome.reason == FetchReason.OK
        assert outcome.path == destination_for(cache_in_tmp_path)
        assert destination_for(cache_in_tmp_path).read_bytes() == payload

    def test_stored_file_is_a_loadable_isf(self, cache_in_tmp_path: Path) -> None:
        """The end the whole module exists to serve: Vol3 can read what landed."""
        payload = payload_bytes()

        fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        loaded = read_isf(destination_for(cache_in_tmp_path))
        assert loaded["metadata"]["format"] == "6.2.0"

    def test_reported_sha256_matches_the_file_on_disk(
        self, cache_in_tmp_path: Path
    ) -> None:
        """The invariant `pipeline._donor_file_sha256` will depend on later."""
        payload = payload_bytes()

        outcome = fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        on_disk = hashlib.sha256(destination_for(cache_in_tmp_path).read_bytes())
        assert outcome.sha256 == on_disk.hexdigest()

    def test_url_is_derived_from_the_catalogue_row(self) -> None:
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        outcome = fetch_donor(upstream_row(payload), fetcher=fetcher)

        assert outcome.url == EXPECTED_URL
        assert [url for url, _ in fetcher.calls] == [EXPECTED_URL]

    def test_default_timeout_is_passed_to_the_fetcher(self) -> None:
        """The only bound on this leg, so it must actually reach the transport."""
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        fetch_donor(upstream_row(payload), fetcher=fetcher)

        assert [timeout for _, timeout in fetcher.calls] == [DEFAULT_TIMEOUT_SECONDS]

    def test_explicit_timeout_overrides_the_default(self) -> None:
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        fetch_donor(upstream_row(payload), fetcher=fetcher, timeout=1.5)

        assert fetcher.calls[0][1] == 1.5

    def test_deep_parent_directories_are_created(self, cache_in_tmp_path: Path) -> None:
        """Four levels below a cache root that does not exist yet."""
        payload = payload_bytes()
        assert not cache_in_tmp_path.exists()

        fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        assert destination_for(cache_in_tmp_path).is_file()
        assert destination_for(cache_in_tmp_path).parent.is_dir()

    def test_a_row_without_size_or_hash_is_still_accepted(
        self, cache_in_tmp_path: Path
    ) -> None:
        """A catalogue built before the trees API must not look like corruption."""
        payload = payload_bytes()

        outcome = fetch_donor(upstream_row(), fetcher=RecordingFetcher(payload))

        assert outcome.ok
        assert destination_for(cache_in_tmp_path).is_file()

    def test_no_temp_file_survives_a_success(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()

        fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        leftovers = [p.name for p in cache_in_tmp_path.rglob("*.tmp")]
        assert leftovers == []


class TestOfflineRefusesBeforeConnecting:
    """``offline`` must be a pre-network decision, not a post-network one."""

    def test_offline_does_not_call_the_fetcher(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        outcome = fetch_donor(upstream_row(payload), fetcher=fetcher, offline=True)

        assert outcome.reason == FetchReason.OFFLINE
        assert not outcome.ok
        assert fetcher.calls == []
        assert nothing_was_written(cache_in_tmp_path)

    def test_control_the_same_row_does_fetch_when_online(
        self, cache_in_tmp_path: Path
    ) -> None:
        """Without this the offline test passes against a row nothing can fetch."""
        payload = payload_bytes()
        fetcher = RecordingFetcher(payload)

        outcome = fetch_donor(upstream_row(payload), fetcher=fetcher, offline=False)

        assert outcome.ok
        assert len(fetcher.calls) == 1
        assert destination_for(cache_in_tmp_path).is_file()

    def test_offline_detail_names_the_url_and_the_destination(
        self, cache_in_tmp_path: Path
    ) -> None:
        """So an operator on an air-gapped host can place the file by hand."""
        outcome = fetch_donor(
            upstream_row(payload_bytes()),
            fetcher=RecordingFetcher(payload_bytes()),
            offline=True,
        )

        assert EXPECTED_URL in outcome.detail
        assert str(destination_for(cache_in_tmp_path)) in outcome.detail


class TestNotFetchable:
    """Rows that are nobody's business to download never reach a socket."""

    def test_absolute_isf_path_is_refused(self, tmp_path: Path) -> None:
        """An operator-registered donor, as `donor_registry` writes one."""
        fetcher = RecordingFetcher(payload_bytes())
        row = upstream_row(isf_path=str(tmp_path / "mine.json"))

        outcome = fetch_donor(row, fetcher=fetcher)

        assert outcome.reason == FetchReason.NOT_FETCHABLE
        assert not outcome.ok
        assert fetcher.calls == []

    def test_filename_only_row_is_refused(self, cache_in_tmp_path: Path) -> None:
        """One of the 8,588 harvest rows: no ``isf_path`` at all."""
        fetcher = RecordingFetcher(payload_bytes())
        row = {"banner": BANNER, "filename": FILENAME, "arch": "x86_64"}

        outcome = fetch_donor(row, fetcher=fetcher)

        assert outcome.reason == FetchReason.NOT_FETCHABLE
        assert fetcher.calls == []
        assert nothing_was_written(cache_in_tmp_path)

    def test_relative_path_outside_the_prefix_is_refused(self) -> None:
        """The prefix is the whole permission test, so a near-miss must fail."""
        fetcher = RecordingFetcher(payload_bytes())

        outcome = fetch_donor(upstream_row(isf_path="Ubuntu/amd64/x.json"), fetcher=fetcher)

        assert outcome.reason == FetchReason.NOT_FETCHABLE
        assert fetcher.calls == []

    def test_a_row_naming_nothing_is_refused_without_crashing(self) -> None:
        """A row with no names at all still has to produce a readable refusal.

        The detail line is built from the row, so an empty one is the input
        that would turn a refusal into a `KeyError` and lose the four
        candidates the caller still had left.
        """
        fetcher = RecordingFetcher(payload_bytes())

        outcome = fetch_donor({}, fetcher=fetcher)

        assert outcome.reason == FetchReason.NOT_FETCHABLE
        assert outcome.detail
        assert fetcher.calls == []

    def test_control_the_prefixed_spelling_of_the_same_row_fetches(self) -> None:
        fetcher = RecordingFetcher(payload_bytes())

        outcome = fetch_donor(upstream_row(), fetcher=fetcher)

        assert outcome.ok
        assert len(fetcher.calls) == 1


class TestAlreadyCached:
    """A file already on disk short-circuits everything."""

    def test_existing_destination_is_not_refetched(
        self, cache_in_tmp_path: Path
    ) -> None:
        destination = destination_for(cache_in_tmp_path)
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b"whatever is already here")
        fetcher = RecordingFetcher(payload_bytes())

        outcome = fetch_donor(upstream_row(), fetcher=fetcher)

        assert outcome.ok
        assert outcome.reason == FetchReason.ALREADY_CACHED
        assert outcome.path == destination
        assert fetcher.calls == []

    def test_existing_destination_is_not_overwritten(
        self, cache_in_tmp_path: Path
    ) -> None:
        """The short-circuit must not be a write that happens to be skipped."""
        destination = destination_for(cache_in_tmp_path)
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b"whatever is already here")

        fetch_donor(upstream_row(), fetcher=RecordingFetcher(payload_bytes()))

        assert destination.read_bytes() == b"whatever is already here"

    def test_control_the_same_row_fetches_when_the_file_is_absent(
        self, cache_in_tmp_path: Path
    ) -> None:
        fetcher = RecordingFetcher(payload_bytes())

        outcome = fetch_donor(upstream_row(), fetcher=fetcher)

        assert outcome.reason == FetchReason.OK
        assert len(fetcher.calls) == 1


def http_error(code: int, reason: str) -> urllib.error.HTTPError:
    """An `HTTPError` as `urllib` raises one, with no response body to read."""
    return urllib.error.HTTPError(EXPECTED_URL, code, reason, {}, None)  # type: ignore[arg-type]


class TestTransportFailures:
    """Every way the wire can fail, each with its own reason and no residue."""

    @pytest.mark.parametrize(
        ("error", "expected"),
        [
            (http_error(404, "Not Found"), FetchReason.HTTP_404),
            (http_error(500, "Internal Server Error"), FetchReason.HTTP_ERROR),
            (http_error(403, "rate limit exceeded"), FetchReason.HTTP_ERROR),
            (urllib.error.URLError("name resolution failed"), FetchReason.NETWORK_ERROR),
            (TimeoutError("timed out"), FetchReason.NETWORK_ERROR),
        ],
    )
    def test_failure_maps_to_its_own_reason(
        self, cache_in_tmp_path: Path, error: BaseException, expected: str
    ) -> None:
        outcome = fetch_donor(upstream_row(), fetcher=RecordingFetcher(error=error))

        assert not outcome.ok
        assert outcome.reason == expected

    @pytest.mark.parametrize(
        "error",
        [
            http_error(404, "Not Found"),
            http_error(500, "Internal Server Error"),
            urllib.error.URLError("name resolution failed"),
            TimeoutError("timed out"),
        ],
    )
    def test_failure_leaves_no_file_and_no_temp_file(
        self, cache_in_tmp_path: Path, error: BaseException
    ) -> None:
        fetch_donor(upstream_row(), fetcher=RecordingFetcher(error=error))

        assert nothing_was_written(cache_in_tmp_path)

    def test_404_detail_names_donor_sync_as_the_fix(self) -> None:
        """A stale catalogue must not read as "the corpus is gone"."""
        outcome = fetch_donor(
            upstream_row(), fetcher=RecordingFetcher(error=http_error(404, "Not Found"))
        )

        assert "donor sync" in outcome.detail

    def test_no_failure_raises(self) -> None:
        """The caller has four more candidates; an exception would abandon them."""
        for error in (http_error(500, "boom"), urllib.error.URLError("x"), OSError("y")):
            outcome = fetch_donor(upstream_row(), fetcher=RecordingFetcher(error=error))
            assert isinstance(outcome, FetchOutcome)
            assert not outcome.ok


class TestPayloadVerification:
    """Bytes that arrived intact but are not the bytes that were promised."""

    def test_wrong_size_is_refused(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()
        row = upstream_row(payload, size=len(payload) + 1)

        outcome = fetch_donor(row, fetcher=RecordingFetcher(payload))

        assert outcome.reason == FetchReason.SIZE_MISMATCH
        assert not outcome.ok
        assert nothing_was_written(cache_in_tmp_path)

    def test_wrong_blob_hash_is_refused(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()
        row = upstream_row(payload, blob_sha1="0" * 40)

        outcome = fetch_donor(row, fetcher=RecordingFetcher(payload))

        assert outcome.reason == FetchReason.HASH_MISMATCH
        assert nothing_was_written(cache_in_tmp_path)

    def test_control_the_declared_size_and_hash_are_reachable(
        self, cache_in_tmp_path: Path
    ) -> None:
        """Both refusals above must be about the value, not about the check."""
        payload = payload_bytes()

        outcome = fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        assert outcome.ok
        assert destination_for(cache_in_tmp_path).is_file()

    def test_html_error_page_served_as_200_is_refused(
        self, cache_in_tmp_path: Path
    ) -> None:
        """GitHub's rate limit and 404 pages arrive this way; no status catches it."""
        html = b"<!DOCTYPE html><html><head><title>404</title></head></html>"

        outcome = fetch_donor(upstream_row(), fetcher=RecordingFetcher(html))

        assert outcome.reason == FetchReason.NOT_AN_ISF
        assert not outcome.ok
        assert nothing_was_written(cache_in_tmp_path)

    def test_truncated_json_is_refused(self, cache_in_tmp_path: Path) -> None:
        """A cut transfer that no size field was there to catch."""
        outcome = fetch_donor(
            upstream_row(), fetcher=RecordingFetcher(payload_bytes()[:120])
        )

        assert outcome.reason == FetchReason.NOT_AN_ISF
        assert nothing_was_written(cache_in_tmp_path)

    def test_valid_json_that_is_not_a_profile_is_refused(
        self, cache_in_tmp_path: Path
    ) -> None:
        """Parseable is not the test; carrying an ISF section is."""
        outcome = fetch_donor(
            upstream_row(), fetcher=RecordingFetcher(b'{"hello": "world"}')
        )

        assert outcome.reason == FetchReason.NOT_AN_ISF
        assert nothing_was_written(cache_in_tmp_path)


class TestGitBlobHash:
    """The catalogue pins git's blob hash, which is not a SHA-1 of the content."""

    def test_git_blob_sha1_prefixes_the_header(self) -> None:
        payload = b"some bytes"
        expected = hashlib.sha1(  # noqa: S324 - identity, not authentication
            b"blob %d\0" % len(payload) + payload, usedforsecurity=False
        ).hexdigest()

        assert git_blob_sha1(payload) == expected

    def test_a_git_blob_hash_round_trips(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()
        declared = hashlib.sha1(  # noqa: S324 - identity, not authentication
            b"blob %d\0" % len(payload) + payload, usedforsecurity=False
        ).hexdigest()

        outcome = fetch_donor(
            upstream_row(payload, blob_sha1=declared), fetcher=RecordingFetcher(payload)
        )

        assert outcome.ok
        assert destination_for(cache_in_tmp_path).is_file()

    def test_a_plain_sha1_of_the_content_is_refused(self) -> None:
        """The pin: an implementation hashing the payload directly fails here.

        It would also reject all 11,123 real rows, so this test is the cheap
        version of that discovery.
        """
        payload = payload_bytes()
        plain = hashlib.sha1(payload, usedforsecurity=False).hexdigest()  # noqa: S324

        outcome = fetch_donor(
            upstream_row(payload, blob_sha1=plain), fetcher=RecordingFetcher(payload)
        )

        assert outcome.reason == FetchReason.HASH_MISMATCH

    def test_an_uppercase_declared_hash_still_matches(self) -> None:
        """Hex case is not evidence of anything; refusing on it would be a bug."""
        payload = payload_bytes()
        row = upstream_row(payload, blob_sha1=git_blob_sha1(payload).upper())

        outcome = fetch_donor(row, fetcher=RecordingFetcher(payload))

        assert outcome.ok


class TestWriteFailures:
    """A cache that cannot be written must refuse, not raise."""

    def test_os_replace_failure_is_reported(self, cache_in_tmp_path: Path) -> None:
        payload = payload_bytes()

        with patch("pakunoda.core.atomic_write.os.replace", side_effect=OSError("disk full")):
            outcome = fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        assert outcome.reason == FetchReason.WRITE_FAILED
        assert not outcome.ok

    def test_os_replace_failure_leaves_no_temp_file(
        self, cache_in_tmp_path: Path
    ) -> None:
        """The ``finally`` is what this asserts; a scattered unlink misses it."""
        payload = payload_bytes()

        with patch("pakunoda.core.atomic_write.os.replace", side_effect=OSError("disk full")):
            fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload))

        assert nothing_was_written(cache_in_tmp_path)

    def test_unwritable_cache_directory_is_reported(
        self, cache_in_tmp_path: Path
    ) -> None:
        """A read-only cache root, which `mkdir` is the first thing to hit."""
        cache_in_tmp_path.mkdir(parents=True)
        cache_in_tmp_path.chmod(0o500)
        try:
            outcome = fetch_donor(
                upstream_row(), fetcher=RecordingFetcher(payload_bytes())
            )
        finally:
            cache_in_tmp_path.chmod(0o700)

        assert outcome.reason == FetchReason.WRITE_FAILED
        assert not outcome.ok


class TestUrllibFetcher:
    """The real transport, exercised without a socket."""

    def test_it_reads_the_response_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, Any] = {}

        class _Response:
            def read(self) -> bytes:
                return b"body"

            def __enter__(self) -> _Response:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        def _urlopen(request: Any, timeout: float) -> _Response:
            captured["url"] = request.full_url
            captured["timeout"] = timeout
            return _Response()

        monkeypatch.setattr(urllib.request, "urlopen", _urlopen)

        assert UrllibFetcher()(EXPECTED_URL, timeout=7.0) == b"body"
        assert captured == {"url": EXPECTED_URL, "timeout": 7.0}


class TestOutcomeShape:
    """Properties a caller ranking candidates relies on."""

    def test_outcome_is_frozen(self) -> None:
        outcome = fetch_donor(
            upstream_row(), fetcher=RecordingFetcher(payload_bytes())
        )

        with pytest.raises(AttributeError):
            outcome.ok = False  # type: ignore[misc]

    def test_every_reason_used_is_in_the_published_set(
        self, cache_in_tmp_path: Path
    ) -> None:
        """So a caller may exhaustively switch on `FETCH_REASONS`."""
        payload = payload_bytes()
        seen = {
            fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload)).reason,
            fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload)).reason,
            fetch_donor(
                upstream_row(), fetcher=RecordingFetcher(payload), offline=True
            ).reason,
            fetch_donor(
                upstream_row(isf_path="/abs/x.json"), fetcher=RecordingFetcher(payload)
            ).reason,
            fetch_donor(
                upstream_row(), fetcher=RecordingFetcher(error=http_error(404, "no"))
            ).reason,
        }

        assert seen <= FETCH_REASONS
        assert FetchReason.ALREADY_CACHED in seen

    def test_detail_is_always_populated(self) -> None:
        payload = payload_bytes()
        outcomes = [
            fetch_donor(upstream_row(payload), fetcher=RecordingFetcher(payload)),
            fetch_donor(upstream_row(), fetcher=RecordingFetcher(payload), offline=True),
            fetch_donor(
                upstream_row(), fetcher=RecordingFetcher(error=http_error(500, "boom"))
            ),
        ]

        assert all(outcome.detail for outcome in outcomes)


class TestSizeIsCheckedAsAnEquality:
    """A payload *longer* than declared must be refused, not merely a short one.

    `_size_refusal` accepts on ``len(payload) == declared``, and every existing
    test feeds it a payload shorter than the row claims. That makes the check
    indistinguishable from ``len(payload) >= declared``: a mutation to the
    weaker comparison survived the entire suite. The weaker form is not a
    cosmetic difference -- an over-long body (a proxy's error page appended to
    a real file, a concatenated range response, a mirror serving two objects)
    would sail past the size check, and `_verify_and_store` would then write it
    into `ISF_CACHE_DIR` permanently. The loader only warns on a bad donor, so
    "permanently" means every later run on that machine.

    One byte, not a hundred: the smallest overrun is the one a ``>=`` mutation
    still accepts, so it is the one that discriminates.
    """

    def test_a_payload_one_byte_longer_than_declared_is_refused(
        self, cache_in_tmp_path: Path
    ) -> None:
        payload = payload_bytes()
        # ``size`` one below the real length, so what arrives is exactly one
        # byte over. ``blob_sha1`` is left correct for *this* payload on
        # purpose: under the weaker comparison the hash check would then pass
        # too, and the bytes would reach the cache -- which is the hazard.
        row = upstream_row(payload, size=len(payload) - 1)

        outcome = fetch_donor(row, fetcher=RecordingFetcher(payload))

        assert outcome.reason == FetchReason.SIZE_MISMATCH
        assert not outcome.ok
        assert nothing_was_written(cache_in_tmp_path)

    def test_control_a_payload_of_exactly_the_declared_length_is_stored(
        self, cache_in_tmp_path: Path
    ) -> None:
        """The same row spelling with the declared length made truthful.

        Without this the refusal above would be equally consistent with a size
        check that refuses everything.
        """
        payload = payload_bytes()
        row = upstream_row(payload)

        outcome = fetch_donor(row, fetcher=RecordingFetcher(payload))

        assert outcome.reason == FetchReason.OK
        assert row["size"] == len(payload)
        assert row["blob_sha1"] == git_blob_sha1(payload)
        assert destination_for(cache_in_tmp_path).read_bytes() == payload


# ---------------------------------------------------------------------------
# The two index documents ``donor sync`` reads
# ---------------------------------------------------------------------------

#: A raw-content base shaped like `donor_index.RAW_URL_BASE` without being it.
#: Stubbed rather than imported so that "the URL is named in the refusal" is an
#: assertion about a string this module owns, and so that no test here can be
#: read as depending on the real corpus host.
STUB_RAW_BASE = "https://raw.githubusercontent.com/test/corpus/master/"
BANNERS_URL = STUB_RAW_BASE + "banners/banners.json"

#: The trees URL `fetch_tree_blobs` builds from the three arguments below,
#: spelled out by hand. Recomputing it with the module's own f-string would
#: make the "the URL appears in the refusal" assertions vacuous.
TREE_OWNER = "test"
TREE_REPO = "corpus"
TREE_REF = "master"
TREE_URL = "https://api.github.com/repos/test/corpus/git/trees/master?recursive=1"

#: One banner key, base64 as upstream writes them. The value is never decoded
#: by `fetch_linux_banners` -- it hands the whole ``linux`` mapping back -- so
#: any stable key does, and a realistic one keeps the fixture readable.
BANNER_KEY = "TGludXggdmVyc2lvbiA1LjE1LjAtMTczLWdlbmVyaWMA"


def banners_document(**overrides: Any) -> dict[str, Any]:
    """Upstream's ``banners/banners.json``, with its macOS half present.

    The macOS section is not decoration: `fetch_linux_banners` is specified to
    drop it, and a fixture carrying only ``linux`` could not tell a function
    that selects the Linux half from one that returns whatever it was given.
    """
    document: dict[str, Any] = {
        "linux": {BANNER_KEY: ["https://example.invalid/Ubuntu/x.json.xz"]},
        "mac": {"ignored": ["also ignored"]},
    }
    document.update(overrides)
    return document


def tree_document(*, truncated: bool = False, **overrides: Any) -> dict[str, Any]:
    """A git trees response holding one ``.json.xz`` blob and two distractors.

    The non-``.json.xz`` blob and the non-blob entry are what make the return
    value a filter rather than a copy; the control assertions below check that
    both were dropped.
    """
    document: dict[str, Any] = {
        "truncated": truncated,
        "tree": [
            {"path": "Ubuntu/amd64/5.15.0-173.json.xz", "type": "blob",
             "sha": "a" * 40, "size": 4096},
            {"path": "README.md", "type": "blob", "sha": "b" * 40, "size": 10},
            {"path": "Ubuntu/amd64", "type": "tree", "sha": "c" * 40, "size": 0},
        ],
    }
    document.update(overrides)
    return document


def json_fetcher(document: Any) -> RecordingFetcher:
    """A `Fetcher` serving *document* encoded as JSON."""
    return RecordingFetcher(json.dumps(document).encode("utf-8"))


def raw_fetcher(body: bytes) -> RecordingFetcher:
    """A `Fetcher` serving *body* verbatim, JSON or not."""
    return RecordingFetcher(body)


class TestTruncatedTreeIsRefused:
    """``truncated: true`` is the one index failure that would look like data.

    GitHub cuts the ``tree`` array in the middle and still answers HTTP 200
    with a well-formed document. Accepting it would drop an arbitrary tail of
    the corpus, and the damage would surface one layer later as
    `donor_index.rows_from_upstream`'s "no tree blob" complaint -- which reads
    exactly like upstream having deleted those files, sending an operator to
    investigate a repository that is fine. Measured on ``master``: 21,054
    entries, ``truncated: false``.

    The guard is a single ``if``, and deleting it left the whole 464-test suite
    green. This class is the pair that notices.
    """

    def test_a_truncated_tree_document_is_refused(self) -> None:
        fetcher = json_fetcher(tree_document(truncated=True))

        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(TREE_OWNER, TREE_REPO, TREE_REF, fetcher=fetcher)

        assert "truncated" in str(raised.value)
        # The refusal is about the flag, not about the request: it was made.
        assert [url for url, _ in fetcher.calls] == [TREE_URL]

    def test_control_the_same_document_untruncated_yields_the_blob_mapping(
        self,
    ) -> None:
        """One flag flipped, everything else identical.

        Without this the refusal above would be equally consistent with a
        `fetch_tree_blobs` that refuses every document it is shown.
        """
        blobs = fetch_tree_blobs(
            TREE_OWNER, TREE_REPO, TREE_REF,
            fetcher=json_fetcher(tree_document(truncated=False)),
        )

        assert blobs == {"Ubuntu/amd64/5.15.0-173.json.xz": ("a" * 40, 4096)}

    def test_a_missing_truncated_key_is_treated_as_not_truncated(self) -> None:
        """Absence is upstream saying nothing, and nothing is not a truncation.

        Pinned because the natural over-correction to the test above -- refuse
        unless ``truncated`` is explicitly false -- would refuse every response
        from any mirror that omits the field.
        """
        document = tree_document()
        del document["truncated"]

        blobs = fetch_tree_blobs(
            TREE_OWNER, TREE_REPO, TREE_REF, fetcher=json_fetcher(document)
        )

        assert blobs == {"Ubuntu/amd64/5.15.0-173.json.xz": ("a" * 40, 4096)}


class TestIndexTransportFailures:
    """A mirror that misbehaves must refuse, not raise out of the CLI.

    `_fetch_json` has exactly two translations -- transport into "could not
    reach <url>", undecodable or unparseable bytes into "<url> did not answer
    with JSON" -- and both were deletable with the suite still green. What they
    buy is the difference between ``donor sync`` exiting on its documented
    refusal code and ``donor sync`` printing a `urllib` traceback: the CLI
    catches `DonorIndexError` and nothing else.

    Each test names the URL in the assertion. That is not decoration either --
    the two documents come from two different hosts, and a refusal that does
    not say which one was unreachable cannot tell "GitHub's API is down" from
    "the raw content CDN is down".
    """

    @pytest.mark.parametrize(
        "error",
        [
            OSError("connection refused"),
            urllib.error.URLError("name resolution failed"),
            TimeoutError("timed out"),
        ],
    )
    def test_an_unreachable_banners_host_is_a_donor_index_error(
        self, error: BaseException
    ) -> None:
        with pytest.raises(DonorIndexError) as raised:
            fetch_linux_banners(STUB_RAW_BASE, fetcher=RecordingFetcher(error=error))

        assert "could not reach" in str(raised.value)
        assert BANNERS_URL in str(raised.value)

    def test_an_unreachable_trees_host_is_a_donor_index_error(self) -> None:
        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(
                TREE_OWNER, TREE_REPO, TREE_REF,
                fetcher=RecordingFetcher(error=OSError("connection refused")),
            )

        assert "could not reach" in str(raised.value)
        assert TREE_URL in str(raised.value)

    def test_control_a_reachable_banners_host_returns_the_linux_half(self) -> None:
        banners = fetch_linux_banners(
            STUB_RAW_BASE, fetcher=json_fetcher(banners_document())
        )

        assert banners == {BANNER_KEY: ["https://example.invalid/Ubuntu/x.json.xz"]}
        assert "mac" not in banners

    def test_control_a_reachable_trees_host_returns_the_blob_mapping(self) -> None:
        blobs = fetch_tree_blobs(
            TREE_OWNER, TREE_REPO, TREE_REF, fetcher=json_fetcher(tree_document())
        )

        assert blobs == {"Ubuntu/amd64/5.15.0-173.json.xz": ("a" * 40, 4096)}

    @pytest.mark.parametrize(
        ("body", "why"),
        [
            (b"<!DOCTYPE html><html><title>502 Bad Gateway</title></html>",
             "a proxy error page served with HTTP 200"),
            (b"", "an empty body, which json.loads rejects"),
            (b"\xff\xfe\x00\x01", "bytes that are not UTF-8 at all"),
        ],
    )
    def test_a_body_that_is_not_json_is_a_donor_index_error(
        self, body: bytes, why: str
    ) -> None:
        """Both decode arms, through the public entry point that uses them.

        ``\\xff\\xfe`` exercises `UnicodeDecodeError` and the other two
        `json.JSONDecodeError`; they are one arm in the code and want one test
        each here, because dropping either half of the tuple leaves the other
        covered and the module still one traceback away from an operator.
        """
        assert why  # documents the row; the body is the input under test

        with pytest.raises(DonorIndexError) as raised:
            fetch_linux_banners(STUB_RAW_BASE, fetcher=raw_fetcher(body))

        assert "did not answer with JSON" in str(raised.value)
        assert BANNERS_URL in str(raised.value)

    def test_a_trees_body_that_is_not_json_names_the_trees_url(self) -> None:
        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(
                TREE_OWNER, TREE_REPO, TREE_REF,
                fetcher=raw_fetcher(b"<!DOCTYPE html><html></html>"),
            )

        assert "did not answer with JSON" in str(raised.value)
        assert TREE_URL in str(raised.value)

    def test_control_the_same_bytes_as_valid_json_are_accepted(self) -> None:
        """The refusals above are about the bytes, not about the entry point."""
        banners = fetch_linux_banners(
            STUB_RAW_BASE, fetcher=raw_fetcher(json.dumps(banners_document()).encode())
        )

        assert banners


class TestIndexDocumentsThatChangedShape:
    """Well-formed JSON that is not the document this tool was written against.

    ``donor sync`` reads two documents it does not own. Upstream may rename a
    section, answer with a list, or hand back an empty one, and each of those
    arrives as HTTP 200 with valid JSON -- so no transport check and no decode
    check will notice. The only existing coverage of this class of failure is
    `tests/unit/test_donor_cli.py::test_sync_refuses_an_upstream_that_changed_shape`,
    which pins exactly one of the five: the banners document missing its
    ``linux`` key. The other four are pinned here.

    The stake is the same in every case: a sync that accepted a shape it did
    not understand would write a catalogue that is silently partial or empty
    over the one the wheel shipped, and the next extraction would report "no
    donor matches this kernel" for a corpus that is entirely intact.
    """

    def test_banners_document_that_is_not_an_object_is_refused(self) -> None:
        """A JSON list, as an API that changed its envelope would send."""
        with pytest.raises(DonorIndexError) as raised:
            fetch_linux_banners(STUB_RAW_BASE, fetcher=json_fetcher([BANNER_KEY]))

        assert "linux" in str(raised.value)

    def test_banners_document_with_an_empty_linux_section_is_refused(self) -> None:
        """Present and empty, which is the case a ``in document`` test misses.

        Distinct from the missing key the CLI test covers: a mirror mid-rebuild
        serves ``{"linux": {}}``, and accepting it would replace a working
        11,123-row catalogue with nothing at all.
        """
        with pytest.raises(DonorIndexError) as raised:
            fetch_linux_banners(
                STUB_RAW_BASE, fetcher=json_fetcher(banners_document(linux={}))
            )

        assert "non-empty" in str(raised.value)

    def test_banners_document_with_a_non_mapping_linux_section_is_refused(
        self,
    ) -> None:
        """``linux`` as a list: the shape a naive ``.items()`` would crash on."""
        with pytest.raises(DonorIndexError):
            fetch_linux_banners(
                STUB_RAW_BASE,
                fetcher=json_fetcher(banners_document(linux=[BANNER_KEY])),
            )

    def test_control_a_well_formed_banners_document_is_accepted(self) -> None:
        """The three refusals above must be about the shape, not the function."""
        banners = fetch_linux_banners(
            STUB_RAW_BASE, fetcher=json_fetcher(banners_document())
        )

        assert list(banners) == [BANNER_KEY]

    def test_trees_document_that_is_not_an_object_is_refused(self) -> None:
        """A bare list, which ``document.get`` would raise `AttributeError` on."""
        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(
                TREE_OWNER, TREE_REPO, TREE_REF,
                fetcher=json_fetcher([{"path": "x.json.xz", "type": "blob"}]),
            )

        assert "not a JSON object" in str(raised.value)

    def test_trees_document_without_a_tree_array_is_refused(self) -> None:
        """The envelope survived and the payload key did not."""
        document = tree_document()
        del document["tree"]

        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(
                TREE_OWNER, TREE_REPO, TREE_REF, fetcher=json_fetcher(document)
            )

        assert "'tree' array" in str(raised.value)

    def test_trees_document_whose_tree_is_not_an_array_is_refused(self) -> None:
        """``tree`` as an object: iterating it would yield keys, not entries."""
        with pytest.raises(DonorIndexError) as raised:
            fetch_tree_blobs(
                TREE_OWNER, TREE_REPO, TREE_REF,
                fetcher=json_fetcher(tree_document(tree={"path": "x.json.xz"})),
            )

        assert "'tree' array" in str(raised.value)

    def test_control_a_well_formed_trees_document_is_accepted(self) -> None:
        blobs = fetch_tree_blobs(
            TREE_OWNER, TREE_REPO, TREE_REF, fetcher=json_fetcher(tree_document())
        )

        assert blobs == {"Ubuntu/amd64/5.15.0-173.json.xz": ("a" * 40, 4096)}

    def test_an_empty_tree_array_is_accepted_as_an_empty_mapping(self) -> None:
        """Empty is a shape this tool understands, so it is not a refusal here.

        `donor_index.rows_from_upstream` is where "no tree blob" becomes a
        complaint, and it can only make that complaint if an empty array
        reaches it. Refusing here would move the diagnosis to the wrong layer.
        """
        blobs = fetch_tree_blobs(
            TREE_OWNER, TREE_REPO, TREE_REF, fetcher=json_fetcher(tree_document(tree=[]))
        )

        assert blobs == {}
