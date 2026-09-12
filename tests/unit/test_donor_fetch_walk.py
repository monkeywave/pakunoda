"""Fetching a donor from inside the ranked-candidate walk.

`donor_index` says which donor ISFs exist upstream and `donor_fetch` puts one
on disk; until now nothing joined the two to the selection that needs them, so
a machine whose cache held no profile for its dump's architecture had a
catalogue entry it could not act on. `profile_selector._load_first_loadable_donor`
is where the join belongs: it already walks ranked candidates under
`MAX_DONOR_LOAD_ATTEMPTS`, already excludes the ones it has given up on, and
already treats "this donor did not work out" as a reason to try the next.

Two invariants run through everything here. **The parameter is additive**: with
no fetch callable the walk must behave exactly as it did, which is what keeps
the 8,756-row cache on the author's machine selecting the same donor it always
has. And **no test opens a socket** -- the fetch seam is injected, and the
autouse fixture below turns `urllib.request.urlopen` into an assertion failure
so a regression that reaches the network fails loudly rather than slowly.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda.profile_selector as _ps
from pakunoda.config import PakunodaConfig
from pakunoda.donor_fetch import FetchOutcome, FetchReason
from pakunoda.donor_index import UPSTREAM_ISF_PREFIX
from pakunoda.pipeline import (
    DONOR_PROVENANCE_KEY,
    PipelineResult,
    stamp_selected_donor_provenance,
)
from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict
from pakunoda.profile_selector import (
    MAX_DONOR_LOAD_ATTEMPTS,
    PROFILE_FETCHED_SHA256_KEY,
    PROFILE_SOURCE_CACHE,
    PROFILE_SOURCE_INDEX,
    PROFILE_SOURCE_KEY,
    PROFILE_SOURCE_URL_KEY,
    no_btf_fallback,
    no_kallsyms,
)
from tests.conftest import index_row, isf, manifest_row
from tests.conftest import probeable_arch as _probeable_arch
from tests.conftest import probeable_dump as _probeable_dump
from tests.unit.test_pipeline_profile_selection import (
    _gate_passing_isf,
    _StubResult,
    _with_manifest,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

DUMP_VERSION = "5.4.0-42-generic"
DUMP_BANNER = b"Linux version 5.4.0-42-generic\n\x00"

#: Where ``_index_row(DUMP_VERSION, "wanted.json")``'s payload has to land,
#: relative to the cache root -- **written out by hand**, the way the sibling
#: module `tests/unit/test_donor_fetch.py` spells its own ``ISF_PATH``.
#:
#: This constant exists because deriving it instead was a real defect. The
#: tests below used to compute their expected destination with `_destination`,
#: which goes through `profile_selector.resolve_profile_isf_path` -- the very
#: function the code under test resolves with. Both sides then moved together:
#: inverting that resolver's documented precedence so ``filename`` beat
#: ``isf_path`` left every test in this module green, because the assertion and
#: the behaviour were the same call. A hand-spelled path is the only version of
#: those assertions that can disagree with the resolver, and disagreeing with
#: it is the whole job.
#:
#: `test_the_row_builder_still_produces_this_path` keeps the literal honest
#: without reintroducing the resolver: it compares the constant to the row
#: builder's ``isf_path``, which is data this module owns.
WANTED_CACHE_RELATIVE = "upstream/Debian/5.4.0-42-generic/wanted.json"

#: A URL shaped like the ones `donor_index.upstream_url_for` derives, without
#: importing the real host: no test here may depend on it being reachable.
STUB_URL = "https://raw.githubusercontent.com/test/corpus/master/Debian/donor.json"

#: An arbitrary but well-formed digest. Fixed rather than random so a test that
#: asserts provenance carried "the hash the fetch computed" names one value.
STUB_SHA256 = "ab" * 32


@pytest.fixture(autouse=True)
def no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn any real network attempt into a test failure.

    `donor_fetch` funnels every outbound byte through `UrllibFetcher`, which
    funnels through this one function, so replacing it is the whole proof. An
    `AssertionError` rather than an `OSError` on purpose: `fetch_donor` catches
    `OSError` and reports it as a refusal, which would turn a test that quietly
    reached the network into a test that quietly passed.
    """

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("a test tried to open a socket")

    monkeypatch.setattr("urllib.request.urlopen", refuse)


# ------------------------------------------------------------------
# Fixtures: rows, caches and fetch doubles
# ------------------------------------------------------------------


def _index_row(kv: str, filename: str) -> dict[str, Any]:
    """A catalogue row: a *relative* ``isf_path`` under the upstream prefix.

    That shape is the whole of `donor_index.is_fetchable`, and it is one no
    operator-written manifest row has -- which is what lets both kinds sit in
    one candidate list without a second provenance field.

    Three of `tests.conftest.index_row`'s keys are dropped, each for a reason
    a test here would otherwise fail on. ``arch=None`` makes the row declare
    no architecture, so `_profile_arch` answers None and
    `profile_selector._arch_compatible` stays permissive -- these tests are
    about fetching, and the leg they drive runs against
    `conftest.probeable_arch`, whose ``name`` is no architecture the registry
    knows. ``blob_sha1=None`` and ``size=None`` leave the payload undeclared,
    because `_run_leg` fetches through the real `donor_fetch.fetch_donor`
    against `_StubTransport`'s bytes: a declared length and hash would be
    checked, and checked against a payload this module does not pin.

    ``isf_path`` is spelled out rather than left to the builder's default: its
    layout is what `WANTED_CACHE_RELATIVE` pins by hand, and
    `test_the_row_builder_still_produces_this_path` compares the two.
    """
    return index_row(
        kv,
        distro="Index",
        arch=None,
        filename=filename,
        isf_path=f"{UPSTREAM_ISF_PREFIX}Debian/{kv}/{filename}",
        banner=f"Linux version {kv} (test)",
        blob_sha1=None,
        size=None,
    )


def _manifest_row(kv: str, filename: str) -> dict[str, Any]:
    """An operator's own row: a bare filename, and so never fetchable.

    `tests.conftest.manifest_row` already leaves ``isf_path`` out -- that is
    the 8,588-row harvest shape -- which is exactly what makes such a row fail
    `donor_index.is_fetchable`. Only the labels are local.
    """
    return manifest_row(
        kv, distro="Local", filename=filename, banner=f"Linux version {kv} (test)"
    )


def _destination(row: dict[str, Any]) -> Path:
    """Where the walk will look for *row*'s payload, as the walk resolves it."""
    path = _ps._profile_isf_path(row)
    assert path is not None
    return path


def _materialise(row: dict[str, Any]) -> Path:
    """Write a gate-passing donor file where *row* says its payload lives."""
    destination = _destination(row)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(_gate_passing_isf()), encoding="utf-8")
    return destination


class _RecordingFetch:
    """A fetch callable that records its calls and never opens anything.

    *succeeds* decides whether it writes the payload and reports ``ok``; a
    refusal carries a reason the way `donor_fetch` does, because the walk is
    specified to treat any non-ok outcome as a reason to move on and a double
    that reported ``ok=False`` with no reason could not show that.
    """

    def __init__(self, *, succeeds: bool = True, reason: str = FetchReason.HTTP_404):
        self.succeeds = succeeds
        self.reason = reason
        self.rows: list[dict[str, Any]] = []

    def __call__(self, row: dict[str, Any]) -> FetchOutcome:
        self.rows.append(row)
        if not self.succeeds:
            return FetchOutcome(
                ok=False, reason=self.reason, detail=f"refused {row['filename']}",
                url=STUB_URL,
            )
        destination = _materialise(row)
        return FetchOutcome(
            ok=True, reason=FetchReason.OK, detail="fetched 1 byte",
            path=destination, sha256=STUB_SHA256, url=STUB_URL,
        )

    @property
    def names(self) -> list[str]:
        return [row["filename"] for row in self.rows]


@pytest.fixture()
def cache_dir(tmp_path: Path) -> Iterator[Path]:
    """Point the module's ISF cache at an empty directory for one test."""
    payload = tmp_path / "isf_profiles"
    payload.mkdir()
    with patch.object(_ps, "ISF_CACHE_DIR", payload):
        yield payload


def _select_in_order(
    rows: list[dict[str, Any]],
) -> Callable[[Any], dict[str, Any] | None]:
    """A selector honouring the exclusion set, ranking *rows* as given.

    The real selectors rank by version proximity; what the walk depends on is
    only that a selector answers with the best candidate it has not been told
    to skip, so that is what this states.
    """

    def select(exclude: Any) -> dict[str, Any] | None:
        excluded = set(exclude)
        for row in rows:
            if _ps._donor_key(row) not in excluded:
                return row
        return None

    return select


# ------------------------------------------------------------------
# The parameter is additive
# ------------------------------------------------------------------


class TestNoFetcherBehavesExactlyAsBefore:
    """The control the whole change rests on: `fetch=None` changes nothing."""

    def test_a_present_donor_still_loads(self, cache_dir: Path) -> None:
        row = _index_row(DUMP_VERSION, "present.json")
        _materialise(row)

        attempt = _ps._load_first_loadable_donor(_select_in_order([row]))

        assert attempt.loaded is not None
        assert attempt.loaded[0] is row
        assert attempt.unreadable == ()
        assert attempt.unfetchable == ()
        assert attempt.fetched is None

    def test_a_missing_donor_is_still_merely_unreadable(
        self, cache_dir: Path
    ) -> None:
        """Without a fetcher, a missing payload is not a download failure."""
        row = _index_row(DUMP_VERSION, "absent.json")

        attempt = _ps._load_first_loadable_donor(_select_in_order([row]))

        assert attempt.loaded is None
        assert attempt.unreadable == ("absent.json",)
        assert attempt.unfetchable == ()
        assert not attempt.offline_refused


# ------------------------------------------------------------------
# When the walk does and does not reach for the fetcher
# ------------------------------------------------------------------


class TestTheWalkOnlyFetchesWhenItMust:
    def test_a_row_that_is_not_fetchable_is_never_offered(
        self, cache_dir: Path
    ) -> None:
        """An operator's own donor must never be treated as a download.

        The consequence is not merely a wasted call: `fetch_donor` reports such
        a row as ``not_fetchable``, and a walk that fed it through would read
        that ``ok=False`` as a reason to skip a perfectly good donor.
        """
        row = _manifest_row(DUMP_VERSION, "local.json")
        _materialise(row)
        fetch = _RecordingFetch()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert attempt.loaded is not None
        assert fetch.rows == []

    def test_a_missing_row_that_is_not_fetchable_is_still_not_offered(
        self, cache_dir: Path
    ) -> None:
        row = _manifest_row(DUMP_VERSION, "local.json")
        fetch = _RecordingFetch()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert attempt.loaded is None
        assert fetch.rows == []
        assert attempt.unreadable == ("local.json",)
        assert attempt.unfetchable == ()

    def test_a_destination_that_already_exists_is_never_fetched(
        self, cache_dir: Path
    ) -> None:
        """A cached payload is the answer; re-downloading it is the bug."""
        row = _index_row(DUMP_VERSION, "cached.json")
        _materialise(row)
        fetch = _RecordingFetch()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert attempt.loaded is not None
        assert fetch.rows == []
        assert attempt.fetched is None

    def test_a_successful_fetch_is_followed_by_a_successful_load(
        self, cache_dir: Path
    ) -> None:
        row = _index_row(DUMP_VERSION, "fetched.json")
        fetch = _RecordingFetch()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert fetch.names == ["fetched.json"]
        assert attempt.loaded is not None
        assert attempt.loaded[0] is row
        assert attempt.unreadable == ()
        assert attempt.unfetchable == ()
        assert attempt.fetched is not None
        assert attempt.fetched.url == STUB_URL
        assert attempt.fetched.sha256 == STUB_SHA256


# ------------------------------------------------------------------
# A refusal is a reason to move on, not to give up
# ------------------------------------------------------------------


class _FetchFirstOnlyFails(_RecordingFetch):
    """Refuses the first row it is given and serves every later one."""

    def __call__(self, row: dict[str, Any]) -> FetchOutcome:
        self.succeeds = bool(self.rows)
        return super().__call__(row)


class TestAFailedFetchAdvancesToTheNextCandidate:
    def test_the_next_candidate_is_used_and_it_loads(
        self, cache_dir: Path
    ) -> None:
        first = _index_row(DUMP_VERSION, "first.json")
        second = _index_row("5.4.0-41-generic", "second.json")
        fetch = _FetchFirstOnlyFails()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([first, second]), fetch=fetch
        )

        assert fetch.names == ["first.json", "second.json"]
        assert attempt.loaded is not None
        assert attempt.loaded[0] is second
        assert attempt.unfetchable == ("first.json",)
        assert attempt.unreadable == ()

    def test_the_control_keeps_the_first_candidate_when_its_fetch_works(
        self, cache_dir: Path
    ) -> None:
        """The same two rows and the same walk, with the refusal removed.

        Without it, "the second one was used" would be equally consistent with
        a walk that always skips its first candidate.
        """
        first = _index_row(DUMP_VERSION, "first.json")
        second = _index_row("5.4.0-41-generic", "second.json")
        fetch = _RecordingFetch()

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([first, second]), fetch=fetch
        )

        assert fetch.names == ["first.json"]
        assert attempt.loaded is not None
        assert attempt.loaded[0] is first
        assert attempt.unfetchable == ()

    def test_a_fetch_that_writes_nothing_is_reported_as_unreadable(
        self, cache_dir: Path
    ) -> None:
        """``ok`` and an absent file: the load failure keeps its own name.

        The two buckets have different fixes, so a fetcher that claims success
        and leaves no payload must not be filed under "could not download".
        """
        row = _index_row(DUMP_VERSION, "hollow.json")

        def fetch(offered: dict[str, Any]) -> FetchOutcome:
            return FetchOutcome(
                ok=True, reason=FetchReason.OK, detail="wrote nothing",
                url=STUB_URL, sha256=STUB_SHA256,
            )

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert attempt.loaded is None
        assert attempt.unreadable == ("hollow.json",)
        assert attempt.unfetchable == ()

    def test_repeated_failures_stop_at_the_attempt_bound(
        self, cache_dir: Path
    ) -> None:
        """A dead mirror costs five attempts, not one per catalogue row."""
        rows = [
            _index_row(f"5.4.0-{40 - index}-generic", f"donor_{index}.json")
            for index in range(MAX_DONOR_LOAD_ATTEMPTS + 3)
        ]
        fetch = _RecordingFetch(succeeds=False)

        attempt = _ps._load_first_loadable_donor(
            _select_in_order(rows), fetch=fetch
        )

        assert attempt.loaded is None
        assert len(fetch.rows) == MAX_DONOR_LOAD_ATTEMPTS
        assert attempt.unfetchable == tuple(
            f"donor_{index}.json" for index in range(MAX_DONOR_LOAD_ATTEMPTS)
        )
        assert attempt.unreadable == ()
        assert attempt.bound_reached

    def test_an_offline_refusal_is_flagged_on_the_attempt(
        self, cache_dir: Path
    ) -> None:
        """The one refusal whose remedy is a command the operator can be told."""
        row = _index_row(DUMP_VERSION, "wanted.json")
        fetch = _RecordingFetch(succeeds=False, reason=FetchReason.OFFLINE)

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert attempt.offline_refused
        assert attempt.unfetchable == ("wanted.json",)

    def test_another_refusal_does_not_claim_the_run_was_offline(
        self, cache_dir: Path
    ) -> None:
        row = _index_row(DUMP_VERSION, "wanted.json")
        fetch = _RecordingFetch(succeeds=False, reason=FetchReason.HTTP_404)

        attempt = _ps._load_first_loadable_donor(
            _select_in_order([row]), fetch=fetch
        )

        assert not attempt.offline_refused


# ------------------------------------------------------------------
# --offline is honoured where the callable is built
# ------------------------------------------------------------------


class _StubTransport:
    """Stands in for `UrllibFetcher`, serving one gate-passing ISF."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    def __call__(self, url: str, *, timeout: float) -> bytes:
        self.urls.append(url)
        return json.dumps(_gate_passing_isf()).encode("utf-8")


class TestTheOfflineFlagIsHonoured:
    """``--offline`` has to be answered before anything can be opened."""

    @staticmethod
    def _run(offline: bool, row: dict[str, Any]) -> tuple[FetchOutcome, _StubTransport]:
        transport = _StubTransport()
        with patch("pakunoda.donor_fetch.UrllibFetcher", return_value=transport):
            outcome = _ps._donor_fetcher(PakunodaConfig(offline=offline))(row)
        return outcome, transport

    def test_the_row_builder_still_produces_this_path(self) -> None:
        """Keep `WANTED_CACHE_RELATIVE` honest without asking the resolver.

        The two assertions below name a hand-written path, so a change to
        `_index_row`'s layout would make them fail for a reason that has
        nothing to do with the walk. This test is where that failure gets its
        real name -- and it compares the constant against the row builder, data
        this module owns, rather than against
        `profile_selector.resolve_profile_isf_path`, which is what made those
        assertions vacuous in the first place.
        """
        assert _index_row(DUMP_VERSION, "wanted.json")["isf_path"] == (
            WANTED_CACHE_RELATIVE
        )

    def test_an_offline_run_refuses_and_opens_nothing(
        self, cache_dir: Path
    ) -> None:
        row = _index_row(DUMP_VERSION, "wanted.json")
        # Hand-spelled, not `_destination(row)`: deriving the expected path
        # from `resolve_profile_isf_path` is what made this assertion compare
        # the resolver's answer with itself, green under any precedence.
        destination = cache_dir / WANTED_CACHE_RELATIVE

        outcome, transport = self._run(True, row)

        assert not outcome.ok
        assert outcome.reason == FetchReason.OFFLINE
        assert transport.urls == []
        assert not destination.exists()
        # The refusal has to be actionable: it names the file it wanted.
        assert str(destination) in outcome.detail

    def test_the_control_fetches_when_the_run_is_not_offline(
        self, cache_dir: Path
    ) -> None:
        """The identical call with the flag cleared: same row, same transport."""
        row = _index_row(DUMP_VERSION, "wanted.json")
        # Hand-spelled for the same reason as above: asking the resolver where
        # the payload should be, right after the code under test asked it the
        # same question, proves only that it answers consistently.
        destination = cache_dir / WANTED_CACHE_RELATIVE

        outcome, transport = self._run(False, row)

        assert outcome.ok
        assert outcome.reason == FetchReason.OK
        assert len(transport.urls) == 1
        assert destination.exists()


# ------------------------------------------------------------------
# The two ways of being declined read differently
# ------------------------------------------------------------------


class TestTheWarningTellsTheCausesApart:
    def test_an_all_unreadable_walk_keeps_its_existing_wording(self) -> None:
        """The regression control: no fetch happened, so nothing new is said."""
        result = _StubResult()

        _ps._warn_isf_load_failed(
            result, _ps.DonorLoadAttempt(unreadable=("a.json", "b.json"))
        )

        message = result.warnings[0]
        assert "2 tried, all unreadable: a.json, b.json" in message
        assert "This is a donor cache problem" in message
        assert "could not be downloaded" not in message

    def test_a_failed_download_is_named_as_one(self) -> None:
        result = _StubResult()

        _ps._warn_isf_load_failed(
            result, _ps.DonorLoadAttempt(unfetchable=("a.json",))
        )

        message = result.warnings[0]
        assert "1 could not be downloaded: a.json" in message
        assert "all unreadable" not in message

    def test_an_offline_refusal_names_the_command_that_fixes_it(self) -> None:
        result = _StubResult()

        _ps._warn_isf_load_failed(
            result,
            _ps.DonorLoadAttempt(unfetchable=("a.json",), offline_refused=True),
        )

        message = result.warnings[0]
        assert "a.json" in message
        assert "pakunoda donor fetch" in message

    def test_both_causes_are_reported_and_counted_apart(self) -> None:
        result = _StubResult()

        _ps._warn_isf_load_failed(
            result,
            _ps.DonorLoadAttempt(unreadable=("a.json",), unfetchable=("b.json",)),
        )

        message = result.warnings[0]
        assert "1 tried, all unreadable: a.json" in message
        assert "1 could not be downloaded: b.json" in message

    def test_the_bound_is_reached_across_both_causes(self) -> None:
        """Five declined donors is five, however each of them was declined."""
        attempt = _ps.DonorLoadAttempt(
            unreadable=("a.json", "b.json"),
            unfetchable=("c.json", "d.json", "e.json"),
        )

        assert attempt.bound_reached
        assert len(attempt.passed_over) == MAX_DONOR_LOAD_ATTEMPTS


# ------------------------------------------------------------------
# A degraded success is still a success, and still has to be said
# ------------------------------------------------------------------


class TestADegradedSuccessNamesTheCauseThatDeclinedTheBetterDonor:
    """The run succeeded on a donor the ranking had already passed over.

    `_warn_donor_degraded` is the only record a report consumer gets of that:
    `cli` prints ``result.warnings`` in its JSON output, while a `logger` line
    reaches the log stream and nothing else. A run that fell from its
    first-ranked donor to its second produced offsets from a worse match, and
    an operator who cannot see that cannot weigh it.

    The function reads `DonorLoadAttempt.passed_over`, which is
    ``unreadable + unfetchable``. It was reachable only through ``unreadable``
    when it was written -- a donor on disk that would not parse -- and the one
    existing test of it fed it that. Widening `passed_over` to the combined
    tuple made two new causes reach it, a donor that 404ed and a donor
    ``--offline`` refused, and for a while both of them were told to repair a
    donor cache that had nothing wrong with it and held no copy of the file.

    So the property under test is not "a warning is emitted" -- it is that the
    warning names *the cause that actually happened*. Each of the three causes
    gets a test, and each asserts the clause the other causes must not
    contribute. The remedy sentences are pinned as substrings rather than
    whole: they are prose and will be reworded, and what must not change
    silently is which artefact they blame.

    The attempts are built by the real walk rather than by hand. A
    `DonorLoadAttempt` constructed in the test could claim any combination of
    ``loaded``, ``unreadable`` and ``unfetchable``, including ones the walk
    cannot produce; the property is about a genuine degraded success.
    """

    @staticmethod
    def _fetch_refused(reason: str) -> tuple[Any, _ps.DonorLoadAttempt]:
        """Walk two donors where the better-ranked one will not download."""
        first = _index_row(DUMP_VERSION, "first.json")
        second = _index_row("5.4.0-41-generic", "second.json")
        attempt = _ps._load_first_loadable_donor(
            _select_in_order([first, second]),
            fetch=_FetchFirstOnlyFails(reason=reason),
        )
        # The premise, asserted rather than assumed: a success on the *second*
        # candidate, declined by a download and not by a read.
        assert attempt.loaded is not None
        assert attempt.loaded[0] is second
        assert attempt.unfetchable == ("first.json",)
        assert attempt.unreadable == ()
        result = _StubResult()
        _ps._warn_donor_degraded(result, attempt)
        return result, attempt

    def test_a_donor_that_404d_is_reported_as_a_failed_download(
        self, cache_dir: Path
    ) -> None:
        """The new cause, and the wording it must not borrow.

        Nothing was read and nothing is damaged, so the cache-repair advice
        would send the operator to delete a file that was never written. The
        negative assertion is the half that would have caught the old wording.
        """
        result, _attempt = self._fetch_refused(FetchReason.HTTP_404)

        assert len(result.warnings) == 1
        message = result.warnings[0]
        assert "1 better-ranked donor" in message
        assert "fell back to a lower-ranked donor" in message
        assert "could not be downloaded" in message
        assert "first.json" in message
        assert "repair the donor cache" not in message.lower()

    def test_an_offline_refusal_also_names_the_command_that_fixes_it(
        self, cache_dir: Path
    ) -> None:
        """The second new cause: the one whose remedy is a command.

        An air-gapped run never opened a socket, so "could not be downloaded"
        alone reads as a network fault the operator should retry. The clause
        naming ``pakunoda donor fetch`` is what turns it into an instruction.
        """
        result, attempt = self._fetch_refused(FetchReason.OFFLINE)

        assert attempt.offline_refused
        message = result.warnings[0]
        assert "first.json" in message
        assert "offline" in message
        assert "pakunoda donor fetch" in message
        assert "repair the donor cache" not in message.lower()

    def test_control_an_unreadable_donor_still_blames_the_donor_cache(
        self, cache_dir: Path
    ) -> None:
        """The original cause, which the two above must not have displaced.

        This is the paired control for their negative assertions: it proves
        the cache-repair advice is absent there because the cause was
        different, not because the sentence was deleted. No fetcher is
        involved at all -- the first donor's payload is on disk and will not
        parse, which is the failure the warning was written for.
        """
        first = _index_row(DUMP_VERSION, "first.json")
        second = _index_row("5.4.0-41-generic", "second.json")
        _materialise(second)
        damaged = _destination(first)
        damaged.parent.mkdir(parents=True, exist_ok=True)
        damaged.write_text("not an ISF at all", encoding="utf-8")

        attempt = _ps._load_first_loadable_donor(_select_in_order([first, second]))
        result = _StubResult()
        _ps._warn_donor_degraded(result, attempt)

        assert attempt.loaded is not None
        assert attempt.loaded[0] is second
        assert attempt.unreadable == ("first.json",)
        assert attempt.unfetchable == ()
        message = result.warnings[0]
        assert "could not be read" in message
        assert "repair the donor cache" in message.lower()
        assert "could not be downloaded" not in message

    def test_control_a_first_ranked_donor_that_loads_warns_about_nothing(
        self, cache_dir: Path
    ) -> None:
        """The same two rows, the same walk, with the refusal removed.

        Without it, "a warning was emitted" would be equally consistent with a
        `_warn_donor_degraded` that warns on every run -- which would train an
        operator to ignore the one line that says the donor in use is not the
        best match.
        """
        first = _index_row(DUMP_VERSION, "first.json")
        second = _index_row("5.4.0-41-generic", "second.json")
        attempt = _ps._load_first_loadable_donor(
            _select_in_order([first, second]), fetch=_RecordingFetch()
        )
        result = _StubResult()

        _ps._warn_donor_degraded(result, attempt)

        assert attempt.loaded is not None
        assert attempt.loaded[0] is first
        assert attempt.passed_over == ()
        assert result.warnings == []


# ------------------------------------------------------------------
# Provenance, through the real leg
# ------------------------------------------------------------------


def _run_leg(
    rows: list[dict[str, Any]], tmp_path: Path, cache: Path
) -> tuple[Any, _StubResult]:
    """Drive `no_btf_fallback` over *rows*, with a stub transport in place.

    The real `_donor_fetcher` is used rather than a double: the point of these
    tests is that the URL and hash a genuine fetch produced reach provenance,
    and a double could report either without them ever having been derived.
    """
    result = _StubResult(
        kernel_version=DUMP_VERSION, banner_bytes=DUMP_BANNER, scan_results=[]
    )
    with (
        _with_manifest(tmp_path, rows),
        patch.object(_ps, "ISF_CACHE_DIR", cache),
        patch("pakunoda.donor_fetch.UrllibFetcher", return_value=_StubTransport()),
        patch.object(_ps, "find_init_task_blind", return_value=0x100_0000),
        patch.object(
            _ps, "extract_and_deshift_kallsyms", return_value=no_kallsyms()
        ),
    ):
        selected = no_btf_fallback(
            _probeable_dump(), _probeable_arch(), PakunodaConfig(), result
        )
    return selected, result


def _provenance_of(result: _StubResult, cache: Path) -> dict[str, Any]:
    """The ``donor_profile`` block `pipeline` stamps for *result*.

    *cache* has to stay patched over the stamp, not just over the selection:
    ``sha256`` is the hash of the donor file **as it sits on disk**, so the
    stamp resolves the same cache-relative path the walk resolved, and a stamp
    run outside the fixture would hash nothing and report null.
    """
    emitted = isf()
    pipeline_result = PipelineResult()
    pipeline_result.banner_bytes = result.banner_bytes
    pipeline_result.metadata.update(result.metadata)
    with patch.object(_ps, "ISF_CACHE_DIR", cache):
        stamp_selected_donor_provenance(pipeline_result, emitted)
    producer: dict[str, Any] = emitted["metadata"]["producer"]
    block: dict[str, Any] = producer["pakunoda"][DONOR_PROVENANCE_KEY]
    return block


class TestFetchedDonorProvenance:
    def test_a_fetched_donor_records_the_url_it_came_from(
        self, tmp_path: Path
    ) -> None:
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        row = _index_row(DUMP_VERSION, "fetched.json")

        selected, result = _run_leg([row], tmp_path, cache)

        assert selected is not None
        assert result.metadata[PROFILE_SOURCE_KEY] == PROFILE_SOURCE_INDEX
        assert result.metadata[PROFILE_SOURCE_URL_KEY].endswith("fetched.json")
        assert result.metadata[PROFILE_FETCHED_SHA256_KEY]

        block = _provenance_of(result, cache)
        assert block["source_url"] == result.metadata[PROFILE_SOURCE_URL_KEY]
        assert block["sha256"]

    def test_the_fetched_hash_matches_the_file_the_loader_read(
        self, tmp_path: Path
    ) -> None:
        """Two routes to one artefact; a disagreement means the cache moved."""
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        row = _index_row(DUMP_VERSION, "fetched.json")

        _selected, result = _run_leg([row], tmp_path, cache)

        assert (
            _provenance_of(result, cache)["sha256"]
            == result.metadata[PROFILE_FETCHED_SHA256_KEY]
        )

    def test_a_donor_already_on_disk_records_no_url(
        self, tmp_path: Path
    ) -> None:
        """Absent ``source_url`` is a claim, not a gap: nothing was downloaded."""
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        row = _index_row(DUMP_VERSION, "cached.json")
        with patch.object(_ps, "ISF_CACHE_DIR", cache):
            _materialise(row)

        selected, result = _run_leg([row], tmp_path, cache)

        assert selected is not None
        assert PROFILE_SOURCE_URL_KEY not in result.metadata
        assert PROFILE_FETCHED_SHA256_KEY not in result.metadata

        block = _provenance_of(result, cache)
        assert block["source_url"] is None
        # The artefact is still identified: only the transfer is absent.
        assert block["sha256"]

    def test_a_manifest_donor_is_recorded_as_coming_from_the_cache(
        self, tmp_path: Path
    ) -> None:
        """The behaviour-preservation case: a local row never reaches a fetch."""
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        row = _manifest_row(DUMP_VERSION, "local.json")
        with patch.object(_ps, "ISF_CACHE_DIR", cache):
            _materialise(row)

        selected, result = _run_leg([row], tmp_path, cache)

        assert selected is not None
        assert result.metadata[PROFILE_SOURCE_KEY] == PROFILE_SOURCE_CACHE
        assert PROFILE_SOURCE_URL_KEY not in result.metadata

    def test_a_refused_donor_stamps_no_source_url(self, tmp_path: Path) -> None:
        """Provenance is written after the gate, and the gate can say no.

        A URL left behind by a donor the run declined would name a profile the
        emitted ISF is not built from -- the same leak `_stamp_selected_donor`
        exists to prevent for every other ``profile_*`` key.
        """
        cache = tmp_path / "isf_profiles"
        cache.mkdir()
        row = _index_row(DUMP_VERSION, "fetched.json")
        verdict = ProbeVerdict(
            accepted=False,
            checks=(ProbeCheck("comm", CheckOutcome.FAILED, "mismatch"),),
            init_task_phys=0x201000,
        )
        with patch.object(_ps, "probe_profile", return_value=verdict):
            selected, result = _run_leg([row], tmp_path, cache)

        assert selected is None
        assert PROFILE_SOURCE_URL_KEY not in result.metadata
