"""Everything `donor_index` refuses, and the control that proves each refusal fired.

`donor_index` has two halves with opposite error contracts. The **read** half
(`load_index_profiles` through `_load_index_rows`) never raises: a catalogue
that will not parse is a defect in the wheel or a truncated download, and
neither is a reason to abort an extraction that has other donors -- so it logs
at warning and answers with nothing. The **generation** half
(`rows_from_upstream`, `_decode_banner`, `_repo_path_from_url`, `_build_row`)
raises `DonorIndexError` on every anomaly, because a generator that quietly
emits 11,000 rows instead of 11,123 hides an upstream shape change until a
selection mysteriously misses. Both halves were uncovered, and the reason is
the same in each: the suite only ever handed them well-formed input.

For the read half that is a **self-derivation** problem specifically. Every
other catalogue fixture in the suite is written through
``write_index(path, index_document(rows))``, and `index_document` stamps
``schema_version`` from `INDEX_SCHEMA_VERSION` by construction. The reader is
therefore never shown a version it should reject, and mutating its version check
to accept anything survives the entire suite. So this module **hand-writes the
envelope**: the dict is built literally and gzipped here, never through
`index_document`, which is the only way a wrong version can reach the reader at
all.

**Every refusal here is paired with a control.** That rule is stated in the
module docstring of `tests/integration/test_i386_donor_frame_refusal.py` -- "the
control is not padding" -- and the argument carries over exactly. "Nothing came
back" is also what a wholly broken run produces, so a refusal assertion is only
evidence when the otherwise-identical well-formed input *does* come back with
the row. Each parametrised refusal case below therefore names the single thing
it corrupts, and `test_the_control_envelope_loads` plus the per-test controls
pin that everything else about the input was fine.

Cache hygiene: `_load_index_rows` is an `lru_cache`, so a second write to the
same rebound path is invisible without `clear_index_cache`. The
`write_catalogue` fixture rebinds both constants at a `tmp_path` file and clears
the cache on every write; nothing here reads or writes the real
``~/.cache/pakunoda/``, and nothing here opens a socket.
"""

from __future__ import annotations

import base64
import gzip
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda import donor_index
from pakunoda.donor_index import (
    INDEX_SCHEMA_VERSION,
    REPO_NAME,
    REPO_OWNER,
    REPO_REF,
    UPSTREAM_ISF_PREFIX,
    DonorIndexError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

#: A row shaped like a real catalogue entry, used as the payload of every
#: envelope below. Its content is never asserted on beyond identity -- these
#: tests are about whether the reader hands *anything* back -- but it carries
#: the full key set so a future reader that validates rows does not start
#: failing these tests for an unrelated reason.
GOOD_ROW: dict[str, Any] = {
    "banner": "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) #1 SMP\n",
    "kernel_version": "6.1.0-28-amd64",
    "distro": "Debian",
    "arch": "x86_64",
    "filename": "6.1.0-28-amd64.json.xz",
    "isf_path": UPSTREAM_ISF_PREFIX + "Debian/amd64/6.1.0-28-amd64.json.xz",
    "blob_sha1": "0" * 40,
    "size": 620084,
}

#: The URL shape upstream's ``banners.json`` actually stores.
UPSTREAM_URL_PREFIX = f"https://github.com/{REPO_OWNER}/{REPO_NAME}/raw/{REPO_REF}/"


def envelope(**overrides: Any) -> dict[str, Any]:
    """A well-formed catalogue envelope, hand-built, with *overrides* applied.

    Deliberately **not** `donor_index.index_document`. That function stamps the
    current `INDEX_SCHEMA_VERSION` by construction, so a test built on it can
    never present the reader with a version to reject -- which is precisely the
    self-derivation that left the reader's refusal branches uncovered. Building
    the dict literally is what makes ``schema_version`` an input rather than a
    fact about the code under test.

    A key set to ``None`` is *removed* rather than set to null, so a case can
    ask for an envelope with no ``profiles`` key at all.
    """
    document: dict[str, Any] = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "repo": f"{REPO_OWNER}/{REPO_NAME}",
        "ref": REPO_REF,
        "count": 1,
        "profiles": [dict(GOOD_ROW)],
    }
    for key, value in overrides.items():
        if value is _REMOVE:
            document.pop(key, None)
        else:
            document[key] = value
    return document


class _Remove:
    """Sentinel asking `envelope` to drop a key instead of setting it."""


_REMOVE = _Remove()


@pytest.fixture
def write_catalogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[bytes], None]]:
    """Put arbitrary *bytes* where `donor_index` looks for its catalogue.

    Both constants are rebound, not just `BUNDLED_INDEX_PATH`:
    `_index_path` prefers `CACHE_INDEX_PATH` when it exists, so a developer who
    has run ``donor sync`` would otherwise have their own cached catalogue
    answer every assertion here. `CACHE_INDEX_PATH` becomes the written file and
    `BUNDLED_INDEX_PATH` a path that cannot exist, which makes the written bytes
    the only catalogue in play.

    Takes raw bytes rather than a document so that a case can write something
    that is not gzip at all. `clear_index_cache` runs on every write and again
    at teardown; without it the second write inside one test is invisible and
    the parse leaks into the next test, which is how a refusal test comes to
    pass on cached good data.
    """
    path = tmp_path / "donor_index.json.gz"
    missing = tmp_path / "no-such-bundled-index.json.gz"
    monkeypatch.setattr(donor_index, "CACHE_INDEX_PATH", path)
    monkeypatch.setattr(donor_index, "BUNDLED_INDEX_PATH", missing)

    def write(payload: bytes) -> None:
        path.write_bytes(payload)
        donor_index.clear_index_cache()

    yield write
    donor_index.clear_index_cache()


def gzipped(document: Any) -> bytes:
    """*document* as the gzipped UTF-8 JSON the reader expects to find."""
    return gzip.compress(json.dumps(document).encode("utf-8"))


# ---------------------------------------------------------------------------
# The read half: every refusal answers with an empty list
# ---------------------------------------------------------------------------

#: ``(id, bytes)`` pairs, each corrupting exactly one thing about an otherwise
#: well-formed catalogue. One thing, because a case that broke two could pass
#: while only one of the reader's branches worked.
REFUSED_CATALOGUES = [
    pytest.param(
        gzipped(envelope(schema_version=INDEX_SCHEMA_VERSION + 1)),
        id="schema-version-too-new",
    ),
    pytest.param(gzipped(envelope(schema_version=None)), id="schema-version-null"),
    pytest.param(gzipped([dict(GOOD_ROW)]), id="top-level-list-not-object"),
    pytest.param(gzipped(envelope(profiles=_REMOVE)), id="no-profiles-key"),
    pytest.param(gzipped(envelope(profiles="not a list")), id="profiles-not-a-list"),
    pytest.param(json.dumps(envelope()).encode("utf-8"), id="not-gzip-at-all"),
]


@pytest.mark.parametrize("payload", REFUSED_CATALOGUES)
def test_refused_catalogue_yields_no_rows(
    payload: bytes, write_catalogue: Callable[[bytes], None]
) -> None:
    """A catalogue the reader will not accept answers with ``[]``, never a raise.

    Each case differs from `test_the_control_envelope_loads` in exactly one
    respect, which is what makes the empty answer attributable. Read these
    together with that control: on its own, "no rows came back" is equally
    consistent with the fixture never having written anything, with the
    constants not being rebound, and with `load_index_profiles` being broken
    outright.

    The reader must not raise either. `_load_index_rows` is called from donor
    selection on a dump that may have perfectly good donors elsewhere, and
    `profile_selector._load_manifest_profiles` and
    `generators.isf_validator._load_isf_schema` make the same promise for the
    same reason.
    """
    write_catalogue(payload)
    assert donor_index.load_index_profiles() == []


def test_the_control_envelope_loads(write_catalogue: Callable[[bytes], None]) -> None:
    """The control: the same envelope, uncorrupted, hands back the row.

    Not padding. Every assertion in `test_refused_catalogue_yields_no_rows` is
    an assertion that *nothing* came back, and nothing is what a broken fixture
    produces too -- an unwritten file, an un-rebound constant, a stale
    `lru_cache` entry. This test is what separates "the reader refused the
    corrupted input" from "this module never managed to feed the reader
    anything", and it is written against a hand-built envelope so that it also
    pins the exact shape the refusal cases deviate from.
    """
    write_catalogue(gzipped(envelope()))
    assert donor_index.load_index_profiles() == [GOOD_ROW]


def test_junk_entries_inside_profiles_are_dropped_and_the_good_row_survives(
    write_catalogue: Callable[[bytes], None],
) -> None:
    """Non-dict entries are skipped; the dict row still comes back.

    `_load_index_rows` filters on ``isinstance(row, dict)`` rather than refusing
    the whole document, and the asymmetry is deliberate: a bad *envelope* means
    the reader may be misreading every row, while a bad *entry* means one row is
    junk and the other 11,122 are still usable donors.

    This test is its own control. The good row surviving alongside the junk is
    what makes "the strings, ints and nulls were dropped" a statement about the
    filter, rather than one more way of observing an empty result.
    """
    write_catalogue(
        gzipped(envelope(profiles=["a string", 17, None, dict(GOOD_ROW), []], count=5))
    )
    assert donor_index.load_index_profiles() == [GOOD_ROW]


def test_a_missing_catalogue_yields_no_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither path on disk is "no donors", not an exception.

    The packaging case: a wheel built without its data file. `_index_path`
    returns None, the loader logs which two paths it looked in, and selection
    continues with whatever the operator's manifest holds. Paired with
    `test_the_control_envelope_loads`, which shows the same loader answering
    when a file *is* there.
    """
    monkeypatch.setattr(donor_index, "CACHE_INDEX_PATH", tmp_path / "absent-cache.json.gz")
    monkeypatch.setattr(donor_index, "BUNDLED_INDEX_PATH", tmp_path / "absent-wheel.json.gz")
    donor_index.clear_index_cache()
    try:
        assert donor_index.load_index_profiles() == []
    finally:
        donor_index.clear_index_cache()


# ---------------------------------------------------------------------------
# The generation half: every anomaly is a hard error
# ---------------------------------------------------------------------------


def b64(text: str) -> str:
    """*text* as the base64 ``banners.json`` key upstream would store.

    Upstream's keys decode to the banner bytes as they sit in ``.rodata``,
    terminating ``\\n\\0`` and all, so callers pass the terminator explicitly
    rather than having it added here -- `test_decode_banner_keeps_the_newline_
    and_drops_the_nul` is about exactly which of those two bytes survives.
    """
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


#: A banner with a readable kernel release, for the generation-path tests.
BANNER = "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) #1 SMP\n\x00"

#: The repository path `BANNER`'s URL names, and its tree entry.
REPO_PATH = "Debian/amd64/6.1.0-28-amd64.json.xz"
TREE_ENTRIES = {REPO_PATH: ("da39a3ee5e6b4b0d3255bfef95601890afd80709", 620084)}


def test_rows_from_upstream_converts_a_well_formed_pair() -> None:
    """The control for the whole generation half: two good documents, one row.

    `rows_from_upstream` is the only public entry to the conversion, so every
    refusal below is reachable through it; this pins what a *successful* pass
    produces so those refusals cannot pass because the function is broken
    outright. It also pins the two derivations `donor_index._build_row` argues
    for at length -- ``arch`` canonicalised (``amd64`` in, ``x86_64`` out) and
    ``isf_path`` carrying `UPSTREAM_ISF_PREFIX` -- because both are silent when
    wrong: a row spelling ``amd64`` is invisible to every architecture-narrowed
    lookup, and a row without the prefix is invisible to the fetcher.
    """
    rows = donor_index.rows_from_upstream(
        {b64(BANNER): [UPSTREAM_URL_PREFIX + REPO_PATH]}, TREE_ENTRIES
    )
    assert rows == [
        {
            "banner": BANNER.rstrip("\x00"),
            "kernel_version": "6.1.0-28-amd64",
            "distro": "Debian",
            "arch": "x86_64",
            "filename": "6.1.0-28-amd64.json.xz",
            "isf_path": UPSTREAM_ISF_PREFIX + REPO_PATH,
            "blob_sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "size": 620084,
        }
    ]


def test_rows_from_upstream_sorts_by_isf_path() -> None:
    """Two runs over the same inputs must produce byte-identical output.

    ``isf_path`` is unique across the corpus, so sorting on it is a total order
    and the row list is a pure function of the two input documents. That is what
    makes "the wheel's catalogue is stale" answerable by regenerating and
    diffing; without it a dict-ordering change upstream would show as a
    whole-file diff with no content change.
    """
    other_path = "AlmaLinux/amd64/5.14.0.json.xz"
    other_banner = "Linux version 5.14.0-284.el9.x86_64 (mockbuild@almalinux) #1 SMP\n\x00"
    rows = donor_index.rows_from_upstream(
        {
            b64(BANNER): [UPSTREAM_URL_PREFIX + REPO_PATH],
            b64(other_banner): [UPSTREAM_URL_PREFIX + other_path],
        },
        {**TREE_ENTRIES, other_path: ("b" * 40, 11)},
    )
    assert [row["isf_path"] for row in rows] == sorted(
        row["isf_path"] for row in rows
    )
    assert rows[0]["isf_path"] == UPSTREAM_ISF_PREFIX + other_path


def test_rows_from_upstream_raises_rather_than_dropping_a_bad_entry() -> None:
    """One unconvertible banner fails the whole conversion.

    The alternative -- skip it, emit the rest -- is what
    `donor_index.rows_from_upstream` explicitly refuses, and the reason is that
    all five anomalies were measured to occur zero times across 11,123 rows. Any
    of them means upstream changed shape, and a generator that answers a changed
    upstream with 11,122 rows hides that change until a selection mysteriously
    misses. Control: `test_rows_from_upstream_converts_a_well_formed_pair`,
    which is this same call with the bad entry removed.
    """
    with pytest.raises(DonorIndexError):
        donor_index.rows_from_upstream(
            {
                b64(BANNER): [UPSTREAM_URL_PREFIX + REPO_PATH],
                "!!!not base64!!!": [UPSTREAM_URL_PREFIX + REPO_PATH],
            },
            TREE_ENTRIES,
        )


def test_decode_banner_keeps_the_newline_and_drops_the_nul() -> None:
    """The control for `_decode_banner`, and a load-bearing byte.

    The trailing newline is **kept** and only the NUL is stripped.
    `donor_registry.build_donor_row` stores banners the same way, and that byte
    is what identified the real ``linux_banner`` among several copies of one
    version string in the CentOS ``dump.mem`` image -- only the genuine copy
    ends ``\\n\\0``. Comparison goes through
    `profile_selector.normalise_banner`, which strips both, so keeping it costs
    nothing and discards no evidence. A "tidy up the whitespace" edit here would
    pass every banner-matching test in the suite and throw that evidence away.
    """
    assert donor_index._decode_banner(b64(BANNER)) == BANNER.rstrip("\x00")
    assert donor_index._decode_banner(b64(BANNER)).endswith("\n")


def test_decode_banner_refuses_a_key_that_is_not_base64() -> None:
    """A malformed key is an error, not a skipped banner.

    ``validate=True`` is what makes this reachable: without it `base64.b64decode`
    discards characters outside the alphabet and would decode this key to
    something plausible-looking.
    """
    with pytest.raises(DonorIndexError, match="not valid base64"):
        donor_index._decode_banner("!!!not base64!!!")


def test_decode_banner_refuses_bytes_that_are_not_utf8() -> None:
    """Valid base64 of invalid UTF-8 is still an error.

    A separate branch from the one above and a separate test, because the key
    parses perfectly as base64 -- ``\\xff\\xfe`` is a well-formed byte string and
    only fails at the decode. Folding the two into one test would let either
    branch cover for the other.
    """
    with pytest.raises(DonorIndexError, match="not UTF-8"):
        donor_index._decode_banner(base64.b64encode(b"\xff\xfe").decode("ascii"))


def test_repo_path_from_url_reads_the_upstream_form() -> None:
    """The control for `_repo_path_from_url`: the stored URL yields the path."""
    assert (
        donor_index._repo_path_from_url(BANNER, [UPSTREAM_URL_PREFIX + REPO_PATH])
        == REPO_PATH
    )


@pytest.mark.parametrize(
    "urls",
    [
        pytest.param([], id="banner-maps-to-nothing"),
        pytest.param(
            [UPSTREAM_URL_PREFIX + REPO_PATH, UPSTREAM_URL_PREFIX + "Debian/amd64/x.json.xz"],
            id="banner-maps-to-two-builds",
        ),
    ],
)
def test_repo_path_from_url_refuses_anything_but_one_url(urls: list[str]) -> None:
    """A banner that does not name exactly one build is refused, not resolved.

    Picking ``urls[0]`` would be the obvious repair and is the wrong one: the
    banner is the key tier T0 reports as ``exact_banner``, the strongest tier
    there is, so a banner mapping to two builds makes that tier's claim of
    unique identification false. Refusing keeps the ambiguity visible at
    generation time instead of shipping it.
    """
    with pytest.raises(DonorIndexError, match="expected exactly 1"):
        donor_index._repo_path_from_url(BANNER, urls)


def test_repo_path_from_url_refuses_a_url_from_somewhere_else() -> None:
    """A URL outside the expected repo and ref is an error.

    This is the guard on `REPO_REF`. The repository has **no ``main`` branch**,
    and a stale helper building ``/main/`` URLs 404s on every fetch -- which
    reads as "the corpus is gone" rather than "the branch name is wrong". The
    prefix test turns that into a generation-time error with the expected prefix
    printed in the message.
    """
    wrong = f"https://github.com/{REPO_OWNER}/{REPO_NAME}/raw/main/{REPO_PATH}"
    with pytest.raises(DonorIndexError, match="does not start with"):
        donor_index._repo_path_from_url(BANNER, [wrong])


def test_build_row_canonicalises_the_arch_segment() -> None:
    """The control for `_build_row`: ``amd64`` in, ``x86_64`` out.

    Storing the canonical spelling is what lets
    `profile_selector._profile_arch` take its declared branch instead of falling
    through to path sniffing, and `load_index_profiles` compares against the
    canonical name -- so a row that kept ``amd64`` is silently invisible to
    every architecture-narrowed lookup rather than wrong in any visible way.
    """
    row = donor_index._build_row(BANNER, REPO_PATH, TREE_ENTRIES)
    assert row["arch"] == "x86_64"
    assert row["distro"] == "Debian"
    assert row["filename"] == "6.1.0-28-amd64.json.xz"
    assert row["isf_path"] == UPSTREAM_ISF_PREFIX + REPO_PATH


def test_build_row_refuses_a_path_too_shallow_to_carry_an_arch() -> None:
    """Fewer than three segments means there is no architecture to read.

    The layout is ``<distro>/<arch>/<...>/<file>``. A two-segment path would
    make ``parts[1]`` the filename, and `canonical_arch_name` would be asked to
    canonicalise ``6.1.0-28-amd64.json.xz`` -- which contains ``amd64``. The
    length check runs first for that reason: a substring match on a filename is
    exactly the kind of plausible wrong answer that ships.
    """
    with pytest.raises(DonorIndexError, match="too shallow"):
        donor_index._build_row(BANNER, "Debian/6.1.0-28-amd64.json.xz", TREE_ENTRIES)


def test_build_row_refuses_an_unknown_arch_segment() -> None:
    """An architecture `arch.registry` does not know is an error, not a stored guess.

    Storing the raw segment would produce a row no lookup can ever match, which
    is indistinguishable from the corpus simply not holding that build. The same
    "unknown must not read as compatible" argument `load_index_profiles` makes
    for an unrecognised *query* architecture, applied to the stored side.
    """
    with pytest.raises(DonorIndexError, match="unrecognised architecture segment"):
        donor_index._build_row(
            BANNER,
            "Debian/sparc9000/6.1.0.json.xz",
            {"Debian/sparc9000/6.1.0.json.xz": ("a" * 40, 1)},
        )


def test_build_row_refuses_a_banner_with_no_kernel_release() -> None:
    """``kernel_version`` is derived, so a banner it cannot be derived from fails.

    Every version-distance tier in `profile_selector` ranks on this field. A row
    carrying an empty one does not decline -- it sorts somewhere arbitrary and
    can be selected, which is worse than not existing.
    """
    with pytest.raises(DonorIndexError, match="names no kernel release"):
        donor_index._build_row("not a kernel banner at all", REPO_PATH, TREE_ENTRIES)


def test_build_row_refuses_a_path_with_no_tree_blob() -> None:
    """No tree entry means no ``blob_sha1`` and no ``size``, so no row.

    Those two fields exist so that a later download is checked against bytes
    pinned in the wheel rather than trusted from the wire. Emitting the row
    without them, or with placeholders, would produce a catalogue entry whose
    payload can only be accepted on faith -- and the row would look identical to
    every other one.
    """
    with pytest.raises(DonorIndexError, match="no tree blob"):
        donor_index._build_row(BANNER, REPO_PATH, {})


# ---------------------------------------------------------------------------
# write_index's byte-reproducibility contract
# ---------------------------------------------------------------------------


def test_write_index_is_byte_reproducible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two writes of one document produce byte-identical files.

    `write_index` pins ``mtime=0`` in the gzip header, and dropping that pin is
    invisible to every other test. gzip stamps the *source mtime* into its
    header by default, so without the pin two runs over identical inputs differ
    in those header bytes and **every regeneration of the catalogue reads as a
    content change in ``git diff``** -- which destroys the one cheap answer to
    "is the wheel's catalogue stale?", namely regenerate it and diff.

    **The clock is moved between the two writes, and that is what makes this
    test bite.** Without it both writes land in the same second, an unpinned
    header stamps the same value twice, and the assertion passes with the pin
    deleted -- measured, not assumed: removing ``mtime=0`` left this module
    fully green until the clock was stubbed. `gzip` reads the timestamp through
    its own module-level ``time``, so that is what is replaced, with the
    monkeypatch undoing it afterwards. Two writes days apart is the real
    scenario anyway; a test that can only observe one second of it is not
    observing the contract.

    The two writes go to two different paths rather than the same one, so the
    comparison cannot be satisfied by `os.replace` having simply not run; and
    `json.dumps(..., sort_keys=True)` inside `write_index` is the other half of
    the contract, exercised here by a document whose keys are supplied out of
    order.
    """
    clock = iter([1_000_000_000.0, 2_000_000_000.0])
    monkeypatch.setattr(
        donor_index.gzip, "time", SimpleNamespace(time=lambda: next(clock))
    )

    document = {
        "profiles": [dict(GOOD_ROW)],
        "schema_version": INDEX_SCHEMA_VERSION,
        "count": 1,
        "ref": REPO_REF,
        "repo": f"{REPO_OWNER}/{REPO_NAME}",
    }
    first = tmp_path / "first" / "donor_index.json.gz"
    second = tmp_path / "second" / "donor_index.json.gz"
    donor_index.write_index(first, document)
    donor_index.write_index(second, document)

    assert first.read_bytes() == second.read_bytes(), (
        "two writes of one document differ byte for byte. The usual cause is a "
        "dropped `mtime=0` in the GzipFile call, which stamps the current time "
        "into the header and makes every catalogue regeneration look like a "
        "content change"
    )


def test_write_index_leaves_no_temp_file_behind(tmp_path: Path) -> None:
    """The atomic-replace path cleans up after itself.

    `write_index` writes a same-directory temp file and `os.replace`s it, so a
    reader never sees half a catalogue. This is the control that the temp file
    is actually consumed rather than accumulating one ``.tmp`` per regeneration
    beside the real file -- where the next glob-based tool to come along would
    read it as a second catalogue.
    """
    target = tmp_path / "donor_index.json.gz"
    donor_index.write_index(target, envelope())
    assert sorted(p.name for p in tmp_path.iterdir()) == ["donor_index.json.gz"]


def test_write_index_removes_its_temp_file_when_the_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed write leaves the directory as it found it, and still raises.

    The counterpart of `test_write_index_leaves_no_temp_file_behind`, and the
    branch that test cannot reach: `write_index`'s ``except BaseException`` arm
    unlinks the temp file and re-raises. It is the only uncovered statement of
    the module's generation path, and it guards the failure mode that matters
    operationally -- ``donor sync`` dying on a full disk or a read-only mount
    part-way through `gz.write`, where the temp file would otherwise survive as
    a truncated ``donor_index.json.gz.*.tmp`` sitting beside the real
    catalogue.

    ``BaseException`` rather than ``Exception`` in the source is deliberate, so
    a ``KeyboardInterrupt`` during a long compression is cleaned up too; the
    exception injected here is a plain `OSError` because that is the shape a
    full disk takes, and the arm does not discriminate.

    The failure is injected into `gzip.GzipFile.write` rather than by making
    the directory unwritable: `tempfile.mkstemp` has to succeed first for a
    temp file to exist at all, so a permission trick on the directory would
    fail one statement earlier and never reach the arm under test. Asserting
    that the exception propagates is half the claim -- a cleanup path that
    swallowed the error would leave ``donor sync`` reporting success over a
    catalogue it never wrote.
    """
    target = tmp_path / "donor_index.json.gz"

    def explode(self: Any, data: Any) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gzip.GzipFile, "write", explode)

    with pytest.raises(OSError, match="No space left on device"):
        donor_index.write_index(target, envelope())

    assert list(tmp_path.iterdir()) == [], (
        "the failed write left a temp file behind. `write_index`'s "
        "`except BaseException` arm must unlink it, or a `donor sync` "
        "interrupted by a full disk accumulates a truncated "
        "`donor_index.json.gz.*.tmp` beside the catalogue it failed to replace"
    )
    assert not target.exists(), "a failed write must not create the target"


def test_control_the_same_write_succeeds_without_the_injected_failure(
    tmp_path: Path,
) -> None:
    """The control for the refusal above: nothing about it is inherently broken.

    Without this, `test_write_index_removes_its_temp_file_when_the_write_fails`
    would pass just as well against a `write_index` that had stopped writing
    anything at all -- an empty directory and a raised `OSError` are exactly
    what a totally broken function produces. This proves the same call, in the
    same directory, with the same document, does land a readable catalogue when
    the disk is not full.
    """
    target = tmp_path / "donor_index.json.gz"
    donor_index.write_index(target, envelope())

    assert target.is_file()
    with gzip.open(target, "rt", encoding="utf-8") as handle:
        assert json.load(handle)["schema_version"] == INDEX_SCHEMA_VERSION
