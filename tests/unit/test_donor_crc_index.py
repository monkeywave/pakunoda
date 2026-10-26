"""`donor_crc_index`: digests, row round trip, the loader, lookup, certification.

`donor_crc_index` holds the one piece of evidence that can say a donor's
``task_struct`` *is* the dump's: a ``CONFIG_MODVERSIONS`` CRC over the fully
expanded type. The module docstring states the invariant (equal CRC implies
equal offsets, never size) and promises three behaviours this file pins:

* the **read** half never raises -- a missing, unreadable or wrong-version
  catalogue answers with nothing and a warning, on `donor_index`'s principle
  that "no CRC evidence" must not abort an extraction that has other donors;
* the **build** half refuses (`CrcIndexError`) a CRC class whose offsets
  disagree, while the loader drops that class and keeps the rest of the row;
* `certify` narrows on canonical architecture, prefers a direct label over a
  nested one, and marks ``size_uncertain`` only where sizes actually differ.

Cache hygiene: `_load_crc_index` is an `lru_cache`, so every test that rebinds
`BUNDLED_CRC_INDEX_PATH` calls `clear_crc_index_cache` on both sides -- without
the first call it could be served a parse left by whatever ran before, and
without the second it leaves its own parse for the next module.
`test_donor_index_refusals.py` makes the same argument for `donor_index`.
"""

from __future__ import annotations

import gzip
import json
import logging
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda import donor_crc_index
from pakunoda.donor_crc_index import (
    CRC_ANCHOR_NAMES,
    CRC_INDEX_SCHEMA_VERSION,
    CrcDonorRow,
    CrcIndexError,
    LayoutDigest,
    _index_from_rows,
    _layouts_from_dict,
    _load_crc_index,
    _resolve_index,
    certify,
    clear_crc_index_cache,
    crc_index_document,
    layout_digest,
    verify_crc_classes,
    write_crc_index,
)
from pakunoda.donor_index import load_index_document

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence


def load_crc_index_rows() -> tuple[CrcDonorRow, ...]:
    """Every row of the loaded bundled index, after the invariant check.

    What the loader tests observe. It was a public function of the module
    until nothing outside this file called it; the private parse it wraps is
    the same one `certify` reads.
    """
    return _load_crc_index().rows


def lookup(anchor_name: str, crc: int, *, index: Sequence[CrcDonorRow]) -> tuple[CrcDonorRow, ...]:
    """Every row of *index* whose ``__crc_<anchor_name>`` equals *crc*.

    The ``(anchor, crc)`` table `certify` narrows on, read directly; the
    module's own ``lookup`` went the way `load_crc_index_rows` did.
    """
    return _index_from_rows(index).by_anchor.get((anchor_name, crc), ())


REPO_ROOT = Path(__file__).resolve().parents[2]

#: The shipped catalogue as it sits in the working tree.
SHIPPED_CRC_INDEX = Path("src/pakunoda/vendor/donor_crc_index.json.gz")

#: Rows in the shipped catalogue, as a floor (measured 5,036 on 2026-10-11).
SHIPPED_ROW_COUNT_FLOOR = 4000

#: The gzip must stay small enough that shipping it inside the wheel is free.
SHIPPED_SIZE_CEILING = 400 * 1024

#: Anchor CRCs used throughout; distinct values so a test can tell them apart.
INIT_TASK_CRC = 0x11111111
MMPUT_CRC = 0x22222222
INIT_PID_NS_CRC = 0x33333333
OTHER_CRC = 0x44444444

#: Digests for the structs the anchors above certify.
TASK_LAYOUT = LayoutDigest(offsets=layout_digest({"pid": 1480, "comm": 2928}), size=9792)
TASK_LAYOUT_SHIFTED = LayoutDigest(offsets=layout_digest({"pid": 1488, "comm": 2936}), size=9792)
TASK_LAYOUT_RESIZED = LayoutDigest(offsets=TASK_LAYOUT.offsets, size=9856)
MM_LAYOUT = LayoutDigest(offsets=layout_digest({"pgd": 72, "mmap": 0}), size=1104)
PID_NS_LAYOUT = LayoutDigest(offsets=layout_digest({"level": 64}), size=136)


def _row(
    filename: str,
    arch: str = "x86_64",
    anchors: Mapping[str, int] | None = None,
    layouts: Mapping[str, LayoutDigest] | None = None,
    isf_path: str | None = None,
) -> CrcDonorRow:
    """A donor row with one ``init_task`` anchor and a ``task_struct`` layout by default."""
    return CrcDonorRow(
        arch=arch,
        distro="Ubuntu",
        kernel_version="5.15.0-100-generic",
        filename=filename,
        isf_path=isf_path,
        compiler="gcc",
        anchors=dict(anchors if anchors is not None else {"init_task": INIT_TASK_CRC}),
        layouts=dict(layouts if layouts is not None else {"task_struct": TASK_LAYOUT}),
    )


@pytest.fixture
def bundled_catalogue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Rebind `BUNDLED_CRC_INDEX_PATH` to a `tmp_path` file and keep the cache clean.

    The path is returned unwritten so a test can decide what -- if anything --
    sits there. The cache is cleared on both sides of the test for the reason
    the module docstring gives.
    """
    path = tmp_path / "donor_crc_index.json.gz"
    monkeypatch.setattr(donor_crc_index, "BUNDLED_CRC_INDEX_PATH", path)
    clear_crc_index_cache()
    yield path
    clear_crc_index_cache()


# ---------------------------------------------------------------------------
# layout_digest
# ---------------------------------------------------------------------------


def test_layout_digest_is_deterministic_and_order_independent() -> None:
    """The same offsets, in any member order, digest to one string.

    The builder and `verify_crc_classes` compute the digest independently, and
    an ISF's member order is whatever the DWARF walk produced -- so a digest
    sensitive to insertion order would make equal layouts look different.
    """
    forward = layout_digest({"pid": 1480, "comm": 2928, "tasks": 1240})
    backward = layout_digest({"tasks": 1240, "comm": 2928, "pid": 1480})
    assert forward == backward
    assert forward == layout_digest({"pid": 1480, "comm": 2928, "tasks": 1240})
    assert len(forward) == 12


def test_layout_digest_differs_when_one_offset_differs() -> None:
    """A single moved member changes the digest: that is the whole point."""
    assert layout_digest({"pid": 1480, "comm": 2928}) != layout_digest({"pid": 1488, "comm": 2928})


def test_layout_digest_keeps_absent_members_significant() -> None:
    """``None`` is part of the layout, not a member to skip.

    "The donor has no ``mm_mt``" distinguishes a pre-6.1 ``mm_struct`` from a
    post-6.1 one even when every shared member sits at the same offset, so a
    digest that dropped ``None`` would call those two layouts equal.
    """
    with_member = layout_digest({"pgd": 72, "mm_mt": 40})
    absent_member = layout_digest({"pgd": 72, "mm_mt": None})
    no_key = layout_digest({"pgd": 72})
    assert len({with_member, absent_member, no_key}) == 3


# ---------------------------------------------------------------------------
# Row round trip
# ---------------------------------------------------------------------------


def test_row_round_trips_through_the_catalogue_spelling() -> None:
    """`_row_to_dict` then `_row_from_dict` is the identity on a full row."""
    row = _row(
        "a.json.xz",
        anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
        layouts={"task_struct": TASK_LAYOUT, "mm_struct": MM_LAYOUT},
        isf_path="/profiles/a.json.xz",
    )
    assert donor_crc_index._row_from_dict(donor_crc_index._row_to_dict(row)) == row


def test_row_round_trip_keeps_a_none_size() -> None:
    """A layout whose size is unknown survives as ``None``, not as a dropped layout."""
    unsized = LayoutDigest(offsets=TASK_LAYOUT.offsets, size=None)
    row = _row("a.json.xz", layouts={"task_struct": unsized})
    back = donor_crc_index._row_from_dict(donor_crc_index._row_to_dict(row))
    assert back is not None
    assert back.layouts["task_struct"] == unsized


def test_as_profile_carries_the_manifest_fields_and_isf_path_only_when_set() -> None:
    """The profile dict is what `profile_selector`'s helpers accept.

    ``isf_path`` is omitted rather than set to None so the selector's "is there
    a path to resolve?" check reads absence, the same way a manifest row does.
    """
    bare = _row("a.json.xz").as_profile()
    assert bare == {
        "filename": "a.json.xz",
        "kernel_version": "5.15.0-100-generic",
        "distro": "Ubuntu",
        "arch": "x86_64",
    }
    with_path = _row("a.json.xz", isf_path="/profiles/a.json.xz").as_profile()
    assert with_path["isf_path"] == "/profiles/a.json.xz"


@pytest.mark.parametrize(
    "corruption",
    [
        pytest.param({"arch": "sparc9000"}, id="unknown-arch"),
        pytest.param({"filename": None}, id="missing-filename"),
        pytest.param({"filename": ""}, id="empty-filename"),
        pytest.param({"anchors": {}}, id="empty-anchors"),
        pytest.param({"anchors": "not a dict"}, id="anchors-not-a-dict"),
    ],
)
def test_row_from_dict_refuses_a_row_it_cannot_use(corruption: dict[str, Any]) -> None:
    """A row without an arch, a filename or any anchor is not a row.

    Each case corrupts exactly one field of the control in
    `test_row_round_trips_through_the_catalogue_spelling`, so the None is
    attributable. An anchorless row could never match anything and an archless
    one could match everything -- both are worse than absent.
    """
    raw = donor_crc_index._row_to_dict(_row("a.json.xz"))
    raw.update(corruption)
    assert donor_crc_index._row_from_dict(raw) is None


def test_int_mapping_ignores_booleans_and_unknown_anchor_names() -> None:
    """Only integer CRCs under known anchor names are kept.

    ``True`` is an ``int`` in Python, so a JSON ``true`` would otherwise land
    as CRC 1 and silently match any donor whose CRC happens to be 1; an anchor
    the index does not define cannot certify anything, so it is noise.
    """
    kept = donor_crc_index._int_mapping(
        {
            "init_task": INIT_TASK_CRC,
            "mmput": True,
            "iput": "0x1234",
            "not_an_anchor": OTHER_CRC,
        }
    )
    assert kept == {"init_task": INIT_TASK_CRC}


# ---------------------------------------------------------------------------
# The loader
# ---------------------------------------------------------------------------


def test_loader_reads_a_written_catalogue(bundled_catalogue: Path) -> None:
    """The control: rows written through the public writer come back equal.

    Every refusal below asserts an empty tuple, and an empty tuple is also what
    an unrebound constant or a stale cache produces. This is what makes those
    empties attributable to the reader's refusal rather than to the fixture.
    """
    rows = (
        _row("a.json.xz", isf_path="/profiles/a.json.xz"),
        _row(
            "b.json.xz",
            arch="aarch64",
            anchors={"mmput": MMPUT_CRC},
            layouts={"mm_struct": MM_LAYOUT},
        ),
    )
    write_crc_index(bundled_catalogue, crc_index_document(rows))
    clear_crc_index_cache()
    assert load_crc_index_rows() == rows


def test_loader_answers_empty_when_the_file_is_missing(bundled_catalogue: Path) -> None:
    """A wheel built without its data file is "no CRC evidence", not a raise."""
    assert not bundled_catalogue.exists()
    assert load_crc_index_rows() == ()


def test_loader_answers_empty_on_bytes_that_are_not_gzip(bundled_catalogue: Path) -> None:
    """Garbage on disk is logged and ignored, never propagated."""
    bundled_catalogue.write_bytes(b"\x00\xff not a gzip stream at all")
    assert load_crc_index_rows() == ()


def test_loader_answers_empty_on_a_truncated_gzip_stream(bundled_catalogue: Path) -> None:
    """A catalogue cut off mid-stream raises `EOFError` from gzip, not `BadGzipFile`.

    A download or a copy that stopped early is the likeliest way a damaged
    catalogue reaches a machine, and it must degrade exactly as garbage does.
    """
    write_crc_index(bundled_catalogue, crc_index_document([_row("a.json.xz")]))
    whole = bundled_catalogue.read_bytes()
    bundled_catalogue.write_bytes(whole[: len(whole) // 2])
    assert load_crc_index_rows() == ()


def test_rows_are_hashable_by_identity() -> None:
    """A row can sit in a set or key a dict despite its mapping fields.

    ``frozen=True`` would otherwise generate a field hash that raises on the
    ``anchors`` dict the first time anybody writes ``set(lookup(...))``.
    """
    row = _row("a.json.xz")
    same = _row("a.json.xz")
    other = _row("b.json.xz")
    assert hash(row) == hash(same)
    assert {row, same, other} == {row, other}


def test_loader_refuses_a_foreign_schema_version(bundled_catalogue: Path) -> None:
    """A version the reader does not know yields nothing.

    Hand-built rather than through `crc_index_document`, which stamps the
    current version by construction and so can never present one to reject.
    """
    document = crc_index_document((_row("a.json.xz"),))
    document["schema_version"] = CRC_INDEX_SCHEMA_VERSION + 1
    bundled_catalogue.write_bytes(gzip.compress(json.dumps(document).encode("utf-8")))
    assert load_crc_index_rows() == ()


def test_loader_drops_a_row_that_is_not_a_dict_and_keeps_the_rest(bundled_catalogue: Path) -> None:
    """Junk entries are skipped one at a time; the good rows still come back.

    Its own control: the two surviving rows are what make "the string, the
    int and the null were dropped" a statement about the filter rather than
    one more way of observing an empty result.
    """
    good = (_row("a.json.xz"), _row("b.json.xz"))
    document = crc_index_document(good)
    document["rows"] = ["a string", 17, None, *document["rows"], []]
    bundled_catalogue.write_bytes(gzip.compress(json.dumps(document).encode("utf-8")))
    assert load_crc_index_rows() == good


# ---------------------------------------------------------------------------
# lookup
# ---------------------------------------------------------------------------


def test_lookup_returns_every_row_sharing_the_anchor_crc() -> None:
    """``(anchor, crc)`` is the key; rows with another CRC or anchor stay out."""
    a = _row("a.json.xz")
    b = _row("b.json.xz")
    other_crc = _row("c.json.xz", anchors={"init_task": OTHER_CRC})
    other_anchor = _row(
        "d.json.xz", anchors={"mmput": INIT_TASK_CRC}, layouts={"mm_struct": MM_LAYOUT}
    )
    rows = [other_anchor, a, other_crc, b]
    assert lookup("init_task", INIT_TASK_CRC, index=rows) == (a, b)
    assert lookup("init_task", OTHER_CRC, index=rows) == (other_crc,)
    assert lookup("init_task", 0xDEADBEEF, index=rows) == ()
    assert lookup("iput", INIT_TASK_CRC, index=rows) == ()


# ---------------------------------------------------------------------------
# certify
# ---------------------------------------------------------------------------


def test_certify_sorts_candidates_by_matched_anchors_then_filename() -> None:
    """Most matched anchors first, ties broken by filename, never catalogue order."""
    two_anchors = {"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC}
    rows = [
        _row("z.json.xz"),
        _row("b.json.xz", anchors=two_anchors),
        _row("a.json.xz"),
    ]
    result = certify(two_anchors, "x86_64", index=rows)
    assert [c.row.filename for c in result.candidates] == ["b.json.xz", "a.json.xz", "z.json.xz"]
    assert result.candidates[0].matched_anchors == frozenset(two_anchors)


def test_anchors_present_ignores_names_the_index_does_not_know() -> None:
    """A target anchor outside `CRC_ANCHOR_NAMES` cannot be matched, so it is not counted."""
    result = certify({"init_task": INIT_TASK_CRC, "not_an_anchor": OTHER_CRC}, "x86_64", index=[])
    assert result.anchors_present == frozenset({"init_task"})
    assert "not_an_anchor" not in CRC_ANCHOR_NAMES


def test_full_match_requires_every_present_anchor() -> None:
    """A candidate missing one of the target's anchors is partial, not full."""
    target = {"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC}
    full = _row("full.json.xz", anchors=target)
    partial = _row("partial.json.xz")
    result = certify(target, "x86_64", index=[full, partial])
    by_name = {c.row.filename: c for c in result.candidates}
    assert result.full_match(by_name["full.json.xz"])
    assert not result.full_match(by_name["partial.json.xz"])


def test_full_match_is_false_when_the_target_carried_no_known_anchor() -> None:
    """Zero present anchors must not read as "every anchor matched"."""
    result = certify({}, "x86_64", index=[_row("a.json.xz")])
    assert result.candidates == ()
    assert result.anchors_present == frozenset()


def test_certify_filters_rows_by_canonical_architecture() -> None:
    """An ``aarch64`` row is invisible to an ``x86_64`` query, and ``arm64`` finds it.

    The stored arch is canonical; the query may be any spelling the registry
    knows. Equal CRCs across architectures are not equal layouts -- the pointer
    width alone moves every offset -- so this filter is load-bearing.
    """
    arm = _row("arm.json.xz", arch="aarch64")
    x86 = _row("x86.json.xz")
    rows = [arm, x86]
    target = {"init_task": INIT_TASK_CRC}
    assert [c.row for c in certify(target, "x86_64", index=rows).candidates] == [x86]
    assert [c.row for c in certify(target, "arm64", index=rows).candidates] == [arm]
    assert certify({"init_task": INIT_TASK_CRC}, "aarch64", index=rows).arch == "aarch64"


@pytest.mark.parametrize("arch", [None, "", "sparc9000"], ids=["none", "empty", "unknown"])
def test_certify_yields_no_candidates_for_an_unknown_architecture(arch: str | None) -> None:
    """ "I do not know this architecture" must not read as "every donor is compatible"."""
    result = certify({"init_task": INIT_TASK_CRC}, arch, index=[_row("a.json.xz")])
    assert result.arch is None
    assert result.candidates == ()


def test_certify_certifies_only_structs_the_row_has_a_layout_for() -> None:
    """A matched anchor certifies nothing the donor did not record a digest for.

    ``init_task`` covers four structs, but a certificate for ``cred`` on a row
    that never sampled ``cred`` would be a claim with no offsets behind it.
    """
    row = _row("a.json.xz", layouts={"task_struct": TASK_LAYOUT, "cred": MM_LAYOUT})
    (candidate,) = certify({"init_task": INIT_TASK_CRC}, "x86_64", index=[row]).candidates
    assert set(candidate.certified) == {"task_struct", "cred"}
    assert candidate.certified["task_struct"].label == "direct"
    assert candidate.certified["cred"].label == "nested"
    assert candidate.certified["task_struct"].crc == INIT_TASK_CRC


def test_certify_prefers_the_direct_anchor_over_the_nested_one() -> None:
    """``pid_namespace`` from ``init_pid_ns`` beats the one nested in ``init_task``.

    `CRC_ANCHOR_NAMES` lists ``init_task`` first, so without the preference the
    nested certificate would be held and the direct one discarded.
    """
    row = _row(
        "a.json.xz",
        anchors={"init_task": INIT_TASK_CRC, "init_pid_ns": INIT_PID_NS_CRC},
        layouts={"task_struct": TASK_LAYOUT, "pid_namespace": PID_NS_LAYOUT},
    )
    target = {"init_task": INIT_TASK_CRC, "init_pid_ns": INIT_PID_NS_CRC}
    (candidate,) = certify(target, "x86_64", index=[row]).candidates
    certificate = candidate.certified["pid_namespace"]
    assert certificate.anchor == "init_pid_ns"
    assert certificate.label == "direct"
    assert certificate.crc == INIT_PID_NS_CRC


def test_certify_keeps_the_nested_certificate_when_only_the_nested_anchor_matches() -> None:
    """The control for the preference: with no direct anchor, nested is what is held."""
    row = _row(
        "a.json.xz",
        anchors={"init_task": INIT_TASK_CRC, "init_pid_ns": INIT_PID_NS_CRC},
        layouts={"task_struct": TASK_LAYOUT, "pid_namespace": PID_NS_LAYOUT},
    )
    (candidate,) = certify({"init_task": INIT_TASK_CRC}, "x86_64", index=[row]).candidates
    assert candidate.certified["pid_namespace"].anchor == "init_task"
    assert candidate.certified["pid_namespace"].label == "nested"


def test_certify_reaches_mm_struct_through_mmput_alone() -> None:
    """``init_mm`` is not exported, so ``mmput`` is the direct anchor for ``mm_struct``."""
    row = _row(
        "a.json.xz",
        anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
        layouts={"task_struct": TASK_LAYOUT, "mm_struct": MM_LAYOUT},
    )
    target = {"mmput": MMPUT_CRC, "init_task": OTHER_CRC}
    (candidate,) = certify(target, "x86_64", index=[row]).candidates
    assert candidate.matched_anchors == frozenset({"mmput"})
    assert set(candidate.certified) == {"mm_struct"}
    assert candidate.certified["mm_struct"].anchor == "mmput"
    assert candidate.certified["mm_struct"].label == "direct"


# ---------------------------------------------------------------------------
# The invariant: equal CRC, equal offsets
# ---------------------------------------------------------------------------


def _colliding_rows() -> list[CrcDonorRow]:
    """Two x86_64 rows sharing ``__crc_init_task`` with different ``task_struct`` offsets.

    Both also carry a healthy ``mmput`` class so the tests can show that a
    dropped class takes only its own anchor with it.
    """
    return [
        _row(
            "a.json.xz",
            anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
            layouts={"task_struct": TASK_LAYOUT, "mm_struct": MM_LAYOUT},
        ),
        _row(
            "b.json.xz",
            anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
            layouts={"task_struct": TASK_LAYOUT_SHIFTED, "mm_struct": MM_LAYOUT},
        ),
    ]


def test_verify_refuses_an_offsets_collision_when_asked_to() -> None:
    """The build path: a CRC class with two layouts is an error naming the class."""
    with pytest.raises(CrcIndexError, match="__crc_init_task"):
        verify_crc_classes(_colliding_rows(), refuse=True)


def test_verify_drops_the_colliding_class_and_warns_when_not_refusing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The read path: the offending anchor leaves both rows; the other anchor stays.

    A damaged catalogue loses one CRC rather than a run, and the warning is
    what keeps that loss visible.
    """
    with caplog.at_level(logging.WARNING, logger="pakunoda.donor_crc_index"):
        verified, size_uncertain = verify_crc_classes(_colliding_rows(), refuse=False)
    assert [dict(r.anchors) for r in verified] == [{"mmput": MMPUT_CRC}, {"mmput": MMPUT_CRC}]
    assert [r.layouts for r in verified] == [r.layouts for r in _colliding_rows()]
    assert size_uncertain == frozenset()
    assert any(
        "__crc_init_task" in record.getMessage() and "dropping" in record.getMessage()
        for record in caplog.records
    )


def test_verify_leaves_agreeing_rows_untouched() -> None:
    """The control: rows whose classes agree come back identical, nothing dropped."""
    rows = [_row("a.json.xz"), _row("b.json.xz")]
    verified, size_uncertain = verify_crc_classes(rows, refuse=True)
    assert verified == tuple(rows)
    assert size_uncertain == frozenset()


def test_certify_does_not_certify_task_struct_from_a_dropped_class() -> None:
    """Through `certify`, the collision certifies ``mm_struct`` but never ``task_struct``."""
    target = {"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC}
    result = certify(target, "x86_64", index=_colliding_rows())
    assert len(result.candidates) == 2
    for candidate in result.candidates:
        assert candidate.matched_anchors == frozenset({"mmput"})
        assert set(candidate.certified) == {"mm_struct"}
        assert not result.full_match(candidate)


def test_size_only_disagreement_is_tolerated_and_marked_uncertain() -> None:
    """Same offsets, different size: no raise, and only that struct is ``size_uncertain``.

    The kABI families keep a CRC stable while padding moves, so a CRC certifies
    offsets there and never size. ``mm_struct``, whose sizes agree, stays
    certain, which is what shows the flag is per-struct and not per-row.
    """
    rows = [
        _row(
            "a.json.xz",
            anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
            layouts={"task_struct": TASK_LAYOUT, "mm_struct": MM_LAYOUT},
        ),
        _row(
            "b.json.xz",
            anchors={"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC},
            layouts={"task_struct": TASK_LAYOUT_RESIZED, "mm_struct": MM_LAYOUT},
        ),
    ]
    verified, size_uncertain = verify_crc_classes(rows, refuse=True)
    assert verified == tuple(rows)
    assert size_uncertain == frozenset({("x86_64", "init_task", INIT_TASK_CRC, "task_struct")})

    result = certify({"init_task": INIT_TASK_CRC, "mmput": MMPUT_CRC}, "x86_64", index=rows)
    for candidate in result.candidates:
        assert candidate.certified["task_struct"].size_uncertain is True
        assert candidate.certified["mm_struct"].size_uncertain is False


# ---------------------------------------------------------------------------
# The shipped catalogue
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def shipped_catalogue() -> dict[str, Any]:
    """The shipped bytes, gunzipped and parsed once, read around the loader.

    Routing this through `load_crc_index_rows` would let a loader bug and a
    catalogue bug cancel out; `test_shipped_catalogue_loads_without_losing_an_anchor`
    is the one test that deliberately goes through the loader.
    """
    with gzip.open(REPO_ROOT / SHIPPED_CRC_INDEX, "rt", encoding="utf-8") as handle:
        document: dict[str, Any] = json.load(handle)
    return document


def test_shipped_catalogue_exists_and_is_small() -> None:
    """The file is where the loader reads it, and small enough to ship in every wheel."""
    path = REPO_ROOT / SHIPPED_CRC_INDEX
    assert path.is_file(), f"{SHIPPED_CRC_INDEX} is missing; the loader degrades silently"
    assert path.stat().st_size < SHIPPED_SIZE_CEILING


def test_shipped_catalogue_is_not_gitignored() -> None:
    """hatchling omits VCS-ignored files, so an ignored catalogue ships in no wheel.

    Exit 1 is the only pass: 0 means ignored and 128 means git could not
    answer, and conflating the latter with "not ignored" makes the guard
    vacuous outside a checkout. Read-only git, per `test_donor_index_packaging.py`.
    """
    result = subprocess.run(
        ["git", "check-ignore", "-q", "--", str(SHIPPED_CRC_INDEX)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in (0, 1), f"`git check-ignore` failed: {result.stderr!r}"
    assert result.returncode == 1, (
        f"{SHIPPED_CRC_INDEX} is gitignored and would be absent from the wheel"
    )


def test_shipped_catalogue_envelope_and_rows_are_well_formed(
    shipped_catalogue: dict[str, Any],
) -> None:
    """Current schema, at least 4,000 rows, and every row carries what certification needs.

    ``init_task`` and ``task_struct`` are the anchor and struct Volatility's
    ``pslist`` lives on; a row without them is a donor that can certify nothing
    the thesis cares about.
    """
    assert shipped_catalogue["schema_version"] == CRC_INDEX_SCHEMA_VERSION
    rows = shipped_catalogue["rows"]
    assert isinstance(rows, list)
    assert len(rows) >= SHIPPED_ROW_COUNT_FLOOR
    for row in rows:
        assert row["arch"] in {"x86_64", "aarch64"}, row["filename"]
        assert "init_task" in row["anchors"], row["filename"]
        assert "task_struct" in row["layouts"], row["filename"]


def test_shipped_catalogue_loads_without_losing_an_anchor(
    shipped_catalogue: dict[str, Any],
) -> None:
    """The real loader over the real file: every row and every anchor survives.

    The invariant check at load drops any CRC class whose offsets disagree, so
    comparing the anchor total before and after is the assertion that the
    shipped catalogue honours the invariant the builder promised. The cache is
    cleared on both sides so this neither reads a stale parse nor leaves one.
    """
    assert donor_crc_index.BUNDLED_CRC_INDEX_PATH == REPO_ROOT / SHIPPED_CRC_INDEX
    clear_crc_index_cache()
    try:
        loaded = load_crc_index_rows()
    finally:
        clear_crc_index_cache()
    raw_rows = shipped_catalogue["rows"]
    assert len(loaded) == len(raw_rows)
    assert sum(len(r.anchors) for r in loaded) == sum(len(r["anchors"]) for r in raw_rows)


# ---------------------------------------------------------------------------
# Loader robustness: the refusals the shared reader and the row parser make
# ---------------------------------------------------------------------------


def test_loader_answers_empty_when_the_top_level_is_not_an_object(
    bundled_catalogue: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A JSON array is a readable file that is not a catalogue."""
    bundled_catalogue.write_bytes(gzip.compress(b"[]"))
    with caplog.at_level(logging.WARNING):
        assert load_crc_index_rows() == ()
    assert f"CRC index {bundled_catalogue} is not a JSON object" in caplog.text


def test_loader_answers_empty_without_a_rows_list(
    bundled_catalogue: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An envelope of the right version whose ``rows`` is not a list carries nothing."""
    document = crc_index_document(())
    document["rows"] = {"not": "a list"}
    bundled_catalogue.write_bytes(gzip.compress(json.dumps(document).encode("utf-8")))
    with caplog.at_level(logging.WARNING):
        assert load_crc_index_rows() == ()
    assert f"CRC index {bundled_catalogue} carries no 'rows' list" in caplog.text


def test_loader_drops_a_row_missing_what_certification_needs(bundled_catalogue: Path) -> None:
    """No known arch, no anchors or no filename: the row is dropped, the rest kept."""
    good = _row("a.json.xz")
    document = crc_index_document((good,))
    template = document["rows"][0]
    document["rows"] += [
        {**template, "arch": "vax"},
        {**template, "anchors": {}},
        {**template, "anchors": {"jiffies": 1}},
        {**template, "filename": ""},
        {**template, "filename": 7},
    ]
    bundled_catalogue.write_bytes(gzip.compress(json.dumps(document).encode("utf-8")))
    assert load_crc_index_rows() == (good,)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("not a dict", {}),
        ({"task_struct": "no digest"}, {}),
        ({"task_struct": ["abc"]}, {}),
        ({"task_struct": [7, 64]}, {}),
        ({"task_struct": ["abc", "64"]}, {"task_struct": LayoutDigest("abc", None)}),
        ({"task_struct": ["abc", True]}, {"task_struct": LayoutDigest("abc", None)}),
        ({"task_struct": ["abc", None]}, {"task_struct": LayoutDigest("abc", None)}),
        ({"task_struct": ["abc", 64]}, {"task_struct": LayoutDigest("abc", 64)}),
    ],
    ids=[
        "not-a-dict",
        "value-not-a-list",
        "one-element",
        "digest-not-a-str",
        "size-str",
        "size-bool",
        "size-null",
        "well-formed",
    ],
)
def test_layouts_from_dict_keeps_only_digest_pairs(raw: Any, expected: dict[str, Any]) -> None:
    """A layout is ``[digest, size]``; anything else is not a layout, and a bad size is None."""
    assert _layouts_from_dict(raw) == expected


def test_raw_rows_are_parsed_through_the_same_invariant_check() -> None:
    """``index=rows`` builds an index exactly as the bundled file is built: verified."""
    a = _row("a.json.xz")
    b = _row("b.json.xz", layouts={"task_struct": TASK_LAYOUT_SHIFTED})
    assert _resolve_index([a]).rows == (a,)
    # The same CRC over two offset layouts is the class the invariant forbids:
    # dropped at load, so neither row can certify on it.
    assert certify({"init_task": INIT_TASK_CRC}, "x86_64", index=[a, b]).candidates == ()


def test_a_row_outside_every_dropped_class_is_returned_untouched() -> None:
    """Dropping a class rebuilds only the rows that carried it; the others are the same objects."""
    a = _row("a.json.xz")
    b = _row("b.json.xz", layouts={"task_struct": TASK_LAYOUT_SHIFTED})
    c = _row("c.json.xz", anchors={"init_task": OTHER_CRC})
    kept, _size_uncertain = verify_crc_classes([a, b, c], refuse=False)
    assert kept[2] is c
    assert kept[0].anchors == {} and kept[1].anchors == {}


def test_resolve_index_without_rows_is_the_bundled_parse(bundled_catalogue: Path) -> None:
    rows = (_row("a.json.xz"),)
    write_crc_index(bundled_catalogue, crc_index_document(rows))
    clear_crc_index_cache()
    assert _resolve_index(None).rows == rows


# ---------------------------------------------------------------------------
# The shared reader (`donor_index.load_index_document`)
# ---------------------------------------------------------------------------


class TestLoadIndexDocument:
    """The one gzip-JSON read ladder the donor index and the CRC index share."""

    def test_reads_a_gzip_json_object_of_the_stated_version(self, tmp_path: Path) -> None:
        path = tmp_path / "x.json.gz"
        document = {"schema_version": 3, "rows": []}
        path.write_bytes(gzip.compress(json.dumps(document).encode("utf-8")))
        assert load_index_document(path, label="CRC index", schema_version=3) == document

    @pytest.mark.parametrize(
        ("payload", "needle"),
        [
            (b"\x00\xff not gzip", "exists but cannot be read"),
            (gzip.compress(b"[]"), "is not a JSON object"),
            (
                gzip.compress(b'{"schema_version": 2}'),
                "has schema_version 2, expected 3 -- ignoring it",
            ),
        ],
        ids=["not-gzip", "not-an-object", "foreign-version"],
    )
    def test_each_refusal_is_logged_under_the_label(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, payload: bytes, needle: str
    ) -> None:
        path = tmp_path / "x.json.gz"
        path.write_bytes(payload)
        with caplog.at_level(logging.WARNING):
            assert load_index_document(path, label="Some index", schema_version=3) is None
        assert f"Some index {path} {needle}" in caplog.text

    def test_a_truncated_stream_is_unreadable(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """`EOFError` from gzip is one of the read failures, for either catalogue."""
        path = tmp_path / "x.json.gz"
        whole = gzip.compress(json.dumps({"schema_version": 3, "rows": [{}] * 64}).encode())
        path.write_bytes(whole[: len(whole) // 2])
        with caplog.at_level(logging.WARNING):
            assert load_index_document(path, label="Some index", schema_version=3) is None
        assert f"Some index {path} exists but cannot be read" in caplog.text

    def test_a_missing_file_is_an_unreadable_one(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path = tmp_path / "absent.json.gz"
        with caplog.at_level(logging.WARNING):
            assert load_index_document(path, label="Some index", schema_version=3) is None
        assert f"Some index {path} exists but cannot be read" in caplog.text
