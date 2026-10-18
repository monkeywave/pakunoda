"""Unit tests for `experiments/isf_bytes_gate.py`.

The gate's whole value is that a reader can believe its verdict, so what is
worth pinning is not "it diffs two dicts" but the handful of judgement calls
that make the verdict evidence rather than decoration: exactly one key is
stripped and it is a wall clock; the version bump is *not* stripped, because a
baseline refresh is the one moment a real defect can be relabelled "expected";
a profile that appeared or vanished is a finding a key diff can never reach;
a symbol that moved is reported differently from a symbol that appeared; and
a dump that declined on both sides is *counted*, because a gate that silently
omits its refusals cannot tell a declining dump from one that was never in the
corpus.

Every case is a hand-built ISF-shaped document of a few keys where the correct
answer is known by construction. A real corpus profile is 10--60 MB and would
make each of these assertions a measurement of something else.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import TYPE_CHECKING, Any

import pytest
from _shared import sha256_file
from isf_bytes_gate import (
    CLEAN_VERDICTS,
    ISF_SUFFIX,
    MAX_LEAVES_PRINTED,
    MEMBERSHIP_SECTIONS,
    RUN_SUFFIX,
    STRIPPED_PATHS,
    _exit_code,
    compare_documents,
    compare_image,
    drop_path,
    image_ids,
    leaf_diffs,
    main,
    tally_of,
)

if TYPE_CHECKING:
    from pathlib import Path

#: A symbol table small enough to read in the assertion that reports it.
BASELINE_SYMBOLS: dict[str, Any] = {
    "init_task": {"address": 0xFFFFFFFF82A1C7C0, "type": {"kind": "struct", "name": "task_struct"}},
    "linux_banner": {"address": 0xFFFFFFFF81C00060, "constant_data": "TGludXggdmVyc2lvbg=="},
    "modules": {"address": 0xFFFFFFFF82B4D3E0},
}

#: More changed members than the cap, so the sample and the total must differ.
CHANGED_MEMBER_COUNT = MAX_LEAVES_PRINTED + 17


def _wide_symbols(*, shifted: bool) -> dict[str, Any]:
    """A section of single-address symbols: one changed leaf per member.

    Names are zero-padded so the walk's sorted order is the numeric order, which
    is what makes "the sample is the head of the full list" assertable.
    """
    return {
        f"sym_{index:03d}": {"address": 0x1000 + index * 0x10 + (0x100000 if shifted else 0)}
        for index in range(CHANGED_MEMBER_COUNT)
    }


def _document(
    *,
    stamped_at: str = "2026-09-10T11:04:07",
    version: str = "0.9.1",
    symbols: dict[str, Any] | None = None,
    user_types: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """An ISF-shaped document with the two producer keys the gate reasons about."""
    return {
        "metadata": {
            "format": "6.2.0",
            "producer": {
                "name": "pakunoda",
                "datetime": stamped_at,
                "pakunoda": {"version": version},
            },
        },
        "base_types": {"pointer": {"size": 8, "signed": False, "kind": "int", "endian": "little"}},
        "enums": {},
        "symbols": copy.deepcopy(BASELINE_SYMBOLS) if symbols is None else symbols,
        "user_types": {
            "task_struct": {"size": 9088, "kind": "struct", "fields": {"pid": {"offset": 2424}}}
        }
        if user_types is None
        else user_types,
    }


def _emit(directory: Path, image_id: str, document: dict[str, Any]) -> Path:
    """Write *document* where the gate expects a profile for *image_id*."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{image_id}{ISF_SUFFIX}"
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


def _emit_run(directory: Path, image_id: str, exit_code: object) -> Path:
    """Write the run record the harness writes for every image it *attempted*.

    ``exit_code`` is typed loosely on purpose: a record whose field is not an
    integer is one of the cases ``_exit_code`` has to survive.
    """
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{image_id}{RUN_SUFFIX}"
    path.write_text(
        json.dumps({"image_id": image_id, "exit_code": exit_code}), encoding="utf-8"
    )
    return path


@pytest.fixture
def pair(tmp_path: Path) -> tuple[Path, Path]:
    """An empty baseline/candidate directory pair."""
    baseline, candidate = tmp_path / "baseline", tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()
    return baseline, candidate


def _run(pair: tuple[Path, Path], *extra: str) -> int:
    """Invoke ``main`` over a directory pair the way the CLI would."""
    baseline, candidate = pair
    exit_code = main([str(baseline), str(candidate), *extra])
    assert isinstance(exit_code, int)
    return exit_code


# ---------------------------------------------------------------------------
# The strip list: one key, and specifically not the version
# ---------------------------------------------------------------------------


def test_two_documents_differing_only_in_the_producer_datetime_are_key_identical(
    pair: tuple[Path, Path],
) -> None:
    """A wall clock differs between any two runs, so stripping it is what makes
    "zero differing keys" a statement about the emitted bytes at all.

    Asserted at both levels: ``compare_documents`` finds nothing, and
    ``compare_image`` reaches ``KEY_IDENTICAL`` rather than ``BYTE_IDENTICAL``
    -- the files really are different on disk, which is the point.
    """
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "ubuntu-22.04", _document(stamped_at="2026-09-11T23:59:59"))

    row = compare_image("ubuntu-22.04", baseline, candidate)

    assert row["sha_before"] != row["sha_after"]
    assert row["verdict"] == "KEY_IDENTICAL"
    assert row["membership"] == {}
    assert row["leaves"] == []


def test_a_datetime_only_difference_exits_zero(pair: tuple[Path, Path]) -> None:
    """The ordinary pass. Treating it as a failure is how a gate cries wolf."""
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "ubuntu-22.04", _document(stamped_at="2026-09-11T23:59:59"))

    assert _run(pair) == 0


def test_a_version_bump_is_not_laundered_into_an_expected_diff(
    pair: tuple[Path, Path],
) -> None:
    """The anti-laundering property: ``pakunoda.version`` is expected noise and
    is still reported as a difference.

    A baseline refresh is the one moment at which a real defect can be waved
    through as "expected", and a gate that hides its own predictable diffs is
    how that happens. Expected diffs are waved through by a reader, not by the
    tool -- so this must be ``DIFFERS`` and exit 1, not a silent pass.
    """
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(version="0.9.1"))
    _emit(candidate, "ubuntu-22.04", _document(version="0.9.2"))

    row = compare_image("ubuntu-22.04", baseline, candidate)

    assert row["verdict"] == "DIFFERS"
    assert row["leaves"] == ["metadata.producer.pakunoda.version: '0.9.1' -> '0.9.2'"]
    assert _run(pair) == 1


def test_the_strip_list_holds_exactly_the_one_timestamp() -> None:
    """Widening this list is how the gate stops being evidence.

    Pinned as an exact set rather than a membership test so that *adding* a key
    fails here and has to be argued for, which is the intent recorded in the
    module docstring.
    """
    assert STRIPPED_PATHS == frozenset({"metadata.producer.datetime"})  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs


# ---------------------------------------------------------------------------
# Presence: the finding a key diff can never reach
# ---------------------------------------------------------------------------


def test_a_vanished_profile_is_reported_as_presence_changed(
    pair: tuple[Path, Path],
) -> None:
    """Baseline emitted a profile for this image and the candidate did not.

    Nothing is parsed and no verdict about keys is offered, because there is no
    second document to compare against.
    """
    baseline, candidate = pair
    _emit(baseline, "centos-7", _document())

    row = compare_image("centos-7", baseline, candidate)

    assert row["verdict"] == "PRESENCE_CHANGED"
    assert (row["baseline_present"], row["candidate_present"]) == (True, False)
    assert "sha_before" not in row and "leaves" not in row
    assert _run(pair) == 1


def test_an_appeared_profile_is_reported_as_presence_changed(
    pair: tuple[Path, Path],
) -> None:
    """The other direction: a new profile is as much a finding as a lost one.

    Covered separately because the union in ``image_ids`` is what makes this
    reachable at all -- globbing only the baseline would never see the image.
    """
    baseline, candidate = pair
    _emit(candidate, "debian-12", _document())

    row = compare_image("debian-12", baseline, candidate)

    assert row["verdict"] == "PRESENCE_CHANGED"
    assert (row["baseline_present"], row["candidate_present"]) == (False, True)
    assert _run(pair) == 1


# ---------------------------------------------------------------------------
# Membership versus movement in the big sections
# ---------------------------------------------------------------------------


def test_an_added_symbol_is_reported_as_membership_and_not_as_a_leaf(
    pair: tuple[Path, Path],
) -> None:
    """``symbols`` is large enough to bury a report, so a new name is one line.

    The leaf walk must not see it at all: a flat diff of a 100,000-entry section
    would print one line per key of the added symbol and push everything else
    past the cap.
    """
    baseline, candidate = pair
    grown = copy.deepcopy(BASELINE_SYMBOLS)
    grown["kallsyms_num_syms"] = {"address": 0xFFFFFFFF82B00000}
    _emit(baseline, "ubuntu-22.04", _document())
    _emit(candidate, "ubuntu-22.04", _document(symbols=grown))

    row = compare_image("ubuntu-22.04", baseline, candidate)
    report = row["membership"]["symbols"]

    assert row["verdict"] == "DIFFERS"
    assert report["added"] == ["kallsyms_num_syms"]
    assert report["removed"] == []
    assert report["count_after"] - report["count_before"] == 1
    assert report["changed_leaf_count"] == 0
    assert report["changed_leaves"] == []
    assert row["leaves"] == []


def test_a_symbol_whose_address_moved_is_a_changed_leaf_and_not_an_addition(
    pair: tuple[Path, Path],
) -> None:
    """Added and moved are different findings and must not be conflated.

    A symbol that appeared means the emitter learned a name; a symbol that moved
    means the same name now points somewhere else, which on a KASLR-slid image
    is the difference between a feature and a wrong profile.
    """
    baseline, candidate = pair
    moved = copy.deepcopy(BASELINE_SYMBOLS)
    moved["init_task"]["address"] = 0xFFFFFFFF82A1D000
    _emit(baseline, "ubuntu-22.04", _document())
    _emit(candidate, "ubuntu-22.04", _document(symbols=moved))

    row = compare_image("ubuntu-22.04", baseline, candidate)
    report = row["membership"]["symbols"]

    assert report["added"] == []
    assert report["removed"] == []
    assert report["count_before"] == report["count_after"]
    assert report["changed_leaf_count"] == 1
    assert report["changed_leaves"] == [
        f"symbols.init_task.address: {0xFFFFFFFF82A1C7C0} -> {0xFFFFFFFF82A1D000}"
    ]


def test_a_removed_symbol_is_reported_as_membership_and_not_as_a_leaf(
    pair: tuple[Path, Path],
) -> None:
    """The mirror of the addition case, since ``_section_report`` computes the
    two set differences independently."""
    baseline, candidate = pair
    shrunk = copy.deepcopy(BASELINE_SYMBOLS)
    del shrunk["modules"]
    _emit(baseline, "ubuntu-22.04", _document())
    _emit(candidate, "ubuntu-22.04", _document(symbols=shrunk))

    report = compare_image("ubuntu-22.04", baseline, candidate)["membership"]["symbols"]

    assert report["removed"] == ["modules"]
    assert report["added"] == []
    assert report["count_before"] - report["count_after"] == 1


def test_an_unchanged_membership_section_is_left_out_of_the_report() -> None:
    """A report listing every section every time is a report nobody reads."""
    diff = compare_documents(_document(version="0.9.1"), _document(version="0.9.2"))

    assert diff["membership"] == {}
    assert diff["leaves"] == ["metadata.producer.pakunoda.version: '0.9.1' -> '0.9.2'"]


def test_a_membership_section_that_changed_shape_is_said_so_rather_than_walked() -> None:
    """``symbols`` arriving as a list instead of an object is a defect in the
    emitter, and naming it beats walking it as if the shape were expected."""
    before, after = _document(), _document()
    after["symbols"] = []

    diff = compare_documents(before, after)

    assert diff["membership"] == {}
    assert any(leaf.startswith("symbols: shape changed") for leaf in diff["leaves"])


def test_a_section_absent_from_both_documents_is_not_a_difference() -> None:
    """Otherwise every profile without ``enums`` would report four false diffs."""
    before, after = _document(), _document()
    for section in MEMBERSHIP_SECTIONS:
        before.pop(section, None)
        after.pop(section, None)

    assert compare_documents(before, after) == {"membership": {}, "leaves": []}


def test_a_section_with_more_changed_leaves_than_the_cap_reports_the_true_total(
    pair: tuple[Path, Path],
) -> None:
    """The count and the sample are two different facts and both are needed.

    A change that shifts every address on a 100k-symbol kernel produces one leaf
    per symbol. Reporting only a 40-line sample would understate the blast
    radius; reporting all 100k would bury every other image in the corpus. So
    ``changed_leaf_count`` carries the magnitude and ``changed_leaves`` carries
    the evidence.
    """
    baseline, candidate = pair
    _emit(baseline, "wide", _document(symbols=_wide_symbols(shifted=False)))
    _emit(candidate, "wide", _document(symbols=_wide_symbols(shifted=True)))

    report = compare_image("wide", baseline, candidate)["membership"]["symbols"]

    assert report["changed_leaf_count"] == CHANGED_MEMBER_COUNT
    assert len(report["changed_leaves"]) == MAX_LEAVES_PRINTED
    assert report["changed_leaves"][0].startswith("symbols.sym_000.address:")
    assert report["added"] == [] and report["removed"] == []


def test_the_written_report_never_stores_more_changed_leaves_than_the_cap(
    pair: tuple[Path, Path],
) -> None:
    """Truncation has to happen where the leaves are *stored*, not only printed.

    This is the property the print-time cap could not give: with truncation only
    in ``_print_row``, the row still held every leaf, ``--json`` serialised all
    of them, and the blow-up stayed invisible until the file was written.
    """
    baseline, candidate = pair
    _emit(baseline, "wide", _document(symbols=_wide_symbols(shifted=False)))
    _emit(candidate, "wide", _document(symbols=_wide_symbols(shifted=True)))
    written = baseline.parent / "report.json"

    assert _run(pair, "--json", str(written)) == 1

    (row,) = json.loads(written.read_text())
    stored = row["membership"]["symbols"]
    assert stored["changed_leaf_count"] == CHANGED_MEMBER_COUNT
    assert len(stored["changed_leaves"]) == MAX_LEAVES_PRINTED


def test_a_section_changed_only_beyond_the_cap_still_enters_the_report(
    pair: tuple[Path, Path],
) -> None:
    """The inclusion test must key on the count, not on the truncated sample.

    Keying on ``changed_leaves`` would be correct only while the list is shorter
    than the cap -- and a truncation that can never empty a non-empty list hides
    that. Asserted anyway, because the two spellings are indistinguishable on
    every other case in this file and only the count is safe under a future cap
    of zero.
    """
    before, after = _document(symbols=_wide_symbols(shifted=False)), _document(
        symbols=_wide_symbols(shifted=True)
    )

    diff = compare_documents(before, after)

    assert "symbols" in diff["membership"]
    assert diff["membership"]["symbols"]["changed_leaf_count"] == CHANGED_MEMBER_COUNT


# ---------------------------------------------------------------------------
# compare_image's cheap paths
# ---------------------------------------------------------------------------


def test_byte_identical_files_short_circuit_before_anything_is_parsed(
    pair: tuple[Path, Path],
) -> None:
    """Proved by writing bytes that are not JSON at all.

    A 60 MB profile costs seconds to parse and hundreds of megabytes of RSS, so
    the digest comparison is what keeps a whole-corpus sweep affordable. If the
    short circuit were removed this test raises ``JSONDecodeError`` rather than
    failing an assertion, which is the unambiguous signal.
    """
    baseline, candidate = pair
    for directory in (baseline, candidate):
        (directory / f"unparseable{ISF_SUFFIX}").write_text("{ not json", encoding="utf-8")

    row = compare_image("unparseable", baseline, candidate)

    assert row["verdict"] == "BYTE_IDENTICAL"
    assert "membership" not in row and "leaves" not in row
    assert row["size_before"] == row["size_after"]


def test_the_digest_the_gate_uses_survives_a_file_larger_than_one_read_chunk(
    tmp_path: Path,
) -> None:
    """The gate digests through ``_shared.sha256_file`` rather than its own copy.

    Kept here even though ``test_coverage_staleness.py`` covers that helper in
    its own right: what this pins is the gate's *dependency*, so a future
    session that reintroduces a local streaming digest has to delete an
    assertion rather than quietly add a fifth copy of the loop. A payload
    spanning several 1 MiB chunks is what exercises the streaming at all.
    """
    path = tmp_path / "profile.bin"
    payload = bytes(range(256)) * 20_000  # ~5 MiB, three chunks and a remainder
    path.write_bytes(payload)

    assert sha256_file(path) == hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# drop_path and leaf_diffs
# ---------------------------------------------------------------------------


def test_dropping_a_path_that_is_not_present_changes_nothing_and_does_not_raise() -> None:
    """The gate strips unconditionally, and not every profile carries every key
    -- a dwarf2json-produced ISF has no ``producer.pakunoda`` block at all. A
    strip list that raised would make the gate unrunnable on exactly the
    documents worth comparing against.

    All three ways of missing are covered: an absent head, an absent tail, and a
    path that runs off the end of a scalar.
    """
    document = {"metadata": {"producer": {"name": "dwarf2json"}}}
    untouched = copy.deepcopy(document)

    drop_path(document, "symbols")
    drop_path(document, "metadata.producer.datetime")
    drop_path(document, "metadata.producer.name.deeper")
    drop_path(document, "nothing.here.at.all")

    assert document == untouched


def test_dropping_a_path_that_is_present_removes_exactly_that_key() -> None:
    """Positive control, so the no-op test above cannot pass vacuously."""
    document = _document()

    drop_path(document, "metadata.producer.datetime")

    assert document["metadata"]["producer"] == {
        "name": "pakunoda",
        "pakunoda": {"version": "0.9.1"},
    }


def test_leaf_diffs_names_every_disagreement_by_its_dotted_path() -> None:
    """Including the two one-sided cases, which a naive walk of the intersection
    of the keys would drop silently."""
    found = leaf_diffs(
        {"kept": 1, "moved": "a", "gone": True},
        {"kept": 1, "moved": "b", "new": 7},
    )

    assert found == [
        "gone: True -> ABSENT",
        "moved: 'a' -> 'b'",
        "new: ABSENT -> 7",
    ]


def test_leaf_diffs_reports_a_list_length_change_instead_of_walking_it_elementwise() -> None:
    """An inserted array element shifts every later index, so an elementwise
    walk of two different-length lists reports the whole tail as changed and
    buries the one real edit."""
    found = leaf_diffs({"fields": [1, 2, 3]}, {"fields": [0, 1, 2, 3]})

    assert found == ["fields: list length 3 -> 4"]


def test_leaf_diffs_walks_same_length_lists_elementwise() -> None:
    """The other half: when the shapes agree, the index of the edit is the
    useful part of the answer."""
    found = leaf_diffs({"fields": [1, 2, 3]}, {"fields": [1, 9, 3]})

    assert found == ["fields[1]: 2 -> 9"]


# ---------------------------------------------------------------------------
# image_ids, tally_of and the exit code
# ---------------------------------------------------------------------------


def test_image_ids_is_the_sorted_union_of_both_directories(
    pair: tuple[Path, Path],
) -> None:
    """Globbing the baseline alone would make an appeared profile invisible,
    which is half of the presence finding the gate exists to make."""
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document())
    _emit(baseline, "centos-7", _document())
    _emit(candidate, "ubuntu-22.04", _document())
    _emit(candidate, "debian-12", _document())
    (candidate / "notes.txt").write_text("not a profile", encoding="utf-8")

    assert image_ids(baseline, candidate) == ["centos-7", "debian-12", "ubuntu-22.04"]


def test_tally_of_counts_the_images_landing_on_each_verdict() -> None:
    """The summary line a reader actually reads, and what the exit code is
    derived from."""
    rows: list[dict[str, Any]] = [
        {"verdict": "BYTE_IDENTICAL"},
        {"verdict": "KEY_IDENTICAL"},
        {"verdict": "BYTE_IDENTICAL"},
        {"verdict": "DIFFERS"},
    ]

    assert tally_of(rows) == {"BYTE_IDENTICAL": 2, "KEY_IDENTICAL": 1, "DIFFERS": 1}


def test_main_exits_zero_when_the_tally_holds_only_the_clean_verdicts(
    pair: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """All three clean verdicts in one run, because any one alone would pass a
    gate that only knew the others.

    ``DECLINED_IDENTICALLY`` belongs here rather than among the failures: the
    cascade refusing a dump the same way on both sides is a measurement the gate
    is expected to make, not an absence of one.

    ``--json`` is exercised here too: the machine-readable rows must carry the
    same verdicts the summary prints.
    """
    baseline, candidate = pair
    _emit(baseline, "identical", _document())
    _emit(candidate, "identical", _document())
    _emit(baseline, "restamped", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "restamped", _document(stamped_at="2026-09-11T23:59:59"))
    _emit_run(baseline, "declined", 3)
    _emit_run(candidate, "declined", 3)
    report = baseline.parent / "report.json"

    assert _run(pair, "--json", str(report)) == 0

    printed = capsys.readouterr().out
    assert "images compared: 3" in printed
    verdicts = {row["image_id"]: row["verdict"] for row in json.loads(report.read_text())}
    assert verdicts == {
        "identical": "BYTE_IDENTICAL",
        "restamped": "KEY_IDENTICAL",
        "declined": "DECLINED_IDENTICALLY",
    }
    assert set(verdicts.values()) <= set(CLEAN_VERDICTS)


def test_main_exits_one_when_any_single_profile_differs(
    pair: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """One bad image out of three must fail the whole run.

    A gate that reported a majority verdict would pass every change that only
    broke one kernel, which is what almost every real regression looks like.
    """
    baseline, candidate = pair
    _emit(baseline, "identical", _document())
    _emit(candidate, "identical", _document())
    _emit(baseline, "restamped", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "restamped", _document(stamped_at="2026-09-11T23:59:59"))
    _emit(baseline, "regressed", _document())
    _emit(candidate, "regressed", _document(user_types={}))

    assert _run(pair) == 1

    printed = capsys.readouterr().out
    assert "DIFFERS: 1" in printed
    assert "regressed" in printed


# ---------------------------------------------------------------------------
# A gate that compared nothing is not evidence
# ---------------------------------------------------------------------------
# `Path.glob` on a directory that does not exist returns empty rather than
# raising, so a mistyped `--cache-dir` used to walk an empty row set, print
# "images compared: 0" and exit 0. Exit 2 is deliberately distinct from 1: a
# caller must be able to tell "the gate ran and found a difference" from "the
# gate never ran".


def test_a_missing_baseline_directory_fails_because_a_gate_that_compared_nothing_is_not_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refused before any verdict is printed, so the output cannot be misread."""
    candidate = tmp_path / "candidate"
    _emit(candidate, "ubuntu-22.04", _document())

    exit_code = main([str(tmp_path / "typo"), str(candidate)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "baseline directory does not exist" in captured.err
    assert "images compared" not in captured.out


def test_a_missing_candidate_directory_fails_because_a_gate_that_compared_nothing_is_not_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both roles are checked, and the message says which one is missing.

    Covered separately from the baseline case because a check written over one
    argument only is exactly as vacuous as no check for the other.
    """
    baseline = tmp_path / "baseline"
    _emit(baseline, "ubuntu-22.04", _document())

    exit_code = main([str(baseline), str(tmp_path / "typo")])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "candidate directory does not exist" in captured.err
    assert "images compared" not in captured.out


def test_two_empty_directories_fail_because_a_gate_that_compared_nothing_is_not_evidence(
    pair: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Both directories exist, so the existence check passes and the row set is
    still empty -- a baseline that was never populated, or a harness run that
    wrote its profiles somewhere else.

    Without this the emptiest possible run is also the cleanest-looking one.
    """
    exit_code = _run(pair)

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "nothing was compared" in captured.err
    assert "images compared" not in captured.out


def test_the_refusal_exit_code_is_distinct_from_an_ordinary_failure(
    pair: tuple[Path, Path],
) -> None:
    """Positive control for the three above: a populated pair that really does
    differ exits 1, so exit 2 means "did not run" and nothing else."""
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(version="0.9.1"))
    _emit(candidate, "ubuntu-22.04", _document(version="0.9.2"))

    assert _run(pair) == 1


# ---------------------------------------------------------------------------
# A dump that declined is a row, not an absence
# ---------------------------------------------------------------------------
# A dump that declines on both legs writes a run record and no profile. Keyed on
# `ISF_SUFFIX` alone it was absent from the report and indistinguishable from a
# dump that was never in the corpus: re-running the gate over the repo's own
# historical pair reported 26 images where 30 were attempted, so four were
# silently uncounted. The exit code is what a declining pair is still held to.


def test_a_dump_that_declined_on_both_sides_is_counted_rather_than_omitted(
    pair: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Equal exit codes on a pair that emitted nothing is a pass with a name.

    The row has to exist for the count to be honest -- "images compared: 1" is
    the part that distinguishes a declining dump from a missing one -- and
    ``DECLINED_IDENTICALLY`` is a clean verdict, so the run exits 0.
    """
    baseline, candidate = pair
    _emit_run(baseline, "mem.raw", 3)
    _emit_run(candidate, "mem.raw", 3)

    row = compare_image("mem.raw", baseline, candidate)

    assert row["verdict"] == "DECLINED_IDENTICALLY"
    assert (row["baseline_present"], row["candidate_present"]) == (False, False)
    assert (row["exit_before"], row["exit_after"]) == (3, 3)
    assert _run(pair) == 0
    assert "images compared: 1" in capsys.readouterr().out


def test_a_decline_whose_exit_code_changed_is_reported_as_exit_changed(
    pair: tuple[Path, Path],
) -> None:
    """Both sides emitted nothing, and that is still an assertion.

    A dump that used to decline with 3 and now declines with 4 refused for a
    different reason. Counting both as "declined" would make the negative
    control -- the Windows image, which must decline -- unable to regress.
    """
    baseline, candidate = pair
    _emit_run(baseline, "mem.raw", 3)
    _emit_run(candidate, "mem.raw", 4)

    row = compare_image("mem.raw", baseline, candidate)

    assert row["verdict"] == "EXIT_CHANGED"
    assert (row["exit_before"], row["exit_after"]) == (3, 4)
    assert _run(pair) == 1


def test_an_exit_code_change_outranks_an_otherwise_key_identical_profile(
    pair: tuple[Path, Path],
) -> None:
    """The profiles agree and the cascade does not, so the profiles are not the
    finding.

    Judged before the digests are taken, so the row carries no ``sha_before``:
    a run that emitted a byte-perfect profile while reporting failure is a
    defect wherever the bytes landed.
    """
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "ubuntu-22.04", _document(stamped_at="2026-09-11T23:59:59"))
    _emit_run(baseline, "ubuntu-22.04", 0)
    _emit_run(candidate, "ubuntu-22.04", 3)

    row = compare_image("ubuntu-22.04", baseline, candidate)

    assert row["verdict"] == "EXIT_CHANGED"
    assert "sha_before" not in row and "leaves" not in row
    assert _run(pair) == 1


def test_image_ids_finds_an_id_that_wrote_only_a_run_record(
    pair: tuple[Path, Path],
) -> None:
    """Enumerating profiles alone is what made the four declines invisible.

    The union is over both suffixes and over both directories, so an id known to
    only one side through only one of the two artifacts still gets a row.
    """
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document())
    _emit(candidate, "ubuntu-22.04", _document())
    _emit_run(baseline, "mem.raw", 3)
    _emit_run(candidate, "mem.raw", 3)
    _emit_run(candidate, "victoria-v8", 3)

    assert image_ids(baseline, candidate) == ["mem.raw", "ubuntu-22.04", "victoria-v8"]


def test_a_missing_run_record_reads_as_no_exit_code_rather_than_raising(
    tmp_path: Path,
) -> None:
    """None is the answer for "this directory does not record exit codes"."""
    assert _exit_code(tmp_path, "never-attempted") is None


@pytest.mark.parametrize("recorded", ["3", None, 3.0, [3], {"code": 3}])
def test_a_non_integer_exit_code_reads_as_no_exit_code(
    tmp_path: Path, recorded: object
) -> None:
    """A malformed record must not be compared as if it were a code.

    ``"3" != 3`` would make an unchanged pair report ``EXIT_CHANGED`` the moment
    one leg's harness started writing the field as a string, and ``3.0 == 3`` in
    Python would hide the reverse. Both collapse to None, which compares equal
    to the other side's None and defers to the profile comparison.
    """
    _emit_run(tmp_path, "malformed", recorded)

    assert _exit_code(tmp_path, "malformed") is None


def test_directories_that_record_no_exit_codes_at_all_still_compare(
    pair: tuple[Path, Path],
) -> None:
    """The two historical baseline directories predate run records entirely.

    Both sides read None, None compares equal to None, and the comparison falls
    through to the profiles exactly as before. A gate that required the new
    artifact would be unable to re-measure its own published baseline.
    """
    baseline, candidate = pair
    _emit(baseline, "ubuntu-22.04", _document(stamped_at="2026-09-10T11:04:07"))
    _emit(candidate, "ubuntu-22.04", _document(stamped_at="2026-09-11T23:59:59"))

    row = compare_image("ubuntu-22.04", baseline, candidate)

    assert (row["exit_before"], row["exit_after"]) == (None, None)
    assert row["verdict"] == "KEY_IDENTICAL"
    assert _run(pair) == 0


def test_a_declining_dump_and_a_differing_profile_are_not_the_same_verdict(
    pair: tuple[Path, Path],
) -> None:
    """Pins the four verdicts a run record can produce against each other.

    Each is reachable only through its own branch of ``compare_image``, and the
    branches are ordered; a reordering that let presence win over exit, or key
    diffs win over exit, shows up here as a swapped pair.
    """
    baseline, candidate = pair
    _emit_run(baseline, "declined", 3)
    _emit_run(candidate, "declined", 3)
    _emit_run(baseline, "refused-differently", 3)
    _emit_run(candidate, "refused-differently", 4)
    _emit(baseline, "vanished", _document())
    _emit(baseline, "regressed", _document())
    _emit(candidate, "regressed", _document(version="0.9.2"))

    verdicts = {
        image_id: compare_image(image_id, baseline, candidate)["verdict"]
        for image_id in image_ids(baseline, candidate)
    }

    assert verdicts == {
        "declined": "DECLINED_IDENTICALLY",
        "refused-differently": "EXIT_CHANGED",
        "vanished": "PRESENCE_CHANGED",
        "regressed": "DIFFERS",
    }
    assert _run(pair) == 1


def test_only_the_declined_verdict_joined_the_clean_set() -> None:
    """``EXIT_CHANGED`` and ``PRESENCE_CHANGED`` are failures, pinned as such.

    Written as an exact set for the same reason as the strip list: a verdict
    quietly joining ``CLEAN_VERDICTS`` is how a gate stops failing.
    """
    assert CLEAN_VERDICTS == frozenset(  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
        {"BYTE_IDENTICAL", "KEY_IDENTICAL", "DECLINED_IDENTICALLY"}
    )
