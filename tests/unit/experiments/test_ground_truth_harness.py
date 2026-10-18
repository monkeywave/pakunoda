"""Tests for experiments/ground_truth_harness.py.

The harness is the instrument every later task is judged against, so what is
pinned here is the arithmetic of the measurement, not the plumbing: the
three-bucket partition summing to ground truth, agreement and recall staying
separate columns, the coincidence separator, rung attribution leaving nothing
implicitly claimed, and ``--only`` never truncating the artifact other tasks
diff against.

No test runs the cascade.  The five corpus images take minutes each; the runner
is exercised through its cache, which is the path a regression run uses anyway.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from ground_truth_harness import (
    ABSENT_ISF_REASON,
    ACQUIRED_GT_ABSENT_REASON,
    ARM64_PRE_6_6_KIMAGE_VADDR_39,
    EXTRACT_TIMEOUT_SECONDS,
    FOSSIL_ISF_REASON,
    RUNGS,
    RUNTIME_FRAME_FLOOR_REASON,
    SCHEMA_VERSION,
    SYMBOL_FIELDS_BY_KEY,
    TIMEOUT_EXIT_CODE,
    TYPE_GT_NONE_REASON,
    TYPE_GT_SYSTEM_MAP_REASON,
    UNATTRIBUTED_RUNG,
    CascadeRun,
    CorpusImage,
    GroundTruthFrame,
    _previous_entries,
    accepted_addresses,
    acquired_corpus,
    banner_release,
    bucket_against_isf,
    bucket_against_system_map,
    build_artifact,
    build_rung_reports,
    default_corpus,
    full_corpus,
    load_cached_run,
    measurable_isf,
    measure_image,
    merge_entries,
    parse_args,
    profile_mode,
    render_table,
    run_cascade,
    rung_detail,
    rung_symbol_names,
    symbol_verdict,
)
from system_map import load_system_map

from pakunoda.pipeline import ADOPTED_SYMBOL_KEYS

MAP_TEXT = """\
00000000 A VDSO32_PRELINK
c0100000 T _stext
c0100010 T sched_init
c0300000 D init_task
c0300100 D init_mm
c0300200 D never_recovered
"""


def _map(tmp_path: Path):
    path = tmp_path / "System.map-test"
    path.write_text(MAP_TEXT, encoding="utf-8")
    return load_system_map(path)


def _symbols(**pairs: int) -> dict[str, Any]:
    return {name: {"address": address} for name, address in pairs.items()}


# ---------------------------------------------------------------------------
# Symbol buckets
# ---------------------------------------------------------------------------


def test_system_map_buckets_partition_ground_truth(tmp_path: Path) -> None:
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(_stext=0xC0100000, init_task=0xC0300000, init_mm=0xDEADBEEF),
        gt,
    )
    assert buckets.exact == 2
    assert buckets.present_but_wrong == 1
    assert buckets.absent == 3  # VDSO32_PRELINK, sched_init, never_recovered
    total = buckets.exact + buckets.present_but_wrong + buckets.absent
    assert total == buckets.ground_truth_total


def test_present_but_wrong_is_distinct_from_absent(tmp_path: Path) -> None:
    """The debian-12 init_mm case: a wrong address is not a missing one."""
    gt = _map(tmp_path)
    wrong = bucket_against_system_map(_symbols(init_mm=0xFFFF0000C4BF70C0), gt)
    missing = bucket_against_system_map(_symbols(), gt)
    assert (wrong.present_but_wrong, wrong.absent) == (1, 5)
    assert (missing.present_but_wrong, missing.absent) == (0, 6)


def test_agreement_and_recall_have_different_denominators(tmp_path: Path) -> None:
    """Agreement is over shared names; recall is over all of ground truth."""
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(_symbols(_stext=0xC0100000), gt)
    assert buckets.agreement == 1.0
    assert buckets.recall == pytest.approx(1 / 6, abs=1e-4)


def test_pakunoda_only_symbols_sit_outside_the_partition(tmp_path: Path) -> None:
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(_stext=0xC0100000, not_in_the_map=0x1234), gt
    )
    assert buckets.pakunoda_only == 1
    assert buckets.exact + buckets.present_but_wrong + buckets.absent == 6


def test_exact_above_text_floor_excludes_the_tiny_constants(tmp_path: Path) -> None:
    """The measured victoria-v8 trap: VDSO32_PRELINK at 0x0 matches by chance."""
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(VDSO32_PRELINK=0x0, _stext=0xC0100000), gt
    )
    assert buckets.exact == 2
    assert buckets.exact_above_text_floor == 1
    assert buckets.text_floor == 0xC0100000


def test_largest_delta_class_reports_a_uniform_shift(tmp_path: Path) -> None:
    """A whole-image shift is one big delta class, not thousands of errors."""
    gt = _map(tmp_path)
    shift = 0x1000
    buckets = bucket_against_system_map(
        _symbols(
            _stext=0xC0100000 + shift,
            sched_init=0xC0100010 + shift,
            init_task=0xC0300000 + shift,
        ),
        gt,
    )
    assert buckets.exact == 0
    assert buckets.modal_delta == shift
    assert buckets.largest_delta_class == 3


def test_isf_buckets_partition_ground_truth() -> None:
    gt = _symbols(init_task=0x100, init_mm=0x200, modules=0x300)
    buckets = bucket_against_isf(_symbols(init_task=0x100, init_mm=0x999), gt)
    assert (buckets.exact, buckets.present_but_wrong, buckets.absent) == (1, 1, 1)
    assert buckets.ground_truth_total == 3


def test_isf_buckets_have_no_text_floor() -> None:
    """An ISF with no ``_text``/``_stext`` still supports no floor.

    Narrowed by the frame work: the reason is now the absence of those two
    symbols, not the absence of type letters -- see
    `test_isf_buckets_take_their_floor_from_the_text_symbol`.
    """
    buckets = bucket_against_isf(_symbols(a=1), _symbols(a=1))
    assert buckets.text_floor is None
    assert buckets.exact_above_text_floor == 0


def test_isf_buckets_take_their_floor_from_the_text_symbol() -> None:
    """The inert column: it read 0 on all 17 paired-ISF rows for want of a floor."""
    gt = _symbols(_text=0xC1000000, init_task=0xC1300000, VDSO32_PRELINK=0x0)
    buckets = bucket_against_isf(
        _symbols(_text=0xC1000000, init_task=0xC1300000, VDSO32_PRELINK=0x0), gt
    )
    assert buckets.text_floor == 0xC1000000
    assert buckets.exact == 3
    assert buckets.exact_above_text_floor == 2  # the tiny absolute constant drops out


# ---------------------------------------------------------------------------
# Frame-aware scoring and the build-identity gate
# ---------------------------------------------------------------------------


def test_a_slid_reconstruction_scores_zero_raw_and_one_in_frame(tmp_path: Path) -> None:
    """The measured CentOS 7 and Debian 4.19 defect, in miniature.

    Raw equality measures the KASLR slide, not the reconstruction; on the two
    real images it read 0.35 % and 0.00 % against 100.00 % in frame.
    """
    gt = _map(tmp_path)
    slide = 0x4000000
    buckets = bucket_against_system_map(
        _symbols(
            _stext=0xC0100000 + slide,
            sched_init=0xC0100010 + slide,
            init_task=0xC0300000 + slide,
            init_mm=0xC0300100 + slide,
        ),
        gt,
    )
    assert buckets.exact == 0
    assert buckets.agreement == 0.0
    assert buckets.exact_in_frame == 4
    assert buckets.agreement_in_frame == 1.0
    assert buckets.frame["delta"] == slide
    assert buckets.oracle["usable"] is True


def test_an_unslid_reconstruction_scores_the_same_both_ways(tmp_path: Path) -> None:
    """No row's meaning changes for having gained the in-frame column."""
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(_stext=0xC0100000, sched_init=0xC0100010), gt
    )
    assert buckets.exact == buckets.exact_in_frame == 2
    assert buckets.agreement == buckets.agreement_in_frame == 1.0
    assert buckets.frame["delta"] == 0


def test_a_sibling_build_oracle_is_refused_rather_than_scored(tmp_path: Path) -> None:
    """The victoria case: names right, addresses reconcilable by no translation."""
    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(
            _stext=0xC0100000,
            sched_init=0xC0100010 + 0x6C,
            init_task=0xC0300000 + 0x3F0,
            init_mm=0xC0300100 + 0xDC,
            never_recovered=0xC0300200 + 0x218,
        ),
        gt,
    )
    assert buckets.oracle["usable"] is False
    assert buckets.frame["classes"] > 1


def test_addressless_ground_truth_symbols_stay_out_of_the_partition() -> None:
    """A symbol DWARF gave no address is not one a reconstruction failed to find."""
    gt = {"a": {"address": 1}, "b": {"type": {"kind": "void"}}}
    buckets = bucket_against_isf({"a": {"address": 1}}, gt)
    assert (buckets.exact, buckets.shared, buckets.absent) == (1, 1, 0)
    assert buckets.ground_truth_total == 1


def test_a_refused_oracle_withholds_the_symbol_column(tmp_path: Path) -> None:
    """A number taken from a mismatched oracle is a statement about neither side."""
    from ground_truth_harness import _symbol_column

    gt = _map(tmp_path)
    buckets = bucket_against_system_map(
        _symbols(
            _stext=0xC0100000,
            sched_init=0xC0100010 + 0x6C,
            init_task=0xC0300000 + 0x3F0,
            init_mm=0xC0300100 + 0xDC,
            never_recovered=0xC0300200 + 0x218,
        ),
        gt,
    )
    column = _symbol_column(buckets)
    assert column["measured"] is False
    assert "no single translation" in column["reason"]
    # The evidence survives the refusal, so the judgement can be checked.
    assert column["frame"]["classes"] > 1
    assert column["oracle"]["usable"] is False
    # And no bucket is reported as a zero.
    assert "exact" not in column
    assert "agreement" not in column


def test_a_usable_oracle_keeps_every_bucket(tmp_path: Path) -> None:
    from ground_truth_harness import _symbol_column

    gt = _map(tmp_path)
    column = _symbol_column(
        bucket_against_system_map(_symbols(_stext=0xC0100000), gt)
    )
    assert column["measured"] is True
    assert column["exact"] == 1
    assert column["agreement_in_frame"] == 1.0


def test_accepted_addresses_wraps_each_isf_address() -> None:
    assert accepted_addresses(_symbols(a=1, b=2)) == {"a": (1,), "b": (2,)}


def test_symbol_verdict_omits_symbols_ground_truth_does_not_carry() -> None:
    """Omission is what makes a rung's contribution unverifiable, not wrong."""
    verdict = symbol_verdict(
        _symbols(known=1, wrong=2, unknown=3), {"known": (1,), "wrong": (9,)}
    )
    assert verdict == {"known": True, "wrong": False}


def test_symbol_verdict_accepts_any_address_of_a_repeated_name(tmp_path: Path) -> None:
    gt = _map(tmp_path)
    verdict = symbol_verdict(_symbols(_stext=0xC0100000), gt.addresses_by_name)
    assert verdict == {"_stext": True}


# ---------------------------------------------------------------------------
# Rung attribution
# ---------------------------------------------------------------------------


def test_rung_symbol_names_reads_a_named_list_field() -> None:
    block = {"provenance": "x", "symbols": ["b", "a"]}
    assert rung_symbol_names(block, "symbols") == ("a", "b")


def test_rung_symbol_names_reads_a_whole_mapping() -> None:
    assert rung_symbol_names({"b": 2, "a": 1}, "*") == ("a", "b")


def test_rung_symbol_names_is_empty_for_a_rung_that_claims_none() -> None:
    assert rung_symbol_names({"entry_count": 5}, None) == ()


def test_rung_symbol_names_tolerates_an_unexpected_shape() -> None:
    """A surprising block yields no attribution rather than aborting the run."""
    assert rung_symbol_names({"symbols": "not-a-list"}, "symbols") == ()
    assert rung_symbol_names(True, "symbols") == ()


def test_rung_detail_drops_the_symbol_list() -> None:
    detail = rung_detail({"provenance": "p", "entry_count": 9, "symbols": ["a"]}, "symbols")
    assert detail == {"provenance": "p", "entry_count": 9}


def test_rung_detail_reduces_a_mapping_rung_to_a_count() -> None:
    assert rung_detail({"a": 1, "b": 2}, "*") == {"count": 2}


def test_rung_detail_wraps_a_scalar_block() -> None:
    assert rung_detail(True, None) == {"value": True}


def test_symbol_fields_by_key_collects_every_field_sharing_a_key() -> None:
    """The `ksymtab` pair shares one metadata key and must contribute both."""
    assert SYMBOL_FIELDS_BY_KEY["ksymtab_adopted"] == frozenset(
        {"symbols", "percpu_symbols"}
    )


def test_rung_detail_drops_a_sibling_rungs_symbol_list() -> None:
    """Neither of two rows over one key may carry the other's names."""
    block = {
        "provenance": "k",
        "entry_count": 9,
        "symbols": ["a"],
        "percpu_symbols": ["b"],
    }
    siblings = SYMBOL_FIELDS_BY_KEY["ksymtab_adopted"]
    assert rung_detail(block, "symbols", siblings) == {
        "provenance": "k",
        "entry_count": 9,
    }
    assert rung_detail(block, "percpu_symbols", siblings) == {
        "provenance": "k",
        "entry_count": 9,
    }


def test_every_emitted_symbol_lands_in_exactly_one_rung() -> None:
    metadata = {"ksymtab_adopted": {"provenance": "k", "symbols": ["init_task"]}}
    pak = _symbols(init_task=0x100, other=0x200)
    reports = build_rung_reports(metadata, pak, {"init_task": True, "other": False})
    assert sum(r.answered for r in reports) == len(pak)


def test_a_claimed_symbol_is_scored_against_ground_truth() -> None:
    metadata = {"ksymtab_adopted": {"provenance": "k", "symbols": ["init_task"]}}
    reports = {r.rung_id: r for r in build_rung_reports(
        metadata, _symbols(init_task=0x100), {"init_task": True}
    )}
    ksymtab = reports["ksymtab"]
    assert (ksymtab.fired, ksymtab.answered, ksymtab.answered_correctly) == (True, 1, 1)


def test_a_symbol_ground_truth_lacks_is_unverifiable_not_wrong() -> None:
    metadata = {"ksymtab_adopted": {"provenance": "k", "symbols": ["exotic"]}}
    reports = {r.rung_id: r for r in build_rung_reports(
        metadata, _symbols(exotic=0x100), {}
    )}
    ksymtab = reports["ksymtab"]
    assert (ksymtab.answered_correctly, ksymtab.answered_incorrectly) == (0, 0)
    assert ksymtab.answered_unverifiable == 1


def test_unattributed_rung_absorbs_the_remainder() -> None:
    reports = {r.rung_id: r for r in build_rung_reports({}, _symbols(a=1, b=2), None)}
    assert reports[UNATTRIBUTED_RUNG].answered == 2
    assert reports[UNATTRIBUTED_RUNG].answered_unverifiable == 2


def test_a_rung_that_records_nothing_did_not_fire() -> None:
    reports = {r.rung_id: r for r in build_rung_reports({}, {}, None)}
    assert not reports["ksymtab"].fired
    assert reports["ksymtab"].detail == {}


def test_a_fired_rung_that_adopted_nothing_is_still_fired() -> None:
    """"Located but contributed nothing" is a distinct state from "never ran"."""
    metadata = {"ksymtab_adopted": {"provenance": "k", "entry_count": 12, "symbols": []}}
    reports = {r.rung_id: r for r in build_rung_reports(metadata, {}, None)}
    assert reports["ksymtab"].fired
    assert reports["ksymtab"].answered == 0
    assert reports["ksymtab"].detail["entry_count"] == 12


def test_the_percpu_exports_have_a_rung_of_their_own() -> None:
    """The carve's two halves partition rather than sharing one count.

    They are addresses in different spaces -- a kernel VA and a byte offset
    into `.data..percpu` -- and before this row existed the per-CPU half was
    absent from the ladder entirely, so a carve that named 12,029 exports and
    36 per-CPU variables reported the 36 nowhere.
    """
    metadata = {
        "ksymtab_adopted": {
            "provenance": "k",
            "symbols": ["init_task"],
            "percpu_symbols": ["current_task"],
        }
    }
    pak = _symbols(init_task=0x100, current_task=0x1AD00)
    reports = {r.rung_id: r for r in build_rung_reports(metadata, pak, None)}

    assert reports["ksymtab"].answered == 1
    assert reports["ksymtab_percpu"].fired
    assert reports["ksymtab_percpu"].answered == 1
    assert reports[UNATTRIBUTED_RUNG].answered == 0


def test_the_two_ksymtab_rungs_do_not_double_count() -> None:
    """Sharing one metadata key must not attribute a name twice.

    `adopt_gap_symbols` guarantees one adopter per name, so the ladder's
    counts still sum to the emitted table exactly.
    """
    metadata = {
        "ksymtab_adopted": {
            "provenance": "k",
            "symbols": ["init_task"],
            "percpu_symbols": ["current_task"],
        }
    }
    pak = _symbols(init_task=0x100, current_task=0x1AD00, other=0x300)
    reports = build_rung_reports(metadata, pak, None)

    assert sum(r.answered for r in reports) == len(pak)


def test_the_btf_percpu_tier_fires_on_its_own_key() -> None:
    metadata = {
        "btf_percpu_adopted": {
            "provenance": "btf-percpu-datasec",
            "section_size": 0x2CF28,
            "variables": 296,
            "symbols": ["runqueues"],
        }
    }
    reports = {r.rung_id: r for r in build_rung_reports(
        metadata, _symbols(runqueues=0x2BC40), {"runqueues": True}
    )}

    assert reports["btf_percpu"].fired
    assert reports["btf_percpu"].answered_correctly == 1
    assert reports["btf_percpu"].detail["variables"] == 296


def test_a_located_table_that_named_no_percpu_export_is_still_fired() -> None:
    """The state all four current corpus rows are in, now visible per tier."""
    metadata = {
        "ksymtab_adopted": {
            "provenance": "k", "entry_count": 1138,
            "symbols": [], "percpu_symbols": [],
        }
    }
    reports = {r.rung_id: r for r in build_rung_reports(metadata, {}, None)}

    assert reports["ksymtab_percpu"].fired
    assert reports["ksymtab_percpu"].answered == 0
    assert reports["ksymtab_percpu"].detail["entry_count"] == 1138


def test_rung_ids_are_unique() -> None:
    ids = [r.rung_id for r in RUNGS]
    assert len(ids) == len(set(ids))
    assert UNATTRIBUTED_RUNG not in ids


# ---------------------------------------------------------------------------
# Run caching and measurement
# ---------------------------------------------------------------------------


def _write_cache(cache: Path, image_id: str, isf: dict[str, Any], stdout: dict[str, Any],
                 exit_code: int = 0) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    (cache / f"{image_id}.isf.json").write_text(json.dumps(isf), encoding="utf-8")
    (cache / f"{image_id}.stdout.json").write_text(json.dumps(stdout), encoding="utf-8")
    (cache / f"{image_id}.stderr.log").write_text("noise\n", encoding="utf-8")
    (cache / f"{image_id}.run.json").write_text(
        json.dumps({"exit_code": exit_code, "wall_seconds": 1.5}), encoding="utf-8"
    )


def test_load_cached_run_reads_the_whole_record(tmp_path: Path) -> None:
    _write_cache(tmp_path, "img", {"symbols": {}}, {"success": True}, exit_code=3)
    run = load_cached_run(tmp_path, "img")
    assert run is not None
    assert (run.exit_code, run.from_cache) == (3, True)
    assert run.stdout == {"success": True}


def test_load_cached_run_refuses_a_record_without_an_exit_code(tmp_path: Path) -> None:
    """An inferred exit code would silently pass the negative control."""
    (tmp_path / "img.run.json").write_text("{}", encoding="utf-8")
    assert load_cached_run(tmp_path, "img") is None


def test_load_cached_run_is_none_when_nothing_is_cached(tmp_path: Path) -> None:
    assert load_cached_run(tmp_path, "absent") is None


def test_profile_mode_reads_the_nested_provenance_block() -> None:
    isf = {"metadata": {"producer": {"pakunoda": {"profile_mode": "reconstructed"}}}}
    assert profile_mode(isf) == "reconstructed"


def test_profile_mode_is_none_when_the_block_is_missing() -> None:
    assert profile_mode({"metadata": {"producer": {}}}) is None
    assert profile_mode({}) is None


def test_measure_image_counts_symbols_from_the_isf_not_the_json(tmp_path: Path) -> None:
    """The donor path reports 0/0 in --json while writing a full profile."""
    map_path = tmp_path / "System.map-test"
    map_path.write_text(MAP_TEXT, encoding="utf-8")
    isf_path = tmp_path / "img.isf.json"
    isf_path.write_text(
        json.dumps({"symbols": _symbols(_stext=0xC0100000), "user_types": {"x": {}}}),
        encoding="utf-8",
    )
    image = CorpusImage(
        image_id="img",
        description="d",
        dump_path=tmp_path / "dump.bin",
        ground_truth_kind="system_map",
        ground_truth_path=map_path,
    )
    run = CascadeRun(0, 1.0, True, isf_path, {"type_count": 0, "symbol_count": 0}, "")
    entry = measure_image(image, run, hash_dumps=False)
    assert entry["run"]["isf_symbol_count"] == 1
    assert entry["run"]["isf_type_count"] == 1
    assert entry["symbols"]["exact"] == 1


def test_measure_image_records_types_as_unmeasured_with_a_reason(tmp_path: Path) -> None:
    map_path = tmp_path / "System.map-test"
    map_path.write_text(MAP_TEXT, encoding="utf-8")
    image = CorpusImage(
        image_id="img",
        description="d",
        dump_path=tmp_path / "dump.bin",
        ground_truth_kind="system_map",
        ground_truth_path=map_path,
        type_unmeasured_reason="module.dwarf needs a reader we do not have",
    )
    run = CascadeRun(0, 1.0, True, None, {}, "")
    entry = measure_image(image, run, hash_dumps=False)
    assert entry["types"]["measured"] is False
    assert "module.dwarf" in entry["types"]["reason"]


def test_negative_control_is_declined_on_a_nonzero_exit(tmp_path: Path) -> None:
    image = CorpusImage(
        image_id="neg",
        description="d",
        dump_path=tmp_path / "mem.raw",
        ground_truth_kind="none",
        ground_truth_path=None,
        expects_decline=True,
    )
    entry = measure_image(image, CascadeRun(1, 1.0, True, None, None, ""), hash_dumps=False)
    assert entry["negative_control"]["declined"] is True
    assert entry["symbols"]["measured"] is False


def test_negative_control_is_not_declined_on_a_claimed_success(tmp_path: Path) -> None:
    image = CorpusImage(
        image_id="neg",
        description="d",
        dump_path=tmp_path / "mem.raw",
        ground_truth_kind="none",
        ground_truth_path=None,
        expects_decline=True,
    )
    run = CascadeRun(0, 1.0, True, None, {"success": True}, "")
    entry = measure_image(image, run, hash_dumps=False)
    assert entry["negative_control"]["declined"] is False


def test_images_without_expects_decline_carry_no_negative_control(tmp_path: Path) -> None:
    image = CorpusImage(
        image_id="img",
        description="d",
        dump_path=tmp_path / "dump.bin",
        ground_truth_kind="none",
        ground_truth_path=None,
    )
    entry = measure_image(image, CascadeRun(0, 1.0, True, None, None, ""), hash_dumps=False)
    assert entry["negative_control"] is None


# ---------------------------------------------------------------------------
# Artifact
# ---------------------------------------------------------------------------


def test_artifact_carries_a_schema_version_and_the_ladder() -> None:
    artifact = build_artifact([])
    assert artifact["schema_version"] == SCHEMA_VERSION
    # The spellings the other provenance-stamped experiment artifacts use.
    assert {"generated", "commit"} <= set(artifact)
    ladder = [row["rung_id"] for row in artifact["rung_ladder"]]
    assert ladder[-1] == UNATTRIBUTED_RUNG
    assert len(ladder) == len(RUNGS) + 1


def test_merge_keeps_images_an_only_run_did_not_measure() -> None:
    previous = [{"image_id": "a", "n": 1}, {"image_id": "b", "n": 1}]
    merged = merge_entries(previous, [{"image_id": "b", "n": 2}], ("a", "b"))
    assert merged == [{"image_id": "a", "n": 1}, {"image_id": "b", "n": 2}]


def test_merge_orders_by_the_corpus_not_by_measurement_order() -> None:
    merged = merge_entries([], [{"image_id": "b"}, {"image_id": "a"}], ("a", "b"))
    assert [e["image_id"] for e in merged] == ["a", "b"]


def test_merge_retains_an_image_dropped_from_the_corpus() -> None:
    merged = merge_entries([{"image_id": "gone"}], [{"image_id": "a"}], ("a",))
    assert [e["image_id"] for e in merged] == ["a", "gone"]


def test_previous_entries_is_empty_when_the_artifact_is_absent(tmp_path: Path) -> None:
    assert _previous_entries(tmp_path / "nothing.json") == []


def test_previous_entries_drops_malformed_rows(tmp_path: Path) -> None:
    path = tmp_path / "artifact.json"
    path.write_text(
        json.dumps({"images": [{"image_id": "a"}, {"no_id": 1}, "junk"]}),
        encoding="utf-8",
    )
    assert _previous_entries(path) == [{"image_id": "a"}]


def test_previous_entries_tolerates_an_unparseable_artifact(tmp_path: Path) -> None:
    path = tmp_path / "artifact.json"
    path.write_text("{not json", encoding="utf-8")
    assert _previous_entries(path) == []


def test_render_table_handles_an_unmeasured_image() -> None:
    entry = {
        "image_id": "neg",
        "run": {"exit_code": 1, "success": False, "kernel_version": None},
        "symbols": {"measured": False, "reason": "none"},
    }
    assert "neg" in render_table({"images": [entry]})


# ---------------------------------------------------------------------------
# Corpus and CLI
# ---------------------------------------------------------------------------


def test_corpus_has_the_six_images_with_distinct_ids() -> None:
    corpus = default_corpus(Path("/nowhere"))
    ids = [i.image_id for i in corpus]
    assert len(ids) == 6 == len(set(ids))


def test_corpus_covers_all_three_ground_truth_kinds() -> None:
    kinds = {i.ground_truth_kind for i in default_corpus(Path("/nowhere"))}
    assert kinds == {"paired_isf", "system_map", "none"}


def test_exactly_one_image_is_a_negative_control() -> None:
    """Two images are declined; only one of them is declined on purpose.

    ``decline_is_a_defect`` is what separates them, so the negative control is
    the row that expects a decline and carries no defect note.
    """
    corpus = default_corpus(Path("/nowhere"))
    controls = [
        i.image_id
        for i in corpus
        if i.expects_decline and i.decline_is_a_defect is None
    ]
    assert controls == ["mem_raw_windows"]


def test_the_pixel7_row_expects_success_now_that_s6_has_landed() -> None:
    """The defect this row pinned is fixed, so the pin is gone with it.

    **Rewritten 2026-09-03, and the premise changed rather than the
    assertion being weakened.** This test was
    `test_the_pixel7_decline_is_pinned_as_a_defect_not_asserted`, and it
    required `expects_decline is True`, a non-null `decline_is_a_defect`, and
    the token "A27" in it -- because the row declined, that was a bug, and a
    bare `expects_decline` flag would have read as approval of the bug.

    S6 removed the bug. Measured on the 26-row corpus gate: the row now exits
    **0** with `architecture: aarch64` and 98,036 symbols, where it previously
    exited 3 with x86_64 and none. So every clause of the old contract is now
    a false statement about this row, and keeping any of them would reinstate
    exactly the misreading the defect note was written to prevent -- this time
    pointing the other way. What replaces them is the stronger claim: the row
    is expected to *succeed*, and a decline here is now a regression rather
    than a recorded defect.
    """
    pixel7 = {i.image_id: i for i in default_corpus(Path("/nowhere"))}[
        "pixel7_android16_6.1.134"
    ]
    assert pixel7.expects_decline is False
    assert pixel7.decline_is_a_defect is None
    assert pixel7.expected_architecture == "aarch64"


def test_the_pixel7_row_follows_its_own_root() -> None:
    """It is the one validation image that does not live under ``downloads``."""
    pixel7 = {
        i.image_id: i
        for i in default_corpus(Path("/nowhere"), Path("/pixel7"))
    }["pixel7_android16_6.1.134"]
    assert str(pixel7.dump_path).startswith("/pixel7")
    assert pixel7.ground_truth_path is not None
    assert str(pixel7.ground_truth_path).startswith("/pixel7")


def test_the_two_victoria_images_share_one_system_map() -> None:
    """They are the same system, so a divergence would be a format finding."""
    corpus = {i.image_id: i for i in default_corpus(Path("/nowhere"))}
    raw = corpus["victoria_v8_memdump_raw"]
    kcore = corpus["victoria_v8_kcore_elf"]
    assert raw.ground_truth_path == kcore.ground_truth_path


def test_corpus_paths_follow_the_downloads_root() -> None:
    """Every image but the Pixel 7, which has a root of its own."""
    corpus = default_corpus(Path("/fixtures"), Path("/pixel7"))
    under_downloads = [
        i for i in corpus if i.image_id != "pixel7_android16_6.1.134"
    ]
    assert all(str(i.dump_path).startswith("/fixtures") for i in under_downloads)


def test_reuse_cache_is_the_default() -> None:
    assert parse_args([]).force_extract is False
    assert parse_args(["--reuse-cache"]).force_extract is False


def test_force_extract_flag_overrides_the_cache() -> None:
    assert parse_args(["--force-extract"]).force_extract is True


def test_only_is_repeatable() -> None:
    assert parse_args(["--only", "a", "--only", "b"]).only == ["a", "b"]


# ---------------------------------------------------------------------------
# Acquired corpus discovery
# ---------------------------------------------------------------------------


def _acquired_tree(tmp_path: Path) -> Path:
    """A miniature of experiments/dumps/acquired covering all four shapes."""
    root = tmp_path / "acquired"
    root.mkdir()
    (root / "fedora-40_6.8.5.aarch64.lime").write_bytes(b"")
    (root / "fedora-40_6.8.5.aarch64.gt.isf.json").write_text("{}", encoding="utf-8")
    (root / "fedora-40_6.8.5.aarch64.meta.json").write_text(
        json.dumps(
            {
                "distro": "fedora-40",
                "kernel_version": "6.8.5-301.fc40.aarch64",
                "architecture": "arm64",
            }
        ),
        encoding="utf-8",
    )
    (root / "arch_6.19.10-arch1-1.lime").write_bytes(b"")
    (root / "debian-12_arm64.lime").write_bytes(b"")
    (root / "debian-12_arm64.meta.json").write_text(
        json.dumps(
            {
                "distro": "debian-12",
                "kernel_version": "6.1.0-28-arm64",
                "kernel_version_detected": "6.1.0-44-cloud-arm64",
                "architecture": "arm64",
            }
        ),
        encoding="utf-8",
    )
    (root / "ubuntu-24.04-arm64_6.8.0-106_lime.lime").write_bytes(b"")
    (root / "ubuntu-24.04-arm64_6.8.0-106.gt.isf.json").write_text("{}", encoding="utf-8")
    (root / "ubuntu-24.04-arm64_6.8.0-106_lime.lime.meta.json").write_text(
        json.dumps({"distro": "ubuntu-24.04", "kernel_version": "6.8.0-106-generic",
                    "architecture": "arm64"}),
        encoding="utf-8",
    )
    return root


def test_acquired_corpus_is_discovered_in_name_order(tmp_path: Path) -> None:
    ids = [i.image_id for i in acquired_corpus(_acquired_tree(tmp_path))]
    assert ids == [
        "arch_6.19.10-arch1-1",
        "debian-12_arm64",
        "fedora-40_6.8.5.aarch64",
        "ubuntu-24.04-arm64_6.8.0-106",
    ]


def test_a_dump_without_ground_truth_is_a_row_not_a_gap(tmp_path: Path) -> None:
    """The whole point of the corpus: an unscored run is still a measurement."""
    by_id = {i.image_id: i for i in acquired_corpus(_acquired_tree(tmp_path))}
    unpaired = by_id["arch_6.19.10-arch1-1"]
    assert unpaired.ground_truth_kind == "none"
    assert unpaired.ground_truth_path is None
    assert unpaired.type_unmeasured_reason


def test_paired_ground_truth_is_found_beside_the_dump(tmp_path: Path) -> None:
    root = _acquired_tree(tmp_path)
    paired = {i.image_id: i for i in acquired_corpus(root)}["fedora-40_6.8.5.aarch64"]
    assert paired.ground_truth_kind == "paired_isf"
    assert paired.ground_truth_path == root / "fedora-40_6.8.5.aarch64.gt.isf.json"
    assert paired.expected_architecture == "arm64"


def test_the_legacy_lime_suffix_still_pairs_with_its_ground_truth(tmp_path: Path) -> None:
    """``<id>_lime.lime`` kept the bare ``<id>`` for its siblings."""
    root = _acquired_tree(tmp_path)
    legacy = {i.image_id: i for i in acquired_corpus(root)}["ubuntu-24.04-arm64_6.8.0-106"]
    assert legacy.dump_path == root / "ubuntu-24.04-arm64_6.8.0-106_lime.lime"
    assert legacy.ground_truth_kind == "paired_isf"
    assert legacy.expected_release == "6.8.0-106-generic"


def test_the_detected_kernel_wins_over_the_built_one(tmp_path: Path) -> None:
    """The dump holds the kernel that was running, not the one shipped."""
    drifted = {i.image_id: i for i in acquired_corpus(_acquired_tree(tmp_path))}
    assert drifted["debian-12_arm64"].expected_release == "6.1.0-44-cloud-arm64"


def test_a_missing_acquired_root_is_an_empty_corpus_not_an_error(tmp_path: Path) -> None:
    assert acquired_corpus(tmp_path / "absent") == ()


def test_full_corpus_is_the_validation_images_then_the_acquired_ones(tmp_path: Path) -> None:
    every = full_corpus(Path("/nowhere"), _acquired_tree(tmp_path))
    ids = [i.image_id for i in every]
    assert ids[:6] == [i.image_id for i in default_corpus(Path("/nowhere"))]
    assert len(ids) == 10 == len(set(ids))


def test_acquired_ids_are_usable_as_cache_filenames(tmp_path: Path) -> None:
    """``image_id`` names four files on disk, so it must carry no separator."""
    for image in acquired_corpus(_acquired_tree(tmp_path)):
        assert "/" not in image.image_id and image.image_id not in (".", "..")


def test_acquired_root_flag_is_parsed() -> None:
    assert parse_args(["--acquired-root", "/dumps"]).acquired_root == Path("/dumps")


def test_pixel7_root_flag_is_parsed() -> None:
    assert parse_args(["--pixel7-root", "/p7"]).pixel7_root == Path("/p7")
    assert parse_args([]).acquired_root is None


# ---------------------------------------------------------------------------
# A cascade that never finishes
# ---------------------------------------------------------------------------


def _timing_out(monkeypatch: pytest.MonkeyPatch, stdout: Any, stderr: Any) -> None:
    """Make ``subprocess.run`` raise the timeout the real cascade can hit."""

    def explode(*_args: Any, **_kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(
            cmd=["pakunoda"], timeout=1800, output=stdout, stderr=stderr
        )

    monkeypatch.setattr(subprocess, "run", explode)


def _image(tmp_path: Path) -> CorpusImage:
    return CorpusImage(
        image_id="slow",
        description="a dump the cascade does not finish",
        dump_path=tmp_path / "slow.lime",
        ground_truth_kind="none",
        ground_truth_path=None,
    )


def test_a_timeout_is_recorded_rather_than_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Propagating it wrote no record, so the image vanished from the artifact."""
    _timing_out(monkeypatch, "partial out", "partial err")
    run = run_cascade(_image(tmp_path), tmp_path / "cache")
    assert run.timed_out is True
    assert run.exit_code == TIMEOUT_EXIT_CODE
    assert "partial err" in run.stderr_tail


def test_a_timed_out_run_survives_the_cache_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    _timing_out(monkeypatch, "", "")
    run_cascade(_image(tmp_path), cache)
    reloaded = load_cached_run(cache, "slow")
    assert reloaded is not None
    assert reloaded.timed_out is True
    assert reloaded.exit_code == TIMEOUT_EXIT_CODE


def test_bytes_output_from_a_killed_child_is_decoded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``TimeoutExpired`` carries bytes when the child was not opened in text mode."""
    _timing_out(monkeypatch, None, b"byte tail\xff")
    run = run_cascade(_image(tmp_path), tmp_path / "cache")
    assert "byte tail" in run.stderr_tail


def test_a_record_predating_the_flag_still_loads_as_finished(tmp_path: Path) -> None:
    """``_write_cache`` writes the pre-flag record shape, which must still load."""
    _write_cache(tmp_path, "done", {}, {})
    cached = load_cached_run(tmp_path, "done")
    assert cached is not None and cached.timed_out is False


def test_a_finished_run_records_the_flag_rather_than_omitting_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached success must state it did not time out, not leave it inferred."""

    def finish(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["pakunoda"], returncode=0, stdout="{}", stderr="")

    monkeypatch.setattr(subprocess, "run", finish)
    cache = tmp_path / "cache"
    run_cascade(_image(tmp_path), cache)
    record = json.loads((cache / "slow.run.json").read_text(encoding="utf-8"))
    assert record["timed_out"] is False


def test_the_artifact_states_whether_a_run_timed_out(tmp_path: Path) -> None:
    run = CascadeRun(
        exit_code=TIMEOUT_EXIT_CODE,
        wall_seconds=1800.0,
        from_cache=False,
        isf_path=None,
        stdout=None,
        stderr_tail="",
        timed_out=True,
    )
    entry = measure_image(_image(tmp_path), run, hash_dumps=False)
    assert entry["run"]["timed_out"] is True


# ---------------------------------------------------------------------------
# A re-run that leaves the previous run's ISF behind
# ---------------------------------------------------------------------------


def _cascade(
    monkeypatch: pytest.MonkeyPatch, *, exit_code: int, isf_text: str | None
) -> None:
    """Stand in for ``pakunoda extract``, writing an ISF only when it made one.

    The output path is taken from the ``-o`` argument rather than rebuilt here,
    so the fake writes wherever `run_cascade` actually asked it to.
    """

    def invoke(args: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isf_text is not None:
            Path(args[args.index("-o") + 1]).write_text(isf_text, encoding="utf-8")
        return subprocess.CompletedProcess(
            args=args, returncode=exit_code, stdout="{}", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", invoke)


def _fossil(cache: Path) -> Path:
    """An ISF an earlier run left in the cache for the ``slow`` image.

    Deliberately a different length from every replacement written below, so a
    replacement differs in size and not only in a timestamp two writes in the
    same test could in principle share.
    """
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / "slow.isf.json"
    path.write_text('{"symbols": {"from_an_older_code_state": {}}}', encoding="utf-8")
    return path


def test_a_re_run_that_declines_removes_the_previous_isf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fossil pairing: a fresh "declined" record beside an old profile."""
    cache = tmp_path / "cache"
    fossil = _fossil(cache)
    _cascade(monkeypatch, exit_code=2, isf_text=None)

    run = run_cascade(_image(tmp_path), cache)

    assert not fossil.exists()
    assert run.isf_path is None
    assert run.isf_is_fossil is False


def test_a_re_run_that_succeeds_replaces_the_previous_isf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    fossil = _fossil(cache)
    _cascade(monkeypatch, exit_code=0, isf_text='{"symbols": {"fresh": {}}}')

    run = run_cascade(_image(tmp_path), cache)

    assert run.isf_path == fossil
    assert run.isf_is_fossil is False
    assert json.loads(fossil.read_text(encoding="utf-8")) == {"symbols": {"fresh": {}}}


def test_a_re_run_that_writes_an_unusable_isf_keeps_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Freshness is the file's own, not the exit code's.

    A non-zero exit beside a written profile is a real cascade outcome, and
    that profile is this run's output rather than a fossil.
    """
    cache = tmp_path / "cache"
    _fossil(cache)
    _cascade(monkeypatch, exit_code=3, isf_text='{"symbols": {"partial": {}}}')

    run = run_cascade(_image(tmp_path), cache)

    assert run.isf_path is not None
    assert run.isf_is_fossil is False


def test_a_timed_out_re_run_keeps_the_previous_isf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that measured nothing cannot overturn the previous run's answer."""
    cache = tmp_path / "cache"
    fossil = _fossil(cache)
    _timing_out(monkeypatch, "", "")

    run = run_cascade(_image(tmp_path), cache)

    assert fossil.exists()
    assert run.isf_path == fossil
    assert run.isf_is_fossil is True


def test_a_decline_with_nothing_cached_is_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    _cascade(monkeypatch, exit_code=2, isf_text=None)

    run = run_cascade(_image(tmp_path), cache)

    assert run.isf_path is None
    assert run.isf_is_fossil is False
    assert not (cache / "slow.isf.json").exists()


def test_a_stale_pair_is_greppable_in_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one retained fossil says so, so no reader has to compare mtimes."""
    cache = tmp_path / "cache"
    _fossil(cache)
    _timing_out(monkeypatch, "", "")
    run_cascade(_image(tmp_path), cache)

    record = json.loads((cache / "slow.run.json").read_text(encoding="utf-8"))
    assert record["isf_is_fossil"] is True


def test_a_fresh_isf_is_not_recorded_as_a_fossil(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    _cascade(monkeypatch, exit_code=0, isf_text='{"symbols": {}}')
    run_cascade(_image(tmp_path), cache)

    record = json.loads((cache / "slow.run.json").read_text(encoding="utf-8"))
    assert record["isf_is_fossil"] is False


def test_the_provenance_flag_survives_the_cache_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    _fossil(cache)
    _timing_out(monkeypatch, "", "")
    run_cascade(_image(tmp_path), cache)

    reloaded = load_cached_run(cache, "slow")
    assert reloaded is not None
    assert reloaded.isf_is_fossil is True


def test_a_record_predating_the_provenance_flag_loads_as_no_fossil(
    tmp_path: Path,
) -> None:
    """Defaulting True would brand every pre-existing row a fossil."""
    _write_cache(tmp_path, "done", {}, {})
    cached = load_cached_run(tmp_path, "done")
    assert cached is not None and cached.isf_is_fossil is False


def test_the_artifact_states_whether_the_isf_is_a_fossil(tmp_path: Path) -> None:
    """The retained fossil of a timed-out re-run, as the artifact reports it."""
    fossil = _fossil(tmp_path / "cache")
    run = CascadeRun(
        exit_code=TIMEOUT_EXIT_CODE,
        wall_seconds=1800.0,
        from_cache=False,
        isf_path=fossil,
        stdout=None,
        stderr_tail="",
        timed_out=True,
        isf_is_fossil=True,
    )
    entry = measure_image(_image(tmp_path), run, hash_dumps=False)
    assert entry["run"]["isf_written"] is True
    assert entry["run"]["isf_is_fossil"] is True


def test_a_run_that_wrote_its_own_isf_says_so_in_the_artifact(tmp_path: Path) -> None:
    isf = tmp_path / "slow.isf.json"
    isf.write_text('{"symbols": {}}', encoding="utf-8")
    run = CascadeRun(
        exit_code=0,
        wall_seconds=1.0,
        from_cache=False,
        isf_path=isf,
        stdout={"success": True},
        stderr_tail="",
    )
    entry = measure_image(_image(tmp_path), run, hash_dumps=False)
    assert entry["run"]["isf_is_fossil"] is False


# ---------------------------------------------------------------------------
# A decline is not a fossil, and a fossil is not a measurement
# ---------------------------------------------------------------------------


def test_a_decline_that_leaves_nothing_behind_is_not_a_fossil(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three corpus images decline legitimately, and none leaves a file behind.

    The flag asks whether a profile is present that this run did not write.
    Asking instead whether this run wrote one -- which a decline never does --
    marked every honest decline in the corpus as carrying a stale profile.
    """
    cache = tmp_path / "cache"
    _cascade(monkeypatch, exit_code=2, isf_text=None)

    run = run_cascade(_image(tmp_path), cache)

    record = json.loads((cache / "slow.run.json").read_text(encoding="utf-8"))
    assert run.isf_is_fossil is False
    assert record["isf_is_fossil"] is False


def test_a_pre_field_record_reads_the_same_as_a_fresh_decline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One situation must not read two ways across cache generations.

    The cache is rebuilt over hours and read for years, so a record written
    before the field existed and one written after it, for the same declined
    image, have to agree.  They do only when the default matches the value a
    decline now records.
    """
    cache = tmp_path / "cache"
    _cascade(monkeypatch, exit_code=2, isf_text=None)
    fresh = run_cascade(_image(tmp_path), cache)

    (cache / "slow.run.json").write_text(
        json.dumps({"exit_code": 2, "wall_seconds": 1.5, "timed_out": False}),
        encoding="utf-8",
    )
    pre_field = load_cached_run(cache, "slow")

    assert pre_field is not None
    assert pre_field.isf_is_fossil is False
    assert pre_field.isf_is_fossil == fresh.isf_is_fossil


def _paired(tmp_path: Path) -> CorpusImage:
    """An image with a paired ISF, so symbols *and* types are both scorable.

    A ``system_map`` image could not show the type half of the defect at all,
    and the negative control could not show either half.
    """
    gt = tmp_path / "gt.isf.json"
    gt.write_text(
        json.dumps({"symbols": _symbols(init_task=0xC0300000), "user_types": {}}),
        encoding="utf-8",
    )
    return CorpusImage(
        image_id="slow",
        description="a dump with a paired profile",
        dump_path=tmp_path / "slow.lime",
        ground_truth_kind="paired_isf",
        ground_truth_path=gt,
    )


def _previous_profile(path: Path) -> Path:
    """A profile an earlier run wrote, carrying a symbol ground truth agrees with.

    Agreement is the point: measured, this file scores one exact hit and one
    type, so a row that reports it is loudly different from one that reports
    nothing.  A profile of empty dictionaries could not tell the two apart.
    """
    path.write_text(
        json.dumps(
            {
                "symbols": _symbols(init_task=0xC0300000),
                "user_types": {"task_struct": {"size": 8, "fields": {}}},
            }
        ),
        encoding="utf-8",
    )
    return path


def _kept_fossil_run(fossil: Path) -> CascadeRun:
    """The one run shape that keeps a fossil: killed at the ceiling, re-running."""
    return CascadeRun(
        exit_code=TIMEOUT_EXIT_CODE,
        wall_seconds=float(EXTRACT_TIMEOUT_SECONDS),
        from_cache=False,
        isf_path=fossil,
        stdout=None,
        stderr_tail="",
        timed_out=True,
        isf_is_fossil=True,
    )


def test_a_fossil_is_not_measured_as_this_run_s_profile(tmp_path: Path) -> None:
    """The mispairing the fossil rule exists to prevent, one step further on.

    Deleting the file and withholding its numbers answer the same question.  A
    timed-out re-run keeps the previous run's profile, and reading it here
    reported that run's symbols and type agreement under this run's row -- the
    original defect relabelled rather than fixed.
    """
    entry = measure_image(
        _paired(tmp_path),
        _kept_fossil_run(_previous_profile(tmp_path / "slow.isf.json")),
        hash_dumps=False,
    )

    assert entry["run"]["isf_written"] is True
    assert entry["run"]["isf_is_fossil"] is True
    assert entry["run"]["isf_symbol_count"] is None
    assert entry["run"]["isf_type_count"] is None
    assert entry["symbols"]["measured"] is False
    assert entry["types"]["measured"] is False


def test_a_fossil_row_states_no_buckets_rather_than_empty_ones(
    tmp_path: Path,
) -> None:
    """Zeros would read as a real measurement that recovered nothing."""
    entry = measure_image(
        _paired(tmp_path),
        _kept_fossil_run(_previous_profile(tmp_path / "slow.isf.json")),
        hash_dumps=False,
    )

    assert "exact" not in entry["symbols"]
    assert "absent" not in entry["symbols"]
    assert "earlier run" in entry["symbols"]["reason"]


def test_the_same_profile_is_measured_when_the_run_wrote_it(tmp_path: Path) -> None:
    """Suppressing every row would satisfy the two tests above and measure nothing.

    The gate is the flag, not the file: the identical profile scores in full
    when the run that produced the row is the run that wrote it.
    """
    isf = _previous_profile(tmp_path / "slow.isf.json")
    run = CascadeRun(0, 12.0, False, isf, {"success": True}, "")

    entry = measure_image(_paired(tmp_path), run, hash_dumps=False)

    assert entry["run"]["isf_is_fossil"] is False
    assert entry["run"]["isf_symbol_count"] == 1
    assert entry["run"]["isf_type_count"] == 1
    assert entry["symbols"]["measured"] is True
    assert entry["symbols"]["exact"] == 1


def _negative(tmp_path: Path) -> CorpusImage:
    return CorpusImage(
        image_id="neg",
        description="the image the cascade must decline",
        dump_path=tmp_path / "mem.raw",
        ground_truth_kind="none",
        ground_truth_path=None,
        expects_decline=True,
    )


def test_the_negative_control_does_not_claim_a_fossil_as_a_profile(
    tmp_path: Path,
) -> None:
    """Its whole worth is that it produced nothing; a fossil says it produced one.

    Left unflagged, a timed-out re-run over ``mem.raw`` recorded a declined run
    that had nonetheless emitted a profile with symbols in it -- read straight
    off the file the previous run wrote.
    """
    entry = measure_image(
        _negative(tmp_path),
        _kept_fossil_run(_previous_profile(tmp_path / "neg.isf.json")),
        hash_dumps=False,
    )

    control = entry["negative_control"]
    assert control["declined"] is True
    assert control["isf_written"] is True
    assert control["isf_is_fossil"] is True
    assert control["isf_symbol_count"] is None


def test_the_negative_control_counts_a_profile_the_run_did_write(
    tmp_path: Path,
) -> None:
    """A written-but-unusable ISF is this run's output, and is still counted."""
    isf = _previous_profile(tmp_path / "neg.isf.json")
    run = CascadeRun(3, 4.0, False, isf, {"success": False}, "")

    control = measure_image(_negative(tmp_path), run, hash_dumps=False)[
        "negative_control"
    ]

    assert control["declined"] is True
    assert control["isf_is_fossil"] is False
    assert control["isf_symbol_count"] == 1


def _mapped(tmp_path: Path) -> CorpusImage:
    """An image whose ground truth is a ``System.map``, as the victoria pair is.

    The live shape of the defect: real symbol ground truth, and a type column
    the map can never fill whatever the run did.
    """
    path = tmp_path / "System.map-test"
    path.write_text(MAP_TEXT, encoding="utf-8")
    return CorpusImage(
        image_id="declined",
        description="a dump the cascade declines",
        dump_path=tmp_path / "declined.img",
        ground_truth_kind="system_map",
        ground_truth_path=path,
    )


def _declined_without_isf() -> CascadeRun:
    """A run that refused the image and left nothing behind.

    Distinct from `_kept_fossil_run` in both fields the fossil rule reads: it
    did not time out, and there is no file at all beside the record.
    """
    return CascadeRun(
        exit_code=2,
        wall_seconds=1.0,
        from_cache=False,
        isf_path=None,
        stdout={"success": False},
        stderr_tail="",
        timed_out=False,
        isf_is_fossil=False,
    )


def test_a_declined_run_with_no_isf_is_not_scored_as_an_empty_reconstruction(
    tmp_path: Path,
) -> None:
    """The other half of "nothing to score", live on the two victoria rows.

    The fossil guard covered only the case where a file is present and is not
    this run's.  A decline that wrote nothing fell through into the buckets and
    was charged one miss for every symbol in the System.map -- 28,236 of them on
    ``victoria-v8`` -- none of which any run of the cascade earned.
    """
    entry = measure_image(_mapped(tmp_path), _declined_without_isf(), hash_dumps=False)

    assert entry["run"]["isf_written"] is False
    assert entry["run"]["isf_is_fossil"] is False
    assert entry["symbols"]["measured"] is False
    assert entry["symbols"]["reason"] == ABSENT_ISF_REASON


def test_a_declined_run_reports_no_buckets_rather_than_a_column_of_misses(
    tmp_path: Path,
) -> None:
    """Zeros and absences would read as a reconstruction that recovered nothing."""
    entry = measure_image(_mapped(tmp_path), _declined_without_isf(), hash_dumps=False)

    for bucket in ("absent", "agreement", "exact", "recall", "ground_truth_total"):
        assert bucket not in entry["symbols"]


def test_the_two_nothing_to_score_cases_state_different_reasons(
    tmp_path: Path,
) -> None:
    """A missing profile is not a mispaired one, and the artifact must not blur them.

    ``FOSSIL_ISF_REASON`` says the run timed out and the file beside it is an
    earlier run's.  Both halves are false of a decline that wrote nothing, so
    reusing it would put an untrue sentence in the artifact.
    """
    image = _paired(tmp_path)
    fossil = measure_image(
        image, _kept_fossil_run(_previous_profile(tmp_path / "slow.isf.json")), hash_dumps=False
    )
    declined = measure_image(image, _declined_without_isf(), hash_dumps=False)

    assert fossil["symbols"]["reason"] == FOSSIL_ISF_REASON
    assert declined["symbols"]["reason"] == ABSENT_ISF_REASON
    assert fossil["symbols"]["reason"] != declined["symbols"]["reason"]


def test_a_declined_run_keeps_the_type_reason_its_ground_truth_kind_owns(
    tmp_path: Path,
) -> None:
    """Withholding the symbols must not cost the type column its better reason.

    A ``System.map`` carries no type layout on any run, so that is what the type
    column should say; ``ABSENT_ISF_REASON`` would replace a permanent fact
    about the image with a transient one about the run.

    Both kinds are checked, because each owns its type reason by a different
    route.  The map's is a constant about the image; the paired kind's comes
    from `_type_metrics`, which declines a missing ISF in its own words.  Both
    are pinned to the exact wording rather than merely to "not
    ``ABSENT_ISF_REASON``": that weaker form passes for any third reason the
    column might acquire, which is the one way this assertion could go quiet
    while still failing to say what the column holds.
    """
    entry = measure_image(_mapped(tmp_path), _declined_without_isf(), hash_dumps=False)

    assert entry["types"]["measured"] is False
    assert entry["types"]["reason"] == TYPE_GT_SYSTEM_MAP_REASON

    paired = measure_image(_paired(tmp_path), _declined_without_isf(), hash_dumps=False)

    assert paired["types"]["measured"] is False
    assert paired["types"]["reason"] == "no ISF was written"


def test_the_negative_control_keeps_its_own_reason_on_a_decline(
    tmp_path: Path,
) -> None:
    """Every run of ``mem.raw`` declines and writes nothing, and it has no ground truth.

    Checking the missing profile ahead of the kinds would relabel the negative
    control's whole column on every run it ever makes.
    """
    entry = measure_image(_negative(tmp_path), _declined_without_isf(), hash_dumps=False)

    assert entry["symbols"]["reason"] == TYPE_GT_NONE_REASON
    assert entry["types"]["reason"] == TYPE_GT_NONE_REASON


def test_an_unscored_acquisition_is_not_called_a_negative_control(
    tmp_path: Path,
) -> None:
    """``kind == "none"`` and "negative control" are not the same fact.

    `_acquired_image` gives every acquisition with no paired dwarf2json ISF the
    same ``"none"`` kind ``mem.raw`` has, so a hardcoded ``TYPE_GT_NONE_REASON``
    in the symbol column labelled four ordinary Arch/openSUSE/Ubuntu rows
    negative controls -- rows whose own ``negative_control`` key is null, whose
    cascade exited 0 with a profile, and whose type column stated the true
    reason a foot away in the same row.
    """
    unscored = {i.image_id: i for i in acquired_corpus(_acquired_tree(tmp_path))}[
        "arch_6.19.10-arch1-1"
    ]
    run = CascadeRun(
        0, 12.0, False, _previous_profile(tmp_path / "arch.isf.json"), {"success": True}, ""
    )

    entry = measure_image(unscored, run, hash_dumps=False)

    assert entry["negative_control"] is None
    assert entry["symbols"]["reason"] == ACQUIRED_GT_ABSENT_REASON
    assert entry["types"]["reason"] == entry["symbols"]["reason"]


def test_the_negative_control_fixture_reads_the_same_as_the_corpus_row(
    tmp_path: Path,
) -> None:
    """The ``or`` default now carries both columns, so pin it to the row it stands for.

    ``mem_raw_windows`` sets ``type_unmeasured_reason`` to ``TYPE_GT_NONE_REASON``
    explicitly while `_negative` leaves it unset.  Both must reach that same
    string, or the fixture stops standing for the only row the label is true of.
    """
    corpus_row = {i.image_id: i for i in default_corpus(Path("/nowhere"))}["mem_raw_windows"]
    fixture = _negative(tmp_path)

    assert corpus_row.type_unmeasured_reason == TYPE_GT_NONE_REASON
    assert fixture.type_unmeasured_reason is None

    entry = measure_image(fixture, _declined_without_isf(), hash_dumps=False)

    assert entry["symbols"]["reason"] == corpus_row.type_unmeasured_reason
    assert entry["types"]["reason"] == corpus_row.type_unmeasured_reason


def test_a_declined_run_charges_no_rung_with_an_answer(tmp_path: Path) -> None:
    """The verdict is withheld too, so no rung is credited or blamed for the row."""
    entry = measure_image(_mapped(tmp_path), _declined_without_isf(), hash_dumps=False)

    assert all(r["answered"] == 0 for r in entry["rungs"])
    assert all(r["answered_correctly"] == 0 for r in entry["rungs"])
    assert all(r["answered_incorrectly"] == 0 for r in entry["rungs"])
    assert all(r["answered_unverifiable"] == 0 for r in entry["rungs"])


def test_an_isf_the_run_wrote_is_still_scored_when_it_is_empty(tmp_path: Path) -> None:
    """The gate is whether a profile exists, not whether it is any good.

    An empty or unreadable profile is the run's own output, and the zero it
    scores is a measurement the run earned.  Suppressing that too would hide
    real failures behind the same reason as a decline.
    """
    empty = tmp_path / "empty.isf.json"
    empty.write_text(json.dumps({"symbols": {}, "user_types": {}}), encoding="utf-8")
    run = CascadeRun(0, 1.0, False, empty, {"success": True}, "")

    entry = measure_image(_mapped(tmp_path), run, hash_dumps=False)

    assert entry["symbols"]["measured"] is True
    assert entry["symbols"]["absent"] == entry["symbols"]["ground_truth_total"]


def test_an_isf_the_run_wrote_is_still_scored_when_it_will_not_parse(
    tmp_path: Path,
) -> None:
    """"Unparseable" is the word the guard's comment uses, so pin the case it names.

    `measurable_isf` reads a truncated file as ``{}`` rather than declining it,
    so the buckets score the zero that file earned instead of withholding it.
    The ``system_map`` kind is the one that gets that far: on ``paired_isf`` the
    same file aborts the corpus run inside `isf_agreement._load_isf`, an
    unguarded ``json.loads`` that predates this guard, which is why the comment
    scopes its claim and why this test does not assert the paired half.
    """
    truncated = tmp_path / "truncated.isf.json"
    truncated.write_text('{"symbols": {"init_task": {"addr', encoding="utf-8")
    run = CascadeRun(0, 1.0, False, truncated, {"success": True}, "")

    entry = measure_image(_mapped(tmp_path), run, hash_dumps=False)

    assert entry["run"]["isf_written"] is True
    assert entry["symbols"]["measured"] is True
    assert "reason" not in entry["symbols"]
    assert entry["symbols"]["absent"] == entry["symbols"]["ground_truth_total"]


def test_measurable_isf_declines_a_fossil(tmp_path: Path) -> None:
    assert measurable_isf(_kept_fossil_run(_previous_profile(tmp_path / "a.json"))) is None


def test_measurable_isf_is_none_when_no_profile_was_written() -> None:
    assert measurable_isf(CascadeRun(2, 1.0, False, None, None, "")) is None


# ---------------------------------------------------------------------------
# Ground-truth frames
# ---------------------------------------------------------------------------

#: The link base a runtime-frame fixture is de-shifted onto, and the shift its
#: ground truth carries.  Chosen far apart so no shifted address can collide
#: with an unshifted one by accident.
FRAME_LINK_BASE = 0xC000_0000
FRAME_SHIFT = 0x2000_0000

#: The same three symbols in two frames.  ``RUNTIME_MAP_TEXT`` is what a
#: ``/proc/kallsyms`` read off a booted kernel looks like: every address is the
#: link-time one plus that boot's KASLR shift.
LINK_FRAME_SYMBOLS = {"_text": 0xC000_0000, "sched_init": 0xC000_0010, "init_task": 0xC020_0000}
RUNTIME_MAP_TEXT = "".join(
    f"{address + FRAME_SHIFT:016x} {'T' if name != 'init_task' else 'D'} {name}\n"
    for name, address in LINK_FRAME_SYMBOLS.items()
)


def _frame_image(
    tmp_path: Path,
    *,
    frame: GroundTruthFrame = "runtime",
    link_base: int | None = FRAME_LINK_BASE,
    anchor: str = "_text",
) -> CorpusImage:
    """A ``system_map`` row whose ground-truth frame is whatever the test declares."""
    path = tmp_path / f"kallsyms-{frame}-{anchor}-{link_base}"
    path.write_text(RUNTIME_MAP_TEXT, encoding="utf-8")
    return CorpusImage(
        image_id="framed",
        description="a dump whose ground truth was read off a running kernel",
        dump_path=tmp_path / "framed.lime",
        ground_truth_kind="system_map",
        ground_truth_path=path,
        ground_truth_frame=frame,
        ground_truth_link_base=link_base,
        ground_truth_frame_anchor=anchor,
    )


def _link_frame_run(tmp_path: Path, *, extra_shift: int = 0) -> CascadeRun:
    """A run that emitted the three symbols in the link frame Pakunoda uses."""
    isf = tmp_path / "framed.isf.json"
    isf.write_text(
        json.dumps(
            {
                "symbols": _symbols(
                    **{n: a + extra_shift for n, a in LINK_FRAME_SYMBOLS.items()}
                ),
                "user_types": {},
            }
        ),
        encoding="utf-8",
    )
    return CascadeRun(0, 1.0, False, isf, {"success": True}, "")


def test_a_runtime_frame_row_is_scored_in_the_link_frame(tmp_path: Path) -> None:
    """The Pixel 7 defect in miniature: two address spaces, zero agreement.

    Undeclared, the same files score nothing at all -- not because the
    reconstruction is wrong but because it is being compared against a different
    address space.  Declaring the frame is what makes the number mean what its
    column name says.
    """
    run = _link_frame_run(tmp_path)

    aligned = measure_image(_frame_image(tmp_path), run, hash_dumps=False)
    undeclared = measure_image(_frame_image(tmp_path, frame="link"), run, hash_dumps=False)

    assert aligned["symbols"]["exact"] == 3
    assert aligned["symbols"]["agreement"] == 1.0
    assert undeclared["symbols"]["exact"] == 0
    assert undeclared["symbols"]["agreement"] == 0.0


def test_the_shift_is_derived_from_ground_truth_not_from_the_profile(
    tmp_path: Path,
) -> None:
    """The non-circularity guard, and the reason the modal delta is not applied.

    A profile emitted on the wrong base must still score wrong on a
    runtime-frame row.  The correction comes from the ground truth's own anchor
    and a declared architectural constant, so it does not move when the profile
    does -- which is what keeps the harness able to detect a wrong base at all.
    """
    entry = measure_image(
        _frame_image(tmp_path), _link_frame_run(tmp_path, extra_shift=0x1000), hash_dumps=False
    )

    assert entry["symbols"]["exact"] == 0
    assert entry["symbols"]["modal_delta"] == 0x1000
    assert entry["symbols"]["ground_truth"]["frame"]["shift_applied"] == FRAME_SHIFT


def test_the_frame_alignment_is_recorded_in_the_provenance(tmp_path: Path) -> None:
    """A row that jumps from 0.0000 to 1.0000 must say why in the artifact.

    Without this block a reader diffing two runs cannot tell an alignment from a
    cascade that suddenly got better, which would make the improved number worse
    than the honest zero it replaced.
    """
    entry = measure_image(_frame_image(tmp_path), _link_frame_run(tmp_path), hash_dumps=False)
    frame = entry["symbols"]["ground_truth"]["frame"]

    assert frame["declared"] == "runtime"
    assert frame["anchor"] == "_text"
    assert frame["link_base"] == FRAME_LINK_BASE
    assert frame["shift_applied"] == FRAME_SHIFT
    assert frame["aligned"] is True
    assert frame["unaligned_reason"] is None
    assert "_text" in frame["derivation"]
    assert "neither is read from the profile under test" in frame["derivation"]


def test_a_link_frame_row_records_that_nothing_was_shifted(tmp_path: Path) -> None:
    """Every other corpus row keeps its numbers and gains one honest sentence."""
    entry = measure_image(_mapped(tmp_path), _link_frame_run(tmp_path), hash_dumps=False)
    frame = entry["symbols"]["ground_truth"]["frame"]

    assert frame["declared"] == "link"
    assert frame["shift_applied"] == 0
    assert frame["aligned"] is True
    assert "no shift applied" in frame["derivation"]


def test_a_runtime_frame_row_withholds_the_coincidence_columns(tmp_path: Path) -> None:
    """Measured on the Pixel 7 capture: its text floor is a module symbol.

    ``exact_above_text_floor`` claims to separate a real recovery from a lucky
    collision with a tiny constant.  On a live ``/proc/kallsyms`` the floor is
    not the bottom of kernel text, so the column separates nothing and a number
    there would be a false claim rather than an unhelpful one.
    """
    entry = measure_image(_frame_image(tmp_path), _link_frame_run(tmp_path), hash_dumps=False)

    assert entry["symbols"]["exact_above_text_floor"] is None
    assert entry["symbols"]["text_floor"] is None
    assert entry["symbols"]["coincidence_columns_withheld"] == RUNTIME_FRAME_FLOOR_REASON


def test_a_link_frame_row_keeps_the_coincidence_columns(tmp_path: Path) -> None:
    """Withholding everywhere would satisfy the test above and measure nothing."""
    entry = measure_image(_mapped(tmp_path), _link_frame_run(tmp_path), hash_dumps=False)

    assert entry["symbols"]["text_floor"] == 0xC0100000
    assert "coincidence_columns_withheld" not in entry["symbols"]


def test_render_table_prints_a_withheld_floor_as_a_dash(tmp_path: Path) -> None:
    """The terminal summary must survive a null column, not format-error on it."""
    entry = measure_image(_frame_image(tmp_path), _link_frame_run(tmp_path), hash_dumps=False)

    line = render_table({"images": [entry]}).splitlines()[1]
    # The five scored cells, read off the end of the row rather than by column
    # arithmetic: exact, wrong, absent, >floor, agree.
    cells = line.split()[-5:]

    assert "framed" in line
    assert cells == ["3", "0", "0", "-", "1.0000"]


def test_a_missing_anchor_degrades_honestly(tmp_path: Path) -> None:
    """No anchor, no shift -- and the row says so instead of reporting zero.

    Falling back to a silent ``shift=0`` would present an unaligned comparison
    as an aligned one, which is exactly the misreading the frame block exists to
    prevent.
    """
    image = _frame_image(tmp_path, anchor="_not_in_this_map")
    entry = measure_image(image, _link_frame_run(tmp_path), hash_dumps=False)
    frame = entry["symbols"]["ground_truth"]["frame"]

    assert frame["aligned"] is False
    assert frame["shift_applied"] == 0
    assert "_not_in_this_map" in frame["unaligned_reason"]
    assert entry["symbols"]["exact"] == 0


def test_a_runtime_row_without_a_link_base_degrades_honestly(tmp_path: Path) -> None:
    """The other way a declaration can be incomplete, and it must not raise."""
    entry = measure_image(
        _frame_image(tmp_path, link_base=None), _link_frame_run(tmp_path), hash_dumps=False
    )
    frame = entry["symbols"]["ground_truth"]["frame"]

    assert frame["aligned"] is False
    assert frame["shift_applied"] == 0
    assert "ground_truth_link_base" in frame["unaligned_reason"]


def test_a_link_base_the_ground_truth_sits_below_is_refused(tmp_path: Path) -> None:
    """KASLR only moves an image up, so a negative shift means a wrong base.

    Applying it would relocate the whole ground truth into an address space
    belonging to nothing and score a confident zero against it -- a wrong
    declaration turned into an apparently valid measurement, which is worse than
    the unaligned reading this refuses down to.
    """
    entry = measure_image(
        _frame_image(tmp_path, link_base=FRAME_LINK_BASE + FRAME_SHIFT * 2),
        _link_frame_run(tmp_path),
        hash_dumps=False,
    )
    frame = entry["symbols"]["ground_truth"]["frame"]

    assert frame["aligned"] is False
    assert frame["shift_applied"] == 0
    assert "no KASLR shift can produce" in frame["unaligned_reason"]


def test_the_frame_is_inert_on_every_kind_that_cannot_consume_it(
    tmp_path: Path,
) -> None:
    """Only the ``system_map`` branch de-shifts, so no other kind may declare a frame.

    A ``paired_isf`` row that set ``ground_truth_frame="runtime"`` would be
    scored with no correction at all and no complaint, which is precisely the
    silent mispairing this whole change exists to remove -- reintroduced one
    kind over. Pinned as an invariant on the corpus rather than as a dataclass
    guard, which is how this file states its other cross-field rules.
    """
    corpus = [
        *full_corpus(Path("/nowhere"), Path("/nowhere")),
        *acquired_corpus(_acquired_tree(tmp_path)),
    ]
    misdeclared = [
        i.image_id
        for i in corpus
        if i.ground_truth_kind != "system_map" and i.ground_truth_frame != "link"
    ]

    assert misdeclared == []


def test_the_pixel7_row_declares_the_runtime_frame(tmp_path: Path) -> None:
    """Its ground truth is /proc/kallsyms off the live device, not a linker's map.

    The link base is the architectural pre-6.6 ARM64 ``KIMAGE_VADDR`` for
    ``VA_BITS=39`` -- the same constant ``tests/unit/arch/test_kimage_candidates``
    calls ``PRE_GROWTH_39`` -- and it is written here rather than measured, which
    is what stops the correction from being read out of the profile it scores.
    """
    pixel7 = {i.image_id: i for i in default_corpus(Path("/nowhere"))}[
        "pixel7_android16_6.1.134"
    ]

    assert pixel7.ground_truth_frame == "runtime"
    assert pixel7.ground_truth_link_base == ARM64_PRE_6_6_KIMAGE_VADDR_39
    assert ARM64_PRE_6_6_KIMAGE_VADDR_39 == 0xFFFF_FFC0_0800_0000
    assert pixel7.ground_truth_frame_anchor == "_text"


def test_the_pixel7_row_is_the_only_runtime_frame_row(tmp_path: Path) -> None:
    """The default preserves every other row, which is what makes this change safe.

    The acquired rows are checked through a real discovery tree rather than
    through ``full_corpus`` alone: pointed at a directory that does not exist,
    ``acquired_corpus`` yields nothing, so a ``full_corpus`` assertion by itself
    would pass while saying nothing at all about the twenty rows built by
    `_acquired_image`.
    """
    corpus = [
        *full_corpus(Path("/nowhere"), Path("/nowhere")),
        *acquired_corpus(_acquired_tree(tmp_path)),
    ]
    runtime = [i.image_id for i in corpus if i.ground_truth_frame == "runtime"]

    assert len(corpus) > 6
    assert runtime == ["pixel7_android16_6.1.134"]
    assert all(i.ground_truth_link_base is None for i in corpus if i.image_id not in runtime)


def test_the_frame_is_not_a_fourth_ground_truth_kind() -> None:
    """A ``system_map``-shaped file can be in either frame, so they are orthogonal.

    Modelling the frame as a kind would need a second parser for a format that
    parses identically, and would leave the ``paired_isf`` rows unable to
    declare a frame at all.
    """
    corpus = full_corpus(Path("/nowhere"), Path("/nowhere"))
    assert {i.ground_truth_kind for i in corpus} <= {"paired_isf", "system_map", "none"}
    pixel7 = {i.image_id: i for i in corpus}["pixel7_android16_6.1.134"]
    assert pixel7.ground_truth_kind == "system_map"


def test_a_raw_acquisition_is_discovered_too(tmp_path: Path) -> None:
    """Scoping discovery to one extension would hide a dump other tables list."""
    root = _acquired_tree(tmp_path)
    (root / "android-api36_6.6.66.raw").write_bytes(b"")
    assert "android-api36_6.6.66" in {i.image_id for i in acquired_corpus(root)}


def test_an_unrelated_sibling_is_not_mistaken_for_a_dump(tmp_path: Path) -> None:
    root = _acquired_tree(tmp_path)
    (root / "notes.txt").write_text("not a dump", encoding="utf-8")
    assert "notes" not in {i.image_id for i in acquired_corpus(root)}


def test_the_third_sidecar_spelling_is_read(tmp_path: Path) -> None:
    """``<stem>.meta.json`` is the spelling run_plugin_coverage already tries."""
    root = tmp_path / "third"
    root.mkdir()
    (root / "later_lime.lime").write_bytes(b"")
    (root / "later_lime.meta.json").write_text(
        json.dumps({"architecture": "arm64", "kernel_version": "6.1.0-1"}), encoding="utf-8"
    )
    only = acquired_corpus(root)[0]
    assert only.expected_architecture == "arm64"


def test_ground_truth_is_found_under_the_unstripped_name_too(tmp_path: Path) -> None:
    """The strip must not be the only spelling, or a legitimate pair is lost."""
    root = tmp_path / "unstripped"
    root.mkdir()
    (root / "later_lime.lime").write_bytes(b"")
    (root / "later_lime.gt.isf.json").write_text("{}", encoding="utf-8")
    only = acquired_corpus(root)[0]
    assert only.ground_truth_kind == "paired_isf"


# ---------------------------------------------------------------------------
# The extraction ceiling, and the release the dump itself reports
# ---------------------------------------------------------------------------

#: Wall time of the slowest run the corpus has ever produced:
#: ``ubuntu-18.04_4.15.0-213-generic``, measured at 2464 s with an exit code of
#: 0, a 27.4 MB ISF and 0.9996 agreement.  The old 1800 s ceiling killed it and
#: recorded a failure that was never real, so this number is what the ceiling
#: has to clear.
SLOWEST_MEASURED_RUN_SECONDS = 2464


def test_the_extract_ceiling_clears_the_slowest_measured_run() -> None:
    """A ceiling below a run we have watched finish fabricates its failure."""
    assert EXTRACT_TIMEOUT_SECONDS > SLOWEST_MEASURED_RUN_SECONDS


def test_the_extract_ceiling_leaves_room_for_a_slower_host() -> None:
    """It guards a wedged run, so it must not double as a performance budget.

    The slow dump spends 98 % of its wall time in two CPU-bound carves, and that
    cost moves with machine load.  A ceiling that only just clears one warm
    measurement turns an ordinary slow day into a fabricated timeout.
    """
    assert EXTRACT_TIMEOUT_SECONDS >= 2 * SLOWEST_MEASURED_RUN_SECONDS


def test_banner_release_is_the_release_the_dump_reports() -> None:
    assert banner_release({"kernel_version": "4.15.0-212-generic"}) == "4.15.0-212-generic"


def test_banner_release_is_none_when_nothing_was_reported() -> None:
    """A declined dump names no kernel, and must not be given one."""
    assert banner_release({}) is None


def test_a_non_string_banner_is_not_passed_through() -> None:
    """``--json`` is parsed, not trusted; a number here is a null reading."""
    assert banner_release({"kernel_version": 415}) is None


def _mislabelled(tmp_path: Path) -> CorpusImage:
    """An image whose file name disagrees with the banner inside it."""
    return CorpusImage(
        image_id="ubuntu-18.04_4.15.0-213-generic",
        description="a dump whose name is wrong about its kernel",
        dump_path=tmp_path / "ubuntu-18.04_4.15.0-213-generic.lime",
        ground_truth_kind="none",
        ground_truth_path=None,
        expected_release="4.15.0-213-generic",
    )


def test_the_artifact_records_the_banner_beside_the_label(tmp_path: Path) -> None:
    """Both halves of a mislabel must be in the data, not only in a log."""
    run = CascadeRun(
        exit_code=0,
        wall_seconds=2464.0,
        from_cache=False,
        isf_path=None,
        stdout={"kernel_version": "4.15.0-212-generic"},
        stderr_tail="",
    )
    entry = measure_image(_mislabelled(tmp_path), run, hash_dumps=False)
    assert entry["banner_release"] == "4.15.0-212-generic"
    assert entry["expected"]["release"] == "4.15.0-213-generic"


def test_the_banner_reads_the_same_in_both_places(tmp_path: Path) -> None:
    """Two spellings of one reading must not be able to drift apart."""
    run = CascadeRun(
        exit_code=0,
        wall_seconds=1.0,
        from_cache=False,
        isf_path=None,
        stdout={"kernel_version": "6.1.0-44-cloud-arm64"},
        stderr_tail="",
    )
    entry = measure_image(_mislabelled(tmp_path), run, hash_dumps=False)
    assert entry["banner_release"] == entry["run"]["kernel_version"]


# ---------------------------------------------------------------------------
# Donor-gate passthrough
# ---------------------------------------------------------------------------


def _ungrounded(tmp_path: Path) -> CorpusImage:
    """An image with no ground truth, so a row is only the run record."""
    return CorpusImage(
        image_id="donor",
        description="a dump the cascade served from the donor corpus",
        dump_path=tmp_path / "donor.lime",
        ground_truth_kind="none",
        ground_truth_path=None,
    )


def _with_metadata(metadata: dict[str, Any]) -> CascadeRun:
    return CascadeRun(
        exit_code=0,
        wall_seconds=1.0,
        from_cache=False,
        isf_path=None,
        stdout={"success": True, "metadata": metadata},
        stderr_tail="",
    )


ACCEPTED_PROBE = {
    "accepted": True,
    "anchor": "init_task",
    "init_task_phys": 0x1B00_0000,
    "checks": [{"name": "comm", "outcome": "pass", "detail": "swapper/0"}],
}


def test_the_donor_gate_verdict_reaches_the_artifact(tmp_path: Path) -> None:
    """Without these two keys T0.1's gate cannot be checked from the row."""
    run = _with_metadata(
        {"profile_probe": ACCEPTED_PROBE, "profile_selection_tier": "exact_banner"}
    )
    entry = measure_image(_ungrounded(tmp_path), run, hash_dumps=False)
    assert entry["run"]["profile_probe"] == ACCEPTED_PROBE
    assert entry["run"]["profile_selection_tier"] == "exact_banner"


def test_the_donor_gate_keys_are_null_rather_than_absent(tmp_path: Path) -> None:
    """Rectangular rows: a missing reading is a null value, not a missing key.

    `gate_compare._differing_paths` walks the union of keys, so a key that comes
    and goes reports MISSING churn on every run where donor selection moved.
    """
    entry = measure_image(
        _ungrounded(tmp_path), _declined_without_isf(), hash_dumps=False
    )
    assert "profile_probe" in entry["run"]
    assert "profile_selection_tier" in entry["run"]
    assert entry["run"]["profile_probe"] is None
    assert entry["run"]["profile_selection_tier"] is None


def test_the_donor_gate_keys_survive_a_run_with_no_json_at_all(tmp_path: Path) -> None:
    """``stdout`` is None on a run that produced no parseable payload."""
    run = CascadeRun(
        exit_code=1,
        wall_seconds=1.0,
        from_cache=False,
        isf_path=None,
        stdout=None,
        stderr_tail="",
    )
    entry = measure_image(_ungrounded(tmp_path), run, hash_dumps=False)
    assert entry["run"]["profile_probe"] is None
    assert entry["run"]["profile_selection_tier"] is None


def test_a_refused_donor_shows_as_a_probe_without_a_tier(tmp_path: Path) -> None:
    """The asymmetry is the signal.

    The cascade stamps the probe verdict on every gate outcome but stamps the
    tier only when a donor is accepted, so a non-null probe beside a null tier
    is how a refusal reads in the artifact.
    """
    refused = {
        "accepted": False,
        "anchor": None,
        "init_task_phys": None,
        "checks": [{"name": "comm", "outcome": "fail", "detail": "read garbage"}],
    }
    run = _with_metadata({"profile_probe": refused, "profile_refused": True})
    entry = measure_image(_ungrounded(tmp_path), run, hash_dumps=False)
    assert entry["run"]["profile_probe"] == refused
    assert entry["run"]["profile_selection_tier"] is None


def test_the_rung_ladder_and_the_oracle_exclusion_name_the_same_tiers() -> None:
    """`RUNGS` and `pipeline.ADOPTED_SYMBOL_KEYS` must not drift apart.

    The two tables encode the same ``(metadata key, symbols field)`` pairs
    independently -- one to publish a rung on the ladder, the other to subtract
    a tier's own contribution before the tier above scores itself -- and either
    direction of drift fails silently rather than loudly.

    A tier present in `RUNGS` but absent from ``ADOPTED_SYMBOL_KEYS`` leaks its
    names back into the verification oracle, so the tier above reads its
    predecessor's answer out of the shared symbol dict and grades itself
    `exact` against it.  The reverse makes a tier vanish from the published
    ladder while still being subtracted, so its work is credited to nobody.
    Equality is therefore the property, and the subset direction is asserted
    separately because it is the one that corrupts a published number.
    """
    ladder_pairs = {
        (rung.metadata_key, rung.symbols_field)
        for rung in RUNGS
        if rung.symbols_field and rung.symbols_field != "*"
    }
    adopted_pairs = set(ADOPTED_SYMBOL_KEYS)

    assert adopted_pairs <= ladder_pairs
    assert ladder_pairs == adopted_pairs


# ---------------------------------------------------------------------------
# A refused oracle suppresses the verdict
# ---------------------------------------------------------------------------

#: Per-symbol offsets that no single translation can reconcile with `MAP_TEXT`.
#: The same numbers `test_a_sibling_build_oracle_is_refused_rather_than_scored`
#: uses: five shared names spread over five difference classes, which is what a
#: sibling build of one kernel version looks like from the outside.
_UNRELATABLE = {
    "_stext": 0xC0100000,
    "sched_init": 0xC0100010 + 0x6C,
    "init_task": 0xC0300000 + 0x3F0,
    "init_mm": 0xC0300100 + 0xDC,
    "never_recovered": 0xC0300200 + 0x218,
}

#: The addresses `MAP_TEXT` itself states, so the oracle is usable and the
#: positive control gets a verdict.  One name is enough: the property under
#: test is that a verdict exists at all, not how large it is.
_RELATABLE = {"_stext": 0xC0100000}

#: `MAP_TEXT` restated as an ISF symbol table.  The paired-ISF leg needs its
#: ground truth in that shape, and reusing the map's own addresses keeps the
#: two legs comparing the same reconstruction against the same kernel.
_MAP_AS_ISF = {
    name: {"address": address}
    for name, address in {
        "VDSO32_PRELINK": 0x0,
        "_stext": 0xC0100000,
        "sched_init": 0xC0100010,
        "init_task": 0xC0300000,
        "init_mm": 0xC0300100,
        "never_recovered": 0xC0300200,
    }.items()
}


def _minimal_isf(symbols: dict[str, Any]) -> dict[str, Any]:
    """The five ISF sections `compare_isfs` reads, carrying only *symbols*."""
    return {
        "symbols": symbols,
        "user_types": {},
        "base_types": {},
        "enums": {},
        "metadata": {},
    }


def _written_isf(tmp_path: Path, name: str, symbols: dict[str, Any]) -> Path:
    """An on-disk ISF, because both branches read files before the guard."""
    path = tmp_path / name
    path.write_text(json.dumps(_minimal_isf(symbols)), encoding="utf-8")
    return path


def _scored(
    tmp_path: Path,
    kind: str,
    pak_symbols: dict[str, int],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, bool] | None]:
    """Run `_score_against_ground_truth` over one ground-truth *kind*.

    The run always carries an ``isf_path`` and is never a fossil, so the two
    earlier "nothing to score" guards are passed and the oracle's own verdict
    is the only thing deciding the outcome.
    """
    from ground_truth_harness import _score_against_ground_truth

    if kind == "system_map":
        gt_path = tmp_path / "System.map-test"
        gt_path.write_text(MAP_TEXT, encoding="utf-8")
    else:
        # The same six symbols `MAP_TEXT` states, as a paired dwarf2json ISF,
        # so both legs are scored against one ground truth stated two ways.
        gt_path = _written_isf(tmp_path, "gt.isf.json", _MAP_AS_ISF)
    image = CorpusImage(
        image_id=f"refusal-{kind}",
        description="synthetic",
        dump_path=tmp_path / "dump.raw",
        ground_truth_kind=kind,  # type: ignore[arg-type]
        ground_truth_path=gt_path,
    )
    run = CascadeRun(
        0, 1.0, True, _written_isf(tmp_path, "pak.isf.json", _symbols(**pak_symbols)),
        {}, "",
    )
    return _score_against_ground_truth(image, _symbols(**pak_symbols), run)


def test_a_refused_system_map_oracle_suppresses_the_verdict(tmp_path: Path) -> None:
    """A refused oracle must not produce a quotable per-symbol verdict.

    The build-identity gate withholds the symbol *column* when no single
    translation relates the two tables.  The verdict is the other half of the
    same measurement: `symbol_verdict` grades every emitted symbol against the
    very addresses the gate has just declared unrelatable, and those booleans
    feed `build_rung_reports`, where they become a per-rung "this tier was
    right" claim on the published ladder.  Letting the verdict through while
    the column is withheld would put an unmeasurable oracle's opinion into the
    paper under a rung's name, with the refusal recorded one column away and
    nowhere near the number a reader would quote.  So the verdict is None.
    """
    symbols, _types, verdict = _scored(tmp_path, "system_map", _UNRELATABLE)

    assert symbols["measured"] is False
    assert "no single translation" in symbols["reason"]
    assert verdict is None


def test_a_refused_paired_isf_oracle_suppresses_the_verdict(tmp_path: Path) -> None:
    """The same suppression on the paired-ISF leg, which scores independently.

    The two ground-truth kinds reach `symbol_verdict` through different calls
    -- ``gt.addresses_by_name`` on a ``System.map``, `accepted_addresses` on a
    paired ISF -- so a gate installed on one says nothing about the other.  A
    dwarf2json ISF from a sibling build is exactly the pairing that looks
    healthy (same names, same count, plausible addresses) and is not, which is
    why this leg is pinned separately rather than argued from the first.
    """
    symbols, types, verdict = _scored(tmp_path, "paired_isf", _UNRELATABLE)

    assert symbols["measured"] is False
    assert "no single translation" in symbols["reason"]
    assert verdict is None
    # The type column is a separate measurement and is not suppressed with it:
    # type layout agreement does not depend on the two sides sharing a frame.
    assert types["measured"] is True


def test_a_usable_system_map_oracle_still_yields_a_verdict(tmp_path: Path) -> None:
    """The positive control: suppression must be the refusal, not the default.

    Without this, a gate that returned None unconditionally would pass both
    tests above and silently blank the ladder on every row in the corpus.
    """
    symbols, _types, verdict = _scored(tmp_path, "system_map", _RELATABLE)

    assert symbols["measured"] is True
    assert verdict == {"_stext": True}


def test_a_usable_paired_isf_oracle_still_yields_a_verdict(tmp_path: Path) -> None:
    """The same positive control on the paired-ISF leg."""
    symbols, _types, verdict = _scored(tmp_path, "paired_isf", _RELATABLE)

    assert symbols["measured"] is True
    assert verdict == {"_stext": True}
