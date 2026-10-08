"""Unit tests for the pure comparison core of `experiments/nonregression_guard.py`.

Each case is a minimal synthetic baseline/candidate pair whose correct verdict
is known by construction, so the per-class criteria (identical, additions_only,
declines), the metadata allowlist and the timing tolerance are pinned without
running an extraction.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import nonregression_guard as g
import pytest


def _isf(**symbols: int) -> dict[str, Any]:
    return {
        "metadata": {"format": "6.2.0", "producer": {"datetime": "T0", "version": "1"}},
        "symbols": {n: {"address": a, "type": {"kind": "base", "name": "void"}}
                    for n, a in symbols.items()},
        "user_types": {"task_struct": {"kind": "struct", "size": 8, "fields": {}}},
        "base_types": {"int": {"kind": "int", "size": 4, "signed": True, "endian": "little"}},
        "enums": {},
    }


def _run(exit_code: int = 0, median: float = 10.0, **extra: Any) -> dict[str, Any]:
    return {"expectation": extra.pop("expectation", "identical"), "exit_code": exit_code,
            "median_wall_seconds": median, "payload": extra.pop("payload", {}), **extra}


# --- parse_dumps_file / dump_stem --------------------------------------------


def test_parse_dumps_file_skips_comments_and_keeps_spaces_in_paths() -> None:
    text = "# c\n\nidentical\t/a b/x.lime\ndeclines\t/m/mem.raw\n"
    entries = g.parse_dumps_file(text)
    assert [(e.expectation, str(e.path)) for e in entries] == [
        ("identical", "/a b/x.lime"), ("declines", "/m/mem.raw")]
    assert entries[0].stem == "x"


def test_parse_dumps_file_rejects_unknown_class() -> None:
    with pytest.raises(ValueError, match="line 1"):
        g.parse_dumps_file("same\t/x.lime\n")


def test_dump_stem_strips_only_container_suffix() -> None:
    assert g.dump_stem(Path("fedora-41_6.11.4-301.fc41.x86_64.lime")) == \
        "fedora-41_6.11.4-301.fc41.x86_64"


# --- metadata allowlist --------------------------------------------------------


@pytest.mark.parametrize("path", [
    "producer.datetime", "producer.pakunoda.version",
    "producer.pakunoda.symbol_provenance", "producer.pakunoda.refusals.x",
    "synthesized_symbols", "stage_timings.total",
])
def test_volatile_paths_are_allowlisted(path: str) -> None:
    assert g.is_volatile_metadata_path(path)


def test_ordinary_paths_are_not_allowlisted() -> None:
    assert not g.is_volatile_metadata_path("producer.pakunoda.kaslr_shift")


def test_diff_metadata_reports_ignored_keys_and_real_changes() -> None:
    base = {"producer": {"datetime": "T0", "pakunoda": {"kaslr_shift": "0x1"}}}
    cand = {"producer": {"datetime": "T1", "pakunoda": {"kaslr_shift": "0x2", "new": 1}}}
    diff = g.diff_metadata(base, cand)
    assert diff.changed == ["producer.pakunoda.kaslr_shift"]
    assert diff.added == ["producer.pakunoda.new"]
    assert ("producer.datetime", True) in diff.ignored


# --- ISF diff and per-class criteria -----------------------------------------


def test_identical_isfs_have_no_diff_and_no_failures() -> None:
    a = _isf(init_task=1)
    b = copy.deepcopy(a)
    b["metadata"]["producer"]["datetime"] = "T9"
    diff = g.diff_isf(a, b)
    assert diff.symbols.count == diff.type_diff_count == diff.metadata.count == 0
    assert g.isf_failures(diff, "identical") == []


def test_added_symbol_fails_identical_but_passes_additions_only() -> None:
    diff = g.diff_isf(_isf(init_task=1), _isf(init_task=1, modules=2))
    assert diff.symbols.added == ["modules"]
    assert g.isf_failures(diff, "identical")
    assert g.isf_failures(diff, "additions_only") == []


@pytest.mark.parametrize("expectation", ["identical", "additions_only"])
def test_removed_or_moved_symbol_fails_every_class(expectation: str) -> None:
    moved = g.diff_isf(_isf(init_task=1), _isf(init_task=2))
    removed = g.diff_isf(_isf(init_task=1, modules=2), _isf(init_task=1))
    assert moved.symbols.changed == ["init_task"]
    assert g.isf_failures(moved, expectation)
    assert g.isf_failures(removed, expectation)


def test_symbol_type_change_counts_as_changed() -> None:
    b = _isf(init_task=1)
    b["symbols"]["init_task"]["type"] = {"kind": "struct", "name": "task_struct"}
    assert g.diff_isf(_isf(init_task=1), b).symbols.changed == ["init_task"]


def test_changed_type_fails_additions_only() -> None:
    b = _isf(init_task=1)
    b["user_types"]["task_struct"]["size"] = 16
    diff = g.diff_isf(_isf(init_task=1), b)
    assert diff.types["user_types"].changed == ["task_struct"]
    assert g.isf_failures(diff, "additions_only") == ["types removed or changed"]


# --- declines / timing / compare_results ---------------------------------------


def test_declines_requires_same_nonzero_exit_and_no_isf() -> None:
    assert g.declines_failures(2, 2, cand_has_isf=False) == []
    assert g.declines_failures(2, 0, cand_has_isf=True)
    assert g.declines_failures(2, 3, cand_has_isf=False)


@pytest.mark.parametrize(("base", "cand", "ok"), [
    (10.0, 10.29, True), (10.0, 10.51, False), (100.0, 103.0, True), (100.0, 103.1, False),
])
def test_timing_tolerance_is_max_of_three_percent_and_half_second(
    base: float, cand: float, ok: bool
) -> None:
    assert g.timing_passes(base, cand) is ok


def test_compare_results_passes_identical_pair() -> None:
    isf = _isf(init_task=1)
    verdict = g.compare_results("d", _run(), _run(median=10.2), isf, copy.deepcopy(isf))
    assert verdict.failures == []


def test_compare_results_flags_payload_metadata_and_vol3_row_drop() -> None:
    base = _run(payload={"warnings": ["a"]}, vol3={"rows": 100})
    cand = _run(payload={"warnings": ["b"]}, vol3={"rows": 99})
    isf = _isf(init_task=1)
    verdict = g.compare_results("d", base, cand, isf, copy.deepcopy(isf))
    assert any("run-payload" in f for f in verdict.failures)
    assert any("pslist" in f for f in verdict.failures)


def test_count_rows_parses_vol3_json_renderer_output() -> None:
    assert g.count_rows('[{"PID": 1}, {"PID": 2}]') == 2
    assert g.count_rows("not json") is None


# --- run payload tolerance ------------------------------------------------------


def test_payload_growth_and_new_warnings_pass_additions_only_but_fail_identical() -> None:
    base = {"symbol_count": 10, "warnings": ["missing x"], "errors": []}
    cand = {"symbol_count": 11, "warnings": ["refused y"], "errors": []}
    fails, notes = g.payload_failures(base, cand, "additions_only")
    assert fails == []
    assert "run-payload warnings: + refused y" in notes
    assert g.payload_failures(base, cand, "identical")[0]


def test_payload_shrink_or_new_error_fails_additions_only() -> None:
    base = {"symbol_count": 10, "errors": []}
    assert g.payload_failures(base, {"symbol_count": 9, "errors": []}, "additions_only")[0]
    assert g.payload_failures(base, {"symbol_count": 10, "errors": ["e"]}, "additions_only")[0]
