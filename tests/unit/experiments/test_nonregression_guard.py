"""Unit tests for the pure comparison core of `experiments/nonregression_guard.py`.

Each case is a minimal synthetic baseline/candidate pair whose correct verdict
is known by construction, so the per-class criteria (identical, additions_only,
declines), the metadata allowlist and the timing tolerance are pinned without
running an extraction.
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
from typing import Any

import nonregression_guard as g
import pytest


def _isf(**symbols: int) -> dict[str, Any]:
    return {
        "metadata": {"format": "6.2.0", "producer": {"datetime": "T0", "version": "1"}},
        "symbols": {
            n: {"address": a, "type": {"kind": "base", "name": "void"}} for n, a in symbols.items()
        },
        "user_types": {"task_struct": {"kind": "struct", "size": 8, "fields": {}}},
        "base_types": {"int": {"kind": "int", "size": 4, "signed": True, "endian": "little"}},
        "enums": {},
    }


def _run(exit_code: int = 0, median: float = 10.0, **extra: Any) -> dict[str, Any]:
    return {
        "expectation": extra.pop("expectation", "identical"),
        "exit_code": exit_code,
        "median_wall_seconds": median,
        "payload": extra.pop("payload", {}),
        **extra,
    }


# --- parse_dumps_file / dump_stem --------------------------------------------


def test_parse_dumps_file_skips_comments_and_keeps_spaces_in_paths() -> None:
    text = "# c\n\nidentical\t/a b/x.lime\ndeclines\t/m/mem.raw\n"
    entries = g.parse_dumps_file(text)
    assert [(e.expectation, str(e.path)) for e in entries] == [
        ("identical", "/a b/x.lime"),
        ("declines", "/m/mem.raw"),
    ]
    assert entries[0].stem == "x"


def test_parse_dumps_file_rejects_unknown_class() -> None:
    with pytest.raises(ValueError, match="line 1"):
        g.parse_dumps_file("same\t/x.lime\n")


def test_dump_stem_strips_only_container_suffix() -> None:
    assert (
        g.dump_stem(Path("fedora-41_6.11.4-301.fc41.x86_64.lime"))
        == "fedora-41_6.11.4-301.fc41.x86_64"
    )


# --- metadata allowlist --------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "producer.datetime",
        "producer.pakunoda.version",
        "producer.pakunoda.symbol_provenance",
        "producer.pakunoda.refusals.x",
        "synthesized_symbols",
        "stage_timings.total",
    ],
)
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


@pytest.mark.parametrize(
    ("base", "cand", "ok"),
    [
        (10.0, 10.29, True),
        (10.0, 10.51, False),
        (100.0, 103.0, True),
        (100.0, 103.1, False),
    ],
)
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


# --- run payload tolerance: hardware anchor removal -------------------------------

_ANCHOR = {
    "text_base": 0xFFFFFFFF81000000,
    "text_base_phys": 0x1000000,
    "kaslr_slide": 0x2000000,
    "confidence": 0.9,
    "provenance": "idt",
}


def _anchor_payload(kaslr_shift: int = 0x1E000000, anchor: bool = True) -> dict[str, Any]:
    metadata: dict[str, Any] = {"kaslr_shift": kaslr_shift}
    if anchor:
        metadata["hardware_anchor"] = dict(_ANCHOR)
    return {"symbol_count": 10, "metadata": metadata}


@pytest.mark.parametrize("expectation", ["identical", "additions_only"])
def test_anchor_removal_tolerated_when_idt_table_and_slide_hold(expectation: str) -> None:
    fails, _ = g.payload_failures(
        _anchor_payload(),
        _anchor_payload(anchor=False),
        expectation,
        _isf(idt_table=0x100),
        _isf(idt_table=0x100),
    )
    assert fails == []


def test_anchor_removal_fails_when_idt_table_moved() -> None:
    fails, _ = g.payload_failures(
        _anchor_payload(),
        _anchor_payload(anchor=False),
        "identical",
        _isf(idt_table=0x100),
        _isf(idt_table=0x200),
    )
    assert any("metadata.hardware_anchor.text_base" in f for f in fails)


def test_anchor_removal_fails_when_idt_table_missing() -> None:
    fails, _ = g.payload_failures(
        _anchor_payload(),
        _anchor_payload(anchor=False),
        "identical",
        _isf(idt_table=0x100),
        _isf(init_task=1),
    )
    assert fails


def test_anchor_removal_fails_when_kaslr_shift_changed() -> None:
    fails, _ = g.payload_failures(
        _anchor_payload(),
        _anchor_payload(0x2E000000, anchor=False),
        "identical",
        _isf(idt_table=0x100),
        _isf(idt_table=0x100),
    )
    assert any("metadata.kaslr_shift" in f for f in fails)
    assert any("metadata.hardware_anchor" in f for f in fails)


def test_anchor_value_change_still_fails() -> None:
    cand = _anchor_payload()
    cand["metadata"]["hardware_anchor"]["text_base"] += 0x1000
    fails, _ = g.payload_failures(
        _anchor_payload(), cand, "additions_only", _isf(idt_table=0x100), _isf(idt_table=0x100)
    )
    assert fails == [
        "run-payload metadata diff outside allowlist: metadata.hardware_anchor.text_base"
    ]


def test_anchor_removal_without_isfs_fails() -> None:
    assert g.payload_failures(_anchor_payload(), _anchor_payload(anchor=False), "identical")[0]


# --- run payload tolerance: removed "was withheld" warnings -----------------------

_WITHHELD = (
    "'tk_core' was withheld, not merely absent: only one of its 3 independent "
    "derivations answered (0x10), and one reading is not a recovery -- nothing "
    "here could contradict a wrong BTF offset or a stale pointer. "
)


def _warned(*warnings: str) -> dict[str, Any]:
    return {"symbol_count": 10, "warnings": list(warnings)}


def test_withheld_symbol_parses_the_quoted_name() -> None:
    assert g.withheld_symbol(_WITHHELD) == "tk_core"
    assert g.withheld_symbol("note: 'tk_core' was withheld, not merely absent") is None
    assert g.withheld_symbol("'tk_core' was not recovered") is None


@pytest.mark.parametrize("base_isf", [_isf(tk_core=0x10), _isf(init_task=1)])
def test_removed_withheld_warning_tolerated_when_candidate_emits_symbol(
    base_isf: dict[str, Any],
) -> None:
    fails, _ = g.payload_failures(
        _warned(_WITHHELD, "other"), _warned("other"), "identical", base_isf, _isf(tk_core=0x10)
    )
    assert fails == []


def test_removed_withheld_warning_fails_when_address_moved() -> None:
    fails, _ = g.payload_failures(
        _warned(_WITHHELD), _warned(), "identical", _isf(tk_core=0x10), _isf(tk_core=0x20)
    )
    assert fails == ["run-payload metadata diff outside allowlist: warnings"]


def test_removed_withheld_warning_fails_when_candidate_lacks_symbol() -> None:
    fails, _ = g.payload_failures(
        _warned(_WITHHELD), _warned(), "identical", _isf(tk_core=0x10), _isf(init_task=1)
    )
    assert fails


def test_removed_withheld_warning_with_added_warning_fails_identical() -> None:
    fails, _ = g.payload_failures(
        _warned(_WITHHELD), _warned("new"), "identical", _isf(tk_core=0x10), _isf(tk_core=0x10)
    )
    assert fails


def test_removed_non_withheld_warning_fails_identical() -> None:
    fails, _ = g.payload_failures(
        _warned("'tk_core' was not recovered"),
        _warned(),
        "identical",
        _isf(tk_core=0x10),
        _isf(tk_core=0x10),
    )
    assert fails


def test_compare_results_threads_isfs_into_payload_tolerance() -> None:
    base = _run(payload=_warned(_WITHHELD))
    cand = _run(payload=_warned())
    isf = _isf(tk_core=0x10)
    assert g.compare_results("d", base, cand, isf, copy.deepcopy(isf)).failures == []


# --- compare: provenance refusal ------------------------------------------------


def _write_run(work: Path, label_dir: str, stem: str, **fields: Any) -> None:
    run = {
        "label": label_dir,
        "pythonpath": f"/{label_dir}/src",
        "dump": f"/d/{stem}.lime",
        "expectation": "identical",
        "exit_code": 0,
        "median_wall_seconds": 10.0,
        "payload": {},
        "repeats": [],
        **fields,
    }
    out = work / label_dir / stem
    out.mkdir(parents=True)
    (out / "run.json").write_text(json.dumps(run), encoding="utf-8")


def _compare(work: Path) -> int:
    return g.main(["compare", "--work-dir", str(work)])


def test_compare_passes_honest_pair(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_run(tmp_path, "baseline", "x")
    _write_run(tmp_path, "candidate", "x")
    assert _compare(tmp_path) == 0
    assert "RESULT: PASS" in capsys.readouterr().out


def test_compare_refuses_baseline_labelled_candidate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_run(tmp_path, "baseline", "x", label="candidate", pythonpath="/old/src")
    _write_run(tmp_path, "candidate", "x")
    assert _compare(tmp_path) == 2
    out = capsys.readouterr().out
    assert "baseline/x/run.json has label 'candidate', expected 'baseline'" in out
    assert "RESULT:" not in out


def test_compare_refuses_candidate_labelled_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_run(tmp_path, "baseline", "x")
    _write_run(tmp_path, "candidate", "x", label="baseline", pythonpath="/new/src")
    assert _compare(tmp_path) == 2
    assert "RESULT:" not in capsys.readouterr().out


def test_compare_refuses_pair_sharing_one_pythonpath(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_run(tmp_path, "baseline", "x", pythonpath="/repo/src")
    _write_run(tmp_path, "candidate", "x", pythonpath="/repo/src")
    assert _compare(tmp_path) == 2
    out = capsys.readouterr().out
    assert "x: baseline and candidate share pythonpath '/repo/src'" in out
    assert "RESULT:" not in out


# --- compare: per-stage timing diff ---------------------------------------------


def _timed(*stage_maps: dict[str, float]) -> dict[str, Any]:
    return {"repeats": [{"timings": m} for m in stage_maps]}


def test_stage_timing_diff_uses_medians_and_sorts_by_absolute_delta() -> None:
    base = _timed(
        {"btf": 1.0, "kallsyms": 5.0, "banner": 0.2},
        {"btf": 3.0, "kallsyms": 6.0, "banner": 0.2},
        {"btf": 2.0, "kallsyms": 7.0, "banner": 0.2},
    )
    cand = _timed(
        {"btf": 2.0, "kallsyms": 4.0, "isf": 0.5},
        {"btf": 2.5, "kallsyms": 4.0, "isf": 0.5},
        {"btf": 2.0, "kallsyms": 4.0, "isf": 0.5},
    )
    assert g.stage_timing_diff(base, cand) == [
        ("kallsyms", 6.0, 4.0, -2.0),
        ("isf", None, 0.5, 0.5),
        ("banner", 0.2, None, -0.2),
        ("btf", 2.0, 2.0, 0.0),
    ]
    assert g.stage_timing_diff(base, cand, top_n=1) == [("kallsyms", 6.0, 4.0, -2.0)]


def test_format_stage_diff_prints_base_cand_and_signed_delta() -> None:
    text = g.format_stage_diff("x", [("kallsyms", 6.0, 4.0, -2.0), ("isf", None, 0.5, 0.5)])
    assert text.splitlines() == [
        "-- x: per-stage median seconds base -> cand (delta)",
        "   kallsyms                             6.000 ->     4.000 (-2.000)",
        "   isf                                      - ->     0.500 (+0.500)",
    ]


def test_compare_prints_stage_diff_for_each_dump(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_run(tmp_path, "baseline", "x", repeats=[{"timings": {"kallsyms": 3.0}}])
    _write_run(tmp_path, "candidate", "x", repeats=[{"timings": {"kallsyms": 1.25}}])
    assert _compare(tmp_path) == 0
    out = capsys.readouterr().out
    assert "-- x: per-stage median seconds base -> cand (delta)" in out
    assert "   kallsyms                             3.000 ->     1.250 (-1.750)" in out


# --- run-pair ----------------------------------------------------------------------


def _pair_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, int]]:
    """Two dumps, run-pair plumbing stubbed; returns the recorded repeat calls."""
    dumps = [tmp_path / "a.lime", tmp_path / "b.lime"]
    for d in dumps:
        d.write_bytes(b"EMiL")
    (tmp_path / "dumps.txt").write_text(
        "".join(f"identical\t{d}\n" for d in dumps), encoding="utf-8"
    )
    calls: list[tuple[str, str, int]] = []

    def fake_repeat(entry: Any, args: Any, index: int, series: Any) -> None:
        calls.append((args.label, entry.stem, index))
        series.repeats.append({"repeat": index, "wall_seconds": 1.0, "exit_code": 0, "timings": {}})
        series.digests.append("d")

    monkeypatch.setattr(g, "execute_repeat", fake_repeat)
    monkeypatch.setattr(
        g, "resolve_pakunoda", lambda p: {"file": f"{p}/pakunoda/__init__.py", "version": "v"}
    )
    return calls


def _run_pair(tmp_path: Path, *extra: str) -> int:
    return g.main(
        [
            "run-pair",
            "--baseline-pythonpath",
            "/base/src",
            "--candidate-pythonpath",
            "/cand/src",
            "--dumps-file",
            str(tmp_path / "dumps.txt"),
            "--work-dir",
            str(tmp_path / "w"),
            "--repeats",
            "2",
            "--no-warm-page-cache",
            *extra,
        ]
    )


def test_run_pair_interleaves_baseline_and_candidate_per_repeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _pair_setup(tmp_path, monkeypatch)
    assert _run_pair(tmp_path) == 0
    assert calls == [
        ("baseline", "a", 0),
        ("candidate", "a", 0),
        ("baseline", "a", 1),
        ("candidate", "a", 1),
        ("baseline", "b", 0),
        ("candidate", "b", 0),
        ("baseline", "b", 1),
        ("candidate", "b", 1),
    ]


def test_run_pair_writes_labelled_interleaved_run_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pair_setup(tmp_path, monkeypatch)
    assert _run_pair(tmp_path, "--only", "a") == 0
    base = json.loads((tmp_path / "w/baseline/a/run.json").read_text(encoding="utf-8"))
    cand = json.loads((tmp_path / "w/candidate/a/run.json").read_text(encoding="utf-8"))
    assert (base["label"], base["pythonpath"], base["interleaved"]) == (
        "baseline",
        "/base/src",
        True,
    )
    assert (cand["label"], cand["pythonpath"], cand["interleaved"]) == (
        "candidate",
        "/cand/src",
        True,
    )
    assert [r["repeat"] for r in cand["repeats"]] == [0, 1]
    assert not (tmp_path / "w/baseline/b").exists()


def test_run_pair_refuses_identical_pythonpaths(tmp_path: Path) -> None:
    assert (
        g.main(
            [
                "run-pair",
                "--baseline-pythonpath",
                "/x",
                "--candidate-pythonpath",
                "/x",
                "--dumps-file",
                str(tmp_path / "d.txt"),
                "--work-dir",
                str(tmp_path),
            ]
        )
        == 2
    )


# --- label_dir / compare_dump / shared Vol3 helpers ----------------------------------


def test_label_dir_is_pure_and_label_out_dir_creates_it(tmp_path: Path) -> None:
    entry = g.DumpEntry("identical", tmp_path / "x.lime")
    args = argparse.Namespace(work_dir=tmp_path / "w", label="baseline")
    expected = tmp_path / "w" / "baseline" / entry.stem
    assert g.label_dir(entry, args) == expected
    assert not expected.exists()
    assert g.label_out_dir(entry, args) == expected
    assert expected.is_dir()


def test_compare_dump_uses_the_loaded_runs_and_skips_a_missing_candidate(
    tmp_path: Path,
) -> None:
    assert g.compare_dump(tmp_path, "x", _run(), None) is None
    verdict = g.compare_dump(tmp_path, "x", _run(), _run())
    assert verdict is not None and verdict.failures == []


def test_run_parser_defaults_interleaved_to_false() -> None:
    args = g.build_parser().parse_args(
        ["run", "--label", "baseline", "--pythonpath", "/p", "--dumps-file", "d", "--work-dir", "w"]
    )
    assert args.interleaved is False


def test_vol3_command_picks_location_from_container(tmp_path: Path) -> None:
    raw = tmp_path / "m.raw"
    raw.write_bytes(b"\x00" * 4)
    cmd = g.vol3_command(g.VOL3_BY_ARCH["x86_64"], tmp_path, tmp_path, raw)
    assert cmd[cmd.index("--single-location") + 1] == f"file://{raw}"
    assert g.dump_container(raw) == "raw"
