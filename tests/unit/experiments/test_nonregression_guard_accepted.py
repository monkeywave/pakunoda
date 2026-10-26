"""R235: ``compare --accepted`` in `experiments/nonregression_guard.py`.

An accepted-diff entry pins, per dump stem, exactly the differences an owner
reviewed against an older baseline (f4d5754 for the debian-12 arm64 R234/R231
moves).  Each case is a minimal baseline/candidate pair shaped like the real
guard run: the positive case must pass, and every unpinned or mispinned
difference must still fail.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import nonregression_guard as g
import pytest

from tests.unit.experiments.test_nonregression_guard import _isf, _run, _write_run

REPO_ROOT = Path(__file__).resolve().parents[3]
DEB12 = "debian-12_6.1.0-28-arm64"
NOKALL = "ubuntu-22.04_6.1.128-pakunoda-nokallsyms"
PERCPU_BASE = 0xFFFF8000094B8000
EFI = 0xFFFF800009814000
KSYMTAB_WARNING = (
    "__ksymtab rejected: no __ksymtab array found before strings blob "
    "(need >= 8 consecutive entries)"
)
REFUSED = "'modules' was withheld, not merely absent: 1684 carved 'struct module' ..."


def _deb12_entry(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "reason": "R234/R231",
        "symbols_added": {"efi": hex(EFI)},
        "symbols_changed": {"cpu_number": hex(PERCPU_BASE + 0x8)},
        "metadata_paths": [
            "metadata.ksymtab_adopted.",
            "metadata.btf_percpu_adopted.symbols",
            "metadata.pre_merge_tier_supplied",
            "metadata.percpu_symbol_frame.",
        ],
        "warnings_removed": ["__ksymtab rejected"],
        "timing_allowance_s": 10.0,
    }
    return {**entry, **overrides}


def _accepted(**overrides: Any) -> g.AcceptedDiff:
    return g.parse_accepted_entry(DEB12, _deb12_entry(**overrides))


def _deb12_isfs() -> tuple[dict[str, Any], dict[str, Any]]:
    base = _isf(init_task=0x1000, cpu_number=0x8)
    cand = _isf(init_task=0x1000, cpu_number=PERCPU_BASE + 0x8, efi=EFI)
    return base, cand


def _deb12_payloads() -> tuple[dict[str, Any], dict[str, Any]]:
    base = {
        "symbol_count": 3,
        "warnings": [KSYMTAB_WARNING, "other"],
        "errors": [],
        "metadata": {
            "btf_percpu_adopted": {"symbols": ["cpu_number"]},
            "pre_merge_tier_supplied": [],
        },
    }
    cand = {
        "symbol_count": 4,
        "warnings": ["other"],
        "errors": [],
        "metadata": {
            "btf_percpu_adopted": {"symbols": []},
            "ksymtab_adopted": {
                "entry_count": 9561,
                "layout": "prel32_v3",
                "symbols": ["efi"],
                "percpu_symbols": ["x"],
            },
            "pre_merge_tier_supplied": ["init_net"],
            "percpu_symbol_frame": {
                "base": hex(PERCPU_BASE),
                "convention": "link-va",
                "witnesses": 22,
            },
        },
    }
    return base, cand


def _deb12_verdict(
    accepted: g.AcceptedDiff | None,
    *,
    cand_median: float = 50.0,
    edit_cand: Any = None,
) -> g.DumpVerdict:
    base_isf, cand_isf = _deb12_isfs()
    base_pl, cand_pl = _deb12_payloads()
    if edit_cand is not None:
        edit_cand(cand_isf, cand_pl)
    return g.compare_results(
        DEB12,
        _run(median=40.0, payload=base_pl),
        _run(median=cand_median, payload=cand_pl),
        base_isf,
        cand_isf,
        accepted,
    )


# --- the positive case ------------------------------------------------------------


def test_deb12_pinned_changes_pass_and_keep_the_class() -> None:
    verdict = _deb12_verdict(_accepted())
    assert verdict.failures == []
    assert verdict.expectation == "identical"
    assert verdict.class_label == "identical+accepted"
    assert "accepted diff applied: R234/R231" in verdict.notes


def test_same_pair_without_an_entry_fails_as_today() -> None:
    fails = _deb12_verdict(None).failures
    assert "1 symbols changed" in fails
    assert "1 symbols added (class 'identical')" in fails
    assert any("timing regression" in f for f in fails)
    assert _deb12_verdict(None).class_label == "identical"


# --- symbols ----------------------------------------------------------------------------


def _set_symbol(name: str, address: int) -> Any:
    def edit(cand_isf: dict[str, Any], _payload: dict[str, Any]) -> None:
        cand_isf["symbols"][name] = _isf(**{name: address})["symbols"][name]

    return edit


def test_unlisted_changed_symbol_fails() -> None:
    verdict = _deb12_verdict(_accepted(), edit_cand=_set_symbol("init_task", 0x2000))
    assert "1 symbols changed" in verdict.failures


def test_listed_symbol_at_wrong_address_fails() -> None:
    verdict = _deb12_verdict(_accepted(), edit_cand=_set_symbol("cpu_number", PERCPU_BASE))
    assert "1 symbols changed" in verdict.failures
    assert any("does not match its pin" in n for n in verdict.notes)


def test_listed_added_symbol_at_wrong_address_fails() -> None:
    verdict = _deb12_verdict(_accepted(), edit_cand=_set_symbol("efi", EFI + 8))
    assert "1 symbols added (class 'identical')" in verdict.failures


def test_listed_changed_symbol_with_new_type_fails() -> None:
    def edit(cand_isf: dict[str, Any], _payload: dict[str, Any]) -> None:
        cand_isf["symbols"]["cpu_number"]["type"] = {"kind": "base", "name": "int"}

    assert "1 symbols changed" in _deb12_verdict(_accepted(), edit_cand=edit).failures


def test_unlisted_added_symbol_fails_identical_row() -> None:
    fails = _deb12_verdict(_accepted(), edit_cand=_set_symbol("stray", 0x5)).failures
    assert "1 symbols added (class 'identical')" in fails


# --- run payload ------------------------------------------------------------------------


def test_unlisted_metadata_key_fails() -> None:
    def edit(_isf: dict[str, Any], payload: dict[str, Any]) -> None:
        payload["metadata"]["kaslr_shift"] = "0x1"

    fails = _deb12_verdict(_accepted(), edit_cand=edit).failures
    assert fails == ["run-payload metadata diff outside allowlist: metadata.kaslr_shift"]


def test_prefix_entry_needs_its_trailing_dot() -> None:
    prefix = "metadata.ksymtab_adopted."
    paths = _deb12_entry()["metadata_paths"]
    assert prefix in paths
    accepted = _accepted(metadata_paths=[p.removesuffix(".") if p == prefix else p for p in paths])
    fails = _deb12_verdict(accepted).failures
    assert "run-payload metadata diff outside allowlist: metadata.ksymtab_adopted.layout" in fails


def test_newly_added_warning_fails() -> None:
    def edit(_isf: dict[str, Any], payload: dict[str, Any]) -> None:
        payload["warnings"].append("brand new warning")

    fails = _deb12_verdict(_accepted(), edit_cand=edit).failures
    assert fails == ["run-payload metadata diff outside allowlist: warnings"]


def test_removed_warning_not_matching_fails() -> None:
    def edit(_isf: dict[str, Any], payload: dict[str, Any]) -> None:
        payload["warnings"] = []

    fails = _deb12_verdict(_accepted(), edit_cand=edit).failures
    assert fails == ["run-payload metadata diff outside allowlist: warnings"]


def test_mixed_withheld_and_accepted_warning_removals_pass() -> None:
    """A ``__ksymtab rejected`` and a resolved withheld warning removed in one run."""
    base_isf, cand_isf = _deb12_isfs()
    base_pl, cand_pl = _deb12_payloads()
    base_pl["warnings"].append("'efi' was withheld, not merely absent: no xref")
    runs = (_run(median=40.0, payload=base_pl), _run(median=50.0, payload=cand_pl))
    assert g.compare_results(DEB12, *runs, base_isf, cand_isf, _accepted()).failures == []
    without = g.compare_results(DEB12, *runs, base_isf, cand_isf).failures
    assert "run-payload metadata diff outside allowlist: warnings" in without


def test_symbol_count_delta_must_equal_pinned_additions_present() -> None:
    def edit(_isf: dict[str, Any], payload: dict[str, Any]) -> None:
        payload["symbol_count"] = 5

    fails = _deb12_verdict(_accepted(), edit_cand=edit).failures
    assert fails == ["run-payload metadata diff outside allowlist: symbol_count"]


# --- timing -----------------------------------------------------------------------------


def test_timing_allowance_extends_the_tolerance() -> None:
    assert g.timing_passes(40.0, 51.2, 10.0)
    assert not g.timing_passes(40.0, 51.3, 10.0)
    assert g.timing_passes(40.0, 41.2) and not g.timing_passes(40.0, 41.3)


def test_timing_above_tolerance_plus_allowance_fails() -> None:
    fails = _deb12_verdict(_accepted(), cand_median=51.3).failures
    assert fails == ["timing regression: median 40.00s -> 51.30s (beyond the accepted +10.0s)"]


# --- not observed, other stems, nokallsyms ---------------------------------------------------


def test_listed_but_absent_change_is_a_note_and_passes() -> None:
    accepted = _accepted(
        symbols_added={"efi": hex(EFI), "ghost": "0x10"},
        warnings_removed=["__ksymtab rejected", "never seen"],
    )
    verdict = _deb12_verdict(accepted)
    assert verdict.failures == []
    assert "accepted but not observed: symbols_added ghost" in verdict.notes
    assert "accepted but not observed: warnings_removed 'never seen'" in verdict.notes


def _nokall_runs(cand_meta: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    base = _run(
        expectation="additions_only", payload={"metadata": {"modules_symbol": {"refused": REFUSED}}}
    )
    cand = _run(expectation="additions_only", payload={"metadata": cand_meta})
    return base, cand


def _nokall_accepted() -> g.AcceptedDiff:
    return g.parse_accepted_entry(
        NOKALL,
        {
            "reason": "module sweep off on BTF branch",
            "metadata_removed": ["metadata.modules_symbol.refused"],
        },
    )


def test_nokallsyms_removed_refusal_passes() -> None:
    base, cand = _nokall_runs({})
    isf = _isf(init_task=1)
    verdict = g.compare_results(NOKALL, base, cand, isf, copy.deepcopy(isf), _nokall_accepted())
    assert verdict.failures == []
    assert verdict.class_label == "additions_only+accepted"
    assert g.compare_results(NOKALL, base, cand, isf, copy.deepcopy(isf)).failures


def test_metadata_removed_path_present_but_changed_fails() -> None:
    base, cand = _nokall_runs({"modules_symbol": {"refused": "something else"}})
    isf = _isf(init_task=1)
    verdict = g.compare_results(NOKALL, base, cand, isf, copy.deepcopy(isf), _nokall_accepted())
    assert verdict.failures == [
        "run-payload metadata diff outside allowlist: metadata.modules_symbol.refused"
    ]


# --- loader -----------------------------------------------------------------------------


def test_committed_accepted_file_loads_and_pins_thirty_symbols() -> None:
    accepted = g.load_accepted_file(REPO_ROOT / "experiments" / "nonregression_accepted.json")
    deb12 = accepted.rows[DEB12]
    assert accepted.baseline_commit == "f4d5754"
    assert (len(deb12.symbols_added), len(deb12.symbols_changed)) == (8, 22)
    assert all(a - PERCPU_BASE < 0x20000 for a in deb12.symbols_changed.values())
    assert accepted.rows[NOKALL].metadata_removed == ("metadata.modules_symbol.refused",)


def test_loader_rejects_unknown_entry_key() -> None:
    with pytest.raises(ValueError, match="unknown key"):
        g.parse_accepted_entry(DEB12, _deb12_entry(symbol_added={}))


def test_loader_rejects_unknown_top_level_key(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"baseline_commit": "x", "rows": {}, "extra": 1}))
    with pytest.raises(ValueError, match="unknown key"):
        g.load_accepted_file(path)


@pytest.mark.parametrize("address", ["0xzz", "efi", -1, True, 1.5, None])
def test_loader_rejects_bad_addresses(address: Any) -> None:
    with pytest.raises(ValueError, match="address"):
        g.parse_accepted_entry(DEB12, _deb12_entry(symbols_changed={"cpu_number": address}))


def test_loader_accepts_int_and_decimal_addresses() -> None:
    entry = g.parse_accepted_entry(DEB12, _deb12_entry(symbols_added={"a": 16, "b": "16"}))
    assert entry.symbols_added == {"a": 16, "b": 16}


def test_loader_requires_a_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        g.parse_accepted_entry(DEB12, {"metadata_paths": []})


# --- compare CLI --------------------------------------------------------------------------


def _compare(work: Path, *extra: str) -> int:
    return g.main(["compare", "--work-dir", str(work), *extra])


def _write_deb12_pair(work: Path) -> None:
    base_isf, cand_isf = _deb12_isfs()
    base_pl, cand_pl = _deb12_payloads()
    for label, isf, payload, median in (
        ("baseline", base_isf, base_pl, 40.0),
        ("candidate", cand_isf, cand_pl, 50.0),
    ):
        _write_run(work, label, DEB12, payload=payload, median_wall_seconds=median)
        (work / label / DEB12 / "isf.json").write_text(json.dumps(isf), encoding="utf-8")


def _accepted_file(tmp_path: Path, stem: str) -> Path:
    path = tmp_path / "accepted.json"
    path.write_text(
        json.dumps({"baseline_commit": "f4d5754", "rows": {stem: _deb12_entry()}}), encoding="utf-8"
    )
    return path


def test_compare_with_accepted_passes_and_names_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    path = _accepted_file(tmp_path, DEB12)
    assert _compare(tmp_path / "w", "--accepted", str(path)) == 0
    out = capsys.readouterr().out
    assert f"Accepted-diff file: {path} (baseline_commit f4d5754)" in out
    assert "identical+accepted" in out and "RESULT: PASS" in out


def test_entry_for_another_stem_has_no_effect(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    path = _accepted_file(tmp_path, "some-other-dump")
    assert _compare(tmp_path / "w", "--accepted", str(path)) == 1
    assert "+accepted" not in capsys.readouterr().out.split("Accepted-diff file")[0]


def test_without_accepted_output_is_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    assert _compare(tmp_path / "w") == 1
    out = capsys.readouterr().out
    assert "Accepted-diff" not in out and "+accepted" not in out
    assert "FAIL: 1 symbols changed" in out and "RESULT: FAIL" in out


def test_class_column_widens_only_for_accepted_labels(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    _compare(tmp_path / "w", "--accepted", str(_accepted_file(tmp_path, DEB12)))
    lines = capsys.readouterr().out.splitlines()
    header = next(line for line in lines if line.startswith("dump "))
    row = next(line for line in lines if line.startswith(DEB12) and "|" in line)
    assert "identical+accepted |" in row
    assert _bars(header)[:2] == _bars(row)[:2]  # dump and class are the padded columns


def _bars(line: str) -> list[int]:
    return [m.start() for m in re.finditer(r" \| ", line)]


@pytest.mark.parametrize("content", ["{not json", '{"rows": {"x": {}}}', "[]"])
def test_malformed_accepted_file_exits_2_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    _write_deb12_pair(tmp_path / "w")
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    assert _compare(tmp_path / "w", "--accepted", str(path)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"ERROR: --accepted {path}: ")
    assert captured.err.count("\n") == 1 and "Traceback" not in captured.err


def test_unreadable_accepted_file_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    assert _compare(tmp_path / "w", "--accepted", str(tmp_path / "missing.json")) == 2
    assert capsys.readouterr().err.startswith("ERROR: --accepted ")


def test_unapplied_accepted_rows_are_noted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_deb12_pair(tmp_path / "w")
    _write_run(tmp_path / "w", "baseline", "mem", expectation="declines")
    _write_run(tmp_path / "w", "candidate", "mem", expectation="declines")
    path = tmp_path / "accepted.json"
    path.write_text(
        json.dumps(
            {
                "baseline_commit": "f4d5754",
                "rows": {DEB12: _deb12_entry(), "mem": {"reason": "r"}, "ghost": {"reason": "r"}},
            }
        ),
        encoding="utf-8",
    )
    _compare(tmp_path / "w", "--accepted", str(path))
    out = capsys.readouterr().out
    assert "accepted row not applied: ghost (not compared)" in out
    assert "accepted row not applied: mem (class declines)" in out
    assert f"accepted row not applied: {DEB12}" not in out


# --- loader shape errors and compare_all ---------------------------------------------------


def test_loader_rejects_rows_that_are_not_an_object(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"baseline_commit": "x", "rows": [DEB12]}))
    with pytest.raises(ValueError, match="'rows' must be an object"):
        g.load_accepted_file(path)


def test_loader_rejects_an_entry_that_is_not_an_object() -> None:
    with pytest.raises(ValueError, match="entry must be an object"):
        g.parse_accepted_entry(DEB12, ["reason"])


def test_loader_rejects_an_address_map_that_is_not_an_object() -> None:
    with pytest.raises(ValueError, match="name -> address"):
        g.parse_accepted_entry(DEB12, _deb12_entry(symbols_added=["efi"]))


@pytest.mark.parametrize("value", ["metadata.x", [""], [1], None])
def test_loader_rejects_bad_string_lists(value: Any) -> None:
    with pytest.raises(ValueError, match="list of non-empty strings"):
        g.parse_accepted_entry(DEB12, _deb12_entry(warnings_removed=value))


@pytest.mark.parametrize("value", [-1, "10", True, None])
def test_loader_rejects_bad_timing_allowance(value: Any) -> None:
    with pytest.raises(ValueError, match="timing_allowance_s"):
        g.parse_accepted_entry(DEB12, _deb12_entry(timing_allowance_s=value))


def test_compare_all_lists_stems_without_a_candidate_run(tmp_path: Path) -> None:
    _write_deb12_pair(tmp_path)
    base_runs = g.read_runs(tmp_path, "baseline")
    verdicts, missing = g.compare_all(
        tmp_path, {**base_runs, "ghost": base_runs[DEB12]}, g.read_runs(tmp_path, "candidate"), None
    )
    assert [v.stem for v in verdicts] == [DEB12]
    assert missing == ["ghost"]
