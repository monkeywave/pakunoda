"""Tests for the pure helpers of kallsyms_none_target_parity.py."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import kallsyms_none_target_parity as parity
import pytest

NAMES = ("modules", "sys_call_table", "init_task", "linux_banner")


def _isf(producer: dict[str, Any] | None = None, **addresses: int) -> dict[str, Any]:
    isf: dict[str, Any] = {"symbols": {n: {"address": a} for n, a in addresses.items()}}
    if producer is not None:
        isf["metadata"] = {"producer": producer}
    return isf


# --- isf_addresses / system_map_addresses -----------------------------------
def test_isf_addresses_drops_missing_and_zero() -> None:
    got = parity.isf_addresses(_isf(modules=0x10, sys_call_table=0), NAMES)
    assert got == {"modules": 0x10, "sys_call_table": None, "init_task": None, "linux_banner": None}


def test_isf_addresses_of_no_isf_is_all_none() -> None:
    assert parity.isf_addresses(None, ("modules",)) == {"modules": None}


def test_system_map_addresses_reads_link_frame_lines(tmp_path: Path) -> None:
    smap = tmp_path / "System.map"
    smap.write_text("ffffffff82d3da80 d modules\nffffffff81000000 T _stext\n")
    assert parity.system_map_addresses(smap, ("modules", "sys_call_table")) == {
        "modules": 0xFFFFFFFF82D3DA80,
        "sys_call_table": None,
    }


# --- oracle resolution ------------------------------------------------------
def test_system_map_override_wins_over_gt(tmp_path: Path) -> None:
    dump = tmp_path / "d.lime"
    (tmp_path / "d.gt.isf.json").write_text("{}")
    smap = tmp_path / "System.map"
    assert parity.resolve_oracle_source(parity.DumpSpec(dump, system_map=smap)) == (
        "system_map",
        smap,
    )


def test_gt_beside_dump_is_found(tmp_path: Path) -> None:
    gt = tmp_path / "d.gt.isf.json"
    gt.write_text("{}")
    assert parity.resolve_oracle_source(parity.DumpSpec(tmp_path / "d.lime")) == ("gt_isf", gt)


def test_explicit_gt_is_preferred(tmp_path: Path) -> None:
    explicit = tmp_path / "other.gt.isf.json"
    explicit.write_text("{}")
    (tmp_path / "d.gt.isf.json").write_text("{}")
    spec = parity.DumpSpec(tmp_path / "d.lime", gt_isf=explicit)
    assert parity.resolve_oracle_source(spec) == ("gt_isf", explicit)


def test_no_gt_falls_back_to_full_arm(tmp_path: Path) -> None:
    spec = parity.DumpSpec(tmp_path / "d.lime", gt_isf=tmp_path / "missing.json")
    assert parity.resolve_oracle_source(spec) == ("full_arm", None)


def test_oracle_addresses_per_kind(tmp_path: Path) -> None:
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps(_isf(modules=0x20)))
    assert parity.oracle_addresses("gt_isf", gt, ("modules",), None) == {"modules": 0x20}
    full = _isf(modules=0x30)
    assert parity.oracle_addresses("full_arm", None, ("modules",), full) == {"modules": 0x30}


# --- frame check ------------------------------------------------------------
def test_frame_ok_when_equal_or_absent() -> None:
    full = {"init_task": 0x1, "linux_banner": 0x2}
    assert parity.frame_check(full, {"init_task": 0x1}, {})["status"] == "ok"


def test_frame_mismatch_between_arms() -> None:
    check = parity.frame_check({"linux_banner": 0x2}, {"linux_banner": 0x3}, {})
    assert check["status"] == "mismatch"
    assert check["reasons"][0].startswith("linux_banner")


def test_frame_mismatch_between_oracle_and_full_arm() -> None:
    check = parity.frame_check({"init_task": 0x1}, {}, {"init_task": 0x9})
    assert check["status"] == "mismatch"


# --- provenance -------------------------------------------------------------
def test_artefact_names_from_system_map_keys() -> None:
    metadata = {
        "system_map_adopted": {"symbols": ["modules"]},
        "system_map_residue_provenance": {"symbols": ["sys_call_table"]},
    }
    assert parity.artefact_names(metadata, None) == {
        "modules": "system_map_adopted",
        "sys_call_table": "system_map_residue_provenance",
    }


def test_donor_profile_marks_every_symbol() -> None:
    isf = _isf({"pakunoda": {"donor_profile": {}}}, modules=0x1)
    assert parity.is_donor_profile(isf)
    assert parity.artefact_names({}, isf) == {"modules": parity.DONOR_ROUTE}


def test_reconstructed_profile_is_not_a_donor() -> None:
    assert not parity.is_donor_profile(_isf({"pakunoda": {}}, modules=0x1))
    assert not parity.is_donor_profile(None)


def test_none_provenance_keeps_only_wanted_routes() -> None:
    metadata = {
        "modules_symbol": {"address": 1, "provenance": "xref"},
        "symbol_refusals": {"sys_call_table": "no window"},
        "ksymtab_adopted": {"provenance": "carve", "symbols": ["init_task"]},
    }
    prov = parity.none_provenance(metadata, None, ("modules", "sys_call_table", "init_task"))
    assert prov["routes"] == {"modules": {"modules_symbol"}, "init_task": {"ksymtab_adopted"}}
    assert prov["artefacts"] == {}


# --- verdicts ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("oracle", "none", "frame_ok", "artefact", "verdict"),
    [
        (0x1, 0x1, True, False, parity.MATCH),
        (0x1, 0x2, True, False, parity.WRONG),
        (0x1, None, True, False, parity.ABSTAIN),
        (0x1, 0x2, False, False, parity.FRAME_MISMATCH),
        (0x1, 0x2, True, True, parity.ARTEFACT),
        (None, 0x2, True, False, parity.NO_ORACLE),
        (None, None, True, True, parity.ABSTAIN),
    ],
)
def test_classify(
    oracle: int | None, none: int | None, frame_ok: bool, artefact: bool, verdict: str
) -> None:
    assert parity.classify(oracle, none, frame_ok=frame_ok, artefact=artefact) == verdict


# --- rows -------------------------------------------------------------------
def test_dump_rows_scores_targets_and_frame_symbols() -> None:
    oracle = {"modules": 0x10, "sys_call_table": 0x20, "init_task": 0x1}
    full = {"modules": 0x10, "sys_call_table": 0x20, "init_task": 0x1}
    none = {"modules": 0x11, "init_task": 0x1}
    prov = {"artefacts": {}, "routes": {"modules": {"modules_symbol"}}}
    rows, frame = parity.dump_rows(("modules", "sys_call_table"), oracle, full, none, prov)
    assert frame["status"] == "ok"
    assert set(rows) == {"modules", "sys_call_table", "init_task", "linux_banner"}
    assert rows["modules"]["verdict"] == parity.WRONG
    assert rows["modules"]["none"] == "0x11"
    assert rows["modules"]["provenance"]["routes"] == ["modules_symbol"]
    assert rows["sys_call_table"]["verdict"] == parity.ABSTAIN
    assert rows["init_task"]["verdict"] == parity.MATCH


def test_dump_rows_frame_mismatch_overrides_everything() -> None:
    rows, frame = parity.dump_rows(
        ("modules",), {"modules": 1}, {"init_task": 5}, {"modules": 2, "init_task": 6}, {}
    )
    assert frame["status"] == "mismatch"
    assert rows["modules"]["verdict"] == parity.FRAME_MISMATCH


def _rows(verdict: str) -> dict[str, Any]:
    row = {
        "oracle": "0x1",
        "full": "0x1",
        "none": "0x2",
        "verdict": verdict,
        "provenance": {"artefact_route": None, "routes": []},
    }
    return {"d": {"oracle_source": "gt_isf", "symbols": {"modules": row}}}


def test_any_wrong() -> None:
    assert parity.any_wrong(_rows(parity.WRONG))
    assert not parity.any_wrong(_rows(parity.ABSTAIN))


def test_summary_lines_flatten_rows() -> None:
    assert parity.summary_lines(_rows(parity.MATCH)) == [
        {
            "stem": "d",
            "symbol": "modules",
            "oracle_source": "gt_isf",
            "oracle": "0x1",
            "full": "0x1",
            "none": "0x2",
            "verdict": parity.MATCH,
            "artefact_route": None,
        }
    ]


def test_write_outputs(tmp_path: Path) -> None:
    parity.write_outputs(tmp_path, _rows(parity.MATCH))
    assert json.loads((tmp_path / "rows.json").read_text())["d"]["oracle_source"] == "gt_isf"
    with (tmp_path / "summary.csv").open() as fh:
        assert [r["verdict"] for r in csv.DictReader(fh)] == [parity.MATCH]


# --- CLI helpers ------------------------------------------------------------
def test_parse_overrides() -> None:
    assert parity.parse_overrides(["a=/x/y"]) == {"a": Path("/x/y")}
    with pytest.raises(ValueError, match="STEM=PATH"):
        parity.parse_overrides(["nope"])


def test_default_specs_resolve_names(tmp_path: Path) -> None:
    specs = parity.default_specs(tmp_path)
    assert len(specs) == len(parity.DEFAULT_DUMPS)
    arm64 = next(s for s in specs if s.stem == "ubuntu-24.04-arm64_6.8.0-106-generic_lime")
    assert arm64.gt_isf == tmp_path / "ubuntu-24.04-arm64_6.8.0-106-generic.gt.isf.json"
    nok = next(s for s in specs if "nokallsyms" in s.stem)
    assert nok.system_map == parity.NOKALLSYMS_SYSTEM_MAP


def test_select_specs_filters_and_overrides(tmp_path: Path) -> None:
    specs = [parity.DumpSpec(tmp_path / "a.lime"), parity.DumpSpec(tmp_path / "b.lime")]
    smap = tmp_path / "map"
    chosen = parity.select_specs(specs, ["b"], {}, {"b": smap})
    assert chosen == [parity.DumpSpec(tmp_path / "b.lime", None, smap)]
    assert len(parity.select_specs(specs, None, {}, {})) == 2


def test_select_specs_accepts_a_dump_path(tmp_path: Path) -> None:
    other = tmp_path / "c.elf"
    assert parity.select_specs([], [str(other)], {}, {}) == [parity.DumpSpec(other)]


def test_work_dir_problem(tmp_path: Path) -> None:
    assert parity.work_dir_problem(tmp_path / "new") is None
    assert parity.work_dir_problem(tmp_path) is None
    (tmp_path / "x").write_text("")
    assert "not empty" in str(parity.work_dir_problem(tmp_path))
    assert "not a directory" in str(parity.work_dir_problem(tmp_path / "x"))


def test_child_env_isolates_cache_and_prefers_this_tree(tmp_path: Path) -> None:
    env = parity.child_env(tmp_path)
    assert env["PAKUNODA_CACHE_DIR"] == str(tmp_path)
    assert env["PYTHONPATH"].startswith(str(parity.REPO / "src"))


def test_evaluate_dump_uses_full_arm_oracle(tmp_path: Path) -> None:
    (tmp_path / "full.isf.json").write_text(json.dumps(_isf(modules=0x10, init_task=0x1)))
    (tmp_path / "none.isf.json").write_text(json.dumps(_isf(modules=0x10, init_task=0x1)))
    (tmp_path / "none.result.json").write_text(json.dumps({"metadata": {}}))
    entry = parity.evaluate_dump(parity.DumpSpec(tmp_path / "d.lime"), tmp_path, ("modules",))
    assert entry["oracle_source"] == "full_arm"
    assert entry["symbols"]["modules"]["verdict"] == parity.MATCH


def test_main_rejects_non_empty_work_dir(tmp_path: Path) -> None:
    (tmp_path / "x").write_text("")
    with pytest.raises(SystemExit):
        parity.main(["--work-dir", str(tmp_path), "--stems", "nothing"])


def test_dry_run_reports_missing_dump(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert parity.main(["--dry-run", "--stems", str(tmp_path / "gone.lime")]) == 1
    assert "MISS" in capsys.readouterr().out
