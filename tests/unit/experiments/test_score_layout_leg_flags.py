"""Pure tests for the opt-in flags and provenance fields of score_layout_leg.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import score_layout_leg as sll

if TYPE_CHECKING:
    import pytest

ENTRY = sll.DumpEntry(
    dump_id="d",
    dump=Path("/x/dump.lime"),
    arch="x86_64",
    kernel="6.1",
    btf=True,
    gt=None,
    gt_kind=None,
)
NEGATIVE = "windows_x86_64_negative-control"


# --- worker_command / worker argv ---------------------------------------------
def test_worker_command_without_flags_is_unchanged() -> None:
    cmd = sll.worker_command(ENTRY, Path("/out"), 30.0)
    assert cmd[2:] == ["--worker", "/x/dump.lime", "x86_64", "/out", "30.0"]


def test_worker_command_appends_flags_after_positionals() -> None:
    cmd = sll.worker_command(ENTRY, Path("/out"), 30.0, with_donor=True, no_layout_leg=True)
    assert cmd[2:7] == ["--worker", "/x/dump.lime", "x86_64", "/out", "30.0"]
    assert cmd[7:] == [sll.WORKER_FLAGS["with_donor"], sll.WORKER_FLAGS["no_layout_leg"]]
    donor_only = sll.worker_command(ENTRY, Path("/out"), 30.0, with_donor=True)
    assert donor_only[7:] == [sll.WORKER_FLAGS["with_donor"]]


def test_main_worker_branch_parses_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_worker(dump: Path, arch: str, out: Path, timeout: float, **flags: bool) -> int:
        seen.update(flags, timeout=timeout)
        return 0

    monkeypatch.setattr(sll, "worker_main", fake_worker)
    assert sll.main(["--worker", "/x", "x86_64", "/o", "9", sll.WORKER_FLAGS["no_layout_leg"]]) == 0
    assert seen == {"with_donor": False, "no_layout_leg": True, "timeout": 9.0}


def test_parse_args_accepts_the_new_flags_and_defaults_off() -> None:
    assert (sll.parse_args([]).with_donor, sll.parse_args([]).no_layout_leg) == (False, False)
    args = sll.parse_args(["--with-donor", "--no-layout-leg"])
    assert (args.with_donor, args.no_layout_leg) == (True, True)


# --- profile_provenance ----------------------------------------------------------
def _payload(metadata: dict[str, Any], emitted: bool = True) -> dict[str, Any]:
    return {"output_path": "/out/ours.isf.json" if emitted else None, "metadata": metadata}


def _profile_leg(metadata: dict[str, Any], emitted: bool = True) -> str | None:
    return sll.profile_provenance(_payload(metadata, emitted))["profile_leg"]


def test_profile_leg_layout_leg_when_accepted() -> None:
    payload = _payload({sll.LAYOUT_TYPES_KEY: {"claims": [{"struct": "task_struct"}]}})
    assert sll.profile_provenance(payload) == {
        "profile_leg": "layout_leg",
        "donor_tier": None,
        "donor_release": None,
    }


def test_profile_leg_donor_after_layout_decline() -> None:
    payload = _payload(
        {
            sll.LAYOUT_TYPES_KEY: {"declined": "kallsyms names no init_task"},
            sll.PROFILE_SELECTION_TIER_KEY: "exact_release",
            sll.DONOR_RELEASE_KEY: "6.1.0-44-cloud-amd64",
        }
    )
    assert sll.profile_provenance(payload) == {
        "profile_leg": "donor",
        "donor_tier": "exact_release",
        "donor_release": "6.1.0-44-cloud-amd64",
    }
    assert sll.leg_summary(payload)["declined"] == "kallsyms names no init_task"


def test_profile_leg_none_without_profile() -> None:
    metadata = {sll.LAYOUT_TYPES_KEY: {"declined": "no task ring"}}
    assert _profile_leg(metadata, emitted=False) is None
    assert sll.profile_provenance(_payload(metadata, emitted=False))["donor_tier"] is None


def test_profile_leg_vmcoreinfo_and_ws8() -> None:
    assert _profile_leg({sll.VMCOREINFO_TYPES_PROVENANCE_KEY: {}}) == "vmcoreinfo"
    assert _profile_leg({sll.WS8_RECOVERY_KEY: True}) == "ws8"


# --- SKIP_IDS vs --only ----------------------------------------------------------
def _corpus(tmp_path: Path, *ids: str) -> Path:
    for dump_id in ids:
        d = tmp_path / dump_id
        d.mkdir()
        (d / "mem.raw").write_bytes(b"\0")
        metadata = {"id": dump_id, "dump": {"filename": "mem.raw"}}
        (d / "metadata.json").write_text(json.dumps(metadata))
    return tmp_path


def test_discover_skips_negative_control_unless_included(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path, "linux_a", NEGATIVE)
    assert [e.dump_id for e in sll.discover(corpus)] == ["linux_a"]
    included = sll.discover(corpus, include=frozenset({NEGATIVE}))
    assert [e.dump_id for e in included] == ["linux_a", NEGATIVE]


def test_only_selects_negative_control(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    corpus = _corpus(tmp_path, "linux_a", NEGATIVE)
    assert sll.main(["--corpus", str(corpus), "--only", NEGATIVE, "--list"]) == 0
    listed = [line.split()[0] for line in capsys.readouterr().out.splitlines()]
    assert listed == [NEGATIVE]
    sll.main(["--corpus", str(corpus), "--list"])
    assert [line.split()[0] for line in capsys.readouterr().out.splitlines()] == ["linux_a"]


# --- scoring without ground truth or profile --------------------------------------
def test_merge_tolerates_no_gt_and_no_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sll, "git_commit", lambda short=True: "abc")
    payload = {"harness_error": "worker wrote no run.json (exit 1)", "harness": {"exit_code": 1}}
    merged = sll._merge(ENTRY, payload, None)
    assert merged["scores"] is None and merged["contract"] is None
    assert merged["profile_leg"] is None and "decline_reason" not in merged
    sll.print_summary(merged)
