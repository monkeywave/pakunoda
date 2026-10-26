"""Scoring rules of score_layout_leg.py: the allocation-stride size, and sibling-build GT.

A population-tier ``task_struct`` size is the slab stride, the runtime
``arch_task_struct_size`` -- below the static ``sizeof`` on x86 >= 4.14 (S2:
6656 against 9856) -- so it is verified by covering the pinned members rather
than by equality. A GT ISF whose banner names a different build than the dump
scores nothing: every claim is unverifiable and the aggregate says why.
"""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
from typing import Any

import score_layout_leg as sll

from pakunoda.recovery.layout.population import ALLOCATION_STRIDE_EVIDENCE

_AGGREGATE = Path(__file__).resolve().parents[3] / "experiments" / "layout_eval" / "aggregate.py"
_spec = importlib.util.spec_from_file_location("layout_eval_aggregate", _AGGREGATE)
assert _spec is not None and _spec.loader is not None
aggregate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(aggregate)

_LAYOUT = {"task_struct": {"size": 9856, "members": {"comm": (3008, 16), "pid": (2464, 4)}}}
_STRIDE_EVIDENCE = [f"{ALLOCATION_STRIDE_EVIDENCE} of 70 ring task_structs = 0x1a00"]


def _size_claim(
    width: int, *, evidence: list[str] | None = None, tier: str = "population"
) -> dict[str, Any]:
    return {
        "struct": "task_struct",
        "member": None,
        "offset": None,
        "width": width,
        "tier": tier,
        "source": "population",
        "evidence": evidence or _STRIDE_EVIDENCE,
    }


def _member(name: str, offset: int) -> dict[str, Any]:
    return {
        "struct": "task_struct",
        "member": name,
        "offset": offset,
        "width": 4,
        "tier": "exact",
        "source": "anchor",
        "evidence": [],
    }


def _scored(*claims: dict[str, Any]) -> dict[str, Any]:
    return sll.score_claims(list(claims), _LAYOUT)


class TestStrideSizeClaim:
    def test_a_stride_covering_every_pinned_member_holds(self) -> None:
        scores = _scored(_member("comm", 3008), _member("pid", 2464), _size_claim(6656))
        size = scores["claims"][-1]
        assert size["verdict"] == "stride_holds"
        assert size["pinned_member_end"] == 3024
        assert scores["false_pin_count"] == 0
        assert scores["by_tier"]["population"]["stride_holds"] == 1

    def test_a_stride_short_of_a_pinned_member_is_a_false_pin(self) -> None:
        scores = _scored(_member("comm", 3008), _size_claim(3000))
        assert scores["claims"][-1]["verdict"] == "off_by"
        assert scores["false_pin_count"] == 1

    def test_a_stride_beyond_slab_slack_is_a_false_pin(self) -> None:
        scores = _scored(_member("comm", 3008), _size_claim(9856 + sll.STRIDE_SLACK + 1))
        assert scores["claims"][-1]["verdict"] == "off_by"

    def test_a_stride_at_the_slack_edge_holds(self) -> None:
        """2.6.26: stride 1056 against sizeof 1052."""
        scores = _scored(_member("comm", 3008), _size_claim(9856 + sll.STRIDE_SLACK))
        assert scores["claims"][-1]["verdict"] == "stride_holds"

    def test_without_a_pinned_member_a_stride_is_not_verified(self) -> None:
        assert _scored(_size_claim(6656))["claims"][-1]["verdict"] == "off_by"

    def test_a_non_stride_population_size_still_needs_equality(self) -> None:
        scores = _scored(_member("comm", 3008), _size_claim(6656, evidence=["adjacency"]))
        assert scores["claims"][-1]["verdict"] == "off_by"

    def test_rows_without_a_stride_keep_their_buckets_unchanged(self) -> None:
        """No ``stride_holds`` key unless used: other rows' merged.json stay byte-identical."""
        bucket = _scored(_member("pid", 2464))["by_tier"]["exact"]
        assert "stride_holds" not in bucket

    def test_pinned_member_ends_takes_the_furthest_gt_end(self) -> None:
        ends = sll.pinned_member_ends([_member("pid", 1), _member("comm", 2)], _LAYOUT)
        assert ends == {"task_struct": 3024}

    def test_the_aggregate_counts_a_held_stride_as_verified(self) -> None:
        row = {"scores": {"by_tier": {"population": {"claims": 2, "exact": 1, "stride_holds": 1}}}}
        assert aggregate.tier_cell(row, "population") == "2/2"

    def test_the_console_cell_counts_a_held_stride_as_verified(self, capsys: Any) -> None:
        tiers = {"population": {"claims": 2, "exact": 1, "stride_holds": 1}}
        merged = {
            "dump_id": "d",
            "leg": {"accepted": True},
            "timings": {},
            "scores": {"by_tier": tiers},
        }
        sll.print_summary(merged)
        assert "population=2/2" in capsys.readouterr().out


_GT_BANNER = "Linux version 6.1.0-28-arm64 (debian-kernel@lists.debian.org) #1 SMP"
_DUMP_BANNER = "Linux version 6.1.0-44-cloud-arm64 (debian-kernel@lists.debian.org) #1 SMP"


def _gt_isf(banner: str) -> dict[str, Any]:
    data = base64.b64encode(banner.encode() + b"\n\0").decode()
    return {"symbols": {"linux_banner": {"constant_data": data}}, "user_types": {}}


def _entry(banner: str | None) -> sll.DumpEntry:
    metadata = {"kernel": {"banner": banner}} if banner else {}
    return sll.DumpEntry(
        dump_id="d",
        dump=Path("/x/d.lime"),
        arch="aarch64",
        kernel="6.1",
        btf=True,
        gt=None,
        gt_kind=None,
        metadata=metadata,
    )


class TestSiblingBuildGuard:
    def test_differing_banners_are_a_mismatch_with_both_releases(self) -> None:
        identity = sll.gt_build_identity(_gt_isf(_GT_BANNER), _entry(_DUMP_BANNER))
        assert sll.gt_build_mismatch(identity, {}) == {
            "gt_release": "6.1.0-28-arm64",
            "dump_release": "6.1.0-44-cloud-arm64",
        }

    def test_the_same_build_is_not_a_mismatch(self) -> None:
        identity = sll.gt_build_identity(_gt_isf(_DUMP_BANNER), _entry(_DUMP_BANNER))
        assert sll.gt_build_mismatch(identity, {}) is None

    def test_without_a_corpus_banner_the_runs_release_decides(self) -> None:
        identity = sll.gt_build_identity(_gt_isf(_GT_BANNER), _entry(None))
        assert sll.gt_build_mismatch(identity, {"kernel_version": "6.1.0-44-cloud-arm64"}) == {
            "gt_release": "6.1.0-28-arm64",
            "dump_release": "6.1.0-44-cloud-arm64",
        }
        assert sll.gt_build_mismatch(identity, {"kernel_version": "6.1.0-28-arm64"}) is None
        assert sll.gt_build_mismatch(identity, {}) is None

    def test_a_mismatch_scores_every_claim_unverifiable_and_skips_the_contract(self) -> None:
        claims = [_member("pid", 9999)]
        out = sll._gt_scores(_entry(_DUMP_BANNER), {}, _gt_isf(_GT_BANNER), claims, None)
        assert out["gt_build_mismatch"] is True
        assert out["contract"] is None
        assert out["scores"]["false_pin_count"] == 0
        assert [c["verdict"] for c in out["scores"]["claims"]] == ["unverifiable"]

    def test_a_matching_build_adds_no_mismatch_keys(self) -> None:
        out = sll._gt_scores(_entry(_DUMP_BANNER), {}, _gt_isf(_DUMP_BANNER), [], None)
        assert set(out) == {"gt_identity", "scores", "contract"}

    def test_the_aggregate_names_the_sibling_build_before_the_decline(self) -> None:
        row = {
            "leg": {"declined": "no init_task"},
            "gt_build_mismatch": True,
            "gt_releases": {"gt_release": "6.1.0-28-arm64", "dump_release": "6.1.0-44-cloud-arm64"},
        }
        assert aggregate.decline_cell(row) == (
            "GT: sibling build (6.1.0-28-arm64 vs 6.1.0-44-cloud-arm64); no init_task"
        )
        assert aggregate.decline_cell({"leg": {"declined": "x"}}) == "x"


class TestCodeColumn:
    def test_the_cell_counts_aligned_functions_over_all_records(self) -> None:
        records = [{"status": "aligned"}, {"status": "absent"}, {"status": "aligned"}]
        assert aggregate.code_cell({"leg": {"code_functions": records}}) == "2/3"

    def test_a_row_without_records_reads_as_a_dash(self) -> None:
        assert aggregate.code_cell({"leg": {}}) == "-"
        assert aggregate.code_cell({"leg": {"code_functions": []}}) == "-"

    def test_code_is_a_tier_column(self) -> None:
        assert "code" in aggregate.TIERS

    def test_leg_summary_copies_the_records_out_of_the_layout_record(self) -> None:
        record = {"name": "get_task_comm", "status": "aligned"}
        payload = {"metadata": {sll.LAYOUT_TYPES_KEY: {"claims": [{}], "code_functions": [record]}}}
        assert sll.leg_summary(payload)["code_functions"] == [record]
