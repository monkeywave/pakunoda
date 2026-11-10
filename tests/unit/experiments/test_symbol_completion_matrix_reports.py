"""Tests for the scoring and reporting in experiments/symbol_completion_matrix.py.

Covers the ground-truth fallback oracle (a name kallsyms lacks is scored
against the GT ISF, not reported unverifiable), the per-row
``vol3_consumed_on_this_release`` flag, and the separate VMCOREINFO-adopted
report. No dump is needed: results are fakes carrying only the fields
`record_for` reads.
"""

from __future__ import annotations

import csv
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
import symbol_completion_matrix as matrix

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY
from pakunoda.pipeline_stages.keys import (
    COMPLETION_BLINDED_NAMES_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    VMCOREINFO_ADOPTED_KEY,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    PROC_NET_OPTIONAL,
    STATIC_OBJECT_OPTIONAL,
    SYNTHESIZABLE_SYMBOLS,
    TIMEKEEPING_SYMBOLS,
)

if TYPE_CHECKING:
    from pathlib import Path

NEW_NAMES = (
    "log_buf",
    "log_buf_len",
    "mount_hashtable",
    "mountpoint_hashtable",
    "super_blocks",
    "sysctl_table_root",
    "tcp4_seq_afinfo",
    "tcp6_seq_afinfo",
    "udp4_seq_afinfo",
    "udp6_seq_afinfo",
)
AFINFO = ("tcp4_seq_afinfo", "tcp6_seq_afinfo", "udp4_seq_afinfo", "udp6_seq_afinfo")


def _write_gt(directory: Path, stem: str, symbols: dict[str, int]) -> None:
    isf = {"symbols": {name: {"address": va} for name, va in symbols.items()}}
    (directory / f"{stem}.gt.isf.json").write_text(json.dumps(isf), encoding="utf-8")


def _result(
    *,
    synthesized: dict[str, int],
    kallsyms: dict[str, int],
    kernel_version: str = "6.1.128",
    metadata: dict[str, Any] | None = None,
    vmcoreinfo: Any = None,
    emitted: dict[str, int] | None = None,
) -> Any:
    meta: dict[str, Any] = {
        SYNTHESIZED_SYMBOLS_KEY: synthesized,
        KALLSYMS_PRE_MERGE_KEY: kallsyms,
        COMPLETION_BLINDED_NAMES_KEY: sorted(kallsyms),
    }
    meta.update(metadata or {})
    isf = {"symbols": {n: {"address": va} for n, va in (emitted or {}).items()}}
    return SimpleNamespace(
        metadata=meta,
        architecture=X86_64Arch(),
        kernel_version=kernel_version,
        warnings=[],
        isf_json=isf,
        vmcoreinfo=vmcoreinfo,
    )


# --------------------------------------------------------------------------
# task 1: the new names flow through, and GT is the fallback oracle
# --------------------------------------------------------------------------
class TestSymbolSet:
    def test_new_names_are_scored(self) -> None:
        assert set(NEW_NAMES) <= set(matrix.ALL_SYMBOLS)
        # Every demanded and optional set is scored, each name once. The sets'
        # contents (28 demanded since R242's `mod_tree`; nine /proc/net seq_ops,
        # the two-name timekeeper group and the static objects optional) are
        # pinned by `tests/unit/test_catalog_snapshot.py`, so a new family needs
        # no edit here.
        optional_sets = (PROC_NET_OPTIONAL, TIMEKEEPING_SYMBOLS, STATIC_OBJECT_OPTIONAL)
        assert len(OPTIONAL_SYNTHESIZABLE_SYMBOLS) == sum(map(len, optional_sets))
        assert frozenset().union(*optional_sets) == OPTIONAL_SYNTHESIZABLE_SYMBOLS
        assert set(matrix.ALL_SYMBOLS) == SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS
        assert len(matrix.ALL_SYMBOLS) == len(SYNTHESIZABLE_SYMBOLS) + sum(map(len, optional_sets))

    def test_optional_seq_ops_are_scored_and_flagged(self, tmp_path: Path) -> None:
        record = matrix.record_for(
            _result(synthesized={}, kallsyms={}), tmp_path / "d.lime", None, 1.0
        )
        assert record.symbols["tcp6_seq_ops"]["optional"] is True
        assert record.symbols["tcp6_seq_ops"]["verdict"] != "not_applicable"
        assert record.symbols["init_net"]["optional"] is False

    def test_afinfo_names_are_applicable_and_scored_on_x86_64(self, tmp_path: Path) -> None:
        dump = tmp_path / "d.lime"
        record = matrix.record_for(_result(synthesized={}, kallsyms={}), dump, None, 1.0)
        for name in AFINFO:
            assert record.symbols[name]["verdict"] != "not_applicable"


class TestTimekeepingGroupIsScoredOnce:
    """``tk_core``/``timekeeper_data`` name one object; only the oracle's name scores."""

    def test_a_6_17_kernel_scores_timekeeper_data_and_neutralises_tk_core(
        self,
        tmp_path: Path,
    ) -> None:
        record = matrix.record_for(
            _result(
                synthesized={"timekeeper_data": 0xFFFF_FFFF_8388_0000},
                kallsyms={"timekeeper_data": 0xFFFF_FFFF_8388_0000},
                kernel_version="6.17.0",
                # the emitter's tk_core alias, present only in the ISF
                emitted={"tk_core": 0xFFFF_FFFF_8388_0000},
            ),
            tmp_path / "d.lime",
            None,
            1.0,
        )
        assert record.symbols["timekeeper_data"]["verdict"] == "true_positive"
        assert record.symbols["tk_core"]["verdict"] == "not_applicable"

    def test_a_pre_6_17_kernel_scores_tk_core_and_neutralises_the_array(
        self,
        tmp_path: Path,
    ) -> None:
        record = matrix.record_for(
            _result(
                synthesized={"tk_core": 0xFFFF_FFFF_8388_6D80},
                kallsyms={"tk_core": 0xFFFF_FFFF_8388_6D80},
            ),
            tmp_path / "d.lime",
            None,
            1.0,
        )
        assert record.symbols["tk_core"]["verdict"] == "true_positive"
        assert record.symbols["timekeeper_data"]["verdict"] == "not_applicable"

    def test_an_answer_under_the_sibling_name_stays_visible(self, tmp_path: Path) -> None:
        record = matrix.record_for(
            _result(synthesized={"tk_core": 0x1}, kallsyms={"timekeeper_data": 0x2}),
            tmp_path / "d.lime",
            None,
            1.0,
        )
        assert record.symbols["tk_core"]["verdict"] == "answered_unverifiable"
        assert record.symbols["timekeeper_data"]["verdict"] == "missed"

    def test_with_no_oracle_for_either_both_rows_stand(self, tmp_path: Path) -> None:
        record = matrix.record_for(
            _result(synthesized={}, kallsyms={}), tmp_path / "d.lime", None, 1.0
        )
        assert record.symbols["tk_core"]["verdict"] == "abstained_no_oracle"
        assert record.symbols["timekeeper_data"]["verdict"] == "abstained_no_oracle"
        assert record.symbols["tk_core"]["optional"] is True


class TestGroundTruthFallback:
    STEM = "ubuntu-22.04_6.1.128-pakunoda-kallsymsn"

    def _record(self, tmp_path: Path, synthesized: dict[str, int]) -> Any:
        _write_gt(tmp_path, self.STEM, {"log_buf": 0x1000, "super_blocks": 0x2000})
        result = _result(synthesized=synthesized, kallsyms={})
        return matrix.record_for(result, tmp_path / f"{self.STEM}.lime", None, 1.0)

    def test_absent_from_kallsyms_present_in_gt_is_scored_against_gt(
        self,
        tmp_path: Path,
    ) -> None:
        record = self._record(tmp_path, {"log_buf": 0x1000, "super_blocks": 0x2001})
        assert record.symbols["log_buf"]["verdict"] == "true_positive"
        assert record.symbols["log_buf"]["kallsyms"] is None
        assert record.symbols["log_buf"]["ground_truth"] == 0x1000
        assert record.symbols["super_blocks"]["verdict"] == "false_positive"

    def test_abstention_against_gt_is_missed(self, tmp_path: Path) -> None:
        record = self._record(tmp_path, {})
        assert record.symbols["log_buf"]["verdict"] == "missed"

    def test_absent_from_both_is_unverifiable(self, tmp_path: Path) -> None:
        record = self._record(tmp_path, {"sysctl_table_root": 0x3000})
        assert record.symbols["sysctl_table_root"]["verdict"] == "answered_unverifiable"

    def test_zero_gt_address_is_not_an_oracle(self, tmp_path: Path) -> None:
        _write_gt(tmp_path, "z", {"log_buf": 0, "super_blocks": 0x2000})
        gt = matrix.load_ground_truth(tmp_path / "z.lime", None)
        assert gt == {"super_blocks": 0x2000}

    def test_gt_loader_takes_extra_names(self, tmp_path: Path) -> None:
        _write_gt(tmp_path, "p", {"prb": 0x10, "log_buf": 0x20})
        assert matrix.load_ground_truth(tmp_path / "p.lime", None, ("prb",)) == {"prb": 0x10}


class TestVol3Consumed:
    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("4.17.0", True),
            ("4.18.0", False),
            ("6.1.128-generic", False),
            (None, True),
            ("garbage", True),
        ],
    )
    def test_afinfo_window(self, release: str | None, expected: bool) -> None:
        assert matrix.vol3_consumed_on_this_release("tcp4_seq_afinfo", release) is expected

    def test_unscoped_name_is_always_consumed(self) -> None:
        assert matrix.vol3_consumed_on_this_release("init_mm", "6.1.0")

    def test_flag_lands_in_record_and_csv(self, tmp_path: Path) -> None:
        result = _result(synthesized={}, kallsyms={}, kernel_version="6.1.0")
        record = matrix.record_for(result, tmp_path / "d.lime", None, 1.0)
        assert record.symbols["udp6_seq_afinfo"]["vol3_consumed_on_this_release"] is False
        assert record.symbols["init_mm"]["vol3_consumed_on_this_release"] is True
        out = tmp_path / "m.csv"
        matrix.write_csv(out, [record])
        rows = {r["symbol"]: r for r in csv.DictReader(out.open(encoding="utf-8"))}
        assert rows["udp6_seq_afinfo"]["vol3_consumed_on_this_release"] == "False"
        assert rows["init_mm"]["vol3_consumed_on_this_release"] == "True"

    def test_summary_counts_unconsumed_dumps(self, tmp_path: Path) -> None:
        result = _result(synthesized={}, kallsyms={}, kernel_version="6.1.0")
        record = matrix.record_for(result, tmp_path / "d.lime", None, 1.0)
        summary = matrix.summarise([record])
        assert summary["per_symbol"]["tcp4_seq_afinfo"]["dumps_not_vol3_consumed"] == 1
        assert summary["per_symbol"]["init_mm"]["dumps_not_vol3_consumed"] == 0

    def test_tex_daggers_release_scoped_names(self, tmp_path: Path) -> None:
        record = matrix.record_for(
            _result(synthesized={}, kallsyms={}), tmp_path / "d.lime", None, 1.0
        )
        out = tmp_path / "m.tex"
        matrix.write_tex(out, matrix.summarise([record]))
        text = out.read_text(encoding="utf-8")
        assert "tcp4\\_seq\\_afinfo}$^\\dagger$" in text
        assert "init\\_mm}$^\\dagger$" not in text


# --------------------------------------------------------------------------
# task 2: the VMCOREINFO-adopted report
# --------------------------------------------------------------------------
def _classify(name: str, **overrides: Any) -> tuple[str, dict[str, Any]]:
    kwargs: dict[str, Any] = {
        "note_accepted": True,
        "note_symbols": {},
        "adopted": (),
        "emitted": {},
        "ground_truth": {},
    }
    kwargs.update(overrides)
    return matrix.classify_vmcoreinfo(name, **kwargs)


class TestClassifyVmcoreinfo:
    def test_no_note(self) -> None:
        assert _classify("prb", note_accepted=False)[0] == "no_note"

    def test_adopted_matching_gt_is_true_positive(self) -> None:
        verdict, detail = _classify(
            "prb",
            note_symbols={"prb": 5},
            adopted={"prb"},
            emitted={"prb": 5},
            ground_truth={"prb": 5},
        )
        assert verdict == "true_positive"
        assert detail["adopted"] == 5
        assert "note_vs_emitted" not in detail

    def test_adopted_contradicting_gt_is_false_positive(self) -> None:
        verdict, _ = _classify(
            "log_buf",
            note_symbols={"log_buf": 5},
            adopted={"log_buf"},
            emitted={"log_buf": 5},
            ground_truth={"log_buf": 6},
        )
        assert verdict == "false_positive"

    def test_adopted_without_gt_is_unverifiable(self) -> None:
        verdict, _ = _classify("prb", note_symbols={"prb": 5}, adopted={"prb"})
        assert verdict == "answered_unverifiable"

    def test_not_in_note_is_not_present(self) -> None:
        verdict, _ = _classify(
            "log_first_idx", note_symbols={"prb": 5}, ground_truth={"log_first_idx": 9}
        )
        assert verdict == "not_present"

    def test_in_note_already_in_table_is_kallsyms_had(self) -> None:
        verdict, _ = _classify("prb", note_symbols={"prb": 5}, emitted={"prb": 5})
        assert verdict == "kallsyms_had"

    def test_in_note_missing_from_profile_is_missed(self) -> None:
        verdict, _ = _classify("prb", note_symbols={"prb": 5}, ground_truth={"prb": 5})
        assert verdict == "missed"

    def test_emitted_fallback_and_disagreement_flag(self) -> None:
        verdict, detail = _classify(
            "clear_seq",
            adopted={"clear_seq"},
            emitted={"clear_seq": 7},
            ground_truth={"clear_seq": 7},
        )
        assert verdict == "true_positive"
        assert detail["adopted"] == 7
        _, detail = _classify(
            "clear_seq",
            note_symbols={"clear_seq": 8},
            adopted={"clear_seq"},
            emitted={"clear_seq": 7},
        )
        assert "note_vs_emitted" in detail


class TestVmcoreinfoReport:
    def _record(self, tmp_path: Path, *, note: bool = True) -> Any:
        _write_gt(tmp_path, "d", {"prb": 0x100, "clear_seq": 0x200, "log_buf": 0x300})
        facts = SimpleNamespace(
            symbols={"prb": 0x100, "clear_seq": 0x999, "printk_rb_static": 0x400}
        )
        metadata = (
            {VMCOREINFO_ADOPTED_KEY: {"provenance": "vmcoreinfo", "symbols": ["clear_seq", "prb"]}}
            if note
            else {}
        )
        result = _result(
            synthesized={},
            kallsyms={},
            metadata=metadata,
            vmcoreinfo=facts if note else None,
            emitted={"prb": 0x100, "clear_seq": 0x999, "printk_rb_static": 0x400},
        )
        return matrix.record_for(result, tmp_path / "d.lime", None, 1.0)

    def test_record_carries_every_report_name(self, tmp_path: Path) -> None:
        report = self._record(tmp_path).vmcoreinfo
        assert set(report) == set(matrix.VMCOREINFO_REPORT_NAMES)
        assert report["prb"]["verdict"] == "true_positive"
        assert report["clear_seq"]["verdict"] == "false_positive"
        assert report["printk_rb_static"]["verdict"] == "kallsyms_had"
        assert report["log_buf"]["verdict"] == "not_present"

    def test_no_note_record(self, tmp_path: Path) -> None:
        report = self._record(tmp_path, note=False).vmcoreinfo
        assert {e["verdict"] for e in report.values()} == {"no_note"}

    def test_summary_is_separate_from_completion_rates(self, tmp_path: Path) -> None:
        record = self._record(tmp_path)
        vsum = matrix.summarise_vmcoreinfo([record])
        assert vsum["per_symbol"]["prb"]["precision"] == 1.0
        assert vsum["precision"] == 0.5
        assert vsum["verdict_totals"]["false_positive"] == 1
        completion = matrix.summarise([record])
        assert "prb" not in completion["per_symbol"]
        assert completion["verdict_totals"].get("false_positive", 0) == 0

    def test_record_without_report_is_skipped(self) -> None:
        empty = matrix.DumpRecord(dump_id="x", path="")
        assert matrix.summarise_vmcoreinfo([empty])["dumps_reported"] == 0

    def test_writers(self, tmp_path: Path) -> None:
        record = self._record(tmp_path)
        prefix = tmp_path / "out" / "matrix"
        prefix.parent.mkdir()
        csv_path = matrix.vmcoreinfo_output_path(prefix, ".csv")
        tex_path = matrix.vmcoreinfo_output_path(prefix, ".tex")
        assert csv_path.name == "matrix_vmcoreinfo.csv"
        matrix.write_vmcoreinfo_csv(csv_path, [record])
        rows = {r["symbol"]: r for r in csv.DictReader(csv_path.open(encoding="utf-8"))}
        assert rows["prb"]["verdict"] == "true_positive"
        assert rows["prb"]["adopted"] == "0x100"
        assert rows["clear_seq"]["ground_truth"] == "0x200"
        matrix.write_vmcoreinfo_tex(tex_path, matrix.summarise_vmcoreinfo([record]))
        text = tex_path.read_text(encoding="utf-8")
        assert "tab:vmcoreinfo-adopted" in text
        assert "printk\\_rb\\_static" in text

    def test_resumed_record_without_report_round_trips(self) -> None:
        raw: dict[str, Any] = {"dump_id": "x", "path": "", "symbols": {}}
        assert matrix.DumpRecord(**raw).vmcoreinfo == {}
