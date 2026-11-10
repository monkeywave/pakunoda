"""``extract --force-recovery``: parsing, the gates it opens, and the cross-check.

Production mode, so two properties carry the whole design and both are pinned
here: forcing a tier never changes the emitted symbol table on a table that
already has every answer (gap-fill keeps kallsyms' values), and forcing the
synthesis never blinds it (that is the evaluation-only
``verify_data_symbol_recovery``, which stays off both front ends).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

import pakunoda.pipeline as pipeline
import pakunoda.pipeline_stages.post_merge_tiers as post_merge_tiers
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.cli import main
from pakunoda.config import PakunodaConfig
from pakunoda.core.type_store import TypeStore
from pakunoda.forced_recovery import (
    FORCE_RECOVERY_TIERS,
    FORCED_RECOVERY_CROSSCHECK_KEY,
    ForcedRecoveryLedger,
    disagreement_warnings,
    resolve_force_recovery_spec,
)
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline, PipelineResult
from pakunoda.pipeline_stages import merged_tiers, synthesis_stage, table_carves
from pakunoda.pipeline_stages import symbol_table as symbol_table_stage
from pakunoda.pipeline_stages.keys import COMPLETION_BLINDED_NAMES_KEY, SYSTEM_MAP_RESIDUE_KEY
from pakunoda.pipeline_stages.synthesis import _record_forced_ksymtab
from pakunoda.symbol_synthesis.proc_net import ProcNetRecovery
from pakunoda.symbol_synthesis.symbol_sets import PROC_NET_OPTIONAL
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_table,
)
from tests.unit.test_pipeline_verify_recovery import (
    _INIT_TASK,
    _KALLSYMS_MODULES,
    _RECOVERED_MODULES,
    _STEXT,
    _complete_kallsyms_table,
    _RecordingSynthesis,
)

_ARCH = X86_64Arch()
_ANCHOR = InitTaskResult(va=_INIT_TASK, phys=0x200_0000, va_to_pa_delta=0xFFFF_FFFF_8000_0000)
_UNSATISFIED = "pakunoda.core.constants.unsatisfied_required_symbols"


def _forcing(*tiers: str) -> PakunodaConfig:
    return PakunodaConfig(force_recovery_tiers=frozenset(tiers))


def _forced_result(*tiers: str) -> PipelineResult:
    result = PipelineResult()
    result.forced_recovery = ForcedRecoveryLedger(frozenset(tiers))
    return result


# ---------------------------------------------------------------------------
# Spec parsing and config
# ---------------------------------------------------------------------------


class TestSpec:
    def test_all_names_every_tier(self) -> None:
        assert resolve_force_recovery_spec("all") == frozenset(FORCE_RECOVERY_TIERS)

    def test_a_list_names_exactly_those(self) -> None:
        assert resolve_force_recovery_spec("ksymtab, Residue") == {"ksymtab", "residue"}

    def test_unknown_lists_the_valid_names(self) -> None:
        with pytest.raises(ValueError, match="bogus.*page-cache-map.*all"):
            resolve_force_recovery_spec("ksymtab,bogus")

    def test_config_forces_reads_the_set(self) -> None:
        assert _forcing("residue").forces("residue")
        assert not _forcing("residue").forces("ksymtab")
        assert not PakunodaConfig().forces("residue")

    def test_demand_gate_lifts_on_force_or_verification(self) -> None:
        assert _forcing("residue").lifts_demand_gate("residue")
        assert PakunodaConfig(verify_data_symbol_recovery=True).lifts_demand_gate("x")
        assert not PakunodaConfig().lifts_demand_gate("residue")


class TestCli:
    @staticmethod
    def _invoke(tmp_path: Path, *args: str) -> tuple[Any, MagicMock]:
        dump = tmp_path / "dump.raw"
        dump.write_bytes(b"\0" * 16)
        with patch("pakunoda.cli.Pipeline") as mock_pipeline:
            mock_pipeline.return_value.run.return_value = PipelineResult(timed_out=True)
            outcome = CliRunner().invoke(main, ["extract", str(dump), *args])
        return outcome, mock_pipeline

    @staticmethod
    def _config(mock_pipeline: MagicMock) -> PakunodaConfig:
        config: PakunodaConfig = mock_pipeline.return_value.run.call_args.args[1]
        return config

    def test_no_value_means_all(self, tmp_path: Path) -> None:
        _, mock_pipeline = self._invoke(tmp_path, "--force-recovery")
        assert self._config(mock_pipeline).force_recovery_tiers == frozenset(FORCE_RECOVERY_TIERS)

    def test_a_list(self, tmp_path: Path) -> None:
        _, mock_pipeline = self._invoke(tmp_path, "--force-recovery", "ksymtab,proc-net")
        assert self._config(mock_pipeline).force_recovery_tiers == {"ksymtab", "proc-net"}

    def test_absent_means_nothing_forced(self, tmp_path: Path) -> None:
        _, mock_pipeline = self._invoke(tmp_path)
        assert self._config(mock_pipeline).force_recovery_tiers == frozenset()

    def test_unknown_tier_is_a_usage_error(self, tmp_path: Path) -> None:
        outcome, mock_pipeline = self._invoke(tmp_path, "--force-recovery", "bogus")
        assert outcome.exit_code == 2
        assert "proc-net" in outcome.output
        mock_pipeline.return_value.run.assert_not_called()

    @pytest.mark.parametrize("spec", ["", " , "])
    def test_an_explicitly_empty_spec_is_a_usage_error(
        self,
        tmp_path: Path,
        spec: str,
    ) -> None:
        """F7: an empty value used to force every tier in silence."""
        outcome, mock_pipeline = self._invoke(tmp_path, f"--force-recovery={spec}")
        assert outcome.exit_code == 2
        assert "--force-recovery=all" in outcome.output
        mock_pipeline.return_value.run.assert_not_called()

    def test_a_swallowed_dump_path_gets_a_placement_hint(self, tmp_path: Path) -> None:
        """F7: ``extract --force-recovery dump.raw`` hands click the path as the spec."""
        dump = tmp_path / "dump.raw"
        dump.write_bytes(b"\0" * 16)
        with patch("pakunoda.cli.Pipeline") as mock_pipeline:
            outcome = CliRunner().invoke(
                main, ["extract", "--force-recovery", str(dump), str(dump)]
            )
        assert outcome.exit_code == 2
        assert "put --force-recovery after the dump path" in outcome.output
        mock_pipeline.return_value.run.assert_not_called()

    def test_equals_all_still_names_every_tier(self, tmp_path: Path) -> None:
        _, mock_pipeline = self._invoke(tmp_path, "--force-recovery=all")
        assert self._config(mock_pipeline).force_recovery_tiers == frozenset(FORCE_RECOVERY_TIERS)

    def test_verification_stays_off_the_cli(self, tmp_path: Path) -> None:
        _, mock_pipeline = self._invoke(tmp_path, "--force-recovery")
        assert self._config(mock_pipeline).verify_data_symbol_recovery is False


# ---------------------------------------------------------------------------
# The ledger
# ---------------------------------------------------------------------------


class TestLedger:
    def test_report_sorts_every_answer(self) -> None:
        ledger = ForcedRecoveryLedger(frozenset({"ksymtab", "residue"}))
        ledger.record(
            "ksymtab", {"a": 1, "b": 2, "c": 3}, {"d": "no entry", "a": "x"}, present={"a", "b"}
        )
        report = ledger.report({"a": 1, "b": 5})
        assert report["ksymtab"] == {
            "ran": True,
            "agree": ["a"],
            "disagree": {"b": {"tier": "0x2", "table": "0x5"}},
            "tier_only": ["c"],
            "refused": {"d": "no entry"},
        }
        assert report["residue"]["ran"] is False

    def test_unforced_tiers_are_not_recorded(self) -> None:
        ledger = ForcedRecoveryLedger(frozenset({"ksymtab"}))
        ledger.record("residue", {"a": 1}, present=())
        assert set(ledger.report({})) == {"ksymtab"}

    def test_a_name_the_tier_itself_filled_is_tier_only(self) -> None:
        """The table shows the tier's own value there, so agreement is vacuous."""
        ledger = ForcedRecoveryLedger(frozenset({"ksymtab"}))
        ledger.record("ksymtab", {"a": 1, "b": 2}, present={"a"})
        report = ledger.report({"a": 1, "b": 2})["ksymtab"]
        assert (report["agree"], report["tier_only"]) == (["a"], ["b"])

    def test_tier_refusal_is_reported(self) -> None:
        ledger = ForcedRecoveryLedger(frozenset({"ksymtab"}))
        ledger.refuse_tier("ksymtab", "__ksymtab rejected: no table")
        assert ledger.report({})["ksymtab"]["tier_refusal"] == "__ksymtab rejected: no table"

    def test_one_warning_per_disagreement(self) -> None:
        ledger = ForcedRecoveryLedger(frozenset({"ksymtab"}))
        ledger.record("ksymtab", {"a": 1, "b": 2}, present={"a", "b"})
        warnings = disagreement_warnings(ledger.report({"a": 9, "b": 8}))
        assert warnings == [
            "forced tier ksymtab disagrees with the table on a: tier 0x1, table 0x9",
            "forced tier ksymtab disagrees with the table on b: tier 0x2, table 0x8",
        ]

    def test_an_empty_ledger_is_inactive_and_records_nothing(self) -> None:
        ledger = ForcedRecoveryLedger()
        ledger.record("ksymtab", {"a": 1}, present=())
        assert not ledger.active
        assert ledger.report({}) == {}


# ---------------------------------------------------------------------------
# Each gate opens under its tier, on a table that needs nothing
# ---------------------------------------------------------------------------


class TestGatesOpen:
    def test_page_cache_map(self) -> None:
        recover = MagicMock(return_value=(None, "no region"))
        with (
            patch(_UNSATISFIED, return_value=[]),
            patch.object(merged_tiers, "recover_page_cache_system_map", recover),
        ):
            merged_tiers._merge_page_cache_system_map(
                PipelineResult(), MagicMock(), _ARCH, PakunodaConfig(), {}
            )
            assert recover.call_count == 0
            result = _forced_result("page-cache-map")
            merged_tiers._merge_page_cache_system_map(
                result, MagicMock(), _ARCH, _forcing("page-cache-map"), {}
            )
        recover.assert_called_once()
        assert result.forced_recovery is not None
        report = result.forced_recovery.report({})["page-cache-map"]
        assert report["tier_refusal"] == "System.map rejected: no region"

    def test_residue_records_its_offered_answers(self) -> None:
        def adopt(
            *_a: Any, offered_sink: dict[str, int] | None = None, **_k: Any
        ) -> dict[str, Any]:
            if offered_sink is not None:
                offered_sink["foo"] = 0x10
            return {"symbols": []}

        result = _forced_result("residue")
        with (
            patch(_UNSATISFIED, return_value=[]),
            patch.object(merged_tiers, "adopt_system_map_residue", side_effect=adopt) as m,
        ):
            merged_tiers._merge_system_map_residue(
                PipelineResult(), MagicMock(), _ARCH, PakunodaConfig(), {}, [], 0
            )
            assert m.call_count == 0
            merged_tiers._merge_system_map_residue(
                result, MagicMock(), _ARCH, _forcing("residue"), {"foo": 0x10}, [], 0
            )
        m.assert_called_once()
        assert result.metadata[SYSTEM_MAP_RESIDUE_KEY]["forced_by_verify"] is False
        assert result.forced_recovery is not None
        assert result.forced_recovery.report({"foo": 0x10})["residue"]["agree"] == ["foo"]

    @pytest.mark.parametrize("require_suppliable", [False, True])
    def test_ksymtab(self, require_suppliable: bool) -> None:
        carve = MagicMock(return_value=(None, "no table"))
        with (
            patch(_UNSATISFIED, return_value=[]),
            patch.object(table_carves, "carve_ksymtab", carve),
        ):
            for config in (PakunodaConfig(), _forcing("ksymtab")):
                table_carves._merge_ksymtab(
                    PipelineResult(),
                    MagicMock(),
                    _ARCH,
                    config,
                    {},
                    0,
                    classes=None,
                    require_suppliable=require_suppliable,
                )
        carve.assert_called_once()

    def test_ksymtab_lists_percpu_gaps_and_compares_exports(self) -> None:
        result = _forced_result("ksymtab")
        _record_forced_ksymtab(
            result, {"a": 1, "pc_known": 0x40}, {"a": 1}, {"pc_known": 0x99, "pc_new": 0}
        )
        assert result.forced_recovery is not None
        report = result.forced_recovery.report({"a": 1, "pc_known": 0x40, "pc_new": 0})
        assert report["ksymtab"]["agree"] == ["a"]
        assert report["ksymtab"]["tier_only"] == ["pc_new"]
        assert report["ksymtab"]["disagree"] == {}

    def test_tracepoints(self) -> None:
        delta = MagicMock(return_value=None)
        result = _forced_result("tracepoints")
        with (
            patch(_UNSATISFIED, return_value=[]),
            patch.object(table_carves, "_ksymtab_va_pa_delta", delta),
        ):
            table_carves._merge_tracepoints(
                PipelineResult(), MagicMock(), _ARCH, PakunodaConfig(), {}, 0
            )
            assert delta.call_count == 0
            table_carves._merge_tracepoints(
                result, MagicMock(), _ARCH, _forcing("tracepoints"), {}, 0
            )
        delta.assert_called_once()
        assert result.forced_recovery is not None
        assert "tier_refusal" in result.forced_recovery.report({})["tracepoints"]

    def test_hardware_pre_synthesis_carve(self) -> None:
        carve = MagicMock(return_value=None)
        with (
            patch(_UNSATISFIED, return_value=[]),
            patch.object(table_carves, "carve_hardware_anchors", carve),
        ):
            for forced in (False, True):
                table_carves._maybe_carve_hardware_anchor(
                    MagicMock(), _ARCH, PipelineResult(), {}, 0, MagicMock(), forced=forced
                )
        carve.assert_called_once()

    def test_hardware_on_demand_carver(self) -> None:
        with patch(_UNSATISFIED, return_value=[]):
            closed = synthesis_stage._seeks_hardware_tables(
                PipelineResult(), _ARCH, {}, PakunodaConfig()
            )
            opened = synthesis_stage._seeks_hardware_tables(
                PipelineResult(), _ARCH, {}, _forcing("hardware")
            )
        assert closed is False
        assert opened is True
        assert (
            table_carves._on_demand_table_carver(
                MagicMock(), _ARCH, PipelineResult(), seek_tables=False
            )
            is None
        )
        assert (
            table_carves._on_demand_table_carver(
                MagicMock(), _ARCH, PipelineResult(), seek_tables=True
            )
            is not None
        )

    def test_proc_net_runs_on_a_complete_table_after_the_synthesis(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(
            return_value=ProcNetRecovery(
                symbols={"tcp_seq_ops": 0x1, "udp_seq_ops": 0x2},
                refusals={"x": "absent"},
                capture_specific={},
            )
        )
        monkeypatch.setattr(post_merge_tiers, "recover_proc_net_symbols", recover)
        table = {
            "init_net": 0xFFFF_FFFF_8100_0000,
            "tcp_seq_ops": 0x1,
            "udp_seq_ops": 0x9,
            "tcp6_seq_ops": 0x3,
            "udp6_seq_ops": 0x4,
        }
        result = _forced_result("proc-net")
        result.kernel_version = "6.1.0"
        result.metadata[SYNTHESIZED_SYMBOLS_KEY] = {}
        _run_proc_net_tier(result, dict(table))
        assert recover.call_count == 0
        symbols = dict(table)
        _run_proc_net_tier(result, symbols, forced=True)
        recover.assert_called_once()
        # Every /proc/net seq_ops name is asked for, present or not -- and
        # only those: the timekeeper group has its own step and tier.
        assert recover.call_args.kwargs["wanted"] == PROC_NET_OPTIONAL
        assert "tk_core" not in recover.call_args.kwargs["wanted"]
        assert symbols == table  # gap-fill: the table keeps its own udp_seq_ops
        assert result.forced_recovery is not None
        report = result.forced_recovery.report(symbols)["proc-net"]
        assert report["agree"] == ["tcp_seq_ops"]
        assert report["disagree"] == {"udp_seq_ops": {"tier": "0x2", "table": "0x9"}}
        assert report["refused"] == {"x": "absent"}


# ---------------------------------------------------------------------------
# End to end over stubs: the synthesis and the report
# ---------------------------------------------------------------------------


def _symbols_store(**kwargs: Any) -> MagicMock:
    """An `ISFGenerator` double whose ISF carries the symbols it was given."""
    store = TypeStore()
    store.symbols = {
        name: {"address": address} for name, address in (kwargs.get("symbols") or {}).items()
    }
    generator = MagicMock()
    generator.generate.return_value = store
    generator.symbol_aliases = []
    return generator


def _run(config: PakunodaConfig) -> tuple[PipelineResult, _RecordingSynthesis]:
    """Drive the BTF branch over a kallsyms-ALL table with real ISF symbols."""
    synthesis = _RecordingSynthesis()
    with (
        patch("pakunoda.pipeline.MemoryDump") as mock_dump,
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
        patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
        patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
        patch("pakunoda.pipeline.ISFGenerator", side_effect=_symbols_store),
        patch(
            "pakunoda.pipeline_stages.emit.validate_isf",
            return_value=ValidationResult(is_valid=True),
        ),
        patch("pakunoda.pipeline_stages.synthesis_stage.compute_banner_va", return_value=_STEXT),
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=_ANCHOR
        ),
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols",
            side_effect=synthesis,
        ),
    ):
        mock_dump.return_value = mock_dump_context()
        mock_banner.return_value.scan.return_value = [banner_result()]
        mock_dtb.return_value.can_run.return_value = False
        mock_btf.return_value.scan.return_value = [btf_result()]
        mock_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms.return_value.can_run.return_value = True
        mock_kallsyms.return_value.scan.return_value = [
            kallsyms_result(symbols=_complete_kallsyms_table())
        ]
        result = Pipeline().run(Path("/fake/dump.raw"), config)
    return result, synthesis


@pytest.fixture(scope="module")
def runs() -> tuple[PipelineResult, PipelineResult, _RecordingSynthesis]:
    normal, _ = _run(PakunodaConfig(arch="x86_64"))
    forced, synthesis = _run(
        PakunodaConfig(arch="x86_64", force_recovery_tiers=frozenset({"synthesis"}))
    )
    return normal, forced, synthesis


class TestEndToEnd:
    def test_default_run_carries_no_report(
        self,
        runs: tuple[PipelineResult, PipelineResult, _RecordingSynthesis],
    ) -> None:
        normal, _, _ = runs
        assert normal.isf_json is not None
        assert FORCED_RECOVERY_CROSSCHECK_KEY not in normal.metadata

    def test_emitted_symbols_are_identical(
        self,
        runs: tuple[PipelineResult, PipelineResult, _RecordingSynthesis],
    ) -> None:
        normal, forced, _ = runs
        assert forced.isf_json is not None and normal.isf_json is not None
        assert forced.isf_json["symbols"] == normal.isf_json["symbols"]
        assert forced.isf_json["symbols"]["modules"]["address"] == _KALLSYMS_MODULES

    def test_synthesis_ran_unblinded(
        self,
        runs: tuple[PipelineResult, PipelineResult, _RecordingSynthesis],
    ) -> None:
        _, forced, synthesis = runs
        assert len(synthesis.calls) == 1
        seen = synthesis.symbol_tables[0]
        assert seen is not None and "modules" in seen and "init_task" in seen
        assert COMPLETION_BLINDED_NAMES_KEY not in forced.metadata

    def test_report_is_populated_and_warns(
        self,
        runs: tuple[PipelineResult, PipelineResult, _RecordingSynthesis],
    ) -> None:
        _, forced, _ = runs
        report = forced.metadata[FORCED_RECOVERY_CROSSCHECK_KEY]["synthesis"]
        assert report["agree"] == ["init_task"]
        assert report["disagree"] == {
            "modules": {"tier": hex(_RECOVERED_MODULES), "table": hex(_KALLSYMS_MODULES)}
        }
        assert "socket_file_ops" in report["refused"]
        assert any(
            w.startswith("forced tier synthesis disagrees with the table on modules")
            for w in forced.warnings
        )


def _run_proc_net_tier(
    result: PipelineResult, symbols: dict[str, int], *, forced: bool = False
) -> None:
    inputs = synthesis_stage._post_merge_tier_inputs(
        result, MagicMock(), _ARCH, symbols, MagicMock(), 0, _ANCHOR, forces=lambda _tier: forced
    )
    post_merge_tiers.run_post_merge_tier(post_merge_tiers.PROC_NET_TIER, inputs)


def test_a_proc_net_tier_that_raises_is_a_tier_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F3: the exception path tells the ledger, like every other rejected tier."""

    def explode(*_args: Any, **_kwargs: Any) -> str | None:
        raise pipeline.PakunodaError("modules list unreadable")

    monkeypatch.setattr(post_merge_tiers, "_proc_net_anchors", explode)
    result = _forced_result("proc-net")
    result.kernel_version = "6.1.0"
    _run_proc_net_tier(result, {}, forced=True)
    message = "/proc/net object recovery failed: modules list unreadable"
    assert result.warnings == [message]
    assert result.forced_recovery.report({})["proc-net"]["tier_refusal"] == message


def test_reject_tier_tells_the_ledger_and_the_operator() -> None:
    result = _forced_result("ksymtab")
    symbol_table_stage._reject_tier(result, "ksymtab", "__ksymtab rejected: no table")
    assert result.warnings == ["__ksymtab rejected: no table"]
    assert result.forced_recovery.report({})["ksymtab"]["tier_refusal"] == (
        "__ksymtab rejected: no table"
    )
