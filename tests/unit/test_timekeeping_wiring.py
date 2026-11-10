"""Wiring of the timekeeper recovery (`recovery.timekeeping`) into the synthesis and pipeline.

The three routes themselves are tested against bytes in
`tests/unit/recovery/test_timekeeping.py`. Here only the gates around them are:
the ``tk_core``/``timekeeper_data`` alternative group, forcing, verify-mode
blinding, the post-merge tier, publication (de-shifted once) and typing. The
decision is stubbed at `recover_timekeeper` (or at `_resolve_timekeeping` where
the question is only *whether* the work ran), so every expectation below is a
literal, not something derived from the code under test.

Built on the image of `test_data_symbols_static_recoveries` (x86_64, KASLR
shift 0x0100_0000, image base 0xFFFF_FFFF_8000_0000).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import pakunoda.pipeline_stages.post_merge_tiers as post_merge_tiers
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import (
    SYMBOL_ALTERNATIVE_GROUPS,
    TIMEKEEPING_ALTERNATIVE_GROUP,
    VOL3_REQUIRED_SYMBOLS,
)
from pakunoda.core.translate import MapRegime, VirtualTranslator
from pakunoda.errors import PakunodaError
from pakunoda.forced_recovery import ForcedRecoveryLedger
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, PipelineResult
from pakunoda.pipeline_stages import synthesis_stage
from pakunoda.pipeline_stages.keys import TIMEKEEPING_OBJECTS_KEY, TIMEKEEPING_PROVENANCE
from pakunoda.pipeline_stages.synthesis import (
    _blind_to_completion_targets,
    _completion_blinded_names,
    _record_forced_synthesis,
)
from pakunoda.recovery.timekeeping import TimekeepingResult, Verdict
from pakunoda.symbol_synthesis import timekeeping
from pakunoda.symbol_synthesis.code_reads import _executable_predicate
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.proc_net import ProcNetRecovery
from pakunoda.symbol_synthesis.readers import _VaReader
from pakunoda.symbol_synthesis.symbol_sets import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    PROC_NET_OPTIONAL,
    STATIC_OBJECT_OPTIONAL,
    TIMEKEEPING_SYMBOLS,
)
from pakunoda.symbol_synthesis.timekeeping import (
    TIMEKEEPING_WITHHELD_WARNING,
    TimekeepingRecovery,
    _TimekeepingReads,
    recover_timekeeping_symbols,
    timekeeping_group_missing,
)
from tests.unit import test_data_symbols_static_recoveries as base
from tests.unit.generators.test_isf_generator_symbol_contract import _table
from tests.unit.test_pipeline_pointer_following import _StubDump

_ARCH = X86_64Arch()
#: Runtime VA of the core container in the stub image, and its link-frame value
#: (runtime minus the 0x0100_0000 KASLR shift).
_TK_RUNTIME = 0xFFFF_FFFF_8300_6D80
_TK_LINK = 0xFFFF_FFFF_8200_6D80
#: A text symbol so the synthesis has a symbol table (and so a function reader).
_TEXT_TABLE = {"_stext": 0xFFFF_FFFF_8000_E000 - 0x0100_0000}


class _FakeLayout:
    """Stands in for `TimekeeperLayout.from_btf`'s success: the stub BTF has none."""

    @staticmethod
    def from_btf(_btf: Any, *, pointer_size: int) -> object:
        assert pointer_size == 8
        return object()


def _decide(verdict: Verdict, symbol: str = "tk_core") -> MagicMock:
    address = _TK_RUNTIME if verdict is Verdict.PUBLISHED else None
    return MagicMock(
        return_value=TimekeepingResult(
            verdict, symbol, address, "2 getters and offsets[] agree on 0x0", ("note",)
        )
    )


def _synthesize(
    symbols: dict[str, int] | None,
    *,
    force: bool = False,
) -> tuple[dict[str, int], dict[str, str]]:
    refusals: dict[str, str] = {}
    found = synthesize_data_symbols(
        base._dump(),
        base._ARCH,
        base._anchor(),
        base._SHIFT,
        base._btf(),
        refusal_sink=refusals,
        symbols=symbols,
        force_timekeeping=force,
    )
    return found, refusals


@pytest.fixture
def resolver(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Records whether the timekeeping work ran at all."""
    fake = MagicMock(return_value=({}, {}))
    monkeypatch.setattr(timekeeping, "_resolve_timekeeping", fake)
    return fake


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """The routes publish ``tk_core`` at `_TK_RUNTIME`."""
    monkeypatch.setattr(timekeeping, "TimekeeperLayout", _FakeLayout)
    decide = _decide(Verdict.PUBLISHED)
    monkeypatch.setattr(timekeeping, "recover_timekeeper", decide)
    return decide


# --- the decoupled sets -----------------------------------------------------------


class TestTheSets:
    def test_the_group_is_the_two_names(self) -> None:
        assert {"tk_core", "timekeeper_data"} == TIMEKEEPING_SYMBOLS

    def test_optional_is_the_two_families(self) -> None:
        # R242 2026-10-09 (owner-approved): the static-object family is the third.
        assert (
            PROC_NET_OPTIONAL | {"tk_core", "timekeeper_data"} | STATIC_OBJECT_OPTIONAL
            == OPTIONAL_SYNTHESIZABLE_SYMBOLS
        )
        assert PROC_NET_OPTIONAL.isdisjoint({"tk_core", "timekeeper_data"})
        assert STATIC_OBJECT_OPTIONAL.isdisjoint(PROC_NET_OPTIONAL | {"tk_core", "timekeeper_data"})

    @pytest.mark.parametrize(
        ("present", "missing"),
        [
            (None, True),
            (set(), True),
            ({"init_task"}, True),
            ({"tk_core"}, False),
            ({"timekeeper_data"}, False),
            ({"tk_core", "timekeeper_data"}, False),
        ],
    )
    def test_either_name_closes_the_group(self, present: set[str] | None, missing: bool) -> None:
        assert timekeeping_group_missing(present) is missing

    def test_the_group_is_registered_with_the_general_mechanism(self) -> None:
        assert TIMEKEEPING_ALTERNATIVE_GROUP in SYMBOL_ALTERNATIVE_GROUPS
        assert frozenset().union(*TIMEKEEPING_ALTERNATIVE_GROUP) == TIMEKEEPING_SYMBOLS

    def test_registration_cannot_change_the_required_symbol_gate(self) -> None:
        """`unsatisfied_required_symbols` consults groups only for required names."""
        assert TIMEKEEPING_SYMBOLS.isdisjoint(VOL3_REQUIRED_SYMBOLS)


class _Windows:
    """A translator reduced to the two questions `_executable_predicate` asks."""

    def __init__(self, image: set[int], regimes: dict[int, MapRegime | None]) -> None:
        self._image = image
        self._regimes = regimes

    def in_image_window(self, va: int) -> bool:
        return va in self._image

    def regime(self, va: int) -> MapRegime | None:
        return self._regimes.get(va)


class TestExecutablePredicate:
    """Identity k's "could be code" test: the image window or vmalloc/module space."""

    def test_an_image_address_classified_linear_is_executable(self) -> None:
        """x86-32: the image lies inside the linear window, so `regime` says LINEAR."""
        windows = _Windows({0xC100_0000}, {0xC100_0000: MapRegime.LINEAR})
        assert _executable_predicate(windows)(0xC100_0000)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("regime", "expected"),
        [
            (MapRegime.VMALLOC, True),
            (MapRegime.LINEAR, False),
            (None, False),
        ],
    )
    def test_outside_the_image_only_vmalloc_counts(
        self,
        regime: MapRegime | None,
        expected: bool,
    ) -> None:
        windows = _Windows(set(), {0x1000: regime})
        assert _executable_predicate(windows)(0x1000) is expected  # type: ignore[arg-type]

    def test_an_image_regime_address_is_executable(self) -> None:
        windows = _Windows({0x2000}, {0x2000: MapRegime.IMAGE})
        assert _executable_predicate(windows)(0x2000)  # type: ignore[arg-type]


# --- the synthesis step's gate ----------------------------------------------------


class TestSynthesisGate:
    def test_no_work_when_tk_core_is_present(self, resolver: MagicMock) -> None:
        _synthesize({**_TEXT_TABLE, "tk_core": _TK_LINK})
        assert resolver.call_count == 0

    def test_no_work_when_timekeeper_data_is_present(self, resolver: MagicMock) -> None:
        _synthesize({**_TEXT_TABLE, "timekeeper_data": _TK_LINK})
        assert resolver.call_count == 0

    def test_runs_when_both_are_absent(self, resolver: MagicMock) -> None:
        _synthesize(dict(_TEXT_TABLE))
        assert resolver.call_count == 1

    def test_forcing_runs_it_on_a_table_that_has_tk_core(self, resolver: MagicMock) -> None:
        _synthesize({**_TEXT_TABLE, "tk_core": _TK_LINK}, force=True)
        assert resolver.call_count == 1

    def test_without_a_table_both_names_are_refused_with_a_reason(self) -> None:
        found, refusals = _synthesize(None)
        assert not TIMEKEEPING_SYMBOLS & found.keys()
        assert "no symbol table names the timekeeping getters" in refusals["tk_core"]
        assert "no symbol table names the timekeeping getters" in refusals["timekeeper_data"]
        assert refusals["tk_core"] == (
            "'tk_core' was not recovered: no symbol table names the timekeeping getters "
            "(ktime_get_real_seconds, getboottime64, ...) whose code locates it"
        )

    def test_without_a_btf_layout_both_names_are_refused(self) -> None:
        """The stub BTF has no timekeeper container at all."""
        found, refusals = _synthesize(dict(_TEXT_TABLE))
        assert not TIMEKEEPING_SYMBOLS & found.keys()
        assert "BTF gives no timekeeper layout" in refusals["tk_core"]


# --- publication -------------------------------------------------------------------


class TestPublication:
    def test_published_address_is_de_shifted_once(self, published: MagicMock) -> None:
        found, refusals = _synthesize(dict(_TEXT_TABLE))
        assert found["tk_core"] == 0xFFFF_FFFF_8200_6D80
        assert "tk_core" not in refusals
        published.assert_called_once()

    def test_a_6_17_answer_is_published_under_timekeeper_data(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(timekeeping, "TimekeeperLayout", _FakeLayout)
        monkeypatch.setattr(
            timekeeping, "recover_timekeeper", _decide(Verdict.PUBLISHED, "timekeeper_data")
        )
        found, _ = _synthesize(dict(_TEXT_TABLE))
        assert found["timekeeper_data"] == 0xFFFF_FFFF_8200_6D80
        assert "tk_core" not in found

    def test_withheld_is_said_to_be_withheld(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(timekeeping, "TimekeeperLayout", _FakeLayout)
        monkeypatch.setattr(timekeeping, "recover_timekeeper", _decide(Verdict.WITHHELD))
        found, refusals = _synthesize(dict(_TEXT_TABLE))
        assert "tk_core" not in found
        assert refusals["tk_core"].startswith("'tk_core' was withheld, not merely absent: ")
        assert "one route is not a recovery" in refusals["tk_core"]
        assert "{" not in TIMEKEEPING_WITHHELD_WARNING.format(symbol="s", reason="r")

    def test_refused_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(timekeeping, "TimekeeperLayout", _FakeLayout)
        monkeypatch.setattr(timekeeping, "recover_timekeeper", _decide(Verdict.REFUSED))
        found, refusals = _synthesize(dict(_TEXT_TABLE))
        assert "tk_core" not in found
        assert refusals["tk_core"].startswith("'tk_core' was not recovered: ")


# --- forced synthesis and the ledger -------------------------------------------


class TestForcedSynthesis:
    def test_forced_answer_agrees_with_the_same_table_value(self, published: MagicMock) -> None:
        table = {**_TEXT_TABLE, "tk_core": 0xFFFF_FFFF_8200_6D80}
        found, refusals = _synthesize(table, force=True)
        result = PipelineResult()
        result.forced_recovery = ForcedRecoveryLedger(frozenset({"synthesis"}))
        _record_forced_synthesis(result, found, refusals, table)
        report = result.forced_recovery.report(table)["synthesis"]
        assert "tk_core" in report["agree"]
        assert "tk_core" not in report["disagree"]

    def test_unforced_never_reaches_the_ledger_for_a_present_name(
        self,
        published: MagicMock,
    ) -> None:
        found, _ = _synthesize({**_TEXT_TABLE, "tk_core": 0xFFFF_FFFF_8200_6D80})
        assert "tk_core" not in found
        assert published.call_count == 0


# --- verify-mode blinding ------------------------------------------------------------


class TestVerifyModeBlinding:
    def test_both_names_are_blinded(self) -> None:
        table = {"tk_core": 1, "timekeeper_data": 2, "jiffies": 3}
        hidden = _completion_blinded_names(table, _ARCH)
        assert {"tk_core", "timekeeper_data"} <= hidden
        view, _ = _blind_to_completion_targets(table, _ARCH)
        assert view == {"jiffies": 3}

    def test_a_6_17_oracle_alone_is_blinded(self) -> None:
        """No tk_core in the table, so only the array can leak -- and must not."""
        view, hidden = _blind_to_completion_targets({"timekeeper_data": 2}, _ARCH)
        assert hidden == {"timekeeper_data"}
        assert view == {}


# --- the post-merge tier ---------------------------------------------------------------


_ANCHOR = InitTaskResult(
    va=0xFFFF_FFFF_8200_0000, phys=0x200_0000, va_to_pa_delta=0xFFFF_FFFF_8000_0000
)


def _run_timekeeping(
    result: PipelineResult,
    symbols: dict[str, int],
    btf: Any,
    init_task: InitTaskResult | None,
) -> None:
    _run_tier(post_merge_tiers.TIMEKEEPING_TIER, result, symbols, btf, init_task)


def _run_tier(
    spec: post_merge_tiers.TierSpec,
    result: PipelineResult,
    symbols: dict[str, int],
    btf: Any,
    init_task: InitTaskResult | None,
    *,
    forced: bool = False,
) -> None:
    inputs = synthesis_stage._post_merge_tier_inputs(
        result, MagicMock(), _ARCH, symbols, btf, 0, init_task, forces=lambda _tier: forced
    )
    post_merge_tiers.run_post_merge_tier(spec, inputs)


def _tier(
    monkeypatch: pytest.MonkeyPatch,
    table: dict[str, int],
    *,
    synthesized: bool = False,
    btf: Any = "btf",
    forced: bool = False,
) -> tuple[MagicMock, PipelineResult, dict[str, int]]:
    recover = MagicMock(
        return_value=TimekeepingRecovery(symbols={"tk_core": 0xFFFF_FFFF_8200_6D80}, refusals={})
    )
    monkeypatch.setattr(post_merge_tiers, "recover_timekeeping_symbols", recover)
    result = PipelineResult()
    result.forced_recovery = ForcedRecoveryLedger(frozenset({"synthesis"} if forced else ()))
    if synthesized:
        result.metadata[SYNTHESIZED_SYMBOLS_KEY] = {}
    symbols = dict(table)
    _run_timekeeping(result, symbols, None if btf is None else MagicMock(), _ANCHOR)
    return recover, result, symbols


class TestPostMergeTier:
    def test_runs_and_adopts_when_synthesis_did_not(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover, result, symbols = _tier(monkeypatch, {"init_task": 0xFFFF_FFFF_8200_0000})
        recover.assert_called_once()
        assert symbols["tk_core"] == 0xFFFF_FFFF_8200_6D80
        record = result.metadata[TIMEKEEPING_OBJECTS_KEY]
        assert record["provenance"] == TIMEKEEPING_PROVENANCE == "timekeeping-routes"
        assert record["symbols"] == ["tk_core"]
        assert "timekeeping_objects" in result.timings

    def test_skipped_when_the_synthesis_ran(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover, result, _ = _tier(monkeypatch, {}, synthesized=True)
        assert recover.call_count == 0
        assert TIMEKEEPING_OBJECTS_KEY not in result.metadata

    @pytest.mark.parametrize("name", ["tk_core", "timekeeper_data"])
    def test_skipped_when_either_name_is_present(
        self,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
    ) -> None:
        recover, result, _ = _tier(monkeypatch, {name: 0xFFFF_FFFF_8200_6D80})
        assert recover.call_count == 0
        assert TIMEKEEPING_OBJECTS_KEY not in result.metadata

    def test_skipped_without_btf(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover, _, _ = _tier(monkeypatch, {}, btf=None)
        assert recover.call_count == 0

    def test_its_answers_reach_the_synthesis_ledger_when_forced(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, result, symbols = _tier(monkeypatch, {}, forced=True)
        report = result.forced_recovery.report(symbols)["synthesis"]
        # The table lacked the group, so the answer is the tier's own gap-fill.
        assert report["tier_only"] == ["tk_core"]
        assert report["agree"] == []

    def test_a_failure_is_a_rejected_tier_not_a_crash(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            post_merge_tiers,
            "recover_timekeeping_symbols",
            MagicMock(side_effect=PakunodaError("boom")),
        )
        result = PipelineResult()
        _run_timekeeping(result, {}, MagicMock(), _ANCHOR)
        assert "timekeeper recovery failed: boom" in result.warnings
        assert "timekeeping_objects" in result.timings


class TestPostMergeAnchorIsComputedOnce:
    """Both post-merge tiers share one fallback anchor per run (one sweep at most)."""

    @staticmethod
    def _run_both(
        monkeypatch: pytest.MonkeyPatch,
        sweep_answer: InitTaskResult | None,
        init_task: InitTaskResult | None = None,
    ) -> tuple[MagicMock, MagicMock, MagicMock, PipelineResult]:
        sweep = MagicMock(return_value=sweep_answer)
        monkeypatch.setattr(
            synthesis_stage, "_known_init_task_anchor", MagicMock(return_value=None)
        )
        monkeypatch.setattr(synthesis_stage, "synthesize_init_task_va", sweep)
        proc_net = MagicMock(
            return_value=ProcNetRecovery(symbols={}, refusals={}, capture_specific={})
        )
        timekeeping = MagicMock(return_value=TimekeepingRecovery(symbols={}, refusals={}))
        monkeypatch.setattr(post_merge_tiers, "recover_proc_net_symbols", proc_net)
        monkeypatch.setattr(post_merge_tiers, "recover_timekeeping_symbols", timekeeping)
        result = PipelineResult()
        result.kernel_version = "6.1.0"
        symbols = {"init_net": 0xFFFF_FFFF_8100_0000}
        btf = MagicMock()
        _run_tier(post_merge_tiers.PROC_NET_TIER, result, symbols, btf, init_task)
        _run_timekeeping(result, symbols, btf, init_task)
        return sweep, proc_net, timekeeping, result

    def test_one_sweep_feeds_both_tiers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sweep, proc_net, timekeeping, _ = self._run_both(monkeypatch, _ANCHOR)
        assert sweep.call_count == 1
        assert proc_net.call_args.args[2] is _ANCHOR
        assert timekeeping.call_args.args[2] is _ANCHOR

    def test_a_failed_sweep_is_not_repeated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sweep, proc_net, timekeeping, result = self._run_both(monkeypatch, None)
        assert sweep.call_count == 1
        assert proc_net.call_count == timekeeping.call_count == 0
        assert result.metadata[TIMEKEEPING_OBJECTS_KEY]["refusal"] == (
            "no init_task anchor could be computed to read the timekeeper"
        )

    def test_a_supplied_anchor_never_sweeps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sweep, proc_net, timekeeping, result = self._run_both(monkeypatch, None, _ANCHOR)
        assert sweep.call_count == 0
        assert not result.post_merge_anchor_settled
        assert timekeeping.call_args.args[2] is _ANCHOR


class TestProcNetTierAsksOnlyForSeqOps:
    def test_unforced_wanted_names_are_seq_ops_only(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(
            return_value=ProcNetRecovery(symbols={}, refusals={}, capture_specific={})
        )
        monkeypatch.setattr(post_merge_tiers, "recover_proc_net_symbols", recover)
        result = PipelineResult()
        result.kernel_version = "6.1.0"
        symbols = {"init_net": 0xFFFF_FFFF_8100_0000}
        _run_tier(post_merge_tiers.PROC_NET_TIER, result, symbols, MagicMock(), _ANCHOR)
        recover.assert_called_once()
        assert recover.call_args.kwargs["wanted"] == {
            "arp_seq_ops",
            "packet_seq_ops",
            "raw6_seq_ops",
            "raw_seq_ops",
            "tcp4_seq_ops",
            "tcp6_seq_ops",
            "udp6_seq_ops",
            "udp_seq_ops",
            "unix_seq_ops",
        }


# --- typing ---------------------------------------------------------------------------


class TestRecoveredTkCoreIsTyped:
    def test_published_tk_core_gets_the_anonymous_shape_not_void(
        self,
        published: MagicMock,
    ) -> None:
        found, _ = _synthesize(dict(_TEXT_TABLE))
        table = _table(("", ["seq", "timekeeper"]), ("timekeeper", ["offs_real", "offs_boot"]))
        store = ISFGenerator(
            table,
            _ARCH,
            symbols={"tk_core": found["tk_core"]},
            kernel_release="6.1.0-31-amd64",
        ).generate()
        emitted = store.symbols["tk_core"]
        assert emitted["address"] == 0xFFFF_FFFF_8200_6D80
        assert emitted["type"]["kind"] == "struct"
        assert emitted["type"]["name"].startswith("unnamed_")
        assert store.user_types[emitted["type"]["name"]]["fields"].keys() == {"seq", "timekeeper"}


# --- the real memory adapter over a real reader ------------------------------------

#: x86_64 defaults: ``__START_KERNEL_map`` with phys_base 0, and the direct map.
_IMAGE_BASE = 0xFFFF_FFFF_8000_0000
_LINEAR_BASE = 0xFFFF_8880_0000_0000
#: Between the direct map and the image: neither window, so VMALLOC by elimination.
_VMALLOC_VA = 0xFFFF_C900_0000_1000
_ADAPTER_DUMP_SIZE = 0x2000
_WORD_PHYS, _WORD = 0x100, 0xFFFF_FFFF_8123_4567


def _adapter(window: tuple[int, int] | None = None) -> _TimekeepingReads:
    """`_TimekeepingReads` over a `_VaReader` and a real translator on a two-page dump."""
    image = bytearray(_ADAPTER_DUMP_SIZE)
    image[_WORD_PHYS : _WORD_PHYS + 8] = _WORD.to_bytes(8, "little")
    image[0x1FF8:0x2000] = b"TAILTAIL"
    translator = VirtualTranslator(_ARCH, image_delta=_IMAGE_BASE, linear_map_base=_LINEAR_BASE)
    reader = _VaReader(
        _StubDump(data=bytes(image)),
        _ARCH,  # type: ignore[arg-type]
        translator.translate,
        lambda _p: None,
    )
    return _TimekeepingReads(reader, _executable_predicate(translator), window)


class TestTimekeepingReads:
    def test_read_bytes_returns_exactly_the_bytes_asked_for(self) -> None:
        assert _adapter().read_bytes(_IMAGE_BASE + 0x1FF8, 8) == b"TAILTAIL"

    def test_read_bytes_through_the_linear_map_reads_the_same_frame(self) -> None:
        assert _adapter().read_bytes(_LINEAR_BASE + 0x1FF8, 4) == b"TAIL"

    def test_a_read_running_off_the_dump_is_none_not_short(self) -> None:
        assert _adapter().read_bytes(_IMAGE_BASE + 0x1FFC, 8) is None

    def test_an_untranslatable_read_is_none(self) -> None:
        assert _adapter().read_bytes(0x1000, 8) is None

    def test_read_ptr_decodes_the_stored_pointer(self) -> None:
        assert _adapter().read_ptr(_IMAGE_BASE + _WORD_PHYS) == _WORD

    def test_read_ptr_off_the_dump_is_none(self) -> None:
        assert _adapter().read_ptr(_IMAGE_BASE + 0x1FFC) is None

    @pytest.mark.parametrize(
        ("va", "executable"),
        [
            pytest.param(_IMAGE_BASE + 0x1000, True, id="image-window"),
            pytest.param(_VMALLOC_VA, True, id="vmalloc-module-space"),
            pytest.param(_LINEAR_BASE + 0x1000, False, id="linear-map-slab"),
            pytest.param(0x0000_7FFF_0000_1000, False, id="user-space"),
        ],
    )
    def test_is_executable_va_by_regime(self, va: int, executable: bool) -> None:
        assert _adapter().is_executable_va(va) is executable

    def test_no_window_means_no_data_window(self) -> None:
        assert _adapter().data_window() is None

    def test_the_window_is_passed_through_as_start_and_bytes(self) -> None:
        start = _IMAGE_BASE + 0x1FF0
        window = _adapter((start, start + 0x10)).data_window()
        assert window == (start, bytes(8) + b"TAILTAIL")

    def test_an_unreadable_window_is_none(self) -> None:
        assert _adapter((0x1000, 0x2000)).data_window() is None


class TestRecoverTimekeepingSymbols:
    """The post-merge entry point, run whole over the static-recoveries image."""

    @staticmethod
    def _recover(symbols: dict[str, int]) -> TimekeepingRecovery:
        return recover_timekeeping_symbols(
            base._dump(), base._ARCH, base._anchor(), base._SHIFT, base._btf(), symbols
        )

    def test_a_published_answer_is_de_shifted_once(self, published: MagicMock) -> None:
        recovery = self._recover(dict(_TEXT_TABLE))
        assert recovery == TimekeepingRecovery(symbols={"tk_core": _TK_LINK}, refusals={})
        memory = published.call_args.args[1]
        assert isinstance(memory, _TimekeepingReads)
        # The adapter reads the real dump: the init_task anchor's bytes come back.
        assert memory.read_bytes(base._image(base._TASK), 8) is not None

    def test_a_refusal_is_returned_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(timekeeping, "TimekeeperLayout", _FakeLayout)
        monkeypatch.setattr(timekeeping, "recover_timekeeper", _decide(Verdict.REFUSED))
        recovery = self._recover(dict(_TEXT_TABLE))
        assert recovery.symbols == {}
        assert recovery.refusals["tk_core"].startswith("'tk_core' was not recovered: ")

    def test_without_a_btf_layout_both_names_are_refused(self) -> None:
        recovery = self._recover(dict(_TEXT_TABLE))
        assert recovery.symbols == {}
        assert set(recovery.refusals) == TIMEKEEPING_SYMBOLS
        assert "BTF gives no timekeeper layout" in recovery.refusals["tk_core"]
