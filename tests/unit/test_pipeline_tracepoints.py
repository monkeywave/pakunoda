"""Pipeline wiring for the ``__tracepoints_ptrs`` carve (Ladder B, N3b).

`carve_tracepoint_anchors` was in the tree and tested but nothing in the
pipeline called it. These tests pin the decisions the wiring makes: when the
carve is worth its full-dump cost, what it is allowed to fill, where its image
delta comes from (the ksymtab abs64 self-derive, the one delta that can exist
at this point in the branch), what a located-but-unnamed table leaves behind,
and that carved runtime VAs join the shared table de-shifted into the link
frame.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import TRACEPOINTS_SUPPLIABLE, VOL3_REQUIRED_SYMBOLS
from pakunoda.core.deshift import KALLSYMS_VA_BITS_KEY
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS
from pakunoda.errors import OutOfBoundsError
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.keys import (
    TRACEPOINTS_ADOPTED_KEY,
    TRACEPOINTS_SKIPPED_NO_DELTA_WARNING,
    TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING,
)
from pakunoda.recovery.kernel_tables import (
    TP_LAYOUT_ABS,
    TP_LAYOUT_PREL32,
    TRACEPOINTS_NO_DELTA_WARNING,
    TRACEPOINTS_NOT_FOUND_WARNING,
    TRACEPOINTS_PROVENANCE,
    TracepointFacts,
)
from pakunoda.recovery.ksymtab import LAYOUT_ABS64, KsymtabFacts
from tests.conftest import banner_result as _banner_result
from tests.conftest import mock_dump_context as _mock_dump_context

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

_ARCH = X86_64
_CONFIG = PakunodaConfig()
_DELTA = 0xFFFF_FFFF_8000_0000


def _facts(
    *,
    anchors: Mapping[str, int],
    entry_count: int,
    layout: str = TP_LAYOUT_ABS,
    va_pa_delta: int | None = _DELTA,
) -> TracepointFacts:
    """A synthetic `TracepointFacts` carrying just the fields the wiring reads."""
    return TracepointFacts(
        anchors=anchors,
        entry_count=entry_count,
        layout=layout,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
    )


def _ksymtab_facts(va_pa_delta: int | None) -> KsymtabFacts:
    """A minimal `KsymtabFacts` carrying the one field the wiring reads."""
    return KsymtabFacts(
        symbols={},
        entry_count=1,
        layout=LAYOUT_ABS64,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
    )


#: The delta-bearing ksymtab every case below the skip gate presupposes.
_KSYMTAB_WITH_DELTA = _ksymtab_facts(_DELTA)

#: The one unsatisfied required symbol that opens the demand gate: a table
#: bound the carve supplies (`TRACEPOINTS_SUPPLIABLE`). Any other missing name,
#: ``printk`` included, leaves the gate closed.
_OPEN_GATE_SYMBOL = "__start___tracepoints_ptrs"


def _merge(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    *,
    missing: Sequence[str] = (_OPEN_GATE_SYMBOL,),
    carve: Any,
    kaslr_shift: int = 0,
    ksymtab: KsymtabFacts | None = _KSYMTAB_WITH_DELTA,
    kernel_version: str = "4.9.0",
    va_bits: int | None = None,
    config: PakunodaConfig | None = None,
) -> PipelineResult:
    """Drive `_merge_tracepoints` with the carve and the demand gate patched.

    *missing* is what the (locally imported) demand gate reports -- by default
    a suppliable table bound, which opens it -- and *carve*
    stands in for `carve_tracepoint_anchors`. *ksymtab* is placed on the result
    before the call, because the wiring reads `result.ksymtab` for the abs64
    self-derived delta; it defaults to a delta-bearing table, since a delta is a
    precondition of the carve running at all and every case below the skip gate
    presupposes one. *kaslr_shift* is the slide the wiring de-shifts carved
    runtime VAs by; it defaults to 0, the identity, for the cases that do not
    care about the frame. *kernel_version* is the release the result carries,
    which the wiring forwards to the carve as ``version_hint``; the demand gate
    is patched out, so it reaches nothing else here.
    """
    monkeypatch.setattr(
        "pakunoda.core.constants.unsatisfied_required_symbols",
        lambda *a, **k: list(missing),
    )
    monkeypatch.setattr(table_carves, "carve_tracepoint_anchors", carve)
    result = PipelineResult(kernel_version=kernel_version)
    result.ksymtab = ksymtab
    if va_bits is not None:
        result.metadata[KALLSYMS_VA_BITS_KEY] = va_bits
    table_carves._merge_tracepoints(
        result, MagicMock(name="dump"), _ARCH, config or _CONFIG, symbols, kaslr_shift
    )
    return result


def _capturing_carve() -> tuple[dict[str, Any], Any]:
    """A declining carve stub that records the keyword arguments it was given.

    Returns ``(seen_kwargs, stub)``: the dict is filled when the wiring calls
    the stub, so a test can assert on exactly what was passed through.
    """
    seen: dict[str, Any] = {}

    def _stub(*a: Any, **k: Any) -> Any:
        seen.update(k)
        return None, "no table"

    return seen, _stub


class TestCostGate:
    """A satisfied required-symbol set skips the full-dump carve entirely."""

    def test_no_missing_symbols_never_carves(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_tracepoint_anchors must not be called")

        result = _merge(monkeypatch, {"init_task": 1}, missing=[], carve=_boom)

        assert result.tracepoints is None
        assert TRACEPOINTS_ADOPTED_KEY not in result.metadata
        assert "tracepoints" in result.timings
        assert result.warnings == [TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING]


class TestHappyAdopt:
    """A named carve fills gaps only and records what it contributed."""

    def test_gaps_filled_existing_untouched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"__tracepoint_sched_switch": 0xDEAD}
        facts = _facts(
            anchors={
                "__tracepoint_sched_switch": 0xBEEF,
                "__tracepoint_sys_enter": 0x1234,
            },
            entry_count=2,
        )
        result = _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (facts, None),
        )

        # Gap-fill never overrides what an earlier tier already answered.
        assert symbols["__tracepoint_sched_switch"] == 0xDEAD
        assert symbols["__tracepoint_sys_enter"] == 0x1234
        # A fully-named carve also adopts the section bounds Vol3 consumes,
        # at pointer stride for the absolute layout: start is the table's
        # physical start plus the delta that named it, stop is two 8-byte
        # entries later.
        assert symbols["__start___tracepoints_ptrs"] == 0x4000 + _DELTA
        assert symbols["__stop___tracepoints_ptrs"] == 0x4000 + _DELTA + 2 * 8
        assert result.tracepoints is facts
        record = result.metadata[TRACEPOINTS_ADOPTED_KEY]
        assert record["provenance"] == TRACEPOINTS_PROVENANCE
        assert record["layout"] == TP_LAYOUT_ABS
        assert record["entry_count"] == 2
        assert record["named_count"] == 2
        assert record["symbols"] == [
            "__start___tracepoints_ptrs",
            "__stop___tracepoints_ptrs",
            "__tracepoint_sys_enter",
        ]
        assert "tracepoints" in result.timings


class TestDecline:
    """A carve that finds no table records a warning and adopts nothing."""

    def test_declined_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"init_task": 0xDEAD}
        reason = TRACEPOINTS_NOT_FOUND_WARNING.format(32)
        result = _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (None, reason),
        )

        assert result.tracepoints is None
        assert TRACEPOINTS_ADOPTED_KEY not in result.metadata
        assert symbols == {"init_task": 0xDEAD}
        assert any(reason in w for w in result.warnings)
        assert "tracepoints" in result.timings


class TestLocatedButUnnamed:
    """A located-but-unnamed table is recorded, its warning surfaced."""

    def test_records_extent_without_anchors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"init_task": 1}
        facts = _facts(anchors={}, entry_count=200, layout=TP_LAYOUT_PREL32, va_pa_delta=None)
        reason = TRACEPOINTS_NO_DELTA_WARNING.format(200)
        result = _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (facts, reason),
        )

        assert result.tracepoints is facts
        record = result.metadata[TRACEPOINTS_ADOPTED_KEY]
        assert record["symbols"] == []
        assert record["named_count"] == 0
        assert record["entry_count"] == 200
        assert record["layout"] == TP_LAYOUT_PREL32
        assert symbols == {"init_task": 1}
        # The tri-state warning is surfaced, not dropped: the empty symbols
        # list above is the fact, this is the reason a reader needs alongside.
        # Verbatim, no prefix: the carve's warning already opens with
        # "__tracepoints_ptrs located (...)", so a wrapper would only stutter.
        assert result.warnings == [reason]


class TestDeshiftIntoLinkFrame:
    """Carved runtime VAs are de-shifted before joining the link-frame table.

    `carve_tracepoint_anchors` names anchors from KASLR-slid absolute pointers,
    while *symbols* is kept in the de-shifted link frame kallsyms feeds. The
    wiring must reconcile the two frames by de-shifting once, or the emitted
    profile mixes them and Volatility walks addresses off by the slide.
    """

    _SHIFT = 0x1000_0000
    _RUNTIME_VA = 0xFFFF_FFFF_8123_4000  # a kernel-image VA the slide moves

    def test_anchors_are_deshifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        expected = _ARCH.deshift_va(self._RUNTIME_VA, self._SHIFT)
        assert expected != self._RUNTIME_VA  # the shift genuinely moves it
        facts = _facts(anchors={"__tracepoint_sched_switch": self._RUNTIME_VA}, entry_count=1)
        symbols: dict[str, int] = {"init_task": 1}
        _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (facts, None),
            kaslr_shift=self._SHIFT,
        )

        assert symbols["__tracepoint_sched_switch"] == expected


class TestSectionBoundsAdoption:
    """A fully-named carve adopts the de-shifted section bounds; others do not.

    ``__start___tracepoints_ptrs`` and ``__stop___tracepoints_ptrs`` are the
    two symbols the Vol3 tracepoints contract actually requires; a fully-named
    carve holds exactly the validated bounds, in the same runtime frame as its
    anchors, so they join the table de-shifted alongside them.
    """

    _SHIFT = 0x1000_0000

    def test_fully_named_prel32_carve_adopts_deshifted_bounds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            anchors={"__tracepoint_sched_switch": 0xFFFF_FFFF_8123_4000},
            entry_count=200,
            layout=TP_LAYOUT_PREL32,
        )
        symbols: dict[str, int] = {}
        _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (facts, None),
            kaslr_shift=self._SHIFT,
        )

        # PREL32 elements are 4 bytes, so stop sits entry_count * 4 past
        # start; both are de-shifted runtime VAs, and the shift must have
        # genuinely moved them into the link frame.
        start_runtime = 0x4000 + _DELTA
        stop_runtime = start_runtime + 200 * 4
        expected_start = _ARCH.deshift_va(start_runtime, self._SHIFT)
        assert expected_start != start_runtime
        assert symbols["__start___tracepoints_ptrs"] == expected_start
        assert symbols["__stop___tracepoints_ptrs"] == _ARCH.deshift_va(stop_runtime, self._SHIFT)

    def test_a_located_only_carve_adopts_no_bounds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A located-but-unnamed table has proven nothing about its content
        # under a delta, so its bounds are not published either.
        facts = _facts(anchors={}, entry_count=200, layout=TP_LAYOUT_PREL32, va_pa_delta=None)
        reason = TRACEPOINTS_NO_DELTA_WARNING.format(200)
        symbols: dict[str, int] = {}
        _merge(
            monkeypatch,
            symbols,
            carve=lambda *a, **k: (facts, reason),
        )

        assert "__start___tracepoints_ptrs" not in symbols
        assert "__stop___tracepoints_ptrs" not in symbols


class TestDeltaPlumbing:
    """The carve receives the ksymtab abs64 self-derived delta, and only that.

    `result.ksymtab.va_pa_delta` is the one image delta that can exist at this
    point in the branch, so it is what reaches `carve_tracepoint_anchors`. A run
    whose ksymtab rung carved nothing has nothing to hand over and never reaches
    the carve at all -- the delta is a precondition here, not an optional
    argument, which `TestDeltaPrecondition` below pins in full.
    """

    def test_ksymtab_delta_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _merge(
            monkeypatch,
            {},
            carve=carve,
            ksymtab=_ksymtab_facts(_DELTA),
        )

        assert seen["va_pa_delta"] == _DELTA

    def test_no_ksymtab_means_the_carve_never_runs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A run whose ksymtab rung carved nothing has no delta to hand over, and
        # the carve is a precondition-guarded sweep rather than a delta-optional
        # one, so nothing reaches `carve_tracepoint_anchors` at all.
        seen, carve = _capturing_carve()

        _merge(monkeypatch, {}, carve=carve, ksymtab=None)

        assert seen == {}


class TestVersionHintPlumbing:
    """The carve receives the recovered release, and "" arrives as None.

    `carve_tracepoint_anchors` takes a `version_hint` so it can prefer the
    layout that release used. The pipeline passes ``result.kernel_version or
    None``, and both halves of that expression matter: the release must reach
    the carve at all, and an *empty* release -- the state a run that never
    identified a kernel is left in -- must arrive as None, "unstated", rather
    than as ``""``, a release that matches nothing. Deleting the argument
    outright used to fail no test, because the carve stubs swallow ``**kwargs``.
    """

    def test_the_recovered_release_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _merge(
            monkeypatch,
            {},
            carve=carve,
            kernel_version="5.15.0",
        )

        assert seen["version_hint"] == "5.15.0"

    def test_an_empty_release_arrives_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _merge(monkeypatch, {}, carve=carve, kernel_version="")

        assert seen["version_hint"] is None

    def test_the_inferred_address_width_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The de-shift's width reaches the carve, not just the release.

        The release and the width are the two halves of one key, and the width
        was the half that never travelled: every image-window gate in the carve
        moves by 0x7fc000000000 between a 39-bit and a 48-bit arm64 build.
        `_scan_live_kallsyms` publishes the width into `result.metadata` before
        this rung runs, so the wiring reads it back with `inferred_va_bits`.
        """
        seen, carve = _capturing_carve()

        _merge(monkeypatch, {}, carve=carve, va_bits=39)

        assert seen["va_bits"] == 39

    def test_an_unpublished_width_arrives_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """No published width is None -- the architecture's own default.

        See `tests.unit.test_pipeline_ksymtab` for the two paths through
        `_scan_live_kallsyms` that publish nothing.
        """
        seen, carve = _capturing_carve()

        _merge(monkeypatch, {}, carve=carve)

        assert seen["va_bits"] is None


class TestDeltaPrecondition:
    """No delta means no sweep: the carve is skipped, not run and rejected.

    Without a delta the carve can only locate a table it cannot name, adopting
    no symbol and changing no emitted profile, while still paying a full-dump
    scan that costs minutes on a multi-GB image. The skip is recorded in its own
    words so a reader can tell "never swept" from the carve's own "located, then
    declined to name".
    """

    def test_no_delta_skips_the_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_tracepoint_anchors must not be called")

        symbols = {"init_task": 1}
        result = _merge(monkeypatch, symbols, carve=_boom, ksymtab=None)

        assert result.tracepoints is None
        assert TRACEPOINTS_ADOPTED_KEY not in result.metadata
        assert symbols == {"init_task": 1}
        assert result.warnings == [TRACEPOINTS_SKIPPED_NO_DELTA_WARNING]

    def test_skip_keeps_the_timing_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Downstream consumers read `timings["tracepoints"]`; a dropped key would
        # read as "the rung never existed" rather than "the rung cost nothing".
        # The stub raises rather than returning: a stub that returned would let
        # this pass with the gate deleted, since the carve's own `finally` sets
        # the key too. Only an uncalled carve proves the *guard* set it.
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_tracepoint_anchors must not be called")

        result = _merge(monkeypatch, {}, carve=_boom, ksymtab=None)

        assert "tracepoints" in result.timings

    def test_skip_warning_differs_from_the_carves_own_refusal(self) -> None:
        # The two states are semantically different and must not read alike.
        assert TRACEPOINTS_SKIPPED_NO_DELTA_WARNING != TRACEPOINTS_NO_DELTA_WARNING
        assert "skipped" in TRACEPOINTS_SKIPPED_NO_DELTA_WARNING
        assert "located" in TRACEPOINTS_NO_DELTA_WARNING

    def test_a_delta_still_runs_the_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The guard is a precondition, not a disablement: a delta-bearing run
        # sweeps exactly as before and records nothing about a skip.
        facts = _facts(anchors={"__tracepoint_sched_switch": 0xBEEF}, entry_count=1)
        result = _merge(
            monkeypatch,
            {},
            carve=lambda *a, **k: (facts, None),
            ksymtab=_KSYMTAB_WITH_DELTA,
        )

        assert result.tracepoints is facts
        assert TRACEPOINTS_ADOPTED_KEY in result.metadata
        assert TRACEPOINTS_SKIPPED_NO_DELTA_WARNING not in result.warnings


class TestCarveErrorIsCaught:
    """A carve error is recorded as a warning without raising; timing still set."""

    def test_error_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise OutOfBoundsError("read past the dump")

        symbols = {"init_task": 1}
        result = _merge(monkeypatch, symbols, carve=_boom)

        assert result.tracepoints is None
        assert TRACEPOINTS_ADOPTED_KEY not in result.metadata
        assert symbols == {"init_task": 1}
        assert any("__tracepoints_ptrs carve failed" in w for w in result.warnings)
        assert "tracepoints" in result.timings


class TestCallSiteOrdering:
    """The tracepoint rung runs on the no-BTF branch, after the ksymtab rung.

    The ordering is the contract the cost gate rests on: gaps the ksymtab carve
    just filled must count as satisfied before the tracepoint sweep decides
    whether it is worth its full-dump cost.
    """

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_runs_after_ksymtab(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_no_btf_fallback.return_value = {"base_types": {}, "user_types": {}}

        calls: list[str] = []
        with (
            patch.object(
                table_carves,
                "_merge_ksymtab",
                side_effect=lambda *a, **k: calls.append("ksymtab"),
            ),
            patch.object(
                table_carves,
                "_merge_tracepoints",
                side_effect=lambda *a, **k: calls.append("tracepoints"),
            ),
        ):
            Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert calls == ["ksymtab", "tracepoints"]


class TestDemandGate:
    """The sweep runs only for a table bound still missing, or when forced."""

    @staticmethod
    def _boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("carve_tracepoint_anchors must not be called")

    @pytest.mark.parametrize("ksymtab", [_KSYMTAB_WITH_DELTA, None], ids=["delta", "no_delta"])
    def test_unrelated_missing_symbol_closes_the_gate_before_the_delta(
        self, monkeypatch: pytest.MonkeyPatch, ksymtab: KsymtabFacts | None
    ) -> None:
        result = _merge(monkeypatch, {}, missing=["printk"], carve=self._boom, ksymtab=ksymtab)

        assert result.warnings == [TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING]
        assert "tracepoints" in result.timings

    def test_forced_tier_runs_with_nothing_missing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        carve = MagicMock(return_value=(None, "no table"))
        forced = PakunodaConfig(force_recovery_tiers=frozenset({"tracepoints"}))

        _merge(monkeypatch, {}, missing=[], carve=carve, config=forced)

        carve.assert_called_once()

    def test_stop_bound_alone_opens_the_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        carve = MagicMock(return_value=(None, "no table"))

        _merge(monkeypatch, {}, missing=["__stop___tracepoints_ptrs"], carve=carve)

        carve.assert_called_once()

    def test_verification_does_not_lift_the_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        verifying = PakunodaConfig(verify_data_symbol_recovery=True)

        result = _merge(monkeypatch, {}, missing=["printk"], carve=self._boom, config=verifying)

        assert result.warnings == [TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING]

    def test_suppliable_bounds_are_in_the_check_tracepoints_contract(self) -> None:
        contract = PLUGIN_CONTRACTS["linux.tracing.tracepoints.CheckTracepoints"]
        assert TRACEPOINTS_SUPPLIABLE.issubset(contract.symbols)
        # Pins the "force-only today" fact the constant's comment states.
        assert not TRACEPOINTS_SUPPLIABLE & set(VOL3_REQUIRED_SYMBOLS)

    def test_the_skip_and_refusal_strings_are_pairwise_distinct(self) -> None:
        strings = [
            TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING,
            TRACEPOINTS_SKIPPED_NO_DELTA_WARNING,
            TRACEPOINTS_NO_DELTA_WARNING,
            TRACEPOINTS_NOT_FOUND_WARNING,
        ]
        assert len(set(strings)) == len(strings)
