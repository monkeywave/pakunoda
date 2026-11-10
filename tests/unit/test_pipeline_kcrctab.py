"""Pipeline wiring for the ``__kcrctab`` carve (no-BTF branch, after ksymtab).

`carve_kcrctab` pairs each modversions CRC with the export name the ``__ksymtab``
rung just recorded, so the wiring sits right after that rung and is gated on
its facts alone. These tests pin the decisions the wiring makes: it records the
CRC facts and the anchor subset under `KCRCTAB_KEY`, treats an empty
``modversions=False`` table as a recorded outcome rather than a refusal, keeps
a declined carve non-fatal, skips silently when there is no ksymtab to pair
against, never lets a carve error abort the run, and re-shifts only the eight
bounding symbols from the link frame into the runtime frame before the carve
compares them against the dump's bytes. The carve produces no symbols, so there
is no symbol merge to pin.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.donor_crc_index import CRC_ANCHOR_NAMES as KCRCTAB_ANCHOR_NAMES
from pakunoda.errors import OutOfBoundsError
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.kernel_tables import (
    _kcrctab_record,
    _record_kcrctab_outcome,
    _runtime_frame_bounds,
)
from pakunoda.pipeline_stages.layout_leg import _runtime_frame_symbols
from pakunoda.pipeline_stages.table_carves import _carve_kcrctab_over_deltas
from pakunoda.recovery.kcrctab import (
    BOUND_NAMES,
    BOUNDS_ADJACENT,
    BOUNDS_KALLSYMS,
    KCRCTAB_KEY,
    KCRCTAB_NO_BOUNDARY_WARNING,
    LAYOUT_ABS32,
    LAYOUT_NONE,
    NAMES_KSYMTAB_CARVE,
    PROVENANCE,
    KcrctabFacts,
)
from pakunoda.recovery.kcrctab import (
    BOUND_NAMES as KCRCTAB_BOUND_NAMES,
)
from pakunoda.recovery.kcrctab import (
    PROVENANCE as KCRCTAB_PROVENANCE,
)
from pakunoda.recovery.ksymtab import LAYOUT_ABS64, KsymtabFacts

if TYPE_CHECKING:
    import pytest

_ARCH = X86_64
_DELTA = 0xFFFF_FFFF_8000_0000
_SHIFT = 0x100_0000

#: Link-frame values for the eight bounding symbols, in `BOUND_NAMES` order.
_LINK_BOUNDS: dict[str, int] = {
    "__start___ksymtab": 0xFFFF_FFFF_81E4_0000,
    "__stop___ksymtab": 0xFFFF_FFFF_81E5_0000,
    "__start___ksymtab_gpl": 0xFFFF_FFFF_81E5_0000,
    "__stop___ksymtab_gpl": 0xFFFF_FFFF_81E6_0000,
    "__start___kcrctab": 0xFFFF_FFFF_81E6_4A78,
    "__stop___kcrctab": 0xFFFF_FFFF_81E6_8000,
    "__start___kcrctab_gpl": 0xFFFF_FFFF_81E6_8000,
    "__stop___kcrctab_gpl": 0xFFFF_FFFF_81E6_C000,
}

#: A symbol table as the no-BTF branch holds it: bounds plus a non-bound
#: symbol that must not travel to the carve.
_LINK_SYMBOLS: dict[str, int] = {**_LINK_BOUNDS, "init_task": 0xFFFF_FFFF_8201_4940}


def _facts(
    *,
    crcs: dict[str, int],
    entry_count: int | None = None,
    layout: str = LAYOUT_ABS32,
    bounds_source: str = BOUNDS_KALLSYMS,
    modversions: bool = True,
) -> KcrctabFacts:
    """A synthetic `KcrctabFacts` carrying just the fields the wiring reads."""
    return KcrctabFacts(
        crcs=MappingProxyType(crcs),
        entry_count=len(crcs) if entry_count is None else entry_count,
        layout=layout,
        bounds_source=bounds_source,
        names_source=NAMES_KSYMTAB_CARVE,
        table_start_phys=0x2E6_4A78,
        unpaired=0,
        modversions=modversions,
        provenance=PROVENANCE,
    )


def _ksymtab_facts(va_pa_delta: int | None) -> KsymtabFacts:
    """A minimal, *named* `KsymtabFacts`: the carve pairs CRCs by its order."""
    return KsymtabFacts(
        symbols={},
        entry_count=2,
        layout=LAYOUT_ABS64,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
        ordered_names=("init_task", "jiffies"),
    )


#: A delta-bearing, named ksymtab: the ordinary case on this rung.
_KSYMTAB_WITH_DELTA = _ksymtab_facts(_DELTA)


def _carve(
    monkeypatch: pytest.MonkeyPatch,
    carve: Any,
    *,
    ksymtab: KsymtabFacts | None = _KSYMTAB_WITH_DELTA,
    symbols: dict[str, int] | None = None,
    kaslr_shift: int = 0,
    kernel_version: str = "4.19.0",
) -> PipelineResult:
    """Drive `_carve_kcrctab` with `carve_kcrctab` patched to *carve*.

    *ksymtab* is placed on the result before the call, because the wiring
    gates on `result.ksymtab` (the names the CRCs pair against) and reads its
    delta. *symbols* is the shared link-frame table the branch holds, defaulting
    to `_LINK_SYMBOLS`; *kaslr_shift* is the slide the wiring re-shifts the
    bounds by. *kernel_version* is forwarded to the carve as ``version_hint``.
    """
    monkeypatch.setattr(table_carves, "carve_kcrctab", carve)
    result = PipelineResult(kernel_version=kernel_version)
    result.ksymtab = ksymtab
    table_carves._carve_kcrctab(
        result,
        MagicMock(name="dump"),
        _ARCH,
        _LINK_SYMBOLS if symbols is None else symbols,
        kaslr_shift,
    )
    return result


def _capturing_carve(
    outcome: tuple[KcrctabFacts | None, str | None] = (None, "no table"),
) -> tuple[dict[str, Any], Any]:
    """A carve stub that records its keyword arguments and returns *outcome*."""
    seen: dict[str, Any] = {}

    def _stub(*a: Any, **k: Any) -> Any:
        seen.update(k)
        return outcome

    return seen, _stub


class TestHappyRecord:
    """A paired table is recorded whole, with its anchor subset and timing."""

    def test_facts_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        crcs = {
            "init_task": 0x1234_5678,
            "module_layout": 0x9ABC_DEF0,
            "mmput": 0x0BAD_CAFE,
            "jiffies": 0xDEAD_BEEF,
        }
        facts = _facts(crcs=crcs, entry_count=4)
        result = _carve(monkeypatch, lambda *a, **k: (facts, None))

        assert result.kcrctab is facts
        assert result.metadata[KCRCTAB_KEY] == {
            "provenance": PROVENANCE,
            "layout": LAYOUT_ABS32,
            "entry_count": 4,
            "bounds_source": BOUNDS_KALLSYMS,
            "names_source": NAMES_KSYMTAB_CARVE,
            "modversions": True,
            "anchors": {
                "init_task": 0x1234_5678,
                "module_layout": 0x9ABC_DEF0,
                "mmput": 0x0BAD_CAFE,
            },
        }
        assert "jiffies" not in result.metadata[KCRCTAB_KEY]["anchors"]
        assert "kcrctab" in result.timings
        assert result.warnings == []

    def test_provenance_constants_agree(self) -> None:
        # The pipeline re-exports the carve's provenance under its own name;
        # a drift between the two would mislabel every record.
        assert KCRCTAB_PROVENANCE == PROVENANCE
        assert KCRCTAB_BOUND_NAMES == BOUND_NAMES


class TestEmptyTableIsRecorded:
    """A kernel built without modversions is an outcome, not a refusal."""

    def test_modversions_off_records_no_anchors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(
            crcs={},
            entry_count=0,
            layout=LAYOUT_NONE,
            bounds_source=BOUNDS_ADJACENT,
            modversions=False,
        )
        result = _carve(monkeypatch, lambda *a, **k: (facts, None))

        assert result.kcrctab is facts
        record = result.metadata[KCRCTAB_KEY]
        assert record["modversions"] is False
        assert record["layout"] == LAYOUT_NONE
        assert record["entry_count"] == 0
        assert record["anchors"] == {}
        assert result.warnings == []
        assert "kcrctab" in result.timings


class TestDecline:
    """A carve that finds no table records a warning and keeps nothing."""

    def test_declined_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reason = KCRCTAB_NO_BOUNDARY_WARNING
        result = _carve(monkeypatch, lambda *a, **k: (None, reason))

        assert result.kcrctab is None
        assert KCRCTAB_KEY not in result.metadata
        assert any(reason in w and "__kcrctab rejected" in w for w in result.warnings)
        assert "kcrctab" in result.timings


class TestRunsWithoutKsymtab:
    """No ksymtab carve is not a skip: kallsyms ``__ksymtab_*`` can name the slots.

    The rung used to skip here. Under ``KALLSYMS_ALL=y`` the ``__ksymtab``
    rung is cost-gated away (arm64 5.15) or runs without a delta (Debian 10),
    and the per-export symbols name every slot on their own, so the carve is
    called with ``ksymtab=None`` and left to decide.
    """

    def test_the_carve_is_called_with_a_none_ksymtab(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        result = _carve(monkeypatch, carve, ksymtab=None)

        assert seen["ksymtab"] is None
        assert "kcrctab" in result.timings

    def test_facts_from_kallsyms_names_are_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(crcs={"init_task": 0x190516D2})
        result = _carve(monkeypatch, lambda *a, **k: (facts, None), ksymtab=None)

        assert result.kcrctab is facts
        assert result.metadata[KCRCTAB_KEY]["anchors"] == {"init_task": 0x190516D2}


class TestDeltaCandidates:
    """Every delta the run holds is offered in turn; the first accepted wins.

    The carve vouches for a delta against the bytes, so a refused candidate
    costs one declined call and the next is tried. With no candidate at all
    the carve still runs once with None, keeping the adjacent bounds source
    and the no-delta refusals reachable.
    """

    def test_a_refused_delta_falls_through_to_the_next(self) -> None:
        calls: list[int | None] = []
        facts = _facts(crcs={"init_task": 1})

        def _carve_stub(*a: Any, **k: Any) -> Any:
            calls.append(k["va_pa_delta"])
            return (facts, None) if k["va_pa_delta"] == 0x30 else (None, "unvouched")

        result = PipelineResult(kernel_version="4.19.0")
        with patch.object(table_carves, "carve_kcrctab", _carve_stub):
            got = _carve_kcrctab_over_deltas(
                result, MagicMock(name="dump"), _ARCH, None, [0x10, 0x20, 0x30, 0x40]
            )

        assert got == (facts, None)
        assert calls == [0x10, 0x20, 0x30]

    def test_no_candidate_carves_once_with_none(self) -> None:
        calls: list[int | None] = []

        def _carve_stub(*a: Any, **k: Any) -> Any:
            calls.append(k["va_pa_delta"])
            return None, "no names"

        result = PipelineResult(kernel_version="4.19.0")
        with patch.object(table_carves, "carve_kcrctab", _carve_stub):
            got = _carve_kcrctab_over_deltas(result, MagicMock(name="dump"), _ARCH, None, [])

        assert got == (None, "no names")
        assert calls == [None]

    def test_the_ksymtab_delta_is_the_first_candidate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, ksymtab=_ksymtab_facts(_DELTA))

        assert seen["va_pa_delta"] == _DELTA


class TestCarveErrorIsCaught:
    """A carve error is recorded as a warning without raising; timing still set."""

    def test_error_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise OutOfBoundsError("read past the dump")

        result = _carve(monkeypatch, _boom)

        assert result.kcrctab is None
        assert KCRCTAB_KEY not in result.metadata
        assert any("__kcrctab carve failed" in w for w in result.warnings)
        assert "kcrctab" in result.timings


class TestPlumbing:
    """The ksymtab facts, their delta, and the release reach the carve."""

    def test_ksymtab_facts_are_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()
        ksymtab = _ksymtab_facts(_DELTA)

        result = _carve(monkeypatch, carve, ksymtab=ksymtab)

        assert seen["ksymtab"] is result.ksymtab
        assert seen["ksymtab"] is ksymtab

    def test_ksymtab_delta_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, ksymtab=_ksymtab_facts(_DELTA))

        assert seen["va_pa_delta"] == _DELTA

    def test_a_delta_free_ksymtab_passes_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, ksymtab=_ksymtab_facts(None))

        assert seen["va_pa_delta"] is None

    def test_the_recovered_release_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, kernel_version="4.19.0")

        assert seen["version_hint"] == "4.19.0"

    def test_an_empty_release_arrives_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, kernel_version="")

        assert seen["version_hint"] is None


class TestBoundsReshift:
    """Only the eight bounds travel, and they travel in the runtime frame.

    The shared table is in the link frame; the carve compares the bounds
    against the dump's own bytes, which are runtime addresses. The wiring
    re-shifts with `reshift_va` -- the per-CPU-guarded inverse every other
    memory comparison on the branch uses -- rather than adding inline.
    """

    def test_bounds_are_reshifted_by_the_slide(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, symbols=_LINK_SYMBOLS, kaslr_shift=_SHIFT)

        assert set(seen["symbols"]) == set(BOUND_NAMES)
        assert len(seen["symbols"]) == 8
        for name, link_va in _LINK_BOUNDS.items():
            assert seen["symbols"][name] == _ARCH.reshift_va(link_va, _SHIFT)
            assert seen["symbols"][name] == link_va + _SHIFT

    def test_non_bound_symbols_do_not_travel(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, symbols=_LINK_SYMBOLS, kaslr_shift=_SHIFT)

        assert "init_task" not in seen["symbols"]

    def test_export_symbols_travel_reshifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The per-export `__ksymtab_<name>` symbols are the second name
        # source, so they travel with the bounds, in the same frame.
        seen, carve = _capturing_carve()
        link_va = _LINK_BOUNDS["__start___ksymtab"] + 0x18

        _carve(
            monkeypatch,
            carve,
            kaslr_shift=_SHIFT,
            symbols={**_LINK_SYMBOLS, "__ksymtab_init_task": link_va},
        )

        assert seen["symbols"]["__ksymtab_init_task"] == link_va + _SHIFT
        assert len(seen["symbols"]) == 9

    def test_a_zero_slide_passes_bounds_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, symbols=_LINK_SYMBOLS, kaslr_shift=0)

        assert seen["symbols"] == _LINK_BOUNDS

    def test_no_bounds_arrive_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # None, not {}: the carve reads None as "use the adjacent bounds".
        seen, carve = _capturing_carve()

        _carve(monkeypatch, carve, symbols={"init_task": 0xFFFF_FFFF_8201_4940})

        assert seen["symbols"] is None


class TestRuntimeFrameBounds:
    """`_runtime_frame_bounds` on its own: the filter and the re-shift."""

    def test_reshifts_exactly_the_bound_names(self) -> None:
        bounds = _runtime_frame_bounds(_ARCH, _LINK_SYMBOLS, _SHIFT)

        assert bounds is not None
        assert set(bounds) == set(BOUND_NAMES)
        assert "init_task" not in bounds
        assert bounds == {name: _ARCH.reshift_va(va, _SHIFT) for name, va in _LINK_BOUNDS.items()}

    def test_zero_slide_is_identity(self) -> None:
        assert _runtime_frame_bounds(_ARCH, _LINK_SYMBOLS, 0) == _LINK_BOUNDS

    def test_a_partial_table_carries_what_it_holds(self) -> None:
        partial = {"__start___kcrctab": _LINK_BOUNDS["__start___kcrctab"]}

        assert _runtime_frame_bounds(_ARCH, partial, _SHIFT) == {
            "__start___kcrctab": _LINK_BOUNDS["__start___kcrctab"] + _SHIFT
        }

    def test_no_bound_names_is_none(self) -> None:
        assert _runtime_frame_bounds(_ARCH, {"init_task": 0x1}, _SHIFT) is None
        assert _runtime_frame_bounds(_ARCH, {}, 0) is None

    def test_export_symbols_alone_still_travel(self) -> None:
        # No bounds, one export symbol: the carve decides what to do with it
        # (it declines for want of bounds); the filter does not pre-empt it.
        got = _runtime_frame_bounds(_ARCH, {"__ksymtab_jiffies": 0xFFFF_FFFF_8100_0000}, 0)

        assert got == {"__ksymtab_jiffies": 0xFFFF_FFFF_8100_0000}

    def test_is_a_filtered_view_of_runtime_frame_symbols_on_arm64(self) -> None:
        # arm64 masks the tag byte on re-shift; kallsyms values carry no tag
        # bits, so the bounds view and the full-table view must agree exactly.
        link = {
            "__start___kcrctab": 0xFFFF_8000_0A00_0000,
            "__stop___kcrctab_gpl": 0xFFFF_8000_0A01_0000,
            "__ksymtab_jiffies": 0xFFFF_8000_0900_0000,
            "init_task": 0xFFFF_8000_0B00_0000,
        }
        shift = 0x20_0000

        bounds = _runtime_frame_bounds(AARCH64, link, shift)
        full = _runtime_frame_symbols(AARCH64, link, shift)

        assert bounds is not None and "init_task" not in bounds
        assert bounds == {name: full[name] for name in bounds}
        assert set(bounds) == set(link) - {"init_task"}


class TestRecordKcrctabOutcome:
    """`_record_kcrctab_outcome`: the rejection warning, or the facts and their record."""

    def test_a_rejection_warns_and_records_nothing(self) -> None:
        result = PipelineResult()

        _record_kcrctab_outcome(result, None, "no bounds")

        assert result.kcrctab is None
        assert KCRCTAB_KEY not in result.metadata
        assert result.warnings == ["__kcrctab rejected: no bounds"]

    def test_facts_land_on_the_result_and_under_the_key(self) -> None:
        result = PipelineResult()
        facts = _facts(crcs={"iput": 0x1})

        _record_kcrctab_outcome(result, facts, None)

        assert result.kcrctab is facts
        assert result.metadata[KCRCTAB_KEY] == _kcrctab_record(facts)
        assert result.warnings == []


class TestKcrctabRecord:
    """`_kcrctab_record` on its own: the keys and the anchor filter."""

    def test_record_keys(self) -> None:
        record = _kcrctab_record(_facts(crcs={"iput": 0x1}, entry_count=1))

        assert set(record) == {
            "provenance",
            "layout",
            "entry_count",
            "bounds_source",
            "names_source",
            "modversions",
            "anchors",
        }
        assert record["provenance"] == KCRCTAB_PROVENANCE

    def test_anchors_are_filtered_to_the_anchor_names(self) -> None:
        crcs = {name: i for i, name in enumerate(KCRCTAB_ANCHOR_NAMES, start=1)}
        crcs["jiffies"] = 0xDEAD
        crcs["printk"] = 0xBEEF

        record = _kcrctab_record(_facts(crcs=crcs))

        assert record["anchors"] == {
            name: i for i, name in enumerate(KCRCTAB_ANCHOR_NAMES, start=1)
        }

    def test_anchors_only_the_paired_subset(self) -> None:
        record = _kcrctab_record(_facts(crcs={"d_alloc": 0x7, "printk": 0x8}))

        assert record["anchors"] == {"d_alloc": 0x7}

    def test_empty_table_has_no_anchors(self) -> None:
        record = _kcrctab_record(_facts(crcs={}, layout=LAYOUT_NONE, modversions=False))

        assert record["anchors"] == {}
        assert record["modversions"] is False
