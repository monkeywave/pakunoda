"""The layout-recovery leg's orchestration (`pakunoda.recovery.layout.leg`).

`run_layout_legs` owns no gate and no solver: it decides which reads the
anchors see (Tier B when the walk proved itself, Tier A otherwise), whether
the population leg may run at all, how the two solvers' outputs feed the
merge, and what the one `LayoutLegRun` records. The three memory-facing
calls are patched on the module so these tests pin the orchestration alone:
which reader reached which solver, with which anchors and bound, in which
order the refusals are listed, and that the record serialises as JSON with
tiers by value and checks by name. The declaration-order witness is the one
piece of logic the leg runs itself, as its own timed stage: EXACT pins out of
order withhold the anchors' ORDINAL claims (each withheld rule named in a
refusal) and skip the population leg; pins in order change nothing.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.registry import X86_64
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.recovery.layout import leg
from pakunoda.recovery.layout.leg import (
    POPULATION_NEEDS_WALKER_REFUSAL,
    LayoutLegRun,
    anchor_offsets,
    claim_record,
    report_record,
    run_layout_legs,
    size_bound,
)
from pakunoda.recovery.layout.order import ORDER_WITNESS_REFUSAL_PREFIX
from pakunoda.recovery.layout.reads import (
    Check,
    ImageReads,
    ImageReadsReport,
    WalkerReadsReport,
)

_DELTA = 0xFFFF_FFFF_8000_0000
_WINDOW = (0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8400_0000)
_INIT_TASK_PHYS = 0x2_0000
_SYMBOLS = {
    "init_task": _INIT_TASK_PHYS + _DELTA,
    "init_mm": 0x3_0000 + _DELTA,
    "swapper_pg_dir": 0x1_0000 + _DELTA,
}
_VERSION = "6.1.0"


def _image() -> ImageReads:
    return ImageReads(dump=MagicMock(), arch=X86_64, va_pa_delta=_DELTA, window=_WINDOW)


def _image_report(**overrides: Any) -> ImageReadsReport:
    fields: dict[str, Any] = {
        "va_pa_delta": _DELTA,
        "delta_source": "init_task",
        "window": _WINDOW,
        "banner": Check.PASSED,
        "kimage_voffset": Check.SKIPPED,
    }
    fields.update(overrides)
    return ImageReadsReport(**fields)


def _walker_passed() -> WalkerReadsReport:
    return WalkerReadsReport("swapper_pg_dir", 0x1_0000, 4, Check.PASSED)


def _walker_failed() -> WalkerReadsReport:
    return WalkerReadsReport("swapper_pg_dir", 0x1_0000, 4, Check.FAILED)


def _member(
    member: str,
    offset: int,
    *,
    struct: str = "task_struct",
    width: int | None = 8,
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "anchor",
    evidence: tuple[str, ...] = (),
    witnesses: int = 1,
) -> LayoutClaim:
    return LayoutClaim(
        struct, member, offset, width, tier, source, evidence=evidence, witnesses=witnesses
    )


def _size(
    width: int, *, tier: LayoutTier = LayoutTier.BOUND, struct: str = "task_struct"
) -> LayoutClaim:
    return LayoutClaim(struct, None, None, width, tier, "anchor")


class _Solvers:
    """The three patched memory-facing calls, recording what reached them."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        walker: Any,
        walker_report: WalkerReadsReport,
        anchors: tuple[LayoutClaim, ...] = (),
        anchor_refusals: tuple[str, ...] = (),
        population: tuple[LayoutClaim, ...] = (),
        population_refusals: tuple[str, ...] = (),
        by_width: dict[int | None, tuple[Any, WalkerReadsReport]] | None = None,
    ) -> None:
        self.walker_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.anchor_calls: list[dict[str, Any]] = []
        self.population_calls: list[dict[str, Any]] = []

        def fake_walker(*args: Any, **kwargs: Any) -> tuple[Any, WalkerReadsReport]:
            self.walker_calls.append((args, kwargs))
            if by_width is not None:
                return by_width[kwargs["va_bits"]]
            return walker, walker_report

        def fake_anchors(**kwargs: Any) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
            self.anchor_calls.append(kwargs)
            return anchors, anchor_refusals

        def fake_population(**kwargs: Any) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
            self.population_calls.append(kwargs)
            return population, population_refusals

        monkeypatch.setattr(leg, "walker_reads_for", fake_walker)
        monkeypatch.setattr(leg, "recover_static_anchors", fake_anchors)
        monkeypatch.setattr(leg, "recover_population_layout", fake_population)


def _run(image_report: ImageReadsReport | None = None, **overrides: Any) -> LayoutLegRun:
    kwargs: dict[str, Any] = {
        "image": _image(),
        "image_report": image_report or _image_report(),
        "arch": X86_64,
        "symbols": _SYMBOLS,
        "init_task_phys": _INIT_TASK_PHYS,
        "kernel_version": _VERSION,
    }
    kwargs.update(overrides)
    return run_layout_legs(**kwargs)


class TestWalkerAccepted:
    """Tier B proved itself: both solvers read through the walker."""

    def test_anchors_and_population_read_through_the_walker(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        walker = MagicMock(name="walker")
        anchors = (_member("tasks", 0x3E0), _member("mm", 0x4C0), _size(9088))
        solvers = _Solvers(
            monkeypatch,
            walker=walker,
            walker_report=_walker_passed(),
            anchors=anchors,
            population=(_member("pid", 0x5A0, tier=LayoutTier.POPULATION, source="population"),),
        )

        run = _run(va_bits=(48,), page_size=4096)

        assert len(solvers.walker_calls) == 1
        (image, symbols, phys), paging = solvers.walker_calls[0]
        assert isinstance(image, ImageReads)
        assert symbols is _SYMBOLS and phys == _INIT_TASK_PHYS
        assert paging == {"va_bits": 48, "page_size": 4096}
        assert solvers.anchor_calls == [
            {"reads": walker, "arch": X86_64, "symbols": _SYMBOLS, "kernel_version": _VERSION}
        ]
        assert solvers.population_calls == [
            {
                "reads": walker,
                "arch": X86_64,
                "symbols": _SYMBOLS,
                "anchors": anchor_offsets(anchors),
                "task_struct_bound": size_bound(anchors, "task_struct"),
            }
        ]
        assert run.anchors == anchors
        assert run.walker_report.accepted
        assert POPULATION_NEEDS_WALKER_REFUSAL not in run.refusals

    def test_the_merge_sees_both_legs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        anchors = (_member("tasks", 0x3E0),)
        population = (_member("pid", 0x5A0, tier=LayoutTier.POPULATION, source="population"),)
        _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=anchors,
            population=population,
        )

        run = _run()

        assert run.population == population
        assert {c.describe() for c in run.claims} == {"task_struct.tasks", "task_struct.pid"}
        assert run.refusals == ()

    def test_the_default_paging_parameters_are_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        solvers = _Solvers(monkeypatch, walker=MagicMock(), walker_report=_walker_passed())

        _run()

        assert solvers.walker_calls[0][1] == {"va_bits": None, "page_size": None}


def _report_for(width: int | None, check: Check) -> WalkerReadsReport:
    levels = 5 if width == 57 else 4
    return WalkerReadsReport("swapper_pg_dir", 0x1_0000, levels, check, va_bits=width)


class TestWalkerWidths:
    """`run_layout_legs` tries every listed width and keeps the first proven walk."""

    def test_the_second_width_is_accepted_after_the_first_self_test_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        five_level = MagicMock(name="walker57")
        solvers = _Solvers(
            monkeypatch,
            walker=None,
            walker_report=_walker_failed(),
            by_width={
                48: (None, _report_for(48, Check.FAILED)),
                57: (five_level, _report_for(57, Check.PASSED)),
            },
        )

        run = _run(va_bits=(48, 57), page_size=4096)

        assert [call[1]["va_bits"] for call in solvers.walker_calls] == [48, 57]
        assert run.walker_report.va_bits == 57 and run.walker_report.accepted
        assert solvers.anchor_calls[0]["reads"] is five_level
        assert solvers.population_calls[0]["reads"] is five_level

    def test_the_first_passing_width_ends_the_search(self, monkeypatch: pytest.MonkeyPatch) -> None:
        solvers = _Solvers(
            monkeypatch,
            walker=None,
            walker_report=_walker_failed(),
            by_width={48: (MagicMock(), _report_for(48, Check.PASSED))},
        )

        run = _run(va_bits=(48, 57))

        assert [call[1]["va_bits"] for call in solvers.walker_calls] == [48]
        assert run.walker_report.va_bits == 48

    def test_every_width_failing_keeps_the_last_report_and_skips_population(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        solvers = _Solvers(
            monkeypatch,
            walker=None,
            walker_report=_walker_failed(),
            by_width={
                48: (None, _report_for(48, Check.FAILED)),
                57: (None, _report_for(57, Check.FAILED)),
            },
        )

        run = _run(va_bits=(48, 57))

        assert len(solvers.walker_calls) == 2
        assert run.walker_report == _report_for(57, Check.FAILED)
        assert solvers.population_calls == []
        assert POPULATION_NEEDS_WALKER_REFUSAL in run.refusals

    def test_a_one_width_tuple_tries_just_that_width(self, monkeypatch: pytest.MonkeyPatch) -> None:
        solvers = _Solvers(monkeypatch, walker=MagicMock(), walker_report=_walker_passed())

        _run(va_bits=(57,))

        assert [call[1]["va_bits"] for call in solvers.walker_calls] == [57]

    def test_an_empty_tuple_tries_the_architecture_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        solvers = _Solvers(monkeypatch, walker=MagicMock(), walker_report=_walker_passed())

        _run(va_bits=())

        assert [call[1]["va_bits"] for call in solvers.walker_calls] == [None]

    def test_the_record_carries_the_accepted_width(self) -> None:
        assert report_record(_report_for(57, Check.PASSED))["va_bits"] == 57


class TestWalkerDeclined:
    """Tier B refused: anchors fall back to Tier A, population is skipped."""

    def test_anchors_read_through_the_image_and_population_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        solvers = _Solvers(
            monkeypatch,
            walker=None,
            walker_report=_walker_failed(),
            anchors=(_member("tasks", 0x3E0),),
        )

        run = _run()

        assert isinstance(solvers.anchor_calls[0]["reads"], ImageReads)
        assert solvers.population_calls == []
        assert run.population == ()
        assert run.refusals == (POPULATION_NEEDS_WALKER_REFUSAL,)
        assert not run.walker_report.accepted

    def test_refusals_list_anchor_then_population_then_merge(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A disagreement between the legs is refused by the merge, last."""
        _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=(_member("pid", 0x5A0),),
            anchor_refusals=("anchor: no init_files",),
            population=(_member("pid", 0x5A4, tier=LayoutTier.POPULATION, source="population"),),
            population_refusals=("population: ring too short",),
        )

        run = _run()

        assert run.refusals[:2] == ("anchor: no init_files", "population: ring too short")
        assert len(run.refusals) == 3
        assert "task_struct.pid" in run.refusals[2]
        assert run.claims == ()

    def test_refusals_with_a_declined_walker_keep_the_same_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _Solvers(
            monkeypatch,
            walker=None,
            walker_report=_walker_failed(),
            anchor_refusals=("anchor: no init_mm",),
        )

        run = _run()

        assert run.refusals == ("anchor: no init_mm", POPULATION_NEEDS_WALKER_REFUSAL)


#: EXACT pins at Debian 10 4.19 offsets, in declaration order, plus the
#: ORDINAL pair the triple rule assigns by that order.
_IN_ORDER_ANCHORS = (
    _member("tasks", 0x3D0),
    _member("mm", 0x420),
    _member("group_leader", 0x510),
    _member("real_parent", 0x4E0, tier=LayoutTier.ORDINAL),
    _member("parent", 0x4E8, tier=LayoutTier.ORDINAL),
    _member("fs", 0x6B8),
    _size(9088),
)

#: The same claims with ``fs`` pinned below ``tasks``: a shuffled build.
_SHUFFLED_ANCHORS = tuple(
    _member("fs", 0x100) if claim.member == "fs" else claim for claim in _IN_ORDER_ANCHORS
)


class TestDeclarationOrderWitness:
    """EXACT pins out of declaration order refuse ORDINAL and population."""

    def test_a_violation_refuses_population_and_withholds_ordinal_claims(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        solvers = _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=_SHUFFLED_ANCHORS,
            population=(_member("pid", 0x5A0, tier=LayoutTier.POPULATION, source="population"),),
        )

        run = _run()

        assert solvers.population_calls == []
        assert run.population == ()
        assert {c.tier for c in run.claims} == {LayoutTier.EXACT, LayoutTier.BOUND}
        assert {c.describe() for c in run.claims} == {
            "task_struct.tasks",
            "task_struct.mm",
            "task_struct.group_leader",
            "task_struct.fs",
            "sizeof(task_struct)",
        }
        assert run.anchors == tuple(
            c for c in _SHUFFLED_ANCHORS if c.tier is not LayoutTier.ORDINAL
        )

    def test_the_refusal_names_the_inversion_and_the_suspicion(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=_SHUFFLED_ANCHORS,
            anchor_refusals=("anchor: no init_files",),
        )

        run = _run()

        assert len(run.refusals) == 3
        assert run.refusals[0] == "anchor: no init_files"
        assert run.refusals[1].startswith(ORDER_WITNESS_REFUSAL_PREFIX)
        assert "group_leader@0x510 precedes fs@0x100" in run.refusals[1]
        assert "CONFIG_RANDSTRUCT suspected" in run.refusals[1]
        assert run.refusals[2] == (
            "task_struct.{real_parent,parent}: withheld -- declaration order contradicted"
        )
        assert POPULATION_NEEDS_WALKER_REFUSAL not in run.refusals

    def test_withheld_rules_are_named_per_struct_in_claim_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        shuffled = (
            *_SHUFFLED_ANCHORS,
            _member("time_ns", 0x40, struct="nsproxy", tier=LayoutTier.ORDINAL),
            _member("time_ns_for_children", 0x48, struct="nsproxy", tier=LayoutTier.ORDINAL),
            _member("cred", 0x6A8, tier=LayoutTier.ORDINAL),
        )
        _Solvers(monkeypatch, walker=MagicMock(), walker_report=_walker_passed(), anchors=shuffled)

        run = _run()

        assert run.refusals[1:] == (
            "task_struct.{real_parent,parent,cred}: withheld -- declaration order contradicted",
            "nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted",
        )
        assert all(c.tier is not LayoutTier.ORDINAL for c in run.claims)

    def test_a_violation_with_no_ordinal_claims_is_the_witness_sentence_alone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exact_only = tuple(c for c in _SHUFFLED_ANCHORS if c.tier is not LayoutTier.ORDINAL)
        _Solvers(
            monkeypatch, walker=MagicMock(), walker_report=_walker_passed(), anchors=exact_only
        )

        run = _run()

        assert len(run.refusals) == 1
        assert run.refusals[0].startswith(ORDER_WITNESS_REFUSAL_PREFIX)

    def test_the_witness_outranks_a_declined_walker(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _Solvers(
            monkeypatch, walker=None, walker_report=_walker_failed(), anchors=_SHUFFLED_ANCHORS
        )

        run = _run()

        assert len(run.refusals) == 2
        assert run.refusals[0].startswith(ORDER_WITNESS_REFUSAL_PREFIX)
        assert run.refusals[1].endswith("withheld -- declaration order contradicted")
        assert POPULATION_NEEDS_WALKER_REFUSAL not in run.refusals

    def test_in_order_pins_change_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        population = (_member("pid", 0x5A0, tier=LayoutTier.POPULATION, source="population"),)
        solvers = _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=_IN_ORDER_ANCHORS,
            population=population,
        )

        run = _run()

        assert len(solvers.population_calls) == 1
        assert solvers.population_calls[0]["anchors"] == anchor_offsets(_IN_ORDER_ANCHORS)
        assert run.anchors == _IN_ORDER_ANCHORS
        assert run.population == population
        assert run.refusals == ()
        assert {c.tier for c in run.claims} == {
            LayoutTier.EXACT,
            LayoutTier.ORDINAL,
            LayoutTier.POPULATION,
            LayoutTier.BOUND,
        }

    def test_the_skipped_population_stage_is_still_timed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=_SHUFFLED_ANCHORS,
        )

        run = _run()

        assert list(run.timings) == ["walker", "anchors", "order", "population"]


class TestLayoutLegRunRecord:
    """`to_metadata` and its helpers: plain JSON, tiers by value, checks by name."""

    def test_to_metadata_is_json_serialisable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _Solvers(
            monkeypatch,
            walker=MagicMock(),
            walker_report=_walker_passed(),
            anchors=(
                _member("tasks", 0x3E0, evidence=("init_task+0x3e0 self-points",)),
                _size(9088),
            ),
            population=(
                _member(
                    "pid", 0x5A0, tier=LayoutTier.POPULATION, source="population", witnesses=40
                ),
            ),
        )

        record = _run().to_metadata()
        text = json.dumps(record)

        decoded = json.loads(text)
        # Only the window is a tuple, and JSON spells it as a list.
        assert decoded["claims"] == record["claims"]
        assert decoded["refusals"] == record["refusals"] == []
        assert decoded["timings"] == record["timings"]
        assert decoded["reads"]["walker"] == record["reads"]["walker"]
        assert decoded["reads"]["image"]["window"] == list(_WINDOW)
        assert set(record) == {"claims", "refusals", "reads", "timings"}
        assert {c["tier"] for c in record["claims"]} == {"exact", "population", "bound"}
        assert record["reads"]["image"]["banner"] == "PASSED"
        assert record["reads"]["image"]["kimage_voffset"] == "SKIPPED"
        assert record["reads"]["walker"]["self_test"] == "PASSED"

    def test_timings_name_the_four_stages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _Solvers(monkeypatch, walker=None, walker_report=_walker_failed())

        run = _run()

        assert list(run.timings) == ["walker", "anchors", "order", "population"]
        assert all(t >= 0 for t in run.timings.values())
        assert run.to_metadata()["timings"] == dict(run.timings)

    def test_the_image_report_is_carried_through_unchanged(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _Solvers(monkeypatch, walker=None, walker_report=_walker_failed())
        report = _image_report(delta_source="explicit")

        run = _run(image_report=report)

        assert run.image_report is report

    def test_claim_record_carries_every_field_with_the_tier_by_value(self) -> None:
        claim = _member(
            "pid",
            0x5A0,
            width=4,
            tier=LayoutTier.POPULATION,
            source="population",
            evidence=("pid/tgid pair over 40 tasks",),
            witnesses=40,
        )

        assert claim_record(claim) == {
            "struct": "task_struct",
            "member": "pid",
            "offset": 0x5A0,
            "width": 4,
            "tier": "population",
            "source": "population",
            "witnesses": 40,
            "evidence": ["pid/tgid pair over 40 tasks"],
        }

    def test_claim_record_of_a_size_claim_has_no_member_or_offset(self) -> None:
        record = claim_record(_size(9088))

        assert record["member"] is None and record["offset"] is None
        assert record["width"] == 9088 and record["tier"] == "bound"

    def test_report_record_spells_checks_by_name(self) -> None:
        image = report_record(_image_report(banner=Check.FAILED))
        walker = report_record(WalkerReadsReport(None, None, None, Check.SKIPPED, "no DTB"))

        assert image == {
            "va_pa_delta": _DELTA,
            "delta_source": "init_task",
            "window": _WINDOW,
            "banner": "FAILED",
            "kimage_voffset": "SKIPPED",
            "reason": None,
        }
        assert walker == {
            "dtb_symbol": None,
            "pgd_phys": None,
            "levels": None,
            "self_test": "SKIPPED",
            "reason": "no DTB",
            "va_bits": None,
        }


class TestAnchorOffsets:
    def test_maps_member_claims_and_skips_size_claims(self) -> None:
        claims = (
            _member("tasks", 0x3E0),
            _member("uid", 4, struct="cred", width=4),
            _size(9088),
            _size(176, tier=LayoutTier.EXACT, struct="cred"),
        )

        assert anchor_offsets(claims) == {
            ("task_struct", "tasks"): 0x3E0,
            ("cred", "uid"): 4,
        }

    def test_empty_claims_give_an_empty_map(self) -> None:
        assert anchor_offsets(()) == {}


class TestSizeBound:
    def test_the_tightest_bound_for_the_struct_wins(self) -> None:
        claims = (_size(9088), _size(9600), _size(176, struct="cred"))

        assert size_bound(claims, "task_struct") == 9088
        assert size_bound(claims, "cred") == 176

    def test_none_when_no_bound_is_claimed(self) -> None:
        assert size_bound((_member("tasks", 0x3E0),), "task_struct") is None
        assert size_bound((), "task_struct") is None

    def test_an_exact_size_is_not_a_bound(self) -> None:
        assert size_bound((_size(9088, tier=LayoutTier.EXACT),), "task_struct") is None


class TestStopwatch:
    """`_Stopwatch.stage` times a block by name, in the order the stages ran."""

    def test_stages_are_recorded_in_order(self) -> None:
        clock = leg._Stopwatch()
        with clock.stage("walker"):
            pass
        with clock.stage("anchors"):
            pass
        assert list(clock.timings) == ["walker", "anchors"]
        assert all(t >= 0 for t in clock.timings.values())

    def test_a_raising_stage_is_still_timed(self) -> None:
        clock = leg._Stopwatch()
        with pytest.raises(RuntimeError), clock.stage("walker"):
            raise RuntimeError("boom")
        assert list(clock.timings) == ["walker"]
