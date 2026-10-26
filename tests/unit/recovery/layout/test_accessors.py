"""`recover_code_layout`: per-function records, cross-function votes, claims and refusals."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import DataRefKind, DecodedFunction
from pakunoda.arch.field_access import FieldAccess, SymbolicBase
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.layout_claims import LayoutTier
from pakunoda.recovery.accessor_model import AccessorModel, model_from_document
from pakunoda.recovery.layout.accessors import (
    NO_MODEL_REFUSAL,
    CodeLegResult,
    recover_code_layout,
)
from pakunoda.recovery.layout.bodies import NO_TEXT_BOUNDS_REFUSAL
from tests.unit.recovery.layout.synthetic_bodies import FakeFieldBodies

_X86 = X86_64Arch()
_RELEASE = "6.8.0-106-generic"
_STEXT = 0xFFFFFFFF81000000
_SET_COMM = _STEXT + 0x1000
_GET_COMM = _STEXT + 0x2000
_THIRD = _STEXT + 0x3000
_BASE_SYMBOLS = {"_stext": _STEXT, "_etext": _STEXT + 0x100000}
_SYMBOLS = {
    **_BASE_SYMBOLS,
    "__set_task_comm": _SET_COMM,
    "get_task_comm": _GET_COMM,
    "third": _THIRD,
}
_KIND = {"load": DataRefKind.LOAD, "store": DataRefKind.STORE}

Row = tuple[str, int, int, str]  # (member, mined disp, width, kind), base arg0, sub 0


def _labels(rows: list[Row], base: str = "arg0") -> list[dict[str, Any]]:
    return [
        {
            "base": base,
            "struct": "task_struct",
            "member": member,
            "sub": 0,
            "mwidth": 16,
            "width": width,
            "kind": kind,
            "disp": disp,
        }
        for member, disp, width, kind in rows
    ]


def _model(functions: dict[str, Any], arch: str = "x86_64") -> AccessorModel:
    return model_from_document({"schema_version": 1, "functions": {arch: functions}})


def _function(
    rows: list[Row], releases: tuple[str, ...] = (_RELEASE,), absent: tuple[str, ...] = ()
) -> dict[str, Any]:
    return {
        "variants": [{"releases": list(releases), "labels": _labels(rows)}],
        "absent": list(absent),
    }


def _body(va: int, rows: list[Row], shift: int = 0) -> DecodedFunction:
    """A decode of the function at *va* making *rows*' accesses at disp + *shift*."""
    accesses = tuple(
        FieldAccess(va + 4 * i, SymbolicBase.arg(0), disp + shift, width, _KIND[kind], None)
        for i, (_, disp, width, kind) in enumerate(rows)
    )
    return DecodedFunction((), True, "ret", field_accesses=accesses)


_SET_ROWS: list[Row] = [("tasks", 0x8D0, 8, "load"), ("comm", 0xB28, 1, "store")]
_GET_ROWS: list[Row] = [("pid", 0x9A0, 4, "load"), ("comm", 0xB28, 8, "load")]


def _run(
    bodies: FakeFieldBodies,
    model: AccessorModel,
    *,
    symbols: dict[str, int] | None = None,
    anchors: dict[tuple[str, str], int] | None = None,
    arch: Any = _X86,
    release: str | None = _RELEASE,
) -> CodeLegResult:
    return recover_code_layout(
        bodies=bodies,
        arch=arch,
        symbols=_SYMBOLS if symbols is None else symbols,
        kernel_version=release,
        model=model,
        anchors=anchors or {},
    )


def _two_function_run(get_shift: int) -> CodeLegResult:
    model = _model({"__set_task_comm": _function(_SET_ROWS), "get_task_comm": _function(_GET_ROWS)})
    bodies = FakeFieldBodies(
        {
            "__set_task_comm": _body(_SET_COMM, _SET_ROWS, 0x20),
            "get_task_comm": _body(_GET_COMM, _GET_ROWS, get_shift),
        }
    )
    return _run(bodies, model)


class TestVoting:
    def test_two_functions_agreeing_give_one_code_claim(self) -> None:
        result = _two_function_run(0x20)
        (claim,) = [c for c in result.claims if c.member == "comm"]
        assert (claim.offset, claim.width, claim.witnesses) == (0xB48, 16, 2)
        assert (claim.tier, claim.source) == (LayoutTier.CODE, "code")
        assert claim.evidence == (
            "__set_task_comm@+0x4: store [arg0+0xb48] "
            f"(model: task_struct.comm, {_RELEASE}, score 1.00)",
            "get_task_comm@+0x4: load [arg0+0xb48] "
            f"(model: task_struct.comm, {_RELEASE}, score 1.00)",
        )

    def test_lone_members_are_refused_without_anchor_corroboration(self) -> None:
        result = _two_function_run(0x20)
        assert (
            "task_struct.tasks: one function (__set_task_comm) -- two independent "
            "functions are required (no anchor corroboration)"
        ) in result.refusals
        assert (
            "task_struct.pid: one function (get_task_comm) -- two independent "
            "functions are required (no anchor corroboration)"
        ) in result.refusals

    def test_two_functions_disagreeing_are_refused_naming_both(self) -> None:
        result = _two_function_run(0x28)
        assert not [c for c in result.claims if c.member == "comm"]
        assert (
            "task_struct.comm: functions disagree (__set_task_comm@0xb48, get_task_comm@0xb50)"
        ) in result.refusals

    def test_single_function_is_refused_even_with_anchor_corroboration(self) -> None:
        rows: list[Row] = [
            ("tasks", 0x8D0, 8, "load"),
            ("pid", 0x9A0, 4, "load"),
            ("comm", 0xB28, 1, "store"),
        ]
        anchors = {("task_struct", "tasks"): 0x8D0, ("task_struct", "comm"): 0xB28}
        result = _run(
            FakeFieldBodies({"third": _body(_THIRD, rows)}),
            _model({"third": _function(rows)}),
            anchors=anchors,
        )
        assert not [c for c in result.claims if c.member == "pid"]
        assert (
            "task_struct.pid: one function (third) -- two independent functions are "
            "required (anchors corroborate 2 other members)"
        ) in result.refusals

    def test_single_function_with_anchors_elsewhere_is_refused(self) -> None:
        anchors = {("task_struct", "tasks"): 0x100, ("task_struct", "comm"): 0x200}
        result = _run(
            FakeFieldBodies({"third": _body(_THIRD, _SET_ROWS)}),
            _model({"third": _function(_SET_ROWS)}),
            anchors=anchors,
        )
        assert result.claims == ()
        assert (
            "task_struct.comm: one function (third) -- two independent functions "
            "are required (no anchor corroboration)"
        ) in result.refusals

    def test_internal_dissent_withdraws_the_vote(self) -> None:
        rows: list[Row] = [("comm", 0xB28, 8, "load"), ("comm", 0xB30, 8, "store")]
        body = DecodedFunction(
            (),
            True,
            "ret",
            field_accesses=(
                FieldAccess(_THIRD, SymbolicBase.arg(0), 0xB28, 8, DataRefKind.LOAD, None),
                FieldAccess(_THIRD + 4, SymbolicBase.arg(0), 0xB40, 8, DataRefKind.STORE, None),
            ),
        )
        result = _run(FakeFieldBodies({"third": body}), _model({"third": _function(rows)}))
        assert result.claims == ()
        assert result.refusals == (
            "task_struct.comm: every vote withdrawn for internal dissent (third)",
        )

    def test_negative_vote_is_refused_not_raised(self) -> None:
        rows: list[Row] = [("comm", 0x8, 8, "load"), ("pid", 0x10, 8, "load")]
        model = _model({"__set_task_comm": _function(rows), "get_task_comm": _function(rows)})
        bodies = FakeFieldBodies(
            {
                "__set_task_comm": _body(_SET_COMM, rows, -0x10),
                "get_task_comm": _body(_GET_COMM, rows, -0x10),
            }
        )
        result = _run(bodies, model)
        assert "task_struct.comm: __set_task_comm votes a negative offset (-8)" in result.refusals
        assert [c.member for c in result.claims] == ["pid"]


class TestRecords:
    def test_text_only_table_never_aligns_a_current_variant(self) -> None:
        current = {
            "variants": [{"releases": [_RELEASE], "labels": _labels(_SET_ROWS, base="current")}]
        }
        bodies = FakeFieldBodies({"__set_task_comm": _body(_SET_COMM, _SET_ROWS)})
        result = _run(bodies, _model({"__set_task_comm": current}))
        (record,) = result.functions
        assert (record.status, record.score, result.claims) == ("below_threshold", 0.0, ())

    def test_absent_when_mined_absent_and_not_in_kallsyms(self) -> None:
        model = _model({"gone": _function(_SET_ROWS, releases=("6.1.0-1",), absent=(_RELEASE,))})
        bodies = FakeFieldBodies(refusals={"gone": "gone is not in kallsyms (inlined or absent)"})
        (record,) = _run(bodies, model).functions
        assert record.status == "absent"

    def test_unreadable_carries_the_bodies_refusal(self) -> None:
        refusal = "third lies inside __init text (freed after boot)"
        result = _run(
            FakeFieldBodies(refusals={"third": refusal}),
            _model({"third": _function(_SET_ROWS, absent=(_RELEASE,))}),
        )
        (record,) = result.functions
        assert (record.status, record.reason) == ("unreadable", refusal)

    def test_no_model_for_a_function_with_only_absences(self) -> None:
        model = _model({"third": {"variants": [], "absent": [_RELEASE]}})
        (record,) = _run(FakeFieldBodies(), model).functions
        assert record.status == "no_model"

    def test_records_follow_model_function_order(self) -> None:
        model = _model(
            {
                "third": _function(_SET_ROWS),
                "__set_task_comm": _function(_SET_ROWS),
                "get_task_comm": _function(_GET_ROWS),
            }
        )
        result = _run(FakeFieldBodies(), model)
        assert [r.name for r in result.functions] == ["third", "__set_task_comm", "get_task_comm"]
        assert asdict(result)["functions"][0]["status"] == "unreadable"

    def test_nearest_release_variant_wins_when_it_aligns(self) -> None:
        result = self._two_variant_run(_SET_ROWS)
        (record,) = result.functions
        assert (record.status, record.variant_release) == ("aligned", _RELEASE)

    def test_older_variant_is_used_only_when_the_nearest_fails(self) -> None:
        result = self._two_variant_run(_GET_ROWS)
        (record,) = result.functions
        assert (record.status, record.variant_release) == ("aligned", "5.4.0-1")

    @staticmethod
    def _two_variant_run(observed_rows: list[Row]) -> CodeLegResult:
        function = {
            "variants": [
                {"releases": ["5.4.0-1"], "labels": _labels(_GET_ROWS)},
                {"releases": ["6.1.0-1", _RELEASE], "labels": _labels(_SET_ROWS)},
            ]
        }
        bodies = FakeFieldBodies({"__set_task_comm": _body(_SET_COMM, observed_rows)})
        return _run(bodies, _model({"__set_task_comm": function}), release="6.8.0-50-generic")


class TestWholeLegDecline:
    def test_without_etext(self) -> None:
        symbols = {"_stext": _STEXT, "__set_task_comm": _SET_COMM}
        result = _run(
            FakeFieldBodies(), _model({"__set_task_comm": _function(_SET_ROWS)}), symbols=symbols
        )
        assert result == CodeLegResult((), (NO_TEXT_BOUNDS_REFUSAL,), ())

    def test_for_an_arch_the_model_lacks(self) -> None:
        bodies = FakeFieldBodies()
        result = _run(bodies, _model({"__set_task_comm": _function(_SET_ROWS)}), arch=AArch64Arch())
        assert result == CodeLegResult((), (NO_MODEL_REFUSAL.format(arch="aarch64"),), ())
        assert bodies.asked == []
