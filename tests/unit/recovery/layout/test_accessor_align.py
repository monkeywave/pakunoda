"""`accessor_align`: observed accesses, the LCS alignment, Kendall tau and member votes."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.field_access import FieldAccess, SymbolicBase
from pakunoda.recovery.accessor_model import AccessorLabel, ordered_labels
from pakunoda.recovery.layout.accessor_align import (
    MIN_SCORE,
    MIN_TAU,
    Alignment,
    Observed,
    align,
    align_sorted,
    kendall_tau,
    observed_from,
    observed_kind,
    sort_observed,
    votes,
)
from pakunoda.recovery.layout.rules import WINDOW_CAP

_VA = 0xFFFFFFFF81002000
_INIT_TASK = 0xFFFFFFFF82A00000
_INIT_MM = _INIT_TASK + 0x3000


def _label(
    disp: int,
    member: str = "m",
    *,
    base: str = "arg0",
    sub: int = 0,
    width: int | None = 8,
    kind: str = "load",
) -> AccessorLabel:
    return AccessorLabel(base, "task_struct", member, sub, 8, width, kind, disp)


def _obs(
    disp: int, order: int, *, base: str = "arg0", width: int | None = 8, kind: str = "load"
) -> Observed:
    return Observed(base, disp, width, kind, order, _VA + 4 * order)


def _mirror(labels: list[AccessorLabel], shift: int = 0) -> list[Observed]:
    """Observed accesses exactly as *labels* describe them, displaced by *shift*."""
    return [
        _obs(lab.disp + shift, i, base=lab.base, width=lab.width, kind=lab.kind)
        for i, lab in enumerate(labels)
    ]


_DISPS = st.lists(st.integers(0, 0x2000).map(lambda d: d * 8), min_size=2, max_size=8, unique=True)


class TestObservedFrom:
    def test_field_accesses_keep_base_key_offset_and_kind(self) -> None:
        base = SymbolicBase.arg(0).shifted(0x10)
        fa = FieldAccess(_VA, base, 0x8, 4, DataRefKind.STORE, None)
        decoded = DecodedFunction((), True, "ret", field_accesses=(fa,))
        assert observed_from(decoded, {}) == (Observed("arg0", 0x18, 4, "store", 0, _VA),)

    def test_static_ref_inside_window_is_kept_outside_is_dropped(self) -> None:
        inside = DataReference(_VA + 8, _INIT_TASK + 0x8D0, DataRefKind.LOAD, 8, "rax")
        outside = DataReference(_VA + 12, _INIT_TASK + WINDOW_CAP, DataRefKind.LOAD, 8, "rax")
        below = DataReference(_VA + 16, _INIT_TASK - 8, DataRefKind.LOAD, 8, "rax")
        decoded = DecodedFunction((inside, outside, below), True, "ret")
        found = observed_from(decoded, {"init_task": _INIT_TASK})
        assert found == (Observed("static(init_task)", 0x8D0, 8, "load", 0, _VA + 8),)

    def test_ref_belongs_to_the_nearest_static_below_it(self) -> None:
        ref = DataReference(_VA, _INIT_MM + 0x40, DataRefKind.ADDRESS_OF, None, "rdi")
        decoded = DecodedFunction((ref,), True, "ret")
        found = observed_from(decoded, {"init_task": _INIT_TASK, "init_mm": _INIT_MM})
        assert [(o.base, o.disp) for o in found] == [("static(init_mm)", 0x40)]

    def test_order_interleaves_accesses_and_refs_by_instruction_va(self) -> None:
        ref = DataReference(_VA + 4, _INIT_TASK + 0x10, DataRefKind.LOAD, 8, "rax")
        early = FieldAccess(_VA, SymbolicBase.arg(0), 0x20, 8, DataRefKind.LOAD, "rax")
        late = FieldAccess(_VA + 8, SymbolicBase.current(), 0x30, 8, DataRefKind.LOAD, "rax")
        decoded = DecodedFunction((ref,), True, "ret", field_accesses=(early, late))
        found = observed_from(decoded, {"init_task": _INIT_TASK})
        assert [(o.base, o.order) for o in found] == [
            ("arg0", 0),
            ("static(init_task)", 1),
            ("current", 2),
        ]

    def test_immediate_address_reads_as_address_of(self) -> None:
        assert observed_kind(DataRefKind.IMMEDIATE_ADDRESS) == "address_of"
        assert observed_kind(DataRefKind.STORE) == "store"


class TestAlign:
    @given(_DISPS)
    def test_self_alignment_is_full_score_and_tau_one(self, disps: list[int]) -> None:
        labels = [_label(d, f"m{d}") for d in disps]
        result = align(_mirror(labels), labels)
        assert (result.score, result.tau, result.accepted) == (1.0, 1.0, True)

    @given(_DISPS, st.integers(-64, 64).map(lambda s: s * 8))
    def test_pairs_are_a_common_subsequence(self, disps: list[int], shift: int) -> None:
        labels = [_label(d, f"m{d}") for d in disps]
        observed = _mirror(labels, shift)[::2]
        result = align(observed, labels)
        assert all(o in observed and lab in labels for o, lab in result.pairs)
        assert [o.disp for o, _ in result.pairs] == sorted(o.disp for o, _ in result.pairs)
        assert [lab.disp for _, lab in result.pairs] == sorted(lab.disp for _, lab in result.pairs)

    @given(_DISPS)
    def test_reversed_instruction_order_flips_tau(self, disps: list[int]) -> None:
        labels = [_label(d, f"m{d}") for d in disps]
        n = len(labels)
        observed = [_obs(lab.disp, n - 1 - i) for i, lab in enumerate(labels)]
        result = align(observed, labels)
        assert result.tau == -1.0
        assert not result.accepted

    @given(_DISPS)
    def test_a_missing_label_costs_one_over_len(self, disps: list[int]) -> None:
        labels = [_label(d, f"m{d}") for d in disps]
        result = align(_mirror(labels)[1:], labels)
        assert result.score == pytest.approx(1.0 - 1.0 / len(labels))

    @pytest.mark.parametrize("field", [{"width": 4}, {"kind": "store"}, {"base": "arg1"}])
    def test_width_kind_or_base_mismatch_never_pairs(self, field: dict[str, object]) -> None:
        labels = [_label(0x10, "a"), _label(0x20, "b")]
        observed = [_obs(0x10, 0, **field), _obs(0x20, 1, **field)]  # type: ignore[arg-type]
        assert align(observed, labels).pairs == ()

    def test_equal_length_matchings_prefer_the_smaller_shift(self) -> None:
        labels = [_label(0x100, "a")]
        observed = [_obs(0x80, 0), _obs(0x108, 1), _obs(0x200, 2)]
        (pair,) = align(observed, labels).pairs
        assert pair[0].disp == 0x108

    def test_single_pair_has_tau_zero_and_is_never_accepted(self) -> None:
        labels = [_label(0x100, "a")]
        result = align([_obs(0x100, 0)], labels)
        assert (result.score, result.tau, result.accepted) == (1.0, 0.0, False)

    def test_no_labels_scores_zero(self) -> None:
        assert align([_obs(0, 0)], []).score == 0.0

    def test_unreachable_score_skips_the_dp_and_reports_the_count_bound(self) -> None:
        labels = [_label(0x10, "a"), _label(0x20, "b"), _label(0x30, "c", kind="store")]
        observed = [_obs(0x10, 0, kind="store")]
        result = align(observed, labels)
        assert (result.pairs, result.score, result.tau) == ((), pytest.approx(1 / 3), 0.0)

    def test_bound_is_an_upper_bound_not_the_achieved_score(self) -> None:
        labels = [_label(0x10, "a"), _label(0x20, "b"), _label(0x30, "c")]
        observed = [_obs(0x30, 0)]
        assert align(observed, labels).score == pytest.approx(1 / 3)

    @given(_DISPS, st.integers(-64, 64).map(lambda s: s * 8))
    def test_align_sorted_on_presorted_input_equals_align(
        self,
        disps: list[int],
        shift: int,
    ) -> None:
        labels = [_label(d, f"m{d}") for d in disps]
        observed = _mirror(labels, shift)[::-1]
        presorted = align_sorted(sort_observed(observed), ordered_labels(labels))
        assert presorted == align(observed, labels)

    def test_sort_observed_orders_by_base_disp_then_order(self) -> None:
        observed = [_obs(0x20, 0), _obs(0x10, 2, base="current"), _obs(0x10, 1)]
        assert sort_observed(observed) == (observed[2], observed[0], observed[1])

    def test_thresholds_gate_acceptance(self) -> None:
        pairs = ((_obs(0, 0), _label(0)), (_obs(8, 1), _label(8)))
        assert Alignment(pairs, MIN_SCORE, MIN_TAU).accepted
        assert not Alignment(pairs, MIN_SCORE - 0.01, 1.0).accepted
        assert not Alignment(pairs, 1.0, MIN_TAU - 0.01).accepted


class TestKendallTau:
    def test_concordant_and_discordant(self) -> None:
        assert kendall_tau([0, 1, 2], [0, 1, 2]) == 1.0
        assert kendall_tau([0, 1, 2], [2, 1, 0]) == -1.0

    def test_ties_contribute_zero_to_the_full_denominator(self) -> None:
        assert kendall_tau([0, 0, 1], [0, 1, 2]) == pytest.approx(2 / 3)

    def test_fewer_than_two_items_is_zero(self) -> None:
        assert kendall_tau([5], [3]) == 0.0

    def test_length_mismatch_raises(self) -> None:
        with pytest.raises(ValueError, match="1 vs 2"):
            kendall_tau([0], [0, 1])


class TestVotes:
    def test_vote_is_observed_disp_minus_sub(self) -> None:
        pairs = ((_obs(0xB2C, 0), _label(0xB0C, "comm", sub=4)),)
        assert votes(Alignment(pairs, 1.0, 1.0)).offsets == {("task_struct", "comm"): 0xB28}

    def test_two_offsets_for_one_member_is_internal_dissent(self) -> None:
        pairs = (
            (_obs(0x100, 0), _label(0x100, "comm")),
            (_obs(0x208, 1), _label(0x108, "comm", sub=0)),
            (_obs(0x300, 2), _label(0x300, "pid")),
        )
        cast = votes(Alignment(pairs, 1.0, 1.0))
        assert cast.dissent == frozenset({("task_struct", "comm")})
        assert cast.offsets == {("task_struct", "pid"): 0x300}
