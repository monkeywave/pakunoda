"""`data_symbols._confirm_init_mm_by_walker`: `init_mm` without a known `swapper_pg_dir` (R249).

A LEMON capture leaves no vmcoreinfo and the masked regime withholds the
symbol, so the ``.data`` scan can only rank its survivors. A walker anchored at
a candidate's ``pgd`` that passes its self-test proves that ``pgd`` is a
working kernel page-table root; exactly one such root, carried by exactly one
candidate that heads its own ``mmlist``, names `init_mm`.
"""

from __future__ import annotations

from typing import Any

from pakunoda.symbol_synthesis.init_mm import _MAX_WALKER_TESTED_PGDS, _confirm_init_mm_by_walker
from pakunoda.symbol_synthesis.init_mm_scan import InitMmCandidate

ROOT = 0xFFFF_FFC0_09BB_5000
JUNK = 0xFFFF_FFC0_0A00_0000
SENTINEL: Any = object()  # stands in for a walking translator


def cand(mm_va: int, pgd_va: int, distance: int = 0) -> InitMmCandidate:
    return InitMmCandidate(mm_va=mm_va, pgd_va=pgd_va, distance=distance, confirmed=False)


def walking_only(*roots: int) -> Any:
    return lambda pgd: SENTINEL if pgd in roots else None


def always_linked(_c: InitMmCandidate, _t: Any) -> bool:
    return True


class TestConfirmByWalker:
    def test_the_one_working_root_names_init_mm(self) -> None:
        real, junk = cand(0x1000, ROOT), cand(0x2000, JUNK, distance=1)
        found = _confirm_init_mm_by_walker([junk, real], walking_only(ROOT), always_linked)
        assert found is not None and found.mm_va == 0x1000 and found.confirmed

    def test_two_working_roots_stay_ambiguous(self) -> None:
        both = walking_only(ROOT, JUNK)
        candidates = [cand(1, ROOT), cand(2, JUNK)]
        assert _confirm_init_mm_by_walker(candidates, both, always_linked) is None

    def test_no_working_root_declines(self) -> None:
        assert _confirm_init_mm_by_walker([cand(1, ROOT)], walking_only(), always_linked) is None

    def test_a_twin_on_the_same_root_needs_the_mmlist_gate(self) -> None:
        """The x86_64 ``tboot_mm`` case: same pgd, only the list invariant separates them."""
        init_mm, tboot = cand(0x1000, ROOT), cand(0x2000, ROOT)
        pair = [init_mm, tboot]
        assert _confirm_init_mm_by_walker(pair, walking_only(ROOT), always_linked) is None
        found = _confirm_init_mm_by_walker(
            [init_mm, tboot],
            walking_only(ROOT),
            lambda c, _t: c.mm_va == 0x1000,
        )
        assert found is not None and found.mm_va == 0x1000

    def test_too_many_distinct_pgds_are_not_walked(self) -> None:
        calls: list[int] = []
        many = [cand(i, ROOT + i * 0x1000) for i in range(_MAX_WALKER_TESTED_PGDS + 1)]
        result = _confirm_init_mm_by_walker(many, lambda p: calls.append(p), always_linked)
        assert result is None and calls == []

    def test_no_candidates(self) -> None:
        assert _confirm_init_mm_by_walker([], walking_only(ROOT), always_linked) is None
