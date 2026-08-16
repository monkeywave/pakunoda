"""Tests for the Vol3-required-symbol gate (`unsatisfied_required_symbols`).

The function under test folds `SYMBOL_ALTERNATIVE_GROUPS` into the plain
"is this name present" check: a name absent from `present` is only reported
if no *complete* alternative answer in its group is fully present. Two groups
exist today -- the x86_64 top-level page table pair (`init_top_pgt` /
`init_level4_pgt`, split by the 4.13 boundary), where each answer is a single
name, and the printk ring-buffer group (`prb` vs. the legacy
`log_first_idx`/`log_next_idx`/`clear_idx` trio, split by the 3.11 boundary),
where the two answers are different sizes -- and the tests below exercise
both directions of each pair/group rather than trusting a single direction,
since a one-directional membership bug would still pass a one-sided test.

R33 (`TestPartialAnswerNeverSubstitutes`) pins the bug this file exists to
catch: an earlier shape modelled the printk group as one flat set of four
interchangeable names, so any single name among `log_first_idx`,
`log_next_idx`, `clear_idx`, `prb` was treated as excusing the other three.
That is correct only for `prb` standing in for the whole trio; a partial
trio (say two of the three legacy names, with `prb` absent) is not a
complete answer and must not excuse the missing name(s).

`swapper_pg_dir` gets its own dedicated class (`TestSwapperPgDirIsNeverSubstituted`)
because it is the one symbol the source comment calls out by name as
deliberately excluded from any group: an earlier version of this code folded
it into the DTB group and silently dropped it from the unsatisfied list,
which would have starved the page-table walker that depends on
`swapper_pg_dir` specifically while still reporting the gate as satisfied via
`init_top_pgt`. That regression is exactly what this test must catch if it
reappears.
"""

from __future__ import annotations

from pakunoda.core.constants import (
    SYMBOL_ALTERNATIVE_GROUPS,
    VOL3_REQUIRED_SYMBOLS,
    unsatisfied_required_symbols,
)

#: Every required symbol present, used as a base for "all but N" fixtures so
#: each test isolates the one substitution claim it exists to prove.
_ALL_PRESENT = frozenset(VOL3_REQUIRED_SYMBOLS)

_PGT_GROUP = frozenset({"init_top_pgt", "init_level4_pgt"})
_PRB_GROUP = frozenset({"prb", "log_first_idx", "log_next_idx", "clear_idx"})


class TestGroupSubstitutionSatisfiesRequirement:
    """A present alternative closes the gate for every other member of its group."""

    def test_all_alternatives_present_leaves_nothing_unsatisfied(self) -> None:
        """init_top_pgt and prb stand in for their absent group-mates.

        present = every VOL3_REQUIRED_SYMBOLS name except the four
        unobtainable ones (init_level4_pgt, log_first_idx, log_next_idx,
        clear_idx); their substitutes (init_top_pgt, prb) are present. The
        gate must report nothing missing.
        """
        present = _ALL_PRESENT - {
            "init_level4_pgt",
            "log_first_idx",
            "log_next_idx",
            "clear_idx",
        }
        assert unsatisfied_required_symbols(present) == []

    def test_init_top_pgt_satisfies_init_level4_pgt(self) -> None:
        """Only init_top_pgt present -> neither pgt name is reported unsatisfied."""
        result = unsatisfied_required_symbols({"init_top_pgt"})
        for name in _PGT_GROUP:
            assert name not in result

    def test_init_level4_pgt_satisfies_init_top_pgt(self) -> None:
        """Mirror of the above: only init_level4_pgt present, same conclusion.

        A one-directional membership check (e.g. one that only asks whether
        *name*'s alternatives are in present, forgetting the group also
        contains *name* itself) could pass the previous test while failing
        this one, so both directions are checked explicitly.
        """
        result = unsatisfied_required_symbols({"init_level4_pgt"})
        for name in _PGT_GROUP:
            assert name not in result

    def test_prb_satisfies_the_legacy_log_index_trio(self) -> None:
        """Only prb present -> none of the four ring-buffer names are reported."""
        result = unsatisfied_required_symbols({"prb"})
        for name in _PRB_GROUP:
            assert name not in result


class TestGroupSubstitutionIsConditional:
    """Absence of every group member is still reported -- substitution is not free."""

    def test_no_prb_group_member_present_reports_all_four(self) -> None:
        """Empty present has no substitute anywhere, so all four names surface.

        This is the control for the previous class: it proves the gate is
        conditional on group membership actually being satisfied, not that
        the function has become unconditionally lenient about this group.
        """
        result = unsatisfied_required_symbols(frozenset())
        for name in _PRB_GROUP:
            assert name in result


class TestPartialAnswerNeverSubstitutes:
    """R33: alternation is between whole answers, not a flat bag of four names.

    `prb` alone is one complete answer to the printk question; the three
    legacy names together are the other. Any two of the three legacy names is
    neither -- a genuinely incomplete answer -- so it must not excuse the
    third. The old flat-frozenset shape could not tell a partial trio from a
    complete one and would have reported these cases as fully satisfied.
    """

    def test_partial_trio_reports_the_names_still_missing(self) -> None:
        """Only log_first_idx present -> the other three legacy/prb names surface.

        log_next_idx and clear_idx have no complete answer standing in for
        them (the trio itself is incomplete without them, and prb is absent),
        and prb itself has no complete answer either (the trio it could fall
        back on is missing log_next_idx and clear_idx). All three come back,
        named exactly.
        """
        present = _ALL_PRESENT - {"log_next_idx", "clear_idx", "prb"}
        assert unsatisfied_required_symbols(present) == sorted(
            ["log_next_idx", "clear_idx", "prb"]
        )

    def test_log_next_idx_alone_missing_is_reported_even_with_the_rest_present(
        self,
    ) -> None:
        """Every required symbol except log_next_idx and prb.

        log_first_idx and clear_idx are present, but that is not the whole
        trio, and prb is absent too -- so neither complete answer in the
        group is present, and both remaining absentees are genuinely
        unsatisfied. This is the exact measured defect from the bug report:
        the old flat-frozenset code returned `[]` here because any one of
        the four names present satisfied all the others; the fix must report
        both `log_next_idx` (no complete answer covers it) and `prb` (its own
        answer is absent, and the trio it could fall back on is incomplete
        without `log_next_idx`).
        """
        present = _ALL_PRESENT - {"log_next_idx", "prb"}
        assert unsatisfied_required_symbols(present) == sorted(["log_next_idx", "prb"])

    def test_complete_trio_without_prb_satisfies_prb(self) -> None:
        """log_first_idx, log_next_idx, clear_idx all present, prb absent.

        The trio is now a complete alternative answer, so it excuses prb even
        though prb itself never appears in present.
        """
        present = _ALL_PRESENT - {"prb"}
        result = unsatisfied_required_symbols(present)
        assert "prb" not in result


class TestSwapperPgDirIsNeverSubstituted:
    """swapper_pg_dir is a DTB symbol but deliberately not in any alternative group."""

    def test_swapper_pg_dir_not_in_any_alternative_group(self) -> None:
        """Traverse the nested structure rather than checking string membership.

        SYMBOL_ALTERNATIVE_GROUPS is a tuple of groups, and each group is a
        tuple of answers, and each answer is a frozenset of names --
        `"swapper_pg_dir" in group` where `group` is that tuple-of-answers
        checks whether the *string* equals one of the *frozenset* members,
        which is never true regardless of what the frozensets contain. That
        would make this assertion pass vacuously and catch nothing. Checking
        membership in each answer, one level deeper, is what actually
        exercises the invariant.
        """
        for group in SYMBOL_ALTERNATIVE_GROUPS:
            for answer in group:
                assert "swapper_pg_dir" not in answer

    def test_the_traversal_actually_discriminates(self) -> None:
        """Prove the fixed check would catch a real regression.

        If `swapper_pg_dir` were folded into the DTB group as a third
        one-name answer, the shallow `"swapper_pg_dir" not in group` check
        from the old test would still pass (a string is never a frozenset
        member of a tuple), but the corrected per-answer traversal above
        would fail. This test builds that regressed shape inline and shows
        the deeper check catches it.
        """
        regressed_group: tuple[frozenset[str], ...] = (
            frozenset({"init_top_pgt"}),
            frozenset({"init_level4_pgt"}),
            frozenset({"swapper_pg_dir"}),
        )
        assert "swapper_pg_dir" not in regressed_group  # the old, vacuous check
        assert any(
            "swapper_pg_dir" in answer for answer in regressed_group
        )  # the corrected check would flag this

    def test_swapper_pg_dir_absence_is_reported_even_with_dtb_group_satisfied(
        self,
    ) -> None:
        """The load-bearing regression test.

        present = every required symbol except swapper_pg_dir, so
        init_top_pgt is present and satisfies the pgt group -- but
        swapper_pg_dir has no group of its own to fall back on. It must
        still show up as unsatisfied. A bad version of this code that
        folded swapper_pg_dir into the DTB group would let init_top_pgt's
        presence silently satisfy it too, and this assertion would fail.
        """
        present = _ALL_PRESENT - {"swapper_pg_dir"}
        assert unsatisfied_required_symbols(present) == ["swapper_pg_dir"]


class TestEmptyPresentReportsEverything:
    """With nothing present, every required symbol -- and only those -- comes back."""

    def test_required_symbol_count_is_37(self) -> None:
        """Sanity check on the count the other assertions in this class assume."""
        assert len(VOL3_REQUIRED_SYMBOLS) == 37

    def test_returns_every_required_symbol_sorted(self) -> None:
        result = unsatisfied_required_symbols(set())
        assert result == sorted(VOL3_REQUIRED_SYMBOLS)

    def test_return_type_is_a_sorted_list(self) -> None:
        result = unsatisfied_required_symbols(set())
        assert isinstance(result, list)
        assert result == sorted(result)
