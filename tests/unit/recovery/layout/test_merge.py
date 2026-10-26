"""`merge_layout_claims` and `BoundedSizeOracle` of `pakunoda.recovery.layout.merge`.

What is pinned: two legs that agree on a member yield one claim carrying both
provenances at the stronger tier; two legs that disagree lose the member
entirely, with a refusal naming both offsets (nothing is averaged, nothing is
tie-broken); a member that cannot fit inside the struct's known size is
dropped; an exact size beats a BOUND, the tightest BOUND stands alone when
no exact size exists, and contradictory sizes drop both; member claims come
out before size claims in first-seen order; and every output is a set
`RecoveredLayout` constructs without raising. `BoundedSizeOracle` is the one
reader allowed to answer `struct_size` from a BOUND, and it says when it did.
"""

from __future__ import annotations

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier, RecoveredLayout
from pakunoda.recovery.layout.merge import (
    BoundedSizeOracle,
    _group_by,
    _member_key,
    _size_key,
    merge_layout_claims,
    tightest_bound,
)

_TASK = "task_struct"
_MM = "mm_struct"
_TASK_SIZE = 9088


def _member(
    member: str,
    offset: int,
    *,
    struct: str = _TASK,
    width: int | None = 8,
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "anchor",
    evidence: tuple[str, ...] = (),
    witnesses: int = 1,
) -> LayoutClaim:
    return LayoutClaim(
        struct=struct,
        member=member,
        offset=offset,
        width=width,
        tier=tier,
        source=source,
        evidence=evidence,
        witnesses=witnesses,
    )


def _population(
    member: str,
    offset: int,
    *,
    struct: str = _TASK,
    width: int | None = 8,
    tier: LayoutTier = LayoutTier.POPULATION,
    source: str = "population",
    evidence: tuple[str, ...] = (),
    witnesses: int = 1,
) -> LayoutClaim:
    """A population-leg member claim."""
    return _member(
        member,
        offset,
        struct=struct,
        width=width,
        tier=tier,
        source=source,
        evidence=evidence,
        witnesses=witnesses,
    )


def _size(
    width: int,
    *,
    struct: str = _TASK,
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "anchor",
    evidence: tuple[str, ...] = (),
) -> LayoutClaim:
    return LayoutClaim(
        struct=struct,
        member=None,
        offset=None,
        width=width,
        tier=tier,
        source=source,
        evidence=evidence,
    )


def _bound(width: int, *, struct: str = _TASK, source: str = "anchor") -> LayoutClaim:
    return _size(width, struct=struct, tier=LayoutTier.BOUND, source=source)


def _merge(
    anchors: list[LayoutClaim],
    population: list[LayoutClaim],
    sizes: dict[str, int] | None = None,
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...], RecoveredLayout]:
    """Merge and prove the output constructs a `RecoveredLayout` without raising."""
    claims, refusals = merge_layout_claims(anchors=anchors, population=population, sizes=sizes)
    return claims, refusals, RecoveredLayout(claims=claims)


def _code(member: str, offset: int, **kwargs: object) -> LayoutClaim:
    """A code-leg member claim."""
    fields: dict[str, object] = {"tier": LayoutTier.CODE, "source": "code", "witnesses": 2}
    fields.update(kwargs)
    return _member(member, offset, **fields)  # type: ignore[arg-type]


class TestCodeLeg:
    def test_a_code_only_member_is_kept_as_code(self) -> None:
        claims, refusals = merge_layout_claims(anchors=[], population=[], code=[_code("comm", 8)])
        assert refusals == ()
        assert [(c.member, c.tier, c.source) for c in claims] == [("comm", LayoutTier.CODE, "code")]

    def test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact(self) -> None:
        anchor = _member("comm", 8, evidence=("a",), witnesses=1)
        code = _code("comm", 8, evidence=("c",), witnesses=2)
        (claim,), refusals = merge_layout_claims(anchors=[anchor], population=[], code=[code])
        assert refusals == ()
        assert (claim.tier, claim.source) == (LayoutTier.EXACT, "anchor+code")
        assert (claim.witnesses, claim.evidence) == (3, ("a", "c"))

    def test_a_code_claim_never_promotes_an_ordinal_claim(self) -> None:
        # Deliberate decision, flagged to the owner: the code leg's agreement is
        # corroboration, not a stronger proof, so the tier does not move.
        anchor = _member("fs", 8, tier=LayoutTier.ORDINAL)
        (claim,), _ = merge_layout_claims(anchors=[anchor], population=[], code=[_code("fs", 8)])
        assert (claim.tier, claim.source) == (LayoutTier.ORDINAL, "anchor+code")

    def test_a_code_claim_never_promotes_a_population_claim(self) -> None:
        (claim,), _ = merge_layout_claims(
            anchors=[], population=[_population("pid", 8)], code=[_code("pid", 8)]
        )
        assert (claim.tier, claim.source) == (LayoutTier.POPULATION, "code+population")

    def test_all_three_legs_agreeing_keep_the_exact_tier(self) -> None:
        (claim,), _ = merge_layout_claims(
            anchors=[_member("pid", 8)],
            population=[_population("pid", 8)],
            code=[_code("pid", 8)],
        )
        assert (claim.tier, claim.source) == (LayoutTier.EXACT, "anchor+code+population")

    def test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets(self) -> None:
        claims, refusals = merge_layout_claims(
            anchors=[_member("comm", 8)], population=[], code=[_code("comm", 16)]
        )
        assert claims == ()
        (refusal,) = refusals
        assert "8 (anchor)" in refusal and "16 (code)" in refusal

    def test_a_code_claim_outside_the_known_size_is_dropped(self) -> None:
        claims, refusals = merge_layout_claims(
            anchors=[], population=[], code=[_code("comm", 4090, width=16)], sizes={_TASK: 4096}
        )
        assert claims == ()
        assert "exceeds sizeof(task_struct)" in refusals[0]

    def test_without_code_the_result_is_what_it_was(self) -> None:
        anchors, population = [_member("a", 0), _size(64)], [_population("b", 8)]
        assert merge_layout_claims(anchors=anchors, population=population) == merge_layout_claims(
            anchors=anchors, population=population, code=()
        )


class TestAgreeingMembers:
    """Both legs placing a member at one offset collapse into a single claim."""

    def test_same_offset_from_both_legs_yields_one_claim(self) -> None:
        anchor = _member("pid", 0x9A0, width=4, evidence=("a", "shared"), witnesses=1)
        pop = _population("pid", 0x9A0, width=4, evidence=("shared", "b"), witnesses=33)
        claims, refusals, layout = _merge([anchor], [pop])

        assert refusals == ()
        assert len(claims) == 1
        merged = claims[0]
        assert (merged.struct, merged.member, merged.offset, merged.width) == (
            _TASK,
            "pid",
            0x9A0,
            4,
        )
        assert merged.tier is LayoutTier.EXACT
        assert merged.source == "anchor+population"
        assert merged.evidence == ("a", "shared", "b")
        assert merged.witnesses == 34
        assert layout.member_offset(_TASK, "pid") == 0x9A0

    def test_stronger_tier_wins_regardless_of_which_leg_holds_it(self) -> None:
        """The merged tier is the stronger of the two, not the anchor leg's by fiat."""
        anchor = _member("pid", 0x9A0, tier=LayoutTier.POPULATION)
        pop = _population("pid", 0x9A0, tier=LayoutTier.EXACT)
        claims, _, _ = _merge([anchor], [pop])
        assert claims[0].tier is LayoutTier.EXACT

        anchor = _member("pid", 0x9A0, tier=LayoutTier.ORDINAL)
        pop = _population("pid", 0x9A0, tier=LayoutTier.CODE)
        claims, _, _ = _merge([anchor], [pop])
        assert claims[0].tier is LayoutTier.ORDINAL

    def test_promoted_population_source_does_not_repeat_anchor_atom(self) -> None:
        """``anchor+population`` merged with ``anchor`` stays ``anchor+population``."""
        anchor = _member("tasks", 0x3A0)
        promoted = _population("tasks", 0x3A0, source="anchor+population")
        claims, refusals, _ = _merge([anchor], [promoted])
        assert refusals == ()
        assert claims[0].source == "anchor+population"

    def test_source_atoms_are_sorted_whichever_leg_comes_first(self) -> None:
        claims, _, _ = _merge(
            [_member("pid", 0x9A0, source="population")],
            [_population("pid", 0x9A0, source="anchor")],
        )
        assert claims[0].source == "anchor+population"

    def test_missing_width_is_filled_from_the_leg_that_knows_it(self) -> None:
        claims, refusals, _ = _merge(
            [_member("pid", 0x9A0, width=None)], [_population("pid", 0x9A0, width=4)]
        )
        assert refusals == ()
        assert claims[0].width == 4

    def test_agreeing_exact_sizes_merge_like_members(self) -> None:
        claims, refusals, layout = _merge(
            [_size(_TASK_SIZE, evidence=("x",))], [_size(_TASK_SIZE, source="crc", evidence=("y",))]
        )
        assert refusals == ()
        assert len(claims) == 1
        assert claims[0].is_size_claim and claims[0].width == _TASK_SIZE
        assert claims[0].source == "anchor+crc"
        assert claims[0].evidence == ("x", "y")
        assert claims[0].witnesses == 2
        assert layout.struct_size(_TASK) == _TASK_SIZE


class TestOneSourceMembers:
    """A claim only one leg made passes through untouched."""

    def test_anchor_only_claim_is_returned_unchanged(self) -> None:
        anchor = _member(
            "comm", 0xBD0, width=16, evidence=("init_task+0xbd0 == 'swapper/0'",), witnesses=3
        )
        claims, refusals, _ = _merge([anchor], [])
        assert refusals == ()
        assert claims == (anchor,)
        assert claims[0] is anchor

    def test_population_only_claim_is_returned_unchanged(self) -> None:
        pop = _population("mm", 0x900, witnesses=40)
        claims, refusals, _ = _merge([], [pop])
        assert refusals == ()
        assert claims == (pop,)
        assert claims[0] is pop

    def test_empty_inputs_yield_empty_outputs(self) -> None:
        claims, refusals, layout = _merge([], [])
        assert claims == () and refusals == ()
        assert layout.member_offset(_TASK, "pid") is None


class TestConflictingMembers:
    """Disagreement drops every claim for the member and is refused by name."""

    def test_different_offsets_drop_both_and_never_average(self) -> None:
        """0x10 from one leg and 0x20 from the other never become 0x18 -- or anything."""
        anchor = _member("pid", 0x10, width=4)
        pop = _population("pid", 0x20, width=4)
        claims, refusals, layout = _merge([anchor], [pop])

        assert 0x18 not in {claim.offset for claim in claims}
        assert claims == ()
        assert len(refusals) == 1
        refusal = refusals[0]
        assert refusal.startswith("task_struct.pid: offset disagreement")
        assert f"{0x10} (anchor)" in refusal
        assert f"{0x20} (population)" in refusal
        assert refusal.endswith("both dropped")
        assert layout.member_offset(_TASK, "pid") is None

    def test_different_widths_at_one_offset_drop_both(self) -> None:
        anchor = _member("pid", 0x9A0, width=4)
        pop = _population("pid", 0x9A0, width=8)
        claims, refusals, layout = _merge([anchor], [pop])

        assert claims == ()
        assert len(refusals) == 1
        assert refusals[0].startswith("task_struct.pid: width disagreement")
        assert "4 (anchor)" in refusals[0] and "8 (population)" in refusals[0]
        assert refusals[0].endswith("both dropped")
        assert layout.member_offset(_TASK, "pid") is None

    def test_conflict_on_one_member_leaves_the_others_alone(self) -> None:
        anchors = [_member("tasks", 0x3A0), _member("pid", 0x10)]
        population = [_population("tasks", 0x3A0), _population("pid", 0x20)]
        claims, refusals, layout = _merge(anchors, population)
        assert [c.member for c in claims] == ["tasks"]
        assert len(refusals) == 1
        assert layout.member_offset(_TASK, "tasks") == 0x3A0


class TestSizeFit:
    """A member that would reach past the struct's known size is dropped."""

    def test_member_beyond_given_size_is_refused_naming_the_size(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        claims, refusals, layout = _merge([anchor], [], sizes={_TASK: 0x20})
        assert claims == ()
        assert refusals == (
            "task_struct.pid: offset 0x18 + width 16 exceeds sizeof(task_struct) 32 "
            "(given); dropped",
        )
        assert layout.member_offset(_TASK, "pid") is None

    def test_member_beyond_exact_size_claim_is_refused(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        claims, refusals, layout = _merge([anchor, _size(0x20)], [])
        assert [c.describe() for c in claims] == ["sizeof(task_struct)"]
        assert refusals == (
            "task_struct.pid: offset 0x18 + width 16 exceeds sizeof(task_struct) 32 "
            "(exact); dropped",
        )
        assert layout.struct_size(_TASK) == 0x20

    def test_member_beyond_bound_is_refused(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        claims, refusals, layout = _merge([anchor, _bound(0x20)], [])
        assert [c.describe() for c in claims] == ["sizeof(task_struct)"]
        assert claims[0].is_bound
        assert refusals == (
            "task_struct.pid: offset 0x18 + width 16 exceeds sizeof(task_struct) 32 "
            "(bound); dropped",
        )
        assert layout.struct_size(_TASK) is None

    def test_member_that_exactly_fits_is_kept(self) -> None:
        anchor = _member("pid", 0x18, width=8)
        claims, refusals, layout = _merge([anchor], [], sizes={_TASK: 0x20})
        assert refusals == ()
        assert claims == (anchor,)
        assert layout.member_offset(_TASK, "pid") == 0x18

    def test_given_size_takes_precedence_over_a_size_claim(self) -> None:
        """The caller's size is the one the fit check quotes when both exist."""
        anchor = _member("pid", 0x18, width=16)
        _, refusals, _ = _merge([anchor, _size(0x100)], [], sizes={_TASK: 0x20})
        assert len(refusals) == 1
        assert "sizeof(task_struct) 32 (given)" in refusals[0]

    def test_size_of_another_struct_does_not_constrain_the_member(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        claims, refusals, _ = _merge([anchor], [], sizes={_MM: 0x20})
        assert refusals == ()
        assert claims == (anchor,)

    def test_merged_claim_is_checked_against_the_size_too(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        pop = _population("pid", 0x18, width=16)
        claims, refusals, _ = _merge([anchor], [pop], sizes={_TASK: 0x20})
        assert claims == ()
        assert len(refusals) == 1 and "(given)" in refusals[0]

    def test_offset_conflict_is_reported_once_not_also_as_a_fit_failure(self) -> None:
        anchor = _member("pid", 0x18, width=16)
        pop = _population("pid", 0x28, width=16)
        _, refusals, _ = _merge([anchor], [pop], sizes={_TASK: 0x20})
        assert len(refusals) == 1
        assert "offset disagreement" in refusals[0]


class TestBounds:
    """A BOUND is an upper limit.

    It stands alone, yields to an exact size, and refuses a larger one.
    """

    def test_bound_is_kept_when_no_exact_size_exists(self) -> None:
        bound = _bound(0x2000)
        claims, refusals, layout = _merge([bound], [])
        assert refusals == ()
        assert claims == (bound,)
        assert layout.struct_size(_TASK) is None

    def test_tightest_of_several_bounds_is_kept(self) -> None:
        loose = _bound(0x4000, source="anchor")
        tight = _bound(0x2400, source="population")
        looser = _bound(0x8000, source="code")
        claims, refusals, _ = _merge([loose, looser], [tight])
        assert refusals == ()
        assert claims == (tight,)

    def test_exact_size_drops_the_bounds_for_that_struct(self) -> None:
        exact = _size(_TASK_SIZE)
        claims, refusals, layout = _merge([_bound(0x2400), exact], [_bound(0x4000)])
        assert refusals == ()
        assert claims == (exact,)
        assert layout.struct_size(_TASK) == _TASK_SIZE
        assert layout.by_tier(LayoutTier.BOUND) == ()

    def test_bound_for_another_struct_survives_an_exact_size(self) -> None:
        mm_bound = _bound(0x400, struct=_MM)
        claims, refusals, layout = _merge([_size(_TASK_SIZE)], [mm_bound])
        assert refusals == ()
        assert mm_bound in claims
        assert layout.struct_size(_MM) is None

    def test_two_differing_exact_sizes_drop_both(self) -> None:
        claims, refusals, layout = _merge([_size(_TASK_SIZE)], [_size(9000, source="crc")])
        assert claims == ()
        assert len(refusals) == 1
        assert refusals[0].startswith("sizeof(task_struct): width disagreement")
        assert f"{_TASK_SIZE} (anchor)" in refusals[0] and "9000 (crc)" in refusals[0]
        assert refusals[0].endswith("both dropped")
        assert layout.struct_size(_TASK) is None

    def test_exact_size_above_a_bound_drops_both(self) -> None:
        claims, refusals, layout = _merge([_size(0x2800)], [_bound(0x2400, source="population")])
        assert claims == ()
        assert refusals == (
            "sizeof(task_struct) = 10240 (anchor) exceeds the bound 9216 (population); "
            "both dropped",
        )
        assert layout.struct_size(_TASK) is None
        assert layout.by_tier(LayoutTier.BOUND) == ()

    def test_exact_size_equal_to_the_bound_is_not_a_contradiction(self) -> None:
        exact = _size(0x2400)
        claims, refusals, layout = _merge([exact], [_bound(0x2400)])
        assert refusals == ()
        assert claims == (exact,)
        assert layout.struct_size(_TASK) == 0x2400

    def test_dropped_sizes_leave_members_unconstrained(self) -> None:
        """Once the sizes contradict each other, neither is trusted to drop a member."""
        far = _member("pid", 0x3000, width=4)
        claims, refusals, _ = _merge([far, _size(0x2800)], [_bound(0x2400)])
        assert far in claims
        assert len(refusals) == 1 and "exceeds the bound" in refusals[0]


class TestOrdering:
    """Members first, in anchors' then population's first-seen order; sizes after."""

    def test_member_claims_precede_size_claims_in_first_seen_order(self) -> None:
        anchors = [_member("tasks", 0x3A0), _size(_TASK_SIZE), _member("pid", 0x9A0)]
        population = [
            _bound(0x400, struct=_MM),
            _population("comm", 0xBD0),
            _population("pid", 0x9A0),
            _population("pgd", 0x40, struct=_MM),
        ]
        claims, refusals, layout = _merge(anchors, population)

        assert refusals == ()
        assert [c.describe() for c in claims] == [
            "task_struct.tasks",
            "task_struct.pid",
            "task_struct.comm",
            "mm_struct.pgd",
            "sizeof(task_struct)",
            "sizeof(mm_struct)",
        ]
        assert claims[1].source == "anchor+population"
        assert layout.member_offset(_MM, "pgd") == 0x40
        assert layout.struct_size(_TASK) == _TASK_SIZE
        assert layout.struct_size(_MM) is None


class TestBoundedSizeOracle:
    """The emission oracle answers `struct_size` from a BOUND only when nothing better exists."""

    def _oracle(self, *claims: LayoutClaim) -> BoundedSizeOracle:
        return BoundedSizeOracle(RecoveredLayout(claims=claims, symbols={"init_task": 0x1000}))

    def test_exact_size_is_answered_as_a_measurement(self) -> None:
        oracle = self._oracle(_size(_TASK_SIZE), _bound(0x2400))
        assert oracle.struct_size(_TASK) == _TASK_SIZE
        assert oracle.size_is_bound(_TASK) is False

    def test_bound_answers_when_no_exact_size_exists_and_says_so(self) -> None:
        bound = _bound(0x2400)
        oracle = self._oracle(bound)
        assert oracle.struct_size(_TASK) == 0x2400
        assert oracle.size_is_bound(_TASK) is True
        assert oracle.size_bound(_TASK) is bound

    def test_tightest_bound_is_the_one_returned(self) -> None:
        loose, tight = _bound(0x4000), _bound(0x2400, source="population")
        oracle = self._oracle(loose, tight)
        assert oracle.size_bound(_TASK) is tight
        assert oracle.struct_size(_TASK) == 0x2400

    def test_neither_size_nor_bound_answers_none(self) -> None:
        oracle = self._oracle(_member("pid", 0x9A0))
        assert oracle.struct_size(_TASK) is None
        assert oracle.size_is_bound(_TASK) is False
        assert oracle.size_bound(_TASK) is None

    def test_bound_of_another_struct_does_not_answer(self) -> None:
        oracle = self._oracle(_bound(0x400, struct=_MM))
        assert oracle.struct_size(_TASK) is None
        assert oracle.size_bound(_TASK) is None
        assert oracle.struct_size(_MM) == 0x400

    def test_member_offset_and_symbols_delegate_to_the_layout(self) -> None:
        oracle = self._oracle(_member("pid", 0x9A0))
        assert oracle.member_offset(_TASK, "pid") == 0x9A0
        assert oracle.member_offset(_TASK, "comm") is None
        assert oracle.symbols == {"init_task": 0x1000}
        assert oracle.symbols is oracle.layout.symbols


class TestTightestBound:
    """`tightest_bound` is the one definition every bound reader shares."""

    def test_least_width_among_that_structs_bounds(self) -> None:
        loose, tight = _bound(0x4000), _bound(0x2400, source="population")
        claims = (loose, _size(_TASK_SIZE), _bound(0x100, struct=_MM), tight)
        assert tightest_bound(claims, _TASK) is tight
        assert tightest_bound(claims, _MM).width == 0x100  # type: ignore[union-attr]

    def test_first_bound_wins_a_tie(self) -> None:
        first, second = _bound(0x2400), _bound(0x2400, source="population")
        assert tightest_bound((first, second), _TASK) is first

    def test_none_without_a_bound(self) -> None:
        assert tightest_bound((_size(_TASK_SIZE), _member("pid", 0x9A0)), _TASK) is None
        assert tightest_bound((), _TASK) is None

    def test_the_oracle_answers_from_the_same_definition(self) -> None:
        claims = (_bound(0x4000), _bound(0x2400))
        oracle = BoundedSizeOracle(RecoveredLayout(claims=claims))
        assert oracle.size_bound(_TASK) is tightest_bound(claims, _TASK)


class TestGroupBy:
    """`_group_by` keeps first-seen order and leaves None-keyed claims out."""

    def test_member_key_groups_members_and_skips_sizes(self) -> None:
        pid, tasks, again = (
            _member("pid", 0x9A0),
            _member("tasks", 0x3E0),
            _population("pid", 0x9A0),
        )
        groups = _group_by((pid, _size(_TASK_SIZE), tasks, again), _member_key)
        assert list(groups) == [(_TASK, "pid"), (_TASK, "tasks")]
        assert groups[(_TASK, "pid")].claims == (pid, again)

    def test_size_key_groups_sizes_and_skips_members(self) -> None:
        task, mm = _size(_TASK_SIZE), _bound(0x400, struct=_MM)
        groups = _group_by((task, _member("pid", 0x9A0), mm), _size_key)
        assert list(groups) == [_TASK, _MM]
        assert groups[_MM].first is mm

    def test_keys_name_only_their_kind(self) -> None:
        assert _member_key(_size(_TASK_SIZE)) is None
        assert _member_key(_member("pid", 0x9A0)) == (_TASK, "pid")
        assert _size_key(_member("pid", 0x9A0)) is None
        assert _size_key(_bound(0x400, struct=_MM)) == _MM
