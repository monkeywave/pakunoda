"""`check_declaration_order` of `pakunoda.recovery.layout.order`.

What is pinned: EXACT ``task_struct`` pins at strictly increasing offsets in
upstream declaration order pass; the first inverted pair is named in the
refusal, with the RANDSTRUCT suspicion and the two tiers withheld; a single
pin, no pins, ORDINAL-only claims, other structs and members the table does
not know can never contradict anything; the table itself lists every member
the anchor rules can pin EXACT on ``task_struct``, once, in the order the
ground-truth ISFs show.
"""

from __future__ import annotations

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.recovery.layout.order import (
    ORDER_WITNESS_REFUSAL_PREFIX,
    TASK_STRUCT_DECLARATION_ORDER,
    check_declaration_order,
)
from pakunoda.recovery.layout.rules import _TASK_RULES


def _pin(
    member: str,
    offset: int,
    *,
    struct: str = "task_struct",
    tier: LayoutTier = LayoutTier.EXACT,
) -> LayoutClaim:
    return LayoutClaim(struct, member, offset, 8, tier, "anchor")


#: Debian 10 4.19.0-27 ground truth for a handful of the members, in order.
_DEBIAN_10 = (
    _pin("stack", 24),
    _pin("tasks", 976),
    _pin("mm", 1056),
    _pin("group_leader", 1296),
    _pin("comm", 1656),
    _pin("fs", 1720),
    _pin("cgroups", 2104),
)


class TestMonotonicPins:
    def test_in_order_pins_pass(self) -> None:
        assert check_declaration_order(_DEBIAN_10) is None

    def test_claim_order_does_not_matter_only_offsets_do(self) -> None:
        assert check_declaration_order(tuple(reversed(_DEBIAN_10))) is None

    def test_a_single_pin_cannot_contradict(self) -> None:
        assert check_declaration_order((_pin("comm", 0x2C0),)) is None

    def test_no_pins_cannot_contradict(self) -> None:
        assert check_declaration_order(()) is None

    def test_size_claims_are_ignored(self) -> None:
        bound = LayoutClaim("task_struct", None, None, 9088, LayoutTier.BOUND, "anchor")
        assert check_declaration_order((bound, *_DEBIAN_10)) is None


class TestPermutedPins:
    def test_an_inversion_names_the_two_offending_members(self) -> None:
        refusal = check_declaration_order((_pin("comm", 0x2C0), _pin("fs", 0x1A0)))

        assert refusal == (
            "task_struct declaration order contradicted by EXACT pins: comm@0x2c0 precedes "
            "fs@0x1a0; CONFIG_RANDSTRUCT suspected -- ORDINAL and POPULATION tiers refused"
        )
        assert refusal.startswith(ORDER_WITNESS_REFUSAL_PREFIX)

    def test_only_the_first_inversion_in_declaration_order_is_named(self) -> None:
        shuffled = (_pin("stack", 0x600), _pin("tasks", 0x3D0), _pin("fs", 0x100))

        refusal = check_declaration_order(shuffled)

        assert refusal is not None
        assert "stack@0x600 precedes tasks@0x3d0" in refusal
        assert "fs" not in refusal.split(";")[0]

    def test_an_equal_offset_is_an_inversion(self) -> None:
        refusal = check_declaration_order((_pin("mm", 0x4C0), _pin("active_mm", 0x4C0)))

        assert refusal is not None
        assert "mm@0x4c0 precedes active_mm@0x4c0" in refusal

    def test_an_inversion_is_found_wherever_it_sits_in_the_claims(self) -> None:
        refusal = check_declaration_order((*_DEBIAN_10, _pin("sighand", 1700)))

        assert refusal is not None
        assert "fs@0x6b8 precedes sighand@0x6a4" in refusal

    def test_the_inverted_pair_is_adjacent_in_declaration_order_not_in_the_claims(self) -> None:
        """``tasks`` precedes ``mm`` in the table; ``fs`` lower still is not what is named."""
        refusal = check_declaration_order(
            (_pin("stack", 1), _pin("fs", 2), _pin("mm", 3), _pin("tasks", 5))
        )

        assert refusal is not None
        assert "tasks@0x5 precedes mm@0x3" in refusal


class TestOnlyExactTaskPinsTestify:
    def test_ordinal_claims_are_ignored(self) -> None:
        ordinal = (
            _pin("real_parent", 0x500, tier=LayoutTier.ORDINAL),
            _pin("parent", 0x400, tier=LayoutTier.ORDINAL),
        )
        assert check_declaration_order(ordinal) is None

    def test_an_ordinal_claim_cannot_contradict_an_exact_one(self) -> None:
        claims = (_pin("comm", 0x2C0), _pin("fs", 0x1A0, tier=LayoutTier.ORDINAL))
        assert check_declaration_order(claims) is None

    def test_population_claims_are_ignored(self) -> None:
        claims = (_pin("comm", 0x2C0), _pin("fs", 0x1A0, tier=LayoutTier.POPULATION))
        assert check_declaration_order(claims) is None

    def test_other_structs_are_ignored(self) -> None:
        claims = (_pin("pgd", 0x50, struct="mm_struct"), _pin("owner", 0x40, struct="mm_struct"))
        assert check_declaration_order(claims) is None

    def test_members_outside_the_table_are_ignored(self) -> None:
        claims = (_pin("pid", 0x800), _pin("fs", 0x1A0), _pin("files", 0x1A8))
        assert check_declaration_order(claims) is None

    def test_the_first_claim_for_a_member_is_the_one_taken(self) -> None:
        """Two pins for ``fs``: the first sits above ``comm`` and passes, the second would not."""
        first_wins = (_pin("fs", 0x1A0), _pin("fs", 0x100), _pin("comm", 0x160))
        assert check_declaration_order(first_wins) is None

        last_first = (_pin("fs", 0x100), _pin("fs", 0x1A0), _pin("comm", 0x160))
        refusal = check_declaration_order(last_first)
        assert refusal is not None
        assert "comm@0x160 precedes fs@0x100" in refusal

    def test_an_exact_size_claim_pins_no_member_and_cannot_testify(self) -> None:
        """A struct-size claim sits at the EXACT tier too, but names no member."""
        size = LayoutClaim("task_struct", None, None, 1234, LayoutTier.EXACT, "crc")

        assert check_declaration_order((size, _pin("fs", 0x1A0), _pin("files", 0x1A8))) is None

        refusal = check_declaration_order((size, _pin("fs", 0x1A8), _pin("files", 0x1A0)))
        assert refusal is not None
        assert "fs@0x1a8 precedes files@0x1a0" in refusal

    def test_a_repeated_identical_pin_is_one_pin(self) -> None:
        claims = (_pin("fs", 0x1A0), _pin("fs", 0x1A0), _pin("files", 0x1A8))
        assert check_declaration_order(claims) is None


class TestDeclarationTable:
    def test_lists_every_task_struct_member_the_anchor_rules_can_pin(self) -> None:
        """Every member an anchor rule names (including its ordinal set) is in the table."""
        from_rules = {rule.member for rule in _TASK_RULES} | {
            name for rule in _TASK_RULES for name in rule.ordinal or () if name is not None
        }
        assert from_rules <= set(TASK_STRUCT_DECLARATION_ORDER)

    def test_lists_each_member_once(self) -> None:
        assert len(set(TASK_STRUCT_DECLARATION_ORDER)) == len(TASK_STRUCT_DECLARATION_ORDER)

    def test_the_two_pid_spellings_sit_between_ptrace_entry_and_real_cred(self) -> None:
        order = TASK_STRUCT_DECLARATION_ORDER
        assert order.index("ptrace_entry") < order.index("pids") < order.index("real_cred")
        assert order.index("ptrace_entry") < order.index("thread_pid") < order.index("real_cred")
