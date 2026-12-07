"""The shared layout value objects every recovery leg hands to the emitter.

What is pinned: a `LayoutClaim` refuses the shapes that cannot mean anything
(a size claim with an offset, a BOUND on a member, negative numbers); a
`RecoveredLayout` answers the two oracle lookups from its first claim, never
from a bound, and refuses contradictory duplicates at construction rather than
picking one; and both it and `VMCoreinfoFacts` satisfy `LayoutOracle`, checked
through a typed helper so the conformance is a mypy fact, not a docstring.
"""

from __future__ import annotations

from types import MappingProxyType

import pytest

from pakunoda.core.layout_claims import (
    IDLE_COMM_CPU_PREFIX,
    IDLE_COMM_NEEDLES,
    IDLE_TASK_COMMS,
    RUNNING_IDLE_COMM,
    LayoutClaim,
    LayoutOracle,
    LayoutTier,
    RecoveredLayout,
)
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts


def _member(
    struct: str,
    member: str,
    offset: int,
    *,
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "anchor",
    width: int | None = None,
    witnesses: int = 1,
) -> LayoutClaim:
    return LayoutClaim(
        struct=struct,
        member=member,
        offset=offset,
        width=width,
        tier=tier,
        source=source,
        witnesses=witnesses,
    )


def _size(
    struct: str,
    width: int,
    *,
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "slab",
) -> LayoutClaim:
    return LayoutClaim(
        struct=struct, member=None, offset=None, width=width, tier=tier, source=source
    )


def _as_oracle(oracle: LayoutOracle) -> LayoutOracle:
    """Typed pass-through: mypy rejects an argument that is not a `LayoutOracle`."""
    return oracle


class TestIdleCommNeedles:
    def test_each_spelling_with_its_terminating_nul_in_the_same_order(self) -> None:
        assert IDLE_COMM_NEEDLES == (b"swapper/0\x00", b"swapper\x00")
        assert tuple(needle[:-1].decode() for needle in IDLE_COMM_NEEDLES) == IDLE_TASK_COMMS

    def test_running_comm_and_per_cpu_prefix(self) -> None:
        assert RUNNING_IDLE_COMM == b"swapper/0\x00"
        assert IDLE_COMM_CPU_PREFIX == b"swapper/"


class TestLayoutTier:
    def test_every_tier_has_a_distinct_stable_value(self) -> None:
        values = [tier.value for tier in LayoutTier]
        assert len(values) == len(set(values)) == 7
        assert LayoutTier("crc_certified") is LayoutTier.CRC_CERTIFIED


class TestLayoutClaim:
    def test_member_claim_describes_as_struct_dot_member(self) -> None:
        claim = _member("task_struct", "pid", 2464, width=4)
        assert claim.describe() == "task_struct.pid"
        assert not claim.is_size_claim
        assert not claim.is_bound

    def test_size_claim_describes_as_sizeof(self) -> None:
        claim = _size("task_struct", 9088)
        assert claim.describe() == "sizeof(task_struct)"
        assert claim.is_size_claim
        assert not claim.is_bound

    def test_bound_is_a_size_claim(self) -> None:
        claim = _size("task_struct", 16384, tier=LayoutTier.BOUND, source="kallsyms")
        assert claim.is_size_claim
        assert claim.is_bound

    def test_is_frozen_with_default_evidence_and_one_witness(self) -> None:
        claim = _member("cred", "uid", 4)
        assert claim.evidence == ()
        assert claim.witnesses == 1
        with pytest.raises(AttributeError):
            claim.offset = 8  # type: ignore[misc]

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            (
                {"struct": "", "member": "pid", "offset": 0, "width": None},
                "needs a struct name",
            ),
            (
                {"struct": "task_struct", "member": None, "offset": None, "width": None},
                "size claim needs a width",
            ),
            (
                {"struct": "task_struct", "member": None, "offset": 8, "width": 16},
                "carries no offset",
            ),
            (
                {"struct": "task_struct", "member": "pid", "offset": None, "width": 4},
                "member claim needs an offset",
            ),
            (
                {"struct": "task_struct", "member": "pid", "offset": -4, "width": 4},
                "is negative",
            ),
            (
                {"struct": "task_struct", "member": "pid", "offset": 4, "width": -4},
                "is negative",
            ),
        ],
        ids=[
            "no-struct",
            "size-no-width",
            "size-with-offset",
            "member-no-offset",
            "negative-offset",
            "negative-width",
        ],
    )
    def test_malformed_claims_are_refused(self, kwargs: dict[str, object], message: str) -> None:
        with pytest.raises(ValueError, match=message):
            LayoutClaim(tier=LayoutTier.EXACT, source="t", **kwargs)  # type: ignore[arg-type]

    def test_bound_on_a_member_is_refused(self) -> None:
        with pytest.raises(ValueError, match="BOUND is a size tier only"):
            _member("task_struct", "pid", 0, tier=LayoutTier.BOUND)

    def test_zero_witnesses_is_refused(self) -> None:
        with pytest.raises(ValueError, match="witnesses"):
            _member("task_struct", "pid", 0, witnesses=0)


_PSLIST_CLAIMS = (
    _member("task_struct", "comm", 3000, width=16),
    _member("task_struct", "pid", 2464, width=4, tier=LayoutTier.POPULATION),
    _member("task_struct", "tasks", 2000, width=16),
    _member("task_struct", "mm", 2200, tier=LayoutTier.CODE, source="code"),
    _member("cred", "uid", 4, tier=LayoutTier.POPULATION),
    _size("task_struct", 9088, tier=LayoutTier.CRC_CERTIFIED, source="crc"),
    _size("task_struct", 16384, tier=LayoutTier.BOUND, source="kallsyms"),
    _size("list_head", 16, tier=LayoutTier.UPSTREAM_CONSTANT),
)


def _layout(*extra: LayoutClaim, symbols: dict[str, int] | None = None) -> RecoveredLayout:
    return RecoveredLayout(
        claims=_PSLIST_CLAIMS + extra,
        symbols=MappingProxyType(symbols or {}),
        regime="kallsyms_all",
    )


class TestRecoveredLayoutLookups:
    def test_member_offset_answers_from_the_claim(self) -> None:
        layout = _layout()
        assert layout.member_offset("task_struct", "pid") == 2464
        assert layout.member_offset("cred", "uid") == 4

    def test_member_offset_is_none_for_an_unclaimed_member_or_struct(self) -> None:
        layout = _layout()
        assert layout.member_offset("task_struct", "files") is None
        assert layout.member_offset("mm_struct", "pgd") is None

    def test_struct_size_answers_the_exact_claim_never_the_bound(self) -> None:
        layout = _layout()
        assert layout.struct_size("task_struct") == 9088
        assert layout.struct_size("list_head") == 16

    def test_struct_size_is_none_when_only_a_bound_exists(self) -> None:
        layout = RecoveredLayout(claims=(_size("mm_struct", 2048, tier=LayoutTier.BOUND),))
        assert layout.struct_size("mm_struct") is None
        assert layout.by_tier(LayoutTier.BOUND)[0].width == 2048

    def test_size_claim_returns_the_answering_claim_never_a_bound(self) -> None:
        layout = _layout()
        claim = layout.size_claim("task_struct")
        assert claim is not None and claim.width == layout.struct_size("task_struct")
        bound_only = RecoveredLayout(claims=(_size("mm_struct", 2048, tier=LayoutTier.BOUND),))
        assert bound_only.size_claim("mm_struct") is None

    def test_first_claim_wins_when_duplicates_agree(self) -> None:
        agreeing = _member("task_struct", "pid", 2464, tier=LayoutTier.CODE, source="code")
        layout = _layout(agreeing)
        assert layout.members("task_struct")["pid"].source == "anchor"
        assert len(layout.by_tier(LayoutTier.CODE)) == 2

    def test_members_returns_only_that_structs_member_claims(self) -> None:
        members = _layout().members("task_struct")
        assert set(members) == {"comm", "pid", "tasks", "mm"}
        assert all(claim.struct == "task_struct" for claim in members.values())
        assert _layout().members("files_struct") == {}

    def test_by_tier_preserves_claim_order(self) -> None:
        population = _layout().by_tier(LayoutTier.POPULATION)
        assert [c.describe() for c in population] == ["task_struct.pid", "cred.uid"]
        assert _layout().by_tier(LayoutTier.ORDINAL) == ()

    def test_defaults_are_an_empty_symbol_table_and_regime(self) -> None:
        layout = RecoveredLayout(claims=())
        assert dict(layout.symbols) == {}
        assert layout.regime == ""
        assert layout.member_offset("task_struct", "pid") is None

    def test_index_fields_do_not_take_part_in_equality(self) -> None:
        assert _layout() == _layout()
        assert _layout() != _layout(symbols={"init_task": 1})


class TestRecoveredLayoutWithSymbols:
    def test_with_symbols_merges_new_over_old_and_keeps_claims(self) -> None:
        layout = _layout(symbols={"init_task": 0x1000, "init_mm": 0x2000})
        widened = layout.with_symbols({"init_mm": 0x3000, "linux_banner": 0x4000})
        assert dict(widened.symbols) == {
            "init_task": 0x1000,
            "init_mm": 0x3000,
            "linux_banner": 0x4000,
        }
        assert widened.claims == layout.claims
        assert widened.regime == layout.regime

    def test_with_symbols_leaves_the_original_untouched(self) -> None:
        layout = _layout(symbols={"init_task": 0x1000})
        layout.with_symbols({"init_task": 0x9999})
        assert layout.symbols["init_task"] == 0x1000


class TestRecoveredLayoutConflicts:
    def test_two_offsets_for_one_member_are_refused(self) -> None:
        with pytest.raises(ValueError, match="conflicting offsets for task_struct.pid"):
            _layout(_member("task_struct", "pid", 2468, source="code"))

    def test_two_exact_sizes_for_one_struct_are_refused(self) -> None:
        with pytest.raises(ValueError, match="conflicting sizes for task_struct"):
            _layout(_size("task_struct", 9152, source="donor"))

    def test_an_exact_size_above_a_bound_is_refused(self) -> None:
        with pytest.raises(ValueError, match="exceeds the bound"):
            RecoveredLayout(
                claims=(
                    _size("task_struct", 9088),
                    _size("task_struct", 8192, tier=LayoutTier.BOUND),
                )
            )

    def test_two_bounds_may_differ(self) -> None:
        layout = RecoveredLayout(
            claims=(
                _size("task_struct", 16384, tier=LayoutTier.BOUND),
                _size("task_struct", 12288, tier=LayoutTier.BOUND),
            )
        )
        assert layout.struct_size("task_struct") is None
        assert len(layout.by_tier(LayoutTier.BOUND)) == 2


class TestLayoutOracleConformance:
    """Both concrete shapes pass through the typed helper -- mypy's check -- and
    answer the three Protocol members at runtime."""

    def test_recovered_layout_is_an_oracle(self) -> None:
        oracle = _as_oracle(_layout(symbols={"init_task": 0x1000}))
        assert oracle.member_offset("task_struct", "comm") == 3000
        assert oracle.struct_size("task_struct") == 9088
        assert oracle.symbols["init_task"] == 0x1000

    def test_vmcoreinfo_facts_is_an_oracle(self) -> None:
        facts = VMCoreinfoFacts(
            osrelease="6.1.0-x",
            kernel_offset=0,
            symbols=MappingProxyType({"swapper_pg_dir": 0x2000}),
            numbers=MappingProxyType({}),
            page_size=4096,
            cross_validated=True,
            compared_symbols=1,
            struct_offsets=MappingProxyType({"task_struct": MappingProxyType({"comm": 3000})}),
            struct_sizes=MappingProxyType({"task_struct": 9088}),
        )
        oracle = _as_oracle(facts)
        assert oracle.member_offset("task_struct", "comm") == 3000
        assert oracle.struct_size("task_struct") == 9088
        assert oracle.symbols["swapper_pg_dir"] == 0x2000
