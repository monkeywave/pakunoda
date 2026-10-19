"""Merge the anchor and population legs' claims into one conflict-free layout.

`core.layout_claims.RecoveredLayout` refuses two claims for one member at
different offsets, so something must settle them first. This module is that
step, and its rule is deliberately small: the two legs either agree, in
which case one claim carries both provenances, or they disagree, in which
case *neither* is believed and the refusal names both offsets. Nothing is
averaged, nothing is tie-broken by which leg looked stronger, because a
member the two independent solvers place differently is a member one of
them has mis-pinned and there is no way to tell which from here.

Sizes follow the same rule. An exact size is a measurement; a `BOUND` is
only an upper limit from kallsyms adjacency, so a bound survives only when
no exact size exists and an exact size that exceeds a bound is a
contradiction that drops both. A member claim that would not fit inside the
struct's known size (exact or bound) is dropped too, since the claim and the
size cannot both be true.

`BoundedSizeOracle` is the one place a bound is allowed to stand in for a
size: the emitter needs *some* ``sizeof(task_struct)`` to write a struct,
pslist and pstree never read it (they walk ``tasks`` and read members at
their offsets), and the kallsyms bound is the next static object's address,
measured tight to within alignment padding on every corpus kernel. The
substitution is recorded as a bound by the caller, never silently.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier, RecoveredLayout

if TYPE_CHECKING:
    from collections.abc import Callable, Hashable, Iterable, Mapping, Sequence

_Key = TypeVar("_Key", bound="Hashable")

#: Tier strength, strongest first; the merged claim takes the stronger tier.
_TIER_STRENGTH: dict[LayoutTier, int] = {tier: rank for rank, tier in enumerate(LayoutTier)}

#: Source atoms are joined with this; ``"anchor+population"`` is two atoms.
_SOURCE_JOIN = "+"


@dataclass(frozen=True)
class _Group:
    """Every claim made about one ``struct.member`` (or one ``sizeof``)."""

    claims: tuple[LayoutClaim, ...]

    @property
    def offsets(self) -> set[int | None]:
        return {claim.offset for claim in self.claims}

    @property
    def widths(self) -> set[int]:
        return {claim.width for claim in self.claims if claim.width is not None}

    @property
    def first(self) -> LayoutClaim:
        return self.claims[0]


def _group_by(
    claims: Iterable[LayoutClaim], key: Callable[[LayoutClaim], _Key | None]
) -> OrderedDict[_Key, _Group]:
    """Claims grouped by *key* in first-seen order; a claim keyed None is left out."""
    groups: OrderedDict[_Key, list[LayoutClaim]] = OrderedDict()
    for claim in claims:
        found = key(claim)
        if found is not None:
            groups.setdefault(found, []).append(claim)
    return OrderedDict(
        (key, _Group(tuple(members))) for key, members in groups.items()
    )


def _member_key(claim: LayoutClaim) -> tuple[str, str] | None:
    """``(struct, member)`` for a member claim, None for a size claim."""
    return None if claim.member is None else (claim.struct, claim.member)


def _size_key(claim: LayoutClaim) -> str | None:
    """The struct for a size claim, None for a member claim."""
    return claim.struct if claim.is_size_claim else None


def tightest_bound(claims: Iterable[LayoutClaim], struct: str) -> LayoutClaim | None:
    """The tightest BOUND claim for ``struct`` among *claims*, or None.

    The one definition of "tightest": the least width, the first such claim
    on a tie. `leg.size_bound`, `BoundedSizeOracle.size_bound` and the size
    settlement all read it from here.
    """
    bounds = [c for c in claims if c.is_bound and c.struct == struct]
    return min(bounds, key=_width) if bounds else None


def _source_atoms(claims: Iterable[LayoutClaim]) -> list[str]:
    atoms: list[str] = []
    for claim in claims:
        for atom in claim.source.split(_SOURCE_JOIN):
            if atom not in atoms:
                atoms.append(atom)
    return atoms


def _merged_source(claims: Iterable[LayoutClaim]) -> str:
    return _SOURCE_JOIN.join(sorted(_source_atoms(claims)))


def _dedupe(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(OrderedDict.fromkeys(items))


def _combine(group: _Group) -> LayoutClaim:
    """One claim carrying every agreeing claim's provenance and witnesses.

    The tier is the strongest among the non-CODE claims when there are any:
    a CODE claim agreeing with an ORDINAL or POPULATION claim never promotes
    it (a deliberate decision, flagged to the owner), and a CODE-only group
    keeps CODE.
    """
    independent = [c for c in group.claims if c.tier is not LayoutTier.CODE]
    strongest = min(independent or group.claims, key=lambda claim: _TIER_STRENGTH[claim.tier])
    return LayoutClaim(
        struct=group.first.struct,
        member=group.first.member,
        offset=group.first.offset,
        width=next(iter(group.widths), None),
        tier=strongest.tier,
        source=_merged_source(group.claims),
        evidence=_dedupe(line for claim in group.claims for line in claim.evidence),
        witnesses=sum(claim.witnesses for claim in group.claims),
    )


def _describe_conflict(group: _Group, what: str) -> str:
    sides = ", ".join(
        f"{claim.offset if what == 'offset' else claim.width} ({claim.source})"
        for claim in group.claims
    )
    return f"{group.first.describe()}: {what} disagreement, {sides}; both dropped"


def _settle_member(group: _Group) -> tuple[LayoutClaim | None, str | None]:
    """The merged claim for a member, or the refusal that drops the group."""
    if len(group.offsets) > 1:
        return None, _describe_conflict(group, "offset")
    if len(group.widths) > 1:
        return None, _describe_conflict(group, "width")
    if len(group.claims) == 1:
        return group.first, None
    return _combine(group), None


def _settle_size(
    struct: str, found: Sequence[LayoutClaim]
) -> tuple[LayoutClaim | None, str | None]:
    """One size claim per struct: the exact size if any, else the tightest bound.

    Disagreeing exact sizes are refused and dropped; a bound survives that,
    since it was never in the disagreement and is still an upper limit.
    """
    exact = [claim for claim in found if not claim.is_bound]
    tightest = tightest_bound(found, struct)
    if len({claim.width for claim in exact}) > 1:
        return tightest, _describe_conflict(_Group(tuple(exact)), "width")
    if not exact:
        return tightest, None
    size = _combine(_Group(tuple(exact)))
    if tightest is not None and _width(size) > _width(tightest):
        return None, (
            f"sizeof({struct}) = {size.width} ({size.source}) exceeds the bound "
            f"{tightest.width} ({tightest.source}); both dropped"
        )
    return size, None


def _width(claim: LayoutClaim) -> int:
    return claim.width or 0


def _known_sizes(
    settled: Mapping[str, LayoutClaim], sizes: Mapping[str, int] | None
) -> dict[str, tuple[int, str]]:
    """``struct -> (size, how)`` from the caller's sizes and the settled size claims."""
    known = {struct: (size, "given") for struct, size in (sizes or {}).items()}
    for struct, claim in settled.items():
        if claim.width is not None and struct not in known:
            known[struct] = (claim.width, claim.tier.value)
    return known


def _fits(claim: LayoutClaim, known: Mapping[str, tuple[int, str]]) -> str | None:
    """None when the member fits its struct's known size, else the refusal."""
    limit = known.get(claim.struct)
    if limit is None or claim.offset is None:
        return None
    end = claim.offset + (claim.width or 0)
    if end <= limit[0]:
        return None
    return (
        f"{claim.describe()}: offset {claim.offset:#x} + width {claim.width or 0} "
        f"exceeds sizeof({claim.struct}) {limit[0]} ({limit[1]}); dropped"
    )


def merge_layout_claims(
    *,
    anchors: Sequence[LayoutClaim],
    population: Sequence[LayoutClaim],
    code: Sequence[LayoutClaim] = (),
    sizes: Mapping[str, int] | None = None,
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
    """Merge the legs' claims (anchors, population, code) into a set `RecoveredLayout` accepts.

    Agreeing member claims become one claim at the stronger tier with the
    sources joined (``"anchor+population"``), witnesses summed and evidence
    concatenated; a claim only one leg made is kept as it is; a disagreement
    drops every claim for that member and is refused by name. Member claims
    that do not fit the struct's known size (*sizes*, an exact size claim, or
    a bound) are dropped. A CODE claim never promotes the tier of an ORDINAL
    or POPULATION claim it agrees with (`_combine`); a member only the code
    leg claimed stays CODE. Per struct, an exact size wins over bounds, the
    tightest bound stands when there is no exact size, and an exact size above
    a bound drops both. Never averages.
    """
    refusals: list[str] = []
    everything = [*anchors, *population, *code]
    settled_sizes: OrderedDict[str, LayoutClaim] = OrderedDict()
    for struct, group in _group_by(everything, _size_key).items():
        claim, refusal = _settle_size(struct, group.claims)
        if claim is not None:
            settled_sizes[struct] = claim
        if refusal is not None:
            refusals.append(refusal)
    known = _known_sizes(settled_sizes, sizes)
    members: list[LayoutClaim] = []
    for group in _group_by(everything, _member_key).values():
        claim, refusal = _settle_member(group)
        refusal = refusal or (None if claim is None else _fits(claim, known))
        if refusal is not None:
            refusals.append(refusal)
        elif claim is not None:
            members.append(claim)
    return (*members, *settled_sizes.values()), tuple(refusals)


@dataclass(frozen=True)
class BoundedSizeOracle:
    """A `RecoveredLayout` whose `struct_size` falls back to a BOUND claim.

    Everything else reads the layout unchanged. See the module docstring for
    why the substitution is acceptable for emission and must be recorded.
    """

    layout: RecoveredLayout

    def member_offset(self, struct: str, field_name: str) -> int | None:
        return self.layout.member_offset(struct, field_name)

    def struct_size(self, struct: str) -> int | None:
        exact = self.layout.struct_size(struct)
        if exact is not None:
            return exact
        bound = self.size_bound(struct)
        return None if bound is None else bound.width

    @property
    def symbols(self) -> Mapping[str, int]:
        return self.layout.symbols

    def size_bound(self, struct: str) -> LayoutClaim | None:
        """The tightest BOUND claim for ``struct``, or None (`tightest_bound`)."""
        return tightest_bound(self.layout.claims, struct)

    def size_is_bound(self, struct: str) -> bool:
        """True when `struct_size` would answer from a bound rather than a measurement."""
        return self.layout.struct_size(struct) is None and self.size_bound(struct) is not None
