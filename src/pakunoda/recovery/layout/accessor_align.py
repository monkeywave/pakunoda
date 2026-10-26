"""Aligning the field accesses decoded from a body against a mined accessor variant.

The code leg reads, say, ``__set_task_comm`` out of the dump and gets a list
of accesses -- ``store [arg0+0xb48]``, ``load [current+0x8d0]`` -- with no
names. The accessor model holds the same function as it was seen on BTF
kernels: an ordered label sequence that *does* name each access
(``task_struct.comm``). This module pairs the two up and turns the pairs
into per-member offset votes. It is pure: no reads, no symbols beyond the
static addresses handed in, no model loading.

The pairing is a longest common subsequence. Both sides are sorted by
``(base, disp)``: struct member order survives kernel versions even where
offsets move, so a monotone matching of displacements is the shape a right
pairing has, while two different bases are two different objects and their
relative displacements carry no information. A pair needs the same base,
access width and kind; among equally long matchings the one whose
displacements moved least is kept, with a fixed tie-break, so the answer is
deterministic. The matching's coverage of the variant is its ``score``; the
Kendall tau between the dump's instruction order and the variant's label
order over the matched pairs is its ``tau`` -- a second, independent check
that the code was laid out the way the mined function was.

A vote for a member is ``observed.disp - label.sub``: the label says how far
into the member the mined access landed, and the same distance holds here.
A member a single alignment places at two different offsets is internal
dissent, and that alignment casts no vote for it.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataRefKind
from pakunoda.arch.field_access import SymbolicBase
from pakunoda.recovery.accessor_model import ordered_labels
from pakunoda.recovery.layout.rules import WINDOW_CAP

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.data_refs import DataReference, DecodedFunction
    from pakunoda.recovery.accessor_model import AccessorLabel

__all__ = [
    "MIN_SCORE",
    "MIN_PAIRS",
    "MIN_TAU",
    "Alignment",
    "Observed",
    "Votes",
    "align",
    "align_sorted",
    "kendall_tau",
    "observed_from",
    "observed_kind",
    "sort_observed",
    "votes",
]

#: Provisional acceptance thresholds, to be re-pinned from the leave-one-kernel-out
#: evaluation: the fraction of a variant's labels matched, and the instruction-order tau.
MIN_SCORE = 0.6
MIN_TAU = 0.5

#: Fewest matched pairs an accepted alignment has: tau is undefined below two.
MIN_PAIRS = 2

#: The model's ``kind`` for an absolute reference: an address built from
#: immediates touches no memory, exactly like an address-of.
_REF_KINDS: Mapping[DataRefKind, str] = {
    DataRefKind.LOAD: "load",
    DataRefKind.STORE: "store",
    DataRefKind.ADDRESS_OF: "address_of",
    DataRefKind.IMMEDIATE_ADDRESS: "address_of",
}


@dataclass(frozen=True)
class Observed:
    """One access decoded from the dump's body, spelled in the model's vocabulary.

    ``base`` is a `SymbolicBase.key` (``"arg0"``, ``"static(init_task)"``),
    ``disp`` the struct offset touched, ``order`` the access's position in
    instruction order within the body and ``insn_va`` the instruction's VA.
    """

    base: str
    disp: int
    width: int | None
    kind: str
    order: int
    insn_va: int


@dataclass(frozen=True)
class Alignment:
    """The matched ``(observed, label)`` pairs of one variant, with its score and tau."""

    pairs: tuple[tuple[Observed, AccessorLabel], ...]
    score: float
    tau: float

    @property
    def accepted(self) -> bool:
        """At least `MIN_PAIRS` pairs, coverage at least `MIN_SCORE`, tau at least `MIN_TAU`."""
        return len(self.pairs) >= MIN_PAIRS and self.score >= MIN_SCORE and self.tau >= MIN_TAU


@dataclass(frozen=True)
class Votes:
    """One alignment's offset per member, and the members it placed at two offsets."""

    offsets: Mapping[tuple[str, str], int]
    dissent: frozenset[tuple[str, str]]


def observed_kind(kind: DataRefKind) -> str:
    """The model's ``kind`` spelling for a decoder's reference kind."""
    return _REF_KINDS[kind]


def observed_from(
    decoded: DecodedFunction,
    statics: Mapping[str, int],
    window: int = WINDOW_CAP,
) -> tuple[Observed, ...]:
    """Every field access of *decoded*, plus its absolute refs into a static instance.

    A ref belongs to the nearest named static at or below its target, and
    only when it lands within *window* bytes of it, so adjacent instances
    never claim each other's interior. ``order`` is the instruction order:
    accesses and refs are interleaved by ``insn_va``, a field access first
    on the (never expected) shared VA.
    """
    rows = [
        (fa.insn_va, fa.base.key, fa.offset, fa.width, observed_kind(fa.kind))
        for fa in decoded.field_accesses
    ]
    rows += [row for ref in decoded.refs if (row := _static_row(ref, statics, window))]
    rows.sort(key=lambda row: row[0])
    return tuple(
        Observed(base, disp, width, kind, order, va)
        for order, (va, base, disp, width, kind) in enumerate(rows)
    )


def _static_row(
    ref: DataReference,
    statics: Mapping[str, int],
    window: int,
) -> tuple[int, str, int, int | None, str] | None:
    """``(insn_va, base, disp, width, kind)`` for a ref inside a static's window, else None."""
    below = [(base, name) for name, base in statics.items() if base <= ref.target]
    if not below:
        return None
    base, name = max(below)
    if ref.target - base >= window:
        return None
    key = SymbolicBase.static(name).key
    return ref.insn_va, key, ref.target - base, ref.width, observed_kind(ref.kind)


def align(observed: Sequence[Observed], labels: Sequence[AccessorLabel]) -> Alignment:
    """The best monotone pairing of *observed* with *labels*, scored and tau'd.

    The convenience form of `align_sorted`, which sorts both sides first.
    """
    return align_sorted(sort_observed(observed), ordered_labels(labels))


def sort_observed(observed: Sequence[Observed]) -> tuple[Observed, ...]:
    """*observed* in the ``(base, disp, order)`` order `align_sorted` pairs in."""
    return tuple(sorted(observed, key=lambda o: (o.base, o.disp, o.order)))


def align_sorted(
    obs: Sequence[Observed],
    lab: Sequence[tuple[int, AccessorLabel]],
) -> Alignment:
    """The best monotone pairing of pre-sorted *obs* with `ordered_labels` *lab*.

    ``score`` is matched pairs over ``len(lab)`` (0.0 for no labels);
    ``tau`` is `kendall_tau` of observed ``order`` against label index over
    the pairs, so 0.0 below `MIN_PAIRS` pairs. When even a perfect count of
    same-``(base, width, kind)`` matches stays below `MIN_SCORE`, the DP is
    skipped and the returned alignment has no pairs, tau 0.0 and that count
    bound as its ``score`` -- an upper bound, not the achieved coverage.
    """
    if not lab:
        return Alignment((), 0.0, 0.0)
    bound = _match_bound(obs, lab) / len(lab)
    if bound < MIN_SCORE:
        return Alignment((), bound, 0.0)
    matched = _backtrack(_lcs_table(obs, lab), obs, lab)
    pairs = tuple((o, label) for o, (_, label) in matched)
    tau = kendall_tau([o.order for o, _ in matched], [index for _, (index, _) in matched])
    return Alignment(pairs, len(pairs) / len(lab), tau)


def _match_bound(obs: Sequence[Observed], lab: Sequence[tuple[int, AccessorLabel]]) -> int:
    """Most pairs any matching can have: per pairing key, the smaller side's count."""
    observed = Counter(_pair_key(o) for o in obs)
    labelled = Counter(_pair_key(label) for _, label in lab)
    return sum(min(count, observed[key]) for key, count in labelled.items())


def _pair_key(access: Observed | AccessorLabel) -> tuple[str, int | None, str]:
    return access.base, access.width, access.kind


def _pairs_with(o: Observed, label: AccessorLabel) -> bool:
    return _pair_key(o) == _pair_key(label)


def _cell_key(cell: tuple[int, int]) -> tuple[int, int]:
    """Longer first, then the smaller total displacement shift."""
    return cell[0], -cell[1]


def _lcs_table(
    obs: Sequence[Observed],
    lab: Sequence[tuple[int, AccessorLabel]],
) -> list[list[tuple[int, int]]]:
    """``table[i][j]`` = (length, total |Δdisp|) of the best pairing of the prefixes."""
    table = [[(0, 0)] * (len(lab) + 1) for _ in range(len(obs) + 1)]
    for i, o in enumerate(obs, 1):
        for j, (_, label) in enumerate(lab, 1):
            best = max(table[i - 1][j], table[i][j - 1], key=_cell_key)
            if _pairs_with(o, label):
                length, cost = table[i - 1][j - 1]
                best = max(best, (length + 1, cost + abs(o.disp - label.disp)), key=_cell_key)
            table[i][j] = best
    return table


def _backtrack(
    table: list[list[tuple[int, int]]],
    obs: Sequence[Observed],
    lab: Sequence[tuple[int, AccessorLabel]],
) -> list[tuple[Observed, tuple[int, AccessorLabel]]]:
    """The pairs of an optimal cell path; a match is preferred, then skipping an observation."""
    i, j, out = len(obs), len(lab), []
    while i and j:
        o, (index, label) = obs[i - 1], lab[j - 1]
        length, cost = table[i - 1][j - 1]
        if _pairs_with(o, label) and table[i][j] == (length + 1, cost + abs(o.disp - label.disp)):
            out.append((o, (index, label)))
            i, j = i - 1, j - 1
        elif table[i][j] == table[i - 1][j]:
            i -= 1
        else:
            j -= 1
    return out[::-1]


def kendall_tau(xs: Sequence[int], ys: Sequence[int]) -> float:
    """Kendall's tau-a of two equal-length rankings; 0.0 for fewer than two items.

    Every one of the ``n(n-1)/2`` pairs is counted: concordant +1,
    discordant -1, and a pair tied in either ranking 0, so ties pull tau
    toward zero rather than being dropped from the denominator.
    """
    n = len(xs)
    if n != len(ys):
        raise ValueError(f"kendall_tau: {n} vs {len(ys)} items")
    if n < MIN_PAIRS:
        return 0.0
    total = sum(
        _sign(xs[a] - xs[b]) * _sign(ys[a] - ys[b]) for a in range(n) for b in range(a + 1, n)
    )
    return total / (n * (n - 1) / 2)


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


def votes(alignment: Alignment) -> Votes:
    """Per ``(struct, member)``, the offset ``observed.disp - label.sub`` this alignment votes.

    A member whose pairs give two different offsets is listed in ``dissent``
    and left out of ``offsets``.
    """
    seen: dict[tuple[str, str], set[int]] = {}
    for o, label in alignment.pairs:
        seen.setdefault((label.struct, label.member), set()).add(o.disp - label.sub)
    offsets = {key: next(iter(found)) for key, found in seen.items() if len(found) == 1}
    dissent = frozenset(key for key, found in seen.items() if len(found) > 1)
    return Votes(offsets, dissent)
