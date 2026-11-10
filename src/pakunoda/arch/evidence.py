"""Architecture resolution as an evidence cascade.

Each rung reports an `ArchClaim`; `resolve_architecture` combines them into an
`ArchVerdict`, which `discovery_wave._resolve_arch_evidence` returns. A dump whose ABI
cannot be established yields a refusal, never another architecture's constants.

The model is deliberately not a confidence score. A claim carries the evidence
it rests on (counts of self-consistent BTF headers, agreeing `new_utsname`
records) because those are auditable and a float collapsed out of them is not.
`ScanResult.confidence` scores a scanner *artifact* and is a different quantity.

Rungs rank by `ClaimStrength`, which asks how hard the answer is rather than
how many votes backed it. The kernel stating its own `uname -m` outranks a
substring found in a free-text compiler field however many times it occurs.

Nothing here opens a dump. Rungs live in `recovery/` and `arch/detection.py`;
this module only combines what they return, so it stays testable without
fixtures and cannot acquire a scanner's dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import TYPE_CHECKING, TypeVar

from pakunoda.arch.base import describe_capability_gaps

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from pakunoda.arch.base import ArchDefinition, Endianness

#: One ABI field read off a claim (a byte order, a pointer width, a PAE reading). A TypeVar,
#: not `Any`, so `_strongest_pinned` returns each property's own type and reading the wrong
#: field at a call site is a type error.
_Pinned = TypeVar("_Pinned")


class ClaimStrength(IntEnum):
    """How hard a rung's answer is, independent of how many votes backed it.

    Ordering is the resolution rule: a lower-strength claim never overrides a
    higher one, and a contradiction is recorded as an `ArchConflict` rather than
    dropped. Each rung names its own level at its own site.
    """

    #: An unanchored textual guess, known to fire both ways. It may name an
    #: architecture but must never be the reason the cascade stops.
    WEAK = 0

    #: An anchored textual rule: a compiler target triple, or a whole
    #: dot-delimited release component. Anchoring is what separates the
    #: architecture `i686-linux-gnu` from the build host `i686-builder-03`.
    MODERATE = 1

    #: A structural invariant only one ABI satisfies -- a BTF header that is
    #: self-consistent in exactly one byte order, or a self-referential
    #: pointer that reconstructs at exactly one width.
    STRONG = 2

    #: The kernel states it in its own words: `new_utsname.machine`, or an ELF
    #: `e_machine`. Not a heuristic over such a statement, the statement itself.
    DECISIVE = 3

    #: The operator passed `--arch`. Terminal: other rungs still run so that
    #: disagreement can be reported, but they cannot override it.
    EXPLICIT = 4


class ArchSupport(Enum):
    """How completely this build can serve a given architecture.

    Four-valued so "a port this build lacks" and "not recognised at all" stay distinct, and
    neither can be read as permission to continue.
    """

    #: Every capability answered. Emit normally.
    COMPLETE = "complete"

    #: Detected and emitting, with declared gaps. The run succeeds and carries
    #: a caveat naming each unavailable capability. Broadening support must
    #: never weaken the path: a gap is a decline on that one step, never a
    #: fall-through to another architecture's constant.
    PARTIAL = "partial"

    #: A real Linux port this build has no definition for. Decline *by name*,
    #: which is an answer an operator can act on.
    UNIMPLEMENTED = "unimplemented"

    #: Nothing recognised the image as any architecture. Decline as
    #: unidentifiable; this is where a non-Linux capture must land.
    UNKNOWN = "unknown"

    @classmethod
    def for_arch(cls, arch: ArchDefinition, *, va_bits: int | None = None) -> ArchSupport:
        """COMPLETE when *arch* answers every capability at this width.

        Defined once so every rung classifies support identically.
        """
        return cls.COMPLETE if not arch.capability_gaps(va_bits=va_bits) else cls.PARTIAL


@dataclass(frozen=True)
class ArchClaim:
    """One rung's answer. Abstention is the default: every field may be None.

    A rung that cannot speak sets `abstention` to prose saying why; that prose reaches the
    operator when the cascade declines. A rung must never be silent without a reason.

    `arch` and the partials are independent: a rung may pin endianness without naming an
    architecture (the BTF orientation probe does), and such a claim filters the winner
    rather than competing with it.
    """

    rung: str
    strength: ClaimStrength
    support: ArchSupport = ArchSupport.UNKNOWN
    arch: ArchDefinition | None = None
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: The ``uname -m`` spelling, whenever this rung has one; kept even when it names no
    #: `ArchDefinition`, since it is what a by-name refusal (`_no_winner_verdict`) reports.
    #: Rungs differ in whether they have one, so this is never a cross-rung comparison key
    #: (compare `arch`), and None never means "unknown architecture": the ELF and config
    #: rungs leave it None on every verdict they can resolve.
    machine: str | None = None
    #: Why this rung believes what it does, in auditable fragments (counts, not a score).
    evidence: tuple[str, ...] = ()
    abstention: str | None = None
    #: What this rung read about ``CONFIG_X86_PAE``, or None. It selects between two
    #: `ArchDefinition` instances, and the rung that reads it is not always the one that wins,
    #: so it travels with the claim. Not a `_contradicts` key: most rungs have nowhere to
    #: carry it, so None is unavailability, not dissent. See `ArchVerdict.pae`.
    pae: bool | None = None

    @property
    def speaks(self) -> bool:
        """Whether this rung reached any conclusion at all."""
        return self.abstention is None

    @property
    def names_arch(self) -> bool:
        """Whether this rung reached a *full* conclusion."""
        return self.speaks and self.arch is not None


@dataclass(frozen=True)
class ArchConflict:
    """A disagreement between two rungs, recorded rather than discarded.

    `resolved_to` is the rung that won, or None when the disagreement made the cascade
    decline (or is a winner contradicting itself). Not fatal on its own, but always visible.
    """

    left: str
    right: str
    detail: str
    resolved_to: str | None = None


@dataclass(frozen=True)
class ArchVerdict:
    """The cascade's conclusion, including how it got there.

    Recorded on success as well as on refusal. `agreeing` is computed from `claims`, so it
    cannot drift from the evidence. On a resolved verdict `endianness` and `pointer_size`
    come from `arch`, so a claim that pinned a different ABI survives only as an
    `ArchConflict`; only when nothing resolved do they fall back to the claims.
    """

    arch: ArchDefinition | None
    support: ArchSupport
    claims: tuple[ArchClaim, ...] = ()
    conflicts: tuple[ArchConflict, ...] = ()
    machine: str | None = None
    decline_reason: str | None = None
    caveats: tuple[str, ...] = ()

    @property
    def resolved(self) -> bool:
        """Whether the pipeline may proceed on this verdict."""
        return self.arch is not None

    @property
    def speaking(self) -> tuple[ArchClaim, ...]:
        """Every rung that reached a conclusion."""
        return tuple(c for c in self.claims if c.speaks)

    @property
    def agreeing(self) -> tuple[str, ...]:
        """Rungs backing the resolved architecture."""
        if self.arch is None:
            return ()
        return tuple(c.rung for c in self.speaking if c.arch is self.arch)

    @property
    def endianness(self) -> Endianness | None:
        """Byte order this verdict stands behind, or None if it has none.

        `arch`'s byte order whenever one resolved, even over a stronger rung pinning the
        other: callers thread this into `struct.unpack`. That dissent is an `ArchConflict`.
        Otherwise the strongest rungs' agreed pin, so a refusal can say what was established.
        """
        if self.arch is not None:
            return self.arch.endianness
        return _strongest_pinned(self.speaking, lambda c: c.endianness)

    @property
    def pointer_size(self) -> int | None:
        """Pointer width this verdict stands behind, or None if it has none.

        Same rule as `endianness`: the resolved architecture's width when one
        resolved, otherwise what the strongest rungs to pin a width agreed on.
        """
        if self.arch is not None:
            return self.arch.pointer_size
        return _strongest_pinned(self.speaking, lambda c: c.pointer_size)

    @property
    def pae(self) -> bool | None:
        """``CONFIG_X86_PAE`` as the strongest rungs to read it agreed, or None.

        Read off the claims, never `arch`: the winning rung may not see PAE (utsname wins on a
        PAE i386 image; only the config rung reads the option). A tie yields None, which binds
        the non-PAE instance that `core.pagetable.PageTableWalker.self_test` guards.
        """
        return _pae(self.speaking)

    def warnings(self) -> list[str]:
        """Operator-facing lines: every conflict, then every declared gap."""
        return [c.detail for c in self.conflicts] + list(self.caveats)


def _strongest_pinned(
    claims: Sequence[ArchClaim], read: Callable[[ArchClaim], _Pinned | None]
) -> _Pinned | None:
    """What the strongest rungs to pin one ABI field agreed on, or None.

    Ranked by `ClaimStrength`, never by position: the cascade's claim order is not sorted,
    and on a headerless capture the weakest rungs speak first. A disagreement among the
    strongest yields None. Unlike `_tie_conflict`, that leaves no `ArchConflict`, so the
    resulting refusal does not say which rungs disagreed.
    """
    pinned = [(c.strength, value) for c in claims if (value := read(c)) is not None]
    if not pinned:
        return None
    top = max(strength for strength, _ in pinned)
    agreed = [value for strength, value in pinned if strength == top]
    return agreed[0] if all(value == agreed[0] for value in agreed) else None


def _pae(claims: Sequence[ArchClaim]) -> bool | None:
    """What the strongest rungs to read ``CONFIG_X86_PAE`` agreed on, or None.

    Shared by `ArchVerdict.pae` and `_winner_verdict`'s `capability_gaps` probe, so the
    published gaps always match the instance the reading binds.
    """
    return _strongest_pinned(claims, lambda c: c.pae)


def _winners(claims: Sequence[ArchClaim]) -> list[ArchClaim]:
    """The arch-naming claims at the highest strength present, or []."""
    naming = [c for c in claims if c.names_arch]
    if not naming:
        return []
    top = max(c.strength for c in naming)
    return [c for c in naming if c.strength == top]


def _describe(claim: ArchClaim) -> str:
    """One rung's answer, for a conflict message."""
    named = claim.arch.name if claim.arch is not None else (claim.machine or "?")
    return f"{claim.rung} says {named} ({claim.strength.name})"


def _tie_conflict(winners: Sequence[ArchClaim]) -> ArchConflict:
    """The conflict that made an equal-strength disagreement undecidable."""
    detail = "; ".join(_describe(c) for c in winners)
    return ArchConflict(
        left=winners[0].rung,
        right=winners[1].rung,
        detail=f"architecture is undecidable: {detail}",
        resolved_to=None,
    )


def _contradicts(winner: ArchClaim, other: ArchClaim) -> bool:
    """Whether *other* disagrees with the winner about arch, order or width."""
    arch = winner.arch
    if arch is None:
        return False
    if other.arch is not None and other.arch is not arch:
        return True
    if other.endianness is not None and other.endianness is not arch.endianness:
        return True
    return other.pointer_size is not None and other.pointer_size != arch.pointer_size


def _disagreements(winner: ArchClaim, claims: Sequence[ArchClaim]) -> tuple[ArchConflict, ...]:
    """Every speaking claim that contradicts the winner, on arch or on ABI."""
    return tuple(
        ArchConflict(
            left=winner.rung,
            right=claim.rung,
            detail=f"{_describe(winner)}, but {_describe(claim)}",
            resolved_to=winner.rung,
        )
        for claim in claims
        if claim is not winner and _contradicts(winner, claim)
    )


def _self_contradiction(winner: ArchClaim) -> tuple[ArchConflict, ...]:
    """The winner disagreeing with the architecture it just named.

    `_disagreements` compares only against *other* claims. The verdict's ABI derives from
    `arch`, so this conflict is the only record of the pinned value; it makes
    `needs_escalation` fire, and the verdict still resolves.
    """
    arch = winner.arch
    if arch is None:
        return ()
    wrong = _abi_mismatches(winner, arch)
    return tuple(
        ArchConflict(
            left=winner.rung,
            right=winner.rung,
            detail=f"{winner.rung} contradicts itself: {detail}",
            resolved_to=None,
        )
        for detail in wrong
    )


def _abi_mismatches(winner: ArchClaim, arch: ArchDefinition) -> list[str]:
    """Each ABI fact *winner* pinned that *arch* does not have, as prose."""
    return [
        f"{name} {found}, but {arch.name} is {expected}"
        for name, found, expected in (
            ("byte order", winner.endianness, arch.endianness),
            ("pointer width", winner.pointer_size, arch.pointer_size),
        )
        if found is not None and found != expected
    ]


def resolve_architecture(claims: Sequence[ArchClaim]) -> ArchVerdict:
    """Combine every rung's answer into one verdict.

    Highest strength wins; an equal-strength disagreement is undecidable and
    declines rather than picking by declaration order. Lower-strength
    contradictions are recorded, never silently dropped.
    """
    every = tuple(claims)
    spoke = [c for c in every if c.speaks]
    winners = _winners(spoke)

    if not winners:
        return _no_winner_verdict(every, spoke)
    if len({c.arch for c in winners}) > 1:
        return _tie_verdict(every, winners)

    winner = winners[0]
    assert winner.arch is not None  # noqa: S101 - guaranteed by `names_arch`
    return _winner_verdict(every, spoke, winner, winner.arch)


def _tie_verdict(claims: tuple[ArchClaim, ...], winners: Sequence[ArchClaim]) -> ArchVerdict:
    """Decline an equal-strength disagreement, carrying the tie as its conflict."""
    tie = _tie_conflict(winners)
    return ArchVerdict(
        arch=None,
        support=ArchSupport.UNKNOWN,
        claims=claims,
        conflicts=(tie,),
        decline_reason=tie.detail,
    )


def _winner_verdict(
    claims: tuple[ArchClaim, ...],
    spoke: Sequence[ArchClaim],
    winner: ArchClaim,
    arch: ArchDefinition,
) -> ArchVerdict:
    """The resolved verdict for *winner*, which named *arch*.

    Gaps are probed with the PAE reading (possibly from another rung; see `ArchVerdict.pae`),
    since without it a PAE i386 kernel would report a clean page-table walk. `support` is
    recomputed from the same gaps as `caveats`, never copied from the claim, whose default
    is UNKNOWN.
    """
    gaps = arch.capability_gaps(pae=_pae(spoke))
    return ArchVerdict(
        arch=arch,
        support=ArchSupport.COMPLETE if not gaps else ArchSupport.PARTIAL,
        claims=claims,
        conflicts=_self_contradiction(winner) + _disagreements(winner, spoke),
        machine=winner.machine,
        caveats=describe_capability_gaps(gaps),
    )


def _no_winner_verdict(claims: tuple[ArchClaim, ...], spoke: Sequence[ArchClaim]) -> ArchVerdict:
    """Decline, saying as much as the rungs managed to establish.

    A named-but-unimplemented port outranks silence: "this is a riscv64
    kernel" tells an operator what to do next, where "could not determine
    architecture" does not.
    """
    unimplemented = [
        c for c in spoke if c.support is ArchSupport.UNIMPLEMENTED and c.machine is not None
    ]
    named = max(unimplemented, key=lambda c: c.strength, default=None)
    if named is not None:
        return _unimplemented_verdict(claims, named)
    bare = ArchVerdict(arch=None, support=ArchSupport.UNKNOWN, claims=claims)
    return ArchVerdict(
        arch=None,
        support=ArchSupport.UNKNOWN,
        claims=claims,
        decline_reason=_unknown_reason(bare),
    )


def _unimplemented_verdict(claims: tuple[ArchClaim, ...], named: ArchClaim) -> ArchVerdict:
    """Decline naming the unimplemented port the strongest such rung reported."""
    return ArchVerdict(
        arch=None,
        support=ArchSupport.UNIMPLEMENTED,
        claims=claims,
        machine=named.machine,
        decline_reason=(
            f"{named.machine!r} is a Linux architecture this build does "
            f"not model (reported by {named.rung})"
        ),
    )


def _unknown_reason(verdict: ArchVerdict) -> str:
    """Why nothing was resolved, naming each rung's own abstention.

    Takes the verdict rather than the raw claims so the "what was
    established" clause reads the same `endianness`/`pointer_size` properties
    the caller will, and cannot describe a different ABI from the one the
    verdict reports.
    """
    pinned = [
        text
        for text, value in (
            (str(verdict.endianness), verdict.endianness),
            (f"{verdict.pointer_size}-byte pointers", verdict.pointer_size),
        )
        if value is not None
    ]
    head = "could not determine the target architecture"
    if pinned:
        head += f" (established {', '.join(pinned)}, which does not identify one)"
    parts = [f"{c.rung}: {c.abstention}" for c in verdict.claims if not c.speaks]
    return head if not parts else f"{head}; {'; '.join(parts)}"


def needs_escalation(verdict: ArchVerdict) -> bool:
    """Whether the expensive, full-dump rungs are worth running.

    Never under ``--arch``. Otherwise it fires when nothing resolved, on any conflict, and
    when every rung naming the resolved architecture is WEAK (an unanchored guess).
    """
    speaking = verdict.speaking
    if any(c.strength is ClaimStrength.EXPLICIT for c in speaking):
        return False
    if not verdict.resolved or verdict.conflicts:
        return True
    return all(c.strength is ClaimStrength.WEAK for c in speaking if c.arch is verdict.arch)
