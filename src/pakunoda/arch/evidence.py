"""Architecture resolution as an evidence cascade.

Architecture used to be read from one signal -- the banner -- with an
undecidable banner falling through to x86_64 at `pipeline._discovery_wave`.
That is the defect this module is being built to remove: a dump whose ABI
cannot be established must produce a *refusal*, never another architecture's
constants.

**Status, corrected at S6 (2026-09-03): partially replaced.** Six rungs feed
this module and its verdict now *binds* -- `pipeline._resolve_arch_evidence`
returns it and `_discovery_wave` takes its ``arch`` on any image where neither
``--arch`` nor the banner answered. This module is therefore the code path for
those rows, not merely the policy behind them; the sentence that used to stand
here ("one signal today", "not yet the code path") was true before S6 and is
false after it. **The fall-through is still live and still catches a declined
verdict**, which is deliberate: replacing it with a refusal is S7's task, and
it may not land until S6 has re-confirmed the three rows the fall-through
currently carries.

The model is deliberately not a confidence score. Each rung reports an
`ArchClaim` carrying the evidence it measured -- 108 self-consistent BTF
headers against 0 in the other byte order, N agreeing `new_utsname` records --
because those are auditable and a float collapsed out of them is not.
`ScanResult.confidence` scores a scanner *artifact* and is a different
quantity; the two must not be conflated.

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

#: One ABI field read off a claim -- a byte order or a pointer width. A TypeVar
#: so `_strongest_pinned` hands each property back that property's own type.
#:
#: The reason is inference, not rejection, and the comment that stood here said
#: otherwise. Measured with `mypy src/pakunoda/arch/evidence.py` under this
#: repo's strict settings, one shape at a time: `object | None` does fail, twice,
#: with `Incompatible return value type ... [return-value]` at the two property
#: returns, and a bare `-> Any` fails twice with `no-any-return`. But `Any |
#: None` -- the actual drop-in for this signature's shape -- type-checks
#: **clean**. `warn_return_any` never fires on it, because the declared type is
#: `Optional[Any]` rather than the bare `Any` that rule looks for.
#:
#: So the honest argument for the TypeVar is that `Any` erases the caller's
#: type, not that mypy refuses it. `reveal_type` at the `endianness` call site
#: reports `Endianness | None` under this TypeVar and `Any | None` under the
#: widening, and that difference catches real slips: reading the wrong field
#: there (`lambda c: c.pointer_size` inside `endianness`) is an error under the
#: TypeVar -- `got "int | None", expected "Endianness | None"` -- and passes
#: silently under `Any | None`.
_Pinned = TypeVar("_Pinned")


class ClaimStrength(IntEnum):
    """How hard a rung's answer is, independent of how many votes backed it.

    Ordering is the resolution rule: a lower-strength claim never overrides a
    higher one, and it never silently disappears either -- it is recorded as
    an `ArchConflict` so a disagreement is visible in the verdict.

    Each rung names its own level at its own site. Cataloguing here which rung
    sits where would drift the moment one moved, and this module cannot import
    them to check.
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

    Four-valued because `None` from a registry lookup conflated two very
    different situations, and every fail-open downstream read that `None` as
    permission to continue.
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
    def for_arch(
        cls, arch: ArchDefinition, *, va_bits: int | None = None
    ) -> ArchSupport:
        """COMPLETE when *arch* answers every capability at this width.

        Defined here rather than at each rung so every claim classifies
        support identically -- otherwise a rung that forgot the rule would
        yield a resolved verdict carrying UNKNOWN.
        """
        return cls.COMPLETE if not arch.capability_gaps(va_bits=va_bits) else cls.PARTIAL


@dataclass(frozen=True)
class ArchClaim:
    """One rung's answer. Abstention is the default: every field may be None.

    A rung that cannot speak returns a claim with `abstention` set to prose
    saying why, and that prose is what reaches the operator when the whole
    cascade declines. Silence with no reason is the one thing a rung must not
    produce.

    `arch` and the partials are independent. A rung may pin endianness without
    naming an architecture -- the BTF orientation probe does exactly that --
    and such a claim filters the winner rather than competing with it.
    """

    rung: str
    strength: ClaimStrength
    support: ArchSupport = ArchSupport.UNKNOWN
    arch: ArchDefinition | None = None
    endianness: Endianness | None = None
    pointer_size: int | None = None
    #: The ``uname -m`` spelling of the architecture, whenever this rung has
    #: one. It is the content of a by-name refusal -- "riscv64" is the whole
    #: content of a useful refusal -- so it is kept even when the token names no
    #: `ArchDefinition`, and it is the field `_no_winner_verdict` declines from.
    #:
    #: Rungs differ in *availability*, never in meaning. The utsname rung always
    #: has a token, because reading that field is what it does; the config rung
    #: has one only where it can defend a ``uname -m`` spelling, and otherwise
    #: keeps the family it read (``"x86"``) in `KernelConfigReading.family`,
    #: where this field cannot see it. Populating `machine` with whatever name
    #: each rung happened to have would put ``"x86"`` and ``"x86_64"`` here for
    #: the same machine.
    #:
    #: So this is **never a cross-rung comparison key**: two rungs' `machine`
    #: values must not be tested against each other for equality or agreement.
    #: Compare `arch`, which every rung means identically. A conflict between
    #: rungs is `_contradicts`'s question, and it asks about architecture, byte
    #: order and pointer width -- not about tokens.
    #:
    #: The consequence a consumer must absorb: `ArchVerdict.machine` is None on
    #: every resolved verdict the ELF and config rungs can produce, the first
    #: because it never sets this field and the second because it sets it only
    #: on unmodelled ports, which by definition never resolve. The utsname rung
    #: is the first that populates it on a *resolved* verdict. "No token"
    #: therefore never means "unknown architecture".
    machine: str | None = None
    #: Why this rung believes what it does, in auditable fragments -- counts
    #: rather than a normalised score. See the module docstring.
    evidence: tuple[str, ...] = ()
    abstention: str | None = None
    #: What this rung read about ``CONFIG_X86_PAE``, or None where it said
    #: nothing. The one build option that selects between two `ArchDefinition`
    #: instances rather than changing a constant inside one, which is why it
    #: travels with the claim instead of being re-derived downstream: three of
    #: the four rungs that bind an architecture cannot see it at all, and the
    #: strongest witness to it -- the kernel's own ``.config`` -- is not always
    #: the rung that wins.
    #:
    #: **Not an ABI field, and deliberately not a `_contradicts` key.** A rung
    #: silent on PAE is silent because ``uname -m`` and an ELF header have
    #: nowhere to put it, which is an availability difference and not a
    #: disagreement; treating None as dissent would manufacture a conflict on
    #: every PAE image the moment a second rung spoke. `ArchVerdict.pae` ranks
    #: the rungs that *did* read it by `ClaimStrength`, exactly as the byte
    #: order and pointer width are ranked.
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

    `resolved_to` is the rung that won, or None when the disagreement was
    itself the reason the cascade declined. A conflict is never fatal on its
    own -- a WEAK rung contradicting a DECISIVE one is ordinary and expected --
    but it must be visible, because an unexplained disagreement is the shape a
    wrong answer takes.
    """

    left: str
    right: str
    detail: str
    resolved_to: str | None = None


@dataclass(frozen=True)
class ArchVerdict:
    """The cascade's conclusion, including how it got there.

    Recorded on success as well as on refusal. "x86_64, from utsname and the
    banner agreeing, with token_index dissenting" is the provenance the
    pipeline currently cannot state at all.

    `agreeing` is computed from `claims` rather than stored, so the list of
    rungs backing the answer can never drift from the evidence it was built on.

    `endianness` and `pointer_size` are *not* that shape, and the sentence that
    used to stand here claimed they were. On a resolved verdict both read the
    stored `arch`, which means a verdict deliberately can -- and against a
    self-contradicting winner does -- publish an ABI that one of the claims it
    carries denies. That is the intended reading rather than a leak: `arch` is
    the answer and the ABI is that answer's consequence, so the denied
    measurement survives as an `ArchConflict` instead of as the published byte
    order. `_self_contradiction` exists precisely to make that overrule visible.
    Only when nothing resolved do the two properties fall back to the claims.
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

        Derived from `arch` whenever one resolved. A caller threads this value
        into `struct.unpack`, so it must be the byte order of the architecture
        the verdict actually names; a rung that pinned something else is still
        visible as an `ArchConflict`, but it does not get to publish the ABI.

        This is the one decision in the module where `ClaimStrength` is not the
        key, so the module docstring's "rungs rank by `ClaimStrength`" does not
        describe it. Measured: a WEAK banner naming x86_64 beside a STRONG
        orientation probe pinning BIG resolves to x86_64 and publishes `little`
        -- the weaker rung's byte order, because it is the byte order of the
        architecture that won. That is the right trade, because this value is
        what a caller threads into `struct.unpack`, and an ABI the named
        architecture contradicts is worse than one from a weaker source. The
        dissent is not swallowed: `_disagreements` records "banner says x86_64
        (WEAK), but btf_orientation says ? (STRONG)" and `needs_escalation`
        fires on it.

        Populated even when nothing named an architecture: a refusal that can
        say "little-endian, 8-byte pointers, but that does not separate
        x86_64 from aarch64" is worth more than one that says nothing. There it
        ranks by strength like every other decision in this module -- see
        `_strongest_pinned` for why list order was the wrong key.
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

        Read off the *claims* and never off `arch`, which is the opposite of
        `endianness` and `pointer_size` and is not an inconsistency: those two
        are consequences of the architecture that won, while this one is a fact
        about the build that the winning rung may have had no way to see. The
        utsname rung is DECISIVE and reads a field that cannot carry PAE, so on
        a PAE i386 image it wins the architecture while the config rung -- one
        strength below it -- is the only rung that knows which of the two
        `arch.x86_32.X86_32Arch` instances answers for it. Deriving this from
        the winner alone would discard exactly that reading.

        Ranked by `ClaimStrength` like every other cross-rung question here, so
        a STRONG ``CONFIG_X86_PAE`` outranks a MODERATE banner flavour. A
        disagreement between equally strong rungs yields None rather than a
        pick -- `_strongest_pinned`'s rule, and its consequence is stated
        rather than hidden: None binds the non-PAE instance, whose walk is
        gated by `core.pagetable.PageTableWalker.self_test` against a mapping
        known by other means, which a non-PAE walk of a PAE kernel cannot pass.

        A `bool` travels through `_strongest_pinned` intact because that helper
        filters on ``is not None``: False is a positive non-PAE reading and is
        kept, not swallowed as absence.
        """
        return _pae(self.speaking)

    def warnings(self) -> list[str]:
        """Operator-facing lines: every conflict, then every declared gap."""
        return [c.detail for c in self.conflicts] + list(self.caveats)


def _strongest_pinned(
    claims: Sequence[ArchClaim], read: Callable[[ArchClaim], _Pinned | None]
) -> _Pinned | None:
    """What the strongest rungs to pin one ABI field agreed on, or None.

    Ranking is by `ClaimStrength`, never by position. Position is the order the
    cascade happens to build its claim list in, and that order is not sorted by
    anything. Read off `pipeline._resolve_arch_evidence`: the cheap tier is
    `claim_from_dump_header` (DECISIVE, but abstaining on anything that is not an
    ELF core), `claim_from_banner` (WEAK, or MODERATE when anchored),
    `claim_from_btf_orientation_windows` (STRONG) and
    `claim_from_token_index_orientation_windows` (WEAK) -- so a WEAK rung already
    sits *after* a STRONG one -- and `_escalation_claims` then appends the config
    rung (STRONG) and utsname (DECISIVE) at the end. The claim that matters
    survives that correction: on a headerless capture -- every raw and LiME image
    in the corpus -- the first rung to pin an ABI at all is the WEAK/MODERATE
    banner and the strongest rungs arrive last, so reading the first speaker
    published an answer anti-correlated with strength.

    A disagreement among the strongest speakers yields None rather than a pick.
    That is the same refusal `_tie_conflict` makes for an undecidable
    architecture, but only the refusal is shared, and the earlier wording here
    overstated the parity. `_tie_conflict` builds an `ArchConflict` and hands it
    to the caller as the `decline_reason`; this path leaves no operator-facing
    trace at all. Measured: two STRONG rungs pinning opposite byte orders and
    naming no architecture yield `conflicts == ()`, `warnings() == []` and a bare
    "could not determine the target architecture". Whether that silence should
    record a conflict too is open, and deliberately not settled here -- this
    function is handed one field and returns one value, with nowhere to put a
    conflict even if it wanted one.

    "Never by position" is this function's rule and not the module's.
    `_no_winner_verdict` picks its by-name refusal with
    `max(unimplemented, key=lambda c: c.strength, default=None)`, and `max`
    returns the *first* maximal element, so two equal-strength rungs naming
    riscv64 and sparc64 decline as whichever the caller listed first (measured,
    both orders). That behaviour is pre-existing and untouched.
    """
    pinned = [(c.strength, value) for c in claims if (value := read(c)) is not None]
    if not pinned:
        return None
    top = max(strength for strength, _ in pinned)
    agreed = [value for strength, value in pinned if strength == top]
    return agreed[0] if all(value == agreed[0] for value in agreed) else None


def _pae(claims: Sequence[ArchClaim]) -> bool | None:
    """What the strongest rungs to read ``CONFIG_X86_PAE`` agreed on, or None.

    One expression rather than two, because `ArchVerdict.pae` and the
    `capability_gaps` probe in `resolve_architecture` must answer identically:
    a verdict reporting a gap the bound instance does not have, or an instance
    with a gap the verdict never published, is the same invisible disagreement
    `ArchVerdict.endianness` documents at length.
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


def _disagreements(
    winner: ArchClaim, claims: Sequence[ArchClaim]
) -> tuple[ArchConflict, ...]:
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

    `_disagreements` cannot see this: it compares the winner against *other*
    claims. A rung that names x86_64 while pinning big-endian is stating two
    incompatible things at once, and one of the two has to lose.

    Which one is settled: `ArchVerdict.endianness` and `.pointer_size` derive
    from the resolved `arch`, so the pinned BIG never reaches a caller's
    `struct.unpack`. That makes this conflict the *only* record that it was
    ever measured, which is why it is raised rather than dropped -- and why
    `needs_escalation` fires on it. The verdict still resolves; what this buys
    is that it cannot resolve *silently*.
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


def _tie_verdict(
    claims: tuple[ArchClaim, ...], winners: Sequence[ArchClaim]
) -> ArchVerdict:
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

    Probed with the config reading, not bare. `capability_gaps` already
    accepts *pae* on every architecture -- the base class declares it and
    `X86_32Arch` acts on it -- so asking without it reported a clean
    page-table walk for a PAE i386 kernel whose `paging_format` declines,
    which is the fail-open `Capability` exists to remove. The reading may come
    from a rung other than the winner; see `ArchVerdict.pae`.

    `support` is recomputed, never copied from the claim: `support` defaults to
    UNKNOWN, so trusting a rung that forgot to set it would yield a
    *resolved* verdict carrying UNKNOWN -- the conflation the four-valued
    enum exists to remove. Derived from the same `gaps` as `caveats`, so
    "partial" and "here is what is missing" can never disagree.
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


def _no_winner_verdict(
    claims: tuple[ArchClaim, ...], spoke: Sequence[ArchClaim]
) -> ArchVerdict:
    """Decline, saying as much as the rungs managed to establish.

    A named-but-unimplemented port outranks silence: "this is a riscv64
    kernel" tells an operator what to do next, where "could not determine
    architecture" does not.
    """
    unimplemented = [
        c
        for c in spoke
        if c.support is ArchSupport.UNIMPLEMENTED and c.machine is not None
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


def _unimplemented_verdict(
    claims: tuple[ArchClaim, ...], named: ArchClaim
) -> ArchVerdict:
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

    Escalation is the exception, not the rule: the expensive rung costs
    seconds against a whole-run budget of tens, and on the corpus the cheap
    rungs answer 22 of 25 images. It fires on silence, on partials that pin an
    ABI without naming an architecture, on an undecidable tie, on a
    contradiction against the winner, and -- the case laziness would otherwise
    get exactly backwards -- when the only rung that named an architecture did
    so from an unanchored guess.
    """
    speaking = verdict.speaking
    if any(c.strength is ClaimStrength.EXPLICIT for c in speaking):
        return False
    if not verdict.resolved or verdict.conflicts:
        return True
    return all(
        c.strength is ClaimStrength.WEAK
        for c in speaking
        if c.arch is verdict.arch
    )
