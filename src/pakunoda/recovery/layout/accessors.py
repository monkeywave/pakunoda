"""Leg B of the layout recovery: member offsets read off named kernel functions.

``__set_task_comm`` writes ``task_struct.comm`` and nothing in the dump says
so -- but on every BTF kernel it was mined from, the accessor model knows
which of its accesses was ``comm``. This leg decodes each function the model
names out of the dump (`FieldBodies`), aligns the accesses against the
function's variants (`accessor_align`), and turns the accepted alignments
into votes per member.

Variants are tried nearest kernel release first and the first accepted one
wins: release distance selects, it does not break ties between scores. A
function contributes at most one offset per member, and none for a member
its own alignment places twice (internal dissent).

A member is claimed (`LayoutTier.CODE`) when two or more functions vote the
same offset and none votes another. A member only one function votes for is
never claimed: the 2026-10-19 leave-one-kernel-out run found 11 lone-function
claims off by one neighbouring slot, while every two-function claim was exact.
Anchor corroboration of the lone function's alignment is reported in its
refusal as information only. Every other outcome is a refusal that names the
functions and offsets involved; nothing is averaged or preferred.

The whole leg declines, with one refusal and no records, when the model has
nothing for the architecture or kallsyms bounds no kernel text.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.recovery.layout.accessor_align import (
    MIN_SCORE,
    MIN_TAU,
    Alignment,
    align_sorted,
    observed_from,
    sort_observed,
    votes,
)
from pakunoda.recovery.layout.bodies import NO_TEXT_BOUNDS_REFUSAL, text_bounds
from pakunoda.recovery.layout.rules import INSTANCE_STRUCTS

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.recovery.accessor_model import AccessorLabel, AccessorModel, AccessorVariant
    from pakunoda.recovery.layout.accessor_align import Observed
    from pakunoda.recovery.layout.bodies import FieldBodies

__all__ = [
    "SOURCE",
    "CodeFunctionRecord",
    "CodeLegResult",
    "recover_code_layout",
]

SOURCE = "code"

#: Whole-leg declines.
NO_MODEL_REFUSAL = "code leg: the accessor model has no functions for {arch}"
#: The one wording for "kallsyms bounds no text", shared with the layout leg.
NO_TEXT_REFUSAL = NO_TEXT_BOUNDS_REFUSAL

#: Per-member refusals, `str.format` templates.
DISAGREE_REFUSAL = "{member}: functions disagree ({where})"
SINGLE_REFUSAL = (
    "{member}: one function ({name}) -- two independent functions are required ({corroboration})"
)
ANCHORS_CORROBORATE = "anchors corroborate {count} other members"
NO_ANCHOR_CORROBORATION = "no anchor corroboration"
NEGATIVE_REFUSAL = "{member}: {name} votes a negative offset ({offset})"
DISSENT_REFUSAL = "{member}: every vote withdrawn for internal dissent ({names})"

#: Per-function record reasons.
BELOW_REASON = "best alignment score {score:.2f}, tau {tau:.2f} (needs {min_score}, {min_tau})"
NO_VARIANT_REASON = "the model has no variant of {name} for {arch}"
ABSENT_REASON = "mined as absent on {release} and not in kallsyms"

#: Fewest anchor-pinned members a lone function's alignment must reproduce for
#: its refusal to report anchor corroboration (information only, never a claim).
MIN_CORROBORATING_ANCHORS = 2

Member = tuple[str, str]


@dataclass(frozen=True)
class CodeFunctionRecord:
    """What became of one model function: ``absent``, ``unreadable``, ``no_model``,
    ``below_threshold`` or ``aligned``, with the alignment's numbers when there was one."""

    name: str
    status: str
    score: float | None
    tau: float | None
    variant_release: str | None
    reason: str | None


@dataclass(frozen=True)
class CodeLegResult:
    """The leg's claims, its refusals, and one record per model function, in model order."""

    claims: tuple[LayoutClaim, ...]
    refusals: tuple[str, ...]
    functions: tuple[CodeFunctionRecord, ...]


@dataclass(frozen=True)
class _Context:
    bodies: FieldBodies
    arch: str
    kernel_version: str | None
    model: AccessorModel
    statics: Mapping[str, int]
    function_vas: Mapping[str, int]
    symbols: Mapping[str, int]


@dataclass(frozen=True)
class _Accepted:
    """One function's winning alignment, with the release it is reported under."""

    name: str
    alignment: Alignment
    release: str


@dataclass(frozen=True)
class _Witness:
    """One function's vote for one member and the pairs it rests on."""

    accepted: _Accepted
    offset: int
    pairs: tuple[tuple[Observed, AccessorLabel], ...]


def recover_code_layout(
    *,
    bodies: FieldBodies,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kernel_version: str | None,
    model: AccessorModel,
    anchors: Mapping[tuple[str, str], int],
) -> CodeLegResult:
    """Every member offset the model's functions agree on, and every refusal.

    ``symbols`` is the runtime kallsyms table, ``kernel_version`` the
    release the variants are ranked against (file order when None), and
    ``anchors`` the static-anchor leg's ``(struct, member) -> offset``
    pins, reported in a lone function's refusal; since the 2026-10-19 LOKO run a
    lone function never claims, because 11 of its claims were off by one slot
    while every two-function claim was exact.
    """
    decline = _leg_decline(model, arch.name, symbols)
    if decline is not None:
        return CodeLegResult((), (decline,), ())
    names = model.function_names(arch.name)
    context = _Context(
        bodies,
        arch.name,
        kernel_version,
        model,
        _named_addresses(symbols, tuple(INSTANCE_STRUCTS)),
        _named_addresses(symbols, names),
        symbols,
    )
    solved = [_solve_function(context, name) for name in names]
    accepted = [hit for _, hit in solved if hit is not None]
    claims, refusals = _tally(accepted, anchors, context.function_vas)
    return CodeLegResult(claims, refusals, tuple(record for record, _ in solved))


def _leg_decline(model: AccessorModel, arch: str, symbols: Mapping[str, int]) -> str | None:
    if not model.has_arch(arch):
        return NO_MODEL_REFUSAL.format(arch=arch)
    if text_bounds(symbols) is None:
        return NO_TEXT_REFUSAL
    return None


def _named_addresses(symbols: Mapping[str, int], names: Iterable[str]) -> dict[str, int]:
    """``name -> VA`` for each of *names* kallsyms carries; the leg's one keyed read."""
    return {name: symbols[name] for name in names if name in symbols}


# --------------------------------------------------------------------------
# per function: read, align variants in release order, record
# --------------------------------------------------------------------------
def _solve_function(
    context: _Context,
    name: str,
) -> tuple[CodeFunctionRecord, _Accepted | None]:
    variants = context.model.variants_for(name, context.arch, context.kernel_version)
    if not variants:
        reason = NO_VARIANT_REASON.format(name=name, arch=context.arch)
        return CodeFunctionRecord(name, "no_model", None, None, None, reason), None
    decoded = context.bodies.by_name(name)
    if decoded is None:
        return _missing_record(context, name), None
    observed = sort_observed(observed_from(decoded, context.statics))
    attempts = [(align_sorted(observed, v.ordered_labels), v) for v in variants]
    for alignment, variant in attempts:
        if alignment.accepted:
            hit = _Accepted(name, alignment, _reported_release(variant, context.kernel_version))
            return _record(name, "aligned", alignment, hit.release, None), hit
    return _below_record(name, attempts, context.kernel_version), None


def _missing_record(context: _Context, name: str) -> CodeFunctionRecord:
    """``absent`` when the model mined it absent here and kallsyms lacks it, else ``unreadable``."""
    release = context.kernel_version
    mined_absent = context.model.absent_in(name, context.arch, release)
    if mined_absent and name not in context.symbols:
        reason = ABSENT_REASON.format(release=release)
        return CodeFunctionRecord(name, "absent", None, None, None, reason)
    reason = context.bodies.refusal(name) or f"{name}: no body"
    return CodeFunctionRecord(name, "unreadable", None, None, None, reason)


def _below_record(
    name: str,
    attempts: list[tuple[Alignment, AccessorVariant]],
    release: str | None,
) -> CodeFunctionRecord:
    """The record of a function no variant aligned; the best attempt's numbers are kept."""
    alignment, variant = max(attempts, key=lambda a: (a[0].score, a[0].tau))
    reason = BELOW_REASON.format(
        score=alignment.score,
        tau=alignment.tau,
        min_score=MIN_SCORE,
        min_tau=MIN_TAU,
    )
    return _record(
        name,
        "below_threshold",
        alignment,
        _reported_release(variant, release),
        reason,
    )


def _record(
    name: str,
    status: str,
    alignment: Alignment,
    release: str,
    reason: str | None,
) -> CodeFunctionRecord:
    return CodeFunctionRecord(name, status, alignment.score, alignment.tau, release, reason)


def _reported_release(variant: AccessorVariant, release: str | None) -> str:
    """The variant's release nearest *release*; its first release when there is none."""
    if release is None:
        return variant.releases[0] if variant.releases else ""
    return variant.nearest_release(release)[0]


# --------------------------------------------------------------------------
# across functions: gather witnesses per member, decide
# --------------------------------------------------------------------------
def _tally(
    accepted: list[_Accepted],
    anchors: Mapping[Member, int],
    function_vas: Mapping[str, int],
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
    witnesses, dissenters = _gather(accepted)
    claims: list[LayoutClaim] = []
    refusals: list[str] = []
    for member, found in witnesses.items():
        claim, refusal = _decide(member, found, anchors, function_vas)
        claims += [claim] if claim is not None else []
        refusals += [refusal] if refusal is not None else []
    for member, names in dissenters.items():
        if member not in witnesses:
            refusals.append(DISSENT_REFUSAL.format(member=_spell(member), names=", ".join(names)))
    return tuple(claims), tuple(refusals)


def _gather(
    accepted: list[_Accepted],
) -> tuple[dict[Member, list[_Witness]], dict[Member, list[str]]]:
    """Witnesses per member in first-seen order, and the functions that dissented on each."""
    witnesses: dict[Member, list[_Witness]] = {}
    dissenters: dict[Member, list[str]] = {}
    for hit in accepted:
        ballot = votes(hit.alignment)
        for member in sorted(ballot.dissent):
            dissenters.setdefault(member, []).append(hit.name)
        for member, offset in ballot.offsets.items():
            witness = _witness(hit, member, offset)
            witnesses.setdefault(member, []).append(witness)
    return witnesses, dissenters


def _witness(hit: _Accepted, member: Member, offset: int) -> _Witness:
    pairs = tuple(
        (o, label) for o, label in hit.alignment.pairs if (label.struct, label.member) == member
    )
    return _Witness(hit, offset, pairs)


def _decide(
    member: Member,
    found: list[_Witness],
    anchors: Mapping[Member, int],
    function_vas: Mapping[str, int],
) -> tuple[LayoutClaim | None, str | None]:
    """A claim for *member*, or the refusal that says why there is none."""
    spelled = _spell(member)
    if len({w.offset for w in found}) > 1:
        where = ", ".join(
            f"{w.accepted.name}@{w.offset:#x}" for w in sorted(found, key=lambda w: w.offset)
        )
        return None, DISAGREE_REFUSAL.format(member=spelled, where=where)
    first = found[0]
    if first.offset < 0:
        return None, NEGATIVE_REFUSAL.format(
            member=spelled,
            name=first.accepted.name,
            offset=first.offset,
        )
    if len(found) == 1:
        return None, SINGLE_REFUSAL.format(
            member=spelled,
            name=first.accepted.name,
            corroboration=_corroboration(member, first, anchors),
        )
    return _claim(member, found, function_vas), None


def _corroboration(member: Member, witness: _Witness, anchors: Mapping[Member, int]) -> str:
    """How many other members the witness's own alignment places where the anchors pin them."""
    offsets = votes(witness.accepted.alignment).offsets
    count = sum(1 for other, at in offsets.items() if other != member and anchors.get(other) == at)
    if count < MIN_CORROBORATING_ANCHORS:
        return NO_ANCHOR_CORROBORATION
    return ANCHORS_CORROBORATE.format(count=count)


def _claim(
    member: Member,
    found: list[_Witness],
    function_vas: Mapping[str, int],
) -> LayoutClaim:
    evidence = tuple(line for w in found for line in _evidence(w, function_vas))
    mwidth = found[0].pairs[0][1].mwidth
    return LayoutClaim(
        member[0],
        member[1],
        found[0].offset,
        mwidth,
        LayoutTier.CODE,
        SOURCE,
        evidence=evidence,
        witnesses=len(found),
    )


def _evidence(witness: _Witness, function_vas: Mapping[str, int]) -> tuple[str, ...]:
    """One replayable line per pair: ``name@+off: kind [base+disp] (model: ...)``.

    The instruction offset is relative to the function's kallsyms address;
    a function kallsyms does not name keeps its absolute instruction VA.
    """
    hit = witness.accepted
    start = function_vas.get(hit.name, 0)
    return tuple(
        f"{hit.name}@+{o.insn_va - start:#x}: {o.kind} [{o.base}+{o.disp:#x}] "
        f"(model: {label.struct}.{label.member}, {hit.release}, "
        f"score {hit.alignment.score:.2f})"
        for o, label in witness.pairs
    )


def _spell(member: Member) -> str:
    return f"{member[0]}.{member[1]}"
