"""Cross-check emitted ISF types against the kernel's own VMCOREINFO note.

The note is the only artefact inside a dump that both states which kernel is
running and publishes that kernel's struct layout. BTF states neither. It
carries no release string, and blob selection ranks candidates by named-type
count (`Pipeline._execute`, `parsed_candidates.sort`), which is a size ranking
over whatever `.rodata` and the page cache happen to hold. The corpus already
contains a machine where page-cached foreign kernel metadata was real: on
`arch_6.19.10-arch1-1` the note selector rejected three notes describing
6.19.10 while the machine ran 6.19.11. A page-cached foreign
``/sys/kernel/btf/vmlinux`` on such a host would be adopted silently and
nothing downstream would notice.

So these forty-odd facts are the only available attestation of the adopted
types, and they are free: the scanner already parses them and, until this
module, exactly one consumer read them -- the `vmcoreinfo_types` leg, which
declines unless the note publishes ``SIZE(task_struct)`` and has therefore
fired on no corpus image at all.

**Reported, never raised.** A contradiction lowers confidence in a profile
without withdrawing it, following `InvariantStatus.VIOLATED` and
`_report_symbol_invariants`. That is not squeamishness: `ValidationResult.
is_valid` feeds `Vol3Loadability.document_valid`, which the vmcoreinfo-types
and donor legs gate acceptance on, so an error here would turn one false
contradiction into no profile at all rather than into a warning. The measured
false-positive rate is zero -- 279 note facts against five in-tree images,
3.10 through 6.19, x86_64 and aarch64, BTF-emitted and donor profiles, all
agreeing -- but the true-positive rate is unmeasured, because no corpus image
is known to adopt a foreign blob. A gate whose sensitivity has never been
observed does not belong in front of a path that fails by emitting nothing.

**Known blind spot, and it must be stated in any claim made from this.**
Adjacent point releases share these facts. The 6.19.10 note above agrees with
6.19.11-derived types on every checkable offset and size. This catches a blob
from a different kernel *series*; it does not catch one from the next patch
level.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.core.isf_flatten import flatten_isf_fields
from pakunoda.core.symbol_invariants import InvariantStatus

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts

#: Below this many checkable facts, a wholly-contradicting note says nothing
#: about provenance -- a two-fact note that disagrees twice is as likely to be
#: a profile omitting one struct as a blob from another kernel.
MIN_SYSTEMIC_FACTS = 8

#: The share of checked facts that must contradict before the disagreement is
#: reported as systemic. A foreign blob does not get one offset wrong; it gets
#: most of them wrong, and that shape is the only signal here that resembles
#: the hazard this module exists for.
SYSTEMIC_CONTRADICTION_FRACTION = 0.5

#: Contradictions listed individually in the metadata block. Beyond this the
#: count still stands; only the list is trimmed, so the artifact stays small
#: enough for `ground_truth_harness._is_small` to keep it in the detail column.
MAX_REPORTED_CONTRADICTIONS = 8


class LayoutFactKind(Enum):
    """Which kind of note line a finding came from."""

    SIZE = "size"
    OFFSET = "offset"


@dataclass(frozen=True)
class LayoutContradiction:
    """One published fact the emitted types disagree with."""

    kind: LayoutFactKind
    struct: str
    member: str | None
    note_value: int
    profile_value: int

    def __str__(self) -> str:
        where = (
            self.struct if self.member is None else f"{self.struct}.{self.member}"
        )
        return (
            f"{where}: the note says {self.note_value}, "
            f"the emitted types say {self.profile_value}"
        )


@dataclass(frozen=True)
class LayoutAgreement:
    """What the note and the emitted types said about each other."""

    status: InvariantStatus
    checked: int
    contradictions: tuple[LayoutContradiction, ...]
    structs_checked: int
    structs_absent: tuple[str, ...]
    fields_absent: tuple[str, ...]

    @property
    def contradicted(self) -> int:
        return len(self.contradictions)

    @property
    def agreed(self) -> int:
        """Checked facts that matched.

        Derived rather than accumulated: `check_vmcoreinfo_layout` increments
        `checked` exactly once per comparison and follows it with either an
        agreement or one appended contradiction, so a stored counter could only
        ever restate this subtraction -- or drift from it.
        """
        return self.checked - len(self.contradictions)

    @property
    def is_violated(self) -> bool:
        return self.status is InvariantStatus.VIOLATED

    @property
    def systemic(self) -> bool:
        """Whether the disagreement has the shape of a foreign type source.

        Published as a boolean and acted on by nothing. Recording it now is
        what makes a later decision to promote this check a measured one
        rather than a guess.
        """
        if self.checked < MIN_SYSTEMIC_FACTS:
            return False
        return self.contradicted >= self.checked * SYSTEMIC_CONTRADICTION_FRACTION

    def as_metadata(self) -> dict[str, Any]:
        """The record the pipeline stores, contradictions rendered as strings."""
        return {
            "status": self.status.value,
            "checked": self.checked,
            "agreed": self.agreed,
            "contradicted": self.contradicted,
            "structs_checked": self.structs_checked,
            "structs_absent": list(self.structs_absent),
            "fields_absent": list(self.fields_absent),
            "systemic": self.systemic,
            "contradictions": [
                str(c) for c in self.contradictions[:MAX_REPORTED_CONTRADICTIONS]
            ],
        }


def _is_opaque(entry: Any) -> bool:
    """Whether a `user_types` entry describes no layout at all.

    A forward-declaration tombstone is emitted as size 0 with no fields, and
    ``SIZE(page)=64`` against that is "the profile does not describe this
    struct", not "the profile contradicts the kernel". Without this one
    tombstone would manufacture a size contradiction plus every offset
    contradiction for the struct at once.
    """
    if not isinstance(entry, dict):
        return True
    fields = entry.get("fields")
    return entry.get("size") == 0 and (not isinstance(fields, dict) or not fields)


def _published_int(entry: Any, key: str) -> int | None:
    """*entry*'s *key* when it is a genuine integer, else None.

    The `bool` exclusion is the load-bearing half: `bool` is a subclass of
    `int`, so a ``"size": True`` would otherwise compare as 1 against a note
    fact and be reported as a contradiction rather than as an absent layout.
    """
    value = entry.get(key) if isinstance(entry, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def check_vmcoreinfo_layout(
    facts: VMCoreinfoFacts,
    user_types: Mapping[str, Any],
) -> LayoutAgreement:
    """Compare every checkable note fact against the emitted types.

    Members are read through `flatten_isf_fields`, never through the raw
    ``fields`` dict. That is not incidental reuse: five of the seven members a
    modern note publishes for ``struct page`` -- ``mapping``, ``lru``,
    ``_mapcount``, ``private`` and ``compound_head`` -- live inside anonymous
    unions and are absent from the raw dict, so a raw lookup reports five
    false absences on every kernel. The flattener is by construction a mirror
    of what Volatility will read, which is the question worth asking.

    Absence is silent throughout. The note names structs no profile is obliged
    to define -- the whole ``printk_ringbuffer``/``prb_*`` family is absent
    from every pre-5.10 profile, and ``atomic_long_t`` is a typedef that one
    x86_64 profile omits while its aarch64 twin carries it.
    """
    tally = _LayoutTally()
    for struct in sorted(set(facts.struct_offsets) | set(facts.struct_sizes)):
        _check_struct(facts, user_types, struct, tally)
    return tally.agreement()


@dataclass
class _LayoutTally:
    """The running totals `check_vmcoreinfo_layout` accumulates, struct by struct.

    Mutable on purpose: it is a single call's accumulator, never a value handed
    out. `agreement` freezes it into the `LayoutAgreement` that is.
    """

    checked: int = 0
    contradictions: list[LayoutContradiction] = field(default_factory=list)
    structs_absent: list[str] = field(default_factory=list)
    fields_absent: list[str] = field(default_factory=list)
    structs_checked: int = 0

    def compare(
        self,
        kind: LayoutFactKind,
        struct: str,
        member: str | None,
        note_value: int,
        profile_value: int,
    ) -> None:
        """Count one comparison, recording a contradiction when the two differ."""
        self.checked += 1
        if note_value != profile_value:
            self.contradictions.append(
                LayoutContradiction(kind, struct, member, note_value, profile_value)
            )

    def agreement(self) -> LayoutAgreement:
        """The frozen `LayoutAgreement` these totals amount to."""
        if self.checked == 0:
            status = InvariantStatus.NOT_APPLICABLE
        elif self.contradictions:
            status = InvariantStatus.VIOLATED
        else:
            status = InvariantStatus.SATISFIED
        return LayoutAgreement(
            status=status,
            checked=self.checked,
            contradictions=tuple(self.contradictions),
            structs_checked=self.structs_checked,
            structs_absent=tuple(self.structs_absent),
            fields_absent=tuple(self.fields_absent),
        )


def _check_struct(
    facts: VMCoreinfoFacts,
    user_types: Mapping[str, Any],
    struct: str,
    tally: _LayoutTally,
) -> None:
    """Check one note-named *struct*'s size and offsets into *tally*.

    Offsets are flattened only for a struct the note published `OFFSET()` lines
    for. Roughly half of the named structs reach here from `struct_sizes` alone
    -- `list_head`, `zone`, `mem_section` and the rest of the SIZE-only family
    -- and for those the flatten was built and thrown away.
    """
    entry = user_types.get(struct)
    if entry is None or _is_opaque(entry):
        tally.structs_absent.append(struct)
        return
    tally.structs_checked += 1

    note_size = facts.struct_size(struct)
    profile_size = _published_int(entry, "size")
    if note_size is not None and profile_size is not None:
        tally.compare(LayoutFactKind.SIZE, struct, None, note_size, profile_size)

    note_offsets = facts.struct_offsets.get(struct)
    if note_offsets:
        _check_offsets(user_types, struct, note_offsets, tally)


def _check_offsets(
    user_types: Mapping[str, Any],
    struct: str,
    note_offsets: Mapping[str, int],
    tally: _LayoutTally,
) -> None:
    """Check *struct*'s note-published member offsets against the flattened members."""
    members = flatten_isf_fields(user_types, struct)
    for member, note_offset in sorted(note_offsets.items()):
        profile_offset = _published_int(members.get(member), "offset")
        if profile_offset is None:
            tally.fields_absent.append(f"{struct}.{member}")
            continue
        tally.compare(LayoutFactKind.OFFSET, struct, member, note_offset, profile_offset)
