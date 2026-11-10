"""Cross-check emitted ISF types against the kernel's own VMCOREINFO note.

The note is the only artefact inside a dump that both states which kernel is
running and publishes that kernel's struct layout. BTF carries no release
string, and BTF candidates are ranked by named-struct count
(`pipeline_stages.btf.rank_btf_candidates`), so a page-cached foreign
``/sys/kernel/btf/vmlinux`` could be adopted silently. The note's forty-odd
``SIZE()``/``OFFSET()`` facts are the available attestation of the adopted types.

Contradictions are reported, never raised, following `InvariantStatus.VIOLATED`
and `generators.isf_validator._report_symbol_invariants`. `ValidationResult.
is_valid` feeds `Vol3Loadability.document_valid`, which some legs gate
acceptance on, so an error here would turn one false contradiction into no
profile at all; and the check's sensitivity to a genuinely foreign blob has
never been observed.

Blind spot: adjacent point releases share these facts, so this catches types
from a different kernel *series*, not from the next patch level.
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
        where = self.struct if self.member is None else f"{self.struct}.{self.member}"
        return (
            f"{where}: the note says {self.note_value}, the emitted types say {self.profile_value}"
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
        """Checked facts that matched: every comparison either agrees or
        appends exactly one contradiction."""
        return self.checked - len(self.contradictions)

    @property
    def is_violated(self) -> bool:
        return self.status is InvariantStatus.VIOLATED

    @property
    def systemic(self) -> bool:
        """Whether the disagreement has the shape of a foreign type source.

        Published as a boolean; nothing acts on it.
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
            "contradictions": [str(c) for c in self.contradictions[:MAX_REPORTED_CONTRADICTIONS]],
        }


def _is_opaque(entry: Any) -> bool:
    """Whether a `user_types` entry describes no layout at all.

    A forward-declaration tombstone (size 0, no fields) means the profile does
    not describe the struct, not that it contradicts the kernel.
    """
    if not isinstance(entry, dict):
        return True
    fields = entry.get("fields")
    return entry.get("size") == 0 and (not isinstance(fields, dict) or not fields)


def _published_int(entry: Any, key: str) -> int | None:
    """*entry*'s *key* when it is a genuine integer, else None.

    `bool` is excluded: it subclasses `int`, so ``"size": True`` would compare
    as 1 instead of counting as an absent layout.
    """
    value = entry.get(key) if isinstance(entry, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def check_vmcoreinfo_layout(
    facts: VMCoreinfoFacts,
    user_types: Mapping[str, Any],
) -> LayoutAgreement:
    """Compare every checkable note fact against the emitted types.

    Members are read through `flatten_isf_fields`, because most ``struct page``
    members the note publishes live inside anonymous unions. Absence is
    silent: the note names structs no profile is obliged to define.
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

    The struct is flattened only when the note published ``OFFSET()`` lines for
    it; many structs (``list_head``, ``zone``, ...) are named by ``SIZE()`` only.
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
