"""Tests for the vmcoreinfo layout cross-check.

The note is the only artefact in a dump that states which kernel is running
*and* publishes that kernel's struct layout, and until this check existed its
``OFFSET()``/``SIZE()`` lines were parsed on 17 of 26 corpus images and read by
nothing that fires. What is pinned here is the classification, because every
way this check can be wrong is a way of turning a correct profile into a
reported contradiction.

The numbers are taken from a real note --
``vol3-sweep-20260831-150823/linux.vmcoreinfo.VMCoreInfo.out``, Debian
6.12.48 -- so the fixtures are measurements rather than inventions.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

from pakunoda.core.symbol_invariants import InvariantStatus
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.core.vmcoreinfo_layout import (
    MAX_REPORTED_CONTRADICTIONS,
    MIN_SYSTEMIC_FACTS,
    LayoutFactKind,
    check_vmcoreinfo_layout,
)


def _facts(
    *,
    offsets: dict[str, dict[str, int]] | None = None,
    sizes: dict[str, int] | None = None,
) -> VMCoreinfoFacts:
    return VMCoreinfoFacts(
        osrelease="6.12.48+deb13-amd64",
        kernel_offset=0,
        symbols=MappingProxyType({}),
        numbers=MappingProxyType({}),
        page_size=4096,
        cross_validated=True,
        compared_symbols=(),
        struct_offsets=MappingProxyType(
            {k: MappingProxyType(dict(v)) for k, v in (offsets or {}).items()}
        ),
        struct_sizes=MappingProxyType(dict(sizes or {})),
    )


def _struct(size: int, fields: dict[str, int]) -> dict[str, Any]:
    return {
        "kind": "struct",
        "size": size,
        "fields": {
            name: {"offset": offset, "type": {"kind": "base", "name": "long"}}
            for name, offset in fields.items()
        },
    }


#: The note's own `list_head`, which every profile in the corpus matches.
_LIST_HEAD_NOTE = {"offsets": {"list_head": {"next": 0, "prev": 8}},
                   "sizes": {"list_head": 16}}
_LIST_HEAD_TYPES = {"list_head": _struct(16, {"next": 0, "prev": 8})}


class TestAgreement:
    def test_a_matching_profile_is_satisfied(self) -> None:
        result = check_vmcoreinfo_layout(
            _facts(**_LIST_HEAD_NOTE), _LIST_HEAD_TYPES
        )

        assert result.status is InvariantStatus.SATISFIED
        assert (result.checked, result.agreed, result.contradicted) == (3, 3, 0)
        assert result.structs_checked == 1
        assert result.systemic is False

    def test_the_metadata_block_is_well_formed(self) -> None:
        block = check_vmcoreinfo_layout(
            _facts(**_LIST_HEAD_NOTE), _LIST_HEAD_TYPES
        ).as_metadata()

        assert block["status"] == "satisfied"
        assert block["checked"] == 3
        assert block["contradictions"] == []
        assert block["structs_absent"] == []


class TestContradiction:
    def test_a_wrong_offset_is_reported(self) -> None:
        types = {"list_head": _struct(16, {"next": 0, "prev": 16})}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.status is InvariantStatus.VIOLATED
        assert result.contradicted == 1
        found = result.contradictions[0]
        assert found.kind is LayoutFactKind.OFFSET
        assert (found.struct, found.member) == ("list_head", "prev")
        assert (found.note_value, found.profile_value) == (8, 16)
        assert "8" in str(found) and "16" in str(found)

    def test_a_wrong_size_is_reported(self) -> None:
        types = {"list_head": _struct(24, {"next": 0, "prev": 8})}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.contradicted == 1
        assert result.contradictions[0].kind is LayoutFactKind.SIZE
        assert result.contradictions[0].member is None
        # The two offsets still agree, so the profile is not condemned wholesale.
        assert result.agreed == 2


class TestAbsenceIsSilent:
    """The note names structs no profile is obliged to define."""

    def test_an_absent_struct_is_counted_not_charged(self) -> None:
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), {})

        assert result.status is InvariantStatus.NOT_APPLICABLE
        assert result.checked == 0
        assert result.structs_absent == ("list_head",)
        assert result.contradictions == ()

    def test_an_absent_field_is_counted_not_charged(self) -> None:
        types = {"list_head": _struct(16, {"next": 0})}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.status is InvariantStatus.SATISFIED
        assert result.fields_absent == ("list_head.prev",)
        assert result.checked == 2

    def test_a_forward_declaration_tombstone_is_absence_not_contradiction(
        self,
    ) -> None:
        """One tombstone must not manufacture a whole struct's worth of findings.

        A size-0, field-less entry is how a forward declaration is emitted.
        Read as a layout it contradicts the note's size *and* every offset at
        once, which is the single largest false-positive available here.
        """
        types = {"list_head": {"kind": "struct", "size": 0, "fields": {}}}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.contradictions == ()
        assert result.structs_absent == ("list_head",)

    def test_an_empty_note_yields_a_well_formed_nothing(self) -> None:
        result = check_vmcoreinfo_layout(_facts(), _LIST_HEAD_TYPES)

        assert result.status is InvariantStatus.NOT_APPLICABLE
        assert result.as_metadata()["checked"] == 0


class TestAnonymousMembers:
    """The five `struct page` facts that are not top-level fields.

    Measured against a real ISF: of the seven members a modern note publishes
    for `page`, only `flags` and `_refcount` sit in the raw `fields` dict.
    `mapping`, `lru`, `_mapcount`, `private` and `compound_head` live inside
    two anonymous unions. Read raw, that is five false absences on every
    kernel; hoisted the way Volatility hoists them, the arithmetic is exact.
    """

    def _page_types(self) -> dict[str, Any]:
        return {
            "page": {
                "kind": "struct",
                "size": 64,
                "fields": {
                    "flags": {"offset": 0, "type": {"kind": "base", "name": "long"}},
                    "unnamed_field_0": {
                        "offset": 8,
                        "anonymous": True,
                        "type": {"kind": "union", "name": "unnamed_aaa"},
                    },
                    "_refcount": {
                        "offset": 52,
                        "type": {"kind": "struct", "name": "atomic_t"},
                    },
                },
            },
            "unnamed_aaa": {
                "kind": "union",
                "size": 40,
                "fields": {
                    "lru": {"offset": 0, "type": {"kind": "base", "name": "long"}},
                    "mapping": {
                        "offset": 16, "type": {"kind": "base", "name": "long"}
                    },
                },
            },
        }

    def test_a_member_inside_an_anonymous_union_is_found(self) -> None:
        note = _facts(
            offsets={"page": {"flags": 0, "lru": 8, "mapping": 24}},
            sizes={"page": 64},
        )
        result = check_vmcoreinfo_layout(note, self._page_types())

        assert result.status is InvariantStatus.SATISFIED
        assert result.checked == 4
        assert result.fields_absent == ()

    def test_the_parent_offset_is_added_not_ignored(self) -> None:
        """`mapping` is at 16 inside a union that starts at 8, so 24 is right.

        A flattener that forgot the parent offset would call the note's 24 a
        contradiction of 16 -- the same shape a genuinely foreign profile
        produces, which is why this is pinned rather than assumed.
        """
        note = _facts(offsets={"page": {"mapping": 16}})
        result = check_vmcoreinfo_layout(note, self._page_types())

        assert result.contradicted == 1
        assert result.contradictions[0].profile_value == 24


def _note_and_types(
    facts_count: int, wrong: int
) -> tuple[VMCoreinfoFacts, dict[str, Any]]:
    """A note of *facts_count* offsets, the first *wrong* of which disagree."""
    note_fields = {f"f{i}": i * 8 for i in range(facts_count)}
    profile_fields = {
        name: (offset + 4 if i < wrong else offset)
        for i, (name, offset) in enumerate(note_fields.items())
    }
    return (
        _facts(offsets={"s": note_fields}),
        {"s": _struct(1024, profile_fields)},
    )


class TestSystemic:
    """The shape a foreign type source makes, published but not acted on."""

    def test_a_majority_of_contradictions_is_systemic(self) -> None:
        note, types = _note_and_types(MIN_SYSTEMIC_FACTS, MIN_SYSTEMIC_FACTS // 2)
        assert check_vmcoreinfo_layout(note, types).systemic is True

    def test_a_minority_is_not(self) -> None:
        note, types = _note_and_types(
            MIN_SYSTEMIC_FACTS, MIN_SYSTEMIC_FACTS // 2 - 1
        )
        assert check_vmcoreinfo_layout(note, types).systemic is False

    def test_a_tiny_note_is_never_systemic_however_wrong(self) -> None:
        """Two facts disagreeing twice says nothing about provenance."""
        note, types = _note_and_types(
            MIN_SYSTEMIC_FACTS - 2, MIN_SYSTEMIC_FACTS - 2
        )
        result = check_vmcoreinfo_layout(note, types)

        assert result.contradicted == result.checked
        assert result.systemic is False


class TestReportingCap:
    def test_the_list_is_capped_and_the_count_is_not(self) -> None:
        note, types = _note_and_types(20, 20)
        result = check_vmcoreinfo_layout(note, types)

        assert result.contradicted == 20
        assert (
            len(result.as_metadata()["contradictions"])
            == MAX_REPORTED_CONTRADICTIONS
        )


class TestMalformedDocumentTolerance:
    """A value nobody measured is dropped, never defaulted into a verdict."""

    def test_a_non_dict_entry_is_absent(self) -> None:
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), {"list_head": "x"})
        assert result.structs_absent == ("list_head",)

    def test_a_malformed_offset_is_read_the_way_volatility_reads_it(self) -> None:
        """Not dropped -- normalised to 0, because that is what will be loaded.

        `flatten_isf_fields` defaults a non-integer offset to 0 exactly as
        Volatility's `_reduce_fields` does. The check inherits that on purpose:
        its question is what Volatility will read out of this profile, so a
        verdict computed against some stricter reading would describe a
        profile nobody is going to load.
        """
        types = {
            "list_head": {
                "kind": "struct",
                "size": 16,
                "fields": {
                    "next": {"offset": "bogus", "type": {"kind": "base"}},
                    "prev": {"offset": 8, "type": {"kind": "base"}},
                },
            }
        }
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        # The note says `next` is at 0 and Volatility will read 0, so they agree.
        assert result.contradictions == ()
        assert result.checked == 3

    def test_a_field_the_profile_omits_entirely_is_absent(self) -> None:
        types = {"list_head": _struct(16, {"prev": 8})}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.fields_absent == ("list_head.next",)
        assert result.contradictions == ()

    def test_a_non_integer_size_is_not_compared(self) -> None:
        types = {"list_head": {"kind": "struct", "size": "16", "fields": {
            "next": {"offset": 0}, "prev": {"offset": 8}}}}
        result = check_vmcoreinfo_layout(_facts(**_LIST_HEAD_NOTE), types)

        assert result.contradictions == ()
        assert result.checked == 2
