"""Shared synthetic base type constants and builder for research adapters.

Both ResearchTypeTable and ISFTypeTable need the same synthetic scaffolding
types at fixed IDs so the two adapters stay in sync: six base types
(void, pointer, unsigned int/short/char/long) at IDs 0-5, and a real
``struct list_head`` at IDs 6-7.  User-defined types start at
`_FIRST_USER_TYPE_ID`.

`BTFTypeTable.__getitem__` indexes `self.types` by position, so a type's ID
must equal its index in the list this module returns.  Every ID below is
therefore also a list position, and callers must append user types in ID
order starting at `_FIRST_USER_TYPE_ID`.
"""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType

# Synthetic base type IDs (0-5).
_BASE_VOID_ID = 0
_BASE_PTR_ID = 1
_BASE_UINT_ID = 2
_BASE_USHORT_ID = 3
_BASE_UCHAR_ID = 4
_BASE_ULONG_ID = 5

# Synthetic `struct list_head` (6) and `struct list_head *` (7).
_LIST_HEAD_ID = 6
_LIST_HEAD_PTR_ID = 7

# User-defined struct/union types start here.
_FIRST_USER_TYPE_ID = 8

#: ``sizeof(struct list_head)`` on any LP64 kernel: two pointers, 8 bytes each.
#: Both architectures this project supports (x86-64, ARM64) are LP64, and the
#: definition in ``include/linux/types.h`` has been
#: ``struct list_head { struct list_head *next, *prev; };`` unchanged since the
#: 2.1 series.
_LIST_HEAD_SIZE = 16

#: Synthetic aggregate IDs an adapter injected rather than recovered.
#: `ResearchTypeTable.structs` subtracts these so "how many types did
#: structural analysis find?" keeps answering that question and not
#: "...plus the scaffolding".
_SYNTHETIC_AGGREGATE_IDS = frozenset({_LIST_HEAD_ID})


def build_synthetic_bases() -> list[BTFType]:
    """Create the fixed synthetic types at IDs 0-7.

    The last two are a genuine ``struct list_head`` and a pointer to it.
    They are deliberately *not* the same kind of invention this project
    refuses elsewhere.  Fabricating, say, a `task_struct` layout would assert
    field offsets the tool never observed in the dump, and would be wrong on
    the next kernel build.  ``struct list_head`` is the opposite case: its
    layout is fixed by the C definition, identical on every kernel version and
    on both supported architectures, and derivable without looking at the
    image at all.  Asserting it is strictly more correct than the alternative
    it replaces, which was to type a recovered ``list_head`` field as a bare
    8-byte ``void *`` -- that handed Volatility a ``next`` with no ``prev``,
    so any backwards list walk read the wrong word, and it understated the
    field's extent by half, since 16 bytes of the enclosing struct are
    consumed where the type claimed 8.

    The two members point at `_LIST_HEAD_ID` through `_LIST_HEAD_PTR_ID`,
    i.e. at the struct that contains them.  That is a forward reference from
    ID 6 to ID 7 within this very list, and it resolves because
    `BTFTypeTable` is the project's type-ID DAG: the whole list is
    constructed before the table wraps it, and `resolve_type` /
    `_make_type_descriptor` chase IDs lazily and by name, never by
    dereferencing during construction.
    """
    return _synthetic_scalar_bases() + _synthetic_list_head_types()


def _synthetic_scalar_bases() -> list[BTFType]:
    """The void, void-pointer and unsigned-integer scaffolding at IDs 0-5."""
    return [
        BTFType(id=_BASE_VOID_ID, kind=BTFKind.VOID, name=""),
        BTFType(
            id=_BASE_PTR_ID,
            kind=BTFKind.PTR,
            name="",
            type_id=_BASE_VOID_ID,
            size=8,
        ),
        _synthetic_unsigned_int(_BASE_UINT_ID, "unsigned int", 4),
        _synthetic_unsigned_int(_BASE_USHORT_ID, "unsigned short", 2),
        _synthetic_unsigned_int(_BASE_UCHAR_ID, "unsigned char", 1),
        _synthetic_unsigned_int(_BASE_ULONG_ID, "unsigned long", 8),
    ]


def _synthetic_unsigned_int(type_id: int, name: str, size: int) -> BTFType:
    """An unsigned BTF INT of *size* bytes (encoding 0, ``size * 8`` bits)."""
    return BTFType(
        id=type_id,
        kind=BTFKind.INT,
        name=name,
        size=size,
        encoding=0,
        bits=size * 8,
    )


def _synthetic_list_head_types() -> list[BTFType]:
    """``struct list_head`` (ID 6) and the pointer to it (ID 7)."""
    return [
        BTFType(
            id=_LIST_HEAD_ID,
            kind=BTFKind.STRUCT,
            name="list_head",
            size=_LIST_HEAD_SIZE,
            members=[
                BTFMember(name="next", type_id=_LIST_HEAD_PTR_ID, bit_offset=0),
                BTFMember(name="prev", type_id=_LIST_HEAD_PTR_ID, bit_offset=64),
            ],
        ),
        BTFType(
            id=_LIST_HEAD_PTR_ID,
            kind=BTFKind.PTR,
            name="",
            type_id=_LIST_HEAD_ID,
            size=8,
        ),
    ]
