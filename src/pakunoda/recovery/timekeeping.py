"""Recover the core timekeeper (``tk_core`` / ``timekeeper_data``) from code, data and identities.

``kernel/time/timekeeping.c`` keeps the clock state in one file-static object:
an anonymous ``static struct { seqcount_raw_spinlock_t seq; struct timekeeper
timekeeper; } tk_core ____cacheline_aligned`` up to 6.12, a ``static struct
tk_data tk_core`` from 6.13, and from 6.17 the element ``TIMEKEEPER_CORE`` of
``static struct tk_data timekeeper_data[TIMEKEEPERS_MAX]`` (``tk_core`` is then
a ``#define``). With ``CONFIG_KALLSYMS_ALL=n`` none of these is named, and the
same layout is repeated by ``shadow_timekeeper`` and by the aux timekeepers, so
no structure scan can tell the copies apart. Three independent routes decide
instead, in the runtime frame throughout:

* **Route 1, field-semantic getters.** Each exported getter reads a fixed set
  of named fields (``ktime_get_real_seconds`` reads ``xtime_sec`` and nothing
  else). A getter votes for a base ``B`` only if every one of its fields is a
  LOAD of exactly the field's BTF width at the same ``B``, and every absolute
  access it makes into ``[B, B + sizeof(container))`` is a load inside one
  leaf. Two votes for one ``B`` answer; votes for two ``B`` refuse.
* **Route 2, the ``offsets[]`` relocation.** ``static ktime_t *offsets[]``
  holds ``&tk_core.timekeeper.offs_{real,boot,tai}`` at the ``tk_offsets``
  indices -- data written by the linker and relocated by KASLR, independent of
  any instruction. The getters that index it nominate its address; exactly one
  nominated address may hold the triple. Only when no getter nominates any
  address does a needle search of a caller-supplied data window stand in.
* **Route 3, exact identities.** The writers keep fields in exact algebraic
  relations (``offs_real == -wall_to_monotonic``, ``tkr_mono.base`` from
  ``xtime_sec`` and ``wall_to_monotonic`` ...). Each identity is checked only
  where BTF has its fields; any failure refuses.

Publication requires Route 1 (two or more votes) *and* Route 2 on one ``B`` and
Route 3 at it; one of Routes 1 and 2 plus Route 3 is withheld, not published.

Every offset comes from BTF; nothing here knows an architecture or a dump
format. Code, memory and the executable-address test are injected.
"""

from __future__ import annotations

import datetime
import struct
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Protocol, cast

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction
from pakunoda.core import constants
from pakunoda.init_task import btf_member_path_type, btf_named_container, is_anonymous_member
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery._reads import hex_list, is_printable_text, read_c_string
from pakunoda.recovery.code_anchored import XrefRecipe, decode_whole, nominate

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition, Endianness
    from pakunoda.core.taint_flags import ByteOrder
    from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
    from pakunoda.recovery.code_anchored import Decode, ReadFunction


#: The 6.13+ named container; before that the container is anonymous.
TK_DATA_STRUCT = constants.TK_DATA_STRUCT
#: The members of the anonymous pre-6.13 container, exactly.
_ANONYMOUS_CONTAINER_MEMBERS = frozenset({"seq", "timekeeper"})
_TK_OFFSETS_ENUM = "tk_offsets"
#: ``enum tk_offsets`` constants, by the offset field each index points at.
_OFFSETS_CONSTANTS = (
    ("offs_real", "TK_OFFS_REAL"),
    ("offs_boot", "TK_OFFS_BOOT"),
    ("offs_tai", "TK_OFFS_TAI"),
)
CORE_SYMBOL = constants.TK_CORE_SYMBOL
#: Present from 6.17, when ``tk_core`` became ``timekeeper_data[TIMEKEEPER_CORE]``.
ARRAY_SYMBOL = constants.TIMEKEEPER_DATA_SYMBOL
#: ``seqcount_raw_spinlock_t`` wraps a ``seqcount_t`` since v5.10; before, ``seq`` is one.
_SEQ_PATHS = ("seq.seqcount.sequence", "seq.sequence")
#: The canonical name the sequence word is filed under in `TimekeeperLayout.fields`.
SEQ_FIELD = "seq"

_NSEC_PER_SEC = 1_000_000_000
_U64 = (1 << 64) - 1
_U32 = (1 << 32) - 1
#: Longest clocksource name read (``arch_sys_counter`` is 16 characters).
_CLOCKSOURCE_NAME_MAX = 64
#: Recursion bound for the leaf flattener; BTF is untrusted input.
_MAX_FLATTEN_DEPTH = 16
#: Distinct getters that must vote for one base before Route 1 may publish.
_ROUTE_ONE_QUORUM = 2
#: The ``tk_read_base`` members identity g requires both readers to share.
_TWIN_MEMBERS = ("clock", "mask", "shift", "cycle_last")

_SCALAR_KINDS = frozenset({BTFKind.INT, BTFKind.ENUM, BTFKind.ENUM64, BTFKind.FLOAT})
_CONTAINER_KINDS = frozenset({BTFKind.STRUCT, BTFKind.UNION})


def _field_alternatives() -> dict[str, tuple[str, ...]]:
    """Canonical field name -> its ``struct timekeeper`` paths across versions.

    ``tkr`` became ``tkr_mono`` (v4.0) and ``base_mono`` became ``base``
    (v4.10); ``tkr_raw`` has no older spelling.
    """
    mono = ("clock", "mask", "cycle_last", "mult", "shift", "xtime_nsec")
    raw = ("clock", "mask", "cycle_last", "mult", "shift", "base")
    plain = (
        "xtime_sec",
        "ktime_sec",
        "wall_to_monotonic.tv_sec",
        "wall_to_monotonic.tv_nsec",
        "offs_real",
        "offs_boot",
        "offs_tai",
        "tai_offset",
        "cycle_interval",
        "xtime_interval",
        "raw_interval",
    )
    table: dict[str, tuple[str, ...]] = {
        f"tkr_mono.{m}": (f"tkr_mono.{m}", f"tkr.{m}") for m in mono
    }
    table["tkr_mono.base"] = ("tkr_mono.base", "tkr_mono.base_mono", "tkr.base_mono")
    table.update({f"tkr_raw.{m}": (f"tkr_raw.{m}",) for m in raw})
    table.update({p: (p,) for p in plain})
    return table


FIELD_ALTERNATIVES: dict[str, tuple[str, ...]] = _field_alternatives()


# --- BTF leaves ----------------------------------------------------------------


@dataclass(frozen=True)
class Leaf:
    """One scalar (or pointer) of a flattened BTF type: ``[offset, offset + size)``."""

    offset: int
    size: int
    path: str

    def contains(self, offset: int, size: int) -> bool:
        """Whether the access ``[offset, offset + size)`` lies wholly inside this leaf."""
        return self.offset <= offset and offset + size <= self.offset + self.size


def btf_type_size(btf_table: BTFTypeTable, type_id: int, pointer_size: int) -> int:
    """``sizeof`` the type *type_id* resolves to; 0 for void, functions and forwards."""
    resolved = btf_table.resolve_type(type_id)
    if resolved.kind is BTFKind.PTR:
        return pointer_size
    if resolved.kind is BTFKind.ARRAY:
        return resolved.nelems * btf_type_size(btf_table, resolved.elem_type, pointer_size)
    if resolved.kind in _SCALAR_KINDS or resolved.kind in _CONTAINER_KINDS:
        return resolved.size
    return 0


def flatten_leaves(
    btf_table: BTFTypeTable,
    container: BTFType,
    pointer_size: int,
) -> tuple[Leaf, ...]:
    """Every scalar and pointer of *container*, through nested structs, unions and arrays.

    Paths are C access paths: anonymous members contribute no component and
    array elements read ``name[i]``. A union yields overlapping leaves, one per
    member. Bitfields yield the bytes that hold them.
    """
    leaves: list[Leaf] = []
    _flatten_into(btf_table, container, 0, "", pointer_size, _MAX_FLATTEN_DEPTH, leaves)
    return tuple(sorted(leaves, key=lambda leaf: (leaf.offset, leaf.size, leaf.path)))


def _flatten_into(
    btf_table: BTFTypeTable,
    node: BTFType,
    base: int,
    path: str,
    pointer_size: int,
    depth: int,
    out: list[Leaf],
) -> None:
    if depth < 0:
        return
    if node.kind in _CONTAINER_KINDS:
        for member in node.members:
            _flatten_member(btf_table, member, base, path, pointer_size, depth, out)
    elif node.kind is BTFKind.ARRAY:
        _flatten_array(btf_table, node, base, path, pointer_size, depth, out)
    elif node.kind is BTFKind.PTR:
        out.append(Leaf(base, pointer_size, path))
    elif node.kind in _SCALAR_KINDS:
        out.append(Leaf(base, node.size, path))


def _flatten_member(
    btf_table: BTFTypeTable,
    member: BTFMember,
    base: int,
    path: str,
    pointer_size: int,
    depth: int,
    out: list[Leaf],
) -> None:
    child_path = path if is_anonymous_member(member) else _join(path, member.name)
    start = base + member.bit_offset // 8
    if member.bit_size or member.bit_offset % 8:
        bits = member.bit_size or btf_table.resolve_type(member.type_id).bits
        out.append(Leaf(start, -(-((member.bit_offset % 8) + bits) // 8), child_path))
        return
    child = btf_table.resolve_type(member.type_id)
    _flatten_into(btf_table, child, start, child_path, pointer_size, depth - 1, out)


def _flatten_array(
    btf_table: BTFTypeTable,
    array: BTFType,
    base: int,
    path: str,
    pointer_size: int,
    depth: int,
    out: list[Leaf],
) -> None:
    element = btf_table.resolve_type(array.elem_type)
    stride = btf_type_size(btf_table, array.elem_type, pointer_size)
    if stride <= 0:
        return
    for index in range(array.nelems):
        _flatten_into(
            btf_table,
            element,
            base + index * stride,
            f"{path}[{index}]",
            pointer_size,
            depth - 1,
            out,
        )


def _join(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name


# --- Layout --------------------------------------------------------------------


@dataclass(frozen=True)
class ClocksourceLayout:
    """``struct clocksource`` offsets identity k reads: ``name``, ``read``, ``mask``."""

    name_offset: int
    read_offset: int
    mask: Leaf


@dataclass(frozen=True)
class TimekeeperLayout:
    """Everything the three routes need, read from BTF alone.

    Offsets in `fields` and `leaves` are relative to the container's start
    ``B``, so ``B + fields["xtime_sec"].offset`` is ``&tk_core.timekeeper.xtime_sec``.
    """

    container_size: int
    timekeeper_offset: int
    seq: Leaf
    fields: Mapping[str, Leaf]
    leaves: tuple[Leaf, ...]
    clocksource: ClocksourceLayout | None
    #: ``tk_offsets`` index per offset field (``offs_real`` ...), when BTF has the enum.
    offsets_indices: Mapping[str, int]
    #: ``TIMEKEEPER_CORE`` on 6.17+, where the symbol is the array; else None.
    core_index: int | None
    pointer_size: int

    @property
    def symbol(self) -> str:
        """The kallsyms name of the object that holds the core timekeeper."""
        return CORE_SYMBOL if self.core_index is None else ARRAY_SYMBOL

    def symbol_address(self, base: int) -> int:
        """The symbol's VA given the core container's base ``B``."""
        return base - (self.core_index or 0) * self.container_size

    @classmethod
    def from_btf(cls, btf_table: BTFTypeTable, *, pointer_size: int) -> TimekeeperLayout | str:
        """The layout, or the reason BTF cannot give one."""
        parts = _container_parts(btf_table, pointer_size)
        if isinstance(parts, str):
            return parts
        container, timekeeper_offset, seq, fields = parts
        return cls(
            container_size=container.size,
            timekeeper_offset=timekeeper_offset,
            seq=seq,
            fields=fields,
            leaves=flatten_leaves(btf_table, container, pointer_size),
            clocksource=_clocksource_layout(btf_table, pointer_size),
            offsets_indices=_offsets_indices(btf_table),
            core_index=_enum_values(btf_table, constants.TIMEKEEPER_IDS_ENUM).get(
                constants.TIMEKEEPER_CORE_CONSTANT
            ),
            pointer_size=pointer_size,
        )


def _container_parts(
    btf_table: BTFTypeTable,
    pointer_size: int,
) -> tuple[BTFType, int, Leaf, dict[str, Leaf]] | str:
    """The container, ``timekeeper`` offset, seq leaf and fields, or why not."""
    container = _find_container(btf_table)
    if isinstance(container, str):
        return container
    timekeeper = btf_member_path_type(btf_table, container, "timekeeper")
    seq = _first_leaf(btf_table, container, _SEQ_PATHS, pointer_size)
    if timekeeper is None or seq is None:
        return "container has no timekeeper member or no seq.sequence"
    fields = _resolve_fields(btf_table, container, pointer_size)
    if not fields:
        return "struct timekeeper has none of the fields the routes read"
    fields[SEQ_FIELD] = seq
    return container, timekeeper[0], seq, fields


def _find_container(btf_table: BTFTypeTable) -> BTFType | str:
    named = btf_named_container(btf_table, TK_DATA_STRUCT)
    if named is not None:
        return named
    matches = [
        t
        for t in btf_table
        if t.kind is BTFKind.STRUCT
        and len(t.members) == len(_ANONYMOUS_CONTAINER_MEMBERS)
        and {m.name for m in t.members} == _ANONYMOUS_CONTAINER_MEMBERS
    ]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        return "no struct tk_data and no struct with exactly {seq, timekeeper}"
    return f"{len(matches)} structs have exactly the members {{seq, timekeeper}}"


def _first_leaf(
    btf_table: BTFTypeTable,
    container: BTFType,
    paths: Iterable[str],
    pointer_size: int,
) -> Leaf | None:
    for path in paths:
        found = btf_member_path_type(btf_table, container, path)
        if found is not None:
            return Leaf(found[0], btf_type_size(btf_table, found[1], pointer_size), path)
    return None


def _resolve_fields(
    btf_table: BTFTypeTable,
    container: BTFType,
    pointer_size: int,
) -> dict[str, Leaf]:
    fields: dict[str, Leaf] = {}
    for name, alternatives in FIELD_ALTERNATIVES.items():
        paths = tuple(f"timekeeper.{a}" for a in alternatives)
        leaf = _first_leaf(btf_table, container, paths, pointer_size)
        if leaf is not None and leaf.size > 0:
            fields[name] = leaf
    return fields


def _clocksource_layout(btf_table: BTFTypeTable, pointer_size: int) -> ClocksourceLayout | None:
    source = btf_named_container(btf_table, "clocksource")
    if source is None:
        return None
    found = [btf_member_path_type(btf_table, source, p) for p in ("name", "read", "mask")]
    if any(f is None for f in found):
        return None
    name, read, mask = (f for f in found if f is not None)
    mask_leaf = Leaf(mask[0], btf_type_size(btf_table, mask[1], pointer_size), "mask")
    return ClocksourceLayout(name_offset=name[0], read_offset=read[0], mask=mask_leaf)


def _enum_values(btf_table: BTFTypeTable, enum_name: str) -> dict[str, int]:
    for t in btf_table.get_by_name(enum_name):
        if t.kind in (BTFKind.ENUM, BTFKind.ENUM64):
            return {v.name: v.value for v in t.values}
    return {}


def _offsets_indices(btf_table: BTFTypeTable) -> dict[str, int]:
    values = _enum_values(btf_table, _TK_OFFSETS_ENUM)
    return {f: values[c] for f, c in _OFFSETS_CONSTANTS if c in values}


# --- Injected access -------------------------------------------------------------


class TimekeepingMemory(Protocol):
    """Reads in the runtime frame; every method answers None when it cannot read."""

    def read_bytes(self, va: int, size: int, /) -> bytes | None:
        """*size* bytes at the runtime VA *va*."""

    def read_ptr(self, va: int, /) -> int | None:
        """The pointer stored at the runtime VA *va*."""

    def is_executable_va(self, va: int, /) -> bool:
        """Whether *va* is kernel or module text (a GKI clocksource lives in a module)."""

    def data_window(self) -> tuple[int, bytes] | None:
        """``(start VA, bytes)`` of the kernel data the needle fallback may search."""


# --- Route 1 ------------------------------------------------------------------


@dataclass(frozen=True)
class GetterRecipe:
    """A getter and the canonical fields it loads, each at its exact BTF width."""

    function: str
    fields: tuple[str, ...]
    #: "core": straight-line, decodes reliably; "extra": WARN/seqcount loops, votes only.
    tier: str


#: The extras must also hit ``seq``. A linear decode that stops at the first
#: unconditional ``jmp`` (the seqcount retry loop's ``jmp``-over-``pause`` on
#: x86) still reports itself complete; on 6.1.128 ``ktime_get_with_offset`` then
#: shows only its ``offsets[]`` load, a pointer-width load that alone "fits"
#: ``tkr_mono.base`` at a wrong base. Requiring the sequence word as well makes
#: such a truncated body abstain instead of voting for garbage.
GETTER_RECIPES: tuple[GetterRecipe, ...] = (
    GetterRecipe("ktime_get_real_seconds", ("xtime_sec",), "core"),
    GetterRecipe("ktime_get_seconds", ("ktime_sec",), "core"),
    GetterRecipe("getboottime64", ("offs_real", "offs_boot"), "core"),
    GetterRecipe("ktime_get", ("tkr_mono.base", SEQ_FIELD), "extra"),
    GetterRecipe("ktime_get_raw", ("tkr_raw.base", SEQ_FIELD), "extra"),
    GetterRecipe("ktime_get_with_offset", ("tkr_mono.base", SEQ_FIELD), "extra"),
)

_ACCESS_KINDS = frozenset({DataRefKind.LOAD, DataRefKind.STORE})


@dataclass(frozen=True)
class RouteOneOutcome:
    """The getters' answer: a base with its vote count, a conflict, or nothing."""

    base: int | None
    votes: int
    conflict: str | None
    notes: tuple[str, ...]


def run_route_one(
    layout: TimekeeperLayout,
    *,
    read_function: ReadFunction,
    decode: Decode,
) -> RouteOneOutcome:
    """Vote every recipe; one ``B`` with its count, or the conflict between two."""
    votes: dict[str, int] = {}
    notes: list[str] = []
    for recipe in GETTER_RECIPES:
        outcome = _recipe_base(recipe, layout, read_function, decode)
        if isinstance(outcome, int):
            votes[recipe.function] = outcome
            notes.append(f"{recipe.function} ({recipe.tier}) votes {outcome:#x}")
        else:
            notes.append(f"{recipe.function} ({recipe.tier}) abstains: {outcome}")
    return _tally(votes, notes)


def _tally(votes: Mapping[str, int], notes: list[str]) -> RouteOneOutcome:
    bases = sorted(set(votes.values()))
    if len(bases) > 1:
        listed = ", ".join(f"{fn}={b:#x}" for fn, b in sorted(votes.items()))
        return RouteOneOutcome(None, 0, f"getters disagree: {listed}", tuple(notes))
    if not bases:
        return RouteOneOutcome(None, 0, None, tuple(notes))
    return RouteOneOutcome(bases[0], len(votes), None, tuple(notes))


def _recipe_base(
    recipe: GetterRecipe,
    layout: TimekeeperLayout,
    read_function: ReadFunction,
    decode: Decode,
) -> int | str:
    """The one base the recipe's loads pin, or why it abstains."""
    missing = [f for f in recipe.fields if f not in layout.fields]
    if missing:
        return f"BTF has no {', '.join(missing)}"
    decoded = _decode_body(recipe.function, read_function, decode)
    if isinstance(decoded, str):
        return decoded
    bases = _common_bases(recipe, layout, decoded)
    if len(bases) != 1:
        return f"{len(bases)} bases fit every field"
    (base,) = bases
    veto = _veto(decoded, base, layout)
    return base if veto is None else veto


def _decode_body(
    function: str,
    read_function: ReadFunction,
    decode: Decode,
) -> DecodedFunction | str:
    """*function*'s whole decoded body or why not (`code_anchored.decode_whole`)."""
    return decode_whole(function, read_function, decode)


def _common_bases(
    recipe: GetterRecipe,
    layout: TimekeeperLayout,
    decoded: DecodedFunction,
) -> set[int]:
    """Bases at which every field of the recipe is an exact-width load."""
    per_field = []
    for name in recipe.fields:
        leaf = layout.fields[name]
        per_field.append(
            {
                r.target - leaf.offset
                for r in decoded.refs
                if r.kind is DataRefKind.LOAD and r.width == leaf.size
            }
        )
    return set.intersection(*per_field)


def _veto(decoded: DecodedFunction, base: int, layout: TimekeeperLayout) -> str | None:
    """Why an access into the container at *base* disqualifies the recipe, or None."""
    for ref in decoded.refs:
        offset = ref.target - base
        if ref.kind not in _ACCESS_KINDS or not 0 <= offset < layout.container_size:
            continue
        if ref.kind is DataRefKind.STORE:
            return f"stores into the container at +{offset:#x}"
        if ref.width is None or not any(leaf.contains(offset, ref.width) for leaf in layout.leaves):
            return f"load at +{offset:#x} (width {ref.width}) is not inside one leaf"
    return None


# --- Route 2 ------------------------------------------------------------------


#: Getters that index ``offsets[]`` (v3.17 ``ktime_get_with_offset`` onward).
OFFSETS_FUNCTIONS = ("ktime_get_with_offset", "ktime_get_coarse_with_offset", "ktime_mono_to_any")
_CANDIDATE_KINDS = frozenset(
    {DataRefKind.LOAD, DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS}
)


def _named_addresses(decoded: DecodedFunction) -> tuple[int, ...]:
    """Selector: every address a load or an address materialisation names.

    Loads too, because x86 ``offsets[offs]`` is one indexed load whose
    displacement is the array, while arm64 builds the address with ``adrp+add``.
    """
    return tuple(dict.fromkeys(r.target for r in decoded.refs if r.kind in _CANDIDATE_KINDS))


@dataclass(frozen=True)
class RouteTwoOutcome:
    """The ``offsets[]`` answer: the base its triple pins, or None, plus notes."""

    base: int | None
    notes: tuple[str, ...]


def run_route_two(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    *,
    read_function: ReadFunction,
    decode: Decode,
    pointer_format: str,
    base_hint: int | None,
) -> RouteTwoOutcome:
    """Exactly one nominated address holding the triple; else the needle for *base_hint*.

    The needle runs only when no getter names any address at all: a getter
    that names addresses none of which holds the triple is evidence against.
    """
    if len(layout.offsets_indices) != len(_OFFSETS_CONSTANTS):
        return RouteTwoOutcome(None, ("BTF has no complete enum tk_offsets",))
    recipe = XrefRecipe("offsets", OFFSETS_FUNCTIONS, _named_addresses)
    candidates, notes = nominate(recipe, read_function=read_function, decode=decode)
    if candidates:
        return _check_candidates(layout, memory, candidates, notes)
    if base_hint is None:
        return RouteTwoOutcome(None, (*notes, "no getter names offsets[] and no base to search"))
    return _needle(layout, memory, base_hint, pointer_format, notes)


def _check_candidates(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    candidates: frozenset[int],
    notes: list[str],
) -> RouteTwoOutcome:
    matches = {}
    for address in sorted(candidates):
        base = _base_from_triple(layout, memory, address)
        if base is not None and not 0 <= address - base < layout.container_size:
            matches[address] = base
    if len(matches) == 1:
        ((address, base),) = matches.items()
        return RouteTwoOutcome(base, (*notes, f"offsets[] at {address:#x} pins {base:#x}"))
    found = hex_list(matches) or "none"
    note = f"{len(candidates)} named addresses; the triple is at: {found}"
    return RouteTwoOutcome(None, (*notes, note))


def _base_from_triple(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    address: int,
) -> int | None:
    """The base all three pointers at *address* agree on, or None."""
    bases = set()
    for name, index in layout.offsets_indices.items():
        pointer = memory.read_ptr(address + index * layout.pointer_size)
        if pointer is None:
            return None
        bases.add(pointer - layout.fields[name].offset)
    return bases.pop() if len(bases) == 1 else None


def _needle(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    base: int,
    pointer_format: str,
    notes: list[str],
) -> RouteTwoOutcome:
    window = memory.data_window()
    needle = _triple_bytes(layout, base, pointer_format)
    if window is None or needle is None:
        return RouteTwoOutcome(None, (*notes, "needle fallback unavailable"))
    start, data = window
    hits = _find_aligned(data, needle, layout.pointer_size)
    if len(hits) != 1:
        return RouteTwoOutcome(None, (*notes, f"needle for {base:#x}: {len(hits)} hits"))
    return RouteTwoOutcome(base, (*notes, f"needle found offsets[] at {start + hits[0]:#x}"))


def _triple_bytes(layout: TimekeeperLayout, base: int, pointer_format: str) -> bytes | None:
    """The packed ``offsets[]`` contents for *base*, or None if the indices are not 0..n-1."""
    by_index = sorted((index, name) for name, index in layout.offsets_indices.items())
    if [index for index, _ in by_index] != list(range(len(by_index))):
        return None
    return b"".join(
        struct.pack(pointer_format, base + layout.fields[name].offset) for _, name in by_index
    )


def _find_aligned(data: bytes, needle: bytes, alignment: int) -> list[int]:
    hits = []
    at = data.find(needle)
    while at >= 0:
        if at % alignment == 0:
            hits.append(at)
        at = data.find(needle, at + 1)
    return hits


# --- Route 3 ------------------------------------------------------------------


@dataclass(frozen=True)
class _Snapshot:
    """The container's bytes at ``base``, decoded field by field."""

    base: int
    raw: bytes
    layout: TimekeeperLayout
    byte_order: ByteOrder

    def unsigned(self, name: str) -> int:
        return self.value(self.layout.fields[name])

    def signed(self, name: str) -> int:
        leaf = self.layout.fields[name]
        value = self.value(leaf)
        sign_bit = 1 << (8 * leaf.size - 1)
        return value - (sign_bit << 1) if value & sign_bit else value

    def value(self, leaf: Leaf) -> int:
        return int.from_bytes(self.raw[leaf.offset : leaf.offset + leaf.size], self.byte_order)


#: An identity check: the failure it found, or None.
Check = Callable[[_Snapshot], "str | None"]


def _identity_wall_to_mono(s: _Snapshot) -> str | None:
    """c: ``offs_real == -(wtm.tv_sec * 1e9 + wtm.tv_nsec)`` and ``0 <= tv_nsec < 1e9``."""
    sec, nsec = s.signed("wall_to_monotonic.tv_sec"), s.signed("wall_to_monotonic.tv_nsec")
    if not 0 <= nsec < _NSEC_PER_SEC:
        return f"c: wall_to_monotonic.tv_nsec {nsec} outside [0, 1e9)"
    if s.unsigned("offs_real") != -(sec * _NSEC_PER_SEC + nsec) & _U64:
        return "c: offs_real != -wall_to_monotonic"
    return None


def _identity_tai(s: _Snapshot) -> str | None:
    """d: ``offs_tai == offs_real + tai_offset * 1e9``."""
    expected = (s.signed("offs_real") + s.signed("tai_offset") * _NSEC_PER_SEC) & _U64
    return None if s.unsigned("offs_tai") == expected else "d: offs_tai != offs_real + tai_offset"


def _mono_seconds(s: _Snapshot) -> int:
    """``(u64)(xtime_sec + wall_to_monotonic.tv_sec)``, as `tk_update_ktime_data` forms it."""
    return (s.signed("xtime_sec") + s.signed("wall_to_monotonic.tv_sec")) & _U64


def _identity_mono_base(s: _Snapshot) -> str | None:
    """e: ``tkr_mono.base == seconds * 1e9 + (u32)wtm.tv_nsec``."""
    nsec = s.unsigned("wall_to_monotonic.tv_nsec") & _U32
    expected = (_mono_seconds(s) * _NSEC_PER_SEC + nsec) & _U64
    return None if s.unsigned("tkr_mono.base") == expected else "e: tkr_mono.base != xtime + wtm"


def _identity_ktime_sec(s: _Snapshot) -> str | None:
    """f: ``ktime_sec`` is those seconds plus the carry of a u32 nanosecond sum."""
    shifted = s.unsigned("tkr_mono.xtime_nsec") >> s.unsigned("tkr_mono.shift")
    nsec = ((s.unsigned("wall_to_monotonic.tv_nsec") & _U32) + (shifted & _U32)) & _U32
    seconds = _mono_seconds(s) + (1 if nsec >= _NSEC_PER_SEC else 0)
    mask = (1 << (8 * s.layout.fields["ktime_sec"].size)) - 1
    return None if s.unsigned("ktime_sec") == seconds & mask else "f: ktime_sec != seconds + carry"


def _identity_twin_readers(s: _Snapshot) -> str | None:
    """g: both ``tk_read_base``s share clock, mask, shift and cycle_last."""
    for member in _TWIN_MEMBERS:
        if s.unsigned(f"tkr_mono.{member}") != s.unsigned(f"tkr_raw.{member}"):
            return f"g: tkr_mono.{member} != tkr_raw.{member}"
    return None


def _product_identity(label: str, target: str, mult: str) -> Check:
    """h, i: ``target == cycle_interval * mult`` modulo 2**64."""

    def check(s: _Snapshot) -> str | None:
        expected = (s.unsigned("cycle_interval") * s.unsigned(mult)) & _U64
        if s.unsigned(target) == expected:
            return None
        return f"{label}: {target} != cycle_interval * {mult}"

    return check


def _identity_offs_boot(s: _Snapshot) -> str | None:
    """j: the time spent in suspend is never negative."""
    return None if s.signed("offs_boot") >= 0 else "j: offs_boot < 0"


#: Before v4.13 ``raw_interval`` was a u32 holding the *shifted* product; identity
#: i is the unshifted u64 form only, so a narrower field leaves it out.
_RAW_INTERVAL_UNSHIFTED_SIZE = 8

#: (label, fields BTF must have for the identity to apply, the exact byte sizes
#: some of those fields must have as well, check).
_FIELD_IDENTITIES: tuple[tuple[str, tuple[str, ...], tuple[tuple[str, int], ...], Check], ...] = (
    (
        "c",
        ("offs_real", "wall_to_monotonic.tv_sec", "wall_to_monotonic.tv_nsec"),
        (),
        _identity_wall_to_mono,
    ),
    ("d", ("offs_real", "offs_tai", "tai_offset"), (), _identity_tai),
    (
        "e",
        ("tkr_mono.base", "xtime_sec", "wall_to_monotonic.tv_sec", "wall_to_monotonic.tv_nsec"),
        (),
        _identity_mono_base,
    ),
    (
        "f",
        (
            "ktime_sec",
            "xtime_sec",
            "wall_to_monotonic.tv_sec",
            "wall_to_monotonic.tv_nsec",
            "tkr_mono.xtime_nsec",
            "tkr_mono.shift",
        ),
        (),
        _identity_ktime_sec,
    ),
    (
        "g",
        tuple(f"tkr_{r}.{m}" for r in ("mono", "raw") for m in _TWIN_MEMBERS),
        (),
        _identity_twin_readers,
    ),
    (
        "h",
        ("xtime_interval", "cycle_interval", "tkr_mono.mult"),
        (),
        _product_identity("h", "xtime_interval", "tkr_mono.mult"),
    ),
    (
        "i",
        ("raw_interval", "cycle_interval", "tkr_raw.mult"),
        (("raw_interval", _RAW_INTERVAL_UNSHIFTED_SIZE),),
        _product_identity("i", "raw_interval", "tkr_raw.mult"),
    ),
    ("j", ("offs_boot",), (), _identity_offs_boot),
)


def _applicable_identities(layout: TimekeeperLayout) -> list[tuple[str, Check]]:
    return [
        (label, check)
        for label, needed, sizes, check in _FIELD_IDENTITIES
        if all(name in layout.fields for name in needed)
        and all(layout.fields[name].size == size for name, size in sizes)
    ]


@dataclass(frozen=True)
class RouteThreeOutcome:
    """The first identity that fails at ``B``, or None and the identities checked."""

    failure: str | None
    checked: tuple[str, ...]
    notes: tuple[str, ...]


def run_route_three(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    base: int,
    arch: ArchDefinition,
) -> RouteThreeOutcome:
    """One raw read of the container at *base*; identities a-k, each BTF-gated."""
    raw = memory.read_bytes(base, layout.container_size)
    if raw is None or len(raw) != layout.container_size:
        return RouteThreeOutcome(f"container at {base:#x} is unreadable", (), ())
    snapshot = _Snapshot(base, raw, layout, _byte_order(arch.endianness))
    checks = [
        ("a", _seq_even),
        ("b", _aligned(arch.cacheline_alignment_floor)),
        *_applicable_identities(layout),
    ]
    if layout.clocksource is not None and "tkr_mono.clock" in layout.fields:
        checks.append(("k", _clocksource_check(layout.clocksource, memory)))
    for _, check in checks:
        failure = check(snapshot)
        if failure is not None:
            return RouteThreeOutcome(failure, (), ())
    return RouteThreeOutcome(None, tuple(label for label, _ in checks), _date_note(snapshot))


def _byte_order(endianness: Endianness) -> ByteOrder:
    """``int.from_bytes`` byte order: `Endianness.__str__` already names it."""
    return cast("ByteOrder", str(endianness))


def _seq_even(s: _Snapshot) -> str | None:
    """a: an odd sequence means a writer was mid-update when memory was captured."""
    sequence = s.value(s.layout.seq)
    return None if sequence % 2 == 0 else f"a: seq {sequence} is odd (write in progress)"


def _aligned(floor: int) -> Check:
    """b: ``____cacheline_aligned`` puts the container on a cache-line boundary."""

    def check(s: _Snapshot) -> str | None:
        return None if s.base % floor == 0 else f"b: {s.base:#x} is not {floor}-byte aligned"

    return check


def _clocksource_check(source: ClocksourceLayout, memory: TimekeepingMemory) -> Check:
    """k: ``tkr_mono.clock`` is a clocksource with a name, a ``read`` in text, our mask.

    ``mult``/``shift`` are deliberately not compared: the clocksource's
    frequency can be updated after the timekeeper copied them.
    """

    def check(s: _Snapshot) -> str | None:
        clock = s.unsigned("tkr_mono.clock")
        name_ptr = memory.read_ptr(clock + source.name_offset)
        name = (
            None
            if name_ptr is None
            else read_c_string(
                memory.read_bytes, name_ptr, _CLOCKSOURCE_NAME_MAX, is_printable_text
            )
        )
        if name is None:
            return f"k: clocksource {clock:#x} has no printable name"
        read = memory.read_ptr(clock + source.read_offset)
        if read is None or not memory.is_executable_va(read):
            return f"k: clocksource {name!r} read is not executable"
        mask = memory.read_bytes(clock + source.mask.offset, source.mask.size)
        if mask is None or int.from_bytes(mask, s.byte_order) != s.unsigned("tkr_mono.mask"):
            return f"k: clocksource {name!r} mask != tkr_mono.mask"
        return None

    return check


def _date_note(s: _Snapshot) -> tuple[str, ...]:
    """``xtime_sec`` as a UTC date -- a note only: RTC-less boards boot in 1970."""
    if "xtime_sec" not in s.layout.fields:
        return ()
    seconds = s.signed("xtime_sec")
    try:
        date = datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return (f"xtime_sec {seconds} is not a representable date",)
    return (f"xtime_sec {seconds} = {date:%Y-%m-%d %H:%M:%S} UTC",)


# --- Decision -------------------------------------------------------------------


class Verdict(Enum):
    """What the caller may do with the answer."""

    PUBLISHED = "published"
    #: One route plus the identities: real evidence, withheld rather than absent.
    WITHHELD = "withheld"
    REFUSED = "refused"


@dataclass(frozen=True)
class TimekeepingResult:
    """The decision. `address` is a runtime VA and is set only when published."""

    verdict: Verdict
    symbol: str
    address: int | None
    reason: str
    notes: tuple[str, ...]


def recover_timekeeper(
    layout: TimekeeperLayout,
    memory: TimekeepingMemory,
    arch: ArchDefinition,
    *,
    read_function: ReadFunction,
    decode: Decode,
) -> TimekeepingResult:
    """Publish iff Routes 1 (>= 2 votes) and 2 agree on ``B`` and Route 3 holds there.

    The published address is the runtime VA of `layout.symbol`; de-shifting
    it to the link frame is the caller's adoption step.
    """
    one = run_route_one(layout, read_function=read_function, decode=decode)
    two = run_route_two(
        layout,
        memory,
        read_function=read_function,
        decode=decode,
        pointer_format=arch.pointer_format,
        base_hint=one.base,
    )
    notes = (*one.notes, *two.notes)
    base = _agreed_base(one, two)
    if isinstance(base, str):
        return TimekeepingResult(Verdict.REFUSED, layout.symbol, None, base, notes)
    three = run_route_three(layout, memory, base, arch)
    notes = (*notes, *three.notes)
    if three.failure is not None:
        return TimekeepingResult(Verdict.REFUSED, layout.symbol, None, three.failure, notes)
    return _classify(layout, one, two, base, (*notes, f"identities hold: {''.join(three.checked)}"))


def _agreed_base(one: RouteOneOutcome, two: RouteTwoOutcome) -> int | str:
    """The single base the routes name, or why there is none."""
    if one.conflict is not None:
        return one.conflict
    if one.base is not None and two.base is not None and one.base != two.base:
        return f"getters name {one.base:#x} but offsets[] names {two.base:#x}"
    base = one.base if one.base is not None else two.base
    return "neither the getters nor offsets[] name a base" if base is None else base


def _classify(
    layout: TimekeeperLayout,
    one: RouteOneOutcome,
    two: RouteTwoOutcome,
    base: int,
    notes: tuple[str, ...],
) -> TimekeepingResult:
    if one.votes >= _ROUTE_ONE_QUORUM and two.base == base:
        reason = f"{one.votes} getters and offsets[] agree on {base:#x}"
        address = layout.symbol_address(base)
        return TimekeepingResult(Verdict.PUBLISHED, layout.symbol, address, reason, notes)
    missing = (
        "offsets[] does not confirm" if two.base is None else f"only {one.votes} getter vote(s)"
    )
    reason = f"{base:#x} holds every identity but {missing}"
    return TimekeepingResult(Verdict.WITHHELD, layout.symbol, None, reason, notes)
