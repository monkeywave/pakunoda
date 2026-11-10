"""Synthesize a minimal loadable Volatility 3 ISF from a layout oracle.

With BTF absent, a cross-validated vmcoreinfo note beats a near-match donor: the
kernel printed its own ``OFFSET(task_struct.pid)`` and ``SIZE(task_struct)``, so the
layout is this build's rather than a neighbour's. This module turns those offsets
into the smallest ISF that Volatility 3 ``linux.pslist`` can run against.

"Smallest" is defined by `core.vol3_contract`. ``LinuxKernelIntermedSymbols`` calls
``set_type_class`` for a fixed set of type names and raises if one is absent, but
reads nothing else, so those types are name-only size-0 stubs. ``linux.pslist`` then
walks ``task_struct`` by member, so only ``task_struct``, ``list_head`` and ``cred``
carry real fields.

Every ``task_struct`` member is emitted only at an offset the oracle publishes;
``list_head`` takes its size and offsets from the oracle too (see
`_list_head_layout`). The one asserted constant is the ``comm`` length,
``TASK_COMM_LEN``, which no note publishes.

The emitter reads its input through the `core.layout_claims.LayoutOracle` Protocol,
which `core.vmcoreinfo.VMCoreinfoFacts` and `core.layout_claims.RecoveredLayout`
both satisfy: `build_layout_type_store` serves every layout-recovery leg, and
`build_vmcoreinfo_type_store` is that function under the note's provenance name.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.core.constants import encode_banner_constant_data
from pakunoda.core.layout_claims import CRED_ID_MEMBERS, TASK_COMM_LEN
from pakunoda.core.type_store import TypeStore
from pakunoda.core.vmcoreinfo import LOAD_BEARING_TASK_MEMBERS
from pakunoda.core.vol3_contract import (
    _DTB_ANSWERS,
    TYPE_CLASS_GATE,
    mandatory_type_class_names,
)
from pakunoda.generators.isf_generator import (
    PKMAP_COUNT_SYMBOL,
    pkmap_count_descriptor,
    required_base_types,
    size0_tombstone,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.layout_claims import LayoutOracle

#: The provenance name stamped into ``metadata.linux`` by
#: `build_vmcoreinfo_type_store`, and the default for `build_layout_type_store`.
VMCOREINFO_PROVENANCE = "vmcoreinfo"

#: The number of pointers in ``struct list_head`` (``next`` and ``prev``); its byte
#: size depends on the pointer width. Only `_list_head_layout`'s fallback uses it.
_LIST_HEAD_POINTERS = 2

#: The members of the synthetic ``list_head``, in emission order.
_LIST_HEAD_MEMBERS: tuple[str, str] = ("next", "prev")

#: The ``set_type_class`` gate: `LinuxKernelIntermedSymbols.__init__` looks each
#: of these up by name and raises if one is missing, before any plugin runs. An
#: alias of `core.vol3_contract.TYPE_CLASS_GATE`, so the two cannot drift; the
#: optional names are skipped silently when absent and need no stub.
_GATE_CONTRACT = TYPE_CLASS_GATE

#: DTB symbol names in the contract's preference order (``init_top_pgt`` before
#: ``swapper_pg_dir``), derived from ``_DTB_ANSWERS``. The stacker takes the
#: address of whichever it finds first, so emitting one is enough.
_DTB_SYMBOL_PREFERENCE: tuple[str, ...] = tuple(next(iter(group)) for group in _DTB_ANSWERS)

#: The struct-typed globals the automagic ``LinuxStacker`` dereferences by name,
#: mapped to the type each takes. All three are hard requirements of that gate,
#: but the stacker reads only their address, so the struct types are name-only
#: stubs. ``linux_banner`` and the DTB symbol are emitted separately.
_STACKER_SYMBOL_TYPES: dict[str, str] = {
    "init_task": "task_struct",
    "init_mm": "mm_struct",
    "init_files": "files_struct",
}


def _base(name: str) -> dict[str, Any]:
    return {"kind": "base", "name": name}


def _struct(name: str) -> dict[str, Any]:
    return {"kind": "struct", "name": name}


def _ptr(subtype: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "pointer", "subtype": subtype}


def _char_array(count: int) -> dict[str, Any]:
    return {"kind": "array", "count": count, "subtype": _base("char")}


#: Every ``task_struct`` member `linux.pslist`, `linux.pstree` or the automagic
#: stacker may read, mapped to its ISF type descriptor. Only members the oracle
#: has an offset for are emitted. Every struct a pointer names is at least a stub
#: (see `_referenced_struct_names`). Pointer subtypes are named rather than
#: ``void`` so a reader of the profile sees what the field points at.
_TASK_MEMBER_TYPES: dict[str, dict[str, Any]] = {
    "comm": _char_array(TASK_COMM_LEN),
    "pid": _base("int"),
    "tgid": _base("int"),
    "tasks": _struct("list_head"),
    "real_parent": _ptr(_struct("task_struct")),
    "parent": _ptr(_struct("task_struct")),
    "mm": _ptr(_struct("mm_struct")),
    # The stacker reads ``active_mm`` (the idle task's borrowed address space) by
    # name when it builds its first task object, so the load gate needs it.
    "active_mm": _ptr(_struct("mm_struct")),
    "cred": _ptr(_struct("cred")),
    "files": _ptr(_struct("files_struct")),
    "group_leader": _ptr(_struct("task_struct")),
    "fs": _ptr(_struct("fs_struct")),
    "ptrace": _base("unsigned int"),
    "ptraced": _struct("list_head"),
    "ptrace_entry": _struct("list_head"),
    "thread_pid": _ptr(_struct("pid")),
    "signal": _ptr(_struct("signal_struct")),
    "sighand": _ptr(_struct("sighand_struct")),
    "nsproxy": _ptr(_struct("nsproxy")),
    "stack": _ptr(_base("void")),
    "flags": _base("unsigned int"),
    "exit_state": _base("int"),
    # ``state`` before 5.14; Volatility probes both spellings with has_member.
    "__state": _base("unsigned int"),
}


def _referenced_struct_names(fields: Mapping[str, dict[str, Any]]) -> frozenset[str]:
    """Every struct a field descriptor names, directly or through a pointer.

    The gate set has no stub for ``pid``, ``signal_struct``, ``sighand_struct`` or
    ``nsproxy``, yet a pointer to an undefined type is a dangling reference, so the
    emitter stubs whatever the emitted members point at.
    """
    names: set[str] = set()
    for field in fields.values():
        descriptor = field["type"]
        while descriptor.get("kind") == "pointer":
            descriptor = descriptor["subtype"]
        if descriptor.get("kind") == "struct":
            names.add(descriptor["name"])
    return frozenset(names)


def _gate_type_names() -> frozenset[str]:
    """The names `LinuxKernelIntermedSymbols` requires, from the live contract.

    The union over `core.vol3_contract.SUPPORTED_VOL_BUILDS`, shared with
    `generators.dwarfdump_isf.REQUIRED_TYPE_CLASSES`: a surplus stub costs nothing,
    a missing one makes some supported Volatility build refuse the profile.
    """
    return frozenset(mandatory_type_class_names())


def _list_head_layout(oracle: LayoutOracle, arch: ArchDefinition) -> tuple[int, int, int]:
    """``(size, next_offset, prev_offset)`` for ``list_head``, read from the note.

    The oracle decides the width: an i386 node is 8 bytes with ``prev`` at 4, a
    64-bit node 16 bytes with ``prev`` at 8. The three values are adopted as a unit,
    because mixing a published size with a derived offset can describe a node no
    kernel has. If any is missing, all three fall back to *arch*: two pointers of
    ``arch.pointer_size`` each.
    """
    size = oracle.struct_size("list_head")
    next_offset = oracle.member_offset("list_head", "next")
    prev_offset = oracle.member_offset("list_head", "prev")
    if size is None or next_offset is None or prev_offset is None:
        width = arch.pointer_size
        return _LIST_HEAD_POINTERS * width, 0, width
    return size, next_offset, prev_offset


def _list_head_type(oracle: LayoutOracle, arch: ArchDefinition) -> dict[str, Any]:
    """The synthetic ``struct list_head``: two self-pointers at the oracle's offsets."""
    size, next_offset, prev_offset = _list_head_layout(oracle, arch)
    return {
        "kind": "struct",
        "size": size,
        "fields": {
            member: {"type": _ptr(_struct("list_head")), "offset": offset}
            for member, offset in zip(_LIST_HEAD_MEMBERS, (next_offset, prev_offset), strict=True)
        },
    }


def _task_struct_type(oracle: LayoutOracle, size: int) -> dict[str, Any]:
    """``task_struct`` with every `_TASK_MEMBER_TYPES` member the oracle pins.

    Members without an offset are absent, which the structural probe then judges.
    """
    fields: dict[str, dict[str, Any]] = {}
    for member, descriptor in _TASK_MEMBER_TYPES.items():
        offset = oracle.member_offset("task_struct", member)
        if offset is not None:
            fields[member] = {"type": descriptor, "offset": offset}
    return {"kind": "struct", "size": size, "fields": fields}


#: The width in bytes of each ``kuid_t``/``kgid_t`` id in ``struct cred``. Every
#: `CRED_ID_MEMBERS` id the oracle pins is emitted, not just ``uid``, because
#: `linux.pslist` reads ``gid``/``euid``/``egid`` by name and raises without them.
_CRED_ID_WIDTH = 4


#: Every ``(struct, member)`` the emitter can write into the ISF, read off the
#: tables it emits from: `_TASK_MEMBER_TYPES`, `_LIST_HEAD_MEMBERS` and the
#: `CRED_ID_MEMBERS` `_cred_type` emits. A recovered field outside this set stays
#: in the run metadata. The docs inventory reads it; do not copy it.
EMITTED_LAYOUT_MEMBERS: frozenset[tuple[str, str]] = frozenset(
    {("task_struct", member) for member in _TASK_MEMBER_TYPES}
    | {("list_head", member) for member in _LIST_HEAD_MEMBERS}
    | {("cred", member) for member in CRED_ID_MEMBERS}
)

#: The shaped structs whose size the emitter writes (`_shaped_user_types`); every
#: other emitted type is a size-0 stub.
EMITTED_SIZED_STRUCTS: frozenset[str] = frozenset({"task_struct", "list_head", "cred"})


def _cred_type(oracle: LayoutOracle) -> dict[str, Any] | None:
    """``cred`` carrying ``uid`` and every other id the oracle pins, or ``None``.

    Each id is typed as the ``unsigned int`` its ``kuid_t``/``kgid_t`` wraps. The
    ``uid`` offset must come from the oracle: a guessed offset would make
    `linux.pslist` print wrong UIDs without warning. Without it this declines and the
    caller emits a name-only ``cred`` stub, which PID/PPID/COMM output does not need.
    The size is ``SIZE(cred)`` when known, else just spans the members.
    """
    uid_offset = oracle.member_offset("cred", "uid")
    if uid_offset is None:
        return None
    offsets = {
        name: offset
        for name in CRED_ID_MEMBERS
        if (offset := oracle.member_offset("cred", name)) is not None
    }
    fields = {
        name: {"type": _base("unsigned int"), "offset": offset} for name, offset in offsets.items()
    }
    size = oracle.struct_size("cred")
    if size is None:
        size = max(offsets.values()) + _CRED_ID_WIDTH
    return {"kind": "struct", "size": size, "fields": fields}


def _emit_symbols(
    store: TypeStore,
    combined: Mapping[str, int],
    banner_bytes: bytes | None,
) -> None:
    """Emit the automagic-stacker globals, ``linux_banner``, a DTB symbol and
    ``pkmap_count``.

    The stacker dereferences ``init_task``/``init_mm``/``init_files`` by name,
    matches the profile to the dump on ``linux_banner.constant_data`` (set only when
    *banner_bytes* is given), reads a DTB address, and on a 32-bit target reads
    ``pkmap_count``'s element count. Each is written only if *combined* carries its
    address.
    """
    # Order matters: it is the order the symbols appear in the emitted ISF.
    _emit_stacker_symbols(store, combined)
    _emit_banner_symbol(store, combined, banner_bytes)
    _emit_pkmap_count_symbol(store, combined)
    _emit_dtb_symbol(store, combined)


def _emit_stacker_symbols(store: TypeStore, combined: Mapping[str, int]) -> None:
    """``init_task``/``init_mm``/``init_files``, each typed as its struct."""
    for name, struct_name in _STACKER_SYMBOL_TYPES.items():
        if name in combined:
            store.symbols[name] = {
                "address": combined[name],
                "type": _struct(struct_name),
            }


def _emit_banner_symbol(
    store: TypeStore, combined: Mapping[str, int], banner_bytes: bytes | None
) -> None:
    """``linux_banner``, with ``constant_data`` when the banner bytes are known."""
    if "linux_banner" in combined:
        entry: dict[str, Any] = {
            "address": combined["linux_banner"],
            "type": _char_array(0),
        }
        if banner_bytes:
            entry["constant_data"] = encode_banner_constant_data(banner_bytes)
        store.symbols["linux_banner"] = entry


def _emit_pkmap_count_symbol(store: TypeStore, combined: Mapping[str, int]) -> None:
    """``pkmap_count`` as an array whose length the 32-bit stacker reads.

    Volatility's 32-bit stacker picks its PAE or two-level paging layer from this
    symbol's element *count*; omitting it silently selects two-level, wrong under
    ``CONFIG_X86_PAE``. `pkmap_count_descriptor` derives the count from the
    symbol's span in *combined*, since this leg has no type table.
    """
    if PKMAP_COUNT_SYMBOL in combined:
        store.symbols[PKMAP_COUNT_SYMBOL] = {
            "address": combined[PKMAP_COUNT_SYMBOL],
            "type": pkmap_count_descriptor(combined),
        }


def _emit_dtb_symbol(store: TypeStore, combined: Mapping[str, int]) -> None:
    """The first DTB symbol in preference order that *combined* carries."""
    for name in _DTB_SYMBOL_PREFERENCE:
        if name in combined:
            store.symbols[name] = {
                "address": combined[name],
                "type": _base("long unsigned int"),
            }
            break


def _layout_is_walkable(oracle: LayoutOracle) -> int | None:
    """``SIZE(task_struct)`` when every load-bearing member is pinned, else ``None``.

    Without ``comm``/``pid``/``tasks`` and the struct size there is no process
    walk to describe, and a donor profile is the better answer.
    """
    task_size = oracle.struct_size("task_struct")
    if task_size is None:
        return None
    if any(oracle.member_offset("task_struct", m) is None for m in LOAD_BEARING_TASK_MEMBERS):
        return None
    return task_size


def _shaped_user_types(
    oracle: LayoutOracle, arch: ArchDefinition, task_size: int
) -> dict[str, dict[str, Any]]:
    """The genuinely-shaped types -- ``task_struct``, ``list_head`` and, when
    the oracle pins ``uid``, ``cred`` -- in emission order."""
    shaped = {
        "task_struct": _task_struct_type(oracle, task_size),
        "list_head": _list_head_type(oracle, arch),
    }
    # `cred` is emitted with a real ``uid`` only when the oracle pins its
    # offset; otherwise it falls through to a name-only stub rather than claim
    # a guessed offset. See `_cred_type`.
    cred = _cred_type(oracle)
    if cred is not None:
        shaped["cred"] = cred
    return shaped


def _stub_type_names(shaped: Mapping[str, dict[str, Any]]) -> list[str]:
    """Every name needing a size-0 tombstone: the gate set plus whatever the
    shaped types point at, minus the shaped types themselves, sorted."""
    referenced = _referenced_struct_names(shaped["task_struct"]["fields"])
    return sorted((_gate_type_names() | referenced) - set(shaped))


def _provenance_metadata(provenance: str) -> dict[str, Any]:
    """``metadata.linux`` naming the evidence the layout came from.

    ``kind`` is constrained by the schema to ``dwarf|symtab|system-map``, so
    the provenance is carried in ``name`` rather than a custom kind.
    """
    return {
        "linux": {
            "symbols": [{"kind": "system-map", "name": provenance}],
            "types": [{"kind": "dwarf", "name": provenance}],
        },
    }


def build_layout_type_store(
    oracle: LayoutOracle,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
    provenance: str = VMCOREINFO_PROVENANCE,
) -> TypeStore | None:
    """Build the minimal loadable `TypeStore` from any `LayoutOracle`, or decline.

    Returns ``None`` when the oracle lacks the load-bearing ``task_struct``
    offsets (``comm``/``pid``/``tasks``) or ``SIZE(task_struct)`` -- without
    them there is no process walk to describe and a donor profile is the better
    answer. Otherwise returns a `TypeStore` implementing the
    ``LinuxKernelIntermedSymbols``, ``linux.pslist`` and ``linux.pstree``
    contracts: a real ``task_struct`` carrying every member of
    `_TASK_MEMBER_TYPES` the oracle pins, a ``list_head`` at the width the
    oracle gives it, a ``cred`` with ``uid`` when the oracle pins that offset,
    and name-only stubs for the rest of the gate set and for every struct the
    emitted members point at.

    *symbols* is the de-shifted symbol table the pipeline already holds, consulted
    for the symbols `_emit_symbols` writes; the oracle's own symbols fill any it
    lacks. *banner_bytes* supplies ``linux_banner.constant_data``. *provenance* is
    the name stamped into ``metadata.linux`` so a reader can tell which leg produced
    the profile.
    """
    task_size = _layout_is_walkable(oracle)
    if task_size is None:
        return None

    store = TypeStore()
    store.base_types = required_base_types(arch)
    store.user_types.update(_shaped_user_types(oracle, arch, task_size))
    for name in _stub_type_names(store.user_types):
        store.user_types[name] = size0_tombstone("struct")

    combined: dict[str, int] = dict(oracle.symbols)
    if symbols:
        combined.update(symbols)
    _emit_symbols(store, combined, banner_bytes)

    store.metadata = _provenance_metadata(provenance)
    return store


def build_vmcoreinfo_type_store(
    facts: LayoutOracle,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
) -> TypeStore | None:
    """Build the minimal loadable `TypeStore` from a vmcoreinfo note, or decline.

    `build_layout_type_store` under the note's provenance name; *symbols* and
    *banner_bytes* are passed through. The `TypeStore` is returned so the caller can
    record its type and symbol counts; `synthesize_vmcoreinfo_isf` is the dict-only
    wrapper.
    """
    return build_layout_type_store(
        facts,
        arch,
        symbols=symbols,
        banner_bytes=banner_bytes,
        provenance=VMCOREINFO_PROVENANCE,
    )


def synthesize_vmcoreinfo_isf(
    facts: LayoutOracle,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int] | None = None,
    banner_bytes: bytes | None = None,
) -> dict[str, Any] | None:
    """Minimal loadable ISF dict from a vmcoreinfo note, or ``None`` to decline.

    A thin wrapper over `build_vmcoreinfo_type_store` for callers that want only
    the emitted document and not the `TypeStore` behind it.
    """
    store = build_vmcoreinfo_type_store(facts, arch, symbols=symbols, banner_bytes=banner_bytes)
    return None if store is None else store.to_isf_dict()
