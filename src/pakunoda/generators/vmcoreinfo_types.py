"""Synthesize a minimal loadable Volatility 3 ISF from a vmcoreinfo note.

When BTF is absent, the usual no-BTF answer is to borrow a near-match donor
profile from the corpus. A cross-validated vmcoreinfo note beats that: the
kernel printed its own ``OFFSET(task_struct.pid)`` and ``SIZE(task_struct)``,
so the layout is this exact build's rather than a neighbour's. This module
turns those measurements into the smallest ISF that Volatility 3
``linux.pslist`` can actually run against.

"Smallest" is defined by `core.vol3_contract`, not guessed. Two gates decide
loadability: ``LinuxKernelIntermedSymbols`` calls ``set_type_class`` for a
fixed set of type names and raises if one is absent -- but reads nothing else,
so those types are emitted as empty name-only stubs -- and ``linux.pslist``
then walks a genuinely-shaped ``task_struct`` by member. Only ``task_struct``,
``list_head`` and ``cred`` therefore carry real fields; everything else the
gate names is a tombstone that exists solely to let the table construct.

``list_head`` used to be the one layout this module asserted without measuring
-- two pointers, 16 bytes -- on the grounds that the C definition fixes it. The
definition does fix the *shape*; it does not fix the width, and 16 bytes is
true only of an LP64 kernel. The note settles it instead: every one of the 28
notes measured across kernels 2.6.26 to 6.19.10 on i386, x86-64 and aarch64
publishes both ``SIZE(list_head)`` and ``OFFSET(list_head.prev)``, and the i386
pair reads 8 and 4 where the 64-bit pair reads 16 and 8. So this module reads
them, and falls back to ``arch.pointer_size`` only for a note that omits them --
see `_list_head_layout`.

``task_struct.comm`` is the remaining asserted constant -- ``TASK_COMM_LEN`` has
been 16 since before the kernels this project targets, and no note publishes it
-- and every other ``task_struct`` member is emitted only at an offset the note
actually published.

The emitter reads its input through `core.layout_claims.LayoutOracle` -- two
layout lookups and a symbol table -- rather than the concrete
`core.vmcoreinfo.VMCoreinfoFacts`, which satisfies that Protocol unchanged. So
the layout-recovery legs, which arrive at the same offsets from anchors, code
or a CRC-certified donor, hand a `core.layout_claims.RecoveredLayout` to
`build_layout_type_store` and get the same Volatility-loadable profile out;
`build_vmcoreinfo_type_store` is that function with the note's provenance
name, byte-identical to what it emitted before the Protocol existed.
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

#: The number of pointers in ``struct list_head`` -- ``next`` and ``prev``.
#: This, and not a byte count, is what ``include/linux/types.h`` actually fixes:
#: the 16 bytes it comes to is a property of LP64, not of the definition, and an
#: i386 kernel's ``list_head`` is 8. Used only to derive the fallback layout in
#: `_list_head_layout` when a note publishes no ``SIZE(list_head)``; every note
#: measured so far publishes one, so this is the safety net and not the answer.
_LIST_HEAD_POINTERS = 2

#: The ``set_type_class`` gate: `LinuxKernelIntermedSymbols.__init__` looks each
#: of these up by name and raises if one is missing, before any plugin runs. The
#: names are read from the contract rather than restated so the two cannot
#: drift; the optional ones are the profile's ``optional_set_type_class`` set,
#: skipped silently when absent, so they need no stub.
#:
#: An alias for `core.vol3_contract.TYPE_CLASS_GATE` rather than a second copy
#: of the key. The local name is kept because it reads better at the two use
#: sites in this module and because it is what this module's comments cite.
_GATE_CONTRACT = TYPE_CLASS_GATE

#: The one symbol whose address the automagic layer reads as the directory-table
#: base. Derived from the contract's ordered ``_DTB_ANSWERS`` group -- each is a
#: single-name alternative -- rather than restated, so a new DTB spelling added
#: there flows here and the order cannot drift. Emitting one is enough; the
#: stacker takes ``.address`` off whichever it finds first, and the contract
#: order (``init_top_pgt`` before the ``swapper_pg_dir`` fallback) is the one
#: Volatility itself prefers.
_DTB_SYMBOL_PREFERENCE: tuple[str, ...] = tuple(
    next(iter(group)) for group in _DTB_ANSWERS
)

#: The struct-typed globals the automagic ``LinuxStacker`` dereferences by name,
#: mapped to the type each takes. All three are hard requirements of that gate
#: -- a profile missing one is reported BROKEN before any plugin runs -- but the
#: stacker reads only their *address*, so the struct types are the name-only
#: stubs the gate set already carries. ``linux_banner`` and the DTB symbol are
#: emitted separately: the first needs ``constant_data``, the second a base
#: type. Each is emitted only when its address is known.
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


#: Every ``task_struct`` member `linux.pslist` or `linux.pstree` may walk,
#: mapped to the ISF type descriptor it takes. Only the members the oracle
#: actually has an offset for are emitted, but each needs a fixed type when it
#: is: ``comm`` is the process name array, the pointers reach other structs
#: (each of which is at least a stub -- see `_referenced_struct_names`), and
#: ``tasks`` is the embedded list node the walk threads through. Pointer
#: subtypes are named rather than ``void`` so a reader of the profile sees what
#: the field points at.
#:
#: The second half of the table is the `linux.pstree` contract and the members
#: the layout-recovery legs can pin (`core.vol3_contract`: the stacker reads
#: ``comm``/``pid``/``active_mm``/``tasks``/``files``, pstree adds
#: ``ptrace``/``ptraced``/``ptrace_entry``). A note never publishes them, so the
#: vmcoreinfo leg's output is unchanged by their presence here.
_TASK_MEMBER_TYPES: dict[str, dict[str, Any]] = {
    "comm": _char_array(TASK_COMM_LEN),
    "pid": _base("int"),
    "tgid": _base("int"),
    "tasks": _struct("list_head"),
    "real_parent": _ptr(_struct("task_struct")),
    "parent": _ptr(_struct("task_struct")),
    "mm": _ptr(_struct("mm_struct")),
    # The idle task borrows an address space through ``active_mm``; the
    # automagic stacker reads it by name when it builds its first task object,
    # so a profile without it fails the load gate even though pslist never
    # touches it.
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

    Vol3 does not need ``pid``, ``signal_struct``, ``sighand_struct`` or
    ``nsproxy`` by name, so the gate set carries no stub for them -- but a
    pointer to an undefined type is a dangling reference the validator reports.
    The emitter therefore stubs whatever the emitted members actually point at,
    which for a note's member set is already covered by the gate.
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

    `core.vol3_contract.mandatory_type_class_names`, which is the *union* over
    `core.vol3_contract.SUPPORTED_VOL_BUILDS` and the same answer
    `generators.dwarfdump_isf.REQUIRED_TYPE_CLASSES` is built from. The two
    pre-BTF legs asking one function is the point: they used to answer this
    question two different ways -- a derivation here, a hand-maintained literal
    there -- which agreed at 23 names each until the literal went stale against
    the pinned pip 2.27.0 and stopped agreeing with Volatility.

    This was previously scoped to `core.vol3_contract.DEFAULT_VOL_BUILD` on the
    argument that the union was one tombstone larger and that emitting it would
    make this path more generous than the BTF path. The tombstone in question
    was ``module_sect_attr``, and the measured cost of *not* emitting it was an
    i386 profile the pinned Volatility refused to construct a symbol table
    from. One surplus size-0 entry against one unloadable profile is not a
    trade; the union is simply right for an emitter, and
    `mandatory_type_class_names` carries the full argument.
    """
    return frozenset(mandatory_type_class_names())


def _list_head_layout(
    oracle: LayoutOracle, arch: ArchDefinition
) -> tuple[int, int, int]:
    """``(size, next_offset, prev_offset)`` for ``list_head``, read from the note.

    The note is the authority here, not this module. ``SIZE(list_head)`` and
    ``OFFSET(list_head.next)``/``OFFSET(list_head.prev)`` appear in all 28
    measured notes, and they are what tells an i386 kernel's 8-byte node apart
    from a 64-bit one's 16-byte node -- a distinction no C definition and no
    architecture table can make on the emitting kernel's behalf, because it is
    the emitting kernel's own build that decides it.

    The three keys are adopted as a unit. Mixing a published size with a derived
    offset, or the reverse, could describe a node that no kernel has: a
    16-byte-wide struct with ``prev`` at 4 is not a wrong guess so much as an
    incoherent one, and Volatility would walk it backwards into the middle of a
    pointer. So a note missing any of the three falls back entirely to *arch*,
    where the two pointers of `_LIST_HEAD_POINTERS` at ``arch.pointer_size``
    each are at least self-consistent.
    """
    size = oracle.struct_size("list_head")
    next_offset = oracle.member_offset("list_head", "next")
    prev_offset = oracle.member_offset("list_head", "prev")
    if size is None or next_offset is None or prev_offset is None:
        width = arch.pointer_size
        return _LIST_HEAD_POINTERS * width, 0, width
    return size, next_offset, prev_offset


def _list_head_type(oracle: LayoutOracle, arch: ArchDefinition) -> dict[str, Any]:
    """The synthetic ``struct list_head`` -- two self-pointers, at measured offsets."""
    size, next_offset, prev_offset = _list_head_layout(oracle, arch)
    return {
        "kind": "struct",
        "size": size,
        "fields": {
            "next": {"type": _ptr(_struct("list_head")), "offset": next_offset},
            "prev": {"type": _ptr(_struct("list_head")), "offset": prev_offset},
        },
    }


def _task_struct_type(oracle: LayoutOracle, size: int) -> dict[str, Any]:
    """A genuinely-shaped ``task_struct`` from the note's published offsets.

    Every member the note gives an ``OFFSET()`` for and that `linux.pslist`
    knows how to walk is emitted at that offset with its fixed type; members
    the note omitted are simply absent, which is what the structural probe then
    judges the profile on.
    """
    fields: dict[str, dict[str, Any]] = {}
    for member, descriptor in _TASK_MEMBER_TYPES.items():
        offset = oracle.member_offset("task_struct", member)
        if offset is not None:
            fields[member] = {"type": descriptor, "offset": offset}
    return {"kind": "struct", "size": size, "fields": fields}


#: The ``kuid_t``/``kgid_t`` ids of ``struct cred`` in declaration order, each
#: a 4-byte wrapper. ``uid`` is the one the emitter requires; the rest of
#: `CRED_ID_MEMBERS` are emitted whenever the oracle pins them, because
#: `linux.pslist` in Volatility 3 2.28 reads ``gid``/``euid``/``egid`` by name
#: alongside ``uid`` (measured: a ``cred`` carrying only ``uid`` makes pslist
#: raise on ``cred.gid``).
_CRED_ID_WIDTH = 4


def _cred_type(oracle: LayoutOracle) -> dict[str, Any] | None:
    """``cred`` carrying ``uid`` and every other id the oracle pins, or ``None``.

    ``uid`` is ``kuid_t``, a one-word wrapper the plugin does not dereference on
    the pslist path, so it is typed as the ``unsigned int`` it wraps rather than
    pulled in as another struct. The offset must come from the note: emitting
    ``uid`` at a guessed offset 0 would make `linux.pslist` read a UID from the
    wrong place and print it with no warning -- the confidently-wrong answer the
    project treats as worse than a missing one. When the note omits it, this
    declines and the caller falls ``cred`` back to a name-only stub, which
    pslist's basic PID/PPID/COMM output does not need. The size follows
    ``SIZE(cred)`` when the note gives one, else just spans the members.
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
        name: {"type": _base("unsigned int"), "offset": offset}
        for name, offset in offsets.items()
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
    matches the profile to the dump on ``linux_banner``, reads a DTB address,
    and on a 32-bit target reads ``pkmap_count``'s element count to pick a
    paging layer. Each is written only if *combined* carries its address, so a
    note with no symbol overlap yields a typed-but-symbol-less profile rather
    than dangling addresses. ``linux_banner`` gains ``constant_data`` only when
    the banner bytes are in hand -- the layer matches on exactly that field.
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

    Volatility's 32-bit stacker reads this symbol's element *count* to
    choose between its PAE and two-level paging layers, and reads it
    inside ``stack()`` with no guard -- so the descriptor has to be an
    ``array`` or nothing at all. `pkmap_count_descriptor` derives
    ``LAST_PKMAP`` from the symbol's own span in *combined*; no
    ``btf_type`` is passed because this leg has no type table. Omitting
    the symbol, which is what this function did before, does not crash
    -- Volatility guards its branch on the name being present -- but it
    silently selects the two-level layer, which is wrong on a
    ``CONFIG_X86_PAE`` kernel and says so nowhere.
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
    if any(
        oracle.member_offset("task_struct", m) is None
        for m in LOAD_BEARING_TASK_MEMBERS
    ):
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

    *symbols* is the de-shifted symbol table the pipeline already holds,
    consulted for ``init_task``, ``linux_banner`` and the DTB address; the
    oracle's own symbols fill any it lacks. *banner_bytes* supplies
    ``linux_banner.constant_data``. *provenance* is the name stamped into
    ``metadata.linux`` so a reader can tell which leg produced the profile.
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

    `build_layout_type_store` under the note's provenance name -- the
    vmcoreinfo leg's entry point, kept under its own name and signature so the
    pipeline and its tests read as they always have. *facts* is typed as the
    Protocol rather than `core.vmcoreinfo.VMCoreinfoFacts` because that is all
    the emitter reads of it; a note satisfies the Protocol unchanged.

    The `TypeStore` is returned rather than only its ISF dict so the caller can
    record it on the pipeline result, where the profile's type and symbol counts
    are read from -- `synthesize_vmcoreinfo_isf` is the dict-only wrapper.

    *symbols* is the de-shifted symbol table the pipeline already holds
    (kallsyms merged with the note's own), consulted for ``init_task``,
    ``linux_banner`` and the DTB address; the note's own symbols fill any it
    lacks. *banner_bytes* supplies ``linux_banner.constant_data``. Both are
    optional so the generator can be exercised on facts alone.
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
    store = build_vmcoreinfo_type_store(
        facts, arch, symbols=symbols, banner_bytes=banner_bytes
    )
    return None if store is None else store.to_isf_dict()
