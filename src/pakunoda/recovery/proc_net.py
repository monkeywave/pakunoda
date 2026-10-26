"""Recover `{tcp,udp}{4,6}_seq_afinfo` from init_net's /proc/net directory.

The four `*_seq_afinfo` objects are file-static structs with no pointer to them
anywhere a profile already knows -- except one. Each is registered as the
private `data` of its /proc/net entry: v6.1 does
``proc_create_net_data("tcp", 0444, net->proc_net, &tcp4_seq_ops, ...,
&tcp4_seq_afinfo)`` and v4.15 ``proc_create_data(afinfo->name, ...,
net->proc_net, afinfo->seq_fops, afinfo)``; either way the result is
``pde->data == &tcp4_seq_afinfo``. So the symbols are walked to, not searched
for: `init_net.proc_net` -> its `subdir` rb-tree -> the child named "tcp",
"tcp6", "udp" or "udp6" -> `data`.

A walked pointer is still only a candidate. Each is accepted only if it lies in
the kernel image (a module-resident ipv6 places `tcp6_seq_afinfo` in module
space, where it is not a vmlinux symbol) and if its `family` field reads the
address family the name promises. Every name that fails is refused on its own;
one bad entry never takes the other three with it.

The same walk also yields the nine ``*_seq_ops`` that Volatility 3's
``linux.malware.check_afinfo`` reads on >= 4.18 kernels: the entry's
``pde->seq_ops`` is the ``&tcp4_seq_ops`` argument of that very
``proc_create_net_data`` call. A seq_ops candidate is accepted only if all four
``struct seq_operations`` callbacks are kernel text (and, when the caller knows
them, text symbol starts) -- the property the plugin itself checks. The walk is
performed once and shared (`walk_proc_net`, `recover_proc_net_objects`).

Every offset comes from BTF. Pointer plausibility is the caller's `in_image`
predicate -- never an address prefix, because LA57 and arm64 move the image.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast

from pakunoda.init_task import btf_member_offset, btf_member_path_offset, btf_named_container
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery._reads import is_printable_token, read_c_string
from pakunoda.recovery.rbtree import rb_node_offsets, walk_rbtree

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Container, Iterable

    from pakunoda.parsers.btf.parser import BTFMember, BTFTypeTable

#: Linux ABI address-family constants (include/linux/socket.h). Fixed by the
#: userspace ABI on every architecture, so they are data, not arch constants.
AF_INET: int = 2
AF_INET6: int = 10

#: Upper bound on /proc/net children. A 6.1 init_net carries 54; the bound only
#: has to stop a corrupt tree from turning into an unbounded walk.
_MAX_PROC_NET_CHILDREN: int = 1024

#: Longest /proc/net entry name read. Real names are short ("tcp6",
#: "ip_tables_matches"); the bound keeps a bad pointer from reading a page.
_MAX_NAME_LEN: int = 64

#: Recovered symbol names, in a stable order.
SEQ_AFINFO_SYMBOLS: tuple[str, ...] = (
    "tcp4_seq_afinfo",
    "tcp6_seq_afinfo",
    "udp4_seq_afinfo",
    "udp6_seq_afinfo",
)


@dataclass(frozen=True)
class _Target:
    """One /proc/net entry whose `data` is a `*_seq_afinfo` symbol."""

    proc_name: str
    symbol: str
    afinfo_struct: str
    family: int


_TARGETS: tuple[_Target, ...] = (
    _Target("tcp", "tcp4_seq_afinfo", "tcp_seq_afinfo", AF_INET),
    _Target("tcp6", "tcp6_seq_afinfo", "tcp_seq_afinfo", AF_INET6),
    _Target("udp", "udp4_seq_afinfo", "udp_seq_afinfo", AF_INET),
    _Target("udp6", "udp6_seq_afinfo", "udp_seq_afinfo", AF_INET6),
)

#: /proc/net entry name -> the `struct seq_operations` its `pde->seq_ops` holds,
#: as registered by `proc_create_net{,_data}` since v4.18: tcp4_proc_init_net,
#: tcp6_proc_init_net, udp4_proc_init_net (`udp_seq_ops` is shared with
#: "udplite"), udp6_proc_init_net (shared with "udplite6"), raw_init_net,
#: raw6_init_net, arp_net_init, unix_net_init and packet_net_init. Vol3 also
#: lists `tcp_seq_ops`; no mainline /proc/net entry registers a symbol of that
#: name, so it has no entry to be walked to and is deliberately absent.
SEQ_OPS_BY_PROC_NAME: dict[str, str] = {
    "tcp": "tcp4_seq_ops",
    "tcp6": "tcp6_seq_ops",
    "udp": "udp_seq_ops",
    "udp6": "udp6_seq_ops",
    "raw": "raw_seq_ops",
    "raw6": "raw6_seq_ops",
    "arp": "arp_seq_ops",
    "unix": "unix_seq_ops",
    "packet": "packet_seq_ops",
}

#: Recovered seq_ops symbol names, in a stable order.
SEQ_OPS_SYMBOLS: tuple[str, ...] = tuple(SEQ_OPS_BY_PROC_NAME.values())

#: `struct seq_operations` callbacks. fs/seq_file.c calls all four without a
#: NULL check, so a genuine instance has every one set.
SEQ_OPERATIONS_MEMBERS: tuple[str, ...] = ("start", "stop", "next", "show")


@dataclass(frozen=True)
class _ProcLayout:
    """BTF-derived offsets needed to walk init_net's /proc/net directory."""

    proc_net: int
    subdir: int
    rb_root_node: int
    subdir_node: int
    name: int
    name_is_pointer: bool
    data: int
    rb_left: int
    rb_right: int


#: The public name for `_ProcLayout`, for modules outside this one that walk a
#: proc directory through it (`proc_dir_layout`, `children_of_pde`). An alias,
#: not a rename, so every existing reference to the private name keeps working.
ProcDirLayout = _ProcLayout


@dataclass(frozen=True)
class _Reads:
    """The caller's injected memory accessors, bundled for internal helpers."""

    ptr: Callable[[int], int | None]
    u16: Callable[[int], int | None]
    in_image: Callable[[int], bool]


@dataclass(frozen=True)
class ProcNetWalk:
    """init_net's /proc/net directory, walked once and shared by every resolver.

    `children` maps each readable entry name to every `proc_dir_entry` VA
    carrying it (more than one means the name is ambiguous); `data_offset` is
    `offsetof(struct proc_dir_entry, data)`.
    """

    children: dict[str, tuple[int, ...]]
    data_offset: int


@dataclass(frozen=True)
class ProcNetObjects:
    """Outcome of one resolver: every target symbol is in `found` or `refused`.

    `module_resident` additionally names refused symbols whose walked pointer
    lies outside the kernel image, with that pointer -- the address a
    module-aware step can pick up, since a module object is no vmlinux symbol.
    """

    found: dict[str, int] = field(default_factory=dict)
    refused: dict[str, str] = field(default_factory=dict)
    module_resident: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class _SeqOpsLayout:
    """BTF offsets of `proc_dir_entry.seq_ops` and the seq_operations callbacks."""

    pde_seq_ops: int
    callbacks: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class _TextCheck:
    """What a seq_operations callback must be: kernel text, ideally a symbol start."""

    ptr: Callable[[int], int | None]
    in_image: Callable[[int], bool]
    is_kernel_text: Callable[[int], bool]
    symbol_starts: Container[int] | None


LAYOUT_UNAVAILABLE_REFUSAL = (
    "BTF does not describe net.proc_net, proc_dir_entry.{subdir,subdir_node,name,data} "
    "or rb_node; the /proc/net directory cannot be walked"
)
SUBDIR_NOT_RBTREE_REFUSAL = (
    "proc_dir_entry.subdir is not a struct rb_root (pre-rbtree kernel with a linked "
    "subdir list); the /proc/net walk is not implemented for that layout"
)
WALK_FAILED_REFUSAL = (
    "init_net.proc_net or its subdir rb-tree could not be walked (unreadable node, "
    "cycle, or more than {limit} children)"
)
MISSING_CHILD_REFUSAL = "no /proc/net/{name} entry under init_net"
DUPLICATE_CHILD_REFUSAL = "/proc/net/{name} appears {count} times under init_net; ambiguous"
NULL_DATA_REFUSAL = "/proc/net/{name} has a NULL data pointer"
OUTSIDE_IMAGE_REFUSAL = (
    "/proc/net/{name} data {va:#x} lives outside the kernel image "
    "(module-resident, e.g. ipv6 built as a module)"
)
AFINFO_TYPE_MISSING_REFUSAL = "BTF has no struct {struct}.family; the candidate cannot be validated"
FAMILY_MISMATCH_REFUSAL = "/proc/net/{name} data {va:#x} has family {got} (expected {want})"
PDE_SEQ_OPS_MISSING_REFUSAL = (
    "BTF has no proc_dir_entry.seq_ops (pre-4.18 kernel, where seq_ops lived in "
    "the *_seq_afinfo); no /proc/net entry records its seq_operations"
)
SEQ_OPERATIONS_TYPE_MISSING_REFUSAL = (
    "BTF does not describe struct seq_operations.{start,stop,next,show}; "
    "a seq_ops candidate cannot be validated"
)
UNREADABLE_SEQ_OPS_REFUSAL = "/proc/net/{name} seq_ops pointer could not be read"
NULL_SEQ_OPS_REFUSAL = "/proc/net/{name} has a NULL seq_ops pointer"
SEQ_OPS_OUTSIDE_IMAGE_REFUSAL = (
    "/proc/net/{name} seq_ops {va:#x} lives outside the kernel image "
    "(module-resident, e.g. ipv6 or af_packet built as a module)"
)
SEQ_OPS_CALLBACK_REFUSAL = "/proc/net/{name} seq_ops {va:#x}: .{member} {reason}"
#: The same two refusals keyed by a full display path (``/proc/modules``),
#: derived so the /proc/net wording cannot drift from them.
_SEQ_OPS_OUTSIDE_IMAGE_AT = SEQ_OPS_OUTSIDE_IMAGE_REFUSAL.replace("/proc/net/{name}", "{path}")
_SEQ_OPS_CALLBACK_AT = SEQ_OPS_CALLBACK_REFUSAL.replace("/proc/net/{name}", "{path}")


# --- Shared walk -------------------------------------------------------------


def walk_proc_net(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
) -> ProcNetWalk | str:
    """Walk init_net's /proc/net once; the walk, or the refusal for every target."""
    layout = _resolve_layout(btf_table)
    if isinstance(layout, str):
        return layout
    children = _proc_net_children(init_net_va, layout, read_ptr_at_va, read_bytes_at_va)
    if children is None:
        return WALK_FAILED_REFUSAL.format(limit=_MAX_PROC_NET_CHILDREN)
    return ProcNetWalk(children=children, data_offset=layout.data)


def recover_proc_net_objects(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
    read_u16_at_va: Callable[[int], int | None],
    in_image: Callable[[int], bool],
    is_kernel_text: Callable[[int], bool],
    text_symbol_starts: Container[int] | None,
) -> tuple[ProcNetObjects, ProcNetObjects]:
    """``(afinfo, seq_ops)`` resolved from a single /proc/net walk."""
    walk = walk_proc_net(
        init_net_va,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        read_bytes_at_va=read_bytes_at_va,
    )
    afinfo = resolve_seq_afinfo(
        walk,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        read_u16_at_va=read_u16_at_va,
        in_image=in_image,
    )
    seq_ops = resolve_seq_ops(
        walk,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        in_image=in_image,
        is_kernel_text=is_kernel_text,
        text_symbol_starts=text_symbol_starts,
    )
    return afinfo, seq_ops


# --- *_seq_afinfo ------------------------------------------------------------


def recover_seq_afinfo(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
    read_u16_at_va: Callable[[int], int | None],
    in_image: Callable[[int], bool],
) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``(found, refused)``: runtime VA and refusal reason per symbol name.

    Every name in `SEQ_AFINFO_SYMBOLS` lands in exactly one of the two dicts.
    """
    walk = walk_proc_net(
        init_net_va,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        read_bytes_at_va=read_bytes_at_va,
    )
    objects = resolve_seq_afinfo(
        walk,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        read_u16_at_va=read_u16_at_va,
        in_image=in_image,
    )
    return objects.found, objects.refused


def resolve_seq_afinfo(
    walk: ProcNetWalk | str,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_u16_at_va: Callable[[int], int | None],
    in_image: Callable[[int], bool],
) -> ProcNetObjects:
    """The four `*_seq_afinfo` from an already performed walk."""
    if isinstance(walk, str):
        return ProcNetObjects(refused=_refuse_all(walk))
    reads = _Reads(read_ptr_at_va, read_u16_at_va, in_image)
    out = ProcNetObjects()
    for target in _TARGETS:
        data_hits = _data_pointers(walk, target.proc_name, read_ptr_at_va)
        va, reason = _resolve_target(target, data_hits, btf_table, reads)
        _record(out, target.symbol, va, reason)
        if va is None and data_hits and _is_module_resident(data_hits, in_image):
            out.module_resident[target.symbol] = data_hits[0]
    return out


def _refuse(symbols: Iterable[str], reason: str) -> dict[str, str]:
    """Refuse every one of *symbols* with the same *reason*."""
    return dict.fromkeys(symbols, reason)


def _refuse_all(reason: str) -> dict[str, str]:
    """Refuse every target symbol with the same *reason*."""
    return _refuse(SEQ_AFINFO_SYMBOLS, reason)


def _record(out: ProcNetObjects, symbol: str, va: int | None, reason: str) -> None:
    """File *symbol* under found (when *va* is set) or refused."""
    if va is not None:
        out.found[symbol] = va
    else:
        out.refused[symbol] = reason


def _is_module_resident(hits: tuple[int, ...], in_image: Callable[[int], bool]) -> bool:
    """True for a single non-NULL walked pointer outside the kernel image."""
    return len(hits) == 1 and hits[0] != 0 and not in_image(hits[0])


def _data_pointers(
    walk: ProcNetWalk,
    proc_name: str,
    read_ptr: Callable[[int], int | None],
) -> tuple[int, ...]:
    """Every readable `data` of the entries named *proc_name*."""
    values = (read_ptr(pde + walk.data_offset) for pde in walk.children.get(proc_name, ()))
    return tuple(v for v in values if v is not None)


def _direct_member(btf_table: BTFTypeTable, struct: str, field: str) -> BTFMember | None:
    """The named, non-bitfield member *field* of the first `struct` *struct*."""
    container = btf_named_container(btf_table, struct)
    if container is None:
        return None
    return next((m for m in container.members if m.name == field and m.bit_size == 0), None)


def _member_kind(btf_table: BTFTypeTable, struct: str, field: str) -> BTFKind | None:
    """The resolved (typedef/qualifier-stripped) kind of *struct.field*."""
    member = _direct_member(btf_table, struct, field)
    return None if member is None else btf_table.resolve_type(member.type_id).kind


def _subdir_is_rb_root(btf_table: BTFTypeTable) -> bool:
    """True when `proc_dir_entry.subdir` is a `struct rb_root`."""
    member = _direct_member(btf_table, "proc_dir_entry", "subdir")
    if member is None:
        return False
    resolved = btf_table.resolve_type(member.type_id)
    return resolved.kind == BTFKind.STRUCT and resolved.name == "rb_root"


def proc_dir_layout(btf_table: BTFTypeTable) -> _ProcLayout | str:
    """The BTF offsets `children_of_pde` walks with, or the refusal naming what is missing."""
    return _resolve_layout(btf_table)


def _resolve_layout(btf_table: BTFTypeTable) -> _ProcLayout | str:
    """All offsets from BTF, or the refusal explaining which part is missing."""
    if _direct_member(btf_table, "proc_dir_entry", "subdir") is not None and not _subdir_is_rb_root(
        btf_table
    ):
        return SUBDIR_NOT_RBTREE_REFUSAL
    name_kind = _member_kind(btf_table, "proc_dir_entry", "name")
    offsets = _layout_offsets(btf_table)
    rb = rb_node_offsets(btf_table)
    if (
        rb is None
        or name_kind not in (BTFKind.PTR, BTFKind.ARRAY)
        or any(o is None for o in offsets)
    ):
        return LAYOUT_UNAVAILABLE_REFUSAL
    proc_net, subdir, rb_root_node, subdir_node, name, data = (int(o or 0) for o in offsets)
    return _ProcLayout(
        proc_net=proc_net,
        subdir=subdir,
        rb_root_node=rb_root_node,
        subdir_node=subdir_node,
        name=name,
        name_is_pointer=name_kind == BTFKind.PTR,
        data=data,
        rb_left=rb.left,
        rb_right=rb.right,
    )


def _layout_offsets(btf_table: BTFTypeTable) -> tuple[int | None, ...]:
    """``(proc_net, subdir, rb_root_node, subdir_node, name, data)`` offsets, None if absent."""
    return (
        btf_member_offset(btf_table, "net", "proc_net"),
        btf_member_offset(btf_table, "proc_dir_entry", "subdir"),
        btf_member_offset(btf_table, "rb_root", "rb_node"),
        btf_member_offset(btf_table, "proc_dir_entry", "subdir_node"),
        btf_member_offset(btf_table, "proc_dir_entry", "name"),
        btf_member_offset(btf_table, "proc_dir_entry", "data"),
    )


def _proc_net_children(
    init_net_va: int,
    layout: _ProcLayout,
    read_ptr: Callable[[int], int | None],
    read_bytes: Callable[[int, int], bytes | None],
) -> dict[str, tuple[int, ...]] | None:
    """Map each readable child name to its `proc_dir_entry` VAs, or None on a bad walk."""
    proc_net = read_ptr(init_net_va + layout.proc_net)
    if not proc_net:
        return None
    return children_of_pde(proc_net, layout, read_ptr, read_bytes)


def children_of_pde(
    pde_va: int,
    layout: _ProcLayout,
    read_ptr: Callable[[int], int | None],
    read_bytes: Callable[[int, int], bytes | None],
) -> dict[str, tuple[int, ...]] | None:
    """Each readable child name of the directory *pde_va* -> its entry VAs; None on a bad walk.

    Any `proc_dir_entry` directory, not only /proc/net: `proc_modules` walks
    ``proc_root`` with it. *layout* is `proc_dir_layout`.
    """
    nodes = walk_rbtree(
        read_ptr(pde_va + layout.subdir + layout.rb_root_node),
        read_ptr_at=read_ptr,
        left_off=layout.rb_left,
        right_off=layout.rb_right,
        max_nodes=_MAX_PROC_NET_CHILDREN,
    )
    if nodes is None:
        return None
    children: dict[str, tuple[int, ...]] = {}
    for node in nodes:
        pde = node - layout.subdir_node
        name = _read_name(pde, layout, read_ptr, read_bytes)
        if name is not None:
            children[name] = (*children.get(name, ()), pde)
    return children


def _read_name(
    pde: int,
    layout: _ProcLayout,
    read_ptr: Callable[[int], int | None],
    read_bytes: Callable[[int, int], bytes | None],
) -> str | None:
    """The entry's NUL-terminated ASCII name, inline or via pointer, or None."""
    name_va: int | None = pde + layout.name
    if layout.name_is_pointer:
        name_va = read_ptr(pde + layout.name)
    if not name_va:
        return None
    return read_c_string(read_bytes, name_va, _MAX_NAME_LEN, is_printable_token)


def _single_hit(proc_name: str, hits: tuple[int, ...]) -> int | str:
    """The one value walked for *proc_name*, or the missing/ambiguous refusal."""
    if not hits:
        return MISSING_CHILD_REFUSAL.format(name=proc_name)
    if len(hits) > 1:
        return DUPLICATE_CHILD_REFUSAL.format(name=proc_name, count=len(hits))
    return hits[0]


def _resolve_target(
    target: _Target,
    data_hits: tuple[int, ...],
    btf_table: BTFTypeTable,
    reads: _Reads,
) -> tuple[int | None, str]:
    """``(va, "")`` for an accepted target, else ``(None, refusal)``."""
    data = _single_hit(target.proc_name, data_hits)
    if isinstance(data, str):
        return None, data
    refusal = _validate_afinfo(target, data, btf_table, reads)
    return (data, "") if refusal is None else (None, refusal)


def _validate_afinfo(
    target: _Target,
    data: int,
    btf_table: BTFTypeTable,
    reads: _Reads,
) -> str | None:
    """None when *data* is an in-image afinfo of the right family, else the refusal."""
    name = target.proc_name
    if data == 0:
        return NULL_DATA_REFUSAL.format(name=name)
    if not reads.in_image(data):
        return OUTSIDE_IMAGE_REFUSAL.format(name=name, va=data)
    family_off = btf_member_offset(btf_table, target.afinfo_struct, "family")
    if family_off is None:
        return AFINFO_TYPE_MISSING_REFUSAL.format(struct=target.afinfo_struct)
    family = reads.u16(data + family_off)
    if family != target.family:
        return FAMILY_MISMATCH_REFUSAL.format(name=name, va=data, got=family, want=target.family)
    return None


# --- *_seq_ops ---------------------------------------------------------------


def recover_seq_ops(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
    in_image: Callable[[int], bool],
    is_kernel_text: Callable[[int], bool],
    text_symbol_starts: Container[int] | None,
) -> ProcNetObjects:
    """The nine `*_seq_ops` (`SEQ_OPS_SYMBOLS`) walked to from init_net's /proc/net.

    Every name lands in exactly one of `found` / `refused`. When the walk is
    not needed for anything else this is the entry point; otherwise walk once
    with `walk_proc_net` and call `resolve_seq_ops`.
    """
    walk = walk_proc_net(
        init_net_va,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        read_bytes_at_va=read_bytes_at_va,
    )
    return resolve_seq_ops(
        walk,
        btf_table=btf_table,
        read_ptr_at_va=read_ptr_at_va,
        in_image=in_image,
        is_kernel_text=is_kernel_text,
        text_symbol_starts=text_symbol_starts,
    )


def resolve_seq_ops(
    walk: ProcNetWalk | str,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    in_image: Callable[[int], bool],
    is_kernel_text: Callable[[int], bool],
    text_symbol_starts: Container[int] | None,
    symbols: Collection[str] | None = None,
) -> ProcNetObjects:
    """The nine `*_seq_ops` from an already performed walk.

    *symbols*, when given, limits the classification to those names; a
    whole-walk refusal still names all nine.
    """
    if isinstance(layout := _resolve_seq_ops_layout(btf_table), str):
        return ProcNetObjects(refused=_refuse_all_seq_ops(layout))
    check = _TextCheck(read_ptr_at_va, in_image, is_kernel_text, text_symbol_starts)
    return _resolve_seq_ops_with(walk, layout, check, symbols)


def _refuse_all_seq_ops(reason: str) -> dict[str, str]:
    """Refuse every seq_ops symbol with the same *reason*."""
    return _refuse(SEQ_OPS_SYMBOLS, reason)


def _resolve_seq_ops_layout(btf_table: BTFTypeTable) -> _SeqOpsLayout | str:
    """`proc_dir_entry.seq_ops` (inside an anonymous union) and callback offsets."""
    pde_seq_ops = btf_member_path_offset(btf_table, "proc_dir_entry", "seq_ops")
    if pde_seq_ops is None:
        return PDE_SEQ_OPS_MISSING_REFUSAL
    callbacks = seq_operations_offsets(btf_table)
    if callbacks is None:
        return SEQ_OPERATIONS_TYPE_MISSING_REFUSAL
    return _SeqOpsLayout(pde_seq_ops=pde_seq_ops, callbacks=callbacks)


def seq_operations_offsets(btf_table: BTFTypeTable) -> tuple[tuple[str, int], ...] | None:
    """``(member, offset)`` of each `SEQ_OPERATIONS_MEMBERS` callback, or None."""
    offsets = [btf_member_offset(btf_table, "seq_operations", m) for m in SEQ_OPERATIONS_MEMBERS]
    if any(o is None for o in offsets):
        return None
    pairs = zip(SEQ_OPERATIONS_MEMBERS, offsets, strict=True)
    return tuple((member, int(offset or 0)) for member, offset in pairs)


def read_seq_ops_callbacks(
    ops_va: int,
    callbacks: tuple[tuple[str, int], ...],
    read_ptr_at_va: Callable[[int], int | None],
) -> tuple[int, ...] | None:
    """The callbacks of the seq_operations at *ops_va*; None if any is unreadable or NULL.

    NULL is refused like unreadable: seq_file calls all four unconditionally.
    *callbacks* is `seq_operations_offsets`, resolved once by the caller.
    """
    values = [read_ptr_at_va(ops_va + offset) for _, offset in callbacks]
    return cast("tuple[int, ...]", tuple(values)) if all(values) else None


def _resolve_seq_ops_with(
    walk: ProcNetWalk | str,
    layout: _SeqOpsLayout,
    check: _TextCheck,
    symbols: Collection[str] | None = None,
) -> ProcNetObjects:
    """Classify every seq_ops target (or just *symbols*) against one walk."""
    if isinstance(walk, str):
        return ProcNetObjects(refused=_refuse_all_seq_ops(walk))
    out = ProcNetObjects()
    for proc_name, symbol in SEQ_OPS_BY_PROC_NAME.items():
        if symbols is not None and symbol not in symbols:
            continue
        ops = _seq_ops_pointer(proc_name, walk, layout, check.ptr)
        if isinstance(ops, str):
            out.refused[symbol] = ops
            continue
        if not check.in_image(ops):
            out.module_resident[symbol] = ops
        reason = _validate_seq_ops(proc_name, ops, layout, check)
        _record(out, symbol, None if reason else ops, reason)
    return out


def _seq_ops_pointer(
    proc_name: str,
    walk: ProcNetWalk,
    layout: _SeqOpsLayout,
    read_ptr: Callable[[int], int | None],
) -> int | str:
    """The non-NULL `seq_ops` of the single entry *proc_name*, or the refusal."""
    pde = _single_hit(proc_name, walk.children.get(proc_name, ()))
    if isinstance(pde, str):
        return pde
    ops = read_ptr(pde + layout.pde_seq_ops)
    if ops is None:
        return UNREADABLE_SEQ_OPS_REFUSAL.format(name=proc_name)
    if ops == 0:
        return NULL_SEQ_OPS_REFUSAL.format(name=proc_name)
    return ops


def _validate_seq_ops(
    proc_name: str,
    ops: int,
    layout: _SeqOpsLayout,
    check: _TextCheck,
) -> str:
    """Empty when *ops* is an in-image seq_operations of text callbacks, else why not."""
    return _validate_callbacks(f"/proc/net/{proc_name}", ops, layout.callbacks, check)


def seq_operations_refusal(
    path: str,
    ops: int,
    callbacks: tuple[tuple[str, int], ...],
    *,
    read_ptr: Callable[[int], int | None],
    in_image: Callable[[int], bool],
    is_kernel_text: Callable[[int], bool],
) -> str:
    """Empty when *ops* is an in-image seq_operations of text callbacks, else why not.

    The `resolve_seq_ops` check for a seq_operations reached some other way
    than through `proc_dir_entry.seq_ops`. *path* is the full /proc path the
    reason names (``"/proc/modules"``), and *callbacks* is
    `seq_operations_offsets`. No symbol-start test: the caller
    has no table that would name the callbacks.
    """
    check = _TextCheck(read_ptr, in_image, is_kernel_text, None)
    return _validate_callbacks(path, ops, callbacks, check)


def _validate_callbacks(
    path: str,
    ops: int,
    callbacks: tuple[tuple[str, int], ...],
    check: _TextCheck,
) -> str:
    """`_validate_seq_ops` over explicit *callbacks* offsets; *path* is the full /proc path."""
    if not check.in_image(ops):
        return _SEQ_OPS_OUTSIDE_IMAGE_AT.format(path=path, va=ops)
    for member, offset in callbacks:
        reason = _callback_refusal(check.ptr(ops + offset), check)
        if reason:
            return _SEQ_OPS_CALLBACK_AT.format(
                path=path,
                va=ops,
                member=member,
                reason=reason,
            )
    return ""


def _callback_refusal(fn: int | None, check: _TextCheck) -> str:
    """Empty when *fn* is a kernel-text (symbol-start) callback, else why not."""
    if fn is None:
        return "could not be read"
    if fn == 0:
        return "is NULL (seq_file calls every seq_operations callback unconditionally)"
    if not check.is_kernel_text(fn):
        return f"{fn:#x} is not kernel text"
    if check.symbol_starts is not None and fn not in check.symbol_starts:
        return f"{fn:#x} is not a text symbol start"
    return ""
