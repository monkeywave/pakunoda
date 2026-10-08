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

Every offset comes from BTF. Pointer plausibility is the caller's `in_image`
predicate -- never an address prefix, because LA57 and arm64 move the image.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery.rbtree import rb_node_offsets, walk_rbtree

if TYPE_CHECKING:
    from collections.abc import Callable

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
    "tcp4_seq_afinfo", "tcp6_seq_afinfo", "udp4_seq_afinfo", "udp6_seq_afinfo",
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


@dataclass(frozen=True)
class _Reads:
    """The caller's injected memory accessors, bundled for internal helpers."""

    ptr: Callable[[int], int | None]
    raw: Callable[[int, int], bytes | None]
    u16: Callable[[int], int | None]
    in_image: Callable[[int], bool]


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
AFINFO_TYPE_MISSING_REFUSAL = (
    "BTF has no struct {struct}.family; the candidate cannot be validated"
)
FAMILY_MISMATCH_REFUSAL = (
    "/proc/net/{name} data {va:#x} has family {got} (expected {want})"
)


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
    layout = _resolve_layout(btf_table)
    if isinstance(layout, str):
        return {}, _refuse_all(layout)
    reads = _Reads(read_ptr_at_va, read_bytes_at_va, read_u16_at_va, in_image)
    children = _proc_net_children(init_net_va, layout, reads)
    if children is None:
        return {}, _refuse_all(WALK_FAILED_REFUSAL.format(limit=_MAX_PROC_NET_CHILDREN))
    found: dict[str, int] = {}
    refused: dict[str, str] = {}
    for target in _TARGETS:
        va, reason = _resolve_target(target, children, btf_table, reads)
        if va is not None:
            found[target.symbol] = va
        else:
            refused[target.symbol] = reason
    return found, refused


def _refuse_all(reason: str) -> dict[str, str]:
    """Refuse every target symbol with the same *reason*."""
    return dict.fromkeys(SEQ_AFINFO_SYMBOLS, reason)


def _direct_member(btf_table: BTFTypeTable, struct: str, field: str) -> BTFMember | None:
    """The named, non-bitfield member *field* of the first `struct` *struct*."""
    for t in btf_table.get_by_name(struct):
        if t.kind == BTFKind.STRUCT and t.members:
            return next((m for m in t.members if m.name == field and m.bit_size == 0), None)
    return None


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


def _resolve_layout(btf_table: BTFTypeTable) -> _ProcLayout | str:
    """All offsets from BTF, or the refusal explaining which part is missing."""
    if _direct_member(btf_table, "proc_dir_entry", "subdir") is not None \
            and not _subdir_is_rb_root(btf_table):
        return SUBDIR_NOT_RBTREE_REFUSAL
    name_kind = _member_kind(btf_table, "proc_dir_entry", "name")
    offsets = (
        btf_member_offset(btf_table, "net", "proc_net"),
        btf_member_offset(btf_table, "proc_dir_entry", "subdir"),
        btf_member_offset(btf_table, "rb_root", "rb_node"),
        btf_member_offset(btf_table, "proc_dir_entry", "subdir_node"),
        btf_member_offset(btf_table, "proc_dir_entry", "name"),
        btf_member_offset(btf_table, "proc_dir_entry", "data"),
    )
    rb = rb_node_offsets(btf_table)
    if rb is None or name_kind not in (BTFKind.PTR, BTFKind.ARRAY) \
            or any(o is None for o in offsets):
        return LAYOUT_UNAVAILABLE_REFUSAL
    proc_net, subdir, rb_root_node, subdir_node, name, data = (int(o or 0) for o in offsets)
    return _ProcLayout(
        proc_net=proc_net, subdir=subdir, rb_root_node=rb_root_node,
        subdir_node=subdir_node, name=name, name_is_pointer=name_kind == BTFKind.PTR,
        data=data, rb_left=rb.left, rb_right=rb.right,
    )


def _proc_net_children(
    init_net_va: int, layout: _ProcLayout, reads: _Reads,
) -> dict[str, list[int]] | None:
    """Map each readable child name to its `data` pointers, or None on a bad walk."""
    proc_net = reads.ptr(init_net_va + layout.proc_net)
    if not proc_net:
        return None
    nodes = walk_rbtree(
        reads.ptr(proc_net + layout.subdir + layout.rb_root_node),
        read_ptr_at=reads.ptr, left_off=layout.rb_left, right_off=layout.rb_right,
        max_nodes=_MAX_PROC_NET_CHILDREN,
    )
    if nodes is None:
        return None
    children: dict[str, list[int]] = {}
    for node in nodes:
        pde = node - layout.subdir_node
        name = _read_name(pde, layout, reads)
        data = reads.ptr(pde + layout.data)
        if name is not None and data is not None:
            children.setdefault(name, []).append(data)
    return children


def _read_name(pde: int, layout: _ProcLayout, reads: _Reads) -> str | None:
    """The entry's NUL-terminated ASCII name, inline or via pointer, or None."""
    name_va: int | None = pde + layout.name
    if layout.name_is_pointer:
        name_va = reads.ptr(pde + layout.name)
    if not name_va:
        return None
    raw = reads.raw(name_va, _MAX_NAME_LEN)
    if raw is None or b"\x00" not in raw:
        return None
    text = raw.split(b"\x00", 1)[0]
    if not text or not all(0x20 < byte < 0x7F for byte in text):
        return None
    return text.decode("ascii")


def _resolve_target(
    target: _Target,
    children: dict[str, list[int]],
    btf_table: BTFTypeTable,
    reads: _Reads,
) -> tuple[int | None, str]:
    """``(va, "")`` for an accepted target, else ``(None, refusal)``."""
    hits = children.get(target.proc_name, [])
    if not hits:
        return None, MISSING_CHILD_REFUSAL.format(name=target.proc_name)
    if len(hits) > 1:
        return None, DUPLICATE_CHILD_REFUSAL.format(name=target.proc_name, count=len(hits))
    refusal = _validate_afinfo(target, hits[0], btf_table, reads)
    return (hits[0], "") if refusal is None else (None, refusal)


def _validate_afinfo(
    target: _Target, data: int, btf_table: BTFTypeTable, reads: _Reads,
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
