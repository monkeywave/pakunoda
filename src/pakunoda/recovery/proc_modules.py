"""Reach the ``modules`` iterators by address, through /proc/modules.

With ``CONFIG_KALLSYMS=n`` only ``__ksymtab`` names survive, and none of the
functions that take ``&modules`` is exported, so `code_anchored` has nothing
to read by name. The kernel still keeps a pointer path to two of them::

    init_net.proc_net            (the /proc/net directory entry)
      .parent                    == &proc_root
      subdir child "modules"     (proc_create("modules", ..., &modules_proc_ops))
      .proc_ops->proc_open       (>= 5.6; .proc_fops->open before)
                                 == modules_open: seq_open(file, &modules_op)
      modules_op.start / .next   == m_start / m_next, which take &modules

Every hop is a pointer read except one: ``modules_op`` is not stored anywhere,
it is an argument. It is read off the decoded ``modules_open`` body as the
address materialised into the *second* argument register
(`ArchDefinition.arg_registers`), and that is only a nomination: it must also
validate as a ``struct seq_operations`` whose four callbacks are kernel text,
and exactly one such address must remain. Data references carry no call
boundaries, so "before the ``seq_open`` call" is enforced by that conjunction
rather than by instruction order -- ``modules_open`` puts nothing else in that
register.

What comes back is the decoded ``.start`` and ``.next`` bodies, labelled with
`code_anchored.PROC_MODULES_CHAIN`. They nominate ``modules``; they never
decide it (`code_anchored.recover_modules_by_xref` does). Every offset comes
from BTF and every read through the injected `ProcModulesReads`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset, btf_member_path_offset
from pakunoda.recovery.code_anchored import (
    PROC_MODULES_CHAIN,
    LabelledBody,
    address_targets_into,
    decode_whole_at,
)
from pakunoda.recovery.proc_net import (
    children_of_pde,
    proc_dir_layout,
    read_seq_ops_callbacks,
    seq_operations_offsets,
    seq_operations_refusal,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.proc_net import ProcDirLayout

#: The /proc entry whose seq_operations iterate ``modules``.
MODULES_ENTRY: str = "modules"
#: Its full path, as `seq_operations_refusal` names it.
_MODULES_ENTRY_PATH: str = "/proc/modules"
#: The seq_operations callbacks whose bodies take ``&modules``.
ITERATOR_CALLBACKS: tuple[str, ...] = ("start", "next")
#: ``seq_open(file, &modules_op)``: the seq_operations is argument 2.
_SEQ_OPEN_OPS_ARGUMENT: int = 1


@dataclass(frozen=True)
class OpenSlot:
    """Where a /proc entry keeps its open callback: ``pde.<pde_member>-><open_member>``."""

    pde_member: str
    ops_struct: str
    open_member: str


#: Newest layout first; the first whose members BTF describes is used.
#: v5.6 moved /proc entries from ``file_operations`` to ``proc_ops``, and 6.x
#: puts ``proc_ops`` inside an anonymous union (hence the path lookup).
OPEN_SLOTS: tuple[OpenSlot, ...] = (
    OpenSlot("proc_ops", "proc_ops", "proc_open"),
    OpenSlot("proc_fops", "file_operations", "open"),
)

NO_LAYOUT_REFUSAL = (
    "BTF describes neither proc_dir_entry.proc_ops->proc_open nor "
    "proc_dir_entry.proc_fops->open, proc_dir_entry.parent, or seq_operations; "
    "/proc/modules cannot be followed"
)
NO_ARG_REGISTER_REFUSAL = (
    "the architecture names no second argument register, so the seq_operations "
    "modules_open passes to seq_open cannot be read off its body"
)
NO_PROC_ROOT_REFUSAL = "init_net.proc_net.parent (proc_root) is unreadable or outside the image"
NO_ENTRY_REFUSAL = "proc_root has {count} entries named 'modules' (need exactly one)"
NO_CHILDREN_REFUSAL = "proc_root's children could not be walked (rbtree unreadable or malformed)"
NO_OPEN_REFUSAL = "/proc/modules has no readable open callback in kernel text"
UNDECODED_REFUSAL = "the body at {va:#x} could not be read whole: {reason}"
NO_CALLBACKS_REFUSAL = "modules_op at {va:#x} has an unreadable or NULL callback"
NO_SEQ_OPERATIONS_REFUSAL = (
    "modules_open at {va:#x} puts {count} validating seq_operations in {register} "
    "(need exactly one)"
)


@dataclass(frozen=True)
class ProcModulesLayout:
    """BTF offsets for the walk from init_net to ``modules_op``'s callbacks."""

    directory: ProcDirLayout
    parent: int
    pde_ops: int
    open_offset: int
    callbacks: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class ProcModulesReads:
    """The caller's injected accessors, all in the runtime frame.

    ``ptr`` answers 0 for NULL and None for unreadable; ``code_at`` returns
    ``(code bytes, VA)`` of the function body at a VA, read by address.
    """

    ptr: Callable[[int], int | None]
    raw: Callable[[int, int], bytes | None]
    in_image: Callable[[int], bool]
    is_kernel_text: Callable[[int], bool]
    code_at: Callable[[int], tuple[bytes, int] | None]
    decode: Callable[[bytes, int], DecodedFunction]


def resolve_proc_modules_layout(btf_table: BTFTypeTable) -> ProcModulesLayout | str:
    """Every offset the walk needs, or `NO_LAYOUT_REFUSAL`."""
    directory = proc_dir_layout(btf_table)
    parent = btf_member_offset(btf_table, "proc_dir_entry", "parent")
    slot = open_slot_offsets(btf_table)
    callbacks = seq_operations_offsets(btf_table)
    if isinstance(directory, str) or parent is None or slot is None or callbacks is None:
        return NO_LAYOUT_REFUSAL
    return ProcModulesLayout(directory, parent, slot[0], slot[1], callbacks)


def open_slot_offsets(btf_table: BTFTypeTable) -> tuple[int, int] | None:
    """``(offsetof(pde, ops pointer), offsetof(ops, open))`` of the first described slot."""
    for slot in OPEN_SLOTS:
        pde_ops = btf_member_path_offset(btf_table, "proc_dir_entry", slot.pde_member)
        open_offset = btf_member_offset(btf_table, slot.ops_struct, slot.open_member)
        if pde_ops is not None and open_offset is not None:
            return pde_ops, open_offset
    return None


def recover_proc_modules_bodies(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    reads: ProcModulesReads,
    arg_registers: tuple[str, ...],
) -> tuple[tuple[LabelledBody, ...], str]:
    """The decoded ``modules_op.start``/``.next`` bodies, or ``((), refusal)``."""
    if len(arg_registers) <= _SEQ_OPEN_OPS_ARGUMENT:
        return (), NO_ARG_REGISTER_REFUSAL
    layout = resolve_proc_modules_layout(btf_table)
    if isinstance(layout, str):
        return (), layout
    open_va = find_modules_open(init_net_va, layout, reads)
    if isinstance(open_va, str):
        return (), open_va
    ops = modules_seq_operations(open_va, layout, reads, arg_registers[_SEQ_OPEN_OPS_ARGUMENT])
    if isinstance(ops, str):
        return (), ops
    return iterator_bodies(ops, layout, reads)


def find_modules_open(
    init_net_va: int,
    layout: ProcModulesLayout,
    reads: ProcModulesReads,
) -> int | str:
    """The VA of /proc/modules' open callback, or why it cannot be reached."""
    root = proc_root(init_net_va, layout, reads)
    if root is None:
        return NO_PROC_ROOT_REFUSAL
    children = children_of_pde(root, layout.directory, reads.ptr, reads.raw)
    if children is None:
        return NO_CHILDREN_REFUSAL
    entries = children.get(MODULES_ENTRY, ())
    if len(entries) != 1:
        return NO_ENTRY_REFUSAL.format(count=len(entries))
    ops = reads.ptr(entries[0] + layout.pde_ops)
    open_va = reads.ptr(ops + layout.open_offset) if ops else None
    if not open_va or not reads.is_kernel_text(open_va):
        return NO_OPEN_REFUSAL
    return open_va


def proc_root(
    init_net_va: int,
    layout: ProcModulesLayout,
    reads: ProcModulesReads,
) -> int | None:
    """``init_net.proc_net->parent`` when it is a readable image object, else None."""
    proc_net = reads.ptr(init_net_va + layout.directory.proc_net)
    root = reads.ptr(proc_net + layout.parent) if proc_net else None
    return root if root and reads.in_image(root) else None


def decode_at(va: int, reads: ProcModulesReads) -> DecodedFunction | str:
    """The complete decode of the body at *va*, or `UNDECODED_REFUSAL`."""
    decoded = decode_whole_at(va, reads.code_at, reads.decode)
    if isinstance(decoded, str):
        return UNDECODED_REFUSAL.format(va=va, reason=decoded)
    return decoded


def modules_seq_operations(
    open_va: int,
    layout: ProcModulesLayout,
    reads: ProcModulesReads,
    register: str,
) -> int | str:
    """The one validating seq_operations *open_va*'s body puts in *register*."""
    decoded = decode_at(open_va, reads)
    if isinstance(decoded, str):
        return decoded
    passed = address_targets_into(decoded, register)
    valid = [
        va
        for va in passed
        if not seq_operations_refusal(
            _MODULES_ENTRY_PATH,
            va,
            layout.callbacks,
            read_ptr=reads.ptr,
            in_image=reads.in_image,
            is_kernel_text=reads.is_kernel_text,
        )
    ]
    if len(valid) != 1:
        return NO_SEQ_OPERATIONS_REFUSAL.format(va=open_va, count=len(valid), register=register)
    return valid[0]


def iterator_bodies(
    ops: int,
    layout: ProcModulesLayout,
    reads: ProcModulesReads,
) -> tuple[tuple[LabelledBody, ...], str]:
    """The complete ``.start``/``.next`` bodies of *ops*, plus why any was dropped."""
    values = read_seq_ops_callbacks(ops, layout.callbacks, reads.ptr)
    if values is None:
        return (), NO_CALLBACKS_REFUSAL.format(va=ops)
    callback_at = dict(zip((member for member, _ in layout.callbacks), values, strict=True))
    bodies: list[LabelledBody] = []
    notes: list[str] = []
    for member in ITERATOR_CALLBACKS:
        va = callback_at[member]
        decoded = decode_at(va, reads)
        if isinstance(decoded, str):
            notes.append(f"modules_op.{member}: {decoded}")
        else:
            bodies.append(LabelledBody(PROC_MODULES_CHAIN, va, decoded))
    return tuple(bodies), "; ".join(notes)
