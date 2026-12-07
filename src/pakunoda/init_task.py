"""init_task finding, validation, VA synthesis, and banner VA computation.

All functions are module-level and independent of the pipeline object, which
calls into this module for every init_task-related step.
"""

from __future__ import annotations

import dataclasses
import logging
import struct
from collections import Counter
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    MutableSequence,
    Sequence,
)
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from pakunoda.arch.base import ArchDefinition, ScanRegion
from pakunoda.core.isf_flatten import flatten_isf_fields, member_offset
from pakunoda.core.layout_claims import IDLE_COMM_NEEDLES
from pakunoda.errors import OutOfBoundsError
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.profile_probe import max_physical_address

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

# Where the kernel image sits is `ArchDefinition.kernel_image_va_range`, an
# inclusive window that differs per architecture and, on AArch64, per address
# width and kernel release. A bare floor would not do: it cannot exclude the
# module and vmalloc space that sits above the image on every port.

#: Largest plausible distance from ``_stext`` to ``init_task``, in bytes.
#:
#: ``init_task`` lives in ``.data``, which the linker places after ``.text``,
#: so it always follows ``_stext``. The bound is two and a half times the
#: largest gap across the ground-truth profiles: 51.2 MiB, on an
#: arm64 6.8 build (measurement ``stext_to_init_task``); x86_64 peaks at
#: 38.1 MiB. It separates a candidate derived against the running kernel from
#: one derived against a second, never-booted copy of the image (as LEMON
#: acquisitions can carry), whose link-frame pointers would otherwise be
#: de-shifted twice.
MAX_STEXT_TO_INIT_TASK = 128 * 1024 * 1024

#: Upper bound on ``task_struct`` size, in bytes.
#:
#: `_resolve_init_task_base`'s Strategy 2 uses it to decide whether a
#: self-referential ``list_head`` is close enough to a candidate base to belong
#: to the same struct, and `disambiguate_init_task_candidates` uses it as the
#: forward edge of the window around an independently derived anchor. The
#: largest ``task_struct`` in the ground-truth corpus is 14,016 bytes (x86_64
#: 6.14, measurement ``task_struct_size``), so as a size bound it has 2 %
#: headroom. Both checks attribute positions before ``thread``, which
#: `include/linux/sched.h` requires to be the last member on x86 (its
#: ``fpstate`` is variable-sized), so those positions sit kilobytes below it.
MAX_TASK_STRUCT_SIZE = 14336

#: How far *before* a ``task_struct`` base a candidate returned by
#: `validate_init_task_at` can lie, in bytes; also that validator's default
#: backward scan from ``comm``.
#:
#: The validator returns a proxy for ``pid`` found in the window
#: ``[comm_phys - SPAN, comm_phys)``, and ``comm`` lies inside the struct, so
#: ``candidate - base >= -SPAN`` for any layout on any architecture. Used as
#: an admissibility bound it therefore can never reject a true candidate.
#: This is the unconstrained span; when a donor states ``sizeof(task_struct)``
#: `validator_backward_span` narrows it, because a window wider than the struct
#: lets a zero word in a neighbouring object pass as ``pid``.
VALIDATOR_BACKWARD_SPAN = 2400

#: ``offsetof(comm) - offsetof(pid)`` across the ground-truth corpus, as an
#: inclusive ``(minimum, maximum)`` in bytes.
#:
#: One range for every architecture: the low end comes from i386, whose
#: smaller struct with 4-byte pointers is not an architectural distinction a
#: per-arch table should encode. It is a corroboration input, not a gate:
#: `TaskStructLayout.pid_distance_is_typical` reports whether a donor's figure
#: sits inside it, so an unusual build is logged rather than refused.
COMM_TO_PID_DISTANCE_RANGE = (256, 560)

#: How far *below* the validated candidate `sweep_window` reaches, in bytes.
#:
#: It has to cover ``offsetof(task_struct, pid)``, because
#: `validate_init_task_at` returns a proxy for ``pid`` and Stage A must reach
#: the struct base from there; the largest offset seen in the corpus leaves
#: about 1.5x headroom. Inherited rather than calibrated -- re-check
#: ``offsetof(pid)`` across the corpus before shrinking it. Unrelated to
#: `VALIDATOR_BACKWARD_SPAN`, which bounds ``comm_phys - task_phys`` instead.
_SWEEP_BACKWARD_SPAN = 4096

#: How far past ``comm`` the same window runs, in bytes, to cover the
#: late-struct ``list_head`` fields (``cg_list``, ``pi_state_list``,
#: ``perf_event_list``) that Stage A votes on. Stage A matches any
#: self-referential pointer pair and never consults a field name. Inherited,
#: with the same caution as `_SWEEP_BACKWARD_SPAN`.
_SWEEP_FORWARD_SPAN = 2048

#: Sanity ceiling on the whole `sweep_window`, in bytes.
#:
#: It cannot fire from `synthesize_init_task_va`, whose ``task_phys`` came from
#: `validate_init_task_at` and so lies within `VALIDATOR_BACKWARD_SPAN` of
#: ``comm``; it guards other callers, which is why `sweep_window` returns None
#: rather than asserting. Inherited slack, not a derivation.
_MAX_SWEEP_WINDOW = 32768

#: Smallest backward window `validate_init_task_at` will read from ``comm``,
#: shared with `validator_backward_span` so both apply the same notion of
#: "too short to hold a ``pid``".
MIN_VALIDATOR_BACKWARD_SPAN = 56


@dataclass(frozen=True)
class TaskStructLayout:
    """What some source outside BTF knows about ``task_struct``'s shape.

    On a kernel without BTF, a donor profile can still state the ``comm``
    offset, which lets `_resolve_init_task_base`'s Strategy 0 subtract exactly
    instead of falling back to `validate_init_task_at`'s backward scan, whose
    result is only a proxy for ``pid``. `from_isf` reads the layout from a
    donor ISF's ``user_types``. Every field is optional because a donor may be
    partial; a layout that states nothing equals no layout (see `is_empty`).

    ``comm``, ``pid`` and ``tasks`` are byte offsets into ``task_struct``;
    ``struct_size`` is ``sizeof(task_struct)``.
    """

    comm_offset: int | None = None
    pid_offset: int | None = None
    tasks_offset: int | None = None
    struct_size: int | None = None

    @property
    def is_empty(self) -> bool:
        """Whether this layout states nothing, and so buys nothing.

        Asked of the declared fields, so a newly added field is covered too.
        """
        return all(getattr(self, field.name) is None for field in dataclasses.fields(self))

    @property
    def pid_distance(self) -> int | None:
        """``offsetof(comm) - offsetof(pid)``, or None if either is unstated.

        The quantity :data:`COMM_TO_PID_DISTANCE_RANGE` records, computed from
        the layout in hand rather than from a corpus statistic.
        """
        if self.comm_offset is None or self.pid_offset is None:
            return None
        return self.comm_offset - self.pid_offset

    @property
    def pid_distance_is_typical(self) -> bool | None:
        """Whether `pid_distance` sits inside the corpus range, or None.

        None means the layout cannot answer, which is not the same as "no" --
        the distinction callers must preserve, since a partial donor is not
        an unusual one.
        """
        distance = self.pid_distance
        if distance is None:
            return None
        low, high = COMM_TO_PID_DISTANCE_RANGE
        return low <= distance <= high

    @classmethod
    def from_isf(cls, isf: Mapping[str, object] | None) -> TaskStructLayout:
        """The ``task_struct`` layout a donor ISF states, as far as it does.

        Reads through `flatten_isf_fields`, the same flattening rule
        `profile_probe` uses, so members wrapped in an anonymous inner struct
        are found. A missing document, a missing ``task_struct`` or a malformed
        ``offset``/``size`` yield an *empty* layout rather than an exception,
        so an absent donor fact degrades to the BTF-only behaviour.

        A ``comm`` offset of zero is read as unstated: `flatten_isf_fields`
        coerces a malformed ``offset`` to 0, and no kernel puts ``comm`` first
        (offset 0 is ``thread_info``, or ``state`` since 4.9).
        """
        if not isinstance(isf, Mapping):
            return cls()
        user_types = isf.get("user_types")
        if not isinstance(user_types, Mapping):
            return cls()
        struct_size = _isf_task_struct_size(user_types)
        fields = flatten_isf_fields(user_types, "task_struct")
        return cls(
            comm_offset=_stated_comm_offset(fields),
            pid_offset=member_offset(fields, "pid"),
            tasks_offset=member_offset(fields, "tasks"),
            struct_size=struct_size,
        )


def _isf_task_struct_size(user_types: Mapping[str, object]) -> int | None:
    """``sizeof(task_struct)`` as a donor's ``user_types`` states it, or None."""
    entry = user_types.get("task_struct")
    if isinstance(entry, Mapping) and isinstance(entry.get("size"), int):
        size: int = entry["size"]
        return size
    return None


def _stated_comm_offset(fields: Mapping[str, object]) -> int | None:
    """The flattened ``comm`` offset, with a coerced 0 read as unstated."""
    comm_offset = member_offset(fields, "comm")
    return None if comm_offset == 0 else comm_offset


def validator_backward_span(layout: TaskStructLayout | None) -> int | None:
    """How far back from ``comm`` `validate_init_task_at` may read.

    :data:`VALIDATOR_BACKWARD_SPAN`, clamped to ``sizeof(task_struct)`` and to
    ``comm_offset`` when *layout* states them: a window wider than the struct
    lets a zero word in a neighbouring object pass as ``pid``, and once the
    ``comm`` offset is known no byte before the struct base is evidence.

    Returns None when the result is under :data:`MIN_VALIDATOR_BACKWARD_SPAN`,
    too short to hold a ``pid`` ahead of a ``list_head``.
    """
    span = VALIDATOR_BACKWARD_SPAN
    if layout is not None:
        for bound in (layout.struct_size, layout.comm_offset):
            if bound is not None and bound < span:
                span = bound
    return span if span >= MIN_VALIDATOR_BACKWARD_SPAN else None


@dataclass(frozen=True)
class _ArchReads:
    """The architecture facts a raw ``task_struct`` decode in this module needs.

    `locate_init_task_from_comm` and `validate_init_task_at` both read a ``u32``
    ``pid`` and a pointer pair and both accept ``arch`` being None; `_arch_reads`
    owns the fallback for both.
    """

    u32_fmt: str
    ptr_size: int
    ptr_fmt: str
    is_kernel_va: Callable[[int], bool]


def _arch_reads(arch: ArchDefinition | None) -> _ArchReads:
    """*arch*'s read formats, or the x86_64 defaults when there is no *arch*.

    `ArchDefinition.pointer_format` and `ArchDefinition.struct_format` already
    carry the byte-order prefix, so they are used as they are.
    """
    if arch is None:
        return _ArchReads("<I", 8, "<Q", _default_is_kernel_va)
    return _ArchReads(
        u32_fmt=arch.struct_format("I"),
        ptr_size=arch.pointer_size,
        ptr_fmt=arch.pointer_format,
        is_kernel_va=arch.is_kernel_va,
    )


def locate_init_task_from_comm(
    dump: MemoryDump,
    comm_phys: int,
    arch: ArchDefinition | None,
    layout: TaskStructLayout,
) -> int | None:
    """The ``task_struct`` base a matched ``comm`` string implies, corroborated.

    ``comm_phys - layout.comm_offset`` (physical), the donor-layout analogue
    of `_resolve_init_task_base`'s Strategy 0. Returns None when the layout
    does not state ``comm``, when the base is not readable in the dump, or
    when the bytes there contradict it.

    Corroboration uses whatever else the layout states, each a fact about
    ``init_task`` specifically: ``pid`` is zero, and ``tasks.next``/``tasks.prev``
    are kernel VAs. A layout stating only ``comm`` is accepted on the
    subtraction alone, because the caller disambiguates across candidates --
    but the base must still be readable, so not every ``swapper`` hit becomes
    a candidate.
    """
    if layout.comm_offset is None:
        return None
    base = comm_phys - layout.comm_offset
    if base < 0:
        return None
    reads = _arch_reads(arch)
    buf = _read_corroboration_window(dump, base, layout, reads)
    if buf is None or not _corroborates_init_task(buf, layout, reads):
        return None
    return base


def _read_corroboration_window(
    dump: MemoryDump,
    base: int,
    layout: TaskStructLayout,
    reads: _ArchReads,
) -> bytes | None:
    """The bytes at *base* that `locate_init_task_from_comm` probes, or None.

    The window ends one ``list_head`` past the furthest stated probe offset;
    with nothing to probe it is one ``list_head`` at the base itself, so a
    returned base is at least a readable physical address in the dump.
    """
    probes = [off for off in (layout.pid_offset, layout.tasks_offset) if off is not None]
    need = max(probes, default=0) + 2 * reads.ptr_size
    try:
        buf = dump.read(base, need)
    except OutOfBoundsError:
        logger.debug(
            "comm-anchored init_task base %#x declined: its %d-byte "
            "corroboration window crosses a physical range boundary",
            base,
            need,
        )
        return None
    return buf if len(buf) == need else None


def _corroborates_init_task(
    buf: bytes,
    layout: TaskStructLayout,
    reads: _ArchReads,
) -> bool:
    """Whether *buf* agrees with every ``init_task`` fact *layout* states.

    ``pid`` is zero, and ``tasks.next``/``tasks.prev`` are both kernel VAs;
    an unstated offset is skipped rather than failed.
    """
    if (
        layout.pid_offset is not None
        and struct.unpack_from(reads.u32_fmt, buf, layout.pid_offset)[0] != 0
    ):
        return False
    if layout.tasks_offset is not None:
        nxt = struct.unpack_from(reads.ptr_fmt, buf, layout.tasks_offset)[0]
        prv = struct.unpack_from(reads.ptr_fmt, buf, layout.tasks_offset + reads.ptr_size)[0]
        if not (reads.is_kernel_va(nxt) and reads.is_kernel_va(prv)):
            return False
    return True


def _default_is_kernel_va(value: int) -> bool:
    """x86_64 4-level-paging canonical kernel range, for an absent *arch*."""
    return 0xFFFF_8000_0000_0000 <= value <= 0xFFFF_FFFF_FFFF_FFFF


def sweep_window(task_phys: int, comm_phys: int, arch: ArchDefinition) -> tuple[int, int] | None:
    """The physical window `synthesize_init_task_va` sweeps for pointer pairs.

    ``(read_start, read_end)`` in physical addresses, or None when the window
    is empty or exceeds `_MAX_SWEEP_WINDOW`. The one owner of the spans, the
    rounding and the ceiling, so callers and tests need not reassemble them.

    *read_start* is rounded down to a pointer boundary because Stage A walks
    the buffer at ``arch.pointer_size`` stride from offset 0, and *task_phys*
    from `validate_init_task_at` is only 4-byte aligned; unaligned, every
    pointer read would straddle two real ones and no self-referential pair
    would survive. Neither end is clamped to the candidate's physical range,
    so the caller must handle a read `MemoryDump.read` refuses.
    """
    read_start = max(0, task_phys - _SWEEP_BACKWARD_SPAN) & ~(arch.pointer_size - 1)
    read_end = comm_phys + _SWEEP_FORWARD_SPAN
    if not 0 < read_end - read_start <= _MAX_SWEEP_WINDOW:
        return None
    return read_start, read_end


#: How an `InitTaskResult`'s base was established, strongest evidence first.
#: ``unspecified`` is the default for producers that predate provenance; it
#: claims nothing, so it is never ``verified``.
INIT_TASK_SOURCES = (
    "kallsyms",
    "vmcoreinfo",
    "btf_comm",
    "donor_layout",
    "self_reference",
    "heuristic",
    "unspecified",
)


@dataclass(frozen=True)
class InitTaskCandidate:
    """One possible ``init_task`` base the locator weighed, with why it scored as it did."""

    phys: int
    va: int
    score: float
    source: str
    checks: tuple[str, ...] = ()
    #: The self-reference decision rule accepted this base for its own ``comm`` hit
    #: (`_decide_self_base` and a plausible VA). The one definition of "trusted";
    #: `trusted_candidate` is the only reader a consumer needs.
    trusted: bool = False
    #: Pointers to the base from outside the struct (the copy tie-break `trusted_candidate` uses).
    external_refs: int = 0


@dataclass(frozen=True)
class InitTaskResult:
    """Result of init_task VA synthesis, including data needed for pointer-following.

    ``source`` says how the BASE was established (one of `INIT_TASK_SOURCES`)
    and ``verified`` whether an independent check pinned it (``checks`` holds
    the replayable evidence, e.g. ``comm=='swapper/0'@1672`` or
    ``self_base_ptrs=3``). The VA-to-PA delta can be right while the base is
    wrong, so a consumer must not walk ``task_struct`` fields from an
    unverified base. ``candidates`` lists the alternatives weighed, best first.
    """

    va: int  # de-shifted VA for ISF
    phys: int  # physical address (for pointer following)
    va_to_pa_delta: int  # runtime_VA - phys (for VA->PA conversion)
    source: str = "unspecified"
    verified: bool = False
    checks: tuple[str, ...] = ()
    candidates: tuple[InitTaskCandidate, ...] = ()


def btf_named_container(
    btf_table: BTFTypeTable,
    name: str,
    kinds: Collection[BTFKind] = (BTFKind.STRUCT,),
) -> BTFType | None:
    """The first type called *name* whose kind is in *kinds* and that has members.

    A forward declaration or an empty definition has no members to look a
    field up in, so it is skipped rather than returned.
    """
    return next(
        (t for t in btf_table.get_by_name(name) if t.kind in kinds and t.members),
        None,
    )


def is_anonymous_member(member: BTFMember) -> bool:
    """Whether *member* contributes no name to a C access path.

    True for an empty name, the parser's ``unnamed*`` placeholders and a
    member BTF itself marks anonymous -- the members whose own members are
    reached as if they belonged to the enclosing type.
    """
    return not member.name or member.name.startswith("unnamed") or member.is_anonymous


def btf_member_offset(
    btf_table: BTFTypeTable,
    struct_name: str,
    field_name: str,
) -> int | None:
    """Return the byte offset of *field_name* within *struct_name*, or None.

    Searches up to one level of anonymous inner struct, which is where modern
    kernels put ``mm_struct``'s real fields. Only the first STRUCT definition
    with members is consulted.
    """
    container = btf_named_container(btf_table, struct_name)
    return None if container is None else _one_level_member_offset(btf_table, container, field_name)


def _one_level_member_offset(
    btf_table: BTFTypeTable,
    struct_type: BTFType,
    field_name: str,
) -> int | None:
    """*field_name*'s byte offset in *struct_type*, at most one anonymous level down.

    Direct member lookup first, then a search inside anonymous inner structs
    (one level deep). Bitfields are never matched.
    """
    for m in struct_type.members:
        if m.name == field_name and m.bit_size == 0:
            return m.bit_offset // 8
    for m in struct_type.members:
        if is_anonymous_member(m):
            inner = btf_table[m.type_id]
            if inner.kind == BTFKind.STRUCT and inner.members:
                parent_off = m.bit_offset
                for im in inner.members:
                    if im.name == field_name and im.bit_size == 0:
                        return (parent_off + im.bit_offset) // 8
    return None


#: Depth limit for `_find_member`'s descent through anonymous members.
#: `ctl_table_header.ctl_table` sits two anonymous levels down (a union
#: wrapping a struct); four leaves room without risking a cyclic BTF loop.
_MAX_ANONYMOUS_DEPTH = 4


def btf_member_path_offset(
    btf_table: BTFTypeTable,
    struct_name: str,
    path: str,
) -> int | None:
    """Return the byte offset of the dotted member *path* inside *struct_name*.

    ``btf_member_path_offset(t, "fs_struct", "root.mnt")`` is
    ``offsetof(struct fs_struct, root.mnt)``. Each component is looked up in
    the type the previous one resolved to (through typedefs and qualifiers),
    descending through anonymous structs and unions at any depth up to
    `_MAX_ANONYMOUS_DEPTH`. None when a component is missing, a bitfield, or
    an intermediate component is not a struct or union -- a pointer in the
    middle of a path is a dereference, which an offset cannot express.
    """
    container = btf_named_container(btf_table, struct_name, (BTFKind.STRUCT, BTFKind.UNION))
    if container is None:
        return None
    found = btf_member_path_type(btf_table, container, path)
    return None if found is None else found[0]


def btf_member_path_offsets(
    btf_table: BTFTypeTable,
    wanted: Sequence[tuple[str, str]],
) -> list[int] | None:
    """`btf_member_path_offset` of every ``(struct, path)`` in *wanted*, all or nothing.

    The offsets in *wanted*'s order, or None as soon as any one is missing --
    for a layout that is only usable whole.
    """
    offsets: list[int] = []
    for struct_name, path in wanted:
        offset = btf_member_path_offset(btf_table, struct_name, path)
        if offset is None:
            return None
        offsets.append(offset)
    return offsets


def btf_member_path_type(
    btf_table: BTFTypeTable,
    container: BTFType,
    path: str,
) -> tuple[int, int] | None:
    """``(byte offset, type_id)`` of the dotted member *path* inside *container*.

    The type-based core of `btf_member_path_offset`, for a container that has
    no name to look it up by (an anonymous ``static struct { ... } tk_core``)
    or whose member's type the caller needs too. Same rules: anonymous
    structs and unions are descended, bitfields and a non-container in the
    middle of the path answer None.
    """
    containers = (BTFKind.STRUCT, BTFKind.UNION)
    current: BTFType | None = container
    bit_offset = 0
    type_id = container.id
    for component in path.split("."):
        if current is None:
            return None
        found = _find_member(btf_table, current, component, _MAX_ANONYMOUS_DEPTH)
        if found is None:
            return None
        member_bits, type_id = found
        bit_offset += member_bits
        resolved = btf_table.resolve_type(type_id)
        current = resolved if resolved.kind in containers and resolved.members else None
    return bit_offset // 8, type_id


def btf_member_at_offset(
    btf_table: BTFTypeTable,
    container: BTFType,
    byte_off: int,
    *,
    inner: bool = False,
    pointer_size: int | None = None,
) -> tuple[str, int, int] | None:
    """``(member path, sub-offset, member type_id)`` of the member covering *byte_off*.

    The reverse of `btf_member_path_type`. Anonymous structs and unions are
    descended (to `_MAX_ANONYMOUS_DEPTH`), named ones are not, so the answer
    at ``tasks + 8`` is ``("tasks", 8, <list_head id>)`` rather than
    ``tasks.next``. With *inner* a sub-offset inside a named struct member is
    resolved further and the path is dotted (``("tasks.next", 0, ...)``).
    Bitfields are skipped; of overlapping union members the one with the
    smallest sub-offset wins. *pointer_size* defaults to the table's own
    ``long`` width, else 8.
    """
    width = pointer_size if pointer_size is not None else _table_pointer_size(btf_table)
    found = _member_covering(btf_table, container, byte_off, width, _MAX_ANONYMOUS_DEPTH)
    if found is None or not inner:
        return found
    path, sub, type_id = found
    tail = _inner_member_path(btf_table, type_id, sub, width)
    return (f"{path}.{tail[0]}", tail[1], tail[2]) if tail else found


def _table_pointer_size(btf_table: BTFTypeTable) -> int:
    """The byte width of ``long`` in *btf_table*, 8 when BTF cannot tell."""
    from pakunoda.recovery.xarray import word_size  # deferred: xarray imports this module

    return word_size(btf_table) or 8


def _member_extent(btf_table: BTFTypeTable, member: BTFMember, pointer_size: int) -> int:
    """Bytes *member* occupies; an array is element size times element count."""
    from pakunoda.recovery.timekeeping import btf_type_size  # deferred: imports this module

    return max(btf_type_size(btf_table, member.type_id, pointer_size), 1)


def _member_covering(
    btf_table: BTFTypeTable,
    container: BTFType,
    byte_off: int,
    pointer_size: int,
    depth: int,
) -> tuple[str, int, int] | None:
    """The covering ``(name, sub-offset, type_id)``, descending anonymous members."""
    best: tuple[str, int, int] | None = None
    for m in container.members:
        start = m.bit_offset // 8
        if m.bit_size or not start <= byte_off < start + _member_extent(
            btf_table,
            m,
            pointer_size,
        ):
            continue
        if is_anonymous_member(m):
            found = _anonymous_member_covering(
                btf_table,
                m,
                byte_off - start,
                pointer_size,
                depth,
            )
            if found is not None:
                return found
            continue
        if best is None or byte_off - start < best[1]:
            best = (m.name, byte_off - start, m.type_id)
    return best


def _anonymous_member_covering(
    btf_table: BTFTypeTable,
    member: BTFMember,
    sub_off: int,
    pointer_size: int,
    depth: int,
) -> tuple[str, int, int] | None:
    """`_member_covering` inside an anonymous struct or union member, if it is one."""
    resolved = btf_table.resolve_type(member.type_id)
    if depth <= 0 or resolved.kind not in (BTFKind.STRUCT, BTFKind.UNION) or not resolved.members:
        return None
    return _member_covering(btf_table, resolved, sub_off, pointer_size, depth - 1)


def _inner_member_path(
    btf_table: BTFTypeTable,
    type_id: int,
    sub_off: int,
    pointer_size: int,
) -> tuple[str, int, int] | None:
    """The member path inside the struct or union *type_id* at *sub_off*, dotted all the way."""
    resolved = btf_table.resolve_type(type_id)
    if resolved.kind not in (BTFKind.STRUCT, BTFKind.UNION) or not resolved.members:
        return None
    found = _member_covering(btf_table, resolved, sub_off, pointer_size, _MAX_ANONYMOUS_DEPTH)
    if found is None:
        return None
    deeper = _inner_member_path(btf_table, found[2], found[1], pointer_size)
    return (f"{found[0]}.{deeper[0]}", deeper[1], deeper[2]) if deeper else found


def btf_func_param_structs(
    btf_table: BTFTypeTable,
    name: str,
) -> tuple[str | None, ...] | None:
    """The pointee struct or union name of each parameter of the FUNC *name*.

    None for a parameter that is not a pointer to a named struct or union;
    None overall when no FUNC called *name* exists.
    """
    funcs = [t for t in btf_table.get_by_name(name) if t.kind == BTFKind.FUNC]
    if not funcs:
        return None
    proto = btf_table[funcs[0].type_id]
    return tuple(btf_pointee_struct(btf_table, type_id) for _, type_id in proto.params)


def btf_pointee_struct(btf_table: BTFTypeTable, type_id: int) -> str | None:
    """The named struct or union that pointer type *type_id* points to, else None.

    Typedefs and qualifiers are chased on both sides of the pointer, so
    ``const struct foo *`` and a typedef of ``struct foo *`` both answer ``foo``.
    """
    pointer = btf_table.resolve_type(type_id)
    if pointer.kind != BTFKind.PTR:
        return None
    pointee = btf_table.resolve_type(pointer.type_id)
    if pointee.kind in (BTFKind.STRUCT, BTFKind.UNION) and pointee.name:
        return pointee.name
    return None


def _find_member(
    btf_table: BTFTypeTable,
    container: BTFType,
    field_name: str,
    depth: int,
) -> tuple[int, int] | None:
    """Return ``(bit_offset, type_id)`` of *field_name* in *container*, or None.

    Named members win over anything reachable through an anonymous member;
    bitfields are never returned (their byte offset is not addressable).
    """
    for m in container.members:
        if m.name == field_name and m.bit_size == 0:
            return m.bit_offset, m.type_id
    if depth <= 0:
        return None
    for m in container.members:
        if not is_anonymous_member(m):
            continue
        inner = btf_table.resolve_type(m.type_id)
        if inner.kind not in (BTFKind.STRUCT, BTFKind.UNION) or not inner.members:
            continue
        found = _find_member(btf_table, inner, field_name, depth - 1)
        if found is not None:
            return m.bit_offset + found[0], found[1]
    return None


def find_init_task_blind(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    symbols: dict[str, int] | None = None,
    result: object | None = None,
    *,
    anchor_phys: int | None = None,
    layout: TaskStructLayout | None = None,
    comm_sink: MutableSequence[int] | None = None,
) -> int | None:
    """Find init_task's physical address by a ``swapper`` comm scan (no BTF).

    Every ``swapper/0`` or bare ``swapper`` hit is validated by
    `validate_init_task_at`, and all survivors go to
    `disambiguate_init_task_candidates`, because a host running guests can
    expose one ``init_task`` per kernel and the first hit need not be the host.

    *anchor_phys* is an independently derived physical ``task_struct`` base
    (see `profile_probe.resolve_init_task_phys`), passed through to the
    disambiguation. With a ``comm`` offset in *layout* the result is the struct
    base; without one it is the validator's ``pid`` proxy -- both physical and
    both inside the window the disambiguation judges against. *comm_sink*
    receives every comm hit, validated or not, so
    `resolve_init_task_from_comm_hits` can replay them once a donor layout is
    known without a second full-dump scan.
    """
    candidates = _validated_swapper_candidates(dump, arch, layout, comm_sink)
    return disambiguate_init_task_candidates(
        candidates,
        symbols,
        arch,
        result,
        anchor_phys=anchor_phys,
    )


def _validated_swapper_candidates(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    layout: TaskStructLayout | None,
    comm_sink: MutableSequence[int] | None,
) -> list[int]:
    """Every distinct `validate_init_task_at` answer over the ``swapper`` hits.

    Scans the full physical address space: on large-RAM systems the PCI hole
    can push kernel ``.data`` above 4 GB physical. Every hit is handed to
    *comm_sink* first, validated or not.
    """
    max_phys = max_physical_address(dump)
    regions = [ScanRegion(start=0, end=max_phys, alignment=1, description="init_task")]

    candidates: list[int] = []
    for offsets in _swapper_comm_hit_groups(dump, regions):
        if comm_sink is not None:
            comm_sink.extend(offsets)
        for comm_phys in offsets:
            task_phys = validate_init_task_at(dump, comm_phys, arch, layout)
            if task_phys is not None and task_phys not in candidates:
                candidates.append(task_phys)
    return candidates


def resolve_init_task_from_comm_hits(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    comm_hits: Sequence[int],
    layout: TaskStructLayout,
    *,
    symbols: dict[str, int] | None = None,
    result: object | None = None,
    anchor_phys: int | None = None,
) -> int | None:
    """Re-derive ``init_task``'s base from already-located ``comm`` hits.

    The no-BTF leg locates ``init_task`` before it selects a donor (selection
    needs the banner the same pass reads), yet only the donor states where
    ``comm`` sits; so the scan hands its hits forward through
    `find_init_task_blind`'s *comm_sink* and this replays them. Each hit
    becomes a corroborated `locate_init_task_from_comm` base, and the
    survivors go through the same `disambiguate_init_task_candidates`.

    Returns the physical base, or None when the layout does not state
    ``comm``, there are no hits, or no base is corroborated. None means "this
    cannot improve on what the caller has", never "the caller was wrong".
    """
    if layout.comm_offset is None or not comm_hits:
        return None
    candidates: list[int] = []
    for comm_phys in comm_hits:
        base = locate_init_task_from_comm(dump, comm_phys, arch, layout)
        if base is not None and base not in candidates:
            candidates.append(base)
    if not candidates:
        return None
    return disambiguate_init_task_candidates(
        candidates,
        symbols,
        arch,
        result,
        anchor_phys=anchor_phys,
    )


def disambiguate_init_task_candidates(
    candidates: list[int],
    symbols: dict[str, int] | None,
    arch: ArchDefinition | None,
    result: object | None,
    *,
    anchor_phys: int | None = None,
) -> int | None:
    """Pick the host init_task from a list of validated candidates.

    All addresses are physical. Ranking rules:

    1. No candidates: None.
    2. Exactly one candidate: that candidate.
    3. With *anchor_phys* (an independently derived ``task_struct`` base, see
       `profile_probe.resolve_init_task_phys`), the single candidate inside
       ``[anchor_phys - VALIDATOR_BACKWARD_SPAN, anchor_phys +
       MAX_TASK_STRUCT_SIZE)`` wins. The window reaches backwards because the
       validator's ``pid`` proxy sits below the base. Two or more inside it is
       ambiguous, not a win.
    4. Otherwise the lowest physical address -- among the in-window
       candidates when there are several. ``container_host`` and a warning
       are attached to *result* only when there was no anchor at all, the one
       case where an unrelated kernel is still possible.
    """
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    logger.info(
        "init_task disambiguation: %d init_task candidates validated, disambiguating",
        len(candidates),
    )

    in_window: list[int] = []
    if anchor_phys is not None:
        in_window = _candidates_in_anchor_window(candidates, anchor_phys)
        if len(in_window) == 1:
            return in_window[0]

    selected = min(in_window) if in_window else min(candidates)
    _report_lowest_physical(selected, candidates, in_window, anchor_phys, result)
    return selected


def _candidates_in_anchor_window(candidates: list[int], anchor_phys: int) -> list[int]:
    """Rule 3: the candidates inside the anchor's task_struct window, logged.

    The window is ``[anchor_phys - VALIDATOR_BACKWARD_SPAN, anchor_phys +
    MAX_TASK_STRUCT_SIZE)``. Exactly one candidate inside it is the selection
    and is logged as such; several, or none, is logged as falling through to
    the lowest-physical rule.
    """
    in_window = [
        cand_phys
        for cand_phys in candidates
        if -VALIDATOR_BACKWARD_SPAN <= cand_phys - anchor_phys < MAX_TASK_STRUCT_SIZE
    ]
    _log_anchor_window(in_window, anchor_phys)
    return in_window


def _log_anchor_window(in_window: list[int], anchor_phys: int) -> None:
    """Say what rule 3 made of the candidates inside the anchor's window."""
    if len(in_window) == 1:
        logger.info(
            "init_task disambiguation: selected candidate %#x inside task_struct "
            "window anchored at %#x",
            in_window[0],
            anchor_phys,
        )
        return
    if in_window:
        logger.info(
            "init_task disambiguation: %d candidates fell inside the task_struct window "
            "anchored at %#x -- ambiguous, falling through to "
            "lowest-physical rule",
            len(in_window),
            anchor_phys,
        )
        return
    logger.info(
        "init_task disambiguation: no candidate fell inside the task_struct window "
        "anchored at %#x, falling through to lowest-physical rule",
        anchor_phys,
    )


def _report_lowest_physical(
    selected: int,
    candidates: list[int],
    in_window: list[int],
    anchor_phys: int | None,
    result: object | None,
) -> None:
    """Log and file the warning for a rule-4 (lowest-physical) selection.

    The caller picks the lowest address among the in-window candidates when
    the anchor produced any: candidates within a struct of the anchor are in or
    beside the real ``task_struct``, while a lower decoy elsewhere is not, so an
    ambiguous anchor still narrows the choice.
    """
    if anchor_phys is None:
        _report_no_anchor(selected, candidates, result)
        return
    if in_window:
        _report_ambiguous_anchor(selected, candidates, in_window, anchor_phys, result)
        return
    _report_anchor_missed(selected, candidates, anchor_phys, result)


def _report_no_anchor(
    selected: int,
    candidates: list[int],
    result: object | None,
) -> None:
    """The no-anchor warning, filed against *result* once per result.

    The no-anchor leg disambiguates the same result twice (in
    `find_init_task_blind`, then in `resolve_init_task_from_comm_hits`), so
    the ``container_host`` flag, set only here, is the idempotency key that
    keeps one finding from being reported as two. *result* is a
    PipelineResult, accessed duck-typed.
    """
    logger.warning(
        "init_task disambiguation: no kallsyms anchor available, selecting lowest-physical "
        "candidate %#x from %d candidates (container_host=True)",
        selected,
        len(candidates),
    )
    if result is not None:
        metadata = result.metadata  # type: ignore[attr-defined]
        if not metadata.get("container_host"):
            metadata["container_host"] = True
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected "
                f"({len(candidates)}); no kallsyms anchor available; "
                f"selected lowest-physical candidate {selected:#x}. "
                f"Result may be a containerized guest rather than the "
                f"bootstrap host kernel."
            )


def _report_ambiguous_anchor(
    selected: int,
    candidates: list[int],
    in_window: list[int],
    anchor_phys: int,
    result: object | None,
) -> None:
    """The warning for several candidates inside the anchor's window."""
    logger.warning(
        "init_task disambiguation: %d candidates matched the kallsyms-derived anchor %#x "
        "ambiguously, selecting lowest-physical candidate %#x",
        len(in_window),
        anchor_phys,
        selected,
    )
    if result is not None:
        result.warnings.append(  # type: ignore[attr-defined]
            f"Multiple init_task candidates detected ({len(candidates)}); "
            f"{len(in_window)} fell inside the kallsyms-derived "
            f"task_struct window at {anchor_phys:#x}, which is ambiguous "
            f"rather than corroborating; selected lowest-physical candidate "
            f"{selected:#x}."
        )


def _report_anchor_missed(
    selected: int,
    candidates: list[int],
    anchor_phys: int,
    result: object | None,
) -> None:
    """The warning for an anchor whose window holds no candidate."""
    logger.warning(
        "init_task disambiguation: kallsyms-derived anchor %#x matched none of %d "
        "candidates, selecting lowest-physical candidate %#x",
        anchor_phys,
        len(candidates),
        selected,
    )
    if result is not None:
        result.warnings.append(  # type: ignore[attr-defined]
            f"Multiple init_task candidates detected ({len(candidates)}); "
            f"the kallsyms-derived task_struct anchor {anchor_phys:#x} "
            f"matched none of them; selected lowest-physical candidate "
            f"{selected:#x}."
        )


#: The ``comm`` prefixes `reads_swapper_comm` accepts, NUL included so a longer
#: name sharing the prefix cannot pass: ``swapper/0`` once the kernel has
#: booted, bare ``swapper`` in an image captured before it renamed the task.
SWAPPER_COMM_PREFIXES: tuple[bytes, ...] = IDLE_COMM_NEEDLES


def reads_swapper_comm(comm: bytes) -> bool:
    """Whether *comm* (a ``task_struct.comm`` read) names init_task."""
    return comm.startswith(SWAPPER_COMM_PREFIXES)


def validate_init_task_at(
    dump: MemoryDump,
    comm_phys: int,
    arch: ArchDefinition | None,
    layout: TaskStructLayout | None = None,
) -> int | None:
    """Validate a ``swapper`` comm hit at *comm_phys* as init_task.

    Returns a physical address, or None. Without a layout-stated ``comm``
    offset the search is version-independent, with no per-kernel offset table:

    1. Read the backward window from ``comm`` in one I/O.
    2. Pass 1: every 4-byte aligned ``u32 == 0`` is a PID candidate.
    3. Pass 2: the first candidate followed (toward ``comm``) by a pointer-aligned
       pair of kernel VAs (``arch.is_kernel_va``, which strips ARM64 tag bytes)
       wins. The result is a proxy for ``pid``, not the struct base.

    A donor *layout* only narrows: a stated ``comm`` offset is tried first via
    `locate_init_task_from_comm`, and a stated ``sizeof`` bounds the window
    (`validator_backward_span`). The search still runs when the layout cannot
    answer, so a partial or mispaired donor degrades rather than refuses.
    """
    if layout is not None and layout.comm_offset is not None:
        base = locate_init_task_from_comm(dump, comm_phys, arch, layout)
        if base is not None:
            return base
        logger.debug(
            "comm-anchored init_task base for the string at %#x was not "
            "corroborated; falling back to the backward search",
            comm_phys,
        )
    read = _read_validator_window(dump, comm_phys, layout)
    if read is None:
        return None
    window_start, window = read
    reads = _arch_reads(arch)
    pid_candidates = _zero_pid_offsets(window, reads)
    if not pid_candidates:
        return None
    pid_off = _first_pid_with_list_head(window, pid_candidates, reads)
    return None if pid_off is None else window_start + pid_off


def _read_validator_window(
    dump: MemoryDump,
    comm_phys: int,
    layout: TaskStructLayout | None,
) -> tuple[int, bytes] | None:
    """``(window_start, bytes)`` of the backward window from ``comm``, or None.

    The window need not reach the struct base, only back past ``pid``
    (`COMM_TO_PID_DISTANCE_RANGE`). It is clamped at physical zero, not at the
    start of ``comm_phys``'s physical range, so a ``comm`` near a range start
    makes `MemoryDump.read` raise `OutOfBoundsError`; that is declined, since
    any shorter window might not hold ``pid``. Other exceptions propagate.
    """
    span = validator_backward_span(layout)
    if span is None:
        return None
    window_size = min(span, comm_phys)
    if window_size < MIN_VALIDATOR_BACKWARD_SPAN:  # smallest plausible prefix
        return None
    window_start = comm_phys - window_size
    try:
        window = dump.read(window_start, window_size)
    except OutOfBoundsError:
        logger.debug(
            "init_task candidate at %#x declined: its %d-byte backward window "
            "from %#x crosses a physical range boundary",
            comm_phys,
            window_size,
            window_start,
        )
        return None
    return (window_start, window) if len(window) == window_size else None


def _zero_pid_offsets(window: bytes, reads: _ArchReads) -> list[int]:
    """Pass 1: collect PID=0 candidates (4-byte aligned u32 == 0).

    The last ``2 * ptr_size`` bytes are skipped. The tighter
    ``4 + 2 * ptr_size`` would drop only candidates for which pass 2's range
    is already empty, so the two margins agree -- as long as pass 2's stop
    bound stays ``len(window) - 2 * ptr_size``.
    """
    pid_candidates: list[int] = []
    for off in range(0, len(window) - 2 * reads.ptr_size, 4):
        val = struct.unpack_from(reads.u32_fmt, window, off)[0]
        if val == 0:
            pid_candidates.append(off)
    return pid_candidates


def _first_pid_with_list_head(
    window: bytes,
    pid_candidates: list[int],
    reads: _ArchReads,
) -> int | None:
    """Pass 2: the first PID candidate followed by a ``list_head`` pair.

    The pair (two pointer-aligned kernel VAs) must lie after the PID and
    before ``comm``, where ``tasks`` sits in every known layout (3.x--6.x).
    """
    stop = len(window) - 2 * reads.ptr_size
    for pid_off in pid_candidates:
        search_start = ((pid_off + 4) + reads.ptr_size - 1) & ~(reads.ptr_size - 1)
        for lh_off in range(search_start, stop, reads.ptr_size):
            p1 = struct.unpack_from(reads.ptr_fmt, window, lh_off)[0]
            p2 = struct.unpack_from(reads.ptr_fmt, window, lh_off + reads.ptr_size)[0]
            if reads.is_kernel_va(p1) and reads.is_kernel_va(p2):
                return pid_off
    return None


def is_page_mapping_delta(va_to_pa_delta: int, arch: ArchDefinition) -> bool:
    """Whether *va_to_pa_delta* can be the offset of a real page mapping.

    A VA and its PA share their in-page offset, and every larger page is a
    multiple of ``arch.page_size``. This tells the live ``init_task`` from a
    stale byte copy, whose list heads still point at the live VA but which
    sits at an unrelated physical address.
    """
    return va_to_pa_delta % arch.page_size == 0


def synthesize_init_task_va(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None = None,
    *,
    text_base: int | None = None,
    layout: TaskStructLayout | None = None,
    comm_hits: Sequence[int] | None = None,
) -> InitTaskResult | None:
    """Derive init_task's VA from self-referential ``list_head`` fields.

    For kernels whose kallsyms lacks ``init_task`` (``CONFIG_KALLSYMS_ALL=n``).
    Each ``swapper`` comm hit is validated, then the window around it is
    searched for ``list_head`` pairs with ``next == prev`` pointing at
    themselves -- init_task is single-threaded and never ptraced -- and the
    majority VA-to-PA delta of those pairs is taken. The struct base comes
    from a known ``comm`` offset (BTF or donor), else the self-reference
    decision, else a cache-line heuristic.

    Returns an `InitTaskResult` (de-shifted VA, physical address, delta,
    provenance and ranked candidates), or None.

    *text_base* is a kallsyms-free start-of-text VA (in practice the IDT-carved
    hardware anchor) so `_is_plausible_init_task_va` still binds without
    ``_stext``/``_text``. It must already be in *symbols*' de-shifted frame:
    this function cannot tell the frames apart, and a wrong guess moves the
    bound by the whole KASLR slide. It is not written into *symbols*, which
    is emitted into the ISF. *comm_hits* are the hits to sweep in priority
    order (`scan_swapper_comm_hits`); None scans the image for them.
    """
    btf_field_offsets = _btf_self_ref_offsets(btf_table)
    comm_offset = _known_comm_offset(btf_table, layout)
    regions = _init_task_va_regions(dump)
    if regions is None:
        return None
    sweep = _SweepContext(
        dump,
        arch,
        kaslr_shift,
        symbols,
        layout,
        btf_field_offsets,
        comm_offset,
        text_base,
        _comm_offset_source(btf_table),
    )
    groups: Iterable[Sequence[int]] = (
        _swapper_comm_hit_groups(dump, regions) if comm_hits is None else [comm_hits]
    )
    ranked: tuple[InitTaskCandidate, ...] = ()
    skip: frozenset[int] = frozenset()
    if comm_offset is None:
        groups = list(groups)
        outcome = _synthesize_by_self_reference(sweep, [h for g in groups for h in g])
        if outcome.result is not None:
            return outcome.result
        ranked = outcome.candidates
        skip = outcome.undecidable_hits
    for offsets in groups:
        for comm_phys in offsets:
            if comm_phys in skip:
                continue
            found = _synthesize_from_comm_hit(sweep, comm_phys)
            if found is not None:
                return _with_ranked_candidates(found, ranked)
    return None


def _with_ranked_candidates(
    found: InitTaskResult,
    ranked: Sequence[InitTaskCandidate],
) -> InitTaskResult:
    """*found* with its own base first, then the self-reference ranking after it."""
    own = InitTaskCandidate(found.phys, found.va, 0.0, found.source, found.checks)
    return dataclasses.replace(found, candidates=_merge_candidates(own, ranked))


@dataclass(frozen=True)
class _SweepContext:
    """What `synthesize_init_task_va` holds constant across every ``comm`` hit."""

    dump: MemoryDump
    arch: ArchDefinition
    kaslr_shift: int
    symbols: dict[str, int]
    layout: TaskStructLayout | None
    btf_field_offsets: dict[int, str]
    comm_offset: int | None
    text_base: int | None
    comm_source: str = "btf_comm"

    def base_context(self) -> _BaseContext:
        """The `_BaseContext` every hit of this sweep is judged against."""
        return _BaseContext(
            arch=self.arch,
            kaslr_shift=self.kaslr_shift,
            symbols=self.symbols,
            text_base=self.text_base,
        )


def _btf_self_ref_offsets(btf_table: BTFTypeTable | None) -> dict[int, str]:
    """``byte_offset -> field_name`` of the known self-referential fields in BTF.

    These fields are self-referential on init_task because it's
    single-threaded (thread_group) and never ptraced (ptraced, ptrace_entry).
    Only the first ``task_struct`` with members is consulted.
    """
    self_ref_fields = ("ptraced", "ptrace_entry", "thread_group")
    btf_field_offsets: dict[int, str] = {}  # byte_offset -> field_name
    if btf_table is not None:
        for ts in btf_table.get_by_name("task_struct"):
            if ts.members:
                for m in ts.members:
                    if m.name in self_ref_fields and m.bit_offset % 8 == 0:
                        btf_field_offsets[m.bit_offset // 8] = m.name
                break
    return btf_field_offsets


def _known_comm_offset(
    btf_table: BTFTypeTable | None,
    layout: TaskStructLayout | None,
) -> int | None:
    """``offsetof(task_struct, comm)`` from BTF, else from a donor *layout*.

    ``comm`` is what the scan matched, so its offset turns the struct base from
    a vote into arithmetic. That matters where the vote is weakest: since 6.7
    ``thread_group`` is gone, two self-referential fields give two votes, and a
    decoy can tie them (``Counter.most_common`` then favours the lower
    address). BTF describes the running kernel and a donor only a near
    relative, so BTF wins wherever it answers.
    """
    comm_offset = (
        btf_member_offset(btf_table, "task_struct", "comm") if btf_table is not None else None
    )
    if comm_offset is None and layout is not None:
        comm_offset = layout.comm_offset
    return comm_offset


def _comm_offset_source(btf_table: BTFTypeTable | None) -> str:
    """Which `INIT_TASK_SOURCES` entry a known comm offset came from.

    BTF wins wherever it answers (see `_known_comm_offset`), so anything else
    that produced an offset was the donor layout.
    """
    if btf_table is None:
        return "donor_layout"
    from_btf = btf_member_offset(btf_table, "task_struct", "comm")
    return "donor_layout" if from_btf is None else "btf_comm"


def _init_task_va_regions(dump: MemoryDump) -> list[ScanRegion] | None:
    """The single whole-physical-space scan region, or None with no ranges.

    Deliberately not `profile_probe.max_physical_address`: that helper falls
    back to `len(dump)` when the format declares no ranges, whereas synthesis
    declines outright. Do not unify the two.
    """
    phys_ranges = dump.format.physical_ranges()
    if not phys_ranges:
        return None
    max_phys = max(end for _, end in phys_ranges)
    return [
        ScanRegion(
            start=0,
            end=max_phys,
            alignment=1,
            description="init_task_va",
        )
    ]


def _synthesize_from_comm_hit(
    sweep: _SweepContext,
    comm_phys: int,
) -> InitTaskResult | None:
    """Stages A-C of `synthesize_init_task_va` for one ``comm`` hit, or None.

    Stage C -- determining the struct base -- is `_resolve_init_task_base`.
    """
    task_phys = validate_init_task_at(sweep.dump, comm_phys, sweep.arch, sweep.layout)
    if task_phys is None:
        return None
    swept = _read_sweep_window(sweep.dump, task_phys, comm_phys, sweep.arch)
    if swept is None:
        return None
    read_start, data = swept
    voted = _vote_on_delta(data, read_start, sweep.arch)
    if voted is None:
        return None
    best_delta, agreeing = voted
    evidence = _BaseEvidence(
        agreeing=agreeing,
        delta=best_delta,
        task_phys=task_phys,
        read_start=read_start,
        data=data,
        btf_field_offsets=sweep.btf_field_offsets,
        comm_phys=comm_phys,
        comm_offset=sweep.comm_offset,
        comm_source=sweep.comm_source,
    )
    resolved = _resolve_base_with_provenance(evidence, sweep.base_context())
    if resolved is None:
        return None
    return InitTaskResult(
        va=resolved.va,
        phys=resolved.phys,
        va_to_pa_delta=best_delta,
        source=resolved.source,
        verified=resolved.verified,
        checks=resolved.checks,
    )


def _read_sweep_window(
    dump: MemoryDump,
    task_phys: int,
    comm_phys: int,
    arch: ArchDefinition,
) -> tuple[int, bytes] | None:
    """``(read_start, bytes)`` of `sweep_window` for one candidate, or None.

    `sweep_window` clamps neither end to the containing physical range, so a
    candidate near a boundary has its read refused with `OutOfBoundsError`.
    That is declined (and logged) rather than read short, which would take
    Stage A's vote over a truncated struct; other exceptions propagate.
    """
    window = sweep_window(task_phys, comm_phys, arch)
    if window is None:
        return None
    read_start, read_end = window
    read_size = read_end - read_start
    try:
        data = dump.read(read_start, read_size)
    except OutOfBoundsError:
        logger.debug(
            "init_task candidate at %#x declined: its pointer-sweep "
            "window [%#x, %#x) crosses a physical range boundary",
            task_phys,
            read_start,
            read_end,
        )
        return None
    return None if len(data) < read_size else (read_start, data)


def _self_referential_pairs(
    data: bytes,
    read_start: int,
    arch: ArchDefinition,
) -> list[tuple[int, int]]:
    """Stage A: ``(phys, masked_va)`` of every self-referential list_head pair.

    A pair is ``next == prev``, nonzero and a kernel VA, read at pointer
    stride from offset 0 of *data*.
    """
    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format
    self_ref_pairs: list[tuple[int, int]] = []  # (phys, masked_va)
    for off in range(0, len(data) - 2 * ptr_size, ptr_size):
        next_val = struct.unpack_from(ptr_fmt, data, off)[0]
        prev_val = struct.unpack_from(ptr_fmt, data, off + ptr_size)[0]
        if next_val == 0 or next_val != prev_val:
            continue
        if not arch.is_kernel_va(next_val):
            continue
        pair_phys = read_start + off
        self_ref_pairs.append((pair_phys, arch.mask_pointer(next_val)))
    return self_ref_pairs


def _vote_on_delta(
    data: bytes,
    read_start: int,
    arch: ArchDefinition,
) -> tuple[int, list[tuple[int, int]]] | None:
    """Stages A-B: the majority virt-to-phys delta and the pairs agreeing on it.

    None with fewer than two self-referential pairs, a winning delta of only
    one vote, or a winning delta that no page mapping could produce.
    """
    self_ref_pairs = _self_referential_pairs(data, read_start, arch)
    if len(self_ref_pairs) < 2:
        return None
    deltas = [v - p for p, v in self_ref_pairs]
    delta_counts = Counter(deltas)
    best_delta, best_count = delta_counts.most_common(1)[0]
    if best_count < 2 or not is_page_mapping_delta(best_delta, arch):
        return None
    agreeing = [(p, v) for p, v in self_ref_pairs if v - p == best_delta]
    return best_delta, agreeing


# ---------------------------------------------------------------------------
# Self-referencing base (layout-free, absolute)
# ---------------------------------------------------------------------------

#: How far below the ``swapper/0`` hit the struct base is searched, in bytes.
#: ``comm`` sits 1.2-3.2 KB into ``task_struct`` on the corpus kernels; the
#: 4096 matches `_SWEEP_BACKWARD_SPAN`, the span the pair vote already trusts.
SELF_BASE_SEARCH_BACKWARD = 4096

#: Nearest the base can be to the hit: ``comm`` is never inside the first
#: cache line of ``task_struct``, so a base closer than one line is not one.
SELF_BASE_SEARCH_FORWARD = 64

#: Bytes from a candidate base within which a pointer to the base is counted
#: as *inside the struct*. `MAX_TASK_STRUCT_SIZE` (14336) rounded up to 16 KiB,
#: so the whole struct is covered on every kernel but nothing of the next
#: object's neighbourhood is.
SELF_BASE_SIZE_BOUND = 16 * 1024

#: Half-width of the window scanned for pointers *to* a candidate base from
#: outside the struct (children of PID 0 hold ``real_parent == &init_task``).
SELF_BASE_EXTERNAL_SPAN = 4 * 1024 * 1024

#: Smallest `SELF_BASE_EXTERNAL_SPAN` the window is narrowed to when a read
#: crosses a physical-range boundary. Below this the struct itself may not fit.
_SELF_BASE_MIN_SPAN = 64 * 1024

#: ``real_parent``, ``parent`` and ``group_leader`` all hold ``&init_task``.
#: The true base scores 3 on the validation kernels and other candidates at
#: most 2, so 3 is the lowest score that separates them.
SELF_BASE_MIN_SELF_POINTERS = 3

#: Self-base pointers a base READS BACK with when its placement is already named
#: by a symbol or the live page tables: that evidence, not the count, pins the
#: base, so the count only has to show a task head (two empty ``list_head``s).
#: Weaker than `SELF_BASE_MIN_SELF_POINTERS`, which has nothing but the count.
SELF_BASE_MIN_READBACK_POINTERS = 2

#: A copy of the kernel nobody points at is a never-booted image, not the
#: running one; a verdict needs at least one reference from outside the struct.
SELF_BASE_MIN_EXTERNAL_REFS = 1

#: Candidates reported per ``comm`` hit by `rank_init_task_bases`.
MAX_RANKED_PER_HIT = 4

#: ``comm`` hits scored by default (an image can hold several kernel copies).
DEFAULT_MAX_HITS = 8

#: Candidates carried on an `InitTaskResult`.
MAX_REPORTED_CANDIDATES = 8

#: ``comm`` strings of the idle task: the running kernel's ``swapper/0`` and
#: the bare, NUL-padded ``swapper`` of a never-booted image or a kernel that
#: has not renamed it. These are `IDLE_COMM_NEEDLES` with one more NUL on the
#: bare needle: the zero-filled tail of the 16-byte ``comm``, which keeps
#: ``"swapper\0<next string>"`` in ``.rodata`` string tables out of a
#: whole-image scan whose bare hits are capped at `MAX_BARE_COMM_HITS`.
SWAPPER_COMM_HIT_PATTERNS: tuple[bytes, ...] = (
    IDLE_COMM_NEEDLES[0],
    IDLE_COMM_NEEDLES[1] + b"\x00",
)
_SWAPPER_COMM_PATTERNS = SWAPPER_COMM_HIT_PATTERNS

#: Bare ``swapper\0\0`` hits kept by `scan_swapper_comm_hits`; ``swapper/0`` hits are never capped.
MAX_BARE_COMM_HITS = 256

#: Hits one combined comm scan may return before its own safety cap (never reached in practice).
_COMM_SCAN_CEILING = 1 << 20


@dataclass(frozen=True)
class _SelfBaseScore:
    """Evidence for one candidate base: pointers to it from inside and outside."""

    phys: int
    comm_phys: int
    self_ptrs: int
    external_refs: int

    @property
    def score(self) -> float:
        """``self_ptrs`` primary, ``external_refs`` a strictly smaller tie-break."""
        return self.self_ptrs + self.external_refs / (self.external_refs + 1)

    @property
    def checks(self) -> tuple[str, ...]:
        return (
            f"self_base_ptrs={self.self_ptrs}",
            f"external_refs={self.external_refs}",
            f"comm@+{self.comm_phys - self.phys}",
        )


@dataclass(frozen=True)
class _HitRanking:
    """Every scored candidate base for one ``comm`` hit under one delta."""

    comm_phys: int
    delta: int
    scores: tuple[_SelfBaseScore, ...]


def _swapper_comm_hit_groups(
    dump: MemoryDump,
    regions: Sequence[ScanRegion],
) -> Iterator[list[int]]:
    """Physical offsets of each `_SWAPPER_COMM_PATTERNS` entry, one list per pattern, lazily."""
    for pattern in _SWAPPER_COMM_PATTERNS:
        yield dump.scan_pattern(pattern, regions, max_results=256)


@dataclass(frozen=True)
class SwapperCommHits:
    """Every swapper ``comm`` hit of an image, found in one pass, and what was dropped."""

    #: ``swapper/0`` hits first, then bare ``swapper`` hits, each in address order.
    hits: tuple[int, ...] = ()
    #: Bare hits dropped past `MAX_BARE_COMM_HITS`; a miss a consumer must report.
    bare_dropped: int = 0


def scan_swapper_comm_hits(dump: MemoryDump) -> SwapperCommHits:
    """Both `SWAPPER_COMM_HIT_PATTERNS` over the image in ONE linear pass.

    `_swapper_comm_hit_groups` costs a pass per pattern; a caller that ranks,
    votes and sweeps over the same hits scans once here and hands the result
    on (``hits=``). ``swapper/0`` hits (rare) are all kept; bare ``swapper``
    hits are capped at `MAX_BARE_COMM_HITS` and the overflow is counted in
    ``bare_dropped`` rather than lost silently.
    """
    regions = _init_task_va_regions(dump)
    if regions is None:
        return SwapperCommHits()
    found = dump.scan_patterns(SWAPPER_COMM_HIT_PATTERNS, regions, _COMM_SCAN_CEILING)
    is_bare = {h: _is_bare_comm_hit(dump, h) for h in found}
    named = [h for h in found if not is_bare[h]]
    bare = [h for h in found if is_bare[h]]
    return SwapperCommHits(
        (*named, *bare[:MAX_BARE_COMM_HITS]), max(0, len(bare) - MAX_BARE_COMM_HITS)
    )


def _is_bare_comm_hit(dump: MemoryDump, phys: int) -> bool:
    """Whether the hit at *phys* is bare ``swapper``; an unreadable hit is not, so never dropped."""
    bare = SWAPPER_COMM_HIT_PATTERNS[1]
    try:
        return dump.read_chunk(phys, len(bare)) == bare
    except Exception:
        return False


def _self_base_candidates(comm_phys: int, ptr_size: int) -> range:
    """Pointer-aligned physical bases in ``[comm - BACKWARD, comm - FORWARD]``."""
    low = max(0, comm_phys - SELF_BASE_SEARCH_BACKWARD)
    low = (low + ptr_size - 1) & ~(ptr_size - 1)
    return range(low, comm_phys - SELF_BASE_SEARCH_FORWARD + 1, ptr_size)


def _read_word_window(
    dump: MemoryDump,
    centre: int,
    ptr_size: int,
) -> tuple[int, bytes] | None:
    """``(start, bytes)`` around *centre*, narrowed until the read is allowed.

    *start* is pointer-aligned and the length a whole number of pointers, so
    the caller can decode it as one array. A read that crosses a physical
    range boundary is refused by `MemoryDump.read`; the window is halved (down
    to `_SELF_BASE_MIN_SPAN`) rather than splicing bytes across the seam.
    """
    span = SELF_BASE_EXTERNAL_SPAN
    while span >= _SELF_BASE_MIN_SPAN:
        start = max(0, centre - span) & ~(ptr_size - 1)
        try:
            data = dump.read(start, centre + span - start)
        except OutOfBoundsError:
            span //= 2
            continue
        usable = len(data) - len(data) % ptr_size
        return (start, data[:usable]) if usable > centre - start else None
    return None


def _word_positions(
    start: int,
    data: bytes,
    targets: Collection[int],
    arch: ArchDefinition,
) -> dict[int, list[int]]:
    """Physical address of every pointer-aligned word in *data* equal to a target.

    Words are canonicalised with ``arch.mask_pointer`` first, as every other
    pointer read here is, so *targets* must be canonical too.
    """
    positions: dict[int, list[int]] = {t: [] for t in targets}
    ptr_size = arch.pointer_size
    for index, (word,) in enumerate(struct.iter_unpack(arch.pointer_format, data)):
        if (word := arch.mask_pointer(word)) in positions:
            positions[word].append(start + index * ptr_size)
    return positions


def _score_self_base(base: int, comm_phys: int, hits: Sequence[int]) -> _SelfBaseScore:
    """Split the physical *hits* on a candidate's VA into inside-the-struct and outside.

    The word at *base* itself is not counted as inside: an empty ``list_head``
    points at its own address, which would fake a self-pointer on any bare one.
    """
    inside = [p for p in hits if base <= p < base + SELF_BASE_SIZE_BOUND]
    return _SelfBaseScore(
        phys=base,
        comm_phys=comm_phys,
        self_ptrs=sum(1 for p in inside if p != base),
        external_refs=len(hits) - len(inside),
    )


def _score_bases_for_hit(
    dump: MemoryDump,
    arch: ArchDefinition,
    comm_phys: int,
    delta: int,
) -> tuple[_SelfBaseScore, ...]:
    """Score every candidate base for one hit, best first; none when unreadable.

    One window read, one pass over it: every candidate's runtime VA is looked
    up in the same decode. Candidates with neither a self-pointer nor an
    external reference are dropped, since they cannot change an argmax.
    """
    window = _read_word_window(dump, comm_phys, arch.pointer_size)
    if window is None:
        return ()
    start, data = window
    ptr_mask = (1 << (8 * arch.pointer_size)) - 1
    base_of = {
        arch.mask_pointer((b + delta) & ptr_mask): b
        for b in _self_base_candidates(comm_phys, arch.pointer_size)
    }
    positions = _word_positions(start, data, base_of, arch)
    scored = [_score_self_base(b, comm_phys, positions[va]) for va, b in base_of.items()]
    kept = [s for s in scored if s.self_ptrs or s.external_refs]
    return tuple(sorted(kept, key=lambda s: (-s.self_ptrs, -s.external_refs, s.phys)))


def _delta_for_hit(
    dump: MemoryDump,
    arch: ArchDefinition,
    comm_phys: int,
    layout: TaskStructLayout | None,
) -> int | None:
    """The stage-A/B delta vote for one hit, or None when it cannot vote."""
    task_phys = validate_init_task_at(dump, comm_phys, arch, layout)
    if task_phys is None:
        return None
    swept = _read_sweep_window(dump, task_phys, comm_phys, arch)
    if swept is None:
        return None
    voted = _vote_on_delta(swept[1], swept[0], arch)
    return None if voted is None else voted[0]


def _rank_hits(
    dump: MemoryDump,
    arch: ArchDefinition,
    hits: Sequence[int],
    delta: int | None,
    layout: TaskStructLayout | None,
    max_hits: int,
) -> list[_HitRanking]:
    """Rank candidate bases for the first *max_hits* hits that have a delta."""
    rankings: list[_HitRanking] = []
    for comm_phys in dict.fromkeys(hits):
        if len(rankings) >= max_hits:
            break
        hit_delta = delta if delta is not None else _delta_for_hit(dump, arch, comm_phys, layout)
        if hit_delta is None:
            continue
        scores = _score_bases_for_hit(dump, arch, comm_phys, hit_delta)
        rankings.append(_HitRanking(comm_phys, hit_delta, scores))
    return rankings


def _decide_self_base(scores: Sequence[_SelfBaseScore]) -> _SelfBaseScore | None:
    """The candidate that is the unique argmax of both counts, or None.

    A tie, a top self-pointer count below `SELF_BASE_MIN_SELF_POINTERS`, or a
    top external count below `SELF_BASE_MIN_EXTERNAL_REFS` is no decision.
    """
    if not scores:
        return None
    top_self = max(s.self_ptrs for s in scores)
    top_ext = max(s.external_refs for s in scores)
    if top_self < SELF_BASE_MIN_SELF_POINTERS or top_ext < SELF_BASE_MIN_EXTERNAL_REFS:
        return None
    by_self = [s for s in scores if s.self_ptrs == top_self]
    by_ext = [s for s in scores if s.external_refs == top_ext]
    if len(by_self) != 1 or len(by_ext) != 1 or by_self[0].phys != by_ext[0].phys:
        return None
    return by_self[0]


def _ranked_candidates(
    rankings: Sequence[_HitRanking],
    va_of: Callable[[int, int], int],
    per_hit: int,
    accepted: Collection[tuple[int, int]] = (),
) -> tuple[InitTaskCandidate, ...]:
    """Every ranking's top *per_hit* scores as candidates, best first.

    *va_of* maps ``(phys, delta)`` to the frame the caller reports in.
    *accepted* holds the ``(comm_phys, base_phys)`` decisions that passed
    `_plausible_decisions`; those candidates carry ``trusted=True``.
    """
    scored = [(s, r.delta) for r in rankings for s in r.scores[:per_hit]]
    scored.sort(key=lambda sd: (-sd[0].self_ptrs, -sd[0].external_refs, sd[0].phys))
    return tuple(
        InitTaskCandidate(
            s.phys,
            va_of(s.phys, d),
            s.score,
            "self_reference",
            s.checks,
            trusted=(s.comm_phys, s.phys) in accepted,
            external_refs=s.external_refs,
        )
        for s, d in scored
    )


def rank_init_task_bases(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    delta: int | None = None,
    max_hits: int = DEFAULT_MAX_HITS,
    hits: Sequence[int] | None = None,
) -> tuple[InitTaskCandidate, ...]:
    """Every scored ``init_task`` base for every swapper ``comm`` hit, best first.

    Scores each pointer-aligned base in ``[hit - 4096, hit - 64]`` by how many
    pointers to it sit inside the struct (``self_base_ptrs``) and outside it
    (``external_refs``); ``score`` is the first plus a sub-unit tie-break from
    the second. *delta* (runtime VA minus physical) is applied to every hit
    when given, else each hit votes its own (stages A/B), so an image carrying
    several kernel copies is judged copy by copy. Hits with no delta are
    skipped; at most *max_hits* hits are scored. ``va`` is the runtime VA.

    *hits* are the physical ``comm`` hits to score (see `scan_swapper_comm_hits`);
    None scans for them. Each candidate's ``trusted`` says whether the
    self-reference decision rule accepts it for its hit; a consumer reads the
    verdict with `trusted_candidate`, never by re-deriving it from ``score``.
    """
    if hits is None:
        regions = _init_task_va_regions(dump)
        if regions is None:
            return ()
        hits = [h for group in _swapper_comm_hit_groups(dump, regions) for h in group]
    rankings = _rank_hits(dump, arch, hits, delta, None, max_hits)

    def resolver_for(rank_delta: int) -> _BaseResolver:
        return _BaseResolver(arch, rank_delta, 0, {}, None)

    accepted = {(r.comm_phys, s.phys) for r, s in _plausible_decisions(rankings, resolver_for)}
    ptr_mask = (1 << (8 * arch.pointer_size)) - 1
    return _ranked_candidates(
        rankings, lambda p, d: (p + d) & ptr_mask, MAX_RANKED_PER_HIT, accepted
    )


def trusted_candidate(candidates: Sequence[InitTaskCandidate]) -> InitTaskCandidate | None:
    """The candidate the init_task decision rule trusts, or None.

    Accepted bases (``trusted``) are per ``comm`` hit; several kernel copies
    can each pass, and the running one is the one the rest of memory points
    at: the unique most externally referenced. The same rule
    `_synthesize_by_self_reference` applies, so every consumer agrees.
    """
    return _unique_most_referenced([c for c in candidates if c.trusted], lambda c: c.external_refs)


def leading_candidates(candidates: Sequence[InitTaskCandidate]) -> list[InitTaskCandidate]:
    """Per kernel copy, the base that unambiguously leads it, for corroboration by other evidence.

    A copy is the candidates sharing one VA-to-PA delta (one ``comm`` hit's
    ranking). Its leader is the strictly highest score, at or above
    `SELF_BASE_MIN_SELF_POINTERS`, with at least `SELF_BASE_MIN_EXTERNAL_REFS`
    outside references; a tie at the top, or a top below it, leaves that copy
    leaderless. This is weaker than `trusted_candidate` (it does not require the
    argmax of both counts) and is NOT an acceptance rule: it only says which base
    a second, independent witness (the live page tables) may vouch for. At most
    one leader per delta, so such a witness can only choose between copies,
    never between bases of one hit.
    """
    copies: dict[int, list[InitTaskCandidate]] = {}
    for candidate in candidates:
        copies.setdefault(candidate.va - candidate.phys, []).append(candidate)
    leaders = []
    for copy in copies.values():
        top = max(c.score for c in copy)
        best = [c for c in copy if c.score == top]
        if (
            len(best) == 1
            and top >= SELF_BASE_MIN_SELF_POINTERS
            and best[0].external_refs >= SELF_BASE_MIN_EXTERNAL_REFS
        ):
            leaders.append(best[0])
    return leaders


@dataclass(frozen=True)
class _SelfReferenceOutcome:
    """What the self-reference strategy found: a decision, and what it weighed."""

    result: InitTaskResult | None
    candidates: tuple[InitTaskCandidate, ...]
    #: Hits that could not vote on a delta; the per-hit sweep would decline them identically.
    undecidable_hits: frozenset[int] = frozenset()


def _plausible_decisions(
    rankings: Sequence[_HitRanking],
    resolver_for: Callable[[int], _BaseResolver],
) -> list[tuple[_HitRanking, _SelfBaseScore]]:
    """Per-hit decisions whose de-shifted VA is also a plausible ``init_task``."""
    accepted = []
    for ranking in rankings:
        decided = _decide_self_base(ranking.scores)
        if decided is None:
            continue
        resolver = resolver_for(ranking.delta)
        if resolver.is_plausible(resolver.de_shift(decided.phys)):
            accepted.append((ranking, decided))
    return accepted


def _accepted_self_bases(
    sweep: _SweepContext,
    rankings: Sequence[_HitRanking],
) -> list[tuple[_HitRanking, _SelfBaseScore]]:
    """`_plausible_decisions` against this sweep's KASLR shift and text anchor."""
    return _plausible_decisions(
        rankings,
        lambda delta: _BaseResolver(
            sweep.arch, delta, sweep.kaslr_shift, sweep.symbols, sweep.text_base
        ),
    )


def _unique_most_referenced(items: Sequence[_T], refs: Callable[[_T], int]) -> _T | None:
    """The one item with strictly the most *refs*, or None when empty or tied."""
    if not items:
        return None
    top = max(refs(i) for i in items)
    best = [i for i in items if refs(i) == top]
    return best[0] if len(best) == 1 else None


def _pick_among_copies(
    accepted: Sequence[tuple[_HitRanking, _SelfBaseScore]],
) -> tuple[_HitRanking, _SelfBaseScore] | None:
    """The accepted copy with the unique most external references, or None.

    Several kernel copies can each pass on their own; the running one is the
    one the rest of memory points at.
    """
    return _unique_most_referenced(accepted, lambda a: a[1].external_refs)


def _synthesize_by_self_reference(
    sweep: _SweepContext,
    hits: Sequence[int],
) -> _SelfReferenceOutcome:
    """The self-reference strategy over *hits*: an `InitTaskResult` or just the ranking."""
    rankings = _rank_hits(sweep.dump, sweep.arch, hits, None, sweep.layout, DEFAULT_MAX_HITS)
    undecidable = _hits_without_delta(hits, rankings)

    def de_shifted(phys: int, delta: int) -> int:
        return _BaseResolver(
            sweep.arch, delta, sweep.kaslr_shift, sweep.symbols, sweep.text_base
        ).de_shift(phys)

    accepted = _accepted_self_bases(sweep, rankings)
    ranked = _ranked_candidates(
        rankings, de_shifted, MAX_RANKED_PER_HIT, {(r.comm_phys, s.phys) for r, s in accepted}
    )
    picked = _pick_among_copies(accepted)
    if picked is None:
        return _SelfReferenceOutcome(None, ranked, undecidable)
    ranking, base = picked
    chosen = InitTaskCandidate(
        base.phys,
        de_shifted(base.phys, ranking.delta),
        base.score,
        "self_reference",
        base.checks,
        trusted=True,
        external_refs=base.external_refs,
    )
    result = InitTaskResult(
        va=chosen.va,
        phys=base.phys,
        va_to_pa_delta=ranking.delta,
        source="self_reference",
        verified=True,
        checks=base.checks,
        candidates=_merge_candidates(chosen, ranked),
    )
    logger.info(
        "init_task VA (self-reference): %#x (base_phys=%#x, %s)",
        result.va,
        base.phys,
        ", ".join(base.checks),
    )
    return _SelfReferenceOutcome(result, ranked, undecidable)


def _hits_without_delta(hits: Sequence[int], rankings: Sequence[_HitRanking]) -> frozenset[int]:
    """The hits `_rank_hits` examined and skipped for want of a delta.

    It stops after *max_hits* rankings, so hits past the last ranking are only
    known to be examined when it did not stop early; the caller passes the
    default cap, so a full ranking list means the tail was never looked at.
    """
    ranked = {r.comm_phys for r in rankings}
    examined = list(dict.fromkeys(hits))
    if len(rankings) >= DEFAULT_MAX_HITS:
        examined = examined[: examined.index(rankings[-1].comm_phys) + 1]
    return frozenset(h for h in examined if h not in ranked)


def _merge_candidates(
    chosen: InitTaskCandidate,
    ranked: Sequence[InitTaskCandidate],
) -> tuple[InitTaskCandidate, ...]:
    """*chosen* first, then the ranked others, bounded by `MAX_REPORTED_CANDIDATES`."""
    others = [c for c in ranked if c.phys != chosen.phys]
    return (chosen, *others)[:MAX_REPORTED_CANDIDATES]


def text_anchor(
    symbols: Mapping[str, int],
    text_base: int | None,
) -> tuple[int, str] | None:
    """The start-of-text VA an ``init_task`` candidate is judged against, named.

    Returns ``(virtual_address, source_name)``, or None when no source answered
    -- an absence of evidence, not evidence of absence. The name travels with
    the address so `_implausibility_reason` can say which oracle it judged
    against, since the two carry different confidence.

    kallsyms answers first (``_stext``, else ``_text``): it is the sharpest
    statement of where ``.text`` begins and is already in the candidate's
    de-shifted frame. The fallback is the hardware anchor
    (`recovery.hardware_anchors`: the x86-64 IDT's lowest handler rounded down
    to the KASLR alignment), which may sit below the true ``_stext`` and so
    shifts the accepted window down by at most that rounding.
    """
    for name in ("_stext", "_text"):
        va = symbols.get(name)
        if va:
            return va, name
    if text_base is not None:
        return text_base, "the hardware-anchor text base"
    return None


#: The pre-public spelling, kept so existing importers keep working.
_text_anchor = text_anchor


def _stext_distance(
    de_shifted_va: int,
    symbols: dict[str, int],
    *,
    text_base: int | None = None,
) -> int | None:
    """Distance from the start of kernel text to a candidate init_task.

    Both operands are in the de-shifted frame (the caller converts *text_base*;
    see `synthesize_init_task_va`). None means no text anchor was available,
    which is not evidence against the candidate.
    """
    anchor = text_anchor(symbols, text_base)
    if anchor is None:
        return None
    return de_shifted_va - anchor[0]


def _is_plausible_init_task_va(
    de_shifted_va: int,
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    text_base: int | None = None,
) -> bool:
    """Whether *de_shifted_va* can be ``init_task`` at all.

    The cheapest true statement about ``init_task`` that a wrong answer cannot
    satisfy: it lives in ``.data``, which the linker places after ``.text``, so
    it follows ``_stext`` by a bounded amount (see
    :data:`MAX_STEXT_TO_INIT_TASK`). Every base strategy applies it, so a VA
    derived against a different copy of the kernel image is rejected.

    *text_base* keeps the bound enforced under ``CONFIG_KALLSYMS=n``. Only when
    no source states where text starts does the check fail open to
    ``arch.is_kernel_va()`` alone.
    """
    if not arch.is_kernel_va(de_shifted_va):
        return False
    distance = _stext_distance(de_shifted_va, symbols, text_base=text_base)
    if distance is None:
        return True
    return 0 <= distance <= MAX_STEXT_TO_INIT_TASK


def _implausibility_reason(
    de_shifted_va: int,
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    text_base: int | None = None,
) -> str:
    """Say which clause of `_is_plausible_init_task_va` a candidate failed.

    The message names the oracle as well as the distance: a carved IDT text
    base carries less weight than kallsyms' ``_stext``.
    """
    if not arch.is_kernel_va(de_shifted_va):
        return f"{de_shifted_va:#x} is not a kernel virtual address"
    anchor = text_anchor(symbols, text_base)
    if anchor is None:
        return (
            "no reason (neither kallsyms nor a hardware anchor supplied a "
            "text base to judge against)"
        )
    text_va, source = anchor
    return _distance_reason(de_shifted_va - text_va, text_va, source)


def _distance_reason(distance: int, text_va: int, source: str) -> str:
    """The text-distance clause of `_implausibility_reason`, naming *source*."""
    if distance < 0:
        return (
            f"it precedes {source} ({text_va:#x}) by "
            f"{-distance / 1048576:.1f} MiB, and .data follows .text"
        )
    return (
        f"it follows {source} ({text_va:#x}) by {distance / 1048576:.1f} MiB, "
        f"beyond the {MAX_STEXT_TO_INIT_TASK / 1048576:.0f} MiB bound "
        f"(2.5 times the largest gap in the ground-truth profiles)"
    )


@dataclass(frozen=True)
class _BaseEvidence:
    """What one ``comm`` hit's sweep found: the inputs Stage C weighs."""

    agreeing: list[tuple[int, int]]
    delta: int
    task_phys: int
    read_start: int
    data: bytes
    btf_field_offsets: dict[int, str]
    comm_phys: int
    comm_offset: int | None
    comm_source: str = "btf_comm"


@dataclass(frozen=True)
class _BaseContext:
    """The image facts Stage C judges a candidate base against."""

    arch: ArchDefinition
    kaslr_shift: int
    symbols: dict[str, int]
    text_base: int | None = None


def _resolve_init_task_base(
    evidence: _BaseEvidence,
    context: _BaseContext,
) -> tuple[int, int] | None:
    """Compute init_task de-shifted VA from self-referential pairs + delta.

    Strategies, strongest first: ``comm`` arithmetic, a BTF field vote, a
    scoring heuristic; each declines implausible VAs. Returns
    ``(de_shifted_va, base_phys)`` or None.
    """
    resolved = _resolve_base_with_provenance(evidence, context)
    return None if resolved is None else (resolved.va, resolved.phys)


@dataclass(frozen=True)
class _ResolvedBase:
    """A base `_resolve_init_task_base` settled on, and how it was established."""

    va: int
    phys: int
    source: str
    verified: bool
    checks: tuple[str, ...]


def _resolve_base_with_provenance(
    evidence: _BaseEvidence,
    context: _BaseContext,
) -> _ResolvedBase | None:
    """`_resolve_init_task_base`'s strategy cascade, keeping which strategy answered.

    Only the comm-anchored base is ``verified``: the matched string pins it by
    arithmetic from a stated ``comm`` offset. A field vote or the scoring
    heuristic is an inference and never is.
    """
    ev = evidence
    resolver = _BaseResolver(
        context.arch, ev.delta, context.kaslr_shift, context.symbols, context.text_base
    )
    found = _resolve_by_comm_anchor(resolver, ev.comm_phys, ev.comm_offset)
    if found is not None:
        return _ResolvedBase(*found, ev.comm_source, True, (f"comm@+{ev.comm_offset}",))
    if ev.btf_field_offsets:
        found = _resolve_by_btf_vote(resolver, ev.agreeing, ev.btf_field_offsets)
        if found is not None:
            return _ResolvedBase(*found, "heuristic", False, ("btf_field_vote",))
    found = _resolve_by_heuristic(
        resolver, ev.agreeing, ev.task_phys, ev.read_start, ev.data, context.arch.pointer_format
    )
    if found is None:
        return None
    return _ResolvedBase(*found, "heuristic", False, (f"self_ref_pairs={len(ev.agreeing)}",))


@dataclass(frozen=True)
class _BaseResolver:
    """The frame facts every `_resolve_init_task_base` strategy shares."""

    arch: ArchDefinition
    delta: int
    kaslr_shift: int
    symbols: dict[str, int]
    text_base: int | None

    def de_shift(self, base_phys: int) -> int:
        """Runtime VA of *base_phys*, brought into kallsyms' frame."""
        return self.arch.mask_pointer((base_phys + self.delta - self.kaslr_shift) & ((1 << 64) - 1))

    def is_plausible(self, va: int) -> bool:
        """`_is_plausible_init_task_va` against this resolver's text anchor."""
        return _is_plausible_init_task_va(va, self.symbols, self.arch, text_base=self.text_base)


def _resolve_by_comm_anchor(
    resolver: _BaseResolver,
    comm_phys: int,
    comm_offset: int | None,
) -> tuple[int, int] | None:
    """Strategy 0 (exact): the matched string *is* the anchor.

    *comm_phys* is where the ``swapper`` string was found and *comm_offset*
    (from BTF or a donor) how far ``comm`` sits into ``task_struct``, so the
    base is a subtraction that cannot tie, unlike the field vote.

    ``init_task`` is cache-line aligned, so a base that is not 64-byte aligned
    means the match or the offset is wrong; it falls through rather than
    being trusted.
    """
    if comm_offset is None or comm_phys - comm_offset < 0:
        return None
    base_phys = comm_phys - comm_offset
    va = resolver.de_shift(base_phys)
    if base_phys % 64 != 0:
        logger.debug(
            "comm-anchored init_task base %#x is not 64-byte aligned; falling through to the vote",
            base_phys,
        )
    elif resolver.is_plausible(va):
        logger.info(
            "init_task VA (comm-anchored): %#x (base_phys=%#x, comm at +%d)",
            va,
            base_phys,
            comm_offset,
        )
        return va, base_phys
    else:
        _warn_implausible_comm_anchor(resolver, va)
    return None


def _warn_implausible_comm_anchor(resolver: _BaseResolver, va: int) -> None:
    """Say why a comm-anchored VA was rejected, naming the oracle."""
    logger.warning(
        "Rejecting comm-anchored init_task VA %#x: %s. This is the "
        "signature of a candidate derived against a different copy of "
        "the kernel image than the running one.",
        va,
        _implausibility_reason(va, resolver.symbols, resolver.arch, text_base=resolver.text_base),
    )


def _btf_vote_candidates(
    resolver: _BaseResolver,
    agreeing: list[tuple[int, int]],
    btf_field_offsets: dict[int, str],
) -> list[tuple[int, int]]:
    """``(va, base_phys)`` for every plausible pair/field-offset combination.

    Each base is ``pair_phys - field_byte_offset`` for a BTF-known
    self-referential field; *task_phys* is not used, because the validator's
    PID=0 match may hit a zero in an adjacent struct. Implausible bases are
    filtered before the vote so they cannot out-vote a plausible one.
    """
    va_with_phys: list[tuple[int, int]] = []  # (va, base_phys) per candidate
    for pair_phys, _pair_va in agreeing:
        for byte_offset, _field_name in btf_field_offsets.items():
            base_phys = pair_phys - byte_offset
            if base_phys % 64 != 0 or base_phys < 0:
                continue
            va = resolver.de_shift(base_phys)
            if not resolver.is_plausible(va):
                continue
            va_with_phys.append((va, base_phys))
    return va_with_phys


def _resolve_by_btf_vote(
    resolver: _BaseResolver,
    agreeing: list[tuple[int, int]],
    btf_field_offsets: dict[int, str],
) -> tuple[int, int] | None:
    """Strategy 1 (preferred): BTF-guided exact computation, by vote.

    Requires >=2 independent fields to agree (prevents false positives from
    non-init_task self-ref pairs) and a unique winner.
    """
    from collections import Counter as _Ctr

    va_with_phys = _btf_vote_candidates(resolver, agreeing, btf_field_offsets)
    if not va_with_phys:
        return None
    va_counts = _Ctr(va for va, _ in va_with_phys)
    best_count = max(va_counts.values())
    tied = [va for va, c in va_counts.items() if c == best_count]
    if best_count >= 2 and len(tied) == 1:
        best_va = tied[0]
        best_phys = next(p for v, p in va_with_phys if v == best_va)
        logger.info(
            "init_task VA (BTF-guided): %#x (%d/%d fields agree)",
            best_va,
            best_count,
            len(va_with_phys),
        )
        return best_va, best_phys
    _log_inconclusive_vote(tied, best_count)
    return None


def _log_inconclusive_vote(tied: list[int], best_count: int) -> None:
    """Explain why the BTF-guided vote declined.

    A tie is not a verdict, and since ``thread_group`` left ``task_struct`` in
    6.7 only two fields vote, so ties are normal on modern kernels. Breaking
    one by address order or by proximity to ``_stext`` would favour the decoy
    below the real base, so the vote declines and Strategy 2 decides on the
    bytes at the candidate base.
    """
    if best_count >= 2:
        logger.info(
            "BTF-guided: %d candidates tied at %d votes; the vote "
            "cannot separate them, deferring to the scoring heuristic",
            len(tied),
            best_count,
        )
    else:
        logger.debug(
            "BTF-guided: best candidate has only %d agreement(s), falling through to heuristic",
            best_count,
        )


def _resolve_by_heuristic(
    resolver: _BaseResolver,
    agreeing: list[tuple[int, int]],
    task_phys: int,
    read_start: int,
    data: bytes,
    ptr_fmt: str,
) -> tuple[int, int] | None:
    """Strategy 2 (fallback): heuristic struct base estimation.

    Every cache-line-aligned base ``200..3200`` bytes below *task_phys* is
    scored; the first base reaching the highest score wins.
    """
    best_base: int | None = None
    best_score = -1
    for pid_offset in range(200, 3200, 4):
        base = task_phys - pid_offset
        score = _heuristic_base_score(resolver, base, agreeing, read_start, data, ptr_fmt)
        if score is not None and score > best_score:
            best_score = score
            best_base = base
    if best_base is None:
        return None
    result_va = resolver.de_shift(best_base)
    logger.info(
        "init_task VA (heuristic): %#x (base_phys=%#x, score=%d, %d self-ref ptrs)",
        result_va,
        best_base,
        best_score,
        len(agreeing),
    )
    return result_va, best_base


def _pairs_fit_struct_at(base: int, agreeing: Sequence[tuple[int, int]]) -> bool:
    """Whether the self-referential pairs *above* *base* all lie within one ``task_struct``.

    Pairs below *base* belong to the object before it and say nothing about
    this candidate, so they must not exclude it. At least one pair above
    *base* is required.
    """
    attributed = [p for p, _ in agreeing if p > base]
    return bool(attributed) and all(p - base < MAX_TASK_STRUCT_SIZE for p in attributed)


def _heuristic_base_score(
    resolver: _BaseResolver,
    base: int,
    agreeing: list[tuple[int, int]],
    read_start: int,
    data: bytes,
    ptr_fmt: str,
) -> int | None:
    """Strategy 2's score for one candidate *base*, or None if it is inadmissible.

    Admissible means 64-byte aligned, plausible under the same
    `_is_plausible_init_task_va` bound every strategy uses, and fitting the
    agreeing pairs (`_pairs_fit_struct_at`).
    """
    if base % 64 != 0 or base < 0:
        return None
    de_shifted = resolver.de_shift(base)
    if not resolver.is_plausible(de_shifted):
        return None
    if not _pairs_fit_struct_at(base, agreeing):
        return None
    score = 0
    dist = _stext_distance(de_shifted, resolver.symbols, text_base=resolver.text_base)
    if dist is not None:
        score += max(0, 28 - (dist >> 20))
    return score + _first_bytes_score(base - read_start, data, ptr_fmt, resolver.arch)


def _first_bytes_score(
    base_in_window: int,
    data: bytes,
    ptr_fmt: str,
    arch: ArchDefinition,
) -> int:
    """First-bytes heuristic: thread_info.flags at offset 0, a stack VA at 16-32.

    Zero when the base's first 16 bytes are not inside *data*.
    """
    if not 0 <= base_in_window <= len(data) - 16:
        return 0
    score = 0
    first_qword = struct.unpack_from(ptr_fmt, data, base_in_window)[0]
    if first_qword == 0:
        score += 30
    elif first_qword < 0x100:
        score += 10
    # Check for a kernel VA at offset 16-32 (stack pointer)
    for stack_off in (16, 24):
        if base_in_window + stack_off + 8 <= len(data):
            stack_val = struct.unpack_from(ptr_fmt, data, base_in_window + stack_off)[0]
            if arch.is_kernel_va(stack_val):
                score += 20
                break
    return score


def compute_banner_va(
    scan_results: list[ScanResult],
    banner_bytes: bytes | None,
    init_task_result: InitTaskResult | None,
    arch: ArchDefinition | None,
    kaslr_shift: int,
    *,
    va_bits: int | None = None,
    kernel_version: str | None = None,
) -> int:
    """Compute the linux_banner VA for the ISF symbol table.

    The dump may hold several copies of the banner string (dmesg, /proc/version,
    modules); only the one in the kernel image's ``.rodata`` has the right VA.
    It is the copy whose runtime VA under init_task's VA-to-PA delta falls
    inside the architecture's kernel-image window; among several, the one
    physically nearest init_task wins.

    *va_bits* selects the window's layout and *kernel_version* the link-base
    generation within it (the arm64 image base moved when ``MODULES_VSIZE``
    grew between 6.5 and 6.6). Pass whichever is known: a window drawn at the
    wrong width admits nothing, and without them the architecture answers its
    lowest candidate window. Where it cannot state a window, no banner is
    found.

    Returns a de-shifted VA, or 0 if the VA cannot be determined.
    """
    if init_task_result is None or arch is None:
        return 0
    image_window = _banner_image_window(arch, kaslr_shift, va_bits, kernel_version)
    best_va = 0
    best_dist = 2**63
    for sr in scan_results:
        de_shifted = _kernel_image_banner_va(
            sr,
            banner_bytes,
            init_task_result.va_to_pa_delta,
            image_window,
            arch,
            kaslr_shift,
        )
        if de_shifted is None:
            continue
        dist = abs(sr.offset - init_task_result.phys)
        if dist < best_dist:
            best_dist = dist
            best_va = de_shifted
    _log_banner_va(best_va, best_dist)
    return best_va


def runtime_image_va(arch: ArchDefinition, phys: int, delta: int) -> int:
    """The runtime VA *phys* maps to under the image delta *delta*.

    Wrapped to 64 bits, then masked as a kernel pointer by *arch*.
    """
    return arch.mask_pointer((phys + delta) & ((1 << 64) - 1))


def _banner_image_window(
    arch: ArchDefinition,
    kaslr_shift: int,
    va_bits: int | None,
    kernel_version: str | None,
) -> tuple[int, int] | None:
    """The runtime kernel-image VA window a banner copy must land in.

    The same for every banner hit, so resolved once. Candidates are runtime
    VAs (de-shifted only after the test), so the window is moved by the slide
    where the architecture admits it.
    """
    return arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=kernel_version
    )


def _kernel_image_banner_va(
    sr: ScanResult,
    banner_bytes: bytes | None,
    delta: int,
    image_window: tuple[int, int] | None,
    arch: ArchDefinition,
    kaslr_shift: int,
) -> int | None:
    """*sr*'s de-shifted VA if it is the kernel-image banner copy, else None.

    The hit must match the selected banner content (avoid mixing linux_banner
    with linux_proc_banner on 6.1+ kernels), and its runtime VA must fall
    inside the kernel image -- otherwise it is a spurious copy.
    """
    if sr.scanner_name != "linux_banner":
        return None
    if sr.data != banner_bytes:
        return None
    masked = runtime_image_va(arch, sr.offset, delta)
    if image_window is None or not (image_window[0] <= masked <= image_window[1]):
        return None  # not in kernel image — spurious copy
    return arch.mask_pointer((masked - kaslr_shift) & ((1 << 64) - 1))


def _log_banner_va(best_va: int, best_dist: int) -> None:
    """Report the synthesized banner VA, or that no image copy was found."""
    if best_va != 0:
        logger.info(
            "Synthesized linux_banner VA: %#x (kernel-image copy, %d bytes from init_task)",
            best_va,
            best_dist,
        )
    else:
        logger.info("Synthesized linux_banner with address=0 (no kernel-image banner copy found)")
