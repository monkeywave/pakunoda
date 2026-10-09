"""init_task finding, validation, VA synthesis, and banner VA computation.

Extracted from pipeline.py to keep the pipeline orchestrator thin.
All functions are module-level (no Pipeline dependency).  The pipeline
calls into this module for init_task-related work.
"""

from __future__ import annotations

import dataclasses
import logging
import struct
from collections import Counter
from collections.abc import Callable, Collection, Mapping, MutableSequence, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScanRegion
from pakunoda.core.isf_flatten import flatten_isf_fields, member_offset
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import OutOfBoundsError
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable
from pakunoda.profile_probe import max_physical_address

if TYPE_CHECKING:
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.parsers.btf.parser import BTFMember

logger = logging.getLogger(__name__)

# Where the kernel image sits is `ArchDefinition.kernel_image_va_range`, an
# inclusive window that differs per architecture and, on AArch64, per address
# width and kernel release. It used to be a literal here, named for ARM64 and
# applied to everything, and then a bare floor on the architecture -- which was
# still only half an answer, because a floor cannot exclude the module and
# vmalloc space that sits above the image on every port.

#: Largest plausible distance from ``_stext`` to ``init_task``, in bytes.
#:
#: Measured across all 16 ground-truth profiles in the corpus, kernels 3.10
#: through 6.11 and both architectures: ``init_task`` always *follows*
#: ``_stext`` -- it is in ``.data``, which the linker places after ``.text`` --
#: and the largest gap is 51.2 MiB, on ``ubuntu-24.04-arm64``. This bound is
#: that with two and a half times headroom.
#:
#: It is what separates a candidate derived against the running kernel from one
#: derived against a different copy of the kernel image, which is the R25
#: defect: a dump acquired with LEMON can carry a pristine, never-booted image
#: whose ``init_task.comm`` still reads the static ``swapper`` rather than the
#: running kernel's ``swapper/0``, and whose pointers are link-frame. Deriving a
#: VA from it de-shifts an already-link-frame address a second time. The three
#: wrong answers R25 measured sit 256 MiB, 398 MiB and 441 MiB from ``_stext``,
#: and the tightest of them cleared the previous 256 MiB bound *exactly* --
#: which is why that bound is not merely loose, it was inoperative.
MAX_STEXT_TO_INIT_TASK = 128 * 1024 * 1024

#: Upper bound on ``task_struct`` size, in bytes.
#:
#: Used by ``_resolve_init_task_base``'s Strategy 2 to test whether a
#: self-referential list_head field is close enough to a candidate base to
#: belong to the same struct, and, since R69, by
#: ``disambiguate_init_task_candidates`` to test whether a candidate falls
#: inside the ``task_struct`` window starting at an independently-derived
#: anchor (``profile_probe.resolve_init_task_phys``). Kernel task_struct size
#: ranges from ~3 KB (3.10) to ~14 KB (6.14) across the corpus; this bound
#: covers that with headroom.
MAX_TASK_STRUCT_SIZE = 14336

#: How far *before* a ``task_struct`` base a candidate returned by
#: ``validate_init_task_at`` can legitimately lie.
#:
#: The validator reads backwards from the ``comm`` string and returns the first
#: 4-byte-aligned zero word that has a downstream ``list_head`` -- which is a
#: proxy for the ``pid`` field, not the field itself, and by its own docstring
#: "may hit a zero in an adjacent struct". Since the window starts at
#: ``comm_phys - min(this, comm_phys)`` and ``comm`` sits inside the struct, a
#: returned candidate can precede the base by at most this much.
#:
#: **The safety of using it as an admissibility bound is tautological, which is
#: the strongest form available here.** The candidate is
#: ``window_start + pid_off`` with ``pid_off >= 0``, and ``comm`` lies inside
#: the struct, so ``candidate - base >= -SPAN`` for *any* layout on *any*
#: architecture. The bound is the same constant that bounds the scan producing
#: the candidate, so it can never reject a true candidate -- no measurement
#: required, and none that could invalidate it.
#:
#: A caution about the empirical figure, because it reads like evidence and is
#: not: on ``centos-7`` and ``debian-10`` the winning candidate sits 744 bytes
#: below its anchor, but both have ``offsetof(task_struct, comm) == 1656`` and
#: ``1656 - 2400 == -744``. That is the window's own start reached with
#: ``pid_off == 0`` -- an artifact of this constant, not a fact about
#: ``task_struct``. Change the constant and the "measurement" moves with it. What
#: *is* a layout fact is the ``comm``-to-``pid`` distance, recorded in
#: :data:`COMM_TO_PID_DISTANCE_RANGE`; 2400 carries over 4x headroom on the
#: widest of it, and there is no architectural signal in the number. What
#: matters for discrimination is that the decoys on those two dumps are 2.5 GB
#: and 5.7 GB away.
#:
#: This is the *unconstrained* span, used when nothing states how big
#: ``task_struct`` actually is. When a donor profile does state it, the span is
#: `validator_backward_span`, which will not read a window wider than the
#: struct it is looking for -- 2400 against a ``sizeof`` of 1052 on 2.6.26
#: i386 is a window larger than the whole struct, and reading it is how the
#: V-3 phantom offset was manufactured.
VALIDATOR_BACKWARD_SPAN = 2400

#: Measured ``offsetof(comm) - offsetof(pid)`` across the ground-truth corpus,
#: as an inclusive ``(minimum, maximum)`` in bytes.
#:
#: **Widened from 424--560 (R79/V-3).** That range was measured on the 16
#: 64-bit ground-truth profiles only, and both i386 kernels fall below it:
#: **256** on Debian 4.19.0-12-686 (``comm`` 1164, ``pid`` 908) and **281** on
#: Debian 2.6.26-2-686 (``comm`` 553, ``pid`` 272). Widened rather than
#: parameterised per architecture: the two figures are not an arch-ism but a
#: consequence of a smaller struct with 4-byte pointers, the 64-bit range's own
#: arm64 and x86_64 halves already overlap completely, and a per-arch table
#: would invent a distinction the measurements do not support while still
#: needing a default for the next unseen port.
#:
#: It is a corroboration input, not a gate: `TaskStructLayout.pid_distance`
#: reports a donor's own figure and `TaskStructLayout.pid_distance_is_typical`
#: says whether it sits inside this range, so a layout from an unusual build
#: is logged rather than refused.
COMM_TO_PID_DISTANCE_RANGE = (256, 560)

#: How far *below* the validated candidate ``sweep_window`` reaches.
#:
#: The quantity this has to cover is ``offsetof(task_struct, pid)``, because
#: `validate_init_task_at` returns a proxy for ``pid`` and Stage A has to reach
#: the struct base from there. Measured: 2456 on 6.5.0-41, 2496 on 5.15.0-173,
#: 2768 on 6.14.0-37 -- so 4096 carries roughly 1.5x headroom, not the 4x its
#: sibling above enjoys. It is inherited from the original implementation
#: rather than calibrated; do not quote it as a measured value, and do not
#: shrink it without re-measuring ``offsetof(pid)`` across the whole corpus.
#:
#: Note it is *not* bounded by `VALIDATOR_BACKWARD_SPAN`. That constant bounds
#: ``comm_phys - task_phys``, a different distance: `validate_init_task_at`
#: says outright that its window does not reach the struct base on 11 of the
#: 16 ground-truth profiles and does not need to.
_SWEEP_BACKWARD_SPAN = 4096

#: How far past ``comm`` the same window runs, to cover the late-struct
#: ``list_head`` fields Stage A votes on.
#:
#: Not the `_SELF_REF_FIELDS` -- ``ptraced``, ``ptrace_entry`` and
#: ``thread_group`` all sit *before* ``comm`` (2840/2856/absent on 6.14.0-37,
#: 2528/2544/2632 on 6.5.0-41, against ``comm`` at 3312 and 2960), so they are
#: already inside the backward half and justify nothing here. They are also
#: `_resolve_init_task_base`'s input, not Stage A's: Stage A matches any
#: self-referential pointer pair and never consults a field name. What this
#: span buys is the fields after ``comm``: on 6.14.0-37 ``cg_list`` 3936,
#: ``pi_state_list`` 3976 and ``perf_event_list`` 4080, all inside
#: ``comm + 2048``. The magnitude is inherited, with the same caution.
_SWEEP_FORWARD_SPAN = 2048

#: Sanity ceiling on the whole window, and the only number constraining the two
#: spans jointly.
#:
#: It cannot fire from `synthesize_init_task_va`: that caller's ``task_phys``
#: came from `validate_init_task_at`, so ``comm_phys - task_phys`` is under
#: `VALIDATOR_BACKWARD_SPAN` and the window is at most
#: ``2400 + 4096 + 2048 + 7 = 8551`` bytes. It guards a *second* caller, which
#: is why `sweep_window` returns None rather than asserting. The value is a
#: little over twice `MAX_TASK_STRUCT_SIZE` and is likewise inherited -- the
#: gap between 14336 and 32768 is slack, not a derivation.
_MAX_SWEEP_WINDOW = 32768

#: Smallest backward window `validate_init_task_at` will read from ``comm``.
#:
#: Lifted verbatim out of that function's own literal so
#: `validator_backward_span` can apply the same floor after the new
#: ``sizeof``-derived clamp, rather than the two disagreeing about what "too
#: short to hold a ``pid``" means.
MIN_VALIDATOR_BACKWARD_SPAN = 56


@dataclass(frozen=True)
class TaskStructLayout:
    """What some source outside BTF knows about ``task_struct``'s shape.

    The reason this type exists is roadmap V-3. ``comm_offset`` had exactly one
    source -- BTF -- so on a kernel with no BTF the exact subtraction in
    `_resolve_init_task_base`'s Strategy 0 could not run, `validate_init_task_at`
    fell back to a 2400-byte backward scan, and the address the pipeline
    published was ``comm_phys - VALIDATOR_BACKWARD_SPAN``: a phantom that
    *looks* like a claimed ``comm`` offset of 2400 when differenced against
    ground truth, and that the donor gate (`profile_probe.probe_profile`) then
    read ``comm`` from and refused the *correct* donor over.

    A donor profile knows all of this. `from_isf` reads it out of a selected
    donor's ISF ``user_types``, so on a pre-BTF kernel the ``comm`` offset is
    still stated -- by the donor rather than by the image -- and Strategy 0
    runs. Every field is optional because a donor may be partial, and a layout
    that states nothing is indistinguishable from no layout at all: see
    `is_empty`.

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

        Asked of the declared fields rather than of a restated name list, so a
        field added above cannot silently fall out of the check.
        """
        return all(
            getattr(self, field.name) is None
            for field in dataclasses.fields(self)
        )

    @property
    def pid_distance(self) -> int | None:
        """``offsetof(comm) - offsetof(pid)``, or None if either is unstated.

        The quantity :data:`COMM_TO_PID_DISTANCE_RANGE` records, computed from
        the layout in hand rather than from a corpus statistic -- which is what
        made the old 424--560 figure read as evidence about a dump when it was
        only ever evidence about the 16 profiles it came from.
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

        Reads through `flatten_isf_fields` so a donor that wraps ``task_struct``
        members in an anonymous inner struct is handled the same way
        `profile_probe` handles it -- one flattening rule for the whole donor
        leg, not two that can drift.

        A missing document, a missing ``task_struct``, or a malformed
        ``offset``/``size`` each yield an *empty* layout rather than an
        exception: an absent donor fact must degrade to the BTF-era behaviour,
        never to a crash in a fallback leg.

        A ``comm`` offset of **zero** is read as unstated. `flatten_isf_fields`
        deliberately coerces a malformed ``offset`` to 0, "exactly as
        Volatility does", so a damaged donor entry arrives here indistinguishable
        from one claiming ``comm`` is the first member of ``task_struct`` -- and
        no kernel puts it there (offset 0 is ``thread_info``, or ``state`` since
        4.9). Accepting it would make `locate_init_task_from_comm` derive
        ``base == comm_phys``; the corroboration probes would almost certainly
        reject that, but "almost certainly" is not the guarantee to rest an
        anchor on.
        """
        if not isinstance(isf, Mapping):
            return cls()
        user_types = isf.get("user_types")
        if not isinstance(user_types, Mapping):
            return cls()
        struct_size = None
        entry = user_types.get("task_struct")
        if isinstance(entry, Mapping) and isinstance(entry.get("size"), int):
            struct_size = entry["size"]

        fields = flatten_isf_fields(user_types, "task_struct")
        # A flattened ``comm`` offset of 0 is a coerced malformed entry, not a
        # claim that ``comm`` is ``task_struct``'s first member -- see the
        # docstring above -- so it is read as unstated.
        comm_offset = member_offset(fields, "comm")
        if comm_offset == 0:
            comm_offset = None
        return cls(
            comm_offset=comm_offset,
            pid_offset=member_offset(fields, "pid"),
            tasks_offset=member_offset(fields, "tasks"),
            struct_size=struct_size,
        )


def validator_backward_span(layout: TaskStructLayout | None) -> int | None:
    """How far back from ``comm`` `validate_init_task_at` may read.

    :data:`VALIDATOR_BACKWARD_SPAN` when nothing states a size, and the
    **guard against the V-3 phantom** when something does: a backward window
    wider than ``sizeof(task_struct)`` cannot be describing ``task_struct``, so
    it is rejected in favour of the size itself. On Debian 2.6.26-2-686 i386
    the unconstrained span is 2400 against a ``sizeof`` of **1052** -- the
    window is more than twice the entire struct, which is precisely how a zero
    word in an unrelated neighbour came to be reported as ``init_task.pid``.

    Clamped again to ``comm_offset`` when the layout states one, because the
    struct base is then known exactly and no byte before it is evidence.

    Returns None when what is left is under
    :data:`MIN_VALIDATOR_BACKWARD_SPAN`, i.e. too short to hold a ``pid``
    ahead of a ``list_head`` -- the same refusal the caller already made on
    that floor, hoisted here so one function owns the whole rule.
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

    `locate_init_task_from_comm` and `validate_init_task_at` both pull a ``u32``
    ``pid`` and a pointer pair out of a byte window, and both accept ``arch``
    being None. Written out per site, the x86_64 defaults stood twice and the
    endianness line at one of them had decayed into a tautology
    (``">" if arch.endianness.value == ">" else "<"`` is
    ``arch.endianness.value``). One builder now owns the whole fallback.
    """

    u32_fmt: str
    ptr_size: int
    ptr_fmt: str
    is_kernel_va: Callable[[int], bool]


def _arch_reads(arch: ArchDefinition | None) -> _ArchReads:
    """*arch*'s read formats, or the x86_64 defaults when there is no *arch*.

    The formats come from the architecture rather than from a hardcoded 8 and a
    hand-rolled prefix: `ArchDefinition.pointer_format` already carries
    endianness, so it is used bare, and the ``u32`` format comes from
    `ArchDefinition.struct_format` for the same reason. On the two 64-bit
    architectures the pipeline currently admits these are the same ``"<Q"``/
    ``">Q"`` and the same stride as before.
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

    ``comm_phys - layout.comm_offset``, which is arithmetic rather than a
    search -- the same move `_resolve_init_task_base`'s Strategy 0 makes with a
    BTF-supplied offset, available here to the pre-BTF legs that have a donor
    instead. Returns None when the layout does not state ``comm``, when the
    subtraction leaves the dump, or when the bytes at the derived base
    contradict it.

    Corroboration uses whatever else the layout states, and each clause is a
    fact about ``init_task`` specifically rather than about ``task_struct``:
    ``pid`` is zero (it is PID 0), and ``tasks.next``/``tasks.prev`` are both
    kernel virtual addresses (the task ring is always linked). On
    ``victoria-v8`` that pair reduces 23 ``swapper`` string hits to exactly
    one surviving base, and it is the ground-truth ``init_task``.

    A layout stating only ``comm`` corroborates nothing and is accepted on the
    subtraction alone -- deliberately, because the caller then disambiguates
    across candidates and one uncorroborated candidate still beats a phantom.
    It is *not* accepted unread, though: the base still has to be a readable
    physical address in this dump. Returning an unvalidated one made every
    ``swapper`` hit a candidate, page-cache copies of a never-booted kernel
    image included, and `disambiguate_init_task_candidates` then picked among
    them with ``min()`` and no anchor.
    """
    if layout.comm_offset is None:
        return None
    base = comm_phys - layout.comm_offset
    if base < 0:
        return None
    probes = [off for off in (layout.pid_offset, layout.tasks_offset)
              if off is not None]
    reads = _arch_reads(arch)
    # ``default=0``: with nothing to probe the window collapses to one
    # ``list_head``'s worth of bytes at the base itself. That corroborates
    # nothing -- both clauses below are skipped -- but it is what makes "we
    # returned an address" mean "we could read that address", which is the
    # minimum a returned base must clear even when the layout states only
    # ``comm``. The read also bounds-checks the subtraction against the dump's
    # physical ranges, which ``base < 0`` alone does not.
    need = max(probes, default=0) + 2 * reads.ptr_size
    try:
        buf = dump.read(base, need)
    except OutOfBoundsError:
        logger.debug(
            "comm-anchored init_task base %#x declined: its %d-byte "
            "corroboration window crosses a physical range boundary",
            base, need,
        )
        return None
    if len(buf) != need:
        return None
    if (
        layout.pid_offset is not None
        and struct.unpack_from(reads.u32_fmt, buf, layout.pid_offset)[0] != 0
    ):
        return None
    if layout.tasks_offset is not None:
        nxt = struct.unpack_from(reads.ptr_fmt, buf, layout.tasks_offset)[0]
        prv = struct.unpack_from(
            reads.ptr_fmt, buf, layout.tasks_offset + reads.ptr_size
        )[0]
        if not (reads.is_kernel_va(nxt) and reads.is_kernel_va(prv)):
            return None
    return base


def _default_is_kernel_va(value: int) -> bool:
    """x86_64 4-level-paging canonical kernel range, for an absent *arch*.

    The fallback both `validate_init_task_at` and `locate_init_task_from_comm`
    used to apply inline, named so `_arch_reads` can hand the same one to both
    instead of either site restating the literal.
    """
    return 0xFFFF_8000_0000_0000 <= value <= 0xFFFF_FFFF_FFFF_FFFF


def sweep_window(
    task_phys: int, comm_phys: int, arch: ArchDefinition
) -> tuple[int, int] | None:
    """The physical window `synthesize_init_task_va` sweeps for pointer pairs.

    ``(read_start, read_end)``, or None when the two ends do not describe a
    window worth reading. Extracted from the sweep loop so the spans, the
    pointer-boundary rounding and the size ceiling stay one unit: a caller --
    or a test -- that wants to know what the sweep will read asks this rather
    than reassembling it from the constants, which is how a mirror of it comes
    to omit the ceiling or hardcode an 8-byte pointer.

    *read_start* is rounded **down** to a pointer boundary, because Stage A
    walks the buffer at ``arch.pointer_size`` stride from offset 0 and so
    inherits this alignment. `validate_init_task_at` returns the first zero u32
    with a downstream list_head, which is only 4-byte aligned and in practice
    is not the `pid` field at all -- so on every dump where it landed at
    ``phys % 8 == 4``, every "pointer" read here straddled two real ones, no
    self-referential pair survived, the majority vote collapsed below its own
    threshold, and the *correct* init_task was discarded. Execution then fell
    through to the ``b"swapper\\x00\\x00"`` pattern, which matches a never-booted
    copy of the kernel image. Roadmap R25; measured on 3 of 5 affected dumps,
    and a no-op on an already-aligned candidate.

    Neither end is clamped to the physical range the candidate sits in, so a
    candidate near either boundary yields a window `MemoryDump.read` refuses.
    That refusal is handled at the call site, deliberately: see the `except`
    arm there for why declining beats reading short.
    """
    read_start = (
        max(0, task_phys - _SWEEP_BACKWARD_SPAN) & ~(arch.pointer_size - 1)
    )
    read_end = comm_phys + _SWEEP_FORWARD_SPAN
    if not 0 < read_end - read_start <= _MAX_SWEEP_WINDOW:
        return None
    return read_start, read_end


@dataclass(frozen=True)
class InitTaskResult:
    """Result of init_task VA synthesis, including data needed for pointer-following."""

    va: int  # de-shifted VA for ISF
    phys: int  # physical address (for pointer following)
    va_to_pa_delta: int  # runtime_VA - phys (for VA->PA conversion)


def btf_named_container(
    btf_table: BTFTypeTable, name: str, kinds: Collection[BTFKind] = (BTFKind.STRUCT,),
) -> BTFType | None:
    """The first type called *name* whose kind is in *kinds* and that has members.

    A forward declaration or an empty definition has no members to look a
    field up in, so it is skipped rather than returned.
    """
    return next(
        (t for t in btf_table.get_by_name(name) if t.kind in kinds and t.members), None,
    )


def is_anonymous_member(member: BTFMember) -> bool:
    """Whether *member* contributes no name to a C access path.

    True for an empty name, the parser's ``unnamed*`` placeholders and a
    member BTF itself marks anonymous -- the members whose own members are
    reached as if they belonged to the enclosing type.
    """
    return not member.name or member.name.startswith("unnamed") or member.is_anonymous


def btf_member_offset(
    btf_table: BTFTypeTable, struct_name: str, field_name: str,
) -> int | None:
    """Return the byte offset of *field_name* within *struct_name*, or None.

    Handles anonymous inner structs (common in modern kernels where
    mm_struct wraps its real fields inside an unnamed struct).  Searches
    up to one level of anonymous nesting.
    """
    from pakunoda.parsers.btf.kinds import BTFKind

    for t in btf_table.get_by_name(struct_name):
        if t.kind == BTFKind.STRUCT and t.members:
            # Direct member lookup.
            for m in t.members:
                if m.name == field_name and m.bit_size == 0:
                    return m.bit_offset // 8

            # Search inside anonymous inner structs (one level deep).
            for m in t.members:
                if is_anonymous_member(m):
                    inner = btf_table[m.type_id]
                    if inner.kind == BTFKind.STRUCT and inner.members:
                        parent_off = m.bit_offset
                        for im in inner.members:
                            if im.name == field_name and im.bit_size == 0:
                                return (parent_off + im.bit_offset) // 8
            break  # only check first STRUCT definition
    return None


#: Depth limit for `_find_member`'s descent through anonymous members.
#: `ctl_table_header.ctl_table` sits two anonymous levels down (a union
#: wrapping a struct); four leaves room without risking a cyclic BTF loop.
_MAX_ANONYMOUS_DEPTH = 4


def btf_member_path_offset(
    btf_table: BTFTypeTable, struct_name: str, path: str,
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
    btf_table: BTFTypeTable, wanted: Sequence[tuple[str, str]],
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
    btf_table: BTFTypeTable, container: BTFType, path: str,
) -> tuple[int, int] | None:
    """``(byte offset, type_id)`` of the dotted member *path* inside *container*.

    The type-based core of `btf_member_path_offset`, for a container that has
    no name to look it up by (an anonymous ``static struct { ... } tk_core``)
    or whose member's type the caller needs too. Same rules: anonymous
    structs and unions are descended, bitfields and a non-container in the
    middle of the path answer None.
    """
    from pakunoda.parsers.btf.kinds import BTFKind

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


def _find_member(
    btf_table: BTFTypeTable, container: BTFType, field_name: str, depth: int,
) -> tuple[int, int] | None:
    """Return ``(bit_offset, type_id)`` of *field_name* in *container*, or None.

    Named members win over anything reachable through an anonymous member;
    bitfields are never returned (their byte offset is not addressable).
    """
    from pakunoda.parsers.btf.kinds import BTFKind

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
    """Find init_task via swapper/0 string scan (no BTF required).

    Scans for the "swapper/0" comm string and validates each hit by
    looking for a PID=0 + tasks list_head pair within the expected
    task_struct window. See ``validate_init_task_at`` for the
    validation strategy.

    A12: collects ALL validated candidates rather than early-returning
    on the first hit, then disambiguates via
    ``disambiguate_init_task_candidates``. Containerized hosts expose
    the host-kernel init_task plus one per guest VM — the first hit
    is not reliably the host.

    ``anchor_phys`` (R69) is the physical address of the task_struct base,
    derived independently of any candidate here -- see
    ``profile_probe.resolve_init_task_phys``. Passed straight through to
    ``disambiguate_init_task_candidates``; keyword-only with a default of
    None so every existing caller keeps working unchanged.

    ``layout`` (V-3) is what a donor profile states about ``task_struct``.
    With a ``comm`` offset in it the returned address is the struct **base**,
    computed by subtraction and corroborated in the bytes; without one it
    remains the ``pid``-proxy the backward search has always returned. Both
    are physical and both sit inside the window
    ``disambiguate_init_task_candidates`` judges against, so the two kinds of
    answer stay interchangeable to every caller.

    ``comm_sink``, when given, receives every ``comm`` string hit the scan
    made, validated or not. It exists because the no-BTF leg has to scan
    *before* it knows which donor it will use -- donor selection needs the
    banner this same pass locates -- so `resolve_init_task_from_comm_hits` can
    redo the arithmetic against a layout afterwards without paying for a
    second full-dump sweep.
    """
    patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
    # Scan the full physical address space. On systems with >4 GB RAM,
    # the PCI hole (typically 2-4 GB) pushes kernel .data above 4 GB
    # physical, so a 6 GB cap misses init_task on large-RAM systems.
    max_phys = max_physical_address(dump)
    regions = [ScanRegion(start=0, end=max_phys, alignment=1, description="init_task")]

    candidates: list[int] = []
    for pattern in patterns:
        offsets = dump.scan_pattern(pattern, regions, max_results=256)
        if comm_sink is not None:
            comm_sink.extend(offsets)
        for comm_phys in offsets:
            task_phys = validate_init_task_at(dump, comm_phys, arch, layout)
            if task_phys is not None and task_phys not in candidates:
                candidates.append(task_phys)

    return disambiguate_init_task_candidates(
        candidates, symbols, arch, result, anchor_phys=anchor_phys,
    )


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

    The second half of the V-3 fix, and the half that exists only because of
    an ordering constraint: the no-BTF leg must locate ``init_task`` before it
    has selected a donor, since donor selection is driven by the banner the
    same pass reads, yet the donor is the thing that states where ``comm``
    sits. Rather than reorder that leg or scan the dump twice, the scan hands
    its ``comm`` hits forward (`find_init_task_blind`'s ``comm_sink``) and this
    function replays the arithmetic against the layout once one exists.

    Every hit becomes ``comm_phys - layout.comm_offset``, corroborated in the
    bytes, and the survivors go through the same
    `disambiguate_init_task_candidates` the scan uses -- so a dump with the
    host kernel plus a containerised guest is settled by one rule, not two.
    That is the *second* time this result has been disambiguated (the scan
    did it first), so the no-anchor "multiple candidates" warning it can raise
    is filed once per result rather than once per call; see the comment beside
    the ``container_host`` flag there.

    Returns None when the layout does not state ``comm``, when there are no
    hits, or when no derived base is corroborated. None means "this cannot
    improve on what the caller has", never "the caller's answer was wrong".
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
        candidates, symbols, arch, result, anchor_phys=anchor_phys,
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

    Ranking rules (A12, revised by R69):

    1. If zero candidates -> None.
    2. If exactly one candidate -> that candidate.
    3. If ``anchor_phys`` is given -- the physical address of the
       task_struct base, derived independently of any candidate here
       (see ``profile_probe.resolve_init_task_phys``) -- prefer the
       candidate that falls inside ``[anchor_phys -
       VALIDATOR_BACKWARD_SPAN, anchor_phys + MAX_TASK_STRUCT_SIZE)``.
       The window reaches *backwards* as well, and that half is the
       point: ``validate_init_task_at`` scans back from ``comm`` and
       returns a proxy that in practice sits **below** the base -- 744
       bytes below it on both no-BTF dumps measured. Both operands are
       physical, absolute addresses,
       so this is commensurable, unlike the low-12-bit VA/phys
       aliasing check this replaced (that compared a PID-field
       physical address's page offset against a struct-base virtual
       address's page offset, which only agree when
       ``offsetof(task_struct, pid) % 4096 == 0`` -- true of no
       measured kernel). Exactly one candidate must land inside the
       window; two or more is ambiguous, not a win, and falls through
       to rule 4 with a distinct cause.
    4. Otherwise pick the candidate with the LOWEST physical address.
       (Every candidate here is a physical address -- see the return
       note below -- so this rule, and every log line naming it, is
       ``min()`` over physical addresses. It was labelled "lowest VA"
       until R78; the label was wrong, never the behaviour.)
       ``container_host=True`` + a warning is attached ONLY when no
       anchor was available at all -- that is the one case where "this
       might be some other, unrelated kernel entirely" is still an open
       question -- and only once per *result*, since the no-anchor leg
       disambiguates the same result twice (see the comment at the
       flag). When an anchor exists but rule 3 could not settle on
       it (no candidate inside its window, or several), the anchor
       already answers that question -- the real init_task's physical
       neighbourhood is known -- so calling the result a container
       guest would stack a second wrong guess on top of whatever made
       rule 3 miss.

    Returns the selected physical address (candidates already hold
    physical addresses from ``validate_init_task_at``).
    """
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    logger.info(
        "A12: %d init_task candidates validated, disambiguating", len(candidates)
    )

    # Rule 3: prefer the candidate inside the anchor's task_struct window.
    in_window: list[int] = []
    if anchor_phys is not None:
        in_window = [
            cand_phys
            for cand_phys in candidates
            if -VALIDATOR_BACKWARD_SPAN
            <= cand_phys - anchor_phys
            < MAX_TASK_STRUCT_SIZE
        ]
        if len(in_window) == 1:
            selected = in_window[0]
            logger.info(
                "A12: selected candidate %#x inside task_struct window "
                "anchored at %#x", selected, anchor_phys,
            )
            return selected
        if in_window:
            logger.info(
                "A12: %d candidates fell inside the task_struct window "
                "anchored at %#x -- ambiguous, falling through to "
                "lowest-physical rule", len(in_window), anchor_phys,
            )
        else:
            logger.info(
                "A12: no candidate fell inside the task_struct window "
                "anchored at %#x, falling through to lowest-physical rule",
                anchor_phys,
            )

    # Rule 4: lowest physical address wins -- but among the corroborated
    # candidates when the anchor produced any. Two candidates within 16 KB of
    # a verified anchor are both in or beside the real `task_struct`; a decoy
    # gigabytes lower is not, and letting it win because it sorts first would
    # discard the one piece of evidence this function actually has. Ambiguity
    # means "the anchor cannot choose between these", not "ignore the anchor".
    # Not reachable on today's corpus, where no dump puts two candidates in the
    # window, so this is a correctness argument rather than a measured fix.
    selected = min(in_window) if in_window else min(candidates)
    if anchor_phys is None:
        logger.warning(
            "A12: no kallsyms anchor available, selecting lowest-physical "
            "candidate %#x from %d candidates (container_host=True)",
            selected, len(candidates),
        )
        # Recorded once per result, not once per call. The no-anchor leg runs
        # this disambiguation twice over the same `result` -- once inside
        # `find_init_task_blind`, once inside
        # `resolve_init_task_from_comm_hits` after a donor states `comm` --
        # and a report carrying two "Multiple init_task candidates" warnings
        # naming two different addresses reads as two findings when it is one.
        # The flag is the idempotency key: it is set on exactly this path and
        # nowhere else, so its presence means this warning has already been
        # filed against this result.
        if result is not None:
            # result is a PipelineResult; access metadata/warnings duck-typed.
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
    elif in_window:
        logger.warning(
            "A12: %d candidates matched the kallsyms-derived anchor %#x "
            "ambiguously, selecting lowest-physical candidate %#x",
            len(in_window), anchor_phys, selected,
        )
        if result is not None:
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"{len(in_window)} fell inside the kallsyms-derived "
                f"task_struct window at {anchor_phys:#x}, which is ambiguous "
                f"rather than corroborating; selected lowest-physical candidate "
                f"{selected:#x}."
            )
    else:
        logger.warning(
            "A12: kallsyms-derived anchor %#x matched none of %d "
            "candidates, selecting lowest-physical candidate %#x",
            anchor_phys, len(candidates), selected,
        )
        if result is not None:
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"the kallsyms-derived task_struct anchor {anchor_phys:#x} "
                f"matched none of them; selected lowest-physical candidate "
                f"{selected:#x}."
            )
    return selected


#: The ``comm`` prefixes `reads_swapper_comm` accepts, NUL included so a longer
#: name sharing the prefix cannot pass: ``swapper/0`` once the kernel has
#: booted, bare ``swapper`` in an image captured before it renamed the task.
SWAPPER_COMM_PREFIXES: tuple[bytes, ...] = (b"swapper/0\x00", b"swapper\x00")


def reads_swapper_comm(comm: bytes) -> bool:
    """Whether *comm* (a ``task_struct.comm`` read) names init_task."""
    return comm.startswith(SWAPPER_COMM_PREFIXES)


def validate_init_task_at(
    dump: MemoryDump,
    comm_phys: int,
    arch: ArchDefinition | None,
    layout: TaskStructLayout | None = None,
) -> int | None:
    """Validate a swapper/0 candidate as init_task.

    A6: replaces the prior hardcoded ``pid_deltas`` tuple
    ``(1200, 1208, ..., 400, 392, ...)`` which only "happened to
    work" on a handful of kernel versions and silently failed
    elsewhere.

    Strategy:

    1. Read a backward window from comm in one I/O so per-offset
       probing is in-memory.
    2. Pass 1: scan every 4-byte aligned position for ``u32 == 0``
       (PID candidates).
    3. Pass 2: for each PID candidate, search forward (toward comm)
       for a ``list_head`` pair — two consecutive pointer-aligned,
       pointer-wide values that both pass ``arch.is_kernel_va`` (which masks
       ARM64 KASAN/MTE top-byte tags via A7).
    4. The first PID candidate that has BOTH zero AND a downstream
       list_head wins. Return its physical address.

    The window covers 56..2400 bytes before comm — wide enough for
    every ``task_struct`` size from kernel 3.10 (~3 KB) through 6.14
    (~14 KB) without requiring per-version offset tables.

    *layout*, when given, is what a source outside BTF -- a donor profile --
    states about ``task_struct``. Two things change, both strictly narrowing:
    a stated ``comm`` offset makes the base arithmetic (`locate_init_task_from_comm`)
    and is tried first, and a stated ``sizeof`` bounds the backward window
    (`validator_backward_span`), which is the guard against reading a window
    wider than the whole struct. The search below is unchanged and still runs
    when the layout cannot answer, so a partial or mispaired donor degrades to
    the pre-V-3 behaviour rather than to a refusal.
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

    # The requirement is NOT "reach the struct base" -- 11 of the 16
    # ground-truth profiles have `offsetof(comm) >= 2400`, so the window does
    # not reach it there and does not need to. What the window must span is
    # `comm` back past `pid`, recorded in `COMM_TO_PID_DISTANCE_RANGE`, so
    # 2400 carries over 4x headroom on the widest of it. (An earlier comment
    # here justified the constant by "comm offsets 1200..3200", which is the
    # wrong quantity and would invite shrinking it toward a value that breaks.)
    span = validator_backward_span(layout)
    if span is None:
        return None
    window_size = min(span, comm_phys)
    if window_size < MIN_VALIDATOR_BACKWARD_SPAN:  # smallest plausible prefix
        return None
    window_start = comm_phys - window_size
    # `OutOfBoundsError`, not a bare `Exception`. The window is clamped to
    # `comm_phys` -- physical zero -- and not to the start of the physical
    # range `comm_phys` sits in, so a `comm` less than `VALIDATOR_BACKWARD_SPAN`
    # bytes into a range begins the read inside the preceding hole and `read`
    # refuses it. That refusal is an expected outcome and declining is the
    # right answer to it: widening the read would splice the container's own
    # bytes, and narrowing it would validate against a window too short to hold
    # `pid`. Every *other* exception is a fault in this function, and used to
    # be swallowed into the same silent `None`. Now it propagates.
    try:
        window = dump.read(window_start, window_size)
    except OutOfBoundsError:
        logger.debug(
            "init_task candidate at %#x declined: its %d-byte backward window "
            "from %#x crosses a physical range boundary",
            comm_phys, window_size, window_start,
        )
        return None
    if len(window) != window_size:
        return None

    reads = _arch_reads(arch)

    # Pass 1: collect PID=0 candidates (4-byte aligned u32 == 0).
    # Skip the tail of the window; PID must sit before any
    # following list_head and well before comm.
    #
    # The margin is deliberately `2 * reads.ptr_size` -- exactly today's
    # literal 16 at a pointer size of 8 -- and not the principled
    # `4 + 2 * ptr_size` (a PID needs a whole list_head to still fit after it). The two happen to be
    # observationally equal, because the candidates the tighter bound drops
    # all satisfy `search_start >= window_size - 2 * reads.ptr_size`, which makes
    # pass 2's range empty and so they could never have returned anything.
    # That equality is an argument about pass 2's stop bound, not about pass 1,
    # so it stops holding the moment pass 2 changes. Keeping the literal value
    # keeps this a refactor; tightening the reach is a separate, measured
    # change that has to re-derive the argument.
    pid_candidates: list[int] = []
    for off in range(0, window_size - 2 * reads.ptr_size, 4):
        val = struct.unpack_from(reads.u32_fmt, window, off)[0]
        if val == 0:
            pid_candidates.append(off)
    if not pid_candidates:
        return None

    # Pass 2: validate via a list_head pair (two consecutive
    # pointer-aligned kernel VA pointers) appearing AFTER the PID and
    # BEFORE comm. The tasks list_head sits between pid and comm in every
    # known task_struct layout (kernel 3.x through 6.x).
    for pid_off in pid_candidates:
        # Round the first probe up to a pointer boundary.
        search_start = (
            ((pid_off + 4) + reads.ptr_size - 1) & ~(reads.ptr_size - 1)
        )
        for lh_off in range(
            search_start, window_size - 2 * reads.ptr_size, reads.ptr_size
        ):
            p1 = struct.unpack_from(reads.ptr_fmt, window, lh_off)[0]
            p2 = struct.unpack_from(
                reads.ptr_fmt, window, lh_off + reads.ptr_size
            )[0]
            if reads.is_kernel_va(p1) and reads.is_kernel_va(p2):
                # PID=0 + tasks list_head confirmed.
                return window_start + pid_off
    return None


def is_page_mapping_delta(va_to_pa_delta: int, arch: ArchDefinition) -> bool:
    """Whether *va_to_pa_delta* can be the offset of a real page mapping.

    Paging maps whole pages, so a virtual address and the physical address it
    translates to agree in their offset within the page: their difference is a
    multiple of the page size. ``arch.page_size`` is the smallest page the
    architecture's kernel uses by default, and every larger page is a multiple
    of it, so the test holds for huge and large-granule mappings too.

    It is what tells the live ``init_task`` from a stale byte copy of it (R244).
    A copy's list heads still point at the live struct's VA, so they are just as
    self-consistent, but the copy sits at an unrelated physical address. On the
    6.8.12 ``KALLSYMS=n`` S2 dump, two such copies come before the real one in
    physical order, with deltas ending in ``...4c0`` and ``...1c0``.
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
) -> InitTaskResult | None:
    """Derive init_task virtual address from self-referential list_head fields.

    When CONFIG_KALLSYMS_ALL=n, init_task (a .data symbol) is absent
    from kallsyms.  This method recovers its de-shifted VA by:

    1. Scanning for "swapper/0" to locate init_task physically.
    2. Validating via PID=0 + list_head (existing ``validate_init_task_at``).
    3. Reading a window covering the full task_struct.
    4. Finding self-referential ``list_head`` pairs where ``next == prev``
       and both are kernel VAs.  init_task (PID 0) is always single-
       threaded and never ptraced, so ``thread_group``, ``ptraced``,
       and ``ptrace_entry`` point to themselves.
    5. Computing virt-to-phys delta from majority vote of agreeing pairs.
    6. Determining struct base precisely using BTF field offsets (preferred)
       or cache-line alignment heuristic (fallback).
    7. Returning ``InitTaskResult(va, phys, delta)``.

    Returns an InitTaskResult with de-shifted VA, physical address,
    and the VA-to-PA delta (for pointer-following), or None on failure.

    *text_base* is a kallsyms-free start-of-kernel-text VA -- in practice the
    hardware anchor's (`recovery.hardware_anchors`), carved from the x86-64
    IDT with no symbols at all. It exists so the R25 plausibility bound still
    binds when *symbols* holds neither ``_stext`` nor ``_text``: see
    `_is_plausible_init_task_va`. It must be expressed in the same de-shifted
    frame as *symbols*, so a caller holding a runtime-frame anchor subtracts
    *kaslr_shift* before passing it. This function does not do that conversion
    itself and must not: it cannot tell a runtime-frame anchor from an
    already-de-shifted one, and guessing wrong moves the bound by the whole
    KASLR slide. Deliberately *not* written into *symbols* as a synthetic
    ``_stext`` -- that dict is emitted into the ISF, and a carved estimate is
    not a symbol the kernel has.
    """
    # --- Get known self-referential field offsets from BTF ---
    # These fields are self-referential on init_task because it's
    # single-threaded (thread_group) and never ptraced (ptraced,
    # ptrace_entry).
    _SELF_REF_FIELDS = ("ptraced", "ptrace_entry", "thread_group")
    btf_field_offsets: dict[int, str] = {}  # byte_offset -> field_name
    if btf_table is not None:
        for ts in btf_table.get_by_name("task_struct"):
            if ts.members:
                for m in ts.members:
                    if m.name in _SELF_REF_FIELDS and m.bit_offset % 8 == 0:
                        btf_field_offsets[m.bit_offset // 8] = m.name
                break

    # `comm` is what the scan actually matched, so its offset turns the struct
    # base from a vote into arithmetic. That matters most exactly where the vote
    # is weakest: `thread_group` left `task_struct` in 6.7, leaving the two
    # remaining self-referential fields to produce two votes, which a decoy
    # 0x100 lower can tie -- and `Counter.most_common` breaks a tie by insertion
    # order, which here is ascending address, so the decoy wins. Measured on
    # ubuntu-24.04, and it is why every kernel >= 6.7 in the corpus came out
    # exactly 0x100 low. Roadmap R25.
    #
    # Two sources, BTF first (V-3). BTF describes the *running* kernel and a
    # donor only a near relative of it, so BTF wins wherever it answers and
    # nothing about a dump carrying BTF changes. The donor's figure is what
    # made Strategy 0 reachable at all on a pre-BTF kernel: with a single
    # BTF-only source, a `CONFIG_DEBUG_INFO_BTF=n` kernel skipped Strategy 0
    # *and* Strategy 1 and left the scoring heuristic deciding alone -- which
    # on Debian 2.6.26-2-686 i386 cannot succeed even in principle, because
    # `comm` at 553 makes every candidate base congruent to 1 mod 4 while the
    # heuristic requires `base % 64 == 0`.
    comm_offset = (
        btf_member_offset(btf_table, "task_struct", "comm")
        if btf_table is not None
        else None
    )
    if comm_offset is None and layout is not None:
        comm_offset = layout.comm_offset

    patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
    # Deliberately not `profile_probe.max_physical_address`: that helper falls
    # back to `len(dump)` when the format declares no ranges, whereas synthesis
    # declines outright. Do not unify the two.
    phys_ranges = dump.format.physical_ranges()
    if not phys_ranges:
        return None
    max_phys = max(end for _, end in phys_ranges)
    regions = [ScanRegion(
        start=0, end=max_phys, alignment=1, description="init_task_va",
    )]

    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format

    for pattern in patterns:
        offsets = dump.scan_pattern(pattern, regions, max_results=256)
        for comm_phys in offsets:
            task_phys = validate_init_task_at(dump, comm_phys, arch, layout)
            if task_phys is None:
                continue

            window = sweep_window(task_phys, comm_phys, arch)
            if window is None:
                continue
            read_start, read_end = window
            read_size = read_end - read_start
            # `OutOfBoundsError`, not a bare `Exception`, for
            # `validate_init_task_at`'s reason. `sweep_window` clamps neither
            # end to the containing physical range, so a candidate near either
            # boundary has its read refused. Declining is right -- `read_chunk`
            # would answer short and Stage A's majority vote would then be
            # taken over a truncated struct -- but it is no longer silent, and
            # a fault in this loop no longer looks like one.
            try:
                data = dump.read(read_start, read_size)
            except OutOfBoundsError:
                logger.debug(
                    "init_task candidate at %#x declined: its pointer-sweep "
                    "window [%#x, %#x) crosses a physical range boundary",
                    task_phys, read_start, read_end,
                )
                continue
            if len(data) < read_size:
                continue

            # --- Stage A: find self-referential list_head pairs ---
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

            if len(self_ref_pairs) < 2:
                continue

            # --- Stage B: compute virt-to-phys delta (majority vote) ---
            deltas = [v - p for p, v in self_ref_pairs]
            delta_counts = Counter(deltas)
            best_delta, best_count = delta_counts.most_common(1)[0]
            if best_count < 2 or not is_page_mapping_delta(best_delta, arch):
                continue

            agreeing = [(p, v) for p, v in self_ref_pairs if v - p == best_delta]

            # --- Stage C: determine struct base ---
            resolved = _resolve_init_task_base(
                agreeing, best_delta, task_phys, read_start, data,
                btf_field_offsets, arch, kaslr_shift, symbols, ptr_fmt,
                comm_phys=comm_phys, comm_offset=comm_offset,
                text_base=text_base,
            )
            if resolved is not None:
                va, base_phys = resolved
                return InitTaskResult(
                    va=va, phys=base_phys,
                    va_to_pa_delta=best_delta,
                )

    return None


def text_anchor(
    symbols: Mapping[str, int], text_base: int | None,
) -> tuple[int, str] | None:
    """The start-of-text VA an ``init_task`` candidate is judged against, named.

    Returns ``(virtual_address, source_name)``, or None when no source answered.
    The name travels with the address because `_implausibility_reason` has to
    say which oracle it judged against: "beyond 128 MiB from ``_stext``" and
    "beyond 128 MiB from a carved IDT's text base" are different statements
    with different confidence, and a rejection that blurs them is the R24
    defect again.

    kallsyms answers first -- ``_stext``, else ``_text`` -- because it is the
    sharpest statement of where ``.text`` begins and it already lives in the
    de-shifted frame the candidate is expressed in. The kallsyms-free hardware
    anchor (`recovery.hardware_anchors`, the x86-64 IDT's lowest handler
    rounded down to the KASLR alignment) is the fallback. It is coarser, and
    coarse downwards: rounding can place it below the true ``_stext``, which
    can only widen the accepted window, never narrow it below the truth. That
    is the safe direction for a bound whose job is to reject answers 256 MiB
    and further out.

    None means neither source answered -- an absence of evidence, which callers
    must not read as evidence of absence.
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

    Both operands are de-shifted, so this is a comparison within one frame --
    kallsyms' own when kallsyms answered, and the frame *text_base* was handed
    over in when it did not (the caller owes that conversion; see
    `synthesize_init_task_va`). None means neither kallsyms nor a hardware
    anchor supplied a text anchor -- an absence of evidence, which callers must
    not read as evidence of absence.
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
    :data:`MAX_STEXT_TO_INIT_TASK`).

    This guard existed only on the heuristic strategy, which is the one that
    almost never runs. The BTF-guided strategy accepted any candidate with two
    agreeing votes and a kernel-range VA, and that is how a VA derived against
    an entirely different copy of the kernel image was published as
    ``init_task`` and then used to anchor every pointer-following recovery in
    the pipeline. Roadmap R25.

    *text_base* is why the guard no longer collapses under
    ``CONFIG_KALLSYMS=n``. Without it the distance test was reachable only when
    kallsyms had supplied ``_stext``, so on a kernel built with no kallsyms at
    all -- exactly the regime the R25 wrong answers were measured in -- the
    guard degraded to ``arch.is_kernel_va()`` on *every* candidate and
    published the first plausible-looking address. A kallsyms-free text base
    from the hardware anchor closes that: the bound is enforced whenever any
    source can state where text starts, and the fail-open below survives only
    for the case where genuinely nothing can.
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

    A rejection that cannot name its cause is the R24 defect in miniature, and
    this one rejects the anchor everything else is built on. The message names
    the oracle it judged against, not just the distance, because a rejection
    measured from a carved IDT's text base carries different weight from one
    measured against kallsyms' ``_stext``.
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
    distance = de_shifted_va - text_va
    if distance < 0:
        return (
            f"it precedes {source} ({text_va:#x}) by "
            f"{-distance / 1048576:.1f} MiB, and .data follows .text"
        )
    return (
        f"it follows {source} ({text_va:#x}) by {distance / 1048576:.1f} MiB, "
        f"beyond the {MAX_STEXT_TO_INIT_TASK / 1048576:.0f} MiB seen across "
        f"the corpus"
    )


def _resolve_init_task_base(
    agreeing: list[tuple[int, int]],
    delta: int,
    task_phys: int,
    read_start: int,
    data: bytes,
    btf_field_offsets: dict[int, str],
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: dict[str, int],
    ptr_fmt: str,
    *,
    comm_phys: int,
    comm_offset: int | None,
    text_base: int | None = None,
) -> tuple[int, int] | None:
    """Compute init_task de-shifted VA from self-referential pairs + delta.

    Three strategies, strongest first: arithmetic from the matched ``comm``
    string, a vote over BTF-known self-referential fields, and a scoring
    heuristic. Every one of them is now filtered through
    `_is_plausible_init_task_va`, so a strategy can decline rather than publish
    a confident wrong answer.

    Returns ``(de_shifted_va, base_phys)`` or None.
    """
    def de_shift(base_phys: int) -> int:
        """Runtime VA of *base_phys*, brought into kallsyms' frame."""
        return arch.mask_pointer((base_phys + delta - kaslr_shift) & ((1 << 64) - 1))

    # --- Strategy 0 (exact): the matched string *is* the anchor ---
    # `comm_phys` is where "swapper/0" was found, and BTF says how far `comm`
    # sits into `task_struct`, so the base is a subtraction rather than a
    # majority verdict. Nothing here can tie, which is the point: the vote
    # below has only two candidates to work with on kernels >= 6.7, and a decoy
    # that ties it wins on insertion order.
    if comm_offset is not None and comm_phys - comm_offset >= 0:
        base_phys = comm_phys - comm_offset
        va = de_shift(base_phys)
        if base_phys % 64 != 0:
            # Not fatal, just not corroborated: `task_struct` is cache-line
            # aligned on every kernel measured, so a misaligned base means the
            # match or the offset is not what it claims. Fall through rather
            # than trust it.
            logger.debug(
                "comm-anchored init_task base %#x is not 64-byte aligned; "
                "falling through to the vote", base_phys,
            )
        elif _is_plausible_init_task_va(va, symbols, arch, text_base=text_base):
            logger.info(
                "init_task VA (comm-anchored): %#x (base_phys=%#x, "
                "comm at +%d)", va, base_phys, comm_offset,
            )
            return va, base_phys
        else:
            logger.warning(
                "Rejecting comm-anchored init_task VA %#x: %s. This is the "
                "signature of a candidate derived against a different copy of "
                "the kernel image than the running one.",
                va,
                _implausibility_reason(va, symbols, arch, text_base=text_base),
            )
    # --- Strategy 1 (preferred): BTF-guided exact computation ---
    # If BTF gives us the byte offset of a known self-ref field within
    # task_struct, we can compute init_task_phys directly:
    #   field_phys = init_task_phys + field_byte_offset
    #   init_task_phys = field_phys - field_byte_offset
    # We do NOT rely on task_phys here because the validator's PID=0
    # match may hit a zero in an adjacent struct.
    if btf_field_offsets:
        from collections import Counter as _Ctr

        # Track (va, base_phys) for each candidate.
        va_with_phys: list[tuple[int, int]] = []
        for pair_phys, pair_va in agreeing:
            for byte_offset, field_name in btf_field_offsets.items():
                base_phys = pair_phys - byte_offset
                if base_phys % 64 != 0 or base_phys < 0:
                    continue
                va = de_shift(base_phys)
                # Filtered before the vote, not after: an implausible candidate
                # that out-votes a plausible one used to win outright.
                if not _is_plausible_init_task_va(
                    va, symbols, arch, text_base=text_base
                ):
                    continue
                va_with_phys.append((va, base_phys))

        if va_with_phys:
            va_counts = _Ctr(va for va, _ in va_with_phys)
            best_count = max(va_counts.values())
            # Require >=2 independent fields to agree (prevents false
            # positives from non-init_task self-ref pairs).
            tied = [va for va, c in va_counts.items() if c == best_count]
            if best_count >= 2 and len(tied) == 1:
                best_va = tied[0]
                best_phys = next(p for v, p in va_with_phys if v == best_va)
                logger.info(
                    "init_task VA (BTF-guided): %#x (%d/%d fields agree)",
                    best_va, best_count, len(va_with_phys),
                )
                return best_va, best_phys
            if best_count >= 2:
                # A tie is not a verdict, and this vote has no way to break
                # one. `most_common(1)` resolved ties by insertion order, which
                # here is ascending address, so a decoy *below* the real base
                # won by construction -- and since `thread_group` left
                # `task_struct` in 6.7 there are only two fields left to vote,
                # making ties the normal case on modern kernels rather than the
                # exception. Nor is proximity to `_stext` a fix: the decoy is
                # the nearer one. Nothing inside this strategy distinguishes
                # them, so it declines and lets Strategy 2 decide on
                # independent evidence -- the bytes at the candidate base.
                # Roadmap R25.
                logger.info(
                    "BTF-guided: %d candidates tied at %d votes; the vote "
                    "cannot separate them, deferring to the scoring heuristic",
                    len(tied), best_count,
                )
            else:
                logger.debug(
                    "BTF-guided: best candidate has only %d agreement(s), "
                    "falling through to heuristic", best_count,
                )

    # --- Strategy 2 (fallback): heuristic struct base estimation ---
    earliest_pair_phys = min(p for p, _ in agreeing)
    best_base: int | None = None
    best_score = -1

    for pid_offset in range(200, 3200, 4):
        base = task_phys - pid_offset
        if base % 64 != 0 or base < 0:
            continue
        if base > earliest_pair_phys:
            continue

        de_shifted = de_shift(base)
        # One bound for every strategy, and the one the corpus actually
        # supports. This branch used to carry its own 256 MiB test, which the
        # tightest R25 wrong answer cleared *exactly*; the shared predicate is
        # both tighter and directional, since .data cannot precede .text.
        if not _is_plausible_init_task_va(
            de_shifted, symbols, arch, text_base=text_base
        ):
            continue
        if not all(0 < (p - base) < MAX_TASK_STRUCT_SIZE for p, _ in agreeing):
            continue

        score = 0
        dist = _stext_distance(de_shifted, symbols, text_base=text_base)
        if dist is not None:
            score += max(0, 28 - (dist >> 20))

        # First-bytes heuristic: thread_info.flags at offset 0
        base_in_window = base - read_start
        if 0 <= base_in_window <= len(data) - 16:
            first_qword = struct.unpack_from(ptr_fmt, data, base_in_window)[0]
            if first_qword == 0:
                score += 30
            elif first_qword < 0x100:
                score += 10
            # Check for a kernel VA at offset 16-32 (stack pointer)
            for stack_off in (16, 24):
                if base_in_window + stack_off + 8 <= len(data):
                    stack_val = struct.unpack_from(
                        ptr_fmt, data, base_in_window + stack_off
                    )[0]
                    if arch.is_kernel_va(stack_val):
                        score += 20
                        break

        if score > best_score:
            best_score = score
            best_base = base

    if best_base is not None:
        result_va = de_shift(best_base)
        logger.info(
            "init_task VA (heuristic): %#x (base_phys=%#x, score=%d, "
            "%d self-ref ptrs)",
            result_va, best_base, best_score, len(agreeing),
        )
        return result_va, best_base

    return None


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

    The dump may contain multiple copies of the banner string
    (dmesg log, /proc/version, modules).  Only the copy in the
    kernel image's ``.rodata`` has the correct VA.  We identify it
    by applying the kernel-image VA-to-PA delta from init_task and
    checking that the result falls inside the architecture's
    kernel-image window.

    *va_bits* and *kernel_version* are the two halves of the key that window is
    drawn from: the address width selects the layout and the kernel release
    selects the link-base generation within it, because the arm64 image base
    moved 1.875 GiB upwards when ``MODULES_VSIZE`` grew between 6.5 and 6.6 --
    the base moves by the growth, from 128 MiB to 2 GiB, not by the 2 GiB. A
    caller that has either should pass it. The window replaced a bare floor
    here, and the two fail in opposite directions -- a floor that is too low
    fails open and merely admits a spurious copy from module or vmalloc space,
    while a window drawn at the wrong width fails closed and admits nothing. A
    39-bit arm64 kernel maps its image at ``0xffffffc0…``, which the 48-bit
    default window misses by 127.75 TiB, so defaulting the width is not free.
    With neither argument the architecture answers with the lowest of its
    candidate windows -- lowest rather than narrowest, since the candidates are
    equally wide and it is the union of them that is too wide to be useful --
    and where it cannot state the window at all this function finds no
    banner rather than accepting a copy it cannot place.

    Returns a de-shifted VA, or 0 if the VA cannot be determined.
    """
    if init_task_result is None or arch is None:
        return 0

    # Resolved once, outside the loop: it is the same window for every candidate
    # copy, and the loop runs over every banner hit in the dump. Each candidate
    # is a runtime VA (de-shifted only after the test), so the window is moved
    # by the slide where the architecture admits it (R233).
    image_window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=kernel_version
    )

    delta = init_task_result.va_to_pa_delta
    best_va = 0
    best_dist = 2**63

    for sr in scan_results:
        if sr.scanner_name != "linux_banner":
            continue
        # Must match the selected banner content (avoid mixing
        # linux_banner with linux_proc_banner on 6.1+ kernels).
        if sr.data != banner_bytes:
            continue
        raw_va = sr.offset + delta
        masked = arch.mask_pointer(raw_va & ((1 << 64) - 1))
        if image_window is None or not (
            image_window[0] <= masked <= image_window[1]
        ):
            continue  # not in kernel image — spurious copy
        de_shifted = arch.mask_pointer(
            (masked - kaslr_shift) & ((1 << 64) - 1)
        )
        dist = abs(sr.offset - init_task_result.phys)
        if dist < best_dist:
            best_dist = dist
            best_va = de_shifted
    if best_va != 0:
        logger.info(
            "Synthesized linux_banner VA: %#x "
            "(kernel-image copy, %d bytes from init_task)",
            best_va, best_dist,
        )
    else:
        logger.info(
            "Synthesized linux_banner with address=0 "
            "(no kernel-image banner copy found)"
        )
    return best_va
