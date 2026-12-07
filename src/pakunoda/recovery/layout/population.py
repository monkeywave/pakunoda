"""Tier B population rules: ``task_struct`` members pinned over the whole task ring.

The anchor rules (`anchors`) read one instance, ``init_task``, and pin the
members whose value in that instance is a kallsyms address. ``pid``,
``mm``, ``flags`` and ``cred.uid`` carry no such value, so one instance cannot
name their slot -- but every task on the ``init_task.tasks`` ring is an
instance of the same layout, and across a few hundred of them a typed slot
has a signature no other slot shares: the one 4-aligned u32 pair that reads
``0/1/2`` on ``init_task``/PID 1/``kthreadd`` and pairwise distinct everywhere
else is ``pid``/``tgid``; the one pointer pair whose first word is NULL on
the kernel threads and whose second repeats the first on every user task is
``mm``/``active_mm``.

Each rule enumerates every candidate slot the anchors have not already
claimed, evaluates its invariant over the population with a stated
tolerance for the one or two tasks a live capture catches mid-exit, and pins
only when **exactly one** slot survives. Two survivors are a refusal that
names both; none is a refusal that says so. There are no weights and no
tie-breaks, which is what lets the acceptance harness demand zero false
pins rather than a good average.

Everything is read through the `WordReads` protocol, so the solver runs
against `WalkerReads` on an image and against `FakeReads` in the tests.
Pointers are canonicalised with `arch.mask_pointer` wherever they are
compared, so PAC- and MTE-tagged words on arm64 still match the ring.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from struct import Struct
from typing import TYPE_CHECKING

from pakunoda.core.layout_claims import CRED_ID_MEMBERS, TASK_COMM_LEN, LayoutClaim, LayoutTier
from pakunoda.core.reads import canonical_pointer
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.layout.reads import MAX_RAW_BYTES

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.reads import WordReads

#: Fewest tasks a ring must hold before its invariants mean anything.
MIN_TASKS = 16

#: Most tasks the ring walk follows before it is no task list.
MAX_TASKS = 65_536

#: Tasks a live capture may have caught mid-exit, as a share of the ring.
EPSILON = 0.01

#: ``PID_MAX_LIMIT`` (``include/linux/threads.h``): 4 * 1024 * 1024 on 64-bit
#: builds, lower on 32-bit ones, so no live PID is at or above it.
PID_MAX_LIMIT = 4_194_304

#: ``task_struct.flags`` bit every kernel thread carries, since 2.6.27.
PF_KTHREAD = 0x0020_0000

#: ``task_struct.flags`` bit of a workqueue worker, since 2.6.36: set on
#: every kthread whose ``comm`` opens with `WQ_WORKER_COMM_PREFIX`, and on
#: the rescuer threads, which carry their workqueue's name instead.
PF_WQ_WORKER = 0x0000_0020

#: The top bit of ``flags``, set on at most the one task driving a suspend.
PF_SUSPEND_TASK = 0x8000_0000

#: How a workqueue worker names itself (``kworker/0:1``, ``kworker/u8:2``).
WQ_WORKER_COMM_PREFIX = "kworker/"

#: ``struct cred`` bytes examined for the eight ``kuid_t``/``kgid_t`` words.
CRED_WINDOW = 0x80

#: Share of creds on which the uid/gid octet must be self-consistent.
CRED_CONSISTENT_FRACTION = 0.9

#: How far past the last anchored member a candidate slot may lie.
SLOT_WINDOW_PAST_ANCHORS = 0x1000

#: The leg named in every claim this module emits.
SOURCE = "population"

#: The leg named on an anchor claim the population confirmed.
PROMOTED_SOURCE = "anchor+population"

#: Evidence prefix of the allocation-stride size claim; the harness keys on it.
ALLOCATION_STRIDE_EVIDENCE = "allocation stride"

POPULATION_MISSING_ANCHOR_WARNING = (
    "population rules were not run: the anchor leg pinned no "
    "task_struct.{}, without which the ring cannot be walked."
)
POPULATION_MISSING_SYMBOL_WARNING = "population rules were not run: kallsyms has no '{}'."
POPULATION_RING_BROKEN_WARNING = (
    "population rules were not run: the init_task.tasks ring closed neither "
    f"by next nor by prev within {MAX_TASKS} tasks."
)
POPULATION_TOO_FEW_TASKS_WARNING = (
    "population rules were not run: the init_task.tasks ring holds {} tasks, "
    f"fewer than the {MIN_TASKS} the invariants need."
)
POPULATION_KTHREADD_COMM_WARNING = (
    "population rules were not run: kallsyms has no 'kthreadd_task' and {} "
    "sampled ring tasks read comm 'kthreadd', so kthreadd is ambiguous."
)
POPULATION_KTHREADD_WARNING = (
    "population rules were not run: *kthreadd_task = {:#x} reads comm {!r} "
    "and is {}, so the ring's second anchored instance is unproven."
)
POPULATION_AMBIGUOUS_WARNING = "'{}' was withheld: {} slots survive its population invariant ({})."
POPULATION_NO_SURVIVOR_WARNING = (
    "'{}' was not recovered: no slot satisfies its population invariant over {} tasks."
)
POPULATION_CRED_SLOT_WARNING = (
    "'cred.uid' was not recovered: {} task_struct pointer slots read &init_cred on "
    "init_task and kernel pointers on every task ({}); the (real_cred, cred) pair "
    "has exactly two."
)
POPULATION_CRED_UNREADABLE_WARNING = (
    "'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."
)


@dataclass(frozen=True)
class _Task:
    """One ring member: its runtime VA and its first *limit* bytes."""

    va: int
    blob: bytes


@dataclass(frozen=True)
class _Ring:
    """The sampled task population and the three instances with known identity.

    *by_va* indexes *tasks* by runtime VA. *claimed* holds every byte offset
    an earlier claim occupies, so no rule offers a slot the layout has
    already spoken for. *ring_size* is the walk length; *tasks* may be
    shorter where a member's bytes did not read. The two `Struct` codecs are
    compiled once here because a rule reads a word per task per slot,
    10^5--10^6 reads a run.
    """

    arch: ArchDefinition
    tasks: tuple[_Task, ...]
    by_va: Mapping[int, _Task]
    init: _Task
    pid1: _Task
    kthreadd: _Task
    limit: int
    ring_size: int
    claimed: frozenset[int]
    comm_off: int
    _u32: Struct = field(init=False, repr=False, compare=False)
    _ptr: Struct = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_u32", Struct(self.arch.struct_format("I")))
        object.__setattr__(self, "_ptr", Struct(self.arch.pointer_format))

    @property
    def tolerance(self) -> int:
        """Exceptions a rule forgives: `EPSILON` of the population, at least one."""
        return math.ceil(len(self.tasks) * EPSILON)

    def u32(self, task: _Task, offset: int) -> int:
        value: int = self._u32.unpack_from(task.blob, offset)[0]
        return value

    def ptr(self, task: _Task, offset: int) -> int:
        """The masked pointer word at *offset* (0 for NULL)."""
        return canonical_pointer(self.arch, self._ptr.unpack_from(task.blob, offset)[0])

    def free(self, offset: int, width: int) -> bool:
        """Whether ``[offset, offset + width)`` lies inside the window and unclaimed."""
        if offset < 0 or offset + width > self.limit:
            return False
        return self.claimed.isdisjoint(range(offset, offset + width))

    def slots(self, width: int, span: int | None = None) -> Iterator[int]:
        """Every *width*-aligned offset at which *span* (default *width*) free bytes fit."""
        claim = span if span is not None else width
        return (o for o in range(0, self.limit, width) if self.free(o, claim))

    def claim(self, offset: int, width: int) -> _Ring:
        """This ring with ``[offset, offset + width)`` marked as spoken for."""
        return replace(self, claimed=self.claimed | frozenset(range(offset, offset + width)))

    def comm(self, task: _Task) -> str:
        return _comm(task, self.comm_off)


# --------------------------------------------------------------------------
# Ring walk and sampling
# --------------------------------------------------------------------------


def _follow(reads: WordReads, arch: ArchDefinition, head: int, link: int) -> tuple[int, ...] | None:
    """The list nodes from *head* by the pointer at *link*, if the chain closes on it.

    None when a link is unreadable, re-enters a node other than *head*, or
    `MAX_TASKS` are passed without closing.
    """
    nodes: dict[int, None] = {head: None}
    node = head
    for _ in range(MAX_TASKS):
        value = reads.ptr(node + link)
        if not value:
            return None
        node = arch.mask_pointer(value)
        if node == head:
            return tuple(nodes)
        if node in nodes:
            return None
        nodes[node] = None
    return None


def _ring_nodes(reads: WordReads, arch: ArchDefinition, head: int) -> tuple[int, ...] | None:
    """The ring by ``next``, or by ``prev`` reversed when one ``next`` link is torn.

    Not `list_sentinels.walk_ring_tolerant`: that walk reads every ``prev``
    and refuses a stray back-pointer a smear does not explain, where this
    one ignores ``prev`` while ``next`` closes and bridges a torn ``next``
    by walking ``prev`` instead, so the two differ on torn captures.
    """
    forward = _follow(reads, arch, head, 0)
    if forward is not None:
        return forward
    backward = _follow(reads, arch, head, arch.pointer_size)
    if backward is None:
        return None
    return (head, *reversed(backward[1:]))


def _anchor_widths(anchors: Mapping[tuple[str, str], int], arch: ArchDefinition) -> dict[int, int]:
    """Byte width of every anchored ``task_struct`` member, by offset."""
    widths: dict[int, int] = {}
    for (struct, member), offset in anchors.items():
        if struct != "task_struct":
            continue
        widths[offset] = (
            TASK_COMM_LEN
            if member == "comm"
            else 2 * arch.pointer_size
            if member == "tasks"
            else arch.pointer_size
        )
    return widths


def _claimed_bytes(widths: Mapping[int, int]) -> frozenset[int]:
    return frozenset(b for offset, width in widths.items() for b in range(offset, offset + width))


def _sample_limit(widths: Mapping[int, int], bound: int | None) -> int:
    """How many bytes of each task to read: past the last anchor, under any size bound.

    A bound never clips below the anchors' own end, since the anchored
    members (``comm`` above all) must read for the ring to be identified.
    """
    anchors_end = max(o + w for o, w in widths.items())
    limit = anchors_end + SLOT_WINDOW_PAST_ANCHORS
    if bound is not None:
        limit = max(min(limit, bound), anchors_end)
    return min(limit, MAX_RAW_BYTES)


def _sample(
    reads: WordReads,
    nodes: tuple[int, ...],
    tasks_off: int,
    limit: int,
) -> tuple[_Task, ...]:
    """Every ring container whose first *limit* bytes read in full."""
    samples = []
    for node in nodes:
        blob = reads.raw(node - tasks_off, limit)
        if blob is not None and len(blob) == limit:
            samples.append(_Task(node - tasks_off, blob))
    return tuple(samples)


def _comm(task: _Task, comm_off: int) -> str:
    raw = task.blob[comm_off : comm_off + TASK_COMM_LEN].partition(b"\x00")[0]
    return raw.decode("ascii", errors="replace")


def _kthreadd(
    reads: WordReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    comm_off: int,
    by_va: Mapping[int, _Task],
) -> _Task | str:
    """The sampled task ``*kthreadd_task`` names, proven by its comm; else a refusal.

    Without ``kthreadd_task`` (a text-only kallsyms) it is the one sampled
    task whose comm reads ``kthreadd`` (`_kthreadd_by_comm`).
    """
    if "kthreadd_task" not in symbols:
        return _kthreadd_by_comm(by_va, comm_off)
    va = canonical_pointer(arch, reads.ptr(symbols["kthreadd_task"]))
    task = by_va.get(va)
    if task is None:
        return POPULATION_KTHREADD_WARNING.format(va, None, "not on the ring")
    comm = _comm(task, comm_off)
    if comm != "kthreadd":
        return POPULATION_KTHREADD_WARNING.format(va, comm, "on the ring")
    return task


def _kthreadd_by_comm(by_va: Mapping[int, _Task], comm_off: int) -> _Task | str:
    """The one sampled task whose comm reads ``kthreadd``; else a refusal naming the count.

    None found is the missing-symbol refusal; more than one is ambiguous and refused.
    """
    named = [task for task in by_va.values() if _comm(task, comm_off) == "kthreadd"]
    if len(named) == 1:
        return named[0]
    if not named:
        return POPULATION_MISSING_SYMBOL_WARNING.format("kthreadd_task")
    return POPULATION_KTHREADD_COMM_WARNING.format(len(named))


def _build_ring(
    reads: WordReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    bound: int | None,
) -> _Ring | str:
    """Walk, sample and identify the ring, or say why it cannot be used."""
    for member in ("tasks", "comm"):
        if ("task_struct", member) not in anchors:
            return POPULATION_MISSING_ANCHOR_WARNING.format(member)
    if "init_task" not in symbols:
        return POPULATION_MISSING_SYMBOL_WARNING.format("init_task")
    tasks_off = anchors[("task_struct", "tasks")]
    init_va = arch.mask_pointer(symbols["init_task"])
    nodes = _ring_nodes(reads, arch, init_va + tasks_off)
    if nodes is None:
        return POPULATION_RING_BROKEN_WARNING
    if len(nodes) < MIN_TASKS:
        return POPULATION_TOO_FEW_TASKS_WARNING.format(len(nodes))
    return _assemble_ring(reads, arch, symbols, anchors, nodes, bound)


def _assemble_ring(
    reads: WordReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    nodes: tuple[int, ...],
    bound: int | None,
) -> _Ring | str:
    """`_Ring` over the walked *nodes*: samples read, the three instances named."""
    widths = _anchor_widths(anchors, arch)
    limit = _sample_limit(widths, bound)
    tasks_off, comm_off = anchors[("task_struct", "tasks")], anchors[("task_struct", "comm")]
    tasks = _sample(reads, nodes, tasks_off, limit)
    by_va = {task.va: task for task in tasks}
    init, pid1 = by_va.get(nodes[0] - tasks_off), by_va.get(nodes[1] - tasks_off)
    if init is None or pid1 is None:
        return POPULATION_RING_BROKEN_WARNING
    kthreadd = _kthreadd(reads, arch, symbols, comm_off, by_va)
    if isinstance(kthreadd, str):
        return kthreadd
    return _Ring(
        arch,
        tasks,
        by_va,
        init,
        pid1,
        kthreadd,
        limit,
        len(nodes),
        _claimed_bytes(widths),
        comm_off,
    )


# --------------------------------------------------------------------------
# Deciding
# --------------------------------------------------------------------------


def _decide(
    member: str,
    survivors: tuple[int, ...],
    ring: _Ring,
    refusals: list[str],
) -> int | None:
    """The one surviving slot, or None after recording why there is none."""
    if len(survivors) == 1:
        return survivors[0]
    if not survivors:
        refusals.append(POPULATION_NO_SURVIVOR_WARNING.format(member, len(ring.tasks)))
    else:
        listed = hex_list(survivors)
        refusals.append(POPULATION_AMBIGUOUS_WARNING.format(member, len(survivors), listed))
    return None


def _claim(
    struct: str,
    member: str,
    offset: int,
    width: int,
    evidence: str,
    witnesses: int,
    *,
    tier: LayoutTier = LayoutTier.POPULATION,
    source: str = SOURCE,
) -> LayoutClaim:
    return LayoutClaim(struct, member, offset, width, tier, source, (evidence,), witnesses)


# --------------------------------------------------------------------------
# pid / tgid
# --------------------------------------------------------------------------


def _pid_trio_matches(ring: _Ring, o: int) -> bool:
    """``pid == tgid`` reads 0, 1 and 2 on init_task, PID 1 and kthreadd."""
    return all(
        ring.u32(task, o) == expect and ring.u32(task, o + 4) == expect
        for task, expect in ((ring.init, 0), (ring.pid1, 1), (ring.kthreadd, 2))
    )


def _pid_population_holds(ring: _Ring, o: int, group_leader: int | None) -> bool:
    """Distinct PIDs under the limit, every tgid a PID, and tgid==pid iff leader is self."""
    pids = [ring.u32(task, o) for task in ring.tasks]
    tgids = [ring.u32(task, o + 4) for task in ring.tasks]
    if len(set(pids)) != len(pids) or max(pids) >= PID_MAX_LIMIT:
        return False
    if not set(tgids) <= set(pids):
        return False
    if group_leader is None:
        return True
    mismatches = sum(
        (pid == tgid) != (ring.ptr(task, group_leader) == task.va)
        for task, pid, tgid in zip(ring.tasks, pids, tgids, strict=True)
    )
    return mismatches <= ring.tolerance


def _pin_pid_tgid(
    ring: _Ring,
    anchors: Mapping[tuple[str, str], int],
    refusals: list[str],
) -> tuple[LayoutClaim, ...]:
    group_leader = anchors.get(("task_struct", "group_leader"))
    survivors = tuple(
        o
        for o in ring.slots(4, 8)
        if _pid_trio_matches(ring, o) and _pid_population_holds(ring, o, group_leader)
    )
    o = _decide("pid", survivors, ring, refusals)
    if o is None:
        return ()
    evidence = (
        f"pid: 0/1/2 on init/pid1/kthreadd, {len(ring.tasks)} distinct over "
        f"{len(ring.tasks)} tasks"
        + (", tgid==pid iff group_leader==self" if group_leader is not None else "")
    )
    n = len(ring.tasks)
    return (
        _claim("task_struct", "pid", o, 4, evidence, n),
        _claim("task_struct", "tgid", o + 4, 4, evidence.replace("pid:", "tgid:", 1), n),
    )


# --------------------------------------------------------------------------
# mm / active_mm
# --------------------------------------------------------------------------


def _mm_trio_matches(ring: _Ring, p: int) -> bool:
    """``mm`` NULL on init_task and kthreadd; on PID 1 a kernel pointer that ``active_mm`` repeats.

    PID 1 is a user process on every kernel, so its ``active_mm`` is its own
    ``mm``. A pair whose second word is NULL or differs on PID 1 -- a
    ``splice_pipe``/``task_frag.page`` pair, say, where only the few tasks
    that own a pipe carry a pointer -- is not the slot.
    """
    ptr = ring.arch.pointer_size
    if ring.ptr(ring.init, p) or ring.ptr(ring.kthreadd, p):
        return False
    init_active = ring.ptr(ring.init, p + ptr)
    if init_active and not ring.arch.is_kernel_va(init_active):
        return False
    pid1_mm = ring.ptr(ring.pid1, p)
    return ring.arch.is_kernel_va(pid1_mm) and ring.ptr(ring.pid1, p + ptr) == pid1_mm


def _mm_points_outside_own_task(ring: _Ring, p: int) -> bool:
    """No word of the pair, on any task, lands inside that task's own ``task_struct``.

    An ``mm_struct`` is never embedded in a ``task_struct``, whereas a saved
    XSAVE area (5.15 x86_64) reads ``task + slot`` -- a self-pointer that
    passes every other test of the rule on most of the ring.
    """
    ptr = ring.arch.pointer_size
    return not any(
        value and task.va <= value < task.va + ring.limit
        for task in ring.tasks
        for value in (ring.ptr(task, p), ring.ptr(task, p + ptr))
    )


def _mm_pgd_shape(ring: _Ring, reads: WordReads, pgd_off: int, p: int) -> tuple[int, int]:
    """``(well-formed, total)`` over the distinct ``mm`` pointees at *p*.

    A pointee is well-formed when its ``pgd`` word (read through *reads* at
    the anchored ``mm_struct.pgd`` offset) is a page-aligned kernel VA whose
    first word reads: the shape every live ``mm_struct`` has and a decoy
    pointee (a pipe, a page) almost never does. Alignment is judged against
    ``arch.page_size``, not the page size the walker resolved.
    """
    pointees = {ring.ptr(task, p) for task in ring.tasks} - {0}
    page, well_formed = ring.arch.page_size, 0
    for mm in pointees:
        pgd = canonical_pointer(ring.arch, reads.ptr(mm + pgd_off))
        if pgd and pgd % page == 0 and ring.arch.is_kernel_va(pgd):
            well_formed += reads.word(pgd) is not None
    return well_formed, len(pointees)


def _mm_pgd_shape_holds(
    ring: _Ring,
    reads: WordReads,
    pgd_off: int | None,
    p: int,
    shapes: dict[int, tuple[int, int]] | None = None,
) -> bool:
    """Every pointee's ``pgd`` is well-formed, within tolerance; vacuous without the anchor.

    The shape computed at *p* is recorded in *shapes* when one is given, so
    the evidence line of the winning slot reuses it instead of re-reading
    every pointee.
    """
    if pgd_off is None:
        return True
    well_formed, total = shape = _mm_pgd_shape(ring, reads, pgd_off, p)
    if shapes is not None:
        shapes[p] = shape
    return total - well_formed <= ring.tolerance


def _mm_population_holds(ring: _Ring, p: int) -> bool:
    """``active_mm == mm`` wherever ``mm`` is set; NULL or a kernel pointer where it is not.

    A kernel thread borrows ``active_mm`` only while it runs: `context_switch`
    clears it again as the thread is switched out, so on a captured ring
    nearly every kthread (and often the idle task) reads NULL there. The
    invariant that survives is the user-task one -- ``active_mm`` is the
    task's own ``mm`` -- with the kthread word free to be NULL or borrowed.
    At least two distinct ``mm`` objects are required, so a pair of words
    that is NULL everywhere but PID 1 cannot pass on PID 1 alone.
    """
    ptr = ring.arch.pointer_size
    pairs = [(ring.ptr(task, p), ring.ptr(task, p + ptr)) for task in ring.tasks]
    mms = {mm for mm, _ in pairs} - {0}
    if len(mms) < 2 or not all(ring.arch.is_kernel_va(mm) for mm in mms):
        return False
    if any(mm == 0 and active and not ring.arch.is_kernel_va(active) for mm, active in pairs):
        return False
    return sum(mm != 0 and active != mm for mm, active in pairs) <= ring.tolerance


def _pin_mm(
    ring: _Ring,
    reads: WordReads,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    refusals: list[str],
) -> tuple[LayoutClaim, ...]:
    ptr, pgd_off = ring.arch.pointer_size, anchors.get(("mm_struct", "pgd"))
    shapes: dict[int, tuple[int, int]] = {}
    survivors = tuple(
        p
        for p in ring.slots(ptr, 2 * ptr)
        if _mm_trio_matches(ring, p)
        and _mm_points_outside_own_task(ring, p)
        and _mm_population_holds(ring, p)
        and _mm_pgd_shape_holds(ring, reads, pgd_off, p, shapes)
    )
    p = _decide("mm", survivors, ring, refusals)
    if p is None:
        return ()
    evidence, n = _mm_evidence(ring, symbols, p, shapes.get(p)), len(ring.tasks)
    active_evidence = evidence.replace("mm:", "active_mm:", 1)
    return (
        _claim("task_struct", "mm", p, ptr, evidence, n),
        _claim("task_struct", "active_mm", p + ptr, ptr, active_evidence, n),
    )


def _mm_evidence(
    ring: _Ring,
    symbols: Mapping[str, int],
    p: int,
    shape: tuple[int, int] | None,
) -> str:
    ptr, n = ring.arch.pointer_size, len(ring.tasks)
    kernel = sum(1 for task in ring.tasks if not ring.ptr(task, p))
    mms = len({ring.ptr(task, p) for task in ring.tasks} - {0})
    init_active = ring.ptr(ring.init, p + ptr)
    init_mm = canonical_pointer(ring.arch, symbols.get("init_mm"))
    init_note = "NULL" if not init_active else ("&init_mm" if init_active == init_mm else "live")
    return (
        f"mm: NULL on {kernel}/{n} tasks (init, kthreadd), non-NULL on pid1 with active_mm == mm, "
        f"{mms} distinct, active_mm == mm on every task with one, no word inside its own "
        f"task_struct; init_task.active_mm {init_note}{_pgd_note(shape)}"
    )


def _pgd_note(shape: tuple[int, int] | None) -> str:
    """The pgd-shape witness for the evidence line, or nothing when the anchor is unknown."""
    if shape is None:
        return ""
    well_formed, total = shape
    return f"; pgd page-aligned, readable kernel VA on {well_formed}/{total} mm_structs"


# --------------------------------------------------------------------------
# flags
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _FlagsSweep:
    """What every ``flags`` candidate is judged against, gathered once per sweep.

    *mm_null* and *named_worker* are per-task facts in ring order, the same
    for every slot. *pointer_words* memoises `_inside_a_pointer` by aligned
    word, since every 4-byte slot inside one pointer word shares its verdict.
    """

    ring: _Ring
    mm_null: tuple[bool, ...]
    named_worker: tuple[bool, ...]
    pointer_words: dict[int, bool] = field(default_factory=dict)

    @classmethod
    def over(cls, ring: _Ring, mm: int) -> _FlagsSweep:
        return cls(
            ring,
            tuple(ring.ptr(task, mm) == 0 for task in ring.tasks),
            tuple(ring.comm(task).startswith(WQ_WORKER_COMM_PREFIX) for task in ring.tasks),
        )

    def inside_a_pointer(self, f: int) -> bool:
        """`_inside_a_pointer` at *f*, computed once per aligned word."""
        word = f - f % self.ring.arch.pointer_size
        if word not in self.pointer_words:
            self.pointer_words[word] = _inside_a_pointer(self.ring, word)
        return self.pointer_words[word]


def _flags_holds(sweep: _FlagsSweep, f: int) -> tuple[int, int] | None:
    """Mismatches of the bit invariants at *f*, or None where any passes tolerance.

    ``PF_KTHREAD`` is set iff ``mm`` is NULL; a ``kworker/`` carries
    ``PF_WQ_WORKER`` and so does nothing but a kthread; the top bit is clear.
    One kthread-correlated bit is too thin a signature on its own: half of
    a pointer carries bit 21 in step with the kernel threads (the upper half
    of ``thread.sp0``, the lower half of ``files`` while every kthread shares
    ``init_files``), and so does an all-ones word such as ``addr_limit``
    under ``KERNEL_DS``. The top bit refuses all three (a kernel address and
    all-ones both carry it, `PF_SUSPEND_TASK` is set on one task at most),
    and the containing-word check refuses a slot that is plainly part of a
    pointer whatever its bits.
    """
    ring = sweep.ring
    if not ring.u32(ring.kthreadd, f) & PF_KTHREAD or ring.u32(ring.pid1, f) & PF_KTHREAD:
        return None
    if sweep.inside_a_pointer(f):
        return None
    values = [ring.u32(task, f) for task in ring.tasks]
    if sum(bool(v & PF_SUSPEND_TASK) for v in values) > ring.tolerance:
        return None
    kthread, worker = _flags_bit_mismatches(sweep, values)
    return (kthread, worker) if max(kthread, worker) <= ring.tolerance else None


def _flags_bit_mismatches(sweep: _FlagsSweep, values: list[int]) -> tuple[int, int]:
    """Tasks breaking ``PF_KTHREAD iff mm == NULL``, and those breaking the worker rule."""
    kthread = worker = 0
    for v, mm_null, named_worker in zip(values, sweep.mm_null, sweep.named_worker, strict=True):
        is_worker, is_kthread = bool(v & PF_WQ_WORKER), bool(v & PF_KTHREAD)
        kthread += is_kthread != mm_null
        worker += (named_worker and not is_worker) or (is_worker and not is_kthread)
    return kthread, worker


def _inside_a_pointer(ring: _Ring, f: int) -> bool:
    """Whether the aligned pointer-sized word holding slot *f* is a kernel address on the ring."""
    word = f - f % ring.arch.pointer_size
    pointers = sum(ring.arch.is_kernel_va(ring.ptr(task, word)) for task in ring.tasks)
    return pointers > ring.tolerance


def _pin_flags(ring: _Ring, mm: int, refusals: list[str]) -> tuple[LayoutClaim, ...]:
    sweep = _FlagsSweep.over(ring, mm)
    outcomes = {f: _flags_holds(sweep, f) for f in ring.slots(4)}
    survivors = tuple(f for f, mismatches in outcomes.items() if mismatches is not None)
    f = _decide("flags", survivors, ring, refusals)
    if f is None:
        return ()
    n = len(ring.tasks)
    kthread, worker = outcomes[f] or (0, 0)
    evidence = (
        f"flags: PF_KTHREAD set iff mm == NULL on {n - kthread}/{n} tasks, "
        f"PF_WQ_WORKER on every kworker/* and only on kthreads on {n - worker}/{n}"
    )
    return (_claim("task_struct", "flags", f, 4, evidence, n),)


# --------------------------------------------------------------------------
# cred.uid
# --------------------------------------------------------------------------


def _cred_slot(
    ring: _Ring,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    refusals: list[str],
) -> int | None:
    """``task_struct.cred``: the anchor leg's, else the upper of the two init_cred slots."""
    anchored = anchors.get(("task_struct", "cred"))
    if anchored is not None:
        return anchored
    init_cred = ring.arch.mask_pointer(symbols["init_cred"])
    slots = tuple(
        c
        for c in ring.slots(ring.arch.pointer_size)
        if ring.ptr(ring.init, c) == init_cred
        and _all_kernel_pointers(ring, c)
        and len({ring.ptr(task, c) for task in ring.tasks}) >= 2
    )
    if len(slots) in (1, 2):
        return slots[-1]
    refusals.append(POPULATION_CRED_SLOT_WARNING.format(len(slots), hex_list(slots) or "none"))
    return None


def _all_kernel_pointers(ring: _Ring, c: int) -> bool:
    return all(ring.arch.is_kernel_va(ring.ptr(task, c)) for task in ring.tasks)


def _cred_objects(ring: _Ring, reads: WordReads, cred: int) -> dict[int, bytes]:
    """Every distinct cred object the population points at, by VA, that reads in full."""
    objects: dict[int, bytes] = {}
    for task in ring.tasks:
        va = ring.ptr(task, cred)
        if va in objects:
            continue
        blob = reads.raw(va, CRED_WINDOW)
        if blob is not None and len(blob) == CRED_WINDOW:
            objects[va] = blob
    return objects


def _id_octet(arch: ArchDefinition, blob: bytes, u: int) -> tuple[int, ...]:
    return Struct(arch.struct_format("8I")).unpack_from(blob, u)


def _octet_consistent(octet: tuple[int, ...]) -> bool:
    """``uid == suid == euid == fsuid`` and ``gid == sgid == egid == fsgid``, all below 2^31."""
    return (
        max(octet) < 1 << 31
        and len({octet[0], octet[2], octet[4], octet[6]}) == 1
        and len({octet[1], octet[3], octet[5], octet[7]}) == 1
    )


def _uid_slot_holds(arch: ArchDefinition, creds: dict[int, bytes], init_cred: int, u: int) -> bool:
    """The octet rule on ≥ 90 % of creds, and of the non-root creds; two uids; root is 0.

    The non-root clause is what tells the true slot from the one four bytes
    on: for a root cred the shifted octet ``(gid, suid, ..., securebits)``
    is all zeros and passes too, and on a server where most tasks run as
    root the shifted slot would otherwise survive beside the real one.
    """
    octets = {va: _id_octet(arch, blob, u) for va, blob in creds.items()}
    if octets[init_cred][0] != 0 or len({o[0] for o in octets.values()}) < 2:
        return False
    non_root = [o for o in octets.values() if o[0] != 0]
    return _mostly_consistent(list(octets.values())) and _mostly_consistent(non_root)


def _mostly_consistent(octets: list[tuple[int, ...]]) -> bool:
    """At least `_consistency_floor` of *octets* pass `_octet_consistent`."""
    consistent = sum(_octet_consistent(o) for o in octets)
    return bool(octets) and consistent >= _consistency_floor(len(octets))


def _consistency_floor(count: int) -> int:
    """Consistent octets `CRED_CONSISTENT_FRACTION` asks of *count*, forgiving one.

    A setuid process (``sudo``, ``su``) legitimately holds a cred whose
    ``uid`` and ``euid`` differ, and among a handful of non-root creds the
    fraction alone leaves no room for it (``ceil(9 * 0.9) == 9``). The
    shifted slot reads inconsistent on nearly every non-root cred, so it still fails.
    """
    return max(1, min(count - 1, math.ceil(count * CRED_CONSISTENT_FRACTION)))


def _pin_cred_uid(
    ring: _Ring,
    reads: WordReads,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    refusals: list[str],
) -> tuple[LayoutClaim, ...]:
    if "init_cred" not in symbols:
        refusals.append(POPULATION_MISSING_SYMBOL_WARNING.format("init_cred"))
        return ()
    cred = _cred_slot(ring, symbols, anchors, refusals)
    if cred is None:
        return ()
    creds = _cred_objects(ring, reads, cred)
    init_cred = ring.arch.mask_pointer(symbols["init_cred"])
    if init_cred not in creds:
        refusals.append(POPULATION_CRED_UNREADABLE_WARNING)
        return ()
    end = _octet_window_end(anchors)
    u = _decide("cred.uid", _uid_survivors(ring, creds, init_cred, end), ring, refusals)
    if u is None:
        return ()
    return _cred_claims(ring, creds, init_cred, u, end)


def _uid_survivors(
    ring: _Ring, creds: dict[int, bytes], init_cred: int, end: int
) -> tuple[int, ...]:
    """Every 4-aligned slot whose octet fits before *end* and holds over the creds."""
    return tuple(
        u for u in range(0, end - 8 * 4 + 1, 4) if _uid_slot_holds(ring.arch, creds, init_cred, u)
    )


def _octet_window_end(anchors: Mapping[tuple[str, str], int]) -> int:
    """The byte the id octet must end by: ``cred.user`` when the anchor leg pinned it.

    ``user`` is declared after the eight ids on every kernel since 2.6.29,
    so the anchor leg's ``init_cred.user == &root_user`` bounds the octet
    from the right and rules out a consistent-looking run deeper in the cred.
    """
    user = anchors.get(("cred", "user"))
    return CRED_WINDOW if user is None else min(CRED_WINDOW, user)


def _cred_claims(
    ring: _Ring, creds: dict[int, bytes], init_cred: int, u: int, end: int
) -> tuple[LayoutClaim, ...]:
    octets = [_id_octet(ring.arch, blob, u) for blob in creds.values()]
    consistent = sum(_octet_consistent(o) for o in octets)
    uids = len({o[0] for o in octets})
    bound = f", octet ends by cred.user+{end:#x}" if end < CRED_WINDOW else ""
    names = "/".join(CRED_ID_MEMBERS)
    evidence = (
        f"cred.uid: {names} self-consistent on {consistent}/{len(octets)} creds, "
        f"{uids} distinct uids, init_cred uid 0 (through task_struct.cred over "
        f"{len(ring.tasks)} tasks{bound})"
    )
    pinned = (
        _claim("cred", "uid", u, 4, evidence, len(octets)),
        _claim("cred", "gid", u + 4, 4, evidence.replace("cred.uid:", "cred.gid:", 1), len(octets)),
    )
    return pinned + _cred_octet_claims(u, len(octets))


def _cred_octet_claims(u: int, witnesses: int) -> tuple[LayoutClaim, ...]:
    """The six ids after ``gid``, ORDINAL by the declaration order the rule verified.

    The octet rule proves ``u + 8 .. u + 28`` as a set (the one ``struct
    cred`` layout since 2.6.29); which equal-valued id is which follows
    `CRED_ID_MEMBERS` declaration order. `linux.pslist` reads ``euid``/``egid``.
    """
    return tuple(
        _claim(
            "cred",
            name,
            u + 4 * index,
            4,
            f"cred.{name}: slot {index} of the verified id octet (ordinal by declaration order)",
            witnesses,
            tier=LayoutTier.ORDINAL,
        )
        for index, name in enumerate(CRED_ID_MEMBERS)
        if index >= 2
    )


# --------------------------------------------------------------------------
# Promotion of the anchor leg's ordinal pointers
# --------------------------------------------------------------------------


def _all_on_ring(ring: _Ring, offset: int, accept: Callable[[int, _Task], bool]) -> bool:
    """Whether the pointer at *offset* names a ring member *accept* agrees with, on every task."""
    return all(
        (target := ring.ptr(task, offset)) in ring.by_va and accept(target, task)
        for task in ring.tasks
    )


def _leader_idempotent(ring: _Ring, offset: int) -> Callable[[int, _Task], bool]:
    """``group_leader(group_leader(t)) == group_leader(t)``."""

    def accept(target: int, _: _Task) -> bool:
        leader = ring.by_va.get(target)
        return leader is not None and ring.ptr(leader, offset) == target

    return accept


def _promote_anchors(
    ring: _Ring,
    anchors: Mapping[tuple[str, str], int],
) -> tuple[LayoutClaim, ...]:
    """Re-emit ``group_leader`` as EXACT and the parent pair as ORDINAL once the ring agrees."""
    ptr, n = ring.arch.pointer_size, len(ring.tasks)
    claims = []
    leader = anchors.get(("task_struct", "group_leader"))
    if leader is not None and _all_on_ring(ring, leader, _leader_idempotent(ring, leader)):
        evidence = f"group_leader: on the ring and idempotent on all {n} tasks"
        claims.append(
            _claim(
                "task_struct",
                "group_leader",
                leader,
                ptr,
                evidence,
                n,
                tier=LayoutTier.EXACT,
                source=PROMOTED_SOURCE,
            )
        )
    for member in ("real_parent", "parent"):
        offset = anchors.get(("task_struct", member))
        if offset is not None and _all_on_ring(ring, offset, lambda *_: True):
            evidence = f"{member}: on the ring for all {n} tasks (ordinal by declaration order)"
            claims.append(
                _claim(
                    "task_struct",
                    member,
                    offset,
                    ptr,
                    evidence,
                    n,
                    tier=LayoutTier.ORDINAL,
                    source=PROMOTED_SOURCE,
                )
            )
    return tuple(claims)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PinSpec:
    """What one ``_pin_*`` rule may claim and which pins must run before it.

    ``fields`` are ``(struct, member)`` pairs; ``depends_on`` names pins whose
    claims this one reads (an offset it takes, or slots re-claimed on the ring).
    """

    rule: str
    fields: tuple[tuple[str, str], ...]
    depends_on: tuple[str, ...] = ()


#: The population pins in `recover_population_layout`'s call order. The chain
#: stays explicit because each pin reads its predecessors' claims; this table
#: is what the docs inventory and the tests read. To add a pin, write its
#: ``_pin_*``, call it in the chain after everything it reads, and append a row
#: naming every field it can emit; the field pages follow from it.
POPULATION_PINS: tuple[PinSpec, ...] = (
    PinSpec("pid_tgid", (("task_struct", "pid"), ("task_struct", "tgid"))),
    PinSpec("mm", (("task_struct", "mm"), ("task_struct", "active_mm")), ("pid_tgid",)),
    PinSpec("flags", (("task_struct", "flags"),), ("pid_tgid", "mm")),
    PinSpec("cred_uid", tuple(("cred", name) for name in CRED_ID_MEMBERS), ("pid_tgid", "mm")),
)

#: The struct whose allocation stride `_ring_stride_claims` claims as its size.
STRIDE_STRUCT = "task_struct"


def recover_population_layout(
    *,
    reads: WordReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    anchors: Mapping[tuple[str, str], int],
    task_struct_bound: int | None = None,
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
    """Pin ``pid``/``tgid``, ``mm``/``active_mm``, ``flags`` and ``cred.uid`` over the ring.

    *anchors* is the anchor leg's output: at least ``("task_struct", "tasks")``
    and ``("task_struct", "comm")``, optionally ``group_leader``,
    ``real_parent``/``parent`` and ``real_cred``/``cred``, each of which
    sharpens a rule or is promoted once the population confirms it.
    *task_struct_bound* clips the slot window to a known size upper bound.
    *symbols* may carry statics the leg derived for a text-only kallsyms
    (``init_mm``, ``init_cred``); without ``kthreadd_task`` kthreadd is the
    one sampled task whose comm reads ``kthreadd``.
    Without a bound, the ring's allocation stride is claimed as the size.
    No rule here is version-gated, so no kernel version is taken.

    Returns ``(claims, refusals)``: every claim carries ``source="population"``
    (or ``"anchor+population"`` for a promoted anchor), a replayable evidence
    line and the number of tasks or creds that witnessed it.
    """
    refusals: list[str] = []
    ring = _build_ring(reads, arch, symbols, anchors, task_struct_bound)
    if isinstance(ring, str):
        return (), (ring,)
    claims = list(_pin_pid_tgid(ring, anchors, refusals))
    ring = _claim_all(ring, claims)
    mm = _pin_mm(ring, reads, symbols, anchors, refusals)
    claims.extend(mm)
    if mm:
        ring = _claim_all(ring, mm)
        claims.extend(_pin_flags(ring, mm[0].offset or 0, refusals))
    claims.extend(_pin_cred_uid(ring, reads, symbols, anchors, refusals))
    claims.extend(_promote_anchors(ring, anchors))
    claims.extend(_ring_stride_claims(ring, task_struct_bound))
    return tuple(claims), tuple(refusals)


def _ring_stride_claims(ring: _Ring, bound: int | None) -> tuple[LayoutClaim, ...]:
    """``sizeof(task_struct)`` as allocated: the least gap between two ring tasks.

    Claimed only without a size *bound* and with two distinct ring tasks.
    The tasks are slab objects of one cache, so every gap is a multiple of
    the runtime allocation size (``arch_task_struct_size``). That is not the
    static ``sizeof``: on x86 since 4.2 the declared 4 KiB ``thread.fpu``
    area is replaced by the CPU's XSAVE size, and slab alignment can pad it.
    It still reaches every member outside the fpu area, which ``pslist`` needs.
    """
    vas = sorted({task.va for task in ring.tasks})
    gaps = [later - earlier for earlier, later in zip(vas, vas[1:], strict=False)]
    stride = min(gaps, default=0)
    if bound is not None or not stride:
        return ()
    evidence = (
        f"{ALLOCATION_STRIDE_EVIDENCE} of {len(vas)} ring task_structs = {stride:#x} "
        "(slab object size; equals arch_task_struct_size, which is below the static "
        "sizeof on x86 >= 4.2 where thread.fpu's register area is CPU-sized)"
    )
    return (
        LayoutClaim(
            STRIDE_STRUCT,
            None,
            None,
            stride,
            LayoutTier.POPULATION,
            SOURCE,
            evidence=(evidence,),
            witnesses=len(vas),
        ),
    )


def _claim_all(ring: _Ring, claims: list[LayoutClaim] | tuple[LayoutClaim, ...]) -> _Ring:
    for claim in claims:
        if claim.offset is not None and claim.width is not None:
            ring = ring.claim(claim.offset, claim.width)
    return ring
