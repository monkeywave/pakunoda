"""Recover the ``*_sched_class`` objects from the task population and their layout.

The scheduling classes (``stop_sched_class``, ``dl_sched_class``, ...) are
``const struct sched_class`` objects in ``SCHED_DATA``, type ``D``: with
``CONFIG_KALLSYMS_ALL=n`` none has a symbol. Volatility 3's ``psscan`` builds
its 8-byte needles from every symbol whose name contains ``_sched_class``, so
with none it silently returns zero rows.

They are recovered without a code route. Every task names its class in
``task_struct.sched_class``, so a walk of the ``init_task.tasks`` ring
harvests the pointers, and each task's identity labels its pointer (I4):
init_task itself runs the idle class, a ``migration/`` thread the stop class,
and otherwise the scheduling policy names the class (NORMAL/BATCH/IDLE fair,
FIFO/RR rt, DEADLINE dl). A label whose tasks disagree keeps its majority
only at `_MAJORITY_FRACTION` or more, which tolerates a fair task caught
priority-boosted onto the rt class.

Classes no task was seen running (typically dl, sometimes stop) are placed by
the layout (I5): since ``sched_class.next`` was removed, the linker script
lays the classes out contiguously at stride ``sizeof(struct sched_class)`` in
the fixed order of `_BASE_ORDER` (with ``ext`` before idle when the kernel
has sched_ext, read from BTF as ``task_struct.scx``). Every observed pointer
must sit exactly where the layout puts it, and every class -- observed or
placed -- must look like one: each function-pointer member NULL or in kernel
text, at least one non-NULL. Only class names are emitted, never the
``__sched_class_highest``/``__sched_class_lowest`` linker bounds (``psscan``
would turn the latter, one past idle, into a meaningless needle).

The ring is read by `walk_ring_tolerant` first. A live capture can smear it
past what that judge forgives -- a task freed or forked mid-acquisition
leaves one link naming a node off the ring -- so when it refuses, the ring
is walked from init_task by ``next`` and by ``prev`` separately, each walk
stopping at a revisit, an unreadable link or a node that is not
task-shaped (printable ``comm``, a neighbour linking back), and the union is
harvested if it holds at least `MIN_HARVESTED_TASKS` tasks. A smear can only
cost tasks; the majority, contiguity and text validators still gate every
published address.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset, btf_member_path_type, btf_named_container
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery._reads import is_printable_text, read_c_string
from pakunoda.recovery.list_sentinels import walk_ring_tolerant

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads

logger = logging.getLogger(__name__)

#: Most tasks the ring walk visits before giving up on it closing.
MAX_TASKS = 65_536

#: Fewest tasks the two partial walks of a broken ring must harvest together.
MIN_HARVESTED_TASKS = 8

#: Share of a label's tasks its most common pointer must hold to be trusted.
_MAJORITY_FRACTION = 0.9

#: The stopper threads' comm prefix; they run the stop class.
_STOP_COMM_PREFIX = b"migration/"

#: Class order in memory on a kernel without sched_ext.
_BASE_ORDER = ("stop", "dl", "rt", "fair", "idle")

#: The same order once sched_ext inserts its class between fair and idle.
_SCX_ORDER = ("stop", "dl", "rt", "fair", "ext", "idle")

#: ``task_struct.policy`` value -> class label (SCHED_NORMAL .. SCHED_EXT).
_POLICY_LABELS: Mapping[int, str] = {
    0: "fair", 3: "fair", 5: "fair", 1: "rt", 2: "rt", 6: "dl", 7: "ext",
}

#: The anchor label preferred when it was observed.
_PREFERRED_ANCHOR = "fair"

#: Recorded for every class when BTF lacks a member the walk needs.
SCHED_CLASSES_NO_BTF_WARNING = (
    "'{}' was not recovered: BTF does not describe task_struct.tasks, "
    "sched_class, policy and a comm array, list_head.prev and a sized "
    "'struct sched_class', so the task population cannot be read."
)

#: Recorded for every class on a kernel that still chains classes by ``next``.
SCHED_CLASSES_LINKED_WARNING = (
    "'{}' was not recovered: 'struct sched_class' has a 'next' member, so the "
    "classes are chained rather than laid out contiguously and their layout "
    "cannot place them."
)

#: Recorded for every class when the init_task.tasks ring does not close.
SCHED_CLASSES_RING_BROKEN_WARNING = (
    "'{}' was not recovered: the init_task.tasks ring did not close within "
    f"{MAX_TASKS} tasks without a cycle, an unreadable link or more "
    "back-pointer damage than a live capture explains."
)

#: Recorded for every class when a broken ring's partial walks yield too few tasks.
SCHED_CLASSES_TOO_FEW_TASKS_WARNING = (
    "'{}' was not recovered: the init_task.tasks ring did not close, and "
    "walking it from init_task by next and by prev reached only {} "
    f"task-shaped nodes, fewer than the {MIN_HARVESTED_TASKS} required."
)

#: Recorded for every class when no task could be labelled with a class.
SCHED_CLASSES_NO_LABELS_WARNING = (
    "'{}' was not recovered: no task in the init_task.tasks ring yielded a "
    "labelled sched_class pointer to anchor the layout on."
)

#: Recorded for one class whose labelled tasks disagree on its pointer.
SCHED_CLASSES_AMBIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: its {} labelled tasks name {} "
    "distinct sched_class pointers and the most common holds only {:.0%}, "
    "below the 90% a priority-boosted outlier explains."
)

#: Recorded for every class when observed pointers break the stride layout.
SCHED_CLASSES_NOT_CONTIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: the observed sched_class pointers "
    "are not laid out contiguously at stride sizeof(struct sched_class) in "
    "stop < dl < rt < fair < [ext <] idle order."
)

#: Recorded for one placed class whose function pointers do not name text.
SCHED_CLASSES_NOT_TEXT_WARNING = (
    "'{}' was withheld, not merely absent: at the address the layout places "
    "it, a function-pointer member is neither NULL nor in kernel text, or "
    "every one is NULL or unreadable."
)

#: Recorded for every class when an observed class fails that validation.
SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING = (
    "'{}' was withheld, not merely absent: the observed '{}' pointer does not "
    "hold a struct sched_class whose function pointers name kernel text, so "
    "the population harvest cannot be trusted."
)


@dataclass(frozen=True)
class _TaskLayout:
    """The BTF byte offsets the population walk reads."""

    tasks: int
    list_next: int
    list_prev: int
    sched_class: int
    policy: int
    comm: int
    comm_len: int


@dataclass(frozen=True)
class _ClassLayout:
    """`struct sched_class`'s stride, function-pointer offsets and class order."""

    stride: int
    function_pointers: tuple[int, ...]
    order: tuple[str, ...]


@dataclass(frozen=True)
class _RingRefusal:
    """Why the task population could not be read: a warning and its extra arguments."""

    warning: str
    args: tuple[int, ...] = ()


@dataclass(frozen=True)
class _Placement:
    """Every class's computed VA and the labels a task was actually seen on."""

    addresses: Mapping[str, int]
    observed: frozenset[str]


def class_symbol(label: str) -> str:
    """The symbol name of the class labelled *label* (``fair`` -> ``fair_sched_class``)."""
    return f"{label}_sched_class"


def recover_sched_classes(
    *,
    btf_table: BTFTypeTable,
    reads: ModuleReads,
    init_task_va: int,
    is_text: Callable[[int], bool],
) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``(found, refusals)``: class symbol -> runtime VA, and -> reason.

    *init_task_va* is init_task's runtime VA; *reads* reads by runtime VA;
    *is_text* says whether a runtime VA lies in kernel text. Every class of
    the kernel's order lands in exactly one of the two dicts.
    """
    order = _class_order(btf_table)
    if _has_member(btf_table, "sched_class", "next"):
        return {}, _refuse_all(order, SCHED_CLASSES_LINKED_WARNING)
    tasks, classes = _task_layout(btf_table), _class_layout(btf_table, order)
    if tasks is None or classes is None:
        return {}, _refuse_all(order, SCHED_CLASSES_NO_BTF_WARNING)
    nodes = _task_nodes(reads, init_task_va + tasks.tasks, tasks)
    if isinstance(nodes, _RingRefusal):
        return {}, _refuse_all(order, nodes.warning, *nodes.args)
    samples = _harvest(reads, nodes, init_task_va, tasks)
    return _place_and_validate(samples, classes, reads, is_text)


def _place_and_validate(
    samples: Mapping[str, list[int]],
    classes: _ClassLayout,
    reads: ModuleReads,
    is_text: Callable[[int], bool],
) -> tuple[dict[str, int], dict[str, str]]:
    """Resolve labels, place every class by the layout, then validate each one."""
    pointers, refusals = _resolve_labels(samples, classes.order)
    if not pointers:
        return {}, _refuse_all(classes.order, SCHED_CLASSES_NO_LABELS_WARNING)
    placement = _place(pointers, classes)
    if placement is None:
        return {}, _refuse_all(classes.order, SCHED_CLASSES_NOT_CONTIGUOUS_WARNING)
    found, refusals = _validate(placement, classes, reads, is_text, refusals)
    logger.debug("sched classes: found %s, refused %s", sorted(found), sorted(refusals))
    return found, refusals


# --------------------------------------------------------------------------
# BTF
# --------------------------------------------------------------------------


def _class_order(btf_table: BTFTypeTable) -> tuple[str, ...]:
    """The in-memory class order: sched_ext's class only where task_struct has ``scx``."""
    return _SCX_ORDER if _has_member(btf_table, "task_struct", "scx") else _BASE_ORDER


def _has_member(btf_table: BTFTypeTable, struct_name: str, member: str) -> bool:
    """Whether the first complete *struct_name* has a member named *member*."""
    struct_type = btf_named_container(btf_table, struct_name)
    return struct_type is not None and any(m.name == member for m in struct_type.members)


def _task_layout(btf_table: BTFTypeTable) -> _TaskLayout | None:
    """Resolve the task_struct and list_head offsets the walk needs, or None."""
    offsets = [
        btf_member_offset(btf_table, "task_struct", name)
        for name in ("tasks", "sched_class", "policy", "comm")
    ]
    nxt = btf_member_offset(btf_table, "list_head", "next")
    prev = btf_member_offset(btf_table, "list_head", "prev")
    comm_len = _comm_len(btf_table)
    if nxt is None or prev is None or not comm_len or any(off is None for off in offsets):
        return None
    tasks, sched_class, policy, comm = (int(off or 0) for off in offsets)
    return _TaskLayout(tasks, nxt, prev, sched_class, policy, comm, comm_len)


def _comm_len(btf_table: BTFTypeTable) -> int:
    """Elements of the ``task_struct.comm`` array (``TASK_COMM_LEN``); 0 if not one."""
    task = btf_named_container(btf_table, "task_struct")
    comm = None if task is None else btf_member_path_type(btf_table, task, "comm")
    if comm is None:
        return 0
    array = btf_table.resolve_type(comm[1])
    return array.nelems if array.kind == BTFKind.ARRAY else 0


def _class_layout(btf_table: BTFTypeTable, order: tuple[str, ...]) -> _ClassLayout | None:
    """`struct sched_class`'s size and function-pointer member offsets, or None."""
    struct_type = btf_named_container(btf_table, "sched_class")
    if struct_type is None or struct_type.size <= 0:
        return None
    offsets = tuple(
        m.bit_offset // 8 for m in struct_type.members
        if m.bit_size == 0 and _is_function_pointer(btf_table, m.type_id)
    )
    if not offsets:
        return None
    return _ClassLayout(struct_type.size, offsets, order)


def _is_function_pointer(btf_table: BTFTypeTable, type_id: int) -> bool:
    """Whether *type_id* resolves to a pointer to a FUNC_PROTO."""
    pointer = btf_table.resolve_type(type_id)
    if pointer.kind != BTFKind.PTR:
        return False
    return btf_table.resolve_type(pointer.type_id).kind == BTFKind.FUNC_PROTO


# --------------------------------------------------------------------------
# Population harvest
# --------------------------------------------------------------------------


def _task_nodes(
    reads: ModuleReads, head: int, layout: _TaskLayout,
) -> tuple[int, ...] | _RingRefusal:
    """The ``tasks`` list_heads to harvest: the closed ring, else its partial walks.

    A walk that runs to `MAX_TASKS` is no task list and refuses outright; a
    broken ring whose two walks together reach fewer than
    `MIN_HARVESTED_TASKS` nodes refuses as too thin to label.
    """
    ring = walk_ring_tolerant(head, layout.list_prev, reads.ptr, max_nodes=MAX_TASKS)
    if ring is not None:
        return ring
    partial = _partial_walks(reads, head, layout)
    if partial is None:
        return _RingRefusal(SCHED_CLASSES_RING_BROKEN_WARNING)
    if len(partial) < MIN_HARVESTED_TASKS:
        return _RingRefusal(SCHED_CLASSES_TOO_FEW_TASKS_WARNING, (len(partial),))
    logger.debug("sched classes: ring broken, harvesting %d nodes of partial walks", len(partial))
    return partial


def _partial_walks(
    reads: ModuleReads, head: int, layout: _TaskLayout,
) -> tuple[int, ...] | None:
    """The union of the ``next`` and the ``prev`` walk from *head*; None at the limit."""
    forward = _walk_one_way(reads, head, layout, layout.list_next)
    backward = _walk_one_way(reads, head, layout, layout.list_prev)
    if forward is None or backward is None:
        return None
    return tuple(dict.fromkeys((*forward, *backward)))


def _walk_one_way(
    reads: ModuleReads, head: int, layout: _TaskLayout, link: int,
) -> tuple[int, ...] | None:
    """Follow the pointer at *link* from *head* until a revisit or a non-task node.

    *head* is included; None when the walk is still going after `MAX_TASKS`.
    """
    nodes: dict[int, None] = {head: None}
    node = head
    for _ in range(MAX_TASKS):
        nxt = reads.ptr(node + link)
        if not nxt or nxt in nodes or not _is_task_node(reads, nxt, layout):
            return tuple(nodes)
        nodes[nxt] = None
        node = nxt
    return None


def _is_task_node(reads: ModuleReads, node: int, layout: _TaskLayout) -> bool:
    """Whether *node* is a ``tasks`` list_head a neighbour links back to, in a printable task."""
    comm = node - layout.tasks + layout.comm
    if read_c_string(reads.raw, comm, layout.comm_len, is_printable_text) is None:
        return False
    nxt, prev = reads.ptr(node + layout.list_next), reads.ptr(node + layout.list_prev)
    return bool(
        (nxt and reads.ptr(nxt + layout.list_prev) == node)
        or (prev and reads.ptr(prev + layout.list_next) == node)
    )


def _harvest(
    reads: ModuleReads, nodes: tuple[int, ...], init_task_va: int, layout: _TaskLayout,
) -> dict[str, list[int]]:
    """Label -> every sched_class pointer read off a task carrying that label.

    Tasks whose pointer, policy or comm cannot be read, or that carry no
    label, are skipped rather than fatal.
    """
    samples: dict[str, list[int]] = {}
    for node in nodes:
        sample = _task_sample(reads, node - layout.tasks, layout, init_task_va)
        if sample is not None:
            samples.setdefault(sample[0], []).append(sample[1])
    return samples


def _task_sample(
    reads: ModuleReads, task: int, layout: _TaskLayout, init_task_va: int,
) -> tuple[str, int] | None:
    """``(label, sched_class pointer)`` for one task, or None if unusable."""
    pointer = reads.ptr(task + layout.sched_class)
    if not pointer:
        return None
    if task == init_task_va:
        return "idle", pointer
    comm = reads.raw(task + layout.comm, layout.comm_len)
    if comm is not None and comm.startswith(_STOP_COMM_PREFIX):
        return "stop", pointer
    policy = reads.u32(task + layout.policy)
    label = None if policy is None else _POLICY_LABELS.get(policy)
    return None if label is None else (label, pointer)


def _resolve_labels(
    samples: Mapping[str, list[int]], order: tuple[str, ...],
) -> tuple[dict[str, int], dict[str, str]]:
    """One pointer per label by the majority rule; ambiguous labels are refused."""
    pointers: dict[str, int] = {}
    refusals: dict[str, str] = {}
    for label in order:
        values = samples.get(label)
        if not values:
            continue
        (pointer, count), = Counter(values).most_common(1)
        share = count / len(values)
        if share >= _MAJORITY_FRACTION:
            pointers[label] = pointer
        else:
            refusals[class_symbol(label)] = SCHED_CLASSES_AMBIGUOUS_WARNING.format(
                class_symbol(label), len(values), len(set(values)), share,
            )
    return pointers, refusals


# --------------------------------------------------------------------------
# Layout and validation
# --------------------------------------------------------------------------


def _place(pointers: Mapping[str, int], classes: _ClassLayout) -> _Placement | None:
    """Every class's VA from one anchor; None if an observed pointer disagrees."""
    anchor = _PREFERRED_ANCHOR if _PREFERRED_ANCHOR in pointers else next(iter(pointers))
    rank = classes.order.index(anchor)
    addresses = {
        label: pointers[anchor] + (i - rank) * classes.stride
        for i, label in enumerate(classes.order)
    }
    if any(addresses[label] != va for label, va in pointers.items()):
        return None
    return _Placement(addresses, frozenset(pointers))


def _validate(
    placement: _Placement,
    classes: _ClassLayout,
    reads: ModuleReads,
    is_text: Callable[[int], bool],
    refusals: dict[str, str],
) -> tuple[dict[str, int], dict[str, str]]:
    """Publish each placed class that looks like a sched_class; refuse the rest.

    An observed class that fails refuses everything: the harvest itself is
    then suspect. A placed-only class that fails is refused on its own.
    """
    found: dict[str, int] = {}
    for label in classes.order:
        name, va = class_symbol(label), placement.addresses[label]
        if name in refusals:
            continue
        if _looks_like_class(reads, va, classes.function_pointers, is_text):
            found[name] = va
        elif label in placement.observed:
            return {}, {
                class_symbol(other): SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING.format(
                    class_symbol(other), name,
                ) for other in classes.order
            }
        else:
            refusals[name] = SCHED_CLASSES_NOT_TEXT_WARNING.format(name)
    return found, refusals


def _looks_like_class(
    reads: ModuleReads, va: int, offsets: tuple[int, ...], is_text: Callable[[int], bool],
) -> bool:
    """Every function pointer at *va* NULL or text, and at least one non-NULL."""
    values = [reads.ptr(va + off) for off in offsets]
    if any(value is None for value in values):
        return False
    live = [value for value in values if value]
    return bool(live) and all(is_text(value) for value in live)


def _refuse_all(order: tuple[str, ...], warning: str, *args: int) -> dict[str, str]:
    """Every class symbol in *order* refused with *warning* formatted by its name and *args*."""
    return {class_symbol(label): warning.format(class_symbol(label), *args) for label in order}
