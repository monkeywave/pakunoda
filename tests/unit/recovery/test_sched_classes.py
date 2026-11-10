"""Tests for recovering the ``*_sched_class`` objects from the task population.

The BTF fixture gives ``task_struct`` its ``tasks`` list_head, ``sched_class``
pointer, ``policy`` and ``comm``, and ``struct sched_class`` three
function-pointer members plus one plain ``int`` (which must not be read as a
function pointer). The class stride is 0xe0, the 6.8 S2alln value, and the
class addresses are that dump's unslid ground truth: stop 0x...951e0, dl
0x...952c0, rt 0x...953a0, fair 0x...95480, idle 0x...95560.

Memory is a sparse map of runtime VA -> pointer word / u32 / comm bytes; the
task ring is built from list_heads whose ``next``/``prev`` link the tasks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.sched_classes import (
    MAX_TASKS,
    MIN_HARVESTED_TASKS,
    SCHED_CLASSES_AMBIGUOUS_WARNING,
    SCHED_CLASSES_LINKED_WARNING,
    SCHED_CLASSES_NO_BTF_WARNING,
    SCHED_CLASSES_NO_LABELS_WARNING,
    SCHED_CLASSES_NOT_CONTIGUOUS_WARNING,
    SCHED_CLASSES_NOT_TEXT_WARNING,
    SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING,
    SCHED_CLASSES_RING_BROKEN_WARNING,
    SCHED_CLASSES_STOP_UNPROVEN_WARNING,
    SCHED_CLASSES_TOO_FEW_TASKS_WARNING,
    class_symbol,
    recover_sched_classes,
)
from tests.unit.recovery.synthetic_swept import FakeReads

if TYPE_CHECKING:
    import pytest

_STRIDE = 0xE0
_STOP = 0xFFFF_FFFF_8299_51E0
_CLASS_VA = {
    "stop": _STOP,
    "dl": _STOP + _STRIDE,
    "rt": _STOP + 2 * _STRIDE,
    "fair": _STOP + 3 * _STRIDE,
    "idle": _STOP + 4 * _STRIDE,
}
_TEXT = range(0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8200_0000)
_FUNC = 0xFFFF_FFFF_8110_0000
_INIT_TASK = 0xFFFF_FFFF_8340_0000
_TASK_BASE = 0xFFFF_8880_0100_0000
_TASK_SIZE = 0x1000

#: task_struct member offsets implied by `_btf_table`.
_TASKS, _SCHED_CLASS, _POLICY, _COMM = 16, 40, 48, 56
#: sched_class function-pointer offsets implied by `_btf_table`.
_FN_OFFSETS = (0, 8, 24)

_ALL = ("stop", "dl", "rt", "fair", "idle")
_NORMAL, _FIFO, _DEADLINE = 0, 1, 6


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _btf_table(
    *,
    has_next: bool = False,
    has_scx: bool = False,
    has_policy: bool = True,
    has_smp: bool = True,
) -> BTFTypeTable:
    """``task_struct``/``list_head``/``sched_class`` with real pointer kinds.

    *has_smp* gives task_struct ``wake_cpu``, which only CONFIG_SMP builds have.
    """
    task = [_m("tasks", 4, _TASKS), _m("sched_class", 8, _SCHED_CLASS), _m("comm", 9, _COMM)]
    if has_policy:
        task.append(_m("policy", 1, _POLICY))
    if has_scx:
        task.append(_m("scx", 1, 72))
    if has_smp:
        task.append(_m("wake_cpu", 1, 80))
    klass = [
        _m("enqueue_task", 3, 0),
        _m("dequeue_task", 3, 8),
        _m("uclamp_enabled", 1, 16),
        _m("pick_next_task", 3, 24),
    ]
    if has_next:
        klass.append(_m("next", 8, 32))
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            BTFType(id=1, kind=BTFKind.INT, name="unsigned int", size=4),
            BTFType(id=2, kind=BTFKind.FUNC_PROTO, name=""),
            BTFType(id=3, kind=BTFKind.PTR, name="", type_id=2),
            BTFType(
                id=4,
                kind=BTFKind.STRUCT,
                name="list_head",
                size=16,
                members=[_m("next", 5, 0), _m("prev", 5, 8)],
            ),
            BTFType(id=5, kind=BTFKind.PTR, name="", type_id=4),
            BTFType(id=6, kind=BTFKind.STRUCT, name="task_struct", size=_TASK_SIZE, members=task),
            BTFType(id=7, kind=BTFKind.STRUCT, name="sched_class", size=_STRIDE, members=klass),
            BTFType(id=8, kind=BTFKind.PTR, name="", type_id=7),
            BTFType(id=9, kind=BTFKind.ARRAY, name="", elem_type=1, nelems=16),
        ]
    )


@dataclass(frozen=True)
class _Task:
    sched_class: int
    policy: int = _NORMAL
    comm: bytes = b"kworker/0:1"


def _plant_class(memory: FakeReads, va: int, values: tuple[int, ...] = (_FUNC, 0, _FUNC)) -> None:
    for off, value in zip(_FN_OFFSETS, values, strict=True):
        memory.put(va + off, value)


def _memory(tasks: list[_Task], *, classes: tuple[str, ...] = _ALL) -> FakeReads:
    """init_task (idle) followed by *tasks* on one closed ring, plus the classes."""
    memory = FakeReads()
    for label in classes:
        _plant_class(memory, _CLASS_VA[label])
    entries = [(_INIT_TASK, _Task(_CLASS_VA["idle"], _NORMAL, b"swapper/0"))]
    entries += [(_TASK_BASE + i * _TASK_SIZE, t) for i, t in enumerate(tasks)]
    heads = [va + _TASKS for va, _ in entries]
    for i, (va, task) in enumerate(entries):
        memory.put(heads[i], heads[(i + 1) % len(heads)])
        memory.put(heads[i] + 8, heads[i - 1])
        memory.put(va + _SCHED_CLASS, task.sched_class)
        memory.put(va + _POLICY, task.policy, 4)
        memory.put_bytes(va + _COMM, task.comm.ljust(16, b"\0"))
    return memory


def _population(*, with_stop: bool = True, extra: list[_Task] | None = None) -> list[_Task]:
    tasks = [_Task(_CLASS_VA["fair"]) for _ in range(20)]
    tasks += [_Task(_CLASS_VA["rt"], _FIFO, b"watchdog/0")]
    if with_stop:
        tasks += [_Task(_CLASS_VA["stop"], _FIFO, b"migration/0")]
    return tasks + (extra or [])


def _recover(
    memory: FakeReads,
    btf: BTFTypeTable | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    return recover_sched_classes(
        btf_table=btf or _btf_table(),
        reads=memory,
        init_task_va=_INIT_TASK,
        is_text=lambda va: va in _TEXT,
    )


def _expected(labels: tuple[str, ...] = _ALL) -> dict[str, int]:
    return {class_symbol(label): _CLASS_VA[label] for label in labels}


def _all_refused(warning: str, labels: tuple[str, ...] = _ALL) -> dict[str, str]:
    return {class_symbol(label): warning.format(class_symbol(label)) for label in labels}


# --------------------------------------------------------------------------
# Positive cases
# --------------------------------------------------------------------------


def test_full_population_with_unseen_dl_fills_dl_from_layout() -> None:
    found, refusals = _recover(_memory(_population()))
    assert found == _expected()
    assert refusals == {}


def test_unseen_stop_is_filled_from_layout() -> None:
    found, refusals = _recover(_memory(_population(with_stop=False)))
    assert found == _expected()
    assert refusals == {}


def test_observed_deadline_task_is_used_and_agrees() -> None:
    extra = [_Task(_CLASS_VA["dl"], _DEADLINE, b"dl_task")]
    found, _ = _recover(_memory(_population(extra=extra)))
    assert found == _expected()


def test_priority_boosted_outlier_is_tolerated() -> None:
    boosted = [_Task(_CLASS_VA["rt"], _NORMAL, b"boosted")]  # 1 of 21 fair tasks
    found, refusals = _recover(_memory(_population(extra=boosted)))
    assert found == _expected()
    assert refusals == {}


def test_anchor_falls_back_when_no_fair_task_is_seen() -> None:
    tasks = [_Task(_CLASS_VA["rt"], _FIFO, b"irq/9")]
    found, _ = _recover(_memory(tasks))
    assert found == _expected()


def test_never_emits_linker_bounds() -> None:
    found, refusals = _recover(_memory(_population()))
    assert not any(name.startswith("__sched_class") for name in [*found, *refusals])


def test_task_with_unknown_policy_or_null_class_is_skipped() -> None:
    extra = [_Task(_CLASS_VA["rt"] + 8, 42, b"odd"), _Task(0, _NORMAL, b"null")]
    found, _ = _recover(_memory(_population(extra=extra)))
    assert found == _expected()


# --------------------------------------------------------------------------
# Refusals
# --------------------------------------------------------------------------


def test_ambiguous_label_is_refused_individually() -> None:
    boosted = [_Task(_CLASS_VA["rt"], _NORMAL, b"boosted") for _ in range(5)]
    found, refusals = _recover(_memory(_population(extra=boosted)))
    assert class_symbol("fair") not in found
    assert refusals[class_symbol("fair")] == SCHED_CLASSES_AMBIGUOUS_WARNING.format(
        class_symbol("fair"),
        25,
        2,
        0.8,
    )
    assert found == _expected(("stop", "dl", "rt", "idle"))


def test_non_contiguous_observed_pointer_refuses_everything() -> None:
    tasks = _population(with_stop=False)
    tasks.append(_Task(_CLASS_VA["stop"] - 0x10, _FIFO, b"migration/1"))
    found, refusals = _recover(_memory(tasks))
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_NOT_CONTIGUOUS_WARNING)


def test_next_member_refuses_everything() -> None:
    found, refusals = _recover(_memory(_population()), _btf_table(has_next=True))
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_missing_btf_member_refuses_everything() -> None:
    found, refusals = _recover(_memory(_population()), _btf_table(has_policy=False))
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_NO_BTF_WARNING)


def test_placed_class_with_non_text_pointer_is_refused_alone() -> None:
    memory = _memory(_population())
    _plant_class(memory, _CLASS_VA["dl"], (_FUNC, 0xDEAD_BEEF, 0))
    found, refusals = _recover(memory)
    assert found == _expected(("stop", "rt", "fair", "idle"))
    dl = class_symbol("dl")
    assert refusals == {dl: SCHED_CLASSES_NOT_TEXT_WARNING.format(dl)}


def test_placed_class_with_only_null_pointers_is_refused_alone() -> None:
    memory = _memory(_population())
    _plant_class(memory, _CLASS_VA["dl"], (0, 0, 0))
    found, refusals = _recover(memory)
    assert class_symbol("dl") in refusals
    assert class_symbol("dl") not in found


def test_observed_class_failing_validation_refuses_everything() -> None:
    memory = _memory(_population())
    _plant_class(memory, _CLASS_VA["fair"], (0xDEAD_BEEF, 0, 0))
    found, refusals = _recover(memory)
    assert found == {}
    assert refusals[class_symbol("dl")] == SCHED_CLASSES_OBSERVED_NOT_TEXT_WARNING.format(
        class_symbol("dl"),
        class_symbol("fair"),
    )
    assert set(refusals) == set(_expected())


def test_ring_whose_next_walk_cycles_past_init_task_is_harvested_both_ways() -> None:
    # Was a refusal before the partial-walk harvest: the next walk revisits
    # the first task, but the prev walk still closes and every task is seen.
    memory = _memory(_population())
    last = _TASK_BASE + (len(_population()) - 1) * _TASK_SIZE + _TASKS
    memory.put(last, _TASK_BASE + _TASKS)  # cycle that misses init_task
    found, refusals = _recover(memory)
    assert found == _expected()
    assert refusals == {}


def test_unreadable_link_is_bridged_by_the_prev_walk() -> None:
    # Was a refusal before the partial-walk harvest.
    memory = _memory(_population())
    memory.forget(_TASK_BASE + _TASKS)
    found, refusals = _recover(memory)
    assert found == _expected()
    assert refusals == {}


def _task_head(index: int) -> int:
    return _TASK_BASE + index * _TASK_SIZE + _TASKS


def test_smeared_head_prev_naming_an_unmapped_task_is_tolerated() -> None:
    # The S2n shape: init_task.tasks.prev names a freed task_struct that is
    # not on the ring and cannot be read; the next ring is intact.
    memory = _memory(_population())
    memory.put(_INIT_TASK + _TASKS + 8, 0xFFFF_8880_7700_0C48)
    found, refusals = _recover(memory)
    assert found == _expected()
    assert refusals == {}


def test_smeared_link_into_a_non_task_stops_that_walk_only() -> None:
    memory = _memory(_population())
    stray = 0xFFFF_8880_7700_0000
    memory.put(_task_head(10), stray)  # next of task 10 leaves the ring
    memory.put(stray, stray)  # a self-linked list_head with no task around it
    memory.put(stray + 8, _task_head(10))
    found, refusals = _recover(memory)
    assert found == _expected()
    assert refusals == {}


def test_broken_ring_with_too_few_tasks_is_refused() -> None:
    tasks = [_Task(_CLASS_VA["fair"]) for _ in range(MIN_HARVESTED_TASKS - 3)]
    memory = _memory(tasks)
    memory.forget(_task_head(1))  # next of task 1 is unreadable
    memory.put_bytes(_TASK_BASE + 2 * _TASK_SIZE + _COMM, b"\xff" * 16)  # task 2 not task-shaped
    found, refusals = _recover(memory)
    assert found == {}
    harvested = 5  # init_task, tasks 0-1 by next; tasks 4-3 by prev, which stops at 2
    assert refusals == {
        class_symbol(label): SCHED_CLASSES_TOO_FEW_TASKS_WARNING.format(
            class_symbol(label),
            harvested,
        )
        for label in _ALL
    }


def test_partial_walk_skips_a_node_with_unprintable_comm() -> None:
    memory = _memory(_population())
    memory.forget(_task_head(5))  # break the ring so the partial walks run
    memory.put_bytes(_TASK_BASE + 15 * _TASK_SIZE + _COMM, b"\x01bad".ljust(16, b"\0"))
    memory.put(_TASK_BASE + 15 * _TASK_SIZE + _SCHED_CLASS, _CLASS_VA["fair"] + 8)
    found, refusals = _recover(memory)
    assert found == _expected()  # the misplaced pointer was never harvested
    assert refusals == {}


def test_ring_longer_than_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    import pakunoda.recovery.sched_classes as module

    assert MAX_TASKS >= 65_536
    monkeypatch.setattr(module, "MAX_TASKS", 5)
    found, refusals = _recover(_memory(_population()))
    assert found == {}
    assert set(refusals) == set(_expected())
    assert refusals == _all_refused(SCHED_CLASSES_RING_BROKEN_WARNING)


def test_no_labelled_task_refuses_everything() -> None:
    memory = _memory([])
    memory.put(_INIT_TASK + _SCHED_CLASS, 0)
    found, refusals = _recover(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_NO_LABELS_WARNING)


def test_uniprocessor_layout_does_not_place_a_stop_class() -> None:
    # !CONFIG_SMP: stop_task.c is not built, so the slot ahead of dl holds
    # whatever the linker put there -- here an ops table of text pointers.
    memory = _memory(_population(with_stop=False), classes=("dl", "rt", "fair", "idle"))
    _plant_class(memory, _CLASS_VA["stop"])
    found, refusals = _recover(memory, _btf_table(has_smp=False))
    assert found == _expected(("dl", "rt", "fair", "idle"))
    stop = class_symbol("stop")
    assert refusals == {stop: SCHED_CLASSES_STOP_UNPROVEN_WARNING.format(stop)}


def test_observed_stop_task_is_published_without_the_smp_witness() -> None:
    found, refusals = _recover(_memory(_population()), _btf_table(has_smp=False))
    assert found == _expected()
    assert refusals == {}


# --------------------------------------------------------------------------
# sched_ext ordering
# --------------------------------------------------------------------------


def test_scx_inserts_ext_between_fair_and_idle() -> None:
    ext = _CLASS_VA["fair"] + _STRIDE
    idle = ext + _STRIDE
    memory = _memory(_population(), classes=("stop", "dl", "rt", "fair"))
    _plant_class(memory, ext)
    _plant_class(memory, idle)
    memory.put(_INIT_TASK + _SCHED_CLASS, idle)
    found, refusals = _recover(memory, _btf_table(has_scx=True))
    assert found == {
        **_expected(("stop", "dl", "rt", "fair")),
        class_symbol("ext"): ext,
        class_symbol("idle"): idle,
    }
    assert refusals == {}


def test_scx_layout_rejects_a_pre_scx_idle_position() -> None:
    found, refusals = _recover(_memory(_population()), _btf_table(has_scx=True))
    assert found == {}
    assert refusals == _all_refused(
        SCHED_CLASSES_NOT_CONTIGUOUS_WARNING,
        ("stop", "dl", "rt", "fair", "ext", "idle"),
    )
