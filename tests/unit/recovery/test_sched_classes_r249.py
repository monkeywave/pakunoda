"""R249 tests: ascending class layouts (5.10/5.15) and the pre-5.9 ``next`` chain.

Reuses the BTF and task-ring fixtures of ``test_sched_classes``: classes at
stride 0xe0 with three function pointers, and (``has_next``) a
``sched_class.next`` pointer at byte offset 32.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.recovery.sched_classes import (
    SCHED_CLASSES_CHAIN_UNREACHED_WARNING,
    SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING,
    SCHED_CLASSES_LINKED_WARNING,
    SCHED_CLASSES_NOT_CONTIGUOUS_WARNING,
    class_symbol,
)
from tests.unit.recovery.test_sched_classes import (
    _ALL,
    _CLASS_VA,
    _DEADLINE,
    _FIFO,
    _INIT_TASK,
    _SCHED_CLASS,
    _STOP,
    _STRIDE,
    _all_refused,
    _btf_table,
    _expected,
    _memory,
    _plant_class,
    _population,
    _recover,
    _Task,
)

if TYPE_CHECKING:
    from tests.unit.recovery.synthetic_swept import FakeReads

#: Ascending layout, as on 5.10 and 5.15: idle lowest, stop highest.
_ASCENDING_VA = {label: _STOP + i * _STRIDE for i, label in enumerate(reversed(_ALL))}

#: Byte offset of ``sched_class.next`` in `_btf_table(has_next=True)`.
_NEXT = 32


def _ascending_memory(*, with_stop: bool = True) -> FakeReads:
    """The standard population, but every class pointer in the ascending layout."""
    by_old_va = {va: _ASCENDING_VA[label] for label, va in _CLASS_VA.items()}
    tasks = [
        _Task(by_old_va[t.sched_class], t.policy, t.comm) for t in _population(with_stop=with_stop)
    ]
    memory = _memory(tasks, classes=())
    for va in _ASCENDING_VA.values():
        _plant_class(memory, va)
    memory.put(_INIT_TASK + _SCHED_CLASS, _ASCENDING_VA["idle"])
    return memory


def _chain(memory: FakeReads, nodes: list[int]) -> None:
    """Link *nodes* by ``next`` in the given order, the last one to NULL."""
    for node, nxt in zip(nodes, [*nodes[1:], 0], strict=True):
        memory.put(node + _NEXT, nxt)


def _chained_memory(tasks: list[_Task], labels: tuple[str, ...] = _ALL) -> FakeReads:
    memory = _memory(tasks)
    _chain(memory, [_CLASS_VA[label] for label in labels])
    return memory


def _recover_chained(memory: FakeReads) -> tuple[dict[str, int], dict[str, str]]:
    return _recover(memory, _btf_table(has_next=True))


# --------------------------------------------------------------------------
# Layout direction
# --------------------------------------------------------------------------


def test_ascending_layout_is_placed() -> None:
    found, refusals = _recover(_ascending_memory())
    assert found == {class_symbol(label): va for label, va in _ASCENDING_VA.items()}
    assert refusals == {}


def test_ascending_layout_fills_unseen_stop() -> None:
    found, refusals = _recover(_ascending_memory(with_stop=False))
    assert found[class_symbol("stop")] == _ASCENDING_VA["stop"]
    assert refusals == {}


def test_descending_layout_still_works() -> None:
    found, refusals = _recover(_memory(_population()))
    assert found == _expected()
    assert refusals == {}


def test_single_observed_label_is_undecidable() -> None:
    found, refusals = _recover(_memory([]))  # only init_task: idle
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_DIRECTION_UNDECIDABLE_WARNING)


def test_mislabelled_observed_pointer_fits_neither_direction() -> None:
    tasks = _population()
    tasks[20] = _Task(_CLASS_VA["dl"], _FIFO, b"watchdog/0")  # rt task on dl
    found, refusals = _recover(_memory(tasks))
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_NOT_CONTIGUOUS_WARNING)


def test_scx_single_label_is_still_placed_descending_only() -> None:
    ext = _CLASS_VA["fair"] + _STRIDE
    idle = ext + _STRIDE
    memory = _memory([], classes=("stop", "dl", "rt", "fair"))
    _plant_class(memory, ext)
    _plant_class(memory, idle)
    memory.put(_INIT_TASK + _SCHED_CLASS, idle)
    found, refusals = _recover(memory, _btf_table(has_scx=True))
    assert found[class_symbol("idle")] == idle
    assert found[class_symbol("stop")] == _CLASS_VA["stop"]
    assert refusals == {}


# --------------------------------------------------------------------------
# The pre-5.9 next chain
# --------------------------------------------------------------------------


def test_five_node_chain_supplies_unobserved_dl() -> None:
    found, refusals = _recover_chained(_chained_memory(_population()))
    assert found == _expected()
    assert refusals == {}


def test_chain_does_not_need_the_stride() -> None:
    scattered = {label: _STOP + i * 0x1000 for i, label in enumerate(_ALL)}
    tasks = [_Task(scattered["fair"]) for _ in range(5)]
    tasks.append(_Task(scattered["stop"], _FIFO, b"migration/0"))
    memory = _memory(tasks, classes=())
    for va in scattered.values():
        _plant_class(memory, va)
    _chain(memory, list(scattered.values()))
    memory.put(_INIT_TASK + _SCHED_CLASS, scattered["idle"])
    found, refusals = _recover_chained(memory)
    assert found == {class_symbol(label): va for label, va in scattered.items()}
    assert refusals == {}


def test_four_node_chain_with_stop_observed_refuses() -> None:
    memory = _chained_memory(_population(), ("stop", "rt", "fair", "idle"))
    found, refusals = _recover_chained(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_four_node_chain_without_stop_observed_never_labels_stop_as_dl() -> None:
    # Pre-3.14 SMP: stop -> rt -> fair -> idle, no dl. With no migration/
    # thread harvested, no walk starts at stop, so it is never labelled dl.
    memory = _chained_memory(_population(with_stop=False), ("stop", "rt", "fair", "idle"))
    found, refusals = _recover_chained(memory)
    assert found == _expected(("rt", "fair", "idle"))
    assert refusals == {
        class_symbol(label): SCHED_CLASSES_CHAIN_UNREACHED_WARNING.format(class_symbol(label))
        for label in ("stop", "dl")
    }


def test_uniprocessor_four_node_chain_labels_an_observed_dl_head() -> None:
    # 3.14-5.8 !CONFIG_SMP: sched_class_highest is dl_sched_class.
    tasks = [*_population(with_stop=False), _Task(_CLASS_VA["dl"], _DEADLINE, b"dl_task")]
    memory = _chained_memory(tasks, ("dl", "rt", "fair", "idle"))
    found, refusals = _recover_chained(memory)
    assert found == _expected(("dl", "rt", "fair", "idle"))
    stop = class_symbol("stop")
    assert refusals == {stop: SCHED_CLASSES_CHAIN_UNREACHED_WARNING.format(stop)}


def test_chain_without_stop_observed_refuses_the_unreached_head() -> None:
    memory = _chained_memory(_population(with_stop=False))
    found, refusals = _recover_chained(memory)
    assert found == _expected(("rt", "fair", "idle"))
    assert refusals == {
        class_symbol(label): SCHED_CLASSES_CHAIN_UNREACHED_WARNING.format(class_symbol(label))
        for label in ("stop", "dl")
    }


def test_non_terminating_chain_refuses() -> None:
    memory = _chained_memory(_population())
    memory.put(_CLASS_VA["idle"] + _NEXT, _CLASS_VA["stop"])  # cycle
    found, refusals = _recover_chained(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_chain_longer_than_five_refuses() -> None:
    extra = _STOP - _STRIDE  # a sixth node ahead of stop, named by the stop task
    tasks = [*_population(with_stop=False), _Task(extra, _FIFO, b"migration/0")]
    memory = _chained_memory(tasks)
    _plant_class(memory, extra)
    _chain(memory, [extra, *(_CLASS_VA[label] for label in _ALL)])
    found, refusals = _recover_chained(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_mislabelled_observed_pointer_on_chain_refuses() -> None:
    tasks = _population()
    tasks[20] = _Task(_CLASS_VA["dl"], _FIFO, b"watchdog/0")  # rt task on dl
    found, refusals = _recover_chained(_chained_memory(tasks))
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_unreadable_next_refuses() -> None:
    memory = _chained_memory(_population())
    memory.forget(_CLASS_VA["rt"] + _NEXT)
    found, refusals = _recover_chained(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


def test_chained_placed_class_failing_validation_is_refused_alone() -> None:
    memory = _chained_memory(_population())
    _plant_class(memory, _CLASS_VA["dl"], (0xDEAD_BEEF, 0, 0))
    found, refusals = _recover_chained(memory)
    assert found == _expected(("stop", "rt", "fair", "idle"))
    assert set(refusals) == {class_symbol("dl")}
