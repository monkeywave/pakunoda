"""Unit tests for small helpers in `ftrace_ops` and `sched_classes`.

Covers `_OpsLayout.stub_flags` (derived from *stub_flag* and the optional
pre-5.11 *recursion_safe*), `_list_walker`'s lazy, newest-first lookup and
`_validate`'s refusal of a class the ``next`` chain did not reach.
"""

from __future__ import annotations

from pakunoda.recovery.ftrace_ops import _list_walker, _OpsLayout
from pakunoda.recovery.sched_classes import (
    SCHED_CLASSES_CHAIN_UNREACHED_WARNING,
    _ClassLayout,
    _Placement,
    _validate,
    class_symbol,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body


def _layout(recursion_safe: int | None) -> _OpsLayout:
    return _OpsLayout(0, 8, 16, 24, 32, 8, 0x20, recursion_safe)


def test_stub_flags_is_stub_alone_without_recursion_safe() -> None:
    assert _layout(None).stub_flags == frozenset({0x20})


def test_stub_flags_adds_the_pre_5_11_union() -> None:
    assert _layout(0x10).stub_flags == frozenset({0x20, 0x30})


def test_list_walker_is_none_without_bodies() -> None:
    assert _list_walker(None) is None


def test_list_walker_prefers_the_6x_name() -> None:
    new, old = body(), body()
    bodies = FakeSweptBodies(named={"arch_ftrace_ops_list_func": new,
                                    "ftrace_ops_list_func": old})
    assert _list_walker(bodies) is new


def test_list_walker_falls_back_to_the_old_name() -> None:
    old = body()
    assert _list_walker(FakeSweptBodies(named={"ftrace_ops_list_func": old})) is old


def test_list_walker_stops_at_the_first_hit() -> None:
    asked: list[str] = []

    class _Recording(FakeSweptBodies):
        def by_name(self, name: str, /):  # type: ignore[no-untyped-def]
            asked.append(name)
            return super().by_name(name)

    _list_walker(_Recording(named={"arch_ftrace_ops_list_func": body()}))
    assert asked == ["arch_ftrace_ops_list_func"]


def test_list_walker_is_none_when_neither_name_is_swept() -> None:
    assert _list_walker(FakeSweptBodies()) is None


def test_validate_refuses_an_unreached_class_over_an_earlier_refusal() -> None:
    reads = FakeReads()
    reads.map(0x1000, 0x100)
    reads.put(0x1000, 0xAAAA)
    classes = _ClassLayout(0x100, (0,), ("stop", "fair"), next_offset=8)
    placement = _Placement({"fair": 0x1000}, frozenset({"fair"}))
    stop = class_symbol("stop")
    found, refusals = _validate(placement, classes, reads, lambda va: va == 0xAAAA,
                                {stop: "earlier"})
    assert found == {class_symbol("fair"): 0x1000}
    assert refusals == {stop: SCHED_CLASSES_CHAIN_UNREACHED_WARNING.format(stop)}
