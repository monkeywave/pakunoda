"""R249: the pre-6.x walker name and the pre-5.11 sentinel flags.

Before 6.x the list walker is ``ftrace_ops_list_func`` (no
``arch_ftrace_ops_list_func``), and before 5.11 ``ftrace_list_end.flags`` is
``FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_STUB`` (0x30, measured on 4.18,
5.4 and 5.10). The fixtures are the ones `test_ftrace_ops` builds.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataRefKind
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFEnumValue, BTFType, BTFTypeTable
from pakunoda.recovery.ftrace_ops import FTRACE_LIST_END, FTRACE_OPS_LIST
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, ref
from tests.unit.recovery.test_ftrace_ops import (
    END,
    HEAD,
    STUB,
    _assert_both_refused,
    _btf,
    _put_ops,
    _register,
    _run,
    _world,
    _x86_list_func,
)

RECURSION_FLAG = 0x10
PRE_5_11_SENTINEL_FLAGS = STUB | RECURSION_FLAG
OTHER_HEAD = 0xFFFF_FFFF_8364_8D10


def _btf_with_flag(enumerator: str) -> BTFTypeTable:
    """The `test_ftrace_ops` BTF plus one enum defining *enumerator* as 0x10."""
    extra = BTFType(
        id=100,
        kind=BTFKind.ENUM,
        name="",
        size=4,
        values=[BTFEnumValue(enumerator, RECURSION_FLAG)],
    )
    return BTFTypeTable([*_btf(), extra])


def _old_bodies() -> FakeSweptBodies:
    return FakeSweptBodies(
        named={
            "ftrace_ops_list_func": _x86_list_func(),
            "__register_ftrace_function": _register(HEAD),
        }
    )


def _pre_5_11_world() -> FakeReads:
    reads = _world()
    _put_ops(reads, END, flags=PRE_5_11_SENTINEL_FLAGS)
    return reads


def test_pre_6x_walker_name_alone_recovers_pair() -> None:
    assert _run(_old_bodies()) == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_6x_walker_name_is_preferred_when_both_exist() -> None:
    """The old name's body points at a different head; the 6.x body must win."""
    decoy_walker = body(ref(OTHER_HEAD, DataRefKind.LOAD), ref(END, DataRefKind.ADDRESS_OF))
    bodies = FakeSweptBodies(
        named={
            "arch_ftrace_ops_list_func": _x86_list_func(),
            "ftrace_ops_list_func": decoy_walker,
            "__register_ftrace_function": _register(HEAD, OTHER_HEAD),
        }
    )
    assert _run(bodies) == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_recursion_safe_sentinel_accepted_when_btf_defines_it() -> None:
    found = _run(_old_bodies(), _pre_5_11_world(), _btf_with_flag("FTRACE_OPS_FL_RECURSION_SAFE"))
    assert found == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_recursion_safe_sentinel_rejected_on_5_11_plus_btf() -> None:
    refusals = _assert_both_refused(
        _run(_old_bodies(), _pre_5_11_world(), _btf_with_flag("FTRACE_OPS_FL_RECURSION"))
    )
    assert "0 addresses" in refusals[FTRACE_LIST_END]


def test_recursion_safe_sentinel_rejected_without_either_enumerator() -> None:
    refusals = _assert_both_refused(_run(_old_bodies(), _pre_5_11_world()))
    assert "0 addresses" in refusals[FTRACE_LIST_END]


def test_stub_only_sentinel_still_accepted_on_pre_5_11_btf() -> None:
    found = _run(_old_bodies(), _world(), _btf_with_flag("FTRACE_OPS_FL_RECURSION_SAFE"))
    assert found == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_stub_only_sentinel_still_accepted_on_5_11_plus_btf() -> None:
    found = _run(_old_bodies(), _world(), _btf_with_flag("FTRACE_OPS_FL_RECURSION"))
    assert found == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})
