"""Tests for the BTF reverse lookups: member at an offset, FUNC params, pointee struct."""

from __future__ import annotations

from pakunoda.init_task import btf_func_param_structs, btf_member_at_offset, btf_pointee_struct
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

INT, LONG, PTR_LIST, LIST_HEAD, TASK, ANON_UNION, INT_ARRAY, PTR_ARRAY, ANON_STRUCT = range(1, 10)
TASK_TYPEDEF, PTR_TASK, CONST_TASK, PTR_CONST_TASK, PTR_TYPEDEF, PROTO = 10, 11, 12, 13, 14, 15
PTR_TO_TASK_TYPEDEF = 17


def _member(name: str, type_id: int, byte_offset: int, bit_size: int = 0) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8, bit_size=bit_size)


def _table() -> BTFTypeTable:
    task_members = [
        _member("flags", INT, 0),
        _member("tasks", LIST_HEAD, 8),
        _member("", ANON_UNION, 0x20),
        _member("arr", INT_ARRAY, 0x40),
        _member("bits", INT, 0x50, bit_size=3),
        _member("ptrs", PTR_ARRAY, 0x58),
    ]
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=INT, kind=BTFKind.INT, name="int", size=4),
        BTFType(id=LONG, kind=BTFKind.INT, name="long unsigned int", size=8),
        BTFType(id=PTR_LIST, kind=BTFKind.PTR, name="", type_id=LIST_HEAD),
        BTFType(
            id=LIST_HEAD,
            kind=BTFKind.STRUCT,
            name="list_head",
            size=16,
            members=[_member("next", PTR_LIST, 0), _member("prev", PTR_LIST, 8)],
        ),
        BTFType(id=TASK, kind=BTFKind.STRUCT, name="task", size=0x80, members=task_members),
        BTFType(
            id=ANON_UNION,
            kind=BTFKind.UNION,
            name="",
            size=8,
            members=[_member("a", INT, 0), _member("", ANON_STRUCT, 0)],
        ),
        BTFType(id=INT_ARRAY, kind=BTFKind.ARRAY, name="", elem_type=INT, nelems=4),
        BTFType(id=PTR_ARRAY, kind=BTFKind.ARRAY, name="", elem_type=PTR_LIST, nelems=2),
        BTFType(
            id=ANON_STRUCT,
            kind=BTFKind.STRUCT,
            name="",
            size=8,
            members=[_member("b", INT, 0), _member("c", INT, 4)],
        ),
        BTFType(id=TASK_TYPEDEF, kind=BTFKind.TYPEDEF, name="task_t", type_id=TASK),
        BTFType(id=PTR_TASK, kind=BTFKind.PTR, name="", type_id=TASK),
        BTFType(id=CONST_TASK, kind=BTFKind.CONST, name="", type_id=TASK),
        BTFType(id=PTR_CONST_TASK, kind=BTFKind.PTR, name="", type_id=CONST_TASK),
        BTFType(id=PTR_TYPEDEF, kind=BTFKind.TYPEDEF, name="task_p", type_id=PTR_TASK),
        BTFType(
            id=PROTO,
            kind=BTFKind.FUNC_PROTO,
            name="",
            params=[("t", PTR_TASK), ("n", INT), ("c", PTR_CONST_TASK)],
        ),
        BTFType(id=16, kind=BTFKind.FUNC, name="do_it", type_id=PROTO),
        BTFType(id=PTR_TO_TASK_TYPEDEF, kind=BTFKind.PTR, name="", type_id=TASK_TYPEDEF),
    ]
    return BTFTypeTable(types)


def _task(table: BTFTypeTable) -> BTFType:
    return table[TASK]


def test_named_member_at_its_offset() -> None:
    assert btf_member_at_offset(_table(), _task(_table()), 0) == ("flags", 0, INT)


def test_interior_offset_of_a_named_struct_stops_at_the_member() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 16) == ("tasks", 8, LIST_HEAD)


def test_inner_resolves_a_dotted_path() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 16, inner=True) == (
        "tasks.prev",
        0,
        PTR_LIST,
    )
    assert btf_member_at_offset(table, _task(table), 8, inner=True) == (
        "tasks.next",
        0,
        PTR_LIST,
    )


def test_inner_leaves_a_scalar_member_alone() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 2, inner=True) == ("flags", 2, INT)


def test_anonymous_union_and_struct_are_descended() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 0x24) == ("c", 0, INT)
    assert btf_member_at_offset(table, _task(table), 0x20) == ("b", 0, INT)


def test_interior_offset_inside_an_array() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 0x4C) == ("arr", 0xC, INT_ARRAY)


def test_pointer_array_uses_pointer_width() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 0x60) == ("ptrs", 8, PTR_ARRAY)
    assert btf_member_at_offset(table, _task(table), 0x60, pointer_size=4) is None


def test_bitfield_is_skipped() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 0x50) is None


def test_out_of_range_offset_is_none() -> None:
    table = _table()
    assert btf_member_at_offset(table, _task(table), 0x200) is None
    assert btf_member_at_offset(table, _task(table), -1) is None


def test_func_param_structs() -> None:
    assert btf_func_param_structs(_table(), "do_it") == ("task", None, "task")


def test_func_param_structs_missing_name() -> None:
    assert btf_func_param_structs(_table(), "nope") is None


def test_pointee_struct_through_typedef_and_const() -> None:
    table = _table()
    assert btf_pointee_struct(table, PTR_TASK) == "task"
    assert btf_pointee_struct(table, PTR_TYPEDEF) == "task"
    assert btf_pointee_struct(table, PTR_CONST_TASK) == "task"
    assert btf_pointee_struct(table, PTR_TO_TASK_TYPEDEF) == "task"


def test_pointee_struct_none_for_a_non_pointer() -> None:
    table = _table()
    assert btf_pointee_struct(table, INT) is None
    assert btf_pointee_struct(table, TASK) is None
