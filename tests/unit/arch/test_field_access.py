"""The symbolic-base vocabulary of the leg-B field accesses and the current-task lookup."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from pakunoda.arch.data_refs import DataRefKind
from pakunoda.arch.field_access import (
    BaseKind,
    FieldAccess,
    SymbolicBase,
    current_task_addresses,
)

_VA = 0xFFFF_FFFF_8100_0000


class TestSymbolicBase:
    def test_constructors(self) -> None:
        assert SymbolicBase.arg(2) == SymbolicBase(BaseKind.ARG, index=2)
        assert SymbolicBase.current().kind is BaseKind.CURRENT
        assert SymbolicBase.static("init_task") == SymbolicBase(BaseKind.STATIC, name="init_task")

    def test_deref_records_parent(self) -> None:
        base = SymbolicBase.deref(SymbolicBase.arg(0), 0x8A8)
        assert (base.kind, base.parent, base.parent_disp) == (
            BaseKind.DEREF,
            SymbolicBase.arg(0),
            0x8A8,
        )
        assert SymbolicBase.deref(SymbolicBase.current(), 8).parent == SymbolicBase.current()

    @pytest.mark.parametrize(
        "parent",
        [
            SymbolicBase.arg(0).shifted(8),
            SymbolicBase.static("init_task"),
            SymbolicBase.deref(SymbolicBase.arg(0), 8),
        ],
        ids=["shifted", "static", "deref"],
    )
    def test_deref_refuses(self, parent: SymbolicBase) -> None:
        with pytest.raises(ValueError, match="cannot dereference"):
            SymbolicBase.deref(parent, 0)

    def test_shifted_accumulates_and_leaves_original(self) -> None:
        base = SymbolicBase.arg(1)
        assert base.shifted(0x10).shifted(-0x18).delta == -8
        assert base.delta == 0

    def test_keys(self) -> None:
        assert SymbolicBase.arg(0).key == "arg0"
        assert SymbolicBase.current().key == "current"
        assert SymbolicBase.static("init_task").key == "static(init_task)"
        assert SymbolicBase.deref(SymbolicBase.arg(0), 0x8A8).key == "deref(arg0+0x8a8)"
        assert SymbolicBase.deref(SymbolicBase.current(), 0x8A8).key == "deref(current+0x8a8)"

    def test_key_ignores_delta_describe_shows_it(self) -> None:
        base = SymbolicBase.arg(1).shifted(-8)
        assert base.key == "arg1"
        assert base.describe() == "arg1-0x8"
        assert SymbolicBase.arg(1).shifted(0x20).describe() == "arg1+0x20"
        assert SymbolicBase.arg(1).describe() == "arg1"


class TestFieldAccess:
    def test_offset_adds_delta(self) -> None:
        base = SymbolicBase.arg(0).shifted(0x10)
        access = FieldAccess(_VA, base, 0x8, 8, DataRefKind.LOAD, "rax")
        assert access.offset == 0x18

    def test_address_of_without_width_is_valid(self) -> None:
        access = FieldAccess(_VA, SymbolicBase.arg(0), 0x20, None, DataRefKind.ADDRESS_OF, "rax")
        assert access.offset == 0x20

    def test_rejects_other_kinds(self) -> None:
        for kind in (DataRefKind.IMMEDIATE_ADDRESS,):
            with pytest.raises(ValueError, match="load, store or address-of"):
                FieldAccess(_VA, SymbolicBase.arg(0), 0, 8, kind, None)

    def test_rejects_width_on_address_of(self) -> None:
        with pytest.raises(ValueError, match="no width"):
            FieldAccess(_VA, SymbolicBase.arg(0), 0, 8, DataRefKind.ADDRESS_OF, "rax")

    def test_frozen_and_hashable(self) -> None:
        access = FieldAccess(_VA, SymbolicBase.arg(0), 0, 4, DataRefKind.STORE, None)
        twin = FieldAccess(_VA, SymbolicBase.arg(0), 0, 4, DataRefKind.STORE, None)
        assert hash(access) == hash(twin)


@dataclass
class _FakeArch:
    current_task_symbols: tuple[str, ...]


class TestCurrentTaskAddresses:
    def test_both_names_present(self) -> None:
        arch = _FakeArch(("current_task", "pcpu_hot"))
        found = current_task_addresses(arch, {"current_task": 0x10, "pcpu_hot": 0x20})  # type: ignore[arg-type]
        assert found == frozenset({0x10, 0x20})

    def test_one_name_present(self) -> None:
        arch = _FakeArch(("current_task", "pcpu_hot"))
        assert current_task_addresses(arch, {"pcpu_hot": 0x20, "other": 1}) == frozenset({0x20})  # type: ignore[arg-type]

    def test_no_name_present(self) -> None:
        arch = _FakeArch(("current_task", "pcpu_hot"))
        assert current_task_addresses(arch, {"other": 1}) == frozenset()  # type: ignore[arg-type]

    def test_architecture_without_symbols(self) -> None:
        assert current_task_addresses(_FakeArch(()), {"pcpu_hot": 1}) == frozenset()  # type: ignore[arg-type]
