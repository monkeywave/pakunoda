"""`ISFGenerator`'s synthetic symbol aliases, and the evidence gating each one.

Linux 6.17 replaced ``static struct tk_data tk_core`` with
``static struct tk_data timekeeper_data[TIMEKEEPERS_MAX]`` plus
``#define tk_core (timekeeper_data[TIMEKEEPER_CORE])`` (commit
``22c62b9a84b8``), so `tk_core` is absent from kallsyms and from BTF by
construction. Volatility's ``_get_boottime_raw`` tests
``has_symbol("tk_core")`` first and raises ``Unsupported`` when it is missing,
which kills `linux.boottime.Boottime` on a profile that already carries every
fact the answer needs.

These tests pin both halves of the design: the alias is emitted when the dump
proves it, and it is *declined* when any single part of that proof is absent.
The declines are the point -- an alias mechanism with no evidence gate is a
rename table, which is what this refuses to be.
"""

from __future__ import annotations

import struct
from typing import Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.type_store import TypeStore
from pakunoda.generators.isf_generator import (
    ISFGenerator,
    SymbolAlias,
    _is_usable_int,
)
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable

#: The real 7.0 profile's numbers (`ubuntu_26_lemon_x86_64_2.json`), so the
#: arithmetic these tests check is arithmetic that has to hold on a real dump.
TIMEKEEPER_DATA_ADDR = 0xFFFF_FFFF_8450_1700
TK_DATA_SIZE = 576


def _make_btf_blob(types_data: bytes, strings_data: bytes) -> bytes:
    header = struct.pack(
        "<HBBI IIII",
        0xEB9F,
        1,
        0,
        24,
        0,
        len(types_data),
        len(types_data),
        len(strings_data),
    )
    return header + types_data + strings_data


class _Builder:
    """The three BTF shapes this file needs: an ``int``, a struct, an enum."""

    def __init__(self) -> None:
        self._strings = bytearray(b"\x00")
        self._offsets: dict[str, int] = {"": 0}
        self._types = b""
        self._last_id = 0

    def _off(self, name: str) -> int:
        if name not in self._offsets:
            self._offsets[name] = len(self._strings)
            self._strings += name.encode() + b"\x00"
        return self._offsets[name]

    def _raw(self, name: str, kind: int, vlen: int, size_or_type: int) -> bytes:
        info = (vlen & 0xFFFF) | ((kind & 0x1F) << 24)
        return struct.pack("<III", self._off(name), info, size_or_type)

    def _append(self, raw: bytes) -> int:
        self._types += raw
        self._last_id += 1
        return self._last_id

    def int_(self, name: str = "int", size: int = 4) -> int:
        return self._append(
            self._raw(name, 1, 0, size) + struct.pack("<I", (0x01 << 24) | (size * 8))
        )

    def struct_(self, name: str, members: list[str], size: int) -> int:
        raw = self._raw(name, 4, len(members), size)
        for index, member in enumerate(members):
            raw += struct.pack("<III", self._off(member), 1, index * 64)
        return self._append(raw)

    def enum_(self, name: str, constants: dict[str, int]) -> int:
        raw = self._raw(name, 6, len(constants), 4)
        for key, value in constants.items():
            raw += struct.pack("<Ii", self._off(key), value)
        return self._append(raw)

    def build(self) -> BTFTypeTable:
        return BTFParser().parse(_make_btf_blob(self._types, bytes(self._strings)))


def _timekeeper_table(core_index: int = 0) -> BTFTypeTable:
    """BTF as a 6.17+ kernel carries it: the array's type and the index enum."""
    builder = _Builder()
    builder.int_()
    builder.struct_("tk_data", ["seq", "timekeeper"], TK_DATA_SIZE)
    builder.enum_(
        "timekeeper_ids",
        {
            "TIMEKEEPER_CORE": core_index,
            "TIMEKEEPER_AUX_FIRST": core_index + 1,
            "TIMEKEEPER_AUX_LAST": core_index + 8,
            "TIMEKEEPERS_MAX": core_index + 9,
        },
    )
    return builder.build()


def _generate(core_index: int = 0, **symbols: int) -> TypeStore:
    return _generator(core_index, **symbols).generate()


def _generator(core_index: int = 0, **symbols: int) -> ISFGenerator:
    return ISFGenerator(
        _timekeeper_table(core_index),
        X86_64Arch(),
        symbols=dict(symbols) or None,
        kernel_release="7.0.0-8-generic",
    )


def _store(**overrides: Any) -> TypeStore:
    """A store carrying the full proof, minus whatever a test removes."""
    store = TypeStore()
    store.symbols["timekeeper_data"] = {
        "address": TIMEKEEPER_DATA_ADDR,
        "type": {"kind": "base", "name": "void"},
    }
    store.user_types["tk_data"] = {"kind": "struct", "size": TK_DATA_SIZE, "fields": {}}
    store.enums["timekeeper_ids"] = {
        "size": 4,
        "base": "unsigned int",
        "constants": {"TIMEKEEPER_CORE": 0, "TIMEKEEPERS_MAX": 9},
    }
    for key, value in overrides.items():
        section = getattr(store, key)
        section.clear()
        section.update(value)
    return store


class TestTheAliasIsEmittedWhenProved:
    def test_the_symbol_appears(self) -> None:
        store = _generate(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        assert "tk_core" in store.symbols

    def test_the_address_is_the_array_element_the_macro_names(self) -> None:
        store = _generate(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        assert store.symbols["tk_core"]["address"] == TIMEKEEPER_DATA_ADDR

    def test_the_type_is_the_array_element_type(self) -> None:
        store = _generate(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        assert store.symbols["tk_core"]["type"] == {"kind": "struct", "name": "tk_data"}

    def test_the_source_symbol_is_untouched(self) -> None:
        """An alias adds a name; it never moves or rewrites the one it reads."""
        store = _generate(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        assert store.symbols["timekeeper_data"]["address"] == TIMEKEEPER_DATA_ADDR

    def test_the_index_is_read_from_the_enum_not_assumed(self) -> None:
        """The whole reason the enum is a gate: the constant can be non-zero.

        `TIMEKEEPER_CORE` is an ordinary enumerator in a list the kernel is
        free to reorder, so a hardcoded ``0`` would silently produce a wrong
        address rather than a decline.
        """
        store = _generate(3, timekeeper_data=TIMEKEEPER_DATA_ADDR)
        assert store.symbols["tk_core"]["address"] == TIMEKEEPER_DATA_ADDR + 3 * TK_DATA_SIZE


class TestTheAliasIsDeclinedWithoutProof:
    """Each gate removed on its own, so no decline can hide behind another."""

    def test_no_source_symbol(self) -> None:
        """No `timekeeper_data` means no address to alias -- e.g. a 6.16 kernel."""
        assert ISFGenerator._prove_tk_core_alias(_store(symbols={})) is None

    def test_no_index_enum(self) -> None:
        assert ISFGenerator._prove_tk_core_alias(_store(enums={})) is None

    def test_the_enum_exists_but_lacks_the_constant(self) -> None:
        store = _store()
        store.enums["timekeeper_ids"]["constants"] = {"TIMEKEEPERS_MAX": 1}
        assert ISFGenerator._prove_tk_core_alias(store) is None

    def test_no_element_type(self) -> None:
        assert ISFGenerator._prove_tk_core_alias(_store(user_types={})) is None

    def test_the_element_type_carries_no_usable_size(self) -> None:
        """A size-0 tombstone is a name, not a stride."""
        store = _store()
        store.user_types["tk_data"]["size"] = 0
        assert ISFGenerator._prove_tk_core_alias(store) is None

    def test_a_kernel_that_still_spells_the_symbol_itself(self) -> None:
        """Pre-6.17 `tk_core` is a real variable; the emitter must not touch it."""
        store = _store()
        store.symbols["tk_core"] = {"address": 0xDEAD, "type": {"kind": "base"}}
        assert ISFGenerator._prove_tk_core_alias(store) is None

    def test_an_existing_symbol_survives_the_pass(self) -> None:
        store = _store()
        store.symbols["tk_core"] = {"address": 0xDEAD, "type": {"kind": "base"}}
        _generator()._emit_vol3_symbol_aliases(store)
        assert store.symbols["tk_core"]["address"] == 0xDEAD

    def test_a_decline_records_nothing(self) -> None:
        generator = _generator()
        generator._emit_vol3_symbol_aliases(_store(symbols={}))
        assert generator.symbol_aliases == ()


class TestTheEvidenceTravelsWithTheAlias:
    """An alias no reader can audit is a rename table by another name."""

    def test_the_run_records_what_it_proved(self) -> None:
        generator = _generator(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        generator.generate()
        assert [alias.alias for alias in generator.symbol_aliases] == ["tk_core"]

    def test_a_second_run_reports_that_run_and_not_the_union(self) -> None:
        """`generate` is callable twice; the record list must not accumulate.

        Each call builds a fresh `TypeStore` and re-proves the alias from it,
        so appending would hand the pipeline two identical records -- and both
        would reach ``PipelineResult.metadata``, which reads as two distinct
        claims about one name.
        """
        generator = _generator(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        generator.generate()
        generator.generate()
        assert [alias.alias for alias in generator.symbol_aliases] == ["tk_core"]

    def test_the_record_names_the_symbol_the_address_came_from(self) -> None:
        generator = _generator(timekeeper_data=TIMEKEEPER_DATA_ADDR)
        generator.generate()
        assert generator.symbol_aliases[0].source == "timekeeper_data"

    def test_the_justification_names_the_constant_and_its_value(self) -> None:
        generator = _generator(3, timekeeper_data=TIMEKEEPER_DATA_ADDR)
        generator.generate()
        justification = generator.symbol_aliases[0].justification
        assert "timekeeper_ids.TIMEKEEPER_CORE == 3" in justification
        assert "sizeof(tk_data) == 576" in justification

    def test_the_record_is_immutable(self) -> None:
        """A value object, so nothing downstream can edit the evidence."""
        alias = SymbolAlias("a", "b", "t", 1, "because")
        try:
            alias.address = 2  # type: ignore[misc]
        except AttributeError:
            return
        raise AssertionError("SymbolAlias must be frozen")

    def test_the_metadata_form_spells_the_address_as_hex(self) -> None:
        """Addresses are read by eye against System.map, which is hex."""
        record = SymbolAlias("tk_core", "timekeeper_data", "tk_data", 0x1000, "because")
        assert record.to_metadata() == {
            "alias": "tk_core",
            "source": "timekeeper_data",
            "address": "0x1000",
            "justification": "because",
        }


class TestTheUsableIntPredicate:
    """`_is_usable_int` is the only thing standing between JSON and arithmetic.

    The values it guards are read back out of `TypeStore` sections, which are
    plain JSON and so can hold anything. Two of its three rejections are
    invisible to line coverage because the whole function is one `return`, and
    both are the reason it exists rather than a bare `isinstance`.
    """

    def test_a_plain_positive_integer_is_usable(self) -> None:
        assert _is_usable_int(576)

    def test_zero_is_usable(self) -> None:
        """`TIMEKEEPER_CORE == 0` is the common case, not a missing value."""
        assert _is_usable_int(0)

    @pytest.mark.parametrize("value", [True, False])
    def test_a_bool_is_rejected_although_it_is_an_int(self, value: bool) -> None:
        """`bool` subclasses `int`, so a bare `isinstance` would let it through.

        A JSON ``true`` where an address belongs would multiply as ``1`` and
        produce a plausible-looking wrong answer instead of a decline.
        """
        assert not _is_usable_int(value)

    def test_a_negative_number_is_rejected(self) -> None:
        """An address or an array index below zero is not a fact about a dump."""
        assert not _is_usable_int(-1)

    @pytest.mark.parametrize("value", ["0x1000", None, 1.5, [1], {"a": 1}])
    def test_a_non_integer_is_rejected(self, value: object) -> None:
        assert not _is_usable_int(value)


class TestTheProofRefusesIntegerLookalikes:
    """The predicate's two hidden rejections, reached the way the emitter does.

    Both shapes are what a hand-edited or machine-mangled section can actually
    hold, and both would otherwise yield an address the dump never stated.
    """

    def test_a_boolean_source_address_declines(self) -> None:
        store = _store()
        store.symbols["timekeeper_data"]["address"] = True
        assert ISFGenerator._prove_tk_core_alias(store) is None

    def test_a_negative_index_constant_declines(self) -> None:
        store = _store()
        store.enums["timekeeper_ids"]["constants"]["TIMEKEEPER_CORE"] = -1
        assert ISFGenerator._prove_tk_core_alias(store) is None

    def test_a_boolean_source_address_emits_no_symbol(self) -> None:
        """A decline is silent: the end-to-end form must add no name at all."""
        store = _store()
        store.symbols["timekeeper_data"]["address"] = True
        _generator()._emit_vol3_symbol_aliases(store)
        assert "tk_core" not in store.symbols

    def test_a_negative_index_constant_emits_no_symbol(self) -> None:
        store = _store()
        store.enums["timekeeper_ids"]["constants"]["TIMEKEEPER_CORE"] = -1
        generator = _generator()
        generator._emit_vol3_symbol_aliases(store)
        assert "tk_core" not in store.symbols
        assert generator.symbol_aliases == ()
