"""Tests for TypeStore."""

from __future__ import annotations

from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    VOL3_PRODUCER_NAME,
    VOL3_PRODUCER_VERSION,
)
from pakunoda.core.type_store import TypeStore


class TestTypeStore:
    def test_empty_store(self) -> None:
        store = TypeStore()
        assert store.type_count == 0
        assert store.symbol_count == 0
        assert store.base_type_count == 0
        assert store.enum_count == 0

    def test_add_base_type(self) -> None:
        store = TypeStore()
        store.base_types["int"] = {
            "size": 4,
            "signed": True,
            "kind": "int",
            "endian": "little",
        }
        assert store.base_type_count == 1
        assert store.base_types["int"]["size"] == 4

    def test_add_user_type(self) -> None:
        store = TypeStore()
        store.user_types["task_struct"] = {
            "kind": "struct",
            "size": 9792,
            "fields": {
                "pid": {
                    "type": {"kind": "base", "name": "int"},
                    "offset": 1304,
                },
            },
        }
        assert store.type_count == 1
        assert store.user_types["task_struct"]["size"] == 9792

    def test_add_enum(self) -> None:
        store = TypeStore()
        store.enums["pid_type"] = {
            "size": 4,
            "base": "unsigned int",
            "constants": {"PIDTYPE_PID": 0, "PIDTYPE_TGID": 1},
        }
        assert store.enum_count == 1

    def test_add_symbol(self) -> None:
        store = TypeStore()
        store.symbols["init_task"] = {
            "address": 0xFFFFFFFF81C00000,
            "type": {"kind": "struct", "name": "task_struct"},
        }
        assert store.symbol_count == 1

    def test_to_isf_dict_structure(self) -> None:
        store = TypeStore()
        store.base_types["void"] = {
            "size": 0,
            "signed": False,
            "kind": "void",
            "endian": "little",
        }
        isf = store.to_isf_dict()
        assert "metadata" in isf
        assert "base_types" in isf
        assert "user_types" in isf
        assert "enums" in isf
        assert "symbols" in isf
        assert isf["metadata"]["format"] == "6.2.0"
        # `dwarf2json`, not `pakunoda`: several Volatility plugins refuse to
        # run against any other producer name (see `VOL3_PRODUCER_NAME`), so
        # the outer slot carries a compatibility identity and Pakunoda's own
        # name is nested beneath it.
        assert isf["metadata"]["producer"]["name"] == VOL3_PRODUCER_NAME
        assert isf["metadata"]["producer"]["version"] == VOL3_PRODUCER_VERSION
        assert isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]["name"] == (
            "pakunoda"
        )

    def test_to_isf_dict_preserves_data(self) -> None:
        store = TypeStore()
        store.base_types["int"] = {"size": 4, "signed": True, "kind": "int", "endian": "little"}
        store.symbols["init_task"] = {"address": 42, "type": {"kind": "base", "name": "void"}}
        isf = store.to_isf_dict()
        assert isf["base_types"]["int"]["size"] == 4
        assert isf["symbols"]["init_task"]["address"] == 42

    def test_metadata_merge(self) -> None:
        store = TypeStore()
        store.metadata["linux"] = {
            "symbols": [{"kind": "system-map", "name": "test"}],
        }
        isf = store.to_isf_dict()
        assert "linux" in isf["metadata"]
        assert isf["metadata"]["format"] == "6.2.0"
