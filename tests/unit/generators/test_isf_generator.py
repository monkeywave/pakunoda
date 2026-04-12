"""Tests for ISF generator."""

from __future__ import annotations

import struct

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.parsers.btf.parser import BTFParser


def _make_btf_blob(types_data: bytes, strings_data: bytes) -> bytes:
    hdr_len = 24
    header = struct.pack(
        "<HBBI IIII", 0xEB9F, 1, 0, hdr_len,
        0, len(types_data), len(types_data), len(strings_data),
    )
    return header + types_data + strings_data


def _make_btf_type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    info = (vlen & 0xFFFF) | ((kind & 0x1F) << 24) | ((kflag & 1) << 31)
    return struct.pack("<III", name_off, info, size_or_type)


class TestISFGenerator:
    def test_basic_generation(self) -> None:
        """Generate ISF from a minimal BTF with one struct."""
        strings = b"\x00task_struct\x00pid\x00int\x00"
        # type 1: INT "int"
        type_data = _make_btf_type(16, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "task_struct" with 1 member
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 13, 1, 0)  # "pid", type=int, offset=0

        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        arch = X86_64Arch()
        gen = ISFGenerator(table, arch)
        store = gen.generate()

        assert "task_struct" in store.user_types
        assert "int" in store.base_types
        assert "pointer" in store.base_types
        assert store.base_types["pointer"]["size"] == 8

    def test_isf_dict_structure(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        isf = store.to_isf_dict()
        assert isf["metadata"]["format"] == "6.2.0"
        assert "base_types" in isf
        assert "user_types" in isf
        assert "enums" in isf
        assert "symbols" in isf

    def test_symbol_types_not_void(self) -> None:
        """Symbols should use known_symbols types, not void."""
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        symbols = {"init_task": 0xFFFF0000, "modules": 0xFFFF1000}
        gen = ISFGenerator(table, X86_64Arch(), symbols=symbols)
        store = gen.generate()
        assert store.symbols["init_task"]["type"]["kind"] == "struct"
        assert store.symbols["init_task"]["type"]["name"] == "task_struct"

    def test_banner_constant_data(self) -> None:
        """linux_banner should have base64 constant_data."""
        import base64
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        banner = b"Linux version 6.1.0"
        symbols = {"linux_banner": 0xFFFF0000}
        gen = ISFGenerator(table, X86_64Arch(), symbols=symbols, banner_bytes=banner)
        store = gen.generate()
        cd = store.symbols["linux_banner"]["constant_data"]
        decoded = base64.b64decode(cd)
        assert decoded == banner + b"\n\x00"

    def test_endianness_in_base_types(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        assert store.base_types["int"]["endian"] == "little"

    def test_validation(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        isf = store.to_isf_dict()
        result = validate_isf(isf)
        assert result.is_valid
        assert "pointer" in isf["base_types"]
