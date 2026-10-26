"""Tests for publishing module-resident /proc/net objects and their named handlers.

The fixture is a synthetic ``modules`` ring holding "ipv6" and "nf_tables",
described by BTF in either the pre-6.4 ``core_layout`` or the 6.4+ ``mem[]``
shape, with a module kallsyms table (symtab/strtab/typetab) per module. Memory
is page-granular: a read touching an unwritten page fails, as on a real image.
"""

from __future__ import annotations

import dataclasses
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.module_symbols import (
    SYMBOL_WIDTH_REFUSAL,
    ModuleRegion,
    ModuleSymbolReader,
    _Reads,
    owning_module,
    read_loaded_modules,
    read_module_text_symbols,
    resolve_module_resident,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

_PAGE = 0x1000
_NAME_LEN = 56
_CORE_OFF, _INIT_OFF, _MEM_OFF, _KALLSYMS_OFF = 0x100, 0x120, 0x100, 0x200
_TEXT_SIZE, _CORE_SIZE = 0x8000, 0x20000
_HANDLERS = {"start": 0x200, "stop": 0x300, "next": 0x400, "show": 0x100}
_ELF_FUNC_INFO = 0x02  # STB_LOCAL | STT_FUNC: an st_info that is NOT an nm char


@dataclass(frozen=True)
class _Shape:
    """Everything that differs between the variants under test."""

    arch: ArchDefinition
    mem_array: bool = True
    typetab: bool = True
    kallsyms_pointer: bool = True

    @property
    def ptr(self) -> int:
        return self.arch.pointer_size

    @property
    def head(self) -> int:
        return 0xFFFF_FFFF_8200_0000 if self.ptr == 8 else 0xC180_0000

    def module_base(self, index: int) -> int:
        return (0xFFFF_FFFF_C000_0000 if self.ptr == 8 else 0xF800_0000) + index * 0x10_0000


_X64 = _Shape(X86_64Arch())


# --- BTF -------------------------------------------------------------------


def _btf(shape: _Shape) -> BTFTypeTable:
    p = shape.ptr
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=1, kind=BTFKind.INT, name="unsigned int", size=4, bits=32),
        BTFType(id=2, kind=BTFKind.INT, name="char", size=1, bits=8),
        BTFType(id=3, kind=BTFKind.ARRAY, name="", elem_type=2, nelems=_NAME_LEN),
        BTFType(
            id=4,
            kind=BTFKind.STRUCT,
            name="list_head",
            size=2 * p,
            members=[BTFMember("next", 5, 0), BTFMember("prev", 5, p * 8)],
        ),
        BTFType(id=5, kind=BTFKind.PTR, name="", type_id=0),
        BTFType(
            id=6,
            kind=BTFKind.STRUCT,
            name="module_layout",
            size=4 * p,
            members=[
                BTFMember("base", 5, 0),
                BTFMember("size", 1, p * 8),
                BTFMember("text_size", 1, (p + 4) * 8),
            ],
        ),
        BTFType(
            id=7,
            kind=BTFKind.STRUCT,
            name="module_memory",
            size=4 * p,
            members=[BTFMember("base", 5, 0), BTFMember("size", 1, p * 8)],
        ),
        BTFType(id=8, kind=BTFKind.ARRAY, name="", elem_type=7, nelems=7),
        _mod_kallsyms(shape),
        BTFType(id=10, kind=BTFKind.PTR, name="", type_id=9),
        BTFType(
            id=11,
            kind=BTFKind.STRUCT,
            name="module",
            size=0x400,
            members=[
                BTFMember("state", 1, 0),
                BTFMember("list", 4, p * 8),
                BTFMember("name", 3, 3 * p * 8),
                *_layout_members(shape),
                *_kallsyms_members(shape),
            ],
        ),
    ]
    return BTFTypeTable(types)


def _kallsyms_fields(shape: _Shape) -> list[BTFMember]:
    p = shape.ptr
    fields = [
        BTFMember("symtab", 5, 0),
        BTFMember("num_symtab", 1, p * 8),
        BTFMember("strtab", 5, 2 * p * 8),
    ]
    return fields + ([BTFMember("typetab", 5, 3 * p * 8)] if shape.typetab else [])


def _mod_kallsyms(shape: _Shape) -> BTFType:
    return BTFType(
        id=9,
        kind=BTFKind.STRUCT,
        name="mod_kallsyms",
        size=4 * shape.ptr,
        members=_kallsyms_fields(shape),
    )


def _layout_members(shape: _Shape) -> list[BTFMember]:
    if shape.mem_array:
        return [BTFMember("mem", 8, _MEM_OFF * 8)]
    return [BTFMember("core_layout", 6, _CORE_OFF * 8), BTFMember("init_layout", 6, _INIT_OFF * 8)]


def _kallsyms_members(shape: _Shape) -> list[BTFMember]:
    if shape.kallsyms_pointer:
        return [BTFMember("kallsyms", 10, _KALLSYMS_OFF * 8)]
    return [
        BTFMember(m.name, m.type_id, m.bit_offset + _KALLSYMS_OFF * 8)
        for m in _kallsyms_fields(shape)
    ]


# --- Memory ----------------------------------------------------------------


@dataclass
class _Memory:
    shape: _Shape
    pages: dict[int, bytearray] = field(default_factory=dict)

    def write(self, va: int, data: bytes) -> None:
        for i, byte in enumerate(data):
            page = self.pages.setdefault((va + i) // _PAGE, bytearray(_PAGE))
            page[(va + i) % _PAGE] = byte

    def read(self, va: int, size: int) -> bytes | None:
        out = bytearray()
        for addr in range(va, va + size):
            page = self.pages.get(addr // _PAGE)
            if page is None:
                return None
            out.append(page[addr % _PAGE])
        return bytes(out)

    def ptr(self, va: int) -> int | None:
        raw = self.read(va, self.shape.ptr)
        return None if raw is None else int(struct.unpack(self.shape.arch.pointer_format, raw)[0])

    def u32(self, va: int) -> int | None:
        raw = self.read(va, 4)
        return None if raw is None else int(struct.unpack("<I", raw)[0])

    def put_ptr(self, va: int, value: int) -> None:
        self.write(va, struct.pack(self.shape.arch.pointer_format, value))

    def put_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<I", value))


@dataclass(frozen=True)
class _Sym:
    name: str
    value: int
    type_char: str = "t"


def _module_va(shape: _Shape, index: int) -> int:
    return shape.module_base(index) + 0x10000


def _ipv6_symbols(base: int) -> list[_Sym]:
    return [
        *(_Sym(f"tcp6_seq_{n}", base + off) for n, off in _HANDLERS.items()),
        _Sym("tcp6_seq_afinfo", base + 0x16100, "d"),  # data: not text
        _Sym("ipv6_rcv.cold", base + 0x600, "T"),  # compiler suffix: kept
        _Sym("bad name", base + 0x700),  # not an identifier
        _Sym("outside_text", base + _TEXT_SIZE + 0x10),  # not in core text
        _Sym("dup_static", base + 0x800),
        _Sym("dup_static", base + 0x900),
    ]


def _store_regions(mem: _Memory, module: int, base: int) -> None:
    p = mem.shape.ptr
    if mem.shape.mem_array:
        layout = ((base, _TEXT_SIZE), (base + 0x10000, 0x10000), (base + _TEXT_SIZE, 0x8000))
        for i, (start, size) in enumerate(layout):
            mem.put_ptr(module + _MEM_OFF + i * 4 * p, start)
            mem.put_u32(module + _MEM_OFF + i * 4 * p + p, size)
        return
    mem.put_ptr(module + _CORE_OFF, base)
    mem.put_u32(module + _CORE_OFF + p, _CORE_SIZE)
    mem.put_u32(module + _CORE_OFF + p + 4, _TEXT_SIZE)


def _sym_bytes(shape: _Shape, sym: _Sym, name_off: int) -> bytes:
    info = _ELF_FUNC_INFO if shape.typetab else ord(sym.type_char)
    if shape.ptr == 8:
        return struct.pack("<IBBHQQ", name_off, info, 0, 1, sym.value, 0x10)
    return struct.pack("<IIIBBH", name_off, sym.value, 0x10, info, 0, 1)


def _store_kallsyms(mem: _Memory, module: int, base: int, syms: list[_Sym]) -> None:
    shape, p = mem.shape, mem.shape.ptr
    holder, symtab, strtab, typetab = (base + off for off in (0x11000, 0x12000, 0x14000, 0x15000))
    entries = [_Sym("", 0, "U"), *syms]
    names = b"\x00"
    for i, sym in enumerate(entries):
        name_off = 0 if not sym.name else len(names)
        names += sym.name.encode() + b"\x00" if sym.name else b""
        mem.write(symtab + i * (24 if p == 8 else 16), _sym_bytes(shape, sym, name_off))
    mem.write(strtab, names.ljust(_PAGE, b"\x00"))
    mem.write(typetab, b"".join(s.type_char.encode() for s in entries))
    if shape.kallsyms_pointer:
        mem.put_ptr(module + _KALLSYMS_OFF, holder)
    else:
        holder = module + _KALLSYMS_OFF
    mem.put_ptr(holder, symtab)
    mem.put_u32(holder + p, len(entries))
    mem.put_ptr(holder + 2 * p, strtab)
    if shape.typetab:
        mem.put_ptr(holder + 3 * p, typetab)


def _seq_ops_va(shape: _Shape) -> int:
    return shape.module_base(0) + 0x16000


def _afinfo_va(shape: _Shape) -> int:
    return shape.module_base(0) + 0x16100


def _memory(shape: _Shape = _X64) -> _Memory:
    mem = _Memory(shape)
    links = [shape.head, *(_module_va(shape, i) + shape.ptr for i in range(2))]
    for i, link in enumerate(links):
        mem.put_ptr(link, links[(i + 1) % len(links)])
        mem.put_ptr(link + shape.ptr, links[i - 1])
    for i, name in enumerate(("ipv6", "nf_tables")):
        base, module = shape.module_base(i), _module_va(shape, i)
        mem.write(module + 3 * shape.ptr, name.encode().ljust(_NAME_LEN, b"\x00"))
        _store_regions(mem, module, base)
        syms = _ipv6_symbols(base) if name == "ipv6" else [_Sym("nft_do_chain", base + 0x100)]
        _store_kallsyms(mem, module, base, syms)
    return mem


# --- Helpers ---------------------------------------------------------------


def _modules(mem: _Memory, btf: BTFTypeTable | None = None) -> tuple[ModuleRegion, ...] | str:
    return read_loaded_modules(
        mem.shape.head,
        btf_table=btf or _btf(mem.shape),
        read_ptr_at_va=mem.ptr,
        read_bytes_at_va=mem.read,
        read_u32_at_va=mem.u32,
        max_modules=16,
    )


def _text_symbols(mem: _Memory, module_va: int, max_symbols: int = 1000) -> dict[int, str] | str:
    return read_module_text_symbols(
        module_va,
        btf_table=_btf(mem.shape),
        arch=mem.shape.arch,
        read_ptr_at_va=mem.ptr,
        read_bytes_at_va=mem.read,
        read_u32_at_va=mem.u32,
        max_symbols=max_symbols,
    )


def _handler_vas(shape: _Shape) -> tuple[int, ...]:
    base = shape.module_base(0)
    return tuple(base + _HANDLERS[m] for m in ("start", "stop", "next", "show"))


def _resolve(
    mem: _Memory,
    *,
    resident: dict[str, int] | None = None,
    handlers: tuple[int, ...] | None = None,
    vmlinux_names: frozenset[str] = frozenset({"tcp4_seq_ops"}),
    vmlinux_starts: frozenset[int] | None = None,
    max_symbols: int = 1000,
) -> tuple[dict[str, int], dict[str, str], dict[str, dict[str, str]]]:
    shape = mem.shape
    modules = _modules(mem)
    assert not isinstance(modules, str)
    if resident is None:
        resident = {"tcp6_seq_ops": _seq_ops_va(shape), "tcp6_seq_afinfo": _afinfo_va(shape)}
    return resolve_module_resident(
        resident,
        seq_ops_handlers={"tcp6_seq_ops": handlers or _handler_vas(shape)},
        modules=modules,
        text_symbols_of=lambda m: _text_symbols(mem, m.module_va, max_symbols),
        vmlinux_names=vmlinux_names,
        vmlinux_symbol_starts=vmlinux_starts,
    )


_SHAPES = [
    pytest.param(_X64, id="x86_64-mem[]-6.4+"),
    pytest.param(_Shape(X86_64Arch(), mem_array=False), id="x86_64-core_layout-pre6.4"),
    pytest.param(_Shape(X86_32Arch()), id="i386-mem[]"),
    pytest.param(_Shape(X86_32Arch(), mem_array=False), id="i386-core_layout"),
]


# --- read_loaded_modules / owning_module -----------------------------------


class TestReadLoadedModules:
    @pytest.mark.parametrize("shape", _SHAPES)
    def test_reads_names_and_regions(self, shape: _Shape) -> None:
        modules = _modules(_memory(shape))
        assert not isinstance(modules, str)
        assert [m.name for m in modules] == ["ipv6", "nf_tables"]
        base = shape.module_base(0)
        assert modules[0].module_va == _module_va(shape, 0)
        assert modules[0].text == ((base, _TEXT_SIZE),)
        assert modules[0].contains(_seq_ops_va(shape))
        assert modules[0].text_contains(base + 0x100)
        assert not modules[0].text_contains(_seq_ops_va(shape))

    def test_cycle_is_refused(self) -> None:
        mem = _memory()
        second = _module_va(_X64, 1) + 8
        mem.put_ptr(second, _module_va(_X64, 0) + 8)  # nf_tables.next -> ipv6, never the head
        assert "cycle" in str(_modules(mem))

    def test_null_link_is_refused(self) -> None:
        mem = _memory()
        mem.put_ptr(_module_va(_X64, 0) + 8, 0)
        assert "could not be read" in str(_modules(mem))

    def test_too_many_modules_is_refused(self) -> None:
        mem = _memory()
        result = read_loaded_modules(
            _X64.head,
            btf_table=_btf(_X64),
            read_ptr_at_va=mem.ptr,
            read_bytes_at_va=mem.read,
            read_u32_at_va=mem.u32,
            max_modules=1,
        )
        assert "more than 1" in str(result)

    def test_unreadable_name_is_refused(self) -> None:
        mem = _memory()
        mem.write(_module_va(_X64, 1) + 24, b"\xff" * _NAME_LEN)
        assert "module name" in str(_modules(mem))

    def test_btf_without_module_is_refused(self) -> None:
        btf = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="")])
        assert "cannot be read" in str(_modules(_memory(), btf))

    def test_owning_module(self) -> None:
        modules = _modules(_memory())
        assert not isinstance(modules, str)
        assert owning_module(_X64.module_base(1) + 0x100, modules) is modules[1]
        assert owning_module(_X64.head, modules) is None


# --- read_module_text_symbols ----------------------------------------------


class TestReadModuleTextSymbols:
    @pytest.mark.parametrize("shape", _SHAPES)
    def test_text_symbols_only(self, shape: _Shape) -> None:
        base = shape.module_base(0)
        table = _text_symbols(_memory(shape), _module_va(shape, 0))
        assert table == {
            **{base + off: f"tcp6_seq_{n}" for n, off in _HANDLERS.items()},
            base + 0x600: "ipv6_rcv.cold",
            base + 0x800: "dup_static",
            base + 0x900: "dup_static",
        }

    def test_pre_5_2_uses_st_info_type_char(self) -> None:
        shape = _Shape(X86_64Arch(), typetab=False)
        table = _text_symbols(_memory(shape), _module_va(shape, 0))
        assert isinstance(table, dict)
        assert table[shape.module_base(0) + _HANDLERS["show"]] == "tcp6_seq_show"
        assert "tcp6_seq_afinfo" not in table.values()

    def test_pre_4_5_direct_fields(self) -> None:
        shape = _Shape(X86_64Arch(), kallsyms_pointer=False, typetab=False)
        table = _text_symbols(_memory(shape), _module_va(shape, 0))
        assert isinstance(table, dict) and "tcp6_seq_start" in table.values()

    def test_absurd_num_symtab_is_refused(self) -> None:
        mem = _memory()
        holder = _X64.module_base(0) + 0x11000
        mem.put_u32(holder + 8, 0x7FFF_FFFF)
        assert "num_symtab" in str(_text_symbols(mem, _module_va(_X64, 0)))

    def test_null_kallsyms_pointer_is_refused(self) -> None:
        mem = _memory()
        mem.put_ptr(_module_va(_X64, 0) + _KALLSYMS_OFF, 0)
        assert "kallsyms pointer" in str(_text_symbols(mem, _module_va(_X64, 0)))

    def test_unreadable_symtab_is_refused(self) -> None:
        mem = _memory()
        mem.put_ptr(_X64.module_base(0) + 0x11000, 0xFFFF_FFFF_D000_0000)
        assert "symtab entry 0" in str(_text_symbols(mem, _module_va(_X64, 0)))


class _OddPointerArch(X86_64Arch):
    """x86_64 in every respect but a pointer width no ELF symbol layout has."""

    def __init__(self, pointer_size: int) -> None:
        super().__init__()
        self._pointer_size = pointer_size

    @property
    def pointer_size(self) -> int:
        return self._pointer_size


class TestSymbolWidth:
    @pytest.mark.parametrize("pointer_size", [2, 16])
    def test_a_width_other_than_4_or_8_is_refused(self, pointer_size: int) -> None:
        mem = _memory()
        module_va = _module_va(_X64, 0)
        table = read_module_text_symbols(
            module_va,
            btf_table=_btf(_X64),
            arch=_OddPointerArch(pointer_size),
            read_ptr_at_va=mem.ptr,
            read_bytes_at_va=mem.read,
            read_u32_at_va=mem.u32,
            max_symbols=1000,
        )
        assert table == SYMBOL_WIDTH_REFUSAL.format(va=module_va, pointer_size=pointer_size)
        assert f"{pointer_size}-byte pointer" in str(table)


class TestWantedAndReader:
    """E2/R4: names only for wanted addresses; BTF resolved once per reader."""

    def test_wanted_limits_the_table_and_the_name_reads(self) -> None:
        mem = _memory()
        show = _X64.module_base(0) + _HANDLERS["show"]
        reads: list[int] = []

        def read(va: int, size: int) -> bytes | None:
            reads.append(size)
            return mem.read(va, size)

        table = read_module_text_symbols(
            _module_va(_X64, 0),
            btf_table=_btf(_X64),
            arch=_X64.arch,
            read_ptr_at_va=mem.ptr,
            read_bytes_at_va=read,
            read_u32_at_va=mem.u32,
            wanted=frozenset({show}),
        )
        assert table == {show: "tcp6_seq_show"}
        assert reads.count(512) == 1  # one name read: the wanted one

    def test_a_reader_answers_like_the_functions(self) -> None:
        mem = _memory()
        reader = ModuleSymbolReader.for_btf(_btf(_X64), _Reads(mem.ptr, mem.read, mem.u32))
        assert reader.loaded_modules(_X64.head, max_modules=16) == _modules(mem)
        module_va = _module_va(_X64, 0)
        assert reader.text_symbols(module_va, _X64.arch) == _text_symbols(mem, module_va)

    def test_a_reader_given_a_region_reuses_its_text(self) -> None:
        mem = _memory()
        reader = ModuleSymbolReader.for_btf(_btf(_X64), _Reads(mem.ptr, mem.read, mem.u32))
        modules = reader.loaded_modules(_X64.head, max_modules=16)
        assert not isinstance(modules, str)
        module = modules[0]
        assert reader.text_symbols(module, _X64.arch) == _text_symbols(mem, module.module_va)
        textless = dataclasses.replace(module, text=())
        assert reader.text_symbols(textless, _X64.arch) == {}  # its text, not memory's

    def test_a_reader_without_module_btf_refuses_both(self) -> None:
        empty = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
        reader = ModuleSymbolReader.for_btf(
            empty, _Reads(lambda _v: None, lambda _v, _n: None, lambda _v: None)
        )
        assert isinstance(reader.loaded_modules(0x1000), str)
        assert isinstance(reader.text_symbols(0x1000, _X64.arch), str)


# --- resolve_module_resident -----------------------------------------------


class TestResolveModuleResident:
    @pytest.mark.parametrize("shape", _SHAPES)
    def test_full_publish(self, shape: _Shape) -> None:
        publish, refused, provenance = _resolve(_memory(shape))
        base = shape.module_base(0)
        assert refused == {}
        assert publish == {
            "tcp6_seq_ops": _seq_ops_va(shape),
            "tcp6_seq_afinfo": _afinfo_va(shape),
            **{f"tcp6_seq_{n}": base + off for n, off in _HANDLERS.items()},
        }
        assert provenance["tcp6_seq_show"] == {
            "module": "ipv6",
            "runtime_va": hex(base + _HANDLERS["show"]),
        }

    def test_unnamed_handler_refuses_the_seq_ops(self) -> None:
        handlers = (*_handler_vas(_X64)[:3], _X64.module_base(0) + 0x180)
        publish, refused, _ = _resolve(_memory(), handlers=handlers)
        assert "hook" in refused["tcp6_seq_ops"]
        assert set(publish) == {"tcp6_seq_afinfo"}

    def test_object_colliding_with_vmlinux_is_refused(self) -> None:
        publish, refused, _ = _resolve(_memory(), vmlinux_names=frozenset({"tcp6_seq_afinfo"}))
        assert "already a vmlinux symbol" in refused["tcp6_seq_afinfo"]
        assert "tcp6_seq_afinfo" not in publish and "tcp6_seq_ops" in publish

    def test_handler_colliding_with_vmlinux_refuses_the_seq_ops(self) -> None:
        publish, refused, _ = _resolve(_memory(), vmlinux_names=frozenset({"tcp6_seq_start"}))
        assert "collides with a vmlinux symbol" in refused["tcp6_seq_ops"]
        assert "tcp6_seq_start" not in publish

    def test_address_in_no_module_is_refused(self) -> None:
        publish, refused, _ = _resolve(_memory(), resident={"tcp6_seq_afinfo": _X64.head})
        assert publish == {} and "no loaded module" in refused["tcp6_seq_afinfo"]

    def test_absurd_num_symtab_refuses_the_seq_ops(self) -> None:
        publish, refused, _ = _resolve(_memory(), max_symbols=2)
        assert "num_symtab" in refused["tcp6_seq_ops"]
        assert set(publish) == {"tcp6_seq_afinfo"}

    def test_vmlinux_callbacks_are_left_to_vmlinux(self) -> None:
        vmlinux_fn = 0xFFFF_FFFF_8100_1000
        handlers = (vmlinux_fn, vmlinux_fn + 0x10, vmlinux_fn + 0x20, _handler_vas(_X64)[3])
        starts = frozenset({vmlinux_fn, vmlinux_fn + 0x10, vmlinux_fn + 0x20})
        publish, refused, _ = _resolve(_memory(), handlers=handlers, vmlinux_starts=starts)
        assert refused == {}
        assert {n for n in publish if n.startswith("tcp6_seq_")} == {
            "tcp6_seq_ops",
            "tcp6_seq_afinfo",
            "tcp6_seq_show",
        }

    def test_vmlinux_callback_not_a_symbol_start_is_refused(self) -> None:
        handlers = (0xFFFF_FFFF_8100_1004, *_handler_vas(_X64)[1:])
        _, refused, _ = _resolve(_memory(), handlers=handlers, vmlinux_starts=frozenset())
        assert "not a vmlinux symbol start" in refused["tcp6_seq_ops"]

    def test_null_callback_is_skipped(self) -> None:
        publish, refused, _ = _resolve(_memory(), handlers=(0, *_handler_vas(_X64)[1:]))
        assert refused == {} and "tcp6_seq_start" not in publish

    def test_duplicate_handler_name_is_refused(self) -> None:
        base = _X64.module_base(0)
        handlers = (base + 0x800, base + 0x900, *_handler_vas(_X64)[2:])
        _, refused, _ = _resolve(_memory(), handlers=handlers)
        assert "already names" in refused["tcp6_seq_ops"]
