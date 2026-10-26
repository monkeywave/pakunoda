"""Publish module-resident /proc/net objects, and the module handlers they point at.

When ipv6 (or af_packet, ...) is a loadable module, `/proc/net/tcp6`'s
``pde->data`` (`tcp6_seq_afinfo`) and ``pde->seq_ops`` (`tcp6_seq_ops`) live in
that module's memory; `recovery.proc_net` reports them in
`ProcNetObjects.module_resident`. Volatility 3 resolves every symbol as
``isf_address + aslr_shift``, so a module object can be published at its runtime
VA minus the KASLR shift -- valid for *this capture only*, because the module's
load address is a property of the capture, not of the kernel build.

Publishing a module seq_ops alone would do harm. `linux.malware.check_afinfo`
compares each callback against the ISF's symbol starts, so an unnamed module
handler (``tcp6_seq_show``) is reported as a hook. The handlers are therefore
named from the module's *own* kallsyms, which keep text symbols even with
``CONFIG_KALLSYMS_ALL=n`` (kernel/module/kallsyms.c ``is_core_symbol`` drops
only non-``SHF_EXECINSTR`` sections), and a seq_ops whose module callbacks
cannot all be named is refused rather than published.

Every offset comes from BTF: ``struct module`` (``list``, ``name``, the regions
as pre-6.4 ``core_layout``/``init_layout`` or 6.4+ ``mem[]``, and the
kallsyms as ``kallsyms -> mod_kallsyms`` or the pre-4.5 direct fields), and the
ELF symbol record width follows `ArchDefinition.pointer_size`. This module is
standalone: it returns runtime VAs; de-shifting and ISF emission are the
caller's.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

from pakunoda.init_task import btf_member_offset, btf_named_container
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery._reads import is_printable_token, read_c_string

if TYPE_CHECKING:
    from collections.abc import Callable, Container, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable

#: Default bounds. A distro kernel loads ~100-200 modules; ipv6 carries a few
#: thousand core symbols. The bounds only stop corrupt memory turning into an
#: unbounded walk.
DEFAULT_MAX_MODULES: int = 4096
DEFAULT_MAX_SYMBOLS: int = 200_000

#: Longest symbol name read from a module strtab (KSYM_NAME_LEN is 512 on 6.1+).
_MAX_SYMBOL_NAME_LEN: int = 512

#: A strtab offset beyond this is not a real module string table.
_MAX_STRTAB_OFFSET: int = 1 << 26

#: nm type characters of text symbols -- the only ones a handler can carry.
_TEXT_TYPES: frozenset[str] = frozenset("tT")

#: A C identifier, optionally with compiler suffixes (``.cold``, ``.isra.0``).
_SYMBOL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*")

#: ``enum mod_mem_type`` value of MOD_TEXT when BTF does not carry the enum.
_DEFAULT_MOD_TEXT_INDEX: int = 0

#: ELF symbol record layouts: (size, struct format of the fields read, field order).
#: Elf64_Sym = {u32 st_name; u8 st_info; u8 st_other; u16 st_shndx; u64 st_value; u64 st_size}
#: Elf32_Sym = {u32 st_name; u32 st_value; u32 st_size; u8 st_info; u8 st_other; u16 st_shndx}
_ELF64_SYM = (24, "IBBHQQ", ("name", "info", "other", "shndx", "value", "size"))
_ELF32_SYM = (16, "IIIBBH", ("name", "value", "size", "info", "other", "shndx"))
#: The layout for each pointer width the ELF ABI defines; any other width declines.
_ELF_SYM_BY_POINTER_SIZE = {8: _ELF64_SYM, 4: _ELF32_SYM}

LAYOUT_UNAVAILABLE_REFUSAL = (
    "BTF does not describe struct module.{list,name} with core_layout or mem[]; "
    "loaded modules cannot be read"
)
UNREADABLE_LINK_REFUSAL = "modules list: link at {va:#x} could not be read or is NULL"
RING_CYCLE_REFUSAL = "modules list: entry {va:#x} revisited before the head (cycle)"
TOO_MANY_MODULES_REFUSAL = "modules list: more than {limit} entries"
BAD_MODULE_NAME_REFUSAL = "modules list: entry {va:#x} has no readable module name"
KALLSYMS_LAYOUT_REFUSAL = (
    "BTF describes neither module.kallsyms -> mod_kallsyms.{symtab,num_symtab,strtab} "
    "nor the pre-4.5 module.{symtab,num_symtab,strtab}"
)
KALLSYMS_POINTER_REFUSAL = "module {va:#x}: kallsyms pointer could not be read or is NULL"
NUM_SYMTAB_REFUSAL = "module {va:#x}: num_symtab {count} is unreadable, zero or above {limit}"
TABLE_POINTER_REFUSAL = "module {va:#x}: symtab or strtab pointer is unreadable or NULL"
SYMTAB_READ_REFUSAL = "module {va:#x}: symtab entry {index} could not be read"
SYMBOL_WIDTH_REFUSAL = (
    "module {va:#x}: no ELF symbol layout for a {pointer_size}-byte pointer "
    "(only Elf32_Sym and Elf64_Sym exist)"
)
NO_OWNER_REFUSAL = "{va:#x} lies in no loaded module; nothing is published for it"
VMLINUX_COLLISION_REFUSAL = "{name} is already a vmlinux symbol; a module copy would shadow it"
MODULE_KALLSYMS_REFUSAL = (
    "{symbol}: callback {va:#x} in module {module} cannot be named ({reason}); "
    "publishing the seq_ops alone would make check_afinfo report it as a hook"
)
UNNAMED_HANDLER_REFUSAL = (
    "{symbol}: callback {va:#x} in module {module} is not a text symbol in that "
    "module's kallsyms; publishing the seq_ops alone would make check_afinfo "
    "report it as a hook"
)
HANDLER_COLLISION_REFUSAL = (
    "{symbol}: handler {name} collides with a vmlinux symbol; publishing the "
    "seq_ops without it would make check_afinfo report it as a hook"
)
HANDLER_CONFLICT_REFUSAL = (
    "{symbol}: handler {name} would be published at {va:#x} but already names {other:#x}"
)
VMLINUX_CALLBACK_REFUSAL = (
    "{symbol}: callback {va:#x} lies in no module and is not a vmlinux symbol start"
)


# --- Loaded modules ----------------------------------------------------------


@dataclass(frozen=True)
class ModuleRegion:
    """One loaded module: its name, struct VA, memory regions and text regions.

    Regions are ``(base, size)`` runtime VAs; `text` is the subset holding the
    module's core text (``core_layout.text_size`` or ``mem[MOD_TEXT]``).
    """

    name: str
    regions: tuple[tuple[int, int], ...]
    module_va: int = 0
    text: tuple[tuple[int, int], ...] = ()

    def contains(self, va: int) -> bool:
        """True when *va* lies in one of the module's regions."""
        return _in_regions(va, self.regions)

    def text_contains(self, va: int) -> bool:
        """True when *va* lies in the module's core text."""
        return _in_regions(va, self.text)


def _in_regions(va: int, regions: tuple[tuple[int, int], ...]) -> bool:
    return any(base <= va < base + size for base, size in regions)


@dataclass(frozen=True)
class _RegionSpec:
    """Offsets (from the module struct) of one region's base pointer and u32 size."""

    base: int
    size: int


@dataclass(frozen=True)
class _ModuleLayout:
    list_off: int
    next_off: int
    name_off: int
    name_len: int
    regions: tuple[_RegionSpec, ...]
    text: tuple[_RegionSpec, ...]


class ModuleReads(Protocol):
    """Memory accessors by runtime VA the module reads need; failures are None.

    `data_symbols._VaReader` satisfies it directly, as does `_Reads`.
    """

    def ptr(self, va: int, /) -> int | None:
        """The pointer at *va* (0 for NULL)."""

    def raw(self, va: int, length: int, /) -> bytes | None:
        """Up to *length* bytes at *va*."""

    def u32(self, va: int, /) -> int | None:
        """The unsigned 32-bit value at *va*."""


class WordReads(ModuleReads, Protocol):
    """`ModuleReads` plus a word read that never refuses a value.

    A separate protocol so `_Reads`, which bundles only the three injected
    accessors, still satisfies `ModuleReads`; `data_symbols._VaReader`
    satisfies both.
    """

    def word(self, va: int, /) -> int | None:
        """The unsigned pointer-sized word at *va* in the dump's byte order.

        Whatever its value -- ``~0UL`` or a flags word is returned as read,
        where `ptr` would refuse it as no kernel pointer. None only if
        unreadable.
        """


@dataclass(frozen=True)
class _Reads:
    """The caller's injected memory accessors, bundled for internal helpers."""

    ptr: Callable[[int], int | None]
    raw: Callable[[int, int], bytes | None]
    u32: Callable[[int], int | None]


def read_loaded_modules(
    modules_head_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
    read_u32_at_va: Callable[[int], int | None],
    max_modules: int = DEFAULT_MAX_MODULES,
) -> tuple[ModuleRegion, ...] | str:
    """Every module on the ``modules`` ring, or the refusal for the whole walk.

    The ring is refused as a unit on any unreadable link, cycle, overlong walk
    or unreadable name: a partial module set would turn "in no module" into a
    false statement.
    """
    reads = _Reads(read_ptr_at_va, read_bytes_at_va, read_u32_at_va)
    reader = ModuleSymbolReader.for_btf(btf_table, reads)
    return reader.loaded_modules(modules_head_va, max_modules=max_modules)


def _loaded_modules(
    modules_head_va: int,
    layout: _ModuleLayout,
    reads: ModuleReads,
    max_modules: int,
) -> tuple[ModuleRegion, ...] | str:
    nodes = _ring_nodes(modules_head_va, layout.next_off, reads.ptr, max_modules)
    if isinstance(nodes, str):
        return nodes
    modules = [_read_module(node - layout.list_off, layout, reads) for node in nodes]
    bad = next((m for m in modules if isinstance(m, str)), None)
    return bad if bad is not None else tuple(m for m in modules if not isinstance(m, str))


def owning_module(va: int, modules: tuple[ModuleRegion, ...]) -> ModuleRegion | None:
    """The module whose regions contain *va*, or None."""
    return next((m for m in modules if m.contains(va)), None)


def _ring_nodes(
    head: int,
    next_off: int,
    read_ptr: Callable[[int], int | None],
    limit: int,
) -> tuple[int, ...] | str:
    """The ring's list_head VAs after *head*, in order, or the refusal."""
    nodes: list[int] = []
    seen: set[int] = set()
    link = head
    while True:
        node = read_ptr(link + next_off)
        if not node:
            return UNREADABLE_LINK_REFUSAL.format(va=link)
        if node == head:
            return tuple(nodes)
        if node in seen:
            return RING_CYCLE_REFUSAL.format(va=node)
        if len(nodes) >= limit:
            return TOO_MANY_MODULES_REFUSAL.format(limit=limit)
        seen.add(node)
        nodes.append(node)
        link = node


def _read_module(module_va: int, layout: _ModuleLayout, reads: ModuleReads) -> ModuleRegion | str:
    """One module's name and regions, or the refusal.

    A text spec that is also a region spec (``mem[MOD_TEXT]``) is read once.
    """
    name = _read_module_name(module_va + layout.name_off, layout.name_len, reads.raw)
    if name is None:
        return BAD_MODULE_NAME_REFUSAL.format(va=module_va)
    read = {
        spec: _read_region(module_va, spec, reads)
        for spec in dict.fromkeys((*layout.regions, *layout.text))
    }
    return ModuleRegion(
        name=name,
        module_va=module_va,
        regions=tuple(r for spec in layout.regions if (r := read[spec]) is not None),
        text=tuple(r for spec in layout.text if (r := read[spec]) is not None),
    )


def _read_module_name(
    va: int,
    length: int,
    read_bytes: Callable[[int, int], bytes | None],
) -> str | None:
    return read_c_string(read_bytes, va, length, is_printable_token)


def _read_regions(
    module_va: int,
    specs: tuple[_RegionSpec, ...],
    reads: ModuleReads,
) -> tuple[tuple[int, int], ...]:
    """Every readable, non-empty ``(base, size)`` region named by *specs*."""
    regions = (_read_region(module_va, spec, reads) for spec in specs)
    return tuple(r for r in regions if r is not None)


def _read_region(module_va: int, spec: _RegionSpec, reads: ModuleReads) -> tuple[int, int] | None:
    """The ``(base, size)`` region *spec* names, or None when unreadable or empty."""
    base, size = reads.ptr(module_va + spec.base), reads.u32(module_va + spec.size)
    return (base, size) if base and size else None


# --- BTF layout --------------------------------------------------------------


def _module_struct(btf_table: BTFTypeTable) -> BTFType | None:
    return btf_named_container(btf_table, "module")


def _member_type(btf_table: BTFTypeTable, struct: BTFType, name: str) -> BTFType | None:
    member = next((m for m in struct.members if m.name == name and m.bit_size == 0), None)
    return None if member is None else btf_table.resolve_type(member.type_id)


def _resolve_module_layout(btf_table: BTFTypeTable) -> _ModuleLayout | str:
    module = _module_struct(btf_table)
    name_type = None if module is None else _member_type(btf_table, module, "name")
    list_off = btf_member_offset(btf_table, "module", "list")
    name_off = btf_member_offset(btf_table, "module", "name")
    next_off = btf_member_offset(btf_table, "list_head", "next")
    if (
        module is None
        or name_type is None
        or name_type.kind != BTFKind.ARRAY
        or list_off is None
        or name_off is None
        or next_off is None
    ):
        return LAYOUT_UNAVAILABLE_REFUSAL
    regions = _mem_array_specs(btf_table, module) or _core_layout_specs(btf_table)
    if regions is None:
        return LAYOUT_UNAVAILABLE_REFUSAL
    return _ModuleLayout(list_off, next_off, name_off, name_type.nelems, *regions)


_Specs = tuple[tuple[_RegionSpec, ...], tuple[_RegionSpec, ...]]


def _core_layout_specs(btf_table: BTFTypeTable) -> _Specs | None:
    """Pre-6.4 ``core_layout``/``init_layout``: (all regions, core text)."""
    core = btf_member_offset(btf_table, "module", "core_layout")
    init = btf_member_offset(btf_table, "module", "init_layout")
    base = btf_member_offset(btf_table, "module_layout", "base")
    size = btf_member_offset(btf_table, "module_layout", "size")
    text = btf_member_offset(btf_table, "module_layout", "text_size")
    if core is None or base is None or size is None or text is None:
        return None
    regions = [_RegionSpec(core + base, core + size)]
    if init is not None:
        regions.append(_RegionSpec(init + base, init + size))
    return tuple(regions), (_RegionSpec(core + base, core + text),)


def _mem_array_specs(btf_table: BTFTypeTable, module: BTFType) -> _Specs | None:
    """6.4+ ``mem[MOD_MEM_NUM_TYPES]``: (every mem[i], mem[MOD_TEXT])."""
    array = _member_type(btf_table, module, "mem")
    mem = btf_member_offset(btf_table, "module", "mem")
    base = btf_member_offset(btf_table, "module_memory", "base")
    size = btf_member_offset(btf_table, "module_memory", "size")
    if array is None or array.kind != BTFKind.ARRAY or mem is None or base is None or size is None:
        return None
    stride = btf_table.resolve_type(array.elem_type).size
    if stride <= 0:
        return None
    specs = tuple(
        _RegionSpec(mem + i * stride + base, mem + i * stride + size) for i in range(array.nelems)
    )
    text_index = _mod_text_index(btf_table)
    return specs, specs[text_index : text_index + 1]


def _mod_text_index(btf_table: BTFTypeTable) -> int:
    """``MOD_TEXT`` from BTF's ``enum mod_mem_type``, else its mainline value 0."""
    for enum in btf_table.get_by_name("mod_mem_type"):
        value = next((v.value for v in enum.values if v.name == "MOD_TEXT"), None)
        if value is not None:
            return value
    return _DEFAULT_MOD_TEXT_INDEX


# --- Module kallsyms ---------------------------------------------------------


@dataclass(frozen=True)
class _KallsymsLayout:
    """Where the symtab fields sit: via ``module.kallsyms`` or on the module itself."""

    pointer_off: int | None
    symtab: int
    num_symtab: int
    strtab: int
    typetab: int | None


@dataclass(frozen=True)
class _SymTab:
    symtab: int
    count: int
    strtab: int
    typetab: int | None


@dataclass(frozen=True)
class _ElfSym:
    name: int
    info: int
    value: int


def read_module_text_symbols(
    module_va: int,
    *,
    btf_table: BTFTypeTable,
    arch: ArchDefinition,
    read_ptr_at_va: Callable[[int], int | None],
    read_bytes_at_va: Callable[[int, int], bytes | None],
    read_u32_at_va: Callable[[int], int | None],
    max_symbols: int = DEFAULT_MAX_SYMBOLS,
    wanted: Container[int] | None = None,
) -> dict[int, str] | str:
    """Runtime address -> name of the module's core text symbols, or the refusal.

    *read_bytes_at_va* should return what it can read up to the first
    unreadable page (`data_symbols._VaReader.raw` does), so a name ending just
    before an unmapped page still reads.

    A symbol is kept only if its type is ``t``/``T`` (``typetab`` on 5.2+,
    ``st_info`` before), its name is a C identifier and its address lies in the
    module's core text. The first name seen at an address wins. *wanted*, when
    given, limits the result (and the name reads) to those addresses.
    """
    reads = _Reads(read_ptr_at_va, read_bytes_at_va, read_u32_at_va)
    reader = ModuleSymbolReader.for_btf(btf_table, reads)
    return reader.text_symbols(module_va, arch, max_symbols=max_symbols, wanted=wanted)


@dataclass(frozen=True)
class ModuleSymbolReader:
    """`read_loaded_modules` and `read_module_text_symbols` with BTF resolved once.

    Both layouts are resolved at construction, so a caller reading the ring and
    then several modules' kallsyms pays for the BTF lookups a single time.
    """

    module_layout: _ModuleLayout | str
    kallsyms_layout: _KallsymsLayout | str
    reads: ModuleReads

    @classmethod
    def for_btf(cls, btf_table: BTFTypeTable, reads: ModuleReads) -> ModuleSymbolReader:
        """Resolve both layouts from *btf_table* for reads through *reads*."""
        return cls(_resolve_module_layout(btf_table), _resolve_kallsyms_layout(btf_table), reads)

    def loaded_modules(
        self,
        modules_head_va: int,
        *,
        max_modules: int = DEFAULT_MAX_MODULES,
    ) -> tuple[ModuleRegion, ...] | str:
        """See `read_loaded_modules`."""
        if isinstance(self.module_layout, str):
            return self.module_layout
        return _loaded_modules(modules_head_va, self.module_layout, self.reads, max_modules)

    def text_symbols(
        self,
        module: ModuleRegion | int,
        arch: ArchDefinition,
        *,
        max_symbols: int = DEFAULT_MAX_SYMBOLS,
        wanted: Container[int] | None = None,
    ) -> dict[int, str] | str:
        """See `read_module_text_symbols`.

        *module* is a `ModuleRegion` from `loaded_modules` (its text regions
        are reused) or a bare module VA (they are read here).
        """
        if isinstance(self.module_layout, str):
            return self.module_layout
        if isinstance(self.kallsyms_layout, str):
            return self.kallsyms_layout
        module_va = module if isinstance(module, int) else module.module_va
        table = _read_symtab_header(module_va, self.kallsyms_layout, self.reads, max_symbols)
        if isinstance(table, str):
            return table
        text = (
            _read_regions(module_va, self.module_layout.text, self.reads)
            if isinstance(module, int)
            else module.text
        )
        return _collect_text_symbols(module_va, table, text, arch, self.reads, wanted)


def _resolve_kallsyms_layout(btf_table: BTFTypeTable) -> _KallsymsLayout | str:
    via_pointer = btf_member_offset(btf_table, "module", "kallsyms")
    holder = "mod_kallsyms" if via_pointer is not None else "module"
    fields = [btf_member_offset(btf_table, holder, f) for f in ("symtab", "num_symtab", "strtab")]
    if any(f is None for f in fields):
        return KALLSYMS_LAYOUT_REFUSAL
    symtab, num, strtab = (int(f or 0) for f in fields)
    typetab = btf_member_offset(btf_table, holder, "typetab")
    return _KallsymsLayout(via_pointer, symtab, num, strtab, typetab)


def _read_symtab_header(
    module_va: int,
    layout: _KallsymsLayout,
    reads: ModuleReads,
    max_symbols: int,
) -> _SymTab | str:
    holder: int | None = module_va
    if layout.pointer_off is not None:
        holder = reads.ptr(module_va + layout.pointer_off)
    if not holder:
        return KALLSYMS_POINTER_REFUSAL.format(va=module_va)
    count = reads.u32(holder + layout.num_symtab)
    if not count or count > max_symbols:
        return NUM_SYMTAB_REFUSAL.format(va=module_va, count=count, limit=max_symbols)
    symtab, strtab = reads.ptr(holder + layout.symtab), reads.ptr(holder + layout.strtab)
    if not symtab or not strtab:
        return TABLE_POINTER_REFUSAL.format(va=module_va)
    typetab = None if layout.typetab is None else reads.ptr(holder + layout.typetab)
    if layout.typetab is not None and not typetab:
        return TABLE_POINTER_REFUSAL.format(va=module_va)
    return _SymTab(symtab, count, strtab, typetab)


def _collect_text_symbols(
    module_va: int,
    table: _SymTab,
    text: tuple[tuple[int, int], ...],
    arch: ArchDefinition,
    reads: ModuleReads,
    wanted: Container[int] | None = None,
) -> dict[int, str] | str:
    """Address -> name of the table's validly named text symbols in *text*.

    The symtab is read once (page by page, through *reads*) and decoded in
    bulk; the typetab once beside it. Names are read only for entries in core
    text and, given *wanted*, only at those addresses.
    """
    symtab = _read_symtab(module_va, table, arch, reads)
    if isinstance(symtab, str):
        return symtab
    raw, fmt, order = symtab
    types = _type_chars(table, reads)
    name_at, info_at, value_at = (order.index(f) for f in ("name", "info", "value"))
    out: dict[int, str] = {}
    for index, fields in enumerate(struct.iter_unpack(arch.struct_format(fmt), raw)):
        sym = _ElfSym(name=fields[name_at], info=fields[info_at], value=fields[value_at])
        if sym.value in out or (wanted is not None and sym.value not in wanted):
            continue
        if not _in_regions(sym.value, text):
            continue
        name = _text_symbol_name(table, sym, _type_char(types, index, sym), reads)
        if name is not None:
            out[sym.value] = name
    return out


def _read_symtab(
    module_va: int,
    table: _SymTab,
    arch: ArchDefinition,
    reads: ModuleReads,
) -> tuple[bytes, str, tuple[str, ...]] | str:
    """The whole symtab's bytes with its entry format and field order, or a refusal."""
    sym_layout = _ELF_SYM_BY_POINTER_SIZE.get(arch.pointer_size)
    if sym_layout is None:
        return SYMBOL_WIDTH_REFUSAL.format(va=module_va, pointer_size=arch.pointer_size)
    size, fmt, order = sym_layout
    raw = reads.raw(table.symtab, table.count * size) or b""
    if len(raw) < table.count * size:
        return SYMTAB_READ_REFUSAL.format(va=module_va, index=len(raw) // size)
    return raw, fmt, order


def _text_symbol_name(
    table: _SymTab,
    sym: _ElfSym,
    type_char: str,
    reads: ModuleReads,
) -> str | None:
    """The symbol's name when it is a validly named text symbol, else None."""
    if type_char not in _TEXT_TYPES:
        return None
    if not sym.name or sym.name >= _MAX_STRTAB_OFFSET:
        return None
    name = read_c_string(reads.raw, table.strtab + sym.name, _MAX_SYMBOL_NAME_LEN, _any_text)
    return name if name is not None and _SYMBOL_NAME.fullmatch(name) else None


def _any_text(text: bytes) -> bool:
    """Every ASCII string is accepted; the identifier check follows."""
    return True


def _type_chars(table: _SymTab, reads: ModuleReads) -> bytes | None:
    """The whole ``typetab`` (5.2+), possibly short if unreadable; None before 5.2."""
    if table.typetab is None:
        return None
    return reads.raw(table.typetab, table.count) or b""


def _type_char(types: bytes | None, index: int, sym: _ElfSym) -> str:
    """The nm type: ``typetab[index]`` on 5.2+, else the char kept in ``st_info``."""
    if types is None:
        return chr(sym.info)
    return chr(types[index]) if index < len(types) else ""


# --- Publication -------------------------------------------------------------

Provenance = dict[str, dict[str, str]]


@dataclass(frozen=True)
class ModuleOutcome:
    """What the module route publishes (runtime VAs), refuses, and why."""

    publish: dict[str, int] = field(default_factory=dict)
    refused: dict[str, str] = field(default_factory=dict)
    provenance: Provenance = field(default_factory=dict)

    def add(self, name: str, va: int, module: ModuleRegion) -> None:
        """Publish *name* at *va* and record the module it came from."""
        self.publish[name] = va
        self.provenance[name] = {"module": module.name, "runtime_va": hex(va)}


#: The original, module-private name of `ModuleOutcome`.
_Outcome = ModuleOutcome


@dataclass
class _Context:
    modules: tuple[ModuleRegion, ...]
    text_symbols_of: Callable[[ModuleRegion], dict[int, str] | str]
    vmlinux_names: Container[str]
    vmlinux_symbol_starts: Container[int] | None
    _cache: dict[ModuleRegion, dict[int, str] | str] = field(default_factory=dict)

    def symbols(self, module: ModuleRegion) -> dict[int, str] | str:
        if module not in self._cache:
            self._cache[module] = self.text_symbols_of(module)
        return self._cache[module]


#: A named handler: name -> (runtime VA, owning module).
_Handlers = dict[str, tuple[int, ModuleRegion]]


def resolve_module_resident(
    module_resident: Mapping[str, int],
    *,
    seq_ops_handlers: Mapping[str, tuple[int, ...]],
    modules: tuple[ModuleRegion, ...],
    text_symbols_of: Callable[[ModuleRegion], dict[int, str] | str],
    vmlinux_names: Container[str],
    vmlinux_symbol_starts: Container[int] | None = None,
) -> tuple[dict[str, int], dict[str, str], Provenance]:
    """(runtime VAs to publish, refusals, provenance) for module-resident objects.

    An object is published only inside a known module and only under a name
    vmlinux does not already carry. A seq_ops (a key of *seq_ops_handlers*,
    mapped to its callback VAs) is published only together with every
    module-resident callback, each named by its module's kallsyms; callbacks
    outside every module are left to vmlinux (and, given
    *vmlinux_symbol_starts*, must be one of its symbol starts).
    """
    ctx = _Context(modules, text_symbols_of, vmlinux_names, vmlinux_symbol_starts)
    out = _Outcome()
    for symbol, va in sorted(module_resident.items()):
        resolved = _resolve_one(symbol, va, seq_ops_handlers.get(symbol, ()), ctx, out.publish)
        if isinstance(resolved, str):
            out.refused[symbol] = resolved
            continue
        owner, handlers = resolved
        out.add(symbol, va, owner)
        for name, (fn, module) in handlers.items():
            out.add(name, fn, module)
    return out.publish, out.refused, out.provenance


def _resolve_one(
    symbol: str,
    va: int,
    callbacks: tuple[int, ...],
    ctx: _Context,
    published: Mapping[str, int],
) -> tuple[ModuleRegion, _Handlers] | str:
    """The object's owner and its named handlers, or the refusal."""
    owner = owning_module(va, ctx.modules)
    if owner is None:
        return NO_OWNER_REFUSAL.format(va=va)
    if symbol in ctx.vmlinux_names:
        return VMLINUX_COLLISION_REFUSAL.format(name=symbol)
    handlers = _name_handlers(symbol, callbacks, ctx)
    if isinstance(handlers, str):
        return handlers
    for name, (fn, _module) in handlers.items():
        refusal = _conflict_refusal(symbol, name, fn, published)
        if refusal:
            return refusal
    return owner, handlers


def _name_handlers(symbol: str, callbacks: tuple[int, ...], ctx: _Context) -> _Handlers | str:
    """Every module-resident callback named, or the refusal for the seq_ops."""
    named: _Handlers = {}
    for fn in (fn for fn in callbacks if fn):
        owner = owning_module(fn, ctx.modules)
        if owner is None:
            refusal = _vmlinux_callback_refusal(symbol, fn, ctx)
            if refusal:
                return refusal
            continue
        name, refusal = _module_callback_name(symbol, fn, owner, ctx)
        refusal = refusal or _conflict_refusal(
            symbol, name, fn, {n: v for n, (v, _m) in named.items()}
        )
        if refusal:
            return refusal
        named[name] = (fn, owner)
    return named


def _vmlinux_callback_refusal(symbol: str, fn: int, ctx: _Context) -> str:
    """Empty when a callback outside every module may be left to vmlinux."""
    starts = ctx.vmlinux_symbol_starts
    if starts is not None and fn not in starts:
        return VMLINUX_CALLBACK_REFUSAL.format(symbol=symbol, va=fn)
    return ""


def _module_callback_name(
    symbol: str,
    fn: int,
    owner: ModuleRegion,
    ctx: _Context,
) -> tuple[str, str]:
    """``(name, "")`` for a kallsyms-named, non-colliding handler, else ``("", refusal)``."""
    table = ctx.symbols(owner)
    if isinstance(table, str):
        return "", MODULE_KALLSYMS_REFUSAL.format(
            symbol=symbol, va=fn, module=owner.name, reason=table
        )
    name = table.get(fn)
    if name is None:
        return "", UNNAMED_HANDLER_REFUSAL.format(symbol=symbol, va=fn, module=owner.name)
    if name in ctx.vmlinux_names:
        return "", HANDLER_COLLISION_REFUSAL.format(symbol=symbol, name=name)
    return name, ""


def _conflict_refusal(symbol: str, name: str, fn: int, taken: Mapping[str, int]) -> str:
    """Refusal when handler *name* is already taken by a different address."""
    other = taken.get(name)
    if other is not None and other != fn:
        return HANDLER_CONFLICT_REFUSAL.format(symbol=symbol, name=name, va=fn, other=other)
    return ""
