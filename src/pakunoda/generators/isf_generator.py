"""Generate Volatility 3 ISF JSON from BTFTypeTable + symbols.

Reads BTFTypeTable (internal BTF IR) and kallsyms symbols, and
writes ISF-shaped data to TypeStore for serialization.

Fixes from prototype:
- Symbol types use known_symbols.py (not void)
- linux_banner gets base64-encoded constant_data
- RESTRICT and TYPE_TAG handled in qualifier chain
- Endianness derived from ArchDefinition
- Anonymous members get synthetic names
- FWD declarations emitted as tombstones
- Deduplication prefers full definition over FWD
"""

from __future__ import annotations

import base64
import hashlib
import logging
from typing import Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.core.constants import ISF_FORMAT_VERSION, producer_metadata
from pakunoda.core.type_store import TypeStore
from pakunoda.generators.known_symbols import CPU_COUNT_SENTINEL, get_symbol_type
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)
from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

MAX_RESOLVE_DEPTH = 32
_VOID_TYPE: dict[str, str] = {"kind": "base", "name": "void"}

# Corruption guard for _derive_nr_cpus_from_btf: the largest CONFIG_NR_CPUS
# across the entire evaluation corpus (16 dumps, all architectures) is 8192,
# which is also mainline Linux's Kconfig ceiling for CONFIG_NR_CPUS on
# x86_64. This bound is set at 8x that headroom purely to reject a garbage
# BTF `cpumask` size (e.g. from a corrupted or misidentified struct)
# producing an absurd array length -- it is not itself a kernel limit.
_MAX_SANE_NR_CPUS = 65536


class ISFGenerator:
    """Convert BTF types + symbols to Volatility 3 ISF TypeStore."""

    def __init__(
        self,
        btf_table: BTFTypeTable,
        arch: ArchDefinition,
        symbols: dict[str, int] | None = None,
        banner_bytes: bytes | None = None,
    ) -> None:
        self._btf = btf_table
        self._arch = arch
        self._symbols = symbols or {}
        self._banner_bytes = banner_bytes
        self._descriptor_cache: dict[int, dict[str, Any]] = {}

    def generate(self) -> TypeStore:
        """Generate a complete ISF TypeStore."""
        store = TypeStore()
        endian_str = str(self._arch.endianness)

        # 1. Base types
        self._emit_required_base_types(store, endian_str)
        self._emit_btf_base_types(store, endian_str)

        # 2. User types (structs + unions)
        self._emit_user_types(store)
        self._emit_typedef_user_types(store)
        self._emit_vol3_type_aliases(store)

        # 3. Enums
        self._emit_enums(store)

        # 4. Symbols
        self._emit_symbols(store)

        # 5. Metadata
        store.metadata = {
            "format": ISF_FORMAT_VERSION,
            "producer": producer_metadata(),
            "linux": {
                "symbols": [{"kind": "system-map", "name": "kallsyms"}],
                "types": [{"kind": "dwarf", "name": "vmlinux_btf"}],
            },
        }

        logger.info(
            "Generated ISF: %d base types, %d user types, %d enums, %d symbols",
            store.base_type_count, store.type_count,
            store.enum_count, store.symbol_count,
        )
        return store

    def _emit_required_base_types(
        self, store: TypeStore, endian: str
    ) -> None:
        """Emit the minimum set of base types Volatility 3 requires."""
        ptr_size = self._arch.pointer_size
        required = {
            "void": (0, False, "void"),
            "pointer": (ptr_size, False, "int"),
            "char": (1, True, "char"),
            "unsigned char": (1, False, "char"),
            "_Bool": (1, False, "bool"),
            "short": (2, True, "int"),
            "short unsigned int": (2, False, "int"),
            "int": (4, True, "int"),
            "unsigned int": (4, False, "int"),
            "long int": (ptr_size, True, "int"),
            "long unsigned int": (ptr_size, False, "int"),
            "long": (ptr_size, True, "int"),  # alias for enum base refs
            "long long int": (8, True, "int"),
            "long long unsigned int": (8, False, "int"),
            "__int128": (16, True, "int"),
            "__int128 unsigned": (16, False, "int"),
            "ssizetype": (ptr_size, True, "int"),
            "double": (8, False, "float"),
            "float": (4, False, "float"),
        }
        for name, (size, signed, kind) in required.items():
            store.base_types[name] = {
                "size": size,
                "signed": signed,
                "kind": kind,
                "endian": endian,
            }

    def _emit_btf_base_types(self, store: TypeStore, endian: str) -> None:
        """Emit base types from BTF INT and FLOAT kinds."""
        for t in self._btf.types:
            if t.kind == BTFKind.INT and t.name:
                if t.name not in store.base_types:
                    signed = bool(t.encoding & BTF_INT_SIGNED)
                    if t.encoding & BTF_INT_BOOL:
                        kind = "bool"
                    elif t.encoding & BTF_INT_CHAR:
                        kind = "char"
                    else:
                        kind = "int"
                    store.base_types[t.name] = {
                        "size": t.size,
                        "signed": signed,
                        "kind": kind,
                        "endian": endian,
                    }
            elif t.kind == BTFKind.FLOAT and t.name:
                if t.name not in store.base_types:
                    store.base_types[t.name] = {
                        "size": t.size,
                        "signed": False,
                        "kind": "float",
                        "endian": endian,
                    }

    def _emit_user_types(self, store: TypeStore) -> None:
        """Emit structs and unions from BTF."""
        for type_id, t in enumerate(self._btf.types):
            if t.kind not in (BTFKind.STRUCT, BTFKind.UNION):
                continue

            name = t.name or self._anon_type_name(type_id)

            # Deduplication: prefer definition with more members over FWD
            existing = store.user_types.get(name)
            if existing:
                existing_fields = existing.get("fields", {})
                if len(existing_fields) >= len(t.members) and existing.get("size", 0) >= t.size:
                    continue

            kind_str = "struct" if t.kind == BTFKind.STRUCT else "union"
            fields: dict[str, dict[str, Any]] = {}

            for m in t.members:
                field_desc = self._make_type_descriptor(m.type_id)
                byte_offset = m.bit_offset // 8

                if m.bit_size > 0:
                    # Bitfield
                    fields[m.name] = {
                        "type": {
                            "kind": "bitfield",
                            "bit_length": m.bit_size,
                            "bit_position": m.bit_offset % 8,
                            "type": field_desc,
                        },
                        "offset": byte_offset,
                    }
                else:
                    fields[m.name] = {
                        "type": field_desc,
                        "offset": byte_offset,
                    }
                if m.is_anonymous:
                    fields[m.name]["anonymous"] = True

            store.user_types[name] = {
                "kind": kind_str,
                "size": t.size,
                "fields": fields,
            }

        # Emit FWD tombstones for forward declarations not yet defined
        for t in self._btf.types:
            if t.kind == BTFKind.FWD and t.name and t.name not in store.user_types:
                fwd_kind = "union" if t.kflag else "struct"
                store.user_types[t.name] = {
                    "kind": fwd_kind,
                    "size": 0,
                    "fields": {},
                }

    # Vol3 type names that were renamed in newer kernels.
    # Map: vol3_expected_name -> kernel_type_name
    _VOL3_TYPE_ALIASES: dict[str, str] = {
        "module_sect_attr": "module_sect_attrs",
    }

    def _emit_typedef_user_types(self, store: TypeStore) -> None:
        """Emit TYPEDEF aliases as separate user_types/enum entries.

        For each BTF TYPEDEF that resolves to a STRUCT/UNION, emit the
        typedef name as a user_types entry with the same definition.
        This matches dwarf2json behavior where both 'atomic' and
        'atomic_t' appear as separate user_types entries.
        """
        for t in self._btf.types:
            if t.kind != BTFKind.TYPEDEF or not t.name:
                continue

            resolved = self._btf.resolve_type(t.type_id)

            if resolved.kind in (BTFKind.STRUCT, BTFKind.UNION):
                if t.name in store.user_types:
                    continue
                resolved_name = resolved.name or self._anon_type_name(resolved.id)
                source = store.user_types.get(resolved_name)
                if source is not None:
                    store.user_types[t.name] = dict(source)

            elif resolved.kind in (BTFKind.ENUM, BTFKind.ENUM64):
                if t.name in store.enums:
                    continue
                resolved_name = resolved.name or self._anon_type_name(resolved.id)
                source = store.enums.get(resolved_name)
                if source is not None:
                    store.enums[t.name] = dict(source)

    def _emit_vol3_type_aliases(self, store: TypeStore) -> None:
        """Add aliases for kernel types that Vol3 expects under older names."""
        for alias, source in self._VOL3_TYPE_ALIASES.items():
            if alias not in store.user_types and source in store.user_types:
                store.user_types[alias] = store.user_types[source]

    def _emit_enums(self, store: TypeStore) -> None:
        """Emit enums from BTF ENUM and ENUM64 kinds."""
        for type_id, t in enumerate(self._btf.types):
            if t.kind not in (BTFKind.ENUM, BTFKind.ENUM64):
                continue

            name = t.name or self._anon_type_name(type_id)

            constants: dict[str, int] = {}
            for v in t.values:
                constants[v.name] = v.value

            signed = bool(t.kflag)
            if t.kind == BTFKind.ENUM64:
                base = "long long int" if signed else "long long unsigned int"
            else:
                base = "int" if signed else "unsigned int"

            store.enums[name] = {
                "size": t.size,
                "base": base,
                "constants": constants,
            }

    def _resolve_symbol_type_from_btf(
        self, sym_name: str
    ) -> dict[str, Any] | None:
        """Try to resolve a symbol's type from BTF FUNC/VAR entries.

        Returns the ISF type descriptor if the symbol matches a BTF VAR,
        or None if not found or if it's a FUNC (dwarf2json uses void for
        functions, so we follow suit).
        """
        entries = self._btf.get_by_name(sym_name)
        for entry in entries:
            if entry.kind == BTFKind.VAR:
                return self._make_type_descriptor(entry.type_id)
        return None

    def _derive_nr_cpus_from_btf(self) -> int | None:
        """Derive NR_CPUS from the size of BTF's `cpumask` struct.

        `struct cpumask` is `DECLARE_BITMAP(bits, NR_CPUS)`, i.e.
        `unsigned long bits[BITS_TO_LONGS(NR_CPUS)]`, so
        `sizeof(struct cpumask) * 8 == NR_CPUS` rounded up to a multiple of
        64 (BITS_TO_LONGS rounds up to a whole `unsigned long`). Every
        measurement across the 21-dump evaluation corpus is itself a
        multiple of 64, so this is exact on all of them (1024->8192,
        640->5120, 512->4096, 64->512, 32->256) -- but a kernel built with,
        e.g., CONFIG_NR_CPUS=100 would derive 128, not 100. Callers must
        not assume this is exact in general, only that it is an upper
        bound rounded to the nearest 64.

        Returns None if no `cpumask` STRUCT is present in this dump's BTF,
        or if its size fails the sanity bound.
        """
        for entry in self._btf.get_by_name("cpumask"):
            if entry.kind != BTFKind.STRUCT or entry.size <= 0:
                continue
            nr_cpus = entry.size * 8
            if nr_cpus > _MAX_SANE_NR_CPUS:
                continue
            return nr_cpus
        return None

    def _resolve_cpu_dimensioned_array(self, sym_type: dict[str, Any]) -> dict[str, Any]:
        """Substitute the real NR_CPUS into a CPU_COUNT_SENTINEL-counted array.

        Returns `sym_type` unchanged when BTF has no usable `cpumask`
        struct, which leaves CPU_COUNT_SENTINEL's own value (1) in place --
        today's placeholder -- so an unavailable derivation cannot regress
        the emitted count below its pre-fix baseline.
        """
        nr_cpus = self._derive_nr_cpus_from_btf()
        if nr_cpus is None:
            return sym_type
        return {**sym_type, "count": nr_cpus}

    def _emit_symbols(self, store: TypeStore) -> None:
        """Emit symbols from kallsyms with type descriptors."""
        for name, addr in self._symbols.items():
            sym_type = get_symbol_type(name)
            if sym_type == _VOID_TYPE:
                btf_type = self._resolve_symbol_type_from_btf(name)
                if btf_type is not None:
                    sym_type = btf_type
            elif sym_type.get("kind") == "array" and sym_type.get("count") == CPU_COUNT_SENTINEL:
                sym_type = self._resolve_cpu_dimensioned_array(sym_type)
            entry: dict[str, Any] = {
                "address": addr,
                "type": sym_type,
            }
            # linux_banner: add constant_data for Volatility 3 banner matching
            if name == "linux_banner" and self._banner_bytes:
                entry["constant_data"] = base64.b64encode(
                    self._banner_bytes + b"\n\x00"
                ).decode("ascii")

            store.symbols[name] = entry

    def _anon_type_name(self, type_id: int) -> str:
        """Generate a deterministic name for an anonymous struct/union/enum."""
        t = self._btf[type_id]
        h = hashlib.sha1()
        h.update(t.kind.name.encode())
        h.update(t.size.to_bytes(4, "little"))
        for m in t.members:
            h.update(m.name.encode())
            h.update(m.type_id.to_bytes(4, "little"))
            h.update(m.bit_offset.to_bytes(4, "little"))
            h.update(m.bit_size.to_bytes(4, "little"))
        for v in t.values:
            val_bytes = v.value.to_bytes(8, "little", signed=(v.value < 0))
            h.update(v.name.encode())
            h.update(val_bytes)
        return f"unnamed_{h.hexdigest()[:16]}"

    def _make_type_descriptor(
        self, type_id: int, depth: int = 0
    ) -> dict[str, Any]:
        """Recursively build an ISF type descriptor from a BTF type_id."""
        if depth > MAX_RESOLVE_DEPTH:
            return {"kind": "base", "name": "void"}

        if type_id in self._descriptor_cache:
            return self._descriptor_cache[type_id]

        if type_id <= 0 or type_id >= len(self._btf):
            return {"kind": "base", "name": "void"}

        t = self._btf[type_id]

        # Resolve qualifiers
        if t.kind in (BTFKind.TYPEDEF, BTFKind.VOLATILE, BTFKind.CONST,
                       BTFKind.RESTRICT, BTFKind.TYPE_TAG):
            result = self._make_type_descriptor(t.type_id, depth + 1)
            self._descriptor_cache[type_id] = result
            return result

        if t.kind == BTFKind.INT:
            result = {"kind": "base", "name": t.name or "int"}
        elif t.kind == BTFKind.FLOAT:
            result = {"kind": "base", "name": t.name or "float"}
        elif t.kind == BTFKind.PTR:
            subtype = self._make_type_descriptor(t.type_id, depth + 1)
            result = {"kind": "pointer", "subtype": subtype}
        elif t.kind == BTFKind.ARRAY:
            subtype = self._make_type_descriptor(t.elem_type, depth + 1)
            result = {"kind": "array", "subtype": subtype, "count": t.nelems}
        elif t.kind == BTFKind.STRUCT:
            result = {"kind": "struct", "name": t.name or self._anon_type_name(type_id)}
        elif t.kind == BTFKind.UNION:
            result = {"kind": "union", "name": t.name or self._anon_type_name(type_id)}
        elif t.kind in (BTFKind.ENUM, BTFKind.ENUM64):
            result = {"kind": "enum", "name": t.name or self._anon_type_name(type_id)}
        elif t.kind == BTFKind.FWD:
            fwd_kind = "union" if t.kflag else "struct"
            result = {"kind": fwd_kind, "name": t.name or f"__fwd_{type_id}"}
        elif t.kind == BTFKind.FUNC_PROTO:
            result = {"kind": "function"}
        else:
            result = {"kind": "base", "name": "void"}

        self._descriptor_cache[type_id] = result
        return result
