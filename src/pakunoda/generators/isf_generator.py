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
import logging
from typing import Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.core.constants import ISF_FORMAT_VERSION
from pakunoda.core.type_store import TypeStore
from pakunoda.generators.known_symbols import get_symbol_type
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)
from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

MAX_RESOLVE_DEPTH = 32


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
        self._emit_vol3_type_aliases(store)

        # 3. Enums
        self._emit_enums(store)

        # 4. Symbols
        self._emit_symbols(store)

        # 5. Metadata
        store.metadata = {
            "format": ISF_FORMAT_VERSION,
            "producer": {"name": "pakunoda", "version": "0.1.0"},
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

            anon_prefix = "__anon_struct_" if t.kind == BTFKind.STRUCT else "__anon_union_"
            name = t.name or f"{anon_prefix}{type_id}"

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

            name = t.name or f"__anon_enum_{type_id}"

            constants: dict[str, int] = {}
            for v in t.values:
                constants[v.name] = v.value

            base = "long" if t.kind == BTFKind.ENUM64 else "unsigned int"

            store.enums[name] = {
                "size": t.size,
                "base": base,
                "constants": constants,
            }

    def _emit_symbols(self, store: TypeStore) -> None:
        """Emit symbols from kallsyms with type descriptors from known_symbols."""
        for name, addr in self._symbols.items():
            entry: dict[str, Any] = {
                "address": addr,
                "type": get_symbol_type(name),
            }
            # linux_banner: add constant_data for Volatility 3 banner matching
            if name == "linux_banner" and self._banner_bytes:
                entry["constant_data"] = base64.b64encode(
                    self._banner_bytes + b"\n\x00"
                ).decode("ascii")

            store.symbols[name] = entry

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
            result = {"kind": "struct", "name": t.name or f"__anon_struct_{type_id}"}
        elif t.kind == BTFKind.UNION:
            result = {"kind": "union", "name": t.name or f"__anon_union_{type_id}"}
        elif t.kind in (BTFKind.ENUM, BTFKind.ENUM64):
            result = {"kind": "enum", "name": t.name or f"__anon_enum_{type_id}"}
        elif t.kind == BTFKind.FWD:
            fwd_kind = "union" if t.kflag else "struct"
            result = {"kind": fwd_kind, "name": t.name or f"__fwd_{type_id}"}
        elif t.kind == BTFKind.FUNC_PROTO:
            result = {"kind": "function"}
        else:
            result = {"kind": "base", "name": "void"}

        self._descriptor_cache[type_id] = result
        return result
