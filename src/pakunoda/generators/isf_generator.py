"""Generate Volatility 3 ISF JSON from BTFTypeTable + symbols.

Reads BTFTypeTable (internal BTF IR) and kallsyms symbols, and
writes ISF-shaped data to TypeStore for serialization.

Fixes from prototype:
- Symbol types come from `core.vol3_contract` (not void), resolved against
  this dump's kernel release, architecture and emitted sections
- linux_banner gets base64-encoded constant_data
- RESTRICT and TYPE_TAG handled in qualifier chain
- Endianness derived from ArchDefinition
- Anonymous members get synthetic names
- FWD declarations emitted as tombstones
- Deduplication prefers full definition over FWD
"""

from __future__ import annotations

import copy
import hashlib
import logging
from typing import Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.core.constants import (
    ISF_FORMAT_VERSION,
    encode_banner_constant_data,
    producer_metadata,
)
from pakunoda.core.isf_descriptors import MAX_RESOLVE_DEPTH, descriptor_resolves
from pakunoda.core.type_store import TypeStore
from pakunoda.core.version_utils import Release, parse_kernel_version
from pakunoda.core.vol3_contract import (
    CPU_COUNT_SENTINEL,
    ShapeDescriptor,
    applicable_forms,
    resolve_symbol_type,
)
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)
from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: Re-exported from `core.isf_descriptors`, which owns it so that the emitter
#: and `isf_validator`'s descriptor walk can share one number without the
#: validator's existing import of this module becoming a cycle. Kept as a
#: module attribute here because that is where every caller already reads it.
__all__ = ["MAX_RESOLVE_DEPTH", "ISFGenerator", "required_base_types"]

_VOID_TYPE: dict[str, str] = {"kind": "base", "name": "void"}


def _definition_rank(field_count: int, size: int) -> tuple[int, int]:
    """How good a `user_types` entry is; higher sorts as the better definition.

    BTF routinely carries several types under one name -- a forward
    declaration, a stub compiled from a header that had the struct opaque, and
    the real definition -- and only one of them can own the ISF key. The rank
    is lexicographic, field count first and declared size second, because the
    two signals are not equally trustworthy:

    - Field count is what Volatility actually consumes. A missing field is a
      hard failure: the plugin asking for it raises rather than degrading. A
      forward-declaration tombstone scores zero here, which is exactly what it
      is worth.
    - Declared size only strides arrays and bounds reads. A wrong size
      degrades; it does not abort. It is also the signal a hollow duplicate
      can win on by accident, since an opaque stub may carry the full
      allocated size with no members at all.

    So the more-members-but-smaller-size case resolves in favour of the
    members: three fields at size 8 beat two fields at size 100, because the
    fields are recoverable information and the size is a number we would
    otherwise have to guess. Equal on both keeps the incumbent, which makes
    the choice a function of the type table rather than of iteration luck.
    """
    return (field_count, size)


def required_base_types(arch: ArchDefinition) -> dict[str, dict[str, Any]]:
    """The minimum ISF ``base_types`` block Volatility 3 requires, for *arch*.

    Every emitting leg needs exactly this set before it names a base type in a
    descriptor: without ``pointer`` the automagic layer cannot even detect the
    architecture, and a symbol typed ``long unsigned int`` dangles unless the
    base type is declared. `ISFGenerator.generate` emits it, but the
    vmcoreinfo-type leg builds a `TypeStore` without an `ISFGenerator` and needs
    the identical block, so the table lives here and both callers share it
    rather than spelling it twice and drifting.

    Pointer- and word-width entries are keyed off `ArchDefinition.pointer_size`,
    so ``long`` widens on a 64-bit target and would narrow on a 32-bit one
    without a second table.
    """
    ptr_size = arch.pointer_size
    endian = str(arch.endianness)
    #: name -> (size, signed, kind)
    spec: dict[str, tuple[int, bool, str]] = {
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
    return {
        name: {"size": size, "signed": signed, "kind": kind, "endian": endian}
        for name, (size, signed, kind) in spec.items()
    }

# Corruption guard for _derive_nr_cpus_from_btf: the largest CONFIG_NR_CPUS
# across the entire evaluation corpus (16 dumps, all architectures) is 8192,
# which is also mainline Linux's Kconfig ceiling for CONFIG_NR_CPUS on
# x86_64. This bound is set at 8x that headroom purely to reject a garbage
# BTF `cpumask` size (e.g. from a corrupted or misidentified struct)
# producing an absurd array length -- it is not itself a kernel limit.
_MAX_SANE_NR_CPUS = 65536

#: The only two descriptor kinds ISF 6.2.0 allows *inside* a `bitfield`. The
#: schema's `type_bitfield` definition spells its inner `type` as
#: ``{"oneOf": [type_base, type_enum]}`` -- so a bitfield wrapping a pointer,
#: an array, a struct or a function matches none of the seven `type_descriptor`
#: alternatives and Volatility raises `jsonschema.ValidationError` while
#: constructing the symbol table, before a single plugin runs.
_BITFIELD_INNER_KINDS = frozenset({"base", "enum"})


def _can_be_a_bitfield(descriptor: dict[str, Any]) -> bool:
    """Whether a C bitfield could legally be based on *descriptor*.

    Defence in depth for `_emit_user_types`, which is fed by any
    `BTFTypeTable` -- including `research.ResearchTypeTable`, whose members are
    structurally inferred rather than parsed from real BTF. A type table that
    sets `bit_size` on a member the schema cannot wrap must degrade to a plain
    field rather than produce a profile Volatility refuses to load: an
    approximate field is still useful, an unloadable profile is not.

    Judged on the descriptor `_make_type_descriptor` already returned, not on a
    freshly resolved one, because that function *is* the resolution: TYPEDEF
    and the CONST/VOLATILE/RESTRICT/TYPE_TAG qualifiers are chased through
    before a descriptor is built, so ``unsigned int x : 3``, ``__u32 x : 3``
    and ``const int x : 3`` all arrive here as ``{"kind": "base", ...}``. The
    single exception is a typedef the emitter keeps as a named alias, and that
    exception only fires for typedefs over STRUCT/UNION -- which is not a type
    C permits a bitfield to have in the first place.

    Both allowed kinds matter: `_Bool` and ``enum``-typed bitfields are both
    real. Measured on a 6.11 x86_64 profile with 14,707 user types, all
    3,014 bitfields resolved to `base` (2,993) or `enum` (21) and nothing else,
    so this guard changes nothing on the BTF leg.
    """
    return descriptor.get("kind") in _BITFIELD_INNER_KINDS


class ISFGenerator:
    """Convert BTF types + symbols to Volatility 3 ISF TypeStore."""

    def __init__(
        self,
        btf_table: BTFTypeTable,
        arch: ArchDefinition,
        symbols: dict[str, int] | None = None,
        banner_bytes: bytes | None = None,
        kernel_release: str | None = None,
    ) -> None:
        """``kernel_release`` is the banner's release string, e.g.
        ``"6.12.0-1-amd64"``.

        It exists so symbol typing can consult `core.vol3_contract` with the
        release *and* the architecture in hand, which is what lets the
        contract's scoped alternatives apply: ``kallsyms_num_syms`` narrowed
        at 5.10, ``idt_table`` changed element type at 5.10, and ``tk_core``
        stopped being anonymous at 6.13. Parsing is delegated to
        `core.version_utils.parse_kernel_version`, the project's one version
        parser.

        Omitting it, or passing something unparseable, is not an error: both
        land on `version_utils.VERSION_UNAVAILABLE`, which every
        `KernelRange` contains, so resolution degrades to trying every
        alternative in declaration order instead of failing.
        """
        self._btf = btf_table
        self._arch = arch
        self._symbols = symbols or {}
        self._banner_bytes = banner_bytes
        self._release: Release | None = (
            parse_kernel_version(kernel_release) if kernel_release else None
        )
        self._descriptor_cache: dict[int, dict[str, Any]] = {}
        self._typedef_alias_cache: dict[int, str] | None = None
        self._shape_cache: dict[tuple[str, ...], str | None] = {}

    def generate(self) -> TypeStore:
        """Generate a complete ISF TypeStore."""
        store = TypeStore()
        endian_str = str(self._arch.endianness)

        # 1. Base types. The required set is arch-derived (endianness included),
        # so it takes no endian argument; the BTF-derived set does.
        store.base_types.update(required_base_types(self._arch))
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

            # Deduplication: the challenger has to strictly out-rank whatever
            # already holds the name (see `_definition_rank`). Tested twice --
            # once on `len(t.members)`, which is only an upper bound on the
            # emitted field count because same-named members collapse in the
            # dict below, and again on the fields actually built. The cheap
            # test skips the descriptor work for the common no-hope duplicate;
            # the exact one is what guarantees a stored entry never loses
            # fields to its replacement.
            existing = store.user_types.get(name)
            existing_rank: tuple[int, int] | None = None
            if existing:
                existing_rank = _definition_rank(
                    len(existing.get("fields", {})), existing.get("size", 0)
                )
                if _definition_rank(len(t.members), t.size) <= existing_rank:
                    continue

            kind_str = "struct" if t.kind == BTFKind.STRUCT else "union"
            fields: dict[str, dict[str, Any]] = {}

            for m in t.members:
                field_desc = self._make_type_descriptor(m.type_id)
                byte_offset = m.bit_offset // 8

                if m.bit_size > 0 and _can_be_a_bitfield(field_desc):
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

            if existing_rank is not None and _definition_rank(
                len(fields), t.size
            ) <= existing_rank:
                continue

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

    def _aggregate_type_names(self) -> set[str]:
        """Every `user_types` key `_emit_user_types` will create.

        Deduplication there only decides *which* definition wins a name, never
        whether the key exists, so a single pass over the kinds that own a key
        reproduces the resulting key set exactly.
        """
        names = {
            t.name or self._anon_type_name(type_id)
            for type_id, t in enumerate(self._btf.types)
            if t.kind in (BTFKind.STRUCT, BTFKind.UNION)
        }
        names.update(
            t.name for t in self._btf.types
            if t.kind == BTFKind.FWD and t.name
        )
        return names

    def _compute_typedef_aliases(self) -> dict[int, str]:
        """Replay `_emit_typedef_user_types`' STRUCT/UNION branch, names only.

        A typedef is skipped for the same two reasons it is skipped there: its
        name is already taken by a struct, union, forward declaration or an
        earlier typedef, or the aggregate it resolves to has no entry of its
        own to copy.
        """
        defined = self._aggregate_type_names()
        aliases: dict[int, str] = {}
        for type_id, t in enumerate(self._btf.types):
            if t.kind != BTFKind.TYPEDEF or not t.name or t.name in defined:
                continue
            resolved = self._btf.resolve_type(t.type_id)
            if resolved.kind not in (BTFKind.STRUCT, BTFKind.UNION):
                continue
            source_name = resolved.name or self._anon_type_name(resolved.id)
            if source_name not in defined:
                continue
            aliases[type_id] = t.name
            defined.add(t.name)
        return aliases

    def _typedef_aliases(self) -> dict[int, str]:
        """Typedef type_id -> the `user_types` name that typedef will own.

        `_emit_user_types` builds every field descriptor *before*
        `_emit_typedef_user_types` creates the alias entries, so
        `_make_type_descriptor` has to know that decision up front: naming a
        typedef whose entry never materialises leaves a dangling reference,
        which `isf_validator` reports as an authored error in `reconstructed`
        mode. Both sides read this one map so the two cannot drift apart.
        """
        if self._typedef_alias_cache is None:
            self._typedef_alias_cache = self._compute_typedef_aliases()
        return self._typedef_alias_cache

    def _emit_typedef_user_types(self, store: TypeStore) -> None:
        """Emit TYPEDEF aliases as separate user_types/enum entries.

        For each BTF TYPEDEF that resolves to a STRUCT/UNION, emit the
        typedef name as a user_types entry with the same definition.
        This matches dwarf2json behavior where both 'atomic' and
        'atomic_t' appear as separate user_types entries.
        """
        aliases = self._typedef_aliases()
        for type_id, t in enumerate(self._btf.types):
            if t.kind != BTFKind.TYPEDEF or not t.name:
                continue

            resolved = self._btf.resolve_type(t.type_id)

            if resolved.kind in (BTFKind.STRUCT, BTFKind.UNION):
                if aliases.get(type_id) != t.name:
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
        """Add aliases for kernel types that Vol3 expects under older names.

        The alias is a deep copy, not the source object. Two keys sharing one
        dict is not what the ISF describes -- ``module_sect_attr`` and
        ``module_sect_attrs`` are separate types in dwarf2json's own output,
        the plural holding an array of the singular -- and any later pass that
        patched a member on one name would silently patch the other. Nothing in
        `src/` mutates a `user_types` value in place today, so this is a latent
        hazard rather than a live bug; it is closed here because
        `core.vol3_contract`'s type-class gate now names ``module_sect_attr``,
        which puts a reader one step from writing that pass. Deep rather than
        `dict(source)` because the shallow copy still shares ``fields``, which
        is the dict such a pass would reach for.
        """
        for alias, source in self._VOL3_TYPE_ALIASES.items():
            if alias not in store.user_types and source in store.user_types:
                store.user_types[alias] = copy.deepcopy(store.user_types[source])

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
        """Emit symbols from kallsyms with type descriptors.

        No symbol leaves here typed against a type this same profile does not
        define. `core.vol3_contract` is a static, corpus-derived table, so it
        names types the *dump in hand* need not carry: `printk_ringbuffer` does not
        exist before 5.10, and a partially recovered BTF string section can
        drop any name at all. Emitting such a reference anyway produces a
        profile that Volatility accepts at load time and then fails on inside
        whichever plugin reads that symbol.
        """
        sections = self._emitted_sections(store)
        unresolvable: list[str] = []

        for name, addr in self._symbols.items():
            sym_type = self._symbol_type(name, sections, unresolvable)
            entry: dict[str, Any] = {
                "address": addr,
                "type": sym_type,
            }
            # linux_banner: add constant_data for Volatility 3 banner matching.
            # The suffix and the encoding live in `encode_banner_constant_data`
            # so this emitter and the vmcoreinfo one cannot drift apart on the
            # exact needle Volatility scans `.rodata` for.
            if name == "linux_banner" and self._banner_bytes:
                entry["constant_data"] = encode_banner_constant_data(
                    self._banner_bytes
                )

            store.symbols[name] = entry

        self._log_unresolvable_curated_types(unresolvable)

    @staticmethod
    def _emitted_sections(store: TypeStore) -> dict[str, Any]:
        """The three ISF sections a type descriptor can name, as emitted so far.

        Symbols are emitted last (`generate` step 4), so every type this
        profile will ever define is already in the store by the time the guard
        consults it.
        """
        return {
            "base_types": store.base_types,
            "user_types": store.user_types,
            "enums": store.enums,
        }

    def _symbol_type(
        self, name: str, sections: dict[str, Any], unresolvable: list[str]
    ) -> dict[str, Any]:
        """The descriptor to emit for ``name``, guaranteed to resolve.

        Precedence is unchanged where the contract has an answer that holds
        up: contract first, BTF only when the contract offers nothing usable,
        void last. What changed is how much the contract gets to say. It is
        asked with this dump's release, architecture and already-emitted
        sections, so every scoped alternative applies and it hands back the
        first spelling this profile can actually satisfy -- rather than the
        one flat corpus-head spelling, which mistypes ``kallsyms_num_syms`` on
        anything below 5.10 and cannot name ``tk_core`` at all.

        Names of symbols the contract had an applicable answer for and could
        not satisfy are appended to ``unresolvable`` for a single aggregated
        log line; one line per symbol would be up to seven.
        """
        sym_type = resolve_symbol_type(
            name,
            release=self._release,
            arch=self._arch.name,
            sections=sections,
            shape_resolver=self._resolve_shape,
        )
        if sym_type is not None:
            if sym_type.get("kind") == "array" and sym_type.get("count") == CPU_COUNT_SENTINEL:
                return self._resolve_cpu_dimensioned_array(sym_type)
            return sym_type

        if applicable_forms(name, release=self._release, arch=self._arch.name):
            unresolvable.append(name)
        return self._resolvable_btf_type(name, sections) or dict(_VOID_TYPE)

    def _resolve_shape(self, form: ShapeDescriptor) -> dict[str, Any] | None:
        """The ISF descriptor for the one struct shaped like ``form``.

        A fresh dict every call, for the reason
        `known_symbols.get_symbol_type` copies: an emitted descriptor is
        handed to a caller that may rewrite it in place, and two symbols
        sharing a shape must not become aliases of one object.
        """
        name = self._shape_match_name(form.members)
        return None if name is None else {"kind": "struct", "name": name}

    def _shape_match_name(self, members: tuple[str, ...]) -> str | None:
        """The `user_types` key of the one struct carrying every named member.

        ``None`` unless the match is unique, because a shape is evidence, not
        a name: two unrelated structs that both happen to carry ``seq`` and
        ``timekeeper`` say nothing about which one the symbol points at, and
        emitting either would be a guess dressed up as a recovered type. The
        caller degrades to BTF and then to void, which is what the profile
        looked like before shapes existed.

        Candidates are counted by the name they would be *emitted* under, not
        by ``type_id``: BTF routinely carries the same anonymous struct twice,
        and `_anon_type_name` hashes kind, size and every member, so two ids
        sharing a name are one definition and one unambiguous answer. The
        result is cached because the search is a full pass over the type
        table -- 113k entries on a 6.12 x86_64 dump -- and `_emit_symbols`
        asks once per symbol carrying that shape.
        """
        if members in self._shape_cache:
            return self._shape_cache[members]
        wanted = frozenset(members)
        names = {
            t.name or self._anon_type_name(type_id)
            for type_id, t in enumerate(self._btf.types)
            if t.kind == BTFKind.STRUCT and wanted.issubset({m.name for m in t.members})
        }
        match = names.pop() if len(names) == 1 else None
        self._shape_cache[members] = match
        return match

    def _resolvable_btf_type(
        self, name: str, sections: dict[str, Any]
    ) -> dict[str, Any] | None:
        """A symbol's BTF type, or ``None`` when it names an undefined type.

        The same guard the curated map gets, applied to BTF's answer, so the
        "every reference resolves" property holds for whichever source wins
        rather than only for the one that happens to be checked. A BTF VAR
        should never name a type its own BTF table omits -- every STRUCT,
        UNION, ENUM and named FWD in the table is emitted -- so this is
        expected to be inert; it is here because the *expectation* is what a
        partially recovered BTF section is allowed to break.
        """
        btf_type = self._resolve_symbol_type_from_btf(name)
        if btf_type is None or not descriptor_resolves(btf_type, sections):
            return None
        return btf_type

    @staticmethod
    def _log_unresolvable_curated_types(unresolvable: list[str]) -> None:
        """Report, once, every symbol whose curated type this profile lacks."""
        if not unresolvable:
            return
        logger.debug(
            "%d symbol(s) fell back from their curated type because this "
            "profile defines no such type: %s",
            len(unresolvable),
            ", ".join(sorted(unresolvable)),
        )

    @staticmethod
    def _fwd_descriptor(name: str, *, kflag: bool) -> dict[str, Any]:
        """A reference to a forward-declared type, or void when it has no name.

        Paired with the tombstone loop in `_emit_user_types`, which emits a
        size-0 definition for exactly the named case. The two must agree: a
        reference this returns with a name that loop does not define is a
        dangling reference, and on the pure-BTF path that is a hard error.
        """
        if not name:
            return dict(_VOID_TYPE)
        return {"kind": "union" if kflag else "struct", "name": name}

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

    def _typedef_descriptor(
        self, type_id: int, target_id: int, depth: int
    ) -> dict[str, Any]:
        """The descriptor for a TYPEDEF: its own name, or its target's.

        dwarf2json keeps the typedef edge wherever the typedef names an
        aggregate -- `task_struct.alloc_lock` is `spinlock_t`, not `spinlock`,
        even though both exist as user_types -- because Volatility binds its
        extension classes (`kernel_cap_t`, `cpumask_t`, ...) by ISF type name.
        Chasing through would leave those classes unbound. Typedefs over
        scalars, pointers, arrays and enums are chased through as before,
        matching dwarf2json there too: `task_struct.pid` is plain `int`.
        """
        alias = self._typedef_aliases().get(type_id)
        if alias is None:
            return self._make_type_descriptor(target_id, depth + 1)
        resolved = self._btf.resolve_type(target_id)
        kind = "struct" if resolved.kind == BTFKind.STRUCT else "union"
        return {"kind": kind, "name": alias}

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
        if t.kind == BTFKind.TYPEDEF:
            result = self._typedef_descriptor(type_id, t.type_id, depth)
            self._descriptor_cache[type_id] = result
            return result

        if t.kind in (BTFKind.VOLATILE, BTFKind.CONST,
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
            # A *named* FWD gets a size-0 tombstone from `_emit_user_types`, so
            # referring to it by name resolves. A nameless one gets nothing:
            # that loop requires a truthy name, and rightly so. A FWD carries
            # no members and no size, so unlike an anonymous struct there is no
            # content to hash into a stable identity -- every nameless FWD in
            # the table would hash alike -- and a per-type_id `__fwd_7` would
            # be an entry nothing can ever refer to twice, differing between
            # two dumps of the same kernel whenever the BTF ordering does.
            # Void is what a nameless forward declaration actually tells us:
            # nothing. Emitting the reference without the definition is the one
            # option ruled out, because on the pure-BTF path the profile mode
            # is `reconstructed` and every dangling reference is a hard
            # validation error.
            result = self._fwd_descriptor(t.name, kflag=bool(t.kflag))
        elif t.kind == BTFKind.FUNC_PROTO:
            result = {"kind": "function"}
        else:
            result = {"kind": "base", "name": "void"}

        self._descriptor_cache[type_id] = result
        return result
