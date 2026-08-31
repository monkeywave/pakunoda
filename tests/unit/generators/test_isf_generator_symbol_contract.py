"""`ISFGenerator` symbol typing, driven by `core.vol3_contract`.

The emitter used to type symbols from a flat ``name -> descriptor`` map, which
had one answer per symbol however much the corpus disagreed with itself. It now
asks the contract with this dump's kernel release, architecture and
already-emitted sections, so the scoped alternatives apply and shapes resolve.
These tests pin the four things that buys: release scoping, architecture
scoping, profile-driven selection among unscoped alternatives, and
`ShapeDescriptor` resolution against the BTF type table.

Kept apart from `test_isf_generator.py` because that file tests the BTF -> ISF
translation and this one tests a table lookup that happens to live in the same
class.
"""

from __future__ import annotations

import json
import logging
import struct
from typing import Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core import vol3_contract
from pakunoda.core.isf_descriptors import descriptor_targets
from pakunoda.core.vol3_contract import ShapeDescriptor, resolve_symbol_type
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable

VOID = {"kind": "base", "name": "void"}


def _make_btf_blob(types_data: bytes, strings_data: bytes) -> bytes:
    header = struct.pack(
        "<HBBI IIII", 0xEB9F, 1, 0, 24,
        0, len(types_data), len(types_data), len(strings_data),
    )
    return header + types_data + strings_data


class _Builder:
    """The few BTF shapes these tests need, addressed by name.

    A trimmed sibling of `test_isf_generator._BTFBuilder`: this file only ever
    needs an ``int`` and some structs, and importing across test modules to
    save ten lines would couple two files that otherwise share nothing.
    """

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

    def struct_(self, name: str, members: list[str], size: int = 8) -> int:
        """A STRUCT whose members are all ``int``, at ascending offsets.

        The member *types* never matter here -- shape matching reads names
        only -- so they are all type 1, which every table below defines first.
        """
        raw = self._raw(name, 4, len(members), size)
        for index, member in enumerate(members):
            raw += struct.pack("<III", self._off(member), 1, index * 32)
        return self._append(raw)

    def build(self) -> BTFTypeTable:
        return BTFParser().parse(_make_btf_blob(self._types, bytes(self._strings)))


def _table(*structs: tuple[str, list[str]]) -> BTFTypeTable:
    """A table holding ``int`` plus one STRUCT per ``(name, members)`` pair."""
    builder = _Builder()
    builder.int_()
    for name, members in structs:
        builder.struct_(name, members)
    return builder.build()


def _symbol_type(
    table: BTFTypeTable,
    symbol: str,
    *,
    arch: Any = None,
    release: str | None = None,
) -> dict[str, Any]:
    """The descriptor a one-symbol profile built from ``table`` emits."""
    store = ISFGenerator(
        table,
        arch or X86_64Arch(),
        symbols={symbol: 0xFFFF_0000},
        kernel_release=release,
    ).generate()
    result: dict[str, Any] = store.symbols[symbol]["type"]
    return result


class TestReleaseScopedAlternatives:
    """A symbol whose spelling changed at a known release."""

    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("6.12.0-1-amd64", "unsigned int"),
            ("5.10.0-21-amd64", "unsigned int"),
            ("5.0.0-13-generic", "unsigned int"),
            ("4.19.0-27-amd64", "long unsigned int"),
            ("3.10.0-1160.el7", "long unsigned int"),
        ],
    )
    def test_kallsyms_num_syms_narrows_at_5_0(
        self, release: str, expected: str
    ) -> None:
        """The corpus records the width change; the emitter must follow it."""
        assert _symbol_type(_table(), "kallsyms_num_syms", release=release) == {
            "kind": "base", "name": expected,
        }

    def test_unknown_release_takes_the_head_alternative(self) -> None:
        """No banner is not an error: every `KernelRange` contains an unknown
        release, so resolution degrades to declaration order."""
        assert _symbol_type(_table(), "kallsyms_num_syms") == {
            "kind": "base", "name": "unsigned int",
        }

    def test_unparseable_release_takes_the_head_alternative(self) -> None:
        """A banner that parsed to nothing is the same case as no banner."""
        assert _symbol_type(
            _table(), "kallsyms_num_syms", release="not-a-version"
        ) == {"kind": "base", "name": "unsigned int"}

    def test_release_selects_the_element_count_too(self) -> None:
        """`idt_table` keeps its element type across 5.10 and changes count,
        so a release-blind lookup gets the array length wrong."""
        table = _table(("gate_desc", ["offset_low"]))
        assert _symbol_type(table, "idt_table", release="4.19.0-27-amd64") == {
            "kind": "array",
            "subtype": {"kind": "struct", "name": "gate_desc"},
            "count": 0,
        }
        assert _symbol_type(table, "idt_table", release="6.12.0-1-amd64") == {
            "kind": "array",
            "subtype": {"kind": "struct", "name": "gate_desc"},
            "count": 256,
        }


class TestArchScopedAlternatives:
    """A symbol whose spelling differs between architectures."""

    def test_vmemmap_base_is_an_integer_on_x86_64(self) -> None:
        assert _symbol_type(_table(), "vmemmap_base", arch=X86_64Arch()) == {
            "kind": "base", "name": "long unsigned int",
        }

    def test_vmemmap_base_is_a_pointer_on_aarch64(self) -> None:
        """The flat map could only carry one of these two, and carried the
        x86_64 one -- which mistyped every aarch64 profile."""
        assert _symbol_type(_table(), "vmemmap_base", arch=AArch64Arch()) == {
            "kind": "pointer", "subtype": VOID,
        }


class TestProfileSelectsAmongUnscopedAlternatives:
    """Two spellings, no scope: only the dump in hand can choose."""

    def test_node_data_follows_whichever_name_the_profile_defines(self) -> None:
        """`pg_data_t` is a typedef of `struct pglist_data` and dwarf2json
        emits whichever the kernel's DWARF names, so both are correct and only
        `descriptor_resolves` can tell them apart."""
        via_typedef = _symbol_type(_table(("pg_data_t", ["node_id"])), "node_data")
        via_struct = _symbol_type(_table(("pglist_data", ["node_id"])), "node_data")

        assert via_typedef["subtype"]["subtype"]["name"] == "pg_data_t"
        assert via_struct["subtype"]["subtype"]["name"] == "pglist_data"

    def test_neither_spelling_present_falls_through_to_void(self) -> None:
        assert _symbol_type(_table(), "node_data") == VOID


class TestModTreeRegression:
    """`mod_tree` typed void broke six plugins on the 6.12 x86_64 dump."""

    def test_mod_tree_is_typed_when_the_profile_defines_the_struct(self) -> None:
        table = _table(("mod_tree_root", ["addr_min", "addr_max"]))
        assert _symbol_type(table, "mod_tree", release="6.12.0-1-amd64") == {
            "kind": "struct", "name": "mod_tree_root",
        }

    def test_mod_tree_stays_void_when_the_struct_is_absent(self) -> None:
        """The guard is not weakened by routing through the contract: a
        reference this profile cannot satisfy is still never emitted."""
        assert _symbol_type(_table(), "mod_tree", release="6.12.0-1-amd64") == VOID


class TestShapeMatching:
    """`ShapeDescriptor` resolution against the BTF type table."""

    _SHAPE = ShapeDescriptor(("seq", "timekeeper"))

    def _resolve(self, table: BTFTypeTable) -> dict[str, Any] | None:
        generator = ISFGenerator(table, X86_64Arch())
        return generator._resolve_shape(self._SHAPE)

    def test_exactly_one_candidate_resolves(self) -> None:
        table = _table(
            ("tk_data", ["seq", "timekeeper"]),
            ("unrelated", ["seq"]),
        )
        assert self._resolve(table) == {"kind": "struct", "name": "tk_data"}

    def test_a_superset_of_the_named_members_still_matches(self) -> None:
        """The shape names what the symbol's type must carry, not all it may
        carry -- a struct with extra fields is still the same struct."""
        table = _table(("tk_data", ["seq", "timekeeper", "shadow_timekeeper"]))
        assert self._resolve(table) == {"kind": "struct", "name": "tk_data"}

    def test_zero_candidates_resolve_to_nothing(self) -> None:
        assert self._resolve(_table(("timekeeper", ["offs_real"]))) is None

    def test_several_candidates_resolve_to_nothing(self) -> None:
        """Ambiguity is not broken by declaration order: a shape is evidence,
        and two structs carrying it say nothing about which one is meant."""
        table = _table(
            ("tk_data", ["seq", "timekeeper"]),
            ("other_tk", ["seq", "timekeeper"]),
        )
        assert self._resolve(table) is None

    def test_an_anonymous_match_resolves_to_its_synthetic_name(self) -> None:
        """The real 4.18--6.8 case: the struct has no name at all, so the
        answer is the `unnamed_<hash>` key `_emit_user_types` gives it."""
        table = _table(("", ["seq", "timekeeper"]))
        resolved = self._resolve(table)

        assert resolved is not None
        assert resolved["kind"] == "struct"
        assert resolved["name"].startswith("unnamed_")

    def test_the_synthetic_name_is_a_key_of_the_emitted_profile(self) -> None:
        """The name has to be one Volatility can look up, which means the one
        the same run writes into `user_types`."""
        table = _table(("", ["seq", "timekeeper"]))
        generator = ISFGenerator(table, X86_64Arch())
        store = generator.generate()
        resolved = generator._resolve_shape(self._SHAPE)

        assert resolved is not None
        assert resolved["name"] in store.user_types

    def test_repeated_lookups_do_not_share_one_dict(self) -> None:
        """Descriptors are handed to callers that may rewrite them in place,
        so two symbols with the same shape must not become aliases."""
        generator = ISFGenerator(_table(("tk_data", ["seq", "timekeeper"])), X86_64Arch())
        first = generator._resolve_shape(self._SHAPE)
        second = generator._resolve_shape(self._SHAPE)

        assert first == second
        assert first is not second


class TestTkCoreEndToEnd:
    """`tk_core` is the symbol shapes exist for; `linux.boottime` reads it."""

    def test_anonymous_tk_core_is_typed_on_a_pre_6_13_kernel(self) -> None:
        table = _table(
            ("", ["seq", "timekeeper"]),
            ("timekeeper", ["offs_real", "offs_boot"]),
        )
        store = ISFGenerator(
            table, X86_64Arch(),
            symbols={"tk_core": 0xFFFF_1000},
            kernel_release="6.12.0-1-amd64",
        ).generate()

        emitted = store.symbols["tk_core"]["type"]
        assert emitted["kind"] == "struct"
        assert emitted["name"].startswith("unnamed_")
        assert store.user_types[emitted["name"]]["fields"].keys() == {"seq", "timekeeper"}

    def test_tk_data_is_preferred_from_6_13(self) -> None:
        """From 6.13 the object has a real name, and the named alternative is
        the only one whose scope covers the release."""
        table = _table(("tk_data", ["seq", "timekeeper"]))
        assert _symbol_type(table, "tk_core", release="6.13.0-1-amd64") == {
            "kind": "struct", "name": "tk_data",
        }

    def test_the_shape_is_not_consulted_on_a_6_13_kernel(self) -> None:
        """Scope filtering runs before shape resolution, so an anonymous match
        cannot smuggle itself in past the release boundary."""
        table = _table(("", ["seq", "timekeeper"]))
        assert _symbol_type(table, "tk_core", release="6.13.0-1-amd64") == VOID

    def test_an_ambiguous_shape_leaves_tk_core_void(self) -> None:
        table = _table(
            ("", ["seq", "timekeeper"]),
            ("decoy", ["seq", "timekeeper", "extra"]),
        )
        assert _symbol_type(table, "tk_core", release="6.12.0-1-amd64") == VOID

    def test_an_unresolvable_shape_is_reported_once(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The contract had an applicable answer and the dump could not
        satisfy it -- which is exactly what the aggregate log line reports."""
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            _symbol_type(_table(), "tk_core", release="6.12.0-1-amd64")

        assert "tk_core" in caplog.text

    def test_a_symbol_the_contract_never_names_is_not_reported(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """"No entry" is not "entry we could not satisfy"; conflating them
        would put a hundred thousand kallsyms names in the log line."""
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            _symbol_type(_table(), "some_random_symbol")

        assert "some_random_symbol" not in caplog.text


class TestNoSyntheticFormReachesTheOutput:
    """A `ShapeDescriptor` is an input to resolution, never an ISF descriptor."""

    _SHAPES_TABLE = (("", ["seq", "timekeeper"]),)

    def _isf(self) -> dict[str, Any]:
        return ISFGenerator(
            _table(*self._SHAPES_TABLE),
            X86_64Arch(),
            symbols={"tk_core": 0xFFFF_1000},
            kernel_release="6.12.0-1-amd64",
        ).generate().to_isf_dict()

    def test_the_emitted_profile_is_json_serialisable(self) -> None:
        """The blunt instrument: a dataclass in the tree fails right here."""
        assert json.loads(json.dumps(self._isf()))["symbols"]["tk_core"]

    def test_no_descriptor_carries_a_shape_key(self) -> None:
        """`ShapeDescriptor`'s own field name must not appear as a descriptor
        key either, which is what a dict-ified shape would look like."""
        forbidden = {"members", "match_members", "shape", "kernel_range", "arch_scope"}
        for entry in self._isf()["symbols"].values():
            assert isinstance(entry["type"], dict)
            assert not forbidden & entry["type"].keys()

    def test_the_emitted_descriptor_is_a_well_formed_reference(self) -> None:
        """A shape names no ISF section; the struct it resolves to names one."""
        emitted = self._isf()["symbols"]["tk_core"]["type"]
        assert descriptor_targets(emitted)[0][0] == "user_types"

    def test_the_resolution_guard_is_never_shown_a_shape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`descriptor_resolves` speaks the descriptor grammar and nothing
        else, so a shape reaching it would be a silent false negative rather
        than a crash. Recorded rather than reasoned about."""
        seen: list[Any] = []
        real = vol3_contract.descriptor_resolves

        def recording(desc: Any, sections: Any) -> bool:
            seen.append(desc)
            return bool(real(desc, sections))

        monkeypatch.setattr(vol3_contract, "descriptor_resolves", recording)
        self._isf()

        assert seen
        assert all(isinstance(desc, dict) for desc in seen)
        assert not any(isinstance(desc, ShapeDescriptor) for desc in seen)

    def test_resolution_without_a_resolver_skips_the_shape(self) -> None:
        """The contract's own guarantee, independent of the emitter: a caller
        that supplies no resolver gets no shape back."""
        assert resolve_symbol_type("tk_core", release=(6, 12)) is None


class TestKallsymsMachineryRegression:
    """The nine symbols Volatility's kallsyms machinery reads, once typed.

    Same guard as `TestModTreeRegression`, one layer wider: five of the nine
    point at a struct the profile may not define, so they have to degrade to
    void on their own rather than emitting a reference nothing can resolve.
    """

    _KSYMTAB_NAMES = (
        "__start___ksymtab",
        "__stop___ksymtab",
        "__start___ksymtab_gpl",
        "__stop___ksymtab_gpl",
    )

    @staticmethod
    def _table_with_structs() -> BTFTypeTable:
        return _table(
            ("kernel_symbol", ["value_offset", "name_offset", "namespace_offset"]),
            ("latch_tree_root", ["tree"]),
        )

    @pytest.mark.parametrize("name", _KSYMTAB_NAMES)
    def test_a_ksymtab_bound_is_an_array_of_kernel_symbol(self, name: str) -> None:
        assert _symbol_type(self._table_with_structs(), name) == {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "struct", "name": "kernel_symbol"},
        }

    @pytest.mark.parametrize("name", _KSYMTAB_NAMES)
    def test_a_ksymtab_bound_stays_void_when_the_struct_is_absent(
        self, name: str
    ) -> None:
        """A profile with no `kernel_symbol` cannot resolve the reference."""
        assert _symbol_type(_table(), name) == VOID

    def test_bpf_tree_is_typed_when_the_profile_defines_the_struct(self) -> None:
        assert _symbol_type(self._table_with_structs(), "bpf_tree") == {
            "kind": "struct",
            "name": "latch_tree_root",
        }

    def test_bpf_tree_stays_void_when_the_struct_is_absent(self) -> None:
        """A kernel built without a BPF JIT has no `latch_tree_root` either."""
        assert _symbol_type(_table(), "bpf_tree") == VOID

    @pytest.mark.parametrize(
        ("name", "element"),
        [
            ("_sinittext", "char"),
            ("_einittext", "char"),
            ("_end", "char"),
            ("kallsyms_seqs_of_names", "unsigned char"),
        ],
    )
    def test_the_base_typed_four_never_need_a_struct(
        self, name: str, element: str
    ) -> None:
        """These four point at base types, which every profile synthesises.

        So unlike the five above they are non-void on an empty type table, and
        a BTF blob that happens to define `kernel_symbol` changes nothing.
        """
        expected = {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "base", "name": element},
        }
        assert _symbol_type(_table(), name) == expected
        assert _symbol_type(self._table_with_structs(), name) == expected
