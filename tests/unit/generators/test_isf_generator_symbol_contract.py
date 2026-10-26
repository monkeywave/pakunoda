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
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core import vol3_contract
from pakunoda.core.isf_descriptors import descriptor_targets
from pakunoda.core.vol3_contract import ShapeDescriptor, resolve_symbol_type
from pakunoda.generators.isf_generator import (
    ISFGenerator,
    pkmap_count_descriptor,
    pkmap_element_count,
)
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable

VOID = {"kind": "base", "name": "void"}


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

    def array_(self, elem_type: int, nelems: int, index_type: int = 1) -> int:
        """A BTF ARRAY: ``btf_type`` followed by ``struct btf_array``."""
        return self._append(
            self._raw("", 3, 0, 0) + struct.pack("<III", elem_type, index_type, nelems)
        )

    def var_(self, name: str, type_id: int) -> int:
        """A BTF VAR -- how a *symbol's* type reaches the emitter from BTF.

        The trailing word is ``btf_var.linkage``; 1 is global.
        """
        return self._append(self._raw(name, 14, 0, type_id) + struct.pack("<I", 1))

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
    def test_kallsyms_num_syms_narrows_at_5_0(self, release: str, expected: str) -> None:
        """The corpus records the width change; the emitter must follow it."""
        assert _symbol_type(_table(), "kallsyms_num_syms", release=release) == {
            "kind": "base",
            "name": expected,
        }

    def test_unknown_release_takes_the_head_alternative(self) -> None:
        """No banner is not an error: every `KernelRange` contains an unknown
        release, so resolution degrades to declaration order."""
        assert _symbol_type(_table(), "kallsyms_num_syms") == {
            "kind": "base",
            "name": "unsigned int",
        }

    def test_unparseable_release_takes_the_head_alternative(self) -> None:
        """A banner that parsed to nothing is the same case as no banner."""
        assert _symbol_type(_table(), "kallsyms_num_syms", release="not-a-version") == {
            "kind": "base",
            "name": "unsigned int",
        }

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
            "kind": "base",
            "name": "long unsigned int",
        }

    def test_vmemmap_base_is_a_pointer_on_aarch64(self) -> None:
        """The flat map could only carry one of these two, and carried the
        x86_64 one -- which mistyped every aarch64 profile."""
        assert _symbol_type(_table(), "vmemmap_base", arch=AArch64Arch()) == {
            "kind": "pointer",
            "subtype": VOID,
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
            "kind": "struct",
            "name": "mod_tree_root",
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
            table,
            X86_64Arch(),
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
            "kind": "struct",
            "name": "tk_data",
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

    def test_an_unresolvable_shape_is_reported_once(self, caplog: pytest.LogCaptureFixture) -> None:
        """The contract had an applicable answer and the dump could not
        satisfy it -- which is exactly what the aggregate log line reports."""
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            _symbol_type(_table(), "tk_core", release="6.12.0-1-amd64")

        assert "tk_core" in caplog.text

    def test_a_symbol_the_contract_never_names_is_not_reported(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """ "No entry" is not "entry we could not satisfy"; conflating them
        would put a hundred thousand kallsyms names in the log line."""
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            _symbol_type(_table(), "some_random_symbol")

        assert "some_random_symbol" not in caplog.text


class TestNoSyntheticFormReachesTheOutput:
    """A `ShapeDescriptor` is an input to resolution, never an ISF descriptor."""

    _SHAPES_TABLE = (("", ["seq", "timekeeper"]),)

    def _isf(self) -> dict[str, Any]:
        return (
            ISFGenerator(
                _table(*self._SHAPES_TABLE),
                X86_64Arch(),
                symbols={"tk_core": 0xFFFF_1000},
                kernel_release="6.12.0-1-amd64",
            )
            .generate()
            .to_isf_dict()
        )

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
    def test_a_ksymtab_bound_stays_void_when_the_struct_is_absent(self, name: str) -> None:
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
    def test_the_base_typed_four_never_need_a_struct(self, name: str, element: str) -> None:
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


# --------------------------------------------------------------------------
# `pkmap_count`: the one symbol whose *type* Volatility's stacker consumes
# --------------------------------------------------------------------------

#: The element count Volatility reads off `pkmap_count` decides a paging layer,
#: not a plugin's output: `automagic/linux.py:79-86` picks
#: `intel.LinuxIntelPAE` for 512 or 2048 and `intel.LinuxIntel` (two-level)
#: otherwise. Both arms then take the DTB from `swapper_pg_dir`, so the count is
#: the whole of what this symbol contributes.
_PAE_COUNTS = (512, 2048)

#: What `_pkmap_count_type` emits when no evidence yields a count: an array
#: Volatility can read `.count` off, holding a length no real ``LAST_PKMAP``
#: takes, which reaches the two-level layer without crashing the stacker.
_PKMAP_TOMBSTONE = {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "int"}}

#: `pkmap_count`'s address in Debian 12 `6.1.0-50-686-pae`, kept because these
#: tests are about the *distance* to the next symbol and a real base address
#: makes the arithmetic legible against the System.map it came from.
_PKMAP_ADDRESS = 0xC1EE_0220


def _pkmap_type(
    *,
    span: int | None,
    table: BTFTypeTable | None = None,
    arch: Any = None,
) -> dict[str, Any]:
    """The `pkmap_count` descriptor a profile emits for a given symbol span.

    ``span`` is the distance in bytes from `pkmap_count` to the next symbol;
    ``None`` puts `pkmap_count` highest in the table, which is the case where
    the span says nothing at all.
    """
    symbols = {"pkmap_count": _PKMAP_ADDRESS}
    if span is not None:
        symbols["high_memory"] = _PKMAP_ADDRESS + span
    store = ISFGenerator(table or _table(), arch or X86_32Arch(), symbols=symbols).generate()
    descriptor: dict[str, Any] = store.symbols["pkmap_count"]["type"]
    return descriptor


def _pkmap_btf(elem_count: int | None) -> BTFTypeTable:
    """A table whose BTF VAR types `pkmap_count`.

    ``None`` gives the VAR a plain ``int`` -- a BTF answer that is *correct C*
    for a scalar and still useless here, because Volatility asks the descriptor
    for ``.count``.
    """
    builder = _Builder()
    int_id = builder.int_()
    target = int_id if elem_count is None else builder.array_(int_id, elem_count)
    builder.var_("pkmap_count", target)
    return builder.build()


class TestPkmapCountElementCount:
    """The count is measured from this dump, never assumed from the target.

    ``LAST_PKMAP`` dimensions ``static int pkmap_count[LAST_PKMAP]`` in
    ``mm/highmem.c`` and equals ``PTRS_PER_PTE`` on x86: 1024 two-level, 512
    with CONFIG_X86_PAE. That is a build option, so both values occur on i386
    and neither may be derived from the architecture. The distance to the next
    symbol is the measurement, and it is exact on both i386 ground truths.
    """

    @pytest.mark.parametrize(
        ("span", "count", "provenance"),
        [
            (2048, 512, "Debian 12 6.1.0-50-686-pae: high_memory at +2048"),
            (4096, 1024, "Debian lenny 2.6.26-2-686: last_pkmap_nr at +4096"),
            (8192, 2048, "Volatility's other PAE count, no image in corpus"),
        ],
    )
    def test_span_measures_last_pkmap(self, span: int, count: int, provenance: str) -> None:
        """Both live counts come straight out of a measured System.map span."""
        assert _pkmap_type(span=span) == {
            "kind": "array",
            "count": count,
            "subtype": {"kind": "base", "name": "int"},
        }, provenance

    @pytest.mark.parametrize("padding", [0, 1, 32, 63])
    def test_alignment_padding_below_the_slack_is_tolerated(self, padding: int) -> None:
        """A build that pads the next object away does not lose the count."""
        assert _pkmap_type(span=2048 + padding)["count"] == 512

    @pytest.mark.parametrize("span", [64, 2047, 2048 + 64, 5000, 4096 * 3])
    def test_a_span_matching_no_candidate_is_not_guessed_at(self, span: int) -> None:
        """Snapping a wide span down to the next candidate is the one error
        that matters: it would select the PAE layer on a two-level kernel and
        mistranslate every address. So an unaccountable span yields the
        tombstone instead."""
        assert _pkmap_type(span=span)["count"] == 0

    def test_the_highest_symbol_in_the_table_has_no_span(self) -> None:
        assert _pkmap_type(span=None)["count"] == 0

    def test_a_span_derived_count_beats_a_disagreeing_btf_var(self) -> None:
        """The span is a measurement of this kernel; precedence is pinned so a
        BTF blob carrying some other build's array cannot override it."""
        assert _pkmap_type(span=2048, table=_pkmap_btf(1024))["count"] == 512


class TestPkmapCountNeverCrashesTheStacker:
    """Whatever the evidence, the descriptor answers ``.count``.

    An untyped `pkmap_count` raises ``AttributeError: 'NoneType' object has no
    attribute 'count'`` inside `stack()` (`intermed.py:670-676` leaves ``type``
    at ``None``), and a `void`-typed one raises ``ObjectTemplate object has no
    attribute count``. Neither is caught, so neither degrades: no plugin runs
    at all. Only an ``array`` descriptor has a ``count``.
    """

    @pytest.mark.parametrize("span", [None, 0, 1, 2048, 4096, 5000, 1 << 20])
    def test_every_span_yields_a_counted_array(self, span: int | None) -> None:
        descriptor = _pkmap_type(span=span)
        assert descriptor["kind"] == "array"
        assert isinstance(descriptor["count"], int)
        assert descriptor["subtype"] == {"kind": "base", "name": "int"}

    def test_the_element_base_type_is_one_every_profile_defines(self) -> None:
        """``int`` is in `required_base_types`, so the reference resolves even
        on a profile whose BTF section recovered nothing."""
        store = ISFGenerator(
            _table(), X86_32Arch(), symbols={"pkmap_count": _PKMAP_ADDRESS}
        ).generate()
        subtype = store.symbols["pkmap_count"]["type"]["subtype"]
        assert subtype["name"] in store.base_types

    def test_a_btf_var_rescues_a_dump_whose_span_is_unusable(self) -> None:
        """BTF is the backstop, not the primary: it only speaks when the span
        cannot be accounted for."""
        assert _pkmap_type(span=None, table=_pkmap_btf(512)) == {
            "kind": "array",
            "count": 512,
            "subtype": {"kind": "base", "name": "int"},
        }

    def test_a_non_array_btf_var_is_refused(self) -> None:
        """A scalar BTF answer would crash the stacker exactly like void."""
        assert _pkmap_type(span=None, table=_pkmap_btf(None)) == _PKMAP_TOMBSTONE

    def test_the_tombstone_selects_the_two_level_layer(self) -> None:
        """The residual risk, stated as a test: an undeterminable count reads
        as non-PAE. That is what omitting the symbol would also do, minus the
        crash and minus the log line."""
        assert _pkmap_type(span=None)["count"] not in _PAE_COUNTS

    def test_an_undeterminable_count_is_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="pakunoda.generators.isf_generator"):
            _pkmap_type(span=None)
        assert any("LAST_PKMAP" in record.message for record in caplog.records)


class TestPkmapCountHandlingIsNarrow:
    """Nothing but this one name, on any architecture, changes behaviour."""

    def test_another_symbol_with_the_same_span_stays_void(self) -> None:
        """The span is only evidence about `pkmap_count`. A neighbouring
        symbol with an identical footprint is still typed by the contract, and
        the contract has nothing to say about `high_memory`."""
        store = ISFGenerator(
            _table(),
            X86_32Arch(),
            symbols={"pkmap_count": _PKMAP_ADDRESS, "high_memory": _PKMAP_ADDRESS + 2048},
        ).generate()
        assert store.symbols["high_memory"]["type"] == VOID

    @pytest.mark.parametrize("arch", [X86_64Arch(), AArch64Arch()])
    def test_a_64_bit_profile_is_untouched(self, arch: Any) -> None:
        """`pkmap_count` is a highmem symbol and exists only on 32-bit
        kernels, so the 64-bit legs -- both at measured parity with dwarf2json
        -- never reach this code. Pinned by emitting the symbol set a 64-bit
        dump actually has and asserting the profile is identical to one built
        by a generator that cannot see `pkmap_count` at all."""
        symbols = {"init_task": 0xFFFF_FFFF_8280_0000, "linux_banner": 0xFFFF_FFFF_8200_0000}
        store = ISFGenerator(_table(), arch, symbols=symbols).generate()
        assert set(store.symbols) == set(symbols)
        emitted = [entry["type"] for entry in store.symbols.values()]
        assert _PKMAP_TOMBSTONE not in emitted

    def test_the_same_span_yields_the_same_count_on_every_arch(self) -> None:
        """PAE is a build option, so the count may not vary with the
        `ArchDefinition` handed to the emitter."""
        counts = {
            _pkmap_type(span=2048, arch=arch)["count"]
            for arch in (X86_32Arch(), X86_64Arch(), AArch64Arch())
        }
        assert counts == {512}


class TestPkmapCountDescriptorIsCallableWithoutAnEmitter:
    """The decision is a module function because three legs need it.

    Only the BTF leg and the dwarfdump donor leg run through `ISFGenerator`.
    `profile_selector._apply_live_kallsyms` and
    `generators.vmcoreinfo_types` assemble their own symbol dicts, and both
    currently answer `pkmap_count` in a way Volatility's stacker cannot use --
    void in the first case, omission in the second. These tests pin the
    interface those legs can adopt, so the fix is one call and not a second
    implementation.
    """

    def test_a_bare_symbol_mapping_is_enough(self) -> None:
        symbols = {"pkmap_count": _PKMAP_ADDRESS, "high_memory": _PKMAP_ADDRESS + 2048}
        assert pkmap_count_descriptor(symbols)["count"] == 512

    def test_the_span_helper_is_usable_on_its_own(self) -> None:
        """A caller that wants the number rather than the descriptor -- to log
        it, or to decide something else -- does not have to build one."""
        assert pkmap_element_count({"pkmap_count": 0, "x": 4096}) == 1024
        assert pkmap_element_count({"pkmap_count": 0}) is None
        assert pkmap_element_count({"x": 4096}) is None

    def test_aliases_at_the_same_address_do_not_read_as_a_zero_span(self) -> None:
        """A symbol table may carry two names for one address; the span is the
        distance to the next *distinct* address."""
        symbols = {
            "pkmap_count": _PKMAP_ADDRESS,
            "__pkmap_count_alias": _PKMAP_ADDRESS,
            "high_memory": _PKMAP_ADDRESS + 2048,
        }
        assert pkmap_count_descriptor(symbols)["count"] == 512

    def test_a_caller_supplied_btf_type_is_the_backstop(self) -> None:
        btf_type = {"kind": "array", "count": 1024, "subtype": {"kind": "base", "name": "int"}}
        assert pkmap_count_descriptor({"pkmap_count": 0}, btf_type=btf_type) == btf_type

    def test_the_backstop_descriptor_is_copied_not_aliased(self) -> None:
        """The emitted dict is handed to a caller that may rewrite it in place,
        for the same reason `known_symbols.get_symbol_type` copies -- and
        `ISFGenerator._make_type_descriptor` caches its dicts, so the nested
        `subtype` needs the same protection as the outer descriptor."""
        btf_type = {"kind": "array", "count": 1024, "subtype": {"kind": "base", "name": "int"}}
        emitted = pkmap_count_descriptor({"pkmap_count": 0}, btf_type=btf_type)
        emitted["count"] = 512
        emitted["subtype"]["name"] = "long int"
        assert btf_type == {
            "kind": "array",
            "count": 1024,
            "subtype": {"kind": "base", "name": "int"},
        }

    def test_no_evidence_at_all_still_answers_with_an_array(self) -> None:
        assert pkmap_count_descriptor({"pkmap_count": 0}) == _PKMAP_TOMBSTONE
