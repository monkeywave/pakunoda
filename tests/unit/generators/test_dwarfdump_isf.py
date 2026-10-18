"""Tests for the donor-``module.dwarf`` ISF emitter.

The weight here is the same as in the parser's tests one directory over: a
measured table, asserted literally.  `MEASURED` holds the thirteen numbers
verified against raw memory for both i386 builds, and the point of restating
them at *this* layer is that they must survive the whole route -- DWARF text,
`DwarfProfile`, `DwarfTypeTable`, `ISFGenerator`, `TypeStore` -- and arrive in
the ISF ``user_types`` block that Volatility actually reads.  The parser being
right is necessary and not sufficient; a wrong bit-offset conversion or a
by-value member typed as a pointer loses the layout after the parser has
already got it right.

``comm`` is again the assertion to be careful with.  553 on the 2.6.26 build
is deliberately unaligned -- ``char comm[16]`` has alignment 1 and follows the
one-byte ``jit_keyring`` at +552 -- so anything that "corrects" it to 552 or
556 has broken the emitter.

Two fixture regimes, and what each can prove
--------------------------------------------
The committed fixtures under ``tests/fixtures/dwarf/`` are slices: they carry
``task_struct``, ``mm_struct``, ``list_head``, ``hlist_head`` and, on 4.19,
``cred`` and ``idr``.  They therefore prove the layout path, the bitfield
conversion, anonymous flattening, and -- because the other seventeen required
names arrive as tombstones -- that the tombstone route satisfies Volatility's
presence check on its own.  What they cannot prove is that a *whole* donor
defines all twenty-three genuinely, or that only 2.6.26 needs a synthesised
``cred``/``idr``.  That is asserted against the full originals, in the
env-gated classes at the bottom, which skip when the files are not present.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
from typing import Any

import pytest

from pakunoda.arch.registry import get_arch
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_SELECTED,
    VOL3_PRODUCER_NAME,
)
from pakunoda.core.type_store import TypeStore
from pakunoda.core.vol3_contract import (
    NET_SYMBOLS_TYPE_CLASS_GATE,
    PLUGIN_CONTRACTS,
    VOL_ARM64_FORK,
    VOL_LEGACY_CHECKOUT,
    VOL_PIP,
    VOL_STOCK_DEVELOP,
    mandatory_type_class_names,
    raising_type_class_names,
)
from pakunoda.errors import GenerationError
from pakunoda.generators.dwarfdump_isf import (
    PLUGIN_ROOT_TYPES,
    REQUIRED_TYPE_CLASSES,
    TOMBSTONED_IF_ABSENT,
    DwarfTypeTable,
    _Mode,
    _TypeTableBuilder,
    build_dwarfdump_type_store,
    generate_dwarfdump_isf,
    missing_required_types,
)
from pakunoda.generators.isf_generator import required_base_types
from pakunoda.generators.isf_validator import dangling_type_references, validate_isf
from pakunoda.generators.vmcoreinfo_types import _gate_type_names
from pakunoda.parsers.btf.kinds import (
    BTF_INT_BOOL,
    BTF_INT_CHAR,
    BTF_INT_SIGNED,
    BTFKind,
)
from pakunoda.recovery.dwarfdump_profile import (
    PROVENANCE,
    DwarfMember,
    DwarfProfile,
    load_dwarfdump,
    parse_dwarfdump,
)

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "dwarf"
DECIMAL_FIXTURE = FIXTURES / "debian_2_6_26_i386.dwarf"
HEX_FIXTURE = FIXTURES / "debian_4_19_i686.dwarf"
BOTH_FIXTURES = [DECIMAL_FIXTURE, HEX_FIXTURE]

#: Full donor files, outside the repo.  Same discovery convention the parser's
#: tests use: the 2.6.26 original sits at a fixed path, and the 4.19 one lives
#: in a zip, so it is named by an environment variable.
FULL_DECIMAL = (
    pathlib.Path.home()
    / "Downloads"
    / "temp_extract_dir 2"
    / "Ulysses"
    / "Debian5_26"
    / "volatility-master"
    / "tools"
    / "linux"
    / "module.dwarf"
)
FULL_HEX_ENV = "PAKUNODA_DWARF_419"

#: The CentOS 7 3.10.0-1062 donor, on which both closure defects were
#: measured.  Same fixed-path convention as `FULL_DECIMAL`; it is a 620-
#: aggregate x86-64 donor rather than an i386 one, so only the closure
#: properties are asserted against it, never the i386 layout table.
FULL_CENTOS = (
    pathlib.Path.home()
    / "Downloads"
    / "temp_extract_dir 2"
    / "temp_extract_dir"
    / "Centos7.3.10.1062"
    / "module.dwarf"
)

#: The gate.  Thirteen values per build, verified against raw memory.
MEASURED: dict[str, dict[str, Any]] = {
    "debian_2_6_26_i386": {
        "task_struct_size": 1052,
        "offsets": {
            "comm": 553,
            "pid": 272,
            "tgid": 276,
            "tasks": 212,
            "mm": 236,
            "active_mm": 240,
            "files": 732,
            "fs": 728,
        },
        # `cred` arrived in 2.6.29; this build keeps `uid` inline, and the
        # required-type entry is therefore a synthesised tombstone.
        "cred_offset": None,
        "uid_offset": 468,
        "list_head_size": 8,
        "synthesised": ("cred", "idr"),
    },
    "debian_4_19_i686": {
        "task_struct_size": 6016,
        "offsets": {
            "comm": 1164,
            "pid": 908,
            "tgid": 912,
            "tasks": 748,
            "mm": 788,
            "active_mm": 792,
            "files": 1208,
            "fs": 1204,
        },
        "cred_offset": 1160,
        "uid_offset": None,
        "list_head_size": 8,
        "synthesised": (),
    },
}

I386 = get_arch("i386")
assert I386 is not None


def _expected(path: pathlib.Path) -> dict[str, Any]:
    return MEASURED[path.stem]


def _store(path: pathlib.Path, **kwargs: Any) -> TypeStore:
    return build_dwarfdump_type_store(load_dwarfdump(path), I386, **kwargs)


def _fields(store: TypeStore, type_name: str) -> dict[str, Any]:
    return dict(store.user_types[type_name]["fields"])


def _offset(store: TypeStore, type_name: str, member: str) -> int | None:
    field = _fields(store, type_name).get(member)
    return None if field is None else int(field["offset"])


def _bitfields(store: TypeStore) -> list[tuple[str, str, dict[str, Any]]]:
    """Every emitted ISF bitfield, as ``(type, field, field-definition)``."""
    return [
        (type_name, field_name, definition)
        for type_name, type_def in store.user_types.items()
        for field_name, definition in type_def["fields"].items()
        if definition["type"].get("kind") == "bitfield"
    ]


def _anonymous_fields(store: TypeStore) -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (type_name, field_name, definition)
        for type_name, type_def in store.user_types.items()
        for field_name, definition in type_def["fields"].items()
        if definition.get("anonymous")
    ]


def _tombstones(store: TypeStore) -> set[str]:
    """`user_types` keys carrying a size-0, field-less definition."""
    return {
        name
        for name, definition in store.user_types.items()
        if definition["size"] == 0 and not definition["fields"]
    }


# --- The measured table, both dialects ---------------------------------------


@pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
class TestMeasuredGroundTruth:
    """The thirteen gate values, read out of the emitted ISF."""

    def test_task_struct_size_survives_the_whole_route(self, path: pathlib.Path) -> None:
        store = _store(path)
        assert store.user_types["task_struct"]["size"] == (_expected(path)["task_struct_size"])

    def test_every_measured_member_offset_survives(self, path: pathlib.Path) -> None:
        store = _store(path)
        emitted = {
            member: _offset(store, "task_struct", member) for member in _expected(path)["offsets"]
        }
        assert emitted == _expected(path)["offsets"]

    def test_comm_keeps_its_unaligned_offset(self, path: pathlib.Path) -> None:
        """553 and 1164 are both odd multiples of 4 at best; neither is padded.

        Called out separately from the table above because a rounding bug
        would move only this member and would still leave the parametrised
        dict assertion failing on one key out of eight -- which reads as a
        typo rather than as the systematic error it would be.
        """
        store = _store(path)
        assert _offset(store, "task_struct", "comm") == (_expected(path)["offsets"]["comm"])

    def test_comm_is_a_sixteen_byte_char_array(self, path: pathlib.Path) -> None:
        """The type, not just the offset: Volatility reads this as a string."""
        assert _fields(_store(path), "task_struct")["comm"]["type"] == {
            "kind": "array",
            "subtype": {"kind": "base", "name": "char"},
            "count": 16,
        }

    def test_cred_is_present_only_where_the_kernel_has_one(self, path: pathlib.Path) -> None:
        store = _store(path)
        assert _offset(store, "task_struct", "cred") == _expected(path)["cred_offset"]

    def test_uid_is_inline_only_on_the_pre_cred_kernel(self, path: pathlib.Path) -> None:
        store = _store(path)
        assert _offset(store, "task_struct", "uid") == _expected(path)["uid_offset"]

    def test_list_head_is_two_four_byte_pointers(self, path: pathlib.Path) -> None:
        """8, not 16: these are 32-bit kernels.

        The synthetic ``list_head`` the research leg injects is 16 bytes
        because it hardcodes LP64.  This leg reads the donor instead, so the
        number has to come out at half that or every list walk strides wrong.
        """
        store = _store(path)
        list_head = store.user_types["list_head"]
        assert list_head["size"] == _expected(path)["list_head_size"]
        assert set(list_head["fields"]) == {"next", "prev"}
        assert list_head["fields"]["prev"]["offset"] == 4

    def test_tasks_is_an_embedded_list_head_not_a_pointer(self, path: pathlib.Path) -> None:
        """The by-value/by-pointer distinction, at the member that needs it.

        ``task_struct.tasks`` *is* the pair, and Volatility walks it in place.
        Typing it as a pointer would claim 4 bytes where 8 are consumed and
        would expose only ``next``, so every backwards walk reads the wrong
        word -- the defect the research leg's `_FIELD_TYPE_MAP` comment
        records having made.
        """
        assert _fields(_store(path), "task_struct")["tasks"]["type"] == {
            "kind": "struct",
            "name": "list_head",
        }


# --- Volatility's presence contract ------------------------------------------


class TestTheRootSet:
    """A guard on the constant itself, not on an emission."""

    def test_the_root_set_is_the_contract_and_not_a_copy_of_it(self) -> None:
        """The set is derived, so the assertion names the source, not a count.

        This replaces a bare ``len(...) == 23``, and the replacement is the
        point. A count assertion fails on any legitimate contract change
        without saying which name moved -- and it passed for as long as the
        tuple was a stale literal, because the literal and the number went
        stale together. Diffing against the contract cannot do that: the two
        are the same object.
        """
        assert REQUIRED_TYPE_CLASSES == mandatory_type_class_names()  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
        assert len(set(REQUIRED_TYPE_CLASSES)) == len(REQUIRED_TYPE_CLASSES)
        assert "task_struct" in REQUIRED_TYPE_CLASSES

    def test_the_gate_is_the_union_over_supported_volatility_builds(self) -> None:
        """Per-build counts, measured off the four checkouts on this machine.

        A profile is emitted once and read by whichever build the reader has,
        so the emitter takes the union.  ``module_sect_attr`` is the whole
        reason: mandatory on pip 2.27.0 (which ``pyproject.toml`` pins),
        demoted to ``optional_set_type_class`` from 2.27.1 on, and absent from
        the 2.10.0 arm64 fork's gate entirely.  Its omission made every i386
        donor profile unloadable on the pinned build while loading cleanly on
        the 2.28.2 evaluation fork.
        """
        assert len(mandatory_type_class_names([VOL_ARM64_FORK])) == 22
        assert len(mandatory_type_class_names([VOL_PIP])) == 24
        assert len(mandatory_type_class_names([VOL_LEGACY_CHECKOUT])) == 23
        assert len(mandatory_type_class_names([VOL_STOCK_DEVELOP])) == 23
        assert len(REQUIRED_TYPE_CLASSES) == 24
        assert "module_sect_attr" in REQUIRED_TYPE_CLASSES
        assert "module_sect_attr" not in mandatory_type_class_names([VOL_STOCK_DEVELOP])

    def test_the_two_pre_btf_legs_answer_the_gate_identically(self) -> None:
        """Zero symmetric difference, by construction rather than by luck.

        `generators.vmcoreinfo_types` derived this set and this module
        restated it as a literal.  They agreed at 23 names each until the
        literal went stale, so the guard is that both now read one function.
        """
        assert frozenset(REQUIRED_TYPE_CLASSES) == _gate_type_names()

    def test_optional_bindings_are_not_in_the_load_gate(self) -> None:
        """``optional_set_type_class`` names degrade a plugin, not the load.

        They are absent from `REQUIRED_TYPE_CLASSES`, which is the load-time
        contract -- and *present* in `PLUGIN_ROOT_TYPES`, which is the emission
        root set.  The distinction is the fix for the dropped ``struct
        module``: loadability never wanted these names, and the plugins that
        walk them always did.
        """
        for optional in ("module", "mount", "kernel_cap_t", "timespec64"):
            assert optional not in REQUIRED_TYPE_CLASSES
            assert optional in PLUGIN_ROOT_TYPES

    def test_the_emission_root_set_extends_the_load_gate(self) -> None:
        """A prefix, so a reader diffing the wider set sees the gate first."""
        assert PLUGIN_ROOT_TYPES[: len(REQUIRED_TYPE_CLASSES)] == REQUIRED_TYPE_CLASSES
        assert set(PLUGIN_ROOT_TYPES) > set(REQUIRED_TYPE_CLASSES)
        assert len(set(PLUGIN_ROOT_TYPES)) == len(PLUGIN_ROOT_TYPES)

    def test_every_emission_root_is_a_type_some_contract_reads(self) -> None:
        """The bound on the widening: named by a contract, not merely present.

        Without this the root set's honest failure mode is drifting into
        "every aggregate the donor has", which is the closure bound this leg
        exists to keep.
        """
        named: set[str] = set()
        for contract in PLUGIN_CONTRACTS.values():
            for requirement in contract.types:
                named |= set(requirement.alternatives)
        assert set(PLUGIN_ROOT_TYPES) <= named


@pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
class TestRequiredTypePresence:
    def test_all_twenty_three_required_types_are_present(self, path: pathlib.Path) -> None:
        assert missing_required_types(_store(path)) == ()

    def test_missing_required_types_names_what_was_dropped(self, path: pathlib.Path) -> None:
        """The reporting helper answers about the store it is handed."""
        store = _store(path)
        del store.user_types["idr"]
        assert missing_required_types(store) == ("idr",)

    def test_missing_required_types_honours_a_narrower_root_set(self, path: pathlib.Path) -> None:
        assert missing_required_types(_store(path), roots=("no_such_type",)) == ("no_such_type",)

    def test_a_tombstone_counts_as_present(self, path: pathlib.Path) -> None:
        """Presence, not shape, is what the load-time check tests.

        The fixtures are slices, so most of the twenty-three arrive as
        tombstones -- which makes this the assertion that the tombstone route
        satisfies Volatility on its own.
        """
        store = _store(path)
        tombstoned = _tombstones(store) & set(REQUIRED_TYPE_CLASSES)
        assert tombstoned, "expected the sliced fixture to tombstone some required types"
        for name in tombstoned:
            assert store.user_types[name] == {
                "kind": "struct",
                "size": 0,
                "fields": {},
            }


# --- Absent types are synthesised, not refused -------------------------------


class TestSynthesisedTombstones:
    def test_the_pre_cred_kernel_gets_a_cred_tombstone(self) -> None:
        """2.6.26 has no ``struct cred`` at all; Volatility still needs the key."""
        store = _store(DECIMAL_FIXTURE)
        assert load_dwarfdump(DECIMAL_FIXTURE).aggregate("cred") is None
        assert store.user_types["cred"] == {"kind": "struct", "size": 0, "fields": {}}

    def test_the_419_donor_defines_cred_and_idr_for_real(self) -> None:
        store = _store(HEX_FIXTURE)
        for name in ("cred", "idr"):
            assert store.user_types[name]["fields"], f"{name} should be a real struct"

    def test_a_profile_defining_none_of_them_still_emits_all_twenty_three(
        self,
    ) -> None:
        """The floor: an empty donor yields a loadable, entirely hollow profile.

        Not a hypothetical -- it is what a truncated or wrong-kernel donor
        looks like, and the disposition has to be "loads and finds nothing"
        rather than "raises during symbol-table construction".
        """
        store = build_dwarfdump_type_store(_empty_profile(), I386)
        assert missing_required_types(store) == ()
        assert _tombstones(store) >= set(REQUIRED_TYPE_CLASSES)


class TestTheSecondTypeClassGate:
    """Defect 1: an absent root that Volatility binds mandatorily vanished.

    ``NetSymbols.apply`` is a mandatory ``set_type_class`` gate that runs when
    a network plugin *starts* rather than when the table loads, so its names
    were never in `REQUIRED_TYPE_CLASSES` -- and `_TypeTableBuilder.build`
    only tombstoned that set. Every other root absent from the donor was
    emitted as no key at all, and Volatility then died binding a name that is
    simply not in ``user_types``.
    """

    def test_the_tombstone_set_is_both_gates_and_not_a_copy_of_either(self) -> None:
        assert raising_type_class_names() == TOMBSTONED_IF_ABSENT
        assert TOMBSTONED_IF_ABSENT[: len(REQUIRED_TYPE_CLASSES)] == REQUIRED_TYPE_CLASSES
        assert set(TOMBSTONED_IF_ABSENT) > set(REQUIRED_TYPE_CLASSES)

    def test_an_absent_network_gate_type_gets_a_key_rather_than_nothing(self) -> None:
        """The measured failure: ``ValueError: ... SymbolTable: inet6_ifaddr``.

        Reported against Volatility 2.28.2 on the CentOS 7 3.10 donor, which
        carries nine of ``NetSymbols.apply``'s ten names. The tenth was
        declared an optional root, so no key was emitted, so `linux.sockstat`
        raised on a profile that loads and lists processes correctly.
        """
        store = build_dwarfdump_type_store(_empty_profile(), I386)
        for name in NET_SYMBOLS_TYPE_CLASS_GATE:
            assert store.user_types[name] == {"kind": "struct", "size": 0, "fields": {}}

    def test_absence_stays_absence_wherever_volatility_reads_it(self) -> None:
        """The other half of the fix, and the reason it is not the whole root set.

        Volatility reads ``has_type`` as a dispatch signal: ``kmsg.py:375``
        picks the pre-5.10 printk path on ``not has_type("printk_ringbuffer")``,
        ``kallsyms.py:1260`` returns early on ``not has_type("ftrace_ops")``,
        ``check_idt.py:71`` gates the IDT walk on ``gate_desc``. A tombstone
        there answers "this kernel has one" and sends the plugin into a branch
        that dereferences an empty struct, which is a regression rather than a
        fix -- so an absent root outside both gates still emits no key.
        """
        store = build_dwarfdump_type_store(_empty_profile(), I386)
        for dispatched_on in (
            "ftrace_ops",
            "ftrace_mod_map",
            "gate_desc",
            "printk_ringbuffer",
            "xarray",
        ):
            assert dispatched_on in PLUGIN_ROOT_TYPES, dispatched_on
            assert dispatched_on not in store.user_types, dispatched_on

    def test_the_second_gate_refuses_no_donor_the_first_one_accepts(self) -> None:
        """Nothing became mandatory: `missing_required_types` is unmoved.

        The alternative fix -- adding ``inet6_ifaddr`` to ``TYPE_CLASS_GATE``
        -- would have made it flow into `mandatory_type_class_names`, and a
        donor that converts today would start being refused. A tombstone
        satisfies Volatility's name binding without claiming the type is
        required.
        """
        assert "inet6_ifaddr" not in REQUIRED_TYPE_CLASSES
        store = build_dwarfdump_type_store(_empty_profile(), I386)
        del store.user_types["inet6_ifaddr"]
        assert missing_required_types(store) == ()


class TestTheOneHopClosure:
    """Defect 2: the pointer bound tombstoned types the donor fully defines.

    A size-0 entry is Volatility's spelling for "this kernel has no such
    type". Emitting one for a struct the donor describes is a wrong answer
    that looks right: ``has_type`` says yes and the first field access raises
    ``AttributeError: StructType has no attribute: ...``.
    """

    def test_a_pointee_the_donor_describes_gets_its_real_layout(self) -> None:
        store = build_dwarfdump_type_store(_one_hop_profile(), I386, roots=("holder",))
        assert store.user_types["described"]["size"] == 8
        assert set(store.user_types["described"]["fields"]) == {"x", "down"}

    def test_a_pointee_the_donor_does_not_describe_stays_a_tombstone(self) -> None:
        """``audit_context`` is the corpus case: opaque on every donor.

        The promotion is conditioned on the donor really having a definition,
        so an opaque pointee still gets the honest size-0 answer rather than
        an invented layout.
        """
        store = build_dwarfdump_type_store(_one_hop_profile(), I386, roots=("holder",))
        assert store.user_types["opaque"] == {"kind": "struct", "size": 0, "fields": {}}

    def test_the_bound_is_moved_one_hop_and_not_removed(self) -> None:
        """One pass over the root walk's tombstones, not a fixed point.

        ``deeper`` is two pointer hops from the root, so it is reached only by
        the promoted ``described`` and is not itself promoted. Iterating would
        emit every aggregate the donor reaches, which is the "every type the
        donor has" outcome this leg exists to avoid.
        """
        profile = _one_hop_profile()
        assert profile.aggregate("deeper") is not None
        store = build_dwarfdump_type_store(profile, I386, roots=("holder",))
        assert store.user_types["deeper"] == {"kind": "struct", "size": 0, "fields": {}}

    def test_the_closure_still_stops_far_short_of_the_donor(self) -> None:
        """The promotion may not turn the root set into "every aggregate"."""
        profile = load_dwarfdump(HEX_FIXTURE)
        store = build_dwarfdump_type_store(profile, I386)
        assert len(store.user_types) < 4 * len(PLUGIN_ROOT_TYPES) + len(profile.aggregates)

    def test_no_promoted_definition_leaves_a_dangling_reference(self) -> None:
        """A promoted struct reaches new pointees; each still needs a key."""
        report = dangling_type_references(
            build_dwarfdump_type_store(_one_hop_profile(), I386, roots=("holder",)).to_isf_dict()
        )
        assert report.authored == {} and report.inherited == {}


# --- Schema and reference integrity ------------------------------------------


@pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
class TestIsfValidity:
    def test_the_emitted_profile_validates_against_the_schema(self, path: pathlib.Path) -> None:
        result = validate_isf(_store(path).to_isf_dict(), check_schema=True)
        assert result.errors == []
        assert result.is_valid

    def test_no_type_descriptor_dangles(self, path: pathlib.Path) -> None:
        """Every name a descriptor reaches for is defined in the same profile.

        The property the pointee-tombstone rule exists to preserve: pruning
        the closure at a pointer is only sound because the pruned type still
        gets a named entry.
        """
        report = dangling_type_references(_store(path).to_isf_dict())
        assert report.authored == {}
        assert report.inherited == {}

    def test_generate_dwarfdump_isf_returns_the_same_document(self, path: pathlib.Path) -> None:
        profile = load_dwarfdump(path)
        wrapped = generate_dwarfdump_isf(profile, I386)
        direct = build_dwarfdump_type_store(profile, I386).to_isf_dict()
        del wrapped["metadata"]["producer"]["datetime"]
        del direct["metadata"]["producer"]["datetime"]
        assert wrapped == direct


# --- Base types --------------------------------------------------------------


@pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
class TestBaseTypes:
    def test_the_architecture_required_set_is_present(self, path: pathlib.Path) -> None:
        store = _store(path)
        assert set(required_base_types(I386)) <= set(store.base_types)

    def test_pointer_and_long_are_four_bytes_on_i386(self, path: pathlib.Path) -> None:
        """The arch table stays authoritative where the donor also has an answer.

        `ISFGenerator._emit_btf_base_types` only adds a name
        `required_base_types` has not claimed, so a donor's own ``long int``
        cannot narrow or widen the architecture's.
        """
        store = _store(path)
        assert store.base_types["pointer"]["size"] == 4
        assert store.base_types["long int"]["size"] == 4
        assert store.base_types["long unsigned int"]["size"] == 4

    def test_the_long_alias_enums_reference_exists(self, path: pathlib.Path) -> None:
        assert "long" in _store(path).base_types

    def test_every_base_type_carries_the_architecture_endianness(self, path: pathlib.Path) -> None:
        store = _store(path)
        assert {b["endian"] for b in store.base_types.values()} == {"little"}

    def test_donor_only_spellings_are_added_and_nothing_else(self, path: pathlib.Path) -> None:
        """The donor uses names the arch table does not, and they must resolve.

        A subset rather than an equality, because the fixtures are slices and
        reach fewer base types than the whole file: the 2.6.26 slice adds only
        ``signed char`` and the 4.19 slice adds none, while both full donors
        add exactly the pair below.  The equality is asserted where it holds,
        in `_assert_full_donor`.
        """
        store = _store(path)
        extra = set(store.base_types) - set(required_base_types(I386))
        assert extra <= {"short int", "signed char"}


class TestDonorBaseTypeEncodings:
    def test_a_float_encoding_becomes_a_float_base_type(self) -> None:
        """``DW_ATE_float`` is the one encoding that is not an integer.

        Neither i386 donor declares one -- a kernel module compiled without
        floating point -- but a donor from a kernel that does must not have
        its ``double`` emitted as an 8-byte integer, because the ISF ``kind``
        is what decides how Volatility decodes the bytes.
        """
        store = build_dwarfdump_type_store(_float_profile(), I386, roots=("holder",))
        assert store.base_types["double"] == {
            "size": 8,
            "signed": False,
            "kind": "float",
            "endian": "little",
        }

    def test_an_unknown_encoding_degrades_to_an_unsigned_integer(self) -> None:
        """The declared size is kept, which is the part that strides arrays.

        Dropping the type would dangle every reference to it; guessing a sign
        only changes how a value prints.  ``DW_ATE_UTF`` is a real DWARF 4
        encoding this table does not model.
        """
        store = build_dwarfdump_type_store(_unknown_encoding_profile(), I386, roots=("holder",))
        assert store.base_types["char16_t"] == {
            "size": 2,
            "signed": False,
            "kind": "int",
            "endian": "little",
        }
        assert _fields(store, "holder")["wide"]["type"] == {
            "kind": "base",
            "name": "char16_t",
        }

    def test_a_signed_char_is_emitted_as_a_signed_char(self) -> None:
        """``DW_ATE_signed_char`` sets both the signed and the char BTF bits.

        Getting only the sign bit would type it ``int`` and lose the fact that
        Volatility should render it as text.  ``signed char`` is a donor-only
        spelling -- `required_base_types` carries ``char`` and ``unsigned
        char`` but not this one -- so it is the encoding mapping's own output.
        """
        store = _store(DECIMAL_FIXTURE)
        assert store.base_types["signed char"] == {
            "size": 1,
            "signed": True,
            "kind": "char",
            "endian": "little",
        }


# --- Bitfields ---------------------------------------------------------------


class TestBitfields:
    """The DWARF 2/3 MSB-relative conversion, at the layer that ships it."""

    def test_the_fixtures_exercise_the_bitfield_path(self) -> None:
        """Guards the premise of every assertion below."""
        assert _bitfields(_store(DECIMAL_FIXTURE))
        assert _bitfields(_store(HEX_FIXTURE))

    def test_a_first_bitfield_in_its_unit_lands_at_bit_zero(self) -> None:
        """``task_struct.sched_reset_on_fork``: raw ``DW_AT_bit_offset`` 0x1f.

        Storage unit 4 bytes, width 1, so the LSB-relative position is
        ``32 - 31 - 1 == 0`` at byte 864.  Emitting the raw 31 would put it in
        the unit's top byte and read a different flag entirely.
        """
        field = _fields(_store(HEX_FIXTURE), "task_struct")["sched_reset_on_fork"]
        assert field["offset"] == 864
        assert field["type"] == {
            "kind": "bitfield",
            "bit_length": 1,
            "bit_position": 0,
            "type": {"kind": "base", "name": "unsigned int"},
        }

    def test_a_mid_unit_bitfield_normalises_across_a_byte_boundary(self) -> None:
        """Three consecutive bitfields out of one 4-byte unit, at byte 4.

        The DWARF lines in `_gdt_descriptor_profile` are quoted verbatim from
        the 2.6.26 donor's ``desc_struct`` -- the x86 GDT descriptor, whose
        second word packs ``base1:8, type:4, s:1, ...``.  The unit is not in
        the committed fixture slice, so it is restated here rather than
        asserted through a store, which also makes the arithmetic legible:

        * ``base1``  raw bit_offset 24, width 8 -> ``32-24-8 = 0``  -> byte 4, bit 0
        * ``type``   raw bit_offset 20, width 4 -> ``32-20-4 = 8``  -> byte 5, bit 0
        * ``s``      raw bit_offset 19, width 1 -> ``32-19-1 = 12`` -> byte 5, bit 4

        The last two are the ones that matter: `ISFGenerator` splits the total
        with ``//8`` and ``%8``, which moves the offset forward past the
        storage unit's first byte.  On a little-endian target byte 5 bit 4 and
        byte 4 bit 12 name one position, so this is correct rather than merely
        close -- and it is why `bit_position` is told the byte order.
        """
        store = build_dwarfdump_type_store(_gdt_descriptor_profile(), I386, roots=("desc_struct",))
        fields = _fields(store, "desc_struct")
        positions = {
            name: (fields[name]["offset"], fields[name]["type"]["bit_position"])
            for name in ("base1", "type", "s")
        }
        assert positions == {"base1": (4, 0), "type": (5, 0), "s": (5, 4)}
        assert fields["s"]["type"]["bit_length"] == 1
        assert fields["base1"]["type"]["bit_length"] == 8

    def test_a_bitfield_only_ever_wraps_a_base_type_or_an_enum(self) -> None:
        """ISF 6.2.0 forbids anything else inside a ``bitfield``.

        A violation is not a degraded field: Volatility raises while
        constructing the symbol table, so the whole profile is unloadable.
        """
        for path in BOTH_FIXTURES:
            for _, _, definition in _bitfields(_store(path)):
                assert definition["type"]["type"]["kind"] in ("base", "enum")

    def test_a_bitfield_with_no_storage_size_degrades_to_a_plain_field(self) -> None:
        """`DwarfMember.bit_position` refuses without an anchor; we degrade.

        An approximate field at the recorded offset is readable.  A bitfield
        with an invented storage width is a wrong answer that looks right.
        """
        builder = _TypeTableBuilder(_empty_profile(), little_endian=True)
        unanchored = DwarfMember(name="flag", type_ref=None, offset=12, bit_size=3, bit_offset=5)
        assert builder._member_position(unanchored) == (96, 0)

    def test_a_big_endian_target_keeps_the_dwarf_bit_offset(self) -> None:
        """DWARF already counts from the first-transmitted bit there.

        Asserted through the builder rather than through an architecture,
        because no big-endian donor exists to read: the point is that the byte
        order is a parameter and not a constant.
        """
        builder = _TypeTableBuilder(_empty_profile(), little_endian=False)
        member = DwarfMember(
            name="flag",
            type_ref=None,
            offset=4,
            bit_size=3,
            bit_offset=5,
            storage_size=4,
        )
        assert builder._member_position(member) == (4 * 8 + 5, 3)


# --- Anonymous members -------------------------------------------------------


class TestAnonymousMembers:
    """Flattening, not dropping -- a named prototype defect."""

    def test_the_fixture_exercises_the_anonymous_path(self) -> None:
        assert _anonymous_fields(_store(HEX_FIXTURE))

    def test_an_anonymous_member_is_marked_and_keeps_its_aggregate(self) -> None:
        """The type reference is kept, not dropped, and it resolves.

        Filtered to the aggregate-typed ones because the fixture is a slice:
        three of its five anonymous members point at DIEs the slice does not
        carry, so they type ``void``.  The full donor resolves all of them --
        `_assert_full_donor` asserts that -- and the ``void`` degradation is
        covered separately below.
        """
        store = _store(HEX_FIXTURE)
        aggregate_typed = [
            (type_name, field_name, definition)
            for type_name, field_name, definition in _anonymous_fields(store)
            if definition["type"]["kind"] in ("struct", "union")
        ]
        assert aggregate_typed
        for type_name, field_name, definition in aggregate_typed:
            assert definition["anonymous"] is True
            assert field_name.startswith("unnamed_field_")
            # The unnamed aggregate must itself be defined, or the reference
            # dangles and the whole enclosing struct becomes unreadable.
            assert definition["type"]["name"] in store.user_types
            assert type_name in store.user_types

    def test_an_unreachable_anonymous_type_degrades_to_void_not_a_dangle(self) -> None:
        """A sliced or truncated donor loses some type DIEs entirely.

        ``void`` is a declared base type, so the field is merely empty rather
        than a reference to nothing -- which is the difference between a
        profile that loads and one Volatility refuses.
        """
        store = _store(HEX_FIXTURE)
        voided = [
            definition
            for _, _, definition in _anonymous_fields(store)
            if definition["type"] == {"kind": "base", "name": "void"}
        ]
        assert voided
        assert "void" in store.base_types

    def test_the_anonymous_name_shares_the_btf_leg_prefix(self) -> None:
        """`init_task` skips members whose name starts with ``unnamed``.

        That test has to hold for every leg, or two legs disagree about the
        same struct.
        """
        for _, field_name, _ in _anonymous_fields(_store(HEX_FIXTURE)):
            assert field_name.startswith("unnamed_field_")

    def test_an_anonymous_aggregate_gets_a_content_hashed_name(self) -> None:
        store = _store(HEX_FIXTURE)
        hashed = [n for n in store.user_types if n.startswith("unnamed_")]
        assert hashed
        for name in hashed:
            assert not name.startswith("unnamed_field_")


# --- The by-value / by-pointer closure ---------------------------------------


class TestClosureScoping:
    def test_an_embedded_aggregate_gets_its_real_layout(self) -> None:
        """``task_struct.tasks`` needs it; the enclosing offsets depend on it."""
        store = _store(HEX_FIXTURE)
        assert store.user_types["list_head"]["fields"]

    def test_a_pointer_only_aggregate_gets_a_tombstone(self) -> None:
        """The pruning rule, at a type reached only through a pointer.

        ``task_struct.audit_context`` is an opaque pointer on both builds, and
        the donor never defines the pointee.  Volatility does not dereference
        it on the ``pslist`` path, so the name must resolve and the layout
        must not be invented.
        """
        store = _store(HEX_FIXTURE)
        assert _fields(store, "task_struct")["audit_context"]["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "struct", "name": "audit_context"},
        }
        assert store.user_types["audit_context"] == {
            "kind": "struct",
            "size": 0,
            "fields": {},
        }

    def test_a_required_type_reached_by_pointer_still_gets_its_layout(self) -> None:
        """Root membership wins over how a member happens to reach a type.

        ``task_struct.cred`` is a pointer to ``cred``, and ``cred`` is also a
        root.  A tombstone would satisfy the load-time check and lose every
        credential field, so the full definition has to win the name -- which
        is `ISFGenerator`'s deduplication rule, exercised here rather than
        re-decided by this module.
        """
        store = _store(HEX_FIXTURE)
        assert _fields(store, "task_struct")["cred"]["type"]["kind"] == "pointer"
        assert store.user_types["cred"]["fields"]

    def test_the_closure_stays_far_smaller_than_the_donor(self) -> None:
        """Scoped to the contract, not to completeness.

        A soft bound, and a deliberate one: the assertion that matters is
        that going wide is not what happened, and an exact count would break
        on any harmless change to the root set.

        Scaled off `PLUGIN_ROOT_TYPES`, because that is what the emission
        closure actually starts from -- it used to be scaled off
        `REQUIRED_TYPE_CLASSES`, which was the same set until the two were
        separated.  Measured on the full 4.19 i386 donor (729 aggregates, not
        this trimmed fixture's 49): 410 user types from the 24-name load gate
        alone and 583 from the 101-name plugin root set, so widening the roots
        cost 173 types and left 146 of the donor's aggregates still out.  That
        is a bound moved, not removed.
        """
        profile = load_dwarfdump(HEX_FIXTURE)
        store = build_dwarfdump_type_store(profile, I386)
        assert len(store.user_types) < 4 * len(PLUGIN_ROOT_TYPES) + len(profile.aggregates)

    def test_the_wider_root_set_recovers_the_donors_real_module_definition(
        self,
    ) -> None:
        """Finding 2, as a regression: ``struct module`` was 512 B and shipped 0.

        ``module`` is bound with ``optional_set_type_class``, so it was not in
        the load gate, so nothing reached it by value and the pointer bound
        tombstoned it -- on a donor that defines it twice at 512 bytes.
        ``linux.lsmod`` and ``linux.check_modules`` therefore loaded and
        walked an empty struct.  The narrow root set is asserted alongside so
        this test states the *cause*, not only the cure.
        """
        profile = load_dwarfdump(HEX_FIXTURE)
        donor_module = profile.aggregate("module")
        assert donor_module is not None and donor_module.byte_size == 512

        narrow = build_dwarfdump_type_store(profile, I386, roots=REQUIRED_TYPE_CLASSES)
        wide = build_dwarfdump_type_store(profile, I386)

        # The defect: reached only through pointers, so only ever tombstoned.
        assert "module" not in narrow.user_types
        # The cure: a root is visited by value, and the donor's 512 bytes and
        # its members arrive with it.
        assert wide.user_types["module"]["size"] == 512
        assert wide.user_types["module"]["fields"]
        assert "list" in wide.user_types["module"]["fields"]

    def test_a_typedef_over_an_aggregate_survives_as_a_named_alias(self) -> None:
        """Volatility binds its extension classes by ISF type name.

        ``cred.cap_effective`` typed ``kernel_cap_struct`` rather than
        ``kernel_cap_t`` leaves ``extensions.kernel_cap_t`` unbound even
        though the layout is identical, so the typedef edge is emitted rather
        than chased through.
        """
        store = _store(HEX_FIXTURE)
        for alias in ("atomic_t", "spinlock_t", "kernel_cap_t"):
            assert alias in store.user_types, alias

    def test_a_flexible_array_member_emits_a_zero_count(self) -> None:
        """``array_count is None`` means unknown length, not a parse failure.

        dwarf2json emits 0 for the same declaration, so a ``count`` of 0 is
        the interoperable spelling rather than a placeholder.  There are 21
        unbounded subranges in the 2.6.26 donor and 93 in the 4.19 one, and
        ``mm_struct.cpu_bitmap`` is one of them.
        """
        store = build_dwarfdump_type_store(_flexible_array_profile(), I386, roots=("holder",))
        assert _fields(store, "holder")["name"]["type"] == {
            "kind": "array",
            "subtype": {"kind": "base", "name": "char"},
            "count": 0,
        }


# --- Enums -------------------------------------------------------------------


class TestEnums:
    """Asserted on a synthetic profile: neither fixture slice reaches an enum.

    The full donors do -- 2 and 5 respectively -- and `_assert_full_donor`
    checks the same properties there.
    """

    def test_enum_constants_reach_the_isf(self) -> None:
        store = build_dwarfdump_type_store(_enum_profile(), I386, roots=("holder",))
        assert store.enums["with_negative"]["constants"] == {"below": -1, "above": 1}

    def test_every_emitted_enum_names_a_declared_base_type(self) -> None:
        """An enum whose ``base`` dangles is a profile Volatility refuses.

        This is why `required_base_types` has to carry the ``long`` alias and
        both ``int`` spellings even when the donor never names them.
        """
        store = build_dwarfdump_type_store(_enum_profile(), I386, roots=("holder",))
        assert store.enums
        for definition in store.enums.values():
            assert definition["base"] in store.base_types

    def test_a_negative_enumerator_makes_the_enum_signed(self) -> None:
        """DWARF states no signedness; the constants are the only evidence."""
        store = build_dwarfdump_type_store(_enum_profile(), I386, roots=("holder",))
        assert store.enums["with_negative"]["base"] == "int"
        assert store.enums["all_positive"]["base"] == "unsigned int"

    def test_the_signedness_reaches_the_type_table_as_the_btf_sign_flag(self) -> None:
        table = DwarfTypeTable(_enum_profile(), roots=("holder",))
        emitted = {t.name: t for t in table.types if t.kind is BTFKind.ENUM}
        assert emitted["with_negative"].kflag == 1
        assert emitted["all_positive"].kflag == 0


# --- Provenance --------------------------------------------------------------


@pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
class TestProvenance:
    def test_the_profile_is_stamped_selected_not_reconstructed(self, path: pathlib.Path) -> None:
        """These types came from a donor file, not from the image.

        `isf_validator` reads the mode to decide whether a dangling reference
        is ours; a 2008 ``module.dwarf`` carries its own, and claiming them
        would book the donor's history against this leg.
        """
        producer = _store(path).to_isf_dict()["metadata"]["producer"]
        assert producer[PAKUNODA_PROVENANCE_KEY][PROFILE_MODE_KEY] == (PROFILE_MODE_SELECTED)

    def test_the_vol3_compatibility_producer_name_is_kept(self, path: pathlib.Path) -> None:
        """Several Volatility plugins refuse any other outer producer name."""
        producer = _store(path).to_isf_dict()["metadata"]["producer"]
        assert producer["name"] == VOL3_PRODUCER_NAME

    def test_the_donor_is_named_in_the_types_provenance(self, path: pathlib.Path) -> None:
        metadata = _store(path).to_isf_dict()["metadata"]
        assert metadata["linux"]["types"] == [{"kind": "dwarf", "name": PROVENANCE}]

    def test_the_format_version_is_declared(self, path: pathlib.Path) -> None:
        assert _store(path).to_isf_dict()["metadata"]["format"] == "6.2.0"


# --- Symbols pass through unchanged ------------------------------------------


class TestSymbols:
    def test_a_supplied_symbol_reaches_the_isf_with_a_resolvable_type(self) -> None:
        store = _store(HEX_FIXTURE, symbols={"init_task": 0xC1234560})
        assert store.symbols["init_task"]["address"] == 0xC1234560
        assert store.symbols["init_task"]["type"]["kind"] in (
            "base",
            "struct",
            "pointer",
            "array",
            "enum",
        )

    def test_the_banner_gets_constant_data_for_vol3_matching(self) -> None:
        banner = b"Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
        store = _store(
            HEX_FIXTURE,
            symbols={"linux_banner": 0xC15C0000},
            banner_bytes=banner,
        )
        assert "constant_data" in store.symbols["linux_banner"]

    def test_no_symbols_is_not_an_error(self) -> None:
        """A donor file states no addresses; those come from a System.map."""
        store = _store(HEX_FIXTURE)
        assert store.symbols == {}
        assert validate_isf(store.to_isf_dict(), check_schema=True).is_valid

    def test_a_kernel_release_is_accepted_and_changes_nothing_structural(self) -> None:
        store = _store(HEX_FIXTURE, kernel_release="4.19.0-12-686")
        assert missing_required_types(store) == ()


# --- Refusals ----------------------------------------------------------------


class TestWidthMismatch:
    def test_a_thirty_two_bit_donor_is_refused_for_a_sixty_four_bit_arch(self) -> None:
        """The one error worth refusing rather than degrading.

        Every pointer member would carry the donor's 4 bytes while
        `required_base_types` declares the architecture's 8, so the profile
        would load, present plausible offsets, and misread every dereference
        -- with nothing downstream positioned to notice.
        """
        x86_64 = get_arch("x86_64")
        assert x86_64 is not None
        with pytest.raises(GenerationError, match="4-byte pointers"):
            build_dwarfdump_type_store(load_dwarfdump(HEX_FIXTURE), x86_64)

    def test_the_message_names_the_producer_flags(self) -> None:
        """``-m32`` in the producer line is the fastest way to see which side is wrong."""
        x86_64 = get_arch("x86_64")
        assert x86_64 is not None
        with pytest.raises(GenerationError, match=r"-m32"):
            build_dwarfdump_type_store(load_dwarfdump(HEX_FIXTURE), x86_64)

    def test_a_donor_stating_no_pointer_width_is_accepted(self) -> None:
        """``None`` declines to speak; it does not contradict the architecture."""
        profile = _empty_profile()
        assert profile.pointer_size is None
        assert build_dwarfdump_type_store(profile, I386) is not None


# --- Adapter internals -------------------------------------------------------


class TestDwarfTypeTable:
    def test_every_type_id_equals_its_index(self) -> None:
        """`BTFTypeTable.__getitem__` indexes positionally; the two must agree."""
        for path in BOTH_FIXTURES:
            table = DwarfTypeTable(load_dwarfdump(path))
            assert [t.id for t in table.types] == list(range(len(table.types)))

    def test_index_zero_is_void(self) -> None:
        table = DwarfTypeTable(load_dwarfdump(HEX_FIXTURE))
        assert table.types[0].kind is BTFKind.VOID

    def test_the_profile_is_kept_for_provenance(self) -> None:
        profile = load_dwarfdump(HEX_FIXTURE)
        assert DwarfTypeTable(profile).profile is profile

    def test_a_narrower_root_set_yields_a_smaller_table(self) -> None:
        profile = load_dwarfdump(HEX_FIXTURE)
        narrow = DwarfTypeTable(profile, roots=("list_head",))
        wide = DwarfTypeTable(profile)
        assert len(narrow.types) < len(wide.types)

    def test_get_by_name_finds_an_emitted_aggregate(self) -> None:
        """A root reached by pointer carries both a definition and a tombstone.

        ``task_struct`` is a root, so it gets a full ``STRUCT``, and members
        such as ``group_leader`` reach it through a pointer, which allocates a
        ``FWD`` under the same name.  Both entries are expected: the emitter's
        deduplication is what picks the definition for the ISF, so this table
        deliberately does not pre-resolve the choice.
        """
        table = DwarfTypeTable(load_dwarfdump(HEX_FIXTURE))
        kinds = {t.kind for t in table.get_by_name("task_struct")}
        assert BTFKind.STRUCT in kinds
        assert kinds <= {BTFKind.STRUCT, BTFKind.FWD}
        definition = next(t for t in table.get_by_name("task_struct") if t.kind is BTFKind.STRUCT)
        assert definition.members

    def test_a_self_referential_struct_terminates(self) -> None:
        """``struct list_head`` points at itself twice; the walk must not loop.

        Registering an aggregate's id before descending into its members is
        what makes this terminate, so this is the test that would hang rather
        than fail if that ordering were reversed.
        """
        table = DwarfTypeTable(load_dwarfdump(DECIMAL_FIXTURE), roots=("list_head",))
        assert any(t.name == "list_head" and t.members for t in table.types)


class TestBuilderInternals:
    def test_a_none_reference_is_void(self) -> None:
        """An absent ``DW_AT_type`` is how DWARF spells ``void``."""
        builder = _TypeTableBuilder(_empty_profile(), little_endian=True)
        assert builder._type_id(None, _Mode.VALUE) == 0

    def test_a_dangling_reference_is_void(self) -> None:
        from pakunoda.recovery.dwarfdump_profile import TypeRef

        builder = _TypeTableBuilder(_empty_profile(), little_endian=True)
        assert builder._type_id(TypeRef(9, 9999), _Mode.VALUE) == 0

    def test_a_tombstone_is_allocated_once_per_name(self) -> None:
        builder = _TypeTableBuilder(_empty_profile(), little_endian=True)
        first = builder._tombstone("fdtable")
        assert builder._tombstone("fdtable") == first

    def test_a_union_tombstone_carries_the_union_flag(self) -> None:
        builder = _TypeTableBuilder(_empty_profile(), little_endian=True)
        builder._tombstone("some_union", union=True)
        assert builder._types[-1].kflag == 1

    def test_the_depth_guard_yields_void_rather_than_recursing(self) -> None:
        """Defence against a type graph C would not have produced.

        Reachable only from a malformed donor, which is exactly the input a
        parser tolerant of malformed lines can hand over.
        """
        profile = load_dwarfdump(HEX_FIXTURE)
        builder = _TypeTableBuilder(profile, little_endian=True)
        builder._depth = 10_000
        assert builder._type_id(profile.aggregates["task_struct"], _Mode.VALUE) == 0

    def test_an_unmodelled_tag_is_typed_void_rather_than_dropped(self) -> None:
        table = DwarfTypeTable(_label_profile(), roots=("holder",))
        holder = next(t for t in table.types if t.name == "holder")
        assert [m.type_id for m in holder.members] == [0]

    def test_a_subroutine_type_becomes_a_function_proto(self) -> None:
        """ISF spells a function pointer's pointee ``{"kind": "function"}``.

        Asserted on a synthetic profile because neither fixture slice carries
        a ``DW_TAG_subroutine_type``; the full 4.19 donor emits 34 of them and
        `_assert_full_donor` checks that.
        """
        store = build_dwarfdump_type_store(_function_pointer_profile(), I386, roots=("holder",))
        assert _fields(store, "holder")["callback"]["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "function"},
        }

    def test_a_struct_does_not_borrow_a_same_named_union(self) -> None:
        """``aggregates`` is one namespace over both kinds; C keeps them apart.

        Substituting one for the other would produce a plausible layout for a
        different type -- the worst available failure mode.
        """
        table = DwarfTypeTable(_same_name_struct_and_union_profile(), roots=("holder",))
        emitted = {
            (t.name, t.kind) for t in table.types if t.kind in (BTFKind.STRUCT, BTFKind.UNION)
        }
        assert ("clash", BTFKind.STRUCT) in emitted


# --- Synthetic profiles for the paths the corpus does not contain ------------


def _profile_from(text: str) -> DwarfProfile:
    return parse_dwarfdump(text)


def _empty_profile() -> DwarfProfile:
    """A profile with a compile unit and no types.

    The floor case for several guards, and a real input: a truncated donor.
    """
    return _profile_from("<0><0><DW_TAG_compile_unit> DW_AT_name<empty.c>\n")


def _flexible_array_profile() -> DwarfProfile:
    """``struct holder { char name[]; }`` -- an unbounded subrange."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<flex.c>\n"
        "<1><10><DW_TAG_base_type> DW_AT_name<char> DW_AT_byte_size<1>"
        " DW_AT_encoding<DW_ATE_signed_char>\n"
        "<1><20><DW_TAG_array_type> DW_AT_type<<10>>\n"
        "<2><24><DW_TAG_subrange_type>\n"
        "<1><30><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<0>\n"
        "<2><34><DW_TAG_member> DW_AT_name<name> DW_AT_type<<20>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
    )


def _enum_profile() -> DwarfProfile:
    """One enum with a negative constant and one without."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<enums.c>\n"
        "<1><10><DW_TAG_enumeration_type> DW_AT_name<with_negative> DW_AT_byte_size<4>\n"
        "<2><14><DW_TAG_enumerator> DW_AT_name<below> DW_AT_const_value<-1>\n"
        "<2><18><DW_TAG_enumerator> DW_AT_name<above> DW_AT_const_value<1>\n"
        "<1><30><DW_TAG_enumeration_type> DW_AT_name<all_positive> DW_AT_byte_size<4>\n"
        "<2><34><DW_TAG_enumerator> DW_AT_name<zero> DW_AT_const_value<0>\n"
        "<1><50><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<8>\n"
        "<2><54><DW_TAG_member> DW_AT_name<a> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<2><58><DW_TAG_member> DW_AT_name<b> DW_AT_type<<30>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
    )


def _label_profile() -> DwarfProfile:
    """A member typed by a tag this adapter models as nothing at all."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<label.c>\n"
        "<1><10><DW_TAG_label> DW_AT_name<somewhere>\n"
        "<1><20><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<4>\n"
        "<2><24><DW_TAG_member> DW_AT_name<odd> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
    )


def _float_profile() -> DwarfProfile:
    """``struct holder { double d; }`` -- the one non-integer base kind."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<float.c>\n"
        "<1><10><DW_TAG_base_type> DW_AT_name<double> DW_AT_byte_size<8>"
        " DW_AT_encoding<DW_ATE_float>\n"
        "<1><20><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<8>\n"
        "<2><24><DW_TAG_member> DW_AT_name<d> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
    )


def _unknown_encoding_profile() -> DwarfProfile:
    """A base type whose ``DW_AT_encoding`` this adapter does not model."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<utf.c>\n"
        "<1><10><DW_TAG_base_type> DW_AT_name<char16_t> DW_AT_byte_size<2>"
        " DW_AT_encoding<DW_ATE_UTF>\n"
        "<1><20><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<2>\n"
        "<2><24><DW_TAG_member> DW_AT_name<wide> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
    )


def _gdt_descriptor_profile() -> DwarfProfile:
    """``struct desc_struct``'s second word, quoted from the 2.6.26 donor.

    The three ``DW_TAG_member`` lines are the donor's own, with only the
    ``DW_AT_decl_*`` attributes stripped and the type reference repointed at
    the ``unsigned int`` declared here.  Keeping the raw ``DW_AT_bit_offset``
    values verbatim is the point: 24, 20 and 19 are what the MSB-relative
    conversion has to turn into 0, 8 and 12.
    """
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<desc.c>\n"
        "<1><195><DW_TAG_base_type> DW_AT_name<unsigned int> DW_AT_byte_size<4>"
        " DW_AT_encoding<DW_ATE_unsigned>\n"
        "<1><2682><DW_TAG_structure_type> DW_AT_name<desc_struct> DW_AT_byte_size<8>\n"
        "<2><2485><DW_TAG_member> DW_AT_name<base1> DW_AT_type<<195>>"
        " DW_AT_byte_size<4> DW_AT_bit_size<8> DW_AT_bit_offset<24>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
        "<2><2502><DW_TAG_member> DW_AT_name<type> DW_AT_type<<195>>"
        " DW_AT_byte_size<4> DW_AT_bit_size<4> DW_AT_bit_offset<20>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
        "<2><2519><DW_TAG_member> DW_AT_name<s> DW_AT_type<<195>>"
        " DW_AT_byte_size<4> DW_AT_bit_size<1> DW_AT_bit_offset<19>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
    )


def _function_pointer_profile() -> DwarfProfile:
    """``struct holder { void (*callback)(void); }``."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<fnptr.c>\n"
        "<1><10><DW_TAG_subroutine_type> DW_AT_prototyped<yes>\n"
        "<1><20><DW_TAG_pointer_type> DW_AT_byte_size<4> DW_AT_type<<10>>\n"
        "<1><30><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<4>\n"
        "<2><34><DW_TAG_member> DW_AT_name<callback> DW_AT_type<<20>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
    )


def _one_hop_profile() -> DwarfProfile:
    """A root pointing at a described struct, an opaque one and a deeper one.

    ``holder`` is the root. ``described`` is reached only through a pointer
    and the donor defines it, so the one-hop promotion owes it a real layout.
    ``opaque`` is a bare ``DW_AT_declaration`` -- the ``audit_context`` case
    -- and must stay a tombstone. ``deeper`` sits behind ``described``, two
    hops out, and must stay a tombstone too or the bound is gone rather than
    moved.
    """
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<hop.c>\n"
        "<1><10><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<4>"
        " DW_AT_encoding<DW_ATE_signed>\n"
        "<1><20><DW_TAG_structure_type> DW_AT_name<deeper> DW_AT_byte_size<4>\n"
        "<2><24><DW_TAG_member> DW_AT_name<y> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<1><30><DW_TAG_pointer_type> DW_AT_byte_size<4> DW_AT_type<<20>>\n"
        "<1><40><DW_TAG_structure_type> DW_AT_name<described> DW_AT_byte_size<8>\n"
        "<2><44><DW_TAG_member> DW_AT_name<x> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<2><48><DW_TAG_member> DW_AT_name<down> DW_AT_type<<30>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
        "<1><50><DW_TAG_structure_type> DW_AT_name<opaque> DW_AT_declaration<yes>\n"
        "<1><60><DW_TAG_pointer_type> DW_AT_byte_size<4> DW_AT_type<<40>>\n"
        "<1><70><DW_TAG_pointer_type> DW_AT_byte_size<4> DW_AT_type<<50>>\n"
        "<1><80><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<8>\n"
        "<2><84><DW_TAG_member> DW_AT_name<p> DW_AT_type<<60>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<2><88><DW_TAG_member> DW_AT_name<o> DW_AT_type<<70>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
    )


def _same_name_struct_and_union_profile() -> DwarfProfile:
    """``struct clash`` and ``union clash``, which C permits to coexist."""
    return _profile_from(
        "<0><0><DW_TAG_compile_unit> DW_AT_name<clash.c>\n"
        "<1><10><DW_TAG_structure_type> DW_AT_name<clash> DW_AT_byte_size<4>\n"
        "<2><14><DW_TAG_member> DW_AT_name<s> DW_AT_type<<60>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<1><30><DW_TAG_union_type> DW_AT_name<clash> DW_AT_byte_size<8>\n"
        "<2><34><DW_TAG_member> DW_AT_name<u> DW_AT_type<<60>>\n"
        "<1><50><DW_TAG_structure_type> DW_AT_name<holder> DW_AT_byte_size<4>\n"
        "<2><54><DW_TAG_member> DW_AT_name<inner> DW_AT_type<<10>>"
        " DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        "<1><60><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<4>"
        " DW_AT_encoding<DW_ATE_signed>\n"
    )


# --- The full donor files ----------------------------------------------------


def _assert_full_donor(profile: DwarfProfile, key: str) -> None:
    """Every gate value, plus the properties only a whole donor can show."""
    expected = MEASURED[key]
    store = build_dwarfdump_type_store(profile, I386)

    assert missing_required_types(store) == ()
    task_struct = store.user_types["task_struct"]
    assert task_struct["size"] == expected["task_struct_size"]
    assert {
        member: _offset(store, "task_struct", member) for member in expected["offsets"]
    } == expected["offsets"]
    assert _offset(store, "task_struct", "cred") == expected["cred_offset"]
    assert _offset(store, "task_struct", "uid") == expected["uid_offset"]
    assert store.user_types["list_head"]["size"] == expected["list_head_size"]

    # Only a whole donor can say which of the twenty-three it genuinely
    # defines, which is the difference between a synthesised tombstone and a
    # recovered layout.
    synthesised = tuple(
        name for name in REQUIRED_TYPE_CLASSES if not store.user_types[name]["fields"]
    )
    assert synthesised == expected["synthesised"]

    # Properties the slices cannot show, because a slice reaches fewer types.
    assert set(store.base_types) - set(required_base_types(I386)) == {
        "short int",
        "signed char",
    }
    assert store.enums, "a whole donor defines enums"
    for definition in store.enums.values():
        assert definition["base"] in store.base_types
    assert any(
        field["type"].get("subtype", {}).get("kind") == "function"
        for type_def in store.user_types.values()
        for field in type_def["fields"].values()
    ), "a whole donor defines function pointers"
    # Every anonymous member resolves in a whole donor; the slices lose some.
    for _, _, definition in _anonymous_fields(store):
        assert definition["type"]["kind"] in ("struct", "union")
        assert definition["type"]["name"] in store.user_types
    for _, _, definition in _bitfields(store):
        assert definition["type"]["type"]["kind"] in ("base", "enum")

    result = validate_isf(store.to_isf_dict(), check_schema=True)
    assert result.errors == []
    assert result.is_valid
    report = dangling_type_references(store.to_isf_dict())
    assert report.authored == {} and report.inherited == {}


@pytest.mark.skipif(
    not FULL_DECIMAL.exists(),
    reason=f"{FULL_DECIMAL.name} (2.6.26 donor) not on this machine",
)
def test_the_full_2626_donor_emits_the_measured_profile() -> None:
    _assert_full_donor(load_dwarfdump(FULL_DECIMAL), "debian_2_6_26_i386")


@pytest.mark.skipif(
    not os.environ.get(FULL_HEX_ENV),
    reason=f"{FULL_HEX_ENV} not set — skipping full 4.19 donor test",
)
def test_the_full_419_donor_emits_the_measured_profile() -> None:
    path = pathlib.Path(os.environ[FULL_HEX_ENV])
    if not path.exists():
        pytest.skip(f"{path} not available")
    _assert_full_donor(load_dwarfdump(path), "debian_4_19_i686")


@pytest.mark.skipif(
    not FULL_CENTOS.exists(),
    reason="CentOS 7 3.10.0-1062 donor not on this machine",
)
def test_the_centos_donor_carries_both_measured_closure_defects_fixed() -> None:
    """Both defects, on the donor they were measured against.

    620 aggregates, 36 of the 101 emission roots absent. Before the fix: 35 of
    those 36 produced no ``user_types`` key at all -- ``inet6_ifaddr`` among
    them, which is what `linux.sockstat` raised on -- and 113 aggregates the
    donor defines with a non-zero size shipped as size-0 tombstones, ``struct
    kernel_param`` (32 bytes, 5 members, reached only through ``module.kp``)
    among them, which is what `linux.lsmod` raised on.

    The numbers are asserted rather than the counts of what changed, because a
    count would pass on a change that fixed a different type.
    """
    x86_64 = get_arch("x86_64")
    profile = load_dwarfdump(FULL_CENTOS)
    assert len(profile.aggregates) == 620
    store = build_dwarfdump_type_store(profile, x86_64)

    # Defect 1: absent, mandatorily bound, so it gets a key rather than nothing.
    assert profile.aggregate("inet6_ifaddr") is None
    assert store.user_types["inet6_ifaddr"] == {"kind": "struct", "size": 0, "fields": {}}

    # Defect 1's bound: absent and *not* mandatorily bound, so still no key.
    assert profile.aggregate("ftrace_ops") is None
    assert "ftrace_ops" not in store.user_types

    # Defect 2: defined by the donor, reached only through ``module.kp``.
    donor_kernel_param = profile.aggregate("kernel_param")
    assert donor_kernel_param is not None
    assert donor_kernel_param.byte_size == 32
    assert len(donor_kernel_param.members) == 5
    assert "kernel_param" not in PLUGIN_ROOT_TYPES
    assert store.user_types["kernel_param"]["size"] == 32
    assert "name" in store.user_types["kernel_param"]["fields"]

    assert missing_required_types(store) == ()
    result = validate_isf(store.to_isf_dict(), check_schema=True)
    assert result.errors == [] and result.is_valid
    report = dangling_type_references(store.to_isf_dict())
    assert report.authored == {} and report.inherited == {}


def test_the_measured_table_is_the_parsers_measured_table() -> None:
    """One ground truth, restated at two layers, and they must not drift.

    The parser's own tests hold the same numbers; if either copy is edited to
    make a test pass, this fails and says so.
    """
    from tests.unit.recovery import test_dwarfdump_profile as parser_tests

    for key, expected in MEASURED.items():
        theirs = parser_tests.MEASURED[key]
        assert expected["task_struct_size"] == theirs["task_struct_size"]
        assert expected["offsets"] == theirs["offsets"]
        assert expected["cred_offset"] == theirs["task_struct_cred"]
        assert expected["uid_offset"] == theirs["task_struct_uid"]


def test_the_store_is_a_plain_type_store() -> None:
    """No subclass, no extra state: the downstream path is unchanged."""
    store = _store(DECIMAL_FIXTURE)
    assert type(store) is TypeStore
    assert {f.name for f in dataclasses.fields(store)} == {
        "base_types",
        "user_types",
        "enums",
        "symbols",
        "metadata",
    }


def test_the_int_encoding_flags_are_the_btf_ones() -> None:
    """A guard on the mapping table's premise, not on an emission."""
    from pakunoda.generators.dwarfdump_isf import _DWARF_INT_ENCODINGS

    assert _DWARF_INT_ENCODINGS["DW_ATE_signed"] == BTF_INT_SIGNED
    assert _DWARF_INT_ENCODINGS["DW_ATE_boolean"] == BTF_INT_BOOL
    assert _DWARF_INT_ENCODINGS["DW_ATE_signed_char"] == BTF_INT_SIGNED | BTF_INT_CHAR
