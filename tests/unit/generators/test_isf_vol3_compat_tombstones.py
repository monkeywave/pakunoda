"""`ISFGenerator`'s size-0 tombstones for build-dependent type-class gate names.

A ``CONFIG_KALLSYMS=n`` kernel (the 6.1.128 "nokallsyms" image) compiles
``module_sect_attr`` *and* ``module_sect_attrs`` out of its BTF, so the alias
from the plural has nothing to copy. Pip Volatility 2.27.0 binds the name with
a mandatory ``set_type_class`` and refuses the profile; 2.27.1+ bind it
optionally. The tombstone bridges the stricter build only.

These tests pin three things: the tombstone fills exactly that gap, it never
displaces a real definition or the alias, and it never stands in for a core
type -- a BTF without ``task_struct`` must still fail the load gate.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator, size0_tombstone
from pakunoda.generators.isf_validator import ValidationResult, document_plugin_readiness
from pakunoda.pipeline import assess_vol3_loadability
from tests.unit.generators.test_isf_symbol_aliases import _Builder

if TYPE_CHECKING:
    from pakunoda.core.type_store import TypeStore
    from pakunoda.parsers.btf.parser import BTFTypeTable

_CTOR = "volatility3.LinuxKernelIntermedSymbols"
_TOMBSTONE = {"kind": "struct", "size": 0, "fields": {}}


def _table(*structs: tuple[str, list[str], int]) -> BTFTypeTable:
    """An ``int`` plus each named struct, members typed ``int``."""
    builder = _Builder()
    builder.int_()
    for name, members, size in structs:
        builder.struct_(name, members, size)
    return builder.build()


def _generator(*structs: tuple[str, list[str], int]) -> ISFGenerator:
    return ISFGenerator(_table(*structs), X86_64Arch(), kernel_release="6.1.128")


def _kallsyms_n_kernel() -> tuple[ISFGenerator, TypeStore]:
    """BTF as the nokallsyms image carries it: ``struct module``, no sect attrs."""
    generator = _generator(
        ("task_struct", ["pid", "tgid"], 16),
        ("module", ["state", "name"], 16),
    )
    return generator, generator.generate()


class TestTombstoneFillsTheBuildDependentGap:
    def test_a_kernel_with_neither_spelling_gets_a_size_zero_tombstone(self) -> None:
        _, store = _kallsyms_n_kernel()
        assert "module_sect_attrs" not in store.user_types
        assert store.user_types["module_sect_attr"] == _TOMBSTONE

    def test_the_tombstone_is_recorded_for_the_pipeline(self) -> None:
        generator, _ = _kallsyms_n_kernel()
        assert list(generator.vol3_compat_tombstones) == ["module_sect_attr"]
        assert generator.vol3_compat_tombstones["module_sect_attr"]

    def test_the_record_is_replaced_not_accumulated_per_generate(self) -> None:
        generator, _ = _kallsyms_n_kernel()
        generator.generate()
        assert list(generator.vol3_compat_tombstones) == ["module_sect_attr"]

    def test_each_tombstone_is_its_own_dict(self) -> None:
        """A shared literal would let one profile's patch leak into the next."""
        _, first = _kallsyms_n_kernel()
        _, second = _kallsyms_n_kernel()
        assert first.user_types["module_sect_attr"] is not second.user_types["module_sect_attr"]


class TestTombstoneNeverDisplacesARealDefinition:
    def test_the_plural_alias_wins_and_no_tombstone_is_recorded(self) -> None:
        generator = _generator(("module_sect_attrs", ["nsections", "attrs"], 24))
        store = generator.generate()
        alias = store.user_types["module_sect_attr"]
        source = store.user_types["module_sect_attrs"]
        assert alias == source
        assert alias["size"] == 24
        assert alias is not source
        assert alias["fields"] is not source["fields"]
        assert generator.vol3_compat_tombstones == {}

    def test_a_kernel_spelling_the_singular_is_left_untouched(self) -> None:
        generator = _generator(("module_sect_attr", ["battr", "address"], 16))
        store = generator.generate()
        assert store.user_types["module_sect_attr"]["size"] == 16
        assert set(store.user_types["module_sect_attr"]["fields"]) == {"battr", "address"}
        assert generator.vol3_compat_tombstones == {}


class TestCoreTypesStayGated:
    """The tombstone bridges one build's strictness, never a failed extraction."""

    @staticmethod
    def _no_task_struct() -> tuple[ISFGenerator, dict[str, Any]]:
        generator = _generator(("module", ["state", "name"], 16))
        return generator, generator.generate().to_isf_dict()

    def test_no_task_struct_tombstone_is_emitted(self) -> None:
        generator, isf = self._no_task_struct()
        assert "task_struct" not in isf["user_types"]
        assert "task_struct" not in generator.vol3_compat_tombstones

    def test_the_load_gate_still_names_task_struct_missing(self) -> None:
        _, isf = self._no_task_struct()
        loadability = assess_vol3_loadability(isf, ValidationResult(is_valid=True), arch="x86_64")
        assert not loadability.loadable
        gates = {gate.contract: gate for gate in loadability.broken_gates}
        assert _CTOR in gates
        ctor = next(r for r in document_plugin_readiness(isf, arch="x86_64") if r.plugin == _CTOR)
        missing = {item.name for item in ctor.required_missing}
        assert "task_struct" in missing
        assert "module_sect_attr" not in missing


class TestReadinessTreatsTheTombstoneLikeThePreBtfLegs:
    def test_the_name_gate_is_satisfied_by_presence_alone(self) -> None:
        """``set_type_class`` tests name presence, so the gate counts the tombstone.

        This is the same treatment the dwarfdump and vmcoreinfo legs' size-0
        tombstones get. No contract reads a ``module_sect_attr`` member, so the
        tombstone makes no plugin READY that would dereference a field of it.
        """
        _, store = _kallsyms_n_kernel()
        ctor = next(
            r
            for r in document_plugin_readiness(store.to_isf_dict(), arch="x86_64")
            if r.plugin == _CTOR
        )
        assert "module_sect_attr" not in {item.name for item in ctor.missing}


class TestSize0Tombstone:
    def test_shape_is_the_one_every_emitter_writes(self) -> None:
        assert size0_tombstone("struct") == {"kind": "struct", "size": 0, "fields": {}}
        assert size0_tombstone("union") == {"kind": "union", "size": 0, "fields": {}}

    def test_each_call_is_a_fresh_dict(self) -> None:
        first, second = size0_tombstone("struct"), size0_tombstone("struct")
        assert first is not second
        assert first["fields"] is not second["fields"]
