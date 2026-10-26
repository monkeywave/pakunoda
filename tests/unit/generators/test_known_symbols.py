"""Tests for known_symbols.py — symbol-to-type descriptor mapping.

BTF-derivation behavior for CPU_COUNT_SENTINEL-marked descriptors (i.e.
the actual NR_CPUS lookup) lives in ISFGenerator and is covered by
tests/unit/generators/test_isf_generator.py::TestPerCpuOffsetNrCpusDerivation.

The table itself now lives in `core.vol3_contract` and is covered by
tests/unit/core/test_vol3_contract.py. This file covers what is left here and
is genuinely this module's own: that the published map really is the contract's
derivation rather than a second copy of it, and that the name-only lookup
function -- which has no BTF access and no release or architecture context --
behaves the way its several thousand callers per run assume.
"""

from __future__ import annotations

from pakunoda.core.vol3_contract import derive_symbol_type_map
from pakunoda.generators.known_symbols import (
    CPU_COUNT_SENTINEL,
    KNOWN_SYMBOL_TYPES,
    get_symbol_type,
)


class TestCpuCountSentinel:
    """CPU_COUNT_SENTINEL marks NR_CPUS-dimensioned known-symbol arrays."""

    def test_sentinel_value_is_one(self) -> None:
        """Defined as 1 so BTF-unaware callers reproduce today's placeholder."""
        assert CPU_COUNT_SENTINEL == 1

    def test_per_cpu_offset_uses_sentinel(self) -> None:
        """__per_cpu_offset's array count is the sentinel, not a bare literal."""
        descriptor = KNOWN_SYMBOL_TYPES["__per_cpu_offset"]
        assert descriptor["kind"] == "array"
        assert descriptor["count"] == CPU_COUNT_SENTINEL

    def test_get_symbol_type_returns_sentinel_unchanged(self) -> None:
        """get_symbol_type() has no BTF access, so it cannot derive NR_CPUS.

        This is the exact call the no-BTF donor path in profile_selector.py's
        _inject_live_kallsyms makes; its output must stay byte-for-byte
        identical to before this fix, which is guaranteed by
        CPU_COUNT_SENTINEL == 1 (today's pre-fix placeholder value).
        """
        descriptor = get_symbol_type("__per_cpu_offset")
        assert descriptor == {
            "kind": "array",
            "subtype": {"kind": "base", "name": "long unsigned int"},
            "count": 1,
        }

    def test_no_other_array_collides_with_the_sentinel(self) -> None:
        """Only __per_cpu_offset may carry the sentinel as its count.

        CPU_COUNT_SENTINEL is deliberately 1 so BTF-unaware callers keep
        today's behaviour, but that makes it indistinguishable from a
        genuine count of 1: `ISFGenerator._resolve_cpu_dimensioned_array`
        matches structurally on `kind == "array" and count == sentinel`, so
        a future array descriptor legitimately sized 1 would be silently
        upgraded to NR_CPUS. This fails loudly the moment that happens, so
        whoever adds it has to give the sentinel a distinct value instead of
        discovering the bug through a wrong emitted count.

        The published map's other array counts are 0 (the majority: extern
        declarations dwarf2json leaves unsized, plus `taint_flags`, whose 0 is
        a placeholder that settlement overwrites with the image-measured
        count), 32 (`registered_fb`, which is FB_MAX and unanimous across the
        corpus), 256 (`idt_table` from 5.10),
        383 and 13/8 (the 3.10 compat syscall and netfilter tables) and 12
        (the radix-tree height tables) -- none of which collides.

        The same invariant is enforced one level up, over every alternative
        rather than only the published head, by
        tests/unit/core/test_vol3_contract.py.
        """
        colliding = sorted(
            name
            for name, descriptor in KNOWN_SYMBOL_TYPES.items()
            if descriptor.get("kind") == "array" and descriptor.get("count") == CPU_COUNT_SENTINEL
        )
        assert colliding == ["__per_cpu_offset"], (
            f"{colliding} carry CPU_COUNT_SENTINEL as an array count, but only "
            "__per_cpu_offset is NR_CPUS-dimensioned. A genuine count of 1 "
            "collides with the sentinel and would be rewritten to NR_CPUS; "
            "give CPU_COUNT_SENTINEL a value no real array uses instead."
        )


class TestDerivedFromContract:
    """The published map is the contract's derivation, not a second copy."""

    def test_map_equals_the_contract_derivation(self) -> None:
        """Editing this module cannot make the two disagree, because it is the same call."""
        assert derive_symbol_type_map() == KNOWN_SYMBOL_TYPES

    def test_map_covers_the_symbols_the_curated_table_always_carried(self) -> None:
        """The pre-derivation entries survive the move, spelling included.

        A regression here means the contract dropped or retyped a symbol that
        was already working, which is the one way this refactor could have
        cost coverage rather than added it.
        """
        assert KNOWN_SYMBOL_TYPES["init_task"] == {"kind": "struct", "name": "task_struct"}
        assert KNOWN_SYMBOL_TYPES["modules"] == {"kind": "struct", "name": "list_head"}
        assert KNOWN_SYMBOL_TYPES["prb"] == {
            "kind": "pointer",
            "subtype": {"kind": "struct", "name": "printk_ringbuffer"},
        }
        assert KNOWN_SYMBOL_TYPES["jiffies_64"] == {
            "kind": "base",
            "name": "long long unsigned int",
        }

    def test_map_types_the_globals_btf_can_never_supply(self) -> None:
        """The symbols that motivated WI-2 are all typed now.

        pahole encodes only ``.data..percpu`` variables as BTF VARs, so an
        ordinary global such as `init_cred` has no BTF answer at all and falls
        to void without a curated entry. `linux.netfilter`, `linux.tty_check`
        and `linux.boottime` were each aborting on one of these.
        """
        for name in (
            "mod_tree",
            "init_cred",
            "init_fs",
            "init_nsproxy",
            "init_uts_ns",
            "tty_drivers",
            "keyboard_notifier_list",
            "runqueues",
        ):
            assert KNOWN_SYMBOL_TYPES[name] != {"kind": "base", "name": "void"}, name


class TestGetSymbolType:
    """Baseline coverage for get_symbol_type — the module's public entry point."""

    def test_known_symbol_returns_its_descriptor(self) -> None:
        """A known symbol returns its exact descriptor from the table."""
        assert get_symbol_type("init_task") == {"kind": "struct", "name": "task_struct"}

    def test_unknown_symbol_returns_void(self) -> None:
        """An unknown symbol returns the void fallback, not a KeyError."""
        assert get_symbol_type("not_a_real_symbol") == {"kind": "base", "name": "void"}

    def test_each_call_returns_a_fresh_object(self) -> None:
        """Two callers must not be handed the same dict.

        The function used to return the map's own value, so every emitted
        symbol aliased the table: one caller writing through its descriptor
        retyped that symbol for every later profile in the same process.
        """
        first = get_symbol_type("init_task")
        second = get_symbol_type("init_task")
        assert first == second
        assert first is not second

    def test_the_copy_reaches_nested_descriptors(self) -> None:
        """A shallow copy would still share the subtype dict.

        Most curated descriptors nest -- ``prb`` is a pointer to a struct --
        so the aliasing hazard lives one level below the top-level dict.
        """
        first = get_symbol_type("prb")
        first["subtype"]["name"] = "clobbered"
        assert get_symbol_type("prb")["subtype"]["name"] == "printk_ringbuffer"

    def test_mutating_a_result_cannot_reach_the_published_map(self) -> None:
        """The table is what every later run reads; it must stay pristine."""
        get_symbol_type("modules")["name"] = "clobbered"
        assert KNOWN_SYMBOL_TYPES["modules"] == {"kind": "struct", "name": "list_head"}

    def test_the_void_fallback_is_also_a_fresh_object(self) -> None:
        """The miss path is the common one -- most kallsyms names are unknown."""
        first = get_symbol_type("not_a_real_symbol")
        second = get_symbol_type("also_not_real")
        assert first == second
        assert first is not second
