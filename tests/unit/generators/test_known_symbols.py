"""Tests for known_symbols.py — symbol-to-type descriptor mapping.

BTF-derivation behavior for CPU_COUNT_SENTINEL-marked descriptors (i.e.
the actual NR_CPUS lookup) lives in ISFGenerator and is covered by
tests/unit/generators/test_isf_generator.py::TestPerCpuOffsetNrCpusDerivation.
This file only covers known_symbols.py's own responsibility: the static
table and the name-only lookup function that has no BTF access.
"""

from __future__ import annotations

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

        The other two array entries today are `linux_banner` (0, filled in
        from the measured banner length) and `taint_flags` (32, a genuine
        fixed size), so neither collides.
        """
        colliding = sorted(
            name
            for name, descriptor in KNOWN_SYMBOL_TYPES.items()
            if descriptor.get("kind") == "array"
            and descriptor.get("count") == CPU_COUNT_SENTINEL
        )
        assert colliding == ["__per_cpu_offset"], (
            f"{colliding} carry CPU_COUNT_SENTINEL as an array count, but only "
            "__per_cpu_offset is NR_CPUS-dimensioned. A genuine count of 1 "
            "collides with the sentinel and would be rewritten to NR_CPUS; "
            "give CPU_COUNT_SENTINEL a value no real array uses instead."
        )


class TestGetSymbolType:
    """Baseline coverage for get_symbol_type — the module's public entry point."""

    def test_known_symbol_returns_its_descriptor(self) -> None:
        """A known symbol returns its exact descriptor from the table."""
        assert get_symbol_type("init_task") == {"kind": "struct", "name": "task_struct"}

    def test_unknown_symbol_returns_void(self) -> None:
        """An unknown symbol returns the void fallback, not a KeyError."""
        assert get_symbol_type("not_a_real_symbol") == {"kind": "base", "name": "void"}
