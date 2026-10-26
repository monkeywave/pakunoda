"""The cross-source invariants, as `validate_isf` reports them.

`core.symbol_invariants` asks whether facts recovered by mutually ignorant
producers agree -- kallsyms supplies the ksymtab bounds and the text markers,
BTF supplies ``sizeof(struct kernel_symbol)`` -- and until this wiring existed
it had no production caller at all, so nothing held it in agreement with the
producers it validates.

Two properties this file exists to hold:

* the invariants actually run on a finished ISF, against the real fields
  (``symbols[name]["address"]`` and ``user_types["kernel_symbol"]["size"]``),
  rather than only in their own unit tests,
* a violation *reports*. The module's own `list_head` precedent is that a real
  crash dump can violate a real invariant, so a violation lowers confidence in
  a profile and must never withdraw it.
"""

from __future__ import annotations

from typing import Any

from pakunoda.core.symbol_invariants import isf_symbol_addresses
from pakunoda.generators.isf_validator import _kernel_symbol_size, validate_isf

#: `sizeof(struct kernel_symbol)` on every PREL32 kernel: three ``int``s.
PREL32_SIZE = 12

#: The base the fixtures below hang their ksymtab off. Arbitrary, but a kernel
#: virtual address so the numbers read like the ones a real profile carries.
KSYMTAB_START = 0xFFFFFFFF82000000


def _isf(
    symbols: dict[str, dict[str, Any]] | None = None,
    user_types: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A structurally complete ISF carrying only what a test wants judged.

    The ``pointer`` base type is present because its absence is a hard error,
    and this file's subject is a *warning* -- without it the is-still-valid
    assertion below would be measuring the wrong finding.
    """
    return {
        "metadata": {"format": "6.2.0"},
        "base_types": {"pointer": {"size": 8, "signed": False, "kind": "int", "endian": "little"}},
        "user_types": user_types or {},
        "enums": {},
        "symbols": symbols or {},
    }


def _ksymtab_isf(span: int, size: int | None = PREL32_SIZE) -> dict[str, Any]:
    """One exported-symbol section *span* bytes wide, sized by BTF at *size*."""
    user_types = {} if size is None else {"kernel_symbol": {"size": size, "fields": {}}}
    return _isf(
        symbols={
            "__start___ksymtab": {"address": KSYMTAB_START},
            "__stop___ksymtab": {"address": KSYMTAB_START + span},
        },
        user_types=user_types,
    )


def _invariant_warnings(result: Any) -> list[str]:
    return [w for w in result.warnings if "Symbol invariant" in w]


class TestTheInvariantsRun:
    def test_a_divisible_span_raises_no_warning(self) -> None:
        result = validate_isf(_ksymtab_isf(PREL32_SIZE * 5138), check_schema=False)
        assert _invariant_warnings(result) == []

    def test_an_indivisible_span_is_named_in_a_warning(self) -> None:
        """The check that separates a right kernel_symbol size from a wrong one."""
        result = validate_isf(_ksymtab_isf(PREL32_SIZE * 5138 + 8), check_schema=False)
        warning = _invariant_warnings(result)[0]
        assert "ksymtab-stride" in warning
        assert "not a multiple of kernel_symbol size 12" in warning

    def test_an_inverted_bound_pair_is_reported(self) -> None:
        result = validate_isf(_ksymtab_isf(-64), check_schema=False)
        assert "stop precedes start" in _invariant_warnings(result)[0]

    def test_text_markers_out_of_link_order_are_reported(self) -> None:
        """The non-uniform error: one marker recovered by a different path."""
        result = validate_isf(
            _isf(
                symbols={
                    "_stext": {"address": 0xFFFFFFFF81000000},
                    "_etext": {"address": 0xFFFFFFFF80000000},
                }
            ),
            check_schema=False,
        )
        warning = _invariant_warnings(result)[0]
        assert "kernel-text-order" in warning
        assert "1 out of order" in warning

    def test_markers_in_link_order_raise_no_warning(self) -> None:
        result = validate_isf(
            _isf(
                symbols={
                    "_stext": {"address": 0xFFFFFFFF81000000},
                    "_etext": {"address": 0xFFFFFFFF81E00000},
                    "_sinittext": {"address": 0xFFFFFFFF83000000},
                    "_einittext": {"address": 0xFFFFFFFF83100000},
                    "_end": {"address": 0xFFFFFFFF84000000},
                }
            ),
            check_schema=False,
        )
        assert _invariant_warnings(result) == []


class TestAViolationIsADiagnostic:
    def test_a_violation_does_not_invalidate_the_profile(self) -> None:
        """A crash dump can violate a real invariant; refusing the profile is worse."""
        result = validate_isf(_ksymtab_isf(PREL32_SIZE * 10 + 1), check_schema=False)
        assert _invariant_warnings(result)
        assert result.is_valid
        assert result.errors == []


class TestAbsenceIsNotEvidence:
    def test_a_profile_without_a_kernel_symbol_size_is_not_judged(self) -> None:
        """BTF supplied no size, so the ksymtab question cannot be asked."""
        result = validate_isf(_ksymtab_isf(61, size=None), check_schema=False)
        assert _invariant_warnings(result) == []

    def test_an_empty_profile_is_not_judged(self) -> None:
        assert _invariant_warnings(validate_isf(_isf(), check_schema=False)) == []

    def test_the_dump_only_invariant_is_never_reported_from_here(self) -> None:
        """`check_kallsyms_num_syms` needs the dump; neither count reaches an ISF."""
        result = validate_isf(_ksymtab_isf(PREL32_SIZE * 8 + 3), check_schema=False)
        assert _invariant_warnings(result)
        assert not any("kallsyms-num-syms" in w for w in result.warnings)


class TestTheIsfAccessors:
    def test_addresses_are_read_from_the_isf_symbol_shape(self) -> None:
        assert isf_symbol_addresses({"init_task": {"address": 4096, "type": {}}}) == {
            "init_task": 4096
        }

    def test_an_entry_without_an_integer_address_is_dropped_not_defaulted(self) -> None:
        """A substituted zero would be a fact nobody measured."""
        assert (
            isf_symbol_addresses(
                {
                    "typed_only": {"type": {"kind": "base"}},
                    "not_a_dict": 12,
                    "wrong_type": {"address": "0x1000"},
                }
            )
            == {}
        )

    def test_the_kernel_symbol_size_comes_from_user_types(self) -> None:
        assert _kernel_symbol_size({"kernel_symbol": {"size": 16}}) == 16

    def test_an_absent_or_unusable_kernel_symbol_size_is_none(self) -> None:
        assert _kernel_symbol_size({}) is None
        assert _kernel_symbol_size({"kernel_symbol": {}}) is None
        assert _kernel_symbol_size({"kernel_symbol": {"size": None}}) is None
