"""``pkmap_count`` on the two legs that build their own symbol dicts.

Volatility's 32-bit stacker reads ``get_symbol("pkmap_count").type.count``
inside ``stack()`` (``automagic/linux.py``) to choose between
``intel.LinuxIntelPAE`` and the two-level ``intel.LinuxIntel``. The read is
uncaught, so an untyped or ``void``-typed symbol raises ``AttributeError``
before any plugin runs, and an *omitted* one silently selects the two-level
layer -- right on a non-PAE kernel and wrong on a PAE one.

`generators.isf_generator` already routes the BTF and dwarfdump legs through
`pkmap_count_descriptor`. Two legs bypassed it: `profile_selector`'s live
kallsyms replacement, which emitted the donor's ``void`` and so produced the
crash, and `generators.vmcoreinfo_types`, which omitted the symbol and so
produced the silent mis-selection. These tests pin both.

The spans are measured: Debian 4.19.0-12-686 i386 places ``high_memory``
``0x1000`` above ``pkmap_count`` (1024 elements, two-level) and Debian 12
``6.1.0-50-686-pae`` places it ``0x800`` above (512 elements, PAE).
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.generators.isf_generator import PKMAP_COUNT_SYMBOL
from pakunoda.generators.vmcoreinfo_types import build_vmcoreinfo_type_store
from pakunoda.profile_selector import _apply_live_kallsyms

#: Debian 4.19.0-12-686 i386, from the donor ISF.
PKMAP_COUNT_419 = 0xC1A5_6640
HIGH_MEMORY_419 = 0xC1A5_7640

#: The two spans and the ``LAST_PKMAP`` each implies, as
#: `pkmap_element_count` derives them.
TWO_LEVEL_ELEMENTS = 1024
PAE_ELEMENTS = 512

_VOID: dict[str, Any] = {"kind": "base", "name": "void"}


def _donor_isf() -> dict[str, Any]:
    """A donor ISF typing ``pkmap_count`` the way dwarf2json actually does.

    ``void`` -- measured on both i386 donors in the corpus. This is the input
    that produced the crash, so the fixture must not improve on it.
    """
    return {
        "symbols": {
            PKMAP_COUNT_SYMBOL: {"address": PKMAP_COUNT_419, "type": dict(_VOID)},
            "high_memory": {"address": HIGH_MEMORY_419, "type": dict(_VOID)},
        },
        "user_types": {},
        "base_types": {},
        "enums": {},
    }


class _Result:
    """The `PipelineResult` surface `_apply_live_kallsyms` writes to."""

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.metadata: dict[str, Any] = {}


class TestProfileSelectorLeg:
    """`_apply_live_kallsyms`, the leg a no-BTF i386 dump actually lands on."""

    def test_pkmap_count_is_emitted_as_an_array(self) -> None:
        isf = _donor_isf()
        syms = {PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419, "high_memory": HIGH_MEMORY_419}
        _apply_live_kallsyms(isf, syms, _Result())
        assert isf["symbols"][PKMAP_COUNT_SYMBOL]["type"]["kind"] == "array"

    def test_the_element_count_is_derived_from_the_span(self) -> None:
        isf = _donor_isf()
        syms = {PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419, "high_memory": HIGH_MEMORY_419}
        _apply_live_kallsyms(isf, syms, _Result())
        assert isf["symbols"][PKMAP_COUNT_SYMBOL]["type"]["count"] == TWO_LEVEL_ELEMENTS

    def test_a_pae_span_yields_the_pae_count(self) -> None:
        """512 is one of the two values Volatility reads as PAE."""
        isf = _donor_isf()
        syms = {
            PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419,
            "high_memory": PKMAP_COUNT_419 + PAE_ELEMENTS * 4,
        }
        _apply_live_kallsyms(isf, syms, _Result())
        assert isf["symbols"][PKMAP_COUNT_SYMBOL]["type"]["count"] == PAE_ELEMENTS

    def test_the_donors_void_never_reaches_the_isf(self) -> None:
        """The defect: ``void`` answers ``.count`` with an AttributeError."""
        isf = _donor_isf()
        _apply_live_kallsyms(isf, {PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419}, _Result())
        assert isf["symbols"][PKMAP_COUNT_SYMBOL]["type"] != _VOID

    def test_an_underivable_span_becomes_a_count_zero_tombstone(self) -> None:
        """Reaches Volatility's two-level fall-through without crashing."""
        isf = _donor_isf()
        _apply_live_kallsyms(isf, {PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419}, _Result())
        assert isf["symbols"][PKMAP_COUNT_SYMBOL]["type"] == {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "base", "name": "int"},
        }

    def test_other_symbols_still_keep_the_donors_type(self) -> None:
        """The routing is one name wide; nothing else changes behaviour."""
        isf = _donor_isf()
        isf["symbols"]["high_memory"]["type"] = {"kind": "base", "name": "long int"}
        _apply_live_kallsyms(isf, {"high_memory": HIGH_MEMORY_419}, _Result())
        assert isf["symbols"]["high_memory"]["type"] == {
            "kind": "base",
            "name": "long int",
        }

    def test_a_symbol_table_without_pkmap_count_gains_nothing(self) -> None:
        """No address is invented: Volatility guards its branch on the name."""
        isf = _donor_isf()
        _apply_live_kallsyms(isf, {"high_memory": HIGH_MEMORY_419}, _Result())
        assert PKMAP_COUNT_SYMBOL not in isf["symbols"]


def _facts(symbols: dict[str, int]) -> VMCoreinfoFacts:
    """A note carrying the minimum ``task_struct`` layout plus *symbols*.

    `build_vmcoreinfo_type_store` declines a note without ``comm``/``pid``/
    ``tasks`` and ``SIZE(task_struct)``, so those are the price of admission
    and are not what any test here is about. The offsets are the real
    Debian 4.19.0-12-686 i386 ones.
    """
    return VMCoreinfoFacts(
        osrelease="4.19.0-12-686",
        kernel_offset=0,
        symbols=MappingProxyType(dict(symbols)),
        numbers=MappingProxyType({}),
        page_size=4096,
        cross_validated=True,
        compared_symbols=3,
        struct_offsets=MappingProxyType(
            {
                "task_struct": MappingProxyType(
                    {"comm": 1164, "pid": 908, "tasks": 748}
                ),
                "list_head": MappingProxyType({"prev": 4}),
            }
        ),
        struct_sizes=MappingProxyType({"task_struct": 6016, "list_head": 8}),
    )


class TestVmcoreinfoTypesLeg:
    """`build_vmcoreinfo_type_store`, which omitted the symbol entirely."""

    def test_pkmap_count_is_emitted_when_the_note_publishes_it(self) -> None:
        store = build_vmcoreinfo_type_store(
            _facts({PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419, "high_memory": HIGH_MEMORY_419}),
            X86_32Arch(),
        )
        assert store is not None
        assert store.symbols[PKMAP_COUNT_SYMBOL]["type"]["count"] == TWO_LEVEL_ELEMENTS

    def test_the_descriptor_is_an_array_over_a_declared_base_type(self) -> None:
        """A descriptor naming a base type this profile does not define dangles."""
        store = build_vmcoreinfo_type_store(
            _facts({PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419, "high_memory": HIGH_MEMORY_419}),
            X86_32Arch(),
        )
        assert store is not None
        subtype = store.symbols[PKMAP_COUNT_SYMBOL]["type"]["subtype"]
        assert subtype["name"] in store.base_types

    def test_a_note_without_the_symbol_emits_nothing_for_it(self) -> None:
        store = build_vmcoreinfo_type_store(_facts({}), X86_32Arch())
        assert store is not None
        assert PKMAP_COUNT_SYMBOL not in store.symbols

    @pytest.mark.parametrize(
        ("span", "expected"), [(PAE_ELEMENTS * 4, PAE_ELEMENTS), (0x1000, TWO_LEVEL_ELEMENTS)]
    )
    def test_both_i386_spans_are_read(self, span: int, expected: int) -> None:
        store = build_vmcoreinfo_type_store(
            _facts(
                {
                    PKMAP_COUNT_SYMBOL: PKMAP_COUNT_419,
                    "high_memory": PKMAP_COUNT_419 + span,
                }
            ),
            X86_32Arch(),
        )
        assert store is not None
        assert store.symbols[PKMAP_COUNT_SYMBOL]["type"]["count"] == expected
