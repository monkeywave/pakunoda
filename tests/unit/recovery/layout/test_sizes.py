"""`KallsymsIndex` and the kallsyms-adjacency size bound."""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.layout_claims import LayoutTier
from pakunoda.recovery.layout.rules import WINDOW_CAP
from pakunoda.recovery.layout.sizes import KallsymsIndex, size_bound_claim

_BASE = 0xFFFF_FFFF_8200_0000
_SYMBOLS = {
    "init_task": _BASE,
    "init_mm": _BASE + 0x2000,
    "_text": 0xFFFF_FFFF_8100_0000,
    "_stext": 0xFFFF_FFFF_8100_0000,
    "startup_64": 0xFFFF_FFFF_8100_0000,
    "cpu_number": 0x4000,
    "far_away": _BASE + 0x40_0000,
}


def test_build_keeps_kernel_vas_only_and_groups_aliases() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert 0x4000 not in index.addresses
    assert index.names_at(0xFFFF_FFFF_8100_0000) == ("_stext", "_text", "startup_64")
    assert index.addresses == tuple(sorted(index.addresses))
    assert index.names_at(0x1234) == ()


def test_addresses_of_unions_aliases_and_ignores_unknown_names() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert index.addresses_of(("_text", "no_such_symbol")) == {0xFFFF_FFFF_8100_0000}
    assert index.addresses_of(("cpu_number",)) == frozenset()
    assert index.addresses_of(("init_task", "init_mm")) == {_BASE, _BASE + 0x2000}


def test_next_after_and_window_length() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert index.next_after(_BASE) == (_BASE + 0x2000, ("init_mm",))
    assert index.window_length(_BASE) == 0x2000
    assert index.window_length(_BASE + 0x2000) == WINDOW_CAP
    assert index.next_after(_BASE + 0x40_0000) is None
    assert index.window_length(_BASE + 0x40_0000) == WINDOW_CAP


def test_in_image_span_bounds_on_the_named_addresses() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert index.in_image_span(_BASE + 0x100)
    assert not index.in_image_span(0xFFFF_8880_0000_0000)
    assert not KallsymsIndex.build({}, X86_64Arch()).in_image_span(_BASE)


def test_size_bound_claim_from_the_next_symbol() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    claim = size_bound_claim("task_struct", "init_task", _BASE, index)
    assert claim is not None
    assert claim.is_size_claim and claim.tier is LayoutTier.BOUND and claim.width == 0x2000
    assert claim.source == "anchor"
    assert claim.evidence == ("init_task+0x2000 == &init_mm (next kallsyms symbol)",)


def test_size_bound_claim_declines_beyond_the_cap_or_without_a_neighbour() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert size_bound_claim("mm_struct", "init_mm", _BASE + 0x2000, index) is None
    assert size_bound_claim("x", "far_away", _BASE + 0x40_0000, index) is None
    wide = size_bound_claim("mm_struct", "init_mm", _BASE + 0x2000, index, cap=0x80_0000)
    assert wide is not None


def test_build_uses_the_architecture_va_test() -> None:
    arm = {"init_task": 0xFFFF_8000_1200_0000, "percpu": 0x2000, "tagged": 0x3FFF_8000_1200_0100}
    index = KallsymsIndex.build(arm, AArch64Arch())
    assert 0x2000 not in index.addresses
    assert 0xFFFF_8000_1200_0000 in index.addresses


def test_by_name_is_the_kernel_va_half_of_the_table() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert index.by_name == {k: v for k, v in _SYMBOLS.items() if k != "cpu_number"}
    assert "cpu_number" not in index.by_name


def test_addresses_of_resolves_by_name_lookup() -> None:
    index = KallsymsIndex.build(_SYMBOLS, X86_64Arch())
    assert index.addresses_of(("startup_64",)) == {_SYMBOLS["startup_64"]}
    assert index.addresses_of(()) == frozenset()
    assert index.addresses_of(("far_away", "far_away")) == {_SYMBOLS["far_away"]}
