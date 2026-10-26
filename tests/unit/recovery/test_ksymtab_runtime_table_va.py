"""`KsymtabFacts.runtime_table_va`: the table's runtime VA, only for a named carve."""

from __future__ import annotations

from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V3, KsymtabFacts

_TABLE_PHYS = 0x0260_0000
_DELTA = 0xFFFF_FFFF_8000_0000 + 0xC20_0000


def _facts(symbols: dict[str, int], delta: int | None) -> KsymtabFacts:
    return KsymtabFacts(
        symbols=symbols,
        entry_count=3,
        layout=LAYOUT_PREL32_V3,
        strings_start=0x0270_0000,
        strings_end=0x0271_0000,
        table_start=_TABLE_PHYS,
        va_pa_delta=delta,
    )


def test_a_named_carve_places_the_table_by_its_delta() -> None:
    facts = _facts({"printk": 0xFFFF_FFFF_8D00_0000}, _DELTA)
    assert facts.runtime_table_va == _TABLE_PHYS + _DELTA


def test_no_delta_means_no_table_va() -> None:
    assert _facts({}, None).runtime_table_va is None


def test_a_refused_delta_echoed_back_is_not_used() -> None:
    """Names declined beside a set delta: the delta was refused, not endorsed."""
    assert _facts({}, _DELTA).runtime_table_va is None
