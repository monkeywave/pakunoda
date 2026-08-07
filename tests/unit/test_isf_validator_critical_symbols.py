"""The symbol list the validator holds the profile to.

`CRITICAL_SYMBOLS` held four names while `VOL3_REQUIRED_SYMBOLS` held
thirty-six, so a profile could lose `init_mm` -- one of the symbols the "N of
36" figures are counted over, and one the layout check can now omit -- and the
validator would say nothing about it. Widening it means the two lists are
defined in terms of each other, and these tests pin the exclusions so that
adding a Vol3-required symbol makes it critical unless a reason is written down.
"""
from __future__ import annotations

from pakunoda.core.constants import DTB_SYMBOLS, VOL3_REQUIRED_SYMBOLS
from pakunoda.generators.isf_validator import (
    _NON_CRITICAL_SYMBOLS,
    CRITICAL_SYMBOLS,
    validate_isf,
)


class TestCriticalSymbolsAreDerived:
    def test_every_critical_symbol_is_vol3_required(self) -> None:
        assert set(CRITICAL_SYMBOLS) <= set(VOL3_REQUIRED_SYMBOLS)

    def test_the_two_lists_partition_each_other(self) -> None:
        """No third list: a required symbol is critical or excluded, never both."""
        assert set(CRITICAL_SYMBOLS) | _NON_CRITICAL_SYMBOLS == set(
            VOL3_REQUIRED_SYMBOLS
        )
        assert not set(CRITICAL_SYMBOLS) & _NON_CRITICAL_SYMBOLS

    def test_init_mm_is_critical(self) -> None:
        """The symbol whose silent loss motivated the widening."""
        assert "init_mm" in CRITICAL_SYMBOLS

    def test_the_four_original_names_are_still_critical(self) -> None:
        for name in ("init_task", "modules", "init_net", "linux_banner"):
            assert name in CRITICAL_SYMBOLS

    def test_dtb_symbols_are_excluded_because_one_of_three_suffices(self) -> None:
        """Requiring all three would warn on every correct profile."""
        assert not set(DTB_SYMBOLS) & set(CRITICAL_SYMBOLS)

    def test_x86_64_only_layout_symbols_are_excluded(self) -> None:
        """An ARM64 kernel has no `page_offset_base`, and the ISF says no arch."""
        for name in ("page_offset_base", "vmemmap_base", "vmalloc_base"):
            assert name not in CRITICAL_SYMBOLS

    def test_the_printk_alternatives_are_excluded(self) -> None:
        """A kernel carries `prb` or the log_buf cursors, never both."""
        for name in ("prb", "log_first_idx", "clear_idx"):
            assert name not in CRITICAL_SYMBOLS


def _minimal_isf(symbols: dict[str, dict[str, int]]) -> dict[str, object]:
    return {
        "metadata": {"format": "6.2.0"},
        "base_types": {},
        "user_types": {},
        "enums": {},
        "symbols": symbols,
    }


class TestValidatorReportsTheWiderList:
    def test_a_missing_critical_symbol_is_named_in_a_warning(self) -> None:
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert any("Missing critical symbol: init_mm" in w for w in result.warnings)

    def test_present_symbols_are_not_warned_about(self) -> None:
        symbols = {name: {"address": 0x1000} for name in CRITICAL_SYMBOLS}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("Missing critical symbol" in w for w in result.warnings)

    def test_the_absence_is_a_warning_and_not_a_failure(self) -> None:
        """A profile missing data symbols is still usable for the plugins that
        never read them, so this reports rather than rejects."""
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert not any("critical symbol" in e for e in result.errors)
