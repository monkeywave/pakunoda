"""Tests for the verification-mode blinding of `synthesize_data_symbols`.

`verify_data_symbol_recovery` keeps kallsyms' answers in the shared table so
they can serve as the oracle. `_published_derivation` also reads the *symbols*
argument as a corroborating source, so a full table let the oracle vote on the
answer it later scores. `_completion_blinded_names` decides what to withhold,
`_blind_to_completion_targets` withholds it, and the call site does so only in
verification mode -- stamping `COMPLETION_BLINDED_NAMES_KEY` as the record.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.pipeline_stages.keys import COMPLETION_BLINDED_NAMES_KEY
from pakunoda.pipeline_stages.synthesis import (
    _blind_to_completion_targets,
    _completion_alias_sources,
    _completion_blinded_names,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    SYNTHESIZABLE_SYMBOLS,
)
from tests.unit.test_pipeline_verify_recovery import _complete_kallsyms_table, _run

#: Text and anchor symbols a `CONFIG_KALLSYMS_ALL=n` kernel still publishes;
#: none is a completion target, so none may ever be withheld.
_TEXT_SYMBOLS = {
    "_stext": 0xFFFF_FFFF_8100_0000,
    "_etext": 0xFFFF_FFFF_81E0_0000,
    "sock_sendmsg": 0xFFFF_FFFF_8180_0000,
    "init_task": 0xFFFF_FFFF_8200_0000,
}

_X86_ALIAS_SOURCES = {"init_top_pgt": 0xFFFF_FFFF_8300_0000}


def _table_with_every_target() -> dict[str, int]:
    return _complete_kallsyms_table() | _TEXT_SYMBOLS


class TestBlindedNamesOnX8664:
    def test_hides_every_present_synthesizable_name(self) -> None:
        hidden = _completion_blinded_names(_table_with_every_target(), X86_64Arch())
        assert hidden >= SYNTHESIZABLE_SYMBOLS

    def test_hides_the_current_alias_source(self) -> None:
        table = _table_with_every_target() | _X86_ALIAS_SOURCES
        assert "init_top_pgt" in _completion_blinded_names(table, X86_64Arch())

    @pytest.mark.parametrize("source", ["init_top_pgt", "init_level4_pgt"])
    def test_alias_source_is_hidden_even_without_its_target(self, source: str) -> None:
        """x86_64 never publishes `swapper_pg_dir`; the source alone leaks it.

        ``init_level4_pgt`` is the pre-4.13 spelling of ``init_top_pgt``.
        """
        table = {source: 0xFFFF_FFFF_8300_0000, **_TEXT_SYMBOLS}
        assert _completion_blinded_names(table, X86_64Arch()) == {source}

    def test_keeps_text_symbols_visible(self) -> None:
        table = _table_with_every_target() | _X86_ALIAS_SOURCES
        hidden = _completion_blinded_names(table, X86_64Arch())
        assert hidden.isdisjoint(_TEXT_SYMBOLS)

    def test_returns_only_names_present(self) -> None:
        table = {"init_net": 0x1000, "modules": 0x2000, **_TEXT_SYMBOLS}
        hidden = _completion_blinded_names(table, X86_64Arch())
        assert hidden == {"init_net", "modules"}

    def test_empty_table_hides_nothing(self) -> None:
        assert _completion_blinded_names({}, X86_64Arch()) == frozenset()


class TestBlindedNamesOnAArch64:
    def test_idt_table_is_not_a_target_and_stays_visible(self) -> None:
        """ARM64 excuses `idt_table`, so a symbol of that name is not withheld."""
        assert "idt_table" in AArch64Arch().inapplicable_required_symbols
        hidden = _completion_blinded_names(_table_with_every_target(), AArch64Arch())
        assert "idt_table" not in hidden

    def test_hides_every_other_synthesizable_name(self) -> None:
        hidden = _completion_blinded_names(_table_with_every_target(), AArch64Arch())
        assert hidden == (SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS) - {"idt_table"}

    def test_x86_spellings_are_not_alias_sources_here(self) -> None:
        table = {"init_top_pgt": 0x1000, "init_level4_pgt": 0x2000}
        assert _completion_blinded_names(table, AArch64Arch()) == frozenset()


class TestBlindedNamesWithoutArch:
    def test_hides_every_present_synthesizable_name(self) -> None:
        hidden = _completion_blinded_names(_table_with_every_target(), None)
        assert hidden == SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS

    def test_hides_the_optional_seq_ops_too(self) -> None:
        """The synthesis derives them, so verify mode must not hand them over."""
        table = {"tcp6_seq_ops": 0x1000, **_TEXT_SYMBOLS}
        assert _completion_blinded_names(table, None) == {"tcp6_seq_ops"}

    def test_declares_no_alias_sources(self) -> None:
        table = {"init_top_pgt": 0x1000, **_TEXT_SYMBOLS}
        assert _completion_blinded_names(table, None) == frozenset()


class TestCompletionAliasSources:
    def test_x86_64_swapper_pg_dir_target_yields_both_spellings(self) -> None:
        sources = _completion_alias_sources({"swapper_pg_dir"}, X86_64Arch())
        assert sources == {"init_top_pgt", "init_level4_pgt"}

    def test_targets_without_swapper_pg_dir_yield_nothing(self) -> None:
        targets = SYNTHESIZABLE_SYMBOLS - {"swapper_pg_dir"}
        assert _completion_alias_sources(targets, X86_64Arch()) == frozenset()

    def test_no_arch_yields_nothing(self) -> None:
        assert _completion_alias_sources(SYNTHESIZABLE_SYMBOLS, None) == frozenset()

    def test_aarch64_declares_no_alias_sources(self) -> None:
        assert _completion_alias_sources(SYNTHESIZABLE_SYMBOLS, AArch64Arch()) == frozenset()


class TestBlindToCompletionTargets:
    def test_does_not_mutate_its_input(self) -> None:
        table = _table_with_every_target() | _X86_ALIAS_SOURCES
        snapshot = dict(table)
        view, _ = _blind_to_completion_targets(table, X86_64Arch())
        assert table == snapshot
        assert view is not table

    def test_preserves_non_target_values(self) -> None:
        table = _table_with_every_target() | _X86_ALIAS_SOURCES
        view, _ = _blind_to_completion_targets(table, X86_64Arch())
        assert view == _TEXT_SYMBOLS

    def test_hidden_is_the_set_actually_withheld(self) -> None:
        table = _table_with_every_target() | _X86_ALIAS_SOURCES
        view, hidden = _blind_to_completion_targets(table, X86_64Arch())
        assert hidden == _completion_blinded_names(table, X86_64Arch())
        assert hidden == table.keys() - view.keys()

    def test_a_table_without_targets_passes_through_unchanged(self) -> None:
        view, hidden = _blind_to_completion_targets(_TEXT_SYMBOLS, X86_64Arch())
        assert view == _TEXT_SYMBOLS
        assert hidden == frozenset()


class TestCallSite:
    """Drives the stubbed pipeline from `test_pipeline_verify_recovery`."""

    def test_verify_mode_hands_the_synthesis_a_blinded_table(self) -> None:
        _, synthesis, _, _ = _run(verify=True, symbols=_complete_kallsyms_table())
        assert len(synthesis.symbol_tables) == 1
        table = synthesis.symbol_tables[0]
        assert table is not None
        assert SYNTHESIZABLE_SYMBOLS.isdisjoint(table)
        assert table["_stext"] == _complete_kallsyms_table()["_stext"]

    def test_verify_mode_stamps_the_withheld_names(self) -> None:
        result, _, _, _ = _run(verify=True, symbols=_complete_kallsyms_table())
        stamped = result.metadata[COMPLETION_BLINDED_NAMES_KEY]
        assert stamped == sorted(stamped)
        assert set(stamped) == SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS

    def test_default_mode_hands_over_the_full_table_unstamped(self) -> None:
        symbols = _complete_kallsyms_table()
        del symbols["modules"]
        result, synthesis, _, _ = _run(verify=False, symbols=symbols)
        table = synthesis.symbol_tables[0]
        assert table is not None
        assert symbols.keys() <= table.keys()
        assert COMPLETION_BLINDED_NAMES_KEY not in result.metadata

    def test_verify_mode_without_a_table_passes_none_unstamped(self) -> None:
        result, synthesis, _, _ = _run(verify=True, symbols={})
        assert synthesis.symbol_tables == [None]
        assert COMPLETION_BLINDED_NAMES_KEY not in result.metadata
