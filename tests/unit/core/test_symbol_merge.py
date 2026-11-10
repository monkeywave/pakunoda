"""Tests for the gap-fill-only merge every tier below kallsyms shares.

The body moved out of `pipeline` when `profile_selector` needed it too --
`profile_selector` cannot import `pipeline`, which imports it -- so the
invariant now has one home instead of two copies that could drift.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.pipeline_stages.symbol_table import _adopt_gap_symbols

if TYPE_CHECKING:
    import pytest


class TestAdoptGapSymbols:
    def test_a_gap_is_filled_and_reported(self) -> None:
        symbols = {"init_task": 1}
        adopted = adopt_gap_symbols(symbols, {"modules": 2}, "tier")
        assert adopted == ["modules"]
        assert symbols == {"init_task": 1, "modules": 2}

    def test_an_existing_name_is_never_overridden_nor_reported(self) -> None:
        symbols = {"init_task": 1}
        adopted = adopt_gap_symbols(symbols, {"init_task": 99}, "tier")
        assert adopted == []
        assert symbols["init_task"] == 1

    def test_running_twice_is_a_no_op(self) -> None:
        symbols: dict[str, int] = {}
        adopt_gap_symbols(symbols, {"modules": 2}, "tier")
        assert adopt_gap_symbols(symbols, {"modules": 3}, "tier") == []
        assert symbols["modules"] == 2

    def test_nothing_available_adopts_nothing(self) -> None:
        symbols = {"init_task": 1}
        assert adopt_gap_symbols(symbols, {}, "tier") == []

    def test_the_tier_is_named_in_the_log(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.INFO, logger="pakunoda.core.symbol_merge"):
            adopt_gap_symbols({}, {"modules": 2}, "vmcoreinfo")
        assert "vmcoreinfo" in caplog.text


class TestPipelineAliasIsTheSameFunction:
    """Six call sites and their tests spell it `pipeline._adopt_gap_symbols`."""

    def test_the_private_name_still_resolves_to_the_shared_body(self) -> None:
        assert _adopt_gap_symbols is adopt_gap_symbols
