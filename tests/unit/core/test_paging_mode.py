"""Tests for `core.paging_mode`: the stated paging depth and Volatility's limit."""

from __future__ import annotations

import pytest

from pakunoda.core.paging_mode import (
    IMAGE_FEATURE_LA57,
    PAGING_LEVELS_SOURCE,
    image_features,
    paging_levels_record,
    volatility_paging_warning,
)
from pakunoda.core.upstream_defects import UPSTREAM_DEFECTS
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts


def facts_with(numbers: dict[str, int]) -> VMCoreinfoFacts:
    """A minimal accepted note carrying only *numbers*."""
    return VMCoreinfoFacts(
        osrelease="6.19.12-1-default",
        kernel_offset=0x26800000,
        symbols={},
        numbers=numbers,
        page_size=4096,
        cross_validated=True,
        compared_symbols=3,
    )


class TestPagingLevelsRecord:
    @pytest.mark.parametrize(("flag", "levels"), [(1, 5), (0, 4)])
    def test_records_the_stated_depth(self, flag: int, levels: int) -> None:
        record = paging_levels_record(facts_with({"pgtable_l5_enabled": flag}))
        assert record == {"levels": levels, "source": PAGING_LEVELS_SOURCE}

    def test_unstated_depth_is_not_recorded_as_four_levels(self) -> None:
        assert paging_levels_record(facts_with({"phys_base": 0x1000000})) is None

    def test_no_note_records_nothing(self) -> None:
        assert paging_levels_record(None) is None


class TestVolatilityPagingWarning:
    def test_five_levels_warns_and_names_the_checked_build(self) -> None:
        warning = volatility_paging_warning({"levels": 5, "source": "x"})
        assert warning is not None
        assert "5-level paging (LA57)" in warning
        assert "checked: 2.28.2" in warning
        assert "linux.pslist exits 0 with a header-only table" in warning

    def test_warning_quotes_the_registry_entry(self) -> None:
        """One statement of the fact: the registry's LA57 entry."""
        (la57,) = [d for d in UPSTREAM_DEFECTS if d.image_condition == IMAGE_FEATURE_LA57]
        warning = volatility_paging_warning({"levels": 5, "source": "x"})
        assert warning is not None and warning.endswith(la57.summary)

    def test_four_levels_is_silent(self) -> None:
        assert volatility_paging_warning({"levels": 4, "source": "x"}) is None


class TestImageFeatures:
    """The paging record, as the feature set `core.upstream_defects` checks."""

    def test_a_5_level_record_states_la57(self) -> None:
        assert image_features({"levels": 5}) == frozenset({IMAGE_FEATURE_LA57})

    def test_a_4_level_record_states_its_absence(self) -> None:
        assert image_features({"levels": 4}) == frozenset()

    @pytest.mark.parametrize("record", [None, "five", {}, {"levels": "5"}, {"levels": 3}])
    def test_anything_else_is_unknown_not_absent(self, record: object) -> None:
        assert image_features(record) is None

    def test_it_reads_what_paging_levels_record_writes(self) -> None:
        record = paging_levels_record(facts_with({"pgtable_l5_enabled": 1}))
        assert image_features(record) == frozenset({IMAGE_FEATURE_LA57})
