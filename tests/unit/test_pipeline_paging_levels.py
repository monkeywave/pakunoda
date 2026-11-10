"""The pipeline's publication and stamping of the kernel's stated paging depth."""

from __future__ import annotations

from typing import Any

from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.paging_mode import PAGING_LEVELS_KEY, PAGING_LEVELS_SOURCE
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.pipeline import PipelineResult, stamp_reconstructed_provenance
from pakunoda.pipeline_stages.provenance import _publish_paging_levels, _stamp_published_records


def result_with_note(numbers: dict[str, int] | None) -> PipelineResult:
    """A run whose accepted vmcoreinfo note carries *numbers*, or no note."""
    result = PipelineResult()
    if numbers is not None:
        result.vmcoreinfo = VMCoreinfoFacts(
            osrelease="6.19.12-1-default",
            kernel_offset=0x26800000,
            symbols={},
            numbers=numbers,
            page_size=4096,
            cross_validated=True,
            compared_symbols=3,
        )
    return result


def la57_warnings(result: PipelineResult) -> list[str]:
    return [w for w in result.warnings if "LA57" in w]


class TestPublishPagingLevels:
    def test_five_levels_publishes_and_warns_once(self) -> None:
        result = result_with_note({"pgtable_l5_enabled": 1})
        _publish_paging_levels(result)
        _publish_paging_levels(result)  # a second merge must not repeat it
        assert result.metadata[PAGING_LEVELS_KEY] == {
            "levels": 5,
            "source": PAGING_LEVELS_SOURCE,
        }
        assert len(la57_warnings(result)) == 1

    def test_four_levels_publishes_without_warning(self) -> None:
        result = result_with_note({"pgtable_l5_enabled": 0})
        _publish_paging_levels(result)
        assert result.metadata[PAGING_LEVELS_KEY]["levels"] == 4
        assert la57_warnings(result) == []

    def test_unstated_or_absent_note_publishes_nothing(self) -> None:
        for result in (result_with_note({}), result_with_note(None)):
            _publish_paging_levels(result)
            assert PAGING_LEVELS_KEY not in result.metadata
            assert result.warnings == []


class TestStampPagingLevels:
    def test_stamps_the_published_record(self) -> None:
        record = {"levels": 5, "source": PAGING_LEVELS_SOURCE}
        result = PipelineResult(metadata={PAGING_LEVELS_KEY: record})
        pakunoda: dict[str, Any] = {}
        _stamp_published_records(result, pakunoda)
        assert pakunoda[PAGING_LEVELS_KEY] == record

    def test_writes_nothing_when_unpublished(self) -> None:
        pakunoda: dict[str, Any] = {}
        _stamp_published_records(PipelineResult(), pakunoda)
        assert pakunoda == {}

    def test_reconstructed_provenance_carries_it(self) -> None:
        result = result_with_note({"pgtable_l5_enabled": 1})
        _publish_paging_levels(result)
        isf: dict[str, Any] = {}
        stamp_reconstructed_provenance(result, isf)
        block = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert block[PAGING_LEVELS_KEY]["levels"] == 5
