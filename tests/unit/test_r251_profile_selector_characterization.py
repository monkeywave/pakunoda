"""R251 characterization: pin profile_selector branches its other tests leave thin."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest import mock

from pakunoda import profile_selector as ps
from pakunoda.init_task import TaskStructLayout

if TYPE_CHECKING:
    import pytest


def _result() -> Any:
    return SimpleNamespace(metadata={}, warnings=[], timings={})


class TestSelectClosestProfile:
    def test_all_unparseable_versions_answer_none(self) -> None:
        rows = [{"kernel_version": "garbage"}, {"kernel_version": "x.y"}]
        with mock.patch.object(ps, "_selectable_profiles", return_value=rows):
            assert ps.select_closest_profile("5.15.0") is None

    def test_weighted_distance_picks_nearest_and_logs(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        rows = [
            {"kernel_version": "5.10.0"},
            {"kernel_version": "5.15.9"},
            {"kernel_version": "6.15.0"},
        ]
        with (
            mock.patch.object(ps, "_selectable_profiles", return_value=rows),
            caplog.at_level(logging.INFO, logger=ps.logger.name),
        ):
            assert ps.select_closest_profile("5.15.0") is rows[1]
        assert "Closest profile: '5.15.9' (distance 9 from '5.15.0')" in caplog.text

    def test_unparseable_dump_version_answers_none(self) -> None:
        rows = [{"kernel_version": "5.15.0"}]
        with mock.patch.object(ps, "_selectable_profiles", return_value=rows):
            assert ps.select_closest_profile("nonsense") is None


class TestRefineInitTaskWithDonor:
    def _refine(self, refined: int | None, current: int = 0x1000) -> tuple[int, Any]:
        result = _result()
        layout = TaskStructLayout(comm_offset=0x5A0)
        with (
            mock.patch.object(TaskStructLayout, "from_isf", return_value=layout),
            mock.patch.object(ps, "resolve_init_task_from_comm_hits", return_value=refined),
        ):
            out = ps._refine_init_task_with_donor(
                mock.Mock(),
                None,
                result,
                {},
                [0x2000],
                {},
                anchor_phys=None,
                current_phys=current,
            )
        return out, result

    def test_no_refinement_keeps_search_answer(self) -> None:
        out, result = self._refine(None)
        assert out == 0x1000
        assert result.metadata == {ps.INIT_TASK_PHYS_SOURCE_KEY: "backward_search"}

    def test_differing_refinement_records_both(self) -> None:
        out, result = self._refine(0x1800)
        assert out == 0x1800
        assert list(result.metadata.items()) == [
            (ps.INIT_TASK_PHYS_SOURCE_KEY, "donor_comm_offset"),
            (ps.INIT_TASK_PHYS_SEARCHED_KEY, 0x1000),
            ("init_task_phys", 0x1800),
        ]

    def test_equal_refinement_records_no_searched_key(self) -> None:
        out, result = self._refine(0x1000)
        assert out == 0x1000
        assert list(result.metadata) == [ps.INIT_TASK_PHYS_SOURCE_KEY, "init_task_phys"]
