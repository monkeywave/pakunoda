"""`_measured_image_end`'s memo dies with its walker instead of pinning the dump."""

from __future__ import annotations

import gc

from pakunoda.core import translate
from tests.unit.core.test_translate_past_image_end import (
    INIT_TASK_VA,
    RUNTIME_END,
    _MapWalker,
    _measured,
)


class TestImageEndMemo:
    def test_the_memo_entry_is_released_with_its_walker(self) -> None:
        walker = _MapWalker(RUNTIME_END)
        assert _measured(walker).with_measured_image_end(INIT_TASK_VA).image_end == RUNTIME_END
        assert walker in translate._IMAGE_END_MEMO
        before = len(translate._IMAGE_END_MEMO)
        del walker
        gc.collect()
        assert len(translate._IMAGE_END_MEMO) == before - 1

    def test_a_new_walker_measures_afresh(self) -> None:
        first, second = _MapWalker(RUNTIME_END), _MapWalker(RUNTIME_END)
        _measured(first).with_measured_image_end(INIT_TASK_VA)
        assert _measured(second).with_measured_image_end(INIT_TASK_VA).image_end == RUNTIME_END
        assert second.calls
