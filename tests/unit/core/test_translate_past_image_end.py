"""R245: past the measured `_end`, a measured image window defers to the walk.

The image window anchored at VMCOREINFO ``MODULES_END`` is *measured* at its
base, but its top is the architecture's reach, 128 MiB past `_end` on
deb-arm64. vmalloc'd ``bpf_prog`` pages live just above `_end`, and image
arithmetic handed them a wrong physical address that still landed in RAM.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from pakunoda.arch.registry import AARCH64
from pakunoda.core.pagetable import PermissionedMapping
from pakunoda.core.translate import MapRegime, VirtualTranslator

#: Measured on `debian-12_6.1.0-28-arm64.lime` (R245 entry, runtime frame).
DELTA = 0xFFFF_7FFE_3440_0000
WINDOW = (0xFFFF_8000_0804_0000, 0xFFFF_8000_1003_FFFF)
RUNTIME_END = 0xFFFF_8000_09AE_0000
INIT_TASK_VA = 0xFFFF_8000_0989_8C80
#: A `bpf_prog` past `_end`: what arithmetic said, and where the walk puts it.
BPF_PROG_VA = 0xFFFF_8000_09B4_D000
BPF_PROG_ARITHMETIC = 0x1_D574_D000
BPF_PROG_WALKED = 0x1_01CE_3000
PAGE = 0x1000


@dataclass(frozen=True)
class _Fmt:
    page_shift: int = 12
    states_execute_permission: bool = False


class _MapWalker:
    """Maps the image by the delta below *image_end*, plus explicit *extra* pages."""

    def __init__(self, image_end: int | None, extra: dict[int, int] | None = None) -> None:
        self.fmt = _Fmt()
        self._end = image_end
        self._extra = extra or {}
        self.calls: list[int] = []

    def walk(self, va: int) -> int | None:
        self.calls.append(va)
        if va in self._extra:
            return self._extra[va]
        if self._end is not None and WINDOW[0] <= va < self._end:
            return va - DELTA
        return None


class _LeafWalker(_MapWalker):
    """`_MapWalker` that reports 64 KiB leaves through `walk_with_permissions`."""

    LEAF = 0x1_0000

    def __init__(self, image_end: int) -> None:
        super().__init__(image_end)
        self.fmt = _Fmt(states_execute_permission=True)

    def walk_with_permissions(self, va: int) -> PermissionedMapping | None:
        phys = self.walk(va)
        return None if phys is None else PermissionedMapping(phys, True, self.LEAF)


def _measured(walker: _MapWalker | None = None) -> VirtualTranslator:
    translator = VirtualTranslator(
        arch=AARCH64,
        image_delta=DELTA,
        phys_offset=0x4000_0000,
        linear_map_base=AARCH64.default_linear_map_base(),
        image_va_range=WINDOW,
    )
    return translator if walker is None else translator.with_walker(walker)  # type: ignore[arg-type]


class TestTranslatePastImageEnd:
    def test_above_image_end_the_walk_answers_first(self) -> None:
        walker = _MapWalker(RUNTIME_END, {BPF_PROG_VA: BPF_PROG_WALKED})
        translator = _measured(walker).with_image_end(RUNTIME_END)
        assert translator.regime(BPF_PROG_VA) is MapRegime.IMAGE
        assert translator.translate(BPF_PROG_VA) == BPF_PROG_WALKED
        assert walker.calls == [BPF_PROG_VA]

    def test_below_image_end_the_arithmetic_answers_without_a_walk(self) -> None:
        walker = _MapWalker(RUNTIME_END, {INIT_TASK_VA: 0x1234})
        translator = _measured(walker).with_image_end(RUNTIME_END)
        assert translator.translate(INIT_TASK_VA) == INIT_TASK_VA - DELTA
        assert walker.calls == []

    def test_a_declined_walk_falls_back_to_the_arithmetic(self) -> None:
        walker = _MapWalker(RUNTIME_END)
        translator = _measured(walker).with_image_end(RUNTIME_END)
        assert translator.translate(BPF_PROG_VA) == BPF_PROG_ARITHMETIC
        assert walker.calls == [BPF_PROG_VA]

    def test_inert_without_an_image_end(self) -> None:
        walker = _MapWalker(RUNTIME_END, {BPF_PROG_VA: BPF_PROG_WALKED})
        translator = _measured(walker)
        assert translator.image_end is None
        assert translator.translate(BPF_PROG_VA) == BPF_PROG_ARITHMETIC
        assert walker.calls == []

    def test_with_walker_and_with_image_delta_keep_the_image_end(self) -> None:
        translator = _measured().with_image_end(RUNTIME_END)
        assert translator.with_image_delta(DELTA).image_end == RUNTIME_END
        assert translator.with_walker(_MapWalker(None)).image_end == RUNTIME_END  # type: ignore[arg-type]


class TestMeasuredImageEnd:
    def test_the_walk_measures_end_where_the_mapping_stops(self) -> None:
        translator = _measured(_MapWalker(RUNTIME_END)).with_measured_image_end(INIT_TASK_VA)
        assert translator.image_end == RUNTIME_END

    def test_a_page_mapped_elsewhere_ends_the_image(self) -> None:
        walker = _MapWalker(RUNTIME_END, {RUNTIME_END: BPF_PROG_WALKED})
        translator = _measured(walker).with_measured_image_end(INIT_TASK_VA)
        assert translator.image_end == RUNTIME_END

    def test_no_measurement_without_a_walker(self) -> None:
        assert _measured().with_measured_image_end(INIT_TASK_VA).image_end is None

    def test_no_measurement_on_an_unmeasured_window(self) -> None:
        unmeasured = replace(_measured(_MapWalker(RUNTIME_END)), image_va_range=None)
        assert unmeasured.with_measured_image_end(INIT_TASK_VA).image_end is None

    def test_no_measurement_when_the_anchor_is_not_mapped_by_the_delta(self) -> None:
        walker = _MapWalker(RUNTIME_END, {INIT_TASK_VA & ~(PAGE - 1): 0x1000})
        assert _measured(walker).with_measured_image_end(INIT_TASK_VA).image_end is None

    def test_no_measurement_when_agreement_runs_to_the_window_top(self) -> None:
        walker = _MapWalker(WINDOW[1] + 1)
        assert _measured(walker).with_measured_image_end(WINDOW[1] - PAGE).image_end is None

    def test_no_measurement_for_an_anchor_outside_the_window(self) -> None:
        walker = _MapWalker(RUNTIME_END)
        assert _measured(walker).with_measured_image_end(WINDOW[0] - PAGE).image_end is None

    def test_leaf_steps_measure_the_same_end_with_fewer_walks(self) -> None:
        paged, leafed = _MapWalker(RUNTIME_END), _LeafWalker(RUNTIME_END)
        assert _measured(leafed).with_measured_image_end(INIT_TASK_VA).image_end == RUNTIME_END
        assert _measured(paged).with_measured_image_end(INIT_TASK_VA).image_end == RUNTIME_END
        assert len(leafed.calls) < len(paged.calls) // 10

    def test_an_equal_walker_is_measured_once(self) -> None:
        walker = _MapWalker(RUNTIME_END)
        _measured(walker).with_measured_image_end(INIT_TASK_VA)
        walks = len(walker.calls)
        again = _measured(walker).with_measured_image_end(INIT_TASK_VA)
        assert again.image_end == RUNTIME_END
        assert len(walker.calls) == walks
