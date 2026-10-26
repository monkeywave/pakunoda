"""Real-image check: a wrong probe base needs the probe's own delta (arista EOS 5.10.165).

`probes.find_init_task` places ``init_task`` 2,240 B low on this capture while
its voted ``va_to_pa_delta`` is exact. Gated on the capture being present.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.registry import X86_64
from pakunoda.probes import find_init_task, open_dump
from pakunoda.recovery.layout.leg import LayoutLegRun, LayoutPreconditionError, run_layout_legs
from pakunoda.recovery.layout.reads import Check, ImageReads, ImageReadsReport, image_reads_for

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump

_STEM = "arista-eos-4.36.1F_5.10.165.Ar-48367454.4361F"
_ROOT = Path(__file__).resolve().parents[4] / "experiments" / "dumps" / "acquired"
_LIME = _ROOT / f"{_STEM}.lime"
_MAP = _ROOT / f"{_STEM}.System.map"

pytestmark = pytest.mark.skipif(
    not (_LIME.exists() and _MAP.exists()), reason="arista EOS capture not present"
)


def _symbols() -> dict[str, int]:
    rows = (line.split() for line in _MAP.read_text().splitlines())
    return {parts[2]: int(parts[0], 16) for parts in rows if len(parts) == 3}


#: How far below the true base the public probe placed ``init_task`` when this was measured.
_BASE_ERROR = 2240


@dataclass(frozen=True)
class _Probe:
    dump: MemoryDump
    symbols: dict[str, int]
    wrong_phys: int
    delta: int


@pytest.fixture(scope="module")
def probed() -> _Probe:
    dump = open_dump(_LIME)
    symbols = _symbols()
    found = find_init_task(dump, X86_64, symbols=symbols)
    assert found is not None
    return _Probe(dump, symbols, found.phys - _BASE_ERROR, found.va_to_pa_delta)


def _run(probe: _Probe, image: ImageReads | None, report: ImageReadsReport) -> LayoutLegRun:
    return run_layout_legs(
        image=image,
        image_report=report,
        arch=X86_64,
        symbols=probe.symbols,
        init_task_phys=probe.symbols["init_task"] - probe.delta,
        kernel_version="5.10.165",
    )


def test_wrong_base_alone_declines_with_the_typed_error(probed: _Probe) -> None:
    image, report = image_reads_for(probed.dump, X86_64, probed.symbols, probed.wrong_phys)
    assert image is None and report.banner is Check.FAILED
    with pytest.raises(LayoutPreconditionError, match="banner"):
        _run(probed, image, report)


def test_probe_delta_recovers_the_layout_despite_the_wrong_base(probed: _Probe) -> None:
    image, report = image_reads_for(
        probed.dump, X86_64, probed.symbols, probed.wrong_phys, va_pa_delta=probed.delta
    )
    assert image is not None and report.accepted and report.delta_mismatch is not None
    assert len(_run(probed, image, report).claims) >= 100
