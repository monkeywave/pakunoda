"""The probe API against two real x86_64 images: one 4-level, one LA57.

Gated on ``PAKUNODA_TEST_DUMP`` (and on the images being present)::

    PAKUNODA_TEST_DUMP=1 pytest tests/integration/test_probes_real_dump.py -v

Both images carry a vmcoreinfo note stating ``pgtable_l5_enabled``, which is
what makes them a test of the *self-test*: the root is found once through the
note, then again through a symbol table with no note at all, and the depth
the self-test picks must equal the one the kernel published.

Measured (2026-10-25): alma-9 DTB ``0x274610000``, virtual KASLR slide
``0x3b000000``, physical load shift ``0x271800000`` -- all three as MemDiver
measured independently; alma-8 DTB ``0x26210000``, slide ``0x1a800000``,
physical shift ``0x23800000``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda import probes
from pakunoda.core.vmcoreinfo import running_kernel_note
from pakunoda.paging_root import WIDTH_FROM_SELF_TEST, WIDTH_FROM_VMCOREINFO

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.core.memory_dump import MemoryDump

pytestmark = [
    pytest.mark.real_dump,
    pytest.mark.slow,
    pytest.mark.skipif(
        not os.environ.get("PAKUNODA_TEST_DUMP"),
        reason="PAKUNODA_TEST_DUMP not set",
    ),
]

_ACQUIRED = Path(__file__).resolve().parents[2] / "experiments" / "dumps" / "acquired"
#: ``__START_KERNEL_map`` and x86_64's default ``CONFIG_PHYSICAL_START``.
_START_KERNEL_MAP = 0xFFFF_FFFF_8000_0000
_PHYSICAL_START = 0x100_0000


@dataclass(frozen=True)
class _Image:
    name: str
    levels: int
    va_bits: int
    pgd_phys: int
    kaslr_slide: int
    phys_load_shift: int


_IMAGES = (
    _Image("alma-8_4.18.0-553.16.1.el8_10.lime", 4, 48, 0x2621_0000, 0x1A80_0000, 0x2380_0000),
    _Image("alma-9_5.14.0-427.el9.lime", 5, 57, 0x2_7461_0000, 0x3B00_0000, 0x2_7180_0000),
)


@pytest.fixture(scope="module", params=_IMAGES, ids=lambda image: image.name)
def image(request: pytest.FixtureRequest) -> Iterator[tuple[_Image, MemoryDump]]:
    spec: _Image = request.param
    path = _ACQUIRED / spec.name
    if not path.exists():
        pytest.skip(f"image not present: {path}")
    with probes.open_dump(path) as dump:
        yield spec, dump


def test_the_note_states_the_depth_and_the_root_walks(image: tuple[_Image, MemoryDump]) -> None:
    spec, dump = image
    note = probes.scan_vmcoreinfo(dump, "x86_64")[0]
    init_task = probes.find_init_task(dump, "x86_64")
    paging = probes.find_page_table_root(dump, "x86_64", init_task, vmcoreinfo=note)
    assert paging is not None
    assert (paging.pgd_phys, paging.levels, paging.va_bits) == (
        spec.pgd_phys,
        spec.levels,
        spec.va_bits,
    )
    assert (paging.la57_source, paging.verified) == (WIDTH_FROM_VMCOREINFO, True)


def test_without_the_note_the_self_test_finds_the_same_depth(
    image: tuple[_Image, MemoryDump],
) -> None:
    spec, dump = image
    arch = probes.resolve_arch("x86_64")
    note = probes.scan_vmcoreinfo(dump, arch)[0]
    release = str(note.metadata["osrelease"])
    running = running_kernel_note([note], arch=arch, releases={release})
    assert running is not None
    init_task = probes.find_init_task(dump, arch)
    paging = probes.find_page_table_root(
        dump,
        arch,
        init_task,
        symbols={"init_top_pgt": running.symbols["swapper_pg_dir"]},
    )
    assert paging is not None
    assert (paging.pgd_phys, paging.levels, paging.va_bits) == (
        spec.pgd_phys,
        spec.levels,
        spec.va_bits,
    )
    assert (paging.la57_source, paging.verified) == (WIDTH_FROM_SELF_TEST, True)


def test_the_kaslr_figures_match(image: tuple[_Image, MemoryDump]) -> None:
    spec, dump = image
    note = probes.scan_vmcoreinfo(dump, "x86_64")[0]
    assert note.metadata["kernel_offset"] == spec.kaslr_slide
    init_task = probes.find_init_task(dump, "x86_64")
    assert init_task is not None
    text_phys = _START_KERNEL_MAP + _PHYSICAL_START + spec.kaslr_slide - init_task.va_to_pa_delta
    assert text_phys - _PHYSICAL_START == spec.phys_load_shift
