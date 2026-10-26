"""``find_init_task`` is never ``verified`` on a kernel copy that is not the running one.

Gated on ``PAKUNODA_TEST_DUMP`` (``PAKUNODA_TEST_DUMP=1 pytest <this file> -s``).
The oracle is independent of every locator heuristic: the running ``init_task``'s
``tasks.next`` leads (through the live page tables) to PID 1, while a stale copy
of the kernel image (fedora-40 holds one at 0x30da0980, pre-relocation) has an
empty task list. ``test_init_task_corpus_real_dump``'s lowest-physical reference
picks that stale copy on fedora-40, so it cannot arbitrate this image.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from pakunoda import probes

pytestmark = [pytest.mark.real_dump, pytest.mark.slow, pytest.mark.timeout(900)]

_ACQUIRED = Path(__file__).resolve().parents[2] / "experiments/dumps/acquired"
_STEMS = ("centos-7_3.10.0-1160.el7", "fedora-40_6.8.5-301.fc40.x86_64")


def _task_offsets(stem: str) -> tuple[int, int] | None:
    for suffix in (".gt.isf.json", ".isf.json"):
        path = _ACQUIRED / f"{stem}{suffix}"
        if path.exists():
            fields = json.loads(path.read_text())["user_types"]["task_struct"]["fields"]
            return int(fields["tasks"]["offset"]), int(fields["pid"]["offset"])
    return None


def _is_running_init_task(dump, arch, root, phys: int, offsets: tuple[int, int]) -> bool:  # type: ignore[no-untyped-def]
    """Whether *phys* is a task whose list leads, through the live tables, to PID 1."""
    tasks, pid = offsets
    (next_va,) = struct.unpack(arch.struct_format("Q"), dump.read(phys + tasks, 8))
    next_phys = probes._walk_va(dump, arch, root, next_va)
    if next_phys is None:
        return False
    (next_pid,) = struct.unpack(arch.struct_format("I"), dump.read(next_phys - tasks + pid, 4))
    return next_pid == 1


@pytest.mark.parametrize("stem", _STEMS)
def test_never_verified_on_a_stale_kernel_copy(stem: str) -> None:
    image = _ACQUIRED / f"{stem}.lime"
    offsets = _task_offsets(stem)
    if not image.exists() or offsets is None:
        pytest.skip("image or ISF missing")
    with probes.open_dump(image) as dump:
        arch = probes.resolve_arch("x86_64")
        root = probes._root_without_init_task(dump, arch, None, None, None)
        if root is None:
            pytest.skip("no verified page-table root to follow tasks.next through")
        tables = probes.scan_kallsyms(dump, arch)
        symbols = dict(tables[0].metadata["symbols"]) if tables else {}
        for label, kwargs in (("without", {}), ("with", {"runtime_symbols": symbols})):
            found = probes.find_init_task(dump, arch, **kwargs)
            if found is not None and found.verified:
                assert _is_running_init_task(dump, arch, root, found.phys, offsets), (
                    f"{stem} {label} symbols: verified={found.phys:#x} is not the running init_task"
                )
