"""``probes.find_init_task`` over the whole acquired corpus: never a wrong ``verified=True``.

Gated on ``PAKUNODA_TEST_DUMP``::

    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_init_task_corpus_real_dump.py -s
    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_init_task_corpus_real_dump.py -s \
        -k "arista or centos-7"

The reference is the RUNNING ``init_task``: the runtime kallsyms ``init_task``
placed through a *verified* page-table root, else any ground-truth-layout
``swapper`` hit. A candidate must read ``swapper`` at the ground-truth ``comm``
offset AND have a live task list (``tasks.next`` is not its own link frame and
leads through the live page tables to a task with pid/tgid 1), so a stale,
never-booted kernel-image copy is never the reference. If none is proven the
image is skipped. Each image is probed with and without the kallsyms table; the
invariant asserted is ``result is None or not verified or phys == reference``.
``-s`` prints one measurement row per image (the before/after table).
"""

from __future__ import annotations

import json
import struct
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from pakunoda import probes
from pakunoda.init_task import TaskStructLayout, find_init_task_blind

pytestmark = [pytest.mark.real_dump, pytest.mark.slow, pytest.mark.timeout(900)]

_ACQUIRED = Path(__file__).resolve().parents[2] / "experiments/dumps/acquired"
_IMAGES = sorted(
    p
    for p in [*_ACQUIRED.glob("*.lime"), *_ACQUIRED.glob("*.elf")]
    if p.with_suffix(".meta.json").exists()
)


@dataclass(frozen=True)
class Probe:
    """One ``find_init_task`` call: what it said and how long it took."""

    result: probes.InitTaskResult | None
    seconds: float

    def cell(self, reference: int | None) -> str:
        if self.result is None:
            return f"declined {self.seconds:.0f}s"
        delta = "n/a" if reference is None else f"{self.result.phys - reference:+d}"
        return f"d={delta} {self.result.source} v={int(self.result.verified)} {self.seconds:.0f}s"


def _timed(dump, arch, **kwargs) -> Probe:  # type: ignore[no-untyped-def]
    start = time.monotonic()
    return Probe(probes.find_init_task(dump, arch, **kwargs), time.monotonic() - start)


def _comm_offset(stem: str) -> int | None:
    for suffix in (".gt.isf.json", ".isf.json"):
        path = _ACQUIRED / f"{stem}{suffix}"
        if path.exists():
            task = json.loads(path.read_text()).get("user_types", {}).get("task_struct")
            if task is not None:
                return int(task["fields"]["comm"]["offset"])
    return None


def _swapper_at(dump, phys: int, comm_offset: int) -> bool:  # type: ignore[no-untyped-def]
    return dump.read(phys + comm_offset, 7) == b"swapper"


def _task_offsets(stem: str) -> tuple[int, int, int] | None:
    """Ground-truth ``(tasks, pid, tgid)`` byte offsets; tgid falls back to pid."""
    for suffix in (".gt.isf.json", ".isf.json"):
        path = _ACQUIRED / f"{stem}{suffix}"
        if path.exists():
            fields = json.loads(path.read_text())["user_types"]["task_struct"]["fields"]
            if "tasks" not in fields or "pid" not in fields:
                return None
            pid = int(fields["pid"]["offset"])
            tgid = int(fields["tgid"]["offset"]) if "tgid" in fields else pid
            return int(fields["tasks"]["offset"]), pid, tgid
    return None


def _read_word(dump, arch, phys: int, size: int) -> int | None:  # type: ignore[no-untyped-def]
    try:
        raw = dump.read(phys, size)
    except Exception:  # noqa: BLE001 - an unreadable frame just means "not provable"
        return None
    if raw is None or len(raw) != size:
        return None
    return int(struct.unpack(arch.struct_format("Q" if size == 8 else "I"), raw)[0])


def _is_running_task_list(dump, arch, root, base: int, offsets: tuple[int, int, int]) -> bool:  # type: ignore[no-untyped-def]
    """Whether the task at *base* has a live, non-empty list leading to PID 1 (or another task).

    Independent of the comm text: ``tasks.next`` must not point at the task's own
    ``tasks`` field in any frame (a never-booted copy's empty list), and following
    it through the verified live page tables must reach a different readable
    ``task_struct`` whose pid and tgid at the ground-truth offsets are both 1.
    """
    tasks, pid, tgid = offsets
    size = arch.pointer_size
    next_va = _read_word(dump, arch, base + tasks, size)
    if next_va is None:
        return False
    next_va = arch.mask_pointer(next_va)
    if next_va == 0 or (next_va & 0xFFF) == ((base + tasks) & 0xFFF):
        return False
    next_phys = probes._walk_va(dump, arch, root, next_va)
    if next_phys is None or next_phys - tasks == base:
        return False
    other = next_phys - tasks
    return (
        _read_word(dump, arch, other + pid, 4) == 1 and _read_word(dump, arch, other + tgid, 4) == 1
    )


def _page_table_candidate(  # type: ignore[no-untyped-def]
    dump, arch, root, symbols: dict[str, int], comm_offset: int
) -> int | None:
    """Physical kallsyms ``init_task`` via the verified *root* (None on a link-frame table)."""
    if "init_task" not in symbols or root is None:
        return None
    phys = probes._walk_va(dump, arch, root, symbols["init_task"])
    return phys if phys is not None and _swapper_at(dump, phys, comm_offset) else None


def _gt_layout_candidates(dump, arch, stem: str, comm_offset: int) -> list[int]:  # type: ignore[no-untyped-def]
    """Every ``swapper`` comm hit as a task base, via the answer-key ISF's layout -- test only."""
    for suffix in (".gt.isf.json", ".isf.json"):
        path = _ACQUIRED / f"{stem}{suffix}"
        if path.exists():
            layout = TaskStructLayout.from_isf(json.loads(path.read_text()))
            hits: list[int] = []
            picked = find_init_task_blind(dump, arch, layout=layout, comm_sink=hits)
            bases = [h - comm_offset for h in hits if h >= comm_offset]
            if picked is not None:
                bases.append(picked)
            return sorted({b for b in bases if _swapper_at(dump, b, comm_offset)})
    return []


def _reference(dump, arch, symbols, stem: str, comm_offset: int) -> tuple[int, str] | None:  # type: ignore[no-untyped-def]
    """``(phys, source)`` of the RUNNING init_task, or None when none can be proven.

    Candidates: the page-table placement of kallsyms ``init_task`` (``page_table``),
    then every ground-truth-layout ``swapper`` hit (``gt_layout_running``). A
    candidate is kept only if its task list is live (see `_is_running_task_list`);
    a stale, never-booted kernel-image copy is rejected.
    """
    offsets = _task_offsets(stem)
    root = probes._root_without_init_task(dump, arch, None, symbols or None, None)
    if offsets is None or root is None:
        return None
    phys = _page_table_candidate(dump, arch, root, symbols, comm_offset)
    if phys is not None and _is_running_task_list(dump, arch, root, phys, offsets):
        return phys, "page_table"
    for base in _gt_layout_candidates(dump, arch, stem, comm_offset):
        if _is_running_task_list(dump, arch, root, base, offsets):
            return base, "gt_layout_running"
    return None


def _outcome(found: probes.InitTaskResult | None, reference: int) -> str:
    if found is None:
        return "none"
    kind = "exact" if found.phys == reference else "wrong"
    return f"{kind}+{'verified' if found.verified else 'unverified'}"


@pytest.mark.parametrize("image", _IMAGES, ids=[p.stem for p in _IMAGES])
def test_find_init_task_never_wrongly_verified(image: Path) -> None:
    meta = json.loads(image.with_suffix(".meta.json").read_text())
    arch = probes.resolve_arch(meta["architecture"])
    stem = image.stem.removesuffix(".gt")
    comm_offset = _comm_offset(stem)
    if comm_offset is None:
        pytest.skip("no ISF to give the ground-truth comm offset")
    with probes.open_dump(image) as dump:
        tables = probes.scan_kallsyms(dump, arch)
        symbols = dict(tables[0].metadata["symbols"]) if tables else {}
        found_reference = _reference(dump, arch, symbols, stem, comm_offset)
        if found_reference is None:
            pytest.skip(
                "no running init_task reference proven "
                "(no verified root, or no live task list to PID 1)"
            )
        reference, reference_source = found_reference
        with_symbols = _timed(dump, arch, runtime_symbols=symbols)
        without_symbols = _timed(dump, arch)
    print(
        f"\nINIT_TASK_TABLE | {image.stem} | {meta['architecture']} | ref={reference:#x} |"
        f" reference_source={reference_source} |"
        f" with: {with_symbols.cell(reference)} [{_outcome(with_symbols.result, reference)}] |"
        f" without: {without_symbols.cell(reference)}"
        f" [{_outcome(without_symbols.result, reference)}]"
    )
    for label, probe in (("with symbols", with_symbols), ("without symbols", without_symbols)):
        found = probe.result
        assert found is None or not found.verified or found.phys == reference, (
            f"{label}: WRONG verified=True phys={found.phys:#x} reference={reference:#x}"  # type: ignore[union-attr]
        )
