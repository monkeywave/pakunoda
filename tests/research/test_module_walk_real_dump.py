"""The page-table walk and the ``modules`` sentinel, against the real dump.

Gated on ``PAKUNODA_TEST_DUMP``::

    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_module_walk_real_dump.py -v

Two independent mechanisms are checked to agree on the same sentinel. The first
is the shipping one: walk the page tables from ``swapper_pg_dir``, read every
``struct module`` on the ring, and require the ring to close. The second is an
oracle that needs no translation at all -- ``modules`` is the one ``.data``
list_head whose ``(next, prev)`` pair has a partner at ``(next + D, prev + D)``,
where ``D`` is the distance between ``struct module``'s ``list`` and ``bug_list``
members, because ``module_bug_list`` threads the same objects. Two mechanisms
agreeing is much stronger evidence than either alone, and the oracle is
deliberately kept out of the shipping path: the user's decision on R15 was the
walker, with no cheap discriminator beside it.

Measured facts, all from ``debian-12_6.1.0-28-arm64`` (whose real kernel is
6.1.0-44-cloud-arm64):

* ``swapper_pg_dir`` link-frame ``0xffff80000937a000``, KASLR shift ``0x40000``
* ``kimage_voffset`` ``0xffff7ffe34400000``
* ``init_task`` physical ``0x1d5458c80``
* ``modules`` link-frame ``0xffff8000098ac610``, matching ground truth
* the ring closes at **44** modules, which is what Volatility's ``lsmod``
  reports against the ground-truth ISF
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.pagetable import PageTableWalker

pytestmark = pytest.mark.real_dump

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DUMP = _PROJECT_ROOT / "experiments/dumps/acquired/debian-12_6.1.0-28-arm64.lime"
_GT_ISF = _PROJECT_ROOT / (
    "experiments/dumps/acquired/debian-12_6.1.0-28-arm64.gt.isf.json"
)

_KIMAGE_VOFFSET = 0xFFFF_7FFE_3440_0000
_KASLR_SHIFT = 0x40000
_SWAPPER_PG_DIR = 0xFFFF_8000_0937_A000
_INIT_TASK = 0xFFFF_8000_0981_8C80
_INIT_TASK_PHYS = 0x1_D545_8C80
_MODULES = 0xFFFF_8000_098A_C610
_EXPECTED_MODULES_ON_RING = 44

#: ``offsetof(module, bug_list) - offsetof(module, list)``, read from BTF on this
#: kernel. ``module_bug_list`` threads the same ``struct module`` objects through
#: a second list_head exactly this far along, which is what makes the partner
#: test discriminating.
_BUG_LIST_DELTA = 0x208
_MOD_LIST_OFF = 0x8
_MOD_NAME_OFF = 0x18
_MODULE_NAME_LEN = 56


def _runtime(link_va: int) -> int:
    """The address as the running kernel saw it."""
    return link_va + _KASLR_SHIFT


def _image_phys(runtime_va: int) -> int:
    return runtime_va - _KIMAGE_VOFFSET


@pytest.fixture(scope="module")
def dump() -> MemoryDump:
    if not _DUMP.exists():
        pytest.skip(f"dump not present: {_DUMP}")
    with MemoryDump(_DUMP) as opened:
        yield opened


@pytest.fixture(scope="module")
def walker(dump: MemoryDump) -> PageTableWalker:
    fmt = AArch64Arch().paging_format(va_bits=48, page_size=4096)
    assert fmt is not None
    return PageTableWalker(
        dump=dump,
        fmt=fmt,
        pgd_phys=_image_phys(_runtime(_SWAPPER_PG_DIR)),
        endian="<",
    )


class TestTheWalkIsAnchoredAndVerified:
    def test_the_anchor_lands_where_the_image_delta_says(self) -> None:
        assert _image_phys(_runtime(_SWAPPER_PG_DIR)) == 0x1_D4FB_A000

    def test_the_self_test_reproduces_init_task(self, walker: PageTableWalker) -> None:
        """The check that makes the 4 KiB granule a measurement, not a guess."""
        assert walker.self_test(_runtime(_INIT_TASK), _INIT_TASK_PHYS)

    def test_the_walk_agrees_with_the_image_delta_on_an_image_address(
        self, walker: PageTableWalker
    ) -> None:
        """Two mechanisms, one answer, on the regime where both apply."""
        va = _runtime(_MODULES)
        assert walker.walk(va) == _image_phys(va)

    def test_a_vmalloc_address_resolves_only_through_the_walk(
        self, walker: PageTableWalker, dump: MemoryDump
    ) -> None:
        """The first ring entry, which no constant delta can reach."""
        entry_va = 0xFFFF_8000_2018_00C8
        phys = walker.walk(entry_va)
        assert phys == 0x1_0382_E0C8
        # And it really is a struct module: its name reads as an identifier.
        name = dump.read(phys - _MOD_LIST_OFF + _MOD_NAME_OFF, _MODULE_NAME_LEN)
        assert name[: name.find(b"\x00")] == b"lime"


class TestTheModuleRing:
    @staticmethod
    def _ring_names(dump: MemoryDump, walker: PageTableWalker) -> list[str]:
        sentinel = _runtime(_MODULES)
        entry = struct.unpack("<Q", dump.read(_image_phys(sentinel), 8))[0]
        names: list[str] = []
        seen: set[int] = set()
        while entry != sentinel and len(names) < 200:
            assert entry not in seen, "ring closed on itself, not on the sentinel"
            seen.add(entry)
            phys = walker.walk(entry)
            assert phys is not None, f"entry {entry:#x} unreachable"
            raw = dump.read(phys - _MOD_LIST_OFF + _MOD_NAME_OFF, _MODULE_NAME_LEN)
            names.append(raw[: raw.find(b"\x00")].decode("ascii"))
            entry = struct.unpack("<Q", dump.read(phys, 8))[0]
        assert entry == sentinel, "ring did not close"
        return names

    def test_the_ring_closes_at_the_measured_count(
        self, dump: MemoryDump, walker: PageTableWalker
    ) -> None:
        assert len(self._ring_names(dump, walker)) == _EXPECTED_MODULES_ON_RING

    def test_the_ring_carries_the_modules_this_guest_loaded(
        self, dump: MemoryDump, walker: PageTableWalker
    ) -> None:
        names = self._ring_names(dump, walker)
        # `lime` is the acquisition module itself, necessarily resident.
        assert names[0] == "lime"
        assert {"virtio_net", "virtio_blk", "ext4"} & set(names) or "virtio" in names

    def test_the_sentinel_matches_ground_truth(self) -> None:
        if not _GT_ISF.exists():
            pytest.skip("ground-truth ISF not present")
        gt = json.loads(_GT_ISF.read_text())
        assert gt["symbols"]["modules"]["address"] == _MODULES


class TestTheDeltaPartnerOracle:
    """An independent witness that needs no page-table walk at all.

    ``module_bug_list`` threads the same ``struct module`` objects through a
    second list_head ``D`` bytes further into each one, so the real ``modules``
    sentinel has a *partner sentinel elsewhere in .data* whose ``(next, prev)``
    are exactly ``(next + D, prev + D)``. The partner is not at ``modules + D``;
    on this dump it is ``module_bug_list`` at ``0xffff8000099af7f0``, about 1 MiB
    away.

    **The plan's funnel does not reproduce and these numbers replace it.** It
    recorded 137,699 -> 596 -> 17 -> 1, ending at a unique candidate. Measured
    over the same +/-4 MiB window around ``init_task``: 1,048,576 pointer-aligned
    slots -> 39,957 with both pointers in kernel space -> 220 with a Delta
    partner -> **9** whose entries also lie outside the kernel image. Nine, not
    one. So the oracle corroborates, it does not select, which is exactly why the
    user's decision was the walker alone in the shipping path.
    """

    _SCAN_RADIUS = 4 * 1024 * 1024
    #: The kernel image on this dump, runtime frame. Entries inside it are not
    #: module allocations, so a candidate pointing there is not the module list.
    _IMAGE_LO = 0xFFFF_8000_0800_0000 + _KASLR_SHIFT
    _IMAGE_HI = 0xFFFF_8000_0AA0_0000 + _KASLR_SHIFT

    @classmethod
    def _funnel(cls, dump: MemoryDump) -> tuple[int, int, int, list[int]]:
        """Return the four stage counts, and the surviving physical addresses."""
        start = max(0, _INIT_TASK_PHYS - cls._SCAN_RADIUS)
        window = dump.read(start, 2 * cls._SCAN_RADIUS + 16)

        pairs: set[tuple[int, int]] = set()
        candidates: list[tuple[int, int, int]] = []
        for offset in range(0, len(window) - 16, 8):
            nxt, prv = struct.unpack_from("<QQ", window, offset)
            pairs.add((nxt, prv))
            if nxt and prv and nxt != prv and min(nxt, prv) >= 0xFFFF_8000_0000_0000:
                candidates.append((start + offset, nxt, prv))

        partnered = [
            entry
            for entry in candidates
            if (entry[1] + _BUG_LIST_DELTA, entry[2] + _BUG_LIST_DELTA) in pairs
        ]
        outside = [
            phys
            for phys, nxt, prv in partnered
            if not cls._IMAGE_LO <= nxt < cls._IMAGE_HI
            and not cls._IMAGE_LO <= prv < cls._IMAGE_HI
        ]
        return len(candidates), len(partnered), len(outside), outside

    def test_the_partner_sentinel_exists_and_is_unique(self, dump: MemoryDump) -> None:
        """`module_bug_list`, found by its pointers rather than by its name."""
        sentinel_phys = _image_phys(_runtime(_MODULES))
        nxt, prv = struct.unpack("<QQ", dump.read(sentinel_phys, 16))
        want = (nxt + _BUG_LIST_DELTA, prv + _BUG_LIST_DELTA)

        start = max(0, _INIT_TASK_PHYS - self._SCAN_RADIUS)
        window = dump.read(start, 2 * self._SCAN_RADIUS + 16)
        hits = [
            start + offset
            for offset in range(0, len(window) - 16, 8)
            if struct.unpack_from("<QQ", window, offset) == want
        ]

        assert hits == [0x1_D55E_F7F0]

    def test_the_funnel_measures_what_it_measures(self, dump: MemoryDump) -> None:
        """Pinned so a future change to the rule shows up as a number, not a mood."""
        kernel_va, partnered, outside, _ = self._funnel(dump)

        assert (kernel_va, partnered, outside) == (39957, 220, 9)

    def test_the_oracle_corroborates_the_walk_without_selecting(
        self, dump: MemoryDump
    ) -> None:
        """The sentinel the walker proves survives the oracle -- with eight others."""
        *_, survivors = self._funnel(dump)

        assert _image_phys(_runtime(_MODULES)) in survivors
        assert len(survivors) > 1, "if this ever becomes 1, the oracle got stronger"
