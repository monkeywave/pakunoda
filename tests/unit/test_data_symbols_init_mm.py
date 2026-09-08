"""R16: recovering `init_mm`, and refusing to publish a borrowed one.

On swapper, `init_task.active_mm` points at whichever process ran last, so it
is a slab `mm_struct` rather than the static `init_mm`. Pakunoda emitted that
address -- `0xffff0000c4bf70c0` on `debian-12_6.1.0-28-arm64`, where ground
truth has `0xffff8000098dc448` -- and `find_layout_anomalies` flagged it while
the pipeline emitted it anyway.

The `.data` scan that was already there does find the right object, and then
returns only its `pgd` and throws the object's own address away. It also chose
among candidates by physical proximity to `init_task` while its docstring
claimed uniqueness: **1132** slots in the 8 MB window pass its filter on the
real dump. Exactly one of them carries a `pgd` equal to `swapper_pg_dir`, which
is what makes the choice provable rather than merely plausible.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.data_symbols import (
    INIT_MM_WITHDRAWN_WARNING,
    _scan_for_init_mm,
    _scan_for_kernel_pgd,
)

ARCH = AArch64Arch()
IMAGE_DELTA = 0xFFFF_8000_0800_0000

_PGD_OFF = 48
_MM_COUNT_OFF = 80
_MM_USERS_OFF = 84

#: 32 MB in, so the +/-4 MB window the scan reads sits entirely inside the
#: buffer. A smaller value makes `dump.read` run off the front and the scan
#: returns None for a reason that has nothing to do with what is being tested.
INIT_TASK_PHYS = 0x0200_0000
#: The genuine swapper_pg_dir: page-aligned, in the kernel image.
REAL_PGD = 0xFFFF_8000_0937_A000
#: A different page-aligned kernel-image pointer -- exactly what the 1132
#: passing candidates on the real dump look like.
DECOY_PGD = 0xFFFF_8000_0910_0000


@dataclass
class _StubFormat:
    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, 0x1_0000_0000)]


@dataclass
class _StubDump:
    data: bytes
    format: _StubFormat = field(default_factory=_StubFormat)

    def read(self, phys_offset: int, size: int) -> bytes:
        end = phys_offset + size
        if phys_offset < 0 or end > len(self.data):
            raise OSError(f"out of range: [{phys_offset}:{end}]")
        return self.data[phys_offset:end]


def _dump_with(mms: dict[int, int]) -> _StubDump:
    """Build a window holding an `mm_struct` at each `phys -> pgd` entry."""
    size = INIT_TASK_PHYS + 5 * 1024 * 1024
    buf = bytearray(size)
    for phys, pgd in mms.items():
        struct.pack_into("<Q", buf, phys + _PGD_OFF, pgd)
        struct.pack_into("<i", buf, phys + _MM_COUNT_OFF, 1)
        struct.pack_into("<i", buf, phys + _MM_USERS_OFF, 2)
    return _StubDump(data=bytes(buf))


def _scan(dump: _StubDump, expected: int | None):  # type: ignore[no-untyped-def]
    return _scan_for_init_mm(
        dump, ARCH, INIT_TASK_PHYS, _PGD_OFF,
        image_delta=IMAGE_DELTA,
        mm_count_off=_MM_COUNT_OFF,
        mm_users_off=_MM_USERS_OFF,
        expected_pgd_va=expected,
    )


class TestProvableSelection:
    def test_the_confirmed_candidate_wins_even_when_it_is_the_far_one(self) -> None:
        """Proximity must not outrank proof.

        The decoy is 64 KB from init_task and the real init_mm is 800 KB away,
        which is the measured distance on the real dump. Closest-wins picks the
        decoy; matching `swapper_pg_dir` picks correctly.
        """
        near_decoy = INIT_TASK_PHYS + 0x1_0000
        real = INIT_TASK_PHYS + 0xC_3800
        dump = _dump_with({near_decoy: DECOY_PGD, real: REAL_PGD})

        found = _scan(dump, REAL_PGD)

        assert found is not None
        assert found.confirmed
        assert found.pgd_va == REAL_PGD
        assert found.mm_va == real + IMAGE_DELTA

    def test_the_mm_address_is_returned_not_just_the_pgd(self) -> None:
        """The address the old scan computed and discarded is the one R16 needs."""
        real = INIT_TASK_PHYS + 0xC_3800
        found = _scan(_dump_with({real: REAL_PGD}), REAL_PGD)

        assert found is not None
        assert found.mm_va == real + IMAGE_DELTA
        assert found.mm_va != found.pgd_va

    def test_two_candidates_with_the_same_pgd_are_not_an_identification(self) -> None:
        """Uniqueness is the claim, so a tie must decline rather than pick."""
        first = INIT_TASK_PHYS + 0x1_0000
        second = INIT_TASK_PHYS + 0x2_0000
        dump = _dump_with({first: REAL_PGD, second: REAL_PGD})

        assert _scan(dump, REAL_PGD) is None

    def test_no_candidate_matching_the_expected_pgd_declines(self) -> None:
        """Declining beats falling back to the nearest, which is how R16 happened."""
        dump = _dump_with({INIT_TASK_PHYS + 0x1_0000: DECOY_PGD})

        assert _scan(dump, REAL_PGD) is None


class TestUnconfirmedFallback:
    """What the scan returns when no oracle can confirm a candidate.

    It hands back the nearest one marked `confirmed=False`, which the caller
    passes to the page-table walker as a hint and never publishes. The
    abstention itself is asserted by `TestUnconfirmedCandidateIsNotPublished`
    in `tests/unit/test_data_symbols_reporting.py`; the flag asserted here is
    what drives it, so the two move together.
    """

    def test_without_an_expected_pgd_the_nearest_candidate_is_returned(self) -> None:
        """Returned for the walker to self-test, not for publication.

        Nearest-wins is a ranking over candidates that the filter could not
        separate -- here the decoy is nearer than the real pgd and wins, which
        is precisely why the caller may not treat this as an identification.
        """
        near = INIT_TASK_PHYS + 0x1_0000
        far = INIT_TASK_PHYS + 0x30_0000
        dump = _dump_with({near: DECOY_PGD, far: REAL_PGD})

        found = _scan(dump, None)

        assert found is not None
        assert found.pgd_va == DECOY_PGD

    def test_a_guess_is_marked_as_one(self) -> None:
        found = _scan(_dump_with({INIT_TASK_PHYS + 0x1_0000: REAL_PGD}), None)

        assert found is not None
        assert not found.confirmed

    def test_the_legacy_entry_point_still_returns_only_the_pgd(self) -> None:
        """`_scan_for_kernel_pgd` keeps its contract for the callers that want it."""
        dump = _dump_with({INIT_TASK_PHYS + 0x1_0000: REAL_PGD})

        assert _scan_for_kernel_pgd(
            dump, ARCH, INIT_TASK_PHYS, _PGD_OFF,
            mm_count_off=_MM_COUNT_OFF, mm_users_off=_MM_USERS_OFF,
        ) == REAL_PGD


class TestWithdrawalWording:
    def test_the_wording_distinguishes_withdrawn_from_missing(self) -> None:
        """Same standard the `modules` refusal is held to."""
        rendered = INIT_MM_WITHDRAWN_WARNING.format(0xFFFF_0000_C4BF_70C0)

        assert "init_mm" in rendered
        assert "withdrawn" in rendered
        assert "not merely absent" in rendered
        assert "0xffff0000c4bf70c0" in rendered
