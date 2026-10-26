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
    _INIT_MM_SCAN_RADII,
    _INIT_MM_SCAN_RADIUS,
    INIT_MM_SCAN_UNLINKED_TWIN_WARNING,
    INIT_MM_WITHDRAWN_WARNING,
    _heads_its_own_list,
    _scan_for_init_mm,
    _scan_for_kernel_pgd,
)

ARCH = AArch64Arch()
IMAGE_DELTA = 0xFFFF_8000_0800_0000

_PGD_OFF = 48
_MM_COUNT_OFF = 80
_MM_USERS_OFF = 84
#: Where the synthetic `mm_struct` keeps its `mmlist` list_head. Past the two
#: counters so the fixture's writes cannot overlap.
_MMLIST_OFF = 96

#: 32 MB in, so the +/-`_INIT_MM_SCAN_RADIUS` window the scan reads sits
#: entirely inside the buffer. A smaller value makes `dump.read` run off the
#: front and the scan returns None for a reason that has nothing to do with
#: what is being tested.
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
    size = INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
    buf = bytearray(size)
    for phys, pgd in mms.items():
        struct.pack_into("<Q", buf, phys + _PGD_OFF, pgd)
        struct.pack_into("<i", buf, phys + _MM_COUNT_OFF, 1)
        struct.pack_into("<i", buf, phys + _MM_USERS_OFF, 2)
        # A self-referential `mmlist`, which is what an empty, well-formed
        # list head holds and what every `init_mm` in the corpus was measured
        # to hold. Written unconditionally so the tests that leave
        # `mmlist_off` at None and those that pass it read the same memory.
        struct.pack_into(
            "<Q",
            buf,
            phys + _MMLIST_OFF,
            phys + IMAGE_DELTA + _MMLIST_OFF,
        )
        struct.pack_into(
            "<Q",
            buf,
            phys + _MMLIST_OFF + 8,
            phys + IMAGE_DELTA + _MMLIST_OFF,
        )
    return _StubDump(data=bytes(buf))


def _scan(dump: _StubDump, expected: int | None):  # type: ignore[no-untyped-def]
    return _scan_for_init_mm(
        dump,
        ARCH,
        INIT_TASK_PHYS,
        _PGD_OFF,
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

        assert (
            _scan_for_kernel_pgd(
                dump,
                ARCH,
                INIT_TASK_PHYS,
                _PGD_OFF,
                mm_count_off=_MM_COUNT_OFF,
                mm_users_off=_MM_USERS_OFF,
            )
            == REAL_PGD
        )


class TestWithdrawalWording:
    def test_the_wording_distinguishes_withdrawn_from_missing(self) -> None:
        """Same standard the `modules` refusal is held to."""
        rendered = INIT_MM_WITHDRAWN_WARNING.format(0xFFFF_0000_C4BF_70C0)

        assert "init_mm" in rendered
        assert "withdrawn" in rendered
        assert "not merely absent" in rendered
        assert "0xffff0000c4bf70c0" in rendered


# ---------------------------------------------------------------------------
# R23: the static twin that carries init_mm's own pgd
# ---------------------------------------------------------------------------

#: Where `tboot_mm` sits relative to `init_task` on the corpus: 0.08-0.09 MiB,
#: an order of magnitude nearer than `init_mm`, which is why proximity is not
#: available as a tie-break.
_TWIN_DISTANCE = 0x1_3380
#: The largest measured `init_task`-to-`init_mm` distance in the corpus, from
#: `alma-9_5.14.0-427.el9` and `rocky-9_5.14.0-427.el9` (4.38 MiB). The old
#: 4 MiB radius put it outside the window; this must stay inside.
_FARTHEST_REAL_DISTANCE = 0x46_22E0


def _mmlist_va(phys: int) -> int:
    """The runtime VA of the `mmlist` list_head of the mm_struct at *phys*."""
    return phys + IMAGE_DELTA + _MMLIST_OFF


def _read_ptr_at_va(dump: _StubDump):  # type: ignore[no-untyped-def]
    """A `read_ptr_at_va` for the stub's single kernel-image regime."""

    def _read(va: int) -> int | None:
        try:
            return int(struct.unpack("<Q", dump.read(va - IMAGE_DELTA, 8))[0])
        except OSError:
            return None

    return _read


def _dump_with_twin(real_phys: int, twin_phys: int) -> _StubDump:
    """Two mm_structs carrying one pgd: the real head, and a static twin.

    The twin is `tboot_mm` as `arch/x86/kernel/tboot.c` declares it -- the same
    `pgd`, the same plausible counters, and `.mmlist =
    LIST_HEAD_INIT(init_mm.mmlist)`, so both of its list pointers name the
    *real* object's `mmlist` and neither names its own.
    """
    dump = _dump_with({real_phys: REAL_PGD, twin_phys: REAL_PGD})
    buf = bytearray(dump.data)
    struct.pack_into("<Q", buf, twin_phys + _MMLIST_OFF, _mmlist_va(real_phys))
    struct.pack_into("<Q", buf, twin_phys + _MMLIST_OFF + 8, _mmlist_va(real_phys))
    return _StubDump(data=bytes(buf))


def _scan_with_gate(dump: _StubDump, expected: int | None, *, mmlist: bool = True):  # type: ignore[no-untyped-def]
    return _scan_for_init_mm(
        dump,
        ARCH,
        INIT_TASK_PHYS,
        _PGD_OFF,
        image_delta=IMAGE_DELTA,
        mm_count_off=_MM_COUNT_OFF,
        mm_users_off=_MM_USERS_OFF,
        mmlist_off=_MMLIST_OFF if mmlist else None,
        expected_pgd_va=expected,
        read_ptr_at_va=_read_ptr_at_va(dump),
    )


class TestHeadsItsOwnList:
    """The invariant `list_add` maintains and a static initialiser cannot fake."""

    def test_an_empty_head_points_at_itself(self) -> None:
        assert _heads_its_own_list(0x1000, 0x1000, 8, None) is True

    def test_a_linked_head_is_reached_back_through_its_neighbour(self) -> None:
        """`node->next->prev == node` holds for a non-empty, well-formed ring."""
        node, neighbour = 0x1000, 0x2000
        reads = {neighbour + 8: node}

        assert _heads_its_own_list(node, neighbour, 8, reads.get) is True

    def test_the_tboot_shape_is_rejected(self) -> None:
        """`tboot_mm.mmlist` names init_mm's head, which never names it back."""
        twin, real = 0x1000, 0x2000
        reads = {real + 8: real}  # init_mm's own empty head

        assert _heads_its_own_list(twin, real, 8, reads.get) is False

    def test_a_non_empty_head_without_a_reader_fails_closed(self) -> None:
        """Unverifiable is not the same as verified, and must not publish."""
        assert _heads_its_own_list(0x1000, 0x2000, 8, None) is False

    def test_a_reader_that_declines_fails_closed(self) -> None:
        """An untranslatable neighbour abstains rather than accepts."""
        assert _heads_its_own_list(0x1000, 0x2000, 8, lambda _va: None) is False


class TestStaticTwinIsRejected:
    """R23: `tboot_mm` carries `init_mm`'s pgd, so the pgd cannot decide.

    Measured on `alma-8_4.18.0-553.16.1.el8_10`, `alma-9_5.14.0-427.el9` and
    `rocky-9_5.14.0-427.el9`: the recovery published `tboot_mm` byte-exact.
    `find_base_disagreements` masked it because kallsyms carried the true
    `init_mm` -- a cross-check that does not exist under
    `CONFIG_KALLSYMS_ALL=n`, which is the regime this recovery exists for.
    """

    def test_the_real_head_wins_over_the_nearer_twin(self) -> None:
        """Both carry the expected pgd; only one heads its own mmlist."""
        twin = INIT_TASK_PHYS + _TWIN_DISTANCE
        real = INIT_TASK_PHYS + _FARTHEST_REAL_DISTANCE

        found = _scan_with_gate(_dump_with_twin(real, twin), REAL_PGD)

        assert found is not None
        assert found.confirmed
        assert found.mm_va == real + IMAGE_DELTA

    def test_a_twin_alone_in_the_window_is_refused_not_published(self) -> None:
        """The exact R23 failure: the window held the twin and not the original."""
        twin = INIT_TASK_PHYS + _TWIN_DISTANCE
        real = INIT_TASK_PHYS + _FARTHEST_REAL_DISTANCE
        dump = _dump_with_twin(real, twin)
        # Erase the real one so only the twin carries the expected pgd, which
        # is what a too-narrow window did on the three corpus images.
        buf = bytearray(dump.data)
        struct.pack_into("<Q", buf, real + _PGD_OFF, 0)
        sink: list[str] = []

        found = _scan_for_init_mm(
            _StubDump(data=bytes(buf)),
            ARCH,
            INIT_TASK_PHYS,
            _PGD_OFF,
            image_delta=IMAGE_DELTA,
            mm_count_off=_MM_COUNT_OFF,
            mm_users_off=_MM_USERS_OFF,
            mmlist_off=_MMLIST_OFF,
            expected_pgd_va=REAL_PGD,
            refusal_sink=sink,
            read_ptr_at_va=_read_ptr_at_va(_StubDump(data=bytes(buf))),
        )

        assert found is None
        assert len(sink) == 1
        assert sink[0] == INIT_MM_SCAN_UNLINKED_TWIN_WARNING.format(
            count=1,
            passing=1,
            pgd=REAL_PGD,
            addresses=f"{twin + IMAGE_DELTA:#x}",
        )

    def test_the_twin_refusal_names_the_twin_rather_than_counting_to_zero(
        self,
    ) -> None:
        """ "0 of 1 candidates carry pgd X" would be false and would misdirect."""
        rendered = INIT_MM_SCAN_UNLINKED_TWIN_WARNING.format(
            count=1,
            passing=1,
            pgd=REAL_PGD,
            addresses="0xffffffff82a2bbc0",
        )

        assert "tboot_mm" in rendered
        assert "mmlist" in rendered
        assert "0xffffffff82a2bbc0" in rendered

    def test_without_the_mmlist_offset_the_gate_does_not_run(self) -> None:
        """No BTF in the corpus lacks `mm_struct.mmlist`; the path is defensive.

        With the offset withheld the pgd test stands alone, exactly as before,
        and a lone twin is confirmed again -- which is what makes the offset
        load-bearing rather than decorative.
        """
        twin = INIT_TASK_PHYS + _TWIN_DISTANCE
        dump = _dump_with_twin(INIT_TASK_PHYS + _FARTHEST_REAL_DISTANCE, twin)
        buf = bytearray(dump.data)
        struct.pack_into(
            "<Q",
            buf,
            INIT_TASK_PHYS + _FARTHEST_REAL_DISTANCE + _PGD_OFF,
            0,
        )

        found = _scan_with_gate(_StubDump(data=bytes(buf)), REAL_PGD, mmlist=False)

        assert found is not None
        assert found.mm_va == twin + IMAGE_DELTA


class TestScanRadiusCoversTheCorpus:
    def test_the_farthest_measured_init_mm_is_inside_the_window(self) -> None:
        """4.38 MiB, from `alma-9` and `rocky-9`; the old 4 MiB radius missed it."""
        assert _FARTHEST_REAL_DISTANCE < _INIT_MM_SCAN_RADIUS

        real = INIT_TASK_PHYS + _FARTHEST_REAL_DISTANCE
        found = _scan_with_gate(_dump_with({real: REAL_PGD}), REAL_PGD)

        assert found is not None
        assert found.mm_va == real + IMAGE_DELTA


class TestNarrowingWhenTheWidestWindowCannotBeRead:
    """The widened radius must never take away a window that already worked.

    `MemoryDump.read` raises rather than truncating when a span leaves the
    physical range it starts in, so a 16 MiB read can fail on a dump whose
    `init_task` sits within 8 MiB of the end of RAM -- one the pre-R23 8 MiB
    read handled. The scan retries at the old radius rather than refusing.
    """

    def test_the_fallback_radius_is_the_one_the_scan_used_to_use(self) -> None:
        assert _INIT_MM_SCAN_RADII[0] == _INIT_MM_SCAN_RADIUS
        assert _INIT_MM_SCAN_RADII[-1] == 4 * 1024 * 1024

    def test_a_dump_that_ends_inside_the_wide_window_still_scans(self) -> None:
        """Readable to +4 MiB and no further; the candidate is still found."""
        real = INIT_TASK_PHYS + 0xC_3800
        full = _dump_with({real: REAL_PGD})
        # Exactly the fallback window plus the field layout it reads, and not
        # one byte more, so the wide read must fail and the narrow one must not.
        truncated = _StubDump(
            data=full.data[: INIT_TASK_PHYS + 4 * 1024 * 1024 + _MMLIST_OFF + 16],
        )
        # The premise: the widest read genuinely fails on this buffer.
        assert len(truncated.data) < INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS

        found = _scan_with_gate(truncated, REAL_PGD)

        assert found is not None
        assert found.confirmed
        assert found.mm_va == real + IMAGE_DELTA

    def test_a_dump_too_small_for_either_radius_still_refuses(self) -> None:
        """Narrowing is a retry, not a licence to scan whatever is there."""
        sink: list[str] = []

        found = _scan_for_init_mm(
            _StubDump(data=b"\x00" * 0x100),
            ARCH,
            INIT_TASK_PHYS,
            _PGD_OFF,
            image_delta=IMAGE_DELTA,
            refusal_sink=sink,
        )

        assert found is None
        assert len(sink) == 1
