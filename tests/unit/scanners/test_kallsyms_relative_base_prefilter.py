"""Tests for the ``kallsyms_relative_base`` pre-filter in the backward walk.

`KallsymsScanner._try_decode_symbols` ends with a backward scan that treats
every 4-byte-aligned u32 in an 8 MB window as a candidate ``kallsyms_num_syms``.
Before it pays for a name decode it reads the pointer-sized slot immediately
below the candidate -- ``kallsyms_relative_base`` on any kernel built with
``CONFIG_KALLSYMS_BASE_RELATIVE`` -- and drops the candidate when that slot
cannot hold a kernel virtual address.

The floor that test uses is `ArchDefinition.is_kernel_va`, the *full* kernel VA
range, and deliberately not `kernel_text_vaddr_range`, the narrower text floor
(defect A28). The pre-filter's only job is to answer "could this slot be a
kernel VA at all"; `_is_acceptable_base` and `_mostly_in_kernel` further down
are the gates that judge the table. Measured on the Pixel 7 Android 16 /
kernel 6.1 image, whose ``kallsyms_relative_base`` is ``0xffffffe027a00000``:
under the x86_64 arch -- what the cascade falls back to when it cannot identify
the target -- the text floor ``0xffffffff80000000`` sits *above* that base, so
every one of the 101,664 candidates was dropped and the downstream readers were
never entered once.

These tests therefore assert on whether the pre-filter lets a candidate through
to `_decode_first_n_symbols`, not on whether a table is finally accepted. The
downstream gates are intentionally untouched and out of scope here.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES,
    KallsymsScanner,
    MarkersReading,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

NUM_SYMS = 1024
"""Above `PakunodaConfig.kallsyms_num_syms_min`, so the candidate is in range."""

TOKENS = [chr(i) if 32 <= i <= 126 else "z" for i in range(256)]

PIXEL7_RELATIVE_BASE = 0xFFFF_FFE0_27A0_0000
"""The measured ``kallsyms_relative_base`` of the Pixel 7 image (defect A28)."""


def _compressed_names(num_syms: int) -> bytes:
    """A ``kallsyms_names`` blob whose first three entries are known symbols.

    ``_stext``, ``_text`` and ``init_task`` are what the backward walk scores a
    candidate on, so seeding them is what makes an accepted candidate reach the
    rest of the decode rather than being dropped for lack of known names.
    """
    seeded = {0: "T_stext", 1: "T_text", 2: "Dinit_task"}
    names = bytearray()
    for index in range(num_syms):
        text = seeded.get(index, f"Tsym_{index:06d}")
        names.append(len(text))
        names.extend(text.encode("ascii"))
    return bytes(names)


def _build_region(tmp_path: Path, base: int) -> tuple[Path, int, int]:
    """Write ``[pad][addrs][base][num_syms][names][token_table]``.

    Returns the path, the ``kallsyms_token_table`` offset and the offset the
    pre-filter must let through -- the ``kallsyms_names`` start that
    `_decode_first_n_symbols` is called with when the candidate survives.
    """
    body = bytearray(b"\x00" * 0x1000)
    body.extend(struct.pack(f"<{NUM_SYMS}i", *[i * 0x1000 for i in range(NUM_SYMS)]))
    body.extend(struct.pack("<Q", base))
    num_syms_off = len(body)
    # Packed as u64 so the u32 the scanner reads is `NUM_SYMS` and the four
    # bytes after it are the alignment padding a real kernel emits.
    body.extend(struct.pack("<Q", NUM_SYMS))
    names_off = len(body)
    body.extend(_compressed_names(NUM_SYMS))
    token_table_phys = len(body)
    body.extend(b"tok\x00" * 256)
    path = tmp_path / "region.raw"
    path.write_bytes(bytes(body))
    assert names_off == num_syms_off + 8
    return path, token_table_phys, names_off


def _names_offsets_tried(
    tmp_path: Path, base: int, arch: ArchDefinition
) -> tuple[list[int], int]:
    """Run the backward walk and report, in order, which name offsets it tried.

    `_count_markers` is stubbed to zero so the markers fast path -- which has no
    pre-filter and would mask the behaviour under test -- is skipped and the
    backward walk is the only route through.

    Order, not membership. The pre-filter used to `continue` past a candidate
    whose `relative_base` slot could not be a kernel VA; it now sorts such
    candidates last instead, because Linux 7.0 removed that word entirely and a
    veto rejected the one true candidate on every dump of that kernel. What the
    pre-filter still has to do is spend the decode on plausible candidates
    *first*, and that is a claim about sequence.
    """
    path, token_table_phys, names_off = _build_region(tmp_path, base)
    scanner = KallsymsScanner()
    scanner._count_markers = (  # type: ignore[method-assign]
        lambda *args, **kwargs: MarkersReading(0, 0, 4)
    )
    truthful = scanner._decode_first_n_symbols
    seen: list[int] = []

    def recording(
        data: bytes, names_start: int, tokens: list[str], count: int
    ) -> tuple[list[tuple[str, str]], int]:
        if names_start not in seen:
            seen.append(names_start)
        return truthful(data, names_start, tokens, count)

    scanner._decode_first_n_symbols = recording  # type: ignore[method-assign]
    with MemoryDump(path) as dump:
        scanner._try_decode_symbols(
            dump, token_table_phys, TOKENS, arch, PakunodaConfig()
        )
    return seen, names_off


class TestKernelVaRangeIsWiderThanTheTextFloor:
    """The premise of the change: the two floors differ on x86_64 alone."""

    def test_pixel7_base_is_a_kernel_va_but_below_the_x86_64_text_floor(self) -> None:
        arch = X86_64Arch()
        assert arch.is_kernel_va(PIXEL7_RELATIVE_BASE)
        assert PIXEL7_RELATIVE_BASE < arch.kernel_text_vaddr_range[0]  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs

    def test_aarch64_floors_coincide_so_its_pre_filter_is_unchanged(self) -> None:
        arch = AArch64Arch()
        assert arch.kernel_va_range == arch.kernel_text_vaddr_range


class TestPreFilterAcceptance:
    """A candidate whose relative_base slot holds a kernel VA is decoded."""

    def test_pixel7_base_reaches_the_decoder_under_x86_64(
        self, tmp_path: Path
    ) -> None:
        seen, names_off = _names_offsets_tried(
            tmp_path, PIXEL7_RELATIVE_BASE, X86_64Arch()
        )
        assert names_off in seen

    def test_normal_x86_64_base_still_reaches_the_decoder(
        self, tmp_path: Path
    ) -> None:
        seen, names_off = _names_offsets_tried(
            tmp_path, 0xFFFF_FFFF_8100_0000, X86_64Arch()
        )
        assert names_off in seen

    def test_zero_base_is_still_accepted(self, tmp_path: Path) -> None:
        # An un-relocated AArch64 image leaves the linker's literal 0 in the
        # slot; rejecting it here would hide those copies from the readers.
        seen, names_off = _names_offsets_tried(tmp_path, 0, X86_64Arch())
        assert names_off in seen

    def test_aarch64_base_reaches_the_decoder_under_aarch64(
        self, tmp_path: Path
    ) -> None:
        seen, names_off = _names_offsets_tried(
            tmp_path, 0xFFFF_8000_8000_0000, AArch64Arch()
        )
        assert names_off in seen


class TestTheSlotPredicate:
    """What `_relative_base_slot_plausible` calls a plausible base.

    Stated over the predicate rather than over a whole decode, because the
    quantity is now a *ranking* input: Linux 7.0 removed
    `kallsyms_relative_base`, so an implausible slot no longer rejects a
    candidate, it only sorts it behind the plausible ones. A test driving a full
    decode could observe only the order of whichever candidates that particular
    region happened to contain -- and in `_build_region` every candidate is
    implausible, so "last" would say nothing.
    """

    @staticmethod
    def _slot(base: int, arch: ArchDefinition) -> bool:
        """Ask the predicate about a `num_syms` whose preceding word is *base*."""
        fmt = "<Q" if arch.pointer_size == 8 else "<I"
        data = struct.pack(fmt, base) + struct.pack("<I", NUM_SYMS)
        return KallsymsScanner._relative_base_slot_plausible(
            data, arch.pointer_size, arch, "<"
        )

    @pytest.mark.parametrize(
        "base",
        [
            pytest.param(7, id="small-integer"),
            pytest.param(0x0000_7FFF_1234_5678, id="user-space-va"),
            pytest.param(0x0000_0000_C000_0000, id="32-bit-kernel-va"),
        ],
    )
    def test_a_slot_that_is_no_kernel_va_is_implausible(self, base: int) -> None:
        assert not self._slot(base, X86_64Arch())

    def test_zero_is_plausible(self) -> None:
        """An AArch64 image that never booted carries the linker's literal 0.

        Calling that implausible would sort un-relocated copies behind every
        other candidate before the readers can classify them.
        """
        assert self._slot(0, AArch64Arch())

    def test_the_pixel7_base_is_plausible_under_x86_64(self) -> None:
        """Defect A28, pinned at the predicate.

        The test is `is_kernel_va` -- the full kernel VA range -- and not the
        narrower text floor. Under the text floor this base failed on all
        101,664 candidates of the Pixel 7 image while the cascade was defaulting
        to x86_64, so the address reader was never reached even once.
        """
        assert self._slot(PIXEL7_RELATIVE_BASE, X86_64Arch())


class TestAnImplausibleSlotNoLongerVetoes:
    """The Linux 7.0 regression: that word does not exist on every kernel."""

    def test_a_candidate_with_an_implausible_slot_is_still_decoded(
        self, tmp_path: Path
    ) -> None:
        """It used to be skipped outright, which is what broke 7.0.

        There `kallsyms_relative_base` is gone and the bytes below
        `kallsyms_num_syms` are the tail of `linux_banner`, so the veto rejected
        the one true candidate on every dump of that kernel.
        """
        seen, names_off = _names_offsets_tried(tmp_path, 7, X86_64Arch())
        assert names_off in seen


#: One implausible candidate per 4 bytes: the value is inside
#: ``[kallsyms_num_syms_min, _max]`` and the pointer-sized word below any
#: occurrence of it is another copy of it, which is no kernel VA.
_DECOY_NUM_SYMS = 4660

#: One *plausible* candidate per 16 bytes: a kernel VA, then the in-range
#: value, then a zero pad. Only the middle word is a candidate -- the VA's two
#: halves are 0x81000000 and 0xFFFFFFFF, both far above `_max`, and 0 is below
#: `_min` -- and the word below it is the VA, so the pre-filter accepts it.
_PLAUSIBLE_GROUP = (
    struct.pack("<Q", 0xFFFF_FFFF_8100_0000)
    + struct.pack("<I", _DECOY_NUM_SYMS)
    + struct.pack("<I", 0)
)


def _build_region_with_decoys(
    tmp_path: Path, base: int, *, implausible: int = 0, plausible: int = 0
) -> tuple[Path, int, int]:
    """`_build_region` with a decoy block between the names and the token table.

    The sweep enumerates candidates from the end of its window backwards, so a
    block placed *after* `kallsyms_names` is walked *before* the real
    `kallsyms_num_syms`. That is the only way to put the true candidate at a
    chosen rank inside a partition, which is what the cap is measured against.

    Nothing else moves: `kallsyms_names` still follows `kallsyms_num_syms`
    immediately, so a candidate that is reached still decodes exactly as it
    does without a decoy block.
    """
    body = bytearray(b"\x00" * 0x1000)
    body.extend(struct.pack(f"<{NUM_SYMS}i", *[i * 0x1000 for i in range(NUM_SYMS)]))
    body.extend(struct.pack("<Q", base))
    num_syms_off = len(body)
    body.extend(struct.pack("<Q", NUM_SYMS))
    names_off = len(body)
    body.extend(_compressed_names(NUM_SYMS))
    # The sweep reads `backward_data` as 4-byte-aligned u32s from offset 0, and
    # `kallsyms_names` is a byte stream of arbitrary length, so a decoy block
    # written straight after it would be read across its own word boundaries
    # and yield no candidates at all. Aligned to 8 so the plausible group's
    # leading pointer is read as one word too.
    body.extend(b"\x00" * (-len(body) % 8))
    body.extend(struct.pack("<I", _DECOY_NUM_SYMS) * implausible)
    body.extend(_PLAUSIBLE_GROUP * plausible)
    token_table_phys = len(body)
    body.extend(b"tok\x00" * 256)
    path = tmp_path / "decoys.raw"
    path.write_bytes(bytes(body))
    assert names_off == num_syms_off + 8
    return path, token_table_phys, names_off


def _candidates_walked(
    tmp_path: Path, base: int, *, implausible: int = 0, plausible: int = 0
) -> tuple[list[int], int]:
    """Every `kallsyms_names` start the sweep tried, in order, and the true one.

    Recorded at `_choose_names_start` rather than at `_decode_first_n_symbols`,
    because that is the per-candidate call the cap bounds -- one candidate, one
    call, both `+8` and `+4` decoded inside it.
    """
    path, token_table_phys, names_off = _build_region_with_decoys(
        tmp_path, base, implausible=implausible, plausible=plausible
    )
    scanner = KallsymsScanner()
    scanner._count_markers = (  # type: ignore[method-assign]
        lambda *args, **kwargs: MarkersReading(0, 0, 4)
    )
    truthful = scanner._choose_names_start
    seen: list[int] = []

    def recording(data: bytes, candidates: list[int], **kwargs: object) -> object:
        seen.append(candidates[0])
        return truthful(data, candidates, **kwargs)  # type: ignore[arg-type]

    scanner._choose_names_start = recording  # type: ignore[method-assign, assignment]
    with MemoryDump(path) as dump:
        scanner._try_decode_symbols(
            dump, token_table_phys, TOKENS, X86_64Arch(), PakunodaConfig()
        )
    # `_choose_names_start` is handed ``try_offset + _NAMES_START_CANDIDATES``,
    # and the true candidate's names begin 8 bytes past its `num_syms`.
    return seen, names_off


class TestTheImplausibleTailIsBounded:
    """R163: the cull the pre-filter lost when its veto became a ranking.

    Demoting the veto was correct -- it rejected the one true candidate on
    every Linux 7.0 dump -- but it also made every candidate in the 8 MB
    backward window reach `_choose_names_start`, which decodes up to 1000 names
    at both `+8` and `+4`. On the Pixel 7 image named in
    `_relative_base_slot_plausible` that is 101,664 candidates, and both donor
    legs used to run this scan with no deadline at all.

    So the two halves are bounded differently: every plausible candidate is
    tried, and only the implausible tail is capped. The number is measured --
    see `_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES`.
    """

    #: The one plausible candidate this region contains whatever the decoys
    #: do: `kallsyms_addresses[1]` sits 8 bytes above the zero pad, so its base
    #: slot reads the linker's literal 0, which the pre-filter accepts.
    _PLAUSIBLE_IN_EVERY_REGION = 1

    def test_the_implausible_tail_stops_at_the_cap(self, tmp_path: Path) -> None:
        """Twice the cap's worth of decoys, and nothing decodes past it.

        `base` is 7 so the true candidate is implausible too, which is the 7.0
        shape: the slot holds the tail of `linux_banner` rather than a base.
        Placed behind twice the cap in decoys it is never reached -- the cap is
        a real cull, not a sort that always gets there in the end.
        """
        over = _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES * 2
        seen, names_off = _candidates_walked(tmp_path, 7, implausible=over)

        assert names_off not in seen
        assert len(seen) == (
            _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES + self._PLAUSIBLE_IN_EVERY_REGION
        )

    def test_a_candidate_at_the_measured_seven_zero_rank_is_still_reached(
        self, tmp_path: Path
    ) -> None:
        """The measurement the cap was sized against, reproduced synthetically.

        Forced through the backward sweep, the real 7.0 image -- Ubuntu 26.04
        7.0.0-30-generic -- puts the candidate that decodes its 159,002-symbol
        table at rank 12 of the implausible partition. Twelve decoys ahead of
        an otherwise identical region place the true candidate at least that
        deep, and it is still reached.

        Paired with the test above, this is what "the cap does not re-break
        7.0" means: reached at the measured rank, culled at the cap.
        """
        measured_seven_zero_rank = 12
        seen, names_off = _candidates_walked(
            tmp_path, 7, implausible=measured_seven_zero_rank
        )

        assert names_off in seen
        assert seen.index(names_off) >= measured_seven_zero_rank

    def test_the_measured_rank_leaves_an_order_of_magnitude_of_headroom(
        self,
    ) -> None:
        """Why 256 and not 16. The rank is data, so the cap must not hug it."""
        measured_seven_zero_rank = 12
        assert measured_seven_zero_rank * 10 <= (
            _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES
        )

    def test_plausible_candidates_are_not_capped(self, tmp_path: Path) -> None:
        """The correctness half, left unbounded on purpose.

        A candidate whose `relative_base` slot really could hold a base is the
        ordinary 4.6--6.x case, and there is no measured rank to cap those at.
        More of them than the cap allows implausible ones are all still walked.
        """
        over = _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES + 64
        seen, names_off = _candidates_walked(tmp_path, 7, plausible=over)

        assert len(seen) > _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES
        # And the plausible ones all go first, so the true candidate -- which
        # this region makes implausible -- is reached only after every one.
        assert names_off in seen
        assert seen.index(names_off) >= over
