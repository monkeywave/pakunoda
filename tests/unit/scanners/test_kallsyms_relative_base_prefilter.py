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
from pathlib import Path

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner, MarkersReading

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
        assert PIXEL7_RELATIVE_BASE < arch.kernel_text_vaddr_range[0]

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
