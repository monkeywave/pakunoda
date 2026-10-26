"""One rung, two callers: `_read_address_table_for_candidate`.

Both decode paths in `_try_decode_symbols` asked the same two-part question --
the forward container first, the pre-6.2 backward table second -- and spelled
it out twice. These tests pin the single helper they now share, and in
particular the two things that were *not* the same between the two copies and
must not be quietly unified: which buffer the backward reader is given, and
which of the two rungs swallows a failed read.

Both readers are replaced by recorders here, so nothing below depends on
either one decoding anything.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    CONTAINER_BACKWARD_BASE_RELATIVE,
    CONTAINER_FORWARD_BASE_RELATIVE,
    AddressTableReading,
    KallsymsScanner,
    ResolvedBase,
    _BackwardWindow,
)

if TYPE_CHECKING:
    from pathlib import Path

#: The two rungs answer in *different containers*, so an assertion can name
#: which rung produced the result. Both are suffixed with the container they
#: stand for: a sibling module, `test_kallsyms_container_dispatch.py`, held a
#: constant also called ``FORWARD_READING`` standing for a different reading
#: entirely, and one bare name for two things across two files is how a reader
#: comes to believe the sibling's assertions are about this rung.
FORWARD_BASE_RELATIVE_READING: AddressTableReading = (
    [0x1111],
    ResolvedBase(
        0x1111,
        "forward",
        "runtime",
        container=CONTAINER_FORWARD_BASE_RELATIVE,
    ),
)
BACKWARD_BASE_RELATIVE_READING: AddressTableReading = (
    [0x2222],
    ResolvedBase(
        0x2222,
        "backward",
        "runtime",
        container=CONTAINER_BACKWARD_BASE_RELATIVE,
    ),
)

DUMP_SIZE = 4096
NUM_SYMS = 4
#: What the fast path asks for behind `kallsyms_num_syms`: `num_syms * 4 + 64`.
ADDR_SIZE = NUM_SYMS * 4 + 64


def _dump(tmp_path: Path) -> MemoryDump:
    path = tmp_path / "candidate.raw"
    path.write_bytes(bytes(range(256)) * (DUMP_SIZE // 256))
    return MemoryDump(path)


class _BackwardRecorder:
    """A stand-in backward reader that remembers exactly how it was called."""

    def __init__(self, answer: AddressTableReading | None = BACKWARD_BASE_RELATIVE_READING) -> None:
        self._answer = answer
        self.calls: list[tuple[bytes, int, int, int]] = []

    def __call__(
        self,
        data: bytes,
        num_syms_offset: int,
        num_syms: int,
        arch: Any,
        *,
        data_phys: int,
    ) -> AddressTableReading | None:
        self.calls.append((data, num_syms_offset, num_syms, data_phys))
        return self._answer


def _call(
    scanner: KallsymsScanner,
    dump: MemoryDump,
    *,
    num_syms_phys: int,
    backward: _BackwardWindow | None,
) -> AddressTableReading | None:
    return scanner._read_address_table_for_candidate(
        dump,
        token_index_phys=0x100,
        num_syms=NUM_SYMS,
        num_syms_phys=num_syms_phys,
        names_phys=num_syms_phys + 8,
        token_table_phys=0x200,
        markers_estimated_num_syms=0,
        all_decoded=[("T", "_text")],
        arch=X86_64Arch(),
        backward=backward,
    )


def _scanner(forward: AddressTableReading | None, backward: Any) -> KallsymsScanner:
    scanner = KallsymsScanner(kernel_version="6.14.0")
    scanner._read_address_table_after_index = (  # type: ignore[method-assign]
        lambda *a, **k: forward
    )
    scanner._read_address_table = backward  # type: ignore[method-assign]
    return scanner


class TestTheForwardContainerStillGoesFirst:
    def test_a_forward_reading_wins_and_the_backward_reader_is_never_asked(
        self, tmp_path: Path
    ) -> None:
        """Collapsing the two rungs did not reorder them."""
        recorder = _BackwardRecorder()
        scanner = _scanner(FORWARD_BASE_RELATIVE_READING, recorder)

        with _dump(tmp_path) as dump:
            result = _call(
                scanner,
                dump,
                num_syms_phys=0x800,
                backward=_BackwardWindow(b"\xff" * 64, 32, 0x700),
            )

        assert result == FORWARD_BASE_RELATIVE_READING
        assert recorder.calls == []


class TestTheWindowIsTheOnlyDifference:
    def test_a_supplied_window_is_handed_to_the_backward_reader_verbatim(
        self, tmp_path: Path
    ) -> None:
        """The scan path's I/O is unchanged: its own buffer, its own offset,
        its own base -- nothing is re-read from the dump."""
        window = _BackwardWindow(b"\xab" * 128, 48, 0x700)
        recorder = _BackwardRecorder()
        scanner = _scanner(None, recorder)

        with _dump(tmp_path) as dump:
            result = _call(scanner, dump, num_syms_phys=0x800, backward=window)

        assert result == BACKWARD_BASE_RELATIVE_READING
        assert recorder.calls == [(window.data, 48, NUM_SYMS, 0x700)]

    def test_without_a_window_the_helper_reads_one_and_offsets_by_its_length(
        self, tmp_path: Path
    ) -> None:
        """The fast path's `num_syms_offset` is `len(addr_data)`, the length of
        the buffer actually returned, and its `data_phys` is the clamped start
        -- both reproduced from the rung this helper replaced."""
        recorder = _BackwardRecorder()
        scanner = _scanner(None, recorder)
        num_syms_phys = 0x800

        with _dump(tmp_path) as dump:
            result = _call(scanner, dump, num_syms_phys=num_syms_phys, backward=None)

        assert result == BACKWARD_BASE_RELATIVE_READING
        ((data, offset, _, data_phys),) = recorder.calls
        assert data_phys == num_syms_phys - ADDR_SIZE
        assert len(data) == ADDR_SIZE
        assert offset == len(data)

    def test_the_read_start_is_clamped_at_zero_near_the_front_of_a_dump(
        self, tmp_path: Path
    ) -> None:
        """`max(0, ...)`: a candidate closer to the start of the dump than
        `num_syms * 4 + 64` reads from zero rather than a negative address."""
        recorder = _BackwardRecorder()
        scanner = _scanner(None, recorder)

        with _dump(tmp_path) as dump:
            _call(scanner, dump, num_syms_phys=16, backward=None)

        assert recorder.calls[0][3] == 0


class TestOnlyTheReadingRungSwallows:
    def test_a_read_past_the_end_of_the_dump_declines_rather_than_raises(
        self, tmp_path: Path
    ) -> None:
        """Walking backward from `num_syms_phys` can leave the mapped range;
        that is "no backward table here", not an error."""
        recorder = _BackwardRecorder()
        scanner = _scanner(None, recorder)

        with _dump(tmp_path) as dump:
            result = _call(scanner, dump, num_syms_phys=DUMP_SIZE * 2, backward=None)

        assert result is None
        assert recorder.calls == []

    def test_a_supplied_window_is_not_wrapped_in_that_try(self, tmp_path: Path) -> None:
        """The asymmetry is deliberate. A buffer the caller already holds
        cannot raise a read error, so a `struct.error` from the scan path's
        backward reader is a real defect and must stay visible."""

        def _explode(*_a: Any, **_k: Any) -> AddressTableReading | None:
            raise struct.error("unpack requires a buffer")

        scanner = _scanner(None, _explode)

        with _dump(tmp_path) as dump, pytest.raises(struct.error):
            _call(
                scanner,
                dump,
                num_syms_phys=0x800,
                backward=_BackwardWindow(b"\x00" * 16, 8, 0x700),
            )
