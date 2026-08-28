"""The shared physical-sweep primitive `recovery._scan.iter_scan_chunks`.

Extracted from `module_list` once `kernel_tables` needed the same tiling. These
tests pin the two properties every caller relies on: the chunks tile a segment
with no frame missed at a boundary, and a stand-in dump that returns a short
buffer ends the segment rather than walking the stride backward forever.
"""

from __future__ import annotations

from pakunoda.recovery._scan import iter_scan_chunks


class _FakeFormat:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _BytesDump:
    """A contiguous image starting at physical 0; ``read`` raises past the end."""

    def __init__(self, image: bytes) -> None:
        self._image = image
        self.format = _FakeFormat([(0, len(image))])

    def read(self, phys: int, size: int) -> bytes:
        from pakunoda.errors import OutOfBoundsError

        if phys < 0 or phys + size > len(self._image):
            raise OutOfBoundsError(f"read [{phys:#x}, +{size}) outside the dump")
        return self._image[phys:phys + size]


class _ShortReadDump:
    """A dump whose ``read`` returns fewer bytes than asked, without raising.

    The real ``MemoryDump`` raises past the end rather than truncating, so this
    edge is only reachable through a stand-in -- which is exactly what makes it
    worth pinning: the guard exists so a short buffer ends the segment instead
    of driving the chunk stride negative and walking ``base`` backward forever.
    """

    def __init__(self, span_end: int, returned: int) -> None:
        self._returned = returned
        self.format = _FakeFormat([(0, span_end)])

    def read(self, phys: int, size: int) -> bytes:
        return b"\x00" * min(size, self._returned)


class TestTiling:
    def test_every_aligned_frame_start_is_covered_by_some_chunk(self) -> None:
        # A small image so the whole thing fits in one chunk; the invariant to
        # pin is that every aligned frame start [0, len - frame] is inside a
        # yielded chunk's [base, base + len(chunk) - frame] span.
        frame_size, alignment = 8, 4
        image = bytes(range(256)) * 4  # 1 KiB, deterministic
        dump = _BytesDump(image)
        chunks = list(iter_scan_chunks(dump, frame_size, alignment))  # type: ignore[arg-type]
        assert chunks, "a segment larger than one frame must yield at least one chunk"
        covered: set[int] = set()
        for base, chunk in chunks:
            for off in range(0, len(chunk) - frame_size + 1, alignment):
                covered.add(base + off)
        expected = set(range(0, len(image) - frame_size + 1, alignment))
        assert covered == expected


class TestScanChunkShortRead:
    def test_a_short_read_ends_the_segment_without_walking_backward(self) -> None:
        frame_size = 16
        # The segment claims room for many frames, but every read comes back one
        # byte short of a single frame: without the guard the stride goes
        # negative and the loop never terminates.
        dump = _ShortReadDump(span_end=1 << 20, returned=frame_size - 1)
        chunks = list(iter_scan_chunks(dump, frame_size, alignment=8))  # type: ignore[arg-type]
        assert chunks == []
