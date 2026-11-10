"""Small memory-access primitives shared across recoveries in this package.

Only the shared lookups and read ladders live here; what each recovery builds on top of them
(window shapes, string validity predicates) stays with that recovery.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from itertools import islice
from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from pakunoda.core.memory_dump import MemoryDump


def containing_segment(dump: MemoryDump, addr: int) -> tuple[int, int] | None:
    """The ``(start, end)`` of the `physical_ranges` segment holding *addr*, or None.

    Clamped against `dump.format.physical_ranges()` rather than the file length: on a LiME or
    ELF image a physical address is not a file offset, so a file-size bound could read across a
    gap. *addr* is physical; the range is half-open (``start <= addr < end``).
    """
    for start, end in dump.format.physical_ranges():
        if start <= addr < end:
            return start, end
    return None


@dataclass(frozen=True)
class SegmentIndex:
    """`containing_segment` over a `physical_ranges` list read once, by bisection.

    For readers that ask once per page. It returns the same first match as
    `containing_segment`: bisection is used only when the ranges are sorted and disjoint -- the
    one case in which the last range starting at or below an address is the only one that can
    hold it -- and a linear scan otherwise.
    """

    ranges: tuple[tuple[int, int], ...]
    starts: tuple[int, ...]
    sorted_disjoint: bool

    @classmethod
    def of(cls, dump: MemoryDump) -> SegmentIndex:
        """Snapshot *dump*'s `physical_ranges`."""
        ranges = tuple(dump.format.physical_ranges())
        sorted_disjoint = all(
            start <= next_start and end <= next_start
            for (start, end), (next_start, _) in zip(ranges, ranges[1:], strict=False)
        )
        return cls(ranges, tuple(start for start, _ in ranges), sorted_disjoint)

    def containing(self, addr: int) -> tuple[int, int] | None:
        """Exactly what `containing_segment` answers for *addr* on the snapshot."""
        if not self.sorted_disjoint:
            return next(((s, e) for s, e in self.ranges if s <= addr < e), None)
        index = bisect_right(self.starts, addr) - 1
        if index < 0:
            return None
        start, end = self.ranges[index]
        return (start, end) if start <= addr < end else None


def read_phys_or_none(dump: MemoryDump, phys: int, size: int) -> bytes | None:
    """``dump.read(phys, size)``, or None for any exception it raises.

    The broad ``except Exception`` is deliberate: callers treat every read failure alike, and
    narrowing it would change what they do on a dump that fails oddly. A negative *phys* is
    passed through unchanged; callers that refuse one test it first.
    """
    try:
        return dump.read(phys, size)
    except Exception:
        return None


def read_validated_ascii(
    dump: MemoryDump,
    phys: int,
    max_len: int,
    is_valid: Callable[[str], bool],
) -> str | None:
    """The NUL-terminated ASCII string at *phys* that *is_valid* accepts, or None.

    The refusal ladder shared by carved-string reads: a non-positive or unmapped physical
    address, a read past the dump, non-ASCII bytes and text the predicate rejects all return
    None, never raise, because to a carve each means the candidate is not the string it should
    be and the entry is dropped rather than believed.
    """
    if phys <= 0 or containing_segment(dump, phys) is None:
        return None
    try:
        raw = dump.read_cstring(phys, max_len=max_len)
    except OutOfBoundsError:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if is_valid(text) else None


def is_printable_token(text: bytes) -> bool:
    """Non-empty printable ASCII without spaces: a /proc entry or module name."""
    return bool(text) and all(0x20 < byte < 0x7F for byte in text)


def is_printable_text(text: bytes) -> bool:
    """Non-empty printable ASCII, spaces allowed: a resource label."""
    return bool(text) and all(0x20 <= byte < 0x7F for byte in text)


def leading_c_string(raw: bytes | None, is_valid: Callable[[bytes], bool]) -> str | None:
    """The NUL-terminated ASCII string *raw* opens with, if *is_valid* accepts it.

    None when *raw* is absent, holds no NUL, or the text before it is not ASCII
    or is rejected -- each caller keeps its own acceptance rule in *is_valid*.
    """
    if raw is None:
        return None
    text, nul, _ = raw.partition(b"\x00")
    if not nul or not text.isascii() or not is_valid(text):
        return None
    return text.decode("ascii")


def read_c_string(
    read_bytes: Callable[[int, int], bytes | None],
    va: int,
    max_len: int,
    is_valid: Callable[[bytes], bool],
) -> str | None:
    """`leading_c_string` of at most *max_len* bytes read at *va* by *read_bytes*."""
    return leading_c_string(read_bytes(va, max_len), is_valid)


def linear_window(
    start: int,
    end: int,
    va_to_phys: Callable[[int], int | None],
) -> tuple[int, int] | None:
    """``(start, end)`` if both ends translate a fixed distance apart, else None.

    The linearity proof the VA windows share: the first and last byte must
    translate and lie exactly ``end - 1 - start`` bytes apart physically, so the
    region is one contiguous piece of the image rather than pages a walk
    stitched together. *end* is exclusive.
    """
    phys_start = va_to_phys(start)
    phys_last = va_to_phys(end - 1)
    if phys_start is None or phys_last is None:
        return None
    return (start, end) if phys_last - phys_start == end - 1 - start else None


def hex_list(vas: Iterable[int], cap: int | None = None) -> str:
    """*vas* as a comma-separated hex list for a refusal, the first *cap* only if given.

    Empty for no addresses; a caller that wants a word there says so with
    ``or "none"``.
    """
    return ", ".join(f"{va:#x}" for va in islice(vas, cap))
