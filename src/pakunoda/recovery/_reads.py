"""Small memory-access primitives shared across recoveries in this package.

`read_ptr_at_va` is the one memory access every recovery here makes: each
walks structures by virtual address while the dump is addressed physically, so
"read the pointer stored at this VA" is the primitive they all reduce to. It
lived twice, identically, in `list_sentinels` and `kobject`; a second copy of
four lines is cheap until the question of how a refused translation is
signalled changes, and then it is two edits and a diff nobody thought to take.

It stays a free function over injected callables rather than becoming a class.
The callers already hold `read_ptr` and `va_to_phys` because their own callers
inject them -- that is what makes these recoveries testable against dicts
instead of a memory image -- and binding them into an object here would add a
construction step without removing a parameter from anything.

`containing_segment` is the same idea applied to a different duplication:
`system_map._read_window` and `kobject._read_window` both needed "find the
`physical_ranges` segment holding this physical address" before doing
something different with it (symmetric bounds around an arbitrary hit, versus
a one-sided span from a known-good base) -- so only the lookup moved here,
not the two functions built on top of it. `read_validated_ascii` follows the
same rule for the string carves: `kernel_tables` grew the identical
refuse-don't-crash read ladder twice -- once for bug-table source paths, once
for tracepoint names -- differing only in the validity predicate, so the
ladder moved here and the predicates stayed with their carves.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass
from itertools import islice
from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump


def containing_segment(dump: MemoryDump, addr: int) -> tuple[int, int] | None:
    """The ``(start, end)`` of the `physical_ranges` segment holding *addr*, or None.

    Clamped against `dump.format.physical_ranges()` rather than the dump's
    total size or file length: on a LiME or ELF image a physical address is
    not a file offset, so a bound computed from either would cross a segment
    boundary and read past a gap rather than past the end of the file.
    `start <= addr < end` is the convention both callers share -- an address
    exactly at a segment's end belongs to whatever segment starts there, not
    to this one.
    """
    for start, end in dump.format.physical_ranges():
        if start <= addr < end:
            return start, end
    return None


@dataclass(frozen=True)
class SegmentIndex:
    """`containing_segment` over a `physical_ranges` list read once, by bisection.

    `containing_segment` re-reads the list and scans it on every call, which is
    right for a one-off lookup and wasteful for a reader that asks once per
    page. This snapshots the list and answers the same question with the same
    first-match result: bisection is used only when the ranges are sorted and
    disjoint -- the one case in which the last range starting at or below an
    address is the only one that can hold it -- and a linear scan otherwise.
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

    The broad ``except Exception`` is deliberate and shared: every caller this
    replaced swallowed every failure of the read alike, and narrowing the clause
    here would change what each of them does on a dump that fails oddly. A
    negative *phys* is passed through unchanged -- the callers that refuse one
    test it themselves, before they get here.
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

    This is the refusal ladder every carved-string read in this package
    shares: a non-positive or unmapped address, a read past the dump, bytes
    that are not ASCII, and text the caller's predicate rejects all decline
    identically -- None, never an exception -- because to a carve they mean
    the same thing: whatever the candidate pointed at is not the string it
    was supposed to be, and the entry is dropped rather than believed. It
    lived twice, byte for byte, in `kernel_tables` (source paths and
    tracepoint names); it lives here rather than growing a third copy, and
    here rather than in `kernel_tables` so `ksymtab` can adopt it without
    crossing the module boundary those two deliberately keep.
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


def read_ptr_at_va(
    va: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> int | None:
    """Read the pointer stored at virtual address *va*, or None.

    None covers both halves -- the address could not be translated, or the
    bytes there are not a kernel pointer -- because no caller in this package
    distinguishes them: either way the structure being walked does not read as
    what it is supposed to be, and the recovery abstains.
    """
    phys = va_to_phys(va)
    return None if phys is None else read_ptr(phys)


def decode_pointer(raw: bytes | None, arch: ArchDefinition) -> int | None:
    """The kernel pointer *raw* holds: 0 for NULL, the masked VA, or None.

    None when *raw* is absent or not exactly one pointer wide, or when the
    value is not a kernel VA. NULL is tested *before* `mask_pointer`: AArch64's
    tag strip sign-extends, so a masked zero is ``0xff00000000000000`` -- not a
    kernel VA -- and a NULL list terminator would otherwise read as
    "unreadable". A caller whose contract is NULL -> None says so with
    ``or None``.
    """
    if raw is None or len(raw) != arch.pointer_size:
        return None
    stored = int(struct.unpack(arch.pointer_format, raw)[0])
    if stored == 0:
        return 0
    value = arch.mask_pointer(stored)
    return value if arch.is_kernel_va(value) else None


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
