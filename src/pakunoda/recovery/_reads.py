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

from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Callable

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
