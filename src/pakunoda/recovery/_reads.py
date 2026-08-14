"""The one memory access every recovery in this package makes.

Each recovery here walks structures by virtual address while the dump is
addressed physically, so "read the pointer stored at this VA" is the primitive
they all reduce to.  It lived twice, identically, in `list_sentinels` and
`kobject`; a second copy of four lines is cheap until the question of how a
refused translation is signalled changes, and then it is two edits and a diff
nobody thought to take.

It stays a free function over injected callables rather than becoming a class.
The callers already hold `read_ptr` and `va_to_phys` because their own callers
inject them -- that is what makes these recoveries testable against dicts
instead of a memory image -- and binding them into an object here would add a
construction step without removing a parameter from anything.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable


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
