"""Recover `sysctl_table_root` by the self-pointers its static initializer plants.

`sysctl_table_root` is a `static struct ctl_table_root` in
fs/proc/proc_sysctl.c, so with ``CONFIG_KALLSYMS_ALL=n`` it has no symbol.
Its initializer, though, makes it self-describing::

    .default_set.dir.header = {
        {{.count = 1, .nreg = 1, .ctl_table = root_table}},
        .ctl_table_arg = root_table,
        .root = &sysctl_table_root,
        .set = &sysctl_table_root.default_set,
    }

So at the object's own address *A*, ``header.root == A`` and
``header.set == A + offsetof(default_set)``, and both header table pointers
name the same static `root_table`. Every offset comes from BTF through
`btf_member_path_offset`; nothing here assumes a layout.

The two self-pointers alone are not unique. On a 6.1 x86_64 dump a scan of
the image's data found a second hit, `cgroup_roots`: a two-node `list_head`
ring whose ``next`` and ``prev`` both point a fixed distance into the object
itself, which happens to line up with ``root``/``set``. Two further
invariants reject it: ``ctl_table == ctl_table_arg`` must name a nonzero
kernel address *outside* the candidate (`root_table` is a separate array),
and neither of the first two words may point into the candidate's own extent
(the shape of a `list_head` that is its own ring). A survivor must then be
unique; two or more is a refusal that lists the candidates.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offset, btf_named_container
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery._scan import WINDOW_CHUNK, iter_window_chunks

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: Bytes requested per window read. Large enough that per-chunk overhead
#: amortises over a ~32 MiB image data range, small enough not to hold it all.
#: An alias of `_scan.WINDOW_CHUNK`, the shared VA-window step.
_CHUNK = WINDOW_CHUNK

#: How many candidate addresses an ambiguity refusal quotes.
_MAX_LISTED_CANDIDATES = 8

#: `struct` format characters by pointer width. Byte order is the caller's.
_POINTER_FORMATS: dict[int, str] = {4: "I", 8: "Q"}

_HEADER = "default_set.dir.header"

#: Recorded when BTF does not describe `struct ctl_table_root` well enough.
SYSCTL_TABLE_ROOT_NO_BTF_WARNING = (
    "'sysctl_table_root' was not recovered: BTF does not describe "
    "'struct ctl_table_root' down to default_set.dir.header's root, set, "
    "ctl_table and ctl_table_arg members, so its self-pointers cannot be "
    "located."
)

#: Recorded when no address in the window carries the initializer's shape.
SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING = (
    "'sysctl_table_root' was not recovered: no address in the scanned window "
    "holds a ctl_table_root whose header.root points at itself, whose "
    "header.set points at its own default_set, and whose header names one "
    "external root ctl_table."
)

#: Recorded when more than one address survives every invariant.
SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING = (
    "'sysctl_table_root' was withheld, not merely absent: {} addresses in the "
    "scanned window carry its self-pointer shape ({}), and only one static "
    "ctl_table_root exists."
)


@dataclass(frozen=True)
class _RootLayout:
    """The BTF byte offsets inside `struct ctl_table_root` the scan relies on."""

    size: int
    root: int
    set: int
    default_set: int
    ctl_table: int
    ctl_table_arg: int


@dataclass(frozen=True)
class _Words:
    """Decodes pointer-sized words from one window chunk."""

    buf: bytes
    base: int
    fmt: str

    def at(self, va: int) -> int:
        """The word stored at runtime address *va* (must lie in the chunk)."""
        return int(struct.unpack_from(self.fmt, self.buf, va - self.base)[0])


def recover_sysctl_table_root(
    *,
    btf_table: BTFTypeTable,
    window: tuple[int, int],
    read_window_bytes: Callable[[int, int], bytes | None],
    is_kernel_va: Callable[[int], bool],
    pointer_size: int,
    byte_order: str,
) -> tuple[int | None, str]:
    """Return `sysctl_table_root`'s runtime VA, or None and the refusal.

    *window* is ``(start, end)`` in runtime VAs, end exclusive -- typically
    the image's data range. ``read_window_bytes(va, length)`` returns up to
    *length* bytes at *va* (fewer at a mapping's end) or None if unmapped.
    *byte_order* is a `struct` byte-order prefix (``"<"`` or ``">"``) taken
    from the architecture, and *pointer_size* selects the word width.
    Raises ValueError for a pointer width `struct` has no format for.
    """
    if pointer_size not in _POINTER_FORMATS:
        raise ValueError(f"unsupported pointer size {pointer_size}")
    fmt = byte_order + _POINTER_FORMATS[pointer_size]
    layout = _root_layout(btf_table)
    if layout is None:
        return None, SYSCTL_TABLE_ROOT_NO_BTF_WARNING
    hits = sorted(set(_scan(layout, window, read_window_bytes, is_kernel_va, fmt)))
    if not hits:
        return None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING
    if len(hits) > 1:
        listed = hex_list(hits, _MAX_LISTED_CANDIDATES)
        return None, SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING.format(len(hits), listed)
    logger.debug("sysctl_table_root=%#x", hits[0])
    return hits[0], ""


def _root_layout(btf_table: BTFTypeTable) -> _RootLayout | None:
    """Resolve every offset the scan needs from BTF, or None if any is missing."""
    size = _struct_size(btf_table, "ctl_table_root")
    paths = (
        f"{_HEADER}.root",
        f"{_HEADER}.set",
        "default_set",
        f"{_HEADER}.ctl_table",
        f"{_HEADER}.ctl_table_arg",
    )
    offsets = [btf_member_path_offset(btf_table, "ctl_table_root", p) for p in paths]
    resolved = [off for off in offsets if off is not None]
    if not size or len(resolved) != len(paths):
        return None
    return _RootLayout(size, *resolved)


def _struct_size(btf_table: BTFTypeTable, name: str) -> int:
    """Byte size of the first complete struct named *name*, or 0."""
    container = btf_named_container(btf_table, name)
    return 0 if container is None else container.size


def _scan(
    layout: _RootLayout,
    window: tuple[int, int],
    read_window_bytes: Callable[[int, int], bytes | None],
    is_kernel_va: Callable[[int], bool],
    fmt: str,
) -> Iterator[int]:
    """Yield every aligned address in *window* that passes all invariants."""
    for base, buf in _chunks(window, layout.size, read_window_bytes, struct.calcsize(fmt)):
        words = _Words(buf, base, fmt)
        for candidate in _self_root_candidates(words, layout.root, layout.size):
            if _is_sysctl_root(words, candidate, layout, is_kernel_va):
                yield candidate


def _chunks(
    window: tuple[int, int],
    overlap: int,
    read_window_bytes: Callable[[int, int], bytes | None],
    align: int,
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(va, bytes)`` chunks over *window*, each overlapping the next.

    The overlap is one struct size, so a candidate straddling a chunk
    boundary is whole in the earlier chunk; duplicates are removed by the
    caller. Delegates to `_scan.iter_window_chunks` in `_CHUNK` steps.
    """
    return iter_window_chunks(window, overlap, read_window_bytes, align, chunk=_CHUNK)


def _self_root_candidates(words: _Words, root_off: int, size: int) -> Iterator[int]:
    """Yield aligned *A* in the chunk whose whole struct fits and ``*(A+root_off) == A``.

    This is the fast filter: one `struct.iter_unpack` pass comparing each
    word to the address it would have to name. Only survivors are decoded.
    """
    step = struct.calcsize(words.fmt)
    last = len(words.buf) - size
    if last < 0:
        return
    head = root_off % step  # keep the iteration aligned to the word grid
    view = memoryview(words.buf)[head : head + ((len(words.buf) - head) // step) * step]
    address = words.base + head - root_off
    for (value,) in struct.iter_unpack(words.fmt, view):
        if value == address and 0 <= address - words.base <= last:
            yield address
        address += step


def _is_sysctl_root(
    words: _Words,
    a: int,
    layout: _RootLayout,
    is_kernel_va: Callable[[int], bool],
) -> bool:
    """Check the remaining initializer invariants at candidate *a*."""
    if words.at(a + layout.set) != a + layout.default_set:
        return False
    table = words.at(a + layout.ctl_table)
    if not table or table != words.at(a + layout.ctl_table_arg) or not is_kernel_va(table):
        return False
    # A list_head is two words; if either of the leading two points back into
    # the candidate, this is a self-ring (the cgroup_roots shape), not a root.
    step = struct.calcsize(words.fmt)
    own_extent = range(a, a + layout.size)
    return table not in own_extent and not any(
        words.at(a + i * step) in own_extent for i in range(2)
    )
