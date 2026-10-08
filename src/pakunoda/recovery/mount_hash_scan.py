"""Structural route to the mount hash tables, for images with no text symbols.

`mount_hash.recover_mount_hashtables` prefers decoding `__lookup_mnt` and
`lookup_mountpoint`; this module is what it falls back on (and cross-checks
with) when there are no function symbols to decode. It never assumes the order
the linker placed the six variables in.

The scan nominates; invariants decide:

1. **Pairs.** ``alloc_large_system_hash`` fills each ``(shift, mask)`` pair so
   that ``mask == (1 << shift) - 1``. Every adjacent, 4-aligned pair of u32
   words in either order -- ``shift, mask`` or ``mask, shift`` -- that satisfies
   this is a pair candidate. The values decide which word is the shift.
2. **Clusters.** Two non-overlapping pairs within `NEIGHBOURHOOD` bytes of one
   another, plus every pointer-aligned word within `NEIGHBOURHOOD` bytes of
   both whose value passes the caller's ``is_table_pointer``, form a cluster.
   At least two such table candidates are required.
3. **Names.** Values alone cannot tell the mount table from the mountpoint
   table -- both may have the same size -- so the cluster is reported unnamed
   unless `classify_table` reads the buckets and finds `struct mount` nodes
   behind exactly one candidate and `struct mountpoint` nodes behind exactly
   one other. Which pair belongs to which table is *not* decidable from the
   layout either, so this route never names the four integers.
"""

from __future__ import annotations

import functools
import re
import struct
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offset

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from pakunoda.parsers.btf.parser import BTFTypeTable

#: Largest distance in bytes between any two members of one cluster.
NEIGHBOURHOOD = 64

#: Bytes of anchors per window read (each read adds a `NEIGHBOURHOOD` margin).
_CHUNK = 1024 * 1024

#: Buckets read per table by the classifier, and nodes examined at most.
MAX_BUCKETS = 4096
MAX_NODES = 16

#: Exclusive votes a table needs before it is given a kind.
MIN_VOTES = 2

#: Upper bound for a plausible `mountpoint.m_count` (a reference count).
MAX_M_COUNT = 0xFFFF

_U32 = 4
_PAIR_BYTES = 2 * _U32
_POINTER_FORMATS: dict[int, str] = {4: "I", 8: "Q"}


def is_shift_mask(shift: int, mask: int) -> bool:
    """True when *mask* is the hash mask ``alloc_large_system_hash`` derives from *shift*."""
    return 1 <= shift <= 31 and mask == (1 << shift) - 1


def pointer_format(byte_order: str, pointer_size: int) -> str:
    """The `struct` format of one pointer word; ValueError for an unknown width."""
    if pointer_size not in _POINTER_FORMATS:
        raise ValueError(f"unsupported pointer size {pointer_size}")
    return byte_order + _POINTER_FORMATS[pointer_size]


@dataclass(frozen=True)
class ShiftMaskPair:
    """Two adjacent u32 variables whose values satisfy `is_shift_mask`."""

    shift_va: int
    mask_va: int
    shift: int

    @property
    def start(self) -> int:
        """Lowest address of the pair."""
        return min(self.shift_va, self.mask_va)

    @property
    def buckets(self) -> int:
        """Bucket count of the table this pair sizes."""
        return 1 << self.shift


@dataclass(frozen=True)
class Cluster:
    """Two shift/mask pairs and the table-pointer candidates around them."""

    pairs: tuple[ShiftMaskPair, ShiftMaskPair]
    tables: tuple[int, ...]

    def describe(self) -> str:
        """One-line report of the cluster for a refusal or provenance note."""
        pairs = ", ".join(f"(shift@{p.shift_va:#x}, mask@{p.mask_va:#x})" for p in self.pairs)
        tables = ", ".join(f"{t:#x}" for t in self.tables)
        return f"pairs {pairs}; table candidates {tables}"


# --------------------------------------------------------------------------
# Cluster scan
# --------------------------------------------------------------------------


def find_clusters(
    window: tuple[int, int],
    read_window_bytes: Callable[[int, int], bytes | None],
    is_table_pointer: Callable[[int], bool],
    pointer_size: int,
    byte_order: str,
) -> list[Cluster]:
    """Every distinct cluster in *window* (runtime VAs, end exclusive)."""
    fmt = pointer_format(byte_order, pointer_size)
    found: set[Cluster] = set()
    for anchors, base, buf in _chunks(window, read_window_bytes, pointer_size):
        pairs = sorted(set(_pair_hits(buf, base, byte_order)), key=lambda p: p.start)
        for first, second in _pair_couples(pairs):
            if first.start not in anchors:
                continue
            cluster = _cluster_at(first, second, buf, base, fmt, is_table_pointer)
            if cluster is not None:
                found.add(cluster)
    return sorted(found, key=lambda c: c.pairs[0].start)


def _chunks(
    window: tuple[int, int],
    read_window_bytes: Callable[[int, int], bytes | None],
    align: int,
) -> Iterator[tuple[range, int, bytes]]:
    """``(anchors, va, bytes)``: each chunk carries a `NEIGHBOURHOOD` margin on both sides.

    A cluster is only anchored on a first pair whose start lies in *anchors*,
    and the margins hold everything such a cluster can reach, so every cluster
    is built exactly once and never from a truncated neighbourhood.
    """
    start, end = window
    anchor = -(-start // align) * align
    while anchor < end:
        base = max(start, anchor - NEIGHBOURHOOD)
        buf = read_window_bytes(base, min(anchor + _CHUNK + NEIGHBOURHOOD, end) - base)
        if buf:
            yield range(anchor, anchor + _CHUNK), base, buf
        anchor += _CHUNK


def _pair_hits(buf: bytes, base: int, byte_order: str) -> Iterator[ShiftMaskPair]:
    """Every 4-aligned ``shift, mask`` or ``mask, shift`` word pair in *buf*.

    One alternation search over all 62 eight-byte encodings instead of 62
    `bytes.find` passes: the passes cost ~0.18 s per MiB on the zero-heavy
    pages kernel data is full of, the alternation about a tenth of that.
    Searching again from one byte past each hit keeps overlapping hits.
    """
    pattern = _pair_pattern(byte_order)
    fmt = byte_order + "II"
    match = pattern.search(buf)
    while match is not None:
        pos = match.start()
        if (base + pos) % _U32 == 0:
            yield from _pairs_at(base + pos, *struct.unpack_from(fmt, buf, pos))
        match = pattern.search(buf, pos + 1)


@functools.cache
def _pair_pattern(byte_order: str) -> re.Pattern[bytes]:
    """The alternation of every ``(shift, mask)`` encoding, in both word orders."""
    pairs = [(shift, (1 << shift) - 1) for shift in range(1, 32)]
    encodings = {struct.pack(byte_order + "II", *words)
                 for pair in pairs for words in (pair, pair[::-1])}
    return re.compile(b"|".join(re.escape(e) for e in sorted(encodings)), re.DOTALL)


def _pairs_at(va: int, first: int, second: int) -> Iterator[ShiftMaskPair]:
    """The pair readings of words *first*, *second* at *va*; ``1, 1`` reads both ways."""
    if is_shift_mask(first, second):
        yield ShiftMaskPair(va, va + _U32, first)
    if is_shift_mask(second, first):
        yield ShiftMaskPair(va + _U32, va, second)


def _pair_couples(
    pairs: list[ShiftMaskPair],
) -> Iterator[tuple[ShiftMaskPair, ShiftMaskPair]]:
    """Non-overlapping pairs (sorted by start) that fit one neighbourhood."""
    for i, first in enumerate(pairs):
        for second in pairs[i + 1:]:
            if second.start - first.start + _PAIR_BYTES > NEIGHBOURHOOD:
                break
            if second.start >= first.start + _PAIR_BYTES:
                yield first, second


def _cluster_at(
    first: ShiftMaskPair,
    second: ShiftMaskPair,
    buf: bytes,
    base: int,
    fmt: str,
    is_table_pointer: Callable[[int], bool],
) -> Cluster | None:
    """The cluster anchored on two pairs, or None with fewer than two table candidates."""
    step = struct.calcsize(fmt)
    lo = second.start + _PAIR_BYTES - NEIGHBOURHOOD
    hi = first.start + NEIGHBOURHOOD
    occupied = (range(first.start, first.start + _PAIR_BYTES),
                range(second.start, second.start + _PAIR_BYTES))
    tables = tuple(
        va for va in range(-(-lo // step) * step, hi - step + 1, step)
        if _is_free_word(va, step, occupied) and 0 <= va - base <= len(buf) - step
        and is_table_pointer(int(struct.unpack_from(fmt, buf, va - base)[0]))
    )
    return Cluster((first, second), tables) if len(tables) >= 2 else None


def _is_free_word(va: int, step: int, occupied: Iterable[range]) -> bool:
    """True when the word at *va* overlaps none of the pair byte ranges."""
    return not any(va < r.stop and r.start < va + step for r in occupied)


# --------------------------------------------------------------------------
# Bucket-content classifier
# --------------------------------------------------------------------------


class TableKind(Enum):
    """What a hash table's bucket chains turn out to hold."""

    MOUNT = "mount"
    MOUNTPOINT = "mountpoint"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class BucketLayout:
    """BTF offsets needed to recognise the two node types behind a bucket."""

    mnt_hash: int
    mnt_parent: int
    mnt_sb: int
    mp_hash: int
    m_dentry: int
    m_count: int


@dataclass(frozen=True)
class BucketReads:
    """The injected memory reads and pointer predicate the classifier uses.

    ``is_heap_pointer`` is the caller's ``is_table_pointer``: it accepts
    non-image kernel VAs (linear map, vmalloc), which is exactly where slab
    objects such as `struct mount` and `struct dentry` live.
    """

    read_ptr: Callable[[int], int | None]
    read_u32: Callable[[int], int | None]
    is_heap_pointer: Callable[[int], bool]
    pointer_size: int


def bucket_layout(btf_table: BTFTypeTable | None) -> BucketLayout | None:
    """Resolve every offset the classifier needs from BTF, or None."""
    if btf_table is None:
        return None
    wanted = (("mount", "mnt_hash"), ("mount", "mnt_parent"), ("mount", "mnt.mnt_sb"),
              ("mountpoint", "m_hash"), ("mountpoint", "m_dentry"),
              ("mountpoint", "m_count"))
    offsets = [btf_member_path_offset(btf_table, s, p) for s, p in wanted]
    resolved = [off for off in offsets if off is not None]
    return BucketLayout(*resolved) if len(resolved) == len(wanted) else None


def classify_table(
    table: int, buckets: int, layout: BucketLayout, reads: BucketReads,
) -> TableKind:
    """Decide what the first nodes of *table*'s non-empty buckets are.

    A node counts only if its ``pprev`` names the bucket it hangs off (the
    `hlist` invariant). It votes MOUNT or MOUNTPOINT only when exactly one of
    the two shapes holds; a table gets a kind with `MIN_VOTES` such votes and
    none for the other kind.
    """
    votes = [_node_kind(node, layout, reads) for node in _first_nodes(table, buckets, reads)]
    mounts = votes.count(TableKind.MOUNT)
    mountpoints = votes.count(TableKind.MOUNTPOINT)
    if mounts >= MIN_VOTES and not mountpoints:
        return TableKind.MOUNT
    if mountpoints >= MIN_VOTES and not mounts:
        return TableKind.MOUNTPOINT
    return TableKind.UNKNOWN


def _first_nodes(table: int, buckets: int, reads: BucketReads) -> Iterator[int]:
    """First nodes of up to `MAX_NODES` non-empty buckets whose ``pprev`` checks out."""
    found = 0
    for index in range(min(buckets, MAX_BUCKETS)):
        bucket = table + index * reads.pointer_size
        first = reads.read_ptr(bucket)
        if first is None:
            return
        if first and reads.read_ptr(first + reads.pointer_size) == bucket:
            yield first
            found += 1
            if found >= MAX_NODES:
                return


def _node_kind(node: int, layout: BucketLayout, reads: BucketReads) -> TableKind:
    """MOUNT or MOUNTPOINT when exactly one container shape holds at *node*."""
    is_mount = _looks_like_mount(node - layout.mnt_hash, layout, reads)
    is_mountpoint = _looks_like_mountpoint(node - layout.mp_hash, layout, reads)
    if is_mount == is_mountpoint:
        return TableKind.UNKNOWN
    return TableKind.MOUNT if is_mount else TableKind.MOUNTPOINT


def _looks_like_mount(base: int, layout: BucketLayout, reads: BucketReads) -> bool:
    """`mount.mnt_parent` and `mount.mnt.mnt_sb` are both heap pointers."""
    return all(_heap_word(base + off, reads) for off in (layout.mnt_parent, layout.mnt_sb))


def _looks_like_mountpoint(base: int, layout: BucketLayout, reads: BucketReads) -> bool:
    """`mountpoint.m_dentry` is a heap pointer and `m_count` a small positive count."""
    count = reads.read_u32(base + layout.m_count)
    return (_heap_word(base + layout.m_dentry, reads)
            and count is not None and 1 <= count <= MAX_M_COUNT)


def _heap_word(va: int, reads: BucketReads) -> bool:
    """True when the pointer stored at *va* passes the heap predicate."""
    value = reads.read_ptr(va)
    return value is not None and reads.is_heap_pointer(value)
