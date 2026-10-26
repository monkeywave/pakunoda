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

import bisect
import functools
import re
import struct
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offset
from pakunoda.recovery._reads import hex_list

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping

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
        tables = hex_list(self.tables)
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
    encodings = {
        struct.pack(byte_order + "II", *words) for pair in pairs for words in (pair, pair[::-1])
    }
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
        for second in pairs[i + 1 :]:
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
    lo = second.start + _PAIR_BYTES - NEIGHBOURHOOD
    hi = first.start + NEIGHBOURHOOD
    occupied = (
        range(first.start, first.start + _PAIR_BYTES),
        range(second.start, second.start + _PAIR_BYTES),
    )
    tables = tuple(
        va for va, value in _free_words(lo, hi, occupied, buf, base, fmt) if is_table_pointer(value)
    )
    return Cluster((first, second), tables) if len(tables) >= 2 else None


def _free_words(
    lo: int,
    hi: int,
    occupied: Iterable[range],
    buf: bytes,
    base: int,
    fmt: str,
) -> Iterator[tuple[int, int]]:
    """``(VA, value)`` of every pointer-aligned word in ``[lo, hi)`` that *buf* holds
    whole and that overlaps none of the *occupied* byte ranges, in address order."""
    step = struct.calcsize(fmt)
    for va in range(-(-lo // step) * step, hi - step + 1, step):
        if _is_free_word(va, step, occupied) and 0 <= va - base <= len(buf) - step:
            yield va, int(struct.unpack_from(fmt, buf, va - base)[0])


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
    wanted = (
        ("mount", "mnt_hash"),
        ("mount", "mnt_parent"),
        ("mount", "mnt.mnt_sb"),
        ("mountpoint", "m_hash"),
        ("mountpoint", "m_dentry"),
        ("mountpoint", "m_count"),
    )
    offsets = [btf_member_path_offset(btf_table, s, p) for s, p in wanted]
    resolved = [off for off in offsets if off is not None]
    return BucketLayout(*resolved) if len(resolved) == len(wanted) else None


def classify_table(
    table: int,
    buckets: int,
    layout: BucketLayout,
    reads: BucketReads,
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
    return (
        _heap_word(base + layout.m_dentry, reads)
        and count is not None
        and 1 <= count <= MAX_M_COUNT
    )


def _heap_word(va: int, reads: BucketReads) -> bool:
    """True when the pointer stored at *va* passes the heap predicate."""
    value = reads.read_ptr(va)
    return value is not None and reads.is_heap_pointer(value)


# --------------------------------------------------------------------------
# Membership witness
# --------------------------------------------------------------------------
#
# When several clusters survive (or none does in the init_task window), the
# bucket classifier above is never consulted: it needs exactly one cluster.
# The membership witness decides instead, from the other end. Every hashed
# `struct mount` and `struct mountpoint` hangs in exactly one bucket, and an
# hlist chain names that bucket structurally: a node's ``pprev`` points at the
# previous node's ``next`` field or, for the first node, at the bucket itself.
# So walking ``pprev`` back from every hashed node lands on bucket addresses,
# and the right variable is the one whose table spans them (the forward
# direction). Where the mounts were enumerated from every namespace, the
# table must also hold *nothing else*: every non-NULL slot is the first node
# of a walked chain (the reverse direction). No hash function is emulated, so
# no per-version hash-mixing constant is guessed.

#: Percentage of hashed nodes whose bucket a table must contain, and the floor.
MIN_COVERAGE_PERCENT = 90
MIN_COVERED_NODES = 3

#: Most slots the reverse check reads whole (8 MiB of 8-byte buckets); a
#: candidate claiming more is refused rather than read.
MAX_REVERSE_SLOTS = 1 << 20


@dataclass(frozen=True)
class HashedNodes:
    """``hlist_node`` VAs of the hashed mounts and mountpoints, and their offsets.

    *pprev_off* and *next_off* are `struct hlist_node`'s members from BTF.
    *source* says how the mounts were enumerated, for the provenance note.
    *all_namespaces* is True when that enumeration sees every mount of every
    namespace (the ``super_blocks`` walk), the precondition of the reverse check.
    """

    mounts: tuple[int, ...]
    mountpoints: tuple[int, ...]
    next_off: int
    pprev_off: int
    source: str
    all_namespaces: bool = False


@dataclass(frozen=True)
class MembershipReads:
    """The witness's reads: one pointer (masked), and a raw run of bytes, by runtime VA.

    *mask_pointer* is `ArchDefinition.mask_pointer`, applied to the raw slot
    words the reverse check reads in bulk, as *read_ptr* already applies it.
    """

    read_ptr: Callable[[int], int | None]
    read_bytes: Callable[[int, int], bytes | None]
    mask_pointer: Callable[[int], int]
    pointer_size: int
    byte_order: str


@dataclass(frozen=True)
class KindVerdict:
    """Which variable's table holds one kind's buckets, or why none does.

    *variable* is set exactly when one variable qualified. *qualified* counts
    the distinct variables that did; *best* is the highest coverage any
    candidate reached, out of *total* hashed nodes; *reverse_refused* counts
    the candidates that reached the coverage but held a slot no walked chain
    starts at.
    """

    variable: int | None
    qualified: int
    best: int
    total: int
    reverse_refused: int = 0

    def describe(self, kind: str) -> str:
        """One clause for the provenance or refusal note."""
        refused = (
            f", {self.reverse_refused} candidate(s) failed the reverse check"
            if self.reverse_refused
            else ""
        )
        return (
            f"{kind}: {self.qualified} variable(s) qualify, best covers "
            f"{self.best}/{self.total} hashed nodes{refused}"
        )


@dataclass(frozen=True)
class MembershipVerdict:
    """The two kinds' verdicts and the cluster holding the accepted variables."""

    mount: KindVerdict
    mountpoint: KindVerdict
    cluster: Cluster | None

    def named(self) -> dict[TableKind, int]:
        """Variable VA per accepted kind; empty when both picked one variable."""
        found = {
            kind: verdict.variable
            for kind, verdict in (
                (TableKind.MOUNT, self.mount),
                (TableKind.MOUNTPOINT, self.mountpoint),
            )
            if verdict.variable is not None
        }
        return {} if len(set(found.values())) < len(found) else found

    def describe(self) -> str:
        """Both kinds' counts in one clause."""
        return f"{self.mount.describe('mount')}; {self.mountpoint.describe('mountpoint')}"


@dataclass(frozen=True)
class KindChains:
    """One kind's hashed nodes resolved: each node's bucket, and each bucket's first node."""

    buckets: tuple[int | None, ...]
    heads: Mapping[int, int]


def chain_head(
    node: int,
    members: frozenset[int],
    read_ptr: Callable[[int], int | None],
    nodes: HashedNodes,
) -> tuple[int, int] | None:
    """``(bucket, first node)`` of the hlist chain *node* hangs on, or None.

    Walks ``pprev`` back while it names the ``next`` field of another member
    of the walked set, at most `MAX_NODES` hops. The address it then lands on
    must hold the chain's first node (``*pprev == node``), the hlist invariant
    either a bucket or an unwalked node satisfies; an unwalked node is simply
    covered by no table.
    """
    current = node
    for _ in range(MAX_NODES):
        pprev = read_ptr(current + nodes.pprev_off)
        if not pprev:
            return None
        previous = pprev - nodes.next_off
        if previous in members and previous != current:
            current = previous
            continue
        return (pprev, current) if read_ptr(pprev) == current else None
    return None


def kind_chains(
    hashed: tuple[int, ...],
    read_ptr: Callable[[int], int | None],
    nodes: HashedNodes,
) -> KindChains:
    """`chain_head` of every node in *hashed*, walked once."""
    members = frozenset(hashed)
    heads = [chain_head(node, members, read_ptr, nodes) for node in hashed]
    return KindChains(
        tuple(None if head is None else head[0] for head in heads),
        dict(head for head in heads if head is not None),
    )


def bucket_in_table(bucket: int, table: int, mask: int, pointer_size: int) -> bool:
    """True when *bucket* is one of the ``mask + 1`` slots of the table at *table*."""
    offset = bucket - table
    return 0 <= offset < pointer_size * (mask + 1) and offset % pointer_size == 0


def decide_membership(
    groups: Iterable[LooseGroup],
    nodes: HashedNodes,
    reads: MembershipReads,
) -> MembershipVerdict:
    """Test every group's (variable, table, mask) triples against both kinds.

    The table pointer is the one the scan read (the same memory ``read_ptr``
    reads). The accepted variables must share one group, and that group's
    neighbourhood must hold a second pair, as the two families' always do;
    otherwise the verdict carries no cluster and so names nothing. The reverse
    check runs only when *nodes* saw every namespace.
    """
    groups = tuple(groups)
    candidates = sorted(
        {
            (variable, table, group.pair.buckets - 1)
            for group in groups
            for variable, table in group.tables
        }
    )
    bases = sorted({table for _, table, _ in candidates})
    mount, mountpoint = (
        _decide_kind(
            kind_chains(hashed, reads.read_ptr, nodes),
            candidates,
            bases,
            reads,
            strict=nodes.all_namespaces,
        )
        for hashed in (nodes.mounts, nodes.mountpoints)
    )
    return MembershipVerdict(mount, mountpoint, _loose_cluster(groups, _chosen(mount, mountpoint)))


def _chosen(*verdicts: KindVerdict) -> set[int]:
    """The variables the verdicts accepted."""
    return {v.variable for v in verdicts if v.variable is not None}


def _decide_kind(
    chains: KindChains,
    candidates: list[tuple[int, int, int]],
    bases: list[int],
    reads: MembershipReads,
    *,
    strict: bool,
) -> KindVerdict:
    """The one variable whose table covers `_required` of the buckets (and, if
    *strict*, holds nothing but walked chains)."""
    required = _required(len(chains.buckets))
    by_base = _by_nearest_base(chains.buckets, bases)
    # A table that is no bucket's nearest base covers nothing; skipping it
    # changes neither *qualified* nor *best*, and keeps loose scans cheap.
    coverage = [
        (candidate, _covered(by_base[candidate[1]], *candidate[1:], reads.pointer_size))
        for candidate in candidates
        if candidate[1] in by_base
    ]
    reaching = [candidate for candidate, covered in coverage if covered >= required]
    passing = [
        candidate
        for candidate in reaching
        if not strict or _reverse_holds(*candidate[1:], chains.heads, reads)
    ]
    qualified = sorted({variable for variable, _, _ in passing})
    best = max((covered for _, covered in coverage), default=0)
    return KindVerdict(
        qualified[0] if len(qualified) == 1 else None,
        len(qualified),
        best,
        len(chains.buckets),
        len(reaching) - len(passing),
    )


def _required(total: int) -> int:
    """Covered nodes needed out of *total*: `MIN_COVERAGE_PERCENT`, rounded up, and the floor."""
    return max(MIN_COVERED_NODES, -(-total * MIN_COVERAGE_PERCENT // 100))


def _by_nearest_base(buckets: Iterable[int | None], bases: list[int]) -> dict[int, list[int]]:
    """*buckets* grouped under the highest candidate base at or below each.

    Real hash tables never nest, so a bucket counts only for its nearest
    base: a decoy table with an oversized borrowed mask cannot claim buckets
    that lie past another candidate's base.
    """
    grouped: dict[int, list[int]] = {}
    for bucket in buckets:
        base = None if bucket is None else _nearest_base(bucket, bases)
        if bucket is not None and base is not None:
            grouped.setdefault(base, []).append(bucket)
    return grouped


def _covered(buckets: list[int], table: int, mask: int, pointer_size: int) -> int:
    """How many of *buckets* (already grouped under *table*) lie in its ``mask + 1`` slots."""
    return sum(1 for bucket in buckets if bucket_in_table(bucket, table, mask, pointer_size))


def _nearest_base(bucket: int, bases: list[int]) -> int | None:
    """The highest of the sorted *bases* at or below *bucket*."""
    index = bisect.bisect_right(bases, bucket)
    return bases[index - 1] if index else None


def _reverse_holds(
    table: int,
    mask: int,
    heads: Mapping[int, int],
    reads: MembershipReads,
) -> bool:
    """Whether every non-NULL slot of the table is the first node of a walked chain.

    The whole table is read at once; one larger than `MAX_REVERSE_SLOTS`, or
    unreadable, fails. A slot passes only when its own address is a bucket
    some walked node's ``pprev`` chain ended on and it holds that chain's
    first node -- so a decoy that borrowed a mask large enough to span the
    real buckets still fails on its own, foreign, chains.
    """
    slots = mask + 1
    size = slots * reads.pointer_size
    raw = None if slots > MAX_REVERSE_SLOTS else reads.read_bytes(table, size)
    if raw is None or len(raw) != size:
        return False
    words = struct.unpack_from(
        f"{reads.byte_order}{slots}{_POINTER_FORMATS[reads.pointer_size]}", raw
    )
    return all(
        heads.get(table + index * reads.pointer_size) == reads.mask_pointer(word)
        for index, word in enumerate(words)
        if word
    )


# --------------------------------------------------------------------------
# Candidates: shift/mask pairs, adjacent or not
# --------------------------------------------------------------------------
#
# `find_clusters` only sees a pair whose two words are adjacent. arm64 6.8
# interleaves them instead -- ``mp_hash_shift, mountpoint_hashtable,
# mp_hash_mask, ..., m_hash_shift, mount_hashtable, m_hash_mask`` -- so its
# windows hold no cluster at all. The membership witness does not need the
# cluster shape, only (variable, table, mask) triples, so this generator
# relaxes adjacency to one `NEIGHBOURHOOD`. Every adjacent cluster's triples
# are among its triples too (both pairs and every table word of a cluster
# share one neighbourhood with each pair), and an extra candidate can only
# make the verdict stricter. It never names a table by layout.

_SHIFT_OF_MASK: dict[int, int] = {(1 << shift) - 1: shift for shift in range(1, 32)}


def hash_shift_floor(page_size: int | None, pointer_size: int) -> int:
    """The smallest shift an auto-sized ``alloc_large_system_hash`` table has.

    With no explicit entry count the kernel rounds the table up to at least
    one page of buckets (``numentries = PAGE_SIZE / bucketsize``), and a
    mount-hash bucket is one ``hlist_head`` -- one pointer -- so the shift is
    at least ``log2(page_size / pointer_size)``: 9 for 4 KiB pages and 8-byte
    pointers. Caveat: ``mhash_entries=`` / ``mphash_entries=`` on the command
    line set the count directly and skip that rounding, so a booted-small
    table can lie below the floor and is then not found. 1 (no floor) when
    *page_size* is unknown.
    """
    if page_size is None or page_size < 2 * pointer_size:
        return 1
    return (page_size // pointer_size).bit_length() - 1


@dataclass(frozen=True)
class LooseGroup:
    """One shift/mask pair, adjacent or not, and the table words around it.

    *tables* holds ``(variable VA, stored table pointer)``: every free
    pointer-aligned word whose value passes ``is_table_pointer`` and that fits
    one `NEIGHBOURHOOD` together with both words of the pair.
    """

    pair: ShiftMaskPair
    tables: tuple[tuple[int, int], ...]

    @property
    def variables(self) -> frozenset[int]:
        """The table variables' VAs."""
        return frozenset(variable for variable, _ in self.tables)


def find_loose_groups(
    window: tuple[int, int],
    read_window_bytes: Callable[[int, int], bytes | None],
    is_table_pointer: Callable[[int], bool],
    pointer_size: int,
    byte_order: str,
    *,
    min_shift: int = 1,
) -> list[LooseGroup]:
    """Every loose group in *window* (runtime VAs) whose shift is at least *min_shift*."""
    fmt = pointer_format(byte_order, pointer_size)
    verdicts: dict[int, bool] = {}

    def table_pointer(value: int) -> bool:
        if value not in verdicts:
            verdicts[value] = value != 0 and is_table_pointer(value)
        return verdicts[value]

    found: set[LooseGroup] = set()
    for anchors, base, buf in _chunks(window, read_window_bytes, pointer_size):
        for pair in _loose_pairs(buf, base, byte_order, min_shift):
            if pair.start in anchors:
                tables = _loose_tables(pair, buf, base, fmt, table_pointer)
                if tables:
                    found.add(LooseGroup(pair, tables))
    return sorted(found, key=lambda g: (g.pair.start, g.pair.shift_va))


def _loose_pairs(
    buf: bytes,
    base: int,
    byte_order: str,
    min_shift: int = 1,
) -> Iterator[ShiftMaskPair]:
    """Every 4-aligned (shift, mask) word pair in *buf* that fits one neighbourhood.

    Mask-first: one alternation search for the mask words (as `_pair_hits`
    searches pairs), keeping VA-aligned hits; then the shift word is sought
    with `bytes.find` only in the neighbourhood around each mask.
    """
    pattern = _mask_pattern(byte_order, min_shift)
    match = pattern.search(buf)
    while match is not None:
        pos = match.start()
        if (base + pos) % _U32 == 0:
            (mask,) = struct.unpack_from(byte_order + "I", buf, pos)
            yield from _shifts_near(buf, base, pos, _SHIFT_OF_MASK[mask], byte_order)
        match = pattern.search(buf, pos + 1)


@functools.cache
def _mask_pattern(byte_order: str, min_shift: int) -> re.Pattern[bytes]:
    """The alternation of every mask word ``(1 << shift) - 1`` for shifts from *min_shift*."""
    encodings = {
        struct.pack(byte_order + "I", (1 << shift) - 1) for shift in range(max(1, min_shift), 32)
    }
    return re.compile(b"|".join(re.escape(e) for e in sorted(encodings)), re.DOTALL)


def _shifts_near(
    buf: bytes,
    base: int,
    mask_pos: int,
    shift: int,
    byte_order: str,
) -> Iterator[ShiftMaskPair]:
    """The pairs the mask word at *mask_pos* forms with aligned *shift* words near it."""
    word = struct.pack(byte_order + "I", shift)
    reach = NEIGHBOURHOOD - _U32
    end = min(len(buf), mask_pos + reach + _U32)
    hit = buf.find(word, max(0, mask_pos - reach), end)
    while hit != -1:
        if hit != mask_pos and (base + hit) % _U32 == 0:
            yield ShiftMaskPair(base + hit, base + mask_pos, shift)
        hit = buf.find(word, hit + 1, end)


def _loose_tables(
    pair: ShiftMaskPair,
    buf: bytes,
    base: int,
    fmt: str,
    table_pointer: Callable[[int], bool],
) -> tuple[tuple[int, int], ...]:
    """``(VA, value)`` of every free table word sharing one neighbourhood with *pair*."""
    low, high = pair.start, max(pair.shift_va, pair.mask_va) + _U32
    occupied = (
        range(pair.shift_va, pair.shift_va + _U32),
        range(pair.mask_va, pair.mask_va + _U32),
    )
    return tuple(
        (va, value)
        for va, value in _free_words(
            high - NEIGHBOURHOOD, low + NEIGHBOURHOOD, occupied, buf, base, fmt
        )
        if table_pointer(value)
    )


def _loose_cluster(groups: tuple[LooseGroup, ...], chosen: set[int]) -> Cluster | None:
    """The two pairs nearest the *chosen* variables among the groups holding all of them."""
    if not chosen:
        return None
    holding = [g for g in groups if chosen <= g.variables]
    pairs = sorted(
        {g.pair for g in holding}, key=lambda p: (abs(p.start - min(chosen)), p.start, p.shift_va)
    )
    distinct: list[ShiftMaskPair] = []
    for pair in pairs:
        if not any({pair.shift_va, pair.mask_va} & {q.shift_va, q.mask_va} for q in distinct):
            distinct.append(pair)
    if len(distinct) < 2:
        return None
    first, second = sorted(distinct[:2], key=lambda p: p.start)
    tables = sorted(set().union(*(g.variables for g in holding if g.pair in (first, second))))
    return Cluster((first, second), tuple(tables))
