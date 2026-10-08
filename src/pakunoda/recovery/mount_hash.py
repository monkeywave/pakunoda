"""Recover the mount and mountpoint hash tables of fs/namespace.c.

Since v3.13 fs/namespace.c holds::

    static unsigned int m_hash_mask, m_hash_shift, mp_hash_mask, mp_hash_shift;
    static struct hlist_head *mount_hashtable, *mountpoint_hashtable;

(``__read_mostly`` through 6.6, ``__ro_after_init`` from 6.7, so the section
they land in moves). All six are static, so with ``CONFIG_KALLSYMS_ALL=n``
none has a symbol. ``alloc_large_system_hash(..., &m_hash_shift,
&m_hash_mask, ...)`` fills each pair so that ``mask == (1 << shift) - 1``.
Older kernels had a fixed-size ``list_head`` table and no such variables;
both routes below find nothing there and refuse.

Two independent routes, each of which only *nominates*:

* **xref** -- decode `__lookup_mnt` (``m_*``) and `lookup_mountpoint`, or the
  `get_mountpoint` it is inlined into (``mp_*``). Among the 4-byte loads,
  shift and mask are told apart by *value* (exactly one ordered pair must
  satisfy the invariant), never by instruction order; the table is the single
  pointer-width load whose value passes ``is_table_pointer``.
* **scan** -- `mount_hash_scan`: a value-driven cluster search over a window,
  named only through a bucket-content classifier.

A family (table, shift, mask) is published only whole. When both routes ran
and contradict each other, nothing is published.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataReference, DataRefKind
from pakunoda.recovery.mount_hash_scan import (
    BucketLayout,
    BucketReads,
    Cluster,
    TableKind,
    bucket_layout,
    classify_table,
    find_clusters,
    is_shift_mask,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

MOUNT_HASHTABLE = "mount_hashtable"
MOUNTPOINT_HASHTABLE = "mountpoint_hashtable"

#: Functions whose bodies touch each family, in order of preference.
#: `__lookup_mnt` is exported-in-practice (non-static) and so survives as a
#: call target; `lookup_mountpoint` is static and may be inlined into
#: `get_mountpoint`, whose body then carries the same three loads.
M_HASH_FUNCTIONS: tuple[str, ...] = ("__lookup_mnt",)
MP_HASH_FUNCTIONS: tuple[str, ...] = ("lookup_mountpoint", "get_mountpoint")

#: Notes key for the scan route's cluster report.
SCAN_NOTE = "mount_hash.scan"

MOUNT_HASH_CONFLICT = (
    "withheld: the xref and scan routes disagree on the mount hash variables ({})"
)


@dataclass(frozen=True)
class _Family:
    """One table and the (shift, mask) pair that sizes it."""

    table: str
    shift: str
    mask: str
    functions: tuple[str, ...]


_M = _Family(MOUNT_HASHTABLE, "m_hash_shift", "m_hash_mask", M_HASH_FUNCTIONS)
_MP = _Family(MOUNTPOINT_HASHTABLE, "mp_hash_shift", "mp_hash_mask", MP_HASH_FUNCTIONS)
_FAMILIES = (_M, _MP)
ALL_NAMES: tuple[str, ...] = tuple(n for f in _FAMILIES for n in (f.table, f.shift, f.mask))


@dataclass(frozen=True)
class _Reads:
    """Injected memory reads and the table-pointer predicate."""

    read_ptr: Callable[[int], int | None]
    read_u32: Callable[[int], int | None]
    is_table_pointer: Callable[[int], bool]
    pointer_size: int


@dataclass(frozen=True)
class _Found:
    """Runtime VAs of a family's three variables and where they came from."""

    table: int
    shift: int
    mask: int
    source: str


@dataclass(frozen=True)
class _ScanResult:
    """The unique cluster (or None) and the table names the classifier gave it."""

    cluster: Cluster | None
    named: dict[str, int]
    note: str


def recover_mount_hashtables(
    *,
    btf_table: BTFTypeTable | None,
    read_function: Callable[[str], tuple[bytes, int] | None] | None,
    decode: Callable[[bytes, int], DecodedFunction] | None,
    read_ptr_at_va: Callable[[int], int | None],
    read_u32_at_va: Callable[[int], int | None],
    is_table_pointer: Callable[[int], bool],
    scan_window: tuple[int, int] | None,
    read_window_bytes: Callable[[int, int], bytes | None],
    pointer_size: int,
    byte_order: str,
) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``(name -> runtime VA, name -> provenance or refusal)``.

    ``read_function(name)`` gives a text symbol's body and runtime VA;
    ``decode`` is ``ArchDefinition.decode_data_references``. Either None
    disables the xref route; a None *scan_window* disables the scan route.
    ``is_table_pointer`` must accept non-image kernel VAs (linear map,
    vmalloc) -- the caller builds it from the live windows, never from an
    address prefix (LA57 moves the direct map). *byte_order* is a `struct`
    prefix (``"<"``/``">"``). The notes dict holds an entry for every one of
    the six names, plus `SCAN_NOTE` when the scan route reported a cluster.
    """
    reads = _Reads(read_ptr_at_va, read_u32_at_va, is_table_pointer, pointer_size)
    xref, notes = _xref_route(read_function, decode, reads)
    scan = _scan_route(btf_table, scan_window, read_window_bytes, reads, byte_order)
    if scan is not None:
        notes[SCAN_NOTE] = scan.note
    conflict = _conflict(xref, scan)
    if conflict:
        refused = dict.fromkeys(ALL_NAMES, MOUNT_HASH_CONFLICT.format(conflict))
        if scan is not None:
            refused[SCAN_NOTE] = scan.note
        return {}, refused
    return _publish(xref, scan, notes)


# --------------------------------------------------------------------------
# xref route
# --------------------------------------------------------------------------


def _xref_route(
    read_function: Callable[[str], tuple[bytes, int] | None] | None,
    decode: Callable[[bytes, int], DecodedFunction] | None,
    reads: _Reads,
) -> tuple[dict[str, _Found], dict[str, str]]:
    """Per-family xref results keyed by table name, and a note per variable."""
    found: dict[str, _Found] = {}
    notes: dict[str, str] = {}
    for family in _FAMILIES:
        if read_function is None or decode is None:
            hit, reason = None, "xref route unavailable (no text reader or decoder)"
        else:
            hit, reason = _xref_family(family, read_function, decode, reads)
        if hit is not None:
            found[family.table] = hit
        notes.update(dict.fromkeys((family.table, family.shift, family.mask), reason))
    if len(found) == 2 and _shares_address(*found.values()):
        return {}, dict.fromkeys(ALL_NAMES, "withheld: both xref families name a shared address")
    return found, notes


def _xref_family(
    family: _Family,
    read_function: Callable[[str], tuple[bytes, int] | None],
    decode: Callable[[bytes, int], DecodedFunction],
    reads: _Reads,
) -> tuple[_Found | None, str]:
    """The first of *family*'s functions whose loads pass every invariant."""
    reasons: list[str] = []
    for name in family.functions:
        fetched = read_function(name)
        if fetched is None:
            reasons.append(f"{name}: no text symbol")
            continue
        found, why = _classify_refs(decode(*fetched).refs, reads, f"xref:{name}")
        if found is not None:
            return found, found.source
        reasons.append(f"{name}: {why}")
    return None, "not recovered by xref: " + "; ".join(reasons)


def _classify_refs(
    refs: Sequence[DataReference], reads: _Reads, source: str,
) -> tuple[_Found | None, str]:
    """Decide shift/mask by value and the table by predicate, or say why not."""
    loads = [r for r in refs if r.kind is DataRefKind.LOAD]
    pairs = _shift_mask_pairs(sorted({r.target for r in loads if r.width == 4}), reads)
    if len(pairs) != 1:
        return None, f"{len(pairs)} 4-byte load pairs satisfy mask == (1 << shift) - 1"
    used = set(pairs[0])
    tables = [t for t in sorted({r.target for r in loads if r.width == reads.pointer_size})
              if t not in used and _holds_table_pointer(t, reads)]
    if len(tables) != 1:
        return None, f"{len(tables)} pointer-width loads hold a table pointer"
    return _Found(tables[0], pairs[0][0], pairs[0][1], source), ""


def _shift_mask_pairs(targets: list[int], reads: _Reads) -> list[tuple[int, int]]:
    """Every ordered ``(shift_va, mask_va)`` whose values satisfy the invariant."""
    values = {t: reads.read_u32(t) for t in targets}
    return [(s, m) for s in targets for m in targets
            if s != m and _pair_values_ok(values[s], values[m])]


def _pair_values_ok(shift: int | None, mask: int | None) -> bool:
    """`is_shift_mask` over values that may be unreadable."""
    return shift is not None and mask is not None and is_shift_mask(shift, mask)


def _holds_table_pointer(va: int, reads: _Reads) -> bool:
    """True when the pointer stored at *va* passes the table predicate."""
    value = reads.read_ptr(va)
    return value is not None and value != 0 and reads.is_table_pointer(value)


def _shares_address(a: _Found, b: _Found) -> bool:
    """True when two families name any common variable address."""
    return bool({a.table, a.shift, a.mask} & {b.table, b.shift, b.mask})


# --------------------------------------------------------------------------
# scan route
# --------------------------------------------------------------------------


def _scan_route(
    btf_table: BTFTypeTable | None,
    scan_window: tuple[int, int] | None,
    read_window_bytes: Callable[[int, int], bytes | None],
    reads: _Reads,
    byte_order: str,
) -> _ScanResult | None:
    """The unique cluster in the window, named where the classifier allows."""
    if scan_window is None:
        return None
    clusters = find_clusters(scan_window, read_window_bytes, reads.is_table_pointer,
                             reads.pointer_size, byte_order)
    if len(clusters) != 1:
        listed = "; ".join(c.describe() for c in clusters[:4])
        return _ScanResult(None, {}, f"{len(clusters)} clusters in the window {listed}".rstrip())
    cluster = clusters[0]
    named, why = _name_tables(cluster, btf_table, reads)
    return _ScanResult(cluster, named, f"cluster: {cluster.describe()}; {why}")


def _name_tables(
    cluster: Cluster, btf_table: BTFTypeTable | None, reads: _Reads,
) -> tuple[dict[str, int], str]:
    """Name the two tables when the bucket classifier is conclusive."""
    layout = bucket_layout(btf_table)
    if layout is None:
        return {}, "names withheld: BTF lacks struct mount/mountpoint members"
    bucket_reads = BucketReads(reads.read_ptr, reads.read_u32, reads.is_table_pointer,
                               reads.pointer_size)
    buckets = min(p.buckets for p in cluster.pairs)
    kinds = {slot: _classify_slot(slot, buckets, layout, bucket_reads)
             for slot in cluster.tables}
    mounts = [t for t, k in kinds.items() if k is TableKind.MOUNT]
    mountpoints = [t for t, k in kinds.items() if k is TableKind.MOUNTPOINT]
    if len(mounts) != 1 or len(mountpoints) != 1:
        return {}, (f"names withheld: classifier found {len(mounts)} mount and "
                    f"{len(mountpoints)} mountpoint tables")
    return ({MOUNT_HASHTABLE: mounts[0], MOUNTPOINT_HASHTABLE: mountpoints[0]},
            "tables named by bucket contents")


def _classify_slot(
    slot: int, buckets: int, layout: BucketLayout, reads: BucketReads,
) -> TableKind:
    """Classify the table whose pointer is stored at the variable *slot*."""
    table = reads.read_ptr(slot)
    return TableKind.UNKNOWN if not table else classify_table(table, buckets, layout, reads)


# --------------------------------------------------------------------------
# reconcile
# --------------------------------------------------------------------------


def _conflict(xref: dict[str, _Found], scan: _ScanResult | None) -> str:
    """Why the two routes contradict each other, or "" when they do not."""
    if scan is None or scan.cluster is None:
        return ""
    pair_vas = {va for p in scan.cluster.pairs for va in (p.shift_va, p.mask_va)}
    for name, found in xref.items():
        named = scan.named.get(name)
        if named is not None and named != found.table:
            return f"{name}: xref {found.table:#x} vs scan {named:#x}"
        if found.table not in scan.cluster.tables or not {found.shift, found.mask} <= pair_vas:
            return f"{name}: xref addresses lie outside the scan cluster"
    return ""


def _publish(
    xref: dict[str, _Found], scan: _ScanResult | None, notes: dict[str, str],
) -> tuple[dict[str, int], dict[str, str]]:
    """Merge the agreeing routes: whole xref families, then scan-named tables."""
    result: dict[str, int] = {}
    for family in _FAMILIES:
        found = xref.get(family.table)
        if found is not None:
            result.update({family.table: found.table, family.shift: found.shift,
                           family.mask: found.mask})
    for name, va in (scan.named if scan else {}).items():
        if name not in result:
            result[name] = va
            notes[name] = "scan: unique cluster, table named by bucket contents"
        else:
            notes[name] += "; corroborated by scan"
    logger.debug("mount hash variables: %s", {k: hex(v) for k, v in result.items()})
    return result, notes
