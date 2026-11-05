"""Recover the mount and mountpoint hash tables of fs/namespace.c.

Since v3.14 fs/namespace.c holds::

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
  When no family function answers that way, and only then, the same bodies
  are swept whole (`ArchDefinition.sweep_data_references`): Clang on AArch64
  ends `get_mountpoint`'s prefix at an unconditional ``b`` the default decoder
  takes for a tail call. A sweep sees more loads, `kmalloc_caches` among
  them, so a swept table must also *be* one: a closed ``hlist_head`` array
  whose chains hold the family's own node type (`_is_family_table`).
* **scan** -- `mount_hash_scan`: a value-driven cluster search over a window,
  named only through a bucket-content classifier.
* **membership** -- only when the xref route had no function to decode at all
  (every family function lacks a text symbol) and the scan did not find
  exactly one cluster: the hashed mounts' own ``pprev`` chains name their
  buckets, and the one variable whose table spans them -- and, when every
  namespace's mounts were walked, holds nothing else -- is the table
  (`mount_hash_scan.decide_membership`). Its candidates come from one
  generator, `mount_hash_scan.find_loose_groups` (shift/mask pairs adjacent or
  not, so the interleaved layout arm64 6.8 links too), run once over the union
  of the init_task window and the window past the measured kernel text. This
  is what a CONFIG_KALLSYMS=n image has, and nothing else ever reaches it.

A family (table, shift, mask) is published only whole. When both routes ran
and contradict each other, nothing is published.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataReference, DataRefKind
from pakunoda.recovery.fingerprints import TABLE_SEARCH_SPAN
from pakunoda.recovery.mount_hash_scan import (
    MAX_BUCKETS,
    BucketLayout,
    BucketReads,
    Cluster,
    HashedNodes,
    LooseGroup,
    MembershipReads,
    MembershipVerdict,
    TableKind,
    bucket_layout,
    classify_table,
    decide_membership,
    find_clusters,
    find_loose_groups,
    hash_shift_floor,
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

#: Per-name provenance of a table the scan route named (`_publish`).
SCAN_LABEL = "scan: unique cluster, table named by bucket contents"

#: Per-name provenance of a table the membership witness named.
MEMBERSHIP_LABEL = (
    "scan: membership witness, table named by the buckets its hashed nodes' chains hang off"
)

MOUNT_HASH_CONFLICT = "withheld: the xref and scan routes disagree on the mount hash variables ({})"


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
    """The unique cluster (or None), the table names given to it, and how.

    *label* is the per-name provenance `_publish` records for each named table.
    """

    cluster: Cluster | None
    named: dict[str, int]
    note: str
    label: str = SCAN_LABEL


def _unmasked(value: int) -> int:
    """`ArchDefinition.mask_pointer`'s default: the value unchanged."""
    return value


@dataclass(frozen=True)
class MembershipInputs:
    """What the membership witness reads, each evaluated only once it is gated in.

    *hashed_nodes* enumerates the hashed mounts and mountpoints
    (`mount_namespace.mount_hash_nodes`); *text_window* is the runtime window
    just past the measured kernel text, the second place candidates are
    sought. Both are thunks so a run the gate keeps out walks and measures
    nothing, and each is called at most once. *mask_pointer* strips pointer
    tags from the slots the reverse check reads in bulk; *page_size* sets the
    shift floor (`mount_hash_scan.hash_shift_floor`), none when None.
    """

    hashed_nodes: Callable[[], HashedNodes | None]
    text_window: Callable[[], tuple[int, int] | None]
    mask_pointer: Callable[[int], int] = _unmasked
    page_size: int | None = None


#: The family functions whose absence lets the membership witness run.
FAMILY_FUNCTIONS: tuple[str, ...] = M_HASH_FUNCTIONS + MP_HASH_FUNCTIONS

_KIND_NAMES: dict[TableKind, str] = {
    TableKind.MOUNT: MOUNT_HASHTABLE,
    TableKind.MOUNTPOINT: MOUNTPOINT_HASHTABLE,
}

#: The node type each family's table chains, for the sweep's tie-break.
_FAMILY_KINDS: dict[str, TableKind] = {name: kind for kind, name in _KIND_NAMES.items()}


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
    membership: MembershipInputs | None = None,
    sweep: Callable[[bytes, int], DecodedFunction] | None = None,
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
    *membership*, None by default, enables the membership witness behind its
    gate (`membership_gated`). *sweep*, None by default, is
    ``ArchDefinition.sweep_data_references``: the xref route's fallback when
    the default decode answers no family function (`_swept_family`).
    """
    reads = _Reads(read_ptr_at_va, read_u32_at_va, is_table_pointer, pointer_size)
    fallback = None if sweep is None else SweepFallback(sweep, bucket_layout(btf_table))
    xref, notes = _xref_route(read_function, decode, reads, fallback)
    clusters = _window_clusters(scan_window, read_window_bytes, reads, byte_order)
    scan = None if clusters is None else _scan_result(clusters, btf_table, reads)
    if membership is not None and membership_gated(xref, read_function, clusters):
        scan = _membership_route(
            scan, membership, _Windows(scan_window, read_window_bytes, byte_order), reads
        )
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


@dataclass(frozen=True)
class SweepFallback:
    """The whole-body sweep the xref route falls back to, and its tie-break's layout.

    *layout* is `bucket_layout` of the image's BTF, resolved once for every
    family; None when BTF lacks the members, which withholds the sweep.
    """

    sweep: Callable[[bytes, int], DecodedFunction]
    layout: BucketLayout | None


def _xref_route(
    read_function: Callable[[str], tuple[bytes, int] | None] | None,
    decode: Callable[[bytes, int], DecodedFunction] | None,
    reads: _Reads,
    fallback: SweepFallback | None = None,
) -> tuple[dict[str, _Found], dict[str, str]]:
    """Per-family xref results keyed by table name, and a note per variable."""
    found: dict[str, _Found] = {}
    notes: dict[str, str] = {}
    for family in _FAMILIES:
        if read_function is None or decode is None:
            hit, reason = None, "xref route unavailable (no text reader or decoder)"
        else:
            hit, reason = _xref_family(family, read_function, decode, reads, fallback)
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
    fallback: SweepFallback | None = None,
) -> tuple[_Found | None, str]:
    """`_decoded_family`, then -- only when it found nothing -- `_swept_family`.

    The sweep runs after *every* function's default decode failed, so an
    image any default decode answers keeps that answer and its note.
    """
    found, reason = _decoded_family(family, read_function, decode, reads)
    if found is not None or fallback is None:
        return found, reason
    swept, why = _swept_family(family, read_function, fallback, reads)
    if swept is not None:
        return swept, swept.source
    return None, f"{reason}; sweep fallback: {why}"


def _decoded_family(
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


def _swept_family(
    family: _Family,
    read_function: Callable[[str], tuple[bytes, int] | None],
    fallback: SweepFallback,
    reads: _Reads,
) -> tuple[_Found | None, str]:
    """The first of *family*'s swept bodies naming one table that `_is_family_table`."""
    layout = fallback.layout
    if layout is None:
        return None, "withheld: BTF lacks struct mount/mountpoint members"
    kind = _FAMILY_KINDS[family.table]

    def is_family_table(variable: int, mask_va: int) -> bool:
        return _is_family_table(variable, mask_va, kind, layout, reads)

    reasons: list[str] = []
    for name in family.functions:
        fetched = read_function(name)
        if fetched is not None:
            found, why = _classify_refs(
                fallback.sweep(*fetched).refs, reads, f"xref-sweep:{name}", is_family_table
            )
            if found is not None:
                return found, ""
            reasons.append(f"{name}: {why}")
    return None, "; ".join(reasons) or "no function to sweep"


def _is_family_table(
    variable: int,
    mask_va: int,
    kind: TableKind,
    layout: BucketLayout,
    reads: _Reads,
) -> bool:
    """Whether the table *variable* points at is a closed hash of *kind* nodes.

    Every non-NULL slot among the first `MAX_BUCKETS` must head an hlist chain
    whose ``pprev`` names that slot (`_is_closed_hlist_array`), and the R216
    bucket classifier (`classify_table`) must give the chains *kind*. An array
    of `kmem_cache` pointers such as `kmalloc_caches` fails the first test.
    """
    table = reads.read_ptr(variable)
    mask = reads.read_u32(mask_va)
    if not table or mask is None:
        return False
    bucket_reads = _bucket_reads(reads)
    return (
        _is_closed_hlist_array(table, mask + 1, reads)
        and classify_table(table, mask + 1, layout, bucket_reads) is kind
    )


def _bucket_reads(reads: _Reads) -> BucketReads:
    """*reads* as the bucket classifier's `BucketReads`."""
    return BucketReads(reads.read_ptr, reads.read_u32, reads.is_table_pointer, reads.pointer_size)


def _is_closed_hlist_array(table: int, buckets: int, reads: _Reads) -> bool:
    """True when each readable non-NULL slot's first node points ``pprev`` back at it."""
    for index in range(min(buckets, MAX_BUCKETS)):
        bucket = table + index * reads.pointer_size
        first = reads.read_ptr(bucket)
        if first is None:
            return False
        if first and reads.read_ptr(first + reads.pointer_size) != bucket:
            return False
    return True


def _any_table(variable: int, mask_va: int) -> bool:
    """`_classify_refs`'s default table filter: every candidate stands."""
    del variable, mask_va
    return True


def _classify_refs(
    refs: Sequence[DataReference],
    reads: _Reads,
    source: str,
    accept_table: Callable[[int, int], bool] = _any_table,
) -> tuple[_Found | None, str]:
    """Decide shift/mask by value and the table by predicate, or say why not.

    *accept_table* ``(variable_va, mask_va)`` further filters the table
    candidates; the default decode keeps every one (`_any_table`).
    """
    loads = [r for r in refs if r.kind is DataRefKind.LOAD]
    pairs = _shift_mask_pairs(sorted({r.target for r in loads if r.width == 4}), reads)
    if len(pairs) != 1:
        return None, f"{len(pairs)} 4-byte load pairs satisfy mask == (1 << shift) - 1"
    used = set(pairs[0])
    tables = [
        t
        for t in sorted({r.target for r in loads if r.width == reads.pointer_size})
        if t not in used and _holds_table_pointer(t, reads) and accept_table(t, pairs[0][1])
    ]
    if len(tables) != 1:
        return None, f"{len(tables)} pointer-width loads hold a table pointer"
    return _Found(tables[0], pairs[0][0], pairs[0][1], source), ""


def _shift_mask_pairs(targets: list[int], reads: _Reads) -> list[tuple[int, int]]:
    """Every ordered ``(shift_va, mask_va)`` whose values satisfy the invariant."""
    values = {t: reads.read_u32(t) for t in targets}
    return [
        (s, m) for s in targets for m in targets if s != m and _pair_values_ok(values[s], values[m])
    ]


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
    """The unique cluster in the window, named where the classifier allows.

    No longer called: `recover_mount_hashtables` needs the clusters
    themselves for the membership gate, so it runs `_window_clusters` and
    `_scan_result` -- this function's two halves -- directly. Kept as it was.
    """
    clusters = _window_clusters(scan_window, read_window_bytes, reads, byte_order)
    return None if clusters is None else _scan_result(clusters, btf_table, reads)


def _window_clusters(
    scan_window: tuple[int, int] | None,
    read_window_bytes: Callable[[int, int], bytes | None],
    reads: _Reads,
    byte_order: str,
) -> list[Cluster] | None:
    """`find_clusters` over *scan_window*, or None without a window."""
    if scan_window is None:
        return None
    return find_clusters(
        scan_window, read_window_bytes, reads.is_table_pointer, reads.pointer_size, byte_order
    )


def _scan_result(
    clusters: list[Cluster],
    btf_table: BTFTypeTable | None,
    reads: _Reads,
) -> _ScanResult:
    """The scan route's verdict on *clusters*: unique and named, or a count."""
    if len(clusters) != 1:
        listed = "; ".join(c.describe() for c in clusters[:4])
        return _ScanResult(None, {}, f"{len(clusters)} clusters in the window {listed}".rstrip())
    cluster = clusters[0]
    named, why = _name_tables(cluster, btf_table, reads)
    return _ScanResult(cluster, named, f"cluster: {cluster.describe()}; {why}")


def _name_tables(
    cluster: Cluster,
    btf_table: BTFTypeTable | None,
    reads: _Reads,
) -> tuple[dict[str, int], str]:
    """Name the two tables when the bucket classifier is conclusive."""
    layout = bucket_layout(btf_table)
    if layout is None:
        return {}, "names withheld: BTF lacks struct mount/mountpoint members"
    bucket_reads = _bucket_reads(reads)
    buckets = min(p.buckets for p in cluster.pairs)
    kinds = {slot: _classify_slot(slot, buckets, layout, bucket_reads) for slot in cluster.tables}
    mounts = [t for t, k in kinds.items() if k is TableKind.MOUNT]
    mountpoints = [t for t, k in kinds.items() if k is TableKind.MOUNTPOINT]
    if len(mounts) != 1 or len(mountpoints) != 1:
        return {}, (
            f"names withheld: classifier found {len(mounts)} mount and "
            f"{len(mountpoints)} mountpoint tables"
        )
    return (
        {MOUNT_HASHTABLE: mounts[0], MOUNTPOINT_HASHTABLE: mountpoints[0]},
        "tables named by bucket contents",
    )


def _classify_slot(
    slot: int,
    buckets: int,
    layout: BucketLayout,
    reads: BucketReads,
) -> TableKind:
    """Classify the table whose pointer is stored at the variable *slot*."""
    table = reads.read_ptr(slot)
    return TableKind.UNKNOWN if not table else classify_table(table, buckets, layout, reads)


# --------------------------------------------------------------------------
# membership route
# --------------------------------------------------------------------------


def membership_gated(
    xref: dict[str, _Found],
    read_function: Callable[[str], tuple[bytes, int] | None] | None,
    clusters: list[Cluster] | None,
) -> bool:
    """True when the xref route had nothing to decode and the scan was not unique.

    Every family function must lack a text symbol -- a decoded body that
    merely failed an invariant keeps the old answer -- and the window must
    hold zero clusters or several. So any table carrying ``__lookup_mnt``
    (every kallsyms image) never reaches the witness.
    """
    if xref or (clusters is not None and len(clusters) == 1):
        return False
    return read_function is None or all(read_function(n) is None for n in FAMILY_FUNCTIONS)


@dataclass(frozen=True)
class _Windows:
    """The init_task window and how the scans read it."""

    scan_window: tuple[int, int] | None
    read_window_bytes: Callable[[int, int], bytes | None]
    byte_order: str


def _membership_route(
    scan: _ScanResult | None,
    membership: MembershipInputs,
    windows: _Windows,
    reads: _Reads,
) -> _ScanResult | None:
    """The witness's result in the scan route's shape, or *scan* with its counts.

    When no mount can be enumerated the witness has not run, and *scan* is
    returned unchanged so the refusal reads exactly as it did without it.
    """
    nodes = membership.hashed_nodes()
    if nodes is None:
        # Nothing to witness with: the scan's own report stands, byte for byte.
        return scan
    verdict, where = _verdict(nodes, membership, windows, reads)
    note = (
        f"membership ({nodes.source}; candidates {where}; {_reverse_note(nodes)}): "
        f"{verdict.describe()}"
    )
    answer = _answered(verdict)
    if answer is None:
        return _with_note(scan, note)
    logger.debug("mount hash membership: %s", note)
    return _ScanResult(answer[0], answer[1], note, MEMBERSHIP_LABEL)


def _verdict(
    nodes: HashedNodes,
    membership: MembershipInputs,
    windows: _Windows,
    reads: _Reads,
) -> tuple[MembershipVerdict, str]:
    """`decide_membership` over one loose scan of every window, and where it looked."""
    min_shift = hash_shift_floor(membership.page_size, reads.pointer_size)
    groups: list[LooseGroup] = []
    counts: list[str] = []
    for window, label in scan_windows(windows.scan_window, membership.text_window()):
        found = find_loose_groups(
            window,
            windows.read_window_bytes,
            reads.is_table_pointer,
            reads.pointer_size,
            windows.byte_order,
            min_shift=min_shift,
        )
        groups.extend(found)
        counts.append(f"{label} [{window[0]:#x}, {window[1]:#x}): {len(found)} group(s)")
    membership_reads = MembershipReads(
        reads.read_ptr,
        windows.read_window_bytes,
        membership.mask_pointer,
        reads.pointer_size,
        windows.byte_order,
    )
    verdict = decide_membership(groups, nodes, membership_reads)
    return verdict, ", ".join(counts) or "nowhere (no window)"


def scan_windows(
    init_window: tuple[int, int] | None,
    text_window: tuple[int, int] | None,
) -> list[tuple[tuple[int, int], str]]:
    """The windows to scan once each: both cut at `TABLE_SEARCH_SPAN`, overlaps merged.

    The init_task window and the window past the kernel text usually
    overlap (``.data`` follows ``.text``); merging them scans every byte once,
    and a group straddling the two is still read whole.
    """
    spans = sorted(
        (start, min(end, start + TABLE_SEARCH_SPAN), label)
        for window, label in ((init_window, "init_task window"), (text_window, "past kernel text"))
        if window is not None
        for start, end in (window,)
    )
    merged: list[tuple[int, int, str]] = []
    for start, end, label in spans:
        if merged and start <= merged[-1][1]:
            low, high, labels = merged[-1]
            merged[-1] = (low, max(high, end), f"{labels} + {label}")
        else:
            merged.append((start, end, label))
    return [((start, end), label) for start, end, label in merged]


def _reverse_note(nodes: HashedNodes) -> str:
    """Whether the reverse check ran, for the note."""
    if nodes.all_namespaces:
        return "reverse check applied"
    return (
        "reverse check skipped: the mount walk did not cover every namespace"
        " (one namespace only, or an incomplete super_blocks walk)"
    )


def _answered(verdict: MembershipVerdict) -> tuple[Cluster, dict[str, int]] | None:
    """The cluster and the names, when the verdict names a table and holds its cluster."""
    named = _named(verdict)
    return None if not named or verdict.cluster is None else (verdict.cluster, named)


def _named(verdict: MembershipVerdict) -> dict[str, int]:
    """The verdict's accepted variables under their symbol names."""
    return {_KIND_NAMES[kind]: va for kind, va in verdict.named().items()}


def _with_note(scan: _ScanResult | None, note: str) -> _ScanResult:
    """*scan* (or an empty result) with *note* appended to its report."""
    if scan is None:
        return _ScanResult(None, {}, note)
    return _ScanResult(scan.cluster, scan.named, f"{scan.note}; {note}", scan.label)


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
    xref: dict[str, _Found],
    scan: _ScanResult | None,
    notes: dict[str, str],
) -> tuple[dict[str, int], dict[str, str]]:
    """Merge the agreeing routes: whole xref families, then scan-named tables."""
    result: dict[str, int] = {}
    for family in _FAMILIES:
        found = xref.get(family.table)
        if found is not None:
            result.update(
                {family.table: found.table, family.shift: found.shift, family.mask: found.mask}
            )
    named, label = (scan.named, scan.label) if scan else ({}, SCAN_LABEL)
    for name, va in named.items():
        if name not in result:
            result[name] = va
            notes[name] = label
        else:
            notes[name] += "; corroborated by scan"
    logger.debug("mount hash variables: %s", {k: hex(v) for k, v in result.items()})
    return result, notes
