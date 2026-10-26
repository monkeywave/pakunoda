"""The bundled CRC index: which donor ISFs *prove* a struct layout, by modversions CRC.

`donor_index` answers "which donor ISFs exist upstream?" and `profile_selector`
ranks them by version proximity. Neither can say that a donor's
``task_struct`` is the dump's ``task_struct``; a version-matched donor is a
near miss by construction. This module holds the one piece of evidence that
*can* say it: ``CONFIG_MODVERSIONS`` stamps every export with a CRC32 over the
fully expanded post-preprocessing type of the exported symbol, so a donor whose
``__crc_init_task`` equals the dump's carried the same ``struct task_struct``
definition through the same preprocessor. Equal CRC implies equal layout.

**The invariant is measured, not assumed.** Phase 0.1
(``experiments/crc_index/results/discrimination_2026-10-10.md``) streamed all
8,488 cached ISFs: across 30 (arch, anchor, struct) groups no CRC maps to two
different sampled member layouts. The 37 conflicts it did find are all
size-only, on kABI-frozen trees (Debian squeeze..stretch, EL8) where the distro
keeps a CRC stable while padding moves -- so a CRC certifies *offsets* and
never *size* on those families, which is what `StructCertificate.size_uncertain`
records. The builder (``experiments/crc_index/build_crc_index.py``) refuses to
ship a CRC class whose offsets disagree, and `verify_crc_classes` re-checks the
shipped rows at load so a hand-edited catalogue cannot certify a layout the
invariant does not hold for.

**Which ISFs qualify.** An ISF's ``__crc_<name>`` symbol holds the CRC only on
kernels before 5.19 (and EL9 before 9.5): from 5.19 on, ``__crc_X`` is a label
*inside* ``__kcrctab`` and the ISF stores the slot's address. The builder
classifies every value by ``[__start___kcrctab, __stop___kcrctab_gpl)`` and
ships only true CRCs; rows classified "slot" or "absent" go to a side file, not
the index.

**One anchor pins several structs.** ``init_task`` is a ``struct task_struct``
instance, so its CRC covers ``task_struct`` and, because the expansion is
recursive, the ``cred``, ``nsproxy`` and ``pid_namespace`` it embeds by
pointer; ``init_mm`` is not exported, so ``mm_struct`` is reached through the
``mmput``/``get_task_mm`` prototypes, and ``super_block`` only through
``vfs_getattr``'s ``struct kstat`` (label ``via-kstat``). `ANCHOR_STRUCTS` is
that table, shared with the builder so the two cannot drift.

No network here, and no cache copy: the index is shipped inside the wheel and
rebuilt by the experiment script; `BUNDLED_CRC_INDEX_PATH` stays a rebindable
module constant for the same reason `donor_index.BUNDLED_INDEX_PATH` does.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.arch.registry import canonical_arch_name
from pakunoda.errors import PakunodaError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

__all__ = [
    "ANCHOR_STRUCTS",
    "BUNDLED_CRC_INDEX_PATH",
    "CERTIFIABLE_STRUCTS",
    "CRC_ANCHOR_NAMES",
    "CRC_INDEX_SCHEMA_VERSION",
    "CrcCandidate",
    "CrcCertification",
    "CrcDonorRow",
    "CrcIndexError",
    "LayoutDigest",
    "StructCertificate",
    "certify",
    "clear_crc_index_cache",
    "crc_index_document",
    "layout_digest",
    "verify_crc_classes",
    "write_crc_index",
]

logger = logging.getLogger(__name__)

#: Bump when a reader would mis-read an older document rather than merely
#: miss a field.
CRC_INDEX_SCHEMA_VERSION = 1

#: The index as shipped inside the wheel. ``.json.gz`` and not ``.xz`` for the
#: packaging reason `donor_index.BUNDLED_INDEX_PATH` records: ``*.xz`` is
#: gitignored and hatchling drops gitignored files from the wheel.
BUNDLED_CRC_INDEX_PATH = Path(__file__).parent / "vendor" / "donor_crc_index.json.gz"

#: The exports whose CRCs the pipeline records under
#: ``metadata["kcrctab"]["anchors"]`` and the index stores per row -- the one
#: home for the eleven names, imported by the pipeline and the selector -- in
#: one fixed order so that certification is deterministic.
CRC_ANCHOR_NAMES: tuple[str, ...] = (
    "init_task",
    "module_layout",
    "init_net",
    "mmput",
    "get_task_mm",
    "d_alloc",
    "iput",
    "fput",
    "path_get",
    "vfs_getattr",
    "init_pid_ns",
)

#: The anchor's CRC is over the struct itself (an instance or a prototype
#: naming it directly).
LABEL_DIRECT = "direct"
#: The struct is reached through a pointer inside the anchored struct; the
#: expansion is recursive, so it is still covered.
LABEL_NESTED = "nested"
#: ``super_block`` through ``vfs_getattr``'s ``struct kstat`` parameter.
LABEL_VIA_KSTAT = "via-kstat"

#: anchor -> ((struct, label), ...): which structs one matching CRC certifies.
ANCHOR_STRUCTS: Mapping[str, tuple[tuple[str, str], ...]] = {
    "init_task": (
        ("task_struct", LABEL_DIRECT),
        ("cred", LABEL_NESTED),
        ("nsproxy", LABEL_NESTED),
        ("pid_namespace", LABEL_NESTED),
    ),
    "module_layout": (("module", LABEL_DIRECT),),
    "init_net": (("net", LABEL_DIRECT),),
    "mmput": (("mm_struct", LABEL_DIRECT),),
    "get_task_mm": (("mm_struct", LABEL_DIRECT),),
    "d_alloc": (("dentry", LABEL_DIRECT),),
    "iput": (("inode", LABEL_DIRECT),),
    "fput": (("file", LABEL_DIRECT), ("path", LABEL_DIRECT)),
    "path_get": (("path", LABEL_DIRECT),),
    "vfs_getattr": (("super_block", LABEL_VIA_KSTAT),),
    "init_pid_ns": (("pid_namespace", LABEL_DIRECT),),
}

#: Every struct some anchor can certify.
CERTIFIABLE_STRUCTS: frozenset[str] = frozenset(
    struct for pairs in ANCHOR_STRUCTS.values() for struct, _label in pairs
)

#: Hex digits of the offsets digest kept per (row, struct). Twelve is 48 bits,
#: far past what a few hundred distinct layouts per struct can collide on.
_DIGEST_HEX_LEN = 12


class CrcIndexError(PakunodaError):
    """Rows that would certify a layout the measured invariant does not hold for.

    Raised by the *build* path (`verify_crc_classes` when asked to refuse). The
    read path never raises: it drops the offending CRC class and warns.
    """


@dataclass(frozen=True)
class LayoutDigest:
    """What one donor ISF says about one struct, reduced to two facts.

    ``offsets`` is `layout_digest` over the sampled member offsets, so two rows
    agree on offsets exactly when the digests are equal; ``size`` is kept
    apart from it because the kABI families keep CRCs stable across size
    changes and the index must be able to say "same offsets, different size".
    """

    offsets: str
    size: int | None


@dataclass(frozen=True)
class CrcDonorRow:
    """One donor ISF whose ``__crc_*`` values are true CRCs.

    ``filename`` and ``isf_path`` are the same two names the profile manifest
    uses to find the ISF, so `profile_selector.resolve_profile_isf_path`
    resolves a CRC row exactly as it resolves a manifest row. The shipped
    index carries no ``isf_path`` at all: the builder writes only
    cache-relative names, because an absolute path is a fact about one
    machine and the wheel goes to every machine. A row the selector can pair
    with a manifest entry of the same ``filename`` takes that entry's path.
    ``arch`` is canonical (`canonical_arch_name`). ``compiler`` is ``"gcc"``,
    ``"clang"`` or None, read off the donor's banner at build time, because a
    CRC proves the *definition* and not what the compiler made of it.

    Hashed by identity (``arch``, ``filename``) rather than by the generated
    field hash, which the mapping fields would make raise.
    """

    arch: str
    distro: str
    kernel_version: str
    filename: str
    isf_path: str | None
    compiler: str | None
    anchors: Mapping[str, int]
    layouts: Mapping[str, LayoutDigest]

    def __hash__(self) -> int:
        return hash((self.arch, self.filename))

    def as_profile(self) -> dict[str, Any]:
        """The row as a manifest-shaped entry the selector's helpers accept."""
        profile: dict[str, Any] = {
            "filename": self.filename,
            "kernel_version": self.kernel_version,
            "distro": self.distro,
            "arch": self.arch,
        }
        if self.isf_path:
            profile["isf_path"] = self.isf_path
        return profile


@dataclass(frozen=True)
class StructCertificate:
    """Why one struct of a donor is held to equal the dump's."""

    struct: str
    anchor: str
    crc: int
    label: str
    size_uncertain: bool


@dataclass(frozen=True)
class CrcCandidate:
    """One donor row against one target: what matched and what that certifies."""

    row: CrcDonorRow
    matched_anchors: frozenset[str]
    certified: Mapping[str, StructCertificate]


@dataclass(frozen=True)
class CrcCertification:
    """Every donor row that shares at least one anchor CRC with the target.

    ``candidates`` are ordered by number of matched anchors, most first, then
    by filename, so the order never depends on catalogue order.
    """

    arch: str | None
    target_anchors: Mapping[str, int]
    candidates: tuple[CrcCandidate, ...]

    @property
    def anchors_present(self) -> frozenset[str]:
        """The anchors the target carried that the index knows."""
        return frozenset(name for name in CRC_ANCHOR_NAMES if name in self.target_anchors)

    def full_match(self, candidate: CrcCandidate) -> bool:
        """Whether *candidate* matched every anchor the target carried."""
        return bool(self.anchors_present) and candidate.matched_anchors == self.anchors_present


#: (arch, anchor, crc): one CRC class, the unit the invariant is stated over.
_ClassKey = tuple[str, str, int]


@dataclass(frozen=True)
class _LoadedCrcIndex:
    """One parsed catalogue, with the two lookups certification needs."""

    rows: tuple[CrcDonorRow, ...]
    by_anchor: Mapping[tuple[str, int], tuple[CrcDonorRow, ...]]
    size_uncertain: frozenset[tuple[str, str, int, str]]


_EMPTY_INDEX = _LoadedCrcIndex(rows=(), by_anchor={}, size_uncertain=frozenset())


# --------------------------------------------------------------------------- digests
def layout_digest(offsets: Mapping[str, int | None]) -> str:
    """A short, stable digest of one struct's sampled member offsets.

    Sorted by member name and serialised as JSON so the builder and any
    re-verification compute the same string for the same offsets; absent
    members are kept as ``null`` because "the donor has no ``mm_mt``" is part
    of the layout.
    """
    canonical = json.dumps(sorted(offsets.items()), separators=(",", ":"))
    return hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:_DIGEST_HEX_LEN]


# --------------------------------------------------------------------------- rows
def _row_from_dict(raw: Mapping[str, Any]) -> CrcDonorRow | None:
    """One catalogue row as a `CrcDonorRow`, or None if it is not one."""
    arch = canonical_arch_name(str(raw.get("arch", "")))
    anchors = _int_mapping(raw.get("anchors"))
    layouts = _layouts_from_dict(raw.get("layouts"))
    filename = raw.get("filename")
    if arch is None or not anchors or not isinstance(filename, str) or not filename:
        return None
    isf_path = raw.get("isf_path")
    compiler = raw.get("compiler")
    return CrcDonorRow(
        arch=arch,
        distro=str(raw.get("distro", "") or ""),
        kernel_version=str(raw.get("kernel_version", "") or ""),
        filename=filename,
        isf_path=isf_path if isinstance(isf_path, str) and isf_path else None,
        compiler=compiler if isinstance(compiler, str) and compiler else None,
        anchors=anchors,
        layouts=layouts,
    )


def _int_mapping(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {
        str(k): v
        for k, v in raw.items()
        if isinstance(v, int) and not isinstance(v, bool) and str(k) in CRC_ANCHOR_NAMES
    }


def _layouts_from_dict(raw: Any) -> dict[str, LayoutDigest]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, LayoutDigest] = {}
    for struct, value in raw.items():
        if not (isinstance(value, list) and len(value) == 2 and isinstance(value[0], str)):
            continue
        size = value[1] if isinstance(value[1], int) and not isinstance(value[1], bool) else None
        out[str(struct)] = LayoutDigest(offsets=value[0], size=size)
    return out


def _row_to_dict(row: CrcDonorRow) -> dict[str, Any]:
    """The catalogue spelling of *row*; the inverse of `_row_from_dict`."""
    doc: dict[str, Any] = {
        "arch": row.arch,
        "distro": row.distro,
        "kernel_version": row.kernel_version,
        "filename": row.filename,
        "anchors": dict(row.anchors),
        "layouts": {s: [d.offsets, d.size] for s, d in row.layouts.items()},
    }
    if row.isf_path:
        doc["isf_path"] = row.isf_path
    if row.compiler:
        doc["compiler"] = row.compiler
    return doc


# --------------------------------------------------------------------------- invariant
def _classes(rows: Iterable[CrcDonorRow]) -> dict[_ClassKey, list[CrcDonorRow]]:
    classes: dict[_ClassKey, list[CrcDonorRow]] = defaultdict(list)
    for row in rows:
        for anchor, crc in row.anchors.items():
            classes[(row.arch, anchor, crc)].append(row)
    return classes


def _class_disagreements(
    key: _ClassKey, members: Sequence[CrcDonorRow]
) -> tuple[list[str], list[str]]:
    """Structs whose offsets, and structs whose sizes, differ inside one class."""
    offset_conflicts: list[str] = []
    size_conflicts: list[str] = []
    for struct, _label in ANCHOR_STRUCTS[key[1]]:
        digests = [r.layouts[struct] for r in members if struct in r.layouts]
        if len({d.offsets for d in digests}) > 1:
            offset_conflicts.append(struct)
        if len({d.size for d in digests if d.size is not None}) > 1:
            size_conflicts.append(struct)
    return offset_conflicts, size_conflicts


def verify_crc_classes(
    rows: Sequence[CrcDonorRow], *, refuse: bool
) -> tuple[tuple[CrcDonorRow, ...], frozenset[tuple[str, str, int, str]]]:
    """Check the equal-CRC-equal-offsets invariant over *rows*.

    Returns the rows with every offending (anchor, crc) dropped from the rows
    that carried it, plus the set of ``(arch, anchor, crc, struct)`` whose
    *size* differs inside the class (offsets agreeing). With ``refuse=True`` --
    the builder -- an offsets conflict raises `CrcIndexError` instead, naming
    the class, because a catalogue must not ship it; the loader passes False
    and drops the class, so a damaged file loses one CRC rather than a run.
    """
    dropped: set[tuple[str, str, int]] = set()
    size_uncertain: set[tuple[str, str, int, str]] = set()
    for key, members in _classes(rows).items():
        offsets, sizes = _class_disagreements(key, members)
        size_uncertain.update((*key, struct) for struct in sizes)
        if offsets:
            _report_conflict(key, members, offsets, refuse=refuse)
            dropped.add(key)
    if not dropped:
        return tuple(rows), frozenset(size_uncertain)
    return tuple(_without_classes(r, dropped) for r in rows), frozenset(size_uncertain)


def _report_conflict(
    key: _ClassKey, members: Sequence[CrcDonorRow], structs: list[str], *, refuse: bool
) -> None:
    message = (
        f"CRC class {key[0]} __crc_{key[1]}={key[2]:#010x} maps to differing "
        f"offsets for {structs} across {len(members)} donors "
        f"(e.g. {[r.filename for r in members[:3]]})"
    )
    if refuse:
        raise CrcIndexError(message)
    logger.warning("%s -- dropping the class from the CRC index", message)


def _without_classes(row: CrcDonorRow, dropped: set[_ClassKey]) -> CrcDonorRow:
    anchors = {a: c for a, c in row.anchors.items() if (row.arch, a, c) not in dropped}
    if len(anchors) == len(row.anchors):
        return row
    return replace(row, anchors=anchors)


# --------------------------------------------------------------------------- loading
def _read_document(path: Path) -> dict[str, Any] | None:
    """The catalogue at *path* as a JSON object, or None with a warning.

    `donor_index.load_index_document` is the one read ladder both catalogues
    use; it is imported here rather than at module level for the reason
    `write_crc_index` gives (``donor_index`` imports ``profile_selector``,
    which imports this module).
    """
    from pakunoda.donor_index import load_index_document

    return load_index_document(path, label="CRC index", schema_version=CRC_INDEX_SCHEMA_VERSION)


def _rows_from_document(document: Mapping[str, Any], path: Path) -> tuple[CrcDonorRow, ...]:
    raw_rows = document.get("rows")
    if not isinstance(raw_rows, list):
        logger.warning("CRC index %s carries no 'rows' list", path)
        return ()
    rows = tuple(r for raw in raw_rows if isinstance(raw, dict) and (r := _row_from_dict(raw)))
    if len(rows) != len(raw_rows):
        logger.warning(
            "CRC index %s: dropped %d of %d rows that are not well-formed",
            path,
            len(raw_rows) - len(rows),
            len(raw_rows),
        )
    return rows


def _index_from_rows(rows: Sequence[CrcDonorRow]) -> _LoadedCrcIndex:
    verified, size_uncertain = verify_crc_classes(rows, refuse=False)
    by_anchor: dict[tuple[str, int], list[CrcDonorRow]] = defaultdict(list)
    for row in verified:
        for anchor, crc in row.anchors.items():
            by_anchor[(anchor, crc)].append(row)
    return _LoadedCrcIndex(
        rows=verified,
        by_anchor={k: tuple(v) for k, v in by_anchor.items()},
        size_uncertain=size_uncertain,
    )


@functools.lru_cache(maxsize=1)
def _load_crc_index() -> _LoadedCrcIndex:
    """Parse the bundled catalogue once per process; never raises.

    Absent or unreadable, the result is empty and a warning names why, on
    `donor_index._load_index`'s principle that "no CRC evidence" and "the
    wheel shipped without its data file" must stay distinguishable.
    """
    path = BUNDLED_CRC_INDEX_PATH
    if not path.is_file():
        logger.warning(
            "No CRC donor index at %s: this is a packaging defect (the wheel "
            "ships one); CRC-certified donor selection is unavailable.",
            path,
        )
        return _EMPTY_INDEX
    document = _read_document(path)
    if document is None:
        return _EMPTY_INDEX
    return _index_from_rows(_rows_from_document(document, path))


def clear_crc_index_cache() -> None:
    """Forget the parsed catalogue (tests that rebind `BUNDLED_CRC_INDEX_PATH`)."""
    _load_crc_index.cache_clear()


def _resolve_index(index: Sequence[CrcDonorRow] | None) -> _LoadedCrcIndex:
    """The bundled index, or one built from the rows a caller handed over."""
    if index is None:
        return _load_crc_index()
    return _index_from_rows(index)


# --------------------------------------------------------------------------- queries
def certify(
    target_anchors: Mapping[str, int],
    arch: str | None,
    *,
    index: Sequence[CrcDonorRow] | None = None,
) -> CrcCertification:
    """Which donors share anchor CRCs with the target, and what that certifies.

    *arch* is any spelling `canonical_arch_name` knows; an unrecognised or
    absent one yields no candidates rather than every architecture's, for the
    reason `donor_index.load_index_profiles` gives: "I do not know this
    architecture" must not read as "every donor is compatible".
    """
    loaded = _resolve_index(index)
    wanted = canonical_arch_name(arch) if arch else None
    if wanted is None:
        return CrcCertification(arch=None, target_anchors=dict(target_anchors), candidates=())
    rows = _rows_sharing_an_anchor(loaded, target_anchors, wanted)
    candidates = [_candidate_for(row, target_anchors, loaded.size_uncertain) for row in rows]
    candidates.sort(key=lambda c: (-len(c.matched_anchors), c.row.filename))
    return CrcCertification(
        arch=wanted, target_anchors=dict(target_anchors), candidates=tuple(candidates)
    )


def _rows_sharing_an_anchor(
    loaded: _LoadedCrcIndex, target_anchors: Mapping[str, int], arch: str
) -> list[CrcDonorRow]:
    seen: dict[str, CrcDonorRow] = {}
    for anchor in CRC_ANCHOR_NAMES:
        crc = target_anchors.get(anchor)
        if crc is None:
            continue
        for row in loaded.by_anchor.get((anchor, crc), ()):
            if row.arch == arch:
                seen.setdefault(row.filename, row)
    return list(seen.values())


def _candidate_for(
    row: CrcDonorRow,
    target_anchors: Mapping[str, int],
    size_uncertain: frozenset[tuple[str, str, int, str]],
) -> CrcCandidate:
    matched = frozenset(
        a
        for a in CRC_ANCHOR_NAMES
        if a in target_anchors and row.anchors.get(a) == target_anchors[a]
    )
    return CrcCandidate(
        row=row,
        matched_anchors=matched,
        certified=_certified_structs(row, matched, size_uncertain),
    )


def _certified_structs(
    row: CrcDonorRow,
    matched: frozenset[str],
    size_uncertain: frozenset[tuple[str, str, int, str]],
) -> dict[str, StructCertificate]:
    """struct -> certificate, a direct anchor preferred over a nested one."""
    certified: dict[str, StructCertificate] = {}
    for anchor in CRC_ANCHOR_NAMES:
        if anchor not in matched:
            continue
        for struct, label in ANCHOR_STRUCTS[anchor]:
            if struct not in row.layouts:
                continue
            held = certified.get(struct)
            if held is None or (held.label != LABEL_DIRECT and label == LABEL_DIRECT):
                crc = row.anchors[anchor]
                certified[struct] = StructCertificate(
                    struct=struct,
                    anchor=anchor,
                    crc=crc,
                    label=label,
                    size_uncertain=(row.arch, anchor, crc, struct) in size_uncertain,
                )
    return certified


# --------------------------------------------------------------------------- writing
def crc_index_document(rows: Sequence[CrcDonorRow]) -> dict[str, Any]:
    """Wrap *rows* in the envelope `_load_crc_index` reads.

    Nothing timestamped goes in, for `donor_index.index_document`'s reason:
    the file must be a pure function of its inputs so a regeneration diffs
    clean. The anchor table travels in the envelope as documentation only;
    the reader uses its own `ANCHOR_STRUCTS`.
    """
    return {
        "schema_version": CRC_INDEX_SCHEMA_VERSION,
        "anchors": list(CRC_ANCHOR_NAMES),
        "anchor_structs": {a: [list(p) for p in pairs] for a, pairs in ANCHOR_STRUCTS.items()},
        "rows": [_row_to_dict(r) for r in rows],
    }


def write_crc_index(path: Path, document: Mapping[str, Any]) -> None:
    """Write *document* to *path* as reproducible, atomically-replaced gzip.

    Delegates to `donor_index.write_index`, whose mtime/filename pinning is the
    whole reproducibility argument. Imported here rather than at module level
    because `donor_index` imports `profile_selector`, which imports this
    module; a top-level import would close that cycle.
    """
    from pakunoda.donor_index import write_index

    write_index(path, document)
