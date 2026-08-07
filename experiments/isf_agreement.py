#!/usr/bin/env python3
"""Compare Pakunoda ISFs against dwarf2json ground-truth ISFs.

Loads two ISF JSON files and computes field-offset agreement, type
coverage, and symbol agreement metrics.  Classifies discrepancies into
categories (bitfield encoding, anonymous naming, forward-declaration
tombstones, padding, typedef resolution) for targeted debugging.

Two field metrics are reported, and the difference between them matters:

* ``offset_agreement`` ranges over field names present in *both* profiles.
  It answers "of the fields we emitted, how many are right?" and cannot see a
  field that was omitted.
* ``strict_recall`` ranges over *all* ground-truth fields, counting only those
  present and at the correct offset. It answers "how much of the kernel can
  this profile actually describe?" and is the acceptance criterion.

The gap between them is diagnostic: a profile borrowed from the wrong kernel
build scores well on the first and badly on the second.

The symbol metrics separate the same way, and the separation matters more.
``symbol_agreement_normalised`` asks whether the symbols we recovered are at the
right addresses; ``symbol_recall`` asks how many of the kernel's symbols were
there to recover. Recall is capped by the source kernel's
``CONFIG_KALLSYMS_ALL`` — a kernel built without it publishes no data symbols
to anyone — so a low recall is a fact about the kernel and never a
reconstruction failure. The two are reported as distinct columns and must not
be combined.

Comparison happens on layouts as Volatility resolves them, with anonymous
aggregate members hoisted into their parent, because that is what determines
whether the profile works in practice.

Outputs a structured JSON report and a publication-ready LaTeX table.

Usage:
    python experiments/isf_agreement.py \\
        --pairs pak1.json gt1.json pak2.json gt2.json

    python experiments/isf_agreement.py \\
        --dumps-dir experiments/dumps/acquired/
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import textwrap
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from _shared import get_isf_section as _get_isf_section
from _shared import ratio as _ratio
from _shared import tex_escape, utc_timestamp

# The in-tree flattener mirrors Volatility's anonymous-member hoisting; it is
# used for field payloads and as a stand-in when the Volatility fork is absent.
# These imports must follow the path insert, so they cannot be sorted with the
# block above.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pakunoda.core.isf_flatten import flatten_isf_fields  # noqa: E402,I001
from pakunoda.core.version_utils import strip_arch_suffix  # noqa: E402


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

DiscrepancyKind = Literal[
    "bitfield_encoding",
    "anonymous_naming",
    "fwd_tombstone",
    "padding",
    "typedef_resolution",
    "size_mismatch",
    "type_mismatch",
    "offset_mismatch",
    "other",
]


@dataclass(frozen=True)
class FieldDiscrepancy:
    """A single field-level disagreement between Pakunoda and ground truth."""

    struct_name: str
    field_name: str
    kind: DiscrepancyKind
    detail: str


@dataclass(frozen=True)
class StructAgreement:
    """Per-struct comparison summary."""

    name: str
    total_fields: int
    matched: int
    mismatched: int
    pak_only_fields: int
    gt_only_fields: int


@dataclass(frozen=True)
class ISFComparison:
    """Top-level comparison between a Pakunoda ISF and a ground-truth ISF."""

    pak_path: str
    gt_path: str

    # Type-level metrics
    pak_type_count: int
    gt_type_count: int
    shared_structs: int
    type_coverage: float  # recall: shared / gt_type_count

    # Field-level metrics
    total_gt_fields: int
    total_shared_fields: int
    field_coverage: float  # shared_fields / total_gt_fields

    # Offset agreement (among shared fields)
    offset_matches: int
    offset_total: int
    offset_agreement: float

    # Strict recall: ground-truth fields present AND at the correct offset,
    # over ALL ground-truth fields -- that is, ``offset_matches`` over
    # ``total_gt_fields``, both above. Unlike offset_agreement it cannot be
    # inflated by omitting fields, which is the failure mode that let a profile
    # unusable for process enumeration score 93.9 %. Only the ratio is stored:
    # carrying the numerator and denominator again under new names invites them
    # to drift out of step with the accumulators they come from.
    strict_recall: float

    # The same, restricted to the forensically load-bearing structs. This is
    # the number that decides whether a profile is fit for purpose.
    critical_strict_matches: int
    critical_strict_total: int
    critical_strict_recall: float

    # Ground-truth fields the reconstructed profile omits entirely.
    total_gt_only_fields: int
    total_pak_only_fields: int

    # Symbol metrics
    pak_symbol_count: int
    gt_symbol_count: int
    shared_symbols: int
    symbol_address_matches: int
    symbol_agreement: float

    # Symbol agreement after removing a constant virtual-address base offset.
    # A profile built for a different load address disagrees on every symbol
    # while describing the same kernel, which reads as 0 % without this.
    # Retained even though the delta is now 0 on most dumps: a normalisation
    # that provably changes nothing is the evidence that no load-base error is
    # hiding inside the agreement figure.
    symbol_modal_delta: int
    symbol_normalised_matches: int
    symbol_agreement_normalised: float

    # Recall is NOT a quality metric and must never be read as one. It is the
    # share of ground-truth symbols the profile carries at all, and its ceiling
    # is set by the source kernel's CONFIG_KALLSYMS_ALL: a kernel built without
    # it publishes no data symbols for anyone to recover. Reported beside
    # agreement, never merged into it.
    symbol_recall: float  # normalised matches / gt_symbol_count

    # Attribution of the symbols that disagree after normalisation. The two
    # causes are unrelated, so a single residual number explains nothing.
    symbol_percpu_mismatches: int
    duplicate_symbol_names: int

    # Whether the profile's provenance matches the dump's own banner. Only
    # meaningful for the fallback path, where a donor profile is borrowed.
    selected_build: str | None
    build_matches_banner: bool | None

    # Detailed struct-level breakdown
    struct_agreements: tuple[StructAgreement, ...]
    discrepancies: tuple[FieldDiscrepancy, ...]


# ---------------------------------------------------------------------------
# ISF loading helpers
# ---------------------------------------------------------------------------


def _load_isf(path: Path) -> dict[str, Any]:
    """Load an ISF JSON file and return the parsed dict."""
    return json.loads(path.read_text(encoding="utf-8"))


# The membership rule for FORENSICALLY_TRAVERSED_STRUCTS, carried into every
# report so a reader of the results sees the criterion without reading the
# source. Stated once here and reused, because a criterion that is restated is
# a criterion that drifts.
CRITICAL_STRUCT_CRITERION: str = (
    "A type is critical when its field offsets are ones a Volatility Linux "
    "plugin must get right for its output to be correct. Membership is decided "
    "by plugin traversal, before any agreement is measured, and is not revised "
    "in response to the result."
)

# Structs Volatility's Linux plugins dereference while enumerating processes,
# files, mounts and sockets, selected by CRITICAL_STRUCT_CRITERION above.
#
# Deliberately NOT the same list as isf_validator.CRITICAL_STRUCTS, a 17-entry
# presence gate for types Volatility needs to build a symbol table at all. That
# list includes structural primitives (list_head, rb_node) whose two-field
# agreement would dilute a recall denominator, and omits plugin-traversed types
# (net_device, files_struct) that are not needed to load a profile.
FORENSICALLY_TRAVERSED_STRUCTS: tuple[str, ...] = (
    "task_struct", "mm_struct", "cred", "module", "files_struct", "fs_struct",
    "dentry", "vfsmount", "mount", "inode", "super_block", "sock",
    "net_device", "vm_area_struct",
)

# Reader-facing glosses for the metrics whose names invite a wrong reading.
# Emitted into the JSON report and echoed to the console, so the caveat travels
# with the number instead of living only in a paper footnote.
METRIC_NOTES: dict[str, str] = {
    "symbol_recall": (
        "Share of ground-truth symbols the profile carries, reported SEPARATELY "
        "from agreement and not a measure of reconstruction quality. Its "
        "ceiling is the source kernel's CONFIG_KALLSYMS_ALL: a kernel built "
        "without it exports no data symbols, so a low recall describes the "
        "kernel, not the reconstruction. Agreement answers 'are the symbols we "
        "recovered correct'; recall answers 'how many did the kernel publish'."
    ),
    "symbol_agreement_normalised": (
        "Share of shared symbols whose addresses agree once one constant "
        "load-base offset is removed. The offset is 0 on most dumps; the "
        "normalisation is kept precisely because a correction that changes "
        "nothing is evidence that no base error is hiding in the figure."
    ),
    "duplicate_symbol_names": (
        "Symbol names kallsyms and DWARF resolve to different instances: "
        "file-static variables defined in several translation units of one "
        "kernel. A ground-truth ambiguity rather than an error, and the reason "
        "symbol agreement cannot reach exactly 100 percent."
    ),
    "symbol_percpu_mismatches": (
        "Symbols inside the .data..percpu section, which ground truth emits "
        "section-relative and Pakunoda emits at a virtual address. A known "
        "reconstruction defect, counted apart from duplicate names so the two "
        "are not confused."
    ),
    "critical_strict_recall": CRITICAL_STRUCT_CRITERION,
}


class _FlatteningSource:
    """Supplies struct layouts the way Volatility resolves them.

    Volatility hoists members marked ``anonymous`` into their parent at load
    time, so a raw JSON comparison of a nested profile sees a handful of fields
    where Volatility sees hundreds. Offsets are taken from Volatility itself
    when the fork is importable, which is what keeps this harness from drifting
    if the ISF format's semantics change; the in-tree flattener supplies the
    type payloads either way, and stands in for offsets when Volatility is not
    available (a unit test pins the two together).
    """

    def __init__(self, path: Path) -> None:
        self._vol3 = _load_vol3_profile(path)

    def fields(
        self, user_types: dict[str, Any], struct_name: str
    ) -> dict[str, dict[str, Any]]:
        """Flattened members of one struct, keyed by name."""
        members = flatten_isf_fields(user_types, struct_name)
        if self._vol3 is None:
            return members
        authoritative = self._vol3.flat_offsets(struct_name)
        if authoritative is None:
            return members
        return {
            name: {**member, "offset": authoritative.get(name, member.get("offset", -1))}
            for name, member in members.items()
        }


def _load_vol3_profile(path: Path) -> Any | None:
    """Volatility's view of a profile, or None when the fork is unavailable."""
    try:
        from isf_flatten import Vol3ProfileUnavailableError, load_profile
    except ImportError:
        return None
    try:
        return load_profile(str(path.resolve()))
    except Vol3ProfileUnavailableError as exc:
        print(f"  ! Volatility unavailable, using in-tree flattener: {exc}", file=sys.stderr)
        return None
    except Exception as exc:  # a malformed profile should not abort the run
        print(f"  ! Could not load {path.name} via Volatility: {exc}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# Discrepancy classification
# ---------------------------------------------------------------------------


def _classify_discrepancy(
    struct_name: str,
    field_name: str,
    pak_field: dict[str, Any],
    gt_field: dict[str, Any],
) -> FieldDiscrepancy:
    """Classify a field disagreement into a discrepancy category."""
    pak_offset = pak_field.get("offset", -1)
    gt_offset = gt_field.get("offset", -1)

    pak_type = pak_field.get("type", {})
    gt_type = gt_field.get("type", {})

    # Bitfield encoding: same offset but different bit_position/bit_length
    if pak_offset == gt_offset:
        pak_bp = pak_type.get("bit_position")
        gt_bp = gt_type.get("bit_position")
        if pak_bp is not None or gt_bp is not None:
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="bitfield_encoding",
                detail=(
                    f"pak bit_position={pak_bp} vs gt bit_position={gt_bp}"
                ),
            )
        # Type name difference at same offset
        pak_kind = pak_type.get("kind", pak_type.get("type_name", ""))
        gt_kind = gt_type.get("kind", gt_type.get("type_name", ""))
        if pak_kind != gt_kind:
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="typedef_resolution",
                detail=f"pak type={pak_kind} vs gt type={gt_kind}",
            )

    # Offset mismatch
    if pak_offset != gt_offset:
        # Check if it looks like padding
        if "pad" in field_name.lower() or "__reserved" in field_name.lower():
            return FieldDiscrepancy(
                struct_name=struct_name,
                field_name=field_name,
                kind="padding",
                detail=f"pak offset={pak_offset} vs gt offset={gt_offset}",
            )
        return FieldDiscrepancy(
            struct_name=struct_name,
            field_name=field_name,
            kind="offset_mismatch",
            detail=f"pak offset={pak_offset} vs gt offset={gt_offset}",
        )

    return FieldDiscrepancy(
        struct_name=struct_name,
        field_name=field_name,
        kind="other",
        detail=f"pak={pak_field} vs gt={gt_field}",
    )


def _is_anonymous_naming_issue(
    struct_name: str,
    pak_fields: dict[str, Any],
    gt_fields: dict[str, Any],
    pak_only: set[str],
    gt_only: set[str],
) -> list[FieldDiscrepancy]:
    """Detect anonymous struct/union naming differences.

    Pakunoda and dwarf2json may name anonymous members differently
    (e.g. ``__anon_0`` vs ``field_0x10``).  Check if unmatched fields
    on each side have the same offset, suggesting a naming difference.
    """
    discrepancies: list[FieldDiscrepancy] = []
    gt_by_offset: dict[int, str] = {}
    for name in gt_only:
        off = gt_fields[name].get("offset", -1)
        if off >= 0:
            gt_by_offset[off] = name

    for pak_name in sorted(pak_only):
        pak_off = pak_fields[pak_name].get("offset", -1)
        if pak_off in gt_by_offset:
            gt_name = gt_by_offset[pak_off]
            discrepancies.append(FieldDiscrepancy(
                struct_name=struct_name,
                field_name=pak_name,
                kind="anonymous_naming",
                detail=f"pak '{pak_name}' vs gt '{gt_name}' at offset {pak_off}",
            ))
    return discrepancies


# ---------------------------------------------------------------------------
# Core comparison logic
# ---------------------------------------------------------------------------


def compare_structs(
    struct_name: str,
    pak_fields: dict[str, dict[str, Any]],
    gt_fields: dict[str, dict[str, Any]],
    pak_size: int,
    gt_size: int,
) -> tuple[StructAgreement, list[FieldDiscrepancy]]:
    """Compare one struct between Pakunoda and ground-truth ISFs.

    Takes already-flattened field maps, deliberately: accepting raw struct
    definitions would let a caller compare nested layouts by accident, which is
    the exact defect this comparison exists to detect.
    """
    pak_keys = set(pak_fields)
    gt_keys = set(gt_fields)
    shared_names = pak_keys & gt_keys
    pak_only = pak_keys - gt_keys
    gt_only = gt_keys - pak_keys

    discrepancies: list[FieldDiscrepancy] = []
    matched = 0
    mismatched = 0

    for fname in sorted(shared_names):
        pak_f = pak_fields[fname]
        gt_f = gt_fields[fname]

        pak_offset = pak_f.get("offset", -1)
        gt_offset = gt_f.get("offset", -1)

        if pak_offset == gt_offset:
            matched += 1
        else:
            mismatched += 1
            disc = _classify_discrepancy(struct_name, fname, pak_f, gt_f)
            discrepancies.append(disc)

    # Check for anonymous naming issues among unmatched fields
    anon_discs = _is_anonymous_naming_issue(
        struct_name, pak_fields, gt_fields, pak_only, gt_only,
    )
    discrepancies.extend(anon_discs)

    # Check for fwd tombstone issues (size-0 structs in Pakunoda)
    if pak_size == 0 and gt_size > 0:
        discrepancies.append(FieldDiscrepancy(
            struct_name=struct_name,
            field_name="<struct>",
            kind="fwd_tombstone",
            detail=f"Pakunoda emitted size-0 tombstone, GT size={gt_size}",
        ))

    agreement = StructAgreement(
        name=struct_name,
        total_fields=len(gt_fields),
        matched=matched,
        mismatched=mismatched,
        pak_only_fields=len(pak_only),
        gt_only_fields=len(gt_only),
    )
    return agreement, discrepancies


@dataclass(frozen=True)
class DuplicateNameGroup:
    """One duplicate-name symbol, with both addresses on a common base.

    ``pakunoda_address`` has already had the modal load-base delta removed, so
    comparing it against ``gt_address`` asks the only question worth asking: did
    the reconstruction pick the same instance of this name that DWARF did? A
    whole-image relocation shifts every symbol equally, is absorbed by the modal
    delta, and therefore never appears here.

    ``direction`` is the field that turns a count into a diagnosis. Independent
    ambiguities scatter in both directions; a systematic rule that resolves a
    repeated name to the wrong instance -- last-duplicate-wins, say -- puts every
    one of them on the same side of ground truth.
    """

    name: str
    gt_address: int
    pakunoda_address: int
    delta: int
    direction: Literal["higher", "lower"]

    @property
    def is_higher(self) -> bool:
        """True when Pakunoda placed the symbol above ground truth."""
        return self.direction == "higher"


@dataclass(frozen=True)
class SymbolAgreement:
    """Symbol-table comparison, before and after base normalisation."""

    shared: int
    gt_total: int
    address_matches: int
    modal_delta: int
    normalised_matches: int

    # The residual, attributed. shared == normalised_matches +
    # percpu_mismatches + duplicate_names, so nothing is left unexplained.
    percpu_mismatches: int
    duplicate_names: int

    # The duplicate-name residual itself, not just its size. Sorted by
    # ground-truth address so the population is quotable and stable across runs.
    # len(duplicate_name_groups) == duplicate_names, because `_symbol_deltas`
    # admits only symbols with an integer address on both sides and so nothing
    # reaches `_duplicate_name_groups` that it has to skip.
    duplicate_name_groups: tuple[DuplicateNameGroup, ...] = ()


def _symbol_deltas(
    pak_symbols: dict[str, Any],
    gt_symbols: dict[str, Any],
) -> dict[str, int]:
    """Per-symbol Pakunoda-minus-ground-truth address difference.

    A symbol is admitted only when *both* sides carry an integer ``address``.
    Reading the address through a ``-1`` sentinel instead admitted symbols that
    have no address at all, because ``-1`` passes the integer filter: the symbol
    then reached ``_duplicate_name_groups``, which indexes ``["address"]``
    directly, and one addressless ground-truth symbol aborted the whole corpus
    comparison with ``KeyError: 'address'``. There is nothing to compare for such
    a symbol, so it is skipped here, where the skip also keeps the
    ``shared == normalised + percpu + duplicates`` partition intact.
    """
    deltas: dict[str, int] = {}
    for sym_name in set(pak_symbols) & set(gt_symbols):
        pak_addr = pak_symbols[sym_name].get("address")
        gt_addr = gt_symbols[sym_name].get("address")
        if isinstance(pak_addr, int) and isinstance(gt_addr, int):
            deltas[sym_name] = pak_addr - gt_addr
    return deltas


def _percpu_window(gt_symbols: dict[str, Any]) -> tuple[int, int] | None:
    """Address range ground truth uses for per-CPU symbols, or None.

    dwarf2json emits per-CPU variables at their offset within the
    ``.data..percpu`` section rather than at a linked virtual address, so the
    kernel's own section-bound symbols delimit them. Inclusive of the upper
    bound: ``__per_cpu_end`` is itself one of the section-relative symbols.
    """
    lo = gt_symbols.get("__per_cpu_start", {}).get("address")
    hi = gt_symbols.get("__per_cpu_end", {}).get("address")
    if isinstance(lo, int) and isinstance(hi, int) and lo <= hi:
        return lo, hi
    return None


def _attribute_residual(
    residual: list[str], gt_symbols: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Split disagreeing symbols into per-CPU artefacts and duplicate names.

    Two unrelated causes hide behind one residual count. Per-CPU symbols
    disagree because the two toolchains use different bases for the same
    variable, a defect on the reconstruction side. The rest are file-static
    names that exist several times in one kernel, where kallsyms and DWARF
    legitimately resolve the name to different instances: a ground-truth
    ambiguity that no reconstruction can remove.

    Returns the two name lists rather than their sizes, because the
    duplicate-name population is reported as data and not only as a count.
    """
    window = _percpu_window(gt_symbols)
    if window is None:
        return [], list(residual)
    lo, hi = window
    percpu = [
        name for name in residual if lo <= gt_symbols[name].get("address", -1) <= hi
    ]
    in_percpu = set(percpu)
    return percpu, [name for name in residual if name not in in_percpu]


def _duplicate_name_groups(
    names: list[str],
    per_name_delta: dict[str, int],
    gt_symbols: dict[str, Any],
    modal_delta: int,
) -> tuple[DuplicateNameGroup, ...]:
    """Describe each duplicate-name disagreement on the normalised base.

    ``per_name_delta[name]`` is the raw Pakunoda-minus-ground-truth difference,
    so subtracting the modal delta yields the residual that survives removing
    the load base. That residual is never zero here: a zero-residual symbol
    matched and was never part of the residual set.

    A name whose ground-truth address is missing or non-integer is skipped
    rather than indexed. ``_symbol_deltas`` already refuses such symbols, so this
    is the second of two guards on the same hazard -- but it is the one that
    stands between a malformed ground-truth ISF and a ``KeyError`` that abandons
    every other dump in the corpus run, and a describing figure is worth more
    than an aborted report.
    """
    groups = []
    for name in names:
        gt_address = gt_symbols[name].get("address")
        if not isinstance(gt_address, int):
            continue
        delta = per_name_delta[name] - modal_delta
        groups.append(
            DuplicateNameGroup(
                name=name,
                gt_address=gt_address,
                pakunoda_address=gt_address + delta,
                delta=delta,
                direction="higher" if delta > 0 else "lower",
            )
        )
    return tuple(sorted(groups, key=lambda g: (g.gt_address, g.name)))


def compare_symbols(
    pak_symbols: dict[str, Any],
    gt_symbols: dict[str, Any],
) -> SymbolAgreement:
    """Compare symbol tables, reporting raw and base-normalised agreement.

    Raw equality of absolute virtual addresses conflates two different things:
    a profile that describes the wrong kernel, and one that describes the right
    kernel at a different load address. The second shows up as a single constant
    offset shared by nearly every symbol, so the modal difference is subtracted
    before the normalised count is taken. A correct, correctly-based profile has
    a modal delta of zero and identical raw and normalised counts.

    Whatever still disagrees is attributed rather than left as an unexplained
    remainder; see ``_attribute_residual``.
    """
    per_name = _symbol_deltas(pak_symbols, gt_symbols)
    deltas: Counter[int] = Counter(per_name.values())

    modal_delta = deltas.most_common(1)[0][0] if deltas else 0
    residual = [name for name, d in per_name.items() if d != modal_delta]
    percpu, duplicates = _attribute_residual(residual, gt_symbols)
    groups = _duplicate_name_groups(duplicates, per_name, gt_symbols, modal_delta)

    return SymbolAgreement(
        # len(per_name), not a fresh key intersection: `_symbol_deltas` drops
        # names whose address is not an int on either side, so intersecting the
        # raw dicts again would count those and silently break the
        # shared == normalised + percpu + duplicates partition that the rest of
        # this function reports.
        shared=len(per_name),
        gt_total=len(gt_symbols),
        address_matches=deltas.get(0, 0),
        modal_delta=modal_delta,
        normalised_matches=deltas.get(modal_delta, 0),
        percpu_mismatches=len(percpu),
        duplicate_names=len(duplicates),
        duplicate_name_groups=groups,
    )


def _selected_build(pak_isf: dict[str, Any]) -> str | None:
    """Name of the binary a profile was built from, per its own provenance."""
    linux_meta = pak_isf.get("metadata", {}).get("linux", {})
    sources = linux_meta.get("symbols") or linux_meta.get("types") or []
    if isinstance(sources, list) and sources and isinstance(sources[0], dict):
        name = sources[0].get("name")
        return name if isinstance(name, str) else None
    return None


def _build_matches_banner(
    selected_build: str | None, gt_isf: dict[str, Any]
) -> bool | None:
    """Whether the profile's own provenance agrees with the kernel's banner.

    The single check that distinguishes "reconstructed this kernel" from
    "borrowed a profile for a different build of the same kernel line".

    None when the question cannot be answered: either side missing, or a build
    name that carries no version at all (a bare ``vmlinux``, as emitted when
    the profile was generated from a local kernel image). Undecidable is not
    the same as mismatched.
    """
    if selected_build is None or not re.search(r"\d+\.\d+\.\d+", selected_build):
        return None
    release = _banner_release(gt_isf)
    if release is None:
        return None
    return strip_arch_suffix(release) in selected_build or release in selected_build


def _banner_release(isf: dict[str, Any]) -> str | None:
    """Kernel release token from a profile's linux_banner constant_data."""
    banner = _get_isf_section(isf, "symbols").get("linux_banner", {})
    encoded = banner.get("constant_data")
    if not isinstance(encoded, str):
        return None
    try:
        text = base64.b64decode(encoded).decode("ascii", errors="replace")
    except (ValueError, binascii.Error):
        return None
    match = re.search(r"Linux version (\S+)", text)
    return match.group(1) if match else None


def compare_isfs(pak_path: Path, gt_path: Path) -> ISFComparison:
    """Load and compare two ISF files, returning structured metrics."""
    pak_isf = _load_isf(pak_path)
    gt_isf = _load_isf(gt_path)

    pak_types = _get_isf_section(pak_isf, "user_types")
    gt_types = _get_isf_section(gt_isf, "user_types")

    pak_symbols = _get_isf_section(pak_isf, "symbols")
    gt_symbols = _get_isf_section(gt_isf, "symbols")

    pak_layout = _FlatteningSource(pak_path)
    gt_layout = _FlatteningSource(gt_path)

    shared_type_names = set(pak_types) & set(gt_types)

    struct_agreements: list[StructAgreement] = []
    all_discrepancies: list[FieldDiscrepancy] = []
    total_gt_fields = 0
    total_shared_fields = 0
    offset_matches = 0
    offset_total = 0
    total_gt_only = 0
    total_pak_only = 0
    critical_matches = 0
    critical_total = 0

    # Strict recall counts every ground-truth field, including those in structs
    # the reconstructed profile omits entirely, so denominators come from GT.
    for type_name in sorted(gt_types):
        gt_fields = gt_layout.fields(gt_types, type_name)
        if type_name not in pak_types:
            total_gt_fields += len(gt_fields)
            total_gt_only += len(gt_fields)
            if type_name in FORENSICALLY_TRAVERSED_STRUCTS:
                critical_total += len(gt_fields)
            continue

        pak_fields = pak_layout.fields(pak_types, type_name)
        agreement, discrepancies = compare_structs(
            type_name, pak_fields, gt_fields,
            pak_size=pak_types[type_name].get("size", -1),
            gt_size=gt_types[type_name].get("size", -1),
        )
        struct_agreements.append(agreement)
        all_discrepancies.extend(discrepancies)

        total_gt_fields += agreement.total_fields
        total_shared_fields += agreement.matched + agreement.mismatched
        offset_matches += agreement.matched
        offset_total += agreement.matched + agreement.mismatched
        total_gt_only += agreement.gt_only_fields
        total_pak_only += agreement.pak_only_fields
        if type_name in FORENSICALLY_TRAVERSED_STRUCTS:
            critical_matches += agreement.matched
            critical_total += agreement.total_fields

    symbols = compare_symbols(pak_symbols, gt_symbols)
    selected_build = _selected_build(pak_isf)

    gt_type_count = len(gt_types)
    return ISFComparison(
        pak_path=str(pak_path),
        gt_path=str(gt_path),
        pak_type_count=len(pak_types),
        gt_type_count=gt_type_count,
        shared_structs=len(shared_type_names),
        type_coverage=round(_ratio(len(shared_type_names), gt_type_count), 4),
        total_gt_fields=total_gt_fields,
        total_shared_fields=total_shared_fields,
        field_coverage=round(_ratio(total_shared_fields, total_gt_fields), 4),
        offset_matches=offset_matches,
        offset_total=offset_total,
        offset_agreement=round(_ratio(offset_matches, offset_total), 4),
        strict_recall=round(_ratio(offset_matches, total_gt_fields), 4),
        critical_strict_matches=critical_matches,
        critical_strict_total=critical_total,
        critical_strict_recall=round(_ratio(critical_matches, critical_total), 4),
        total_gt_only_fields=total_gt_only,
        total_pak_only_fields=total_pak_only,
        pak_symbol_count=len(pak_symbols),
        gt_symbol_count=symbols.gt_total,
        shared_symbols=symbols.shared,
        symbol_address_matches=symbols.address_matches,
        symbol_agreement=round(_ratio(symbols.address_matches, symbols.shared), 4),
        symbol_modal_delta=symbols.modal_delta,
        symbol_normalised_matches=symbols.normalised_matches,
        symbol_agreement_normalised=round(
            _ratio(symbols.normalised_matches, symbols.shared), 4
        ),
        symbol_recall=round(_ratio(symbols.normalised_matches, symbols.gt_total), 4),
        symbol_percpu_mismatches=symbols.percpu_mismatches,
        duplicate_symbol_names=symbols.duplicate_names,
        selected_build=selected_build,
        build_matches_banner=_build_matches_banner(selected_build, gt_isf),
        struct_agreements=tuple(struct_agreements),
        discrepancies=tuple(all_discrepancies),
    )


# ---------------------------------------------------------------------------
# Auto-discovery of ISF pairs
# ---------------------------------------------------------------------------


def discover_pairs(dumps_dir: Path) -> list[tuple[Path, Path]]:
    """Find (pakunoda_isf, ground_truth_isf) pairs in a dumps directory.

    Convention: Pakunoda ISFs are ``<stem>.isf.json``, ground-truth ISFs
    are ``<stem>.gt.isf.json`` or found via the manifest.  Falls back to
    pairing ``.isf.json`` files that share a stem prefix with
    ``*_dwarf2json.isf.json`` or ``*_gt.isf.json``.
    """
    pairs: list[tuple[Path, Path]] = []
    seen_stems: set[str] = set()

    # Strategy 1: Look for explicit gt naming conventions
    for isf_path in sorted(dumps_dir.glob("*.isf.json")):
        name = isf_path.name
        if ".gt.isf.json" in name or "_dwarf2json.isf.json" in name:
            continue  # This is a ground truth file
        stem = name.replace(".isf.json", "")
        if stem in seen_stems:
            continue

        gt_candidates = [
            dumps_dir / f"{stem}.gt.isf.json",
            dumps_dir / f"{stem}_dwarf2json.isf.json",
        ]
        gt_path = next((p for p in gt_candidates if p.exists()), None)
        if gt_path is not None:
            pairs.append((isf_path, gt_path))
            seen_stems.add(stem)

    # Strategy 2: Use manifest.json if present
    manifest_path = dumps_dir.parent / "manifest.json"
    if manifest_path.exists() and not pairs:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for entry in manifest.get("pairs", []):
                pak_rel = entry.get("isf_path")
                # Manifest is relative to project root; adjust to absolute
                if pak_rel:
                    pak_abs = (dumps_dir.parent.parent / pak_rel).resolve()
                    # Look for a ground-truth ISF with matching stem
                    stem = pak_abs.stem.replace(".isf", "")
                    gt_candidates = [
                        pak_abs.parent / f"{stem}.gt.isf.json",
                        pak_abs.parent / f"{stem}_dwarf2json.isf.json",
                    ]
                    gt_path = next((p for p in gt_candidates if p.exists()), None)
                    if gt_path and pak_abs.exists():
                        pairs.append((pak_abs, gt_path))
        except (json.JSONDecodeError, OSError):
            pass

    return pairs


# ---------------------------------------------------------------------------
# LaTeX output
# ---------------------------------------------------------------------------


def _pct(val: float) -> str:
    """Format a fraction as a percentage string.

    Two decimals, deliberately: at one decimal a profile with 28 mismatched
    fields prints as ``100.0\\%``, which is not a claim the data supports.
    """
    return f"{val * 100:.2f}\\%"


def emit_latex_table(comparisons: list[ISFComparison]) -> str:
    """Generate a booktabs-style LaTeX table summarising ISF agreement."""
    rows: list[str] = []
    for cmp in comparisons:
        pak_name = Path(cmp.pak_path).stem.replace(".isf", "")
        rows.append(
            f"  {tex_escape(pak_name)} "
            f"& {cmp.gt_type_count} "
            f"& {_pct(cmp.type_coverage)} "
            f"& {cmp.total_gt_fields} "
            f"& {_pct(cmp.offset_agreement)} "
            f"& {_pct(cmp.strict_recall)} "
            f"& {_pct(cmp.critical_strict_recall)} "
            f"& {cmp.total_gt_only_fields} "
            f"& {cmp.gt_symbol_count} "
            f"& {_pct(cmp.symbol_agreement_normalised)} "
            f"& {_pct(cmp.symbol_recall)} "
            f"& {cmp.duplicate_symbol_names} \\\\"
        )

    return (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{ISF agreement: Pakunoda vs.\\ dwarf2json ground truth. "
        "Offset agreement ranges over field names present in both profiles; "
        "strict recall ranges over all ground-truth fields, counting only "
        "those present at the correct offset. Critical restricts strict recall "
        "to the "
        f"{len(FORENSICALLY_TRAVERSED_STRUCTS)}"
        " structs Volatility's Linux plugins traverse. "
        # Interpolated, never paraphrased: the constant exists so this
        # criterion cannot drift between the source, the JSON and the paper.
        f"{tex_escape(CRITICAL_STRUCT_CRITERION)} "
        "GT-only counts ground-truth fields the reconstructed profile omits. "
        "Symbol agreement is measured after removing a constant "
        "virtual-address base. "
        f"{tex_escape(METRIC_NOTES['symbol_recall'])} Dup.\\ "
        "counts names kallsyms and DWARF resolve to different file-static "
        "instances, a ground-truth ambiguity that bounds attainable "
        "agreement.}\n"
        "\\label{tab:isf-agreement}\n"
        "\\begin{tabular}{lrrrrrrrrrrr}\n"
        "\\toprule\n"
        r"\textbf{Dump} & \textbf{GT Types} & \textbf{Type Cov.} "
        r"& \textbf{GT Fields} & \textbf{Offset Agr.} & \textbf{Strict} "
        r"& \textbf{Critical} & \textbf{GT-only} "
        r"& \textbf{GT Syms} & \textbf{Sym Agr.} & \textbf{Sym Recall} "
        r"& \textbf{Dup.} \\" + "\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table*}\n"
    )


def emit_discrepancy_summary(comparisons: list[ISFComparison]) -> str:
    """Generate a LaTeX table summarising discrepancy categories."""
    kind_counts: Counter[str] = Counter(
        disc.kind for cmp in comparisons for disc in cmp.discrepancies
    )

    if not kind_counts:
        return "% No discrepancies found.\n"

    rows: list[str] = []
    for kind in sorted(kind_counts):
        rows.append(f"  {tex_escape(kind)} & {kind_counts[kind]} \\\\")

    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Discrepancy classification across all ISF comparisons.}\n"
        "\\label{tab:discrepancy-classes}\n"
        "\\begin{tabular}{lr}\n"
        "\\toprule\n"
        r"\textbf{Category} & \textbf{Count} \\" + "\n"
        "\\midrule\n"
        + "\n".join(rows) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------


def comparisons_to_dict(comparisons: list[ISFComparison]) -> dict[str, Any]:
    """Serialise comparisons to a JSON-friendly dict.

    Keys are only ever added, never renamed or removed: the report is read by
    downstream tooling that must keep working across runs.
    """
    return {
        "timestamp": utc_timestamp(),
        "num_comparisons": len(comparisons),
        "critical_struct_criterion": CRITICAL_STRUCT_CRITERION,
        "critical_structs": list(FORENSICALLY_TRAVERSED_STRUCTS),
        "metric_notes": METRIC_NOTES,
        "comparisons": [asdict(cmp) for cmp in comparisons],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare Pakunoda ISFs against dwarf2json ground-truth ISFs.",
    )
    parser.add_argument(
        "--pairs",
        nargs="+",
        type=Path,
        default=None,
        help=(
            "Pairs of (pakunoda_isf, gt_isf) paths. "
            "Must be an even number of paths."
        ),
    )
    parser.add_argument(
        "--dumps-dir",
        type=Path,
        default=None,
        help=(
            "Auto-discover ISF pairs in this directory. "
            "Looks for <stem>.isf.json + <stem>.gt.isf.json naming."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("experiments/isf_agreement_results"),
        help="Output directory for JSON report and LaTeX tables",
    )
    parser.add_argument(
        "--top-discrepancies",
        type=int,
        default=20,
        help="Number of top discrepant structs to report in detail (default: 20)",
    )
    return parser.parse_args()


def _wrap_note(key: str, indent: str = "    ") -> str:
    """One metric gloss, wrapped for a terminal."""
    body = textwrap.fill(
        METRIC_NOTES[key], width=76, initial_indent=indent, subsequent_indent=indent
    )
    return f"  {key}:\n{body}"


def _metric_legend() -> str:
    """Legend printed with every run so the numbers are not read naked."""
    notes = "\n".join(_wrap_note(key) for key in METRIC_NOTES)
    return f"\nHow to read these numbers\n{notes}\n"


def main() -> None:
    args = parse_args()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    pairs: list[tuple[Path, Path]] = []

    if args.pairs:
        if len(args.pairs) % 2 != 0:
            print(
                "Error: --pairs requires an even number of paths "
                "(pakunoda_isf gt_isf pairs).",
                file=sys.stderr,
            )
            sys.exit(1)
        for i in range(0, len(args.pairs), 2):
            pairs.append((args.pairs[i], args.pairs[i + 1]))
    elif args.dumps_dir:
        pairs = discover_pairs(args.dumps_dir.resolve())
    else:
        # Default: try auto-discovery in standard location
        default_dir = Path("experiments/dumps/acquired").resolve()
        if default_dir.exists():
            pairs = discover_pairs(default_dir)

    if not pairs:
        print(
            "No ISF pairs found. Use --pairs or --dumps-dir to specify.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Comparing {len(pairs)} ISF pair(s) ...", file=sys.stderr)
    print(_metric_legend(), file=sys.stderr)

    comparisons: list[ISFComparison] = []
    for pak_path, gt_path in pairs:
        print(f"  {pak_path.name} vs {gt_path.name} ...", file=sys.stderr)
        cmp = compare_isfs(pak_path, gt_path)
        comparisons.append(cmp)

        # Print per-pair summary to stderr. Strict recall is shown next to
        # offset agreement because the gap between them is the finding.
        print(
            f"    types: {cmp.shared_structs}/{cmp.gt_type_count} "
            f"({cmp.type_coverage:.2%}), "
            f"offset agreement: {cmp.offset_agreement:.2%}, "
            f"strict recall: {cmp.strict_recall:.2%} "
            f"(critical {cmp.critical_strict_recall:.2%}), "
            f"GT-only fields: {cmp.total_gt_only_fields}",
            file=sys.stderr,
        )
        print(
            f"    symbol agreement: {cmp.symbol_agreement:.2%} raw, "
            f"{cmp.symbol_agreement_normalised:.2%} after removing base "
            f"{cmp.symbol_modal_delta:+#x} "
            f"(residual: {cmp.symbol_percpu_mismatches} per-CPU, "
            f"{cmp.duplicate_symbol_names} duplicate names)",
            file=sys.stderr,
        )
        print(
            f"    symbol recall:    {cmp.symbol_recall:.2%} "
            f"({cmp.symbol_normalised_matches}/{cmp.gt_symbol_count}) "
            f"— kernel config, not reconstruction quality",
            file=sys.stderr,
        )
        if cmp.build_matches_banner is False:
            print(
                f"    ! profile provenance '{cmp.selected_build}' does not match "
                f"the kernel's own banner — a borrowed profile for another build",
                file=sys.stderr,
            )

    # Write JSON report
    json_path = output_dir / "isf_agreement.json"
    json_path.write_text(
        json.dumps(comparisons_to_dict(comparisons), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"\nJSON report: {json_path}", file=sys.stderr)

    # Write LaTeX tables
    agreement_tex = output_dir / "isf_agreement.tex"
    agreement_tex.write_text(
        emit_latex_table(comparisons),
        encoding="utf-8",
    )
    print(f"LaTeX agreement table: {agreement_tex}", file=sys.stderr)

    discrepancy_tex = output_dir / "discrepancy_classes.tex"
    discrepancy_tex.write_text(
        emit_discrepancy_summary(comparisons),
        encoding="utf-8",
    )
    print(f"LaTeX discrepancy table: {discrepancy_tex}", file=sys.stderr)

    # Print top discrepant structs to stdout
    all_agreements = [
        sa for cmp in comparisons for sa in cmp.struct_agreements
    ]
    worst = sorted(all_agreements, key=lambda s: s.mismatched, reverse=True)
    top_n = worst[: args.top_discrepancies]

    if top_n and top_n[0].mismatched > 0:
        print(f"\nTop {len(top_n)} most discrepant structs:")
        for sa in top_n:
            if sa.mismatched == 0:
                break
            print(
                f"  {sa.name}: {sa.matched}/{sa.total_fields} matched, "
                f"{sa.mismatched} mismatched, "
                f"{sa.gt_only_fields} GT-only, "
                f"{sa.pak_only_fields} Pak-only"
            )
    else:
        print("\nAll shared fields have matching offsets.")


if __name__ == "__main__":
    main()
