"""No-BTF fallback profile selection.

When a memory dump lacks embedded BTF metadata, these functions select the
closest pre-built ISF profile from a local manifest, optionally augmenting
the profile's static symbols with live kallsyms extracted from the dump.
"""

from __future__ import annotations

import base64
import difflib
import json
import logging
import os
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

from pakunoda.arch.detection import detect_configured_arch_from_banner
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.machine import read_machine
from pakunoda.arch.registry import canonical_arch_name
from pakunoda.core.deshift import (
    KASLR_SHIFT_KEY,
    DeshiftReport,
    apply_report,
    base_frame_is_link,
    deshift_and_report,
    donor_link_addresses_are_safe,
    format_anomaly_warnings,
    format_drop_warnings,
    live_frame_corrected,
    live_symbol_frame,
    measured_kaslr_shift,
)
from pakunoda.core.isf_descriptors import SECTION_NAMES
from pakunoda.core.isf_io import read_isf
from pakunoda.core.symbol_invariants import (
    find_layout_anomalies,
    omit_anomalous_symbols,
)
from pakunoda.core.version_utils import (
    VERSION_UNAVAILABLE,
    Release,
    abi_distance,
    extract_abi_build,
    extract_patch_variant,
    parse_kernel_version,
    strip_arch_suffix,
)
from pakunoda.core.vmcoreinfo import RunningKernelNote
from pakunoda.core.vol3_contract import (
    VOID_TYPE,
    applicable_forms,
    resolve_symbol_type,
)
from pakunoda.donor_crc_index import (
    CERTIFIABLE_STRUCTS,
    CRC_ANCHOR_NAMES,
    CrcCandidate,
    CrcCertification,
    CrcDonorRow,
    StructCertificate,
    certify,
)
from pakunoda.donor_data_symbols import (
    DERIVABLE_DATA_SYMBOLS,
    CarriedSymbols,
    Derivation,
    capped,
    carry_donor_pkmap_count,
    carry_donor_symbols,
    derive_donor_data_symbols,
)
from pakunoda.errors import NotAnISFError, ScanTimeoutError
from pakunoda.generators.isf_generator import (
    PKMAP_COUNT_SYMBOL,
    pkmap_count_descriptor,
)
from pakunoda.init_task import (
    COMM_TO_PID_DISTANCE_RANGE,
    TaskStructLayout,
    find_init_task_blind,
    resolve_init_task_from_comm_hits,
)
from pakunoda.kallsyms_anchors import merge_kallsyms_anchors
from pakunoda.pipeline_stages.keys import (
    BANNER_COPY_KEY,
    BANNER_COPY_RESELECTED_WARNING,
    DONOR_RELEASE_KEY,
    KALLSYMS_TABLE_CENSUS_KEY,
)
from pakunoda.profile_probe import (
    ProbeVerdict,
    max_physical_address,
    probe_profile,
    resolve_init_task_phys,
)
from pakunoda.recovery.kcrctab import KCRCTAB_KEY, KcrctabFacts
from pakunoda.scanners.kallsyms_regime import census_of
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import SELECTED_BY_AGREEMENT, choose_banner_copy

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import BTFHint

    # `donor_fetch` imports this module, so the only import of it that can
    # live at module level is one that never runs. Every use of it below is
    # an annotation, and `from __future__ import annotations` keeps those
    # unevaluated; the two runtime uses take function-local imports, the
    # same way `_selectable_profiles` reaches `donor_index`.
    from pakunoda.donor_fetch import FetchOutcome

logger = logging.getLogger(__name__)

#: Environment variable naming the root of the donor profile cache.
#:
#: An environment variable rather than a CLI flag: nothing on the path that
#: resolves these constants is handed a `PakunodaConfig`, and the cache is a
#: property of the machine the tool runs on rather than of any one invocation.
CACHE_DIR_ENV_VAR = "PAKUNODA_CACHE_DIR"

#: Where the cache lives when `CACHE_DIR_ENV_VAR` says nothing.
DEFAULT_CACHE_ROOT = Path.home() / ".cache/pakunoda"


def _cache_root() -> Path:
    """Resolve the donor cache root, honouring `CACHE_DIR_ENV_VAR`.

    An unset, empty or whitespace-only value means "unset", so exporting the
    variable empty falls back to the default rather than to the working
    directory. ``~`` is expanded; the path is deliberately not resolved, so a
    symlinked default root is reported as configured, not as its target.
    """
    configured = os.environ.get(CACHE_DIR_ENV_VAR, "").strip()
    if not configured:
        return DEFAULT_CACHE_ROOT
    return Path(configured).expanduser()


#: Read once, at import. Setting the variable after `pakunoda` is imported has
#: no effect; tests rebind the two constants below directly instead.
#:
#: Public because other modules (`donor_index.CACHE_INDEX_PATH`) derive their
#: own cache paths from the root, not from the manifest's location.
CACHE_ROOT = _cache_root()

PROFILE_MANIFEST_PATH = CACHE_ROOT / "profile_manifest.json"
ISF_CACHE_DIR = CACHE_ROOT / "isf_profiles"


# ------------------------------------------------------------------
# DRY helper: kallsyms extraction + KASLR de-shifting
# ------------------------------------------------------------------


#: How a caller offers a KASLR slide this module cannot measure itself.
#:
#: A self-relative kallsyms table decodes straight into the link frame, so
#: `deshift_and_report` measures a shift of zero; the real slide is stated in
#: the vmcoreinfo note, which the pipeline reads. A callback keeps vmcoreinfo
#: out of this module (`pipeline` imports it), and the gate on the note needs
#: the scan's metadata, which exists only after the scan runs here.
#: Called with ``(symbols, scan_metadata)``; answers the slide, or ``None``.
LinkFrameSlideSource = Callable[[Mapping[str, int], Mapping[str, Any]], "int | None"]


@dataclass(frozen=True)
class KallsymsExtraction:
    """One kallsyms scan: the recovered symbols, its de-shift report and metadata."""

    #: De-shifted symbols, in the link frame Volatility expects. Empty when the
    #: scan found no table.
    symbols: dict[str, int]
    kaslr_shift: int
    #: Base provenance and layout anomalies. None when no table was found, or
    #: when no architecture was supplied to de-shift against -- which is what
    #: lets a caller tell "scanned, found nothing" from "found a table with no
    #: anomalies".
    report: DeshiftReport | None = None
    #: The winning `ScanResult`'s metadata, including the kallsyms table
    #: anchors. It is not published into `result.scan_results`, so this is
    #: the only way downstream code reaches it.
    metadata: Mapping[str, Any] = field(default_factory=dict)


def no_kallsyms() -> KallsymsExtraction:
    """A fresh "found no table" result.

    A function, not a constant: `merge_kallsyms_anchors` gap-fills into
    `symbols`, so a shared instance could leak one dump's anchors into later
    results.
    """
    return KallsymsExtraction(symbols={}, kaslr_shift=0)


def extract_and_deshift_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    banner_hints: list[int],
    btf_hints: Sequence[BTFHint] | None = None,
    kernel_version: str = "",
    *,
    link_frame_slide: LinkFrameSlideSource | None = None,
    deadline: Deadline | None = None,
    running_kernel: RunningKernelNote | None = None,
    running_anchor_phys: int | None = None,
    vmcoreinfo_note: RunningKernelNote | None = None,
) -> KallsymsExtraction:
    """Extract kallsyms from *dump* and de-shift KASLR.

    Returns a fresh `no_kallsyms()` when no table is found; `ScanTimeoutError`
    propagates, since a timeout is not an extraction failure. *btf_hints* are
    `BTFHint`s because the scanner keeps the `MAX_BTF_HINTS` largest;
    *banner_hints* are physical offsets. *link_frame_slide* is consulted only
    for a link-frame decode (`LinkFrameSlideSource`). The remaining keywords
    (`running_kernel_hints`, `vmcoreinfo_note_hint`) and *kernel_version*,
    which separates link bases the address bits cannot, go to the scanner.
    """
    ks = KallsymsScanner(
        banner_phys_hints=banner_hints,
        btf_phys_hints=btf_hints if btf_hints is not None else [],
        kernel_version=kernel_version,
        running_kernel=running_kernel,
        running_anchor_phys=running_anchor_phys,
        vmcoreinfo_note=vmcoreinfo_note,
    )
    scanned = _scan_kallsyms_table(ks, dump, arch, config, deadline)
    if scanned is None:
        return no_kallsyms()
    syms, scan_metadata = scanned

    # De-shift KASLR: Vol3 expects base addresses. Without an architecture
    # there is no way to tell an address from a per-CPU offset, so the table is
    # passed through untouched.
    if arch is None:
        return KallsymsExtraction(syms, 0, metadata=scan_metadata)
    return _deshift_extraction(syms, arch, scan_metadata, link_frame_slide)


def _scan_kallsyms_table(
    ks: KallsymsScanner,
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    deadline: Deadline | None,
) -> tuple[dict[str, int], Mapping[str, Any]] | None:
    """Run *ks* and answer ``(symbols, metadata)``, or None when it found no table."""
    if not ks.can_run(dump, arch):
        return None

    ks_results = ks.scan(dump, arch, config, deadline)
    if not ks_results:
        return None

    scan_metadata = ks_results[0].metadata
    syms = scan_metadata.get("symbols", {})
    if not isinstance(syms, dict) or not syms:
        return None
    return syms, scan_metadata


def _deshift_extraction(
    syms: dict[str, int],
    arch: ArchDefinition,
    scan_metadata: Mapping[str, Any],
    link_frame_slide: LinkFrameSlideSource | None,
) -> KallsymsExtraction:
    """De-shift *syms* against *arch*, offering a link-frame slide when one applies.

    The frame test is the scan's own report of its decode base;
    `deshift_and_report` additionally requires its own shift to read zero.
    """
    offered_slide = (
        link_frame_slide(syms, scan_metadata)
        if link_frame_slide is not None and base_frame_is_link(scan_metadata)
        else None
    )
    report = deshift_and_report(syms, arch, scan_metadata, link_frame_slide=offered_slide)
    return KallsymsExtraction(report.symbols, report.kaslr_shift, report, scan_metadata)


# ------------------------------------------------------------------
# Profile selection helpers
# ------------------------------------------------------------------


# Distro labels used by the profile corpus, matched against banner text.
# Order matters: Kali banners also say "Debian", and the enterprise rebuilds
# all mention ".el<N>", so the most specific needle has to win. "cloudlinux"
# marks AlmaLinux builds. Rebuilds naming no distributor stay unattributed:
# None only forgoes a scoring bonus, a guess would mis-rank. The RHEL and SUSE
# rows come last because CentOS and Rocky gcc strings say "(Red Hat ...)";
# Fedora's does too, which labels it RHEL -- harmless, since no donor carries
# that label and the CRC provenance cap errs on the safe side.
_DISTRO_PATTERNS: tuple[tuple[str, str], ...] = (
    ("kali", "KaliLinux"),
    ("almalinux", "AlmaLinux"),
    ("cloudlinux", "AlmaLinux"),
    ("rocky", "RockyLinux"),
    ("centos", "CentOS"),
    ("ubuntu", "Ubuntu"),
    ("debian", "Debian"),
    ("red hat", "RHEL"),
    ("redhat", "RHEL"),
    ("suse", "SUSE"),
)

#: The distro labels whose kernels keep a modversions CRC stable across kABI
#: edits, so an equal CRC is observed rather than constructed evidence there
#: (`_crc_tier_cap`).
KABI_DISTROS: frozenset[str] = frozenset({"RHEL", "CentOS", "RockyLinux", "AlmaLinux", "SUSE"})


def _load_manifest_profiles() -> list[dict[str, Any]]:
    """Read the profile manifest, returning an empty list on any failure."""
    if not PROFILE_MANIFEST_PATH.exists():
        logger.warning("Profile manifest not found at %s", PROFILE_MANIFEST_PATH)
        return []

    try:
        with PROFILE_MANIFEST_PATH.open(encoding="utf-8") as f:
            manifest = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        logger.warning("Failed to load profile manifest: %s", e)
        return []

    profiles: list[dict[str, Any]] = manifest.get("profiles", [])
    return profiles


#: Identity of one manifest entry: the resolved path of the file it names, as
#: a string. A value rather than the dict's `id`, because the manifest is
#: re-read on every selection.
DonorKey = str


def _profile_isf_path(profile: Mapping[str, Any]) -> Path | None:
    """Where a manifest entry's ISF lives, via `resolve_profile_isf_path`."""
    return resolve_profile_isf_path(
        str(profile.get("filename") or ""),
        str(profile.get("isf_path") or "") or None,
    )


def _donor_key(profile: Mapping[str, Any]) -> DonorKey:
    """Which on-disk donor a manifest entry names, as a comparable value.

    Keyed on the resolved path, so a relative and an absolute spelling of one
    file are one donor. Entries naming no file share one key: none can load.
    """
    path = _profile_isf_path(profile)
    return str(path) if path is not None else "<no file named>"


def _donor_display_name(profile: Mapping[str, Any]) -> str:
    """What to call a donor in a message: its ``filename``, else its ``isf_path``."""
    return str(profile.get("filename") or profile.get("isf_path") or "?")


def normalise_banner(banner: str | bytes) -> str:
    """Canonical form for banner comparison: decoded, NUL- and space-trimmed."""
    if isinstance(banner, bytes):
        banner = banner.decode("ascii", errors="replace")
    return banner.replace("\x00", "").strip()


def distro_from_banner(banner: str | bytes | None) -> str | None:
    """Map a kernel banner to the profile corpus' distro label."""
    if not banner:
        return None
    text = normalise_banner(banner).lower()
    for needle, distro in _DISTRO_PATTERNS:
        if needle in text:
            return distro
    return None


def _profile_arch(profile: dict[str, Any]) -> str | None:
    """Architecture a corpus profile was built for.

    Prefers the manifest's own ``arch`` field, and otherwise sniffs every path
    component for a known architecture (absolute paths put it at no fixed depth).
    """
    declared = profile.get("arch")
    # `read_machine`, not `canonical_arch_name`: only it knows the ARM `l`/`b`
    # suffixes and the IA-32 family (`armv7b`, `i586`). A None here would reach
    # `_arch_compatible`'s permissive branch and admit a foreign donor.
    if isinstance(declared, str) and (r := read_machine(declared)).arch is not None:
        return r.arch.name
    # The path is only ever a guess, so it keeps the cheap strict lookup: a
    # component that merely looks like an architecture must not be grounds for
    # refusing a donor.
    for part in str(profile.get("path", "")).split("/"):
        if canonical := canonical_arch_name(part):
            return canonical
    return None


def _declared_unmodelled_arch(profile: dict[str, Any]) -> str | None:
    """The architecture a profile *declares* that this build does not model.

    `_profile_arch` returning None is permissive because most manifest entries
    declare no ``arch``; a declared port this build cannot serve must instead
    fail closed. Only the ``arch`` field is consulted, never the path, which is
    a guess; a port name that is not a ``uname -m`` spelling answers None.
    """
    declared = profile.get("arch")
    if not isinstance(declared, str):
        return None
    reading = read_machine(declared)
    return reading.machine if reading.support is ArchSupport.UNIMPLEMENTED else None


def _arch_compatible(dump_arch: str | None, profile: dict[str, Any]) -> bool:
    """Whether a profile may be used for a dump of this architecture.

    Permissive when either side is *unstated*, strict on a known mismatch and
    on a profile built for an architecture this build cannot serve: a silently
    wrong answer is worse than a refusal.
    """
    if _declared_unmodelled_arch(profile) is not None:
        return False
    if dump_arch is None:
        return True
    prof_arch = _profile_arch(profile)
    if prof_arch is None:
        return True
    return canonical_arch_name(dump_arch) == prof_arch


def _banner_similarity(dump_banner: str | None, other: str) -> float:
    """Similarity of two normalised banners, in [0.0, 1.0].

    Distinguishes package builds that share a release token, because the banner
    carries the upstream package version that the token omits.
    """
    if not dump_banner or not other:
        return 0.0
    return difflib.SequenceMatcher(None, dump_banner, other).ratio()


@dataclass(frozen=True)
class _Candidate:
    """A manifest entry with its comparison keys derived once."""

    profile: dict[str, Any]
    release: str
    normalised_release: str
    mmp: str
    mm: str
    variant: str | None
    abi: tuple[int, ...]
    distro: str | None
    banner: str
    filename: str
    #: Filled only by the CRC-certified tier, on the candidate it returns, so
    #: `select_profile_from_manifest` can hand the certification out through
    #: ``crc_sink`` without widening the bare-dict return every caller relies on.
    crc_selection: CrcSelection | None = None


def _to_candidate(profile: dict[str, Any]) -> _Candidate:
    release = str(profile.get("kernel_version", ""))
    mmp = release.split("-")[0]
    return _Candidate(
        profile=profile,
        release=release,
        normalised_release=strip_arch_suffix(release),
        mmp=mmp,
        mm=".".join(mmp.split(".")[:2]),
        variant=extract_patch_variant(release),
        abi=extract_abi_build(release),
        distro=profile.get("distro"),
        banner=normalise_banner(profile.get("banner", "")),
        filename=str(profile.get("filename", "")),
    )


@dataclass(frozen=True)
class _Target:
    """The dump's own identity, against which candidates are compared."""

    release: str
    normalised_release: str
    mmp: str
    mm: str
    variant: str | None
    abi: tuple[int, ...]
    distro: str | None
    banner: str | None
    #: The dump's architecture, as the caller spelled it; the CRC tier narrows
    #: the index by it. None keeps that tier silent, never permissive.
    arch: str | None = None
    #: The dump's own ``__kcrctab`` anchor CRCs (`kcrctab_anchors`), or None
    #: when the carve found no modversions table. The CRC tier runs only when
    #: this is set.
    kcrctab_anchors: Mapping[str, int] | None = None
    #: Donors already found unreadable this walk, as `_donor_key` values. The
    #: ladder's candidates are filtered before a tier sees them; the CRC tier
    #: can name a donor outside that list and so must honour the set itself.
    excluded: frozenset[DonorKey] = frozenset()


def _to_target(
    dump_version: str,
    dump_banner: str | bytes | None,
    *,
    dump_arch: str | None = None,
    kcrctab_anchors: Mapping[str, int] | None = None,
    exclude: Collection[DonorKey] = (),
) -> _Target:
    banner = normalise_banner(dump_banner) if dump_banner else None
    mmp = dump_version.split("-")[0]
    return _Target(
        release=dump_version,
        normalised_release=strip_arch_suffix(dump_version),
        mmp=mmp,
        mm=".".join(mmp.split(".")[:2]),
        variant=extract_patch_variant(dump_version),
        abi=extract_abi_build(dump_version),
        distro=distro_from_banner(banner),
        banner=banner,
        arch=dump_arch,
        kcrctab_anchors=kcrctab_anchors or None,
        excluded=frozenset(exclude),
    )


def _score_candidate(candidate: _Candidate, target: _Target) -> float:
    """Proximity score for a candidate, or 0.0 for a different kernel line."""
    if candidate.mmp == target.mmp:
        score = 50.0
    elif candidate.mm == target.mm:
        score = 30.0
    else:
        return 0.0

    if target.distro is not None and candidate.distro == target.distro:
        score += 25.0
    # Variant equality is scored, not required: with no exact build this path
    # still offers the nearest one, and the structural gate (`probe_profile`)
    # catches a pick that is merely close.
    if candidate.variant == target.variant:
        score += 20.0
    if target.abi and candidate.abi == target.abi:
        score += 15.0
    return score


def _nearest(candidates: list[_Candidate], target: _Target) -> _Candidate:
    """Best of an equally-scored group: nearest ABI, then most similar banner.

    Staged because the banner diff is costly and ABI distance usually breaks
    the tie alone. Falls back to filename so the result never depends on
    manifest ordering.
    """
    distances = {id(c): abi_distance(target.abi, c.abi) for c in candidates}
    nearest = min(distances.values())
    tied = [c for c in candidates if distances[id(c)] == nearest]
    if len(tied) == 1:
        return tied[0]
    return min(
        tied,
        key=lambda c: (-_banner_similarity(target.banner, c.banner), c.filename),
    )


def _select_exact_banner(candidates: list[_Candidate], target: _Target) -> _Candidate | None:
    """T0: the banner names one build uniquely across the whole corpus."""
    if not target.banner:
        return None
    return next((c for c in candidates if c.banner == target.banner), None)


def _select_exact_release(candidates: list[_Candidate], target: _Target) -> _Candidate | None:
    """T1: exact release token, preferring the dump's own distribution.

    Release tokens are not unique -- one can name dozens of package builds of
    the same kernel -- so survivors still have to be ranked.
    """
    exact = [
        c
        for c in candidates
        if c.release == target.release or c.normalised_release == target.normalised_release
    ]
    if not exact:
        return None
    same_distro = [c for c in exact if c.distro == target.distro]
    return _nearest(same_distro or exact, target)


def _select_by_score(candidates: list[_Candidate], target: _Target) -> _Candidate | None:
    """T2/T3: scored proximity, ties broken deterministically."""
    scored = [(score, c) for c in candidates if (score := _score_candidate(c, target))]
    if not scored:
        return None
    best_score = max(score for score, _c in scored)
    return _nearest([c for score, c in scored if score == best_score], target)


@dataclass(frozen=True)
class CrcSelection:
    """The outcome of the CRC-certified tier: one donor and what it proves.

    ``profile`` is the manifest- or catalogue-shaped entry the donor leg loads.
    ``certified_structs`` are the structs some matched anchor covers;
    ``uncertified_structs`` are the certifiable structs none did. ``full_match``
    means every anchor the dump carried matched, the only case in which the
    tier also settles the build flavour (`flavour_certain`).
    """

    row: CrcDonorRow
    profile: dict[str, Any]
    matched_anchors: frozenset[str]
    certified_structs: Mapping[str, StructCertificate]
    uncertified_structs: frozenset[str]
    full_match: bool


def select_crc_certified(
    target_anchors: Mapping[str, int],
    dump_arch: str | None,
    *,
    index: Sequence[CrcDonorRow] | None = None,
    dump_version: str = "",
    dump_banner: str | bytes | None = None,
    candidates: Sequence[_Candidate] | None = None,
    exclude: Collection[DonorKey] = (),
) -> CrcSelection | None:
    """The donor whose anchor CRCs best match the dump's, or None.

    ``init_task`` (which certifies ``task_struct``) must match; ties rank as
    in `_best_certified`. An index row naming one of *candidates* resolves to
    that entry; *exclude* skips donors already found unreadable.
    """
    target = _to_target(
        dump_version,
        dump_banner,
        dump_arch=dump_arch,
        kcrctab_anchors=target_anchors,
        exclude=exclude,
    )
    chosen = _certified_candidate(target, candidates or (), index)
    return None if chosen is None else chosen.crc_selection


def _certified_candidate(
    target: _Target, candidates: Sequence[_Candidate], index: Sequence[CrcDonorRow] | None
) -> _Candidate | None:
    """The best CRC-certified donor for *target*, carrying its `CrcSelection`, or None."""
    certification = certify(target.kcrctab_anchors or {}, target.arch, index=index)
    by_filename = {c.filename: c for c in candidates}
    ranked: list[tuple[_Candidate, CrcCandidate]] = []
    for crc_candidate in certification.candidates:
        if "init_task" not in crc_candidate.matched_anchors:
            continue
        candidate = by_filename.get(crc_candidate.row.filename) or _to_candidate(
            crc_candidate.row.as_profile()
        )
        if _donor_key(candidate.profile) in target.excluded:
            continue
        ranked.append((candidate, crc_candidate))
    if not ranked:
        return None
    candidate, crc_candidate = _best_certified(ranked, target)
    return replace(candidate, crc_selection=_crc_selection(candidate, crc_candidate, certification))


def _best_certified(
    ranked: Sequence[tuple[_Candidate, CrcCandidate]], target: _Target
) -> tuple[_Candidate, CrcCandidate]:
    """Most anchors matched; then proximity score; then `_nearest`."""
    most = max(len(cc.matched_anchors) for _c, cc in ranked)
    top = [(c, cc) for c, cc in ranked if len(cc.matched_anchors) == most]
    scores = {c.filename: _score_candidate(c, target) for c, _cc in top}
    best_score = max(scores.values())
    tied = [(c, cc) for c, cc in top if scores[c.filename] == best_score]
    winner = _nearest([c for c, _cc in tied], target)
    return next((c, cc) for c, cc in tied if c is winner)


def _crc_selection(
    candidate: _Candidate, crc_candidate: CrcCandidate, certification: CrcCertification
) -> CrcSelection:
    return CrcSelection(
        row=crc_candidate.row,
        profile=candidate.profile,
        matched_anchors=crc_candidate.matched_anchors,
        certified_structs=crc_candidate.certified,
        uncertified_structs=CERTIFIABLE_STRUCTS - frozenset(crc_candidate.certified),
        full_match=certification.full_match(crc_candidate),
    )


def _select_crc_certified_tier(candidates: list[_Candidate], target: _Target) -> _Candidate | None:
    """The CRC tier in the ladder's shape; silent without anchor CRCs."""
    if not target.kcrctab_anchors:
        return None
    return _certified_candidate(target, candidates, None)


#: ``PipelineResult.metadata`` key naming the tier that produced the donor.
PROFILE_SELECTION_TIER_KEY = "profile_selection_tier"

#: ``PipelineResult.metadata`` key naming where the donor row came from.
#:
#: `PROFILE_SOURCE_CACHE` for a row out of the operator's own profile manifest,
#: `PROFILE_SOURCE_INDEX` for one out of the catalogue shipped in the wheel.
#: Recorded for every selected donor, fetched or not; only the index source
#: can have involved the network.
PROFILE_SOURCE_KEY = "profile_source"

#: The donor row was already described by this machine's profile manifest.
PROFILE_SOURCE_CACHE = "cache"

#: The donor row came from the shipped `donor_index` catalogue.
PROFILE_SOURCE_INDEX = "index"

#: ``PipelineResult.metadata`` key holding the URL a donor was downloaded from.
#:
#: Written **only** when this run performed the download. Its absence is a
#: statement in its own right -- the donor was already on disk -- so it must
#: never be filled in from a row's derivable upstream URL.
PROFILE_SOURCE_URL_KEY = "profile_source_url"

#: ``PipelineResult.metadata`` key holding the sha256 the fetch computed from
#: the bytes it wrote.
#:
#: Not the provenance hash the ISF carries (that is
#: `pipeline_stages.provenance._donor_file_sha256`, of the file on disk); kept
#: so the two can be compared, since they disagree only if the cache was
#: rewritten between fetch and stamp.
PROFILE_FETCHED_SHA256_KEY = "profile_fetched_sha256"

#: T0: the donor's banner compares equal to the dump's, so the donor is the
#: dump's own build. This is the only tier that compares banners at all.
#:
#: "Compares equal" after `normalise_banner` on both sides, so banners that
#: differ only in NULs, surrounding whitespace or non-ASCII bytes are one.
SELECTION_TIER_EXACT_BANNER = "exact_banner"

#: T1: the release tokens agree, which one token can do for dozens of package
#: builds. The banner was never compared.
SELECTION_TIER_EXACT_RELEASE = "exact_release"

#: The donor's modversions CRC for ``init_task`` -- and as many of the other
#: ten `donor_crc_index.CRC_ANCHOR_NAMES` as it could -- equals the dump's own,
#: carved from its ``__kcrctab``. Equal CRC means the exported symbol's fully
#: expanded type is identical, so the structs those anchors cover are the
#: dump's; the rest are only version-matched (`stamp_type_provenance`).
#: Ranked below the exact tiers by certainty of build identity, but tried
#: first when the dump carries anchor CRCs (`_selection_order`): a proven
#: layout beats a probable one.
SELECTION_TIER_CRC_CERTIFIED = "crc_certified"

#: T2: neither the banner nor the release token matched; scored proximity over
#: the kernel line picked the nearest build.
SELECTION_TIER_NEAREST_BUILD = "nearest_build"

#: The best-effort path, which relaxes even the major.minor requirement.
SELECTION_TIER_CLOSEST_VERSION = "closest_version"

#: No tier was recorded (e.g., the caller passed no sink). Reported rather
#: than guessed, because every other value is a claim.
SELECTION_TIER_UNKNOWN = "unknown"

#: The tiers that establish the donor and the dump share a *build flavour*,
#: as opposed to merely a version.
#:
#: ``LAST_PKMAP`` is ``PTRS_PER_PTE`` (512 with ``CONFIG_X86_PAE``, 1024
#: without), which Volatility's 32-bit stacker reads to choose its paging
#: layer, so it may be carried only from a same-flavour donor. Distributions
#: put the i386 flavour in the release token (``4.19.0-12-686`` vs
#: ``...-686-pae``), so the exact-release and exact-banner tiers settle it;
#: the proximity tiers can cross the flavour boundary.
FLAVOUR_CERTAIN_TIERS: frozenset[str] = frozenset(
    {SELECTION_TIER_EXACT_BANNER, SELECTION_TIER_EXACT_RELEASE}
)


def flavour_certain(tier: str, crc_selection: CrcSelection | None = None) -> bool:
    """Whether *tier* settled the build flavour, given what the CRC tier matched.

    `SELECTION_TIER_CRC_CERTIFIED` qualifies only on a full match: ``init_task``
    alone proves ``task_struct`` and nothing about ``PTRS_PER_PTE``, while
    sharing every anchor's exported type rules out a cross-flavour build.
    Other tiers answer per `FLAVOUR_CERTAIN_TIERS`.
    """
    if tier in FLAVOUR_CERTAIN_TIERS:
        return True
    return (
        tier == SELECTION_TIER_CRC_CERTIFIED
        and crc_selection is not None
        and crc_selection.full_match
    )


def _flavour_settled(tier: str, override: bool | None) -> bool:
    """*override* when the caller settled the flavour itself, else *tier*'s own answer."""
    return flavour_certain(tier) if override is None else override


#: Selection tiers in decreasing certainty, each with the selector that runs it.
_SELECTION_TIERS: tuple[
    tuple[str, Callable[[list[_Candidate], _Target], _Candidate | None]], ...
] = (
    (SELECTION_TIER_EXACT_BANNER, _select_exact_banner),
    (SELECTION_TIER_EXACT_RELEASE, _select_exact_release),
    (SELECTION_TIER_CRC_CERTIFIED, _select_crc_certified_tier),
    (SELECTION_TIER_NEAREST_BUILD, _select_by_score),
)


def _selection_order(
    target: _Target,
) -> tuple[tuple[str, Callable[[list[_Candidate], _Target], _Candidate | None]], ...]:
    """The tiers to try for *target*, in the order to try them.

    With anchor CRCs the CRC tier moves to the front and the rest keep their
    order; without them it is dropped.
    """
    crc = (SELECTION_TIER_CRC_CERTIFIED, _select_crc_certified_tier)
    others = tuple(t for t in _SELECTION_TIERS if t[0] != SELECTION_TIER_CRC_CERTIFIED)
    return (crc, *others) if target.kcrctab_anchors else others


def select_profile_from_manifest(
    dump_version: str,
    dump_banner: str | bytes | None = None,
    dump_arch: str | None = None,
    *,
    tier_sink: list[str] | None = None,
    exclude: Collection[DonorKey] = (),
    kcrctab_anchors: Mapping[str, int] | None = None,
    crc_sink: list[CrcSelection] | None = None,
) -> dict[str, Any] | None:
    """Select the closest pre-built profile for a dump's kernel release.

    Tiers, most certain first: T0 exact banner; T1 exact release token
    (tolerating ``.x86_64``-style suffixes), ranked by distro then nearness;
    T2 scored proximity (``X.Y.Z`` 50 or ``X.Y`` 30, distro 25, patch variant
    20, identical ABI 15); T3 ties break on ABI distance, banner similarity,
    then filename. With *kcrctab_anchors* the CRC-certified tier runs first.

    Args:
        dump_version: The full release token (``4.15.0-212-generic``); the ABI
            number and patch variant are what tell builds of one line apart.
        dump_banner: The dump's banner, for T0 and tie-breaks.
        dump_arch: The dump's architecture; read from *dump_banner* when None.
        tier_sink: Receives the name of the tier that matched.
        exclude: `_donor_key` values of donors already found unreadable. Never
            donors the structural gate refused: that verdict is about the dump.
        kcrctab_anchors: The dump's ``__kcrctab`` CRCs (`kcrctab_anchors`).
        crc_sink: Receives the `CrcSelection` when the CRC tier matched.

    Returns:
        The best manifest entry, or None when no profile shares the dump's
        major.minor or none suits its architecture.
    """
    dump_arch = _arch_or_banner_arch(dump_arch, dump_banner)
    candidates = _compatible_candidates(dump_arch)
    if exclude:
        candidates = [c for c in candidates if _donor_key(c.profile) not in exclude]
    if not candidates and not kcrctab_anchors:
        return None

    target = _to_target(
        dump_version,
        dump_banner,
        dump_arch=dump_arch,
        kcrctab_anchors=kcrctab_anchors,
        exclude=exclude,
    )
    hit = _first_hit(candidates, target)
    if hit is None:
        return None
    tier, candidate = hit
    if tier_sink is not None:
        tier_sink.append(tier)
    if crc_sink is not None and candidate.crc_selection is not None:
        crc_sink.append(candidate.crc_selection)
    return candidate.profile


def _arch_or_banner_arch(dump_arch: str | None, dump_banner: str | bytes | None) -> str | None:
    """*dump_arch*, else the architecture *dump_banner* names, else ``None``.

    Without an architecture every donor is ranked on version alone, so a
    32-bit image could get a 64-bit donor.
    """
    if dump_arch is not None:
        return dump_arch
    return arch_named_by_banner(dump_banner)


def arch_named_by_banner(banner: str | bytes | None) -> str | None:
    """The architecture name *banner* states, or ``None`` when it states none.

    The reading `select_profile_from_manifest` filters on when given no
    architecture; public so ``donor fetch`` reports the same one.
    """
    if not banner:
        return None
    detected = detect_configured_arch_from_banner(normalise_banner(banner))
    return detected.name if detected is not None else None


def _first_hit(candidates: list[_Candidate], target: _Target) -> tuple[str, _Candidate] | None:
    """The first tier of `_selection_order` that names a donor, with the donor."""
    for tier, select in _selection_order(target):
        if (hit := select(candidates, target)) is not None:
            logger.info(
                "Profile selection: %s match for '%s' -> '%s'",
                tier,
                target.release,
                hit.filename or hit.release,
            )
            return tier, hit
    return None


def _selectable_profiles(dump_arch: str | None) -> list[dict[str, Any]]:
    """Every donor row this run may rank: the manifest, or the shipped index.

    The manifest (donor ISFs on this machine) is the only source when it has
    at least one selectable row for *dump_arch*; the shipped `donor_index`
    (donor ISFs that exist upstream) is a fallback, not merged in, so a
    populated cache keeps its selection stable. The trigger is "no compatible
    row", not "no manifest file", because a manifest can lack an architecture.
    `donor_index` imports `CACHE_ROOT` from here, hence the local import.
    """
    manifest = _load_manifest_profiles()
    compatible = _selectable_manifest_rows(manifest, dump_arch)
    if compatible:
        return compatible

    _warn_manifest_lacks_arch(manifest, dump_arch)

    from pakunoda.donor_index import load_index_profiles

    return load_index_profiles(dump_arch)


def _selectable_manifest_rows(
    manifest: list[dict[str, Any]], dump_arch: str | None
) -> list[dict[str, Any]]:
    """The manifest rows that state a version and suit *dump_arch*.

    Both tests belong together: a compatible row with no ``kernel_version`` is
    dropped downstream, so counting it here would suppress the index fallback.
    """
    return [p for p in manifest if p.get("kernel_version") and _arch_compatible(dump_arch, p)]


def _warn_manifest_lacks_arch(manifest: list[dict[str, Any]], dump_arch: str | None) -> None:
    """Say the manifest had rows, none for this machine, before the index is read.

    Counts rows that state a kernel version. Silent on an empty or missing
    manifest: `_load_manifest_profiles` has already said so.
    """
    usable = sum(1 for p in manifest if p.get("kernel_version"))
    if usable:
        logger.warning(
            "Profile manifest has no %s profiles (%d entries, none matching); "
            "consulting the donor index shipped with pakunoda instead",
            dump_arch,
            usable,
        )


def _compatible_candidates(dump_arch: str | None) -> list[_Candidate]:
    """Selectable entries usable for this architecture, keys pre-derived.

    The filtering lives in `_selectable_profiles`, shared with
    `select_closest_profile` so both passes see the same candidates.
    """
    return [
        _to_candidate(profile)
        for profile in _selectable_profiles(dump_arch)
        if profile.get("kernel_version")
    ]


def select_closest_profile(
    dump_version: str,
    dump_arch: str | None = None,
    *,
    exclude: Collection[DonorKey] = (),
) -> dict[str, Any] | None:
    """Find the closest profile even without major.minor match.

    Relaxes `select_profile_from_manifest` by ranking every profile on
    version distance instead of requiring the same X.Y. The architecture
    filter still applies, and candidates come from the same
    `_selectable_profiles`. *exclude* means what it means there.
    """
    profiles = _unexcluded_profiles(dump_arch, exclude)
    if not profiles:
        return None

    from pakunoda.core.version_utils import parse_kernel_version_full

    dump_parts = parse_kernel_version_full(dump_version)
    if dump_parts == (0, 0, 0):
        return None
    nearest = _closest_by_version(profiles, dump_parts)
    if nearest is None:
        return None
    closest, dist = nearest

    logger.info(
        "Closest profile: '%s' (distance %.0f from '%s')",
        closest.get("kernel_version", "?"),
        dist,
        dump_version,
    )
    return closest


def _unexcluded_profiles(
    dump_arch: str | None, exclude: Collection[DonorKey]
) -> list[dict[str, Any]]:
    """`_selectable_profiles` less every donor named in *exclude*."""
    profiles = _selectable_profiles(dump_arch)
    if exclude:
        profiles = [p for p in profiles if _donor_key(p) not in exclude]
    return profiles


def _closest_by_version(
    profiles: list[dict[str, Any]], dump_parts: tuple[int, int, int]
) -> tuple[dict[str, Any], float] | None:
    """The profile nearest *dump_parts* and its distance, or None when none parses."""
    closest = min(
        profiles,
        key=lambda p: _version_distance(dump_parts, p.get("kernel_version", "")),
    )
    dist = _version_distance(dump_parts, closest.get("kernel_version", ""))
    if dist == float("inf"):
        return None
    return closest, dist


def _version_distance(dump_parts: tuple[int, int, int], kv: str) -> float:
    """Weighted major/minor/patch distance from *dump_parts*; inf when *kv* is unparseable."""
    from pakunoda.core.version_utils import parse_kernel_version_full

    parts = parse_kernel_version_full(kv)
    if parts == (0, 0, 0):
        return float("inf")
    return (
        abs(dump_parts[0] - parts[0]) * 10000
        + abs(dump_parts[1] - parts[1]) * 100
        + abs(dump_parts[2] - parts[2])
    )


def resolve_profile_isf_path(filename: str, isf_path: str | None = None) -> Path | None:
    """Resolve which on-disk file a manifest entry's names point at.

    A non-empty *isf_path* wins: relative to ``ISF_CACHE_DIR``, or verbatim
    when absolute (after ``~`` expansion). Else *filename* under
    ``ISF_CACHE_DIR``; with neither, None. Loading and provenance both resolve
    here, so the hash recorded is of the file actually loaded.
    """
    if isf_path:
        candidate = Path(isf_path).expanduser()
        return candidate if candidate.is_absolute() else ISF_CACHE_DIR / candidate
    if filename:
        return ISF_CACHE_DIR / filename
    return None


def load_profile_isf(profile: dict[str, Any]) -> dict[str, Any] | None:
    """Load an ISF JSON dict from the file a manifest entry names.

    The path comes from `resolve_profile_isf_path`; the file may be ``.json``
    or ``.json.xz`` and is read by `core.isf_io.read_isf`, as the CLI reads
    it. A missing or unreadable file (including one that is not an ISF
    object) logs a warning and yields None rather than raising.
    """
    path = _profile_isf_path(profile)
    if path is None:
        return None

    if not path.exists():
        logger.warning("Profile ISF not found: %s", path)
        return None

    try:
        return read_isf(path)
    except NotAnISFError as e:
        logger.warning("Failed to load profile ISF %s: %s", path, e)
        return None


def stamp_banner_constant_data(isf_dict: dict[str, Any], banner_bytes: bytes) -> None:
    """Stamp the dump's actual linux_banner as constant_data in the ISF.

    Vol3 uses linux_banner.constant_data for identifier matching.
    The profile's original banner may differ (different build of the
    same version), so we replace it with the dump's observed banner.
    """
    symbols = isf_dict.get("symbols", {})
    if "linux_banner" in symbols:
        symbols["linux_banner"]["constant_data"] = base64.b64encode(banner_bytes).decode("ascii")


#: ``PipelineResult.metadata`` key holding what `_derive_donor_data_symbols`
#: proved: the displacement it derived, one entry per adopted symbol naming
#: the evidence, and every refusal. Recorded rather than logged so that
#: "none could be verified" and "the donor stated none" stay distinguishable.
DONOR_DATA_SYMBOLS_KEY = "donor_data_symbols"


def _derive_donor_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
) -> Derivation:
    """Adopt the donor's static data symbols that the dump itself confirms.

    *donor_symbols* is the donor's table captured before `_apply_live_kallsyms`
    replaced ``isf_dict["symbols"]``. Gap-fill only; the rules are
    `donor_data_symbols.derive_donor_data_symbols`, and this supplies the
    banner's location and text, the kallsyms KASLR shift, and the live frame.
    Donor addresses are link addresses, so adoption is gated on
    `core.deshift.donor_link_addresses_are_safe`, as `_carry_donor_symbols` is.

    Publishes no metadata when nothing was adopted or refused (the usual case
    with ``CONFIG_KALLSYMS_ALL=y``); the `Derivation` is returned either way
    because `_carry_donor_symbols` gates on its displacement.
    """
    if arch is None:
        return Derivation()
    live_frame = live_symbol_frame(result.metadata)
    derivation = derive_donor_data_symbols(
        dump,
        arch,
        isf_dict,
        donor_symbols,
        banner_phys=settled_banner_phys(result),
        banner_bytes=result.banner_bytes,
        max_phys=max_physical_address(dump),
        measured_slide=measured_kaslr_shift(result.metadata),
        live_frame=live_frame,
    )
    if not derivation.adopted and not derivation.refusals:
        return derivation
    _publish_donor_derivation(result, live_frame, derivation)
    return derivation


def _publish_donor_derivation(result: Any, live_frame: str | None, derivation: Derivation) -> None:
    """Record the derivation, adopt its slide when safe, then warn -- in that order."""
    _record_donor_derivation(result, derivation)
    _adopt_derivation_slide(result, live_frame, derivation)
    _warn_donor_derivation(result, derivation)


def _record_donor_derivation(result: Any, derivation: Derivation) -> None:
    """File *derivation* under `DONOR_DATA_SYMBOLS_KEY`: slide, adoptions, refusals."""
    result.metadata[DONOR_DATA_SYMBOLS_KEY] = {
        "slide": derivation.slide,
        "adopted": {
            name: {"address": symbol.address, "evidence": symbol.evidence}
            for name, symbol in derivation.adopted.items()
        },
        "refusals": list(derivation.refusals),
    }


def _adopt_derivation_slide(result: Any, live_frame: str | None, derivation: Derivation) -> None:
    """Publish the derivation's slide as the run's KASLR shift when safe and unset.

    Gated on `core.deshift.donor_link_addresses_are_safe`. An already-published
    slide stands, even a vmcoreinfo ``KERNELOFFSET`` no witness was compared
    against; a disagreeing witness slide is then ignored, not reported.
    """
    if donor_link_addresses_are_safe(live_frame, derivation.slide):
        result.metadata.setdefault(KASLR_SHIFT_KEY, derivation.slide)


def _warn_donor_derivation(result: Any, derivation: Derivation) -> None:
    """One warning for the adoptions (if any), then one per refusal."""
    if derivation.adopted:
        result.warnings.append(f"Donor data symbols adopted: {derivation.summary()}")
    for refusal in derivation.refusals:
        result.warnings.append(f"Donor data symbol refused: {refusal}")


#: The "we know nothing about this one" marker, which ``_apply_live_kallsyms``
#: treats as worse than a donor's own type; shared with `core.vol3_contract`.
_VOID_TYPE: dict[str, Any] = dict(VOID_TYPE)


@dataclass(frozen=True)
class DonorScope:
    """The kernel a donor profile's own types were built for.

    `core.vol3_contract` answers a symbol-typing question differently per
    release and architecture -- ``kallsyms_num_syms`` narrowed to
    ``unsigned int`` at 4.20, ``mem_section`` gained a pointer indirection at
    4.15, ``vmemmap_base`` is an integer on x86_64 and a pointer on aarch64.
    A type written into a donor's namespace must be scoped to the donor's
    kernel, which differs from the dump's on the proximity tiers.

    Both fields default to "unknown", which every `KernelRange` and every
    architecture scope contains, so an unscoped call tries the alternatives in
    declaration order rather than yielding no type.
    """

    release: Release = VERSION_UNAVAILABLE
    arch: str | None = None


#: The scope a caller that knows no donor supplies. A frozen dataclass, so one
#: shared instance is safe as a default argument.
UNSCOPED_DONOR = DonorScope()


def donor_scope(profile: dict[str, Any], dump_arch: str | None = None) -> DonorScope:
    """The scope of a manifest entry, falling back to the dump's architecture.

    `_arch_compatible` has already refused donors of another architecture, so
    the dump's is a sound stand-in for an entry that names none.
    """
    return DonorScope(
        release=parse_kernel_version(str(profile.get("kernel_version", ""))),
        arch=_profile_arch(profile) or dump_arch,
    )


def _curated_type_for_donor(
    name: str,
    donor_sections: dict[str, Any],
    scope: DonorScope,
    withheld: list[str],
) -> dict[str, Any]:
    """The contract's type for ``name``, or void when the donor cannot define it.

    Scoped to the donor, and given *donor_sections* so an alternative naming a
    struct the donor lacks is skipped. No shape resolver: shapes need the
    dump's own types. Void is safe (Volatility tolerates an untyped address; a
    dangling struct reference raises in the plugin). A name the contract
    typed but the donor could not satisfy is appended to *withheld*.
    """
    if not applicable_forms(name, release=scope.release, arch=scope.arch):
        return dict(_VOID_TYPE)

    curated = resolve_symbol_type(
        name,
        release=scope.release,
        arch=scope.arch,
        sections=donor_sections,
    )
    if curated is not None:
        return curated

    withheld.append(name)
    return dict(_VOID_TYPE)


def _check_merged_anchors(
    result: Any,
    arch: ArchDefinition | None,
    symbols: dict[str, int],
    adopted: set[str],
) -> None:
    """Layout-check the anchors just merged into *symbols*, and drop the convicted.

    The donor leg's counterpart of ``post_merge._check_and_omit_layout_anomalies``:
    the de-shift report judged the table before the merge, so anchors added by
    it would otherwise reach the ISF unchecked. Only names outside *adopted*
    are judged (the merge never overwrites), so no anomaly is reported twice.

    No ``classes`` map is passed, so every anchor is KERNEL_IMAGE, which is
    where the kallsyms tables live. The release is the dump's, not the
    donor's, because these are the dump's own addresses; empty means None.
    """
    if arch is None:
        return
    release = str(getattr(result, "kernel_version", "") or "") or None
    added = {name: symbols[name] for name in symbols.keys() - adopted}
    anomalies = find_layout_anomalies(added, arch, kernel_version=release)
    if not anomalies:
        return
    _, dropped = omit_anomalous_symbols(added, anomalies)
    for warning in format_anomaly_warnings(anomalies) + format_drop_warnings(dropped):
        result.warnings.append(warning)
        logger.warning("%s", warning)
    for anomaly in dropped:
        del symbols[anomaly.symbol]


def _scan_live_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    *,
    report_sink: list[DeshiftReport] | None = None,
    link_frame_slide: LinkFrameSlideSource | None = None,
    deadline: Deadline | None = None,
) -> tuple[dict[str, int], int]:
    """Scan the dump for live kallsyms and de-shift KASLR.

    Separate from `_apply_live_kallsyms` so the table, which anchors init_task
    disambiguation, exists before a donor is chosen. Returns ``({}, 0)`` on
    failure. *report_sink* receives the `DeshiftReport` when a table was
    found; `ScanTimeoutError` propagates.
    """
    banner_hints = [sr.offset for sr in banner_scans(result)]
    t0 = time.monotonic()
    try:
        extraction = _extract_live_kallsyms(
            dump,
            arch,
            config,
            result,
            banner_hints,
            link_frame_slide=link_frame_slide,
            deadline=deadline,
        )
        if extraction is None:
            return {}, 0
        _publish_live_extraction(dump, arch, result, extraction, report_sink)
        return extraction.symbols, extraction.kaslr_shift
    finally:
        _record_live_kallsyms_time(result, t0)


def _extract_live_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    banner_hints: list[int],
    *,
    link_frame_slide: LinkFrameSlideSource | None,
    deadline: Deadline | None,
) -> KallsymsExtraction | None:
    """Run the extraction for `_scan_live_kallsyms`; None when it failed.

    The broad except wraps only the extraction call. `ScanTimeoutError` is
    re-raised ahead of it: caught as a failure, a timeout would yield a
    symbol-less profile reported as complete.
    """
    try:
        return extract_and_deshift_kallsyms(
            dump,
            arch,
            config,
            banner_hints,
            kernel_version=getattr(result, "kernel_version", "") or "",
            link_frame_slide=link_frame_slide,
            deadline=deadline,
            vmcoreinfo_note=vmcoreinfo_note_hint(result),
            **running_kernel_hints(result),
        )
    except ScanTimeoutError:
        raise
    except Exception as exc:
        logger.warning("Kallsyms extraction in profile path failed: %s", exc)
        return None


def _publish_live_extraction(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    extraction: KallsymsExtraction,
    report_sink: list[DeshiftReport] | None,
) -> None:
    """Report the de-shift's anomalies, then gap-fill the decode's anchors.

    No later layout check covers this table, so the de-shift's anomalies are
    reported here; `_check_merged_anchors` judges what the merge adds. Anchors
    must be merged before `_apply_live_kallsyms`, which emits exactly the
    table's keys. Gap-fill only: names kallsyms already states are kept.
    """
    if extraction.report is not None:
        apply_report(result, extraction.report, report_anomalies=True)
        if report_sink is not None:
            report_sink.append(extraction.report)
    _publish_table_census(result, extraction)

    adopted = set(extraction.symbols)
    settle_banner_copy(result, dump, extraction.symbols)
    merge_kallsyms_anchors(
        dump,
        arch,
        extraction.metadata,
        extraction.symbols,
        settled_banner_phys(result),
        result,
    )
    _check_merged_anchors(result, arch, extraction.symbols, adopted)


def _publish_table_census(result: Any, extraction: KallsymsExtraction) -> None:
    """Publish the decoded table's size and data-letter count under `KALLSYMS_TABLE_CENSUS_KEY`.

    The scan's `ScanResult` never reaches ``result.scan_results`` on this path,
    so this is how downstream code tells a text-only table from one that
    merely lacks a name. Nothing is written when there is no census.
    """
    census = census_of(extraction.metadata)
    if census is not None:
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = census


def _record_live_kallsyms_time(result: Any, t0: float) -> None:
    """Charge the live scan's wall time to ``no_btf_live_kallsyms``.

    Runs from a ``finally`` so a failed scan is timed too. On a link-frame
    decode the window includes the vmcoreinfo sweep that `link_frame_slide`
    runs, which is also charged to ``timings["vmcoreinfo"]``; the timing keys
    then do not sum to wall-clock.
    """
    result.timings["no_btf_live_kallsyms"] = time.monotonic() - t0


def _donor_stated_type(donor_symbols: Mapping[str, Any], name: str) -> dict[str, Any] | None:
    """The donor's own descriptor for *name*, or ``None`` when it states none.

    A malformed entry (not a mapping, or a ``type`` that is not a dict) is
    treated as absent, so it degrades to the curated type.
    """
    entry = donor_symbols.get(name)
    if not isinstance(entry, dict):
        return None
    descriptor = entry.get("type")
    return descriptor if isinstance(descriptor, dict) else None


def _donor_leg_symbol_type(
    name: str,
    syms: Mapping[str, int],
    donor_symbols: Mapping[str, Any],
    donor_sections: dict[str, Any],
    scope: DonorScope,
    withheld: list[str],
) -> dict[str, Any]:
    """The type this leg writes for one live-kallsyms symbol.

    Strongest first: `pkmap_count_descriptor` for ``pkmap_count`` (Volatility's
    32-bit stacker reads its ``.type.count`` uncaught, and a donor may type it
    ``void``), then the donor's own non-void type, then `core.vol3_contract`
    scoped to the donor.
    """
    donor_type = _donor_stated_type(donor_symbols, name)
    if name == PKMAP_COUNT_SYMBOL:
        return pkmap_count_descriptor(syms, btf_type=donor_type)
    if donor_type is not None and donor_type != _VOID_TYPE:
        return donor_type
    return _curated_type_for_donor(name, donor_sections, scope, withheld)


def _apply_live_kallsyms(
    isf_dict: dict[str, Any],
    syms: dict[str, int],
    result: Any,
    *,
    scope: DonorScope = UNSCOPED_DONOR,
) -> None:
    """Replace a donor profile's static symbols with the dump's own.

    Mutates *isf_dict* in place; a no-op when *syms* is empty. Types come
    from `_donor_leg_symbol_type` under *scope*; only the donor's ``type`` is
    copied, never its ``constant_data``. The key set is exactly
    ``syms.keys()``: a donor-only name would carry a stale address.
    """
    if not syms:
        return

    withheld: list[str] = []
    isf_dict["symbols"] = _live_symbol_entries(isf_dict, syms, scope, withheld)
    _log_live_injection(syms, withheld)


def _live_symbol_entries(
    isf_dict: dict[str, Any],
    syms: dict[str, int],
    scope: DonorScope,
    withheld: list[str],
) -> dict[str, Any]:
    """One ``{address, type}`` entry per live symbol, typed from the donor or contract."""
    donor_symbols = isf_dict.get("symbols", {})
    donor_sections = {name: isf_dict.get(name) or {} for name in SECTION_NAMES}
    new_symbols: dict[str, Any] = {}
    for name, addr in syms.items():
        symbol_type = _donor_leg_symbol_type(
            name, syms, donor_symbols, donor_sections, scope, withheld
        )
        new_symbols[name] = {"address": addr, "type": symbol_type}
    return new_symbols


def _log_live_injection(syms: dict[str, int], withheld: list[str]) -> None:
    """Log the withheld curated types (if any), then the injection count."""
    if withheld:
        logger.info(
            "No-BTF profile: %d curated symbol type(s) withheld as void "
            "because this donor defines no such type: %s",
            len(withheld),
            ", ".join(sorted(withheld)),
        )

    logger.info(
        "No-BTF profile: %d live kallsyms symbols injected (addresses "
        "replaced; types kept from the donor where informative, else "
        "from the curated known-symbols map)",
        len(syms),
    )


def _install_dump_symbols(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    isf_dict: dict[str, Any],
    syms: dict[str, int],
    profile: dict[str, Any],
    selection_tier: str = SELECTION_TIER_UNKNOWN,
    *,
    flavour_settled: bool | None = None,
) -> None:
    """Give a donor profile the dump's own symbol block, in the working order.

    The order is load-bearing: capture the donor's entries (which
    `_apply_live_kallsyms` replaces); install the live table; gap-fill the
    donor's data symbols and `pkmap_count`; carry the remaining donor names,
    which reads the derivation's slide and refusals; stamp the banner last,
    since on ``CONFIG_KALLSYMS_ALL=n`` the derivation creates ``linux_banner``.

    *selection_tier* decides whether `pkmap_count` may be carried; the default
    `SELECTION_TIER_UNKNOWN` carries nothing.
    """
    donor_symbols = dict(isf_dict.get("symbols") or {})
    _apply_live_kallsyms(
        isf_dict,
        syms,
        result,
        scope=donor_scope(profile, arch.name if arch is not None else None),
    )
    derivation = _derive_donor_data_symbols(dump, arch, result, isf_dict, donor_symbols)
    _carry_donor_pkmap_count(
        result,
        isf_dict,
        donor_symbols,
        selection_tier,
        flavour_settled=_flavour_settled(selection_tier, flavour_settled),
    )
    _carry_donor_symbols(result, isf_dict, donor_symbols, selection_tier, derivation)
    if result.banner_bytes and "symbols" in isf_dict:
        stamp_banner_constant_data(isf_dict, result.banner_bytes)


#: ``PipelineResult.metadata`` key recording what became of the donor's
#: `pkmap_count`, written whenever it was carried or refused, so a refusal is
#: distinguishable from a donor that never stated it.
DONOR_PKMAP_COUNT_KEY = "donor_pkmap_count"


def _carry_donor_pkmap_count(
    result: Any,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    selection_tier: str,
    *,
    flavour_settled: bool,
) -> None:
    """Gap-fill `pkmap_count` from the donor, and file what was decided.

    Refusals reach ``result.warnings``: a wrong count makes Volatility pick
    the wrong paging layer. *flavour_settled* is the caller's `flavour_certain`
    answer, which for the CRC tier depends on how many anchors matched.
    """
    refusals: list[str] = []
    evidence = carry_donor_pkmap_count(
        isf_dict,
        donor_symbols,
        flavour_certain=flavour_settled,
        refusals=refusals,
    )
    if evidence is None and not refusals:
        return
    result.metadata[DONOR_PKMAP_COUNT_KEY] = {
        "carried": evidence is not None,
        "evidence": evidence,
        "refusals": refusals,
        "selection_tier": selection_tier,
    }
    if evidence is not None:
        result.warnings.append(f"Donor pkmap_count carried: {evidence}")
    for refusal in refusals:
        result.warnings.append(f"Donor pkmap_count refused: {refusal}")


#: ``PipelineResult.metadata`` key recording what became of the donor's
#: *remaining* symbols -- everything `_derive_donor_data_symbols` did not
#: individually witness. Always written, so a refusal is distinguishable from
#: a donor that stated nothing.
DONOR_CARRIED_SYMBOLS_KEY = "donor_carried_symbols"


def _carry_donor_symbols(
    result: Any,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    selection_tier: str,
    derivation: Derivation,
) -> None:
    """Gap-fill the donor's remaining names, and file what was decided.

    Gated on identity (`SELECTION_TIER_EXACT_BANNER` only: a release token
    settles layouts, not addresses), *derivation*'s slide, and the live frame
    (`live_frame_corrected`). Derivable names *derivation* did not adopt are
    excluded, so a refused name is not carried at the same donor address.
    """
    frame_corrected = live_frame_corrected(live_symbol_frame(result.metadata), derivation.slide)
    carried = carry_donor_symbols(
        isf_dict,
        donor_symbols,
        identity_certain=selection_tier == SELECTION_TIER_EXACT_BANNER,
        frame_corrected=frame_corrected,
        slide=derivation.slide,
        exclude=frozenset(DERIVABLE_DATA_SYMBOLS) - frozenset(derivation.adopted),
    )
    result.metadata[DONOR_CARRIED_SYMBOLS_KEY] = _carried_symbols_record(
        carried, selection_tier, frame_corrected
    )
    _warn_carried_symbols(result, carried)


def _carried_symbols_record(
    carried: CarriedSymbols, selection_tier: str, frame_corrected: bool
) -> dict[str, Any]:
    """The `DONOR_CARRIED_SYMBOLS_KEY` record: counts, capped samples, the gate.

    Every sample list is re-capped with `capped` rather than trusted.
    ``witness_refused`` is not capped: it is a subset of
    `DERIVABLE_DATA_SYMBOLS`.
    """
    return {
        "carried": carried.carried,
        "examples": capped(carried.examples),
        "already_live": carried.already_live,
        "address_conflicts": carried.conflicts,
        "address_conflict_examples": capped(carried.conflict_examples),
        "rejected": dict(carried.rejected),
        "types_withheld": carried.types_withheld,
        "types_withheld_examples": capped(carried.withheld_examples),
        "linkage_names_withheld": carried.linkage_names_withheld,
        "witness_refused": list(carried.witness_refused),
        "refusal": carried.refusal,
        "selection_tier": selection_tier,
        "frame_corrected": frame_corrected,
        "slide": carried.slide,
    }


def _warn_carried_symbols(result: Any, carried: CarriedSymbols) -> None:
    """At most three lines: refused-or-carried, then any address disagreement.

    ``witness_refused`` alone earns the carried line, so a withheld name is
    never silent. Address conflicts are reported, never acted on, and kept
    out of the carried count.
    """
    if carried.refusal is not None:
        result.warnings.append(f"Donor symbols refused: {carried.refusal}")
    elif carried.carried or carried.witness_refused:
        result.warnings.append(f"Donor symbols carried: {carried.summary()}")
    conflicts = carried.conflict_summary()
    if conflicts is not None:
        result.warnings.append(f"Donor symbol addresses disagree: {conflicts}")


def _inject_live_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    isf_dict: dict[str, Any],
    *,
    scope: DonorScope = UNSCOPED_DONOR,
    deadline: Deadline | None = None,
) -> tuple[dict[str, int], int]:
    """Scan for live kallsyms and apply them to a donor profile in one call.

    `_scan_live_kallsyms` then `_apply_live_kallsyms`; code that needs the
    table before a donor is chosen calls the two separately. *deadline* is
    forwarded to the scan.
    """
    syms, kaslr_shift = _scan_live_kallsyms(dump, arch, config, result, deadline=deadline)
    _apply_live_kallsyms(isf_dict, syms, result, scope=scope)
    return syms, kaslr_shift


class RunningKernelHints(TypedDict):
    """`KallsymsScanner`'s running-kernel keyword arguments."""

    running_kernel: RunningKernelNote | None
    running_anchor_phys: int | None


def running_kernel_hints(result: Any) -> RunningKernelHints:
    """What `KallsymsScanner` needs to prefer the running kernel's table.

    Both None unless `vmcoreinfo._settle_running_kernel` found the
    running kernel's note. ``getattr`` because stand-in results need not carry
    the field.
    """
    note = getattr(result, "running_kernel", None)
    if not isinstance(note, RunningKernelNote):
        return RunningKernelHints(running_kernel=None, running_anchor_phys=None)
    anchor = getattr(result, "banner_phys", None)
    return RunningKernelHints(
        running_kernel=note,
        running_anchor_phys=anchor if isinstance(anchor, int) else None,
    )


def vmcoreinfo_note_hint(result: Any) -> RunningKernelNote | None:
    """The note `vmcoreinfo._settle_kallsyms_directing_note` settled, or None.

    ``getattr`` for the same reason as `running_kernel_hints`: stand-in
    results need not carry the field.
    """
    note = getattr(result, "kallsyms_directing_note", None)
    return note if isinstance(note, RunningKernelNote) else None


def settled_banner_phys(result: Any) -> int | None:
    """Physical address of the banner the pipeline settled on.

    ``result.banner_phys``, when recorded, wins: a stale page-cache copy can
    be byte-identical to the ``.rodata`` banner and sit earlier in scan order.
    Otherwise the first hit whose bytes match the settled banner; with no
    settled bytes, the sole candidate. None rather than a guess, because the
    probe is anchored on this address.
    """
    recorded = getattr(result, "banner_phys", None)
    if isinstance(recorded, int):
        return recorded
    if result.banner_bytes:
        matching = matching_banner_scans(result)
        return int(matching[0].offset) if matching else None
    candidates = banner_scans(result)
    return int(candidates[0].offset) if len(candidates) == 1 else None


def settle_banner_copy(
    result: Any,
    dump: MemoryDump,
    symbols: Mapping[str, int],
    *,
    comm_offset: int | None = None,
) -> None:
    """Move the run to the one same-release banner copy whose delta places a running ``init_task``.

    Discovery holds the rank-best copy, which can be a never-booted image's in
    page cache. `choose_banner_copy` filters the copies (held first, exact
    ``task_struct.comm`` at *comm_offset* when BTF gives it); the held copy
    stands unless exactly one survives. No-op without ``linux_banner`` and
    ``init_task``, a held banner, or two same-release copies, and on a repeat.
    """
    previous = settled_banner_phys(result)
    copies = _same_release_banner_scans(result, previous)
    if previous is None or len(copies) < 2 or not _names_banner_and_init_task(symbols):
        return
    if _banner_copy_already_settled(result, previous, comm_offset):
        return
    chosen = choose_banner_copy(dump, copies, symbols, comm_offset=comm_offset)
    by_agreement = chosen.metadata.get("selected_by") == SELECTED_BY_AGREEMENT
    kept = chosen.offset if by_agreement else previous
    result.metadata[BANNER_COPY_KEY] = _banner_copy_record(chosen, previous, comm_offset, kept=kept)
    if kept != previous:
        _reselect_banner_copy(result, chosen, previous)


def _names_banner_and_init_task(symbols: Mapping[str, int]) -> bool:
    """Whether *symbols* names both addresses a banner copy is vetted against."""
    return bool(symbols.get("linux_banner")) and bool(symbols.get("init_task"))


def _banner_copy_already_settled(result: Any, held: int, comm_offset: int | None) -> bool:
    """Whether `BANNER_COPY_KEY` already records *held*, vetted with the same *comm_offset*."""
    record = result.metadata.get(BANNER_COPY_KEY)
    if not isinstance(record, dict):
        return False
    return record.get("banner_phys") == held and record.get("comm_offset") == comm_offset


def _same_release_banner_scans(result: Any, held: int | None) -> list[Any]:
    """`banner_scans` of ``result.kernel_version``, the copy at *held* first."""
    release = str(getattr(result, "kernel_version", None) or "")
    copies = [
        sr for sr in banner_scans(result) if str(sr.metadata.get("kernel_version", "")) == release
    ]
    return sorted(copies, key=lambda sr: sr.offset != held)


def _banner_copy_record(
    chosen: Any, previous: int, comm_offset: int | None, *, kept: int
) -> dict[str, Any]:
    """The `BANNER_COPY_KEY` record, built from *chosen*'s `choose_banner_copy` metadata.

    ``selected_by`` is ``"symbol_agreement"`` when exactly one copy's delta
    placed a running ``init_task`` and ``"rank"`` when the held copy stood,
    then with ``ambiguous`` (the survivors' offsets) or ``candidates: 0``.
    ``banner_phys`` is the kept copy, ``previous`` the one held before,
    ``agreements`` the kept copy's labels and ``rejected`` every other
    same-release copy as ``{"banner_phys", "agreements"}``; labels never rank.
    """
    labels = dict(chosen.metadata.get("copy_agreements", ()))
    record: dict[str, Any] = {
        "selected_by": chosen.metadata.get("selected_by"),
        "banner_phys": kept,
        "previous": previous,
        "agreements": list(labels.get(kept, ())),
        "comm_offset": comm_offset,
        "rejected": [
            {"banner_phys": offset, "agreements": list(found)}
            for offset, found in labels.items()
            if offset != kept
        ],
    }
    if record["selected_by"] != SELECTED_BY_AGREEMENT:
        record.update(_why_the_held_copy_stood(chosen.metadata.get("survivors", ())))
    return record


def _why_the_held_copy_stood(survivors: Sequence[int]) -> dict[str, Any]:
    """``ambiguous`` (several survivors' offsets) or ``candidates: 0`` for a ``"rank"`` record."""
    return {"ambiguous": list(survivors)} if survivors else {"candidates": 0}


def _reselect_banner_copy(result: Any, chosen: Any, previous: int) -> None:
    """Make *chosen* the run's banner copy and say why (same release, so the version stands)."""
    # Deferred: `pipeline_stages.discovery` imports this module at load time.
    from pakunoda.pipeline_stages.discovery import _select_banner

    _select_banner(result, chosen, result.kernel_version)
    agreements = ", ".join(chosen.metadata.get("agreements", ()))
    message = BANNER_COPY_RESELECTED_WARNING.format(previous, chosen.offset, agreements)
    logger.warning("%s", message)
    result.warnings.append(message)


def banner_scans(result: Any) -> list[Any]:
    """Every ``linux_banner`` scan hit on *result*, in scan order."""
    return [sr for sr in result.scan_results if sr.scanner_name == "linux_banner"]


def matching_banner_scans(result: Any) -> list[Any]:
    """The ``linux_banner`` scan hits whose bytes are the settled banner's.

    The one rule for "which scan hit is the banner", in scan order. Empty when
    the run settled no banner bytes. A stale page-cache copy is byte-identical
    to the ``.rodata`` banner, so more than one hit can match; `settled_banner_phys`
    takes the first, and a caller that can verify what it reads tries each.
    """
    if not result.banner_bytes:
        return []
    return [sr for sr in banner_scans(result) if sr.data == result.banner_bytes]


def _flavour_uncertain_refusal(
    arch: ArchDefinition | None,
    profile_name: str,
    tier: str,
    *,
    flavour_settled: bool | None = None,
) -> str | None:
    """Why a donor picked at a scored tier must not be used here, or None.

    None without an architecture, when the tier settled the flavour
    (*flavour_settled* overrides `flavour_certain` of *tier*), or when the
    architecture declares no flavour split
    (`ArchDefinition.unsettled_build_flavour`, e.g., PAE on `arch.x86_32`).
    Returns a message rather than a bool so the refusal and the override
    warning share one sentence.
    """
    if arch is None or _flavour_settled(tier, flavour_settled):
        return None
    unsettled = arch.unsettled_build_flavour
    if unsettled is None:
        return None
    return (
        f"Profile '{profile_name}' was matched at tier '{tier}', which scores "
        f"version proximity and {unsettled}"
    )


@dataclass(frozen=True)
class _SelectionContext:
    """The run and live-dump facts every donor a no-BTF leg weighs is gated against.

    *symbols* and *kaslr_shift* are the dump's own de-shifted kallsyms table;
    *init_task_phys* is the ``swapper/0`` anchor the leg located, or None when
    it located none.
    """

    dump: MemoryDump
    arch: ArchDefinition | None
    config: PakunodaConfig
    result: Any
    symbols: dict[str, int]
    kaslr_shift: int
    init_task_phys: int | None = None


def _gate_selected_profile(
    ctx: _SelectionContext,
    isf_dict: dict[str, Any],
    profile: dict[str, Any],
    tier: str,
    *,
    fetched: FetchOutcome | None = None,
    flavour_settled: bool | None = None,
) -> bool:
    """Structurally validate a donor profile against the dump, and record it.

    A near-miss profile resolves every field name and yields wrong offsets, so
    version matching alone cannot tell a correct profile from a broken one.
    The flavour gate runs first (it needs no dump read), then `probe_profile`,
    whose verdict is recorded either way. ``ctx.init_task_phys`` is handed to
    the probe so it can check offsets even when the banner delta fails.

    The donor is stamped here, only once kept, so a refused donor is never
    claimed; *fetched* (this run's download, if any) is stamped with it.
    Returns False when the profile is refused, so the caller can fall through
    to structural recovery.
    """
    profile_name = profile.get("filename", "?")
    config, result = ctx.config, ctx.result
    if not _flavour_gate_passes(
        ctx.arch, config, result, profile, tier, flavour_settled=flavour_settled
    ):
        return False

    verdict = probe_profile(
        ctx.dump,
        ctx.arch,
        isf_dict,
        settled_banner_phys(result),
        ctx.symbols,
        ctx.kaslr_shift,
        init_task_phys=ctx.init_task_phys,
    )
    result.metadata["profile_probe"] = verdict.to_metadata()

    if verdict.accepted:
        _log_probe_acceptance(profile_name, verdict)
        _stamp_selected_donor(result, profile, tier, fetched=fetched)
        return True
    return _rule_on_contradiction(config, result, profile, tier, verdict, fetched=fetched)


def _flavour_gate_passes(
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    profile: dict[str, Any],
    tier: str,
    *,
    flavour_settled: bool | None,
) -> bool:
    """Apply `_flavour_uncertain_refusal`; False when the donor is refused.

    An override keeps the donor but still files the warning, so a run that
    went ahead under ``--allow-unvalidated-profile`` says what it ignored.
    """
    refusal = _flavour_uncertain_refusal(
        arch, profile.get("filename", "?"), tier, flavour_settled=flavour_settled
    )
    if refusal is None:
        return True
    if not config.allow_unvalidated_profile:
        result.warnings.append(
            f"{refusal}. Profile refused — the flavour decides which paging "
            f"layer Volatility builds, so a wrong one yields no layer or a "
            f"silently wrong one. Re-run with --allow-unvalidated-profile "
            f"to inspect it anyway."
        )
        logger.warning("%s — refusing it", refusal)
        _record_refused_donor(result, profile, tier)
        return False
    _warn_flavour_override(result, refusal)
    return True


def _warn_flavour_override(result: Any, refusal: str) -> None:
    """File the flavour refusal as a warning on a donor kept under the override."""
    result.warnings.append(
        f"{refusal}. Accepted anyway because --allow-unvalidated-profile "
        f"was given; the paging layer may be the wrong one."
    )
    logger.warning("%s (accepted under override)", refusal)


def _log_probe_acceptance(profile_name: str, verdict: ProbeVerdict) -> None:
    """Log an accepted probe, loudly when no check actually read the dump.

    An accept backed by no dump read is not a validation, so it is logged at
    WARNING, the default level, where the operator sees it.
    """
    if verdict.evidence:
        logger.info(
            "Profile '%s' passed the init_task probe: %s",
            profile_name,
            verdict.summary(),
        )
    else:
        logger.warning(
            "Profile '%s' accepted WITHOUT structural validation: %s",
            profile_name,
            verdict.summary(),
        )


def _rule_on_contradiction(
    config: PakunodaConfig,
    result: Any,
    profile: dict[str, Any],
    tier: str,
    verdict: ProbeVerdict,
    *,
    fetched: FetchOutcome | None,
) -> bool:
    """Refuse a donor the probe contradicted -- or keep it under the override."""
    message = _contradiction_message(profile.get("filename", "?"), verdict)
    if config.allow_unvalidated_profile:
        result.warnings.append(
            f"{message}. Accepted anyway because "
            f"--allow-unvalidated-profile was given; offsets are unreliable."
        )
        logger.warning("%s (accepted under override)", message)
        _stamp_selected_donor(result, profile, tier, fetched=fetched)
        return True

    result.warnings.append(
        f"{message}. Profile refused — a wrong profile yields plausible but "
        f"incorrect offsets. Re-run with --allow-unvalidated-profile to "
        f"inspect it anyway."
    )
    logger.warning("%s — refusing it", message)
    _record_refused_donor(result, profile, tier)
    return False


def _contradiction_message(profile_name: str, verdict: ProbeVerdict) -> str:
    """The sentence naming how *verdict* contradicts the dump, at init_task when known."""
    return (
        f"Profile '{profile_name}' contradicts the dump at init_task "
        f"({verdict.init_task_phys:#x}): {verdict.summary()}"
        if verdict.init_task_phys is not None
        else f"Profile '{profile_name}' contradicts the dump: {verdict.summary()}"
    )


def _donor_facts(profile: dict[str, Any], tier: str) -> dict[str, Any]:
    """The four facts that identify a donor, however the gate ruled on it.

    Shared by the accept and refuse records; key names match
    `pipeline_stages.provenance._donor_provenance`.
    """
    return {
        "filename": profile.get("filename", "?"),
        "kernel_version": profile.get("kernel_version", "?"),
        # Derived as the compatibility check derives it. None stays None
        # rather than borrowing the dump's architecture.
        "arch": _profile_arch(profile),
        "selection_tier": tier,
    }


def _stamp_selected_donor(
    result: Any,
    profile: dict[str, Any],
    tier: str,
    *,
    fetched: FetchOutcome | None = None,
) -> None:
    """Record which donor this run is using, once the gate has kept it.

    Called only after the gate: these keys claim the donor describes this
    dump, and consumers read ``profile_selected``'s presence as a selection.
    *fetched* is set only when this run downloaded the donor, so an absent
    `PROFILE_SOURCE_URL_KEY` means the file was already on disk.
    """
    facts = _donor_facts(profile, tier)
    result.metadata["profile_selected"] = facts["filename"]
    # Recorded so provenance hashes the file actually loaded: an `isf_path`
    # entry can resolve outside ISF_CACHE_DIR.
    if isf_path := str(profile.get("isf_path") or ""):
        result.metadata["profile_isf_path"] = isf_path
    result.metadata["profile_arch"] = facts["arch"]
    result.metadata[DONOR_RELEASE_KEY] = facts["kernel_version"]
    result.metadata[PROFILE_SELECTION_TIER_KEY] = facts["selection_tier"]
    result.metadata[PROFILE_SOURCE_KEY] = (
        PROFILE_SOURCE_INDEX if _is_index_row(profile) else PROFILE_SOURCE_CACHE
    )
    _stamp_fetched_source(result, fetched)


def _stamp_fetched_source(result: Any, fetched: FetchOutcome | None) -> None:
    """Record the download URL and hash of a donor this run fetched.

    Both keys or neither: `sha256` is set exactly when `donor_fetch` wrote
    bytes, and a URL without it would describe an intention, not a transfer.
    """
    if fetched is not None and fetched.ok and fetched.url and fetched.sha256:
        result.metadata[PROFILE_SOURCE_URL_KEY] = fetched.url
        result.metadata[PROFILE_FETCHED_SHA256_KEY] = fetched.sha256


def kcrctab_anchors(result: Any) -> Mapping[str, int] | None:
    """The dump's anchor CRCs the ``__kcrctab`` carve recorded, or None.

    From ``result.kcrctab``, else the ``metadata[KCRCTAB_KEY]`` record
    (`pipeline_stages.kernel_tables._kcrctab_record`). None unless
    ``modversions`` is on: ``CONFIG_MODVERSIONS=n`` leaves an empty table.
    """
    facts = getattr(result, "kcrctab", None)
    if isinstance(facts, KcrctabFacts):
        return _anchors_from_facts(facts)
    return _anchors_from_record(getattr(result, "metadata", {}).get(KCRCTAB_KEY))


def _anchors_from_facts(facts: KcrctabFacts) -> Mapping[str, int] | None:
    """The `CRC_ANCHOR_NAMES` the carve paired, or None for an empty table."""
    if not facts.modversions:
        return None
    return {name: facts.crcs[name] for name in CRC_ANCHOR_NAMES if name in facts.crcs} or None


def _anchors_from_record(record: Any) -> Mapping[str, int] | None:
    """`_anchors_from_facts` over the metadata record, for a result without typed facts."""
    if not isinstance(record, dict) or not record.get("modversions"):
        return None
    anchors = record.get("anchors")
    if not isinstance(anchors, dict):
        return None
    usable = {
        str(name): crc
        for name, crc in anchors.items()
        if isinstance(crc, int) and not isinstance(crc, bool)
    }
    return usable or None


#: ``PipelineResult.metadata`` key holding, per struct the donor supplies,
#: how far this run can vouch for it (`stamp_type_provenance`).
TYPE_PROVENANCE_KEY = "type_provenance"

#: The struct's CRC class matched and nothing caps the claim: the layout is
#: the dump's by the CRC's construction (a CRC32 over the fully expanded type).
TYPE_TIER_CRC_EXPANSION = "crc_certified_expansion"

#: The CRC matched, but the implication is only observed, not constructed:
#: kABI-frozen distributions keep CRCs stable across edits, and a donor from
#: the other compiler shares the definition, not necessarily the layout.
TYPE_TIER_CRC_EMPIRICAL = "crc_certified_empirical"

#: No anchor covers the struct; it is as good as the version match.
TYPE_TIER_VERSION_MATCHED = "version_matched"


def compiler_from_banner(banner: str | bytes | None) -> str | None:
    """``"clang"``, ``"gcc"`` or None, read off a kernel banner.

    Clang is tested first; a clang banner names no ``gcc``.
    """
    if not banner:
        return None
    text = normalise_banner(banner).lower()
    if "clang" in text:
        return "clang"
    if "gcc" in text:
        return "gcc"
    return None


def _crc_tier_cap(
    dump_banner: str | bytes | None, donor_banner: str | None, donor_compiler: str | None
) -> str:
    """The highest tier a certified struct may claim for this dump/donor pair.

    A dump from one of the `KABI_DISTROS` is capped at empirical: those
    distributions keep a CRC stable across kABI edits, so the implication is
    observed in the corpus rather than constructed. So is a compiler mismatch.
    """
    if distro_from_banner(dump_banner) in KABI_DISTROS:
        return TYPE_TIER_CRC_EMPIRICAL
    dump_compiler = compiler_from_banner(dump_banner)
    donor = compiler_from_banner(donor_banner) or donor_compiler
    if dump_compiler and donor and dump_compiler != donor:
        return TYPE_TIER_CRC_EMPIRICAL
    return TYPE_TIER_CRC_EXPANSION


def _certified_record(certificate: StructCertificate, donor: str, tier: str) -> dict[str, Any]:
    record: dict[str, Any] = {
        "tier": tier,
        "anchor": certificate.anchor,
        "crc": certificate.crc,
        "label": certificate.label,
        "donor": donor,
    }
    if certificate.size_uncertain:
        record["size_uncertain"] = True
    return record


def stamp_type_provenance(
    result: Any,
    isf_dict: Mapping[str, Any],
    profile: Mapping[str, Any],
    crc_selection: CrcSelection | None,
) -> None:
    """Record, per struct the donor supplies, how far this run vouches for it.

    Every struct in the donor's ``user_types`` gets a record:
    `TYPE_TIER_VERSION_MATCHED`, or, when the CRC tier certified it, the
    anchor, CRC, label and donor, plus ``size_uncertain`` when its CRC class
    disagrees on size. The tier cap (`_crc_tier_cap`) is computed once for the
    dump/donor pair.
    """
    donor = str(profile.get("filename") or profile.get("isf_path") or "?")
    certified = crc_selection.certified_structs if crc_selection is not None else {}
    cap = _crc_tier_cap(
        getattr(result, "banner_bytes", None),
        profile.get("banner"),
        crc_selection.row.compiler if crc_selection is not None else None,
    )
    provenance: dict[str, dict[str, Any]] = {}
    for struct in isf_dict.get("user_types") or {}:
        certificate = certified.get(struct)
        if certificate is None:
            provenance[struct] = {"tier": TYPE_TIER_VERSION_MATCHED, "donor": donor}
        else:
            provenance[struct] = _certified_record(certificate, donor, cap)
    result.metadata[TYPE_PROVENANCE_KEY] = provenance


def _is_index_row(profile: Mapping[str, Any]) -> bool:
    """Whether *profile* came from the shipped catalogue rather than a manifest.

    Delegates to `donor_index.is_fetchable`: a relative ``isf_path`` under the
    upstream prefix is a shape no operator-written row has. Local import:
    `donor_index` imports this module.
    """
    from pakunoda.donor_index import is_fetchable

    return is_fetchable(profile)


def _record_refused_donor(result: Any, profile: dict[str, Any], tier: str) -> None:
    """Record which donor was refused, under a key that cannot be mistaken.

    Filed under ``profile_refused``, never the selection keys, so no consumer
    reads it as a selection; ``profile_probe`` holds the verdict.
    """
    result.metadata["profile_refused"] = _donor_facts(profile, tier)


# ------------------------------------------------------------------
# Top-level no-BTF fallback entry points
# ------------------------------------------------------------------


#: How many donor files one run will open before it stops looking.
#:
#: Bounded because each attempt re-selects from the whole manifest, and an
#: empty payload directory would otherwise walk every compatible candidate.
#: Rank degrades with each attempt, and real damage is sparse, so this many
#: consecutive unreadable donors means a broken cache to report, not retry.
MAX_DONOR_LOAD_ATTEMPTS = 5


@dataclass(frozen=True)
class DonorLoadAttempt:
    """The outcome of walking ranked donors until one's ISF file loads.

    Four outcomes the callers must tell apart, because their remedies differ:
    a donor loaded; no donor matched; matched donors' files were unreadable;
    or matched donors' files could not be downloaded.
    """

    #: The donor that loaded and its ISF dict, or None when none loaded.
    loaded: tuple[dict[str, Any], dict[str, Any]] | None = None

    #: Donors that were selected and whose ISF file could not be read, named
    #: in the order they were tried. Filled on every outcome, including the
    #: successful one: it describes the walk, not just its failure.
    unreadable: tuple[str, ...] = ()

    #: Donors that were selected and whose payload this run could not put on
    #: disk, named in the order they were tried. Parallel to `unreadable` and
    #: never overlapping it: a donor that failed to download was never opened.
    unfetchable: tuple[str, ...] = ()

    #: Whether at least one entry in `unfetchable` was refused because the run
    #: is offline, the one fetch failure a single command repairs.
    offline_refused: bool = False

    #: The download that put `loaded`'s file on disk, when this run performed
    #: one. None when the donor was already cached.
    fetched: FetchOutcome | None = None

    @property
    def passed_over(self) -> tuple[str, ...]:
        """Every donor the walk declined to use, grouped by cause."""
        return self.unreadable + self.unfetchable

    @property
    def bound_reached(self) -> bool:
        """Whether `MAX_DONOR_LOAD_ATTEMPTS` ended the walk early.

        Derived: the walk tests its bound before every selection, so that many
        declined donors is the only way to leave it by the bound.
        """
        return len(self.passed_over) >= MAX_DONOR_LOAD_ATTEMPTS


def _donor_fetcher(
    config: PakunodaConfig,
) -> Callable[[dict[str, Any]], FetchOutcome]:
    """The download step both no-BTF legs hand to `_load_first_loadable_donor`.

    The one place ``--offline`` is threaded on this path; `donor_fetch`
    refuses before opening anything, so an air-gapped run gets a refusal
    naming the file, not a timeout. The local import avoids a cycle and keeps
    `urllib` off runs that never reach the donor leg.
    """
    from pakunoda.donor_fetch import fetch_donor

    def fetch(row: dict[str, Any]) -> FetchOutcome:
        return fetch_donor(row, offline=config.offline)

    return fetch


def _fetch_missing_donor(
    profile: dict[str, Any],
    fetch: Callable[[dict[str, Any]], FetchOutcome] | None,
) -> FetchOutcome | None:
    """Download *profile*'s payload, or say that no download was called for.

    None means nothing was attempted: no fetcher, a row the catalogue does not
    own, or a file already on disk. Those are not spelled as a `FetchOutcome`
    because the walk skips every non-ok outcome, and these donors are fine.
    """
    if fetch is None:
        return None

    from pakunoda.donor_index import is_fetchable

    if not is_fetchable(profile):
        return None
    destination = _profile_isf_path(profile)
    if destination is not None and destination.exists():
        return None
    return fetch(profile)


def _is_offline_refusal(outcome: FetchOutcome) -> bool:
    """Whether *outcome* is the one fetch failure a single command repairs."""
    from pakunoda.donor_fetch import FetchReason

    return outcome.reason == FetchReason.OFFLINE


def _loaded_isf(profile: dict[str, Any], outcome: FetchOutcome | None) -> dict[str, Any] | None:
    """The candidate's ISF document, from the fetch that produced it if there was one.

    A donor this run downloaded was already parsed by the fetch, so its
    document is reused; every other case reads the file through
    `load_profile_isf`, which reports a missing or damaged one.
    """
    if outcome is not None and outcome.document is not None:
        return outcome.document
    return load_profile_isf(profile)


def _load_first_loadable_donor(
    select: Callable[[Collection[DonorKey]], dict[str, Any] | None],
    *,
    fetch: Callable[[dict[str, Any]], FetchOutcome] | None = None,
) -> DonorLoadAttempt:
    """Ask *select* for donors until one's ISF file actually loads.

    *select* gets the declined donors' keys and returns the best remaining
    one, or None. *fetch* downloads a missing payload first; a failed download
    is declined like an unreadable file. Bounded by `MAX_DONOR_LOAD_ATTEMPTS`;
    a repeated donor ends the walk. A gate refusal, later, never retries.
    """
    walk = _DonorWalk()
    while len(walk.tried) < MAX_DONOR_LOAD_ATTEMPTS:
        excluded = [_donor_key(p) for p in walk.tried]
        profile = select(excluded)
        if profile is None:
            return walk.attempt()

        outcome = _try_donor(walk, profile, fetch)
        if isinstance(outcome, DonorLoadAttempt):
            return outcome

        if _donor_key(profile) in excluded:
            _warn_repeated_donor(profile)
            return walk.attempt()
        walk.tried.append(profile)
        outcome.append(_donor_display_name(profile))

    return walk.stop_at_bound()


def _warn_repeated_donor(profile: dict[str, Any]) -> None:
    """Log a selector that handed back a donor the walk had already declined."""
    logger.warning(
        "Donor selection returned '%s' again after it was declined; "
        "ending the walk rather than re-opening the same file.",
        _donor_display_name(profile),
    )


@dataclass
class _DonorWalk:
    """The running bookkeeping of one `_load_first_loadable_donor` walk.

    Mutable because it is the walk's accumulator; `attempt` snapshots it into
    the frozen `DonorLoadAttempt`.
    """

    tried: list[dict[str, Any]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    unfetchable: list[str] = field(default_factory=list)
    offline_refused: bool = False

    def attempt(
        self,
        loaded: tuple[dict[str, Any], dict[str, Any]] | None = None,
        fetched: FetchOutcome | None = None,
    ) -> DonorLoadAttempt:
        """Snapshot the walk so far as a `DonorLoadAttempt`."""
        return DonorLoadAttempt(
            loaded=loaded,
            unreadable=tuple(self.unreadable),
            unfetchable=tuple(self.unfetchable),
            offline_refused=self.offline_refused,
            fetched=fetched,
        )

    def declined_names(self) -> str:
        """Every declined donor, unreadable first, comma-joined for a log line."""
        return ", ".join(self.unreadable + self.unfetchable)

    def stop_at_bound(self) -> DonorLoadAttempt:
        """End the walk at `MAX_DONOR_LOAD_ATTEMPTS`, saying what was left untried."""
        logger.warning(
            "Stopped after %d declined donor profiles (%s); lower-ranked "
            "candidates were not tried.",
            MAX_DONOR_LOAD_ATTEMPTS,
            self.declined_names(),
        )
        return self.attempt()


def _try_donor(
    walk: _DonorWalk,
    profile: dict[str, Any],
    fetch: Callable[[dict[str, Any]], FetchOutcome] | None,
) -> DonorLoadAttempt | list[str]:
    """Fetch-then-load one candidate: the loaded attempt, or the list to decline it into.

    A fetch refusal answers ``walk.unfetchable`` (after noting an offline
    refusal and logging it); a file that would not load answers
    ``walk.unreadable``. The caller appends the donor's name, so the
    repeat guard can still end the walk before anything is recorded.
    """
    outcome = _fetch_missing_donor(profile, fetch)
    if outcome is not None and not outcome.ok:
        walk.offline_refused = walk.offline_refused or _is_offline_refusal(outcome)
        logger.warning(
            "Donor '%s' could not be fetched (%s): %s",
            _donor_display_name(profile),
            outcome.reason,
            outcome.detail,
        )
        return walk.unfetchable
    isf_dict = _loaded_isf(profile, outcome)
    if isf_dict is None:
        return walk.unreadable
    if walk.tried:
        logger.warning(
            "Donor '%s' loaded after %d declined candidate(s): %s",
            _donor_display_name(profile),
            len(walk.tried),
            walk.declined_names(),
        )
    return walk.attempt(loaded=(profile, isf_dict), fetched=outcome)


def _warn_isf_load_failed(result: Any, attempt: DonorLoadAttempt) -> None:
    """Record that every donor that matched was declined before it could load.

    Worded so it cannot read as "no donor exists": donors matched, and the
    fix is to the cache or the transfer. One warning, with a clause per cause
    (unreadable, undownloadable, offline, attempt bound), because each wants
    a different next move. Counts are of donors tried, not of donors matched.
    """
    clauses = _load_failure_causes(attempt) + _load_failure_limits(attempt)
    result.warnings.append(
        "No-BTF fallback: donors matched this kernel but none could be "
        "loaded — " + " ".join(clauses)
    )


def _load_failure_causes(attempt: DonorLoadAttempt) -> list[str]:
    """`_warn_isf_load_failed`'s clauses for the unreadable and the undownloadable."""
    clauses: list[str] = []
    if attempt.unreadable:
        clauses.append(
            f"{len(attempt.unreadable)} tried, all unreadable: "
            f"{', '.join(attempt.unreadable)}. This is a donor cache problem, "
            f"not a missing donor: failed to load ISF for every candidate "
            f"opened."
        )
    if attempt.unfetchable:
        clauses.append(
            f"{len(attempt.unfetchable)} could not be downloaded: {', '.join(attempt.unfetchable)}."
        )
    return clauses


def _load_failure_limits(attempt: DonorLoadAttempt) -> list[str]:
    """`_warn_isf_load_failed`'s clauses for an offline refusal and the attempt bound."""
    clauses: list[str] = []
    if attempt.offline_refused:
        clauses.append(
            "Refused because this run is offline; "
            "`pakunoda donor fetch` will put the profile in the cache."
        )
    if attempt.bound_reached:
        clauses.append(
            f"Stopped at the {MAX_DONOR_LOAD_ATTEMPTS}-donor attempt limit, so "
            f"lower-ranked candidates were not tried."
        )
    return clauses


def _warn_donor_degraded(result: Any, attempt: DonorLoadAttempt) -> None:
    """Record that the donor in use is not the best one that matched.

    A warning, not only a log line, so the JSON report shows that the offsets
    came from a donor the ranking had passed over. The clauses name each
    observed cause, as `_warn_isf_load_failed` does.
    """
    if not attempt.passed_over:
        return
    clauses = _degraded_donor_clauses(attempt)
    count = len(attempt.passed_over)
    result.warnings.append(
        f"No-BTF fallback: {count} better-ranked donor"
        f"{'' if count == 1 else 's'} could not be loaded; fell back to a "
        f"lower-ranked donor. " + " ".join(clauses)
    )


def _degraded_donor_clauses(attempt: DonorLoadAttempt) -> list[str]:
    """`_warn_donor_degraded`'s per-cause clauses: unreadable, unfetchable, offline."""
    clauses: list[str] = []
    if attempt.unreadable:
        clauses.append(
            f"{len(attempt.unreadable)} could not be read "
            f"({', '.join(attempt.unreadable)}) -- repair the donor cache to "
            f"get the closer match."
        )
    if attempt.unfetchable:
        clauses.append(
            f"{len(attempt.unfetchable)} could not be downloaded "
            f"({', '.join(attempt.unfetchable)})."
        )
    if attempt.offline_refused:
        clauses.append(
            "At least one was refused because this run is offline; "
            "`pakunoda donor fetch` will put it in the cache."
        )
    return clauses


#: ``PipelineResult.metadata`` key holding the ``init_task`` physical address
#: the backward search produced, when a donor's ``comm`` offset later replaced
#: it.
#:
#: Kept because the two differing by exactly
#: :data:`~pakunoda.init_task.VALIDATOR_BACKWARD_SPAN` is the signature of a
#: phantom match by the backward search.
INIT_TASK_PHYS_SEARCHED_KEY = "init_task_phys_backward_search"

#: ``PipelineResult.metadata`` key naming how ``init_task_phys`` was derived --
#: ``"donor_comm_offset"`` or ``"backward_search"``.
INIT_TASK_PHYS_SOURCE_KEY = "init_task_phys_source"


def _refine_init_task_with_donor(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    isf_dict: Mapping[str, Any],
    comm_hits: list[int],
    symbols: dict[str, int],
    *,
    anchor_phys: int | None,
    current_phys: int,
) -> int:
    """The ``init_task`` base a selected donor's ``comm`` offset implies.

    Replays *comm_hits* through
    `~pakunoda.init_task.resolve_init_task_from_comm_hits`. Returns
    *current_phys* unchanged when the donor cannot improve on it (no
    ``task_struct``, no ``comm`` offset, or no corroborated base). Records
    which one won (`INIT_TASK_PHYS_SOURCE_KEY`), and the searched address
    when the two differ.
    """
    layout = TaskStructLayout.from_isf(isf_dict)
    _note_atypical_pid_distance(layout)
    refined = resolve_init_task_from_comm_hits(
        dump,
        arch,
        comm_hits,
        layout,
        symbols=symbols,
        result=result,
        anchor_phys=anchor_phys,
    )
    if refined is None:
        result.metadata[INIT_TASK_PHYS_SOURCE_KEY] = "backward_search"
        return current_phys
    _record_refined_init_task(result, layout, current_phys, refined)
    return refined


def _note_atypical_pid_distance(layout: TaskStructLayout) -> None:
    """Log a donor whose comm-to-pid distance lies outside the corpus range."""
    typical = layout.pid_distance_is_typical
    if typical is False:
        logger.info(
            "Donor task_struct has comm-to-pid distance %d, outside the "
            "corpus range %s; using it anyway -- the range corroborates, it "
            "does not gate",
            layout.pid_distance,
            COMM_TO_PID_DISTANCE_RANGE,
        )


def _record_refined_init_task(
    result: Any, layout: TaskStructLayout, current_phys: int, refined: int
) -> None:
    """File the donor-derived ``init_task`` base, keeping the searched one when they differ."""
    result.metadata[INIT_TASK_PHYS_SOURCE_KEY] = "donor_comm_offset"
    if refined != current_phys:
        result.metadata[INIT_TASK_PHYS_SEARCHED_KEY] = current_phys
        logger.info(
            "No-BTF fallback: init_task refined from %#x to %#x using the "
            "donor's comm offset %d (delta %d)",
            current_phys,
            refined,
            layout.comm_offset,
            refined - current_phys,
        )
    result.metadata["init_task_phys"] = refined


def no_btf_fallback(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    *,
    kallsyms_sink: list[DeshiftReport] | None = None,
    prescanned_kallsyms: tuple[dict[str, int], int] | None = None,
    deadline: Deadline | None = None,
) -> dict[str, Any] | None:
    """Fallback when BTF is absent: locate init_task, then select a donor profile.

    Locates ``init_task`` by its ``swapper/0`` comm, selects the closest
    profile from the manifest, installs the dump's symbols and gates it.
    Returns the donor's ISF dict, or None on failure.

    *kallsyms_sink* receives the scan's `DeshiftReport` whether or not a
    donor is found, because on None the caller's structural recovery needs
    that table. *prescanned_kallsyms* is a ``(syms, kaslr_shift)`` scan the
    caller already ran (its report is then assumed already in the sink), so
    the dump is not scanned, nor its warnings repeated, twice. *deadline*
    bounds the scan and is forwarded to `no_btf_best_effort_fallback`.
    """
    logger.info("No BTF found — attempting no-BTF fallback via profile selection")
    syms, kaslr_shift = _fallback_live_kallsyms(
        dump,
        arch,
        config,
        result,
        prescanned_kallsyms=prescanned_kallsyms,
        kallsyms_sink=kallsyms_sink,
        deadline=deadline,
    )
    located = _locate_init_task_blind(dump, arch, result, syms, kaslr_shift)
    if located is None:
        return None
    dump_version = _require_kernel_version(result)
    if dump_version is None:
        return None
    return _select_install_and_gate(
        dump, arch, config, result, located, dump_version, deadline=deadline
    )


@dataclass(frozen=True)
class _BlindInitTask:
    """What `no_btf_fallback`'s first phase hands its donor phase.

    The live kallsyms table and its shift, the anchor derived from it, the
    ``init_task`` the ``swapper/0`` search settled on, and every ``comm`` hit
    it saw, which the donor phase replays against the donor's layout.
    """

    syms: dict[str, int]
    kaslr_shift: int
    anchor_phys: int | None
    init_task_phys: int
    comm_hits: list[int]


def _fallback_live_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    *,
    prescanned_kallsyms: tuple[dict[str, int], int] | None,
    kallsyms_sink: list[DeshiftReport] | None,
    deadline: Deadline | None,
) -> tuple[dict[str, int], int]:
    """The live kallsyms table: the caller's prescan, or a scan run here.

    Runs before init_task selection so `find_init_task_blind` has a kallsyms
    anchor rather than the lowest-physical guess; the one scan is then handed
    to `no_btf_best_effort_fallback` too.
    """
    if prescanned_kallsyms is not None:
        return prescanned_kallsyms
    return _scan_live_kallsyms(
        dump, arch, config, result, report_sink=kallsyms_sink, deadline=deadline
    )


def _init_task_anchor_phys(dump: MemoryDump, result: Any, syms: dict[str, int]) -> int | None:
    """The physical ``task_struct`` base the live table and banner imply, or None.

    The anchor for ``init_task`` disambiguation. None when no banner copy was
    settled, when *syms* lacks ``linux_banner`` or ``init_task``, or when the
    derived address lies outside the dump (as a page-cached banner copy from
    a never-booted kernel image yields).
    """
    banner_phys = settled_banner_phys(result)
    return (
        resolve_init_task_phys(banner_phys, syms, max_phys=max_physical_address(dump))
        if banner_phys is not None
        else None
    )


def _locate_init_task_blind(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    syms: dict[str, int],
    kaslr_shift: int,
) -> _BlindInitTask | None:
    """Find ``init_task`` by its ``swapper/0`` comm, and record it; None on failure.

    Every ``comm`` hit is kept, not just the winner: the donor that states
    ``comm``'s offset is chosen later, and `_refine_init_task_with_donor`
    replays these hits against its layout without a second sweep.
    """
    anchor_phys = _init_task_anchor_phys(dump, result, syms)
    t0 = time.monotonic()
    comm_hits: list[int] = []
    init_task_phys = find_init_task_blind(
        dump,
        arch,
        syms,
        result=result,
        anchor_phys=anchor_phys,
        comm_sink=comm_hits,
    )
    if init_task_phys is None:
        _warn_init_task_missing(result)
        return None

    logger.info("No-BTF fallback: init_task at %#x", init_task_phys)
    result.timings["no_btf_init_task"] = time.monotonic() - t0
    result.metadata["init_task_phys"] = init_task_phys
    result.metadata["no_btf_fallback"] = True
    return _BlindInitTask(syms, kaslr_shift, anchor_phys, init_task_phys, comm_hits)


def _warn_init_task_missing(result: Any) -> None:
    """Log and file that the ``swapper/0`` scan located no ``init_task``."""
    logger.warning("No-BTF fallback: could not locate init_task")
    result.warnings.append("No-BTF fallback failed: init_task not found via swapper/0 scan")


def _require_kernel_version(result: Any) -> str | None:
    """The banner's kernel version, or None after warning that there is none."""
    dump_version: str = result.kernel_version or ""
    if not dump_version:
        result.warnings.append(
            "No-BTF fallback: no kernel version detected from banner, cannot select profile."
        )
        return None
    return dump_version


@dataclass
class _TieredDonorSelector:
    """The *select* callback `no_btf_fallback` hands `_load_first_loadable_donor`.

    Mutable because `matched_tiers` and `crc_selections` are the sinks
    `select_profile_from_manifest` fills, read back once a donor has loaded.
    """

    result: Any
    arch: ArchDefinition | None
    dump_version: str
    anchors: Mapping[str, int] | None
    matched_tiers: list[str] = field(default_factory=list)
    crc_selections: list[CrcSelection] = field(default_factory=list)

    @classmethod
    def for_run(
        cls, result: Any, arch: ArchDefinition | None, dump_version: str
    ) -> _TieredDonorSelector:
        """A selector carrying this run's ``__kcrctab`` anchor CRCs.

        The anchors are those `table_carves._carve_kcrctab` recorded, or None
        without a modversions table, which drops the CRC tier.
        """
        return cls(result, arch, dump_version, kcrctab_anchors(result))

    def __call__(self, exclude: Collection[DonorKey]) -> dict[str, Any] | None:
        """Best donor not yet found unreadable, and the tier that found it.

        The sinks are emptied first so they describe only this selection, not
        a donor an earlier attempt declined.
        """
        self.matched_tiers.clear()
        self.crc_selections.clear()
        return select_profile_from_manifest(
            self.dump_version,
            dump_banner=self.result.banner_bytes,
            dump_arch=self.arch.name if self.arch is not None else None,
            tier_sink=self.matched_tiers,
            exclude=exclude,
            kcrctab_anchors=self.anchors,
            crc_sink=self.crc_selections,
        )

    def tier(self) -> str:
        """The tier the kept donor was matched at."""
        return self.matched_tiers[0] if self.matched_tiers else SELECTION_TIER_UNKNOWN

    def crc_selection(self) -> CrcSelection | None:
        """The CRC certification of the kept donor, when the CRC tier chose it."""
        return self.crc_selections[0] if self.crc_selections else None


def _select_install_and_gate(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    located: _BlindInitTask,
    dump_version: str,
    *,
    deadline: Deadline | None,
) -> dict[str, Any] | None:
    """Select and load the closest-version profile ISF, then install and gate it.

    Once the donor states ``offsetof(task_struct, comm)``, ``init_task`` is
    re-derived by arithmetic before the gate, because the gate reads ``comm``
    at that address and a phantom one would refuse a correct donor.
    """
    t0 = time.monotonic()
    selector = _TieredDonorSelector.for_run(result, arch, dump_version)
    attempt = _load_first_loadable_donor(selector, fetch=_donor_fetcher(config))
    if attempt.loaded is None:
        return _fallback_without_donor(
            dump,
            arch,
            config,
            result,
            attempt,
            dump_version,
            located,
            deadline=deadline,
        )

    profile, isf_dict = attempt.loaded
    _report_selected_donor(result, attempt, profile, t0)
    init_task_phys = _refine_init_task_with_donor(
        dump,
        arch,
        result,
        isf_dict,
        located.comm_hits,
        located.syms,
        anchor_phys=located.anchor_phys,
        current_phys=located.init_task_phys,
    )
    ctx = _SelectionContext(
        dump,
        arch,
        config,
        result,
        located.syms,
        located.kaslr_shift,
        init_task_phys=init_task_phys,
    )
    return _install_gate_and_stamp(ctx, isf_dict, profile, selector, fetched=attempt.fetched)


def _fallback_without_donor(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    attempt: DonorLoadAttempt,
    dump_version: str,
    located: _BlindInitTask,
    *,
    deadline: Deadline | None,
) -> dict[str, Any] | None:
    """What the leg answers when no version-matched donor loaded.

    When donors matched but none could be loaded, it warns and stops: a
    looser version match would hide a damaged cache behind a worse donor.
    Otherwise it runs `no_btf_best_effort_fallback` with the scan in hand.
    """
    if attempt.passed_over:
        _warn_isf_load_failed(result, attempt)
        return None
    return no_btf_best_effort_fallback(
        dump,
        arch,
        config,
        result,
        dump_version,
        syms=located.syms,
        kaslr_shift=located.kaslr_shift,
        init_task_phys=located.init_task_phys,
        deadline=deadline,
    )


def _report_selected_donor(
    result: Any, attempt: DonorLoadAttempt, profile: dict[str, Any], t0: float
) -> None:
    """Warn on a degraded walk, log the donor kept, and charge the selection time."""
    _warn_donor_degraded(result, attempt)
    logger.info(
        "No-BTF fallback: selected profile '%s' (version %s, distro %s)",
        profile.get("filename", "?"),
        profile.get("kernel_version", "?"),
        profile.get("distro", "?"),
    )

    result.timings["no_btf_profile_select"] = time.monotonic() - t0


def _install_gate_and_stamp(
    ctx: _SelectionContext,
    isf_dict: dict[str, Any],
    profile: dict[str, Any],
    selector: _TieredDonorSelector,
    *,
    fetched: FetchOutcome | None,
) -> dict[str, Any] | None:
    """Install the dump's symbols into the donor, gate it, and stamp what was kept.

    The tier is read first because the install needs it to decide whether
    `pkmap_count` may be carried.
    """
    tier = selector.tier()
    crc_selection = selector.crc_selection()
    settled = flavour_certain(tier, crc_selection)
    _install_dump_symbols(
        ctx.dump,
        ctx.arch,
        ctx.result,
        isf_dict,
        ctx.symbols,
        profile,
        tier,
        flavour_settled=settled,
    )

    if not _gate_selected_profile(
        ctx, isf_dict, profile, tier, fetched=fetched, flavour_settled=settled
    ):
        return None

    stamp_type_provenance(ctx.result, isf_dict, profile, crc_selection)
    ctx.result.warnings.append(_selected_donor_warning(profile, crc_selection))
    return isf_dict


def _selected_donor_warning(profile: Mapping[str, Any], crc_selection: CrcSelection | None) -> str:
    """The one sentence the operator reads about the donor that was kept."""
    name = profile.get("filename", "?")
    version = profile.get("kernel_version", "?")
    if crc_selection is None:
        return (
            f"No BTF available. Using version-matched profile '{name}' "
            f"(version {version}). Struct layouts may differ from the running "
            f"kernel if CONFIG options differ."
        )
    certified = ", ".join(sorted(crc_selection.certified_structs))
    uncertified = ", ".join(sorted(crc_selection.uncertified_structs)) or "none"
    return (
        f"No BTF available. Using CRC-certified profile '{name}' (version "
        f"{version}): {len(crc_selection.matched_anchors)} anchor CRC(s) match "
        f"the dump's __kcrctab, certifying {certified}; version-matched only: "
        f"{uncertified}."
    )


def no_btf_best_effort_fallback(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    dump_version: str,
    *,
    syms: dict[str, int] | None = None,
    kaslr_shift: int = 0,
    init_task_phys: int | None = None,
    deadline: Deadline | None = None,
) -> dict[str, Any] | None:
    """Secondary no-BTF fallback: closest profile types + live kallsyms.

    Loads the closest-version donor (relaxed matching), installs the dump's
    live kallsyms and banner into its types, and gates it.

    *syms*/*kaslr_shift* are a scan the caller already ran; when omitted this
    function scans itself, bounded by *deadline* (unused otherwise).
    *init_task_phys* is the gate's anchor, passed explicitly so a caller that
    located none visibly hands the gate no anchor.
    """
    attempt = _load_closest_donor(arch, config, dump_version)
    if attempt.loaded is None:
        _warn_no_closest_donor(result, attempt, dump_version)
        return None

    closest, isf_dict = attempt.loaded
    _warn_donor_degraded(result, attempt)

    if syms is None:
        syms, kaslr_shift = _scan_live_kallsyms(dump, arch, config, result, deadline=deadline)
    ctx = _SelectionContext(
        dump, arch, config, result, syms, kaslr_shift, init_task_phys=init_task_phys
    )
    if not _install_and_gate_closest(ctx, isf_dict, closest, fetched=attempt.fetched):
        return None
    _stamp_best_effort(result, isf_dict, closest)
    return isf_dict


def _load_closest_donor(
    arch: ArchDefinition | None, config: PakunodaConfig, dump_version: str
) -> DonorLoadAttempt:
    """Announce the best-effort leg, then load the closest-version donor."""
    logger.warning(
        "No exact profile match for '%s' — attempting best-effort ISF",
        dump_version,
    )
    return _load_first_loadable_donor(
        lambda exclude: select_closest_profile(
            dump_version,
            dump_arch=arch.name if arch is not None else None,
            exclude=exclude,
        ),
        fetch=_donor_fetcher(config),
    )


def _warn_no_closest_donor(result: Any, attempt: DonorLoadAttempt, dump_version: str) -> None:
    """Say why the best-effort leg has no donor.

    Distinguishes "no profile found" from "profiles found but unloadable",
    using the primary leg's wording for the latter.
    """
    if attempt.passed_over:
        _warn_isf_load_failed(result, attempt)
    else:
        result.warnings.append(
            f"No-BTF fallback: no profile found matching version "
            f"'{dump_version}' in manifest (not even approximate)."
        )


def _install_and_gate_closest(
    ctx: _SelectionContext,
    isf_dict: dict[str, Any],
    closest: dict[str, Any],
    *,
    fetched: FetchOutcome | None,
) -> bool:
    """Install the live table into a closest-version donor and gate it.

    A best-effort profile is by definition a near miss, so the structural
    gate matters more here than on the version-matched path.
    """
    settled = flavour_certain(SELECTION_TIER_CLOSEST_VERSION, None)
    _install_dump_symbols(
        ctx.dump,
        ctx.arch,
        ctx.result,
        isf_dict,
        ctx.symbols,
        closest,
        SELECTION_TIER_CLOSEST_VERSION,
        flavour_settled=settled,
    )
    return _gate_selected_profile(
        ctx,
        isf_dict,
        closest,
        SELECTION_TIER_CLOSEST_VERSION,
        fetched=fetched,
        flavour_settled=settled,
    )


def _stamp_best_effort(result: Any, isf_dict: dict[str, Any], closest: dict[str, Any]) -> None:
    """Stamp type provenance and the best-effort flag, then warn the layouts are approximate."""
    stamp_type_provenance(result, isf_dict, closest, None)
    result.metadata["best_effort"] = True
    result.warnings.append(
        f"Best-effort ISF: types from approximate profile "
        f"'{closest.get('kernel_version', '?')}', symbols from "
        f"live kallsyms. Struct layouts may not be exact."
    )
