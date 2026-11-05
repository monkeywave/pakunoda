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

    The donor cache runs to roughly 15 GB and is not shipped with the tool, so
    where it lives has to be the operator's choice and not the author's home
    directory. An unset, empty or whitespace-only value all mean the same
    thing -- "unset" -- because exporting the variable empty must fall back to
    the documented default rather than silently relocating 15 GB of lookups to
    the current working directory.

    `expanduser` so a literal ``~/somewhere`` works when it reaches us
    unexpanded. Deliberately no `resolve`: the documented way to move the cache
    has always been to symlink the default root, and resolving would report the
    link target in every log line and diagnostic instead of the path the
    operator configured.
    """
    configured = os.environ.get(CACHE_DIR_ENV_VAR, "").strip()
    if not configured:
        return DEFAULT_CACHE_ROOT
    return Path(configured).expanduser()


#: Read once, at import. Setting the variable after `pakunoda` is imported has
#: no effect; tests rebind the two constants below directly instead.
#:
#: Public, and named without the leading underscore, because it is what other
#: modules actually depend on. `donor_index.CACHE_INDEX_PATH` used to derive
#: its directory as ``PROFILE_MANIFEST_PATH.parent``, which states the
#: dependency dishonestly: the catalogue does not live next to the manifest
#: because of anything about the manifest, it lives under the cache root
#: because that is what it is a cache of. One resolution, named once, imported
#: by anything that needs the root itself.
CACHE_ROOT = _cache_root()

PROFILE_MANIFEST_PATH = CACHE_ROOT / "profile_manifest.json"
ISF_CACHE_DIR = CACHE_ROOT / "isf_profiles"


# ------------------------------------------------------------------
# DRY helper: kallsyms extraction + KASLR de-shifting
# ------------------------------------------------------------------


#: How a caller offers this module a KASLR slide it could not measure itself.
#:
#: A self-relative kallsyms container is decoded against the architecture's
#: link text base, so the table arrives already in the link frame and
#: `deshift_and_report` measures a shift of exactly zero -- truthfully, because
#: there is nothing here to measure against. The dump still states the real
#: slide, in the kernel's own vmcoreinfo note, and the pipeline knows how to
#: read and corroborate it.
#:
#: A callback rather than a note, a `VMCoreinfoFacts` or a slide computed up
#: front, and the indirection is the whole point: ``profile_selector`` must not
#: learn what vmcoreinfo is. It cannot import `pipeline` -- `pipeline` imports
#: *it* -- so a direct dependency would be a cycle, and a parameter typed as
#: vmcoreinfo would put the note's vocabulary in a module whose job is donor
#: selection. A plain slide will not do either: the gate that decides whether
#: the note may be believed needs the scan's own metadata and the de-shifted
#: symbol table, neither of which exists before the scan this module runs.
#:
#: Called with ``(symbols, scan_metadata)`` -- the raw table the scan decoded
#: and the winning `ScanResult`'s metadata -- and answers the slide to adopt,
#: or ``None`` to leave the de-shift exactly as it is today.
LinkFrameSlideSource = Callable[[Mapping[str, int], Mapping[str, Any]], "int | None"]


@dataclass(frozen=True)
class KallsymsExtraction:
    """One kallsyms scan: what it recovered, and everything worth reporting.

    One return value rather than a two-tuple plus out-parameters. The report
    and the scan metadata are as much a result of the scan as the symbols are,
    and the scan is far too expensive to repeat for either.
    """

    #: De-shifted symbols, in the link frame Volatility expects. Empty when the
    #: scan found no table.
    symbols: dict[str, int]
    kaslr_shift: int
    #: Base provenance and layout anomalies. None when no table was found, or
    #: when no architecture was supplied to de-shift against -- which is what
    #: lets a caller tell "scanned, found nothing" from "found a table with no
    #: anomalies".
    report: DeshiftReport | None = None
    #: The winning `ScanResult`'s metadata. Nothing else downstream can reach
    #: it: this function does not publish its `ScanResult` into
    #: `result.scan_results` the way the BTF leg does, and the kallsyms table
    #: anchors live in here.
    metadata: Mapping[str, Any] = field(default_factory=dict)


def no_kallsyms() -> KallsymsExtraction:
    """A fresh "found no table" result. Named so the early exits below agree.

    A function rather than a module-level constant, and that is the whole
    point: `symbols` is a mutable dict, and `_scan_live_kallsyms` hands it
    straight to `merge_kallsyms_anchors`, which gap-fills *into* it. One shared
    instance would let anchors resolved on one dump leak into every later
    "no kallsyms found" result in the same process. Today that is masked --
    an extraction with no metadata always makes the anchor resolution decline
    -- but the masking is a property of a collaborator, not of this value, and
    a caller holding the singleton has no way to know that.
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
    """Extract kallsyms from dump and de-shift KASLR.

    Returns a fresh `no_kallsyms()` when extraction fails.

    `kernel_version` is forwarded to the scanner, where it decides between
    architecture link bases that the address bits alone cannot separate.

    *btf_hints* are `BTFHint`s rather than offsets, because the scanner caps
    the list at `MAX_BTF_HINTS` and the size signal that decides *which* four
    survive travels with each hint. Passing offsets here was how a caller
    silently truncated in confidence order and dropped the vmlinux blob behind
    a handful of eBPF program BTFs (R162); a hint that cannot be built without
    its size is what stops a fourth producer reintroducing that. Build them
    with `core.scan_result.btf_hint`. `banner_hints` stays a list of offsets --
    there is no comparable signal to rank banner copies by.

    *link_frame_slide*, when given, is asked for a slide this de-shift cannot
    measure -- see `LinkFrameSlideSource`. It is consulted **only** when the
    winning scan reports `FRAME_LINK`, so a caller that supplies one pays
    nothing on every other container shape and cannot accidentally stamp an
    outside number onto a table that measured a slide of its own.
    `deshift_and_report` re-checks the same condition internally, so the guard
    here is a cost gate rather than the safety property.

    Left at ``None`` -- the default, and what every existing caller passes by
    construction -- this function is byte-for-byte what it was: the call below
    reduces to ``deshift_and_report(syms, arch, scan_metadata)``.

    *deadline* is the run's clock, forwarded to the scan (R163). Until it
    existed this function took no clock at all, so every ``if deadline is not
    None`` guard inside `KallsymsScanner` was an unconditional no-op on the two
    donor legs -- including the per-candidate check in the backward num_syms
    sweep whose own comment calls itself the loop the timeout most needs to be
    able to interrupt. It defaults to ``None`` because a caller that has no
    clock must still be able to scan; the callers that do have one are
    `pipeline`'s step 5 and its WS8 leg, and `_scan_live_kallsyms` for the
    profile-selection legs.

    A caller passing one must handle `ScanTimeoutError`, which this function
    does not catch: a deadline is not an extraction failure, and swallowing it
    produces a symbol-less profile reported as complete. `_scan_live_kallsyms`
    shows the shape -- ``except ScanTimeoutError: raise`` ahead of any broad
    arm.

    *running_kernel* and *running_anchor_phys* are forwarded to the scanner
    unchanged; build them with `running_kernel_hints`. Both default to None,
    which is the search every caller had before they existed.

    *vmcoreinfo_note* is forwarded too: the note whose ``SYMBOL(kallsyms_*)``
    lines let the scanner decode the table without searching for it. Build it
    with `vmcoreinfo_note_hint`; None leaves the search as it was.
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

    The slide is asked before the de-shift rather than after, because the
    answer changes what the de-shift does. The frame test is the scan's own
    report of which base it decoded against; `deshift_and_report` also
    requires that its `resolve_kimage` read exactly zero, which only it can
    know.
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
# all mention ".el<N>", so the most specific needle has to win.
# AlmaLinux is built on CloudLinux infrastructure; that needle is unambiguous
# in the shipped corpus (17/17 hits are AlmaLinux). Enterprise rebuilds that
# name no distributor at all stay unattributed on purpose -- returning None
# only forgoes a scoring bonus, whereas guessing would actively mis-rank.
# The last three rows name the two kABI-maintaining families no corpus row
# is labelled with (`KABI_DISTROS`): they come after every rebuild's own
# needle because a CentOS or Rocky banner also carries "(Red Hat ...)" in its
# gcc string. "red hat" also appears in Fedora's gcc string, which labels a
# Fedora dump RHEL; the label matches no shipped donor, so it scores nothing,
# and the only thing it decides -- the CRC provenance cap -- it decides on the
# safe side.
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


#: Identity of one manifest entry: the two fields that decide which file it
#: names: its resolved path, as a string. A value rather than the dict's `id`,
#: because the manifest is re-read from disk on every selection and no dict
#: object survives it.
DonorKey = str


def _profile_isf_path(profile: Mapping[str, Any]) -> Path | None:
    """Where a manifest entry's ISF lives, read off the entry itself.

    `resolve_profile_isf_path` takes the two names apart from the dict that
    holds them, because provenance stamping in `pipeline` has them loose. Every
    caller inside this module has the whole entry, so pulling the two fields
    out of it belongs in one place rather than at each call.
    """
    return resolve_profile_isf_path(
        str(profile.get("filename") or ""),
        str(profile.get("isf_path") or "") or None,
    )


def _donor_key(profile: Mapping[str, Any]) -> DonorKey:
    """Which on-disk donor a manifest entry names, as a comparable value.

    `resolve_profile_isf_path` decides that question for loading and for
    provenance, so it decides it here too. Deriving the key from the same two
    fields by hand looks equivalent and is not: a relative ``isf_path`` and the
    absolute spelling of the same file are different pairs but one path, so a
    hand-rolled key would let the walk open one broken donor twice under two
    names. That is the third-resolution drift `resolve_profile_isf_path`'s own
    docstring warns about, one function later.

    An entry naming no file at all can never load, so they all collapse to one
    key: excluding the rest on the first one's failure skips work that could
    only fail.
    """
    path = _profile_isf_path(profile)
    return str(path) if path is not None else "<no file named>"


def _donor_display_name(profile: Mapping[str, Any]) -> str:
    """What to call a donor in a message, when it may have no ``filename``.

    A harvest entry carries its location in ``isf_path`` and may leave
    ``filename`` empty, and a warning that names such a donor ``'?'`` cannot be
    acted on. The resolved path is deliberately *not* used: it is an absolute
    machine path, and the corpus talks about donors by file name.
    """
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

    Prefers the manifest's own ``arch`` field, and otherwise sniffs the path for
    a component naming a known architecture. The path is scanned in full rather
    than at a fixed position: a manifest written with absolute paths puts the
    distro and architecture at unpredictable depths, and reading a fixed
    component would silently yield None and disable the compatibility check.
    """
    declared = profile.get("arch")
    # `read_machine` rather than a bare registry lookup, because the two
    # vocabularies disagree: `canonical_arch_name` is a name table and does not
    # know the ARM `l`/`b` suffix rule or the IA-32 family, so it answers None
    # for `armv7b`, `armv6l`, `i486` and `i586`. That None then reached
    # `_arch_compatible`'s permissive branch and admitted a big-endian 32-bit
    # ARM donor for an x86_64 dump -- the exact wrong-answer-that-looks-right
    # this gate exists to stop.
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

    Exists because `_profile_arch` returning None means two different things,
    and only one of them may be permissive. "This path carries no architecture
    token" must stay open: 8,588 of the 8,756 manifest entries declare no
    ``arch`` field at all and are recovered by sniffing the path, so failing
    closed on a bare None would empty the corpus. "This profile is for a port
    we cannot serve" must fail closed, because a donor from another
    architecture is the wrong-answer-that-looks-right this gate exists to stop.

    Only the ``arch`` field is consulted, never the path: a path component is
    a guess, and a guess is not grounds for refusing a donor. A distro port
    name that is not also a ``uname -m`` spelling falls through as before.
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
    """A manifest entry with its comparison keys derived once.

    Deriving these per comparison instead would re-run the same regex
    substitutions and version splits thousands of times per selection.
    """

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
    #: this is set, which is what keeps every pre-existing selection unchanged.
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
    # Variant equality is scored, not required: when no exact build exists the
    # point of this path is still to offer the nearest one, and A3's structural
    # gate is what catches a pick that is merely close.
    if candidate.variant == target.variant:
        score += 20.0
    if target.abi and candidate.abi == target.abi:
        score += 15.0
    return score


def _nearest(candidates: list[_Candidate], target: _Target) -> _Candidate:
    """Best of an equally-scored group: nearest ABI, then most similar banner.

    Staged deliberately. Banner similarity is an O(n*m) diff over ~200-character
    strings, and usually exactly one candidate is nearest on ABI, so computing
    it for the whole group would do hundreds of comparisons to break a tie that
    is already broken. Falls back to filename so the result never depends on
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

    ``profile`` is the manifest- or catalogue-shaped entry the rest of the
    donor leg loads, gates and stamps, resolved from the index row by the
    same two names (``filename``, ``isf_path``) every other row resolves by.
    ``certified_structs`` are the structs some matched anchor covers;
    ``uncertified_structs`` are the certifiable structs none did, which is
    the honest complement a provenance record has to state. ``full_match`` is
    "every anchor the dump carried matched", the only condition under which
    the tier also settles the build flavour (`flavour_certain`).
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

    ``init_task`` must match: it is the anchor that certifies ``task_struct``,
    and a donor that agrees on ``iput`` but not on ``init_task`` cannot serve
    the one struct every Volatility plugin reads. Survivors rank by number of
    matched anchors; equally certified donors are ranked by the existing
    `_score_candidate` proximity and `_nearest` tie-break, so the exact
    release wins among layout-identical builds and the result never depends
    on index order.

    *candidates*, when given, are the ladder's own arch-compatible entries;
    an index row naming one of them is resolved *to that entry* so the donor
    keeps its manifest banner and, for a catalogue row, its fetchable
    ``isf_path``. A row naming none of them is used as its own profile.
    *exclude* skips donors already found unreadable, as the ladder does.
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
    """The best CRC-certified donor for *target*, carrying its `CrcSelection`, or None.

    The one worker behind `select_crc_certified` and the ladder's
    `_select_crc_certified_tier`: the tier needs the `_Candidate` and the
    public function the selection, so the candidate is returned with the
    selection on it rather than re-found afterwards by identity.
    """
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
#: Recorded for every selected donor, fetched or not, because it is the
#: question a ``--json`` report cannot otherwise answer: the two sources have
#: different provenance and only one of them can have involved the network.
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
#: Not a second provenance hash: `pipeline._donor_file_sha256` hashes the file
#: as it sits on disk and that is the one the emitted ISF carries. This one
#: exists so the two can be compared, because they can only disagree if
#: something rewrote the cache between the fetch and the stamp.
PROFILE_FETCHED_SHA256_KEY = "profile_fetched_sha256"

#: T0: the donor's banner compares equal to the dump's, so the donor is the
#: dump's own build. This is the only tier that compares banners at all.
#:
#: "Compares equal", not "is byte-identical": `_select_exact_banner` matches
#: `normalise_banner` output, which decodes ASCII with ``errors="replace"`` and
#: strips NULs and surrounding whitespace off both sides first. Two builds
#: whose banners differ only in those respects are treated as one here.
SELECTION_TIER_EXACT_BANNER = "exact_banner"

#: T1: the release tokens agree, which one token can do for dozens of package
#: builds. The banner was never compared.
SELECTION_TIER_EXACT_RELEASE = "exact_release"

#: The donor's modversions CRC for ``init_task`` -- and as many of the other
#: ten `donor_crc_index.CRC_ANCHOR_NAMES` as it could -- equals the dump's own,
#: carved from its ``__kcrctab``. Equal CRC means the exported symbol's fully
#: expanded type is identical, so the structs those anchors cover are the
#: dump's by construction, whatever the release token says. Structs no anchor
#: covers are still only version-matched; `stamp_type_provenance` says which
#: are which.
#:
#: Ranked between `SELECTION_TIER_EXACT_RELEASE` and
#: `SELECTION_TIER_NEAREST_BUILD` in `_SELECTION_TIERS`, which lists tiers by
#: certainty of *build identity*: an exact banner names the dump's own build
#: outright, and a release token is a build-level claim too, while a CRC proves
#: layouts rather than identity. It is nevertheless *tried first* whenever the
#: dump carries anchor CRCs (`_selection_order`), because a proven layout beats
#: a probable one and the ranking inside the tier already prefers the exact
#: release among equally certified donors.
SELECTION_TIER_CRC_CERTIFIED = "crc_certified"

#: T2: neither the banner nor the release token matched; scored proximity over
#: the kernel line picked the nearest build.
SELECTION_TIER_NEAREST_BUILD = "nearest_build"

#: The best-effort path, which relaxes even the major.minor requirement.
SELECTION_TIER_CLOSEST_VERSION = "closest_version"

#: No tier was recorded -- an older run, or a caller that passed no sink.
#: Reported rather than guessed, because every other value is a claim.
SELECTION_TIER_UNKNOWN = "unknown"

#: The tiers that establish the donor and the dump share a *build flavour*,
#: as opposed to merely a version.
#:
#: Needed because one fact this leg carries from the donor is settled by a
#: build option rather than by a version: ``LAST_PKMAP`` is ``PTRS_PER_PTE``,
#: which is 512 with ``CONFIG_X86_PAE`` and 1024 without, and Volatility's
#: 32-bit stacker reads it to choose between its PAE and two-level paging
#: layers. A donor one patch level away is fine for a struct offset and wrong
#: for this.
#:
#: The two top tiers qualify and the two below do not, for a reason specific
#: to how distributions name i386 kernels: the flavour is *in the release
#: token*. Debian ships ``4.19.0-12-686`` and ``4.19.0-12-686-pae`` as
#: separate builds with separate tokens, so `SELECTION_TIER_EXACT_RELEASE` --
#: which compares that token and never looks at the banner -- already settles
#: PAE, and `SELECTION_TIER_EXACT_BANNER` settles it a fortiori by being the
#: dump's own build. `SELECTION_TIER_NEAREST_BUILD` and
#: `SELECTION_TIER_CLOSEST_VERSION` score proximity over the kernel line and
#: can cross the flavour boundary, which is exactly the case that must not
#: adopt a count.
FLAVOUR_CERTAIN_TIERS: frozenset[str] = frozenset(
    {SELECTION_TIER_EXACT_BANNER, SELECTION_TIER_EXACT_RELEASE}
)


def flavour_certain(tier: str, crc_selection: CrcSelection | None = None) -> bool:
    """Whether *tier* settled the build flavour, given what the CRC tier matched.

    `FLAVOUR_CERTAIN_TIERS` is a constant and cannot say "yes, when every
    anchor matched", which is the only reading under which
    `SELECTION_TIER_CRC_CERTIFIED` qualifies: a donor matching ``init_task``
    alone has proven ``task_struct`` and nothing about ``PTRS_PER_PTE``, while
    one matching all eleven anchors shares every exported type the build
    stamps, which no cross-flavour build does. Every other tier answers as the
    constant always has.
    """
    if tier in FLAVOUR_CERTAIN_TIERS:
        return True
    return (
        tier == SELECTION_TIER_CRC_CERTIFIED
        and crc_selection is not None
        and crc_selection.full_match
    )


def _flavour_settled(tier: str, override: bool | None) -> bool:
    """*override* when the caller settled the flavour itself, else *tier*'s own answer.

    The donor legs pass `flavour_certain` of the tier *and* its `CrcSelection`;
    a caller that passes nothing -- every pre-CRC one -- gets the tier alone.
    """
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
    order; without them it is dropped, and the ladder is exactly the one every
    pre-CRC run walked. The constant keeps the certainty ranking; this keeps
    the attempt order, and the two differ only for the CRC tier.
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

    ``dump_version`` is the full release token recovered from the banner
    (``4.15.0-212-generic``), not just its ``X.Y.Z`` prefix: the ABI number and
    patch variant are exactly what distinguish one build of a kernel line from
    another, and without them every build of that line scores identically.

    Selection is tiered, most certain first:

    T0  Exact banner match. Every entry in the shipped corpus has a distinct
        banner, so this is the only tier that identifies a build uniquely.
    T1  Exact release token, tolerating architecture-suffix conventions
        (``3.10.0-1160.el7.x86_64`` against ``3.10.0-1160.el7``). Release
        tokens are *not* unique -- one can name dozens of package builds -- so
        survivors are ranked by distro match and banner similarity.
    T2  Scored proximity: ``X.Y.Z`` 50 or ``X.Y`` 30, plus distro match 25,
        matching patch variant 20, identical ABI 15.
    T3  Ties break on ABI distance, then banner similarity, then filename, so
        the result never depends on manifest ordering.

    Returns the best profile, or ``None`` when no profile shares the dump's
    major.minor version or the corpus has none for the dump's architecture.

    *tier_sink*, when given, receives the name of the tier that matched. It is
    an out-parameter rather than part of the return value because the bare-dict
    return is depended on by callers and tests alike, and because only the
    provenance stamp needs the tier. Which tier matched is what the stamp may
    honestly claim: T1 and T2 never compare banners, so recording a selection
    as an exact banner match on their strength asserts a match nobody
    established.

    *exclude* names donors a caller has already opened and found unreadable,
    as `_donor_key` values. Skipping them is what lets one corrupt ``.json.xz``
    cost a run its best donor rather than the whole donor leg. Only a *load*
    failure belongs in it: a donor the structural gate refused is a verdict
    about the dump, and re-selecting past it would quietly substitute a worse
    donor for one that was correctly declined.

    *kcrctab_anchors* are the dump's own ``__kcrctab`` CRCs for the
    `donor_crc_index.CRC_ANCHOR_NAMES` exports (`kcrctab_anchors` reads them
    off a run). Given, the `SELECTION_TIER_CRC_CERTIFIED` tier is tried before
    the ladder; absent, nothing here changes. *crc_sink* receives the
    `CrcSelection` when that tier is the one that matched, for the same reason
    *tier_sink* exists: the return stays a bare dict.

    A missing *dump_arch* is read from *dump_banner* (`_arch_or_banner_arch`);
    an explicit one wins.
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

    Without an architecture the selector ranks every donor on version alone,
    which handed an i386 image an amd64 donor (DOC-F2). Reading the banner
    here rather than in each caller gives library callers the same answer the
    CLI gets.
    """
    if dump_arch is not None:
        return dump_arch
    return arch_named_by_banner(dump_banner)


def arch_named_by_banner(banner: str | bytes | None) -> str | None:
    """The architecture name *banner* states, or ``None`` when it states none.

    The one reading `select_profile_from_manifest` filters on when it is given
    no architecture, public so that ``donor fetch`` can report exactly that
    architecture rather than re-derive it. `detect_configured_arch_from_banner`
    because that is the reading `pipeline_stages.discovery` binds from a banner.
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

    The manifest -- "which donor ISFs are on this machine?" -- is consulted
    first and, when it answers with at least one architecture-compatible row,
    it is the *only* thing consulted. `donor_index` answers a different
    question, "which donor ISFs exist upstream?", and its 11,123 rows are
    reached only when the manifest has nothing for this architecture.

    **A fallback rather than a merge, for three reasons.**

    Cache-wins keeps selection bit-for-bit identical on any machine whose
    manifest already holds an arch-compatible row. The author's live manifest
    is 8,756 rows covering x86_64 and arm64, so neither of those legs ever
    reaches the index and neither of their results can move.

    A merge would inject 9,870 further x86_64 candidates into every x86_64 run
    and change which candidate wins a T2 scoring tie. That is a silent
    selection change on the machine whose numbers are this project's
    evaluation baseline, and it would arrive disguised as a packaging change.

    The trigger is "no architecture-compatible candidate", not "manifest file
    missing", because the interesting case has a perfectly good manifest: that
    same 8,756-row manifest holds **zero** x86_32 rows, and all three x86_32
    images in the corpus fail selection against it. A file-absent rule would
    leave 32-bit dumps with nothing on the one machine that matters.

    The import is function-local because `donor_index` imports
    ``PROFILE_MANIFEST_PATH`` from this module -- it derives its own cache path
    from the cache root this module resolves once, rather than resolving a
    second, drifting one -- so a module-level import here would be a cycle.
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

    **Both conditions belong here, in one comprehension.** The architecture
    test decides whether the manifest answers at all, and `_compatible_candidates`
    afterwards drops every row that states no ``kernel_version`` -- so a
    manifest holding one arch-compatible row that names no version used to
    return early, survive nothing downstream, and suppress the index fallback
    entirely. The run then reported "no donor" with the 11,123-row catalogue
    never consulted, which is precisely the 32-bit case the fallback exists
    for. Splitting the two tests across two functions is what made a row that
    cannot be selected still count as an answer.
    """
    return [p for p in manifest if p.get("kernel_version") and _arch_compatible(dump_arch, p)]


def _warn_manifest_lacks_arch(manifest: list[dict[str, Any]], dump_arch: str | None) -> None:
    """Say the manifest had rows, none for this machine, before the index is read.

    Counted the way the pre-index message counted it -- rows that state a
    kernel version -- so the number keeps meaning "donors that could have
    matched had they been for this machine". Silent on an empty or missing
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

    The architecture filter and the index fallback both live in
    `_selectable_profiles`, which `select_closest_profile` shares. Filtering
    here as well would give the tiered selector a candidate set the
    best-effort pass could not see, which is the bug that made one function
    out of two.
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

    Relaxes select_profile_from_manifest by scoring ALL profiles
    based on version distance rather than requiring same X.Y. The architecture
    filter still applies: relaxing the version requirement is the point, but a
    profile for another machine is never closer, only wronger.

    *exclude* carries the same meaning it has in `select_profile_from_manifest`:
    donors already opened and found unreadable, never donors the gate refused.

    Candidates come from `_selectable_profiles`, the same seam the tiered
    selector uses, so this pass sees the shipped donor index whenever the
    tiered one does. Reaching past it to the manifest would leave a dump that
    got T0--T2 candidates from the index with nothing at all here.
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
    """`_selectable_profiles` less every donor named in *exclude*.

    Guarded like the tiered selector's: deriving a key per entry means a path
    join per entry, and the first attempt never excludes anything.
    """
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

    A non-empty *isf_path* wins over *filename*: harvest manifests -- the ARM64
    DDEB harvest first -- record profiles under a layout of their own, which
    ``ISF_CACHE_DIR / filename`` can never name.

    *isf_path* has two spellings. A **relative** value is the portable one: it
    is resolved against ``ISF_CACHE_DIR``, so the manifest keeps working after
    the cache moves or is copied to another machine, and it honours
    ``PAKUNODA_CACHE_DIR`` the way *filename* already does. An **absolute**
    value is taken verbatim (after ``~`` expansion) and is the only way to name
    a donor that genuinely lives outside the cache.

    Absolute is also, today, the only spelling any profile manifest *this
    function reads* actually contains: the ARM64 harvest resolves its output
    directory before recording paths, so every row it writes is absolute, as
    are all 168 in the author's live manifest. The relative branch is therefore forward
    compatibility -- read support landing before any writer emits it -- and
    absolute keeps winning unchanged, which is what makes that safe.

    Beware the obvious-looking simplification: ``ISF_CACHE_DIR / "/abs/x"``
    evaluates to ``/abs/x``, because ``Path.__truediv__`` discards the left
    operand when the right is absolute. Always joining is therefore equivalent,
    not wrong -- and no test can tell the two apart. The explicit
    ``is_absolute()`` branch is here to state the intent that the collapsed
    form hides; keep it, and do not read its green tests as defending it.

    *filename* stays the cache-relative default, so the 8,588 existing x86
    entries resolve exactly as before; with neither, None.

    Both ``load_profile_isf`` and provenance stamping in `pipeline` go through
    this one function deliberately: the invariant is "hash the file that was
    actually loaded", and two hand-rolled resolutions drift apart into exactly
    the ``sha256: null``-for-a-loaded-donor bug that N6 fixed.
    """
    if isf_path:
        candidate = Path(isf_path).expanduser()
        return candidate if candidate.is_absolute() else ISF_CACHE_DIR / candidate
    if filename:
        return ISF_CACHE_DIR / filename
    return None


def load_profile_isf(profile: dict[str, Any]) -> dict[str, Any] | None:
    """Load an ISF JSON dict from the file a manifest entry names.

    Resolution is `resolve_profile_isf_path` (``isf_path`` beats the
    cache-relative ``filename``). Either location may hold ``.json`` or
    ``.json.xz`` (lzma-compressed); an unreadable file logs a warning and
    yields None rather than raising, same as a missing one.

    The reading is `core.isf_io.read_isf`, which the CLI also uses, so a file
    the cache cannot parse and a file the operator names on the command line
    fail for the same reasons. Delegating closed two holes this function had:
    it caught `json.JSONDecodeError` but not `UnicodeDecodeError`, so a binary
    file in the cache raised instead of warning; and its ``result: dict`` was
    an unchecked annotation, so a manifest pointing at a JSON *list* returned
    one typed as a dict and failed later at an unrelated attribute access.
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
#: proved: the displacement it measured, one entry per adopted symbol naming
#: the evidence, and every refusal. A recorded state rather than a log line,
#: because "the donor stated these five and none could be verified" and "the
#: donor stated none" are different findings and both have to be auditable
#: after the run.
DONOR_DATA_SYMBOLS_KEY = "donor_data_symbols"


def _derive_donor_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    result: Any,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
) -> Derivation:
    """Adopt the donor's static data symbols that the dump itself confirms.

    Runs after `_apply_live_kallsyms`, which is why *donor_symbols* has to be
    captured before it: that function replaces ``isf_dict["symbols"]``
    wholesale with the live kallsyms table, so by the time this runs the
    donor's own entries are gone from the dict.

    Gap-fill only, so nothing the live table answered is touched. The work and
    the refusal rules are `donor_data_symbols.derive_donor_data_symbols`; this
    function only supplies the run's four facts -- where the banner is, what it
    says, what the kallsyms de-shift measured, and which frame that left the
    live symbols in -- and files the outcome.

    The fourth is the newest and is not a cross-check: a donor's addresses are
    link addresses, and adopting them beside live symbols still in the runtime
    frame hands Volatility one displacement to apply to two frames. See
    `core.deshift.donor_link_addresses_are_safe`, which both this and
    `_carry_donor_symbols` gate on so the two cannot drift apart.

    Silent when the derivation adopts nothing *and* has nothing to refuse,
    which is the ordinary case on a ``CONFIG_KALLSYMS_ALL=y`` kernel: the live
    table already carried all five, so there was no gap to fill. Silent means
    *publishes no metadata*; the `Derivation` is returned either way, because
    `_carry_donor_symbols` gates on the displacement it measured and
    re-deriving would run every witness read against the dump a second time.

    The live frame is read into one local for its two uses. `live_symbol_frame`
    is pure over the same mapping, so this is readability and not safety:
    `_carry_donor_symbols` reads it independently a third time in the same pass
    and gets the same answer.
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

    Gated on the same predicate the derivation adopted under, not merely
    ``slide is not None``: on refusal no emitted address was proved at this
    slide. See `core.deshift.donor_link_addresses_are_safe`.

    ``setdefault``, so a slide the run already adopted stands and this
    one only fills a gap. That is *not* the same as "a conflict is
    impossible": `_agreed_slide` cross-checks the witnesses against the
    *kallsyms de-shift's* reading alone, and `pipeline._publish_kaslr_slide`
    runs before this fallback and may already have published a vmcoreinfo
    ``KERNELOFFSET`` that no witness was ever compared against. A witness
    slide disagreeing with such a value is swallowed here rather than
    reported. Left as it stands deliberately -- whether that ought to be
    a gate is a pre-existing question tracked separately -- so do not
    "fix" it by overwriting the published value.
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
#: treats as worse than a donor's own type. Taken from `core.vol3_contract`
#: rather than spelled again here, because the emitter, this path and the
#: validator all compare against it and three spellings of one constant is how
#: they come to disagree.
_VOID_TYPE: dict[str, Any] = dict(VOID_TYPE)


@dataclass(frozen=True)
class DonorScope:
    """The kernel a donor profile's own types were built for.

    `core.vol3_contract` answers a symbol-typing question differently per
    release and architecture -- ``kallsyms_num_syms`` narrowed to
    ``unsigned int`` at 4.20, ``mem_section`` gained a pointer indirection at
    4.15, ``vmemmap_base`` is an integer on x86_64 and a pointer on aarch64.
    The answer written into a *donor's* namespace has to be scoped to the
    donor's kernel rather than the dump's: the two agree on the exact-match
    tiers and diverge on `SELECTION_TIER_NEAREST_BUILD` and
    `SELECTION_TIER_CLOSEST_VERSION`, which is exactly where the wrong
    spelling would land.

    Both fields default to "unknown", which every `KernelRange` and every
    architecture scope contains, so an unscoped call degrades to trying the
    alternatives in declaration order rather than to no type at all.
    """

    release: Release = VERSION_UNAVAILABLE
    arch: str | None = None


#: The scope a caller that knows no donor supplies. A frozen dataclass, so one
#: shared instance is safe as a default argument.
UNSCOPED_DONOR = DonorScope()


def donor_scope(profile: dict[str, Any], dump_arch: str | None = None) -> DonorScope:
    """The scope of a manifest entry, falling back to the dump's architecture.

    The manifest names the donor's own architecture on most entries and on
    some not at all, and `_arch_compatible` has already refused every donor
    whose declared architecture differs from the dump's -- so the dump's
    architecture is a sound stand-in for a silent entry rather than a guess.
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

    `core.vol3_contract` is asked with the donor's release and architecture in
    hand, so the same scoped alternatives the BTF path gets apply here: a 3.10
    donor is told ``kallsyms_num_syms`` is a ``long unsigned int``, an aarch64
    donor that ``vmemmap_base`` is a pointer. Before this the donor leg saw
    only the corpus-head spelling, which is right for the mode and silently
    wrong for every kernel outside it.

    **No shape resolver is passed, deliberately.** A `ShapeDescriptor` names a
    struct by its member signature, and answering that needs the dump's own
    type table -- which this path, having no BTF, does not have. Without a
    resolver `resolve_symbol_type` skips shape alternatives instead of
    guessing, so ``tk_core`` on a pre-6.13 donor falls through to the donor's
    own type and then to void. That is the same answer it got before shapes
    existed, and no synthetic descriptor can reach the emitted JSON.

    The contract is derived from the ground-truth corpus, not from the donor
    in hand, so it names types a borrowed profile need not carry -- and
    writing one into that profile's namespace produces a reference nothing
    resolves. The concrete case: a ubuntu-20.04 5.4 donor paired with 5.10-era
    kallsyms gets ``prb``, whose type points at ``printk_ringbuffer``, a
    struct that did not exist in 5.4. Across a 150-donor sample of
    ``~/.cache/pakunoda/isf_profiles`` this is not a corner: 49 % define no
    ``printk_ringbuffer``, 17 % no ``taint_flag``, 9 % no ``ftrace_ops``.
    Passing ``donor_sections`` lets the contract's own `descriptor_resolves`
    guard try the *next* alternative before giving up, which one flat
    descriptor could never do.

    Void is the honest answer and Volatility tolerates it -- a plugin reading
    the symbol gets an untyped address, which is what we actually know. A
    dangling struct reference instead loads fine and raises inside the plugin.

    Names are appended to ``withheld`` rather than logged here: this runs once
    per live kallsyms symbol, which is tens of thousands of calls, and the
    caller summarises them in a single line. Only a name the contract had an
    applicable answer for is recorded, so "withheld" keeps meaning "we knew a
    type and this donor could not satisfy it" rather than "this name is not in
    the table". The early return is also what keeps the common path -- the
    ~99 % of kallsyms names the contract says nothing about -- to a single
    lookup.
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

    Closes the donor leg's half of the check the BTF leg already gets. There,
    ``pipeline._check_and_omit_layout_anomalies`` runs *after* the anchor
    merge, so an anchor whose address is not a kernel VA -- or sits in the
    linear map, which is what an anchor derived from a wrong base looks like --
    is convicted before it reaches the ISF. On this leg the de-shift report was
    already spent: `apply_report(..., report_anomalies=True)` and the
    ``report_sink`` append both run before the merge, so anchors arrived after
    the only judgement this leg made and `_apply_live_kallsyms` wrote them out
    unchecked.

    Only the newly adopted names are judged. Everything already in *symbols*
    was judged by `deshift_and_report` and reported by `apply_report`, and
    re-checking it here would warn about the same anomaly twice -- the same
    duplication ``already_reported`` exists to prevent on the BTF leg.
    `adopt_gap_symbols` never overwrites, so the key-set difference is exactly
    the set the merge contributed.

    No ``classes`` map is passed, which makes every anchor KERNEL_IMAGE: the
    kallsyms tables are ``.rodata`` in the static kernel image, which is the
    class that default already names. ``physical_ranges`` is likewise omitted
    because it bounds only the PHYSICAL class, which no anchor can be in
    without a classes map to put it there.

    The kernel release *is* passed, read off *result* rather than off the donor
    profile. It picks the link-base generation the image window is drawn for,
    and these anchors are addresses out of the dump's own kallsyms tables, so
    the dump's release is the one that describes them -- the donor's release
    describes a different kernel's layout and would be the wrong key. It is the
    same value `_scan_live_kallsyms` handed the extraction that produced them,
    so the window and the base agree. An absent or empty release is passed as
    None, which every architecture reads as "no generation stated" rather than
    as an empty one.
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

    Split from ``_apply_live_kallsyms`` (R60) so the recovered symbol table is
    available *before* a donor profile has even been chosen. Rule 3 of
    ``disambiguate_init_task_candidates`` no longer consumes the table itself:
    it takes an ``anchor_phys`` computed from it, by pairing this table's
    ``linux_banner``/``init_task`` displacement with the banner's own physical
    location (``resolve_init_task_phys``). Either way, without this table that
    rule falls through to the lowest-physical guess and flags a false
    "container_host". Returns ``({}, 0)`` when extraction fails.

    ``report_sink``, when given, also receives the `DeshiftReport` this scan
    produced -- the same object `apply_report` is fed below. The two-tuple
    return cannot carry it: the report holds the per-symbol `AddressClass` map
    and the anomaly list, and a caller that wants to run the pipeline's own
    layout check over this table needs both. Nothing is appended when the scan
    finds no kallsyms, which is what lets a caller tell "scanned, found
    nothing" apart from "found a table with no anomalies".

    ``link_frame_slide`` is forwarded unexamined to
    `extract_and_deshift_kallsyms`; see `LinkFrameSlideSource` for what it is
    and why it arrives as a callback. Defaulted to ``None`` so the three
    callers that have no such source are unchanged by construction rather than
    by inspection.

    ``deadline`` is forwarded the same way, and is what bounds the scan on the
    donor legs (R163). It is defaulted to ``None`` for the same reason, and the
    `ScanTimeoutError` arm below is now load bearing on every caller that
    supplies one rather than only on the one that supplies a
    ``link_frame_slide``.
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

    The except arm stays narrow on purpose -- it wraps only the extraction
    call -- so it cannot swallow an error raised by `apply_report` or by a
    caller further down the chain.

    `ScanTimeoutError` is re-raised: a deadline is not an extraction failure,
    and this arm is the one place on this branch where the two became
    confusable. It was first needed for `link_frame_slide`, which runs
    `_scan_vmcoreinfo` and re-raises `ScanTimeoutError` precisely so a timeout
    stays a timeout. R163 widened it: the scan itself now carries the clock,
    so this arm protects every caller that passes a ``deadline``, not only the
    one that passes a callback. Caught as a failure it would return `({}, 0)`
    and let the run emit a symbol-less profile with `timed_out` False -- a
    wrong answer reported as a complete one, which is what `_RunClock` exists
    to prevent. Re-raised ahead of the broad arm, as `_execute` does.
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

    This path has no later layout check over *this* table, so it reports the
    anomalies the de-shift found. `_check_merged_anchors` judges only what the
    merge adds after this point.

    The anchors are offered here, and not after `_apply_live_kallsyms`: that
    function emits exactly `syms.keys()` and rebuilds the donor's symbol table
    from it, so an anchor added afterwards would be dropped on the floor.
    Gap-filling only, so a kernel whose kallsyms names these keeps its own
    answer.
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
    so without this record nothing downstream can tell a text-only table from
    one that merely lacks a name. The counts only, not the mapping; nothing is
    written when the extraction carries no census.
    """
    census = census_of(extraction.metadata)
    if census is not None:
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = census


def _record_live_kallsyms_time(result: Any, t0: float) -> None:
    """Charge the live scan's wall time to ``no_btf_live_kallsyms``.

    Runs from a ``finally`` so it covers both the failure return and the
    success path: the scenario this timer exists for was a 256 s scan that
    FAILED and returned ({}, 0) with zero trace in the timing report.

    On a link-frame decode this figure *includes* the vmcoreinfo sweep:
    `link_frame_slide` runs `Pipeline._early_note_slide` from inside the
    extraction call, so the 13--15 s whole-dump sweep is inside this window.
    That same sweep is reported once, separately and non-overlappingly, under
    `result.timings["vmcoreinfo"]` -- it is one sweep charged to two keys, not
    two sweeps. So the timing keys do not sum to wall-clock on this branch,
    and no number here is netted out to make them: subtracting one from the
    other would invent a precision neither measurement has.
    """
    result.timings["no_btf_live_kallsyms"] = time.monotonic() - t0


def _donor_stated_type(donor_symbols: Mapping[str, Any], name: str) -> dict[str, Any] | None:
    """The donor's own descriptor for *name*, or ``None`` when it states none.

    Two ``isinstance`` checks over what used to be
    ``donor_symbols.get(name, {}).get("type")`` -- an expression annotated
    ``dict[str, Any] | None`` over an unchecked chain of ``Any``. A donor
    whose entry was not a mapping raised ``AttributeError`` on the second
    ``.get``, and a donor whose ``type`` was a string or a list flowed onward
    as a "descriptor" for `pkmap_count_descriptor` to call ``.get`` on. Both
    are malformed-donor cases, and this is the leg whose entire purpose is
    surviving imperfect donors -- so the shape is checked rather than
    asserted, and an unusable one degrades to the curated type exactly as an
    absent one does.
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

    Three sources, strongest first: `pkmap_count`'s measured element count,
    then the donor's own dwarf2json type when it is more than void, then
    `core.vol3_contract` scoped to the donor.

    `pkmap_count` comes first and is the reason this decision is a function
    rather than an expression. Volatility's 32-bit stacker reads
    ``get_symbol("pkmap_count").type.count`` inside ``stack()`` to choose
    between its PAE and two-level paging layers, and that read is uncaught: a
    donor that types the symbol ``void`` -- which dwarf2json does, measured on
    both i386 donors in the corpus -- raises ``AttributeError`` before any
    plugin runs. Only an ``array`` descriptor answers ``.count`` at all, so
    this one name is routed through `pkmap_count_descriptor`, which derives
    ``LAST_PKMAP`` from the symbol's own span in *syms* and is the single
    decision every emitting leg shares. The donor's ``void`` is passed as its
    ``btf_type`` rung deliberately: that rung only fires for an *array*, so a
    void donor type falls through to the logged ``count: 0`` tombstone rather
    than being emitted as the crash.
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

    Profile symbols carry addresses from the reference vmlinux they were built
    from, which differ from the running kernel under KASLR or a different patch
    level. Mutates ``isf_dict`` in place; leaves the donor's symbols untouched
    when ``syms`` is empty (extraction failed upstream, in
    ``_scan_live_kallsyms``).

    Keeps the donor's own dwarf2json type for a name when it is more
    informative than the contract's: dwarf2json types most kallsyms entries
    (mostly function symbols) as ``void``, while `core.vol3_contract` only has
    real types for the set of Vol3-critical names. Preferring a non-void donor
    type and falling back to the contract for everything else is strictly more
    informative than either source alone.

    ``scope`` is the donor's own release and architecture, which is what lets
    the contract's scoped alternatives apply here as they already do on the
    BTF path. Defaulting it to `UNSCOPED_DONOR` keeps every existing caller
    working unchanged: an unknown release and architecture match every scope,
    so the fallback degrades to the declaration-order behaviour rather than to
    no type.

    Only the donor's ``type`` field is copied, never the whole entry: a donor
    entry may carry ``constant_data`` from the donor kernel (notably
    ``linux_banner``), and shipping the wrong kernel's banner bytes would be a
    correctness regression. ``stamp_banner_constant_data`` re-stamps
    ``linux_banner`` afterwards, but nothing re-stamps any other symbol.

    The emitted key set is exactly ``syms.keys()``, never the donor's: a
    donor-only name re-added here would carry the donor's stale address,
    which is exactly the defect this live-kallsyms replacement exists to fix.
    That remains true of *this* function and is why the two live apart: a
    later, separately gated step -- `_carry_donor_symbols`, which runs only
    once the runtime displacement has been measured, the live table de-shifted
    into the link frame, and the donor's build identity proven by a banner that
    compares equal to the dump's -- may re-add donor-only names, because by
    then their addresses are derived rather than stale. Nothing here knows any
    of those facts, so nothing here may act on them.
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

    Both no-BTF fallbacks -- the version-matched one and the best-effort one --
    need exactly this sequence, and the order between the five steps is
    load-bearing rather than incidental, so it is stated once here instead of
    at each call site:

    1. the donor's own entries are captured *first*, because
       `_apply_live_kallsyms` replaces ``isf_dict["symbols"]`` wholesale and
       those entries are the input `_derive_donor_data_symbols` reads;
    2. the live kallsyms table lands next, carrying the running kernel's
       addresses in place of the reference vmlinux's;
    3. the donor's static data symbols are derived *after* it, because that
       step is gap-fill and must not displace anything kallsyms answered;
    4. the rest of the donor's table is carried next, gated on the donor
       being proven to *be* this build, on the displacement step 3 measured,
       and on the live table having been de-shifted into the link frame. It
       runs after step 3 because step 3's `Derivation` is its input twice
       over: for the displacement, and for the set of derivable names step 3
       *refused*, which this step must withhold rather than gap-fill at the
       address just declined. Its relation to `pkmap_count` is not an ordering
       matter at all -- `CARRY_EXCLUDED_SYMBOLS` excludes that name
       unconditionally, so the two could be swapped without reintroducing the
       stacker crash, and the sequence below is only what reads most clearly;
    5. the banner is stamped *last*, because `stamp_banner_constant_data`
       only writes ``constant_data`` into a ``linux_banner`` entry that
       already exists, and on a ``CONFIG_KALLSYMS_ALL=n`` kernel step 3 is
       what creates it.

    Step 3 has a second half, run at the same point and for the same reason:
    `pkmap_count` is a donor-only name on a ``CONFIG_KALLSYMS_ALL=n`` kernel
    and is dropped by step 2 like any other, but Volatility's *stacker* reads
    its declared element count to pick a paging layer. It is gap-filled
    separately from the five address symbols because nothing in the image can
    confirm an element count --
    `donor_data_symbols.carry_donor_pkmap_count` has the argument.

    *profile* is the donor manifest entry, needed only for the scope
    `_apply_live_kallsyms` resolves curated types against. *selection_tier*
    is how closely it matched, which is what decides whether its
    `pkmap_count` may be carried; it defaults to
    `SELECTION_TIER_UNKNOWN`, the value that carries nothing, so a caller that
    does not know cannot accidentally assert a flavour match.

    `taint_flags`'s element count is deliberately *not* settled here: the
    donor's own count belongs to the donor's build, and it is overwritten from
    the image by `pipeline._finalize_emitted_isf`, the one chokepoint every
    emitting leg passes before its provenance stamp -- so no arch guard or
    install path can let a donor count survive unverified.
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
#: `pkmap_count`. Present whether or not it was carried, because "the donor
#: stated 512 and the match was too loose to trust it" is a finding an
#: operator needs and is indistinguishable, after the run, from "the donor
#: never stated it" unless it is written down.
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

    The refusals reach ``result.warnings`` rather than only the log, on the
    same principle as `_derive_donor_data_symbols`': a profile that will make
    Volatility select the wrong paging layer on a PAE image must say so to the
    operator, not merely fail to mention it.

    *flavour_settled* is whether the selection settled the build flavour
    (`flavour_certain`), decided by the caller because the CRC tier's answer
    depends on how many anchors matched.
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
#: individually witness. Present whether or not anything was carried, on
#: `DONOR_PKMAP_COUNT_KEY`'s principle: "the donor stated 75,209 names and the
#: match was too loose to trust them" is a finding an operator needs, and is
#: indistinguishable after the run from "the donor stated none" unless it is
#: written down.
DONOR_CARRIED_SYMBOLS_KEY = "donor_carried_symbols"


def _carry_donor_symbols(
    result: Any,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    selection_tier: str,
    derivation: Derivation,
) -> None:
    """Gap-fill the donor's remaining names, and file what was decided.

    The identity part of the gate is `SELECTION_TIER_EXACT_BANNER` alone, and
    deliberately **not** the `FLAVOUR_CERTAIN_TIERS` that its neighbour
    `_carry_donor_pkmap_count` passes one line above. Side by side the two
    read as one gate spelled twice; they are two gates, because a count is a
    layout fact a release token settles and an address is not. The argument is
    written out once, at `carry_donor_symbols`, which is what enforces it. Do
    not DRY the two together on the strength of how they look here.

    *derivation* is `_derive_donor_data_symbols`' whole result, passed in
    rather than re-derived: re-deriving would run every self-referential
    witness read against the dump a second time for numbers already in hand.
    Two things are read off it. Its ``slide`` is the measured displacement,
    one part of the gate. Its ``adopted`` set decides *exclude*: every
    derivable name the derivation did not adopt is withheld from the bulk
    carry, because a name it refused was refused against a value read out of
    this dump, and carrying it a moment later at the same donor address turns
    that measurement into an adoption. Names in the set difference that were
    merely already answered by the live table cost nothing -- the carry skips
    a live name anyway -- so the difference needs no finer distinction here.

    **The third part of the gate is the live frame**, and it is asked by name:
    `core.deshift.live_symbol_frame` reads which frame this run's live kallsyms
    symbols ended up in, and `live_frame_corrected` decides whether a donor's
    link addresses are in that same frame. The frame half alone, deliberately:
    an absent slide is already named as its own closed part below, and folding
    it in here would print the frame cause on a run whose de-shift did measure
    one. Both the rule and the hazard it avoids are written out there, once,
    because `_derive_donor_data_symbols` asks the fuller question a few lines
    above about the five derivable names, and two open-coded spellings of one
    gate is how the bulk carry and the derivation come to disagree about the
    same table.

    Both the refusal and the adoption reach ``result.warnings``, on
    `_derive_donor_data_symbols`' principle -- a profile whose key set was
    widened on the strength of a build-identity claim has to say so to the
    operator. At most three lines, never one per name: the population is the
    donor's whole symbol table. Zero lines when there was nothing to say at
    all -- a closed gate over a donor that stated no symbol, which is what the
    best-effort call site hands in on every run.

    The record is filed either way, and it carries all three parts of the gate
    -- the selection tier, the slide and whether the live frame was corrected
    -- so an absent ``refusal`` cannot be misread as an open gate on the silent
    run above.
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

    Every sample list is re-capped here, not merely copied. The cap that ran
    at construction is one lost slice away from writing all 39,331 names into
    the JSON, which is exactly the report `_CARRY_NAME_LIMIT` argues against;
    `capped` is the one spelling both ends share.

    ``witness_refused`` is not capped: the ``exclude`` the carry was given is
    `DERIVABLE_DATA_SYMBOLS` minus what was adopted, so it holds at most five
    names, and the point of the field is that they are readable rather than
    counted.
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

    ``witness_refused`` earns the carried line on its own: a run that carried
    nothing but withheld a name its witness refused has made a decision, and
    a silent decision is the fail-open this step exists to close.

    Address conflicts are reported, never acted on: R128 carries donor-only
    names and leaves the duplicate-name tie-break to R135. Kept out of the
    carried count so the number cannot read as a fix.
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

    Thin back-compat wrapper around ``_scan_live_kallsyms`` +
    ``_apply_live_kallsyms`` (R60 split them so the scan could run before a
    donor profile exists). Kept because existing callers and tests depend on
    scan-then-apply being available as a single callable; new code that needs
    the kallsyms table before a donor is chosen should call the two halves
    separately instead.

    ``deadline`` is forwarded to the scan. It is the one leg R163 left with no
    clock in practice: every caller of this wrapper is a test, so nothing on a
    production path reaches `KallsymsScanner` through here unbounded. The
    parameter exists so that a caller which *does* acquire one can pass it
    without reaching past this wrapper.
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

    Both None unless `pipeline.Pipeline._settle_running_kernel` found the
    running kernel's note, so every single-kernel run constructs the scanner exactly
    as before. ``getattr`` because stand-in results need not carry the field.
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
    """The note `Pipeline._settle_kallsyms_directing_note` settled, or None.

    ``getattr`` for the same reason as `running_kernel_hints`: stand-in
    results need not carry the field.
    """
    note = getattr(result, "kallsyms_directing_note", None)
    return note if isinstance(note, RunningKernelNote) else None


def settled_banner_phys(result: Any) -> int | None:
    """Physical address of the banner the pipeline settled on.

    Requires the scan result's bytes to match the chosen banner, so the
    ``linux_banner`` copy in .rodata is used rather than ``linux_proc_banner``
    or a dmesg copy. Returns None rather than guessing when nothing matches:
    the whole probe is anchored on this address, so an unverified one would turn
    a good profile into a spurious refusal. Falls back to the sole candidate
    only when there is exactly one and hence nothing to confuse it with.

    An offset the pipeline recorded when it selected the banner
    (``result.banner_phys``) wins over byte matching: a stale page-cache copy
    can be byte-identical to the ``.rodata`` banner and sit earlier in the scan
    order. ``getattr`` because stand-in results need not carry the field.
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
    same-release copy as ``{"banner_phys", "agreements"}``. The labels are
    evidence (release read-backs included); they never ranked.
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

    Three questions, in the order that makes the third cheap. No architecture
    is not a claim about any port, so it cannot refuse. `FLAVOUR_CERTAIN_TIERS`
    records which tiers settle a build flavour -- ``exact_banner`` and
    ``exact_release``, because distributions put the flavour *in the release
    token* -- and a donor matched at one of those has nothing left to be
    uncertain about. Only then is the architecture asked.

    **Which ports have such a split is the architecture's fact to state.** This
    used to read ``arch.name != "x86_32"`` and carry the PAE prose inline,
    against the project's own "architecture as data, not conditional logic"
    rule: adding a second port with a build split -- or removing i386's --
    meant editing generic selection code.
    `ArchDefinition.unsettled_build_flavour` is the declaration, defaulted to
    None in `arch.base` so no other architecture changes, and overridden in
    `arch.x86_32` beside its other declarations, where the measurement that
    justifies it is recorded in full.

    Returns the message rather than a bool so the caller files one sentence in
    both the refusal and the override warning, and they cannot drift. The
    architecture supplies the clause naming what the tier failed to settle;
    the sentence around it is the same on every port.

    *flavour_settled* carries the CRC tier's anchor-dependent answer
    (`flavour_certain`); None reads the tier alone, as before.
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


def _gate_selected_profile(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    isf_dict: dict[str, Any],
    profile: dict[str, Any],
    tier: str,
    symbols: dict[str, int],
    kaslr_shift: int,
    *,
    init_task_phys: int | None = None,
    fetched: FetchOutcome | None = None,
    flavour_settled: bool | None = None,
) -> bool:
    """Structurally validate a donor profile against the dump, and record it.

    A near-miss profile resolves every field name and yields wrong offsets, so
    version matching alone cannot tell a correct profile from a broken one. The
    verdict is recorded either way, so a run can be audited after the fact.

    **Stamping the outcome belongs here, not in the callers.** The metadata
    naming a donor is the run's claim that it describes this dump, and it used
    to be written by each leg *before* calling this function -- so a refusal
    left behind a claim the gate had just denied. Two legs each remembering to
    stamp after the gate is a convention; doing it here is a guarantee, and a
    third leg cannot reintroduce the bug.

    ``init_task_phys`` is the anchor both no-BTF legs have already located by
    scanning for ``swapper/0``. It used to stop here: the probe re-derived its
    own anchor from the banner and, when that failed, accepted the donor on no
    evidence -- while this frame held an address that would have let every
    offset check run. Handing it down costs nothing and cannot change a verdict
    the banner delta could already reach.

    ``fetched`` is the download that put this donor's file on disk, when this
    run performed one. It travels to `_stamp_selected_donor` rather than being
    recorded by the walk that produced it, because the keys it writes are part
    of the same claim every other ``profile_*`` key makes -- "this is the donor
    this run used" -- and that claim is only true once the gate has kept it.

    Two things can refuse a donor here. `_flavour_uncertain_refusal` runs
    first and is a fact about the *selection* -- an x86_32 donor whose tier
    never settled PAE -- so it needs no dump read and is answered before the
    probe pays for one. The probe's verdict is the second.

    Returns False when the profile should be refused, which lets the caller fall
    through to structural recovery rather than emit a silently wrong answer.
    """
    profile_name = profile.get("filename", "?")
    if not _flavour_gate_passes(
        arch, config, result, profile, tier, flavour_settled=flavour_settled
    ):
        return False

    verdict = probe_profile(
        dump,
        arch,
        isf_dict,
        settled_banner_phys(result),
        symbols,
        kaslr_shift,
        init_task_phys=init_task_phys,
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

    An accept backed by no check that read the dump is not a validation, and
    the operator is the one who has to know the difference. The default log
    level is WARNING, so an INFO line there would be invisible.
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

    Extracted once so the accept and refuse records cannot describe the same
    donor differently. Key names are `pipeline._donor_provenance`'s, so a
    refused record reads against a selected one without a translation table.
    """
    return {
        "filename": profile.get("filename", "?"),
        "kernel_version": profile.get("kernel_version", "?"),
        # The donor's own architecture, derived exactly as the compatibility
        # check derives it. None stays None: provenance then reports
        # `arch: null` rather than borrowing the dump's architecture for a
        # donor that never declared one.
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

    Written *after* the gate, never before. These keys are the run's claim that
    a donor profile describes this dump, and a refused donor is exactly the
    case where that claim is false -- yet the metadata used to be stamped ahead
    of the gate and left behind on the refusal path, so a run that correctly
    declined still named a profile it had rejected. The corpus harness reads
    `profile_selected`'s mere presence as "the donor rung fired"
    (`experiments/ground_truth_harness.py`), so the leak reported a refused
    donor as a successful selection.

    ``fetched`` is the outcome of a download this run performed for this donor,
    and only ever that: the walk hands one over only when it actually called a
    fetcher, so `PROFILE_SOURCE_URL_KEY`'s absence keeps meaning "the file was
    already there". The hash is recorded beside the URL rather than instead of
    `pipeline._donor_file_sha256`, which hashes the file the loader read -- two
    routes to the same bytes, kept apart so a disagreement is visible.
    """
    facts = _donor_facts(profile, tier)
    result.metadata["profile_selected"] = facts["filename"]
    # Recorded so provenance stamping can hash the file that was actually
    # loaded: an entry carrying `isf_path` (the ARM64 harvest convention)
    # resolves outside ISF_CACHE_DIR, where a filename-only lookup misses.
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

    Both keys or neither: a URL without the hash of what came back from it
    describes an intention rather than a transfer. `sha256` is populated
    exactly when `donor_fetch` wrote bytes, which is the condition that makes
    "this run downloaded it" true.
    """
    if fetched is not None and fetched.ok and fetched.url and fetched.sha256:
        result.metadata[PROFILE_SOURCE_URL_KEY] = fetched.url
        result.metadata[PROFILE_FETCHED_SHA256_KEY] = fetched.sha256


def kcrctab_anchors(result: Any) -> Mapping[str, int] | None:
    """The dump's anchor CRCs the ``__kcrctab`` carve recorded, or None.

    Read off the typed `KcrctabFacts` the pipeline keeps at ``result.kcrctab``
    -- and only when they say ``modversions`` is on: an empty table is what
    ``CONFIG_MODVERSIONS=n`` leaves, and it is not evidence of anything. A
    result carrying no typed facts (the stand-ins tests build) is read from
    the ``metadata[KCRCTAB_KEY]`` record `pipeline._kcrctab_record` writes
    beside them, which states the same anchors.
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

#: The CRC matched, but the family or the compiler pairing is one where the
#: corpus has only *observed* the implication rather than being able to rely
#: on its construction: kABI-frozen distributions keep CRCs stable across
#: edits, and a clang-built donor against a gcc-built dump (or vice versa)
#: shares the definition but not necessarily what the compiler made of it.
TYPE_TIER_CRC_EMPIRICAL = "crc_certified_empirical"

#: No anchor covers the struct; it is as good as the version match.
TYPE_TIER_VERSION_MATCHED = "version_matched"


def compiler_from_banner(banner: str | bytes | None) -> str | None:
    """``"clang"``, ``"gcc"`` or None, read off a kernel banner.

    Clang is tested first: a clang banner reads ``(Ubuntu clang version
    14.0.0-1ubuntu1)`` with no ``gcc`` in it, while some gcc banners carry
    ``(GCC)`` and nothing else, so the two words decide it between them.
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

    Written beside the donor stamp, after the gate: every struct in the
    donor's ``user_types`` gets a record -- `TYPE_TIER_VERSION_MATCHED` unless
    the CRC tier certified it, in which case the anchor and CRC that did, the
    donor, the certification label, and ``size_uncertain`` when the struct's
    CRC class disagrees on size in the corpus. The cap (`_crc_tier_cap`) is
    computed once for the pair, because it is a fact about the dump's family
    and the two compilers, not about any one struct.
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

    `donor_index.is_fetchable` already draws exactly this line -- a relative
    ``isf_path`` under the upstream prefix is a shape no operator-written row
    has -- so asking it is cheaper and truer than carrying a second provenance
    field that could disagree with the path. The import is function-local for
    the cycle `_selectable_profiles` documents.
    """
    from pakunoda.donor_index import is_fetchable

    return is_fetchable(profile)


def _record_refused_donor(result: Any, profile: dict[str, Any], tier: str) -> None:
    """Record which donor was refused, under a key that cannot be mistaken.

    The audit trail the pre-gate stamping provided is worth keeping; what is
    not is recording it under the keys that mean "this is the profile this run
    used". A separate key says the same thing without any consumer reading it
    as a selection. `profile_probe` already holds the verdict that explains it.
    """
    result.metadata["profile_refused"] = _donor_facts(profile, tier)


# ------------------------------------------------------------------
# Top-level no-BTF fallback entry points
# ------------------------------------------------------------------


#: How many donor files one run will open before it stops looking.
#:
#: Five, not "all of them". Each further attempt re-selects from scratch, and
#: on the author's 8,756-entry manifest one selection measures 60 ms -- only
#: 10 ms of it the JSON re-parse, the other 50 ms rebuilding every candidate's
#: comparison keys. Five attempts therefore cost about 0.3 s against a 23.7 s
#: end-to-end budget, and 1.8 s in the worse case where the files exist but are
#: truncated and each pays a partial decompression. Unbounded is a different
#: shape of number: a payload directory that is simply empty would walk all
#: 8,588 compatible candidates at 60 ms each, roughly nine minutes of looking
#: for a file the first attempt already proved absent.
#:
#: Five is also past the point of diminishing returns on donor quality. Rank
#: degrades monotonically, so attempt *k* is the *k*-th best donor, and the
#: structural gate is the thing likely to refuse the sixth. Real damage is
#: sparse -- one interrupted download, one deleted file -- so six consecutive
#: unreadable donors describe a broken cache, which is something to report
#: rather than to retry through.
MAX_DONOR_LOAD_ATTEMPTS = 5


@dataclass(frozen=True)
class DonorLoadAttempt:
    """The outcome of walking ranked donors until one's ISF file loads.

    Four outcomes, and the callers have to tell them apart: a donor loaded;
    no donor matched the kernel at all; donors matched and not one of their
    files could be read; or donors matched and their files could not be
    downloaded. The middle two were a single bare ``None`` and read to the
    operator as the same sentence, which sent them looking for a donor that
    was in fact already sitting in their cache, corrupt. The last one is the
    same mistake one step earlier: "could not be downloaded" and "downloaded
    and corrupt" have different fixes, and collapsing them would hide the one
    that a single ``pakunoda donor fetch`` repairs.
    """

    #: The donor that loaded and its ISF dict, or None when none loaded. One
    #: field rather than two so the pairing cannot come apart.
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
    #: is offline. One boolean rather than the refusal text, because it is the
    #: only fetch failure whose remedy is a command the operator can be told.
    offline_refused: bool = False

    #: The download that put `loaded`'s file on disk, when this run performed
    #: one. None when the donor was already cached -- which is what makes
    #: `_stamp_selected_donor`'s absent-URL case mean what it says.
    fetched: FetchOutcome | None = None

    @property
    def passed_over(self) -> tuple[str, ...]:
        """Every donor the walk declined to use, by whichever route.

        Grouped by cause rather than kept in trial order: the two causes are
        reported separately and the combined tuple is only ever counted or
        listed, so the interleaving carries nothing a reader could use.
        """
        return self.unreadable + self.unfetchable

    @property
    def bound_reached(self) -> bool:
        """Whether `MAX_DONOR_LOAD_ATTEMPTS` ended the walk early.

        Derived rather than stored. The walk re-tests its bound before every
        selection, so reaching that many declined donors is the only way to
        leave it by the bound -- and a stored flag is a second statement of
        the same fact, maintained by hand on one of four return paths.
        """
        return len(self.passed_over) >= MAX_DONOR_LOAD_ATTEMPTS


def _donor_fetcher(
    config: PakunodaConfig,
) -> Callable[[dict[str, Any]], FetchOutcome]:
    """The download step both no-BTF legs hand to `_load_first_loadable_donor`.

    One builder rather than a closure written out at each leg, because the two
    would drift and only one of them would keep honouring ``--offline``. That
    flag is threaded here and nowhere else on this path: `donor_fetch` answers
    it before it can open anything, so an air-gapped run pays a refusal rather
    than a timeout, and the refusal names the file it wanted.

    The import is function-local for the cycle `_selectable_profiles`
    documents, and it also keeps `donor_fetch` -- and the `urllib` it pulls in
    -- off the import path of every run that never reaches the donor leg.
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

    None means "nothing was attempted", which is the answer for three of the
    four cases and is deliberately *not* spelled as a `FetchOutcome`: a row the
    catalogue does not own and a file already on disk are both perfectly good
    donors, and `fetch_donor` reports those as ``not_fetchable`` and
    ``already_cached``. The walk treats every non-ok outcome as a reason to
    move on, so letting those two reach it would skip donors that are fine.

    Asking `donor_index.is_fetchable` here rather than relying on
    `fetch_donor`'s own check is what makes that distinction, and testing the
    destination here is what keeps an already-cached donor from costing a
    function call that exists to open sockets.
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

    `donor_fetch._verify_and_store` parses the payload before it will let it
    into the cache and now keeps the result, so a donor this run downloaded is
    already parsed and re-reading the file would only decompress it again.

    Only `FetchReason.OK` carries a document. ``already_cached`` and "nothing
    was attempted" both arrive here with None and fall through to the read,
    which is the honest answer for them: nothing in this process has looked at
    that file, and a missing or damaged one must still be reported by
    `load_profile_isf` exactly as before.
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

    *select* receives the donors already found unreadable and is expected to
    return the best remaining one, or None when it has none left. Passing the
    exclusion set rather than an index keeps the ranking wholly inside the
    selector: this function never reorders donors, it only declines to accept
    a verdict of "none" that was really "this one file is corrupt".

    **Only a load failure retries.** The structural gate runs later and once,
    on whichever donor this returns; a gate refusal still ends the leg, because
    it is a statement that the donor contradicts the dump, and walking on from
    it would substitute a worse donor for one that was correctly declined.

    A selector that ignores the exclusion set -- a test double, mostly --
    would otherwise spin on one donor until the bound; returning the same key
    twice ends the walk instead, so the bound is a ceiling and not a cost.

    *fetch*, when given, is asked to put a candidate's payload on disk before
    it is opened -- see `_fetch_missing_donor` for the three cases where it is
    not asked at all. A refusal is treated exactly as an unreadable file is:
    the donor joins the exclusion set and the walk moves on, so the bound, the
    repeat guard and the ranking all keep their existing meanings and a dead
    mirror cannot cost more than five attempts. Defaulting to None keeps every
    caller that predates fetching -- and every test double -- behaving as it
    did, because "no fetcher" and "nothing to fetch" take the same path.

    One list of the donors tried drives the bound and the exclusion set; the
    two name lists beside it record *why* each was declined, which the single
    list cannot express once there are two ways to fail. They are appended to
    in the same place, so they cannot fall out of step with it.

    A candidate this run *downloaded* is read from `FetchOutcome.document`
    rather than off the disk. The fetch already parsed those bytes -- that
    parse is the check that keeps an HTML error page out of the cache -- so
    calling `load_profile_isf` here decompressed and parsed the same file a
    second time, 521 ms on the median donor and 1,226 ms on the largest, up to
    five times per walk. `_loaded_isf` is where that choice is made; every
    other case still reads the file, because nothing else has seen it.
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

    Mutable on purpose: it is the walk's accumulator, never a value handed
    out. `attempt` snapshots it into the frozen `DonorLoadAttempt`, so every
    return path reports the lists as they stood at that moment.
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

    Both no-BTF legs reach this the same way, so one helper keeps them from
    wording it differently. The wording's whole job is to not read like "no
    donor exists for this kernel": donors *did* match, and the fix is to the
    cache rather than to the corpus. The count is part of the message because
    "1 of 8,756 is corrupt" and "the payload directory is empty" want very
    different next moves from the operator.

    There are now two ways to be declined and they get their own clauses,
    because they want different next moves too: an unreadable file is damage
    to repair, a payload that would not download is a transfer to retry, and
    the message used to assert the first of a walk that may have done neither.
    A run refused for being offline gets the one remedy that is a command.

    One warning, not two: hitting the attempt bound is a clause about the same
    event, and appending it separately made the run restate a count it had
    just given. The counts are of donors *tried*, not of donors that matched --
    once the bound fires those are different numbers, and only the first is
    one this function knows.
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

    The retry is a silent quality downgrade otherwise. `cli` reports
    ``result.warnings`` in its JSON output and a `logger` line reaches only the
    log stream, so a run that fell from its first-ranked donor to its third
    would leave nothing a report consumer could see -- while both ways of
    failing outright do leave a record. A degraded success is exactly the case
    an operator needs told about, because the offsets came from a donor the
    ranking had already passed over.

    **The message names the cause it actually observed.** `passed_over` was
    widened from "unreadable" to "unreadable or unfetchable", and the wording
    was not: every degraded run told the operator to repair their donor cache,
    including the ones where nothing was wrong with the cache and the better
    donor had 404ed or been refused for being offline. The clauses below are
    built the way `_warn_isf_load_failed` builds its own, for the same reason
    -- a damaged file, a transfer that did not happen, and an air-gapped run
    want three different next moves.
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
#: Kept rather than overwritten silently: the two numbers differing by exactly
#: :data:`~pakunoda.init_task.VALIDATOR_BACKWARD_SPAN` is the V-3 signature,
#: and an operator who cannot see both cannot recognise it.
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

    The second half of the V-3 fix; see
    `~pakunoda.init_task.resolve_init_task_from_comm_hits` for why it runs here
    rather than inside the scan. Returns *current_phys* unchanged whenever the
    donor cannot improve on it -- an absent ``task_struct``, an unstated
    ``comm`` offset, or no derived base corroborated by the bytes -- so a
    partial or mispaired donor degrades to the search's answer rather than to
    a failure.

    Records both addresses and which one won, because their difference being
    exactly ``VALIDATOR_BACKWARD_SPAN`` is the phantom's fingerprint and the
    only way an operator recognises it after the fact.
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
    """Fallback when BTF is absent: detect init_task, select profile.

    Uses InitTaskFinder (string search for "swapper/0") to locate
    init_task without any BTF or prior knowledge. Then selects the
    closest-version profile from the manifest and returns its ISF
    JSON dict.

    Returns the selected ISF JSON dict, or None on failure.

    ``kallsyms_sink`` receives the `DeshiftReport` for the symbol table this
    function scans for below, whether or not a donor profile is found. That
    matters because *every* return path here can be None while the scan
    succeeded: the table is a full, de-shifted kallsyms and the caller's next
    move on a None is WS8 structural recovery, which needs exactly this table
    and has no other way to obtain it -- before R93 it emitted an ISF with
    zero symbols, which Volatility cannot load at all. An out-parameter rather
    than a widened return type because the donor leg works and its callers and
    tests all depend on the current one-dict return.

    ``prescanned_kallsyms`` lets a caller that already scanned the dump -- the
    vmcoreinfo-types leg, which scans to cross-validate its note -- hand the
    ``(syms, kaslr_shift)`` forward so this function does not scan a second
    time. That second scan not only cost seconds; it re-applied the same
    de-shift anomaly warnings, printing every one twice. When it is given, the
    ``kallsyms_sink`` is assumed already filled by that earlier scan.

    ``deadline`` is the run's clock, and it is what makes the kallsyms scan
    below interruptible. This is the donor leg's *only* scan on the common
    path, and it is the long one -- measured at 256 s on a dump whose container
    the scanner had to work out the hard way. Without a clock every checkpoint
    inside `KallsymsScanner` is a no-op, so ``--timeout`` is silently not
    honoured for the whole of it: the run overshoots and reports success. It is
    forwarded rather than consulted here -- to that scan, and on to
    ``no_btf_best_effort_fallback`` -- and nothing bounds a run whose
    ``prescanned_kallsyms`` already holds the table, because there is then no
    scan left to bound.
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

    The live kallsyms table and its de-shift, the commensurable anchor derived
    from it, the ``init_task`` the ``swapper/0`` search settled on, and every
    ``comm`` hit that search saw -- the donor phase replays the hits against
    the donor's layout instead of sweeping the dump a second time.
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

    R60: scan for live kallsyms before init_task selection, so
    find_init_task_blind has a kallsyms anchor available (Rule 3 of
    disambiguate_init_task_candidates) instead of falling through to the
    lowest-physical guess and flagging a false "container_host" warning. This
    means the scan now runs even on a path that later bails out before a
    profile is chosen (no kernel_version, or no manifest match) -- that is
    an acceptable trade: the scan costs 0.69 s on centos-7 after the
    R46/R50 fix, and running it once here is cheaper overall than the
    second full scan no_btf_best_effort_fallback used to run on its own
    (see its ``syms``/``kaslr_shift`` parameters). A caller upstream
    that already paid for the scan passes it in rather than making us repeat
    it (and its warnings).
    """
    if prescanned_kallsyms is not None:
        return prescanned_kallsyms
    return _scan_live_kallsyms(
        dump, arch, config, result, report_sink=kallsyms_sink, deadline=deadline
    )


def _init_task_anchor_phys(dump: MemoryDump, result: Any, syms: dict[str, int]) -> int | None:
    """The physical ``task_struct`` base the live table and banner imply, or None.

    R69: derive a commensurable anchor -- the physical address of the
    task_struct base itself -- for Rule 3 of
    disambiguate_init_task_candidates. Both None cases fall through
    to anchor_phys=None: banner_phys is None when the banner scan found no
    (or more than one unmatched) linux_banner copy, and
    resolve_init_task_phys returns None when ``syms`` lacks
    ``linux_banner``/``init_task`` (including the ({}, 0) it gets on a
    failed scan), and -- R78(c) -- when the derived anchor lands outside the
    dump's physical extent, which is what a page-cached banner copy from a
    never-booted kernel image produces.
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

    V-3: the ``comm`` string hits are kept, not just the winner. The donor
    that states where ``comm`` sits inside ``task_struct`` is selected later,
    *after* this scan -- it is chosen by the banner this same pass reads --
    so `_refine_init_task_with_donor` replays the subtraction against the
    donor's layout once one exists, using these hits instead of sweeping the
    dump a second time.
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
    # Store the detected address for downstream consumers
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

    Mutable on purpose: `matched_tiers` and `crc_selections` are the sinks
    `select_profile_from_manifest` fills, and they are read back once a donor
    has loaded. The banner and architecture are read off the run at each call,
    exactly as the closure this replaces read them.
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
        """A selector carrying this run's Leg C anchors.

        Leg C evidence: the anchor CRCs `Pipeline._carve_kcrctab` recorded
        earlier on this same branch, or None when the dump has no modversions
        table -- in which case the selector walks exactly the ladder it always
        did. Read off the run rather than passed in, so no caller changes.
        """
        return cls(result, arch, dump_version, kcrctab_anchors(result))

    def __call__(self, exclude: Collection[DonorKey]) -> dict[str, Any] | None:
        """Best donor not yet found unreadable, and the tier that found it.

        The sinks are emptied first so they keep describing *one* selection,
        the way their contract says. Retrying without this would leave the
        tier of a donor the run is not using sitting in front of the tier of
        the one it is.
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

    V-3: once a donor states `offsetof(task_struct, comm)`, the anchor can be
    arithmetic rather than a backward search. Done before the gate, because
    the gate reads ``comm`` *from this address* and a phantom one made it
    refuse correct donors on both i386 dumps in the corpus.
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
    return _install_gate_and_stamp(
        dump,
        arch,
        config,
        result,
        isf_dict,
        profile,
        selector,
        located,
        init_task_phys=init_task_phys,
        fetched=attempt.fetched,
    )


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

    When donors matched and not one of their files could be read, it stops.
    The best-effort leg would relax the version requirement, which answers a
    question nobody asked: the corpus has the right kernel, the payload is
    damaged, and a looser match would hide that behind a worse donor.

    Otherwise, the secondary fallback: try closest profile + live kallsyms.
    The scan already ran, so its result is handed down instead of scanning a
    second time.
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
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    isf_dict: dict[str, Any],
    profile: dict[str, Any],
    selector: _TieredDonorSelector,
    located: _BlindInitTask,
    *,
    init_task_phys: int,
    fetched: FetchOutcome | None,
) -> dict[str, Any] | None:
    """Install the dump's symbols into the donor, gate it, and stamp what was kept.

    The tier is read ahead of the install because the install needs it: the
    donor's `pkmap_count` may only be carried when the tier establishes a
    shared build flavour.
    """
    tier = selector.tier()
    crc_selection = selector.crc_selection()
    settled = flavour_certain(tier, crc_selection)
    _install_dump_symbols(
        dump,
        arch,
        result,
        isf_dict,
        located.syms,
        profile,
        tier,
        flavour_settled=settled,
    )

    if not _gate_selected_profile(
        dump,
        arch,
        config,
        result,
        isf_dict,
        profile,
        tier,
        located.syms,
        located.kaslr_shift,
        init_task_phys=init_task_phys,
        fetched=fetched,
        flavour_settled=settled,
    ):
        return None

    stamp_type_provenance(result, isf_dict, profile, crc_selection)
    result.warnings.append(_selected_donor_warning(profile, crc_selection))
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

    When exact profile selection fails, this method:
    1. Finds the closest profile (relaxed version matching)
    2. Extracts live kallsyms symbols from the dump (unless already scanned)
    3. Combines: profile types + live symbols + dump banner

    ``syms``/``kaslr_shift``, when given, are a kallsyms scan the caller
    already performed -- ``no_btf_fallback`` scans once up front so
    ``find_init_task_blind`` has a kallsyms anchor (R60), and passing that
    result here avoids a second full kallsyms scan *and* a second
    ``no_btf_live_kallsyms`` timing entry that would overwrite the real cost
    with a near-zero one. When omitted, this function scans for itself, so it
    keeps working for any other caller.

    ``init_task_phys`` travels the same channel and for the same reason: the
    structural gate needs an anchor, ``no_btf_fallback`` already located one,
    and a second ``swapper/0`` sweep would cost seconds. It is a parameter
    rather than a read of ``result.metadata`` so that a caller which never
    located one is refused an anchor visibly rather than silently -- an
    unanchored gate accepts on no evidence, which is the failure this whole
    path exists to close.

    ``deadline`` bounds the kallsyms scan this function runs when ``syms`` is
    omitted, and only that scan. It matters precisely because this leg is
    reached *after* the version-matched one has already spent the run's budget:
    without a clock, `KallsymsScanner`'s checkpoints are no-ops and a
    ``--timeout`` the run has already nearly exhausted buys nothing here. A
    caller that passed ``syms`` in has already paid for its scan under its own
    clock, so the parameter is then unused rather than merely unneeded.
    """
    attempt = _load_closest_donor(arch, config, dump_version)
    if attempt.loaded is None:
        _warn_no_closest_donor(result, attempt, dump_version)
        return None

    closest, isf_dict = attempt.loaded
    _warn_donor_degraded(result, attempt)

    if syms is None:
        syms, kaslr_shift = _scan_live_kallsyms(dump, arch, config, result, deadline=deadline)
    if not _install_and_gate_closest(
        dump,
        arch,
        config,
        result,
        isf_dict,
        closest,
        syms,
        kaslr_shift,
        init_task_phys=init_task_phys,
        fetched=attempt.fetched,
    ):
        return None
    _stamp_best_effort(result, isf_dict, closest)
    return isf_dict


def _load_closest_donor(
    arch: ArchDefinition | None, config: PakunodaConfig, dump_version: str
) -> DonorLoadAttempt:
    """Announce the best-effort leg, then load the closest-version donor.

    Finds the closest profile (relaxing the major.minor requirement), walking
    on past any whose file cannot be read.
    """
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

    A silent None here left the run's output claiming "no profile found"
    when profiles were found and their files could not be read -- a
    different failure with a different fix. Shared wording with the primary
    leg.
    """
    if attempt.passed_over:
        _warn_isf_load_failed(result, attempt)
    else:
        result.warnings.append(
            f"No-BTF fallback: no profile found matching version "
            f"'{dump_version}' in manifest (not even approximate)."
        )


def _install_and_gate_closest(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: Any,
    isf_dict: dict[str, Any],
    closest: dict[str, Any],
    syms: dict[str, int],
    kaslr_shift: int,
    *,
    init_task_phys: int | None,
    fetched: FetchOutcome | None,
) -> bool:
    """Install the live table into a closest-version donor and gate it.

    A best-effort profile is by definition a near miss, so the structural
    gate matters more here than on the version-matched path.
    """
    settled = flavour_certain(SELECTION_TIER_CLOSEST_VERSION, None)
    _install_dump_symbols(
        dump,
        arch,
        result,
        isf_dict,
        syms,
        closest,
        SELECTION_TIER_CLOSEST_VERSION,
        flavour_settled=settled,
    )
    return _gate_selected_profile(
        dump,
        arch,
        config,
        result,
        isf_dict,
        closest,
        SELECTION_TIER_CLOSEST_VERSION,
        syms,
        kaslr_shift,
        init_task_phys=init_task_phys,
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
