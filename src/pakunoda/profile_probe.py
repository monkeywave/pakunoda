"""Structural validation of a fallback profile against the dump it describes.

When no BTF is present, Pakunoda borrows a pre-built profile for the closest
kernel it can find. A profile for a *near* build is the dangerous case: it loads
without complaint, resolves every field name, and yields plausible-looking but
wrong offsets. Volatility then walks the task list into unrelated memory and
reports a handful of processes instead of a hundred, with no error anywhere.

This module turns that silent wrongness into a detected refusal by reading the
dump at the offsets the candidate profile claims and checking them against facts
that hold for every running Linux kernel: ``init_task.comm`` is ``swapper/0``,
its PID and TGID are zero, its ``mm`` is NULL, and its ``tasks`` list is
circular.

The anchor matters more than the checks. Locating ``init_task`` by scanning for
``swapper/0`` and then subtracting the profile's own ``comm`` offset is
self-confirming: a profile whose members are uniformly shifted produces a
correspondingly shifted base, and every subsequent check -- including a full
list walk -- agrees with itself. So the anchor here is the one Volatility uses,
``init_task``'s symbol address, obtained independently of the candidate profile:

    init_task_phys = banner_phys + (init_task_va - linux_banner_va)

Both symbols live in the contiguous kernel-image mapping, so the difference of
their virtual addresses equals the difference of their physical addresses, and
the KASLR shift cancels out. ``banner_phys`` comes from the banner scan and the
two virtual addresses from kallsyms -- neither derived from the profile under
test.

When that delta cannot be formed -- no banner copy was located, or kallsyms
named neither symbol -- a second anchor is accepted from the caller: the
``init_task`` the no-BTF donor legs have already located by scanning for
``swapper/0``. It is equally independent of the profile under test, which is
the only property the anchor argument above requires of it. What it does not
carry is ``init_task``'s live virtual address, so the list-cycle check abstains
on it while the other four run.

A verdict of ``INCONCLUSIVE`` is not a failure: the gate refuses only on
positive evidence, so a dump with neither anchor keeps the profile with a
warning rather than losing it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.core.isf_flatten import flatten_isf_fields
from pakunoda.core.layout_claims import IDLE_TASK_COMMS
from pakunoda.core.memory_dump import MemoryDump, read_pointer_bits
from pakunoda.core.translate import (
    X86_64_DIRECT_MAP_HI,
    X86_64_DIRECT_MAP_LO,
    image_displaced_phys,
)
from pakunoda.generators.isf_validator import TASK_STRUCT_REQUIRED_FIELDS

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

logger = logging.getLogger(__name__)

# init_task.comm is "swapper/0" once secondary CPUs are up; a freshly booted
# uniprocessor kernel may still read the bare "swapper".
_SWAPPER_COMM = tuple(c.encode() for c in IDLE_TASK_COMMS)

# Bound on the tasks-list walk. Larger than any plausible process count, small
# enough that a corrupt list cannot spin.
MAX_TASK_WALK = 16384

# Direct-map base search, used only to translate slab-allocated task_structs
# during the cycle check. CONFIG_RANDOMIZE_MEMORY aligns page_offset_base to
# 1 GiB, so the candidate set is small enough to enumerate. x86_64 only; see
# _calibrate_direct_map.
#
# The bounds come from `core.translate`, so the *numbers* are no longer this
# module's own. This module used to carry its own copy whose upper bound was
# written as 0xFFFF_C880_0000_0000 against the shared 0xFFFF_C87F_FFFF_FFFF --
# the same boundary expressed exclusively rather than inclusively, so the two
# never actually disagreed in effect. `+ 1` below makes that equivalence
# explicit instead of leaving it to be re-derived.
#
# What is *not* shared is the choice of which window to use. `core.translate`
# describes two x86_64 direct maps and `X86_64Arch.linear_map_va_range` selects
# between them by `va_bits`; the pair named here is the 4-level one, hardcoded.
# See `_calibrate_direct_map` for what that costs.
_X86_64_DIRECT_MAP_LO = X86_64_DIRECT_MAP_LO
_X86_64_DIRECT_MAP_SEARCH_END = X86_64_DIRECT_MAP_HI + 1
_GIB = 1 << 30


class CheckOutcome(Enum):
    """Result of a single structural check."""

    PASSED = "passed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class ProbeCheck:
    """One structural check and what it observed."""

    name: str
    outcome: CheckOutcome
    detail: str = ""

    @property
    def failed(self) -> bool:
        return self.outcome is CheckOutcome.FAILED


@dataclass(frozen=True)
class ProbeVerdict:
    """Outcome of probing a candidate profile against a dump."""

    accepted: bool
    checks: tuple[ProbeCheck, ...] = ()
    init_task_phys: int | None = None
    anchor: str | None = None

    @property
    def failures(self) -> tuple[ProbeCheck, ...]:
        return tuple(c for c in self.checks if c.failed)

    @property
    def evidence(self) -> tuple[ProbeCheck, ...]:
        """Checks that actually read the dump and reached a verdict.

        An acceptance backed by none of these is an acceptance on absence of
        evidence, which the policy above permits but which no caller should be
        allowed to mistake for a validated profile.
        """
        return tuple(c for c in self.checks if c.outcome is not CheckOutcome.INCONCLUSIVE)

    @property
    def inconclusive(self) -> tuple[ProbeCheck, ...]:
        """Checks that could not be run. The exact complement of `evidence`."""
        return tuple(c for c in self.checks if c.outcome is CheckOutcome.INCONCLUSIVE)

    def summary(self) -> str:
        """One-line reason, suitable for a warning or an error message.

        This used to answer "all structural checks passed" whether six checks
        had passed or none had run, so the one distinction an operator most
        needed -- validated versus accepted for want of an anchor -- was the
        one it could not make.
        """
        failures = self.failures
        if failures:
            return "; ".join(f"{c.name}: {c.detail}" for c in failures)
        if not self.accepted:
            # No `probe_profile` path returns this pair; only a hand-built
            # verdict can. State what is true rather than guess at a cause.
            return "refused with no failing check"

        inconclusive = self.inconclusive
        if not inconclusive:
            return "all structural checks passed"
        evidence = self.evidence
        if not evidence:
            return f"accepted on no evidence: {inconclusive[0].detail}"
        return (
            f"{len(evidence)} structural checks passed, "
            f"{len(inconclusive)} inconclusive ({inconclusive[0].name})"
        )

    def to_metadata(self) -> dict[str, Any]:
        """JSON-serialisable form for PipelineResult.metadata."""
        return {
            "accepted": self.accepted,
            "anchor": self.anchor,
            "init_task_phys": self.init_task_phys,
            "checks": [
                {"name": c.name, "outcome": c.outcome.value, "detail": c.detail}
                for c in self.checks
            ],
        }


@dataclass
class _Probe:
    """Mutable scratch space for one probe run."""

    dump: MemoryDump
    arch: ArchDefinition
    base: int
    offsets: dict[str, int]
    #: None when kallsyms never named ``init_task``, which is possible now that
    #: `base` can arrive from an independent scan rather than from the
    #: banner-to-symbol delta. Only the cycle check needs it, as the sentinel
    #: the list must return to; the other four read `base` alone.
    init_task_live_va: int | None = None
    checks: list[ProbeCheck] = field(default_factory=list)

    def record(self, name: str, outcome: CheckOutcome, detail: str = "") -> None:
        self.checks.append(ProbeCheck(name=name, outcome=outcome, detail=detail))

    def read_pointer_bits(self, phys: int) -> int:
        """Read one pointer's stored bits, sized and byte-ordered by the arch.

        Unmasked, which matters for a null test: `mask_pointer` reapplies the
        kernel sign extension, so on AArch64 it maps a stored 0 to
        ``0xff00000000000000``. A caller comparing against NULL wants what the
        memory holds, not what it would mean as a dereference target.

        Bound method over `core.memory_dump.read_pointer_bits`, which
        `donor_data_symbols` reads its pointers through as well -- the sizing
        rule and the reason it stays unmasked are one thing, stated once.
        """
        return read_pointer_bits(self.dump, self.arch, phys)

    def read_pointer(self, phys: int) -> int:
        """Read one pointer as a dereference target, canonicalized by the arch."""
        return self.arch.mask_pointer(self.read_pointer_bits(phys))


def resolve_init_task_phys(
    banner_phys: int,
    symbols: dict[str, int],
    *,
    max_phys: int | None = None,
) -> int | None:
    """Physical address of ``init_task``, independent of any candidate profile.

    Uses the banner's known physical location as the anchor and the virtual
    distance between ``linux_banner`` and ``init_task`` as the displacement.
    Both symbols sit in the kernel-image mapping, so that distance is identical
    in virtual and physical space and any KASLR shift cancels.

    ``max_phys`` bounds the result above, half-open, matching the convention of
    ``dump.format.physical_ranges()``; pass ``max_physical_address(dump)``.
    The upper bound is the only part of this function that discriminates on
    *physical* evidence: a ``linux_banner`` copy belonging to a never-booted
    kernel image sitting in page cache displaces the derived anchor by that
    copy's own distance from the running image, which can push it past
    end-of-RAM. A plausibility test on the derived value itself cannot catch
    that, because the banner-to-init_task displacement is identical for every
    copy of the banner.

    Returns None when kallsyms lacks either symbol, or when the arithmetic
    lands outside the dump.

    The arithmetic and the bound are `core.translate.image_displaced_phys`;
    this function is the ``linux_banner``-to-``init_task`` pairing of it, and
    the reason the pair is worth its own name is the paragraph above.
    """
    banner_va = symbols.get("linux_banner")
    init_task_va = symbols.get("init_task")
    if banner_va is None or init_task_va is None:
        return None
    return image_displaced_phys(
        banner_phys, banner_va, init_task_va, max_phys=max_phys
    )


@dataclass(frozen=True)
class _Anchor:
    """Where to probe, and which derivation produced it."""

    phys: int
    label: str


def _accept_without_evidence(reason: str) -> ProbeVerdict:
    """Fail open: no anchor is not evidence against the profile.

    One helper rather than the shape spelled out per bail-out, because
    "accept, but record an inconclusive ``anchor`` check" is this module's
    central invariant and a later third bail-out must not be free to get it
    subtly wrong. See the module docstring for why it accepts at all.
    """
    return ProbeVerdict(
        accepted=True,
        checks=(ProbeCheck("anchor", CheckOutcome.INCONCLUSIVE, reason),),
    )


def _resolve_anchor(
    dump: MemoryDump,
    banner_phys: int | None,
    symbols: dict[str, int],
    init_task_phys: int | None,
    *,
    prefer_supplied: bool = False,
) -> _Anchor | None:
    """The physical ``init_task`` to probe at, or None if no source has one.

    Three-way precedence. A supplied anchor the caller has *verified* against
    the dump comes first, but only when the caller says so with
    ``prefer_supplied`` (label ``init_task_verified``). Otherwise the
    banner-to-symbol delta is preferred whenever it resolves (label
    ``kallsyms_banner_delta``), because it is the anchor Volatility itself
    would use and because preferring it keeps every dump that already had one
    answering exactly as before -- for those callers the supplied anchor can
    only add checks where there were none, never change an answer that
    existed. Last comes an unverified supplied anchor (label
    ``init_task_scan``): an ``init_task`` located independently of any
    candidate profile, by scanning for ``swapper/0``. It is just as untainted
    by the profile under test as the delta is, which is the property the
    anchor needs; what it lacks is the live *virtual* address, so it can
    support every check but the list cycle.

    Why a verified anchor may override the delta: the delta assumes the banner
    copy it was computed from belongs to the booted kernel image. On debian12
    x86_64 6.1, fedora40 arm64 6.8 and ubuntu2404 x86_64 6.8 it lands on a
    stale second copy of the image instead -- a never-booted initialiser whose
    ``comm`` reads bare ``swapper``, or an all-zero or garbage page -- so the
    probe fails ``comm``/``tasks_pointers`` and a correct profile is rejected.
    A caller that placed ``init_task`` from image-delta candidates passing the
    banner self-test *and* showing ``swapper`` in-window (the layout leg) has
    stronger evidence for its address than the delta has for its own, and
    only such a caller should set ``prefer_supplied``; a blind-scan anchor
    (`find_init_task_blind`, which picks a decoy on CentOS 1062) must not.

    ⚠ The delta rule here repeats `profile_selector.no_btf_fallback`'s own
    derivation, which computes the same expression for `find_init_task_blind`'s
    disambiguation anchor. The duplication is deliberate -- this is a public
    entry point that must anchor itself for callers that never computed one --
    but a change to `resolve_init_task_phys`'s bounds rule has two homes.
    """
    if prefer_supplied and init_task_phys is not None:
        return _Anchor(init_task_phys, "init_task_verified")

    if banner_phys is not None:
        derived = resolve_init_task_phys(
            banner_phys, symbols, max_phys=max_physical_address(dump)
        )
        if derived is not None:
            return _Anchor(derived, "kallsyms_banner_delta")

    if init_task_phys is not None:
        return _Anchor(init_task_phys, "init_task_scan")

    return None


def probe_profile(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    isf_dict: dict[str, Any],
    banner_phys: int | None,
    symbols: dict[str, int],
    kaslr_shift: int = 0,
    *,
    init_task_phys: int | None = None,
    prefer_supplied_anchor: bool = False,
) -> ProbeVerdict:
    """Check a candidate profile's task_struct layout against the dump.

    Accepts when every discriminating check passes. Checks that cannot be run
    for want of an anchor come back inconclusive and do not block acceptance --
    refusing without evidence would throw away usable profiles.

    ``init_task_phys`` is a *fallback* anchor for dumps where the
    banner-to-symbol delta cannot be computed: the no-BTF donor legs locate
    ``init_task`` by scanning for ``swapper/0`` before they ever reach this
    gate, and used to throw that address away here, so a dump with no banner
    copy was accepted on no evidence while the evidence sat one frame up the
    stack. Passing it converts those accepts into real checks. It cannot
    override the delta, so no dump that already had an anchor changes answer
    -- unless the caller sets ``prefer_supplied_anchor``, which it may do only
    when it self-tested the address against the dump (banner self-test plus
    ``swapper`` in-window, as the layout leg does); see `_resolve_anchor` for
    the stale-image-copy case that makes the override necessary.
    """
    if arch is None:
        return _accept_without_evidence("no architecture available")

    offsets, missing = _task_struct_offsets(isf_dict)
    if missing:
        return _missing_fields_verdict(missing)

    anchor = _resolve_anchor(
        dump, banner_phys, symbols, init_task_phys,
        prefer_supplied=prefer_supplied_anchor,
    )
    if anchor is None:
        return _no_anchor_verdict(banner_phys)

    live_va = _init_task_live_va(symbols, kaslr_shift)
    probe = _Probe(dump=dump, arch=arch, base=anchor.phys, offsets=offsets,
                   init_task_live_va=live_va)
    return _run_checks(probe, anchor)


def _missing_fields_verdict(missing: list[str]) -> ProbeVerdict:
    """Refusal for a profile whose task_struct lacks a required field."""
    return ProbeVerdict(
        accepted=False,
        checks=(
            ProbeCheck(
                "fields_present",
                CheckOutcome.FAILED,
                f"task_struct lacks {', '.join(missing)} even after flattening",
            ),
        ),
    )


def _no_anchor_verdict(banner_phys: int | None) -> ProbeVerdict:
    """Accept-without-evidence when no anchor source worked.

    Both sources failed; name the one the caller could plausibly fix.
    """
    no_banner = "no banner address available and no independent init_task anchor"
    delta_failed = (
        "kallsyms lacks init_task and/or linux_banner, or the derived "
        "anchor falls outside the dump, and no independent anchor was given"
    )
    return _accept_without_evidence(
        no_banner if banner_phys is None else delta_failed
    )


def _init_task_live_va(symbols: dict[str, int], kaslr_shift: int) -> int | None:
    """init_task's live virtual address, or None when kallsyms lacks it.

    See `_Probe.init_task_live_va` for why this may be None.
    """
    return symbols["init_task"] + kaslr_shift if "init_task" in symbols else None


def _run_checks(probe: _Probe, anchor: _Anchor) -> ProbeVerdict:
    """Run every layout check against *probe* and fold them into a verdict."""
    _check_comm(probe)
    _check_pids(probe)
    _check_mm_is_null(probe)
    _check_tasks_pointers(probe)
    _check_tasks_cycle(probe)

    checks = tuple(probe.checks)
    accepted = not any(c.failed for c in checks)
    return ProbeVerdict(
        accepted=accepted,
        checks=checks,
        init_task_phys=anchor.phys,
        anchor=anchor.label,
    )


def _task_struct_offsets(
    isf_dict: dict[str, Any],
) -> tuple[dict[str, int], list[str]]:
    """Usable task_struct offsets and the names of any unusable ones.

    Flattens once and reports both, so the caller never has to re-derive the
    failure message from a bare None -- and so "absent" and "present with a
    malformed offset" cannot be judged by two different predicates.
    """
    fields = flatten_isf_fields(isf_dict.get("user_types", {}), "task_struct")
    offsets: dict[str, int] = {}
    missing: list[str] = []

    for name in (*TASK_STRUCT_REQUIRED_FIELDS, "tgid"):
        member = fields.get(name)
        if member is not None and isinstance(member.get("offset"), int):
            offsets[name] = member["offset"]
        elif name in TASK_STRUCT_REQUIRED_FIELDS:
            missing.append(name)
    return offsets, missing


def _check_comm(probe: _Probe) -> None:
    """init_task.comm must read "swapper/0" at the claimed offset."""
    phys = probe.base + probe.offsets["comm"]
    try:
        comm = probe.dump.read_cstring(phys, max_len=16)
    except Exception as exc:
        probe.record("comm", CheckOutcome.INCONCLUSIVE, f"unreadable: {exc}")
        return

    if comm in _SWAPPER_COMM:
        probe.record("comm", CheckOutcome.PASSED, comm.decode("ascii"))
        return
    probe.record(
        "comm",
        CheckOutcome.FAILED,
        f"claimed offset {probe.offsets['comm']} reads {comm!r}, expected b'swapper/0'",
    )


def _check_pids(probe: _Probe) -> None:
    """init_task.pid and .tgid are both zero."""
    for name in ("pid", "tgid"):
        offset = probe.offsets.get(name)
        if offset is None:
            continue
        try:
            value = probe.dump.read_u32(probe.base + offset, probe.arch.endianness)
        except Exception as exc:
            probe.record(name, CheckOutcome.INCONCLUSIVE, f"unreadable: {exc}")
            continue
        if value == 0:
            probe.record(name, CheckOutcome.PASSED, "0")
        else:
            probe.record(
                name,
                CheckOutcome.FAILED,
                f"claimed offset {offset} reads {value}, expected 0",
            )


def _check_mm_is_null(probe: _Probe) -> None:
    """init_task.mm is NULL: the idle task borrows an address space.

    Read at the architecture's pointer width, not a fixed eight bytes. On a
    32-bit kernel ``mm`` is four bytes and ``active_mm`` follows it directly,
    so a little-endian 64-bit read here returns ``mm | (active_mm << 32)`` --
    and ``init_task.active_mm`` is ``&init_mm``, which is never null. The check
    therefore read non-zero and recorded FAILED, refusing a *correct* profile
    on every 32-bit little-endian dump.

    Unmasked, for the reason `read_pointer_bits` gives: canonicalizing would
    turn the stored NULL this check looks for into a non-zero value on AArch64.
    """
    offset = probe.offsets["mm"]
    try:
        value = probe.read_pointer_bits(probe.base + offset)
    except Exception as exc:
        probe.record("mm", CheckOutcome.INCONCLUSIVE, f"unreadable: {exc}")
        return
    if value == 0:
        probe.record("mm", CheckOutcome.PASSED, "NULL")
    else:
        probe.record(
            "mm",
            CheckOutcome.FAILED,
            f"claimed offset {offset} reads {value:#x}, expected NULL",
        )


def _check_tasks_pointers(probe: _Probe) -> None:
    """Both tasks list_head pointers must look like kernel addresses."""
    offset = probe.offsets["tasks"]
    try:
        nxt = probe.read_pointer(probe.base + offset)
        prv = probe.read_pointer(probe.base + offset + probe.arch.pointer_size)
    except Exception as exc:
        probe.record("tasks_pointers", CheckOutcome.INCONCLUSIVE, f"unreadable: {exc}")
        return

    bad = _non_kernel_pointers(probe, nxt, prv)
    if bad:
        probe.record(
            "tasks_pointers",
            CheckOutcome.FAILED,
            f"tasks.{'/'.join(bad)} at claimed offset {offset} "
            f"is not a kernel address (next={nxt:#x}, prev={prv:#x})",
        )
        return
    probe.record("tasks_pointers", CheckOutcome.PASSED, f"next={nxt:#x}, prev={prv:#x}")


def _non_kernel_pointers(probe: _Probe, nxt: int, prv: int) -> list[str]:
    """Which of ``next``/``prev`` is not a kernel address, in that order."""
    return [
        label
        for label, value in (("next", nxt), ("prev", prv))
        if not probe.arch.is_kernel_va(value)
    ]


def _check_tasks_cycle(probe: _Probe) -> None:
    """The tasks list must be circular, returning to init_task.

    Runtime task_structs are slab-allocated and therefore live in the direct
    map, whereas init_task is in the kernel image, so this needs the direct-map
    base. When that cannot be established the check is inconclusive rather than
    failing -- an untranslatable walk is not evidence of a bad profile. The
    same applies when the sentinel is unknown; see `_Probe.init_task_live_va`.
    """
    if probe.init_task_live_va is None:
        probe.record(
            "tasks_cycle",
            CheckOutcome.INCONCLUSIVE,
            "kallsyms lacks init_task, so the list sentinel is unknown",
        )
        return

    tasks_offset = probe.offsets["tasks"]
    sentinel_va = probe.init_task_live_va + tasks_offset
    first = _read_first_task(probe, tasks_offset)
    if first is None:
        return

    if first == sentinel_va:
        probe.record("tasks_cycle", CheckOutcome.PASSED, "empty list, closes immediately")
        return
    _check_cycle_from(probe, first, sentinel_va, tasks_offset)


def _read_first_task(probe: _Probe, tasks_offset: int) -> int | None:
    """init_task.tasks.next, or None after recording why it is unreadable."""
    try:
        return probe.read_pointer(probe.base + tasks_offset)
    except Exception as exc:
        probe.record("tasks_cycle", CheckOutcome.INCONCLUSIVE, f"unreadable: {exc}")
        return None


def _check_cycle_from(
    probe: _Probe, first: int, sentinel_va: int, tasks_offset: int
) -> None:
    """Calibrate the direct map from *first*, walk the list, record the result."""
    direct_map_base = _calibrate_direct_map(probe, first, sentinel_va, tasks_offset)
    if direct_map_base is None:
        probe.record(
            "tasks_cycle",
            CheckOutcome.INCONCLUSIVE,
            "could not establish the direct-map base",
        )
        return

    walked = _walk_tasks(probe, first, sentinel_va, tasks_offset, direct_map_base)
    if walked is None:
        probe.record(
            "tasks_cycle",
            CheckOutcome.FAILED,
            f"tasks list did not return to init_task within {MAX_TASK_WALK} hops",
        )
        return
    probe.record("tasks_cycle", CheckOutcome.PASSED, f"closed after {walked} tasks")


def max_physical_address(dump: MemoryDump) -> int:
    """Highest physical address the dump covers.

    Uses the format's declared ranges rather than the file length: a dump with
    a memory hole describes physical addresses beyond its own size, and
    under-estimating here would silently drop the cycle check.
    """
    try:
        ranges = dump.format.physical_ranges()
    except Exception:
        return len(dump)
    return max((end for _start, end in ranges), default=len(dump))


def _calibrate_direct_map(
    probe: _Probe, first_va: int, sentinel_va: int, tasks_offset: int
) -> int | None:
    """Find the direct-map base by requiring the first task to point back.

    Self-validating: the correct base is the one for which the neighbour's
    ``tasks.prev`` resolves to init_task's own list_head.

    Only x86_64 is searched, because the candidate range below is that
    architecture's. Other architectures return None, which makes the cycle
    check inconclusive rather than failing -- and the profile corpus this gate
    protects is x86_64-only in any case.

    The candidate set is bounded by the dump's own size before iterating: a
    base further below ``first_va`` than the dump is long would translate to a
    physical address past the end, so only ``len(dump) / 1 GiB`` candidates can
    possibly succeed. Without that bound the 64 TiB range is 65536 candidates,
    nearly all of which raise on the read.

    **The searched window is 4-level only, and this probe therefore cannot
    calibrate an LA57 dump.** A 5-level kernel's direct map starts at
    ``__PAGE_OFFSET_BASE_L5`` (0xff11000000000000), 119.5 PB *below* the
    4-level floor used here, so ``first_va - candidate`` is never the right
    physical address for one and the loop falls off the end returning None --
    silently, as an inconclusive cycle check rather than a failure. Six of the
    sixteen x86_64 dumps in this corpus are LA57. Widening the search is
    deliberately left undone here because it would change this gate's answer on
    those six, and is filed separately.

    Whoever does it needs no new input to decide which window to search: the
    two windows are disjoint, so ``first_va`` alone disambiguates -- an address
    at or above ``X86_64_DIRECT_MAP_LO`` is 4-level, one below it is LA57.
    ``X86_64Arch.linear_map_va_range(va_bits=...)`` already holds both pairs.
    """
    if probe.arch.name != "x86_64":
        return None

    pointer_size = probe.arch.pointer_size
    for candidate in _direct_map_candidates(probe, first_va):
        phys = first_va - candidate
        if phys < 0:
            continue
        try:
            prev = probe.read_pointer(phys + pointer_size)
        except Exception:
            continue
        if prev == sentinel_va:
            logger.debug("Probe: direct-map base %#x", candidate)
            return candidate
    return None


def _direct_map_candidates(probe: _Probe, first_va: int) -> range:
    """GiB-aligned direct-map bases that could place *first_va* in the dump."""
    lo = max(
        _X86_64_DIRECT_MAP_LO,
        (first_va - max_physical_address(probe.dump)) & ~(_GIB - 1),
    )
    hi = min(_X86_64_DIRECT_MAP_SEARCH_END, first_va + _GIB)
    return range(lo, hi, _GIB)


def _walk_tasks(
    probe: _Probe,
    first_va: int,
    sentinel_va: int,
    tasks_offset: int,
    direct_map_base: int,
) -> int | None:
    """Walk tasks.next until it returns to init_task; None if it never does."""
    seen: set[int] = set()
    current = first_va
    for hop in range(MAX_TASK_WALK):
        if current == sentinel_va:
            return hop
        if current in seen:
            return None
        seen.add(current)
        phys = current - direct_map_base
        if phys < 0:
            return None
        try:
            current = probe.read_pointer(phys)
        except Exception:
            return None
        if not probe.arch.is_kernel_va(current):
            return None
    return None
