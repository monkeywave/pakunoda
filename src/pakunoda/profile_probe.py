"""Structural validation of a fallback profile against the dump it describes.

A borrowed profile for a *near* build loads cleanly, resolves every field name and
yields plausible but wrong offsets, so Volatility silently walks into unrelated
memory. This module reads the dump at the offsets the candidate claims and checks
facts true of every running kernel: ``init_task.comm`` is ``swapper/0`` (or bare
``swapper``), its PID and TGID are zero, its ``mm`` is NULL, and its ``tasks``
list is circular.

The anchor must not come from the profile under test: locating ``init_task`` by
scanning for ``swapper/0`` and subtracting the profile's ``comm`` offset lets a
uniformly shifted profile confirm itself. The anchor is therefore the one
Volatility uses, ``init_task``'s symbol address, placed physically as

    init_task_phys = banner_phys + (init_task_va - linux_banner_va)

Both symbols are in the contiguous kernel-image mapping, so the KASLR shift
cancels. ``banner_phys`` comes from the banner scan and both VAs from kallsyms.
When that cannot be formed, the caller may supply the ``init_task`` a no-BTF leg
located by scanning, which is equally independent of the profile (see
`_resolve_anchor`).

``INCONCLUSIVE`` is not a failure: the gate refuses only on positive evidence, so
a dump with no anchor keeps the profile with a warning.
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

# Direct-map base search, used only to translate slab-allocated task_structs in the
# cycle check (x86_64 only). CONFIG_RANDOMIZE_MEMORY aligns page_offset_base to
# 1 GiB, so the candidates are few. The window is the 4-level one, hardcoded; see
# `_calibrate_direct_map`. `+ 1` turns the shared inclusive bound into a range end.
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
        """Checks that read the dump and reached a verdict.

        An acceptance backed by none of these is acceptance on absence of
        evidence, which must not be mistaken for a validated profile.
        """
        return tuple(c for c in self.checks if c.outcome is not CheckOutcome.INCONCLUSIVE)

    @property
    def inconclusive(self) -> tuple[ProbeCheck, ...]:
        """Checks that could not be run. The exact complement of `evidence`."""
        return tuple(c for c in self.checks if c.outcome is CheckOutcome.INCONCLUSIVE)

    def summary(self) -> str:
        """One-line reason, suitable for a warning or an error message.

        Distinguishes a validated profile from one accepted for want of evidence.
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
    #: None when kallsyms never named ``init_task`` (`base` may come from an
    #: independent scan). Only the cycle check needs it, as the list sentinel.
    init_task_live_va: int | None = None
    checks: list[ProbeCheck] = field(default_factory=list)

    def record(self, name: str, outcome: CheckOutcome, detail: str = "") -> None:
        self.checks.append(ProbeCheck(name=name, outcome=outcome, detail=detail))

    def read_pointer_bits(self, phys: int) -> int:
        """Read one pointer's stored bits, sized and byte-ordered by the arch.

        Unmasked, because `mask_pointer` re-applies sign extension and would map
        a stored 0 to ``0xff00000000000000`` on AArch64, defeating a NULL test.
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
    """Physical ``init_task`` from the banner, independent of any profile; or None.

    `core.translate.image_displaced_phys` with *max_phys* as the half-open bound
    (pass ``max_physical_address(dump)``). That bound is the only physical test: a
    never-booted page-cache banner copy shifts the result past end-of-RAM, which
    the displacement alone cannot reveal. None when kallsyms lacks either symbol.
    """
    banner_va = symbols.get("linux_banner")
    init_task_va = symbols.get("init_task")
    if banner_va is None or init_task_va is None:
        return None
    return image_displaced_phys(banner_phys, banner_va, init_task_va, max_phys=max_phys)


@dataclass(frozen=True)
class _Anchor:
    """Where to probe, and which derivation produced it."""

    phys: int
    label: str


def _accept_without_evidence(reason: str) -> ProbeVerdict:
    """Accept with one inconclusive ``anchor`` check: no anchor is not evidence."""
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

    Precedence: a caller-verified supplied anchor (*prefer_supplied*), then the
    banner-to-symbol delta Volatility itself uses, then an unverified supplied
    (scan-located) anchor. Verified may override the delta because the delta can
    land on a stale never-booted image copy; only the layout leg, whose address
    passed the banner self-test with ``swapper`` in-window, should set it.
    """
    if prefer_supplied and init_task_phys is not None:
        return _Anchor(init_task_phys, "init_task_verified")

    if banner_phys is not None:
        derived = resolve_init_task_phys(banner_phys, symbols, max_phys=max_physical_address(dump))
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

    Accepts when no check fails; checks that cannot run come back inconclusive
    and do not block acceptance. *init_task_phys* is a fallback physical anchor
    for when the banner-to-symbol delta cannot be formed, and overrides the delta
    only with *prefer_supplied_anchor* (see `_resolve_anchor`). *kaslr_shift*
    moves kallsyms' ``init_task`` to its live VA for the cycle check.
    """
    if arch is None:
        return _accept_without_evidence("no architecture available")

    offsets, missing = _task_struct_offsets(isf_dict)
    if missing:
        return _missing_fields_verdict(missing)

    anchor = _resolve_anchor(
        dump,
        banner_phys,
        symbols,
        init_task_phys,
        prefer_supplied=prefer_supplied_anchor,
    )
    if anchor is None:
        return _no_anchor_verdict(banner_phys)

    live_va = _init_task_live_va(symbols, kaslr_shift)
    probe = _Probe(
        dump=dump, arch=arch, base=anchor.phys, offsets=offsets, init_task_live_va=live_va
    )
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
    """Accept-without-evidence when no anchor source worked, naming the fixable one."""
    no_banner = "no banner address available and no independent init_task anchor"
    delta_failed = (
        "kallsyms lacks init_task and/or linux_banner, or the derived "
        "anchor falls outside the dump, and no independent anchor was given"
    )
    return _accept_without_evidence(no_banner if banner_phys is None else delta_failed)


def _init_task_live_va(symbols: dict[str, int], kaslr_shift: int) -> int | None:
    """init_task's live virtual address, or None when kallsyms lacks it."""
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
    """Usable task_struct offsets and the names of required ones that are unusable.

    One predicate judges both "absent" and "present with a malformed offset".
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
    """init_task.comm must read an idle-task comm (`IDLE_TASK_COMMS`) at the claimed offset."""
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

    Read at the arch's pointer width: on 32-bit ``active_mm`` (``&init_mm``,
    never NULL) follows ``mm`` directly, so an 8-byte read would see it. Unmasked,
    for the reason `_Probe.read_pointer_bits` gives.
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

    Slab-allocated task_structs live in the direct map, so the walk needs its
    base. When the base or the sentinel (`_Probe.init_task_live_va`) is unknown
    the check is inconclusive, not failed.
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


def _check_cycle_from(probe: _Probe, first: int, sentinel_va: int, tasks_offset: int) -> None:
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
    """The direct-map base for which *first_va*'s ``tasks.prev`` is *sentinel_va*, or None.

    x86_64 only; other architectures return None, leaving the cycle check
    inconclusive. Candidates are bounded by the dump's size (`_direct_map_candidates`).
    The searched window is the 4-level one, so an LA57 dump (direct map at
    ``0xff11000000000000``) never calibrates and the check is inconclusive.
    ``first_va`` alone would tell the windows apart, since they are disjoint;
    ``X86_64Arch.linear_map_va_range(va_bits=...)`` holds both.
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
