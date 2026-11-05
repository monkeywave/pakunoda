"""The layout-recovery leg's gates, init_task placement records and metadata.

The no-BTF leg that reconstructs a profile from layout claims anchored on
kallsyms' ``init_task``: why it declines, where it placed ``init_task``, how
the synthesized candidate was judged, and the records it publishes. Moved
verbatim out of `pakunoda.pipeline`, which re-exports every name;
`_place_init_task_for_layout` and `_unready_plugins` stay there because each
calls a name the tests patch on that module.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.layout_claims import IDLE_TASK_COMMS, LayoutTier
from pakunoda.core.layout_claims import WINDOW_CAP as LAYOUT_WINDOW_CAP
from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.core.translate import RUNNING_IDLE_COMM
from pakunoda.core.vmcoreinfo import LOAD_BEARING_TASK_MEMBERS
from pakunoda.errors import MemoryAccessError
from pakunoda.init_task import InitTaskResult, compute_banner_va, runtime_image_va
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import (
    KALLSYMS_TABLE_CENSUS_KEY,
    KSYMTAB_ADOPTED_KEY,
    LAYOUT_LEG_REGIME,
    LAYOUT_TYPES_KEY,
    LAYOUT_TYPES_PROVENANCE,
    RANDSTRUCT_DECLINE,
)
from pakunoda.profile_selector import matching_banner_scans, settled_banner_phys
from pakunoda.recovery.layout.derived import NAMED_DERIVATIONS
from pakunoda.recovery.layout.population import ALLOCATION_STRIDE_EVIDENCE
from pakunoda.recovery.layout.reads import DTB_SYMBOL, dtb_symbols
from pakunoda.scanners.kallsyms_regime import KALLSYMS_REGIME_KEY, census_of

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.layout_claims import LayoutClaim
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.generators.isf_validator import ValidationResult
    from pakunoda.pipeline_stages.result import PipelineResult, Vol3Loadability
    from pakunoda.profile_probe import ProbeVerdict
    from pakunoda.recovery.layout.leg import LayoutLegRun
    from pakunoda.recovery.layout.merge import BoundedSizeOracle
    from pakunoda.recovery.layout.reads import ImageReads, ImageReadsReport, WalkerReadsReport


def _randstruct_enabled(result: PipelineResult) -> bool:
    """Whether a kernel-config blob in the run states ``CONFIG_RANDSTRUCT``.

    Read off the config scanner's hits in ``scan_results``; a run where the
    scanner never ran, or saw no IKCONFIG, answers False -- the leg then
    proceeds and the probes decide.
    """
    return any(
        hit.artifact_type == "kernel_config" and bool(hit.metadata.get("randstruct_enabled"))
        for hit in result.scan_results
    )


def _kallsyms_hits(result: PipelineResult) -> Iterator[ScanResult]:
    """The kallsyms scanner's hits in *result*, in the order the scan emitted them."""
    return (hit for hit in result.scan_results if hit.scanner_name == "kallsyms")


def _simulated_regime(result: PipelineResult) -> str | None:
    """The regime a kallsyms hit's `KALLSYMS_REGIME_KEY` simulates; None when none does."""
    for hit in _kallsyms_hits(result):
        regime = (hit.metadata.get(KALLSYMS_REGIME_KEY) or {}).get("regime")
        if regime:
            return str(regime)
    return None


def _kallsyms_regime(
    result: PipelineResult, config: PakunodaConfig
) -> tuple[str, Mapping[str, int] | None]:
    """The run's kallsyms regime: the simulated one, else what the scan measured.

    Config first, then the scanner's simulated key, both taken at their word
    and returned without a census; ``full`` is the default on both and means
    nothing was simulated. Only then is the regime measured off the decoded
    table's census (`_table_census`), which comes back beside it so a decline
    can quote the measurement. ``full`` and no census when nothing decoded a
    table.
    """
    simulated: str = config.kallsyms_regime
    if simulated == "full":
        simulated = _simulated_regime(result) or "full"
    if simulated != "full":
        return simulated, None
    census = _table_census(result)
    if census is None:
        return "full", None
    return measured_regime_from_census(census), census


#: Below this share of data-type letters a non-empty table is measured as
#: text-only. Measured 2026-10-18 on real images. ``CONFIG_KALLSYMS_ALL=n``:
#: the S2 6.8.12 x86_64 table (68,011 symbols: T, t, W only) carries 0 data
#: letters, the Debian 10 4.19 i686 table (36,069 symbols) carries 1, a
#: single ``D`` inside the text range, 0.003 %. Full: the CentOS 7
#: 3.10.0-1160 table (85,426 symbols) carries 45,714, 53.5 %. One percent
#: sits two orders of magnitude below any full table and still tolerates the
#: handful of data letters a text range can enclose, so a full table is never
#: misclassified.
TEXT_ONLY_DATA_SHARE = 0.01

_NO_TABLE_REASON = (
    "no kallsyms table (CONFIG_KALLSYMS=n or undecoded): the layout leg "
    "anchors on kallsyms' init_task"
)
_TEXT_ONLY_REASON = (
    "kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not "
    "named, so the static-anchor leg has no instance to read"
)


def measured_regime_from_census(census: Mapping[str, int]) -> str:
    """The regime a decoded table's census measures: ``text_only`` or ``full``.

    A non-empty table whose share of data-type letters lies below
    `TEXT_ONLY_DATA_SHARE` is text-only; an empty census says nothing and
    answers ``full``, so an absent census can never misclassify a table.
    """
    num_symbols = census.get("num_symbols", 0)
    if num_symbols <= 0:
        return "full"
    share = census.get("data_type_letters", 0) / num_symbols
    return "text_only" if share < TEXT_ONLY_DATA_SHARE else "full"


def _table_census(result: PipelineResult) -> Mapping[str, int] | None:
    """The decoded table's census: the live leg's published record, else the scan hit's.

    The no-BTF path publishes `KALLSYMS_TABLE_CENSUS_KEY` and never a scan
    hit; the BTF path does the reverse, and there the first kallsyms hit
    carrying ``num_symbols`` is the decode, as everywhere else in the
    package. The scanner writes ``num_symbols`` on every hit it emits, so a
    hit without one decoded nothing. Synthesised names (the name-free
    recovery) never arrive as a scan hit, which is what tells a
    ``CONFIG_KALLSYMS=n`` run apart from one whose table merely lacks a
    name. None when neither path decoded a table.
    """
    record = result.metadata.get(KALLSYMS_TABLE_CENSUS_KEY)
    if record:
        census: Mapping[str, int] = record
        return census
    decoded = next((hit for hit in _kallsyms_hits(result) if hit.metadata.get("num_symbols")), None)
    return None if decoded is None else census_of(decoded.metadata)


def _text_only_measurement(census: Mapping[str, int]) -> str:
    """The census that measured a table as text-only, for the decline sentence."""
    return (
        f" (measured: {census['num_symbols']:,} symbols, "
        f"{census['data_type_letters']:,} data-type letters)"
    )


def _ksymtab_carve_state(result: PipelineResult) -> str:
    """What the ``__ksymtab`` carve did about ``init_task``, for the decline.

    On a text-only table the export table is the one other source of
    ``init_task``, which every measured i386 and S2 kernel ``EXPORT_SYMBOL``s,
    so a decline that omits the carve hides the rung that should have
    answered. Read from `KSYMTAB_ADOPTED_KEY`; empty when the carve never ran.
    """
    record = result.metadata.get(KSYMTAB_ADOPTED_KEY)
    if not isinstance(record, dict):
        return ""
    adopted = record.get("symbols") or []
    if not adopted:
        return (
            f"; the __ksymtab carve located {record.get('entry_count', 0):,} exports "
            "but named none (no image delta)"
        )
    return f"; the __ksymtab carve named {len(adopted):,} exports, none of them init_task"


def _missing_init_task_reason(
    result: PipelineResult, config: PakunodaConfig, syms: Mapping[str, int]
) -> str:
    """Why the table cannot anchor the leg, naming the regime that caused it.

    A text-only regime is named as such, with the census appended when the
    regime was measured rather than simulated. A table that was never decoded
    (`_kallsyms_regime` answers ``full`` with no census) holds only
    synthesised names, and the decline says so.
    """
    if not syms:
        return _NO_TABLE_REASON
    regime, census = _kallsyms_regime(result, config)
    if regime == "text_only":
        measured = _text_only_measurement(census) if census else ""
        return _TEXT_ONLY_REASON + measured + _ksymtab_carve_state(result)
    if census is None:
        return _NO_TABLE_REASON + (
            f" (measured: no decoded kallsyms table; {len(syms):,} synthesised names in the table)"
        )
    return "kallsyms names no init_task"


def _layout_leg_gate(
    result: PipelineResult,
    config: PakunodaConfig,
    arch: ArchDefinition | None,
    syms: Mapping[str, int],
) -> str | None:
    """The reason the layout leg cannot run on this result, or None."""
    if not config.layout_leg:
        return "disabled for this run (--no-layout-leg)"
    if arch is None:
        return "no architecture resolved"
    if "init_task" not in syms:
        return _missing_init_task_reason(result, config, syms)
    if _randstruct_enabled(result):
        return RANDSTRUCT_DECLINE
    return None


def _runtime_frame_symbols(
    arch: ArchDefinition, syms: Mapping[str, int], kaslr_shift: int
) -> dict[str, int]:
    """The link-frame table re-shifted to the frame the pointer words in memory use."""
    return {name: arch.mask_pointer(arch.reshift_va(va, kaslr_shift)) for name, va in syms.items()}


#: What `_idle_comm_in_window` looks for, best first: the running idle task's
#: comm, then the compiled-in bare ``swapper`` a never-booted image's
#: ``init_task`` still carries.
_IDLE_COMM_NEEDLES = (RUNNING_IDLE_COMM, IDLE_TASK_COMMS[-1].encode())
#: Wraps a phys/VA sum to the 64-bit address width every frame here is masked to.
_MASK64 = (1 << 64) - 1


def _idle_comm_in_window(dump: MemoryDump, init_task_phys: int) -> bytes | None:
    """The first of `_IDLE_COMM_NEEDLES` the window at a candidate base holds, or None.

    None also when the window does not read whole (`MemoryDump.read`
    refuses). Bare ``swapper`` is the acceptance test this leg has always
    applied; it is what rejects a decoy banner's delta on CentOS 7 1062, where
    three digit-qualified banners survive the version test.
    """
    try:
        blob = dump.read(init_task_phys, LAYOUT_WINDOW_CAP)
    except MemoryAccessError:
        return None
    return next((needle for needle in _IDLE_COMM_NEEDLES if needle in blob), None)


def _swapper_in_window(dump: MemoryDump, init_task_phys: int) -> bool:
    """Whether the idle task's name lies within the window at a candidate base."""
    return _idle_comm_in_window(dump, init_task_phys) is not None


@dataclass(frozen=True)
class _InitTaskPlacement:
    """Where ``init_task`` was placed physically, with the Tier A reads proven there.

    *image* is None when no candidate delta validated; *tried* then names
    each one and what refused it. *idle_comm* is the needle
    `_idle_comm_in_window` matched at *phys* (None when nothing was placed).
    """

    image: ImageReads | None
    report: ImageReadsReport | None
    phys: int | None
    tried: tuple[str, ...]
    idle_comm: bytes | None = None

    @property
    def running(self) -> bool:
        """Whether the window showed the running ``swapper/0``, not bare ``swapper``."""
        return self.idle_comm == RUNNING_IDLE_COMM


def _describe_refused_delta(delta: int, phys: int, report: ImageReadsReport) -> str:
    why = report.reason or (
        f"banner {report.banner.name}, kimage_voffset {report.kimage_voffset.name}"
        if not report.accepted
        else "no swapper comm in the window"
    )
    return f"delta {delta:#x} -> init_task phys {phys:#x}: {why}"


@dataclass(frozen=True)
class _JudgedProfile:
    """A synthesized candidate after sealing, validation, loadability and the probe.

    Nothing here is recorded on the result yet: the callers decide what the
    verdicts mean (`Pipeline._accept_synthesized_profile` gates on all three,
    `Pipeline._try_vmcoreinfo_types_blind` on loadability alone) and then
    `Pipeline._commit_synthesized_profile` the same way.
    """

    isf: dict[str, Any]
    validation: ValidationResult
    loadability: Vol3Loadability
    verdict: ProbeVerdict


def _synthesized_profile_refusal(
    loadability: Vol3Loadability, verdict: ProbeVerdict, unready: tuple[str, ...] = ()
) -> str:
    """Why `_accept_synthesized_profile` refused: loadability, the probe, a contract, or several."""
    causes = []
    if not loadability.loadable:
        causes.append(loadability.reason)
    if not verdict.accepted:
        failed = ", ".join(check.name for check in verdict.failures) or "unspecified"
        causes.append(f"structural probe refused the candidate ({failed})")
    causes.extend(unready)
    return "; ".join(causes)


def _layout_va_bits(result: PipelineResult, arch: ArchDefinition) -> tuple[int | None, ...]:
    """The address widths the layout leg's walk should try, in order, without repeats.

    The note's published width comes first, read the way `core.translate`
    reads it -- through `arch.va_bits_from_vmcoreinfo`, so x86_64's
    ``pgtable_l5_enabled`` maps to 57 and arm64's ``VA_BITS`` is taken as
    written -- then the width the KASLR de-shift inferred, then None for the
    architecture's default. `vmcoreinfo.va_bits` alone would read only the
    arm64 key and hand an LA57 x86_64 image a 4-level walk on a 5-level root.
    """
    published = None
    if result.vmcoreinfo is not None:
        published = arch.va_bits_from_vmcoreinfo(result.vmcoreinfo.numbers)
    return tuple(dict.fromkeys((published, inferred_va_bits(result.metadata), None)))


def _note_page_size(result: PipelineResult) -> int | None:
    return None if result.vmcoreinfo is None else result.vmcoreinfo.page_size


def _log_layout_leg_accepted(run: LayoutLegRun, record: Mapping[str, Any]) -> None:
    LOGGER.info(
        "Layout-recovery leg accepted: %d claims (%s), %d refusals",
        len(run.claims),
        record["claims_by_tier"],
        len(run.refusals),
    )


def _decline_layout_leg(result: PipelineResult, reason: str) -> bool:
    """Record why the leg declined and return False so the caller falls through."""
    record = result.metadata.setdefault(LAYOUT_TYPES_KEY, {})
    record["declined"] = reason
    LOGGER.info("Layout-recovery leg declined: %s", reason)
    return False


def _unwalkable_reason(
    oracle: BoundedSizeOracle, walker_report: WalkerReadsReport | None = None
) -> str:
    """Which load-bearing facts the merged layout lacks, by name.

    A walker report that was not accepted names why Tier B declined, so a
    row the page-table walk could not serve (PAE) states the cause and not
    only the members it left unpinned.
    """
    missing = [
        f"task_struct.{member}"
        for member in LOAD_BEARING_TASK_MEMBERS
        if oracle.member_offset("task_struct", member) is None
    ]
    if oracle.struct_size("task_struct") is None:
        missing.append("sizeof(task_struct)")
    reason = "load-bearing layout not pinned: " + ", ".join(missing)
    if walker_report is not None and not walker_report.accepted and walker_report.reason:
        reason += f"; Tier B declined: {walker_report.reason}"
    return reason


def is_allocation_stride(claim: LayoutClaim | dict[str, Any]) -> bool:
    """Whether a size claim is the population leg's allocation stride.

    Keyed on the first evidence line's `ALLOCATION_STRIDE_EVIDENCE` prefix; the
    one place that prefix is tested. Takes a claim or its recorded dict.
    """
    evidence: Any = claim.get("evidence") if isinstance(claim, dict) else claim.evidence
    return bool(evidence) and str(evidence[0]).startswith(ALLOCATION_STRIDE_EVIDENCE)


def _task_struct_size_record(oracle: BoundedSizeOracle) -> dict[str, Any]:
    """How the emitted ``sizeof(task_struct)`` was obtained: measured, a stride, or a bound.

    A population-tier size is the ring's slab stride -- the runtime
    ``arch_task_struct_size``, below the static ``sizeof`` on x86 >= 4.2 --
    so it is recorded with its tier and evidence rather than as ``exact``.
    """
    bound = oracle.size_bound("task_struct")
    if bound is not None and oracle.layout.struct_size("task_struct") is None:
        return {"value": bound.width, "tier": bound.tier.value, "evidence": list(bound.evidence)}
    stride = oracle.layout.size_claim("task_struct")
    if stride is not None and stride.tier is LayoutTier.POPULATION and is_allocation_stride(stride):
        return {"value": stride.width, "tier": stride.tier.value, "evidence": list(stride.evidence)}
    return {"value": oracle.struct_size("task_struct"), "tier": "exact"}


def _synthesise_layout_banner(
    result: PipelineResult,
    arch: ArchDefinition,
    syms: dict[str, int],
    runtime: dict[str, int],
    kaslr_shift: int,
    placed: _InitTaskPlacement,
) -> dict[str, dict[str, Any]]:
    """Gap-fill ``linux_banner`` from a banner copy and the validated image delta.

    The settled copy (`settled_banner_phys`) is taken when it lands in the image
    window under the delta `_place_init_task_for_layout` verified. Otherwise the
    nearest same-text copy below ``init_task`` that lands is: ``linux_banner``
    is in ``.rodata``, ``init_task`` in ``.data`` and ``__log_buf`` in ``.bss``,
    and every port orders ``.rodata`` < ``.data`` < ``.bss``. Nearest-copy alone
    is wrong because the first printk line is the banner: on 2.6.26 i386
    ``init_task`` sits at phys 0x34e300, the ``.rodata`` copy at 0x2bf000 and the
    ``__log_buf`` copy at 0x3d3c77, nearer. On a text-only table
    ``result.banner_phys`` (the settled copy) and this choice can still diverge
    (roadmap N5-43).

    Gap-only: a name kallsyms answered is never replaced. Writes the link-frame
    VA to *syms* and the runtime one to *runtime*, so the leg's banner
    self-test reads it. Returns ``{"linux_banner": {address, evidence}}`` for
    the record's ``synthesised_symbols`` map, or ``{}`` when no copy lands in
    the image window (the tables are then left untouched).
    """
    image = placed.image
    if "linux_banner" in syms or image is None or placed.phys is None:
        return {}
    settled = settled_banner_phys(result)
    if settled is None:
        return {}
    delta = image.va_pa_delta
    matching = matching_banner_scans(result)
    va = _pick_banner_va(result, arch, kaslr_shift, placed, delta, matching, settled)
    if not va:
        return {}
    runtime_va = arch.mask_pointer(arch.reshift_va(va, kaslr_shift))
    syms["linux_banner"], runtime["linux_banner"] = va, runtime_va
    banner_phys = (runtime_va - delta) & _MASK64
    evidence = _banner_evidence(banner_phys, delta, settled, matching)
    return {"linux_banner": {"address": va, "evidence": evidence}}


def _pick_banner_va(
    result: PipelineResult,
    arch: ArchDefinition,
    kaslr_shift: int,
    placed: _InitTaskPlacement,
    delta: int,
    matching: list[Any],
    settled: int,
) -> int:
    """The link-frame VA of the settled copy, else of the nearest landing copy below init_task."""
    assert placed.phys is not None
    init_task_va = runtime_image_va(arch, placed.phys, delta)
    settled_only = [hit for hit in matching if hit.offset == settled]
    below_init_task = [
        hit for hit in matching if runtime_image_va(arch, hit.offset, delta) < init_task_va
    ]
    va = 0
    for candidates in (settled_only, below_init_task):
        va = _image_banner_va(result, arch, kaslr_shift, candidates, placed.phys, delta)
        if va:
            break
    return va


def _banner_evidence(banner_phys: int, delta: int, settled: int, matching: list[Any]) -> str:
    """The evidence wording for a settled copy or for the fallback copy below init_task."""
    if banner_phys == settled:
        return f"settled .rodata banner at phys {banner_phys:#x} + validated image delta {delta:#x}"
    return (
        f"running image's .rodata banner at phys {banner_phys:#x} + validated image delta "
        f"{delta:#x} (settled copy at {settled:#x} lands outside the image window; "
        f"{max(len(matching) - 2, 0)} other same-text copies rejected)"
    )


def _image_banner_va(
    result: PipelineResult,
    arch: ArchDefinition,
    kaslr_shift: int,
    hits: list[ScanResult],
    init_task_phys: int,
    delta: int,
) -> int:
    """`compute_banner_va` over *hits*, anchored on ``init_task`` at *init_task_phys*."""
    anchor = InitTaskResult(va=0, phys=init_task_phys, va_to_pa_delta=delta)
    return compute_banner_va(
        hits,
        result.banner_bytes,
        anchor,
        arch,
        kaslr_shift,
        va_bits=inferred_va_bits(result.metadata),
        kernel_version=result.kernel_version or None,
    )


def _adopt_layout_derivations(
    arch: ArchDefinition, syms: dict[str, int], kaslr_shift: int, run: LayoutLegRun
) -> dict[str, dict[str, Any]]:
    """Gap-fill the instance addresses the leg derived, in the link frame.

    Volatility's ``LinuxStacker`` requires ``init_mm`` (and the pslist
    contract ``init_files``/``init_cred``) as ISF symbols, and a text-only
    table names none of them -- on S2 the stacker was BROKEN on "symbol
    init_mm: absent" with every Stage-1 member pinned. The leg derives them
    from memory as runtime VAs; `ArchDefinition.deshift_va` is the exact
    inverse of the `reshift_va` `_runtime_frame_symbols` applied. Gap-only
    (`adopt_gap_symbols`), and each adoption is returned for
    ``synthesised_symbols`` with the derivation's own evidence line, so the
    record says these are not kallsyms. ``kthreadd`` is a task's address, not
    a symbol, so only `NAMED_DERIVATIONS` are offered.
    """
    evidence = {d.name: d.evidence for d in run.derived if d.name in NAMED_DERIVATIONS}
    offered = {
        d.name: arch.deshift_va(d.address, kaslr_shift) for d in run.derived if d.name in evidence
    }
    adopted = adopt_gap_symbols(syms, offered, LAYOUT_LEG_REGIME)
    named = {name: {"address": syms[name], "evidence": evidence[name]} for name in adopted}
    return named | _adopt_derived_pgd(arch, syms, kaslr_shift, run)


def _adopt_derived_pgd(
    arch: ArchDefinition, syms: dict[str, int], kaslr_shift: int, run: LayoutLegRun
) -> dict[str, dict[str, Any]]:
    """Gap-fill ``swapper_pg_dir`` from the root the walker derived.

    Only when the table names no `dtb_symbols` spelling at all: 2.6.26's
    text-only table names none, and Volatility's x86 stacker needs one. The
    root came from a named ``init_mm``, or, with neither name, from the data
    word shaped like ``init_mm.pgd``; the evidence names the walker's
    ``derived_from`` for it.
    """
    report = run.walker_report
    pgd_va = report.derived_pgd_va
    if pgd_va is None or any(name in syms for name in dtb_symbols(arch)):
        return {}
    adopt_gap_symbols(syms, {DTB_SYMBOL: arch.deshift_va(pgd_va, kaslr_shift)}, LAYOUT_LEG_REGIME)
    evidence = f"page-table root derived from {report.derived_from} at runtime VA {pgd_va:#x}"
    return {DTB_SYMBOL: {"address": syms[DTB_SYMBOL], "evidence": evidence}}


def _record_layout_run(
    result: PipelineResult,
    arch: ArchDefinition,
    syms: dict[str, int],
    kaslr_shift: int,
    run: LayoutLegRun,
    synthesised: dict[str, dict[str, Any]],
    *,
    placement: _InitTaskPlacement | None = None,
) -> dict[str, Any]:
    """Adopt the leg's derivations, then publish its claims and record on *result*.

    The adoption precedes the record so ``synthesised_symbols`` names every
    symbol this leg, rather than kallsyms, put in the table.
    """
    synthesised = synthesised | _adopt_layout_derivations(arch, syms, kaslr_shift, run)
    result.layout_claims = run.claims
    record = _layout_leg_record(run, synthesised, placement=placement)
    result.metadata[LAYOUT_TYPES_KEY] = record
    return record


def _layout_leg_record(
    run: LayoutLegRun,
    synthesised: Mapping[str, Any] | None = None,
    *,
    placement: _InitTaskPlacement | None = None,
) -> dict[str, Any]:
    """The leg's metadata record; ``synthesised_symbols`` only when it adopted any.

    With *placement*, ``reads["placement"]`` says where ``init_task`` was
    placed, which idle comm the window showed and every delta tried first.
    """
    record = {
        "provenance": LAYOUT_TYPES_PROVENANCE,
        "regime": LAYOUT_LEG_REGIME,
        "claims_by_tier": _claims_by_tier(run.claims),
        **run.to_metadata(),
    }
    if synthesised:
        record["synthesised_symbols"] = dict(synthesised)
    if placement is not None:
        record.setdefault("reads", {})["placement"] = _placement_record(placement)
    return record


def _placement_record(placement: _InitTaskPlacement) -> dict[str, Any]:
    """``reads["placement"]``: the placed base, its idle comm, and the deltas tried."""
    comm = placement.idle_comm
    return {
        "init_task_phys": placement.phys,
        "comm": comm.rstrip(b"\x00").decode() if comm is not None else None,
        "tried": list(placement.tried),
    }


def _claims_by_tier(claims: tuple[LayoutClaim, ...]) -> dict[str, int]:
    """How many claims each tier established, keyed by tier value in first-seen order."""
    return dict(Counter(claim.tier.value for claim in claims))
