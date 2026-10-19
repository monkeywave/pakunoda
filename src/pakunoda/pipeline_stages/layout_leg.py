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
from pakunoda.core.vmcoreinfo import LOAD_BEARING_TASK_MEMBERS
from pakunoda.errors import MemoryAccessError
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import (
    KALLSYMS_TABLE_CENSUS_KEY,
    LAYOUT_LEG_REGIME,
    LAYOUT_TYPES_KEY,
    LAYOUT_TYPES_PROVENANCE,
    RANDSTRUCT_DECLINE,
)
from pakunoda.recovery.layout.rules import WINDOW_CAP as LAYOUT_WINDOW_CAP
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
    from pakunoda.recovery.layout.reads import ImageReads, ImageReadsReport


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
        return _TEXT_ONLY_REASON + (_text_only_measurement(census) if census else "")
    if census is None:
        return _NO_TABLE_REASON + (
            f" (measured: no decoded kallsyms table; {len(syms):,} synthesised "
            "names in the table)"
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


def _swapper_in_window(dump: MemoryDump, init_task_phys: int) -> bool:
    """Whether the idle task's name lies within the window at a candidate base."""
    try:
        blob = dump.read(init_task_phys, LAYOUT_WINDOW_CAP)
    except MemoryAccessError:
        return False
    return b"swapper" in blob


@dataclass(frozen=True)
class _InitTaskPlacement:
    """Where ``init_task`` was placed physically, with the Tier A reads proven there.

    *image* is None when no candidate delta validated; *tried* then names
    each one and what refused it.
    """

    image: ImageReads | None
    report: ImageReadsReport | None
    phys: int | None
    tried: tuple[str, ...]


def _describe_refused_delta(delta: int, phys: int, report: ImageReadsReport) -> str:
    why = report.reason or (
        f"banner {report.banner.name}, kimage_voffset {report.kimage_voffset.name}"
        if not report.accepted else "no swapper comm in the window"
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
        len(run.claims), record["claims_by_tier"], len(run.refusals),
    )


def _decline_layout_leg(result: PipelineResult, reason: str) -> bool:
    """Record why the leg declined and return False so the caller falls through."""
    record = result.metadata.setdefault(LAYOUT_TYPES_KEY, {})
    record["declined"] = reason
    LOGGER.info("Layout-recovery leg declined: %s", reason)
    return False


def _unwalkable_reason(oracle: BoundedSizeOracle) -> str:
    """Which load-bearing facts the merged layout lacks, by name."""
    missing = [
        f"task_struct.{member}"
        for member in LOAD_BEARING_TASK_MEMBERS
        if oracle.member_offset("task_struct", member) is None
    ]
    if oracle.struct_size("task_struct") is None:
        missing.append("sizeof(task_struct)")
    return "load-bearing layout not pinned: " + ", ".join(missing)


def _task_struct_size_record(oracle: BoundedSizeOracle) -> dict[str, Any]:
    """How the emitted ``sizeof(task_struct)`` was obtained: measured, or a bound."""
    bound = oracle.size_bound("task_struct")
    if bound is not None and oracle.layout.struct_size("task_struct") is None:
        return {"value": bound.width, "tier": bound.tier.value, "evidence": list(bound.evidence)}
    return {"value": oracle.struct_size("task_struct"), "tier": "exact"}


def _layout_leg_record(run: LayoutLegRun) -> dict[str, Any]:
    return {
        "provenance": LAYOUT_TYPES_PROVENANCE,
        "regime": LAYOUT_LEG_REGIME,
        "claims_by_tier": _claims_by_tier(run.claims),
        **run.to_metadata(),
    }


def _claims_by_tier(claims: tuple[LayoutClaim, ...]) -> dict[str, int]:
    """How many claims each tier established, keyed by tier value in first-seen order."""
    return dict(Counter(claim.tier.value for claim in claims))
