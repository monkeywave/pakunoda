"""The BTF leg's kallsyms stage: scan, adopt the best table, de-shift it.

`Pipeline._kallsyms_frame` sequences the stage and guards it; the body lives
here, together with the banner-hint selection and `_KallsymsProgress`, the
record that keeps whatever the stage had settled when it raised. The tests
patch `KallsymsScanner`, `deshift_and_report` and `apply_report` on this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.core.constants import MAX_BANNER_HINTS_PER_VERSION
from pakunoda.core.deshift import (
    KALLSYMS_BASE_FRAME_KEY,
    KALLSYMS_CONTAINER_KEY,
    apply_report,
    base_frame_is_link,
    base_provenance,
    container_from_metadata,
    deshift_and_report,
)
from pakunoda.pipeline_stages import vmcoreinfo as _vmcoreinfo_stage
from pakunoda.pipeline_stages.discovery import _warn_if_not_running_kernel_table
from pakunoda.pipeline_stages.state import KernelFrame, SymbolTable
from pakunoda.pipeline_stages.symbol_table import _apply_symbol_aliases, _unaliased_symbols
from pakunoda.profile_selector import running_kernel_hints, vmcoreinfo_note_hint
from pakunoda.scanners.kallsyms_directed import (
    TABLE_PROVENANCE_KEY as KALLSYMS_TABLE_PROVENANCE_KEY,
)
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import BTFHint, ScanResult
    from pakunoda.core.symbol_invariants import AddressClass
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult


@dataclass
class _KallsymsProgress:
    """What the BTF leg's kallsyms stage has settled so far, kept on a raise.

    Mutable on purpose: a `PakunodaError` part-way through is downgraded to a
    warning and the run continues with whatever was already settled (say, an
    aliased but not de-shifted table). Every field starts at the value the run
    must see when the scan finds nothing or raises at once.

    *aliased* is ``{target: source}`` for every name the architecture defines
    as another symbol's value (x86_64's ``#define swapper_pg_dir
    init_top_pgt``); the vmcoreinfo merge and the metadata record read it even
    when the scan found nothing.

    *classes* records what kind of address each symbol carries. An absent name
    reads as KERNEL_IMAGE, so only producers that know otherwise (kallsyms, with
    its per-CPU and absolute symbols) write there.

    *vmcoreinfo_candidates* are the early vmcoreinfo scan's candidates, None
    when it did not run; see `_merge_vmcoreinfo`'s ``candidates`` parameter.
    """

    symbols: dict[str, int] = field(default_factory=dict)
    classes: dict[str, AddressClass] = field(default_factory=dict)
    aliased: dict[str, str] = field(default_factory=dict)
    vmcoreinfo_candidates: list[ScanResult] | None = None
    kaslr_shift: int = 0
    kallsyms_results: list[ScanResult] = field(default_factory=list)

    def frame(self) -> KernelFrame:
        """The settled state as the frozen record the later stages take."""
        table = SymbolTable(self.symbols, self.classes, self.aliased)
        return KernelFrame(
            table, self.kallsyms_results, self.kaslr_shift, self.vmcoreinfo_candidates
        )


def _banner_hints_per_version(banner_scans: Iterable[ScanResult]) -> list[int]:
    """Banner locations, a bounded few per unique kernel version, in scan order.

    The hints let the scanner search near the actual load address, which may be
    outside the default [16MB, 1GB] region. Several per version, because the
    lowest copy is typically the un-relocated boot image (kallsyms_relative_base
    still zero); bounded, because each hint multiplies the graduated search.
    """
    version_hints: dict[str, list[int]] = {}
    for sr in banner_scans:
        ver = str(sr.metadata.get("kernel_version", ""))
        offsets = version_hints.setdefault(ver, [])
        if len(offsets) < MAX_BANNER_HINTS_PER_VERSION:
            offsets.append(sr.offset)
    return [off for offsets in version_hints.values() for off in offsets]


def _warn_unsatisfied_required_symbols(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kernel_version: str | None,
) -> None:
    """Log the Vol3-required symbols the adopted kallsyms table still lacks.

    Asks `unsatisfied_required_symbols`, not the raw `VOL3_REQUIRED_SYMBOLS`
    difference, so mutually-exclusive spellings, names this architecture lacks
    and names outside their release window are not reported: a warning that
    fires on every dump trains the reader to ignore it.
    """
    from pakunoda.core.constants import (
        unsatisfied_required_symbols,
    )

    missing = unsatisfied_required_symbols(symbols, arch=arch, kernel_version=kernel_version)
    if missing:
        pipeline_logger.warning(
            "%d Vol3-required symbols missing: %s",
            len(missing),
            ", ".join(missing[:10]),
        )


def _scan_btf_leg_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    progress: _KallsymsProgress,
    banner_hints: list[int],
    btf_phys_hints: list[BTFHint],
) -> None:
    """Scan for kallsyms, then adopt the best table into *progress*.

    The kernel release decides between ARM64 link bases that are 2 GB apart
    and otherwise indistinguishable. `_revalidate_banner_proximity` may later
    replace `result.kernel_version`, so the scan result records the version
    the decision used in ``base_kernel_version``.
    """
    kallsyms_scanner = KallsymsScanner(
        banner_phys_hints=banner_hints,
        btf_phys_hints=btf_phys_hints,
        kernel_version=result.kernel_version,
        vmcoreinfo_note=vmcoreinfo_note_hint(result),
        **running_kernel_hints(result),
    )
    if kallsyms_scanner.can_run(dump, arch):
        progress.kallsyms_results = kallsyms_scanner.scan(dump, arch, config, clock)
        result.scan_results.extend(progress.kallsyms_results)
        if progress.kallsyms_results:
            _adopt_btf_kallsyms(dump, arch, config, result, clock, progress)
        else:
            result.warnings.append("Kallsyms not found. ISF will lack symbol addresses.")


def _adopt_btf_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    progress: _KallsymsProgress,
) -> None:
    """Adopt the best kallsyms table: its provenance, its symbols, their aliases.

    The provenance records which path located the table: the vmcoreinfo
    note or the memory search (and why not the note).

    The symbols are copied because the scan's ``symbols`` is the scan result's
    own metadata, the record of what kallsyms decoded; the alias step must not
    write a name such as ``swapper_pg_dir`` (``#define``d on x86_64, never in
    kallsyms) into it. Aliases are applied before the missing-symbol warning,
    and before the de-shift so that alias and source share one shift and one
    frame.
    """
    best = progress.kallsyms_results[0]
    _warn_if_not_running_kernel_table(result, best)
    result.metadata[KALLSYMS_TABLE_PROVENANCE_KEY] = best.metadata.get(
        KALLSYMS_TABLE_PROVENANCE_KEY
    )
    syms = best.metadata.get("symbols", {})
    if not isinstance(syms, dict):
        return
    progress.symbols = dict(syms)
    pipeline_logger.info("Found %d kallsyms symbols", len(progress.symbols))
    progress.aliased = _apply_symbol_aliases(progress.symbols, arch)
    _warn_unsatisfied_required_symbols(progress.symbols, arch, result.kernel_version)
    if arch is not None:
        _deshift_btf_kallsyms(dump, arch, config, result, clock, progress, best)


def _deshift_btf_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    progress: _KallsymsProgress,
    best: ScanResult,
) -> None:
    """De-shift KASLR: Vol3 expects un-randomized addresses.

    Anomalies are not reported here: `_check_and_omit_layout_anomalies` checks
    the merged table, a superset of these symbols, so reporting here too would
    emit every anomaly twice.

    For a link-frame decode the vmcoreinfo note is read early, only for its
    slide; `_early_note_slide` owns the safety argument. It is handed the same
    `_unaliased_symbols` filter `_merge_vmcoreinfo` applies later, so both
    select the same note.
    """
    note_slide: int | None = None
    if base_frame_is_link(best.metadata):
        candidates, note_slide = _vmcoreinfo_stage._early_note_slide(
            result,
            dump,
            arch,
            config,
            clock,
            symbols=_unaliased_symbols(progress.symbols, progress.aliased),
            kallsyms_metadata=best.metadata,
        )
        progress.vmcoreinfo_candidates = candidates
    report = deshift_and_report(
        progress.symbols,
        arch,
        best.metadata,
        link_frame_slide=note_slide,
    )
    apply_report(result, report)
    progress.symbols = report.symbols
    progress.classes.update(report.symbol_classes)
    progress.kaslr_shift = report.kaslr_shift


def _report_base_frame(
    result: PipelineResult,
    kallsyms_result: ScanResult,
    kaslr_shift: int,
) -> None:
    """Record the frame the kallsyms addresses are expressed in.

    Symbols based on a stored `relative_base` are runtime addresses that the
    de-shift turns into link addresses. Symbols based on a link-time constant
    are already in the link frame, so the shift then reads as zero even for a
    randomised kernel, and must not be presented as a measurement. The pipeline
    reaches the same rule through `deshift_and_report`; both use `base_provenance`.
    """
    frame, strategy, warnings = base_provenance(kallsyms_result.metadata, kaslr_shift)
    result.metadata[KALLSYMS_BASE_FRAME_KEY] = frame
    result.metadata["kallsyms_base_strategy"] = strategy
    # Mirrored from the scan under the scanner's own key, exactly as
    # `apply_report` does, so the two seams answer the container question alike.
    # See `core.deshift.KALLSYMS_CONTAINER_KEY`.
    result.metadata[KALLSYMS_CONTAINER_KEY] = container_from_metadata(kallsyms_result.metadata)
    result.warnings.extend(warnings)
