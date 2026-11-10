"""The no-BTF legs: every leg that builds a profile without parsed BTF.

One live kallsyms scan, the hardware anchor, the vmcoreinfo note and the
table carves, then the exact-metadata type legs (`vmcoreinfo_leg`,
`layout_stage`), the donor profile and, last, WS8 (`ws8_leg`).
`Pipeline._btf_types` and `Pipeline._types_without_parsed_btf` call
`_run_no_btf_legs`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.pipeline_stages import emit as _emit
from pakunoda.pipeline_stages import layout_stage as _layout_stage
from pakunoda.pipeline_stages import table_carves as _table_carves
from pakunoda.pipeline_stages import vmcoreinfo as _vmcoreinfo_stage
from pakunoda.pipeline_stages import vmcoreinfo_leg as _vmcoreinfo_leg
from pakunoda.pipeline_stages import ws8_leg as _ws8_leg
from pakunoda.pipeline_stages.kaslr import _publish_kaslr_slide
from pakunoda.pipeline_stages.percpu import _resolve_percpu_frame
from pakunoda.pipeline_stages.provenance import stamp_selected_donor_provenance
from pakunoda.pipeline_stages.synthesis import _record_forced_hardware_carve
from pakunoda.profile_selector import _scan_live_kallsyms, no_btf_fallback

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deshift import DeshiftReport
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.symbol_invariants import AddressClass
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult


def _run_no_btf_legs(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    *,
    ws8_already_tried: bool = False,
) -> bool:
    """Run every leg that builds a profile without parsed BTF.

    Returns True as soon as one leg completes the run, False when none did;
    the terminal error is the caller's, since one caller found no BTF blob and
    the other found blobs that would not parse. *ws8_already_tried* skips the
    closing WS8 call for the latter, which ran WS8 already.

    Kallsyms is scanned once and shared; its report sink reaches WS8 even
    without a donor, since WS8 has no other symbol table. The table is then
    enriched before the type legs read it: the hardware anchor, the vmcoreinfo
    note, the ``__ksymtab`` carve and per-CPU frame step, the modversions CRC
    pairing and the demand-gated ``__tracepoints_ptrs`` carve.
    """
    probe = _vmcoreinfo_stage._LinkFrameNoteProbe(result, dump, arch, config, clock)
    syms, kaslr_shift, reports = _no_btf_kallsyms(dump, arch, config, result, clock, probe)
    classes: dict[str, AddressClass] = {}
    if arch is not None:
        _no_btf_hardware_anchor(dump, arch, config, result, clock, syms, kaslr_shift)
        # After the anchor, whose slide gate reads `result.vmcoreinfo`; before
        # ``__ksymtab``, so the PREL32 carve gets the note's image delta in one
        # pass (`kernel_tables._vetted_carve_image_delta` checks it first).
        _no_btf_vmcoreinfo(dump, arch, config, result, clock, syms, probe)
        clock.begin("ksymtab")
        _table_carves._merge_ksymtab(result, dump, arch, config, syms, kaslr_shift, classes=classes)
        # The rung is this leg's last per-CPU tier and there is no DATASEC,
        # so the frame step runs here, unverified.
        _resolve_percpu_frame(result, arch, syms, classes, None, verify=False)
        _table_carves._attempt_modules_after_ksymtab(result, dump, arch, config, syms, kaslr_shift)
        # The CRC pairing needs `result.ksymtab`, and runs before the
        # full-dump tracepoints sweep so a deadline there cannot cost it.
        clock.begin("kcrctab")
        _table_carves._carve_kcrctab(result, dump, arch, syms, kaslr_shift)
        clock.begin("tracepoints")
        _table_carves._merge_tracepoints(result, dump, arch, config, syms, kaslr_shift)
    if _no_btf_type_legs(dump, arch, config, result, clock, syms, kaslr_shift):
        return True
    return _no_btf_donor_or_ws8(
        dump,
        arch,
        config,
        result,
        clock,
        syms,
        kaslr_shift,
        reports,
        probe,
        ws8_already_tried,
    )


def _no_btf_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    probe: _vmcoreinfo_stage._LinkFrameNoteProbe,
) -> tuple[dict[str, int], int, list[DeshiftReport]]:
    """The no-BTF leg's one live kallsyms scan: its table, its slide, its report sink.

    The stage is named "kallsyms" as on the BTF leg; the two legs never both
    run. The clock is passed as the scan's `Deadline`, so the scan can be
    interrupted.
    """
    ks_reports: list[DeshiftReport] = []
    if arch is not None:
        _vmcoreinfo_stage._settle_kallsyms_directing_note(result, dump, arch, config, clock)
    clock.begin("kallsyms")
    syms, kaslr_shift = _scan_live_kallsyms(
        dump,
        arch,
        config,
        result,
        report_sink=ks_reports,
        link_frame_slide=probe,
        deadline=clock,
    )
    return syms, kaslr_shift, ks_reports


def _no_btf_hardware_anchor(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    syms: dict[str, int],
    kaslr_shift: int,
) -> None:
    """Ladder C: profile-free KASLR from a CPU-mandated table, and its forced record.

    The x86-64 IDT or the aarch64 exception vectors: a full-dump scan, so
    `_maybe_carve_hardware_anchor` owns the cost gates (an established slide
    or a satisfied symbol table closes it). This leg runs no synthesis, so
    the forced carve is recorded here.
    """
    _table_carves._maybe_carve_hardware_anchor(
        dump,
        arch,
        result,
        syms,
        kaslr_shift,
        clock,
        forced=config.forces("hardware"),
    )
    _record_forced_hardware_carve(result, syms)


def _no_btf_vmcoreinfo(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    syms: dict[str, int],
    probe: _vmcoreinfo_stage._LinkFrameNoteProbe,
) -> None:
    """Consult the note the kernel wrote about itself, on this branch too.

    It sets `result.vmcoreinfo`, feeds `_try_vmcoreinfo_types` and the layout
    cross-check, and adds ``SYMBOL()`` names the donor leg has no other source
    for. The ``OSRELEASE=`` sweep is memoised in ``probe.candidates``, which
    WS8 reuses, so the run pays it once.
    """
    clock.begin("vmcoreinfo")
    if probe.candidates is None:
        probe.candidates = _vmcoreinfo_stage._scan_vmcoreinfo(result, dump, arch, config, clock)
    if probe.candidates is not None:
        _vmcoreinfo_stage._merge_vmcoreinfo(
            result,
            dump,
            arch,
            config,
            syms,
            deadline=clock,
            candidates=probe.candidates,
        )


def _no_btf_type_legs(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    syms: dict[str, int],
    kaslr_shift: int,
) -> bool:
    """The exact-metadata legs, before any donor: True once one completes the run.

    First a cross-validated vmcoreinfo note with ``task_struct`` offsets
    (`_try_vmcoreinfo_types`), then the image's own layout read from its static
    instances and task ring (`_try_layout_types`). Exact metadata beats a near
    match; a decline keeps its facts on the result for the legs below.
    """
    clock.begin("vmcoreinfo_types")
    if _vmcoreinfo_leg._try_vmcoreinfo_types(dump, arch, config, result, syms, kaslr_shift):
        return True
    clock.begin("layout_types")
    return _layout_stage._try_layout_types(dump, arch, config, result, syms, kaslr_shift)


def _no_btf_donor_or_ws8(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    syms: dict[str, int],
    kaslr_shift: int,
    ks_reports: list[DeshiftReport],
    probe: _vmcoreinfo_stage._LinkFrameNoteProbe,
    ws8_already_tried: bool,
) -> bool:
    """The donor leg, then WS8 unless the caller already ran it.

    The ``__bug_table`` fingerprint carve runs only on this path, held off by
    `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` until donors carry one. The slide is
    published first because `donor_data_symbols` consumes it. The kallsyms
    sink goes across as is: an empty sink means the scan ran and found
    nothing, not that it must run again. *probe*'s vmcoreinfo candidates are
    handed to WS8 so the sweep runs once.
    """
    if arch is not None:
        clock.begin("bug_table")
        _table_carves._carve_bug_table(result, dump, arch, config)
    _publish_kaslr_slide(result)
    isf_json = _select_donor(dump, arch, config, result, clock, syms, kaslr_shift, ks_reports)
    if isf_json is not None:
        _emit_donor_profile(dump, arch, config, result, clock, isf_json)
        return True
    if ws8_already_tried:
        return False
    clock.begin("ws8_structural_recovery")
    return _ws8_leg._try_ws8_recovery(
        dump,
        arch,
        config,
        result,
        kallsyms_sink=ks_reports,
        deadline=clock,
        vmcoreinfo_candidates=probe.candidates,
    )


def _select_donor(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    syms: dict[str, int],
    kaslr_shift: int,
    ks_reports: list[DeshiftReport],
) -> dict[str, Any] | None:
    """The donor profile, or None when none was found or none was considered.

    A ``--no-donor`` skip is recorded as a warning, so "no profile" cannot
    read as "the corpus had nothing". It returns None like an empty search,
    so the structural leg still runs; it does not depend on this step, and
    its symbol table comes from the earlier kallsyms scan.
    """
    if config.skip_donor:
        pipeline_logger.info(
            "Donor profile selection skipped (--no-donor); falling through to structural recovery"
        )
        result.warnings.append(
            "Donor profile selection skipped (--no-donor): no donor was considered for this dump."
        )
        return None
    clock.begin("donor_fallback")
    return no_btf_fallback(
        dump,
        arch,
        config,
        result,
        kallsyms_sink=ks_reports,
        prescanned_kallsyms=(syms, kaslr_shift),
        deadline=clock,
    )


def _emit_donor_profile(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    isf_json: dict[str, Any],
) -> None:
    """Seal, validate and publish the donor profile.

    Nothing from here on may be refused for time (`_RunClock.seal`). Stamping
    precedes validation, so the dict checked is the dict emitted. Borrowed
    profiles are validated against the schema too: they are the ones most
    likely to lack something Volatility needs.
    """
    clock.seal()
    _emit._seal_emitted_isf(dump, arch, result, isf_json, stamp_selected_donor_provenance)
    clock.begin("isf_validate")
    _emit._accept_profile(result, dump, isf_json, config)
