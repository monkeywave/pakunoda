"""Sequential pipeline orchestrator: scan -> parse -> generate.

Not threaded: mmap is not thread-safe and scanning is CPU-bound. `Pipeline`
sequences the stages; their bodies live in `pakunoda.pipeline_stages`.

Error handling:
- Unknown ``--arch`` (`ArchDetectionError`): ABORT, before any I/O.
- `MemoryMapError`: ABORT.
- `UnusableDumpError` (every page identical): ABORT; the capture holds nothing.
- No BTF candidate: run the no-BTF legs; error only when none of them completes.
- BTF candidate corrupted: SKIP it; when none parses, Mode C, WS8, then the no-BTF legs.
- Kallsyms scan failure: DEGRADE (warning; the profile keeps what was settled).
- Deadline or cancel: stop with a partial result; `Pipeline.run` never raises.
"""

from __future__ import annotations

import time
from dataclasses import replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.checks import Check
    from pakunoda.core.type_store import TypeStore

from pakunoda._logging import pipeline_logger
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import btf_hint
from pakunoda.errors import (
    PakunodaError,
    ScanTimeoutError,
)
from pakunoda.forced_recovery import (
    ForcedRecoveryLedger,
)
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.init_task import (
    InitTaskResult,
    _known_comm_offset,
)
from pakunoda.kallsyms_anchors import merge_kallsyms_anchors
from pakunoda.parsers.btf.parser import (
    BTFTypeTable,
)
from pakunoda.pipeline_stages import discovery_wave as _discovery_wave_stage
from pakunoda.pipeline_stages import kallsyms as _kallsyms_stage
from pakunoda.pipeline_stages import kaslr as _kaslr_stage
from pakunoda.pipeline_stages import merged_tiers as _merged_tiers
from pakunoda.pipeline_stages import no_btf as _no_btf
from pakunoda.pipeline_stages import post_merge as _post_merge
from pakunoda.pipeline_stages import synthesis_stage as _synthesis_stage
from pakunoda.pipeline_stages import table_carves as _table_carves
from pakunoda.pipeline_stages import vmcoreinfo as _vmcoreinfo_stage
from pakunoda.pipeline_stages import ws8_leg as _ws8_leg
from pakunoda.pipeline_stages.btf import (
    _no_btf_diagnosis,
    _parse_btf,
    _scan_btf,
    select_btf,
)
from pakunoda.pipeline_stages.clock import (
    CancelRequested,
    StageProgress,
    _RunClock,
)
from pakunoda.pipeline_stages.discovery import (
    _check_dump_viability,
    _resolve_explicit_arch,
    btf_banner_hints,
)
from pakunoda.pipeline_stages.emit import (
    _accept_profile,
    _seal_emitted_isf,
)
from pakunoda.pipeline_stages.emit import (
    assess_vol3_loadability as assess_vol3_loadability,
)
from pakunoda.pipeline_stages.keys import (
    ARCH_CAVEATS_KEY as ARCH_CAVEATS_KEY,
)
from pakunoda.pipeline_stages.keys import (
    SYMBOL_ALIASES_KEY,
)
from pakunoda.pipeline_stages.keys import (
    SYNTHESIZED_SYMBOLS_KEY as SYNTHESIZED_SYMBOLS_KEY,
)
from pakunoda.pipeline_stages.percpu import (
    _merge_datasec_globals,
    _merge_percpu_datasec,
    _percpu_datasec,
    _resolve_percpu_frame,
)
from pakunoda.pipeline_stages.post_merge_tiers import (
    POST_MERGE_TIERS,
    run_post_merge_tier,
)
from pakunoda.pipeline_stages.provenance import (
    _publish_synthetic_symbol_aliases,
    _publish_vol3_compat_tombstones,
    stamp_reconstructed_provenance,
)
from pakunoda.pipeline_stages.research import (
    research_accelerate,
    research_mode_c,
    run_research_tier,
)
from pakunoda.pipeline_stages.result import (
    PipelineResult as PipelineResult,
)
from pakunoda.pipeline_stages.result import (
    Vol3Loadability as Vol3Loadability,
)
from pakunoda.pipeline_stages.result import (
    _record_run_failure,
    _run_user_checks,
)
from pakunoda.pipeline_stages.state import (
    Anchored,
    BtfTypes,
    Discovery,
    KernelFrame,
)
from pakunoda.pipeline_stages.symbol_table import (
    _apply_symbol_aliases,
)
from pakunoda.pipeline_stages.synthesis import (
    _data_symbol_demand,
    _report_forced_recovery,
)
from pakunoda.profile_selector import (
    banner_scans,
    settle_banner_copy,
    settled_banner_phys,
)

#: The pipeline logger, also importable as ``pipeline.logger``.
logger = pipeline_logger


class Pipeline:
    """Sequential extraction pipeline: scan -> parse -> generate.

    `run` drives `_execute`, which runs these stages in order (implementing module under
    `pakunoda.pipeline_stages` in parentheses):

    1. Pre-flight: reject an unknown ``--arch``, then an unusable dump (`discovery`).
    2. Discovery wave: banner, DTB and architecture (`discovery_wave`); on a dump holding
       several releases the running kernel's note picks one (`vmcoreinfo`); Mode A (`research`).
    3. BTF scan, parse and selection (`btf`). With no candidate the no-BTF legs (`no_btf`)
       finish the run; with candidates none of which parses, Mode C (`research`), then WS8
       (`ws8_leg`), then the no-BTF legs. A Mode C table continues down this path.
    4. The note that may direct the kallsyms decode (`vmcoreinfo`), then the kallsyms scan
       and the frame the symbol table is kept in (`kallsyms`).
    5. The vmcoreinfo merge (`vmcoreinfo`), the run's slide (`kaslr`, `slide`), the hardware
       anchor (`table_carves`).
    6. The ``__ksymtab`` carve (`table_carves`), the BTF per-CPU variables and the per-CPU
       frame step (`percpu`). Steps 5 and 6 run only once an architecture is bound.
    7. Symbol tiers: DATASEC globals (`percpu`), banner revalidation (`discovery_wave`), the
       research tier (`research`), the init_task, data-symbol and banner synthesis
       (`synthesis_stage`), the kallsyms anchors, the System.map tiers (`merged_tiers`), the
       alias pass (`symbol_table`) and the post-merge object tiers (`post_merge_tiers`,
       `merged_tiers`).
    8. The layout check against each symbol's address class (`post_merge`).
    9. ISF generation, then seal, validate and publish (`emit`).
    """

    def run(
        self,
        dump_path: Path,
        config: PakunodaConfig | None = None,
        progress: StageProgress | None = None,
        cancel: CancelRequested | None = None,
        checks: Sequence[Check] = (),
    ) -> PipelineResult:
        """Run the full extraction pipeline.

        *progress* is called once per stage boundary; see `StageProgress`.
        An exception it raises is logged and ignored, never a run failure.
        The deadline comes from ``config.scan_timeout_seconds``, which is
        ``None`` -- no limit -- unless the caller asked for one.

        *cancel* is polled wherever the deadline is checked; once it returns
        true the run stops the way a timeout does -- it returns, it does not
        raise -- with ``success`` False, the reason in ``errors`` (starting
        "Cancelled by the caller") and ``timed_out`` left False. Neither stop
        applies once a profile exists; see `_RunClock.seal`.

        *checks* run over the published profile after the run, and only when it
        succeeded. They are advisory: their findings land in
        ``validation_findings`` and, prefixed ``"Validation: "``, in ``errors``
        or ``warnings``, but never change ``success`` or ``loadability``.
        """
        if config is None:
            config = PakunodaConfig()

        result = PipelineResult()
        result.forced_recovery = ForcedRecoveryLedger(config.force_recovery_tiers)
        total_start = time.monotonic()

        try:
            self._execute(
                dump_path,
                config,
                result,
                _RunClock(config.scan_timeout_seconds, progress, result, cancel),
            )
        except Exception as e:
            _record_run_failure(result, e)

        _report_forced_recovery(result)
        _run_user_checks(result, checks)
        result.timings["total"] = time.monotonic() - total_start
        return result

    def _execute(
        self,
        dump_path: Path,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Run the stages `Pipeline` lists, in that order.

        Each stage begins with ``clock.begin(name)``, the heartbeat and deadline check (see
        `_RunClock`), and hands the next a frozen record (`pakunoda.pipeline_stages.state`); a
        stage that finishes the run on another leg returns None and the run ends there.
        `_resolve_explicit_arch` runs before the dump is opened so an unknown ``--arch`` fails
        before any read; its return is discarded because `_discovery_wave` resolves it again.

        Three orderings in the arch-guarded block are load-bearing. The ``__ksymtab`` carve
        follows the hardware anchor, one of whose gates is "required symbols still unsatisfied":
        a carve that gap-filled first could close it and deny `synthesize_init_task_va` the text
        base its bound needs. The BTF per-CPU adoption follows the carve, because it supplies
        ``runqueues`` and would otherwise close the carve's cost gate. `_resolve_percpu_frame`
        follows the last per-CPU tier and runs even without a BTF per-CPU section, so the carve's
        per-CPU exports are settled either way.

        ``require_suppliable`` is passed only on this leg, which has a time budget: the carve
        sweeps only when a missing required symbol is in `KSYMTAB_SUPPLIABLE`. A BTF kernel built
        with ``CONFIG_KALLSYMS=n`` lands here, and its export table is the one symbol source left
        (`EXPORT_SYMBOL` depends on ``CONFIG_MODULES``). No ``modules`` sweep follows, unlike the
        no-BTF leg: `synthesize_data_symbols` owns ``modules`` here.
        """
        _resolve_explicit_arch(config)
        with MemoryDump(dump_path) as dump:
            found = self._discover(dump_path, dump, config, result, clock)
            if (types := self._btf_types(dump, found, config, result, clock)) is None:
                return
            frame = self._kallsyms_frame(dump, arch := found.arch, types, config, result, clock)
            if arch is not None:
                frame = self._note_and_hardware(dump, arch, frame, config, result, clock)
                clock.begin("ksymtab")
                symbols, classes = frame.table.symbols, frame.table.classes
                _table_carves._merge_ksymtab(
                    result,
                    dump,
                    arch,
                    config,
                    symbols,
                    frame.kaslr_shift,
                    classes=classes,
                    percpu=types.percpu,
                    require_suppliable=True,
                )
                verify = config.verify_data_symbol_recovery
                _merge_percpu_datasec(result, arch, symbols, classes, types.percpu, verify=verify)
                _resolve_percpu_frame(result, arch, symbols, classes, types.percpu, verify=verify)
            anchored = self._symbol_tiers(dump, arch, types, frame, config, result, clock)
            self._emit_btf_profile(dump, types, anchored, config, result, clock)

    def _symbol_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Anchored:
        """Every symbol tier after the per-CPU step, then the layout check."""
        self._pre_synthesis_tiers(dump, arch, types, frame, config, result, clock)
        demand = _data_symbol_demand(
            frame.table.symbols, arch, result.kernel_version, types.witness
        )
        init_task = _synthesis_stage._init_task_stage(
            dump, arch, types, frame, demand, config, result, clock
        )
        _synthesis_stage._data_symbol_stage(
            dump, arch, types, frame, demand, init_task, config, result, clock
        )
        _synthesis_stage._banner_va_stage(arch, frame, init_task, result)
        self._post_synthesis_tiers(dump, arch, types, frame, init_task, config, result, clock)
        _synthesis_stage._record_btf_leg_library_view(result, dump, arch, types, frame, init_task)
        return self._layout_check(dump, arch, types, frame, init_task, result, clock)

    def _pre_synthesis_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """DATASEC globals, the banner revalidation, then the research tier.

        The DATASEC globals (pahole ``global_var``) are placed after the per-CPU tier so its
        offsets are already classed and kept out of the anchors. The banner revalidation switches
        to a candidate closer to the BTF/kallsyms anchors when the highest-confidence banner lies
        far from them, as on ARM64 or with stale banners in the page cache.
        """
        table = frame.table
        _merge_datasec_globals(result, table.symbols, table.classes, types.table)
        clock.begin("banner_revalidate")
        _discovery_wave_stage._revalidate_banner_proximity(
            result,
            types.results,
            frame.kallsyms_results,
            symbols=table.symbols,
            arch=arch,
            kaslr_shift=frame.kaslr_shift,
        )
        run_research_tier(
            dump,
            arch,
            config,
            result,
            clock,
            btf_table=types.table,
            symbols=table.symbols,
            symbol_classes=table.classes,
        )

    def _post_synthesis_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """The kallsyms anchors, the System.map tiers, the alias pass, then the object tiers.

        The kallsyms anchors (`merge_kallsyms_anchors`) follow the banner synthesis because their
        image delta is measured against `linux_banner`, so a table that omitted the banner gains
        them from the synthesized VA. They fill gaps only and cost no scan, the decode having
        located these tables already; older `scripts/kallsyms.c` omits the ``kallsyms_*`` family,
        which leaves `linux.kallsyms.Kallsyms` unusable without them.

        The second alias pass is not redundant with the kallsyms stage's: that one is skipped when
        the scan finds nothing, and the tiers since can supply ``init_top_pgt`` while nothing can
        supply ``swapper_pg_dir`` (a ``#define``). The aliases are merged in place because
        `SYMBOL_ALIASES_KEY` holds a reference to the same dict.
        """
        symbols = frame.table.symbols
        if frame.kallsyms_results:
            merge_kallsyms_anchors(
                dump,
                arch,
                frame.kallsyms_results[0].metadata,
                symbols,
                settled_banner_phys(result),
                result,
            )
        if arch is not None:
            self._system_map_tiers(dump, arch, frame, config, result, clock)
        frame.table.aliased.update(_apply_symbol_aliases(symbols, arch))
        assert arch is not None
        self._post_merge_object_tiers(dump, arch, types, frame, init_task, config, result)

    def _system_map_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """The page-cache /boot/System.map tier, then the per-page-verified residue tier.

        Both run last of all, after kallsyms, vmcoreinfo, the pointer-following recoveries and the
        banner synthesis, so they adopt only names nothing else could supply. Run earlier, the
        System.map tier would pre-empt the structural recoveries (``module_kset`` on a
        ``CONFIG_KALLSYMS_ALL=n`` kernel), and because `KALLSYMS_PRE_MERGE_KEY` is stamped by the
        synthesis, its symbols would be recorded as kallsyms'. Its cost gate reads *symbols* as
        the tiers before it left them, so a table with no gap skips the full-dump scan.
        """
        symbols = frame.table.symbols
        clock.begin("system_map")
        _merged_tiers._merge_page_cache_system_map(result, dump, arch, config, symbols)
        clock.begin("system_map_residue")
        _merged_tiers._merge_system_map_residue(
            result,
            dump,
            arch,
            config,
            symbols,
            frame.kallsyms_results,
            frame.kaslr_shift,
        )

    def _post_merge_object_tiers(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> None:
        """The object tiers on the merged table, then ``_text`` and ``_etext``.

        Each of `POST_MERGE_TIERS` runs only when the merged table still lacks its objects and
        the synthesis that would decide them never ran: the /proc/net objects ``check_afinfo``
        reads, the core timekeeper, and the optional static objects (``prog_idr``, the tty and
        keyboard heads, the ftrace pair, the sched classes). They follow the alias pass so
        x86_64's ``swapper_pg_dir`` can anchor the walk. ``_text`` (dropped by ``KALLSYMS_ALL=n``)
        comes after them so ``_stext`` and ``_end`` are final; ``_etext`` (dropped by
        ``KALLSYMS=n``) is read off ``core_kernel_text``'s bound compares.
        """
        inputs = _synthesis_stage._post_merge_tier_inputs(
            result,
            dump,
            arch,
            frame.table.symbols,
            types.table,
            frame.kaslr_shift,
            init_task,
            forces=config.forces,
        )
        for spec in POST_MERGE_TIERS:
            run_post_merge_tier(spec, inputs)
        _merged_tiers._merge_text_symbol(inputs)
        _merged_tiers._merge_etext_symbol(inputs)

    def _layout_check(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        frame: KernelFrame,
        init_task: InitTaskResult | None,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Anchored:
        """Check the assembled table against each symbol's class, drop what it convicts.

        The DATASEC's own ``size`` bounds the per-CPU class where
        ``__per_cpu_start``/``__per_cpu_end`` are absent, which is the regime whose per-CPU
        symbols came from BTF. The check returns a new table, which the anchored frame carries
        from here on.
        """
        assert arch is not None
        clock.begin("layout_anomalies")
        table = frame.table
        symbols = _post_merge._check_and_omit_layout_anomalies(
            result,
            dump,
            arch,
            table.symbols,
            classes=table.classes,
            percpu_span=None if types.percpu is None else types.percpu.size,
            kaslr_shift=frame.kaslr_shift,
        )
        frame = replace(frame, table=replace(table, symbols=symbols))
        return Anchored(frame, init_task, arch)

    def _kallsyms_frame(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        types: BtfTypes,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> KernelFrame:
        """Scan for kallsyms and settle the frame the symbol table is kept in.

        BTF candidates are search anchors besides the banner hints: on ARM64 with physical KASLR
        the canonical .rodata can sit hundreds of MB from any banner copy, while the vmlinux BTF
        blob is co-located with kallsyms in .rodata. They are passed as `BTFHint`s so
        `KallsymsScanner`, where every hint source converges, applies one rank (kernel-sized blobs
        first, a program BTF being a useless anchor) and one bound; the BTF results arrive
        confidence-sorted and the scanner's sort is stable, so confidence still orders each size
        group.

        `ScanTimeoutError` is re-raised ahead of the `PakunodaError` arm because it is a
        `ScanError`: downgrading a deadline to a warning would emit a symbol-less profile with
        ``timed_out`` False. Any other `PakunodaError` leaves the run with what
        `_KallsymsProgress` had settled.

        `SYMBOL_ALIASES_KEY` is written unconditionally, including when the scan found nothing.
        The table then settles which banner copy the run holds (`settle_banner_copy`, with the
        exact ``task_struct.comm`` offset from BTF) before the note merge and the ``__ksymtab``
        carve read it.
        """
        if arch is not None:
            _vmcoreinfo_stage._settle_kallsyms_directing_note(result, dump, arch, config, clock)
        clock.begin("kallsyms")
        banner_hints = _kallsyms_stage._banner_hints_per_version(banner_scans(result))
        btf_phys_hints = [btf_hint(scan) for scan in types.results]
        progress = _kallsyms_stage._KallsymsProgress()
        t0 = time.monotonic()
        try:
            _kallsyms_stage._scan_btf_leg_kallsyms(
                dump, arch, config, result, clock, progress, banner_hints, btf_phys_hints
            )
        except ScanTimeoutError:
            raise
        except PakunodaError as e:
            result.warnings.append(f"Kallsyms scan failed: {e}")
            pipeline_logger.warning("Kallsyms failed: %s", e)
        result.timings["kallsyms"] = time.monotonic() - t0
        result.metadata[SYMBOL_ALIASES_KEY] = progress.aliased
        frame = progress.frame()
        comm_offset = _known_comm_offset(types.table, None)
        settle_banner_copy(result, dump, frame.table.symbols, comm_offset=comm_offset)
        return frame

    def _note_and_hardware(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        frame: KernelFrame,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> KernelFrame:
        """Merge the kernel's own note, settle the run's slide, then the hardware anchor.

        `_merge_vmcoreinfo` runs ungated: its product includes layout facts (``kimage_voffset``,
        ``PHYS_OFFSET``, ``VA_BITS``) that a symbol-completeness gate cannot see. It reuses the
        candidates `_early_note_slide` swept, when that ran.

        The note's slide is adopted when kallsyms had none (`_established_kaslr_slide`). Under
        ``CONFIG_KALLSYMS=n`` the merge has just filled *symbols* with link-frame addresses
        (`select_vmcoreinfo` subtracts ``KERNELOFFSET``) while every later carve de-shifts its
        runtime VAs by ``kaslr_shift``, so a zero slide would leave the two halves one slide
        apart. `_publish_kaslr_slide` then records the slide in the run's metadata, after the
        merge because its note rung reads `result.vmcoreinfo`; the ISF's provenance stamp
        (`stamp_reconstructed_provenance`) reads what it publishes.

        The hardware anchor follows the note so its slide gate declines on a ``KERNELOFFSET`` the
        note just supplied. BTF says nothing about where the kernel was loaded, so a BTF kernel
        with ``CONFIG_KALLSYMS=n`` needs this carve for a text base; its gates keep the ordinary
        BTF+kallsyms dump from paying for the sweep.
        """
        table = frame.table
        clock.begin("vmcoreinfo")
        _vmcoreinfo_stage._merge_vmcoreinfo(
            result,
            dump,
            arch,
            config,
            table.symbols,
            aliases=table.aliased,
            deadline=clock,
            candidates=frame.vmcoreinfo_candidates,
        )
        kaslr_shift = frame.kaslr_shift
        established_slide = _kaslr_stage._established_kaslr_slide(kaslr_shift, result.vmcoreinfo)
        if established_slide is not None:
            kaslr_shift = established_slide
        _kaslr_stage._publish_kaslr_slide(result)
        _table_carves._maybe_carve_hardware_anchor(
            dump,
            arch,
            result,
            table.symbols,
            kaslr_shift,
            clock,
            forced=config.forces("hardware"),
        )
        return replace(frame, kaslr_shift=kaslr_shift)

    def _discover(
        self,
        dump_path: Path,
        dump: MemoryDump,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> Discovery:
        """Viability pre-flight, the discovery wave, the running kernel, then Mode A.

        On a dump holding more than one kernel release, the running kernel's own vmcoreinfo note
        picks the live one (`_settle_running_kernel`) before anything anchors on the banner.
        """
        pipeline_logger.info("Opened dump: %s (%d bytes)", dump_path, len(dump))
        # Does this dump hold any memory content?
        _check_dump_viability(dump, config, result, clock)
        # Discovery wave: banner, DTB and architecture detection.
        clock.begin("discovery_wave")
        t0 = time.monotonic()
        arch = _discovery_wave_stage._discovery_wave(dump, config, result, clock)
        result.timings["discovery_wave"] = time.monotonic() - t0
        result.architecture = arch
        if arch is not None:
            arch = _vmcoreinfo_stage._settle_running_kernel(result, dump, arch, config, clock)
            result.architecture = arch
        # Mode A (ACCELERATE) research, when enabled.
        return Discovery(arch, research_accelerate(dump, arch, config, result, clock))

    def _btf_types(
        self,
        dump: MemoryDump,
        found: Discovery,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> BtfTypes | None:
        """The run's type table, or None once another leg has finished the run.

        With no BTF candidate the no-BTF legs run; when none completes, the terminal error
        (`_no_btf_diagnosis`) states what was observed rather than a cause, because a missing blob
        can be the capture's fault as well as a kernel without ``CONFIG_DEBUG_INFO_BTF``. When
        candidates exist but none parses, `_types_without_parsed_btf` takes over.

        The BTF per-CPU section is resolved once here for its three consumers (the ``__ksymtab``
        carve, the per-CPU adoption and the layout check), so all see one value; it is None when
        the blob carries no such DATASEC, including the Mode C `ResearchTypeTable`. The witness is
        set only for real BTF, since a structural table answers no `get_by_name`.
        """
        arch, banner_hints = found.arch, btf_banner_hints(result)
        scan = _scan_btf(dump, arch, config, result, clock, banner_hints, found)
        if not scan:
            if not _no_btf._run_no_btf_legs(dump, arch, config, result, clock):
                result.errors.append(_no_btf_diagnosis(result, config))
            return None
        scan, parsed = _parse_btf(dump, arch, config, result, clock, scan, banner_hints, found)
        btf_table = select_btf(parsed, result)
        if not parsed:
            btf_table = self._types_without_parsed_btf(dump, arch, config, result, clock)
            if btf_table is None:
                return None
        witness = btf_table if isinstance(btf_table, BTFTypeTable) else None
        return BtfTypes(scan, btf_table, witness, _percpu_datasec(btf_table))

    def _types_without_parsed_btf(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> BTFTypeTable | None:
        """Mode C, then WS8, then the no-BTF legs, when no BTF candidate parsed.

        Mode C's structural table, when it yields one, is returned and the BTF path continues.
        Otherwise WS8 runs its own kallsyms scan (this branch is upstream of the kallsyms stage)
        rather than emit a symbol-less profile, then the no-BTF legs, since an unreadable BTF
        still leaves kallsyms, a vmcoreinfo note and possibly a donor. The legs do not retry WS8
        (``ws8_already_tried``). Returns None whenever the run goes no further on this path.
        """
        btf_table = research_mode_c(dump, arch, config, result, clock)
        if btf_table is None:
            clock.begin("ws8_structural_recovery")
            if _ws8_leg._try_ws8_recovery(dump, arch, config, result, deadline=clock):
                return None
            if not _no_btf._run_no_btf_legs(
                dump,
                arch,
                config,
                result,
                clock,
                ws8_already_tried=True,
            ):
                result.errors.append("All BTF candidates failed to parse and recovery failed")
        return btf_table

    def _emit_btf_profile(
        self,
        dump: MemoryDump,
        types: BtfTypes,
        anchored: Anchored,
        config: PakunodaConfig,
        result: PipelineResult,
        clock: _RunClock,
    ) -> None:
        """Steps 6-7: generate the ISF, then seal, validate and publish it."""
        type_store = self._generate_btf_isf(types, anchored, result, clock)
        # Seal, validate and publish.
        clock.begin("isf_validate")
        isf_dict = type_store.to_isf_dict()
        _seal_emitted_isf(dump, anchored.arch, result, isf_dict, stamp_reconstructed_provenance)
        _accept_profile(result, dump, isf_dict, config)

    @staticmethod
    def _generate_btf_isf(
        types: BtfTypes,
        anchored: Anchored,
        result: PipelineResult,
        clock: _RunClock,
    ) -> TypeStore:
        """Generate the ISF from the BTF table and the anchored symbols.

        The emitter's synthetic aliases are published before its tombstones;
        see `_publish_synthetic_symbol_aliases`.
        """
        clock.begin("isf_generate")
        t0 = time.monotonic()
        assert types.table is not None
        generator = ISFGenerator(
            btf_table=types.table,
            arch=anchored.arch,
            symbols=anchored.frame.table.symbols or None,
            banner_bytes=result.banner_bytes,
            kernel_release=result.kernel_version,
        )
        type_store = generator.generate()
        clock.seal()
        _publish_synthetic_symbol_aliases(result, generator)
        _publish_vol3_compat_tombstones(result, generator)
        result.type_store = type_store
        result.timings["isf_generate"] = time.monotonic() - t0
        return type_store

    # Logic the stages call into lives outside this class:
    # - init_task finding/synthesis: pakunoda.init_task
    # - data symbol synthesis: pakunoda.symbol_synthesis
    # - profile selection: pakunoda.profile_selector
