"""Kernel-table carve stages: ``__ksymtab``, ``__kcrctab``, ``__tracepoints_ptrs``, ``__bug_table``.

Also the ``modules`` follow-up to the ``__ksymtab`` rung and the profile-free
hardware-anchor carve. `Pipeline` sequences these stages; their gates and the
records they publish live in `pipeline_stages.kernel_tables`.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.reads import phys_word_reader
from pakunoda.errors import OutOfBoundsError, PakunodaError
from pakunoda.pipeline_stages.kaslr import (
    _established_kaslr_slide,
    _image_delta_candidates,
    _ksymtab_va_pa_delta,
)
from pakunoda.pipeline_stages.kernel_tables import (
    _BUG_TABLE_NO_CONSUMER_SKIP,
    _adopt_ksymtab_symbols,
    _adopt_tracepoint_facts,
    _ksymtab_carve_inputs,
    _ksymtab_gate_open,
    _record_bug_table_outcome,
    _record_hardware_anchor,
    _record_kcrctab_outcome,
    _record_ksymtab_verification,
    _runtime_frame_bounds,
    _table_needs_sweep,
    _take_ksymtab_facts,
    _tracepoints_gate_open,
    _vetted_carve_image_delta,
)
from pakunoda.pipeline_stages.keys import (
    MODULES_SKIPPED_ALREADY_NAMED_WARNING,
    MODULES_SYMBOL_KEY,
    TRACEPOINTS_SKIPPED_NO_DELTA_WARNING,
    TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING,
)
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _reject_tier,
    _skip_tier,
    _warn_and_log,
)
from pakunoda.pipeline_stages.synthesis import _unsatisfied_required
from pakunoda.recovery.hardware_anchors import carve_hardware_anchors
from pakunoda.recovery.kcrctab import carve_kcrctab
from pakunoda.recovery.kernel_tables import carve_bug_table, carve_tracepoint_anchors
from pakunoda.recovery.ksymtab import carve_ksymtab
from pakunoda.recovery.module_list import PROVENANCE as MODULE_LIST_PROVENANCE
from pakunoda.recovery.module_list import recover_modules_symbol

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.symbol_invariants import AddressClass
    from pakunoda.parsers.btf.parser import BTFDataSec
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.recovery.hardware_anchors import AnchorResult
    from pakunoda.recovery.kcrctab import KcrctabFacts
    from pakunoda.recovery.kernel_tables import TracepointFacts
    from pakunoda.recovery.ksymtab import KsymtabFacts


#: Whether anything consumes the ``__bug_table`` build fingerprint; False gates the carve off.
#:
#: Nothing in the package reads `result.bug_table` or `BUG_TABLE_KEY`: donor selection ranks
#: on the banner and donors carry no fingerprint. ``experiments/ground_truth_harness.py``
#: reads the ``"bug_table"`` key literal to tell whether the rung fired, so it reports
#: "never ran" while this is False. The carve is a minutes-long full-dump sweep, and without
#: ``CONFIG_DEBUG_BUGVERBOSE`` it yields an empty fingerprint. Flip to True when a real
#: consumer lands; `carve_bug_table` and its wiring are intact and tested.
_BUG_TABLE_FINGERPRINT_HAS_CONSUMER = False


def _attempt_modules_symbol(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    va_pa_delta: int,
    kaslr_shift: int,
) -> None:
    """Recover the ``modules`` head from a carved image delta, and record the outcome.

    *va_pa_delta* is the delta the ksymtab rung ended up holding. The head sits in the
    kernel-image window that delta translates, while the ring's ``struct module`` nodes live
    in vmalloc, which no delta reaches, so ``va_to_phys`` answers None and the walk-less branch
    refuses rather than guesses. The outcome is recorded under `MODULES_SYMBOL_KEY` whether
    adopted or refused, and never bears on the ksymtab carve. The recovery is a whole-dump
    sweep reached only from the no-BTF leg (`_attempt_modules_after_ksymtab`); the BTF leg
    owns ``modules`` through `synthesize_data_symbols`. The recovered runtime VA is de-shifted
    here into the link frame *symbols* is kept in.
    """
    modules_va, reason = recover_modules_symbol(
        dump,
        arch,
        config,
        read_ptr=phys_word_reader(dump, arch, swallow=(OutOfBoundsError,)),
        va_to_phys=lambda _va: None,
        va_pa_delta=va_pa_delta,
        va_bits=inferred_va_bits(result.metadata),
        version_hint=result.kernel_version,
    )
    if modules_va is None:
        result.metadata[MODULES_SYMBOL_KEY] = {"refused": reason}
        return
    link_frame_va = arch.deshift_va(modules_va, kaslr_shift)
    _adopt_gap_symbols(symbols, {"modules": link_frame_va}, MODULE_LIST_PROVENANCE)
    result.metadata[MODULES_SYMBOL_KEY] = {
        "address": link_frame_va,
        "provenance": MODULE_LIST_PROVENANCE,
    }


def _carve_kcrctab_over_deltas(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int] | None,
    deltas: Sequence[int],
) -> tuple[KcrctabFacts | None, str | None]:
    """`carve_kcrctab` under each candidate delta in turn; the first accepted wins.

    A run with no delta at all still carves once, with None, so the
    ``adjacent`` bounds source and the no-delta refusals stay reachable.
    """
    facts, reason = None, None
    candidates: list[int | None] = list(deltas) or [None]
    for delta in candidates:
        facts, reason = carve_kcrctab(
            dump,
            arch,
            ksymtab=result.ksymtab,
            symbols=symbols,
            va_pa_delta=delta,
            version_hint=result.kernel_version or None,
        )
        if facts is not None:
            break
    return facts, reason


def _attempt_modules_after_ksymtab(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kaslr_shift: int,
) -> None:
    """The no-BTF leg's ``modules`` follow-up to the ``__ksymtab`` rung.

    Runs the sweep (`_attempt_modules_symbol`) only when `_ksymtab_va_pa_delta` answers, the
    carve being the only delta source this early. A table that already names ``modules``
    skips it unless ``--force-recovery ksymtab`` is given. Named so the leg and its tests run
    the same statements; the BTF leg never calls it.
    """
    if "modules" in symbols and not config.forces("ksymtab"):
        result.metadata[MODULES_SYMBOL_KEY] = {"skipped": MODULES_SKIPPED_ALREADY_NAMED_WARNING}
        _warn_and_log(result, MODULES_SKIPPED_ALREADY_NAMED_WARNING)
        return
    delta = _ksymtab_va_pa_delta(result)
    if delta is not None:
        _attempt_modules_symbol(result, dump, arch, config, symbols, delta, kaslr_shift)


def _merge_ksymtab(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kaslr_shift: int,
    *,
    classes: dict[str, AddressClass] | None,
    percpu: BTFDataSec | None = None,
    require_suppliable: bool = False,
) -> None:
    """Carve ``__ksymtab`` exports and gap-fill *symbols*, leaving kallsyms' answers untouched.

    Called from both legs; the export table survives a fully stripped kernel, since
    `EXPORT_SYMBOL` depends on ``CONFIG_MODULES`` and not ``CONFIG_KALLSYMS``. Cost-gated on
    `unsatisfied_required_symbols`; *require_suppliable*, passed by the time-budgeted BTF leg,
    also requires a missing name in `KSYMTAB_SUPPLIABLE`. Verification and
    ``--force-recovery ksymtab`` lift both gates (`kernel_tables._ksymtab_gate_open`).

    The image delta is the note's or i386's build-time one, vetted by
    `kernel_tables._vetted_carve_image_delta` and left on `result.ksymtab`. Without one the
    PREL32 layouts locate the table but name nothing; ``abs64`` (< 4.19) derives its own.
    *classes* stamps each per-CPU export `AddressClass.PERCPU_OFFSET`, without which the
    layout check would drop it as a misplaced kernel-image address; None classes them in a
    scratch map and keeps them as offsets. *percpu*, the BTF ``.data..percpu`` DATASEC,
    bounds and corroborates those exports so they are named rather than only counted.
    """
    if not _ksymtab_gate_open(result, arch, config, symbols, require_suppliable=require_suppliable):
        return
    facts = _carve_ksymtab_facts(result, dump, arch, config, symbols, kaslr_shift, percpu)
    if facts is None:
        return
    link_frame = _take_ksymtab_facts(result, arch, symbols, kaslr_shift, facts)
    if config.verify_data_symbol_recovery:
        _record_ksymtab_verification(result, arch, symbols, classes, facts, link_frame)
    _adopt_ksymtab_symbols(result, symbols, classes, facts, link_frame)


def _carve_ksymtab_facts(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    percpu: BTFDataSec | None,
) -> KsymtabFacts | None:
    """Run the ``__ksymtab`` carve, timed; its facts, or None once refused.

    The image delta is vetted against *symbols* first
    (`kernel_tables._vetted_carve_image_delta`), on both branches.
    """
    image_delta = _vetted_carve_image_delta(result, dump, arch, symbols, kaslr_shift)
    inputs = _ksymtab_carve_inputs(result, kaslr_shift, percpu, image_delta=image_delta)
    t0 = time.monotonic()
    try:
        facts, reason = carve_ksymtab(dump, arch, config, **inputs)
    except PakunodaError as exc:
        _warn_and_log(result, f"__ksymtab carve failed: {exc}", level=logging.WARNING)
        return None
    finally:
        result.timings["ksymtab"] = time.monotonic() - t0
    if facts is None:
        _reject_tier(result, "ksymtab", f"__ksymtab rejected: {reason}")
    return facts


def _merge_tracepoints(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kaslr_shift: int,
) -> None:
    """Carve ``__tracepoints_ptrs`` anchors and gap-fill *symbols*, on the no-BTF leg only.

    Runs after `_merge_ksymtab`, so gaps that carve filled count as satisfied. Skips,
    recording why via `_skip_tier`, when no table bound is demanded
    (`kernel_tables._tracepoints_gate_open`), then when `result.ksymtab` holds no delta
    (`_ksymtab_va_pa_delta`): without one the carve could locate the table but name nothing,
    while still paying the sweep.
    """
    if not _tracepoints_gate_open(result, arch, config, symbols):
        _skip_tier(result, "tracepoints", TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING)
        return
    delta = _ksymtab_va_pa_delta(result)
    if delta is None:
        _skip_tier(result, "tracepoints", TRACEPOINTS_SKIPPED_NO_DELTA_WARNING)
        return
    carved = _carve_tracepoints(result, dump, arch, config, delta)
    if carved is not None:
        _adopt_tracepoint_facts(result, arch, symbols, kaslr_shift, *carved)


def _carve_tracepoints(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    delta: int,
) -> tuple[TracepointFacts, str | None] | None:
    """Run the ``__tracepoints_ptrs`` carve, timed; facts and reason, or None."""
    t0 = time.monotonic()
    try:
        facts, reason = carve_tracepoint_anchors(
            dump,
            arch,
            config,
            va_pa_delta=delta,
            va_bits=inferred_va_bits(result.metadata),
            version_hint=result.kernel_version or None,
        )
    except PakunodaError as exc:
        _warn_and_log(result, f"__tracepoints_ptrs carve failed: {exc}", level=logging.WARNING)
        return None
    finally:
        result.timings["tracepoints"] = time.monotonic() - t0
    if facts is None:
        _reject_tier(result, "tracepoints", f"__tracepoints_ptrs rejected: {reason}")
        return None
    return facts, reason


def _carve_bug_table(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
) -> None:
    """Carve the ``__bug_table`` build fingerprint on the donor path.

    The fingerprint is the ``(source_file, line)`` set every ``BUG()``/``WARN()`` site embeds,
    a build identity sharper than the banner. It records facts and never merges into
    *symbols*. Skipped while `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` is False.

    The ksymtab rung's delta is an input, not a gate: only the absolute layout needs one, and
    the common ``rel_verbose`` fingerprint is delta-free. Records `result.bug_table` and
    `BUG_TABLE_KEY` both for a buildable fingerprint and for a non-verbose table, whose
    fingerprint is empty.
    """
    t0 = time.monotonic()
    if not _BUG_TABLE_FINGERPRINT_HAS_CONSUMER:
        result.timings["bug_table"] = time.monotonic() - t0
        pipeline_logger.info("%s", _BUG_TABLE_NO_CONSUMER_SKIP)
        return
    delta = _ksymtab_va_pa_delta(result)
    try:
        facts, reason = carve_bug_table(
            dump,
            arch,
            config,
            va_pa_delta=delta,
            va_bits=inferred_va_bits(result.metadata),
            version_hint=result.kernel_version or None,
        )
    except PakunodaError as exc:
        _warn_and_log(result, f"__bug_table carve failed: {exc}", level=logging.WARNING)
        return
    finally:
        result.timings["bug_table"] = time.monotonic() - t0
    _record_bug_table_outcome(result, facts, reason)


def _carve_kcrctab(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
) -> None:
    """Carve the ``__kcrctab`` modversions CRCs on the no-BTF leg; records facts only.

    Pairs each CRC with its export by the linker's ``SORT`` order, named by `result.ksymtab`
    (hence right after `_merge_ksymtab`) or by kallsyms' ``__ksymtab_<name>`` symbols. The
    record (`result.kcrctab`, `KCRCTAB_KEY`) feeds the CRC-certified donor rung. *symbols* is
    in the link frame and is re-shifted to runtime for comparison with the dump's bytes; each
    delta from `_image_delta_candidates` is tried in turn and vouched for against the bytes
    before use. The read is bounded, so there is no cost gate.
    """
    t0 = time.monotonic()
    try:
        facts, reason = _carve_kcrctab_over_deltas(
            result,
            dump,
            arch,
            _runtime_frame_bounds(arch, symbols, kaslr_shift),
            _image_delta_candidates(result, arch, symbols, kaslr_shift),
        )
    except PakunodaError as exc:
        _warn_and_log(result, f"__kcrctab carve failed: {exc}", level=logging.WARNING)
        return
    finally:
        result.timings["kcrctab"] = time.monotonic() - t0
    _record_kcrctab_outcome(result, facts, reason)


# ------------------------------------------------------------------
# Ladder C: profile-free hardware-anchor KASLR
# ------------------------------------------------------------------


def _carve_hardware_anchor(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
) -> None:
    """Carve the kernel-text anchor from a CPU-mandated table, and record it.

    Callers guard on `hardware_anchor_settled`, so the whole-dump sweep runs at most once per
    run. Records the `AnchorResult` on `result.hardware_anchor` and its numeric facts under
    `HARDWARE_ANCHOR_KEY`, or leaves both unset when nothing validates as the architecture's
    table: abstention is the package rule when memory does not prove the answer.
    """
    t0 = time.monotonic()
    result.hardware_anchor_swept = True
    anchor = carve_hardware_anchors(dump, arch)
    result.timings["hardware_anchor"] = time.monotonic() - t0
    _record_hardware_anchor(result, arch, anchor)


def _maybe_carve_hardware_anchor(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    symbols: dict[str, int],
    kaslr_shift: int,
    clock: _RunClock,
    *,
    forced: bool = False,
) -> None:
    """Carve the hardware anchor when, and only when, it can pay for itself.

    `carve_hardware_anchors` sweeps every aligned frame of the dump, the most expensive thing
    a run can do, so it runs at most once (`hardware_anchor_settled`) and only when the cost
    gates in `_hardware_anchor_pays` open. Both legs call this: a ``CONFIG_DEBUG_INFO_BTF=y``
    kernel with ``CONFIG_KALLSYMS=n`` has no other text anchor. *forced*
    (``--force-recovery hardware``) skips the gates, so the synthesis compares the
    ``idt_descr`` route with the carve.
    """
    if result.hardware_anchor_settled:
        return
    if not (forced or _hardware_anchor_pays(result, arch, symbols, kaslr_shift)):
        return
    clock.begin("hardware_anchor")
    _carve_hardware_anchor(dump, arch, result)


def _hardware_anchor_pays(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: dict[str, int],
    kaslr_shift: int,
) -> bool:
    """Whether the hardware-anchor carve can pay for itself on this run.

    Only while a required symbol is unsatisfied (else there is nothing to position), and
    only while no slide is established (kallsyms and vmcoreinfo outrank the anchor's upper
    bound) unless a `HARDWARE_ANCHOR_SYMBOLS` table such as ``idt_table`` is still missing
    with no kallsyms text symbol to bound `synthesize_init_task_va`
    (`kernel_tables._table_needs_sweep`).
    """
    unsatisfied = _unsatisfied_required(result, arch, symbols)
    if not unsatisfied:
        return False
    needs_slide = _established_kaslr_slide(kaslr_shift, result.vmcoreinfo) is None
    return needs_slide or _table_needs_sweep(symbols, unsatisfied)


def _on_demand_table_carver(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    *,
    seek_tables: bool,
) -> Callable[[], AnchorResult | None] | None:
    """A deferred hardware-anchor carve for the synthesis, or None.

    Offered only when *seek_tables* (`_seeks_hardware_tables`) and the run
    has not swept yet: a held anchor is compared rather than re-carved, and
    a sweep that already found nothing would only find nothing again.
    """
    if result.hardware_anchor_settled or not seek_tables:
        return None

    def carve() -> AnchorResult | None:
        _carve_hardware_anchor(dump, arch, result)
        return result.hardware_anchor

    return carve
