"""Vmcoreinfo and kernel-config facts: the layout cross-check and contract config.

The cross-check of the emitted types against the running kernel's own
vmcoreinfo layout lines, and the gate and unanimity rule that decide whether
a recovered ``CONFIG_`` reading may settle a plugin contract. Also the note
stage itself: the memoised scan (`_scan_vmcoreinfo`), the early read of the
note's slide for a link-frame kallsyms decode (`_early_note_slide`,
`_LinkFrameNoteProbe`) and the merge (`_merge_vmcoreinfo`). The config sweep
is `emit._recover_contract_config`.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.symbol_invariants import find_base_disagreements
from pakunoda.core.vmcoreinfo import running_kernel_note, select_vmcoreinfo
from pakunoda.core.vmcoreinfo_layout import check_vmcoreinfo_layout
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS
from pakunoda.errors import PakunodaError, ScanTimeoutError
from pakunoda.pipeline_stages.discovery import (
    _adopt_running_kernel_banner,
    _arch_for_adopted_banner,
    _best_banner_for_release,
    _current_banner,
)
from pakunoda.pipeline_stages.kaslr import _note_slide_is_corroborated
from pakunoda.pipeline_stages.keys import (
    LINK_FRAME_NOTE_DECLINED_KEY,
    VMCOREINFO_ADOPTED_KEY,
    VMCOREINFO_LAYOUT_KEY,
    VMCOREINFO_PROVENANCE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
)
from pakunoda.pipeline_stages.provenance import _publish_paging_levels
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _unaliased_symbols,
    _warn_and_log,
)
from pakunoda.profile_selector import banner_scans, settled_banner_phys
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.core.vmcoreinfo_layout import LayoutAgreement
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult


def _contract_config_would_settle(isf: Mapping[str, Any]) -> bool:
    """Whether any contract's verdict actually turns on a recovered ``CONFIG_``.

    The gate in front of a whole-image sweep, so a healthy profile never pays for one. True
    only when some contract is missing every symbol its option compiles in, the all-or-nothing
    rule `generators.isf_validator._ContractCheck._check_config_gate` applies later.
    """
    symbols = isf.get("symbols") or {}
    return any(contract.unbuilt_subject(symbols) for contract in PLUGIN_CONTRACTS.values())


def _agreed_contract_config(
    hits: Sequence[ScanResult], kernel_version: str | None
) -> dict[str, str] | None:
    """The build options every credible config blob agrees on, or None.

    A blob whose preamble names a release other than the running kernel's is dropped first: a
    ``/boot/config-*`` left from a previous kernel is self-consistent and only its preamble
    betrays it (a blob with no preamble is kept). The survivors must then agree unanimously,
    because ranking two credible configs would invent an oracle; declining costs an earned
    NOT_APPLICABLE, while picking wrongly would excuse a real defect.
    """
    readings = set()
    for hit in hits:
        if _names_another_kernel(hit, kernel_version):
            continue
        options = hit.metadata.get("contract_config")
        if isinstance(options, dict):
            readings.add(tuple(sorted(options.items())))
    if len(readings) != 1:
        if readings:
            pipeline_logger.info("contract config declined: %d distinct readings", len(readings))
        return None
    return dict(readings.pop())


def _names_another_kernel(hit: ScanResult, kernel_version: str | None) -> bool:
    """Whether *hit*'s preamble names a release the running kernel is not.

    Logged when it does; a blob with no preamble names nothing.
    """
    named = hit.metadata.get("config_kernel_version")
    if (
        isinstance(named, str)
        and kernel_version is not None
        and not kernel_version.startswith(named)
    ):
        pipeline_logger.info(
            "contract config ignored: blob names kernel %s, this is %s",
            named,
            kernel_version,
        )
        return True
    return False


def _report_vmcoreinfo_layout(result: PipelineResult, isf: dict[str, Any]) -> None:
    """Cross-check the emitted types against the accepted note's layout lines.

    Called from `_record_validation`, the one funnel every emitting leg passes through and the
    one place holding both operands. Skipped for a profile whose types were synthesized from
    the note (`VMCOREINFO_TYPES_PROVENANCE_KEY`): it agrees with the note by construction, and
    a perfect score from comparing a document to its own source is worse than no metric. That
    leg does not set `result.vmcoreinfo` either, so the guard is defence in depth.
    """
    facts = result.vmcoreinfo
    if facts is None:
        return
    if VMCOREINFO_TYPES_PROVENANCE_KEY in result.metadata:
        return
    user_types = isf.get("user_types")
    if not isinstance(user_types, dict):
        return
    agreement = check_vmcoreinfo_layout(facts, user_types)
    block = agreement.as_metadata()
    result.metadata[VMCOREINFO_LAYOUT_KEY] = block
    if not agreement.is_violated:
        return
    _warn_layout_contradictions(result, agreement, block)


def _warn_layout_contradictions(
    result: PipelineResult, agreement: LayoutAgreement, block: dict[str, Any]
) -> None:
    """One warning per listed contradiction, then the overflow and systemic ones.

    The block's list is already rendered and already capped, so the
    warnings are the same strings by construction rather than by two
    call sites agreeing to slice at the same number.
    """
    reported = block["contradictions"]
    for contradiction in reported:
        result.warnings.append(f"Vmcoreinfo layout: {contradiction}")
    hidden = agreement.contradicted - len(reported)
    if hidden > 0:
        result.warnings.append(
            f"Vmcoreinfo layout: {hidden} further contradictions not "
            f"listed; see metadata.{VMCOREINFO_LAYOUT_KEY}"
        )
    if agreement.systemic:
        result.warnings.append(
            f"Vmcoreinfo layout: {agreement.contradicted} of "
            f"{agreement.checked} layout facts the running kernel "
            f"published are contradicted by the emitted types -- the type "
            f"source may describe a different kernel"
        )


def _warn_vmcoreinfo_rejections(result: PipelineResult, rejections: Sequence[str]) -> None:
    """Surface every reason a vmcoreinfo note was rejected.

    Surfaced rather than logged away: a note that is plainly present in
    the dump and still unused is the kind of thing a reader will ask
    about, and the reason is always specific enough to state.
    """
    for rejection in rejections:
        _warn_and_log(result, f"Vmcoreinfo rejected: {rejection}")


def _absorb_vmcoreinfo_facts(
    result: PipelineResult,
    symbols: dict[str, int],
    aliases: Mapping[str, str],
    facts: VMCoreinfoFacts,
) -> None:
    """Record an accepted note on *result* and gap-fill *symbols* from it."""
    result.vmcoreinfo = facts
    _publish_paging_levels(result)
    _warn_alias_disagreements(result, symbols, aliases, facts)
    if not facts.cross_validated:
        result.warnings.append(
            "Vmcoreinfo accepted on its OSRELEASE alone: it shares no "
            "symbol with kallsyms, so its KASLR frame is unconfirmed."
        )
    adopted = _adopt_gap_symbols(symbols, facts.symbols, VMCOREINFO_PROVENANCE)
    # Recorded even when adopted is empty: see VMCOREINFO_ADOPTED_KEY.
    result.metadata[VMCOREINFO_ADOPTED_KEY] = {
        "provenance": VMCOREINFO_PROVENANCE,
        "symbols": sorted(adopted),
    }


def _warn_alias_disagreements(
    result: PipelineResult,
    symbols: Mapping[str, int],
    aliases: Mapping[str, str],
    facts: VMCoreinfoFacts,
) -> None:
    """Warn where an aliased value disagrees with the accepted note's.

    This is the check `_merge_vmcoreinfo` withholds aliases from, made where it is non-fatal:
    it names one symbol instead of discarding every layout fact the note carries. The alias
    values are primary because the profile keeps them; the source names the alias spelling
    (`init_top_pgt` from 4.13, `init_level4_pgt` before it).
    """
    alias_values = {t: symbols[t] for t in aliases if t in symbols}
    published = {t: a for t, a in facts.symbols.items() if t in aliases}
    for anomaly in find_base_disagreements(
        alias_values,
        published,
        primary_source=f"the {', '.join(sorted(set(aliases.values())))} alias",
        secondary_source="vmcoreinfo",
    ):
        _warn_and_log(result, f"Symbol alias disagreement: {anomaly}", level=logging.WARNING)


def _record_vmcoreinfo_scan_failure(result: PipelineResult, exc: Exception) -> None:
    """Memoise a failed vmcoreinfo sweep and warn about it once."""
    result.vmcoreinfo_scan_failed = True
    _warn_and_log(result, f"Vmcoreinfo scan failed: {exc}", level=logging.WARNING)


def _vmcoreinfo_types_provenance(facts: VMCoreinfoFacts, validation: str) -> dict[str, Any]:
    """The `VMCOREINFO_TYPES_PROVENANCE_KEY` record for a note-built profile.

    ``validation`` distinguishes the two acceptance paths: the fast path
    (``cross_validated``) confirmed the note's KASLR frame against kallsyms,
    where `vmcoreinfo_leg._try_vmcoreinfo_types_blind` (``blind_probe``) instead
    reads init_task out of the dump. See that method.
    """
    return {
        "provenance": VMCOREINFO_PROVENANCE,
        "validation": validation,
        "task_struct_size": facts.struct_size("task_struct"),
        "members": sorted(facts.struct_offsets.get("task_struct", {}).keys()),
    }


def _blind_note_usable(result: PipelineResult, facts: VMCoreinfoFacts) -> bool:
    """Steps 1-2 of the kallsyms-free leg: may a blind note be tried at all?

    The banner is required (Vol3 auto-selects on its OSRELEASE), and so is the note's
    ``SYMBOL(init_task)``: the ISF needs init_task's un-shifted link VA, which
    `select_vmcoreinfo` has already de-shifted. Both are checked before the expensive scan
    that follows, which could never make a note without them acceptable.
    """
    banner_phys = settled_banner_phys(result)
    if not result.kernel_version or banner_phys is None:
        return False
    # TODO: derive init_task's VA from its physical address and the image delta.
    return facts.symbols.get("init_task") is not None


def _link_frame_slide(
    arch: ArchDefinition,
    note: VMCoreinfoFacts | None,
    kallsyms_metadata: Mapping[str, Any],
    result: PipelineResult,
) -> int | None:
    """The slide a link-frame kallsyms decode may adopt from the note, or None.

    A self-relative kallsyms container is decoded against the link text base, so its table is
    already in the link frame and the de-shift measures a slide of zero; the note's
    ``KERNELOFFSET`` is the dump's only statement of the real slide. The gates are
    `_note_slide_is_corroborated`'s, shared with `kaslr._publish_kaslr_slide` so the two cannot
    drift; this caller holds the kallsyms metadata, so all three gates run. Corroboration is
    required: an unconfirmed note published as a measured slide would replace an honest
    `LINK_FRAME_WARNING` with a possibly wrong number. A refusal is recorded under
    `LINK_FRAME_NOTE_DECLINED_KEY`, because the reporting rung cannot reconstruct this metadata.
    """
    if note is None:
        return None
    if not note.kernel_offset:
        # A stated zero is a KASLR-disabled kernel: the link frame *is* the
        # runtime frame, there is no slide to adopt, and `LINK_FRAME_WARNING`
        # is then the honest report rather than a gap to be filled. Not a
        # refusal of a stated slide, so nothing is recorded: there is no slide.
        return None
    if not _note_slide_is_corroborated(arch, note, kallsyms_metadata, result, warn=True):
        result.metadata[LINK_FRAME_NOTE_DECLINED_KEY] = True
        return None
    return note.kernel_offset


def _scan_vmcoreinfo(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    deadline: Deadline | None = None,
) -> list[ScanResult] | None:
    """Run the vmcoreinfo scan and return its candidates, or None.

    The scan half of `_merge_vmcoreinfo`, so a caller that reads the note before the merge
    does not pay a second whole-dump sweep. Returns None when the scanner declines to run or
    the scan failed. Inert otherwise: it neither extends `result.scan_results` nor selects a
    note, leaving publishing and selection to the merge.

    A successful sweep is memoised on `result.vmcoreinfo_candidates`, so it runs, and
    ``result.timings["vmcoreinfo"]`` is written, once per run. A failed sweep is memoised too
    (`result.vmcoreinfo_scan_failed`) and warned about once. `ScanTimeoutError` is a
    `ScanError`, so it has its own arm and is re-raised rather than recorded as a failure.

    On a link-frame decode this sweep runs inside `profile_selector._scan_live_kallsyms`, so
    its cost is also inside that function's ``no_btf_live_kallsyms`` timing; the two keys do
    not sum to wall-clock there.
    """
    cached = result.vmcoreinfo_candidates
    if isinstance(cached, list):
        return cached
    if result.vmcoreinfo_scan_failed:
        return None
    t0 = time.monotonic()
    try:
        return _sweep_vmcoreinfo(result, dump, arch, config, deadline)
    except ScanTimeoutError:
        raise
    except PakunodaError as exc:
        _record_vmcoreinfo_scan_failure(result, exc)
        return None
    finally:
        result.timings["vmcoreinfo"] = time.monotonic() - t0


def _sweep_vmcoreinfo(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    deadline: Deadline | None,
) -> list[ScanResult] | None:
    """Run `VMCoreinfoScanner` once and memoise its candidates, or None."""
    scanner = VMCoreinfoScanner()
    if not scanner.can_run(dump, arch):
        return None
    candidates = scanner.scan(dump, arch, config, deadline)
    result.vmcoreinfo_candidates = candidates
    return candidates


def _settle_running_kernel(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    clock: _RunClock,
) -> ArchDefinition:
    """Let the running kernel's note pick between kernel images.

    A dump can hold more than one kernel image, such as the running one and a newer build
    staged for the next boot. `_discovery_wave` breaks that tie by rank and address, which
    knows nothing about which one runs, and `select_vmcoreinfo` would then reject the genuine
    note as describing a kernel that is not running, though only the running kernel writes it.

    So on a multi-release dump only, the vmcoreinfo sweep is pulled forward (memoised, so the
    merge reuses it) and a note naming exactly one of the banner releases re-selects that
    release's banner and is recorded as `result.running_kernel`. Otherwise every choice stands.

    Returns the architecture the run binds from here on: *arch*, unless it was read off the
    banner just set aside and the adopted banner reads differently
    (`_arch_for_adopted_banner`).
    """
    banners = banner_scans(result)
    releases = {str(sr.metadata.get("kernel_version", "")) for sr in banners}
    releases.discard("")
    if len(releases) < 2:
        return arch
    clock.begin("vmcoreinfo")
    candidates = _scan_vmcoreinfo(result, dump, arch, config, clock)
    note = running_kernel_note(candidates or [], arch=arch, releases=releases)
    if note is None:
        return arch
    result.running_kernel = note
    chosen = _best_banner_for_release(banners, note.osrelease)
    if chosen is None or chosen.offset == result.banner_phys:
        return arch
    set_aside = _current_banner(result, banners)
    _adopt_running_kernel_banner(result, note, chosen)
    return _arch_for_adopted_banner(result, arch, config, set_aside, chosen)


def _settle_kallsyms_directing_note(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    clock: _RunClock,
) -> None:
    """Settle the note the kallsyms scanner may decode its table from.

    `result.running_kernel` when `_settle_running_kernel` found one; otherwise the note naming
    the single release the banner reports. The vmcoreinfo sweep this needs is the one both
    legs run after kallsyms anyway, memoised by `_scan_vmcoreinfo`, so it costs nothing extra.
    """
    if result.running_kernel is not None:
        result.kallsyms_directing_note = result.running_kernel
        return
    if not result.kernel_version:
        return
    clock.begin("vmcoreinfo")
    candidates = _scan_vmcoreinfo(result, dump, arch, config, clock)
    result.kallsyms_directing_note = running_kernel_note(
        candidates or [], arch=arch, releases={result.kernel_version}
    )


def _early_note_slide(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    clock: _RunClock,
    *,
    symbols: Mapping[str, int],
    kallsyms_metadata: Mapping[str, Any],
) -> tuple[list[ScanResult], int | None]:
    """Read the note early, only for the slide a link-frame kallsyms decode cannot measure.

    Returns the swept candidates, for the caller to hand to `_merge_vmcoreinfo` so the sweep
    is paid once, and the slide `_link_frame_slide` allows, or None. A self-relative container
    (the Linux 7.0 shape) decodes into the link frame, so the de-shift measures zero, and the
    note is merged only after the de-shift; hence this early read. Both legs use it, the
    no-BTF one through `_LinkFrameNoteProbe`. Reading early is safe because:

    (a) it only selects: nothing here sets `result.vmcoreinfo`, extends `result.scan_results`
        or surfaces a rejection, so no consumer can reach a note the merge has not published;
    (b) both selections see the same symbols (the de-shift is the identity on a link-frame
        table, and the BTF caller withholds aliases with `_unaliased_symbols`, the merge's own
        filter) and the same release (only `_revalidate_banner_proximity` replaces it, after
        the merge), so the note believed here is the note the merge accepts;
    (c) it is cost-neutral: the sweep still runs once per run, only earlier, and only on a
        link-frame decode.

    The rejections are discarded because the merge warns about them; keeping both would print
    each ``Vmcoreinfo rejected:`` line twice.
    """
    # A second boundary under the merge's stage name. `_RunClock.begin` is
    # stateless in the name, so a repeat costs one heartbeat line: the sweep
    # really happens here, and the merge is a second stage worth refusing
    # past a deadline.
    clock.begin("vmcoreinfo")
    # `or []` rather than None: a scan that failed has already warned once,
    # and handing None to the merge would make it sweep and warn again.
    candidates = _scan_vmcoreinfo(result, dump, arch, config, clock) or []
    note, _rejections = select_vmcoreinfo(
        candidates,
        arch=arch,
        kernel_release=result.kernel_version or "",
        kallsyms_symbols=symbols,
    )
    return candidates, _link_frame_slide(arch, note, kallsyms_metadata, result)


def _merge_vmcoreinfo(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    *,
    aliases: Mapping[str, str] = MappingProxyType({}),
    deadline: Deadline | None = None,
    candidates: Sequence[ScanResult] | None = None,
) -> None:
    """Find, validate and merge the kernel's own vmcoreinfo note.

    Mutates *symbols* in place, filling gaps only: kallsyms outranks the note wherever both
    speak, so the two halves of the profile cannot silently disagree. The accepted note is
    recorded on `result.vmcoreinfo` whether or not it adds a symbol, because its ``NUMBER()``
    constants (``VA_BITS``, ``PHYS_OFFSET``, LA57) may be the dump's only statement of the
    layout. For the same reason the merge is ungated: a symbol-completeness gate cannot see
    layout facts, and skipping the note starves the memory-content recoveries that need them.

    *candidates* is the output of a `_scan_vmcoreinfo` the caller already ran, so the note
    accepted here is the one that supplied the caller's slide and the sweep is paid once per
    run; None runs the scan here. Every caller that already swept must pass its list.

    *aliases* (`_apply_symbol_aliases`' report) are withheld from `select_vmcoreinfo`'s
    ``kallsyms_symbols``: that check presumes independent observations and rejects a note
    whose shared names imply more than one delta, and an alias restates another entry.
    `_warn_alias_disagreements` checks the aliases instead; cross-validation survives because
    a note shares many other symbols with kallsyms.
    """
    if candidates is None:
        candidates = _scan_vmcoreinfo(result, dump, arch, config, deadline)
        if candidates is None:
            return

    result.scan_results.extend(candidates)
    facts, rejections = select_vmcoreinfo(
        candidates,
        arch=arch,
        kernel_release=result.kernel_version or "",
        kallsyms_symbols=_unaliased_symbols(symbols, aliases),
    )
    _warn_vmcoreinfo_rejections(result, rejections)
    if facts is None:
        return
    _absorb_vmcoreinfo_facts(result, symbols, aliases, facts)


@dataclass
class _LinkFrameNoteProbe:
    """The slide a link-frame decode may adopt from the note, for the no-BTF leg.

    A callable adapter over `_early_note_slide`, which owns the step and its safety argument:
    `_scan_live_kallsyms` owns the de-shift on this leg, so the note has to be read from
    inside it. `profile_selector` calls it only when the winning scan reports `FRAME_LINK`.
    Like the BTF leg's step it selects but does not publish; `_no_btf_vmcoreinfo` merges later.

    *candidates* holds the scan's candidates for that merge (see `_merge_vmcoreinfo`). None
    means no scan has run yet, unlike an empty list, and the leg's vmcoreinfo step scans only
    on None. Mutable because it replaces a ``nonlocal`` store in a closure.
    """

    result: PipelineResult
    dump: MemoryDump
    arch: ArchDefinition | None
    config: PakunodaConfig
    clock: _RunClock
    candidates: list[ScanResult] | None = None

    def __call__(
        self,
        live_symbols: Mapping[str, int],
        kallsyms_metadata: Mapping[str, Any],
    ) -> int | None:
        """Read the note's slide for *live_symbols*, keeping the candidates it read.

        No aliases to withhold: this leg applies `_apply_symbol_aliases` nowhere before the
        de-shift, so every name in the table is an independent observation.
        """
        if self.arch is None:
            return None
        (
            self.candidates,
            slide,
        ) = _early_note_slide(
            self.result,
            self.dump,
            self.arch,
            self.config,
            self.clock,
            symbols=live_symbols,
            kallsyms_metadata=kallsyms_metadata,
        )
        return slide
