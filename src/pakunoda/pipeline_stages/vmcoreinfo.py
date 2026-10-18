"""Vmcoreinfo and kernel-config facts: the layout cross-check and contract config.

The cross-check of the emitted types against the running kernel's own
vmcoreinfo layout lines, and the gate and unanimity rule that decide whether
a recovered ``CONFIG_`` reading may settle a plugin contract. Moved out of
`pakunoda.pipeline`, which re-exports every name; the note scan and the
config sweep themselves stay there because the tests patch them on that
module.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.core.symbol_invariants import find_base_disagreements
from pakunoda.core.vmcoreinfo_layout import check_vmcoreinfo_layout
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import (
    VMCOREINFO_ADOPTED_KEY,
    VMCOREINFO_LAYOUT_KEY,
    VMCOREINFO_PROVENANCE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
)
from pakunoda.pipeline_stages.provenance import _publish_paging_levels
from pakunoda.pipeline_stages.symbol_table import _adopt_gap_symbols, _warn_and_log
from pakunoda.profile_selector import settled_banner_phys

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.core.vmcoreinfo_layout import LayoutAgreement
    from pakunoda.pipeline_stages.result import PipelineResult


def _contract_config_would_settle(isf: Mapping[str, Any]) -> bool:
    """Whether any contract's verdict actually turns on a recovered ``CONFIG_``.

    The gate in front of a whole-image sweep, so a healthy profile never pays
    for one. True only when some contract is missing *every* symbol its option
    compiles in -- the same all-or-nothing rule
    `generators.isf_validator._ContractCheck._check_config_gate` applies, asked
    one layer earlier so the sweep is not bought to answer a question that
    would be refused anyway.
    """
    symbols = isf.get("symbols") or {}
    return any(
        contract.unbuilt_subject(symbols) for contract in PLUGIN_CONTRACTS.values()
    )


def _agreed_contract_config(
    hits: Sequence[ScanResult], kernel_version: str | None
) -> dict[str, str] | None:
    """The build options every credible config blob agrees on, or None.

    Two filters, in the order that makes the second cheap.

    First attribution, the one a counting argument cannot reach: an image holds
    every config its page cache happens to hold, and a ``/boot/config-*`` left
    over from the previously installed kernel is *perfectly self-consistent*.
    Only its preamble betrays it, so a blob naming a release the running kernel
    does not is dropped -- the same defence `claim_from_kernel_config` mounts
    for the architecture rung. A blob with no preamble is kept: silence is not
    a contradiction.

    Then unanimity. What survives must agree, because ranking two credible
    configs would be inventing an oracle, which `_escalation_claims` refuses at
    length for the same reason. Declining costs a NOT_APPLICABLE that would
    have been earned; picking wrongly would excuse a real defect.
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
            LOGGER.info("contract config declined: %d distinct readings", len(readings))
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
        LOGGER.info(
            "contract config ignored: blob names kernel %s, this is %s",
            named,
            kernel_version,
        )
        return True
    return False


def _report_vmcoreinfo_layout(
    result: PipelineResult, isf: dict[str, Any]
) -> None:
    """Cross-check the emitted types against the accepted note's layout lines.

    Sited in `_record_validation` because that is the one funnel every
    emitting leg passes through, and because it is the only place already
    holding both operands -- so this costs no signature change anywhere.

    A profile whose types were synthesized *from* the note agrees with
    the note by construction, and a metric reporting perfect agreement
    because it compared a document to its own source is worse than no
    metric. Inert today -- that leg obtains its facts locally and never
    assigns `result.vmcoreinfo` -- which is exactly why the guard on
    `VMCOREINFO_TYPES_PROVENANCE_KEY` has to be written down before
    someone makes it reachable.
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
    """Compare the aliased values against the accepted note's, loudly.

    The check the withholding in `_merge_vmcoreinfo` gave up, restored where
    it costs nothing. The note is already accepted, so a disagreement here is
    loud but non-fatal: it names one symbol instead of discarding every
    layout fact the note carries, which is the tier collapse the
    withholding exists to avoid.

    `find_base_disagreements` rather than a hand-rolled loop: this is
    structurally the same question the kallsyms-vs-pointer-following
    check asks, down to the skip-if-absent, skip-if-equal and
    `secondary - primary` sign convention. The alias values are the
    primary because they are what the emitted profile keeps.

    The primary source names the source spelling the value came from, which
    is the one thing the symbol name itself cannot say (`init_top_pgt` from
    4.13, `init_level4_pgt` before it).
    """
    alias_values = {t: symbols[t] for t in aliases if t in symbols}
    published = {t: a for t, a in facts.symbols.items() if t in aliases}
    for anomaly in find_base_disagreements(
        alias_values,
        published,
        primary_source=f"the {', '.join(sorted(set(aliases.values())))} alias",
        secondary_source="vmcoreinfo",
    ):
        result.warnings.append(f"Symbol alias disagreement: {anomaly}")
        LOGGER.warning("Symbol alias disagreement: %s", anomaly)


def _record_vmcoreinfo_scan_failure(result: PipelineResult, exc: Exception) -> None:
    """Memoise a failed vmcoreinfo sweep and warn about it once."""
    result.vmcoreinfo_scan_failed = True
    result.warnings.append(f"Vmcoreinfo scan failed: {exc}")
    LOGGER.warning("Vmcoreinfo scan failed: %s", exc)


def _vmcoreinfo_types_provenance(facts: VMCoreinfoFacts, validation: str) -> dict[str, Any]:
    """The `VMCOREINFO_TYPES_PROVENANCE_KEY` record for a note-built profile.

    ``validation`` distinguishes the two acceptance paths: the fast path
    (``cross_validated``) confirmed the note's KASLR frame against kallsyms,
    where `Pipeline._try_vmcoreinfo_types_blind` (``blind_probe``) instead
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

    1. The banner is required: for the OSRELEASE match Vol3 auto-selects on,
       and as a sanity input. Without it, decline.

    2. init_task's link-frame VA for the ISF must exist before the work
       begins. Vol3 re-derives KASLR itself, so it must be the un-shifted
       link VA -- which the note carries as SYMBOL(init_task), already
       de-shifted by select_vmcoreinfo. Checked ahead of the expensive scan
       that follows, because a note without it can never be accepted no
       matter what the scan finds.
    """
    banner_phys = settled_banner_phys(result)
    if not result.kernel_version or banner_phys is None:
        return False
    # TODO Tier 1b+: derive init_task VA from phys + image delta.
    return facts.symbols.get("init_task") is not None
