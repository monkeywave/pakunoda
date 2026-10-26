"""Synthesis: the recovery demand gate, the init_task anchor and the data-symbol absorb.

The predicates deciding whether the init_task anchor and the
pointer-following synthesis run at all (`_symbols_absent_entirely`,
`_symbols_needing_recovery`, `_synthesizable_here`), the verification
hold-back (`_blind_to_completion_targets`), the ``--force-recovery`` ledger
recorders, and the bookkeeping on either side of the two synthesis calls --
the anchor record, the pre-merge oracle published by reference before the
synthesis runs, and the absorb of what it returned. Moved out of
`pakunoda.pipeline`, which re-exports every name and keeps both synthesis
calls (`synthesize_init_task_va`, `synthesize_data_symbols`), because the
tests patch them on that module.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.core.constants import names_outside_release_window
from pakunoda.core.symbol_invariants import find_base_disagreements, isf_symbol_addresses
from pakunoda.forced_recovery import FORCED_RECOVERY_CROSSCHECK_KEY, disagreement_warnings
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import (
    COMPLETION_BLINDED_NAMES_KEY,
    FORCED_HARDWARE_CARVE_EMPTY,
    FORCED_HARDWARE_TABLE_UNNAMED,
    INIT_TASK_ANCHOR_KEY,
    KALLSYMS_PRE_MERGE_KEY,
    POINTER_FOLLOWING_PROVENANCE,
    PRE_MERGE_TIER_SUPPLIED_KEY,
    SYMBOL_REFUSALS_KEY,
    SYNTHESIZED_SYMBOLS_KEY,
)
from pakunoda.pipeline_stages.state import Demand
from pakunoda.pipeline_stages.symbol_table import (
    _adopt_gap_symbols,
    _reject_tier,
    _tier_supplied_names,
)
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.symbol_synthesis import config_gate
from pakunoda.symbol_synthesis.symbol_sets import (
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    SYNTHESIZABLE_SYMBOLS,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Container, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.pipeline_stages.result import PipelineResult


def _hardware_anchor_text_base(result: PipelineResult, kaslr_shift: int) -> int | None:
    """The carved kernel-text base, brought into the de-shifted symbol frame.

    `AnchorResult.text_base` is a *runtime* virtual address: it comes from a
    gate descriptor the running kernel wrote, so it already carries the KASLR
    slide. Every symbol the pipeline hands downstream has had that slide taken
    back off. Consumers such as `init_task.synthesize_init_task_va` compare the
    two against each other, so the conversion has to happen once, here, where
    *kaslr_shift* is in scope -- not inside the consumer, which cannot tell a
    runtime-frame anchor from a link-frame one and would move the R25 bound by
    a whole slide if it guessed wrong.

    In the regime that motivates the anchor the subtraction is a no-op: no
    kallsyms means no de-shift means *kaslr_shift* is zero, and the anchor's
    frame and the symbol frame are the same runtime frame. It is written out
    anyway because "the two frames coincide" is a property of that regime, not
    an invariant of this function, and the day a caller passes a non-zero shift
    the silent version would be off by exactly the amount that matters.

    None when nothing was carved, or when the carve located text only
    physically (the aarch64 vector table's branches are PC-relative and reveal
    no absolute VA).
    """
    anchor = result.hardware_anchor
    if anchor is None or anchor.text_base is None:
        return None
    return anchor.text_base - kaslr_shift


def _synthesizable_here(
    arch: ArchDefinition | None,
    *,
    kernel_version: str | None = None,
    include_optional: bool = False,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """`SYNTHESIZABLE_SYMBOLS`, minus the names this kernel cannot have.

    Two exclusions, from two `ArchDefinition`/constants facts. The architecture
    one is described below. The release one is *kernel_version*'s: a name
    outside its `SYMBOL_RELEASE_RANGES` window -- the four ``*_seq_afinfo``
    names from 4.18 on -- is not something Volatility asks for there, so it
    must not hold the demand gate open on every modern dump. None (the
    default, and an unparseable release) excuses nothing, preserving the
    behaviour of every caller that does not pass it. The synthesis itself is
    not narrowed: whatever it recovers is still published.

    The same correction `unsatisfied_required_symbols` makes, applied to the
    recovery gate, and it became necessary the moment ``idt_table`` joined the
    synthesizable set: an ARM64 kernel has no IDT, so that name is absent from
    every ARM64 symbol table by construction. Without this subtraction
    `_symbols_absent_entirely` is *permanently* non-empty on ARM64, the demand
    gate can never close, and every ARM64 dump pays the full ``swapper/0``
    sweep and the pointer-following synthesis however complete its kallsyms is
    -- measured at 3.663 s on ``debian-12_6.1.0-28-arm64`` for the sweep alone.
    It also silenced a permanent user-facing warning: with the name in
    ``needed``, `data_symbols.py` reported ``idt_table`` as withheld on every
    ARM64 run, which is a statement about the architecture and not about the
    dump.

    ``arch`` may be None -- the caller has not always resolved one by this
    point -- and the default then excuses nothing. That over-reports demand,
    which costs a recovery that finds nothing, rather than under-reporting it,
    which would skip a recovery Volatility needed. The asymmetry is the same
    one `ArchDefinition.inapplicable_required_symbols` documents, and the safe
    direction is the same.

    *include_optional* adds `OPTIONAL_SYNTHESIZABLE_SYMBOLS` -- the
    ``*_seq_ops`` the synthesis derives without the demand gate waiting on
    them -- unnarrowed by either exclusion, for a caller asking "what can the
    synthesis produce" rather than "what holds the gate open".

    *btf_table*, when given, adds a third exclusion: a name whose BTF witness
    is absent (`config_gate.config_inapplicable_symbols` -- ``mod_tree``
    without `struct mod_tree_root` is a ``CONFIG_MODULES=n`` build). None, the
    default, excuses nothing, in the same safe direction as *arch*.
    """
    applicable = SYNTHESIZABLE_SYMBOLS - config_gate.config_inapplicable_symbols(btf_table)
    if arch is not None:
        applicable = applicable - arch.inapplicable_required_symbols
    applicable = applicable - names_outside_release_window(applicable, kernel_version)
    return applicable | OPTIONAL_SYNTHESIZABLE_SYMBOLS if include_optional else applicable


def _completion_alias_sources(
    targets: Collection[str],
    arch: ArchDefinition | None,
) -> frozenset[str]:
    """Alias source names that restate one of *targets* under another spelling.

    On x86_64 ``init_top_pgt``/``init_level4_pgt`` carry ``swapper_pg_dir``'s
    address, so hiding a target alone leaves its value one lookup away. Shared
    with the verification harness's oracle-read tripwire, so what the pipeline
    withholds and what the harness watches cannot drift apart.
    """
    if arch is None:
        return frozenset()
    return frozenset(
        source
        for target, sources in arch.required_symbol_aliases.items()
        if target in targets
        for source in sources
    )


def _completion_blinded_names(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
) -> frozenset[str]:
    """The names present in *symbols* that a verification run hides.

    Every synthesizable name -- the optional `*_seq_ops` included, which the
    synthesis also derives -- plus every alias source that restates one. Only
    names actually present are returned, so the stamped record says what was
    withheld rather than what could have been.
    """
    targets = _synthesizable_here(arch, include_optional=True)
    return (targets | _completion_alias_sources(targets, arch)) & symbols.keys()


def _blind_to_completion_targets(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
) -> tuple[dict[str, int], frozenset[str]]:
    """*symbols* without the completion targets, and the names withheld.

    The hold-back that makes ``verify_data_symbol_recovery`` a measurement.
    That mode keeps kallsyms' answers in the shared table as the oracle, but
    `synthesize_data_symbols` also reads its *symbols* argument --
    `_published_derivation` turns ``symbols.get(target)`` into a corroborating
    source for ``init_pid_ns``, ``init_user_ns`` and ``iomem_resource``. Handed
    the full table, the oracle votes on the answer it later scores.

    Only the argument is blinded: the shared table, the demand gate, the alias
    pass and the merge still see every name, so the measured control flow is
    the production one. Text symbols (``_etext``, ``sock_*``) are not targets
    and stay visible, as they do on a ``CONFIG_KALLSYMS_ALL=n`` kernel. The
    withheld set is returned beside the view so the stamp recording it is the
    set that was actually applied.
    """
    hidden = _completion_blinded_names(symbols, arch)
    view = {name: va for name, va in symbols.items() if name not in hidden}
    return view, hidden


def _symbols_needing_recovery(
    symbols: Mapping[str, int],
    aliased: Mapping[str, str],
    *,
    arch: ArchDefinition | None = None,
    kernel_version: str | None = None,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """Which `SYNTHESIZABLE_SYMBOLS` still want an independent derivation.

    Aliased names stay in the set. An alias is not a recovery: it restates a
    value kallsyms already holds under another name. Counting it as "already
    have" would suppress the only *independent* derivation of that value --
    `data_symbols.py` walking ``init_task.active_mm -> init_mm.pgd`` -- and
    with it the cross-check between the two. Keeping it is free, because
    `find_base_disagreements` compares every name present in both and warns on
    a mismatch, and the merge after it still lets the existing value win.

    Named rather than inlined because three tests and one metadata stamp all
    have to agree on the same predicate, and a set expression re-derived at
    four sites is one edit away from four different answers.

    *arch*, when given, drops the names it cannot have -- see
    `_synthesizable_here`. This is the *reporting* half of that correction: a
    name left in here is one `data_symbols.py` is allowed to warn about.
    """
    applicable = _synthesizable_here(arch, kernel_version=kernel_version, btf_table=btf_table)
    return applicable - (symbols.keys() - aliased.keys())


def _symbols_absent_entirely(
    symbols: Mapping[str, int],
    *,
    arch: ArchDefinition | None = None,
    kernel_version: str | None = None,
    btf_table: BTFTypeTable | None = None,
) -> frozenset[str]:
    """Which `SYNTHESIZABLE_SYMBOLS` the run holds no value for, under any name.

    The *demand* half of the recovery gate, and deliberately not
    `_symbols_needing_recovery`. The two answer different questions and the
    difference is the whole design of this gate:

    - `_symbols_needing_recovery` asks "which of these still want an
      independent derivation", and keeps aliased names because an alias
      restates a value rather than deriving it. It is the right input to the
      synthesis once the synthesis is running.
    - This asks "which of these does the run not have at all". An aliased name
      is *had*: `_apply_symbol_aliases` materialised x86_64's ``#define
      swapper_pg_dir init_top_pgt`` into *symbols* before this is asked, so the
      profile carries the value Volatility needs.

    Measured, because the naive choice is a serious regression rather than a
    style preference. Over the 19 BTF-branch images in
    ``experiments/ground_truth/harness_results.json`` (the corpus's 26 minus
    the four donor-path dumps, which return before this code, and the three
    that emit no profile):

    ==================================  =========  ================
    gate                                new fires  cost
    ==================================  =========  ================
    ``not init_task_known`` (old)       1 of 19    baseline
    ``not init_task_known or needed``   15 of 19   +14 dumps
    ``not init_task_known or absent``    1 of 19    none
    ==================================  =========  ================

    The naive middle row fires on all 14 x86_64 images for one reason:
    ``swapper_pg_dir`` is a preprocessor alias there and so is permanently in
    `_symbols_needing_recovery`'s answer. Each of those 14 would newly pay the
    full-dump ``swapper/0`` sweep in `synthesize_init_task_va` -- 3.663 s on
    ``debian-12_6.1.0-28-arm64`` -- plus the pointer-following synthesis, on a
    run whose headline figure is ~24 s.

    The bottom row costs nothing on today's corpus and still makes the claim
    true: every BTF-branch image either has `init_task` absent (``pixel7``,
    which already fired) or holds a value for all nine names. What changes is
    that the trigger is now *demand* rather than the accident that `init_task`
    and the other eight go missing together -- a dump whose kallsyms carries
    `init_task` but not `init_net` gets a recovery, where before it got none
    and the gate could not even see the question.

    *arch*, when given, drops the names it cannot have -- see
    `_synthesizable_here`, which also records what this gate costs on ARM64
    without it. This is the *demand* half of that correction, and the more
    expensive one: a name that can never be present keeps the gate open on
    every dump of that architecture.
    """
    applicable = _synthesizable_here(arch, kernel_version=kernel_version, btf_table=btf_table)
    return applicable - symbols.keys()


def _data_symbol_demand(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kernel_version: str | None,
    witness: BTFTypeTable | None,
) -> Demand:
    """What the data-symbol recovery is asked for, read off the table the earlier tiers left.

    Whether anything downstream actually wants a recovery, asked before the
    anchor is computed rather than after. The anchor is not wanted for its own
    sake: it exists to position the pointer-following synthesis, so the
    question that decides whether to pay for it is that synthesis's demand.

    Snapshotted before the init_task synthesis may write `init_task` into
    *symbols*, so it describes the table the earlier tiers left behind. See
    `_symbols_absent_entirely` for the measurement that chose this predicate
    over `_symbols_needing_recovery`, and for why the naive choice would fire
    on every x86_64 dump. Release-scoped too, so a name the running kernel
    never asks for (the `*_seq_afinfo` four on >= 4.18) cannot hold the gate
    open.

    `symbol_table_present` is whether the run holds a symbol table at all,
    distinct from whether it holds these nine. `synthesize_data_symbols`
    refuses the table fingerprints outright without one -- they need
    kallsyms' `_etext` bound and the `sock_*` addresses each signature member
    must contain -- and says so through `FINGERPRINTS_NO_SYMBOLS_WARNING`. That
    refusal could never reach an operator while the call site passed
    `symbols` unconditionally: a `CONFIG_KALLSYMS=n` kernel with BTF arrives
    here with an empty dict, and an empty dict is not None, so the
    fingerprints ran against nothing and reported a miss instead of an
    abstention. Read before the synthesis writes `init_task`, because after
    that write the dict is non-empty on exactly the dumps this is meant to
    catch.
    """
    init_task_known = "init_task" in symbols
    running_release = kernel_version or None
    return Demand(
        running_release=running_release,
        init_task_known=init_task_known,
        absent=_symbols_absent_entirely(
            symbols,
            arch=arch,
            kernel_version=running_release,
            btf_table=witness,
        ),
        symbol_table_present=bool(symbols),
    )


def _forces_synthesis(config: PakunodaConfig) -> bool:
    """Whether the init_task anchor and the synthesis run regardless of demand.

    ``hardware`` counts: its ``idt_descr`` route lives inside the synthesis.
    """
    return config.lifts_demand_gate("synthesis") or config.forces("hardware")


def _record_forced_anchor(
    result: PipelineResult,
    anchor: InitTaskResult | None,
    symbols: Container[str],
) -> None:
    """The init_task anchor is the synthesis tier's first answer."""
    if anchor is None:
        result.forced_recovery.record(
            "synthesis",
            {},
            {"init_task": "anchor synthesis failed"},
            present=symbols,
        )
    else:
        result.forced_recovery.record("synthesis", {"init_task": anchor.va}, present=symbols)


def _seeks_hardware_tables(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    config: PakunodaConfig,
) -> bool:
    """Whether the synthesis should look for the `HARDWARE_ANCHOR_SYMBOLS` tables.

    True when one is still unsatisfied, or when the ``hardware`` demand gate is
    lifted -- by ``verify_data_symbol_recovery`` (under verification the table
    names the unblinded kallsyms, and without the lift the matrix could never
    measure these routes on a kallsyms-ALL dump) or by ``--force-recovery``.
    Gates both the ``idt_descr`` window scan and the deferred page carve.
    """
    if config.lifts_demand_gate("hardware"):
        return True
    return bool(HARDWARE_ANCHOR_SYMBOLS & _unsatisfied_required(result, arch, symbols))


def _unsatisfied_required(
    result: PipelineResult,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
) -> frozenset[str]:
    """`unsatisfied_required_symbols` for this run's architecture and release.

    Shared by the two hardware-table gates (`_seeks_hardware_tables` and
    `Pipeline._maybe_carve_hardware_anchor`), so "a CPU-mandated table is
    still missing" means the same thing at both.
    """
    from pakunoda.core.constants import unsatisfied_required_symbols

    return frozenset(
        unsatisfied_required_symbols(symbols, arch=arch, kernel_version=result.kernel_version)
    )


def _record_forced_hardware_carve(result: PipelineResult, symbols: Container[str]) -> None:
    """The ``hardware`` tier's entry where no synthesis follows the forced carve.

    The synthesis is what turns the carved page into ``idt_table`` and records
    it (`_record_forced_synthesis`); without one -- the no-BTF leg, or a BTF run
    whose init_task anchor failed -- the ledger would report the carve as never
    run. No-op unless ``hardware`` was forced.
    """
    if not result.forced_recovery.wants("hardware"):
        return
    anchor = result.hardware_anchor
    if anchor is None:
        _reject_tier(result, "hardware", FORCED_HARDWARE_CARVE_EMPTY)
        return
    unnamed = (
        {} if anchor.table_symbol is None else {anchor.table_symbol: FORCED_HARDWARE_TABLE_UNNAMED}
    )
    result.forced_recovery.record("hardware", {}, unnamed, present=symbols)


def _record_forced_synthesis(
    result: PipelineResult,
    data_syms: Mapping[str, int],
    refusals: Mapping[str, str],
    symbols: Container[str],
) -> None:
    """Split the synthesis' answers between the ``synthesis`` and ``hardware`` tiers.

    No-op unless one of the two was forced: the split copies both tables.
    """
    ledger = result.forced_recovery
    if not (ledger.wants("synthesis") or ledger.wants("hardware")):
        return

    def part(table: Mapping[str, Any], hardware: bool) -> dict[str, Any]:
        return {n: v for n, v in table.items() if (n in HARDWARE_ANCHOR_SYMBOLS) == hardware}

    for tier, hardware in (("synthesis", False), ("hardware", True)):
        result.forced_recovery.record(
            tier,
            part(data_syms, hardware),
            part(refusals, hardware),
            present=symbols,
        )


def _record_forced_ksymtab(
    result: PipelineResult,
    symbols: Mapping[str, int],
    exports: Mapping[str, int],
    percpu: Mapping[str, int],
) -> None:
    """The carve's exports, plus the per-CPU names it is about to supply.

    Per-CPU offsets are compared with nothing: a table's per-CPU value can sit
    in another frame (`_percpu_oracle`), so only the gaps they fill are listed.
    No-op unless ``ksymtab`` was forced, before the merged copy is built.
    """
    if not result.forced_recovery.wants("ksymtab"):
        return
    gaps = {name: value for name, value in percpu.items() if name not in symbols}
    result.forced_recovery.record("ksymtab", {**exports, **gaps}, present=symbols)


def _report_forced_recovery(result: PipelineResult) -> None:
    """Compare every forced tier with the emitted ISF and publish the cross-check."""
    if not result.forced_recovery.active:
        return
    isf_symbols = (result.isf_json or {}).get("symbols", {})
    report = result.forced_recovery.report(isf_symbol_addresses(isf_symbols))
    result.metadata[FORCED_RECOVERY_CROSSCHECK_KEY] = report
    for warning in disagreement_warnings(report):
        result.warnings.append(warning)
        LOGGER.warning("%s", warning)


def absorb_init_task_anchor(
    result: PipelineResult,
    symbols: dict[str, int],
    init_task_result: InitTaskResult | None,
    *,
    init_task_known: bool,
) -> None:
    """Record the init_task anchor, then adopt it where kallsyms names none."""
    if init_task_result is not None:
        _record_init_task_anchor(result, init_task_result)
    _record_forced_anchor(result, init_task_result, symbols)
    if init_task_known:
        pass  # kallsyms wins; the anchor is for the recoveries only
    elif init_task_result is not None:
        symbols["init_task"] = init_task_result.va
        LOGGER.info(
            "Synthesized init_task VA: %#x (CONFIG_KALLSYMS_ALL=n workaround)",
            init_task_result.va,
        )
    else:
        result.warnings.append(
            "init_task absent from kallsyms and VA synthesis "
            "failed. Vol3 will lack process listing."
        )


def _record_init_task_anchor(result: PipelineResult, init_task_result: InitTaskResult) -> None:
    """The anchor's own answer, recorded before kallsyms wins.

    Every memory-content recovery below is positioned by this
    VA and this delta, so an anchor that is wrong makes all of
    them read the wrong bytes -- and until R25 that failure
    was invisible, because on a dump whose kallsyms carries
    init_task the synthesized value is computed, used, and
    then discarded without ever being compared. It is the
    R24(c) blind spot one level further up.
    """
    result.metadata[INIT_TASK_ANCHOR_KEY] = {
        "va": init_task_result.va,
        "phys": init_task_result.phys,
        "va_to_pa_delta": init_task_result.va_to_pa_delta,
    }


@dataclass(frozen=True)
class SynthesisDemand:
    """What the data-symbol synthesis is asked for, computed once per run.

    Two scopes, deliberately. *needed* is release-scoped: it opens the
    synthesis and filters operator warnings, and a name the running release
    never asks for (`*_seq_afinfo` on >= 4.18) must do neither.
    *needed_any_release* is release-blind, and it is what the pre-merge
    provenance stamp is drawn against: that stamp records what kallsyms *had*,
    and dropping a name kallsyms did carry would later read as "no oracle" --
    the provenance inversion the stamp prevents. *applicable_here* is
    `_synthesizable_here` for this architecture and BTF witness, the set both
    are drawn from.

    *needed* is also handed to `synthesize_data_symbols`: which refusals are
    worth reporting depends on what the caller was missing, and only the
    caller knows that. Passing the set beats gating the sink itself, which
    silenced every refusal to suppress one of them.
    """

    needed: frozenset[str]
    needed_any_release: frozenset[str]
    applicable_here: frozenset[str]


def synthesis_demand(
    symbols: Mapping[str, int],
    aliased: Mapping[str, str],
    arch: ArchDefinition | None,
    *,
    kernel_version: str | None,
    btf_table: BTFTypeTable | None,
) -> SynthesisDemand:
    """The run's `SynthesisDemand`, from the merged table and its aliases."""
    needed_any_release = _symbols_needing_recovery(
        symbols,
        aliased,
        arch=arch,
        btf_table=btf_table,
    )
    needed = _symbols_needing_recovery(
        symbols,
        aliased,
        arch=arch,
        kernel_version=kernel_version,
        btf_table=btf_table,
    )
    return SynthesisDemand(
        needed=needed,
        needed_any_release=needed_any_release,
        applicable_here=_synthesizable_here(arch, btf_table=btf_table),
    )


def publish_pre_merge_oracle(
    result: PipelineResult,
    symbols: Mapping[str, int],
    demand: SynthesisDemand,
) -> dict[str, str]:
    """Publish the pre-merge oracle and the refusal sink; return the sink.

    The sink holds every refusal, unfiltered by `needed`. The warning sink is
    the production channel and stays quiet about symbols the caller already
    has; this one is the diagnostic record, and it has to cover precisely
    those symbols or a verification run cannot say why a recovery abstained.

    Published *before* the call, and both by reference, so a
    synthesis that raises still leaves behind what it managed
    to record and -- more importantly -- still reports as
    having been attempted. Written afterwards, an exception
    skipped both keys, `recovery_ran` went false, and the
    corpus gate filed the dump under "never looked" next to
    the donors that genuinely never enter this block. That is
    the one bucket a crash must not land in: it turns six
    unexplained absences into a green light. R26.
    """
    supplied = _tier_supplied_names(result)
    kallsyms_pre_merge = _kallsyms_pre_merge(
        symbols, demand.applicable_here, demand.needed_any_release, supplied
    )
    symbol_refusals: dict[str, str] = {}
    result.metadata[SYMBOL_REFUSALS_KEY] = symbol_refusals
    result.metadata[KALLSYMS_PRE_MERGE_KEY] = kallsyms_pre_merge
    # The complement of the line above, written beside it so
    # the exclusion is measurable instead of asserted. See
    # `PRE_MERGE_TIER_SUPPLIED_KEY`.
    result.metadata[PRE_MERGE_TIER_SUPPLIED_KEY] = sorted(
        (demand.applicable_here - demand.needed_any_release) & supplied
    )
    return symbol_refusals


def _kallsyms_pre_merge(
    symbols: Mapping[str, int],
    applicable_here: frozenset[str],
    needed_any_release: frozenset[str],
    supplied: frozenset[str],
) -> dict[str, int]:
    """What kallsyms held of the completion targets, before any merge.

    Snapshotted here, beside `needed` and above everything
    that can write to `symbols`, so "before the merge" is a
    property of where this line sits rather than a claim a
    later reader has to re-verify. `needed` is its complement;
    the addresses are kept rather than the names because they
    are what a comparison needs, and reconstructing them from
    the emitted profile requires trusting the merge rule that
    is itself under test.

    Aliased names cannot leak in here: `S - needed` is
    `S & (K - A)`, which excludes them by construction. That
    is the required behaviour, since an alias is precisely
    what kallsyms did *not* have.

    `_synthesizable_here` rather than the whole set, because
    `needed` is now drawn from it too: subtracting a smaller
    `needed` from the full set would put an
    architecture-inapplicable name in this comprehension and
    index `symbols` with a key that cannot be there.

    One expression on both paths, and the set difference is
    load-bearing: do NOT reach for `_kallsyms_only` here.
    `needed` is `S_arch - (symbols.keys() - aliased.keys())`,
    so `S_arch - needed` is a subset of `symbols.keys()` by
    construction and the unguarded `symbols[name]` is a live
    tripwire -- let `_symbols_needing_recovery` or either
    `_synthesizable_here(arch)` call drift apart and it
    raises on the spot. `_kallsyms_only` carries an
    `if name in symbols` guard that would swallow exactly
    that, and the swallowed failure is worse than the crash:
    a name silently dropped reads downstream as `no_oracle`,
    i.e. "kallsyms did not have it", which is the very
    provenance inversion this stamp exists to prevent.
    Subtracting `supplied` as a *set* keeps the lookup total
    for every name that remains.

    Which tiers can contaminate this, measured rather than
    assumed. Ahead of the stamp on the BTF branch run
    vmcoreinfo (step 5.4b), the `__ksymtab` carve (5.4d) and
    the BTF `.data..percpu` adoption (5.4e). System.map is
    not among them -- step 5.8c runs *after* this line -- but
    it once did, and the flip is on record beside that call:
    `module_kset` on `debian-12_6.1.0-28-arm64` went from
    `recovered_new` to `reproduced` and corpus-wide
    `recovered_new` fell to zero, with every address still
    correct and no test failing. That one was repaired by
    reordering, which does not generalise here: this
    synthesis consumes ksymtab's and vmcoreinfo's symbols, so
    neither can be moved below it. The DATASEC tier is not a
    source either -- no `SYNTHESIZABLE_SYMBOLS` name is
    per-CPU.

    So the reachable set today is `swapper_pg_dir` from
    vmcoreinfo on aarch64 only -- on x86_64
    `_apply_symbol_aliases` has already materialised it from
    `init_top_pgt` before vmcoreinfo runs, and aliased names
    deliberately stay in `needed` -- plus any
    `EXPORT_SYMBOL`'d synthesizable name the carve decodes:
    `KSYMTAB_SUPPLIABLE` is only a cost gate, not an adoption
    filter, so `_adopt_gap_symbols` takes the whole decoded
    export table. Measured over the 26-image corpus, the
    stamp is written on the default path for exactly one
    image, `debian-12_6.1.0-28-arm64`, and there it was not
    contaminated: its single oracle entry is
    `swapper_pg_dir`, kallsyms' own.

    The optional completion targets (`*_seq_ops`) join the
    oracle whenever kallsyms itself carries them, so the
    matrix can score their recovery like any other row.
    """
    oracle_names = (applicable_here - needed_any_release) | (
        OPTIONAL_SYNTHESIZABLE_SYMBOLS & symbols.keys()
    )
    return {name: symbols[name] for name in oracle_names - supplied}


def synthesis_symbol_view(
    result: PipelineResult,
    symbols: dict[str, int],
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    symbol_table_present: bool,
) -> Mapping[str, int] | None:
    """The recoveries' view of the table.

    Production passes it whole; a verification run withholds every target so
    the oracle cannot vote on its own score -- see
    `_blind_to_completion_targets`. None when no tier supplied a table.
    """
    synthesis_symbols: Mapping[str, int] | None = symbols if symbol_table_present else None
    if synthesis_symbols is not None and config.verify_data_symbol_recovery:
        synthesis_symbols, hidden = _blind_to_completion_targets(symbols, arch)
        result.metadata[COMPLETION_BLINDED_NAMES_KEY] = sorted(hidden)
    return synthesis_symbols


def absorb_data_symbols(
    result: PipelineResult,
    symbols: dict[str, int],
    data_syms: dict[str, int],
    symbol_refusals: Mapping[str, str],
    synthesis_warnings: list[str],
) -> None:
    """Record, cross-check and gap-fill what `synthesize_data_symbols` returned."""
    _record_forced_synthesis(result, data_syms, symbol_refusals, symbols)
    result.warnings.extend(synthesis_warnings)
    result.metadata[SYNTHESIZED_SYMBOLS_KEY] = dict(data_syms)
    _warn_base_disagreements(result, symbols, data_syms)
    _adopt_synthesized_symbols(symbols, data_syms)


def _warn_base_disagreements(
    result: PipelineResult, symbols: dict[str, int], data_syms: dict[str, int]
) -> None:
    """Warn on every name kallsyms and the synthesis place at different bases.

    The two halves are based independently: kallsyms symbols come from
    `relative_base`, these from a runtime VA less the KASLR shift. Where they
    overlap they must agree, or the profile carries two bases and Volatility
    reads garbage through one of them. kallsyms wins the merge
    (`_adopt_synthesized_symbols`), so a disagreement is otherwise resolved
    silently.

    KNOWN GAP, now closable on demand rather than never. By default this still
    cannot fire on the case that needs it most: it sits behind the
    `SynthesisDemand.needed` gate of `Pipeline._data_symbol_stage` and behind
    the anchor gate of `Pipeline._init_task_stage`, which asks for demand
    (`_symbols_absent_entirely`), so when kallsyms already supplied every
    synthesizable symbol -- at a wrong base, which is precisely the defect being
    hunted -- nothing is absent, no recovery runs, and there is nothing to
    compare against. Widening the gate from `init_task` alone to demand narrowed
    that blind spot without closing it: a dump missing *some* of the nine now
    reaches the comparison for all nine, but a dump missing none still does not.

    `config.verify_data_symbol_recovery` closes it: it runs both the recoveries
    and the init_task anchor they depend on regardless, which is the Fix (b)
    reordering tracked in SESSION_HANDOFF_2026-07-28.md, scoped to an opt-in
    flag rather than made unconditional -- the scans cost time a run that needs
    nothing from them should not pay. It stays off in production and on for
    corpus validation, and the first thing it found was a `modules`
    disagreement on x86-64 that a year of production runs could not have
    surfaced.
    """
    for anomaly in find_base_disagreements(symbols, data_syms):
        result.warnings.append(f"Symbol base disagreement: {anomaly}")
        LOGGER.warning("Symbol base disagreement: %s", anomaly)


def _adopt_synthesized_symbols(symbols: dict[str, int], data_syms: Mapping[str, int]) -> None:
    """Gap-fill the synthesis' answers into the table.

    Same tier discipline as every other gap-filling merge; see
    `research._adopt_research_symbols` for why the per-symbol line survives
    the move.
    """
    for name in _adopt_gap_symbols(symbols, data_syms, POINTER_FOLLOWING_PROVENANCE):
        LOGGER.info(
            "Synthesized %s via pointer-following: %#x",
            name,
            symbols[name],
        )
