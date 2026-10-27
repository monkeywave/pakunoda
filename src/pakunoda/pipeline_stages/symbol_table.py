"""Helpers over the run's one shared symbol table.

Every tier merges into a single ``{name: address}`` dict. These are the
gap-fill, alias, oracle and timed-tier helpers that operate on it; they were
moved verbatim out of `pakunoda.pipeline`, which re-exports every name, and
none of them calls a name the tests patch on that module.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.symbol_invariants import find_base_disagreements
from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.errors import OutOfBoundsError, PakunodaError
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import ADOPTED_SYMBOL_KEYS
from pakunoda.symbol_synthesis.frames import TranslationFacts

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.pipeline_stages.result import PipelineResult

#: The gap-fill-only merge every tier below kallsyms uses. The body moved to
#: `core.symbol_merge` when `profile_selector` needed it too -- it cannot import
#: `pakunoda.pipeline`, which imports it -- and the private name is kept because
#: six call sites and their tests spell it this way.
_adopt_gap_symbols = adopt_gap_symbols


def _tier_supplied_names(result: PipelineResult) -> frozenset[str]:
    """Every name a tier *below* kallsyms has already written into the table.

    Read out of the ``*_ADOPTED_KEY`` records rather than recomputed, because
    those records are what each tier itself claimed to have contributed, and a
    reconstruction would have to trust the merge rule that is under test.
    """
    supplied: set[str] = set()
    for key, field_name in ADOPTED_SYMBOL_KEYS:
        block = result.metadata.get(key)
        if not isinstance(block, dict):
            continue
        names = block.get(field_name)
        # dict and list are the two shapes the adopted records actually use --
        # `Mapping` is a TYPE_CHECKING-only import in this module, so the test
        # has to name concrete types. Anything else is dropped rather than
        # coerced, the convention `core.symbol_invariants.isf_symbol_addresses`
        # follows for the same
        # reason: a value nobody measured is not defaulted into a comparison.
        if isinstance(names, (dict, list, tuple)):
            supplied.update(str(name) for name in names)
    return frozenset(supplied)


def _kallsyms_only(
    result: PipelineResult,
    symbols: Mapping[str, int],
    names: Iterable[str],
    *,
    supplied: frozenset[str] | None = None,
) -> dict[str, int]:
    """*names* that are in *symbols* and that no lower tier supplied.

    The oracle half of every comparison in this module. The subtraction is the
    whole point: `symbols` is one shared dict every tier merges into, so an
    intersection taken naively answers "does this tier agree with the table it
    just wrote to", which is always yes. See `ADOPTED_SYMBOL_KEYS`.

    *supplied* lets a caller that already computed the set pass it in rather
    than have it rebuilt.
    """
    if supplied is None:
        supplied = _tier_supplied_names(result)
    return {name: symbols[name] for name in names if name in symbols and name not in supplied}


def _disagreement_strings(
    oracle: dict[str, int], carved: dict[str, int], secondary_source: str
) -> list[str]:
    """Rendered `find_base_disagreements` findings for a verification record.

    Every verification block scores a carve against kallsyms and publishes the
    findings as strings; only the carve's provenance name differs. Kept as one
    helper so a change to how a disagreement reads reaches all three at once.
    """
    return [
        str(anomaly)
        for anomaly in find_base_disagreements(
            oracle,
            carved,
            primary_source="kallsyms",
            secondary_source=secondary_source,
        )
    ]


def _apply_symbol_aliases(symbols: dict[str, int], arch: ArchDefinition | None) -> dict[str, str]:
    """Materialise `arch.required_symbol_aliases` into *symbols*, filling gaps only.

    Enforces the same invariant `_adopt_gap_symbols` does, and for the same
    reason: an alias that overrode an existing entry would make the profile's
    two halves disagree invisibly. A target already present is left exactly as
    it stands and is not reported, so running this twice is a no-op -- the
    second pass finds every target filled and takes nothing.

    Returns ``{target: source_name_it_came_from}``, which is strictly more than
    a list of targets: on x86_64 the source names a version (``init_top_pgt``
    from 4.13, ``init_level4_pgt`` before it), and the value alone cannot say
    which spelling the kernel actually carried.

    Checked and safe against `omit_anomalous_symbols`, which runs much later
    over the assembled table. The alias name is absent from `symbol_classes`,
    so `find_layout_anomalies` reads it through its
    ``classes.get(name, AddressClass.KERNEL_IMAGE)`` default; ``init_top_pgt``
    carries kallsyms type ``D``, which `_classify_one` also maps to
    ``KERNEL_IMAGE``. Same class, same value, and `deshift_and_report` moves
    both in lockstep because the alias is written before it runs -- so the
    alias can be dropped only if its source is dropped too, which is the
    correct coupling rather than a coincidence.
    """
    if arch is None:
        return {}
    # Resolve first, adopt second. `_adopt_gap_symbols` is what makes the
    # gap-fill-only invariant enforceable rather than restated here, so the
    # only thing left for this function is deciding which source spelling each
    # target takes its value from. Targets already present are resolved too and
    # then declined by the adoption, which is why running this twice is a no-op
    # and why an already-present target never appears in the return value.
    resolved = _resolve_symbol_aliases(symbols, arch)
    adopted = _adopt_gap_symbols(
        symbols,
        {target: symbols[source] for target, source in resolved.items()},
        f"{arch.name} symbol aliases",
    )
    return {target: resolved[target] for target in adopted}


def _resolve_symbol_aliases(symbols: Mapping[str, int], arch: ArchDefinition) -> dict[str, str]:
    """``{target: source}`` for every alias target *symbols* can supply.

    Each target takes the first of its `arch.required_symbol_aliases` source
    spellings that *symbols* holds; a target with no source present is left
    out. Whether the target itself is already present is not this function's
    question -- `_apply_symbol_aliases` leaves that to `_adopt_gap_symbols`.
    """
    return {
        target: source
        for target, sources in arch.required_symbol_aliases.items()
        if (source := next((n for n in sources if n in symbols), None)) is not None
    }


def _unaliased_symbols(symbols: Mapping[str, int], aliases: Mapping[str, str]) -> dict[str, int]:
    """*symbols* with every name `_apply_symbol_aliases` derived removed.

    The one statement of the filter both vmcoreinfo selections apply -- step
    5.4a's early read and `_merge_vmcoreinfo`'s own -- so the two are provably
    the same set rather than two comprehensions that happen to read alike. The
    early note and the merged note must be the same note, and that is only
    guaranteed while the symbol maps handed to `select_vmcoreinfo` are equal.

    See the long comment at `_merge_vmcoreinfo`'s call for *why* the derived
    names are withheld: `select_vmcoreinfo` documents that parameter as
    observations from kallsyms, and an alias is a restatement of another entry
    in the same table rather than an independent observation.
    """
    return {name: address for name, address in symbols.items() if name not in aliases}


def _physical_pointer_reader(dump: MemoryDump, arch: ArchDefinition) -> Callable[[int], int | None]:
    """A ``read_ptr(phys) -> int | None`` over *dump* at the arch's pointer width.

    The no-BTF module-list recovery reads pointers at physical dump offsets;
    this adapts `MemoryDump`'s width-specific readers to the injected
    ``Callable`` it expects, answering None past the dump's end rather than
    raising, so a ring walk that steps off the image stops cleanly.
    """
    read = dump.read_u64 if arch.pointer_size == 8 else dump.read_u32
    endian = arch.endianness

    def read_ptr(phys: int) -> int | None:
        try:
            return read(phys, endian)
        except OutOfBoundsError:
            return None

    return read_ptr


def _reject_tier(result: PipelineResult, tier: str, message: str) -> None:
    """A tier that produced nothing: tell the ledger, the operator and the log."""
    result.forced_recovery.refuse_tier(tier, message)
    _warn_and_log(result, message)


def _skip_tier(result: PipelineResult, tier: str, message: str) -> None:
    """Record a rung that was reached and declined before doing any work.

    The timing key is kept at 0.0 so downstream readers see the rung as reached, not absent.
    """
    result.timings[tier] = 0.0
    _reject_tier(result, tier, message)


def _warn_and_log(result: PipelineResult, message: str) -> None:
    """Surface *message* twice: as a run warning and in the INFO log."""
    result.warnings.append(message)
    LOGGER.info("%s", message)


def _translation_facts(result: PipelineResult) -> TranslationFacts:
    """The run's facts a post-merge tier translates link-frame VAs with."""
    return TranslationFacts(
        result.vmcoreinfo, inferred_va_bits(result.metadata), result.kernel_version or None
    )


def _adopt_tier_recovery(
    result: PipelineResult,
    symbols: dict[str, int],
    recovered: Mapping[str, int],
    refusals: Mapping[str, str],
    *,
    ledger_tier: str,
    provenance: str,
    record: dict[str, Any],
) -> list[str]:
    """Ledger, gap-fill and record one post-merge tier's answer; return what was adopted."""
    result.forced_recovery.record(ledger_tier, recovered, refusals, present=symbols)
    adopted = _adopt_gap_symbols(symbols, recovered, provenance)
    record["symbols"] = sorted(adopted)
    record["refusals"] = refusals
    return adopted


def _run_timed_tier(
    result: PipelineResult,
    record: dict[str, Any],
    run: Callable[[], str | None],
    *,
    metadata_key: str,
    timing_key: str,
    ledger_tier: str,
    failure: str,
) -> None:
    """Publish *record*, run a post-merge tier timed, and file a refusal or failure.

    *run* returns why the tier could not start, or None once it ran; a
    `PakunodaError` is rejected under *ledger_tier* as ``"<failure>: <exc>"``.
    """
    result.metadata[metadata_key] = record
    t0 = time.monotonic()
    try:
        refusal = run()
        if refusal is not None:
            record["refusal"] = refusal
    except PakunodaError as exc:
        _reject_tier(result, ledger_tier, f"{failure}: {exc}")
    finally:
        result.timings[timing_key] = time.monotonic() - t0
