"""Helpers over the run's one shared symbol table.

Every tier merges into a single ``{name: address}`` dict. These are the
gap-fill, alias, oracle and timed-tier helpers that operate on it.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import inferred_va_bits
from pakunoda.core.symbol_invariants import find_base_disagreements
from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.errors import PakunodaError
from pakunoda.pipeline_stages.keys import ADOPTED_SYMBOL_KEYS
from pakunoda.symbol_synthesis.frames import TranslationFacts

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.pipeline_stages.result import PipelineResult

#: The gap-fill-only merge every tier below kallsyms uses. It lives in
#: `core.symbol_merge` so `profile_selector` can share it; the private alias is
#: the spelling the pipeline stages and their tests use.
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
        # The concrete shapes the adopted records use (`Mapping` is a
        # TYPE_CHECKING-only import here). Anything else is dropped rather than
        # coerced, as in `core.symbol_invariants.isf_symbol_addresses`: a value
        # nobody read is not defaulted into a comparison.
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

    The oracle half of every carve-versus-kallsyms comparison: *symbols* is the
    shared table every tier merges into, so without the subtraction a tier
    would be compared with its own writes (`ADOPTED_SYMBOL_KEYS`). *supplied*
    is that set, when the caller already has it.
    """
    if supplied is None:
        supplied = _tier_supplied_names(result)
    return {name: symbols[name] for name in names if name in symbols and name not in supplied}


def _disagreement_strings(
    oracle: dict[str, int], carved: dict[str, int], secondary_source: str
) -> list[str]:
    """Rendered `find_base_disagreements` findings for a verification record.

    Every verification block scores a carve against kallsyms and publishes the
    findings as strings; only the carve's provenance name differs.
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

    A target already present is left as it is and not reported, so an alias
    never overrides an entry and running this twice is a no-op. Returns
    ``{target: source}``: on x86_64 the source names a version (``init_top_pgt``
    from 4.13, ``init_level4_pgt`` before it). An alias shares its source's
    value, class and de-shift, so `omit_anomalous_symbols` drops both or neither.
    """
    if arch is None:
        return {}
    # Resolve first, adopt second: `_adopt_gap_symbols` enforces gap-fill-only,
    # declining targets already present, so they never appear in the result.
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

    The one filter both vmcoreinfo selections apply (`_early_note_slide`'s and
    `_merge_vmcoreinfo`'s), so they hand `select_vmcoreinfo` equal symbol maps
    and select the same note. Derived names are withheld because that parameter
    means observations from kallsyms, and an alias restates another entry.
    """
    return {name: address for name, address in symbols.items() if name not in aliases}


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


def _warn_and_log(result: PipelineResult, message: str, *, level: int = logging.INFO) -> None:
    """Surface *message* twice: as a run warning and in the log at *level*."""
    result.warnings.append(message)
    pipeline_logger.log(level, "%s", message)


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
