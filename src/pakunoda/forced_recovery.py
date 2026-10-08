"""``extract --force-recovery``: run named recovery tiers and cross-check them.

Production mode, not evaluation mode. Unlike
`PakunodaConfig.verify_data_symbol_recovery` nothing is blinded: each forced
tier sees the whole table, its gate simply stays open when nothing it supplies
is missing, and the merge stays gap-fill, so kallsyms and every earlier tier
still win. What the flag adds is a record: per tier and per name, whether the
tier's answer agrees with the table that shipped, disagrees with it, was the
only answer, or was refused.

The ledger collects each tier's answers *before* gap-fill discards them, and
`ForcedRecoveryLedger.report` compares them with the emitted ISF's symbols
after the run, so "the table" is exactly what Volatility will read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Container, Mapping

#: The tiers ``--force-recovery`` can name, in pipeline order. Stable names:
#: they are the CLI vocabulary and the keys of the cross-check report.
FORCE_RECOVERY_TIERS: tuple[str, ...] = (
    "synthesis",
    "hardware",
    "residue",
    "page-cache-map",
    "ksymtab",
    "tracepoints",
    "proc-net",
)

#: The spelling that names every tier; also what a bare ``--force-recovery`` means.
FORCE_RECOVERY_ALL = "all"

#: `PipelineResult.metadata` key of the cross-check report. Present only on a
#: run that forced at least one tier, so default runs stay byte-identical.
FORCED_RECOVERY_CROSSCHECK_KEY = "forced_recovery_crosscheck_provenance"


def resolve_force_recovery_spec(spec: str) -> frozenset[str]:
    """Parse a comma-separated tier list; ``all`` expands to every tier.

    Raises ValueError naming the valid tiers when a token is unknown.
    """
    tokens = [token.strip().lower() for token in spec.split(",") if token.strip()]
    if not tokens or FORCE_RECOVERY_ALL in tokens:
        return frozenset(FORCE_RECOVERY_TIERS)
    unknown = sorted(set(tokens) - set(FORCE_RECOVERY_TIERS))
    if unknown:
        valid = ", ".join((*FORCE_RECOVERY_TIERS, FORCE_RECOVERY_ALL))
        raise ValueError(
            f"unknown recovery tier(s): {', '.join(unknown)}; valid: {valid}"
        )
    return frozenset(tokens)


@dataclass
class TierAnswers:
    """What one forced tier said, before the gap-fill merge saw it."""

    answers: dict[str, int] = field(default_factory=dict)
    refusals: dict[str, str] = field(default_factory=dict)
    #: Answered names the table did not hold when the tier answered: whatever
    #: the table shows for them is this tier's own value, so "agree" would be
    #: vacuous and they are reported as ``tier_only`` instead.
    unanswered_before: set[str] = field(default_factory=set)
    #: Why the tier as a whole produced nothing (a rejected carve, say).
    tier_refusal: str | None = None


class ForcedRecoveryLedger:
    """Per-tier answers of one forced run, compared with the final table."""

    def __init__(self, tiers: frozenset[str] = frozenset()) -> None:
        self._tiers = tiers
        self._answers: dict[str, TierAnswers] = {}

    @property
    def active(self) -> bool:
        """True when the run forced at least one tier."""
        return bool(self._tiers)

    def wants(self, tier: str) -> bool:
        """True when *tier* was forced on this run."""
        return tier in self._tiers

    def record(
        self,
        tier: str,
        answers: Mapping[str, int],
        refusals: Mapping[str, str] | None = None,
        *,
        present: Container[str],
    ) -> None:
        """Merge *answers* and *refusals* into *tier*'s entry; no-op if not forced.

        *present* is the table as it stood before this tier's merge.
        """
        if not self.wants(tier):
            return
        entry = self._answers.setdefault(tier, TierAnswers())
        entry.answers.update(answers)
        entry.refusals.update(refusals or {})
        entry.unanswered_before.update(n for n in answers if n not in present)

    def refuse_tier(self, tier: str, reason: str) -> None:
        """Record that *tier* ran and produced nothing, and why."""
        if self.wants(tier):
            self._answers.setdefault(tier, TierAnswers()).tier_refusal = reason

    def report(self, table: Mapping[str, int]) -> dict[str, dict[str, Any]]:
        """The cross-check of every forced tier against *table*."""
        return {
            tier: _tier_report(self._answers.get(tier), table)
            for tier in sorted(self._tiers)
        }


def _tier_report(entry: TierAnswers | None, table: Mapping[str, int]) -> dict[str, Any]:
    """Sort one tier's answers into agree / disagree / tier_only / refused."""
    if entry is None:
        return {"ran": False, "agree": [], "disagree": {}, "tier_only": [], "refused": {}}
    agree, tier_only = [], []
    disagree: dict[str, dict[str, str]] = {}
    for name, address in sorted(entry.answers.items()):
        if name not in table or name in entry.unanswered_before:
            tier_only.append(name)
        elif table[name] == address:
            agree.append(name)
        else:
            disagree[name] = {"tier": hex(address), "table": hex(table[name])}
    report: dict[str, Any] = {
        "ran": True, "agree": agree, "disagree": disagree, "tier_only": tier_only,
        "refused": {n: r for n, r in sorted(entry.refusals.items())
                    if n not in entry.answers},
    }
    if entry.tier_refusal is not None:
        report["tier_refusal"] = entry.tier_refusal
    return report


def disagreement_warnings(report: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """One operator warning per disagreement in *report*."""
    return [
        f"forced tier {tier} disagrees with the table on {name}: "
        f"tier {values['tier']}, table {values['table']}"
        for tier, entry in report.items()
        for name, values in entry["disagree"].items()
    ]

