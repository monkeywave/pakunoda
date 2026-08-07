#!/usr/bin/env python3
r"""Re-derive R6's three design figures, stamped with the commit that produced them.

Three numbers -- the symbol-recovery target split, the count of
``file_operations`` instances in ground truth, and the text-segment symbol recall
-- survived three handoff documents as agent-derived figures labelled "re-verify
before quoting". Nobody re-verified them, because no command existed to do it.
This script is that command: it turns the check into an action, and it stamps
every figure with a git commit and a UTC timestamp so a number can never be
quoted without the provenance that makes it falsifiable.

The JSON artifact is the only output. ``experiments/pub_tables.py`` reads it via
``table_r6_targets`` and renders the LaTeX the paper includes, so a figure
recomputed here reaches the paper without anybody retyping it.

Two counting rules here are load-bearing and were each got wrong once:

* ``file_operations`` is counted by *instance*, so the walk down the ``subtype``
  chain stops at a pointer. Descending through pointers reports 378 by also
  counting ``new_fops``, ``proxy_fops`` and ``real_fops``, which are
  pointers-to-``file_operations`` rather than instances of it. The number the
  design argument needs -- how many distinct operation tables a structural
  matcher would have to disambiguate -- is 375.
* Text recall is reported three times, because two plausible ways of saying
  "deduplicated by address" disagree. ``by_name`` ranges over ground-truth symbol
  names. ``by_address_any_name`` groups by address and forgives a name found at
  the wrong address; it reaches 100 % on the reference dump and is therefore the
  figure that gets quoted, but it is a diagnostic only. ``by_address_exact``
  requires the recovered address to be the ground-truth address, and it is the
  defensible number: for a Volatility profile the address is the deliverable, and
  a symbol resolved to the wrong address reads as a success while being a
  failure. The gap between the last two is not aliasing -- it is out-of-lined
  static helpers whose names occur at several addresses -- so the population is
  emitted as data for the duplicate-name work rather than absorbed into a
  rounding.

That population is taken from ``isf_agreement.compare_symbols`` rather than
compared here. This script once had its own value object for it, which compared
absolute addresses: a profile describing the right kernel at a different load
address would have been reported as thousands of wrong-address symbols instead of
one relocation. ``compare_symbols`` removes the modal load-base delta first and
attributes per-CPU symbols separately, so a group that survives it is a real
disagreement about which instance of a repeated name was recovered.

``duplicate_name_total`` is therefore NOT the arithmetic gap between
``by_address_any_name`` and ``by_address_exact``, and this file asserted that it
was. The two count different things: the residual counts *names*, the recall gap
counts *address groups*. One counterexample at a modal delta of zero settles it --
ground truth places ``a`` and ``b`` both at ``0x1800`` while Pakunoda has ``a`` at
``0x1800`` and ``b`` at ``0x2500``. The single ground-truth group is recovered
exactly, so ``any_name - exact == 0``, while ``b`` disagrees and
``duplicate_name_total == 1``. The two figures happen to agree at 18 on
``debian-12_6.1.0-28-arm64``, which is a coincidence of that kernel's alias
structure and not an identity: it has 41856 text symbol names occupying 41773
distinct addresses. Both figures are published; neither is derived from the other.

The recall figures and the residual also do not normalise addresses the same way,
which is why the modal load-base delta is recorded alongside them. See
``TextRecall``.

Usage:
    python experiments/measure_r6_targets.py

    python experiments/measure_r6_targets.py \
        --dump-stem experiments/dumps/acquired/debian-12_6.1.0-28-arm64 \
        --output experiments/r6_targets/r6_targets.json
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from _shared import get_isf_section, git_commit, ratio, utc_timestamp
from isf_agreement import DuplicateNameGroup, compare_symbols

# Must follow the path insert, so it cannot be sorted into the block above.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pakunoda.core.constants import (  # noqa: E402,I001
    PLUGIN_REQUIRED_SYMBOLS,
    VOL3_REQUIRED_SYMBOLS,
)

DEFAULT_DUMP_STEM = Path("experiments/dumps/acquired/debian-12_6.1.0-28-arm64")

#: The struct whose instance count sizes R6's disambiguation problem.
FOPS_STRUCT = "file_operations"

#: The three text-recall rules, spelled out so a figure cannot travel without the
#: definition that produced it. They differ by ~0.02 percentage points on the
#: reference dump, which is small enough to look like rounding and large enough
#: to change what the paper is entitled to claim.
RULE_BY_NAME = (
    "a ground-truth symbol name in [_stext, _etext) counts as recovered when the "
    "Pakunoda ISF contains that name, at any address"
)
RULE_BY_ADDRESS_ANY_NAME = (
    "ground-truth symbols are grouped by address; a group counts as recovered "
    "when the Pakunoda ISF contains any name from the group, at any address"
)
RULE_BY_ADDRESS_EXACT = (
    "ground-truth symbols are grouped by address; a group counts as recovered "
    "only when the Pakunoda ISF contains some name from the group AT that same "
    "address"
)

#: Why ``by_address_any_name`` must not be quoted on its own.
CAVEAT_ANY_NAME = (
    "counts a group as recovered when the name exists in the Pakunoda ISF at a "
    "DIFFERENT address. For a memory-forensics profile the address is the entire "
    "deliverable, so a forgiven address is not a recovery. Quote "
    "by_address_exact instead, or by_name for the name-level view."
)

#: How the load-base delta reinterprets the recall figures, in the artifact and on
#: the console. Recorded as one sentence in one place so the JSON, the summary and
#: the LaTeX table cannot describe the same hazard three different ways.
NOTE_LOAD_BASE = (
    "the three recall figures compare ABSOLUTE addresses, while the duplicate-name "
    "residual is measured after removing this modal delta. The raw comparison is "
    "deliberate: for a Volatility profile the address is the deliverable, so a "
    "recall figure must not forgive a wrong load base."
)

#: What to do when the delta is not zero. Only emitted then, so it never reads as
#: boilerplate.
LOAD_BASE_WARNING = (
    "the profiles do not share a load base, so every recall figure above describes "
    "ONE relocation rather than per-symbol misses, and the duplicate-name residual "
    "-- which removes the delta -- can read as 0 beside a recall of 0. De-shift the "
    "profile and re-measure before quoting either."
)

#: The duplicate-name population is evidence for the file-static duplicate-name
#: work (R4/R4b), so it is recorded rather than summarised -- but capped, because
#: the artifact is meant to be read. The total is reported separately, so a
#: truncated list can never read as a smaller population.
MAX_DUPLICATE_NAME_GROUPS = 50

ISFSymbols = dict[str, Any]


class MissingInputError(Exception):
    """An input the measurement needs is absent, unreadable, or malformed.

    Raised instead of letting ``FileNotFoundError`` or ``KeyError`` surface: the
    corpus ships via Zenodo rather than git, so an absent ISF is an ordinary
    operating condition that deserves a sentence, not a traceback.
    """


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TargetSymbol:
    """A Vol3-required symbol Pakunoda missed that ground truth does have."""

    name: str
    gt_address: int


@dataclass(frozen=True)
class TargetSplit:
    """The recovery-target derivation: required -> missing -> absent -> targets.

    ``caveats`` is empty when the derivation is complete. It carries one sentence
    per symbol that a Volatility plugin needs while ``VOL3_REQUIRED_SYMBOLS``
    omits it, in which case ``derived_target_count`` under-reports the real
    figure by exactly that many symbols.
    """

    required_total: int
    missing_from_pakunoda: tuple[str, ...]
    absent_from_gt: tuple[str, ...]
    targets: tuple[TargetSymbol, ...]
    caveats: tuple[str, ...]

    @property
    def derived_target_count(self) -> int:
        return len(self.targets)


@dataclass(frozen=True)
class StructInstanceCount:
    """Instances of one struct in a symbol table, with pointers counted apart.

    ``pointers`` is recorded rather than discarded because the two numbers were
    once conflated in the other direction, and the only way to show which rule
    produced a figure is to publish both.
    """

    struct_name: str
    instances: int
    pointers: int


@dataclass(frozen=True)
class RecallFigure:
    """A recall count bound to the rule that produced it.

    The rule travels with the number because the three rules disagree on the same
    data, and a bare percentage cannot say which one it came from. ``quotable``
    records whether the figure stands alone or only as a diagnostic.
    """

    key: str
    rule: str
    recovered: int
    total: int
    quotable: bool
    caveat: str = ""

    @property
    def rate(self) -> float:
        return ratio(self.recovered, self.total)


@dataclass(frozen=True)
class TextRecall:
    """Symbol recall over ``[_stext, _etext)`` under all three rules.

    ``dedup_recovered`` (any name in the address group, at any address) is kept
    because it is the figure two handoffs quoted, but it is a diagnostic only:
    ``exact_recovered`` is the one that requires the address to be right.

    ``duplicate_names_higher`` is what turns the residual from a count into a
    diagnosis. Independent ambiguities scatter above and below ground truth; a
    single systematic rule that resolves a repeated name to the wrong instance
    puts every one of them on the same side. It counts over the whole population,
    not the capped list, so the cap cannot weaken the claim.

    ``load_base_delta`` is the modal Pakunoda-minus-ground-truth address offset,
    and it is recorded because the two halves of this object measure addresses
    differently. The three recall counts compare ABSOLUTE addresses, which is
    deliberate -- for a Volatility profile "is the address right" is the whole
    question, and a de-shift that silently forgives a wrong base answers a
    different one. The duplicate-name residual comes from ``compare_symbols``,
    which removes this delta first. A profile whose KASLR de-shift failed
    therefore reports ``exact_rate = 0.0`` next to ``duplicate_name_total = 0``,
    which reads as two unrelated oddities unless the delta is on the page. A
    nonzero value means every recall figure here is measuring one relocation
    rather than thousands of wrong addresses.
    """

    stext: int
    etext: int
    raw_recovered: int
    raw_total: int
    dedup_recovered: int
    dedup_total: int
    exact_recovered: int
    load_base_delta: int
    missed_names: tuple[str, ...]
    duplicate_name_groups: tuple[DuplicateNameGroup, ...]
    duplicate_name_total: int
    duplicate_names_higher: int

    @property
    def is_relocated(self) -> bool:
        """True when the two profiles do not share a load base."""
        return self.load_base_delta != 0

    @property
    def raw_rate(self) -> float:
        return ratio(self.raw_recovered, self.raw_total)

    @property
    def dedup_rate(self) -> float:
        return ratio(self.dedup_recovered, self.dedup_total)

    @property
    def exact_rate(self) -> float:
        return ratio(self.exact_recovered, self.dedup_total)


@dataclass(frozen=True)
class R6Measurement:
    """One dump's three R6 figures plus the provenance that makes them quotable."""

    commit: str
    measured_at: str
    dump_stem: str
    pakunoda_isf: str
    gt_isf: str
    split: TargetSplit
    fops: StructInstanceCount
    text: TextRecall


# ---------------------------------------------------------------------------
# Input loading
# ---------------------------------------------------------------------------


def isf_paths(dump_stem: Path) -> tuple[Path, Path]:
    """Map a dump stem to its (Pakunoda, ground-truth) ISF paths."""
    return (
        dump_stem.with_name(dump_stem.name + ".isf.json"),
        dump_stem.with_name(dump_stem.name + ".gt.isf.json"),
    )


def load_isf_symbols(path: Path) -> ISFSymbols:
    """Load an ISF's ``symbols`` table, naming the file in every failure mode.

    Delegates the lookup to ``_shared.get_isf_section``, which also resolves the
    namespaced layout some producers emit -- a nesting the loader this replaced
    could not see, so it rejected a valid ISF as having no symbols. An empty
    table is rejected for the same reason a missing one is: every figure below
    ranges over it, so there is nothing to measure either way.

    The type of the section is checked here and not there. ``get_isf_section``
    declares a dict return but hands back whatever the key held, so a
    ``"symbols": [...]`` list passed the emptiness gate and failed several frames
    later inside ``derive_target_split`` as ``TypeError: list indices must be
    integers`` -- with the filename, the one thing that makes the failure
    actionable, no longer anywhere in the message.
    """
    if not path.is_file():
        raise MissingInputError(f"ISF not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MissingInputError(f"ISF is unreadable: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise MissingInputError(f"ISF is not a JSON object: {path}")
    symbols = get_isf_section(data, "symbols")
    if not isinstance(symbols, dict):
        raise MissingInputError(
            f"ISF 'symbols' is a {type(symbols).__name__}, not an object: {path}"
        )
    if not symbols:
        raise MissingInputError(f"ISF has no 'symbols' to measure: {path}")
    return symbols


# ---------------------------------------------------------------------------
# Figure 1: the target split
# ---------------------------------------------------------------------------


def caveat_for_omitted_symbols(
    required: tuple[str, ...],
    derived_count: int,
    pak: ISFSymbols,
    gt: ISFSymbols,
    known_required: dict[str, str] = PLUGIN_REQUIRED_SYMBOLS,
) -> tuple[str, ...]:
    """Warn, per symbol, that a derivation over ``required`` cannot see it.

    A symbol a plugin dereferences but ``VOL3_REQUIRED_SYMBOLS`` omits is
    invisible to every derivation over that constant, so the derived target count
    may under-report. That is not hypothetical: ``socket_file_ops`` was in the
    constant while ``module_kset`` was not, and the asymmetry went unnoticed for
    months because the check was written for the one symbol somebody happened to
    look at.

    An omitted symbol raises the count only when it would have *been* a target,
    which takes both of ``derive_target_split``'s preconditions: missing from the
    reconstruction and present in ground truth. Adding one per omission instead
    over-corrects -- an x86-only symbol on an ARM64 kernel is not recoverable work,
    and a symbol Pakunoda already emits is not missing, so a caveat claiming "the
    real target count is 21, not 20" would be wrong in the one direction that
    inflates the paper's own remaining-work figure.

    Written as a check over a list rather than as a sentence about one symbol,
    because the failure it describes is a class and not an incident. Every caveat
    states the same corrected total, so adding a symbol to ``required`` retires
    its caveat and lowers the total without leaving a stale sentence behind.

    ``PLUGIN_REQUIRED_SYMBOLS`` is currently a subset of
    ``VOL3_REQUIRED_SYMBOLS``, so this guard is dormant and emits nothing. It
    earns its place by firing the next time the plugin list grows before the
    constant does; ``test_the_two_symbol_constants_are_still_in_subset_order``
    asserts that the dormancy is a fact about the constants, not an accident.
    """
    present = set(required)
    omitted = sorted(name for name in known_required if name not in present)
    uncounted = [name for name in omitted if name not in pak and name in gt]
    corrected = derived_count + len(uncounted)
    return tuple(
        f"{name} is read by {known_required[name]} but is NOT a member of "
        f"VOL3_REQUIRED_SYMBOLS, so it cannot appear in a derivation over that "
        f"constant. The real target count is {corrected}, not {derived_count}: "
        f"{len(uncounted)} of the {len(omitted)} omitted symbol(s) are missing "
        f"from the reconstruction while ground truth has them."
        for name in omitted
    )


def derive_target_split(
    pak: ISFSymbols,
    gt: ISFSymbols,
    required: tuple[str, ...] = VOL3_REQUIRED_SYMBOLS,
) -> TargetSplit:
    """Split the Vol3-required symbols Pakunoda missed into unrecoverable and targets.

    A required symbol absent from ground truth was never in the kernel image (an
    x86-only symbol on ARM64, say), so it is not a recovery target. What remains
    is work Pakunoda could actually do.
    """
    missing = tuple(sorted(s for s in required if s not in pak))
    absent = tuple(s for s in missing if s not in gt)
    targets = tuple(
        TargetSymbol(name=s, gt_address=int(gt[s].get("address", 0)))
        for s in missing if s not in set(absent)
    )
    return TargetSplit(
        required_total=len(required),
        missing_from_pakunoda=missing,
        absent_from_gt=absent,
        targets=targets,
        caveats=caveat_for_omitted_symbols(required, len(targets), pak, gt),
    )


# ---------------------------------------------------------------------------
# Figure 2: file_operations instances
# ---------------------------------------------------------------------------


def instance_struct_name(symbol: dict[str, Any]) -> str | None:
    """Name the struct a symbol is an *instance* of, else ``None``.

    Descends ``subtype`` so arrays and typedefs of a struct still count, but
    stops dead at a pointer: a ``struct file_operations *`` is a reference to
    somebody else's table, not a table. Conflating the two is what produced the
    wrong 378.
    """
    node: Any = symbol.get("type") or {}
    while isinstance(node, dict):
        kind = node.get("kind")
        if kind == "struct":
            name = node.get("name")
            return name if isinstance(name, str) else None
        if kind == "pointer":
            return None
        node = node.get("subtype")
    return None


def pointed_struct_name(symbol: dict[str, Any]) -> str | None:
    """Name the struct a symbol *points at*, else ``None``.

    The companion to ``instance_struct_name``: reported alongside it so the
    instance/pointer distinction is visible in the artifact rather than implied.
    """
    node: Any = symbol.get("type") or {}
    if not isinstance(node, dict) or node.get("kind") != "pointer":
        return None
    return instance_struct_name({"type": node.get("subtype")})


def count_struct_instances(
    symbols: ISFSymbols,
    struct_name: str = FOPS_STRUCT,
) -> StructInstanceCount:
    """Count instances of ``struct_name``, keeping pointers to it as a separate tally."""
    instances = sum(
        1 for v in symbols.values() if instance_struct_name(v) == struct_name
    )
    pointers = sum(
        1 for v in symbols.values() if pointed_struct_name(v) == struct_name
    )
    return StructInstanceCount(
        struct_name=struct_name, instances=instances, pointers=pointers,
    )


# ---------------------------------------------------------------------------
# Figure 3: text-segment recall
# ---------------------------------------------------------------------------


def text_bounds(gt: ISFSymbols) -> tuple[int, int]:
    """Return the half-open ``[_stext, _etext)`` bounds from ground truth.

    Half-open, not inclusive: the inclusive variant inflates the denominator by
    the symbols sitting exactly on ``_etext`` and was one source of the
    irreproducible 41849/41859 pair.
    """
    for name in ("_stext", "_etext"):
        if name not in gt:
            raise MissingInputError(
                f"ground truth has no {name}; text recall cannot be bounded"
            )
    return int(gt["_stext"]["address"]), int(gt["_etext"]["address"])


def group_text_symbols_by_address(
    gt: ISFSymbols, stext: int, etext: int,
) -> dict[int, list[str]]:
    """Group ground-truth symbol names in ``[stext, etext)`` by their address."""
    groups: dict[int, list[str]] = collections.defaultdict(list)
    for name, entry in gt.items():
        address = entry.get("address", 0)
        if isinstance(address, int) and stext <= address < etext:
            groups[address].append(name)
    return dict(groups)


def _group_is_recovered_by_any_name(pak: ISFSymbols, names: list[str]) -> bool:
    """True when Pakunoda has any of these names, wherever it puts them."""
    return any(name in pak for name in names)


def _group_is_recovered_at_address(
    pak: ISFSymbols, names: list[str], address: int,
) -> bool:
    """True when Pakunoda places one of these names at exactly this address.

    The address, not the name, is what a Volatility profile is for: a symbol
    resolved to the wrong address is worse than an absent one, because it reads
    as a success.
    """
    return any(pak.get(name, {}).get("address") == address for name in names)


def text_duplicate_name_groups(
    pak: ISFSymbols, gt: ISFSymbols, stext: int, etext: int,
) -> tuple[int, tuple[DuplicateNameGroup, ...]]:
    """The modal load-base delta and the duplicate-name residual inside the text segment.

    Delegated to ``isf_agreement.compare_symbols`` rather than compared here.
    That comparison subtracts the modal load-base delta before deciding what
    disagrees, so a profile describing the right kernel at a different load
    address yields no groups instead of one per symbol, and it attributes per-CPU
    symbols to their own cause so they cannot be mistaken for duplicate names.

    The delta is returned with the groups because that subtraction is exactly what
    makes the two figures in this artifact answer different questions, and a
    reader who sees only the groups cannot tell which. See ``TextRecall``.
    """
    agreement = compare_symbols(pak, gt)
    return agreement.modal_delta, tuple(
        group for group in agreement.duplicate_name_groups
        if stext <= group.gt_address < etext
    )


def measure_text_recall(pak: ISFSymbols, gt: ISFSymbols) -> TextRecall:
    """Measure text-segment recall under all three rules at once.

    Measured together rather than in three passes so the three numbers provably
    describe the same symbol population -- the earlier irreproducible figure came
    from a numerator and a denominator taken under different boundary rules.
    """
    stext, etext = text_bounds(gt)
    groups = group_text_symbols_by_address(gt, stext, etext)
    names = [name for group in groups.values() for name in group]
    missed = tuple(sorted(n for n in names if n not in pak))

    by_any = 0
    exact = 0
    for address, group in groups.items():
        # A name at the right address is necessarily a name that is present, so
        # the exact rule implies the by-any rule and the weaker predicate only
        # has to run for the groups the stricter one rejected.
        if _group_is_recovered_at_address(pak, group, address):
            exact += 1
            by_any += 1
        elif _group_is_recovered_by_any_name(pak, group):
            by_any += 1

    load_base_delta, duplicates = text_duplicate_name_groups(pak, gt, stext, etext)
    return TextRecall(
        stext=stext,
        etext=etext,
        raw_recovered=len(names) - len(missed),
        raw_total=len(names),
        dedup_recovered=by_any,
        dedup_total=len(groups),
        exact_recovered=exact,
        load_base_delta=load_base_delta,
        missed_names=missed,
        duplicate_name_groups=duplicates[:MAX_DUPLICATE_NAME_GROUPS],
        duplicate_name_total=len(duplicates),
        duplicate_names_higher=sum(1 for group in duplicates if group.is_higher),
    )


def recall_figures(text: TextRecall) -> tuple[RecallFigure, ...]:
    """Bind each recall count to its rule, in one place used by every output.

    The JSON artifact and the LaTeX table derive from this, so they cannot drift
    into describing the same number two different ways.

    A nonzero load-base delta attaches ``LOAD_BASE_WARNING`` to every figure,
    including the two marked quotable. Each figure already travels with the rule
    that produced it; under a relocation none of them stands alone, so the
    qualification travels the same way rather than living in a field a reader who
    copied one number would never look at.
    """
    figures = (
        RecallFigure(
            key="by_name", rule=RULE_BY_NAME, quotable=True,
            recovered=text.raw_recovered, total=text.raw_total,
        ),
        RecallFigure(
            key="by_address_any_name", rule=RULE_BY_ADDRESS_ANY_NAME,
            quotable=False, caveat=CAVEAT_ANY_NAME,
            recovered=text.dedup_recovered, total=text.dedup_total,
        ),
        RecallFigure(
            key="by_address_exact", rule=RULE_BY_ADDRESS_EXACT, quotable=True,
            recovered=text.exact_recovered, total=text.dedup_total,
        ),
    )
    if not text.is_relocated:
        return figures
    return tuple(
        replace(
            figure,
            quotable=False,
            caveat=" ".join(p for p in (figure.caveat, LOAD_BASE_WARNING) if p),
        )
        for figure in figures
    )


# ---------------------------------------------------------------------------
# Measurement driver
# ---------------------------------------------------------------------------


def measure(dump_stem: Path, *, commit: str | None = None) -> R6Measurement:
    """Produce all three R6 figures for one dump stem."""
    pak_path, gt_path = isf_paths(dump_stem)
    pak = load_isf_symbols(pak_path)
    gt = load_isf_symbols(gt_path)
    return R6Measurement(
        commit=commit if commit is not None else git_commit(short=True),
        measured_at=utc_timestamp(),
        dump_stem=str(dump_stem),
        pakunoda_isf=str(pak_path),
        gt_isf=str(gt_path),
        split=derive_target_split(pak, gt),
        fops=count_struct_instances(gt),
        text=measure_text_recall(pak, gt),
    )


def _figure_to_dict(figure: RecallFigure) -> dict[str, Any]:
    """Serialise one recall figure with its rule, so the key alone is unambiguous."""
    return {
        "rule": figure.rule,
        "recovered": figure.recovered,
        "total": figure.total,
        "rate": round(figure.rate, 6),
        "quotable": figure.quotable,
        "caveat": figure.caveat,
    }


def measurement_to_dict(measurement: R6Measurement) -> dict[str, Any]:
    """Serialise a measurement, carrying the derived rates so readers need no arithmetic."""
    payload = asdict(measurement)
    payload["split"]["derived_target_count"] = measurement.split.derived_target_count
    payload["text"]["raw_rate"] = round(measurement.text.raw_rate, 6)
    payload["text"]["dedup_rate"] = round(measurement.text.dedup_rate, 6)
    payload["text"]["exact_rate"] = round(measurement.text.exact_rate, 6)
    payload["text"]["figures"] = {
        figure.key: _figure_to_dict(figure)
        for figure in recall_figures(measurement.text)
    }
    payload["text"]["duplicate_name_groups_capped_at"] = MAX_DUPLICATE_NAME_GROUPS
    payload["text"]["load_base_delta_hex"] = f"{measurement.text.load_base_delta:#x}"
    payload["text"]["load_base_note"] = NOTE_LOAD_BASE
    if measurement.text.is_relocated:
        payload["text"]["load_base_warning"] = LOAD_BASE_WARNING
    return payload


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Re-derive R6's three design figures (target split, "
            "file_operations instance count, text-segment recall) with commit "
            "and timestamp provenance."
        ),
    )
    parser.add_argument(
        "--dump-stem",
        type=Path,
        default=DEFAULT_DUMP_STEM,
        help=(
            "Dump path without a suffix; '.isf.json' and '.gt.isf.json' are "
            f"appended (default: {DEFAULT_DUMP_STEM})"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("experiments/r6_targets/r6_targets.json"),
        help="Path for the JSON artifact",
    )
    return parser.parse_args(argv)


def _summarise(measurement: R6Measurement) -> str:
    """One line per figure, so a run says what it found without a report layer.

    The load-base delta gets its own line rather than a footnote in the artifact,
    because it is the one number that reinterprets every recall figure above it.
    """
    text = measurement.text
    lines = [
        f"  targets:      {measurement.split.derived_target_count}"
        f" of {measurement.split.required_total} Vol3-required symbols",
        f"  {measurement.fops.struct_name} instances: {measurement.fops.instances}"
        f" ({measurement.fops.pointers} pointers excluded)",
        f"  load-base delta: {text.load_base_delta:#x}"
        f" (recall below compares absolute addresses)",
        f"  text recall:  by_name {text.raw_rate:.4%},"
        f" by_address_exact {text.exact_rate:.4%}",
        f"  duplicate names: {text.duplicate_name_total}"
        f" ({text.duplicate_names_higher} higher than ground truth)",
    ]
    if text.is_relocated:
        lines.append(f"  WARNING: {LOAD_BASE_WARNING}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    print(f"Measuring R6 figures for {args.dump_stem} ...", file=sys.stderr)
    try:
        measurement = measure(args.dump_stem)
    except MissingInputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(measurement_to_dict(measurement), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"JSON artifact: {output}", file=sys.stderr)
    print(_summarise(measurement))
    for caveat in measurement.split.caveats:
        print(f"  CAVEAT: {caveat}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
