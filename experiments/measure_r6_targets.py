#!/usr/bin/env python3
r"""Re-derive R6's three design figures, stamped with the commit that produced them.

Three numbers -- the symbol-recovery target split, the count of
``file_operations`` instances in ground truth, and the text-segment symbol recall
-- survived three handoff documents as agent-derived figures labelled "re-verify
before quoting". Nobody re-verified them, because no command existed to do it.
This script is that command: it turns the check into an action, and it stamps
every figure with a git commit and a UTC timestamp so a number can never be
quoted without the provenance that makes it falsifiable.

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
  static helpers whose names occur at several addresses -- so the wrong-address
  groups are emitted as data for the duplicate-name work rather than absorbed
  into a rounding.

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
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from _shared import utc_timestamp

# Must follow the path insert, so it cannot be sorted into the block above.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS  # noqa: E402,I001

REPO_ROOT = Path(__file__).resolve().parents[1]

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

#: The wrong-address list is evidence for the file-static duplicate-name work
#: (R4/R4b), so it is recorded rather than summarised -- but capped, because the
#: artifact is meant to be read.
MAX_WRONG_ADDRESS_GROUPS = 50

#: ``module_kset`` is typed in ``generators/known_symbols.py`` but is not yet a
#: member of ``VOL3_REQUIRED_SYMBOLS``, so it is invisible to any derivation from
#: that constant -- and it is the symbol behind the ``check_modules`` cell, half
#: the stream gate. The caveat below is emitted conditionally rather than as a
#: fixed sentence so it disappears by itself once the constant is corrected.
CAVEAT_SYMBOL = "module_kset"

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

    ``caveat`` is empty when the derivation is complete. It is non-empty while
    ``VOL3_REQUIRED_SYMBOLS`` still omits a symbol the stream gate depends on, in
    which case ``derived_target_count`` under-reports the real figure.
    """

    required_total: int
    missing_from_pakunoda: tuple[str, ...]
    absent_from_gt: tuple[str, ...]
    targets: tuple[TargetSymbol, ...]
    caveat: str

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
        return self.recovered / self.total if self.total else 0.0


@dataclass(frozen=True)
class WrongAddressGroup:
    """A ground-truth address whose names Pakunoda has, but somewhere else.

    The gap between ``by_address_any_name`` and ``by_address_exact`` is made
    entirely of these, and they are not aliases: each is an out-of-lined static
    helper whose name occurs at several addresses, so the name alone cannot say
    which one was recovered. Recorded as data because R4/R4b needs the population,
    not an anecdote about it.
    """

    gt_address: int
    names: tuple[str, ...]
    pakunoda_addresses: tuple[int, ...]


@dataclass(frozen=True)
class TextRecall:
    """Symbol recall over ``[_stext, _etext)`` under all three rules.

    ``dedup_recovered`` (any name in the address group, at any address) is kept
    because it is the figure two handoffs quoted, but it is a diagnostic only:
    ``exact_recovered`` is the one that requires the address to be right.
    """

    stext: int
    etext: int
    raw_recovered: int
    raw_total: int
    dedup_recovered: int
    dedup_total: int
    exact_recovered: int
    missed_names: tuple[str, ...]
    wrong_address_groups: tuple[WrongAddressGroup, ...]
    wrong_address_total: int

    @property
    def raw_rate(self) -> float:
        return self.raw_recovered / self.raw_total if self.raw_total else 0.0

    @property
    def dedup_rate(self) -> float:
        return self.dedup_recovered / self.dedup_total if self.dedup_total else 0.0

    @property
    def exact_rate(self) -> float:
        return self.exact_recovered / self.dedup_total if self.dedup_total else 0.0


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
# Provenance
# ---------------------------------------------------------------------------


def git_commit(repo_root: Path = REPO_ROOT) -> str:
    """Return the short HEAD commit, or ``"unknown"`` when git cannot answer.

    A figure without a commit is not reproducible, but a missing git is no reason
    to refuse the measurement -- it is a reason to say so in the artifact.
    """
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_root, capture_output=True,
            timeout=5, text=True, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return completed.stdout.strip() or "unknown"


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
    """Load an ISF's ``symbols`` table, naming the file in every failure mode."""
    if not path.is_file():
        raise MissingInputError(f"ISF not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MissingInputError(f"ISF is unreadable: {path} ({exc})") from exc
    symbols = data.get("symbols")
    if not isinstance(symbols, dict):
        raise MissingInputError(f"ISF has no 'symbols' object: {path}")
    return symbols


# ---------------------------------------------------------------------------
# Figure 1: the target split
# ---------------------------------------------------------------------------


def caveat_for_omitted_symbol(
    required: tuple[str, ...],
    derived_count: int,
    symbol: str = CAVEAT_SYMBOL,
) -> str:
    """Warn that the derived count under-reports, while the constant omits a symbol.

    Written as a check rather than a fixed sentence so that adding ``symbol`` to
    ``VOL3_REQUIRED_SYMBOLS`` silently retires the caveat instead of leaving a
    stale one behind -- the exact failure this whole script exists to prevent.
    """
    if symbol in required:
        return ""
    return (
        f"{symbol} is NOT a member of VOL3_REQUIRED_SYMBOLS, so it cannot appear "
        f"in a derivation from that constant. The real target count is "
        f"{derived_count + 1}, not {derived_count}, until the constant is fixed."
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
        caveat=caveat_for_omitted_symbol(required, len(targets)),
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


def _wrong_address_group(
    pak: ISFSymbols, names: list[str], address: int,
) -> WrongAddressGroup:
    """Record which names Pakunoda has for this address, and where it put them."""
    present = tuple(sorted(n for n in names if n in pak))
    return WrongAddressGroup(
        gt_address=address,
        names=present,
        pakunoda_addresses=tuple(
            sorted({
                addr for n in present
                if isinstance(addr := pak[n].get("address"), int)
            })
        ),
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
    wrong: list[WrongAddressGroup] = []
    for address, group in sorted(groups.items()):
        at_address = _group_is_recovered_at_address(pak, group, address)
        exact += at_address
        if not _group_is_recovered_by_any_name(pak, group):
            continue
        by_any += 1
        if not at_address:
            wrong.append(_wrong_address_group(pak, group, address))

    return TextRecall(
        stext=stext,
        etext=etext,
        raw_recovered=len(names) - len(missed),
        raw_total=len(names),
        dedup_recovered=by_any,
        dedup_total=len(groups),
        exact_recovered=exact,
        missed_names=missed,
        wrong_address_groups=tuple(wrong[:MAX_WRONG_ADDRESS_GROUPS]),
        wrong_address_total=len(wrong),
    )


def recall_figures(text: TextRecall) -> tuple[RecallFigure, ...]:
    """Bind each recall count to its rule, in one place used by both outputs.

    The report and the JSON artifact derive from this so they cannot drift into
    describing the same number two different ways.
    """
    return (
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


# ---------------------------------------------------------------------------
# Measurement driver
# ---------------------------------------------------------------------------


def measure(dump_stem: Path, *, commit: str | None = None) -> R6Measurement:
    """Produce all three R6 figures for one dump stem."""
    pak_path, gt_path = isf_paths(dump_stem)
    pak = load_isf_symbols(pak_path)
    gt = load_isf_symbols(gt_path)
    return R6Measurement(
        commit=commit if commit is not None else git_commit(),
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
    payload["text"]["wrong_address_groups_capped_at"] = MAX_WRONG_ADDRESS_GROUPS
    return payload


# ---------------------------------------------------------------------------
# Human-readable report
# ---------------------------------------------------------------------------


def _format_split(split: TargetSplit) -> list[str]:
    lines = [
        "1. SYMBOL RECOVERY TARGETS",
        "-" * 72,
        f"  {split.required_total} Vol3-required symbols"
        f" -> {len(split.missing_from_pakunoda)} missing from Pakunoda"
        f" -> {len(split.absent_from_gt)} also absent from GT"
        f" -> {split.derived_target_count} targets",
        f"  absent from GT (not recoverable): {', '.join(split.absent_from_gt) or '(none)'}",
        "",
        "  targets, with their ground-truth addresses:",
    ]
    lines += [f"    {t.name:24} GT={t.gt_address:#x}" for t in split.targets]
    if split.caveat:
        lines += ["", f"  CAVEAT: {split.caveat}"]
    return lines


def _format_fops(fops: StructInstanceCount) -> list[str]:
    return [
        f"2. {fops.struct_name.upper()} INSTANCES IN GROUND TRUTH",
        "-" * 72,
        f"  instances (subtype walk stopping at pointers): {fops.instances}",
        f"  pointers to it (excluded by design):          {fops.pointers}",
        f"  the pointer-descending rule would report:     "
        f"{fops.instances + fops.pointers}  <- wrong",
    ]


def _format_figure(figure: RecallFigure) -> list[str]:
    """Render one figure with its rule, and its caveat when it has one.

    Four decimal places: the three rules differ in the second decimal on the
    reference dump, which two decimals would round into agreement.
    """
    verdict = "" if figure.quotable else "   <- NOT QUOTABLE ALONE"
    lines = [
        f"  {figure.key:22} {figure.recovered}/{figure.total} "
        f"= {figure.rate * 100:.4f}%{verdict}",
        f"      rule: {figure.rule}",
    ]
    if figure.caveat:
        lines.append(f"      WHY NOT: {figure.caveat}")
    return lines


def _format_wrong_addresses(text: TextRecall) -> list[str]:
    """List the groups Pakunoda has by name but at the wrong address."""
    lines = [
        f"  wrong-address groups ({text.wrong_address_total}): a GT address whose "
        "name Pakunoda has elsewhere",
        "      (file-static duplicate names, not aliases -- R4/R4b evidence)",
    ]
    if not text.wrong_address_total:
        lines.append("      (none)")
    lines += [
        f"      GT={g.gt_address:#x} {', '.join(g.names)} "
        f"-> pak at {', '.join(f'{a:#x}' for a in g.pakunoda_addresses)}"
        for g in text.wrong_address_groups
    ]
    if text.wrong_address_total > len(text.wrong_address_groups):
        omitted = text.wrong_address_total - len(text.wrong_address_groups)
        lines.append(f"      ... {omitted} more (see the JSON artifact)")
    return lines


def _format_text(text: TextRecall) -> list[str]:
    lines = [
        "3. TEXT-SEGMENT SYMBOL RECALL",
        "-" * 72,
        f"  bounds [_stext, _etext) = [{text.stext:#x}, {text.etext:#x})",
    ]
    for figure in recall_figures(text):
        lines += _format_figure(figure)
    lines += [
        "  by_address_exact is the defensible figure: it is the only rule that "
        "requires",
        "  the recovered address to be right, which is what a Vol3 profile "
        "delivers.",
        "",
        f"  missed names ({len(text.missed_names)}): "
        f"{', '.join(text.missed_names) or '(none)'}",
    ]
    return lines + _format_wrong_addresses(text)


def format_report(measurement: R6Measurement) -> str:
    """Render the stdout report, leading with provenance so it cannot be cropped off."""
    header = [
        "=" * 72,
        "R6 DESIGN FIGURES",
        "=" * 72,
        f"  commit:   {measurement.commit}",
        f"  measured: {measurement.measured_at}",
        f"  dump:     {measurement.dump_stem}",
        f"  pakunoda: {measurement.pakunoda_isf}",
        f"  gt:       {measurement.gt_isf}",
        "",
    ]
    sections = [
        _format_split(measurement.split),
        _format_fops(measurement.fops),
        _format_text(measurement.text),
    ]
    body: list[str] = []
    for section in sections:
        body += section + [""]
    return "\n".join(header + body).rstrip() + "\n"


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
    print(format_report(measurement), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
