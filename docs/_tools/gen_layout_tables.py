"""Render the no-BTF reference tables from the layout leg's own data.

* ``docs/no-btf/reference/anchor-rules.md`` from ``recovery/layout/rules.py::ANCHOR_RULES``.
* ``docs/no-btf/reference/accessor-members.md`` from the bundled accessor model
  (``recovery/accessor_model.py::load_accessor_model``).

Usage: ``python docs/_tools/gen_layout_tables.py [--check]``.
"""

from __future__ import annotations

import sys
from collections import defaultdict
from typing import TYPE_CHECKING

from _generated import generated_banner, run
from inventory import DOCS_ROOT

from pakunoda.recovery.accessor_model import (
    BUNDLED_MODEL_PATH,
    AccessorModel,
    load_accessor_model,
)
from pakunoda.recovery.layout.rules import ANCHOR_RULES, AnchorRule

if TYPE_CHECKING:
    from pathlib import Path

REFERENCE_DIR = DOCS_ROOT / "no-btf" / "reference"
ANCHOR_RULES_PAGE = REFERENCE_DIR / "anchor-rules.md"
ACCESSOR_MEMBERS_PAGE = REFERENCE_DIR / "accessor-members.md"
NONE = "–"


def _release(release: tuple[int, int] | None) -> str:
    return NONE if release is None else f"{release[0]}.{release[1]}"


def _targets(rule: AnchorRule) -> str:
    if rule.role is not None:
        return f"role `{rule.role}`"
    if not rule.targets:
        return NONE
    return ", ".join(f"`{target}`" for target in rule.targets)


def _anchor_row(rule: AnchorRule) -> str:
    cells = (
        f"`{rule.describe()}`",
        f"`{rule.instance}`",
        rule.kind,
        _targets(rule),
        _release(rule.since),
        _release(rule.until),
        str(rule.expect),
        str(rule.inner_words),
    )
    return "| " + " | ".join(cells) + " |"


def render_anchor_rules() -> str:
    """The anchor-rule table page."""
    lines = [
        "# Anchor rules",
        "",
        "The table lists the static anchor rules for layout recovery without BTF "
        "in the order in which they are defined. A rule applies from `since` up to, but "
        "excluding, `until`. The `expect` column gives the exact number of matches required. "
        "The `inner words` column gives the offset of the matching word from the start "
        "of the member, in pointer-sized words.",
        "",
        "| Rule | Instance | Kind | Targets | Since | Until | Expect | Inner words |",
        "|---|---|---|---|---|---|---|---|",
        *(_anchor_row(rule) for rule in ANCHOR_RULES),
        "",
    ]
    return generated_banner(__file__) + "\n".join(lines)


def member_function_counts(model: AccessorModel) -> dict[tuple[str, str], dict[str, int]]:
    """``{(struct, member): {arch: number of modelled functions whose labels name it}}``."""
    names: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    labelled = (
        (arch, name, label)
        for arch, by_name in model.functions.items()
        for name, function in by_name.items()
        for variant in function.variants
        for label in variant.labels
    )
    for arch, name, label in labelled:
        names[(label.struct, label.member)][arch].add(name)
    return {
        member: {arch: len(functions) for arch, functions in per_arch.items()}
        for member, per_arch in sorted(names.items())
    }


def _kernel_counts(model: AccessorModel, arches: list[str]) -> str:
    counts = {arch: sum(1 for s in model.sources if s.arch == arch) for arch in arches}
    return ", ".join(f"{counts[arch]} {arch}" for arch in arches)


def render_accessor_members(model: AccessorModel) -> str:
    """The accessor-member table page."""
    arches = sorted(model.functions)
    counts = member_function_counts(model)
    header = "| Member | " + " | ".join(f"{arch} functions" for arch in arches) + " |"
    rule = "|---|" + "---:|" * len(arches)
    rows = [
        f"| `{struct}.{member}` | "
        + " | ".join(str(per_arch.get(arch, 0)) for arch in arches)
        + " |"
        for (struct, member), per_arch in counts.items()
    ]
    lines = [
        "# Accessor members",
        "",
        "For each `struct.member` in the bundled accessor model, the table shows how many "
        "kernel functions on each architecture include that member in their modelled "
        "access sequence. Leg B uses the code in the memory image to vote on offsets. "
        "The model supplies no reference offsets. "
        f"Its source kernels are grouped by architecture ({_kernel_counts(model, arches)}).",
        "",
        header,
        rule,
        *rows,
        "",
    ]
    return generated_banner(__file__) + "\n".join(lines)


def render() -> dict[Path, str]:
    return {
        ANCHOR_RULES_PAGE: render_anchor_rules(),
        ACCESSOR_MEMBERS_PAGE: render_accessor_members(load_accessor_model(BUNDLED_MODEL_PATH)),
    }


if __name__ == "__main__":
    sys.exit(run(render, __doc__ or ""))
