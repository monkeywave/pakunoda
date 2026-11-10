"""Keep project-management history out of the package's prose.

Docstrings and comments in ``src/pakunoda`` describe what the code does and
why. Roadmap ids, session dates, handoff files and "used to" narratives belong
in the logs, not in the source. These tests scan prose only -- docstrings (any
bare string-literal statement) and ``#`` comment tokens. Runtime string
constants are checked separately, against an explicit allowlist, because some
of them are output that legitimately names an id.

How to use this file during the prose rewrite:

* ``PENDING_PACKAGES`` lists packages that still contain forbidden prose. Their
  test is ``xfail(strict=True)``, so once a package is clean the test XPASSes
  and fails the run until the package is removed from the set.
* ``RATCHETS`` holds today's counts of softer smells. Lower a budget when a
  batch lands; never raise one.

Regex decisions (measured against the tree when this file was written):

* Roadmap ``R`` ids match only ``R16``..``R999``. ``R0``/``R1`` are local
  names in ``recovery/mod_tree.py`` (the two latch roots), ``R3``..``R6`` are
  the research phases the ``--research`` flag exposes, and ``R8``..``R15``
  would collide with x86-64 register names. x86 registers appear in lower
  case today (``r8``, ``r8-r11``) and are never matched, since the pattern is
  case-sensitive. The cost is that roadmap ids R10..R15 go undetected.
* ``A1x`` task ids (``A10``, ``A12``, ``A14b``) are included: the leading
  ``\\b`` stops hex such as ``0xA12`` from matching, and no register or
  architecture name has that shape (``A64`` is not ``A1x``).
* Regime and dump names (``S2``, ``T0``) are not ids and are not matched.
"""

from __future__ import annotations

import ast
import re
from functools import cache
from typing import TYPE_CHECKING

import pytest

from tests.unit._source_index import (
    TOPLEVEL,
    is_docstring_statement,
    load,
    package_of,
    relative,
    source_files,
)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

PACKAGES = (
    "arch",
    "core",
    "generators",
    "parsers",
    "scanners",
    "recovery",
    "symbol_synthesis",
    "pipeline_stages",
    "volatility3",
    "research",
    "vendor",
    TOPLEVEL,
)

# Packages whose prose still carries forbidden patterns. Remove a package as
# soon as its rewrite lands; the strict xfail turns red if you forget.
PENDING_PACKAGES: frozenset[str] = frozenset()

# Ceilings for soft smells, measured on the tree as it stood when this file was
# written. Lower these as batches land; never raise.
RATCHETS = {
    "history_phrases": 0,
    "measured": 78,
    "oversized_docstrings": 78,
    "docstrings_over_25_lines": 6,
}

ROADMAP_ID = re.compile(
    r"\b(?:R(?:1[6-9]|[2-9]\d|\d{3})[a-z]?|A1\d[a-z]?|N5-\d+|DOC-F\d+|OD-\d+|W\d-[A-Z])\b"
)
DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b")
LOG_FILE = re.compile(r"dfrws_(?:roadmap|progress)\.md|SESSION_HANDOFF|research_progress\.md")
HISTORY_MARKER = re.compile(r"\b(?:Moved verbatim|Corrected at|Changed at)\b")
FORBIDDEN = (ROADMAP_ID, DATE, LOG_FILE, HISTORY_MARKER)
RUNTIME_PATTERNS = (ROADMAP_ID, DATE)

HISTORY_PHRASE = re.compile(r"\b(?:previously|used to|no longer|formerly)\b")
MEASURED = re.compile(r"\b[Mm]easured\b")
LONG_DOCSTRING_LINES = 25
MIN_DOCSTRING_BUDGET = 6
MAX_REPORTED = 50

# (file relative to src/pakunoda, enclosing function or assignment target) of
# every runtime string that names a roadmap id or a date. A new entry needs a
# reason: runtime output should not cite the roadmap.
RUNTIME_ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
DefNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


# --------------------------------------------------------------------------
# Source model
# --------------------------------------------------------------------------


@cache
def prose_lines(path: Path) -> tuple[tuple[int, str], ...]:
    """``(line number, text)`` for every docstring line and comment."""
    module = load(path)
    docstring_lines = (
        (first_line + offset, line)
        for first_line, text in module.docstrings
        for offset, line in enumerate(text.splitlines())
    )
    return (*docstring_lines, *module.comments)


def prose_hits(paths: tuple[Path, ...], patterns: tuple[re.Pattern[str], ...]) -> list[str]:
    """``file:line: match`` for every pattern match in the prose of *paths*."""
    return [
        f"{relative(path)}:{line}: {match.group(0)}"
        for path in paths
        for line, text in prose_lines(path)
        for pattern in patterns
        for match in pattern.finditer(text)
    ]


def files_in(package: str) -> tuple[Path, ...]:
    """Modules belonging to *package*."""
    return tuple(p for p in source_files() if package_of(p) == package)


def report(hits: list[str]) -> str:
    """Failure text listing at most ``MAX_REPORTED`` hits."""
    shown = "\n".join(hits[:MAX_REPORTED])
    more = f"\n... and {len(hits) - MAX_REPORTED} more" if len(hits) > MAX_REPORTED else ""
    return f"{len(hits)} hit(s):\n{shown}{more}"


# --------------------------------------------------------------------------
# Ratchet measurements
# --------------------------------------------------------------------------


def iter_defs(tree: ast.Module) -> Iterator[DefNode]:
    """Every function and class in *tree*."""
    for node in ast.walk(tree):
        if isinstance(node, DefNode):
            yield node


def docstring_line_count(node: ast.Module | DefNode) -> int:
    """Lines in *node*'s docstring, 0 when it has none."""
    docstring = ast.get_docstring(node, clean=True)
    return len(docstring.splitlines()) if docstring else 0


def code_statement_count(node: FunctionNode) -> int:
    """Top-level statements in a function body, excluding its docstring."""
    return sum(1 for stmt in node.body if not is_docstring_statement(stmt))


def is_oversized(node: FunctionNode) -> bool:
    """True when the docstring outweighs the code it documents."""
    budget = max(MIN_DOCSTRING_BUDGET, 2 * code_statement_count(node))
    return docstring_line_count(node) > budget


def count_oversized_docstrings() -> list[str]:
    """Functions whose docstring is out of proportion to their body."""
    return [
        f"{relative(path)}:{node.lineno}: {node.name}"
        for path in source_files()
        for node in iter_defs(load(path).tree)
        if isinstance(node, FunctionNode) and is_oversized(node)
    ]


def count_long_docstrings() -> list[str]:
    """Module, class and function docstrings longer than 25 lines."""
    hits = []
    for path in source_files():
        tree = load(path).tree
        for node in (tree, *iter_defs(tree)):
            if docstring_line_count(node) > LONG_DOCSTRING_LINES:
                hits.append(f"{relative(path)}:{getattr(node, 'lineno', 1)}")
    return hits


@cache
def ratchet_measurements() -> dict[str, list[str]]:
    """Current hits for every ratchet."""
    every_file = source_files()
    return {
        "history_phrases": prose_hits(every_file, (HISTORY_PHRASE,)),
        "measured": prose_hits(every_file, (MEASURED,)),
        "oversized_docstrings": count_oversized_docstrings(),
        "docstrings_over_25_lines": count_long_docstrings(),
    }


# --------------------------------------------------------------------------
# Runtime strings
# --------------------------------------------------------------------------


def assignment_target(node: ast.AST) -> str | None:
    """The first named target of an assignment, if *node* is one."""
    targets: list[ast.expr] = []
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, ast.AnnAssign | ast.AugAssign):
        targets = [node.target]
    for target in targets:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
    return None


def owned_strings(node: ast.AST, owner: str) -> Iterator[tuple[str, ast.Constant]]:
    """``(owner, constant)`` for every runtime ``str`` constant under *node*."""
    for child in ast.iter_child_nodes(node):
        if is_docstring_statement(child):
            continue
        if isinstance(child, DefNode):
            prefix = "" if owner.startswith("<") else f"{owner}."
            yield from owned_strings(child, f"{prefix}{child.name}")
            continue
        target = assignment_target(child)
        child_owner = target if target and owner.startswith("<") else owner
        if isinstance(child, ast.Constant) and type(child.value) is str:
            yield child_owner, child
        yield from owned_strings(child, child_owner)


def runtime_id_strings() -> dict[tuple[str, str], list[str]]:
    """Allowlist key -> ``file:line: match`` for runtime strings citing ids."""
    found: dict[tuple[str, str], list[str]] = {}
    for path in source_files():
        for owner, constant in owned_strings(load(path).tree, "<module>"):
            for pattern in RUNTIME_PATTERNS:
                for match in pattern.finditer(str(constant.value)):
                    location = f"{relative(path)}:{constant.lineno}: {match.group(0)}"
                    found.setdefault((relative(path), owner), []).append(location)
    return found


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------


def _package_param(package: str) -> object:
    marks = []
    if package in PENDING_PACKAGES:
        marks.append(pytest.mark.xfail(strict=True, reason="prose rewrite pending"))
    return pytest.param(package, marks=marks, id=package)


@pytest.mark.parametrize("package", [_package_param(p) for p in PACKAGES])
def test_prose_has_no_project_history(package: str) -> None:
    hits = prose_hits(files_in(package), FORBIDDEN)
    assert not hits, f"forbidden prose in {package}: " + report(hits)


def test_every_package_is_parametrised() -> None:
    discovered = {package_of(path) for path in source_files()}
    assert discovered == set(PACKAGES)


def test_pending_packages_are_real() -> None:
    assert set(PENDING_PACKAGES) <= set(PACKAGES)


@pytest.mark.parametrize("name", sorted(RATCHETS))
def test_ratchet_does_not_grow(name: str) -> None:
    hits = ratchet_measurements()[name]
    budget = RATCHETS[name]
    assert len(hits) <= budget, f"{name} grew past {budget}: " + report(hits)


def test_runtime_strings_with_ids_are_allowlisted() -> None:
    found = runtime_id_strings()
    unexpected = sorted(found.keys() - RUNTIME_ALLOWLIST)
    stale = sorted(RUNTIME_ALLOWLIST - found.keys())
    hits = [location for key in unexpected for location in found[key]]
    assert not unexpected, "runtime strings cite ids/dates: " + report(hits)
    assert not stale, f"allowlist entries no longer needed (remove them): {stale}"
