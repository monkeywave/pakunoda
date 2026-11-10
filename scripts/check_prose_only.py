#!/usr/bin/env python3
"""Prove that a source rewrite touched only prose: docstrings and comments.

Compares a baseline copy of the package (``--base-dir``) with the candidate
tree (``--cand-dir``, default ``src/pakunoda``). Both are normalised by
parsing each module and dropping every bare string-literal statement, so a
rewritten docstring or comment leaves the normalised tree unchanged while any
change to executable code does not.

Three things are deliberately *not* treated as prose:

* docstrings that reach users at runtime -- click command/group help text,
  Volatility plugin class descriptions, and the names in
  ``EXTRA_PROTECTED_DOCSTRINGS``;
* tool pragmas in comments (``# type: ignore``, ``# noqa``, ``# pragma:`` ...),
  which change how linters, type checkers and coverage treat the code;
* any module that reads ``__doc__`` (or calls ``getdoc``) itself -- the tool
  cannot know which docstring that read reaches, so it fails closed.

``--moves`` relaxes the per-file comparison for structural refactors: each
top-level package is compared as a multiset of normalised top-level
definitions, so a function may move between modules as long as its body is
unchanged.

Exit status: 0 when the candidate is prose-only, 1 otherwise.
"""

from __future__ import annotations

import argparse
import ast
import difflib
import io
import re
import sys
import tokenize
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

DEFAULT_CANDIDATE_DIR = Path("src/pakunoda")
MAX_DIFF_LINES = 30
STATEMENT_LIST_FIELDS = ("body", "orelse", "finalbody")
CLICK_DECORATOR_SUFFIXES = ("command", "group")
PLUGIN_BASE_NAME = "PluginInterface"
TOPLEVEL_PACKAGE = "<toplevel>"

# "<path relative to the package root>::<qualified name>" of docstrings that are
# runtime output for a reason the decorator/base-class rules cannot see.
EXTRA_PROTECTED_DOCSTRINGS = frozenset({"generators/isf_validator.py::document_plugin_readiness"})

# Readers of `__doc__` that have been inspected and are known to read only
# protected docstrings. Same key format as above. Empty today.
ALLOWED_DOC_READERS: frozenset[str] = frozenset()

# Pragma comments must keep their exact text. Each alternative requires the
# pragma's own syntax (a colon, or bare `noqa`) so that a prose comment which
# merely begins with "mypy" or "fmt" is not mistaken for one.
PRAGMA_PATTERN = re.compile(
    r"#\s*(?:type:\s*ignore|noqa\b|pragma:|isort:|fmt:|mypy:|pyright:)",
)


@dataclass
class ModuleFacts:
    """What the comparison needs from one source file.

    Only ``normalised_dump`` is computed up front; the indented dump (for a
    mismatch report) and the top-level summary (for ``--moves``) are derived
    from *normalised* on first use.
    """

    normalised: ast.Module
    normalised_dump: str
    protected_docstrings: dict[str, str]
    pragmas: list[str]
    doc_reads: list[str]

    @cached_property
    def pretty_dump(self) -> str:
        return ast.dump(self.normalised, include_attributes=False, indent=1)

    @cached_property
    def _top_level(self) -> tuple[list[tuple[str, str]], list[str]]:
        return summarise_top_level(self.normalised)

    @property
    def top_level_defs(self) -> list[tuple[str, str]]:
        return self._top_level[0]

    @property
    def other_top_level(self) -> list[str]:
        return self._top_level[1]


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------


def is_string_statement(node: ast.stmt) -> bool:
    """True for a bare `str` literal used as a statement (a docstring).

    The same rule as ``tests/unit/_source_index.is_docstring_statement``; this
    script stays self-contained because it runs on arbitrary trees.
    """
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and type(node.value.value) is str
    )


def is_ellipsis_statement(node: ast.stmt) -> bool:
    """True for a bare `...` statement."""
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and node.value.value is Ellipsis
    )


def normalise_statement_list(statements: list[ast.stmt]) -> list[ast.stmt]:
    """Drop string statements; an empty or `...`-only list becomes `pass`."""
    kept = [stmt for stmt in statements if not is_string_statement(stmt)]
    if all(is_ellipsis_statement(stmt) for stmt in kept):
        return [ast.Pass()]
    return kept


def strip_docstrings(tree: ast.AST) -> ast.AST:
    """Normalise every statement list in *tree* in place and return it."""
    for node in ast.walk(tree):
        for name in STATEMENT_LIST_FIELDS:
            statements = getattr(node, name, None)
            if isinstance(statements, list) and statements:
                setattr(node, name, normalise_statement_list(statements))
        if isinstance(node, ast.Module) and not node.body:
            node.body = [ast.Pass()]
    return tree


# --------------------------------------------------------------------------
# Protected docstrings and `__doc__` readers
# --------------------------------------------------------------------------


def final_name(node: ast.expr) -> str:
    """The last dotted component of a name, attribute or call expression."""
    if isinstance(node, ast.Call):
        return final_name(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def is_click_entry_point(node: ast.AST) -> bool:
    """True for a function whose docstring click turns into `--help` text."""
    if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        return False
    return any(
        final_name(decorator).endswith(CLICK_DECORATOR_SUFFIXES)
        for decorator in node.decorator_list
    )


def is_volatility_plugin(node: ast.AST) -> bool:
    """True for a class Volatility describes to users by its docstring."""
    return isinstance(node, ast.ClassDef) and any(
        final_name(base) == PLUGIN_BASE_NAME for base in node.bases
    )


def iter_qualified_defs(tree: ast.Module) -> Iterator[tuple[str, ast.AST]]:
    """Yield `(qualified name, node)` for every function and class."""
    stack: list[tuple[str, ast.AST]] = [("", tree)]
    while stack:
        prefix, parent = stack.pop()
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                qualified = f"{prefix}{child.name}"
                yield qualified, child
                stack.append((f"{qualified}.", child))
            else:
                stack.append((prefix, child))


def collect_protected_docstrings(tree: ast.Module, relative: str) -> dict[str, str]:
    """Map `relative::qualname` to the docstring of each runtime-visible def."""
    protected: dict[str, str] = {}
    for qualified, node in iter_qualified_defs(tree):
        key = f"{relative}::{qualified}"
        if (
            key in EXTRA_PROTECTED_DOCSTRINGS
            or is_click_entry_point(node)
            or is_volatility_plugin(node)
        ):
            protected[key] = ast.get_docstring(node, clean=False) or ""  # type: ignore[arg-type]
    return protected


def enclosing_def_names(tree: ast.Module) -> dict[int, str]:
    """Map `id(node)` to the qualified name of the def that contains it."""
    owners: dict[int, str] = {}
    for qualified, node in iter_qualified_defs(tree):
        for inner in ast.walk(node):
            owners[id(inner)] = qualified
    return owners


def collect_doc_reads(tree: ast.Module, relative: str) -> list[str]:
    """Locations that read `__doc__` or call `getdoc`, as `relative::owner:line`."""
    owners = enclosing_def_names(tree)
    reads = []
    for node in ast.walk(tree):
        name = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)
        if name in {"__doc__", "getdoc"}:
            key = f"{relative}::{owners.get(id(node), '<module>')}"
            if key not in ALLOWED_DOC_READERS:
                reads.append(f"{key}:{node.lineno}")  # type: ignore[attr-defined]
    return reads


# --------------------------------------------------------------------------
# Pragmas
# --------------------------------------------------------------------------


def collect_pragmas(source: str) -> list[str]:
    """Every pragma in comment order, with all whitespace removed."""
    pragmas = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        for match in PRAGMA_PATTERN.finditer(token.string):
            tail = token.string[match.start() :].split("#", 2)[1]
            pragmas.append("#" + "".join(tail.split()))
    return pragmas


# --------------------------------------------------------------------------
# Per-module facts
# --------------------------------------------------------------------------


def summarise_top_level(tree: ast.Module) -> tuple[list[tuple[str, str]], list[str]]:
    """Split a normalised module into named definitions and everything else."""
    definitions = []
    others = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            definitions.append((node.name, ast.dump(node, include_attributes=False)))
        elif not isinstance(node, ast.Pass):
            others.append(ast.unparse(node).splitlines()[0])
    return definitions, others


def analyse_module(path: Path, relative: str) -> ModuleFacts:
    """Parse *path* once and extract every fact the comparison uses."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    protected = collect_protected_docstrings(tree, relative)
    doc_reads = collect_doc_reads(tree, relative)
    normalised = strip_docstrings(tree)
    assert isinstance(normalised, ast.Module)
    return ModuleFacts(
        normalised=normalised,
        normalised_dump=ast.dump(normalised, include_attributes=False),
        protected_docstrings=protected,
        pragmas=collect_pragmas(source),
        doc_reads=doc_reads,
    )


def python_files(root: Path) -> dict[str, Path]:
    """Relative POSIX path -> file, for every `.py` under *root*."""
    return {
        path.relative_to(root).as_posix(): path
        for path in sorted(root.rglob("*.py"))
        if "__pycache__" not in path.parts
    }


def analyse_tree(
    root: Path, only: frozenset[str] | set[str] = frozenset()
) -> dict[str, ModuleFacts]:
    """Facts for every Python module under *root* (only those in *only*, when given)."""
    return {
        relative: analyse_module(path, relative)
        for relative, path in python_files(root).items()
        if not only or relative in only
    }


# --------------------------------------------------------------------------
# Reporting helpers
# --------------------------------------------------------------------------


def first_diff_lines(before: str, after: str, limit: int = MAX_DIFF_LINES) -> list[str]:
    """The first *limit* lines of a unified diff of two dumps."""
    diff = difflib.unified_diff(
        before.splitlines(), after.splitlines(), "base", "candidate", lineterm="", n=1
    )
    return list(diff)[:limit]


def compare_docstring_maps(base: dict[str, str], cand: dict[str, str], label: str) -> list[str]:
    """Problems with protected docstrings, one line each."""
    problems = []
    for key in sorted(base.keys() | cand.keys()):
        if base.get(key) != cand.get(key):
            problems.append(f"{label}: runtime docstring changed: {key}")
    return problems


def doc_read_problems(facts: dict[str, ModuleFacts]) -> list[str]:
    """Fail-closed messages for every unvetted `__doc__` reader."""
    return [
        f"FAIL reads __doc__ at runtime (add to ALLOWED_DOC_READERS once vetted): {read}"
        for module in facts.values()
        for read in module.doc_reads
    ]


# --------------------------------------------------------------------------
# Default mode: file by file
# --------------------------------------------------------------------------


def compare_module(relative: str, base: ModuleFacts, cand: ModuleFacts) -> list[str]:
    """Every reason *cand* is not a prose-only rewrite of *base*."""
    problems = []
    if base.normalised_dump != cand.normalised_dump:
        problems.append(f"FAIL {relative}: code changed")
        problems.extend(
            f"    {line}" for line in first_diff_lines(base.pretty_dump, cand.pretty_dump)
        )
    if base.pragmas != cand.pragmas:
        problems.append(f"FAIL {relative}: pragmas changed")
        problems.extend(
            f"    {line}"
            for line in first_diff_lines("\n".join(base.pragmas), "\n".join(cand.pragmas))
        )
    problems.extend(
        f"FAIL {line}"
        for line in compare_docstring_maps(
            base.protected_docstrings, cand.protected_docstrings, relative
        )
    )
    return problems


def check_per_file(base: dict[str, ModuleFacts], cand: dict[str, ModuleFacts]) -> list[str]:
    """Default-mode comparison; returns failure lines."""
    problems = []
    for relative in sorted(base.keys() - cand.keys()):
        problems.append(f"FAIL file removed or renamed: {relative}")
    for relative in sorted(cand.keys() - base.keys()):
        problems.append(f"FAIL file added or renamed: {relative}")
    for relative in sorted(base.keys() & cand.keys()):
        problems.extend(compare_module(relative, base[relative], cand[relative]))
    return problems


# --------------------------------------------------------------------------
# --moves mode: definition multisets per top-level package
# --------------------------------------------------------------------------


def package_of(relative: str) -> str:
    """`core/x.py` -> `core`; `cli.py` -> the top-level bucket."""
    head, _, rest = relative.partition("/")
    return head if rest else TOPLEVEL_PACKAGE


DefIndex = dict[str, dict[str, Counter[str]]]


def index_definitions(facts: dict[str, ModuleFacts]) -> DefIndex:
    """package -> definition name -> multiset of normalised dumps."""
    index: DefIndex = defaultdict(lambda: defaultdict(Counter))
    for relative, module in facts.items():
        for name, dump in module.top_level_defs:
            index[package_of(relative)][name][dump] += 1
    return index


@dataclass
class MoveReport:
    """Outcome of the `--moves` comparison."""

    failures: list[str] = field(default_factory=list)
    info: list[str] = field(default_factory=list)


def unmatched(left: Counter[str], right: Counter[str]) -> Counter[str]:
    """Dumps in *left* that *right* does not account for."""
    return left - right


def compare_package(
    package: str, base: dict[str, Counter[str]], cand: dict[str, Counter[str]]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """(vanished, appeared) as (package, name, dump) triples."""
    vanished: list[tuple[str, str, str]] = []
    appeared: list[tuple[str, str, str]] = []
    for name in base.keys() | cand.keys():
        old, new = base.get(name, Counter()), cand.get(name, Counter())
        vanished.extend((package, name, dump) for dump in unmatched(old, new).elements())
        appeared.extend((package, name, dump) for dump in unmatched(new, old).elements())
    return vanished, appeared


def reconcile_cross_package(
    vanished: list[tuple[str, str, str]], appeared: list[tuple[str, str, str]]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]], list[str]]:
    """Pair identical definitions that moved between packages."""
    remaining_appeared = list(appeared)
    still_vanished, moved = [], []
    for package, name, dump in vanished:
        match = next(
            (item for item in remaining_appeared if item[1] == name and item[2] == dump), None
        )
        if match is None:
            still_vanished.append((package, name, dump))
        else:
            remaining_appeared.remove(match)
            moved.append(f"INFO moved across packages: {name} ({package} -> {match[0]})")
    return still_vanished, remaining_appeared, moved


def classify_unmatched(
    vanished: list[tuple[str, str, str]],
    appeared: list[tuple[str, str, str]],
    allowed: set[str],
) -> MoveReport:
    """Turn unmatched definitions into changed/vanished/appeared lines."""
    report = MoveReport()
    appeared_keys = {(package, name) for package, name, _ in appeared}
    for package, name, _ in vanished:
        verdict = "changed" if (package, name) in appeared_keys else "vanished"
        line = f"{verdict}: {package}::{name}"
        target = report.info if name in allowed else report.failures
        target.append(("ALLOWED " if name in allowed else "FAIL ") + line)
    vanished_keys = {(package, name) for package, name, _ in vanished}
    for package, name, _ in appeared:
        if (package, name) not in vanished_keys:
            report.info.append(f"INFO appeared: {package}::{name}")
    return report


def other_statement_info(base: dict[str, ModuleFacts], cand: dict[str, ModuleFacts]) -> list[str]:
    """Imports and module-level assignments that differ, as information only."""

    def collect(facts: dict[str, ModuleFacts]) -> Counter[str]:
        return Counter(line for module in facts.values() for line in module.other_top_level)

    old, new = collect(base), collect(cand)
    lines = [f"INFO module-level statement removed: {s}" for s in sorted((old - new).elements())]
    lines += [f"INFO module-level statement added: {s}" for s in sorted((new - old).elements())]
    return lines


def tree_wide_checks(base: dict[str, ModuleFacts], cand: dict[str, ModuleFacts]) -> list[str]:
    """Pragmas and runtime docstrings, compared without regard to file."""

    def pragmas(facts: dict[str, ModuleFacts]) -> Counter[str]:
        return Counter(p for module in facts.values() for p in module.pragmas)

    def docstrings(facts: dict[str, ModuleFacts]) -> dict[str, str]:
        return {
            key.split("::", 1)[1]: text
            for module in facts.values()
            for key, text in module.protected_docstrings.items()
        }

    problems = []
    if pragmas(base) != pragmas(cand):
        diff = (pragmas(base) - pragmas(cand)) + (pragmas(cand) - pragmas(base))
        problems.append(f"FAIL pragmas changed: {sorted(diff)}")
    problems += [
        f"FAIL {line}"
        for line in compare_docstring_maps(docstrings(base), docstrings(cand), "tree")
    ]
    return problems


def check_moves(
    base: dict[str, ModuleFacts], cand: dict[str, ModuleFacts], allowed: set[str]
) -> MoveReport:
    """`--moves` comparison across the whole package."""
    base_index, cand_index = index_definitions(base), index_definitions(cand)
    vanished, appeared = [], []
    for package in sorted(base_index.keys() | cand_index.keys()):
        lost, gained = compare_package(
            package, base_index.get(package, {}), cand_index.get(package, {})
        )
        vanished += lost
        appeared += gained
    vanished, appeared, moved = reconcile_cross_package(vanished, appeared)
    report = classify_unmatched(vanished, appeared, allowed)
    report.info = moved + report.info + other_statement_info(base, cand)
    report.failures += tree_wide_checks(base, cand)
    return report


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def parse_args(argv: Iterable[str] | None) -> argparse.Namespace:
    """Command-line options."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-dir", type=Path, required=True, help="baseline package root")
    parser.add_argument(
        "--cand-dir", type=Path, default=DEFAULT_CANDIDATE_DIR, help="candidate package root"
    )
    parser.add_argument(
        "--moves", action="store_true", help="compare definitions per package, not per file"
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="NAME",
        help="(--moves) tolerate this definition changing or vanishing; repeatable",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="RELPATH",
        help="(per-file) compare only these package-relative files; repeatable",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def run(
    base_dir: Path,
    cand_dir: Path,
    moves: bool,
    allowed: set[str],
    only: frozenset[str] | set[str] = frozenset(),
) -> int:
    """Run the comparison, print the report, and return the exit status.

    *only* restricts the per-file comparison to the named files, so a batch can
    be checked while other files in the tree are being changed by other work.
    """
    base, cand = analyse_tree(base_dir, only), analyse_tree(cand_dir, only)
    failures = doc_read_problems(base) + doc_read_problems(cand)
    if moves:
        report = check_moves(base, cand, allowed)
        failures += report.failures
        for line in report.info:
            print(line)
    else:
        failures += check_per_file(base, cand)
    for line in failures:
        print(line)
    if any(line.startswith("FAIL") for line in failures):
        return 1
    mode = "moves" if moves else "per-file"
    print(f"OK: {len(cand)} modules prose-only ({mode} mode)")
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    """Entry point."""
    args = parse_args(argv)
    return run(args.base_dir, args.cand_dir, args.moves, set(args.allow), set(args.only))


if __name__ == "__main__":
    sys.exit(main())
