"""One cached, parsed view of ``src/pakunoda`` for the prose guards.

``test_source_hygiene.py`` and ``_prose_refs.py`` (``test_prose_references.py``)
both read every module's docstrings and comments; this module lists, reads,
parses and tokenises each file once per test session.

Prose is docstrings and ``#`` comment tokens. A docstring is *any* bare
string-literal statement (`is_docstring_statement`), not only the first one in a
body. ``scripts/check_prose_only.py`` applies the same rule but keeps its own
copy, because it runs as a CLI on arbitrary trees.
"""

from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass
from functools import cache
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[2] / "src" / "pakunoda"
TOPLEVEL = "toplevel"


@dataclass(frozen=True)
class SourceFile:
    """One module's text, syntax tree and prose fragments."""

    source: str
    tree: ast.Module
    #: ``(first line, text)`` of every bare string statement, in ``ast.walk`` order.
    docstrings: tuple[tuple[int, str], ...]
    #: ``(line, text)`` of every ``#`` comment token, in source order.
    comments: tuple[tuple[int, str], ...]


def is_docstring_statement(node: ast.AST) -> bool:
    """True for a bare ``str`` literal used as a statement."""
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and type(node.value.value) is str
    )


def docstring_constant(node: ast.AST) -> ast.Constant | None:
    """The literal of a bare string statement, else ``None``."""
    return node.value if is_docstring_statement(node) else None  # type: ignore[attr-defined]


@cache
def source_files() -> tuple[Path, ...]:
    """Every module in the package, sorted, ``__pycache__`` excluded."""
    return tuple(p for p in sorted(PACKAGE_ROOT.rglob("*.py")) if "__pycache__" not in p.parts)


def relative(path: Path) -> str:
    """Path relative to the package root, POSIX style."""
    return path.relative_to(PACKAGE_ROOT).as_posix()


def package_of(path: Path) -> str:
    """The top-level subpackage of *path*, or ``toplevel``."""
    parts = path.relative_to(PACKAGE_ROOT).parts
    return parts[0] if len(parts) > 1 else TOPLEVEL


def _docstrings(tree: ast.Module) -> tuple[tuple[int, str], ...]:
    return tuple(
        (node.lineno, node.value.value)  # type: ignore[attr-defined]
        for node in ast.walk(tree)
        if is_docstring_statement(node)
    )


def _comments(source: str) -> tuple[tuple[int, str], ...]:
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    return tuple(
        (token.start[0], token.string) for token in tokens if token.type == tokenize.COMMENT
    )


@cache
def load(path: Path) -> SourceFile:
    """Read, parse and tokenise *path* once."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    return SourceFile(source, tree, _docstrings(tree), _comments(source))
