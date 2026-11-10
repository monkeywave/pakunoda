"""Extract dotted code references from package prose and resolve them.

Used by ``test_prose_references.py``; the rules are documented there. Files
are listed, parsed and tokenised once, by `_source_index`.
"""

from __future__ import annotations

import ast
import enum
import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
from typing import TYPE_CHECKING

from tests.unit._source_index import (
    PACKAGE_ROOT,
    docstring_constant,
    load,
    relative,
    source_files,
)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

_BACKTICKED = re.compile(r"(`{1,2})([^`\n]+?)\1")
_BARE_PACKAGE_PATH = re.compile(r"(?<![\w./`])pakunoda(?:\.[A-Za-z_]\w*)+")
_DOTTED = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CALL_SUFFIX = re.compile(r"\(.*\)$")
_FILE_SUFFIXES = frozenset(
    {
        "py",
        "md",
        "json",
        "c",
        "h",
        "S",
        "gz",
        "txt",
        "toml",
        "yaml",
        "yml",
        "lime",
        "raw",
        "elf",
        "img",
        "map",
        "isf",
        "cfg",
        "ini",
        "ko",
        "so",
    }
)
_EXTERNAL_BASES: dict[str, type] = {
    "Enum": enum.Enum,
    "IntEnum": enum.IntEnum,
    "Flag": enum.Flag,
    "IntFlag": enum.IntFlag,
    "NamedTuple": tuple,
    "Exception": Exception,
    "ValueError": ValueError,
    "RuntimeError": RuntimeError,
    "dict": dict,
    "str": str,
    "int": int,
}
_ENUM_MEMBER_ATTRIBUTES = frozenset({"name", "value"})
#: Module basenames that no longer exist; any reference rooted there is stale.
RETIRED_MODULES = frozenset({"data_symbols"})
#: Pakunoda module basenames that are also kernel symbols (``init_mm.pgd``).
KERNEL_SYMBOL_ROOTS = frozenset(
    {"init_task", "init_mm", "modules", "xarray", "kobject", "idt_descr"}
)
#: Roots naming the Volatility 3 framework, not ``pakunoda.volatility3``.
FOREIGN_ROOTS = frozenset({"volatility3", "automagic"})
#: Vol3 framework modules named from inside pakunoda's Vol3 adapter.
VOL3_MODULES = frozenset({"constants", "symbols", "layers", "framework"})
_INSTANCE_ROOTS = frozenset(
    {
        "self",
        "cls",
        "result",
        "config",
        "arch",
        "args",
        "kwargs",
        "ctx",
        "context",
        "dump",
        "store",
        "os",
        "sys",
        "re",
        "struct",
        "json",
        "np",
        "pytest",
        "typing",
        "collections",
        "functools",
        "itertools",
        "math",
    }
)


@dataclass(frozen=True)
class ProseReference:
    """A dotted code reference found in a docstring or comment."""

    relative_file: str
    line: int
    reference: str


@dataclass
class _Scope:
    """Names defined in a module or class body (imports included)."""

    members: set[str] = field(default_factory=set)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    imported: dict[str, str] = field(default_factory=dict)


@dataclass
class CodeIndex:
    """Every module, top-level name and class member under ``pakunoda``."""

    modules: dict[str, _Scope] = field(default_factory=dict)
    class_members: dict[int, set[str]] = field(default_factory=dict)
    class_bases: dict[int, list[str]] = field(default_factory=dict)
    runtime_strings: set[str] = field(default_factory=set)
    #: Every member name of every class (instance attributes included).
    attribute_names: set[str] = field(default_factory=set)
    top_level: dict[str, list[tuple[str, str]]] = field(default_factory=lambda: defaultdict(list))

    def module_candidates(self, dotted: str) -> list[str]:
        """Modules whose dotted path equals ``dotted`` or ends with it."""
        return [name for name in self.modules if name == dotted or name.endswith("." + dotted)]

    def is_known_root(self, segment: str) -> bool:
        """True when ``segment`` names a pakunoda module or top-level def."""
        return bool(self.module_candidates(segment)) or segment in self.top_level


def module_name(path: Path) -> str:
    """``core/memory_dump.py`` -> ``core.memory_dump``; packages drop ``__init__``."""
    parts = list(path.relative_to(PACKAGE_ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _target_names(node: ast.AST) -> Iterator[str]:
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, ast.Tuple | ast.List):
        for element in node.elts:
            yield from _target_names(element)


def _assigned_names(statement: ast.stmt) -> Iterator[str]:
    match statement:
        case ast.Assign(targets=targets):
            for target in targets:
                yield from _target_names(target)
        case ast.AnnAssign(target=target) | ast.AugAssign(target=target):
            yield from _target_names(target)
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
            yield name
        case ast.ClassDef(name=name):
            yield name


def _self_attributes(class_node: ast.ClassDef) -> Iterator[str]:
    for node in ast.walk(class_node):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in {"self", "cls"}
            and isinstance(node.ctx, ast.Store)
        ):
            yield node.attr


def _flat_body(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Statements of a body, descending into ``if``/``try`` blocks."""
    for statement in body:
        if isinstance(statement, ast.If):
            yield from _flat_body(statement.body)
            yield from _flat_body(statement.orelse)
        elif isinstance(statement, ast.Try):
            for block in (statement.body, statement.orelse, statement.finalbody):
                yield from _flat_body(block)
            for handler in statement.handlers:
                yield from _flat_body(handler.body)
        else:
            yield statement


def _index_class(index: CodeIndex, node: ast.ClassDef) -> None:
    members = set(_self_attributes(node))
    for statement in _flat_body(node.body):
        members.update(_assigned_names(statement))
        if isinstance(statement, ast.ClassDef):
            _index_class(index, statement)
    index.class_members[id(node)] = members
    index.attribute_names.update(members)
    index.class_bases[id(node)] = [ast.unparse(base) for base in node.bases]


def _index_module(index: CodeIndex, name: str, tree: ast.Module) -> None:
    scope = _Scope()
    for statement in _flat_body(tree.body):
        for defined in _assigned_names(statement):
            scope.members.add(defined)
            index.top_level[defined].append((name, defined))
        if isinstance(statement, ast.ClassDef):
            scope.classes[statement.name] = statement
            _index_class(index, statement)
        if isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                local = alias.asname or alias.name
                scope.members.add(local)
                scope.imported[local] = alias.name
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                scope.members.add(alias.asname or alias.name.split(".")[0])
    index.modules[name] = scope


def _dotted_runtime_strings(tree: ast.Module) -> Iterator[str]:
    """Dotted tokens inside non-docstring string literals (output keys)."""
    docstrings = {id(docstring_constant(node)) for node in ast.walk(tree)}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
        ):
            yield from _DOTTED.findall(node.value)


@cache
def build_index() -> CodeIndex:
    """Parse every package module once."""
    index = CodeIndex()
    for path in source_files():
        tree = load(path).tree
        _index_module(index, module_name(path), tree)
        index.runtime_strings.update(_dotted_runtime_strings(tree))
    return index


def _base_name(base: str) -> str:
    return base.split("[")[0].split(".")[-1]


def _find_classes(index: CodeIndex, name: str) -> list[ast.ClassDef]:
    return [
        index.modules[module].classes[name]
        for module, _defined in index.top_level.get(name, [])
        if name in index.modules[module].classes
    ]


def _class_has(
    index: CodeIndex, node: ast.ClassDef, attr: str, seen: set[int]
) -> list[ast.ClassDef | None]:
    """Resolve ``attr`` on a class (and its pakunoda bases)."""
    if id(node) in seen:
        return []
    seen.add(id(node))
    if attr in index.class_members[id(node)]:
        nested: list[ast.ClassDef | None] = [
            child for child in node.body if isinstance(child, ast.ClassDef) and child.name == attr
        ]
        return nested or [None]
    found: list[ast.ClassDef | None] = []
    for base in index.class_bases[id(node)]:
        for base_node in _find_classes(index, _base_name(base)):
            found.extend(_class_has(index, base_node, attr, seen))
    if not found and any(
        attr in dir(_EXTERNAL_BASES.get(_base_name(base), object))
        or ("Enum" in base and attr in _ENUM_MEMBER_ATTRIBUTES)
        for base in index.class_bases[id(node)]
    ):
        return [None]
    return found


def _resolve_in_class(index: CodeIndex, node: ast.ClassDef, rest: list[str]) -> bool:
    if not rest:
        return True
    for target in _class_has(index, node, rest[0], set()):
        if target is None or _resolve_in_class(index, target, rest[1:]):
            return True
    return False


def _resolve_in_module(index: CodeIndex, module: str, rest: list[str]) -> bool:
    if not rest:
        return True
    head, tail = rest[0], rest[1:]
    submodule = f"{module}.{head}" if module else head
    if submodule in index.modules and _resolve_in_module(index, submodule, tail):
        return True
    scope = index.modules[module]
    if head in scope.classes:
        return _resolve_in_class(index, scope.classes[head], tail)
    if head in scope.imported:
        target = scope.imported[head]
        if tail and target in index.top_level:
            return _resolve_top_level(index, [target, *tail])
        return True
    if head in scope.members:
        return True
    return _resolve_loosely(index, module, rest)


def _resolve_loosely(index: CodeIndex, module: str, rest: list[str]) -> bool:
    """``module.method`` via a class of the module; ``package.name`` via a submodule."""
    scope = index.modules[module]
    if any(_resolve_in_class(index, node, rest) for node in scope.classes.values()):
        return True
    return any(
        rest[0] in index.modules[inner].members and _resolve_in_module(index, inner, rest)
        for inner in index.modules
        if inner.startswith(f"{module}.")
    )


def _resolve_top_level(index: CodeIndex, segments: list[str]) -> bool:
    return any(
        _resolve_in_module(index, module, segments)
        for module, _name in index.top_level.get(segments[0], [])
    )


def resolves(index: CodeIndex, reference: str) -> bool:
    """True when some module-prefix or top-level interpretation exists."""
    segments = reference.removeprefix("pakunoda.").split(".")
    if segments[0] in RETIRED_MODULES:
        return False
    if reference.startswith("pakunoda.") and _resolve_in_module(index, "", segments):
        return True
    for split in range(len(segments), 0, -1):
        prefix, rest = ".".join(segments[:split]), segments[split:]
        for module in index.module_candidates(prefix):
            if _resolve_in_module(index, module, rest):
                return True
    return _resolve_top_level(index, segments)


def _is_plain_attribute(segment: str) -> bool:
    return segment.islower() and not segment.startswith("_")


def is_homonym(index: CodeIndex, found: ProseReference) -> bool:
    """A module-named root used as a variable, kernel symbol or Vol3 module."""
    segments = found.reference.split(".")
    root, attribute = segments[0], segments[1]
    if root in FOREIGN_ROOTS or (
        found.relative_file.startswith("volatility3/") and root in VOL3_MODULES
    ):
        return True
    if found.reference in index.runtime_strings:
        return True
    if root in index.top_level or not _is_plain_attribute(attribute):
        return False
    return root in KERNEL_SYMBOL_ROOTS or attribute in index.attribute_names


def _normalise(token: str) -> str | None:
    """Reduce a backticked token to a dotted path, or ``None`` to skip it."""
    token = _CALL_SUFFIX.sub("", token.strip()).rstrip(".")
    if not _DOTTED.fullmatch(token):
        return None
    segments = token.split(".")
    if segments[-1] in _FILE_SUFFIXES or segments[0] in _INSTANCE_ROOTS:
        return None
    return token


def candidate_references(text: str) -> Iterator[tuple[int, str]]:
    """``(line offset, reference)`` for each dotted path in a prose fragment."""
    for match in _BACKTICKED.finditer(text):
        normalised = _normalise(match.group(2))
        if normalised is not None:
            yield text.count("\n", 0, match.start()), normalised
    for match in _BARE_PACKAGE_PATH.finditer(text):
        normalised = _normalise(match.group(0))
        if normalised is not None:
            yield text.count("\n", 0, match.start()), normalised


def prose_references(path: Path) -> Iterator[ProseReference]:
    """Every candidate reference in one file's docstrings and comments."""
    module = load(path)
    for first_line, text in (*module.docstrings, *module.comments):
        for offset, reference in candidate_references(text):
            yield ProseReference(relative(path), first_line + offset, reference)


def checked_references(index: CodeIndex) -> Iterator[ProseReference]:
    """References rooted at a pakunoda module/def name that are not homonyms."""
    for path in source_files():
        for found in prose_references(path):
            explicit = found.reference.startswith("pakunoda.")
            root = found.reference.removeprefix("pakunoda.").split(".")[0]
            known = index.is_known_root(root) or root in RETIRED_MODULES
            if explicit or (known and not is_homonym(index, found)):
                yield found
