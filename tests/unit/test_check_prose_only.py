"""Tests for scripts/check_prose_only.py, the prose-only rewrite guard."""

from __future__ import annotations

import importlib.util
import sys
import textwrap
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_prose_only.py"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_prose_only", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check = _load_script()

BASE_MODULE = '''\
"""Module docstring."""

import click


def helper(x: int) -> int:
    """Double *x*."""
    # explain the doubling
    return x * 2  # type: ignore[no-any-return]


def stub() -> None:
    """Only a docstring."""


def greet(name: str) -> str:
    return f"hello {name}"


@click.command()
def cli() -> None:
    """Shown by --help."""
    print(helper(1))
'''


def _write_tree(root: Path, files: dict[str, str]) -> Path:
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source), encoding="utf-8")
    return root


def _run(tmp_path: Path, base: dict[str, str], cand: dict[str, str], *flags: str) -> int:
    base_dir = _write_tree(tmp_path / "base", base)
    cand_dir = _write_tree(tmp_path / "cand", cand)
    return int(check.main(["--base-dir", str(base_dir), "--cand-dir", str(cand_dir), *flags]))


def _rewrite(old: str, new: str) -> dict[str, str]:
    assert old in BASE_MODULE
    return {"core/mod.py": BASE_MODULE.replace(old, new)}


BASE = {"core/mod.py": BASE_MODULE}


def test_docstring_rewrite_is_ok(tmp_path: Path) -> None:
    cand = _rewrite('"""Double *x*."""', '"""Return twice the input.\n\n    More prose.\n    """')
    assert _run(tmp_path, BASE, cand) == 0


def test_comment_rewrite_is_ok(tmp_path: Path) -> None:
    cand = _rewrite("# explain the doubling", "# a different explanation")
    assert _run(tmp_path, BASE, cand) == 0


def test_code_change_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cand = _rewrite("return x * 2", "return x * 3")
    assert _run(tmp_path, BASE, cand) == 1
    assert "FAIL core/mod.py: code changed" in capsys.readouterr().out


def test_removed_pragma_fails(tmp_path: Path) -> None:
    cand = _rewrite("  # type: ignore[no-any-return]", "")
    assert _run(tmp_path, BASE, cand) == 1


def test_click_help_docstring_change_fails(tmp_path: Path) -> None:
    cand = _rewrite('"""Shown by --help."""', '"""Different help."""')
    assert _run(tmp_path, BASE, cand) == 1


def test_fstring_change_fails(tmp_path: Path) -> None:
    cand = _rewrite('f"hello {name}"', 'f"hi {name}"')
    assert _run(tmp_path, BASE, cand) == 1


@pytest.mark.parametrize("body", ["pass", "...", '"""Other words."""\n    pass'])
def test_docstring_only_body_equals_pass_and_ellipsis(tmp_path: Path, body: str) -> None:
    cand = _rewrite('"""Only a docstring."""', body)
    assert _run(tmp_path, BASE, cand) == 0


def test_added_file_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, BASE, {**BASE, "core/new.py": "X = 1\n"}) == 1


def test_doc_reader_fails_closed(tmp_path: Path) -> None:
    reader = {"core/r.py": "def f() -> str:\n    return f.__doc__ or ''\n"}
    assert _run(tmp_path, {**BASE, **reader}, {**BASE, **reader}) == 1


def test_moved_function_is_ok_in_moves_mode(tmp_path: Path) -> None:
    base = {"core/a.py": "def f() -> int:\n    return 1\n", "core/b.py": "Y = 2\n"}
    cand = {
        "core/a.py": "from core.b import f\n",
        "core/b.py": 'Y = 2\n\n\ndef f() -> int:\n    """Moved."""\n    return 1\n',
    }
    assert _run(tmp_path, base, cand, "--moves") == 0


def test_move_across_packages_is_ok_in_moves_mode(tmp_path: Path) -> None:
    base = {"core/a.py": "def f() -> int:\n    return 1\n", "util.py": "Y = 2\n"}
    cand = {"core/a.py": "Y = 3\n", "util.py": "def f() -> int:\n    return 1\n"}
    assert _run(tmp_path, base, cand, "--moves") == 0


def test_changed_function_fails_in_moves_mode(tmp_path: Path) -> None:
    base = {"core/a.py": "def f() -> int:\n    return 1\n", "core/b.py": "Y = 2\n"}
    cand = {"core/a.py": "Y = 0\n", "core/b.py": "def f() -> int:\n    return 2\n"}
    assert _run(tmp_path, base, cand, "--moves") == 1


def test_allow_tolerates_named_change_in_moves_mode(tmp_path: Path) -> None:
    base = {"core/a.py": "def f() -> int:\n    return 1\n"}
    cand = {"core/a.py": "def f() -> int:\n    return 2\n"}
    assert _run(tmp_path, base, cand, "--moves", "--allow", "f") == 0


def test_prose_comment_starting_with_tool_name_is_not_a_pragma() -> None:
    assert check.collect_pragmas("x = 1  # mypy cannot see this\n") == []
    assert check.collect_pragmas("x = 1  # noqa: E501\n") == ["#noqa:E501"]
