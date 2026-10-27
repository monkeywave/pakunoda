"""Tests for the profile-link step of score_layout_leg.run_vol3."""

from __future__ import annotations

from typing import TYPE_CHECKING

import score_layout_leg as sll

if TYPE_CHECKING:
    from pathlib import Path


def _isf(directory: Path, name: str = "gt.isf.json") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("{}", encoding="utf-8")
    return path


def test_fresh_directory_gets_a_resolving_link(tmp_path: Path) -> None:
    isf = _isf(tmp_path / "gt")
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    link = sll._link_profile(sym_dir, isf)
    assert link.is_symlink()
    assert link.resolve() == isf.resolve()


def test_dangling_link_is_replaced(tmp_path: Path) -> None:
    old = _isf(tmp_path / "old")
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / old.name).symlink_to(old.resolve())
    old.unlink()
    new = _isf(tmp_path / "new", old.name)
    link = sll._link_profile(sym_dir, new)
    assert link.resolve() == new.resolve()
    assert link.exists()


def test_correct_link_is_left_alone(tmp_path: Path) -> None:
    isf = _isf(tmp_path / "gt")
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    first = sll._link_profile(sym_dir, isf)
    before = first.lstat().st_ino
    again = sll._link_profile(sym_dir, isf)
    assert again.lstat().st_ino == before
    assert again.resolve() == isf.resolve()
