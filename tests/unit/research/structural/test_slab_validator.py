"""Tests for SlabValidator algorithm."""

from __future__ import annotations

from pakunoda.research.base import ResearchMode
from pakunoda.research.structural.slab_validator import _SLAB_CACHE_NAMES, SlabValidator


class TestSlabValidator:
    def test_name(self) -> None:
        validator = SlabValidator()
        assert validator.name == "slab_validator"

    def test_mode(self) -> None:
        validator = SlabValidator()
        assert validator.mode == ResearchMode.VALIDATE

    def test_description(self) -> None:
        validator = SlabValidator()
        assert "slab" in validator.description.lower() or "Slab" in validator.description

    def test_no_dependencies(self) -> None:
        validator = SlabValidator()
        assert validator.dependencies == ()


class TestSlabCacheNames:
    def test_known_cache_names(self) -> None:
        assert len(_SLAB_CACHE_NAMES) >= 10
        names = [n.rstrip(b"\x00").decode() for n in _SLAB_CACHE_NAMES]
        assert "task_struct" in names
        assert "dentry" in names

    def test_all_null_terminated(self) -> None:
        for name in _SLAB_CACHE_NAMES:
            assert name.endswith(b"\x00"), f"{name!r} is not null-terminated"

    def test_all_ascii(self) -> None:
        for name_bytes in _SLAB_CACHE_NAMES:
            name = name_bytes.rstrip(b"\x00")
            name.decode("ascii")  # Should not raise

    def test_expected_names_present(self) -> None:
        names = {n.rstrip(b"\x00").decode() for n in _SLAB_CACHE_NAMES}
        expected = {"task_struct", "mm_struct", "dentry", "pid", "filp"}
        assert expected.issubset(names)
