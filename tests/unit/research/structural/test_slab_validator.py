"""Tests for SlabValidator algorithm."""

from __future__ import annotations

import struct
from types import SimpleNamespace

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.research.base import ResearchContext, ResearchMode, ResearchResult
from pakunoda.research.registry import ResearchAlgorithm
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


# ---------------------------------------------------------------------------
# kmem_cache.name is a kernel VA, the name string is found by physical offset
# ---------------------------------------------------------------------------

_PAGE_OFFSET_BASE = 0xFFFF_8880_0000_0000
_NAME_PHYS = 0x1_0000
_CACHE_PHYS = 0x2_0000
_NAME_FIELD_OFFSET = 88  # kmem_cache.name
_OBJECT_SIZE_OFFSET = 24  # kmem_cache.object_size (SLUB)
_OBJECT_SIZE = 9088


class _BytesDump:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset + size > len(self._data):
            raise ValueError("out of bounds")
        return self._data[offset : offset + size]


class _Config:
    research_algorithms = frozenset({"slab_validator"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


def _dump_with_kmem_cache(name_pointer: int) -> bytes:
    """A task_struct name string and a kmem_cache whose .name holds *name_pointer*."""
    data = bytearray(0x4_0000)
    data[_NAME_PHYS : _NAME_PHYS + 12] = b"task_struct\x00"
    struct.pack_into("<I", data, _CACHE_PHYS + _OBJECT_SIZE_OFFSET, _OBJECT_SIZE)
    struct.pack_into("<Q", data, _CACHE_PHYS + _NAME_FIELD_OFFSET, name_pointer)
    return bytes(data)


def _slab_context(data: bytes, page_offset_base: int | None) -> ResearchContext:
    prior: dict[str, list[ResearchResult]] = {}
    if page_offset_base is not None:
        prior["direct_mapping"] = [
            ResearchResult(
                algorithm_name="direct_mapping",
                confidence=0.7,
                evidence=("mock",),
                discovered_symbols={"page_offset_base": page_offset_base},
            )
        ]
    btf_table = SimpleNamespace(structs=[SimpleNamespace(name="task_struct", size=9000)])
    return ResearchContext(
        dump=_BytesDump(data),  # type: ignore[arg-type]
        arch=X86_64Arch(),
        config=_Config(),  # type: ignore[arg-type]
        btf_table=btf_table,  # type: ignore[arg-type]
        prior_research=prior,
    )


def _slab_size(context: ResearchContext) -> object:
    (result,) = SlabValidator()._execute(context)
    return result.validation_report.get("task_struct_slab_size")


class TestNamePointerIsVirtual:
    def test_direct_map_va_of_name_is_matched(self) -> None:
        data = _dump_with_kmem_cache(_NAME_PHYS + _PAGE_OFFSET_BASE)
        assert _slab_size(_slab_context(data, _PAGE_OFFSET_BASE)) == _OBJECT_SIZE

    def test_bare_physical_offset_is_not_a_name_pointer(self) -> None:
        """A word equal to the string's physical offset is not a kernel pointer to it."""
        data = _dump_with_kmem_cache(_NAME_PHYS)
        assert _slab_size(_slab_context(data, _PAGE_OFFSET_BASE)) is None

    def test_no_translation_means_no_probe(self) -> None:
        """Without page_offset_base no VA can be formed, so no size is claimed."""
        data = _dump_with_kmem_cache(_NAME_PHYS + _PAGE_OFFSET_BASE)
        assert _slab_size(_slab_context(data, None)) is None

    def test_runs_after_direct_mapping(self) -> None:
        """Ordered after direct_mapping, whose page_offset_base it reads."""
        assert ResearchAlgorithm.SLAB_VALIDATOR.meta.dependencies == ("direct_mapping",)
