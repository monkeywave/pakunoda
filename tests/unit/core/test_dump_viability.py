"""Tests for the dump content viability pre-flight."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.core.dump_viability import (
    _CHUNK_SIZE,
    ENOUGH_DISTINCT,
    PAGE_SIZE,
    DumpViability,
    _describe_prefix,
    _split_pages,
    _whole_page_ranges,
    assess_dump_viability,
)
from pakunoda.core.memory_dump import MemoryDump
from tests.conftest import lime_header

if TYPE_CHECKING:
    from pathlib import Path

# ── helpers ──────────────────────────────────────────────────────────


def _page(payload: bytes) -> bytes:
    """One page whose first bytes are ``payload`` and the rest zero."""
    return payload + b"\x00" * (PAGE_SIZE - len(payload))


def _sentinel_pages(count: int, marker: bytes = b"rogue\x00") -> bytes:
    """A capture whose tool wrote the same placeholder for every frame."""
    return _page(marker) * count


def _varied_pages(count: int, first: int = 1) -> bytes:
    """A dump where every page differs, as a real memory image does.

    Numbering starts at 1 so no generated page is accidentally all-zero --
    that would make a "varied" page indistinguishable from an unwritten one.
    """
    return b"".join(
        _page(struct.pack("<I", first + i) * 64) for i in range(count)
    )


def _write_dump(tmp_path: Path, data: bytes, name: str = "d.raw") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _assess(tmp_path: Path, data: bytes, name: str = "d.raw") -> DumpViability:
    with MemoryDump(_write_dump(tmp_path, data, name)) as dump:
        return assess_dump_viability(dump)


# ── content-free dumps are rejected ──────────────────────────────────


@pytest.fixture(scope="module")
def sentinel_verdict(tmp_path_factory: pytest.TempPathFactory) -> DumpViability:
    """One assessment of a 64-page placeholder dump, shared by its assertions."""
    return _assess(tmp_path_factory.mktemp("sentinel"), _sentinel_pages(64))


def test_uniform_sentinel_dump_is_not_viable(
    sentinel_verdict: DumpViability,
) -> None:
    assert sentinel_verdict.is_viable is False
    assert sentinel_verdict.distinct_pages == 1
    assert sentinel_verdict.pages_examined == 64


def test_reason_names_the_placeholder_bytes(
    sentinel_verdict: DumpViability,
) -> None:
    """The message must identify what the tool wrote, not what was missing."""
    assert sentinel_verdict.reason is not None
    assert "rogue" in sentinel_verdict.reason
    assert "72 6f 67 75 65" in sentinel_verdict.reason
    assert "all 64 of its" in sentinel_verdict.reason


def test_reason_does_not_blame_the_kernel(
    sentinel_verdict: DumpViability,
) -> None:
    assert sentinel_verdict.reason is not None
    assert "failed acquisition" in sentinel_verdict.reason
    assert "Re-acquire" in sentinel_verdict.reason


def test_all_zero_dump_is_not_viable(tmp_path: Path) -> None:
    result = _assess(tmp_path, b"\x00" * (PAGE_SIZE * 64))
    assert result.is_viable is False
    assert result.reason is not None
    assert "all zero" in result.reason


def test_rejection_survives_chunk_boundaries(tmp_path: Path) -> None:
    """A dump larger than one read chunk is still compared end to end."""
    result = _assess(tmp_path, _sentinel_pages(3000))
    assert result.is_viable is False
    assert result.pages_examined == 3000


# ── dumps with any content at all are accepted ───────────────────────


def test_varied_dump_is_viable(tmp_path: Path) -> None:
    result = _assess(tmp_path, _varied_pages(64))
    assert result.is_viable is True
    assert result.reason is None


def test_sparse_dump_with_one_live_page_is_viable(tmp_path: Path) -> None:
    """The false positive that sampling produced: content the sample misses.

    A synthetic dump is mostly zeroes with a single artifact somewhere in it.
    That is a real dump, however little it holds, and must never be refused.
    """
    data = b"\x00" * (PAGE_SIZE * 4000) + _page(b"BTF-ish") + b"\x00" * PAGE_SIZE
    result = _assess(tmp_path, data)
    assert result.is_viable is True
    assert result.distinct_pages == 2


def test_two_distinct_pages_are_enough(tmp_path: Path) -> None:
    """The bar is content, not variety: one differing page makes it real."""
    result = _assess(tmp_path, _page(b"a") + _page(b"b"))
    assert result.is_viable is True
    assert result.distinct_pages == 2


def test_distinct_count_saturates(tmp_path: Path) -> None:
    """Counting stops once the dump is plainly real."""
    result = _assess(tmp_path, _varied_pages(500))
    assert result.distinct_pages == ENOUGH_DISTINCT
    assert result.pages_examined < 500


def test_real_dump_stops_early(tmp_path: Path) -> None:
    """A real dump is judged from its first chunk, not its whole length."""
    data = _varied_pages(64) + b"\x00" * (PAGE_SIZE * 4000)
    result = _assess(tmp_path, data)
    assert result.is_viable is True
    assert result.pages_examined <= _CHUNK_SIZE // PAGE_SIZE


# ── format-aware range handling ──────────────────────────────────────


def test_lime_holes_are_not_examined(tmp_path: Path) -> None:
    """A gap between LiME segments is not a page of zeroes to be compared."""
    low = _varied_pages(8)
    high = _varied_pages(8, first=100)
    data = (
        lime_header(0x0, len(low) - 1) + low
        + lime_header(0x40000000, 0x40000000 + len(high) - 1) + high
    )
    with MemoryDump(_write_dump(tmp_path, data, "d.lime")) as dump:
        ranges = dump.format.physical_ranges()
        result = assess_dump_viability(dump)
    assert ranges == [(0x0, 0x8000), (0x40000000, 0x40008000)]
    assert result.is_viable is True


def test_uniform_lime_dump_is_rejected(tmp_path: Path) -> None:
    """Two segments of the same placeholder is still a failed capture."""
    seg = _sentinel_pages(8)
    data = (
        lime_header(0x0, len(seg) - 1) + seg
        + lime_header(0x40000000, 0x40000000 + len(seg) - 1) + seg
    )
    with MemoryDump(_write_dump(tmp_path, data, "d.lime")) as dump:
        result = assess_dump_viability(dump)
    assert result.is_viable is False
    assert result.pages_examined == 16


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        ([(0, PAGE_SIZE * 3 + 17)], [(0, PAGE_SIZE * 3)]),   # partial tail cut
        ([(0, 100)], []),                                    # sub-page dropped
        ([(PAGE_SIZE, PAGE_SIZE * 4)], [(PAGE_SIZE, PAGE_SIZE * 4)]),  # kept
        ([], []),
    ],
)
def test_whole_page_ranges(
    ranges: list[tuple[int, int]],
    expected: list[tuple[int, int]],
) -> None:
    assert _whole_page_ranges(ranges) == expected


# ── a dump with no full page is not judged ───────────────────────────


def test_dump_smaller_than_a_page_is_not_judged(tmp_path: Path) -> None:
    result = _assess(tmp_path, b"\xff" * 100)
    assert result.pages_examined == 0
    assert result.is_viable is True
    assert result.reason is None


# ── page splitting ───────────────────────────────────────────────────


def test_split_pages_yields_whole_pages() -> None:
    pages = list(_split_pages(_page(b"a") + _page(b"b")))
    assert len(pages) == 2
    assert all(len(page) == PAGE_SIZE for page in pages)


def test_split_pages_ignores_partial_tail() -> None:
    assert len(list(_split_pages(_page(b"a") + b"tail"))) == 1


# ── prefix rendering ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        (b"rogue" + b"\x00" * 11, ["72 6f 67 75 65", "rogue"]),
        (b"\x00" * 16, ["all zero"]),
        (b"\x01\x02\x03" + b"\x00" * 13, ["01 02 03", "..."]),
    ],
)
def test_describe_prefix(prefix: bytes, expected: list[str]) -> None:
    described = _describe_prefix(prefix)
    assert all(fragment in described for fragment in expected)
