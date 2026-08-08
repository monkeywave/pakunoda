"""Building a page-table walker the synthesis is willing to trust.

`_build_verified_walker` is a sequence of refusals. Each one is a case where
carrying on would produce an address that looks right and is not, which on this
path means Volatility walking a list that is not the module list -- the
``ftrace_events`` failure, in a new disguise.

The layout mirrors ``debian-12_6.1.0-28-arm64``: ``swapper_pg_dir`` in the
kernel image, ``init_task`` mapped by the tables, and the image delta
``kimage_voffset``.
"""
from __future__ import annotations

import struct

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.translate import VirtualTranslator
from pakunoda.data_symbols import _build_verified_walker
from pakunoda.init_task import InitTaskResult

_KIMAGE_VOFFSET = 0xFFFF_7FFE_3440_0000
_SWAPPER_PG_DIR_VA = 0xFFFF_8000_0937_A000
_INIT_TASK_VA = 0xFFFF_8000_0985_8C80
_INIT_TASK_PHYS = _INIT_TASK_VA - _KIMAGE_VOFFSET
_PGD_PHYS = _SWAPPER_PG_DIR_VA - _KIMAGE_VOFFSET
_PAGE = 0x1000


class _PagedDump:
    """A dump holding one descriptor chain, addressed physically."""

    def __init__(self, base: int, size: int = 0x10_0000) -> None:
        self._base = base
        self._buf = bytearray(size)

    def write_entry(self, table_phys: int, index: int, entry: int) -> None:
        struct.pack_into("<Q", self._buf, table_phys - self._base + index * 8, entry)

    def read(self, phys: int, size: int) -> bytes:
        offset = phys - self._base
        if offset < 0 or offset + size > len(self._buf):
            raise OSError(f"read [{phys:#x}, +{size}) outside the dump")
        return bytes(self._buf[offset : offset + size])


def _map_init_task(*, leaf_phys: int = _INIT_TASK_PHYS & ~0xFFF) -> _PagedDump:
    """A dump whose tables map ``_INIT_TASK_VA`` to *leaf_phys* + its offset."""
    arch = AArch64Arch()
    fmt = arch.paging_format()
    assert fmt is not None
    dump = _PagedDump(_PGD_PHYS)
    table = _PGD_PHYS
    for level in range(fmt.levels):
        index = (_INIT_TASK_VA >> fmt.level_shift(level)) & 0x1FF
        if level == fmt.levels - 1:
            dump.write_entry(table, index, leaf_phys | 0b11)
        else:
            nxt = table + _PAGE
            dump.write_entry(table, index, nxt | 0b11)
            table = nxt
    return dump


def _translator(arch: AArch64Arch | None = None) -> VirtualTranslator:
    return VirtualTranslator(
        arch=arch or AArch64Arch(),
        image_delta=_KIMAGE_VOFFSET,
        linear_map_base=AArch64Arch().default_linear_map_base,
        phys_offset=0x4000_0000,
        va_bits=48,
    )


_INIT_TASK = InitTaskResult(
    va=_INIT_TASK_VA, phys=_INIT_TASK_PHYS, va_to_pa_delta=_KIMAGE_VOFFSET,
)


def _build(dump: _PagedDump, **kwargs: object) -> object:
    return _build_verified_walker(
        dump,  # type: ignore[arg-type]
        kwargs.pop("translator", None) or _translator(),  # type: ignore[arg-type]
        _INIT_TASK,
        kwargs.pop("swapper_pgd_va", _SWAPPER_PG_DIR_VA),  # type: ignore[arg-type]
        AArch64Arch(),
        **kwargs,  # type: ignore[arg-type]
    )


class TestBuildVerifiedWalker:
    def test_a_correct_layout_yields_a_walker(self) -> None:
        walker = _build(_map_init_task())

        assert walker is not None
        assert walker.pgd_phys == _PGD_PHYS
        assert walker.walk(_INIT_TASK_VA) == _INIT_TASK_PHYS

    def test_no_anchor_declines(self) -> None:
        """Without ``swapper_pg_dir`` there is nothing to walk from."""
        assert _build(_map_init_task(), swapper_pgd_va=None) is None

    def test_a_declined_granule_declines_the_walker(self) -> None:
        """A 64 KiB granule is a layout this codebase has never measured."""
        assert _build(_map_init_task(), page_size=65536) is None

    def test_an_anchor_the_translator_cannot_place_declines(self) -> None:
        """A translator with no image delta cannot turn the anchor into physical."""
        blind = VirtualTranslator(arch=AArch64Arch(), va_bits=48)

        assert _build(_map_init_task(), translator=blind) is None

    def test_a_walk_that_contradicts_the_known_mapping_declines(self) -> None:
        """The check that catches a wrong granule or a wrong anchor.

        The tables here are internally valid and resolve ``init_task`` to the
        wrong page, which is exactly what a plausible-but-wrong walk looks like.
        """
        assert _build(_map_init_task(leaf_phys=0x9999_0000)) is None

    def test_unreadable_tables_decline_rather_than_raise(self) -> None:
        empty = _PagedDump(_PGD_PHYS, size=0x100)

        assert _build(empty) is None

    def test_the_format_comes_from_the_architecture_not_the_builder(self) -> None:
        """Adding an architecture must not mean editing this function."""
        walker = _build(_map_init_task())

        assert walker is not None
        assert isinstance(walker.fmt, PagingFormat)
        assert walker.fmt == AArch64Arch().paging_format(va_bits=48)
