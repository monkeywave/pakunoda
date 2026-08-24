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
_REAL_LEAF_PHYS = _INIT_TASK_PHYS & ~0xFFF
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


def _map_init_task(*, leaf_phys: int = _REAL_LEAF_PHYS) -> _PagedDump:
    """A dump whose tables map ``_INIT_TASK_VA`` to *leaf_phys* + its offset."""
    dump = _PagedDump(_PGD_PHYS)
    _write_mapping(dump, pgd_phys=_PGD_PHYS, leaf_phys=leaf_phys)
    return dump


def _write_mapping(
    dump: _PagedDump, *, pgd_phys: int, leaf_phys: int,
) -> None:
    """Write one page-table hierarchy, rooted at *pgd_phys*, into *dump*.

    Factored out of `_map_init_task` so the fallback-anchor tests can write a
    second, independent hierarchy -- rooted somewhere else in the same dump --
    without duplicating the walk-construction loop.
    """
    arch = AArch64Arch()
    fmt = arch.paging_format()
    assert fmt is not None
    table = pgd_phys
    for level in range(fmt.levels):
        index = (_INIT_TASK_VA >> fmt.level_shift(level)) & 0x1FF
        if level == fmt.levels - 1:
            dump.write_entry(table, index, leaf_phys | 0b11)
        else:
            nxt = table + _PAGE
            dump.write_entry(table, index, nxt | 0b11)
            table = nxt


#: A second, independent page-table root, well clear of ``_PGD_PHYS``'s own
#: hierarchy (which occupies at most a handful of levels * 0x1000 above it).
_FALLBACK_PGD_VA = _SWAPPER_PG_DIR_VA + 0x40000
_FALLBACK_PGD_PHYS = _FALLBACK_PGD_VA - _KIMAGE_VOFFSET


def _map_init_task_at_two_anchors(
    *,
    primary_leaf_phys: int = _REAL_LEAF_PHYS,
    fallback_leaf_phys: int = _REAL_LEAF_PHYS,
) -> _PagedDump:
    """A dump with two independent page-table roots, ``_PGD_PHYS`` and
    ``_FALLBACK_PGD_PHYS``, each resolving ``_INIT_TASK_VA`` to its own leaf.

    Both default to the real physical page, so both self-test as valid; a
    caller can pass a wrong *_leaf_phys to make either root's walk contradict
    `init_task`'s known mapping instead. Distinguishing which root a returned
    walker used -- via `walker.pgd_phys` -- is what proves ordering.
    """
    dump = _PagedDump(_PGD_PHYS, size=0x10_0000)
    _write_mapping(dump, pgd_phys=_PGD_PHYS, leaf_phys=primary_leaf_phys)
    _write_mapping(dump, pgd_phys=_FALLBACK_PGD_PHYS, leaf_phys=fallback_leaf_phys)
    return dump


def _translator(arch: AArch64Arch | None = None) -> VirtualTranslator:
    return VirtualTranslator(
        arch=arch or AArch64Arch(),
        image_delta=_KIMAGE_VOFFSET,
        linear_map_base=AArch64Arch().default_linear_map_base(),
        phys_offset=0x4000_0000,
        va_bits=48,
    )


class _UntranslatableVA:
    """Wraps a `VirtualTranslator`, refusing to translate one specific VA.

    Models the case where the primary anchor's own address cannot be placed
    in physical memory at all -- as opposed to translating to a page-table
    root whose walk merely contradicts `init_task`'s known mapping, which is
    what every `self_test`-driven fixture in this file already covers.
    """

    def __init__(self, inner: VirtualTranslator, *, blind_va: int) -> None:
        self._inner = inner
        self._blind_va = blind_va

    def translate(self, va: int) -> int | None:
        if va == self._blind_va:
            return None
        return self._inner.translate(va)

    def walk_anchor_format(self, page_size: int | None = None) -> PagingFormat | None:
        return self._inner.walk_anchor_format(page_size)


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


class TestFallbackAnchors:
    """``fallback_anchors`` lets a vmcoreinfo-published ``swapper_pg_dir``
    stand in when the ``active_mm`` chain's own anchor is missing or wrong --
    but only after `self_test` proves the resulting walker reproduces
    `init_task`'s known mapping, exactly like the primary anchor.
    """

    def test_primary_self_tests_fallback_never_consulted(self) -> None:
        """A working primary wins outright, even over an equally-valid
        fallback rooted elsewhere -- proven by checking *which* root the
        returned walker is anchored at.
        """
        dump = _map_init_task_at_two_anchors()

        walker = _build(
            dump,
            fallback_anchors=(
                ("vmcoreinfo swapper_pg_dir", _FALLBACK_PGD_VA),
            ),
        )

        assert walker is not None
        assert walker.pgd_phys == _PGD_PHYS

    def test_no_primary_valid_fallback_builds_walker_anchored_at_fallback(
        self,
    ) -> None:
        dump = _PagedDump(_FALLBACK_PGD_PHYS)
        _write_mapping(dump, pgd_phys=_FALLBACK_PGD_PHYS, leaf_phys=_REAL_LEAF_PHYS)

        walker = _build(
            dump,
            swapper_pgd_va=None,
            fallback_anchors=(
                ("vmcoreinfo swapper_pg_dir", _FALLBACK_PGD_VA),
            ),
        )

        assert walker is not None
        assert walker.pgd_phys == _FALLBACK_PGD_PHYS
        assert walker.walk(_INIT_TASK_VA) == _INIT_TASK_PHYS

    def test_primary_fails_self_test_valid_fallback_builds_walker(self) -> None:
        """The ``fedora-40-x86_64`` shape: ``active_mm`` lands on a borrowed
        user mm, so the primary anchor's walk contradicts `init_task`'s known
        mapping, and the vmcoreinfo-published anchor takes over.
        """
        dump = _map_init_task_at_two_anchors(primary_leaf_phys=0x9999_0000)

        walker = _build(
            dump,
            fallback_anchors=(
                ("vmcoreinfo swapper_pg_dir", _FALLBACK_PGD_VA),
            ),
        )

        assert walker is not None
        assert walker.pgd_phys == _FALLBACK_PGD_PHYS
        assert walker.walk(_INIT_TASK_VA) == _INIT_TASK_PHYS

    def test_every_candidate_fails_declines(self) -> None:
        dump = _map_init_task_at_two_anchors(
            primary_leaf_phys=0x9999_0000, fallback_leaf_phys=0x8888_0000,
        )

        walker = _build(
            dump,
            fallback_anchors=(
                ("vmcoreinfo swapper_pg_dir", _FALLBACK_PGD_VA),
            ),
        )

        assert walker is None

    def test_primary_untranslatable_valid_fallback_builds_walker(self) -> None:
        """The ``pgd_phys is None`` guard must fall through, not return.

        Every other test in this class distinguishes candidates only by a
        failing `self_test`, so none of them proves what happens when the
        primary anchor's own VA cannot be translated to physical at all --
        the branch this test is the only one to exercise. Turning the
        `continue` after that guard into a `return None` makes this fail
        while every `self_test`-based test above keeps passing.
        """
        dump = _map_init_task_at_two_anchors()
        translator = _UntranslatableVA(_translator(), blind_va=_SWAPPER_PG_DIR_VA)

        walker = _build(
            dump,
            translator=translator,
            fallback_anchors=(
                ("vmcoreinfo swapper_pg_dir", _FALLBACK_PGD_VA),
            ),
        )

        assert walker is not None
        assert walker.pgd_phys == _FALLBACK_PGD_PHYS
        assert walker.walk(_INIT_TASK_VA) == _INIT_TASK_PHYS
