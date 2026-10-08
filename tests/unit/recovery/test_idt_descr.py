"""Tests for recovering ``idt_table`` through the ``idt_descr`` pointer.

Every fixture is synthetic: a hand-built 256-gate page placed at a physical
address, a read-only alias VA that "translates" to it, and a packed
``desc_ptr {0xfff, alias}`` in a data window. The decoys are the ones real
kernels carry -- a ``debug_idt_descr`` pointing directly at an in-image copy,
pointers to garbage, untranslatable aliases -- and the rule under test is that
only an alias descriptor can name ``idt_table`` and ambiguity refuses.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS64BEArch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery import idt_descr
from pakunoda.recovery.hardware_anchors import idt_geometry, validate_gate_table
from pakunoda.recovery.idt_descr import recover_idt_table_via_descr

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition

_X86 = X86_64Arch()
_PAGE = 0x1000
_IMAGE_BASE_VA = 0xFFFF_FFFF_8000_0000  # image VA = phys + this, below 1 GiB
_TEXT = 0xFFFF_FFFF_8100_0000
_IDT_PHYS = 0x03A0_0000
_IDT_VA = _IMAGE_BASE_VA + _IDT_PHYS
_DEBUG_PHYS = 0x03A0_1000
_DEBUG_VA = _IMAGE_BASE_VA + _DEBUG_PHYS
_CEA_ALIAS = 0xFFFF_FE00_0000_0000  # CPU_ENTRY_AREA_RO_IDT, 4-level
_LA57_ALIAS = 0xFFD4_0000_0000_0000
_DATA_VA = 0xFFFF_FFFF_8240_0000
_DATA_SIZE = 0x3000


def _handler(vector: int) -> int:
    return _TEXT + 0x1000 + vector * 0x20


def _gate(handler: int, attr: int = 0x8E) -> bytes:
    return struct.pack(
        "<HHBBHII",
        handler & 0xFFFF,
        0x0010,
        0,
        attr,
        (handler >> 16) & 0xFFFF,
        handler >> 32,
        0,
    )


def _gate_table(shift: int = 0) -> bytes:
    return b"".join(_gate(_handler(v) + shift) for v in range(256))


def _descriptor(target: int, limit: int = 0x0FFF) -> bytes:
    return struct.pack("<HQ", limit, target)


@dataclass
class _FakeKernel:
    """Window bytes, page-table entries and physical pages for one test."""

    data: bytearray = field(default_factory=lambda: bytearray(_DATA_SIZE))
    page_table: dict[int, int] = field(default_factory=dict)
    phys: dict[int, bytes] = field(default_factory=dict)

    def put_descriptor(self, offset: int, target: int) -> None:
        self.data[offset : offset + 10] = _descriptor(target)

    def read_window(self, va: int, size: int) -> bytes | None:
        start = va - _DATA_VA
        return bytes(self.data[start : start + size])

    def read_phys(self, pa: int, size: int) -> bytes | None:
        page = self.phys.get(pa)
        return None if page is None else page[:size]

    def run(
        self,
        *,
        arch: ArchDefinition = _X86,
        text_names: Mapping[str, int] | None = None,
    ) -> tuple[int | None, str]:
        return recover_idt_table_via_descr(
            arch=arch,
            window=(_DATA_VA, _DATA_VA + _DATA_SIZE),
            read_window_bytes=self.read_window,
            translate=self.page_table.get,
            read_phys=self.read_phys,
            image_va_for_phys=_image_va_for_phys,
            in_image=arch.is_kernel_image_va,
            text_names=text_names,
        )


def _image_va_for_phys(pa: int) -> int | None:
    return _IMAGE_BASE_VA + pa if pa < 0x4000_0000 else None


def _live_kernel(alias: int = _CEA_ALIAS) -> _FakeKernel:
    """``idt_table`` in the image, its RO alias mapped, ``idt_descr`` at +0x80."""
    kernel = _FakeKernel()
    kernel.phys[_IDT_PHYS] = _gate_table()
    kernel.page_table[alias] = _IDT_PHYS
    kernel.page_table[_IDT_VA] = _IDT_PHYS
    kernel.put_descriptor(0x80, alias)
    return kernel


def _with_debug_decoy(kernel: _FakeKernel) -> _FakeKernel:
    """Add ``debug_idt_descr`` pointing directly at an in-image copy."""
    kernel.phys[_DEBUG_PHYS] = _gate_table()
    kernel.page_table[_DEBUG_VA] = _DEBUG_PHYS
    kernel.put_descriptor(0x200, _DEBUG_VA)
    return kernel


# ── happy path ───────────────────────────────────────────────────────────────


def test_alias_descriptor_recovers_idt_table() -> None:
    va, evidence = _live_kernel().run()
    assert va == _IDT_VA
    assert f"{_CEA_ALIAS:#x}" in evidence


def test_la57_alias_recovers_idt_table() -> None:
    va, _ = _live_kernel(alias=_LA57_ALIAS).run()
    assert va == _IDT_VA


def test_fixmap_alias_above_image_window_counts_as_alias() -> None:
    fixmap = 0xFFFF_FFFF_FF57_9000  # FIX_RO_IDT region, above the image window
    va, _ = _live_kernel(alias=fixmap).run()
    assert va == _IDT_VA


# ── decoy rule ───────────────────────────────────────────────────────────────


def test_debug_decoy_loses_to_alias_descriptor() -> None:
    va, evidence = _with_debug_decoy(_live_kernel()).run()
    assert va == _IDT_VA
    assert "1 alias, 1 direct" in evidence


def test_direct_descriptor_alone_is_refused() -> None:
    kernel = _with_debug_decoy(_FakeKernel())
    va, reason = kernel.run()
    assert va is None
    assert "directly" in reason


def test_two_alias_descriptors_to_distinct_tables_refuse() -> None:
    kernel = _with_debug_decoy(_live_kernel())
    kernel.page_table[_CEA_ALIAS + _PAGE] = _DEBUG_PHYS
    kernel.put_descriptor(0x400, _CEA_ALIAS + _PAGE)
    va, reason = kernel.run()
    assert va is None
    assert "ambiguous" in reason
    assert f"{_IDT_VA:#x}" in reason and f"{_DEBUG_VA:#x}" in reason


def test_duplicate_alias_descriptors_to_one_table_agree() -> None:
    kernel = _live_kernel()
    kernel.put_descriptor(0x400, _CEA_ALIAS)
    assert kernel.run()[0] == _IDT_VA


# ── per-candidate rejections ─────────────────────────────────────────────────


def test_descriptor_to_garbage_page_is_refused() -> None:
    kernel = _live_kernel()
    kernel.phys[_IDT_PHYS] = bytes(range(256)) * 16
    va, reason = kernel.run()
    assert va is None
    assert "not a gate table" in reason


def test_untranslatable_alias_is_refused() -> None:
    kernel = _live_kernel()
    del kernel.page_table[_CEA_ALIAS]
    va, reason = kernel.run()
    assert va is None
    assert "untranslatable" in reason


def test_page_outside_image_regime_is_refused() -> None:
    kernel = _FakeKernel()
    high_phys = 0x8000_0000
    kernel.phys[high_phys] = _gate_table()
    kernel.page_table[_CEA_ALIAS] = high_phys
    kernel.put_descriptor(0x80, _CEA_ALIAS)
    va, reason = kernel.run()
    assert va is None
    assert "not in the kernel image" in reason


def test_unaligned_target_is_refused() -> None:
    kernel = _live_kernel()
    kernel.data[:] = bytes(_DATA_SIZE)
    kernel.put_descriptor(0x80, _CEA_ALIAS + 8)
    va, reason = kernel.run()
    assert va is None
    assert "not page-aligned" in reason


def test_odd_address_descriptor_is_not_scanned() -> None:
    kernel = _live_kernel()
    kernel.data[:] = bytes(_DATA_SIZE)
    kernel.put_descriptor(0x81, _CEA_ALIAS)
    va, reason = kernel.run()
    assert va is None
    assert "no descriptor in window" in reason


def test_wrong_limit_is_not_a_descriptor() -> None:
    kernel = _live_kernel()
    kernel.data[0x80:0x8A] = _descriptor(_CEA_ALIAS, limit=0x07FF)
    assert kernel.run()[0] is None


def test_unreadable_window_finds_nothing() -> None:
    kernel = _live_kernel()
    va, reason = recover_idt_table_via_descr(
        arch=_X86,
        window=(_DATA_VA, _DATA_VA + _DATA_SIZE),
        read_window_bytes=lambda va, n: None,
        translate=kernel.page_table.get,
        read_phys=kernel.read_phys,
        image_va_for_phys=_image_va_for_phys,
        in_image=_X86.is_kernel_image_va,
        text_names=None,
    )
    assert va is None
    assert "no descriptor in window" in reason


def test_descriptor_straddling_chunk_boundary_found_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(idt_descr, "_SCAN_CHUNK", 0x100)
    kernel = _live_kernel()
    kernel.data[:] = bytes(_DATA_SIZE)
    kernel.put_descriptor(0xFC, _CEA_ALIAS)
    va, evidence = kernel.run()
    assert va == _IDT_VA
    assert "1 alias, 0 direct" in evidence


# ── handler-name confirmation ────────────────────────────────────────────────


def _modern_names(**overrides: int) -> dict[str, int]:
    names = {
        "asm_exc_divide_error": _handler(0),
        "asm_exc_int3": _handler(3),
        "asm_exc_general_protection": _handler(13),
        "asm_exc_page_fault": _handler(14),
    }
    names.update(overrides)
    return names


def test_matching_handler_names_confirm() -> None:
    assert _live_kernel().run(text_names=_modern_names())[0] == _IDT_VA


def test_legacy_handler_names_confirm() -> None:
    names = {"divide_error": _handler(0), "page_fault": _handler(14)}
    assert _live_kernel().run(text_names=names)[0] == _IDT_VA


def test_handler_name_mismatch_is_refused() -> None:
    names = _modern_names(asm_exc_page_fault=_handler(15))
    va, reason = _live_kernel().run(text_names=names)
    assert va is None
    assert "mismatch at vector 14" in reason


def test_single_confirmable_name_is_too_few() -> None:
    va, reason = _live_kernel().run(text_names={"divide_error": _handler(0)})
    assert va is None
    assert "too few" in reason


def test_unknown_naming_scheme_skips_confirmation() -> None:
    assert _live_kernel().run(text_names={"start_kernel": _TEXT})[0] == _IDT_VA


# ── architecture gating ──────────────────────────────────────────────────────


@pytest.mark.parametrize("arch", [AArch64Arch(), MIPS64BEArch()])
def test_architecture_without_idt_is_refused(arch: ArchDefinition) -> None:
    va, reason = _live_kernel().run(arch=arch)
    assert va is None
    assert "no IDT" in reason


def test_in_image_predicate_decides_the_alias() -> None:
    """The caller's image window, not the architecture's, classifies the target."""
    kernel = _live_kernel()
    va, reason = recover_idt_table_via_descr(
        arch=_X86,
        window=(_DATA_VA, _DATA_VA + _DATA_SIZE),
        read_window_bytes=kernel.read_window,
        translate=kernel.page_table.get,
        read_phys=kernel.read_phys,
        image_va_for_phys=_image_va_for_phys,
        in_image=lambda _va: True,  # everything "in the image": no alias survives
        text_names=None,
    )
    assert va is None
    assert "none through the read-only alias" in reason


# ── public helpers in hardware_anchors ───────────────────────────────────────


def test_idt_geometry_is_x86_only() -> None:
    geometry = idt_geometry(_X86)
    assert geometry is not None
    assert (geometry.desc_limit, geometry.gate_size, geometry.entries) == (
        0x0FFF,
        16,
        256,
    )
    assert idt_geometry(AArch64Arch()) is None


def test_validate_gate_table_decodes_every_vector() -> None:
    table = bytearray(_gate_table())
    table[16 * 7 : 16 * 8] = bytes(16)  # vector 7 empty
    verdict = validate_gate_table(bytes(table), _X86)
    assert verdict is not None
    assert verdict.valid_gates == 255
    assert verdict.min_handler == _handler(0)
    assert verdict.handlers[7] is None and verdict.handlers[14] == _handler(14)


def test_validate_gate_table_rejects_short_and_foreign_input() -> None:
    assert validate_gate_table(_gate_table()[:-1], _X86) is None
    assert validate_gate_table(_gate_table(), AArch64Arch()) is None
