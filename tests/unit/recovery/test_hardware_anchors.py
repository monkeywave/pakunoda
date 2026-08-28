"""Tests for Tier 0 hardware-anchor carving.

The carver has no symbols and no profile: it recovers the kernel-text base from
the fixed *format* of a CPU-mandated table. So the tests hand-build those tables
byte for byte at a known base, confirm the carver recovers that base, and then
corrupt one CPU-contract field at a time to confirm it declines rather than
guessing. No real dump is needed -- the geometry is the whole point, and a
synthetic frame expresses it exactly.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.hardware_anchors import (
    AnchorResult,
    carve_hardware_anchors,
)

# ── x86-64 IDT construction ──────────────────────────────────────────────────

#: A KASLR-slid text base: link-time _stext (0xffffffff81000000) + 32 MiB.
_X86_REFERENCE = 0xFFFF_FFFF_8100_0000
_X86_SLIDE = 0x0200_0000
_X86_TEXT_BASE = _X86_REFERENCE + _X86_SLIDE


def _make_gate(
    handler: int,
    *,
    selector: int = 0x0010,
    ist: int = 0,
    attr: int = 0x8E,
    reserved: int = 0,
) -> bytes:
    """Build one 16-byte x86-64 IDT gate descriptor."""
    return struct.pack(
        "<HHBBHII",
        handler & 0xFFFF,           # offset_low
        selector,                   # segment selector
        ist,                        # interrupt-stack-table index
        attr,                       # type / attributes
        (handler >> 16) & 0xFFFF,   # offset_mid
        (handler >> 32) & 0xFFFF_FFFF,  # offset_high
        reserved,                   # reserved trailing dword
    )


def _make_idt(base_va: int = _X86_TEXT_BASE) -> bytearray:
    """Build a full 256-gate IDT whose lowest handler rounds to *base_va*."""
    frame = bytearray()
    for i in range(256):
        frame += _make_gate(base_va + 0x1000 + i * 0x10)
    assert len(frame) == 4096
    return frame


# ── aarch64 vector-table construction ────────────────────────────────────────

_AARCH64_TABLE_PHYS = 0x0009_0000  # 2 KiB-aligned, well above page zero
#: An arbitrary non-branch prologue word (a `sub sp, sp, #imm` shape); its exact
#: value is irrelevant to the carver, only that every slot repeats it.
_AARCH64_PROLOGUE = 0xD100_43FF
_B_OPCODE = 0b000101


def _encode_b(displacement: int) -> int:
    """Encode an A64 ``B`` instruction with a byte *displacement* (multiple of 4)."""
    imm26 = (displacement >> 2) & 0x03FF_FFFF
    return (_B_OPCODE << 26) | imm26


def _make_vector_table(
    table_phys: int = _AARCH64_TABLE_PHYS,
    *,
    cluster_base: int | None = None,
    spread: int = 4,
    repeat_prologue: bool = True,
) -> bytearray:
    """Build a 16-slot exception vector table.

    Each slot opens with the shared prologue then branches into a target that
    lands at ``cluster_base + i * spread``. A wide *spread* or a non-repeating
    prologue produces the negative cases.
    """
    if cluster_base is None:
        cluster_base = table_phys + 0x800
    frame = bytearray()
    for i in range(16):
        slot_phys = table_phys + i * 128
        prologue = _AARCH64_PROLOGUE if repeat_prologue else _AARCH64_PROLOGUE + i
        branch_phys = slot_phys + 4
        target = cluster_base + i * spread
        slot = struct.pack("<II", prologue, _encode_b(target - branch_phys))
        slot += b"\x00" * (128 - len(slot))
        frame += slot
    assert len(frame) == 2048
    return frame


# ── dump helper ──────────────────────────────────────────────────────────────


def _write_dump(tmp_path: Path, size: int, patches: dict[int, bytes]) -> Path:
    """Write a zero-filled raw dump of *size* with *patches* applied by offset."""
    buf = bytearray(size)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    return path


# ── x86-64 tests ─────────────────────────────────────────────────────────────


def test_x86_carves_idt_and_recovers_text_base(tmp_path: Path) -> None:
    path = _write_dump(tmp_path, 0x8000, {0x2000: _make_idt()})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, X86_64Arch())
    assert result is not None
    assert result.arch == "x86_64"
    assert result.text_base == _X86_TEXT_BASE
    assert result.kaslr_slide == _X86_SLIDE
    assert result.text_base_phys is None
    assert result.provenance == "hardware_anchor:x86_64_idt"
    assert result.metadata["table_phys"] == 0x2000
    assert result.metadata["valid_gates"] == 256
    assert result.confidence == pytest.approx(1.0)


def test_x86_zero_slide_when_unslid(tmp_path: Path) -> None:
    idt = _make_idt(_X86_REFERENCE)
    path = _write_dump(tmp_path, 0x8000, {0x1000: idt})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, X86_64Arch())
    assert result is not None
    assert result.text_base == _X86_REFERENCE
    assert result.kaslr_slide == 0


def test_x86_declines_on_noise(tmp_path: Path) -> None:
    path = _write_dump(tmp_path, 0x8000, {0x2000: bytearray(os.urandom(4096))})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


def test_x86_declines_on_zero_page(tmp_path: Path) -> None:
    # An all-zero page has no *present* gates, so it is not a near-miss IDT.
    path = _write_dump(tmp_path, 0x8000, {})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


def test_x86_rejects_bad_selector(tmp_path: Path) -> None:
    idt = _make_idt()
    idt[0x40:0x50] = _make_gate(_X86_TEXT_BASE + 0x2000, selector=0x0008)
    path = _write_dump(tmp_path, 0x8000, {0x2000: idt})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


def test_x86_rejects_bad_attribute(tmp_path: Path) -> None:
    idt = _make_idt()
    # Present bit still set (0x80) but an attribute no long-mode gate emits.
    idt[0x40:0x50] = _make_gate(_X86_TEXT_BASE + 0x2000, attr=0x82)
    path = _write_dump(tmp_path, 0x8000, {0x2000: idt})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


def test_x86_rejects_nonzero_reserved(tmp_path: Path) -> None:
    idt = _make_idt()
    idt[0x40:0x50] = _make_gate(_X86_TEXT_BASE + 0x2000, reserved=0xDEAD_BEEF)
    path = _write_dump(tmp_path, 0x8000, {0x2000: idt})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


def test_x86_rejects_non_kernel_handler(tmp_path: Path) -> None:
    idt = _make_idt()
    # A populated gate whose handler is a userspace VA, not kernel text.
    idt[0x40:0x50] = _make_gate(0x0000_0000_0040_0000)
    path = _write_dump(tmp_path, 0x8000, {0x2000: idt})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, X86_64Arch()) is None


# ── aarch64 tests ────────────────────────────────────────────────────────────


def test_aarch64_carves_vectors_and_recovers_phys_base(tmp_path: Path) -> None:
    table = _make_vector_table()
    path = _write_dump(tmp_path, 0x9_2000, {_AARCH64_TABLE_PHYS: table})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, AArch64Arch())
    assert result is not None
    assert result.arch == "aarch64"
    assert result.text_base is None  # no absolute VA from relative branches
    assert result.kaslr_slide is None
    # cluster_base = table_phys + 0x800 = 0x90800, rounded down to 64 KiB.
    assert result.text_base_phys == 0x9_0000
    assert result.provenance == "hardware_anchor:aarch64_vbar"
    assert result.metadata["matching_slots"] == 16
    assert result.metadata["cluster_min_phys"] == _AARCH64_TABLE_PHYS + 0x800
    assert result.confidence == pytest.approx(0.9)


def test_aarch64_declines_without_repeated_prologue(tmp_path: Path) -> None:
    table = _make_vector_table(repeat_prologue=False)
    path = _write_dump(tmp_path, 0x9_2000, {_AARCH64_TABLE_PHYS: table})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, AArch64Arch()) is None


def test_aarch64_declines_when_targets_do_not_cluster(tmp_path: Path) -> None:
    # 128 KiB between successive targets blows past the 1 MiB cluster window.
    table = _make_vector_table(spread=0x2_0000)
    path = _write_dump(tmp_path, 0x9_2000, {_AARCH64_TABLE_PHYS: table})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, AArch64Arch()) is None


def test_aarch64_declines_on_noise(tmp_path: Path) -> None:
    path = _write_dump(
        tmp_path, 0x9_2000, {_AARCH64_TABLE_PHYS: bytearray(os.urandom(2048))}
    )
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, AArch64Arch()) is None


def test_aarch64_declines_on_zero_region(tmp_path: Path) -> None:
    path = _write_dump(tmp_path, 0x9_2000, {})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, AArch64Arch()) is None


# ── dispatch and dataclass ───────────────────────────────────────────────────


def test_carve_declines_unknown_architecture(tmp_path: Path) -> None:
    class _FakeArch(X86_64Arch):
        @property
        def name(self) -> str:
            return "sparc"

    path = _write_dump(tmp_path, 0x8000, {0x2000: _make_idt()})
    with MemoryDump(path) as dump:
        assert carve_hardware_anchors(dump, _FakeArch()) is None


def test_anchor_result_rejects_out_of_range_confidence() -> None:
    with pytest.raises(ValueError, match="confidence"):
        AnchorResult(
            arch="x86_64",
            text_base=_X86_TEXT_BASE,
            text_base_phys=None,
            kaslr_slide=0,
            confidence=1.5,
            evidence=(),
            provenance="test",
        )


def test_anchor_result_requires_a_location() -> None:
    with pytest.raises(ValueError, match="locate text"):
        AnchorResult(
            arch="x86_64",
            text_base=None,
            text_base_phys=None,
            kaslr_slide=None,
            confidence=0.5,
            evidence=(),
            provenance="test",
        )
