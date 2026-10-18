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
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
    AnchorResult,
    carve_hardware_anchors,
    idt_table_symbol,
)

if TYPE_CHECKING:
    from pathlib import Path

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


#: Real geometry, transcribed from ``memory.vmem`` (Ubuntu 6.5.0-41-generic):
#: runtime ``_stext`` from the kernel's own ``KERNELOFFSET``, and the lowest
#: populated IDT handler as the carver measured it on that image.
_VMEM_TRUE_SLIDE = 0x880_0000
_VMEM_RUNTIME_STEXT = _X86_REFERENCE + _VMEM_TRUE_SLIDE  # 0xffffffff89800000
_VMEM_LOWEST_HANDLER = 0xFFFF_FFFF_8AA0_0258  # irq_entries_start + 8, slid
#: ``round_down(irq_entries_start - _stext, 2 MiB)`` for that build: the entry
#: stubs sit 18 MiB into ``.text``, and that whole distance lands in the slide.
_VMEM_SLIDE_ERROR = 0x120_0000


def test_x86_slide_overstates_the_true_slide_by_the_entry_stub_offset(
    tmp_path: Path,
) -> None:
    """The reason `AnchorResult.kaslr_slide` is a bound and not a measurement.

    The carve reports ``round_down(lowest_handler, 2 MiB) - link_time_stext``,
    and the lowest handler is ``irq_entries_start`` -- an entry stub the linker
    places wherever ``.entry.text`` falls inside ``.text``, not ``_stext``. On
    this build that is 18 MiB in, so the reported slide is 18 MiB high. The
    numbers are the measured ones, so this test fails the day the carver starts
    claiming a sharper slide than the geometry supports.
    """
    frame = bytearray()
    for i in range(256):
        frame += _make_gate(_VMEM_LOWEST_HANDLER + i * 0x10)
    path = _write_dump(tmp_path, 0x8000, {0x2000: frame})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, X86_64Arch())

    assert result is not None
    assert result.metadata["min_handler_va"] == _VMEM_LOWEST_HANDLER
    assert result.text_base == 0xFFFF_FFFF_8AA0_0000
    assert result.kaslr_slide == _VMEM_TRUE_SLIDE + _VMEM_SLIDE_ERROR
    # An upper bound, never an under-estimate: text_base can only round down
    # to at worst the alignment unit holding runtime _stext itself.
    assert result.kaslr_slide is not None
    assert result.kaslr_slide >= _VMEM_TRUE_SLIDE
    assert result.text_base >= _VMEM_RUNTIME_STEXT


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


# ── the carved table as a symbol in its own right ────────────────────────────


def test_x86_names_the_carved_table_and_its_address(tmp_path: Path) -> None:
    """The IDT is not only a landmark, it is `idt_table`.

    The page's physical address was computed and discarded on every carve
    before this: `metadata` kept a copy for auditing while the typed result
    said nothing, so `linux.check_idt`'s hard requirement went unrecovered on
    every dump. Both fields are asserted together because publishing needs
    both -- a name with no address is unusable and an address with no name has
    nowhere to go.
    """
    path = _write_dump(tmp_path, 0x8000, {0x2000: _make_idt()})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, X86_64Arch())
    assert result is not None
    assert result.table_symbol == "idt_table"
    assert result.table_phys == 0x2000
    # The audit bag still mirrors it; the typed field is the contract.
    assert result.metadata["table_phys"] == result.table_phys


def test_aarch64_reports_its_table_address_but_declines_to_name_it(
    tmp_path: Path,
) -> None:
    """The two fields are independent, and aarch64 exercises the difference.

    Its vector table is carved successfully and its address is a fact worth
    reporting. What the architecture declines is the *name*: the kernel calls
    it ``vectors``, no Volatility plugin asks for it, and the PC-relative
    branches recover no absolute VA to publish anyway. That decline is what
    keeps `idt_table` out of an aarch64 profile without a conditional at any
    consumer.
    """
    table = _make_vector_table()
    path = _write_dump(tmp_path, 0x9_2000, {_AARCH64_TABLE_PHYS: table})
    with MemoryDump(path) as dump:
        result = carve_hardware_anchors(dump, AArch64Arch())
    assert result is not None
    assert result.table_symbol is None
    assert result.table_phys == _AARCH64_TABLE_PHYS


def test_hardware_anchor_symbols_is_derived_from_the_registry() -> None:
    """Only x86-64 contributes, and it contributes exactly one name.

    Pinned rather than left implicit because `SYNTHESIZABLE_SYMBOLS` unions
    this set in: a strategy that started naming its table would silently widen
    the advertised set, and one that stopped would silently narrow it.
    """
    assert set(HARDWARE_ANCHOR_SYMBOLS) == {"idt_table"}


def test_anchor_result_rejects_a_named_table_with_no_address() -> None:
    """A name the consumer cannot resolve is worse than no name at all.

    Without this, a strategy that named its table and forgot to pass
    ``table_phys`` would produce a result advertising a symbol it cannot
    place, and the failure would surface as a silent absence one module away
    instead of here.
    """
    with pytest.raises(ValueError, match="no physical address"):
        AnchorResult(
            arch="x86_64",
            text_base=_X86_TEXT_BASE,
            text_base_phys=None,
            kaslr_slide=0,
            confidence=1.0,
            evidence=(),
            provenance="test",
            table_symbol="idt_table",
            table_phys=None,
        )


def test_anchor_result_allows_an_address_with_no_name() -> None:
    """The converse is legal: aarch64 is exactly this shape."""
    result = AnchorResult(
        arch="aarch64",
        text_base=None,
        text_base_phys=0x9_0000,
        kaslr_slide=None,
        confidence=0.9,
        evidence=(),
        provenance="test",
        table_symbol=None,
        table_phys=0x9_0000,
    )
    assert result.table_symbol is None


def test_idt_table_symbol_is_the_x86_strategys_name() -> None:
    assert idt_table_symbol(X86_64Arch()) == "idt_table"


def test_idt_table_symbol_is_none_without_an_idt_geometry() -> None:
    """aarch64's vector table has no IDT shape, so no descriptor names it."""
    assert idt_table_symbol(AArch64Arch()) is None
