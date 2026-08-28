"""Tier 0 hardware-anchor carving: KASLR slide and kernel-text base, profile-free.

The CPU mandates the *format* of certain descriptor and vector tables, and the
kernel must lay them out that way regardless of version, config, or KASLR. That
makes them the one anchor available with zero symbols and zero prior knowledge
of the kernel: find a region of raw memory that reads as one of these tables by
its fixed geometry, and it tells you where the kernel's own code lives.

Two tables are carved, one per supported architecture:

- **x86-64 IDT** (Interrupt Descriptor Table). 256 sixteen-byte gate
  descriptors, one 4 KiB page, page-aligned. Each populated gate stores the
  handler's 64-bit virtual address split across three fields, alongside a fixed
  code selector (``__KERNEL_CS`` = 0x10), a present bit, one of four gate-type
  attributes, and a reserved trailing dword that must be zero. Because the
  handler address is stored *absolutely*, the IDT yields a kernel-text virtual
  address directly, and from it the KASLR slide against the architecture's
  link-time ``_stext``.

- **aarch64 exception vectors** (the table ``VBAR_EL1`` points at). Sixteen
  128-byte slots, 2 KiB-aligned, each opening with the same ``kernel_ventry``
  prologue instruction and branching (B/BL, PC-relative) into the shared
  exception-entry code. The branches are *relative*, so unlike the IDT they do
  not reveal an absolute virtual address; what they reveal is the *physical*
  location of kernel text, because the kernel image is mapped with a single
  fixed physical-to-virtual delta and a branch target's physical address is
  therefore ``instruction_phys + displacement``. Recovering the virtual slide on
  aarch64 needs a second anchor (a stored linear-map pointer) that a pure vector
  table does not carry; that is left to a later tier and this carver reports the
  physical text base plus its detection evidence.

The registers themselves (IDTR, VBAR_EL1) are CPU state, not RAM, so they are
absent from a memory capture. The tables they point at are in RAM, so the tables
are what get carved.

Every constant that encodes a kernel-layout assumption rather than a
CPU-mandated one is marked ``tunable`` in its comment: the acceptance thresholds,
the aarch64 branch-target cluster width, and the aarch64 prologue-matching rule.
The architecturally fixed values (selector, gate size, slot geometry, branch
opcodes) are not tunable -- they are the hardware contract this carving relies
on.
"""

from __future__ import annotations

import struct
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition, Endianness
    from pakunoda.core.memory_dump import MemoryDump

__all__ = ["AnchorResult", "carve_hardware_anchors"]


# ── x86-64 IDT geometry (CPU-mandated: not tunable) ──────────────────────────
_X86_IDT_ENTRIES = 256
_X86_GATE_SIZE = 16
_X86_IDT_SIZE = _X86_IDT_ENTRIES * _X86_GATE_SIZE  # 4096, exactly one page
#: __KERNEL_CS in x86-64 long mode: GDT index 2, RPL 0.
_X86_KERNEL_CS = 0x0010
#: Present bit (bit 7) of the type/attribute byte.
_X86_GATE_PRESENT = 0x80
#: The only gate attributes a long-mode kernel emits: interrupt/trap gate,
#: DPL 0 or DPL 3, present. Task gates do not exist in long mode.
_X86_VALID_GATE_ATTRS = frozenset({0x8E, 0x8F, 0xEE, 0xEF})

#: tunable -- minimum populated, well-formed gates before a 4 KiB page is
#: accepted as an IDT. A real x86-64 kernel fills all 256 vectors, so this is a
#: wide margin against a page that merely opens like a gate table.
_X86_MIN_VALID_GATES = 32

# ── aarch64 vector-table geometry (CPU-mandated: not tunable) ────────────────
_AARCH64_VECTOR_SLOTS = 16
_AARCH64_VECTOR_SLOT_SIZE = 128
_AARCH64_VECTOR_TABLE_SIZE = _AARCH64_VECTOR_SLOTS * _AARCH64_VECTOR_SLOT_SIZE  # 2048
#: VBAR_EL1 requires the table to be 2 KiB-aligned.
_AARCH64_VECTOR_ALIGN = 2048
#: A64 branch opcodes in bits [31:26]: B = 0b000101, BL = 0b100101.
_AARCH64_B_OPCODE = 0b000101
_AARCH64_BL_OPCODE = 0b100101

#: tunable -- minimum slots that must share a prologue *and* carry a clustered
#: branch. The table has 16 slots; some (e.g. unused EL0 32-bit entries) may
#: differ, so this sits below 16.
_AARCH64_MIN_MATCHING_SLOTS = 10
#: tunable -- how tightly branch targets must cluster to count as "the shared
#: exception-entry code" rather than coincidence. 1 MiB comfortably spans the
#: entry trampolines while rejecting scattered noise.
_AARCH64_CLUSTER_WINDOW = 0x10_0000


@dataclass(frozen=True)
class AnchorResult:
    """A kernel-text anchor recovered from a CPU-mandated table, profile-free.

    Exactly one of the two location fields is populated, decided by what the
    architecture's table physically stores:

    - ``text_base`` -- kernel-text base *virtual* address. Populated on x86-64,
      whose IDT gates store handler VAs absolutely, so the VA (and the
      ``kaslr_slide`` derived from it) is recoverable.
    - ``text_base_phys`` -- kernel-text base *physical* address. Populated on
      aarch64, whose vector table branches are PC-relative and therefore locate
      text physically but not virtually; ``text_base`` and ``kaslr_slide`` are
      then ``None`` because no absolute VA is recoverable from the table alone.

    ``confidence`` follows the ``ScanResult`` scale (0.0-1.0). ``evidence`` is
    human-readable justification; ``provenance`` names the carving method;
    ``metadata`` carries the numeric facts a caller may want to audit.
    """

    arch: str
    text_base: int | None
    text_base_phys: int | None
    kaslr_slide: int | None
    confidence: float
    evidence: tuple[str, ...]
    provenance: str
    metadata: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be 0.0-1.0, got {self.confidence}")
        if self.text_base is None and self.text_base_phys is None:
            raise ValueError("an anchor must locate text virtually or physically")


def _round_down(value: int, alignment: int) -> int:
    """Round *value* down to a multiple of *alignment*."""
    return value - (value % alignment)


def _iter_aligned_frames(
    dump: MemoryDump, frame_size: int, alignment: int
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(phys_addr, frame_bytes)`` for every aligned frame in the dump.

    The scan is bounded by *alignment*: it visits one offset per aligned frame
    rather than every byte, which is what makes carving a CPU-mandated table
    (page- or 2 KiB-aligned by hardware rule) a linear pass over frame starts
    instead of a brute-force sweep. Frames are clipped to the dump's own
    ``physical_ranges`` so a LiME/ELF gap is never read across.
    """
    for start, end in dump.format.physical_ranges():
        addr = -(-start // alignment) * alignment  # round start up to alignment
        while addr + frame_size <= end:
            try:
                yield addr, dump.read(addr, frame_size)
            except OutOfBoundsError:
                break
            addr += alignment


class _AnchorStrategy(ABC):
    """One architecture's hardware-anchor carving, selected by ``arch.name``.

    A strategy per architecture keeps every arch-specific constant and table
    shape inside its own class; the shared helpers above take no architecture
    branches, so adding a third architecture is a new strategy plus a registry
    entry, never an edit to the frame iterator or the dispatcher.
    """

    @abstractmethod
    def carve(self, dump: MemoryDump, arch: ArchDefinition) -> AnchorResult | None:
        """Return the best anchor this architecture's table yields, or None."""


class _X86IDTStrategy(_AnchorStrategy):
    """Carve the x86-64 IDT and recover the kernel-text VA and KASLR slide."""

    def carve(self, dump: MemoryDump, arch: ArchDefinition) -> AnchorResult | None:
        best: AnchorResult | None = None
        for phys, frame in _iter_aligned_frames(dump, _X86_IDT_SIZE, arch.page_size):
            evaluated = self._evaluate_frame(frame, arch)
            if evaluated is None:
                continue
            valid_gates, min_handler = evaluated
            result = self._build_result(phys, valid_gates, min_handler, arch)
            if best is None or result.confidence > best.confidence:
                best = result
        return best

    def _evaluate_frame(
        self, frame: bytes, arch: ArchDefinition
    ) -> tuple[int, int] | None:
        """Return ``(valid_gate_count, min_handler_va)`` if *frame* is an IDT.

        Empty slots (present bit clear) are skipped; any *populated* gate that
        breaks the CPU contract -- wrong selector, unknown attribute, non-zero
        reserved dword, or a handler outside kernel text -- disqualifies the
        whole frame, because a genuine IDT never mixes a valid gate with a
        malformed one.
        """
        endian = arch.endianness
        text_lo, text_hi = arch.kernel_text_vaddr_range
        valid = 0
        min_handler: int | None = None
        for i in range(_X86_IDT_ENTRIES):
            handler = self._read_gate(frame, i * _X86_GATE_SIZE, endian)
            if handler is None:  # empty slot
                continue
            if handler is False:  # malformed populated gate
                return None
            if not text_lo <= arch.mask_pointer(handler) <= text_hi:
                return None
            valid += 1
            min_handler = handler if min_handler is None else min(min_handler, handler)
        if valid < _X86_MIN_VALID_GATES or min_handler is None:
            return None
        return valid, min_handler

    @staticmethod
    def _read_gate(frame: bytes, base: int, endian: Endianness) -> int | None | bool:
        """Decode one gate: handler VA, ``None`` if empty, ``False`` if malformed.

        The three-way return keeps the CPU-contract checks (selector, attribute,
        reserved) beside the field reads they guard, so the caller only has to
        distinguish "skip", "reject frame", and "valid handler".
        """
        fmt = endian.value
        attr = frame[base + 5]
        if not attr & _X86_GATE_PRESENT:
            return None
        selector = struct.unpack_from(f"{fmt}H", frame, base + 2)[0]
        reserved = struct.unpack_from(f"{fmt}I", frame, base + 12)[0]
        if selector != _X86_KERNEL_CS or attr not in _X86_VALID_GATE_ATTRS or reserved:
            return False
        off_lo = struct.unpack_from(f"{fmt}H", frame, base)[0]
        off_mid = struct.unpack_from(f"{fmt}H", frame, base + 6)[0]
        off_hi = struct.unpack_from(f"{fmt}I", frame, base + 8)[0]
        return int(off_lo | (off_mid << 16) | (off_hi << 32))

    @staticmethod
    def _build_result(
        phys: int, valid_gates: int, min_handler: int, arch: ArchDefinition
    ) -> AnchorResult:
        """Turn a validated IDT into a text-base/slide anchor."""
        align = arch.kaslr_alignment
        text_base = _round_down(min_handler, align)
        reference = _round_down(arch.default_stext, align)
        slide = text_base - reference
        confidence = min(0.6 + valid_gates / _X86_IDT_ENTRIES * 0.4, 1.0)
        evidence = (
            f"IDT at phys {phys:#x} with {valid_gates} valid gates",
            f"lowest handler {min_handler:#x} -> text base {text_base:#x}",
            f"KASLR slide {slide:#x} vs link-time _stext {reference:#x}",
        )
        return AnchorResult(
            arch=arch.name,
            text_base=text_base,
            text_base_phys=None,
            kaslr_slide=slide,
            confidence=confidence if slide >= 0 else confidence * 0.5,
            evidence=evidence,
            provenance="hardware_anchor:x86_64_idt",
            metadata={
                "table_phys": phys,
                "valid_gates": valid_gates,
                "min_handler_va": min_handler,
            },
        )


class _AArch64VectorStrategy(_AnchorStrategy):
    """Carve the aarch64 exception vector table and recover the physical text base."""

    def carve(self, dump: MemoryDump, arch: ArchDefinition) -> AnchorResult | None:
        best: AnchorResult | None = None
        for phys, frame in _iter_aligned_frames(
            dump, _AARCH64_VECTOR_TABLE_SIZE, _AARCH64_VECTOR_ALIGN
        ):
            evaluated = self._evaluate_table(frame, phys, arch)
            if evaluated is None:
                continue
            matching, cluster_lo = evaluated
            result = self._build_result(phys, matching, cluster_lo, arch)
            if best is None or result.confidence > best.confidence:
                best = result
        return best

    def _evaluate_table(
        self, frame: bytes, table_phys: int, arch: ArchDefinition
    ) -> tuple[int, int] | None:
        """Return ``(matching_slots, cluster_min_phys)`` if *frame* is a vector table.

        A slot counts when it opens with the same word as slot 0 (the repeated
        ``kernel_ventry`` prologue) *and* carries a B/BL branch. The branch
        targets, computed physically as ``instruction_phys + displacement``,
        must then cluster inside a single window -- that clustering is what
        distinguishes the real exception-entry code from sixteen unrelated
        branches.
        """
        prologue = frame[0:4]
        if prologue == b"\x00\x00\x00\x00":  # all-zero padding is not a table
            return None
        targets: list[int] = []
        for i in range(_AARCH64_VECTOR_SLOTS):
            base = i * _AARCH64_VECTOR_SLOT_SIZE
            if frame[base : base + 4] != prologue:
                continue
            target = self._branch_target(frame, base, table_phys, arch.endianness)
            if target is not None:
                targets.append(target)
        if len(targets) < _AARCH64_MIN_MATCHING_SLOTS:
            return None
        if max(targets) - min(targets) > _AARCH64_CLUSTER_WINDOW:
            return None
        return len(targets), min(targets)

    @staticmethod
    def _branch_target(
        frame: bytes, slot_base: int, table_phys: int, endian: Endianness
    ) -> int | None:
        """Physical address the first B/BL in this slot targets, or None.

        The kernel image is mapped with a single fixed physical-to-virtual
        delta, so a target's physical address is the branch instruction's
        physical address plus the sign-extended, word-scaled displacement -- the
        delta cancels. A target that would fall at a negative physical address
        is not a real in-image branch and is rejected.
        """
        for word_off in range(0, _AARCH64_VECTOR_SLOT_SIZE, 4):
            word = struct.unpack_from(f"{endian.value}I", frame, slot_base + word_off)[0]
            opcode = word >> 26
            if opcode not in (_AARCH64_B_OPCODE, _AARCH64_BL_OPCODE):
                continue
            imm26 = word & 0x03FF_FFFF
            if imm26 & (1 << 25):  # sign-extend the 26-bit immediate
                imm26 -= 1 << 26
            target = table_phys + slot_base + word_off + (imm26 << 2)
            return target if target >= 0 else None
        return None

    @staticmethod
    def _build_result(
        phys: int, matching: int, cluster_lo: int, arch: ArchDefinition
    ) -> AnchorResult:
        """Turn a validated vector table into a physical text-base anchor."""
        text_base_phys = _round_down(cluster_lo, arch.kaslr_alignment)
        # tunable ceiling: geometry + clustering is strong, but no absolute VA
        # is recovered here, so confidence stays below the IDT's VA-backed high.
        confidence = min(0.5 + matching / _AARCH64_VECTOR_SLOTS * 0.4, 0.9)
        evidence = (
            f"vector table at phys {phys:#x} with {matching} matching slots",
            f"branch targets cluster from phys {cluster_lo:#x}",
            f"physical text base {text_base_phys:#x} (virtual slide needs a "
            "second anchor)",
        )
        return AnchorResult(
            arch=arch.name,
            text_base=None,
            text_base_phys=text_base_phys,
            kaslr_slide=None,
            confidence=confidence,
            evidence=evidence,
            provenance="hardware_anchor:aarch64_vbar",
            metadata={
                "table_phys": phys,
                "matching_slots": matching,
                "cluster_min_phys": cluster_lo,
            },
        )


#: Registry keyed by ``ArchDefinition.name``. Dispatch reads from here so a new
#: architecture is a new entry, never a conditional in ``carve_hardware_anchors``.
_STRATEGIES: Mapping[str, _AnchorStrategy] = {
    "x86_64": _X86IDTStrategy(),
    "aarch64": _AArch64VectorStrategy(),
}


def carve_hardware_anchors(
    dump: MemoryDump, arch: ArchDefinition
) -> AnchorResult | None:
    """Recover a kernel-text anchor from a CPU-mandated table, or decline.

    Dispatches to the architecture's strategy by ``arch.name`` and returns its
    best-confidence anchor. Returns ``None`` both when the architecture has no
    hardware-anchor strategy and when nothing in the dump validates as its table
    -- the two are indistinguishable to the caller, which needs only "no anchor"
    either way, and abstaining is the package rule when memory does not prove the
    answer.
    """
    strategy = _STRATEGIES.get(arch.name)
    if strategy is None:
        return None
    return strategy.carve(dump, arch)
