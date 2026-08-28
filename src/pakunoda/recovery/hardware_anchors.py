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

from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum, auto
from struct import Struct
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from pakunoda.arch.base import Endianness
from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump

__all__ = ["AnchorResult", "carve_hardware_anchors"]

#: Precompiled unsigned readers, one per byte order, built once at import so the
#: hot per-gate/per-word decode never rebuilds a ``struct`` format string. Keyed
#: by ``Endianness`` so the arch's byte order selects the reader with no inline
#: format spelling (the job ``ArchDefinition.struct_format`` does elsewhere).
_U16: Mapping[Endianness, Struct] = {
    Endianness.LITTLE: Struct("<H"),
    Endianness.BIG: Struct(">H"),
}
_U32: Mapping[Endianness, Struct] = {
    Endianness.LITTLE: Struct("<I"),
    Endianness.BIG: Struct(">I"),
}


# ── x86-64 IDT geometry (CPU-mandated: not tunable) ──────────────────────────
_X86_IDT_ENTRIES = 256
_X86_GATE_SIZE = 16
_X86_IDT_SIZE = _X86_IDT_ENTRIES * _X86_GATE_SIZE  # 4096, exactly one page
#: Present bit (bit 7) of the type/attribute byte.
_X86_GATE_PRESENT = 0x80
# NOTE: `_X86_KERNEL_CS` and `_X86_VALID_GATE_ATTRS` below are Linux-x86 *kernel
# conventions*, not CPU-mandated geometry like the gate size and present bit
# above. The CPU fixes the descriptor layout; it does not fix which selector a
# kernel loads or which of the legal gate types it chooses to emit. Both are
# stable Linux facts we rely on, but they are the software contract, not the
# hardware one.
#: __KERNEL_CS in x86-64 long mode: GDT index 2, RPL 0.
_X86_KERNEL_CS = 0x0010
#: The only gate attributes a long-mode kernel emits: interrupt/trap gate,
#: DPL 0 or DPL 3, present. Task gates do not exist in long mode.
_X86_VALID_GATE_ATTRS = frozenset({0x8E, 0x8F, 0xEE, 0xEF})

#: tunable -- minimum populated, well-formed gates before a 4 KiB page is
#: accepted as an IDT. A real x86-64 kernel fills all 256 vectors, so this is a
#: wide margin against a page that merely opens like a gate table.
_X86_MIN_VALID_GATES = 32


class _GateState(Enum):
    """The two non-handler outcomes of decoding an x86 IDT gate.

    A gate decode yields either a handler virtual address (an ``int``) or one of
    these states. They stay a distinct type -- not ``None``/``False`` -- so the
    caller cannot trip the ``False == 0`` hazard a boolean tri-state carries.
    """

    EMPTY = auto()  # present bit clear: an unused vector, skip it
    MALFORMED = auto()  # populated but breaks the CPU contract: reject the frame

# ── aarch64 vector-table geometry (CPU-mandated: not tunable) ────────────────
_AARCH64_VECTOR_SLOTS = 16
_AARCH64_VECTOR_SLOT_SIZE = 128
_AARCH64_VECTOR_TABLE_SIZE = _AARCH64_VECTOR_SLOTS * _AARCH64_VECTOR_SLOT_SIZE  # 2048
#: VBAR_EL1 requires the table to be 2 KiB-aligned.
_AARCH64_VECTOR_ALIGN = 2048
#: The cheap-reject read: one A64 instruction word (slot 0's opening prologue).
_AARCH64_PREFIX_SIZE = 4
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


def _iter_aligned_prefixes(
    dump: MemoryDump, frame_size: int, alignment: int, prefix_size: int
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(phys_addr, prefix_bytes)`` for every aligned frame in the dump.

    The scan is bounded by *alignment*: it visits one offset per aligned frame
    rather than every byte, which is what makes carving a CPU-mandated table
    (page- or 2 KiB-aligned by hardware rule) a linear pass over frame starts
    instead of a brute-force sweep. Frames are clipped to the dump's own
    ``physical_ranges`` so a LiME/ELF gap is never read across.

    Only the leading *prefix_size* bytes are read here -- the first descriptor
    or slot -- so the vast majority of frames, which are not tables, are
    rejected without ever reading or allocating the whole frame. The full frame
    is read by the caller only after the prefix survives its cheap test. Offsets
    are still gated on the *whole* frame fitting inside the range, so a later
    full read never crosses a range boundary.
    """
    for start, end in dump.format.physical_ranges():
        addr = -(-start // alignment) * alignment  # round start up to alignment
        while addr + frame_size <= end:
            try:
                yield addr, dump.read(addr, prefix_size)
            except OutOfBoundsError:
                break
            addr += alignment


_Evidence = TypeVar("_Evidence")


class _AnchorStrategy(ABC, Generic[_Evidence]):
    """One architecture's hardware-anchor carving, selected by ``arch.name``.

    A strategy per architecture keeps every arch-specific constant and table
    shape inside its own class. The best-by-confidence sweep is identical across
    architectures, so it lives here as a template method: ``carve`` walks aligned
    frames, rejects each cheaply by its prefix, evaluates the survivors, and
    keeps the highest-confidence result, stopping the instant a frame reaches the
    architecture's ``confidence_ceiling`` -- the table is unique, so nothing
    after a ceiling-confidence match can beat it and the rest of a multi-gigabyte
    dump is pure waste. Each subclass supplies only its frame geometry, a
    prefix test, a per-frame ``_evaluate``, and a ``_build_result``; the loop
    itself takes no architecture branches, so adding a third architecture is a
    new strategy plus a registry entry.

    *_Evidence* is whatever fact bundle ``_evaluate`` hands ``_build_result`` --
    each architecture names its own -- so the base loop stays agnostic to it.
    """

    @property
    @abstractmethod
    def frame_size(self) -> int:
        """Total size in bytes of one candidate table frame."""

    @property
    @abstractmethod
    def prefix_size(self) -> int:
        """Bytes of the frame read up front to reject a non-table cheaply."""

    @property
    @abstractmethod
    def confidence_ceiling(self) -> float:
        """Highest confidence this architecture's evidence can reach.

        Reaching it ends the sweep: no later frame can beat a ceiling match.
        """

    @abstractmethod
    def alignment(self, arch: ArchDefinition) -> int:
        """Address alignment the CPU mandates for this table."""

    @abstractmethod
    def _prefix_ok(self, prefix: bytes, phys: int, arch: ArchDefinition) -> bool:
        """Whether the leading prefix could open a real table (cheap reject)."""

    @abstractmethod
    def _evaluate(
        self, frame: bytes, phys: int, arch: ArchDefinition
    ) -> _Evidence | None:
        """Return this frame's evidence bundle if it validates, else None."""

    @abstractmethod
    def _build_result(
        self, phys: int, evidence: _Evidence, arch: ArchDefinition
    ) -> AnchorResult | None:
        """Turn a validated frame's evidence into an anchor, or decline it."""

    def carve(self, dump: MemoryDump, arch: ArchDefinition) -> AnchorResult | None:
        """Return the best anchor this architecture's table yields, or None."""
        best: AnchorResult | None = None
        ceiling = self.confidence_ceiling
        frames = _iter_aligned_prefixes(
            dump, self.frame_size, self.alignment(arch), self.prefix_size
        )
        for phys, prefix in frames:
            if not self._prefix_ok(prefix, phys, arch):
                continue
            try:
                frame = dump.read(phys, self.frame_size)
            except OutOfBoundsError:
                continue
            evaluated = self._evaluate(frame, phys, arch)
            if evaluated is None:
                continue
            result = self._build_result(phys, evaluated, arch)
            if result is None:
                continue
            if best is None or result.confidence > best.confidence:
                best = result
                if best.confidence >= ceiling:
                    break  # unique table: a ceiling match cannot be beaten
        return best


class _X86IDTStrategy(_AnchorStrategy[tuple[int, int]]):
    """Carve the x86-64 IDT and recover the kernel-text VA and KASLR slide."""

    @property
    def frame_size(self) -> int:
        return _X86_IDT_SIZE

    @property
    def prefix_size(self) -> int:
        return _X86_GATE_SIZE  # gate 0, always populated in a real IDT

    @property
    def confidence_ceiling(self) -> float:
        return 1.0  # all 256 gates valid: a VA-backed perfect match

    def alignment(self, arch: ArchDefinition) -> int:
        return arch.page_size  # the IDT is one page, page-aligned

    def _prefix_ok(self, prefix: bytes, phys: int, arch: ArchDefinition) -> bool:
        """Accept a frame only if its first gate is a populated, in-text gate.

        A real IDT always populates vector 0 (#DE, divide error) with a
        kernel-text handler, so an empty or malformed first gate cannot open one
        -- which lets an all-zero page or random noise fall out here for the cost
        of a 16-byte read, before the 4 KiB frame is ever touched.
        """
        handler = self._read_gate(prefix, 0, arch.endianness)
        if not isinstance(handler, int):
            return False
        text_lo, text_hi = arch.kernel_text_vaddr_range
        return text_lo <= arch.mask_pointer(handler) <= text_hi

    def _evaluate(
        self, frame: bytes, phys: int, arch: ArchDefinition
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
            gate = self._read_gate(frame, i * _X86_GATE_SIZE, endian)
            if gate is _GateState.EMPTY:
                continue
            if gate is _GateState.MALFORMED:
                return None
            handler = gate  # a populated, well-formed gate: its handler VA
            if not text_lo <= arch.mask_pointer(handler) <= text_hi:
                return None
            valid += 1
            min_handler = handler if min_handler is None else min(min_handler, handler)
        if valid < _X86_MIN_VALID_GATES or min_handler is None:
            return None
        return valid, min_handler

    @staticmethod
    def _read_gate(
        frame: bytes, base: int, endian: Endianness
    ) -> int | _GateState:
        """Decode one gate: its handler VA, or a ``_GateState`` for a non-handler.

        Returns the handler virtual address for a populated, well-formed gate;
        ``_GateState.EMPTY`` when the present bit is clear; ``_GateState.MALFORMED``
        when a populated gate breaks the CPU contract (selector, attribute, or
        reserved dword). The explicit states keep the "skip", "reject frame", and
        "valid handler" cases apart with no ``False == 0`` hazard.
        """
        attr = frame[base + 5]
        if not attr & _X86_GATE_PRESENT:
            return _GateState.EMPTY
        selector = _U16[endian].unpack_from(frame, base + 2)[0]
        reserved = _U32[endian].unpack_from(frame, base + 12)[0]
        if selector != _X86_KERNEL_CS or attr not in _X86_VALID_GATE_ATTRS or reserved:
            return _GateState.MALFORMED
        off_lo = _U16[endian].unpack_from(frame, base)[0]
        off_mid = _U16[endian].unpack_from(frame, base + 6)[0]
        off_hi = _U32[endian].unpack_from(frame, base + 8)[0]
        return int(off_lo | (off_mid << 16) | (off_hi << 32))

    def _build_result(
        self, phys: int, evidence: tuple[int, int], arch: ArchDefinition
    ) -> AnchorResult | None:
        """Turn a validated IDT into a text-base/slide anchor."""
        valid_gates, min_handler = evidence
        text_base = _round_down(min_handler, arch.kaslr_alignment)
        base_confidence = min(0.6 + valid_gates / _X86_IDT_ENTRIES * 0.4, 1.0)
        # The KASLR non-negativity/alignment policy has one home:
        # `arch.resolve_kaslr`. It returns `(slide, link-time _stext)` for an
        # acceptable shift and declines (None) a negative or misaligned one.
        reading = arch.resolve_kaslr({"_stext": text_base})
        if reading is not None:
            slide, reference = reading
            kaslr_slide: int | None = slide
            confidence = base_confidence
            slide_evidence = (
                f"KASLR slide {slide:#x} vs link-time _stext {reference:#x}"
            )
        else:
            # The arch rejected this candidate's shift. Honour that: keep the
            # located text base but halve confidence and publish no slide we
            # cannot stand behind.
            kaslr_slide = None
            confidence = base_confidence * 0.5
            slide_evidence = "KASLR slide rejected by arch policy (negative or misaligned)"
        evidence_lines = (
            f"IDT at phys {phys:#x} with {valid_gates} valid gates",
            f"lowest handler {min_handler:#x} -> text base {text_base:#x}",
            slide_evidence,
        )
        return AnchorResult(
            arch=arch.name,
            text_base=text_base,
            text_base_phys=None,
            kaslr_slide=kaslr_slide,
            confidence=confidence,
            evidence=evidence_lines,
            provenance="hardware_anchor:x86_64_idt",
            metadata={
                "table_phys": phys,
                "valid_gates": valid_gates,
                "min_handler_va": min_handler,
            },
        )


class _AArch64VectorStrategy(_AnchorStrategy[tuple[int, int]]):
    """Carve the aarch64 exception vector table and recover the physical text base."""

    @property
    def frame_size(self) -> int:
        return _AARCH64_VECTOR_TABLE_SIZE

    @property
    def prefix_size(self) -> int:
        # Only slot 0's first instruction word is inspected for the cheap
        # reject, so read just that word -- not the whole 128-byte slot -- across
        # the millions of aligned frames the sweep visits.
        return _AARCH64_PREFIX_SIZE

    @property
    def confidence_ceiling(self) -> float:
        # Geometry + clustering is strong, but no absolute VA is recovered here,
        # so the ceiling stays below the IDT's VA-backed high.
        return 0.9

    def alignment(self, arch: ArchDefinition) -> int:
        return _AARCH64_VECTOR_ALIGN  # VBAR_EL1 requires 2 KiB alignment

    def _prefix_ok(self, prefix: bytes, phys: int, arch: ArchDefinition) -> bool:
        """Reject an all-zero slot 0 -- padding, never a vector table's prologue.

        A real table opens slot 0 with the ``kernel_ventry`` prologue, so a
        zero prologue lets the dominant all-zero regions fall out for one slot's
        read before the whole 2 KiB frame is touched. Frames that survive still
        face the full prologue-repeat and branch-clustering test in ``_evaluate``.
        """
        return prefix[0:4] != b"\x00\x00\x00\x00"

    def _evaluate(
        self, frame: bytes, phys: int, arch: ArchDefinition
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
            target = self._branch_target(frame, base, phys, arch.endianness)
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
        reader = _U32[endian]
        for word_off in range(0, _AARCH64_VECTOR_SLOT_SIZE, 4):
            word = reader.unpack_from(frame, slot_base + word_off)[0]
            opcode = word >> 26
            if opcode not in (_AARCH64_B_OPCODE, _AARCH64_BL_OPCODE):
                continue
            imm26 = word & 0x03FF_FFFF
            if imm26 & (1 << 25):  # sign-extend the 26-bit immediate
                imm26 -= 1 << 26
            target = table_phys + slot_base + word_off + (imm26 << 2)
            return target if target >= 0 else None
        return None

    def _build_result(
        self, phys: int, evidence: tuple[int, int], arch: ArchDefinition
    ) -> AnchorResult | None:
        """Turn a validated vector table into a physical text-base anchor."""
        matching, cluster_lo = evidence
        text_base_phys = _round_down(cluster_lo, arch.kaslr_alignment)
        # The confidence caps at `confidence_ceiling` (0.9): geometry + clustering
        # is strong, but no absolute VA is recovered here, so it stays below the
        # IDT's VA-backed high.
        confidence = min(0.5 + matching / _AARCH64_VECTOR_SLOTS * 0.4, 0.9)
        evidence_lines = (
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
            evidence=evidence_lines,
            provenance="hardware_anchor:aarch64_vbar",
            metadata={
                "table_phys": phys,
                "matching_slots": matching,
                "cluster_min_phys": cluster_lo,
            },
        )


#: Registry keyed by ``ArchDefinition.name``. Dispatch reads from here so a new
#: architecture is a new entry, never a conditional in ``carve_hardware_anchors``.
_STRATEGIES: Mapping[str, _AnchorStrategy[Any]] = {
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
