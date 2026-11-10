"""Tier 0 hardware-anchor carving: KASLR slide and kernel-text base, profile-free.

The CPU fixes the *format* of certain descriptor and vector tables whatever the
kernel version, config or KASLR, so a page that reads as one of them by its
geometry locates kernel text with zero symbols. The registers that point at them
(IDTR, VBAR_EL1) are CPU state and absent from a capture; the tables are in RAM.

- **x86-64 IDT**: 256 sixteen-byte gates in one page-aligned page, each storing
  its handler VA *absolutely* next to ``__KERNEL_CS``, a present bit, a gate-type
  attribute and a zero reserved dword. It yields a kernel-text VA and an *upper
  bound* on the KASLR slide: the lowest handler is an entry stub inside ``.text``,
  not ``_stext``.
- **aarch64 exception vectors**: sixteen 128-byte slots, 2 KiB-aligned, each
  opening with the same ``kernel_ventry`` prologue and a PC-relative B/BL into the
  shared entry code. The image is mapped with one fixed phys-to-virt delta, so a
  target's physical address is ``instruction_phys + displacement``: the table
  locates text *physically* only, and the virtual slide needs a second anchor.

Constants that encode a kernel-layout assumption rather than CPU geometry are
marked ``tunable``; selector, gate size, slot geometry and branch opcodes are the
hardware contract and are not.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from struct import Struct
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from pakunoda.arch.base import Endianness
from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump

__all__ = [
    "HARDWARE_ANCHOR_SYMBOLS",
    "AnchorResult",
    "GateTableVerdict",
    "IdtGeometry",
    "carve_hardware_anchors",
    "idt_geometry",
    "idt_table_symbol",
    "validate_gate_table",
]

#: Precompiled unsigned readers keyed by byte order, for the hot per-gate decode.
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
# `_X86_KERNEL_CS` and `_X86_VALID_GATE_ATTRS` are stable Linux-x86 conventions,
# not CPU geometry: the CPU fixes the descriptor layout, not which selector or
# legal gate types a kernel emits.
#: __KERNEL_CS in x86-64 long mode: GDT index 2, RPL 0.
_X86_KERNEL_CS = 0x0010
#: The only gate attributes a long-mode kernel emits: interrupt/trap gate,
#: DPL 0 or DPL 3, present. Task gates do not exist in long mode.
_X86_VALID_GATE_ATTRS = frozenset({0x8E, 0x8F, 0xEE, 0xEF})

#: tunable -- minimum populated, well-formed gates before a 4 KiB page is
#: accepted as an IDT. A real x86-64 kernel fills all 256 vectors, so this is a
#: wide margin against a page that merely opens like a gate table.
_X86_MIN_VALID_GATES = 32

#: Linux's name for the carved page. ``linux.check_idt`` requires ``idt_table``,
#: and the carve reaches it from CPU geometry alone, so it is published even when
#: ``CONFIG_KALLSYMS=n`` leaves no other source.
_X86_IDT_SYMBOL = "idt_table"


class _GateState(Enum):
    """The two non-handler outcomes of decoding an x86 IDT gate.

    A gate decode yields either a handler virtual address (an ``int``) or one of
    these states. They stay a distinct type -- not ``None``/``False`` -- so the
    caller cannot trip the ``False == 0`` hazard a boolean tri-state carries.
    """

    EMPTY = auto()  # present bit clear: an unused vector, skip it
    MALFORMED = auto()  # populated but breaks the CPU contract: reject the frame


#: Exception vectors whose handler name is stable enough to confirm a gate
#: table by name, each with every spelling a kernel release has used for it:
#: pre-5.8 bare names, 5.8+ ``asm_exc_*`` idtentry stubs, the KVM-guest
#: ``async_page_fault`` (pre-5.8 ``kvm_apf_trap_init``) and the Xen PV
#: trampolines. A Linux-x86 software convention, not CPU geometry.
_X86_HANDLER_RECIPE: tuple[tuple[int, frozenset[str]], ...] = (
    (0, frozenset({"asm_exc_divide_error", "divide_error"})),
    (3, frozenset({"asm_exc_int3", "int3", "xen_asm_exc_int3", "xen_int3"})),
    (
        13,
        frozenset(
            {
                "asm_exc_general_protection",
                "general_protection",
                "xen_asm_exc_general_protection",
                "xen_general_protection",
            }
        ),
    ),
    (
        14,
        frozenset(
            {
                "asm_exc_page_fault",
                "page_fault",
                "async_page_fault",
                "xen_asm_exc_page_fault",
                "xen_page_fault",
            }
        ),
    ),
)


@dataclass(frozen=True)
class IdtGeometry:
    """The shape of an architecture's interrupt descriptor table and its pointer.

    Published by a strategy so a consumer that hunts for the in-memory
    descriptor pointer (``struct desc_ptr idt_descr``) never spells an x86
    constant itself. ``desc_limit`` is the limit field such a pointer carries
    (size minus one, as ``lidt`` expects); ``desc_alignment`` is the scan
    stride for the packed descriptor; ``handler_recipe`` maps a vector to the
    handler names that may legitimately sit behind it.
    """

    entries: int
    gate_size: int
    desc_alignment: int
    handler_recipe: tuple[tuple[int, frozenset[str]], ...]

    @property
    def table_size(self) -> int:
        """Bytes in the whole table."""
        return self.entries * self.gate_size

    @property
    def desc_limit(self) -> int:
        """The limit a descriptor pointer stores for this table."""
        return self.table_size - 1


@dataclass(frozen=True)
class GateTableVerdict:
    """A frame that validated as a gate table, with every vector decoded.

    ``handlers`` holds one entry per vector: the handler VA of a populated gate,
    or None for an empty one. ``valid_gates`` counts the populated gates and
    ``min_handler`` is the lowest handler VA.
    """

    valid_gates: int
    min_handler: int
    handlers: tuple[int | None, ...]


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

    - ``text_base`` -- an *upper bound* on the kernel-text base *virtual*
      address. Populated on x86-64, whose IDT gates store handler VAs
      absolutely, so a VA inside ``.text`` (and the ``kaslr_slide`` bound
      derived from it) is recoverable.
    - ``text_base_phys`` -- kernel-text base *physical* address. Populated on
      aarch64, whose vector table branches are PC-relative and therefore locate
      text physically but not virtually; ``text_base`` and ``kaslr_slide`` are
      then ``None`` because no absolute VA is recoverable from the table alone.

    ``confidence`` follows the ``ScanResult`` scale (0.0-1.0). ``evidence`` is
    human-readable justification; ``provenance`` names the carving method;
    ``metadata`` carries the numeric facts a caller may want to audit.

    ``table_symbol`` and ``table_phys`` describe the carved table *itself*
    rather than the text it locates, so the x86-64 IDT can be published as
    ``idt_table``. ``table_symbol`` is None when the table is not a symbol a
    profile carries (the aarch64 vector table).
    """

    arch: str
    text_base: int | None
    text_base_phys: int | None
    #: An **upper bound on** the KASLR slide, published for audit only; no
    #: consumer may de-shift with it. ``text_base`` is the lowest IDT handler
    #: (``irq_entries_start`` in ``.entry.text``) rounded down to the KASLR
    #: alignment, so the bound overshoots by ``round_down(irq_entries_start -
    #: _stext, kaslr_alignment)``, a per-build layout fact (0-18 MiB across the
    #: validation corpus) that cannot be corrected without a symbol table.
    kaslr_slide: int | None
    confidence: float
    evidence: tuple[str, ...]
    provenance: str
    metadata: Mapping[str, int] = field(default_factory=dict)
    #: The symbol name of the carved table, or None when the kernel's name for
    #: it is not one a Volatility profile is expected to carry.
    table_symbol: str | None = None
    #: Physical address of the carved table itself. Mirrored into ``metadata``
    #: by every strategy, which is the audit bag rather than the contract;
    #: consumers read this field, whose type says it is always an address.
    table_phys: int | None = None

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be 0.0-1.0, got {self.confidence}")
        if self.text_base is None and self.text_base_phys is None:
            raise ValueError("an anchor must locate text virtually or physically")
        if self.table_symbol is not None and self.table_phys is None:
            raise ValueError(
                f"anchor names table symbol {self.table_symbol!r} but gives it no physical address"
            )


def _round_down(value: int, alignment: int) -> int:
    """Round *value* down to a multiple of *alignment*."""
    return value - (value % alignment)


def _iter_aligned_prefixes(
    dump: MemoryDump, frame_size: int, alignment: int, prefix_size: int
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(phys_addr, prefix_bytes)`` for every *alignment*-aligned frame.

    Frames lie inside one of the dump's ``physical_ranges`` -- the *whole* frame,
    so the caller's later full read never crosses a range gap -- but only the
    leading *prefix_size* bytes are read, so most frames are rejected without
    reading the frame.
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

    @property
    @abstractmethod
    def table_symbol(self) -> str | None:
        """The symbol name of this table, or None when it is not one.

        Declared on the strategy so `HARDWARE_ANCHOR_SYMBOLS` can be derived from
        the registry before any dump is read.
        """

    @abstractmethod
    def alignment(self, arch: ArchDefinition) -> int:
        """Address alignment the CPU mandates for this table."""

    @property
    def idt_geometry(self) -> IdtGeometry | None:
        """Descriptor-table geometry, or None when the table has no IDT shape."""
        return None

    def validate_gate_table(self, frame: bytes, arch: ArchDefinition) -> GateTableVerdict | None:
        """Decode *frame* as a gate table; None here because there is none."""
        return None

    @abstractmethod
    def _prefix_ok(self, prefix: bytes, phys: int, arch: ArchDefinition) -> bool:
        """Whether the leading prefix could open a real table (cheap reject)."""

    @abstractmethod
    def _evaluate(self, frame: bytes, phys: int, arch: ArchDefinition) -> _Evidence | None:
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
            result = self._carve_frame(dump, phys, arch)
            if result is None:
                continue
            if best is None or result.confidence > best.confidence:
                best = result
                if best.confidence >= ceiling:
                    break  # unique table: a ceiling match cannot be beaten
        return best

    def _carve_frame(
        self, dump: MemoryDump, phys: int, arch: ArchDefinition
    ) -> AnchorResult | None:
        """Read, validate and score the frame at *phys*; None at any decline.

        Runs only for frames whose prefix survived ``_prefix_ok``, so the cheap
        reject in ``carve``'s sweep stays a single call per aligned frame.
        """
        try:
            frame = dump.read(phys, self.frame_size)
        except OutOfBoundsError:
            return None
        evaluated = self._evaluate(frame, phys, arch)
        if evaluated is None:
            return None
        return self._build_result(phys, evaluated, arch)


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

    @property
    def table_symbol(self) -> str | None:
        return _X86_IDT_SYMBOL

    def alignment(self, arch: ArchDefinition) -> int:
        return arch.page_size  # the IDT is one page, page-aligned

    @property
    def idt_geometry(self) -> IdtGeometry | None:
        return IdtGeometry(
            entries=_X86_IDT_ENTRIES,
            gate_size=_X86_GATE_SIZE,
            # `struct desc_ptr` is __packed: 2-byte stride, not pointer stride.
            desc_alignment=2,
            handler_recipe=_X86_HANDLER_RECIPE,
        )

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

    def _evaluate(self, frame: bytes, phys: int, arch: ArchDefinition) -> tuple[int, int] | None:
        """Return ``(valid_gate_count, min_handler_va)`` if *frame* is an IDT."""
        verdict = self.validate_gate_table(frame, arch)
        if verdict is None:
            return None
        return verdict.valid_gates, verdict.min_handler

    def validate_gate_table(self, frame: bytes, arch: ArchDefinition) -> GateTableVerdict | None:
        """Return every vector's decoded handler if *frame* is an IDT.

        Empty slots (present bit clear) are skipped; any *populated* gate that
        breaks the CPU contract -- wrong selector, unknown attribute, non-zero
        reserved dword, or a handler outside kernel text -- disqualifies the
        whole frame, because a genuine IDT never mixes a valid gate with a
        malformed one.
        """
        if len(frame) < _X86_IDT_SIZE:
            return None
        endian = arch.endianness
        text_lo, text_hi = arch.kernel_text_vaddr_range
        handlers: list[int | None] = []
        for i in range(_X86_IDT_ENTRIES):
            gate = self._read_gate(frame, i * _X86_GATE_SIZE, endian)
            if gate is _GateState.EMPTY:
                handlers.append(None)
                continue
            if gate is _GateState.MALFORMED:
                return None
            handler = gate  # a populated, well-formed gate: its handler VA
            if not text_lo <= arch.mask_pointer(handler) <= text_hi:
                return None
            handlers.append(handler)
        return self._verdict(handlers)

    @staticmethod
    def _verdict(handlers: list[int | None]) -> GateTableVerdict | None:
        """The verdict for a frame's decoded handlers, or None if too few are populated."""
        populated = [h for h in handlers if h is not None]
        if len(populated) < _X86_MIN_VALID_GATES:
            return None
        return GateTableVerdict(len(populated), min(populated), tuple(handlers))

    @staticmethod
    def _read_gate(frame: bytes, base: int, endian: Endianness) -> int | _GateState:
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
        """Turn a validated IDT into a text-base/slide anchor.

        ``table_phys`` is the IDT page itself, which is what lets ``idt_table``
        be published from hardware geometry alone.
        """
        valid_gates, min_handler = evidence
        text_base = _round_down(min_handler, arch.kaslr_alignment)
        base_confidence = min(0.6 + valid_gates / _X86_IDT_ENTRIES * 0.4, 1.0)
        kaslr_slide, confidence, slide_evidence = _x86_slide_reading(
            text_base, base_confidence, arch
        )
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
            table_symbol=self.table_symbol,
            table_phys=phys,
        )


def _x86_slide_reading(
    text_base: int, base_confidence: float, arch: ArchDefinition
) -> tuple[int | None, float, str]:
    """``(kaslr_slide, confidence, evidence line)`` for an IDT's text base.

    `arch.resolve_kaslr` owns the non-negativity/alignment policy. When it
    rejects the shift, the text base is kept but confidence is halved and no
    slide is published.
    """
    reading = arch.resolve_kaslr({"_stext": text_base})
    if reading is None:
        return (
            None,
            base_confidence * 0.5,
            "KASLR slide rejected by arch policy (negative or misaligned)",
        )
    slide, reference = reading
    return (
        slide,
        base_confidence,
        f"KASLR slide upper bound {slide:#x} vs link-time _stext "
        f"{reference:#x} (the handler is an entry stub inside .text, "
        "not _stext; measured 0-18 MiB high)",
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

    @property
    def table_symbol(self) -> str | None:
        """None: no Volatility plugin asks for the kernel's ``vectors``.

        The carve also recovers no absolute VA (the branches are PC-relative),
        so there would be no address to publish under a name anyway.
        """
        return None

    def alignment(self, arch: ArchDefinition) -> int:
        return _AARCH64_VECTOR_ALIGN  # VBAR_EL1 requires 2 KiB alignment

    def _prefix_ok(self, prefix: bytes, phys: int, arch: ArchDefinition) -> bool:
        """Reject an all-zero first word -- padding, never a ``kernel_ventry`` prologue.

        This drops the dominant all-zero regions for one 4-byte read; survivors
        still face the full test in ``_evaluate``.
        """
        return prefix[0:4] != b"\x00\x00\x00\x00"

    def _evaluate(self, frame: bytes, phys: int, arch: ArchDefinition) -> tuple[int, int] | None:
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

        The image's single phys-to-virt delta cancels, so the target is the
        instruction's physical address plus the sign-extended, word-scaled
        displacement. A negative target is not an in-image branch: None.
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
        """Turn a validated vector table into a physical text-base anchor.

        Confidence caps at `confidence_ceiling` (0.9). ``table_phys`` is reported
        although `table_symbol` is None: only the name is declined.
        """
        matching, cluster_lo = evidence
        text_base_phys = _round_down(cluster_lo, arch.kaslr_alignment)
        confidence = min(0.5 + matching / _AARCH64_VECTOR_SLOTS * 0.4, 0.9)
        evidence_lines = (
            f"vector table at phys {phys:#x} with {matching} matching slots",
            f"branch targets cluster from phys {cluster_lo:#x}",
            f"physical text base {text_base_phys:#x} (virtual slide needs a second anchor)",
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
            table_symbol=self.table_symbol,
            table_phys=phys,
        )


#: Registry keyed by ``ArchDefinition.name``. Dispatch reads from here so a new
#: architecture is a new entry, never a conditional in ``carve_hardware_anchors``.
_STRATEGIES: Mapping[str, _AnchorStrategy[Any]] = {
    "x86_64": _X86IDTStrategy(),
    "aarch64": _AArch64VectorStrategy(),
}

#: Every symbol a hardware-anchor carve can publish, across all architectures.
#: Derived from the registry so it cannot drift from the strategies; one whose
#: ``table_symbol`` is None contributes nothing.
HARDWARE_ANCHOR_SYMBOLS: frozenset[str] = frozenset(
    strategy.table_symbol for strategy in _STRATEGIES.values() if strategy.table_symbol is not None
)


def carve_hardware_anchors(dump: MemoryDump, arch: ArchDefinition) -> AnchorResult | None:
    """Recover a kernel-text anchor from a CPU-mandated table, or decline.

    Dispatches to the architecture's strategy by ``arch.name`` and returns its
    best-confidence anchor. Returns ``None`` both when the architecture has no
    strategy and when nothing in the dump validates as its table.
    """
    strategy = _STRATEGIES.get(arch.name)
    if strategy is None:
        return None
    return strategy.carve(dump, arch)


def idt_geometry(arch: ArchDefinition) -> IdtGeometry | None:
    """The architecture's IDT geometry, or None when it has no IDT."""
    strategy = _STRATEGIES.get(arch.name)
    return None if strategy is None else strategy.idt_geometry


def idt_table_symbol(arch: ArchDefinition) -> str | None:
    """The symbol naming the architecture's IDT, or None when it has no IDT.

    Both halves come from the strategy: a table with no IDT geometry has no
    descriptor to follow, whatever it is called, so it answers None too.
    """
    strategy = _STRATEGIES.get(arch.name)
    if strategy is None or strategy.idt_geometry is None:
        return None
    return strategy.table_symbol


def validate_gate_table(raw: bytes, arch: ArchDefinition) -> GateTableVerdict | None:
    """Validate *raw* as the architecture's gate table with the carve's own rules.

    The single validator the page carve uses, exposed so a pointer-directed
    route (``recovery.idt_descr``) judges a page by exactly the same contract.
    None when *raw* is not a gate table or the architecture has none.
    """
    strategy = _STRATEGIES.get(arch.name)
    return None if strategy is None else strategy.validate_gate_table(raw, arch)
