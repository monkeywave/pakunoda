"""Architecture abstractions for pakunoda.

Each supported architecture is an ArchDefinition subclass providing:
- Pointer size, endianness, page size
- Scan regions for BTF and kallsyms in physical memory
- Kernel virtual address ranges
- Byte-order-aware magic bytes for scanning
"""

from __future__ import annotations

import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, IntEnum


class Endianness(Enum):
    """Byte order. Values are struct format characters."""

    LITTLE = "<"
    BIG = ">"

    def __str__(self) -> str:
        return self.name.lower()


class ScannerWave(IntEnum):
    """Execution ordering for scanners.

    Lower wave numbers run first. Scanners within the same wave
    execute sequentially (mmap is not thread-safe).
    """

    DISCOVERY = 0      # Banner, DTB, arch detection
    PRIMARY = 1        # BTF, kallsyms
    SUPPLEMENTAL = 2   # Kernel config, vmcoreinfo
    VALIDATION = 3     # Cross-validation checks


@dataclass(frozen=True)
class ScanRegion:
    """A physical address range to scan in a memory dump."""

    start: int
    end: int
    alignment: int = 4
    description: str = ""

    def __post_init__(self) -> None:
        if self.start >= self.end:
            raise ValueError(f"start ({self.start:#x}) must be < end ({self.end:#x})")
        if self.alignment < 1:
            raise ValueError(f"alignment must be >= 1, got {self.alignment}")


class ArchDefinition(ABC):
    """Abstract base for architecture definitions.

    To add a new architecture (e.g., x86-32, MIPS, ARM32):
    1. Create a new file in pakunoda/arch/ (e.g., mips.py)
    2. Subclass ArchDefinition and implement all abstract properties
    3. Register it in ArchRegistry
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Short architecture name (e.g., 'x86_64', 'aarch64')."""

    @property
    @abstractmethod
    def pointer_size(self) -> int:
        """Pointer width in bytes (4 or 8)."""

    @property
    @abstractmethod
    def endianness(self) -> Endianness:
        """Byte order for this architecture."""

    @property
    @abstractmethod
    def page_size(self) -> int:
        """Default page size in bytes."""

    @property
    @abstractmethod
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Priority regions for BTF scanning, ordered by likelihood."""

    @property
    @abstractmethod
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Priority regions for kallsyms scanning, ordered by likelihood."""

    @property
    @abstractmethod
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        """Expected virtual address range for kernel text (start, end)."""

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full kernel virtual address range (includes direct mapping, vmalloc, etc.)."""
        return self.kernel_text_vaddr_range

    def mask_pointer(self, value: int) -> int:
        """Strip architecture-specific tag bits from a pointer value.

        Default: identity. ARM64 with CONFIG_KASAN_SW_TAGS / MTE encodes
        an allocation tag in the top byte of every kernel pointer; that
        byte is not part of the addressable VA. Subclasses for tagged
        architectures override this to clear the tag so kernel-VA range
        checks see the canonical address.
        """
        return value

    def is_kernel_va(self, value: int) -> bool:
        """Return True if `value` falls within this architecture's kernel VA range.

        Applies `mask_pointer` first so tagged-pointer architectures
        (ARM64 KASAN_SW_TAGS / MTE) match correctly. Use this helper in
        place of inline `va_lo <= value <= va_hi` checks so the masking
        cannot be forgotten by future call sites.
        """
        masked = self.mask_pointer(value)
        va_lo, va_hi = self.kernel_va_range
        return va_lo <= masked <= va_hi

    @property
    def default_kernel_base(self) -> int:
        """Default kernel text virtual base (no KASLR)."""
        return self.kernel_text_vaddr_range[0]

    @property
    def kernel_image_va_floor(self) -> int:
        """Lowest virtual address a statically-linked kernel symbol can occupy.

        Distinct from `kernel_va_range`, which spans every kernel mapping
        including the linear map and vmalloc. A static kernel symbol lives in
        the image, so an address below this floor identifies a recovery failure
        rather than an unusual layout.

        Defaults to the start of the kernel text range, which is correct wherever
        that range describes the image; architectures whose text range is drawn
        wider must override.
        """
        return self.kernel_text_vaddr_range[0]

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        Subclasses should override with CONFIG_PHYSICAL_START-aware values.
        Defaults to kernel_text_vaddr_range start.
        """
        return self.kernel_text_vaddr_range[0]

    @property
    def has_absolute_percpu(self) -> bool:
        """Whether this arch uses ABSOLUTE_PERCPU kallsyms encoding."""
        return False

    @property
    def kaslr_alignment(self) -> int:
        """KASLR randomization alignment in bytes (default 2 MB)."""
        return 2 * 1024 * 1024

    def compute_kaslr_shift(self, symbols: dict[str, int]) -> int:
        """Compute the KASLR shift from runtime symbol addresses.

        Returns the KASLR offset (>= 0) if detectable, or 0 if no shift
        is detected or the values are not plausible.
        """
        stext = symbols.get("_stext") or symbols.get("_text")
        if stext is None:
            return 0
        shift = stext - self.default_stext
        if shift > 0 and shift % self.kaslr_alignment == 0:
            return shift
        return 0

    def btf_magic_bytes(self) -> bytes:
        """BTF magic (0xEB9F) in this architecture's byte order."""
        return struct.pack(f"{self.endianness.value}H", 0xEB9F)

    def struct_format(self, fmt: str) -> str:
        """Prepend endianness to a struct format string.

        Example: arch.struct_format("HBBi") -> "<HBBi" for little-endian.
        """
        return f"{self.endianness.value}{fmt}"

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(name={self.name!r}, "
            f"ptr={self.pointer_size}, endian={self.endianness})"
        )
