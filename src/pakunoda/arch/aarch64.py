"""ARM64 (AArch64) architecture definition."""

from __future__ import annotations

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class AArch64Arch(ArchDefinition):
    """ARM64 (AArch64) architecture.

    Physical memory layout varies by SoC:
    - Qualcomm Snapdragon: DRAM at 0x80000000
    - Samsung Exynos: DRAM at 0x80000000
    - MediaTek: DRAM at 0x40000000
    - Broadcom (RPi): DRAM at 0x00000000
    - Apple Silicon: DRAM at 0x800000000

    KASLR randomizes kernel within 2 GB from base at 2 MB alignment.
    DTB scanner can provide exact DRAM ranges at runtime.
    """

    @property
    def name(self) -> str:
        return "aarch64"

    @property
    def pointer_size(self) -> int:
        return 8

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return (
            # Qualcomm / Samsung: DRAM base 0x80000000
            ScanRegion(
                start=0x8000_0000,
                end=0x9000_0000,
                alignment=4,
                description="Qualcomm/Exynos DRAM region",
            ),
            # MediaTek / QEMU: DRAM base 0x40000000
            ScanRegion(
                start=0x4000_0000,
                end=0x5000_0000,
                alignment=4,
                description="MediaTek/QEMU DRAM region",
            ),
            # RPi / generic low memory
            ScanRegion(
                start=0x0000_0000,
                end=0x0200_0000,
                alignment=4,
                description="RPi/low-load DRAM region",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # VA_BITS=48 layout
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    # Known KIMAGE_VADDR values (link-time _text address, no KASLR)
    _KIMAGE_VADDR_CANDIDATES = (
        0xFFFF_8000_0800_0000,  # VA_BITS=48, pre-6.6 kernels
        0xFFFF_8000_8000_0000,  # VA_BITS=48, post-6.6 kernels
    )
    _TEXT_OFFSET = 0x10000  # Offset from _text to _stext

    @property
    def default_stext(self) -> int:
        """Default _stext for VA_BITS=48, post-6.6 kernel (most common)."""
        return 0xFFFF_8000_8001_0000

    def compute_kaslr_shift(self, symbols: dict[str, int]) -> int:
        """Compute KASLR shift for ARM64.

        Tries multiple KIMAGE_VADDR candidates and accepts the first
        that gives a positive, alignment-valid offset.
        """
        alignment = self.kaslr_alignment

        # Prefer _text: sits at exactly KIMAGE_VADDR + kaslr_offset
        text = symbols.get("_text")
        if text is not None:
            for kimage_vaddr in self._KIMAGE_VADDR_CANDIDATES:
                shift = text - kimage_vaddr
                if shift == 0:
                    return 0  # No KASLR
                if shift > 0 and shift % alignment == 0:
                    return shift

        # Fallback: use _stext with TEXT_OFFSET correction
        stext = symbols.get("_stext")
        if stext is not None:
            inferred_text = stext - self._TEXT_OFFSET
            for kimage_vaddr in self._KIMAGE_VADDR_CANDIDATES:
                shift = inferred_text - kimage_vaddr
                if shift == 0:
                    return 0
                if shift > 0 and shift % alignment == 0:
                    return shift

        return 0

    def mask_pointer(self, value: int) -> int:
        """Canonicalize an ARM64 kernel pointer by reapplying the kernel sign extension.

        ARM64 with VA_BITS=48 keeps bits 48..63 set to 1 for kernel
        addresses (the canonical form is 0xFFFF_xxxx_xxxx_xxxx).

        CONFIG_KASAN_SW_TAGS (since Linux 5.0) and MTE (since Linux 5.10)
        encode an 8-bit allocation tag in bits 56..63, OVERWRITING the
        upper canonical bits. The hardware ignores bits 56..63 when
        computing the dereference target (TBI — Top Byte Ignore), so a
        tagged pointer like 0x3FFF_8000_0123_4568 dereferences the same
        memory as 0xFFFF_8000_0123_4568.

        Pakunoda canonicalizes by stripping the tag (bits 56..63) and
        re-asserting the kernel canonical sign-extension. Without this,
        kernel VA range checks reject ~94% of valid pointers on
        KASAN_SW_TAGS / MTE kernels.

        See: Documentation/arch/arm64/tagged-pointers.rst
        See: Documentation/arch/arm64/memory-tagging-extension.rst
        See: kernel commit 2cb34276427a (KASAN_SW_TAGS for arm64)
        """
        return (value & 0x00FF_FFFF_FFFF_FFFF) | 0xFF00_0000_0000_0000

    def with_dram_ranges(
        self, dram_ranges: list[tuple[int, int]]
    ) -> AArch64Arch:
        """Create a new AArch64Arch with DTB-derived DRAM scan regions.

        Called by the DTB scanner when it discovers exact physical memory
        layout from the device tree.
        """
        return _AArch64WithDRAM(dram_ranges)


class _AArch64WithDRAM(AArch64Arch):
    """AArch64 with DTB-derived DRAM regions overriding defaults."""

    def __init__(self, dram_ranges: list[tuple[int, int]]) -> None:
        self._dram_regions = tuple(
            ScanRegion(
                start=start,
                end=min(start + 0x1000_0000, end),  # scan first 256MB of each range
                alignment=4,
                description=f"DTB-derived DRAM {start:#x}-{end:#x}",
            )
            for start, end in dram_ranges
        )

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self._dram_regions

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self._dram_regions
