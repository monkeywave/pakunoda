"""Device Tree Blob (DTB) scanner for SoC and DRAM identification.

Scans for Flattened Device Tree (FDT) magic 0xD00DFEED to identify:
- SoC vendor (Qualcomm, Samsung, MediaTek, etc.)
- DRAM physical address ranges
- Hardware platform information

Critical for ARM64 dumps where DRAM base address varies by SoC.
"""

from __future__ import annotations

import contextlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.core.constants import DTB_MAGIC, DTB_VERSION
from pakunoda.core.scan_result import ScanResult
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.base import Scanner, ordered_scan_regions

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump

#: Where a bootloader conventionally leaves the device tree, and so where this
#: scanner looks first. Ordering only: it used to be the bound, as
#: `ScanRegion(start=0, end=min(len(dump), 0x8000_0000))`, which dropped the
#: half of `ubuntu-24.04-arm64_6.8.0-106-generic_lime` above 0x80000000 --
#: the top of DRAM, and as likely a place for the DTB as the bottom.
#:
#: **This stays here rather than moving to an `ArchDefinition`, and not merely
#: because it is now cheap.** Sourcing it from an architecture would be
#: circular: `DTBScanner` is `ScannerWave.DISCOVERY` and `can_run` accepts
#: ``arch is None``, because identifying the SoC is the job this scanner exists
#: to do. It cannot ask the architecture it is trying to establish.
#:
#: The value is a *bootloader* convention -- low in DRAM -- and its numeric
#: agreement with `_SOC_DRAM_BASES["qcom"]` below is a coincidence of
#: magnitude, not of meaning. Note the window is `[0, 0x80000000)` and
#: Qualcomm/Samsung DRAM *starts* at 0x80000000, so on exactly those SoCs the
#: two are disjoint and this hint contributes no ordering at all. Harmless:
#: `ordered_scan_regions` then returns the whole readable space as the
#: remainder, which is the coverage the old bound denied such a dump entirely.
_DTB_PREFERRED_WINDOW = ScanRegion(
    start=0,
    end=0x8000_0000,
    alignment=4,
    description="DTB search region (conventional low window)",
)

# SoC vendor to typical DRAM base mapping
_SOC_DRAM_BASES: dict[str, int] = {
    "qcom": 0x8000_0000,
    "samsung": 0x8000_0000,
    "mediatek": 0x4000_0000,
    "brcm": 0x0000_0000,
    "apple": 0x8_0000_0000,
    "rockchip": 0x0020_0000,
    "amlogic": 0x0000_0000,
}

# FDT structure block tokens
_FDT_BEGIN_NODE = 0x01
_FDT_END_NODE = 0x02
_FDT_PROP = 0x03
_FDT_NOP = 0x04
_FDT_END = 0x09


class DTBScanner(Scanner):
    """Scan for Device Tree Blobs in memory dumps.

    The DTB provides SoC identification and exact DRAM physical address
    ranges, enabling precise ARM64 scan region selection.
    """

    @property
    def name(self) -> str:
        return "dtb"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.DISCOVERY

    def can_run(
        self, dump: MemoryDump, arch: ArchDefinition | None
    ) -> bool:
        """Only where the platform's firmware leaves a device tree in RAM.

        ``arch is None`` runs the scan, and that is not a fallback: this is a
        `ScannerWave.DISCOVERY` scanner and identifying the SoC is one of the
        things that *establishes* the architecture, so it cannot require an
        answer from the thing it is helping to determine.
        """
        return arch is None or arch.boots_from_device_tree

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        magic_offsets = dump.scan_pattern(
            DTB_MAGIC, _dtb_search_regions(dump), max_results=32
        )
        results = [
            r for off in magic_offsets
            if (r := self._validate_dtb(dump, off)) is not None
        ]

        # Sort by confidence, return best candidates
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results[:5]

    def _validate_dtb(
        self, dump: MemoryDump, offset: int
    ) -> ScanResult | None:
        """Validate a DTB candidate and extract metadata."""
        header = _read_fdt_header(dump, offset)
        if header is None or not _fdt_header_is_plausible(header):
            return None

        evidence = ["magic_ok", "version_valid", "size_valid"]
        metadata: dict[str, object] = {
            "totalsize": header.totalsize,
            "version": header.version,
        }
        # totalsize is carved from an unvalidated FDT header, so the span can
        # overrun the range the magic was found in; drop the candidate quietly.
        with contextlib.suppress(OutOfBoundsError, OSError, struct.error):
            self._collect_dtb_contents(dump, offset, header, evidence, metadata)

        return self._dtb_result(offset, evidence, metadata)

    def _collect_dtb_contents(
        self,
        dump: MemoryDump,
        offset: int,
        header: _FdtHeader,
        evidence: list[str],
        metadata: dict[str, object],
    ) -> None:
        """Try to extract compatible string and memory ranges into *metadata*."""
        dtb_data = dump.read(offset, min(header.totalsize, 256 * 1024))
        self._collect_compatible(dtb_data, header, evidence, metadata)
        # Extract DRAM ranges from /memory node
        memory_ranges = self._extract_memory_ranges(
            dtb_data, header.off_dt_struct, header.off_dt_strings,
            header.size_dt_struct,
        )
        if memory_ranges:
            metadata["dram_ranges"] = memory_ranges
            evidence.append("memory_ranges_found")

    def _collect_compatible(
        self,
        dtb_data: bytes,
        header: _FdtHeader,
        evidence: list[str],
        metadata: dict[str, object],
    ) -> None:
        """Record the root compatible string and the SoC vendor it names."""
        compatible = self._extract_compatible(
            dtb_data, header.off_dt_struct, header.off_dt_strings,
            header.size_dt_struct,
        )
        if not compatible:
            return
        metadata["compatible"] = compatible
        evidence.append("compatible_found")

        # Identify SoC vendor
        soc_vendor = self._identify_soc(compatible)
        if soc_vendor:
            metadata["soc_vendor"] = soc_vendor
            evidence.append("soc_identified")
            if soc_vendor in _SOC_DRAM_BASES:
                metadata["dram_base"] = _SOC_DRAM_BASES[soc_vendor]

    def _dtb_result(
        self, offset: int, evidence: list[str], metadata: dict[str, object]
    ) -> ScanResult:
        """Package a validated DTB candidate; confidence grows with evidence."""
        confidence = 0.3 + 0.15 * len(evidence)
        confidence = min(confidence, 0.95)

        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            artifact_type="dtb",
            metadata=dict(metadata),
        )

    def _extract_compatible(
        self,
        dtb_data: bytes,
        off_struct: int,
        off_strings: int,
        size_struct: int,
    ) -> str | None:
        """Extract the root 'compatible' property from DTB structure block."""
        for event in _walk_fdt_structure(
            dtb_data, off_struct, off_strings, size_struct
        ):
            if (
                isinstance(event, _FdtProp)
                and event.name == "compatible"
                and event.depth == 1
            ):
                # Found root compatible
                return event.value.split(b"\x00")[0].decode(
                    "ascii", errors="replace"
                )
        return None

    def _extract_memory_ranges(
        self,
        dtb_data: bytes,
        off_struct: int,
        off_strings: int,
        size_struct: int,
    ) -> list[tuple[int, int]] | None:
        """Extract DRAM ranges from /memory node reg property."""
        in_memory_node = False
        for event in _walk_fdt_structure(
            dtb_data, off_struct, off_strings, size_struct
        ):
            if isinstance(event, _FdtNodeBegin):
                if event.depth == 1 and event.name.startswith("memory"):
                    in_memory_node = True
            elif isinstance(event, _FdtNodeEnd):
                if in_memory_node and event.depth == 1:
                    in_memory_node = False
            elif in_memory_node and event.name == "reg" and event.length >= 16:
                ranges = _parse_reg_ranges(event.value)
                if ranges:
                    return ranges
        return None

    def _identify_soc(self, compatible: str) -> str | None:
        """Identify SoC vendor from compatible string."""
        for vendor in _SOC_DRAM_BASES:
            if compatible.startswith(f"{vendor},"):
                return vendor
        return None


def _dtb_search_regions(dump: MemoryDump) -> list[ScanRegion]:
    """The conventional low window first, then everything else the dump can serve.

    Ordering, not narrowing: `max_results` still cuts the search off, and
    because the preferred window is scanned first every hit the old bound
    produced is still produced, in the same order, before any hit from the
    remainder.
    """
    return ordered_scan_regions(
        dump,
        [_DTB_PREFERRED_WINDOW],
        "DTB search region (remainder)",
        alignment=4,
    )


@dataclass(frozen=True)
class _FdtHeader:
    """The fields of a 40-byte FDT header that validation and parsing use."""

    magic: int
    totalsize: int
    off_dt_struct: int
    off_dt_strings: int
    version: int
    last_comp_version: int
    size_dt_struct: int


def _read_fdt_header(dump: MemoryDump, offset: int) -> _FdtHeader | None:
    """The FDT header at *offset*, or None if it cannot be read in full."""
    try:
        header = dump.read(offset, 40)
    except Exception:
        return None

    if len(header) < 40:
        return None

    # FDT header is big-endian
    (
        magic, totalsize, off_dt_struct, off_dt_strings,
        _off_mem_rsvmap, version, last_comp_version,
        _boot_cpuid_phys, _size_dt_strings, size_dt_struct,
    ) = struct.unpack(">IIIIIIIIII", header)
    return _FdtHeader(
        magic, totalsize, off_dt_struct, off_dt_strings,
        version, last_comp_version, size_dt_struct,
    )


def _fdt_header_is_plausible(header: _FdtHeader) -> bool:
    """Magic, version, size and offset checks, in that order."""
    if header.magic != 0xD00DFEED:
        return False
    # Validate version
    if header.version != DTB_VERSION or header.last_comp_version > header.version:
        return False
    # Validate sizes
    if header.totalsize < 64 or header.totalsize > 2 * 1024 * 1024:
        return False
    return (
        header.off_dt_struct < header.totalsize
        and header.off_dt_strings < header.totalsize
    )


@dataclass(frozen=True)
class _FdtNodeBegin:
    """An FDT_BEGIN_NODE token; *depth* counts this node (root is 1)."""

    name: str
    depth: int


@dataclass(frozen=True)
class _FdtNodeEnd:
    """An FDT_END_NODE token; *depth* is the depth of the node it closes."""

    depth: int


@dataclass(frozen=True)
class _FdtProp:
    """An FDT_PROP token; *name* is None when the strings block cannot name it."""

    name: str | None
    length: int
    value: bytes
    depth: int


_FdtEvent = _FdtNodeBegin | _FdtNodeEnd | _FdtProp


def _walk_fdt_structure(
    dtb_data: bytes, off_struct: int, off_strings: int, size_struct: int
) -> Iterator[_FdtEvent]:
    """Yield the nodes and properties of an FDT structure block, in order.

    Stops at FDT_END, at an unknown token, at a truncated property header, or
    when the outermost node closes. FDT_NOP tokens are skipped.
    """
    pos, depth = off_struct, 0
    end = min(off_struct + size_struct, len(dtb_data))
    while pos + 4 <= end:
        token = struct.unpack_from(">I", dtb_data, pos)[0]
        pos += 4
        if token == _FDT_BEGIN_NODE:
            depth += 1
            name, pos = _read_fdt_node_name(dtb_data, pos, end)
            yield _FdtNodeBegin(name, depth)
        elif token == _FDT_END_NODE:
            yield _FdtNodeEnd(depth)
            depth -= 1
            if depth <= 0:
                return
        elif token == _FDT_PROP and pos + 8 <= end:
            prop, pos = _read_fdt_prop(dtb_data, pos, off_strings, depth)
            yield prop
        elif token != _FDT_NOP:
            return  # FDT_END, a truncated property, or an unknown token


def _read_fdt_node_name(dtb_data: bytes, pos: int, end: int) -> tuple[str, int]:
    """Node name (null-terminated, 4-byte aligned) and the position after it."""
    name_start = pos
    while pos < end and dtb_data[pos] != 0:
        pos += 1
    node_name = dtb_data[name_start:pos].decode("ascii", errors="replace")
    pos += 1  # skip null
    return node_name, (pos + 3) & ~3  # align to 4


def _read_fdt_prop(
    dtb_data: bytes, pos: int, off_strings: int, depth: int
) -> tuple[_FdtProp, int]:
    """The property whose header starts at *pos*, and the aligned position after it."""
    prop_len, name_off = struct.unpack_from(">II", dtb_data, pos)
    pos += 8
    # Get property name from strings block
    prop_name = _fdt_string(dtb_data, off_strings + name_off)
    prop = _FdtProp(prop_name, prop_len, dtb_data[pos : pos + prop_len], depth)
    pos += prop_len
    return prop, (pos + 3) & ~3  # align to 4


def _fdt_string(dtb_data: bytes, offset: int) -> str | None:
    """The non-empty null-terminated string at *offset*, or None."""
    if offset < len(dtb_data):
        name_end = dtb_data.find(b"\x00", offset)
        if name_end > offset:
            return dtb_data[offset:name_end].decode("ascii", errors="replace")
    return None


def _parse_reg_ranges(reg_data: bytes) -> list[tuple[int, int]]:
    """Parse address/size pairs (each 8 bytes BE); zero-size pairs are skipped."""
    ranges = []
    for i in range(0, len(reg_data) - 15, 16):
        addr = struct.unpack_from(">Q", reg_data, i)[0]
        size = struct.unpack_from(">Q", reg_data, i + 8)[0]
        if size > 0:
            ranges.append((addr, addr + size))
    return ranges
