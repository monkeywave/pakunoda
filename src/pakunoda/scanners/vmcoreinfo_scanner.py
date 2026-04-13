"""Vmcoreinfo scanner -- extracts kernel metadata from crash dump headers.

Vmcoreinfo contains key=value pairs with:
- OSRELEASE: kernel version
- PAGESIZE: page size
- SYMBOL(name)=addr: symbol addresses
- OFFSET(struct.field)=offset: struct field offsets
- SIZE(struct)=size: struct sizes
"""

from __future__ import annotations

import logging
import re

from pakunoda.arch.base import ArchDefinition, ScanRegion, ScannerWave
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners.base import Scanner

logger = logging.getLogger(__name__)

# Vmcoreinfo is typically found in ELF notes or at a fixed physical address
_VMCOREINFO_PATTERN = b"OSRELEASE="
_SYMBOL_RE = re.compile(r"SYMBOL\((\w+)\)=([0-9a-fA-F]+)")
_OFFSET_RE = re.compile(r"OFFSET\((\w+)\.(\w+)\)=(\d+)")
_SIZE_RE = re.compile(r"SIZE\((\w+)\)=(\d+)")


class VMCoreinfoScanner(Scanner):
    """Scan for vmcoreinfo data in memory dumps."""

    @property
    def name(self) -> str:
        return "vmcoreinfo"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.SUPPLEMENTAL

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> list[ScanResult]:
        # Vmcoreinfo is typically in the first few MB
        regions = [
            ScanRegion(start=0, end=min(len(dump), 64 * 1024 * 1024),
                       alignment=1, description="vmcoreinfo search"),
        ]
        offsets = dump.scan_pattern(_VMCOREINFO_PATTERN, regions, max_results=10)

        results: list[ScanResult] = []
        for offset in offsets:
            result = self._parse_vmcoreinfo(dump, offset)
            if result is not None:
                results.append(result)

        results.sort(key=lambda r: r.confidence, reverse=True)
        return results[:3]

    def _parse_vmcoreinfo(
        self, dump: MemoryDump, offset: int
    ) -> ScanResult | None:
        """Parse vmcoreinfo text block starting near the given offset."""
        # Read backward a bit to find the start, then forward
        read_start = max(0, offset - 64)
        try:
            data = dump.read_chunk(read_start, 8192)
        except Exception:
            return None

        # Strip null bytes before decoding — vmcoreinfo may be surrounded by zeros
        text = data.replace(b"\x00", b"").decode("ascii", errors="replace")
        evidence = ["osrelease_found"]
        metadata: dict[str, object] = {}

        # Extract OSRELEASE
        for line in text.splitlines():
            if line.startswith("OSRELEASE="):
                metadata["osrelease"] = line.split("=", 1)[1].strip()
                break

        if "osrelease" not in metadata:
            return None

        # Extract PAGESIZE
        for line in text.splitlines():
            if line.startswith("PAGESIZE="):
                try:
                    metadata["pagesize"] = int(line.split("=", 1)[1].strip())
                    evidence.append("pagesize_found")
                except ValueError:
                    pass
                break

        # Extract symbols
        symbols: dict[str, int] = {}
        for match in _SYMBOL_RE.finditer(text):
            symbols[match.group(1)] = int(match.group(2), 16)
        if symbols:
            metadata["symbols"] = symbols
            evidence.append("symbols_found")

        # A8: Surface phys_base and page_offset_base as dedicated fields.
        # These are the two independently-KASLR-randomized bases (text mapping
        # and direct mapping respectively). Consumers recovering KASLR offsets
        # need a clean read path that does not dig through `symbols` to know
        # which keys happened to be present.
        if "phys_base" in symbols:
            metadata["phys_base"] = symbols["phys_base"]
            evidence.append("phys_base_found")
        if "page_offset_base" in symbols:
            metadata["page_offset_base"] = symbols["page_offset_base"]
            evidence.append("page_offset_base_found")

        # Extract offsets
        offsets_map: dict[str, dict[str, int]] = {}
        for match in _OFFSET_RE.finditer(text):
            struct_name = match.group(1)
            field_name = match.group(2)
            offset_val = int(match.group(3))
            offsets_map.setdefault(struct_name, {})[field_name] = offset_val
        if offsets_map:
            metadata["offsets"] = offsets_map
            evidence.append("offsets_found")

        # Extract sizes
        sizes: dict[str, int] = {}
        for match in _SIZE_RE.finditer(text):
            sizes[match.group(1)] = int(match.group(2))
        if sizes:
            metadata["sizes"] = sizes
            evidence.append("sizes_found")

        confidence = 0.4 + 0.1 * len(evidence)
        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=min(confidence, 0.95),
            evidence=tuple(evidence),
            artifact_type="vmcoreinfo",
            metadata=dict(metadata),
        )
