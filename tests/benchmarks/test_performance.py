"""Performance benchmarks for pakunoda hot paths."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

from pakunoda.arch.base import Endianness, ScanRegion
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.parsers.btf.parser import BTFParser


class TestBTFParserPerformance:
    def _make_large_btf(self, num_types: int = 5000) -> bytes:
        """Generate a BTF blob with many INT types."""
        strings = b"\x00"
        types = b""
        for i in range(num_types):
            name = f"type_{i}".encode()
            name_off = len(strings)
            strings += name + b"\x00"
            info = (0 & 0xFFFF) | ((1 & 0x1F) << 24)
            types += struct.pack("<III", name_off, info, 4)
            types += struct.pack("<I", (0x01 << 24) | 32)

        hdr_len = 24
        header = struct.pack(
            "<HBBI IIII",
            0xEB9F,
            1,
            0,
            hdr_len,
            0,
            len(types),
            len(types),
            len(strings),
        )
        return header + types + strings

    def test_parse_5000_types(self, benchmark: object) -> None:
        """Parse 5000 types should complete quickly."""
        blob = self._make_large_btf(5000)
        parser = BTFParser(Endianness.LITTLE)
        # Warm up
        parser.parse(blob)
        # Benchmark
        if callable(benchmark):
            benchmark(parser.parse, blob)  # type: ignore[operator]
        else:
            table = parser.parse(blob)
            assert len(table) > 5000


class TestScanPerformance:
    def test_scan_pattern_1mb(self) -> None:
        """Scan a 1MB dump for magic should be fast."""
        data = bytearray(1024 * 1024)
        # Place 3 magic patterns
        data[100:102] = b"\x9f\xeb"
        data[50000:50002] = b"\x9f\xeb"
        data[999000:999002] = b"\x9f\xeb"

        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
            f.write(bytes(data))
            path = Path(f.name)

        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=len(dump), alignment=2)]
                results = dump.scan_pattern(b"\x9f\xeb", regions)
                assert len(results) == 3
        finally:
            path.unlink()
