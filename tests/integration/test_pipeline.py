"""Integration tests for the full pipeline."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import Pipeline


def _make_btf_blob() -> bytes:
    """Create a minimal but valid BTF blob with task_struct."""
    strings = b"\x00task_struct\x00pid\x00int\x00mm_struct\x00file\x00"
    hdr_len = 24

    # Build type section
    types = b""
    # type 1: INT "int" (name at offset 16)
    info = (0 & 0xFFFF) | ((1 & 0x1F) << 24)
    types += struct.pack("<III", 16, info, 4)
    types += struct.pack("<I", (0x01 << 24) | 32)

    # type 2: STRUCT "task_struct" (name at offset 1) with 1 member "pid"
    info = (1 & 0xFFFF) | ((4 & 0x1F) << 24)
    types += struct.pack("<III", 1, info, 4)
    types += struct.pack("<III", 13, 1, 0)  # "pid", type=int, offset=0

    type_len = len(types)
    str_len = len(strings)
    header = struct.pack(
        "<HBBI IIII",
        0xEB9F,
        1,
        0,
        hdr_len,
        0,
        type_len,
        type_len,
        str_len,
    )
    return header + types + strings


def _make_dump_with_btf() -> bytes:
    """Create a synthetic dump with a banner and BTF blob.

    BTF is placed at 0x01000100 (inside x86_64 scan region 0x01000000-0x10000000).
    Banner is placed near the start.
    """
    btf = _make_btf_blob()
    btf_offset = 0x0100_0100  # inside x86_64 priority scan region
    banner_offset = 0x100
    # Dump must be large enough to contain the BTF offset
    dump_size = btf_offset + len(btf) + 4096
    dump = bytearray(dump_size)
    banner = b"Linux version 6.1.0-test (gcc (test) 12.0, x86_64-linux-gnu) #1\x00"
    dump[banner_offset : banner_offset + len(banner)] = banner
    dump[btf_offset : btf_offset + len(btf)] = btf
    return bytes(dump)


class TestPipeline:
    def test_full_pipeline(self) -> None:
        data = _make_dump_with_btf()
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
            f.write(data)
            path = Path(f.name)

        try:
            pipeline = Pipeline()
            # Use low min_btf_size for synthetic test data
            result = pipeline.run(path, PakunodaConfig(arch="x86_64", min_btf_size_bytes=32))
            assert result.success
            assert result.isf_json is not None
            assert "base_types" in result.isf_json
            assert "user_types" in result.isf_json
            assert "pointer" in result.isf_json["base_types"]
        finally:
            path.unlink()

    def test_pipeline_no_btf(self) -> None:
        data = b"\x00" * 4096
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
            f.write(data)
            path = Path(f.name)

        try:
            pipeline = Pipeline()
            result = pipeline.run(path, PakunodaConfig(arch="x86_64"))
            assert not result.success
            assert any("BTF" in e for e in result.errors)
        finally:
            path.unlink()

    def test_pipeline_detects_banner(self) -> None:
        data = _make_dump_with_btf()
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
            f.write(data)
            path = Path(f.name)

        try:
            pipeline = Pipeline()
            result = pipeline.run(path, PakunodaConfig(arch="x86_64", min_btf_size_bytes=32))
            assert result.kernel_version == "6.1.0-test"
        finally:
            path.unlink()
