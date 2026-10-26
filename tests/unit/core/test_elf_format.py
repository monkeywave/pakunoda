"""Tests for ELF core dump format support."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

from pakunoda.core.memory_dump import ELFCoreFormat, MemoryDump


class TestELFCoreFormat:
    def _make_elf64_dump(self) -> bytes:
        """Create a minimal ELF64 core dump with one PT_LOAD segment."""
        # ELF64 header (64 bytes)
        e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9  # 64-bit, LE, ELF v1
        e_type = struct.pack("<H", 4)  # ET_CORE
        e_machine = struct.pack("<H", 62)  # EM_X86_64
        e_version = struct.pack("<I", 1)
        e_entry = struct.pack("<Q", 0)
        e_phoff = struct.pack("<Q", 64)  # program headers at 64
        e_shoff = struct.pack("<Q", 0)
        e_flags = struct.pack("<I", 0)
        e_ehsize = struct.pack("<H", 64)
        e_phentsize = struct.pack("<H", 56)
        e_phnum = struct.pack("<H", 1)
        e_shentsize = struct.pack("<H", 0)
        e_shnum = struct.pack("<H", 0)
        e_shstrndx = struct.pack("<H", 0)

        elf_header = (
            e_ident
            + e_type
            + e_machine
            + e_version
            + e_entry
            + e_phoff
            + e_shoff
            + e_flags
            + e_ehsize
            + e_phentsize
            + e_phnum
            + e_shentsize
            + e_shnum
            + e_shstrndx
        )

        # PT_LOAD segment: phys addr 0x1000, file offset 120, size 256
        p_type = struct.pack("<I", 1)  # PT_LOAD
        p_flags = struct.pack("<I", 5)  # PF_R | PF_X
        p_offset = struct.pack("<Q", 120)
        p_vaddr = struct.pack("<Q", 0xFFFF800000001000)
        p_paddr = struct.pack("<Q", 0x1000)
        p_filesz = struct.pack("<Q", 256)
        p_memsz = struct.pack("<Q", 256)
        p_align = struct.pack("<Q", 4096)

        phdr = p_type + p_flags + p_offset + p_vaddr + p_paddr + p_filesz + p_memsz + p_align

        # Segment data
        seg_data = bytes(range(256))

        return elf_header + phdr + seg_data

    def test_elf64_format(self) -> None:
        data = self._make_elf64_dump()
        fmt = ELFCoreFormat(data, len(data))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 1
        assert ranges[0][0] == 0x1000

    def test_elf64_read_via_dump(self) -> None:
        data = self._make_elf64_dump()
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as f:
            f.write(data)
            path = Path(f.name)
        try:
            with MemoryDump(path) as dump:
                # Read at physical address 0x1000
                result = dump.read(0x1000, 4)
                assert result == bytes([0, 1, 2, 3])
        finally:
            path.unlink()

    def test_elf64_unmapped_address(self) -> None:
        data = self._make_elf64_dump()
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_to_file_offset(0x0FFF) is None
