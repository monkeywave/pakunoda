"""Tests for kernel config and vmcoreinfo scanners."""

from __future__ import annotations

import gzip
import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


class TestKernelConfigScanner:
    def test_find_config(self) -> None:
        config_text = b"CONFIG_DEBUG_INFO_BTF=y\nCONFIG_KALLSYMS=y\nCONFIG_X86_64=y\n"
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata.get("btf_enabled") is True
                assert results[0].metadata.get("kallsyms_enabled") is True
                assert results[0].metadata.get("config_arch") == "x86_64"
        finally:
            path.unlink()

    def test_no_config(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) == 0
        finally:
            path.unlink()

    def test_detects_randstruct_enabled(self) -> None:
        """A5: CONFIG_RANDSTRUCT=y must be surfaced as randstruct_enabled."""
        config_text = (
            b"CONFIG_DEBUG_INFO_BTF=y\n"
            b"CONFIG_KALLSYMS=y\n"
            b"CONFIG_X86_64=y\n"
            b"CONFIG_RANDSTRUCT=y\n"
        )
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata.get("randstruct_enabled") is True
                assert "randstruct_enabled" in results[0].evidence
        finally:
            path.unlink()

    def test_detects_randstruct_via_gcc_plugin(self) -> None:
        """Legacy kernels use CONFIG_GCC_PLUGIN_RANDSTRUCT."""
        config_text = (
            b"CONFIG_X86_64=y\n"
            b"CONFIG_GCC_PLUGIN_RANDSTRUCT=y\n"
        )
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert results[0].metadata.get("randstruct_enabled") is True
        finally:
            path.unlink()

    def test_randstruct_absent_by_default(self) -> None:
        """No RANDSTRUCT config keys → randstruct_enabled is False (not None)."""
        config_text = b"CONFIG_X86_64=y\nCONFIG_DEBUG_INFO_BTF=y\n"
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert results[0].metadata.get("randstruct_enabled") is False
        finally:
            path.unlink()


class TestVMCoreinfoScanner:
    def test_find_vmcoreinfo(self) -> None:
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-test\n"
            b"PAGESIZE=4096\n"
            b"SYMBOL(init_task)=ffffffff81c00000\n"
            b"SYMBOL(_text)=ffffffff81000000\n"
            b"OFFSET(task_struct.pid)=1304\n"
            b"SIZE(task_struct)=9792\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                r = results[0]
                assert r.metadata.get("osrelease") == "6.1.0-test"
                assert r.metadata.get("pagesize") == 4096
                syms = r.metadata.get("symbols", {})
                assert syms.get("init_task") == 0xFFFFFFFF81C00000
                offs = r.metadata.get("offsets", {})
                assert offs.get("task_struct", {}).get("pid") == 1304
        finally:
            path.unlink()

    def test_no_vmcoreinfo(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) == 0
        finally:
            path.unlink()

    def test_surfaces_phys_base_and_page_offset_base(self) -> None:
        """A8, corrected: phys_base comes from NUMBER(), page_offset_base is an address.

        A8 read both out of the ``SYMBOL()`` dict. Measured against the corpus,
        that was wrong in two different ways and the original form of this test
        could only pass on input no kernel produces.

        ``phys_base`` is emitted as ``VMCOREINFO_NUMBER(phys_base)`` -- decimal,
        under ``NUMBER()``. The literal ``SYMBOL(phys_base)`` occurs in no dump
        in the corpus, so the branch this test used to cover was unreachable.

        ``page_offset_base`` really is a ``VMCOREINFO_SYMBOL``, which is exactly
        why it must not be surfaced as a direct-map base: the value is the
        address of the variable, and the base is what is stored there. It is
        published under a name that says so, for a consumer holding the dump.

        The values below are the ones measured on ``debian-12-amd64``.
        """
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-44-cloud-amd64\n"
            b"PAGESIZE=4096\n"
            b"NUMBER(phys_base)=9072279552\n"
            b"SYMBOL(page_offset_base)=ffff888000000000\n"
            b"SYMBOL(init_task)=ffffffff83c00000\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                r = results[0]
                assert r.metadata.get("phys_base") == 9072279552
                assert "phys_base_found" in r.evidence
                assert (
                    r.metadata.get("page_offset_base_symbol_va")
                    == 0xFFFF888000000000
                )
                assert "page_offset_base_symbol_found" in r.evidence
                # The trap the rename exists to prevent: nothing may hand a
                # consumer the variable's address under the base's name.
                assert "page_offset_base" not in r.metadata
        finally:
            path.unlink()

    def test_number_values_parse_in_every_radix_the_kernel_uses(self) -> None:
        """NUMBER() is mixed-radix and signed; KERNELOFFSET is bare hex.

        All five forms below appear together in a single real note. A parser
        that assumes one radix silently mis-reads the others, and reading
        ``KERNELOFFSET=40000`` as decimal would put the KASLR shift out by a
        factor of six.
        """
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-44-cloud-arm64\n"
            b"NUMBER(MODULES_VADDR)=0xffff800000000000\n"
            b"NUMBER(VA_BITS)=48\n"
            b"NUMBER(PAGE_BUDDY_MAPCOUNT_VALUE)=-129\n"
            b"NUMBER(phys_base)=9072279552\n"
            b"KERNELOFFSET=40000\n"
        )
        data = b"\x00" * 64 + vmcoreinfo + b"\x00" * 64
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                results = VMCoreinfoScanner().scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                numbers = results[0].metadata["numbers"]
                assert numbers["MODULES_VADDR"] == 0xFFFF800000000000
                assert numbers["VA_BITS"] == 48
                assert numbers["PAGE_BUDDY_MAPCOUNT_VALUE"] == -129
                assert numbers["phys_base"] == 9072279552
                assert results[0].metadata["kernel_offset"] == 0x40000
        finally:
            path.unlink()

    def test_a_neighbouring_buffer_cannot_contribute_symbols(self) -> None:
        """The note stops at its NUL terminator, not at the end of the read.

        Reads are generous (16 KB) because notes vary in length, so whatever
        the page allocator placed after the terminator is inside the read. The
        old code deleted every NUL from the buffer before parsing, which
        spliced that neighbour into the note; here the neighbour carries a
        ``SYMBOL()`` line from a different kernel and must not appear.
        """
        note = (
            b"OSRELEASE=6.1.0-44-cloud-arm64\n"
            b"SYMBOL(init_uts_ns)=ffff8000099f0180\n"
        )
        neighbour = b"SYMBOL(init_uts_ns)=dead000000000000\n"
        data = b"\x00" * 64 + note + b"\x00" + neighbour + b"\x00" * 64
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                results = VMCoreinfoScanner().scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata["symbols"] == {
                    "init_uts_ns": 0xFFFF8000099F0180
                }
        finally:
            path.unlink()

    def test_phys_base_absent_when_not_in_symbols(self) -> None:
        """When vmcoreinfo lacks phys_base, top-level field must not be set."""
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-test\n"
            b"SYMBOL(init_task)=ffffffff81c00000\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                r = results[0]
                assert "phys_base" not in r.metadata
                assert "phys_base_found" not in r.evidence
        finally:
            path.unlink()
