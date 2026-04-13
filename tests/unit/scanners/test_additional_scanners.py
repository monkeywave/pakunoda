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
        """A8: phys_base and page_offset_base SYMBOL() entries get dedicated fields.

        Both are KASLR-randomized independently (phys_base = text mapping,
        page_offset_base = direct mapping). Consumers need a clean read path.
        """
        vmcoreinfo = (
            b"OSRELEASE=6.8.0-106-generic\n"
            b"PAGESIZE=4096\n"
            b"SYMBOL(phys_base)=1c000000\n"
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
                assert r.metadata.get("phys_base") == 0x1C000000
                assert (
                    r.metadata.get("page_offset_base")
                    == 0xFFFF888000000000
                )
                assert "phys_base_found" in r.evidence
                assert "page_offset_base_found" in r.evidence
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
