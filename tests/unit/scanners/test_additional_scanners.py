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
