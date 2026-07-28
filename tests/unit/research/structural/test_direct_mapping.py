"""Tests for DirectMappingCalibrator and VA-to-PA translation."""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.base import ResearchContext, ResearchMode, ResearchResult
from pakunoda.research.structural.direct_mapping import (
    _X86_64_DIRECT_MAP_LO,
    DirectMappingCalibrator,
    translate_va_to_pa,
)

if TYPE_CHECKING:
    from pathlib import Path


class TestDirectMappingCalibrator:
    def test_name(self) -> None:
        cal = DirectMappingCalibrator()
        assert cal.name == "direct_mapping"

    def test_mode(self) -> None:
        cal = DirectMappingCalibrator()
        assert cal.mode == ResearchMode.COMPLEMENT

    def test_description(self) -> None:
        cal = DirectMappingCalibrator()
        assert "V2P" in cal.description or "page_offset_base" in cal.description

    def test_no_dependencies(self) -> None:
        cal = DirectMappingCalibrator()
        assert cal.dependencies == ()


class TestTranslateVaToPa:
    """Tests for the translate_va_to_pa function."""

    # Typical x86_64 values (non-KASLR defaults)
    POB = 0xFFFF_8880_0000_0000  # default page_offset_base
    PHYS_BASE = 0x100_0000  # typical phys_base (16 MB)

    def test_x86_64_direct_mapping(self) -> None:
        """VA in direct-map region -> phys = va - page_offset_base."""
        va = self.POB + 0x1000  # page_offset_base + 0x1000
        pa = translate_va_to_pa(va, self.POB, "x86_64", self.PHYS_BASE)
        assert pa == 0x1000

    def test_x86_64_text_mapping(self) -> None:
        """VA in kernel text region -> phys = va - __START_KERNEL_map + phys_base.

        init_task lives here — this is the critical case the kernel expert
        flagged as a bug when using page_offset_base alone.
        """
        # __START_KERNEL_map = 0xFFFF_FFFF_8000_0000
        va = 0xFFFF_FFFF_8100_0000  # 16 MB into text mapping
        pa = translate_va_to_pa(va, self.POB, "x86_64", self.PHYS_BASE)
        # Expected: va - 0xFFFF_FFFF_8000_0000 + phys_base
        assert pa == 0x0100_0000 + self.PHYS_BASE

    def test_x86_64_text_mapping_zero_phys_base(self) -> None:
        """With phys_base=0, text mapping VA translates to low physical."""
        va = 0xFFFF_FFFF_8100_0000
        pa = translate_va_to_pa(va, self.POB, "x86_64", phys_base=0)
        assert pa == 0x0100_0000

    def test_x86_64_invalid_va(self) -> None:
        """VA outside both mappings returns None."""
        va = 0x0000_0000_0040_0000  # userspace address
        pa = translate_va_to_pa(va, self.POB, "x86_64")
        assert pa is None

    def test_aarch64_linear_map(self) -> None:
        """aarch64: VA in upper half -> phys = va - page_offset_base."""
        pob = 0xFFFF_0000_0000_0000
        va = pob + 0x8000_0000  # 2 GB into linear map
        pa = translate_va_to_pa(va, pob, "aarch64")
        assert pa == 0x8000_0000

    def test_aarch64_invalid_va(self) -> None:
        """aarch64: userspace VA returns None."""
        pa = translate_va_to_pa(0x4000_0000, 0xFFFF_0000_0000_0000, "aarch64")
        assert pa is None

    def test_unsupported_arch(self) -> None:
        """Unknown architecture returns None."""
        pa = translate_va_to_pa(0xFFFF_0000, 0xFFFF_0000, "mips")
        assert pa is None

    def test_x86_64_direct_map_large_offset(self) -> None:
        """Direct mapping with KASLR-shifted page_offset_base."""
        kaslr_pob = 0xFFFF_8900_0000_0000  # shifted by KASLR
        va = kaslr_pob + 0x2000_0000
        pa = translate_va_to_pa(va, kaslr_pob, "x86_64")
        assert pa == 0x2000_0000

    def test_direct_map_range_includes_pre_415(self) -> None:
        """Module constant must cover the pre-4.15 fixed PAGE_OFFSET."""
        assert _X86_64_DIRECT_MAP_LO <= 0xFFFF_8800_0000_0000

    def test_x86_64_pre_415_page_offset(self) -> None:
        """Pre-4.15 kernels (CentOS 7, RHEL 7) use PAGE_OFFSET = 0xFFFF_8800...

        This fixed constant is lower than the post-4.15 default of
        0xFFFF_8880... The direct-map range must include it.
        """
        centos7_pob = 0xFFFF_8800_0000_0000
        va = centos7_pob + 0x4000  # 16 KB into direct map
        pa = translate_va_to_pa(va, centos7_pob, "x86_64")
        assert pa == 0x4000


class TestSmallDumpSampleStep:
    """Regression: the sampler clamped its step BEFORE 8-aligning it, so any
    dump under 1 MiB produced a step of 0 and `range()` raised ValueError.
    """

    POB = 0xFFFF_8880_0000_0000

    def _run_on_dump(
        self, data: bytes, tmp_path: Path
    ) -> list[ResearchResult]:
        path = tmp_path / "small.raw"
        path.write_bytes(data)
        with MemoryDump(path) as dump:
            context = ResearchContext(
                dump=dump,
                arch=X86_64Arch(),
                config=PakunodaConfig(arch="x86_64"),
            )
            return DirectMappingCalibrator().execute(context)

    def test_sub_1mib_dump_does_not_raise(self, tmp_path: Path) -> None:
        results = self._run_on_dump(bytes(64 * 1024), tmp_path)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_sub_1mib_dump_still_samples_planted_pointers(
        self, tmp_path: Path
    ) -> None:
        """An 8-byte step must actually visit the planted direct-map pointers."""
        data = bytearray(64 * 1024)
        for i in range(20):
            phys = 0x1000 + i * 8
            struct.pack_into("<Q", data, phys, self.POB + phys)

        results = self._run_on_dump(bytes(data), tmp_path)

        assert len(results) == 1
        assert results[0].metadata.get("page_offset_base") == self.POB
        assert results[0].confidence > 0.0
