"""Kernel config scanner (CONFIG_IKCONFIG).

Finds the embedded kernel .config in memory by scanning for
the IKCFG_ST magic marker. When found, the gzip-compressed
configuration can reveal which features were compiled in.
"""

from __future__ import annotations

import gzip
import logging

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners.base import Scanner

logger = logging.getLogger(__name__)

IKCONFIG_MAGIC_START = b"IKCFG_ST"
IKCONFIG_MAGIC_END = b"IKCFG_ED"


class KernelConfigScanner(Scanner):
    """Scan for embedded kernel configuration (CONFIG_IKCONFIG)."""

    @property
    def name(self) -> str:
        return "kernel_config"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.SUPPLEMENTAL

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> list[ScanResult]:
        regions = [
            ScanRegion(start=0, end=len(dump), alignment=1,
                       description="full dump for IKCONFIG"),
        ]
        offsets = dump.scan_pattern(IKCONFIG_MAGIC_START, regions, max_results=5)

        results: list[ScanResult] = []
        for offset in offsets:
            result = self._extract_config(dump, offset)
            if result is not None:
                results.append(result)

        return results

    def _extract_config(
        self, dump: MemoryDump, offset: int
    ) -> ScanResult | None:
        """Extract and decompress kernel config at given offset."""
        # Read up to 1MB after IKCFG_ST looking for IKCFG_ED
        try:
            data = dump.read_chunk(offset, 1024 * 1024)
        except Exception:
            return None

        start_idx = len(IKCONFIG_MAGIC_START)
        end_idx = data.find(IKCONFIG_MAGIC_END, start_idx)
        if end_idx < 0:
            return None

        compressed = data[start_idx:end_idx]
        evidence = ["magic_found"]
        metadata: dict[str, object] = {}

        try:
            config_text = gzip.decompress(compressed).decode("ascii", errors="replace")
            evidence.append("decompressed")

            # Parse key config options
            config_opts: dict[str, str] = {}
            for line in config_text.splitlines():
                line = line.strip()
                if line.startswith("CONFIG_") and "=" in line:
                    key, _, value = line.partition("=")
                    config_opts[key] = value

            metadata["config_count"] = len(config_opts)

            # Check for BTF and kallsyms availability
            btf_enabled = config_opts.get("CONFIG_DEBUG_INFO_BTF") == "y"
            kallsyms_enabled = config_opts.get("CONFIG_KALLSYMS") == "y"
            metadata["btf_enabled"] = btf_enabled
            metadata["kallsyms_enabled"] = kallsyms_enabled

            if btf_enabled:
                evidence.append("btf_enabled")
            if kallsyms_enabled:
                evidence.append("kallsyms_enabled")

            # CONFIG_RANDSTRUCT shuffles struct field order at compile time
            # (https://lwn.net/Articles/722293/). Without BTF (which preserves
            # field names), field-offset-based heuristics produce silent garbage.
            # A5: surface this flag so the pipeline can hard-fail on BTF-less
            # RANDSTRUCT kernels instead of emitting wrong ISF output.
            randstruct_enabled = (
                config_opts.get("CONFIG_RANDSTRUCT") == "y"
                or config_opts.get("CONFIG_GCC_PLUGIN_RANDSTRUCT") == "y"
            )
            metadata["randstruct_enabled"] = randstruct_enabled
            if randstruct_enabled:
                evidence.append("randstruct_enabled")

            # Architecture detection from config
            if config_opts.get("CONFIG_X86_64") == "y":
                metadata["config_arch"] = "x86_64"
            elif config_opts.get("CONFIG_ARM64") == "y":
                metadata["config_arch"] = "aarch64"

        except (OSError, gzip.BadGzipFile, UnicodeDecodeError):
            # Decompression failed — might be corrupt
            return None

        confidence = 0.4 + 0.15 * len(evidence)
        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=min(confidence, 0.95),
            evidence=tuple(evidence),
            artifact_type="kernel_config",
            metadata=dict(metadata),
        )
