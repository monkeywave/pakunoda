"""Kernel config scanner (CONFIG_IKCONFIG).

Finds the embedded kernel .config in memory by scanning for
the IKCFG_ST magic marker. When found, the gzip-compressed
configuration can reveal which features were compiled in.

Whether the blob exists is a distribution packaging decision, not a kernel
version one; it is often present exactly where the banner names no
architecture. The sweep is a full linear pass over physical memory, so it is
an escalation, not something to run unconditionally. See
`arch.claims.claim_from_kernel_config` for what the result is worth.
"""

from __future__ import annotations

import gzip
import logging
import zlib
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScannerWave, physical_regions
from pakunoda.arch.kernel_config import (
    ARCH_CONFIG_KEYS,
    parse_config_options,
    read_config_header_version,
    read_kernel_config,
)
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vol3_contract import CONFIG_GATED_OPTIONS
from pakunoda.scanners.base import Scanner

if TYPE_CHECKING:
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

IKCONFIG_MAGIC_START = b"IKCFG_ST"
IKCONFIG_MAGIC_END = b"IKCFG_ED"

#: How many `IKCFG_ST` hits to consider. Well above the number of configs an
#: image holds, because most hits are decoys: page-cached copies of the
#: kernel's `scripts/extract-ikconfig`, whose source contains the literal, can
#: precede the real config in physical order.
MAX_CONFIG_HITS = 64


def _randstruct_state(options: dict[str, str]) -> bool | None:
    """Whether struct randomisation was on, or None if the config never said.

    Before 5.19 the option was a plain bool (`CONFIG_RANDSTRUCT` or the older
    `CONFIG_GCC_PLUGIN_RANDSTRUCT`); from 5.19 it is a choice whose "off" arm
    is `CONFIG_RANDSTRUCT_NONE=y`. None, not False, when none appears, so a
    gate can tell "off" from "unstated".
    """
    for key in ("CONFIG_RANDSTRUCT", "CONFIG_GCC_PLUGIN_RANDSTRUCT"):
        if (value := options.get(key)) is not None:
            return value == "y"
    if options.get("CONFIG_RANDSTRUCT_NONE") == "y":
        return False
    if any(options.get(f"CONFIG_RANDSTRUCT_{arm}") == "y" for arm in ("FULL", "PERFORMANCE")):
        return True
    return None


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
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        # `physical_regions`, not `ScanRegion(0, len(dump))`: the latter bounds a
        # physical range by a file length, which misses memory on any format
        # with holes.
        regions = physical_regions(dump, "IKCONFIG")
        offsets = dump.scan_pattern(IKCONFIG_MAGIC_START, regions, max_results=MAX_CONFIG_HITS)

        results: list[ScanResult] = []
        for offset in offsets:
            result = self._extract_config(dump, offset)
            if result is not None:
                results.append(result)

        return results

    def _extract_config(self, dump: MemoryDump, offset: int) -> ScanResult | None:
        """Extract and decompress kernel config at given offset."""
        compressed = _read_compressed_config(dump, offset)
        if compressed is None:
            return None
        described = _decode_config(compressed)
        if described is None:
            return None
        evidence, metadata = described
        confidence = 0.4 + 0.15 * len(evidence)
        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=min(confidence, 0.95),
            evidence=tuple(evidence),
            artifact_type="kernel_config",
            metadata=dict(metadata),
        )


def _read_compressed_config(dump: MemoryDump, offset: int) -> bytes | None:
    """Return the gzip payload between `IKCFG_ST` and `IKCFG_ED`, or None.

    Reads up to 1MB after IKCFG_ST looking for IKCFG_ED.
    """
    try:
        data = dump.read_chunk(offset, 1024 * 1024)
    except Exception:
        return None

    start_idx = len(IKCONFIG_MAGIC_START)
    end_idx = data.find(IKCONFIG_MAGIC_END, start_idx)
    if end_idx < 0:
        return None
    return data[start_idx:end_idx]


def _decode_config(
    compressed: bytes,
) -> tuple[list[str], dict[str, object]] | None:
    """Decompress and describe one config blob, or None if it is corrupt.

    A corrupt blob must cost this candidate, not the sweep: `Scanner.scan`
    re-raises. `BadGzipFile` covers only a bad magic; a stream cut short by
    `read_chunk`'s clamp to the end of a physical range raises `EOFError`, and
    a false-positive magic in unrelated memory fails mid-stream with
    `zlib.error`. `errors="replace"` means `.decode` cannot raise.
    """
    evidence = ["magic_found"]
    metadata: dict[str, object] = {}
    try:
        config_text = gzip.decompress(compressed).decode("ascii", errors="replace")
        evidence.append("decompressed")
        config_opts = parse_config_options(config_text)
        _record_config_projections(config_opts, config_text, metadata)
        _record_feature_flags(config_opts, metadata, evidence)
        _record_config_arch(config_opts, metadata)
    except (OSError, gzip.BadGzipFile, EOFError, zlib.error):
        return None
    return evidence, metadata


def _record_config_projections(
    config_opts: dict[str, str], config_text: str, metadata: dict[str, object]
) -> None:
    """Record the option count, the two key projections and the header version.

    *config_opts* keeps "# CONFIG_FOO is not set", so "off" differs from
    "absent". ``arch_config`` (`ARCH_CONFIG_KEYS`) serves
    `arch.claims.claim_from_kernel_config`; ``contract_config``
    (`CONFIG_GATED_OPTIONS`) serves
    `generators.isf_validator.document_plugin_readiness`. Both key sets are
    imported so they cannot drift. ``config_kernel_version`` comes from the
    preamble, the only line naming which kernel the blob configures (an image
    may hold a stale ``/boot/config-*``); absent, not None, without one.
    """
    metadata["config_count"] = len(config_opts)
    metadata["arch_config"] = {
        key: value for key, value in config_opts.items() if key in ARCH_CONFIG_KEYS
    }
    metadata["contract_config"] = {
        key: value for key, value in config_opts.items() if key in CONFIG_GATED_OPTIONS
    }
    header_version = read_config_header_version(config_text)
    if header_version is not None:
        metadata["config_kernel_version"] = header_version


def _record_feature_flags(
    config_opts: dict[str, str],
    metadata: dict[str, object],
    evidence: list[str],
) -> None:
    """Record BTF, kallsyms and RANDSTRUCT availability.

    CONFIG_RANDSTRUCT shuffles struct field order at compile time, so without
    BTF field-offset heuristics produce silent garbage; the flag lets the
    pipeline refuse such kernels. ``randstruct_stated`` is False when the
    config does not say either way (see `_randstruct_state`), which a
    hard-fail gate must not read as "off".
    """
    btf_enabled = config_opts.get("CONFIG_DEBUG_INFO_BTF") == "y"
    kallsyms_enabled = config_opts.get("CONFIG_KALLSYMS") == "y"
    metadata["btf_enabled"] = btf_enabled
    metadata["kallsyms_enabled"] = kallsyms_enabled
    if btf_enabled:
        evidence.append("btf_enabled")
    if kallsyms_enabled:
        evidence.append("kallsyms_enabled")

    randstruct = _randstruct_state(config_opts)
    metadata["randstruct_enabled"] = randstruct is True
    metadata["randstruct_stated"] = randstruct is not None
    if randstruct is True:
        evidence.append("randstruct_enabled")


def _record_config_arch(config_opts: dict[str, str], metadata: dict[str, object]) -> None:
    """Record the architecture the config states, via `read_kernel_config`."""
    reading = read_kernel_config(config_opts)
    if reading.arch is not None:
        metadata["config_arch"] = reading.arch.name
    elif reading.machine is not None:
        metadata["config_arch"] = reading.machine
    if reading.endianness is not None:
        metadata["config_endianness"] = str(reading.endianness)
    if reading.pointer_size is not None:
        metadata["config_pointer_size"] = reading.pointer_size
