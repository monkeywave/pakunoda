"""Kernel config scanner (CONFIG_IKCONFIG).

Finds the embedded kernel .config in memory by scanning for
the IKCFG_ST magic marker. When found, the gzip-compressed
configuration can reveal which features were compiled in.

Measured over the 25-image corpus, the blob is present on **3 of 25** images
(`arch_6.19.10`, `opensuse-leap-15.6`, `opensuse-tumbleweed`) and absent on
every Debian, Ubuntu, Fedora and RHEL-family capture: whether a distribution
sets `CONFIG_IKCONFIG` is a packaging decision, not a kernel-version one. Those
three are also, and not by coincidence, exactly the three images whose banner
names no architecture -- so this scanner answers on the rows the banner cannot.
The sweep is a full linear pass at roughly 0.5 GB/s, which is 16 s on an 8 GB
capture, so a caller pays seconds for a 12 % chance of an answer: cheap enough
to escalate to, not cheap enough to run unconditionally. See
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

#: How many `IKCFG_ST` hits to consider. Well above the number of *configs* an
#: image holds, because most hits are not configs: every non-firing hit measured
#: on the corpus is a page-cached copy of the kernel's own
#: `scripts/extract-ikconfig`, whose source contains the literal. On
#: `arch_6.19.10` four such decoys precede the first real config in physical
#: order, so the former cap of 5 left exactly one slot for a real one.
MAX_CONFIG_HITS = 64


def _randstruct_state(options: dict[str, str]) -> bool | None:
    """Whether struct randomisation was on, or None if the config never said.

    Three spellings, because the option changed shape. Before 5.19 it was a
    plain bool, as `CONFIG_RANDSTRUCT` or the older
    `CONFIG_GCC_PLUGIN_RANDSTRUCT`; from 5.19 it is a choice whose "off" arm is
    `CONFIG_RANDSTRUCT_NONE=y`. None is returned rather than False when none of
    them appears, so a caller gating on this can tell "the kernel says
    randomisation is off" from "this config does not mention it" -- the second
    is not evidence of anything, and a hard-fail gate must not treat it as if
    it were.
    """
    for key in ("CONFIG_RANDSTRUCT", "CONFIG_GCC_PLUGIN_RANDSTRUCT"):
        if (value := options.get(key)) is not None:
            return value == "y"
    if options.get("CONFIG_RANDSTRUCT_NONE") == "y":
        return False
    if any(
        options.get(f"CONFIG_RANDSTRUCT_{arm}") == "y"
        for arm in ("FULL", "PERFORMANCE")
    ):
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
        # `physical_regions`, not `ScanRegion(0, len(dump))`. The latter bounds
        # a *physical* range by a *file* length, which are different numbers on
        # any format with holes -- measured, it covered 74.99 % of an 8 GB x86
        # LiME capture and 49.99 % of a 4 GB one, and it lost real answers: this
        # scanner found 3 hits and no config on `arch_6.19.10` where the whole
        # image holds 9 hits and two readable configs, both past the clip.
        regions = physical_regions(dump, "IKCONFIG")
        offsets = dump.scan_pattern(
            IKCONFIG_MAGIC_START, regions, max_results=MAX_CONFIG_HITS
        )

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

    Decompression failed -- might be corrupt, and a corrupt blob must
    cost this candidate rather than the whole sweep. `BadGzipFile`
    covers only a bad *magic*: a truncated stream raises `EOFError`
    and a flipped byte mid-deflate raises `zlib.error`, and
    `Scanner.scan` logs and RE-RAISES, so either one would kill every
    good config found after the bad one. Both are reachable here.
    `read_chunk` clamps its 1 MB window to the end of the physical
    range it starts in, so a blob beginning near a segment tail is
    served SHORT rather than spliced, and a deflate stream cut off
    part-way raises `EOFError`. `zlib.error` needs no segment at all:
    a false-positive gzip magic anywhere in unrelated memory passes
    the magic check and then fails mid-stream. This diff also widened
    the exposure, from a cap of 5 hits over part of the image to 64
    over all of it.
    `UnicodeDecodeError` is deliberately not listed: `errors="replace"`
    means `.decode` cannot raise it.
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

    `config_opts` comes from `parse_config_options` rather than a
    comprehension over lines holding "=": Kconfig writes an unset boolean as
    the comment "# CONFIG_FOO is not set", so a reader that skips comments
    cannot tell an option that is off from one this architecture never had.
    For CONFIG_CPU_BIG_ENDIAN those are opposite readings, and for
    CONFIG_RANDSTRUCT below the difference is a safety gate.

    Only the architecture-relevant keys are carried, out of the
    10,542 a real config holds (measured on `arch_6.19.10`; 9,705
    of them `=`-bearing and 837 unset comments).
    `arch.claims.claim_from_kernel_config`
    is the consumer, and taking the key list from `kernel_config`
    keeps the two from drifting.

    `contract_config` is a second, disjoint projection for a second consumer.
    These are the options that decide whether a *Volatility plugin* has a
    subject on this kernel at all, read by
    `generators.isf_validator.document_plugin_readiness`; the set is
    derived from `core.vol3_contract.PLUGIN_CONTRACTS` rather than
    listed here, for the same anti-drift reason `arch_config` takes
    its keys from `arch.kernel_config`.

    Kept apart from `arch_config` rather than merged into it because
    the two answer different questions and have different
    consumers -- and because widening the arch projection would make
    `claim_from_kernel_config` read keys it has no opinion about.

    The projections throw away the one line that says *which
    kernel* this blob configures. Every `CONFIG_` key describes a
    build; only the preamble comment names a release, and an image
    holds every config its page cache happens to hold -- a
    `/boot/config-*` for the kernel that was installed before this
    one, a configured source tree. Carried alongside `arch_config`
    rather than inside it, because that mapping is `CONFIG_` keys and
    `test_arch_config_carries_the_architecture_keys_only` pins both
    its exact contents and `config_count`. The key is absent, not
    None, when the blob carries no preamble -- the same three-state
    discipline `parse_config_options` keeps, and
    `arch.claims.claim_from_kernel_config` still reads such a config.
    """
    metadata["config_count"] = len(config_opts)
    metadata["arch_config"] = {
        key: value
        for key, value in config_opts.items()
        if key in ARCH_CONFIG_KEYS
    }
    metadata["contract_config"] = {
        key: value
        for key, value in config_opts.items()
        if key in CONFIG_GATED_OPTIONS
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

    CONFIG_RANDSTRUCT shuffles struct field order at compile time
    (https://lwn.net/Articles/722293/). Without BTF (which preserves
    field names), field-offset-based heuristics produce silent garbage.
    A5: surface this flag so the pipeline can hard-fail on BTF-less
    RANDSTRUCT kernels instead of emitting wrong ISF output.

    Since 5.19 this is a Kconfig *choice* -- RANDSTRUCT_NONE /
    _FULL / _PERFORMANCE -- so on a modern kernel with randomisation
    off, CONFIG_RANDSTRUCT is not emitted at all and only
    CONFIG_RANDSTRUCT_NONE=y says so. Measured on `arch_6.19.10`:
    CONFIG_RANDSTRUCT absent, CONFIG_RANDSTRUCT_NONE=y. Reading the
    absence as "off" got the right answer there by luck, which is not
    a property a hard-fail gate may rely on -- so "off" is now
    something the config has to state.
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


def _record_config_arch(
    config_opts: dict[str, str], metadata: dict[str, object]
) -> None:
    """Record the architecture the config states.

    Via the shared reader rather than a two-branch test that could only
    ever answer x86_64 or aarch64.
    """
    reading = read_kernel_config(config_opts)
    if reading.arch is not None:
        metadata["config_arch"] = reading.arch.name
    elif reading.machine is not None:
        metadata["config_arch"] = reading.machine
    if reading.endianness is not None:
        metadata["config_endianness"] = str(reading.endianness)
    if reading.pointer_size is not None:
        metadata["config_pointer_size"] = reading.pointer_size
