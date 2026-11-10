"""Vmcoreinfo scanner -- extracts kernel metadata the kernel publishes about itself.

Vmcoreinfo is ``key=value`` lines: OSRELEASE, PAGESIZE, ``SYMBOL(name)``
(runtime-frame addresses), ``OFFSET(struct.field)``, ``SIZE(struct)``,
``NUMBER(name)`` (layout constants) and KERNELOFFSET (the KASLR displacement).

Despite the name, this is not crash-dump-only: ``crash_save_vmcoreinfo_init``
runs at boot, so a live capture carries the note too, often in several
byte-identical copies anywhere in physical memory.

The ``NUMBER()`` lines carry constants the VA-to-PA layer otherwise has to
infer (``kimage_voffset``, ``phys_base``, ``PHYS_OFFSET``, ``VA_BITS``, module
and vmalloc bounds) and ``pgtable_l5_enabled``, which settles x86_64 LA57.

* ``NUMBER()`` values are mixed-radix and may be negative --
  ``NUMBER(MODULES_VADDR)=0xffff800000000000`` beside
  ``NUMBER(SECTION_SIZE_BITS)=27`` and ``NUMBER(PAGE_BUDDY_MAPCOUNT_VALUE)=-129``.
  ``KERNELOFFSET`` is the exception: bare hex with no ``0x``.
* ``phys_base`` arrives as ``NUMBER(phys_base)``, never as ``SYMBOL(phys_base)``.
* ``SYMBOL(mem_section)`` reports the *value* of a pointer variable, so every
  symbol must be range-checked rather than trusted by name.

Page cache can hold a note from a different kernel, so selection, range checks
and cross-validation live in :mod:`pakunoda.core.vmcoreinfo`; this module only
finds and parses.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import ArchDefinition, ScannerWave, physical_regions
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners.base import Scanner
from pakunoda.scanners.kallsyms_regime import (
    KallsymsRegime,
    strip_regime_vmcoreinfo_symbols,
)

if TYPE_CHECKING:
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

# Vmcoreinfo is typically found in ELF notes or at a fixed physical address
_VMCOREINFO_PATTERN = b"OSRELEASE="
_SYMBOL_RE = re.compile(r"SYMBOL\((\w+)\)=([0-9a-fA-F]+)")
_OFFSET_RE = re.compile(r"OFFSET\((\w+)\.(\w+)\)=(\d+)")
_SIZE_RE = re.compile(r"SIZE\((\w+)\)=(\d+)")
#: ``NUMBER()`` is the kernel's escape hatch for anything that is not an
#: address, an offset or a size, so its values are whatever the emitting
#: `VMCOREINFO_NUMBER` call passed to `%ld` -- decimal, `0x`-prefixed hex, or
#: negative. `int(value, 0)` is the only parse that accepts all three.
_NUMBER_RE = re.compile(r"NUMBER\((\w+)\)=(-?(?:0[xX])?[0-9a-fA-F]+)")
#: `KERNELOFFSET` is printed with a bare `%lx`, so unlike `NUMBER()` it is hex
#: without a prefix and must not go through `int(value, 0)`, which would read
#: `40000` as forty thousand rather than 256 KB.
_KERNELOFFSET_RE = re.compile(r"KERNELOFFSET=([0-9a-fA-F]+)")

#: How much text to read at a candidate offset: several times the largest note
#: seen in practice, without turning the read into a scan.
_NOTE_READ_BYTES = 16 * 1024


def _parse_number(raw: str) -> int | None:
    """Parse a ``NUMBER()`` value in whichever radix the kernel used."""
    try:
        return int(raw, 0)
    except ValueError:
        return None


def _isolate_note(data: bytes, match_index: int) -> str:
    """Return the NUL-delimited run of *data* containing *match_index*.

    The note is a NUL-terminated buffer, so the run bounded by the nearest NUL
    on either side of the match is exactly the note and nothing else. Callers
    read generously around the match, and without this a large read would carry
    whatever the page allocator put after the terminator.
    """
    index = max(0, min(match_index, len(data)))
    start = data.rfind(b"\x00", 0, index) + 1
    end = data.find(b"\x00", index)
    if end == -1:
        end = len(data)
    return data[start:end].decode("ascii", errors="replace")


class VMCoreinfoScanner(Scanner):
    """Scan for vmcoreinfo data in memory dumps."""

    @property
    def name(self) -> str:
        return "vmcoreinfo"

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
        """Scan every mapped byte for vmcoreinfo notes; keep the best three.

        No low-address window: the note is a boot-time page allocation and can
        sit anywhere. The scan runs unconditionally and must not be gated on
        symbol completeness, because its product includes layout facts such a
        gate cannot see (see `vmcoreinfo._merge_vmcoreinfo`).
        """
        regions = physical_regions(dump, "vmcoreinfo")
        # `OSRELEASE=` also appears in page-cached kernel source and in printf
        # format strings, so the cap leaves room for decoys outnumbering notes.
        offsets = dump.scan_pattern(_VMCOREINFO_PATTERN, regions, max_results=64)

        results = self._parse_candidates(dump, offsets, config.kallsyms_regime)
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results[:3]

    def _parse_candidates(
        self, dump: MemoryDump, offsets: list[int], regime: KallsymsRegime
    ) -> list[ScanResult]:
        """Parse every candidate offset, dropping those that are not notes.

        The simulated kallsyms regime is applied here, at the only parse, so
        every consumer of `metadata["symbols"]` sees the same note.
        """
        results: list[ScanResult] = []
        for offset in offsets:
            result = self._parse_vmcoreinfo(dump, offset, regime=regime)
            if result is not None:
                results.append(result)
        return results

    def _parse_vmcoreinfo(
        self, dump: MemoryDump, offset: int, *, regime: KallsymsRegime
    ) -> ScanResult | None:
        """Parse vmcoreinfo text block starting near the given offset.

        Under the ``none`` kallsyms regime the ``CONFIG_KALLSYMS``-conditional
        ``SYMBOL()`` lines are dropped before anything below sees them, so the
        evidence and confidence are those of a note that never printed them.
        """
        text = _read_note_text(dump, offset)
        if text is None:
            return None
        osrelease = _first_line_value(text, "OSRELEASE=")
        if osrelease is None:
            return None
        evidence = ["osrelease_found"]
        metadata: dict[str, object] = {"osrelease": osrelease}
        _record_pagesize(text, metadata, evidence)
        symbols = _parse_symbols(text, regime)
        _record_if_present(metadata, evidence, "symbols", symbols)
        numbers = _parse_numbers(text)
        _record_if_present(metadata, evidence, "numbers", numbers)
        _record_kaslr_witnesses(text, numbers, symbols, metadata, evidence)
        _record_if_present(metadata, evidence, "offsets", _parse_offsets(text))
        _record_if_present(metadata, evidence, "sizes", _parse_sizes(text))
        return self._note_result(offset, evidence, metadata)

    def _note_result(
        self, offset: int, evidence: list[str], metadata: dict[str, object]
    ) -> ScanResult:
        """Wrap a parsed note's evidence and metadata in a `ScanResult`."""
        confidence = 0.4 + 0.1 * len(evidence)
        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=min(confidence, 0.95),
            evidence=tuple(evidence),
            artifact_type="vmcoreinfo",
            metadata=dict(metadata),
        )


def _read_note_text(dump: MemoryDump, offset: int) -> str | None:
    """Read around *offset* (physical) and return the note text, or None.

    Takes the NUL-free run containing the match rather than stripping NULs
    from the whole read, so bytes after the terminator cannot splice
    `SYMBOL()` lines from a neighbouring buffer into the note.
    """
    read_start = max(0, offset - 64)
    try:
        data = dump.read_chunk(read_start, _NOTE_READ_BYTES)
    except Exception:
        return None
    return _isolate_note(data, offset - read_start)


def _first_line_value(text: str, prefix: str) -> str | None:
    """The stripped value of the first line starting with *prefix*, if any."""
    for line in text.splitlines():
        if line.startswith(prefix):
            return line.split("=", 1)[1].strip()
    return None


def _record_pagesize(text: str, metadata: dict[str, object], evidence: list[str]) -> None:
    """Record PAGESIZE from its first line; a non-integer value is ignored."""
    raw = _first_line_value(text, "PAGESIZE=")
    if raw is None:
        return
    try:
        metadata["pagesize"] = int(raw)
        evidence.append("pagesize_found")
    except ValueError:
        pass


def _record_if_present(
    metadata: dict[str, object], evidence: list[str], key: str, value: dict[str, Any]
) -> None:
    """Store a non-empty *value* under *key* and add ``<key>_found`` evidence."""
    if value:
        metadata[key] = value
        evidence.append(f"{key}_found")


def _parse_symbols(text: str, regime: KallsymsRegime) -> dict[str, int]:
    """Extract ``SYMBOL()`` lines, stripped as the kallsyms *regime* requires."""
    symbols: dict[str, int] = {}
    for match in _SYMBOL_RE.finditer(text):
        symbols[match.group(1)] = int(match.group(2), 16)
    if regime == "none":
        symbols = strip_regime_vmcoreinfo_symbols(symbols)
    return symbols


def _parse_numbers(text: str) -> dict[str, int]:
    """Extract ``NUMBER()`` constants: layout facts the VA-to-PA layer would
    otherwise have to infer.
    """
    numbers: dict[str, int] = {}
    for match in _NUMBER_RE.finditer(text):
        value = _parse_number(match.group(2))
        if value is not None:
            numbers[match.group(1)] = value
    return numbers


def _record_kaslr_witnesses(
    text: str,
    numbers: dict[str, int],
    symbols: dict[str, int],
    metadata: dict[str, object],
    evidence: list[str],
) -> None:
    """Surface KERNELOFFSET, phys_base and the page_offset_base address.

    KERNELOFFSET is the kernel's own KASLR displacement (bare hex, so not
    `_parse_number`). ``phys_base`` comes from `numbers`: the kernel emits
    ``VMCOREINFO_NUMBER(phys_base)``. ``page_offset_base`` is a ``SYMBOL()``,
    the *address of the variable* rather than the direct-map base, so it is
    published as ``page_offset_base_symbol_va`` for a consumer to dereference.
    """
    kernel_offset_match = _KERNELOFFSET_RE.search(text)
    if kernel_offset_match is not None:
        metadata["kernel_offset"] = int(kernel_offset_match.group(1), 16)
        evidence.append("kernel_offset_found")
    if "phys_base" in numbers:
        metadata["phys_base"] = numbers["phys_base"]
        evidence.append("phys_base_found")
    if "page_offset_base" in symbols:
        metadata["page_offset_base_symbol_va"] = symbols["page_offset_base"]
        evidence.append("page_offset_base_symbol_found")


def _parse_offsets(text: str) -> dict[str, dict[str, int]]:
    """Extract ``OFFSET(struct.field)`` lines, grouped by struct."""
    offsets_map: dict[str, dict[str, int]] = {}
    for match in _OFFSET_RE.finditer(text):
        struct_name = match.group(1)
        field_name = match.group(2)
        offset_val = int(match.group(3))
        offsets_map.setdefault(struct_name, {})[field_name] = offset_val
    return offsets_map


def _parse_sizes(text: str) -> dict[str, int]:
    """Extract ``SIZE(struct)`` lines."""
    sizes: dict[str, int] = {}
    for match in _SIZE_RE.finditer(text):
        sizes[match.group(1)] = int(match.group(2))
    return sizes
