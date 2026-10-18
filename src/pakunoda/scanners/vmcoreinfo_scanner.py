"""Vmcoreinfo scanner -- extracts kernel metadata the kernel publishes about itself.

Vmcoreinfo contains key=value pairs with:
- OSRELEASE: kernel version
- PAGESIZE: page size
- SYMBOL(name)=addr: symbol addresses, in the *runtime* frame
- OFFSET(struct.field)=offset: struct field offsets
- SIZE(struct)=size: struct sizes
- NUMBER(name)=value: layout constants
- KERNELOFFSET=hex: the KASLR displacement, as the kernel measured it

Despite the name, this is not crash-dump-only: ``crash_save_vmcoreinfo_init``
runs at boot, so a live capture carries the note too. Measured across the
corpus: 4 copies in ``debian-12-arm64``, 2 in ``debian-12-amd64``, 4 in
``ubuntu-22.04-x86``. The copies are byte-identical, and the first useful one
sits 3.2 GB into an 8.5 GB dump -- far outside any low-address window.

Two things the ``NUMBER()`` lines carry are worth more than the symbols:
the constants the VA-to-PA layer otherwise has to infer (``kimage_voffset``,
``phys_base``, ``PHYS_OFFSET``, ``VA_BITS``, the module and vmalloc bounds),
and ``pgtable_l5_enabled``, which settles x86_64 LA57 paging outright.

Three traps, all measured rather than anticipated:

* ``NUMBER()`` values are mixed-radix and may be negative --
  ``NUMBER(MODULES_VADDR)=0xffff800000000000`` beside
  ``NUMBER(SECTION_SIZE_BITS)=27`` and ``NUMBER(PAGE_BUDDY_MAPCOUNT_VALUE)=-129``.
  ``KERNELOFFSET`` is the exception: bare hex with no ``0x``.
* ``phys_base`` arrives as ``NUMBER(phys_base)``, never as ``SYMBOL(phys_base)``.
  The string ``SYMBOL(phys_base)`` occurs in no dump in the corpus.
* ``SYMBOL(mem_section)`` reports the *value* of a pointer variable, not the
  address of the symbol -- ``0xffff0001fee30380`` where ground truth has
  ``0xffff800009a48f00``. Consumers must therefore range-check every symbol
  rather than trusting the name, which :mod:`pakunoda.core.vmcoreinfo` does.

Locating a note is not the same as trusting it. Page cache can hold a note
belonging to a different kernel, so selection and cross-validation live in
:mod:`pakunoda.core.vmcoreinfo`; this module only finds and parses.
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

#: How much text to read at a candidate offset. The largest note measured in
#: the corpus is 3,461 bytes; 16 KB leaves room for a kernel that emits more
#: without turning the read into a scan.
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

        Every mapped byte, not a low-address window. The note is a page the
        kernel allocated at boot, so it lands wherever the page allocator put
        it: measured at 3.2 GB into an 8.5 GB ARM64 dump, and at 19 MB in one
        x86_64 dump -- there is no bound to exploit. The cost of that
        (14.2 s on 8.5 GB) is accepted and this scan runs unconditionally:
        a symbol-completeness gate must not be reintroduced here, because
        this scanner's product is layout facts, not only symbols, and such
        a gate cannot see them. See `Pipeline._merge_vmcoreinfo`'s docstring
        for the measured consequence of reintroducing that gate. Roadmap R34.
        """
        regions = physical_regions(dump, "vmcoreinfo")
        # `OSRELEASE=` also appears in page-cached kernel source and in printf
        # format strings, so the cap has to leave room for the decoys: 18 hits
        # in the ARM64 dump, of which 4 are real notes and 14 are source text.
        offsets = dump.scan_pattern(_VMCOREINFO_PATTERN, regions, max_results=64)

        results = self._parse_candidates(dump, offsets, config.kallsyms_regime)
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results[:3]

    def _parse_candidates(
        self, dump: MemoryDump, offsets: list[int], regime: KallsymsRegime
    ) -> list[ScanResult]:
        """Parse every candidate offset, dropping those that are not notes.

        The simulated kallsyms regime is applied here, at the only parse, so
        every consumer of the note -- selection, the merge, the directed
        kallsyms decode, the early slide, the types tier -- sees the same
        note. All of them read `metadata["symbols"]` off these results; none
        re-parses the note text.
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
    """Read around *offset* and return the note text, or None if unreadable.

    Read backward a bit to find the start, then forward.

    Take the NUL-free run containing the match rather than stripping NULs
    from the whole read. The note is a NUL-terminated buffer inside a
    page, so with a 16 KB read the bytes after the terminator belong to
    something else entirely; deleting the terminator would splice them
    into the note and let a neighbouring page contribute `SYMBOL()` lines.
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


def _record_pagesize(
    text: str, metadata: dict[str, object], evidence: list[str]
) -> None:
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
    """Extract NUMBER() constants.

    These are the layout facts the VA-to-PA layer would otherwise have to
    infer.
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

    KERNELOFFSET is the KASLR displacement as the kernel measured it, and
    therefore an independent witness for the highest-risk quantity in the
    whole reconstruction. Bare hex, so it cannot share `_parse_number`.

    A8: Surface phys_base and page_offset_base as dedicated fields.
    These are the two independently-KASLR-randomized bases (text mapping
    and direct mapping respectively). Consumers recovering KASLR offsets
    need a clean read path that does not dig through `symbols` to know
    which keys happened to be present.

    `phys_base` is read from `numbers`, not `symbols`: the kernel emits
    `VMCOREINFO_NUMBER(phys_base)`, and the string `SYMBOL(phys_base)`
    occurs in no dump in the corpus -- so the `symbols` lookup this
    replaced could never fire. Measured `9072279552` on
    `debian-12-amd64` and `1260388352` on `ubuntu-22.04`, both decimal.

    `page_offset_base` is deliberately NOT surfaced as a direct-map base.
    It arrives as `VMCOREINFO_SYMBOL(page_offset_base)`, so its value is
    the *address of the variable*, and using it as the base would be
    wrong by the whole direct-map span. The base is the value stored at
    that address, which only a consumer holding the dump can read, so the
    address is published under its own name for that consumer to follow.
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
