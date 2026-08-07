"""Select and cross-validate a vmcoreinfo note, then read facts out of it.

:class:`~pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner` finds notes and
parses their text. It cannot decide whether a note belongs to the kernel that
produced the dump, because that judgement needs the banner and the kallsyms
table, neither of which a scanner has. This module makes that decision.

The decision is not academic. Page cache holds files, files hold vmcoreinfo,
and a dump can therefore carry a note describing a kernel that is not running:
the same corpus that supplies the good notes also supplies a page-cached
`/boot/System.map` and copies of kernel source containing the literal
``OSRELEASE=``. Accepting the wrong note would poison the symbol table with
addresses from another build, which is exactly the class of confidently-wrong
answer the project treats as worse than a missing symbol.

Two checks decide it, and both are cheap:

* the note's ``OSRELEASE`` must equal the release the banner reports, and
* every symbol the note shares with the kallsyms table must be displaced by one
  single constant -- the KASLR offset. On ``debian-12-arm64`` 14 of the note's
  15 symbols are comparable and all 14 agree at exactly ``+0x40000``, which the
  note itself states as ``KERNELOFFSET=40000``.

That second check also supplies the offset on kernels too old to print
``KERNELOFFSET``, so the two paths share one derivation rather than one being a
special case of the other.

The fifteenth symbol is the reason :func:`_static_kernel_symbols` exists.
``SYMBOL(mem_section)`` reports ``0xffff0001fee30380`` where ground truth has
``0xffff800009a48f00``: ``mem_section`` is a pointer variable under
``SPARSEMEM_EXTREME``, and the kernel prints what it points at rather than
where it lives. No name list can anticipate the next symbol with that shape, so
every symbol is range-checked instead and the ones that cannot be static
kernel symbols are dropped.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.scan_result import ScanResult

logger = logging.getLogger(__name__)

#: `artifact_type` the scanner stamps on a parsed note.
VMCOREINFO_ARTIFACT = "vmcoreinfo"


@dataclass(frozen=True)
class VMCoreinfoFacts:
    """One accepted vmcoreinfo note, with its symbols in the link frame.

    ``symbols`` is de-shifted and range-checked, so it can be merged into the
    ISF symbol table directly. ``numbers`` is left raw, because its entries are
    layout constants rather than addresses and no single frame applies to them.
    """

    osrelease: str
    kernel_offset: int
    symbols: Mapping[str, int]
    numbers: Mapping[str, int]
    page_size: int | None
    #: True when the note was checked against kallsyms rather than accepted on
    #: its ``OSRELEASE`` alone. Consumers that would act destructively on a bad
    #: note should require this; consumers filling gaps need not.
    cross_validated: bool
    #: Number of symbols the agreement check actually compared.
    compared_symbols: int

    @property
    def kimage_voffset(self) -> int | None:
        """AArch64 kernel-image VA-to-PA delta, ``phys = va - kimage_voffset``."""
        return self.numbers.get("kimage_voffset")

    @property
    def phys_base(self) -> int | None:
        """x86_64 physical base of the kernel text mapping."""
        return self.numbers.get("phys_base")

    @property
    def phys_offset(self) -> int | None:
        """AArch64 ``PHYS_OFFSET`` -- the physical address the linear map starts at."""
        return self.numbers.get("PHYS_OFFSET")

    @property
    def va_bits(self) -> int | None:
        """Virtual address width, stated outright rather than derived from TCR."""
        return self.numbers.get("VA_BITS")

    @property
    def la57_enabled(self) -> bool | None:
        """x86_64 5-level paging, or None when the note does not say.

        None and False are different answers: a kernel that does not publish
        ``pgtable_l5_enabled`` has told us nothing, and guessing 4-level for it
        would be the same class of error this module exists to prevent.
        """
        value = self.numbers.get("pgtable_l5_enabled")
        return None if value is None else bool(value)

    @property
    def modules_range(self) -> tuple[int, int] | None:
        """``[MODULES_VADDR, MODULES_END)``, AArch64 only.

        Absent from every x86_64 note measured, so callers must treat None as
        "this architecture does not publish it" rather than as an error.
        """
        return self._range("MODULES_VADDR", "MODULES_END")

    @property
    def vmalloc_range(self) -> tuple[int, int] | None:
        """``[VMALLOC_START, VMALLOC_END)``, AArch64 only."""
        return self._range("VMALLOC_START", "VMALLOC_END")

    def _range(self, low_key: str, high_key: str) -> tuple[int, int] | None:
        low = self.numbers.get(low_key)
        high = self.numbers.get(high_key)
        if low is None or high is None or high <= low:
            return None
        return (low, high)


def _static_kernel_symbols(
    symbols: Mapping[str, int], arch: ArchDefinition
) -> dict[str, int]:
    """Keep only entries that could be the address of a static kernel symbol.

    Drops anything outside the kernel image, which is what separates a genuine
    ``SYMBOL()`` address from a pointer value the kernel printed under a symbol
    name. See the module docstring on ``mem_section``.
    """
    floor = arch.kernel_image_va_floor
    return {
        name: address
        for name, address in symbols.items()
        if arch.is_kernel_va(address) and arch.mask_pointer(address) >= floor
    }


def _resolve_kernel_offset(
    note_symbols: Mapping[str, int],
    kallsyms: Mapping[str, int],
    stated_offset: int | None,
) -> tuple[int | None, int, str | None]:
    """Return ``(offset, compared, rejection)`` for one candidate note.

    The offset is the displacement from the note's runtime frame to the link
    frame kallsyms is already expressed in. When the note states it, the shared
    symbols must confirm it; when the note does not, the shared symbols supply
    it. Either way a single constant must explain every comparison, because two
    different displacements mean the two tables describe two different kernels.
    """
    shared = sorted(note_symbols.keys() & kallsyms.keys())
    deltas = {note_symbols[name] - kallsyms[name] for name in shared}

    if not shared:
        if stated_offset is None:
            return None, 0, "no KERNELOFFSET and no symbol overlap with kallsyms"
        return stated_offset, 0, None

    if len(deltas) > 1:
        sample = ", ".join(
            f"{name}={note_symbols[name] - kallsyms[name]:+#x}" for name in shared[:4]
        )
        return None, len(shared), (
            f"{len(deltas)} distinct displacements against kallsyms over "
            f"{len(shared)} shared symbols ({sample})"
        )

    measured = deltas.pop()
    if stated_offset is not None and stated_offset != measured:
        return None, len(shared), (
            f"KERNELOFFSET {stated_offset:#x} contradicts the {measured:#x} "
            f"measured over {len(shared)} shared symbols"
        )
    return measured, len(shared), None


def select_vmcoreinfo(
    results: Sequence[ScanResult],
    *,
    arch: ArchDefinition,
    kernel_release: str,
    kallsyms_symbols: Mapping[str, int],
) -> tuple[VMCoreinfoFacts | None, tuple[str, ...]]:
    """Pick the note that describes the running kernel, or none.

    *kallsyms_symbols* must already be de-shifted into the link frame, which is
    what the pipeline holds by the time this runs. *kernel_release* may be
    empty when no banner was recovered; the release check is then skipped and
    the symbol agreement carries the decision alone.

    Returns the accepted facts and the reasons every rejected candidate was
    rejected, so a caller can surface why a note that plainly exists in the
    dump was not used.
    """
    rejections: list[str] = []

    for result in results:
        if result.artifact_type != VMCOREINFO_ARTIFACT:
            continue
        osrelease = str(result.metadata.get("osrelease", ""))
        if not osrelease:
            continue

        if kernel_release and osrelease != kernel_release:
            rejections.append(
                f"note at {result.offset:#x} describes {osrelease!r}, "
                f"not the running {kernel_release!r}"
            )
            continue

        raw_symbols = result.metadata.get("symbols")
        note_symbols = _static_kernel_symbols(
            raw_symbols if isinstance(raw_symbols, dict) else {}, arch
        )
        stated = result.metadata.get("kernel_offset")
        stated_offset = stated if isinstance(stated, int) else None

        offset, compared, rejection = _resolve_kernel_offset(
            note_symbols, kallsyms_symbols, stated_offset
        )
        if offset is None:
            rejections.append(f"note at {result.offset:#x}: {rejection}")
            continue

        link_symbols = _static_kernel_symbols(
            {name: address - offset for name, address in note_symbols.items()}, arch
        )
        raw_numbers = result.metadata.get("numbers")
        page_size = result.metadata.get("pagesize")

        logger.info(
            "Accepted vmcoreinfo at %#x: %s, KASLR %#x, %d symbols "
            "(%d cross-checked against kallsyms)",
            result.offset, osrelease, offset, len(link_symbols), compared,
        )
        return (
            VMCoreinfoFacts(
                osrelease=osrelease,
                kernel_offset=offset,
                symbols=MappingProxyType(link_symbols),
                numbers=MappingProxyType(
                    dict(raw_numbers) if isinstance(raw_numbers, dict) else {}
                ),
                page_size=page_size if isinstance(page_size, int) else None,
                cross_validated=compared > 0,
                compared_symbols=compared,
            ),
            tuple(rejections),
        )

    return None, tuple(rejections)
