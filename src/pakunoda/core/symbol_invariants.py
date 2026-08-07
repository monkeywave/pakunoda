"""Consistency checks over an assembled symbol table.

A reconstructed profile can be internally consistent and still wrong. A uniform
base error shifts every symbol together, so nothing inside the profile
contradicts anything else and no check can see it without an external reference.
Two things *are* detectable, and both occurred in the corpus while being emitted
silently:

* A symbol whose address contradicts the architecture's memory layout. On ARM64
  the static kernel symbols live at or above the kernel-image floor, well above
  the linear map; ``init_mm`` was emitted as ``0xffff0000c4bf70c0``, a linear-map
  slab address, because a pointer-following fallback returned a user
  ``mm_struct``.
* Two recovery paths disagreeing about the same symbol. Symbols decoded from
  kallsyms and symbols recovered by pointer-following are based independently,
  so a profile can carry two mutually inconsistent halves -- 0x50000 apart on
  ``debian-12-arm64``, where Volatility then resolves one half correctly and
  reads garbage through the other.

These are reported rather than raised: a profile with a suspect ``init_mm`` is
still usable for the plugins that never read it, and refusing to emit anything
would be a worse outcome than emitting a flagged profile.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition


@dataclass(frozen=True)
class SymbolAnomaly:
    """One symbol that contradicts the architecture layout or another source."""

    symbol: str
    address: int
    reason: str

    def __str__(self) -> str:
        return f"{self.symbol}={self.address:#x}: {self.reason}"


def find_layout_anomalies(
    symbols: dict[str, int],
    arch: ArchDefinition,
) -> tuple[SymbolAnomaly, ...]:
    """Return symbols whose addresses contradict *arch*'s memory layout.

    Flags an address that is not a kernel virtual address at all, and one that
    falls below the kernel-image floor -- in the linear map on ARM64 -- where a
    statically-linked kernel symbol cannot legitimately live.
    """
    floor = arch.kernel_image_va_floor
    anomalies = []
    for name, address in sorted(symbols.items()):
        if not arch.is_kernel_va(address):
            anomalies.append(
                SymbolAnomaly(name, address, "not a kernel virtual address")
            )
        elif arch.mask_pointer(address) < floor:
            anomalies.append(
                SymbolAnomaly(
                    name,
                    address,
                    f"below the kernel-image floor {floor:#x}; a static kernel "
                    f"symbol cannot be in the linear map",
                )
            )
    return tuple(anomalies)


def is_plausible_relative_base(base: int, arch: ArchDefinition) -> bool:
    """Return True if *base* could be a kallsyms ``relative_base`` on *arch*.

    A relative base is ``_text`` as the running kernel saw it, so it is one of
    the architecture's link bases displaced by an aligned KASLR shift. Both
    halves of that statement are cheap to check and together they reject bases
    that every range test in the scanner accepts: the linear-map floor, a
    candidate the kernel could not have been linked below, and any value whose
    displacement is not a multiple of the randomisation granule.

    Architectures that do not model their link bases -- x86_64, whose base is
    single-valued -- return an empty candidate tuple, and this is a no-op for
    them. An empty tuple means "no opinion", never "reject".
    """
    candidates = arch.kimage_vaddr_candidates
    if not candidates:
        return True
    alignment = arch.kaslr_alignment
    return any(
        base >= candidate and (base - candidate) % alignment == 0
        for candidate in candidates
    )


def find_base_disagreements(
    primary: dict[str, int],
    secondary: dict[str, int],
    *,
    primary_source: str = "kallsyms",
    secondary_source: str = "pointer-following",
) -> tuple[SymbolAnomaly, ...]:
    """Return symbols the two recovery paths base differently.

    Only symbols present in both are comparable. An empty result does not prove
    the two halves share a base -- on a ``CONFIG_KALLSYMS_ALL=n`` kernel they may
    not overlap at all -- so callers should also report the overlap size.
    """
    return tuple(
        SymbolAnomaly(
            name,
            secondary[name],
            f"{secondary_source} disagrees with {primary_source} "
            f"({primary[name]:#x}) by {secondary[name] - primary[name]:+#x}",
        )
        for name in sorted(primary.keys() & secondary.keys())
        if primary[name] != secondary[name]
    )
