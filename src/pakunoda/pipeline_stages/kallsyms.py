"""The BTF leg's kallsyms stage: its scan hints and its partial-state record.

`Pipeline._kallsyms_frame` stays in `pakunoda.pipeline`, because it calls the
names the tests patch there (`KallsymsScanner`, `deshift_and_report`,
`apply_report`) and a class-patched method (`_early_note_slide`). What lives
here calls none of them: how the scan's banner hints are chosen, the warning
about the Vol3-required names still missing, and `_KallsymsProgress`, the
record that keeps whatever the stage had settled when it raised.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.core.constants import MAX_BANNER_HINTS_PER_VERSION
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.state import KernelFrame, SymbolTable

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.symbol_invariants import AddressClass


@dataclass
class _KallsymsProgress:
    """What the BTF leg's kallsyms stage has settled so far, kept on a raise.

    Mutable on purpose, and private to that stage: a `PakunodaError` part-way
    through is downgraded to a warning and the run continues with whatever
    was already settled. A dump whose aliases were applied but whose de-shift
    then raised goes on with the aliased, not de-shifted table, exactly as the
    stage's locals used to leave it. Every field starts at the value the run
    must still see when the scan finds nothing or raises at once.

    *aliased* is ``{target: source}`` for every name the architecture defines
    as another symbol's value (x86_64's ``#define swapper_pg_dir
    init_top_pgt``). It starts empty here rather than inside the adoption
    because three later sites read it -- the vmcoreinfo merge, the ``needed``
    computation, and the metadata record -- and a dump whose kallsyms scan
    finds nothing or raises must still reach all three with a defined value.

    *classes* records what kind of address each symbol carries, accumulated
    alongside *symbols* by the producers that know something the default does
    not. An absent name reads as KERNEL_IMAGE, which is correct for every
    synthesis path downstream -- they all recover statically linked symbols --
    so only kallsyms, which also carries per-CPU offsets and absolute symbols,
    and the research merge, which reports one physical address, need to write
    there.

    *vmcoreinfo_candidates* are the vmcoreinfo scan's candidates; see
    `_merge_vmcoreinfo`'s ``candidates`` parameter for the contract. They start
    as None for the same reason *aliased* starts empty.
    """

    symbols: dict[str, int] = field(default_factory=dict)
    classes: dict[str, AddressClass] = field(default_factory=dict)
    aliased: dict[str, str] = field(default_factory=dict)
    vmcoreinfo_candidates: list[ScanResult] | None = None
    kaslr_shift: int = 0
    kallsyms_results: list[ScanResult] = field(default_factory=list)

    def frame(self) -> KernelFrame:
        """The settled state as the frozen record the later stages take."""
        table = SymbolTable(self.symbols, self.classes, self.aliased)
        return KernelFrame(
            table, self.kallsyms_results, self.kaslr_shift, self.vmcoreinfo_candidates
        )


def _banner_hints_per_version(banner_scans: Iterable[ScanResult]) -> list[int]:
    """Banner locations, a bounded few per unique kernel version, in scan order.

    Passed so the scanner searches near the actual kernel load address, which
    may be outside the default [16MB, 1GB] region.

    Several offsets per version rather than only the first. A dump holds many
    copies of the banner string, and the scan results arrive in ascending
    physical order, so keeping just one systematically anchored on the
    *lowest* copy -- which is typically the un-relocated boot image, whose
    kallsyms_relative_base is still zero. That bias is what led the kallsyms
    scanner to adopt a stale copy and invent a base for it. Bounded because
    each hint multiplies the graduated-radius search.
    """
    version_hints: dict[str, list[int]] = {}
    for sr in banner_scans:
        ver = str(sr.metadata.get("kernel_version", ""))
        offsets = version_hints.setdefault(ver, [])
        if len(offsets) < MAX_BANNER_HINTS_PER_VERSION:
            offsets.append(sr.offset)
    return [off for offsets in version_hints.values() for off in offsets]


def _warn_unsatisfied_required_symbols(
    symbols: Mapping[str, int],
    arch: ArchDefinition | None,
    kernel_version: str | None,
) -> None:
    """Log the Vol3-required symbols the adopted kallsyms table still lacks.

    Check that critical Vol3 symbols are present. Uses
    unsatisfied_required_symbols(), not the raw tuple, because four names
    in VOL3_REQUIRED_SYMBOLS are mutually-exclusive alternatives (e.g.
    init_top_pgt vs. init_level4_pgt): the inline comprehension flagged them
    as "missing" on every single dump, since no kernel can ever have both. A
    warning that always fires trains the reader to ignore it, which is worse
    than not warning.

    The reported count is now narrower than the raw difference for four
    separate reasons, and a reader comparing against an older run should know
    which one applies: `SYMBOL_ALTERNATIVE_GROUPS` (mutually-exclusive
    spellings, above), `arch.inapplicable_required_symbols` (names this
    architecture has no such symbol for -- an excuse), `SYMBOL_RELEASE_RANGES`
    (names outside the release window in which they exist upstream), and
    `arch.required_symbol_aliases`, applied just before this is asked, which
    is not an excuse at all -- it *supplies* the value before the question is
    asked.
    """
    from pakunoda.core.constants import (
        unsatisfied_required_symbols,
    )
    missing = unsatisfied_required_symbols(
        symbols, arch=arch, kernel_version=kernel_version
    )
    if missing:
        LOGGER.warning(
            "%d Vol3-required symbols missing: %s",
            len(missing), ", ".join(missing[:10]),
        )
