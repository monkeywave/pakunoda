"""The data-symbol synthesis entry point: `synthesize_data_symbols`."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame
from pakunoda.symbol_synthesis.hardware import _HardwareAnchorSupply
from pakunoda.symbol_synthesis.phases import _Gaps, _TableEvidence
from pakunoda.symbol_synthesis.reporting import _Publication, _RefusalReporter
from pakunoda.symbol_synthesis.synthesis import SynthesisRequest, synthesize

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.hardware_anchors import AnchorResult


def synthesize_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    *,
    warning_sink: list[str] | None = None,
    refusal_sink: dict[str, str] | None = None,
    vmcoreinfo: VMCoreinfoFacts | None = None,
    needed: Collection[str] | None = None,
    symbols: Mapping[str, int] | None = None,
    inferred_va_bits: int | None = None,
    kernel_version: str | None = None,
    hardware_anchor: AnchorResult | None = None,
    carve_hardware_anchor: Callable[[], AnchorResult | None] | None = None,
    metadata_sink: dict[str, Any] | None = None,
    force_proc_net: bool = False,
    force_timekeeping: bool = False,
    seek_hardware_tables: bool = True,
    ksymtab_values: Collection[int] | None = None,
    ksymtab_table_va: int | None = None,
) -> dict[str, int]:
    """Synthesize missing data symbols, returning ``{name: de-shifted ISF address}``.

    Follows BTF pointer chains out of *init_task* and identifies pointer-less tables by content;
    each step degrades on its own. Sinks: *warning_sink* gets refusals filtered to *needed*,
    *refusal_sink* every refusal, *metadata_sink* run records. *symbols* (link frame) enable the
    table fingerprints; *vmcoreinfo*, *inferred_va_bits* and *kernel_version* key translation.
    *hardware_anchor* is a carved IDT, *carve_hardware_anchor* carves one on demand, and
    *seek_hardware_tables* False skips that route. *force_proc_net*/*force_timekeeping* recover
    their groups even when *symbols* names them; *ksymtab_values*/*ksymtab_table_va* (runtime
    frame) only sanity-check the page-table ``.text`` extent.
    """
    frame = _KaslrFrame(arch, kaslr_shift)
    out = _Publication(
        {},
        _RefusalReporter(warning_sink, needed, refusal_sink),
        frame.deshift,
        metadata_sink,
    )
    request = SynthesisRequest(
        TranslationFacts(
            vmcoreinfo=vmcoreinfo,
            inferred_va_bits=inferred_va_bits,
            kernel_version=kernel_version,
        ),
        _TableEvidence(symbols, ksymtab_values, ksymtab_table_va),
        _Gaps(symbols, force_proc_net, force_timekeeping),
        _HardwareAnchorSupply(hardware_anchor, carve_hardware_anchor),
        seek_hardware_tables,
    )
    return synthesize(dump, arch, init_task, btf_table, frame, out, request)
