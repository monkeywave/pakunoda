"""The ``idt_table`` family: hardware anchors and the ``idt_descr`` route.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.hardware_anchors import (
    HARDWARE_ANCHOR_SYMBOLS,
    AnchorResult,
    idt_geometry,
    idt_table_symbol,
)
from pakunoda.recovery.idt_descr import recover_idt_table_via_descr

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.symbol_synthesis.context import _Phases
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.readers import _phys_reader, _VaReader
from pakunoda.symbol_synthesis.sources import DerivationSource, adopt_static_global

#: Filed against a hardware-carved table that could not be published.
#:
#: Deliberately not :data:`STATIC_GLOBAL_WITHHELD_WARNING`, whose "was
#: withheld, not merely absent" opens a claim this route usually cannot make.
#: The dominant silence here is that no carve ran at all -- the sweep is gated
#: on the run holding no KASLR slide, because it visits every aligned frame in
#: the image -- and "withheld" would report an abstention as a refusal.
HARDWARE_TABLE_WITHHELD_WARNING = (
    "'{symbol}' was not recovered from hardware geometry: {source} -- {silence}."
)


#: Said of the hardware-anchor derivation when no table was carved at all.
#:
#: Not a statement about the dump. `Pipeline._maybe_carve_hardware_anchor` runs
#: the sweep only when no sharper source has already produced a KASLR slide,
#: so on the common dump -- kallsyms present, slide resolved -- this silence is
#: the *expected* one and says only that the cheaper path already answered.
HARDWARE_ANCHOR_NOT_CARVED_SILENCE = (
    "no CPU-mandated table was carved from this dump, so the geometry that "
    "locates one without symbols or BTF never ran or never validated a frame"
)


#: Said when a table was carved, but it is not the one this symbol names.
#:
#: What fires on aarch64. Its vector table is carved successfully and yields a
#: physical text base, but the kernel calls it ``vectors``, no Volatility
#: plugin asks for it, and the PC-relative branches reveal no absolute virtual
#: address to publish -- so `_AArch64VectorStrategy.table_symbol` is None and
#: this names what was found instead of implying ``idt_table`` was looked for
#: and missed.
HARDWARE_ANCHOR_OTHER_TABLE_SILENCE = (
    "the carve produced {provenance}, whose table is not '{symbol}'"
)


#: Said when the carved table's address does not survive the round trip.
#:
#: The carve reports a *physical* address, and a symbol is a virtual one. The
#: kernel image is mapped with a single fixed delta, so the conversion is an
#: addition -- but an addition is not evidence, and publishing its result
#: unchecked is how a physical offset reaches a profile dressed as a VA. The
#: gate is that translating the candidate back through the same
#: `VirtualTranslator` every other recovery here uses must return the physical
#: address the carve actually read its 256 gates from.
HARDWARE_ANCHOR_UNTRANSLATED_SILENCE = (
    "the table carved at physical {phys:#x} reads as {value:#x} under the "
    "kernel-image delta, and translating that back gives {back} rather than "
    "{phys:#x}, so the two frames do not agree about where this table is"
)


#: The name ``recovery.idt_descr`` recovers on x86. Only an architecture whose
#: carve strategy publishes an IDT geometry has a descriptor to follow, and the
#: table that geometry describes is this one there. Kept as a named value for
#: readers; `_idt_descr_derivation` asks the strategy (`idt_table_symbol`), so no
#: architecture's table name is decided in this generic module.
IDT_TABLE_SYMBOL = "idt_table"


#: Said of the descriptor route when no linearly mapped data window exists.
IDT_DESCR_NO_WINDOW_SILENCE = (
    "no linearly mapped data window was established to scan for the descriptor pointer"
)


#: Said when the descriptor route and the page carve both answer, differently.
#:
#: The two are independent -- one follows the kernel's own ``lidt`` operand,
#: the other judges every page by gate geometry -- so a disagreement means one
#: of them landed on a byte copy (``debug_idt_table`` before 5.5 is one), and
#: choosing either would hide which.
IDT_ROUTES_DISAGREE_SILENCE = (
    "the descriptor route reads {descr:#x} and the page carve reads "
    "{carve:#x}; two independent routes that disagree publish neither"
)


def _recover_hardware_anchor_table(
    symbol: str,
    anchor: AnchorResult | None,
    arch: ArchDefinition,
    *,
    image_delta: int,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Turn a carved CPU-mandated table into the address of the table itself.

    The strongest evidence class this tool has, and the only one that needs
    neither a symbol table nor BTF: `carve_hardware_anchors` finds the x86-64
    IDT by geometry the CPU mandates -- 256 sixteen-byte gates on one page,
    ``__KERNEL_CS`` in every selector, a present bit, one of four legal
    attributes, a zero reserved dword -- and none of that depends on
    ``CONFIG_KALLSYMS``, on ``CONFIG_DEBUG_INFO_BTF``, or on the kernel version.
    The carve already computed the page's physical address and kept only the
    text base derived from it; this is what stops it being thrown away.

    Deliberately *not* corroborated, unlike ``init_pid_ns`` and
    ``iomem_resource``. The acceptance rule there is two agreeing derivations,
    and applying it here would refuse the symbol in precisely the regime it
    exists to serve: a ``CONFIG_KALLSYMS=n`` kernel has no second source, so a
    corroboration gate would turn the one recovery that works there into the
    one that never fires. There is therefore no second reading, and the round
    trip below is **not** one -- claiming otherwise would overstate the
    evidence. What it is: a regime-membership test. `va_to_phys` here is the
    image-regime translator, whose arithmetic branch returns
    ``va - image_delta`` exactly, so the comparison can only fail when the
    candidate is *not* classified as a kernel-image address -- when it lands in
    the linear map, in vmalloc, or outside kernel space altogether. That is the
    check worth having, because it is the one that stops a physical offset
    reaching a profile dressed as a virtual address, and it asks the translator
    rather than this function's own arithmetic. `_adopt_static_global` then
    re-asks the same membership question against
    `ArchDefinition.kernel_image_va_range`, which is a different source for the
    same bound; the overlap is deliberate belt-and-braces, not a second
    derivation.

    ``anchor.kaslr_slide`` is not used and must not be: it is the lowest IDT
    handler rounded down to the KASLR alignment, and that handler is
    ``irq_entries_start``, not ``_stext``. Measured against ``KERNELOFFSET``
    it overstates the true slide by ``round_down(irq_entries_start - _stext,
    2 MiB)`` -- 0x1200000 on ``memory.vmem``, 0xE00000 on the three 6.1.128
    ablation builds, and 0x0 on the 6.14 ipsec dump, whose ``.text`` happens to
    open with the entry stubs. (An earlier note put the ``memory.vmem`` error at
    0x9a00000; that is the anchor's whole slide, measured against a true slide
    wrongly taken as zero. The true slide there is 0x8800000.) The image delta
    is exact where that is a bound.

    The ``anchor.table_phys is None`` clause of the other-table test is
    unreachable beside a matching ``table_symbol``:
    `AnchorResult.__post_init__` rejects a named table with no address, so that
    clause narrows the Optional for mypy and never renders. It shares the
    message rather than earning its own, which would be a refusal constant no
    dump can produce.
    """
    name = "the CPU-mandated table carve"
    if anchor is None:
        return DerivationSource(name, None, HARDWARE_ANCHOR_NOT_CARVED_SILENCE)
    if anchor.table_symbol != symbol or anchor.table_phys is None:
        return DerivationSource(
            name,
            None,
            HARDWARE_ANCHOR_OTHER_TABLE_SILENCE.format(
                provenance=anchor.provenance,
                symbol=symbol,
            ),
        )
    phys = anchor.table_phys
    candidate, back = _image_round_trip(arch, va_to_phys, image_delta, phys)
    if back != phys:
        return DerivationSource(
            name,
            None,
            HARDWARE_ANCHOR_UNTRANSLATED_SILENCE.format(
                phys=phys,
                value=candidate,
                back="nothing" if back is None else f"{back:#x}",
            ),
        )
    return DerivationSource(f"{name} ({anchor.provenance})", candidate)


@dataclass(frozen=True)
class _HardwareAnchorSupply:
    """The carved hardware anchor, or the means to carve it only when asked.

    The carve sweeps every page of the dump, so the pipeline may hand over a
    deferred carver instead of a result; `anchor` runs it only for a caller
    that has nothing cheaper, and only when no carve result is already held.
    """

    carved: AnchorResult | None
    carve_on_demand: Callable[[], AnchorResult | None] | None

    def anchor(self, *, allow_carve: bool) -> AnchorResult | None:
        """The held anchor, else a fresh carve when *allow_carve* and possible."""
        if self.carved is not None or not allow_carve or self.carve_on_demand is None:
            return self.carved
        return self.carve_on_demand()


def _recover_hardware_table(
    symbol: str,
    arch: ArchDefinition,
    supply: _HardwareAnchorSupply,
    descr: DerivationSource | None,
    *,
    image_delta: int,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Reconcile the descriptor route with the page carve for *symbol*.

    *descr* is None where the descriptor route does not apply (no IDT on this
    architecture); the carve then answers alone, exactly as before. Otherwise
    the carve is run on demand only when *descr* is silent, and a carve result
    the run already holds is compared rather than ignored.
    """
    descr_answered = descr is not None and descr.va is not None
    if descr is not None:
        logger.debug(
            "%s: %s -> %s", symbol, descr.name, "answered" if descr_answered else descr.silence
        )
    carve = _recover_hardware_anchor_table(
        symbol,
        supply.anchor(allow_carve=not descr_answered),
        arch,
        image_delta=image_delta,
        va_to_phys=va_to_phys,
    )
    if descr is None:
        return carve
    return _reconcile_table_routes(descr, carve)


def _reconcile_table_routes(
    descr: DerivationSource,
    carve: DerivationSource,
) -> DerivationSource:
    """One source from two: agreement or a lone answer wins, conflict refuses."""
    if descr.va is not None and carve.va is not None:
        if descr.va != carve.va:
            return DerivationSource(
                f"{descr.name} and {carve.name}",
                None,
                IDT_ROUTES_DISAGREE_SILENCE.format(descr=descr.va, carve=carve.va),
            )
        return DerivationSource(f"{descr.name}, agreeing with {carve.name}", descr.va)
    if descr.va is not None:
        return descr
    if carve.va is not None:
        return carve
    return DerivationSource(
        carve.name,
        None,
        f"{carve.silence}; {descr.name}: {descr.silence}",
    )


def _idt_descr_derivation(
    symbol: str,
    arch: ArchDefinition,
    dump: MemoryDump,
    *,
    window: tuple[int, int] | None,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    image_va_for_phys: Callable[[int], int | None],
    text_names: Mapping[str, int] | None,
) -> DerivationSource | None:
    """``idt_table`` through ``idt_descr``'s read-only alias, or None if inapplicable.

    The alias lives in the CPU entry area (fixmap before 4.15), a region no
    arithmetic regime maps; *reader*'s translator walks it when a verified
    walker is attached (`VirtualTranslator.translate`).
    """
    if symbol != idt_table_symbol(arch):
        return None
    name = "the idt_descr pointer route"
    if window is None:
        return DerivationSource(name, None, IDT_DESCR_NO_WINDOW_SILENCE)
    va, reason = recover_idt_table_via_descr(
        arch=arch,
        window=window,
        read_window_bytes=reader.raw,
        translate=reader.translate,
        read_phys=_phys_reader(dump),
        image_va_for_phys=image_va_for_phys,
        in_image=in_image,
        text_names=text_names,
    )
    if va is None:
        return DerivationSource(name, None, reason)
    return DerivationSource(f"{name} ({reason})", va)


def _image_va_for_phys(
    arch: ArchDefinition,
    translator: VirtualTranslator,
    image_delta: int,
) -> Callable[[int], int | None]:
    """PA -> kernel-image VA under *image_delta*, None outside the image regime.

    A candidate is accepted only when it lies in the image window and the
    translator maps it straight back to the same physical address, the round
    trip `_recover_hardware_anchor_table` applies to the carve.
    """

    def image_va(phys: int) -> int | None:
        va, back = _image_round_trip(arch, translator.translate, image_delta, phys)
        return va if back == phys and translator.in_image_window(va) else None

    return image_va


def _image_round_trip(
    arch: ArchDefinition,
    translate: Callable[[int], int | None],
    image_delta: int,
    phys: int,
) -> tuple[int, int | None]:
    """``(phys`` as an image VA under *image_delta*, what *translate* maps it back to``)``."""
    va = arch.mask_pointer(phys + image_delta)
    return va, translate(va)


def _idt_handler_names(
    arch: ArchDefinition,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> dict[str, int] | None:
    """Runtime VAs of the IDT handler-recipe names the symbol table holds.

    Reads only names the architecture's handler recipe lists -- exception
    entry points in ``.text``, never a completion target -- so the descriptor
    route's name check cannot consult an oracle for the table itself.
    """
    geometry = idt_geometry(arch)
    if symbols is None or geometry is None:
        return None
    wanted = {name for _, names in geometry.handler_recipe for name in names}
    return {name: reshift(symbols[name]) for name in sorted(wanted) if name in symbols}


@dataclass(frozen=True)
class HardwareTablesStep:
    """``idt_table``: the descriptor pointer first, the page carve second (R251).

    Placed after the walker, not beside the one-hop globals where the carve
    alone used to be published: the descriptor route follows
    ``idt_descr.address`` into the CPU entry area (or the 3.10-4.14 fixmap),
    which no arithmetic regime reaches -- only a page-table walk does. It is
    tried first because it reads one data window instead of every page of
    the dump; the full-dump carve is asked for only when it stays silent, so
    a run that needs ``idt_table`` and answers it here never pays the sweep.

    *translator* is the walking one. *seek* False skips the ``idt_descr``
    window scan (`pipeline._seeks_hardware_tables`). The handler names and
    the image-VA round trip are derived inside `run`, per table, where the
    synthesis always derived them, so oracle reads keep their order.
    """

    name: ClassVar[str] = "idt_table"
    dump: MemoryDump
    arch: ArchDefinition
    translator: VirtualTranslator
    image_delta: int
    image_window: tuple[int, int] | None
    window: tuple[int, int] | None
    reader: _VaReader
    symbols: Mapping[str, int] | None
    reshift: Callable[[int], int]
    supply: _HardwareAnchorSupply
    seek: bool

    @classmethod
    def bind(cls, ctx: _Phases) -> HardwareTablesStep:
        """Bind to the walking translator and the shared reads."""
        run, reads = ctx.run, ctx.reads
        return cls(
            run.dump,
            run.arch,
            ctx.walking.translator,
            run.init_task.va_to_pa_delta,
            ctx.image.image_window,
            reads.data_window,
            reads.reader,
            run.symbols,
            run.frame.reshift,
            run.request.hardware,
            run.request.seek_hardware_tables,
        )

    def run(self, out: _Publication) -> None:
        """Publish or refuse every hardware-anchored table, in sorted order."""
        for table_symbol in sorted(HARDWARE_ANCHOR_SYMBOLS):
            adopt_static_global(
                out,
                self.image_window,
                table_symbol,
                self._reconciled(table_symbol),
                withheld=HARDWARE_TABLE_WITHHELD_WARNING,
            )

    def _reconciled(self, table_symbol: str) -> DerivationSource:
        """The descriptor route reconciled with the carve for *table_symbol*."""
        return _recover_hardware_table(
            table_symbol,
            self.arch,
            self.supply,
            self._descr(table_symbol),
            image_delta=self.image_delta,
            va_to_phys=self.translator.translate,
        )

    def _descr(self, table_symbol: str) -> DerivationSource | None:
        """The ``idt_descr`` derivation, or None when the scan is not sought."""
        if not self.seek:
            return None
        return _idt_descr_derivation(
            table_symbol,
            self.arch,
            self.dump,
            window=self.window,
            reader=self.reader,
            in_image=self.translator.in_image_window,
            image_va_for_phys=_image_va_for_phys(self.arch, self.translator, self.image_delta),
            text_names=_idt_handler_names(self.arch, self.symbols, self.reshift),
        )
