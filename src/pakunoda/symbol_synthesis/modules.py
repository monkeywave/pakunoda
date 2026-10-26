"""The ``modules`` list head: the scan, the xref and body routes, and their reconciliation.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.core.symbol_invariants import symbol_span
from pakunoda.init_task import btf_member_offset
from pakunoda.recovery.code_anchored import (
    LabelledBody,
    ModulesHeadChecks,
    named_modules_functions_absent,
    recover_modules_by_xref,
    recover_symbol_get_bodies,
)
from pakunoda.recovery.kobject import recover_module_kset
from pakunoda.recovery.proc_modules import ProcModulesReads, recover_proc_modules_bodies

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.text_extent import TextExtent
    from pakunoda.symbol_synthesis.code_reads import _KernelFunctions
    from pakunoda.symbol_synthesis.context import _LateInputs, _Phases
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _PhysMemory
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.sources import DerivationSource


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.code_reads import _kernel_text_predicate
from pakunoda.symbol_synthesis.module_ring import (
    _list_prev_off,
    _ModuleRingProbe,
    _scan_for_modules_list,
)
from pakunoda.symbol_synthesis.readers import (
    _page_memo_in_image_by_walk,
    _page_memo_translator,
    _VaReader,
)

#: Appended to *warning_sink* when the ``modules`` scan ran with a verified
#: page-table walk and still proved nothing.
#:
#: The distinction the wording has to carry is that the symbol was refused, not
#: missed: `_walk_module_ring` accepts a candidate only when the whole ring reads
#: as ``struct module``. Emitting the nearest unproven one anyway is what made
#: Volatility walk the ``ftrace_events`` chain and report 1293 trace events as
#: loaded modules.
#:
#: The earlier text blamed the kernel-image mapping's inability to reach vmalloc,
#: which was the universal cause until the page-table walker landed and is now
#: the *other* warning below. Keeping one message for both would leave a dump
#: whose page tables were unreadable indistinguishable from one that simply has
#: no module list where the scan looked.
MODULES_WITHHELD_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan near init_task "
    "found no list_head whose whole ring reads as loaded modules, even though "
    "the page-table walk could reach the vmalloc allocations they live in. Vol3 "
    "lsmod/check_modules will report no modules rather than walk an unproven "
    "list and print confident nonsense."
)


#: Appended when the scan proved nothing *and* had no page-table walk to do it
#: with. Strictly weaker than the message above: the scan still ran and still
#: rejected what it saw, but a `struct module` in vmalloc has no fixed offset
#: from physical memory, so any candidate whose ring lives there could not be
#: read at all rather than read and refused. Saying which of the two happened is
#: the difference between "this kernel has no module list where we looked" and
#: "we could not look".
MODULES_UNREACHABLE_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan near init_task "
    "found no list_head whose whole ring reads as loaded modules, and no "
    "verified page-table walk was available for this dump -- either "
    "swapper_pg_dir is unknown, or the kernel uses a paging layout this tool "
    "declines to guess at (a 16K/64K granule or a 39-bit VA on AArch64). Any "
    "'struct module' in vmalloc was therefore unreadable rather than rejected. "
    "Vol3 lsmod/check_modules will report no modules."
)


#: Refusal when the ``.data`` scan and the code xref (`recover_modules_by_xref`)
#: each prove a different ``modules`` head. The kernel has one; two proofs that
#: disagree mean one route admitted an impostor, and nothing here says which.
MODULES_ROUTES_DISAGREE_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan proved a ring "
    "at {:#x} but the code that takes &modules confirms {:#x}. Vol3 "
    "lsmod/check_modules will report no modules rather than pick one."
)


#: The xref note an ambiguous scan carries when the code that takes
#: ``&modules`` confirms a head that is *not* one of the scan's rival heads.
#: Such a head is not adopted: the scan's ambiguity says its frame admits
#: impostors, and a head from outside the set it validated resolves nothing.
MODULES_XREF_OUTSIDE_RIVALS_NOTE = (
    "confirms {:#x}, which is not one of the rival heads the .data scan "
    "validated, so it does not resolve the ambiguity"
)


#: Prefix of the note recording why the /proc/modules chain yielded no or
#: partial bodies, appended to the code-xref part of a ``modules`` refusal.
MODULES_PROC_CHAIN_NOTE = "/proc/modules chain: {}"


#: Prefix of the note recording why the ``__symbol_get`` -> callee chain
#: yielded no or partial bodies, in the style of `MODULES_PROC_CHAIN_NOTE`.
MODULES_SYMBOL_GET_CHAIN_NOTE = "__symbol_get chain: {}"


#: Recorded when the ``modules`` scan could not be attempted at all.
#:
#: The ring is proved by following ``next`` into a ``struct module`` and
#: reading its ``name``, so without both BTF offsets there is no test to apply
#: and the scan is skipped rather than failed. Distinct from the two refusals
#: above, which mean candidates were examined and rejected.
MODULES_NO_BTF_WARNING = (
    "'modules' was not attempted: BTF does not describe 'struct module.list' "
    "and 'struct module.name', which is what the .data scan uses to prove a "
    "candidate list_head really is the module list. Vol3 lsmod/check_modules "
    "will report no modules."
)


def _recover_modules(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    walking_translator: VirtualTranslator,
    *,
    mod_list_off: int,
    mod_name_off: int,
    va_pa_delta: int,
    data_window: tuple[int, int] | None = None,
    read_function: _KernelFunctions | None = None,
    list_prev_off: int | None = None,
    extra_bodies: _ExtraModulesBodies | None = None,
    mod_state_off: int | None = None,
    in_image: Callable[[int], bool] | None = None,
) -> tuple[int | None, str]:
    """Return the ``modules`` sentinel VA, or None and the reason it was refused.

    Two routes, reconciled. The scan reads ±4 MiB around init_task plus
    *data_window* (runtime VAs, end exclusive). With *read_function* the code
    that takes ``&modules`` nominates too (`recover_modules_by_xref`), which is
    the only route that can prove an *empty* list -- no modules loaded, so
    ``next == prev == self`` -- and the two must agree when both answer.

    The walker is built by the caller rather than here, because ``module_kset``
    needs the same one: its anchor is ``swapper_pg_dir``, which the
    pointer-following above is what recovers, so there is exactly one moment at
    which a verified walk becomes possible and both recoveries want it.
    Attaching it gives ``translate`` the one regime it has never been able to
    answer, so the ring walk reads real ``struct module`` objects instead of
    failing every candidate.

    It is attached, never required: a walker adds reach and must not remove any.
    A ring the image or linear regimes could already prove stays provable when
    no walk is available -- which is also why the two refusals differ. "Nothing
    could be read" and "everything was read and rejected" are different findings
    about a dump, and the caller reports whichever actually happened.

    The scan's own refusal outranks that pair. A scan that proved two rings did
    not fail for want of reach or for want of a provable candidate, so naming
    either of those causes would misreport what the dump actually showed.

    An ambiguous scan is not the end of it when the code xref can be asked.
    The xref is independent evidence, so when its one confirmed head is one
    of the scan's rival heads, that head is published
    (`_settle_ambiguous_modules_scan`). A head outside the rival set -- an
    empty list the scan skips, or a ring the scan never reached -- is not
    adopted: before this the ambiguity refused unconditionally, and no route
    published past it, so the refusal stands, now carrying the xref's note.
    """
    # One page memo for both probes: the xref's ring walks revisit the pages
    # the scan's already translated. Image residency rejects a ring member; the
    # caller may pass a stricter test (`VirtualTranslator.in_image_by_walk`).
    probe = _ModuleRingProbe(
        dump,
        arch,
        _page_memo_translator(walking_translator.translate, arch.page_size),
        mod_list_off=mod_list_off,
        mod_name_off=mod_name_off,
        in_image=in_image if in_image is not None else walking_translator.in_image_window,
        prev_off=_list_prev_off(arch, list_prev_off),
        state_off=mod_state_off,
    )
    scan = _scan_modules_with(
        probe,
        init_task.phys,
        walking_translator,
        va_pa_delta,
        data_window,
    )
    refusal = scan.causes[0] if scan.causes else _modules_scan_refusal(walking_translator)
    if read_function is None:
        return scan.head, refusal
    return _resolve_with_xref(probe, read_function, scan, refusal, extra_bodies)


@dataclass(frozen=True)
class _ModulesScan:
    """What `_scan_for_modules_list` reported for `_recover_modules`."""

    #: The sentinel VA, or None.
    head: int | None
    #: The scan's own reason for returning None, so an ambiguous result can
    #: name itself instead of being folded into the two generic causes.
    causes: list[str]
    #: Every head that validated in the answering stage (the rivals, if any).
    heads: list[int]


def _scan_modules_with(
    probe: _ModuleRingProbe,
    init_task_phys: int,
    walking_translator: VirtualTranslator,
    va_pa_delta: int,
    data_window: tuple[int, int] | None,
) -> _ModulesScan:
    """Run the ``.data`` scan for ``modules`` with *probe*'s layout and reach."""
    causes: list[str] = []
    heads: list[int] = []
    head = _scan_for_modules_list(
        probe.dump,
        probe.arch,
        init_task_phys,
        probe.mod_list_off,
        probe.mod_name_off,
        va_to_phys=probe.va_to_phys,
        va_pa_delta=va_pa_delta,
        in_image=probe.in_image,
        refusal_sink=causes,
        extra_ranges=_image_phys_ranges(data_window, va_pa_delta),
        list_prev_off=probe.prev_off,
        has_regime=lambda va: walking_translator.regime(va) is not None,
        validated_sink=heads,
        mod_state_off=probe.state_off,
    )
    return _ModulesScan(head, causes, heads)


def _resolve_with_xref(
    probe: _ModuleRingProbe,
    read_function: _KernelFunctions,
    scan: _ModulesScan,
    refusal: str,
    extra_bodies: _ExtraModulesBodies | None,
) -> tuple[int | None, str]:
    """Weigh the ``&modules`` code xref against *scan*: settle a tie, or reconcile."""
    xref_va, xref_note = _modules_by_xref(
        probe,
        read_function,
        scan_heads=frozenset(scan.heads),
        extra_bodies=extra_bodies,
    )
    if scan.causes:
        return _settle_ambiguous_modules_scan(scan.heads, xref_va, refusal, xref_note)
    return _reconcile_modules_routes(scan.head, xref_va, refusal, xref_note)


def _modules_scan_refusal(walking_translator: VirtualTranslator) -> str:
    """Why a scan that validated nothing found nothing: no reach, or no proof."""
    # Asked of the translator rather than tracked beside it: hoisting the walker
    # to the caller gave `_recover_modules` two ways to answer "was a walk
    # available", and the refusal text turns on exactly that fact.
    if walking_translator.walker is None:
        return MODULES_UNREACHABLE_WARNING
    return MODULES_WITHHELD_WARNING


def _modules_by_xref(
    probe: _ModuleRingProbe,
    read_function: _KernelFunctions,
    *,
    scan_heads: frozenset[int],
    extra_bodies: _ExtraModulesBodies | None = None,
) -> tuple[int | None, str]:
    """`recover_modules_by_xref` judged by *probe*, reusing the scan's verdicts.

    *extra_bodies* are nominators reached by address; when they were sought
    and their chain fell short, its note is appended to a refusal.
    """

    def ring_accepts(head_va: int) -> bool:
        # The scan already walked and accepted every one of its own heads' rings.
        return head_va in scan_heads or probe.accepts_head(head_va)

    extras = extra_bodies or _ExtraModulesBodies()
    found, note = recover_modules_by_xref(
        read_function=read_function,
        decode=read_function.decode,
        checks=ModulesHeadChecks(
            read_ptr_at_va=probe.read_ptr_at_va,
            in_image=probe.in_image,
            ring_accepts=ring_accepts,
            pointer_size=probe.arch.pointer_size,
            prev_offset=probe.prev_off,
        ),
        extra_bodies=extras.bodies,
    )
    if found is None and extras.note:
        note = f"{note}; {extras.note}"
    return found, note


@dataclass(frozen=True)
class _ExtraModulesBodies:
    """Nominating bodies reached by address, and why the chain fell short (if it did)."""

    bodies: tuple[LabelledBody, ...] = ()
    note: str = ""


def _proc_modules_bodies(
    init_net: DerivationSource,
    btf_table: BTFTypeTable,
    reader: _VaReader,
    read_function: _KernelFunctions,
    in_image: Callable[[int], bool],
    kernel_text: Callable[[], Callable[[int], bool]],
    text_extent: Callable[[], TextExtent | None] = lambda: None,
) -> _ExtraModulesBodies:
    """The /proc/modules iterator bodies; called only past `_gated_extra_bodies`' gate.

    Only here, so a gated-out table builds neither, *kernel_text* yields the
    coarse text predicate, and a measured page-table *text_extent* narrows
    it: a ``modules_op`` callback must lie in the mapped text itself as well
    as in the architecture-wide fallback.
    """
    if init_net.va is None:
        return _ExtraModulesBodies(
            note=MODULES_PROC_CHAIN_NOTE.format(f"no init_net ({init_net.silence})")
        )
    reads = ProcModulesReads(
        ptr=reader.ptr,
        raw=reader.raw,
        in_image=in_image,
        is_kernel_text=_within_text_extent(text_extent(), kernel_text()),
        code_at=read_function.at,
        decode=read_function.decode,
    )
    bodies, why = recover_proc_modules_bodies(
        init_net.va,
        btf_table=btf_table,
        reads=reads,
        arg_registers=reader.arch.arg_registers,
    )
    return _chain_result("/proc/modules", MODULES_PROC_CHAIN_NOTE, bodies, why)


def _symbol_get_bodies(read_function: _KernelFunctions) -> _ExtraModulesBodies:
    """The ``__symbol_get``/``__symbol_put`` callee bodies; called only past the gate."""
    bodies, why = recover_symbol_get_bodies(
        read_function=read_function,
        read_at=read_function.at,
        decode=read_function.decode,
    )
    return _chain_result("__symbol_get", MODULES_SYMBOL_GET_CHAIN_NOTE, bodies, why)


def _chain_result(
    label: str,
    note_fmt: str,
    bodies: tuple[LabelledBody, ...],
    why: str,
) -> _ExtraModulesBodies:
    """*bodies*, with *why* (if any) formatted into *note_fmt*; logged under *label*."""
    logger.debug("modules: %s chain gave %d bodies (%s)", label, len(bodies), why or "ok")
    return _ExtraModulesBodies(bodies, note_fmt.format(why) if why else "")


def _gated_extra_bodies(
    read_function: _KernelFunctions | None,
    *chains: Callable[[_KernelFunctions], _ExtraModulesBodies],
) -> _ExtraModulesBodies:
    """Every chain's bodies merged, sought only when no named modules function reads.

    The gate keeps every table that names even one `MODULES_FUNCTIONS` entry
    (CONFIG_KALLSYMS_ALL=n, or a full table) on exactly its old evidence, and
    a gated-out table runs none of *chains*.
    """
    if read_function is None or not named_modules_functions_absent(read_function):
        return _ExtraModulesBodies()
    return _merged_extra_bodies(*(chain(read_function) for chain in chains))


def _merged_extra_bodies(*parts: _ExtraModulesBodies) -> _ExtraModulesBodies:
    """Every part's bodies in order, and their non-empty notes joined."""
    bodies = tuple(body for part in parts for body in part.bodies)
    return _ExtraModulesBodies(bodies, "; ".join(part.note for part in parts if part.note))


def _within_text_extent(
    extent: TextExtent | None,
    fallback: Callable[[int], bool],
) -> Callable[[int], bool]:
    """*fallback*, narrowed to ``[extent.start, extent.end)`` when *extent* was measured.

    Narrowed, never replaced: the measured extent can only remove VAs the
    fallback accepts, so a mis-measured extent cannot admit what the coarse
    window already refuses.
    """
    if extent is None:
        return fallback
    return lambda va: extent.start <= va < extent.end and fallback(va)


def _settle_ambiguous_modules_scan(
    scan_heads: Sequence[int],
    xref_va: int | None,
    ambiguity: str,
    xref_note: str,
) -> tuple[int | None, str]:
    """The xref's head when it is one of the scan's rivals, else the refusal.

    `recover_modules_by_xref` confirms at most one head, so membership is an
    intersection of exactly one. Anything else keeps the scan's ambiguity.
    """
    if xref_va is not None and xref_va in scan_heads:
        logger.info(
            "modules: the code xref confirms %#x, one of %d rival heads the .data scan validated",
            xref_va,
            len(scan_heads),
        )
        return xref_va, ""
    if xref_va is not None:
        xref_note = MODULES_XREF_OUTSIDE_RIVALS_NOTE.format(xref_va)
    return None, f"{ambiguity} Code xref: {xref_note}."


def _image_phys_ranges(
    window: tuple[int, int] | None,
    va_pa_delta: int,
) -> tuple[tuple[int, int], ...]:
    """*window* (kernel-image runtime VAs) as one physical range, or none."""
    if window is None:
        return ()
    return ((window[0] - va_pa_delta, window[1] - va_pa_delta),)


def _reconcile_modules_routes(
    scan_va: int | None,
    xref_va: int | None,
    scan_refusal: str,
    xref_note: str,
) -> tuple[int | None, str]:
    """One answer from the scan and the code xref: agreement, either alone, or refusal."""
    if scan_va is not None and xref_va is not None and scan_va != xref_va:
        return None, MODULES_ROUTES_DISAGREE_WARNING.format(scan_va, xref_va)
    found = scan_va if scan_va is not None else xref_va
    if found is not None:
        return found, ""
    return None, f"{scan_refusal} Code xref: {xref_note}."


@dataclass(frozen=True)
class ModulesStep:
    """The ``modules`` list head, as an anchor step (R251).

    `run` returns the runtime head, or why there is none: ``mod_tree`` seeds
    its latch-tree route from it and the /proc/net step reads loaded modules
    from it when an object it walks to is module-resident. `_recover_modules`
    is called by its global name here, so a patch of it still takes effect.
    *translator* is the walking one.
    """

    name: ClassVar[str] = "modules"
    dump: MemoryDump
    arch: ArchDefinition
    init_task: InitTaskResult
    btf_table: BTFTypeTable
    translator: VirtualTranslator
    reads: _SharedReads
    init_net: DerivationSource
    symbols: Mapping[str, int] | None
    reshift: Callable[[int], int]
    text_extent: Callable[[], TextExtent | None]

    @classmethod
    def bind(cls, ctx: _Phases) -> ModulesStep:
        """Bind to the walking translator, seeded by the recovered ``init_net``."""
        run = ctx.run
        return cls(
            run.dump,
            run.arch,
            run.init_task,
            run.btf_table,
            ctx.walking.translator,
            ctx.reads,
            ctx.anchors.init_net,
            run.symbols,
            run.frame.reshift,
            ctx.walking.text_extent,
        )

    def run(self, out: _Publication) -> int | str:
        """Publish or refuse ``modules``; return its runtime VA or the refusal."""
        mod_list_off = btf_member_offset(self.btf_table, "module", "list")
        mod_name_off = btf_member_offset(self.btf_table, "module", "name")
        if mod_list_off is None or mod_name_off is None:
            out.reporter.refuse("modules", MODULES_NO_BTF_WARNING)
            return MODULES_NO_BTF_WARNING
        modules_va, refusal = self._recover(mod_list_off, mod_name_off)
        if modules_va is None:
            # One warning for the decision, not one per rejected candidate: the
            # scan rejects every candidate in the window for the same single
            # reason.
            out.reporter.refuse("modules", refusal)
            return refusal
        out.synthesized["modules"] = out.de_shift(modules_va)
        logger.debug(
            "modules list_head=%#x (runtime VA %#x)",
            out.synthesized["modules"],
            modules_va,
        )
        return modules_va

    def _recover(self, mod_list_off: int, mod_name_off: int) -> tuple[int | None, str]:
        """The scan and its routes, with the bodies gate evaluated first, as always."""
        extra_bodies = self._extra_bodies()
        return _recover_modules(
            self.dump,
            self.arch,
            self.init_task,
            self.translator,
            mod_list_off=mod_list_off,
            mod_name_off=mod_name_off,
            va_pa_delta=self.init_task.va_to_pa_delta,
            data_window=self.reads.data_window,
            read_function=self.reads.read_function,
            list_prev_off=btf_member_offset(self.btf_table, "list_head", "prev"),
            extra_bodies=extra_bodies,
            mod_state_off=btf_member_offset(self.btf_table, "module", "state"),
            in_image=_page_memo_in_image_by_walk(self.translator, self.arch.page_size),
        )

    def _extra_bodies(self) -> _ExtraModulesBodies:
        """Bodies reached by address, asked for only when no named function reads.

        /proc/modules -> modules_op.start/.next, and __symbol_get ->
        find_symbol. The kernel-text predicate stays lazy: it is built only
        once the gate has let the /proc/modules chain run.
        """
        return _gated_extra_bodies(
            self.reads.read_function,
            lambda functions: _proc_modules_bodies(
                self.init_net,
                self.btf_table,
                self.reads.reader,
                functions,
                self.reads.in_image,
                lambda: _kernel_text_predicate(
                    self.symbols, self.reshift, self.reads.in_image, self.arch
                ),
                self.text_extent,
            ),
            _symbol_get_bodies,
        )


@dataclass(frozen=True)
class ModuleKsetStep:
    """``module_kset``: the .bss slot holding the kset named "module" (R251).

    Vol3 check_modules does not degrade without this symbol, it raises
    TypeError and prints a header and nothing else -- so the cell reads as an
    empty healthy result when it is actually a crash. The slot is found by
    scanning above init_task rather than by following a chain, because nothing
    in the profile points at a .bss global; what identifies it among the many
    slots holding the same kset address is that it is not itself a member of
    any kobject on that kset's ring. `recover_module_kset` is called by its
    global name here, so a patch of it still takes effect.
    """

    name: ClassVar[str] = "module_kset"
    dump: MemoryDump
    arch: ArchDefinition
    init_task: InitTaskResult
    btf_table: BTFTypeTable
    mem: _PhysMemory
    translator: VirtualTranslator
    symbols: Mapping[str, int] | None

    @classmethod
    def bind(cls, ctx: _LateInputs) -> ModuleKsetStep:
        """Bind to the physical reads and the walking translator."""
        phases, run = ctx.phases, ctx.run
        return cls(
            run.dump,
            run.arch,
            run.init_task,
            run.btf_table,
            phases.mem,
            phases.walking.translator,
            run.symbols,
        )

    def run(self, out: _Publication) -> None:
        """Publish or refuse ``module_kset``."""
        kset_slot_va, refusal = self._recover()
        if kset_slot_va is None:
            out.reporter.refuse("module_kset", refusal)
            return
        out.synthesized["module_kset"] = out.de_shift(kset_slot_va)
        logger.debug(
            "module_kset=%#x (runtime VA %#x)",
            out.synthesized["module_kset"],
            kset_slot_va,
        )

    def _recover(self) -> tuple[int | None, str]:
        """The scan, bounded by the measured .bss span when the table allows it."""
        max_span = self._max_span()
        translator = self.translator
        return recover_module_kset(
            self.dump,
            self.arch,
            self.init_task.phys,
            image_delta=self.init_task.va_to_pa_delta,
            btf_table=self.btf_table,
            read_ptr=self.mem.ptr,
            va_to_phys=translator.translate,
            in_image=translator.in_image_window,
            walk=None if translator.walker is None else translator.walker.walk,
            max_span=max_span,
        )

    def _max_span(self) -> int | None:
        """``__bss_stop - init_task``, or None for the corpus-fitted default.

        The scan window is bounded by _SCAN_SPAN unless kallsyms also carries
        __bss_stop, in which case __bss_stop - init_task is a tighter,
        dump-specific bound: module_kset always lies inside
        [__bss_start, __bss_stop). Because the kernel image is mapped linearly,
        that distance equals the physical distance above init_task.phys, which
        is the frame recover_module_kset needs -- see `symbol_span` for why the
        subtraction is sound in the first place. That is also why the two
        operands are read from the same `symbols` dict rather than mixed with
        init_task.phys or a runtime VA.
        """
        if self.symbols is None:
            return None
        return symbol_span(self.symbols, "init_task", "__bss_stop")
