"""Phase bundles of the data-symbol synthesis: the walker phase and the shared reads (R251).

Each bundle is built once per synthesis, by the phase that owns it, and handed
explicitly to the steps that need it. Two invariants live here: the walking
translator exists only from `_walker_phase` on, and there is exactly one
`_VaReader` (so one `_PageMemo`) and one text-extent thunk per synthesis.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.recovery.sys_call_table_name_free import NameFreeInputs
from pakunoda.symbol_synthesis.code_reads import (
    _function_reader,
    _kernel_text_predicate,
    _swept_bodies,
)
from pakunoda.symbol_synthesis.readers import _PageMemo, _VaReader
from pakunoda.symbol_synthesis.static_objects import _StaticObjectInputs
from pakunoda.symbol_synthesis.translation import (
    _attach_verified_walker,
    _measure_text_extent,
)
from pakunoda.symbol_synthesis.windows import _data_window

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, KeysView, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.text_extent import TextExtent
    from pakunoda.symbol_synthesis.code_reads import _KernelFunctions
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.init_mm import _PgdAnchors
    from pakunoda.symbol_synthesis.readers import _PhysMemory


@dataclass(frozen=True)
class _TableEvidence:
    """What the symbol table and the ``__ksymtab`` carve supply the synthesis.

    *symbols* are de-shifted (link-frame) addresses; *ksymtab_values* and
    *ksymtab_table_va* are runtime-frame, and only sanity-check the
    page-table ``.text`` extent.
    """

    symbols: Mapping[str, int] | None
    ksymtab_values: Collection[int] | None
    ksymtab_table_va: int | None


@dataclass(frozen=True)
class _WalkerPhase:
    """The walking translator and the one memoised text-extent thunk."""

    translator: VirtualTranslator
    text_extent: Callable[[], TextExtent | None]


def _walker_phase(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    translator: VirtualTranslator,
    anchors: _PgdAnchors,
    vmcoreinfo: VMCoreinfoFacts | None,
    frame: _KaslrFrame,
    evidence: _TableEvidence,
) -> _WalkerPhase:
    """Attach the verified walker to *translator* and bind the text-extent thunk.

    Built once, here, because this is the first moment it can be: its anchor
    is ``swapper_pg_dir``. From here on every step translates through the
    verified walk; the walker only adds reach (`VirtualTranslator.translate`
    falls back to its arithmetic). The text-extent thunk serves the
    CONFIG_KALLSYMS=n recoveries that need a text bound and have no
    ``_etext``: the walk runs at most once, and only when one of them asks. It
    is deliberately *not* fed to `_search_window`, `_data_window` or
    `_kernel_text_predicate`, and never emitted into the ISF.
    """
    walking = _attach_verified_walker(
        dump,
        translator,
        init_task,
        anchors.swapper_pgd_va,
        arch,
        vmcoreinfo=vmcoreinfo,
        fallback_anchors=anchors.hinted_anchors(),
    )
    text_extent = _measure_text_extent(
        walking.walker,
        vmcoreinfo,
        evidence.symbols,
        arch,
        frame.reshift,
        ksymtab_values=evidence.ksymtab_values,
        ksymtab_table_va=evidence.ksymtab_table_va,
    )
    return _WalkerPhase(walking, text_extent)


@dataclass(frozen=True)
class _SharedReads:
    """One reader, one text reader and one data window, shared by every reader-phase step.

    The page memo lives exactly as long as *reader* -- one synthesis -- so the
    data window ``idt_descr``, ``sysctl_root`` and the mount hashes all read
    is translated and fetched once. *static* (R242's inputs) and *name_free*
    (the ``sys_call_table`` fingerprint and end steps) are bound once from it.
    """

    reader: _VaReader
    in_image: Callable[[int], bool]
    read_function: _KernelFunctions | None
    data_window: tuple[int, int] | None
    is_kernel_text: Callable[[int], bool]
    static: _StaticObjectInputs
    name_free: NameFreeInputs


def _shared_reads(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    btf_table: BTFTypeTable,
    mem: _PhysMemory,
    walking: _WalkerPhase,
    evidence: _TableEvidence,
    frame: _KaslrFrame,
    release: str | None,
) -> _SharedReads:
    """Build the shared reads once, in the order the synthesis always has.

    R242's swept bodies are lazy, so a run whose table lacks no R242 name
    never sweeps a function.
    """
    symbols, translator = evidence.symbols, walking.translator
    reader = _VaReader(
        dump, arch, translator.translate, mem.ptr, page_memo=_PageMemo(arch.page_size)
    )
    in_image = translator.in_image_window
    read_function = None if symbols is None else _function_reader(symbols, frame.reshift, reader)
    init_task_va = init_task.phys + init_task.va_to_pa_delta
    data_window = _data_window(symbols, arch, frame.shift, translator.translate, init_task_va)
    is_kernel_text = _kernel_text_predicate(symbols, frame.reshift, in_image, arch)
    static = _StaticObjectInputs(
        btf_table,
        reader,
        _swept_bodies(read_function, symbols, frame.reshift, is_kernel_text, arch),
        is_kernel_text,
        data_window,
        init_task_va,
    )
    return _SharedReads(
        reader,
        in_image,
        read_function,
        data_window,
        is_kernel_text,
        static,
        _name_free_inputs(dump, arch, release, walking, reader),
    )


def _name_free_inputs(
    dump: MemoryDump,
    arch: ArchDefinition,
    release: str | None,
    walking: _WalkerPhase,
    reader: _VaReader,
) -> NameFreeInputs:
    """The name-free ``sys_call_table`` inputs, bound once for its fingerprint and end steps."""
    return NameFreeInputs(
        dump=dump,
        arch=arch,
        release=release,
        text_extent=walking.text_extent,
        read_code=reader.raw,
        va_to_phys=reader.translate,
    )


@dataclass(frozen=True)
class _Gaps:
    """Which names a gap-only step may skip because the table already holds them.

    Each view is computed when asked, at the point the step asks, exactly as
    the inline conditionals did. Note the static-object/``mod_tree`` view is
    driven by *force_timekeeping*, not a flag of its own (kept as is; R251
    flags it as a possible latent gate defect).
    """

    symbols: Mapping[str, int] | None
    force_proc_net: bool
    force_timekeeping: bool

    def static(self) -> KeysView[str] | None:
        """Gap-only, as the timekeeping step: a name the table holds is not sought."""
        return self.timekeeping()

    def proc_net(self) -> KeysView[str] | None:
        """The /proc/net view: every name under ``--force-recovery proc-net``."""
        return None if self.symbols is None or self.force_proc_net else self.symbols.keys()

    def timekeeping(self) -> KeysView[str] | None:
        """The timekeeper view: every name under ``--force-recovery synthesis``."""
        return None if self.symbols is None or self.force_timekeeping else self.symbols.keys()
