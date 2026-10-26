"""The ``tk_core`` / ``timekeeper_data`` family.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.core.constants import TIMEKEEPING_ALTERNATIVE_GROUP, group_is_answered
from pakunoda.recovery.timekeeping import (
    TimekeeperLayout,
    TimekeepingResult,
    Verdict,
    recover_timekeeper,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.frames import TranslationFacts
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.code_reads import (
    _executable_predicate,
    _function_reader,
    _KernelFunctions,
)
from pakunoda.symbol_synthesis.post_merge import _post_merge_reader
from pakunoda.symbol_synthesis.symbol_sets import TIMEKEEPING_SYMBOLS
from pakunoda.symbol_synthesis.windows import _data_window

#: Filed for both timekeeping names when no symbol table names the getters.
TIMEKEEPING_NO_SYMBOLS_WARNING = (
    "'{symbol}' was not recovered: no symbol table names the timekeeping getters "
    "(ktime_get_real_seconds, getboottime64, ...) whose code locates it"
)


#: Filed for both timekeeping names when BTF cannot describe the container.
TIMEKEEPING_NO_LAYOUT_WARNING = (
    "'{symbol}' was not recovered: BTF gives no timekeeper layout ({reason})"
)


#: Filed when one route plus the identities answered, which is not a recovery.
#:
#: The timekeeping counterpart of `CORROBORATION_SINGLE_SOURCE_WARNING`, with
#: its own wording because its rule differs: publication needs two getters
#: *and* the ``offsets[]`` relocation to name one base, and every exact
#: identity to hold there (`recovery.timekeeping`). A base that passed the
#: identities is real evidence, so the name is withheld, not merely absent.
TIMEKEEPING_WITHHELD_WARNING = (
    "'{symbol}' was withheld, not merely absent: {reason}. Publication needs "
    "two getters and offsets[] to name one base and every identity to hold "
    "there; one route is not a recovery."
)


#: Filed when the routes disagree, an identity fails, or nothing answered.
TIMEKEEPING_REFUSED_WARNING = "'{symbol}' was not recovered: {reason}"


def timekeeping_group_missing(present: Collection[str] | None) -> bool:
    """Whether the timekeeper recovery should run: neither group name is present.

    None (no table, or a forced run) counts as missing. ``tk_core`` and
    ``timekeeper_data`` are alternatives -- a 6.17+ table never holds
    ``tk_core`` -- so either one closes the gate.
    """
    return present is None or not group_is_answered(TIMEKEEPING_ALTERNATIVE_GROUP, present)


@dataclass(frozen=True)
class _TimekeepingReads:
    """`recovery.timekeeping.TimekeepingMemory` over one synthesis reader.

    The data window is read only when the ``offsets[]`` needle fallback asks
    for it, so a run whose getters name ``offsets[]`` never touches it.
    """

    reader: _VaReader
    is_executable: Callable[[int], bool]
    window: tuple[int, int] | None

    def read_bytes(self, va: int, size: int, /) -> bytes | None:
        """Exactly *size* bytes at the runtime VA *va*, or None."""
        return self.reader.exact(va, size)

    def read_ptr(self, va: int, /) -> int | None:
        """The pointer at the runtime VA *va*."""
        return self.reader.ptr(va)

    def is_executable_va(self, va: int, /) -> bool:
        """Whether *va* can be kernel or module text."""
        return self.is_executable(va)

    def data_window(self) -> tuple[int, bytes] | None:
        """``(start VA, bytes)`` of the synthesis data window, or None."""
        if self.window is None:
            return None
        start, end = self.window
        data = self.reader.raw(start, end - start)
        return None if data is None else (start, data)


def _resolve_timekeeping(
    btf_table: BTFTypeTable,
    memory: _TimekeepingReads,
    read_function: _KernelFunctions | None,
) -> tuple[dict[str, int], dict[str, str]]:
    """``(runtime VAs, refusals)`` for the timekeeper group: one name at most.

    Shared by the synthesis step and `recover_timekeeping_symbols`, so both
    decide by the same three routes and file the same refusals.
    """
    if read_function is None:
        return {}, _refuse_timekeeping_group(TIMEKEEPING_NO_SYMBOLS_WARNING)
    arch = memory.reader.arch
    layout = TimekeeperLayout.from_btf(btf_table, pointer_size=arch.pointer_size)
    if isinstance(layout, str):
        return {}, _refuse_timekeeping_group(TIMEKEEPING_NO_LAYOUT_WARNING, reason=layout)
    outcome = recover_timekeeper(
        layout, memory, arch, read_function=read_function, decode=read_function.decode
    )
    return _timekeeping_outcome(outcome)


def _refuse_timekeeping_group(template: str, **fields: str) -> dict[str, str]:
    """*template* filed for every name of the timekeeper group, as its ``{symbol}``."""
    return {name: template.format(symbol=name, **fields) for name in sorted(TIMEKEEPING_SYMBOLS)}


def _timekeeping_outcome(outcome: TimekeepingResult) -> tuple[dict[str, int], dict[str, str]]:
    """The decision as ``(found, refused)``; the routes' notes go to the debug log."""
    for note in outcome.notes:
        logger.debug("timekeeping: %s", note)
    if outcome.verdict is Verdict.PUBLISHED and outcome.address is not None:
        logger.info("timekeeping: %s", outcome.reason)
        return {outcome.symbol: outcome.address}, {}
    template = (
        TIMEKEEPING_WITHHELD_WARNING
        if outcome.verdict is Verdict.WITHHELD
        else TIMEKEEPING_REFUSED_WARNING
    )
    return {}, {outcome.symbol: template.format(symbol=outcome.symbol, reason=outcome.reason)}


def _recover_timekeeping_step(
    btf_table: BTFTypeTable,
    memory: _TimekeepingReads,
    read_function: _KernelFunctions | None,
    out: _Publication,
    *,
    present: Collection[str] | None,
) -> None:
    """Recover ``tk_core``/``timekeeper_data`` when the table has neither (or forced)."""
    if not timekeeping_group_missing(present):
        return
    out.adopt(*_resolve_timekeeping(btf_table, memory, read_function))


@dataclass(frozen=True)
class TimekeepingRecovery:
    """The timekeeping tier's answer: de-shifted symbols and refusals."""

    symbols: dict[str, int]
    refusals: dict[str, str]


def recover_timekeeping_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    *,
    swapper_pg_dir: int | None = None,
    facts: TranslationFacts | None = None,
) -> TimekeepingRecovery:
    """The timekeeper recovery outside the synthesis, for an already-merged table.

    Translates as `recover_proc_net_symbols` does and decides exactly as the
    synthesis step does (`_resolve_timekeeping`). The caller gates on
    `timekeeping_group_missing`; *swapper_pg_dir* (link frame) anchors the
    walker that reaches a module-resident clocksource.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, swapper_pg_dir
    )
    window = _data_window(
        symbols, arch, kaslr_shift, translator.translate, init_task.phys + init_task.va_to_pa_delta
    )
    memory = _TimekeepingReads(reader, _executable_predicate(translator), window)
    found, refusals = _resolve_timekeeping(
        btf_table, memory, _function_reader(symbols, frame.reshift, reader)
    )
    return TimekeepingRecovery(arch.deshift_symbols(found, kaslr_shift), refusals)


@dataclass(frozen=True)
class TimekeepingStep:
    """``tk_core`` / ``timekeeper_data``: getters, offsets[] and exact identities (R251).

    Only when the table holds neither name, or the synthesis is forced
    (*present* is `_Gaps.timekeeping`). *translator* is the walking one.
    """

    name: ClassVar[str] = "timekeeping"
    btf_table: BTFTypeTable
    reads: _SharedReads
    translator: VirtualTranslator
    present: Collection[str] | None

    @classmethod
    def bind(cls, ctx: _LateInputs) -> TimekeepingStep:
        """Bind to the walking translator and the timekeeper gap view."""
        phases, run = ctx.phases, ctx.run
        return cls(
            run.btf_table,
            phases.reads,
            phases.walking.translator,
            run.request.gaps.timekeeping(),
        )

    def run(self, out: _Publication) -> None:
        """Recover the timekeeper group through the shared reader."""
        reads = self.reads
        _recover_timekeeping_step(
            self.btf_table,
            _TimekeepingReads(
                reads.reader, _executable_predicate(self.translator), reads.data_window
            ),
            reads.read_function,
            out,
            present=self.present,
        )
