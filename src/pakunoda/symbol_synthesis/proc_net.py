"""The ``/proc/net`` ``*_seq_afinfo`` / ``*_seq_ops`` family.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    ProcNetInputs,
    ProcNetOutcome,
    capture_specific_warning,
    missing_names,
    resolve_proc_net,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.sources import DerivationSource


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.code_reads import (
    _function_reader,
    _kernel_text_predicate,
    _KernelFunctions,
    _text_symbol_starts,
)
from pakunoda.symbol_synthesis.post_merge import _post_merge_reader
from pakunoda.symbol_synthesis.symbol_sets import PROC_NET_OPTIONAL

#: Recorded for each `*_seq_afinfo` when init_net, its walk's anchor, is unknown.
SEQ_AFINFO_NO_ANCHOR_WARNING = (
    "was not attempted: the /proc/net walk starts at init_net, which could not be recovered."
)


#: Recorded for every module-resident object when the post-merge tier has no
#: ``modules`` head in the table to read loaded modules from.
PROC_NET_NO_MODULES_REFUSAL = "the symbol table holds no 'modules' list head"


def _proc_net_wanted(present: Collection[str] | None) -> frozenset[str]:
    """The /proc/net names a caller lacks -- the one predicate the route runs behind.

    The afinfo family is resolved whole when any afinfo name is returned here;
    the seq_ops family and every module-resident object only for the names
    returned. A family with nothing returned is not resolved at all.
    """
    return missing_names((*SEQ_AFINFO_SYMBOLS, *SEQ_OPS_SYMBOLS), present)


def _recover_proc_net_step(
    init_net: DerivationSource,
    inputs: ProcNetInputs,
    out: _Publication,
    *,
    present: Collection[str] | None,
    modules_head: int | str,
) -> Mapping[str, Mapping[str, str]]:
    """One /proc/net walk published through *out*; returns capture-specific provenance."""
    wanted = _proc_net_wanted(present)
    if init_net.va is None:
        names = (*SEQ_AFINFO_SYMBOLS, *sorted(wanted & PROC_NET_OPTIONAL))
        out.adopt(
            {},
            {name: f"'{name}' {SEQ_AFINFO_NO_ANCHOR_WARNING} {init_net.silence}" for name in names},
        )
        return {}
    outcome = resolve_proc_net(init_net.va, inputs, wanted=wanted, modules_head=modules_head)
    _adopt_proc_net(outcome, out)
    return outcome.module.provenance


def _adopt_proc_net(outcome: ProcNetOutcome, out: _Publication) -> None:
    """Publish every family of *outcome*; the module route's decisions last."""
    out.adopt(*outcome.afinfo)
    out.adopt(*outcome.seq_ops)
    out.adopt(outcome.module.publish, outcome.module.refused)


def report_capture_specific(
    provenance: Mapping[str, Mapping[str, str]],
    warning_sink: list[str] | None,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Record published module addresses and warn once that they are capture-specific."""
    warning = capture_specific_warning(provenance)
    if warning is None:
        return
    logger.warning(warning)
    if warning_sink is not None:
        warning_sink.append(warning)
    if metadata_sink is not None:
        record = metadata_sink.setdefault(CAPTURE_SPECIFIC_PROVENANCE_KEY, {})
        record.update({name: dict(entry) for name, entry in provenance.items()})


def _proc_net_inputs(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
    read_function: _KernelFunctions | None,
    ksymtab_values: Collection[int] | None = None,
) -> ProcNetInputs:
    """Bind one reader, the text window and the table's names for the /proc/net route.

    *ksymtab_values* (runtime frame) are the carved ``__ksymtab``'s exports;
    they decide whether the table's text names may serve as a symbol-start
    test at all (`_text_symbol_starts`).
    """
    is_text = _kernel_text_predicate(symbols, frame.reshift, in_image, reader.arch)
    starts = _text_symbol_starts(symbols, frame, is_text, ksymtab_values)
    return ProcNetInputs(
        btf_table=btf_table,
        arch=reader.arch,
        reads=reader,
        in_image=in_image,
        is_kernel_text=is_text,
        text_symbol_starts=starts,
        vmlinux_names=frozenset() if symbols is None else symbols.keys(),
        read_function=read_function,
    )


@dataclass(frozen=True)
class ProcNetAnchors:
    """Link-frame addresses the post-merge /proc/net tier starts from."""

    init_net: int
    modules: int | None = None
    swapper_pg_dir: int | None = None


@dataclass(frozen=True)
class ProcNetRecovery:
    """The tier's answer: de-shifted symbols, refusals and capture-specific provenance."""

    symbols: dict[str, int]
    refusals: dict[str, str]
    capture_specific: Mapping[str, Mapping[str, str]]


def recover_proc_net_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    anchors: ProcNetAnchors,
    *,
    wanted: Collection[str],
    facts: TranslationFacts | None = None,
) -> ProcNetRecovery:
    """The /proc/net route outside the synthesis, for a table that is already merged.

    Translates exactly as `synthesize_data_symbols` does (`_dump_translator`
    plus a page-table walker verified against *init_task*, anchored at
    ``swapper_pg_dir``) and publishes only `*_seq_ops` in *wanted* and the
    module-resident objects in *wanted* -- never an afinfo, which no >= 4.18
    kernel's Volatility reads.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, anchors.swapper_pg_dir
    )
    inputs = _proc_net_inputs(
        btf_table,
        reader,
        translator.in_image_window,
        symbols,
        frame,
        _function_reader(symbols, frame.reshift, reader),
    )
    modules_head = (
        PROC_NET_NO_MODULES_REFUSAL if anchors.modules is None else frame.reshift(anchors.modules)
    )
    outcome = resolve_proc_net(
        frame.reshift(anchors.init_net), inputs, wanted=wanted, modules_head=modules_head
    )
    found = {**outcome.seq_ops[0], **outcome.module.publish}
    return ProcNetRecovery(
        symbols=arch.deshift_symbols(found, kaslr_shift),
        refusals={**outcome.seq_ops[1], **outcome.module.refused},
        capture_specific=outcome.module.provenance,
    )


@dataclass(frozen=True)
class ProcNetStep:
    """``*_seq_afinfo`` and ``*_seq_ops``: one walk of init_net's /proc/net entries (R251).

    Cross-checked by code; module-resident objects the caller lacks are
    published with their module handlers, as capture-specific addresses, and
    reported once through the warning and metadata sinks. *modules_head* is
    the ``modules`` step's answer (or its refusal); *present* is the
    /proc/net gap view (`_Gaps.proc_net`).
    """

    name: ClassVar[str] = "proc_net"
    init_net: DerivationSource
    btf_table: BTFTypeTable
    reads: _SharedReads
    symbols: Mapping[str, int] | None
    frame: _KaslrFrame
    ksymtab_values: Collection[int] | None
    present: Collection[str] | None
    modules_head: int | str

    @classmethod
    def bind(cls, ctx: _LateInputs) -> ProcNetStep:
        """Bind to ``init_net``, the /proc/net gap view and the ``modules`` answer."""
        phases, run = ctx.phases, ctx.run
        return cls(
            phases.anchors.init_net,
            run.btf_table,
            phases.reads,
            run.symbols,
            run.frame,
            run.request.evidence.ksymtab_values,
            run.request.gaps.proc_net(),
            ctx.modules_head,
        )

    def run(self, out: _Publication) -> None:
        """Resolve and publish the /proc/net objects; report capture-specific ones."""
        reads = self.reads
        capture_specific = _recover_proc_net_step(
            self.init_net,
            _proc_net_inputs(
                self.btf_table,
                reads.reader,
                reads.in_image,
                self.symbols,
                self.frame,
                reads.read_function,
                ksymtab_values=self.ksymtab_values,
            ),
            out,
            present=self.present,
            modules_head=self.modules_head,
        )
        report_capture_specific(capture_specific, out.reporter.warning_sink, out.metadata)
