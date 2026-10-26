"""Turn one /proc/net walk into publishable symbols, module-resident ones included.

`recovery.proc_net` walks init_net's /proc/net and classifies every
`*_seq_afinfo` and `*_seq_ops` it reaches; `recovery.code_anchored` nominates
the same objects from the per-net init functions; `recovery.module_symbols`
names module-resident objects and the module handlers they point at. This
module is the glue both callers share -- the pointer-following synthesis in
`data_symbols` and the post-merge gap-filling tier in `pipeline` -- so that
neither restates the walk-corroborate-publish sequence:

* the walk is performed once and feeds both resolvers;
* an in-image answer is corroborated against code nominations when text
  symbols exist (`corroborate_walk_with_nominations`);
* a module-resident object is published only when its name is *wanted* (the
  caller is missing it), together with the module text handlers it points at,
  and every such address is recorded as capture-specific provenance.

Everything is a runtime VA here; de-shifting is the caller's. Nothing reads a
symbol table: the caller passes the names it lacks and the text addresses it
already knows.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Protocol

#: Re-exported: the `*_seq_ops` half of check_afinfo's answer group.
from pakunoda.core.vol3_contract import CHECK_AFINFO_SEQ_OPS as CHECK_AFINFO_SEQ_OPS
from pakunoda.recovery.code_anchored import (
    corroborate_walk_with_nominations,
    nominate_seq_afinfo,
    nominate_seq_ops,
)
from pakunoda.recovery.module_symbols import (
    ModuleOutcome as ModuleOutcome,  # re-exported: the module route's outcome
)
from pakunoda.recovery.module_symbols import (
    ModuleReads,
    ModuleSymbolReader,
    resolve_module_resident,
)
from pakunoda.recovery.proc_net import (
    SEQ_AFINFO_SYMBOLS,
    SEQ_OPS_SYMBOLS,
    ProcNetObjects,
    ProcNetWalk,
    read_seq_ops_callbacks,
    resolve_seq_afinfo,
    resolve_seq_ops,
    seq_operations_offsets,
    walk_proc_net,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Container, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.code_anchored import DecodingReadFunction

#: ``PipelineResult.metadata`` key holding ``{name: {"module", "runtime_va"}}``
#: for every module-resident address published into the profile.
CAPTURE_SPECIFIC_PROVENANCE_KEY = "capture_specific_symbols_provenance"

#: The one warning a run carrying module-resident addresses emits.
CAPTURE_SPECIFIC_WARNING = (
    "profile carries {count} capture-specific module addresses ({names}); "
    "valid for this capture only"
)

MODULES_HEAD_UNKNOWN_REFUSAL = (
    "'{name}' is module-resident at {va:#x}, but the modules list head is "
    "unknown ({reason}); loaded modules cannot be read"
)
CALLBACKS_UNREADABLE_REFUSAL = (
    "'{name}' at {va:#x}: struct seq_operations callbacks could not be read "
    "(BTF lacks seq_operations.{{start,stop,next,show}}, or a slot is unreadable or NULL)"
)


class VaReader(ModuleReads, Protocol):
    """Memory accessors by runtime VA; every failure is None, NULL is 0.

    `data_symbols._VaReader` satisfies it directly, as does `VaReads`.
    """

    def u16(self, va: int, /) -> int | None:
        """The unsigned 16-bit value at *va*."""


@dataclass(frozen=True)
class VaReads:
    """Memory accessors by runtime VA; every failure is None, NULL is 0."""

    ptr: Callable[[int], int | None]
    raw: Callable[[int, int], bytes | None]
    u16: Callable[[int], int | None]
    u32: Callable[[int], int | None]


@dataclass(frozen=True)
class ProcNetInputs:
    """Everything the walk, the corroboration and the module route read."""

    btf_table: BTFTypeTable
    arch: ArchDefinition
    reads: VaReader
    in_image: Callable[[int], bool]
    is_kernel_text: Callable[[int], bool]
    #: Runtime VAs of the vmlinux text symbols already known, or None.
    text_symbol_starts: Container[int] | None
    #: Every name the caller's symbol table already holds.
    vmlinux_names: Container[str]
    #: Text-symbol code by name, with the decoder for its bodies, or None.
    read_function: DecodingReadFunction | None = None


@dataclass(frozen=True)
class ProcNetOutcome:
    """``(found, refused)`` per object family, plus the module route's outcome."""

    afinfo: tuple[dict[str, int], dict[str, str]]
    seq_ops: tuple[dict[str, int], dict[str, str]]
    module: ModuleOutcome


def missing_names(names: Collection[str], present: Container[str] | None) -> frozenset[str]:
    """The names of *names* a caller lacks; all of them without a table."""
    if present is None:
        return frozenset(names)
    return frozenset(n for n in names if n not in present)


def resolve_proc_net(
    init_net_va: int,
    inputs: ProcNetInputs,
    *,
    wanted: Collection[str],
    modules_head: int | str,
) -> ProcNetOutcome:
    """One walk from init_net, resolved into afinfo, seq_ops and module answers.

    Each family is resolved (and code-corroborated) only when *wanted* names
    one of it -- the whole afinfo family then, the seq_ops family only for the
    names in *wanted* -- and the walk is skipped when neither is. The module
    route runs only for module-resident objects in *wanted*. *modules_head* is
    the ``modules`` list head's runtime VA, or the reason it is unknown. Names
    the module route decided are dropped from the walk's refusals, so each name
    ends in exactly one place.
    """
    afinfo_wanted = not frozenset(wanted).isdisjoint(SEQ_AFINFO_SYMBOLS)
    seq_wanted = frozenset(wanted) & frozenset(SEQ_OPS_SYMBOLS)
    if not afinfo_wanted and not seq_wanted:
        return ProcNetOutcome(afinfo=({}, {}), seq_ops=({}, {}), module=ModuleOutcome())
    walk = walk_proc_net(
        init_net_va,
        btf_table=inputs.btf_table,
        read_ptr_at_va=inputs.reads.ptr,
        read_bytes_at_va=inputs.reads.raw,
    )
    afinfo = _resolve_afinfo(walk, inputs) if afinfo_wanted else ProcNetObjects()
    seq_ops = _resolve_seq_ops(walk, inputs, seq_wanted) if seq_wanted else ProcNetObjects()
    resident = _wanted_resident(afinfo, seq_ops, wanted)
    module = (
        publish_module_resident(resident, inputs, modules_head) if resident else ModuleOutcome()
    )
    decided = module.publish.keys() | module.refused.keys()
    afinfo_pair = _corroborated_afinfo(afinfo, inputs, afinfo_wanted)
    seq_pair = _corroborated_seq_ops(seq_ops, inputs, seq_wanted)
    return ProcNetOutcome(
        afinfo=_without(afinfo_pair, decided),
        seq_ops=_without(seq_pair, decided),
        module=module,
    )


def _corroborated_afinfo(
    afinfo: ProcNetObjects,
    inputs: ProcNetInputs,
    afinfo_wanted: bool,
) -> tuple[dict[str, int], dict[str, str]]:
    """The afinfo family's answers, code-corroborated; empty when it is not wanted."""
    if not afinfo_wanted:
        return {}, {}
    return _corroborated(afinfo, nominate_seq_afinfo, inputs)


def _corroborated_seq_ops(
    seq_ops: ProcNetObjects,
    inputs: ProcNetInputs,
    seq_wanted: frozenset[str],
) -> tuple[dict[str, int], dict[str, str]]:
    """The wanted seq_ops answers, code-corroborated; empty when none is wanted."""
    if not seq_wanted:
        return {}, {}
    nominate_wanted = partial(nominate_seq_ops, symbols=seq_wanted)
    return _only(*_corroborated(seq_ops, nominate_wanted, inputs), seq_wanted)


def _resolve_afinfo(walk: ProcNetWalk | str, inputs: ProcNetInputs) -> ProcNetObjects:
    return resolve_seq_afinfo(
        walk,
        btf_table=inputs.btf_table,
        read_ptr_at_va=inputs.reads.ptr,
        read_u16_at_va=inputs.reads.u16,
        in_image=inputs.in_image,
    )


def _resolve_seq_ops(
    walk: ProcNetWalk | str,
    inputs: ProcNetInputs,
    wanted: Collection[str] | None = None,
) -> ProcNetObjects:
    return resolve_seq_ops(
        walk,
        btf_table=inputs.btf_table,
        read_ptr_at_va=inputs.reads.ptr,
        in_image=inputs.in_image,
        is_kernel_text=inputs.is_kernel_text,
        text_symbol_starts=inputs.text_symbol_starts,
        symbols=wanted,
    )


def _wanted_resident(
    afinfo: ProcNetObjects,
    seq_ops: ProcNetObjects,
    wanted: Collection[str],
) -> dict[str, int]:
    """Module-resident objects of either family whose names the caller lacks."""
    resident = {**afinfo.module_resident, **seq_ops.module_resident}
    return {name: va for name, va in resident.items() if name in wanted}


def _corroborated(
    objects: ProcNetObjects,
    nominate: Callable[..., dict[str, frozenset[int]]],
    inputs: ProcNetInputs,
) -> tuple[dict[str, int], dict[str, str]]:
    """The walk alone without text symbols, else reconciled with code nominations."""
    read_function = inputs.read_function
    if read_function is None:
        return dict(objects.found), dict(objects.refused)
    nominations = nominate(read_function=read_function, decode=read_function.decode)
    return corroborate_walk_with_nominations(objects.found, nominations, objects.refused)


def _only(
    found: Mapping[str, int],
    refused: Mapping[str, str],
    names: Container[str],
) -> tuple[dict[str, int], dict[str, str]]:
    return (
        {n: v for n, v in found.items() if n in names},
        {n: r for n, r in refused.items() if n in names},
    )


def _without(
    pair: tuple[dict[str, int], dict[str, str]],
    decided: Container[str],
) -> tuple[dict[str, int], dict[str, str]]:
    found, refused = pair
    return found, {n: r for n, r in refused.items() if n not in decided}


# --- Module-resident objects -------------------------------------------------


def publish_module_resident(
    resident: Mapping[str, int],
    inputs: ProcNetInputs,
    modules_head: int | str,
) -> ModuleOutcome:
    """Publish module-resident objects and their named handlers, or refuse each."""
    if isinstance(modules_head, str):
        return _refuse_all(resident, modules_head)
    reader = ModuleSymbolReader.for_btf(inputs.btf_table, inputs.reads)
    modules = reader.loaded_modules(modules_head)
    if isinstance(modules, str):
        return _refuse_all(resident, modules)
    named, unreadable = _seq_ops_handlers(resident, inputs)
    wanted_handlers = frozenset(fn for c in named.values() for fn in c)
    publish, refused, provenance = resolve_module_resident(
        {n: va for n, va in resident.items() if n not in unreadable},
        seq_ops_handlers=named,
        modules=modules,
        text_symbols_of=lambda module: reader.text_symbols(
            module, inputs.arch, wanted=wanted_handlers
        ),
        vmlinux_names=inputs.vmlinux_names,
        vmlinux_symbol_starts=inputs.text_symbol_starts,
    )
    return ModuleOutcome(publish, {**refused, **unreadable}, provenance)


def _seq_ops_handlers(
    resident: Mapping[str, int],
    inputs: ProcNetInputs,
) -> tuple[dict[str, tuple[int, ...]], dict[str, str]]:
    """``(named handlers, unreadable refusals)`` for the resident seq_ops objects."""
    callbacks = seq_operations_offsets(inputs.btf_table)
    handlers = {
        n: seq_ops_callbacks(va, inputs, callbacks)
        for n, va in resident.items()
        if n in SEQ_OPS_SYMBOLS
    }
    unreadable = {
        n: CALLBACKS_UNREADABLE_REFUSAL.format(name=n, va=resident[n])
        for n, callbacks in handlers.items()
        if callbacks is None
    }
    named = {n: c for n, c in handlers.items() if c is not None}
    return named, unreadable


def _refuse_all(resident: Mapping[str, int], reason: str) -> ModuleOutcome:
    """Refuse every module-resident object: the modules list cannot be read."""
    return ModuleOutcome(
        refused={
            name: MODULES_HEAD_UNKNOWN_REFUSAL.format(name=name, va=va, reason=reason)
            for name, va in resident.items()
        }
    )


def seq_ops_callbacks(
    ops_va: int,
    inputs: ProcNetInputs,
    callbacks: tuple[tuple[str, int], ...] | None,
) -> tuple[int, ...] | None:
    """The four ``struct seq_operations`` callbacks at *ops_va*, or None.

    *callbacks* is `seq_operations_offsets`, resolved once by the caller; None
    (BTF lacks the callbacks) reads nothing.
    """
    if callbacks is None:
        return None
    return read_seq_ops_callbacks(ops_va, callbacks, inputs.reads.ptr)


def capture_specific_warning(provenance: Mapping[str, object]) -> str | None:
    """The single warning for published module addresses, or None for none."""
    if not provenance:
        return None
    names = ", ".join(sorted(provenance))
    return CAPTURE_SPECIFIC_WARNING.format(count=len(provenance), names=names)
