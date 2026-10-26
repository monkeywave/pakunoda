"""The ``sys_call_table`` end marker and the ``vdso_mapping`` refusal.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from pakunoda.recovery.fingerprints import (
    NEVER_ASSIGNED_SIGNATURES,
)
from pakunoda.recovery.sys_call_table_end import (
    MAX_PADDING_WORDS,
    PAKUNODA_SYS_CALL_TABLE_END,
    VDSO_MAPPING,
    recover_sys_call_table_end,
)
from pakunoda.recovery.sys_call_table_name_free import (
    NameFreeInputs,
    measure_table_length,
)
from pakunoda.recovery.text_extent import TextExtent

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator, Mapping

    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.reporting import _Publication, _RefusalReporter


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.static_objects import _record_static_routes, _StaticObjectInputs

#: What the provenance record says about the marker.
SYS_CALL_TABLE_END_MARKER_NOTE = (
    "Pakunoda marker, not a kernel symbol: it ends sys_call_table after its "
    "content-measured entry count so Volatility sizes the table correctly"
)


#: Why ``vdso_mapping`` stayed unnamed when a symbol already ends the table
#: (`_end_is_marked`), so the step never looked at the object after it.
VDSO_MAPPING_END_MARKED_REFUSAL = (
    "'vdso_mapping' was not sought: the end of the synthesized sys_call_table "
    "is already marked by '{marker}'"
)


#: Why ``vdso_mapping`` stayed unnamed when the step ran and published the
#: Pakunoda marker: the first non-zero word after the table is not a
#: ``vm_special_mapping`` named ``"[vdso]"`` (or no BTF names its ``name``).
VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL = (
    "'vdso_mapping' withheld: the object after the synthesized sys_call_table "
    'is not a vm_special_mapping named "[vdso]"'
)


@dataclass(frozen=True)
class _TableEndInputs:
    """What the sys_call_table-end step reads besides the static-object inputs."""

    name_free: NameFreeInputs
    text_extent: Callable[[], TextExtent | None]
    frame: _KaslrFrame


def _symbol_text_extent(
    symbols: Mapping[str, int],
    reshift: Callable[[int], int],
) -> TextExtent | None:
    """``[_stext, _etext)`` in the runtime frame when the table bounds text."""
    start = symbols.get("_stext") or symbols.get("_text")
    end = symbols.get("_etext")
    if start is None or end is None or start >= end:
        return None
    return TextExtent(reshift(start), reshift(end), provenance="symbol table")


def _end_is_marked(
    table: int,
    entries: int,
    word: int,
    emitted: Collection[int],
) -> bool:
    """Whether a link-frame symbol already lies in ``(table, table + (NR + pad) * word)``.

    The window is the one `recover_sys_call_table_end` itself would search:
    `_next_object` inspects the `MAX_PADDING_WORDS` words *starting* at the
    table's end, ``[end, end + pad * word)``, so a symbol counts as marking the
    end only when it lies strictly below ``end + pad * word``. The bound used
    to be inclusive, which let a symbol on the first word *past* that window
    stand in for the end: on ubuntu2204 6.5 ``vvar_mapping`` sits exactly at
    slot NR + 4, and the step stood down although the next object it would
    have found -- the withheld ``vdso_mapping`` -- was unnamed.
    """
    return any(map(_marks_table_end(table, entries, word), emitted))


def _marks_table_end(table: int, entries: int, word: int) -> Callable[[int], bool]:
    """The `_end_is_marked` window as a predicate over link-frame VAs."""
    limit = table + (entries + MAX_PADDING_WORDS) * word
    return lambda va: table < va < limit


def _end_marker(
    table: int,
    entries: int,
    word: int,
    emitted: Mapping[str, int],
    overrides: Mapping[str, int] | None = None,
) -> str | None:
    """The name of the lowest symbol `_end_is_marked` accepts in *emitted*, or None.

    *overrides* layers over *emitted* without a merged copy: a name in both
    is judged at its *overrides* address, as ``{**emitted, **overrides}`` would.
    """
    inside = _marks_table_end(table, entries, word)
    items = _layered_items(emitted, overrides or {})
    marks = sorted((va, name) for name, va in items if inside(va))
    return marks[0][1] if marks else None


def _layered_items(
    base: Mapping[str, int],
    overrides: Mapping[str, int],
) -> Iterator[tuple[str, int]]:
    """The items of ``{**base, **overrides}`` (overrides first), without building that dict."""
    yield from overrides.items()
    yield from ((name, va) for name, va in base.items() if name not in overrides)


def _layered_get(
    name: str,
    base: Mapping[str, int],
    overrides: Mapping[str, int],
) -> int | None:
    """``{**base, **overrides}.get(name)``, without building that dict."""
    return overrides[name] if name in overrides else base.get(name)


#: The never-assigned rows that bound a synthesized ``sys_call_table``'s length.
_SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS = tuple(
    r for r in NEVER_ASSIGNED_SIGNATURES if r.symbol == "sys_call_table"
)


def _recover_sys_call_table_end_step(
    inputs: _StaticObjectInputs,
    table_end: _TableEndInputs,
    symbols: Mapping[str, int] | None,
    synthesized: dict[str, int],
    metadata_sink: dict[str, Any] | None,
    reporter: _RefusalReporter | None = None,
) -> None:
    """End a *synthesized* sys_call_table whose end no symbol marks (gap-only).

    Runs only when the table came from this synthesis, not the symbol table: a
    kallsyms-named table is a complete dump's, and its ISF must not change.
    Once it runs, a ``vdso_mapping`` it does not name is refused through
    *reporter* (`_refuse_vdso_mapping`); the emitted symbols are unaffected.
    """
    table_link = synthesized.get("sys_call_table")
    if symbols is None or "sys_call_table" in symbols or table_link is None:
        return
    table_va = table_end.frame.reshift(table_link)
    entries = _measured_table_entries(table_end, symbols, table_va)
    marker = (
        None
        if entries is None
        else _end_marker(table_link, entries, inputs.reader.arch.pointer_size, symbols, synthesized)
    )
    if marker is not None:
        _refuse_vdso_mapping(
            reporter, symbols, synthesized, VDSO_MAPPING_END_MARKED_REFUSAL.format(marker=marker)
        )
        return
    _bound_unmarked_table_end(
        inputs,
        table_end,
        table_va,
        entries,
        symbols,
        synthesized,
        metadata_sink,
        reporter,
    )


def _bound_unmarked_table_end(
    inputs: _StaticObjectInputs,
    table_end: _TableEndInputs,
    table_va: int,
    entries: int | None,
    symbols: Mapping[str, int],
    synthesized: dict[str, int],
    metadata_sink: dict[str, Any] | None,
    reporter: _RefusalReporter | None,
) -> None:
    """Find where a table no symbol marks ends, publish it, and explain ``vdso_mapping``."""
    arch = inputs.reader.arch
    end, reason = recover_sys_call_table_end(
        table_va=table_va,
        nr_content=entries,
        bodies=inputs.bodies,
        reads=inputs.reader,
        btf_table=inputs.btf_table,
        word_bytes=arch.pointer_size,
        nr_bound_functions=arch.syscall_bound_functions,
    )
    _publish_table_end(end, reason, entries, table_end.frame, synthesized, metadata_sink)
    _refuse_vdso_mapping(
        reporter, symbols, synthesized, reason or VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL
    )


def _measured_table_entries(
    table_end: _TableEndInputs,
    symbols: Mapping[str, int],
    table_va: int,
) -> int | None:
    """The synthesized sys_call_table's entry count, measured over the text extent."""
    extent = _symbol_text_extent(symbols, table_end.frame.reshift) or table_end.text_extent()
    return (
        None
        if extent is None
        else measure_table_length(
            table_va, _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS, extent, table_end.name_free
        )
    )


def _refuse_vdso_mapping(
    reporter: _RefusalReporter | None,
    symbols: Mapping[str, int],
    synthesized: Mapping[str, int],
    refusal: str,
) -> None:
    """File why the sys_call_table-end step left ``vdso_mapping`` unnamed.

    `vdso_mapping` is produced only by that step and sought by no tier
    (`STATIC_OBJECT_TIER_SYMBOLS`), so without this its absence went
    unexplained: the step's reason reached `STATIC_OBJECT_PROVENANCE_KEY`
    under the marker's name only. Nothing is filed when either table holds
    the name, so an emitted symbol is never contradicted.
    """
    if reporter is None or VDSO_MAPPING in symbols or VDSO_MAPPING in synthesized:
        return
    reporter.refuse(VDSO_MAPPING, refusal)


def _publish_table_end(
    end: tuple[str, int] | None,
    reason: str,
    entries: int | None,
    frame: _KaslrFrame,
    synthesized: dict[str, int],
    metadata_sink: dict[str, Any] | None,
) -> None:
    """De-shift and record the end symbol; a refusal is logged and recorded, never filed."""
    if end is None:
        logger.info("%s", reason)
        _record_static_routes({PAKUNODA_SYS_CALL_TABLE_END: {"refused": reason}}, metadata_sink)
        return
    name, runtime_va = end
    synthesized[name] = frame.deshift(runtime_va)
    route: dict[str, Any] = {"route": "recovery.sys_call_table_end", "entries": entries}
    if name == PAKUNODA_SYS_CALL_TABLE_END:
        route["note"] = SYS_CALL_TABLE_END_MARKER_NOTE
    _record_static_routes({name: route}, metadata_sink)


@dataclass(frozen=True)
class TableEndStep:
    """The end of a synthesized ``sys_call_table`` (R251).

    Last of the recoveries, so it sees every address this synthesis
    published -- the table it ends is read out of the result at run time.
    """

    name: ClassVar[str] = "sys_call_table_end"
    inputs: _StaticObjectInputs
    table_end: _TableEndInputs
    symbols: Mapping[str, int] | None

    @classmethod
    def bind(cls, ctx: _LateInputs) -> TableEndStep:
        """Bind to the static-object and name-free inputs."""
        phases, run = ctx.phases, ctx.run
        reads = phases.reads
        return cls(
            reads.static,
            _TableEndInputs(reads.name_free, phases.walking.text_extent, run.frame),
            run.symbols,
        )

    def run(self, out: _Publication) -> None:
        """End the synthesized table and settle ``vdso_mapping``."""
        _recover_sys_call_table_end_step(
            self.inputs,
            self.table_end,
            self.symbols,
            out.synthesized,
            out.metadata,
            out.reporter,
        )
