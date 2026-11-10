"""Fingerprinted function tables and arrays."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.fingerprints import (
    ARRAY_SIGNATURE_SYMBOLS,
    TABLE_SIGNATURES,
    recover_array_symbols,
    recover_table_symbols,
)
from pakunoda.recovery.sys_call_table_name_free import (
    NameFreeInputs,
    with_name_free_tables,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs


from pakunoda.symbol_synthesis.reporting import _adopt_recovered, _Publication, _RefusalReporter

#: Recorded when the table fingerprints could not be attempted at all: they need
#: kallsyms' own symbol table for the `_etext` bound and the address every
#: signature member must hold, so a caller that passes none skips them.
FINGERPRINTS_NO_SYMBOLS_WARNING = (
    "was not attempted: identifying a function-pointer table needs kallsyms' "
    "symbol table, for the '_etext' search bound and for the address each "
    "signature member must contain, and no symbol table was supplied to the "
    "synthesis."
)


def _array_tables(
    symbols: Mapping[str, int],
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    name_free: NameFreeInputs,
    *,
    de_shift: Callable[[int], int],
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """Recover the ABI-indexed arrays (``sys_call_table``) and adopt the result.

    The name-free route only fills in a symbol the named one left unrecovered,
    and only where a page-table text extent exists (no `_etext`). *va_to_phys*
    and ``name_free.va_to_phys`` are the same walking translation.
    """
    array_symbols, array_refusals = recover_array_symbols(
        name_free.dump,
        name_free.arch,
        symbols=symbols,
        kaslr_shift=kaslr_shift,
        va_to_phys=va_to_phys,
    )
    _adopt_recovered(
        *with_name_free_tables(array_symbols, array_refusals, name_free),
        de_shift=de_shift,
        synthesized=synthesized,
        reporter=reporter,
    )


def _fingerprint_tables(
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
    de_shift: Callable[[int], int],
    *,
    synthesized: dict[str, int],
    reporter: _RefusalReporter,
) -> None:
    """Run the struct-member fingerprints (`recover_table_symbols`) and adopt the result."""
    _adopt_recovered(
        *recover_table_symbols(
            dump,
            arch,
            symbols=symbols,
            kaslr_shift=kaslr_shift,
            btf_table=btf_table,
            va_to_phys=va_to_phys,
        ),
        de_shift=de_shift,
        synthesized=synthesized,
        reporter=reporter,
    )


@dataclass(frozen=True)
class FunctionTablesStep:
    """Function-pointer tables and arrays, identified by what they point at.

    Nothing points at `socket_file_ops`, so it is identified by its contents:
    on a CONFIG_KALLSYMS_ALL=n kernel those are exactly the text symbols that
    survived. `sys_call_table` is the same kind of object keyed by ABI index
    (no BTF needed), and both need the symbol table for the `_etext` bound and
    the handler addresses, so both sit behind one gate. *translator* is the
    walking one.
    """

    name: ClassVar[str] = "function_tables"
    dump: MemoryDump
    arch: ArchDefinition
    symbols: Mapping[str, int] | None
    kaslr_shift: int
    btf_table: BTFTypeTable
    translator: VirtualTranslator
    name_free: NameFreeInputs

    @classmethod
    def bind(cls, ctx: _LateInputs) -> FunctionTablesStep:
        """Bind to the walking translator and the name-free inputs."""
        phases, run = ctx.phases, ctx.run
        return cls(
            run.dump,
            run.arch,
            run.symbols,
            run.frame.shift,
            run.btf_table,
            phases.walking.translator,
            phases.reads.name_free,
        )

    def run(self, out: _Publication) -> None:
        """Fingerprint the tables and arrays, or refuse every one without a table."""
        if self.symbols is None:
            _refuse_unfingerprinted(out.reporter)
            return
        _fingerprint_tables(
            self.dump,
            self.arch,
            self.symbols,
            self.kaslr_shift,
            self.btf_table,
            self.translator.translate,
            out.de_shift,
            synthesized=out.synthesized,
            reporter=out.reporter,
        )
        _array_tables(
            self.symbols,
            self.kaslr_shift,
            self.translator.translate,
            self.name_free,
            de_shift=out.de_shift,
            synthesized=out.synthesized,
            reporter=out.reporter,
        )


def _refuse_unfingerprinted(reporter: _RefusalReporter) -> None:
    """File `FINGERPRINTS_NO_SYMBOLS_WARNING` for every fingerprinted symbol, sorted."""
    fingerprinted = {signature.symbol for signature in TABLE_SIGNATURES} | ARRAY_SIGNATURE_SYMBOLS
    for fingerprint_symbol in sorted(fingerprinted):
        reporter.refuse(
            fingerprint_symbol,
            f"'{fingerprint_symbol}' {FINGERPRINTS_NO_SYMBOLS_WARNING}",
        )
