"""Fingerprinted function tables and arrays.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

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

#: Recorded when the table fingerprints could not be attempted at all.
#:
#: They are the one recovery here that needs kallsyms' own symbol table -- it
#: supplies the `_etext` bound and the address every signature member must
#: hold -- so a caller that passes none skips them entirely. That skip used to
#: be silent, which reads identically to a fingerprint that ran and declined.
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
    and only where a page-table text extent exists (no `_etext`); everywhere
    else the pair passes through untouched. *va_to_phys* and
    ``name_free.va_to_phys`` are one translation: the synthesis's
    ``_va_to_phys`` closes over the walker-rebound ``translator`` and the
    reader holds that same ``translator.translate``.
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
    """Run the struct-member fingerprints and hand their result to the adopter.

    Kept as a named step, rather than inlined at the one call site, because it
    is where the fingerprints' *inputs* are spelled out: `recover_table_symbols`
    needs the symbol table, the KASLR shift, BTF and a translator, and naming
    the assembly of those four keeps `synthesize_data_symbols`'s body reading as
    one line per recovery. What used to live here -- the de-shift loop and the
    refusal loop -- moved into `_adopt_recovered` when `recover_array_symbols`
    became a second caller of the same shape; this docstring described that
    moved code until 2026-09-08.
    """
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
    """Function-pointer tables, identified by what they point at (R251).

    `socket_file_ops` has nothing pointing at it, so no chain reaches it and
    no window scan can validate it structurally the way a list_head ring can.
    What identifies it is its contents, and on a CONFIG_KALLSYMS_ALL=n kernel
    those contents are exactly the symbols that survived.

    `sys_call_table` is recovered right beside them and under the same
    precondition, because it is the same kind of object reached by a
    different key: `recover_array_symbols` needs no BTF -- an ABI index times
    the pointer size is the offset -- but it does need the symbol table, for
    the `_etext` search bound and for the `__x64_sys_*` handler addresses each
    entry must hold. So both live inside this one `symbols is not None` gate
    rather than each restating it. *translator* is the walking one.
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
