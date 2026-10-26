"""The ``log_buf`` recovery step.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.code_anchored import (
    recover_log_buf,
)

if TYPE_CHECKING:
    from pakunoda.symbol_synthesis.code_reads import _KernelFunctions
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication

    pass


#: Recorded for `log_buf`/`log_buf_len` when there is no symbol table at all.
LOG_BUF_NO_SYMBOLS_WARNING = (
    "was not attempted: it is read out of its getter's code, and there is no "
    "symbol table to locate the getter in."
)


def _recover_log_buf_step(
    read_function: _KernelFunctions | None,
    reader: _VaReader,
    out: _Publication,
) -> None:
    """Decode the printk getters, or refuse both names for want of a table."""
    if read_function is None:
        out.adopt(
            {},
            {name: f"'{name}' {LOG_BUF_NO_SYMBOLS_WARNING}" for name in ("log_buf", "log_buf_len")},
        )
        return
    arch = reader.arch
    out.adopt(
        *recover_log_buf(
            read_function=read_function,
            decode=read_function.decode,
            read_ptr_at_va=reader.ptr,
            read_u32_at_va=reader.u32,
            is_kernel_va=arch.is_kernel_va,
            pointer_size=arch.pointer_size,
        )
    )


@dataclass(frozen=True)
class LogBufStep:
    """``log_buf`` / ``log_buf_len``: they need the getters' text symbols (R251)."""

    name: ClassVar[str] = "log_buf"
    reads: _SharedReads

    @classmethod
    def bind(cls, ctx: _LateInputs) -> LogBufStep:
        """Bind to the shared reads."""
        return cls(ctx.phases.reads)

    def run(self, out: _Publication) -> None:
        """Decode the printk getters, or refuse both names."""
        _recover_log_buf_step(self.reads.read_function, self.reads.reader, out)
