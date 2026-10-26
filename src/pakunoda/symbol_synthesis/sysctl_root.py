"""The ``sysctl_table_root`` recovery step.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.sysctl_root import recover_sysctl_table_root

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication

    pass

from pakunoda.symbol_synthesis.windows import DATA_WINDOW_UNAVAILABLE_WARNING


def _recover_sysctl_root_step(
    btf_table: BTFTypeTable,
    window: tuple[int, int] | None,
    reader: _VaReader,
    out: _Publication,
) -> None:
    """Scan the data window for the self-pointing `ctl_table_root`."""
    name = "sysctl_table_root"
    if window is None:
        out.one(name, None, f"'{name}' was not recovered: {DATA_WINDOW_UNAVAILABLE_WARNING}")
        return
    arch = reader.arch
    out.one(
        name,
        *recover_sysctl_table_root(
            btf_table=btf_table,
            window=window,
            read_window_bytes=reader.raw,
            is_kernel_va=arch.is_kernel_va,
            pointer_size=arch.pointer_size,
            byte_order=arch.endianness.value,
        ),
    )


@dataclass(frozen=True)
class SysctlRootStep:
    """``sysctl_table_root``: the self-pointing `ctl_table_root` in the data window (R251)."""

    name: ClassVar[str] = "sysctl_table_root"
    btf_table: BTFTypeTable
    reads: _SharedReads

    @classmethod
    def bind(cls, ctx: _LateInputs) -> SysctlRootStep:
        """Bind to the shared reads."""
        return cls(ctx.run.btf_table, ctx.phases.reads)

    def run(self, out: _Publication) -> None:
        """Scan the shared data window."""
        _recover_sysctl_root_step(self.btf_table, self.reads.data_window, self.reads.reader, out)
