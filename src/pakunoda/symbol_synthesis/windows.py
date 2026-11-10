"""The ``.data``/``.bss`` search window the data-symbol recoveries scan."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.recovery._reads import (
    linear_window,
)
from pakunoda.recovery.fingerprints import (
    search_window_bounds,
)
from pakunoda.recovery.kobject import _SCAN_SPAN as _BSS_SCAN_SPAN

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition


from pakunoda.symbol_synthesis.init_mm_scan import _INIT_MM_SCAN_RADIUS

#: Recorded for `sysctl_table_root` and folded into the mount-hash refusals
#: when no data window could be established for their scans.
DATA_WINDOW_UNAVAILABLE_WARNING = (
    "no linearly mapped data window could be established: neither "
    "[_etext, _etext + 32 MiB) nor the span around init_task translates as "
    "one contiguous block of the kernel image, so the scan was not run"
)


#: ``(start, end)`` if both ends translate a fixed distance apart, else None
#: (`recovery._reads.linear_window`, shared with `text_extent.window_after_text`).
_linear_window = linear_window


def _data_window(
    symbols: Mapping[str, int] | None,
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    init_task_va: int,
) -> tuple[int, int] | None:
    """The runtime-VA window the data scans read, end exclusive, or None.

    With ``_etext``, the fingerprints' own ``[_etext, _etext + 32 MiB)``. Else
    ``[init_task - 8 MiB, init_task + 20 MiB)``: the init_mm scan radius below
    reaches the ``__ro_after_init`` ``.rodata`` tail holding the 6.7+ mount
    hash variables, and `recover_module_kset`'s ``.bss`` span above covers ``.data``.
    """
    if symbols is not None and "_etext" in symbols:
        window = search_window_bounds(symbols, arch, kaslr_shift, va_to_phys)
        if window is not None:
            return window
    return _linear_window(
        init_task_va - _INIT_MM_SCAN_RADIUS,
        init_task_va + _BSS_SCAN_SPAN,
        va_to_phys,
    )
