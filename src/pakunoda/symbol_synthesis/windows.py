"""The ``.data``/``.bss`` search window the data-symbol recoveries scan.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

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


#: ``(start, end)`` if both ends translate a fixed distance apart, else None.
#: Moved to `recovery._reads.linear_window` so `text_extent.window_after_text`
#: shares it; kept under its old name for the callers here.
_linear_window = linear_window


# Where the kernel image sits is a property of the architecture, not of this
# module: `ArchDefinition.kernel_image_va_range` answers it as an inclusive
# window keyed on the address width and the kernel release, and it declines
# outright at a width it does not model. A module-level literal here read as
# ARM64-only but was applied to every 64-bit architecture, which is the defect
# `core.translate` replaces. The window supersedes the bare floor this comment
# used to name, and supersedes it in both directions: a floor alone failed open,
# so a module or vmalloc address above it read as image, and on AArch64 that
# floor was a 48-bit literal that sits 127.75 TiB away from a 39-bit kernel's
# real image. Neither error is expressible once both bounds move together.


def _data_window(
    symbols: Mapping[str, int] | None,
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    init_task_va: int,
) -> tuple[int, int] | None:
    """The runtime-VA window the data scans read, end exclusive, or None.

    With ``_etext`` it is the fingerprints' own ``[_etext, _etext + 32 MiB)``,
    which on 6.1 x86_64 holds ``sysctl_table_root`` (+13.8 MiB) and the
    ``__read_mostly`` mount hash variables (+14.7 MiB). Without a symbol table
    it is ``[init_task - 8 MiB, init_task + 20 MiB)``: the init_mm scan's
    radius below -- reaching the ``__ro_after_init`` tail of ``.rodata`` the
    6.7+ mount hash variables moved into (-6.8 MiB on 6.1) -- and
    `recover_module_kset`'s default ``.bss`` span above, which covers all of
    ``.data``. Both reuse measured constants rather than inventing a third.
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
