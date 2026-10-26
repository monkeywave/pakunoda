"""Bound the kernel's ``.text`` by the execute permission its own page tables grant.

Under ``CONFIG_KALLSYMS=n`` nothing in memory names ``_etext``, and VMCOREINFO
carries ``_stext`` but not its end. The MMU, though, states it: once the kernel
has run ``mark_rodata_ro``, every page from ``_stext`` to the end of text is
executable and the page after it is not -- ``.rodata`` is execute-never, and on
x86_64 the alignment gap between them is unmapped outright. So stepping upward
from ``_stext`` through a verified walk, one leaf at a time, until the first
page the kernel may not execute yields the end of text *as mapped*.

That is a page bound, not ``_etext`` itself: on x86_64 it is
``PFN_ALIGN(_etext)``, and on AArch64, where the text segment is
``SEGMENT_ALIGN``-ed, it coincides with ``_etext``. It is therefore never
published as a symbol. It exists to place the data that follows text --
`window_after_text` -- for recoveries that would otherwise need ``_etext``.

Everything here is in the **runtime** frame: the walk reads live page tables,
so ``_stext`` must be handed in already re-shifted, and the extent comes back
in the frame it was measured in.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.recovery._reads import linear_window

if TYPE_CHECKING:
    from collections.abc import Callable, Collection

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.pagetable import PageTableWalker

#: The provenance an extent measured from page-table permissions carries.
PTE_PROVENANCE = "pte"

#: Recorded when the architecture states no ceiling for ``.text``.
TEXT_EXTENT_NO_SPAN_WARNING = (
    "kernel text extent not measured: this architecture declares no "
    "max_kernel_text_span, so a walk would have no bound to be held to."
)

#: Recorded when the paging format does not say where its no-execute bits are.
TEXT_EXTENT_NO_NX_WARNING = (
    "kernel text extent not measured: the paging format does not state its "
    "no-execute bits, so execute permission cannot be read off the tables."
)

#: Recorded when ``_stext`` itself does not resolve to an executable page.
TEXT_EXTENT_STEXT_NOT_EXECUTABLE_WARNING = (
    "kernel text extent refused: _stext ({:#x}, runtime) does not walk to an "
    "executable page, so the tables do not describe text where it should be."
)

#: Recorded when execution stays permitted past the architecture's ceiling.
TEXT_EXTENT_TOO_LONG_WARNING = (
    "kernel text extent refused: pages stay executable for {:#x} bytes or "
    "more above _stext ({:#x}, runtime), beyond max_kernel_text_span."
)

#: Recorded when the measured end is not on a page boundary. Defensive: every
#: end is a leaf boundary at or above a page-aligned one, so a walker that
#: reports leaf sizes in whole pages cannot reach it.
TEXT_EXTENT_UNALIGNED_WARNING = (
    "kernel text extent refused: the measured end {:#x} is not page-aligned."
)

#: Recorded when no carved function export falls inside the measured text.
TEXT_EXTENT_NO_EXPORT_INSIDE_WARNING = (
    "kernel text extent refused: none of the {} carved __ksymtab export values "
    "lies in [{:#x}, {:#x}), so the extent does not contain the exported text."
)

#: Recorded when the ``__ksymtab`` table itself sits inside the measured text.
TEXT_EXTENT_KSYMTAB_INSIDE_WARNING = (
    "kernel text extent refused: the __ksymtab table ({:#x}) lies below the "
    "measured end {:#x}, but it is read-only data and must follow text."
)


@dataclass(frozen=True)
class TextExtent:
    """``[start, end)`` of executable kernel text, in the runtime frame."""

    start: int
    end: int
    provenance: str = PTE_PROVENANCE

    @property
    def size(self) -> int:
        """Bytes from ``start`` to ``end``."""
        return self.end - self.start


def kernel_text_extent(
    walker: PageTableWalker,
    stext_runtime_va: int,
    arch: ArchDefinition,
    *,
    ksymtab_values: Collection[int] | None = None,
    ksymtab_table_va: int | None = None,
) -> tuple[TextExtent | None, str | None]:
    """Measure ``[_stext, end of text)`` from page permissions, or say why not.

    *stext_runtime_va* is ``_stext`` in the running kernel's frame. The
    optional ``__ksymtab`` facts are a sanity check, each applied only when
    given: at least one *ksymtab_values* entry (runtime export VAs) must fall
    inside the extent, and *ksymtab_table_va* (the table's own runtime VA) must
    not. Returns the extent and None, or None and the refusal.
    """
    max_span = arch.max_kernel_text_span
    if max_span is None:
        return None, TEXT_EXTENT_NO_SPAN_WARNING
    if not walker.fmt.states_execute_permission:
        return None, TEXT_EXTENT_NO_NX_WARNING
    first = walker.walk_with_permissions(stext_runtime_va)
    if first is None or not first.executable:
        return None, TEXT_EXTENT_STEXT_NOT_EXECUTABLE_WARNING.format(stext_runtime_va)
    after_stext_leaf = _next_leaf_boundary(stext_runtime_va, first.leaf_size)
    limit = min(stext_runtime_va + max_span, _va_space_end(arch))
    end = _first_non_executable(walker, after_stext_leaf, limit)
    if end is None:
        return None, TEXT_EXTENT_TOO_LONG_WARNING.format(max_span, stext_runtime_va)
    if end % (1 << walker.fmt.page_shift):
        return None, TEXT_EXTENT_UNALIGNED_WARNING.format(end)
    extent = TextExtent(stext_runtime_va, end)
    refusal = _ksymtab_refusal(extent, ksymtab_values, ksymtab_table_va)
    return (None, refusal) if refusal is not None else (extent, None)


def _va_space_end(arch: ArchDefinition) -> int:
    """One past the highest VA a pointer of this architecture can hold."""
    return 1 << (8 * arch.pointer_size)


def _first_non_executable(walker: PageTableWalker, va: int, limit: int) -> int | None:
    """The first leaf boundary at or above *va* the kernel may not execute.

    Steps one leaf at a time, so a 2 MiB or 1 GiB mapping costs one walk. A
    page that does not resolve counts as not executable -- x86_64 unmaps the
    gap between text and rodata. None when execution is still permitted at
    *limit*.
    """
    while va < limit:
        mapping = walker.walk_with_permissions(va)
        if mapping is None or not mapping.executable:
            return va
        va = _next_leaf_boundary(va, mapping.leaf_size)
    return None


def _next_leaf_boundary(va: int, leaf_size: int) -> int:
    """The first address above *va* outside its *leaf_size*-aligned leaf."""
    return (va & ~(leaf_size - 1)) + leaf_size


def _ksymtab_refusal(
    extent: TextExtent,
    values: Collection[int] | None,
    table_va: int | None,
) -> str | None:
    """Why the ``__ksymtab`` facts contradict *extent*, or None if they do not.

    An empty *values* is no evidence either way and is skipped, like None.
    """
    if values and not any(extent.start <= v < extent.end for v in values):
        return TEXT_EXTENT_NO_EXPORT_INSIDE_WARNING.format(
            len(values),
            extent.start,
            extent.end,
        )
    if table_va is not None and table_va < extent.end:
        return TEXT_EXTENT_KSYMTAB_INSIDE_WARNING.format(table_va, extent.end)
    return None


def window_after_text(
    extent: TextExtent,
    span: int,
    va_to_phys: Callable[[int], int | None],
) -> tuple[int, int] | None:
    """``[extent.end, extent.end + span)`` as runtime VAs, or None if not linear.

    The shared `recovery._reads.linear_window` check, the same linearity the
    ``_etext`` and ``init_task`` windows are held to: both ends must translate
    and lie exactly *span* - 1 bytes apart physically. No re-shift is
    applied -- the extent is already in the runtime frame.
    """
    return linear_window(extent.end, extent.end + span, va_to_phys)
