"""Stable, documented probes over an open memory image -- the library API.

`pakunoda.extract_isf` runs the whole pipeline. These functions run one step
of it each, against a `MemoryDump` the caller opened once, so a consumer (an
analysis workbench calling them as tools, a notebook, a test) can ask a single
question cheaply and compose the answers itself::

    from pakunoda import probes

    with probes.open_dump("image.lime") as dump:
        banner = probes.best_banner(dump)
        notes = probes.scan_vmcoreinfo(dump, "x86_64")
        init_task = probes.find_init_task(dump, "x86_64")
        paging = probes.find_page_table_root(dump, "x86_64", init_task)

Every function is a thin wrapper over the internal that the pipeline itself
calls -- nothing is re-implemented here -- so a probe answers exactly what the
pipeline's same step would on the same input, with one documented exception:
a probe runs *without* the cross-step hints the pipeline threads between steps
(banner offsets steering the BTF and kallsyms searches, the running kernel's
note). Hints are accepted where the internal takes them; without them a scan
covers the whole image and is correspondingly slower.

*arch* is an architecture name (``"x86_64"``, ``"aarch64"``, ``"x86_32"``, ...)
or an `ArchDefinition`. The signatures and return types below are the stable
contract; everything not exported from this module is internal.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote, VMCoreinfoFacts, running_kernel_note
from pakunoda.init_task import InitTaskResult, synthesize_init_task_va
from pakunoda.paging_root import PagingResult, page_table_root
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner, best_banner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner

if TYPE_CHECKING:
    import os
    from collections.abc import Mapping, Sequence

    from typing_extensions import Self

    from pakunoda.core.deadline import Deadline

#: An architecture as a probe accepts it: a registry name or the definition itself.
ArchLike = str | ArchDefinition

#: What `find_page_table_root` accepts as a vmcoreinfo note.
NoteLike = VMCoreinfoFacts | RunningKernelNote | ScanResult


def resolve_arch(arch: ArchLike) -> ArchDefinition:
    """The `ArchDefinition` *arch* names; raises ValueError for an unknown name."""
    if isinstance(arch, ArchDefinition):
        return arch
    resolved = get_arch(arch)
    if resolved is None:
        raise ValueError(f"unknown architecture {arch!r}; known: {', '.join(list_archs())}")
    return resolved


class _ProbeDump(MemoryDump):
    """A `MemoryDump` already open, whose ``with`` block re-enters without re-mapping."""

    _is_open = False

    def __enter__(self) -> Self:
        if not self._is_open:
            super().__enter__()
            self._is_open = True
        return self

    def __exit__(self, *args: object) -> None:
        super().__exit__(*args)
        self._is_open = False

    def close(self) -> None:
        """Unmap the image and close the file; idempotent."""
        self.__exit__()


def open_dump(path: str | os.PathLike[str]) -> MemoryDump:
    """Open and map the image at *path*, detecting its format (raw, LiME, ELF, ...).

    The dump is returned already open, so both styles work::

        dump = probes.open_dump(p)      # ... dump.close() when done
        with probes.open_dump(p) as dump:   # closed on leaving the block

    Raises `pakunoda.errors.MemoryMapError` when the file cannot be mapped.
    """
    dump = _ProbeDump(Path(path))
    return dump.__enter__()


def scan_banners(dump: MemoryDump) -> list[ScanResult]:
    """Every ``Linux version ...`` banner candidate in *dump*, best first.

    Architecture-independent. ``metadata`` carries the banner text; `best_banner`
    is ``scan_banners(dump)[0]`` (or None) without building the list twice.
    """
    return LinuxBannerScanner().scan(dump, None, PakunodaConfig())


def scan_vmcoreinfo(
    dump: MemoryDump, arch: ArchLike, *, first_only: bool = True,
) -> list[ScanResult]:
    """The vmcoreinfo notes in *dump*, highest confidence first (at most three).

    *first_only* (the default) keeps only the best. Each result's ``metadata``
    holds the note as the kernel printed it: ``osrelease``, ``symbols``
    (runtime frame), ``numbers`` (e.g. ``phys_base``, ``pgtable_l5_enabled``),
    ``offsets``, ``sizes``, ``pagesize``. Not yet cross-checked against
    kallsyms -- the pipeline does that before trusting a note.
    """
    results = VMCoreinfoScanner().scan(dump, resolve_arch(arch), PakunodaConfig())
    return results[:1] if first_only else results


def scan_kallsyms(
    dump: MemoryDump,
    arch: ArchLike,
    deadline: Deadline | None = None,
    *,
    banner_hints: Sequence[int] = (),
) -> list[ScanResult]:
    """Decoded kallsyms tables in *dump*, best first; ``metadata["symbols"]`` is the table.

    *banner_hints* are banner physical offsets (``ScanResult.offset`` from
    `scan_banners`) that point the search at the kernel image first.
    *deadline* is a `core.deadline.Deadline`; past it the scan raises
    `pakunoda.errors.ScanTimeoutError`. Symbols are in the runtime frame.
    """
    scanner = KallsymsScanner(banner_phys_hints=list(banner_hints) or None)
    return scanner.scan(dump, resolve_arch(arch), PakunodaConfig(), deadline)


def scan_btf(
    dump: MemoryDump,
    arch: ArchLike,
    deadline: Deadline | None = None,
    *,
    banner_hints: Sequence[int] = (),
) -> list[ScanResult]:
    """Kernel BTF blob candidates in *dump*, best first; parse one with `pakunoda.parsers`.

    *banner_hints* and *deadline* as for `scan_kallsyms`.
    """
    scanner = BTFScanner(banner_phys_hints=list(banner_hints) or None)
    return scanner.scan(dump, resolve_arch(arch), PakunodaConfig(), deadline)


def find_init_task(
    dump: MemoryDump,
    arch: ArchLike,
    *,
    kaslr_shift: int = 0,
    symbols: Mapping[str, int] | None = None,
) -> InitTaskResult | None:
    """``init_task`` located by a ``swapper/0`` sweep, with its VA-to-PA delta.

    Needs no symbols or BTF: the delta is voted from ``init_task``'s
    self-referential ``list_head`` pairs. ``phys`` and ``va_to_pa_delta``
    (runtime VA minus phys) are exact; ``va`` is de-shifted by *kaslr_shift*
    (pass the measured slide for the link-frame VA). *symbols*, when given,
    are link-frame and tighten the plausibility bound. None when nothing
    validates.
    """
    return synthesize_init_task_va(dump, resolve_arch(arch), kaslr_shift, dict(symbols or {}))


@dataclass(frozen=True)
class _NoteView:
    """What `find_page_table_root` reads from a note: ``NUMBER()``s, runtime symbols, page size."""

    numbers: Mapping[str, int]
    runtime_symbols: Mapping[str, int]
    page_size: int | None


_NO_NOTE = _NoteView({}, {}, None)


def _note_view(note: NoteLike | None, arch: ArchDefinition) -> _NoteView:
    """*note* reduced to `_NoteView`, whatever form the caller holds it in."""
    if isinstance(note, VMCoreinfoFacts):
        runtime = {
            name: arch.mask_pointer(arch.reshift_va(va, note.kernel_offset))
            for name, va in note.symbols.items()
        }
        return _NoteView(note.numbers, runtime, note.page_size)
    if isinstance(note, RunningKernelNote):
        return _NoteView(note.numbers, note.symbols, None)
    if isinstance(note, ScanResult):
        return _scan_note_view(note, arch)
    return _NO_NOTE


def _scan_note_view(note: ScanResult, arch: ArchDefinition) -> _NoteView:
    """A raw `scan_vmcoreinfo` result as a `_NoteView`; empty for a note naming no release."""
    release = str(note.metadata.get("osrelease", ""))
    running = running_kernel_note([note], arch=arch, releases={release}) if release else None
    if running is None:
        return _NO_NOTE
    page_size: Any = note.metadata.get("pagesize")
    stated_page_size = page_size if isinstance(page_size, int) else None
    return _NoteView(running.numbers, running.symbols, stated_page_size)


def find_page_table_root(
    dump: MemoryDump,
    arch: ArchLike,
    init_task: InitTaskResult | None = None,
    *,
    va_bits: int | None = None,
    vmcoreinfo: NoteLike | None = None,
    symbols: Mapping[str, int] | None = None,
    page_size: int | None = None,
) -> PagingResult | None:
    """The kernel's page-table root (the DTB), its paging depth, and whether a walk proves it.

    Roots are taken, in order, from *symbols* (a **runtime**-frame table, e.g.
    a kallsyms scan's ``metadata["symbols"]``, naming ``swapper_pg_dir`` or an
    architecture alias such as ``init_top_pgt``) and then from *vmcoreinfo*'s
    ``SYMBOL(swapper_pg_dir)``. With neither given, the best vmcoreinfo note in
    *dump* is scanned for. Each root is placed physically through the
    kernel-image delta and walked; the first that verifies wins.

    The mapping a walk must reproduce is *init_task*'s. When *init_task* is
    None it is located with `find_init_task` (a sweep of the image); when that
    finds nothing, each root is walked on its own image VA instead -- a weaker
    proof, since root and VA are placed by the same note-stated delta.

    The paging depth comes from *va_bits* when given (``la57_source=
    "caller"``), else from the note (``"vmcoreinfo"``: x86_64's
    ``pgtable_l5_enabled``, arm64's ``VA_BITS``), else from a self-test of
    the architecture's candidate widths against the known mapping
    (``"self_test"``; x86_64 tries 4- and 5-level), else the architecture
    default (``"assumed"``).

    None when no root was located, the image delta is unknown, or the
    architecture does not model its paging.
    """
    arch_def = resolve_arch(arch)
    if vmcoreinfo is None and symbols is None:
        vmcoreinfo = next(iter(scan_vmcoreinfo(dump, arch_def)), None)
    note = _note_view(vmcoreinfo, arch_def)
    if init_task is None:
        init_task = find_init_task(dump, arch_def)
    return page_table_root(
        dump, arch_def, init_task,
        [("symbols", symbols or {}), ("vmcoreinfo", note.runtime_symbols)],
        numbers=note.numbers, va_bits=va_bits,
        page_size=page_size if page_size is not None else note.page_size,
    )

__all__ = [
    "ArchLike",
    "InitTaskResult",
    "NoteLike",
    "PagingResult",
    "ScanResult",
    "best_banner",
    "find_init_task",
    "find_page_table_root",
    "open_dump",
    "resolve_arch",
    "scan_banners",
    "scan_btf",
    "scan_kallsyms",
    "scan_vmcoreinfo",
]
