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

import functools
import struct
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, overload

from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.dump_viability import DumpViability, assess_dump_viability
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.pagetable import PageTableWalker
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote, VMCoreinfoFacts, running_kernel_note
from pakunoda.init_task import (
    SELF_BASE_MIN_READBACK_POINTERS,
    SELF_BASE_SIZE_BOUND,
    SWAPPER_COMM_PREFIXES,
    InitTaskCandidate,
    InitTaskResult,
    SwapperCommHits,
    leading_candidates,
    rank_init_task_bases,
    scan_swapper_comm_hits,
    synthesize_init_task_va,
    trusted_candidate,
)
from pakunoda.paging_root import PagingResult, page_table_root
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import MIN_PAGE_SIZE, LinuxBannerScanner, best_banner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner

if TYPE_CHECKING:
    import os
    from collections.abc import Callable, Iterable, Mapping

    from typing_extensions import Self

    from pakunoda.core.deadline import Deadline

#: An architecture as a probe accepts it: a registry name or the definition itself.
ArchLike = str | ArchDefinition

#: What `find_page_table_root` accepts as a vmcoreinfo note.
NoteLike = VMCoreinfoFacts | RunningKernelNote | ScanResult


def resolve_arch(arch: ArchLike) -> ArchDefinition:
    """The `ArchDefinition` *arch* names; raises ValueError for an unknown name.

    Args:
        arch: A registry name (``"x86_64"``, ``"aarch64"``, ``"x86_32"``, ...)
            or an `ArchDefinition`, which is returned unchanged.

    Returns:
        The architecture definition every other probe takes.

    Raises:
        ValueError: *arch* is a name the registry does not know. The message
            lists the known names.
    """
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

    Args:
        path: The memory image. Raw, LiME, ELF core and the other container
            formats Pakunoda reads are detected from the file itself.

    Returns:
        An open `MemoryDump`. Use it as a context manager or call ``close()``.

    Raises:
        pakunoda.errors.MemoryMapError: The file is missing or cannot be mapped.
    """
    dump = _ProbeDump(Path(path))
    return dump.__enter__()


def scan_banners(dump: MemoryDump) -> list[ScanResult]:
    """Every ``Linux version ...`` banner candidate in *dump*, best first.

    Architecture-independent. ``metadata`` carries the banner text; `best_banner`
    is ``scan_banners(dump)[0]`` (or None) without building the list twice.

    Args:
        dump: An open dump from `open_dump`.

    Returns:
        One `ScanResult` per candidate, best first; empty when the image holds
        no banner. ``offset`` is physical; ``metadata`` holds
        ``banner_text``, ``banner_bytes``, ``kernel_version`` and
        ``detected_arch``.
    """
    return LinuxBannerScanner().scan(dump, None, PakunodaConfig())


def scan_vmcoreinfo(
    dump: MemoryDump,
    arch: ArchLike,
    *,
    first_only: bool = True,
) -> list[ScanResult]:
    """The vmcoreinfo notes in *dump*, highest confidence first (at most three).

    *first_only* (the default) keeps only the best. Each result's ``metadata``
    holds the note as the kernel printed it: ``osrelease``, ``symbols``
    (runtime frame), ``numbers`` (e.g. ``phys_base``, ``pgtable_l5_enabled``),
    ``offsets``, ``sizes``, ``pagesize``. Not yet cross-checked against
    kallsyms -- the pipeline does that before trusting a note.

    Args:
        dump: An open dump from `open_dump`.
        arch: Architecture name or definition (see `resolve_arch`).
        first_only: Keep only the best note (the default). False returns
            every candidate.

    Returns:
        The notes, best first; empty when the kernel wrote none.

    Raises:
        ValueError: *arch* is an unknown name.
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

    Args:
        dump: An open dump from `open_dump`.
        arch: Architecture name or definition (see `resolve_arch`).
        deadline: Optional `core.deadline.Deadline` checked inside the sweep.
        banner_hints: Banner physical offsets that steer the search.

    Returns:
        Decoded tables, best first; empty when none was found.
        ``metadata["symbols"]`` maps each name to its runtime VA.

    Raises:
        ValueError: *arch* is an unknown name.
        pakunoda.errors.ScanTimeoutError: *deadline* expired during the scan.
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

    Args:
        dump: An open dump from `open_dump`.
        arch: Architecture name or definition (see `resolve_arch`).
        deadline: Optional `core.deadline.Deadline` checked inside the sweep.
        banner_hints: Banner physical offsets that steer the search.

    Returns:
        BTF blob candidates, best first; empty when the kernel carries no BTF.
        ``offset`` is the blob's physical address.

    Raises:
        ValueError: *arch* is an unknown name.
        pakunoda.errors.ScanTimeoutError: *deadline* expired during the scan.
    """
    scanner = BTFScanner(banner_phys_hints=list(banner_hints) or None)
    return scanner.scan(dump, resolve_arch(arch), PakunodaConfig(), deadline)


CHECK_PAGE_TABLE_MAPS = "page_table_maps"
#: The ranked base's VA differs from the symbol's by a valid KASLR slide: the table is link-frame.
CHECK_SYMBOL_FRAME = "symbol_frame=link"
#: Bare ``swapper`` hits past the cap were not examined; ``comm_hits_capped=<n dropped>``.
CHECK_COMM_HITS_CAPPED = "comm_hits_capped"
#: A verified ranked base elsewhere contests a symbol placement that only delta agreement verified.
CHECK_CONTESTED = "contested_by_ranked"
CHECK_SYMBOL_VA = "symbol_va"
CHECK_RANKED_VA = "ranked_va"
#: A delta's exact-delta ranking named the very base the symbol and delta imply.
CHECK_SELF_REFERENCE_AGREES = "self_reference_agrees"


def _runtime_init_task_va(
    runtime_symbols: Mapping[str, int] | None,
    note: _NoteView,
) -> tuple[int, str] | None:
    """``init_task``'s runtime VA and which table named it (``kallsyms`` first), or None."""
    for source, table in (
        ("kallsyms", runtime_symbols or {}),
        ("vmcoreinfo", note.runtime_symbols),
    ):
        va = table.get("init_task")
        if va:
            return va, source
    return None


def _struct_evidence(dump: MemoryDump, arch: ArchDefinition, phys: int, va: int) -> list[str]:
    """The checks a struct at *phys* passes as ``init_task`` whose runtime VA is *va*.

    ``comm=='swapper/N'@offset`` when a swapper comm string lies within
    `SELF_BASE_SIZE_BOUND` bytes of *phys*, and ``self_base_ptrs=K`` for the K words
    equal to *va* beyond the one at *phys* (the empty ``list_head``s and
    ``thread_node``-style members of a real task_struct point back at it).
    Empty when *phys* is unreadable.
    """
    if phys < 0:
        return []
    try:
        blob = dump.read_chunk(phys, SELF_BASE_SIZE_BOUND)
    except Exception:
        return []
    checks: list[str] = []
    offsets = [at for prefix in SWAPPER_COMM_PREFIXES if (at := blob.find(prefix)) >= 0]
    if offsets:
        checks.append(f"comm=='swapper/0'@{min(offsets)}")
    step = arch.pointer_size
    body = blob[step : len(blob) - (len(blob) - step) % step]
    fmt = arch.struct_format("Q" if step == 8 else "I")
    words = [arch.mask_pointer(w) for (w,) in struct.iter_unpack(fmt, body)]
    count = words.count(va)
    if count >= SELF_BASE_MIN_READBACK_POINTERS:
        checks.append(f"self_base_ptrs={count}")
    return checks


def _is_verified_base(checks: Sequence[str]) -> bool:
    """Whether *checks* hold both a swapper comm and enough self-base pointers."""
    return any(c.startswith("comm==") for c in checks) and any(
        c.startswith("self_base_ptrs=") for c in checks
    )


def _banner_deltas(
    dump: MemoryDump,
    arch: ArchDefinition,
    tables: Sequence[Mapping[str, int]],
) -> list[int]:
    """The image delta each banner copy implies against a table's runtime ``linux_banner``."""
    banner_va = next((t["linux_banner"] for t in tables if t.get("linux_banner")), None)
    if banner_va is None:
        return []
    return [arch.mask_pointer(banner_va) - b.offset for b in scan_banners(dump)]


def _symbol_delta_candidates(
    dump: MemoryDump,
    arch: ArchDefinition,
    tables: Sequence[Mapping[str, int]],
    note: _NoteView,
) -> list[int]:
    """Image deltas to try for a symbol-placed base: every banner copy's, the note's, the arch's.

    A thin local equivalent of the pipeline's ``_image_delta_candidates``,
    which needs a live ``PipelineResult``. The stage-A/B vote delta is not
    here; `_voted_delta` supplies it only when none of these verifies.
    """
    deltas = [
        *_banner_deltas(dump, arch, tables),
        arch.image_delta_from_vmcoreinfo(note.numbers),
        arch.fixed_image_delta,
    ]
    return list(dict.fromkeys(d for d in deltas if d is not None and not d % MIN_PAGE_SIZE))


def _voted_delta(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    hits: Sequence[int] | None = None,
) -> int | None:
    """The delta the ``init_task`` list-head vote measures, or None when it finds nothing."""
    voted = synthesize_init_task_va(dump, arch, kaslr_shift, {}, comm_hits=hits)
    return None if voted is None else voted.va_to_pa_delta


def _agrees_exactly(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_va: int,
    delta: int,
    hits: Sequence[int] | None = None,
) -> bool:
    """Whether ranking at *delta* trusts exactly the base ``init_va - delta``.

    A delta wrong by whole pages still reads a swapper comm and the true
    struct's self pointers within the 16 KiB window, so the read-back alone
    cannot pin the base. Ranking applies *delta* to every comm hit and counts
    pointers equal to ``base + delta``; only the right delta makes the
    struct's own pointers point at the base it implies. A trustworthy best
    that sits elsewhere rejects *delta* as page-shifted. The symbol names the
    VA, an independent witness, so the base need only be the sole
    `init_task.leading_candidates` entry at *delta* (a trusted candidate always
    is one); self-reference counts alone would need `trusted_candidate`.
    """
    ranked = rank_init_task_bases(dump, arch, delta=delta, hits=hits)
    leaders = leading_candidates(ranked)
    return len(leaders) == 1 and leaders[0].phys == init_va - delta


def _placed_by_symbol(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_va: int,
    deltas: Iterable[int],
    *,
    exact: bool = False,
    hits: Sequence[int] | None = None,
) -> tuple[int, list[str]] | None:
    """The delta (and its checks) whose resulting base reads back best, or None.

    Read-back is a swapper comm and self-base pointers within 16 KiB. With
    *exact* a delta must also pass `_agrees_exactly`, and the result's checks
    gain ``self_reference_agrees``.
    """
    best: tuple[int, list[str]] | None = None
    for delta in deltas:
        checks = _struct_evidence(dump, arch, init_va - delta, init_va)
        if not _is_verified_base(checks):
            continue
        if exact:
            if not _agrees_exactly(dump, arch, init_va, delta, hits):
                continue
            checks = [*checks, CHECK_SELF_REFERENCE_AGREES]
        if best is None or len(checks) > len(best[1]):
            best = (delta, checks)
    return best


def _placed_by_page_tables(
    dump: MemoryDump,
    arch: ArchDefinition,
    root: PagingResult | None,
    init_va: int,
) -> tuple[int, list[str]] | None:
    """The delta (and checks) the live page tables give *init_va*, if its base reads as a task head.

    No delta is guessed: ``phys = walk(init_va)``. Both the walk and the
    head read-back must succeed; the result's checks gain ``page_table_maps``.
    """
    phys = None if root is None else _walk_va(dump, arch, root, init_va)
    if phys is None:
        return None
    checks = _struct_evidence(dump, arch, phys, init_va)
    if not _is_verified_base(checks):
        return None
    return init_va - phys, [*checks, CHECK_PAGE_TABLE_MAPS]


def _placed_with_deltas(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    init_va: int,
    deltas: Sequence[int],
    hits: Sequence[int] | None = None,
) -> tuple[tuple[int, list[str]], bool] | None:
    """The best delta placement and whether it is exactly confirmed, or None.

    An exactly-agreeing delta (the stage-A/B vote delta is tried only when no
    candidate agrees) is confirmed; otherwise the best read-back-only delta
    comes back unconfirmed.
    """
    if (exact := _placed_by_symbol(dump, arch, init_va, deltas, exact=True, hits=hits)) is not None:
        return exact, True
    voted = _voted_delta(dump, arch, kaslr_shift, hits)
    extra = [] if voted is None else [voted]
    if (exact := _placed_by_symbol(dump, arch, init_va, extra, exact=True, hits=hits)) is not None:
        return exact, True
    weak = _placed_by_symbol(dump, arch, init_va, [*deltas, *extra])
    return None if weak is None else (weak, False)


def _symbol_first(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    runtime_symbols: Mapping[str, int] | None,
    note: _NoteView,
    root: PagingResult | None = None,
    hits: Sequence[int] | None = None,
) -> InitTaskResult | None:
    """``init_task`` placed from a runtime symbol, or None when no delta reads back.

    ``verified`` only via the live page tables (*root*) or an exactly
    agreeing delta; a delta that merely reads back comes back unverified.
    """
    named = _runtime_init_task_va(runtime_symbols, note)
    if named is None:
        return None
    runtime_va, source = (arch.mask_pointer(named[0]), named[1])
    placed = _placed_by_page_tables(dump, arch, root, runtime_va)
    verified = placed is not None
    if placed is None:
        tables = [runtime_symbols or {}, note.runtime_symbols]
        deltas = _symbol_delta_candidates(dump, arch, tables, note)
        found = _placed_with_deltas(dump, arch, kaslr_shift, runtime_va, deltas, hits)
        if found is None:
            return None
        placed, verified = found
    delta, checks = placed
    return InitTaskResult(
        va=arch.deshift_va(runtime_va, kaslr_shift),
        phys=runtime_va - delta,
        va_to_pa_delta=delta,
        source=source,
        verified=verified,
        checks=tuple(checks),
    )


def _root_without_init_task(
    dump: MemoryDump,
    arch: ArchDefinition,
    page_table_root_hint: PagingResult | None,
    runtime_symbols: Mapping[str, int] | None,
    vmcoreinfo: NoteLike | None,
) -> PagingResult | None:
    """A verified page-table root found without ``init_task`` (which would recurse)."""
    if page_table_root_hint is not None:
        return page_table_root_hint if page_table_root_hint.verified else None
    note_source = vmcoreinfo or next(iter(scan_vmcoreinfo(dump, arch)), None)
    note = _note_view(note_source, arch)
    found = page_table_root(
        dump,
        arch,
        None,
        [("symbols", runtime_symbols or {}), ("vmcoreinfo", note.runtime_symbols)],
        numbers=note.numbers,
        page_size=note.page_size,
    )
    return found if found is not None and found.verified else None


def _walk_va(dump: MemoryDump, arch: ArchDefinition, root: PagingResult, va: int) -> int | None:
    """The physical address the live page tables at *root* give *va*, or None when unmapped."""
    fmt = arch.paging_format(va_bits=root.va_bits, page_size=root.page_size)
    if fmt is None:
        return None
    walker = PageTableWalker(
        dump=dump, fmt=fmt, pgd_phys=root.pgd_phys, endian=arch.endianness.value
    )
    return walker.walk(va)


def _live_maps(
    dump: MemoryDump,
    arch: ArchDefinition,
    root: PagingResult,
    candidate: InitTaskCandidate,
) -> bool:
    """Whether the live page tables at *root* map *candidate*'s VA to its physical address."""
    return _walk_va(dump, arch, root, candidate.va) == candidate.phys


def _prefer_mapped(
    candidates: tuple[InitTaskCandidate, ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    root: PagingResult | None,
) -> tuple[tuple[InitTaskCandidate, ...], bool]:
    """*candidates* with the page-table-chosen one first; whether the page tables chose.

    The live page tables can only pick between DIFFERENT kernel copies: among
    `init_task.leading_candidates` (at most one base per delta), exactly one
    may map, and at least two copies must compete. They never break a tie
    between bases of the same ``comm`` hit -- those share one delta, a linear
    kernel mapping maps every one of them, and "mapped" would say nothing about
    which base is the struct. A hit whose bases tie has no leader, so none of
    its bases can be chosen here.
    """
    leaders = leading_candidates(candidates)
    if root is None or len(leaders) < 2:
        return candidates, False
    mapped = [c for c in leaders if _live_maps(dump, arch, root, c)]
    if len(mapped) != 1:
        return candidates, False
    head = replace(mapped[0], checks=(*mapped[0].checks, CHECK_PAGE_TABLE_MAPS))
    return (head, *[c for c in candidates if c is not mapped[0]]), True


def _decide_ranked(
    ranked: tuple[InitTaskCandidate, ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    root_of: Callable[[], PagingResult | None],
) -> tuple[tuple[InitTaskCandidate, ...], bool]:
    """*ranked* with the decided base first, and whether it is verified.

    Verified means `init_task.trusted_candidate` names a base AND no other
    kernel copy leads -- or, when several copies each have a leading base
    (`init_task.leading_candidates`), the live page tables map exactly one of
    them (`_prefer_mapped`). Self-reference counts cannot tell copies apart: on
    a container host the copy the rest of memory points at most (and so the
    trusted one) can be a different kernel than the one running, so a contested
    image is verified only by the page tables. Nothing else verifies.
    """
    if len(leading_candidates(ranked)) >= 2:
        return _prefer_mapped(ranked, dump, arch, root_of())
    if (picked := trusted_candidate(ranked)) is not None:
        return (picked, *[c for c in ranked if c is not picked]), True
    return ranked, False


def _from_ranked(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    *,
    hits: Sequence[int] | None,
    root_of: Callable[[], PagingResult | None],
) -> InitTaskResult | None:
    """The best `rank_init_task_bases` candidate as a result, honestly marked verified or not."""
    ranked = rank_init_task_bases(dump, arch, hits=hits)
    if not ranked:
        return None
    ordered, verified = _decide_ranked(ranked, dump, arch, root_of)
    head = ordered[0]
    return InitTaskResult(
        va=arch.deshift_va(head.va, kaslr_shift),
        phys=head.phys,
        va_to_pa_delta=head.va - head.phys,
        source=head.source,
        verified=verified,
        checks=head.checks,
        candidates=ordered,
    )


def _symbol_placement(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    runtime_symbols: Mapping[str, int] | None,
    note: _NoteView,
    root_of: Callable[[], PagingResult | None],
    hits: Sequence[int] | None = None,
) -> InitTaskResult | None:
    """`_symbol_first` with the init_task-free page-table root, found only if a symbol names it."""
    if _runtime_init_task_va(runtime_symbols, note) is None:
        return None
    return _symbol_first(dump, arch, kaslr_shift, runtime_symbols, note, root_of(), hits)


def _against_symbol(
    result: InitTaskResult,
    symbol_va: int,
    arch: ArchDefinition,
    symbol_phys: int | None = None,
) -> InitTaskResult:
    """*result* checked against the runtime symbol's VA, which it must not contradict.

    Equal VAs agree. A difference that is a valid KASLR slide (a multiple of
    the architecture's alignment) is a link-frame symbol table beside a
    runtime-frame placement -- ``arch_6.19.10``'s kallsyms is exactly that --
    and stays verified, noted as ``symbol_frame=link slide=<hex>``. Any other
    difference means the ranked base is a different struct than the symbol
    names: it is demoted to unverified with both VAs in its checks.

    A slide is allowed only while nothing contradicts it: when the symbol's own
    read-back placement (*symbol_phys*) names a different base, the symbol is a
    runtime VA of ANOTHER kernel copy (a container host's image holds several),
    not a link-frame table, and the ranked base is demoted like any mismatch.
    """
    ranked_va = result.phys + result.va_to_pa_delta
    slide = ranked_va - symbol_va
    if slide == 0:
        return result
    contradicted = symbol_phys is not None and symbol_phys != result.phys
    if slide % arch.kaslr_alignment == 0 and not contradicted:
        return replace(result, checks=(*result.checks, f"{CHECK_SYMBOL_FRAME} slide={slide:#x}"))
    disagreement = (f"{CHECK_SYMBOL_VA}={symbol_va:#x}", f"{CHECK_RANKED_VA}={ranked_va:#x}")
    return replace(result, verified=False, checks=(*result.checks, *disagreement))


def _placed_with_ranking(
    placed: InitTaskResult,
    ranked: InitTaskResult | None,
) -> InitTaskResult:
    """The unverified symbol placement plus the ranking's candidates and VA disagreement."""
    if ranked is None:
        return placed
    disagreement = tuple(
        c for c in ranked.checks if c.startswith((f"{CHECK_SYMBOL_VA}=", f"{CHECK_RANKED_VA}="))
    )
    return replace(placed, candidates=ranked.candidates, checks=(*placed.checks, *disagreement))


def _contests(ranked: InitTaskResult | None, placed: InitTaskResult) -> bool:
    """Whether a verified ranked result names a different base than the symbol placement.

    A symbol placed by delta agreement alone (not by the live page tables) is
    only as good as the symbol's frame: a link-frame VA read back at another
    kernel copy agrees with itself. When the ranked path independently verifies
    a different base, the two witnesses conflict and neither may stand verified.
    """
    return ranked is not None and ranked.verified and ranked.phys != placed.phys


def _locate_init_task(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: Mapping[str, int] | None,
    runtime_symbols: Mapping[str, int] | None,
    note: _NoteView,
    root_of: Callable[[], PagingResult | None],
    hits: Sequence[int],
) -> InitTaskResult | None:
    """`find_init_task` over already-scanned comm *hits*: symbol, ranked, then the legacy sweep."""
    placed = _symbol_placement(dump, arch, kaslr_shift, runtime_symbols, note, root_of, hits)
    if placed is not None and placed.verified and CHECK_PAGE_TABLE_MAPS in placed.checks:
        return placed
    ranked = _from_ranked(dump, arch, kaslr_shift, hits=hits, root_of=root_of)
    if placed is not None and placed.verified:
        if not _contests(ranked, placed):
            return placed
        placed = replace(placed, verified=False, checks=(*placed.checks, CHECK_CONTESTED))
    named = _runtime_init_task_va(runtime_symbols, note)
    if ranked is not None and named is not None:
        symbol_phys = None if placed is None else placed.phys
        ranked = _against_symbol(ranked, arch.mask_pointer(named[0]), arch, symbol_phys)
    if placed is not None and (ranked is None or not ranked.verified):
        return _placed_with_ranking(placed, ranked)
    if ranked is not None:
        return ranked
    return _legacy_sweep(dump, arch, kaslr_shift, symbols, hits)


class _LazyCommHits(Sequence[int]):
    """The image's swapper ``comm`` hits: scanned on first use, then shared by every step.

    Most calls never need them (a symbol the live page tables confirm decides
    first), so the full-image pass is paid only by the step that ranks, votes
    or sweeps -- and then once, however many steps follow.
    """

    def __init__(self, dump: MemoryDump) -> None:
        self._dump = dump

    @functools.cached_property
    def _scanned(self) -> SwapperCommHits:
        return scan_swapper_comm_hits(self._dump)

    @property
    def bare_dropped(self) -> int:
        """Bare hits dropped by the cap; 0 while no step has scanned."""
        return self._scanned.bare_dropped if "_scanned" in self.__dict__ else 0

    def __len__(self) -> int:
        return len(self._scanned.hits)

    @overload
    def __getitem__(self, index: int) -> int: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[int]: ...

    def __getitem__(self, index: int | slice) -> int | Sequence[int]:
        return self._scanned.hits[index]


def _with_cap_check(result: InitTaskResult | None, comm: _LazyCommHits) -> InitTaskResult | None:
    """*result* noting how many bare ``swapper`` hits the scan dropped, so a miss is visible."""
    if result is None or not comm.bare_dropped:
        return result
    return replace(result, checks=(*result.checks, f"{CHECK_COMM_HITS_CAPPED}={comm.bare_dropped}"))


def find_init_task(
    dump: MemoryDump,
    arch: ArchLike,
    *,
    kaslr_shift: int = 0,
    symbols: Mapping[str, int] | None = None,
    runtime_symbols: Mapping[str, int] | None = None,
    vmcoreinfo: NoteLike | None = None,
    page_table_root: PagingResult | None = None,
) -> InitTaskResult | None:
    """``init_task``'s base, its VA-to-PA delta, and how much of that was verified.

    **Invariant: never ``verified=True`` with a wrong base.**

    **Symbol first.** When *runtime_symbols* (runtime VAs, e.g. a kallsyms
    scan's ``metadata["symbols"]``) or *vmcoreinfo* (``SYMBOL(init_task)``)
    names ``init_task``, its base is placed and ``verified=True`` ONLY by:

    (a) the live page tables: with a verified kernel root (*page_table_root*,
        else one found without ``init_task``), ``phys = walk(VA)`` -- no delta
        is guessed -- and the base must read as a task head (swapper ``comm``
        within 16 KiB, >= 2 self-base pointers). Checks gain ``page_table_maps``.
    (b) exact self-reference agreement: for a candidate delta D (each banner
        copy's, the note's, the architecture's, then the list-head vote's),
        `rank_init_task_bases` at ``delta=D`` must name a trusted candidate
        (`init_task.trusted_candidate`) whose base is exactly ``VA - D``. A
        delta wrong by whole pages reads back just as well but ranks a
        different base, so it is rejected. Checks gain ``self_reference_agrees``.

    A delta that only reads back (a swapper comm and self pointers within
    16 KiB) is never trusted: the best such base is returned ``verified=False``
    -- unless the ranked path below verifies something. ``source`` is
    ``"kallsyms"``/``"vmcoreinfo"``. Deltas that are not page-aligned are
    never tried. If no delta reads back, the symbols are ignored.

    **No usable symbol.** The ``swapper`` comm hits are ranked by
    `init_task.rank_init_task_bases`; ``verified`` is True only when
    `init_task.trusted_candidate` names a base -- the same rule the pipeline's
    self-reference strategy applies -- or, when several kernel copies each have
    a leading base (`init_task.leading_candidates`) but none is trusted, when
    the live page tables (*page_table_root*, else a root found without
    ``init_task``) map exactly one of them (check ``page_table_maps``). The page
    tables never break a tie between bases of one ``comm`` hit: those share a
    delta and a linear mapping maps them all.
    Otherwise the best guess comes back ``verified=False``. A consumer must
    not walk ``task_struct`` fields from an unverified base.

    **Symbol cross-check.** A verified ranked result must agree with the
    runtime ``init_task`` VA when a symbol names one: equal, or differing by a
    valid KASLR slide (a link-frame table; check ``symbol_frame=link
    slide=<hex>``). Any other difference demotes it to ``verified=False`` with
    ``symbol_va`` and ``ranked_va`` in its checks.

    The image is scanned for swapper ``comm`` hits at most once per call, and
    only when a step needs them. ``swapper/0``
    hits are never dropped; bare ``swapper`` hits past
    `init_task.MAX_BARE_COMM_HITS` are, and the result then carries
    ``comm_hits_capped=<n dropped>``.

    ``va_to_pa_delta`` is runtime VA minus phys; ``va`` is de-shifted by
    *kaslr_shift*. *symbols* (link-frame) only tighten the legacy sweep's
    plausibility bound, which is a guess and never ``verified``. None when
    nothing at all was found.

    Args:
        dump: An open dump from `open_dump`.
        arch: Architecture name or definition (see `resolve_arch`).
        kaslr_shift: Virtual KASLR slide used to de-shift the returned ``va``.
        symbols: Link-frame symbol table; only bounds the legacy sweep.
        runtime_symbols: Runtime-frame table (a kallsyms scan's
            ``metadata["symbols"]``) that may name ``init_task``.
        vmcoreinfo: A vmcoreinfo note (`scan_vmcoreinfo` result or parsed
            facts) whose ``SYMBOL(init_task)`` may place it.
        page_table_root: A verified `PagingResult` to place the symbol by a
            page-table walk. Found without ``init_task`` when not given.

    Returns:
        An `InitTaskResult` (``va``, ``phys``, ``va_to_pa_delta``,
        ``source``, ``verified``, ``checks``, ``candidates``), or None.

    Raises:
        ValueError: *arch* is an unknown name.
    """
    arch_def = resolve_arch(arch)
    note = _note_view(vmcoreinfo, arch_def)
    comm = _LazyCommHits(dump)
    root_of = functools.cache(
        lambda: _root_without_init_task(
            dump, arch_def, page_table_root, runtime_symbols, vmcoreinfo
        )
    )
    found = _locate_init_task(
        dump, arch_def, kaslr_shift, symbols, runtime_symbols, note, root_of, comm
    )
    return _with_cap_check(found, comm)


def _legacy_sweep(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: Mapping[str, int] | None,
    hits: Sequence[int] | None = None,
) -> InitTaskResult | None:
    """The original list-head-vote sweep; its base is a guess, so forced ``verified=False``."""
    swept = synthesize_init_task_va(dump, arch, kaslr_shift, dict(symbols or {}), comm_hits=hits)
    return None if swept is None else replace(swept, verified=False)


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

    Note that passing *symbols* without *vmcoreinfo* skips the note scan: a
    text-only kallsyms table that does not name ``swapper_pg_dir`` then
    yields None. Pass the note as well when you have one.

    Args:
        dump: An open dump from `open_dump`.
        arch: Architecture name or definition (see `resolve_arch`).
        init_task: The mapping a walk must reproduce. Located with
            `find_init_task` when None.
        va_bits: Force the paging width instead of reading or testing it.
        vmcoreinfo: A vmcoreinfo note whose ``SYMBOL(swapper_pg_dir)`` names
            the root.
        symbols: Runtime-frame symbol table naming the root.
        page_size: Override the page size (else the note's, else the
            architecture default).

    Returns:
        A `PagingResult`, or None.

    Raises:
        ValueError: *arch* is an unknown name.
    """
    arch_def = resolve_arch(arch)
    if vmcoreinfo is None and symbols is None:
        vmcoreinfo = next(iter(scan_vmcoreinfo(dump, arch_def)), None)
    note = _note_view(vmcoreinfo, arch_def)
    if init_task is None:
        init_task = find_init_task(dump, arch_def)
    return page_table_root(
        dump,
        arch_def,
        init_task,
        [("symbols", symbols or {}), ("vmcoreinfo", note.runtime_symbols)],
        numbers=note.numbers,
        va_bits=va_bits,
        page_size=page_size if page_size is not None else note.page_size,
    )


__all__ = [
    "ArchLike",
    "DumpViability",
    "InitTaskCandidate",
    "InitTaskResult",
    "NoteLike",
    "PagingResult",
    "ScanResult",
    "assess_dump_viability",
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
