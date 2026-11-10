"""Carve the kernel's ``__bug_table`` into a build fingerprint, profile-free.

Every ``BUG()``/``WARN()`` site compiles to a ``struct bug_entry``; on a verbose
build each records its ``__FILE__`` and ``__LINE__``, and the set of those pairs
identifies a *build* far more precisely than the banner. The carve needs no BTF,
no kallsyms and, for the relative layouts, no VA-to-PA delta: a PREL32
displacement is relative to its own field, so the delta cancels and the
arithmetic works on physical dump offsets (as in ``pakunoda.recovery.ksymtab``).

Three shapes: ``rel_verbose`` (``CONFIG_GENERIC_BUG_RELATIVE_POINTERS`` +
``CONFIG_DEBUG_BUGVERBOSE``; 12 bytes, delta-free); ``abs_verbose`` (relative
pointers off, every 32-bit x86 build; located delta-free, but its ``__FILE__``
strings need a delta to read, else the carve declines); and ``rel_nonverbose``
(``CONFIG_DEBUG_BUGVERBOSE=n``; no file or line, so only existence is recorded).

A wrong fingerprint would mislead donor selection, so an entry counts only when
its file pointer lands just past a NUL and reads back as a ``.c``/``.h`` source
path, and only a run of at least ``_MIN_RUN`` such entries is a table.

The second carve, ``__tracepoints_ptrs``, shares the sweep machinery. Each
element points at a ``struct tracepoint`` -- a PREL32 displacement since 4.19
(``CONFIG_HAVE_ARCH_PREL32_RELOCATIONS``), an absolute pointer before -- whose
first member ``name`` yields one ``__tracepoint_<name>`` anchor at its runtime
VA. Naming always needs a delta because ``name`` is an absolute VA; without
one, or when the names refuse it, the table is recorded and the anchors declined.
"""

from __future__ import annotations

import hashlib
import logging
import string
from dataclasses import dataclass
from struct import Struct
from types import MappingProxyType
from typing import TYPE_CHECKING, TypeVar

from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment, read_validated_ascii
from pakunoda.recovery._scan import iter_scan_chunks

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

__all__ = [
    "BugTableFacts",
    "TracepointFacts",
    "carve_bug_table",
    "carve_tracepoint_anchors",
]

#: Provenance tag for the fingerprint this module resolves, carried to the
#: caller so a reader can tell a ``__bug_table`` carve apart from any other
#: no-metadata recovery.
PROVENANCE = "__bug_table carve"

#: Layout names, stable identifiers a caller can branch on without re-deriving
#: which config option each encodes.
LAYOUT_REL_VERBOSE = "rel_verbose"
LAYOUT_ABS_VERBOSE = "abs_verbose"
LAYOUT_REL_NONVERBOSE = "rel_nonverbose"

#: Entry sizes in bytes for the two relative layouts. A PREL32 displacement is
#: an s32 on every architecture, so neither moves with the pointer size: two s32
#: plus two u16 (verbose), and one s32 plus one u16 padded to 8 (non-verbose).
_REL_VERBOSE_SIZE = 12
_REL_NONVERBOSE_SIZE = 8

#: The LP64 absolute-layout entry size: two pointers plus two u16, padded to a
#: pointer boundary. Width-dependent, so it is read via `_ABS_VERBOSE_LAYOUTS`.
_ABS_VERBOSE_SIZE = 24

#: Candidate entry starts are stepped by this. A ``bug_entry`` begins with a
#: 4-byte-aligned field on every layout, so 4 is the tightest safe stride.
_SCAN_STEP = 4

#: Consecutive valid entries a candidate table must decode before it is
#: believed. Eight entries each resolving to a NUL-preceded kernel source path
#: is far past what random bytes produce.
_MIN_RUN = 8

#: The non-verbose relative layout carries no source path, so its per-entry
#: gate is weaker (a self-relative displacement, a small flags word, and zeroed
#: padding). A longer run compensates, keeping a false "table located" claim as
#: improbable as a false verbose fingerprint.
_MIN_RUN_NONVERBOSE = 16

#: Upper bound on a plausible ``__LINE__``. The largest kernel source files run
#: to a few tens of thousands of lines; 60000 clears them with margin while
#: rejecting the 8/9 of random u16 values above it.
_MAX_LINE = 60000

#: Upper bound on a plausible ``bug_entry.flags``. Not 256: ``BUGFLAG_TAINT``
#: shifts a taint index into the high byte (``taint << 8``), so a ``WARN`` with
#: ``TAINT_WARN`` (9) carries ``0x900``. Real flags top out near ``0x12FF``;
#: 0x1FFF clears that and still rejects 7/8 of random u16 values.
_MAX_FLAGS = 0x1FFF

#: Bounds on a plausible source-path length, in characters.
_MIN_PATH_LEN = 3
_MAX_PATH_LEN = 255

#: The bytes a kernel source path is built from: identifier characters, the path
#: separator, the dot, and the ``+``/``-`` that appear in build-root prefixes.
_PATH_CHARS = frozenset(string.ascii_letters + string.digits + "_./+-")

#: Ceiling on carved seeds per layout. A real table holds a few thousand
#: entries; far more than this means the gates are matching noise, and an
#: unbounded list would let a pathological dump turn the sweep into a memory sink.
_MAX_SEEDS = 1 << 20

#: Recorded when no layout produced a believable ``__bug_table``.
BUG_TABLE_NOT_FOUND_WARNING = (
    "no __bug_table carved: no run of >= {} consecutive bug_entry records "
    "resolving to readable kernel source paths"
)

#: Recorded when a table was located but built without ``CONFIG_DEBUG_BUGVERBOSE``,
#: so its entries carry neither file nor line and there is nothing to fingerprint.
BUG_TABLE_NO_BUGVERBOSE_WARNING = (
    "__bug_table located ({} entries) but the kernel was built without "
    "CONFIG_DEBUG_BUGVERBOSE: entries carry no file/line, so no build "
    "fingerprint can be formed"
)

#: Recorded when an absolute-layout table was located but no delta was available
#: to turn its absolute ``__FILE__`` pointers into readable physical offsets.
BUG_TABLE_NO_DELTA_WARNING = (
    "__bug_table located ({} absolute-layout entries) but no VA/PA delta to "
    "read its __FILE__ strings; pass va_pa_delta"
)


@dataclass(frozen=True)
class BugTableFacts:
    """A ``__bug_table`` carve: its build fingerprint and where it was found.

    ``fingerprint`` is the ``(path, line)`` set as the paths were read, keeping
    the full build-root prefix; ``basename_fingerprint`` is the same set reduced
    to bare filenames, so a later donor comparison can choose granularity when
    build roots differ between machines. Both are empty on a located-but-
    unbuildable table (the non-verbose case), where ``entry_count`` and
    ``table_start`` still record what was found. ``digest`` is a stable
    hex SHA-256 over the sorted full-path fingerprint, or the empty string when
    there is no fingerprint. ``layout`` is one of ``LAYOUT_REL_VERBOSE``,
    ``LAYOUT_ABS_VERBOSE``, ``LAYOUT_REL_NONVERBOSE``. ``table_start`` is a
    physical dump offset; ``address_to_file`` maps each instruction's physical
    address to its source path, and additionally its virtual address when a
    ``va_pa_delta`` was supplied.
    """

    fingerprint: frozenset[tuple[str, int]]
    basename_fingerprint: frozenset[tuple[str, int]]
    digest: str
    entry_count: int
    layout: str
    table_start: int
    address_to_file: Mapping[int, str]
    va_pa_delta: int | None


@dataclass(frozen=True)
class _Entry:
    """One decoded, validated verbose ``bug_entry`` with its resolved path."""

    entry_phys: int
    insn_phys: int
    file_phys: int
    line: int
    path: str


@dataclass(frozen=True)
class _AbsSeed:
    """An absolute-layout entry located delta-free: its pointers not yet read."""

    entry_phys: int
    bug_addr: int
    file_va: int
    line: int


@dataclass(frozen=True)
class _AbsLayout:
    """Field offsets and stride of one absolute-layout ``bug_entry``.

    The struct is ``unsigned long bug_addr; const char *file; unsigned short
    line; unsigned short flags;`` padded to pointer alignment, so every offset
    but ``bug_addr``'s, and the stride, move with the pointer width.
    """

    entry_size: int
    file_off: int
    line_off: int
    flags_off: int


#: Absolute-layout shapes, keyed on pointer size in bytes. On ILP32 the members
#: sit at 0/4/8/10 in a 12-byte entry with no tail padding. A width with no row
#: is declined rather than guessed: reading one width's entries at another's
#: offsets decodes the wrong fields yet can still yield a long, plausible run.
_ABS_VERBOSE_LAYOUTS: Mapping[int, _AbsLayout] = MappingProxyType(
    {
        8: _AbsLayout(entry_size=_ABS_VERBOSE_SIZE, file_off=8, line_off=16, flags_off=18),
        4: _AbsLayout(entry_size=12, file_off=4, line_off=8, flags_off=10),
    }
)


def carve_bug_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> tuple[BugTableFacts | None, str | None]:
    """Carve ``__bug_table`` into a build fingerprint, or decline.

    Returns ``(facts, None)`` on a resolved fingerprint; ``(None, reason)`` when
    nothing validated or an absolute table cannot be read without a delta; and
    ``(facts, BUG_TABLE_NO_BUGVERBOSE_WARNING)`` for the located-but-unbuildable
    case (a non-verbose table, empty fingerprint). *va_pa_delta* only adds VA
    keys to ``address_to_file`` and reads the absolute layout's ``__FILE__``.
    *config* is accepted but unused, so callers can invoke every recovery alike.

    *version_hint* (the release) and *va_bits* select the kernel-image window
    every layout gates on; on arm64 the image base moved between releases and
    differs between 39- and 48-bit builds. A None release asks for the lowest
    of the architecture's equally wide candidate windows, which on a post-6.6
    arm64 image is a generation too low: it can lose the table and admit module
    addresses. None *va_bits* means the default width.
    """
    del config  # unused; see docstring
    image_window = arch.kernel_image_va_range(va_bits=va_bits, kernel_version=version_hint)
    relative = _carve_relative_verbose(dump, arch, va_pa_delta, image_window)
    if relative is not None:
        return _relative_verbose_facts(relative, va_pa_delta), None

    absolute = _carve_absolute_verbose(dump, arch, image_window, va_pa_delta)
    if absolute is not None:
        return absolute

    nonverbose = _locate_relative_nonverbose(dump, arch, va_pa_delta, image_window)
    if nonverbose is not None:
        return _nonverbose_result(nonverbose, va_pa_delta)

    return None, BUG_TABLE_NOT_FOUND_WARNING.format(_MIN_RUN)


def _relative_verbose_facts(relative: list[_Entry], va_pa_delta: int | None) -> BugTableFacts:
    """Build and log the facts for a carved relative-verbose run."""
    facts = _build_facts(relative, LAYOUT_REL_VERBOSE, va_pa_delta)
    logger.debug(
        "__bug_table carve: %d rel_verbose entries, %d files, table phys %#x",
        facts.entry_count,
        len(facts.fingerprint),
        facts.table_start,
    )
    return facts


def _carve_absolute_verbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    image_window: tuple[int, int] | None,
    va_pa_delta: int | None,
) -> tuple[BugTableFacts | None, str | None] | None:
    """Locate then resolve the absolute layout; None falls through."""
    absolute = _locate_absolute_verbose(dump, arch, image_window)
    if absolute is None:
        return None
    abs_layout, abs_runs = absolute
    return _resolve_absolute(dump, arch, abs_layout, abs_runs, va_pa_delta)


def _nonverbose_result(nonverbose: list[int], va_pa_delta: int | None) -> tuple[BugTableFacts, str]:
    """Located-but-unbuildable: empty-fingerprint facts plus the warning."""
    count, start = len(nonverbose), nonverbose[0]
    logger.debug(
        "__bug_table located but non-verbose: %d entries at phys %#x (no file/line to fingerprint)",
        count,
        start,
    )
    return _empty_facts(LAYOUT_REL_NONVERBOSE, start, count, va_pa_delta), (
        BUG_TABLE_NO_BUGVERBOSE_WARNING.format(count)
    )


def _absolute_no_delta_refusal(
    runs: list[list[_AbsSeed]],
) -> tuple[None, str]:
    """Refuse a located absolute table that cannot be read without a delta.

    The longest candidate's size is reported: without a delta nothing tells
    the candidates apart.
    """
    logger.debug(
        "__bug_table (absolute layout) located: %d candidate run(s), "
        "longest %d entries, no delta to read",
        len(runs),
        len(runs[0]),
    )
    return None, BUG_TABLE_NO_DELTA_WARNING.format(len(runs[0]))


def _resolve_absolute(
    dump: MemoryDump,
    arch: ArchDefinition,
    layout: _AbsLayout,
    runs: list[list[_AbsSeed]],
    delta: int | None,
) -> tuple[BugTableFacts | None, str | None] | None:
    """Turn a located absolute table into facts, or a no-delta refusal, or None.

    *runs* is every located candidate, longest first. Each is offered to
    `_read_absolute_verbose` until one reads back as source paths, so the table
    is chosen by content, not by length. None means no candidate read back even
    with the delta (a wrong delta, or only coincidental runs), and the caller
    falls through to the remaining layouts.
    """
    if delta is None:
        return _absolute_no_delta_refusal(runs)
    # One memo shared by every candidate: the runs aim at the same string pool.
    paths: dict[int, str | None] = {}
    for rank, seeds in enumerate(runs):
        entries = _read_absolute_verbose(dump, arch, seeds, delta, layout, paths)
        if entries is None:
            continue
        facts = _build_facts(entries, LAYOUT_ABS_VERBOSE, delta)
        logger.debug(
            "__bug_table carve: %d abs_verbose entries, %d files, table phys "
            "%#x (candidate %d of %d, %d located rows)",
            facts.entry_count,
            len(facts.fingerprint),
            facts.table_start,
            rank + 1,
            len(runs),
            len(seeds),
        )
        return facts, None
    return None


# ── relative verbose layout (primary, delta-free) ────────────────────────────


def _carve_relative_verbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    delta: int | None,
    image_window: tuple[int, int] | None,
) -> list[_Entry] | None:
    """Longest run of valid 12-byte relative-verbose entries, or None.

    *image_window* is the caller's resolved kernel-image VA bounds.
    """
    i32 = Struct(arch.struct_format("i"))
    u16 = Struct(arch.struct_format("H"))
    seeds = _collect(
        dump,
        _REL_VERBOSE_SIZE,
        lambda phys, chunk, off: _decode_relative_verbose(
            dump,
            arch,
            phys,
            chunk,
            off,
            i32,
            u16,
            delta,
            image_window,
        ),
    )
    return _longest_run(seeds, _entry_phys_of, _REL_VERBOSE_SIZE, _MIN_RUN)


def _decode_relative_verbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    i32: Struct,
    u16: Struct,
    delta: int | None,
    image_window: tuple[int, int] | None,
) -> _Entry | None:
    """Decode and validate one relative-verbose entry, cheapest gate first."""
    bug_disp = int(i32.unpack_from(chunk, off)[0])
    file_disp = int(i32.unpack_from(chunk, off + 4)[0])
    if bug_disp == 0 or file_disp == 0:
        return None
    line = int(u16.unpack_from(chunk, off + 8)[0])
    flags = int(u16.unpack_from(chunk, off + 10)[0])
    if not (1 <= line <= _MAX_LINE) or flags > _MAX_FLAGS:
        return None
    insn_phys = entry_phys + bug_disp
    if not _insn_in_image(dump, arch, insn_phys, delta, image_window):
        return None
    file_phys = (entry_phys + 4) + file_disp
    path = _read_source_path(dump, file_phys)
    if path is None:
        return None
    return _Entry(entry_phys, insn_phys, file_phys, line, path)


# ── absolute verbose layout (located delta-free, read with a delta) ───────────


def _abs_verbose_layout(arch: ArchDefinition) -> _AbsLayout | None:
    """The `_AbsLayout` for *arch*'s pointer width, or None (never guessed)."""
    return _ABS_VERBOSE_LAYOUTS.get(arch.pointer_size)


def _locate_absolute_verbose(
    dump: MemoryDump, arch: ArchDefinition, image_window: tuple[int, int] | None
) -> tuple[_AbsLayout, list[list[_AbsSeed]]] | None:
    """The shape looked for and every candidate run found, longest first.

    Returns None when nothing is found, on a None *image_window* (every
    ``bug_addr`` would fail it), or for a pointer width with no known shape.
    The layout is returned so the reader uses the shape the sweep used.

    Every run of at least ``_MIN_RUN`` is returned, not just the longest: the
    gates here are structural and cannot see whether ``file`` resolves to a
    string, so a longer coincidental run must not evict a shorter real one
    before `_read_absolute_verbose` checks content.
    """
    if image_window is None:
        return None
    layout = _abs_verbose_layout(arch)
    if layout is None:
        logger.debug(
            "__bug_table absolute layout skipped: no bug_entry shape known "
            "for a %d-byte-pointer architecture",
            arch.pointer_size,
        )
        return None
    seeds = _sweep_absolute_verbose(dump, arch, layout, image_window)
    runs = _all_runs(seeds, _abs_phys_of, layout.entry_size, _MIN_RUN)
    return (layout, runs) if runs else None


def _sweep_absolute_verbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    layout: _AbsLayout,
    image_window: tuple[int, int],
) -> list[_AbsSeed]:
    """Every delta-free-valid absolute entry in the dump, in sweep order.

    The entry leads with a pointer, so entries start on pointer boundaries;
    stepping by 4 would decode a misaligned phantom between real entries.
    """
    ptr = Struct(arch.pointer_format)
    u16 = Struct(arch.struct_format("H"))
    image_lo, image_hi = image_window
    return _collect(
        dump,
        layout.entry_size,
        lambda phys, chunk, off: _decode_absolute_verbose(
            arch, phys, chunk, off, ptr, u16, image_lo, image_hi, layout
        ),
        step=arch.pointer_size,
    )


def _read_absolute_verbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    seeds: list[_AbsSeed],
    delta: int,
    layout: _AbsLayout,
    paths: dict[int, str | None],
) -> list[_Entry] | None:
    """Read each located entry's ``__FILE__`` via *delta*; keep the longest run.

    Only entries whose file pointer reads back as a source path survive, so a
    wrong delta yields no run and the carve declines. *paths* memoises
    `_read_source_path` across candidates, since many entries share one
    ``__FILE__`` string. *seeds* is ascending and spaced ``layout.entry_size``
    apart, so the loop stops early once no chain can still reach ``_MIN_RUN``.
    """
    entries: list[_Entry] = []
    chain = 0
    best_chain = 0
    for index, seed in enumerate(seeds):
        insn_phys = arch.mask_pointer(seed.bug_addr) - delta
        file_phys = arch.mask_pointer(seed.file_va) - delta
        path = _memoised_source_path(dump, file_phys, paths)
        if path is None:
            chain = 0
        else:
            contiguous = bool(entries) and (
                entries[-1].entry_phys + layout.entry_size == seed.entry_phys
            )
            chain = chain + 1 if contiguous else 1
            best_chain = max(best_chain, chain)
            entries.append(_Entry(seed.entry_phys, insn_phys, file_phys, seed.line, path))
        if max(best_chain, chain + (len(seeds) - 1 - index)) < _MIN_RUN:
            return None
    return _longest_run(entries, _entry_phys_of, layout.entry_size, _MIN_RUN)


def _memoised_source_path(
    dump: MemoryDump, file_phys: int, paths: dict[int, str | None]
) -> str | None:
    """`_read_source_path` at *file_phys*, answered from *paths* when seen."""
    if file_phys in paths:
        return paths[file_phys]
    path = _read_source_path(dump, file_phys)
    paths[file_phys] = path
    return path


def _decode_absolute_verbose(
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    ptr: Struct,
    u16: Struct,
    image_lo: int,
    image_hi: int,
    layout: _AbsLayout,
) -> _AbsSeed | None:
    """Decode and validate one absolute-layout entry from its VA ranges alone.

    *image_lo*/*image_hi* are the resolved kernel-image bounds, compared after
    masking as `is_kernel_image_va` would. *layout* supplies the offsets past
    ``bug_addr`` for this pointer width.
    """
    bug_addr = int(ptr.unpack_from(chunk, off)[0])
    file_va = int(ptr.unpack_from(chunk, off + layout.file_off)[0])
    if not image_lo <= arch.mask_pointer(bug_addr) <= image_hi:
        return None
    if not arch.is_kernel_va(file_va):
        return None
    line = int(u16.unpack_from(chunk, off + layout.line_off)[0])
    flags = int(u16.unpack_from(chunk, off + layout.flags_off)[0])
    if not (1 <= line <= _MAX_LINE) or flags > _MAX_FLAGS:
        return None
    return _AbsSeed(entry_phys, bug_addr, file_va, line)


# ── non-verbose relative layout (located, never fingerprinted) ────────────────


def _locate_relative_nonverbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    delta: int | None,
    image_window: tuple[int, int] | None,
) -> list[int] | None:
    """Longest run of non-verbose 8-byte entry starts (physical), or None.

    *image_window* is the caller's resolved kernel-image VA bounds.
    """
    i32 = Struct(arch.struct_format("i"))
    u16 = Struct(arch.struct_format("H"))
    seeds = _collect(
        dump,
        _REL_NONVERBOSE_SIZE,
        lambda phys, chunk, off: _decode_relative_nonverbose(
            dump,
            arch,
            phys,
            chunk,
            off,
            i32,
            u16,
            delta,
            image_window,
        ),
    )
    return _longest_run(seeds, _identity, _REL_NONVERBOSE_SIZE, _MIN_RUN_NONVERBOSE)


def _decode_relative_nonverbose(
    dump: MemoryDump,
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    i32: Struct,
    u16: Struct,
    delta: int | None,
    image_window: tuple[int, int] | None,
) -> int | None:
    """Validate one non-verbose entry: a displacement, small flags, zeroed pad."""
    bug_disp = int(i32.unpack_from(chunk, off)[0])
    if bug_disp == 0:
        return None
    flags = int(u16.unpack_from(chunk, off + 4)[0])
    pad = int(u16.unpack_from(chunk, off + 6)[0])
    if flags > _MAX_FLAGS or pad != 0:
        return None
    insn_phys = entry_phys + bug_disp
    if not _insn_in_image(dump, arch, insn_phys, delta, image_window):
        return None
    return entry_phys


# ── shared primitives ─────────────────────────────────────────────────────────

_T = TypeVar("_T")


def _all_runs(
    items: Sequence[_T],
    phys_of: Callable[[_T], int],
    entry_size: int,
    min_run: int,
) -> list[list[_T]]:
    """Every maximal chain of items spaced exactly *entry_size* apart.

    Items are keyed by physical entry offset. Runs shorter than *min_run* are
    dropped; the rest are ordered longest first, ties by ascending start. A
    caller with a later content check tries them in that order.
    """
    by_phys = _index_by_phys(items, phys_of)
    runs: list[list[_T]] = []
    visited: set[int] = set()
    for start in sorted(by_phys):
        if start in visited:
            continue
        run: list[_T] = []
        p = start
        while p in by_phys:
            visited.add(p)
            run.append(by_phys[p])
            p += entry_size
        if len(run) >= min_run:
            runs.append(run)
    runs.sort(key=lambda run: (-len(run), phys_of(run[0])))
    return runs


def _index_by_phys(items: Sequence[_T], phys_of: Callable[[_T], int]) -> dict[int, _T]:
    """Map each item's physical address to it; the first claimant keeps it."""
    by_phys: dict[int, _T] = {}
    for item in items:
        by_phys.setdefault(phys_of(item), item)
    return by_phys


def _longest_run(
    items: Sequence[_T],
    phys_of: Callable[[_T], int],
    entry_size: int,
    min_run: int,
) -> list[_T] | None:
    """Longest chain of items spaced exactly *entry_size* apart, or None.

    The longest run of at least *min_run* wins, ties going to the lowest start
    (ascending walk plus a strict ``>``), matching the first of `_all_runs`.
    Length is a sound arbiter only where every entry was content-checked as it
    was decoded; where that check comes later, use `_all_runs`.
    """
    by_phys = _index_by_phys(items, phys_of)
    best_start: int | None = None
    best_len = 0
    visited: set[int] = set()
    for start in sorted(by_phys):
        if start in visited:
            continue
        length = 0
        p = start
        while p in by_phys:
            visited.add(p)
            length += 1
            p += entry_size
        if length >= min_run and length > best_len:
            best_start, best_len = start, length
    if best_start is None:
        return None
    return [by_phys[best_start + i * entry_size] for i in range(best_len)]


def _collect(
    dump: MemoryDump,
    frame_size: int,
    decode: Callable[[int, bytes, int], _T | None],
    step: int = _SCAN_STEP,
) -> list[_T]:
    """Every *step*-aligned offset *decode* accepts, capped at ``_MAX_SEEDS``.

    *decode* receives ``(entry_phys, chunk, chunk_offset)`` and returns the
    validated item or None. All-zero chunks are skipped, since every gate
    rejects a zeroed entry. Hitting the cap is logged, so a truncated sweep is
    distinguishable from genuine absence.
    """
    seeds: list[_T] = []
    for base, chunk in iter_scan_chunks(dump, frame_size, step):
        if chunk.count(0) == len(chunk):
            continue
        for off in range(0, len(chunk) - frame_size + 1, step):
            item = decode(base + off, chunk, off)
            if item is not None:
                seeds.append(item)
                if len(seeds) >= _MAX_SEEDS:
                    logger.warning(
                        "table sweep (frame size %d) stopped at the %d-seed "
                        "cap; the scan is truncated, not exhausted",
                        frame_size,
                        _MAX_SEEDS,
                    )
                    return seeds
    return seeds


def _insn_in_image(
    dump: MemoryDump,
    arch: ArchDefinition,
    insn_phys: int,
    delta: int | None,
    image_window: tuple[int, int] | None,
) -> bool:
    """Whether a faulting-instruction physical address is plausible.

    Always requires a mapped physical segment; with a delta, the masked VA must
    also fall in *image_window*, which carries nearly all of the gate's
    discriminating weight. A None window refuses, as `is_kernel_image_va` does.
    """
    if containing_segment(dump, insn_phys) is None:
        return False
    if delta is None:
        return True
    if image_window is None:
        return False
    image_lo, image_hi = image_window
    return image_lo <= arch.mask_pointer(insn_phys + delta) <= image_hi


def _read_source_path(dump: MemoryDump, file_phys: int) -> str | None:
    """Read a kernel source path that STARTS at *file_phys*, or None.

    The byte before *file_phys* must be NUL, so a pointer into the middle of a
    path is rejected rather than read as a truncated tail. The text must then
    pass `_is_source_path`.
    """
    # The NUL probe reads file_phys - 1, which must itself be positive.
    if file_phys <= 1:
        return None
    try:
        if dump.read(file_phys - 1, 1) != b"\x00":
            return None
    except OutOfBoundsError:
        return None
    return read_validated_ascii(dump, file_phys, _MAX_PATH_LEN + 1, _is_source_path)


def _is_source_path(text: str) -> bool:
    """Whether *text* reads as a kernel ``.c``/``.h`` source path."""
    if not (_MIN_PATH_LEN <= len(text) <= _MAX_PATH_LEN):
        return False
    if not (text.endswith(".c") or text.endswith(".h")):
        return False
    return all(char in _PATH_CHARS for char in text)


def _basename(path: str) -> str:
    """The final path component -- portable where a build-root prefix is not."""
    return path.rsplit("/", 1)[-1]


def _entry_phys_of(entry: _Entry) -> int:
    return entry.entry_phys


def _abs_phys_of(seed: _AbsSeed) -> int:
    return seed.entry_phys


def _identity(phys: int) -> int:
    return phys


# ── fact assembly ─────────────────────────────────────────────────────────────


def _build_facts(entries: list[_Entry], layout: str, delta: int | None) -> BugTableFacts:
    """Assemble the public facts from a validated run of verbose entries."""
    fingerprint = frozenset((entry.path, entry.line) for entry in entries)
    basenames = frozenset((_basename(entry.path), entry.line) for entry in entries)
    return BugTableFacts(
        fingerprint=fingerprint,
        basename_fingerprint=basenames,
        digest=_digest(fingerprint),
        entry_count=len(entries),
        layout=layout,
        table_start=entries[0].entry_phys,
        address_to_file=_address_map(entries, delta),
        va_pa_delta=delta,
    )


def _empty_facts(
    layout: str, table_start: int, entry_count: int, delta: int | None
) -> BugTableFacts:
    """Facts for a located-but-unbuildable table: existence without a fingerprint."""
    return BugTableFacts(
        fingerprint=frozenset(),
        basename_fingerprint=frozenset(),
        digest="",
        entry_count=entry_count,
        layout=layout,
        table_start=table_start,
        address_to_file=MappingProxyType({}),
        va_pa_delta=delta,
    )


def _address_map(entries: list[_Entry], delta: int | None) -> Mapping[int, str]:
    """Map each instruction address to its source path.

    Keyed by physical address always, and additionally by virtual address when a
    delta is known, so a later attribution pass can look up either frame.
    """
    mapping: dict[int, str] = {}
    for entry in entries:
        mapping[entry.insn_phys] = entry.path
        if delta is not None:
            mapping[entry.insn_phys + delta] = entry.path
    return MappingProxyType(mapping)


def _digest(fingerprint: frozenset[tuple[str, int]]) -> str:
    """A stable hex SHA-256 over the sorted fingerprint, or "" when empty."""
    if not fingerprint:
        return ""
    hasher = hashlib.sha256()
    for path, line in sorted(fingerprint):
        hasher.update(path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(str(line).encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


# ── __tracepoints_ptrs carve ──────────────────────────────────────────────────

#: Provenance tag for the tracepoint anchors this module resolves, named apart
#: from the bug table's ``PROVENANCE`` because a caller imports both from here.
TRACEPOINTS_PROVENANCE = "__tracepoints_ptrs carve"

#: Tracepoint-array layout names, stable identifiers a caller can branch on
#: without re-deriving the 4.19 boundary each encodes.
TP_LAYOUT_PREL32 = "tp_prel32"
TP_LAYOUT_ABS = "tp_abs"

#: One PREL32 ``__tracepoints_ptrs`` element: a single s32 displacement.
#: Public because the pipeline derives ``__stop___tracepoints_ptrs`` from it.
TP_PREL32_ENTRY_SIZE = 4

#: Consecutive valid elements a candidate ``__tracepoints_ptrs`` must decode
#: before it is believed. Higher than ``_MIN_RUN`` because the per-entry gate is
#: weaker (no source-path read), and a real table holds hundreds to thousands.
_MIN_RUN_TRACEPOINTS = 32

#: Names a delta-assisted pass must validate before its anchors are believed;
#: fewer means the delta is likely wrong, and naming is refused wholesale. The
#: absolute half of a two-part floor; `_gate_named_tracepoints` also requires
#: a majority of the run to name.
_MIN_NAMED_TRACEPOINTS = _MIN_RUN

#: Upper bound on a plausible tracepoint name, in characters.
_MAX_NAME_LEN = 128

#: Recorded when no layout produced a believable ``__tracepoints_ptrs``.
TRACEPOINTS_NOT_FOUND_WARNING = (
    "no __tracepoints_ptrs carved: no run of >= {} consecutive elements "
    "resolving to pointer-aligned tracepoint structs in the kernel image"
)

#: Recorded when a table was located but no delta was available to follow the
#: absolute ``name`` pointers inside its ``struct tracepoint`` targets. Only
#: the PREL32 layout reaches this; the absolute layout needs a delta to run.
TRACEPOINTS_NO_DELTA_WARNING = (
    "__tracepoints_ptrs located ({} entries) but no VA/PA delta to follow "
    "tracepoint name pointers; pass va_pa_delta"
)

#: Recorded when a table was located but its names did not read back as
#: identifiers with the supplied delta -- the wrong-delta symptom.
TRACEPOINTS_BAD_DELTA_WARNING = (
    "__tracepoints_ptrs located ({} entries) but its names did not read back "
    "as identifiers with the supplied delta -- likely a wrong delta; naming "
    "declined"
)


@dataclass(frozen=True)
class TracepointFacts:
    """A ``__tracepoints_ptrs`` carve: named anchors and where the table sits.

    ``anchors`` maps ``__tracepoint_<name>`` to the *runtime* virtual address
    of its ``struct tracepoint`` -- these are not link-frame addresses, and a
    caller comparing them against a de-shifted symbol table de-shifts them
    first. Empty on a located-but-unnamed table (no delta, or a delta the
    names refused), where ``entry_count``, ``layout`` and ``table_start``
    still record what was found. ``layout`` is ``TP_LAYOUT_PREL32`` or
    ``TP_LAYOUT_ABS``; ``table_start`` is a physical dump offset;
    ``va_pa_delta`` is the image's ``VA - PA`` when one was supplied.
    """

    anchors: Mapping[str, int]
    entry_count: int
    layout: str
    table_start: int
    va_pa_delta: int | None


@dataclass(frozen=True)
class _TpSeed:
    """One located ``__tracepoints_ptrs`` element, in a single physical frame.

    ``struct_phys`` is physical for both layouts (the absolute locate grounds
    its pointer through the delta), so naming is layout-independent: runtime
    VA = ``struct_phys + delta``. ``name_va`` caches the struct's first word,
    already read by the locate gate.
    """

    entry_phys: int
    struct_phys: int
    name_va: int


def carve_tracepoint_anchors(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> tuple[TracepointFacts | None, str | None]:
    """Carve ``__tracepoints_ptrs`` into ``__tracepoint_*`` anchors, or decline.

    Returns ``(facts, None)`` when the names validate; ``(facts, warning)``
    with empty ``anchors`` when the table is located but naming is declined;
    ``(None, reason)`` when nothing validated. PREL32 (4.19+) is tried first.
    The absolute layout needs a delta: without one its only gate, an aligned
    kernel-image VA, is also passed by longer arrays such as ``sys_call_table``.
    *config*, *version_hint* and *va_bits* are as for `carve_bug_table`.
    """
    del config  # unused; see docstring
    image_window = arch.kernel_image_va_range(va_bits=va_bits, kernel_version=version_hint)

    prel = _locate_prel32_tracepoints(dump, arch, image_window)
    if prel is not None:
        return _resolve_tracepoints(dump, arch, prel, TP_LAYOUT_PREL32, va_pa_delta)

    if va_pa_delta is not None:
        absolute = _locate_abs_tracepoints(dump, arch, va_pa_delta, image_window)
        if absolute is not None:
            return _resolve_tracepoints(dump, arch, absolute, TP_LAYOUT_ABS, va_pa_delta)

    return None, TRACEPOINTS_NOT_FOUND_WARNING.format(_MIN_RUN_TRACEPOINTS)


def _locate_prel32_tracepoints(
    dump: MemoryDump, arch: ArchDefinition, image_window: tuple[int, int] | None
) -> list[_TpSeed] | None:
    """Longest run of valid PREL32 elements, located with no delta.

    Declines on a None *image_window*, which every element's ``name`` pointer
    test would fail anyway.
    """
    if image_window is None:
        return None
    i32 = Struct(arch.struct_format("i"))
    ptr = Struct(arch.pointer_format)
    image_lo, image_hi = image_window
    seeds = _collect(
        dump,
        TP_PREL32_ENTRY_SIZE,
        lambda phys, chunk, off: _decode_prel32_tracepoint(
            dump, arch, phys, chunk, off, i32, ptr, image_lo, image_hi
        ),
    )
    return _longest_run(seeds, _tp_entry_phys_of, TP_PREL32_ENTRY_SIZE, _MIN_RUN_TRACEPOINTS)


def _decode_prel32_tracepoint(
    dump: MemoryDump,
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    i32: Struct,
    ptr: Struct,
    image_lo: int,
    image_hi: int,
) -> _TpSeed | None:
    """Decode and validate one PREL32 element, cheapest gate first.

    ``struct tracepoint`` leads with a pointer, so a misaligned target is
    rejected before any dump read. *image_lo*/*image_hi* are the resolved
    kernel-image bounds, compared after masking as `is_kernel_image_va` would.
    """
    disp = int(i32.unpack_from(chunk, off)[0])
    if disp == 0:
        return None
    target = entry_phys + disp
    if target <= 0 or target % arch.pointer_size != 0:
        return None
    if containing_segment(dump, target) is None:
        return None
    try:
        first_word = dump.read(target, arch.pointer_size)
    except OutOfBoundsError:
        return None
    name_va = int(ptr.unpack(first_word)[0])
    if not image_lo <= arch.mask_pointer(name_va) <= image_hi:
        return None
    return _TpSeed(entry_phys, target, name_va)


def _locate_abs_tracepoints(
    dump: MemoryDump,
    arch: ArchDefinition,
    delta: int,
    image_window: tuple[int, int] | None,
) -> list[_TpSeed] | None:
    """Longest run of absolute elements whose structs prove out under *delta*.

    The delta lets each candidate's ``struct tracepoint`` be content-checked at
    locate time. Declines on a None *image_window*, which no element survives.
    """
    if image_window is None:
        return None
    ptr = Struct(arch.pointer_format)
    image_lo, image_hi = image_window
    seeds = _collect(
        dump,
        arch.pointer_size,
        lambda phys, chunk, off: _decode_abs_tracepoint(
            dump, arch, phys, chunk, off, ptr, delta, image_lo, image_hi
        ),
        step=arch.pointer_size,
    )
    return _longest_run(seeds, _tp_entry_phys_of, arch.pointer_size, _MIN_RUN_TRACEPOINTS)


def _decode_abs_tracepoint(
    dump: MemoryDump,
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    ptr: Struct,
    delta: int,
    image_lo: int,
    image_hi: int,
) -> _TpSeed | None:
    """Validate one pre-4.19 element by the content it points at.

    An aligned kernel-image VA alone is no gate (every pointer array passes),
    so the candidate must ground through *delta* to a mapped struct whose
    first word, ``name``, is itself a kernel-image VA -- the PREL32 check.
    Arithmetic gates run before any dump read.
    """
    raw_va = int(ptr.unpack_from(chunk, off)[0])
    struct_va = arch.mask_pointer(raw_va)
    if not image_lo <= struct_va <= image_hi:
        return None
    if struct_va % arch.pointer_size != 0:
        return None
    struct_phys = struct_va - delta
    if struct_phys <= 0 or containing_segment(dump, struct_phys) is None:
        return None
    try:
        first_word = dump.read(struct_phys, arch.pointer_size)
    except OutOfBoundsError:
        return None
    name_va = int(ptr.unpack(first_word)[0])
    if not image_lo <= arch.mask_pointer(name_va) <= image_hi:
        return None
    return _TpSeed(entry_phys, struct_phys, name_va)


def _resolve_tracepoints(
    dump: MemoryDump,
    arch: ArchDefinition,
    seeds: Sequence[_TpSeed],
    layout: str,
    delta: int | None,
) -> tuple[TracepointFacts, str | None]:
    """Turn a located run into named anchors, or a located-only refusal.

    Location and naming are separate verdicts: the extent is reported either
    way, and only the names are declined when there is no delta or it fails
    the naming floor.
    """
    count = len(seeds)
    table_start = seeds[0].entry_phys
    if delta is None:
        anchors: dict[str, int] = {}
        warning: str | None = _tracepoints_no_delta(count, layout, table_start)
    else:
        anchors, warning = _gate_named_tracepoints(dump, arch, seeds, layout, delta)
    return (
        TracepointFacts(
            anchors=MappingProxyType(anchors),
            entry_count=count,
            layout=layout,
            table_start=table_start,
            va_pa_delta=delta,
        ),
        warning,
    )


def _tracepoints_no_delta(count: int, layout: str, table_start: int) -> str:
    """Log and word the located-only refusal for a missing delta."""
    logger.debug(
        "__tracepoints_ptrs located: %d %s entries at phys %#x (no delta to name)",
        count,
        layout,
        table_start,
    )
    return TRACEPOINTS_NO_DELTA_WARNING.format(count)


def _gate_named_tracepoints(
    dump: MemoryDump,
    arch: ArchDefinition,
    seeds: Sequence[_TpSeed],
    layout: str,
    delta: int,
) -> tuple[dict[str, int], str | None]:
    """Name the run via *delta*, or decline the names when too few validate.

    The floor is absolute (``_MIN_NAMED_TRACEPOINTS``) and fractional (a
    majority). A real table under a correct delta names nearly every entry,
    while coincidental identifier read-backs in a false table cannot reach a
    majority.
    """
    count = len(seeds)
    table_start = seeds[0].entry_phys
    named = _name_tracepoints(dump, arch, seeds, delta)
    if len(named) < _MIN_NAMED_TRACEPOINTS or 2 * len(named) < count:
        logger.debug(
            "__tracepoints_ptrs located (%d %s entries, phys %#x) but only %d "
            "names validated with delta %#x; naming declined",
            count,
            layout,
            table_start,
            len(named),
            delta,
        )
        return {}, TRACEPOINTS_BAD_DELTA_WARNING.format(count)
    logger.debug(
        "__tracepoints_ptrs carve: %d/%d %s entries named, table phys %#x",
        len(named),
        count,
        layout,
        table_start,
    )
    return named, None


def _name_tracepoints(
    dump: MemoryDump,
    arch: ArchDefinition,
    seeds: Sequence[_TpSeed],
    delta: int,
) -> dict[str, int]:
    """``{"__tracepoint_" + name: struct runtime VA}`` for each seed that names.

    ``name`` is an absolute VA on both layouts, hence the delta. On a duplicate
    name the first seed in the run keeps it.
    """
    anchors: dict[str, int] = {}
    for seed in seeds:
        name_phys = arch.mask_pointer(seed.name_va) - delta
        name = read_validated_ascii(dump, name_phys, _MAX_NAME_LEN + 1, _is_tracepoint_name)
        if name is not None:
            anchors.setdefault("__tracepoint_" + name, seed.struct_phys + delta)
    return anchors


def _is_tracepoint_name(text: str) -> bool:
    """Whether ASCII *text* is a bare C identifier (exact only on ASCII)."""
    return len(text) <= _MAX_NAME_LEN and text.isidentifier()


def _tp_entry_phys_of(seed: _TpSeed) -> int:
    return seed.entry_phys
