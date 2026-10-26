"""Carve the kernel's ``__bug_table`` into a build fingerprint, profile-free.

Every ``BUG()``, ``WARN()`` and ``BUG_ON()`` macro site compiles to a
``struct bug_entry`` in the ``__bug_table`` section, and on a verbose build each
entry records the ``__FILE__`` and ``__LINE__`` of the source line that emitted
it. The set of ``(source_file, line)`` pairs across the whole table is a direct
imprint of the compiled source tree -- it names the exact files, and the exact
lines within them, that this kernel was built from. That identifies a *build*
far more precisely than the banner version string, which two differently
configured kernels of the same release share. This carve reaches that
fingerprint with no BTF, no kallsyms, and -- for the common relative layout --
no page-table translator, which is why it serves the no-metadata cascade where
the rest of the package cannot.

The relative layout is translator-free for the same reason the ``__ksymtab``
carve is (see ``pakunoda.recovery.ksymtab``): the kernel image is physically
contiguous in a dump, and a ``bug_entry`` stores its instruction and file
pointers as PREL32 self-relative displacements -- a signed 32-bit delta from the
field's own address. Self-relative arithmetic that normally runs on virtual
addresses gives the identical answer on physical dump offsets, because the
constant virtual-to-physical delta cancels out of a difference. So a file
pointer resolves to a physical offset that can be read directly, and the
fingerprint needs no delta at all. This PREL32-sweep pattern is shared with
``ksymtab``; a future ``recovery/_prel32.py`` extraction may consolidate the two
sweeps, a decision left to a later /simplify pass.

Three ``bug_entry`` shapes are handled, selected by two kernel config options:

- ``rel_verbose`` (``CONFIG_GENERIC_BUG_RELATIVE_POINTERS`` +
  ``CONFIG_DEBUG_BUGVERBOSE``; the x86-64 and modern arm64 default): 12 bytes,
  two PREL32 displacements then ``line`` and ``flags``. The primary target, and
  fully delta-free.
- ``abs_verbose`` (``CONFIG_GENERIC_BUG_RELATIVE_POINTERS=n``, which on x86 is
  every 32-bit build, the relative pointers being selected only under
  ``X86_64``): two absolute virtual-address pointers then ``line`` and
  ``flags`` -- 24 bytes on LP64 and 12 on ILP32, the only layout here whose
  shape moves with the pointer width, since a PREL32 displacement is a
  ``signed int`` on every machine. The pointers are canonical kernel VAs, so
  the table can be *located* with no delta -- but the file string sits at an
  absolute VA that can only be *read* with a virtual-to-physical delta, so
  with none supplied this carve reports the table's existence and declines
  rather than guess. That deferral is also why this layout, alone of the
  three, keeps every candidate run it locates instead of only the longest: its
  per-entry gates are all structural, so the question of which run is real
  cannot be settled until the delta arrives.
- ``rel_nonverbose`` (``CONFIG_DEBUG_BUGVERBOSE=n``): 8 bytes, one PREL32
  displacement then ``flags`` -- the ``file`` and ``line`` fields are absent
  entirely. There is nothing to fingerprint, so this carve records that a table
  exists and declines the fingerprint, fabricating nothing.

A wrong fingerprint is worse than no fingerprint: it would steer donor selection
to the wrong build with false confidence. So the accept gate is deliberately
strong. An entry is believed only when its file displacement lands on a NUL
byte's far side -- the start of a string, not its middle -- and reads back as a
plausible kernel source path ending in ``.c`` or ``.h``. A run of such entries
is astronomically unlikely to arise from chance, and only a run of at least
``_MIN_RUN`` of them is accepted as a table.

A second, independent carve shares this module's sweep machinery:
``__tracepoints_ptrs``. Every tracepoint compiled into the kernel contributes
one element to that section -- since 4.19 a PREL32 self-relative displacement
to its ``struct tracepoint`` (``CONFIG_HAVE_ARCH_PREL32_RELOCATIONS``, the
x86-64 and arm64 default), before that an absolute pointer. The struct's first
member is ``const char *name``, pointing at a C-identifier literal in the
image's ``.rodata``, so each element yields one ``__tracepoint_<name>`` data
symbol and its runtime virtual address -- anchors a later attribution pass can
pin a symbol table against. The PREL32 layout is *located* with the same
delta-free physical-offset arithmetic as the bug table's relative layouts, but
*naming* a run always takes a virtual-to-physical delta, because the name
pointer inside the struct is an absolute VA on both layouts. With no delta, or
a delta the names refuse, the PREL32 carve records the table's existence and
declines the anchors rather than guess; the absolute layout, whose candidates
cannot be content-checked without a delta, is not attempted at all without one.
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

#: Entry sizes in bytes for the two *relative* layouts, which are the same on
#: every architecture. A PREL32 displacement is a ``signed int`` by definition
#: -- the "32" in the name is the field width, not the machine's -- so neither
#: of these moves with the pointer size, and neither is parameterised. The
#: verbose relative entry is two s32 displacements plus two u16 fields; the
#: non-verbose relative entry is one s32 displacement plus one u16, padded to 8.
_REL_VERBOSE_SIZE = 12
_REL_NONVERBOSE_SIZE = 8

#: The LP64 absolute-layout entry size, kept under the name callers know it by.
#: Unlike the two above, this one *is* width-dependent -- it is two pointers
#: plus two u16 fields padded to a pointer boundary -- so it is one row of
#: `_ABS_VERBOSE_LAYOUTS` rather than a constant the code reads directly.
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

#: Upper bound on a plausible ``bug_entry.flags``. This is intentionally NOT the
#: "< 256" a naive reading suggests: ``BUGFLAG_TAINT(taint)`` shifts a taint
#: index into the high byte (``taint << 8``), so a genuine ``WARN`` site with a
#: taint such as ``TAINT_WARN`` (9) carries ``flags == 0x900`` -- well above 256.
#: Gating at 256 would drop real entries and fragment real tables. Real flags
#: top out near ``0x12FF``; 0x1FFF clears that and still rejects 7/8 of random
#: u16 values.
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

    ``struct bug_entry`` with ``CONFIG_GENERIC_BUG_RELATIVE_POINTERS=n`` is
    ``unsigned long bug_addr; const char *file; unsigned short line;
    unsigned short flags;`` -- two pointers then two u16 fields, the whole
    padded up to the pointer alignment its leading member imposes. Every
    offset but ``bug_addr``'s therefore moves with the pointer width, and so
    does the stride the sweep steps by.
    """

    entry_size: int
    file_off: int
    line_off: int
    flags_off: int


#: Absolute-layout shapes, keyed on pointer size in bytes.
#:
#: The LP64 row is the shape this module has always read. The ILP32 row is
#: what the same four members occupy on i386: ``file`` at 4, ``line`` at 8,
#: ``flags`` at 10, and a 12-byte entry with no tail padding to add, because
#: 12 is already a multiple of the 4-byte alignment.
#:
#: An architecture with no row here does not get a guessed one. That mattered
#: before this table existed: the offsets were written as literals against an
#: 8-byte pointer while the *unpackers* were already parameterised, so on
#: i386 the field named ``file_va`` read four bytes at ``off + 8`` -- the
#: ``line``/``flags`` pair of the entry itself, not a pointer to anything --
#: and the sweep stepped 24 bytes across a 12-byte grid. The two errors
#: compounded into a phase-shifted, role-swapped read of the real table that
#: still produced a long, plausible-looking run: on
#: ``victoria-v8.memdump.img`` the genuine 1095-entry table was reported as
#: 547 entries (``floor(13140 / 24)``) starting four bytes past its true
#: start, of which zero resolved to a source path.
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
    case -- a non-verbose table whose existence is recorded with an empty
    fingerprint. The relative-verbose fingerprint needs no delta; *va_pa_delta*
    is used only to add virtual-address keys to ``address_to_file`` and to read
    the absolute layout's ``__FILE__`` pointers.

    *config* is accepted rather than read -- nothing here is tunable per run --
    so a caller iterating recoveries need not special-case this one's arity.

    *version_hint* is the captured kernel's release. Every layout here gates on
    the kernel-image window -- a faulting instruction is text, and an absolute
    entry's ``bug_addr`` is text -- and on an architecture whose image base
    moved between releases the wrong generation puts real text outside the
    window and loses the whole table. None means the release is unknown, and
    the architecture answers with the lowest of its candidate windows. Lowest,
    not narrowest: both candidates carry the same image reach and are exactly
    as wide as each other, so the choice is safe because either is narrower
    than the union spanning them, not because one is narrower than the other.
    What it leaves is a two-sided error rather than a strictness. On a post-6.6
    arm64 image that window sits a generation too low, so it refuses genuine
    text and loses the table, and it accepts a module address in the same band
    as text. Only a dump publishing neither a release nor a vmcoreinfo note
    carrying a module region reaches either outcome, an Android GKI build being
    the case that actually exists.

    *va_bits* is the other half of that same key. The release picks the
    link-base generation; the width picks the layout the generation sits in,
    and on arm64 they are not interchangeable -- a 39-bit build (Android GKI)
    links its image at ``0xffffffc008000000`` where the 48-bit default sits at
    ``0xffff800008000000``, so a value measured against the wrong width is
    rejected however right the release was. None means "the architecture's
    default width", which is exactly what every caller got before this
    parameter existed.

    The release and the width are turned into that window here and the window,
    not either half of the key, is what travels: this is the frame that holds
    both, the layouts below all want the same one, and re-deriving it inside a
    sweep that visits every pointer-aligned offset of the dump costs 1.63 us per
    offset on arm64 against 0.14 us for a comparison against resolved bounds.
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

    The longest candidate's size is reported because with no delta there
    is no way to tell the candidates apart: the only gate that could is
    the one this refusal exists to say cannot run.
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

    *runs* is every candidate the location step found, ordered longest first.
    Each is offered to `_read_absolute_verbose` until one reads back as source
    paths, so the accepted table is the one whose ``__FILE__`` pointers resolve
    and not merely the one with the most rows. A long run of coincidences no
    longer shadows the real table.

    None means *no* candidate read back as source paths even with the delta --
    a wrong delta, or nothing but coincidental runs -- so the caller falls
    through to the remaining layouts rather than reporting a false table.
    """
    if delta is None:
        return _absolute_no_delta_refusal(runs)
    # One memo for every candidate, not one per candidate: the runs overlap in
    # the string pool they aim at, so a path already probed for a rejected run
    # is answered from the memo when the next run points at it again.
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

    *image_window* is the caller's already-resolved kernel-image bounds, passed
    down in place of the release they were keyed on so that no gate on the
    per-offset path re-derives them.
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
    """The `_AbsLayout` for *arch*'s pointer width, or None when unknown.

    None is a refusal to guess, not a lookup miss to paper over: the field
    offsets follow from member order and the padding the leading pointer's
    alignment forces, so reading them at another width's offsets decodes
    fields that are not the fields named.
    """
    return _ABS_VERBOSE_LAYOUTS.get(arch.pointer_size)


def _locate_absolute_verbose(
    dump: MemoryDump, arch: ArchDefinition, image_window: tuple[int, int] | None
) -> tuple[_AbsLayout, list[list[_AbsSeed]]] | None:
    """The shape looked for and every candidate run found, longest first.

    Returns None when there is nothing to report. The layout travels back with
    the runs because the reader needs the same shape the sweep used, and
    re-deriving it there would be a second chance to disagree.

    Declines outright on a None *image_window*. ``bug_addr`` is the first thing
    every entry is tested on, so an architecture that cannot place its image
    would reject every candidate anyway; refusing here spares a sweep of the
    whole dump on the way to the same answer. It declines the same way on a
    pointer width with no known entry shape.

    Every run of at least ``_MIN_RUN`` is returned, not just the longest one.
    This is the difference between choosing a table because it is long and
    choosing it because it is right, and it is load bearing: the gates
    available here are all delta-free and structural -- a ``bug_addr`` in the
    image window, a canonical ``file`` pointer, a small ``line`` and ``flags``
    -- and none of them can see whether the ``file`` pointer resolves to a
    string. Only `_read_absolute_verbose` can, and it needs the delta this
    step does not have. Returning one run made length the arbiter of a
    question length cannot answer, and a longer wrong run silently evicted a
    shorter right one before any content was ever read. The caller tries these
    in order and lets the first that reads back as source paths win, so length
    now only decides what is *attempted* first.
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

    The absolute entry leads with a pointer, so the struct's alignment is the
    pointer width and its array entries start on pointer boundaries -- stepping
    by 4 like the s32-led relative layouts would decode a misaligned phantom
    between every real entry and admit coincidental runs.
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
    wrong delta -- which turns every pointer into an unreadable offset -- yields
    no run and the carve declines rather than publish a false fingerprint.
    This is the only content-aware gate the absolute layout has, which is why
    the caller feeds it every located candidate rather than only the longest.

    *paths* memoises `_read_source_path` across every candidate the caller
    offers. Each ``BUG()``/``WARN()`` in one ``.c`` file names the same
    ``__FILE__`` string, so a table of a thousand entries aims at a few dozen
    addresses and the unmemoised ladder -- a segment lookup, two dump reads, a
    decode and the character tests -- re-ran per entry.

    *seeds* is one run as `_all_runs` builds them: ascending and spaced exactly
    ``layout.entry_size`` apart. That is what lets the loop count contiguous
    survivors as it goes and stop once the remaining seeds cannot carry any
    chain to ``_MIN_RUN``, which is what `_longest_run` below demands anyway.
    Reading on could only lengthen a chain that is already too short to matter.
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

    *image_lo* and *image_hi* are the caller's resolved kernel-image bounds, and
    the masking `is_kernel_image_va` would have applied is applied here in its
    place. That delegation was affordable when the window was two attribute
    reads; it is not on a sweep visiting every aligned offset of the dump, where
    re-deriving it costs 1.63 us per offset on arm64 against 0.14 us for the
    comparison below.

    *layout* supplies the three offsets past ``bug_addr``. They used to be
    written here as the literals 8, 16 and 18 while *ptr* was already derived
    from ``arch.pointer_format``, so on a 4-byte-pointer dump this function
    read a 4-byte "pointer" from the middle of the entry and called it
    ``file_va``.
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

    *image_window* is the caller's already-resolved kernel-image bounds, carried
    down for the same reason `_carve_relative_verbose` carries them: the gate
    that wants them runs once per candidate entry.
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

    Items are keyed by their physical entry offset; a run is a maximal sequence
    ``p, p + entry_size, p + 2*entry_size, ...`` all present. Processing keys in
    ascending order and marking each walked key visited yields every maximal run
    once. Runs shorter than *min_run* are dropped, and what remains is ordered
    longest first, ties broken by ascending start offset so the result is
    deterministic.

    Returning all of them, rather than only the best, is what lets a caller
    that *can* validate content choose on content while still trying the most
    promising candidate first. `_longest_run` is the degenerate case for the
    callers that have no such check to apply.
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
    offset; a shorter best is refused. This mirrors the run-length acceptance
    in ``ksymtab._sweep``/``_count_run``, re-implemented here rather than
    imported across the module boundary.

    Length is a sound arbiter only where the caller has no content check to
    apply -- the two relative layouts validate each entry as they decode it,
    so a surviving run is already known to be right. Where a content check
    exists but cannot run until later, `_all_runs` keeps the alternatives
    alive instead.

    This is `_all_runs` with everything but the winner thrown away as it goes:
    the same ascending walk over run heads, but only the head and length of the
    best run are retained and only that run is materialised. Ascending starts
    plus a strict ``>`` on length reproduce `_all_runs`'s
    ``(-len(run), phys_of(run[0]))`` ordering exactly -- the first run seen at
    the winning length is the one with the lowest start -- without building a
    list per candidate or sorting them.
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

    The three layouts share this sweep and differ only in their frame size, the
    alignment of their entries (*step*), and what a candidate must be to count:
    *decode* receives ``(entry_phys, chunk, chunk_offset)`` and returns the
    validated item or None, closing over the arch, the precompiled structs and
    the delta its layout needs. An all-zero chunk holds no record -- every
    layout's gate rejects a zeroed entry -- so it is skipped before the decode
    loop, which keeps a sparse multi-GB dump's vast zero regions off the hot
    path (the same guard ``module_list``'s sweep uses). The cap stops a
    pathological dump whose gates match noise from turning the seed list into a
    memory sink, and hitting it is logged so a truncated sweep -- whose runs
    may be clipped short of their real extent -- is distinguishable from
    genuine absence.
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

    Always requires the address to fall inside a mapped physical segment; when a
    delta is known it further requires the virtual address to land in the kernel
    image window, where kernel text lives.

    *image_window* is that window, resolved once by the carve rather than looked
    up here. It matters more than the physical test does: the segment check is
    satisfied by most of the dump, so the window carries the whole
    discriminating weight of this gate whenever a delta exists. A None window
    refuses, exactly as `is_kernel_image_va` does on the same None -- an
    architecture that cannot place its image cannot vouch for an address in it.
    The masking that delegation would have applied is applied below in its
    place, since the comparison is written out here.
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

    The byte before *file_phys* must be a NUL -- the terminator of the previous
    string -- so a displacement landing in the middle of a path is rejected
    rather than yielding a truncated tail. That check is the one step
    `read_validated_ascii` does not cover, so it stays here; the shared ladder
    then requires the path to read as printable ASCII within length bounds,
    contain only source-path characters, and end in ``.c`` or ``.h``. That
    last test is the strong discriminator: a run of these cannot arise from
    chance.
    """
    # <= 1, not <= 0: the preceding-byte probe reads at file_phys - 1, which
    # must itself be a positive physical address.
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
#: Public because the pipeline computes the section's stop bound from it when
#: adopting ``__stop___tracepoints_ptrs``: the size is format-inherent (a
#: 32-bit place-relative offset on every architecture that enables
#: ``CONFIG_HAVE_ARCH_PREL32_RELOCATIONS``), and one definition keeps the carve
#: and the bounds arithmetic from drifting apart.
TP_PREL32_ENTRY_SIZE = 4

#: Consecutive valid elements a candidate ``__tracepoints_ptrs`` must decode
#: before it is believed. Stronger than the bug table's ``_MIN_RUN`` because
#: the per-entry gate is weaker -- a displacement to a pointer-aligned address
#: whose first word is a kernel-image VA, with no source-path read to anchor on
#: -- and a ``CONFIG_TRACEPOINTS`` kernel carries hundreds to thousands of
#: tracepoints, so a real table clears 32 with a wide margin.
_MIN_RUN_TRACEPOINTS = 32

#: Named entries a delta-assisted naming pass must validate before its anchors
#: are believed. Below this the delta is more likely wrong than the table
#: sparse -- a wrong delta shifts every name read into unrelated bytes -- so
#: the naming is refused wholesale rather than published as a partial,
#: low-confidence set. Reuses the bug table's run floor: eight independent
#: C-identifier read-backs is the same past-chance bar. This is the absolute
#: half of a two-part floor; `_resolve_tracepoints` additionally requires a
#: majority of the located run to name.
_MIN_NAMED_TRACEPOINTS = _MIN_RUN

#: Upper bound on a plausible tracepoint name, in characters. A tracepoint
#: name is a bare C identifier, which ``_is_tracepoint_name`` checks with
#: ``str.isidentifier`` -- exact on the ASCII-decoded text it receives -- so
#: this length cap is the one constraint that needs a constant.
_MAX_NAME_LEN = 128

#: Recorded when no layout produced a believable ``__tracepoints_ptrs``.
TRACEPOINTS_NOT_FOUND_WARNING = (
    "no __tracepoints_ptrs carved: no run of >= {} consecutive elements "
    "resolving to pointer-aligned tracepoint structs in the kernel image"
)

#: Recorded when a table was located but no delta was available to follow the
#: absolute ``name`` pointers inside its ``struct tracepoint`` targets. Only
#: the PREL32 layout can reach this: the absolute layout is not attempted at
#: all without a delta (see `carve_tracepoint_anchors`), so a delta-free abs
#: kernel declines as not-found rather than located-but-unnamed.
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

    ``struct_phys`` is PHYSICAL for both layouts: the PREL32 self-relative
    arithmetic lands on dump offsets directly, and the absolute locate -- which
    only runs with a delta in hand -- grounds its pointer through that delta
    before the seed exists. One frame means naming is layout-independent:
    ``runtime VA = struct_phys + delta`` either way. ``name_va`` caches the
    struct's first word, which both locate gates already read to prove the
    candidate points at a real ``struct tracepoint``, so naming never re-reads
    -- the same locate-time caching ``_AbsSeed`` uses for the bug table.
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

    Returns ``(facts, None)`` when the table is located and its names
    validated past the `_resolve_tracepoints` floor; ``(facts, warning)`` when
    the table is located but naming is declined -- no delta to follow the name
    pointers, or a delta under which the names refuse to read back -- with
    ``anchors`` empty and the extent fields real; and ``(None, reason)`` when
    nothing validated. The PREL32 layout (4.19+, the modern default) is tried
    before the pre-4.19 absolute layout.

    The absolute layout is attempted only when a delta is in hand. Without one
    its candidates cannot pass any conclusive memory-content check -- the
    ``struct tracepoint`` behind an absolute pointer is unreadable -- leaving
    only "an aligned kernel-image VA" as a gate, which any longer pointer
    array (pre-4.6 ``kallsyms_addresses``, ``sys_call_table``, initcall
    arrays) satisfies and out-runs in `_longest_run`, publishing a wrong
    extent and later blaming a correct delta when naming fails. Per the
    decline-don't-guess rule the delta-free abs case is not attempted at all;
    with a delta, each abs candidate must prove itself by content, exactly as
    a PREL32 candidate does.

    *config* is accepted rather than read -- nothing here is tunable per run --
    so a caller iterating recoveries need not special-case this one's arity.

    *version_hint* is the captured kernel's release, and it picks the
    generation of the kernel-image window both layouts gate on. A
    ``struct tracepoint``'s ``name`` pointer is the one content check either
    decode makes, so a window drawn for the wrong generation rejects every
    genuine element and the carve declines with the table sitting right there.
    None asks the architecture for the lowest of its candidate windows --
    lowest rather than narrowest, the candidates being equally wide -- and that
    window errs in both directions against the right generation rather than
    being uniformly stricter, as `carve_bug_table` above sets out.

    *va_bits* is the other half of that same key, and it selects the layout the
    generation is read within, as `carve_bug_table` above sets out. None means
    the architecture's default width.

    The release and the width are resolved into that window once here, and it
    is the window that travels down. Both layouts sweep every aligned offset of
    the dump and ask the same question of each, so a per-element derivation
    would pay a kernel-release parse millions of times for an answer that
    cannot change.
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

    Declines outright on a None *image_window*. The ``name`` pointer test is
    the one content check this layout makes, so an architecture that cannot
    place its image would reject every element; refusing here spares a sweep of
    the whole dump on the way to the same answer.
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

    The dump reads come last: a zero displacement and a misaligned or negative
    target (``struct tracepoint`` leads with a pointer, so it is pointer
    aligned) reject 7/8 of random words before any segment lookup, which
    matters on a sweep that visits every 4-aligned offset of a multi-GB dump.

    *image_lo* and *image_hi* are the caller's resolved kernel-image bounds,
    and the masking `is_kernel_image_va` would have applied is applied here in
    its place. Keeping the cheapest gate first only means anything if the
    remaining gates are themselves as cheap as they can be.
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

    Called only with a delta in hand (see `carve_tracepoint_anchors`): the
    delta is what lets each candidate's ``struct tracepoint`` be read and
    content-checked at locate time, mirroring the PREL32 gate.

    Declines outright on a None *image_window*, for the reason
    `_locate_prel32_tracepoints` does: the image test is this layout's first
    gate as well as its last, so no element could survive it.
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

    An aligned kernel-image VA alone is no gate at all -- ``sys_call_table``
    and every other pointer array in the image passes it -- so the candidate
    must ground through *delta* to a mapped physical struct whose first word
    (the ``name`` pointer) is itself a kernel-image VA, exactly the check the
    PREL32 decode makes. The cheap arithmetic gates run before any dump read,
    which matters on a sweep visiting every aligned offset of the dump.

    *image_lo* and *image_hi* are the caller's resolved kernel-image bounds.
    Comparing against them directly is what keeps the first gate the cheapest
    one, and it lets the masking that gate needs be shared with the alignment
    test below instead of being applied twice to the same pointer.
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

    Location and naming are separate verdicts: the run's extent is real either
    way, and only the names are declined when no delta was supplied or the
    supplied one fails the ``_MIN_NAMED_TRACEPOINTS`` floor. Every verdict
    flows through the single ``TracepointFacts`` construction at the bottom,
    differing only in which anchors and which warning it carries, so the
    extent fields cannot drift apart between the three outcomes.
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

    Two-part floor: absolute AND fractional. A genuine table under a
    correct delta names essentially every entry -- every ``struct
    tracepoint`` has a name, and only paging gaps drop a few -- while a
    false table that happens to hold >= _MIN_NAMED_TRACEPOINTS
    coincidental identifier read-backs among thousands of entries
    cannot clear a majority. Eight scattered hits must not publish
    fabricated ``__tracepoint_*`` symbols.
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

    ``struct tracepoint`` leads with ``const char *name``, an absolute VA on
    both layouts -- which is exactly why naming is delta-gated even where
    locating was delta-free. The seed frame makes this layout-independent:
    every seed holds a physical struct address and the cached first word its
    locate gate read, so the runtime VA is ``struct_phys + delta`` and the
    only dump access here is the name-string read itself (the locate decoders
    already precompiled and consumed their pointer structs). The first seed
    claiming a name keeps it: the table proper comes first in the run, so on
    a duplicate the earlier struct is the believable one and a later claimant
    is dropped rather than allowed to overwrite it.
    """
    anchors: dict[str, int] = {}
    for seed in seeds:
        name_phys = arch.mask_pointer(seed.name_va) - delta
        name = read_validated_ascii(dump, name_phys, _MAX_NAME_LEN + 1, _is_tracepoint_name)
        if name is not None:
            anchors.setdefault("__tracepoint_" + name, seed.struct_phys + delta)
    return anchors


def _is_tracepoint_name(text: str) -> bool:
    """Whether *text* reads as a tracepoint name: a bare C identifier.

    The caller has already ASCII-decoded *text*, and on ASCII input
    ``str.isidentifier`` is exactly the wanted gate -- non-empty, non-digit
    first character, identifier characters throughout. (On arbitrary Unicode
    it would admit more, which is why the precondition matters.)
    """
    return len(text) <= _MAX_NAME_LEN and text.isidentifier()


def _tp_entry_phys_of(seed: _TpSeed) -> int:
    return seed.entry_phys
