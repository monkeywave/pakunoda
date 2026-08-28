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
- ``abs_verbose`` (``CONFIG_GENERIC_BUG_RELATIVE_POINTERS=n``): 24 bytes, two
  absolute virtual-address pointers then ``line`` and ``flags``. The pointers
  are canonical kernel VAs, so the table can be *located* with no delta -- but
  the file string sits at an absolute VA that can only be *read* with a
  virtual-to-physical delta, so with none supplied this carve reports the
  table's existence and declines rather than guess.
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
from pakunoda.recovery._reads import containing_segment
from pakunoda.recovery._scan import iter_scan_chunks

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

__all__ = ["BugTableFacts", "carve_bug_table"]

#: Provenance tag for the fingerprint this module resolves, carried to the
#: caller so a reader can tell a ``__bug_table`` carve apart from any other
#: no-metadata recovery.
PROVENANCE = "__bug_table carve"

#: Layout names, stable identifiers a caller can branch on without re-deriving
#: which config option each encodes.
LAYOUT_REL_VERBOSE = "rel_verbose"
LAYOUT_ABS_VERBOSE = "abs_verbose"
LAYOUT_REL_NONVERBOSE = "rel_nonverbose"

#: Entry sizes in bytes, one per layout. The verbose relative entry is two s32
#: displacements plus two u16 fields; the absolute entry is two 64-bit pointers
#: plus two u16 fields padded to a pointer boundary; the non-verbose relative
#: entry is one s32 displacement plus one u16, padded to 8.
_REL_VERBOSE_SIZE = 12
_ABS_VERBOSE_SIZE = 24
_REL_NONVERBOSE_SIZE = 8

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


def carve_bug_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    va_pa_delta: int | None = None,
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
    """
    del config  # unused; see docstring

    relative = _carve_relative_verbose(dump, arch, va_pa_delta)
    if relative is not None:
        facts = _build_facts(relative, LAYOUT_REL_VERBOSE, va_pa_delta)
        logger.debug(
            "__bug_table carve: %d rel_verbose entries, %d files, table phys %#x",
            facts.entry_count, len(facts.fingerprint), facts.table_start,
        )
        return facts, None

    absolute = _locate_absolute_verbose(dump, arch)
    if absolute is not None:
        result = _resolve_absolute(dump, arch, absolute, va_pa_delta)
        if result is not None:
            return result

    nonverbose = _locate_relative_nonverbose(dump, arch, va_pa_delta)
    if nonverbose is not None:
        count, start = len(nonverbose), nonverbose[0]
        logger.debug(
            "__bug_table located but non-verbose: %d entries at phys %#x "
            "(no file/line to fingerprint)", count, start,
        )
        return _empty_facts(LAYOUT_REL_NONVERBOSE, start, count, va_pa_delta), (
            BUG_TABLE_NO_BUGVERBOSE_WARNING.format(count)
        )

    return None, BUG_TABLE_NOT_FOUND_WARNING.format(_MIN_RUN)


def _resolve_absolute(
    dump: MemoryDump,
    arch: ArchDefinition,
    seeds: list[_AbsSeed],
    delta: int | None,
) -> tuple[BugTableFacts | None, str | None] | None:
    """Turn a located absolute table into facts, or a no-delta refusal, or None.

    None means the located run did not read back as source paths even with the
    delta -- a wrong delta or a coincidental run -- so the caller falls through
    to the remaining layouts rather than reporting a false table.
    """
    if delta is None:
        logger.debug(
            "__bug_table (absolute layout) located: %d entries, no delta to read",
            len(seeds),
        )
        return None, BUG_TABLE_NO_DELTA_WARNING.format(len(seeds))
    entries = _read_absolute_verbose(dump, arch, seeds, delta)
    if entries is None:
        return None
    facts = _build_facts(entries, LAYOUT_ABS_VERBOSE, delta)
    logger.debug(
        "__bug_table carve: %d abs_verbose entries, %d files, table phys %#x",
        facts.entry_count, len(facts.fingerprint), facts.table_start,
    )
    return facts, None


# ── relative verbose layout (primary, delta-free) ────────────────────────────


def _carve_relative_verbose(
    dump: MemoryDump, arch: ArchDefinition, delta: int | None
) -> list[_Entry] | None:
    """Longest run of valid 12-byte relative-verbose entries, or None."""
    i32 = Struct(arch.struct_format("i"))
    u16 = Struct(arch.struct_format("H"))
    seeds = _collect(
        dump, _REL_VERBOSE_SIZE,
        lambda phys, chunk, off: _decode_relative_verbose(
            dump, arch, phys, chunk, off, i32, u16, delta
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
    if not _insn_in_image(dump, arch, insn_phys, delta):
        return None
    file_phys = (entry_phys + 4) + file_disp
    path = _read_source_path(dump, file_phys)
    if path is None:
        return None
    return _Entry(entry_phys, insn_phys, file_phys, line, path)


# ── absolute verbose layout (located delta-free, read with a delta) ───────────


def _locate_absolute_verbose(
    dump: MemoryDump, arch: ArchDefinition
) -> list[_AbsSeed] | None:
    """Longest run of absolute-layout entries whose pointers are kernel VAs."""
    u64 = Struct(arch.pointer_format)
    u16 = Struct(arch.struct_format("H"))
    # The absolute entry leads with a pointer, so the struct's alignment is the
    # pointer width and its array entries start on pointer boundaries -- stepping
    # by 4 like the s32-led relative layouts would decode a misaligned phantom
    # between every real entry and admit coincidental runs.
    seeds = _collect(
        dump, _ABS_VERBOSE_SIZE,
        lambda phys, chunk, off: _decode_absolute_verbose(
            arch, phys, chunk, off, u64, u16
        ),
        step=arch.pointer_size,
    )
    return _longest_run(seeds, _abs_phys_of, _ABS_VERBOSE_SIZE, _MIN_RUN)


def _read_absolute_verbose(
    dump: MemoryDump, arch: ArchDefinition, seeds: list[_AbsSeed], delta: int
) -> list[_Entry] | None:
    """Read each located entry's ``__FILE__`` via *delta*; keep the longest run.

    Only entries whose file pointer reads back as a source path survive, so a
    wrong delta -- which turns every pointer into an unreadable offset -- yields
    no run and the carve declines rather than publish a false fingerprint.
    """
    entries: list[_Entry] = []
    for seed in seeds:
        insn_phys = arch.mask_pointer(seed.bug_addr) - delta
        file_phys = arch.mask_pointer(seed.file_va) - delta
        path = _read_source_path(dump, file_phys)
        if path is not None:
            entries.append(_Entry(seed.entry_phys, insn_phys, file_phys, seed.line, path))
    return _longest_run(entries, _entry_phys_of, _ABS_VERBOSE_SIZE, _MIN_RUN)


def _decode_absolute_verbose(
    arch: ArchDefinition,
    entry_phys: int,
    chunk: bytes,
    off: int,
    u64: Struct,
    u16: Struct,
) -> _AbsSeed | None:
    """Decode and validate one absolute-layout entry from its VA ranges alone."""
    bug_addr = int(u64.unpack_from(chunk, off)[0])
    file_va = int(u64.unpack_from(chunk, off + 8)[0])
    if not arch.is_kernel_image_va(bug_addr) or not arch.is_kernel_va(file_va):
        return None
    line = int(u16.unpack_from(chunk, off + 16)[0])
    flags = int(u16.unpack_from(chunk, off + 18)[0])
    if not (1 <= line <= _MAX_LINE) or flags > _MAX_FLAGS:
        return None
    return _AbsSeed(entry_phys, bug_addr, file_va, line)


# ── non-verbose relative layout (located, never fingerprinted) ────────────────


def _locate_relative_nonverbose(
    dump: MemoryDump, arch: ArchDefinition, delta: int | None
) -> list[int] | None:
    """Longest run of non-verbose 8-byte entry starts (physical), or None."""
    i32 = Struct(arch.struct_format("i"))
    u16 = Struct(arch.struct_format("H"))
    seeds = _collect(
        dump, _REL_NONVERBOSE_SIZE,
        lambda phys, chunk, off: _decode_relative_nonverbose(
            dump, arch, phys, chunk, off, i32, u16, delta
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
    if not _insn_in_image(dump, arch, insn_phys, delta):
        return None
    return entry_phys


# ── shared primitives ─────────────────────────────────────────────────────────

_T = TypeVar("_T")


def _longest_run(
    items: Sequence[_T],
    phys_of: Callable[[_T], int],
    entry_size: int,
    min_run: int,
) -> list[_T] | None:
    """Longest chain of items spaced exactly *entry_size* apart, or None.

    Items are keyed by their physical entry offset; a run is a maximal sequence
    ``p, p + entry_size, p + 2*entry_size, ...`` all present. Processing keys in
    ascending order and marking each walked key visited yields every maximal run
    once. The longest run of at least *min_run* wins; a shorter best is refused.
    This mirrors the run-length acceptance in ``ksymtab._sweep``/``_count_run``,
    re-implemented here rather than imported across the module boundary.
    """
    by_phys: dict[int, _T] = {}
    for item in items:
        by_phys.setdefault(phys_of(item), item)
    best: list[_T] = []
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
        if len(run) > len(best):
            best = run
    return best if len(best) >= min_run else None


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
    memory sink.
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
                    return seeds
    return seeds


def _insn_in_image(
    dump: MemoryDump, arch: ArchDefinition, insn_phys: int, delta: int | None
) -> bool:
    """Whether a faulting-instruction physical address is plausible.

    Always requires the address to fall inside a mapped physical segment; when a
    delta is known it further requires the virtual address to land in the kernel
    image window, where kernel text lives.
    """
    if containing_segment(dump, insn_phys) is None:
        return False
    if delta is None:
        return True
    return arch.is_kernel_image_va(insn_phys + delta)


def _read_source_path(dump: MemoryDump, file_phys: int) -> str | None:
    """Read a kernel source path that STARTS at *file_phys*, or None.

    The byte before *file_phys* must be a NUL -- the terminator of the previous
    string -- so a displacement landing in the middle of a path is rejected
    rather than yielding a truncated tail. The path itself must read as printable
    ASCII within length bounds, contain only source-path characters, and end in
    ``.c`` or ``.h``. That last test is the strong discriminator: a run of these
    cannot arise from chance.
    """
    if file_phys <= 0 or containing_segment(dump, file_phys) is None:
        return None
    try:
        if dump.read(file_phys - 1, 1) != b"\x00":
            return None
        raw = dump.read_cstring(file_phys, max_len=_MAX_PATH_LEN + 1)
    except OutOfBoundsError:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if _is_source_path(text) else None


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


def _build_facts(
    entries: list[_Entry], layout: str, delta: int | None
) -> BugTableFacts:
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
