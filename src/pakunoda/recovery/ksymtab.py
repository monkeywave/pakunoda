"""Carve the kernel's ``__ksymtab`` exported-symbol table, profile-free.

A ``CONFIG_KALLSYMS=n`` kernel strips the kallsyms name table this package
otherwise leans on, and a pre-BTF kernel carries no BTF either -- yet every
such kernel still exports symbols to its modules, and the machinery that
records those exports survives both cuts. ``__ksymtab_strings`` is a dense run
of NUL-separated C identifiers in ``.rodata``, and ``__ksymtab`` is an array of
``struct kernel_symbol`` a few megabytes ahead of it in the same section, each
entry naming one export and its address. Neither depends on kallsyms, on BTF,
or on a working page-table translator, which is exactly why this carve reaches
kernels the rest of the package cannot.

The carve is translator-free because the kernel image is physically contiguous
in a memory dump. The modern ``struct kernel_symbol`` stores its value and name
as PREL32 self-relative offsets -- a signed 32-bit delta from the offset
field's own address -- and self-relative arithmetic that normally runs on
virtual addresses gives the identical answer on physical dump offsets, since
the constant virtual-to-physical delta cancels out of a difference. So the
table can be *found* with no knowledge of where the kernel is mapped: an entry
is real when its resolved name offset lands exactly on a token boundary inside
the strings blob and its value offset points into the kernel image.

Three historical layouts of ``struct kernel_symbol`` are decoded, and the one
giving the longest run of consecutive valid entries wins:

- ``abs64`` (< 4.19): two absolute pointers, ``{ unsigned long value; const
  char *name; }``, entry size two pointers. Both fields are absolute virtual
  addresses, so testing a name against the physical strings blob needs the
  image's virtual-to-physical delta -- which this carve self-derives, by
  assuming a candidate's name address maps to some token and keeping the delta
  only if it makes a whole run of entries land on token boundaries.
- ``prel32_v2`` (4.19-5.3): two ``s32`` PREL32 offsets, entry size 8.
- ``prel32_v3`` (5.4+): three ``s32`` PREL32 offsets, entry size 12, the third
  a namespace offset that may be zero.

Producing the final ``{name: address}`` mapping is a separate question from
finding the table, and only the ``abs64`` layout answers it for free. The two
PREL32 layouts locate the table without a delta but cannot name a virtual
address without one, so when no ``va_pa_delta`` is supplied this module records
that the table exists -- its extent and entry count -- and declines to emit
symbols rather than guess an address it cannot stand behind.

Having a delta is not the same as having the right one, and a wrong delta is
worse than none: it names something. A delta that folds many entries onto a
single token satisfies every per-entry test while spelling one symbol, so the
run length that admits a table cannot also be what admits its names. Naming is
published only when the distinct names actually read back clear an absolute and
a fractional floor (``_naming_is_sufficient``), and a refuted delta takes the
whole candidate down with it whenever the run's own location was computed
through that delta in the first place (``_extent_rests_on_delta``).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from struct import Struct
from struct import error as struct_error
from typing import TYPE_CHECKING

from pakunoda.arch.base import ScanRegion
from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

__all__ = ["KsymtabFacts", "carve_ksymtab"]

#: Provenance tag for symbols this module resolves, carried into the ISF so a
#: reader can tell a ``__ksymtab`` carve apart from kallsyms or BTF.
PROVENANCE = "__ksymtab carve"

#: Layout names, stable identifiers a caller can branch on without re-deriving
#: the version boundary each encodes.
LAYOUT_ABS64 = "abs64"
LAYOUT_PREL32_V2 = "prel32_v2"
LAYOUT_PREL32_V3 = "prel32_v3"

#: Near-universal exported-symbol names, each framed by NULs so a hit lands on
#: a token boundary rather than inside a longer identifier. One ``scan_patterns``
#: alternation over all of them is ~2.5x faster than one pass per name.
_STRINGS_ANCHORS = (
    b"\x00jiffies\x00",
    b"\x00printk\x00",
    b"\x00_printk\x00",  # printk was renamed _printk around 5.15
    b"\x00system_wq\x00",
    b"\x00__stack_chk_fail\x00",
    b"\x00kmalloc_caches\x00",
    b"\x00module_layout\x00",
)

#: The bytes a ``__ksymtab_strings`` token is built from: C identifier
#: characters plus the dot that appears in names like ``.text``. NUL separates
#: tokens; two in a row ends the blob.
_TOKEN_BYTE = rb"[A-Za-z0-9_.]"

#: One maximal dense run of ``token\x00`` pairs -- a ``__ksymtab_strings`` blob.
_BLOB_RE = re.compile(rb"(?:" + _TOKEN_BYTE + rb"+\x00)+")

#: A blob with fewer distinct tokens than this is too small to be the export
#: string table and is more likely a coincidental ASCII run.
_MIN_TOKENS = 64

#: Consecutive valid entries a candidate ``__ksymtab`` must decode before it is
#: believed. Eight self-consistent PREL32 hits onto token boundaries is far past
#: what random bytes produce.
_MIN_RUN = 8

#: Distinct export names a located run must actually spell before its naming is
#: published. This is the absolute half of the two-part floor in
#: ``_naming_is_sufficient``; the fractional half lives there too. Deliberately
#: its own constant and not an alias of ``_MIN_RUN``: one is how much evidence
#: makes a table real, the other is how much makes its *names* real, and moving
#: either must not silently move the other.
_MIN_NAMED_EXPORTS = 8

#: How far before the strings blob to search for the table. ``__ksymtab`` sits a
#: few megabytes ahead of ``__ksymtab_strings`` in the same ``.rodata``.
_TABLE_SEARCH_BACK = 16 << 20

#: Half-width of the window read to expand a strings-anchor hit into its blob.
_BLOB_RADIUS = 4 << 20

#: Candidate table starts are stepped by this; a ``s32`` field is 4-aligned and
#: the ``abs64`` sweep tightens to pointer alignment on top of it.
_SCAN_STEP = 4


@dataclass(frozen=True)
class KsymtabFacts:
    """What one ``__ksymtab`` carve yielded, and how much of it could be named.

    ``symbols`` is ``{export_name: value_va}`` when a virtual-to-physical delta
    was available (self-derived on ``abs64``, or passed in on a PREL32 layout)
    and empty otherwise. An empty mapping with a positive ``entry_count`` means
    the table was located but not named, which happens for two different reasons
    that the shape alone does not separate: either no delta was available at all
    (``KSYMTAB_NO_DELTA_WARNING``, ``va_pa_delta`` None), or one was available
    and its naming was refused (``KSYMTAB_BAD_DELTA_WARNING``, ``va_pa_delta``
    set to that refused delta). The accompanying reason string is what tells
    them apart. ``layout`` is one of ``LAYOUT_ABS64``, ``LAYOUT_PREL32_V2``,
    ``LAYOUT_PREL32_V3``. The ``strings_*`` and ``table_start`` fields are
    physical dump offsets; ``va_pa_delta`` is the image's ``VA - PA``, echoed
    back from the caller rather than endorsed on the refused outcome.
    """

    symbols: Mapping[str, int]
    entry_count: int
    layout: str
    strings_start: int
    strings_end: int
    table_start: int
    va_pa_delta: int | None


#: Recorded when no ``__ksymtab_strings`` blob was found to anchor the carve.
KSYMTAB_NO_STRINGS_WARNING = (
    "no __ksymtab_strings blob found (need >= {} tokens)"
)

#: Recorded when the strings blob was found but no ``__ksymtab`` array decoded
#: a long enough run of valid entries before it.
KSYMTAB_NO_TABLE_WARNING = (
    "no __ksymtab array found before strings blob (need >= {} consecutive entries)"
)

#: Recorded when a PREL32 ``__ksymtab`` was found but no delta was available to
#: turn its self-relative offsets into virtual addresses.
KSYMTAB_NO_DELTA_WARNING = (
    "__ksymtab found ({} entries, {} layout) but no VA/PA delta to name symbols; "
    "pass va_pa_delta"
)

#: Recorded when a located table's names are refused but its location did not
#: rest on the refused delta -- a PREL32 run, whose names resolve self-relatively
#: (``_extent_rests_on_delta``). A naming refusal, not a location refusal.
KSYMTAB_BAD_DELTA_WARNING = (
    "__ksymtab found ({} entries, {} layout) but the supplied delta named only "
    "{} distinct symbols; naming declined"
)

#: Recorded when the delta that failed the naming floor is also the one the run
#: was located through, so extent, layout and delta are one refuted hypothesis
#: and nothing at all is published.
KSYMTAB_UNSOUND_DELTA_WARNING = (
    "__ksymtab candidate ({} entries, {} layout) rejected: the delta its location "
    "rests on named only {} distinct symbols"
)


@dataclass(frozen=True)
class _StringsBlob:
    """A located ``__ksymtab_strings`` run: its extent and its token boundaries.

    The same boundaries are carried in two shapes because two callers need two
    different things from them: ``token_starts`` answers the hot per-entry
    membership test in O(1), while ``ordered_token_starts`` gives the delta
    search a stable ascending walk. Both are built once, from one set, in
    ``_blob_from_run``.
    """

    start: int
    end: int
    token_starts: frozenset[int]
    ordered_token_starts: tuple[int, ...]


@dataclass(frozen=True)
class _TableMatch:
    """The best ``__ksymtab`` candidate: where it starts, its layout, its length."""

    table_start: int
    layout: str
    entry_size: int
    entry_count: int
    delta: int | None


def carve_ksymtab(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    va_pa_delta: int | None = None,
) -> tuple[KsymtabFacts | None, str | None]:
    """Carve ``__ksymtab`` and return its exported symbols, or decline.

    Returns ``(facts, None)`` on a fully resolved table and ``(None, reason)``
    when nothing validated or when what validated was refuted. Two partial
    outcomes return ``(facts, reason)`` with ``symbols`` empty, reporting a
    table's existence without naming it: ``KSYMTAB_NO_DELTA_WARNING`` for a
    PREL32 table located without a delta, and ``KSYMTAB_BAD_DELTA_WARNING`` for
    one located under a supplied delta whose names failed the floor
    (``_decline_naming``).

    *config* is accepted rather than read -- nothing here is tunable per run --
    so a caller iterating recoveries need not special-case this one's arity.
    """
    del config  # unused; see docstring
    blob = _locate_strings_blob(dump, arch)
    if blob is None:
        return None, KSYMTAB_NO_STRINGS_WARNING.format(_MIN_TOKENS)

    segment = containing_segment(dump, blob.start)
    match = _locate_table(dump, arch, blob, segment, va_pa_delta)
    if match is None:
        return None, KSYMTAB_NO_TABLE_WARNING.format(_MIN_RUN)

    if match.delta is None:
        logger.debug(
            "__ksymtab found: %d entries, %s, phys %#x (no delta to name symbols)",
            match.entry_count, match.layout, match.table_start,
        )
        return _facts(match, blob, {}), KSYMTAB_NO_DELTA_WARNING.format(
            match.entry_count, match.layout,
        )

    symbols = _emit_symbols(dump, arch, match)
    if not _naming_is_sufficient(len(symbols), match.entry_count):
        return _decline_naming(
            match, blob, symbols, delta_supplied=va_pa_delta is not None
        )
    logger.debug(
        "__ksymtab carve: %d/%d %s entries named, delta %#x, table phys %#x",
        len(symbols), match.entry_count, match.layout, match.delta, match.table_start,
    )
    return _facts(match, blob, symbols), None


def _decline_naming(
    match: _TableMatch,
    blob: _StringsBlob,
    symbols: Mapping[str, int],
    *,
    delta_supplied: bool,
) -> tuple[KsymtabFacts | None, str]:
    """Refuse a naming that fails the floor, keeping only what stands alone.

    How much survives is decided by ``_extent_rests_on_delta``. A run whose own
    location was computed through the refuted delta is one hypothesis with it,
    so extent, layout and delta fall together and nothing is published. A run
    that reached the floor on evidence the delta never touched keeps its extent,
    and only its names are withdrawn.
    """
    rests_on_delta = _extent_rests_on_delta(match, delta_supplied=delta_supplied)
    logger.debug(
        "__ksymtab naming declined: %d %s entries at phys %#x named only %d "
        "distinct symbols under delta %#x (location rests on it: %s)",
        match.entry_count, match.layout, match.table_start, len(symbols),
        match.delta or 0, rests_on_delta,
    )
    if rests_on_delta:
        return None, KSYMTAB_UNSOUND_DELTA_WARNING.format(
            match.entry_count, match.layout, len(symbols),
        )
    return _facts(match, blob, {}), KSYMTAB_BAD_DELTA_WARNING.format(
        match.entry_count, match.layout, len(symbols),
    )


def _extent_rests_on_delta(match: _TableMatch, *, delta_supplied: bool) -> bool:
    """Whether *match*'s location was itself computed through *match*'s delta.

    This, and not where the delta came from, is the axis on which a refuted
    naming does or does not take the whole table down with it. A self-derived
    delta and its run are one hypothesis -- the run is what confirmed the delta
    -- so the run can never outlive it. Under a *supplied* delta the answer is
    the layout, because the layouts differ in whether any evidence for the table
    bypassed the delta at all. An ``abs64`` entry's name resolves as
    ``name_va - delta`` before it is tested against the token set
    (``_abs64_decoder``), so every hit the run is made of passed through the
    delta and none of it survives the delta's refusal. A PREL32 entry's name
    resolves self-relatively (``_prel32_decoder``) and never sees the delta, so
    each admitted entry leaves one delta-free fact behind it: its name offset
    landed exactly on a token boundary.

    That delta-free fact is the whole of what survives, and it is less than "the
    extent is real". A supplied delta still reaches a PREL32 run through the
    other half of the gate, where ``_value_gate`` tests ``value_phys + delta``
    against the kernel-image window, so the delta decided which entries were
    admitted and, through ``_sweep``'s longest-run tie-break, which start won.
    The table's *existence* rests on evidence the delta never touched; its
    reported *extent* is only as good as the refuted delta made it.
    """
    return not delta_supplied or match.layout == LAYOUT_ABS64


def _facts(
    match: _TableMatch, blob: _StringsBlob, symbols: Mapping[str, int]
) -> KsymtabFacts:
    """Assemble the public facts from a table match and its resolved symbols."""
    return KsymtabFacts(
        symbols=symbols,
        entry_count=match.entry_count,
        layout=match.layout,
        strings_start=blob.start,
        strings_end=blob.end,
        table_start=match.table_start,
        va_pa_delta=match.delta,
    )


# ── strings-blob location ────────────────────────────────────────────────────


def _locate_strings_blob(
    dump: MemoryDump, arch: ArchDefinition
) -> _StringsBlob | None:
    """Find a ``__ksymtab_strings`` blob via its anchor names, or None.

    The first anchor hit that expands into a blob of at least ``_MIN_TOKENS``
    distinct tokens wins; the strings table is unique in a kernel image, so the
    first sufficiently dense blob is the one.
    """
    del arch  # anchors are ASCII, identical on every architecture
    regions = [
        ScanRegion(start=start, end=end, alignment=1, description="ksymtab_strings")
        for start, end in dump.format.physical_ranges()
    ]
    hits = dump.scan_patterns(_STRINGS_ANCHORS, regions, max_results=64)
    for hit in hits:
        blob = _expand_blob(dump, hit)
        if blob is not None and len(blob.token_starts) >= _MIN_TOKENS:
            return blob
    return None


def _expand_blob(dump: MemoryDump, hit: int) -> _StringsBlob | None:
    """Grow an anchor hit into the dense token run that contains it, or None.

    The anchor matches at a leading NUL, so the token it framed begins one byte
    later; the returned blob is the maximal ``token\\x00`` run spanning that
    token, with a physical offset recorded for every token start inside it.
    """
    segment = containing_segment(dump, hit)
    if segment is None:
        return None
    seg_start, seg_end = segment
    win_start = max(seg_start, hit - _BLOB_RADIUS)
    win_end = min(seg_end, hit + _BLOB_RADIUS)
    window = dump.read(win_start, win_end - win_start)

    token_rel = (hit - win_start) + 1  # the anchor's own token, past its NUL
    for run in _BLOB_RE.finditer(window):
        if run.start() <= token_rel < run.end():
            return _blob_from_run(window, win_start, run.start(), run.end())
    return None


def _blob_from_run(
    window: bytes, win_start: int, run_start: int, run_end: int
) -> _StringsBlob:
    """Build a ``_StringsBlob`` from one matched dense run within *window*."""
    starts: set[int] = {win_start + run_start}
    for nul_rel in _iter_nul_positions(window, run_start, run_end):
        next_start = nul_rel + 1
        if next_start < run_end:
            starts.add(win_start + next_start)
    ordered = tuple(sorted(starts))
    return _StringsBlob(
        start=win_start + run_start,
        end=win_start + run_end,
        token_starts=frozenset(ordered),
        ordered_token_starts=ordered,
    )


def _iter_nul_positions(window: bytes, start: int, end: int) -> list[int]:
    """Window-relative offsets of every NUL separator inside ``[start, end)``."""
    positions: list[int] = []
    pos = window.find(b"\x00", start, end)
    while pos != -1:
        positions.append(pos)
        pos = window.find(b"\x00", pos + 1, end)
    return positions


# ── table location ───────────────────────────────────────────────────────────


def _locate_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    segment: tuple[int, int] | None,
    va_pa_delta: int | None,
) -> _TableMatch | None:
    """Find the ``__ksymtab`` array before *blob*, best layout by longest run."""
    if segment is None:
        return None
    seg_start, _ = segment
    search_start = max(seg_start, blob.start - _TABLE_SEARCH_BACK)
    span = blob.start - search_start
    if span <= 0:
        return None
    try:
        buf = dump.read(search_start, span)
    except OutOfBoundsError:
        return None

    best: _TableMatch | None = None
    for match in _candidate_tables(arch, buf, search_start, blob, segment, va_pa_delta):
        if best is None or match.entry_count > best.entry_count:
            best = match
    return best


def _candidate_tables(
    arch: ArchDefinition,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    va_pa_delta: int | None,
) -> list[_TableMatch]:
    """Best ``_TableMatch`` for each of the three layouts, where one validated."""
    i32 = Struct(arch.struct_format("i"))
    ptr = Struct(arch.pointer_format)
    candidates = (
        _best_prel32(LAYOUT_PREL32_V3, 12, arch, i32, buf, base, blob, segment, va_pa_delta),
        _best_prel32(LAYOUT_PREL32_V2, 8, arch, i32, buf, base, blob, segment, va_pa_delta),
        _best_abs64(arch, ptr, buf, base, blob, segment, va_pa_delta),
    )
    return [match for match in candidates if match is not None]


def _best_prel32(
    layout: str,
    entry_size: int,
    arch: ArchDefinition,
    i32: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    delta: int | None,
) -> _TableMatch | None:
    """Longest validated run for a PREL32 layout, swept over aligned starts."""
    decode = _prel32_decoder(i32, buf, base, delta)
    value_ok = _value_gate(segment, arch)
    return _sweep(buf, base, entry_size, _SCAN_STEP, layout, decode, value_ok, blob, delta)


def _best_abs64(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    delta: int | None,
) -> _TableMatch | None:
    """Longest validated ``abs64`` run, using a passed or self-derived delta."""
    entry_size = arch.pointer_size * 2
    if delta is not None:
        decode = _abs64_decoder(ptr, buf, base, delta)
        value_ok = _value_gate(segment, arch)
        return _sweep(
            buf, base, entry_size, arch.pointer_size, LAYOUT_ABS64,
            decode, value_ok, blob, delta,
        )
    return _abs64_self_derive(arch, ptr, buf, base, blob, segment, entry_size)


def _sweep(
    buf: bytes,
    base: int,
    entry_size: int,
    step: int,
    layout: str,
    decode: _Decoder,
    value_ok: _ValueGate,
    blob: _StringsBlob,
    delta: int | None,
) -> _TableMatch | None:
    """Return the highest-count validated run over all aligned starts, or None."""
    best: _TableMatch | None = None
    for offset in range(0, len(buf) - entry_size + 1, step):
        count = _count_run(base + offset, entry_size, decode, value_ok, blob)
        if count >= _MIN_RUN and (best is None or count > best.entry_count):
            best = _TableMatch(base + offset, layout, entry_size, count, delta)
    return best


def _count_run(
    start_p: int,
    entry_size: int,
    decode: _Decoder,
    value_ok: _ValueGate,
    blob: _StringsBlob,
) -> int:
    """Count consecutive entries from *start_p* whose name and value validate."""
    count = 0
    p = start_p
    while True:
        decoded = decode(p)
        if decoded is None:
            break
        name_phys, value_phys, value_va = decoded
        if name_phys not in blob.token_starts or not value_ok(value_phys, value_va):
            break
        count += 1
        p += entry_size
    return count


# ── the naming floor ─────────────────────────────────────────────────────────


def _naming_is_sufficient(named: int, entry_count: int) -> bool:
    """Whether *named* distinct symbols is enough to publish for *entry_count*.

    Two parts, absolute and fractional, because each catches a shape the other
    misses. A genuine ``__ksymtab`` under a correct delta names essentially every
    entry -- the kernel gives every export a unique name, and only a paging gap
    drops one -- so a majority is a bar a real table clears trivially. A wrong
    delta fails it in either of the two ways a wrong delta fails: it collapses
    many entries onto one token, which deflates *named* against a long run, or
    it scatters a handful of coincidental hits, which never reaches
    ``_MIN_NAMED_EXPORTS`` at all. Fifteen entries spelling one name is the
    shape that once published a glibc symbol into a kernel profile.
    """
    return named >= _MIN_NAMED_EXPORTS and 2 * named >= entry_count


def _distinct_name_starts(
    start_p: int, count: int, entry_size: int, decode: _Decoder
) -> int:
    """Distinct token starts that *count* entries from *start_p* resolve to.

    This is an upper bound on how many distinct names those entries can spell:
    two entries pointing at one token always spell one name, while two entries
    pointing at different tokens may still spell the same identifier when the
    blob repeats it. The bound is therefore safe to *reject* on and never safe
    to accept on, which is exactly how it is used -- as a pure-arithmetic
    pre-filter during the delta search, where reading each name back from the
    dump would put an I/O round trip inside a hypothesis loop. The authority
    remains the count of names ``_emit_symbols`` really produces.
    """
    starts: set[int] = set()
    p = start_p
    for _ in range(count):
        decoded = decode(p)
        if decoded is None:
            break
        starts.add(decoded[0])
        p += entry_size
    return len(starts)


# ── entry decoders and gates ─────────────────────────────────────────────────

#: A decoded entry: (name_phys, value_phys, value_va). ``value_va`` is None when
#: no delta is known, leaving the value gate with only the physical half to test.
_Decoded = tuple[int, int, "int | None"]
_Decoder = Callable[[int], "_Decoded | None"]
_ValueGate = Callable[[int, "int | None"], bool]


def _prel32_decoder(i32: Struct, buf: bytes, base: int, delta: int | None) -> _Decoder:
    """A decoder for PREL32 entries reading from *buf* addressed at *base*."""
    def decode(p: int) -> _Decoded | None:
        i = p - base
        try:
            value_off = i32.unpack_from(buf, i)[0]
            name_off = i32.unpack_from(buf, i + 4)[0]
        except struct_error:
            return None
        value_phys = p + value_off
        name_phys = (p + 4) + name_off
        value_va = None if delta is None else value_phys + delta
        return name_phys, value_phys, value_va
    return decode


def _abs64_decoder(ptr: Struct, buf: bytes, base: int, delta: int) -> _Decoder:
    """A decoder for absolute-pointer entries, resolving name/value via *delta*."""
    def decode(p: int) -> _Decoded | None:
        i = p - base
        try:
            value_va = int(ptr.unpack_from(buf, i)[0])
            name_va = int(ptr.unpack_from(buf, i + ptr.size)[0])
        except struct_error:
            return None
        return name_va - delta, value_va - delta, value_va
    return decode


def _value_gate(segment: tuple[int, int], arch: ArchDefinition) -> _ValueGate:
    """Return the value-plausibility test, applying every constraint available.

    An export value must satisfy both of the things that are knowable about it,
    not whichever one is cheaper to reach. It must land inside the dump segment
    that carries the kernel image -- the image is physically contiguous with the
    ``.rodata`` this carve anchored on, so a value outside that segment is not
    an export address -- and, when a delta makes its virtual address knowable,
    that address must fall in the kernel image window. The known-delta case used
    to test only the virtual half, which let a self-derived delta place every
    export outside real memory unchallenged.
    """
    seg_start, seg_end = segment

    def gate(value_phys: int, value_va: int | None) -> bool:
        if not seg_start <= value_phys < seg_end:
            return False
        return value_va is None or arch.is_kernel_image_va(value_va)
    return gate


# ── abs64 self-derivation ────────────────────────────────────────────────────


def _abs64_self_derive(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    entry_size: int,
) -> _TableMatch | None:
    """Find an ``abs64`` table and its delta together, with no delta supplied.

    A candidate's first entry names an absolute VA; that VA must map to *some*
    token in the blob, so each token offers a delta hypothesis. A hypothesis is
    kept only when it makes a whole ``_MIN_RUN`` of entries land on token
    boundaries -- validating the layout and yielding the delta at once.
    """
    best: _TableMatch | None = None
    for offset in range(0, len(buf) - entry_size + 1, arch.pointer_size):
        first = _read_abs64_first(ptr, buf, offset)
        if first is None:
            continue
        value_va, name_va = first
        if not arch.is_kernel_image_va(value_va) or not arch.is_kernel_va(name_va):
            continue
        found = _derive_delta_run(
            arch, ptr, buf, base, base + offset, name_va, blob, segment, entry_size
        )
        if found is not None and (best is None or found.entry_count > best.entry_count):
            best = found
    return best


def _read_abs64_first(ptr: Struct, buf: bytes, offset: int) -> tuple[int, int] | None:
    """The (value_va, name_va) of an ``abs64`` entry at *offset*, or None if short."""
    try:
        value_va = int(ptr.unpack_from(buf, offset)[0])
        name_va = int(ptr.unpack_from(buf, offset + ptr.size)[0])
    except struct_error:
        return None
    return value_va, name_va


def _derive_delta_run(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    base: int,
    start_p: int,
    name_va: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    entry_size: int,
) -> _TableMatch | None:
    """Try each token as the first entry's name, keeping the first sound run.

    Tokens are walked in ascending physical order, so "first" names a property
    of the image rather than of set iteration; the winner no longer depends on
    the blob's whole token population. Ascending order is not chosen because low
    addresses are better hypotheses -- among hypotheses that survive the gates
    the choice is arbitrary -- but because an arbitrary choice must still be the
    same one on every run.

    Reaching ``_MIN_RUN`` is necessary and not sufficient. A delta that folds
    every entry onto one token makes an arbitrarily long run of entries that all
    "validate", so a surviving hypothesis must additionally be able to name what
    it found; ``_distinct_name_starts`` bounds that without touching the dump.
    """
    value_ok = _value_gate(segment, arch)
    for token in blob.ordered_token_starts:
        delta = name_va - token
        decode = _abs64_decoder(ptr, buf, base, delta)
        count = _count_run(start_p, entry_size, decode, value_ok, blob)
        if count < _MIN_RUN:
            continue
        named = _distinct_name_starts(start_p, count, entry_size, decode)
        if not _naming_is_sufficient(named, count):
            continue
        return _TableMatch(start_p, LAYOUT_ABS64, entry_size, count, delta)
    return None


# ── symbol emission ──────────────────────────────────────────────────────────


def _emit_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    match: _TableMatch,
) -> dict[str, int]:
    """Read each entry's name string and pair it with its value VA."""
    assert match.delta is not None  # emission only runs with a known delta
    decode = _entry_decoder(arch, buf_for=dump, match=match)
    symbols: dict[str, int] = {}
    p = match.table_start
    for _ in range(match.entry_count):
        decoded = decode(p)
        if decoded is None:
            break
        name_phys, _value_phys, value_va = decoded
        name = _read_token(dump, name_phys)
        if name is not None and value_va is not None:
            symbols[name] = value_va
        p += match.entry_size
    return symbols


def _entry_decoder(
    arch: ArchDefinition,
    *,
    buf_for: MemoryDump,
    match: _TableMatch,
) -> _Decoder:
    """Rebuild the winning layout's decoder over a fresh read of the table span."""
    span = match.entry_size * match.entry_count
    buf = buf_for.read(match.table_start, span)
    base = match.table_start
    if match.layout == LAYOUT_ABS64:
        assert match.delta is not None
        return _abs64_decoder(Struct(arch.pointer_format), buf, base, match.delta)
    return _prel32_decoder(Struct(arch.struct_format("i")), buf, base, match.delta)


def _read_token(dump: MemoryDump, name_phys: int) -> str | None:
    """Read the exported-symbol name at *name_phys*, or None if it is not a token."""
    try:
        raw = dump.read_cstring(name_phys, max_len=512)
    except OutOfBoundsError:
        return None
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return name if name and _is_token(name) else None


def _is_token(name: str) -> bool:
    """Whether *name* is a bare C-identifier-plus-dot token, no separators."""
    return all(c.isalnum() or c in "_." for c in name)
