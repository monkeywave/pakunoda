"""Recover data-symbol addresses from a stale ``/boot/System.map`` in the page cache.

A ``CONFIG_KALLSYMS_ALL=n`` kernel keeps its text symbols in kallsyms but strips
the data ones, and BTF describes a type's layout without ever naming an
address for an instance of it -- so the two sources this package otherwise
draws from are both silent on exactly the symbols a plugin like
``check_modules`` needs a real address for. What is often still sitting in
memory, unasked for, is the boot loader's own record of every symbol the
kernel was linked with: most distributions leave ``/boot/System.map`` on disk
next to the kernel image, something reads it once (``depmod``, a crash-dump
tool, an administrator), and the page cache keeps that read around as plain
ASCII text for as long as memory pressure allows.

The text is worth reading verbatim rather than as a hint. Volatility's ISF, and
this project's own generator, both address the kernel in its *link* frame --
the addresses ``dwarf2json`` reads out of the unrelocated ``vmlinux`` -- and
that is exactly what ``System.map`` records, because it is produced by the
same linker step. So a name resolved out of the page cache needs no KASLR
arithmetic and no de-shift: it is already in the frame the profile wants, and
the only question is whether the line naming it can be trusted.

Two things make that question answerable rather than assumed. First, the
region is not found by taking the first plausible-looking hit: a boundary
between binary and text data can satisfy an anchor string while the window
around it is mostly not grammar, so every candidate region this module finds
is scored, and only the best-scoring one is fully parsed and returned. Second,
``System.map`` names duplicate -- a name can appear once per architecture in a
generic build, or once per inlined instantiation -- and nothing in the text
says which line is the one the running kernel's symbol table would agree
with. Rather than guess by address or by count, an ambiguous name is left out
of the result entirely. That follows the same rule the rest of this package
keeps: a wrong address published under a well-known name is worse than an
absent one, because Volatility will dereference it and print something that
looks like an answer.

Because the page cache can hold a stale ``System.map`` from a kernel that was
once installed and never booted, or one for the wrong architecture entirely,
this module also checks its own homework before returning anything: it
compares the names it resolved against ``kallsyms_symbols``, addresses the
running kernel is already known to carry, and refuses if too few names
overlap or if the overlap disagrees too often to be the same kernel. The
caller decides what to do with what is returned -- this module identifies a
System.map and validates that it belongs to the dump, nothing more.

That validation has a floor the module cannot lift for itself, and it says so
rather than papering over it. This tier is reached precisely when the tiers
above it came up short, so the very run that needs a System.map most is the
run least able to check one: when kallsyms produced nothing, there is no
independent table to compare against, and *no* map -- correct or stale --
could clear the overlap floor. The module refuses in that case, as it must,
because a stale map adopted on no evidence is the failure mode the whole
agreement check exists to prevent. What it does not do is blame the map for
it. The refusal names the missing oracle, so a reader can tell "this map is
wrong" apart from "we had nothing to judge it with."
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

from pakunoda.arch.base import physical_regions
from pakunoda.recovery._reads import containing_segment

logger = logging.getLogger(__name__)

#: Provenance tag for symbols this module resolves, carried into the ISF so a
#: reader can tell a page-cache recovery apart from kallsyms or a structural one.
PROVENANCE = "page-cache System.map"

#: One grammar line: a link address one machine word wide, its nm-style type
#: letter, and the symbol name. Case-sensitive on the letter and anchored on
#: both ends, so a line embedded inside unrelated text -- rather than being one
#: -- cannot match.
#:
#: The width is an alternation of exactly 8 or exactly 16 digits, and the two
#: alternatives are spelled out rather than collapsed into ``{8,16}``. That is
#: not a stylistic choice: ``{8,16}`` would also accept the 9-to-15-digit
#: widths no linker emits, and `nm`/`System.map` pad every address to the full
#: word, so a 15-digit address is evidence the window is not a symbol table
#: rather than a symbol table with an unusual address. The alternation keeps
#: that rejection, which `TestLineGrammar` pins in both directions.
#:
#: Accepting 8 is what makes a 32-bit map legible at all. Until it was added
#: this pattern was a 64-bit assumption -- a genuine i386 ``System.map`` writes
#: 8 hex digits per address and matched zero lines -- so the whole rung was
#: blind to every 32-bit kernel. It failed closed rather than wrong, which is
#: why this was a missing capability and not a bad answer. Measured after the
#: change: 28,531 lines from Debian lenny's ``System.map-2.6.26-2-686``, 76,631
#: from ``System.map-4.19.0-12-686`` and 86,767 from CentOS 7's
#: ``System.map-3.10.0-1062.el7.x86_64`` -- in each case exactly the file's
#: newline count, so every line parses and none is invented.
#:
#: A located region that still yields no grammar line at all is refused by
#: `SYSTEM_MAP_NO_LINES_WARNING` rather than falling through to
#: `_MIN_SHARED_NAMES` and reporting the unrelated "shares 0 names with
#: kallsyms."
#:
#: Compiled with `re.MULTILINE` so `^`/`$` anchor at line boundaries within a
#: buffer matched directly by `finditer` -- see `_parse_window` for why that
#: replaced a `bytes.split(b"\\n")` pre-pass.
_LINE = re.compile(rb"^([0-9a-f]{8}|[0-9a-f]{16}) ([A-Za-z]) ([A-Za-z_0-9.]+)$", re.MULTILINE)

#: The granularity at which a page cache can splice unrelated file offsets
#: together, and therefore the width a grammar line must fit inside to be
#: believed. Deliberately the *smallest* page any supported port uses rather
#: than the running kernel's actual page size: assuming a page smaller than
#: the real one only discards more lines than strictly necessary, while
#: assuming a larger one silently readmits the splices this guards against.
#: Not read from `ArchDefinition` for that reason -- a wrong answer there
#: fails open.
_PAGE_CACHE_GRANULARITY = 4096


def _spans_page_boundary(start: int, end: int) -> bool:
    """Whether a line occupying physical ``[start, end]`` leaves one page.

    *end* is the position of the line's terminating newline, not of its last
    matched byte, because `_LINE` anchors on `$` and that newline is evidence
    like any other: a name truncated exactly at a page edge whose next page
    happens to begin with a newline matches the grammar perfectly and is still
    half a symbol. Measured on the Arista EOS corpus dump, including the
    terminator is what takes the surviving bad names from three to zero.
    """
    return start // _PAGE_CACHE_GRANULARITY != end // _PAGE_CACHE_GRANULARITY


#: Strings known to appear inside the map's grammar, used to locate the region
#: by `scan_patterns` before anything is parsed. Several are given because the
#: first one found is not necessarily usable -- see `_locate_best_window`.
#:
#: These are letter-agnostic: the nm-style type letter that used to sit between
#: the leading space and the name (`" T _stext\n"`, `" d socket_file_ops\n"`,
#: `" D socket_file_ops\n"`, `" r socket_file_ops\n"`) has been dropped, because
#: an anchor's only job is to *locate* a candidate region -- `_LINE` and
#: `_resolve_duplicates` downstream are what decide whether a match is
#: trustworthy, not the anchor. Measured against the 5 map-bearing corpus
#: dumps: `" socket_file_ops\n"` alone finds a verified superset of what the
#: `d`/`D`/`r`-qualified forms found, so those three collapse into this one.
#: `module_kset` and `socket_file_ops` together cover all 5 dumps; `_stext` and
#: `_text` are kept only as cheap additional hit signals -- neither produced a
#: usable window (>90% grammar in a 512 KB radius) on any of the 5, because
#: each sits at the symbol table's leading boundary, where the surrounding
#: bytes are not yet dense grammar.
_ANCHORS = (
    b" _stext\n",
    b" _text\n",
    b" module_kset\n",
    b" socket_file_ops\n",
)

#: The nm-style type letters that mark a symbol as globally linked, matched
#: case-sensitively because case is the linkage question here: lowercase means
#: local to the translation unit, so a lowercase duplicate is never the answer.
#:
#: Two constants in `scanners.kallsyms_scanner` are adjacent to this one, and
#: they are adjacent in opposite ways -- an earlier version of this comment
#: conflated them, so both are named here:
#:
#: * `_EMIT_SYMBOL_TYPES` (``TDBRAW``) asks a different question -- which
#:   section a symbol lives in, not whether it is global -- and is matched
#:   case-insensitively, so its alphabet rightly differs from this one.
#: * `_GLOBAL_SYMBOL_TYPES` is the *same* question, the same alphabet and the
#:   same case-sensitive rule: it is a literal duplicate of this set, not a
#:   variant of it. It stays duplicated rather than imported because the
#:   dependency would run `recovery` → `scanners` for one frozenset, and
#:   because a private name is not an interface. Anything that changes the
#:   linkage alphabet has to change both, and `TestGlobalTypeLetterSet` in the
#:   scanner's tests is the tripwire on that side.
#:
#: `A` is excluded here on purpose: it is
#: uppercase but says nothing about linkage, and on four corpus dumps it marks
#: a per-CPU offset rather than an address comparable to anything else in
#: `_LINE`'s grammar.
_GLOBAL_TYPE_LETTERS = frozenset("TDBR")

#: Half-width of the window read around each anchor hit. Measured on the
#: `debian-12` ARM64 corpus dump, the dense ASCII region is about 7 MB; this is
#: more than twice that on each side, wide enough to absorb the offset between
#: an anchor's position and the region's true extent.
_REGION_RADIUS = 16 << 20

#: Below this many names shared with kallsyms, agreement cannot mean anything:
#: a single coincidental match is otherwise indistinguishable from a perfect score.
#:
#: One constant serves two gates in `recover_page_cache_system_map`, and they
#: cannot be tuned apart: the shared names are a subset of the oracle's, so an
#: oracle holding fewer than this many names can never supply this many shared
#: ones. Splitting them would either revive the mis-attribution this module
#: guards against -- a lower oracle floor lets a run with an unusable oracle
#: reach the overlap gate, where the shortfall gets blamed on the map -- or
#: refuse maps that could still have been validated, with a higher one.
_MIN_SHARED_NAMES = 100

#: Below this fraction of agreement on the shared names, the map is read as
#: belonging to some other kernel build rather than the one in this dump.
#: Measured agreement across the corpus is 99.84%-99.99%, so 99% has margin on
#: every dump it should accept and rejects a map that is simply the wrong one.
_MIN_AGREEMENT = 0.99

#: Ceiling on anchor hits examined across every pattern in `_ANCHORS` combined.
#: A page cache can hold more than one stale map, and scoring every hit those
#: produce is how the best one is found -- but the search still has to end.
_MAX_ANCHOR_HITS = 40


@dataclass(frozen=True)
class SystemMapFacts:
    """What one page-cache ``System.map`` yielded, and how much it can be trusted.

    ``symbols`` holds only the names this module was willing to answer for --
    unambiguous ones that also passed the agreement check -- so it is a subset
    of everything the map's text names, not everything the parse saw.

    ``unique_names == len(symbols) + ambiguous_names`` by construction: every
    name the parse found either resolves into ``symbols`` or is counted as
    ambiguous, with no third outcome.
    """

    symbols: Mapping[str, int]
    region_start: int
    region_end: int
    line_count: int
    unique_names: int
    ambiguous_names: int
    shared_with_kallsyms: int
    agreement_rate: float


#: Recorded when no window scored well enough to look like the map's grammar.
SYSTEM_MAP_NO_REGION_WARNING = "no System.map grammar region found in page cache"

#: Recorded when a region was located but not one line of it parsed. A genuine
#: 32-bit map used to be the headline cause and no longer is: `_LINE` accepts
#: an 8-digit address, so an i386 ``System.map`` now parses and this refusal
#: has stopped being the answer to the commonest legitimate case. What is left
#: is a region that is not a symbol table. An anchor is only a string:
#: `" _stext\n"` also occurs in ordinary text -- a linker warning, a build log,
#: an ELF string table -- and such a hit locates a window on a dump holding no
#: System.map whatsoever. Measured against this module: a dump whose only
#: content is `"ld: warning: cannot find entry symbol _stext\n"` and
#: neighbouring non-address text reaches exactly this refusal, with zero
#: grammar lines. A half-overwritten or partially-paged-out map reaches it too.
#:
#: The message therefore states what `_LINE` requires rather than diagnosing
#: the dump, because the module cannot tell those causes apart: the address
#: must be a full machine word of lowercase hex, 8 digits or 16 and nothing
#: between, which is what a linker writes and what stray text almost never does.
SYSTEM_MAP_NO_LINES_WARNING = (
    "System.map region [{:#x}, {:#x}) yielded no grammar lines "
    "(an address must be exactly 8 or 16 lowercase hex digits)"
)

#: Recorded when the table this module validates *against* is itself smaller
#: than the overlap floor, so no map could ever clear that floor. This is the
#: cause to report whenever kallsyms failed: the rung exists to cover exactly
#: that failure, and blaming the map for an overlap the oracle cannot supply
#: hides the real one. See `recover_page_cache_system_map`.
#:
#: The message reports the size of the *accumulated* table and names kallsyms
#: only as its usual supplier, because that is all the gate measures. It does
#: not say kallsyms produced nothing: the gate fires on any table below the
#: floor, and a partial or truncated kallsyms decode contributing, say, 40
#: names trips it while having produced plenty. Reporting a cause the check
#: did not test is the exact defect this constant was added to remove.
SYSTEM_MAP_NO_ORACLE_WARNING = (
    "no symbol table to validate System.map against: {} names recovered before "
    "this tier (need {}); kallsyms is the usual supplier"
)

#: Recorded when too few names overlap kallsyms to judge agreement at all.
SYSTEM_MAP_TOO_FEW_SHARED_WARNING = "System.map shares only {} names with kallsyms (need {})"

#: Recorded when the overlap disagrees too often to be the same kernel build.
SYSTEM_MAP_LOW_AGREEMENT_WARNING = (
    "System.map agrees with kallsyms on {:.1f}% of {:,} shared names (need {:.0f}%)"
)


def parse_system_map_file(path: Path) -> dict[str, int]:
    """Every symbol a ``System.map`` **file** names, resolved to one address each.

    The on-disk sibling of `recover_page_cache_system_map`, which carves the
    same text out of a dump's page cache. Both go through `_parse_window` and
    `_resolve_duplicates`, deliberately: the grammar that resists false
    positives and the duplicate policy measured over 1,580 duplicate-name
    groups in the corpus are properties of the *format*, not of where the bytes
    came from, and a second parser here would be a second thing to keep right.

    Read whole rather than streamed. A ``System.map`` is a few megabytes --
    2.5 MB for the 4.19 i386 map -- and `_LINE` is compiled ``re.MULTILINE`` to
    match a whole buffer, so chunking would mean stitching lines back together
    across boundaries for no gain.

    Returns an empty mapping for a file that holds no grammar line at all,
    which is the answer for a file that is not a ``System.map``; the caller
    decides whether that is worth refusing over. Names whose duplicates cannot
    be resolved are omitted rather than guessed at.

    Raises:
        OSError: if *path* cannot be read.
    """
    resolved, ambiguous = _resolve_duplicates(_parse_window(path.read_bytes()))
    logger.debug(
        "%s: %d symbols resolved, %d names left ambiguous",
        path,
        len(resolved),
        ambiguous,
    )
    return resolved


def recover_page_cache_system_map(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    kallsyms_symbols: Mapping[str, int],
) -> tuple[SystemMapFacts | None, str | None]:
    """Return facts about a resolved System.map, or None and why it was refused.

    *arch* and *config* are accepted rather than read: the grammar this module
    parses is plain ASCII text, identical on every architecture, and nothing
    here is tunable per run. They stay in the signature because every other
    recovery in this package takes them, and a caller iterating recoveries
    should not need to special-case this one's arity. *kallsyms_symbols* is
    never mutated -- it is read only to judge whether this map belongs to the
    running kernel.

    *kallsyms_symbols* is named for its usual supplier but is in practice
    whatever the caller has accumulated by this point -- on the pipeline's
    path, kallsyms plus vmcoreinfo plus the pointer-following recoveries plus
    the synthesised ``linux_banner``. Its *size* is therefore a fact worth
    reading before its contents: below `_MIN_SHARED_NAMES` names it cannot
    validate anything, and the refusal says that instead of reporting a
    shortfall in the overlap, which would attribute the tiers' failure to the
    map. Nothing here tries to substitute a weaker oracle and accept anyway --
    *arch* could confirm the addresses are plausible kernel VAs for this
    machine, but plausibility is not identity, and a stale map from a
    neighbouring build passes it. An absent address beats a confidently wrong
    one; that rule is the reason this module has a gate at all.
    """
    del arch, config
    best = _locate_best_window(dump)
    if best is None:
        return None, SYSTEM_MAP_NO_REGION_WARNING
    if not best.groups:
        return None, SYSTEM_MAP_NO_LINES_WARNING.format(best.start, best.end)
    return _validate_against_oracle(best, kallsyms_symbols)


def _validate_against_oracle(
    best: _WindowMatch, kallsyms_symbols: Mapping[str, int]
) -> tuple[SystemMapFacts | None, str | None]:
    """Gate the parsed map on the oracle: its size, the shared names, their agreement.

    The oracle's size is asked before the overlap is computed, because when it holds the overlap
    answers a question that was already decided: an oracle with fewer than
    `_MIN_SHARED_NAMES` names cannot be overlapped by `_MIN_SHARED_NAMES`
    names, so `shared` would be short no matter how perfect the map is. The
    count that reaches the caller must therefore describe the oracle, not
    the map -- see `SYSTEM_MAP_NO_ORACLE_WARNING`.
    """
    if len(kallsyms_symbols) < _MIN_SHARED_NAMES:
        return None, SYSTEM_MAP_NO_ORACLE_WARNING.format(
            len(kallsyms_symbols),
            _MIN_SHARED_NAMES,
        )
    resolved, ambiguous_names = _resolve_duplicates(best.groups)
    shared = [name for name in resolved if name in kallsyms_symbols]
    if len(shared) < _MIN_SHARED_NAMES:
        return None, SYSTEM_MAP_TOO_FEW_SHARED_WARNING.format(
            len(shared),
            _MIN_SHARED_NAMES,
        )
    agreement = _agreement_rate(resolved, kallsyms_symbols, shared)
    if agreement < _MIN_AGREEMENT:
        return None, SYSTEM_MAP_LOW_AGREEMENT_WARNING.format(
            agreement * 100,
            len(shared),
            _MIN_AGREEMENT * 100,
        )
    return _system_map_facts(best, resolved, ambiguous_names, shared, agreement), None


def _system_map_facts(
    best: _WindowMatch,
    resolved: dict[str, int],
    ambiguous_names: int,
    shared: list[str],
    agreement: float,
) -> SystemMapFacts:
    """Log the accepted map's summary and package it as `SystemMapFacts`."""
    groups = best.groups
    line_count = sum(len(instances) for instances in groups.values())
    logger.debug(
        "System.map resolved %d/%d names (%d ambiguous), %.2f%% agreement over "
        "%d shared with kallsyms",
        len(resolved),
        len(groups),
        ambiguous_names,
        agreement * 100,
        len(shared),
    )
    return SystemMapFacts(
        symbols=resolved,
        region_start=best.start,
        region_end=best.end,
        line_count=line_count,
        unique_names=len(groups),
        ambiguous_names=ambiguous_names,
        shared_with_kallsyms=len(shared),
        agreement_rate=agreement,
    )


def _agreement_rate(
    resolved: Mapping[str, int],
    kallsyms_symbols: Mapping[str, int],
    shared: list[str],
) -> float:
    """Fraction of *shared* names on which both tables give the same address."""
    matches = sum(1 for name in shared if resolved[name] == kallsyms_symbols[name])
    return matches / len(shared)


class _WindowMatch(NamedTuple):
    """The best-scoring candidate region: its physical bounds and parsed lines."""

    start: int
    end: int
    groups: dict[str, list[tuple[int, str]]]


def _locate_best_window(dump: MemoryDump) -> _WindowMatch | None:
    """Parse a window around every distinct anchor hit, and keep the best.

    "Best" is decided by unique names found, not by which hit came first: the
    earliest hit for `" _text\\n"` on the `debian-12` ARM64 corpus dump sits
    at a text/non-text boundary, where a window centred on it is only 12.68%
    grammar lines and would otherwise look like a false anchor. A window
    centred a little further along the same map is 99.96% grammar. Returning
    on the first hit found would fail on the exact dump this exists for, so
    every hit is scored before any of them is chosen.

    Scoring and extraction are deliberately two separate passes over a
    window's bytes rather than one: every candidate is scored by
    `_scan_window_names`, a cheap `set[str]` of names with no address/letter
    capture, and only the single winner is handed to `_parse_window` for the
    full `dict[str, list[tuple[int, str]]]` a caller needs. Losing candidates
    -- which on a page cache holding a stale or wrong-architecture map can be
    most of them -- never pay for that structure. The winner's bytes, read
    once while scoring it, are kept rather than re-read for the final parse:
    each candidate this function examines costs exactly one `dump.read`.
    """
    best_bounds: tuple[int, int] | None = None
    best_window_bytes = b""
    best_unique_count = -1
    for win_start, win_end, window_bytes in _distinct_windows(dump):
        names = _scan_window_names(window_bytes, win_start)
        if len(names) > best_unique_count:
            best_unique_count = len(names)
            best_bounds = (win_start, win_end)
            best_window_bytes = window_bytes

    if best_bounds is None:
        return None
    win_start, win_end = best_bounds
    groups = _parse_window(best_window_bytes, win_start)
    return _WindowMatch(start=win_start, end=win_end, groups=groups)


def _distinct_windows(dump: MemoryDump) -> Iterator[tuple[int, int, bytes]]:
    """Yield ``(start, end, bytes)`` of the window around each anchor hit not near an examined one.

    A hit within half a region radius of an already-examined centre is skipped,
    and a centre whose window cannot be read yields nothing.
    """
    examined_centers: list[int] = []
    for center in _anchor_hits(dump):
        if any(abs(center - seen) < _REGION_RADIUS // 2 for seen in examined_centers):
            continue
        examined_centers.append(center)
        window = _read_window(dump, center)
        if window is None:
            continue
        win_start, win_end = window
        yield win_start, win_end, dump.read(win_start, win_end - win_start)


def _anchor_hits(dump: MemoryDump) -> list[int]:
    """Physical offsets of up to `_MAX_ANCHOR_HITS` anchor matches, in total.

    A single `scan_patterns` call replaces what used to be one `scan_pattern`
    call per anchor: `scan_pattern`'s loop exits early only once `max_results`
    hits accumulate or the region is exhausted, so six separate calls each
    walked the *full* physical range whenever a real map's hits were sparse --
    up to six full-dump passes to answer what is one question, "does any
    anchor appear here?". `_MAX_ANCHOR_HITS` is now the cap on that single
    combined pass rather than a per-pattern budget spent in `_ANCHORS` order.
    """
    regions = physical_regions(dump, "system_map")
    return dump.scan_patterns(_ANCHORS, regions, max_results=_MAX_ANCHOR_HITS)


def _read_window(dump: MemoryDump, center: int) -> tuple[int, int] | None:
    """Bounds of a `±_REGION_RADIUS` window around *center*, clamped to its segment."""
    segment = containing_segment(dump, center)
    if segment is None:
        return None
    start, end = segment
    return max(start, center - _REGION_RADIUS), min(end, center + _REGION_RADIUS)


def _scan_window_names(window: bytes, window_start: int | None = None) -> set[str]:
    """Cheap score for a candidate window: the set of names `_LINE` matches.

    This exists only to rank candidates in `_locate_best_window` without
    paying `_parse_window`'s full cost -- capturing and appending an
    (address, letter) tuple per line -- for every losing window. It shares
    `_LINE` and therefore the same grammar and the same false-positive
    resistance; it just throws away everything but the name.
    """
    return {
        match.group(3).decode("ascii")
        for match in _LINE.finditer(window)
        if not _straddles(match, window_start)
    }


def _straddles(match: re.Match[bytes], window_start: int | None) -> bool:
    """Whether *match* crosses a page boundary of the window's physical placement.

    ``window_start is None`` means the buffer came from a file rather than
    from physical memory, where the bytes really are contiguous and there is
    no boundary to cross -- `parse_system_map_file` reads a whole map that
    way and must not lose a line per page to this check.
    """
    if window_start is None:
        return False
    return _spans_page_boundary(window_start + match.start(), window_start + match.end())


def _parse_window(
    window: bytes, window_start: int | None = None
) -> dict[str, list[tuple[int, str]]]:
    """Match every `_LINE` grammar line in *window*, grouped by name.

    `_LINE` is compiled with `re.MULTILINE` and matched directly against
    *window* via `finditer`, rather than splitting on `\\n` into fragments
    first: random binary carries a `\\n` roughly every 256 bytes, so a 32 MB
    window's non-grammar portion alone used to allocate on the order of
    100,000 throwaway fragments that immediately failed to match. With
    `re.MULTILINE`, `^` and `$` anchor at each line boundary within the whole
    buffer instead of only at the start/end of a string -- exactly the
    boundary the split used to carve out by hand.
    """
    groups: dict[str, list[tuple[int, str]]] = {}
    straddling = 0
    for match in _LINE.finditer(window):
        if _straddles(match, window_start):
            straddling += 1
            continue
        address = int(match.group(1), 16)
        letter = match.group(2).decode("ascii")
        name = match.group(3).decode("ascii")
        groups.setdefault(name, []).append((address, letter))
    if straddling:
        logger.info(
            "System.map: dropped %d grammar line(s) spanning a page boundary",
            straddling,
        )
    return groups


def _resolve_duplicates(
    groups: Mapping[str, list[tuple[int, str]]],
) -> tuple[dict[str, int], int]:
    """Resolve each name to one address, or abstain when duplicates disagree.

    A name with one instance needs no decision. A name with several is
    resolved only when exactly one instance carries a globally-linked type
    letter -- two global instances are exactly as ambiguous as none, because
    neither the map's text nor anything this module reads says which one the
    running kernel's own symbol table would agree with. Measured over 1,580
    duplicate-name groups in the corpus, this policy is wrong on none of them;
    resolving by highest address is wrong on 16, and by lowest on 1,347.
    """
    resolved: dict[str, int] = {}
    ambiguous_names = 0
    for name, instances in groups.items():
        if len(instances) == 1:
            resolved[name] = instances[0][0]
            continue
        globally_linked = [
            address for address, letter in instances if letter in _GLOBAL_TYPE_LETTERS
        ]
        if len(globally_linked) == 1:
            resolved[name] = globally_linked[0]
        else:
            ambiguous_names += 1
    return resolved, ambiguous_names
