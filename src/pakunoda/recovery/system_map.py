"""Recover data-symbol addresses from a stale ``/boot/System.map`` in the page cache.

A ``CONFIG_KALLSYMS_ALL=n`` kernel strips data symbols from kallsyms, and BTF
names no instance addresses. A ``System.map`` that something read from ``/boot``
often survives in the page cache as plain ASCII, and it records every symbol in
the *link* frame -- the frame the ISF uses -- so a resolved name needs no KASLR
arithmetic.

Trust comes from three gates. Every anchor-located window is scored and only the
densest is parsed, so a hit at a binary/text boundary is not taken. A name whose
duplicates do not resolve to exactly one global instance is left out rather than
guessed. And the map must agree with ``kallsyms_symbols`` (names the running
kernel is already known to carry) on enough shared names, which rejects a stale
map from another build or architecture.

When the caller's table is too small to validate against, the module refuses
and the refusal names the missing oracle rather than blaming the map.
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

#: Provenance tag for symbols this module resolves, carried into the ISF.
PROVENANCE = "page-cache System.map"

#: One grammar line: a link address, its nm-style type letter, and the name,
#: anchored at both ends (``re.MULTILINE``) so text merely containing a line
#: cannot match. The address is exactly 8 or exactly 16 lowercase hex digits,
#: not ``{8,16}``: ``nm`` pads to the full word, so a 9-15 digit address means
#: the window is not a symbol table.
_LINE = re.compile(rb"^([0-9a-f]{8}|[0-9a-f]{16}) ([A-Za-z]) ([A-Za-z_0-9.]+)$", re.MULTILINE)

#: The granularity at which a page cache can splice unrelated file pages, so a
#: grammar line must fit inside one. The *smallest* page any supported port uses,
#: not the running kernel's: too small only drops extra lines, too large readmits
#: splices.
_PAGE_CACHE_GRANULARITY = 4096


def _spans_page_boundary(start: int, end: int) -> bool:
    """Whether a line occupying physical ``[start, end]`` leaves one page.

    *end* is the position of the terminating newline, not the last matched
    byte: a name cut at a page edge whose next page opens with a newline still
    matches the grammar and is still half a symbol.
    """
    return start // _PAGE_CACHE_GRANULARITY != end // _PAGE_CACHE_GRANULARITY


#: Strings inside the map's grammar that locate candidate regions. They omit the
#: type letter because an anchor only locates; `_LINE` and `_resolve_duplicates`
#: decide trust. ``module_kset`` and ``socket_file_ops`` do the work; ``_stext``
#: and ``_text`` sit at the table's leading edge and are only extra hit signals.
_ANCHORS = (
    b" _stext\n",
    b" _text\n",
    b" module_kset\n",
    b" socket_file_ops\n",
)

#: The nm-style type letters of a globally linked symbol, matched case-sensitively
#: (lowercase is translation-unit local). ``A`` is excluded: it says nothing about
#: linkage and can mark a per-CPU offset. A deliberate duplicate of
#: `scanners.kallsyms_scanner._GLOBAL_SYMBOL_TYPES`; change both together
#: (`TestGlobalTypeLetterSet` guards that side).
_GLOBAL_TYPE_LETTERS = frozenset("TDBR")

#: Half-width of the window read around each anchor hit: more than twice a
#: map's ~7 MB dense region on each side, absorbing the offset between an
#: anchor and the region's true extent.
_REGION_RADIUS = 16 << 20

#: Below this many names shared with kallsyms, agreement means nothing. It is
#: also the oracle-size floor: the shared names are a subset of the oracle's, so
#: the two gates must use one constant or a shortfall is blamed on the map.
_MIN_SHARED_NAMES = 100

#: Below this agreement on the shared names, the map belongs to another build.
#: Genuine maps across the validation corpus all agree above 99.8%.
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

#: Recorded when a region was located but not one line of it parsed: an anchor
#: string in ordinary text (a linker warning, a build log) or a half-overwritten
#: map. The message states what `_LINE` requires because the causes cannot be
#: told apart.
SYSTEM_MAP_NO_LINES_WARNING = (
    "System.map region [{:#x}, {:#x}) yielded no grammar lines "
    "(an address must be exactly 8 or 16 lowercase hex digits)"
)

#: Recorded when the table validated *against* is smaller than the overlap floor,
#: so no map could clear it. It reports the accumulated table's size and names
#: kallsyms only as the usual supplier, because size is all the gate measures.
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

    Same grammar and duplicate policy as the page-cache path; empty if none parse.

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

    *arch* and *config* are unused (the grammar is architecture-independent) and
    kept for the uniform recovery signature. *kallsyms_symbols* is whatever the
    caller has accumulated so far; it is only read, to judge whether the map
    belongs to the running kernel. No weaker oracle (such as address
    plausibility for *arch*) substitutes for it, because a neighbouring build's
    map would pass.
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

    The oracle's size is checked first: below `_MIN_SHARED_NAMES` the overlap
    is short however good the map is, so the refusal must describe the oracle.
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

    "Best" is most unique names, not first hit: a hit at the table's leading
    edge centres a window that is mostly not grammar. Candidates are scored
    cheaply by `_scan_window_names`; only the winner's already-read bytes are
    fully parsed.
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

    One combined `scan_patterns` pass over all anchors, so sparse hits cost one
    walk of the dump rather than one per anchor.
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

    Same grammar and page-straddle rule as `_parse_window`, without capturing
    addresses and letters for windows that lose.
    """
    return {
        match.group(3).decode("ascii")
        for match in _LINE.finditer(window)
        if not _straddles(match, window_start)
    }


def _straddles(match: re.Match[bytes], window_start: int | None) -> bool:
    """Whether *match* crosses a page boundary of the window's physical placement.

    ``window_start is None`` means the buffer came from a file, whose bytes are
    contiguous, so nothing straddles.
    """
    if window_start is None:
        return False
    return _spans_page_boundary(window_start + match.start(), window_start + match.end())


def _parse_window(
    window: bytes, window_start: int | None = None
) -> dict[str, list[tuple[int, str]]]:
    """Match every `_LINE` grammar line in *window*, grouped by name.

    Matched over the whole buffer (``re.MULTILINE``) rather than split on
    newlines, which would allocate a fragment per stray newline in binary data.
    With *window_start* given, lines straddling a physical page are dropped.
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

    A name with several instances resolves only when exactly one carries a
    globally linked type letter; two global instances are as ambiguous as none.
    Over the corpus's duplicate-name groups this rule was never wrong, where
    picking the highest or lowest address was. Returns the ambiguous count.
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
