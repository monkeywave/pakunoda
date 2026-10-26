"""Carve page-cache residue of ``System.map`` page by page, and adopt only verified pages.

`system_map` reads one dense window around an anchor and judges the whole
window at once. That is right when the page cache holds the map as one
physically contiguous run, and wrong in the two cases this module exists for:

* **The map is scattered.** A page-cache file is a set of 4 KiB pages placed
  wherever the allocator had room, so a ``System.map`` read by ``depmod`` or a
  kernel install sits in memory as hundreds of non-adjacent pages, often in
  more than one copy. A window around one anchor sees a fraction of them.
* **``/boot`` holds more than one kernel.** An installed-but-not-running
  kernel leaves its own ``System.map-<release>`` in the same cache, with the
  same grammar and nearly the same layout. A page of it is indistinguishable
  from a page of the right map by shape alone; only its addresses differ.

So identity is decided per page, never per window, and never assumed. A page
is *validated* when its own lines agree with an independent oracle -- at least
`MIN_TEXT_LINES` global text lines (``T``) whose names kallsyms also decoded,
agreeing on at least `MIN_TEXT_AGREEMENT` of them in one frame, or at least
`MIN_ANCHOR_HITS` data lines matching independently recovered addresses with
no line contradicting either oracle. A page whose known lines disagree is
counted as another build's and excluded. Pages with nothing to judge them by
(the ``.data``/``.bss`` stretch of a ``CONFIG_KALLSYMS_ALL=n`` map, which is
exactly where the wanted data symbols live) are accepted only when they are
address-sorted, contradict no oracle, are bracketed in one frame by validated
evidence below and above them (validated pages, or the oracle's own addresses
as points -- ``System.map`` is sorted, so a page of the same file sits between
its neighbours), and every name they carry agrees with every other carved
copy of that name. A frame brackets nothing until some page has validated in
it: the frame is measured from the residue, never assumed from the oracle.
Once any page is shown to belong to another build, no data-only page is
adopted at all: such a page names no build, and an older
kernel's ``.data`` page looks exactly like the running one's. Names that are
compiler-generated clones (``lock.1``) or that also name a text symbol are
refused outright; both recur within one map.

Two frames are tried for every page. ``System.map`` is written by the linker
and is therefore in the *link* frame the profile wants; text captured from
``/proc/kallsyms`` is in the *live* frame, ``link + kaslr_shift``. A page
validated in the live frame has its data lines de-shifted before adoption, and
the report records which frame each validated page was found in.

Only data-section lines (`DATA_TYPE_LETTERS`) are ever offered for adoption.
Text lines are evidence, not output: kallsyms already supplies every text
symbol on every configuration, so a text line here could only restate it.

The sweep never runs a regular expression over the whole dump. A 4 KiB page
is parsed only when it carries at least `PREFILTER_MIN_HITS` newline-prefixed
kernel-VA prefixes, counted with ``bytes.count`` -- and whole chunks that
cannot reach that count are skipped before any page is looked at.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.recovery._scan import iter_scan_chunks
from pakunoda.scanners.kallsyms_regime import NON_TEXT_TYPE_LETTERS

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: Provenance tag for symbols this module supplies.
PROVENANCE = "page-cache System.map residue"

#: nm letters for data-section symbols, the only lines offered for adoption.
#: ``V``/``v`` (weak objects) are left out: a weak definition may be overridden
#: at link time, and the residue cannot say which definition won.
DATA_TYPE_LETTERS = frozenset("dDbBrR")

#: Letters whose lines vote in the conflict check without ever being offered:
#: the data letters plus the weak objects left out of them, which is exactly
#: the kallsyms scanner's non-text set. A weak ``V`` line is another
#: definition under the same name, so a ``d`` copy elsewhere is ambiguous --
#: measured on ``debian-12_6.1.0-28-arm64``, ``bpf_seq_printf_btf_proto`` is
#: a static ``d`` in one unit and the weak ``V`` the profile resolves in another.
VOTING_TYPE_LETTERS = NON_TEXT_TYPE_LETTERS

#: Required names the residue can never supply: section markers that System.map
#: types as text (``T``/``t``), which `DATA_TYPE_LETTERS` never offers. A demand
#: gate that opened for these alone would pay for a whole-dump carve that cannot
#: answer (measured: ``_text`` absent on debian-12 arm64 cost 5.2 s per run).
TEXT_SECTION_MARKERS = frozenset({"_text", "_stext", "_etext"})


def residue_can_supply(names: Iterable[str]) -> list[str]:
    """The subset of *names* a residue carve could possibly answer."""
    return [name for name in names if name not in TEXT_SECTION_MARKERS]


#: The text letter a page is validated by. Only global ``T``: the linker
#: guarantees a global name is unique in one kernel, whereas a local ``t`` name
#: (``cleanup``, ``show``) recurs across translation units and kallsyms' name ->
#: address table can hold only one of them, so a correct map would disagree
#: with it on every such duplicate.
TEXT_TYPE_LETTERS = frozenset("T")

#: Letters (upper-cased) a carved line is a text symbol under, for `text_names`.
_TEXT_LIKE_LETTERS = frozenset("TW")

#: Global text lines with a kallsyms counterpart needed to judge a page by text.
MIN_TEXT_LINES = 8

#: Fraction of those lines that must agree, in one frame, to validate a page.
MIN_TEXT_AGREEMENT = 0.99

#: Data lines matching an independent anchor that validate a page on their own.
MIN_ANCHOR_HITS = 2

#: Newline-prefixed kernel-VA prefixes a page needs before it is parsed at all.
PREFILTER_MIN_HITS = 20


class PageFrame(str, Enum):
    """The address frame a page was validated in."""

    LINK = "link"
    LIVE = "live"


class PageVerdict(str, Enum):
    """What the validation decided about one carved page."""

    VALIDATED_TEXT = "validated_text"
    VALIDATED_ANCHOR = "validated_anchor"
    OTHER_BUILD = "other_build"
    UNJUDGED = "unjudged"


@dataclass(frozen=True)
class CarvedLine:
    """One ``<address> <letter> <name>`` line, address as written."""

    address: int
    letter: str
    name: str


@dataclass(frozen=True)
class CarvedPage:
    """The grammar lines of one physical page."""

    phys: int
    lines: tuple[CarvedLine, ...]

    @property
    def first(self) -> int:
        return self.lines[0].address

    @property
    def last(self) -> int:
        return self.lines[-1].address

    def is_sorted(self) -> bool:
        return all(a.address <= b.address for a, b in zip(self.lines, self.lines[1:], strict=False))


@dataclass(frozen=True)
class Oracle:
    """Independent link-frame knowledge a page is judged against."""

    text_table: Mapping[str, int]
    anchors: Mapping[str, int]
    kaslr_shift: int


@dataclass(frozen=True)
class JudgedPage:
    """A carved page with its verdict and, when known, its frame."""

    page: CarvedPage
    verdict: PageVerdict
    frame: PageFrame | None


@dataclass(frozen=True)
class ResidueResult:
    """Adoptable link-frame data symbols and an account of how they were chosen."""

    symbols: dict[str, tuple[int, str]]
    report: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Carve
# ---------------------------------------------------------------------------


def line_grammar(hex_width: int) -> re.Pattern[bytes]:
    """The line regex for one address width, newline-terminated by construction.

    ``\\n`` rather than ``$``: under ``re.MULTILINE`` a ``$`` also matches at
    the end of the buffer, which would accept a name cut off at the page edge.
    """
    return re.compile(rb"^([0-9a-f]{%d}) ([A-Za-z]) ([A-Za-z0-9_.$]+)\n" % hex_width, re.MULTILINE)


def va_prefix_needles(arch: ArchDefinition) -> tuple[bytes, ...]:
    """``\\n`` + every ASCII-hex leading prefix a kernel VA on *arch* can have.

    The common hex prefix of the bounds of `kernel_text_vaddr_range` -- the
    kernel *image* range, where every ``System.map`` text and data address
    lives -- at the arch's address width. The image range rather than
    `kernel_va_range` because the needle's length is the sweep's speed:
    ``bytes.count`` skips by needle length, and on x86_64 the full VA range
    shares only ``ff`` (measured 7.0 s of counting over 8.6 GB) where the
    image range shares ``ffffffff`` (3.1 s), for the same hits to within 0.2 %.
    Where the bounds share no leading digit (i386: ``c0000000`` to
    ``ffffffff``) every first digit between them is a needle.
    """
    width = arch.pointer_size * 2
    low, high = (f"{bound:0{width}x}" for bound in arch.kernel_text_vaddr_range)
    common = _common_prefix(low, high)
    if common:
        return (b"\n" + common.encode("ascii"),)
    digits = range(int(low[0], 16), int(high[0], 16) + 1)
    return tuple(b"\n" + f"{d:x}".encode("ascii") for d in digits)


def _common_prefix(a: str, b: str) -> str:
    length = 0
    while length < min(len(a), len(b)) and a[length] == b[length]:
        length += 1
    return a[:length]


def _needle_count(buffer: bytes, needles: Sequence[bytes]) -> int:
    return sum(buffer.count(needle) for needle in needles)


def _parse_page(page: bytes, phys: int, grammar: re.Pattern[bytes]) -> CarvedPage | None:
    lines = tuple(
        CarvedLine(int(m.group(1), 16), m.group(2).decode("ascii"), m.group(3).decode("ascii"))
        for m in grammar.finditer(page)
    )
    return CarvedPage(phys=phys, lines=lines) if lines else None


def _pages_in_chunk(
    base: int,
    chunk: bytes,
    page_size: int,
    needles: Sequence[bytes],
    grammar: re.Pattern[bytes],
) -> Iterable[CarvedPage]:
    if _needle_count(chunk, needles) < PREFILTER_MIN_HITS:
        return
    for offset in range(0, len(chunk) - page_size + 1, page_size):
        page = chunk[offset : offset + page_size]
        if _needle_count(page, needles) < PREFILTER_MIN_HITS:
            continue
        carved = _parse_page(page, base + offset, grammar)
        if carved is not None:
            yield carved


def carve_pages(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    budget_s: float | None = None,
) -> tuple[list[CarvedPage], dict[str, Any]]:
    """Every page of *dump* holding ``System.map``-shaped lines, plus sweep stats."""
    page_size = arch.page_size
    needles = va_prefix_needles(arch)
    grammar = line_grammar(arch.pointer_size * 2)
    started = time.monotonic()
    pages: list[CarvedPage] = []
    scanned = 0
    truncated = False
    for base, chunk in iter_scan_chunks(dump, page_size, page_size):
        pages.extend(_pages_in_chunk(base, chunk, page_size, needles, grammar))
        scanned += len(chunk)
        if budget_s is not None and time.monotonic() - started > budget_s:
            truncated = True
            break
    return pages, _carve_stats(pages, scanned, started, truncated)


def _carve_stats(
    pages: list[CarvedPage],
    scanned: int,
    started: float,
    truncated: bool,
) -> dict[str, Any]:
    """The sweep statistics `carve_pages` reports beside its pages."""
    return {
        "bytes_scanned": scanned,
        "pages_carved": len(pages),
        "lines_carved": sum(len(p.lines) for p in pages),
        "carve_seconds": round(time.monotonic() - started, 3),
        "truncated_by_budget": truncated,
    }


# ---------------------------------------------------------------------------
# Judge one page
# ---------------------------------------------------------------------------


def _to_link(address: int, frame: PageFrame, oracle: Oracle) -> int:
    return address - oracle.kaslr_shift if frame is PageFrame.LIVE else address


def _frames(oracle: Oracle) -> tuple[PageFrame, ...]:
    return (PageFrame.LINK, PageFrame.LIVE) if oracle.kaslr_shift else (PageFrame.LINK,)


def _text_agreement(
    page: CarvedPage,
    oracle: Oracle,
    frame: PageFrame,
) -> tuple[int, int]:
    """(known global text lines, how many agree in *frame*)."""
    known = agreed = 0
    for line in page.lines:
        expected = oracle.text_table.get(line.name)
        if line.letter not in TEXT_TYPE_LETTERS or expected is None:
            continue
        known += 1
        agreed += _to_link(line.address, frame, oracle) == expected
    return known, agreed


def _anchor_tally(page: CarvedPage, oracle: Oracle, frame: PageFrame) -> tuple[int, int]:
    """(lines matching an anchor, lines contradicting any oracle) in *frame*.

    Text contradictions are counted on ``T`` lines only, for the duplicate-name
    reason `TEXT_TYPE_LETTERS` records.
    """
    hits = contradictions = 0
    for line in page.lines:
        link = _to_link(line.address, frame, oracle)
        anchor = oracle.anchors.get(line.name)
        if anchor is not None and line.letter in DATA_TYPE_LETTERS:
            hits += link == anchor
            contradictions += link != anchor
        text = oracle.text_table.get(line.name)
        if text is not None and line.letter in TEXT_TYPE_LETTERS:
            contradictions += link != text
    return hits, contradictions


def _judge_by_text(page: CarvedPage, oracle: Oracle) -> JudgedPage | None:
    known = 0
    for frame in _frames(oracle):
        known, agreed = _text_agreement(page, oracle, frame)
        if known < MIN_TEXT_LINES:
            return None
        if agreed / known >= MIN_TEXT_AGREEMENT:
            return JudgedPage(page, PageVerdict.VALIDATED_TEXT, frame)
    return JudgedPage(page, PageVerdict.OTHER_BUILD, None)


def _judge_by_anchors(page: CarvedPage, oracle: Oracle) -> JudgedPage:
    """Anchor-validate, or leave unjudged in the one frame nothing contradicts."""
    clean: list[PageFrame] = []
    for frame in _frames(oracle):
        hits, contradictions = _anchor_tally(page, oracle, frame)
        if contradictions == 0 and hits >= MIN_ANCHOR_HITS:
            return JudgedPage(page, PageVerdict.VALIDATED_ANCHOR, frame)
        if contradictions == 0:
            clean.append(frame)
    if not clean:
        return JudgedPage(page, PageVerdict.OTHER_BUILD, None)
    # Ambiguous between frames only when nothing on the page is known at all;
    # the frame is then settled later by which validated pages bracket it.
    return JudgedPage(page, PageVerdict.UNJUDGED, None)


def judge_page(page: CarvedPage, oracle: Oracle) -> JudgedPage:
    """Validate *page* by its text lines, else by its anchors, else leave it unjudged."""
    by_text = _judge_by_text(page, oracle)
    if by_text is not None:
        return by_text
    return _judge_by_anchors(page, oracle)


# ---------------------------------------------------------------------------
# Data-only pages: bracketing and cross-copy consistency
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Envelope:
    """Where a frame's validated evidence sits: enough to bracket any page in O(1).

    ``lowest_end`` is the smallest address at which validated evidence *ends*
    and ``highest_start`` the largest at which it *starts*, so "some validated
    page ends at or below *x*" is ``lowest_end <= x`` without a scan.
    ``low``/``high`` are the outer bounds, for the overlap test witnesses get.
    ``measured`` is whether any page validated in the frame (see `frame_envelope`).
    """

    lowest_end: int
    highest_start: int
    low: int
    high: int
    measured: bool = True

    def brackets(self, page: CarvedPage) -> bool:
        """Whether validated evidence ends at or below *page* and starts at or above it."""
        return self.lowest_end <= page.first and self.highest_start >= page.last

    def overlaps(self, page: CarvedPage) -> bool:
        return page.first <= self.high and page.last >= self.low


def frame_envelope(
    judged: Sequence[JudgedPage],
    frame: PageFrame,
    oracle: Oracle,
) -> Envelope | None:
    """*frame*'s validated pages plus every oracle address as a point, built once.

    The oracle's own addresses count as zero-width validated spans: they are
    build-verified positions in the same sorted address space, and without
    them nothing could bracket the ``.bss`` pages that follow the last text
    section -- measured on ``debian-12_6.1.0-28-amd64``, 165 of the 186
    otherwise-unplaced pages lie above the last text-validated page.

    ``measured`` records whether any page validated in *frame*. Placement uses
    only measured envelopes: without a validated page the points say only
    where the oracle would sit *if* the residue were in that frame, which is
    the question, not evidence for an answer. Otherwise the live frame -- the
    oracle shifted up by ``kaslr_shift`` -- always reached ``kaslr_shift``
    above the link frame's top, so every link-frame ``.bss`` page in that gap
    was bracketed in the live frame alone and offered ``kaslr_shift`` too low
    (R219: 1,052 offers ``0x40000`` below ground truth on
    ``debian-12_6.1.0-28-arm64`` with a sparse oracle, no live-validated page).

    Voting uses every envelope, measured or not. A conflict witness can only
    refuse a name, never supply one, so letting it vote in a frame nothing
    validated in errs towards refusal. Narrowing voting to measured frames
    would silence the witnesses above the top of the link frame's evidence --
    measured on ``debian-12_6.1.0-28-arm64``, that let two duplicate local
    names (``hp_online``, ``debug``) through at the wrong copy.
    """
    validated = _validated_spans(judged, frame)
    spans = validated + _oracle_extremes(frame, oracle)
    if not spans:
        return None
    return Envelope(
        lowest_end=min(last for _, last in spans),
        highest_start=max(first for first, _ in spans),
        low=min(first for first, _ in spans),
        high=max(last for _, last in spans),
        measured=bool(validated),
    )


def measured_only(
    envelopes: Mapping[PageFrame, Envelope | None],
) -> dict[PageFrame, Envelope | None]:
    """*envelopes* with every unmeasured frame's envelope replaced by ``None``."""
    return {frame: _if_measured(envelope) for frame, envelope in envelopes.items()}


def _if_measured(envelope: Envelope | None) -> Envelope | None:
    return envelope if envelope is not None and envelope.measured else None


def validated_envelope(
    judged: Sequence[JudgedPage],
    frame: PageFrame,
    oracle: Oracle,
) -> Envelope | None:
    """`frame_envelope` when *frame* is measured, else ``None`` -- placement's view.

    Kept for the committed tests and API; `place_unjudged` builds every frame's
    envelope once and filters with `measured_only` instead.
    """
    return _if_measured(frame_envelope(judged, frame, oracle))


def reach_envelope(
    judged: Sequence[JudgedPage],
    frame: PageFrame,
    oracle: Oracle,
) -> Envelope | None:
    """`frame_envelope` regardless of measurement -- the conflict check's view.

    A plain delegate, kept for the committed tests and API.
    """
    return frame_envelope(judged, frame, oracle)


def _oracle_extremes(frame: PageFrame, oracle: Oracle) -> list[tuple[int, int]]:
    """The lowest and highest oracle address in *frame*, as zero-width spans.

    Every oracle address is a zero-width validated span, but only the two
    extremes can move an envelope bound, so the rest are never materialised.
    """
    addresses = (*oracle.text_table.values(), *oracle.anchors.values())
    if not addresses:
        return []
    shift = oracle.kaslr_shift if frame is PageFrame.LIVE else 0
    low, high = min(addresses) + shift, max(addresses) + shift
    return [(low, low), (high, high)]


def _validated_spans(judged: Sequence[JudgedPage], frame: PageFrame) -> list[tuple[int, int]]:
    return [
        (j.page.first, j.page.last)
        for j in judged
        if j.frame is frame and j.verdict is not PageVerdict.UNJUDGED
    ]


def _frames_where(
    page: CarvedPage,
    envelopes: Mapping[PageFrame, Envelope | None],
    oracle: Oracle,
    test: Callable[[Envelope, CarvedPage], bool],
) -> list[PageFrame]:
    """Frames whose envelope passes *test* for *page* and where nothing contradicts it."""
    if not page.is_sorted():
        return []
    return [
        frame
        for frame, envelope in envelopes.items()
        if envelope is not None
        and test(envelope, page)
        and _anchor_tally(page, oracle, frame)[1] == 0
    ]


@dataclass(frozen=True)
class Placement:
    """Unjudged pages sorted into adoptable, conflict-witness-only and discarded."""

    placed: list[JudgedPage]
    witnesses: list[JudgedPage]
    unplaced: int
    withheld_for_other_build: int = 0


def _withhold_if_contaminated(
    placement: Placement,
    judged: Sequence[JudgedPage],
) -> Placement:
    """Demote every data-only page to a witness when another build is in the residue.

    A data-only page carries nothing that names its build: an older kernel's
    ``.data`` page has the same grammar, the same sort order and nearly the
    same addresses as the running kernel's, so bracketing cannot tell them
    apart. Once the residue is *shown* to hold another build -- any page whose
    known lines disagree with the oracle -- an unverified page may be either,
    and only pages that validated on their own evidence are adopted from. The
    demoted pages still vote in the conflict check.
    """
    if not any(j.verdict is PageVerdict.OTHER_BUILD for j in judged):
        return placement
    return Placement(
        placed=[],
        witnesses=[*placement.witnesses, *placement.placed],
        unplaced=placement.unplaced + len(placement.placed),
        withheld_for_other_build=len(placement.placed),
    )


def place_unjudged(judged: Sequence[JudgedPage], oracle: Oracle) -> Placement:
    """Give each unjudged page the one frame that brackets it, or keep it as a witness.

    A page bracketed in both frames is not placed: which frame it is in is
    exactly what its addresses would have to say, and they do not. Placement
    brackets only in measured frames, those some page validated in;
    witnesses vote wherever the oracle reaches (`frame_envelope`).
    """
    reach = {f: frame_envelope(judged, f, oracle) for f in _frames(oracle)}
    envelopes = measured_only(reach)
    placed: list[JudgedPage] = []
    witnesses: list[JudgedPage] = []
    unplaced = 0
    for entry in judged:
        if entry.verdict is not PageVerdict.UNJUDGED:
            continue
        fits = _frames_where(entry.page, envelopes, oracle, Envelope.brackets)
        if len(fits) == 1:
            placed.append(JudgedPage(entry.page, PageVerdict.UNJUDGED, fits[0]))
            continue
        unplaced += 1
        overlaps = _frames_where(entry.page, reach, oracle, Envelope.overlaps)
        if overlaps:
            witnesses.append(JudgedPage(entry.page, PageVerdict.UNJUDGED, overlaps[0]))
    return Placement(placed=placed, witnesses=witnesses, unplaced=unplaced)


def _link_addresses(
    pages: Iterable[JudgedPage],
    oracle: Oracle,
    letters: frozenset[str] = DATA_TYPE_LETTERS,
) -> dict[str, set[tuple[int, str]]]:
    """Every name's link-frame (address, letter) set across *pages*, for *letters*."""
    seen: dict[str, set[tuple[int, str]]] = {}
    for entry in pages:
        assert entry.frame is not None
        for line in entry.page.lines:
            if line.letter in letters:
                link = _to_link(line.address, entry.frame, oracle)
                seen.setdefault(line.name, set()).add((link, line.letter))
    return seen


def is_compiler_local(name: str) -> bool:
    """Whether *name* is a compiler-generated local clone (``lock.1``, ``CSWTCH.124``).

    The ``.N`` suffix marks a name the compiler made unique within one
    translation unit, so the same spelling recurs across the map and the
    residue cannot say which copy a reader means. No C identifier contains a
    dot, so no symbol anything dereferences by name is lost.
    """
    return "." in name


def text_names(pages: Iterable[CarvedPage], oracle: Oracle) -> frozenset[str]:
    """Every name that is also a text symbol, in kallsyms or on any carved text line.

    A data line under such a name is the static twin of a function
    (``kern_path``, ``pt_regs_offset``): measured on ``debian-12_6.1.0-28-amd64``,
    those collisions were most of the residue's wrong answers, because a
    profile resolves the name to the function.
    """
    carved = {
        line.name
        for page in pages
        for line in page.lines
        if line.letter.upper() in _TEXT_LIKE_LETTERS
    }
    return frozenset(carved | oracle.text_table.keys())


@dataclass(frozen=True)
class Resolution:
    """The adoptable names and every refusal, by reason."""

    symbols: dict[str, tuple[int, str]]
    conflicting: list[str]
    text_collisions: list[str]
    compiler_local: list[str]


def _refusal_reason(
    name: str,
    addresses: set[int],
    collisions: frozenset[str],
) -> str | None:
    if is_compiler_local(name):
        return "compiler_local"
    if name in collisions:
        return "text_collisions"
    return "conflicting" if len(addresses) != 1 else None


def resolve_names(
    pages: Iterable[JudgedPage],
    witnesses: Iterable[JudgedPage],
    oracle: Oracle,
    collisions: frozenset[str],
) -> Resolution:
    """One (link address, letter) per name, refusing any name that is not unambiguous.

    *pages* supply names; *witnesses* only vote. A name a witness places at a
    different address is refused even though the witness itself is never
    adopted from -- a disagreement is evidence whichever copy is wrong.
    Weak-object lines on either vote too (`VOTING_TYPE_LETTERS`).
    *collisions* are names that are also text symbols (see `text_names`).
    """
    pages = list(pages)
    witnessed = _link_addresses([*witnesses, *pages], oracle, VOTING_TYPE_LETTERS)
    resolved: dict[str, tuple[int, str]] = {}
    refused: dict[str, list[str]] = {
        "conflicting": [],
        "text_collisions": [],
        "compiler_local": [],
    }
    for name, copies in _link_addresses(pages, oracle).items():
        addresses = {address for address, _ in copies | witnessed.get(name, set())}
        reason = _refusal_reason(name, addresses, collisions)
        if reason is None:
            resolved[name] = min(copies)
        else:
            refused[reason].append(name)
    return Resolution(resolved, *(sorted(refused[key]) for key in refused))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _verdict_counts(judged: Sequence[JudgedPage]) -> dict[str, int]:
    counts = {verdict.value: 0 for verdict in PageVerdict}
    for entry in judged:
        counts[entry.verdict.value] += 1
    for frame in PageFrame:
        counts[f"validated_{frame.value}_frame"] = sum(
            1 for e in judged if e.frame is frame and e.verdict is not PageVerdict.UNJUDGED
        )
    return counts


def _report(
    stats: dict[str, Any],
    judged: Sequence[JudgedPage],
    placement: Placement,
    resolution: Resolution,
    started: float,
) -> dict[str, Any]:
    return {
        **stats,
        "pages": _verdict_counts(judged),
        "data_only_pages_accepted": len(placement.placed),
        "data_only_pages_refused": placement.unplaced,
        "data_only_conflict_witnesses": len(placement.witnesses),
        "data_only_withheld_other_build": placement.withheld_for_other_build,
        "names_refused_conflict": len(resolution.conflicting),
        "names_refused_conflict_sample": resolution.conflicting[:20],
        "names_refused_text_collision": len(resolution.text_collisions),
        "names_refused_compiler_local": len(resolution.compiler_local),
        "symbols_offered": len(resolution.symbols),
        "seconds": round(time.monotonic() - started, 3),
    }


def carve_system_map_residue(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    text_table: Mapping[str, int],
    anchors: Mapping[str, int],
    kaslr_shift: int,
    page_filter_budget_s: float | None = None,
) -> ResidueResult:
    """Link-frame data symbols from build-verified ``System.map`` residue pages.

    *text_table* is kallsyms' link-frame text table (name -> address) and
    *anchors* every independently recovered link-frame data address; neither
    is mutated. *kaslr_shift* is the running kernel's slide, used to recognise
    live-frame (``/proc/kallsyms``-shaped) residue. *page_filter_budget_s*
    bounds the sweep; a truncated sweep says so in the report.
    """
    started = time.monotonic()
    oracle = Oracle(text_table=text_table, anchors=anchors, kaslr_shift=kaslr_shift)
    pages, stats = carve_pages(dump, arch, budget_s=page_filter_budget_s)
    judged = [judge_page(page, oracle) for page in pages]
    validated = [j for j in judged if j.verdict in _VALIDATED]
    placement = _withhold_if_contaminated(place_unjudged(judged, oracle), judged)
    placed = placement.placed
    resolution = resolve_names(
        [*validated, *placed],
        placement.witnesses,
        oracle,
        text_names(pages, oracle),
    )
    report = _report(stats, judged, placement, resolution, started)
    logger.info(
        "System.map residue: %d pages carved, %d validated, %d other-build, "
        "%d data-only accepted, %d names offered, %d refused (%.2fs)",
        len(pages),
        len(validated),
        report["pages"][PageVerdict.OTHER_BUILD.value],
        len(placed),
        len(resolution.symbols),
        len(resolution.conflicting),
        report["seconds"],
    )
    return ResidueResult(symbols=resolution.symbols, report=report)


_VALIDATED = frozenset({PageVerdict.VALIDATED_TEXT, PageVerdict.VALIDATED_ANCHOR})


# ---------------------------------------------------------------------------
# Pipeline adoption
# ---------------------------------------------------------------------------


def oracle_tables(
    symbols: Mapping[str, int],
    symbol_types: Mapping[str, str],
    arch: ArchDefinition,
    exclude: Iterable[str] = (),
) -> tuple[dict[str, int], dict[str, int]]:
    """Split the assembled link-frame table into (text table, data anchors).

    Text is whatever kallsyms typed ``t``/``T``. Every other name with a
    kernel-VA address is an anchor -- kallsyms data under
    ``CONFIG_KALLSYMS_ALL=y``, vmcoreinfo, the ``__ksymtab`` carve, the
    synthesised names. Per-CPU offsets are not addresses and are left out.
    *exclude* names tiers that must not vouch for this one (the window-based
    ``System.map`` tier, which reads the same kind of residue).
    """
    excluded = frozenset(exclude)
    text = {
        name: address
        for name, address in symbols.items()
        if symbol_types.get(name, "").upper() == "T"
    }
    anchors = {
        name: address
        for name, address in symbols.items()
        if name not in text and name not in excluded and arch.is_kernel_va(address)
    }
    return text, anchors


def agreement_with_table(
    offered: Mapping[str, int],
    table: Mapping[str, int],
) -> dict[str, Any]:
    """How the residue's answers compare with names the table already held."""
    shared = [name for name in offered if name in table]
    disagreeing = sorted(name for name in shared if offered[name] != table[name])
    return {
        "compared": len(shared),
        "agreed": len(shared) - len(disagreeing),
        "disagreement_sample": [
            f"{name}: residue {offered[name]:#x} vs table {table[name]:#x}"
            for name in disagreeing[:20]
        ],
    }


def adopt_system_map_residue(
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    *,
    symbol_types: Mapping[str, str],
    kaslr_shift: int,
    exclude: Iterable[str] = (),
    budget_s: float | None = None,
    offered_sink: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Carve, verify and gap-fill *symbols* in place; return the provenance record.

    The record's ``symbols`` lists the names actually adopted, in the shape
    every other tier's adoption record uses. *offered_sink*, when given,
    receives every verified answer before gap-fill discards the ones the table
    already holds (``extract --force-recovery residue``).
    """
    text_table, anchors = oracle_tables(symbols, symbol_types, arch, exclude)
    residue = carve_system_map_residue(
        dump,
        arch,
        text_table=text_table,
        anchors=anchors,
        kaslr_shift=kaslr_shift,
        page_filter_budget_s=budget_s,
    )
    offered = {name: address for name, (address, _) in residue.symbols.items()}
    if offered_sink is not None:
        offered_sink.update(offered)
    agreement = agreement_with_table(offered, symbols)
    adopted = adopt_gap_symbols(symbols, offered, PROVENANCE)
    return {
        "provenance": PROVENANCE,
        "symbols": sorted(adopted),
        "oracle_text_names": len(text_table),
        "oracle_anchor_names": len(anchors),
        "agreement_with_table": agreement,
        **residue.report,
    }
