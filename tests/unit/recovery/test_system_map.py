"""Tests for recovering data-symbol addresses from a page-cache ``System.map``.

Three things carry the correctness weight here, mirrored by the three test
classes below. First, `_LINE` is the only thing standing between a real
symbol table line and an unrelated byte sequence that merely looks like one --
its anchoring is what keeps a match from being "found somewhere in the
window" rather than "is the whole line." Second, `_resolve_duplicates` is the
policy that decides which of several same-named lines the running kernel
would agree with; the module's own docstring records that resolving by
address (highest or lowest) is wrong on hundreds of the corpus's duplicate
groups, so the tests construct every duplicate fixture with three distinct
addresses precisely so a wrong policy has somewhere to go instead of the
right answer. Third, `_locate_best_window` must score every anchor hit
rather than stop at the first: the module's own docstring cites a real
corpus dump where the first hit for `" T _text\\n"` sits in a window that is
12.68% grammar and a later hit is 99.96%, so a fixture with a sparse first
hit and a dense second hit is the direct test of that claim.

No dump is needed for any of this. `recover_page_cache_system_map` touches
exactly three members of `MemoryDump` -- `scan_patterns`, `read`, and
`format.physical_ranges()` -- so a small fake backed by plain `bytes`
segments is a complete stand-in, and it is what lets a sparse region and a
dense one be placed at addresses far enough apart that the window-dedup
logic keeps them as separate candidates.
"""

from __future__ import annotations

import os
import pathlib
import re

import pytest

from pakunoda.recovery.system_map import (
    _ANCHORS,
    _GLOBAL_TYPE_LETTERS,
    _LINE,
    _MAX_ANCHOR_HITS,
    _MIN_AGREEMENT,
    _MIN_SHARED_NAMES,
    _PAGE_CACHE_GRANULARITY,
    SYSTEM_MAP_LOW_AGREEMENT_WARNING,
    SYSTEM_MAP_NO_LINES_WARNING,
    SYSTEM_MAP_NO_ORACLE_WARNING,
    SYSTEM_MAP_NO_REGION_WARNING,
    SYSTEM_MAP_TOO_FEW_SHARED_WARNING,
    SystemMapFacts,
    _anchor_hits,
    _locate_best_window,
    _parse_window,
    _resolve_duplicates,
    _scan_window_names,
    recover_page_cache_system_map,
)

ACQUIRED = pathlib.Path(__file__).resolve().parents[3] / "experiments" / "dumps" / "acquired"
REAL_ARM64_DUMP = ACQUIRED / "debian-12_6.1.0-28-arm64.lime"


# ---------------------------------------------------------------------------
# Fake dump: only the three MemoryDump members recover_page_cache_system_map touches
# ---------------------------------------------------------------------------


class _FakeFormat:
    """Stand-in for ``DumpFormat``: only ``physical_ranges`` is touched."""

    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _FakeDump:
    """Physical memory as a handful of disjoint byte segments.

    Each segment is addressed by its own physical start, so two segments can
    sit far apart without allocating everything in between -- which is what
    lets the window-selection fixture place a sparse region and a dense one
    many megabytes apart without a multi-megabyte buffer.
    """

    def __init__(self, segments: dict[int, bytes]) -> None:
        self._segments = dict(segments)
        self.format = _FakeFormat(
            [(start, start + len(payload)) for start, payload in sorted(segments.items())]
        )

    def scan_patterns(self, patterns: list[bytes], regions: object, max_results: int) -> list[int]:
        """Find any of *patterns* within each region, in one combined pass.

        Mirrors the real `MemoryDump.scan_patterns`: the patterns are joined
        into a single alternation regex and matched once per region -- not
        once per pattern -- so a fixture counting calls to this method can
        tell a genuinely combined pass apart from a disguised per-pattern
        loop. Each region here corresponds exactly to one segment (both are
        built from the same `physical_ranges` list), so the segment is
        looked up by the region's own start rather than re-deriving overlap.
        """
        combined = re.compile(b"|".join(re.escape(p) for p in patterns))
        hits: list[int] = []
        for region in regions:  # type: ignore[attr-defined]
            payload = self._segments.get(region.start)
            if payload is None:
                continue
            for match in combined.finditer(payload):
                hits.append(region.start + match.start())
                if len(hits) >= max_results:
                    return hits
        return hits

    def read(self, phys: int, size: int) -> bytes:
        for start, payload in self._segments.items():
            end = start + len(payload)
            if start <= phys and phys + size <= end:
                offset = phys - start
                return payload[offset : offset + size]
        raise ValueError(f"read [{phys:#x}, +{size}) not within a fake segment")


def _recover(
    dump: _FakeDump, kallsyms_symbols: dict[str, int]
) -> tuple[SystemMapFacts | None, str | None]:
    """Call the recovery, ignoring the unused ``arch``/``config`` parameters.

    Both are read by nothing in the module under test (`del arch, config`
    is the first line of the function body), so a fake dump paired with
    ``None`` for each is a faithful call, not a shortcut.
    """
    return recover_page_cache_system_map(
        dump,  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        kallsyms_symbols,
    )


def _map_line(addr: int, letter: str, name: str, width: int = 16) -> bytes:
    """One well-formed ``System.map`` line, exactly as `_LINE` expects it.

    *width* is the zero-padded hex width of the address, and `_LINE` accepts
    exactly two values for it: 16 for an LP64 map and 8 for a 32-bit one. It
    defaults to 16 so every fixture written before 8 was accepted keeps
    describing the same bytes.
    """
    return f"{addr:0{width}x} {letter} {name}\n".encode("ascii")


def _page_safe(payload: bytes) -> bytes:
    """Re-lay *payload* so no grammar line straddles a page boundary.

    A page-cache window can splice unrelated file offsets at a page edge, so
    `_parse_window` discards any line that is not wholly inside one page --
    which on a flat `b"".join(lines)` fixture silently drops roughly one line
    per 4096 bytes and moves every pinned counter. That rule has its own
    tests in `TestPageBoundarySplices`; the fixtures here are about duplicate
    resolution and the validation gate, so they pad each page out with a
    non-grammar filler line instead of depending on where the seams land.
    """
    out = bytearray()
    for line in payload.splitlines(keepends=True):
        room = _PAGE_CACHE_GRANULARITY - (len(out) % _PAGE_CACHE_GRANULARITY)
        if len(line) > room:
            out += b"#" * (room - 1) + b"\n"
        out += line
    return bytes(out)


# ---------------------------------------------------------------------------
# Grammar
# ---------------------------------------------------------------------------


class TestLineGrammar:
    def test_matches_a_well_formed_line(self) -> None:
        match = _LINE.match(b"ffff800008d01f80 d socket_file_ops")
        assert match is not None
        assert match.group(1) == b"ffff800008d01f80"
        assert match.group(2) == b"d"
        assert match.group(3) == b"socket_file_ops"

    @pytest.mark.parametrize(
        ("raw", "reason"),
        [
            (b"f" * 15 + b" d name", "15 hex digits is one short"),
            (b"f" * 17 + b" d name", "17 hex digits is one too many"),
            (b"F" * 16 + b" d name", "uppercase hex is not in [0-9a-f]"),
            (b"f" * 16 + b" dd name", "two-letter type field"),
            (b"f" * 16 + b" d na-me", "hyphen is outside [A-Za-z_0-9.]"),
            (b"f" * 16 + b" d name extra", "trailing content after the name"),
        ],
    )
    def test_rejects_malformed_lines(self, raw: bytes, reason: str) -> None:
        assert _LINE.match(raw) is None, reason

    def test_matches_a_well_formed_32_bit_line(self) -> None:
        """The capability the 16-digit-only pattern did not have.

        A genuine i386 ``System.map`` writes 8 hex digits per address, so the
        old pattern matched zero lines of one and the whole rung was blind to
        every 32-bit kernel. It failed closed rather than wrong, which is why
        this was a missing capability and not a bad answer.
        """
        match = _LINE.match(b"c03d2000 D socket_file_ops")
        assert match is not None
        assert match.group(1) == b"c03d2000"
        assert match.group(2) == b"D"
        assert match.group(3) == b"socket_file_ops"

    @pytest.mark.parametrize("digits", list(range(9, 16)), ids=lambda d: f"{d}-digits")
    def test_rejects_every_width_between_the_two_machine_words(self, digits: int) -> None:
        """Why the pattern is an alternation and not the range `{8,16}`.

        `{8,16}` would accept all seven of these, and the difference is not
        cosmetic: `nm` pads every address to the full machine word, so 8 and
        16 are the only widths a linker writes and any other width is evidence
        the window is not a symbol table. A range would turn that evidence
        into an accepted line, and `_resolve_duplicates` downstream has no way
        to notice.
        """
        assert _LINE.match(b"f" * digits + b" d name") is None

    @pytest.mark.parametrize("digits", [7, 17], ids=["7-digits", "17-digits"])
    def test_rejects_widths_outside_both_machine_words(self, digits: int) -> None:
        assert _LINE.match(b"f" * digits + b" d name") is None

    def test_a_valid_line_embedded_in_a_window_matches_via_multiline(self) -> None:
        """Why `_parse_window` no longer needs to split on `\\n` before matching.

        `_LINE` is compiled with `re.MULTILINE`, so `$` anchors at every line
        boundary within the buffer, not only at the buffer's true end. A
        valid line followed by more window content is found directly by
        `_LINE.search`/`finditer` -- no need to isolate it by splitting
        first, which is what let `_parse_window` drop the split.
        """
        valid = b"ffff800008d01f80 d socket_file_ops"
        window = valid + b"\n" + b"more window content after it\n"

        match = _LINE.search(window)
        assert match is not None
        assert match.group(3) == b"socket_file_ops"
        assert _LINE.match(valid) is not None


# ---------------------------------------------------------------------------
# Duplicate resolution
# ---------------------------------------------------------------------------


class TestResolveDuplicates:
    def test_a_lone_instance_resolves_to_its_address(self) -> None:
        groups = {"foo": [(0x1000, "d")]}
        resolved, ambiguous = _resolve_duplicates(groups)
        assert resolved == {"foo": 0x1000}
        assert ambiguous == 0

    def test_exactly_one_global_letter_wins_over_lowest_and_highest(self) -> None:
        """Three distinct addresses, so a wrong policy has somewhere else to land.

        The lowercase instances sit at the lowest and highest addresses and
        the global one sits in between, so resolving by extreme address
        (either direction) gives a different, wrong, answer.
        """
        groups = {
            "foo": [
                (0x1000, "d"),  # lowest, local
                (0x9000, "b"),  # highest, local
                (0x5000, "T"),  # middle, global -- the one that must win
            ],
        }
        resolved, ambiguous = _resolve_duplicates(groups)
        assert resolved == {"foo": 0x5000}
        assert ambiguous == 0

    def test_two_global_letters_abstain(self) -> None:
        groups = {"foo": [(0x1000, "T"), (0x2000, "D")]}
        resolved, ambiguous = _resolve_duplicates(groups)
        assert "foo" not in resolved
        assert ambiguous == 1

    def test_zero_global_letters_abstain(self) -> None:
        groups = {"foo": [(0x1000, "d"), (0x2000, "b")]}
        resolved, ambiguous = _resolve_duplicates(groups)
        assert "foo" not in resolved
        assert ambiguous == 1

    def test_lowercase_d_uppercase_d_resolves_to_the_uppercase(self) -> None:
        groups = {"foo": [(0x1000, "d"), (0x2000, "D")]}
        resolved, _ = _resolve_duplicates(groups)
        assert resolved == {"foo": 0x2000}

    def test_lowercase_t_uppercase_t_resolves_to_the_uppercase(self) -> None:
        groups = {"foo": [(0x1000, "t"), (0x2000, "T")]}
        resolved, _ = _resolve_duplicates(groups)
        assert resolved == {"foo": 0x2000}

    def test_uppercase_a_is_not_global_and_abstains(self) -> None:
        """`A` is uppercase but is excluded on purpose -- see the source comment.

        On four corpus dumps it marks a per-CPU offset, not a linkage-comparable
        address, so a group of one `A` and one `b` must abstain exactly like a
        group with zero global letters -- not resolve to the `A`.
        """
        assert "A" not in _GLOBAL_TYPE_LETTERS
        groups = {"foo": [(0x1000, "A"), (0x2000, "b")]}
        resolved, ambiguous = _resolve_duplicates(groups)
        assert "foo" not in resolved
        assert ambiguous == 1

    def test_uppercase_w_is_not_global_and_abstains(self) -> None:
        assert "W" not in _GLOBAL_TYPE_LETTERS
        groups = {"foo": [(0x1000, "W"), (0x2000, "b")]}
        resolved, ambiguous = _resolve_duplicates(groups)
        assert "foo" not in resolved
        assert ambiguous == 1

    def test_global_type_letters_is_exactly_tdbr(self) -> None:
        """Pin the whole set, not just the two exclusions above.

        `test_uppercase_a_is_not_global_and_abstains` and
        `test_uppercase_w_is_not_global_and_abstains` each guard against a
        dangerous *merge* with `kallsyms_scanner._EMIT_SYMBOL_TYPES` (`"TDBRAW"`,
        matched case-insensitively) -- that constant answers which ELF section a
        symbol lives in, a different question from the case-sensitive linkage
        question `_GLOBAL_TYPE_LETTERS` answers here (is this symbol globally
        visible; lowercase means file-local). But neither of those two negative
        assertions would notice a letter silently *dropped* from this set --
        e.g. `"TDBR"` shrinking to `"TDB"` still satisfies "A" and "W" not in
        it. This positive pin is what catches that.

        The expected set is on the left only because ruff's SIM300 reads an
        ALL_CAPS name as the constant and wants it on the right; `==` is
        symmetric, so the pin is unaffected.
        """
        assert frozenset("TDBR") == _GLOBAL_TYPE_LETTERS


# ---------------------------------------------------------------------------
# Validation gate: recover_page_cache_system_map
# ---------------------------------------------------------------------------


def _build_system_map_dump(
    *,
    agree: int,
    disagree: int,
    unshared: int = 0,
    oracle_only: int = 0,
    ambiguous_duplicates: int = 0,
    segment_start: int = 0x1000_0000,
    address_width: int = 16,
) -> tuple[_FakeDump, dict[str, int]]:
    """A single-segment fake dump with an anchor line plus controlled overlap.

    ``agree`` names resolve to the same address kallsyms already has,
    ``disagree`` names resolve to a different one, and ``unshared`` names are
    absent from kallsyms altogether -- so the caller can hit any exact shared
    count or agreement fraction it needs.

    ``oracle_only`` is the mirror of ``unshared``: names kallsyms carries that
    the map does not. It exists because the *size* of the oracle is now a gate
    in its own right -- an oracle below `_MIN_SHARED_NAMES` names is refused as
    unusable before the overlap is even measured. Without this knob the oracle
    is exactly the shared names and nothing else, which makes ``agree=99``
    ambiguous between "the map overlaps too little" and "the oracle is too
    small to judge with"; padding separates the two so a test can aim at one.

    ``address_width`` is the hex width every line is written at: 16 for an LP64
    map, 8 for a 32-bit one. It exists so the whole validation gate can be run
    over a genuine i386 map, which `_LINE` used to match zero lines of, and it
    defaults to 16 so no existing caller's fixture changes.

    ``ambiguous_duplicates`` gives that many of the ``agree`` names a second
    line, at a different address and with a second *lowercase* type letter, so
    `_resolve_duplicates` sees no globally-linked instance and abstains. It is
    the only knob that makes a line and a name two different quantities: with
    every other setting the map holds exactly one line per name, so
    ``line_count`` and ``unique_names`` are numerically equal on every other
    fixture in this file and no assertion can tell them apart.
    """
    lines = [_map_line(0x1000, "T", "_text", address_width)]  # anchor bait; kept out of kallsyms
    kallsyms: dict[str, int] = {}
    addr = 0x2000

    for i in range(agree):
        name = f"agree_sym_{i}"
        lines.append(_map_line(addr, "d", name, address_width))
        kallsyms[name] = addr
        addr += 0x40

    # A second line for a name already emitted above, at a different address
    # and with a second lowercase letter, so neither instance is globally
    # linked and the name resolves to nothing. Emitted here rather than beside
    # the original so the two instances are not adjacent in the byte stream --
    # `_parse_window` groups by name, and this keeps the fixture from
    # accidentally testing adjacency instead.
    for i in range(ambiguous_duplicates):
        lines.append(_map_line(addr, "b", f"agree_sym_{i}", address_width))
        addr += 0x40

    for i in range(disagree):
        name = f"disagree_sym_{i}"
        lines.append(_map_line(addr, "d", name, address_width))
        kallsyms[name] = addr + 0x8  # a different address: this one disagrees
        addr += 0x40

    for i in range(unshared):
        name = f"unshared_sym_{i}"
        lines.append(_map_line(addr, "d", name, address_width))
        addr += 0x40

    # Deliberately never appended to `lines`: these are in kallsyms only.
    for i in range(oracle_only):
        kallsyms[f"oracle_only_sym_{i}"] = addr
        addr += 0x40

    dump = _FakeDump({segment_start: _page_safe(b"".join(lines))})
    return dump, kallsyms


def _map_with_no_shared_names(*, oracle_only: int = 0) -> tuple[_FakeDump, dict[str, int]]:
    """A map the parse fully accepts, overlapping the oracle on nothing.

    Every oracle-side test needs the same background: a region that is
    unmistakably a System.map, so that whatever the refusal names, it cannot
    be the map's own legibility. 500 lines is far above any gate and none of
    them is shared, which leaves the oracle's size as the only variable --
    set here by *oracle_only*, or by the dict the test hands `_recover`.
    """
    return _build_system_map_dump(
        agree=0,
        disagree=0,
        unshared=500,
        oracle_only=oracle_only,
    )


class TestValidationGate:
    def test_fewer_than_the_floor_refuses_naming_the_actual_count(self) -> None:
        """The overlap is 99; the oracle itself is a comfortable 199 names.

        The padding is what aims this test at the overlap gate rather than at
        the oracle-size gate that now precedes it. Without it the oracle would
        be exactly the 99 shared names, and the run would be refused for having
        nothing to validate against -- a true statement, but not this test's.
        """
        dump, kallsyms = _build_system_map_dump(
            agree=_MIN_SHARED_NAMES - 1,
            disagree=0,
            oracle_only=_MIN_SHARED_NAMES,
        )

        facts, refusal = _recover(dump, kallsyms)

        assert facts is None
        assert refusal == SYSTEM_MAP_TOO_FEW_SHARED_WARNING.format(
            _MIN_SHARED_NAMES - 1,
            _MIN_SHARED_NAMES,
        )

    def test_at_the_floor_is_not_refused_for_being_too_few(self) -> None:
        """One more shared name than the previous case, and full agreement."""
        dump, kallsyms = _build_system_map_dump(agree=_MIN_SHARED_NAMES, disagree=0)

        facts, refusal = _recover(dump, kallsyms)

        assert refusal is None
        assert facts is not None
        assert facts.shared_with_kallsyms == _MIN_SHARED_NAMES

    def test_agreement_below_the_threshold_refuses_naming_the_percentage(self) -> None:
        # 200 shared names, 180 agreeing: 90.0%, comfortably below the threshold.
        dump, kallsyms = _build_system_map_dump(agree=180, disagree=20)

        facts, refusal = _recover(dump, kallsyms)

        assert facts is None
        assert refusal == SYSTEM_MAP_LOW_AGREEMENT_WARNING.format(
            90.0,
            200,
            _MIN_AGREEMENT * 100,
        )

    def test_agreement_exactly_at_the_threshold_passes(self) -> None:
        """The gate is ``>=``: exactly 99.0% must pass, not refuse."""
        # 200 shared names, 198 agreeing: exactly 99.0%.
        dump, kallsyms = _build_system_map_dump(agree=198, disagree=2)

        facts, refusal = _recover(dump, kallsyms)

        assert refusal is None
        assert facts is not None
        assert facts.agreement_rate == pytest.approx(0.99)

    def test_agreement_above_the_threshold_passes_with_facts(self) -> None:
        dump, kallsyms = _build_system_map_dump(agree=200, disagree=0)

        facts, refusal = _recover(dump, kallsyms)

        assert refusal is None
        assert facts is not None
        assert facts.shared_with_kallsyms == 200
        assert facts.agreement_rate == pytest.approx(1.0)

    def test_the_reported_counters_are_pinned_apart_by_a_duplicate_name(self) -> None:
        """Lines, names and abstentions must be three numbers, not one repeated.

        Every other fixture here emits exactly one line per name, so
        ``line_count`` and ``unique_names`` come out equal -- 201 and 201 on
        ``agree=200`` -- and an assertion on either is satisfied by the other.
        Measured with this test deselected: replacing the ``line_count``
        computation with ``0``, or with ``len(groups)``, leaves every other
        test in this file green.

        One duplicated name is enough to separate all four counters: 202 lines
        over 201 names, one of which resolves to nothing, leaving 199 of the
        200 agreeing names shared. The agreement rate stays 1.0, so the run
        still reaches the facts rather than a refusal.
        """
        dump, kallsyms = _build_system_map_dump(
            agree=200,
            disagree=0,
            ambiguous_duplicates=1,
        )

        facts, refusal = _recover(dump, kallsyms)

        assert refusal is None
        assert facts is not None
        assert facts.line_count == 202
        assert facts.unique_names == 201
        assert facts.ambiguous_names == 1
        assert facts.shared_with_kallsyms == 199
        assert facts.agreement_rate == pytest.approx(1.0)

    def test_kallsyms_symbols_argument_is_not_mutated(self) -> None:
        dump, kallsyms = _build_system_map_dump(agree=200, disagree=0)
        before = dict(kallsyms)

        _recover(dump, kallsyms)

        assert kallsyms == before

    def test_no_anchor_hit_anywhere_returns_the_no_region_warning(self) -> None:
        """A dump with neither a map nor an oracle reports the missing map.

        The empty dict is not incidental: it makes this test pin the region
        search's *precedence* as well as its result. The oracle-size gate that
        now runs later would also fire on this input, so if the two were ever
        reordered the refusal here would name the oracle instead -- and every
        dump without kallsyms would be reported as an oracle failure even when
        the page cache simply holds no System.map.
        """
        dump = _FakeDump({0x1000: b"nothing resembling a System.map here\n" * 5})

        facts, refusal = _recover(dump, {})

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_REGION_WARNING


# ---------------------------------------------------------------------------
# The oracle-side gate: is there anything to validate against at all?
# ---------------------------------------------------------------------------


class TestUnusableOracleIsNamedAsTheCause:
    """The rung must not blame the map for the failure that summoned it.

    This tier runs *because* the tiers above it fell short, so the run that
    most needs a page-cache System.map is the run with the least to check one
    against. The overlap gate cannot see that: with an empty oracle ``shared``
    is empty by construction, and the old refusal read "System.map shares only
    0 names with kallsyms" -- a sentence about the map, describing a failure of
    kallsyms. Both outcomes still refuse; what these tests pin is that the
    reported cause is the true one.
    """

    def test_an_empty_oracle_names_the_oracle_not_the_overlap(self) -> None:
        dump, _ = _map_with_no_shared_names()

        facts, refusal = _recover(dump, {})

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_ORACLE_WARNING.format(0, _MIN_SHARED_NAMES)
        # The pre-fix sentence must be gone, not merely joined: it is the
        # wrong cause, and a refusal naming both would still mislead.
        assert "shares only" not in refusal
        # Pinned as literals rather than through the constant. Comparing a
        # refusal against `SYSTEM_MAP_NO_ORACLE_WARNING.format(...)` says the
        # right branch was taken but nothing about what it says -- measured,
        # emptying the constant's text leaves every other test in this file
        # green. The wording is the deliverable of this tier, so these two pin
        # it: the sentence identifies the missing table, and it stops at the
        # supplier rather than going on to assert what kallsyms did.
        assert refusal.startswith("no symbol table to validate System.map against")
        assert refusal.endswith("kallsyms is the usual supplier")

    def test_a_near_empty_oracle_names_the_oracle_too(self) -> None:
        """One recovered name -- `linux_banner` on a kallsyms-less dump.

        The literal empty dict is not the production shape: the pipeline hands
        this function its whole accumulated table, and the banner-synthesis
        tier above assigns ``symbols["linux_banner"]`` before this call. A gate
        keyed on emptiness alone would therefore almost never fire on a real
        dump, so the gate is keyed on the floor instead.
        """
        dump, _ = _map_with_no_shared_names()

        facts, refusal = _recover(dump, {"linux_banner": 0xFFFFFFFF81000080})

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_ORACLE_WARNING.format(1, _MIN_SHARED_NAMES)
        # The gate measures the accumulated table, not kallsyms, and this one
        # is not empty. An earlier draft of the message ended "kallsyms is the
        # usual supplier and it produced none", which is a claim about a thing
        # the check never looked at -- and false here, and false on any partial
        # kallsyms decode that lands under the floor.
        assert "produced none" not in refusal

    def test_one_short_of_the_floor_still_names_the_oracle(self) -> None:
        dump, kallsyms = _map_with_no_shared_names(
            oracle_only=_MIN_SHARED_NAMES - 1,
        )
        assert len(kallsyms) == _MIN_SHARED_NAMES - 1

        facts, refusal = _recover(dump, kallsyms)

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_ORACLE_WARNING.format(
            _MIN_SHARED_NAMES - 1,
            _MIN_SHARED_NAMES,
        )

    def test_at_the_floor_the_map_is_judged_on_the_overlap_again(self) -> None:
        """The far side of the same boundary, so the gate cannot swallow both.

        One more oracle name than the previous case. The oracle is now large
        enough to mean something, the map overlaps it on nothing, and the
        refusal must go back to naming the overlap -- otherwise a gate meant to
        special-case a missing oracle would have quietly replaced the overlap
        gate for every map.
        """
        dump, kallsyms = _map_with_no_shared_names(
            oracle_only=_MIN_SHARED_NAMES,
        )
        assert len(kallsyms) == _MIN_SHARED_NAMES

        facts, refusal = _recover(dump, kallsyms)

        assert facts is None
        assert refusal == SYSTEM_MAP_TOO_FEW_SHARED_WARNING.format(
            0,
            _MIN_SHARED_NAMES,
        )


_I386_MAP_LINES = [
    (0xC0100000, "T", "_text"),
    (0xC0100000, "T", "_stext"),
    (0xC03D2000, "D", "socket_file_ops"),
    (0xC03D3000, "D", "module_kset"),
]


def _map_dump_at_width(width: int) -> tuple[_FakeDump, int, int]:
    """The same four i386 lines, written at *width* hex digits per address.

    Returns the dump plus the region bounds `_locate_best_window` will report
    for it, so a caller can assert on a formatted refusal without restating
    the arithmetic. Measured: all four strings in `_ANCHORS` occur exactly once
    in this payload at any width, so the region is located the same way a real
    map's would be, and the address width is the only variable left.
    """
    payload = b"".join(
        f"{addr:0{width}x} {letter} {name}\n".encode("ascii")
        for addr, letter, name in _I386_MAP_LINES
    )
    start = 0x1000_0000
    return _FakeDump({start: payload}), start, start + len(payload)


def _thirty_two_bit_map_dump() -> tuple[_FakeDump, int, int]:
    """A genuine i386 System.map: real grammar, real anchors, 8-digit addresses.

    This used to be the fixture for "a located region that parses to nothing,"
    because `_LINE` demanded 16 hex digits and so matched none of it. That was
    the 32-bit blindness itself, not a property worth pinning, and `_LINE` now
    accepts 8 digits -- so this fixture has changed sides: it is the input
    `TestThirtyTwoBitMapsAreParsed` shows *does* parse. The no-grammar tests
    moved to `_wrong_width_map_dump`.
    """
    return _map_dump_at_width(8)


def _wrong_width_map_dump() -> tuple[_FakeDump, int, int]:
    """Map-shaped text at a width no linker writes: 12 hex digits per address.

    `_LINE` accepts exactly 8 or exactly 16 -- the two machine words -- and
    nothing between, because `nm` pads every address to the full word. So a
    12-digit address is evidence that the window is not a symbol table at all,
    which is precisely the state `SYSTEM_MAP_NO_LINES_WARNING` reports. It
    stands in for the real causes -- stray text that satisfies an anchor, a
    half-paged-out map -- while keeping the fixture as close to a map as
    possible, so the tests below isolate the grammar gate and nothing else.
    """
    return _map_dump_at_width(12)


class TestRegionWithoutGrammarNamesTheWidth:
    def test_an_unparseable_region_names_the_grammar_not_the_oracle(self) -> None:
        """A located region that parses to nothing is refused for that reason.

        The module's own note on `_LINE` recorded that this used to fall
        through to the overlap gate and report "shares 0 names with kallsyms".
        The region is real and was located by a real anchor; what is wrong with
        it is that none of it is grammar, and that is what the refusal must say.

        The oracle here is deliberately far above `_MIN_SHARED_NAMES`, so the
        oracle-size gate cannot fire and the address width is the only cause
        left standing. That isolation is the point: the sibling test below is
        the one that reads both gates at once, and it is the only one that may.
        """
        dump, start, end = _wrong_width_map_dump()
        oracle = {f"unrelated_sym_{i}": 0x1000 + i for i in range(_MIN_SHARED_NAMES * 2)}

        facts, refusal = _recover(dump, oracle)

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_LINES_WARNING.format(start, end)
        assert "shares only" not in refusal

    def test_the_grammar_gate_is_asked_before_the_oracle_gate(self) -> None:
        """Both gates hold at once; the refusal must name the map, not the oracle.

        This is the only input in the file on which the two gates added for
        this rung are *both* applicable, so it is the only one whose refusal
        distinguishes their order. Swapping them in the module changes the
        message here and nowhere else.

        The empty oracle is therefore load-bearing and must not be widened.
        Measured: with the oracle raised to 200 names, a module whose two
        gates are swapped passes the entire suite -- the swap becomes
        invisible, which is exactly what happened before this test existed.
        """
        dump, start, end = _wrong_width_map_dump()

        facts, refusal = _recover(dump, {})

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_LINES_WARNING.format(start, end)


# ---------------------------------------------------------------------------
# 32-bit maps: the capability the 16-digit-only pattern did not have
# ---------------------------------------------------------------------------


#: The three real ``System.map`` files this rung's 32-bit support was measured
#: against, and the line count each yields. In every case the count is exactly
#: the file's newline count, so the measurement says two things at once: every
#: line parses, and none is invented. They live outside the repository -- the
#: corpus ships via Zenodo, not git -- so each test skips when its file is
#: absent rather than failing.
_REAL_MAPS = {
    "2.6.26-2-686/i386": (
        pathlib.Path.home()
        / "Downloads/temp_extract_dir 2/Ulysses/Debian5_26/boot/System.map-2.6.26-2-686",
        28531,
    ),
    "3.10.0-1062.el7/x86_64": (
        pathlib.Path.home()
        / "Downloads/temp_extract_dir 2/temp_extract_dir/Centos7.3.10.1062/boot"
        / "System.map-3.10.0-1062.el7.x86_64",
        86767,
    ),
}


class TestThirtyTwoBitMapsAreParsed:
    """An i386 map is read, not merely refused legibly.

    The old pattern's 16-digit width failed closed on every 32-bit kernel: the
    region was located, no line matched, and the rung declined. These tests pin
    the other side of that -- the same fixtures now parse, and one carries all
    the way through the validation gate to `SystemMapFacts`.
    """

    def test_every_line_of_an_i386_map_is_grammar(self) -> None:
        dump, _start, _end = _thirty_two_bit_map_dump()

        best = _locate_best_window(dump)

        assert best is not None
        assert sorted(best.groups) == [
            "_stext",
            "_text",
            "module_kset",
            "socket_file_ops",
        ]
        assert sum(len(v) for v in best.groups.values()) == len(_I386_MAP_LINES)

    def test_an_i386_map_clears_the_validation_gate_end_to_end(self) -> None:
        """Not just parsed: accepted, with facts the caller can adopt.

        The 8-digit width is the only difference from the LP64 fixtures the
        rest of this file accepts, so a pass here says the whole chain
        downstream of `_LINE` -- duplicate resolution, the oracle gate, the
        agreement gate, the counters -- is width-blind, as it should be. The
        addresses reach `SystemMapFacts` as plain `int`, and nothing between
        `_LINE` and the ISF asks how many digits wrote them.
        """
        dump, kallsyms = _build_system_map_dump(
            agree=_MIN_SHARED_NAMES + 50,
            disagree=0,
            address_width=8,
        )

        facts, refusal = _recover(dump, kallsyms)

        assert refusal is None
        assert facts is not None
        assert facts.shared_with_kallsyms == _MIN_SHARED_NAMES + 50
        assert facts.agreement_rate == 1.0
        assert facts.ambiguous_names == 0
        # The i386 addresses survive verbatim: the first `agree` name sits at
        # 0x2000 by construction in `_build_system_map_dump`.
        assert facts.symbols["agree_sym_0"] == 0x2000

    def test_both_widths_are_accepted_by_the_same_code_path(self) -> None:
        """One grammar, two widths -- the counters must not tell them apart."""
        wide, wide_oracle = _build_system_map_dump(agree=150, disagree=0)
        narrow, narrow_oracle = _build_system_map_dump(
            agree=150,
            disagree=0,
            address_width=8,
        )

        wide_facts, _ = _recover(wide, wide_oracle)
        narrow_facts, _ = _recover(narrow, narrow_oracle)

        assert wide_facts is not None
        assert narrow_facts is not None
        assert narrow_facts.line_count == wide_facts.line_count
        assert narrow_facts.unique_names == wide_facts.unique_names
        assert narrow_facts.symbols == wide_facts.symbols

    @pytest.mark.parametrize("name", sorted(_REAL_MAPS), ids=sorted(_REAL_MAPS))
    def test_a_real_map_parses_to_exactly_its_line_count(self, name: str) -> None:
        """The measured claim, checked against the file rather than restated.

        `_LINE` is matched against the file's own bytes -- no dump, no window,
        no anchors -- because what is under test is the grammar, and a file is
        the cleanest possible window. Equality with the newline count is the
        load-bearing part: a lower number would mean lines the pattern cannot
        read, a higher one would mean matches the file does not contain.
        """
        path, expected = _REAL_MAPS[name]
        if not path.exists():
            pytest.skip(f"{path.name} not available")

        data = path.read_bytes()

        assert len(_LINE.findall(data)) == expected
        assert data.count(b"\n") == expected


# ---------------------------------------------------------------------------
# Window selection: every anchor hit is scored, not just the first
# ---------------------------------------------------------------------------


class TestWindowSelectionScoresEveryHit:
    def test_a_dense_later_hit_beats_a_sparse_earlier_one(self) -> None:
        """The measured failure mode this module exists to avoid.

        On the real ARM64 corpus dump, the earliest hit for `" T _text\\n"`
        sits at a text/non-text boundary where the surrounding window is only
        12.68% grammar, while a later hit in the same map is 99.96% grammar.
        This fixture reproduces that shape: a first, physically-earlier
        segment with almost no grammar lines, and a second, much richer one
        -- far enough away that the window-dedup logic keeps them as two
        distinct candidates rather than merging them.
        """
        junk_line = b"NOT-A-GRAMMAR-LINE-JUST-FILLER-TEXT\n"
        sparse_payload = (
            junk_line * 10
            + _map_line(0x1000, "T", "_text")  # the anchor hit
            + _map_line(0x2000, "t", "sparse_local")
        )
        dense_payload = (
            junk_line * 5
            + _map_line(0x1000, "T", "_text")  # the anchor's second hit
            + b"".join(_map_line(0x3000 + i * 0x40, "d", f"dense_sym_{i}") for i in range(50))
        )
        # Far enough apart (> _REGION_RADIUS // 2) that neither window's
        # candidate is discarded as a duplicate of the other.
        sparse_start = 0x1000_0000
        dense_start = 0x4000_0000
        dump = _FakeDump({sparse_start: sparse_payload, dense_start: dense_payload})

        best = _locate_best_window(dump)  # type: ignore[arg-type]

        assert best is not None
        assert best.start == dense_start, "the sparse, earlier hit must not win"
        assert len(best.groups) == 51  # 50 dense_sym_* names plus _text
        assert sum(len(v) for v in best.groups.values()) == 51


# ---------------------------------------------------------------------------
# Window dedup: a second hit near an already-examined center is never read
# ---------------------------------------------------------------------------


class _ReadCountingDump(_FakeDump):
    """Counts `read` calls, to prove a deduped hit's window is never read."""

    def __init__(self, segments: dict[int, bytes]) -> None:
        super().__init__(segments)
        self.read_calls = 0

    def read(self, phys: int, size: int) -> bytes:
        self.read_calls += 1
        return super().read(phys, size)


class TestDuplicateWindowDedup:
    def test_a_second_nearby_hit_is_deduped_without_being_read(self) -> None:
        """The `continue` guarding against re-examining a nearby center.

        Two occurrences of the same anchor line sit a few dozen bytes apart --
        well under `_REGION_RADIUS // 2` -- so `scan_patterns` reports both, but
        the second must be skipped before its window is ever read. A deduped
        window would read identical bytes anyway, so `groups`/`best` alone
        could not tell a working dedup apart from a missing one; counting
        `read` calls can.
        """
        line1 = _map_line(0x2000, "T", "_stext")  # anchor bait #1
        filler = b"XXXXXXXXXX\n"  # non-matching junk between the two hits
        line2 = _map_line(0x3000, "T", "_stext")  # anchor bait #2, close by
        extra = _map_line(0x4000, "d", "some_other_symbol")
        payload = line1 + filler + line2 + extra
        dump = _ReadCountingDump({0x2000_0000: payload})

        best = _locate_best_window(dump)  # type: ignore[arg-type]

        assert best is not None
        assert "_stext" in best.groups
        assert "some_other_symbol" in best.groups
        assert dump.read_calls == 1, "the deduped second hit must never be read"


# ---------------------------------------------------------------------------
# Window bounds: a hit outside every declared physical range has no window
# ---------------------------------------------------------------------------


class _OutOfRangeHitDump(_FakeDump):
    """Reports one anchor hit at a physical offset outside every declared range."""

    def __init__(self, segments: dict[int, bytes], out_of_range_offset: int) -> None:
        super().__init__(segments)
        self._out_of_range_offset = out_of_range_offset
        self._served = False

    def scan_patterns(self, patterns: object, regions: object, max_results: int) -> list[int]:
        if self._served:
            return []
        self._served = True
        return [self._out_of_range_offset]


class TestWindowOutsidePhysicalRanges:
    def test_a_hit_outside_every_physical_range_yields_no_window(self) -> None:
        """`_read_window` returns `None` for a center in no declared range,
        and `_locate_best_window` skips it via `continue` rather than raising.
        """
        dump = _OutOfRangeHitDump({0x1000_0000: b"irrelevant\n"}, 0x9000_0000)

        best = _locate_best_window(dump)  # type: ignore[arg-type]

        assert best is None

    def test_the_public_entry_point_refuses_with_no_region_warning(self) -> None:
        """Same scenario through `recover_page_cache_system_map`: the one
        reported hit resolves to no window, leaving no candidate at all.
        """
        dump = _OutOfRangeHitDump({0x1000_0000: b"irrelevant\n"}, 0x9000_0000)

        facts, refusal = _recover(dump, {})

        assert facts is None
        assert refusal == SYSTEM_MAP_NO_REGION_WARNING


# ---------------------------------------------------------------------------
# Anchor hit cap: one combined `scan_patterns` call, not one per anchor
# ---------------------------------------------------------------------------


class _ScanPatternsCallCountingDump(_FakeDump):
    """Counts `scan_patterns` calls, to prove `_anchor_hits` makes exactly one.

    R35 replaced a loop that called `scan_pattern` once per entry in
    `_ANCHORS` -- up to six full-dump passes -- with a single combined
    `scan_patterns` call carrying every anchor at once. Hit *count* alone
    cannot prove that: a dump whose first anchor alone fills the cap ends
    with exactly `_MAX_ANCHOR_HITS` hits whether `_anchor_hits` made one call
    or several. Only the call count distinguishes "one combined pass" from
    "a disguised per-pattern loop."
    """

    def __init__(self, segments: dict[int, bytes]) -> None:
        super().__init__(segments)
        self.scan_patterns_calls = 0

    def scan_patterns(self, patterns: list[bytes], regions: object, max_results: int) -> list[int]:
        self.scan_patterns_calls += 1
        return super().scan_patterns(patterns, regions, max_results)


class TestAnchorHitCap:
    def test_all_anchors_are_searched_in_one_combined_call(self) -> None:
        """`_anchor_hits` makes exactly one `scan_patterns` call across all
        of `_ANCHORS`, and the cap is still enforced within that single pass.
        """
        assert _ANCHORS[0] == b" _stext\n"  # this fixture only baits this one
        payload = b"".join(
            _map_line(0x1000 + i * 0x40, "T", "_stext") for i in range(_MAX_ANCHOR_HITS + 5)
        )
        dump = _ScanPatternsCallCountingDump({0x1000_0000: payload})

        hits = _anchor_hits(dump)  # type: ignore[arg-type]

        assert len(hits) == _MAX_ANCHOR_HITS
        assert dump.scan_patterns_calls == 1


# ---------------------------------------------------------------------------
# Real-dump integration: gated on PAKUNODA_TEST_DUMP, skipped by default
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get("PAKUNODA_TEST_DUMP"),
    reason="PAKUNODA_TEST_DUMP not set — skipping real-dump System.map test",
)
def test_real_arm64_corpus_dump_matches_measured_values() -> None:
    """Pin the parse, the resolution, and what reaches the profile.

    These numbers were measured directly against this dump; a change to
    `_locate_best_window`'s scoring or `_resolve_duplicates`'s policy that
    shifts any of them needs to be a deliberate, explained change, not a
    silent regression.

    The first four describe the parse in isolation. They moved once already,
    under R35, and the reason is worth recording because it is the shape a
    legitimate shift takes. Collapsing the anchor list to letter-agnostic
    patterns surfaced more hits of the *same* map, so a larger, better-centred
    window now wins: 74188/66002/1573/64429 became 79101/70809/1611/69198. The
    old window's names are a strict subset of the new one's, no shared name
    disagrees, and agreement against kallsyms rose slightly. Nothing
    downstream moved, because every extra name the wider window sees was one
    kallsyms already supplied. A shift that cannot be explained that way is a
    regression.

    The last three describe the other end of the pipeline, which the first
    four cannot see: `agreement_rate` is how well the map the parse chose
    agrees with kallsyms on the names both name, the adopted count is how many
    of its addresses the pipeline was actually willing to take, and the ISF
    symbol count is the size of the profile Volatility 3 ends up loading. They
    need a full `Pipeline().run` because neither adoption nor emission is
    reachable from `_locate_best_window` alone.

    The two halves fail differently, and telling them apart is the point of
    pinning both. A window change is expected to move `line_count` and the
    group counts while leaving these three alone -- that is exactly what R35
    did -- so a shift in the first four with these three steady is the
    signature of a legitimate, explained window change. The reverse is not
    benign: `agreement_rate` falling means the map being trusted is drifting
    away from the kernel actually in the dump, and a drop in the adopted or
    ISF symbol count means addresses that used to reach the profile no longer
    do, which shows up downstream as plugins losing symbols. Neither has an
    innocent reading, so treat a fall in any of the three as a regression
    until proven otherwise. A *rise* in adopted or ISF symbols can be
    legitimate -- a new recovery tier supplying more addresses -- but it still
    has to be a change someone made on purpose.
    """
    if not REAL_ARM64_DUMP.exists():
        pytest.skip(f"{REAL_ARM64_DUMP.name} not available")

    from pakunoda.core.memory_dump import MemoryDump

    with MemoryDump(REAL_ARM64_DUMP) as dump:
        best = _locate_best_window(dump)
        assert best is not None
        line_count = sum(len(v) for v in best.groups.values())
        resolved, ambiguous_names = _resolve_duplicates(best.groups)

    assert line_count == 79101
    assert len(best.groups) == 70809
    assert ambiguous_names == 1611
    assert len(resolved) == 69198

    from pakunoda.pipeline import Pipeline
    from pakunoda.pipeline_stages.keys import SYSTEM_MAP_ADOPTED_KEY

    result = Pipeline().run(REAL_ARM64_DUMP)

    # 32816 of the 32819 names shared with kallsyms agree; one extra
    # disagreement moves this by ~3e-5, well outside `approx`'s tolerance,
    # so this is a real pin and not a rounded-away one.
    assert result.system_map is not None
    assert result.system_map.agreement_rate == pytest.approx(0.9999085895365489)

    assert len(result.metadata[SYSTEM_MAP_ADOPTED_KEY]["symbols"]) == 36379

    assert result.isf_json is not None
    assert len(result.isf_json["symbols"]) == 80226


class TestPageBoundarySplices:
    """A page cache splices unrelated file offsets at page boundaries.

    `_read_window` hands `_LINE` a contiguous slice of *physical* memory, but
    the pages under it are page-cache pages: physically adjacent, and under no
    obligation to hold adjacent parts of the file. A line straddling that seam
    is half of one symbol followed by half of another, and it satisfies the
    grammar perfectly -- the address is a real address and the name is a real
    name, just not each other's.

    Measured on the Arista EOS 4.36.1F corpus dump, this produced 39 symbols
    that exist in neither the running kernel's `/proc/kallsyms` nor its own
    `/boot/System.map`: `nlm_sysctl_table` arrived as `nlm_sy` + `__key.0`,
    `rcu_scheduler_fully_active` as `rcu_schedule` + `ripv6_bpf_stub`. Every
    one of them began within the last few bytes of a 4096-byte page.
    """

    PAGE = _PAGE_CACHE_GRANULARITY

    def _spliced_window(self) -> tuple[bytes, str, str]:
        """A page whose final line is cut mid-name, followed by an alien page."""
        tail = b"ffffffff83025468 b nlm_sysctl_table\n"
        # Truncate the name so the page ends mid-symbol, exactly as a cache
        # boundary does, then start the next page inside an unrelated line.
        cut = tail[: tail.index(b"nlm_sy") + len(b"nlm_sy")]
        filler = b"ffffffff81000000 T _stext\n"
        head = filler * ((self.PAGE - len(cut)) // len(filler))
        pad = b"#" * (self.PAGE - len(head) - len(cut) - 1) + b"\n"
        page_a = head + pad + cut
        assert len(page_a) == self.PAGE
        page_b = b"__key.0\nffffffff830212a4 b __key.1\n"
        page_b += b"." * (self.PAGE - len(page_b))
        return page_a + page_b, "nlm_sy__key.0", "nlm_sysctl_table"

    def test_a_spliced_line_is_dropped_when_the_window_is_physical(self) -> None:
        window, spliced, real = self._spliced_window()
        groups = _parse_window(window, window_start=0)
        assert spliced not in groups
        assert real not in groups

    def test_the_same_splice_is_matched_without_the_physical_placement(self) -> None:
        """Proves the fixture really does produce the bad name."""
        window, spliced, _ = self._spliced_window()
        assert spliced in _parse_window(window)

    def test_lines_wholly_inside_one_page_survive(self) -> None:
        window, _, _ = self._spliced_window()
        groups = _parse_window(window, window_start=0)
        assert "_stext" in groups
        assert groups["_stext"][0] == (0xFFFFFFFF81000000, "T")

    def test_a_name_truncated_at_the_page_edge_is_dropped(self) -> None:
        """The terminating newline counts as evidence, not just the match bytes.

        `udplite6_proc_init` arrived as `udpl` on the corpus dump: the name was
        cut at the page edge and the next page happened to begin with a
        newline, so `$` matched and the line looked whole. Anchoring on
        `match.end()` rather than the last matched byte is what catches it.
        """
        line = b"ffffffff82ef7cf7 T udpl"
        page_a = b"x" * (self.PAGE - len(line) - 1) + b"\n" + line
        assert len(page_a) == self.PAGE
        window = page_a + b"\nffffffff82eee93f t i2c_init\n"
        assert "udpl" in _parse_window(window)
        assert "udpl" not in _parse_window(window, window_start=0)

    def test_a_file_buffer_keeps_every_line(self) -> None:
        """`parse_system_map_file` reads real bytes; it must not lose a line per page."""
        line = b"ffffffff81000000 T _stext\n"
        buffer = line * ((3 * self.PAGE) // len(line))
        assert _parse_window(buffer)["_stext"]
        # window_start=None is the file case: no boundary exists to cross.
        assert len(_parse_window(buffer, window_start=None)["_stext"]) == len(
            _parse_window(buffer)["_stext"]
        )

    def test_scoring_and_parsing_apply_the_same_rule(self) -> None:
        """Otherwise a window is ranked on lines the parse will then discard."""
        window, spliced, _ = self._spliced_window()
        assert spliced in _scan_window_names(window)
        assert spliced not in _scan_window_names(window, window_start=0)
        assert _scan_window_names(window, 0) == set(_parse_window(window, 0))

    def test_the_granularity_is_the_smallest_supported_page(self) -> None:
        """Assuming a larger page than the kernel uses fails open, so 4096 is the floor."""
        assert _PAGE_CACHE_GRANULARITY == 4096
