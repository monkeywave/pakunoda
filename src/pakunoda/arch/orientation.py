"""Establish a memory image's byte order from structures that add up in only one.

Later rungs need a byte order before reading any multi-byte field.
`machine.read_machine` abstains on it (MIPS ``UTS_MACHINE`` names none) and
`kernel_config.read_kernel_config` needs ``CONFIG_IKCONFIG``, so otherwise it must
come from structures whose arithmetic works out under one interpretation only:

* **A BTF header is decisive.** Its sections *tile* end to end, and byte-swapping
  turns sizes of order 10^6 into order 10^14 whose relations survive with
  probability around 2^-32 (the test ``Documentation/bpf/btf.rst`` endorses).
* **A kallsyms ``token_index`` is indicative at best.** Its chain of bounded
  differences is often satisfied by byte-swapped data; the wrong order can even
  outscore the right one.

The separation rule is **exclusivity**: an order is established when it counts at
least one self-consistent structure and the other counts exactly zero. A nonzero
losing count means the predicate does not discriminate on these bytes, so the
window abstains; no "leaning" field is published, as a majority can be wrong.

Both probes are pure functions over `bytes` (`arch` is imported by `scanners`,
never the reverse), and nothing here raises: garbage and short buffers abstain.
Byte orders reach `struct` only as `Endianness.value` or after an `_ORDER_CHARS`
check, because `struct` silently re-lays a format under ``"x"``, ``"@"`` and kin.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import (
    BTF_HDR_MAX_SIZE,
    BTF_HDR_MIN_SIZE,
    BTF_MAGIC,
    BTF_MAX_SIZE,
    BTF_VERSION,
    KALLSYMS_TOKEN_COUNT,
    KALLSYMS_TOKEN_INDEX_SIZE,
    KALLSYMS_TOKEN_STEP_MAX,
)
from pakunoda.parsers.btf.header import decode_btf_sections

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

__all__ = [
    "BTF_HEADER_LAYOUT",
    "OrientationReading",
    "btf_magic_pattern",
    "combine_orientation",
    "is_self_consistent_btf_header",
    "is_valid_token_index",
    "read_btf_orientation",
    "read_token_index_orientation",
]

#: The two orders, in the sequence the evidence fragments report them.
_ORDERS: tuple[Endianness, ...] = (Endianness.LITTLE, Endianness.BIG)

#: The `struct` format characters those two orders spell, and the only ones this
#: module reads bytes under. The token_index entry points take a character (the
#: kallsyms scanner holds one) and test membership here, because `struct` raises
#: on ``"z"`` but silently changes the layout under ``"x"``, ``""``, ``"@"``,
#: ``"="`` and ``"!"``.
_ORDER_CHARS: frozenset[str] = frozenset(order.value for order in _ORDERS)

#: A whole BTF header as one `struct` format, minus the byte-order prefix a
#: caller supplies: ``magic``, ``version``, ``flags``, ``hdr_len``, then the
#: four section offsets and lengths. Exactly `BTF_HDR_MIN_SIZE` bytes wide;
#: public so a fixture that byte-swaps a header re-packs this layout rather than
#: spelling a copy that could drift.
BTF_HEADER_LAYOUT = "HBBIIIII"

#: The fixed prefix every BTF header opens with, whatever its total length:
#: ``magic``, ``version``, ``flags``, ``hdr_len``. Everything after it is
#: ``(off, len)`` pairs, whose count only ``hdr_len`` knows, so the predicate
#: reads this much and hands the rest to `decode_btf_sections`.
BTF_HEADER_PREFIX_LAYOUT = "HBBI"

#: The same header as Linux 7.1 and later emit it: `BTF_HEADER_LAYOUT` plus the
#: ``layout_off``/``layout_len`` pair added by commit 222edc843c15, so exactly
#: `BTF_HDR_WITH_LAYOUT_SIZE` bytes wide. Public for the same reason as its
#: sibling.
BTF_HEADER_LAYOUT_WITH_LAYOUT = BTF_HEADER_LAYOUT + "II"

#: Lowest and highest first-token offset a real ``token_index`` starts with, the
#: window the last one must fall in, and the widest step between consecutive
#: entries. The step bound is `KALLSYMS_TOKEN_STEP_MAX`, shared with the kallsyms
#: parser (see `core.constants`).
_FIRST_TOKEN_MIN = 1
_FIRST_TOKEN_MAX = 31
_LAST_TOKEN_MIN = 200
_LAST_TOKEN_MAX = 4000
_TOKEN_STEP_MAX = KALLSYMS_TOKEN_STEP_MAX

#: Byte offset of the last ``u16`` in a ``token_index``, read directly during the
#: sweep as a prefilter -- see `_last_entry`.
_LAST_ENTRY_OFFSET = KALLSYMS_TOKEN_INDEX_SIZE - 2

#: ``values[1]``'s permitted byte, as a regex class built from the bounds above
#: so the sweep and the predicate cannot drift apart. Safe to splice into a
#: class unescaped because the whole range is control bytes: ``]``, ``^``, ``-``
#: and ``\`` are all above 31.
_FIRST_TOKEN_CLASS = b"[" + bytes((_FIRST_TOKEN_MIN,)) + b"-" + bytes((_FIRST_TOKEN_MAX,)) + b"]"


#: How many ``u16`` entries past ``values[0]`` a sweep pattern may constrain.
#: Entry *k* is bounded above by ``k * _TOKEN_STEP_MAX``, so ``0xFF //
#: _TOKEN_STEP_MAX`` is the last entry whose high byte is pinned to zero; past it
#: a class over the low byte alone would reject real tables. The `max(1, ...)`
#: holds because entry 1 uses `_FIRST_TOKEN_CLASS` whatever the step.
_MAX_SWEEP_ENTRIES = max(1, 0xFF // _TOKEN_STEP_MAX)


def _entry_class(index: int) -> bytes:
    """Regex class for ``values[index]``'s low byte, from the step bounds.

    ``values[0] == 0`` and every step lies in ``1.._TOKEN_STEP_MAX``, so entry
    *index* lies in ``index .. index * _TOKEN_STEP_MAX``, clamped to one byte.
    Both boundaries are escaped because the upper one moves with the step and
    could land on ``]`` (93).
    """
    if index == 1:
        # Entry 1 has its own, tighter bound (`_FIRST_TOKEN_MAX`), shared with
        # `_CANDIDATE_PATTERNS`.
        return _FIRST_TOKEN_CLASS
    low = index
    # A no-op for every index up to `_MAX_SWEEP_ENTRIES`; kept so the helper is
    # correct for any index.
    high = min(index * _TOKEN_STEP_MAX, 0xFF)
    return b"[" + re.escape(bytes((low,))) + b"-" + re.escape(bytes((high,))) + b"]"


@cache
def token_index_sweep_pattern(endian: str) -> re.Pattern[bytes] | None:
    """One pattern matching every position that could open a ``token_index``.

    The deep sibling of `_CANDIDATE_PATTERNS` for whole-image sweeps: constraining
    `_MAX_SWEEP_ENTRIES` entries rejects most hits in zero-filled and tabular
    memory in the same single pass. A prefilter built from the predicate's bounds,
    so it never admits less than `is_valid_token_index`, which every hit must
    still pass. None for an order outside `_ORDER_CHARS`.
    """
    if endian not in _ORDER_CHARS:
        return None
    classes = [_entry_class(index) for index in range(1, _MAX_SWEEP_ENTRIES + 1)]
    if endian == Endianness.LITTLE.value:
        tail = b"".join(entry + b"\x00" for entry in classes)
    else:
        tail = b"".join(b"\x00" + entry for entry in classes)
    return re.compile(b"\x00\x00(?=" + tail + b")")


#: One pattern per order: ``values[0] == 0`` fixes two bytes and ``values[1]`` is a
#: *lookahead*, so a match consumes only the zeros. Complete: `finditer` can skip
#: only ``pos + 1``, where a little-endian match needs ``window[pos + 2] == 0`` and
#: a big-endian one ``window[pos + 3] == 0``, both pinned nonzero by the lookahead
#: at *pos*. Two passes, not one alternation, which would let a big-endian match at
#: an odd offset eat the bytes of a little-endian one at the next even offset.
#: Built from `_entry_class`, like `token_index_sweep_pattern`.
_CANDIDATE_PATTERNS: dict[str, re.Pattern[bytes]] = {
    order.value: re.compile(
        b"\x00\x00(?="
        + (_entry_class(1) + b"\x00" if order is Endianness.LITTLE else b"\x00" + _entry_class(1))
        + b")"
    )
    for order in (Endianness.LITTLE, Endianness.BIG)
}


@dataclass(frozen=True)
class OrientationReading:
    """What a byte-order probe established over one window, and on what count.

    Shaped like `machine.MachineReading` and `kernel_config.KernelConfigReading`.
    `endianness` is None only when the counts did not separate the orders, never
    as a stand-in for LITTLE. There is deliberately no field for the larger count:
    it can be the wrong order (see the module docstring).
    """

    #: The order the window established, or None when it established none.
    endianness: Endianness | None
    #: Structures that were self-consistent read little-endian.
    little: int
    #: ... and big-endian.
    big: int
    #: Auditable fragments: the counts this rests on, never a score. A reader
    #: who disagrees with the separation rule can re-decide from these.
    evidence: tuple[str, ...] = ()
    #: Why nothing was established, when nothing was. None when something was.
    note: str | None = None

    @property
    def resolved(self) -> bool:
        return self.endianness is not None


def btf_magic_pattern(order: Endianness) -> bytes:
    """The four bytes a BTF header begins with, in the byte order *order*.

    ``magic``, ``version`` and ``flags``: four bytes cut candidates by an order of
    magnitude over the magic alone, for the same self-consistent headers. It
    *requires* ``flags == 0``, which the BTF scanner only logs; no kernel has
    emitted nonzero flags.
    """
    return struct.pack(f"{order.value}HBB", BTF_MAGIC, BTF_VERSION, 0)


def _plausible_btf_hdr_len(data: bytes, pos: int, order: Endianness) -> int | None:
    """The ``hdr_len`` of the BTF header prefix at *pos*, or None if implausible.

    The prefix half of `is_self_consistent_btf_header`: bounds, version and
    ``hdr_len`` range. Only `BTF_HEADER_PREFIX_LAYOUT` is read; the section pairs
    behind it, however many ``hdr_len`` declares, belong to `decode_btf_sections`.
    The unpack is annotated because `unpack_from` returns `Any` under mypy strict.
    """
    if pos < 0 or pos + BTF_HDR_MIN_SIZE > len(data):
        return None

    header: tuple[int, int, int, int] = struct.unpack_from(
        f"{order.value}{BTF_HEADER_PREFIX_LAYOUT}", data, pos
    )
    _magic, version, _flags, hdr_len = header

    if version != BTF_VERSION:
        return None
    if not (BTF_HDR_MIN_SIZE <= hdr_len <= BTF_HDR_MAX_SIZE):
        return None
    if pos + hdr_len > len(data):
        return None
    return hdr_len


def is_self_consistent_btf_header(data: bytes, pos: int, order: Endianness) -> bool:
    """Whether the header at *pos* is a BTF header that adds up in *order*.

    The load-bearing clause is that the sections **tile** end to end, which
    `decode_btf_sections` checks over however many ``(off, len)`` pairs
    ``hdr_len`` declares rather than naming sections, so a header with a
    kind-layout section between types and strings still adds up. Only the header
    is read, so the string section is not probed. There is no floor on total size
    (vmlinux BTF versus a BPF program's is the scanner's question, and both
    discriminate byte order equally); the `BTF_MAX_SIZE` ceiling guards against
    consistent but absurd fields. Takes the enum so the layout cannot be shifted.
    """
    hdr_len = _plausible_btf_hdr_len(data, pos, order)
    if hdr_len is None:
        return False

    sections = decode_btf_sections(data[pos : pos + hdr_len], hdr_len, order.value)
    if sections is None:
        return False
    if sections.type_len == 0 or sections.str_len == 0:
        return False

    return sections.total_size <= BTF_MAX_SIZE


def is_valid_token_index(data: bytes, pos: int, endian: str) -> tuple[bool, list[int]]:
    """Validate 512 bytes as a kallsyms token_index (u16[256]).

    Returns ``(is_valid, values)``; ``(False, [])`` for a truncated buffer or an
    *endian* character outside `_ORDER_CHARS`. Lives here, not on the kallsyms
    scanner, because the cascade needs it before any architecture exists. Much
    cheaper than parsing the token table: the structure is fixed-size.
    """
    if endian not in _ORDER_CHARS:
        return False, []
    if pos < 0 or pos + KALLSYMS_TOKEN_INDEX_SIZE > len(data):
        return False, []

    values = list(struct.unpack_from(f"{endian}{KALLSYMS_TOKEN_COUNT}H", data, pos))

    return _has_token_index_shape(values), values


def _has_token_index_shape(values: list[int]) -> bool:
    """Whether 256 unpacked u16 values satisfy the token_index predicate.

    ``values[0]`` is 0, ``values[1]`` lies in ``_FIRST_TOKEN_MIN.._FIRST_TOKEN_MAX``,
    the last entry in ``_LAST_TOKEN_MIN.._LAST_TOKEN_MAX``, and every step in
    ``1.._TOKEN_STEP_MAX``.
    """
    if values[0] != 0:
        return False
    if not (_FIRST_TOKEN_MIN <= values[1] <= _FIRST_TOKEN_MAX):
        return False
    if not (_LAST_TOKEN_MIN <= values[-1] <= _LAST_TOKEN_MAX):
        return False
    for i in range(1, KALLSYMS_TOKEN_COUNT):
        diff = values[i] - values[i - 1]
        if diff < 1 or diff > _TOKEN_STEP_MAX:
            return False
    return True


def _occurrences(data: bytes, pattern: bytes) -> Iterator[int]:
    """Every offset of *pattern* in *data*, overlapping matches included.

    Alignment is the caller's to impose; the BTF probe imposes none. Yielded
    because a whole-image sweep can produce millions. Used by the BTF probe only:
    for one literal `bytes.find` beats a regex, while the token_index sweep's 31
    first-token spellings are cheaper as one lookahead (`_CANDIDATE_PATTERNS`).
    """
    pos = data.find(pattern)
    while pos != -1:
        yield pos
        pos = data.find(pattern, pos + 1)


def _reading(
    counts: dict[Endianness, int],
    evidence: tuple[str, ...],
    ambiguous: str,
    absent: str,
) -> OrientationReading:
    """Apply the exclusivity rule to two counts.

    The one definition of the rule. *absent* is the note when both counts are
    zero, *ambiguous* when both orders accepted structures.
    """
    little, big = counts[Endianness.LITTLE], counts[Endianness.BIG]
    if little and not big:
        order = Endianness.LITTLE
    elif big and not little:
        order = Endianness.BIG
    else:
        return OrientationReading(
            endianness=None,
            little=little,
            big=big,
            evidence=evidence,
            note=absent if little == big == 0 else ambiguous,
        )
    return OrientationReading(endianness=order, little=little, big=big, evidence=evidence)


#: What a combined reading reports when it was handed no window at all: nothing
#: was read, a different finding from every window scoring zero (the same
#: distinction `claims._orientation_claim` draws).
_NO_WINDOW_PROBED = (
    "no window was probed, so nothing was read rather than nothing was found "
    "(the caller located no region worth handing to this probe)"
)

#: The other zero-against-zero outcome: windows were read and none held a
#: structure either order accepts.
_NO_STRUCTURE_IN_ANY_WINDOW = (
    "no window held a structure this probe could read under either byte order, "
    "so the byte order must come from another rung"
)


def combine_orientation(readings: Sequence[OrientationReading]) -> OrientationReading:
    """Sum little/big across windows and apply the separation rule to the totals.

    Never concatenate the windows: offsets are kept even *within a buffer*, so
    splicing after an odd-length window loses real tables. The rule runs on the
    totals, not per-window votes, so a losing count stays visible. Evidence keeps
    a ``w<n>.`` prefix; notes are dropped. No readings abstains with
    `_NO_WINDOW_PROBED`.
    """
    counts = {
        Endianness.LITTLE: sum(reading.little for reading in readings),
        Endianness.BIG: sum(reading.big for reading in readings),
    }
    evidence = [f"orientation.windows={len(readings)}"]
    for index, reading in enumerate(readings):
        evidence.extend(f"w{index}.{fragment}" for fragment in reading.evidence)

    return _reading(
        counts,
        tuple(evidence),
        ambiguous=(
            "structures in these windows are self-consistent under both byte "
            "orders once the counts are summed, so the exclusivity rule "
            "establishes nothing; the per-window fragments say which window "
            "contributed what"
        ),
        absent=_NO_WINDOW_PROBED if not readings else _NO_STRUCTURE_IN_ANY_WINDOW,
    )


def read_btf_orientation(window: bytes) -> OrientationReading:
    """Decide a window's byte order from the BTF headers inside it.

    The strongest rung: a header's tiled sections agree under one interpretation
    only. A window without BTF scores 0/0 and abstains, so the probe can run first
    and unconditionally. Cost is two `bytes.find` sweeps plus a header test per
    magic hit.
    """
    counts: dict[Endianness, int] = {}
    evidence: list[str] = []
    for order in _ORDERS:
        hits, consistent = _count_btf_headers(window, order)
        counts[order] = consistent
        evidence.append(f"btf.magic_hits.{order}={hits}")
        evidence.append(f"btf.self_consistent.{order}={consistent}")

    return _reading(
        counts,
        tuple(evidence),
        ambiguous=_BTF_AMBIGUOUS_NOTE,
        absent=_BTF_ABSENT_NOTE,
    )


#: `read_btf_orientation`'s two ways of declining, spelled once as data.
_BTF_AMBIGUOUS_NOTE = (
    "BTF headers are self-consistent under both byte orders in this "
    "window, which the layout arithmetic should make impossible; the "
    "bytes are more likely spliced than big-endian"
)
_BTF_ABSENT_NOTE = (
    "no BTF header in this window is self-consistent under either byte "
    "order, so this kernel carries no readable BTF and the byte order "
    "must come from another rung"
)


def _count_btf_headers(window: bytes, order: Endianness) -> tuple[int, int]:
    """``(magic hits, self-consistent headers)`` in *window* read as *order*."""
    hits = consistent = 0
    for pos in _occurrences(window, btf_magic_pattern(order)):
        hits += 1
        if is_self_consistent_btf_header(window, pos, order):
            consistent += 1
    return hits, consistent


def _last_entry(window: bytes, pos: int, endian: str) -> int:
    """``values[255]`` of a candidate token_index, read as two bytes.

    A prefilter: the last entry is the predicate's tightest bound against a
    candidate population that is mostly zeroes, and reading two bytes by index
    avoids a `struct` call per candidate. Only `_ORDER_CHARS` reach here, since
    `_token_index_candidates` has no pattern for any other character.
    """
    low, high = window[pos + _LAST_ENTRY_OFFSET], window[pos + _LAST_ENTRY_OFFSET + 1]
    if endian == Endianness.BIG.value:
        return (low << 8) | high
    return low | (high << 8)


def _token_index_candidates(window: bytes, endian: str) -> Iterator[int]:
    """Offsets in *window* that could hold a token_index read as *endian*.

    Complete with respect to the predicate's first two entries
    (`_CANDIDATE_PATTERNS`). Offsets are kept even because ``token_index`` is a
    2-byte-aligned ``u16`` array; the parity is relative to the *window*, so the
    caller must hand a window whose start is even in the image, and doing so
    removes odd-offset phantoms. Matches arrive in ascending order, so the scan
    stops at the first one too close to the end to hold a table.
    """
    # `.get`, so an unknown order yields nothing; the key set is `_ORDER_CHARS`,
    # the same characters `is_valid_token_index` declines.
    pattern = _CANDIDATE_PATTERNS.get(endian)
    if pattern is None:
        return

    limit = len(window) - KALLSYMS_TOKEN_INDEX_SIZE
    for match in pattern.finditer(window):
        pos = match.start()
        if pos > limit:
            return
        if pos % 2:
            continue
        if _LAST_TOKEN_MIN <= _last_entry(window, pos, endian) <= _LAST_TOKEN_MAX:
            yield pos


def read_token_index_orientation(window: bytes) -> OrientationReading:
    """Decide a window's byte order from the kallsyms token_index tables in it.

    Weak: it tests that 255 differences fall in ``1.._TOKEN_STEP_MAX``, which
    byte-swapped data satisfies often enough that the wrong order can outscore the
    right one; exclusivity makes such a window abstain. Its value is that it needs
    no BTF. Treat a reading as one voice among several. Cost is two regex sweeps
    plus a two-byte test per hit, roughly 20 s per gigabyte, so hand it a window,
    not a dump.
    """
    counts: dict[Endianness, int] = {}
    evidence: list[str] = []
    for order in _ORDERS:
        candidates, valid = _count_token_indexes(window, order.value)
        counts[order] = valid
        evidence.append(f"token_index.candidates.{order}={candidates}")
        evidence.append(f"token_index.valid.{order}={valid}")

    return _reading(
        counts,
        tuple(evidence),
        ambiguous=_TOKEN_INDEX_AMBIGUOUS_NOTE,
        absent=_TOKEN_INDEX_ABSENT_NOTE,
    )


#: `read_token_index_orientation`'s two ways of declining, spelled once as data.
_TOKEN_INDEX_AMBIGUOUS_NOTE = (
    "kallsyms token_index tables validate under both byte orders in "
    "this window, which this predicate is known to permit (the wrong "
    "byte order can even validate more tables than the right one), so it "
    "establishes nothing here"
)
_TOKEN_INDEX_ABSENT_NOTE = (
    "no kallsyms token_index in this window validates under either byte "
    "order, so the byte order must come from another rung"
)


def _count_token_indexes(window: bytes, endian: str) -> tuple[int, int]:
    """``(candidates, valid token_index tables)`` in *window* read as *endian*."""
    candidates = valid = 0
    for pos in _token_index_candidates(window, endian):
        candidates += 1
        if is_valid_token_index(window, pos, endian)[0]:
            valid += 1
    return candidates, valid
