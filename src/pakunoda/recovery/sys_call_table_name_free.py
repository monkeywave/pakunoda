"""Recover ``sys_call_table`` (and its compat twins) on a kernel that names no handler.

`fingerprints.recover_array_symbols` identifies the array by the handlers it
holds, which needs their names. Under ``CONFIG_KALLSYMS=n`` none survive -- no
``__x64_sys_*`` is exported -- and it stops at `FINGERPRINT_NO_ABI_WARNING`
(or, lacking ``_etext``, at `FINGERPRINT_NO_WINDOW_WARNING`). What the array
still carries without any name is its *holes*: every never-assigned number
points at one stub, N, and N's own code returns ``-ENOSYS``. So:

1. **Prefilter.** In the 32 MiB after the page-table text extent
   (`text_extent.window_after_text`, runtime frame), find runs of at least
   `MIN_STUB_RUN` identical words whose value lies inside the extent -- or of
   a symbol's shortest longest-pinned-block, when that is shorter (the
   ``ia32_sys_call_table`` holes run six slots at most).
2. **Score.** For each run, every base that puts a row's longest pinned block
   inside it is scored: all pinned slots hold N; N is text and passes the stub
   witness (`returns_constant` is the row's ``stub_return``, ``-ENOSYS``); no
   native-only slot holds N;
   the table's length is read from content -- the first slot that is not a
   text pointer -- and passes the highest pinned slot; and at least
   `MIN_DISTINCT_FRACTION` of the non-N slots are distinct.
3. **Uniqueness.** Exactly one base across all rows of one symbol publishes;
   anything else is refused -- silently for an *optional* row's symbol, whose
   absence is the normal state of a kernel built without it.

Everything is in the **runtime** frame and the result is a runtime VA, the
convention `recover_array_symbols` returns, so the caller de-shifts it once
with the rest. The rows are data (`fingerprints.NEVER_ASSIGNED_SIGNATURES`);
nothing here branches on the architecture.
"""

from __future__ import annotations

import logging
import struct
import sys
import time
from array import array
from dataclasses import dataclass, field
from functools import cache, partial
from itertools import pairwise
from typing import TYPE_CHECKING, Literal

from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version, spell_release
from pakunoda.recovery._reads import read_phys_or_none
from pakunoda.recovery.fingerprints import (
    NEVER_ASSIGNED_SIGNATURES,
    TABLE_SEARCH_SPAN,
    NeverAssignedSignature,
)
from pakunoda.recovery.text_extent import window_after_text

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.recovery.text_extent import TextExtent

logger = logging.getLogger(__name__)

#: The shortest run of one stub value the prefilter keeps. Below both rows'
#: longest pinned blocks (x86_64 336-423, 88 slots; aarch64 295-423, 129).
MIN_STUB_RUN = 64

#: Share of the assigned (non-stub) slots that must be distinct handlers.
MIN_DISTINCT_FRACTION = 0.9

#: The most slots a candidate table may span before its length is read off.
MAX_TABLE_SLOTS = 1024

#: Bytes read for a stub body (and its one callee): a stub is a few words.
STUB_READ_BYTES = 64

#: The refusals below are appended to the named route's refusal when it left
#: one, and stand alone when it did not.

#: When no release is known.
NAME_FREE_NO_RELEASE_WARNING = (
    "The name-free validator abstained: the kernel release is unknown, so no "
    "measured never-assigned slot layout can be chosen."
)

#: When every row's measured floor lies above the release.
NAME_FREE_BELOW_FLOOR_WARNING = (
    "The name-free validator abstained: release {} is below every measured "
    "never-assigned slot layout (floors {}), so there is no data to test against."
)

#: When the window after the measured text is not linear.
NAME_FREE_NO_WINDOW_WARNING = (
    "The name-free validator did not run: the {} MiB after the page-table text "
    "end {:#x} (runtime) is not a linear image of one physical range."
)

#: When the validator ran and nothing passed.
NAME_FREE_NO_MATCH_WARNING = (
    "The name-free validator found no table: {} run(s) of at least {} identical "
    "text pointers in the {} MiB after the page-table text end, {} candidate "
    "base(s) scored against {} applicable never-assigned layout(s), none held "
    "the layout's not-implemented stub in every pinned slot with distinct text "
    "elsewhere."
)

#: When more than one base passed.
NAME_FREE_AMBIGUOUS_WARNING = (
    "The name-free validator was ambiguous: {} distinct bases each passed every "
    "never-assigned slot test, so none is published."
)


def returns_constant(
    va: int,
    read_code: Callable[[int, int], bytes | None],
    arch: ArchDefinition,
) -> int | None:
    """The constant the function at runtime *va* returns, looking through one wrapper.

    `ArchDefinition.constant_return` on the body itself; failing that, when
    the body decodes completely with exactly one callee -- one direct call, or
    no call and a tail jump -- the callee's constant. One level only: that is
    the measured shape (arm64 ``__arm64_sys_ni_syscall`` is a frame around
    ``bl sys_ni_syscall``, x86_64 5.4 the same around ``call``). None when the
    body cannot be read or is not such a stub.
    """
    code = read_code(va, STUB_READ_BYTES)
    if not code:
        return None
    direct = arch.constant_return(code)
    if direct is not None:
        return direct
    callee = _sole_callee(arch.decode_data_references(code, va))
    inner = None if callee is None else read_code(callee, STUB_READ_BYTES)
    return None if not inner else arch.constant_return(inner)


def _sole_callee(decoded: DecodedFunction) -> int | None:
    """The one function a completely decoded wrapper hands off to, or None."""
    if not decoded.complete:
        return None
    if len(decoded.call_targets) == 1:
        return decoded.call_targets[0]
    return decoded.tail_target if not decoded.call_targets else None


# ---------------------------------------------------------------------------
# The gate: only for a symbol nothing recovered, and only with a text extent
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NameFreeInputs:
    """What the name-free validator reads, all in the runtime frame.

    *text_extent* is the memoised page-table extent thunk. It already encodes
    when the route applies: it answers None whenever ``_etext`` is known or no
    verified walker exists, and it is only called once some row's symbol is
    missing, so a run with nothing to recover never walks the tables for it.
    *read_code* is ``(va, size) -> bytes``.
    """

    dump: MemoryDump
    arch: ArchDefinition
    release: str | None
    text_extent: Callable[[], TextExtent | None]
    read_code: Callable[[int, int], bytes | None]
    va_to_phys: Callable[[int], int | None]


def with_name_free_tables(
    recovered: Mapping[str, int],
    refusals: Mapping[str, str],
    inputs: NameFreeInputs,
    signatures: Sequence[NeverAssignedSignature] = NEVER_ASSIGNED_SIGNATURES,
) -> tuple[dict[str, int], dict[str, str]]:
    """`recover_array_symbols`'s result, with the name-free route tried where it applies.

    Opens only when some *required* row's symbol is absent from *recovered*
    and the text extent thunk yields an extent; otherwise the pair passes
    through unchanged, so a kernel with ``_etext`` -- or without a measured
    extent -- gets no new warning. Once open, every absent row symbol with a
    row of this pointer width is searched, the optional ones too, over one
    shared read of the window. A
    name-free find replaces the named refusal; a name-free refusal is appended
    to it, or stands alone when there was none -- except for an optional
    symbol, whose miss is logged and not filed.
    """
    found, reasons = dict(recovered), dict(refusals)
    missing = [
        name for name in dict.fromkeys(row.symbol for row in signatures) if name not in found
    ]
    groups = {name: tuple(row for row in signatures if row.symbol == name) for name in missing}
    opens = any(not row.optional for rows in groups.values() for row in rows)
    extent = inputs.text_extent() if opens else None
    if extent is None:
        return found, reasons
    read_words = cache(partial(_read_window, extent, inputs))  # one read for every symbol
    for name, rows in groups.items():
        if not any(row.fits(inputs.arch.pointer_size) for row in rows):
            continue  # a table this pointer width never carries: nothing to search
        base, reason = _timed_recover(rows, extent, inputs, read_words)
        if base is None and all(row.optional for row in rows):
            logger.debug("%s name-free validator: optional, not filed: %s", name, reason)
            continue
        _record(name, base, reason, found, reasons)
    return found, reasons


def _timed_recover(
    rows: Sequence[NeverAssignedSignature],
    extent: TextExtent,
    inputs: NameFreeInputs,
    read_words: Callable[[], _Words | None],
) -> tuple[int | None, str]:
    """`recover_never_assigned`, its duration logged at debug level."""
    started = time.perf_counter()
    base, reason = recover_never_assigned(rows, extent, inputs, read_words)
    logger.debug(
        "%s name-free validator: %s in %.3f s",
        rows[0].symbol,
        "found" if base is not None else "refused",
        time.perf_counter() - started,
    )
    return base, reason


def _record(
    name: str,
    base: int | None,
    reason: str,
    found: dict[str, int],
    reasons: dict[str, str],
) -> None:
    """Publish *base* over any refusal, or extend (or start) the refusal with *reason*."""
    if base is not None:
        found[name] = base
        reasons.pop(name, None)
        return
    named = reasons.get(name)
    reasons[name] = reason if named is None else f"{named} {reason}"


# ---------------------------------------------------------------------------
# The validator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Row:
    """A never-assigned row resolved at this release."""

    signature: NeverAssignedSignature
    pinned: frozenset[int]
    block: tuple[int, int]
    #: The highest pinned slot: a table must reach past it.
    highest: int


#: `struct` byte-order prefixes that name an order; native ones need no swap.
_BYTE_ORDERS = {"<": "little", ">": "big", "!": "big"}

#: Unsigned `array` typecodes, one of which matches every pointer width.
_WORD_TYPECODES: tuple[Literal["H", "I", "L", "Q"], ...] = ("H", "I", "L", "Q")


@dataclass(frozen=True)
class _Words:
    """The window as pointer-width words, read lazily in the architecture's order.

    One instance is shared by every symbol's search, so `sampled` keeps each
    stride it has unpacked.
    """

    data: bytes
    word: struct.Struct
    va_start: int
    _samples: dict[int, array[int]] = field(
        default_factory=dict,
        init=False,
        repr=False,
        compare=False,
    )

    @property
    def count(self) -> int:
        return len(self.data) // self.word.size

    def at(self, index: int) -> int | None:
        """The word at *index*, or None outside the window."""
        if not 0 <= index < self.count:
            return None
        return int(self.word.unpack_from(self.data, index * self.word.size)[0])

    def sampled(self, stride: int) -> array[int]:
        """Every *stride*-th word from index 0, unpacked in one pass (and kept)."""
        if stride not in self._samples:
            self._samples[stride] = self._unpack_every(stride)
        return self._samples[stride]

    def _unpack_every(self, stride: int) -> array[int]:
        """Every *stride*-th word as a compact native array, in the window's byte order."""
        size = self.word.size
        typecode = next(code for code in _WORD_TYPECODES if array(code).itemsize == size)
        strided = memoryview(self.data)[: self.count * size].cast(typecode)[::stride]
        values = array(typecode, strided.tobytes())
        if _BYTE_ORDERS.get(self.word.format[0], sys.byteorder) != sys.byteorder:
            values.byteswap()
        return values

    def slice(self, first: int, count: int) -> tuple[int, ...]:
        """Up to *count* words from index *first* (fewer at the window's end)."""
        available = max(0, min(count, self.count - first))
        order, code = self.word.format[0], self.word.format[1:]
        return struct.unpack_from(f"{order}{available}{code}", self.data, first * self.word.size)


def recover_never_assigned(
    rows: Sequence[NeverAssignedSignature],
    extent: TextExtent,
    inputs: NameFreeInputs,
    read_words: Callable[[], _Words | None] | None = None,
) -> tuple[int | None, str]:
    """The array's runtime VA by its never-assigned slots, or None and why not.

    *read_words* supplies the window (shareable across symbols); None reads it.
    """
    release = parse_kernel_version(inputs.release or "")
    if release == VERSION_UNAVAILABLE:
        return None, NAME_FREE_NO_RELEASE_WARNING
    applicable = _resolve_rows(rows, release, inputs.arch.pointer_size)
    if not applicable:
        floors = ", ".join(spell_release(row.floor) for row in rows)
        return None, NAME_FREE_BELOW_FLOOR_WARNING.format(spell_release(release), floors)
    words = (read_words or partial(_read_window, extent, inputs))()
    if words is None:
        return None, NAME_FREE_NO_WINDOW_WARNING.format(TABLE_SEARCH_SPAN >> 20, extent.end)
    return _unique_base(applicable, words, extent, inputs)


def _resolve_rows(
    rows: Sequence[NeverAssignedSignature],
    release: tuple[int, int],
    word_bytes: int,
) -> tuple[_Row, ...]:
    """The rows of this pointer width whose measured floor *release* reaches."""
    resolved = []
    for row in rows:
        if not row.fits(word_bytes):
            continue
        pinned = row.pinned_at(release)
        if pinned:
            resolved.append(_Row(row, pinned, _longest_block(pinned), max(pinned)))
    return tuple(resolved)


def _longest_block(slots: frozenset[int]) -> tuple[int, int]:
    """``(first, last)`` of the longest run of consecutive numbers in *slots*."""
    best = (0, -1)
    for first in sorted(slot for slot in slots if slot - 1 not in slots):
        last = first
        while last + 1 in slots:
            last += 1
        if last - first > best[1] - best[0]:
            best = (first, last)
    return best


def _read_window(extent: TextExtent, inputs: NameFreeInputs) -> _Words | None:
    """The window after text as words, or None when it is not linear or unreadable."""
    translate = cache(inputs.va_to_phys)  # the start is translated once, not twice
    window = window_after_text(extent, TABLE_SEARCH_SPAN, translate)
    phys = None if window is None else translate(window[0])
    if window is None or phys is None:
        return None
    data = read_phys_or_none(inputs.dump, phys, TABLE_SEARCH_SPAN)
    if data is None:
        return None
    return _Words(data, struct.Struct(inputs.arch.pointer_format), window[0])


def _unique_base(
    rows: tuple[_Row, ...],
    words: _Words,
    extent: TextExtent,
    inputs: NameFreeInputs,
) -> tuple[int | None, str]:
    """Score every candidate base of every run; publish only a single survivor."""
    min_run = _min_run(rows)
    runs = _stub_runs(words, extent, min_run)
    constant_of = cache(partial(returns_constant, read_code=inputs.read_code, arch=inputs.arch))
    scored = 0
    bases: set[int] = set()
    for value, first, last in runs:
        for row in rows:
            if constant_of(value) != row.signature.stub_return:
                continue
            for base in _bases_for_run(row, first, last):
                base_va = words.va_start + base * words.word.size
                if base_va not in bases:
                    scored += 1
                    if _accepts(row, words, base, value, extent):
                        bases.add(base_va)
    return _verdict(rows, bases, len(runs), min_run, scored)


def _min_run(rows: Sequence[_Row]) -> int:
    """The shortest stub run that can still hold every row's longest pinned block."""
    return min([MIN_STUB_RUN, *(row.block[1] - row.block[0] + 1 for row in rows)])


def _verdict(
    rows: Sequence[_Row],
    bases: set[int],
    run_count: int,
    min_run: int,
    scored: int,
) -> tuple[int | None, str]:
    """The single accepted base, or the refusal that says why there is none.

    *run_count* runs of at least *min_run* stub words were found.
    """
    if len(bases) == 1:
        base_va = next(iter(bases))
        logger.debug("%s name-free at runtime VA %#x", rows[0].signature.symbol, base_va)
        return base_va, ""
    if bases:
        return None, NAME_FREE_AMBIGUOUS_WARNING.format(len(bases))
    return None, NAME_FREE_NO_MATCH_WARNING.format(
        run_count,
        min_run,
        TABLE_SEARCH_SPAN >> 20,
        scored,
        len(rows),
    )


def _stub_runs(
    words: _Words,
    extent: TextExtent,
    min_run: int = MIN_STUB_RUN,
) -> list[tuple[int, int, int]]:
    """``(value, first, last)`` word indices of every run of >= *min_run* text words.

    Samples every ``min_run // 2``-th word (every word below a run of two): a
    run that long contains two consecutive samples, so only an equal, in-text
    sample pair is expanded word by word. The samples are unpacked in one
    pass, and the in-text test keeps zero and padding runs from costing
    anything.
    """
    stride = max(1, min_run // 2)
    runs: list[tuple[int, int, int]] = []
    resume = 0
    samples = words.sampled(stride)
    for index, (value, following) in enumerate(pairwise(samples)):
        sample = index * stride
        if value != following or sample < resume or not _in_text(value, extent):
            continue
        first, last = _expand_run(words, sample, value, floor=resume)
        if last - first + 1 >= min_run:
            runs.append((value, first, last))
        resume = last + 1
    return runs


def _expand_run(words: _Words, index: int, value: int, *, floor: int) -> tuple[int, int]:
    """The ``(first, last)`` bounds of the run of *value* through *index*."""
    first = index
    while first > floor and words.at(first - 1) == value:
        first -= 1
    last = index
    while words.at(last + 1) == value:
        last += 1
    return first, last


def _bases_for_run(row: _Row, first: int, last: int) -> range:
    """Word indices of every base placing *row*'s longest pinned block inside the run."""
    block_first, block_last = row.block
    return range(max(0, first - block_first), last - block_last + 1)


def _accepts(row: _Row, words: _Words, base: int, stub: int, extent: TextExtent) -> bool:
    """Whether the table at word *base* passes every never-assigned test.

    The pinned and native-only slots are single-word reads, so a base fails on
    its first mismatching slot before any table is sliced out of the window.
    """
    return _accepted_length(row, words, base, stub, extent) is not None


def _accepted_length(
    row: _Row,
    words: _Words,
    base: int,
    stub: int,
    extent: TextExtent,
) -> int | None:
    """The content-measured length of the table at word *base*, or None when it fails.

    The body of `_accepts`, kept whole so that `measure_table_length` measures
    a table by exactly the tests that accept it: the length is the first slot
    that is not a text pointer (or the row's *max_slots*), and it is returned
    only when every pinned slot holds *stub*, no native-only slot does, the
    length passes the highest pinned slot, and the assigned slots are distinct.
    """
    if any(words.at(base + slot) != stub for slot in row.pinned):
        return None
    if any(words.at(base + slot) == stub for slot in row.signature.native_only):
        return None
    max_slots = row.signature.max_slots
    table = words.slice(base, max_slots or MAX_TABLE_SLOTS)
    length = next((i for i, word in enumerate(table) if not _in_text(word, extent)), None)
    if length is None and len(table) == max_slots:
        length = max_slots  # all text up to the ABI's size: the next table abuts it
    if length is None or length <= row.highest:
        return None
    assigned = [word for word in table[:length] if word != stub]
    distinct = len(set(assigned)) >= MIN_DISTINCT_FRACTION * len(assigned)
    return length if distinct else None


# ---------------------------------------------------------------------------
# The length of a table whose base is already known
# ---------------------------------------------------------------------------


def measure_table_length(
    base_va: int,
    rows: Sequence[NeverAssignedSignature],
    extent: TextExtent,
    inputs: NameFreeInputs,
) -> int | None:
    """The number of entries of the table at runtime *base_va*, measured from content.

    The length `_accepts` reads off and discards, for a base found by any
    route: the run of text pointers from *base_va* up to the first word that
    is not one. It is returned only when the table also passes every
    never-assigned test of some applicable row of *rows* -- the row's stub N
    (read at its lowest pinned slot) returns the row's ``stub_return`` and
    fills every pinned slot -- so the run is this table and not a neighbour.
    None when the release is unknown, no row applies, the table cannot be
    read linearly, no row accepts it, or accepting rows disagree on the length.
    """
    release = parse_kernel_version(inputs.release or "")
    applicable = (
        ()
        if release == VERSION_UNAVAILABLE
        else _resolve_rows(
            rows,
            release,
            inputs.arch.pointer_size,
        )
    )
    words = _read_table(base_va, applicable, inputs) if applicable else None
    if words is None:
        return None
    constant_of = partial(returns_constant, read_code=inputs.read_code, arch=inputs.arch)
    lengths = {
        _accepted_length(row, words, 0, stub, extent)
        for row in applicable
        if (stub := words.at(row.block[0])) is not None
        and constant_of(stub) == row.signature.stub_return
    } - {None}
    return lengths.pop() if len(lengths) == 1 else None


def _read_table(base_va: int, rows: Sequence[_Row], inputs: NameFreeInputs) -> _Words | None:
    """Enough words from *base_va* for every row's bound, or None unless linear and readable."""
    word = struct.Struct(inputs.arch.pointer_format)
    size = word.size * max(row.signature.max_slots or MAX_TABLE_SLOTS for row in rows)
    phys = inputs.va_to_phys(base_va)
    if phys is None or inputs.va_to_phys(base_va + size - 1) != phys + size - 1:
        return None
    data = read_phys_or_none(inputs.dump, phys, size)
    return None if data is None else _Words(data, word, base_va)


def _in_text(value: int, extent: TextExtent) -> bool:
    """Whether *value* points into the measured text extent (end exclusive).

    The handler test of the validator: a syscall slot holds a text address,
    so a word outside ``[extent.start, extent.end)`` ends the table.
    """
    return extent.start <= value < extent.end
