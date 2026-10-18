"""Establish a memory image's byte order from structures that add up in only one.

Every rung above this one needs an endianness before it can read a single
multi-byte field, and two of them cannot supply it. `machine.read_machine`
proves out of ``arch/mips/Makefile`` that ``UTS_MACHINE`` is ``mips`` or
``mips64`` and never carries a byte-order component, so it fixes the family and
the pointer width and deliberately abstains on the order.
`kernel_config.read_kernel_config` closes that gap only where the build set
``CONFIG_IKCONFIG``. An image with neither has to get its byte order from the
bytes themselves, and the way to do that without an architecture is to find a
structure whose *internal arithmetic* only works out under one interpretation.

Two such structures exist in a Linux image, and the measurements below say they
are nowhere near equally strong.

**A BTF header is decisive.** Its sections *tile*: each begins where the last
ended, so a header states its own arithmetic twice -- three times once Linux
7.1's kind-layout section is present -- and byte-swapping turns numbers of
order 10^6 into numbers of order 10^14 whose relation survives with probability
around 2^-32. Stated as the single equality ``str_off == type_off + type_len``,
this rung rejected every Linux 7.2 vmlinux BTF, because a third section had
appeared between the two being compared; `decode_btf_sections` now derives
the rule from however many section pairs the header declares. Upstream
``Documentation/bpf/btf.rst`` endorses exactly this test. Measured on the
4.0 GB Ubuntu 6.5.0-41 image, and measured four ways because the search
should not be what decides:

===================================  ==========  ==========
search                               little      big
===================================  ==========  ==========
2-byte magic, every offset           6694 / 108  9755 / 0
2-byte magic, 4-byte aligned         1025 / 108  1994 / 0
4-byte magic, every offset            137 / 108      8 / 0
4-byte magic, 4-byte aligned          124 / 108      1 / 0
===================================  ==========  ==========

Raw magic hits vary fiftyfold across those rows and the self-consistent count
does not move: **108 against 0** every time. The arithmetic is doing all of the
discriminating, which is the property that makes this rung worth trusting.
`read_btf_orientation` takes the third row, the cheapest search that reaches the
same answer without assuming anything about how the window is aligned.

**A kallsyms ``token_index`` is indicative at best, and can lean the wrong way.**
Its predicate is a chain of bounded differences rather than an equality, and
byte-swapped data satisfies that far too often. Measured, valid tables per order:

=========================  ==========  =========
image                      little      big
=========================  ==========  =========
Debian i386, every offset           9          3
Debian i386, 2-byte aligned         9          0
CentOS 7, every offset             56         51
CentOS 7, 2-byte aligned            9         50
=========================  ==========  =========

Both images are little-endian, and on CentOS 7 the **wrong** order scores 50
against 9. That single number decides two design questions. It is why the
separation rule below is exclusivity rather than a ratio, and it is why this
module deliberately exposes no "leaning" or majority-order field: on the one
corpus image where a majority exists and is not unanimous, the majority is
wrong, so publishing it would hand an operator a confident falsehood dressed as
a hint. The counts are on the reading and in the evidence; what they are not is
an answer.

The separation rule is **exclusivity, not dominance**: an order is established
when it counts at least one self-consistent structure and the other counts
exactly zero. Both probes are self-consistency tests, and such a test earns its
authority by being *impossible* to satisfy in the wrong orientation rather than
merely rarer there. A nonzero count on the losing side is therefore evidence
about the predicate -- that on these bytes it is not discriminating -- and any
threshold chosen to keep 9 against 3 as an answer would also have to keep 9
against 50, in the wrong direction, or be tuned on the one image that exposed
it. Such a window abstains and says which of the two ways it declined.

Both probes are **pure functions over `bytes`**, and that is a dependency
decision rather than a convenience. `arch` is imported by `scanners`, never the
reverse -- `claims` states the same discipline for `detection`, and
`kernel_config` puts it plainly: nothing here opens a dump. Locating the window
worth probing is a scanner's job and needs a `MemoryDump`; deciding what a
window's byte order is needs only the bytes, so it belongs on this side of the
line, where the cascade can call it before any architecture exists.

The failure mode this leaves is silence, never error. A window with no structure
scores 0/0 and abstains; garbage, truncation and a buffer shorter than a header
all reach the same abstention. Nothing here raises, and that sentence is load
bearing rather than decorative: a byte order reaches `struct` as a format
character, and a character `struct` does not know raises while several it *does*
know are silently wrong -- ``"x"`` prepends a pad byte and shifts the whole
layout, ``""`` and ``"@"`` select native alignment. So the two BTF helpers take
an `Endianness` and apply `.value` at the `struct` boundary, and
`is_valid_token_index`, which keeps a string parameter for `KallsymsScanner`,
rejects any character outside `_ORDER_CHARS` instead of answering over the wrong
bytes.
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
#: module will read bytes under. `Endianness.value` *is* such a character by
#: construction, so a caller holding an `Endianness` needs no table -- which is
#: why the two BTF helpers take the enum and convert at the `struct` call.
#: `is_valid_token_index` cannot: `KallsymsScanner._is_valid_token_index_fast`
#: delegates to it from five call sites with a character in hand, so it keeps
#: the string parameter and tests membership here instead. The set matters
#: because `struct` fails in two different ways -- ``"z"`` raises, while ``"x"``,
#: ``""``, ``"@"``, ``"="`` and ``"!"`` all parse and quietly change the layout.
_ORDER_CHARS: frozenset[str] = frozenset(order.value for order in _ORDERS)

#: A whole BTF header as one `struct` format, minus the byte-order prefix a
#: caller supplies: ``magic``, ``version``, ``flags``, ``hdr_len``, then the
#: four section offsets and lengths. Exactly `BTF_HDR_MIN_SIZE` bytes wide, and
#: public because a test that byte-swaps a header must re-pack the same layout
#: rather than spell it again -- a fixture whose layout has drifted from this
#: one would fail the probe for a reason that has nothing to do with byte order.
BTF_HEADER_LAYOUT = "HBBIIIII"

#: The fixed prefix every BTF header opens with, whatever its total length:
#: ``magic``, ``version``, ``flags``, ``hdr_len``. Everything after it is
#: ``(off, len)`` pairs, whose count only ``hdr_len`` knows -- which is why the
#: predicate below reads this much and hands the rest to `decode_btf_sections`.
BTF_HEADER_PREFIX_LAYOUT = "HBBI"

#: The same header as Linux 7.1 and later emit it: `BTF_HEADER_LAYOUT` plus the
#: ``layout_off``/``layout_len`` pair added by commit 222edc843c15, so exactly
#: `BTF_HDR_WITH_LAYOUT_SIZE` bytes wide. Public for the same reason as its
#: sibling -- a fixture that byte-swaps a modern header must re-pack this
#: layout rather than spell it again.
BTF_HEADER_LAYOUT_WITH_LAYOUT = BTF_HEADER_LAYOUT + "II"

#: Lowest and highest first-token offset a real ``token_index`` starts with, the
#: window the last one must fall in, and the widest step between consecutive
#: entries. Lifted verbatim with the predicate from
#: `KallsymsScanner._is_valid_token_index_fast`, bounds widened after the Ubuntu
#: 6.8 aarch64 regression included -- moving a predicate and retuning it at the
#: same time would destroy the one property that makes the move safe, that the
#: scanner's answers cannot have changed. The step bound is
#: `KALLSYMS_TOKEN_STEP_MAX`; see `core.constants` for why it is shared.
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
_FIRST_TOKEN_CLASS = (
    b"[" + bytes((_FIRST_TOKEN_MIN,)) + b"-" + bytes((_FIRST_TOKEN_MAX,)) + b"]"
)


#: How many ``u16`` entries past ``values[0]`` a sweep pattern may constrain.
#: Entry *k* is bounded above by ``k * _TOKEN_STEP_MAX``, so the last entry that
#: can still fit inside one byte is ``0xFF // _TOKEN_STEP_MAX`` -- one entry
#: past that, the entry's high byte is no longer pinned to zero and a class
#: over the low byte alone would reject real tables. That division is the
#: derivation, not the `max(1, ...)` around it: entry 1 uses
#: `_FIRST_TOKEN_CLASS` regardless of the step (see `_entry_class`), so depth 1
#: is always valid even at a step wide enough to make the division floor to 0.
#: At today's `_TOKEN_STEP_MAX` of 48 this evaluates to 5 (``255 // 48 == 5``),
#: matching the depth this constant used to hard-code -- but it is now a
#: computed fact about the predicate rather than a value that has to be
#: remembered and kept in sync by hand whenever the step changes.
_MAX_SWEEP_ENTRIES = max(1, 0xFF // _TOKEN_STEP_MAX)


def _entry_class(index: int) -> bytes:
    """Regex class for ``values[index]``'s low byte, from the step bounds.

    ``values[0] == 0`` and every step lies in ``1..TOKEN_STEP_MAX``, so entry
    *index* lies in ``index .. index * _TOKEN_STEP_MAX``.

    Both boundaries are escaped rather than spliced raw. `_FIRST_TOKEN_CLASS`
    can splice because its whole range is control bytes, but this upper bound
    moves with `_TOKEN_STEP_MAX`: at a step of 31 entry 3 would land on 93,
    which is ``]`` and would close the class early. Escaping makes the helper
    survive a bound change instead of silently mis-parsing after one.
    """
    if index == 1:
        # Entry 1 has its own, tighter published bound -- `_FIRST_TOKEN_MAX` is
        # 31 where the step rule alone would allow 48 -- and
        # `_CANDIDATE_PATTERNS` is built from the same class, so keeping the
        # special case here is what lets the two patterns share one source.
        return _FIRST_TOKEN_CLASS
    low = index
    # This helper is general -- it may be asked for any index, not just the
    # ones `_MAX_SWEEP_ENTRIES` derives from -- so the clamp to a single byte
    # stays here even though, for every index `token_index_sweep_pattern`
    # actually requests (1..`_MAX_SWEEP_ENTRIES`), `index * _TOKEN_STEP_MAX` is
    # provably <= 0xFF and the clamp is a no-op. Do not delete it.
    high = min(index * _TOKEN_STEP_MAX, 0xFF)
    return b"[" + re.escape(bytes((low,))) + b"-" + re.escape(bytes((high,))) + b"]"


@cache
def token_index_sweep_pattern(endian: str) -> re.Pattern[bytes] | None:
    """One pattern matching every position that could open a ``token_index``.

    The deep sibling of `_CANDIDATE_PATTERNS`, for a caller sweeping a whole
    memory image rather than a window: there, two constrained entries still
    leave millions of hits in zero-filled and tabular memory, and each one costs
    a token-table reconstruction and a decode attempt. Constraining five entries
    instead costs the same single pass and rejects almost all of them.

    Built from `_FIRST_TOKEN_MIN`, `_FIRST_TOKEN_MAX` and `_TOKEN_STEP_MAX`, so
    it cannot admit less than `is_valid_token_index` does -- which is the whole
    point of it living beside the predicate. It is a *prefilter*: every position
    it yields must still be handed to `is_valid_token_index`.

    The depth is `_MAX_SWEEP_ENTRIES`, computed as ``0xFF // _TOKEN_STEP_MAX``
    -- the last entry whose upper bound still fits in one byte, one past which
    the high byte stops being pinned to zero -- and is deliberately not a
    parameter: it is a fact about the predicate, not a tuning knob, and a
    caller free to choose it would be choosing how much of
    `is_valid_token_index` to apply.

    Returns None for a byte order this module has no pattern for, matching
    `_token_index_candidates`' contract that the failure mode is silence.

    Only the two zero bytes of ``values[0]`` are consumed; everything else is a
    lookahead, so `finditer` still offers every position an overlapping literal
    search would. See `_CANDIDATE_PATTERNS` for why that argument has to be made
    per order, and why the two orders stay two passes.
    """
    if endian not in _ORDER_CHARS:
        return None
    classes = [_entry_class(index) for index in range(1, _MAX_SWEEP_ENTRIES + 1)]
    if endian == Endianness.LITTLE.value:
        tail = b"".join(entry + b"\x00" for entry in classes)
    else:
        tail = b"".join(b"\x00" + entry for entry in classes)
    return re.compile(b"\x00\x00(?=" + tail + b")")


#: One pattern per order, replacing the 31-per-order literal sweep the first
#: version ran. ``values[0] == 0`` fixes the first two bytes and
#: ``1 <= values[1] <= _FIRST_TOKEN_MAX`` the next two, and expressing the
#: second half as a *lookahead* is what makes one pass equal to 31: the match
#: consumes only the two zero bytes, so `finditer` still offers every position
#: an overlapping literal search would.
#:
#: Complete rather than merely faster. `finditer` resumes at ``pos + 2``, so the
#: only position it can skip is ``pos + 1``, and a match there would need both
#: ``window[pos + 2] == 0`` and ``window[pos + 3]`` in ``1..31``. Each order
#: contradicts a different one of those two, so the argument has to be made
#: twice:
#:
#: * **Little-endian.** The lookahead pins ``window[pos + 2]`` to ``1..31``, so
#:   it is not zero and the skipped position fails on its first byte.
#: * **Big-endian.** The lookahead *requires* ``window[pos + 2] == 0``, so it
#:   establishes that clause rather than ruling it out. The skipped position
#:   dies one byte later instead: the lookahead pins ``window[pos + 3]`` to
#:   ``1..31``, where a match at ``pos + 1`` needs it to be zero.
#:
#: Measured against the literal sweep on the CentOS 7 capture the candidate sets
#: are set-equal (36,070 little / 12,263 big), and on the Debian i386 image the
#: published counts are unchanged.
#:
#: The two orders stay two passes. Merging them into one alternation is 20%
#: cheaper and wrong: a big-endian match at an odd offset consumes the bytes a
#: little-endian match at the next even offset needs, and the Debian i386 image
#: loses 142,530 of its 200,327 little-endian candidates that way.
#:
#: Built from `token_index_sweep_pattern` at depth 1 rather than spelled out, so
#: the window probe and the whole-image sweep cannot drift apart: they are the
#: same construction asked for different depths.
_CANDIDATE_PATTERNS: dict[str, re.Pattern[bytes]] = {
    order.value: re.compile(
        b"\x00\x00(?=" + (
            _entry_class(1) + b"\x00" if order is Endianness.LITTLE
            else b"\x00" + _entry_class(1)
        ) + b")"
    )
    for order in (Endianness.LITTLE, Endianness.BIG)
}


@dataclass(frozen=True)
class OrientationReading:
    """What a byte-order probe established over one window, and on what count.

    Shaped like `machine.MachineReading` and `kernel_config.KernelConfigReading`
    on purpose: three pure readings of one piece of self-description, and a
    caller that has learned one should not have to learn the third. As there,
    `endianness` is None only when the counts genuinely did not separate the
    orders, never as a stand-in for LITTLE.

    There is deliberately no field for the larger of the two counts. See the
    module docstring: on CentOS 7 the larger count is the wrong order.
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

    Takes the enum rather than a `struct` format character, and that is the
    module docstring's "nothing here raises" made true rather than a style
    preference. Its only caller is `read_btf_orientation`, which had an
    `Endianness` in hand and spelled ``order.value`` at the call; taking the
    string back meant ``"z"`` raised here and ``"x"`` did something worse,
    packing a pad byte and returning a five-byte pattern that matches nothing.
    Converting at the `struct` boundary makes both unreachable by construction.

    Four rather than the two `btf_scanner` searches, and the difference is
    fiftyfold in candidates to test: 137 against 6694 on the measured image, for
    the same 108 self-consistent headers. The extra two bytes are ``version``
    and ``flags``, so the pattern carries the version check the scanner performs
    separately -- built from `BTF_VERSION` here rather than written as a literal,
    so the two cannot drift.

    It also *requires* ``flags == 0``, which `btf_scanner._validate_candidate`
    only logs. Stated rather than left implicit: no kernel has emitted a nonzero
    BTF flags field, and the table in the module docstring shows this pattern
    reaching the same count as the two-byte one that assumes nothing, so the
    assumption is measured rather than hoped for.
    """
    return struct.pack(f"{order.value}HBB", BTF_MAGIC, BTF_VERSION, 0)


def _plausible_btf_hdr_len(data: bytes, pos: int, order: Endianness) -> int | None:
    """The ``hdr_len`` of the BTF header prefix at *pos*, or None if implausible.

    The prefix half of `is_self_consistent_btf_header`: bounds, version and
    ``hdr_len`` range, before any section arithmetic is attempted.

    One unpack rather than three: `BTF_HEADER_LAYOUT` spans exactly bytes
    Only the fixed prefix is read here; the section pairs behind it belong
    to `decode_btf_sections`, which re-reads them from `hdr_len` bytes rather
    than from a format string that would have to grow every time the
    container does. Annotated rather than unpacked straight into names
    because `unpack_from` is typed as returning `Any`, and under mypy's
    strict mode that Any would propagate out through the final return.

    A header wider than 24 bytes carries its extra section pairs past the
    window unpacked above, and they participate in the tiling identity, so
    they have to be in hand before the arithmetic means anything.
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

    Takes the enum for `btf_magic_pattern`'s reason, and with more at stake: an
    order character `struct` accepts but this module did not mean would realign
    or shift the 24-byte layout, and the arithmetic would then be checked over
    the wrong fields and answered with a confident True or False rather than an
    abstention. There is no legacy caller to accommodate -- `read_btf_orientation`
    is the only one -- so the string never enters.

    The load-bearing clause is that the sections **tile**: they are laid out end
    to end, so a header states its own arithmetic twice -- three times once a
    kind-layout section is present -- and the statements agree in exactly one
    interpretation. That clause is delegated to `decode_btf_sections`, which
    derives it from however many ``(off, len)`` pairs ``hdr_len`` declares
    instead of naming the sections. Spelling it out as
    ``str_off == type_off + type_len`` is what made this rung, and the scanner
    gate it mirrors, reject every Linux 7.2 vmlinux BTF: a third section had
    appeared between the two being compared. The discrimination is unchanged
    for a 24-byte header and strictly better for a 32-byte one. The bounds are
    the ones `btf_scanner._validate_candidate` applies, minus every stage that
    needs a dump -- this reads the header and nothing beyond it, so it cannot
    probe the string section and does not pretend to.

    One of the scanner's bounds is deliberately absent: the 1 KB **floor** on
    total size. That floor asks "is this the vmlinux BTF rather than some eBPF
    program's", which is the scanner's question and not this one. Applying it
    here discards 30 of the 108 self-consistent headers on the measured image,
    every one of them a real BTF whose arithmetic is exactly as
    byte-order-discriminating as the kernel's own. The ceiling stays, as a guard
    against fields that are arithmetically consistent and absurd.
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


def is_valid_token_index(
    data: bytes, pos: int, endian: str
) -> tuple[bool, list[int]]:
    """Validate 512 bytes as a kallsyms token_index (u16[256]).

    Returns (is_valid, values). Much faster than full token_table parsing since
    it operates on a fixed-size binary structure.

    Lives here rather than on `KallsymsScanner` because the cascade needs it
    before any architecture exists, and `arch` is imported by `scanners` and
    never the reverse. The scanner keeps calling it under its old name with its
    old signature, so this is a move and not a rewrite.

    The one thing added by the move is the `_ORDER_CHARS` guard, and it is the
    same guard `_token_index_candidates` already applies to its pattern table.
    This is the module's only public entry point that still takes a `struct`
    format character, and an unrecognised one has two failure modes rather than
    one: ``"z"`` raises, which contradicts the contract the sweep leans on,
    while ``"x"``, ``""``, ``"@"``, ``"="`` and ``"!"`` all unpack and answer
    over a shifted or realigned 512 bytes. Declining both keeps the failure mode
    silence, which is what the rest of the module promises.
    """
    if endian not in _ORDER_CHARS:
        return False, []
    if pos < 0 or pos + KALLSYMS_TOKEN_INDEX_SIZE > len(data):
        return False, []

    values = list(
        struct.unpack_from(f"{endian}{KALLSYMS_TOKEN_COUNT}H", data, pos)
    )

    return _has_token_index_shape(values), values


def _has_token_index_shape(values: list[int]) -> bool:
    """Whether 256 unpacked u16 values satisfy the token_index predicate.

    The value half of `is_valid_token_index`, which owns the bounds and the
    order-character guard. Bounds widened after Ubuntu 6.8 aarch64 regression:
    observed last_val=966, x86_64 5.15 goes up to ~2500; diff up to 22 bytes
    for compound-literal tokens (old ceiling was 20).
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

    Every offset, and any alignment a probe wants is that probe's to impose:
    `read_btf_orientation` imposes none, because the module docstring's table
    shows the self-consistent count is the same aligned or not, while
    `_token_index_candidates` keeps only even offsets for a reason it states.
    The caller is handed a window and not a dump, so nothing here may assume
    where the window's start sits relative to the structures.

    Yielded rather than collected because a sweep can produce millions of these
    on a whole image, and materialising them costs more than testing them.

    Used by the BTF probe only. The token_index sweep needs 31 first-token
    spellings rather than one literal, and 31 passes of this cost 4.8x what a
    single regex with a lookahead costs -- see `_CANDIDATE_PATTERNS`. A four-byte
    `bytes.find` is nonetheless the faster primitive per pass: replacing the BTF
    probe's two literal sweeps with a regex measured 4.4x *slower*, so the two
    probes searching differently is a measurement rather than an inconsistency.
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

    One place rather than two, because the rule is the module's argument and a
    probe that quietly used a different one would be indistinguishable from a
    probe that was simply weaker. *ambiguous* and *absent* are the two ways it
    can decline, which are different findings: one window held no such structure
    at all, the other held structures that both orders accepted.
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
    return OrientationReading(
        endianness=order, little=little, big=big, evidence=evidence
    )


#: What a combined reading reports when it was handed no window at all. A
#: different finding from every window scoring zero, and the distinction is the
#: one `claims._orientation_claim` already draws for a single window: this text
#: sends an operator to the scanner that located no region, while the `absent`
#: prose below sends them to another rung.
_NO_WINDOW_PROBED = (
    "no window was probed, so nothing was read rather than nothing was found "
    "(the caller located no region worth handing to this probe)"
)

#: The other way a combined reading can hold nothing: windows were read, and
#: none of them held a structure either order accepts. Both are `_reading`'s
#: `absent` branch -- zero against zero -- and the note is what separates them.
_NO_STRUCTURE_IN_ANY_WINDOW = (
    "no window held a structure this probe could read under either byte order, "
    "so the byte order must come from another rung"
)


def combine_orientation(readings: Sequence[OrientationReading]) -> OrientationReading:
    """Sum little/big across windows and apply the separation rule to the totals.

    **Sum the readings; never concatenate the windows.** The two are not
    equivalent and the difference is measured: on
    ``ubuntu-22.04-x86_5.15.0-173-generic``, summing per-window readings finds
    **6** valid ``token_index`` tables where probing one concatenated buffer
    finds **4**. The cause is parity, not a structure straddling a join.
    Clipping a window to a physical range produces odd lengths -- 8,388,607
    bytes in that run -- and `_token_index_candidates` keeps only offsets that
    are even *within the buffer it is handed*, so one odd-length region flips
    the parity of every region spliced after it and two real tables fell out on
    ``pos % 2``. Concatenation also manufactures a join that exists in no
    image, which is the same artefact `base.banner_local_regions` refuses to
    create by splitting a span at a physical-range boundary.

    The separation rule is applied **once, to the totals**, through `_reading`
    -- the same helper the two single-window probes use, so exclusivity stays
    defined in exactly one place. Applying it per window and voting would be a
    different rule: a window that abstains 2/1 contributes to both totals here,
    where a vote would discard it, and on the CentOS 7 image the window that
    scores 50 tables in the *wrong* order is precisely the one a vote would let
    win. Summing keeps the losing count visible, which is what makes the
    combined reading abstain instead of answering backwards.

    Every window's evidence fragments are preserved under a ``w<n>.`` prefix, so
    a reader can see which window contributed which count and re-decide from
    them. Per-window `note` text is not carried: a note explains why *one*
    window established nothing, and the combined reading has its own answer to
    that question over the whole set.

    An empty sequence returns an abstaining reading with both counts zero and
    `_NO_WINDOW_PROBED` as its note -- "nothing was read", which is a different
    finding from "the windows held nothing", and never an exception: this
    module's failure mode is silence. It reaches that through `_reading` like
    every other outcome, rather than by an early return that would have to keep
    an abstaining reading's shape in step with `_reading` by hand.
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

    The strongest endianness rung there is, and the cheapest to justify: a BTF
    header states ``str_off`` and states ``type_off + type_len``, and the two
    agree under one interpretation of the bytes. It is also **never wrong, only
    silent** -- a window with no BTF scores 0/0 and abstains -- which is why it
    can run first and unconditionally rather than being gated on some prior
    belief that BTF is present.

    Cost is two `bytes.find` sweeps of the window plus a 24-byte arithmetic test
    per magic hit, of which the measured 4.0 GB image produced 137 and 8: eleven
    seconds over the whole image, so a window is comfortably free.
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

    A prefilter, and the difference between a probe and a stall. The sweep below
    produces millions of candidates on a whole image -- 6.4 million under
    little-endian on the CentOS 7 capture -- and unpacking 256 values for each
    is minutes of work. The last entry is the tightest of the predicate's bounds
    (``200..4000``, against a candidate population that is mostly zeroes), and
    testing it first cuts what reaches `is_valid_token_index` twenty-five-fold.

    Reading two bytes by index rather than through `struct` is the point: the
    saving is in not calling into `struct` at all.

    Spelled as "big-endian when the character says big" rather than as its
    negation, which is not a rearrangement. The old ``!= "<"`` form treated
    every character it did not recognise as big-endian, so a caller passing
    ``"="`` had this prefilter read the window one way while
    `is_valid_token_index` read the same window the other -- a disagreement
    between a filter and the predicate it filters for. Both now decline such a
    character instead: nothing outside `_ORDER_CHARS` reaches here, because
    `_token_index_candidates` has already found no pattern for it and returned.
    """
    low, high = window[pos + _LAST_ENTRY_OFFSET], window[pos + _LAST_ENTRY_OFFSET + 1]
    if endian == Endianness.BIG.value:
        return (low << 8) | high
    return low | (high << 8)


def _token_index_candidates(window: bytes, endian: str) -> Iterator[int]:
    """Offsets in *window* that could hold a token_index read as *endian*.

    Complete with respect to the predicate rather than copied from the scanner:
    ``values[0] == 0`` fixes the first two bytes and ``1 <= values[1] <= 31``
    the next two, and `_CANDIDATE_PATTERNS` expresses both halves as one pattern
    per order. `KallsymsScanner` sweeps only ``1..15`` over a dump; the wider
    range found no additional table on either corpus image, but it is the range
    the predicate actually states, and as a lookahead it is free -- a class of
    31 bytes costs exactly what a class of 15 does.

    Offsets are filtered to even ones because ``token_index`` is a ``u16``
    array and is 2-byte aligned in the image. That parity is relative to the
    *window*, which is the one assumption this module makes about its caller:
    hand it a window whose start is even in the image -- any page- or
    word-aligned window is -- or the probe finds nothing and abstains. It is
    worth the assumption because it is what removes the odd-offset phantoms:
    the Debian i386 image scores 3 spurious big-endian tables at every offset
    and 0 on even ones.

    The scan stops rather than skips once past *limit*: matches arrive in
    ascending order, so the first one that cannot hold a whole table proves
    every later one cannot either.
    """
    # Looked up rather than indexed, so a byte order this module has no pattern
    # for yields no candidate instead of a KeyError. `is_valid_token_index`
    # applies the same rule against `_ORDER_CHARS`, which is this table's key
    # set spelled once, so the sweep and the predicate decline exactly the same
    # characters and the module's contract holds: the failure mode is silence.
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

    Weak on purpose, and weaker than its neighbour by a measured margin rather
    than by reputation. `read_btf_orientation` tests an equality between three
    fields; this tests that 256 differences all fall in ``1..48``, which
    byte-swapped data satisfies often enough that on the CentOS 7 image the
    **wrong** order scores 50 tables against the right order's 9. Under the
    exclusivity rule that window abstains, which is the only honest outcome: the
    probe answers on the Debian i386 image (9 against 0) and declines on CentOS,
    and there is no threshold that could have kept the CentOS reading without
    keeping it backwards.

    Its value is that it needs no BTF, so it covers precisely the images where
    the decisive probe is silent. Treat a reading from it as one voice among
    several and never as the answer -- and note that it can only ever *fail* to
    answer, because a window that would answer wrongly is a window where both
    counts are nonzero.

    Cost is two regex sweeps, one per order, plus a two-byte test per hit:
    5.5 s over the whole 268 MB Debian i386 image, so roughly 20 s per gigabyte.
    That is still an order of magnitude above `read_btf_orientation`, which is
    why the cascade should hand this probe a window and not a dump.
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
    "this window, which this predicate is known to permit (measured 9 "
    "little against 50 big on a little-endian CentOS 7 image), so it "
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
