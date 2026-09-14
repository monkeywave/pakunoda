"""Tests for deciding a memory image's byte order from the bytes alone.

Two properties carry this file. The first is that **the two probes are not
equally strong, and the module says so in its answers**. A BTF header states its
own section arithmetic twice and the two statements agree in exactly one
interpretation, so the wrong order scores zero; a kallsyms ``token_index`` is a
chain of bounded differences, which byte-swapped data satisfies by accident
often enough that on the little-endian CentOS 7 image the wrong order scores 50
tables against the right order's 9. The first and fifth classes below pin that
contrast, one probe against the other.

The second is the separation rule: an order is established only when the other
counts exactly zero. Nothing here tunes a ratio, so 0/0 and 2/1 both abstain and
say which of the two they are.

The big-endian path has no corpus image behind it -- every dump in the working
set is little-endian -- so it is exercised by byte-swapping a header that is
known good in the other order, which is the only honest way to reach it.

Everything here is a pure bytes-to-reading test: the module never opens a dump,
so neither does this file, and `TestTheModuleCannotOpenADump` pins that as a
dependency rule rather than a habit.
"""

from __future__ import annotations

import ast
import inspect
import random
import struct
from pathlib import Path

import pytest

from pakunoda.arch import orientation
from pakunoda.arch.base import Endianness
from pakunoda.arch.orientation import (
    OrientationReading,
    btf_magic_pattern,
    combine_orientation,
    is_self_consistent_btf_header,
    is_valid_token_index,
    read_btf_orientation,
    read_token_index_orientation,
    token_index_sweep_pattern,
)
from pakunoda.core.constants import (
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    KALLSYMS_TOKEN_INDEX_SIZE,
)
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from tests.fixtures.generate_fixtures import (
    PROBE_FILLER,
    builtin_layout_section,
    byteswapped_btf_header,
    make_btf_blob,
    probe_btf,
    probe_token_index,
)


def with_field(blob: bytes, offset: int, value: int) -> bytes:
    """*blob* with the little-endian u32 at *offset* replaced."""
    return blob[:offset] + struct.pack("<I", value) + blob[offset + 4:]


#: Byte offset of ``str_off`` in a BTF header: the fourth u32 after the
#: two-byte magic, the version and the flags byte, per `BTF_HEADER_LAYOUT`.
_STR_OFF_OFFSET = 16


def arithmetically_broken_be_btf_header(blob: bytes) -> bytes:
    """*blob* byteswapped, then with ``str_off`` set to disagree with the rest.

    A header the big-endian magic search finds and the big-endian arithmetic
    rejects, which is the only way to build a window where the two orders draw
    level on magic hits and separate on self-consistency. Breaking ``str_off``
    specifically is deliberate: ``str_off == type_off + type_len`` is the clause
    `is_self_consistent_btf_header`'s docstring calls load-bearing.
    """
    swapped = byteswapped_btf_header(blob)
    return (
        swapped[:_STR_OFF_OFFSET]
        + struct.pack(">I", 0xDEAD)
        + swapped[_STR_OFF_OFFSET + 4:]
    )


class TestABtfHeaderIsSelfConsistentInExactlyOneByteOrder:
    """The decisive probe, and the reason it is decisive."""

    def test_a_little_endian_header_establishes_little(self) -> None:
        reading = read_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER)

        assert reading.endianness is Endianness.LITTLE
        assert reading.little == 1
        assert reading.big == 0
        assert reading.note is None

    def test_the_same_header_byteswapped_establishes_big(self) -> None:
        window = PROBE_FILLER + byteswapped_btf_header(probe_btf()) + PROBE_FILLER

        reading = read_btf_orientation(window)

        assert reading.endianness is Endianness.BIG
        assert reading.big == 1
        assert reading.little == 0

    def test_the_magic_alone_does_not_separate_the_orders(self) -> None:
        """Both patterns are found; only the arithmetic rejects one of them.

        The module's central claim, and a window holding only a native header
        cannot state it: there the magic search alone separates the orders and
        the arithmetic contributes nothing. So a second header is planted whose
        magic reads as big-endian and whose sections do not add up, and the two
        counts then say different things -- one magic hit per order, one
        self-consistent header in one of them.
        """
        window = (
            PROBE_FILLER + probe_btf()
            + PROBE_FILLER + arithmetically_broken_be_btf_header(probe_btf())
            + PROBE_FILLER
        )

        reading = read_btf_orientation(window)

        assert btf_magic_pattern(Endianness.LITTLE) in window
        assert btf_magic_pattern(Endianness.BIG) in window
        assert btf_magic_pattern(Endianness.LITTLE) == b"\x9f\xeb\x01\x00"
        assert btf_magic_pattern(Endianness.BIG) == b"\xeb\x9f\x01\x00"
        assert "btf.magic_hits.big=1" in reading.evidence
        assert "btf.self_consistent.big=0" in reading.evidence
        assert "btf.magic_hits.little=1" in reading.evidence
        assert "btf.self_consistent.little=1" in reading.evidence
        assert reading.endianness is Endianness.LITTLE

    def test_the_evidence_reports_counts_rather_than_a_score(self) -> None:
        reading = read_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER)

        assert "btf.self_consistent.little=1" in reading.evidence
        assert "btf.self_consistent.big=0" in reading.evidence
        assert "btf.magic_hits.little=1" in reading.evidence


class TestAWindowWithNoBtfAbstainsRatherThanGuessing:
    """The failure mode that makes the probe safe to run unconditionally."""

    def test_filler_establishes_nothing(self) -> None:
        reading = read_btf_orientation(PROBE_FILLER)

        assert reading.endianness is None
        assert reading.little == 0
        assert reading.big == 0
        assert reading.note is not None
        assert "another rung" in reading.note

    def test_an_empty_window_establishes_nothing(self) -> None:
        reading = read_btf_orientation(b"")

        assert reading.endianness is None
        assert reading.little == reading.big == 0

    def test_a_reading_offers_no_majority_field_to_be_misread(self) -> None:
        """On CentOS 7 the majority order is the wrong one, so there is none."""
        assert not hasattr(read_btf_orientation(PROBE_FILLER), "leaning")


class TestAHeaderThatDoesNotAddUpIsNotCounted:
    """The mutual-consistency clause, which is what the whole probe rests on."""

    def test_a_broken_section_relation_is_rejected(self) -> None:
        # str_off sits at +16 and must equal type_off + type_len.
        window = PROBE_FILLER + with_field(probe_btf(), 16, 999) + PROBE_FILLER

        reading = read_btf_orientation(window)

        assert reading.endianness is None
        assert reading.little == reading.big == 0

    @pytest.mark.parametrize(
        ("description", "edits"),
        [
            ("hdr_len below the minimum", [(4, 8)]),
            ("hdr_len above the maximum", [(4, 4096)]),
            # type_len and str_off together, so the section relation still holds
            # and the empty type section is the only thing left to reject on.
            ("an empty type section", [(12, 0), (16, 0)]),
            ("an empty string section", [(20, 0)]),
        ],
    )
    def test_a_header_failing_a_bound_is_rejected(
        self, description: str, edits: list[tuple[int, int]]
    ) -> None:
        blob = probe_btf()
        for offset, value in edits:
            blob = with_field(blob, offset, value)

        assert not is_self_consistent_btf_header(blob, 0, Endianness.LITTLE)

    def test_a_tiny_program_btf_still_establishes_the_order(self) -> None:
        """The scanner's 1 KB floor asks a different question and is not applied.

        A sub-kilobyte BTF is an eBPF program's rather than the kernel's, which
        matters to a scanner looking for vmlinux and not at all to a byte-order
        test: the arithmetic discriminates identically. Thirty of the measured
        image's 108 self-consistent headers are this size.
        """
        tiny = make_btf_blob(b"\x00" * 4, b"\x00" * 4)

        assert is_self_consistent_btf_header(tiny, 0, Endianness.LITTLE)
        assert read_btf_orientation(PROBE_FILLER + tiny + PROBE_FILLER).endianness is (
            Endianness.LITTLE
        )


class TestATruncatedWindowAbstainsInsteadOfRaising:
    """This package never raises; a short buffer is an abstention."""

    def test_a_header_cut_short_yields_no_reading(self) -> None:
        cut = probe_btf()[: BTF_HDR_MIN_SIZE - 4]

        reading = read_btf_orientation(cut)

        assert reading.endianness is None
        assert reading.little == reading.big == 0

    @pytest.mark.parametrize(
        ("data", "pos"),
        [
            (b"", 0),
            (b"\x9f\xeb\x01\x00", 0),
            (b"\x00" * 64, 60),
            (b"\x00" * 64, -1),
        ],
    )
    def test_the_header_predicate_never_raises(self, data: bytes, pos: int) -> None:
        assert not is_self_consistent_btf_header(data, pos, Endianness.LITTLE)

    @pytest.mark.parametrize(
        ("data", "pos"),
        [
            (b"", 0),
            (b"\x00" * 16, 0),
            (probe_token_index("<"), 4),
            (probe_token_index("<"), -1),
        ],
    )
    def test_the_token_index_predicate_never_raises(
        self, data: bytes, pos: int
    ) -> None:
        valid, _ = is_valid_token_index(data, pos, "<")

        assert not valid


class TestTheTokenIndexProbeDeclinesWhereBothOrdersValidate:
    """The weak rung, and the measured reason it is weak."""

    def test_a_little_endian_table_establishes_little(self) -> None:
        reading = read_token_index_orientation(PROBE_FILLER + probe_token_index("<") + PROBE_FILLER)

        assert reading.endianness is Endianness.LITTLE
        assert reading.little == 1
        assert reading.big == 0

    def test_a_byteswapped_table_establishes_big(self) -> None:
        reading = read_token_index_orientation(PROBE_FILLER + probe_token_index(">") + PROBE_FILLER)

        assert reading.endianness is Endianness.BIG
        assert reading.big == 1

    def test_tables_in_both_orders_establish_nothing(self) -> None:
        """The CentOS 7 shape in miniature: 9 against 50 becomes 2 against 1.

        Both counts are nonzero, so the exclusivity rule declines rather than
        taking the majority -- and on the image this imitates, the majority is
        the wrong order.
        """
        window = (
            PROBE_FILLER + probe_token_index("<") + PROBE_FILLER + probe_token_index(">")
            + PROBE_FILLER + probe_token_index("<") + PROBE_FILLER
        )

        reading = read_token_index_orientation(window)

        assert reading.endianness is None
        assert (reading.little, reading.big) == (2, 1)
        assert reading.note is not None
        assert "both byte orders" in reading.note

    def test_one_table_cannot_validate_in_both_orders_at_once(self) -> None:
        """Why the ambiguity above needs two tables and not one.

        The second entry must fall in ``1..31``, so its high byte is zero read
        one way and its value is at least 256 read the other. A single position
        therefore never counts twice, and every ambiguous window is a window
        holding structures of genuinely different provenance.
        """
        table = probe_token_index("<")

        assert is_valid_token_index(table, 0, "<")[0]
        assert not is_valid_token_index(table, 0, ">")[0]

    @pytest.mark.parametrize("first", [1, 15, 16, 31])
    def test_the_sweep_covers_the_whole_first_token_range(self, first: int) -> None:
        """31 patterns, not the 15 `KallsymsScanner` sweeps over a dump.

        ``1 <= values[1] <= 31`` is what the predicate states, so a table with a
        first token above 15 is one the predicate accepts and a narrower sweep
        would never offer it.
        """
        window = PROBE_FILLER + probe_token_index("<", first) + PROBE_FILLER

        assert read_token_index_orientation(window).little == 1

    def test_a_table_at_an_odd_offset_is_not_seen(self) -> None:
        """The module's one assumption about its caller, made visible.

        ``token_index`` is a ``u16`` array and is 2-byte aligned in the image,
        so the sweep only looks at even offsets; a window whose start has the
        wrong parity finds nothing and abstains. Silence, never a wrong answer,
        and it is what removes the odd-offset phantoms that give the Debian i386
        image 3 spurious big-endian tables.
        """
        window = PROBE_FILLER + b"\x41" + probe_token_index("<") + PROBE_FILLER

        reading = read_token_index_orientation(window)

        assert reading.endianness is None
        assert reading.little == reading.big == 0

    def test_a_window_with_no_table_abstains(self) -> None:
        reading = read_token_index_orientation(PROBE_FILLER)

        assert reading.endianness is None
        assert reading.little == reading.big == 0
        assert reading.note is not None
        assert "another rung" in reading.note


def _token_index_answer(
    valid: bool, values: list[int]
) -> tuple[bool, int, list[int], int | None]:
    """A predicate answer reduced to the part worth recording as a literal.

    The verdict, how many entries were unpacked, the three the bounds are
    stated over and the last one -- ``values[255]`` being the tightest bound
    there is. Writing 256 integers out four times over would hide which of them
    the predicate actually reads.
    """
    return valid, len(values), values[:3], values[-1] if values else None


#: A table rejected by the step bound and by nothing else: every entry rises by
#: 4 except the one step into ``values[128]``, which rises by 60.
#:
#: The extra width has to be spent **once** rather than on every step, and that
#: is the whole construction. The first version stepped by 60 throughout, which
#: drove ``values[255]`` to 15,245 -- far over `_LAST_TOKEN_MAX` -- so the
#: last-entry bound rejected it before the step loop ever ran, making it a second
#: copy of ``last_entry_over_ceiling_le`` carrying a name that said otherwise.
#: Here ``values[255]`` is 1077, inside ``200..4000``, and the step loop is the
#: only clause left that can fire. `TestEachRejectionBranchIsReachedByItsOwnWindow`
#: pins that rather than leaving it to this comment.
_STEP_TOO_WIDE = struct.pack(
    "<256H", 0, 5, *(5 + 4 * (i - 1) + (56 if i >= 128 else 0) for i in range(2, 256))
)

#: `probe_token_index`'s highest accepted first token, pushed one past it, so
#: the sweep's ``1 <= values[1] <= 31`` is the only clause that fires.
_FIRST_TOKEN_AT_MAX = probe_token_index("<", 31)
_FIRST_TOKEN_OVER_MAX = (
    _FIRST_TOKEN_AT_MAX[:2] + struct.pack("<H", 32) + _FIRST_TOKEN_AT_MAX[4:]
)

#: The windows the recorded answers below were taken over: an accepted table in
#: each order, each order's table read the wrong way, and one window per
#: rejection branch the predicate has.
_PRE_LIFT_WINDOWS: dict[str, tuple[bytes, str]] = {
    "le_table_read_le": (probe_token_index("<"), "<"),
    "le_table_read_be": (probe_token_index("<"), ">"),
    "be_table_read_be": (probe_token_index(">"), ">"),
    "be_table_read_le": (probe_token_index(">"), "<"),
    "zeros_le": (b"\x00" * KALLSYMS_TOKEN_INDEX_SIZE, "<"),
    "zeros_be": (b"\x00" * KALLSYMS_TOKEN_INDEX_SIZE, ">"),
    "filler_le": (PROBE_FILLER[:KALLSYMS_TOKEN_INDEX_SIZE], "<"),
    "filler_be": (PROBE_FILLER[:KALLSYMS_TOKEN_INDEX_SIZE], ">"),
    "last_entry_over_ceiling_le": (
        probe_token_index("<")[:-2] + struct.pack("<H", 60000), "<"
    ),
    "last_entry_over_ceiling_be": (
        probe_token_index(">")[:-2] + struct.pack(">H", 60000), ">"
    ),
    "step_too_wide_le": (_STEP_TOO_WIDE, "<"),
    "first_token_over_max_le": (_FIRST_TOKEN_OVER_MAX, "<"),
    "first_token_at_max_le": (_FIRST_TOKEN_AT_MAX, "<"),
    "first_token_at_min_le": (probe_token_index("<", 1), "<"),
    "one_byte_short_le": (probe_token_index("<")[:-1], "<"),
    "empty_le": (b"", "<"),
}

#: What `KallsymsScanner._is_valid_token_index_fast` answered **before** the
#: predicate was lifted into `arch.orientation`, in `_token_index_answer`'s
#: shape. Captured by running the pre-lift body -- taken read-only out of
#: ``git show 49a3114^:src/pakunoda/scanners/kallsyms_scanner.py``, the commit
#: before the lift -- over each window above, and written out as literals so
#: that the lift is pinned against what the scanner used to say rather than
#: against a copy of itself. The commit is named rather than spelled ``HEAD``
#: because HEAD moves and this provenance must not.
_PRE_LIFT_ANSWERS: dict[str, tuple[bool, int, list[int], int | None]] = {
    "le_table_read_le": (True, 256, [0, 5, 9], 1021),
    "le_table_read_be": (False, 256, [0, 1280, 2304], 64771),
    "be_table_read_be": (True, 256, [0, 5, 9], 1021),
    "be_table_read_le": (False, 256, [0, 1280, 2304], 64771),
    "zeros_le": (False, 256, [0, 0, 0], 0),
    "zeros_be": (False, 256, [0, 0, 0], 0),
    "filler_le": (False, 256, [16705, 16705, 16705], 16705),
    "filler_be": (False, 256, [16705, 16705, 16705], 16705),
    "last_entry_over_ceiling_le": (False, 256, [0, 5, 9], 60000),
    "last_entry_over_ceiling_be": (False, 256, [0, 5, 9], 60000),
    "step_too_wide_le": (False, 256, [0, 5, 9], 1077),
    "first_token_over_max_le": (False, 256, [0, 32, 35], 1047),
    "first_token_at_max_le": (True, 256, [0, 31, 35], 1047),
    "first_token_at_min_le": (True, 256, [0, 1, 5], 1017),
    "one_byte_short_le": (False, 0, [], None),
    "empty_le": (False, 0, [], None),
}


class TestTheScannerKeepsTheAnswersItHadBeforeTheLift:
    """`is_valid_token_index` moved out of `KallsymsScanner`; nothing else did.

    Comparing the scanner's method against the lifted function cannot show
    that. `_is_valid_token_index_fast` is now ``return is_valid_token_index(
    data, pos, endian)`` over the same imported object, so such a comparison is
    one function against itself and holds for any implementation of it,
    including a wrong one. The answers below are recorded instead: the pre-lift
    body run over an accepted table and every rejection branch, in both byte
    orders, baked in as literals.
    """

    @pytest.mark.parametrize("case", sorted(_PRE_LIFT_WINDOWS))
    def test_the_scanner_still_gives_the_pre_lift_answer(self, case: str) -> None:
        data, endian = _PRE_LIFT_WINDOWS[case]

        valid, values = KallsymsScanner._is_valid_token_index_fast(data, 0, endian)

        assert _token_index_answer(valid, values) == _PRE_LIFT_ANSWERS[case]

    @pytest.mark.parametrize("case", sorted(_PRE_LIFT_WINDOWS))
    def test_the_lifted_predicate_gives_it_too(self, case: str) -> None:
        """The other half: the move landed the same predicate, not a variant."""
        data, endian = _PRE_LIFT_WINDOWS[case]

        valid, values = is_valid_token_index(data, 0, endian)

        assert _token_index_answer(valid, values) == _PRE_LIFT_ANSWERS[case]


class TestEachRejectionBranchIsReachedByItsOwnWindow:
    """`_PRE_LIFT_WINDOWS` claims one window per rejection branch; check it.

    A window that fails an *earlier* bound never reaches the branch it is named
    for, and the recorded answer is then a duplicate of another row's under a
    misleading label. That is what `_STEP_TOO_WIDE` used to be: stepping by 60
    throughout put ``values[255]`` at 15,245, so ``200 <= values[255] <= 4000``
    rejected it and the ``1 <= diff <= 48`` loop it was built for never ran.
    """

    def test_the_step_window_clears_every_bound_the_step_loop_follows(self) -> None:
        values = list(struct.unpack("<256H", _STEP_TOO_WIDE))

        assert values[0] == 0
        assert 1 <= values[1] <= 31
        assert 200 <= values[-1] <= 4000
        steps = [values[i] - values[i - 1] for i in range(1, len(values))]
        assert [step for step in steps if not 1 <= step <= 48] == [60]
        assert not is_valid_token_index(_STEP_TOO_WIDE, 0, "<")[0]

    def test_the_last_entry_window_is_rejected_before_the_step_loop(self) -> None:
        """Its sibling branch, so the two rows are not the same rejection twice."""
        window, endian = _PRE_LIFT_WINDOWS["last_entry_over_ceiling_le"]
        values = list(struct.unpack(f"{endian}256H", window))

        assert values[-1] > 4000
        steps = [values[i] - values[i - 1] for i in range(1, len(values) - 1)]
        assert all(1 <= step <= 48 for step in steps)
        assert not is_valid_token_index(window, 0, endian)[0]


class TestAnOrderThisModuleDoesNotRecogniseIsDeclined:
    """"Nothing here raises" is a contract, and `struct` breaks it two ways.

    A byte order reaches `struct` as a format character. ``"z"`` raises, which
    contradicts the module docstring outright; ``"x"``, ``""``, ``"@"``, ``"="``
    and ``"!"`` do **not** raise, which is worse -- ``"x"`` prepends a pad byte
    and shifts the layout, and the empty string and ``"@"`` select native
    alignment, so the predicate answers confidently over the wrong bytes. The
    two BTF helpers put both out of reach by taking an `Endianness`;
    `is_valid_token_index` keeps its string parameter for `KallsymsScanner` and
    declines instead.
    """

    #: The raiser first, then the five that silently change the layout.
    UNRECOGNISED = ["z", "Q", "x", "", "@", "=", "!"]

    @pytest.mark.parametrize("endian", UNRECOGNISED)
    def test_the_token_index_predicate_declines_rather_than_raising(
        self, endian: str
    ) -> None:
        valid, values = is_valid_token_index(probe_token_index("<"), 0, endian)

        assert not valid
        assert values == []

    @pytest.mark.parametrize("endian", ["<", ">"])
    def test_a_recognised_order_still_reads_the_table(self, endian: str) -> None:
        """The guard rejects only what the module has no pattern for."""
        valid, values = is_valid_token_index(probe_token_index(endian), 0, endian)

        assert valid
        assert len(values) == 256

    @pytest.mark.parametrize("endian", UNRECOGNISED)
    def test_the_sweep_declines_the_same_characters_as_the_predicate(
        self, endian: str
    ) -> None:
        """Prefilter and predicate must agree on which orders they will read.

        `_last_entry` used to treat every character that was not ``"<"`` as
        big-endian, so ``"="`` had the sweep reading the last entry one way
        while `is_valid_token_index` read the same window the other. Neither
        reads it now.
        """
        window = PROBE_FILLER + probe_token_index("<") + PROBE_FILLER

        assert list(orientation._token_index_candidates(window, endian)) == []

    def test_the_btf_helpers_take_the_enum_and_cannot_be_handed_a_character(
        self,
    ) -> None:
        """The conversion happens at the `struct` boundary, once, in the module.

        Pinned by signature rather than by behaviour because that is the whole
        fix: there is no bad character to test for when the parameter cannot
        hold one.
        """
        for func in (btf_magic_pattern, is_self_consistent_btf_header):
            annotations = inspect.get_annotations(func, eval_str=True)
            assert Endianness in annotations.values()
            assert str not in annotations.values()


class TestTheCandidateSweepSkipsNoPositionItsPredicateWouldAccept:
    """One regex replaced 31 literal sweeps per order; completeness is the claim.

    `finditer` resumes two bytes past each match, so it could in principle step
    over a candidate starting at ``pos + 1``. It cannot, and the argument runs
    differently per order: the little-endian lookahead pins ``window[pos + 2]``
    to ``1..31`` so the skipped position fails immediately, while the big-endian
    lookahead *requires* ``window[pos + 2] == 0`` and kills the skipped position
    one byte later on ``window[pos + 3]``. Checked here against a brute-force
    enumeration of the same constraint rather than trusted from the comment.
    """

    @staticmethod
    def _adversarial_window(seed: int = 20260901, size: int = 8192) -> bytes:
        """Bytes weighted towards the values both patterns care about.

        Uniform random bytes would produce almost no candidates in either
        order, so this draws from zeroes, the ``1..31`` first-token range and
        the high bytes a plausible last entry needs.
        """
        rng = random.Random(seed)
        pool = bytes(range(1, 32)) + b"\x00" * 48 + bytes(range(200, 256))
        body = bytes(rng.choice(pool) for _ in range(size))
        return probe_token_index("<") + body + probe_token_index(">") + body

    @staticmethod
    def _brute_force(window: bytes, endian: str) -> set[int]:
        """Every even offset the sweep is obliged to offer, found the slow way."""
        limit = len(window) - KALLSYMS_TOKEN_INDEX_SIZE
        found = set()
        for pos in range(0, limit + 1, 2):
            first, second = struct.unpack_from(f"{endian}HH", window, pos)
            last = struct.unpack_from(
                f"{endian}H", window, pos + KALLSYMS_TOKEN_INDEX_SIZE - 2
            )[0]
            if first == 0 and 1 <= second <= 31 and 200 <= last <= 4000:
                found.add(pos)
        return found

    @pytest.mark.parametrize("endian", ["<", ">"])
    def test_the_regex_sweep_and_a_literal_enumeration_agree(
        self, endian: str
    ) -> None:
        window = self._adversarial_window()

        swept = set(orientation._token_index_candidates(window, endian))

        assert swept == self._brute_force(window, endian)

    @pytest.mark.parametrize("endian", ["<", ">"])
    def test_the_window_actually_exercises_the_claim(self, endian: str) -> None:
        """A sweep that agrees on an empty set proves nothing."""
        assert len(self._brute_force(self._adversarial_window(), endian)) > 10


class TestTheSweepDepthIsDerivedFromTheStepNotHardCoded:
    """R164: `_MAX_SWEEP_ENTRIES` must be provably the last depth that fits.

    Entry *k* of a ``token_index`` is bounded above by ``k * _TOKEN_STEP_MAX``,
    and a class built over a byte's low half only holds while that bound stays
    under one byte -- past it, the entry's high byte is no longer pinned to
    zero, and a literal ``\\x00`` placed after the class starts rejecting real
    tables instead of decoys. `_MAX_SWEEP_ENTRIES` therefore has to be exactly
    the last depth for which that still holds. This class pins the arithmetic
    that makes it so, rather than the literal ``5`` a future widening of
    `_TOKEN_STEP_MAX` would otherwise leave silently wrong -- which is what
    happened once already: `_TOKEN_STEP_MAX` was widened 20 -> 48 for the
    Ubuntu 6.8 aarch64 regression, and nothing here noticed that the widening
    had gotten within one step of invalidating the hard-coded depth.
    """

    def test_the_depth_is_the_last_one_whose_bound_still_fits_in_one_byte(
        self,
    ) -> None:
        entries = orientation._MAX_SWEEP_ENTRIES
        step = orientation._TOKEN_STEP_MAX

        assert entries * step <= 0xFF
        assert (entries + 1) * step > 0xFF

    def test_todays_step_of_48_still_yields_a_depth_of_5(self) -> None:
        """Pins the number, not just the formula that produces it.

        A correct derivation that happened to compute something other than 5
        at today's step would still be a regression: every corpus image was
        matched against a five-entry sweep, and this guards that fixing *how*
        the depth is computed did not also change *what* it computes.
        """
        assert orientation._TOKEN_STEP_MAX == 48
        assert orientation._MAX_SWEEP_ENTRIES == 5

    @staticmethod
    def _packed_entry(endian: str, low_byte: int) -> bytes:
        """Two bytes for one ``token_index`` u16, high byte pinned to zero."""
        return bytes((low_byte, 0)) if endian == Endianness.LITTLE.value else bytes((0, low_byte))

    def _window(
        self,
        endian: str,
        *,
        count: int,
        corrupt_last: bool = False,
        trailer: bytes = b"",
    ) -> bytes:
        """``values[0] == 0`` followed by *count* entries at their low bound.

        Entry *i* is packed as the value *i* itself, which always lies inside
        `_entry_class(i)`'s range because that range's own low bound is *i*.
        *corrupt_last* overwrites entry *count* with ``0``, which is below
        every class's low bound (the lowest is 1, for entry 1) and so must
        make the sweep reject the window at that entry.
        """
        entries = list(range(1, count + 1))
        if corrupt_last:
            entries[-1] = 0
        body = b"".join(self._packed_entry(endian, value) for value in entries)
        return b"\x00\x00" + body + trailer

    @pytest.mark.parametrize("endian", [Endianness.LITTLE.value, Endianness.BIG.value])
    def test_the_pattern_matches_a_window_valid_through_the_derived_depth(
        self, endian: str
    ) -> None:
        pattern = token_index_sweep_pattern(endian)
        assert pattern is not None

        window = self._window(endian, count=orientation._MAX_SWEEP_ENTRIES)

        assert pattern.match(window, 0) is not None

    @pytest.mark.parametrize("endian", [Endianness.LITTLE.value, Endianness.BIG.value])
    def test_the_pattern_rejects_a_window_broken_at_the_derived_depth(
        self, endian: str
    ) -> None:
        """Proves the sweep actually reaches entry `_MAX_SWEEP_ENTRIES`.

        A pattern that quietly constrained fewer entries than it claims to
        would still pass every other test in this class; corrupting exactly
        the last entry the sweep is supposed to look at, and requiring the
        match to fail, is the one that would catch it.
        """
        pattern = token_index_sweep_pattern(endian)
        assert pattern is not None

        window = self._window(
            endian, count=orientation._MAX_SWEEP_ENTRIES, corrupt_last=True
        )

        assert pattern.match(window, 0) is None

    @pytest.mark.parametrize("endian", [Endianness.LITTLE.value, Endianness.BIG.value])
    def test_the_pattern_does_not_constrain_past_the_derived_depth(
        self, endian: str
    ) -> None:
        """A byte pair no real entry could ever satisfy, placed one entry past
        `_MAX_SWEEP_ENTRIES`, must not affect the match -- otherwise the
        pattern is constraining more entries than the depth it is built from.
        """
        pattern = token_index_sweep_pattern(endian)
        assert pattern is not None

        window = self._window(
            endian, count=orientation._MAX_SWEEP_ENTRIES, trailer=b"\xff\xff"
        )

        assert pattern.match(window, 0) is not None


class TestTheModuleCannotOpenADump:
    """`arch` is imported by `scanners`, never the reverse."""

    def test_it_imports_no_scanner_and_no_recovery_module(self) -> None:
        tree = ast.parse(Path(inspect.getfile(orientation)).read_text())
        imported = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }

        assert not [name for name in imported if "scanners" in name]
        assert not [name for name in imported if "recovery" in name]
        assert not [name for name in imported if "memory_dump" in name]


class TestTheSeparationRuleIsTheSameForBothProbes:
    """One rule, applied in one place, so a probe cannot quietly relax it."""

    @pytest.mark.parametrize(
        ("window", "expected"),
        [
            (PROBE_FILLER + probe_btf(), Endianness.LITTLE),
            (PROBE_FILLER + byteswapped_btf_header(probe_btf()), Endianness.BIG),
            (PROBE_FILLER, None),
        ],
    )
    def test_a_reading_resolves_only_when_it_names_an_order(
        self, window: bytes, expected: Endianness | None
    ) -> None:
        reading = read_btf_orientation(window)

        assert reading.endianness is expected
        assert reading.resolved is (expected is not None)

    def test_a_reading_is_frozen(self) -> None:
        reading = OrientationReading(endianness=None, little=0, big=0)

        with pytest.raises(AttributeError):
            reading.little = 1  # type: ignore[misc]


class TestCombiningWindowsSumsRatherThanConcatenates:
    """The one operation that must not be done the obvious way.

    Splicing several windows into one buffer and probing that is wrong twice
    over. It manufactures a join that exists in no image, and -- measured on
    ``ubuntu-22.04-x86_5.15.0-173-generic`` -- it loses tables: 6 valid
    ``token_index`` tables summed against 4 concatenated, because clipping a
    window to a physical range produces odd lengths and one odd-length region
    flips window parity for every region spliced after it. The last test in
    this class reproduces that parity cascade with two windows.
    """

    def test_two_windows_each_scoring_one_little_establish_little(self) -> None:
        readings = [
            read_btf_orientation(PROBE_FILLER + probe_btf()),
            read_btf_orientation(PROBE_FILLER + probe_btf()),
        ]

        combined = combine_orientation(readings)

        assert combined.endianness is Endianness.LITTLE
        assert (combined.little, combined.big) == (2, 0)

    def test_one_window_each_way_abstains(self) -> None:
        """The symmetric disagreement: 1 little against 1 big establishes nothing.

        What this pins is the exclusivity rule surviving the combine at all --
        two windows that each answered on their own produce a combined reading
        that answers neither way. What it does **not** pin is summing against
        voting: a per-window vote on one-against-one is a 1--1 tie and abstains
        for its own reason, so both rules pass here. The asymmetric case below
        is the one that separates them, and it carries that claim alone.
        """
        readings = [
            read_btf_orientation(PROBE_FILLER + probe_btf()),
            read_btf_orientation(PROBE_FILLER + byteswapped_btf_header(probe_btf())),
        ]

        combined = combine_orientation(readings)

        assert combined.endianness is None
        assert (combined.little, combined.big) == (1, 1)
        assert combined.note is not None

    def test_a_window_majority_cannot_outvote_the_totals(self) -> None:
        """Summing against voting, on the one shape where they disagree.

        Three windows: two holding a single byteswapped header apiece, one
        holding two native ones. Per window the readings are BIG, BIG and
        LITTLE, so a per-window vote returns BIG two-to-one -- a confident byte
        order on evidence whose totals are 2 against 2 and favour neither.
        Summing first reaches the tie and abstains, which is the module's rule
        and the reason `combine_orientation` calls `_reading` once at the end
        rather than per window.

        This is the asymmetry the symmetric case above cannot supply: there,
        sum and vote agree by accident. Here they answer differently, and the
        per-window readings are asserted first so a future change that stopped
        the windows separating on their own would fail loudly rather than turn
        this into another tie.
        """
        big_window = PROBE_FILLER + byteswapped_btf_header(probe_btf())
        readings = [
            read_btf_orientation(big_window),
            read_btf_orientation(big_window),
            read_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER + probe_btf()),
        ]
        assert [(r.little, r.big) for r in readings] == [(0, 1), (0, 1), (2, 0)]
        assert [r.endianness for r in readings] == [
            Endianness.BIG,
            Endianness.BIG,
            Endianness.LITTLE,
        ]

        combined = combine_orientation(readings)

        assert combined.endianness is None
        assert (combined.little, combined.big) == (2, 2)
        assert combined.note is not None
        assert "summed" in combined.note

    def test_a_window_that_holds_nothing_contributes_nothing(self) -> None:
        readings = [
            read_btf_orientation(PROBE_FILLER),
            read_btf_orientation(PROBE_FILLER + probe_btf()),
        ]

        combined = combine_orientation(readings)

        assert combined.endianness is Endianness.LITTLE
        assert (combined.little, combined.big) == (1, 0)

    def test_every_windows_evidence_survives_under_its_own_prefix(self) -> None:
        readings = [
            read_btf_orientation(PROBE_FILLER + probe_btf()),
            read_btf_orientation(PROBE_FILLER),
        ]

        combined = combine_orientation(readings)

        assert "orientation.windows=2" in combined.evidence
        assert any(f.startswith("w0.btf.") for f in combined.evidence)
        assert any(f.startswith("w1.btf.") for f in combined.evidence)
        for reading, prefix in zip(readings, ("w0.", "w1."), strict=True):
            for fragment in reading.evidence:
                assert prefix + fragment in combined.evidence

    def test_an_empty_sequence_reports_that_nothing_was_read(self) -> None:
        """A different finding from "the windows held nothing", and never an
        exception: this module's failure mode is silence."""
        combined = combine_orientation([])

        assert combined.endianness is None
        assert (combined.little, combined.big) == (0, 0)
        assert combined.note is not None
        assert "no window was probed" in combined.note
        assert combined.evidence == ("orientation.windows=0",)

    def test_an_empty_sequence_is_not_the_same_silence_as_empty_windows(
        self,
    ) -> None:
        """Two 0-against-0 abstentions, told apart only by their prose.

        The inequality alone would hold for any two distinct strings, including
        two that both said the wrong thing, so each note is pinned to the
        constant it must be. `_NO_STRUCTURE_IN_ANY_WINDOW` has no other
        assertion anywhere: swap the two constants at the call site and only
        this test notices.
        """
        nothing_read = combine_orientation([])
        nothing_found = combine_orientation([read_btf_orientation(PROBE_FILLER)])

        assert nothing_read.note != nothing_found.note
        assert nothing_read.note == orientation._NO_WINDOW_PROBED
        assert nothing_found.note == orientation._NO_STRUCTURE_IN_ANY_WINDOW
        assert "no window held a structure" in orientation._NO_STRUCTURE_IN_ANY_WINDOW

    def test_an_odd_length_window_would_hide_a_table_from_a_concatenation(
        self,
    ) -> None:
        """The parity cascade, in miniature.

        Both windows hold a `token_index` at an even offset within themselves,
        so both probe as LITTLE on their own. Concatenated, the first window's
        odd length moves the second table onto an odd offset, where
        ``pos % 2`` drops it -- the 6-against-4 shape, with 2 against 1.
        """
        table = probe_token_index("<")
        pad = PROBE_FILLER[:0x100]
        first = pad + table + pad + PROBE_FILLER[:1]
        second = pad + table + pad
        assert len(first) % 2 == 1

        summed = combine_orientation(
            [read_token_index_orientation(first), read_token_index_orientation(second)]
        )
        concatenated = read_token_index_orientation(first + second)

        assert summed.little == 2
        assert concatenated.little == 1
        assert summed.endianness is concatenated.endianness is Endianness.LITTLE


def modern_btf_blob(*, str_gap: int = 0) -> bytes:
    """A Linux 7.1+ container: ``| header | types | layout | strings |``.

    Assembled by the shared `make_btf_blob` rather than packed here, for the
    same reason `byteswapped_btf_header` reads its layout from a constant: a
    header this test wrote itself could drift from the one the probe reads, and
    the test would then fail for a reason that has nothing to do with the
    header.

    *str_gap* pushes the string section that many bytes past the end of the
    layout section. The sections then no longer tile, which is the single
    identity a 32-byte header states one more time than a 24-byte one. The
    generator tiles by construction, so the gap is opened afterwards -- the
    bytes are inserted and ``str_off`` is moved to match, leaving every other
    field exactly as the generator wrote it.
    """
    types = b"\x00" * 64
    layout = builtin_layout_section()
    strings = b"\x00" * 32
    blob = make_btf_blob(types, strings, layout_data=layout)
    if str_gap == 0:
        return blob
    split = BTF_HDR_WITH_LAYOUT_SIZE + len(types) + len(layout)
    gapped = blob[:split] + b"\x00" * str_gap + blob[split:]
    return with_field(gapped, _STR_OFF_OFFSET, len(types) + len(layout) + str_gap)


class TestAModernBtfHeaderIsReadTheSameWay:
    """Linux 7.1 added a third section, and the probe must still discriminate.

    The 7.2 vmlinux BTF is the blob this cascade will actually meet on a modern
    image, so the byte-order claim has to hold for a 32-byte header as firmly as
    it does for the historical 24-byte one -- and it has to hold for the same
    reason, the sections tiling, rather than because the extra pair is ignored.
    """

    def test_the_modern_header_is_self_consistent_in_its_own_order(self) -> None:
        assert is_self_consistent_btf_header(modern_btf_blob(), 0, Endianness.LITTLE)

    def test_the_modern_header_is_not_self_consistent_in_the_other_order(self) -> None:
        assert not is_self_consistent_btf_header(modern_btf_blob(), 0, Endianness.BIG)

    def test_a_gap_between_the_layout_and_the_strings_is_rejected(self) -> None:
        """The clause the third section adds, isolated.

        Every other field is untouched and the blob is still a whole number of
        u32s long, so only the tiling identity separates this from the accepted
        blob above.
        """
        assert not is_self_consistent_btf_header(
            modern_btf_blob(str_gap=4), 0, Endianness.LITTLE
        )
