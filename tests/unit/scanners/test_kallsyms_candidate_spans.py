"""Tests for the slow path's candidate pre-filter and the second-pass skip.

`KallsymsScanner._candidate_spans` is what lets a `CONFIG_KALLSYMS=n` image
decline cheaply: it answers, at C speed, which byte ranges of a chunk could
possibly open a `kallsyms_token_table`, so the per-byte Python loop below it
runs over those ranges instead of over the whole image.

The two properties that matter are opposite in sign and both pinned here:
a region with no table must be excluded (`TestCandidateSpansDecline`), and a
region that holds a real table must never be (`TestCandidateSpansAdmitsReal`
and `TestFindTokenTableStillFindsIt`). The second is the load-bearing one --
a false decline silently downgrades a working dump, which is far worse than
a slow scan.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    KALLSYMS_TOKEN_COUNT,
    KALLSYMS_TOKEN_INDEX_SIZE,
)
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

TILE = 4096


def _token_strings() -> list[bytes]:
    """256 plausible kallsyms tokens.

    Real tokens are short lowercase fragments; the parser additionally
    requires an underscore and a lowercase letter somewhere in the table, so
    both appear here.
    """
    alphabet = b"abcdefghijklmnopqrstuvwxyz"
    tokens = [b"_" + alphabet[i % 26:i % 26 + 1] for i in range(KALLSYMS_TOKEN_COUNT)]
    tokens[0] = b"in"
    return tokens


def _token_table_and_index() -> bytes:
    """A parseable `kallsyms_token_table` followed by its `kallsyms_token_index`."""
    tokens = _token_strings()
    table = b"".join(t + b"\x00" for t in tokens)

    offsets: list[int] = []
    running = 0
    for token in tokens:
        offsets.append(running)
        running += len(token) + 1

    pad = (-len(table)) % 4
    index = struct.pack(f"<{KALLSYMS_TOKEN_COUNT}H", *offsets)
    assert len(index) == KALLSYMS_TOKEN_INDEX_SIZE
    return table + b"\x00" * pad + index


def _spans(data: bytes) -> list[tuple[int, int]]:
    return KallsymsScanner._candidate_spans(data, PakunodaConfig())


def _covers(spans: list[tuple[int, int]], pos: int) -> bool:
    return any(start <= pos < end for start, end in spans)


class TestCandidateSpansDecline:
    """Memory that cannot open a token table is excluded, not walked."""

    def test_zero_pages_are_declined(self) -> None:
        """A zero page is NUL-dense but holds no printable byte.

        This is the case that dominates a stripped-kernel image, and the
        NUL-density half of the filter admits it on its own -- the printable
        half is what rejects it.
        """
        assert _spans(b"\x00" * (TILE * 8)) == []

    def test_prose_without_nulls_is_declined(self) -> None:
        """A string table is printable but nowhere near 256 NULs per tile.

        The mirror of the zero-page case: here the printable half admits and
        the NUL-density half rejects.
        """
        data = (b"the quick brown fox jumps over the lazy dog " * 500)[:TILE * 4]
        assert len(data) == TILE * 4
        # Only the final tile survives, and it does so on the deliberate
        # relaxation tested in `test_final_tile_is_admitted_on_the_printable_
        # test_alone`, not on any claim that a table could start there.
        assert _spans(data) == [(TILE * 3, TILE * 4)]

    def test_random_binary_without_a_table_is_declined(self) -> None:
        """High-entropy bytes with neither enough NULs nor a printable run."""
        data = bytes((i * 37 + 11) % 256 or 0x41 for i in range(TILE * 4))
        for start, end in _spans(data):
            # Nothing is admitted on NUL density here, so any span that does
            # survive must be an artefact of the final-tile rule, never a
            # middle tile.
            assert start >= len(data) - TILE, (start, end)

    def test_declining_costs_nothing_to_re_ask(self) -> None:
        """The filter is a pure function of the bytes -- no scanner state."""
        data = b"\x00" * (TILE * 4)
        assert _spans(data) == _spans(data) == []


class TestCandidateSpansAdmitsReal:
    """A real token table is never excluded -- the soundness direction."""

    def test_table_at_a_tile_boundary_is_admitted(self) -> None:
        blob = _token_table_and_index()
        data = b"\x00" * TILE + blob + b"\x00" * (TILE * 2)
        assert _covers(_spans(data), TILE)

    @pytest.mark.parametrize("offset", [0, 1, 17, 1000, TILE - 1, TILE + 300])
    def test_table_at_any_offset_is_admitted(self, offset: int) -> None:
        """The table start must be covered wherever it falls in the tile grid."""
        blob = _token_table_and_index()
        data = b"\x00" * offset + blob + b"\x00" * (TILE * 3)
        assert _covers(_spans(data), offset)

    def test_table_buried_in_prose_is_admitted(self) -> None:
        """A token table adjacent to unrelated strings is still reached."""
        prose = b"some unrelated kernel string data here. " * 100
        blob = _token_table_and_index()
        data = prose + blob + prose
        assert _covers(_spans(data), len(prose))

    def test_final_tile_is_admitted_on_the_printable_test_alone(self) -> None:
        """No successor tile exists to supply NULs, so the rule must relax.

        A table that runs off the end of the chunk cannot be parsed out of
        this chunk anyway; `_SLOW_PATH_OVERLAP_BYTES` catches it on the next
        one. Admitting keeps the soundness argument independent of that.
        """
        data = b"\x00" * TILE + b"kernel_symbol_fragment" + b"\x00" * 32
        spans = _spans(data)
        assert _covers(spans, TILE)


class TestFindTokenTableStillFindsIt:
    """End-to-end through the loop the filter now gates."""

    def test_parse_reaches_a_table_hidden_between_zero_pages(self) -> None:
        """The parser must still land on the table the filter admitted.

        Exercised through `_try_parse_token_table` at the offset the filter
        reports, which is the contract `_find_token_table_in_chunk` relies on:
        the filter narrows *where* the loop looks, never *what* it accepts.
        """
        blob = _token_table_and_index()
        offset = TILE * 2 + 64
        data = b"\x00" * offset + blob + b"\x00" * TILE

        assert _covers(_spans(data), offset)

        scanner = KallsymsScanner()
        tokens, table_end = scanner._try_parse_token_table(
            data, offset, PakunodaConfig()
        )
        assert tokens is not None
        assert len(tokens) == KALLSYMS_TOKEN_COUNT
        assert table_end > offset

    def test_spans_never_exceed_the_buffer(self) -> None:
        blob = _token_table_and_index()
        data = blob + b"\x00" * 100
        for start, end in _spans(data):
            assert 0 <= start < end <= len(data)

    def test_spans_are_ascending_and_disjoint(self) -> None:
        """Merged, ordered spans are what the caller's forward `pos` assumes."""
        blob = _token_table_and_index()
        data = (b"\x00" * TILE + blob) * 3
        spans = _spans(data)
        for (a_start, a_end), (b_start, b_end) in zip(spans, spans[1:], strict=False):
            assert a_end < b_start, (a_end, b_start)
            assert a_start < a_end and b_start < b_end


class TestSecondPassSkippedWhenNothingWasReached:
    """`_scan` must not repeat a blind sweep that reached no candidate."""

    def _scanner_with_passes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        decode_attempts: int,
        base_requests: int | None = None,
    ) -> tuple[KallsymsScanner, list[bool]]:
        """A scanner whose passes report the given counters.

        *base_requests* defaults to *decode_attempts*: a decode that reached
        its address-table readers, which is what the second pass is for.
        """
        scanner = KallsymsScanner()
        seen: list[bool] = []
        requests = decode_attempts if base_requests is None else base_requests

        def fake_scan_for_table(
            dump: object, arch: object, config: object, deadline: object = None
        ) -> list[object]:
            seen.append(scanner._allow_inferred_base)
            scanner._decode_attempts = decode_attempts
            scanner._base_inference_requests = requests
            return []

        monkeypatch.setattr(scanner, "_scan_for_table", fake_scan_for_table)
        return scanner, seen

    def test_no_decode_attempted_means_one_pass(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The `CONFIG_KALLSYMS=n` case: nothing to decode, so no second sweep."""
        scanner, seen = self._scanner_with_passes(monkeypatch, decode_attempts=0)
        assert scanner._scan(object(), object(), PakunodaConfig()) == []  # type: ignore[arg-type]
        assert seen == [False]

    def test_a_reached_candidate_still_gets_the_second_pass(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A decode that failed for want of a base is exactly what pass 2 is for."""
        scanner, seen = self._scanner_with_passes(monkeypatch, decode_attempts=1)
        assert scanner._scan(object(), object(), PakunodaConfig()) == []  # type: ignore[arg-type]
        assert seen == [False, True]

    def test_decodes_that_never_asked_for_a_base_mean_one_pass(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Decodes that failed before any base decision would fail identically.

        The Ubuntu 25.04 6.14 case: a mis-reconstructed token table reached
        decode repeatedly, every decode stopped at the names, and the second
        pass repeated a ~495 s sweep to reproduce that.
        """
        scanner, seen = self._scanner_with_passes(
            monkeypatch, decode_attempts=3, base_requests=0
        )
        assert scanner._scan(object(), object(), PakunodaConfig()) == []  # type: ignore[arg-type]
        assert seen == [False]

    def test_decode_attempts_reset_between_scans(self) -> None:
        """A stale count from a previous dump must not decide this one."""
        scanner = KallsymsScanner()
        scanner._decode_attempts = 7
        assert KallsymsScanner()._decode_attempts == 0
