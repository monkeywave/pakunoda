"""Kallsyms token tables with long tokens, and the checks that must agree on them.

Ubuntu 25.04's 6.14.0-37 (``CONFIG_RUST``) carries tokens of 39 and 47 bytes,
compressed out of Rust v0-mangled names. Its ``token_index`` passed the index
predicate (steps up to 48) while the backward reconstruction searched only 31
bytes for a NUL, so the true table start was refused and a start 29 bytes early
won on content length -- a silent wrong decode, then two ~495 s sweeps. These
tests pin the shared bound, the exact start on such a table, the refusal of a
start whose tokens disagree with the index, the slow-path parse, and the
second-pass bookkeeping.
"""

from __future__ import annotations

import random
import struct
from typing import TYPE_CHECKING

from pakunoda.arch import orientation
from pakunoda.arch.orientation import is_valid_token_index
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    KALLSYMS_MAX_TOKEN_LEN,
    KALLSYMS_SLOW_PATH_TOKEN_LEN,
    KALLSYMS_TOKEN_COUNT,
    KALLSYMS_TOKEN_STEP_MAX,
)
from pakunoda.scanners import kallsyms_scanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

if TYPE_CHECKING:
    import pytest

#: The two long tokens measured on the 6.14 image (47 and 39 bytes).
_TOKEN_47 = "NtNtCsc8B7e0ymEPj_4core7default7Default7default"
_TOKEN_39 = "NtNtCsc8B7e0ymEPj_4core3fmt9Formatter3"
_TOKEN_39 += "x" * (39 - len(_TOKEN_39))

#: Bytes that sit before the table in a real image (the tail of
#: ``kallsyms_markers``/names): printable, NUL-separated, so a wrong alignment
#: reads plausible fragments rather than failing on the first byte.
_PREFIX = b"".join(b"sym_%03d\x00" % i for i in range(40))

#: Gap between the table's end and the index, as alignment padding.
_GAP = 3


def _long_token_table() -> tuple[list[str], bytes, list[int]]:
    """256 tokens written back to back, as `scripts/kallsyms.c` does."""
    # Lengths vary aperiodically (1..12): a periodic table would let a read
    # shifted by one period agree with the index, which no real table allows.
    rng = random.Random(2504)
    tokens = [
        "_" + "".join(rng.choice("abcdefghijk") for _ in range(rng.randrange(12)))
        for _ in range(256)
    ]
    tokens[100] = _TOKEN_47
    tokens[200] = _TOKEN_39
    assert max(len(t) for t in tokens) == 47 == KALLSYMS_MAX_TOKEN_LEN
    values: list[int] = []
    offset = 0
    for token in tokens:
        values.append(offset)
        offset += len(token) + 1
    packed = b"".join(t.encode() + b"\x00" for t in tokens)
    return tokens, packed, values


def _image() -> tuple[bytes, int, int, list[str], list[int]]:
    """``prefix + table + gap + index``; returns (data, start, index_off, ...)."""
    tokens, packed, values = _long_token_table()
    start = len(_PREFIX)
    index_offset = start + len(packed) + _GAP
    data = (
        _PREFIX + packed + b"\x00" * _GAP
        + struct.pack(f"<{KALLSYMS_TOKEN_COUNT}H", *values)
    )
    return data, start, index_offset, tokens, values


class TestOneTokenBound:
    """Every token-length check derives from `KALLSYMS_MAX_TOKEN_LEN`."""

    def test_index_step_is_token_plus_nul(self) -> None:
        assert KALLSYMS_TOKEN_STEP_MAX == KALLSYMS_MAX_TOKEN_LEN + 1
        assert orientation._TOKEN_STEP_MAX == KALLSYMS_TOKEN_STEP_MAX

    def test_reconstruction_window_is_the_shared_bound(self) -> None:
        assert kallsyms_scanner._MAX_TOKEN_BYTE_LEN == KALLSYMS_MAX_TOKEN_LEN

    def test_slow_path_default_is_the_named_cost_bound(self) -> None:
        """Narrower on purpose (cost, see the constant); never wider."""
        default = PakunodaConfig().token_max_length
        assert default == KALLSYMS_SLOW_PATH_TOKEN_LEN
        assert default <= KALLSYMS_MAX_TOKEN_LEN

    def test_a_table_with_a_47_byte_token_passes_the_index_predicate(self) -> None:
        data, _, index_offset, _, _ = _image()
        valid, _ = is_valid_token_index(data, index_offset, "<")
        assert valid is True


class TestBackwardReconstructionLongTokens:
    def test_finds_the_exact_start(self) -> None:
        data, start, index_offset, tokens, values = _image()
        got, table_start = KallsymsScanner._reconstruct_token_table_backward(
            data, index_offset, values, PakunodaConfig()
        )
        assert table_start == start
        assert got == tokens
        assert got[100] == _TOKEN_47 and got[200] == _TOKEN_39

    def test_a_window_narrower_than_the_index_refuses_rather_than_misplaces(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pre-fix window: the true start is unreadable, and every start
        that *is* readable reads fragments the index steps contradict."""
        monkeypatch.setattr(kallsyms_scanner, "_MAX_TOKEN_BYTE_LEN", 31)
        data, _, index_offset, _, values = _image()
        got, table_start = KallsymsScanner._reconstruct_token_table_backward(
            data, index_offset, values, PakunodaConfig()
        )
        assert (got, table_start) == (None, 0)


class TestTokenStepsAgree:
    def test_a_real_table_agrees_on_every_step(self) -> None:
        tokens, _, values = _long_token_table()
        assert KallsymsScanner._token_steps_agree(tokens, values) == 255

    def test_a_misaligned_read_is_refused(self) -> None:
        """Reading 29 bytes early -- the offset measured on the 6.14 image."""
        data, start, index_offset, _, values = _image()
        shifted = KallsymsScanner._read_tokens_at(
            data, start - 29, index_offset, values
        )
        assert shifted is not None  # readable, which is what made it dangerous
        assert KallsymsScanner._token_steps_agree(shifted, values) is None

    def test_a_damaged_token_is_tolerated(self) -> None:
        tokens, _, values = _long_token_table()
        tokens = list(tokens)
        tokens[5] = tokens[5] + "zz"  # one damaged token: one step unexplained
        assert KallsymsScanner._token_steps_agree(tokens, values) == 254


class TestReadTokensAt:
    def test_reads_the_tokens_the_index_points_at(self) -> None:
        data, start, index_offset, tokens, values = _image()
        assert KallsymsScanner._read_tokens_at(
            data, start, index_offset, values
        ) == tokens

    def test_a_token_running_past_the_table_end_is_none(self) -> None:
        data, start, _, _, values = _image()
        assert KallsymsScanner._read_tokens_at(
            data, start, start + values[255], values
        ) is None

    def test_a_non_printable_token_is_none(self) -> None:
        data, start, index_offset, _, values = _image()
        corrupt = bytearray(data)
        corrupt[start + values[7]] = 0x01
        assert KallsymsScanner._read_tokens_at(
            bytes(corrupt), start, index_offset, values
        ) is None


class TestSlowPathLongTokens:
    def test_parses_a_table_with_a_47_byte_token_at_the_full_bound(self) -> None:
        tokens, packed, _ = _long_token_table()
        config = PakunodaConfig(token_max_length=KALLSYMS_MAX_TOKEN_LEN)
        got, table_end = KallsymsScanner()._try_parse_token_table(
            packed + b"\x00" * 16, 0, config
        )
        assert got == tokens
        assert table_end == len(packed)

    def test_the_default_slow_path_bound_does_not(self) -> None:
        """Documents the cost trade-off: such tables are the fast path's."""
        _, packed, _ = _long_token_table()
        got, _ = KallsymsScanner()._try_parse_token_table(
            packed + b"\x00" * 16, 0, PakunodaConfig()
        )
        assert got is None


class TestBaseInferenceBookkeeping:
    """What `_scan` reads to decide whether its second pass can change anything."""

    def test_may_infer_base_records_and_returns_the_flag(self) -> None:
        scanner = KallsymsScanner()
        scanner._allow_inferred_base = False
        assert scanner._may_infer_base() is False
        scanner._allow_inferred_base = True
        assert scanner._may_infer_base() is True
        assert scanner._base_inference_requests == 2

    def _decode(self, scanner: KallsymsScanner) -> None:
        scanner._try_decode_symbols(
            None, 0x1000, [], None, PakunodaConfig()  # type: ignore[arg-type]
        )

    def test_a_decode_that_never_asks_counts_as_an_attempt_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scanner = KallsymsScanner()
        monkeypatch.setattr(
            scanner, "_decode_symbols_memoised", lambda *a: None
        )
        self._decode(scanner)
        assert scanner._decode_attempts == 1
        assert scanner._base_inference_requests == 0

    def test_a_memo_hit_replays_the_request(self) -> None:
        """The memoised answer went through a base decision; a hit must say so."""
        scanner = KallsymsScanner()
        scanner._decoded_symbols_cache[(0x1000, True, "full")] = (None, True)
        self._decode(scanner)
        assert scanner._base_inference_requests == 1

    def test_a_memo_hit_that_never_asked_replays_nothing(self) -> None:
        scanner = KallsymsScanner()
        scanner._decoded_symbols_cache[(0x1000, True, "full")] = (None, False)
        self._decode(scanner)
        assert (scanner._decode_attempts, scanner._base_inference_requests) == (1, 0)

    def test_memoise_flags_whether_the_decode_asked(self) -> None:
        scanner = KallsymsScanner()
        assert scanner._memoise((1, True, "full"), None, 0) is None
        scanner._may_infer_base()
        scanner._memoise((2, True, "full"), None, 0)
        assert scanner._decoded_symbols_cache == {
            (1, True, "full"): (None, False), (2, True, "full"): (None, True),
        }
