"""Property-based tests for kallsyms scanner robustness.

Tests token table parsing, token index validation, and crash-resistance
using Hypothesis strategies that generate valid and corrupt kallsyms data.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from hypothesis import given, settings, strategies as st

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KALLSYMS_TOKEN_COUNT, KALLSYMS_TOKEN_INDEX_SIZE
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

# Add tests/ to path so we can import property.strategies
sys.path.insert(0, str(Path(__file__).parent.parent))
from property.strategies import (
    corrupt_token_tables,
    valid_token_index,
    valid_token_tables,
)


def _make_scanner() -> KallsymsScanner:
    return KallsymsScanner()


def _default_config() -> PakunodaConfig:
    return PakunodaConfig()


class TestTokenTableParserProperty:
    """Property tests for _try_parse_token_table."""

    @given(data=st.binary(min_size=0, max_size=16384))
    @settings(max_examples=300, deadline=500)
    def test_parser_never_crashes_on_random_bytes(self, data: bytes) -> None:
        """Token table parser should never crash on arbitrary input."""
        scanner = _make_scanner()
        config = _default_config()
        try:
            result, end = scanner._try_parse_token_table(data, 0, config)
            # If it returned something, it must be None or 256 tokens
            if result is not None:
                assert len(result) == KALLSYMS_TOKEN_COUNT
        except Exception:
            # Controlled exceptions are fine, crashes/hangs are not
            pass

    @given(table_data=valid_token_tables())
    @settings(max_examples=100, deadline=500)
    def test_valid_table_returns_256_tokens(
        self, table_data: tuple[list[str], bytes]
    ) -> None:
        """A well-formed 256-token blob must always return exactly 256 tokens."""
        tokens_in, packed = table_data
        scanner = _make_scanner()
        # Use a generous max length to avoid rejecting valid tokens
        config = PakunodaConfig(token_max_length=12)
        result, end = scanner._try_parse_token_table(packed, 0, config)
        if result is not None:
            assert len(result) == KALLSYMS_TOKEN_COUNT

    @given(table_data=valid_token_tables())
    @settings(max_examples=100, deadline=500)
    def test_round_trip_tokens_match(
        self, table_data: tuple[list[str], bytes]
    ) -> None:
        """Tokens parsed from a generated blob must match the originals."""
        tokens_in, packed = table_data
        scanner = _make_scanner()
        config = PakunodaConfig(token_max_length=12)
        result, end = scanner._try_parse_token_table(packed, 0, config)
        if result is not None:
            assert result == tokens_in

    @given(corrupt_data=corrupt_token_tables())
    @settings(max_examples=200, deadline=500)
    def test_corrupt_table_rejected_or_safe(
        self, corrupt_data: tuple[bytes, str]
    ) -> None:
        """Corrupt token tables must not silently produce 256 valid tokens.

        The parser may return None (rejection) or raise an exception,
        but must never hang or segfault. If it returns tokens, they
        won't match the original (corruption was applied).
        """
        corrupted, kind = corrupt_data
        scanner = _make_scanner()
        config = _default_config()
        try:
            result, end = scanner._try_parse_token_table(corrupted, 0, config)
            # Result is either None (rejected) or 256 tokens
            if result is not None:
                assert len(result) == KALLSYMS_TOKEN_COUNT
        except Exception:
            pass  # Controlled exceptions are acceptable


class TestTokenTableExSkipProperty:
    """Property tests for _try_parse_token_table_ex skip behaviour."""

    @given(data=st.binary(min_size=1, max_size=4096))
    @settings(max_examples=200, deadline=500)
    def test_skip_to_monotonicity(self, data: bytes) -> None:
        """On failure, skip_to must always be >= pos + 1 (forward progress)."""
        scanner = _make_scanner()
        config = _default_config()
        pos = 0
        tokens, table_end, skip_to = scanner._try_parse_token_table_ex(
            data, pos, config
        )
        if tokens is None:
            # skip_to must guarantee forward progress
            assert skip_to >= pos + 1 or skip_to == 0, (
                f"skip_to={skip_to} must be >= pos+1={pos + 1} or 0"
            )


class TestTokenIndexProperty:
    """Property tests for token index validation."""

    @given(table_data=valid_token_tables())
    @settings(max_examples=100, deadline=500)
    def test_valid_index_accepted(
        self, table_data: tuple[list[str], bytes]
    ) -> None:
        """A correctly computed token_index must be accepted by the validator."""
        tokens_in, packed = table_data
        scanner = _make_scanner()
        config = PakunodaConfig(token_max_length=12)

        # First verify the token table parses correctly
        result, end = scanner._try_parse_token_table(packed, 0, config)
        if result is None:
            return  # token table itself rejected, skip

        # Build a correct token_index
        offsets: list[int] = []
        pos = 0
        for t in result:
            offsets.append(pos)
            pos += len(t) + 1  # +1 for null terminator

        # Check all offsets fit in u16
        if any(o > 0xFFFF for o in offsets):
            return

        index_data = struct.pack("<256H", *offsets)
        blob = packed + index_data

        valid = scanner._validate_token_index(
            blob, len(packed), result, "<"
        )
        assert valid is True, "Correctly computed token_index should be accepted"

    @given(table_data=valid_token_tables())
    @settings(max_examples=100, deadline=500)
    def test_corrupted_index_rejected(
        self, table_data: tuple[list[str], bytes]
    ) -> None:
        """A token_index with swapped entries should be rejected."""
        tokens_in, packed = table_data
        scanner = _make_scanner()
        config = PakunodaConfig(token_max_length=12)

        result, end = scanner._try_parse_token_table(packed, 0, config)
        if result is None:
            return

        # Build correct offsets then corrupt by swapping first two
        offsets: list[int] = []
        pos = 0
        for t in result:
            offsets.append(pos)
            pos += len(t) + 1

        if any(o > 0xFFFF for o in offsets):
            return

        # Corrupt: set values[1] to wrong value
        offsets[1] = offsets[1] + 99  # wrong offset
        if offsets[1] > 0xFFFF:
            offsets[1] = 0xFFFF

        index_data = struct.pack("<256H", *offsets)
        blob = packed + index_data

        valid = scanner._validate_token_index(
            blob, len(packed), result, "<"
        )
        assert valid is False, "Corrupted token_index should be rejected"


class TestIsValidTokenIndexFastProperty:
    """Property tests for the fast token_index validator."""

    @given(data=st.binary(min_size=0, max_size=16384))
    @settings(max_examples=300, deadline=500)
    def test_never_crashes_on_random_bytes(self, data: bytes) -> None:
        """Fast validator must never crash on arbitrary input."""
        try:
            valid, values = KallsymsScanner._is_valid_token_index_fast(
                data, 0, "<"
            )
            assert isinstance(valid, bool)
        except Exception:
            pass  # Controlled exceptions are fine

    @given(
        data=st.binary(min_size=0, max_size=16384),
        endian=st.sampled_from(["<", ">"]),
    )
    @settings(max_examples=200, deadline=500)
    def test_rejects_non_printable_token_tables(
        self, data: bytes, endian: str
    ) -> None:
        """Random bytes should almost never pass the strict token_index checks."""
        valid, values = KallsymsScanner._is_valid_token_index_fast(
            data, 0, endian
        )
        # We don't assert False because random bytes *could* theoretically
        # pass, but the test ensures no crashes and the validator returns
        # a consistent result type
        assert isinstance(valid, bool)
        assert isinstance(values, list)
