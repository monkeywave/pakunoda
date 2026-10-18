"""Property-based tests for parser robustness."""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.base import Endianness
from pakunoda.parsers.btf.parser import BTFParser

# Add tests/ to path so we can import property.strategies
sys.path.insert(0, str(Path(__file__).parent.parent))
from property.strategies import btf_blobs_with_known_types, valid_btf_headers


class TestBTFParserProperty:
    @given(data=st.binary(min_size=0, max_size=8192))
    @settings(max_examples=200)
    def test_parser_never_crashes_on_random_bytes(self, data: bytes) -> None:
        """BTF parser should never crash on arbitrary input."""
        parser = BTFParser(Endianness.LITTLE)
        # Exceptions are OK (CorruptedDataError, TruncatedDataError, etc.)
        # but it should NEVER hang or segfault
        with contextlib.suppress(Exception):
            parser.parse(data)

    @given(blob=btf_blobs_with_known_types())
    @settings(max_examples=100)
    def test_parser_handles_generated_btf(self, blob: bytes) -> None:
        """Parser should handle valid generated BTF blobs."""
        parser = BTFParser(Endianness.LITTLE)
        table = parser.parse(blob)
        assert len(table) >= 2  # void + at least 1 type

    @given(header=valid_btf_headers())
    @settings(max_examples=100)
    def test_valid_headers_parse_without_crash(self, header: bytes) -> None:
        """Valid headers with truncated sections should not crash."""
        parser = BTFParser(Endianness.LITTLE)
        with contextlib.suppress(Exception):  # TruncatedDataError expected
            parser.parse(header)
