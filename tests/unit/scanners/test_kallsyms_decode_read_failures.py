"""Read failures inside `KallsymsScanner._try_decode_symbols`.

Two reads in the decoder used to fail in silence. The direct num_syms fast path
swallowed an exception with a bare `continue`, and the backward sweep's 8 MB
read returned None *before* the negative memo write, so an identical token
table was re-decoded -- and re-failed -- for every hint that reached it. Both
now log at DEBUG, and the backward failure is memoised like any other refusal.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, cast

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner, MarkersReading

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump

TOKEN_TABLE_PHYS = 0x0200_0000
NUM_SYMS_PHYS = TOKEN_TABLE_PHYS - 0x1000
TOKENS = ["z"] * 256
LOGGER_NAME = "pakunoda.scanners.kallsyms_scanner"


class FailingDump:
    """A dump every read of which is out of bounds, counting the attempts."""

    def __init__(self) -> None:
        self.reads: list[tuple[int, int]] = []

    def read(self, phys: int, size: int) -> bytes:
        self.reads.append((phys, size))
        raise OutOfBoundsError(f"read {size:#x} at {phys:#x} out of bounds")


def _scanner(markers_count: int) -> KallsymsScanner:
    """A scanner whose markers helpers are stubbed so only the reads run."""
    scanner = KallsymsScanner()
    scanner._count_markers = (  # type: ignore[method-assign]
        lambda *args, **kwargs: MarkersReading(markers_count, 0, 4)
    )
    scanner._first_block_bytes = (  # type: ignore[method-assign]
        lambda *args, **kwargs: None
    )
    scanner._compute_num_syms_candidates = (  # type: ignore[method-assign]
        lambda *args, **kwargs: [(1024, NUM_SYMS_PHYS)]
    )
    return scanner


def _decode(scanner: KallsymsScanner, dump: FailingDump) -> object:
    return scanner._try_decode_symbols(
        cast("MemoryDump", dump),
        TOKEN_TABLE_PHYS,
        TOKENS,
        X86_64Arch(),
        PakunodaConfig(),
    )


class TestDirectCandidateReadFailure:
    def test_failure_is_logged_with_phys_size_and_reason(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        dump = FailingDump()
        with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
            assert _decode(_scanner(markers_count=4), dump) is None
        messages = [r.getMessage() for r in caplog.records]
        assert any(
            f"{NUM_SYMS_PHYS:#x}" in m and "0x1000" in m and "out of bounds" in m for m in messages
        ), messages
        # The fast-path failure is still a skip: the backward read follows.
        assert (NUM_SYMS_PHYS, 0x1000) in dump.reads


class TestBackwardReadFailure:
    def test_failure_is_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        dump = FailingDump()
        with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
            assert _decode(_scanner(markers_count=0), dump) is None
        assert any(
            "Backward num_syms sweep" in r.getMessage() and "out of bounds" in r.getMessage()
            for r in caplog.records
        )

    def test_failure_is_memoised_so_the_table_is_not_read_again(self) -> None:
        dump = FailingDump()
        scanner = _scanner(markers_count=0)
        assert _decode(scanner, dump) is None
        reads_after_first = len(dump.reads)
        assert reads_after_first == 1

        assert _decode(scanner, dump) is None
        assert len(dump.reads) == reads_after_first
        assert scanner._decoded_symbols_cache == {(TOKEN_TABLE_PHYS, True, "full"): (None, False)}

    def test_deadline_expiry_is_not_memoised(self) -> None:
        class ExpiredError(Exception):
            pass

        class ExpiredDeadline:
            def check(self, where: str) -> None:
                raise ExpiredError(where)

        scanner = _scanner(markers_count=4)
        with pytest.raises(ExpiredError):
            scanner._try_decode_symbols(
                cast("MemoryDump", FailingDump()),
                TOKEN_TABLE_PHYS,
                TOKENS,
                X86_64Arch(),
                PakunodaConfig(),
                deadline=ExpiredDeadline(),
            )
        assert scanner._decoded_symbols_cache == {}
