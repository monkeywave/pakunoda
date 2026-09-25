"""Phase 1 prefers the running kernel's kallsyms table when RAM holds two kernels.

Synthetic two-kernel scenario modelled on ``arch_6.19.10-arch1-1.lime``: a
non-running, un-relocated image of another build sits at a *lower* physical
address than the running kernel, so ascending hint order reaches its table
first. `_search_region` is stubbed so each hint window "finds" whichever table
lies inside it; the tests pin the order Phase 1 visits hints in, which table it
returns, and that nothing changes without a running-kernel note.
"""

from __future__ import annotations

import logging
from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, Any

from pakunoda.arch.base import ScanRegion
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote
from pakunoda.scanners import kallsyms_scanner
from pakunoda.scanners.kallsyms_scanner import (
    CONTRADICTS_RUNNING_KERNEL_KEY,
    KallsymsScanner,
    hint_visit_order,
)

if TYPE_CHECKING:
    import pytest

CONFIG = PakunodaConfig()
ARCH = X86_64Arch()
SLIDE = 0x18E00000

#: Physical layout: the stale image low, the running kernel high.
STALE_BANNER = 0x1_5686_F120
STALE_TABLE = 0x1_56BA_7CB0
LIVE_BANNER = 0x1_728B_0E20
LIVE_TABLE = 0x1_72BE_93A8

#: Runtime-frame symbols of the running kernel, and a different build's
#: link-frame symbols (init_uts_ns moved by 0x40 between the builds).
LIVE_SYMBOLS = {"_stext": 0xFFFFFFFF81000000 + SLIDE,
                "init_uts_ns": 0xFFFFFFFF83A71DC0 + SLIDE}
STALE_SYMBOLS = {"_stext": 0xFFFFFFFF81000000, "init_uts_ns": 0xFFFFFFFF83A71E00}


def _note(kernel_offset: int | None = SLIDE) -> RunningKernelNote:
    return RunningKernelNote(
        osrelease="6.19.10-arch1-1",
        kernel_offset=kernel_offset,
        symbols=MappingProxyType(dict(LIVE_SYMBOLS)),
        note_phys=0x1_0088_8018,
    )


def _table(offset: int, symbols: dict[str, int], confidence: float = 0.9) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="kallsyms",
        confidence=confidence,
        evidence=(),
        artifact_type="kallsyms",
        metadata={"symbols": symbols, "num_symbols": 150_000},
    )


def _verdicted(scanner: KallsymsScanner, table: ScanResult) -> ScanResult:
    """*table* as `_scan_for_table` hands it on: with the scanner's verdict."""
    scanner._record_running_kernel_verdict(table)
    return table


def _dump() -> Any:
    ranges = [(0x1_0000_0000, 0x1_8000_0000)]
    return SimpleNamespace(
        format=SimpleNamespace(physical_ranges=lambda: ranges, readable_ranges=lambda: ranges)
    )


def _run(scanner: KallsymsScanner, tables: list[ScanResult]) -> tuple[list[ScanResult], list[int]]:
    """Run Phase 1 with every table findable from any window containing it."""
    visited: list[int] = []

    def search(_dump: Any, start: int, end: int, *_a: Any, **_k: Any) -> ScanResult | None:
        visited.append(start)
        return next((t for t in tables if start <= t.offset < end), None)

    scanner._search_region = search  # type: ignore[method-assign,assignment]
    return scanner._scan_for_table(_dump(), ARCH, CONFIG), visited


class TestHintVisitOrder:
    def test_without_anchor_is_ascending_address(self) -> None:
        assert hint_visit_order([30, 10, 20, 10], None) == [10, 20, 30]

    def test_with_anchor_nearest_first(self) -> None:
        assert hint_visit_order([10, 100, 55], 90) == [100, 55, 10]

    def test_equal_distance_keeps_ascending_address(self) -> None:
        assert hint_visit_order([80, 120], 100) == [80, 120]


class TestPhaseOneRunningKernel:
    def test_without_note_first_table_in_address_order_wins(self) -> None:
        """Unchanged behaviour: the lower (stale) table ends the search."""
        scanner = KallsymsScanner(banner_phys_hints=[STALE_BANNER, LIVE_BANNER])
        results, _ = _run(
            scanner, [_table(STALE_TABLE, STALE_SYMBOLS), _table(LIVE_TABLE, LIVE_SYMBOLS)]
        )
        assert [r.offset for r in results] == [STALE_TABLE]

    def test_contradicted_table_does_not_end_the_search(self) -> None:
        """Address order alone, but the note demotes the stale table."""
        scanner = KallsymsScanner(
            banner_phys_hints=[STALE_BANNER, LIVE_BANNER], running_kernel=_note()
        )
        results, _ = _run(
            scanner, [_table(STALE_TABLE, STALE_SYMBOLS), _table(LIVE_TABLE, LIVE_SYMBOLS)]
        )
        assert results[0].offset == LIVE_TABLE
        assert results[1].offset == STALE_TABLE

    def test_running_anchor_is_visited_first(self) -> None:
        scanner = KallsymsScanner(
            banner_phys_hints=[STALE_BANNER, LIVE_BANNER],
            running_kernel=_note(),
            running_anchor_phys=LIVE_BANNER,
        )
        results, visited = _run(
            scanner, [_table(STALE_TABLE, STALE_SYMBOLS), _table(LIVE_TABLE, LIVE_SYMBOLS)]
        )
        assert [r.offset for r in results] == [LIVE_TABLE]
        assert visited == [LIVE_BANNER - 4 * 1024 * 1024]

    def test_link_frame_table_of_running_build_is_accepted(self) -> None:
        """A self-relative (Linux 7.0) decode sits one KERNELOFFSET below the note."""
        link = {name: address - SLIDE for name, address in LIVE_SYMBOLS.items()}
        scanner = KallsymsScanner(banner_phys_hints=[LIVE_BANNER], running_kernel=_note())
        results, _ = _run(scanner, [_table(LIVE_TABLE, link)])
        assert [r.offset for r in results] == [LIVE_TABLE]

    def test_sole_contradicted_table_is_still_returned(self) -> None:
        """Demotion never discards: a lone table is better than none."""
        scanner = KallsymsScanner(banner_phys_hints=[STALE_BANNER], running_kernel=_note())
        results, _ = _run(scanner, [_table(STALE_TABLE, STALE_SYMBOLS)])
        assert [r.offset for r in results] == [STALE_TABLE]

    def test_uncontradicted_outranks_higher_confidence_contradicted(self) -> None:
        scanner = KallsymsScanner(running_kernel=_note())
        ranked = scanner._ranked([
            _verdicted(scanner, _table(STALE_TABLE, STALE_SYMBOLS, confidence=0.95)),
            _verdicted(scanner, _table(LIVE_TABLE, LIVE_SYMBOLS, confidence=0.7)),
        ])
        assert [r.offset for r in ranked] == [LIVE_TABLE, STALE_TABLE]

    def test_is_decisive_requires_no_contradiction(self) -> None:
        scanner = KallsymsScanner(running_kernel=_note())
        assert scanner._is_decisive(_verdicted(scanner, _table(LIVE_TABLE, LIVE_SYMBOLS)))
        assert not scanner._is_decisive(
            _verdicted(scanner, _table(STALE_TABLE, STALE_SYMBOLS))
        )

    def test_contradiction_needs_a_note(self) -> None:
        stale = _verdicted(KallsymsScanner(), _table(STALE_TABLE, STALE_SYMBOLS))
        assert not KallsymsScanner._contradicts_running_kernel(stale)
        assert CONTRADICTS_RUNNING_KERNEL_KEY not in stale.metadata

    def test_uncontradicted_kernel_table_needs_kernel_size(self) -> None:
        small = _table(LIVE_TABLE, LIVE_SYMBOLS)
        small.metadata["num_symbols"] = 50
        scanner = KallsymsScanner(running_kernel=_note())
        assert not scanner._is_uncontradicted_kernel_table(_verdicted(scanner, small))

    def test_verdict_is_recorded_and_said_once(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        scanner = KallsymsScanner(running_kernel=_note())
        stale = _table(STALE_TABLE, STALE_SYMBOLS)
        with caplog.at_level(logging.INFO, logger="pakunoda.scanners.kallsyms_scanner"):
            _verdicted(scanner, _verdicted(scanner, stale))
        assert stale.metadata[CONTRADICTS_RUNNING_KERNEL_KEY] is True
        assert sum("contradicts the running" in m for m in caplog.messages) == 1
        live = _verdicted(scanner, _table(LIVE_TABLE, LIVE_SYMBOLS))
        assert live.metadata[CONTRADICTS_RUNNING_KERNEL_KEY] is False


def test_first_per_offset_keeps_first_hit_in_order() -> None:
    from pakunoda.scanners.kallsyms_scanner import _first_per_offset

    a, b, a2 = _table(1, {}), _table(2, {}), _table(1, {}, confidence=0.1)
    assert _first_per_offset([a, b, a2]) == [a, b]


#: A running table no hint radius reaches: only Phase 2's sweep finds it.
FAR_TABLE = 0x1_7F00_0000
FAR_REGION = ScanRegion(start=0x1_7E00_0000, end=0x1_8000_0000, alignment=4)


def _run_with_fallback(
    scanner: KallsymsScanner, tables: list[ScanResult], monkeypatch: pytest.MonkeyPatch
) -> list[ScanResult]:
    """`_run`, with Phase 2's sweep reduced to one region beyond every hint."""
    monkeypatch.setattr(
        kallsyms_scanner, "ordered_scan_regions", lambda *_a, **_k: [FAR_REGION]
    )
    return _run(scanner, tables)[0]


class TestPhaseTwoRunningKernel:
    def test_contradicted_table_does_not_suppress_the_sweep(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scanner = KallsymsScanner(banner_phys_hints=[STALE_BANNER], running_kernel=_note())
        results = _run_with_fallback(
            scanner,
            [_table(STALE_TABLE, STALE_SYMBOLS), _table(FAR_TABLE, LIVE_SYMBOLS)],
            monkeypatch,
        )
        assert [r.offset for r in results] == [FAR_TABLE, STALE_TABLE]

    def test_without_note_a_kernel_sized_hit_still_skips_the_sweep(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scanner = KallsymsScanner(banner_phys_hints=[STALE_BANNER])
        stale = _table(STALE_TABLE, STALE_SYMBOLS, confidence=0.5)
        results = _run_with_fallback(
            scanner, [stale, _table(FAR_TABLE, LIVE_SYMBOLS)], monkeypatch
        )
        assert [r.offset for r in results] == [STALE_TABLE]


def _two_pass_scanner(
    first: list[ScanResult], second: list[ScanResult], note: RunningKernelNote | None
) -> tuple[KallsymsScanner, list[bool]]:
    """A scanner whose passes return *first* then *second*, having asked for a base."""
    scanner = KallsymsScanner(running_kernel=note)
    passes: list[bool] = []

    def scan_for_table(*_a: Any, **_k: Any) -> list[ScanResult]:
        passes.append(scanner._allow_inferred_base)
        scanner._decode_attempts = scanner._base_inference_requests = 1
        found = second if scanner._allow_inferred_base else first
        for table in found:
            scanner._record_running_kernel_verdict(table)
        return list(found)

    scanner._scan_for_table = scan_for_table  # type: ignore[method-assign]
    return scanner, passes


class TestInferredBasePassRunningKernel:
    def test_contradicted_first_pass_runs_the_second(self) -> None:
        scanner, passes = _two_pass_scanner(
            [_table(STALE_TABLE, STALE_SYMBOLS)], [_table(LIVE_TABLE, LIVE_SYMBOLS)], _note()
        )
        results = scanner._scan(_dump(), ARCH, CONFIG)
        assert passes == [False, True]
        assert [r.offset for r in results] == [LIVE_TABLE, STALE_TABLE]

    def test_contradicted_first_pass_table_survives_an_empty_second(self) -> None:
        scanner, _ = _two_pass_scanner([_table(STALE_TABLE, STALE_SYMBOLS)], [], _note())
        results = scanner._scan(_dump(), ARCH, CONFIG)
        assert [r.offset for r in results] == [STALE_TABLE]

    def test_without_note_a_kernel_sized_first_pass_ends_the_scan(self) -> None:
        scanner, passes = _two_pass_scanner(
            [_table(STALE_TABLE, STALE_SYMBOLS)], [_table(LIVE_TABLE, LIVE_SYMBOLS)], None
        )
        results = scanner._scan(_dump(), ARCH, CONFIG)
        assert passes == [False]
        assert [r.offset for r in results] == [STALE_TABLE]

    def test_first_pass_without_base_request_skips_the_second(self) -> None:
        scanner, passes = _two_pass_scanner(
            [_table(STALE_TABLE, STALE_SYMBOLS)], [_table(LIVE_TABLE, LIVE_SYMBOLS)], _note()
        )
        inner = scanner._scan_for_table

        def no_base_request(*a: Any, **k: Any) -> list[ScanResult]:
            found = inner(*a, **k)
            scanner._base_inference_requests = 0
            return found

        scanner._scan_for_table = no_base_request  # type: ignore[method-assign]
        results = scanner._scan(_dump(), ARCH, CONFIG)
        assert passes == [False]
        assert [r.offset for r in results] == [STALE_TABLE]
