"""Step 2.1: the running kernel's vmcoreinfo note picks between kernel images in RAM.

Modelled on ``arch_6.19.10-arch1-1.lime``: the banner scan finds a running
6.19.10 banner and, lower in RAM, the banner of a non-running 6.19.11 image.
Discovery's rank-then-address tie-break picks 6.19.11; the running kernel's
note says 6.19.10, and must win.
"""

from __future__ import annotations

from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, Any

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.discovery import (
    _adopt_running_kernel_banner,
    _best_banner_for_release,
    _warn_if_not_running_kernel_table,
)
from pakunoda.profile_selector import banner_scans, running_kernel_hints
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import banner_rank_key
from tests.conftest import banner_result

if TYPE_CHECKING:
    import pytest

RUNNING = "6.19.10-arch1-1"
STALE = "6.19.11-arch1-1"
SLIDE = 0x18E00000
STEXT = 0xFFFFFFFF81000000 + SLIDE
STALE_BANNER_PHYS = 0x1_5686_F120
LIVE_BANNER_PHYS = 0x1_728B_0E20


def _vmcoreinfo(osrelease: str = RUNNING, offset: int = 0x1_0088_8018) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={
            "osrelease": osrelease,
            "kernel_offset": SLIDE,
            "symbols": {"_stext": STEXT},
        },
    )


def _result_after_discovery() -> PipelineResult:
    """What `_discovery_wave` leaves behind: the lower, stale banner chosen."""
    stale = banner_result(offset=STALE_BANNER_PHYS, version=STALE)
    live = banner_result(offset=LIVE_BANNER_PHYS, version=RUNNING)
    result = PipelineResult(scan_results=[stale, live])
    result.banner_bytes = stale.data
    result.banner_phys = stale.offset
    result.kernel_version = STALE
    return result


def _settle(
    monkeypatch: pytest.MonkeyPatch, result: PipelineResult, notes: list[ScanResult]
) -> list[int]:
    """Run step 2.1 with the vmcoreinfo sweep stubbed; return the sweep count."""
    sweeps: list[int] = []

    def fake_scan(*_args: Any, **_kwargs: Any) -> list[ScanResult]:
        sweeps.append(1)
        return notes

    monkeypatch.setattr(
        "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.can_run",
        lambda *_a, **_k: True,
    )
    monkeypatch.setattr("pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan", fake_scan)
    clock = SimpleNamespace(begin=lambda _stage: None, check=lambda _a: None)
    vmcoreinfo_stage._settle_running_kernel(
        result,
        SimpleNamespace(),
        X86_64,
        PakunodaConfig(),
        clock,  # type: ignore[arg-type]
    )
    return sweeps


class TestSettleRunningKernel:
    def test_note_reselects_the_running_kernels_banner(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = _result_after_discovery()
        _settle(monkeypatch, result, [_vmcoreinfo()])
        assert result.kernel_version == RUNNING
        assert result.banner_phys == LIVE_BANNER_PHYS
        assert result.banner_bytes is not None and RUNNING.encode() in result.banner_bytes
        assert result.running_kernel is not None
        assert result.running_kernel.osrelease == RUNNING
        assert any("Running kernel is" in w for w in result.warnings)

    def test_note_agreeing_with_discovery_changes_nothing_but_records(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = _result_after_discovery()
        _settle(monkeypatch, result, [_vmcoreinfo(osrelease=STALE)])
        assert result.banner_phys == STALE_BANNER_PHYS
        assert result.running_kernel is not None
        assert not result.warnings

    def test_note_naming_no_banner_release_keeps_todays_choice(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = _result_after_discovery()
        _settle(monkeypatch, result, [_vmcoreinfo(osrelease="%s")])
        assert result.kernel_version == STALE
        assert result.running_kernel is None

    def test_single_release_dump_never_sweeps(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result = PipelineResult(scan_results=[banner_result(version=RUNNING)])
        assert _settle(monkeypatch, result, [_vmcoreinfo()]) == []
        assert result.running_kernel is None

    def test_sweep_is_memoised_for_the_later_merge(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result = _result_after_discovery()
        sweeps = _settle(monkeypatch, result, [_vmcoreinfo()])
        again = vmcoreinfo_stage._scan_vmcoreinfo(
            result,
            SimpleNamespace(),
            X86_64,
            PakunodaConfig(),  # type: ignore[arg-type]
        )
        assert len(sweeps) == 1
        assert again is result.vmcoreinfo_candidates


def test_best_banner_for_release_ranks_within_the_release() -> None:
    weak = banner_result(offset=1, version=RUNNING, confidence=0.5)
    strong = banner_result(offset=2, version=RUNNING, confidence=0.9)
    other = banner_result(offset=3, version=STALE, confidence=1.0)
    assert _best_banner_for_release([weak, strong, other], RUNNING) is strong
    assert _best_banner_for_release([other], RUNNING) is None


def _running_note() -> RunningKernelNote:
    return RunningKernelNote(
        osrelease=RUNNING,
        kernel_offset=SLIDE,
        symbols=MappingProxyType({"_stext": STEXT}),
        note_phys=0x100,
    )


def _kallsyms(stext: int, note: RunningKernelNote | None = None) -> ScanResult:
    """A table as the scan returns it: carrying the verdict *note* gives it."""
    table = ScanResult(
        offset=0x2000,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=(),
        artifact_type="kallsyms",
        metadata={"symbols": {"_stext": stext}},
    )
    KallsymsScanner(running_kernel=note)._record_running_kernel_verdict(table)
    return table


class TestWarnIfNotRunningKernelTable:
    def test_contradicting_table_warns(self) -> None:
        note = _running_note()
        result = PipelineResult(running_kernel=note)
        _warn_if_not_running_kernel_table(result, _kallsyms(STEXT + 0x40, note))
        assert len(result.warnings) == 1
        assert "contradicts the running" in result.warnings[0]

    def test_agreeing_table_is_silent(self) -> None:
        note = _running_note()
        result = PipelineResult(running_kernel=note)
        _warn_if_not_running_kernel_table(result, _kallsyms(STEXT, note))
        assert not result.warnings

    def test_no_note_is_silent(self) -> None:
        result = PipelineResult()
        _warn_if_not_running_kernel_table(result, _kallsyms(0))
        assert not result.warnings

    def test_unverdicted_table_is_silent(self) -> None:
        """Only the scan's recorded verdict warns; the note is not re-applied."""
        result = PipelineResult(running_kernel=_running_note())
        _warn_if_not_running_kernel_table(result, _kallsyms(STEXT + 0x40))
        assert not result.warnings


class TestRunningKernelHints:
    def test_empty_without_note(self) -> None:
        assert running_kernel_hints(PipelineResult(banner_phys=5)) == {
            "running_kernel": None,
            "running_anchor_phys": None,
        }

    def test_note_and_banner_anchor(self) -> None:
        note = _running_note()
        hints = running_kernel_hints(PipelineResult(running_kernel=note, banner_phys=5))
        assert hints == {"running_kernel": note, "running_anchor_phys": 5}

    def test_stand_in_result_without_fields(self) -> None:
        assert running_kernel_hints(SimpleNamespace())["running_kernel"] is None


def test_adopt_running_kernel_banner_moves_every_banner_field() -> None:
    result = _result_after_discovery()
    live = result.scan_results[1]
    _adopt_running_kernel_banner(result, _running_note(), live)
    assert (result.banner_phys, result.banner_bytes, result.kernel_version) == (
        LIVE_BANNER_PHYS,
        live.data,
        RUNNING,
    )
    assert STALE in result.warnings[0]


def test_banner_scans_keeps_only_banner_hits_in_scan_order() -> None:
    first, second = banner_result(offset=0x2000), banner_result(offset=0x1000)
    other = ScanResult(
        offset=0x3000,
        scanner_name="vmcoreinfo",
        confidence=0.9,
        evidence=(),
        artifact_type="vmcoreinfo",
    )
    result = PipelineResult(scan_results=[first, other, second])
    assert banner_scans(result) == [first, second]


def test_banner_rank_key_breaks_confidence_ties_on_evidence() -> None:
    full = banner_result()
    bare = ScanResult(
        offset=full.offset,
        scanner_name=full.scanner_name,
        confidence=full.confidence,
        evidence=(),
        artifact_type=full.artifact_type,
    )
    assert banner_rank_key(full) == (full.confidence, True, True, True)
    assert banner_rank_key(bare) < banner_rank_key(full)
    assert banner_rank_key(banner_result(confidence=0.95)) > banner_rank_key(full)
