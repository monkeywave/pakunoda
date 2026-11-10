"""Unit tests for Pipeline orchestrator (pipeline.py).

Tests the Pipeline class methods using mocks for all scanners,
parsers, and generators. No real dump files are used.

Coverage targets: Pipeline.run(), _discovery_wave(), _revalidate_banner_proximity(),
_try_ws8_recovery(), and the _execute wiring (happy path, no-BTF, failed-BTF, kallsyms failure).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.registry import X86_64
from pakunoda.checks import Finding, Severity
from pakunoda.config import PakunodaConfig
from pakunoda.core.deshift import DeshiftReport, apply_report, deshift_and_report
from pakunoda.core.scan_result import ScanResult, btf_hint
from pakunoda.errors import (
    ArchDetectionError,
    MemoryAccessError,
    PakunodaError,
    ParseError,
    ScanTimeoutError,
)
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.pipeline import Pipeline, PipelineResult, _RunClock
from pakunoda.pipeline_stages import discovery_wave, ws8_leg
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.profile_selector import no_kallsyms

# Imported for its side effect of being built. `ResearchTypeTable` subclasses
# `BTFTypeTable`, and WS8 imports it lazily, inside the recovery -- so the first
# test that patches `parsers.btf.parser.BTFTypeTable` and reaches that import
# creates the subclass against the *mock* base, permanently, for the rest of the
# session. Pinning the class here, before any patch exists, makes the tests
# below independent of the order they run in.
from pakunoda.research.research_type_table import ResearchTypeTable  # noqa: F401
from tests.conftest import banner_result as _banner_result
from tests.conftest import btf_result as _btf_result
from tests.conftest import kallsyms_result as _kallsyms_result
from tests.conftest import mock_dump_context as _mock_dump_context
from tests.conftest import mock_type_store as _mock_type_store
from tests.conftest import mock_type_table as _mock_type_table

# ---------------------------------------------------------------------------
# Test helpers
#
# The banner/BTF/kallsyms/store/table/dump mocks live in tests/conftest.py so the
# donor-provenance suite can stage an identical Pipeline run without rebuilding
# them. They keep their underscore names here because 148 call sites below and a
# few sibling modules refer to them that way.
# ---------------------------------------------------------------------------


def _dtb_result(offset: int = 0x4_0000) -> ScanResult:
    """Create a minimal DTB ScanResult."""
    return ScanResult(
        offset=offset,
        scanner_name="dtb",
        confidence=0.7,
        evidence=("magic_match",),
        artifact_type="dtb",
        data=None,
        metadata={"dram_base": 0x4000_0000, "soc_vendor": "qemu"},
    )


# ===================================================================
# 1. Pipeline.run() — error handling and timing
# ===================================================================


class TestPipelineRun:
    """Test Pipeline.run() error handling and timing."""

    def test_run_records_total_timing(self) -> None:
        """Pipeline.run() always records total wall-clock time."""
        pipeline = Pipeline()
        with patch.object(pipeline, "_execute"):
            result = pipeline.run(Path("/fake/dump.raw"))
        assert "total" in result.timings
        assert result.timings["total"] >= 0.0

    def test_run_catches_memory_access_error(self) -> None:
        """MemoryAccessError is caught and recorded as fatal."""
        pipeline = Pipeline()
        with patch.object(pipeline, "_execute", side_effect=MemoryAccessError("mmap failed")):
            result = pipeline.run(Path("/fake/dump.raw"))
        assert not result.success
        assert any("Fatal" in e for e in result.errors)
        assert "total" in result.timings

    def test_run_catches_pakunoda_error(self) -> None:
        """PakunodaError is caught and recorded."""
        pipeline = Pipeline()
        with patch.object(pipeline, "_execute", side_effect=PakunodaError("parse failed")):
            result = pipeline.run(Path("/fake/dump.raw"))
        assert not result.success
        assert any("parse failed" in e for e in result.errors)
        assert "total" in result.timings

    def test_run_catches_unexpected_exception(self) -> None:
        """Unexpected exceptions are caught and recorded."""
        pipeline = Pipeline()
        with patch.object(pipeline, "_execute", side_effect=RuntimeError("segfault")):
            result = pipeline.run(Path("/fake/dump.raw"))
        assert not result.success
        assert any("Unexpected error" in e for e in result.errors)
        assert "total" in result.timings

    def test_run_uses_default_config(self) -> None:
        """Pipeline.run() creates default config when none provided."""
        pipeline = Pipeline()
        captured_config = []

        def capture_execute(
            dump_path: Path,
            config: PakunodaConfig,
            result: PipelineResult,
            clock: _RunClock,
        ) -> None:
            captured_config.append(config)

        with patch.object(pipeline, "_execute", side_effect=capture_execute):
            pipeline.run(Path("/fake/dump.raw"))

        assert len(captured_config) == 1
        assert captured_config[0].arch == "auto"

    def test_run_passes_custom_config(self) -> None:
        """Pipeline.run() forwards the user-supplied config."""
        pipeline = Pipeline()
        captured_config = []

        def capture_execute(
            dump_path: Path,
            config: PakunodaConfig,
            result: PipelineResult,
            clock: _RunClock,
        ) -> None:
            captured_config.append(config)

        custom = PakunodaConfig(arch="x86_64")
        with patch.object(pipeline, "_execute", side_effect=capture_execute):
            pipeline.run(Path("/fake/dump.raw"), config=custom)

        assert captured_config[0].arch == "x86_64"

    def test_run_success_when_execute_succeeds(self) -> None:
        """Pipeline.run() returns result from _execute when no error."""
        pipeline = Pipeline()

        def mock_execute(
            dump_path: Path,
            config: PakunodaConfig,
            result: PipelineResult,
            clock: _RunClock,
        ) -> None:
            result.success = True
            result.isf_json = {"base_types": {}}

        with patch.object(pipeline, "_execute", side_effect=mock_execute):
            result = pipeline.run(Path("/fake/dump.raw"))

        assert result.success
        assert result.isf_json is not None


# ===================================================================
# 1b. _RunClock — the deadline and the heartbeat
# ===================================================================


class _RecordingClock(_RunClock):
    """A `_RunClock` that remembers the order of its own events.

    `_RunClock` alone can prove that a sealed clock stops refusing; only the
    pipeline can prove that it is sealed at the right moment, and "the right
    moment" is an ordering fact -- before the boundary that guards validation,
    which runs after the document exists but before it is stored.

    All three of the clock's events are recorded, `check` included: a scanner
    reaches it mid-stage, so the ordering this class exists to capture is no
    longer just the `begin`/`seal` one.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[str] = []

    def begin(self, stage: str) -> None:
        self.calls.append(f"begin:{stage}")
        super().begin(stage)

    def check(self, activity: str) -> None:
        self.calls.append(f"check:{activity}")
        super().check(activity)

    def seal(self) -> None:
        self.calls.append("seal")
        super().seal()


def _record_clock(sink: list[_RecordingClock]) -> Any:
    """A `_RunClock` factory that hands the constructed clock back to *sink*."""

    def build(*args: Any, **kwargs: Any) -> _RecordingClock:
        clock = _RecordingClock(*args, **kwargs)
        sink.append(clock)
        return clock

    return build


class TestRunClock:
    """Test `_RunClock`, which owns both halves of a stage boundary."""

    def test_no_timeout_never_fires(self) -> None:
        """The default is off, so no elapsed time can end a run."""
        _RunClock(None, None, PipelineResult()).begin("btf_scan")  # must not raise

    def test_the_message_names_the_stage_and_the_limit(self) -> None:
        """The operator has to be able to act on it: which stage, what limit."""
        clock = _RunClock(5.0, None, PipelineResult())
        clock._started -= 60.0
        with pytest.raises(ScanTimeoutError) as excinfo:
            clock.begin("kallsyms")
        message = str(excinfo.value)
        assert "kallsyms" in message
        assert "limit 5.0s" in message
        assert "No profile was written." in message

    def test_a_live_deadline_lets_the_stage_start(self) -> None:
        clock = _RunClock(3600.0, None, PipelineResult())
        clock.begin("btf_scan")  # must not raise

    def test_each_boundary_is_reported_with_cumulative_elapsed(self) -> None:
        seen: list[tuple[str, float]] = []
        clock = _RunClock(
            None, lambda stage, elapsed: seen.append((stage, elapsed)), PipelineResult()
        )
        clock.begin("discovery_wave")
        clock.begin("btf_scan")
        assert [stage for stage, _ in seen] == ["discovery_wave", "btf_scan"]
        assert seen[0][1] <= seen[1][1]

    def test_sealing_stops_the_deadline_refusing_stages(self) -> None:
        """Decision 3, enforced by the mechanism rather than by call placement.

        `seal` is called the moment a document exists, which is *before*
        ``result.isf_json`` is assigned -- validation runs in that window and
        costs seconds. A deadline landing there would discard a profile the
        run had already paid for in full, and one landing between generating a
        document and storing it is how a half-emitted run would happen.
        """
        clock = _RunClock(0.0, None, PipelineResult())

        with pytest.raises(ScanTimeoutError):
            clock.begin("isf_validate")  # nothing built yet: the deadline bites

        clock.seal()
        clock.begin("isf_validate")  # a document exists: it must not

    def test_a_sealed_clock_still_reports(self) -> None:
        """Only the refusal stops. The stages after sealing are worth seeing."""
        seen: list[str] = []
        clock = _RunClock(0.0, lambda stage, elapsed: seen.append(stage), PipelineResult())
        clock.seal()
        clock.begin("isf_validate")
        assert seen == ["isf_validate"]

    def test_a_stored_profile_seals_the_clock_by_itself(self) -> None:
        """Backstop for the legs that assign ``isf_json`` without calling seal.

        `_try_vmcoreinfo_types` and `_try_ws8_recovery` emit from inside
        themselves, where `_execute` cannot reach. Nothing follows them today;
        this is what keeps that true if something ever does.
        """
        result = PipelineResult()
        clock = _RunClock(0.0, None, result)

        with pytest.raises(ScanTimeoutError):
            clock.begin("ws8_structural_recovery")

        result.isf_json = {"base_types": {}}
        clock.begin("ws8_structural_recovery")  # must not raise

    def test_a_refused_stage_is_not_reported(self) -> None:
        """The heartbeat says a stage started; a refused stage never did."""
        seen: list[str] = []
        clock = _RunClock(0.0, lambda stage, elapsed: seen.append(stage), PipelineResult())
        with pytest.raises(ScanTimeoutError):
            clock.begin("btf_scan")
        assert seen == []

    def test_check_refuses_an_activity_past_the_deadline(self) -> None:
        """The scanner-facing half: a scan already running is stopped too."""
        clock = _RunClock(5.0, None, PipelineResult())
        clock._started -= 60.0
        with pytest.raises(ScanTimeoutError) as excinfo:
            clock.check("kallsyms slow-path chunk scan")
        message = str(excinfo.value)
        assert "during 'kallsyms slow-path chunk scan'" in message
        assert "limit 5.0s" in message

    def test_check_with_no_timeout_never_fires(self) -> None:
        """Off by default, in a scan loop as much as at a boundary."""
        _RunClock(None, None, PipelineResult()).check("BTF magic sweep")

    def test_check_lets_a_live_deadline_through(self) -> None:
        _RunClock(3600.0, None, PipelineResult()).check("BTF magic sweep")

    def test_a_sealed_clock_never_refuses_an_activity(self) -> None:
        """`seal` governs `check` and `begin` alike; both ask one predicate."""
        clock = _RunClock(0.0, None, PipelineResult())
        with pytest.raises(ScanTimeoutError):
            clock.check("kallsyms slow-path chunk scan")

        clock.seal()
        clock.check("kallsyms slow-path chunk scan")  # must not raise

    def test_check_is_silent(self) -> None:
        """No heartbeat: one line per 4 MB would bury the stage boundaries."""
        seen: list[str] = []
        clock = _RunClock(None, lambda stage, elapsed: seen.append(stage), PipelineResult())
        clock.check("kallsyms slow-path chunk scan")
        assert seen == []


class TestPipelineTimeout:
    """Test how `Pipeline.run` degrades a deadline that fires."""

    @staticmethod
    def _run(timeout: float | None) -> PipelineResult:
        """Run the pipeline over a mocked dump with *timeout* in force."""
        pipeline = Pipeline()
        with patch("pakunoda.pipeline.MemoryDump", return_value=_mock_dump_context()):
            return pipeline.run(
                Path("/fake/dump.raw"),
                PakunodaConfig(scan_timeout_seconds=timeout),
            )

    def test_a_fired_deadline_is_recorded_not_raised(self) -> None:
        """Degradation only, matching the sibling arms in `TestPipelineRun`.

        Patched at `_execute` rather than run for real, so this stays about
        what `run` does with the exception and not about which boundary
        `_execute` happens to reach first.
        """
        pipeline = Pipeline()
        with patch.object(
            pipeline, "_execute", side_effect=ScanTimeoutError("Timed out after 1.0s")
        ):
            result = pipeline.run(Path("/fake/dump.raw"))
        assert result.timed_out is True
        assert any("Timed out after" in e for e in result.errors)
        assert "total" in result.timings

    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_a_mid_scan_deadline_is_not_downgraded_to_a_warning(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
    ) -> None:
        """`_execute`'s kallsyms arm catches `PakunodaError`, and this is one.

        The regression this pins was measured, not imagined: on the
        ubuntu-22.04 LiME a `ScanTimeoutError` raised inside the kallsyms scan
        was caught by ``except PakunodaError``, recorded in `result.warnings`
        as "Kallsyms scan failed", and the run then continued to completion and
        emitted a profile with no symbols -- with ``timed_out`` False and
        ``errors`` empty. Every test in
        `tests/unit/scanners/test_scan_deadline.py` passed throughout, because
        none of them goes through `_execute`.

        Staged on the happy path above so the raise leaves `scan()` at exactly
        the line the real in-scan checkpoint raises from.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result(arch_hint="x86_64")]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [_btf_result()]
        mock_btf_parser.return_value.parse.return_value = _mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.side_effect = ScanTimeoutError(
            "Timed out after 9.9s (limit 5.0s), during 'kallsyms slow-path chunk scan'."
        )

        result = Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", scan_timeout_seconds=3600.0),
        )

        # The clock has to actually arrive, or every in-scan checkpoint is
        # dead code: `Scanner.scan`'s 4th parameter defaults to None, so
        # dropping the argument here would disable the feature in production
        # and fail nothing in the scanner-level suite.
        assert mock_kallsyms_scanner.return_value.scan.call_args.args[3] is not None
        assert mock_btf_scanner.return_value.scan.call_args.args[3] is not None
        # The discovery wave's two scanners get it as well. Neither has an
        # inner loop, so all the clock can do for them is refuse to start one
        # that is already out of time -- but `_discovery_wave` has to forward
        # it for even that to happen.
        assert mock_banner_scanner.return_value.scan.call_args.args[3] is not None

        assert result.timed_out is True
        assert result.isf_json is None
        assert not any("Kallsyms scan failed" in w for w in result.warnings)
        # The activity must survive to the caller. Re-raising at the *next*
        # stage boundary instead would name 'vmcoreinfo' here and lose which
        # scan actually ran out of time.
        assert any("during 'kallsyms slow-path chunk scan'" in e for e in result.errors)

    @patch.object(vmcoreinfo_stage, "_merge_vmcoreinfo")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_execute_hands_the_clock_to_the_vmcoreinfo_merge(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_merge_vmcoreinfo: MagicMock,
    ) -> None:
        """The call site, which the direct-call test below cannot reach.

        `_merge_vmcoreinfo` forwarding its *own* ``deadline`` is one seam;
        `_execute` passing one in is another, and dropping it there leaves the
        forwarding test green while the scan runs unbounded.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result(arch_hint="x86_64")]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [_btf_result()]
        mock_btf_parser.return_value.parse.return_value = _mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", scan_timeout_seconds=3600.0),
        )

        assert mock_merge_vmcoreinfo.call_args.kwargs["deadline"] is not None

    @patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner")
    def test_the_vmcoreinfo_scan_is_handed_the_clock(self, mock_vmcoreinfo: MagicMock) -> None:
        """The scan `_RunClock`'s docstring cites at 14.2 s over 8.5 GB.

        It has no inner loop, so the clock can only refuse to start it -- but
        `_merge_vmcoreinfo` has to forward one for even that to happen, and it
        is reached from `_execute` rather than from a `Scanner` call site the
        other tests cover.
        """
        mock_vmcoreinfo.return_value.can_run.return_value = True
        mock_vmcoreinfo.return_value.scan.return_value = []
        clock = _RunClock(None, None, PipelineResult())

        vmcoreinfo_stage._merge_vmcoreinfo(
            PipelineResult(),
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64"),
            {},
            deadline=clock,
        )

        assert mock_vmcoreinfo.return_value.scan.call_args.args[3] is clock

    @patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner")
    def test_a_vmcoreinfo_deadline_is_not_downgraded_to_a_warning(
        self, mock_vmcoreinfo: MagicMock
    ) -> None:
        """Second instance of the `except PakunodaError` trap, same shape.

        `_merge_vmcoreinfo` records a failed scan as a warning and returns, so
        without a re-raising arm a deadline reached here would be reported as
        "Vmcoreinfo scan failed" and the run would continue.
        """
        mock_vmcoreinfo.return_value.can_run.return_value = True
        mock_vmcoreinfo.return_value.scan.side_effect = ScanTimeoutError(
            "Timed out after 9.9s (limit 5.0s), during 'scanner vmcoreinfo startup'."
        )
        result = PipelineResult()

        with pytest.raises(ScanTimeoutError):
            vmcoreinfo_stage._merge_vmcoreinfo(
                result,
                _mock_dump_context(),
                X86_64,
                PakunodaConfig(arch="x86_64"),
                {},
            )

        assert not any("Vmcoreinfo scan failed" in w for w in result.warnings)

    def test_a_timed_out_run_carries_no_profile(self) -> None:
        """The property the CLI's no-write guard is the second half of."""
        result = self._run(0.0)
        # Both halves asserted together: "no profile" is trivially true of a
        # run that failed for some other reason, so the claim only means
        # anything paired with the fact that this run stopped on the deadline.
        assert result.timed_out is True
        assert result.isf_json is None
        assert result.success is False

    def test_run_hands_the_progress_callback_to_the_clock(self) -> None:
        """The seam neither half of the heartbeat's other tests can reach.

        `TestRunClock` proves a clock calls the callback it was built with, and
        the CLI tests prove `_echo_progress` formats what it is handed -- but
        those run against a mocked `Pipeline` whose stand-in invokes the
        callback itself. Nothing between them touches the one line in `run`
        that passes `progress` on, so replacing it with ``None`` -- which kills
        the heartbeat for every real run of the tool -- used to leave the whole
        suite green.
        """
        seen: list[str] = []
        pipeline = Pipeline()
        with patch("pakunoda.pipeline.MemoryDump", return_value=_mock_dump_context()):
            pipeline.run(
                Path("/fake/dump.raw"),
                PakunodaConfig(),
                progress=lambda stage, elapsed: seen.append(stage),
            )
        assert "viability" in seen

    def test_the_default_config_never_times_out(self) -> None:
        """Nothing times out unless --timeout asked for it."""
        result = self._run(None)
        assert result.timed_out is False
        assert not any("Timed out" in e for e in result.errors)


# ===================================================================
# 2. discovery_wave._discovery_wave()
# ===================================================================


class TestDiscoveryWave:
    """Test discovery_wave._discovery_wave() architecture detection paths."""

    def test_explicit_arch_config(self) -> None:
        """When config.arch='x86_64', returns X86_64 directly."""
        config = PakunodaConfig(arch="x86_64")
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = []
            mock_dtb.return_value.can_run.return_value = False

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        assert arch is not None
        assert arch.name == "x86_64"

    def test_explicit_unknown_arch_raises(self) -> None:
        """Unknown architecture string raises ArchDetectionError."""
        config = PakunodaConfig(arch="sparc128")
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        with pytest.raises(ArchDetectionError, match="sparc128"):
            discovery_wave._discovery_wave(mock_dump, config, result)

    def test_banner_based_arch_detection_x86(self) -> None:
        """Arch auto-detected from banner containing 'x86_64'."""
        config = PakunodaConfig(arch="auto")
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        banner = _banner_result(arch_hint="x86_64")

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = [banner]
            mock_dtb.return_value.can_run.return_value = False

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        assert arch is not None
        assert arch.name == "x86_64"
        assert result.kernel_version == "6.1.0"
        assert result.banner_bytes == banner.data

    def test_banner_based_arch_detection_arm64(self) -> None:
        """Arch auto-detected from banner containing 'aarch64'."""
        config = PakunodaConfig(arch="auto")
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        banner = _banner_result(arch_hint="aarch64")

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = [banner]
            mock_dtb.return_value.can_run.return_value = False

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        assert arch is not None
        assert arch.name == "aarch64"

    def test_dtb_scanning_when_available(self) -> None:
        """DTB scanner runs and results are added when can_run returns True."""
        config = PakunodaConfig(arch="aarch64")
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        dtb = _dtb_result()

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = []
            mock_dtb.return_value.can_run.return_value = True
            mock_dtb.return_value.scan.return_value = [dtb]

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        assert arch is not None
        assert any(sr.scanner_name == "dtb" for sr in result.scan_results)

    def test_default_to_x86_64_when_nothing_detected(self) -> None:
        """Falls back to x86_64 when no banner or explicit arch."""
        config = PakunodaConfig(arch="auto")
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = []
            mock_dtb.return_value.can_run.return_value = False

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        assert arch is not None
        assert arch.name == "x86_64"
        assert any("defaulting to x86_64" in w for w in result.warnings)

    def test_banner_selects_highest_confidence(self) -> None:
        """With multiple banners, the highest-confidence one wins."""
        config = PakunodaConfig(arch="auto")
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        low = _banner_result(offset=0x1000, confidence=0.5, version="5.10.0")
        high = _banner_result(offset=0x2000, confidence=0.95, version="6.1.0")

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = [low, high]
            mock_dtb.return_value.can_run.return_value = False

            discovery_wave._discovery_wave(mock_dump, config, result)

        assert result.kernel_version == "6.1.0"

    def test_explicit_arch_skips_banner_detection(self) -> None:
        """With explicit arch, banner is still scanned but arch is not overridden."""
        config = PakunodaConfig(arch="aarch64")
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        # Banner says x86_64 but config says aarch64
        banner = _banner_result(arch_hint="x86_64")

        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = [banner]
            mock_dtb.return_value.can_run.return_value = False

            arch = discovery_wave._discovery_wave(mock_dump, config, result)

        # Config arch wins over banner detection
        assert arch is not None
        assert arch.name == "aarch64"
        # But banner data is still captured
        assert result.banner_bytes is not None


# ===================================================================
# 3. discovery_wave._revalidate_banner_proximity()
# ===================================================================


class TestRevalidateBannerProximity:
    """Test banner proximity revalidation (A10)."""

    def test_close_banner_no_change(self) -> None:
        """Banner within 128 MB of anchor is not replaced."""
        result = PipelineResult()
        close = _banner_result(offset=0x100_0000, confidence=0.95)
        far = _banner_result(offset=0x2000_0000, confidence=0.5)
        result.scan_results.extend([close, far])
        result.banner_bytes = close.data

        anchor = _btf_result(offset=0x110_0000)  # 16 MB away

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        assert result.banner_bytes == close.data

    def test_isolated_banner_switches_to_closer(self) -> None:
        """Banner >128 MB from anchors switches to a closer candidate."""
        result = PipelineResult()
        far = _banner_result(offset=0x3_0000_0000, confidence=0.99)
        close = _banner_result(offset=0x100_0000, confidence=0.5)
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data

        anchor = _btf_result(offset=0x110_0000)

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        assert result.banner_bytes == close.data
        assert any("banner revalidation" in w for w in result.warnings)

    def test_only_one_banner_noop(self) -> None:
        """With only one banner candidate, revalidation is a no-op."""
        result = PipelineResult()
        single = _banner_result(offset=0x3_0000_0000)
        result.scan_results.append(single)
        result.banner_bytes = single.data

        anchor = _btf_result(offset=0x100_0000)

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        assert result.banner_bytes == single.data

    def test_no_anchors_noop(self) -> None:
        """Without anchors, revalidation is a no-op."""
        result = PipelineResult()
        b1 = _banner_result(offset=0x1000)
        b2 = _banner_result(offset=0x2_0000_0000)
        result.scan_results.extend([b1, b2])
        result.banner_bytes = b1.data

        discovery_wave._revalidate_banner_proximity(result, [], [])
        assert result.banner_bytes == b1.data

    def test_kallsyms_anchors_used(self) -> None:
        """Kallsyms results also serve as proximity anchors."""
        result = PipelineResult()
        far = _banner_result(offset=0x3_0000_0000, confidence=0.99)
        close = _banner_result(offset=0x200_0000, confidence=0.5)
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data

        ks = _kallsyms_result(offset=0x210_0000)

        discovery_wave._revalidate_banner_proximity(result, [], [ks])
        assert result.banner_bytes == close.data


# ===================================================================
# 4. ws8_leg._try_ws8_recovery()
# ===================================================================


class TestTryWs8Recovery:
    """Test the WS8 structural recovery fallback gate."""

    def test_returns_false_when_research_disabled(self) -> None:
        """Returns False when research mode is disabled."""
        config = PakunodaConfig(research_algorithms=frozenset())
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        assert not ws8_leg._try_ws8_recovery(mock_dump, X86_64, config, result)

    def test_returns_false_when_arch_is_none(self) -> None:
        """Returns False when arch is None."""
        config = PakunodaConfig(research_algorithms=frozenset({"field_prober"}))
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        assert not ws8_leg._try_ws8_recovery(mock_dump, None, config, result)

    def test_returns_false_when_ws8_fails(self) -> None:
        """Returns False when _ws8_structural_recovery returns None."""
        config = PakunodaConfig(research_algorithms=frozenset({"field_prober"}))
        result = PipelineResult()
        mock_dump = _mock_dump_context()

        with patch.object(ws8_leg, "_ws8_structural_recovery", return_value=None):
            assert not ws8_leg._try_ws8_recovery(mock_dump, X86_64, config, result)

    def test_returns_true_on_ws8_success(self) -> None:
        """Returns True and sets result on success."""
        config = PakunodaConfig(research_algorithms=frozenset({"field_prober"}))
        result = PipelineResult()
        mock_dump = _mock_dump_context()
        fake_isf = {"base_types": {}, "user_types": {}}

        with patch.object(ws8_leg, "_ws8_structural_recovery", return_value=fake_isf):
            success = ws8_leg._try_ws8_recovery(mock_dump, X86_64, config, result)

        assert success
        assert result.success
        assert result.isf_json == fake_isf


class TestResearchLegEligibilityFlag:
    """T2.5: `research_leg_untried` records that the leg was off *and* usable.

    The CLI hangs its `--research` hint on this flag, so it must be set on
    exactly one of the four ways through the guard: research off with an
    architecture in hand. Advertising the leg when it could not have run either
    -- no architecture -- would point the user at a second dead end.
    """

    #: Enough of an ISF for `_try_ws8_recovery` to treat the leg as successful.
    RECOVERED = {"base_types": {}, "user_types": {}}

    def _run(
        self,
        arch: object,
        algorithms: frozenset[str],
        recovery: dict[str, object] | None = None,
    ) -> PipelineResult:
        """`_try_ws8_recovery` once, with the structural call stubbed out.

        Patching unconditionally keeps the four paths one shape: on the two
        research-off runs the guard returns before the stub is consulted, so
        the patch is inert there rather than a second setup.
        """
        config = PakunodaConfig(research_algorithms=algorithms)
        result = PipelineResult()
        with patch.object(ws8_leg, "_ws8_structural_recovery", return_value=recovery):
            ws8_leg._try_ws8_recovery(_mock_dump_context(), arch, config, result)
        return result

    def test_set_when_research_off_and_arch_resolved(self) -> None:
        assert self._run(X86_64, frozenset()).research_leg_untried

    def test_not_set_when_arch_is_none(self) -> None:
        """The leg's other precondition failed, so `--research` is no answer."""
        assert not self._run(None, frozenset()).research_leg_untried

    def test_not_set_when_research_is_already_enabled(self) -> None:
        result = self._run(X86_64, frozenset({"field_prober"}))

        assert not result.research_leg_untried

    def test_not_set_when_the_leg_succeeded(self) -> None:
        result = self._run(X86_64, frozenset({"field_prober"}), self.RECOVERED)

        assert result.success
        assert not result.research_leg_untried

    def test_default_is_off(self) -> None:
        """A `PipelineResult` nobody ran carries no offer."""
        assert not PipelineResult().research_leg_untried


# ===================================================================
# 5. _execute wiring — full orchestration tests
# ===================================================================


class TestExecuteWiring:
    """Test _execute orchestration with fully mocked components."""

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_happy_path_banner_btf_kallsyms_generate_validate(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """Happy path: banner -> BTF -> kallsyms -> generate -> validate."""
        # Arrange: MemoryDump context manager
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        # Banner scanner finds a banner
        banner = _banner_result(arch_hint="x86_64")
        mock_banner_scanner.return_value.scan.return_value = [banner]

        # DTB scanner skipped on x86_64
        mock_dtb_scanner.return_value.can_run.return_value = False

        # BTF scanner finds a candidate
        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        # BTF parser produces a type table
        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Kallsyms scanner finds symbols
        ks = _kallsyms_result()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [ks]

        # ISF generator produces a TypeStore
        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts

        # Validator produces clean result
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        # Act
        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        # Assert
        assert result.success
        assert result.isf_json is not None
        assert result.architecture is not None
        assert result.architecture.name == "x86_64"
        assert result.kernel_version == "6.1.0"
        assert "total" in result.timings
        assert "discovery_wave" in result.timings
        assert "btf_scan" in result.timings
        assert "btf_parse" in result.timings
        assert "kallsyms" in result.timings
        assert "isf_generate" in result.timings

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_btf_leg_seals_the_clock_before_it_validates(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """The document exists after generation; the deadline must stop there.

        Validation runs between generating the document and storing it. A
        deadline landing in that window would discard a profile the run had
        already paid for in full, so `_execute` seals the clock the moment
        `ISFGenerator.generate` returns.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result(arch_hint="x86_64")]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [_btf_result()]
        mock_btf_parser.return_value.parse.return_value = _mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = _mock_type_store()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        clocks: list[_RecordingClock] = []
        with patch("pakunoda.pipeline._RunClock", _record_clock(clocks)):
            result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        calls = clocks[0].calls
        assert "seal" in calls
        assert "begin:isf_validate" in calls
        assert calls.index("seal") < calls.index("begin:isf_validate")

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_no_btf_path_uses_fallback(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """When BTF scan returns no results, falls through to no_btf_fallback."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        banner = _banner_result()
        mock_banner_scanner.return_value.scan.return_value = [banner]
        mock_dtb_scanner.return_value.can_run.return_value = False

        # BTF scanner returns empty
        mock_btf_scanner.return_value.scan.return_value = []

        # no_btf_fallback returns an ISF
        fake_isf: dict[str, Any] = {"base_types": {}, "user_types": {}}
        mock_no_btf_fallback.return_value = fake_isf

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert result.isf_json == fake_isf
        mock_no_btf_fallback.assert_called_once()

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_no_btf_no_fallback_errors(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """When BTF scan and fallback both fail, result has errors."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_no_btf_fallback.return_value = None

        pipeline = Pipeline()
        result = pipeline.run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64"),
        )

        assert not result.success
        assert any("BTF" in e for e in result.errors)

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_btf_parse_failure_records_warning(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """When one BTF candidate fails to parse, it is skipped with a warning.

        A second candidate succeeds, so the pipeline continues.
        """
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        # Two BTF candidates: first fails, second succeeds
        bad_btf = _btf_result(offset=0x100_0000)
        good_btf = _btf_result(offset=0x200_0000)
        mock_btf_scanner.return_value.scan.return_value = [bad_btf, good_btf]

        type_table = _mock_type_table()
        # First call raises ParseError, second succeeds
        mock_btf_parser.return_value.parse.side_effect = [
            ParseError("corrupted header"),
            type_table,
        ]

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("corrupted" in w for w in result.warnings)

    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_kallsyms_failure_degrades_gracefully(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_compute_banner_va: MagicMock,
    ) -> None:
        """Kallsyms scan failure degrades gracefully with a warning."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Kallsyms throws a PakunodaError
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.side_effect = PakunodaError("token table corrupt")

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("Kallsyms" in w or "kallsyms" in w.lower() for w in result.warnings)

    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_kallsyms_not_found_warns(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_compute_banner_va: MagicMock,
    ) -> None:
        """Kallsyms scan returns empty results => warning about missing symbols."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Kallsyms returns empty
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = []

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("symbol" in w.lower() for w in result.warnings)

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_all_btf_parse_failures_no_research_errors(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """When all BTF candidates fail parsing and every no-BTF leg fails, pipeline errors."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf1 = _btf_result(offset=0x100_0000)
        btf2 = _btf_result(offset=0x200_0000)
        mock_btf_scanner.return_value.scan.return_value = [btf1, btf2]

        # Both fail
        mock_btf_parser.return_value.parse.side_effect = ParseError("bad data")
        # The pipeline flow: BTF found -> parse fails -> re-scan -> check
        # research -> ws8 -> no-BTF legs (donor fallback included) -> error.
        # The donor finds nothing, so the parse-failure error is what remains.
        mock_no_btf_fallback.return_value = None

        pipeline = Pipeline()
        result = pipeline.run(
            Path("/fake/dump.raw"),
            # Research disabled, so ws8 won't run
            PakunodaConfig(arch="x86_64"),
        )

        assert not result.success
        mock_no_btf_fallback.assert_called_once()
        assert any(
            "failed to parse" in e.lower() or "recovery failed" in e.lower() for e in result.errors
        )

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_skip_btf_mode(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """When skip_btf=True, BTF scanner is not called."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        clocks: list[_RecordingClock] = []
        with (
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback") as mock_fallback,
            patch("pakunoda.pipeline._RunClock", _record_clock(clocks)),
        ):
            mock_fallback.return_value = {"base_types": {}, "user_types": {}}
            pipeline = Pipeline()
            result = pipeline.run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", skip_btf=True),
            )

        # BTF scanner should not be called
        mock_btf_scanner.return_value.scan.assert_not_called()
        assert result.success
        # The donor leg's own seal, for the same reason the BTF leg has one:
        # `no_btf_fallback` returns a complete profile and validation runs
        # after it, before the profile is stored.
        calls = clocks[0].calls
        assert calls.index("seal") < calls.index("begin:isf_validate")

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_validation_warnings_propagated(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """Validation warnings are propagated to the pipeline result."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts

        mock_validate_isf.return_value = ValidationResult(
            is_valid=True,
            warnings=["missing mm_struct"],
            errors=["schema violation"],
            findings=[
                Finding("isf.test", Severity.WARNING, "missing mm_struct"),
                Finding("isf.test", Severity.ERROR, "schema violation"),
            ],
        )

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("mm_struct" in w for w in result.warnings)
        assert any("schema violation" in e for e in result.errors)

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_btf_null_data_skipped(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """BTF results with data=None are skipped during parsing."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        # One result with None data, one with real data
        null_btf = ScanResult(
            offset=0x100_0000,
            scanner_name="btf",
            confidence=0.95,
            evidence=(),
            artifact_type="btf",
            data=None,
            # Sized, because `BTFScanner` publishes `total_size` on every
            # candidate it validates and `btf_hint` refuses a result without
            # it. The subject here is `data=None`, not the hint rank.
            metadata={"total_size": 4096},
        )
        good_btf = _btf_result(offset=0x200_0000)
        mock_btf_scanner.return_value.scan.return_value = [null_btf, good_btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        # Parser should only be called once (for the non-None data)
        mock_btf_parser.return_value.parse.assert_called_once()

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_best_btf_candidate_selected_by_named_count(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """When multiple BTF candidates parse successfully, the one
        with the most named structs/unions wins."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf1 = _btf_result(offset=0x100_0000)
        btf2 = _btf_result(offset=0x200_0000)
        mock_btf_scanner.return_value.scan.return_value = [btf1, btf2]

        # First candidate: 2 named types
        table_small = MagicMock()
        table_small.structs = {"a": MagicMock()}
        table_small.unions = {"b": MagicMock()}
        table_small.__len__ = lambda self: 5

        # Second candidate: 10 named types
        table_big = MagicMock()
        table_big.structs = {f"s{i}": MagicMock() for i in range(8)}
        table_big.unions = {"u1": MagicMock(), "u2": MagicMock()}
        table_big.__len__ = lambda self: 20

        mock_btf_parser.return_value.parse.side_effect = [table_small, table_big]

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        # ISFGenerator should receive the bigger table
        call_kwargs = mock_isf_generator.call_args
        assert call_kwargs.kwargs["btf_table"] is table_big

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_zero_named_types_warning(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """BTF candidate with 0 named types emits a warning."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        # Zero named types
        table_empty = MagicMock()
        table_empty.structs = {}
        table_empty.unions = {}
        table_empty.__len__ = lambda self: 3
        mock_btf_parser.return_value.parse.return_value = table_empty

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("0 named" in w for w in result.warnings)

    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_kaslr_deshifting(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_compute_banner_va: MagicMock,
    ) -> None:
        """Symbols are KASLR-deshifted when the arch detects a shift."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Symbols with KASLR shift of 2MB (0x200000)
        # X86_64 default _stext is 0xFFFF_FFFF_8100_0000
        shifted_stext = 0xFFFF_FFFF_8120_0000  # shifted by 0x200000
        shifted_symbols = {
            "_stext": shifted_stext,
            "init_task": shifted_stext + 0x100_0000,
            "linux_banner": shifted_stext + 0x200_0000,
            # A CONFIG_ABSOLUTE_PERCPU symbol: a section-relative offset, not
            # an address. Subtracting the shift from it used to produce a
            # negative number that reached the ISF.
            "pcpu_hot": 0x100,
        }
        # The letters a real kallsyms table carries. Without them `pcpu_hot`
        # reads as a kernel-image symbol holding a non-VA, and the layout check
        # now omits what it rejects -- so the fixture has to state the fact the
        # kernel states. `A`, absolute, is the letter every one of the 355
        # per-CPU symbols carries on the measured `debian-12-amd64` run.
        shifted_types = {
            "_stext": "T",
            "init_task": "D",
            "linux_banner": "R",
            "pcpu_hot": "A",
        }
        ks = _kallsyms_result(symbols=shifted_symbols, symbol_types=shifted_types)
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [ks]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        # ISFGenerator should receive de-shifted symbols
        gen_symbols = mock_isf_generator.call_args.kwargs.get("symbols")
        assert gen_symbols is not None
        assert gen_symbols["_stext"] == 0xFFFF_FFFF_8100_0000
        assert gen_symbols["init_task"] == 0xFFFF_FFFF_8200_0000
        assert gen_symbols["pcpu_hot"] == 0x100
        assert all(value >= 0 for value in gen_symbols.values())
        assert not any("symbol_dropped" in w for w in result.warnings)

    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_a_symbol_violating_its_class_is_omitted_not_emitted(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_compute_banner_va: MagicMock,
    ) -> None:
        """A data symbol in the direct map is a recovery failure, not a layout.

        The same `d`/`D` letter that exempts a per-CPU offset convicts this one:
        the address is a kernel VA, so the per-CPU encoding does not apply, and
        it is below the image floor, where a statically linked symbol cannot be.
        Emitting it would have Volatility read garbage through `init_mm`.
        """
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [_btf_result()]
        mock_btf_parser.return_value.parse.return_value = _mock_type_table()

        symbols = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "init_task": 0xFFFF_FFFF_8200_0000,
            # A direct-map slab address, well below the x86_64 image floor.
            "init_mm": 0xFFFF_8881_0BC3_70C0,
        }
        types = {"_stext": "T", "init_task": "D", "init_mm": "D"}
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [
            _kallsyms_result(symbols=symbols, symbol_types=types)
        ]

        mock_isf_generator.return_value.generate.return_value = _mock_type_store()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        gen_symbols = mock_isf_generator.call_args.kwargs.get("symbols")
        assert "init_mm" not in gen_symbols
        assert gen_symbols["init_task"] == 0xFFFF_FFFF_8200_0000

        (drop,) = [w for w in result.warnings if w.startswith("symbol_dropped")]
        assert "init_mm" in drop
        assert "[kernel-image]" in drop
        assert "0xffff88810bc370c0" in drop
        assert "0xffffffff80000000" in drop

    @patch("pakunoda.research.runner.run_research")
    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_0000_0000_0000,
    )
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_research_mode_runs_after_btf(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_compute_banner_va: MagicMock,
        mock_run_research: MagicMock,
    ) -> None:
        """Research algorithms run after BTF+kallsyms when research_enabled."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = []

        # Research returns a result with discovered symbols
        research_result = ResearchResult(
            algorithm_name="test_algo",
            confidence=0.8,
            evidence=("test",),
            discovered_symbols={"new_sym": 0xDEAD},
        )
        mock_run_research.return_value = [research_result]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"test_algo"}),
        )
        result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        assert "research" in result.timings
        mock_run_research.assert_called_once()
        assert len(result.research_results) == 1

    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols")
    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va")
    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_init_task_synthesis_when_missing(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_compute_banner_va: MagicMock,
        mock_synth_init_task: MagicMock,
        mock_synth_data_symbols: MagicMock,
    ) -> None:
        """init_task VA synthesis runs when init_task is missing from kallsyms."""
        from pakunoda.init_task import InitTaskResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Symbols WITHOUT init_task
        symbols_no_init = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "modules": 0xFFFF_FFFF_8300_0000,
        }
        ks = _kallsyms_result(symbols=symbols_no_init)
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [ks]

        # Synthesize init_task returns a result
        init_task_result = InitTaskResult(
            va=0xFFFF_FFFF_8200_0000,
            phys=0x200_0000,
            va_to_pa_delta=0xFFFF_FFFF_8000_0000,
        )
        mock_synth_init_task.return_value = init_task_result
        mock_synth_data_symbols.return_value = {"init_files": 0xFFFF_FFFF_8400_0000}

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        mock_synth_init_task.assert_called_once()
        mock_synth_data_symbols.assert_called_once()
        assert "init_task_synthesis" in result.timings

    @patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va", return_value=None)
    @patch(
        "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
        return_value=0xFFFF_FFFF_8100_0000,
    )
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_init_task_synthesis_failure_warns(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_compute_banner_va: MagicMock,
        mock_synth_init_task: MagicMock,
    ) -> None:
        """init_task synthesis failure produces a warning."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        # Symbols WITHOUT init_task
        symbols_no_init = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "modules": 0xFFFF_FFFF_8300_0000,
        }
        ks = _kallsyms_result(symbols=symbols_no_init)
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [ks]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.success
        assert any("init_task" in w for w in result.warnings)

    @patch("pakunoda.research.runner.run_research")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_mode_c_research_fallback_on_btf_fail(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_run_research: MagicMock,
    ) -> None:
        """Mode C structural analysis runs when all BTF parsing fails."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]
        mock_btf_parser.return_value.parse.side_effect = ParseError("corrupt")

        # Mode C research discovers types
        mode_c_result = ResearchResult(
            algorithm_name="chain_classifier",
            confidence=0.7,
            evidence=("structural",),
            discovered_types={
                "task_struct": {"size": 4096, "fields": {}},
            },
        )
        mock_run_research.return_value = [mode_c_result]

        # We need to mock the rest of the pipeline after Mode C succeeds.
        # After Mode C produces a ResearchTypeTable, the pipeline continues
        # to kallsyms -> generate -> validate
        with (
            patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_ks,
            patch("pakunoda.pipeline.ISFGenerator") as mock_gen,
            patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_val,
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va", return_value=0xDEAD
            ),
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va",
                return_value=None,
            ),
        ):
            mock_ks.return_value.can_run.return_value = True
            mock_ks.return_value.scan.return_value = []

            ts = _mock_type_store()
            mock_gen.return_value.generate.return_value = ts
            mock_val.return_value = ValidationResult(is_valid=True)

            pipeline = Pipeline()
            config = PakunodaConfig(
                arch="x86_64",
                research_algorithms=frozenset({"chain_classifier"}),
            )
            result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        assert "research_mode_c" in result.timings
        assert any(
            "research-discovered" in w.lower() or "no btf" in w.lower() for w in result.warnings
        )

    @patch("pakunoda.research.runner.run_research")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_mode_c_no_types_falls_to_ws8(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_run_research: MagicMock,
    ) -> None:
        """When Mode C discovers no types, the pipeline attempts WS8 recovery."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]
        mock_btf_parser.return_value.parse.side_effect = ParseError("corrupt")

        # Mode C research returns no types
        mode_c_result = ResearchResult(
            algorithm_name="chain_classifier",
            confidence=0.3,
            evidence=(),
            discovered_types={},
        )
        mock_run_research.return_value = [mode_c_result]

        pipeline = Pipeline()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"chain_classifier"}),
        )
        # WS8 will also fail since we mock run_research returning empty
        with patch.object(ws8_leg, "_try_ws8_recovery", return_value=False):
            result = pipeline.run(Path("/fake/dump.raw"), config)

        assert not result.success
        assert any(
            "failed to parse" in e.lower() or "recovery failed" in e.lower() for e in result.errors
        )

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_pointer_oracle_mode_a_acceleration(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
    ) -> None:
        """Mode A (ACCELERATE): PointerOracle narrows scan regions when enabled."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]

        type_table = _mock_type_table()
        mock_btf_parser.return_value.parse.return_value = type_table

        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        ts = _mock_type_store()
        mock_isf_generator.return_value.generate.return_value = ts
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        # PointerOracle returns narrowed regions
        accel_result = ResearchResult(
            algorithm_name="pointer_oracle",
            confidence=0.7,
            evidence=("kernel_pointer_density",),
            narrowed_regions=((0x100_0000, 0x200_0000),),
        )

        with patch("pakunoda.research.structural.pointer_oracle.PointerOracle") as mock_oracle:
            mock_oracle.return_value.execute.return_value = [accel_result]

            pipeline = Pipeline()
            config = PakunodaConfig(
                arch="x86_64",
                research_algorithms=frozenset({"pointer_oracle"}),
            )
            result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        assert "research_accelerate" in result.timings
        assert len(result.research_results) >= 1
        # BTFScanner should be called with narrowed regions
        btf_scanner_call = mock_btf_scanner.call_args
        assert btf_scanner_call.kwargs.get("narrowed_scan_regions") is not None

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_no_btf_ws8_recovery_path(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """When BTF scan returns empty and no_btf_fallback fails,
        WS8 recovery is attempted (line 178)."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_no_btf_fallback.return_value = None

        pipeline = Pipeline()
        fake_isf: dict[str, Any] = {"base_types": {}, "user_types": {}}
        with patch.object(ws8_leg, "_try_ws8_recovery", return_value=True) as mock_ws8:
            # Make ws8 set the result fields
            def ws8_side_effect(
                dump: Any,
                arch: Any,
                config: Any,
                result: PipelineResult,
                **_kw: Any,
            ) -> bool:
                result.isf_json = fake_isf
                result.success = True
                return True

            mock_ws8.side_effect = ws8_side_effect
            config = PakunodaConfig(
                arch="x86_64",
                research_algorithms=frozenset({"field_prober"}),
            )
            result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        assert result.isf_json == fake_isf
        mock_ws8.assert_called_once()

    @patch("pakunoda.research.runner.run_research")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_mode_c_prior_research_prepopulated(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_run_research: MagicMock,
    ) -> None:
        """Mode C pre-populates prior research from Mode A results (lines 244-246)."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]
        mock_btf_parser.return_value.parse.side_effect = ParseError("corrupt")

        # Simulate prior Mode A result already in result.research_results
        mode_a_result = ResearchResult(
            algorithm_name="pointer_oracle",
            confidence=0.6,
            evidence=("density_scan",),
            narrowed_regions=((0x100_0000, 0x200_0000),),
        )

        # Mode C returns types
        mode_c_result = ResearchResult(
            algorithm_name="chain_classifier",
            confidence=0.7,
            evidence=("structural",),
            discovered_types={"task_struct": {"size": 4096, "fields": {}}},
        )

        captured_contexts: list[Any] = []

        def capture_run_research(ctx: Any) -> list[ResearchResult]:
            captured_contexts.append(ctx)
            return [mode_c_result]

        mock_run_research.side_effect = capture_run_research

        with (
            patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_ks,
            patch("pakunoda.pipeline.ISFGenerator") as mock_gen,
            patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_val,
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va", return_value=0xDEAD
            ),
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va",
                return_value=None,
            ),
        ):
            mock_ks.return_value.can_run.return_value = True
            mock_ks.return_value.scan.return_value = []

            ts = _mock_type_store()
            mock_gen.return_value.generate.return_value = ts
            mock_val.return_value = ValidationResult(is_valid=True)

            pipeline = Pipeline()
            config = PakunodaConfig(
                arch="x86_64",
                research_algorithms=frozenset({"chain_classifier", "pointer_oracle"}),
            )
            # Inject prior Mode A result
            result_obj = PipelineResult()
            result_obj.research_results.append(mode_a_result)

            # We need to call _execute directly to inject prior results
            # Instead, let's simulate with the run method by patching PointerOracle
            with patch("pakunoda.research.structural.pointer_oracle.PointerOracle") as mock_oracle:
                mock_oracle.return_value.execute.return_value = [mode_a_result]
                result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        # Verify Mode C context had prior research pre-populated
        assert len(captured_contexts) >= 1
        mode_c_ctx = captured_contexts[0]
        assert "pointer_oracle" in mode_c_ctx.prior_research

    @patch("pakunoda.research.runner.run_research")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_btf_fail_ws8_recovery_via_try_ws8(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_run_research: MagicMock,
    ) -> None:
        """When Mode C fails and btf_table is None, WS8 recovery is attempted (line 267)."""
        from pakunoda.research.base import ResearchResult

        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]
        mock_btf_parser.return_value.parse.side_effect = ParseError("corrupt")

        # Mode C returns no types
        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="chain_classifier",
                confidence=0.3,
                evidence=(),
                discovered_types={},
            )
        ]

        pipeline = Pipeline()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"chain_classifier"}),
        )

        fake_isf: dict[str, Any] = {"base_types": {}, "user_types": {}}

        def ws8_side_effect(
            dump: Any, arch: Any, cfg: Any, res: PipelineResult, **_kw: Any
        ) -> bool:
            res.isf_json = fake_isf
            res.success = True
            return True

        with patch.object(ws8_leg, "_try_ws8_recovery", side_effect=ws8_side_effect):
            result = pipeline.run(Path("/fake/dump.raw"), config)

        assert result.success
        assert result.isf_json == fake_isf


class TestRequiredSymbolsArchExclusion:
    """Guards the `arch=arch` argument on the kallsyms-step diagnostic call.

    `Pipeline._execute` reports missing Vol3-required symbols via
    `unsatisfied_required_symbols(symbols, arch=arch)`. Passing `arch` lets
    that function excuse names in `arch.inapplicable_required_symbols` --
    for AARCH64, exactly `idt_table`, `page_offset_base`, `vmalloc_base`,
    `vmemmap_base`, `init_top_pgt`, and `init_level4_pgt`, none of which an
    ARM64 kernel ever links. `arch` defaults to `None`, which excuses
    nothing, so if that keyword argument were ever dropped from the call
    site, all six names would spuriously appear in the "Vol3-required
    symbols missing" warning on every ARM64 dump. This test drives a full
    ARM64 `_execute` run through the mocked happy path with the harness's
    default sparse kallsyms result (four symbols) -- sparse enough that the
    warning fires -- and asserts none of the six excused names appear in it.
    """

    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_arm64_excused_symbols_not_reported_missing(
        self,
        mock_dump_cls: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The six ARM64-inapplicable x86_64 symbol names never appear."""
        mock_dump = _mock_dump_context()
        mock_dump_cls.return_value = mock_dump

        mock_banner_scanner.return_value.scan.return_value = [_banner_result(arch_hint="aarch64")]
        mock_dtb_scanner.return_value.can_run.return_value = False

        btf = _btf_result()
        mock_btf_scanner.return_value.scan.return_value = [btf]
        mock_btf_parser.return_value.parse.return_value = _mock_type_table()

        # The default kallsyms_result() supplies only four symbols
        # (_stext, init_task, modules, linux_banner), which leaves nearly
        # every VOL3_REQUIRED_SYMBOLS name -- including the six ARM64-excused
        # ones -- looking "missing" unless `arch` correctly excuses them.
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [_kallsyms_result()]

        mock_isf_generator.return_value.generate.return_value = _mock_type_store()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        pipeline = Pipeline()
        with caplog.at_level(logging.WARNING, logger="pakunoda.pipeline"):
            result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="aarch64"))

        assert result.success

        missing_records = [
            r for r in caplog.records if "Vol3-required symbols missing" in r.getMessage()
        ]
        assert missing_records, "expected the required-symbols warning to fire"

        message = missing_records[0].getMessage()
        excused_names = (
            "idt_table",
            "page_offset_base",
            "vmalloc_base",
            "vmemmap_base",
            "init_top_pgt",
            "init_level4_pgt",
        )
        for name in excused_names:
            assert name not in message, f"{name} should be excused on ARM64"


def _ws8_lazy_scan_finds(scan: ScanResult) -> Any:
    """Patch WS8's lazy kallsyms scan to find *scan*'s table.

    Stands in for `ws8.scan_kallsyms_for_ws8` as it behaves on a real dump: the
    table is de-shifted and applied to the result, and its anomalies are left
    for the layout check.
    """

    def found(_dump: Any, arch: Any, _config: Any, result: PipelineResult, **_: Any) -> Any:
        report = deshift_and_report(scan.metadata["symbols"], arch, scan.metadata)
        apply_report(result, report)
        return report

    return patch.object(ws8_leg, "scan_kallsyms_for_ws8", side_effect=found)


# ===================================================================
# 6. _ws8_structural_recovery — full method tests
# ===================================================================


class TestWs8StructuralRecovery:
    """Test ws8_leg._ws8_structural_recovery() method."""

    @patch("pakunoda.research.runner.run_research")
    def test_ws8_returns_none_when_no_types_found(
        self,
        mock_run_research: MagicMock,
    ) -> None:
        """Returns None when structural analysis finds no types."""
        from pakunoda.research.base import ResearchResult

        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="field_prober",
                confidence=0.2,
                evidence=(),
                discovered_types={},
            )
        ]

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        isf = ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        assert isf is None
        assert "ws8_structural_recovery" in result.timings
        assert any("no types" in w.lower() for w in result.warnings)

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.research.research_type_table.ResearchTypeTable")
    @patch("pakunoda.research.runner.run_research")
    def test_ws8_success_returns_isf(
        self,
        mock_run_research: MagicMock,
        mock_rtt: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """Returns ISF dict when structural recovery finds types."""
        from pakunoda.research.base import ResearchResult

        # Research discovers types from field_prober
        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="field_prober",
                confidence=0.7,
                evidence=("structural",),
                discovered_types={
                    "task_struct": {"size": 4096, "fields": {"pid": {"offset": 0}}},
                },
            )
        ]

        # TypeLabeler and FieldMapper transform the types
        mock_labeler.return_value.label.return_value = {
            "task_struct": {"size": 4096, "fields": {"pid": {"offset": 0}}},
        }
        mock_mapper.return_value.map_fields.return_value = (
            {"task_struct": {"size": 4096, "fields": {"pid": {"offset": 0}}}},
            {},
        )

        # ResearchTypeTable mock
        rtt = MagicMock()
        rtt.structs = {"task_struct": MagicMock()}
        mock_rtt.return_value = rtt

        # ISFGenerator mock
        ts = _mock_type_store()
        mock_isf_gen.return_value.generate.return_value = ts

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        isf = ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        assert isf is not None
        assert "ws8_structural_recovery" in result.timings
        assert result.metadata.get("ws8_recovery") is True
        assert any("WS8" in w for w in result.warnings)

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.research.research_type_table.ResearchTypeTable")
    @patch("pakunoda.research.runner.run_research")
    def test_ws8_empty_rtt_returns_none(
        self,
        mock_run_research: MagicMock,
        mock_rtt: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """Returns None when ResearchTypeTable has no structs."""
        from pakunoda.research.base import ResearchResult

        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="field_prober",
                confidence=0.6,
                evidence=(),
                discovered_types={"anon_0": {"size": 64, "fields": {}}},
            )
        ]

        mock_labeler.return_value.label.return_value = {}
        mock_mapper.return_value.map_fields.return_value = ({}, {})

        rtt = MagicMock()
        rtt.structs = {}  # Empty - no named structs
        mock_rtt.return_value = rtt

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        isf = ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        assert isf is None
        assert "ws8_structural_recovery" in result.timings

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.research.research_type_table.ResearchTypeTable")
    @patch("pakunoda.research.runner.run_research")
    def test_ws8_with_kallsyms_in_scan_results(
        self,
        mock_run_research: MagicMock,
        mock_rtt: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """WS8 extracts kallsyms from prior scan results and de-shifts KASLR."""
        from pakunoda.research.base import ResearchResult

        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="field_prober",
                confidence=0.7,
                evidence=(),
                discovered_types={"task_struct": {"size": 4096, "fields": {}}},
            )
        ]

        mock_labeler.return_value.label.return_value = {
            "task_struct": {"size": 4096, "fields": {}},
        }
        mock_mapper.return_value.map_fields.return_value = (
            {"task_struct": {"size": 4096, "fields": {}}},
            {},
        )

        rtt = MagicMock()
        rtt.structs = {"task_struct": MagicMock()}
        mock_rtt.return_value = rtt

        ts = _mock_type_store()
        mock_isf_gen.return_value.generate.return_value = ts

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        # The lazy kallsyms scan WS8 runs finds this table.
        ks = _kallsyms_result(
            symbols={
                "_stext": 0xFFFF_FFFF_8100_0000,
                "init_task": 0xFFFF_FFFF_8200_0000,
            }
        )

        with _ws8_lazy_scan_finds(ks):
            isf = ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        assert isf is not None
        # Verify ISFGenerator was called with symbols
        call_kwargs = mock_isf_gen.call_args.kwargs
        assert call_kwargs.get("symbols") is not None

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.parsers.btf.parser.BTFTypeTable")
    @patch("pakunoda.research.runner.run_research")
    def test_ws8_deshift_leaves_percpu_alone_and_reports_anomalies(
        self,
        mock_run_research: MagicMock,
        mock_rtt: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """The R3 defect on the second de-shift site.

        This path feeds the generator directly with no downstream layout check,
        so it is also where the de-shift now reports its own anomalies -- the
        gap that left two of the three sites emitting silently.
        """
        from pakunoda.research.base import ResearchResult

        mock_run_research.return_value = [
            ResearchResult(
                algorithm_name="field_prober",
                confidence=0.7,
                evidence=(),
                discovered_types={"task_struct": {"size": 4096, "fields": {}}},
            )
        ]
        mock_labeler.return_value.label.return_value = {
            "task_struct": {"size": 4096, "fields": {}},
        }
        mock_mapper.return_value.map_fields.return_value = (
            {"task_struct": {"size": 4096, "fields": {}}},
            {},
        )
        rtt = MagicMock()
        rtt.structs = {"task_struct": MagicMock()}
        mock_rtt.return_value = rtt
        mock_isf_gen.return_value.generate.return_value = _mock_type_store()

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        shift = 0x1A80_0000
        ks = _kallsyms_result(
            symbols={
                "_stext": 0xFFFF_FFFF_8100_0000 + shift,
                "init_task": 0xFFFF_FFFF_8200_0000 + shift,
                "pcpu_hot": 0x100,
            }
        )

        with _ws8_lazy_scan_finds(ks):
            ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        gen_symbols = mock_isf_gen.call_args.kwargs.get("symbols")
        assert gen_symbols["_stext"] == 0xFFFF_FFFF_8100_0000
        assert gen_symbols["init_task"] == 0xFFFF_FFFF_8200_0000
        assert all(value >= 0 for value in gen_symbols.values())
        # The de-shift itself still leaves `pcpu_hot` at 0x100 -- that is the R3
        # fix and it is what the two assertions above are really testing. It no
        # longer reaches the generator, because WS8 now runs the same step 5.9
        # layout check `_execute` runs, and this fixture carries no kallsyms
        # type letters, so every symbol classifies as KERNEL_IMAGE and 0x100 is
        # convicted. That is the intended treatment: a symbol the layout rules
        # reject is worse inside a profile Volatility can now load than absent
        # from it. A real per-CPU symbol carries an 'a'/'A' letter and is
        # classified PERCPU, so it is not convicted on any real dump.
        assert "pcpu_hot" not in gen_symbols
        assert any("symbol_dropped: pcpu_hot" in w for w in result.warnings)
        # This site had no layout reporting at all before R3.
        assert any("layout anomaly" in w for w in result.warnings)
        assert result.metadata["kallsyms_base_frame"] is not None

    @patch("pakunoda.research.runner.run_research")
    def test_ws8_prior_research_prepopulated(
        self,
        mock_run_research: MagicMock,
    ) -> None:
        """WS8 carries forward prior research results into its context."""
        from pakunoda.research.base import ResearchResult

        captured_contexts: list[Any] = []

        def capture_context(ctx: Any) -> list[ResearchResult]:
            captured_contexts.append(ctx)
            return []

        mock_run_research.side_effect = capture_context

        mock_dump = _mock_dump_context()
        config = PakunodaConfig(
            arch="x86_64",
            research_algorithms=frozenset({"field_prober"}),
        )
        result = PipelineResult()

        # Add prior research result
        prior = ResearchResult(
            algorithm_name="pointer_oracle",
            confidence=0.6,
            evidence=("test",),
        )
        result.research_results.append(prior)

        ws8_leg._ws8_structural_recovery(mock_dump, X86_64, config, result)

        assert len(captured_contexts) == 1
        ctx = captured_contexts[0]
        assert "pointer_oracle" in ctx.prior_research


# ---------------------------------------------------------------------------
# WS8 symbol table
#
# The leg used to read symbols only from a `kallsyms` ScanResult, which no WS8
# entry point can ever have produced -- step 5 runs downstream of both of them.
# It therefore emitted an ISF with zero symbols, which is not a thin profile but
# an unloadable one: without `init_task`, Volatility automagic cannot build a
# layer and every plugin fails its requirements check before it starts.
# ---------------------------------------------------------------------------


def _deshift_report(
    symbols: dict[str, int],
    *,
    anomalies: tuple[Any, ...] = (),
) -> DeshiftReport:
    """A `DeshiftReport` shaped like the one `profile_selector` hands over."""
    return DeshiftReport(
        symbols=dict(symbols),
        kaslr_shift=0x1A80_0000,
        kimage_vaddr=0xFFFF_FFFF_8100_0000,
        base_frame="relative",
        base_strategy="stored_relative_base",
        warnings=(),
        anomalies=anomalies,
    )


def _ws8_research_mocks(
    mock_run_research: MagicMock,
    mock_labeler: MagicMock,
    mock_mapper: MagicMock,
) -> None:
    """Stage the structural half of WS8 so a test can be about the symbols.

    The recovered type is named the way WS8 really names them -- an anonymous
    chain, not a `task_struct` -- because that is the regime this leg emits in
    and the reason `init_task` will be typed ``void`` in the profile.
    """
    from pakunoda.research.base import ResearchResult

    types = {"chain_0x0018_3nodes": {"size": 4096, "fields": {}}}
    mock_run_research.return_value = [
        ResearchResult(
            algorithm_name="field_prober",
            confidence=0.7,
            evidence=(),
            discovered_types=types,
        )
    ]
    mock_labeler.return_value.label.return_value = types
    mock_mapper.return_value.map_fields.return_value = (types, {})


class TestWs8SymbolTable:
    """WS8 emits the kallsyms table an earlier stage already recovered."""

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.research.runner.run_research")
    def test_a_handed_over_table_reaches_the_generator_unchanged(
        self,
        mock_run_research: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """The emitted addresses are exactly the ones the scan reported.

        The report arrives already de-shifted, so nothing here may shift it
        again: a profile that now loads carrying re-shifted addresses is a worse
        failure than the empty one it replaces.
        """
        _ws8_research_mocks(mock_run_research, mock_labeler, mock_mapper)
        mock_isf_gen.return_value.generate.return_value = _mock_type_store()

        recovered = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "init_task": 0xFFFF_FFFF_8200_0000,
            "linux_banner": 0xFFFF_FFFF_8400_0000,
        }
        result = PipelineResult()
        isf = ws8_leg._ws8_structural_recovery(
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"})),
            result,
            kallsyms_sink=[_deshift_report(recovered)],
        )

        assert isf is not None
        emitted = mock_isf_gen.call_args.kwargs["symbols"]
        for name, address in recovered.items():
            assert emitted[name] == address

    @patch("pakunoda.pipeline_stages.ws8_leg.ISFGenerator")
    @patch("pakunoda.research.structural.field_mapper.FieldMapper")
    @patch("pakunoda.research.structural.type_labeler.TypeLabeler")
    @patch("pakunoda.research.runner.run_research")
    def test_a_ws8_profile_carries_init_task(
        self,
        mock_run_research: MagicMock,
        mock_labeler: MagicMock,
        mock_mapper: MagicMock,
        mock_isf_gen: MagicMock,
    ) -> None:
        """Without it Volatility cannot build a layer, let alone list processes.

        The type will be ``void`` until the labeler names a real `task_struct`,
        and that is the point: the profile becomes loadable, and its type
        coverage becomes the measured variable rather than a blocker.
        """
        _ws8_research_mocks(mock_run_research, mock_labeler, mock_mapper)
        mock_isf_gen.return_value.generate.return_value = _mock_type_store()

        ws8_leg._ws8_structural_recovery(
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"})),
            PipelineResult(),
            kallsyms_sink=[
                _deshift_report(
                    {
                        "_stext": 0xFFFF_FFFF_8100_0000,
                        "init_task": 0xFFFF_FFFF_8200_0000,
                    }
                )
            ],
        )

        assert "init_task" in mock_isf_gen.call_args.kwargs["symbols"]

    @patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner")
    def test_x86_64_gets_swapper_pg_dir_from_init_top_pgt(self, mock_vmcoreinfo: MagicMock) -> None:
        """The alias is what gives Volatility's page-table walker its DTB.

        ``#define swapper_pg_dir init_top_pgt`` emits no kallsyms entry at any
        config, so no scan can ever find the name and only this aliasing pass
        can supply it. The BTF path has always run it; WS8 now does too.
        """
        mock_vmcoreinfo.return_value.can_run.return_value = False
        result = PipelineResult()
        symbols = ws8_leg._ws8_symbol_table(
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64"),
            result,
            [
                _deshift_report(
                    {
                        "_stext": 0xFFFF_FFFF_8100_0000,
                        "init_top_pgt": 0xFFFF_FFFF_8300_0000,
                    }
                )
            ],
        )

        assert symbols["swapper_pg_dir"] == 0xFFFF_FFFF_8300_0000
        assert result.metadata["symbol_aliases"]["swapper_pg_dir"] == "init_top_pgt"

    @patch("pakunoda.pipeline_stages.vmcoreinfo.VMCoreinfoScanner")
    def test_an_anomaly_already_reported_is_not_warned_about_twice(
        self, mock_vmcoreinfo: MagicMock
    ) -> None:
        """`profile_selector` reports as it de-shifts; the layout check knows."""
        from pakunoda.core.symbol_invariants import AddressClass, SymbolAnomaly

        mock_vmcoreinfo.return_value.can_run.return_value = False
        anomaly = SymbolAnomaly(
            symbol="bogus",
            address=0x100,
            reason="not a kernel virtual address",
            address_class=AddressClass.KERNEL_IMAGE,
        )
        result = PipelineResult()
        symbols = ws8_leg._ws8_symbol_table(
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64"),
            result,
            [
                _deshift_report(
                    {"_stext": 0xFFFF_FFFF_8100_0000, "bogus": 0x100},
                    anomalies=(anomaly,),
                )
            ],
        )

        # Convicted and removed, but the anomaly itself is reported once -- by
        # whoever de-shifted it -- not again here.
        assert "bogus" not in symbols
        assert not [w for w in result.warnings if "layout anomaly" in w]
        assert any("symbol_dropped: bogus" in w for w in result.warnings)

    def test_no_kallsyms_at_all_is_said_out_loud(self) -> None:
        """The honest empty case stays honest, and now explains itself."""
        result = PipelineResult()
        symbols = ws8_leg._ws8_symbol_table(
            _mock_dump_context(),
            X86_64,
            PakunodaConfig(arch="x86_64"),
            result,
            [],
        )

        assert symbols == {}
        assert any("no kallsyms symbols recovered" in w for w in result.warnings)


class TestWs8KallsymsWiring:
    """Both WS8 entry points sit upstream of step 5, and are fed accordingly."""

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_donor_attempts_kallsyms_scan_reaches_ws8(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """The table `no_btf_fallback` recovers survives its returning None.

        This is the whole defect: a full, de-shifted kallsyms was recovered
        during the donor attempt and then dropped on the floor metres from the
        code that needed it.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []

        report = _deshift_report({"init_task": 0xFFFF_FFFF_8200_0000})

        def _fallback(*_args: Any, **kwargs: Any) -> None:
            kwargs["kallsyms_sink"].append(report)
            return None

        mock_no_btf_fallback.side_effect = _fallback

        seen: list[Any] = []
        with patch.object(ws8_leg, "_ws8_structural_recovery") as ws8:
            ws8.side_effect = lambda *a, **kw: seen.append(kw.get("kallsyms_sink"))
            Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"})),
            )

        assert seen == [[report]]

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_a_failed_donor_scan_is_not_repeated(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """An empty sink means "scanned, found nothing", not "not scanned".

        Re-running the single most expensive step in the pipeline cannot change
        that answer, and one measured failing scan cost 256 s.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_no_btf_fallback.return_value = None

        seen: list[Any] = []
        with patch.object(ws8_leg, "_ws8_structural_recovery") as ws8:
            ws8.side_effect = lambda *a, **kw: seen.append(kw.get("kallsyms_sink"))
            Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"})),
            )

        # An empty list, not None: "the scan ran and found nothing" is the fact
        # that stops WS8 running it again. None would mean "nobody scanned".
        assert seen == [[]]

    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_corrupt_btf_branch_scans_for_itself(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
    ) -> None:
        """Nothing has scanned on that branch, so WS8 pays for the scan itself.

        The BTF offsets go in as hints even though the blob failed to parse: a
        blob that will not parse still sits in .rodata, which is a far stronger
        anchor on ARM64 than a page-cached banner copy.
        """
        mock_dump.return_value = _mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [_banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [_btf_result()]
        mock_btf_parser.return_value.parse.side_effect = ParseError("corrupt")

        seen: list[Any] = []
        with (
            patch("pakunoda.pipeline_stages.ws8.extract_and_deshift_kallsyms") as scan,
            patch.object(ws8_leg, "_ws8_structural_recovery") as ws8,
            # The branch then falls through to the no-BTF legs, which skip
            # their own WS8 call; keep their donor attempt off the disk.
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback", return_value=None),
        ):
            ws8.side_effect = lambda *a, **kw: seen.append(kw.get("kallsyms_sink"))
            Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"})),
            )

        assert seen == [None]
        # Deferred: the leg only pays for the scan once it knows it has types,
        # and `_ws8_structural_recovery` is stubbed out here, so nothing scanned.
        scan.assert_not_called()

    def test_a_self_scan_anchors_on_the_unparseable_btf_blobs(self) -> None:
        """A blob that will not parse is still a blob at a known .rodata offset.

        On ARM64 with full physical KASLR that beats every banner copy in the
        dump, so the blobs go in as hints even though the parse failed.

        They go in as `BTFHint`s, not offsets (R162): `KallsymsScanner` caps
        the hint list at `MAX_BTF_HINTS` and ranks kernel-sized blobs first
        before it does, and the hint carries the size that decides the rank.
        Handing over offsets is how this leg truncated in confidence order and
        dropped the vmlinux blob behind a handful of eBPF program BTFs. Banner
        hints are still offsets -- there is nothing to rank one banner copy
        against another by.
        """
        result = PipelineResult()
        result.scan_results.extend([_banner_result(), _btf_result()])

        with patch("pakunoda.pipeline_stages.ws8.extract_and_deshift_kallsyms") as scan:
            scan.return_value = no_kallsyms()
            ws8_leg._ws8_symbol_table(
                _mock_dump_context(),
                X86_64,
                PakunodaConfig(arch="x86_64"),
                result,
                None,
            )

        scan.assert_called_once()
        assert scan.call_args.args[3] == [_banner_result().offset]
        assert scan.call_args.args[4] == [btf_hint(_btf_result())]
