"""The pipeline's recovery from BTF candidates that will not parse.

Layer 2: when no kernel-sized candidate parses, re-scan exhaustively past the
offsets already tried -- unless the banner names a kernel older than BTF.
Layer 3: when nothing parses even then, run the no-BTF legs instead of aborting.
"""

from __future__ import annotations

import dataclasses
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.errors import ParseError
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import no_btf as no_btf_stage
from pakunoda.pipeline_stages import ws8_leg
from pakunoda.pipeline_stages.btf import (
    _btf_parse_needs_rescan,
    _btf_results_after_rescan,
    _kernel_predates_btf,
)
from pakunoda.profile_selector import _scan_live_kallsyms
from tests.conftest import banner_result as _banner_result
from tests.conftest import btf_result as _btf_result
from tests.conftest import kallsyms_result as _kallsyms_result
from tests.conftest import mock_dump_context as _mock_dump_context
from tests.conftest import mock_type_store as _mock_type_store
from tests.conftest import mock_type_table as _mock_type_table

if TYPE_CHECKING:
    from collections.abc import Iterator

_BAD = dataclasses.replace(_btf_result(offset=0x100_0000), data=b"bad blob")
_GOOD = dataclasses.replace(_btf_result(offset=0x200_0000), data=b"good blob")
_TINY = _btf_result(offset=0x300_0000, total_size=64)
_UNREADABLE = dataclasses.replace(_btf_result(offset=0x400_0000), data=None)


class _Run:
    """One staged `Pipeline.run` with the scanners and parser mocked."""

    def __init__(self, stack: ExitStack, banner_version: str) -> None:
        def mock(target: str) -> MagicMock:
            return stack.enter_context(patch(target))

        mock("pakunoda.pipeline.MemoryDump").return_value = _mock_dump_context()
        mock(
            "pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner"
        ).return_value.scan.return_value = [_banner_result(version=banner_version)]
        mock(
            "pakunoda.pipeline_stages.discovery_wave.DTBScanner"
        ).return_value.can_run.return_value = False
        self.btf_scanner = mock("pakunoda.pipeline_stages.btf.BTFScanner")
        self.parser = mock("pakunoda.pipeline_stages.btf.BTFParser").return_value

    def run(self, config: PakunodaConfig | None = None) -> PipelineResult:
        return Pipeline().run(Path("/fake/dump.raw"), config or PakunodaConfig(arch="x86_64"))


@pytest.fixture
def stack() -> Iterator[ExitStack]:
    with ExitStack() as s:
        yield s


class TestRescanFindsAParseableCandidate:
    def test_the_extraction_uses_the_rescanned_btf(self, stack: ExitStack) -> None:
        staged = _Run(stack, banner_version="7.0.12")
        staged.btf_scanner.return_value.scan.side_effect = [[_BAD], [_GOOD]]
        table = _mock_type_table()
        staged.parser.parse.side_effect = [ParseError("decoy"), table]
        kallsyms = stack.enter_context(patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner"))
        kallsyms.return_value.can_run.return_value = True
        kallsyms.return_value.scan.return_value = [_kallsyms_result()]
        generator = stack.enter_context(patch("pakunoda.pipeline.ISFGenerator"))
        generator.return_value.generate.return_value = _mock_type_store()
        stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.emit.validate_isf",
                return_value=ValidationResult(is_valid=True),
            )
        )
        no_btf_legs = stack.enter_context(patch.object(no_btf_stage, "_run_no_btf_legs"))

        result = staged.run()

        assert result.success, result.errors
        rescan_options = staged.btf_scanner.call_args_list[1].kwargs
        assert rescan_options["exhaustive"] is True
        assert rescan_options["exclude_offsets"] == frozenset({_BAD.offset})
        assert [c.args[0] for c in staged.parser.parse.call_args_list] == [
            _BAD.data,
            _GOOD.data,
        ]
        assert generator.call_args.kwargs["btf_table"] is table
        assert any("found 1 new candidate" in w for w in result.warnings)
        no_btf_legs.assert_not_called()
        # The decoy that failed must not anchor the kallsyms search.
        hints = kallsyms.call_args.kwargs["btf_phys_hints"]
        assert [hint.offset for hint in hints] == [_GOOD.offset]


class TestVersionGate:
    @pytest.mark.parametrize(
        ("banner_version", "scans"),
        [("3.10.0-1062.el7.x86_64", 1), ("4.18.0-193.el8.x86_64", 2)],
        ids=["centos7-skips", "rhel8-backport-rescans"],
    )
    def test_only_a_kernel_older_than_4_18_skips_the_rescan(
        self, stack: ExitStack, banner_version: str, scans: int
    ) -> None:
        staged = _Run(stack, banner_version=banner_version)
        staged.btf_scanner.return_value.scan.side_effect = [[_BAD], []]
        staged.parser.parse.side_effect = ParseError("decoy")
        stack.enter_context(patch.object(no_btf_stage, "_run_no_btf_legs", return_value=False))

        result = staged.run()

        assert staged.btf_scanner.call_count == scans
        assert any("re-scan" in w for w in result.warnings) is (scans == 2)


class TestNoKernelSizedCandidateIsNotRescanned:
    def test_a_failed_tiny_candidate_alone_does_not_rescan(self, stack: ExitStack) -> None:
        """The first scan already ran its blind sweep; repeating it is waste."""
        staged = _Run(stack, banner_version="7.0.12")
        staged.btf_scanner.return_value.scan.return_value = [_TINY]
        staged.parser.parse.side_effect = ParseError("ebpf noise")
        stack.enter_context(patch.object(no_btf_stage, "_run_no_btf_legs", return_value=False))

        result = staged.run()

        assert staged.btf_scanner.call_count == 1
        assert not any("re-scan" in w for w in result.warnings)


class TestAllBtfFailsFallsThrough:
    def test_the_no_btf_legs_run_and_reach_kallsyms(self, stack: ExitStack) -> None:
        staged = _Run(stack, banner_version="7.0.12")
        staged.btf_scanner.return_value.scan.side_effect = [[_BAD], []]
        staged.parser.parse.side_effect = ParseError("decoy")
        no_btf_legs = stack.enter_context(
            patch.object(
                no_btf_stage,
                "_run_no_btf_legs",
                autospec=True,
                side_effect=no_btf_stage._run_no_btf_legs,
            )
        )
        live_kallsyms = stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.no_btf._scan_live_kallsyms",
                side_effect=_scan_live_kallsyms,
            )
        )
        stack.enter_context(
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback", return_value=None)
        )

        result = staged.run()

        no_btf_legs.assert_called_once()
        live_kallsyms.assert_called_once()
        assert any("found 0 new candidate" in w for w in result.warnings)
        assert any(f"{_BAD.offset:#x} corrupted" in w for w in result.warnings)
        assert "All BTF candidates failed to parse and recovery failed" in result.errors

    def test_ws8_is_tried_exactly_once_with_research_enabled(self, stack: ExitStack) -> None:
        """The parse-failure branch runs WS8 itself; the legs must not repeat it."""
        staged = _Run(stack, banner_version="7.0.12")
        staged.btf_scanner.return_value.scan.side_effect = [[_BAD], []]
        staged.parser.parse.side_effect = ParseError("decoy")
        ws8 = stack.enter_context(patch.object(ws8_leg, "_try_ws8_recovery", return_value=False))
        stack.enter_context(patch("pakunoda.research.runner.run_research", return_value=[]))
        stack.enter_context(
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback", return_value=None)
        )

        result = staged.run(
            PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"field_prober"}))
        )

        ws8.assert_called_once()
        assert "All BTF candidates failed to parse and recovery failed" in result.errors

    def test_a_recovering_leg_ends_the_run_without_the_error(self, stack: ExitStack) -> None:
        staged = _Run(stack, banner_version="7.0.12")
        staged.btf_scanner.return_value.scan.side_effect = [[_BAD], []]
        staged.parser.parse.side_effect = ParseError("decoy")
        stack.enter_context(patch.object(no_btf_stage, "_run_no_btf_legs", return_value=True))

        result = staged.run()

        assert not any("All BTF candidates failed" in e for e in result.errors)


class TestRescanGuard:
    def test_healthy_parse_with_a_failed_tiny_candidate_does_not_rescan(self) -> None:
        parsed = [(_GOOD, _mock_type_table(), 5)]
        assert not _btf_parse_needs_rescan([_GOOD, _TINY], parsed)

    def test_no_failure_does_not_rescan(self) -> None:
        assert not _btf_parse_needs_rescan([], [])
        assert not _btf_parse_needs_rescan([_TINY], [(_TINY, _mock_type_table(), 0)])

    def test_a_failure_with_only_a_tiny_parse_rescans(self) -> None:
        parsed = [(_TINY, _mock_type_table(), 0)]
        assert _btf_parse_needs_rescan([_BAD, _TINY], parsed)

    def test_failed_tiny_candidates_alone_do_not_rescan(self) -> None:
        assert not _btf_parse_needs_rescan([_TINY], [])

    def test_an_unreadable_kernel_sized_candidate_counts_as_unparsed(self) -> None:
        assert _btf_parse_needs_rescan([_UNREADABLE], [])
        assert _btf_parse_needs_rescan([_UNREADABLE, _TINY], [(_TINY, _mock_type_table(), 0)])

    @pytest.mark.parametrize(
        ("version", "predates"),
        [
            ("3.10.0-1062.el7.x86_64", True),
            ("4.17.19", True),
            ("4.18.0-193.el8.x86_64", False),
            ("4.19.0", False),
            ("5.2.0", False),
            ("7.0.12", False),
            ("", False),
            (None, False),
        ],
    )
    def test_kernel_predates_btf(self, version: str | None, predates: bool) -> None:
        assert _kernel_predates_btf(version) is predates


class TestResultsAfterRescan:
    def test_failed_tried_candidates_are_dropped_and_confidence_order_kept(
        self,
    ) -> None:
        tiny = dataclasses.replace(_TINY, confidence=0.5)
        fresh_low = dataclasses.replace(_GOOD, confidence=0.6)
        fresh_high = dataclasses.replace(_GOOD, offset=0x500_0000, confidence=0.9)
        parsed = [(tiny, _mock_type_table(), 0)]

        kept = _btf_results_after_rescan([_BAD, tiny, _UNREADABLE], parsed, [fresh_low, fresh_high])

        assert kept == [fresh_high, fresh_low, tiny]
