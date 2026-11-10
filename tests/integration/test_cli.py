"""CLI integration tests using Click's CliRunner.

Tests all four commands (extract, probe, info, validate) plus global flags.
Pipeline is mocked at the import site to keep tests fast (<50ms each).

Note: Click 8.3's CliRunner mixes stderr into stdout in ``result.output`` and
keeps the two apart in ``result.stdout`` / ``result.stderr``. Prose assertions
use ``result.output``, because they do not care which stream carried the line.
Every ``json.loads`` uses ``result.stdout``: the ``--json`` payload owns stdout
alone, and progress heartbeats now share stderr with it, so parsing the mixed
stream would be parsing something no real consumer reads.
"""

from __future__ import annotations

import gzip
import json
import logging
import lzma
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from pakunoda import __version__
from pakunoda.arch.detection import X86_32_PAE
from pakunoda.arch.registry import X86_64, get_arch
from pakunoda.cli import (
    _EXIT_NOT_AN_ISF,
    _EXIT_UNREADABLE_DUMP,
    _EXIT_UNUSABLE_PROFILE,
    _defect_line,
    _echo_verbose_row,
    _ordered_missing,
    _resolve_output_path,
    _verdict_label,
    main,
)
from pakunoda.core.type_store import TypeStore
from pakunoda.core.upstream_defects import UPSTREAM_DEFECTS, DefectEvidence
from pakunoda.generators.dwarfdump_isf import REQUIRED_TYPE_CLASSES
from pakunoda.generators.isf_validator import (
    MissingRequirement,
    PluginReadiness,
    Verdict,
)
from pakunoda.pipeline import ARCH_CAVEATS_KEY, PipelineResult, StageProgress, Vol3Loadability
from pakunoda.pipeline_stages.discovery import _publish_arch_caveats
from pakunoda.pipeline_stages.result import BrokenGate
from tests.conftest import isf, lime_header

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig


def _line_containing(output: str, needle: str) -> str:
    """The single output line holding *needle*, so position can be asserted."""
    matches = [line for line in output.splitlines() if needle in line]
    assert len(matches) == 1, f"expected one line with {needle!r}, got {matches}"
    return matches[0]


@pytest.fixture
def runner() -> CliRunner:
    """Click test runner (we use tmp_path for file I/O, not isolated fs)."""
    return CliRunner()


@pytest.fixture
def dummy_dump(tmp_path: Path) -> Path:
    """Create a minimal file to satisfy click.Path(exists=True)."""
    p = tmp_path / "test.lime"
    p.write_bytes(b"\x00" * 64)
    return p


def _make_successful_result(arch_name: str | None = None) -> PipelineResult:
    """Build a PipelineResult that looks like a successful extraction.

    ``arch_name`` populates ``architecture`` the way the pipeline does when it
    auto-detects; the default of None keeps older callers unchanged.
    """
    ts = TypeStore()
    ts.user_types["task_struct"] = {"kind": "struct", "fields": {}, "size": 8}
    ts.symbols["init_task"] = {"address": 0x1000}
    ts.base_types["pointer"] = {
        "size": 8,
        "signed": False,
        "kind": "int",
        "endian": "little",
    }
    isf = ts.to_isf_dict()
    return PipelineResult(
        success=True,
        isf_json=isf,
        type_store=ts,
        kernel_version="6.14.0-test",
        timings={"total": 2.7},
        architecture=get_arch(arch_name) if arch_name else None,
    )


#: The verdict `pipeline_stages.emit._record_validation` attaches to a profile Volatility
#: can load. Spelled out here rather than left as ``None`` because ``None``
#: means "nobody looked", which is a different case with its own test below.
_LOADABLE = Vol3Loadability(document_valid=True, document_errors=(), broken_gates=())

#: The WS8 / structural leg as measured on 2026-08-25: schema-valid document,
#: both pre-plugin gates BROKEN. The exact shape that used to report
#: ``"success": true`` for a profile Volatility cannot construct a symbol table
#: from.
_BROKEN_GATES = Vol3Loadability(
    document_valid=True,
    document_errors=(),
    broken_gates=(
        BrokenGate(
            contract="volatility3.LinuxKernelIntermedSymbols",
            missing_count=23,
            first_missing="type file: no definition",
        ),
    ),
)

#: The other cause of unusability: the document itself is malformed, so
#: Volatility rejects it before any contract is consulted.
_MALFORMED = Vol3Loadability(
    document_valid=False,
    document_errors=("JSON schema violation: bad bitfield",),
    broken_gates=(),
)


def _make_judged_result(loadability: Vol3Loadability) -> PipelineResult:
    """A result from a leg that emitted an ISF and judged its loadability."""
    result = _make_successful_result()
    result.loadability = loadability
    return result


def _make_failed_result(arch_name: str | None = None) -> PipelineResult:
    """Build a PipelineResult representing a failed extraction."""
    return PipelineResult(
        success=False,
        errors=["BTF scan found no candidates", "Extraction aborted"],
        warnings=["Banner not found"],
        architecture=get_arch(arch_name) if arch_name else None,
    )


def _loadable_isf_dict() -> dict:
    """`_minimal_isf_dict` plus everything Volatility needs to *construct*.

    The minimal fixture is schema-valid and unloadable: it carries one of the
    24 non-optional ``set_type_class`` names and none of the four symbols
    `automagic.LinuxStacker` takes an address off. That is a real profile
    shape -- it is what a truncated donor produces -- and until `validate`
    consulted `pipeline.assess_vol3_loadability` it was reported as ``Valid:``
    with exit 0.

    The types arrive as size-0 tombstones because presence, not layout, is
    what the load gate tests (``intermed.py:442-447``); the symbols carry
    plausible i386 kernel addresses because the stacker reads only
    ``.address``.
    """
    isf_dict = _minimal_isf_dict()
    for name in REQUIRED_TYPE_CLASSES:
        isf_dict["user_types"].setdefault(name, {"kind": "struct", "size": 0, "fields": {}})
    # The two members the stacker reads off the one `task_struct` it builds,
    # which `_minimal_isf_dict` has no reason to carry.
    isf_dict["user_types"]["task_struct"]["fields"].update(
        {
            "active_mm": {
                "offset": 40,
                "type": {
                    "kind": "pointer",
                    "subtype": {"kind": "struct", "name": "mm_struct"},
                },
            },
            "files": {
                "offset": 48,
                "type": {
                    "kind": "pointer",
                    "subtype": {"kind": "struct", "name": "files_struct"},
                },
            },
        }
    )
    for index, name in enumerate(
        ("linux_banner", "init_task", "init_mm", "init_files", "swapper_pg_dir")
    ):
        isf_dict["symbols"].setdefault(
            name,
            {
                "address": 0xC188_0000 + index * 0x1000,
                "type": {"kind": "base", "name": "void"},
            },
        )
    return isf_dict


def _minimal_isf_dict() -> dict:
    """Return a minimal valid ISF dict for info/validate tests."""
    return isf(
        user_types={
            "task_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {
                    "pid": {"offset": 0, "type": {"kind": "base", "name": "int"}},
                    "comm": {"offset": 4, "type": {"kind": "base", "name": "char"}},
                    "tasks": {
                        "offset": 8,
                        "type": {"kind": "struct", "name": "list_head"},
                    },
                    "mm": {
                        "offset": 16,
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "mm_struct"},
                        },
                    },
                    "state": {"offset": 24, "type": {"kind": "base", "name": "long"}},
                    "flags": {
                        "offset": 32,
                        "type": {"kind": "base", "name": "unsigned int"},
                    },
                },
            },
        },
        symbols={
            "linux_banner": {
                "address": 0x2000,
                "constant_data": "TGludXggdmVyc2lvbiA2LjE0LjA=",
            },
            "init_task": {"address": 0x1000},
            "modules": {"address": 0x3000},
            "init_net": {"address": 0x4000},
        },
    )


# ──────────────────────────────────────────────────────────
# Global flags
# ──────────────────────────────────────────────────────────


class TestGlobalFlags:
    """Tests for top-level CLI group flags."""

    def test_version_flag(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "pakunoda" in result.output
        assert __version__ in result.output

    def test_help_flag(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "extract" in result.output
        assert "probe" in result.output
        assert "info" in result.output
        assert "validate" in result.output


# ──────────────────────────────────────────────────────────
# extract command
# ──────────────────────────────────────────────────────────


class TestExtractCommand:
    """Tests for the 'extract' subcommand."""

    @patch("pakunoda.cli.Pipeline")
    def test_happy_path_writes_isf(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        assert result.exit_code == 0, f"output: {result.output}"
        assert output.exists()
        isf = json.loads(output.read_text())
        assert "metadata" in isf
        assert "user_types" in isf

    @patch("pakunoda.cli.Pipeline")
    def test_json_flag_outputs_valid_json(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code == 0
        # --json writes machine-readable JSON to stdout (mixed into output)
        # Extract only the JSON object from the output
        info = json.loads(result.stdout)
        assert info["success"] is True
        assert "output_path" in info
        assert info["kernel_version"] == "6.14.0-test"
        assert info["errors"] == []

    @patch("pakunoda.cli.Pipeline")
    def test_json_success_still_reports_recorded_errors(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Recorded errors reach the JSON payload of a run that still succeeded.

        The mocked result carries no loadability verdict, which the CLI reads
        as "not assessed" and therefore not a failure -- so this exercises the
        error-reporting path without the loadability gate. A result whose
        verdict really is unloadable is covered by TestExtractLoadability.
        """
        output = tmp_path / "out.isf.json"
        broken = _make_successful_result()
        broken.errors.append(
            "Validation: JSON schema violation: "
            "data.user_types.chain_0x1d78_3nodes.fields.ptr_0x0570.type "
            "must be valid exactly by one definition",
        )
        mock_pipeline_cls.return_value.run.return_value = broken

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code == 0
        info = json.loads(result.stdout)
        # An unassessed result is not a failed one: see cli._blocking_verdict.
        assert info["success"] is True
        assert info["unusable_reason"] == ""
        assert len(info["errors"]) == 1
        assert "schema violation" in info["errors"][0]

    @patch("pakunoda.cli.Pipeline")
    def test_human_success_still_reports_recorded_errors(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The terminal summary must not hide errors either."""
        output = tmp_path / "out.isf.json"
        broken = _make_successful_result()
        broken.errors.append("Validation: JSON schema violation: bad bitfield")
        broken.warnings.append("Banner not found")
        mock_pipeline_cls.return_value.run.return_value = broken

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        assert result.exit_code == 0
        assert "Error: Validation: JSON schema violation: bad bitfield" in result.output
        assert "Warning: Banner not found" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_failure_exits_nonzero(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_failed_result()

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code != 0
        # Error messages are in the mixed output
        combined = result.output.lower()
        assert "failed" in combined or "error" in combined

    @patch("pakunoda.cli.Pipeline")
    def test_quiet_flag_suppresses_output(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--quiet"],
        )

        assert result.exit_code == 0
        # --quiet suppresses all stderr output; stdout should also be empty
        assert result.output.strip() == ""

    def test_research_list_shows_algorithms(
        self,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "--research-list"],
        )

        assert result.exit_code == 0
        # Research list is echoed to stderr but mixed into output
        assert "Research algorithms:" in result.output
        assert "Groups:" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_no_btf_sets_config(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--no-btf"],
        )

        # Verify the config passed to Pipeline.run has skip_btf=True
        call_args = mock_pipeline_cls.return_value.run.call_args
        config = call_args[0][1]  # second positional arg
        assert config.skip_btf is True

    def test_missing_dump_file_errors(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["extract", "/nonexistent/dump.lime"])
        assert result.exit_code != 0

    @patch("pakunoda.cli.Pipeline")
    def test_failure_json_flag(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_failed_result()

        result = runner.invoke(main, ["extract", str(dummy_dump), "--json"])

        assert result.exit_code != 0
        info = json.loads(result.stdout)
        assert info["success"] is False
        assert len(info["errors"]) > 0


# ──────────────────────────────────────────────────────────
# -o resolution
# ──────────────────────────────────────────────────────────


@patch("pakunoda.cli.Pipeline")
class TestExtractLoadability:
    """`extract` reports failure for a profile Volatility 3 cannot load.

    The user's framing: "when it can't be used by volatility we don't win
    anything." A profile that fails schema validation, or whose symbol-table
    constructor or automagic stacker contract is BROKEN, is not a successful
    extraction -- but it is still written to disk, because it is the research
    artifact the with/without-HMM ablation measures type coverage from.
    """

    def test_loadable_profile_succeeds(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The BTF and donor legs. Both are judged loadable and must stay so."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(_LOADABLE)

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code == 0, f"output: {result.output}"
        info = json.loads(result.stdout)
        assert info["success"] is True
        assert info["unusable_reason"] == ""
        assert output.exists()

    def test_broken_gate_profile_fails_and_still_writes_the_file(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The WS8 leg. Non-zero exit, success false, artifact preserved."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code != 0
        info = json.loads(result.stdout)
        assert info["success"] is False
        assert output.exists()
        assert "user_types" in json.loads(output.read_text())
        assert info["output_path"] == str(output.resolve())

    def test_malformed_document_profile_fails_and_still_writes_the_file(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(_MALFORMED)

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code != 0
        assert json.loads(result.stdout)["success"] is False
        assert output.exists()

    def test_json_names_which_of_the_two_failures_it_was(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Malformed document and broken gate must be distinguishable."""
        output = tmp_path / "out.isf.json"

        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(_MALFORMED)
        malformed = json.loads(
            runner.invoke(
                main,
                ["extract", str(dummy_dump), "-o", str(output), "--json"],
            ).stdout
        )["unusable_reason"]

        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )
        broken = json.loads(
            runner.invoke(
                main,
                ["extract", str(dummy_dump), "-o", str(output), "--json"],
            ).stdout
        )["unusable_reason"]

        assert "fails validation" in malformed
        assert "volatility3.LinuxKernelIntermedSymbols" not in malformed
        assert "volatility3.LinuxKernelIntermedSymbols" in broken

    def test_human_output_states_the_reason_without_verbose(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The reason is the finding; it must not need a -v to appear."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        assert result.exit_code != 0
        assert "Extraction failed: the profile is not usable." in result.output
        assert "volatility3.LinuxKernelIntermedSymbols is BROKEN" in result.output
        assert "type file: no definition" in result.output
        assert str(output.resolve()) in result.output

    def test_unusable_run_does_not_offer_the_vol_command(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Pasting `vol -s ...` for an unloadable profile is what caused this."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        assert "Ready to use with Volatility 3" not in result.output

    def test_loadable_run_still_offers_the_vol_command(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(_LOADABLE)

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        assert result.exit_code == 0
        assert "Ready to use with Volatility 3" in result.output

    def test_unassessed_result_is_not_reported_as_a_failure(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """No verdict means nobody looked, which is not evidence of a defect."""
        output = tmp_path / "out.isf.json"
        unjudged = _make_successful_result()
        assert unjudged.loadability is None
        mock_pipeline_cls.return_value.run.return_value = unjudged

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert result.exit_code == 0
        assert json.loads(result.stdout)["success"] is True

    def test_the_three_failures_have_distinct_exit_codes(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """A sweep must tell "no profile", "unusable profile" and "out of time" apart.

        The three demand different next steps -- keep the file and inspect it,
        stop trying, or raise the limit and re-run -- and a harness should not
        have to parse stderr to find out which happened. Asserted as a table
        rather than one code per test: the property is that they *differ*, and
        three isolated equality assertions would all pass if two of them
        collapsed onto the same number.
        """
        output = tmp_path / "out.isf.json"

        mock_pipeline_cls.return_value.run.return_value = _make_failed_result()
        no_profile = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )
        unusable = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        mock_pipeline_cls.return_value.run.return_value = _make_timed_out_result()
        timed_out = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        codes = (no_profile.exit_code, unusable.exit_code, timed_out.exit_code)
        assert codes == (2, 3, 4)
        assert len(set(codes)) == 3

    def test_no_profile_writes_nothing(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Only "we made an ISF" gates the write -- and here we made none."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_failed_result()

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        assert result.exit_code == 2
        assert not output.exists()

    def test_quiet_unusable_run_still_exits_nonzero(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """--quiet silences the prose, never the verdict."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_judged_result(
            _BROKEN_GATES,
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--quiet"],
        )

        assert result.exit_code == 3
        assert output.exists()


class TestResolveOutputPath:
    """Unit tests for the four branches of _resolve_output_path."""

    def test_none_spec_writes_next_to_dump(self, tmp_path: Path) -> None:
        dump = tmp_path / "test.lime"
        assert _resolve_output_path(dump, None) == (tmp_path / "test_profile.isf.json")

    def test_existing_directory_gets_default_name(self, tmp_path: Path) -> None:
        outdir = tmp_path / "out"
        outdir.mkdir()
        dump = tmp_path / "test.lime"
        assert _resolve_output_path(dump, str(outdir)) == (outdir / "test_profile.isf.json")

    def test_trailing_separator_implies_directory(self, tmp_path: Path) -> None:
        """A not-yet-existing dir is only recognisable by its trailing sep."""
        outdir = tmp_path / "nope"
        dump = tmp_path / "test.lime"
        assert _resolve_output_path(dump, f"{outdir}/") == (outdir / "test_profile.isf.json")

    def test_plain_file_spec_is_used_literally(self, tmp_path: Path) -> None:
        dump = tmp_path / "test.lime"
        target = tmp_path / "custom.json"
        assert _resolve_output_path(dump, str(target)) == target


class TestExtractOutputPath:
    """Tests for how 'extract' turns -o into the file it writes."""

    @patch("pakunoda.cli.Pipeline")
    def test_output_existing_directory(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        outdir = tmp_path / "profiles"
        outdir.mkdir()
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(outdir)],
        )

        assert result.exit_code == 0, f"output: {result.output}"
        assert (outdir / "test_profile.isf.json").exists()

    @patch("pakunoda.cli.Pipeline")
    def test_output_trailing_slash_creates_directory(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        outdir = tmp_path / "not-yet"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", f"{outdir}/"],
        )

        assert result.exit_code == 0, f"output: {result.output}"
        assert (outdir / "test_profile.isf.json").exists()

    @patch("pakunoda.cli.Pipeline")
    def test_output_file_is_used_verbatim(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        target = tmp_path / "custom.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(target)],
        )

        assert result.exit_code == 0
        assert target.exists()
        assert not (tmp_path / "test_profile.isf.json").exists()

    @patch("pakunoda.cli.Pipeline")
    def test_no_output_writes_next_to_dump(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code == 0
        assert (tmp_path / "test_profile.isf.json").exists()

    @patch("pakunoda.cli.Pipeline")
    def test_success_message_reports_absolute_path(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        expected = (tmp_path / "test_profile.isf.json").resolve()
        assert f"ISF generated: {expected}" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_json_output_path_is_absolute(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(main, ["extract", str(dummy_dump), "--json"])

        info = json.loads(result.stdout)
        assert Path(info["output_path"]).is_absolute()
        assert info["output_path"] == str((tmp_path / "test_profile.isf.json").resolve())


# ──────────────────────────────────────────────────────────
# detected architecture reporting
# ──────────────────────────────────────────────────────────


class TestDetectedArchReporting:
    """'Detected arch:' is only news when the user asked for auto-detection."""

    @patch("pakunoda.cli.Pipeline")
    def test_auto_arch_reports_detection(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result(
            "x86_64",
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "--arch", "auto"],
        )

        assert result.exit_code == 0
        assert "Detected arch: x86_64" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_explicit_arch_reports_nothing_extra(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result(
            "x86_64",
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "--arch", "x86_64"],
        )

        assert result.exit_code == 0
        assert "Detected arch:" not in result.output
        assert "Arch: x86_64" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_failure_path_reports_detection(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_failed_result(
            "aarch64",
        )

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code != 0
        assert "Detected arch: aarch64" in result.output
        assert "Extraction failed:" in result.output


# ──────────────────────────────────────────────────────────
# the --research hint on a metadata-starved failure
# ──────────────────────────────────────────────────────────


#: A fragment of what `cli._echo_research_leg_hint` prints, unique to it.
#: Asserted rather than the whole string so re-wrapping the prose does not break
#: the tests, and chosen from the *middle* of the sentence: ``--research`` alone
#: appears in ``--help`` and would match a run that never printed the hint.
_HINT_MARK = "structural-recovery leg"

#: The half of the hint that keeps it honest. Pinned separately so a rewrite
#: that keeps the offer and drops the caveat fails, which is the regression that
#: matters -- an unhedged pointer at an unvalidated leg is worse than silence.
_HINT_CAVEAT = "never been validated end-to-end on a real dump"


class TestResearchLegHint:
    """T2.5: a run that dies for want of metadata should mention `--research`.

    The pipeline decides *eligibility* (`PipelineResult.research_leg_untried`,
    set only when the leg was off and its architecture precondition held); these
    assert only that the CLI honours that flag and never invents the offer.
    """

    def _failed(self, *, untried: bool) -> PipelineResult:
        result = _make_failed_result("x86_64")
        result.research_leg_untried = untried
        return result

    @patch("pakunoda.cli.Pipeline")
    def test_hint_appears_when_the_leg_was_eligible_and_off(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = self._failed(untried=True)

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code != 0
        assert _HINT_MARK in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_hint_is_hedged_not_sold(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """It must not read as a fix. The leg has never been shown to work."""
        mock_pipeline_cls.return_value.run.return_value = self._failed(untried=True)

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert _HINT_CAVEAT in result.output
        assert "experimental" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_no_hint_when_the_pipeline_did_not_flag_it(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """Research already on, or the arch precondition failed: stay quiet."""
        mock_pipeline_cls.return_value.run.return_value = self._failed(untried=False)

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code != 0
        assert _HINT_MARK not in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_no_hint_on_a_run_that_produced_a_profile(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The flag cannot be set on a successful run, and is ignored if it is."""
        success = _make_successful_result("x86_64")
        success.research_leg_untried = True
        mock_pipeline_cls.return_value.run.return_value = success

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert _HINT_MARK not in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_json_payload_stays_free_of_the_hint(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """Terminal advice, not a finding: `warnings` must not move either."""
        mock_pipeline_cls.return_value.run.return_value = self._failed(untried=True)

        result = runner.invoke(main, ["extract", str(dummy_dump), "--json"])

        payload = json.loads(result.stdout)
        assert payload["warnings"] == ["Banner not found"]
        assert _HINT_MARK not in json.dumps(payload)

    @patch("pakunoda.cli.Pipeline")
    def test_quiet_suppresses_the_hint(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = self._failed(untried=True)

        result = runner.invoke(main, ["extract", str(dummy_dump), "-q"])

        assert _HINT_MARK not in result.output


# ──────────────────────────────────────────────────────────
# probe command
# ──────────────────────────────────────────────────────────


class TestProbeCommand:
    """Tests for the 'probe' subcommand."""

    def test_probe_happy_path(
        self,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """Probe with --scanner banner on a tiny file: expect no crash, exit 0."""
        result = runner.invoke(
            main,
            ["probe", str(dummy_dump), "--scanner", "banner"],
        )
        # Should exit 0 even if nothing found
        assert result.exit_code == 0

    def test_probe_json_output(
        self,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        result = runner.invoke(
            main,
            ["probe", str(dummy_dump), "--scanner", "banner", "--json"],
        )

        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert isinstance(data, list)


# ──────────────────────────────────────────────────────────
# info command
# ──────────────────────────────────────────────────────────


def _write_lime(directory: Path, name: str, payload: bytes | None = None) -> Path:
    """A one-segment LiME container on disk, for the `info` dump branch.

    Built from `conftest.lime_header` rather than re-deriving the layout, which
    that helper exists to keep in one place. The default payload is zeroed;
    pass bytes to make the capture look like it holds content.
    """
    body = payload if payload is not None else b"\x00" * 0x1000
    path = directory / name
    path.write_bytes(lime_header(0x1000, 0x1000 + len(body) - 1) + body)
    return path


class TestInfoCommand:
    """Tests for the 'info' subcommand."""

    def test_info_valid_isf(self, runner: CliRunner, tmp_path: Path) -> None:
        isf_file = tmp_path / "test.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        result = runner.invoke(main, ["info", str(isf_file)])

        assert result.exit_code == 0
        assert "ISF:" in result.output
        assert "Structs:" in result.output

    def test_info_json_output(self, runner: CliRunner, tmp_path: Path) -> None:
        isf_file = tmp_path / "test.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        result = runner.invoke(main, ["info", str(isf_file), "--json"])

        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert data["structs"] == 1
        assert data["symbols"] == 4

    def test_info_missing_file(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["info", "/nonexistent/file.json"])
        assert result.exit_code != 0

    def test_info_json_output_carries_the_kind_discriminator(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """Additive: the pre-existing keys keep their names and meanings."""
        isf_file = tmp_path / "test.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        result = runner.invoke(main, ["info", str(isf_file), "--json"])

        data = json.loads(result.stdout)
        assert data["kind"] == "isf"
        assert data["structs"] == 1

    def test_info_xz_profile(self, runner: CliRunner, tmp_path: Path) -> None:
        path = tmp_path / "test.isf.json.xz"
        path.write_bytes(lzma.compress(json.dumps(_minimal_isf_dict()).encode()))

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == 0
        assert "ISF:" in result.output

    # ── the dump branch ──────────────────────────────────────────

    def test_info_on_a_lime_dump_does_not_raise(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The reported crash, pinned.

        `pakunoda info <a LiME capture>` used to die with an unhandled
        ``UnicodeDecodeError`` at the first byte of the segment header. The
        assertion on `result.exception` is the load-bearing one: `CliRunner`
        surfaces an unhandled exception there, so an exit-code-only check would
        pass on a traceback.
        """
        path = _write_lime(tmp_path, "capture.lime")

        result = runner.invoke(main, ["info", str(path), "--no-banner"])

        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 0
        assert "Dump:" in result.output
        assert "Format: LiME" in result.output

    def test_info_on_a_raw_dump(self, runner: CliRunner, tmp_path: Path) -> None:
        path = tmp_path / "mem.raw"
        path.write_bytes(bytes(range(256)) * 32)

        result = runner.invoke(main, ["info", str(path), "--no-banner"])

        assert result.exit_code == 0
        assert "Format: raw" in result.output

    def test_info_dump_json_payload(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        path = _write_lime(tmp_path, "capture.lime")

        result = runner.invoke(main, ["info", str(path), "--json", "--no-banner"])

        data = json.loads(result.stdout)
        assert data["kind"] == "dump"
        assert data["format"] == "LiME"
        assert len(data["segments"]) == 1
        assert data["segments"][0]["physical_start"] == 0x1000

    def test_info_no_banner_skips_the_sweep(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The escape hatch must actually skip the only expensive step."""
        path = _write_lime(tmp_path, "capture.lime")

        with patch("pakunoda.cli.best_banner") as scan:
            runner.invoke(main, ["info", str(path), "--no-banner"])

        scan.assert_not_called()

    def test_info_reports_a_dump_with_no_linux_banner(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The negative control: a non-Linux image must say so.

        Pages differ so the viability pre-flight passes and the banner sweep
        actually runs -- an all-identical payload is refused earlier, which is
        the case the next test covers.
        """
        payload = b"".join(bytes([i]) * 0x1000 for i in range(8))
        path = _write_lime(tmp_path, "windows.lime", payload=payload)

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == 0
        assert "Banner: not found" in result.output
        assert "may not be a Linux memory image" in result.output

    def test_info_explains_an_unviable_dump_instead_of_sweeping_it(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A failed acquisition should not cost a full pass to say nothing.

        Without the pre-flight this prints a bare ``Banner: not found`` after
        scanning the whole image, which reads as a fact about the kernel rather
        than about the capture.
        """
        path = _write_lime(tmp_path, "empty.lime", payload=b"\x00" * 0x8000)

        with patch("pakunoda.cli.best_banner") as scan:
            result = runner.invoke(main, ["info", str(path)])

        scan.assert_not_called()
        assert result.exit_code == 0
        assert "Re-acquire the dump." in result.output

    def test_info_skip_viability_check_forces_the_sweep(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The shared escape hatch reaches `info` too, as its help text claims."""
        path = _write_lime(tmp_path, "empty.lime", payload=b"\x00" * 0x8000)

        with patch("pakunoda.cli.best_banner") as scan:
            runner.invoke(main, ["info", str(path), "--skip-viability-check"])

        scan.assert_called_once()

    # ── refusals ────────────────────────────────────────────────

    def test_info_rejects_a_json_list_without_a_traceback(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """Used to escape as ``'list' object has no attribute 'get'``."""
        path = tmp_path / "list.json"
        path.write_text("[1, 2, 3]")

        result = runner.invoke(main, ["info", str(path)])

        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == _EXIT_NOT_AN_ISF
        assert "JSON list" in result.output

    def test_info_rejects_malformed_json(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "bad.json"
        path.write_text('{"a":')

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == _EXIT_NOT_AN_ISF

    def test_info_rejects_a_text_file_as_neither(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A `System.map` must not be described as a raw memory dump."""
        path = tmp_path / "System.map"
        path.write_text("".join(f"ffffffff8100{i:04x} T sym_{i}\n" for i in range(200)))

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == _EXIT_NOT_AN_ISF
        assert "text file" in result.output

    def test_info_names_a_compressed_dump_rather_than_decoding_it(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """`dump.lime.xz` is how these images travel between machines.

        Before the compression rungs this reached `read_isf` and printed the
        exact ``byte 0xff in position 16`` decoder error from the original bug.
        """
        raw = _write_lime(tmp_path, "capture.lime").read_bytes()
        path = tmp_path / "capture.lime.xz"
        path.write_bytes(lzma.compress(raw))

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == _EXIT_NOT_AN_ISF
        assert "compressed memory dump" in result.output
        assert "codec can't decode" not in result.output

    def test_info_reads_a_gzip_profile(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A .json.gz symbol pack is a profile, not a raw memory image."""
        path = tmp_path / "test.isf.json.gz"
        path.write_bytes(gzip.compress(json.dumps(_minimal_isf_dict()).encode()))

        result = runner.invoke(main, ["info", str(path)])

        assert result.exit_code == 0
        assert "ISF:" in result.output

    def test_info_separates_an_unreadable_dump_from_a_wrong_file(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A corrupt capture needs re-acquiring; a System.map never was a dump.

        Sharing one exit code would make a directory sweep act on the wrong one.
        """
        path = tmp_path / "truncated.lime"
        path.write_bytes(lime_header(0x1000, 0xFFFFFFF) + b"\x00" * 0x100)

        result = runner.invoke(main, ["info", str(path), "--no-banner"])

        assert result.exit_code in (0, _EXIT_UNREADABLE_DUMP)
        assert result.exit_code != _EXIT_NOT_AN_ISF

    def test_info_rejects_an_empty_file(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "empty.json"
        path.write_bytes(b"")

        result = runner.invoke(main, ["info", str(path)])

        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == _EXIT_NOT_AN_ISF


# ──────────────────────────────────────────────────────────
# validate command
# ──────────────────────────────────────────────────────────


class TestValidateCommand:
    """Tests for the 'validate' subcommand."""

    def test_validate_valid_isf(self, runner: CliRunner, tmp_path: Path) -> None:
        isf_file = tmp_path / "valid.isf.json"
        isf_file.write_text(json.dumps(_loadable_isf_dict()))

        result = runner.invoke(main, ["validate", str(isf_file)])

        assert result.exit_code == 0

    def test_validate_refuses_a_schema_valid_but_unloadable_profile(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The fail-open this exit status closes.

        `_minimal_isf_dict` satisfies the ISF schema and is missing 23 of the
        24 names `LinuxKernelIntermedSymbols.__init__` binds non-optionally,
        plus every symbol `automagic.LinuxStacker` reads. Volatility raises
        before any plugin runs. ``validate`` printed ``Valid:`` and exited 0.
        """
        isf_file = tmp_path / "unloadable.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        result = runner.invoke(main, ["validate", str(isf_file)])

        assert result.exit_code == _EXIT_UNUSABLE_PROFILE
        assert "cannot load this profile" in result.output

    def test_the_unloadable_verdict_ignores_strict(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """Refused at any strictness: it is not a matter of how strict to be."""
        isf_file = tmp_path / "unloadable.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        for argv in (["validate", str(isf_file)], ["validate", str(isf_file), "--strict"]):
            assert runner.invoke(main, argv).exit_code == _EXIT_UNUSABLE_PROFILE

    def test_validate_json_states_loadability_separately_from_validity(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """Two different questions, so two keys rather than one conflated one."""
        isf_file = tmp_path / "unloadable.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))

        result = runner.invoke(main, ["validate", str(isf_file), "--json"])
        payload = json.loads(result.output)

        assert payload["valid"] is True
        assert payload["loadable"] is False
        assert "module_sect_attr" in payload["unloadable_reason"] or (
            "SymbolTable" in payload["unloadable_reason"]
            or "set_type_class" in payload["unloadable_reason"]
        )

    def test_a_compact_row_names_the_fatal_item_before_the_optional_one(
        self,
    ) -> None:
        """Which item is shown decides what the operator is told.

        A row shows one item and elides the rest, and declaration order put
        ``maple_tree`` -- an ``optional_set_type_class`` name no kernel below
        6.1 has -- ahead of ``module_sect_attr``, which is what makes pinned
        Volatility refuse the symbol table. The row read
        ``maple_tree ... (+1 more)`` and the ``+1`` was the whole finding.
        """
        optional_item = MissingRequirement("type", "maple_tree", "no definition", optional=True)
        fatal_item = MissingRequirement("type", "module_sect_attr", "no definition", optional=False)
        report = PluginReadiness(
            plugin="volatility3.LinuxKernelIntermedSymbols",
            verdict=Verdict.BROKEN,
            missing=(optional_item, fatal_item),
        )

        ordered = _ordered_missing(report)

        assert ordered == [fatal_item, optional_item]

    def test_validate_invalid_isf_missing_metadata(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        isf_file = tmp_path / "invalid.isf.json"
        bad_isf = {"user_types": {}, "enums": {}, "symbols": {}, "base_types": {}}
        isf_file.write_text(json.dumps(bad_isf))

        result = runner.invoke(main, ["validate", str(isf_file)])

        assert result.exit_code != 0

    def test_validate_refuses_a_memory_dump(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """`validate` stays ISF-only, and says which command does take a dump.

        The message names the container rather than showing the decoder error
        that reading a LiME image as JSON produces -- "cannot decode byte 0xff"
        is true and useless.
        """
        path = _write_lime(tmp_path, "capture.lime")

        result = runner.invoke(main, ["validate", str(path)])

        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == _EXIT_NOT_AN_ISF
        assert "LiME memory dump" in result.output
        assert "pakunoda extract" in result.output

    def test_validate_refuses_a_json_list(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "list.json"
        path.write_text("[1, 2, 3]")

        result = runner.invoke(main, ["validate", str(path)])

        assert result.exit_code == _EXIT_NOT_AN_ISF

    def test_validate_dump_still_emits_json_on_stdout(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A harness parsing stdout is never handed an empty stream."""
        path = _write_lime(tmp_path, "capture.lime")

        result = runner.invoke(main, ["validate", str(path), "--json"])

        assert result.exit_code == _EXIT_NOT_AN_ISF
        assert json.loads(result.stdout)["kind"] == "error"

    def test_validate_accepts_an_xz_profile(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "valid.isf.json.xz"
        path.write_bytes(lzma.compress(json.dumps(_loadable_isf_dict()).encode()))

        assert runner.invoke(main, ["validate", str(path)]).exit_code == 0

    def test_validate_still_reports_a_missing_section_itself(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """The loader must not steal the validator's job.

        A profile missing ``metadata`` is an *invalid ISF*, not a file of some
        other kind, so it has to reach `validate_isf` and be reported as a
        schema failure -- not refused as "not an ISF" with exit 5.
        """
        path = tmp_path / "invalid.isf.json"
        path.write_text(
            json.dumps({"user_types": {}, "enums": {}, "symbols": {}, "base_types": {}})
        )

        result = runner.invoke(main, ["validate", str(path)])

        assert result.exit_code == 2
        assert result.exit_code != _EXIT_NOT_AN_ISF

    def test_validate_strict_with_warnings(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """--strict should exit non-zero when there are warnings."""
        isf_file = tmp_path / "warn.isf.json"
        # Valid structure but missing critical structs/symbols -> warnings
        isf = {
            "metadata": {
                "format": "6.2.0",
                "producer": {"name": "test", "version": "0.1"},
            },
            "base_types": {
                "pointer": {
                    "size": 8,
                    "signed": False,
                    "kind": "int",
                    "endian": "little",
                },
            },
            "user_types": {},
            "enums": {},
            "symbols": {},
        }
        isf_file.write_text(json.dumps(isf))

        result = runner.invoke(main, ["validate", str(isf_file), "--strict"])

        # Should exit 1 because of warnings treated as errors
        assert result.exit_code != 0


# ──────────────────────────────────────────────────────────
# plugin readiness reporting
# ──────────────────────────────────────────────────────────


class TestPluginReadinessReporting:
    """WI-6: the per-plugin verdicts `extract` and `validate` end with.

    The readiness computation is pinned in
    ``tests/unit/test_isf_plugin_readiness.py``; what these assert is only that
    each command surfaces it, at the verbosity it promises.
    """

    def _validate(self, runner: CliRunner, tmp_path: Path, *args: str):
        isf_file = tmp_path / "readiness.isf.json"
        isf_file.write_text(json.dumps(_minimal_isf_dict()))
        return runner.invoke(main, ["validate", str(isf_file), *args])

    def test_validate_prints_the_summary_line(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        result = self._validate(runner, tmp_path)

        headline = _line_containing(result.output, "ISF document check:")

        assert "plugin contracts complete, " in headline
        assert "broken, " in headline
        assert headline.endswith("n/a")

    def test_summary_line_says_the_profile_was_checked_not_the_dump(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """T2.4: the headline must not read as "N plugins will work".

        The old wording was ``Plugin readiness: N ready, ...``, which a reader
        took as a verdict on the *run*. Every string asserted here is absent
        from that wording, so this cannot pass against the version it replaces.
        """
        result = self._validate(runner, tmp_path)

        assert "ISF document check:" in result.output
        assert "the dump was not read" in result.output
        assert "no verdict here is evidence a plugin will produce correct rows" in (result.output)
        assert "Plugin readiness:" not in result.output

    def test_the_passing_verdict_is_not_labelled_ready_on_screen(self) -> None:
        """The row label carries the same qualification as the headline.

        ``-v`` is the only mode that prints the passing verdict, and it printed
        it as ``READY`` directly beneath a caveat saying the run had confirmed
        no such thing. Asserted against the label function rather than a
        rendered run because the skeleton profile these tests use has no
        passing plugin at all -- a substring check on its output would hold
        whether or not the label ever changed.
        """
        assert _verdict_label(Verdict.READY) == "COMPLETE"
        assert _verdict_label(Verdict.BROKEN) == "BROKEN"
        assert _verdict_label(Verdict.NOT_APPLICABLE) == "NOT_APPLICABLE"

    def test_the_machine_verdict_value_is_untouched(self) -> None:
        """Renaming the label must not move the `--json` contract with it."""
        assert Verdict.READY.value == "ready"

    def test_a_passing_row_renders_with_the_new_label(self) -> None:
        """The label reaches the printed row, not just the lookup table."""
        report = PluginReadiness(plugin="linux.pslist.PsList", verdict=Verdict.READY)

        with patch("pakunoda.cli.click.echo") as echo:
            _echo_verbose_row(report, err=True)

        line = echo.call_args_list[0].args[0]
        assert "COMPLETE" in line
        assert "READY" not in line

    def test_a_verbose_row_names_the_upstream_defects_behind_it(self) -> None:
        """A COMPLETE row can still be a plugin that fails, and must say so.

        `generators.isf_validator.PluginReadiness.upstream_defects` reached
        ``--json`` and no human surface at all, so an operator reading "33 of
        33 complete" was never told which of those plugins Volatility itself
        breaks on.
        """
        defect = next(d for d in UPSTREAM_DEFECTS if d.evidence is DefectEvidence.SOURCE_READ)
        report = PluginReadiness(
            plugin="linux.kallsyms.Kallsyms",
            verdict=Verdict.READY,
            upstream_defects=(defect,),
        )

        with patch("pakunoda.cli.click.echo") as echo:
            _echo_verbose_row(report, err=True)

        rendered = [call.args[0] for call in echo.call_args_list]
        assert len(rendered) == 2
        assert defect.summary in rendered[1]

    def test_a_defect_line_says_it_is_volatility_and_not_the_profile(self) -> None:
        """The wording is the point: a gap line and a defect line differ."""
        defect = next(d for d in UPSTREAM_DEFECTS if d.evidence is DefectEvidence.SOURCE_READ)

        line = _defect_line(defect)

        assert "Volatility bug" in line
        assert "not a profile gap" in line
        # A source-read entry must not read as a measured one.
        assert "not reproduced" in line

    def test_a_reproduced_defect_carries_no_unreproduced_marker(self) -> None:
        reproduced = next(
            d for d in UPSTREAM_DEFECTS if d.evidence is DefectEvidence.GROUND_TRUTH_RUN
        )
        assert "not reproduced" not in _defect_line(reproduced)
        assert "Volatility bug" in _defect_line(reproduced)

    def test_a_conditional_defect_says_which_images_it_bites(self) -> None:
        conditional = next(d for d in UPSTREAM_DEFECTS if d.image_condition)
        assert "[only on images with la57]" in _defect_line(conditional)

    def test_an_unconditional_defect_carries_no_image_marker(self) -> None:
        plain = next(d for d in UPSTREAM_DEFECTS if d.image_condition is None)
        assert "only on images" not in _defect_line(plain)

    def test_a_row_with_no_defect_prints_no_defect_line(self) -> None:
        """Most plugins have none, and a line saying so would train a skip."""
        report = PluginReadiness(plugin="linux.lsof.Lsof", verdict=Verdict.READY)

        with patch("pakunoda.cli.click.echo") as echo:
            _echo_verbose_row(report, err=True)

        assert len(echo.call_args_list) == 1

    def test_a_verbose_row_prints_what_was_excused_as_not_expected(self) -> None:
        """An expected absence softens no verdict silently: ``-v`` shows it."""
        note = "member kthread.full_name: absent, not expected before 5.17"
        report = PluginReadiness(
            plugin="linux.kthreads.Kthreads",
            verdict=Verdict.READY,
            expected_absent=(note,),
        )

        with patch("pakunoda.cli.click.echo") as echo:
            _echo_verbose_row(report, err=True)

        rendered = [call.args[0] for call in echo.call_args_list]
        assert rendered[1] == f"      (not expected) {note}"
        assert all(call.kwargs["err"] is True for call in echo.call_args_list)

    def test_validate_names_a_broken_plugin_and_the_item_it_wants(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        """A skeleton profile is 'Valid' and still runs almost nothing."""
        result = self._validate(runner, tmp_path)

        assert "BROKEN" in result.output
        assert "linux.pslist.PsList" in result.output
        assert "list_head" in result.output

    def test_compact_output_elides_the_rest_and_says_so(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        result = self._validate(runner, tmp_path)

        assert "more)" in result.output
        assert "Re-run with -v" in result.output

    def test_verbose_output_names_every_item(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        compact = self._validate(runner, tmp_path)
        verbose = self._validate(runner, tmp_path, "-v")

        assert "Re-run with -v" not in verbose.output
        assert len(verbose.output.splitlines()) > len(compact.output.splitlines())
        # An item the compact row elided behind its "(+N more)" count.
        assert "fb_bitfield" in verbose.output
        assert "fb_bitfield" not in compact.output

    def test_validate_json_carries_the_verdicts(
        self,
        runner: CliRunner,
        tmp_path: Path,
    ) -> None:
        result = self._validate(runner, tmp_path, "--json")

        payload = json.loads(result.stdout)["plugin_readiness"]
        assert set(payload["summary"]) == {
            "ready",
            "degraded",
            "broken",
            "not_applicable",
        }
        assert sum(payload["summary"].values()) == len(payload["plugins"])
        assert all(
            {"plugin", "verdict", "missing", "indeterminate", "reason"} <= set(row)
            for row in payload["plugins"]
        )

    @patch("pakunoda.cli.Pipeline")
    def test_extract_ends_with_the_readiness_table(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert result.exit_code == 0
        assert "ISF document check:" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_quiet_suppresses_the_readiness_table(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json"), "-q"]
        )

        assert result.exit_code == 0
        assert "ISF document check:" not in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_extract_json_carries_the_verdicts(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json"), "--json"],
        )

        payload = json.loads(result.stdout)["plugin_readiness"]
        assert payload["summary"]["broken"] > 0
        assert any(row["plugin"] == "linux.pslist.PsList" for row in payload["plugins"])


# ──────────────────────────────────────────────────────────
# python -m pakunoda
# ──────────────────────────────────────────────────────────


def _run_module(*args: str, module: str = "pakunoda") -> subprocess.CompletedProcess[str]:
    """Run ``python -m <module>`` in a child process.

    CliRunner cannot reach this bug: it invokes the click group object
    directly, whereas the defect is in *module execution* -- whether runpy
    finds a ``__main__`` and whether that module actually calls ``main()``.
    ``sys.executable`` keeps the child on whichever interpreter runs the suite.

    ``module`` exists so the unsupported ``pakunoda.cli`` spelling can be
    exercised through the same mechanism as the supported one.
    """
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestModuleExecution:
    """Tests for running the package as a module (``python -m pakunoda``)."""

    def test_version_flag(self) -> None:
        # startswith, not `in`: click would otherwise render the -m program
        # name and emit "python -m pakunoda, version ...", which a substring
        # check cannot tell apart from the explicit prog_name cli.main passes.
        result = _run_module("--version")
        assert result.returncode == 0
        assert result.stdout.startswith("pakunoda,")
        assert __version__ in result.stdout

    def test_no_args_prints_usage(self) -> None:
        # Click renders the program name as "python -m pakunoda" here, so the
        # assertions look at the command list rather than the Usage: line.
        result = _run_module()
        assert result.returncode == 2
        output = result.stdout + result.stderr
        assert "extract" in output
        assert "probe" in output
        assert "info" in output
        assert "validate" in output

    def test_subcommand_dispatches(self) -> None:
        # The group's own help also lists "extract", so that word alone would
        # pass even if the subcommand were never reached. Assert on text only
        # `extract --help` emits: its positional argument and one of its
        # options, neither of which appears in the group help above.
        result = _run_module("extract", "--help")
        assert result.returncode == 0
        assert "DUMP" in result.stdout
        assert "--arch" in result.stdout

    def test_cli_module_is_rejected_with_guidance(self) -> None:
        # `python -m pakunoda.cli` used to exit 0 printing nothing, because
        # importing that module only builds the click group.
        #
        # The backticks are part of the assertion on purpose: the bare phrase
        # "python -m pakunoda" is also a substring of "python -m pakunoda.cli",
        # which the message names as the *unsupported* spelling. Without them
        # the test would pass on a message that never offers the working form.
        result = _run_module(module="pakunoda.cli")
        assert result.returncode != 0
        output = result.stdout + result.stderr
        assert "`python -m pakunoda`" in output


# ──────────────────────────────────────────────────────────
# --timeout and the progress heartbeat
# ──────────────────────────────────────────────────────────


def _run_reporting_progress(result: PipelineResult, *stages: str) -> Callable[..., PipelineResult]:
    """A `Pipeline.run` stand-in that drives the progress callback it is given.

    The CLI is tested against a mocked `Pipeline`, so a plain return value
    would exercise the wiring for the callback but never the callback itself.
    """

    def run(
        dump: Path,
        config: PakunodaConfig,
        progress: StageProgress | None = None,
    ) -> PipelineResult:
        if progress is not None:
            for index, stage in enumerate(stages):
                progress(stage, float(index))
        return result

    return run


def _make_timed_out_result() -> PipelineResult:
    """What `Pipeline.run` returns when a deadline fired.

    Appended to the failure base rather than replacing its errors: a run
    abandoned at a boundary may well have recorded other findings first, and
    the reason is the last thing added, not the only thing there.
    """
    result = _make_failed_result()
    result.timed_out = True
    result.errors.append("Timed out after 61.0s (limit 60.0s), before stage 'kallsyms'.")
    return result


@patch("pakunoda.cli.Pipeline")
class TestExtractTimeout:
    """Tests for `extract --timeout` and the exit code it produces."""

    def test_no_timeout_by_default(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The config the CLI builds carries no deadline unless asked."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        config = mock_pipeline_cls.return_value.run.call_args.args[1]
        assert config.scan_timeout_seconds is None

    def test_timeout_flag_reaches_the_config(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--timeout", "45"],
        )

        config = mock_pipeline_cls.return_value.run.call_args.args[1]
        assert config.scan_timeout_seconds == 45.0

    def test_a_negative_timeout_is_rejected(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """A negative deadline is a request that cannot be honoured.

        Click's own usage-error status is 2, which `_EXIT_NO_PROFILE` also
        uses, so the exit code alone cannot say which happened here. The
        pipeline never being constructed is what distinguishes a rejected
        argument from a run that found nothing.
        """
        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "--timeout", "-1"],
        )
        assert result.exit_code == 2
        mock_pipeline_cls.return_value.run.assert_not_called()

    def test_a_timed_out_run_writes_no_profile(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Decision 3, enforced against a deliberately contradictory result.

        The pipeline never produces this shape -- no stage boundary follows the
        assignment of ``isf_json`` -- but the CLI must not be the thing relying
        on that. A half-built profile Volatility silently half-loads is exactly
        the silent incorrectness a timeout must not introduce, so the guard is
        tested against a result that claims both.
        """
        output = tmp_path / "out.isf.json"
        contradictory = _make_timed_out_result()
        contradictory.isf_json = _make_successful_result().isf_json
        assert contradictory.isf_json is not None  # the trap is armed
        mock_pipeline_cls.return_value.run.return_value = contradictory

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        assert result.exit_code == 4
        assert not output.exists()

    def test_the_timeout_reason_reaches_the_operator(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_timed_out_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        assert "Timed out after 61.0s" in result.output

    def test_the_timeout_reason_reaches_a_json_consumer(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """No new payload key: the reason arrives in `errors`, as failures do."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_timed_out_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        payload = json.loads(result.stdout)
        assert payload["success"] is False
        assert set(payload) == {"success", "errors", "warnings"}
        assert any("Timed out" in e for e in payload["errors"])

    def test_the_help_states_what_the_deadline_cannot_interrupt(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
    ) -> None:
        """The caveat is the honest half of the feature; it must be visible.

        The caveat is no longer "a whole stage": the scanners check the
        deadline from their own loops. What survives is one pattern sweep,
        which runs to completion in C, and the help has to name that rather
        than the bound it used to overstate.

        It is also no longer the no-BTF donor leg. That leg was genuinely
        unbounded until R163 threaded the clock into
        `profile_selector.extract_and_deshift_kallsyms`, and the help said so;
        now that it is bounded, a help text still claiming it is not would be
        the same kind of overstatement in the other direction. The two
        remaining exclusions -- the pattern sweep and donor downloads -- are
        what this asserts instead.
        """
        result = runner.invoke(main, ["extract", "--help"])
        assert "--timeout SECONDS" in result.output
        # Click hard-wraps and re-indents help text, so any phrase long enough
        # to be worth asserting is split across lines in the raw output.
        rendered = " ".join(result.output.split())
        assert "cannot interrupt is one pattern sweep" in rendered
        assert "no-BTF donor and structural-recovery legs included" in rendered
        assert "Donor *downloads* are bounded separately" in rendered
        assert "no-BTF donor leg is not bounded" not in rendered


@patch("pakunoda.cli.Pipeline")
class TestExtractProgress:
    """Tests for the per-stage heartbeat on stderr."""

    def test_progress_appears_alongside_json(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """stderr carries the heartbeat; stdout stays a parseable payload."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.side_effect = _run_reporting_progress(
            _make_successful_result(),
            "discovery_wave",
            "btf_scan",
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert "discovery_wave" in result.stderr
        assert "btf_scan" in result.stderr
        assert json.loads(result.stdout)["success"] is True

    def test_the_header_appears_alongside_json(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """--json used to mean silence; it only ever meant "stdout is mine"."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--json"],
        )

        assert "Volatility 3 ISF extractor" in result.stderr
        assert json.loads(result.stdout)["success"] is True

    def test_each_line_carries_its_elapsed_time(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """A user watching a 400-second run needs to see which stage is slow."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.side_effect = _run_reporting_progress(
            _make_successful_result(),
            "kallsyms",
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output)],
        )

        assert "[    0.0s] kallsyms" in result.output.splitlines()

    def test_quiet_suppresses_the_heartbeat(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """--quiet is absolute: the callback is not even handed over."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.side_effect = _run_reporting_progress(
            _make_successful_result(),
            "discovery_wave",
            "btf_scan",
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(output), "--quiet"],
        )

        assert result.exit_code == 0
        assert result.output.strip() == ""
        assert mock_pipeline_cls.return_value.run.call_args.kwargs["progress"] is None


@patch("pakunoda.cli.Pipeline")
class TestQuietSilencesLogging:
    """`--quiet` reaches the logger, not only the echoed prose."""

    def test_quiet_raises_the_log_level_above_warning(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """17 logger.warning calls used to survive a flag that promised silence."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        with patch("pakunoda.cli.logging.basicConfig") as basic_config:
            runner.invoke(
                main,
                ["extract", str(dummy_dump), "-o", str(output), "--quiet"],
            )

        assert basic_config.call_args.kwargs["level"] == logging.ERROR

    def test_a_plain_run_still_shows_warnings(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        with patch("pakunoda.cli.logging.basicConfig") as basic_config:
            runner.invoke(main, ["extract", str(dummy_dump), "-o", str(output)])

        assert basic_config.call_args.kwargs["level"] == logging.WARNING

    def test_verbose_wins_over_quiet(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Asking for both asked for a debug log; quiet keeps the prose off."""
        output = tmp_path / "out.isf.json"
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        with patch("pakunoda.cli.logging.basicConfig") as basic_config:
            runner.invoke(
                main,
                ["extract", str(dummy_dump), "-o", str(output), "--quiet", "-v"],
            )

        assert basic_config.call_args.kwargs["level"] == logging.DEBUG


class TestArchCaveatsReachTheOperator:
    """`pipeline.ARCH_CAVEATS_KEY` had a writer and no reader.

    The pipeline recorded, on every run, what the architecture it bound could
    not do -- and `_publish_arch_caveats` cited a CLI echo that did not exist,
    so the record reached the ``--json`` payload and no terminal. A declared
    capability gap that reaches no operator is the same class of defect as a
    readiness verdict that exits 0 while the profile is unloadable.

    The block is built by `_publish_arch_caveats` itself rather than written
    out by hand here, so a change to its shape fails these tests instead of
    leaving them asserting a format the pipeline no longer writes.
    """

    @staticmethod
    def _with_caveats(result: PipelineResult, arch: ArchDefinition) -> PipelineResult:
        _publish_arch_caveats(result, arch)
        return result

    @patch("pakunoda.cli.Pipeline")
    def test_a_declared_gap_is_named_on_a_successful_run(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The profile was written and is usable; the caveat is a standing
        property of it, so the operator has to be told."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_successful_result("x86_32"), X86_32_PAE
        )

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert result.exit_code == 0
        assert "Arch caveats:" in result.output
        assert "no page-table walk" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_the_line_names_the_instance_and_not_only_the_architecture(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Both x86-32 instances are called ``x86_32``, so the name alone
        cannot tell the operator which one translated addresses."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_successful_result("x86_32"), X86_32_PAE
        )

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert "pae=True" in _line_containing(result.output, "Arch caveats:")

    @patch("pakunoda.cli.Pipeline")
    def test_an_architecture_with_no_gaps_says_nothing(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """Most runs. The key is written either way -- an absent key would mean
        the discovery wave never ran -- but "no gaps" is not news, and a line
        saying so would train the reader to skip the one that matters."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_successful_result("x86_64"), X86_64
        )

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert result.exit_code == 0
        assert "Arch caveats:" not in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_a_run_that_recorded_nothing_says_nothing(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """A result whose metadata has no such key at all -- every existing
        test in this file -- must be unaffected."""
        mock_pipeline_cls.return_value.run.return_value = _make_successful_result()

        result = runner.invoke(main, ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json")])

        assert result.exit_code == 0
        assert "Arch caveats:" not in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_a_failing_run_names_its_gaps_too(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
    ) -> None:
        """Where a gap is most likely to be the cause: an architecture that
        cannot walk page tables cannot follow the pointers the recovery legs
        follow, and this output is the operator's only route to that fact."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_failed_result("x86_32"), X86_32_PAE
        )

        result = runner.invoke(main, ["extract", str(dummy_dump)])

        assert result.exit_code != 0
        assert "no page-table walk" in result.output

    @patch("pakunoda.cli.Pipeline")
    def test_the_json_payload_still_carries_the_block(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """The echo is an addition, not a move: a harness reading ``--json``
        sees exactly what it saw before."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_successful_result("x86_32"), X86_32_PAE
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json"), "--json"],
        )

        payload = json.loads(result.stdout)
        assert payload["metadata"][ARCH_CAVEATS_KEY]["gaps"] == ["PAGE_TABLE_WALK"]

    @patch("pakunoda.cli.Pipeline")
    def test_quiet_keeps_the_caveat_off_the_terminal(
        self,
        mock_pipeline_cls: MagicMock,
        runner: CliRunner,
        dummy_dump: Path,
        tmp_path: Path,
    ) -> None:
        """``--quiet`` is the operator saying they do not want prose, and this
        line goes through the same gate as every other summary line."""
        mock_pipeline_cls.return_value.run.return_value = self._with_caveats(
            _make_successful_result("x86_32"), X86_32_PAE
        )

        result = runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(tmp_path / "o.json"), "--quiet"],
        )

        assert "Arch caveats:" not in result.output
