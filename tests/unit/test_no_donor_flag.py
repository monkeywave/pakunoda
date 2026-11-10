"""The two run-scoping switches, ``--no-donor`` and ``--offline``.

``--no-donor`` turns off the donor leg of the no-BTF cascade. The load-bearing
property is not that the leg is skipped -- that is one ``if`` -- but that
skipping it does **not** short-circuit the cascade. The donor block sits between
the kallsyms scan and the structural recovery, and it used to be the only path
out of that branch; a guard written as an early return would silently take the
structural leg with it and turn an operator's "do not use a donor" into "do not
try anything".

Every skip assertion here is therefore paired with a control that runs the same
pipeline over the same mocks with the flag off. The control is not padding.
``no_btf_fallback`` was not called is also what a run that never reached the
no-BTF branch at all produces, and ``result.errors`` is non-empty is also what a
wholly broken run produces. Those observations are only evidence about the flag
when the identical run *does* call the fallback, and *does* succeed through it,
with the flag off. `_make_donor_pipeline` stages precisely that: a fallback that
would have returned a usable profile, so the flag-on run is giving something up.

``--offline`` has no consumer in the pipeline yet -- the fetch path is a later
step -- so it is tested only where it does exist: as a field that both front
ends can set and that neither front end sets by accident.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import click
import pytest
from click.testing import CliRunner

from pakunoda.cli import main
from pakunoda.config import PakunodaConfig
from pakunoda.pipeline import Pipeline, PipelineResult, _no_btf_diagnosis
from pakunoda.pipeline_stages import ws8_leg
from tests.conftest import banner_result as _banner_result
from tests.conftest import mock_dump_context as _mock_dump_context

#: The profile a donor leg that succeeds hands back. Shape-minimal on purpose:
#: nothing here asserts about its contents, only about whether it was reached.
_DONOR_ISF: dict[str, Any] = {"base_types": {}, "user_types": {}}

#: Substring the pipeline warning and the diagnosis both have to carry. The
#: operator typed this; the report has to say it back.
_FLAG = "--no-donor"

#: Opening words of `_no_btf_diagnosis`, the error appended once the whole
#: no-BTF cascade has been exhausted. Used to tell that error apart from the
#: schema complaints a shape-minimal profile also earns.
_DIAGNOSIS_PREFIX = "No BTF blob found and all fallbacks failed"


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------


def test_both_fields_default_to_off() -> None:
    """A run that passes neither flag behaves exactly as before."""
    config = PakunodaConfig()
    assert config.skip_donor is False
    assert config.offline is False


# ---------------------------------------------------------------------------
# CLI front end
# ---------------------------------------------------------------------------


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture()
def dummy_dump(tmp_path: Path) -> Path:
    """A file that exists, which is all ``click.Path(exists=True)`` asks."""
    path = tmp_path / "test.lime"
    path.write_bytes(b"\x00" * 64)
    return path


def _config_from_cli(
    runner: CliRunner, dummy_dump: Path, tmp_path: Path, *flags: str
) -> PakunodaConfig:
    """Invoke ``extract`` with *flags* and return the config it built.

    `Pipeline` is replaced wholesale, so nothing is scanned: the question is
    what the front end assembled, not what the pipeline would do with it.
    """
    with patch("pakunoda.cli.Pipeline") as mock_pipeline_cls:
        mock_pipeline_cls.return_value.run.return_value = PipelineResult(success=False)
        runner.invoke(
            main,
            ["extract", str(dummy_dump), "-o", str(tmp_path / "out.json"), *flags],
        )
        config = mock_pipeline_cls.return_value.run.call_args[0][1]
    assert isinstance(config, PakunodaConfig)
    return config


def test_cli_no_donor_reaches_skip_donor(
    runner: CliRunner, dummy_dump: Path, tmp_path: Path
) -> None:
    """``--no-donor`` sets `skip_donor` and nothing else.

    The `offline` half of the assertion is the control: it shows the flag is
    wired to one field rather than to whichever field the adapter happens to
    write last.
    """
    config = _config_from_cli(runner, dummy_dump, tmp_path, "--no-donor")
    assert config.skip_donor is True
    assert config.offline is False


def test_cli_offline_reaches_offline(runner: CliRunner, dummy_dump: Path, tmp_path: Path) -> None:
    """``--offline`` sets `offline`, and does not imply ``--no-donor``.

    The second half matters: an offline run still selects from the cache, so a
    flag that quietly disabled the donor leg would change the answer.
    """
    config = _config_from_cli(runner, dummy_dump, tmp_path, "--offline")
    assert config.offline is True
    assert config.skip_donor is False


def test_cli_without_the_flags_leaves_both_off(
    runner: CliRunner, dummy_dump: Path, tmp_path: Path
) -> None:
    """The control for the two tests above."""
    config = _config_from_cli(runner, dummy_dump, tmp_path)
    assert config.skip_donor is False
    assert config.offline is False


def test_extract_help_documents_both_flags(runner: CliRunner) -> None:
    result = runner.invoke(main, ["extract", "--help"])
    assert result.exit_code == 0
    assert "--no-donor" in result.output
    assert "--offline" in result.output


# ---------------------------------------------------------------------------
# Pipeline: the cascade must survive the skip
# ---------------------------------------------------------------------------


def _make_donor_pipeline(
    mock_dump_cls: MagicMock,
    mock_banner_scanner_cls: MagicMock,
    mock_dtb_scanner_cls: MagicMock,
    mock_btf_scanner_cls: MagicMock,
    mock_no_btf_fallback: MagicMock,
) -> None:
    """Stage a dump that reaches the no-BTF branch with a donor that answers.

    The fallback returns a profile, so a run that reaches it succeeds. That is
    what makes the flag-on run's failure attributable to the flag.
    """
    mock_dump_cls.return_value = _mock_dump_context()
    mock_banner_scanner_cls.return_value.scan.return_value = [_banner_result()]
    mock_dtb_scanner_cls.return_value.can_run.return_value = False
    mock_btf_scanner_cls.return_value.scan.return_value = []
    mock_no_btf_fallback.return_value = _DONOR_ISF


@patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
@patch("pakunoda.pipeline_stages.btf.BTFScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
@patch("pakunoda.pipeline.MemoryDump")
def test_control_donor_leg_runs_and_answers_when_the_flag_is_off(
    mock_dump_cls: MagicMock,
    mock_banner_scanner_cls: MagicMock,
    mock_dtb_scanner_cls: MagicMock,
    mock_btf_scanner_cls: MagicMock,
    mock_no_btf_fallback: MagicMock,
) -> None:
    """The control every assertion below is measured against.

    With `skip_donor` off, this exact staging calls the fallback, takes its
    profile, and never reaches the structural leg or the diagnosis.
    """
    _make_donor_pipeline(
        mock_dump_cls,
        mock_banner_scanner_cls,
        mock_dtb_scanner_cls,
        mock_btf_scanner_cls,
        mock_no_btf_fallback,
    )
    pipeline = Pipeline()
    with patch.object(ws8_leg, "_try_ws8_recovery", return_value=False) as mock_ws8:
        result = pipeline.run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

    mock_no_btf_fallback.assert_called_once()
    assert result.success
    assert result.isf_json == _DONOR_ISF
    mock_ws8.assert_not_called()
    # The schema errors the shape-minimal `_DONOR_ISF` earns are not the point;
    # what must be absent is the cascade-exhausted diagnosis.
    assert not any(_DIAGNOSIS_PREFIX in error for error in result.errors)
    assert not any(_FLAG in w for w in result.warnings)


@patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
@patch("pakunoda.pipeline_stages.btf.BTFScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
@patch("pakunoda.pipeline.MemoryDump")
def test_skip_donor_skips_the_leg_without_short_circuiting_the_cascade(
    mock_dump_cls: MagicMock,
    mock_banner_scanner_cls: MagicMock,
    mock_dtb_scanner_cls: MagicMock,
    mock_btf_scanner_cls: MagicMock,
    mock_no_btf_fallback: MagicMock,
) -> None:
    """The assertion that matters: skipped, but fallen through.

    Same staging as the control, so the fallback *would* have answered. With
    the flag on it is never called, and yet the structural recovery below it
    still runs and the diagnosis below that is still appended.
    """
    _make_donor_pipeline(
        mock_dump_cls,
        mock_banner_scanner_cls,
        mock_dtb_scanner_cls,
        mock_btf_scanner_cls,
        mock_no_btf_fallback,
    )
    pipeline = Pipeline()
    with patch.object(ws8_leg, "_try_ws8_recovery", return_value=False) as mock_ws8:
        result = pipeline.run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", skip_donor=True),
        )

    mock_no_btf_fallback.assert_not_called()
    assert not result.success
    # Fell through, rather than returned.
    mock_ws8.assert_called_once()
    assert any(_DIAGNOSIS_PREFIX in error for error in result.errors), (
        "the diagnosis below the structural leg was not reached"
    )


@patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
@patch("pakunoda.pipeline_stages.btf.BTFScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
@patch("pakunoda.pipeline.MemoryDump")
def test_skip_donor_still_hands_the_structural_leg_its_kallsyms_sink(
    mock_dump_cls: MagicMock,
    mock_banner_scanner_cls: MagicMock,
    mock_dtb_scanner_cls: MagicMock,
    mock_btf_scanner_cls: MagicMock,
    mock_no_btf_fallback: MagicMock,
) -> None:
    """The scan above the donor leg still reaches the leg below it.

    ``kallsyms_sink`` is filled by the scan that runs *before* the donor block
    and is the structural leg's only source of symbols. A sink of ``None`` there
    would mean "nobody has scanned", which makes that leg re-run the run's most
    expensive step; anything else would mean the skip cost it its table.
    """
    _make_donor_pipeline(
        mock_dump_cls,
        mock_banner_scanner_cls,
        mock_dtb_scanner_cls,
        mock_btf_scanner_cls,
        mock_no_btf_fallback,
    )
    pipeline = Pipeline()
    with patch.object(ws8_leg, "_try_ws8_recovery", return_value=False) as mock_ws8:
        pipeline.run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", skip_donor=True),
        )

    sink = mock_ws8.call_args.kwargs["kallsyms_sink"]
    assert sink is not None
    assert isinstance(sink, list)


@patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
@patch("pakunoda.pipeline_stages.btf.BTFScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
@patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
@patch("pakunoda.pipeline.MemoryDump")
def test_skip_donor_says_so_in_the_report(
    mock_dump_cls: MagicMock,
    mock_banner_scanner_cls: MagicMock,
    mock_dtb_scanner_cls: MagicMock,
    mock_btf_scanner_cls: MagicMock,
    mock_no_btf_fallback: MagicMock,
) -> None:
    """The skip is recorded, so ``--json`` does not read as "the corpus had nothing".

    Paired with `test_control_donor_leg_runs_and_answers_when_the_flag_is_off`,
    which asserts no such warning appears on the same staging with the flag off.
    """
    _make_donor_pipeline(
        mock_dump_cls,
        mock_banner_scanner_cls,
        mock_dtb_scanner_cls,
        mock_btf_scanner_cls,
        mock_no_btf_fallback,
    )
    pipeline = Pipeline()
    with patch.object(ws8_leg, "_try_ws8_recovery", return_value=False):
        result = pipeline.run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", skip_donor=True),
        )

    assert any(_FLAG in warning for warning in result.warnings)


def test_diagnosis_names_the_flag_only_when_it_was_used() -> None:
    """`_no_btf_diagnosis` blames the operator's switch, not the dump.

    Three readings of one function, because the added clause is only meaningful
    against the two that must not carry it: the same result with the flag off,
    and the same result with no config at all.
    """
    result = PipelineResult(success=False)

    assert _FLAG in _no_btf_diagnosis(result, PakunodaConfig(skip_donor=True))
    assert _FLAG not in _no_btf_diagnosis(result, PakunodaConfig())
    assert _FLAG not in _no_btf_diagnosis(result)


# ---------------------------------------------------------------------------
# Volatility 3 front end
# ---------------------------------------------------------------------------


def _vol3_config(**requirements: Any) -> PakunodaConfig:
    """Push a requirement dict through the plugin's config builder."""
    from pakunoda.volatility3 import plugin as plugin_mod

    return plugin_mod._pakunoda_config(dict(requirements))


def test_vol3_flags_round_trip_into_the_config() -> None:
    """Both fields are reachable from the plugin, under the CLI's own spellings."""
    assert _vol3_config(no_donor=True) == replace(PakunodaConfig(), skip_donor=True)
    assert _vol3_config(offline=True) == replace(PakunodaConfig(), offline=True)
    assert _vol3_config(no_donor=True, offline=True) == replace(
        PakunodaConfig(), skip_donor=True, offline=True
    )


def test_vol3_run_that_sets_neither_gets_the_library_default() -> None:
    """The control: an invocation with no opinion changes nothing."""
    config = _vol3_config()
    assert config.skip_donor is False
    assert config.offline is False
    assert config == PakunodaConfig()


def test_vol3_flag_table_carries_the_cli_help_verbatim() -> None:
    """One switch, one wording, across both front ends.

    Compared against `cli.py`'s own help strings rather than a copy, so the two
    cannot drift apart without this failing.
    """
    from pakunoda.cli import extract
    from pakunoda.volatility3 import plugin as plugin_mod

    cli_help = {
        param.name: param.help for param in extract.params if isinstance(param, click.Option)
    }
    described = {flag.field: flag.description for flag in plugin_mod._BOOLEAN_FLAGS}

    assert described["skip_donor"] == cli_help["skip_donor"]
    assert described["offline"] == cli_help["offline"]
