"""The top-level public API: every exported name imports, and the package logs politely.

`pakunoda.__all__` is the contract `docs/library/stability.md` states, so each
name in it must resolve -- including the lazy ones, which only fail on first
access. The package-level laziness check lives with the other export tests in
`tests/unit/test_probes.py` (`TestPackageExports`). The logging tests run in
a subprocess (`tests.conftest.run_python`) because pytest installs handlers on
the root logger, which would hide the last-resort handler they are about.
"""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

import click
import pytest
from click.testing import CliRunner

import pakunoda
from pakunoda import btf as btf_module
from pakunoda import checks as checks_module
from pakunoda import cli, probes
from pakunoda import errors as errors_module
from pakunoda import isf as isf_module
from pakunoda.config import PakunodaConfig
from pakunoda.core.dump_viability import DumpViability, assess_dump_viability
from pakunoda.init_task import InitTaskCandidate
from pakunoda.pipeline import PipelineResult as PipelineModuleResult
from pakunoda.pipeline_stages.clock import CancelRequested, StageProgress
from pakunoda.pipeline_stages.result import PipelineResult
from tests.conftest import run_python

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class TestPackageAll:
    @pytest.mark.parametrize("name", pakunoda.__all__)
    def test_every_exported_name_resolves(self, name: str) -> None:
        assert getattr(pakunoda, name) is not None

    def test_all_is_the_eager_names_plus_every_lazy_export_sorted(self) -> None:
        lazy = pakunoda._LAZY_EXPORTS
        assert pakunoda.__all__ == sorted(["__version__", "extract_isf", *lazy])

    def test_all_is_the_documented_api(self) -> None:
        assert pakunoda.__all__ == [
            "CancelRequested",
            "PagingResult",
            "PakunodaConfig",
            "PipelineResult",
            "StageProgress",
            "__version__",
            "btf",
            "checks",
            "errors",
            "extract_isf",
            "isf",
            "probes",
        ]

    def test_the_modules_and_config_are_the_internal_objects(self) -> None:
        assert pakunoda.PakunodaConfig is PakunodaConfig
        assert pakunoda.btf is btf_module
        assert pakunoda.checks is checks_module
        assert pakunoda.errors is errors_module
        assert pakunoda.isf is isf_module

    def test_the_callback_and_result_types_are_exported_as_the_internal_objects(self) -> None:
        assert {"StageProgress", "CancelRequested", "PipelineResult"} <= set(pakunoda.__all__)
        assert pakunoda.PipelineResult is PipelineResult is PipelineModuleResult
        assert pakunoda.StageProgress is StageProgress
        assert pakunoda.CancelRequested is CancelRequested


class TestProbesAll:
    @pytest.mark.parametrize("name", probes.__all__)
    def test_every_probe_export_resolves(self, name: str) -> None:
        assert getattr(probes, name) is not None

    def test_viability_and_candidate_are_the_internal_objects(self) -> None:
        assert probes.assess_dump_viability is assess_dump_viability
        assert probes.DumpViability is DumpViability
        assert probes.InitTaskCandidate is InitTaskCandidate


class TestLibraryLogging:
    def test_an_unconfigured_caller_sees_no_warning_on_stderr(self) -> None:
        """Without the package's NullHandler the last-resort handler printed this record."""
        done = run_python(
            "import logging, pakunoda; "
            "logging.getLogger('pakunoda.profile_selector').warning('donor prose')"
        )
        assert done.stderr == ""

    def test_a_configured_root_handler_still_receives_the_record(self) -> None:
        """The CLI's `logging.basicConfig` path: the records still reach the root."""
        done = run_python(
            "import pakunoda, pakunoda.cli as cli; cli._setup_logging(False); "
            "import logging; logging.getLogger('pakunoda.profile_selector').warning('donor prose')"
        )
        assert done.stderr == "pakunoda.profile_selector: donor prose\n"


def _leaf_commands(command: click.Command, path: str = "") -> Iterator[tuple[str, click.Command]]:
    """Every runnable command under *command*, as ``("donor sync", command)`` pairs."""
    if not isinstance(command, click.Group):
        yield path, command
        return
    for name, sub in command.commands.items():
        yield from _leaf_commands(sub, f"{path} {name}".strip())


_LEAF_COMMANDS = dict(_leaf_commands(cli.main))


#: The cheapest arguments that get each leaf command past click's own parsing
#: and into its callback. ``FILE`` is a zero-byte file, which satisfies every
#: ``click.Path(exists=True)``; nothing reads it, because the recorder stops the
#: callback at its first statement of work. ``--offline`` is passed wherever the
#: command has it, so a regression that moved `_setup_logging` below a download
#: still opens no socket.
_FILE = "FILE"
_MINIMAL_ARGUMENTS: dict[str, list[str]] = {
    "extract": [_FILE, "--offline"],
    "probe": [_FILE],
    "info": [_FILE],
    "validate": [_FILE],
    "inspect-btf": [_FILE],
    "register-donor": [_FILE, "--arch", "x86_64"],
    "donor add": [_FILE],
    "donor list": [],
    "donor fetch": ["--offline"],
    "donor sync": ["--offline"],
}


class _StopAfterLoggingError(Exception):
    """Raised by the recorder so the command stops right after configuring logging."""


class TestEveryCliCommandConfiguresLogging:
    """With the NullHandler, a command that skips `_setup_logging` loses its warnings.

    `info`, `validate` and `inspect-btf` used to reach stderr only through the
    last-resort handler -- e.g. `info` on a p_paddr-less ELF core and its
    anchoring warning -- so each must configure logging itself. Each leaf
    command is invoked with `_setup_logging` replaced by a recorder that raises
    once it has recorded the call, so the test observes the call itself rather
    than the spelling of the callback's source.
    """

    def test_the_enumeration_reaches_nested_commands(self) -> None:
        assert {"extract", "info", "donor sync"} <= set(_LEAF_COMMANDS)

    def test_every_leaf_command_has_minimal_arguments(self) -> None:
        """A new command fails here until it is added to `_MINIMAL_ARGUMENTS`."""
        assert set(_LEAF_COMMANDS) == set(_MINIMAL_ARGUMENTS)

    @pytest.mark.parametrize("name", sorted(_MINIMAL_ARGUMENTS))
    def test_the_command_sets_up_logging_before_any_warning(
        self,
        name: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        calls: list[tuple[object, ...]] = []

        def record(*args: object, **kwargs: object) -> None:
            calls.append(args)
            raise _StopAfterLoggingError

        monkeypatch.setattr(cli, "_setup_logging", record)
        monkeypatch.setenv("PAKUNODA_CACHE_DIR", str(tmp_path / "cache"))
        empty_file = tmp_path / "empty.bin"
        empty_file.write_bytes(b"")
        arguments = [str(empty_file) if a == _FILE else a for a in _MINIMAL_ARGUMENTS[name]]

        with caplog.at_level(logging.WARNING, logger="pakunoda"):
            result = CliRunner().invoke(cli.main, [*name.split(), *arguments])

        assert isinstance(result.exception, _StopAfterLoggingError), result.output
        assert len(calls) == 1
        assert [r for r in caplog.records if r.name.startswith("pakunoda")] == []


def _elf32_core_without_p_paddr() -> bytes:
    """An i386 `/proc/kcore` in miniature: two PT_LOADs, ``p_paddr`` zero, ``p_vaddr`` set.

    That shape sends `ELFCoreFormat` down its anchoring path, which logs a
    ``pakunoda.core.memory_dump`` warning when the dump is opened.
    """
    header_size, phdr_size = 52, 32
    segments = [(0x1000, 0xC0000000, 0x1000), (0x2000, 0xC0004000, 0x100)]
    header = b"\x7fELF\x01\x01\x01".ljust(16, b"\x00") + struct.pack(
        "<HHIIIIIHHHHHH", 4, 3, 1, 0, header_size, 0, 0, header_size, phdr_size, 2, 0, 0, 0
    )
    phdrs = b"".join(
        struct.pack("<IIIIIIII", 1, offset, vaddr, 0, size, size, 4, 0x1000)
        for offset, vaddr, size in segments
    )
    return (header + phdrs).ljust(0x2100, b"\x00")


class TestInfoPrintsItsWarnings:
    def test_info_on_a_p_paddr_less_core_prints_the_anchoring_warning(self, tmp_path: Path) -> None:
        """End to end in a fresh interpreter: the record reaches stderr, formatted."""
        core = tmp_path / "kcore.img"
        core.write_bytes(_elf32_core_without_p_paddr())
        done = run_python(
            "from pakunoda.cli import main; "
            f"main(['info', {str(core)!r}, '--no-banner', '--skip-viability-check'], "
            "standalone_mode=False)"
        )
        assert "pakunoda.core.memory_dump: ELF core carries no p_paddr" in done.stderr
