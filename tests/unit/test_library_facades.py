"""The library facades: `pakunoda.btf`, `pakunoda.isf`, `PakunodaConfig` and `pakunoda.errors`.

Each facade is a thin wrapper over the internal the pipeline calls, so these
tests pin the wrapping -- that the facade path yields what the internal path
yields -- and the argument handling the facade adds (endianness detection, arch
names, the check registry, `extract_isf`'s ``config=``).
"""

from __future__ import annotations

import dataclasses
import inspect
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda
from pakunoda import btf, checks, errors, isf
from pakunoda.arch.base import Endianness
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.checks import Finding, Severity, check
from pakunoda.config import PUBLIC_CONFIG_FIELDS, PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.generators import isf_validator
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.parsers.btf.header import read_btf_endianness
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable
from pakunoda.pipeline import Pipeline, PipelineResult
from tests.fixtures.generate_fixtures import ABI_MIPS64BE, generate_struct_btf
from tests.unit.test_extract_isf_job_controls import _run

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.checks import CheckContext

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "btf" / "struct.btf"


def _shape(table: BTFTypeTable) -> list[tuple[int, str, object]]:
    return [(t.id, t.name, t.kind) for t in table]


def _without_datetime(document: dict[str, Any]) -> dict[str, Any]:
    """*document* with the one field that differs between two runs removed."""
    copy = dict(document, metadata=dict(document["metadata"]))
    copy["metadata"]["producer"] = dict(copy["metadata"]["producer"])
    del copy["metadata"]["producer"]["datetime"]
    return copy


class TestParseBtf:
    def test_matches_the_parser_on_a_fixture(self) -> None:
        data = FIXTURE.read_bytes()
        expected = BTFParser(endianness=Endianness.LITTLE).parse(data)
        assert _shape(btf.parse_btf(data)) == _shape(expected)

    def test_detects_big_endian_from_the_magic(self) -> None:
        data = generate_struct_btf(abi=ABI_MIPS64BE)
        assert read_btf_endianness(data) is Endianness.BIG
        expected = BTFParser(endianness=Endianness.BIG).parse(data)
        assert _shape(btf.parse_btf(data)) == _shape(expected)
        assert _shape(btf.parse_btf(data, endianness="big")) == _shape(expected)

    def test_forced_wrong_order_is_a_parse_error(self) -> None:
        with pytest.raises(errors.ParseError):
            btf.parse_btf(generate_struct_btf(abi=ABI_MIPS64BE), endianness="little")

    def test_no_magic_is_unsupported(self) -> None:
        with pytest.raises(errors.UnsupportedFormatError, match="BTF magic"):
            btf.parse_btf(b"\x00" * 64)

    @pytest.mark.parametrize("data", [b"", b"\x9f"])
    def test_too_short_for_a_magic_reads_no_order(self, data: bytes) -> None:
        assert read_btf_endianness(data) is None

    def test_table_type_is_the_parser_s(self) -> None:
        assert btf.BTFTypeTable is BTFTypeTable


class _FakeDump:
    def __init__(self, image: bytes) -> None:
        self.image = image

    def read(self, offset: int, size: int) -> bytes:
        return self.image[offset : offset + size]


def _btf_hit(data: bytes | None, **metadata: object) -> ScanResult:
    return ScanResult(
        offset=4,
        scanner_name="btf",
        confidence=0.9,
        evidence=(),
        artifact_type="btf",
        data=data,
        metadata=dict(metadata),
    )


class TestReadBtfBlob:
    def test_returns_the_bytes_the_scan_carried(self) -> None:
        assert btf.read_btf_blob(_FakeDump(b""), _btf_hit(b"blob")) == b"blob"  # type: ignore[arg-type]

    def test_reads_the_recorded_size_when_the_scan_carried_none(self) -> None:
        dump = _FakeDump(b"....BLOBtail")
        assert btf.read_btf_blob(dump, _btf_hit(None, total_size=4)) == b"BLOB"  # type: ignore[arg-type]

    def test_a_non_btf_result_is_refused(self) -> None:
        with pytest.raises(ValueError, match="is not BTF"):
            btf.read_btf_blob(_FakeDump(b""), _btf_hit(None))  # type: ignore[arg-type]


class TestGenerateIsf:
    def test_equals_the_generator_path(self) -> None:
        table = btf.parse_btf(FIXTURE.read_bytes())
        symbols = {"init_task": 0xFFFFFFFF82000000}
        banner = b"Linux version 6.1.0 (x) #1 SMP\n\x00"
        expected = ISFGenerator(
            table, X86_64Arch(), symbols=symbols, banner_bytes=banner, kernel_release="6.1.0"
        ).generate()
        produced = isf.generate_isf(
            table, "x86_64", symbols=symbols, banner_bytes=banner, kernel_release="6.1.0"
        )
        assert _without_datetime(produced) == _without_datetime(expected.to_isf_dict())

    def test_an_arch_definition_is_accepted(self) -> None:
        table = btf.parse_btf(FIXTURE.read_bytes())
        assert isf.generate_isf(table, X86_64Arch())["user_types"]

    def test_an_unknown_arch_raises(self) -> None:
        with pytest.raises(ValueError, match="unknown architecture"):
            isf.generate_isf(btf.parse_btf(FIXTURE.read_bytes()), "pdp11")


@check("test.saw-arch")
def _saw_arch(context: CheckContext) -> Iterator[Finding]:
    yield Finding("test.saw-arch", Severity.WARNING, f"arch={context.arch}")


@pytest.fixture
def registered_arch_check() -> Iterator[None]:
    checks.register_check(_saw_arch)
    yield
    checks.unregister_check("test.saw-arch")


@pytest.fixture
def document() -> dict[str, Any]:
    return isf.generate_isf(btf.parse_btf(FIXTURE.read_bytes()), "x86_64")


class TestValidate:
    def test_reexports_are_the_validator_objects(self) -> None:
        assert isf.document_plugin_readiness is isf_validator.document_plugin_readiness
        assert isf.readiness_summary is isf_validator.readiness_summary
        assert isf.ValidationResult is isf_validator.ValidationResult
        assert isf.PluginReadiness is isf_validator.PluginReadiness
        assert isf.Verdict is isf_validator.Verdict
        assert isf.MissingRequirement is isf_validator.MissingRequirement

    @pytest.mark.usefixtures("registered_arch_check")
    def test_none_runs_the_registered_checks_after_the_builtins(
        self, document: dict[str, Any]
    ) -> None:
        result = isf.validate(document, check_schema=False, arch="x86_64")
        assert result.findings[-1] == Finding("test.saw-arch", Severity.WARNING, "arch=x86_64")
        builtin = isf_validator.validate_isf(document, check_schema=False)
        assert result.findings[:-1] == builtin.findings

    @pytest.mark.usefixtures("registered_arch_check")
    def test_an_empty_tuple_runs_built_ins_only(self, document: dict[str, Any]) -> None:
        result = isf.validate(document, check_schema=False, checks=())
        assert all(f.check != "test.saw-arch" for f in result.findings)

    def test_explicit_checks_run_without_registering(self, document: dict[str, Any]) -> None:
        result = isf.validate(document, check_schema=False, checks=[_saw_arch])
        assert result.findings[-1].message == "arch=None"


class TestPublicConfigFields:
    def test_every_public_field_is_a_config_field(self) -> None:
        names = {f.name for f in dataclasses.fields(PakunodaConfig)}
        assert names >= PUBLIC_CONFIG_FIELDS


class TestErrorsAll:
    @pytest.mark.parametrize("name", errors.__all__)
    def test_every_name_is_an_exception_class(self, name: str) -> None:
        value = getattr(errors, name)
        assert inspect.isclass(value) and issubclass(value, errors.PakunodaError)

    def test_all_names_every_class_in_the_module(self) -> None:
        defined = {
            name
            for name, value in vars(errors).items()
            if inspect.isclass(value) and value.__module__ == errors.__name__
        }
        assert set(errors.__all__) == defined


def _config_passed(**kwargs: Any) -> PakunodaConfig:
    with patch.object(Pipeline, "run", return_value=PipelineResult()) as run:
        pakunoda.extract_isf(Path("/d.lime"), **kwargs)
    config: PakunodaConfig = run.call_args.args[1]
    return config


class TestExtractIsfConfig:
    def test_a_config_is_passed_as_the_kwargs_path_builds_it(self) -> None:
        via_kwargs = _config_passed(arch="x86_64", offline=True, timeout_s=9.0)
        prepared = PakunodaConfig(arch="x86_64", offline=True, scan_timeout_seconds=9.0)
        assert _config_passed(config=prepared) == via_kwargs

    def test_auto_arch_leaves_the_config_s_arch(self) -> None:
        assert _config_passed(config=PakunodaConfig(arch="aarch64")).arch == "aarch64"

    def test_a_named_arch_fills_an_auto_config(self) -> None:
        assert _config_passed(arch="x86_64", config=PakunodaConfig()).arch == "x86_64"

    def test_the_same_arch_twice_is_accepted(self) -> None:
        config = PakunodaConfig(arch="x86_64")
        assert _config_passed(arch="x86_64", config=config).arch == "x86_64"

    def test_conflicting_arches_are_rejected(self) -> None:
        with pytest.raises(ValueError, match="conflicts with config.arch='aarch64'"):
            _config_passed(arch="x86_64", config=PakunodaConfig(arch="aarch64"))

    def test_kwargs_override_config_fields(self) -> None:
        config = _config_passed(config=PakunodaConfig(offline=False), offline=True)
        assert config.offline is True

    def test_timeout_s_fills_a_config_without_one(self) -> None:
        assert _config_passed(config=PakunodaConfig(), timeout_s=5.0).scan_timeout_seconds == 5.0

    def test_timeout_s_equal_to_the_config_s_is_accepted(self) -> None:
        config = PakunodaConfig(scan_timeout_seconds=5.0)
        assert _config_passed(config=config, timeout_s=5.0).scan_timeout_seconds == 5.0

    def test_timeout_s_conflicting_with_the_config_s_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="conflicts with scan_timeout_seconds=5.0"):
            _config_passed(config=PakunodaConfig(scan_timeout_seconds=5.0), timeout_s=6.0)

    def test_an_unknown_override_is_a_type_error(self) -> None:
        with pytest.raises(TypeError, match="no_such_field"):
            _config_passed(config=PakunodaConfig(), no_such_field=True)

    def test_the_caller_s_config_is_not_mutated(self) -> None:
        config = PakunodaConfig()
        _config_passed(arch="x86_64", config=config, offline=True)
        assert config == PakunodaConfig()


class TestCancelledFlag:
    def test_a_cancel_sets_cancelled_and_keeps_the_prefix(self) -> None:
        result = _run(cancel=lambda: True)
        assert result.cancelled and not result.timed_out
        assert result.errors[0].startswith("Cancelled by the caller")

    def test_a_timeout_is_not_a_cancel(self) -> None:
        result = _run(timeout_s=0.0)
        assert result.timed_out and not result.cancelled

    def test_a_finished_run_is_neither(self) -> None:
        result = _run()
        assert result.success and not result.cancelled and not result.timed_out
