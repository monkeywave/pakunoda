"""Tests for the ISF validation stage: its timer, and R80's donor schema check.

Two properties are pinned here:

1. ``_record_validation`` -- the single chokepoint both the BTF and the donor
   branch validate through -- records how long validation took, so the cost of
   schema checking is a measured number rather than an assertion.
2. R80: the donor (no-BTF) branch runs the JSON schema check. It used to pass
   ``check_schema=False`` on the theory that a published profile's schema
   conformance needs no re-checking. That left the pre-BTF leg -- one of the
   thesis's three -- with schema conformance nobody had ever measured.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

if TYPE_CHECKING:
    from collections.abc import Iterator

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PRODUCER_NAME,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
)
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.generators.isf_validator import (
    PluginReadiness,
    ValidationResult,
    document_plugin_readiness,
)
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import emit as emit_stage
from pakunoda.pipeline_stages import ws8_leg
from pakunoda.research.research_type_table import ResearchTypeTable
from tests.conftest import ISF_FORMAT
from tests.conftest import banner_result as _banner_result
from tests.conftest import isf as _skeleton_isf
from tests.conftest import mock_dump_context as _mock_dump_context

# The donor's own producer block, shared with the provenance suite so the two
# cannot disagree about what an unstamped donor looks like.
from tests.unit.test_pipeline_donor_provenance import DONOR_PRODUCER

#: A symbol typed against a struct this profile does not define -- the shape
#: `dangling_type_references` splits by attribution. Every real donor carries
#: dozens; one is enough to prove the branch reaches the check.
#:
#: The target is deliberately *not* a name `KNOWN_SYMBOL_TYPES` spells, because
#: a descriptor byte-identical to the curated map's is authored by the second
#: rule regardless of mode -- and then this would test that rule instead of the
#: mode rule it is here for. `kobj_set` stands in for a donor's own spelling.
DANGLING_SYMBOL: dict[str, Any] = {
    "module_kset": {
        "address": 0x1000,
        "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "kobj_set"}},
    }
}


def _donor_isf(metadata_format: str = ISF_FORMAT, **sections: Any) -> dict[str, Any]:
    """A donor ISF as dwarf2json leaves it, before Pakunoda stamps it.

    `conftest.isf` supplies every section schema 6.2.0 requires, so the only
    way this can fail the schema check is a deliberate defect a test injects --
    which is what `metadata_format` is for.
    """
    profile = _skeleton_isf(producer=DONOR_PRODUCER, **sections)
    profile["metadata"]["format"] = metadata_format
    return profile


@contextmanager
def _mocked_upstream(*, donor: dict[str, Any] | None, ws8: dict[str, Any] | None) -> Iterator[None]:
    """Mock everything upstream of the two no-BTF emission branches.

    Banner scanning and arch detection succeed, BTF scanning finds nothing,
    and each fallback returns whatever the caller hands it -- so which branch
    runs is decided entirely by *donor* and *ws8*. The branch itself,
    including provenance stamping and validation, always runs for real.

    Shared rather than written out per driver because the two differ only in
    those two return values, and a divergence in the mocked-away part would
    silently make the branches incomparable -- which is exactly what the WS8
    tests below are here to compare.
    """
    with (
        patch("pakunoda.pipeline.MemoryDump") as dump,
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as banner_scanner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as dtb_scanner,
        patch("pakunoda.pipeline_stages.btf.BTFScanner") as btf_scanner,
        patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback") as no_btf,
        patch.object(ws8_leg, "_ws8_structural_recovery") as structural,
    ):
        dump.return_value = _mock_dump_context()
        banner_scanner.return_value.scan.return_value = [_banner_result()]
        dtb_scanner.return_value.can_run.return_value = False
        btf_scanner.return_value.scan.return_value = []
        no_btf.return_value = donor
        structural.return_value = ws8
        yield


def _run_donor_branch(fake_isf: dict[str, Any]) -> PipelineResult:
    """Drive a full ``Pipeline.run`` down the no-BTF donor branch.

    No research algorithms, so `_try_ws8_recovery` declines before it reaches
    the stubbed recovery even if the donor branch ever stopped returning first.
    """
    with _mocked_upstream(donor=fake_isf, ws8=None):
        return Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))


class TestValidationStageTiming:
    """``_record_validation`` reports its own cost into ``result.timings``."""

    def test_record_validation_records_isf_validate_timing(self) -> None:
        result = PipelineResult()

        emit_stage._record_validation(result, _donor_isf())

        assert "isf_validate" in result.timings
        assert result.timings["isf_validate"] >= 0.0

    def test_isf_validate_timing_recorded_even_when_schema_skipped(self) -> None:
        """The timer wraps the call, not the schema check, so both modes report."""
        result = PipelineResult()

        emit_stage._record_validation(result, _donor_isf(), check_schema=False)

        assert "isf_validate" in result.timings

    def test_donor_branch_run_reports_isf_validate_timing(self) -> None:
        """End-to-end: the key reaches ``result.timings`` on a real branch run."""
        result = _run_donor_branch(_donor_isf())

        assert result.success
        assert "isf_validate" in result.timings


class TestDonorBranchSchemaValidation:
    """R80: the donor branch validates against schema 6.2.0."""

    def test_donor_branch_requests_schema_checking(self) -> None:
        """The branch must not opt out of the schema check.

        Asserted on the kwarg rather than on an error message so the test
        fails for the right reason -- an opt-out -- and not merely because a
        given fixture happens to be schema-clean.
        """
        with patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate_isf:
            mock_validate_isf.return_value = ValidationResult(is_valid=True)

            result = _run_donor_branch(_donor_isf())

        assert result.success
        mock_validate_isf.assert_called_once()
        _args, kwargs = mock_validate_isf.call_args
        assert kwargs.get("check_schema", True) is True

    def test_donor_branch_reports_schema_violation(self) -> None:
        """A schema-invalid donor produces a named schema error, not silence.

        ``metadata.format`` is the injected defect because provenance stamping
        rewrites ``metadata.producer`` wholesale -- a defect planted there
        would be nested under ``donor_provenance`` and escape the check.
        """
        result = _run_donor_branch(_donor_isf(metadata_format="9.9.9"))

        schema_errors = [e for e in result.errors if "JSON schema violation" in e]
        assert schema_errors, f"expected a schema violation, got {result.errors}"

    def test_schema_violation_does_not_abort_extraction(self) -> None:
        """A violation ships as a named error alongside the profile, by design."""
        result = _run_donor_branch(_donor_isf(metadata_format="9.9.9"))

        assert result.success
        assert result.isf_json is not None

    def test_schema_clean_donor_reports_no_schema_error(self) -> None:
        """The negative test's counterpart: no false positives on a clean donor."""
        result = _run_donor_branch(_donor_isf())

        assert result.success
        assert not [e for e in result.errors if "JSON schema violation" in e]


class TestDonorBranchDanglingAttribution:
    """The end-to-end half of the `_is_authored` regression.

    `stamp_selected_donor_provenance` writes Pakunoda's identity into the
    donor's `metadata.producer` on this very branch -- into the top-level slot
    before WI-4, into the nested `PAKUNODA_PROVENANCE_KEY` block since -- so a
    check that read a producer name alone would call the donor's own
    unresolvable references ours. Measured
    when it did: 14 errors on `centos-7` and `is_valid=False` for the whole
    pre-BTF leg. The unit tests in `test_isf_validator_dangling_types.py` pin
    the rule; this pins that a real branch run still lands on the right side
    of it, after the stamp, with the pipeline's own validation call.
    """

    def test_the_donor_branch_stamps_our_name_on_the_donor(self) -> None:
        """The premise. Without it the tests below prove nothing."""
        result = _run_donor_branch(_donor_isf(symbols=DANGLING_SYMBOL))

        assert result.isf_json is not None
        producer = result.isf_json["metadata"]["producer"]
        assert producer[PAKUNODA_PROVENANCE_KEY]["name"] == PRODUCER_NAME

    def test_an_inherited_dangle_does_not_fail_the_donor_branch(self) -> None:
        result = _run_donor_branch(_donor_isf(symbols=DANGLING_SYMBOL))

        assert result.success
        assert not [e for e in result.errors if "undefined type" in e]

    def test_the_dangle_is_reported_as_a_warning(self) -> None:
        """Non-vacuity: the check ran and found this symbol, it did not
        merely fail to look."""
        result = _run_donor_branch(_donor_isf(symbols=DANGLING_SYMBOL))

        summaries = [w for w in result.warnings if "resolve to no definition" in w]
        assert len(summaries) == 1
        assert "kobj_set" in summaries[0]

    def test_a_donor_with_no_dangle_gets_no_such_warning(self) -> None:
        """The counterpart: the warning is not unconditional."""
        result = _run_donor_branch(_donor_isf())

        assert not [w for w in result.warnings if "resolve to no definition" in w]


def _run_ws8_branch(fake_isf: dict[str, Any] | None) -> PipelineResult:
    """Drive a full ``Pipeline.run`` down the WS8 structural-recovery branch.

    Reached only when BTF scanning finds nothing *and* donor selection also
    declines, hence `donor=None`. `research_algorithms` must be non-empty:
    `_try_ws8_recovery` returns False outright without it. The recovery itself
    is stubbed -- what is under test is what the branch does with a result,
    not how it derives one.
    """
    with _mocked_upstream(donor=None, ws8=fake_isf):
        return Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", research_algorithms=frozenset({"ws8"})),
        )


class TestWs8BranchIsValidatedToo:
    """The third emission path, which used to emit unvalidated.

    `_try_ws8_recovery` stamped provenance, set `isf_json` and set `success`
    without ever calling `_record_validation`, so the only leg whose every
    type is *inferred* rather than read -- the leg with no donor to blame a
    dangling reference on -- was the one leg nothing checked. It also left
    `isf_validate` absent from `result.timings`, which `benchmark_timing.py`
    expects on every run.
    """

    def test_ws8_branch_reports_isf_validate_timing(self) -> None:
        result = _run_ws8_branch(_donor_isf())

        assert result.success
        assert "isf_validate" in result.timings

    def test_ws8_branch_requests_schema_checking(self) -> None:
        """Same standard as the other two legs, asserted on the kwarg."""
        with patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate_isf:
            mock_validate_isf.return_value = ValidationResult(is_valid=True)

            result = _run_ws8_branch(_donor_isf())

        assert result.success
        mock_validate_isf.assert_called_once()
        _args, kwargs = mock_validate_isf.call_args
        assert kwargs.get("check_schema", True) is True

    def test_a_ws8_dangle_is_an_authored_error(self) -> None:
        """The structural check runs, and WS8 is held to authorship.

        `stamp_reconstructed_provenance` must run *before* validation for this
        to hold: the mode is what makes the dangle ours rather than a donor's.
        Same symbol that the donor branch treats as an inherited warning, so
        the branch is the only variable.
        """
        result = _run_ws8_branch(_donor_isf(symbols=DANGLING_SYMBOL))

        errors = [e for e in result.errors if "undefined type" in e]
        assert len(errors) == 1
        assert "module_kset" in errors[0]
        assert "kobj_set" in errors[0]

    def test_the_validated_dict_is_the_emitted_dict(self) -> None:
        """Stamp, then validate, then emit -- so what was checked is what ships."""
        result = _run_ws8_branch(_donor_isf())

        assert result.isf_json is not None
        pakunoda = result.isf_json["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert pakunoda[PROFILE_MODE_KEY] == PROFILE_MODE_RECONSTRUCTED

    def test_a_clean_ws8_profile_reports_no_dangle_error(self) -> None:
        """Non-vacuity's counterpart: the error above is not unconditional."""
        result = _run_ws8_branch(_donor_isf())

        assert result.success
        assert not [e for e in result.errors if "undefined type" in e]

    def test_a_declining_ws8_recovery_validates_nothing(self) -> None:
        """No profile, no validation, no timing -- and the run fails."""
        result = _run_ws8_branch(None)

        assert not result.success
        assert "isf_validate" not in result.timings


#: A banner the readiness report can parse a release and architecture out of,
#: so a scoped requirement lands in `missing` rather than in `indeterminate`.
WS8_BANNER = b"Linux version 6.8.0-106-generic (x86_64) #1 SMP"


def _ws8_profile(symbols: dict[str, int]) -> dict[str, Any]:
    """An ISF built the way `_ws8_structural_recovery` builds one.

    Same three moving parts as the pipeline method: a `ResearchTypeTable` over
    structurally recovered layouts, `ISFGenerator` with the dump's release and
    architecture, and `to_isf_dict`. The recovery itself is not re-run -- what
    is under test is what the WS8 *generator* produces, which is where WI-5's
    guarantee has to hold.

    The recovered `cred` carries FieldProber's own field naming, which is what
    a real structural recovery yields: offsets it can classify and names it
    cannot. That is exactly the state in which `cred.cap_effective` has to be
    *reported* rather than quietly absent.
    """
    table = ResearchTypeTable(
        {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {0: "pointer", 8: "u32"},
            },
            "cred": {"kind": "struct", "size": 176, "fields": {0: "u32", 48: "u64"}},
        }
    )
    generator = ISFGenerator(
        btf_table=table,
        arch=X86_64Arch(),
        symbols=symbols,
        banner_bytes=WS8_BANNER,
        kernel_release="6.8.0-106-generic",
    )
    return generator.generate().to_isf_dict()


class TestWs8LegNamesWhatItCannotType:
    """WI-5 item 4: the leg with no BTF and no donor must *say* what is
    missing rather than ship a profile that merely looks complete.

    A symbol dropped from the table is indistinguishable, to a reader, from a
    symbol the kernel does not have. A symbol emitted with ``void`` is a
    recorded gap the readiness report can name -- and is what Volatility
    itself reports back as ``Unable to find <member> for type Void``.
    """

    def test_unresolvable_contract_symbols_are_emitted_void_not_dropped(
        self,
    ) -> None:
        """`mod_tree` and `tk_core` on WS8: structural recovery names neither
        `mod_tree_root` nor `tk_data`, and there is no donor to borrow from."""
        result = _run_ws8_branch(
            _ws8_profile(
                {
                    "linux_banner": 0xFFFF_0000,
                    "mod_tree": 0xFFFF_1000,
                    "tk_core": 0xFFFF_2000,
                }
            )
        )

        assert result.isf_json is not None
        symbols = result.isf_json["symbols"]
        assert {"mod_tree", "tk_core"} <= set(symbols)
        assert symbols["mod_tree"]["type"] == {"kind": "base", "name": "void"}
        assert symbols["tk_core"]["type"] == {"kind": "base", "name": "void"}

    def test_the_addresses_survive_even_though_the_types_do_not(self) -> None:
        """Non-vacuity: void is a typing verdict, not a dropped symbol. The
        address is still the one thing WS8 recovered for certain."""
        result = _run_ws8_branch(
            _ws8_profile(
                {
                    "linux_banner": 0xFFFF_0000,
                    "mod_tree": 0xFFFF_1000,
                }
            )
        )

        assert result.isf_json is not None
        assert result.isf_json["symbols"]["mod_tree"]["address"] == 0xFFFF_1000

    def test_the_readiness_report_names_the_void_symbols(self) -> None:
        result = _run_ws8_branch(
            _ws8_profile(
                {
                    "linux_banner": 0xFFFF_0000,
                    "mod_tree": 0xFFFF_1000,
                    "tk_core": 0xFFFF_2000,
                }
            )
        )

        assert result.isf_json is not None
        named = _missing_names(document_plugin_readiness(result.isf_json))
        assert "mod_tree" in named
        assert "tk_core" in named

    def test_the_readiness_report_names_cred_cap_effective(self) -> None:
        """The member half. `cred.cap_effective` cannot live in a symbol table
        at all, so a void-typed global is not available as a marker -- the
        readiness report is the only place WS8 can admit it."""
        result = _run_ws8_branch(_ws8_profile({"linux_banner": 0xFFFF_0000}))

        assert result.isf_json is not None
        assert "cred.cap_effective" in _missing_names(document_plugin_readiness(result.isf_json))

    def test_a_ws8_profile_still_emits_and_validates(self) -> None:
        """The premise for all four: naming the gaps does not fail the run."""
        result = _run_ws8_branch(_ws8_profile({"linux_banner": 0xFFFF_0000}))

        assert result.success
        assert not [e for e in result.errors if "undefined type" in e]


def _missing_names(reports: tuple[PluginReadiness, ...]) -> set[str]:
    """Every requirement any plugin contract reports this profile as lacking."""
    return {item.name for report in reports for item in report.missing}


class TestBtfBranchStillValidatesSchema:
    """The BTF branch's default was already ``True``; keep it pinned."""

    def test_record_validation_defaults_to_schema_checking(self) -> None:
        result = PipelineResult()

        with patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate_isf:
            mock_validate_isf.return_value = ValidationResult(is_valid=True)
            emit_stage._record_validation(result, _donor_isf())

        _args, kwargs = mock_validate_isf.call_args
        assert kwargs.get("check_schema", True) is True
