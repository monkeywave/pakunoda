"""Backend-equivalence tests for ISF JSON schema validation.

``isf_validator`` prefers a compiled ``fastjsonschema`` validator and falls back
to the interpreted ``jsonschema`` library when the compiled one is unavailable.
Both paths must reach the same verdict: otherwise whether a profile is accepted
would depend on which libraries happen to be installed on the analyst's machine.
These tests exercise the compiled path directly (skipping when it is absent),
the fallback path, and the agreement between the two.
"""

from __future__ import annotations

import copy
import sys
from typing import Any

import pytest

from pakunoda.generators import isf_validator
from pakunoda.generators.isf_validator import _compiled_schema_validator, validate_isf

COMPILED_AVAILABLE = _compiled_schema_validator() is not None

requires_compiled = pytest.mark.skipif(
    not COMPILED_AVAILABLE,
    reason="fastjsonschema not installed — compiled validator unavailable",
)

VALID_POINTER = {"size": 8, "signed": False, "kind": "int", "endian": "little"}


def _minimal_isf() -> dict[str, Any]:
    """Smallest ISF that satisfies the 6.2.0 schema and the structural checks."""
    return {
        "metadata": {"format": "6.2.0"},
        "base_types": {"pointer": dict(VALID_POINTER)},
        "user_types": {},
        "enums": {},
        "symbols": {},
    }


def _isf(**sections: dict[str, Any]) -> dict[str, Any]:
    """Return a minimal ISF whose named sections carry the given extra entries."""
    isf = _minimal_isf()
    for name, entries in sections.items():
        isf[name].update(entries)
    return isf


def _isf_without(section: str, key: str) -> dict[str, Any]:
    """Return a minimal ISF with one key removed from one section."""
    isf = _minimal_isf()
    del isf[section][key]
    return isf


NIX_METADATA = {
    "symbols": [{"kind": "dwarf", "name": "vmlinux"}],
    "types": [{"kind": "dwarf", "name": "vmlinux"}],
}

# (case name, instance, schema-conformant?) -- the third element is the verdict
# both backends must reach.
SCHEMA_CASES: list[tuple[str, dict[str, Any], bool]] = [
    ("minimal_valid", _minimal_isf(), True),
    (
        "char_base_type",
        _isf(base_types={"char": {"size": 1, "signed": True, "kind": "char", "endian": "little"}}),
        True,
    ),
    (
        "banner_constant_data",
        _isf(symbols={"linux_banner": {"address": 1, "constant_data": "TGludXggdmVyc2lvbg=="}}),
        True,
    ),
    ("nix_metadata", _isf(metadata={"linux": NIX_METADATA}), True),
    ("enum_valid", _isf(enums={"e": {"size": 4, "base": "long", "constants": {"A": 1}}}), True),
    (
        "struct_with_pointer_field",
        _isf(
            user_types={
                "list_head": {
                    "size": 16,
                    "kind": "struct",
                    "fields": {
                        "next": {
                            "offset": 0,
                            "type": {
                                "kind": "pointer",
                                "subtype": {"kind": "base", "name": "void"},
                            },
                        }
                    },
                }
            }
        ),
        True,
    ),
    # fastjsonschema checks "format" keywords by default and jsonschema does not;
    # the compiled validator disables format checking so that this bogus
    # date-time is accepted by both, matching Volatility 3's own acceptance.
    (
        "unparseable_producer_datetime",
        _isf(
            metadata={
                "producer": {"name": "pakunoda", "version": "0.3.0", "datetime": "not-a-date"}
            }
        ),
        True,
    ),
    ("missing_metadata_format", _isf_without("metadata", "format"), False),
    ("unparseable_format_version", _isf(metadata={"format": "banana"}), False),
    ("bad_endian", _isf(base_types={"pointer": {**VALID_POINTER, "endian": "sideways"}}), False),
    (
        "missing_endian",
        _isf(base_types={"pointer": {k: v for k, v in VALID_POINTER.items() if k != "endian"}}),
        False,
    ),
    ("symbol_address_as_string", _isf(symbols={"init_task": {"address": "0x123"}}), False),
    (
        "bad_user_type_kind",
        _isf(user_types={"list_head": {"size": 16, "kind": "widget", "fields": {}}}),
        False,
    ),
    (
        "bad_type_descriptor_kind",
        _isf(
            user_types={
                "x": {
                    "size": 4,
                    "kind": "struct",
                    "fields": {"f": {"offset": 0, "type": {"kind": "bogus"}}},
                }
            }
        ),
        False,
    ),
    ("enum_missing_constants", _isf(enums={"e": {"size": 4, "base": "long"}}), False),
    (
        "nix_metadata_bad_kind",
        _isf(
            metadata={
                "linux": {**NIX_METADATA, "symbols": [{"kind": "nope", "name": "vmlinux"}]}
            }
        ),
        False,
    ),
]

SCHEMA_CASE_IDS = [name for name, _, _ in SCHEMA_CASES]


def _schema_verdict(isf: dict[str, Any], *, compiled: bool) -> tuple[bool, bool]:
    """Validate ``isf`` with one backend, returning (is_valid, flagged_schema_error).

    ``compiled=False`` forces the ``jsonschema`` fallback by making the compiled
    validator report itself unavailable, exactly as an absent ``fastjsonschema``
    would.
    """
    with pytest.MonkeyPatch.context() as mp:
        if not compiled:
            mp.setattr(isf_validator, "_compiled_schema_validator", lambda: None)
        result = validate_isf(copy.deepcopy(isf))
    flagged = any(err.startswith("JSON schema violation") for err in result.errors)
    return result.is_valid, flagged


@pytest.fixture(params=["compiled", "interpreted"])
def backend(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Run the dependent test against one specific schema backend."""
    if request.param == "compiled":
        if not COMPILED_AVAILABLE:
            pytest.skip("fastjsonschema not installed — compiled validator unavailable")
    else:
        monkeypatch.setattr(isf_validator, "_compiled_schema_validator", lambda: None)
    return str(request.param)


class TestCompiledValidatorAvailability:
    @requires_compiled
    def test_compiled_validator_is_built_when_fastjsonschema_present(self) -> None:
        """The declared fastjsonschema dependency must actually yield a validator."""
        assert callable(_compiled_schema_validator())

    def test_compiled_validator_is_cached(self) -> None:
        """Compilation happens once per process, so repeated calls are identical."""
        assert _compiled_schema_validator() is _compiled_schema_validator()

    def test_absent_fastjsonschema_disables_compiled_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without fastjsonschema the compiled validator reports unavailability."""
        _compiled_schema_validator.cache_clear()
        try:
            # A None entry in sys.modules makes "import fastjsonschema" raise
            # ImportError, simulating an install that lacks the accelerator.
            monkeypatch.setitem(sys.modules, "fastjsonschema", None)
            assert _compiled_schema_validator() is None
        finally:
            _compiled_schema_validator.cache_clear()

    def test_fallback_still_validates_without_fastjsonschema(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Schema violations are still caught when only jsonschema is available."""
        _compiled_schema_validator.cache_clear()
        try:
            monkeypatch.setitem(sys.modules, "fastjsonschema", None)
            isf = _isf(base_types={"pointer": {**VALID_POINTER, "endian": "sideways"}})

            result = validate_isf(isf)

            assert not result.is_valid
            assert any("JSON schema violation" in err for err in result.errors)
        finally:
            _compiled_schema_validator.cache_clear()


class TestPerBackendBehaviour:
    def test_valid_isf_accepted(self, backend: str) -> None:
        result = validate_isf(_minimal_isf())

        assert result.is_valid, f"{backend} rejected a valid ISF: {result.errors}"
        assert result.errors == []

    def test_invalid_isf_rejected_with_useful_message(self, backend: str) -> None:
        isf = _isf(base_types={"pointer": {**VALID_POINTER, "endian": "sideways"}})

        result = validate_isf(isf)

        assert not result.is_valid
        violations = [err for err in result.errors if err.startswith("JSON schema violation")]
        assert violations, f"{backend} produced no schema violation: {result.errors}"
        # The message must name the offending value or field, not just say "invalid".
        assert any(
            "endian" in err or "sideways" in err for err in violations
        ), f"{backend} message is not actionable: {violations}"

    def test_schema_check_can_be_skipped(self, backend: str) -> None:
        """check_schema=False bypasses the backend entirely, keeping only structure."""
        isf = _isf(base_types={"pointer": {**VALID_POINTER, "endian": "sideways"}})

        result = validate_isf(isf, check_schema=False)

        assert result.is_valid
        assert result.errors == []


class TestBackendAgreement:
    @requires_compiled
    @pytest.mark.parametrize(("name", "isf", "expected"), SCHEMA_CASES, ids=SCHEMA_CASE_IDS)
    def test_both_backends_reach_the_same_verdict(
        self, name: str, isf: dict[str, Any], expected: bool
    ) -> None:
        """Compiled and interpreted validation must accept and reject alike."""
        compiled_valid, compiled_flagged = _schema_verdict(isf, compiled=True)
        interpreted_valid, interpreted_flagged = _schema_verdict(isf, compiled=False)

        assert compiled_valid == interpreted_valid, (
            f"{name}: compiled={compiled_valid} interpreted={interpreted_valid}"
        )
        assert compiled_flagged == interpreted_flagged, (
            f"{name}: schema violation flagged inconsistently"
        )
        assert compiled_flagged is not expected, (
            f"{name}: expected schema-conformant={expected}, got flagged={compiled_flagged}"
        )

    @requires_compiled
    def test_compiled_validation_does_not_mutate_the_instance(self) -> None:
        """fastjsonschema injects schema defaults into data; the ISF schema has none.

        A silent mutation here would make the emitted profile depend on whether
        the accelerator is installed, so this pins the invariant.
        """
        isf = _minimal_isf()
        before = copy.deepcopy(isf)

        validate_isf(isf)

        assert isf == before


class TestCrossBackendInvariants:
    """The two things that make the backends agree, pinned structurally.

    `TestBackendAgreement` samples 16 instances. Sampling can only catch a
    divergence an instance happens to exercise, so the two mechanisms that make
    agreement hold at all are asserted directly here.
    """

    @requires_compiled
    def test_the_compiled_backend_does_not_enforce_format_keywords(self) -> None:
        """`format` must be off, because the consumer does not check it either.

        Volatility 3 builds its validator with no `format_checker`, so a profile
        with an unparseable `metadata.producer.datetime` loads fine there. With
        `use_formats=True` the compiled path would reject it and Pakunoda would
        refuse profiles Volatility accepts.
        """
        isf = _minimal_isf()
        isf["metadata"]["producer"] = {
            "name": "pakunoda", "version": "0.1.0", "datetime": "not-a-date",
        }

        compiled_ok, _ = _schema_verdict(isf, compiled=True)
        interpreted_ok, _ = _schema_verdict(isf, compiled=False)

        assert compiled_ok is True
        assert interpreted_ok is True

    @requires_compiled
    def test_each_backend_resolves_a_different_draft_and_that_is_recorded(self) -> None:
        """Neither library is told which draft to use, so pin what they pick.

        The vendored schema's `$schema` is the version-less
        `http://json-schema.org/schema#`, which resolves to no known metaschema,
        so each library falls back to its own newest generator -- and they land on
        *different* drafts. That is invisible while the schema uses only
        type/enum/oneOf/$ref/additionalProperties, all draft-stable. This is the
        tripwire for the day that stops being true: if either side moves, the
        agreement suite's 16 samples stop being sufficient evidence.
        """
        import fastjsonschema
        import jsonschema

        schema = isf_validator._load_isf_schema()
        assert schema is not None

        compiled_draft = fastjsonschema._get_code_generator_class(schema).__name__
        interpreted_draft = jsonschema.validators.validator_for(schema).__name__

        assert compiled_draft == "CodeGeneratorDraft2019", compiled_draft
        assert interpreted_draft == "Draft202012Validator", interpreted_draft

    def test_the_unresolvable_schema_keyword_is_still_unresolvable(self) -> None:
        """Pins *why* the draft is unpinned, so the reason cannot silently lapse.

        If upstream ever gives the vendored schema a concrete `$schema`, both
        libraries stop guessing and the draft-divergence tripwire above becomes
        obsolete rather than merely passing.
        """
        schema = isf_validator._load_isf_schema()
        assert schema is not None
        assert schema.get("$schema") == "http://json-schema.org/schema#"
