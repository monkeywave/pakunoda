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
import warnings
from typing import TYPE_CHECKING, Any, NamedTuple

import pytest

from pakunoda.generators import isf_validator
from pakunoda.generators.isf_validator import (
    SCHEMA_UNCHECKED_ERROR_PREFIX,
    _compiled_schema_validator,
    _interpreted_schema_validator,
    validate_isf,
)
from tests.conftest import POINTER_BASE_TYPE, isf

if TYPE_CHECKING:
    from collections.abc import Iterator

COMPILED_AVAILABLE = _compiled_schema_validator() is not None

requires_compiled = pytest.mark.skipif(
    not COMPILED_AVAILABLE,
    reason="fastjsonschema not installed — compiled validator unavailable",
)

VALID_POINTER = POINTER_BASE_TYPE


def _minimal_isf() -> dict[str, Any]:
    """Smallest ISF that satisfies the 6.2.0 schema and the structural checks."""
    return isf()


def _isf(**sections: dict[str, Any]) -> dict[str, Any]:
    """Return a minimal ISF whose named sections carry the given extra entries."""
    profile = _minimal_isf()
    for name, entries in sections.items():
        profile[name].update(entries)
    return profile


def _isf_without(section: str, key: str) -> dict[str, Any]:
    """Return a minimal ISF with one key removed from one section."""
    profile = _minimal_isf()
    del profile[section][key]
    return profile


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


class Verdict(NamedTuple):
    """What one backend concluded about one instance."""

    is_valid: bool
    flagged: bool
    message: str


def _schema_verdict(isf: dict[str, Any], *, compiled: bool) -> Verdict:
    """Validate ``isf`` with one backend and report what it concluded.

    ``compiled=False`` forces the ``jsonschema`` fallback by making the compiled
    validator report itself unavailable, exactly as an absent ``fastjsonschema``
    would.

    ``message`` is the reported schema violation, empty when there is none. It is
    carried out because the verdict alone cannot see a *diagnosability*
    regression: a backend that names the whole ``metadata`` blob instead of the
    one bad field reaches the identical verdict.
    """
    with pytest.MonkeyPatch.context() as mp:
        if not compiled:
            mp.setattr(isf_validator, "_compiled_schema_validator", lambda: None)
        result = validate_isf(copy.deepcopy(isf))
    violations = [err for err in result.errors if err.startswith("JSON schema violation")]
    return Verdict(result.is_valid, bool(violations), violations[0] if violations else "")


@pytest.fixture
def interpreted_only(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Force the fallback path, with the interpreted validator built from scratch.

    The cache is cleared on both sides: an already-built validator would survive
    the sabotage these tests apply, and a sabotaged one must not leak out into
    the rest of the session.
    """
    monkeypatch.setattr(isf_validator, "_compiled_schema_validator", lambda: None)
    _interpreted_schema_validator.cache_clear()
    yield
    _interpreted_schema_validator.cache_clear()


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
        compiled = _schema_verdict(isf, compiled=True)
        interpreted = _schema_verdict(isf, compiled=False)

        assert compiled.is_valid == interpreted.is_valid, (
            f"{name}: compiled={compiled.is_valid} interpreted={interpreted.is_valid}"
        )
        assert compiled.flagged == interpreted.flagged, (
            f"{name}: schema violation flagged inconsistently"
        )
        assert compiled.flagged is not expected, (
            f"{name}: expected schema-conformant={expected}, got flagged={compiled.flagged}"
        )
        # Both backends must say *something* about a rejection. The wording
        # necessarily differs (they are different libraries), so what each one has
        # to name is pinned per case in `TestViolationMessages`.
        for backend, verdict in (("compiled", compiled), ("interpreted", interpreted)):
            assert bool(verdict.message) is not expected, (
                f"{name}: {backend} message {verdict.message!r} "
                f"does not match schema-conformant={expected}"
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


class TestViolationMessages:
    """What each backend must *name* when it rejects, not merely that it rejects.

    The agreement suite compares verdicts, and verdicts are blind to a message
    that stops naming the offending element: `element_metadata` is a `oneOf`, so
    the interpreted backend can report either the one bad enum value or the entire
    `metadata` blob and reject in both cases. These pin the specific element.
    """

    ONEOF_CASES: tuple[tuple[str, dict[str, Any], str], ...] = (
        # metadata.linux.symbols[0].kind -- a section Pakunoda generates itself.
        (
            "nix_metadata_bad_kind",
            _isf(
                metadata={
                    "linux": {**NIX_METADATA, "symbols": [{"kind": "nope", "name": "vmlinux"}]}
                }
            ),
            "'nope' does not match '^(dwarf|symtab|system-map)$'",
        ),
        # user_types.x.fields.f.type -- the element_type_descriptor oneOf. Here
        # every branch fails on the same unknown kind, so the most specific error
        # available *is* the descriptor itself; what matters is that the message
        # is anchored on that four-character object and not on all of user_types.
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
            "{'kind': 'bogus'} is not valid under any of the given schemas",
        ),
    )

    GENERIC_ONEOF_MESSAGE = "is not valid under any of the given schemas"

    @pytest.mark.parametrize(
        ("name", "isf", "expected_message"),
        ONEOF_CASES,
        ids=[case[0] for case in ONEOF_CASES],
    )
    def test_interpreted_backend_names_the_offending_element_under_oneof(
        self, name: str, isf: dict[str, Any], expected_message: str
    ) -> None:
        """`best_match` descends into the failing `oneOf` branch; the first error does not.

        Reporting the first error instead anchors the message at the enclosing
        object and prints the whole blob, which says nothing about which field is
        wrong.
        """
        verdict = _schema_verdict(isf, compiled=False)

        assert verdict.flagged, f"{name}: no schema violation reported"
        assert verdict.message == f"JSON schema violation: {expected_message}"

    def test_bad_enum_under_oneof_does_not_report_the_whole_metadata_blob(self) -> None:
        """The regression tripwire, stated as the thing that must not come back."""
        isf = _isf(
            metadata={
                "linux": {**NIX_METADATA, "symbols": [{"kind": "nope", "name": "vmlinux"}]}
            }
        )

        verdict = _schema_verdict(isf, compiled=False)

        assert self.GENERIC_ONEOF_MESSAGE not in verdict.message, verdict.message
        assert "nope" in verdict.message, verdict.message

    def test_interpreted_message_matches_what_jsonschema_validate_would_raise(self) -> None:
        """The replaced `jsonschema.validate` raised `best_match`; keep that wording.

        Pins the equivalence rather than the string, so the message tracks the
        library instead of drifting from it.
        """
        import jsonschema

        isf = _isf(
            metadata={
                "linux": {**NIX_METADATA, "symbols": [{"kind": "nope", "name": "vmlinux"}]}
            }
        )
        schema = isf_validator._load_isf_schema()
        assert schema is not None
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            reference = jsonschema.validators.validator_for(schema)(schema)
        expected = jsonschema.exceptions.best_match(reference.iter_errors(isf))
        assert expected is not None

        verdict = _schema_verdict(isf, compiled=False)

        assert verdict.message == f"JSON schema violation: {expected.message}"


class TestUnrunnableSchemaCheck:
    """`check_schema=True` plus no usable backend must never read as a pass.

    Every one of these builds a profile the schema *does* reject, then removes the
    means to notice. The old code treated "no validator" as "nothing to check" and
    returned `is_valid=True` with no schema error at all, certifying a
    schema-violating profile as clean.
    """

    @staticmethod
    def _schema_violating_isf() -> dict[str, Any]:
        return _isf(base_types={"pointer": {**VALID_POINTER, "endian": "sideways"}})

    def _assert_admitted_failure(self, result: isf_validator.ValidationResult) -> None:
        assert not result.is_valid, "an unperformed schema check was reported as valid"
        unchecked = [
            err for err in result.errors if err.startswith(SCHEMA_UNCHECKED_ERROR_PREFIX)
        ]
        assert unchecked, f"no unperformed-check error recorded: {result.errors}"

    def test_metaschema_deprecation_promoted_to_error(self, interpreted_only: None) -> None:
        """The live case: `validator_for` warns, and `-W error` turns that into a raise.

        The vendored schema's `$schema` is version-less, so `validator_for` emits
        `DeprecationWarning: The metaschema specified by $schema was not found`.
        pytest's `filterwarnings` ignore does not apply outside pytest, and
        `jsonschema` says it will make this an error, so construction failing here
        is a matter of when, not if.
        """
        import jsonschema  # noqa: F401 — pre-imported so only validator_for can warn

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            result = validate_isf(self._schema_violating_isf())

        self._assert_admitted_failure(result)
        assert any("metaschema" in err for err in result.errors), result.errors

    def test_validator_construction_failure_reports_why(
        self, interpreted_only: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The underlying exception text travels into the error, not just a debug log."""
        import jsonschema.validators

        def explode(schema: dict[str, Any]) -> Any:
            raise RuntimeError("no code generator for this draft")

        monkeypatch.setattr(jsonschema.validators, "validator_for", explode)

        result = validate_isf(self._schema_violating_isf())

        self._assert_admitted_failure(result)
        assert any("no code generator for this draft" in err for err in result.errors)

    def test_absent_jsonschema_with_no_compiled_backend(
        self, interpreted_only: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Neither library installed is a broken install, not a clean profile."""
        monkeypatch.setitem(sys.modules, "jsonschema", None)

        result = validate_isf(self._schema_violating_isf())

        self._assert_admitted_failure(result)
        assert any("jsonschema is not installed" in err for err in result.errors)

    def test_unloadable_schema(
        self, interpreted_only: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without the schema itself there is nothing to validate against."""
        monkeypatch.setattr(isf_validator, "_load_isf_schema", lambda: None)

        result = validate_isf(self._schema_violating_isf())

        self._assert_admitted_failure(result)
        assert any("schema could not be loaded" in err for err in result.errors)

    def test_unperformed_is_not_confused_with_a_violation(
        self, interpreted_only: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unperformed check and a rejected profile stay distinguishable.

        The two carry different prefixes so a caller reading the errors can tell
        "we could not check" from "the profile is wrong".
        """
        monkeypatch.setattr(isf_validator, "_load_isf_schema", lambda: None)

        result = validate_isf(_minimal_isf())

        assert not result.is_valid
        assert not any(err.startswith("JSON schema violation") for err in result.errors)

    def test_structural_checks_still_run_when_the_schema_check_cannot(
        self, interpreted_only: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Losing the schema backend must not cost the cheap checks as well."""
        monkeypatch.setattr(isf_validator, "_load_isf_schema", lambda: None)
        isf = _isf_without("base_types", "pointer")

        result = validate_isf(isf)

        assert any("pointer" in err for err in result.errors), result.errors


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

        assert _schema_verdict(isf, compiled=True).is_valid is True
        assert _schema_verdict(isf, compiled=False).is_valid is True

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
