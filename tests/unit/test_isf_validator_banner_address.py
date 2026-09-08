"""The one symbol whose *address* the validator judges.

Volatility 3's aarch64 automagic derives the address width straight from
``linux_banner.address`` -- ``va_bits = (address ^ (2**64 - 1)).bit_length() +
1`` -- so a zero there asks it to build a 65-bit translation layer and the
profile never loads. Measured before `_check_banner_address` existed:
``validate_isf`` returned ``is_valid=True`` on exactly that profile, with no
error and no warning. `CRITICAL_SYMBOLS` is satisfied by the *name* alone, and
the banner check beside it reads only ``constant_data``.

`pipeline.assess_vol3_loadability` did not cover the gap either: the stacker
contract asks for the name and the ``constant_data``, and a zero-addressed
symbol supplies both. `TestAnAbsentBannerIsTheGatesJob` below pins the half of
the question that gate *does* answer, which is why this module deliberately
does not make an absent ``linux_banner`` an error too.

Every expected value here is written out by hand. ``_REAL_BANNER_VA`` is a real
x86_64 kernel-image virtual address; the point of the control case is to fail
if the check is ever widened into rejecting a correct profile.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from pakunoda.generators.isf_validator import ValidationResult, validate_isf
from pakunoda.pipeline import assess_vol3_loadability
from tests.conftest import isf

#: A real x86_64 kernel-image VA for ``linux_banner``.
_REAL_BANNER_VA = 0xFFFFFFFF82352860

_BANNER_BYTES = b"Linux version 6.14.0-37-generic (buildd@lcy02) #1 SMP\n\x00"
_BANNER_CONSTANT_DATA = base64.b64encode(_BANNER_BYTES).decode("ascii")

#: The same corpus profile `test_pipeline_loadability.py` grades, read from
#: disk so the coverage claim below is made against a document Pakunoda
#: actually emitted rather than a synthetic stand-in.
_CENTOS_7_READINESS = (
    Path(__file__).parent.parent / "fixtures" / "isf" / "centos_7_readiness.json"
)


def _banner_symbol(address: Any) -> dict[str, Any]:
    """A well-formed ``linux_banner`` entry carrying *address*."""
    return {
        "address": address,
        "type": {
            "kind": "array",
            "count": len(_BANNER_BYTES),
            "subtype": {"kind": "base", "name": "char"},
        },
        "constant_data": _BANNER_CONSTANT_DATA,
    }


def _profile_with_banner(address: Any) -> dict[str, Any]:
    return isf(symbols={"linux_banner": _banner_symbol(address)})


def _banner_errors(result: ValidationResult) -> list[str]:
    return [error for error in result.errors if "linux_banner" in error]


class TestAZeroAddressIsAnError:
    """The measured gap: unloadable, and previously reported as valid."""

    def test_a_zero_addressed_banner_is_not_valid(self) -> None:
        result = validate_isf(_profile_with_banner(0), check_schema=False)

        assert result.is_valid is False

    def test_the_reason_names_linux_banner(self) -> None:
        """A reader has to be told which symbol to go and fix."""
        result = validate_isf(_profile_with_banner(0), check_schema=False)

        assert _banner_errors(result) != []

    def test_the_zero_is_an_error_and_not_merely_a_warning(self) -> None:
        """The distinction the fix turns on: warnings leave `is_valid` True."""
        result = validate_isf(_profile_with_banner(0), check_schema=False)

        assert _banner_errors(result) != []
        assert "linux_banner" not in " ".join(result.warnings)


class TestAnUnreadableAddressIsAnError:
    """A ``linux_banner`` whose address is not a number is no better than a zero."""

    def test_a_banner_with_no_address_key_at_all_is_not_valid(self) -> None:
        symbol = _banner_symbol(0)
        del symbol["address"]

        result = validate_isf(
            isf(symbols={"linux_banner": symbol}), check_schema=False
        )

        assert result.is_valid is False

    def test_a_string_address_is_not_valid(self) -> None:
        result = validate_isf(
            _profile_with_banner("0xffffffff82352860"), check_schema=False
        )

        assert result.is_valid is False

    def test_a_boolean_address_is_not_valid(self) -> None:
        """``bool`` is a subclass of ``int``, so ``True`` walked straight past.

        Measured on the check as written: ``isinstance(True, int)`` is True and
        ``True == 0`` is False, so ``{"address": true}`` was accepted and
        ``is_valid`` came back True. Volatility would read it as the address
        ``1`` and derive a 65-bit layer from it, which is the same failure the
        zero case exists for. The schema's ``"number"`` type does refuse a
        boolean, but only on the `check_schema` path, and this suite -- like
        `pipeline`'s own contract checks -- runs with it off.
        """
        result = validate_isf(_profile_with_banner(True), check_schema=False)

        assert result.is_valid is False
        assert _banner_errors(result) != []

    def test_a_negative_address_is_not_valid(self) -> None:
        """The same aarch64 formula, failing the same way as a zero.

        ``(-1) ^ (2**64 - 1)`` has a 64-bit magnitude in Python, so a negative
        address asks for the 65-bit translation layer too. The vendored ISF
        schema types the field ``"number"`` with no ``minimum``, so nothing
        else in the pipeline refuses one.
        """
        result = validate_isf(_profile_with_banner(-1), check_schema=False)

        assert result.is_valid is False
        assert _banner_errors(result) != []

    def test_a_banner_entry_that_is_not_a_dict_is_not_valid(self) -> None:
        """The ternary's ``else`` arm, which no test reached.

        `coverage` does not model a conditional expression as a branch, so a
        ``linux_banner`` whose value is not a mapping -- a bare address, say,
        written by a hand-edited profile -- was an unexercised path that
        reported as fully covered.
        """
        result = validate_isf(
            isf(symbols={"linux_banner": _REAL_BANNER_VA}), check_schema=False
        )

        assert result.is_valid is False
        assert _banner_errors(result) != []


class TestACorrectBannerStaysValid:
    """The guard against over-tightening. This one must not fail."""

    def test_a_real_address_with_real_constant_data_is_valid(self) -> None:
        result = validate_isf(
            _profile_with_banner(_REAL_BANNER_VA), check_schema=False
        )

        assert result.is_valid is True
        assert result.errors == []

    def test_the_correct_banner_raises_no_banner_warning_either(self) -> None:
        result = validate_isf(
            _profile_with_banner(_REAL_BANNER_VA), check_schema=False
        )

        assert "linux_banner" not in " ".join(result.warnings)


class TestAnAbsentBannerIsTheGatesJob:
    """Why absence is deliberately not a second error here.

    `assess_vol3_loadability` already refuses a profile with no
    ``linux_banner`` -- the stacker contract names the symbol -- so the CLI
    already exits 3 on one. Duplicating that verdict inside `validate_isf`
    would additionally reclassify every minimal synthetic profile in this
    suite, which is a change to what ``is_valid`` means rather than a fix to
    the measured gap.
    """

    @staticmethod
    def _corpus_profile() -> dict[str, Any]:
        with _CENTOS_7_READINESS.open(encoding="utf-8") as handle:
            loaded: dict[str, Any] = json.load(handle)
        return loaded

    def test_an_absent_banner_leaves_the_document_valid(self) -> None:
        result = validate_isf(isf(), check_schema=False)

        assert result.is_valid is True

    def test_an_absent_banner_is_reported_as_a_missing_critical_symbol(self) -> None:
        result = validate_isf(isf(), check_schema=False)

        assert "Missing critical symbol: linux_banner" in result.warnings

    def test_the_loadability_gate_refuses_a_profile_with_no_banner(self) -> None:
        """The coverage this module relies on, pinned rather than asserted in prose."""
        profile = self._corpus_profile()
        del profile["symbols"]["linux_banner"]

        verdict = assess_vol3_loadability(
            profile, ValidationResult(is_valid=True), "x86_64"
        )

        assert verdict.loadable is False
        assert [gate.contract for gate in verdict.broken_gates] == [
            "volatility3.automagic.LinuxStacker"
        ]

    def test_the_same_gate_does_not_catch_a_zero_address(self) -> None:
        """Why the validator had to be the one to grow the check."""
        profile = self._corpus_profile()
        profile["symbols"]["linux_banner"]["address"] = 0

        verdict = assess_vol3_loadability(
            profile, ValidationResult(is_valid=True), "x86_64"
        )

        assert verdict.broken_gates == ()
