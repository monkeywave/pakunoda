"""WI-4: the ``metadata.producer`` block Volatility 3 will actually accept.

Several Vol3 plugins gate on the producer block rather than on the types they
need. `linux.malware.hidden_modules` calls
``symbol_space.verify_table_versions("dwarf2json", ...)`` and raises
``SymbolSpaceError`` unless some loaded table declares
``producer.name == "dwarf2json"`` with a parseable version >= 0.8.0;
``linux.kmsg``/``linux.dmesg`` silently return nothing unless the same block
declares a version > 0.4.1 (or none at all). Both match on the *name*, so a
truthful ``"pakunoda"`` failed them no matter how complete the profile was.

Pakunoda therefore declares the identity those gates were written to accept and
keeps its real provenance nested under `PAKUNODA_PROVENANCE_KEY`. These tests
pin both halves: the exact predicate Volatility applies, reimplemented here so
a change to our block fails locally rather than in a plugin run, and the nested
provenance every internal consumer reads instead of the outer name.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

import pytest

from pakunoda import __version__
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PRODUCER_NAME,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
    VOL3_PRODUCER_NAME,
    VOL3_PRODUCER_VERSION,
)
from pakunoda.core.type_store import TypeStore
from pakunoda.generators.isf_validator import (
    dangling_type_references,
    hidden_modules_gate_fails,
    kmsg_gate_fails,
    parsed_producer_version,
    validate_isf,
)
from pakunoda.pipeline import PipelineResult, stamp_reconstructed_provenance
from pakunoda.pipeline_stages.keys import DONOR_PROVENANCE_KEY
from pakunoda.pipeline_stages.provenance import stamp_selected_donor_provenance
from tests.conftest import POINTER_BASE_TYPE
from tests.conftest import isf as _skeleton_isf

# The mocked no-BTF plumbing lives with the validation-stage suite; reusing it
# keeps one definition of "what a WS8 run looks like" rather than a second one
# that could drift.
from tests.unit.test_pipeline_donor_provenance import DONOR_PRODUCER
from tests.unit.test_pipeline_validation_stage import _run_ws8_branch

#: dwarf2json's own name, spelled as another tool's identifier rather than
#: imported, because that is what it is on the corpus files these gates read.
_DWARF2JSON = "dwarf2json"


# ---------------------------------------------------------------------------
# The three emission legs, each built the way the pipeline builds it.
# ---------------------------------------------------------------------------


def _generated_isf() -> dict[str, Any]:
    """What `ISFGenerator.generate()` hands back, as an ISF dict.

    Both reconstruction legs -- BTF and WS8 structural recovery -- end in
    `TypeStore.to_isf_dict`, so this is where their producer block comes from.
    """
    store = TypeStore()
    store.base_types["pointer"] = dict(POINTER_BASE_TYPE)
    return store.to_isf_dict()


def _reconstructed_leg() -> dict[str, Any]:
    """The BTF leg: types read out of the dump's own metadata."""
    isf = _generated_isf()
    stamp_reconstructed_provenance(PipelineResult(), isf)
    return isf


def _ws8_leg() -> dict[str, Any]:
    """The research leg, driven through the real `_try_ws8_recovery` branch."""
    result = _run_ws8_branch(_generated_isf())
    assert result.isf_json is not None
    return result.isf_json


def _donor_leg() -> dict[str, Any]:
    """The pre-BTF leg: a borrowed dwarf2json profile, stamped as selected."""
    isf = _skeleton_isf(producer=dict(DONOR_PRODUCER))
    result = PipelineResult()
    result.metadata["profile_selected"] = "centos-7-3.10.0-1160.el7.x86_64.json"
    stamp_selected_donor_provenance(result, isf)
    return isf


_LEGS: dict[str, Callable[[], dict[str, Any]]] = {
    "reconstructed": _reconstructed_leg,
    "ws8": _ws8_leg,
    "donor": _donor_leg,
}

_every_leg = pytest.mark.parametrize("leg", sorted(_LEGS), ids=sorted(_LEGS))


# ---------------------------------------------------------------------------
# Volatility's own predicate, reimplemented -- in the shipped code, not here.
# ---------------------------------------------------------------------------

#: It moved out of this file when WI-6 made the producer gate part of the
#: plugin-readiness report: the check has to run in production now, and a test
#: copy that agreed with Volatility while the shipped copy did not would be the
#: one failure mode this suite exists to prevent. The names below stay, so
#: every assertion still reads as "what Volatility would do".
_parsed_version = parsed_producer_version
_hidden_modules_raises = hidden_modules_gate_fails
_kmsg_returns_nothing = kmsg_gate_fails


class TestTheVol3ProducerGate:
    """The regression WI-4 exists to hold, pinned against Vol3's own logic."""

    @_every_leg
    def test_hidden_modules_does_not_raise(self, leg: str) -> None:
        assert _hidden_modules_raises(_LEGS[leg]()) is False

    @_every_leg
    def test_kmsg_is_not_silently_emptied(self, leg: str) -> None:
        assert _kmsg_returns_nothing(_LEGS[leg]()) is False

    def test_the_old_pakunoda_producer_block_fails_both_gates(self) -> None:
        """Non-vacuity: this is the block that produced the bug report.

        Without it, a predicate that returned the right answer for the wrong
        reason -- say, one that never found a table at all -- would pass every
        assertion above.
        """
        broken = _skeleton_isf(producer={"name": PRODUCER_NAME, "version": __version__})

        assert _hidden_modules_raises(broken) is True
        assert _kmsg_returns_nothing(broken) is False  # kmsg tolerates silence

    def test_a_pre_0_8_0_dwarf2json_still_fails_hidden_modules(self) -> None:
        """The version half of the gate, independent of the name half."""
        stale = _skeleton_isf(producer={"name": _DWARF2JSON, "version": "0.7.9"})

        assert _hidden_modules_raises(stale) is True

    def test_a_pre_0_4_1_dwarf2json_empties_kmsg(self) -> None:
        stale = _skeleton_isf(producer={"name": _DWARF2JSON, "version": "0.4.1"})

        assert _kmsg_returns_nothing(stale) is True

    def test_the_declared_version_parses_the_way_volatility_parses_it(self) -> None:
        """A version Volatility cannot parse is a version it treats as absent."""
        parsed = _parsed_version({"name": VOL3_PRODUCER_NAME, "version": VOL3_PRODUCER_VERSION})

        assert parsed is not None
        assert parsed >= (0, 8, 0)
        assert parsed > (0, 4, 1)


class TestTheProducerShape:
    """What each leg actually writes into ``metadata.producer``."""

    @_every_leg
    def test_the_nested_block_names_pakunoda_and_its_version(self, leg: str) -> None:
        nested = _LEGS[leg]()["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]

        assert nested["name"] == PRODUCER_NAME
        assert nested["version"] == __version__

    @_every_leg
    def test_the_outer_slot_declares_a_producer_volatility_accepts(self, leg: str) -> None:
        producer = _LEGS[leg]()["metadata"]["producer"]

        assert producer["name"] == _DWARF2JSON
        assert _parsed_version(producer) is not None

    def test_the_reconstructed_legs_declare_our_compatibility_identity(self) -> None:
        """Nothing is borrowed on these legs, so the version is ours to pick."""
        for leg in (_reconstructed_leg(), _ws8_leg()):
            producer = leg["metadata"]["producer"]
            assert producer["name"] == VOL3_PRODUCER_NAME
            assert producer["version"] == VOL3_PRODUCER_VERSION
            assert producer[PAKUNODA_PROVENANCE_KEY][PROFILE_MODE_KEY] == (
                PROFILE_MODE_RECONSTRUCTED
            )

    def test_the_donor_leg_keeps_the_donors_own_identity(self) -> None:
        """A genuine dwarf2json block already passes the gate; ours would
        only overwrite information a reader needs."""
        producer = _donor_leg()["metadata"]["producer"]

        assert producer["name"] == DONOR_PRODUCER["name"]
        assert producer["version"] == DONOR_PRODUCER["version"]
        nested = producer[PAKUNODA_PROVENANCE_KEY]
        assert nested[PROFILE_MODE_KEY] == PROFILE_MODE_SELECTED
        assert nested[DONOR_PROVENANCE_KEY]["producer"] == DONOR_PRODUCER

    def test_the_reconstructed_datetime_is_a_utc_iso8601_instant(self) -> None:
        """The schema declares ``format: date-time`` on this field.

        Neither validator backend checks formats -- both are configured to
        match Volatility, which checks none -- so the only thing keeping the
        value honest is this test.
        """
        stamp = _reconstructed_leg()["metadata"]["producer"]["datetime"]

        assert stamp.endswith("Z")
        parsed = datetime.fromisoformat(stamp.removesuffix("Z") + "+00:00")
        assert parsed.tzinfo is not None
        assert parsed.utcoffset() == timezone.utc.utcoffset(None)


class TestSchemaConformanceSurvivesTheNesting:
    """ISF 6.2.0 closes `metadata` but leaves `metadata.producer` open.

    `element_metadata` declares ``additionalProperties: false`` in every one of
    its four `oneOf` branches, so nesting beside `producer` would fail every
    profile. `metadata_producer` declares no such restriction, which is the
    only reason `PAKUNODA_PROVENANCE_KEY` can live where it does.
    """

    @_every_leg
    def test_the_leg_passes_full_schema_validation(self, leg: str) -> None:
        result = validate_isf(_LEGS[leg](), check_schema=True)

        assert [e for e in result.errors if "schema" in e.lower()] == []


class TestAttributionIgnoresTheCompatibilityIdentity:
    """`_is_authored` must not be fooled by the name in the outer slot.

    Every leg now declares `dwarf2json` there. A check reading it would call a
    BTF reconstruction's own defects inherited, and would have called a
    selected donor's inherited references ours before that -- the measured
    failure, 14 errors on `centos-7`.
    """

    #: A symbol typed against a struct the profile does not define. Not a name
    #: `KNOWN_SYMBOL_TYPES` spells, so the descriptor-equality rule cannot
    #: decide it and the *mode* is left as the only difference between the two
    #: profiles below.
    _DANGLE = {
        "module_kset": {
            "address": 0x1000,
            "type": {
                "kind": "pointer",
                "subtype": {"kind": "struct", "name": "kobj_set"},
            },
        }
    }

    def _leg_with_a_dangle(self, leg: str) -> dict[str, Any]:
        isf = _LEGS[leg]()
        isf["symbols"].update(self._DANGLE)
        return isf

    def test_a_reconstructed_dangle_is_ours(self) -> None:
        report = dangling_type_references(self._leg_with_a_dangle("reconstructed"))

        assert "module_kset" in report.authored
        assert report.inherited == {}

    def test_a_selected_donor_dangle_is_not_ours(self) -> None:
        report = dangling_type_references(self._leg_with_a_dangle("donor"))

        assert report.authored == {}
        assert "kobj_set" in report.inherited

    def test_the_summary_still_names_the_donor(self) -> None:
        """Attribution reads the nested donor record, never the outer name --
        which happens to agree here, and would not on a reconstruction."""
        report = dangling_type_references(self._leg_with_a_dangle("donor"))

        assert report.donor_producer == _DWARF2JSON
        assert report.producer == PRODUCER_NAME
