"""R75: type descriptors that reference a definition the profile does not carry.

Nothing in `_validate_isf_structure` used to read `symbols[*]["type"]` or
`user_types[*].fields[*].type` at all, so a symbol could be typed against a
struct absent from the same ISF and validation stayed silent. Volatility then
fails at plugin run time, on a profile Pakunoda certified.

The live hazard is the donor path: `profile_selector._apply_live_kallsyms`
writes `KNOWN_SYMBOL_TYPES` descriptors into a *borrowed* profile's namespace,
which need not define `kset`, `taint_flag`, `printk_ringbuffer` or
`ctl_table_root`. That is an authored defect and an error. A donor's own
unresolvable references are not ours, are routine (43--97 per profile across
the corpus), and are one summarised warning -- so these tests pin the
*attribution* rule as hard as they pin the walk.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PRODUCER_NAME,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
    VOL3_PRODUCER_NAME,
    VOL3_PRODUCER_VERSION,
)
from pakunoda.generators.isf_generator import MAX_RESOLVE_DEPTH
from pakunoda.generators.isf_validator import (
    _DANGLING_WARNING_LIMIT,
    _DONOR_PROVENANCE_KEY,
    _MAX_DESCRIPTOR_DEPTH,
    _descriptor_targets,
    dangling_type_references,
    validate_isf,
)
from pakunoda.generators.known_symbols import KNOWN_SYMBOL_TYPES
from pakunoda.pipeline import (
    DONOR_PROVENANCE_KEY,
    PipelineResult,
    stamp_selected_donor_provenance,
)
from tests.conftest import isf as _skeleton_isf

_SUMMARY_MARKER = "resolve to no definition"

#: dwarf2json's own name, as it appears in a borrowed profile's metadata. A
#: literal on purpose: it is another tool's identifier, not ours, and the
#: corpus assertions below read it back off real files.
_DONOR = "dwarf2json"


def _isf(
    *,
    producer: str,
    mode: str | None = None,
    symbols: dict[str, Any] | None = None,
    user_types: dict[str, Any] | None = None,
    base_types: dict[str, Any] | None = None,
    enums: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """`conftest.isf` with the producer given as a name and an optional mode.

    `producer` is required rather than defaulted: every dangle in this suite is
    judged by attribution, so a profile with no declared origin would be
    testing something other than what these tests claim to test.

    `conftest.isf` supplies `format: 6.2.0` and a `pointer` base type, the
    latter so the pointer-base-type error never contaminates an "exactly one
    error" assertion. It does *not* supply `void`, which is what lets
    `TestVoidIsWhitelisted` below exercise the whitelist without a builder of
    its own.

    `producer == PRODUCER_NAME` builds the shape a Pakunoda emission really
    has since WI-4: `VOL3_PRODUCER_NAME` in the outer slot, because several
    Volatility plugins refuse to run against any other producer name, and
    Pakunoda's own identity nested beneath it. Any other `producer` builds a
    file Pakunoda never wrote -- a raw dwarf2json donor -- which carries its
    own name in the outer slot and nests nothing.
    """
    if producer == PRODUCER_NAME:
        producer_block: dict[str, Any] = {
            "name": VOL3_PRODUCER_NAME,
            "version": VOL3_PRODUCER_VERSION,
            PAKUNODA_PROVENANCE_KEY: {"name": PRODUCER_NAME},
        }
    else:
        producer_block = {"name": producer}
    if mode is not None:
        nested = producer_block.setdefault(
            PAKUNODA_PROVENANCE_KEY, {"name": PRODUCER_NAME}
        )
        nested[PROFILE_MODE_KEY] = mode
    return _skeleton_isf(
        producer=producer_block,
        symbols=symbols,
        user_types=user_types,
        base_types=base_types,
        enums=enums,
    )


def _struct(fields: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "struct", "size": 8, "fields": fields}


def _summaries(warnings: list[str]) -> list[str]:
    return [w for w in warnings if _SUMMARY_MARKER in w]


class TestAuthoredDanglesAreErrors:
    """The curated map wrote it, so the profile must be able to honour it."""

    def test_a_curated_descriptor_with_no_definition_is_one_error(self) -> None:
        isf = _isf(
            # deepcopy, not the map's own object: the rule is descriptor
            # *equality*, and passing the identical object would let an
            # `is` comparison pass this test too.
            symbols={
                "module_kset": {
                    "address": 0x1000,
                    "type": copy.deepcopy(KNOWN_SYMBOL_TYPES["module_kset"]),
                }
            },
            user_types={},
            producer=_DONOR,
        )
        result = validate_isf(isf, check_schema=False)

        assert len(result.errors) == 1
        assert "module_kset" in result.errors[0]
        assert "kset" in result.errors[0]
        assert result.is_valid is False

    def test_the_same_descriptor_resolves_when_the_target_exists(self) -> None:
        """Guards the finding against being unconditional."""
        isf = _isf(
            symbols={
                "module_kset": {
                    "address": 0x1000,
                    "type": copy.deepcopy(KNOWN_SYMBOL_TYPES["module_kset"]),
                }
            },
            user_types={"kset": _struct({})},
            producer=_DONOR,
        )
        report = dangling_type_references(isf)

        assert report.authored == {}
        assert report.inherited == {}

    def test_a_reconstructed_profile_owns_every_symbol_dangle(self) -> None:
        """The second attribution route: reconstructed mode, uncurated name.

        A reconstructed profile's every type came from the dump's own BTF, so
        there is no donor to inherit a dangle from and the name need not be one
        `KNOWN_SYMBOL_TYPES` covers.
        """
        isf = _isf(
            symbols={
                "some_local_symbol": {
                    "address": 0x1000,
                    "type": {"kind": "struct", "name": "never_emitted"},
                }
            },
            producer=PRODUCER_NAME,
            mode=PROFILE_MODE_RECONSTRUCTED,
        )
        report = dangling_type_references(isf)

        assert report.authored == {"some_local_symbol": ["never_emitted"]}
        assert report.inherited == {}


class TestAttributionDecidesSeverity:
    """Without this split the whole no-BTF donor path would validate as invalid."""

    def test_a_donors_own_spelling_is_a_warning_and_stays_valid(self) -> None:
        """Same missing `kset`, but a descriptor the curated map never wrote."""
        isf = _isf(
            symbols={
                "module_kset": {
                    "address": 0x1000,
                    "type": {
                        "kind": "pointer",
                        "subtype": {"kind": "struct", "name": "kobj_set"},
                    },
                }
            },
            user_types={},
            producer=_DONOR,
        )
        result = validate_isf(isf, check_schema=False)

        assert result.errors == []
        assert result.is_valid is True
        assert len(_summaries(result.warnings)) == 1
        assert "kobj_set" in _summaries(result.warnings)[0]

    def test_a_field_dangle_is_never_authored(self) -> None:
        """No field descriptor comes from `KNOWN_SYMBOL_TYPES`, even when the
        field's *name* collides with a curated symbol name.

        Reconstructed mode, so the rule is load-bearing: in a profile where
        every *symbol* dangle would be authored, this field dangle still is
        not, because `_is_authored` is never consulted for field positions.
        """
        isf = _isf(
            user_types={
                "holder": _struct(
                    {
                        "module_kset": {
                            "offset": 0,
                            "type": copy.deepcopy(
                                KNOWN_SYMBOL_TYPES["module_kset"]
                            ),
                        }
                    }
                )
            },
            producer=PRODUCER_NAME,
            mode=PROFILE_MODE_RECONSTRUCTED,
        )
        report = dangling_type_references(isf)

        assert report.authored == {}
        assert report.inherited == {"kset": ["holder.module_kset"]}

    def test_the_producer_is_carried_on_the_report(self) -> None:
        report = dangling_type_references(_isf(producer=_DONOR))
        assert report.producer == _DONOR


class TestModeNotProducerNameDecidesAuthorship:
    """The regression that cost the pre-BTF leg its `is_valid`.

    Pakunoda stamps the same producer identity on *both* paths -- a selected
    donor is still a Pakunoda emission, and is stamped as one deliberately so
    a run stays auditable. `_is_authored` keyed on the producer name for a
    while, which made every one of `centos-7`'s inherited dwarf2json dangles
    an error: 14 of them, `is_valid=False`, on a profile whose references are
    identical to the dwarf2json ground truth. Since WI-4 the outer name is
    `dwarf2json` on both paths too, so reading it would now fail in the other
    direction as well.
    """

    @staticmethod
    def _stamped_donor(mode: str | None) -> dict[str, Any]:
        """A donor profile after `stamp_selected_donor_provenance` ran on it.

        Our producer name, the donor's unresolvable reference.
        """
        return _isf(
            symbols={
                "module_kset": {
                    "address": 0x1000,
                    "type": {
                        "kind": "pointer",
                        "subtype": {"kind": "struct", "name": "kobj_set"},
                    },
                }
            },
            producer=PRODUCER_NAME,
            mode=mode,
        )

    def test_a_selected_donor_dangle_is_a_warning_and_stays_valid(self) -> None:
        """Our name, the donor's types: the dangle is not ours."""
        result = validate_isf(
            self._stamped_donor(PROFILE_MODE_SELECTED), check_schema=False
        )

        assert result.errors == []
        assert result.is_valid is True
        assert len(_summaries(result.warnings)) == 1
        assert "kobj_set" in _summaries(result.warnings)[0]

    def test_the_same_profile_in_reconstructed_mode_is_an_error(self) -> None:
        """Keeps the check's teeth on the BTF leg: same bytes, same producer
        name, opposite severity, and the mode is the only difference."""
        result = validate_isf(
            self._stamped_donor(PROFILE_MODE_RECONSTRUCTED), check_schema=False
        )

        assert result.is_valid is False
        assert len(result.errors) == 1
        assert "module_kset" in result.errors[0]
        assert "kobj_set" in result.errors[0]

    def test_a_profile_with_no_mode_at_all_is_not_reconstructed(self) -> None:
        """The deliberate fail-open direction, pinned.

        An absent mode is ambiguous between "reconstructed" and "written by a
        Pakunoda predating the stamp". A missed error costs coverage; a false
        one costs the donor path, so absence resolves to not-ours.
        """
        isf = self._stamped_donor(None)
        assert PROFILE_MODE_KEY not in (
            isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        )

        result = validate_isf(isf, check_schema=False)

        assert result.errors == []
        assert result.is_valid is True
        assert len(_summaries(result.warnings)) == 1


class TestVoidIsWhitelisted:
    """`get_symbol_type` hands out `void` as its universal fallback."""

    def test_void_references_resolve_even_when_base_types_omits_void(self) -> None:
        symbols = {
            f"untyped_{i}": {"address": i, "type": {"kind": "base", "name": "void"}}
            for i in range(20)
        }
        isf = _isf(
            symbols=symbols,
            producer=PRODUCER_NAME,
            mode=PROFILE_MODE_RECONSTRUCTED,
        )
        # Asserted rather than arranged: the skeleton declares only `pointer`,
        # and the whitelist is what has to excuse `void`. If the skeleton ever
        # grew a `void` this suite would pass for the wrong reason, because
        # `conftest.isf` merges sections instead of replacing them.
        assert "void" not in isf["base_types"]

        report = dangling_type_references(isf)

        assert report.authored == {}
        assert report.inherited == {}

    def test_a_different_absent_base_type_is_still_found(self) -> None:
        """Pins the whitelist to `void` alone, not to base types generally."""
        isf = _isf(
            symbols={
                "s": {"address": 1, "type": {"kind": "base", "name": "__int128"}}
            },
            producer=_DONOR,
        )
        assert dangling_type_references(isf).inherited == {"__int128": ["symbol s"]}


class TestDescriptorGrammar:
    """The walk must follow every nesting key the emitter can produce."""

    def test_a_bitfield_nests_under_type_not_subtype(self) -> None:
        isf = _isf(
            user_types={
                "holder": _struct(
                    {
                        "flags": {
                            "offset": 0,
                            "type": {
                                "kind": "bitfield",
                                "bit_position": 0,
                                "bit_length": 1,
                                "type": {"kind": "struct", "name": "absent"},
                            },
                        }
                    }
                )
            },
            producer=_DONOR,
        )
        assert dangling_type_references(isf).inherited == {
            "absent": ["holder.flags"]
        }

    def test_pointer_and_array_nest_under_subtype(self) -> None:
        desc = {
            "kind": "array",
            "count": 4,
            "subtype": {
                "kind": "pointer",
                "subtype": {"kind": "union", "name": "absent_union"},
            },
        }
        assert list(_descriptor_targets(desc)) == [("user_types", "absent_union")]

    def test_each_naming_kind_maps_to_its_own_section(self) -> None:
        pairs = [
            ({"kind": "base", "name": "int"}, ("base_types", "int")),
            ({"kind": "struct", "name": "s"}, ("user_types", "s")),
            ({"kind": "union", "name": "u"}, ("user_types", "u")),
            ({"kind": "enum", "name": "e"}, ("enums", "e")),
        ]
        for desc, expected in pairs:
            assert list(_descriptor_targets(desc)) == [expected]

    def test_a_function_descriptor_names_nothing(self) -> None:
        assert list(_descriptor_targets({"kind": "function"})) == []

    def test_an_unknown_kind_yields_nothing_rather_than_raising(self) -> None:
        """Forward compatibility: a future ISF kind degrades to unchecked."""
        assert list(_descriptor_targets({"kind": "quantum", "name": "x"})) == []
        assert list(_descriptor_targets({"kind": ["not", "a", "str"]})) == []
        assert list(_descriptor_targets(None)) == []


class TestDepthIsCapped:
    @staticmethod
    def _deep_chain(depth: int, terminal: str) -> dict[str, Any]:
        desc: dict[str, Any] = {"kind": "struct", "name": terminal}
        for _ in range(depth):
            desc = {"kind": "pointer", "subtype": desc}
        return desc

    def test_a_chain_deeper_than_the_cap_terminates_with_no_finding(self) -> None:
        isf = _isf(
            symbols={
                "deep": {"address": 1, "type": self._deep_chain(100, "absent")}
            },
            producer=PRODUCER_NAME,
            mode=PROFILE_MODE_RECONSTRUCTED,
        )
        report = dangling_type_references(isf)

        assert report.authored == {}
        assert report.inherited == {}

    def test_a_chain_within_the_cap_is_still_walked(self) -> None:
        desc = self._deep_chain(_MAX_DESCRIPTOR_DEPTH - 1, "absent")
        assert list(_descriptor_targets(desc)) == [("user_types", "absent")]

    def test_the_cap_matches_the_depth_the_emitter_builds_to(self) -> None:
        """Guards the cap against being lowered until it disables the check.

        The test above is relative to the constant, so it survives any value;
        this one is absolute. Anything Pakunoda emits stops at
        `MAX_RESOLVE_DEPTH`, so a walk shallower than that would skip
        descriptors the emitter can actually produce.
        """
        assert _MAX_DESCRIPTOR_DEPTH == MAX_RESOLVE_DEPTH


class TestInheritedDanglesAreSummarised:
    """Donor profiles carry up to 97; one warning each would bury the rest."""

    @staticmethod
    def _fifty_dangles() -> dict[str, Any]:
        return _isf(
            symbols={
                f"sym_{i:02d}": {
                    "address": i,
                    "type": {"kind": "struct", "name": f"absent_{i:02d}"},
                }
                for i in range(50)
            },
            producer=_DONOR,
        )

    def test_fifty_dangles_produce_exactly_one_warning(self) -> None:
        result = validate_isf(self._fifty_dangles(), check_schema=False)
        assert len(_summaries(result.warnings)) == 1

    def test_the_warning_counts_all_of_them_but_names_at_most_the_limit(
        self,
    ) -> None:
        warning = _summaries(
            validate_isf(self._fifty_dangles(), check_schema=False).warnings
        )[0]
        named = warning.split(": ", 1)[1].split(", ")

        assert warning.startswith(f"50 type references {_SUMMARY_MARKER}")
        assert "'dwarf2json'" in warning
        assert named[-1] == "..."
        assert len(named) - 1 == _DANGLING_WARNING_LIMIT

    def test_an_inherited_dangle_never_invalidates_the_profile(self) -> None:
        result = validate_isf(self._fifty_dangles(), check_schema=False)
        assert result.is_valid is True

    def test_a_clean_profile_gets_no_summary_at_all(self) -> None:
        result = validate_isf(_isf(producer=PRODUCER_NAME), check_schema=False)
        assert _summaries(result.warnings) == []


class TestTheSummaryNamesWhoseTypesTheseAre:
    """The warning's `inherited from producer '...'` must name the donor.

    Pakunoda holds the top-level producer slot on every profile it emits, the
    selected ones included, so quoting `metadata.producer.name` made the
    warning read `inherited from producer 'pakunoda'` over 43 references that
    were dwarf2json's. A reader who believes it goes hunting our own emitter
    for a defect that is not in it.
    """

    @staticmethod
    def _stamped(donor_name: str | None) -> dict[str, Any]:
        """A profile in the shape the donor path emits: our name on top, the
        donor's nested beneath, and one dangle that is the donor's own."""
        isf = _isf(
            symbols={
                "module_kset": {
                    "address": 0x1000,
                    "type": {
                        "kind": "pointer",
                        "subtype": {"kind": "struct", "name": "kobj_set"},
                    },
                }
            },
            producer=PRODUCER_NAME,
            mode=PROFILE_MODE_SELECTED,
        )
        provenance: dict[str, Any] = {"filename": "donor.json"}
        if donor_name is not None:
            provenance["producer"] = {"name": donor_name}
        isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY][
            DONOR_PROVENANCE_KEY
        ] = provenance
        return isf

    def test_the_nested_donor_producer_is_carried_on_the_report(self) -> None:
        report = dangling_type_references(self._stamped(_DONOR))

        assert report.producer == PRODUCER_NAME
        assert report.donor_producer == _DONOR

    def test_the_summary_quotes_the_donor_and_not_us(self) -> None:
        warning = _summaries(
            validate_isf(self._stamped(_DONOR), check_schema=False).warnings
        )[0]

        assert f"inherited from producer '{_DONOR}'" in warning
        assert PRODUCER_NAME not in warning

    def test_it_falls_back_to_our_own_name_when_no_donor_is_recorded(
        self,
    ) -> None:
        """A reconstructed profile records no donor, and `pakunoda` is then
        the honest answer. Also covers a donor block that omits `producer`,
        which `stamp_selected_donor_provenance` writes when the donor declared
        none. Note the answer is Pakunoda's *nested* name: the outer slot says
        `dwarf2json` on every profile we emit and would misattribute this.
        """
        report = dangling_type_references(self._stamped(None))
        warning = _summaries(
            validate_isf(self._stamped(None), check_schema=False).warnings
        )[0]

        assert report.donor_producer is None
        assert f"inherited from producer '{PRODUCER_NAME}'" in warning

    def test_a_malformed_donor_block_does_not_raise(self) -> None:
        """Every metadata read on this path tolerates a broken document."""
        for junk in ("a string", [1, 2], {"producer": "not a dict"}, None):
            isf = self._stamped(_DONOR)
            isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY][
                DONOR_PROVENANCE_KEY
            ] = junk
            assert dangling_type_references(isf).donor_producer is None

    def test_the_validator_and_the_pipeline_agree_on_the_key(self) -> None:
        """`isf_validator` restates the key to avoid importing `pipeline`,
        which imports it. Nothing but this test keeps the two in step."""
        assert _DONOR_PROVENANCE_KEY == DONOR_PROVENANCE_KEY


REPO_ROOT = Path(__file__).resolve().parents[2]
ACQUIRED = REPO_ROOT / "experiments" / "dumps" / "acquired"

requires_corpus = pytest.mark.skipif(
    not ACQUIRED.is_dir(),
    reason="corpus absent (experiments/dumps/ ships via Zenodo, not git)",
)


#: Misfiled ground truth: dwarf2json-from-vmlinux output that the `.gt.` naming
#: convention missed, so the filename filter below cannot catch it. There is no
#: `ubuntu-24.04_6.8.0-106-generic.lime` in `acquired/` -- the dump does not
#: exist and never did, so Pakunoda
#: cannot have run on it and it is not an emission. Excluded by name rather
#: than by producer because its `metadata.producer` block is byte-identical to
#: the three genuine donor outputs' (`{"name": "dwarf2json", "version":
#: "0.9.0"}`), which makes the producer field powerless to tell them apart.
_ORPHANED_GROUND_TRUTH = frozenset({"ubuntu-24.04_6.8.0-106-generic.isf.json"})


def _emitted_profiles() -> list[Path]:
    """The corpus profiles Pakunoda actually wrote.

    Excludes the 16 `*.gt.isf.json`, which are pure dwarf2json ground truth
    generated from vmlinux DWARF and never passed through Pakunoda at all.
    Asserting "no authored dangle" over a file Pakunoda did not author proves
    nothing about Pakunoda, so this is an exclusion on principle, not a sample
    -- and it takes the fixture from 14.3 s to 6.3 s over 20 profiles instead
    of 37. Also excludes `_ORPHANED_GROUND_TRUTH`, which is the same exclusion
    on the same principle applied to a file the naming convention missed.

    Three dwarf2json-produced donor outputs survive the cut. They are not
    identified by filename; see `_CorpusEntry.donor_backed`.
    """
    return [
        p
        for p in sorted(ACQUIRED.glob("*.isf.json"))
        if ".gt." not in p.name and p.name not in _ORPHANED_GROUND_TRUTH
    ]


class _CorpusEntry(NamedTuple):
    """One corpus profile reduced to what the assertions below read.

    Counts rather than the reports themselves: the profiles run to 65 MB
    apiece and holding parsed JSON across tests is what makes the fixture
    expensive, not the walk (measured at 56--175 ms per profile).
    """

    producer: str | None
    donor_producer: str | None
    mode: str | None
    #: `metadata.producer.name` exactly as written, with no preference for
    #: Pakunoda's nested name. On anything Pakunoda emitted this is the
    #: `VOL3_PRODUCER_NAME` compatibility identity and says nothing about
    #: authorship; on a file Pakunoda never touched it is the real producer.
    raw_producer: str | None
    #: Whether the file carries Pakunoda's nested provenance block at all,
    #: which is what tells those two cases apart.
    stamped: bool
    authored: int
    inherited: int

    @property
    def donor_backed(self) -> bool:
        """Whether this profile's types came from a borrowed donor.

        Three spellings are accepted because the corpus straddles the
        provenance stamp. What the *live* pipeline writes today is the first
        two: `stamp_selected_donor_provenance` sets mode `selected` and nests
        the donor's own producer block. The committed artifacts predate that
        stamp and are raw donor copies, so they carry `dwarf2json` in the
        top-level slot with nothing of ours anywhere -- which is the third
        spelling.

        That third spelling is why `stamped` is part of the test: since WI-4,
        `dwarf2json` in the top-level slot is *also* what every profile
        Pakunoda emits declares, deliberately, because several Volatility
        plugins refuse any other producer name. Reading the raw name alone
        would therefore call a BTF reconstruction donor-backed. The name only
        means "a donor wrote this" on a file that carries no Pakunoda block,
        and `TestTheStampDoesNotHideDonorBacking` pins both halves.
        """
        return (
            self.mode == PROFILE_MODE_SELECTED
            or self.donor_producer is not None
            or (not self.stamped and self.raw_producer == _DONOR)
        )


def _corpus_entry(isf: dict[str, Any]) -> _CorpusEntry:
    """Reduce one parsed profile to its `_CorpusEntry`."""
    report = dangling_type_references(isf)
    producer_block = isf.get("metadata", {}).get("producer", {})
    pakunoda_block = producer_block.get(PAKUNODA_PROVENANCE_KEY)
    return _CorpusEntry(
        producer=report.producer,
        donor_producer=report.donor_producer,
        mode=(pakunoda_block or {}).get(PROFILE_MODE_KEY),
        raw_producer=producer_block.get("name"),
        stamped=isinstance(pakunoda_block, dict),
        authored=len(report.authored),
        inherited=len(report.inherited),
    )


@pytest.fixture(scope="module")
def corpus_reports() -> dict[str, _CorpusEntry]:
    """One `_CorpusEntry` per emitted profile.

    `read_bytes` rather than `read_text`: `json.loads` decodes UTF-8 itself,
    and letting it do so is ~16% faster than decoding to a `str` first and
    re-scanning that.
    """
    return {
        path.name: _corpus_entry(json.loads(path.read_bytes()))
        for path in _emitted_profiles()
    }


@requires_corpus
class TestCorpusHasNoAuthoredDangles:
    """Every descriptor Pakunoda writes resolves in the profile it writes it to.

    This is the regression the check exists to hold: 0 authored dangles across
    every profile Pakunoda emitted, on both the BTF branch and the donor
    branch. See `_emitted_profiles` for why the ground-truth files are not in
    that set.
    """

    def test_the_corpus_is_not_empty(self, corpus_reports: dict) -> None:
        """Otherwise every assertion below is vacuously true.

        24, not 25: `_ORPHANED_GROUND_TRUTH` removes one file that the `.gt.`
        filter used to let through. The bound is the exact size of the set,
        which is what makes a silently shrinking corpus a failure here. It was
        20 until the SONiC and the two Cumulus appliance profiles joined the corpus,
        and 23 until the Arista EOS vEOS-lab profile joined on 2026-09-13;
        growing it is meant to fail here once, deliberately.
        """
        assert len(corpus_reports) == 24

    def test_the_ground_truth_profiles_are_out_of_scope(self) -> None:
        """The exclusion is real and it is the `.gt.` one.

        Guards against a glob that quietly stopped excluding anything (the
        fixture would still pass, only slower) and against one that excluded
        too much.
        """
        emitted = _emitted_profiles()
        all_profiles = sorted(ACQUIRED.glob("*.isf.json"))

        assert emitted, "no emitted profiles left after the exclusion"
        assert len(emitted) < len(all_profiles)
        assert not [p for p in emitted if ".gt." in p.name]

    def test_the_orphan_has_no_dump_and_the_others_all_do(self) -> None:
        """States the reason for `_ORPHANED_GROUND_TRUTH` as an assertion.

        A profile Pakunoda emitted was emitted from a dump. The orphan has no
        dump in `acquired/` under any naming convention, and every surviving
        profile has one -- so the exclusion tracks a real property of the
        corpus and not a name somebody disliked. If the missing dump is ever
        acquired, this fails and the exclusion should be dropped.

        The suffixes are the three `consolidate_dumps.ACQUIRED_DUMP_GLOBS`
        recognises, not `.lime` alone: the corpus holds ELF cores as well, and
        matching only LiME reported a dump that is sitting right there as
        missing.
        """
        suffixes = (".lime", ".raw", ".elf")
        dumps = {path.name for suffix in suffixes for path in ACQUIRED.glob(f"*{suffix}")}

        def has_dump(profile_name: str) -> bool:
            stem = profile_name[: -len(".isf.json")]
            return any(
                f"{stem}{suffix}" in dumps or f"{stem}_lime{suffix}" in dumps
                for suffix in suffixes
            )

        assert [p.name for p in _emitted_profiles() if not has_dump(p.name)] == []
        assert not any(has_dump(name) for name in _ORPHANED_GROUND_TRUTH)

    def test_no_profile_carries_an_authored_dangle(self, corpus_reports: dict) -> None:
        offenders = {
            name: entry for name, entry in corpus_reports.items() if entry.authored
        }
        assert offenders == {}

    def test_inherited_dangles_appear_exactly_on_the_donor_outputs(
        self, corpus_reports: dict
    ) -> None:
        """Measured 2026-08-23: `inherited` is non-empty on a profile if and
        only if that profile's types came from a donor.

        Keyed on `donor_backed`, not on `metadata.producer.name`. The name is
        what the live pipeline overwrites with our own on this very path, so
        an assertion reading it describes only the unstamped artifacts that
        happen to sit in the corpus today and would fail the moment they were
        regenerated.
        """
        for name, entry in corpus_reports.items():
            assert bool(entry.inherited) == entry.donor_backed, name

    def test_the_donor_outputs_are_present_and_named(
        self, corpus_reports: dict
    ) -> None:
        """Pins the both-directions claim above to real files, so a corpus
        that lost every donor profile could not satisfy it vacuously."""
        donors = {
            name for name, entry in corpus_reports.items() if entry.donor_backed
        }

        assert len(donors) == 3
        for stem in ("centos-7", "debian-10", "ubuntu-18.04"):
            assert any(name.startswith(stem) for name in donors), stem


@requires_corpus
class TestTheStampDoesNotHideDonorBacking:
    """The premise `test_inherited_dangles_appear_exactly_on_the_donor_outputs`
    rests on, asserted rather than assumed.

    The committed corpus artifacts are unstamped donor copies, so that test
    would pass on a `producer == "dwarf2json"` key too -- silently, and only
    until the corpus is regenerated. Running the real stamp over a real donor
    here is what makes the difference observable: it fails loudly if the stamp
    ever stops recording the donor, instead of leaving the corpus assertion to
    rot into a tautology about stale files.
    """

    @staticmethod
    def _stamped_centos() -> dict[str, Any]:
        isf = json.loads(
            (ACQUIRED / "centos-7_3.10.0-1160.el7.isf.json").read_bytes()
        )
        assert isf["metadata"]["producer"]["name"] == _DONOR, "corpus donor changed"
        result = PipelineResult()
        result.metadata["profile_selected"] = "centos-7_3.10.0-1160.el7.json"
        stamp_selected_donor_provenance(result, isf)
        return isf

    def test_the_stamp_leaves_the_donor_producer_in_the_outer_slot(self) -> None:
        """WI-4: the donor's own block stays where Volatility looks for it.

        `linux.malware.hidden_modules` raises unless some loaded table
        declares `producer.name == "dwarf2json"` at >= 0.8.0, and a genuine
        donor block already does. The stamp used to overwrite it with our own
        name, which is what made the plugin refuse selected donors.
        """
        entry = _corpus_entry(self._stamped_centos())

        assert entry.raw_producer == _DONOR

    def test_the_stamp_records_us_in_the_nested_block(self) -> None:
        """The premise: `producer` resolves to us even though the outer slot
        names dwarf2json, so neither name alone attributes the types."""
        entry = _corpus_entry(self._stamped_centos())

        assert entry.stamped is True
        assert entry.producer == PRODUCER_NAME
        assert entry.producer != _DONOR

    def test_an_emitted_reconstruction_is_not_mistaken_for_a_donor(self) -> None:
        """The other half of `donor_backed`'s third spelling.

        A BTF reconstruction also declares `dwarf2json` in the outer slot, so
        a census keyed on that name alone would count it as donor-backed and
        the corpus invariant below would quietly stop meaning anything.
        """
        entry = _corpus_entry(
            _isf(producer=PRODUCER_NAME, mode=PROFILE_MODE_RECONSTRUCTED)
        )

        assert entry.raw_producer == VOL3_PRODUCER_NAME
        assert entry.stamped is True
        assert entry.donor_backed is False

    def test_the_stamped_donor_is_still_recognised_as_donor_backed(self) -> None:
        entry = _corpus_entry(self._stamped_centos())

        assert entry.mode == PROFILE_MODE_SELECTED
        assert entry.donor_producer == _DONOR
        assert entry.donor_backed is True

    def test_stamping_changes_no_dangle_count(self) -> None:
        """Non-vacuity: the donor's 43 references are still found after the
        stamp, and still none of them is ours. A `donor_backed` that returned
        True over an empty `inherited` would satisfy the corpus assertion in
        the wrong direction."""
        entry = _corpus_entry(self._stamped_centos())

        assert entry.authored == 0
        assert entry.inherited > 0

    def test_the_warning_names_the_donor_not_us(self) -> None:
        """R75 follow-up: the summary quotes whoever the types belong to."""
        warning = _summaries(
            validate_isf(self._stamped_centos(), check_schema=False).warnings
        )[0]

        assert f"inherited from producer '{_DONOR}'" in warning
        assert PRODUCER_NAME not in warning
