"""Whole-image BTF DATASECs (pahole ``global_var``) as an anchored symbol source."""

from __future__ import annotations

from pakunoda.core.datasec_globals import (
    MIN_AGREEING_ANCHORS,
    PERCPU_SECTION_NAME,
    DatasecAnchoring,
    adopt_datasec_globals,
    adopted_counts,
    anchor_datasec_bases,
    candidate_datasecs,
    section_start_marker,
)
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.parsers.btf.parser import (
    BTFDataSec,
    BTFParser,
    BTFTypeTable,
    ambiguous_datasec_vars,
)
from pakunoda.pipeline import PipelineResult, _merge_datasec_globals
from pakunoda.pipeline_stages.keys import (
    BTF_DATASEC_GLOBALS_PROVENANCE,
    BTF_DATASEC_GLOBALS_PROVENANCE_KEY,
)
from tests.fixtures.generate_fixtures import DEFAULT_ABI, make_btf_blob, make_btf_type

_BASE = 0xFFFFFFFF82000000
_DATA_VARS = {"alpha": 0x10, "beta": 0x20, "gamma": 0x30, "delta": 0x40}


def _section(name: str = ".data", variables: dict[str, int] | None = None) -> BTFDataSec:
    chosen = _DATA_VARS if variables is None else variables
    return BTFDataSec(name=name, size=0x1000, variables=dict(chosen))


def _known(*names: str, base: int = _BASE) -> dict[str, int]:
    return {n: base + _DATA_VARS[n] for n in names}


class TestCandidates:
    def test_percpu_and_empty_sections_are_not_candidates(self) -> None:
        datasecs = {
            PERCPU_SECTION_NAME: _section(PERCPU_SECTION_NAME),
            ".bss": _section(".bss", {}),
            ".data": _section(),
        }
        assert list(candidate_datasecs(datasecs)) == [".data"]

    def test_empty_map_is_a_no_op(self) -> None:
        assert anchor_datasec_bases({}, {"alpha": 1}) == {}
        assert adopt_datasec_globals({}, {}) == {}

    def test_percpu_section_is_ignored_even_with_anchors(self) -> None:
        percpu = {PERCPU_SECTION_NAME: _section(PERCPU_SECTION_NAME)}
        assert anchor_datasec_bases(percpu, _known("alpha", "beta")) == {}


class TestAnchoring:
    def test_two_agreeing_anchors_adopt_every_other_variable(self) -> None:
        datasecs = {".data": _section()}
        known = _known("alpha", "beta")
        bases = anchor_datasec_bases(datasecs, known)
        assert bases[".data"].base == _BASE
        assert bases[".data"].anchors == ("alpha", "beta")
        adopted = adopt_datasec_globals(datasecs, bases, known)
        assert adopted == {"gamma": _BASE + 0x30, "delta": _BASE + 0x40}

    def test_one_anchor_is_refused(self) -> None:
        verdict = anchor_datasec_bases({".data": _section()}, _known("alpha"))[".data"]
        assert not verdict.accepted
        assert f"need {MIN_AGREEING_ANCHORS}" in verdict.refusal

    def test_no_anchor_is_refused(self) -> None:
        verdict = anchor_datasec_bases({".data": _section()}, {})[".data"]
        assert verdict.base is None and verdict.anchors == ()

    def test_a_single_conflicting_anchor_refuses_the_section(self) -> None:
        known = _known("alpha", "beta", "gamma")
        known["delta"] = _BASE + 0x40 + 8
        verdict = anchor_datasec_bases({".data": _section()}, known)[".data"]
        assert not verdict.accepted
        assert "disagree" in verdict.refusal and "delta" in verdict.refusal
        assert adopt_datasec_globals({".data": _section()}, {".data": verdict}) == {}

    def test_marker_counts_as_one_anchor(self) -> None:
        known = {"_sdata": _BASE, **_known("alpha")}
        verdict = anchor_datasec_bases({".data": _section()}, known)[".data"]
        assert verdict.base == _BASE
        assert verdict.anchors == ("_sdata", "alpha")

    def test_marker_alone_is_not_enough(self) -> None:
        verdict = anchor_datasec_bases({".data": _section()}, {"_sdata": _BASE})[".data"]
        assert not verdict.accepted

    def test_ambiguous_names_neither_anchor_nor_adopt(self) -> None:
        datasecs = {".data": _section()}
        known = _known("alpha", "beta")
        ambiguous = {".data": frozenset({"beta", "gamma"})}
        bases = anchor_datasec_bases(datasecs, known, ambiguous=ambiguous)
        assert not bases[".data"].accepted
        known["delta"] = _BASE + 0x40
        bases = anchor_datasec_bases(datasecs, known, ambiguous=ambiguous)
        assert adopt_datasec_globals(datasecs, bases, known, ambiguous=ambiguous) == {}


class TestAdoption:
    def test_already_known_names_are_not_overwritten(self) -> None:
        datasecs = {".data": _section()}
        known = _known("alpha", "beta")
        bases = anchor_datasec_bases(datasecs, known)
        adopted = adopt_datasec_globals(datasecs, bases, {**known, "gamma": 7})
        assert "gamma" not in adopted

    def test_name_placed_differently_by_two_sections_is_dropped(self) -> None:
        datasecs = {".data": _section(), ".bss": _section(".bss", {"gamma": 0x8})}
        bases = {
            ".data": DatasecAnchoring(".data", _BASE, ("a", "b")),
            ".bss": DatasecAnchoring(".bss", _BASE + 0x9000, ("c", "d")),
        }
        assert "gamma" not in adopt_datasec_globals(datasecs, bases)

    def test_counts_and_records(self) -> None:
        datasecs = {".data": _section()}
        bases = anchor_datasec_bases(datasecs, _known("alpha", "beta"))
        counts = adopted_counts(bases, datasecs, {"gamma", "delta"})
        assert counts == {".data": 2}
        record = bases[".data"].as_record(2)
        assert record == {"base": _BASE, "anchors": ["alpha", "beta"], "adopted_count": 2}
        refused = DatasecAnchoring(".bss", None, (), "0 anchor(s), need 2")
        assert refused.as_record() == {"refusal": "0 anchor(s), need 2", "anchors": []}


class TestMarkers:
    def test_marker_names(self) -> None:
        assert section_start_marker(".data") == "_sdata"
        assert section_start_marker(".bss") == "__bss_start"
        assert section_start_marker(".rodata") == "__start_rodata"
        assert section_start_marker(".data..ro_after_init") == "__start_data__ro_after_init"


# --- parser path: a synthetic blob carrying a `.data` DATASEC ----------------

_STRINGS = b"\x00int\x00alpha\x00beta\x00gamma\x00.data\x00"
_INT, _ALPHA, _BETA, _GAMMA, _DATA = 1, 5, 11, 16, 22


def _var(name_off: int) -> bytes:
    return make_btf_type(name_off, 14, 0, 1) + DEFAULT_ABI.pack("I", 1)


def _data_section_blob(*, duplicate_gamma: bool = False) -> bytes:
    types = make_btf_type(_INT, 1, 0, 4) + DEFAULT_ABI.pack("I", 32)  # id 1
    types += _var(_ALPHA) + _var(_BETA) + _var(_GAMMA) + _var(_GAMMA)  # ids 2-5
    secinfo = [(2, 0x10, 4), (3, 0x20, 4), (4, 0x30, 4)]
    if duplicate_gamma:
        secinfo.append((5, 0x80, 4))
    types += make_btf_type(_DATA, 15, len(secinfo), 0x100)
    for entry in secinfo:
        types += DEFAULT_ABI.pack("III", *entry)
    return make_btf_blob(types, _STRINGS)


class TestParserPath:
    def test_parser_exposes_the_data_section(self) -> None:
        table = BTFParser().parse(_data_section_blob())
        assert dict(table.datasecs[".data"].variables) == {
            "alpha": 0x10,
            "beta": 0x20,
            "gamma": 0x30,
        }
        assert ambiguous_datasec_vars(table.types) == {}

    def test_duplicate_var_is_reported_ambiguous(self) -> None:
        table = BTFParser().parse(_data_section_blob(duplicate_gamma=True))
        assert ambiguous_datasec_vars(table.types) == {".data": frozenset({"gamma"})}


class TestPipelineHook:
    def _run(
        self,
        table: object,
        symbols: dict[str, int],
        classes: dict[str, AddressClass] | None = None,
    ) -> PipelineResult:
        result = PipelineResult(kernel_version="6.12.0")
        _merge_datasec_globals(result, symbols, classes or {}, table)
        return result

    def test_percpu_only_btf_leaves_metadata_untouched(self) -> None:
        percpu = BTFDataSec(PERCPU_SECTION_NAME, 0x100, {"runqueues": 0x40})
        table = BTFTypeTable([])
        table.datasecs = {PERCPU_SECTION_NAME: percpu}
        symbols = {"alpha": 1}
        result = self._run(table, symbols)
        assert result.metadata == {} and symbols == {"alpha": 1}

    def test_tables_without_datasecs_are_a_no_op(self) -> None:
        assert self._run(None, {}).metadata == {}
        assert self._run(object(), {}).metadata == {}

    def test_end_to_end_gap_fill_with_provenance(self) -> None:
        table = BTFParser().parse(_data_section_blob())
        symbols = {"alpha": _BASE + 0x10, "beta": _BASE + 0x20}
        result = self._run(table, symbols)
        assert symbols["gamma"] == _BASE + 0x30
        record = result.metadata[BTF_DATASEC_GLOBALS_PROVENANCE_KEY]
        assert record["provenance"] == BTF_DATASEC_GLOBALS_PROVENANCE
        assert record["sections"][".data"]["adopted_count"] == 1

    def test_percpu_offsets_never_anchor(self) -> None:
        table = BTFParser().parse(_data_section_blob())
        symbols = {"alpha": _BASE + 0x10, "beta": 0x20}
        classes = {"beta": AddressClass.PERCPU_OFFSET}
        result = self._run(table, symbols, classes)
        assert "gamma" not in symbols
        assert "refusal" in result.metadata[BTF_DATASEC_GLOBALS_PROVENANCE_KEY]["sections"][".data"]
