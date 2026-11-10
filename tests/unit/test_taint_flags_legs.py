"""``taint_flags``'s element count on the legs that emit it.

`core.taint_flags.settle_taint_flags` measures ``TAINT_FLAGS_COUNT`` from the
array itself; these tests pin what the emitting legs hand it. The reader is
anchored on the banner the pipeline settled on and displaced by the distance
between the ISF's own ``linux_banner`` and ``taint_flags`` addresses, so any
frame the symbol table is in cancels. The donor leg matters most: a donor's
own count belongs to the donor's build (RHEL pads to 32 where mainline 5.15
stops at 18) and must not survive unverified.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pakunoda.profile_selector as ps
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.paging_mode import PAGING_LEVELS_KEY
from pakunoda.core.taint_flags import (
    TAINT_FLAG_TYPE,
    TAINT_FLAGS_COUNT_KEY,
    TAINT_FLAGS_SYMBOL,
    settle_taint_flags,
)
from pakunoda.core.type_store import TypeStore
from pakunoda.generators.isf_validator import ValidationResult, isf_pointer_size
from pakunoda.pipeline import Pipeline, PipelineResult, stamp_reconstructed_provenance
from pakunoda.pipeline_stages import emit as emit_stage
from pakunoda.pipeline_stages.keys import DONOR_PROVENANCE_KEY, KASLR_PROVENANCE_KEY
from pakunoda.pipeline_stages.provenance import (
    _stamp_published_records,
    stamp_selected_donor_provenance,
)
from pakunoda.taint_flags_settle import (
    NO_BANNER_HIT_REASON,
    NO_ISF_BANNER_REASON,
    banner_displaced_reader,
    banner_phys_candidates,
    record_taint_flags,
    retract_taint_flags,
    settle_dump_taint_flags,
)
from tests.conftest import (
    POINTER_BASE_TYPE,
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_table,
)
from tests.unit.core.test_taint_flags import THREE_BYTE, UBUNTU_5_15

if TYPE_CHECKING:
    import pytest

#: Link-frame VAs as an ISF states them; only their difference matters.
BANNER_VA = 0xFFFF_FFFF_8200_0000
TAINT_FLAGS_VA = BANNER_VA + 0x400
#: Where the banner and the array sit in the fake dump's physical space.
BANNER_PHYS = 0x1000
TAINT_FLAGS_PHYS = BANNER_PHYS + 0x400
#: A stale banner copy with nothing taint-shaped at its displacement.
STALE_BANNER_PHYS = 0x3000
BANNER = b"Linux version 5.15.0-173-generic (buildd@lcy02) #183 SMP\n\x00"
MEASURED_COUNT = 18


class _Dump:
    """A physical image that raises on any read past its end, as `MemoryDump` does."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.format = SimpleNamespace(physical_ranges=lambda: [(0, len(data))])

    def __len__(self) -> int:
        return len(self._data)

    def read(self, phys: int, size: int) -> bytes:
        if phys < 0 or phys + size > len(self._data):
            raise ValueError("out of bounds")
        return self._data[phys : phys + size]


def _image() -> _Dump:
    data = bytearray(0x4000)
    data[BANNER_PHYS : BANNER_PHYS + len(BANNER)] = BANNER
    data[STALE_BANNER_PHYS : STALE_BANNER_PHYS + len(BANNER)] = BANNER
    data[TAINT_FLAGS_PHYS : TAINT_FLAGS_PHYS + len(UBUNTU_5_15)] = UBUNTU_5_15
    return _Dump(bytes(data))


def _isf(donor_count: int = 32, *, with_banner: bool = True) -> dict[str, Any]:
    """A profile whose `taint_flags` carries a donor's count of *donor_count*."""
    symbols: dict[str, Any] = {
        TAINT_FLAGS_SYMBOL: {
            "address": TAINT_FLAGS_VA,
            "type": {
                "kind": "array",
                "count": donor_count,
                "subtype": {"kind": "struct", "name": TAINT_FLAG_TYPE},
            },
        },
        "next": {"address": TAINT_FLAGS_VA + 0x80},
    }
    if with_banner:
        symbols["linux_banner"] = {"address": BANNER_VA}
    return {"user_types": dict(THREE_BYTE), "symbols": symbols, "base_types": {}}


def _banner_hit(phys: int) -> Any:
    return SimpleNamespace(scanner_name="linux_banner", offset=phys, data=BANNER)


def _result(banner_phys: int | None = BANNER_PHYS, hits: tuple[int, ...] = ()) -> Any:
    return SimpleNamespace(
        banner_phys=banner_phys,
        banner_bytes=BANNER,
        scan_results=[_banner_hit(p) for p in hits],
        metadata={},
        warnings=[],
    )


def _count(isf: dict[str, Any]) -> int:
    count = isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]["count"]
    assert isinstance(count, int)
    return count


class TestBannerDisplacedReader:
    def test_the_target_is_read_at_the_anchors_displacement(self) -> None:
        read = banner_displaced_reader(_image(), BANNER_PHYS, BANNER_VA, max_phys=0x4000)
        assert read(TAINT_FLAGS_VA, 3) == UBUNTU_5_15[:3]

    def test_a_raising_read_is_none(self) -> None:
        read = banner_displaced_reader(_image(), BANNER_PHYS, BANNER_VA, max_phys=None)
        assert read(BANNER_VA + 0x3FF0, 0x100) is None

    def test_a_target_below_physical_zero_is_none(self) -> None:
        read = banner_displaced_reader(_image(), BANNER_PHYS, BANNER_VA, max_phys=0x4000)
        assert read(BANNER_VA - 0x2000, 3) is None

    def test_a_target_past_max_phys_is_none(self) -> None:
        read = banner_displaced_reader(_image(), BANNER_PHYS, BANNER_VA, max_phys=0x1200)
        assert read(TAINT_FLAGS_VA, 3) is None


class TestSettleDumpTaintFlags:
    def test_the_measured_count_replaces_the_donors(self) -> None:
        isf, result = _isf(), _result()
        measurement = settle_dump_taint_flags(_image(), result, isf, 8)
        assert measurement is not None and measurement.outcome == "measured"
        assert _count(isf) == MEASURED_COUNT
        assert result.metadata[TAINT_FLAGS_COUNT_KEY]["count"] == MEASURED_COUNT
        assert result.warnings == []

    def test_a_stale_anchor_falls_through_to_the_next_banner_copy(self) -> None:
        isf = _isf()
        result = _result(banner_phys=STALE_BANNER_PHYS, hits=(STALE_BANNER_PHYS, BANNER_PHYS))
        settle_dump_taint_flags(_image(), result, isf, 8)
        assert _count(isf) == MEASURED_COUNT

    def test_no_banner_symbol_zeroes_the_count_and_warns(self) -> None:
        isf, result = _isf(with_banner=False), _result()
        measurement = settle_dump_taint_flags(_image(), result, isf, 8)
        assert measurement is not None and measurement.outcome == "unmeasured"
        assert _count(isf) == 0
        assert result.metadata[TAINT_FLAGS_COUNT_KEY]["outcome"] == "unmeasured"
        assert any("taint_flags" in w for w in result.warnings)

    def test_no_isf_banner_address_names_that_reason(self) -> None:
        isf, result = _isf(with_banner=False), _result()
        measurement = settle_dump_taint_flags(_image(), result, isf, 8)
        assert measurement is not None and measurement.reason == NO_ISF_BANNER_REASON

    def test_no_banner_scan_hit_names_that_reason(self) -> None:
        isf, result = _isf(), _result(banner_phys=None, hits=())
        measurement = settle_dump_taint_flags(_image(), result, isf, 8)
        assert measurement is not None and measurement.reason == NO_BANNER_HIT_REASON
        assert _count(isf) == 0

    def test_only_stale_anchors_zero_the_count(self) -> None:
        isf = _isf()
        result = _result(banner_phys=STALE_BANNER_PHYS, hits=(STALE_BANNER_PHYS,))
        settle_dump_taint_flags(_image(), result, isf, 8)
        assert _count(isf) == 0

    def test_a_profile_without_the_array_records_nothing(self) -> None:
        isf, result = _isf(), _result()
        del isf["symbols"][TAINT_FLAGS_SYMBOL]
        assert settle_dump_taint_flags(_image(), result, isf, 8) is None
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata
        assert result.warnings == []


class TestBannerPhysCandidates:
    def test_the_settled_banner_comes_first_then_the_other_copies(self) -> None:
        result = _result(banner_phys=STALE_BANNER_PHYS, hits=(BANNER_PHYS, STALE_BANNER_PHYS))
        assert banner_phys_candidates(result) == [STALE_BANNER_PHYS, BANNER_PHYS]

    def test_hits_with_other_bytes_are_not_candidates(self) -> None:
        result = _result(banner_phys=None, hits=(BANNER_PHYS,))
        result.scan_results.append(
            SimpleNamespace(scanner_name="linux_banner", offset=0x2000, data=b"Linux version x")
        )
        assert banner_phys_candidates(result) == [BANNER_PHYS]

    def test_no_banner_bytes_means_no_copies(self) -> None:
        result = _result(banner_phys=None, hits=(BANNER_PHYS,))
        result.banner_bytes = b""
        assert banner_phys_candidates(result) == [BANNER_PHYS]


class TestDonorLeg:
    """The donor install leaves the count alone; the pipeline chokepoint settles it."""

    def test_install_does_not_settle_the_count(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for step in ("_apply_live_kallsyms", "_carry_donor_pkmap_count", "_carry_donor_symbols"):
            monkeypatch.setattr(ps, step, lambda *_a, **_k: None)
        monkeypatch.setattr(ps, "_derive_donor_data_symbols", lambda *_a, **_k: None)
        isf, result = _isf(), _result()
        ps._install_dump_symbols(_image(), X86_64Arch(), result, isf, {}, {})  # type: ignore[arg-type]
        assert _count(isf) == 32
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata

    def test_the_chokepoint_replaces_the_donors_count(self) -> None:
        isf, result = _isf(), _result()
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, isf)  # type: ignore[arg-type]
        assert _count(isf) == MEASURED_COUNT
        assert result.metadata[TAINT_FLAGS_COUNT_KEY]["count"] == MEASURED_COUNT

    def test_without_an_arch_the_isfs_pointer_width_is_used(self) -> None:
        isf, result = _isf(), _result()
        isf["base_types"] = {"pointer": dict(POINTER_BASE_TYPE)}
        emit_stage._finalize_emitted_isf(_image(), None, result, isf)  # type: ignore[arg-type]
        assert _count(isf) == MEASURED_COUNT

    def test_with_no_pointer_width_at_all_nothing_is_settled(self) -> None:
        isf, result = _isf(), _result()
        emit_stage._finalize_emitted_isf(_image(), None, result, isf)  # type: ignore[arg-type]
        assert _count(isf) == 32
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata

    def test_an_earlier_legs_record_is_dropped_before_settling(self) -> None:
        """A leg that settled then fell through must not stamp a later profile."""
        _, result = _isf(), _result()
        result.metadata[TAINT_FLAGS_COUNT_KEY] = {"count": 18, "outcome": "measured"}
        later = _isf()
        del later["symbols"][TAINT_FLAGS_SYMBOL]
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, later)  # type: ignore[arg-type]
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata

    def test_seal_settles_before_it_stamps(self) -> None:
        isf, result = _isf(), _result()
        stamped: list[Any] = []

        def stamp(run: Any, emitted: dict[str, Any]) -> None:
            stamped.append((run.metadata[TAINT_FLAGS_COUNT_KEY]["count"], _count(emitted)))

        emit_stage._seal_emitted_isf(_image(), X86_64Arch(), result, isf, stamp)  # type: ignore[arg-type]
        assert stamped == [(MEASURED_COUNT, MEASURED_COUNT)]

    def test_an_earlier_legs_record_is_dropped_even_with_no_pointer_width(self) -> None:
        isf, result = _isf(), _result()
        result.metadata[TAINT_FLAGS_COUNT_KEY] = {"count": 18, "outcome": "measured"}
        emit_stage._finalize_emitted_isf(_image(), None, result, isf)  # type: ignore[arg-type]
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata

    @patch("pakunoda.pipeline_stages.emit.settle_dump_taint_flags")
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_emitted_donor_isf_is_settled_before_its_stamp(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_fallback: MagicMock,
        mock_validate_isf: MagicMock,
        mock_settle: MagicMock,
    ) -> None:
        """`no_btf_fallback` is every production donor ISF's only source."""
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_fallback.side_effect = lambda *_a, **_k: {**_isf(), "metadata": {}}
        mock_validate_isf.return_value = ValidationResult(is_valid=True)
        mock_settle.side_effect = _settle_from_va_map

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert _count(result.isf_json) == MEASURED_COUNT
        producer = result.isf_json["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert producer[TAINT_FLAGS_COUNT_KEY]["count"] == MEASURED_COUNT


def _settle_from_va_map(_dump: Any, result: Any, isf: dict[str, Any], pointer_size: int) -> Any:
    """`settle_dump_taint_flags` over a mock image: the array is served at its VA.

    The real read is `TestSettleDumpTaintFlags`'s subject; a pipeline test's
    dump is a mock, so there is nothing to displace from.
    """
    data = {TAINT_FLAGS_VA: UBUNTU_5_15}
    measurement = settle_taint_flags(
        isf, [lambda va, size: data.get(va, b"")[:size] or None], pointer_size
    )
    assert measurement is not None
    record_taint_flags(result, measurement)
    return measurement


def _btf_type_store() -> TypeStore:
    store = TypeStore()
    store.base_types = {"pointer": dict(POINTER_BASE_TYPE)}
    isf = _isf()
    store.user_types = {"task_struct": {"size": 4, "fields": {}}, **isf["user_types"]}
    store.symbols = isf["symbols"]
    return store


class TestBtfLeg:
    @patch("pakunoda.pipeline_stages.emit.settle_dump_taint_flags")
    @patch("pakunoda.pipeline_stages.emit.validate_isf")
    @patch("pakunoda.pipeline.ISFGenerator")
    @patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner")
    @patch("pakunoda.pipeline_stages.btf.BTFParser")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_the_emitted_isf_carries_the_settled_count_and_its_record(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_btf_parser: MagicMock,
        mock_kallsyms_scanner: MagicMock,
        mock_isf_generator: MagicMock,
        mock_validate_isf: MagicMock,
        mock_settle: MagicMock,
    ) -> None:
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = [btf_result()]
        mock_btf_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms_scanner.return_value.can_run.return_value = True
        mock_kallsyms_scanner.return_value.scan.return_value = [kallsyms_result()]
        mock_isf_generator.return_value.generate.return_value = _btf_type_store()
        mock_isf_generator.return_value.symbol_aliases = ()
        mock_validate_isf.return_value = ValidationResult(is_valid=True)

        mock_settle.side_effect = _settle_from_va_map
        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert result.isf_json is not None
        assert _count(result.isf_json) == MEASURED_COUNT
        producer = result.isf_json["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert producer[TAINT_FLAGS_COUNT_KEY]["count"] == MEASURED_COUNT
        assert mock_settle.call_args.args[3] == 8


class TestProvenanceStamps:
    RECORD = {"count": 18, "outcome": "measured"}

    def test_the_reconstruction_stamp_carries_the_record(self) -> None:
        isf: dict[str, Any] = {}
        stamp_reconstructed_provenance(
            PipelineResult(metadata={TAINT_FLAGS_COUNT_KEY: self.RECORD}), isf
        )
        pakunoda = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert pakunoda[TAINT_FLAGS_COUNT_KEY] == self.RECORD

    def test_the_donor_stamp_carries_the_record(self) -> None:
        isf: dict[str, Any] = {"metadata": {}}
        stamp_selected_donor_provenance(
            PipelineResult(metadata={TAINT_FLAGS_COUNT_KEY: self.RECORD}), isf
        )
        pakunoda = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert pakunoda[TAINT_FLAGS_COUNT_KEY] == self.RECORD

    def test_a_run_that_settled_nothing_stamps_no_key(self) -> None:
        isf: dict[str, Any] = {}
        stamp_reconstructed_provenance(PipelineResult(), isf)
        assert TAINT_FLAGS_COUNT_KEY not in isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]


class TestIsfPointerSize:
    def test_a_positive_int_size_is_returned(self) -> None:
        assert isf_pointer_size({"base_types": {"pointer": {"size": 4}}}) == 4

    def test_a_missing_pointer_type_is_none(self) -> None:
        assert isf_pointer_size({"base_types": {}}) is None
        assert isf_pointer_size({}) is None

    def test_a_non_int_size_is_none(self) -> None:
        assert isf_pointer_size({"base_types": {"pointer": {"size": "8"}}}) is None

    def test_a_non_positive_size_is_none(self) -> None:
        for size in (0, -8):
            assert isf_pointer_size({"base_types": {"pointer": {"size": size}}}) is None


class TestStampTaintFlagsCount:
    def test_a_published_record_is_copied(self) -> None:
        record = {"count": 18, "outcome": "measured"}
        pakunoda: dict[str, Any] = {}
        result = PipelineResult(metadata={TAINT_FLAGS_COUNT_KEY: record})
        _stamp_published_records(result, pakunoda)
        assert pakunoda == {TAINT_FLAGS_COUNT_KEY: record}

    def test_no_record_writes_nothing(self) -> None:
        pakunoda: dict[str, Any] = {}
        _stamp_published_records(PipelineResult(), pakunoda)
        assert pakunoda == {}


class TestFallThroughWarnings:
    """Finding 6: a leg that settled, was refused and fell through leaves no warning."""

    @staticmethod
    def _taint_warnings(result: Any) -> list[str]:
        return [w for w in result.warnings if w.startswith(f"{TAINT_FLAGS_SYMBOL}:")]

    def test_a_later_measured_leg_retracts_the_earlier_refusal(self) -> None:
        result = _result()
        refused = _isf(with_banner=False)
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, refused)  # type: ignore[arg-type]
        assert len(self._taint_warnings(result)) == 1
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, _isf())  # type: ignore[arg-type]
        assert result.metadata[TAINT_FLAGS_COUNT_KEY]["count"] == MEASURED_COUNT
        assert self._taint_warnings(result) == []

    def test_repeated_refusals_state_the_warning_once(self) -> None:
        result = _result()
        for _ in range(3):
            emit_stage._finalize_emitted_isf(  # type: ignore[arg-type]
                _image(), X86_64Arch(), result, _isf(with_banner=False)
            )
        assert len(self._taint_warnings(result)) == 1

    def test_a_later_leg_without_the_array_retracts_it_too(self) -> None:
        result = _result()
        emit_stage._finalize_emitted_isf(  # type: ignore[arg-type]
            _image(), X86_64Arch(), result, _isf(with_banner=False)
        )
        later = _isf()
        del later["symbols"][TAINT_FLAGS_SYMBOL]
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, later)  # type: ignore[arg-type]
        assert self._taint_warnings(result) == []

    def test_unrelated_warnings_survive(self) -> None:
        result = _result()
        result.warnings.append("something else")
        emit_stage._finalize_emitted_isf(  # type: ignore[arg-type]
            _image(), X86_64Arch(), result, _isf(with_banner=False)
        )
        emit_stage._finalize_emitted_isf(_image(), X86_64Arch(), result, _isf())  # type: ignore[arg-type]
        assert result.warnings == ["something else"]


class TestDonorOwnRecordsAreNotInherited:
    """Finding 8: a Pakunoda-emitted donor's own run records never reach the target."""

    @staticmethod
    def _pakunoda_donor() -> dict[str, Any]:
        own = {
            "name": "pakunoda",
            PAGING_LEVELS_KEY: {"levels": 5},
            TAINT_FLAGS_COUNT_KEY: {"count": 32, "outcome": "measured"},
            KASLR_PROVENANCE_KEY: "0x1e000000",
        }
        return {"metadata": {"producer": {"name": "dwarf2json", PAKUNODA_PROVENANCE_KEY: own}}}

    def test_unpublished_records_are_removed(self) -> None:
        isf = self._pakunoda_donor()
        stamp_selected_donor_provenance(PipelineResult(), isf)
        pakunoda = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert PAGING_LEVELS_KEY not in pakunoda
        assert TAINT_FLAGS_COUNT_KEY not in pakunoda
        assert KASLR_PROVENANCE_KEY not in pakunoda

    def test_the_donors_own_block_is_still_kept_under_donor_provenance(self) -> None:
        isf = self._pakunoda_donor()
        stamp_selected_donor_provenance(PipelineResult(), isf)
        pakunoda = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        nested = pakunoda[DONOR_PROVENANCE_KEY]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert nested[PAGING_LEVELS_KEY] == {"levels": 5}

    def test_this_runs_records_replace_the_donors(self) -> None:
        isf = self._pakunoda_donor()
        record = {"count": 18, "outcome": "measured"}
        stamp_selected_donor_provenance(
            PipelineResult(metadata={TAINT_FLAGS_COUNT_KEY: record}), isf
        )
        pakunoda = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert pakunoda[TAINT_FLAGS_COUNT_KEY] == record
        assert PAGING_LEVELS_KEY not in pakunoda

    def test_the_stamp_removes_a_stale_key_directly(self) -> None:
        pakunoda: dict[str, Any] = {TAINT_FLAGS_COUNT_KEY: {"count": 32}}
        _stamp_published_records(PipelineResult(), pakunoda)
        assert pakunoda == {}


class TestRetractTaintFlags:
    def test_a_measured_record_is_dropped_and_warnings_untouched(self) -> None:
        result = _result()
        result.metadata[TAINT_FLAGS_COUNT_KEY] = {"count": 18, "outcome": "measured"}
        result.warnings.append("other")
        retract_taint_flags(result)
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata
        assert result.warnings == ["other"]

    def test_a_malformed_record_is_dropped_without_error(self) -> None:
        result = _result()
        result.metadata[TAINT_FLAGS_COUNT_KEY] = "garbage"
        retract_taint_flags(result)
        assert TAINT_FLAGS_COUNT_KEY not in result.metadata

    def test_nothing_published_is_a_no_op(self) -> None:
        result = _result()
        retract_taint_flags(result)
        assert (result.metadata, result.warnings) == ({}, [])
