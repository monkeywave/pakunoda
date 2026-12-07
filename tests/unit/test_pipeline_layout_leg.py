"""Pipeline wiring for the layout-recovery leg (no-BTF branch, rung 4).

`layout_stage._try_layout_types` sits between the vmcoreinfo-types leg and the
donor rung. These tests pin the decisions the wiring makes and leave the
solvers to ``tests/unit/recovery/layout``: the gate and the regime its
decline names, the RANDSTRUCT refusal, how ``init_task`` is placed from the
deltas the run already holds (and which candidate wins), what a declined run
still records on the result, and that an accepted run ends on the same
`_accept_synthesized_profile` tail the vmcoreinfo leg uses -- with the probe
anchored on the placed ``init_task``. The memory-facing calls
(`_image_delta_candidates`, `image_reads_for`, `run_layout_legs`,
`probe_profile`) are patched on the pipeline module; the dump is a tiny real
`MemoryDump` so `_swapper_in_window` reads real bytes.
"""

from __future__ import annotations

import logging
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.cli import main
from pakunoda.config import PakunodaConfig
from pakunoda.core.deshift import KALLSYMS_VA_BITS_KEY
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier, RecoveredLayout
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.translate import RUNNING_IDLE_COMM
from pakunoda.core.type_store import TypeStore
from pakunoda.errors import MemoryAccessError, PakunodaError
from pakunoda.pipeline import Pipeline, PipelineResult, Vol3Loadability, _no_btf_diagnosis
from pakunoda.pipeline_stages import emit as emit_stage
from pakunoda.pipeline_stages import layout_stage, table_carves, vmcoreinfo_leg
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.emit import _JudgedProfile, _synthesized_profile_refusal
from pakunoda.pipeline_stages.keys import (
    KALLSYMS_TABLE_CENSUS_KEY,
    KSYMTAB_ADOPTED_KEY,
    LAYOUT_LEG_REGIME,
    LAYOUT_TYPES_KEY,
    LAYOUT_TYPES_PROBE_KEY,
    LAYOUT_TYPES_PROVENANCE,
    RANDSTRUCT_DECLINE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
)
from pakunoda.pipeline_stages.layout_leg import (
    TEXT_ONLY_DATA_SHARE,
    _claims_by_tier,
    _idle_comm_in_window,
    _layout_va_bits,
    _log_layout_leg_accepted,
    _swapper_in_window,
    _table_census,
    _task_struct_size_record,
    _unwalkable_reason,
    is_allocation_stride,
    measured_regime_from_census,
)
from pakunoda.profile_probe import CheckOutcome, ProbeCheck, ProbeVerdict
from pakunoda.recovery.layout.leg import LayoutLegRun
from pakunoda.recovery.layout.merge import BoundedSizeOracle
from pakunoda.recovery.layout.reads import (
    SELF_TEST_FAILED_REASON,
    Check,
    ImageReads,
    ImageReadsReport,
    WalkerReadsReport,
)
from pakunoda.scanners.kallsyms_regime import (
    KALLSYMS_REGIME_KEY,
    census_of,
    kallsyms_table_census,
)
from tests.conftest import banner_result, mock_dump_context

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from tests.conftest import RawFactory

_ARCH = X86_64
_RELEASE = "6.1.0-18-amd64"
_BANNER = b"Linux version 6.1.0-18-amd64 (gcc)"

#: Where the fixture dump carries ``swapper/0``: the physical base the one
#: good delta places ``init_task`` at. Small enough that the 16 KiB window
#: `_swapper_in_window` reads fits inside the 64 KiB file.
_INIT_TASK_PHYS = 0x2000
_DUMP_SIZE = 64 * 1024

#: A link-frame table carrying the globals the automagic stacker dereferences,
#: the banner it matches on, and the x86_64 DTB symbol the stacker gate reads.
_KALLSYMS: dict[str, int] = {
    "_stext": 0xFFFF_FFFF_8100_0000,
    "init_task": 0xFFFF_FFFF_8201_0000,
    "init_mm": 0xFFFF_FFFF_8201_4000,
    "init_files": 0xFFFF_FFFF_8201_5000,
    "linux_banner": 0xFFFF_FFFF_8200_0100,
    "init_top_pgt": 0xFFFF_FFFF_8240_0000,
}

#: The delta that puts the table's ``init_task`` at `_INIT_TASK_PHYS`.
_GOOD_DELTA = _KALLSYMS["init_task"] - _INIT_TASK_PHYS
#: A delta that lands the struct elsewhere in the file: zero bytes, no swapper.
_BLANK_DELTA = _KALLSYMS["init_task"] - 0x8000
_WINDOW = (0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8400_0000)

_TASK_OFFSETS: dict[str, tuple[int, int]] = {
    "comm": (3000, 16),
    "tasks": (2000, 16),
    "pid": (2464, 4),
    "tgid": (2468, 4),
    "mm": (2200, 8),
    "active_mm": (2208, 8),
    "real_parent": (2300, 8),
    "parent": (2308, 8),
    "cred": (2600, 8),
    "files": (2700, 8),
}
_TASK_SIZE = 9088


# ---------------------------------------------------------------------------
# Fixtures and builders
# ---------------------------------------------------------------------------


@pytest.fixture
def open_dump(tmp_path: Path) -> Iterator[Callable[..., MemoryDump]]:
    """Open tiny raw dumps, with or without ``swapper/0`` at `_INIT_TASK_PHYS`."""
    with ExitStack() as stack:

        def _open(*, swapper: bool = True) -> MemoryDump:
            path = tmp_path / f"tiny-{'swapper' if swapper else 'blank'}.raw"
            blob = bytearray(_DUMP_SIZE)
            if swapper:
                blob[_INIT_TASK_PHYS : _INIT_TASK_PHYS + 9] = b"swapper/0"
            path.write_bytes(bytes(blob))
            return stack.enter_context(MemoryDump(path))

        yield _open


@pytest.fixture
def dump(open_dump: Callable[..., MemoryDump]) -> MemoryDump:
    return open_dump(swapper=True)


def _result(*, banner: bytes | None = _BANNER) -> PipelineResult:
    result = PipelineResult()
    result.kernel_version = _RELEASE
    result.banner_bytes = banner
    return result


def _member(
    member: str,
    offset: int,
    width: int = 8,
    *,
    struct: str = "task_struct",
    tier: LayoutTier = LayoutTier.EXACT,
    source: str = "anchor",
) -> LayoutClaim:
    return LayoutClaim(
        struct, member, offset, width, tier, source, evidence=(f"{member}@{offset}",)
    )


def _size(width: int, tier: LayoutTier = LayoutTier.BOUND) -> LayoutClaim:
    return LayoutClaim("task_struct", None, None, width, tier, "anchor", evidence=("adjacency",))


def _full_claims(size_tier: LayoutTier = LayoutTier.BOUND) -> tuple[LayoutClaim, ...]:
    """Every member the two load gates read, ``cred`` ids, and one size claim."""
    task = tuple(_member(m, off, w) for m, (off, w) in _TASK_OFFSETS.items())
    cred = (
        _member("uid", 4, 4, struct="cred", tier=LayoutTier.POPULATION, source="population"),
        _member("gid", 8, 4, struct="cred", tier=LayoutTier.POPULATION, source="population"),
        # The pslist contract (Vol3 2.28) reads euid/egid by name as well.
        _member("euid", 20, 4, struct="cred", tier=LayoutTier.ORDINAL, source="population"),
        _member("egid", 24, 4, struct="cred", tier=LayoutTier.ORDINAL, source="population"),
    )
    return (*task, *cred, _size(_TASK_SIZE, size_tier))


def _without(claims: tuple[LayoutClaim, ...], *members: str) -> tuple[LayoutClaim, ...]:
    """*claims* minus the named members -- a run whose solvers refused them."""
    return tuple(c for c in claims if c.member not in members)


def _image(dump: Any = None) -> ImageReads:
    return ImageReads(
        dump=dump if dump is not None else MagicMock(),
        arch=_ARCH,
        va_pa_delta=_GOOD_DELTA,
        window=_WINDOW,
    )


def _image_report(**overrides: Any) -> ImageReadsReport:
    fields: dict[str, Any] = {
        "va_pa_delta": _GOOD_DELTA,
        "delta_source": "explicit",
        "window": _WINDOW,
        "banner": Check.PASSED,
        "kimage_voffset": Check.SKIPPED,
    }
    fields.update(overrides)
    return ImageReadsReport(**fields)


def _leg_run(claims: tuple[LayoutClaim, ...], refusals: tuple[str, ...] = ()) -> LayoutLegRun:
    return LayoutLegRun(
        claims=claims,
        refusals=refusals,
        anchors=claims,
        population=(),
        image_report=_image_report(),
        walker_report=WalkerReadsReport("init_top_pgt", 0x4000, 4, Check.PASSED),
        timings={"walker": 0.1, "anchors": 0.2, "population": 0.3},
    )


#: A full table's census in miniature: text and data letters side by side.
_FULL_TYPES: dict[str, str] = {
    "_stext": "T",
    "schedule": "t",
    "init_mm": "D",
    "jiffies": "b",
    "linux_banner": "r",
}
#: What ``scripts/kallsyms.c`` without ``--all-symbols`` leaves: text letters only.
_TEXT_ONLY_TYPES: dict[str, str] = {"_stext": "T", "schedule": "t", "_etext": "T", "weak": "W"}


def _kallsyms_hit(regime: str | None, symbol_types: dict[str, str] | None = None) -> ScanResult:
    """A decoded kallsyms hit; *regime* adds the simulated key, *symbol_types* the census."""
    types = _FULL_TYPES if symbol_types is None else symbol_types
    metadata: dict[str, Any] = {"num_symbols": len(types), "symbol_types": dict(types)}
    if regime is not None:
        metadata[KALLSYMS_REGIME_KEY] = {"regime": regime, "text_range_fallback": False}
    return ScanResult(
        offset=0x3000,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=(),
        artifact_type="kallsyms",
        metadata=metadata,
    )


def _config_hit(randstruct: bool) -> ScanResult:
    return ScanResult(
        offset=0x4000,
        scanner_name="kernel_config",
        confidence=0.9,
        evidence=(),
        artifact_type="kernel_config",
        metadata={"randstruct_enabled": randstruct},
    )


def _try(
    dump: MemoryDump,
    result: PipelineResult,
    *,
    config: PakunodaConfig | None = None,
    syms: dict[str, int] | None = None,
    arch: Any = _ARCH,
    kaslr_shift: int = 0,
) -> bool:
    return layout_stage._try_layout_types(
        dump,
        arch,
        config or PakunodaConfig(),
        result,
        dict(_KALLSYMS if syms is None else syms),
        kaslr_shift,
    )


class _Patched:
    """The four memory-facing calls, patched together and recorded."""

    def __init__(
        self,
        stack: ExitStack,
        *,
        deltas: list[int] | None = None,
        reads: Any = None,
        run: Any = None,
        verdict: ProbeVerdict | None = None,
    ) -> None:
        self.deltas = stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.layout_stage._image_delta_candidates",
                return_value=[_GOOD_DELTA] if deltas is None else deltas,
            )
        )
        self.reads = stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.layout_stage.image_reads_for",
                side_effect=reads if callable(reads) else None,
                return_value=reads if not callable(reads) else None,
            )
        )
        if reads is None:
            self.reads.side_effect = lambda d, a, s, phys: (_image(d), _image_report())
        self.run = stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.layout_stage.run_layout_legs",
                side_effect=run if isinstance(run, Exception) else None,
                return_value=None if isinstance(run, Exception) else run,
            )
        )
        self.probe = stack.enter_context(
            patch(
                "pakunoda.pipeline_stages.emit.probe_profile",
                return_value=verdict or ProbeVerdict(accepted=True),
            )
        )


@pytest.fixture
def patched() -> Iterator[Callable[..., _Patched]]:
    with ExitStack() as stack:
        yield lambda **kw: _Patched(stack, **kw)


def _declined(result: PipelineResult) -> str:
    reason = result.metadata[LAYOUT_TYPES_KEY]["declined"]
    assert isinstance(reason, str)
    return reason


def _assert_fell_through(result: PipelineResult) -> None:
    assert not result.success
    assert result.isf_json is None
    assert "layout_types" in result.timings


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class TestGate:
    def test_disabled_by_config_declines_and_names_the_flag(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        p = patched()
        result = _result()
        assert _try(dump, result, config=PakunodaConfig(layout_leg=False)) is False
        assert "--no-layout-leg" in _declined(result)
        _assert_fell_through(result)
        p.run.assert_not_called()

    def test_no_architecture_declines(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        assert _try(dump, result, arch=None) is False
        assert _declined(result) == "no architecture resolved"

    def test_empty_table_names_config_kallsyms_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        assert _try(dump, result, syms={}) is False
        assert "CONFIG_KALLSYMS=n" in _declined(result)

    def test_simulated_text_only_regime_names_kallsyms_all_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert (
            _try(dump, result, syms=syms, config=PakunodaConfig(kallsyms_regime="text_only"))
            is False
        )
        assert "CONFIG_KALLSYMS_ALL=n" in _declined(result)

    def test_measured_text_only_regime_names_kallsyms_all_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.scan_results = [_kallsyms_hit("text_only")]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert "CONFIG_KALLSYMS_ALL=n" in _declined(result)

    def test_full_regime_without_init_task_says_so(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.scan_results = [_kallsyms_hit("full")]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert _declined(result) == "kallsyms names no init_task"

    def test_measured_text_only_census_names_kallsyms_all_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.scan_results = [_kallsyms_hit(None, _TEXT_ONLY_TYPES)]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        reason = _declined(result)
        assert "CONFIG_KALLSYMS_ALL=n" in reason
        assert reason.endswith("(measured: 4 symbols, 0 data-type letters)")

    def test_measured_full_census_without_init_task_says_so(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.scan_results = [_kallsyms_hit(None, _FULL_TYPES)]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert _declined(result) == "kallsyms names no init_task"

    def test_simulated_key_wins_over_a_full_census(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.scan_results = [_kallsyms_hit("text_only", _FULL_TYPES)]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        reason = _declined(result)
        assert "CONFIG_KALLSYMS_ALL=n" in reason
        assert "measured" not in reason

    def test_published_text_only_census_without_a_scan_hit_names_kallsyms_all_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = {"num_symbols": 36069, "data_type_letters": 1}
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        reason = _declined(result)
        assert "CONFIG_KALLSYMS_ALL=n" in reason
        assert reason.endswith("(measured: 36,069 symbols, 1 data-type letters)")

    def test_text_only_decline_appends_what_the_ksymtab_carve_did(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        """N5-12: the export table is the other source of init_task, so say what it did."""
        patched()
        result = _result()
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = {"num_symbols": 36069, "data_type_letters": 1}
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"symbols": [], "entry_count": 8392}
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert _declined(result) == (
            "kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not named, so the "
            "static-anchor leg has no instance to read (measured: 36,069 symbols, 1 "
            "data-type letters); the __ksymtab carve located 8,392 exports but named none "
            "(no image delta)"
        )

    def test_published_full_census_without_init_task_says_so(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = {
            "num_symbols": 85426,
            "data_type_letters": 45714,
        }
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert _declined(result) == "kallsyms names no init_task"

    def test_published_census_is_read_before_the_scan_hit(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        result.metadata[KALLSYMS_TABLE_CENSUS_KEY] = {"num_symbols": 4, "data_type_letters": 0}
        result.scan_results = [_kallsyms_hit(None, _FULL_TYPES)]
        syms = {k: v for k, v in _KALLSYMS.items() if k != "init_task"}
        assert _try(dump, result, syms=syms) is False
        assert "CONFIG_KALLSYMS_ALL=n" in _declined(result)

    def test_synthesised_names_without_a_decoded_table_name_config_kallsyms_n(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched()
        result = _result()
        synthesised = {"_text": _KALLSYMS["_stext"], "_etext": _KALLSYMS["_stext"] + 0x1000}
        assert _try(dump, result, syms=synthesised) is False
        reason = _declined(result)
        assert "CONFIG_KALLSYMS=n" in reason
        assert reason.endswith(
            "(measured: no decoded kallsyms table; 2 synthesised names in the table)"
        )


def _measured(symbol_types: dict[str, str]) -> str:
    """The regime a table's type letters measure, through the census it publishes."""
    return measured_regime_from_census(kallsyms_table_census(symbol_types))


class TestMeasuredKallsymsRegime:
    """The pure census: what share of data-type letters makes a table text-only."""

    def test_empty_census_says_full(self) -> None:
        assert _measured({}) == "full"

    def test_all_text_letters_is_text_only(self) -> None:
        assert _measured(_TEXT_ONLY_TYPES) == "text_only"

    def test_mixed_letters_is_full(self) -> None:
        assert _measured(_FULL_TYPES) == "full"

    def test_share_at_the_threshold_is_full(self) -> None:
        per_data_letter = round(1 / TEXT_ONLY_DATA_SHARE)
        table = {f"t{i}": "t" for i in range(per_data_letter - 1)} | {"d": "d"}
        assert _measured(table) == "full"

    def test_share_just_under_the_threshold_is_text_only(self) -> None:
        per_data_letter = round(1 / TEXT_ONLY_DATA_SHARE)
        table = {f"t{i}": "t" for i in range(per_data_letter)} | {"d": "d"}
        assert _measured(table) == "text_only"

    def test_every_data_letter_counts(self) -> None:
        for letter in "dDbBrRvV":
            assert _measured({"x": letter}) == "full", letter

    def test_census_counts_the_table_and_its_data_letters(self) -> None:
        assert kallsyms_table_census(_FULL_TYPES) == {"num_symbols": 5, "data_type_letters": 3}
        assert kallsyms_table_census({}) == {"num_symbols": 0, "data_type_letters": 0}

    def test_an_empty_or_absent_census_says_full(self) -> None:
        assert measured_regime_from_census({}) == "full"
        assert measured_regime_from_census({"num_symbols": 0, "data_type_letters": 0}) == "full"


class TestCensusOf:
    """`census_of` owns the ``symbol_types`` key: a census from a decode's metadata, else None."""

    def test_reads_the_census_off_a_decode_s_metadata(self) -> None:
        metadata = {"num_symbols": 5, "symbol_types": _FULL_TYPES}
        assert census_of(metadata) == kallsyms_table_census(_FULL_TYPES)

    def test_no_or_empty_symbol_types_is_no_census(self) -> None:
        assert census_of({}) is None
        assert census_of({"symbol_types": {}}) is None


class TestTableCensus:
    """Which decode `_table_census` measures: the published record, else the first decoded hit."""

    def test_the_first_hit_carrying_num_symbols_is_the_decode(self) -> None:
        result = _result()
        result.scan_results = [
            _kallsyms_hit(None, _FULL_TYPES),
            replace(_kallsyms_hit(None, _TEXT_ONLY_TYPES), confidence=0.99),
        ]
        assert _table_census(result) == kallsyms_table_census(_FULL_TYPES)

    def test_a_hit_without_num_symbols_decoded_nothing(self) -> None:
        result = _result()
        undecoded = _kallsyms_hit(None, {})
        result.scan_results = [undecoded, _kallsyms_hit(None, _TEXT_ONLY_TYPES)]
        assert undecoded.metadata["num_symbols"] == 0
        assert _table_census(result) == kallsyms_table_census(_TEXT_ONLY_TYPES)

    def test_no_decode_anywhere_is_no_census(self) -> None:
        assert _table_census(_result()) is None


class TestRandstruct:
    def test_an_enabled_randstruct_config_refuses_before_the_solvers(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        p = patched()
        result = _result()
        result.scan_results = [_config_hit(True)]
        assert _try(dump, result) is False
        assert _declined(result) == RANDSTRUCT_DECLINE
        p.run.assert_not_called()

    @pytest.mark.parametrize(
        "hits", [[], [lambda: _config_hit(False)]], ids=["no_config", "disabled"]
    )
    def test_a_disabled_or_absent_config_proceeds(
        self, dump: MemoryDump, patched: Callable[..., _Patched], hits: list[Any]
    ) -> None:
        p = patched(run=_leg_run(_full_claims()))
        result = _result()
        result.scan_results = [make() for make in hits]
        assert _try(dump, result) is True
        p.run.assert_called_once()


# ---------------------------------------------------------------------------
# Placing init_task
# ---------------------------------------------------------------------------


class TestPlacement:
    def test_no_deltas_declines(self, dump: MemoryDump, patched: Callable[..., _Patched]) -> None:
        p = patched(deltas=[])
        result = _result()
        assert _try(dump, result) is False
        reason = _declined(result)
        assert reason.startswith("init_task could not be placed physically")
        assert "no image delta held by the run" in reason
        p.run.assert_not_called()

    def test_a_delta_whose_reads_fail_is_skipped_and_named(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        bad = _KALLSYMS["init_task"] - 0x1000
        failed = _image_report(va_pa_delta=bad, banner=Check.FAILED)

        def reads(d: Any, a: Any, s: Any, phys: int) -> tuple[Any, ImageReadsReport]:
            if phys == 0x1000:
                return None, failed
            return _image(d), _image_report()

        p = patched(deltas=[bad, _GOOD_DELTA], reads=reads, run=_leg_run(_full_claims()))
        result = _result()
        assert _try(dump, result) is True
        assert p.run.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS

    def test_a_failed_delta_alone_declines_naming_the_check(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        bad = _KALLSYMS["init_task"] - 0x1000
        failed = _image_report(va_pa_delta=bad, banner=Check.FAILED)
        p = patched(deltas=[bad], reads=lambda d, a, s, phys: (None, failed))
        result = _result()
        assert _try(dump, result) is False
        reason = _declined(result)
        assert f"delta {bad:#x} -> init_task phys 0x1000" in reason
        assert "banner FAILED" in reason
        p.run.assert_not_called()

    def test_a_delta_without_swapper_in_the_window_is_skipped(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        p = patched(deltas=[_BLANK_DELTA, _GOOD_DELTA], run=_leg_run(_full_claims()))
        result = _result()
        assert _try(dump, result) is True
        assert p.run.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS

    def test_a_delta_without_swapper_alone_declines_saying_so(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched(deltas=[_BLANK_DELTA])
        result = _result()
        assert _try(dump, result) is False
        assert "no swapper comm in the window" in _declined(result)

    def test_a_blank_dump_never_places(
        self, open_dump: Callable[..., MemoryDump], patched: Callable[..., _Patched]
    ) -> None:
        p = patched()
        result = _result()
        assert _try(open_dump(swapper=False), result) is False
        assert "no swapper comm in the window" in _declined(result)
        p.run.assert_not_called()

    def test_negative_phys_is_skipped(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        p = patched(deltas=[_KALLSYMS["init_task"] + 1])
        result = _result()
        assert _try(dump, result) is False
        p.reads.assert_not_called()
        assert "no image delta held by the run" in _declined(result)

    def test_a_later_swapper_0_beats_an_earlier_bare_swapper(
        self, raw_dump: RawFactory, patched: Callable[..., _Patched]
    ) -> None:
        p = patched(deltas=[_BLANK_DELTA, _GOOD_DELTA], run=_leg_run(_full_claims()))
        result = _result()
        writes = {0x8000: b"swapper\x00\x00", _INIT_TASK_PHYS: b"swapper/0"}
        assert _try(raw_dump(_DUMP_SIZE, writes), result) is True
        assert p.run.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS
        placement = result.metadata[LAYOUT_TYPES_KEY]["reads"]["placement"]
        assert placement["init_task_phys"] == _INIT_TASK_PHYS
        assert placement["comm"] == "swapper/0"
        assert placement["tried"] == [
            f"delta {_BLANK_DELTA:#x} -> init_task phys 0x8000: bare swapper comm, kept as fallback"
        ]

    def test_bare_swapper_alone_is_still_accepted(
        self, raw_dump: RawFactory, patched: Callable[..., _Patched]
    ) -> None:
        p = patched(deltas=[_BLANK_DELTA], run=_leg_run(_full_claims()))
        result = _result()
        assert _try(raw_dump(_DUMP_SIZE, {0x8000: b"swapper\x00\x00"}), result) is True
        assert p.run.call_args.kwargs["init_task_phys"] == 0x8000
        placement = result.metadata[LAYOUT_TYPES_KEY]["reads"]["placement"]
        assert placement["comm"] == "swapper"
        assert placement["tried"][0].endswith("bare swapper comm, kept as fallback")

    def test_only_the_first_bare_placement_is_kept(
        self, raw_dump: RawFactory, patched: Callable[..., _Patched]
    ) -> None:
        second = _KALLSYMS["init_task"] - 0xC000
        p = patched(deltas=[_BLANK_DELTA, second], run=_leg_run(_full_claims()))
        result = _result()
        writes = {0x8000: b"swapper\x00\x00", 0xC000: b"swapper\x00\x00"}
        assert _try(raw_dump(_DUMP_SIZE, writes), result) is True
        assert p.run.call_args.kwargs["init_task_phys"] == 0x8000
        tried = result.metadata[LAYOUT_TYPES_KEY]["reads"]["placement"]["tried"]
        assert tried[1].endswith("bare swapper comm, an earlier fallback is kept")

    def test_a_running_placement_is_recorded_with_its_comm(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched(run=_leg_run(_full_claims()))
        result = _result()
        assert _try(dump, result) is True
        assert result.metadata[LAYOUT_TYPES_KEY]["reads"]["placement"] == {
            "init_task_phys": _INIT_TASK_PHYS,
            "comm": "swapper/0",
            "tried": [],
        }

    def test_the_solvers_get_runtime_frame_symbols_and_the_placed_phys(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        shift = 0x100_0000
        runtime = {
            n: _ARCH.mask_pointer(_ARCH.reshift_va(va, shift)) for n, va in _KALLSYMS.items()
        }
        delta = runtime["init_task"] - _INIT_TASK_PHYS
        p = patched(deltas=[delta], run=_leg_run(_full_claims()))
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"pgtable_l5_enabled": 0}, page_size=4096)

        assert _try(dump, result, kaslr_shift=shift) is True

        assert p.reads.call_args.args[2] == runtime
        kwargs = p.run.call_args.kwargs
        assert kwargs["symbols"] == runtime
        assert kwargs["init_task_phys"] == _INIT_TASK_PHYS
        assert kwargs["arch"] is _ARCH
        assert kwargs["kernel_version"] == _RELEASE
        assert kwargs["va_bits"] == (48, None) and kwargs["page_size"] == 4096
        assert isinstance(kwargs["image"], ImageReads)
        assert isinstance(kwargs["image_report"], ImageReadsReport)


# ---------------------------------------------------------------------------
# Solvers ran: decline on an unwalkable layout, or emit through the tail
# ---------------------------------------------------------------------------


class TestEmission:
    def test_missing_load_bearing_members_decline_but_keep_the_claims(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        claims = (_member("comm", 3000, 16), _member("pid", 2464, 4))
        run = _leg_run(claims, refusals=("tasks: no self-pointing list_head",))
        p = patched(run=run)
        result = _result()

        assert _try(dump, result) is False

        reason = _declined(result)
        assert reason.startswith("load-bearing layout not pinned: ")
        assert "task_struct.tasks" in reason and "sizeof(task_struct)" in reason
        assert "task_struct.comm" not in reason
        assert result.layout_claims == claims
        record = result.metadata[LAYOUT_TYPES_KEY]
        assert record["provenance"] == LAYOUT_TYPES_PROVENANCE
        assert record["regime"] == LAYOUT_LEG_REGIME
        assert record["claims_by_tier"] == {"exact": 2}
        assert record["code_functions"] == []
        assert [c["member"] for c in record["claims"]] == ["comm", "pid"]
        assert record["refusals"] == ["tasks: no self-pointing list_head"]
        assert set(record["reads"]) == {"image", "walker", "placement"}
        assert record["timings"] == {"walker": 0.1, "anchors": 0.2, "population": 0.3}
        assert "task_struct_size" not in record
        _assert_fell_through(result)
        p.probe.assert_not_called()

    def test_accepts_a_bounded_layout_and_emits_a_loadable_profile(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        run = _leg_run(_full_claims())
        p = patched(run=run)
        result = _result()

        assert _try(dump, result) is True

        assert result.success
        assert result.isf_json is not None
        assert result.isf_json["user_types"]["task_struct"]["size"] == _TASK_SIZE
        assert result.isf_json["user_types"]["cred"]["fields"]["uid"]["offset"] == 4
        assert result.isf_json["metadata"]["linux"]["types"][0]["name"] == LAYOUT_TYPES_PROVENANCE
        assert result.loadability is not None and result.loadability.loadable
        assert result.type_store is not None
        assert result.layout_claims == run.claims
        record = result.metadata[LAYOUT_TYPES_KEY]
        assert record["provenance"] == LAYOUT_TYPES_PROVENANCE
        assert record["regime"] == LAYOUT_LEG_REGIME
        assert record["task_struct_size"] == {
            "value": _TASK_SIZE,
            "tier": "bound",
            "evidence": ["adjacency"],
        }
        assert "declined" not in record
        assert result.metadata[LAYOUT_TYPES_PROBE_KEY]["accepted"] is True
        assert p.probe.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS
        assert "layout_types" in result.timings

    def test_an_exact_size_is_recorded_as_exact(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched(run=_leg_run(_full_claims(LayoutTier.EXACT)))
        result = _result()
        assert _try(dump, result) is True
        assert result.metadata[LAYOUT_TYPES_KEY]["task_struct_size"] == {
            "value": _TASK_SIZE,
            "tier": "exact",
        }

    def test_a_refusing_probe_declines_and_leaves_no_profile(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        verdict = ProbeVerdict(accepted=False, checks=(ProbeCheck("pid", CheckOutcome.FAILED),))
        patched(run=_leg_run(_full_claims()), verdict=verdict)
        result = _result()

        assert _try(dump, result) is False

        reason = _declined(result)
        assert "structural probe refused" in reason and "pid" in reason
        assert result.metadata[LAYOUT_TYPES_PROBE_KEY]["accepted"] is False
        assert result.type_store is None
        _assert_fell_through(result)

    def test_missing_banner_bytes_decline_on_loadability(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched(run=_leg_run(_full_claims()))
        result = _result(banner=None)
        assert _try(dump, result) is False
        assert "Volatility 3 cannot load" in _declined(result)
        assert result.metadata[LAYOUT_TYPES_PROBE_KEY]["accepted"] is True
        _assert_fell_through(result)

    def test_a_pakunoda_error_in_the_solvers_is_a_decline(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        patched(run=PakunodaError("walker exploded"))
        result = _result()
        assert _try(dump, result) is False
        assert _declined(result) == "leg failed: walker exploded"
        _assert_fell_through(result)


# ---------------------------------------------------------------------------
# The shared tail, from the vmcoreinfo leg's side
# ---------------------------------------------------------------------------


_VM_RELEASE = "6.1.0-44-cloud-arm64"
_VM_SHIFT = 0x40000
_VM_KALLSYMS = {
    "_stext": 0xFFFF800008050000 - _VM_SHIFT,
    "init_task": 0xFFFF800008400000,
    "init_mm": 0xFFFF800008401000,
    "init_files": 0xFFFF800008402000,
    "linux_banner": 0xFFFF800008403000,
}


def _layout_note() -> ScanResult:
    return ScanResult(
        offset=0x1002FE018,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={
            "osrelease": _VM_RELEASE,
            "kernel_offset": _VM_SHIFT,
            "symbols": {"_stext": 0xFFFF800008050000, "swapper_pg_dir": 0xFFFF8000093BA000},
            "offsets": {
                "task_struct": {m: off for m, (off, _) in _TASK_OFFSETS.items()},
                "cred": {"uid": 4},
            },
            "sizes": {"task_struct": _TASK_SIZE, "cred": 176},
        },
    )


class TestSharedTail:
    @pytest.mark.parametrize("refusal, expected", [(None, True), ("probe said no", False)])
    def test_vmcoreinfo_leg_ends_on_the_shared_tail(
        self, dump: MemoryDump, refusal: str | None, expected: bool
    ) -> None:
        result = PipelineResult()
        result.kernel_version = _VM_RELEASE
        result.banner_bytes = b"Linux version 6.1.0-44-cloud-arm64 (gcc)"
        result.scan_results = [_layout_note()]
        seen: list[dict[str, Any]] = []

        def tail(*args: Any, **kwargs: Any) -> str | None:
            seen.append(kwargs)
            return refusal

        with patch.object(emit_stage, "_accept_synthesized_profile", tail):
            used = vmcoreinfo_leg._try_vmcoreinfo_types(
                dump, AARCH64, PakunodaConfig(), result, dict(_VM_KALLSYMS), 0
            )

        assert used is expected
        assert len(seen) == 1
        assert seen[0]["probe_key"] == "vmcoreinfo_types_probe"
        assert seen[0]["provenance_key"] == VMCOREINFO_TYPES_PROVENANCE_KEY
        assert "init_task_phys" not in seen[0]
        assert seen[0]["provenance"]["validation"] == "cross_validated"


# ---------------------------------------------------------------------------
# Wiring, diagnosis and the CLI switch
# ---------------------------------------------------------------------------


class TestNoBtfWiring:
    @staticmethod
    def _run(layout_outcome: bool, calls: list[str]) -> MagicMock:
        def layout_leg(*_args: Any, **_kwargs: Any) -> bool:
            calls.append("layout_types")
            return layout_outcome

        def donor(*_args: Any, **_kwargs: Any) -> None:
            calls.append("donor")
            return None

        with (
            patch("pakunoda.pipeline.MemoryDump", return_value=mock_dump_context()),
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as banner_scanner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as dtb_scanner,
            patch("pakunoda.pipeline_stages.btf.BTFScanner") as btf_scanner,
            patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback") as fallback,
            patch.object(
                table_carves,
                "_merge_ksymtab",
                side_effect=lambda *a, **k: calls.append("ksymtab"),
            ),
            patch.object(
                vmcoreinfo_stage,
                "_merge_vmcoreinfo",
                side_effect=lambda *a, **k: calls.append("vmcoreinfo"),
            ),
            patch.object(
                vmcoreinfo_leg,
                "_try_vmcoreinfo_types",
                side_effect=lambda *a, **k: calls.append("vmcoreinfo_types"),
                return_value=False,
            ),
            patch.object(layout_stage, "_try_layout_types", side_effect=layout_leg),
        ):
            banner_scanner.return_value.scan.return_value = [banner_result()]
            dtb_scanner.return_value.can_run.return_value = False
            btf_scanner.return_value.scan.return_value = []
            fallback.side_effect = donor
            Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))
        return fallback

    def test_it_runs_right_after_the_types_leg_and_before_the_donor(self) -> None:
        calls: list[str] = []
        fallback = self._run(False, calls)
        assert calls == ["vmcoreinfo", "ksymtab", "vmcoreinfo_types", "layout_types", "donor"]
        fallback.assert_called_once()

    def test_an_accepted_layout_profile_ends_the_run(self) -> None:
        calls: list[str] = []
        fallback = self._run(True, calls)
        assert calls == ["vmcoreinfo", "ksymtab", "vmcoreinfo_types", "layout_types"]
        fallback.assert_not_called()


class TestDiagnosis:
    def test_a_declined_leg_is_named_in_the_diagnosis(self) -> None:
        result = PipelineResult()
        result.metadata[LAYOUT_TYPES_KEY] = {"declined": "kallsyms names no init_task"}
        assert _no_btf_diagnosis(result).endswith(
            " The layout-recovery leg declined: kallsyms names no init_task."
        )

    def test_a_leg_that_did_not_decline_leaves_the_diagnosis_unchanged(self) -> None:
        baseline = _no_btf_diagnosis(PipelineResult())
        accepted = PipelineResult()
        accepted.metadata[LAYOUT_TYPES_KEY] = {"provenance": LAYOUT_TYPES_PROVENANCE}
        assert _no_btf_diagnosis(accepted) == baseline
        assert "layout-recovery" not in baseline


class TestCli:
    @staticmethod
    def _config_from_cli(tmp_path: Path, *flags: str) -> PakunodaConfig:
        dummy = tmp_path / "test.lime"
        dummy.write_bytes(b"\x00" * 64)
        with patch("pakunoda.cli.Pipeline") as pipeline_cls:
            pipeline_cls.return_value.run.return_value = PipelineResult(success=False)
            CliRunner().invoke(
                main, ["extract", str(dummy), "-o", str(tmp_path / "out.json"), *flags]
            )
            config = pipeline_cls.return_value.run.call_args[0][1]
        assert isinstance(config, PakunodaConfig)
        return config

    def test_no_layout_leg_switches_the_field_off(self, tmp_path: Path) -> None:
        assert self._config_from_cli(tmp_path, "--no-layout-leg").layout_leg is False

    def test_the_leg_is_on_by_default(self, tmp_path: Path) -> None:
        config = self._config_from_cli(tmp_path)
        assert config.layout_leg is True
        assert config.skip_donor is False


# ---------------------------------------------------------------------------
# Module helpers
# ---------------------------------------------------------------------------


def _oracle(*claims: LayoutClaim) -> BoundedSizeOracle:
    return BoundedSizeOracle(RecoveredLayout(claims, regime=LAYOUT_LEG_REGIME))


class TestStage1Contract:
    """A loadable profile that cannot list processes is declined, not emitted.

    Measured on the arm64 5.15 image: the solvers refused ``parent`` and the
    ``cred`` ids, loadability passed, and pslist raised on the first task.
    """

    def test_a_profile_missing_pslist_members_declines_naming_the_contract(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        run = _leg_run(_without(_full_claims(), "real_parent", "parent", "euid", "egid"))
        patched(run=run)
        result = _result()

        assert _try(dump, result) is False
        reason = _declined(result)
        assert "linux.pslist.PsList contract unmet" in reason
        for name in ("task_struct.real_parent", "task_struct.parent", "cred.euid", "cred.egid"):
            assert name in reason
        assert result.isf_json is None and not result.success
        # The facts the solvers did pin are kept for the rungs below.
        assert result.layout_claims == run.claims

    def test_the_vmcoreinfo_leg_requires_no_plugin_contract(self) -> None:
        from pakunoda.pipeline_stages.keys import LAYOUT_STAGE1_PLUGINS

        assert LAYOUT_STAGE1_PLUGINS == ("linux.pslist.PsList",)

    def test_unready_plugins_are_listed_in_the_refusal(self) -> None:
        reason = _synthesized_profile_refusal(
            Vol3Loadability(True, (), ()),
            ProbeVerdict(accepted=True),
            ("linux.pslist.PsList contract unmet: cred.gid",),
        )
        assert reason == "linux.pslist.PsList contract unmet: cred.gid"


class TestLayoutVaBits:
    """`_layout_va_bits`: the note's width first, the de-shift's second, the default last."""

    def test_an_x86_64_la57_note_puts_57_first(self) -> None:
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"pgtable_l5_enabled": 1})
        assert _layout_va_bits(result, X86_64) == (57, None)

    def test_an_x86_64_four_level_note_puts_48_first(self) -> None:
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"pgtable_l5_enabled": 0})
        assert _layout_va_bits(result, X86_64) == (48, None)

    def test_an_arm64_va_bits_note_is_taken_as_written(self) -> None:
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"VA_BITS": 52})
        result.metadata[KALLSYMS_VA_BITS_KEY] = 48
        assert _layout_va_bits(result, AARCH64) == (52, 48, None)

    def test_no_note_leaves_the_inferred_width_then_the_default(self) -> None:
        result = _result()
        result.metadata[KALLSYMS_VA_BITS_KEY] = 48
        assert _layout_va_bits(result, X86_64) == (None, 48)

    def test_a_note_without_the_key_states_nothing(self) -> None:
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"PAGE_SIZE": 4096})
        assert _layout_va_bits(result, X86_64) == (None,)

    def test_published_and_inferred_agreeing_are_not_tried_twice(self) -> None:
        result = _result()
        result.vmcoreinfo = MagicMock(numbers={"VA_BITS": 48})
        result.metadata[KALLSYMS_VA_BITS_KEY] = 48
        assert _layout_va_bits(result, AARCH64) == (48, None)


class TestHelpers:
    def test_refusal_names_the_loadability_cause(self) -> None:
        unloadable = Vol3Loadability(False, ("bad document",), ())
        reason = _synthesized_profile_refusal(unloadable, ProbeVerdict(accepted=True))
        assert reason == unloadable.reason
        assert "bad document" in reason

    def test_refusal_names_the_failed_checks(self) -> None:
        verdict = ProbeVerdict(
            accepted=False,
            checks=(
                ProbeCheck("pid", CheckOutcome.FAILED),
                ProbeCheck("comm", CheckOutcome.PASSED),
                ProbeCheck("tasks", CheckOutcome.FAILED),
            ),
        )
        reason = _synthesized_profile_refusal(Vol3Loadability(True, (), ()), verdict)
        assert reason == "structural probe refused the candidate (pid, tasks)"

    def test_refusal_joins_both_causes(self) -> None:
        reason = _synthesized_profile_refusal(
            Vol3Loadability(False, (), ()), ProbeVerdict(accepted=False)
        )
        assert reason.startswith("Volatility 3 cannot load this profile")
        assert reason.endswith("structural probe refused the candidate (unspecified)")

    def test_claims_by_tier_counts_by_value(self) -> None:
        claims = (
            _member("comm", 3000, 16),
            _member("pid", 2464, 4),
            _member("uid", 4, 4, struct="cred", tier=LayoutTier.POPULATION),
            _size(9088),
        )
        assert _claims_by_tier(claims) == {"exact": 2, "population": 1, "bound": 1}
        assert _claims_by_tier(()) == {}

    def test_size_record_for_a_bound(self) -> None:
        record = _task_struct_size_record(_oracle(_size(9088), _size(9216)))
        assert record == {"value": 9088, "tier": "bound", "evidence": ["adjacency"]}

    def test_size_record_for_an_exact_size(self) -> None:
        record = _task_struct_size_record(_oracle(_size(9088, LayoutTier.EXACT), _size(9216)))
        assert record == {"value": 9088, "tier": "exact"}

    def test_size_record_for_an_allocation_stride_names_the_population_tier(self) -> None:
        """S2: the slab stride 6656 is arch_task_struct_size, not the static 9856."""
        stride = LayoutClaim(
            "task_struct",
            None,
            None,
            6656,
            LayoutTier.POPULATION,
            "population",
            evidence=("allocation stride of 70 ring task_structs = 0x1a00",),
        )
        assert _task_struct_size_record(_oracle(stride)) == {
            "value": 6656,
            "tier": "population",
            "evidence": ["allocation stride of 70 ring task_structs = 0x1a00"],
        }

    def test_unwalkable_reason_lists_every_missing_fact(self) -> None:
        assert _unwalkable_reason(_oracle(_member("pid", 2464, 4))) == (
            "load-bearing layout not pinned: task_struct.comm, task_struct.tasks, "
            "sizeof(task_struct)"
        )

    def test_unwalkable_reason_lists_only_the_size_when_members_are_pinned(self) -> None:
        oracle = _oracle(
            _member("comm", 3000, 16), _member("pid", 2464, 4), _member("tasks", 2000, 16)
        )
        assert _unwalkable_reason(oracle) == "load-bearing layout not pinned: sizeof(task_struct)"

    def test_unwalkable_reason_names_why_tier_b_declined(self) -> None:
        oracle = _oracle(_member("pid", 2464, 4))
        declined = MagicMock(accepted=False, reason="no paging format (PAE, OD-2)")
        assert _unwalkable_reason(oracle, declined).endswith(
            "; Tier B declined: no paging format (PAE, OD-2)"
        )

    def test_unwalkable_reason_carries_the_named_root_self_test_failure(self) -> None:
        why = SELF_TEST_FAILED_REASON.format(levels=2, name="swapper_pg_dir")
        failed = WalkerReadsReport("swapper_pg_dir", 0x1000, 2, Check.FAILED, why, None)
        assert _unwalkable_reason(_oracle(_member("pid", 2464, 4)), failed).endswith(
            "; Tier B declined: the 2-level walk from swapper_pg_dir did not reproduce "
            "init_task's mapping"
        )

    def test_unwalkable_reason_is_unchanged_by_an_accepted_report(self) -> None:
        oracle = _oracle(_member("pid", 2464, 4))
        accepted = MagicMock(accepted=True, reason="ignored")
        assert _unwalkable_reason(oracle, accepted) == _unwalkable_reason(oracle)

    def test_is_allocation_stride_keys_on_the_evidence_prefix(self) -> None:
        stride = LayoutClaim(
            "task_struct",
            None,
            None,
            6656,
            LayoutTier.POPULATION,
            "population",
            evidence=("allocation stride of 70 ring task_structs = 0x1a00",),
        )
        other = replace(stride, evidence=("slab cache size",))
        assert is_allocation_stride(stride) and not is_allocation_stride(other)
        assert is_allocation_stride({"evidence": list(stride.evidence)})
        assert not is_allocation_stride({"evidence": []})

    def test_swapper_in_window_reads_the_window_cap(self) -> None:
        dump = MagicMock()
        dump.read.return_value = b"\x00" * 100 + b"swapper/0\x00"
        assert _swapper_in_window(dump, 0x2000) is True
        dump.read.assert_called_once_with(0x2000, 16 * 1024)

    def test_swapper_in_window_false_without_the_name(self) -> None:
        dump = MagicMock()
        dump.read.return_value = b"\x00" * 64
        assert _swapper_in_window(dump, 0x2000) is False

    def test_swapper_in_window_false_on_an_unreadable_base(self) -> None:
        dump = MagicMock()
        dump.read.side_effect = MemoryAccessError("past the end")
        assert _swapper_in_window(dump, 0x2000) is False


# ---------------------------------------------------------------------------
# Anchor precedence on the shared tail
# ---------------------------------------------------------------------------


class TestVerifiedAnchorPrecedence:
    """The tail tells the probe to trust a placed anchor over the banner delta.

    Only the layout leg supplies ``init_task_phys``, and it has self-tested
    that address (banner self-test plus ``swapper`` in-window), so the tail
    opts in to the probe's verified-anchor precedence exactly when an anchor
    is given. The vmcoreinfo leg supplies none and keeps the probe's own
    anchoring.
    """

    @staticmethod
    def _run_tail(dump: MemoryDump, **anchor: Any) -> MagicMock:
        store = MagicMock(spec=TypeStore)
        store.to_isf_dict.return_value = {}
        refused = ProbeVerdict(accepted=False, checks=(ProbeCheck("pid", CheckOutcome.FAILED),))
        with ExitStack() as stack:
            for helper in ("_seal_emitted_isf", "validate_isf", "_unready_plugins"):
                stack.enter_context(patch.object(emit_stage, helper, return_value=()))
            stack.enter_context(
                patch(
                    "pakunoda.pipeline_stages.emit.assess_vol3_loadability",
                    return_value=Vol3Loadability(True, (), ()),
                )
            )
            probe = stack.enter_context(
                patch(
                    "pakunoda.pipeline_stages.emit.probe_profile",
                    return_value=refused,
                )
            )
            emit_stage._accept_synthesized_profile(
                dump,
                _ARCH,
                _result(),
                dict(_KALLSYMS),
                0,
                store,
                probe_key="probe",
                provenance_key="prov",
                provenance={},
                **anchor,
            )
        probe.assert_called_once()
        return probe

    def test_a_placed_anchor_opts_in_to_the_verified_precedence(self, dump: MemoryDump) -> None:
        probe = self._run_tail(dump, init_task_phys=_INIT_TASK_PHYS)
        assert probe.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS
        assert probe.call_args.kwargs["prefer_supplied_anchor"] is True

    def test_no_anchor_leaves_the_delta_first(self, dump: MemoryDump) -> None:
        probe = self._run_tail(dump)
        assert probe.call_args.kwargs["init_task_phys"] is None
        assert probe.call_args.kwargs.get("prefer_supplied_anchor", False) is False

    def test_the_layout_leg_reaches_the_tail_with_the_opt_in(
        self, dump: MemoryDump, patched: Callable[..., _Patched]
    ) -> None:
        """End to end through `_try_layout_types`, not just the tail."""
        p = patched(run=_leg_run(_full_claims()))
        assert _try(dump, _result()) is True
        assert p.probe.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS
        assert p.probe.call_args.kwargs["prefer_supplied_anchor"] is True


class TestJudgeAndCommit:
    """The accept tail in its two halves: judging records nothing, committing records all."""

    @staticmethod
    def _judge(dump: MemoryDump, **anchor: Any) -> tuple[_JudgedProfile, MagicMock, PipelineResult]:
        store = MagicMock(spec=TypeStore)
        store.to_isf_dict.return_value = {"metadata": {}}
        verdict = ProbeVerdict(accepted=True, checks=())
        loadability = Vol3Loadability(True, (), ())
        result = _result()
        with ExitStack() as stack:
            for helper in ("_seal_emitted_isf", "validate_isf"):
                stack.enter_context(patch.object(emit_stage, helper, return_value="validation"))
            stack.enter_context(
                patch(
                    "pakunoda.pipeline_stages.emit.assess_vol3_loadability",
                    return_value=loadability,
                )
            )
            probe = stack.enter_context(
                patch(
                    "pakunoda.pipeline_stages.emit.probe_profile",
                    return_value=verdict,
                )
            )
            judged = emit_stage._judge_synthesized_profile(
                dump,
                _ARCH,
                result,
                dict(_KALLSYMS),
                0,
                store,
                **anchor,
            )
        return judged, probe, result

    def test_judging_bundles_the_verdicts_and_records_nothing(self, dump: MemoryDump) -> None:
        judged, _probe, result = self._judge(dump)
        assert judged.isf == {"metadata": {}}
        assert judged.validation == "validation"
        assert judged.loadability.loadable and judged.verdict.accepted
        assert result.metadata == {} and result.isf_json is None and not result.success

    def test_the_anchor_opt_in_passes_through_unchanged(self, dump: MemoryDump) -> None:
        _judged, probe, _result_ = self._judge(dump, init_task_phys=_INIT_TASK_PHYS)
        assert probe.call_args.kwargs["init_task_phys"] == _INIT_TASK_PHYS
        assert probe.call_args.kwargs["prefer_supplied_anchor"] is False

    def test_committing_makes_the_candidate_the_profile(self) -> None:
        store = MagicMock(spec=TypeStore)
        judged = _JudgedProfile(
            {"isf": 1},
            "validation",  # type: ignore[arg-type]
            Vol3Loadability(True, (), ()),
            ProbeVerdict(True, ()),
        )
        result = _result()
        with patch.object(emit_stage, "_record_validation") as record:
            emit_stage._commit_synthesized_profile(result, store, judged, "prov", {"k": "v"})
        assert result.type_store is store and result.isf_json == {"isf": 1}
        assert result.metadata["prov"] == {"k": "v"} and result.success is True
        record.assert_called_once_with(
            result, {"isf": 1}, validation="validation", loadability=judged.loadability
        )


class TestLogLayoutLegAccepted:
    def test_names_the_counts_by_tier(self, caplog: pytest.LogCaptureFixture) -> None:
        run = _leg_run(_full_claims(), refusals=("one",))
        with caplog.at_level(logging.INFO, logger="pakunoda.pipeline"):
            _log_layout_leg_accepted(run, {"claims_by_tier": _claims_by_tier(run.claims)})
        assert "Layout-recovery leg accepted" in caplog.text
        assert f"{len(run.claims)} claims" in caplog.text and "1 refusals" in caplog.text


class TestIdleCommInWindow:
    @pytest.mark.parametrize(
        ("at", "comm", "base", "needle"),
        [
            pytest.param(0x1000, b"swapper/0\x00", 0x0, RUNNING_IDLE_COMM, id="running"),
            pytest.param(0x1000, b"swapper\x00\x00", 0x0, b"swapper\x00", id="bare"),
            pytest.param(
                0x1000, b"swapper" + bytes(9), 0x0, b"swapper\x00", id="bare-2.6.26-zero-padded"
            ),
            pytest.param(0x1000, b"swapper/1\x00", 0x0, None, id="secondary-cpu-idle"),
            pytest.param(0x1000, b"swapper/12\x00", 0x0, None, id="two-digit-cpu-idle"),
            pytest.param(0x1000, b"swapper_pg_dir\x00", 0x0, None, id="page-table-symbol-name"),
            pytest.param(0x1000, b"", 0x0, None, id="nothing"),
            pytest.param(
                _DUMP_SIZE - 0x80, b"swapper", _DUMP_SIZE - 0x100, None, id="window-past-the-end"
            ),
            pytest.param(0x1000, b"swapper/0\x00", _DUMP_SIZE * 4, None, id="unreadable"),
        ],
    )
    def test_the_matched_needle(
        self, raw_dump: RawFactory, at: int, comm: bytes, base: int, needle: bytes | None
    ) -> None:
        dump = raw_dump(_DUMP_SIZE, {at: comm})
        assert _idle_comm_in_window(dump, base) == needle
        assert _swapper_in_window(dump, base) is (needle is not None)
