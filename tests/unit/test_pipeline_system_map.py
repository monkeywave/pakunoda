"""Pipeline wiring for the page-cache System.map recovery.

`recover_page_cache_system_map` was verified in isolation (see
`tests/unit/recovery/test_system_map.py`) but nothing in the pipeline called
it. These tests pin the three decisions the wiring makes: when the scan is
worth its cost, what it is allowed to overwrite, and what survives a scan
that refuses or raises -- the same three questions
`tests/unit/test_pipeline_vmcoreinfo.py` pins for the tier one above it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import MemoryAccessError
from pakunoda.pipeline import SYSTEM_MAP_ADOPTED_KEY, Pipeline, PipelineResult
from pakunoda.recovery.system_map import SystemMapFacts


@pytest.fixture
def dump(tmp_path: Path) -> Any:
    path = tmp_path / "tiny.raw"
    path.write_bytes(b"\x00" * 8192)
    with MemoryDump(path) as opened:
        yield opened


def _facts(**overrides: Any) -> SystemMapFacts:
    fields: dict[str, Any] = {
        "symbols": {"init_pid_ns": 0xFFFF800009830210, "log_buf": 0xFFFF800009838448},
        "region_start": 0x12C2CAA3E,
        "region_end": 0x12E2CAA3E,
        "line_count": 74188,
        "unique_names": 66002,
        "ambiguous_names": 1573,
        "shared_with_kallsyms": 28040,
        "agreement_rate": 0.9999,
    }
    fields.update(overrides)
    return SystemMapFacts(**fields)


def _patch_recover(
    monkeypatch: pytest.MonkeyPatch,
    result: tuple[SystemMapFacts | None, str | None] | Exception,
    calls: list[int],
) -> None:
    def fake_recover(*_args: Any, **_kwargs: Any) -> tuple[SystemMapFacts | None, str | None]:
        calls.append(1)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(
        "pakunoda.pipeline.recover_page_cache_system_map", fake_recover
    )


def _merge(dump: Any, symbols: dict[str, int], arch: Any = AARCH64) -> PipelineResult:
    result = PipelineResult()
    Pipeline._merge_page_cache_system_map(
        result, dump, arch, PakunodaConfig(), symbols
    )
    return result


class TestCostGate:
    def test_does_not_scan_when_nothing_is_unsatisfied(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The scan is an unbounded full-dump pass. A profile with nothing
        missing -- including what vmcoreinfo already filled -- has nothing
        to buy with it.

        Uses the x86_64 arch deliberately, not AARCH64: an ARM64 dump can
        never have every VOL3_REQUIRED_SYMBOLS name present, because
        idt_table/page_offset_base/vmalloc_base/vmemmap_base are x86_64-only
        and belong to no SYMBOL_ALTERNATIVE_GROUPS entry, and
        init_level4_pgt/init_top_pgt are the x86 spelling of a question
        ARM64 answers with swapper_pg_dir instead. Writing this test against
        AARCH64 with dict.fromkeys(VOL3_REQUIRED_SYMBOLS, ...) would fabricate
        a symbol table no real ARM64 dump could have, and would never really
        exercise the cost gate for the architecture it names. The ARM64
        equivalent of this test is currently impossible to write because the
        cost-gate predicate (unsatisfied_required_symbols) is
        architecture-blind -- tracked as roadmap R34. Do not "fix" this test
        back to AARCH64.
        """
        calls: list[int] = []
        _patch_recover(monkeypatch, (_facts(), None), calls)

        # Every VOL3_REQUIRED_SYMBOLS name except the four no modern kernel
        # has all at once (init_level4_pgt, log_first_idx, log_next_idx,
        # clear_idx) -- those are excused by SYMBOL_ALTERNATIVE_GROUPS
        # because init_top_pgt and prb are present.
        excused = {"init_level4_pgt", "log_first_idx", "log_next_idx", "clear_idx"}
        present = dict.fromkeys(
            (name for name in VOL3_REQUIRED_SYMBOLS if name not in excused),
            0xFFFF800008000000,
        )
        result = _merge(dump, present, arch=X86_64)

        assert calls == []
        assert result.system_map is None
        assert "system_map" not in result.timings

    def test_scans_when_a_required_symbol_is_still_missing(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []
        _patch_recover(monkeypatch, (_facts(), None), calls)

        result = _merge(dump, {})

        assert calls == [1]
        assert "system_map" in result.timings


class TestMerge:
    def test_fills_gaps_without_overriding_existing_entries(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Kallsyms and vmcoreinfo both outrank this tier: it runs last and
        only ever sees what they left unsatisfied, so overriding either is
        not something a special case has to prevent."""
        _patch_recover(
            monkeypatch,
            (_facts(symbols={"init_pid_ns": 0xFFFF800009830210, "log_buf": 0xAAAA}), None),
            [],
        )
        symbols = {"log_buf": 0xFFFF800008010000}

        _merge(dump, symbols)

        assert symbols["log_buf"] == 0xFFFF800008010000
        assert symbols["init_pid_ns"] == 0xFFFF800009830210

    def test_records_the_facts_on_success(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts()
        _patch_recover(monkeypatch, (facts, None), [])

        result = _merge(dump, {})

        assert result.system_map is facts

    def test_records_provenance_and_adopted_symbols_in_metadata(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Closes plan requirement 4: Phase 2's mechanism column needs a way
        to attribute a symbol to the System.map tier rather than to kallsyms.
        `PipelineResult.metadata[SYSTEM_MAP_ADOPTED_KEY]` is what carries
        that -- the provenance tag from `recovery.system_map.PROVENANCE`, and
        the sorted names actually adopted (a subset of `facts.symbols`, since
        anything kallsyms already answered is left untouched by the merge).
        """
        facts = _facts(
            symbols={"init_pid_ns": 0xFFFF800009830210, "log_buf": 0xFFFF800009838448}
        )
        _patch_recover(monkeypatch, (facts, None), [])

        result = _merge(dump, {"init_pid_ns": 0xFFFF800009830210})

        recorded = result.metadata[SYSTEM_MAP_ADOPTED_KEY]
        assert recorded["provenance"] == "page-cache System.map"
        assert recorded["symbols"] == ["log_buf"]

    def test_records_provenance_even_when_nothing_new_was_adopted(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An accepted map that contributed nothing is still a distinct state
        from a refused one, so the key is present with an empty symbol list
        rather than absent."""
        facts = _facts(symbols={"init_pid_ns": 0xFFFF800009830210})
        _patch_recover(monkeypatch, (facts, None), [])

        result = _merge(dump, {"init_pid_ns": 0xFFFF800009830210})

        recorded = result.metadata[SYSTEM_MAP_ADOPTED_KEY]
        assert recorded["provenance"] == "page-cache System.map"
        assert recorded["symbols"] == []


class TestRefusal:
    def test_a_rejection_is_explained_and_leaves_symbols_untouched(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_recover(
            monkeypatch, (None, "no System.map grammar region found in page cache"), []
        )
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        assert result.system_map is None
        assert set(symbols) == {"_stext"}
        assert any("System.map rejected" in w for w in result.warnings)
        assert any("grammar region" in w for w in result.warnings)
        assert "system_map" in result.timings

    def test_a_raised_pakunoda_error_is_caught_and_still_timed(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_recover(monkeypatch, MemoryAccessError("gone"), [])
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        assert result.system_map is None
        assert set(symbols) == {"_stext"}
        assert any("System.map recovery failed" in w for w in result.warnings)
        assert "system_map" in result.timings
