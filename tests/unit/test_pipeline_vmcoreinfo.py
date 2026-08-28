"""Pipeline wiring for the vmcoreinfo note.

`VMCoreinfoScanner` and its parser were in the tree since A8 but nothing ever
instantiated them, so none of the behaviour below had a caller. These tests pin
the three decisions the wiring makes: when the scan is worth its cost, what the
note is allowed to overwrite, and what survives a scan that finds nothing
usable.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from pakunoda.arch.registry import AARCH64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCOREINFO_ARTIFACT
from pakunoda.pipeline import (
    VMCOREINFO_ADOPTED_KEY,
    VMCOREINFO_PROVENANCE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
    Pipeline,
    PipelineResult,
)

RELEASE = "6.1.0-44-cloud-arm64"
SHIFT = 0x40000


@pytest.fixture
def dump(tmp_path: Path) -> Any:
    path = tmp_path / "tiny.raw"
    path.write_bytes(b"\x00" * 8192)
    with MemoryDump(path) as opened:
        yield opened


def _note(**overrides: Any) -> ScanResult:
    metadata: dict[str, Any] = {
        "osrelease": RELEASE,
        "kernel_offset": SHIFT,
        "symbols": {
            "_stext": 0xFFFF800008050000,
            "swapper_pg_dir": 0xFFFF8000093BA000,
            "init_uts_ns": 0xFFFF8000099F0180,
        },
        "numbers": {"VA_BITS": 48, "PHYS_OFFSET": 0x40000000},
        "pagesize": 4096,
    }
    metadata.update(overrides)
    return ScanResult(
        offset=0x1002FE018,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type=VMCOREINFO_ARTIFACT,
        metadata=metadata,
    )


def _patch_scan(
    monkeypatch: pytest.MonkeyPatch, results: list[ScanResult], calls: list[int]
) -> None:
    def fake_scan(self: Any, *_args: Any, **_kwargs: Any) -> list[ScanResult]:
        calls.append(1)
        return results

    monkeypatch.setattr(
        "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan", fake_scan
    )


def _merge(dump: Any, symbols: dict[str, int]) -> PipelineResult:
    result = PipelineResult()
    result.kernel_version = RELEASE
    Pipeline._merge_vmcoreinfo(result, dump, AARCH64, PakunodaConfig(), symbols)
    return result


class TestUnconditionalScan:
    """R34: there is no cost gate here, on purpose.

    A prior version of this suite had a `TestCostGate` asserting the scan was
    skipped once `unsatisfied_required_symbols` reported nothing missing. That
    test passed on a premise that cannot occur: it built its "complete" table
    with `dict.fromkeys(VOL3_REQUIRED_SYMBOLS, ...)` under `AARCH64`, which
    fabricates values for `idt_table` and `page_offset_base` -- x86-only names
    no real ARM64 kernel carries. The gate it was pinning was also a category
    error independent of that: `_merge_vmcoreinfo` does not only fill symbol
    gaps, it assigns `result.vmcoreinfo` with layout facts (`kimage_voffset`,
    `PHYS_OFFSET`, `VA_BITS`, ...) that `synthesize_data_symbols` depends on
    and that no symbol-completeness predicate can see, because they are not
    symbols. Measured on `fedora-40-aarch64`: closing this gate lost
    `module_kset`, `modules` and `net_namespace_list` recovery outright and
    made `swapper_pg_dir` recover to a wrong address. So the scan now always
    runs, and this test pins *that*.
    """

    def test_scans_even_when_every_required_symbol_is_already_present(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A "complete" symbol table buys nothing: the note's layout facts
        are not symbols, so there is nothing for symbol-completeness to gate."""
        calls: list[int] = []
        _patch_scan(monkeypatch, [_note()], calls)

        complete = dict.fromkeys(VOL3_REQUIRED_SYMBOLS, 0xFFFF800008000000)
        result = _merge(dump, complete)

        assert calls == [1]
        assert "vmcoreinfo" in result.timings

    def test_scans_when_a_required_symbol_is_missing(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []
        _patch_scan(monkeypatch, [_note()], calls)

        result = _merge(dump, {"_stext": 0xFFFF800008010000})

        assert calls == [1]
        assert "vmcoreinfo" in result.timings


class TestMerge:
    def test_fills_gaps_without_overriding_kallsyms(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """kallsyms outranks the note wherever both speak.

        Not a preference: a silent override would leave the two halves of the
        profile based differently, which is the failure `find_base_disagreements`
        exists to catch and which Volatility cannot see at all.
        """
        _patch_scan(monkeypatch, [_note()], [])
        symbols = {"_stext": 0xFFFF800008010000}

        _merge(dump, symbols)

        assert symbols["_stext"] == 0xFFFF800008010000
        assert symbols["swapper_pg_dir"] == 0xFFFF8000093BA000 - SHIFT
        assert symbols["init_uts_ns"] == 0xFFFF8000099F0180 - SHIFT

    def test_records_the_note_even_when_it_adds_no_symbol(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The NUMBER() constants are the point, not the symbol count."""
        _patch_scan(monkeypatch, [_note(symbols={"_stext": 0xFFFF800008050000})], [])
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        assert result.vmcoreinfo is not None
        assert result.vmcoreinfo.va_bits == 48
        assert result.vmcoreinfo.phys_offset == 0x40000000
        assert set(symbols) == {"_stext"}

    def test_candidates_reach_the_scan_results(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        note = _note()
        _patch_scan(monkeypatch, [note], [])

        result = _merge(dump, {"_stext": 0xFFFF800008010000})

        assert note in result.scan_results

    def test_records_provenance_and_adopted_symbols_in_metadata(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Mirrors `SYSTEM_MAP_ADOPTED_KEY` for the tier above it: without this,
        Phase 2's mechanism column cannot attribute `swapper_pg_dir` or
        `init_uts_ns` to vmcoreinfo rather than to kallsyms, since both tiers
        land at the same (de-shifted) address in the emitted profile."""
        _patch_scan(monkeypatch, [_note()], [])
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        recorded = result.metadata[VMCOREINFO_ADOPTED_KEY]
        assert recorded["provenance"] == VMCOREINFO_PROVENANCE
        assert recorded["symbols"] == ["init_uts_ns", "swapper_pg_dir"]

    def test_records_provenance_even_when_nothing_new_was_adopted(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An accepted note that contributed no symbol gaps is still a
        distinct state from a rejected one, so the key is present with an
        empty symbol list rather than omitted."""
        _patch_scan(
            monkeypatch, [_note(symbols={"_stext": 0xFFFF800008050000})], []
        )
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        recorded = result.metadata[VMCOREINFO_ADOPTED_KEY]
        assert recorded["provenance"] == VMCOREINFO_PROVENANCE
        assert recorded["symbols"] == []


class TestRefusal:
    def test_a_note_from_another_kernel_is_refused_and_explained(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A note is plainly in the dump and plainly unused; say why."""
        _patch_scan(monkeypatch, [_note(osrelease="5.15.0-173-generic")], [])
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        assert result.vmcoreinfo is None
        assert set(symbols) == {"_stext"}
        assert any("Vmcoreinfo rejected" in w for w in result.warnings)
        assert any("5.15.0-173-generic" in w for w in result.warnings)

    def test_an_unconfirmed_kaslr_frame_is_flagged(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Accepted on OSRELEASE alone: usable, but the reader must know."""
        _patch_scan(monkeypatch, [_note()], [])

        result = _merge(dump, {})

        assert result.vmcoreinfo is not None
        assert not result.vmcoreinfo.cross_validated
        assert any("unconfirmed" in w for w in result.warnings)

    def test_a_confirmed_frame_is_not_flagged(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_scan(monkeypatch, [_note()], [])

        result = _merge(dump, {"_stext": 0xFFFF800008010000})

        assert result.vmcoreinfo is not None
        assert result.vmcoreinfo.cross_validated
        assert not any("unconfirmed" in w for w in result.warnings)

    def test_no_candidates_leaves_the_symbol_table_untouched(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_scan(monkeypatch, [], [])
        symbols = {"_stext": 0xFFFF800008010000}

        result = _merge(dump, symbols)

        assert result.vmcoreinfo is None
        assert set(symbols) == {"_stext"}
        assert "vmcoreinfo" in result.timings


class TestVmcoreinfoTypesLeg:
    """Tier 1 wiring: the no-BTF branch synthesizes types from the note itself.

    Ordered above the donor `no_btf_fallback`, gated on a cross-validated note
    that actually publishes ``task_struct`` offsets, and it emits a loadable
    profile stamped as reconstructed. `_scan_live_kallsyms` is patched because
    the leg needs a symbol table to cross-validate against and to address
    ``init_task``; the synthetic dump carries none.
    """

    #: task_struct + cred layout, the full set the two load gates read.
    _LAYOUT = {
        "task_struct": {
            "comm": 3000, "pid": 2464, "tgid": 2468, "tasks": 2000,
            "mm": 2200, "active_mm": 2208, "real_parent": 2300,
            "parent": 2308, "cred": 2600, "files": 2700,
        },
        "cred": {"uid": 4},
    }
    _SIZES = {"task_struct": 9088, "cred": 176}

    #: A de-shifted table sharing `_stext` with the note (so the +0x40000 frame
    #: confirms) and carrying the globals the automagic stacker dereferences.
    _KALLSYMS = {
        "_stext": 0xFFFF800008050000 - SHIFT,
        "init_task": 0xFFFF800008400000,
        "init_mm": 0xFFFF800008401000,
        "init_files": 0xFFFF800008402000,
        "linux_banner": 0xFFFF800008403000,
    }

    def _layout_note(self, **overrides: Any) -> ScanResult:
        metadata: dict[str, Any] = {
            "osrelease": RELEASE,
            "kernel_offset": SHIFT,
            "symbols": {
                "_stext": 0xFFFF800008050000,
                "swapper_pg_dir": 0xFFFF8000093BA000,
            },
            "offsets": {k: dict(v) for k, v in self._LAYOUT.items()},
            "sizes": dict(self._SIZES),
        }
        metadata.update(overrides)
        return ScanResult(
            offset=0x1002FE018,
            scanner_name="vmcoreinfo",
            confidence=0.95,
            evidence=("osrelease_found",),
            artifact_type=VMCOREINFO_ARTIFACT,
            metadata=metadata,
        )

    def _run(
        self, dump: Any, result: PipelineResult, syms: dict[str, int]
    ) -> bool:
        # The caller (the no-BTF branch) scans kallsyms once and hands the leg
        # the table, so the leg takes it as a parameter rather than scanning.
        return Pipeline()._try_vmcoreinfo_types(
            dump, AARCH64, PakunodaConfig(), result, dict(syms), 0
        )

    def test_accepts_a_cross_validated_note_and_emits_a_loadable_profile(
        self, dump: Any
    ) -> None:
        result = PipelineResult()
        result.kernel_version = RELEASE
        result.scan_results = [self._layout_note()]

        assert self._run(dump, result, self._KALLSYMS) is True
        assert result.success
        assert result.isf_json is not None
        assert result.loadability is not None and result.loadability.loadable
        # The populated TypeStore is recorded, so --json reports real counts.
        assert result.type_store is not None
        assert result.type_store.type_count > 0
        # DTB de-shifted out of the note's runtime frame.
        assert result.isf_json["symbols"]["swapper_pg_dir"]["address"] == (
            0xFFFF8000093BA000 - SHIFT
        )
        assert result.metadata[VMCOREINFO_TYPES_PROVENANCE_KEY]["provenance"] == (
            VMCOREINFO_PROVENANCE
        )

    def test_pre_check_declines_a_note_without_task_layout(
        self, dump: Any
    ) -> None:
        """A note with no task_struct offsets declines before synthesis."""
        result = PipelineResult()
        result.kernel_version = RELEASE
        # A note with symbols but no offsets/sizes.
        result.scan_results = [
            self._layout_note(offsets={}, sizes={})
        ]

        assert self._run(dump, result, self._KALLSYMS) is False
        assert not result.success

    def test_declines_when_the_note_does_not_cross_validate(
        self, dump: Any
    ) -> None:
        """No kallsyms overlap -> the KASLR frame is unconfirmed -> fall through."""
        result = PipelineResult()
        result.kernel_version = RELEASE
        result.scan_results = [self._layout_note()]

        # kallsyms that shares no symbol with the note.
        assert self._run(dump, result, {"unrelated": 0xFFFF800008999000}) is False
        assert not result.success
        assert result.isf_json is None
