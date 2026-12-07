"""Pipeline wiring for the vmcoreinfo note.

`VMCoreinfoScanner` and its parser were in the tree since A8 but nothing ever
instantiated them, so none of the behaviour below had a caller. These tests pin
the three decisions the wiring makes: when the scan is worth its cost, what the
note is allowed to overwrite, and what survives a scan that finds nothing
usable.
"""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.registry import AARCH64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCOREINFO_ARTIFACT, VMCoreinfoFacts
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import emit as emit_stage
from pakunoda.pipeline_stages import table_carves, vmcoreinfo_leg
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.keys import (
    VMCOREINFO_ADOPTED_KEY,
    VMCOREINFO_LAYOUT_KEY,
    VMCOREINFO_PROVENANCE,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
)
from tests.conftest import banner_result, mock_dump_context

RELEASE = "6.1.0-44-cloud-arm64"
SHIFT = 0x40000
BANNER = b"Linux version 6.1.0-44-cloud-arm64 (gcc)"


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

    monkeypatch.setattr("pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan", fake_scan)


def _merge(dump: Any, symbols: dict[str, int]) -> PipelineResult:
    result = PipelineResult()
    result.kernel_version = RELEASE
    vmcoreinfo_stage._merge_vmcoreinfo(result, dump, AARCH64, PakunodaConfig(), symbols)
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
        _patch_scan(monkeypatch, [_note(symbols={"_stext": 0xFFFF800008050000})], [])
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
            "comm": 3000,
            "pid": 2464,
            "tgid": 2468,
            "tasks": 2000,
            "mm": 2200,
            "active_mm": 2208,
            "real_parent": 2300,
            "parent": 2308,
            "cred": 2600,
            "files": 2700,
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

    def _run(self, dump: Any, result: PipelineResult, syms: dict[str, int]) -> bool:
        # The caller (the no-BTF branch) scans kallsyms once and hands the leg
        # the table, so the leg takes it as a parameter rather than scanning.
        return vmcoreinfo_leg._try_vmcoreinfo_types(
            dump, AARCH64, PakunodaConfig(), result, dict(syms), 0
        )

    def test_accepts_a_cross_validated_note_and_emits_a_loadable_profile(self, dump: Any) -> None:
        result = PipelineResult()
        result.kernel_version = RELEASE
        # T4: the emitted `linux_banner` needs `constant_data`, which comes
        # from `banner_bytes` and nowhere else -- `pipeline.py:1777` and the A10
        # banner-proximity re-selection at `pipeline.py:2410` are the only
        # assignments, and both fire only when the banner scan produced
        # results. This leg runs at `pipeline.py:1045`, downstream of those
        # branches but not gated on them, so a dump whose banner scan misses
        # reaches here bannerless exactly as this fixture used to. In that state
        # emitter 2 (`generators/vmcoreinfo_types.py:215-222`) still emits
        # `linux_banner` with an address but no `constant_data`, which pre-T4
        # was reported loadable and now breaks the stacker contract and declines
        # at `pipeline.py:2538`. The decline is the correct outcome, not a test
        # artefact: Volatility's `LinuxIdentifier.get_identifier`
        # (`automagic/symbol_cache.py:87-93`) returns `None` for falsy
        # `constant_data`, so such a profile never enters the banner dictionary
        # and could never have been selected for any image. All 24 ISFs in
        # `experiments/ground_truth/isf_cache/` carry usable `constant_data`, so
        # the bannerless state is reachable in principle but exhibited by no
        # dump in the ground-truth set. This test covers the banner-in-hand
        # state; the fixture supplies it explicitly.
        result.banner_bytes = BANNER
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

    def test_declines_when_the_banner_bytes_are_absent(self, dump: Any) -> None:
        """T4: the same layout note, bannerless, must now decline.

        This is the state the sibling test above used to exercise before T4
        gave it an explicit `banner_bytes`, and it is reachable in production:
        the leg is downstream of the banner-scan branch but not gated on it, so
        a dump whose banner scan finds nothing arrives here with
        ``banner_bytes`` unset. Emitter 2 then writes ``linux_banner`` with an
        address and no ``constant_data``
        (`generators/vmcoreinfo_types.py:215-222` -- the field is conditional
        on the bytes being in hand), and Volatility's
        `LinuxIdentifier.get_identifier` (`automagic/symbol_cache.py:87-93`)
        returns ``None`` for a falsy ``constant_data``, so such a profile never
        enters the banner dictionary and could never be selected for any image.
        Declining and falling through to the donor path is therefore the
        correct outcome rather than a regression: a profile that cannot be
        matched is worth less than the donor candidate the leg would otherwise
        pre-empt. `TestVmcoreinfoTypesBlindLeg::test_declines_without_a_banner`
        does not cover this -- that is the kallsyms-free leg and it declines
        earlier, for want of an OSRELEASE anchor.
        """
        result = PipelineResult()
        result.kernel_version = RELEASE
        assert result.banner_bytes is None
        result.scan_results = [self._layout_note()]

        assert self._run(dump, result, self._KALLSYMS) is False
        # Not a vacuous decline: the memory-content probe accepted this
        # candidate, so the stacker's `constant_data` gate is the only thing
        # that failed. Without this the test would still pass if the leg later
        # started declining for some unrelated reason.
        assert result.metadata["vmcoreinfo_types_probe"]["accepted"] is True
        # The rejected candidate leaves no state behind for the donor path.
        assert not result.success
        assert result.isf_json is None
        assert result.type_store is None

    def test_pre_check_declines_a_note_without_task_layout(self, dump: Any) -> None:
        """A note with no task_struct offsets declines before synthesis."""
        result = PipelineResult()
        result.kernel_version = RELEASE
        # A note with symbols but no offsets/sizes.
        result.scan_results = [self._layout_note(offsets={}, sizes={})]

        assert self._run(dump, result, self._KALLSYMS) is False
        assert not result.success

    def test_declines_when_the_note_does_not_cross_validate(self, dump: Any) -> None:
        """No kallsyms overlap -> the KASLR frame is unconfirmed -> fall through."""
        result = PipelineResult()
        result.kernel_version = RELEASE
        result.scan_results = [self._layout_note()]

        # kallsyms that shares no symbol with the note.
        assert self._run(dump, result, {"unrelated": 0xFFFF800008999000}) is False
        assert not result.success
        assert result.isf_json is None


class TestVmcoreinfoTypesBlindLeg:
    """Tier 1b: no BTF, no kallsyms, only a banner and a note.

    The kallsyms-free regime cannot cross-validate the note's KASLR frame, so
    acceptance rests on a conclusive memory-content check: locate init_task by a
    symbol-free ``swapper/0`` scan (`find_init_task_blind`, monkeypatched here to
    the known base), then read ``comm`` and ``pid`` at the note's own offsets and
    require the kernel's idle-task values. `find_init_task_blind` is patched
    because scanning a synthetic dump for the string is impractical, but step 3's
    reads still run against the real dump bytes.
    """

    _LAYOUT = {
        "task_struct": {
            "comm": 3000,
            "pid": 2464,
            "tgid": 2468,
            "tasks": 2000,
            "mm": 2200,
            "active_mm": 2208,
            "real_parent": 2300,
            "parent": 2308,
            "cred": 2600,
            "files": 2700,
        },
        "cred": {"uid": 4},
    }
    _SIZES = {"task_struct": 9088, "cred": 176}

    #: The note carries the automagic-stacker globals so the emitted profile is
    #: loadable, but shares NO symbol with kallsyms (empty here), so it does not
    #: cross-validate and reaches the blind path.
    _NOTE_SYMBOLS = {
        "_stext": 0xFFFF800008050000,
        "swapper_pg_dir": 0xFFFF8000093BA000,
        "init_task": 0xFFFF800008400000,
        "init_mm": 0xFFFF800008401000,
        "init_files": 0xFFFF800008402000,
        "linux_banner": 0xFFFF800008403000,
    }

    #: Physical base of init_task in the synthetic dump.
    _BASE = 0x2000
    _BANNER = BANNER

    def _blind_note(self, **overrides: Any) -> ScanResult:
        metadata: dict[str, Any] = {
            "osrelease": RELEASE,
            "kernel_offset": SHIFT,
            "symbols": dict(self._NOTE_SYMBOLS),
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

    def _make_dump(self, tmp_path: Path, *, comm: bytes = b"swapper/0\x00") -> Any:
        """A dump carrying *comm* at ``base + comm_offset`` and 0 at ``pid``."""
        comm_off = self._LAYOUT["task_struct"]["comm"]
        buf = bytearray(0x4000)
        buf[self._BASE + comm_off : self._BASE + comm_off + len(comm)] = comm
        path = tmp_path / "blind.raw"
        path.write_bytes(bytes(buf))
        return MemoryDump(path)

    def _result(
        self, *, banner: bytes | None = None, kernel_version: str = RELEASE
    ) -> PipelineResult:
        result = PipelineResult()
        result.kernel_version = kernel_version
        result.banner_bytes = banner if banner is not None else self._BANNER
        results: list[ScanResult] = [self._blind_note()]
        if banner is not None or kernel_version:
            results.append(
                ScanResult(
                    offset=0x100,
                    scanner_name="linux_banner",
                    confidence=0.9,
                    evidence=("clean_termination",),
                    artifact_type="banner",
                    data=result.banner_bytes,
                )
            )
        result.scan_results = results
        return result

    def _patch_finder(self, monkeypatch: pytest.MonkeyPatch, base: int | None) -> None:
        monkeypatch.setattr(
            "pakunoda.pipeline_stages.vmcoreinfo_leg.find_init_task_blind",
            lambda *_a, **_k: base,
        )

    def _run(self, dump: Any, result: PipelineResult) -> bool:
        # syms empty: no kallsyms in this regime, so the note cannot
        # cross-validate and the leg takes the blind path.
        return vmcoreinfo_leg._try_vmcoreinfo_types(dump, AARCH64, PakunodaConfig(), result, {}, 0)

    def test_accepts_when_memory_matches_the_notes_offsets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._patch_finder(monkeypatch, self._BASE)
        result = self._result()
        with self._make_dump(tmp_path) as dump:
            assert self._run(dump, result) is True

        assert result.success
        assert result.isf_json is not None
        assert result.loadability is not None and result.loadability.loadable
        assert result.type_store is not None and result.type_store.type_count > 0
        marker = result.metadata[VMCOREINFO_TYPES_PROVENANCE_KEY]
        assert marker["provenance"] == VMCOREINFO_PROVENANCE
        assert marker["validation"] == "blind_probe"
        # The probe is anchored on step 3's own `base`. A vmcoreinfo note
        # carries no linux_banner VA, so without that argument the probe
        # abstains and records an accept backed by nothing -- which is still
        # `accepted is True`, so only the anchor and the checks can catch it.
        probe = result.metadata["vmcoreinfo_types_probe"]
        assert probe["anchor"] == "init_task_scan"
        assert probe["init_task_phys"] == self._BASE
        ran = {c["name"] for c in probe["checks"] if c["outcome"] == "passed"}
        assert {"comm", "pid", "tgid", "mm"} <= ran
        # init_task VA is the note's de-shifted link VA, which Vol3 re-shifts.
        assert result.isf_json["symbols"]["init_task"]["address"] == (0xFFFF800008400000 - SHIFT)

    def test_declines_when_memory_does_not_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Wrong comm at the claimed offset -> the safety gate refuses."""
        self._patch_finder(monkeypatch, self._BASE)
        result = self._result()
        with self._make_dump(tmp_path, comm=b"otherproc\x00") as dump:
            assert self._run(dump, result) is False

        assert not result.success
        assert result.isf_json is None

    def test_declines_when_the_anchor_scan_finds_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No init_task base -> nothing to read the offsets against -> decline."""
        self._patch_finder(monkeypatch, None)
        result = self._result()
        with self._make_dump(tmp_path) as dump:
            assert self._run(dump, result) is False

        assert not result.success

    def test_declines_without_a_banner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No banner -> no OSRELEASE anchor -> decline before reading memory."""
        self._patch_finder(monkeypatch, self._BASE)
        result = self._result(kernel_version="")
        result.banner_bytes = None
        result.scan_results = [self._blind_note()]
        with self._make_dump(tmp_path) as dump:
            assert self._run(dump, result) is False

        assert not result.success

    def test_declines_when_the_note_lacks_symbol_init_task(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """v1 keeps the init_task VA honest: no SYMBOL(init_task) -> decline."""
        self._patch_finder(monkeypatch, self._BASE)
        symbols = {k: v for k, v in self._NOTE_SYMBOLS.items() if k != "init_task"}
        result = self._result()
        result.scan_results[0] = self._blind_note(symbols=symbols)
        with self._make_dump(tmp_path) as dump:
            assert self._run(dump, result) is False

        assert not result.success


class TestBlindInitTaskMatches:
    """`_blind_init_task_matches` reads the running idle comm whole, terminator included."""

    @pytest.mark.parametrize(
        ("comm", "matches"),
        [
            pytest.param(b"swapper/0\x00", True, id="running-idle-comm"),
            pytest.param(b"swapper/1\x00", False, id="secondary-cpu-idle"),
            pytest.param(b"swapper/01\x00", False, id="no-terminator-after-swapper-0"),
            pytest.param(b"swapper\x00\x00", False, id="bare-swapper"),
        ],
    )
    def test_comm_must_read_the_running_idle_comm(
        self, tmp_path: Path, comm: bytes, matches: bool
    ) -> None:
        blind = TestVmcoreinfoTypesBlindLeg
        facts = TestLayoutCrossCheck._facts(blind._LAYOUT, blind._SIZES)
        with blind()._make_dump(tmp_path, comm=comm) as dump:
            found = vmcoreinfo_leg._blind_init_task_matches(dump, AARCH64, facts, blind._BASE)
        assert found is matches


class TestLayoutCrossCheck:
    """The note's `OFFSET()`/`SIZE()` lines, checked against the emitted types.

    Reported and never raised. `ValidationResult.is_valid` feeds
    `Vol3Loadability.document_valid`, which the vmcoreinfo-types and donor legs
    gate acceptance on, so an error here would cost an image its whole profile
    rather than costing it a warning -- on a check whose true-positive rate has
    never been observed. `test_a_contradiction_does_not_withdraw_the_profile`
    is what pins that.
    """

    @staticmethod
    def _facts(offsets: dict[str, dict[str, int]], sizes: dict[str, int]) -> Any:
        return VMCoreinfoFacts(
            osrelease=RELEASE,
            kernel_offset=0,
            symbols=MappingProxyType({}),
            numbers=MappingProxyType({}),
            page_size=4096,
            cross_validated=True,
            compared_symbols=(),
            struct_offsets=MappingProxyType({k: MappingProxyType(v) for k, v in offsets.items()}),
            struct_sizes=MappingProxyType(sizes),
        )

    @staticmethod
    def _isf(prev_offset: int) -> dict[str, Any]:
        return {
            "user_types": {
                "list_head": {
                    "kind": "struct",
                    "size": 16,
                    "fields": {
                        "next": {"offset": 0, "type": {"kind": "base"}},
                        "prev": {"offset": prev_offset, "type": {"kind": "base"}},
                    },
                }
            }
        }

    def _run(self, prev_offset: int, *, metadata: dict[str, Any] | None = None) -> PipelineResult:
        result = PipelineResult(kernel_version=RELEASE)
        result.vmcoreinfo = self._facts({"list_head": {"next": 0, "prev": 8}}, {"list_head": 16})
        result.metadata.update(metadata or {})
        emit_stage._record_validation(result, self._isf(prev_offset), check_schema=False)
        return result

    def test_an_agreeing_profile_records_satisfaction_and_no_warning(self) -> None:
        result = self._run(8)

        block = result.metadata[VMCOREINFO_LAYOUT_KEY]
        assert block["status"] == "satisfied"
        assert block["checked"] == 3
        assert not [w for w in result.warnings if "Vmcoreinfo layout" in w]

    def test_a_contradiction_is_recorded_and_warned(self) -> None:
        result = self._run(16)

        block = result.metadata[VMCOREINFO_LAYOUT_KEY]
        assert block["status"] == "violated"
        assert block["contradicted"] == 1
        warnings = [w for w in result.warnings if "Vmcoreinfo layout" in w]
        assert len(warnings) == 1
        assert "list_head.prev" in warnings[0]

    def test_a_contradiction_does_not_withdraw_the_profile(self) -> None:
        """The whole policy, stated as a difference rather than an absolute.

        The stub ISF here is not a loadable profile and never was, so
        asserting `document_valid` outright would pass or fail for reasons
        that have nothing to do with this check. What must hold is that the
        contradicting run and the agreeing run reach *identical* verdicts: the
        check lowers confidence in a profile and contributes nothing to
        whether one is emitted.
        """
        agreeing = self._run(8)
        contradicting = self._run(16)

        assert contradicting.metadata[VMCOREINFO_LAYOUT_KEY]["contradicted"] == 1
        assert agreeing.loadability is not None
        assert contradicting.loadability is not None
        assert contradicting.loadability.document_valid == agreeing.loadability.document_valid
        assert contradicting.loadability.loadable == agreeing.loadability.loadable
        assert contradicting.errors == agreeing.errors

    def test_no_note_means_no_record(self) -> None:
        result = PipelineResult(kernel_version=RELEASE)
        emit_stage._record_validation(result, self._isf(8), check_schema=False)

        assert VMCOREINFO_LAYOUT_KEY not in result.metadata

    def test_a_note_built_profile_is_not_compared_with_its_own_source(self) -> None:
        """The circularity guard.

        A profile whose types came *from* the note agrees with the note by
        construction, and a metric that reported that as agreement would be
        measuring a document against itself. Inert today because that leg
        never assigns `result.vmcoreinfo`, which is precisely why it is pinned
        before someone makes it reachable.
        """
        result = self._run(8, metadata={VMCOREINFO_TYPES_PROVENANCE_KEY: {}})

        assert VMCOREINFO_LAYOUT_KEY not in result.metadata


class TestDonorBranchWiring:
    """The no-BTF branch consults the note too, not only the BTF branch.

    `_merge_vmcoreinfo` was called from the BTF branch and from WS8 only, and
    `VMCoreinfoScanner` is instantiated nowhere else, so a donor run finished
    with `result.vmcoreinfo` at None. Two things followed. The layout
    cross-check above had nothing to compare, and `_try_vmcoreinfo_types`' first
    gate -- `note_declares_task_layout(result.scan_results)` -- was
    unconditionally False, because no vmcoreinfo candidate had ever been put
    into `scan_results` on this branch. That leg was dead for a structural
    reason rather than an evidential one.

    All four donor/no-BTF corpus images do carry a real, acceptable note
    (13 ``SYMBOL()``, 24-27 ``OFFSET()``, 8 ``SIZE()``, 11-12 ``NUMBER()``
    each, zero rejections). Those keys were counted rather than inspected,
    though, and inspecting them changes the conclusion: they describe `page`,
    `zone`, `pglist_data`, `list_head`, `vmap_area` and the printk ring, and
    none of them is a ``task_struct`` key. So the harness's ``fired: false``
    was evidential as well as structural -- the plumbing fix this commit made
    was necessary but not sufficient, and no measured note can open the types
    leg's second gate. See `TestRealNoteShapes` in
    ``tests/unit/generators/test_vmcoreinfo_types.py``.
    """

    @patch("pakunoda.pipeline_stages.no_btf.no_btf_fallback")
    @patch("pakunoda.pipeline_stages.btf.BTFScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner")
    @patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner")
    @patch("pakunoda.pipeline.MemoryDump")
    def test_it_runs_before_the_carves_and_before_the_types_leg(
        self,
        mock_dump: MagicMock,
        mock_banner_scanner: MagicMock,
        mock_dtb_scanner: MagicMock,
        mock_btf_scanner: MagicMock,
        mock_no_btf_fallback: MagicMock,
    ) -> None:
        """Both halves of the placement are the claim, not just "it is called".

        Before the types leg, because that leg reads the candidates this merge
        puts into `scan_results` and can otherwise never open. Before
        `_merge_ksymtab`, as the BTF branch does (N5-18), so the carve is handed
        `_usable_note_image_delta` and names a PREL32 table in one pass. The
        old objection -- a wrong delta on a leg with no oracle emits
        correctly-named, uniformly-wrong symbols and exits 0 -- is answered by
        `kernel_tables._vetted_carve_image_delta`, which reads the delta back
        before the carve may use it.
        """
        mock_dump.return_value = mock_dump_context()
        mock_banner_scanner.return_value.scan.return_value = [banner_result()]
        mock_dtb_scanner.return_value.can_run.return_value = False
        mock_btf_scanner.return_value.scan.return_value = []
        mock_no_btf_fallback.return_value = {"base_types": {}, "user_types": {}}

        calls: list[str] = []
        with (
            patch.object(
                table_carves,
                "_merge_ksymtab",
                side_effect=lambda *a, **k: calls.append("ksymtab"),
            ),
            patch.object(
                table_carves,
                "_merge_tracepoints",
                side_effect=lambda *a, **k: calls.append("tracepoints"),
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
        ):
            Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

        assert calls == [
            "vmcoreinfo",
            "ksymtab",
            "tracepoints",
            "vmcoreinfo_types",
        ]

    def test_the_note_it_records_is_what_the_layout_check_reads(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`result.vmcoreinfo` is the whole input to `_report_vmcoreinfo_layout`.

        The counterpart of `test_no_note_means_no_record` above, which is the
        state every donor run was in until this merge started running here: the
        check declined for want of an operand, so a donor profile's agreement
        with the kernel's own ``OFFSET()``/``SIZE()`` lines went unmeasured.
        Corpus-wide the four donor images offer 134 checkable facts, and
        measured they contradict none of them -- a number that cannot be
        reported at all while `result.vmcoreinfo` stays None.
        """
        _patch_scan(
            monkeypatch,
            [
                _note(
                    offsets={"list_head": {"next": 0, "prev": 8}},
                    sizes={"list_head": 16},
                )
            ],
            [],
        )

        result = _merge(dump, {"_stext": 0xFFFF800008010000})
        assert result.vmcoreinfo is not None

        # The same agreeing profile `TestLayoutCrossCheck` uses, so the two
        # suites cannot drift on what "agrees" means.
        emit_stage._record_validation(result, TestLayoutCrossCheck._isf(8), check_schema=False)

        assert result.metadata[VMCOREINFO_LAYOUT_KEY]["checked"] == 3
        assert result.metadata[VMCOREINFO_LAYOUT_KEY]["status"] == "satisfied"
