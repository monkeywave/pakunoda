"""Review findings on the "several kernel images in RAM" fix (Step 2.1).

Each class pins one finding: the scenario that exposed it, and the behaviour
the fix settles on. Modelled on ``arch_6.19.10-arch1-1.lime`` (a running
6.19.10 kernel beside a non-running 6.19.11 image) and, for the architecture
finding, on a Debian i386 ``-686-pae`` kernel beside a page-cached ``-686``.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pakunoda.pipeline as pl
from pakunoda.arch.registry import X86_32, X86_64
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote, running_kernel_note
from pakunoda.errors import ScanError
from pakunoda.pipeline import PipelineResult, btf_banner_hints
from pakunoda.pipeline_stages import discovery_wave
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.pipeline_stages.btf import rank_btf_candidates
from pakunoda.pipeline_stages.keys import DONOR_PROVENANCE_KEY, SYNTHETIC_SYMBOL_ALIASES_KEY
from pakunoda.pipeline_stages.provenance import stamp_selected_donor_provenance
from tests.conftest import banner_result

if TYPE_CHECKING:
    import pytest

RUNNING = "6.19.10-arch1-1"
STALE = "6.19.11-arch1-1"
SLIDE = 0x18E00000
GiB = 1 << 30
MiB = 1 << 20


def _note(release: str = RUNNING) -> RunningKernelNote:
    return RunningKernelNote(osrelease=release, kernel_offset=SLIDE, symbols={}, note_phys=0x100)


def _vmcoreinfo(
    offset: int, kernel_offset: int | None = SLIDE, stext: int = 0xFFFFFFFF9A000000
) -> ScanResult:
    metadata: dict[str, Any] = {"osrelease": RUNNING, "symbols": {"_stext": stext}}
    if kernel_offset is not None:
        metadata["kernel_offset"] = kernel_offset
    return ScanResult(
        offset=offset,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata=metadata,
    )


def _anchor(offset: int) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="btf",
        confidence=0.9,
        evidence=(),
        artifact_type="btf",
    )


def _settled(scan_results: list[ScanResult], live: ScanResult) -> PipelineResult:
    """A run Step 2.1 settled on *live*, with *scan_results* in scan order."""
    result = PipelineResult(scan_results=scan_results, running_kernel=_note())
    result.banner_bytes = live.data
    result.banner_phys = live.offset
    result.kernel_version = RUNNING
    return result


class TestFinding3ProximityRespectsTheRunningKernel:
    """A10 compares against the banner actually selected, and keeps its release."""

    def test_proximity_does_not_revert_to_the_non_running_release(self) -> None:
        stale_low = banner_result(offset=0x1000, version=STALE)
        live = banner_result(offset=12 * GiB, version=RUNNING)
        stale_near = banner_result(offset=8 * GiB, version=STALE)
        result = _settled([stale_low, live, stale_near], live)
        discovery_wave._revalidate_banner_proximity(result, [_anchor(8 * GiB + MiB)], [])
        assert result.kernel_version == RUNNING
        assert result.banner_phys == live.offset

    def test_a_closer_copy_of_the_running_release_is_still_adopted(self) -> None:
        stale_low = banner_result(offset=0x1000, version=STALE)
        live_far = banner_result(offset=12 * GiB, version=RUNNING)
        live_near = banner_result(offset=4 * GiB, version=RUNNING)
        result = _settled([stale_low, live_far, live_near], live_far)
        discovery_wave._revalidate_banner_proximity(result, [_anchor(4 * GiB + MiB)], [])
        assert result.banner_phys == live_near.offset
        assert result.kernel_version == RUNNING
        a10 = [w for w in result.warnings if w.startswith("banner revalidation")]
        assert a10 and f"from {live_far.offset:#x}" in a10[0]

    def test_a_selection_already_near_an_anchor_stands(self) -> None:
        stale_low = banner_result(offset=0x1000, version=STALE)
        live = banner_result(offset=12 * GiB, version=RUNNING)
        result = _settled([stale_low, live], live)
        discovery_wave._revalidate_banner_proximity(result, [_anchor(12 * GiB + MiB)], [])
        assert result.banner_phys == live.offset
        assert not result.warnings


class TestFinding4BtfHintsKeepEveryRunningCopy:
    """Every hit of the running release is a hint, the selected copy first."""

    def test_byte_identical_copies_of_the_running_release_all_hint(self) -> None:
        stale = banner_result(offset=0x10_0000, version=STALE)
        printk = banner_result(offset=0x20_0000, version=RUNNING, confidence=0.95)
        rodata = banner_result(offset=0x90_0000, version=RUNNING, confidence=0.9)
        result = _settled([stale, printk, rodata], printk)
        assert btf_banner_hints(result) == [printk.offset, rodata.offset]

    def test_btf_ties_break_on_the_nearest_running_copy(self) -> None:
        stale = banner_result(offset=0x10_0000, version=STALE)
        printk = banner_result(offset=0x20_0000, version=RUNNING, confidence=0.95)
        rodata = banner_result(offset=0x90_0000, version=RUNNING, confidence=0.9)
        result = _settled([stale, printk, rodata], printk)
        near_stale_image = (_anchor(0x14_0000), object(), 10)
        near_rodata = (_anchor(0x92_0000), object(), 10)
        parsed: list[Any] = [near_stale_image, near_rodata]
        rank_btf_candidates(parsed, btf_banner_hints(result))
        assert parsed[0] is near_rodata


_PAE = (
    "Linux version 4.19.0-12-686-pae (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)"
)
_NON_PAE = _PAE.replace("-686-pae", "-686")


def _i386_banner(offset: int, text: str) -> ScanResult:
    release = text.split()[2]
    return ScanResult(
        offset=offset,
        scanner_name="linux_banner",
        confidence=0.9,
        evidence=(),
        artifact_type="banner",
        data=text.encode(),
        metadata={"banner_text": text, "kernel_version": release},
    )


def _settle(
    monkeypatch: pytest.MonkeyPatch,
    result: PipelineResult,
    arch: Any,
    scan: Any,
    config: PakunodaConfig | None = None,
) -> Any:
    monkeypatch.setattr(
        "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.can_run",
        lambda *_a, **_k: True,
    )
    monkeypatch.setattr("pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan", scan)
    clock = SimpleNamespace(begin=lambda _stage: None, check=lambda _a: None)
    return vmcoreinfo_stage._settle_running_kernel(
        result,
        SimpleNamespace(),
        arch,
        config or PakunodaConfig(),
        clock,  # type: ignore[arg-type]
    )


class TestFinding5ArchFollowsTheAdoptedBanner:
    """A banner-derived architecture is re-derived from the running banner."""

    @staticmethod
    def _run(
        monkeypatch: pytest.MonkeyPatch, arch: Any, config: PakunodaConfig | None = None
    ) -> tuple[PipelineResult, Any]:
        cached = _i386_banner(0x1000, _NON_PAE)
        running = _i386_banner(0x200_0000, _PAE)
        result = PipelineResult(scan_results=[cached, running])
        result.banner_bytes, result.banner_phys = cached.data, cached.offset
        result.kernel_version = "4.19.0-12-686"
        note = ScanResult(
            offset=0x300,
            scanner_name="vmcoreinfo",
            confidence=0.95,
            evidence=(),
            artifact_type="vmcoreinfo",
            metadata={"osrelease": "4.19.0-12-686-pae", "symbols": {}},
        )
        bound = _settle(monkeypatch, result, arch, lambda *_a, **_k: [note], config)
        return result, bound

    def test_pae_running_kernel_rebinds_the_pae_instance(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, bound = self._run(monkeypatch, X86_32)
        assert result.kernel_version == "4.19.0-12-686-pae"
        assert isinstance(bound, X86_32Arch) and bound is not X86_32
        assert bound.pae is True
        assert result.metadata[pl.ARCH_CAVEATS_KEY]["detail"] == repr(bound)

    def test_an_explicit_arch_is_never_rebound(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _result, bound = self._run(monkeypatch, X86_32, PakunodaConfig(arch="x86_32"))
        assert bound is X86_32

    def test_an_arch_the_banner_did_not_supply_is_kept(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _result, bound = self._run(monkeypatch, X86_64)
        assert bound is X86_64


class TestFinding9FailedSweepRunsOnce:
    def test_a_failed_sweep_is_attempted_and_warned_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []

        def failing(*_a: Any, **_k: Any) -> list[ScanResult]:
            calls.append(1)
            raise ScanError("boom")

        stale = banner_result(offset=0x1000, version=STALE)
        live = banner_result(offset=0x2000, version=RUNNING)
        result = PipelineResult(scan_results=[stale, live])
        result.banner_phys, result.kernel_version = stale.offset, STALE
        _settle(monkeypatch, result, X86_64, failing)
        again = vmcoreinfo_stage._scan_vmcoreinfo(
            result,
            SimpleNamespace(),
            X86_64,
            PakunodaConfig(),  # type: ignore[arg-type]
        )
        assert again is None
        assert len(calls) == 1
        assert sum("Vmcoreinfo scan failed" in w for w in result.warnings) == 1


class TestFinding10SameReleaseNotesMustAgree:
    def test_notes_disagreeing_on_kernel_offset_are_ambiguous(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        live = _vmcoreinfo(0x100, kernel_offset=SLIDE)
        earlier_boot = _vmcoreinfo(0x200, kernel_offset=0x2A000000)
        with caplog.at_level(logging.WARNING, logger="pakunoda.core.vmcoreinfo"):
            note = running_kernel_note([live, earlier_boot], arch=X86_64, releases={RUNNING, STALE})
        assert note is None
        assert "KERNELOFFSET" in caplog.text

    def test_notes_disagreeing_on_a_symbol_are_ambiguous(self) -> None:
        live = _vmcoreinfo(0x100, stext=0xFFFFFFFF9A000000)
        earlier_boot = _vmcoreinfo(0x200, stext=0xFFFFFFFFAB000000)
        assert (
            running_kernel_note([live, earlier_boot], arch=X86_64, releases={RUNNING, STALE})
            is None
        )

    def test_agreeing_copies_still_name_the_running_kernel(self) -> None:
        copies = [_vmcoreinfo(0x100), _vmcoreinfo(0x200), _vmcoreinfo(0x300, None)]
        note = running_kernel_note(copies, arch=X86_64, releases={RUNNING, STALE})
        assert note is not None and note.kernel_offset == SLIDE


class TestFinding11DonorIdentityIsNotInherited:
    @staticmethod
    def _stamped(result: PipelineResult) -> dict[str, Any]:
        own = {
            "name": "pakunoda",
            "version": "0.0.1-donor",
            SYNTHETIC_SYMBOL_ALIASES_KEY: {"tk_core": "donor evidence"},
        }
        isf = {"metadata": {"producer": {"name": "dwarf2json", PAKUNODA_PROVENANCE_KEY: own}}}
        stamp_selected_donor_provenance(result, isf)
        block: dict[str, Any] = isf["metadata"]["producer"][PAKUNODA_PROVENANCE_KEY]
        return block

    def test_donor_aliases_and_version_do_not_stand_for_this_run(self) -> None:
        from pakunoda import __version__

        block = self._stamped(PipelineResult())
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in block
        assert block["version"] == __version__
        nested = block[DONOR_PROVENANCE_KEY]["producer"][PAKUNODA_PROVENANCE_KEY]
        assert nested["version"] == "0.0.1-donor"
        assert nested[SYNTHETIC_SYMBOL_ALIASES_KEY] == {"tk_core": "donor evidence"}

    def test_aliases_another_leg_published_are_not_attributed_to_the_donor(
        self,
    ) -> None:
        """A BTF leg that published aliases and fell through emitted nothing."""
        block = self._stamped(PipelineResult(metadata={SYNTHETIC_SYMBOL_ALIASES_KEY: [{"x": 1}]}))
        assert SYNTHETIC_SYMBOL_ALIASES_KEY not in block
