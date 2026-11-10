"""BTF selection follows the running kernel when RAM holds two kernel images.

Modelled on ``arch_6.19.10-arch1-1.lime``: a running 6.19.10 kernel and a
non-running 6.19.11 image, each with a banner and a vmlinux ``.BTF`` a few MB
from it. Once `vmcoreinfo_stage._settle_running_kernel` has the running kernel's note,
the BTF scanner is hinted at the running banner only, and equal named-struct
counts are broken by proximity to it. Without a note nothing changes.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, cast

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KERNEL_BTF_FINGERPRINTS, KERNEL_BTF_MIN_TOTAL_SIZE
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote
from pakunoda.pipeline import PipelineResult, btf_banner_hints
from pakunoda.pipeline_stages.btf import rank_btf_candidates
from pakunoda.scanners import btf_scanner as btf_scanner_mod
from pakunoda.scanners.btf_scanner import BTFScanner
from tests.conftest import banner_result
from tests.fixtures.generate_fixtures import filler_btf_types, make_btf_blob

if TYPE_CHECKING:
    import pytest

    from pakunoda.parsers.btf.parser import BTFTypeTable

MiB = 1024 * 1024
#: Stale image low in RAM, running image well above it -- the Arch layout,
#: scaled down so the synthetic dump stays small.
STALE_BANNER = 0x10_0000
LIVE_BANNER = 0x90_0000
BTF_DISTANCE = 0x2_0000


def _note() -> RunningKernelNote:
    return RunningKernelNote(
        osrelease="6.19.10-arch1-1", kernel_offset=0x18E00000, symbols={}, note_phys=0
    )


def _two_kernel_result(*, with_note: bool) -> PipelineResult:
    stale = banner_result(offset=STALE_BANNER, version="6.19.11-arch1-1")
    live = banner_result(offset=LIVE_BANNER, version="6.19.10-arch1-1")
    result = PipelineResult(scan_results=[stale, live])
    result.banner_phys = LIVE_BANNER if with_note else STALE_BANNER
    result.running_kernel = _note() if with_note else None
    return result


def _btf(offset: int) -> ScanResult:
    return ScanResult(
        offset=offset, scanner_name="btf", confidence=0.6, evidence=(), artifact_type="btf"
    )


def _parsed(offset: int, named: int) -> tuple[ScanResult, BTFTypeTable, int]:
    return (_btf(offset), cast("BTFTypeTable", None), named)


class TestBtfBannerHints:
    def test_note_hints_only_the_running_banner(self) -> None:
        assert btf_banner_hints(_two_kernel_result(with_note=True)) == [LIVE_BANNER]

    def test_no_note_hints_every_banner_as_before(self) -> None:
        result = _two_kernel_result(with_note=False)
        assert btf_banner_hints(result) == [STALE_BANNER, LIVE_BANNER]


class TestRankBtfCandidates:
    def test_equal_counts_prefer_the_running_kernels_image(self) -> None:
        parsed = [
            _parsed(STALE_BANNER + BTF_DISTANCE, 11_467),
            _parsed(LIVE_BANNER + BTF_DISTANCE, 11_467),
        ]
        rank_btf_candidates(parsed, [LIVE_BANNER])
        assert parsed[0][0].offset == LIVE_BANNER + BTF_DISTANCE

    def test_more_named_structs_still_wins_over_proximity(self) -> None:
        parsed = [
            _parsed(LIVE_BANNER + BTF_DISTANCE, 100),
            _parsed(STALE_BANNER + BTF_DISTANCE, 11_467),
        ]
        rank_btf_candidates(parsed, [LIVE_BANNER])
        assert parsed[0][2] == 11_467

    def test_no_anchor_matches_the_plain_count_sort(self) -> None:
        parsed = [_parsed(0x3000, 5), _parsed(0x1000, 9), _parsed(0x2000, 9)]
        expected = sorted(parsed, key=lambda c: c[2], reverse=True)
        rank_btf_candidates(parsed, [])
        assert parsed == expected


def _kernel_btf() -> bytes:
    strings = b"\x00" + b"\x00".join(KERNEL_BTF_FINGERPRINTS[:10]) + b"\x00"
    strings += b"\x00" * max(0, 128 - len(strings))
    return make_btf_blob(filler_btf_types(KERNEL_BTF_MIN_TOTAL_SIZE), strings)


def _two_kernel_dump() -> Path:
    """Both images' BTF blobs, identical, each BTF_DISTANCE past its banner."""
    blob = _kernel_btf()
    buf = bytearray(LIVE_BANNER + BTF_DISTANCE + len(blob) + 4096)
    for banner in (STALE_BANNER, LIVE_BANNER):
        buf[banner + BTF_DISTANCE : banner + BTF_DISTANCE + len(blob)] = blob
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.write(bytes(buf))
    return Path(f.name)


def _scan_offsets(monkeypatch: pytest.MonkeyPatch, hints: list[int]) -> set[int]:
    monkeypatch.setattr(btf_scanner_mod, "_BANNER_RADII", [1 * MiB])
    path = _two_kernel_dump()
    try:
        with MemoryDump(path) as dump:
            results = BTFScanner(banner_phys_hints=hints).scan(dump, None, PakunodaConfig())
    finally:
        path.unlink()
    return {r.offset for r in results}


class TestTwoKernelScan:
    def test_note_keeps_the_stale_images_btf_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The stale copy never becomes a candidate, so no count can outrank it."""
        hints = btf_banner_hints(_two_kernel_result(with_note=True))
        assert _scan_offsets(monkeypatch, hints) == {LIVE_BANNER + BTF_DISTANCE}

    def test_without_a_note_both_images_are_candidates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hints = btf_banner_hints(_two_kernel_result(with_note=False))
        assert _scan_offsets(monkeypatch, hints) == {
            STALE_BANNER + BTF_DISTANCE,
            LIVE_BANNER + BTF_DISTANCE,
        }
