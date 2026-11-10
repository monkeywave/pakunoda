"""A10 regression tests for discovery_wave._revalidate_banner_proximity.

The banner scanner can pick a stale /proc/version copy in page cache
or a non-canonical banner on ARM64 with physical KASLR. After BTF and
kallsyms scanning, their physical addresses act as .rodata ground-truth
anchors. If the selected banner is >128 MB from all anchors and a
closer candidate exists, the filter switches to the closer one.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline import Pipeline, PipelineResult, _RunClock
from pakunoda.pipeline_stages import discovery_wave
from pakunoda.pipeline_stages import kallsyms as kallsyms_stage
from pakunoda.pipeline_stages.state import BtfTypes
from pakunoda.profile_selector import settle_banner_copy
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY

_DEFAULT_BANNER = b"Linux version 5.10.0-39-cloud-amd64 (test)"
_DEFAULT_METADATA = {
    "banner_text": "Linux version 5.10.0-39-cloud-amd64 (test)",
    "kernel_version": "5.10.0-39",
}


def _banner_result(
    offset: int,
    confidence: float = 0.9,
    data: bytes = _DEFAULT_BANNER,
    metadata: dict[str, str] | None = None,
) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="linux_banner",
        confidence=confidence,
        evidence=(),
        artifact_type="banner",
        data=data,
        metadata=dict(_DEFAULT_METADATA if metadata is None else metadata),
    )


def _anchor_result(offset: int, scanner: str = "btf") -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name=scanner,
        confidence=0.9,
        evidence=(),
        artifact_type=scanner,
        data=None,
        metadata={},
    )


class TestRevalidateBannerProximity:
    def test_single_banner_is_noop(self) -> None:
        """With only one banner candidate, no revalidation possible."""
        result = PipelineResult(success=False)
        banner = _banner_result(0x1_0000)
        result.scan_results.append(banner)
        result.banner_bytes = banner.data
        result.kernel_version = "5.10.0-39"

        discovery_wave._revalidate_banner_proximity(result, [_anchor_result(0x8000_0000)], [])
        assert result.banner_bytes == banner.data

    def test_close_banner_stays_selected(self) -> None:
        """Banner within 128 MB of anchor is not replaced."""
        result = PipelineResult(success=False)
        close = _banner_result(0x1_0000, confidence=0.95)
        far = _banner_result(0x2000_0000, confidence=0.5)
        result.scan_results.extend([close, far])
        result.banner_bytes = close.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x1_0100)  # 256 bytes away

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        # close banner within 128 MB → stays
        assert result.banner_bytes == close.data

    def test_far_banner_replaced_by_closer_candidate(self) -> None:
        """Banner >128 MB from all anchors is replaced when a closer
        candidate exists."""
        result = PipelineResult(success=False)
        far = _banner_result(0x3_0000_0000, confidence=0.99)  # 12 GB
        close = _banner_result(0x1_0000, confidence=0.5)  # 64 KB
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x2_0000)  # near "close" banner

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        # far banner replaced by close
        assert result.banner_bytes == close.data
        assert any("banner revalidation" in w for w in result.warnings)

    def test_no_anchors_is_noop(self) -> None:
        """Without any BTF/kallsyms anchors, nothing to validate against."""
        result = PipelineResult(success=False)
        b1 = _banner_result(0x1_0000)
        b2 = _banner_result(0x2_0000_0000)
        result.scan_results.extend([b1, b2])
        result.banner_bytes = b1.data
        result.kernel_version = "5.10.0-39"

        discovery_wave._revalidate_banner_proximity(result, [], [])
        # No anchors → no change
        assert result.banner_bytes == b1.data

    def test_all_banners_far_keeps_original(self) -> None:
        """When ALL banners are equally far, keep the original selection."""
        result = PipelineResult(success=False)
        b1 = _banner_result(0x4_0000_0000, confidence=0.95)
        b2 = _banner_result(0x5_0000_0000, confidence=0.5)
        result.scan_results.extend([b1, b2])
        result.banner_bytes = b1.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x1_0000)  # both banners are >12 GB away

        discovery_wave._revalidate_banner_proximity(result, [anchor], [])
        # b2 is actually closer (0x5G - 0x1_0000 > 0x4G - 0x1_0000? No: 0x4G < 0x5G)
        # b1 at 0x4_0000_0000 is closer to anchor at 0x1_0000 than b2 at 0x5_0000_0000
        # But b1 is the current best, and b1 IS the closest → "closest_dist >= current_dist" → noop
        assert result.banner_bytes == b1.data

    def test_kallsyms_anchor_used(self) -> None:
        """Kallsyms results also serve as anchors for proximity check."""
        result = PipelineResult(success=False)
        far = _banner_result(0x3_0000_0000, confidence=0.99)
        close = _banner_result(0x1_0000, confidence=0.5)
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data
        result.kernel_version = "5.10.0-39"
        ks_anchor = _anchor_result(0x2_0000, scanner="kallsyms")

        discovery_wave._revalidate_banner_proximity(result, [], [ks_anchor])
        assert result.banner_bytes == close.data


# ----------------------------------------------------------------------
# A symbol table's linux_banner is authoritative over proximity
# ----------------------------------------------------------------------
#
# Modelled on `arch_newest_x86_64__avml.lime`: kallsyms resolves
# `linux_banner` to a link-frame VA whose translated physical offset holds the
# real banner, while proximity picked a stale copy 0.6 MB from a duplicate BTF
# blob. Offsets below are the measured ones.

_BANNER_VA = 0xFFFF_FFFF_828D_6640
_REAL_PHYS = 0x26ED_6640
_DECOY_PHYS = 0x28B8_12E0
_STALE_BEST_PHYS = 0x1BB0_6640
_BTF_DUPLICATE_PHYS = 0x28AD_C290
_NUM_SYMS_VA = 0xFFFF_FFFF_828D_66E0
_NUM_SYMS_PHYS = 0x26ED_66E0
_KASLR_SHIFT = 0x2000_0000
_REAL_TEXT = b"Linux version 7.2.2-arch1-1 (real) +0000\n"
_DECOY_TEXT = b"Linux version 7.2.2-arch1-1 (stale) +000000\n"


_ARCH_METADATA = {"kernel_version": "7.2.2-arch1-1"}


def _kallsyms_scan(anchor_phys: dict[str, int] | None) -> ScanResult:
    return ScanResult(
        offset=0x2726_941C,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=(),
        artifact_type="kallsyms",
        data=None,
        metadata={} if anchor_phys is None else {ANCHOR_PHYS_KEY: anchor_phys},
    )


def _decoy_scenario() -> PipelineResult:
    """Stale best far from anchors, decoy closest to BTF, real banner between."""
    result = PipelineResult(success=False)
    result.scan_results.extend(
        [
            _banner_result(_STALE_BEST_PHYS, 0.99, _REAL_TEXT, _ARCH_METADATA),
            _banner_result(_REAL_PHYS, 0.99, _REAL_TEXT, _ARCH_METADATA),
            _banner_result(_DECOY_PHYS, 0.99, _DECOY_TEXT, _ARCH_METADATA),
        ]
    )
    result.banner_phys = _STALE_BEST_PHYS
    result.banner_bytes = _REAL_TEXT
    result.kernel_version = "7.2.2-arch1-1"
    return result


def _revalidate(
    result: PipelineResult,
    kallsyms: ScanResult,
    symbols: dict[str, int],
) -> None:
    discovery_wave._revalidate_banner_proximity(
        result,
        [_anchor_result(_BTF_DUPLICATE_PHYS)],
        [kallsyms],
        symbols=symbols,
        arch=get_arch("x86_64"),
        kaslr_shift=_KASLR_SHIFT,
    )


class TestSymbolTableBannerIsAuthoritative:
    def test_kallsyms_banner_wins_over_closer_decoy(self) -> None:
        result = _decoy_scenario()
        _revalidate(
            result,
            _kallsyms_scan({"kallsyms_num_syms": _NUM_SYMS_PHYS}),
            {"linux_banner": _BANNER_VA, "kallsyms_num_syms": _NUM_SYMS_VA},
        )
        assert result.banner_bytes == _REAL_TEXT
        # Same bytes as the previous best, so nothing was re-selected to warn about.
        assert not any("banner revalidation" in w for w in result.warnings)
        # ...but the offset still moves off the byte-identical stale copy.
        assert result.banner_phys == _REAL_PHYS

    def test_kallsyms_banner_replaces_differing_selection(self) -> None:
        result = _decoy_scenario()
        result.banner_bytes = _DECOY_TEXT
        _revalidate(
            result,
            _kallsyms_scan({"kallsyms_num_syms": _NUM_SYMS_PHYS}),
            {"linux_banner": _BANNER_VA, "kallsyms_num_syms": _NUM_SYMS_VA},
        )
        assert result.banner_bytes == _REAL_TEXT
        assert result.banner_phys == _REAL_PHYS
        assert any("translated address of linux_banner" in w for w in result.warnings)

    def test_vmcoreinfo_delta_translates_when_no_table_anchor_is_named(self) -> None:
        result = _decoy_scenario()
        # Runtime delta 0xffffffff7ba00000 == __START_KERNEL_map - phys_base.
        result.vmcoreinfo = VMCoreinfoFacts(
            osrelease="7.2.2-arch1-1",
            kernel_offset=_KASLR_SHIFT,
            symbols={},
            numbers={"phys_base": 0x460_0000},
            page_size=4096,
            cross_validated=True,
            compared_symbols=2,
        )
        _revalidate(result, _kallsyms_scan(None), {"linux_banner": _BANNER_VA})
        assert result.banner_bytes == _REAL_TEXT

    def test_proximity_unchanged_without_linux_banner(self) -> None:
        result = _decoy_scenario()
        _revalidate(
            result,
            _kallsyms_scan({"kallsyms_num_syms": _NUM_SYMS_PHYS}),
            {"kallsyms_num_syms": _NUM_SYMS_VA},
        )
        assert result.banner_bytes == _DECOY_TEXT
        assert any("closer to .rodata anchors" in w for w in result.warnings)

    def test_proximity_unchanged_when_translated_offset_holds_no_banner(self) -> None:
        result = _decoy_scenario()
        _revalidate(
            result,
            # Anchor 0x4800 off: the translated offset lands between candidates.
            _kallsyms_scan({"kallsyms_num_syms": _NUM_SYMS_PHYS + 0x4800}),
            {"linux_banner": _BANNER_VA, "kallsyms_num_syms": _NUM_SYMS_VA},
        )
        assert result.banner_bytes == _DECOY_TEXT
        assert any("closer to .rodata anchors" in w for w in result.warnings)


class _SparseDump:
    """Reads zeros everywhere except at the written physical offsets."""

    def __init__(self, writes: dict[int, bytes]) -> None:
        self._writes = writes

    def read_chunk(self, phys: int, size: int) -> bytes:
        blob = bytearray(size)
        for start, data in self._writes.items():
            lo, hi = max(start, phys), min(start + len(data), phys + size)
            if lo < hi:
                blob[lo - phys : hi - phys] = data[lo - start : hi - start]
        return bytes(blob)


_INIT_TASK_VA = _BANNER_VA + 0x1_0000


class TestA10AfterTheSettle:
    """`settle_banner_copy` runs first on the BTF leg; A10 then has nothing to move."""

    def test_a10_keeps_the_settled_copy_and_adds_no_warning(self) -> None:
        result = _decoy_scenario()
        symbols = {
            "linux_banner": _BANNER_VA,
            "kallsyms_num_syms": _NUM_SYMS_VA,
            "init_task": _INIT_TASK_VA,
        }
        running_init_task = _REAL_PHYS + (_INIT_TASK_VA - _BANNER_VA)
        dump = _SparseDump({running_init_task + 0x800: b"swapper/0\x00"})
        settle_banner_copy(result, dump, symbols)  # type: ignore[arg-type]
        assert result.banner_phys == _REAL_PHYS
        warnings_after_settle = list(result.warnings)

        _revalidate(result, _kallsyms_scan({"kallsyms_num_syms": _NUM_SYMS_PHYS}), symbols)

        assert result.banner_phys == _REAL_PHYS
        assert result.banner_bytes == _REAL_TEXT
        assert result.warnings == warnings_after_settle
        assert not any("banner revalidation" in w for w in result.warnings)


def _task_struct_btf(comm_offset: int) -> BTFTypeTable:
    comm = BTFMember(name="comm", type_id=0, bit_offset=comm_offset * 8)
    task = BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=[comm])
    return BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name=""), task])


class TestBtfLegSettlesInTheKallsymsFrame:
    """`_kallsyms_frame` settles the copy before `_note_and_hardware` / `_merge_ksymtab`."""

    @pytest.mark.parametrize(
        ("table", "comm_offset"),
        [
            pytest.param(_task_struct_btf(0x5E8), 0x5E8, id="btf-comm-offset"),
            pytest.param(None, None, id="no-btf-window-check"),
        ],
    )
    def test_settles_the_frame_table_with_the_btf_comm_offset(
        self, table: BTFTypeTable | None, comm_offset: int | None
    ) -> None:
        result = PipelineResult(success=False)
        types = BtfTypes(results=[], table=table, witness=table, percpu=None)
        clock = _RunClock(None, None, result, lambda: False)
        with (
            patch.object(kallsyms_stage, "_scan_btf_leg_kallsyms"),
            patch("pakunoda.pipeline.settle_banner_copy") as settle,
        ):
            frame = Pipeline()._kallsyms_frame(
                MagicMock(), None, types, PakunodaConfig(), result, clock
            )
        assert settle.call_args.args[2] is frame.table.symbols
        assert settle.call_args.kwargs == {"comm_offset": comm_offset}
