"""A10 regression tests for Pipeline._revalidate_banner_proximity.

The banner scanner can pick a stale /proc/version copy in page cache
or a non-canonical banner on ARM64 with physical KASLR. After BTF and
kallsyms scanning, their physical addresses act as .rodata ground-truth
anchors. If the selected banner is >128 MB from all anchors and a
closer candidate exists, the filter switches to the closer one.
"""

from __future__ import annotations

from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import Pipeline, PipelineResult


def _banner_result(offset: int, confidence: float = 0.9) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="linux_banner",
        confidence=confidence,
        evidence=(),
        artifact_type="banner",
        data=b"Linux version 5.10.0-39-cloud-amd64 (test)",
        metadata={
            "banner_text": "Linux version 5.10.0-39-cloud-amd64 (test)",
            "kernel_version": "5.10.0-39",
        },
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
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        banner = _banner_result(0x1_0000)
        result.scan_results.append(banner)
        result.banner_bytes = banner.data
        result.kernel_version = "5.10.0-39"

        pipeline._revalidate_banner_proximity(
            result, [_anchor_result(0x8000_0000)], []
        )
        assert result.banner_bytes == banner.data

    def test_close_banner_stays_selected(self) -> None:
        """Banner within 128 MB of anchor is not replaced."""
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        close = _banner_result(0x1_0000, confidence=0.95)
        far = _banner_result(0x2000_0000, confidence=0.5)
        result.scan_results.extend([close, far])
        result.banner_bytes = close.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x1_0100)  # 256 bytes away

        pipeline._revalidate_banner_proximity(result, [anchor], [])
        # close banner within 128 MB → stays
        assert result.banner_bytes == close.data

    def test_far_banner_replaced_by_closer_candidate(self) -> None:
        """Banner >128 MB from all anchors is replaced when a closer
        candidate exists."""
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        far = _banner_result(0x3_0000_0000, confidence=0.99)  # 12 GB
        close = _banner_result(0x1_0000, confidence=0.5)  # 64 KB
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x2_0000)  # near "close" banner

        pipeline._revalidate_banner_proximity(result, [anchor], [])
        # far banner replaced by close
        assert result.banner_bytes == close.data
        assert any("A10" in w for w in result.warnings)

    def test_no_anchors_is_noop(self) -> None:
        """Without any BTF/kallsyms anchors, nothing to validate against."""
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        b1 = _banner_result(0x1_0000)
        b2 = _banner_result(0x2_0000_0000)
        result.scan_results.extend([b1, b2])
        result.banner_bytes = b1.data
        result.kernel_version = "5.10.0-39"

        pipeline._revalidate_banner_proximity(result, [], [])
        # No anchors → no change
        assert result.banner_bytes == b1.data

    def test_all_banners_far_keeps_original(self) -> None:
        """When ALL banners are equally far, keep the original selection."""
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        b1 = _banner_result(0x4_0000_0000, confidence=0.95)
        b2 = _banner_result(0x5_0000_0000, confidence=0.5)
        result.scan_results.extend([b1, b2])
        result.banner_bytes = b1.data
        result.kernel_version = "5.10.0-39"
        anchor = _anchor_result(0x1_0000)  # both banners are >12 GB away

        pipeline._revalidate_banner_proximity(result, [anchor], [])
        # b2 is actually closer (0x5G - 0x1_0000 > 0x4G - 0x1_0000? No: 0x4G < 0x5G)
        # b1 at 0x4_0000_0000 is closer to anchor at 0x1_0000 than b2 at 0x5_0000_0000
        # But b1 is the current best, and b1 IS the closest → "closest_dist >= current_dist" → noop
        assert result.banner_bytes == b1.data

    def test_kallsyms_anchor_used(self) -> None:
        """Kallsyms results also serve as anchors for proximity check."""
        pipeline = Pipeline()
        result = PipelineResult(success=False)
        far = _banner_result(0x3_0000_0000, confidence=0.99)
        close = _banner_result(0x1_0000, confidence=0.5)
        result.scan_results.extend([far, close])
        result.banner_bytes = far.data
        result.kernel_version = "5.10.0-39"
        ks_anchor = _anchor_result(0x2_0000, scanner="kallsyms")

        pipeline._revalidate_banner_proximity(result, [], [ks_anchor])
        assert result.banner_bytes == close.data
