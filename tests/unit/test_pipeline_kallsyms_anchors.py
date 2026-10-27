"""What both legs agree on when they publish the kallsyms table anchors.

The BTF leg's wiring used to be a `Pipeline._merge_kallsyms_anchors` static
method; it is now the four-line call at its one site in `_run_btf_pipeline`,
matching how `profile_selector._scan_live_kallsyms` has always called the
module function directly. What survived the collapse, and is pinned here, is
the decision both legs share and neither states inline: which copy of the
banner sets the kernel-image delta. The rest of the wiring -- the winning scan
result's metadata, the assembled table, and the "no scan, nothing to publish"
guard -- is now read at the call site, and the merge itself is covered by
`tests/unit/test_kallsyms_anchors.py`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import PipelineResult
from pakunoda.profile_selector import settle_banner_copy, settled_banner_phys
from tests.unit.synthetic_banner_copies import (
    DUMP_SIZE,
    RELEASE,
    RUNNING,
    STALE,
    STALE_TEXT,
    SYMBOLS,
    banner_copy,
    comm_at,
)

if TYPE_CHECKING:
    from tests.conftest import RawFactory

_BANNER = b"Linux version 3.10.0-1160.el7.x86_64\n"
_BANNER_PHYS = 0x0100_0000


def _banner_result(offset: int, data: bytes = _BANNER) -> ScanResult:
    return ScanResult(
        offset=offset,
        scanner_name="linux_banner",
        confidence=0.9,
        evidence=("banner",),
        artifact_type="banner",
        data=data,
    )


def _result(scan_results: list[ScanResult], banner: bytes | None = _BANNER) -> Any:
    result = PipelineResult(kernel_version="3.10.0-1160.el7")
    result.banner_bytes = banner
    result.scan_results = list(scan_results)
    return result


class TestTheAnchoringBannerCopy:
    """A dmesg copy of the same string must not set the image delta."""

    def test_the_copy_matching_the_chosen_banner_wins(self) -> None:
        result = _result(
            [
                _banner_result(0x0020_0000, b"some other banner\n"),
                _banner_result(_BANNER_PHYS),
            ]
        )
        assert settled_banner_phys(result) == _BANNER_PHYS

    def test_no_matching_copy_declines_rather_than_guesses(self) -> None:
        result = _result([_banner_result(0x0020_0000, b"some other banner\n")])
        assert settled_banner_phys(result) is None

    def test_no_banner_scan_at_all_declines(self) -> None:
        assert settled_banner_phys(_result([])) is None


class TestTheAnchorsSeeTheSettledCopy:
    """After `settle_banner_copy`, `settled_banner_phys` -- the anchors' input -- follows it."""

    def test_a_vetted_move_is_what_settled_banner_phys_returns(self, raw_dump: RawFactory) -> None:
        result = _result([banner_copy(STALE, STALE_TEXT), banner_copy(RUNNING)])
        result.kernel_version, result.banner_phys = RELEASE, STALE
        settle_banner_copy(result, raw_dump(DUMP_SIZE, comm_at(RUNNING)), SYMBOLS)
        assert settled_banner_phys(result) == RUNNING
