"""The post-merge /proc/net tier: `_proc_net_tier_missing` and `PROC_NET_TIER`.

The walk itself (`post_merge_tiers.recover_proc_net_symbols`) is replaced by a
recording stand-in, so what is tested is the gate and the adoption: a no-op on
a complete table, release-gated at 4.18, never after the synthesis already
walked, and gap-fill-only with the capture-specific record when it does run.
The module-resident case is synthetic, as it is everywhere: no corpus dump has
a module-resident /proc/net object.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import pakunoda.pipeline_stages.post_merge_tiers as post_merge_tiers
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, PipelineResult
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from pakunoda.pipeline_stages import synthesis_stage
from pakunoda.pipeline_stages.kaslr import _image_delta_candidates
from pakunoda.pipeline_stages.keys import (
    PROC_NET_NO_INIT_NET,
    PROC_NET_OBJECTS_KEY,
    PROC_NET_PROVENANCE,
)
from pakunoda.pipeline_stages.post_merge import _proc_net_anchors, _proc_net_tier_missing
from pakunoda.pipeline_stages.synthesis_stage import _known_init_task_anchor
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    CHECK_AFINFO_SEQ_OPS,
)
from pakunoda.symbol_synthesis.proc_net import ProcNetRecovery, report_capture_specific

_ARCH = X86_64Arch()
_ANCHOR = InitTaskResult(
    va=0xFFFF_FFFF_8200_0000, phys=0x200_0000, va_to_pa_delta=0xFFFF_FFFF_8000_0000
)
_MODULE_OPS = 0xFFFF_FFFF_C001_6000
_MODULE_SHOW = 0xFFFF_FFFF_C000_0100


def _table(*, without: frozenset[str] = frozenset()) -> dict[str, int]:
    names = {
        "init_net",
        "modules",
        "swapper_pg_dir",
        "_stext",
        *CHECK_AFINFO_SEQ_OPS,
        "raw_seq_ops",
        "arp_seq_ops",
        "unix_seq_ops",
        "raw6_seq_ops",
        "packet_seq_ops",
    }
    return {n: 0xFFFF_FFFF_8100_0000 + i * 0x100 for i, n in enumerate(sorted(names - without))}


def _result(release: str = "6.1.0-28-amd64") -> PipelineResult:
    result = PipelineResult()
    result.kernel_version = release
    return result


class _Recorder:
    """Stands in for `recover_proc_net_symbols`: ipv6 is a module."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> ProcNetRecovery:
        self.calls.append({"args": args, **kwargs})
        return ProcNetRecovery(
            symbols={
                "tcp6_seq_ops": _MODULE_OPS,
                "tcp6_seq_show": _MODULE_SHOW,
                "udp_seq_ops": 0x1,
            },  # present already: must not be overwritten
            refusals={"packet_seq_ops": "no /proc/net/packet entry under init_net"},
            capture_specific={
                "tcp6_seq_ops": {"module": "ipv6", "runtime_va": hex(_MODULE_OPS)},
                "tcp6_seq_show": {"module": "ipv6", "runtime_va": hex(_MODULE_SHOW)},
            },
        )


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    rec = _Recorder()
    monkeypatch.setattr(post_merge_tiers, "recover_proc_net_symbols", rec)
    monkeypatch.setattr(synthesis_stage, "synthesize_init_task_va", MagicMock(return_value=_ANCHOR))
    return rec


def _merge(
    result: PipelineResult, symbols: dict[str, int], init_task: InitTaskResult | None = _ANCHOR
) -> None:
    inputs = synthesis_stage._post_merge_tier_inputs(
        result, MagicMock(), _ARCH, symbols, MagicMock(), 0x1000, init_task
    )
    post_merge_tiers.run_post_merge_tier(post_merge_tiers.PROC_NET_TIER, inputs)


class TestTierPredicate:
    def test_complete_table_wants_nothing(self) -> None:
        assert _proc_net_tier_missing(_table(), "6.1.0") == frozenset()

    def test_missing_tcp6_seq_ops_on_a_modern_kernel(self) -> None:
        table = _table(without=frozenset({"tcp6_seq_ops"}))
        assert _proc_net_tier_missing(table, "6.1.0") == {"tcp6_seq_ops"}

    @pytest.mark.parametrize("release", ["4.17.0", "4.14.336", None, "garbage"])
    def test_pre_4_18_or_unknown_release_wants_nothing(self, release: str | None) -> None:
        table = _table(without=frozenset({"tcp6_seq_ops"}))
        assert _proc_net_tier_missing(table, release) == frozenset()

    def test_only_the_check_afinfo_four_open_it(self) -> None:
        table = _table(without=frozenset({"packet_seq_ops"}))
        assert _proc_net_tier_missing(table, "6.1.0") == frozenset()

    def test_anchors_need_init_net(self) -> None:
        assert _proc_net_anchors({"modules": 1}) is None
        anchors = _proc_net_anchors(_table())
        assert anchors is not None and anchors.modules is not None


class TestTierIsANoOp:
    def test_when_every_name_is_present(self, recorder: _Recorder) -> None:
        result, symbols = _result(), _table()
        before = dict(symbols)
        _merge(result, symbols)
        assert recorder.calls == []
        assert symbols == before
        assert PROC_NET_OBJECTS_KEY not in result.metadata

    def test_on_a_pre_4_18_kernel(self, recorder: _Recorder) -> None:
        _merge(_result("4.15.0-20-generic"), _table(without=frozenset({"tcp6_seq_ops"})))
        assert recorder.calls == []

    def test_after_the_synthesis_already_walked(self, recorder: _Recorder) -> None:
        result = _result()
        result.metadata[SYNTHESIZED_SYMBOLS_KEY] = {}
        _merge(result, _table(without=frozenset({"tcp6_seq_ops"})))
        assert recorder.calls == []


class TestTierRuns:
    def test_module_resident_tcp6_is_adopted_with_its_handler(
        self,
        recorder: _Recorder,
    ) -> None:
        result = _result()
        symbols = _table(without=frozenset({"tcp6_seq_ops", "packet_seq_ops"}))
        udp_before = symbols["udp_seq_ops"]
        _merge(result, symbols)
        assert symbols["tcp6_seq_ops"] == _MODULE_OPS
        assert symbols["tcp6_seq_show"] == _MODULE_SHOW
        assert symbols["udp_seq_ops"] == udp_before  # gap-fill only
        assert recorder.calls[0]["wanted"] == {"tcp6_seq_ops", "packet_seq_ops"}
        record = result.metadata[PROC_NET_OBJECTS_KEY]
        assert record["provenance"] == PROC_NET_PROVENANCE
        assert record["missing_before"] == ["tcp6_seq_ops"]
        assert record["symbols"] == ["tcp6_seq_ops", "tcp6_seq_show"]
        assert "packet_seq_ops" in record["refusals"]

    def test_records_capture_specific_provenance_and_warns_once(
        self,
        recorder: _Recorder,
    ) -> None:
        result = _result()
        _merge(result, _table(without=frozenset({"tcp6_seq_ops"})))
        assert set(result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]) == {
            "tcp6_seq_ops",
            "tcp6_seq_show",
        }
        capture = [w for w in result.warnings if "capture-specific" in w]
        assert len(capture) == 1
        assert "2 capture-specific module addresses" in capture[0]

    def test_computes_an_anchor_when_the_pipeline_had_none(
        self,
        recorder: _Recorder,
    ) -> None:
        _merge(_result(), _table(without=frozenset({"tcp6_seq_ops"})), init_task=None)
        assert recorder.calls[0]["args"][2] is _ANCHOR
        assert synthesis_stage.synthesize_init_task_va.called  # type: ignore[attr-defined]

    def test_without_init_net_it_says_so(self, recorder: _Recorder) -> None:
        result = _result()
        _merge(result, _table(without=frozenset({"tcp6_seq_ops", "init_net"})))
        assert recorder.calls == []
        assert result.metadata[PROC_NET_OBJECTS_KEY]["refusal"] == PROC_NET_NO_INIT_NET


_INIT_TASK_VA = 0xFFFF_FFFF_8260_0000
_BANNER_VA = 0xFFFF_FFFF_8200_0000
_IMAGE_DELTA = 0xFFFF_FFFF_8000_0000
_COMM_OFFSET = 0x740


def _comm_dump(comm: bytes) -> MagicMock:
    """A dump whose only readable bytes are *comm* at init_task's ``comm``."""
    comm_phys = _INIT_TASK_VA - _IMAGE_DELTA + _COMM_OFFSET
    dump = MagicMock()
    dump.read.side_effect = lambda phys, n: (
        comm.ljust(n, b"\x00") if phys == comm_phys else b"\xff" * n
    )
    return dump


class TestKnownInitTaskAnchor:
    """E1: a table that names ``init_task`` is anchored by one read, not a sweep."""

    @pytest.fixture(autouse=True)
    def _btf(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(synthesis_stage, "btf_member_offset", lambda *_: _COMM_OFFSET)
        monkeypatch.setattr(synthesis_stage, "validate_init_task_at", lambda *_: 0x1)

    @staticmethod
    def _banner_result() -> PipelineResult:
        result = _result()
        result.banner_phys = _BANNER_VA - _IMAGE_DELTA
        return result

    def test_banner_delta_is_a_candidate(self) -> None:
        symbols = {"linux_banner": _BANNER_VA}
        assert _image_delta_candidates(self._banner_result(), _ARCH, symbols, 0) == [_IMAGE_DELTA]

    def test_no_source_no_candidates(self) -> None:
        assert _image_delta_candidates(_result(), _ARCH, {}, 0) == []

    def test_anchors_on_the_table_when_comm_reads_swapper(self) -> None:
        symbols = {"linux_banner": _BANNER_VA, "init_task": _INIT_TASK_VA}
        anchor = _known_init_task_anchor(
            self._banner_result(), _comm_dump(b"swapper/0"), _ARCH, symbols, MagicMock(), 0
        )
        assert anchor == InitTaskResult(
            va=_INIT_TASK_VA, phys=_INIT_TASK_VA - _IMAGE_DELTA, va_to_pa_delta=_IMAGE_DELTA
        )

    def test_declines_when_comm_is_not_swapper(self) -> None:
        symbols = {"linux_banner": _BANNER_VA, "init_task": _INIT_TASK_VA}
        assert (
            _known_init_task_anchor(
                self._banner_result(), _comm_dump(b"systemd"), _ARCH, symbols, MagicMock(), 0
            )
            is None
        )

    def test_declines_without_init_task(self) -> None:
        assert (
            _known_init_task_anchor(
                self._banner_result(),
                _comm_dump(b"swapper/0"),
                _ARCH,
                {"linux_banner": _BANNER_VA},
                MagicMock(),
                0,
            )
            is None
        )

    def test_tier_skips_the_sweep_when_the_table_anchors(
        self,
        recorder: _Recorder,
    ) -> None:
        table = {
            **_table(without=frozenset({"tcp6_seq_ops"})),
            "linux_banner": _BANNER_VA,
            "init_task": _INIT_TASK_VA,
        }
        inputs = synthesis_stage._post_merge_tier_inputs(
            self._banner_result(), _comm_dump(b"swapper/0"), _ARCH, table, MagicMock(), 0, None
        )
        post_merge_tiers.run_post_merge_tier(post_merge_tiers.PROC_NET_TIER, inputs)
        assert recorder.calls[0]["args"][2].va_to_pa_delta == _IMAGE_DELTA
        assert not synthesis_stage.synthesize_init_task_va.called  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# F6: capture-specific names are judged as MODULE; a real conviction still
# takes its record with it
# ---------------------------------------------------------------------------

_AARCH64_MODULE_OPS = 0xFFFF_8000_7A01_6000
_AARCH64_MODULE_SHOW = 0xFFFF_8000_7A00_0100
_AARCH64_IMAGE_SYMBOL = 0xFFFF_8000_8100_0000
#: A slab address in the 48-bit linear map: what a wrong pointer-follow returns.
_AARCH64_LINEAR_MAP = 0xFFFF_0000_C4BF_70C0
_CAPTURE_WARNING_MARK = "capture-specific"


def _aarch64_capture(
    names: dict[str, int],
    *,
    shift: int = 0,
    proc_net: bool = True,
) -> PipelineResult:
    """A 6.8 aarch64 result as an adopting tier leaves it after publishing *names*.

    *names* maps each name to its **runtime** VA, which is what provenance
    records; the table the caller judges holds them de-shifted by *shift*.
    """
    result = _result("6.8.0-106-generic")
    provenance = {n: {"module": "ipv6", "runtime_va": hex(v)} for n, v in names.items()}
    report_capture_specific(provenance, result.warnings, result.metadata)
    if proc_net:
        result.metadata[PROC_NET_OBJECTS_KEY] = {"symbols": sorted(names)}
    return result


def _capture_warnings(result: PipelineResult) -> list[str]:
    return [w for w in result.warnings if _CAPTURE_WARNING_MARK in w]


def _judge(
    result: PipelineResult,
    table: dict[str, int],
    *,
    arch: Any = None,
    shift: int = 0,
) -> dict[str, int]:
    return post_merge_stage._check_and_omit_layout_anomalies(
        result,
        MagicMock(),
        arch or AArch64Arch(),
        dict(table),
        classes={},
        kaslr_shift=shift,
    )


class TestLayoutCheckJudgesCaptureSpecificNamesAsModules:
    def test_aarch64_module_address_below_the_image_floor_is_kept(self) -> None:
        """Module space sits under `KIMAGE_VADDR`; the MODULE class must not care."""
        names = {"tcp6_seq_ops": _AARCH64_MODULE_OPS, "tcp6_seq_show": _AARCH64_MODULE_SHOW}
        result = _aarch64_capture(names)
        assert _judge(result, names) == names
        assert set(result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]) == set(names)
        assert result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] == sorted(names)
        assert _capture_warnings(result) == [
            "profile carries 2 capture-specific module addresses "
            "(tcp6_seq_ops, tcp6_seq_show); valid for this capture only"
        ]

    def test_the_same_address_without_provenance_is_still_convicted(self) -> None:
        """Only provenance makes a name MODULE; the image default is untouched."""
        result = _result("6.8.0-106-generic")
        assert _judge(result, {"tcp6_seq_ops": _AARCH64_MODULE_OPS}) == {}

    def test_a_table_value_other_than_the_published_one_keeps_the_image_class(self) -> None:
        """Another tier's answer for the name is not vouched for by the module record."""
        result = _aarch64_capture({"tcp6_seq_ops": _AARCH64_MODULE_OPS})
        kept = _judge(result, {"tcp6_seq_ops": _AARCH64_MODULE_SHOW})
        assert kept == {}

    def test_a_de_shifted_module_address_is_judged_in_the_running_frame(self) -> None:
        """A large image slide de-shifts a real module address below `MODULES_VADDR`."""
        shift = 0x1_0000_0000
        runtime = 0xFFFF_8000_2000_0000
        result = _aarch64_capture({"tcp6_seq_ops": runtime})
        de_shifted = AArch64Arch().deshift_va(runtime, shift)
        assert de_shifted < 0xFFFF_8000_0000_0000  # in the linear map as stored
        assert _judge(result, {"tcp6_seq_ops": de_shifted}, shift=shift) == {
            "tcp6_seq_ops": de_shifted
        }

    def test_vmcoreinfo_module_window_is_preferred(self) -> None:
        """A published `[MODULES_VADDR, VMALLOC_END)` narrows the derived window."""
        inside = 0xFFFF_8000_7B00_0000
        result = _aarch64_capture({"tcp6_seq_ops": _AARCH64_MODULE_OPS, "tcp6_seq_show": inside})
        result.vmcoreinfo = MagicMock(
            modules_range=(inside, 0xFFFF_8000_8000_0000),
            vmalloc_range=(0xFFFF_8000_8000_0000, 0xFFFF_FDFF_BFFF_0000),
        )
        kept = _judge(result, {"tcp6_seq_ops": _AARCH64_MODULE_OPS, "tcp6_seq_show": inside})
        assert kept == {"tcp6_seq_show": inside}

    def test_x86_module_address_is_kept_as_before(self) -> None:
        result = _result()
        provenance = {"tcp6_seq_ops": {"module": "ipv6", "runtime_va": hex(_MODULE_OPS)}}
        report_capture_specific(provenance, result.warnings, result.metadata)
        assert _judge(result, {"tcp6_seq_ops": _MODULE_OPS}, arch=_ARCH) == {
            "tcp6_seq_ops": _MODULE_OPS
        }


class TestLayoutConvictionForgetsCaptureSpecificNames:
    def test_a_linear_map_address_classed_module_is_convicted_with_its_record(self) -> None:
        names = {"tcp6_seq_ops": _AARCH64_LINEAR_MAP}
        result = _aarch64_capture(names)
        assert _judge(result, names) == {}
        assert CAPTURE_SPECIFIC_PROVENANCE_KEY not in result.metadata
        assert result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] == []
        assert _capture_warnings(result) == []

    def test_a_surviving_name_keeps_a_warning_naming_only_it(self) -> None:
        names = {"tcp6_seq_ops": _AARCH64_LINEAR_MAP, "tcp6_seq_show": _AARCH64_MODULE_SHOW}
        result = _aarch64_capture(names)
        _judge(result, names)
        assert list(result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]) == ["tcp6_seq_show"]
        assert result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] == ["tcp6_seq_show"]
        assert _capture_warnings(result) == [
            "profile carries 1 capture-specific module addresses (tcp6_seq_show); "
            "valid for this capture only"
        ]

    def test_each_tiers_warning_is_regenerated_into_one(self) -> None:
        """Synthesis and /proc/net tier each warned over their own share."""
        result = _aarch64_capture({"tcp6_seq_show": _AARCH64_MODULE_SHOW}, proc_net=False)
        report_capture_specific(
            {"tcp6_seq_ops": {"module": "ipv6", "runtime_va": hex(_AARCH64_LINEAR_MAP)}},
            result.warnings,
            result.metadata,
        )
        result.metadata[PROC_NET_OBJECTS_KEY] = {"symbols": ["tcp6_seq_ops"]}
        result.warnings.append("an unrelated warning")
        _judge(result, {"tcp6_seq_ops": _AARCH64_LINEAR_MAP, "tcp6_seq_show": _AARCH64_MODULE_SHOW})
        assert _capture_warnings(result) == [
            "profile carries 1 capture-specific module addresses (tcp6_seq_show); "
            "valid for this capture only"
        ]
        assert "an unrelated warning" in result.warnings

    def test_a_dropped_vmlinux_name_leaves_the_proc_net_record(self) -> None:
        """A vmlinux ``*_seq_ops`` the tier adopted and the image check convicted."""
        result = _aarch64_capture({"tcp6_seq_show": _AARCH64_MODULE_SHOW})
        result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] = ["tcp6_seq_show", "udp_seq_ops"]
        kept = _judge(
            result, {"tcp6_seq_show": _AARCH64_MODULE_SHOW, "udp_seq_ops": _AARCH64_LINEAR_MAP}
        )
        assert kept == {"tcp6_seq_show": _AARCH64_MODULE_SHOW}
        assert result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] == ["tcp6_seq_show"]
        assert list(result.metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]) == ["tcp6_seq_show"]

    def test_image_symbol_in_the_proc_net_record_survives(self) -> None:
        result = _aarch64_capture({"tcp6_seq_show": _AARCH64_MODULE_SHOW})
        result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] = ["tcp6_seq_show", "udp_seq_ops"]
        _judge(
            result, {"tcp6_seq_show": _AARCH64_MODULE_SHOW, "udp_seq_ops": _AARCH64_IMAGE_SYMBOL}
        )
        assert result.metadata[PROC_NET_OBJECTS_KEY]["symbols"] == ["tcp6_seq_show", "udp_seq_ops"]
