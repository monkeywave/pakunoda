"""Unit tests for the small objects R251 (steps R1-R5) carved out of `synthesize_data_symbols`.

Each test drives one object directly; `test_data_symbols_registry` checks the
order the synthesis runs them in, and the existing synthesis tests check the
output is unchanged.
"""

from __future__ import annotations

import logging
import struct
from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.init_task import InitTaskResult
from pakunoda.symbol_synthesis import init_mm, namespaces
from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame
from pakunoda.symbol_synthesis.init_mm import (
    INIT_MM_NOT_IDENTIFIED_WARNING,
    INIT_MM_WITHDRAWN_WARNING,
    SWAPPER_PG_DIR_DECLINED_WARNING,
    SwapperPgDirStep,
    _expected_pgd_va,
    _file_init_mm_refusals,
    _MmlistGate,
    _MmlistReader,
    _MmOffsets,
    _PgdAnchors,
    _publish_swapper_pg_dir,
)
from pakunoda.symbol_synthesis.init_mm_scan import InitMmCandidate, _ScanSinks
from pakunoda.symbol_synthesis.namespaces import NetNamespaceListStep
from pakunoda.symbol_synthesis.phases import _Gaps, _TableEvidence, _walker_phase
from pakunoda.symbol_synthesis.pointer_chains import (
    NsproxyChain,
    adopt_one_hop_globals,
    recover_borrowed_init_mm,
    recover_init_files,
    recover_init_net,
)
from pakunoda.symbol_synthesis.readers import _PhysMemory
from pakunoda.symbol_synthesis.reporting import _Publication, _RefusalReporter
from pakunoda.symbol_synthesis.sources import DerivationSource, adopt_static_global
from pakunoda.symbol_synthesis.translation import (
    _image_translation,
    _ImageTranslation,
    _report_va_bits_conflict,
)
from tests.unit.test_pipeline_pointer_following import (
    _MM_PGD_OFF,
    _TASK_ACTIVE_MM_OFF,
    _TASK_FILES_OFF,
    _TASK_MM_OFF,
    _make_standard_btf_table,
    _StubDump,
)

_ARCH = X86_64Arch()
_IMAGE = 0xFFFF_FFFF_8000_0000
_WINDOW = (_IMAGE, _IMAGE + 0x4000_0000)
_TASK = 0x1000
_KVA = 0xFFFF_FFFF_8100_0000


def _memory(**words: int) -> _PhysMemory:
    """A 64 KiB dump holding the given little-endian words at ``p_<hex>`` offsets."""
    buf = bytearray(0x1_0000)
    for name, value in words.items():
        struct.pack_into("<Q", buf, int(name[2:], 16), value)
    return _PhysMemory(_StubDump(data=bytes(buf)), _ARCH)  # type: ignore[arg-type]


def _out(refusals: dict[str, str] | None = None) -> _Publication:
    return _Publication({}, _RefusalReporter(None, None, refusals), lambda va: va - 0x100)


# --- R1: _PhysMemory, adopt_static_global ----------------------------------------------


class TestPhysMemory:
    def test_a_kernel_pointer_reads_masked(self) -> None:
        assert _memory(p_10=_KVA).ptr(0x10) == _KVA

    @pytest.mark.parametrize("value", [0, 0x0000_7FFF_0000_1000])
    def test_null_and_user_pointers_are_none(self, value: int) -> None:
        assert _memory(p_10=value).ptr(0x10) is None

    def test_an_unreadable_address_is_none(self) -> None:
        assert _memory().ptr(0x2_0000) is None
        assert _memory().u32(0x2_0000) is None

    def test_u32_reads_any_value_including_zero(self) -> None:
        mem = _memory(p_20=0xFFFF_FFFF_0000_0007)
        assert mem.u32(0x20) == 7
        assert mem.u32(0x30) == 0


class TestAdoptStaticGlobal:
    def test_a_resident_source_is_published_de_shifted(self) -> None:
        out = _out()
        source = DerivationSource("init_task.fs", _KVA)
        assert adopt_static_global(out, _WINDOW, "init_fs", source) == source
        assert out.synthesized == {"init_fs": _KVA - 0x100}

    def test_an_off_image_source_is_refused_with_the_withheld_text(self) -> None:
        refusals: dict[str, str] = {}
        out = _out(refusals)
        resident = adopt_static_global(
            out,
            _WINDOW,
            "init_fs",
            DerivationSource("init_task.fs", 0x10),
            withheld="{symbol}|{source}|{silence}",
        )
        assert resident.va is None
        assert out.synthesized == {}
        assert refusals["init_fs"] == f"init_fs|init_task.fs|{resident.silence}"


# --- R2: pointer-chain anchor steps ---------------------------------------------------


class TestPointerChainAnchors:
    def test_init_files_is_published_from_task_files(self) -> None:
        out = _out()
        recover_init_files(
            _make_standard_btf_table(),
            _TASK,
            _memory(**{f"p_{_TASK + _TASK_FILES_OFF:x}": _KVA}),
            out,
        )
        assert out.synthesized == {"init_files": _KVA - 0x100}

    def test_active_mm_wins_over_mm(self) -> None:
        out = _out()
        mem = _memory(
            **{f"p_{_TASK + _TASK_ACTIVE_MM_OFF:x}": _KVA, f"p_{_TASK + _TASK_MM_OFF:x}": _KVA + 8}
        )
        assert recover_borrowed_init_mm(_make_standard_btf_table(), _TASK, mem, out) == _KVA
        assert out.synthesized == {"init_mm": _KVA - 0x100}

    def test_mm_is_the_fallback_and_nothing_reads_none(self) -> None:
        btf = _make_standard_btf_table()
        mem = _memory(**{f"p_{_TASK + _TASK_MM_OFF:x}": _KVA})
        assert recover_borrowed_init_mm(btf, _TASK, mem, _out()) == _KVA
        assert recover_borrowed_init_mm(btf, _TASK, _memory(), _out()) is None

    def test_init_net_without_btf_is_refused(self) -> None:
        refusals: dict[str, str] = {}
        chain = recover_init_net(
            _make_standard_btf_table(), _TASK, _memory(), lambda va: None, _out(refusals)
        )
        assert chain.init_net_va is None
        assert refusals == {"init_net": chain.init_net_refusal}

    def test_one_hop_globals_publish_in_order_and_hand_on_anchors(self) -> None:
        refusals: dict[str, str] = {}
        out = _out(refusals)
        chain = NsproxyChain(_KVA, "", _KVA + 0x40, "")
        anchors = adopt_one_hop_globals(
            _make_standard_btf_table(), _TASK, _memory(), chain, _WINDOW, out
        )
        assert list(out.synthesized) == ["init_nsproxy"]
        assert list(refusals) == ["init_fs", "init_cred"]
        assert anchors.nsproxy is chain
        assert anchors.init_net == DerivationSource("init_net", _KVA + 0x40, "")
        assert anchors.init_fs.va is None and anchors.init_cred.va is None


# --- R3: the init_mm / swapper_pg_dir step --------------------------------------------


def _image(translate: Any = None, window: tuple[int, int] | None = _WINDOW) -> _ImageTranslation:
    translator = MagicMock(va_bits=48)
    translator.translate.side_effect = translate or (lambda va: va - _IMAGE)
    return _ImageTranslation(translator, window, "6.1.0", None)


def _vmcoreinfo(**symbols: int) -> VMCoreinfoFacts:
    return VMCoreinfoFacts(
        osrelease="6.1.0",
        kernel_offset=0,
        symbols=symbols,
        numbers={},
        page_size=None,
        cross_validated=True,
        compared_symbols=1,
    )


class TestPgdAnchors:
    def test_hints_are_vmcoreinfo_then_the_unconfirmed_candidate(self) -> None:
        assert _PgdAnchors(None, 1, 2).hinted_anchors() == [
            ("vmcoreinfo swapper_pg_dir", 1),
            ("unconfirmed init_mm.pgd", 2),
        ]
        assert _PgdAnchors(5, None, None).hinted_anchors() == []

    def test_expected_pgd_is_re_shifted_vmcoreinfo(self) -> None:
        assert _expected_pgd_va(None, _ARCH, 0x1000) is None
        assert _expected_pgd_va(_vmcoreinfo(), _ARCH, 0x1000) is None
        assert _expected_pgd_va(_vmcoreinfo(swapper_pg_dir=_KVA), _ARCH, 0x1000) == _KVA + 0x1000

    def test_offsets_come_from_btf(self) -> None:
        offsets = _MmOffsets.of(_make_standard_btf_table(), 48)
        assert offsets == _MmOffsets(48, None, None, None)


class TestMmlistReader:
    def test_without_an_expected_pgd_the_translator_answers(self) -> None:
        image = _image()
        reader = _MmlistReader(_memory(p_10=_KVA), image.translator, MagicMock(), None, None)
        assert reader.ptr_at_va(_IMAGE + 0x10) == _KVA

    def test_the_self_tested_translator_is_built_once(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        tested = MagicMock(return_value=None)
        monkeypatch.setattr(init_mm, "_self_tested_translator", tested)
        image = _image(translate=lambda va: None)
        reader = _MmlistReader(_memory(), image.translator, MagicMock(), _KVA, None)
        assert reader.ptr_at_va(_KVA) is None
        assert reader.ptr_at_va(_KVA) is None
        assert tested.call_count == 1


class TestMmlistGate:
    def test_reads_through_the_measured_walker(self, monkeypatch: pytest.MonkeyPatch) -> None:
        heads = MagicMock(return_value=True)
        monkeypatch.setattr(init_mm, "_mm_heads_own_list", heads)
        measured = MagicMock()
        monkeypatch.setattr(init_mm, "_with_measured_walker", MagicMock(return_value=measured))
        mem, candidate = _memory(), InitMmCandidate(mm_va=_KVA, pgd_va=_KVA, distance=0)
        assert _MmlistGate(0x30, mem, MagicMock(), MagicMock()).heads_own_list(
            candidate, MagicMock()
        )
        assert heads.call_args.args == (candidate, 0x30, mem.dump, _ARCH, measured.translate)


class TestInitMmRefusals:
    def test_a_borrowed_init_mm_is_withdrawn_after_the_pgd_refusal(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        refusals: dict[str, str] = {}
        out = _out(refusals)
        out.synthesized["init_mm"] = 0x1234
        with caplog.at_level(logging.WARNING, logger="pakunoda.data_symbols"):
            _file_init_mm_refusals("cause", out)
        assert refusals == {
            "swapper_pg_dir": SWAPPER_PG_DIR_DECLINED_WARNING.format("cause"),
            "init_mm": INIT_MM_WITHDRAWN_WARNING.format(0x1234),
        }
        assert "init_mm" not in out.synthesized
        assert "Withdrawing init_mm=0x1234" in caplog.text

    def test_nothing_borrowed_is_refused_with_the_scan_cause(self) -> None:
        refusals: dict[str, str] = {}
        _file_init_mm_refusals("cause", _out(refusals))
        assert refusals["init_mm"] == INIT_MM_NOT_IDENTIFIED_WARNING.format("cause")

    def test_swapper_pg_dir_is_published_only_when_identified(self) -> None:
        out = _out()
        _publish_swapper_pg_dir(None, out)
        assert out.synthesized == {}
        _publish_swapper_pg_dir(_KVA, out)
        assert out.synthesized == {"swapper_pg_dir": _KVA - 0x100}


def _step(mem: _PhysMemory, image: _ImageTranslation, borrowed: int | None) -> SwapperPgDirStep:
    init_task = InitTaskResult(va=_IMAGE + _TASK, phys=_TASK, va_to_pa_delta=_IMAGE)
    return SwapperPgDirStep(
        mem.dump,
        _ARCH,
        init_task,
        _make_standard_btf_table(),
        mem,  # type: ignore[arg-type]
        image,
        0,
        None,
        borrowed,
    )


class TestSwapperPgDirStep:
    def test_an_image_resident_borrowed_pgd_is_the_root(self) -> None:
        out = _out()
        mem = _memory(**{f"p_{0x2000 + _MM_PGD_OFF:x}": _KVA})
        anchors = _step(mem, _image(), _IMAGE + 0x2000).run(out)
        assert anchors == _PgdAnchors(_KVA, None, None)
        assert out.synthesized == {"swapper_pg_dir": _KVA - 0x100}

    def test_a_confirmed_scan_overwrites_the_borrowed_slot(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        found = InitMmCandidate(mm_va=_KVA + 0x500, pgd_va=_KVA, distance=0, confirmed=True)
        monkeypatch.setattr(init_mm, "_scan_for_init_mm", MagicMock(return_value=found))
        out = _out()
        out.synthesized.update({"init_files": 1, "init_mm": 2})
        anchors = _step(_memory(), _image(), _IMAGE + 0x2000).run(out)
        assert anchors == _PgdAnchors(_KVA, None, None)
        assert list(out.synthesized.items()) == [
            ("init_files", 1),
            ("init_mm", _KVA + 0x400),
            ("swapper_pg_dir", _KVA - 0x100),
        ]

    def test_an_unconfirmed_candidate_becomes_the_hint(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ranked = InitMmCandidate(mm_va=_KVA + 0x500, pgd_va=_KVA, distance=0)

        def scan(*_a: Any, sinks: _ScanSinks, **_k: Any) -> InitMmCandidate:
            assert sinks.refusals is not None
            sinks.refusals.append("ranked only")
            return ranked

        monkeypatch.setattr(init_mm, "_scan_for_init_mm", scan)
        monkeypatch.setattr(init_mm, "_confirm_init_mm_by_walker", MagicMock(return_value=None))
        refusals: dict[str, str] = {}
        anchors = _step(_memory(), _image(), None).run(_out(refusals))
        assert anchors == _PgdAnchors(None, None, _KVA)
        assert list(refusals) == ["swapper_pg_dir", "init_mm"]


# --- R4/R5: the walker phase, the namespace step, the gap views -----------------------


class TestImageTranslation:
    def test_the_release_window_and_page_size_are_settled_once(self) -> None:
        facts = TranslationFacts(vmcoreinfo=_vmcoreinfo(), kernel_version=None)
        mem = _memory()
        init_task = InitTaskResult(va=_IMAGE + _TASK, phys=_TASK, va_to_pa_delta=_IMAGE)
        image = _image_translation(
            mem.dump,
            _ARCH,
            init_task,
            _KaslrFrame(_ARCH, 0),  # type: ignore[arg-type]
            facts,
            None,
        )
        assert image.release == "6.1.0"
        assert image.page_size is None
        assert image.image_window == _ARCH.runtime_kernel_image_va_range(
            0, va_bits=image.translator.va_bits, kernel_version="6.1.0"
        )

    def test_a_width_conflict_is_logged_and_sunk(self, caplog: pytest.LogCaptureFixture) -> None:
        sink: list[str] = []
        with caplog.at_level(logging.WARNING, logger="pakunoda.data_symbols"):
            _report_va_bits_conflict(MagicMock(va_bits_conflict_warning="clash"), sink)
            _report_va_bits_conflict(MagicMock(va_bits_conflict_warning=None), sink)
        assert sink == ["clash"]
        assert caplog.messages == ["clash"]


class TestWalkerPhase:
    def test_without_an_anchor_the_translator_is_unchanged_and_text_unmeasured(self) -> None:
        translator = MagicMock(walker=None)
        translator.walk_anchor_format.return_value = None
        mem = _memory()
        init_task = InitTaskResult(va=_IMAGE + _TASK, phys=_TASK, va_to_pa_delta=_IMAGE)
        walking = _walker_phase(
            mem.dump,
            _ARCH,
            init_task,
            translator,  # type: ignore[arg-type]
            _PgdAnchors(None, None, None),
            None,
            _KaslrFrame(_ARCH, 0),
            _TableEvidence(None, None, None),
        )
        assert walking.translator is translator
        assert walking.text_extent() is None


class TestNetNamespaceListStep:
    def test_run_calls_the_recovery_by_its_global_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recovery = MagicMock()
        monkeypatch.setattr(namespaces, "_recover_net_namespace_list_step", recovery)
        source = DerivationSource("init_net", _KVA)
        translator, out = MagicMock(), _out()
        NetNamespaceListStep(source, MagicMock(), _memory(), translator).run(out)
        args = recovery.call_args.args
        assert (args[0], args[3], args[4]) == (source, translator, out)
        assert NetNamespaceListStep.name == "net_namespace_list"


class TestGaps:
    def test_each_view_follows_its_own_force_flag(self) -> None:
        symbols = {"a": 1}
        assert _Gaps(None, False, False).static() is None
        assert _Gaps(symbols, True, False).proc_net() is None
        assert list(_Gaps(symbols, True, False).timekeeping() or ()) == ["a"]
        assert _Gaps(symbols, False, True).timekeeping() is None
        assert _Gaps(symbols, False, True).static() is None
        assert list(_Gaps(symbols, False, False).proc_net() or ()) == ["a"]
