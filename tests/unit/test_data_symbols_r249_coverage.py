"""R249 paths in `data_symbols` that no earlier test reached.

1. `_RefusalReporter.supersede` -- taking a refusal back out of both sinks.
2. `_self_tested_translator` -- a walker kept only when it self-tests.
3. `_mm_heads_own_list` -- the ``mmlist`` gate read through a translator.
4. `_recover_sockfs_ops_step` -- gap-only, and superseding an earlier refusal.
5. The ``mmlist`` neighbour reader `synthesize_data_symbols` hands the scan.

Built on the fixtures of `test_data_symbols_walker`, `test_r242_wiring` and
`test_data_symbols_reporting`, so every address is a literal of those images.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.init_task import InitTaskResult
from pakunoda.recovery.sockfs_ops import SOCKET_FILE_OPS, SOCKFS_DENTRY_OPERATIONS
from pakunoda.symbol_synthesis import init_mm, superblocks
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.init_mm import _mm_heads_own_list
from pakunoda.symbol_synthesis.init_mm_scan import _INIT_MM_SCAN_RADIUS, InitMmCandidate
from pakunoda.symbol_synthesis.reporting import _Publication, _RefusalReporter
from pakunoda.symbol_synthesis.superblocks import _recover_sockfs_ops_step
from pakunoda.symbol_synthesis.translation import _self_tested_translator
from tests.unit import test_data_symbols_walker as walker_fixtures
from tests.unit import test_r242_wiring as wiring
from tests.unit.test_pipeline_pointer_following import _make_standard_btf_table, _StubDump

if TYPE_CHECKING:
    import pytest

_X86 = X86_64Arch()

# --- 1. _RefusalReporter.supersede ------------------------------------------------------


def _reporter() -> tuple[_RefusalReporter, list[str], dict[str, str]]:
    warnings: list[str] = []
    refusals: dict[str, str] = {}
    return _RefusalReporter(warning_sink=warnings, refusal_sink=refusals), warnings, refusals


class TestSupersede:
    def test_takes_the_refusal_out_of_both_sinks(self) -> None:
        reporter, warnings, refusals = _reporter()
        reporter.refuse("a", "a refused")
        reporter.supersede("a")
        assert warnings == []
        assert refusals == {}

    def test_leaves_other_names_alone(self) -> None:
        reporter, warnings, refusals = _reporter()
        reporter.refuse("a", "a refused")
        reporter.refuse("b", "b refused")
        reporter.supersede("a")
        assert warnings == ["b refused"]
        assert refusals == {"b": "b refused"}

    def test_removes_every_line_filed_for_the_name(self) -> None:
        reporter, warnings, _ = _reporter()
        reporter.refuse("a", "first")
        reporter.refuse("a", "second")
        reporter.supersede("a")
        assert warnings == []

    def test_the_name_is_unexplained_again_afterwards(self) -> None:
        reporter, _, refusals = _reporter()
        reporter.refuse("a", "a refused")
        reporter.supersede("a")
        reporter.refuse_if_unexplained("a", "backstop")
        assert refusals == {"a": "backstop"}

    def test_a_name_never_filed_is_a_no_op(self) -> None:
        reporter, warnings, refusals = _reporter()
        reporter.refuse("b", "b refused")
        reporter.supersede("a")
        assert warnings == ["b refused"]
        assert refusals == {"b": "b refused"}

    def test_without_sinks_it_does_not_raise(self) -> None:
        reporter = _RefusalReporter()
        reporter.refuse("a", "a refused")
        reporter.supersede("a")
        reporter.refuse_if_unexplained("a", "backstop")

    def test_a_line_already_gone_from_the_warning_sink_is_tolerated(self) -> None:
        reporter, warnings, refusals = _reporter()
        reporter.refuse("a", "a refused")
        warnings.clear()
        reporter.supersede("a")
        assert warnings == []
        assert refusals == {}

    def test_an_unwanted_name_only_leaves_the_diagnostic_channel(self) -> None:
        warnings: list[str] = []
        refusals: dict[str, str] = {}
        reporter = _RefusalReporter(
            warning_sink=warnings,
            refusal_sink=refusals,
            needed={"other"},
        )
        reporter.refuse("a", "a refused")
        assert warnings == []
        reporter.supersede("a")
        assert refusals == {}


# --- 2. _self_tested_translator ---------------------------------------------------------


class TestSelfTestedTranslator:
    def test_a_walker_that_self_tests_is_kept(self) -> None:
        walking = _self_tested_translator(
            walker_fixtures._map_init_task(),  # type: ignore[arg-type]
            walker_fixtures._translator(),
            walker_fixtures._INIT_TASK,
            walker_fixtures._SWAPPER_PG_DIR_VA,
            AArch64Arch(),
            None,
        )
        assert walking is not None
        assert walking.walker is not None
        assert walking.translate(walker_fixtures._INIT_TASK_VA) == (walker_fixtures._INIT_TASK_PHYS)

    def test_a_walker_that_fails_its_self_test_is_none(self) -> None:
        wrong_leaf = walker_fixtures._REAL_LEAF_PHYS + 0x2000
        walking = _self_tested_translator(
            walker_fixtures._map_init_task(leaf_phys=wrong_leaf),  # type: ignore[arg-type]
            walker_fixtures._translator(),
            walker_fixtures._INIT_TASK,
            walker_fixtures._SWAPPER_PG_DIR_VA,
            AArch64Arch(),
            None,
        )
        assert walking is None


# --- 3. _mm_heads_own_list --------------------------------------------------------------

_MM_VA = 0xFFFF_FFFF_8260_0000
_MMLIST_OFF = 0x40
_NODE = _MM_VA + _MMLIST_OFF
_NEIGHBOUR = 0xFFFF_8880_0123_4000
_PHYS_BASE = 0x10_0000


class _PtrDump:
    """Pointers by physical address; anything else raises like a hole."""

    def __init__(self, words: dict[int, int]) -> None:
        self._words = words

    def read(self, phys: int, size: int) -> bytes:
        if phys not in self._words:
            raise OSError(f"no bytes at {phys:#x}")
        return struct.pack("<Q", self._words[phys])[:size]


def _translate(va: int) -> int | None:
    """A toy translation: the two VAs the gate reads, each to its own page."""
    table = {_NODE: _PHYS_BASE, _NEIGHBOUR + 8: _PHYS_BASE + 0x1000}
    return table.get(va)


def _heads(words: dict[int, int], mmlist_off: int | None = _MMLIST_OFF) -> bool:
    candidate = InitMmCandidate(mm_va=_MM_VA, pgd_va=0, distance=0, confirmed=False)
    return _mm_heads_own_list(
        candidate,
        mmlist_off,
        _PtrDump(words),
        _X86,
        _translate,  # type: ignore[arg-type]
    )


class TestMmHeadsOwnList:
    def test_without_the_offset_the_gate_passes(self) -> None:
        assert _heads({}, mmlist_off=None)

    def test_an_empty_head_points_at_itself(self) -> None:
        assert _heads({_PHYS_BASE: _NODE})

    def test_a_linked_head_is_reached_back_through_its_neighbour(self) -> None:
        assert _heads({_PHYS_BASE: _NEIGHBOUR, _PHYS_BASE + 0x1000: _NODE})

    def test_the_tboot_shape_is_rejected(self) -> None:
        assert not _heads({_PHYS_BASE: _NEIGHBOUR, _PHYS_BASE + 0x1000: _NODE + 0x1000})

    def test_an_untranslatable_head_fails_closed(self) -> None:
        candidate = InitMmCandidate(mm_va=_MM_VA, pgd_va=0, distance=0, confirmed=False)
        assert not _mm_heads_own_list(
            candidate,
            _MMLIST_OFF,
            _PtrDump({}),
            _X86,
            lambda _va: None,  # type: ignore[arg-type]
        )

    def test_an_unreadable_head_fails_closed(self) -> None:
        assert not _heads({})

    def test_an_untranslatable_neighbour_fails_closed(self) -> None:
        unmapped = 0xFFFF_8880_0999_0000
        assert not _heads({_PHYS_BASE: unmapped})


# --- 4. _recover_sockfs_ops_step --------------------------------------------------------

_SOCKFS_VA = 0xFFFF_FFFF_8232_16A0


def _publication(reporter: _RefusalReporter) -> _Publication:
    return _Publication(synthesized={}, reporter=reporter, de_shift=lambda va: va - wiring._SHIFT)


def _step(
    symbols: dict[str, int] | None,
    out: _Publication,
    recover: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(superblocks, "recover_sockfs_ops", recover)
    _recover_sockfs_ops_step(symbols, wiring._inputs(), lambda _va: True, lambda va: va, out)


class TestRecoverSockfsOpsStep:
    def test_nothing_wanted_returns_before_recovering(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=({}, {}))
        known = {SOCKET_FILE_OPS: 1, SOCKFS_DENTRY_OPERATIONS: 2}
        out = _publication(_RefusalReporter())
        _step(known, out, recover, monkeypatch)
        assert recover.call_count == 0
        assert out.synthesized == {}

    def test_a_name_already_synthesized_is_not_wanted(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=({}, {}))
        out = _publication(_RefusalReporter())
        out.synthesized[SOCKET_FILE_OPS] = 1
        _step({SOCKFS_DENTRY_OPERATIONS: 2}, out, recover, monkeypatch)
        assert recover.call_count == 0

    def test_a_recovered_name_supersedes_the_earlier_refusal(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        reporter, warnings, refusals = _reporter()
        reporter.refuse(SOCKET_FILE_OPS, "fingerprint refused")
        reporter.refuse(SOCKFS_DENTRY_OPERATIONS, "fingerprint refused dentry")
        recover = MagicMock(
            return_value=(
                {SOCKET_FILE_OPS: _SOCKFS_VA},
                {SOCKFS_DENTRY_OPERATIONS: "superblock refused"},
            )
        )
        out = _publication(reporter)
        _step(None, out, recover, monkeypatch)
        assert out.synthesized == {SOCKET_FILE_OPS: _SOCKFS_VA - wiring._SHIFT}
        assert SOCKET_FILE_OPS not in refusals
        assert "fingerprint refused" not in warnings
        # Its own refusal never overwrites an earlier one.
        assert refusals[SOCKFS_DENTRY_OPERATIONS] == "fingerprint refused dentry"

    def test_its_own_refusal_fills_a_name_nothing_explained(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        reporter, _, refusals = _reporter()
        recover = MagicMock(return_value=({}, {SOCKET_FILE_OPS: "superblock refused"}))
        _step(None, _publication(reporter), recover, monkeypatch)
        assert refusals == {SOCKET_FILE_OPS: "superblock refused"}

    def test_the_published_super_blocks_head_is_reshifted(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=({}, {}))
        monkeypatch.setattr(superblocks, "recover_sockfs_ops", recover)
        _recover_sockfs_ops_step(
            {"super_blocks": 0x1000},
            wiring._inputs(),
            lambda _va: True,
            lambda va: va + 0x10,
            _publication(_RefusalReporter()),
        )
        assert recover.call_args.kwargs["super_blocks_head"] == 0x1010
        assert recover.call_args.kwargs["wanted"] == {SOCKET_FILE_OPS, SOCKFS_DENTRY_OPERATIONS}

    def test_found_names_outside_wanted_are_ignored(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=({SOCKET_FILE_OPS: _SOCKFS_VA, "other": 5}, {}))
        out = _publication(_RefusalReporter())
        _step({SOCKFS_DENTRY_OPERATIONS: 2}, out, recover, monkeypatch)
        assert out.synthesized == {SOCKET_FILE_OPS: _SOCKFS_VA - wiring._SHIFT}


# --- 5. the mmlist neighbour reader synthesize_data_symbols hands the scan -------------

_DELTA = 0xFFFF_FFFF_8000_0000
_INIT_TASK_PHYS = 0x0200_0000
_PUBLISHED_PGD = 0xFFFF_FFFF_8200_0000
_PROBE_VA = _DELTA + _INIT_TASK_PHYS


def _synthesize_with_probe(
    vmcoreinfo: VMCoreinfoFacts | None,
    monkeypatch: pytest.MonkeyPatch,
) -> list[int | None]:
    """Run the synthesis with a scan that only reads one pointer through its reader."""
    read: list[int | None] = []

    def fake_scan(
        *_args: Any,
        read_ptr_at_va: Any = None,
        sinks: Any = None,
        **_kwargs: Any,
    ) -> None:
        read.append(read_ptr_at_va(_PROBE_VA))
        read.append(read_ptr_at_va(_PROBE_VA))  # the translator is built once
        sinks.refusals.append("probe scan declined")
        return None

    monkeypatch.setattr(init_mm, "_scan_for_init_mm", fake_scan)
    buf = bytearray(_INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 0x10_0000)
    struct.pack_into("<Q", buf, _INIT_TASK_PHYS, 0xFFFF_8880_0000_1234)
    synthesize_data_symbols(
        _StubDump(data=bytes(buf)),
        _X86,  # type: ignore[arg-type]
        InitTaskResult(va=_PROBE_VA, phys=_INIT_TASK_PHYS, va_to_pa_delta=_DELTA),
        0,
        _make_standard_btf_table(),
        vmcoreinfo=vmcoreinfo,
        refusal_sink={},
    )
    return read


def _vmcoreinfo() -> VMCoreinfoFacts:
    return VMCoreinfoFacts(
        osrelease="6.1.0-test",
        kernel_offset=0,
        symbols={"swapper_pg_dir": _PUBLISHED_PGD},
        numbers={},
        page_size=None,
        cross_validated=True,
        compared_symbols=1,
    )


class TestMmlistNeighbourReader:
    def test_without_vmcoreinfo_the_arithmetic_translation_reads(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        tested = MagicMock()
        monkeypatch.setattr(init_mm, "_self_tested_translator", tested)
        assert _synthesize_with_probe(None, monkeypatch) == [0xFFFF_8880_0000_1234] * 2
        assert tested.call_count == 0

    def test_a_walker_that_fails_falls_back_to_the_translator(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        tested = MagicMock(return_value=None)
        monkeypatch.setattr(init_mm, "_self_tested_translator", tested)
        assert _synthesize_with_probe(_vmcoreinfo(), monkeypatch) == [0xFFFF_8880_0000_1234] * 2
        assert tested.call_count == 1
        assert tested.call_args.args[3] == _PUBLISHED_PGD

    def test_a_self_tested_walker_answers_the_read(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        walking = MagicMock()
        walking.translate.return_value = None
        monkeypatch.setattr(
            init_mm,
            "_self_tested_translator",
            MagicMock(return_value=walking),
        )
        assert _synthesize_with_probe(_vmcoreinfo(), monkeypatch) == [None, None]
        walking.translate.assert_called_with(_PROBE_VA)
