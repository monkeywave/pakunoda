"""R249-A fixes in `data_symbols`: four gates that refused or stayed silent wrongly.

1. ``iomem_resource``'s children derivation read child names through a 64-byte
   window, so a device-tree name of 65 bytes (Pixel 7) broke it.
2. The /proc/net symbol-start test ran against an export-only table under
   ``CONFIG_KALLSYMS=n`` and refused every static callback.
3. `_end_is_marked` accepted a symbol on the first word past the window
   `_next_object` inspects.
4. ``vdso_mapping`` went missing with no refusal when the end step stood down
   or published the marker.

Built on the fixtures of `test_data_symbols_carved_symbols` and
`test_r242_wiring`, so every address is a literal of those images.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.sys_call_table_end import (
    MAX_PADDING_WORDS,
    PAKUNODA_SYS_CALL_TABLE_END,
    VDSO_MAPPING,
)
from pakunoda.symbol_synthesis import table_end
from pakunoda.symbol_synthesis.code_reads import (
    _TEXT_TIER_MIN_UNEXPORTED,
    _text_symbol_starts,
    _TextSymbolStarts,
)
from pakunoda.symbol_synthesis.frames import _KaslrFrame
from pakunoda.symbol_synthesis.iomem import _IOMEM_CHILD_NAME_MAX
from pakunoda.symbol_synthesis.proc_net import _proc_net_inputs
from pakunoda.symbol_synthesis.reporting import _RefusalReporter
from pakunoda.symbol_synthesis.table_end import (
    VDSO_MAPPING_END_MARKED_REFUSAL,
    VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL,
    _end_is_marked,
    _end_marker,
    _recover_sys_call_table_end_step,
    _TableEndInputs,
)
from tests.unit import test_data_symbols_carved_symbols as carved
from tests.unit import test_r242_wiring as wiring

_ARCH = X86_64Arch()
_SHIFT = wiring._SHIFT
_FRAME = _KaslrFrame(_ARCH, _SHIFT)


# --- 1. iomem_resource children with long device-tree names -----------------------------


def _named_tree(name: bytes) -> Any:
    return carved._tree([carved._ROOT_VA, carved._ROOT_VA], names=name + b"\x00")


class TestIomemChildNameLength:
    _PIXEL7_NAME = b"1a4f1300.dcphy_m0s4s4s4s4s4_csi0 dcphy_m0s4s4s4s4s4_csi0@1A4F1300"

    def test_the_pixel7_name_is_65_bytes(self) -> None:
        assert len(self._PIXEL7_NAME) == 65

    def test_a_65_byte_name_counts_as_a_child(self) -> None:
        source = carved._children(_named_tree(self._PIXEL7_NAME))
        assert source.va == carved._ROOT_VA

    def test_a_short_name_still_counts(self) -> None:
        assert carved._children(_named_tree(b"System RAM")).va == carved._ROOT_VA

    def test_a_name_without_nul_inside_the_cap_is_still_refused(self) -> None:
        source = carved._children(_named_tree(b"x" * _IOMEM_CHILD_NAME_MAX))
        assert source.va is None
        assert "printable" in source.silence

    def test_an_unprintable_long_name_is_still_refused(self) -> None:
        source = carved._children(_named_tree(b"\x01" * 70))
        assert source.va is None
        assert "printable" in source.silence


# --- 2. /proc/net symbol-start test vs an export-only table -----------------------------

_TEXT_LOW = 0xFFFF_FFFF_8100_0000
_TEXT_HIGH = 0xFFFF_FFFF_8200_0000


def _is_text(va: int) -> bool:
    return _TEXT_LOW <= va < _TEXT_HIGH


def _text_links(count: int, start: int = 0x10) -> dict[str, int]:
    """*count* link-frame text symbols, 16 bytes apart."""
    base = _TEXT_LOW - _SHIFT
    return {f"fn_{i}": base + (start + i) * 16 for i in range(count)}


def _runtime(links: dict[str, int]) -> tuple[int, ...]:
    return tuple(_FRAME.reshift(va) for va in links.values())


class TestTextSymbolStarts:
    def test_no_table_no_test(self) -> None:
        assert _text_symbol_starts(None, _FRAME, _is_text, None) is None

    def test_an_export_only_table_has_no_test(self) -> None:
        exports = _text_links(2000)
        table = {**exports, "_stext": _TEXT_LOW - _SHIFT, "_etext": _TEXT_HIGH - _SHIFT}
        assert _text_symbol_starts(table, _FRAME, _is_text, _runtime(exports)) is None

    def test_a_text_tier_keeps_the_test(self) -> None:
        exports = _text_links(100)
        statics = _text_links(_TEXT_TIER_MIN_UNEXPORTED, start=1000)
        starts = _text_symbol_starts({**exports, **statics}, _FRAME, _is_text, _runtime(exports))
        assert isinstance(starts, _TextSymbolStarts)
        assert _FRAME.reshift(statics["fn_0"]) in starts
        assert _FRAME.reshift(statics["fn_0"]) + 1 not in starts

    def test_one_short_of_the_bound_has_no_test(self) -> None:
        statics = _text_links(_TEXT_TIER_MIN_UNEXPORTED - 1)
        assert _text_symbol_starts(statics, _FRAME, _is_text, ()) is None

    def test_without_a_carve_a_full_table_keeps_the_test(self) -> None:
        table = _text_links(_TEXT_TIER_MIN_UNEXPORTED * 4)
        assert _text_symbol_starts(table, _FRAME, _is_text, None) is not None

    def test_without_a_carve_even_a_small_table_keeps_the_test(self) -> None:
        assert _text_symbol_starts(_text_links(3), _FRAME, _is_text, None) is not None

    def test_data_symbols_are_not_counted(self) -> None:
        data = {f"d_{i}": _TEXT_HIGH - _SHIFT + 64 * i for i in range(1000)}
        assert _text_symbol_starts(data, _FRAME, _is_text, ()) is None


class TestProcNetInputsWiring:
    def _inputs(self, table: dict[str, int], exports: tuple[int, ...] | None) -> Any:
        return _proc_net_inputs(
            MagicMock(),
            MagicMock(arch=_ARCH),
            lambda _va: True,
            table,
            _FRAME,
            None,
            ksymtab_values=exports,
        )

    def test_kallsyms_n_drops_the_start_test(self) -> None:
        exports = _text_links(500)
        assert self._inputs(exports, _runtime(exports)).text_symbol_starts is None

    def test_a_kallsyms_table_keeps_it(self) -> None:
        exports = _text_links(100)
        table = {**exports, **_text_links(1000, start=5000)}
        inputs = self._inputs(table, _runtime(exports))
        assert inputs.text_symbol_starts is not None

    def test_the_default_keeps_the_previous_behaviour(self) -> None:
        inputs = _proc_net_inputs(
            MagicMock(),
            MagicMock(arch=_ARCH),
            lambda _va: True,
            _text_links(3),
            _FRAME,
            None,
        )
        assert inputs.text_symbol_starts is not None


# --- 3. the end-of-table window matches `_next_object` ---------------------------------

_TABLE = wiring._TABLE_LINK
_NR = wiring._NR
_LIMIT = (_NR + MAX_PADDING_WORDS) * 8


class TestEndIsMarked:
    @pytest.mark.parametrize(
        ("offset", "marked"),
        [
            (0, False),
            (8, True),
            (_NR * 8, True),
            (_LIMIT - 8, True),
            (_LIMIT - 1, True),
            (_LIMIT, False),
            (_LIMIT + 1, False),
        ],
    )
    def test_the_window_is_the_words_next_object_inspects(
        self,
        offset: int,
        marked: bool,
    ) -> None:
        assert _end_is_marked(_TABLE, _NR, 8, [_TABLE + offset]) is marked

    def test_vvar_mapping_on_slot_nr_plus_4_does_not_mark_the_end(self) -> None:
        assert _end_marker(_TABLE, _NR, 8, {"vvar_mapping": _TABLE + _LIMIT}) is None

    def test_the_lowest_marking_symbol_is_named(self) -> None:
        emitted = {"b": _TABLE + (_NR + 2) * 8, "a": _TABLE + _NR * 8, "z": _TABLE - 8}
        assert _end_marker(_TABLE, _NR, 8, emitted) == "a"


# --- 4. vdso_mapping is refused, not silently missing -----------------------------------


def _run_end_step(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    end: tuple[str, int] | None,
    reason: str = "",
) -> tuple[MagicMock, dict[str, int], dict[str, str]]:
    monkeypatch.setattr(table_end, "measure_table_length", MagicMock(return_value=_NR))
    recover = MagicMock(return_value=(end, reason))
    monkeypatch.setattr(table_end, "recover_sys_call_table_end", recover)
    refusals: dict[str, str] = {}
    synthesized = {"sys_call_table": _TABLE}
    _recover_sys_call_table_end_step(
        wiring._inputs(),
        _TableEndInputs(MagicMock(), lambda: None, _FRAME),
        symbols,
        synthesized,
        {},
        _RefusalReporter(refusal_sink=refusals),
    )
    return recover, synthesized, refusals


class TestVdsoMappingRefusal:
    def test_a_marked_end_names_its_marker(self, monkeypatch: pytest.MonkeyPatch) -> None:
        marked = {**wiring._TEXT, "vvar_mapping": _TABLE + (_NR + 1) * 8}
        recover, synthesized, refusals = _run_end_step(monkeypatch, marked, None)
        assert recover.call_count == 0
        assert synthesized == {"sys_call_table": _TABLE}
        assert refusals == {
            VDSO_MAPPING: VDSO_MAPPING_END_MARKED_REFUSAL.format(marker="vvar_mapping")
        }

    def test_vdso_mapping_marking_the_end_is_not_refused(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        marked = {**wiring._TEXT, VDSO_MAPPING: _TABLE + _NR * 8}
        _, _, refusals = _run_end_step(monkeypatch, marked, None)
        assert refusals == {}

    def test_the_marker_instead_of_vdso_mapping_is_refused(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, synthesized, refusals = _run_end_step(
            monkeypatch, dict(wiring._TEXT), (PAKUNODA_SYS_CALL_TABLE_END, 0xFFFF_FFFF_8240_1130)
        )
        assert PAKUNODA_SYS_CALL_TABLE_END in synthesized
        assert refusals == {VDSO_MAPPING: VDSO_MAPPING_NOT_NEXT_OBJECT_REFUSAL}

    def test_a_refused_end_passes_its_reason_on(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, synthesized, refusals = _run_end_step(
            monkeypatch, dict(wiring._TEXT), None, reason="refused: no NR"
        )
        assert set(synthesized) == {"sys_call_table"}
        assert refusals == {VDSO_MAPPING: "refused: no NR"}

    def test_a_published_vdso_mapping_is_not_refused(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, synthesized, refusals = _run_end_step(
            monkeypatch, dict(wiring._TEXT), (VDSO_MAPPING, 0xFFFF_FFFF_8240_1140)
        )
        assert VDSO_MAPPING in synthesized
        assert refusals == {}

    def test_a_kallsyms_named_table_files_nothing(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, _, refusals = _run_end_step(
            monkeypatch, {**wiring._TEXT, "sys_call_table": _TABLE}, None
        )
        assert refusals == {}

    def test_vvar_on_the_window_edge_lets_the_step_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        edge = {**wiring._TEXT, "vvar_mapping": _TABLE + _LIMIT}
        recover, synthesized, refusals = _run_end_step(
            monkeypatch, edge, (VDSO_MAPPING, 0xFFFF_FFFF_8240_1140)
        )
        assert recover.call_count == 1
        assert VDSO_MAPPING in synthesized
        assert refusals == {}
