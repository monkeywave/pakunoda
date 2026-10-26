"""Tests for the optional compat rows of the name-free ``sys_call_table`` validator.

``ia32_sys_call_table`` and ``x32_sys_call_table`` share the native table's
stub N, so every synthetic image here puts native, ia32, x32 and arm64-compat
shaped tables side by side with **one** N and one table length where the
decoy demands it. What is pinned down: each table is found only by its own
row, a table the kernel lacks is neither invented nor refused, and an
optional row never opens the name-free route on its own.
"""

from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from pakunoda.recovery import sys_call_table_name_free as name_free
from pakunoda.recovery.fingerprints import (
    NEVER_ASSIGNED_SIGNATURES,
    NI_IA32_SYS_CALL_TABLE,
    NI_SYS_CALL_TABLE_AARCH64,
    NI_SYS_CALL_TABLE_X86_64,
    NI_X32_SYS_CALL_TABLE,
    slot_set,
)
from pakunoda.recovery.sys_call_table_name_free import (
    NameFreeInputs,
    _min_run,
    _resolve_rows,
    _stub_runs,
    _Words,
    recover_never_assigned,
    with_name_free_tables,
)
from pakunoda.recovery.text_extent import TextExtent
from tests.unit.recovery.synthetic_sys_call_table import (
    arm_image,
    ia32_table,
    native_x86_table,
    small_window,  # noqa: F401 (autouse)
    x32_table,
    x86_image,
)

#: Measured slot sets of the tables that have no row of their own.
_COMPAT_NI = slot_set(
    "7,13,17-18,22,25,27-28,30-32,35,44,48,53,56,58-59,68-69,76,82,84,89-90,98,"
    "101-102,109-110,112-113,117,123,127,130,134,137,149,166-167,169,188-189,"
    "222-223,254-255,313,402,415,447",
)


# ---------------------------------------------------------------------------
# The rows are measured data
# ---------------------------------------------------------------------------


class TestRows:
    def test_ia32_counts_by_generation(self) -> None:
        assert len(NI_IA32_SYS_CALL_TABLE.pinned_at((5, 4))) == 31
        assert NI_IA32_SYS_CALL_TABLE.pinned_at((5, 10)) - NI_IA32_SYS_CALL_TABLE.pinned_at(
            (5, 4)
        ) == {149}

    def test_x32_pins_every_native_hole_and_the_x32_only_ones(self) -> None:
        x32 = NI_X32_SYS_CALL_TABLE.pinned_at((5, 10))
        assert len(x32) == 140
        assert NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 10)) <= x32
        assert set(NI_SYS_CALL_TABLE_X86_64.native_only) <= x32
        assert 335 not in x32 and max(x32) < 436

    def test_compat_rows_are_optional_and_the_native_ones_are_not(self) -> None:
        optional = {row.symbol for row in NEVER_ASSIGNED_SIGNATURES if row.optional}
        assert optional == {"ia32_sys_call_table", "x32_sys_call_table"}
        assert not NI_SYS_CALL_TABLE_X86_64.optional
        assert not NI_SYS_CALL_TABLE_AARCH64.optional

    def test_arm64_compat_has_no_row(self) -> None:
        assert "compat_sys_call_table" not in {row.symbol for row in NEVER_ASSIGNED_SIGNATURES}

    def test_the_stub_run_length_follows_the_shortest_block(self) -> None:
        ia32 = _resolve_rows((NI_IA32_SYS_CALL_TABLE,), (5, 10), 8)
        native = _resolve_rows((NI_SYS_CALL_TABLE_X86_64, NI_SYS_CALL_TABLE_AARCH64), (6, 1), 8)
        assert _min_run(ia32) == 6  # 387-392
        assert _min_run(native) == name_free.MIN_STUB_RUN
        x32 = _resolve_rows((NI_X32_SYS_CALL_TABLE,), (5, 4), 8)
        assert _min_run(x32) == name_free.MIN_STUB_RUN


# ---------------------------------------------------------------------------
# One N, several tables
# ---------------------------------------------------------------------------


class TestX86:
    def test_54_finds_native_ia32_and_x32_each_by_its_own_row(self) -> None:
        image = x86_image("5.4.0-216-generic")
        x32 = image.place(x32_table(image))
        native = image.place(native_x86_table(image, (5, 4), 436))
        ia32 = image.place(ia32_table(image, (5, 4), 436))
        assert with_name_free_tables({}, {}, image.inputs()) == (
            {
                "sys_call_table": native,
                "ia32_sys_call_table": ia32,
                "x32_sys_call_table": x32,
            },
            {},
        )

    def test_510_without_x32_finds_two_and_files_nothing_for_x32(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        native = image.place(native_x86_table(image, (5, 10), 441))
        ia32 = image.place(ia32_table(image, (5, 10), 441))
        assert with_name_free_tables({}, {}, image.inputs()) == (
            {"sys_call_table": native, "ia32_sys_call_table": ia32},
            {},
        )

    def test_a_kernel_without_compat_tables_invents_none(self) -> None:
        image = x86_image("6.1.128-pakunoda-nokallsyms")
        native = image.place(native_x86_table(image, (6, 1), 451))
        assert with_name_free_tables({}, {}, image.inputs()) == ({"sys_call_table": native}, {})

    def test_a_54_shaped_ia32_table_fails_the_510_generation(self) -> None:
        # 149 holds a real handler, as on 5.4; the 5.10 row pins it.
        image = x86_image("5.10.0-36-amd64")
        image.place(native_x86_table(image, (5, 10), 441))
        image.place(ia32_table(image, (5, 4), 441))
        found, _ = with_name_free_tables({}, {}, image.inputs())
        assert "ia32_sys_call_table" not in found

    def test_native_with_the_stub_in_every_ia32_slot_is_still_not_ia32(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        pinned = NI_SYS_CALL_TABLE_X86_64.pinned_at((5, 10)) | NI_IA32_SYS_CALL_TABLE.pinned_at(
            (5, 10)
        )
        image.place(image.table(pinned | {335}, 441, seed=0))
        found, refusals = with_name_free_tables({}, {}, image.inputs())
        assert "ia32_sys_call_table" not in found and "ia32_sys_call_table" not in refusals

    def test_an_ia32_table_holding_the_stub_in_a_forbidden_slot_is_rejected(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        forbidden = NI_IA32_SYS_CALL_TABLE.native_only[0]
        image.place(
            image.table(NI_IA32_SYS_CALL_TABLE.pinned_at((5, 10)) | {forbidden}, 441, seed=1000)
        )
        rows = (NI_IA32_SYS_CALL_TABLE,)
        base, reason = recover_never_assigned(rows, image.extent, image.inputs())
        assert base is None and "found no table" in reason

    def test_two_ia32_copies_are_ambiguous_and_stay_unfiled(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        native = image.place(native_x86_table(image, (5, 10), 441))
        image.place(ia32_table(image, (5, 10), 441))
        image.place(ia32_table(image, (5, 10), 441))
        rows = (NI_IA32_SYS_CALL_TABLE,)
        base, reason = recover_never_assigned(rows, image.extent, image.inputs())
        assert base is None and "2 distinct bases" in reason
        assert with_name_free_tables({}, {}, image.inputs()) == ({"sys_call_table": native}, {})

    def test_the_x32_twin_is_not_native_and_native_is_not_x32(self) -> None:
        image = x86_image("5.4.0-216-generic")
        x32 = image.place(x32_table(image))
        recovered, refusals = with_name_free_tables({}, {}, image.inputs())
        assert recovered == {"x32_sys_call_table": x32}
        assert "found no table" in refusals["sys_call_table"]

    def test_x32_abutting_native_is_bounded_by_its_abi_size(self) -> None:
        # ubuntu-20.04 5.4: sys_call_table starts exactly 548 slots after x32.
        image = x86_image("5.4.0-216-generic")
        both = x32_table(image)[:-1] + native_x86_table(image, (5, 4), 436)
        x32 = image.place(both)
        native = x32 + 548 * 8
        assert with_name_free_tables({}, {}, image.inputs()) == (
            {"sys_call_table": native, "x32_sys_call_table": x32},
            {},
        )

    def test_without_the_bound_the_abutting_pair_reads_as_one_table(self) -> None:
        image = x86_image("5.4.0-216-generic")
        x32 = image.place(x32_table(image)[:-1] + native_x86_table(image, (5, 4), 436))
        rows = (replace(NI_X32_SYS_CALL_TABLE, max_slots=None),)
        assert recover_never_assigned(rows, image.extent, image.inputs())[0] is None
        assert recover_never_assigned((NI_X32_SYS_CALL_TABLE,), image.extent, image.inputs()) == (
            x32,
            "",
        )

    def test_an_x32_table_too_short_for_its_pinned_slots_is_rejected(self) -> None:
        image = x86_image("5.4.0-216-generic")
        image.place(image.table(NI_X32_SYS_CALL_TABLE.pinned_at((5, 4)), 400, seed=2000))
        rows = (NI_X32_SYS_CALL_TABLE,)
        assert recover_never_assigned(rows, image.extent, image.inputs())[0] is None

    def test_below_the_floor_the_compat_rows_abstain_silently(self) -> None:
        image = x86_image("4.19.0-12-amd64")
        image.place(native_x86_table(image, (5, 4), 436))
        image.place(ia32_table(image, (5, 4), 436))
        recovered, refusals = with_name_free_tables({}, {}, image.inputs())
        assert recovered == {}
        assert set(refusals) == {"sys_call_table"}


class TestGate:
    def test_a_missing_optional_symbol_alone_does_not_open_the_route(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        image.place(ia32_table(image, (5, 10), 441))
        calls: list[int] = []
        assert with_name_free_tables({"sys_call_table": 5}, {}, image.inputs(calls)) == (
            {"sys_call_table": 5},
            {},
        )
        assert calls == []

    def test_optional_rows_alone_never_open_it(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        image.place(ia32_table(image, (5, 10), 441))
        calls: list[int] = []
        rows = (NI_IA32_SYS_CALL_TABLE,)
        assert with_name_free_tables({}, {}, image.inputs(calls), rows) == ({}, {})
        assert calls == []

    def test_a_named_compat_value_is_kept_and_not_searched(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        native = image.place(native_x86_table(image, (5, 10), 441))
        image.place(ia32_table(image, (5, 10), 441))
        assert with_name_free_tables({"ia32_sys_call_table": 7}, {}, image.inputs()) == (
            {"ia32_sys_call_table": 7, "sys_call_table": native},
            {},
        )

    def test_the_window_is_read_once_for_every_symbol(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        image = x86_image("5.4.0-216-generic")
        image.place(native_x86_table(image, (5, 4), 436))
        reads: list[int] = []
        real = name_free._read_window

        def counting(extent: TextExtent, inputs: NameFreeInputs) -> _Words | None:
            reads.append(1)
            return real(extent, inputs)

        monkeypatch.setattr(name_free, "_read_window", counting)
        with_name_free_tables({}, {}, image.inputs())
        assert reads == [1]

    def test_an_optional_row_that_finds_its_table_replaces_nothing_else(self) -> None:
        image = x86_image("5.10.0-36-amd64")
        ia32 = image.place(ia32_table(image, (5, 10), 441))
        recovered, refusals = with_name_free_tables({}, {"sys_call_table": "named"}, image.inputs())
        assert recovered == {"ia32_sys_call_table": ia32}
        assert refusals["sys_call_table"].startswith("named The name-free")


class TestArm64:
    def test_compat_beside_native_yields_only_native(self) -> None:
        image = arm_image()
        native = image.place(image.table(NI_SYS_CALL_TABLE_AARCH64.pinned_at((6, 1)), 451, 0))
        image.place(image.table(_COMPAT_NI, 451, seed=500))
        assert with_name_free_tables({}, {}, image.inputs()) == ({"sys_call_table": native}, {})

    def test_compat_is_not_mistaken_for_ia32(self) -> None:
        # compat leaves 22 of ia32's 32 pinned slots to N; 251, 273, 285 and 387-392 are real.
        image = arm_image()
        image.place(image.table(_COMPAT_NI, 451, seed=500))
        rows = (NI_IA32_SYS_CALL_TABLE,)
        base, reason = recover_never_assigned(rows, image.extent, image.inputs())
        assert base is None and "found no table" in reason


# ---------------------------------------------------------------------------
# The short-run prefilter
# ---------------------------------------------------------------------------


_TEXT = TextExtent(0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8200_0000)
_WORD = struct.Struct("<Q")


def _window(values: list[int]) -> _Words:
    return _Words(b"".join(_WORD.pack(v) for v in values), _WORD, 0xFFFF_FFFF_8300_0000)


@pytest.mark.parametrize("min_run", [2, 3, 6, 7])
def test_short_runs_are_kept_at_exactly_min_run(min_run: int) -> None:
    stub, other = _TEXT.start + 0x40, _TEXT.start + 0x80
    values = [other + 8 * i for i in range(5)] + [stub] * min_run + [0] * 9
    values += [stub] * (min_run - 1) + [0] * 9
    assert _stub_runs(_window(values), _TEXT, min_run) == [(stub, 5, 5 + min_run - 1)]


def test_a_big_endian_word_format_is_unpacked_in_its_own_order() -> None:
    word = struct.Struct(">Q")
    stub = _TEXT.start + 0x40
    data = b"".join(word.pack(v) for v in [0] * 3 + [stub] * 8 + [0] * 4)
    assert _stub_runs(_Words(data, word, 0), _TEXT, 6) == [(stub, 3, 10)]


def test_a_four_byte_word_format_is_sampled_too() -> None:
    word = struct.Struct("<I")
    extent = TextExtent(0xC100_0000, 0xC200_0000)
    stub = extent.start + 0x40
    data = b"".join(word.pack(v) for v in [0] * 3 + [stub] * 70 + [0] * 4)
    assert _stub_runs(_Words(data, word, 0), extent) == [(stub, 3, 72)]


def test_replace_keeps_optional() -> None:
    assert replace(NI_IA32_SYS_CALL_TABLE, stub_return=-22).optional
