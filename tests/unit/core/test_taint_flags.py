"""Tests for measuring ``TAINT_FLAGS_COUNT`` out of the `taint_flags` array.

Every byte fixture below is real: the `taint_flags` array read out of a corpus
image in ``experiments/dumps/acquired/`` at the address its paired ISF gives,
translated through the banner delta, and trimmed to the span each test passes.
The `taint_flag` layouts are the ones those ISFs declare. Sources:

- ``UBUNTU_5_15``        ubuntu-22.04-x86_5.15.0-173-generic_lime.lime (+ .isf.json)
- ``ALMA_9_5_14``        alma-9_5.14.0-427.el9.lime (+ .gt.isf.json)
- ``ARCH_6_19``          arch_6.19.10-arch1-1.lime (+ .isf.json)
- ``CENTOS_7_3_10``      centos-7_3.10.0-1160.el7.lime (+ .gt.isf.json)
- ``DEBIAN_12_I386_6_1`` debian-12_6.1.0-50-686-pae.elf (+ .gt.isf.json)
- ``FEDORA_41_6_11``     fedora-41_6.11.4-301.fc41.x86_64.lime (+ .gt.isf.json)
- ``UBUNTU_24_04_6_8``   ubuntu-24.04_6.8.0-52-generic.lime (+ .gt.isf.json)
- ``LEAP_15_6_6_4``      opensuse-leap-15.6_6.4.0-150600.23-default.lime (in
  ``pakunoda_spielwiese/dumps/``), read at physical 0x1984323e0; the next
  symbol starts exactly at entry 32, a ``mitigations_parse_cmdline`` string

The 16-byte-with-`module` case uses Fedora 6.11 rather than the 6.14 ipsec
image, whose paired ISF is no longer at its documented path. Only the
cap-without-terminator and not-all-zero-tail runs are synthesised; they say so.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from pakunoda.core.symbol_invariants import gap_to_next_symbol
from pakunoda.core.taint_flags import (
    TAINT_FLAG_TYPE,
    TAINT_FLAGS_SYMBOL,
    TaintFlagLayout,
    TaintFlagsMeasurement,
    TaintFlagsTarget,
    measure_taint_flags_count,
    prepare_taint_flags,
    settle_taint_flags,
    taint_flag_layout,
)

UBUNTU_5_15 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b200158200154200100000000000000000000"
    "63707568705f75705f63616c6c6261636b730000000000000000000000000000"
    "63707568705f646f776e5f63616c6c6261636b73006d656d6370790000000000"
)

ALMA_9_5_14 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b20015820015420014e20014a20013f2d003f"
    "2d003f2d003f2d003f2d003f2d007020006820003f2d003f2d003f2d00752000"
    "6d697469676174696f6e735f70617273655f636d646c696e"
)

ARCH_6_19 = bytes.fromhex(
    "5047000000000000e67fe882ffffffff4620000000000000f97fe882ffffffff"
    "53200000000000000780e882ffffffff52200000000000001780e882ffffffff"
    "4d200000000000002480e882ffffffff42200000000000003280e882ffffffff"
    "55200000000000002dfae882ffffffff44200000000000003b80e882ffffffff"
    "41200000000000003f80e882ffffffff57200000000000002bfbe882ffffffff"
    "43200000000000005580e882ffffffff49200000000000005a80e882ffffffff"
    "4f200000000000006e80e882ffffffff45200000000000007980e882ffffffff"
    "4c200000000000008980e882ffffffff4b200000000000009480e882ffffffff"
    "58200000000000009e80e882ffffffff5420000000000000a280e882ffffffff"
    "4e2000000000000059f2ea82ffffffff4a20000000000000ad80e882ffffffff"
)

CENTOS_7_3_10 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b20013f2d003f2d003f2d003f2d003f2d003f"
    "2d003f2d003f2d003f2d003f2d003f2d003f2d00482000542001000000000000"
    "a2d029abffffffffa2d029abffffffff57d129abffffffff53d129abffffffff"
    "f6d029abffffffff1fd429abffffffff01d429abffffffff32d429abffffffff"
    "d9d329abffffffff5ed329abffffffff52d329abffffffff0000000000000000"
)

DEBIAN_12_I386_6_1 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b20015820015420014e200100000000000000"
    "63707568705f75705f63616c6c6261636b73000063707568705f646f776e5f63"
    "616c6c6261636b7300000000"
)

FEDORA_41_6_11 = bytes.fromhex(
    "5047010000000000d98eb4b0ffffffff4620010000000000ec8eb4b0ffffffff"
    "5320000000000000fa8eb4b0ffffffff52200000000000000a8fb4b0ffffffff"
    "4d20000000000000178fb4b0ffffffff4220000000000000258fb4b0ffffffff"
    "55200000000000003948b5b0ffffffff44200000000000002e8fb4b0ffffffff"
    "4120000000000000328fb4b0ffffffff5720000000000000d248b5b0ffffffff"
    "4320010000000000488fb4b0ffffffff49200000000000004d8fb4b0ffffffff"
    "4f20010000000000618fb4b0ffffffff45200100000000006c8fb4b0ffffffff"
    "4c200000000000007c8fb4b0ffffffff4b20010000000000878fb4b0ffffffff"
    "5820010000000000918fb4b0ffffffff5420010000000000958fb4b0ffffffff"
    "4e20010000000000be99b9b0ffffffff00000000000000000000000000000000"
)

UBUNTU_24_04_6_8 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b20015820015420014e200100000000000000"
    "63707568705f75705f63616c6c6261636b730000000000000000000000000000"
    "63707568705f646f776e5f63616c6c6261636b73000000000000000000000000"
)

#: Entries 0..19, holes 20..30, SUSE's ``[TAINT_NO_SUPPORT = 31] = {'n', ' ', 1}``.
LEAP_15_6_6_4 = bytes.fromhex(
    "5047014620015320005220004d20004220005520004420004120005720004320"
    "014920004f20014520014c20004b20015820015420014e200148200000000000"
    "00000000000000000000000000000000000000000000000000000000006e2001"
    "6d697469676174696f6e735f70617273655f636d646c696e"
)

BASE = 0xFFFFFFFF82000000
PREFIX = "PFSRMBUDAWCIOELK"


def _user_types(size: int, **offsets: int) -> dict[str, Any]:
    fields = {name: {"offset": off, "type": {}} for name, off in offsets.items()}
    return {TAINT_FLAG_TYPE: {"kind": "struct", "size": size, "fields": fields}}


#: <= 6.10: ``{char c_true; char c_false; bool module;}``.
THREE_BYTE = _user_types(3, c_true=0, c_false=1, module=2)
#: 6.11 - 6.18: a ``const char *desc`` at 8 pads the struct to 16.
SIXTEEN_BYTE = _user_types(16, c_true=0, c_false=1, module=2, desc=8)
#: 6.19+: `module` removed.
NO_MODULE = _user_types(16, c_true=0, c_false=1, desc=8)


def _layout(user_types: dict[str, Any], pointer_size: int = 8) -> TaintFlagLayout:
    layout = taint_flag_layout(user_types, pointer_size)
    assert layout is not None
    return layout


def _reader(data: bytes, base: int = BASE) -> Any:
    """A reader over *data* at *base* that refuses anything outside it."""

    def read(address: int, length: int) -> bytes | None:
        start = address - base
        if start < 0 or start + length > len(data):
            return None
        return data[start : start + length]

    return read


def _measure(
    data: bytes, user_types: dict[str, Any], span: int | None, pointer_size: int = 8
) -> TaintFlagsMeasurement:
    layout = _layout(user_types, pointer_size)
    return measure_taint_flags_count(_reader(data), BASE, span, layout)


# ---- layout ---------------------------------------------------------------


class TestTaintFlagLayout:
    def test_three_byte_layout(self) -> None:
        assert _layout(THREE_BYTE) == TaintFlagLayout(3, 0, 1, 2, None, 8)

    def test_sixteen_byte_layout_has_desc(self) -> None:
        assert _layout(SIXTEEN_BYTE) == TaintFlagLayout(16, 0, 1, 2, 8, 8)

    def test_6_19_layout_has_no_module(self) -> None:
        assert _layout(NO_MODULE).module is None

    def test_absent_type(self) -> None:
        assert taint_flag_layout({}, 8) is None

    def test_missing_c_true(self) -> None:
        assert taint_flag_layout(_user_types(3, c_false=1, module=2), 8) is None

    @pytest.mark.parametrize("size", [0, -3, "3", None])
    def test_bad_size(self, size: Any) -> None:
        types = {TAINT_FLAG_TYPE: {"size": size, "fields": THREE_BYTE[TAINT_FLAG_TYPE]["fields"]}}
        assert taint_flag_layout(types, 8) is None

    def test_fields_not_a_mapping(self) -> None:
        assert taint_flag_layout({TAINT_FLAG_TYPE: {"size": 3, "fields": []}}, 8) is None

    def test_negative_offset_is_absent(self) -> None:
        assert taint_flag_layout(_user_types(3, c_true=-1, c_false=1), 8) is None

    def test_desc_must_fit_the_pointer(self) -> None:
        assert _layout(SIXTEEN_BYTE, 4).desc == 8
        assert taint_flag_layout(_user_types(12, c_true=0, c_false=1, desc=8), 8) is None


# ---- real images ----------------------------------------------------------


class TestRealImages:
    def test_fedora_6_11_sixteen_byte(self) -> None:
        result = _measure(FEDORA_41_6_11, SIXTEEN_BYTE, span=320)
        assert (result.count, result.outcome) == (19, "measured")
        assert result.flags == PREFIX + "XTN"

    def test_ubuntu_6_8_three_byte_zero_padding(self) -> None:
        result = _measure(UBUNTU_24_04_6_8, THREE_BYTE, span=128)
        assert (result.count, result.outcome) == (19, "measured")
        assert not result.zero_tail_extended

    def test_debian_i386_cap_bounded_with_terminator(self) -> None:
        # 108-byte span is 36 entries, above the 32-bit cap of 32; the zero
        # padding at entry 19 still terminates the run inside the cap.
        result = _measure(DEBIAN_12_I386_6_1, THREE_BYTE, span=108, pointer_size=4)
        assert (result.count, result.upper_bound) == (19, 32)

    def test_alma_9_placeholders_fill_to_32(self) -> None:
        result = _measure(ALMA_9_5_14, THREE_BYTE, span=120)
        assert (result.count, result.outcome) == (32, "measured")
        assert not result.zero_tail_extended
        assert "?" in result.flags

    def test_centos_7_zero_tail_extends_to_32(self) -> None:
        result = _measure(CENTOS_7_3_10, THREE_BYTE, span=192)
        assert (result.count, result.outcome) == (32, "measured")
        assert result.zero_tail_extended
        assert len(result.flags) == 30

    def test_ubuntu_5_15_stops_before_trailing_garbage(self) -> None:
        # Entry 38 is ('k', 's', 0) out of a string table and validates.
        layout = _layout(THREE_BYTE)
        assert UBUNTU_5_15[38 * 3 : 38 * 3 + 2] == b"ks"
        assert measure_taint_flags_count(_reader(UBUNTU_5_15), BASE, 128, layout).count == 18

    def test_arch_6_19_span_bounded(self) -> None:
        result = _measure(ARCH_6_19, NO_MODULE, span=320)
        assert (result.count, result.outcome) == (20, "measured")
        assert result.reason == "last valid entry before end of span"


# ---- refusals -------------------------------------------------------------


class TestRefusals:
    def test_wrong_stride(self) -> None:
        result = _measure(FEDORA_41_6_11, THREE_BYTE, span=320)
        assert (result.count, result.outcome) == (0, "unmeasured")

    @pytest.mark.parametrize("shift", [1, 3])
    def test_shifted_anchor(self, shift: int) -> None:
        layout = _layout(THREE_BYTE)
        result = measure_taint_flags_count(_reader(UBUNTU_24_04_6_8), BASE + shift, 120, layout)
        assert (result.count, result.outcome) == (0, "unmeasured")

    def test_shift_by_one_entry_fails_the_prefix(self) -> None:
        layout = _layout(THREE_BYTE)
        result = measure_taint_flags_count(_reader(UBUNTU_5_15), BASE + 3, 120, layout)
        assert "prefix" in result.reason

    @pytest.mark.parametrize("span", [None, 65 * 3])
    def test_cap_bounded_run_without_terminator(self, span: int | None) -> None:
        # Synthesised: 70 valid entries, more than the 64-bit cap of 64.
        data = PREFIX.encode() + b"X" * 54
        entries = b"".join(bytes([c, 0x20, 0]) for c in data)
        result = _measure(entries, THREE_BYTE, span=span)
        assert (result.count, result.outcome, result.upper_bound) == (0, "unmeasured", 64)

    def test_read_failure(self) -> None:
        layout = _layout(THREE_BYTE)
        result = measure_taint_flags_count(lambda _a, _n: None, BASE, 128, layout)
        assert (result.count, result.outcome) == (0, "unmeasured")

    def test_short_read(self) -> None:
        result = _measure(UBUNTU_24_04_6_8[:60], THREE_BYTE, span=None)
        assert result.outcome == "unmeasured"

    def test_placeholder_run_with_dirty_tail_is_not_extended(self) -> None:
        # Synthesised: CentOS 7's 30 entries followed by one non-zero byte.
        data = CENTOS_7_3_10[:90] + b"\x00\x05" + b"\x00" * 100
        result = _measure(data, THREE_BYTE, span=192)
        assert (result.count, result.zero_tail_extended) == (30, False)


def test_to_metadata_round_trips() -> None:
    result = _measure(CENTOS_7_3_10, THREE_BYTE, span=192)
    metadata = result.to_metadata()
    assert list(metadata) == [
        "count",
        "outcome",
        "reason",
        "flags",
        "upper_bound",
        "zero_tail_extended",
        "empty_slots_bridged",
        "trailing_empty_slots",
        "count_max",
    ]
    assert metadata.pop("outcome") == "measured"
    assert metadata.pop("count_max") == result.count_max
    assert TaintFlagsMeasurement(**metadata) == result


class TestMeasurementRecord:
    def test_outcome_follows_the_count(self) -> None:
        assert TaintFlagsMeasurement(19, "first invalid entry", PREFIX, 32).outcome == "measured"
        assert TaintFlagsMeasurement(0, "refused", "", 32).outcome == "unmeasured"

    def test_refusal_message_only_when_unmeasured(self) -> None:
        assert (
            TaintFlagsMeasurement(19, "first invalid entry", PREFIX, 32).refusal_message() is None
        )
        message = TaintFlagsMeasurement(0, "short read", "", 32).refusal_message()
        assert message is not None and "not measured (short read)" in message


# ---- settle ---------------------------------------------------------------


def _isf(count: int, user_types: dict[str, Any], next_gap: int = 128) -> dict[str, Any]:
    array = {
        "kind": "array",
        "count": count,
        "subtype": {"kind": "struct", "name": TAINT_FLAG_TYPE},
    }
    return {
        "user_types": user_types,
        "symbols": {
            TAINT_FLAGS_SYMBOL: {"address": BASE, "type": array},
            "alias": {"address": BASE},
            "next": {"address": BASE + next_gap},
            "untyped": {},
        },
    }


class TestSettle:
    def test_overwrites_donor_count(self) -> None:
        isf = _isf(32, THREE_BYTE)
        shared_type = isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]
        result = settle_taint_flags(isf, [_reader(UBUNTU_5_15)], 8)
        assert result is not None and result.count == 18
        assert isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]["count"] == 18
        assert shared_type["count"] == 32, "the descriptor must be replaced, not mutated"

    def test_unmeasured_writes_zero_and_warns(self, caplog: pytest.LogCaptureFixture) -> None:
        isf = _isf(32, THREE_BYTE)
        with caplog.at_level(logging.WARNING):
            result = settle_taint_flags(isf, [lambda _a, _n: None], 8)
        assert result is not None and result.outcome == "unmeasured"
        assert isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]["count"] == 0
        assert "not measured" in caplog.text

    def test_absent_symbol_is_a_no_op(self) -> None:
        isf = _isf(32, THREE_BYTE)
        del isf["symbols"][TAINT_FLAGS_SYMBOL]
        assert settle_taint_flags(isf, [_reader(UBUNTU_5_15)], 8) is None

    @pytest.mark.parametrize(
        "descriptor",
        [
            {"kind": "pointer", "subtype": {"kind": "struct", "name": TAINT_FLAG_TYPE}},
            {"kind": "array", "count": 32, "subtype": {"kind": "base", "name": "char"}},
            None,
        ],
    )
    def test_non_array_is_a_no_op(self, descriptor: Any) -> None:
        isf = _isf(32, THREE_BYTE)
        isf["symbols"][TAINT_FLAGS_SYMBOL]["type"] = descriptor
        assert settle_taint_flags(isf, [_reader(UBUNTU_5_15)], 8) is None
        assert isf["symbols"][TAINT_FLAGS_SYMBOL]["type"] == descriptor

    def test_first_measured_reader_wins(self) -> None:
        isf = _isf(32, THREE_BYTE)
        refused = [lambda _a, _n: None]
        result = settle_taint_flags(isf, [*refused, _reader(UBUNTU_5_15), *refused], 8)
        assert result is not None and result.count == 18

    def test_last_refusal_stands(self) -> None:
        isf = _isf(32, THREE_BYTE)
        result = settle_taint_flags(isf, [_reader(UBUNTU_5_15, BASE - 3), lambda _a, _n: None], 8)
        assert result is not None and result.reason == "read of the array failed"

    def test_no_readers_is_an_unmeasured_zero(self) -> None:
        isf = _isf(32, THREE_BYTE)
        result = settle_taint_flags(isf, [], 8)
        assert result is not None
        assert (result.count, result.reason, result.upper_bound) == (
            0,
            "no reader",
            None,
        )
        assert isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]["count"] == 0

    def test_no_readers_carries_the_callers_reason(self) -> None:
        isf = _isf(32, THREE_BYTE)
        result = settle_taint_flags(isf, [], 8, no_reader_reason="why not")
        assert result is not None and result.reason == "why not"

    def test_missing_layout_is_a_no_op(self) -> None:
        isf = _isf(32, {})
        assert settle_taint_flags(isf, [_reader(UBUNTU_5_15)], 8) is None
        assert isf["symbols"][TAINT_FLAGS_SYMBOL]["type"]["count"] == 32


# ---- gap_to_next_symbol ---------------------------------------------------


class TestPrepare:
    def test_target_carries_address_span_and_layout(self) -> None:
        target = prepare_taint_flags(_isf(32, THREE_BYTE, next_gap=96), 8)
        assert target == TaintFlagsTarget(BASE, 96, _layout(THREE_BYTE))

    def test_unusable_profile_has_no_target(self) -> None:
        assert prepare_taint_flags(_isf(32, {}), 8) is None

    def test_layout_reads_anonymous_members(self) -> None:
        inner = {"kind": "struct", "size": 3, "fields": THREE_BYTE[TAINT_FLAG_TYPE]["fields"]}
        outer = {
            "kind": "struct",
            "size": 3,
            "fields": {
                "": {"offset": 0, "anonymous": True, "type": {"kind": "struct", "name": "anon"}}
            },
        }
        user_types = {TAINT_FLAG_TYPE: outer, "anon": inner}
        assert taint_flag_layout(user_types, 8) == _layout(THREE_BYTE)


class TestGapToNextSymbol:
    def test_skips_aliases(self) -> None:
        assert gap_to_next_symbol({"a": 0x10, "b": 0x10, "c": 0x30}, "a") == 0x20

    def test_highest_symbol_has_no_gap(self) -> None:
        assert gap_to_next_symbol({"a": 0x10, "c": 0x30}, "c") is None

    def test_absent_symbol(self) -> None:
        assert gap_to_next_symbol({"a": 0x10}, "missing") is None


# ---- desc plausibility (6.11+ layouts) ------------------------------------


def _le_layout(user_types: dict[str, Any], pointer_size: int = 8) -> TaintFlagLayout:
    layout = taint_flag_layout(user_types, pointer_size, byteorder="little")
    assert layout is not None
    return layout


def _padded(data: bytes) -> bytes:
    """*data* zero-padded to the 64-bit cap's 64 sixteen-byte entries."""
    return data + b"\x00" * (64 * 16 - len(data))


def _desc_entry(c_true: bytes, desc: int) -> bytes:
    return c_true + b" " + b"\x00" * 6 + desc.to_bytes(8, "little")


class TestDescPlausibility:
    """Finding 7: on 6.19's 16-byte layout the walk must not run into `.rodata`."""

    #: Synthesised: ASCII from a following string table. Each 16-byte chunk has
    #: two printable leading bytes and non-zero "pointer" bytes.
    STRING_TAIL = b"cpuhp_up_callbackscpuhp_down_callbacksmitigations=\x00" + b"\x00" * 16

    def test_ascii_after_the_array_is_not_counted(self) -> None:
        data = _padded(ARCH_6_19 + self.STRING_TAIL)
        layout = _le_layout(NO_MODULE)
        result = measure_taint_flags_count(_reader(data), BASE, None, layout)
        assert (result.count, result.reason) == (20, "last valid entry before garbage")

    def test_a_far_kernel_pointer_after_the_array_is_not_counted(self) -> None:
        # Synthesised: a direct-map pointer, gigabytes away from `.rodata`.
        data = _padded(ARCH_6_19 + _desc_entry(b"Z", 0xFFFF_8881_0000_0000))
        result = measure_taint_flags_count(_reader(data), BASE, None, _le_layout(NO_MODULE))
        assert result.count == 20

    def test_a_user_half_pointer_is_not_a_desc(self) -> None:
        entry = _desc_entry(b"P", 0x0000_7FFF_0000_0000)
        assert not _is_valid(entry, _le_layout(NO_MODULE))

    @pytest.mark.parametrize(
        ("data", "user_types", "span", "count"),
        [
            (FEDORA_41_6_11, SIXTEEN_BYTE, 320, 19),
            (FEDORA_41_6_11, SIXTEEN_BYTE, None, 19),
            (ARCH_6_19, NO_MODULE, 320, 20),
            (UBUNTU_24_04_6_8, THREE_BYTE, 128, 19),
            (CENTOS_7_3_10, THREE_BYTE, 192, 32),
        ],
        ids=["fedora-6.11", "fedora-6.11-unbounded", "arch-6.19", "ubuntu-6.8", "centos-7"],
    )
    def test_real_images_are_unchanged(
        self, data: bytes, user_types: dict[str, Any], span: int | None, count: int
    ) -> None:
        layout = _le_layout(user_types)
        result = measure_taint_flags_count(_reader(_padded(data)), BASE, span, layout)
        assert result.count == count

    def test_big_endian_reads_the_top_byte_first(self) -> None:
        layout = taint_flag_layout(NO_MODULE, 8, byteorder="big")
        assert layout is not None
        entry = b"P " + b"\x00" * 6 + (0xFFFF_FFFF_82E8_7FE6).to_bytes(8, "big")
        assert _is_valid(entry, layout)

    def test_prepare_reads_the_byteorder_from_the_pointer_base_type(self) -> None:
        isf = _isf(20, NO_MODULE)
        isf["base_types"] = {"pointer": {"kind": "pointer", "size": 8, "endian": "little"}}
        target = prepare_taint_flags(isf, 8)
        assert target is not None and target.layout.byteorder == "little"

    def test_an_unknown_byteorder_keeps_the_non_zero_rule(self) -> None:
        entry = _desc_entry(b"P", 0x0000_7FFF_0000_0000)
        assert _is_valid(entry, _layout(NO_MODULE))


def _is_valid(entry: bytes, layout: TaintFlagLayout) -> bool:
    from pakunoda.core.taint_flags import _slot_kinds

    return next(_slot_kinds([entry], layout)) == "valid"


# ---- holes (designated-initializer gaps) ----------------------------------


def _entry(c_true: str, c_false: str = " ", module: int = 0) -> bytes:
    return bytes([ord(c_true), ord(c_false), module])


#: Synthesised: mainline's 19 entries as 3-byte structs.
MAINLINE_19 = b"".join(_entry(c) for c in PREFIX + "XTN")
HOLE = b"\x00" * 3


class TestHoles:
    @pytest.mark.parametrize("span", [96, 120])
    def test_leap_15_6_bridges_to_the_suse_entry(self, span: int) -> None:
        result = _measure(LEAP_15_6_6_4, THREE_BYTE, span=span)
        assert (result.count, result.count_max, result.outcome) == (32, 32, "measured")
        assert (result.empty_slots_bridged, result.trailing_empty_slots) == (11, 0)
        assert result.flags == PREFIX + "XTNH" + "n"
        assert "bridged 11 empty slots" in result.reason

    @pytest.mark.parametrize(
        ("data", "span", "reason"),
        [
            # Synthesised: the reporter's vanilla 6.8.12 shape, 21-entry span.
            (MAINLINE_19 + HOLE * 2, 63, "last valid entry before end of span"),
            (UBUNTU_24_04_6_8, 128, "last valid entry before garbage"),
        ],
        ids=["synthetic-6.8.12", "ubuntu-24.04"],
    )
    def test_mainline_zero_padding_is_trailing_not_counted(
        self, data: bytes, span: int, reason: str
    ) -> None:
        result = _measure(data, THREE_BYTE, span=span)
        assert (result.count, result.trailing_empty_slots, result.count_max) == (19, 2, 21)
        assert (result.empty_slots_bridged, result.reason) == (0, reason)

    def test_entry_past_the_ceiling_after_a_hole_is_not_counted(self) -> None:
        data = MAINLINE_19 + HOLE * 14 + _entry("Z") + HOLE * 30
        result = _measure(data, THREE_BYTE, span=len(data))
        assert (result.count, result.trailing_empty_slots) == (19, 13)
        assert "past 32" in result.reason

    def test_dense_run_past_the_ceiling_still_counts(self) -> None:
        data = MAINLINE_19 + b"".join(_entry("Z") for _ in range(17)) + HOLE
        assert _measure(data, THREE_BYTE, span=len(data)).count == 36

    def test_c_false_outside_space_and_dash_is_garbage(self) -> None:
        data = MAINLINE_19 + _entry("k", "s") + HOLE
        result = _measure(data, THREE_BYTE, span=len(data))
        assert (result.count, result.reason) == (19, "last valid entry before garbage")

    def test_hole_then_garbage_counts_before_the_hole(self) -> None:
        data = MAINLINE_19 + HOLE * 3 + _entry("k", "s") + _entry("Z")
        result = _measure(data, THREE_BYTE, span=len(data))
        assert (result.count, result.empty_slots_bridged, result.trailing_empty_slots) == (
            19,
            0,
            3,
        )

    def test_sixteen_byte_holes_are_bridged(self) -> None:
        tail = _desc_entry(b"n", 0xFFFF_FFFF_82E8_8000)
        data = _padded(ARCH_6_19 + b"\x00" * 16 * 5 + tail)
        result = measure_taint_flags_count(_reader(data), BASE, None, _le_layout(NO_MODULE))
        assert (result.count, result.empty_slots_bridged, result.flags[-1]) == (26, 5, "n")

    def test_count_max_is_count_plus_trailing_holes(self) -> None:
        record = TaintFlagsMeasurement(19, "r", PREFIX, 32, trailing_empty_slots=2)
        assert record.count_max == 21

    def test_refusal_carries_no_uncertainty(self) -> None:
        result = _measure(b"\x00" * 96, THREE_BYTE, span=96)
        assert (result.outcome, result.count_max, result.trailing_empty_slots) == (
            "unmeasured",
            0,
            0,
        )

    def test_zero_tail_is_counted_not_trailing(self) -> None:
        result = _measure(CENTOS_7_3_10, THREE_BYTE, span=192)
        assert (result.count, result.count_max, result.trailing_empty_slots, result.reason) == (
            32,
            32,
            0,
            "RHEL zero tail",
        )
