"""Tests for `recover_etext`: ``_etext`` read off ``core_kernel_text``'s bounds.

The fake `SweptBodies` hand-builds the measured shapes: x86_64 6.1/6.8
``core_kernel_text`` comparing sign-extended imm32s against ``_stext``,
``_etext``, ``_sinittext`` and ``_einittext``; the ``KALLSYMS=n`` route through
``symbol_put_addr``'s callees (one and two levels deep); arm64 address-ofs;
and the decoys -- a callee that never names ``_stext``, init-text bounds,
two values inside the hint window, and no hint at all.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction, ImmediateOperand
from pakunoda.recovery.etext import (
    ETEXT_NO_BODY_WARNING,
    ETEXT_NO_HINT_WARNING,
    ETEXT_NOT_UNIQUE_WARNING,
    address_values,
    recover_etext,
)
from tests.unit.recovery.synthetic_swept import FakeSweptBodies, body, imm, ref

_STEXT = 0xFFFF_FFFF_8100_0000
#: Measured 6.1 nokallsyms: ``_etext`` and the page-table text end above it.
_ETEXT_61 = 0xFFFF_FFFF_8200_3142
_HINT_61 = 0xFFFF_FFFF_8200_4000
_SINITTEXT_61 = 0xFFFF_FFFF_8340_4000
_EINITTEXT_61 = 0xFFFF_FFFF_8345_DF20
#: Measured 6.8 (S2n): ``_etext`` is page-aligned, so the hint equals it.
_ETEXT_68 = 0xFFFF_FFFF_8240_0000

_CORE_VA = 0xFFFF_FFFF_8109_51F0
_PUT_ADDR_VA = 0xFFFF_FFFF_810F_9B60
_MODULE_TEXT_VA = 0xFFFF_FFFF_810F_9B00


def _signed(value: int) -> int:
    """*value* as the decoder reports a sign-extended 64-bit compare immediate."""
    return value - (1 << 64)


def _cmp(value: int, width: int = 8) -> ImmediateOperand:
    return imm(_signed(value), width=width, reg="rdi")


def _core_kernel_text(etext: int = _ETEXT_61) -> DecodedFunction:
    """The measured x86_64 body: four bound compares and the ``system_state`` load."""
    load = ref(0xFFFF_FFFF_82EA_F644, DataRefKind.LOAD, "eax", width=4)
    compares = (_cmp(_STEXT), _cmp(etext), _cmp(1, 4), _cmp(_SINITTEXT_61), _cmp(_EINITTEXT_61))
    return body(load, immediates=compares, stop_reason="")


def _caller(*targets: int) -> DecodedFunction:
    return body(calls=targets, stop_reason="")


def _recover(bodies: FakeSweptBodies, hint: int | None = _HINT_61) -> tuple[int | None, str]:
    return recover_etext(bodies=bodies, stext=_STEXT, text_end_hint=hint, word_bytes=8)


def _via_symbol_put_addr(core: DecodedFunction) -> FakeSweptBodies:
    """``KALLSYMS=n``: core_kernel_text reached as a callee of symbol_put_addr."""
    return FakeSweptBodies(
        named={"symbol_put_addr": _caller(_MODULE_TEXT_VA, _CORE_VA)},
        located={_MODULE_TEXT_VA: _caller(), _CORE_VA: core},
    )


class TestRecoverEtext:
    def test_by_name(self) -> None:
        assert _recover(FakeSweptBodies(named={"core_kernel_text": _core_kernel_text()})) == (
            _ETEXT_61,
            "",
        )

    def test_through_symbol_put_addr(self) -> None:
        assert _recover(_via_symbol_put_addr(_core_kernel_text())) == (_ETEXT_61, "")

    def test_page_aligned_etext_equals_hint(self) -> None:
        bodies = _via_symbol_put_addr(_core_kernel_text(_ETEXT_68))
        assert _recover(bodies, _ETEXT_68) == (_ETEXT_68, "")

    def test_two_levels_deep(self) -> None:
        bodies = FakeSweptBodies(
            named={"symbol_put_addr": _caller(_MODULE_TEXT_VA)},
            located={_MODULE_TEXT_VA: _caller(_CORE_VA), _CORE_VA: _core_kernel_text()},
        )
        assert _recover(bodies) == (_ETEXT_61, "")

    def test_arm64_address_of(self) -> None:
        refs = (
            ref(va, DataRefKind.ADDRESS_OF, "x1", width=None)
            for va in (_STEXT, _ETEXT_61, _SINITTEXT_61)
        )
        decoded = body(*refs, stop_reason="")
        assert _recover(FakeSweptBodies(named={"core_kernel_text": decoded})) == (_ETEXT_61, "")

    def test_no_hint_refuses(self) -> None:
        bodies = FakeSweptBodies(named={"core_kernel_text": _core_kernel_text()})
        assert _recover(bodies, None) == (None, ETEXT_NO_HINT_WARNING)

    def test_callee_without_stext_is_ignored(self) -> None:
        decoy = body(immediates=(_cmp(_ETEXT_61),), stop_reason="")
        etext, reason = _recover(_via_symbol_put_addr(decoy))
        assert etext is None
        assert reason == ETEXT_NO_BODY_WARNING.format("symbol_put_addr", _STEXT)

    def test_no_bodies(self) -> None:
        assert _recover(FakeSweptBodies())[0] is None

    def test_hint_far_above_refuses(self) -> None:
        etext, reason = _recover(
            FakeSweptBodies(named={"core_kernel_text": _core_kernel_text()}), _HINT_61 + (4 << 20)
        )
        assert etext is None
        assert reason.startswith(ETEXT_NOT_UNIQUE_WARNING.split("{")[0])

    def test_two_values_in_window_refuses(self) -> None:
        core = _core_kernel_text()
        decoy = body(immediates=(*core.immediates, _cmp(_ETEXT_61 - 0x100)), stop_reason="")
        etext, reason = _recover(FakeSweptBodies(named={"core_kernel_text": decoy}))
        assert etext is None
        assert "2 candidate(s)" in reason


class TestAddressValues:
    def test_narrow_compares_and_loads_excluded(self) -> None:
        values = address_values(_core_kernel_text(), 8)
        assert values == {_STEXT, _ETEXT_61, _SINITTEXT_61, _EINITTEXT_61}

    def test_immediate_address_wrapped(self) -> None:
        decoded = body(
            ref(_ETEXT_61, DataRefKind.IMMEDIATE_ADDRESS, "rax", width=None), stop_reason=""
        )
        assert address_values(decoded, 8) == {_ETEXT_61}
