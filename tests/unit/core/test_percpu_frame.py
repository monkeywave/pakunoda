"""`core.percpu_frame`: establishing ``__per_cpu_start`` for link-VA arches.

The geometry is debian-12 6.1.0-28 arm64's, read from its dwarf2json ground
truth: ``__per_cpu_start`` is ``0xffff8000094b8000`` and every per-CPU symbol
is that base plus its BTF DATASEC offset.
"""

from __future__ import annotations

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.percpu_frame import (
    MIN_EVIDENCE,
    PERCPU_START_SYMBOL,
    establish_percpu_link_base,
    percpu_witness_bases,
    rebase_percpu_offsets,
)
from pakunoda.core.symbol_invariants import AddressClass

_BASE = 0xFFFF_8000_094B_8000
_OFFSETS = {"cpu_number": 0x18, "irq_stat": 0x40, "runqueues": 0x12000}


def _placed(*names: str, base: int = _BASE) -> dict[str, int]:
    return {name: base + _OFFSETS[name] for name in names}


class TestArchConvention:
    def test_x86_64_is_zero_based(self) -> None:
        assert X86_64.percpu_symbols_zero_based is True

    def test_aarch64_uses_link_vas(self) -> None:
        assert AARCH64.percpu_symbols_zero_based is False


class TestWitnesses:
    def test_each_kernel_va_variable_implies_a_base(self) -> None:
        witnesses = percpu_witness_bases(
            _placed("cpu_number", "irq_stat"), None, _OFFSETS, AARCH64
        )
        assert witnesses == {"cpu_number": _BASE, "irq_stat": _BASE}

    def test_an_offset_classed_value_is_not_a_witness(self) -> None:
        symbols = {"cpu_number": _BASE + 0x18}
        classes = {"cpu_number": AddressClass.PERCPU_OFFSET}
        assert percpu_witness_bases(symbols, classes, _OFFSETS, AARCH64) == {}

    def test_a_raw_offset_is_not_a_witness(self) -> None:
        assert percpu_witness_bases({"cpu_number": 0x18}, None, _OFFSETS, AARCH64) == {}

    def test_per_cpu_start_is_declared_not_witnessed(self) -> None:
        offsets = {**_OFFSETS, PERCPU_START_SYMBOL: 0}
        symbols = {PERCPU_START_SYMBOL: _BASE}
        assert percpu_witness_bases(symbols, None, offsets, AARCH64) == {}


class TestEstablishing:
    def test_two_agreeing_witnesses_establish_the_base(self) -> None:
        frame = establish_percpu_link_base(
            _placed("cpu_number", "irq_stat"), None, _OFFSETS, AARCH64
        )
        assert frame.base == _BASE
        assert frame.refusal is None
        assert frame.declared is None

    def test_declared_and_witness_together_suffice(self) -> None:
        symbols = {PERCPU_START_SYMBOL: _BASE, **_placed("cpu_number")}
        frame = establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64)
        assert frame.base == _BASE
        assert frame.declared == _BASE

    def test_one_piece_of_evidence_is_refused(self) -> None:
        assert MIN_EVIDENCE == 2
        frame = establish_percpu_link_base(_placed("cpu_number"), None, _OFFSETS, AARCH64)
        assert frame.base is None
        assert frame.refusal is not None and "evidence" in frame.refusal

    def test_a_declared_start_alone_is_refused(self) -> None:
        frame = establish_percpu_link_base(
            {PERCPU_START_SYMBOL: _BASE}, None, _OFFSETS, AARCH64
        )
        assert frame.base is None

    def test_no_evidence_is_refused(self) -> None:
        frame = establish_percpu_link_base({}, None, _OFFSETS, AARCH64)
        assert frame.base is None
        assert frame.refusal is not None and PERCPU_START_SYMBOL in frame.refusal

    def test_disagreeing_witnesses_are_refused(self) -> None:
        symbols = {**_placed("cpu_number"), **_placed("irq_stat", base=_BASE + 0x1000)}
        frame = establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64)
        assert frame.base is None
        assert frame.refusal is not None and "different bases" in frame.refusal

    def test_a_declared_start_contradicting_witnesses_is_refused(self) -> None:
        symbols = {PERCPU_START_SYMBOL: _BASE + 0x1000, **_placed("cpu_number", "irq_stat")}
        assert establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64).base is None

    def test_an_unaligned_base_is_refused(self) -> None:
        symbols = _placed("cpu_number", "irq_stat", base=_BASE + 8)
        frame = establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64)
        assert frame.base is None
        assert frame.refusal is not None and "aligned" in frame.refusal

    def test_the_record_is_json_ready(self) -> None:
        frame = establish_percpu_link_base(
            _placed("cpu_number", "irq_stat"), None, _OFFSETS, AARCH64
        )
        assert frame.as_record() == {
            "convention": "link-va",
            "base": hex(_BASE),
            "declared": None,
            "witnesses": 2,
            "refusal": None,
        }


def test_rebasing_adds_the_base_to_every_offset() -> None:
    assert rebase_percpu_offsets({"a": 0, "b": 0x40}, _BASE) == {"a": _BASE, "b": _BASE + 0x40}
