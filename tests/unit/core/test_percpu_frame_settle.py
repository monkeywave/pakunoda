"""`percpu_frame._settle_base` directly, plus refusal-record cases of `PercpuLinkBase`.

`test_percpu_frame` drives the rule through `establish_percpu_link_base`; this
file pins the settling helper on its own and the branches whose JSON record or
witness bookkeeping the end-to-end cases do not assert.
"""

from __future__ import annotations

from pakunoda.arch.registry import AARCH64
from pakunoda.core.percpu_frame import (
    MIN_EVIDENCE,
    PERCPU_START_SYMBOL,
    _settle_base,
    establish_percpu_link_base,
)
from pakunoda.core.symbol_invariants import AddressClass
from tests.unit.core.test_percpu_frame import _BASE, _OFFSETS, _placed


class TestSettleBase:
    def test_declared_and_one_agreeing_witness_name_the_base(self) -> None:
        assert _settle_base(_BASE, {"irq_stat": _BASE}, AARCH64) == (_BASE, None)

    def test_two_agreeing_witnesses_name_the_base(self) -> None:
        assert _settle_base(None, {"a": _BASE, "b": _BASE}, AARCH64) == (_BASE, None)

    def test_no_evidence_refuses(self) -> None:
        base, why = _settle_base(None, {}, AARCH64)
        assert base is None and why is not None and PERCPU_START_SYMBOL in why

    def test_one_piece_refuses_with_the_minimum(self) -> None:
        base, why = _settle_base(_BASE, {}, AARCH64)
        assert base is None and why is not None and f"{MIN_EVIDENCE} required" in why

    def test_more_than_four_bases_names_only_four(self) -> None:
        witnesses = {f"w{i}": _BASE + i * AARCH64.page_size for i in range(6)}
        base, why = _settle_base(None, witnesses, AARCH64)
        assert base is None and why is not None
        assert "6 different bases" in why and why.count("0x") == 4

    def test_an_unaligned_agreed_base_refuses(self) -> None:
        base, why = _settle_base(None, {"a": _BASE + 8, "b": _BASE + 8}, AARCH64)
        assert base is None and why is not None and "aligned" in why


class TestRefusalRecord:
    def test_a_refusal_record_has_no_base_and_counts_witnesses(self) -> None:
        symbols = _placed("irq_stat")
        frame = establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64)
        assert frame.base is None
        record = frame.as_record()
        assert record["base"] is None and record["declared"] is None
        assert record["witnesses"] == 1 and record["refusal"]

    def test_a_declared_start_mismatching_an_agreeing_pair_is_refused(self) -> None:
        symbols = {
            PERCPU_START_SYMBOL: _BASE + AARCH64.page_size,
            **_placed("cpu_number", "irq_stat"),
        }
        frame = establish_percpu_link_base(symbols, None, _OFFSETS, AARCH64)
        assert frame.base is None
        assert frame.declared == _BASE + AARCH64.page_size
        assert dict(frame.witnesses) == {"cpu_number": _BASE, "irq_stat": _BASE}
        assert "2 different bases" in (frame.refusal or "")

    def test_offset_classed_names_never_count_as_evidence(self) -> None:
        symbols = {**_placed("cpu_number", "irq_stat")}
        classes = dict.fromkeys(symbols, AddressClass.PERCPU_OFFSET)
        frame = establish_percpu_link_base(symbols, classes, _OFFSETS, AARCH64)
        assert frame.base is None and frame.witnesses == ()

    def test_an_offset_classed_start_is_not_declared(self) -> None:
        symbols = {PERCPU_START_SYMBOL: _BASE, **_placed("cpu_number", "irq_stat")}
        classes = {PERCPU_START_SYMBOL: AddressClass.PERCPU_OFFSET}
        frame = establish_percpu_link_base(symbols, classes, _OFFSETS, AARCH64)
        assert frame.declared is None and frame.base == _BASE
