"""`core.percpu_frame`: the one ``__per_cpu_start`` predicate and the frozen record."""

from __future__ import annotations

import dataclasses

import pytest

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.percpu_frame import (
    PERCPU_START_SYMBOL,
    declared_percpu_start,
    establish_percpu_link_base,
)
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.pipeline_stages.percpu import _percpu_section_is_linked_at_zero
from tests.unit.core.test_percpu_frame import _BASE, _placed

_OFFSETS = {"cpu_number": 0x18, "irq_stat": 0x40}


class TestDeclaredStart:
    def test_a_kernel_va_start_is_declared(self) -> None:
        assert declared_percpu_start({PERCPU_START_SYMBOL: _BASE}, None, AARCH64) == _BASE

    def test_a_zero_or_absent_start_is_not(self) -> None:
        assert declared_percpu_start({PERCPU_START_SYMBOL: 0}, None, X86_64) is None
        assert declared_percpu_start({}, None, X86_64) is None

    def test_an_offset_classed_start_is_not(self) -> None:
        classes = {PERCPU_START_SYMBOL: AddressClass.PERCPU_OFFSET}
        assert declared_percpu_start({PERCPU_START_SYMBOL: _BASE}, classes, AARCH64) is None

    def test_the_pipeline_guard_asks_the_same_predicate(self) -> None:
        for symbols in ({}, {PERCPU_START_SYMBOL: 0}, {PERCPU_START_SYMBOL: _BASE}):
            assert _percpu_section_is_linked_at_zero(symbols, AARCH64) is (
                declared_percpu_start(symbols, None, AARCH64) is None
            )


class TestFrozenRecord:
    def test_witnesses_are_an_immutable_tuple_of_pairs(self) -> None:
        frame = establish_percpu_link_base(
            _placed("cpu_number", "irq_stat"), None, _OFFSETS, AARCH64
        )
        assert frame.witnesses == (("cpu_number", _BASE), ("irq_stat", _BASE))
        assert isinstance(frame.witnesses, tuple)

    def test_the_record_cannot_be_reassigned(self) -> None:
        frame = establish_percpu_link_base({}, None, _OFFSETS, AARCH64)
        with pytest.raises(dataclasses.FrozenInstanceError):
            frame.base = _BASE  # type: ignore[misc]
