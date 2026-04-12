"""Tests for FieldProber field classification."""
from __future__ import annotations

from pakunoda.research.structural.field_prober import FieldProber, _classify_field


class TestFieldProber:
    def test_name(self) -> None:
        prober = FieldProber()
        assert prober.name == "field_prober"

    def test_dependencies(self) -> None:
        prober = FieldProber()
        assert prober.dependencies == ("chain_classifier",)


class TestClassifyField:
    def test_pointer_field(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        values = [va_lo + 0x1000, va_lo + 0x2000, va_lo + 0x3000]
        assert _classify_field(values, va_lo, va_hi) == "pointer"

    def test_zero_field(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        assert _classify_field([0, 0, 0], va_lo, va_hi) == "zero"

    def test_u8_field(self) -> None:
        result = _classify_field([10, 20, 30], 0, 0)
        assert result == "u8"

    def test_u16_field(self) -> None:
        result = _classify_field([1000, 2000, 3000], 0, 0)
        assert result == "u16"

    def test_u32_field(self) -> None:
        result = _classify_field([100000, 200000, 300000], 0, 0)
        assert result == "u32"

    def test_nullable_pointer_field(self) -> None:
        # 80% or more zeros => nullable_pointer
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        values = [0, 0, 0, 0, 5]
        result = _classify_field(values, va_lo, va_hi)
        assert result == "nullable_pointer"

    def test_unknown_field(self) -> None:
        # Mix of large non-pointer values that don't fit other categories
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        values = [0x1234_5678_9ABC_DEF0, 0x0ABC_DEF0_1234_5678, 0x5678_1234_DEF0_ABC0]
        result = _classify_field(values, va_lo, va_hi)
        assert result == "unknown"
