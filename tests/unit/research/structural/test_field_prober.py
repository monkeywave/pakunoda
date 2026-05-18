"""Tests for FieldProber field classification."""
from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.research.structural.field_prober import FieldProber, _classify_field


# Real architecture instances — A7 routes through arch.is_kernel_va,
# which masks ARM64 KASAN/MTE top-byte tags before the range check.
_X86 = X86_64Arch()
_ARM = AArch64Arch()


class TestFieldProber:
    def test_name(self) -> None:
        prober = FieldProber()
        assert prober.name == "field_prober"

    def test_dependencies(self) -> None:
        prober = FieldProber()
        assert prober.dependencies == ("container_of_recovery", "direct_mapping")


class TestClassifyField:
    def test_pointer_field(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        values = [va_lo + 0x1000, va_lo + 0x2000, va_lo + 0x3000]
        assert _classify_field(values, _X86) == "pointer"

    def test_zero_field(self) -> None:
        assert _classify_field([0, 0, 0], _X86) == "zero"

    def test_u8_field(self) -> None:
        result = _classify_field([10, 20, 30], _X86)
        assert result == "u8"

    def test_u16_field(self) -> None:
        result = _classify_field([1000, 2000, 3000], _X86)
        assert result == "u16"

    def test_u32_field(self) -> None:
        result = _classify_field([100000, 200000, 300000], _X86)
        assert result == "u32"

    def test_nullable_pointer_field(self) -> None:
        # 80% or more zeros => nullable_pointer
        va_lo = 0xFFFF_8000_0000_0000
        values = [0, 0, 0, 0, va_lo + 0x1000]
        result = _classify_field(values, _X86)
        assert result == "nullable_pointer"

    def test_unknown_field(self) -> None:
        # Mix of large non-pointer values that don't fit other categories
        values = [
            0x1234_5678_9ABC_DEF0,
            0x0ABC_DEF0_1234_5678,
            0x5678_1234_DEF0_ABC0,
        ]
        result = _classify_field(values, _X86)
        assert result == "unknown"

    def test_arm64_tagged_pointers_recognized(self) -> None:
        """A7: ARM64 tagged pointers (top byte = tag) must classify as pointer.

        Without arch.mask_pointer, these would all fall outside the
        kernel VA range 0xFFFF_0000_0000_0000..0xFFFF_FFFF_FFFF_FFFF
        because the top byte is e.g. 0x3F, not 0xFF.
        """
        canonical = 0xFFFF_8000_0123_4567  # plain canonical kernel VA
        tagged_a = 0x3FFF_8000_0123_4568  # tag=0x3F
        tagged_b = 0xA8FF_8000_0123_4569  # tag=0xA8
        values = [canonical, tagged_a, tagged_b]
        assert _classify_field(values, _ARM) == "pointer"

    def test_arm64_untagged_inline_check_would_miss(self) -> None:
        """Sanity: the same tagged pointers fail a naive x86_64 range check."""
        tagged = 0x3FFF_8000_0123_4568
        # x86_64 has a different default va range; tagged values fall outside
        # both ranges. Without masking, ARM would also reject them.
        x86_lo, _x86_hi = _X86.kernel_va_range
        assert tagged < x86_lo  # would fail naive check
