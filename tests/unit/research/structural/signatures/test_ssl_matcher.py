"""Tests for SSLMatcher and constraint checking."""

from __future__ import annotations

import struct

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.research.structural.signatures.matcher import _check_constraint
from pakunoda.research.structural.signatures.schema import (
    FieldConstraint,
    FieldConstraintKind,
)

# A7: kernel-VA constraint checking now routes through arch.is_kernel_va,
# so tests pass real arch instances rather than (va_lo, va_hi) ints.
_X86 = X86_64Arch()
_ARM = AArch64Arch()


class TestCheckConstraint:
    def test_kernel_va_match(self) -> None:
        field_bytes = struct.pack("<Q", 0xFFFF_8880_1234_5678)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert _check_constraint(field_bytes, constraint, _X86)

    def test_kernel_va_no_match(self) -> None:
        field_bytes = struct.pack("<Q", 0x0000_1234_5678_9ABC)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert not _check_constraint(field_bytes, constraint, _X86)

    def test_kernel_va_arm64_tagged_pointer_match(self) -> None:
        """A7: ARM64 KASAN_SW_TAGS / MTE encode a tag in the top byte.

        The kernel hardware ignores the tag (TBI), so 0x3F<canonical>
        is the SAME address as 0xFF<canonical>. Without
        arch.mask_pointer this would be misclassified as not-kernel-VA.
        """
        tagged = 0x3FFF_8000_0123_4568
        field_bytes = struct.pack("<Q", tagged)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert _check_constraint(field_bytes, constraint, _ARM)

    def test_bounded_int_match(self) -> None:
        field_bytes = struct.pack("<I", 42)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"lo": 0, "hi": 100},
        )
        assert _check_constraint(field_bytes, constraint, _X86)

    def test_bounded_int_out_of_range(self) -> None:
        field_bytes = struct.pack("<I", 200)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"lo": 0, "hi": 100},
        )
        assert not _check_constraint(field_bytes, constraint, _X86)

    def test_null_match(self) -> None:
        field_bytes = struct.pack("<Q", 0)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.NULL,
        )
        assert _check_constraint(field_bytes, constraint, _X86)

    def test_null_no_match(self) -> None:
        field_bytes = struct.pack("<Q", 42)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.NULL,
        )
        assert not _check_constraint(field_bytes, constraint, _X86)

    def test_nonzero_match(self) -> None:
        field_bytes = struct.pack("<I", 42)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.NONZERO,
        )
        assert _check_constraint(field_bytes, constraint, _X86)

    def test_nonzero_no_match(self) -> None:
        field_bytes = struct.pack("<I", 0)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.NONZERO,
        )
        assert not _check_constraint(field_bytes, constraint, _X86)

    def test_list_head_match(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        field_bytes = struct.pack("<QQ", va_lo + 0x1000, va_lo + 0x2000)
        constraint = FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
        )
        assert _check_constraint(field_bytes, constraint, _X86)

    def test_list_head_no_match(self) -> None:
        field_bytes = struct.pack("<QQ", 0x1234, 0x5678)
        constraint = FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
        )
        assert not _check_constraint(field_bytes, constraint, _X86)

    def test_list_head_arm64_tagged_match(self) -> None:
        """A7: tagged list_head pointers (both top-bytes set to tag) match."""
        tagged_a = 0x3FFF_8000_0001_0000
        tagged_b = 0x42FF_8000_0002_0000
        field_bytes = struct.pack("<QQ", tagged_a, tagged_b)
        constraint = FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
        )
        assert _check_constraint(field_bytes, constraint, _ARM)

    def test_too_short_bytes(self) -> None:
        field_bytes = b"\x00"  # Too short for any 8-byte check
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=8,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert not _check_constraint(field_bytes, constraint, _X86)
