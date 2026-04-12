"""Tests for SSLMatcher and constraint checking."""
from __future__ import annotations

import struct

from pakunoda.research.structural.signatures.matcher import _check_constraint
from pakunoda.research.structural.signatures.schema import (
    FieldConstraint,
    FieldConstraintKind,
)


class TestCheckConstraint:
    def test_kernel_va_match(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        field_bytes = struct.pack("<Q", 0xFFFF_8880_1234_5678)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert _check_constraint(field_bytes, constraint, va_lo, va_hi)

    def test_kernel_va_no_match(self) -> None:
        field_bytes = struct.pack("<Q", 0x0000_1234_5678_9ABC)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert not _check_constraint(
            field_bytes, constraint, 0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF
        )

    def test_bounded_int_match(self) -> None:
        field_bytes = struct.pack("<I", 42)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"lo": 0, "hi": 100},
        )
        assert _check_constraint(field_bytes, constraint, 0, 0)

    def test_bounded_int_out_of_range(self) -> None:
        field_bytes = struct.pack("<I", 200)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"lo": 0, "hi": 100},
        )
        assert not _check_constraint(field_bytes, constraint, 0, 0)

    def test_null_match(self) -> None:
        field_bytes = struct.pack("<Q", 0)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.NULL,
        )
        assert _check_constraint(field_bytes, constraint, 0, 0)

    def test_null_no_match(self) -> None:
        field_bytes = struct.pack("<Q", 42)
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.NULL,
        )
        assert not _check_constraint(field_bytes, constraint, 0, 0)

    def test_nonzero_match(self) -> None:
        field_bytes = struct.pack("<I", 42)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.NONZERO,
        )
        assert _check_constraint(field_bytes, constraint, 0, 0)

    def test_nonzero_no_match(self) -> None:
        field_bytes = struct.pack("<I", 0)
        constraint = FieldConstraint(
            offset_range=(0, 4),
            size=4,
            kind=FieldConstraintKind.NONZERO,
        )
        assert not _check_constraint(field_bytes, constraint, 0, 0)

    def test_list_head_match(self) -> None:
        va_lo = 0xFFFF_8000_0000_0000
        va_hi = 0xFFFF_FFFF_FFFF_FFFF
        field_bytes = struct.pack("<QQ", va_lo + 0x1000, va_lo + 0x2000)
        constraint = FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
        )
        assert _check_constraint(field_bytes, constraint, va_lo, va_hi)

    def test_list_head_no_match(self) -> None:
        field_bytes = struct.pack("<QQ", 0x1234, 0x5678)
        constraint = FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
        )
        assert not _check_constraint(
            field_bytes, constraint, 0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF
        )

    def test_too_short_bytes(self) -> None:
        field_bytes = b"\x00"  # Too short for any 8-byte check
        constraint = FieldConstraint(
            offset_range=(0, 8),
            size=8,
            kind=FieldConstraintKind.KERNEL_VA,
        )
        assert not _check_constraint(field_bytes, constraint, 0, 0)
