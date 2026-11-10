"""SSL schema: declarative struct signature definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class FieldConstraintKind(Enum):
    """Type of constraint on a struct field."""

    KERNEL_VA = "kernel_va"
    BOUNDED_INT = "bounded_int"
    EXACT_VALUE = "exact_value"
    STRING_MATCH = "string_match"
    LIST_HEAD = "list_head"
    SELF_POINTER = "self_pointer"
    NULL = "null"
    NONZERO = "nonzero"
    ALIGNED = "aligned"
    PRINTABLE_ASCII = "printable_ascii"


@dataclass(frozen=True)
class FieldConstraint:
    """A single constraint on a field at a given offset range."""

    offset_range: tuple[int, int]  # (min_offset, max_offset) across kernel versions
    size: int  # field size in bytes (0 = pointer_size)
    kind: FieldConstraintKind
    params: dict[str, object] = field(default_factory=dict)
    required: bool = True  # False = bonus evidence
    entropy_bits: float = 0.0  # estimated bits of entropy for cascade ordering

    def __post_init__(self) -> None:
        if self.kind is FieldConstraintKind.BOUNDED_INT:
            _require_int_bounds(self.params)


#: The inclusive bounds every BOUNDED_INT constraint must state in ``params``.
BOUNDED_INT_BOUNDS = ("min", "max")


def _require_int_bounds(params: dict[str, object]) -> None:
    """Raise ValueError unless *params* states integer bounds ``min <= max``.

    Checked at construction so a misnamed bound fails when the definitions
    load instead of silently widening the constraint to any 32-bit value.
    """
    missing = [key for key in BOUNDED_INT_BOUNDS if not isinstance(params.get(key), int)]
    if missing:
        raise ValueError(f"BOUNDED_INT constraint needs integer params {missing}, got {params!r}")
    if int(str(params["min"])) > int(str(params["max"])):
        raise ValueError(f"BOUNDED_INT constraint has min > max: {params!r}")


@dataclass(frozen=True)
class SSLSignature:
    """Declarative structural signature for a kernel struct."""

    name: str
    struct_type: str
    description: str
    min_size: int
    max_size: int
    constraints: tuple[FieldConstraint, ...]
    anchor_string: bytes | None = None  # String to search for (e.g. b"swapper")
    min_match_ratio: float = 0.7
