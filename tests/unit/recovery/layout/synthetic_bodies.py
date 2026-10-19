"""A `FieldBodies` fake: canned decoded bodies and refusals, no image."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tests.unit.recovery.synthetic_swept import X86_64_ARGS

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DecodedFunction


@dataclass
class FakeFieldBodies:
    """Answers `by_name` from *named*; every other name is refused with *refusals*."""

    named: dict[str, DecodedFunction] = field(default_factory=dict)
    refusals: dict[str, str] = field(default_factory=dict)
    arg_registers: tuple[str, ...] = X86_64_ARGS
    asked: list[str] = field(default_factory=list)

    def by_name(self, name: str, /) -> DecodedFunction | None:
        self.asked.append(name)
        return self.named.get(name)

    def refusal(self, name: str, /) -> str | None:
        return None if name in self.named else self.refusals.get(name)
