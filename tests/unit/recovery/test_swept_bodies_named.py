"""Tests for `swept_bodies.named_bodies`, over the `synthetic_swept` fakes."""

from __future__ import annotations

from pakunoda.recovery.swept_bodies import named_bodies
from tests.unit.recovery.synthetic_swept import FakeSweptBodies, body, ref

_FIRST = body(ref(0xFFFF_FFFF_8200_0000))
_SECOND = body(ref(0xFFFF_FFFF_8200_1000))


def _bodies() -> FakeSweptBodies:
    return FakeSweptBodies(named={"first": _FIRST, "second": _SECOND})


class TestNamedBodies:
    def test_returns_bodies_in_the_order_names_are_given(self) -> None:
        assert named_bodies(_bodies(), ("second", "first")) == [_SECOND, _FIRST]

    def test_skips_names_the_dump_does_not_carry(self) -> None:
        assert named_bodies(_bodies(), ("absent", "first", "missing")) == [_FIRST]

    def test_no_readable_name_gives_an_empty_list(self) -> None:
        assert named_bodies(_bodies(), ("absent",)) == []

    def test_no_names_gives_an_empty_list(self) -> None:
        assert named_bodies(_bodies(), ()) == []

    def test_accepts_any_iterable_of_names(self) -> None:
        names = (name for name in ("first", "second"))
        assert named_bodies(_bodies(), names) == [_FIRST, _SECOND]

    def test_a_repeated_name_is_listed_each_time(self) -> None:
        assert named_bodies(_bodies(), ("first", "first")) == [_FIRST, _FIRST]
