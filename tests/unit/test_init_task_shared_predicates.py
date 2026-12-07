"""The init_task predicates and BTF helpers other modules share instead of restating."""

from __future__ import annotations

import pytest

import pakunoda.init_task as init_task
from pakunoda.core.layout_claims import IDLE_COMM_NEEDLES
from pakunoda.init_task import (
    SWAPPER_COMM_HIT_PATTERNS,
    SWAPPER_COMM_PREFIXES,
    btf_named_container,
    is_anonymous_member,
    reads_swapper_comm,
    text_anchor,
)
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType


class TestReadsSwapperComm:
    @pytest.mark.parametrize(
        "comm",
        [
            b"swapper/0\x00\x00\x00\x00\x00\x00\x00",
            b"swapper\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"swapper/0\x00garbage",
        ],
    )
    def test_accepts_init_tasks_comm(self, comm: bytes) -> None:
        assert reads_swapper_comm(comm)

    @pytest.mark.parametrize(
        "comm",
        [
            b"swapper/1\x00\x00\x00\x00\x00\x00\x00",  # an idle task, not init_task
            b"swapper/00\x00\x00\x00\x00\x00",
            b"swappers\x00\x00\x00\x00\x00\x00\x00\x00",
            b"systemd\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"swapper/0",  # no NUL: a truncated read cannot prove the name ended
            b"",
        ],
    )
    def test_refuses_everything_else(self, comm: bytes) -> None:
        assert not reads_swapper_comm(comm)

    def test_prefixes_are_the_shared_needles(self) -> None:
        assert SWAPPER_COMM_PREFIXES is IDLE_COMM_NEEDLES


class _PatternRecorder:
    """Just the two `MemoryDump` calls the comm scan makes, recording each pattern."""

    def __init__(self) -> None:
        self.patterns: list[bytes] = []

    def scan_pattern(self, pattern: bytes, regions: object, max_results: int) -> list[int]:
        self.patterns.append(pattern)
        return []


class TestSwapperCommHitPatterns:
    def test_bytes_are_pinned(self) -> None:
        """The bare needle keeps its second NUL, the zero-filled tail of the comm."""
        assert SWAPPER_COMM_HIT_PATTERNS == (b"swapper/0\x00", b"swapper\x00\x00")

    def test_the_validating_scan_searches_exactly_these_patterns(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(init_task, "max_physical_address", lambda _dump: 0x1000)
        dump = _PatternRecorder()
        assert init_task._validated_swapper_candidates(dump, None, None, None) == []  # type: ignore[arg-type]
        assert tuple(dump.patterns) == SWAPPER_COMM_HIT_PATTERNS


class TestTextAnchor:
    def test_stext_wins_then_text_then_the_hardware_base(self) -> None:
        assert text_anchor({"_stext": 0x10, "_text": 0x20}, 0x30) == (0x10, "_stext")
        assert text_anchor({"_text": 0x20}, 0x30) == (0x20, "_text")
        assert text_anchor({}, 0x30) == (0x30, "the hardware-anchor text base")

    def test_a_zero_address_is_no_answer(self) -> None:
        assert text_anchor({"_stext": 0, "_text": 0}, None) is None

    def test_private_alias_is_the_same_function(self) -> None:
        assert init_task._text_anchor is text_anchor


class _ByName:
    """Just `BTFTypeTable.get_by_name`, over a fixed list."""

    def __init__(self, types: list[BTFType]) -> None:
        self._types = types

    def get_by_name(self, name: str) -> list[BTFType]:
        return [t for t in self._types if t.name == name]


_MEMBER = BTFMember("x", 1, 0)


class TestBtfNamedContainer:
    def test_skips_a_memberless_definition_and_other_kinds(self) -> None:
        forward = BTFType(id=1, kind=BTFKind.STRUCT, name="tk_data")
        union = BTFType(id=2, kind=BTFKind.UNION, name="tk_data", members=[_MEMBER])
        struct = BTFType(id=3, kind=BTFKind.STRUCT, name="tk_data", members=[_MEMBER])
        table = _ByName([forward, union, struct])
        assert btf_named_container(table, "tk_data") is struct  # type: ignore[arg-type]

    def test_kinds_widen_the_match_in_table_order(self) -> None:
        union = BTFType(id=2, kind=BTFKind.UNION, name="u", members=[_MEMBER])
        struct = BTFType(id=3, kind=BTFKind.STRUCT, name="u", members=[_MEMBER])
        table = _ByName([union, struct])
        kinds = (BTFKind.STRUCT, BTFKind.UNION)
        assert btf_named_container(table, "u", kinds) is union  # type: ignore[arg-type]

    def test_none_when_nothing_matches(self) -> None:
        assert btf_named_container(_ByName([]), "clocksource") is None  # type: ignore[arg-type]


class TestIsAnonymousMember:
    @pytest.mark.parametrize(
        ("member", "anonymous"),
        [
            (BTFMember("", 1, 0), True),
            (BTFMember("unnamed_union_3", 1, 0), True),
            (BTFMember("seq", 1, 0, is_anonymous=True), True),
            (BTFMember("seq", 1, 0), False),
        ],
    )
    def test_matches_the_three_spellings(self, member: BTFMember, anonymous: bool) -> None:
        assert is_anonymous_member(member) is anonymous
