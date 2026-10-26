"""`ImageFieldBodies`: bounded, memoised, refusing reads of named function bodies."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

import pytest

from pakunoda.arch.data_refs import DecodedFunction, no_decoder
from pakunoda.recovery.layout.bodies import (
    BODY_CAP,
    INIT_TEXT_REFUSAL,
    NO_TEXT_BOUNDS_REFUSAL,
    NOT_IN_KALLSYMS_REFUSAL,
    OUTSIDE_TEXT_REFUSAL,
    SHORT_READ_REFUSAL,
    FieldBodies,
    ImageFieldBodies,
    image_field_bodies,
    init_text_bounds,
    text_bounds,
)
from tests.unit.recovery.layout.synthetic_bodies import FakeFieldBodies
from tests.unit.recovery.synthetic_swept import X86_64_ARGS

_TEXT = 0xFFFFFFFF81000000
_ETEXT = _TEXT + 0x10000
_BODY = DecodedFunction(refs=(), complete=True, stop_reason="ret")


@dataclass
class _Image:
    """An `ImageReads` stand-in: serves *length* filler bytes unless *short*."""

    short: bool = False
    calls: list[tuple[int, int]] = field(default_factory=list)

    def raw(self, va: int, length: int, /) -> bytes | None:
        self.calls.append((va, length))
        return None if self.short else b"\x90" * length


@dataclass
class _Arch:
    name: str = "fake"
    arg_registers: tuple[str, ...] = X86_64_ARGS
    current_task_symbols: tuple[str, ...] = ("current_task",)
    decoded: list[tuple[int, int, frozenset[int]]] = field(default_factory=list)
    answer: DecodedFunction = _BODY

    def is_kernel_va(self, va: int) -> bool:
        return va >= 0xFFFF000000000000

    def decode_field_accesses(
        self,
        code: bytes,
        va: int,
        *,
        current_task_vas: Any = (),
    ) -> DecodedFunction:
        self.decoded.append((len(code), va, frozenset(current_task_vas)))
        return self.answer


_SYMBOLS = {
    "_stext": _TEXT,
    "_etext": _ETEXT,
    "__init_begin": _TEXT + 0x8000,
    "__init_end": _TEXT + 0x9000,
    "near": _TEXT + 0x100,
    "next_one": _TEXT + 0x140,
    "far": _TEXT + 0x1000,
    "init_fn": _TEXT + 0x8100,
    "data": _ETEXT + 0x10,
    "current_task": _ETEXT + 0x2000,
}


def _bodies(
    symbols: dict[str, int] | None = None,
    *,
    short: bool = False,
) -> tuple[ImageFieldBodies, _Image, _Arch]:
    image, arch = _Image(short=short), _Arch()
    built = image_field_bodies(cast("Any", image), cast("Any", arch), symbols or _SYMBOLS)
    assert built is not None
    return built, image, arch


class TestWindow:
    def test_window_is_the_gap_to_the_next_symbol(self) -> None:
        bodies, image, _ = _bodies()
        assert bodies.by_name("near") is _BODY
        assert image.calls == [(_TEXT + 0x100, 0x40)]

    def test_window_is_capped(self) -> None:
        bodies, image, arch = _bodies()
        bodies.by_name("far")
        assert image.calls == [(_TEXT + 0x1000, BODY_CAP)]
        assert arch.decoded[0][0] == BODY_CAP

    def test_current_task_addresses_are_passed_through(self) -> None:
        bodies, _, arch = _bodies()
        bodies.by_name("near")
        assert arch.decoded == [(0x40, _TEXT + 0x100, frozenset({_ETEXT + 0x2000}))]

    def test_arg_registers_come_from_the_arch(self) -> None:
        bodies, _, _ = _bodies()
        assert bodies.arg_registers == X86_64_ARGS


class TestMemo:
    def test_one_decode_per_name(self) -> None:
        bodies, image, arch = _bodies()
        assert bodies.by_name("near") is bodies.by_name("near")
        assert len(arch.decoded) == 1
        assert len(image.calls) == 1

    def test_a_refusal_is_memoised_too(self) -> None:
        bodies, image, _ = _bodies(short=True)
        assert bodies.by_name("near") is None
        assert bodies.by_name("near") is None
        assert len(image.calls) == 1


class TestRefusals:
    def test_absent_name(self) -> None:
        bodies, _, _ = _bodies()
        assert bodies.by_name("inlined") is None
        assert bodies.refusal("inlined") == NOT_IN_KALLSYMS_REFUSAL.format(name="inlined")

    def test_outside_text(self) -> None:
        bodies, image, _ = _bodies()
        assert bodies.by_name("data") is None
        assert bodies.refusal("data") == OUTSIDE_TEXT_REFUSAL.format(name="data")
        assert image.calls == []

    def test_init_text(self) -> None:
        bodies, image, _ = _bodies()
        assert bodies.by_name("init_fn") is None
        assert bodies.refusal("init_fn") == INIT_TEXT_REFUSAL.format(name="init_fn")
        assert image.calls == []

    def test_short_read_when_the_image_answers_none(self) -> None:
        bodies, _, _ = _bodies(short=True)
        assert bodies.by_name("near") is None
        assert bodies.refusal("near") == SHORT_READ_REFUSAL.format(name="near")

    def test_an_arch_without_a_decoder_is_a_refusal_with_its_reason(self) -> None:
        bodies, _, arch = _bodies()
        arch.name = "fakearch"
        arch.answer = no_decoder("fakearch")
        assert bodies.by_name("near") is None
        assert bodies.refusal("near") == no_decoder("fakearch").stop_reason

    def test_served_or_unasked_names_have_no_refusal(self) -> None:
        bodies, _, _ = _bodies()
        bodies.by_name("near")
        assert bodies.refusal("near") is None
        assert bodies.refusal("never_asked") is None

    def test_without_init_bounds_nothing_is_init_text(self) -> None:
        symbols = {k: v for k, v in _SYMBOLS.items() if not k.startswith("__init")}
        bodies, _, _ = _bodies(symbols)
        assert bodies.by_name("init_fn") is _BODY


class TestFactory:
    def test_none_without_etext(self) -> None:
        symbols = {k: v for k, v in _SYMBOLS.items() if k != "_etext"}
        assert image_field_bodies(cast("Any", _Image()), cast("Any", _Arch()), symbols) is None
        assert "_etext" in NO_TEXT_BOUNDS_REFUSAL

    def test_text_falls_back_when_stext_is_absent(self) -> None:
        assert text_bounds({"_text": 5, "_etext": 9}) == (5, 9)

    def test_stext_wins_over_text(self) -> None:
        assert text_bounds({"_stext": 6, "_text": 5, "_etext": 9}) == (6, 9)

    @pytest.mark.parametrize("symbols", [{}, {"_text": 1}, {"_etext": 2}])
    def test_text_bounds_need_both_ends(self, symbols: dict[str, int]) -> None:
        assert text_bounds(symbols) is None

    def test_init_bounds(self) -> None:
        assert init_text_bounds({"__init_begin": 1, "__init_end": 2}) == (1, 2)
        assert init_text_bounds({"__init_begin": 1}) is None

    def test_current_vas_empty_without_the_symbol(self) -> None:
        symbols = {k: v for k, v in _SYMBOLS.items() if k != "current_task"}
        bodies, _, _ = _bodies(symbols)
        assert bodies.current_vas == frozenset()


class TestFake:
    def test_fake_satisfies_the_protocol(self) -> None:
        fake: FieldBodies = FakeFieldBodies({"a": _BODY}, {"b": "gone"})
        assert fake.by_name("a") is _BODY
        assert fake.refusal("a") is None
        assert fake.by_name("b") is None
        assert fake.refusal("b") == "gone"
        assert fake.arg_registers == X86_64_ARGS
