"""`_swept_bodies`: the real `SweptBodies` over `_function_reader`.

A body is swept from its start to the next text symbol above it, capped at
`MAX_SWEEP_BYTES`; name lookups resolve through the table without a body
read and refuse completion targets exactly as the function reader does. The
fake reader records each span it is asked for, so the bound a sweep used is
read straight off the log.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import MAX_SWEEP_BYTES
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.symbol_synthesis.code_reads import (
    _function_reader,
    _KernelSweptBodies,
    _swept_bodies,
)

if TYPE_CHECKING:
    from pakunoda.recovery.swept_bodies import SweptBodies

_ARCH = X86_64Arch()
_SHIFT = 0x0A00_0000
_TEXT = 0xFFFF_FFFF_8100_0000
_TEXT_END = _TEXT + 0x10_0000

#: Link-frame table: two adjacent functions, an alias, a non-text symbol,
#: a completion target that is text, and a last function with nothing above.
_SYMBOLS = {
    "first_fn": _TEXT + 0x100,
    "first_alias": _TEXT + 0x100,
    "second_fn": _TEXT + 0x180,
    "far_fn": _TEXT + 0x8000,
    "modules": _TEXT + 0x9000,
    "last_fn": _TEXT + 0xF_0000,
    "some_data": _TEXT_END + 0x40,
}


@dataclass
class _LoggingReader:
    """A `_VaReader` stand-in: every byte is ``ret``, and every read is logged."""

    arch: X86_64Arch = field(default_factory=X86_64Arch)
    reads: list[tuple[int, int]] = field(default_factory=list)

    def raw(self, va: int, size: int) -> bytes | None:
        self.reads.append((va, size))
        return b"\xc3" * size


def _reshift(va: int) -> int:
    return va + _SHIFT


def _is_text(va: int) -> bool:
    return _reshift(_TEXT) <= va < _reshift(_TEXT_END)


def _bodies(reader: _LoggingReader) -> SweptBodies:
    functions = _function_reader(_SYMBOLS, _reshift, reader)  # type: ignore[arg-type]
    bodies = _swept_bodies(functions, _SYMBOLS, _reshift, _is_text, _ARCH)
    assert bodies is not None
    return bodies


def _swept_span(reader: _LoggingReader) -> tuple[int, int]:
    """The last read: the sweep's own span."""
    return reader.reads[-1]


class TestByName:
    def test_bounded_by_the_next_text_symbol(self) -> None:
        reader = _LoggingReader()
        assert _bodies(reader).by_name("first_fn") is not None
        assert _swept_span(reader) == (_reshift(_TEXT + 0x100), 0x80)

    def test_an_alias_does_not_bound_its_own_body(self) -> None:
        reader = _LoggingReader()
        _bodies(reader).by_name("first_alias")
        assert _swept_span(reader) == (_reshift(_TEXT + 0x100), 0x80)

    def test_a_long_gap_is_capped(self) -> None:
        reader = _LoggingReader()
        _bodies(reader).by_name("second_fn")
        assert _swept_span(reader) == (_reshift(_TEXT + 0x180), MAX_SWEEP_BYTES)

    def test_the_last_symbol_takes_the_cap(self) -> None:
        reader = _LoggingReader()
        assert _bodies(reader).by_name("last_fn") is not None
        assert _swept_span(reader) == (_reshift(_TEXT + 0xF_0000), MAX_SWEEP_BYTES)

    def test_a_non_text_symbol_does_not_bound_the_last_function(self) -> None:
        bodies = _bodies(_LoggingReader())
        assert isinstance(bodies, _KernelSweptBodies)
        assert _reshift(_SYMBOLS["some_data"]) not in bodies.text_vas

    def test_a_completion_target_is_refused(self) -> None:
        reader = _LoggingReader()
        assert _bodies(reader).by_name("modules") is None
        assert reader.reads == []

    def test_an_unknown_name_is_none(self) -> None:
        assert _bodies(_LoggingReader()).by_name("no_such_fn") is None


class TestAt:
    def test_mid_function_va_is_bounded_by_the_next_symbol_above(self) -> None:
        reader = _LoggingReader()
        assert _bodies(reader).at(_reshift(_TEXT + 0x140)) is not None
        assert reader.reads == [(_reshift(_TEXT + 0x140), 0x40)]

    def test_a_symbol_va_matches_by_name(self) -> None:
        reader = _LoggingReader()
        _bodies(reader).at(_reshift(_TEXT + 0x100))
        assert reader.reads == [(_reshift(_TEXT + 0x100), 0x80)]

    def test_above_every_symbol_takes_the_cap(self) -> None:
        reader = _LoggingReader()
        _bodies(reader).at(_reshift(_TEXT + 0xF_0010))
        assert reader.reads == [(_reshift(_TEXT + 0xF_0010), MAX_SWEEP_BYTES)]


class TestMemoisation:
    def test_a_body_is_swept_once(self) -> None:
        reader = _LoggingReader()
        bodies = _bodies(reader)
        first = bodies.by_name("first_fn")
        assert bodies.by_name("first_fn") is first
        assert bodies.at(_reshift(_TEXT + 0x100)) is first
        assert len(reader.reads) == 1  # the sweep alone; the name resolves unread

    def test_the_text_va_list_is_built_once(self) -> None:
        bodies = _bodies(_LoggingReader())
        assert isinstance(bodies, _KernelSweptBodies)
        assert bodies.text_vas is bodies.text_vas
        assert list(bodies.text_vas) == sorted(set(bodies.text_vas))

    def test_the_text_va_list_follows_a_grown_table(self) -> None:
        symbols = dict(_SYMBOLS)
        functions = _function_reader(symbols, _reshift, _LoggingReader())  # type: ignore[arg-type]
        bodies = _KernelSweptBodies(functions, symbols, _reshift, _is_text, _ARCH)
        assert bodies.body_limit(_reshift(_TEXT + 0x180)) == MAX_SWEEP_BYTES
        symbols["gap_filled_fn"] = _TEXT + 0x200
        assert bodies.body_limit(_reshift(_TEXT + 0x180)) == 0x80


class TestFactory:
    def test_none_without_a_function_reader(self) -> None:
        assert _swept_bodies(None, _SYMBOLS, _reshift, _is_text, _ARCH) is None

    def test_none_without_a_symbol_table(self) -> None:
        functions = _function_reader(_SYMBOLS, _reshift, _LoggingReader())  # type: ignore[arg-type]
        assert _swept_bodies(functions, None, _reshift, _is_text, _ARCH) is None

    def test_arg_registers_come_from_the_arch(self) -> None:
        assert _bodies(_LoggingReader()).arg_registers == _ARCH.arg_registers

    def test_conforms_to_the_protocol(self) -> None:
        functions = _function_reader(_SYMBOLS, _reshift, _LoggingReader())  # type: ignore[arg-type]
        bodies: SweptBodies = _KernelSweptBodies(functions, _SYMBOLS, _reshift, _is_text, _ARCH)
        assert bodies.by_name("first_fn") is not None
