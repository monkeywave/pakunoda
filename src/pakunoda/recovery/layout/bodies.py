"""Tier-A reads of named function bodies, for the code leg of the layout recovery.

The code leg recovers a struct offset from the function that touches it: it
asks for ``task_struct``'s accessor by name and reads which field the body
addresses. This module serves those bodies. `ImageFieldBodies` locates the
name in kallsyms, reads the bytes through `ImageReads` (kernel-image VAs, no
page tables) and decodes them once with
`ArchDefinition.decode_field_accesses`, so the same decode serves both the
symbolic ``field_accesses`` and the absolute ``refs``.

A read is bounded twice. It stops at the next kallsyms symbol, because that
is where the function ends, and it never exceeds `BODY_CAP` (the decoders' own
`MAX_SWEEP_BYTES`), because a symbol with no neighbour must not turn into a
scan. It refuses, with a stated reason, a name absent from kallsyms (the
function was inlined or is not in this kernel), an address outside
``[_stext|_text, _etext)`` (not kernel text), an address inside
``[__init_begin, __init_end)`` (init text is freed after boot, so the bytes
there need not be the function), and a read that returned nothing usable.
A refusal is a result, never a guess: the solver reports it as the reason an
accessor was not read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

from pakunoda.arch.data_refs import MAX_SWEEP_BYTES, no_decoder
from pakunoda.arch.field_access import current_task_addresses
from pakunoda.recovery.layout.sizes import KallsymsIndex

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.layout.reads import ImageReads

#: The most bytes of one function body that are read and decoded: all the decoders take.
BODY_CAP = MAX_SWEEP_BYTES

#: The fewest bytes that can hold one instruction on any supported architecture.
MINIMUM_BODY_BYTES = 4

NOT_IN_KALLSYMS_REFUSAL = "{name} is not in kallsyms (inlined or absent)"
OUTSIDE_TEXT_REFUSAL = "{name} lies outside [_stext,_etext)"
INIT_TEXT_REFUSAL = "{name} lies inside __init text (freed after boot)"
SHORT_READ_REFUSAL = "{name}: the image read came back short"
NO_TEXT_BOUNDS_REFUSAL = (
    "code leg: kallsyms names no _stext/_text or no _etext, so text has no bounds"
)


class FieldBodies(Protocol):
    """Decoded bodies of kernel functions by name, with the reason when one is refused."""

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The architecture's integer argument registers, as decoders name them."""

    def by_name(self, name: str, /) -> DecodedFunction | None:
        """The decoded body of the function the dump names *name*, or None."""

    def refusal(self, name: str, /) -> str | None:
        """Why `by_name` answered None for *name*; None if it was served or not asked."""


def text_bounds(symbols: Mapping[str, int]) -> tuple[int, int] | None:
    """``[_stext or _text, _etext)``, or None when either end is not named."""
    start = symbols.get("_stext", symbols.get("_text"))
    end = symbols.get("_etext")
    return None if start is None or end is None else (start, end)


def init_text_bounds(symbols: Mapping[str, int]) -> tuple[int, int] | None:
    """``[__init_begin, __init_end)``, or None when either end is not named."""
    begin, end = symbols.get("__init_begin"), symbols.get("__init_end")
    return None if begin is None or end is None else (begin, end)


def _within(va: int, bounds: tuple[int, int] | None) -> bool:
    return bounds is not None and bounds[0] <= va < bounds[1]


@dataclass(frozen=True)
class ImageFieldBodies:
    """`FieldBodies` over Tier A reads; build one with `image_field_bodies`.

    Each name is decoded at most once. The memo (a str value is the refusal) is
    mutated although the dataclass is frozen, and takes no part in equality.
    """

    image: ImageReads
    arch: ArchDefinition
    symbols: Mapping[str, int]
    index: KallsymsIndex
    text: tuple[int, int]
    init_text: tuple[int, int] | None
    current_vas: frozenset[int]
    _served: dict[str, DecodedFunction | str] = field(
        default_factory=dict,
        compare=False,
        repr=False,
    )

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The architecture's integer argument registers, as decoders name them."""
        return self.arch.arg_registers

    def by_name(self, name: str, /) -> DecodedFunction | None:
        """The decoded body of *name*, decoding it on first ask; None when refused."""
        if name not in self._served:
            self._served[name] = self._decode(name)
        served = self._served[name]
        return None if isinstance(served, str) else served

    def refusal(self, name: str, /) -> str | None:
        """The refusal sentence recorded for *name*; None if served or not asked."""
        served = self._served.get(name)
        return served if isinstance(served, str) else None

    def _decode(self, name: str) -> DecodedFunction | str:
        """The decoded body of *name*, or the refusal sentence that explains why not."""
        va, reason = self._placement_refusal(name)
        if reason is None:
            code = self.image.raw(va, self.index.window_length(va, BODY_CAP))
            if code is not None and len(code) >= MINIMUM_BODY_BYTES:
                decoded = self.arch.decode_field_accesses(
                    code,
                    va,
                    current_task_vas=self.current_vas,
                )
                # An arch without a decoder answers `no_decoder` (pakunoda.arch.data_refs).
                return decoded.stop_reason if decoded == no_decoder(self.arch.name) else decoded
            reason = SHORT_READ_REFUSAL
        return reason.format(name=name)

    def _placement_refusal(self, name: str) -> tuple[int, str | None]:
        """``(va, refusal template)`` for *name*; the template is None when it may be read."""
        va = self.symbols.get(name)
        if va is None:
            return 0, NOT_IN_KALLSYMS_REFUSAL
        if not _within(va, self.text):
            return va, OUTSIDE_TEXT_REFUSAL
        if _within(va, self.init_text):
            return va, INIT_TEXT_REFUSAL
        return va, None


def image_field_bodies(
    image: ImageReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
) -> ImageFieldBodies | None:
    """Field bodies over *image*, or None when kallsyms bounds no kernel text."""
    text = text_bounds(symbols)
    if text is None:
        return None
    return ImageFieldBodies(
        image,
        arch,
        symbols,
        KallsymsIndex.build(symbols, arch),
        text,
        init_text_bounds(symbols),
        current_task_addresses(arch, symbols),
    )
