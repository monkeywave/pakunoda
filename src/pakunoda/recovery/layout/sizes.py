"""Kallsyms adjacency: the window a static instance can occupy, and the size bound it implies.

A static instance such as ``init_task`` cannot extend past the next kallsyms
symbol at a higher address, so that distance is an *upper bound* on the
struct's size. The bound is never an exact size -- the next symbol may sit
after padding, or after an object kallsyms does not name -- so it is emitted
only as a `LayoutTier.BOUND` claim, and the anchor scan uses it to clip its
window so that words of the neighbouring object never count as hits.

`KallsymsIndex` is the address-side view of the symbol table the anchor rules
need: addresses grouped by name (aliases at one address are common), kernel
VAs only (per-CPU symbols sit at tiny offsets like ``0x4000`` and must never
match a word), and the span the image occupies.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.recovery.layout.rules import WINDOW_CAP

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


class KernelVaArch(Protocol):
    """The one architecture question this module asks."""

    def is_kernel_va(self, value: int) -> bool: ...


@dataclass(frozen=True)
class KallsymsIndex:
    """Kernel-VA kallsyms symbols indexed by address.

    ``addresses`` is sorted and distinct; ``names`` maps each address to the
    names at it, in sorted order so evidence strings are stable; ``by_name``
    is the kernel-VA half of the table itself, so a rule's targets resolve
    by lookup rather than by a scan over every address.
    """

    addresses: tuple[int, ...]
    names: Mapping[int, tuple[str, ...]]
    by_name: Mapping[str, int]

    @classmethod
    def build(cls, symbols: Mapping[str, int], arch: KernelVaArch) -> KallsymsIndex:
        """Index the kernel-VA entries of ``symbols``; the rest are dropped."""
        by_name = {name: va for name, va in symbols.items() if arch.is_kernel_va(va)}
        grouped: dict[int, list[str]] = {}
        for name, address in by_name.items():
            grouped.setdefault(address, []).append(name)
        names = {address: tuple(sorted(found)) for address, found in grouped.items()}
        return cls(tuple(sorted(names)), names, by_name)

    def names_at(self, address: int) -> tuple[str, ...]:
        return self.names.get(address, ())

    def addresses_of(self, names: Iterable[str]) -> frozenset[int]:
        """Every address any of ``names`` resolves to."""
        return frozenset(self.by_name[name] for name in names if name in self.by_name)

    def next_after(self, address: int) -> tuple[int, tuple[str, ...]] | None:
        """The first indexed address above ``address`` and its names."""
        position = bisect_right(self.addresses, address)
        if position >= len(self.addresses):
            return None
        following = self.addresses[position]
        return following, self.names[following]

    def in_image_span(self, value: int) -> bool:
        """True when ``value`` lies within the addresses kallsyms names (the image)."""
        return bool(self.addresses) and self.addresses[0] <= value <= self.addresses[-1]

    def window_length(self, base: int, cap: int = WINDOW_CAP) -> int:
        """Bytes from ``base`` to the next symbol, capped at ``cap``."""
        following = self.next_after(base)
        if following is None:
            return cap
        return min(following[0] - base, cap)


def size_bound_claim(
    struct: str, instance: str, base: int, index: KallsymsIndex, cap: int = WINDOW_CAP
) -> LayoutClaim | None:
    """A BOUND size claim for ``struct`` from the symbol after ``instance``, when within ``cap``."""
    following = index.next_after(base)
    if following is None or following[0] - base > cap:
        return None
    distance = following[0] - base
    evidence = f"{instance}+{distance:#x} == &{'/'.join(following[1])} (next kallsyms symbol)"
    return LayoutClaim(
        struct, None, None, distance, LayoutTier.BOUND, "anchor", evidence=(evidence,)
    )
