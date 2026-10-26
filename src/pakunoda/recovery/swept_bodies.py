"""The code-route inputs shared by the R242 name-free data-symbol recoveries.

With ``CONFIG_KALLSYMS_ALL=n`` kallsyms names text only, and with
``CONFIG_KALLSYMS=n`` only the exported functions survive (through
``__ksymtab``). A data symbol such as ``mod_tree`` or ``prog_idr`` is then
found by reading the function that touches it. Reading a function *whole*
matters: an early return in ``bpf_prog_by_id`` hides every reference behind it
from the default decode, which stops at the first exit. These recoveries
therefore read bodies through `ArchDefinition.sweep_data_references`, bounded
by the next known text symbol where one is known, and by the decoder's own
end detection otherwise.

This module states what a recovery may ask for, so that each recovery is
testable with a fake, and `data_symbols` supplies the one real implementation.
`named_bodies` reads a list of named bodies, and `reachable_bodies` is the
one bounded callee walk the recoveries share.
Every address here is a runtime VA, in the frame the dump was captured in.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pakunoda.recovery.code_anchored import direct_callees

if TYPE_CHECKING:
    from collections.abc import Iterable

    from pakunoda.arch.data_refs import DecodedFunction


class SweptBodies(Protocol):
    """Whole-body decodes of kernel functions, by name or by runtime VA.

    `by_name` answers only for a name the dump itself still carries: any
    kallsyms text symbol under ``KALLSYMS_ALL=n``, an exported function under
    ``KALLSYMS=n``. It never answers for a completion target, so a recovery
    cannot read back the symbol it is recovering. `at` decodes the function
    starting at *va*. That is how a recovery follows a call into a function
    that has no name in the dump (``symbol_put_addr`` → ``__module_address``).
    Both return None when the body cannot be read.
    """

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The architecture's integer argument registers, as decoders name them."""

    def by_name(self, name: str, /) -> DecodedFunction | None:
        """The swept body of the function the dump names *name*."""

    def at(self, va: int, /) -> DecodedFunction | None:
        """The swept body of the function starting at runtime *va*."""


def named_bodies(bodies: SweptBodies, names: Iterable[str]) -> list[DecodedFunction]:
    """The readable bodies of *names*, in order, unreadable names skipped.

    Each name is asked of `SweptBodies.by_name`; a None answer is dropped, so
    the result says nothing about which name a body belongs to.
    """
    found = (bodies.by_name(name) for name in names)
    return [body for body in found if body is not None]


def reachable_bodies(
    bodies: SweptBodies,
    roots: Iterable[DecodedFunction],
    *,
    depth: int,
    budget: int,
) -> list[DecodedFunction]:
    """Bodies reachable from *roots* by direct calls, *depth* deep, at most *budget*.

    The roots themselves are not listed. Depth first in instruction order, not
    breadth first: an exported body whose sweep ran past its end (no symbol
    size under ``KALLSYMS=n``) lists its own callees first and its
    neighbours' after them, so a breadth-first walk could spend the whole
    budget on a neighbour's depth-1 callees and never reach the depth-two
    target (measured on 6.1: 42 callees from a 4096-byte capped
    ``symbol_put_addr`` sweep).
    """
    found: list[DecodedFunction] = []
    expanded: dict[int, int] = {}
    for root in roots:
        _visit_callees(bodies, root, depth, _Walk(budget, expanded, found))
    return found


@dataclass(frozen=True)
class _Walk:
    """One walk's budget and its shared bookkeeping.

    *expanded* maps a callee to the depth left when it was last expanded, so a
    callee first met deep is expanded again when met shallower, but is listed
    in *found* only once.
    """

    budget: int
    expanded: dict[int, int]
    found: list[DecodedFunction]


def _visit_callees(bodies: SweptBodies, body: DecodedFunction, depth: int, walk: _Walk) -> None:
    """Append *body*'s callees to the walk, each followed by its own, *depth* deep."""
    for target in direct_callees(body):
        if len(walk.found) >= walk.budget:
            return
        if walk.expanded.get(target, -1) >= depth - 1:
            continue
        first_visit = target not in walk.expanded
        walk.expanded[target] = depth - 1
        callee = bodies.at(target)
        if callee is None:
            continue
        if first_visit:
            walk.found.append(callee)
        if depth > 1:
            _visit_callees(bodies, callee, depth - 1, walk)
