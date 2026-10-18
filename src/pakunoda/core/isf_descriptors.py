"""The ISF type-descriptor grammar: what a descriptor references, and whether it resolves.

One walk, shared by the two modules that must agree about it: the emitter
(``generators.isf_generator``), which refuses to write a reference it cannot
satisfy, and the checker (``generators.isf_validator``), which reports one that
slipped through anyway. Neither can host it. ``isf_validator`` already imports
``isf_generator`` for the depth cap, so importing back would be a cycle -- and
restating the grammar in both is precisely how an emitter and its own checker
come to disagree about what a descriptor means.

``core.isf_flatten`` was considered as the home and rejected. It handles ISF
type shapes too, and is already imported by the validator, so it would have
cost no new module. But its single responsibility is mirroring Volatility's
``Version8Format._reduce_fields`` -- a claim a unit test pins against
Volatility itself -- and that claim is only legible while the module contains
nothing else. A descriptor-reference walk is not part of what Volatility's
flattener does, and ``from pakunoda.core.isf_flatten import missing_targets``
would read as a mistake at the emitter's call site.

The grammar described here is the one ``isf_generator._make_type_descriptor``
emits: every descriptor is either one of the four naming kinds, a
``pointer``/``array`` wrapping a ``subtype``, a ``bitfield`` wrapping a
``type``, or a terminal ``function`` (which carries neither a name nor a
subtype).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping

#: How deep the emitter builds and the walk follows. Owned here rather than by
#: `isf_generator` because both sides of the emit/check pair need it and only
#: one of them can import the other; `isf_generator` re-exports the name it has
#: always exported, so nothing outside sees the move.
#:
#: For the emitter this is where descriptor construction stops and returns
#: void, so nothing Pakunoda writes can nest deeper. A donor profile is not
#: bound by that, so for the walk the same number is a guard against unbounded
#: walking on a hostile or cyclic descriptor rather than a correctness knob.
MAX_RESOLVE_DEPTH = 32

#: Which ISF section a terminal type descriptor's ``name`` must be a key of.
DESCRIPTOR_SECTIONS: dict[str, str] = {
    "base": "base_types",
    "struct": "user_types",
    "union": "user_types",
    "enum": "enums",
}

#: The section names `DESCRIPTOR_SECTIONS` can yield, which is exactly the key
#: set `missing_targets` requires of its ``sections`` argument.
SECTION_NAMES: tuple[str, ...] = ("base_types", "user_types", "enums")

#: Base-type names excused from resolution. Defensive only: ``void`` is in fact
#: a ``base_types`` key in all 20 corpus profiles -- Pakunoda emits it
#: (``isf_generator.required_base_types``) and so does dwarf2json. It is
#: whitelisted because ``known_symbols.get_symbol_type`` hands out
#: ``{"kind": "base", "name": "void"}`` as its universal fallback, so a profile
#: that ever stopped declaring it would turn every untyped symbol into a
#: spurious finding at once -- and, on the emitter side, would make the guard
#: reject its own fallback.
ALWAYS_RESOLVABLE_BASE_TYPES = frozenset({"void"})


#: The key under which each wrapping descriptor kind nests its one child. A
#: bitfield nests under "type", not "subtype" -- the one place the descriptor
#: grammar breaks its own convention. Every other kind names no child.
_CHILD_KEYS: dict[str, str] = {
    "pointer": "subtype",
    "array": "subtype",
    "bitfield": "type",
}


def descriptor_targets(desc: Any) -> tuple[tuple[str, str], ...]:
    """Every ``(section, name)`` an ISF type descriptor must resolve.

    At most one, always: the four naming kinds name exactly one target and
    terminate, ``pointer``/``array``/``bitfield`` each delegate to exactly one
    child, and ``function`` and unknown kinds name none. The chain is therefore
    unwound in a loop rather than by recursion into a generator -- the
    descriptor walk is the whole cost of ``dangling_type_references``, and a
    generator frame per descriptor per nesting level dominated it (measured
    110 ms -> 63 ms on a 139k-symbol profile). The plural name and tuple return
    are kept because "the targets of a descriptor" is the grammar-level
    contract; that the set happens to hold at most one element is an
    implementation fact.

    Unknown kinds name nothing rather than raising, so a future ISF revision
    that adds a descriptor kind degrades to "not checked" instead of to a
    false finding.

    The loop runs ``MAX_RESOLVE_DEPTH + 1`` times, which is depths ``0``
    through the cap inclusive -- the same descriptors the recursive form
    visited before it refused to go deeper.
    """
    for _ in range(MAX_RESOLVE_DEPTH + 1):
        if not isinstance(desc, dict):
            return ()

        kind = desc.get("kind")
        if not isinstance(kind, str):
            return ()

        section = DESCRIPTOR_SECTIONS.get(kind)
        if section is not None:
            name = desc.get("name")
            return ((section, name),) if isinstance(name, str) else ()

        child_key = _CHILD_KEYS.get(kind)
        if child_key is None:
            return ()
        desc = desc.get(child_key)
    return ()


def missing_targets(desc: Any, sections: Mapping[str, Any]) -> list[str]:
    """The target names in ``desc`` that no section of the ISF defines.

    ``sections`` is indexed, not ``.get``-ed: callers build it with all of
    `SECTION_NAMES` unconditionally present, and those are exactly the values
    `DESCRIPTOR_SECTIONS` can yield. Membership is tested with ``in``, so any
    mapping-shaped section works -- a live ``TypeStore``'s dicts as readily as
    a parsed profile's.
    """
    for section, name in descriptor_targets(desc):
        if name in sections[section]:
            continue
        if section == "base_types" and name in ALWAYS_RESOLVABLE_BASE_TYPES:
            continue
        return [name]
    return []


def descriptor_resolves(desc: Any, sections: Mapping[str, Any]) -> bool:
    """Whether every type ``desc`` references is defined by ``sections``.

    The emitter's phrasing of `missing_targets`: it does not need to know
    *which* name is absent, only whether it is about to write a reference the
    profile cannot satisfy.
    """
    return not missing_targets(desc, sections)
