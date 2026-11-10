"""The ISF type-descriptor grammar: what a descriptor references, and whether it resolves.

One walk, shared by the emitter (``generators.isf_generator``), which refuses to
write a reference it cannot satisfy, and the checker
(``generators.isf_validator``), which reports one that slipped through. Keeping
the grammar in one place stops the two from disagreeing about what a
descriptor means; it lives in neither, because the validator imports the
generator.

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

#: How deep the emitter builds and the walk follows (`isf_generator`
#: re-exports it). The emitter returns void at this depth, so nothing Pakunoda
#: writes nests deeper; for a donor profile the walk uses it as a guard against
#: a hostile or cyclic descriptor.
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

#: Base-type names excused from resolution. Defensive: Pakunoda and dwarf2json
#: both emit ``void``, but ``known_symbols.get_symbol_type`` hands out
#: ``{"kind": "base", "name": "void"}`` as its universal fallback, so a profile
#: without it would turn every untyped symbol into a spurious finding and make
#: the emitter's guard reject its own fallback.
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

    At most one, so the wrapper chain is unwound in a loop, up to
    `MAX_RESOLVE_DEPTH` inclusive. ``function`` and unknown kinds name nothing,
    so a future descriptor kind degrades to "not checked", not a false finding.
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

    ``sections`` must hold every one of `SECTION_NAMES`; each section only
    needs to support ``in``, so a live ``TypeStore``'s dicts work as readily
    as a parsed profile's.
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

    The emitter's phrasing of `missing_targets`, which needs only a yes or no.
    """
    return not missing_targets(desc, sections)
