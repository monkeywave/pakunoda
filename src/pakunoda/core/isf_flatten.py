"""Anonymous-aggregate flattening for ISF type definitions.

Volatility 3 hoists members marked ``"anonymous": true`` into their parent's
namespace at absolute offsets when it loads a profile, recursively and to any
depth (``Version8Format._reduce_fields``). Code that reasons about a profile's
layout outside Volatility has to do the same, or a nested profile appears to
have no ``task_struct.comm`` at all. Randstruct-style kernels wrap most of
``task_struct`` in such a member, so this is the common case for pre-BTF
distribution profiles.

This reimplements Volatility's semantics because ``volatility3`` is an optional
dependency; a unit test pins the two against each other on a nested profile.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

# Depth cap guarding against a malformed or cyclic profile. Volatility itself
# recurses unbounded and trusts the ISF; real nesting is one or two levels.
DEFAULT_MAX_DEPTH = 8


def flatten_isf_fields(
    user_types: Mapping[str, Any],
    struct_name: str,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, dict[str, Any]]:
    """Return a struct's members keyed by name, at offsets relative to it.

    Anonymous aggregate members are replaced by their own members, whose
    offsets are rebased onto the outer struct. Named members are returned
    unchanged apart from that rebasing.

    Returns an empty dict when the struct is absent or malformed, so "no such
    field" and "no such struct" read alike.
    """
    struct = user_types.get(struct_name)
    if not isinstance(struct, dict):
        return {}
    fields = struct.get("fields")
    if not isinstance(fields, dict):
        return {}
    return dict(_reduce_fields(user_types, fields, 0, max_depth))


def member_offset(fields: Mapping[str, Any], name: str) -> int | None:
    """*name*'s ``offset`` within an already-flattened struct, or ``None``.

    A missing member, a non-mapping member and a non-integer ``offset`` all
    give ``None``: the profile does not state where the member sits. Unlike
    `_member_offset`, which defaults to 0 to mirror Volatility, this refuses,
    because callers derive addresses from the answer.
    """
    member = fields.get(name)
    if not isinstance(member, Mapping) or not isinstance(member.get("offset"), int):
        return None
    offset: int = member["offset"]
    return offset


def _reduce_fields(
    user_types: Mapping[str, Any],
    fields: Mapping[str, Any],
    parent_offset: int,
    depth: int,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (name, member) pairs with anonymous aggregates hoisted."""
    for name, member in fields.items():
        if not isinstance(member, dict):
            continue
        offset = parent_offset + _member_offset(member)
        inner = _anonymous_members(user_types, member) if depth > 0 else None
        if inner is None:
            yield name, {**member, "offset": offset}
        else:
            yield from _reduce_fields(user_types, inner, offset, depth - 1)


def _member_offset(member: Mapping[str, Any]) -> int:
    """A member's own offset, defaulting to 0 exactly as Volatility does."""
    offset = member.get("offset", 0)
    return offset if isinstance(offset, int) else 0


def anonymous_type_name(member: Mapping[str, Any]) -> str | None:
    """The type an anonymous aggregate member names, or ``None``.

    The single definition of "this member is hoisted through rather than
    reported", shared by `_anonymous_members` and
    ``experiments/distill_readiness_fixture.py`` so the two cannot disagree.
    """
    if not isinstance(member, dict) or not member.get("anonymous", False):
        return None
    descriptor = member.get("type")
    if not isinstance(descriptor, dict):
        return None
    type_name = descriptor.get("name")
    return type_name if isinstance(type_name, str) else None


def _anonymous_members(
    user_types: Mapping[str, Any], member: Mapping[str, Any]
) -> Mapping[str, Any] | None:
    """Members of an anonymous aggregate, or None if this is not one."""
    type_name = anonymous_type_name(member)
    if type_name is None:
        return None
    subtype = user_types.get(type_name)
    if not isinstance(subtype, dict):
        return None
    fields = subtype.get("fields")
    return fields if isinstance(fields, dict) else None
