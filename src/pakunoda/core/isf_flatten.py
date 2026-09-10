"""Anonymous-aggregate flattening for ISF type definitions.

Volatility 3 hoists members marked ``"anonymous": true`` into their parent's
namespace at absolute offsets when it loads a profile, recursively and to any
depth (``Version8Format._reduce_fields``). Any code that reasons about a
profile's layout outside Volatility has to do the same, or a legitimately
nested profile appears to have no ``task_struct.comm`` at all -- which is how a
mis-selected donor profile can score well on a field-agreement metric while
being useless for process enumeration.

Kernels built with randstruct-style layout randomisation wrap most of
``task_struct`` in exactly such an anonymous member, so this is the common case
for pre-BTF distribution profiles rather than an exotic one.

This mirrors Volatility's semantics deliberately. The evaluation harness reads
its offsets from Volatility itself (see ``experiments/isf_flatten.py``); this
module exists because ``volatility3`` is an optional dependency and the
fallback-profile probe runs in the production path. A unit test pins the two
implementations against each other on a real nested profile so they cannot
drift apart.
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

    Returns an empty dict when the struct is absent or malformed, so callers
    can treat "no such field" and "no such struct" alike -- both mean the
    profile cannot describe the layout being asked about.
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

    The single-member counterpart to `flatten_isf_fields`, for the callers
    that want one offset rather than a whole layout. "No such member", "the
    member is not a mapping" and "its ``offset`` is not an integer" all
    collapse to ``None``, because each of them means the same thing: the
    profile does not state where that member sits.

    Deliberately *not* `_member_offset`, which is the flattener's own rebasing
    rule and defaults a malformed offset to 0 to mirror Volatility. A caller
    that derives an address from the answer needs the refusal instead -- see
    ``init_task.TaskStructLayout.from_isf``, which for that same reason also
    reads a flattened ``comm`` offset of 0 as unstated, and
    ``donor_data_symbols``, whose every consumer compares the result against
    an address it computed itself.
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
    reported": `_anonymous_members` uses it to find the fields to hoist, and
    ``experiments/distill_readiness_fixture.py`` uses it to keep exactly the
    types a distilled profile must retain for that hoisting to still happen.
    Two readings of anonymity would let the fixture drop a type the flattener
    still walks, and a test would then pass for the wrong reason.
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

