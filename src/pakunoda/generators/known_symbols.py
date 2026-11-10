"""Flat symbol-to-descriptor map for Volatility 3 ISF symbols.

`KNOWN_SYMBOL_TYPES` is derived once at import from
`core.vol3_contract.SYMBOL_REQUIREMENTS`, taking each symbol's preferred spelling.
A flat map cannot carry the contract's release- and architecture-scoped
alternatives (``vmemmap_base`` is ``long unsigned int`` on x86_64 and a pointer on
aarch64; ``kallsyms_num_syms`` narrowed to ``unsigned int`` at 4.20), so a caller
that knows the release and architecture calls
`core.vol3_contract.resolve_symbol_type` instead. `isf_generator` and
`profile_selector` do; `generators.isf_validator` uses this map to check a profile
it did not produce.

On the BTF path the contract takes precedence over BTF, so an entry overrides what
BTF says rather than merely filling a gap: add a name only when its type is stable
across the ground-truth corpus (`experiments/derive_symbol_types.py`). On the donor
path `profile_selector._apply_live_kallsyms` keeps a non-void donor type and
consults the contract only otherwise.
"""

from __future__ import annotations

import copy
from typing import Any

from pakunoda.core.vol3_contract import (
    CPU_COUNT_SENTINEL,
    VOID_TYPE,
    derive_symbol_type_map,
)

__all__ = ["CPU_COUNT_SENTINEL", "KNOWN_SYMBOL_TYPES", "get_symbol_type"]

# Full ISF type descriptors — supports pointer subtypes. Derived, never
# hand-edited: add or correct a symbol in `core.vol3_contract` instead.
KNOWN_SYMBOL_TYPES: dict[str, dict[str, Any]] = derive_symbol_type_map()


def get_symbol_type(name: str) -> dict[str, Any]:
    """The ISF type descriptor for *name*, or void when the map has none.

    Always a fresh deep copy the caller owns: descriptors are nested, and a caller
    rewriting one in place must not retype that symbol for every later profile.
    """
    descriptor = KNOWN_SYMBOL_TYPES.get(name)
    if descriptor is None:
        return dict(VOID_TYPE)
    return copy.deepcopy(descriptor)
