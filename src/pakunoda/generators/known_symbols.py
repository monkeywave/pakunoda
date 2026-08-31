"""Symbol-to-type descriptor mapping for Volatility 3 ISF.

Maps critical kernel symbols to their ISF type descriptors. Used by
ISFGenerator to assign correct types to kallsyms symbols (instead of the
prototype's bug of assigning void to everything).

**The table itself now lives in `core.vol3_contract`.** This module is the
stable, context-free face of it: `KNOWN_SYMBOL_TYPES` is derived once at import
from `core.vol3_contract.SYMBOL_REQUIREMENTS`, taking each symbol's preferred
spelling, and `get_symbol_type` is the lookup every caller already uses. The
move happened because a flat ``name -> descriptor`` dict cannot state the two
facts the ground-truth corpus insists on -- that ``vmemmap_base`` is a
``long unsigned int`` on x86_64 and a pointer on aarch64, and that
``kallsyms_num_syms`` narrowed from ``long unsigned int`` to ``unsigned int``
at 4.20 (`80ffbaa5b1bd`) -- so every scoped alternative had to be dropped on the floor to fit
here. A caller that *does* know the release and architecture should call
`core.vol3_contract.resolve_symbol_type` instead and get the right spelling.

Neither `isf_generator` nor `profile_selector` is a caller any more. The
emitter knows the dump's release and architecture; the donor path knows the
*donor's*, which `profile_selector.DonorScope` carries. Both therefore ask
`core.vol3_contract.resolve_symbol_type` directly and get the scoped
alternatives this flat map cannot carry. What remains is
`generators.isf_validator`, checking a profile it did not produce.

The contract still takes **precedence over BTF** on the emitter's path, which
is why an entry added on a hunch does not merely fill a gap -- it overrides
whatever BTF would have said. Add a name only when its type is stable across
the ground-truth corpus, which is what `experiments/derive_symbol_types.py`
exists to establish.

On the no-BTF donor path the precedence is **reversed**:
`profile_selector._apply_live_kallsyms` keeps a non-void dwarf2json type from
the selected donor and consults the contract only otherwise. That is why a
contract entry cannot displace a donor's better answer -- the hazard is BTF,
not donors.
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
    """Get the ISF type descriptor for a known symbol.

    Returns a void type for unknown symbols.

    The result is always a fresh object the caller owns. Returning the table's
    own dict made every emitted symbol an alias of the map, so one caller
    rewriting a descriptor in place -- ``sym_type["count"] = nr_cpus`` is one
    keystroke away from the shape `ISFGenerator._resolve_cpu_dimensioned_array`
    already builds -- would have retyped that symbol for every later profile in
    the same process. `profile_selector._curated_type_for_donor` already copied
    its void fallback for this reason; this closes the same hole on the hit
    path, where the descriptors are nested and a shallow copy would not have
    been enough.
    """
    descriptor = KNOWN_SYMBOL_TYPES.get(name)
    if descriptor is None:
        return dict(VOID_TYPE)
    return copy.deepcopy(descriptor)
