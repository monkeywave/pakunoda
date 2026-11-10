"""The one place a lower-priority tier is allowed to touch the symbol table.

Every symbol-filling tier below kallsyms funnels through `adopt_gap_symbols`,
because "fills gaps only" is the invariant the whole tier ordering rests on: a
tier that overrode an earlier one would make the profile's two halves disagree
invisibly. It lives in `core` so that `kallsyms_anchors` and the pipeline
stages (`pipeline_stages.symbol_table._adopt_gap_symbols`) share one copy.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger(__name__)


def adopt_gap_symbols(
    symbols: dict[str, int], available: Mapping[str, int], tier: str
) -> list[str]:
    """Fill gaps in *symbols* from *available*, never overriding, and say what was taken."""
    adopted = [name for name in available if name not in symbols]
    for name in adopted:
        symbols[name] = available[name]
    if adopted:
        logger.info(
            "Adopted %d symbols from %s: %s",
            len(adopted),
            tier,
            ", ".join(sorted(adopted)[:10]),
        )
    return adopted
