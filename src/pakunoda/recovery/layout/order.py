"""An in-image witness against ``CONFIG_RANDSTRUCT``: EXACT pins in declaration order.

The pipeline's RANDSTRUCT gate reads the option out of an IKCONFIG blob, which
most images do not carry, so on most images it is blind. The leg itself can
still tell: a unique symbol anchor (``task_struct.fs == &init_fs``, say) pins
that member's true offset on *this* build whether or not the layout was
shuffled, but the ORDINAL rules (one candidate set assigned member names by
declaration order -- ``real_parent``/``parent``/``group_leader``,
``real_cred``/``cred``) and the POPULATION invariants (typed-slot adjacency
such as ``pid`` followed by ``tgid``) assume upstream declaration order. Under
RANDSTRUCT those two tiers would pin wrong offsets with full confidence.

The witness is cheap: the EXACT-pinned ``task_struct`` members must sit at
strictly increasing offsets when sorted by `TASK_STRUCT_DECLARATION_ORDER`.
They do on every unshuffled kernel with layout ground truth, 2.6.26
through 6.11, and RANDSTRUCT shuffles exactly that order. A violation is a
refusal naming the first inverted pair; `leg` then withholds the ORDINAL tier
and the population leg. Nothing here reads memory.
"""

from __future__ import annotations

from itertools import pairwise
from typing import TYPE_CHECKING

from pakunoda.core.layout_claims import LayoutTier

if TYPE_CHECKING:
    from pakunoda.core.layout_claims import LayoutClaim

#: The ``task_struct`` members the anchor rules can pin, in upstream
#: declaration order. Members absent on a release are simply never claimed
#: (``pids`` before 4.19, ``thread_pid`` from 4.19).
TASK_STRUCT_DECLARATION_ORDER: tuple[str, ...] = (
    "stack",
    "sched_class",
    "sched_task_group",
    "tasks",
    "mm",
    "active_mm",
    "real_parent",
    "parent",
    "children",
    "sibling",
    "group_leader",
    "ptraced",
    "ptrace_entry",
    "pids",
    "thread_pid",
    "real_cred",
    "cred",
    "comm",
    "fs",
    "files",
    "nsproxy",
    "signal",
    "sighand",
    "cgroups",
)

#: How every order refusal starts; `leg` records it ahead of the tiers it withholds.
ORDER_WITNESS_REFUSAL_PREFIX = "task_struct declaration order contradicted by EXACT pins"

_ORDER_REFUSAL = (
    ORDER_WITNESS_REFUSAL_PREFIX + ": {earlier}@{earlier_offset:#x} precedes "
    "{later}@{later_offset:#x}; CONFIG_RANDSTRUCT suspected -- ORDINAL and "
    "POPULATION tiers refused"
)


def _exact_task_pins(claims: tuple[LayoutClaim, ...]) -> dict[str, int]:
    """``member -> offset`` for the EXACT ``task_struct`` pins the table knows.

    Only the EXACT tier counts: ORDINAL claims are what the witness protects,
    so they can never testify. The first claim for a member is the one taken.
    """
    pins: dict[str, int] = {}
    for claim in claims:
        if claim.struct != "task_struct" or claim.tier is not LayoutTier.EXACT:
            continue
        if claim.member is None or claim.offset is None:
            continue
        if claim.member in TASK_STRUCT_DECLARATION_ORDER:
            pins.setdefault(claim.member, claim.offset)
    return pins


def check_declaration_order(claims: tuple[LayoutClaim, ...]) -> str | None:
    """None when the EXACT ``task_struct`` pins respect declaration order, else the refusal.

    The refusal names the first adjacent pair, in declaration order, whose
    offsets are not strictly increasing. Fewer than two pins cannot contradict
    anything and give None.
    """
    pins = _exact_task_pins(claims)
    ordered = [(name, pins[name]) for name in TASK_STRUCT_DECLARATION_ORDER if name in pins]
    for (earlier, earlier_offset), (later, later_offset) in pairwise(ordered):
        if earlier_offset >= later_offset:
            return _ORDER_REFUSAL.format(
                earlier=earlier,
                earlier_offset=earlier_offset,
                later=later,
                later_offset=later_offset,
            )
    return None
