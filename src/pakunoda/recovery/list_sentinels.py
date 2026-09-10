"""Recover a static list_head sentinel from a known member of its ring.

`modules` had to be found by scanning, because nothing the profile already
knows sits on its ring.  `net_namespace_list` is the opposite case: `init_net`
is on the ring, it is already recovered by following pointers out of
`init_task`, and a doubly-linked ring reached from a known member is walkable
in both directions.  So the sentinel is not searched for at all -- it is
walked to, and then identified by the one property that separates it from
every other node.

That property is where it lives.  Only two objects on the network-namespace
ring are part of the kernel image: `init_net`, which is statically allocated,
and the sentinel itself.  Every other `struct net` was created at runtime by
`copy_net_ns` and came out of the slab, so it lands in the linear map.  The
sentinel is therefore the unique image-resident node that is not `init_net`'s
own -- a statement about how the kernel allocates, not a heuristic over
addresses, and it holds whether the machine has one namespace or fifty.

One sentinel is implemented, not a registry of them, because one is what
exists: `net_namespace_list` is the only ring in the required set whose members
are already recovered.  `_ring_nodes` is written to the general shape, so a
second target would vary two strings -- the struct and the member naming its
node -- and reuse the walk.  The uniqueness rule, though, is *not* general: it
holds here because exactly one `struct net` is static, and a different ring
would need its own argument for why its sentinel stands out.  Turning this into
a table before that argument exists would hide the part that has to be made
again.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import read_ptr_at_va

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: Ceiling on the ring walk.
#:
#: A bound is needed because a ring reconstructed from a crash dump may not
#: close, and following `next` forever is the failure mode that turns a missing
#: symbol into a hung run. Sixty-four network namespaces is far past what the
#: dumps in the corpus carry and far short of a plausible loop.
_MAX_RING_NODES: int = 64

#: Recorded when the ring could not be walked at all.
#:
#: Distinct from the ambiguity below because the causes are different and so is
#: the remedy: this one means BTF did not describe `struct net.list`, or
#: `init_net` was never recovered, or the pointers out of it do not form a
#: closed doubly-linked ring -- in which case the object being read is not a
#: network namespace and nothing on it should be published.
NET_NAMESPACE_LIST_UNREACHABLE_WARNING = (
    "'net_namespace_list' was not recovered: the network-namespace ring could "
    "not be walked from init_net. Either BTF does not describe "
    "'struct net.list', init_net itself is unknown, or the pointers out of it "
    "do not close a doubly-linked ring. Vol3 sockstat and netstat abort on the "
    "first socket they find without this symbol."
)

#: Recorded when the walk could not even be attempted, for want of `init_net`.
#:
#: The sentinel is not searched for -- it is the one image-resident node on
#: `init_net`'s own ring, reached by walking -- so `init_net` is a hard
#: precondition rather than a convenience, and `recover_net_namespace_list` is
#: never called without it. That is why this message lives here but is emitted
#: by the caller: the refusal belongs to this family, and the decision belongs
#: to whoever holds the anchor.
#:
#: It exists because the unentered branch used to say nothing at all. Seven of
#: the twenty corpus dumps abstained on `net_namespace_list` with no recorded
#: cause -- the largest unexplained group in the first instrumented run -- and
#: an unentered branch reads exactly like a recovery that looked and declined.
NET_NAMESPACE_LIST_NO_ANCHOR_WARNING = (
    "'net_namespace_list' was not attempted: it is identified as the one "
    "kernel-image-resident node on init_net's namespace ring, and init_net "
    "itself could not be recovered from init_task.nsproxy->net_ns, so there "
    "was no ring to walk. Vol3 sockstat will report no sockets."
)

#: Recorded when the ring was walked but the sentinel was not singled out.
#:
#: The wording has to say *withheld*, not absent: the walk succeeded and the
#: uniqueness test is what refused. Publishing the first image-resident node
#: instead would put a `struct net` in the profile under the sentinel's name,
#: and Volatility would walk the namespace list one node out of phase.
NET_NAMESPACE_LIST_AMBIGUOUS_WARNING = (
    "'net_namespace_list' was withheld, not merely absent: the "
    "network-namespace ring walked cleanly over {} nodes, but {} of them are "
    "kernel-image resident rather than the expected one. Only the sentinel and "
    "init_net are static; every other 'struct net' comes from the slab, so a "
    "second image-resident node means the ring is not the one being looked for."
)


def recover_net_namespace_list(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    in_image: Callable[[int], bool],
) -> tuple[int | None, str]:
    """Return the sentinel's runtime VA, or None and the reason it was refused.

    *init_net_va* is a runtime address, and so is the result, matching the
    other recoveries so the one caller de-shifts once.

    *in_image* answers "is this address inside the kernel image?" --
    `core.translate.VirtualTranslator.in_image_window`, not
    ``regime(va) is MapRegime.IMAGE``. The two coincide only where the linear
    and image windows are disjoint. On x86-32 the linear window contains the
    image, so every genuine static node classified ``LINEAR``, the count below
    came out zero and this recovery refused a ring it had walked correctly.
    """
    list_off = btf_member_offset(btf_table, "net", "list")
    prev_off = btf_member_offset(btf_table, "list_head", "prev")
    if list_off is None or prev_off is None:
        return None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING
    start = init_net_va + list_off
    nodes = _ring_nodes(start, prev_off, read_ptr, va_to_phys)
    if nodes is None:
        return None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING

    static = [
        node for node in nodes
        if node != start and in_image(node)
    ]
    if len(static) != 1:
        return None, NET_NAMESPACE_LIST_AMBIGUOUS_WARNING.format(
            len(nodes), len(static),
        )
    logger.debug(
        "net_namespace_list=%#x, the one static node of a %d-namespace ring",
        static[0], len(nodes) - 1,
    )
    return static[0], ""


def _ring_nodes(
    start: int,
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> tuple[int, ...] | None:
    """Walk the ring from *start*, or return None if it is not one.

    Both directions are checked at every node. Following `next` alone accepts
    any chain that happens to lead back, which is how a scan over ``.data``
    accepted a `trace_event_call` as the module list; requiring
    ``next(n).prev == n`` makes each step prove itself against the kernel's own
    redundancy. *prev_off* comes from BTF for the same reason every other
    offset here does -- a literal 8 is right until it is not.
    """
    nodes: list[int] = []
    node = start
    for _ in range(_MAX_RING_NODES):
        nodes.append(node)
        nxt = read_ptr_at_va(node, read_ptr, va_to_phys)
        if nxt is None or read_ptr_at_va(nxt + prev_off, read_ptr, va_to_phys) != node:
            return None
        if nxt == start:
            return tuple(nodes)
        node = nxt
    return None

