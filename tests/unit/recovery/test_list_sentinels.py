"""Tests for recovering ``net_namespace_list`` by walking init_net's own ring.

The property under test is the one that makes the answer provable rather than
nearest: of every node on the network-namespace ring, exactly two are part of
the kernel image -- ``init_net``, which is statically allocated, and the
sentinel. Every other ``struct net`` came from the slab at runtime. So the
sentinel is the unique image-resident node that is not the one walked from, and
anything else is a refusal.

No dump is needed. The recovery reads through caller-supplied translation and
pointer-read callables, so a dict of the memory that matters is a complete and
honest stand-in, and it lets a broken back-pointer be expressed directly.
"""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.list_sentinels import (
    _MAX_RING_NODES,
    recover_net_namespace_list,
)

_PTR = 8

#: ``struct net.list`` sits some way into the struct; a non-zero offset is what
#: catches a walk that forgot to add it.
_NET_LIST_OFF = 32

#: Kernel-image addresses. The sentinel is below init_net here, as it is on the
#: dump this was measured against, so "closest" would be a different answer
#: from "static" if anyone were tempted to reintroduce a nearest-neighbour rule.
_INIT_NET = 0xFFFF_8000_0980_0000
_SENTINEL = 0xFFFF_8000_0970_0000
_OTHER_STATIC = 0xFFFF_8000_0990_0000

#: Slab addresses -- where a namespace created by ``copy_net_ns`` lands.
_SLAB_NET_A = 0xFFFF_0000_C100_0000
_SLAB_NET_B = 0xFFFF_0000_C200_0000

_INIT_NET_NODE = _INIT_NET + _NET_LIST_OFF


def _btf_table(*, with_net: bool = True, with_list_head: bool = True) -> BTFTypeTable:
    """Build a BTF table describing ``struct net`` and ``struct list_head``."""
    types = [BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])]
    if with_net:
        types.append(BTFType(
            id=len(types), kind=BTFKind.STRUCT, name="net", size=4224,
            members=[BTFMember(name="list", type_id=0, bit_offset=_NET_LIST_OFF * 8)],
        ))
    if with_list_head:
        types.append(BTFType(
            id=len(types), kind=BTFKind.STRUCT, name="list_head", size=16,
            members=[
                BTFMember(name="next", type_id=0, bit_offset=0),
                BTFMember(name="prev", type_id=0, bit_offset=_PTR * 8),
            ],
        ))
    return BTFTypeTable(types)


def _ring(*nodes: int) -> dict[int, int]:
    """Return the memory a closed doubly-linked ring over *nodes* would hold."""
    memory: dict[int, int] = {}
    for index, node in enumerate(nodes):
        memory[node] = nodes[(index + 1) % len(nodes)]
        memory[node + _PTR] = nodes[(index - 1) % len(nodes)]
    return memory


def _in_image(va: int) -> bool:
    """Place a VA by the two ranges AArch64 actually uses for these objects."""
    return va >= 0xFFFF_8000_0000_0000


def _recover(
    memory: dict[int, int],
    *,
    btf_table: BTFTypeTable | None = None,
    init_net: int = _INIT_NET,
) -> tuple[int | None, str]:
    """Run the recovery against a dict standing in for physical memory."""
    return recover_net_namespace_list(
        init_net,
        btf_table=btf_table if btf_table is not None else _btf_table(),
        read_ptr=memory.get,
        va_to_phys=lambda va: va,
        in_image=_in_image,
    )


class TestRecovery:
    def test_two_node_ring_yields_the_sentinel(self) -> None:
        """One namespace: init_net's node and the sentinel, pointing at each other."""
        found, refusal = _recover(_ring(_INIT_NET_NODE, _SENTINEL))
        assert found == _SENTINEL
        assert refusal == ""

    def test_slab_namespaces_do_not_confuse_the_walk(self) -> None:
        """Three namespaces: only the static node among four is the sentinel."""
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SENTINEL, _SLAB_NET_B)
        found, refusal = _recover(memory)
        assert found == _SENTINEL
        assert refusal == ""

    def test_list_offset_is_read_from_btf(self) -> None:
        """A walk that ignored ``struct net.list`` would start 32 bytes early."""
        memory = _ring(_INIT_NET, _SENTINEL)  # ring built at the WRONG node
        found, _ = _recover(memory)
        assert found is None


class TestAbstention:
    def test_open_chain_is_not_a_ring(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        memory[_SENTINEL] = _SLAB_NET_A  # next leads away and never returns
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_broken_back_pointer_is_rejected(self) -> None:
        """``next(n).prev == n`` is the kernel's own redundancy; use it."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        memory[_SENTINEL + _PTR] = _SLAB_NET_B
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_unreadable_node_is_rejected(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        del memory[_SENTINEL]
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_two_static_nodes_are_ambiguous(self) -> None:
        """A second image-resident node means this is not the ring being sought."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL, _OTHER_STATIC)
        found, refusal = _recover(memory)
        assert found is None
        assert "2 of them are" in refusal

    def test_ring_of_only_init_net_has_no_sentinel(self) -> None:
        memory = _ring(_INIT_NET_NODE)
        found, refusal = _recover(memory)
        assert found is None
        assert "0 of them are" in refusal

    def test_missing_btf_net_offset_declines(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        found, refusal = _recover(memory, btf_table=_btf_table(with_net=False))
        assert found is None
        assert "could not be walked" in refusal

    def test_missing_btf_list_head_offset_declines(self) -> None:
        """``prev`` comes from BTF too, so its absence is a refusal, not an 8."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        found, refusal = _recover(memory, btf_table=_btf_table(with_list_head=False))
        assert found is None
        assert "could not be walked" in refusal

    def test_walk_is_bounded(self) -> None:
        """A ring longer than the cap is refused rather than followed forever."""
        nodes = [_INIT_NET_NODE, _SENTINEL]
        nodes += [_SLAB_NET_A + index * 0x1000 for index in range(_MAX_RING_NODES)]
        found, refusal = _recover(_ring(*nodes))
        assert found is None
        assert "could not be walked" in refusal


def test_non_image_sentinel_is_never_selected() -> None:
    """The discriminator is image residency, so an outside node cannot win.

    Previously parametrized over ``MapRegime.LINEAR`` and
    ``MapRegime.VMALLOC``. The recovery now asks a boolean predicate --
    `VirtualTranslator.in_image_window` -- which has one "outside" answer
    rather than two, so the two cases collapsed into this one. The collapse is
    the point of the change and not a loss of coverage: on x86-32 the image
    *is* inside the linear window, so "LINEAR" never meant "outside the image"
    in the first place.
    """
    memory = _ring(_INIT_NET_NODE, _SLAB_NET_A)
    found, refusal = recover_net_namespace_list(
        _INIT_NET,
        btf_table=_btf_table(),
        read_ptr=memory.get,
        va_to_phys=lambda va: va,
        in_image=lambda va: va == _INIT_NET_NODE,
    )
    assert found is None
    assert "0 of them are" in refusal
