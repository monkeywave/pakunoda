"""R249: the two tolerances measured on the aristaeos 5.10 x86_64 captures.

`net_namespace_list`: a dead `struct net` left on the ring by `list_del_rcu`
carries ``prev == LIST_POISON2`` while both neighbours still point at it.
`super_blocks`: on the LEMON capture, a stale ``tmpfs.next`` names a `proc`
superblock that `list_del_init` had already detached, so the forward walk
dead-ends on a self-loop and the ring is bridged by walking `prev`.

Both tolerances admit exactly one anomaly, still require a closed ring, and
leave a clean ring's answer untouched.
"""

from __future__ import annotations

import pytest

from pakunoda.recovery.list_sentinels import (
    _MAX_SUPER_BLOCKS,
    NET_NAMESPACE_LIST_UNREACHABLE_WARNING,
    SUPER_BLOCKS_SMEAR_NOTE,
    SUPER_BLOCKS_UNREACHABLE_WARNING,
    _is_list_poison2,
    _poison_verdict,
    _ring_nodes_bridged,
    _walk_links,
)
from tests.unit.recovery.test_list_sentinels import (
    _INIT_NET,
    _INIT_NET_NODE,
    _PTR,
    _ROOT_SB,
    _SENTINEL,
    _SLAB_NET_A,
    _SLAB_NET_B,
    _SLAB_SB_A,
    _SLAB_SB_B,
    _SUPER_BLOCKS,
    _recover,
    _recover_sb,
    _ring,
    _sb_memory,
)

_POISON2_X86_64 = 0xDEAD_0000_0000_0122
_POISON1_X86_64 = 0xDEAD_0000_0000_0100
_DETACHED = 0xFFFF_8880_0900_0000


def _identity(va: int) -> int:
    return va


class TestIsListPoison2:
    @pytest.mark.parametrize("value", [_POISON2_X86_64, 0x122])
    def test_poison2_with_and_without_delta(self, value: int) -> None:
        assert _is_list_poison2(value)

    @pytest.mark.parametrize(
        "value",
        [
            _POISON1_X86_64,
            0x100,
            0,
            _SLAB_NET_A,
            0xDEAD_0000_0001_0122,
            0xBEEF_0000_0000_0122,
        ],
    )
    def test_other_values_are_not_poison2(self, value: int) -> None:
        assert not _is_list_poison2(value)


class TestPoisonVerdict:
    def test_no_strays_is_clean(self) -> None:
        assert _poison_verdict(())

    def test_one_poison_is_admitted(self) -> None:
        assert _poison_verdict((_POISON2_X86_64,))

    def test_two_poisons_are_refused(self) -> None:
        assert not _poison_verdict((_POISON2_X86_64, _POISON2_X86_64))

    def test_a_real_address_is_refused(self) -> None:
        assert not _poison_verdict((_SLAB_NET_B,))


class TestNetNamespacePoisonedPrev:
    def test_aristaeos_shape_is_recovered(self) -> None:
        """init_net -> X (prev poisoned) -> sentinel -> init_net."""
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SENTINEL)
        memory[_SLAB_NET_A + _PTR] = _POISON2_X86_64
        assert _recover(memory) == (_SENTINEL, "")

    def test_second_poisoned_prev_is_refused(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        memory[_SLAB_NET_A + _PTR] = _POISON2_X86_64
        memory[_SLAB_NET_B + _PTR] = _POISON2_X86_64
        assert _recover(memory) == (None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING)

    def test_poison_plus_a_real_mismatch_is_refused(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        memory[_SLAB_NET_A + _PTR] = _POISON2_X86_64
        memory[_SENTINEL + _PTR] = _SLAB_SB_A
        assert _recover(memory) == (None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING)

    def test_poison1_in_prev_is_refused(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SENTINEL)
        memory[_SLAB_NET_A + _PTR] = _POISON1_X86_64
        assert _recover(memory) == (None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING)

    def test_poisoned_next_still_breaks_the_ring(self) -> None:
        """Only ``prev`` is forgiven; the `next` ring must close."""
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SENTINEL)
        memory[_SLAB_NET_A] = _POISON2_X86_64
        assert _recover(memory) == (None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING)

    def test_clean_ring_is_unchanged(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        assert _recover(memory, init_net=_INIT_NET) == (_SENTINEL, "")


def _lemon_smear(memory: dict[int, int], stale: int) -> None:
    """Point *stale*'s `next` at a detached, self-linked node."""
    memory[stale] = _DETACHED
    memory[_DETACHED] = _DETACHED
    memory[_DETACHED + _PTR] = _DETACHED


class TestSuperBlocksBridgedViaPrev:
    def test_stale_next_into_a_detached_node_is_bridged(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B, _SUPER_BLOCKS)
        _lemon_smear(memory, _SLAB_SB_A)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, SUPER_BLOCKS_SMEAR_NOTE.format(1, 4))

    def test_bridge_plus_a_second_anomaly_is_refused(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B, _SUPER_BLOCKS)
        _lemon_smear(memory, _SLAB_SB_A)
        memory[_SUPER_BLOCKS] = _ROOT_SB + 0x40  # a stale next elsewhere on the ring
        memory[_ROOT_SB + 0x40] = _ROOT_SB
        memory[_ROOT_SB + 0x40 + _PTR] = _SUPER_BLOCKS
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_dead_end_that_is_not_detached_is_not_bridged(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B, _SUPER_BLOCKS)
        memory[_SLAB_SB_B] = _SLAB_SB_A  # a foreign cycle, not a self-loop
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_backward_walk_must_close(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B, _SUPER_BLOCKS)
        _lemon_smear(memory, _SLAB_SB_A)
        memory[_SLAB_SB_B + _PTR] = _SUPER_BLOCKS  # prev cycles without reaching root
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_clean_ring_is_unchanged(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, "")


class TestWalkHelpers:
    def test_mirrored_walk_reverses_the_order(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        walk = _walk_links(_SLAB_NET_A, _PTR, 0, memory.get, _identity, max_nodes=8)
        assert walk is not None and walk.closed
        assert walk.nodes == (_SLAB_NET_A, _SENTINEL, _SLAB_NET_B)
        assert walk.strays == ()

    def test_bridged_returns_the_clean_forward_ring_as_is(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        walk = _ring_nodes_bridged(_SLAB_NET_A, _PTR, memory.get, _identity, max_nodes=8)
        assert walk == ((_SLAB_NET_A, _SLAB_NET_B, _SENTINEL), ())

    def test_bridged_reports_the_detached_stray(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        _lemon_smear(memory, _SLAB_NET_B)
        walk = _ring_nodes_bridged(_SLAB_NET_A, _PTR, memory.get, _identity, max_nodes=8)
        assert walk == ((_SLAB_NET_A, _SENTINEL, _SLAB_NET_B), (_DETACHED,))

    def test_backward_cycle_is_open(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B, _SUPER_BLOCKS)
        memory[_SLAB_SB_B + _PTR] = _SUPER_BLOCKS
        walk = _walk_links(_ROOT_SB, _PTR, 0, memory.get, _identity, max_nodes=_MAX_SUPER_BLOCKS)
        assert walk is not None and not walk.closed

    def test_bridged_honours_the_cap(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        _lemon_smear(memory, _SLAB_NET_B)
        assert _ring_nodes_bridged(_SLAB_NET_A, _PTR, memory.get, _identity, max_nodes=2) is None
