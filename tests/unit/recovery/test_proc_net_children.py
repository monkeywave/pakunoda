"""`children_of_pde`, `proc_dir_layout` and `seq_operations_refusal` in `recovery.proc_net`.

Reuses the /proc/net fixture of `test_proc_net`: the extracted directory walk
must answer exactly what `walk_proc_net` always answered for init_net.
"""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.proc_net import (
    LAYOUT_UNAVAILABLE_REFUSAL,
    children_of_pde,
    proc_dir_layout,
    seq_operations_offsets,
    seq_operations_refusal,
    walk_proc_net,
)
from tests.unit.recovery import test_proc_net as fx


def _layout():  # type: ignore[no-untyped-def]
    layout = proc_dir_layout(fx._btf())
    assert not isinstance(layout, str)
    return layout


def test_children_of_the_proc_net_entry_match_the_init_net_walk() -> None:
    mem = fx._memory()
    children = children_of_pde(fx._PROC_NET_PDE, _layout(), mem.ptrs.get, mem.read_bytes)
    walk = walk_proc_net(
        fx._INIT_NET,
        btf_table=fx._btf(),
        read_ptr_at_va=mem.ptrs.get,
        read_bytes_at_va=mem.read_bytes,
    )
    assert not isinstance(walk, str)
    assert children == walk.children
    assert children == {name: (fx._pde(i),) for i, name in enumerate(fx._CHILDREN)}


def test_an_empty_directory_has_no_children() -> None:
    mem = fx._memory()
    mem.ptrs[fx._PROC_NET_PDE + fx._SUBDIR_OFF] = 0
    assert children_of_pde(fx._PROC_NET_PDE, _layout(), mem.ptrs.get, mem.read_bytes) == {}


def test_a_cyclic_tree_is_a_failed_walk() -> None:
    mem = fx._memory(("tcp",))
    node = fx._pde(0) + fx._SUBDIR_NODE_OFF
    mem.ptrs[node + fx._RB_LEFT] = node
    assert children_of_pde(fx._PROC_NET_PDE, _layout(), mem.ptrs.get, mem.read_bytes) is None


def test_layout_refusal_is_the_walk_refusal() -> None:
    assert proc_dir_layout(fx._btf(rb_subdir=True, with_afinfo=False)) == _layout()
    broken = fx._btf()
    broken.get_by_name("rb_node")[0].members.clear()
    assert proc_dir_layout(broken) == LAYOUT_UNAVAILABLE_REFUSAL


def test_seq_operations_refusal_names_the_entry() -> None:
    mem = fx._memory()
    callbacks = seq_operations_offsets(fx._btf())
    assert callbacks is not None
    ops = fx._ops_va("tcp")
    kwargs = {"read_ptr": mem.ptrs.get, "in_image": fx._in_image, "is_kernel_text": fx._is_text}
    assert seq_operations_refusal("/proc/modules", ops, callbacks, **kwargs) == ""
    mem.ptrs[ops + fx._CALLBACK_OFFS["next"]] = fx._INIT_NET
    reason = seq_operations_refusal("/proc/modules", ops, callbacks, **kwargs)
    assert reason.startswith(f"/proc/modules seq_ops {ops:#x}: .next")
    assert "is not kernel text" in reason


def test_the_proc_net_wording_is_the_committed_constants() -> None:
    from pakunoda.recovery.proc_net import (
        _SEQ_OPS_CALLBACK_AT,
        _SEQ_OPS_OUTSIDE_IMAGE_AT,
        SEQ_OPS_CALLBACK_REFUSAL,
        SEQ_OPS_OUTSIDE_IMAGE_REFUSAL,
    )

    assert _SEQ_OPS_OUTSIDE_IMAGE_AT.format(
        path="/proc/net/tcp", va=0x10
    ) == SEQ_OPS_OUTSIDE_IMAGE_REFUSAL.format(name="tcp", va=0x10)
    assert _SEQ_OPS_CALLBACK_AT.format(
        path="/proc/net/tcp", va=0x10, member="m", reason="r"
    ) == SEQ_OPS_CALLBACK_REFUSAL.format(name="tcp", va=0x10, member="m", reason="r")


def test_arg_registers_are_arch_data() -> None:
    assert X86_64Arch().arg_registers[:2] == ("rdi", "rsi")
    assert AArch64Arch().arg_registers == tuple(f"x{n}" for n in range(8))
    assert ArchDefinition.arg_registers.fget(object()) == ()  # type: ignore[attr-defined]
