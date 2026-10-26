"""Tests for `recovery.proc_net_completion`: one walk, three families of answers.

The fixture joins the two existing synthetic images: the /proc/net directory of
`test_proc_net` (ten children, LA57-shaped image addresses) and the ``modules``
ring of `test_module_symbols` ("ipv6" and "nf_tables", each with its own
kallsyms). In the module-resident variant ``/proc/net/tcp6``'s ``data`` and
``seq_ops`` point into the ipv6 module, as on a kernel with ``CONFIG_IPV6=m``.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vol3_contract import _AFINFO_ANSWERS
from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable
from pakunoda.recovery.proc_net import (
    SEQ_AFINFO_SYMBOLS,
    SEQ_OPS_SYMBOLS,
    seq_operations_offsets,
)
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_WARNING,
    CHECK_AFINFO_SEQ_OPS,
    ModuleOutcome,
    ProcNetInputs,
    ProcNetOutcome,
    VaReads,
    capture_specific_warning,
    missing_names,
    publish_module_resident,
    resolve_proc_net,
    seq_ops_callbacks,
)
from tests.unit.recovery import test_module_symbols as mods
from tests.unit.recovery import test_proc_net as pn

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DecodedFunction

_SHAPE = mods._X64
_TCP6 = pn._CHILDREN.index("tcp6")


# --- Fixture -----------------------------------------------------------------


def _shifted(t: BTFType, offset: int) -> BTFType:
    """*t* renumbered by *offset*, every reference with it."""
    return dataclasses.replace(
        t,
        id=t.id + offset,
        type_id=t.type_id + offset,
        elem_type=t.elem_type + offset,
        members=[dataclasses.replace(m, type_id=m.type_id + offset) for m in t.members],
    )


def _btf() -> BTFTypeTable:
    proc = list(pn._btf().types)
    module = [_shifted(t, len(proc)) for t in mods._btf(_SHAPE).types]
    return BTFTypeTable(proc + module)


@dataclass
class _Joined:
    """The /proc/net dict memory over the page-granular module memory."""

    proc: pn._Memory
    module: mods._Memory

    def ptr(self, va: int) -> int | None:
        if va in self.proc.ptrs:
            return self.proc.ptrs[va]
        return self.module.ptr(va)

    def raw(self, va: int, size: int) -> bytes | None:
        blob = self.proc.read_bytes(va, size)
        return blob if blob is not None else self.module.read(va, size)

    def u16(self, va: int) -> int | None:
        return self.proc.u16s.get(va)


def _memory(*, ipv6_module: bool = True) -> _Joined:
    joined = _Joined(pn._memory(), mods._memory(_SHAPE))
    if ipv6_module:
        pde = pn._pde(_TCP6)
        joined.proc.ptrs[pde + pn._DATA_OFF] = mods._afinfo_va(_SHAPE)
        joined.proc.ptrs[pde + pn._SEQ_OPS_OFF] = mods._seq_ops_va(_SHAPE)
        for member, va in zip(pn._CALLBACK_OFFS, mods._handler_vas(_SHAPE), strict=True):
            joined.module.put_ptr(mods._seq_ops_va(_SHAPE) + pn._CALLBACK_OFFS[member], va)
    return joined


def _inputs(mem: _Joined, *, vmlinux_names: frozenset[str] = frozenset()) -> ProcNetInputs:
    return ProcNetInputs(
        btf_table=_btf(),
        arch=X86_64Arch(),
        reads=VaReads(mem.ptr, mem.raw, mem.u16, mem.module.u32),
        in_image=pn._in_image,
        is_kernel_text=pn._is_text,
        text_symbol_starts=pn._SYMBOL_STARTS,
        vmlinux_names=vmlinux_names,
    )


_ALL_WANTED = frozenset((*SEQ_AFINFO_SYMBOLS, *SEQ_OPS_SYMBOLS))
_HANDLER_NAMES = {"tcp6_seq_start", "tcp6_seq_stop", "tcp6_seq_next", "tcp6_seq_show"}


def _resolve(
    mem: _Joined, *, wanted: frozenset[str] = _ALL_WANTED, head: int | str = _SHAPE.head
) -> ProcNetOutcome:
    return resolve_proc_net(pn._INIT_NET, _inputs(mem), wanted=wanted, modules_head=head)


# --- Tests -------------------------------------------------------------------


def test_check_afinfo_seq_ops_is_vol3s_answer_group() -> None:
    assert frozenset(_AFINFO_ANSWERS[0]) == CHECK_AFINFO_SEQ_OPS


class TestMissingNames:
    def test_without_a_table_everything_is_missing(self) -> None:
        assert missing_names(("a", "b"), None) == {"a", "b"}

    def test_present_names_are_not_missing(self) -> None:
        assert missing_names(("a", "b"), {"a"}) == {"b"}


class TestInImageObjects:
    def test_one_walk_answers_both_families(self) -> None:
        outcome = _resolve(_memory(ipv6_module=False))
        afinfo_found, _ = outcome.afinfo
        seq_found, _ = outcome.seq_ops
        assert afinfo_found["tcp6_seq_afinfo"] == pn._afinfo_va("tcp6")
        assert seq_found == {s: pn._ops_va(n) for n, s in pn.SEQ_OPS_BY_PROC_NAME.items()}
        assert not outcome.module.publish

    def test_seq_ops_are_resolved_only_when_wanted(self) -> None:
        outcome = _resolve(_memory(ipv6_module=False), wanted=frozenset({"udp_seq_ops"}))
        assert outcome.seq_ops == ({"udp_seq_ops": pn._ops_va("udp")}, {})
        assert outcome.afinfo == ({}, {})  # no afinfo name wanted: not resolved

    def test_the_afinfo_family_is_resolved_whole_when_one_is_wanted(self) -> None:
        outcome = _resolve(_memory(ipv6_module=False), wanted=frozenset({"tcp4_seq_afinfo"}))
        assert len(outcome.afinfo[0]) == 4
        assert outcome.seq_ops == ({}, {})

    def test_nothing_wanted_skips_the_walk(self) -> None:
        reads: list[int] = []
        mem = _memory()
        inputs = _inputs(mem)
        spy = dataclasses.replace(
            inputs,
            reads=dataclasses.replace(
                inputs.reads, ptr=lambda va: reads.append(va) or inputs.reads.ptr(va)
            ),
        )
        outcome = resolve_proc_net(pn._INIT_NET, spy, wanted=frozenset(), modules_head=0)
        assert outcome == ProcNetOutcome(({}, {}), ({}, {}), ModuleOutcome())
        assert reads == []


class _AbsentFunctions:
    """A decoding read_function that knows no function, recording each name asked."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, name: str) -> tuple[bytes, int] | None:
        self.asked.append(name)
        return None

    def decode(self, code: bytes, va: int) -> DecodedFunction:
        raise AssertionError("nothing is read, so nothing is decoded")


class TestCodeCorroboration:
    def test_only_the_wanted_seq_ops_functions_are_read(self) -> None:
        functions = _AbsentFunctions()
        inputs = dataclasses.replace(_inputs(_memory(ipv6_module=False)), read_function=functions)
        outcome = resolve_proc_net(
            pn._INIT_NET, inputs, wanted=frozenset({"udp_seq_ops"}), modules_head=_SHAPE.head
        )
        assert functions.asked == ["udp4_proc_init_net"]
        assert outcome.seq_ops == ({"udp_seq_ops": pn._ops_va("udp")}, {})


class TestModuleResident:
    def test_published_with_handlers_and_provenance(self) -> None:
        outcome = _resolve(_memory())
        module = outcome.module
        assert module.publish["tcp6_seq_ops"] == mods._seq_ops_va(_SHAPE)
        assert module.publish["tcp6_seq_afinfo"] == mods._afinfo_va(_SHAPE)
        assert module.publish.keys() >= _HANDLER_NAMES
        assert {p["module"] for p in module.provenance.values()} == {"ipv6"}
        assert set(module.provenance) == module.publish.keys()

    def test_module_decisions_leave_the_walk_refusals(self) -> None:
        outcome = _resolve(_memory())
        assert "tcp6_seq_ops" not in outcome.seq_ops[1]
        assert "tcp6_seq_afinfo" not in outcome.afinfo[1]

    def test_names_the_caller_has_are_not_published(self) -> None:
        wanted = _ALL_WANTED - {"tcp6_seq_ops", "tcp6_seq_afinfo"}
        outcome = _resolve(_memory(), wanted=wanted)
        assert not outcome.module.publish
        assert "tcp6_seq_ops" not in outcome.seq_ops[1]  # not wanted: not reported

    def test_an_unknown_modules_head_refuses_each_object(self) -> None:
        outcome = _resolve(_memory(), head="no head here")
        assert not outcome.module.publish
        assert "no head here" in outcome.module.refused["tcp6_seq_ops"]
        assert "no head here" in outcome.module.refused["tcp6_seq_afinfo"]

    def test_a_null_callback_refuses_the_seq_ops(self) -> None:
        mem = _memory()
        mem.module.put_ptr(mods._seq_ops_va(_SHAPE) + pn._CALLBACK_OFFS["stop"], 0)
        outcome = publish_module_resident(
            {"tcp6_seq_ops": mods._seq_ops_va(_SHAPE)},
            _inputs(mem),
            _SHAPE.head,
        )
        assert "tcp6_seq_ops" in outcome.refused
        assert not outcome.publish


class TestSeqOpsCallbacks:
    def test_reads_the_four_callbacks_in_btf_order(self) -> None:
        mem = _memory()
        callbacks = seq_operations_offsets(_btf())
        assert seq_ops_callbacks(mods._seq_ops_va(_SHAPE), _inputs(mem), callbacks) == (
            mods._handler_vas(_SHAPE)
        )

    def test_unreadable_is_none(self) -> None:
        callbacks = seq_operations_offsets(_btf())
        assert seq_ops_callbacks(0x1234, _inputs(_memory()), callbacks) is None

    def test_no_btf_callbacks_is_none(self) -> None:
        mem = _memory()
        assert seq_ops_callbacks(mods._seq_ops_va(_SHAPE), _inputs(mem), None) is None


class TestCaptureSpecificWarning:
    def test_none_for_nothing_published(self) -> None:
        assert capture_specific_warning({}) is None

    @pytest.mark.parametrize("names", [("tcp6_seq_ops",), ("b_sym", "a_sym")])
    def test_counts_and_names_sorted(self, names: tuple[str, ...]) -> None:
        warning = capture_specific_warning({n: {} for n in names})
        assert warning == CAPTURE_SPECIFIC_WARNING.format(
            count=len(names), names=", ".join(sorted(names))
        )
        assert "valid for this capture only" in str(warning)


def test_fixture_btf_has_unique_names_for_what_is_read() -> None:
    """The join must not shadow a struct either half reads."""
    btf = _btf()
    for name in ("proc_dir_entry", "module", "seq_operations", "list_head"):
        assert len(btf.get_by_name(name)) == 1
