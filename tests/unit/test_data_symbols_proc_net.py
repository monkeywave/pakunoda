"""Wiring of the shared /proc/net walk into `synthesize_data_symbols` and the tier helper.

Built on the image of `test_data_symbols_static_recoveries` (x86_64, KASLR
shift, init_task -> nsproxy -> init_net -> /proc/net with tcp/tcp6/udp/udp6),
extended with ``proc_dir_entry.seq_ops`` and a ``struct seq_operations`` per
entry whose four callbacks are text symbols in ``[_stext, _etext)``.

The module-resident route is tested end to end against memory in
`tests/unit/recovery/test_proc_net_completion.py`; here only its wiring is,
through a stand-in `resolve_proc_net`, because a vmalloc module mapping needs a
page-table walk the stub image cannot provide. No corpus dump has a
module-resident /proc/net object either, so this path is synthetic-only.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.recovery.proc_net_completion import (
    CAPTURE_SPECIFIC_PROVENANCE_KEY,
    ModuleOutcome,
    ProcNetOutcome,
)
from pakunoda.symbol_synthesis import proc_net
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.modules import MODULES_NO_BTF_WARNING
from pakunoda.symbol_synthesis.proc_net import (
    SEQ_AFINFO_NO_ANCHOR_WARNING,
    ProcNetAnchors,
    _proc_net_wanted,
    recover_proc_net_symbols,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    COMPLETION_TARGETS,
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    PROC_NET_OPTIONAL,
    STATIC_OBJECT_OPTIONAL,
    SYNTHESIZABLE_SYMBOLS,
)
from tests.unit import test_data_symbols_static_recoveries as base
from tests.unit.test_pipeline_pointer_following import _StubDump

if TYPE_CHECKING:
    import pytest

_PDE_SEQ_OPS = 0x60
_SEQ_OPS = 0xD000
_TEXT_END = base._TEXT + 0x1000
_SEQ_OPS_NAMES = {
    "tcp": "tcp4_seq_ops",
    "tcp6": "tcp6_seq_ops",
    "udp": "udp_seq_ops",
    "udp6": "udp6_seq_ops",
}


def _ops_phys(index: int) -> int:
    return _SEQ_OPS + index * 0x40


def _callback_phys(index: int, slot: int) -> int:
    return base._TEXT + 0x800 + index * 0x40 + slot * 0x10


def _btf() -> BTFTypeTable:
    """The base BTF plus `proc_dir_entry.seq_ops` and `struct seq_operations`."""
    types = list(base._btf().types)
    pde = types[5]
    types[5] = dataclasses.replace(
        pde, members=[*pde.members, BTFMember("seq_ops", 0, _PDE_SEQ_OPS * 8)]
    )
    types.append(
        BTFType(
            id=len(types),
            kind=BTFKind.STRUCT,
            name="seq_operations",
            size=32,
            members=[
                BTFMember(m, 0, i * 64) for i, m in enumerate(("start", "stop", "next", "show"))
            ],
        )
    )
    return BTFTypeTable(types)


def _dump() -> _StubDump:
    buf = bytearray(base._dump().data)
    nodes = [base._CHILDREN + i * 0x100 for i in range(len(base._PROC_ENTRIES))]
    for index, pde in enumerate(nodes):
        base._put_ptr(buf, pde + _PDE_SEQ_OPS, base._image(_ops_phys(index)))
        for slot in range(4):
            base._put_ptr(
                buf, _ops_phys(index) + slot * 8, base._image(_callback_phys(index, slot))
            )
    return _StubDump(data=bytes(buf))


def _text_symbols() -> dict[str, int]:
    table = {
        "_stext": base._link(base._image(base._TEXT)),
        "_etext": base._link(base._image(_TEXT_END)),
    }
    for index in range(len(base._PROC_ENTRIES)):
        for slot in range(4):
            table[f"cb_{index}_{slot}"] = base._link(base._image(_callback_phys(index, slot)))
    return table


def _expected_seq_ops() -> dict[str, int]:
    return {
        _SEQ_OPS_NAMES[name]: base._link(base._image(_ops_phys(index)))
        for index, (name, _sym, _fam) in enumerate(base._PROC_ENTRIES)
    }


def _synthesize(
    symbols: dict[str, int] | None,
    *,
    needed: frozenset[str] | None = None,
) -> tuple[dict[str, int], dict[str, str], list[str], dict[str, Any]]:
    refusals: dict[str, str] = {}
    warnings: list[str] = []
    metadata: dict[str, Any] = {}
    found = synthesize_data_symbols(
        _dump(),
        base._ARCH,
        base._anchor(),
        base._SHIFT,
        _btf(),
        refusal_sink=refusals,
        warning_sink=warnings,
        symbols=symbols,
        metadata_sink=metadata,
        needed=needed,
    )
    return found, refusals, warnings, metadata


class TestOptionalSet:
    def test_seq_ops_are_optional_not_demanded(self) -> None:
        # The seq_ops are their own family; the optional set is that family
        # plus the timekeeper group and (R242 2026-10-09, owner-approved) the
        # static-object family, and none is demanded.
        assert frozenset(SEQ_OPS_SYMBOLS) == PROC_NET_OPTIONAL
        assert (
            PROC_NET_OPTIONAL | {"tk_core", "timekeeper_data"} | STATIC_OBJECT_OPTIONAL
            == OPTIONAL_SYNTHESIZABLE_SYMBOLS
        )
        assert STATIC_OBJECT_OPTIONAL.isdisjoint(PROC_NET_OPTIONAL | {"tk_core", "timekeeper_data"})
        assert OPTIONAL_SYNTHESIZABLE_SYMBOLS.isdisjoint(SYNTHESIZABLE_SYMBOLS)
        assert COMPLETION_TARGETS == SYNTHESIZABLE_SYMBOLS | OPTIONAL_SYNTHESIZABLE_SYMBOLS

    def test_the_wanted_predicate_is_whatever_the_table_lacks(self) -> None:
        assert _proc_net_wanted(None) == {*SEQ_AFINFO_SYMBOLS, *SEQ_OPS_SYMBOLS}
        present = {*SEQ_AFINFO_SYMBOLS, *SEQ_OPS_SYMBOLS} - {"packet_seq_ops"}
        assert _proc_net_wanted(present) == {"packet_seq_ops"}


class TestSynthesisPublishesSeqOps:
    def test_walked_seq_ops_are_published_de_shifted(self) -> None:
        found, refusals, _, _ = _synthesize(_text_symbols())
        assert {n: found[n] for n in _SEQ_OPS_NAMES.values()} == _expected_seq_ops()
        assert "no /proc/net/raw entry" in refusals["raw_seq_ops"]

    def test_afinfo_behaviour_is_unchanged(self) -> None:
        found, _, _, _ = _synthesize(_text_symbols())
        assert {n: found[n] for n in SEQ_AFINFO_SYMBOLS} == base._expected_afinfo()

    def test_a_callback_that_is_not_a_text_symbol_start_is_refused(self) -> None:
        symbols = _text_symbols()
        del symbols["cb_0_3"]
        found, refusals, _, _ = _synthesize(symbols)
        assert "tcp4_seq_ops" not in found
        assert "not a text symbol start" in refusals["tcp4_seq_ops"]

    def test_names_the_table_has_are_not_resolved(self) -> None:
        symbols = _text_symbols() | {"tcp4_seq_ops": 0x1234}
        found, refusals, _, _ = _synthesize(symbols)
        assert "tcp4_seq_ops" not in found
        assert "tcp4_seq_ops" not in refusals
        assert "udp_seq_ops" in found

    def test_no_init_net_refuses_the_wanted_seq_ops(self) -> None:
        refusals: dict[str, str] = {}
        synthesize_data_symbols(
            _dump(),
            base._ARCH,
            base._anchor(),
            base._SHIFT,
            base._btf(drop=frozenset({"net_ns"})),
            refusal_sink=refusals,
            symbols=_text_symbols(),
        )
        for name in SEQ_OPS_SYMBOLS:
            assert SEQ_AFINFO_NO_ANCHOR_WARNING in refusals[name]

    def test_seq_ops_never_reach_the_production_warnings(self) -> None:
        """Optional names are never in the pipeline's `needed`: refusals stay diagnostic."""
        _, refusals, warnings, metadata = _synthesize(_text_symbols(), needed=SYNTHESIZABLE_SYMBOLS)
        assert "raw_seq_ops" in refusals
        assert not any("raw_seq_ops" in w or "/proc/net/raw" in w for w in warnings)
        assert CAPTURE_SPECIFIC_PROVENANCE_KEY not in metadata


class TestSynthesisModuleRoute:
    """The module route's wiring, through a stand-in for the shared resolver."""

    _MODULE_OPS = 0xFFFF_FFFF_C001_6000
    _MODULE_SHOW = 0xFFFF_FFFF_C000_0100

    def _fake(self, seen: dict[str, Any]) -> Any:
        provenance = {
            "tcp6_seq_ops": {"module": "ipv6", "runtime_va": hex(self._MODULE_OPS)},
            "tcp6_seq_show": {"module": "ipv6", "runtime_va": hex(self._MODULE_SHOW)},
        }

        def fake(init_net_va: int, inputs: Any, *, wanted: Any, modules_head: Any) -> Any:
            seen.update(wanted=wanted, modules_head=modules_head)
            return ProcNetOutcome(
                afinfo=({}, {}),
                seq_ops=({}, {}),
                module=ModuleOutcome(
                    publish={"tcp6_seq_ops": self._MODULE_OPS, "tcp6_seq_show": self._MODULE_SHOW},
                    provenance=provenance,
                ),
            )

        return fake

    def test_published_de_shifted_with_provenance_and_one_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: dict[str, Any] = {}
        monkeypatch.setattr(proc_net, "resolve_proc_net", self._fake(seen))
        found, _, warnings, metadata = _synthesize(_text_symbols())
        assert found["tcp6_seq_ops"] == self._MODULE_OPS - base._SHIFT
        assert found["tcp6_seq_show"] == self._MODULE_SHOW - base._SHIFT
        assert set(metadata[CAPTURE_SPECIFIC_PROVENANCE_KEY]) == {"tcp6_seq_ops", "tcp6_seq_show"}
        capture = [w for w in warnings if "capture-specific" in w]
        assert capture == [
            "profile carries 2 capture-specific module addresses "
            "(tcp6_seq_ops, tcp6_seq_show); valid for this capture only"
        ]

    def test_the_resolver_hears_what_is_wanted_and_why_modules_is_unknown(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: dict[str, Any] = {}
        monkeypatch.setattr(proc_net, "resolve_proc_net", self._fake(seen))
        _synthesize(_text_symbols() | {"udp_seq_ops": 0x1})
        assert "udp_seq_ops" not in seen["wanted"]
        assert "tcp6_seq_ops" in seen["wanted"]
        # BTF has no `module` struct here: the head is the refusal, not a VA.
        assert seen["modules_head"] == MODULES_NO_BTF_WARNING


class TestTierHelper:
    def test_publishes_only_the_wanted_seq_ops(self) -> None:
        symbols = _text_symbols()
        anchors = ProcNetAnchors(init_net=base._link(base._image(base._INIT_NET)))
        recovery = recover_proc_net_symbols(
            _dump(),
            base._ARCH,
            base._anchor(),
            base._SHIFT,
            _btf(),
            symbols,
            anchors,
            wanted=frozenset({"tcp6_seq_ops"}),
        )
        assert recovery.symbols == {"tcp6_seq_ops": _expected_seq_ops()["tcp6_seq_ops"]}
        assert not recovery.capture_specific
        assert not set(SEQ_AFINFO_SYMBOLS) & recovery.symbols.keys()
