"""Whole-function tests for the CONFIG_KALLSYMS_ALL=n statics wired into
`synthesize_data_symbols`: `super_blocks`, the four `*_seq_afinfo`, `log_buf`
and `log_buf_len`, `sysctl_table_root` and the two mount hash tables.

The recoveries themselves are tested against dicts in `tests/unit/recovery/`.
What is tested here is the wiring: that each one is reached from the anchor
the synthesis already holds, that its runtime VA is de-shifted on the way out,
that a missing prerequisite is reported rather than silent, and that the
demand gate never opens for a name the running release does not have.

The image is a small x86_64 layout. Statically linked objects sit in the
kernel image (``va = phys + __START_KERNEL_map``); slab objects sit in the
direct map (``va = phys + 0xffff888000000000``), as on a real kernel.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.known_symbols import get_symbol_type
from pakunoda.init_task import InitTaskResult
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline_stages.synthesis import _symbols_absent_entirely, _synthesizable_here
from pakunoda.recovery.list_sentinels import SUPER_BLOCKS_NO_ANCHOR_WARNING
from pakunoda.recovery.proc_net import AF_INET, AF_INET6, SEQ_AFINFO_SYMBOLS
from pakunoda.symbol_synthesis.code_reads import _function_reader
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.log_buf import LOG_BUF_NO_SYMBOLS_WARNING
from pakunoda.symbol_synthesis.proc_net import SEQ_AFINFO_NO_ANCHOR_WARNING
from pakunoda.symbol_synthesis.readers import _VaReader
from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS
from pakunoda.symbol_synthesis.windows import DATA_WINDOW_UNAVAILABLE_WARNING
from tests.unit.test_pipeline_pointer_following import _StubDump

_ARCH = X86_64Arch()
_IMAGE = 0xFFFF_FFFF_8000_0000  # __START_KERNEL_map, phys_base = 0
_LINEAR = 0xFFFF_8880_0000_0000  # default page_offset_base
_SHIFT = 0x0100_0000  # KASLR: runtime = link + shift

# Physical placement.
_TASK = 0x1000
_INIT_FS = 0x2000
_ROOT_MNT = 0x3000
_ROOT_SB = 0x4000
_OTHER_SB = 0x5000
_SUPER_BLOCKS = 0x6000
_NSPROXY = 0x7000
_INIT_NET = 0x8000
_PROC_NET = 0x9000
_CHILDREN = 0xA000
_AFINFO = 0xC000
_TEXT = 0xE000
_LOG_VARS = 0xF000
_DUMP_SIZE = 0x1_0000

# BTF byte offsets.
_TASK_FS, _TASK_NSPROXY = 0x10, 0x18
_FS_ROOT, _PATH_MNT, _MNT_SB = 16, 8, 8
_NSPROXY_NET_NS, _NET_PROC_NET = 8, 0x40
_PDE_DATA, _PDE_SUBDIR, _PDE_SUBDIR_NODE, _PDE_NAME = 0x50, 0x80, 0x88, 0xA0
_RB_RIGHT, _RB_LEFT = 8, 16

_PROC_ENTRIES = (
    ("tcp", "tcp4_seq_afinfo", AF_INET),
    ("tcp6", "tcp6_seq_afinfo", AF_INET6),
    ("udp", "udp4_seq_afinfo", AF_INET),
    ("udp6", "udp6_seq_afinfo", AF_INET6),
)


def _image(phys: int) -> int:
    return _IMAGE + phys


def _linear(phys: int) -> int:
    return _LINEAR + phys


def _afinfo_phys(index: int) -> int:
    return _AFINFO + index * 0x40


def _link(runtime_va: int) -> int:
    return runtime_va - _SHIFT


# --- BTF ---------------------------------------------------------------------


def _struct(type_id: int, name: str, members: list[BTFMember]) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.STRUCT, name=name, size=0x200, members=members)


def _btf(*, drop: frozenset[str] = frozenset()) -> BTFTypeTable:
    """BTF for every struct the wired recoveries read; *drop* names members to omit."""

    def keep(*members: BTFMember) -> list[BTFMember]:
        return [m for m in members if m.name not in drop]

    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.INT, name="char", size=1, bits=8),
            BTFType(id=2, kind=BTFKind.ARRAY, name="", elem_type=1, nelems=0),
            _struct(
                3,
                "rb_node",
                [BTFMember("rb_right", 0, _RB_RIGHT * 8), BTFMember("rb_left", 0, _RB_LEFT * 8)],
            ),
            _struct(4, "rb_root", [BTFMember("rb_node", 0, 0)]),
            _struct(
                5,
                "proc_dir_entry",
                [
                    BTFMember("data", 0, _PDE_DATA * 8),
                    BTFMember("subdir", 4, _PDE_SUBDIR * 8),
                    BTFMember("subdir_node", 3, _PDE_SUBDIR_NODE * 8),
                    BTFMember("name", 2, _PDE_NAME * 8),
                ],
            ),
            _struct(6, "net", [BTFMember("proc_net", 0, _NET_PROC_NET * 8)]),
            _struct(7, "nsproxy", keep(BTFMember("net_ns", 0, _NSPROXY_NET_NS * 8))),
            _struct(
                8,
                "task_struct",
                keep(BTFMember("fs", 0, _TASK_FS * 8), BTFMember("nsproxy", 0, _TASK_NSPROXY * 8)),
            ),
            _struct(9, "path", [BTFMember("mnt", 0, _PATH_MNT * 8)]),
            _struct(10, "fs_struct", [BTFMember("root", 9, _FS_ROOT * 8)]),
            _struct(11, "vfsmount", [BTFMember("mnt_sb", 0, _MNT_SB * 8)]),
            _struct(12, "super_block", [BTFMember("s_list", 0, 0)]),
            _struct(13, "list_head", [BTFMember("next", 0, 0), BTFMember("prev", 0, 64)]),
            BTFType(id=14, kind=BTFKind.INT, name="short unsigned int", size=2, bits=16),
            _struct(15, "tcp_seq_afinfo", [BTFMember("family", 14, 0)]),
            _struct(16, "udp_seq_afinfo", [BTFMember("family", 14, 0)]),
        ]
    )


# --- Memory ------------------------------------------------------------------


def _put_ptr(buf: bytearray, phys: int, value: int) -> None:
    struct.pack_into("<Q", buf, phys, value)


def _write_super_block_ring(buf: bytearray) -> None:
    """init_fs.root.mnt -> mnt_sb, and a three-node s_list ring with one static node."""
    _put_ptr(buf, _TASK + _TASK_FS, _image(_INIT_FS))
    _put_ptr(buf, _INIT_FS + _FS_ROOT + _PATH_MNT, _linear(_ROOT_MNT))
    _put_ptr(buf, _ROOT_MNT + _MNT_SB, _linear(_ROOT_SB))
    ring = [
        (_ROOT_SB, _linear(_ROOT_SB)),
        (_OTHER_SB, _linear(_OTHER_SB)),
        (_SUPER_BLOCKS, _image(_SUPER_BLOCKS)),
    ]
    for index, (phys, va) in enumerate(ring):
        _put_ptr(buf, phys, ring[(index + 1) % len(ring)][1])
        _put_ptr(buf, phys + 8, ring[index - 1][1])
        assert va  # every node is a kernel VA


def _write_proc_net(buf: bytearray) -> None:
    """init_task.nsproxy -> net_ns -> proc_net, whose subdir is a right-leaning chain."""
    _put_ptr(buf, _TASK + _TASK_NSPROXY, _image(_NSPROXY))
    _put_ptr(buf, _NSPROXY + _NSPROXY_NET_NS, _image(_INIT_NET))
    _put_ptr(buf, _INIT_NET + _NET_PROC_NET, _linear(_PROC_NET))
    nodes = [_CHILDREN + i * 0x100 for i in range(len(_PROC_ENTRIES))]
    _put_ptr(buf, _PROC_NET + _PDE_SUBDIR, _linear(nodes[0] + _PDE_SUBDIR_NODE))
    for index, (name, _symbol, family) in enumerate(_PROC_ENTRIES):
        pde = nodes[index]
        buf[pde + _PDE_NAME : pde + _PDE_NAME + len(name)] = name.encode()
        _put_ptr(buf, pde + _PDE_DATA, _image(_afinfo_phys(index)))
        struct.pack_into("<H", buf, _afinfo_phys(index), family)
        if index + 1 < len(nodes):
            _put_ptr(
                buf,
                pde + _PDE_SUBDIR_NODE + _RB_RIGHT,
                _linear(nodes[index + 1] + _PDE_SUBDIR_NODE),
            )


def _rip_relative(prefix: bytes, insn_phys: int, target_runtime: int) -> bytes:
    """``prefix disp32; ret`` with the disp32 aimed at *target_runtime*."""
    end = _image(insn_phys) + len(prefix) + 4
    return prefix + struct.pack("<i", target_runtime - end) + b"\xc3"


def _write_text(buf: bytearray, phys: int, code: bytes) -> None:
    buf[phys : phys + len(code)] = code


def _dump() -> _StubDump:
    buf = bytearray(_DUMP_SIZE)
    _write_super_block_ring(buf)
    _write_proc_net(buf)
    return _StubDump(data=bytes(buf))


def _anchor() -> InitTaskResult:
    return InitTaskResult(
        va=_link(_image(_TASK)),
        phys=_TASK,
        va_to_pa_delta=_IMAGE,
    )


def _run(
    dump: _StubDump | None = None,
    *,
    btf: BTFTypeTable | None = None,
    symbols: dict[str, int] | None = None,
    needed: frozenset[str] | None = None,
) -> tuple[dict[str, int], dict[str, str], list[str]]:
    refusals: dict[str, str] = {}
    warnings: list[str] = []
    found = synthesize_data_symbols(
        dump if dump is not None else _dump(),
        _ARCH,
        _anchor(),
        _SHIFT,
        btf if btf is not None else _btf(),
        refusal_sink=refusals,
        warning_sink=warnings,
        needed=needed,
        symbols=symbols,
    )
    return found, refusals, warnings


# --- super_blocks ------------------------------------------------------------


class TestSuperBlocksIsWired:
    def test_walked_from_init_fs_and_de_shifted(self) -> None:
        found, refusals, _ = _run()
        assert found["init_fs"] == _link(_image(_INIT_FS))
        assert found["super_blocks"] == _link(_image(_SUPER_BLOCKS))
        assert "super_blocks" not in refusals

    def test_no_init_fs_is_reported_as_the_missing_anchor(self) -> None:
        found, refusals, _ = _run(btf=_btf(drop=frozenset({"fs"})))
        assert "super_blocks" not in found
        assert SUPER_BLOCKS_NO_ANCHOR_WARNING in refusals["super_blocks"]
        assert "init_fs" in refusals["super_blocks"]


# --- *_seq_afinfo ------------------------------------------------------------


def _expected_afinfo() -> dict[str, int]:
    return {
        symbol: _link(_image(_afinfo_phys(index)))
        for index, (_name, symbol, _family) in enumerate(_PROC_ENTRIES)
    }


def _with_tcp4_init(target_runtime: int) -> tuple[_StubDump, dict[str, int]]:
    """The image plus `tcp4_proc_init_net` doing ``lea rax, [rip+target]; ret``."""
    buf = bytearray(_dump().data)
    _write_text(buf, _TEXT, _rip_relative(b"\x48\x8d\x05", _TEXT, target_runtime))
    return _StubDump(data=bytes(buf)), {"tcp4_proc_init_net": _link(_image(_TEXT))}


class TestSeqAfinfoIsWired:
    def test_the_walk_alone_publishes_all_four(self) -> None:
        found, refusals, _ = _run()
        assert {n: found[n] for n in SEQ_AFINFO_SYMBOLS} == _expected_afinfo()
        assert not set(SEQ_AFINFO_SYMBOLS) & refusals.keys()

    def test_walk_and_code_nomination_agree(self) -> None:
        dump, symbols = _with_tcp4_init(_image(_afinfo_phys(0)))
        found, refusals, _ = _run(dump, symbols=symbols)
        assert found["tcp4_seq_afinfo"] == _expected_afinfo()["tcp4_seq_afinfo"]
        assert "tcp4_seq_afinfo" not in refusals

    def test_disagreement_is_refused_and_reaches_both_sinks(self) -> None:
        dump, symbols = _with_tcp4_init(_image(_LOG_VARS))
        found, refusals, warnings = _run(
            dump,
            symbols=symbols,
            needed=frozenset({"tcp4_seq_afinfo"}),
        )
        assert "tcp4_seq_afinfo" not in found
        assert "disagrees" in refusals["tcp4_seq_afinfo"]
        assert any("disagrees" in w for w in warnings)
        assert found["udp4_seq_afinfo"] == _expected_afinfo()["udp4_seq_afinfo"]

    def test_no_init_net_means_not_attempted(self) -> None:
        found, refusals, _ = _run(btf=_btf(drop=frozenset({"net_ns"})))
        for name in SEQ_AFINFO_SYMBOLS:
            assert name not in found
            assert SEQ_AFINFO_NO_ANCHOR_WARNING in refusals[name]


# --- log_buf / log_buf_len ---------------------------------------------------


class TestLogBufIsWired:
    def test_getters_are_decoded_through_the_symbol_table(self) -> None:
        buf = bytearray(_dump().data)
        log_buf_var, log_buf_len_var = _LOG_VARS, _LOG_VARS + 8
        _put_ptr(buf, log_buf_var, _linear(0x10_0000))
        struct.pack_into("<I", buf, log_buf_len_var, 1 << 18)
        getter = _TEXT + 0x100
        len_getter = _TEXT + 0x200
        _write_text(buf, getter, _rip_relative(b"\x48\x8b\x05", getter, _image(log_buf_var)))
        _write_text(
            buf, len_getter, _rip_relative(b"\x8b\x05", len_getter, _image(log_buf_len_var))
        )
        symbols = {
            "log_buf_addr_get": _link(_image(getter)),
            "log_buf_len_get": _link(_image(len_getter)),
        }
        found, _, _ = _run(_StubDump(data=bytes(buf)), symbols=symbols)
        assert found["log_buf"] == _link(_image(log_buf_var))
        assert found["log_buf_len"] == _link(_image(log_buf_len_var))

    def test_the_text_reader_never_consults_a_completion_target(self) -> None:
        """Even a target the table carries is refused: no oracle reads."""
        dump = _dump()
        reader = _VaReader(dump, _ARCH, lambda va: va - _IMAGE, lambda phys: None)
        read = _function_reader(
            {"log_buf": _link(_image(_TEXT)), "log_buf_addr_get": _link(_image(_TEXT))},
            lambda va: va + _SHIFT,
            reader,
        )
        assert read("log_buf") is None
        assert read("log_buf_addr_get") == (dump.data[_TEXT : _TEXT + 512], _image(_TEXT))

    def test_without_a_symbol_table_both_say_why(self) -> None:
        found, refusals, _ = _run(symbols=None)
        for name in ("log_buf", "log_buf_len"):
            assert name not in found
            assert LOG_BUF_NO_SYMBOLS_WARNING in refusals[name]


# --- data-window scans --------------------------------------------------------


class TestDataWindowScansAreWired:
    """Below this image's start the init_task-centred window cannot translate."""

    def test_sysctl_root_names_the_missing_window(self) -> None:
        found, refusals, _ = _run()
        assert "sysctl_table_root" not in found
        assert DATA_WINDOW_UNAVAILABLE_WARNING in refusals["sysctl_table_root"]

    def test_mount_hash_tables_are_refused_with_both_routes_explained(self) -> None:
        found, refusals, _ = _run()
        for name in ("mount_hashtable", "mountpoint_hashtable"):
            assert name not in found
            assert "xref route unavailable" in refusals[name]
            assert DATA_WINDOW_UNAVAILABLE_WARNING in refusals[name]

    def test_the_shift_mask_ints_are_never_published(self) -> None:
        found, refusals, _ = _run()
        for extra in ("m_hash_mask", "m_hash_shift", "mp_hash_mask", "mp_hash_shift"):
            assert extra not in found
            assert extra not in refusals


class TestEveryNewNameIsAccountedFor:
    _NEW = frozenset(
        {
            "log_buf",
            "log_buf_len",
            "mount_hashtable",
            "mountpoint_hashtable",
            "super_blocks",
            "sysctl_table_root",
            *SEQ_AFINFO_SYMBOLS,
        }
    )

    def test_each_is_published_or_refused_with_its_own_reason(self) -> None:
        found, refusals, _ = _run()
        for name in self._NEW:
            assert name in found or name in refusals
            assert "no step recorded why" not in refusals.get(name, "")

    def test_they_are_all_synthesizable(self) -> None:
        assert self._NEW <= SYNTHESIZABLE_SYMBOLS

    @pytest.mark.parametrize("name", sorted(_NEW))
    def test_the_contract_types_each_one(self, name: str) -> None:
        """A synthesized symbol is typed by the contract, never left void."""
        descriptor = get_symbol_type(name)
        assert descriptor != {"kind": "base", "name": "void"}
        assert descriptor["kind"] in ("struct", "pointer", "base")


# --- release-aware demand gate -----------------------------------------------


class TestDemandGateIsReleaseAware:
    def test_afinfo_is_excused_from_4_18_on(self) -> None:
        assert not set(SEQ_AFINFO_SYMBOLS) & _synthesizable_here(
            _ARCH,
            kernel_version="6.1.128",
        )

    def test_afinfo_is_still_wanted_before_4_18(self) -> None:
        assert set(SEQ_AFINFO_SYMBOLS) <= _synthesizable_here(
            _ARCH,
            kernel_version="4.14.0",
        )

    def test_an_unknown_release_excuses_nothing(self) -> None:
        assert _synthesizable_here(_ARCH, kernel_version=None) == SYNTHESIZABLE_SYMBOLS
        assert _synthesizable_here(_ARCH, kernel_version="garbage") == SYNTHESIZABLE_SYMBOLS

    def test_a_6_1_table_without_afinfo_closes_the_gate(self) -> None:
        table = {
            name: 0xFFFF_FFFF_8100_0000 + i * 0x10
            for i, name in enumerate(sorted(SYNTHESIZABLE_SYMBOLS - set(SEQ_AFINFO_SYMBOLS)))
        }
        assert _symbols_absent_entirely(table, arch=_ARCH, kernel_version="6.1.0") == frozenset()
        assert _symbols_absent_entirely(table, arch=_ARCH) == frozenset(SEQ_AFINFO_SYMBOLS)
