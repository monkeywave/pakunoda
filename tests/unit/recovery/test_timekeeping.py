"""Tests for the core-timekeeper recovery (`pakunoda.recovery.timekeeping`).

Every expected value below is written out by hand from kernel source
(``kernel/time/timekeeping.c``, ``include/linux/timekeeper_internal.h``) or,
for the golden decodes, from the 6.1.128 ``kallsymsn`` build's System.map and
BTF and from the ``debian-12_6.1.0-28-arm64`` image (6.1.0-44-cloud-arm64).
Nothing is derived by calling the code under test.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import Endianness
from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFEnumValue, BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.timekeeping import (
    Leaf,
    TimekeeperLayout,
    Verdict,
    _byte_order,
    btf_type_size,
    flatten_leaves,
    recover_timekeeper,
    run_route_one,
    run_route_three,
    run_route_two,
)

X86 = X86_64Arch()
ARM64 = AArch64Arch()

# --- BTF -------------------------------------------------------------------------


class _Types:
    """Appends BTF types with consecutive ids; members are (name, type_id, byte offset)."""

    def __init__(self) -> None:
        self.types: list[BTFType] = [BTFType(id=0, kind=BTFKind.VOID, name="")]

    def add(self, kind: BTFKind, name: str = "", **kwargs: object) -> int:
        type_id = len(self.types)
        self.types.append(BTFType(id=type_id, kind=kind, name=name, **kwargs))  # type: ignore[arg-type]
        return type_id

    def int_(self, name: str, size: int) -> int:
        return self.add(BTFKind.INT, name, size=size, bits=size * 8)

    def ptr(self, target: int = 0) -> int:
        return self.add(BTFKind.PTR, type_id=target)

    def struct(self, name: str, size: int, members: list[tuple[str, int, int]]) -> int:
        built = [BTFMember(n, t, off * 8, is_anonymous=not n) for n, t, off in members]
        return self.add(BTFKind.STRUCT, name, size=size, members=built)

    def enum(self, name: str, constants: dict[str, int]) -> int:
        values = [BTFEnumValue(n, v) for n, v in constants.items()]
        return self.add(BTFKind.ENUM, name, size=4, values=values)

    def table(self) -> BTFTypeTable:
        return BTFTypeTable(self.types)


@dataclass(frozen=True)
class _Shape:
    """Which kernel the synthetic BTF imitates."""

    seq_size: int = 4  # 4: plain seqcount; 24: LOCKDEP-like
    tk_data: bool = False  # 6.13+: named struct tk_data with an embedded shadow
    core_index: int | None = None  # 6.17+: enum timekeeper_ids
    tk_offsets: bool = True
    duplicate_container: bool = False


_DEFAULT_SHAPE = _Shape()


def _timekeeper_btf(shape: _Shape = _DEFAULT_SHAPE) -> BTFTypeTable:
    """`struct timekeeper` exactly as the 6.1.128 kallsymsn vmlinux BTF lays it out."""
    b = _Types()
    u8, u32, s32 = b.int_("u8", 1), b.int_("unsigned int", 4), b.int_("int", 4)
    u64, s64 = b.int_("long long unsigned int", 8), b.int_("long long int", 8)
    ulong, slong = b.int_("long unsigned int", 8), b.int_("long int", 8)
    clocksource = b.struct(
        "clocksource",
        184,
        [
            ("read", b.ptr(), 0),
            ("mask", u64, 8),
            ("mult", u32, 16),
            ("shift", u32, 20),
            ("name", b.ptr(u8), 48),
        ],
    )
    tkr = b.struct(
        "tk_read_base",
        56,
        [
            ("clock", b.ptr(clocksource), 0),
            ("mask", u64, 8),
            ("cycle_last", u64, 16),
            ("mult", u32, 24),
            ("shift", u32, 28),
            ("xtime_nsec", u64, 32),
            ("base", s64, 40),
            ("base_real", u64, 48),
        ],
    )
    ts = b.struct("timespec64", 16, [("tv_sec", s64, 0), ("tv_nsec", slong, 8)])
    timekeeper = b.struct(
        "timekeeper",
        280,
        [
            ("tkr_mono", tkr, 0),
            ("tkr_raw", tkr, 56),
            ("xtime_sec", u64, 112),
            ("ktime_sec", ulong, 120),
            ("wall_to_monotonic", ts, 128),
            ("offs_real", s64, 144),
            ("offs_boot", s64, 152),
            ("offs_tai", s64, 160),
            ("tai_offset", s32, 168),
            ("clock_was_set_seq", u32, 172),
            ("cs_was_changed_seq", u8, 176),
            ("next_leap_ktime", s64, 184),
            ("raw_sec", u64, 192),
            ("monotonic_to_boot", ts, 200),
            ("cycle_interval", u64, 216),
            ("xtime_interval", u64, 224),
            ("xtime_remainder", s64, 232),
            ("raw_interval", u64, 240),
            ("ntp_tick", u64, 248),
            ("ntp_error", s64, 256),
            ("ntp_error_shift", u32, 264),
            ("ntp_err_mult", u32, 268),
            ("skip_second_overflow", u32, 272),
        ],
    )
    seq = _seq_type(b, shape.seq_size, u32)
    tk_t = 8 if shape.seq_size == 4 else 24
    if shape.tk_data:
        b.struct(
            "tk_data",
            576,
            [
                ("seq", seq, 0),
                ("timekeeper", timekeeper, 8),
                ("shadow_timekeeper", timekeeper, 288),
                ("lock", u32, 568),
            ],
        )
    else:
        size = 288 if tk_t == 8 else 320
        for _ in range(2 if shape.duplicate_container else 1):
            b.struct("", size, [("seq", seq, 0), ("timekeeper", timekeeper, tk_t)])
    b.struct("tk_fast", 128, [("seq", seq, 0), ("base", tkr, 8)])  # same members, not {seq, tk}
    if shape.tk_offsets:
        b.enum(
            "tk_offsets", {"TK_OFFS_REAL": 0, "TK_OFFS_BOOT": 1, "TK_OFFS_TAI": 2, "TK_OFFS_MAX": 3}
        )
    if shape.core_index is not None:
        b.enum(
            "timekeeper_ids",
            {
                "TIMEKEEPER_CORE": shape.core_index,
                "TIMEKEEPER_AUX_FIRST": shape.core_index + 1,
                "TIMEKEEPERS_MAX": shape.core_index + 9,
            },
        )
    return b.table()


def _seq_type(b: _Types, size: int, u32: int) -> int:
    """``seqcount_raw_spinlock_t``: 4 bytes, or 24 with LOCKDEP's dep_map and lock pointer."""
    if size == 4:
        seqcount = b.struct("seqcount", 4, [("sequence", u32, 0)])
        return b.struct("seqcount_raw_spinlock", 4, [("seqcount", seqcount, 0)])
    seqcount = b.struct("seqcount", 16, [("sequence", u32, 0), ("dep_map", b.ptr(), 8)])
    return b.struct("seqcount_raw_spinlock", 24, [("seqcount", seqcount, 0), ("lock", b.ptr(), 16)])


def _layout(shape: _Shape = _DEFAULT_SHAPE) -> TimekeeperLayout:
    layout = TimekeeperLayout.from_btf(_timekeeper_btf(shape), pointer_size=8)
    assert isinstance(layout, TimekeeperLayout), layout
    return layout


# --- A consistent timekeeper -------------------------------------------------------

#: wall_to_monotonic = (-1700000000 s, 250000000 ns); hand arithmetic for each field:
WTM_SEC, WTM_NSEC = -1_700_000_000, 250_000_000
XTIME_SEC = 1_700_000_123  # 2023-11-14 22:15:23 UTC
#: -(WTM_SEC * 1e9 + WTM_NSEC) = 1_700_000_000_000_000_000 - 250_000_000
OFFS_REAL = 1_699_999_999_750_000_000
TAI_OFFSET = 37
OFFS_TAI = 1_700_000_036_750_000_000  # OFFS_REAL + 37e9
OFFS_BOOT = 5_000_000_000
#: (XTIME_SEC + WTM_SEC) * 1e9 + WTM_NSEC = 123 s + 0.25 s
MONO_BASE = 123_250_000_000
SHIFT = 24
#: 800000000 << 24; with WTM_NSEC the u32 sum is 1.05e9 >= 1e9, so ktime_sec carries
XTIME_NSEC = 13_421_772_800_000_000
KTIME_SEC = 124
CYCLE_INTERVAL, MONO_MULT, RAW_MULT = 2_000_000, 8_388_608, 8_388_000
XTIME_INTERVAL = 16_777_216_000_000  # 2_000_000 * 8_388_608
RAW_INTERVAL = 16_776_000_000_000  # 2_000_000 * 8_388_000
MASK = 0xFFFF_FFFF_FFFF_FFFF
CYCLE_LAST = 987_654_321

#: Offsets inside `struct timekeeper` (kallsymsn BTF) -> (size, value).
TIMEKEEPER_VALUES: dict[str, tuple[int, int, int]] = {
    "tkr_mono.mask": (8, 8, MASK),
    "tkr_mono.cycle_last": (16, 8, CYCLE_LAST),
    "tkr_mono.mult": (24, 4, MONO_MULT),
    "tkr_mono.shift": (28, 4, SHIFT),
    "tkr_mono.xtime_nsec": (32, 8, XTIME_NSEC),
    "tkr_mono.base": (40, 8, MONO_BASE),
    "tkr_raw.mask": (64, 8, MASK),
    "tkr_raw.cycle_last": (72, 8, CYCLE_LAST),
    "tkr_raw.mult": (80, 4, RAW_MULT),
    "tkr_raw.shift": (84, 4, SHIFT),
    "tkr_raw.base": (96, 8, 123_000_000_000),
    "xtime_sec": (112, 8, XTIME_SEC),
    "ktime_sec": (120, 8, KTIME_SEC),
    "wtm.tv_sec": (128, 8, WTM_SEC),
    "wtm.tv_nsec": (136, 8, WTM_NSEC),
    "offs_real": (144, 8, OFFS_REAL),
    "offs_boot": (152, 8, OFFS_BOOT),
    "offs_tai": (160, 8, OFFS_TAI),
    "tai_offset": (168, 4, TAI_OFFSET),
    "cycle_interval": (216, 8, CYCLE_INTERVAL),
    "xtime_interval": (224, 8, XTIME_INTERVAL),
    "raw_interval": (240, 8, RAW_INTERVAL),
}
CLOCK_POINTERS = (0, 56)  # tkr_mono.clock, tkr_raw.clock

# The 6.1.128 kallsymsn System.map addresses (link frame).
TK_CORE = 0xFFFF_FFFF_8368_6D80
OFFSETS = 0xFFFF_FFFF_8220_F740
TIMEKEEPING_SUSPENDED = 0xFFFF_FFFF_82EB_202C
CLOCKSOURCE = 0xFFFF_FFFF_82A0_0000
CLOCK_NAME = 0xFFFF_FFFF_82B0_0000
CLOCK_READ = 0xFFFF_FFFF_8105_0000
TEXT = (0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8200_0000)


def _pack(size: int, value: int) -> bytes:
    return value.to_bytes(size, "little", signed=value < 0)


def _timekeeper_bytes(
    overrides: dict[str, int] | None = None,
    clock: int = CLOCKSOURCE,
) -> bytearray:
    image = bytearray(280)
    values = {k: v for k, (_, _, v) in TIMEKEEPER_VALUES.items()} | (overrides or {})
    for name, (offset, size, _) in TIMEKEEPER_VALUES.items():
        image[offset : offset + size] = _pack(size, values[name])
    for offset in CLOCK_POINTERS:
        image[offset : offset + 8] = _pack(8, clock)
    return image


class _Memory:
    """Sparse runtime-frame memory: regions keyed by start VA."""

    def __init__(self, shift: int = 0) -> None:
        self.regions: dict[int, bytearray] = {}
        self.shift = shift
        self.window: tuple[int, bytes] | None = None

    def put(self, va: int, data: bytes | bytearray) -> None:
        self.regions[va] = bytearray(data)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        for start, buf in self.regions.items():
            if start <= va and va + size <= start + len(buf):
                return bytes(buf[va - start : va - start + size])
        return None

    def read_ptr(self, va: int) -> int | None:
        raw = self.read_bytes(va, 8)
        return None if raw is None else int(struct.unpack("<Q", raw)[0])

    def is_executable_va(self, va: int) -> bool:
        return TEXT[0] + self.shift <= va < TEXT[1] + self.shift

    def data_window(self) -> tuple[int, bytes] | None:
        return self.window


def _load(target: int, width: int) -> DataReference:
    return DataReference(
        insn_va=0, target=target, kind=DataRefKind.LOAD, width=width, dest_reg="rax"
    )


def _store(target: int, width: int) -> DataReference:
    return DataReference(
        insn_va=0, target=target, kind=DataRefKind.STORE, width=width, dest_reg=None
    )


@dataclass
class _World:
    """A kernel image: container at `base`, code, ``offsets[]`` -- all in the runtime frame."""

    tk_t: int = 8
    base: int = TK_CORE
    shift: int = 0
    container_size: int = 288
    memory: _Memory = field(default_factory=_Memory)
    code: dict[str, tuple[DataReference, ...]] = field(default_factory=dict)

    @property
    def b(self) -> int:
        return self.base + self.shift

    def va(self, link: int) -> int:
        return link + self.shift

    def field_va(self, timekeeper_offset: int) -> int:
        return self.b + self.tk_t + timekeeper_offset

    def read_function(self, name: str) -> tuple[bytes, int] | None:
        return (name.encode(), 0x1000) if name in self.code else None

    def decode(self, code: bytes, va: int) -> DecodedFunction:
        del va
        return DecodedFunction(self.code[code.decode()], True, "ret")


def _world(
    *,
    tk_t: int = 8,
    container_size: int = 288,
    shift: int = 0,
    seq: int = 4,
    overrides: dict[str, int] | None = None,
    base: int = TK_CORE,
) -> _World:
    """Everything consistent: three core getters, ``offsets[]`` and the clocksource."""
    w = _World(
        tk_t=tk_t, base=base, shift=shift, container_size=container_size, memory=_Memory(shift)
    )
    container = bytearray(container_size)
    container[0:4] = _pack(4, seq)
    container[tk_t : tk_t + 280] = _timekeeper_bytes(overrides, w.va(CLOCKSOURCE))
    w.memory.put(w.b, container)
    w.memory.put(w.va(OFFSETS), b"".join(_pack(8, w.field_va(o)) for o in (144, 152, 160)))
    _put_clocksource(w)
    w.code = {
        "ktime_get_real_seconds": (_load(w.field_va(112), 8),),
        "ktime_get_seconds": (_load(w.va(TIMEKEEPING_SUSPENDED), 4), _load(w.field_va(120), 8)),
        "getboottime64": (_load(w.field_va(144), 8), _load(w.field_va(152), 8)),
        "ktime_get_coarse_with_offset": (
            _load(w.va(TIMEKEEPING_SUSPENDED), 4),
            _load(w.va(OFFSETS), 8),
        ),
        "ktime_mono_to_any": (_load(w.va(OFFSETS), 8),),
    }
    return w


def _put_clocksource(w: _World, name: bytes = b"tsc\x00", read: int = CLOCK_READ) -> None:
    source = bytearray(184)
    source[0:8] = _pack(8, w.va(read))
    source[8:16] = _pack(8, MASK)
    source[48:56] = _pack(8, w.va(CLOCK_NAME))
    w.memory.put(w.va(CLOCKSOURCE), source)
    w.memory.put(w.va(CLOCK_NAME), name.ljust(64, b"\x00"))


def _recover(w: _World, layout: TimekeeperLayout | None = None):  # type: ignore[no-untyped-def]
    return recover_timekeeper(
        layout or _layout(), w.memory, X86, read_function=w.read_function, decode=w.decode
    )


# --- Layout -------------------------------------------------------------------


class TestLayoutFromBtf:
    def test_plain_seqcount_puts_the_timekeeper_at_8(self) -> None:
        layout = _layout()
        assert layout.timekeeper_offset == 8
        assert layout.container_size == 288
        assert layout.seq == Leaf(0, 4, "seq.seqcount.sequence")
        assert layout.fields["xtime_sec"] == Leaf(120, 8, "timekeeper.xtime_sec")
        assert layout.fields["offs_real"] == Leaf(152, 8, "timekeeper.offs_real")
        assert layout.fields["tkr_mono.base"] == Leaf(48, 8, "timekeeper.tkr_mono.base")
        assert layout.fields["tai_offset"] == Leaf(176, 4, "timekeeper.tai_offset")
        assert dict(layout.offsets_indices) == {"offs_real": 0, "offs_boot": 1, "offs_tai": 2}
        assert layout.symbol == "tk_core"
        assert layout.core_index is None

    def test_lockdep_seqcount_puts_the_timekeeper_at_24(self) -> None:
        layout = _layout(_Shape(seq_size=24))
        assert layout.timekeeper_offset == 24
        assert layout.container_size == 320
        assert layout.fields["xtime_sec"].offset == 136
        assert layout.fields["offs_boot"].offset == 176

    def test_clocksource_offsets(self) -> None:
        source = _layout().clocksource
        assert source is not None
        assert (source.name_offset, source.read_offset, source.mask) == (48, 0, Leaf(8, 8, "mask"))

    def test_tk_data_is_the_6_13_container(self) -> None:
        layout = _layout(_Shape(tk_data=True))
        assert layout.container_size == 576
        assert layout.timekeeper_offset == 8
        assert layout.symbol == "tk_core"

    def test_timekeeper_ids_switches_to_the_6_17_array(self) -> None:
        layout = _layout(_Shape(tk_data=True, core_index=0))
        assert layout.symbol == "timekeeper_data"
        assert layout.symbol_address(0xFFFF_FFFF_8300_0000) == 0xFFFF_FFFF_8300_0000

    def test_a_nonzero_core_index_steps_back_whole_elements(self) -> None:
        layout = _layout(_Shape(tk_data=True, core_index=2))
        assert layout.symbol_address(0xFFFF_FFFF_8300_0480) == 0xFFFF_FFFF_8300_0000  # 2 * 576

    def test_two_anonymous_candidates_refuse(self) -> None:
        refusal = TimekeeperLayout.from_btf(
            _timekeeper_btf(_Shape(duplicate_container=True)), pointer_size=8
        )
        assert refusal == "2 structs have exactly the members {seq, timekeeper}"

    def test_no_container_refuses(self) -> None:
        b = _Types()
        b.struct("timekeeper", 8, [("xtime_sec", b.int_("u64", 8), 0)])
        refusal = TimekeeperLayout.from_btf(b.table(), pointer_size=8)
        assert refusal == "no struct tk_data and no struct with exactly {seq, timekeeper}"

    def test_missing_tk_offsets_leaves_the_indices_empty(self) -> None:
        assert dict(_layout(_Shape(tk_offsets=False)).offsets_indices) == {}


class TestFlattenLeaves:
    def test_timespec_and_anonymous_member(self) -> None:
        b = _Types()
        s64, u32 = b.int_("s64", 8), b.int_("u32", 4)
        ts = b.struct("timespec64", 16, [("tv_sec", s64, 0), ("tv_nsec", s64, 8)])
        inner = b.struct("", 8, [("a", u32, 0), ("b", u32, 4)])
        arr = b.add(BTFKind.ARRAY, elem_type=u32, nelems=2)
        outer = b.struct(
            "outer", 40, [("ts", ts, 0), ("", inner, 16), ("p", b.ptr(), 24), ("v", arr, 32)]
        )
        table = b.table()
        assert flatten_leaves(table, table[outer], 8) == (
            Leaf(0, 8, "ts.tv_sec"),
            Leaf(8, 8, "ts.tv_nsec"),
            Leaf(16, 4, "a"),
            Leaf(20, 4, "b"),
            Leaf(24, 8, "p"),
            Leaf(32, 4, "v[0]"),
            Leaf(36, 4, "v[1]"),
        )

    def test_timekeeper_padding_has_no_leaf(self) -> None:
        """skip_second_overflow ends at 276; 276..280 is padding."""
        leaves = _layout().leaves
        assert not any(leaf.contains(8 + 276, 4) for leaf in leaves)
        assert any(leaf.contains(8 + 272, 4) for leaf in leaves)


# --- Publication ----------------------------------------------------------------


class TestPublication:
    def test_consistent_image_publishes_tk_core(self) -> None:
        result = _recover(_world())
        assert result.verdict is Verdict.PUBLISHED, result
        assert (result.symbol, result.address) == ("tk_core", TK_CORE)
        assert "xtime_sec 1700000123 = 2023-11-14 22:15:23 UTC" in result.notes
        assert "identities hold: abcdefghijk" in result.notes

    def test_lockdep_layout_publishes(self) -> None:
        w = _world(tk_t=24, container_size=320)
        result = _recover(w, _layout(_Shape(seq_size=24)))
        assert (result.verdict, result.address) == (Verdict.PUBLISHED, TK_CORE)

    def test_tk_data_with_embedded_shadow_publishes_tk_core(self) -> None:
        w = _world(container_size=576)
        shadow = _timekeeper_bytes(clock=CLOCKSOURCE)
        w.memory.regions[w.b][288:568] = shadow
        result = _recover(w, _layout(_Shape(tk_data=True)))
        assert (result.verdict, result.symbol, result.address) == (
            Verdict.PUBLISHED,
            "tk_core",
            TK_CORE,
        )

    def test_6_17_publishes_the_array_base(self) -> None:
        """Core at index 1: the array starts one tk_data (576 bytes) below B."""
        w = _world(container_size=576)
        aux = bytearray(576)
        aux[8:288] = _timekeeper_bytes(clock=CLOCKSOURCE)  # an aux decoy element below
        w.memory.put(TK_CORE - 576, aux)
        result = _recover(w, _layout(_Shape(tk_data=True, core_index=1)))
        assert (result.verdict, result.symbol, result.address) == (
            Verdict.PUBLISHED,
            "timekeeper_data",
            0xFFFF_FFFF_8368_6B40,
        )

    def test_kaslr_shift_publishes_the_runtime_va(self) -> None:
        w = _world(shift=0x1A00000)
        result = _recover(w)
        assert (result.verdict, result.address) == (Verdict.PUBLISHED, 0xFFFF_FFFF_8508_6D80)
        assert X86.deshift_va(0xFFFF_FFFF_8508_6D80, 0x1A00000) == TK_CORE  # the link frame


class TestDecoys:
    def test_identical_shadows_above_and_below_lose(self) -> None:
        w = _world()
        copy = bytes(w.memory.regions[w.b])
        w.memory.put(TK_CORE - 0x400, copy)  # both 64-byte aligned
        w.memory.put(TK_CORE + 0x400, copy)
        assert _recover(w).address == TK_CORE

    def test_tk_fast_at_the_named_base_fails_an_identity(self) -> None:
        """tk_fast: seq then base[0], base[1] -- tkr_mono and an identical tkr_raw, no xtime."""
        w = _world()
        fast = bytearray(288)
        fast[0:4] = _pack(4, 2)
        fast[8:120] = _timekeeper_bytes()[0:112]
        fast[64:120] = fast[8:64]
        w.memory.put(w.b, fast)
        result = _recover(w)
        assert result.verdict is Verdict.REFUSED
        assert result.reason == "e: tkr_mono.base != xtime + wtm"


class TestRouteNegatives:
    def test_getters_that_disagree_refuse(self) -> None:
        w = _world()
        w.code["getboottime64"] = (
            _load(w.field_va(144) + 0x400, 8),
            _load(w.field_va(152) + 0x400, 8),
        )
        result = _recover(w)
        assert result.verdict is Verdict.REFUSED
        assert result.reason == (
            "getters disagree: getboottime64=0xffffffff83687180, "
            "ktime_get_real_seconds=0xffffffff83686d80, "
            "ktime_get_seconds=0xffffffff83686d80"
        )

    def test_a_single_getter_is_withheld(self) -> None:
        w = _world()
        del w.code["ktime_get_seconds"], w.code["getboottime64"]
        result = _recover(w)
        assert (result.verdict, result.address) == (Verdict.WITHHELD, None)
        assert result.reason == "0xffffffff83686d80 holds every identity but only 1 getter vote(s)"

    def test_no_offsets_getter_and_no_window_is_withheld(self) -> None:
        w = _world()
        del w.code["ktime_get_coarse_with_offset"], w.code["ktime_mono_to_any"]
        result = _recover(w)
        assert result.verdict is Verdict.WITHHELD
        assert result.reason == (
            "0xffffffff83686d80 holds every identity but offsets[] does not confirm"
        )

    def test_a_wrong_offsets_triple_is_withheld(self) -> None:
        w = _world()
        w.memory.regions[w.va(OFFSETS)][16:24] = _pack(8, w.field_va(168))
        assert _recover(w).verdict is Verdict.WITHHELD

    def test_offsets_naming_another_base_refuses(self) -> None:
        w = _world()
        w.memory.put(
            w.va(OFFSETS), b"".join(_pack(8, w.field_va(o) + 0x400) for o in (144, 152, 160))
        )
        result = _recover(w)
        assert result.verdict is Verdict.REFUSED
        assert result.reason == (
            "getters name 0xffffffff83686d80 but offsets[] names 0xffffffff83687180"
        )

    def test_offsets_alone_is_withheld(self) -> None:
        w = _world()
        for name in ("ktime_get_real_seconds", "ktime_get_seconds", "getboottime64"):
            del w.code[name]
        result = _recover(w)
        assert result.reason == "0xffffffff83686d80 holds every identity but only 0 getter vote(s)"

    def test_needle_fallback_confirms_when_no_getter_names_offsets(self) -> None:
        w = _world()
        del w.code["ktime_get_coarse_with_offset"], w.code["ktime_mono_to_any"]
        blob = bytes(16) + b"".join(_pack(8, w.field_va(o)) for o in (144, 152, 160))
        w.memory.window = (0xFFFF_FFFF_8220_0000, blob)
        result = _recover(w)
        assert result.verdict is Verdict.PUBLISHED
        assert "needle found offsets[] at 0xffffffff82200010" in result.notes

    def test_needle_with_two_hits_is_withheld(self) -> None:
        w = _world()
        del w.code["ktime_get_coarse_with_offset"], w.code["ktime_mono_to_any"]
        triple = b"".join(_pack(8, w.field_va(o)) for o in (144, 152, 160))
        w.memory.window = (0xFFFF_FFFF_8220_0000, triple + triple)
        assert _recover(w).verdict is Verdict.WITHHELD


class TestRecipeVeto:
    def _votes(self, w: _World) -> tuple[int | None, int, tuple[str, ...]]:
        outcome = run_route_one(_layout(), read_function=w.read_function, decode=w.decode)
        return outcome.base, outcome.votes, outcome.notes

    def test_three_core_getters_vote(self) -> None:
        assert self._votes(_world())[:2] == (TK_CORE, 3)

    def test_a_store_into_the_container_drops_the_recipe(self) -> None:
        w = _world()
        w.code["getboottime64"] += (_store(w.field_va(176), 4),)
        base, votes, notes = self._votes(w)
        assert (base, votes) == (TK_CORE, 2)
        assert "getboottime64 (core) abstains: stores into the container at +0xb8" in notes

    def test_a_straddling_load_drops_the_recipe(self) -> None:
        """An 8-byte load at tkr_mono.mult (+32) covers mult and shift: two leaves."""
        w = _world()
        w.code["ktime_get_real_seconds"] += (_load(w.b + 32, 8),)
        assert self._votes(w)[1] == 2

    def test_a_padding_hit_drops_the_recipe(self) -> None:
        w = _world()
        w.code["ktime_get_real_seconds"] += (_load(w.b + 8 + 276, 4),)
        _, votes, notes = self._votes(w)
        assert votes == 2
        assert (
            "ktime_get_real_seconds (core) abstains: load at +0x11c (width 4) "
            "is not inside one leaf"
        ) in notes

    def test_a_narrowed_load_stays_legal(self) -> None:
        w = _world()
        w.code["ktime_get_real_seconds"] += (_load(w.field_va(112), 4),)
        assert self._votes(w)[1] == 3

    def test_a_wrong_width_does_not_vote(self) -> None:
        w = _world()
        w.code["ktime_get_real_seconds"] = (_load(w.field_va(112), 4),)
        assert self._votes(w)[1] == 2

    def test_an_extra_getter_votes_only_with_seq_and_base(self) -> None:
        """ktime_get_with_offset: suspended flag, offsets[offs], seq, tkr_mono.base."""
        w = _world()
        w.code["ktime_get_with_offset"] = (
            _load(w.va(TIMEKEEPING_SUSPENDED), 4),
            _load(w.va(OFFSETS), 8),
            _load(w.b, 4),
            _load(w.field_va(40), 8),
        )
        base, votes, notes = self._votes(w)
        assert (base, votes) == (TK_CORE, 4)
        assert "ktime_get_with_offset (extra) votes 0xffffffff83686d80" in notes

    def test_a_truncated_extra_getter_abstains(self) -> None:
        """Only the offsets[] load survived the decode: it alone would fit base at -0x30."""
        w = _world()
        w.code["ktime_get_with_offset"] = (
            _load(w.va(TIMEKEEPING_SUSPENDED), 4),
            _load(w.va(OFFSETS), 8),
        )
        _, votes, notes = self._votes(w)
        assert votes == 3
        assert "ktime_get_with_offset (extra) abstains: 0 bases fit every field" in notes

    def test_two_fitting_bases_abstain(self) -> None:
        w = _world()
        w.code["ktime_get_real_seconds"] += (_load(w.field_va(112) + 0x1000, 8),)
        _, votes, notes = self._votes(w)
        assert votes == 2
        assert "ktime_get_real_seconds (core) abstains: 2 bases fit every field" in notes


#: (identity label, field override or None, expected refusal reason)
_FLIPS = [
    ("c", {"offs_real": OFFS_REAL + 1}, "c: offs_real != -wall_to_monotonic"),
    (
        "c",
        {"wtm.tv_nsec": 1_000_000_000},
        "c: wall_to_monotonic.tv_nsec 1000000000 outside [0, 1e9)",
    ),
    ("d", {"offs_tai": OFFS_TAI + 1}, "d: offs_tai != offs_real + tai_offset"),
    ("e", {"tkr_mono.base": MONO_BASE + 1}, "e: tkr_mono.base != xtime + wtm"),
    ("f", {"ktime_sec": 123}, "f: ktime_sec != seconds + carry"),
    ("g", {"tkr_raw.cycle_last": CYCLE_LAST + 1}, "g: tkr_mono.cycle_last != tkr_raw.cycle_last"),
    ("g", {"tkr_raw.shift": SHIFT + 1}, "g: tkr_mono.shift != tkr_raw.shift"),
    (
        "h",
        {"xtime_interval": XTIME_INTERVAL + 1},
        "h: xtime_interval != cycle_interval * tkr_mono.mult",
    ),
    ("i", {"raw_interval": RAW_INTERVAL + 1}, "i: raw_interval != cycle_interval * tkr_raw.mult"),
    ("j", {"offs_boot": -1}, "j: offs_boot < 0"),
]


class TestIdentities:
    @pytest.mark.parametrize(("label", "override", "reason"), _FLIPS)
    def test_each_flipped_identity_refuses(
        self,
        label: str,
        override: dict[str, int],
        reason: str,
    ) -> None:
        del label
        result = _recover(_world(overrides=override))
        assert (result.verdict, result.reason) == (Verdict.REFUSED, reason)

    def test_odd_seq_refuses(self) -> None:
        result = _recover(_world(seq=5))
        assert result.reason == "a: seq 5 is odd (write in progress)"

    def test_misaligned_base_refuses(self) -> None:
        result = _recover(_world(base=TK_CORE + 8))
        assert result.reason == "b: 0xffffffff83686d88 is not 64-byte aligned"

    def test_unprintable_clocksource_name_refuses(self) -> None:
        w = _world()
        _put_clocksource(w, name=b"\x01\x02\x00")
        assert _recover(w).reason == "k: clocksource 0xffffffff82a00000 has no printable name"

    def test_clocksource_read_outside_text_refuses(self) -> None:
        w = _world()
        _put_clocksource(w, read=0xFFFF_FFFF_8300_0000)
        assert _recover(w).reason == "k: clocksource 'tsc' read is not executable"

    def test_clocksource_mask_mismatch_refuses(self) -> None:
        w = _world(overrides={"tkr_mono.mask": 0xFFFF_FFFF, "tkr_raw.mask": 0xFFFF_FFFF})
        assert _recover(w).reason == "k: clocksource 'tsc' mask != tkr_mono.mask"

    def test_a_1970_clock_is_only_a_note(self) -> None:
        """RTC-less boards: xtime_sec 5 is legal; every dependent field is rewritten by hand.

        wtm_sec = -5 keeps mono seconds at 0: offs_real = 5e9 - 2.5e8 = 4_750_000_000,
        offs_tai = offs_real + 37e9, base = 0.25 s, ktime_sec = 0 + carry = 1.
        """
        w = _world(
            overrides={
                "xtime_sec": 5,
                "wtm.tv_sec": -5,
                "offs_real": 4_750_000_000,
                "offs_tai": 41_750_000_000,
                "tkr_mono.base": 250_000_000,
                "ktime_sec": 1,
            }
        )
        result = _recover(w)
        assert result.verdict is Verdict.PUBLISHED
        assert "xtime_sec 5 = 1970-01-01 00:00:05 UTC" in result.notes

    def test_a_u32_raw_interval_skips_identity_i(self) -> None:
        """Before v4.13 raw_interval was a u32 holding the shifted product."""
        table = _timekeeper_btf()
        u32 = next(t.id for t in table.types if t.name == "unsigned int")
        timekeeper = next(t for t in table.types if t.name == "timekeeper")
        member = next(m for m in timekeeper.members if m.name == "raw_interval")
        member.type_id = u32
        layout = TimekeeperLayout.from_btf(table, pointer_size=8)
        assert isinstance(layout, TimekeeperLayout)
        result = _recover(_world(overrides={"raw_interval": 7}), layout)
        assert result.verdict is Verdict.PUBLISHED
        assert "identities hold: abcdefghjk" in result.notes


# --- Golden decode: 6.1.128 kallsymsn x86_64 -------------------------------------

#: Bytes and link VAs of the getters, extracted from that build's vmlinux at its
#: System.map addresses (sizes to the next symbol).
GOLDEN_X86_GETTERS: dict[str, tuple[str, int]] = {
    "ktime_get_real_seconds": ("488b05c1345802e904f8ef000f1f4000", 0xFFFF_FFFF_8110_3930),
    "ktime_get_seconds": (
        "8b0596e2da0185c0750c488b055f305802e99af3ef000f0b488b0551305802e98cf3ef00"
        "66662e0f1f84000000000090",
        0xFFFF_FFFF_8110_3D90,
    ),
    "getboottime64": (
        "554889e5534889fb488b3df92d5802482b3dfa2d5802e8c594ffff48890348895308488b"
        "5df8c9e904f1ef000f1f4000",
        0xFFFF_FFFF_8110_4010,
    ),
    "ktime_get_with_offset": (
        "8b0546d7da0189ff41564c8b34fd40f7208241554154555385c00f85850000004531edeb"
        "02f3908b1d73245802f6c30175f3488b3d6f245802488b2d902458024d8b26488b07e8d5"
        "e4ef00488b155e245802482b055f245802488b3d682458028b0d5e2458024821d048d1ea"
        "48f7d24885c28b1548245802490f45c58b351e24580239f375a1480fafd04c01e55b4801"
        "fa48d3ea488d4415005d415c415d415ee9bbe7ef000f0be974ffffff0f1f4000",
        0xFFFF_FFFF_8110_48E0,
    ),
    "ktime_get_coarse_with_offset": (
        "8b05d6e3da0189ff4c8b0cfd40f7208285c07404eb3cf3908b1512315802f6c20175f348"
        "8b05363158024d8b01488b35243158028b0d1a3158028b3df030580239fa75d44c01c048"
        "d3ee4801f0e99ef4ef000f0bebc2662e0f1f840000000000",
        0xFFFF_FFFF_8110_3C50,
    ),
    "ktime_mono_to_any": (
        "89f6488b34f540f72082eb02f3908b15cc315802f6c20175f3488b068b0dbe31580239d1"
        "75e84801f8e972f5ef006690",
        0xFFFF_FFFF_8110_3BA0,
    ),
}


def _golden_read_function(name: str) -> tuple[bytes, int] | None:
    entry = GOLDEN_X86_GETTERS.get(name)
    return None if entry is None else (bytes.fromhex(entry[0]), entry[1])


class TestGoldenX86:
    def test_route_one_recovers_tk_core_from_real_getters(self) -> None:
        outcome = run_route_one(
            _layout(), read_function=_golden_read_function, decode=X86.decode_data_references
        )
        assert (outcome.base, outcome.votes, outcome.conflict) == (TK_CORE, 3, None)
        assert "ktime_get_with_offset (extra) abstains: 0 bases fit every field" in outcome.notes

    def test_full_decision_publishes_the_system_map_address(self) -> None:
        w = _world()
        result = recover_timekeeper(
            _layout(),
            w.memory,
            X86,
            read_function=_golden_read_function,
            decode=X86.decode_data_references,
        )
        assert (result.verdict, result.address) == (Verdict.PUBLISHED, 0xFFFF_FFFF_8368_6D80)
        assert f"offsets[] at {OFFSETS:#x} pins {TK_CORE:#x}" in result.notes


# --- Golden decode: debian-12 arm64, 6.1.0-44-cloud-arm64 -------------------------
#
# Measured 2026-10-08 on ``experiments/dumps/acquired/debian-12_6.1.0-28-arm64.lime``
# (KALLSYMS_ALL=n, 4-level paging, KASLR shift 0x40000): every byte below was read
# out of the image at its *runtime* VA through pakunoda's own translation during an
# ``extract`` run. Getter VAs are kallsyms text addresses + the shift; each body is
# cut after its first ``ret``. The page-cache System.map of the same image names
# tk_core 0xffff800009a317c0 and shadow_timekeeper 0xffff800009a318f0 (link frame).

ARM64_KASLR_SHIFT = 0x40000
ARM64_TK_CORE_LINK = 0xFFFF_8000_09A3_17C0
ARM64_SHADOW_LINK = 0xFFFF_8000_09A3_18F0
ARM64_TK_CORE = ARM64_TK_CORE_LINK + ARM64_KASLR_SHIFT
ARM64_OFFSETS = 0xFFFF_8000_08C2_FA30  # System.map ``offsets`` 0xffff800008befa30 + shift
#: ``offsets[]`` as read from the image: &tk_core.timekeeper.offs_{real,boot,tai}.
ARM64_OFFSETS_TRIPLE = (0xFFFF_8000_09A7_1858, 0xFFFF_8000_09A7_1860, 0xFFFF_8000_09A7_1868)
ARM64_CLOCKSOURCE = 0xFFFF_8000_099C_C728  # clocksource_counter, from tkr_mono.clock
ARM64_CLOCK_READ = 0xFFFF_8000_0893_7C10  # arch_counter_read
ARM64_CLOCK_NAME = 0xFFFF_8000_08F0_A2A0  # "arch_sys_counter"
ARM64_CLOCK_MASK = 0x00FF_FFFF_FFFF_FFFF  # CLOCKSOURCE_MASK(56)
ARM64_TEXT = (0xFFFF_8000_0805_0000, 0xFFFF_8000_08C1_0000)  # _stext.._etext + shift

#: Container offsets (seq at 0, timekeeper at 8) of this kernel's BTF, read off
#: pakunoda's ISF of the image (``user_types`` timekeeper / tk_read_base and enum
#: tk_offsets). Identical to the x86 6.1.128 layout `_timekeeper_btf` builds;
#: only ``sizeof(struct clocksource)`` differs (152 here, 184 there), and the
#: recovery reads just its read/mask/name members, at 0/8/48 on both.
ARM64_BTF_FIELDS: dict[str, tuple[int, int]] = {
    "seq": (0, 4),
    "tkr_mono.clock": (8, 8),
    "tkr_mono.mask": (16, 8),
    "tkr_mono.base": (48, 8),
    "tkr_raw.clock": (64, 8),
    "tkr_raw.base": (104, 8),
    "xtime_sec": (120, 8),
    "ktime_sec": (128, 8),
    "offs_real": (152, 8),
    "offs_boot": (160, 8),
    "offs_tai": (168, 8),
    "tai_offset": (176, 4),
    "raw_interval": (248, 8),
}

GOLDEN_ARM64_GETTERS: dict[str, tuple[str, int]] = {
    "ktime_get_real_seconds": (
        "e9031eaa1f2003d580c600b03f2303d5bf2303d5001c44f9c0035fd6",
        0xFFFF_8000_081A_0550,
    ),
    "ktime_get_seconds": (
        "e9031eaa1f2003d560b500d03f2303d500e44ab9a000003580c600b0bf2303d5002044f9c0035fd6",
        0xFFFF_8000_081A_0A80,
    ),
    "getboottime64": (
        "e9031eaa1f2003d53f2303d5fd7bbea981c60090fd03009121001f91f30b00f9f30300aa"
        "228049a9400000cb3cdcff97600600a9f30b40f9fd7bc2a8bf2303d5c0035fd6",
        0xFFFF_8000_081A_11A4,
    ),
    "ktime_get": (
        "e9031eaa1f2003d560b500b03f2303d5fd7bbda9fd03009100e44ab9f35301a9f51300f9"
        "c003003593c6009073021f91020000143f2003d5740240b9d4ff0737bf3903d5600640f9"
        "751a40f9010040f920003fd6651a41a9641640f9610e4429bf3903d5620240b95f00146b"
        "61feff54000006cbe103012a0000058af35341a90010019b0024c39a0000158bf51340f9"
        "fd7bc3a8bf2303d5c0035fd6",
        0xFFFF_8000_081A_1894,
    ),
    "ktime_get_raw": (
        "e9031eaa1f2003d53f2303d5fd7bbda9fd030091f35301a993c6009073021f91f51300f9"
        "020000143f2003d5740240b9d4ff0737bf3903d5602240f9753640f9010040f920003fd6"
        "659a44a9643240f9610e4b29bf3903d5620240b95f00146b61feff54000006cbe103012a"
        "0000058af35341a90010019b0024c39a0000158bf51340f9fd7bc3a8bf2303d5c0035fd6",
        0xFFFF_8000_081A_1714,
    ),
    "ktime_get_with_offset": (
        "e9031eaa1f2003d562b500b03f2303d5fd7bbca9615400d021c02891fd03009142e44ab9"
        "f35301a9f55b02a9f71b00f9375860f82204003593c6009073021f91020000143f2003d5"
        "740240b9d4ff0737bf3903d5600640f9f60240f9010040f9751a40f920003fd6651a41a9"
        "641640f9610e4429bf3903d5620240b95f00146b41feff54000006cbe103012a0000058a"
        "b502168bf35341a90010019bf71b40f90024c39aa002008bf55b42a9fd7bc4a8bf2303d5"
        "c0035fd6",
        0xFFFF_8000_081A_1940,
    ),
    "ktime_get_coarse_with_offset": (
        "e9031eaa1f2003d562b500d0615400f021c028913f2303d542e44ab9275860f882020035"
        "82c600b042001f91020000143f2003d5410040b9c1ff0737bf3903d5e60040f9438042a9"
        "452440b9bf3903d5440040b99f00016be1feff540000068b6324c59abf2303d50000038b"
        "c0035fd6",
        0xFFFF_8000_081A_0910,
    ),
    "ktime_mono_to_any": (
        "e9031eaa1f2003d5635400f063c0289182c600b03f2303d542001f91655861f802000014"
        "3f2003d5410040b9c1ff0737bf3903d5a40040f9bf3903d5430040b97f00016b21ffff54"
        "8000008bbf2303d5c0035fd6",
        0xFFFF_8000_081A_0804,
    ),
}

#: The 288-byte tk_core container at ARM64_TK_CORE, as captured (seq 0xf60a: even).
GOLDEN_ARM64_TK_CORE = (
    "0af600000000000028c79c090080ffffffffffffffffff0078cedc3501000000afe79f29"
    "180000006b49d997e34b2c0085a7b8b83000000000cecd0c8280aa1828c79c090080ffff"
    "ffffffffffffff0078cedc3501000000abaaaa2918000000fdebd14290a0300000b4f9e4"
    "3000000000000000000000005b94f06900000000d200000000000000766c0f96ffffffff"
    "85bd590f000000007b2615545180aa1800000000000000007b2615545180aa1800000000"
    "040000000200000000000000ffffffffffffff7fd2000000000000000000000000000000"
    "000000000000000000770100000000000059613cf93c00000083ffffffffffff007d0000"
    "093d0000ecf328613cf93c009e4d1cffffffffff08000000000000000000000000000000"
)


def _golden_arm64_read_function(name: str) -> tuple[bytes, int] | None:
    entry = GOLDEN_ARM64_GETTERS.get(name)
    return None if entry is None else (bytes.fromhex(entry[0]), entry[1])


class _Arm64Memory(_Memory):
    """`_Memory` whose executable range is this image's runtime kernel text."""

    def is_executable_va(self, va: int) -> bool:
        return ARM64_TEXT[0] <= va < ARM64_TEXT[1]


def _golden_arm64_memory() -> _Arm64Memory:
    memory = _Arm64Memory()
    memory.put(ARM64_TK_CORE, bytes.fromhex(GOLDEN_ARM64_TK_CORE))
    memory.put(ARM64_OFFSETS, b"".join(_pack(8, p) for p in ARM64_OFFSETS_TRIPLE))
    clocksource = bytearray(152)
    clocksource[0:8] = _pack(8, ARM64_CLOCK_READ)
    clocksource[8:16] = _pack(8, ARM64_CLOCK_MASK)
    clocksource[48:56] = _pack(8, ARM64_CLOCK_NAME)
    memory.put(ARM64_CLOCKSOURCE, clocksource)
    memory.put(ARM64_CLOCK_NAME, b"arch_sys_counter".ljust(64, b"\x00"))
    return memory


class TestGoldenArm64:
    def test_btf_layout_matches_the_measured_arm64_offsets(self) -> None:
        layout = _layout()
        assert {
            name: (layout.fields[name].offset, layout.fields[name].size)
            for name in ARM64_BTF_FIELDS
        } == ARM64_BTF_FIELDS
        assert layout.container_size == 288

    def test_route_one_core_getters_vote_tk_core(self) -> None:
        outcome = run_route_one(
            _layout(),
            read_function=_golden_arm64_read_function,
            decode=ARM64.decode_data_references,
        )
        assert (outcome.base, outcome.votes, outcome.conflict) == (ARM64_TK_CORE, 3, None)
        assert ARM64_TK_CORE - ARM64_KASLR_SHIFT == ARM64_TK_CORE_LINK
        # The decoder stops at the seqcount loop's first unconditional ``b``,
        # before the sequence and base loads, so the extras abstain.
        for extra in ("ktime_get", "ktime_get_raw", "ktime_get_with_offset"):
            assert f"{extra} (extra) abstains: 0 bases fit every field" in outcome.notes

    def test_route_two_offsets_triple_pins_the_same_base(self) -> None:
        outcome = run_route_two(
            _layout(),
            _golden_arm64_memory(),
            read_function=_golden_arm64_read_function,
            decode=ARM64.decode_data_references,
            pointer_format=ARM64.pointer_format,
            base_hint=None,
        )
        assert outcome.base == ARM64_TK_CORE
        assert f"offsets[] at {ARM64_OFFSETS:#x} pins {ARM64_TK_CORE:#x}" in outcome.notes

    def test_full_decision_publishes_tk_core_never_the_shadow(self) -> None:
        result = recover_timekeeper(
            _layout(),
            _golden_arm64_memory(),
            ARM64,
            read_function=_golden_arm64_read_function,
            decode=ARM64.decode_data_references,
        )
        assert result.verdict is Verdict.PUBLISHED
        assert result.address is not None
        link = result.address - ARM64_KASLR_SHIFT
        assert (link, result.symbol) == (ARM64_TK_CORE_LINK, "tk_core")
        assert link != ARM64_SHADOW_LINK
        assert "identities hold: abcdefghijk" in result.notes
        assert "xtime_sec 1777374299 = 2026-04-28 11:04:59 UTC" in result.notes


# --- Small helpers: btf_type_size, run_route_three, _byte_order -------------------


class TestBtfTypeSize:
    def test_a_pointer_is_the_pointer_size_whatever_it_targets(self) -> None:
        b = _Types()
        target = b.int_("u64", 8)
        pointer = b.ptr(target)
        table = b.table()
        assert btf_type_size(table, pointer, 8) == 8
        assert btf_type_size(table, pointer, 4) == 4

    def test_an_array_is_its_count_times_its_element(self) -> None:
        b = _Types()
        u32 = b.int_("u32", 4)
        array = b.add(BTFKind.ARRAY, elem_type=u32, nelems=3)
        assert btf_type_size(b.table(), array, 8) == 12

    def test_an_array_of_pointers_uses_the_pointer_size(self) -> None:
        b = _Types()
        array = b.add(BTFKind.ARRAY, elem_type=b.ptr(), nelems=3)
        assert btf_type_size(b.table(), array, 4) == 12

    def test_void_has_no_size(self) -> None:
        assert btf_type_size(_Types().table(), 0, 8) == 0


class TestRouteThreeUnreadable:
    def test_an_absent_container_is_unreadable(self) -> None:
        outcome = run_route_three(_layout(), _Memory(), TK_CORE, X86)
        assert outcome.failure == f"container at {TK_CORE:#x} is unreadable"
        assert (outcome.checked, outcome.notes) == ((), ())

    def test_a_short_container_is_unreadable(self) -> None:
        memory = _Memory()
        memory.read_bytes = lambda va, size: b"\x00" * (size - 1)  # type: ignore[method-assign]
        outcome = run_route_three(_layout(), memory, TK_CORE, X86)
        assert outcome.failure == f"container at {TK_CORE:#x} is unreadable"


class TestByteOrder:
    @pytest.mark.parametrize(
        ("endianness", "expected"), [(Endianness.LITTLE, "little"), (Endianness.BIG, "big")]
    )
    def test_each_endianness_names_its_from_bytes_order(
        self,
        endianness: Endianness,
        expected: str,
    ) -> None:
        assert _byte_order(endianness) == expected
