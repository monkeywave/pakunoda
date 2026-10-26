"""Tests for the profile-free ``__ksymtab`` carve.

The property pinned here is round-trip recovery of exported symbols from raw
bytes with no BTF, no kallsyms, and no page-table translator: given a strings
blob and a correctly encoded ``__ksymtab`` array laid out at chosen physical
offsets, the carve must recover exactly the ``{name: value_va}`` pairs that
were encoded, and it must decline -- never guess -- when the evidence is short.

Three things carry the weight, one test class each. First, the three historical
``struct kernel_symbol`` layouts each decode differently, and the carve must
pick whichever gives the longest run; every happy-path case is parametrized over
all three layouts and both supported architectures so the self-relative
arithmetic is exercised for real against a genuine ``MemoryDump``. Second, an
entry is real only when its resolved name lands exactly on a token boundary and
its value points into the kernel image, so a name that lands mid-token and a
run one entry short of the floor must both be refused. Third, the two PREL32
layouts cannot name an address without an external delta, so with none supplied
the carve reports the table's existence and declines to emit -- while the
absolute layout self-derives its delta and emits in full. Fourth, a delta that
is merely *self-consistent* is not yet correct: one that folds many entries onto
a single token passes every per-entry test while spelling one symbol, so the
names a run really reads back must clear a floor of their own before any of them
is published -- and when the run's own location was computed through that delta,
as an absolute-layout name gate always is, the extent falls with the names.

Fifth, and upstream of all of it, the carve has to pick the right strings blob
out of a dump that offers many. A shared library's ``.dynstr`` is the same shape
as ``__ksymtab_strings`` and there are thousands of them in a real image, so the
fixtures here put decoys *below* the kernel's own blob -- the position from
which a first-hit-wins rule reaches them -- and check that density plus an
anchor floor still finds the kernel's. The floor is separately what lets the
carve decline on a dump that is not Linux at all. One property of the fix cannot
be reached from a 1 MiB fixture and is asserted on the argument instead: the
anchor scan is no longer allowed to stop after a fixed number of hits.

Sixth, the last decoy a correct delta cannot dispose of is an array of ``char
*`` into the strings blob, which reads as a longer table than the real one
while binding every genuine export name to the name's own address. It is
refused on the one thing that separates it: an export's value never lands
inside the table of export names.

Seventh, the ``abs64`` delta search is bounded, so what it finds must not
depend on the bound. The fixtures put the real table behind thousands of decoy
candidates and check that a strided sample still reaches it, that a prefix
sample of the same size would not, and that varying the probe budget -- down to
one, and up past any candidate population -- never changes which table is
returned.

Eighth, a located run is not the table: an export whose value the physical
frame cannot express breaks the run without ending the array, so the run is
grown outward on the one invariant the per-entry gates cannot see -- the
linker's ``SORT(___ksymtab*+*)`` name order, with one permitted drop at the
``__ksymtab``/``__ksymtab_gpl`` boundary. Every fixture in this file up to here
spells its names in an order that is *not* sorted, which is deliberate and
load bearing: it means each of those cases exercises the un-extended carve
exactly as it did before the extension existed, and the sorted fixtures
`_build_sorted` lays out are the only ones that reach it. The cases that carry
the weight are that the walk goes both ways (the longest run on the measured
image starts 1,293 entries into the array), that the boundary drop is spent
once and not twice, that an entry the value gate refuses joins the extent and
names nothing, and -- the one that matters most -- that a table which is not
sorted at all, as an i386 2.6.26 kernel's genuinely is not, is returned
un-extended rather than refused.

Ninth, the entries that break the run are not merely uncountable: an
``EXPORT_PER_CPU_SYMBOL`` names a variable in a section linked at virtual zero,
so what its entry stores is a section offset rather than an address. Given the
section's size the carve reads them back and publishes them, separately from
``symbols`` because they are addresses in a different space. The cases that
carry the weight are that the two layouts store the offset differently
(``abs64`` raw, PREL32 truncated and recovered modulo 2**32), that no span
means no naming rather than a guessed bound, that BTF may contradict one entry
without costing the run, and -- the architecture boundary -- that an entry
which passed the value gate is never re-read as an offset however small its
low 32 bits are.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.ksymtab import (
    _ANCHOR_HIT_CAP,
    _BLOB_EDGE_MARGIN,
    _BLOB_PROBE_RADIUS,
    _KERNEL_BLOB_TOKENS,
    _MAX_DELTA_PROBES,
    _MAX_NAME_RESETS,
    _MIN_ANCHORS,
    _MIN_TOKENS,
    _SCAN_STEP,
    _STRINGS_HINT_RADII,
    KSYMTAB_BAD_DELTA_WARNING,
    KSYMTAB_NO_DELTA_WARNING,
    KSYMTAB_NO_STRINGS_WARNING,
    KSYMTAB_NO_TABLE_WARNING,
    KSYMTAB_UNSOUND_DELTA_WARNING,
    LAYOUT_ABS64,
    LAYOUT_PREL32_V2,
    LAYOUT_PREL32_V3,
    PROVENANCE,
    KsymtabFacts,
    _abs64_candidate_offsets,
    _blob_rank,
    _boundary_is_proven,
    _distinct_blobs,
    _expand_blob,
    _locate_table,
    _monotone_resets,
    _percpu_decode,
    _PercpuDecode,
    _prel32_decoder,
    _ProbedEntry,
    _Prober,
    _rank_strings_blobs,
    _run_can_be_named,
    _run_containing,
    _second_name_gap,
    _single_reset_index,
    _strided_sample,
    _StringsBlob,
    _value_gate,
    _walk_outward,
    carve_ksymtab,
    kernel_symbol_size,
)
from tests.conftest import ARM64_39BIT_IMAGE_FLOOR, image_va_floor

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

# Physical placement of the synthetic kernel image inside a raw dump. The table
# sits a little before the strings blob, both well inside a 1 MiB dump, so the
# 16 MiB table-search window clamps to the dump start and still contains both.
_TABLE_PHYS = 0x4_0000
_RIVAL_TABLE_PHYS = 0x5_0000  # a second table in the same search window
_STRINGS_PHYS = 0x8_0000
_DUMP_SIZE = 0x10_0000

# A userspace-shaped decoy blob, placed *below* every kernel structure above so
# that it is the first anchor hit a scan returns. Selecting the first hit -- what
# this module used to do -- lands here, and the table search that follows looks
# only at the bytes before it, which are zeros.
_DECOY_STRINGS_PHYS = 0x1_0000

# A second kernel image, low in the dump, for the tie case: its table sits far
# enough below its strings blob that the 16 MiB search window clamped to the
# dump start still separates the two images' tables.
_LOW_TABLE_PHYS = 0x2_0000
_LOW_STRINGS_PHYS = 0x3_0000

#: The anchor names ``_tokens`` opens a blob with by default -- four of the seven
#: `_STRINGS_ANCHORS`, which is what an ordinary kernel export table carries.
_DEFAULT_ANCHORS = ("jiffies", "printk", "system_wq", "module_layout")

#: Entry size in bytes per layout (abs64 is two pointers, filled in per arch).
_PREL32_ENTRY = {LAYOUT_PREL32_V2: 8, LAYOUT_PREL32_V3: 12}


def _entry_size(layout: str, arch: ArchDefinition) -> int:
    """Bytes one ``struct kernel_symbol`` occupies in *layout* on *arch*."""
    return arch.pointer_size * 2 if layout == LAYOUT_ABS64 else _PREL32_ENTRY[layout]


_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]
_PREL32_LAYOUTS = [LAYOUT_PREL32_V2, LAYOUT_PREL32_V3]
_ALL_LAYOUTS = [LAYOUT_ABS64, LAYOUT_PREL32_V2, LAYOUT_PREL32_V3]


@dataclass(frozen=True)
class _Built:
    """A synthetic dump plus what the carve should recover from it.

    ``percpu`` is the ``{name: .data..percpu offset}`` a carve given a span
    should publish alongside ``expected``, and is empty for every fixture that
    lays down no per-CPU export.
    """

    patches: dict[int, bytes]
    delta: int
    expected: dict[str, int]
    entry_count: int
    percpu: dict[str, int] = field(default_factory=dict)


def _tokens(
    count: int,
    *,
    repeated_from: int | None = None,
    anchors: tuple[str, ...] = _DEFAULT_ANCHORS,
) -> list[str]:
    """A token list opening with real export anchors, padded to *count* names.

    *repeated_from*, when set, makes every token from that index on spell one
    identifier. The tokens keep their own distinct offsets in the blob, so the
    entries pointing at them look distinct to any test done on addresses alone
    and collapse only once the names are actually read back. The anchors must
    stay unique or the blob would no longer be findable.

    *anchors* is how many of the seven names the carve scans for this blob
    spells, and it is a knob because the anchor count is now what separates a
    kernel export table from a userspace string table of the same shape. A
    decoy passes one; every kernel fixture keeps the default four.
    """
    names = list(anchors)
    names += [f"exported_sym_{i}" for i in range(count - len(names))]
    if repeated_from is not None:
        names[repeated_from:] = ["repeated_name"] * (count - repeated_from)
    return names


def _build_strings(tokens: list[str], strings_phys: int = _STRINGS_PHYS) -> tuple[bytes, list[int]]:
    """Encode a ``__ksymtab_strings`` blob and the physical start of each token.

    A single leading NUL precedes the first token so its anchor is framed by a
    NUL on both sides, exactly as it sits in a real ``.rodata`` run.
    *strings_phys* is where the blob is laid down, which the token starts are
    computed from; it is a parameter so that one dump can hold two blobs, which
    is the whole shape of the selection problem.
    """
    data = bytearray(b"\x00")
    starts: list[int] = []
    for token in tokens:
        starts.append(strings_phys + len(data))
        data += token.encode("ascii") + b"\x00"
    return bytes(data), starts


def _strings_only(
    *, strings_phys: int, n_tokens: int, anchors: tuple[str, ...]
) -> dict[int, bytes]:
    """Patches for a bare strings blob with no ``__ksymtab`` array behind it.

    This is the shape of every wrong answer a real dump offers: a shared
    library's ``.dynstr`` is a dense NUL-separated run of C identifiers and
    nothing else, and on one CentOS 7 image a krb5 one is the *first* anchor hit
    in the whole dump. Nothing sits before it that decodes as a table, so
    selecting it does not merely pick a worse blob -- it loses the carve.
    """
    blob, _ = _build_strings(_tokens(n_tokens, anchors=anchors), strings_phys)
    return {strings_phys: blob}


def _dense_run(n_tokens: int, *, width: int = 20) -> bytes:
    """A NUL-framed run of *n_tokens* distinct fixed-width tokens.

    Distinct from ``_build_strings`` because this one is sized rather than
    named: the growth loop is tested on a blob whose *length* matters and whose
    contents do not.
    """
    body = b"".join(f"t{i:0{width - 1}d}".encode("ascii") + b"\x00" for i in range(n_tokens))
    return b"\x00" + body


def _truncate_s32(value: int) -> int:
    """*value* as the signed 32-bit field a PREL32 entry actually holds."""
    return ((value + (1 << 31)) % (1 << 32)) - (1 << 31)


def _encode_entry(
    layout: str,
    arch: ArchDefinition,
    endian: str,
    *,
    value_va: int,
    name_va: int,
    value_phys: int,
    name_phys: int,
    entry_phys: int,
) -> bytes:
    """Encode one ``struct kernel_symbol`` in *layout*, self-relative where needed.

    The PREL32 value displacement is truncated to ``s32`` rather than packed
    raw, which is what the linker does and is a no-op for every ordinary
    export -- an image address is always within 2 GiB of the entry naming it.
    It is not a no-op for a per-CPU export, whose section is linked at virtual
    zero: there the displacement genuinely does not fit, and the truncation is
    the entire reason the carve has to recover the offset modulo 2**32.
    """
    if layout == LAYOUT_ABS64:
        return struct.pack(f"{endian}QQ", value_va, name_va)
    value_off = _truncate_s32(value_phys - entry_phys)
    name_off = name_phys - (entry_phys + 4)
    if layout == LAYOUT_PREL32_V2:
        return struct.pack(f"{endian}ii", value_off, name_off)
    return struct.pack(f"{endian}iii", value_off, name_off, 0)


def _build(
    layout: str,
    arch: ArchDefinition,
    *,
    n: int = 10,
    endian: str = "<",
    merged_tail_entry: int | None = None,
    merged_tail_from: int | None = None,
    nul_name_entry: int | None = None,
    off_ram_entry: int | None = None,
    trailing_valid: int = 0,
    collapse_names_from: int | None = None,
    repeated_from: int | None = None,
    table_phys: int = _TABLE_PHYS,
    strings_phys: int = _STRINGS_PHYS,
    floor: int | None = None,
) -> _Built:
    """Lay out a strings blob and a ``__ksymtab`` array for *n* exports.

    The image delta is fixed so the lowest export value maps to the kernel-image
    floor. Two knobs break a single entry, one per half of what an entry must
    satisfy: *nul_name_entry* aims its name at the NUL that ends a token, which
    is a position in the blob that spells nothing, and *off_ram_entry* gives it
    a value that is a perfectly plausible kernel-image address but resolves to
    a physical offset past the end of the dump. Either way *trailing_valid*
    adds well-formed entries after the broken one, to prove the run stops at
    the rejection rather than resuming past it.

    *merged_tail_entry* aims one name one byte past a token start, which does
    *not* break the entry: from 5.4 ``__ksymtab_strings`` is a mergeable string
    section and a name that is a suffix of another name is stored only once, so
    a suffix is a real export name. *merged_tail_from* does the same from that
    index onward, which is how a run stops being a table -- a majority of
    merged tails is the shape coincidence produces, not the shape a linker
    does.

    The two degenerate shapes a wrong delta produces each get a knob, because
    they fail different tests. *collapse_names_from* aims every entry from that
    index at the *first* token, so the entries stay individually valid while the
    addresses they name stop being distinct -- the shape that put one glibc
    symbol into a CentOS profile from a fifteen-entry run. *repeated_from* keeps
    the addresses distinct and repeats the token *text* instead, which no test
    done on addresses alone can see. *table_phys* moves the array so two rival
    tables can share one dump, and *strings_phys* moves the blob with it so the
    two are rival *images* rather than two arrays behind one blob.

    *floor* overrides the image floor every export value is laid out above. It
    exists for the address-width cases, which need a build whose exports sit in
    a window the architecture answers only when asked at that width; passing
    None takes the architecture's default width, which is what every other case
    here wants.
    """
    if floor is None:
        floor = image_va_floor(arch)
    delta = floor - _TABLE_PHYS  # value_va == floor  <=>  value_phys == _TABLE_PHYS
    entry_size = _entry_size(layout, arch)

    tokens = _tokens(max(64, n + 4), repeated_from=repeated_from)
    blob, token_starts = _build_strings(tokens, strings_phys)
    patches: dict[int, bytes] = {strings_phys: blob}

    expected: dict[str, int] = {}
    table = bytearray()
    # Whichever knob is set names the index at which the run must stop.
    stop_at = off_ram_entry if off_ram_entry is not None else nul_name_entry
    total = n + (0 if stop_at is None else trailing_valid)
    for i in range(total):
        entry_phys = table_phys + i * entry_size
        value_va = floor + (i + 1) * 0x1000
        if off_ram_entry is not None and i == off_ram_entry:
            value_va = floor + _DUMP_SIZE  # in the image window, past real RAM
        value_phys = value_va - delta
        collapsed = collapse_names_from is not None and i >= collapse_names_from
        name_index = 0 if collapsed else i
        name_phys = token_starts[name_index]
        name = tokens[name_index]
        if i == merged_tail_entry or (merged_tail_from is not None and i >= merged_tail_from):
            name_phys += 1  # a suffix the linker merged into a longer name
            name = name[1:]
        elif i == nul_name_entry:
            name_phys += len(name)  # the token's NUL: not a name at all
        name_va = name_phys + delta
        table += _encode_entry(
            layout,
            arch,
            endian,
            value_va=value_va,
            name_va=name_va,
            value_phys=value_phys,
            name_phys=name_phys,
            entry_phys=entry_phys,
        )
        if stop_at is None or i < stop_at:
            expected[name] = value_va
    patches[table_phys] = bytes(table)
    entry_count = n if stop_at is None else stop_at
    return _Built(patches, delta, expected, entry_count)


def _strings_pointer_array(
    layout: str,
    arch: ArchDefinition,
    delta: int,
    *,
    n_entries: int,
    n_tokens: int,
    table_phys: int,
    endian: str = "<",
    strings_phys: int = _STRINGS_PHYS,
) -> bytes:
    """An array of pointers *into* the strings blob, encoded as *layout* entries.

    This is the decoy no delta test can catch, because the delta it is read
    under is the image's real one. A kernel image carries arrays of ``char *``
    into ``__ksymtab_strings``; read as ``struct kernel_symbol`` each pair of
    them is an entry whose name lands exactly on a token start and whose value
    lands on the *previous* token start. Every per-entry test passes, every name
    is a genuine export name, and the whole thing is longer than the real table
    -- measured on a CentOS 7 image, 4,168 such entries against the real table's
    1,055. What is wrong with it is only that each name is bound to a string
    address instead of to the symbol's own.

    Two tokens are consumed per entry, so *n_tokens* must be at least twice
    *n_entries*.
    """
    _, token_starts = _build_strings(_tokens(n_tokens), strings_phys)
    entry_size = _entry_size(layout, arch)
    out = bytearray()
    for i in range(n_entries):
        value_phys, name_phys = token_starts[2 * i], token_starts[2 * i + 1]
        out += _encode_entry(
            layout,
            arch,
            endian,
            value_va=value_phys + delta,
            name_va=name_phys + delta,
            value_phys=value_phys,
            name_phys=name_phys,
            entry_phys=table_phys + i * entry_size,
        )
    return bytes(out)


def _plausible_noise(arch: ArchDefinition, *, n_pointers: int, endian: str = "<") -> bytes:
    """Aligned pointers that survive the pre-delta candidate gate and name nothing.

    Every one of them is a kernel-image virtual address, so each pointer-aligned
    offset over this run is a candidate the ``abs64`` delta search would have to
    probe -- which is the population the bound exists to cap. None of them can
    ever confirm a delta: the stride is odd, so the distance between two
    consecutive name pointers is not a multiple of the fixture blob's uniform
    token width and no run of entries can keep landing on token starts.
    """
    floor = image_va_floor(arch)
    return b"".join(struct.pack(f"{endian}Q", floor + 0x2000 + i * 0x37) for i in range(n_pointers))


def _write_dump(tmp_path: Path, patches: dict[int, bytes]) -> Path:
    """Write a zero-filled raw dump with *patches* applied by physical offset."""
    buf = bytearray(_DUMP_SIZE)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    return path


class _MaxResultsRecordingDump:
    """A ``MemoryDump`` that records the hit cap its anchor scan was asked for.

    Wrapping rather than subclassing, because ``MemoryDump.__init__`` opens a
    file and this needs the real one already open. Everything but
    ``scan_patterns`` falls through untouched, so the carve under test reads the
    same bytes it always would.
    """

    def __init__(self, dump: MemoryDump) -> None:
        self._dump = dump
        self.max_results: int | None = None

    def scan_patterns(self, patterns: object, regions: object, max_results: int) -> list[int]:
        self.max_results = max_results
        return self._dump.scan_patterns(patterns, regions, max_results)  # type: ignore[arg-type]

    def __getattr__(self, name: str) -> object:
        return getattr(self._dump, name)


def _carve(
    tmp_path: Path,
    patches: dict[int, bytes],
    arch: ArchDefinition,
    *,
    va_pa_delta: int | None,
    va_bits: int | None = None,
    banner_phys_hints: Sequence[int] = (),
    percpu_span: int | None = None,
    percpu_vars: Mapping[str, int] | None = None,
) -> tuple[KsymtabFacts | None, str | None]:
    path = _write_dump(tmp_path, patches)
    with MemoryDump(path) as dump:
        return carve_ksymtab(
            dump,
            arch,
            PakunodaConfig(),
            va_pa_delta=va_pa_delta,
            va_bits=va_bits,
            banner_phys_hints=banner_phys_hints,
            percpu_span=percpu_span,
            percpu_vars=percpu_vars,
        )


def _probes(entries: Mapping[int, tuple[str, int | None]]) -> _Prober:
    """A `_Prober` reading a fixed ``{offset: (name, value VA)}`` table.

    Every entry it answers for carries a virtual address and no per-CPU
    offset, which is the shape the walk primitives were written against and
    still the only shape they need to be tested on: whether an entry's value
    is a VA or an offset is decided in `_entry_prober`, not in the walk.
    """
    probed = {p: _ProbedEntry(name, value_va, None) for p, (name, value_va) in entries.items()}
    return probed.get


class TestRoundTripRecovery:
    """A correctly encoded table round-trips to its exact ``{name: value_va}``."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_a_valid_table_recovers_every_export_on_each_arch_and_layout(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        built = _build(layout, arch, n=12)
        # abs64 self-derives its delta; the PREL32 layouts are handed one.
        passed = None if layout == LAYOUT_ABS64 else built.delta

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=passed)

        assert refusal is None
        assert facts is not None
        assert facts.layout == layout
        assert facts.entry_count == 12
        assert dict(facts.symbols) == built.expected
        # The blob's token run starts one byte past the leading NUL framing its
        # first anchor -- that boundary, not the NUL, is the recorded start.
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.table_start == _TABLE_PHYS
        assert facts.va_pa_delta == built.delta

    def test_the_provenance_tag_is_stable(self) -> None:
        assert PROVENANCE == "__ksymtab carve"


class TestValidationGates:
    """Token-boundary and run-length gates refuse rather than guess."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_merged_tail_keeps_the_run_going_on_the_layout_that_merges(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # This gate used to stop the run here, on the reading that a name must
        # begin a token. From 5.4 that reading loses most of the table: the
        # series that added the namespace field -- which is what makes the
        # entry twelve bytes and the layout ``prel32_v3`` -- also emits
        # ``__ksymtab_strings`` as an ``aMS`` mergeable section, so the linker
        # stores a name that is a suffix of another name only once and points
        # the shorter export into the middle of the longer string:
        # ``PageMovable`` inside ``__ClearPageMovable``. Measured against a 6.1
        # vmlinux, 470 of 12,026 exports name a merged tail, and refusing them
        # chopped the longest run its dump decodes from 2,136 entries to 442.
        built = _build(LAYOUT_PREL32_V3, arch, n=12, merged_tail_entry=8)
        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 12
        assert dict(facts.symbols) == built.expected
        # The suffix really is read back as the shorter name, not the token.
        merged = _tokens(max(64, 12 + 4))[8]
        assert merged[1:] in facts.symbols
        assert merged not in facts.symbols

    @pytest.mark.parametrize("layout", [LAYOUT_ABS64, LAYOUT_PREL32_V2])
    def test_a_merged_tail_still_stops_the_run_on_the_older_layouts(
        self,
        tmp_path: Path,
        layout: str,
    ) -> None:
        # The scoping, and it is not tidiness. Before 5.4 no kernel merged its
        # export names, so on these layouts a name landing mid-token is a
        # coincidence and admitting it is pure loss -- measured, admitting
        # tails everywhere collapsed a 1,055-entry CentOS 7 ``abs64`` run to 10
        # and a 1,060-entry one to 8, because the delta search keeps the first
        # token hypothesis reaching ``_MIN_RUN`` and twenty times as many name
        # positions is twenty times as many accidents. So the older layouts
        # keep the strict reading: eight valid, one mid-token, and the run ends.
        arch = X86_64Arch()
        built = _build(layout, arch, n=8, merged_tail_entry=8, trailing_valid=3)
        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 8

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_name_pointing_at_a_nul_stops_the_run(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Admitting merged tails does not admit every offset into the blob. The
        # byte that ends a token spells nothing, so an entry naming it is not an
        # entry: eight valid, then one aimed at a NUL, then three more valid
        # ones, and the run stops at eight rather than resuming past it. Run on
        # the merging layout, where the relaxed reading is in force and this is
        # therefore the boundary it stops at.
        built = _build(
            LAYOUT_PREL32_V3,
            arch,
            n=8,
            nul_name_entry=8,
            trailing_valid=3,
        )
        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 8
        assert dict(facts.symbols) == built.expected

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_run_that_is_mostly_merged_tails_is_refused(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # What pays for admitting suffixes on the layout that needs them. A
        # 239 KB blob offers about twenty times as many interior positions as
        # token starts, so accepting them per entry makes a coincidental
        # landing that much likelier -- and the coincidence's signature is that
        # almost every name is an interior, where a real table measured 96 %
        # starts. Ten tails behind two starts is refused outright: no sub-run
        # of eight clears the majority either.
        built = _build(LAYOUT_PREL32_V3, arch, n=12, merged_tail_from=2)
        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_value_outside_real_memory_stops_the_run(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Eight valid entries, then one whose value is a perfectly good
        # kernel-image virtual address that resolves to a physical offset past
        # the end of the dump, then three more valid ones. A plausible virtual
        # address is not on its own evidence of an export: the byte it names
        # has to exist. The known-delta gate used to test only the virtual half,
        # which let a delta place every export outside memory unchallenged.
        built = _build(
            LAYOUT_PREL32_V2,
            arch,
            n=8,
            off_ram_entry=8,
            trailing_valid=3,
        )

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 8
        assert dict(facts.symbols) == built.expected

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_seven_valid_entries_then_garbage_is_below_the_floor(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # A run of seven is one short of the eight-entry acceptance floor.
        built = _build(
            LAYOUT_PREL32_V2,
            arch,
            n=7,
            nul_name_entry=7,
            trailing_valid=0,
        )
        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    def test_no_strings_blob_declines_with_the_no_strings_warning(
        self,
        tmp_path: Path,
    ) -> None:
        # A dump with no exported-symbol anchors anywhere: nothing to carve.
        facts, refusal = _carve(
            tmp_path,
            {0x1000: b"no kernel strings here\x00" * 4},
            X86_64Arch(),
            va_pa_delta=None,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_STRINGS_WARNING.format(64, 2)


#: The floor of the 39-bit aarch64 kernel-image window. Defined once in
#: `tests.conftest`'s measured-landmarks block, whose own header says a
#: measurement lives there so correcting it is one edit rather than a hunt
#: across files under different names -- which is exactly what two copies of
#: this value under this name had become.
_ARM64_39BIT_IMAGE_FLOOR = ARM64_39BIT_IMAGE_FLOOR


class TestAddressWidthWindow:
    """The address width reaches the value gates, at both ends of the chain.

    Every export value the carve admits is tested against the kernel-image
    window, and on aarch64 the 39-bit window sits ``0x7fc000000000`` *above*
    the 48-bit default the architecture answers when asked nothing --
    ``0xffffffc0...`` against ``0xffff8000...``. So a build
    whose exports live in the 39-bit window is invisible to a width-less carve
    however right the release is -- and the width has to survive the whole
    forwarding chain, from `carve_ksymtab` down to `_value_gate` and, on the
    self-deriving path, to `_abs64_candidate_offsets` as well.
    """

    @pytest.mark.parametrize("layout", [LAYOUT_PREL32_V3, LAYOUT_ABS64])
    def test_a_39_bit_table_is_recovered_when_the_width_is_supplied(
        self, tmp_path: Path, layout: str
    ) -> None:
        arch = AArch64Arch()
        built = _build(layout, arch, floor=_ARM64_39BIT_IMAGE_FLOOR)

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            va_bits=39,
        )

        assert refusal is None
        assert facts is not None
        assert facts.symbols == built.expected

    @pytest.mark.parametrize("layout", [LAYOUT_PREL32_V3, LAYOUT_ABS64])
    def test_the_same_table_is_invisible_without_the_width(
        self, tmp_path: Path, layout: str
    ) -> None:
        """Today's behaviour, and the capability the width restores."""
        arch = AArch64Arch()
        built = _build(layout, arch, floor=_ARM64_39BIT_IMAGE_FLOOR)

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    def test_the_width_reaches_the_self_deriving_abs64_path(self, tmp_path: Path) -> None:
        """No supplied delta, so the width must reach the candidate filter too.

        `_abs64_candidate_offsets` resolves its own copy of the window before
        any delta exists, and `_abs64_self_derive` resolves a second through
        `_value_gate`. Both have to be asked at the same width, or the sample
        is drawn from candidates the sweep then refuses.
        """
        arch = AArch64Arch()
        built = _build(LAYOUT_ABS64, arch, floor=_ARM64_39BIT_IMAGE_FLOOR)

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=None,
            va_bits=39,
        )

        assert refusal is None
        assert facts is not None
        assert facts.symbols == built.expected
        assert facts.va_pa_delta == built.delta

    def test_a_48_bit_table_is_refused_when_39_is_supplied(self, tmp_path: Path) -> None:
        """The width cuts both ways, so it is not a widening of the window."""
        arch = AArch64Arch()
        built = _build(LAYOUT_PREL32_V3, arch)

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            va_bits=39,
        )

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    def test_a_width_the_architecture_cannot_place_declines_rather_than_raises(
        self, tmp_path: Path
    ) -> None:
        """52 models no arm64 image window, so the carve must refuse cleanly.

        This is the failure mode `core.deshift.inferred_va_bits` warns about
        made observable. `_KIMAGE_CANDIDATES` carries only `VA_BITS_MIN` 39 and
        48, so `kernel_image_va_range(va_bits=52)` answers **None** -- measured
        -- and every value gate built on it rejects every address. A
        `CONFIG_ARM64_VA_BITS_52` kernel publishes ``VA_BITS`` 52 through
        vmcoreinfo while its ``VA_BITS_MIN`` is 48, so a future change that fed
        the reconciled width here instead of the inferred one would land exactly
        on this input.

        The requirement is that it degrades to an ordinary refusal rather than a
        `TypeError` on the None window: the carve is reached from a pipeline
        that treats a refusal as a recorded state and an exception as a run
        failure.
        """
        arch = AArch64Arch()
        assert arch.kernel_image_va_range(va_bits=52) is None
        built = _build(LAYOUT_PREL32_V3, arch)

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            va_bits=52,
        )

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)


class TestDeltaHandling:
    """The delta decides whether names can be emitted or only counted."""

    @pytest.mark.parametrize("layout", _PREL32_LAYOUTS)
    def test_prel32_without_a_delta_reports_the_table_but_emits_nothing(
        self,
        tmp_path: Path,
        layout: str,
    ) -> None:
        arch = X86_64Arch()
        built = _build(layout, arch, n=10)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal == KSYMTAB_NO_DELTA_WARNING.format(10, layout)
        assert facts is not None
        assert facts.symbols == {}
        assert facts.entry_count == 10
        assert facts.va_pa_delta is None
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _PREL32_LAYOUTS)
    def test_prel32_with_a_delta_names_every_export(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        """The delta is the whole of what a PREL32 carve lacks.

        The same fixture the case above locates and cannot name is named in
        full once a delta is supplied, which is the property the vmcoreinfo
        note now satisfies on a ``CONFIG_KALLSYMS=n`` dump.
        """
        built = _build(layout, arch, n=10)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == layout
        assert dict(facts.symbols) == built.expected
        assert len(facts.symbols) == 10
        assert facts.va_pa_delta == built.delta

    @pytest.mark.parametrize("layout", _PREL32_LAYOUTS)
    def test_the_extent_is_the_same_with_and_without_a_delta(
        self,
        tmp_path: Path,
        layout: str,
    ) -> None:
        """Supplying a delta names the table; it cannot lengthen it.

        The reported ``entry_count`` is a floor either way, so a run measured
        delta-free and the same run measured with the real delta must agree --
        otherwise the count would silently mean two different things depending
        on which rung produced it.
        """
        arch = X86_64Arch()
        built = _build(layout, arch, n=10)

        bare, _ = _carve(tmp_path, built.patches, arch, va_pa_delta=None)
        named, _ = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert bare is not None
        assert named is not None
        assert bare.entry_count == named.entry_count == 10
        assert bare.table_start == named.table_start

    def test_a_flipped_delta_sign_names_nothing(self, tmp_path: Path) -> None:
        """``VA = PA + delta``, and the other direction leaves the image.

        A negated delta is exactly what a sign error produces, and every value
        it resolves lands outside the kernel-image window, so the run cannot
        form at all. Pinned because the sign is the one thing about the delta
        contract that no round-trip test can catch on its own -- a fixture
        built and read under the same wrong sign agrees with itself.
        """
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V3, arch, n=10)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=-built.delta)

        assert facts is None
        assert refusal is not None

    def test_the_measured_centos_delta_resolves_init_task_to_its_measured_va(
        self,
    ) -> None:
        """The decoder's sign, pinned to literals measured on a real capture.

        ``NUMBER(phys_base)=5305794560`` gives the delta below, and ``init_task``
        sits at physical ``0x14b214a40`` in that image; the kernel was running
        it at ``0xffffffff8ee14a40``. All three numbers are written out, so a
        flipped sign in `_prel32_decoder` cannot be agreed with: it resolves to
        a negative value, nowhere near the image window.

        This is asserted on the decoder rather than through `_carve` because the
        physical address is 5.3 GiB into the capture and the fixtures here are
        1 MiB dumps -- the arithmetic is reachable, the byte layout is not.
        """
        delta = 0xFFFF_FFFE_43C0_0000
        entry_phys = 0x1_4B21_4A00
        buf = struct.pack("<iii", 0x40, 0, 0)
        decode = _prel32_decoder(struct.Struct("<i"), buf, entry_phys, delta)

        decoded = decode(entry_phys)

        assert decoded is not None
        _, value_phys, value_va = decoded
        assert value_phys == 0x1_4B21_4A40
        assert value_va == 0xFFFF_FFFF_8EE1_4A40

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_abs64_self_derives_its_delta_with_none_supplied(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        built = _build(LAYOUT_ABS64, arch, n=12)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_ABS64
        assert facts.va_pa_delta == built.delta
        assert dict(facts.symbols) == built.expected


class TestEndiannessIsThreaded:
    """Byte order flows from the arch, not from a hardcoded prefix."""

    def test_struct_format_prefix_is_little_endian_for_both_arches(self) -> None:
        assert X86_64Arch().struct_format("i") == "<i"
        assert AArch64Arch().struct_format("i") == "<i"

    def test_a_big_endian_table_is_not_accepted_by_a_little_endian_carve(
        self,
        tmp_path: Path,
    ) -> None:
        # The strings blob is ASCII and endian-agnostic, so it is still located;
        # the PREL32 offsets, packed big-endian, decode to nonsense little-endian
        # and land off every token boundary, so no run validates.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=12, endian=">")

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
        )
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)


class TestNamingFloor:
    """A self-consistent delta must also be able to name what it found.

    Every test in this class encodes entries that individually pass every
    per-entry gate -- each name resolves onto a real token boundary, each value
    lands in the kernel image -- and differ only in how many distinct symbols
    the run finally spells. That is the one axis on which a correct delta and a
    coincidental one separate: the kernel gives every export a unique name, so a
    real table names nearly every entry, while a wrong delta either folds them
    together or catches only a scattered handful.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_delta_folding_every_name_onto_one_token_is_not_a_table(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # The measured failure, reproduced: fifteen entries whose names all
        # resolve to one token. Every entry validates, the run clears the
        # eight-entry floor, and the whole thing spells a single symbol. The
        # delta search must reject the hypothesis outright rather than let an
        # arbitrarily long run of one repeated name win on length.
        built = _build(LAYOUT_ABS64, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_self_derived_delta_spelling_too_few_names_publishes_nothing(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Distinct token addresses, repeated token text: the arithmetic
        # pre-filter inside the delta search cannot see this collapse, so the
        # names actually read back are what refuses it. Nothing survives --
        # a self-derived delta was confirmed by the very run it cannot name,
        # so its extent and layout are no more trustworthy than the delta.
        built = _build(LAYOUT_ABS64, arch, n=15, repeated_from=4)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_UNSOUND_DELTA_WARNING.format(15, LAYOUT_ABS64, 5)

    def test_a_supplied_delta_that_names_one_symbol_keeps_only_the_extent(
        self,
        tmp_path: Path,
    ) -> None:
        # A PREL32 entry's *name* resolves self-relatively and never touches the
        # delta, so a bad supplied delta discredits the names without taking the
        # location with them: the extent is still reported, with nothing named.
        # The delta does reach the value half of the gate, so the reported count
        # is only as good as the refused delta made it -- see
        # `_extent_rests_on_delta`.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert facts.entry_count == 15
        assert facts.layout == LAYOUT_PREL32_V2
        assert facts.table_start == _TABLE_PHYS
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(15, LAYOUT_PREL32_V2, 1)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_abs64_run_located_by_a_supplied_delta_falls_with_it(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # The counterpart of the case above, on the layout that has no delta-free
        # half: an abs64 name gate is `name_va - delta` tested against the token
        # set, so the supplied delta that cannot name this run is also the only
        # reason the run was ever located. Nothing may be published -- least of
        # all the refuted delta itself, which the pipeline carries on into
        # `_attempt_modules_symbol` whenever `va_pa_delta` is set.
        built = _build(LAYOUT_ABS64, arch, n=15, collapse_names_from=0)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is None
        assert refusal == KSYMTAB_UNSOUND_DELTA_WARNING.format(15, LAYOUT_ABS64, 1)

    def test_a_table_naming_exactly_half_its_entries_is_still_published(
        self,
        tmp_path: Path,
    ) -> None:
        # The floor must not be quietly tightened later: eight distinct names
        # out of sixteen entries is the least a table may name and still be
        # believed, and this pins that boundary from the passing side.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=16, collapse_names_from=8)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 16
        assert len(facts.symbols) == 8
        assert dict(facts.symbols) == built.expected

    def test_one_entry_past_the_majority_fails_the_fractional_half(
        self,
        tmp_path: Path,
    ) -> None:
        # The same eight names, one more unnamed entry: 8 of 17 is no longer a
        # majority, so this is the failing side of the boundary above.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=17, collapse_names_from=8)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(17, LAYOUT_PREL32_V2, 8)

    def test_the_absolute_half_refuses_a_majority_that_is_only_seven_names(
        self,
        tmp_path: Path,
    ) -> None:
        # Seven names out of fourteen entries clears the fractional half exactly
        # and still fails, because a handful of coincidental hits is what a
        # scattering wrong delta looks like however short the run around it is.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=14, collapse_names_from=7)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert facts is not None
        assert facts.symbols == {}
        assert refusal == KSYMTAB_BAD_DELTA_WARNING.format(14, LAYOUT_PREL32_V2, 7)


class TestCrossLayoutVote:
    """Two decodable layouts in one image: the longer run takes the record."""

    def test_the_longer_of_two_competing_layouts_wins(
        self,
        tmp_path: Path,
    ) -> None:
        # A nine-entry v3 table and a twenty-entry v2 table share one dump and
        # one strings blob, both inside the table-search window. Run length is
        # the only thing that separates them, and the record must follow it.
        arch = X86_64Arch()
        short = _build(LAYOUT_PREL32_V3, arch, n=9, table_phys=_TABLE_PHYS)
        long_run = _build(LAYOUT_PREL32_V2, arch, n=20, table_phys=_RIVAL_TABLE_PHYS)
        patches = {**short.patches, **long_run.patches}

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=short.delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_PREL32_V2
        assert facts.entry_count == 20
        assert facts.table_start == _RIVAL_TABLE_PHYS
        assert dict(facts.symbols) == long_run.expected

    def test_the_vote_follows_run_length_and_not_the_order_layouts_are_tried(
        self,
        tmp_path: Path,
    ) -> None:
        # The same two tables with their sizes swapped. Layouts are checked in a
        # fixed internal order, so if that order leaked into the verdict one of
        # this pair would fail; both must name the twenty-entry table.
        arch = X86_64Arch()
        long_run = _build(LAYOUT_PREL32_V3, arch, n=20, table_phys=_TABLE_PHYS)
        short = _build(LAYOUT_PREL32_V2, arch, n=9, table_phys=_RIVAL_TABLE_PHYS)
        patches = {**short.patches, **long_run.patches}

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=short.delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_PREL32_V3
        assert facts.entry_count == 20
        assert facts.table_start == _TABLE_PHYS


class TestStringsBlobSelection:
    """Which of a dump's many dense token runs is the kernel's export table.

    ``__ksymtab_strings`` is unique in a kernel *image*, and that fact once
    justified taking the first anchor hit that looked dense enough. A memory
    dump is not an image: it also holds every userspace process, and a shared
    library's ``.dynstr`` is the same shape -- a dense NUL-separated run of C
    identifiers, several hundred of them, occasionally spelling a name the
    kernel also exports. Measured on a CentOS 7 image, the first hit is a krb5
    ``.dynstr`` of 138 tokens carrying one anchor, and the kernel's own table of
    8,329 tokens carrying six does not appear until rank 119 of 128 hits.

    So the blob is chosen rather than stumbled on, by two rules that fail
    differently and are tested separately here. Density picks the kernel's table
    out of a field of libraries; the anchor floor is what lets the carve answer
    "none of these" at all, which an argmax alone can never do.
    """

    def test_a_denser_blob_wins_over_a_lower_addressed_one(
        self,
        tmp_path: Path,
    ) -> None:
        # Both blobs clear the anchor floor, so only density separates them --
        # and the decoy is the one a first-hit-wins rule reaches first. Nothing
        # decodable sits before the decoy, so picking it does not degrade the
        # carve, it ends it.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=140)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=100,
            anchors=("jiffies", "printk"),
        )

        facts, refusal = _carve(
            tmp_path,
            {**decoy, **built.patches},
            arch,
            va_pa_delta=built.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.entry_count == 140
        assert dict(facts.symbols) == built.expected

    def test_the_anchor_floor_beats_a_decoy_that_is_denser_than_the_table(
        self,
        tmp_path: Path,
    ) -> None:
        # The case a naive pure-argmax rule gets wrong: 138 tokens against the
        # kernel table's 64. Density says the decoy; the anchor floor says it
        # spells one export name where a real table spells several, and the
        # anchor floor is right. Measured, 179 userspace blobs on one Debian 10
        # image reach four anchors, so the floor is two and cannot be raised
        # into a rule of its own -- it only ever removes candidates.
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=12)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=138,
            anchors=("jiffies",),
        )
        assert len(_tokens(max(64, 12 + 4))) < 138  # the decoy really is denser

        facts, refusal = _carve(
            tmp_path,
            {**decoy, **built.patches},
            arch,
            va_pa_delta=built.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.entry_count == 12
        assert dict(facts.symbols) == built.expected

    def test_a_dump_with_only_a_one_anchor_blob_declines_at_the_blob_stage(
        self,
        tmp_path: Path,
    ) -> None:
        # The negative control's shape: a 2.0 GB Windows image yields exactly
        # one anchor hit in the whole dump, expanding to a 239-token libgcc
        # symbol list. Density has nothing to compare it against, so an argmax
        # returns it; only the anchor floor declines. It must decline *here*,
        # on the blob, and not downstream on the array -- a carve that reports
        # "no table before the strings blob" has already claimed to have found
        # a kernel's strings blob in a Windows dump.
        patches = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=239,
            anchors=("jiffies",),
        )

        facts, refusal = _carve(tmp_path, patches, X86_64Arch(), va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_NO_STRINGS_WARNING.format(64, 2)

    def test_two_equally_dense_blobs_with_equal_tables_take_the_lower_address(
        self,
        tmp_path: Path,
    ) -> None:
        # Not hypothetical: one Debian 10 image carries two copies of its
        # ``__ksymtab_strings``, both 7,379 tokens and six anchors, an exact tie
        # at the top of the ranking. Density cannot separate them and neither
        # can table length when the tables match, so `_blob_rank`'s tie-break
        # is what decides -- and it must decide the same way on every run
        # rather than following whichever order the hits arrived in.
        #
        # Where the two tables *differ* in length it is length that decides,
        # not this tie-break; `TestDenserBlobWithoutATable` covers that, and it
        # is why the two blobs here carry arrays of the same size.
        arch = X86_64Arch()
        low = _build(
            LAYOUT_PREL32_V2,
            arch,
            n=12,
            table_phys=_LOW_TABLE_PHYS,
            strings_phys=_LOW_STRINGS_PHYS,
        )
        high = _build(LAYOUT_PREL32_V2, arch, n=12)
        assert len(_tokens(max(64, 12 + 4))) == 64  # both blobs, a genuine tie

        facts, refusal = _carve(
            tmp_path,
            {**low.patches, **high.patches},
            arch,
            va_pa_delta=low.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.strings_start == _LOW_STRINGS_PHYS + 1
        assert facts.table_start == _LOW_TABLE_PHYS
        assert facts.entry_count == 12
        assert dict(facts.symbols) == low.expected

    def test_the_tie_break_does_not_depend_on_the_order_candidates_arrive(
        self,
    ) -> None:
        # The fixture above can only present its two blobs in ascending order,
        # because that is the order a scan returns hits in. `_blob_rank` is what
        # makes the answer independent of that, so it is checked directly.
        def blob(start: int, tokens: int) -> _StringsBlob:
            starts = tuple(start + i for i in range(tokens))
            return _StringsBlob(
                start=start,
                end=start + tokens,
                token_starts=frozenset(starts),
                ordered_token_starts=starts,
                anchor_count=6,
            )

        low, high = blob(0x1000, 64), blob(0x9000, 64)

        assert max([low, high], key=_blob_rank) is low
        assert max([high, low], key=_blob_rank) is low
        # Density still outranks address: a denser blob higher up takes it.
        assert max([low, blob(0x9000, 65)], key=_blob_rank).start == 0x9000


class TestDenserBlobWithoutATable:
    """Density ranks the candidates; having a table before it decides them.

    The defect this closes is not hypothetical and not rare -- it is every
    kernel built with BTF. A vmlinux's ``.BTF`` string section is this module's
    shape exactly, a dense NUL-separated run of C identifiers, and it names
    every symbol in the kernel rather than only the exported ones. Measured on
    a 6.1 ``CONFIG_KALLSYMS=n`` image, the two blobs eligible within 8 MB of the
    banner are BTF's at 116,483 tokens and the real ``__ksymtab_strings`` at
    11,564, both carrying three anchor names. The argmax took BTF's, found no
    ``__ksymtab`` in front of it, and ended the carve reporting "no table" on a
    dump whose table was one rank below.

    No property of the blob separates the two. What separates them is that only
    one has an export table pointing into it, which is the definition of
    ``__ksymtab_strings``, so the ranking is walked rather than read off.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_denser_blob_with_no_table_falls_through_to_the_one_with_it(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        built = _build(LAYOUT_PREL32_V2, arch, n=12)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=200,
            anchors=("jiffies", "printk"),
        )
        assert len(_tokens(max(64, 12 + 4))) < 200  # the decoy really is denser

        facts, refusal = _carve(
            tmp_path,
            {**decoy, **built.patches},
            arch,
            va_pa_delta=built.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.entry_count == 12
        assert dict(facts.symbols) == built.expected

    def test_a_short_spurious_table_loses_to_a_long_real_one(
        self,
        tmp_path: Path,
    ) -> None:
        """Why the walk ranks tables by length instead of taking the first.

        Taking the first candidate to yield anything was tried and measured:
        on the 6.1 image the BTF blob decodes a bare eight-entry run -- BTF
        type records at a 12-byte stride, whose ``name_off`` fields land in
        BTF's own string section because that is where they point -- and the
        walk ended one rank above a 12,029-entry table. Here the denser blob
        carries a minimal eight-entry array and the real one a 140-entry array,
        and length is what settles it.
        """
        arch = X86_64Arch()
        real = _build(LAYOUT_PREL32_V2, arch, n=140)
        spurious = _build(
            LAYOUT_PREL32_V2,
            arch,
            n=8,
            table_phys=_LOW_TABLE_PHYS,
            strings_phys=_LOW_STRINGS_PHYS,
        )
        # The spurious array's blob is padded past the real one's, so density
        # ranks it first and only the table lengths can separate them.
        spurious_blob, _ = _build_strings(_tokens(200), _LOW_STRINGS_PHYS)
        patches = {**spurious.patches, _LOW_STRINGS_PHYS: spurious_blob, **real.patches}
        assert len(_tokens(200)) > len(_tokens(max(64, 140 + 4)))

        facts, refusal = _carve(
            tmp_path,
            patches,
            arch,
            va_pa_delta=real.delta,
        )

        assert refusal is None
        assert facts is not None
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.entry_count == 140

    def test_only_a_bounded_number_of_candidates_is_examined(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The walk is bounded, so a pathological image cannot become the carve.

        One Debian 10 image expands 23,497 anchor hits into 18,110 blobs, and
        each candidate examined costs a whole `_locate_table` -- measured 9.3 s
        against the largest blob on the 6.1 image. `_MAX_TABLE_CANDIDATES` is
        what keeps that a bounded cost rather than an unbounded one.
        """
        monkeypatch.setattr("pakunoda.recovery.ksymtab._MAX_TABLE_CANDIDATES", 1)
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V2, arch, n=12)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=200,
            anchors=("jiffies", "printk"),
        )
        seen: list[int] = []
        real_locate = _locate_table

        def recording(dump, a, blob, segment, delta, **kw):  # type: ignore[no-untyped-def]
            seen.append(blob.start)
            return real_locate(dump, a, blob, segment, delta, **kw)

        monkeypatch.setattr("pakunoda.recovery.ksymtab._locate_table", recording)
        facts, refusal = _carve(
            tmp_path,
            {**decoy, **built.patches},
            arch,
            va_pa_delta=built.delta,
        )

        # Only the top-ranked (decoy) blob is examined, so the real table one
        # rank below is never reached and the carve declines.
        assert seen == [_DECOY_STRINGS_PHYS + 1]
        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)

    def test_no_candidate_with_a_table_still_reports_the_table_refusal(
        self,
        tmp_path: Path,
    ) -> None:
        """Exhausting the walk is a table refusal, not a strings refusal.

        Two eligible blobs and no array behind either. The carve did find
        kernel-shaped strings, so saying so is honest; what it did not find is
        an export table, and the two refusals are separate because only one of
        them means "this is not a Linux image".
        """
        patches = {
            **_strings_only(
                strings_phys=_DECOY_STRINGS_PHYS,
                n_tokens=200,
                anchors=("jiffies", "printk"),
            ),
            **_strings_only(
                strings_phys=_STRINGS_PHYS,
                n_tokens=100,
                anchors=("jiffies", "printk", "system_wq"),
            ),
        }

        facts, refusal = _carve(tmp_path, patches, X86_64Arch(), va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)


class TestBlobHoldsName:
    """Which offsets into a blob are names, checked on the value object.

    Three populations, and the middle one is the whole point: token starts are
    names, token interiors are names the linker merged, and NULs are not names
    at all. The interior case is checked here as well as through a carve
    because it is derived rather than stored -- `_StringsBlob` keeps only the
    token starts, and a NUL is recognised as "the byte before a start", which
    is exact but is not obviously exact.
    """

    @staticmethod
    def _blob(tokens: tuple[str, ...]) -> tuple[_StringsBlob, list[int]]:
        data, starts = _build_strings(list(tokens), 0x1000)
        run_start = 0x1001  # `_build_strings` frames the run with a leading NUL
        return _StringsBlob(
            start=run_start,
            end=0x1000 + len(data),
            token_starts=frozenset(starts),
            ordered_token_starts=tuple(starts),
            anchor_count=2,
        ), starts

    def test_a_token_start_is_a_name(self) -> None:
        blob, starts = self._blob(("jiffies", "printk"))
        assert all(blob.holds_name(start) for start in starts)

    def test_every_interior_byte_of_a_token_is_a_name(self) -> None:
        blob, starts = self._blob(("jiffies", "printk"))
        assert all(blob.holds_name(starts[0] + i) for i in range(len("jiffies")))

    def test_the_nul_that_ends_a_token_is_not_a_name(self) -> None:
        blob, starts = self._blob(("jiffies", "printk"))
        assert not blob.holds_name(starts[0] + len("jiffies"))

    def test_the_runs_final_nul_is_not_a_name(self) -> None:
        blob, _ = self._blob(("jiffies", "printk"))
        assert not blob.holds_name(blob.end - 1)

    def test_offsets_outside_the_blob_are_not_names(self) -> None:
        blob, _ = self._blob(("jiffies", "printk"))
        assert not blob.holds_name(blob.start - 1)
        assert not blob.holds_name(blob.end)


class TestAnchorHitCap:
    """Every anchor hit is a candidate; the scan is not allowed to stop early."""

    def test_the_scan_is_asked_for_an_effectively_unbounded_number_of_hits(
        self,
        tmp_path: Path,
    ) -> None:
        # This cannot be proved through a fixture. `_DUMP_SIZE` is 1 MiB, so no
        # dump this file can write produces anywhere near the old cap of 64
        # hits, and the truncation that hid a real kernel's strings table behind
        # 119 userspace ones is structurally invisible here. The argument is
        # observable even when its effect is not, so the argument is asserted.
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=12)
        path = _write_dump(tmp_path, built.patches)

        with MemoryDump(path) as real:
            recording = _MaxResultsRecordingDump(real)
            ranked = _rank_strings_blobs(recording, X86_64Arch())  # type: ignore[arg-type]

        assert ranked
        assert recording.max_results == _ANCHOR_HIT_CAP
        # One Debian 10 image yields 23,497 hits, so any cap that could plausibly
        # be reached is the wrong cap; this pins "unbounded", not a number.
        assert recording.max_results > 1_000_000


class TestBlobExpansionGrowth:
    """Expansion grows its window until the run's ends are proven, not before."""

    def test_a_blob_larger_than_the_first_probe_is_returned_complete(
        self,
        tmp_path: Path,
    ) -> None:
        # The trap this pins: a single small probe is fast and wrong. A 64 KiB
        # window truncates a real 159 KB `__ksymtab_strings` to 3,987 of its
        # 8,329 tokens, and nothing downstream rejects a fragment -- it is just
        # a lower token count, which then quietly loses the density argmax it
        # should have won. So the loop must grow until it can prove both ends.
        n_tokens, width = 16_000, 20
        payload = _dense_run(n_tokens, width=width)
        assert len(payload) - 1 > 2 * _BLOB_PROBE_RADIUS  # exceeds one probe
        path = _write_dump(tmp_path, {_LOW_TABLE_PHYS: payload})

        with MemoryDump(path) as dump:
            found = _expand_blob(dump, _LOW_TABLE_PHYS)

        assert found is not None
        assert found.start == _LOW_TABLE_PHYS + 1  # past the framing NUL
        assert found.end == _LOW_TABLE_PHYS + len(payload)
        assert len(found.token_starts) == n_tokens

    def test_a_blob_smaller_than_the_first_probe_settles_without_growing(
        self,
        tmp_path: Path,
    ) -> None:
        # The other half of the loop's contract, and the reason it is worth
        # having: the common case is a short decoy, and it must cost one pass.
        payload = _dense_run(64)
        path = _write_dump(tmp_path, {_LOW_TABLE_PHYS: payload})

        with MemoryDump(path) as dump:
            found = _expand_blob(dump, _LOW_TABLE_PHYS)

        assert found is not None
        assert found.end - found.start == len(payload) - 1
        assert len(found.token_starts) == 64

    def test_an_anchorless_run_counts_no_anchors_and_an_export_table_counts_its_own(
        self,
        tmp_path: Path,
    ) -> None:
        # `anchor_count` is computed in `_blob_from_run`, where the run's bytes
        # are already in hand. The count must include the run's *first* token,
        # whose framing NUL sits one byte before the run start -- an off-by-one
        # here would silently undercount every blob by up to one anchor.
        blob, _ = _build_strings(_tokens(64), _LOW_TABLE_PHYS)
        path = _write_dump(
            tmp_path,
            {_LOW_TABLE_PHYS: blob, _STRINGS_PHYS: _dense_run(64)},
        )

        with MemoryDump(path) as dump:
            kernel = _expand_blob(dump, _LOW_TABLE_PHYS)
            filler = _expand_blob(dump, _STRINGS_PHYS)

        assert kernel is not None and filler is not None
        assert kernel.anchor_count == len(_DEFAULT_ANCHORS)  # "jiffies" is first
        assert kernel.anchor_count >= _MIN_ANCHORS
        assert filler.anchor_count == 0
        assert len(filler.token_starts) >= _MIN_TOKENS  # dense, but not a table


class TestExpansionRefusals:
    """An anchor hit that leads nowhere is dropped, and the others still count.

    Every refusal here means the same thing -- whatever matched was not the
    start of a token run -- and none of them may end the search, because the
    hit that matters may be any of tens of thousands behind it.
    """

    def test_a_hit_outside_every_segment_expands_to_nothing(
        self,
        tmp_path: Path,
    ) -> None:
        path = _write_dump(tmp_path, {_STRINGS_PHYS: _dense_run(64)})

        with MemoryDump(path) as dump:
            assert _expand_blob(dump, _DUMP_SIZE + 0x1000) is None

    def test_a_hit_not_followed_by_a_token_expands_to_nothing(
        self,
        tmp_path: Path,
    ) -> None:
        # The anchor alternation can only match its own literals, but
        # `_expand_blob` is also reached with hits from elsewhere, and a hit
        # whose next byte is not a token byte belongs to no run at all.
        path = _write_dump(tmp_path, {_STRINGS_PHYS: b"\x00\xff\xff\xff"})

        with MemoryDump(path) as dump:
            assert _expand_blob(dump, _STRINGS_PHYS) is None

    def test_one_hit_expanding_to_nothing_does_not_drop_the_others(
        self,
        tmp_path: Path,
    ) -> None:
        # The shape of the original defect, in miniature: a candidate list that
        # stops early is a candidate list that can be missing the answer.
        path = _write_dump(
            tmp_path,
            {_DECOY_STRINGS_PHYS: b"\x00\xff\xff\xff", _STRINGS_PHYS: _dense_run(64)},
        )

        with MemoryDump(path) as dump:
            blobs = _distinct_blobs(dump, [_DECOY_STRINGS_PHYS, _STRINGS_PHYS])

        assert len(blobs) == 1
        assert blobs[0].start == _STRINGS_PHYS + 1

    def test_repeated_hits_inside_one_run_expand_it_once(
        self,
        tmp_path: Path,
    ) -> None:
        # Anchors cluster inside a real export table, so most hits are hits on a
        # blob already expanded. Re-expanding them is the whole cost of location
        # paid again for an answer already held.
        payload, starts = _build_strings(_tokens(64))
        path = _write_dump(tmp_path, {_STRINGS_PHYS: payload})
        inside = [_STRINGS_PHYS, starts[1] - 1, starts[2] - 1, starts[30] - 1]

        with MemoryDump(path) as dump:
            blobs = _distinct_blobs(dump, inside)

        assert len(blobs) == 1
        assert len(blobs[0].token_starts) == 64


class TestBoundaryProof:
    """When a window edge may be believed to be the blob's own end."""

    def test_the_segment_edge_is_believed_with_no_margin_at_all(self) -> None:
        # There is nothing further to read on that side, so a run flush against
        # it is complete rather than cut.
        assert _boundary_is_proven(0, at_segment_edge=True)

    def test_a_gap_shorter_than_the_margin_proves_nothing(self) -> None:
        # `_BLOB_RE` matches whole `token\x00` pairs, so a window cut inside a
        # token ends its match short by that token's remaining length. A small
        # gap is exactly what a cut looks like.
        assert not _boundary_is_proven(_BLOB_EDGE_MARGIN - 1, at_segment_edge=False)

    def test_a_gap_longer_than_any_identifier_proves_the_boundary(self) -> None:
        assert _boundary_is_proven(_BLOB_EDGE_MARGIN, at_segment_edge=False)


class TestRunLocation:
    """Picking the one dense run that covers a given offset, and stopping there."""

    def test_the_run_covering_the_offset_is_returned(self) -> None:
        window = b"\x00abc\x00de\x00\xffxyz\x00"
        assert _run_containing(window, 1) == (1, 8)

    def test_an_offset_before_the_next_run_matches_none_of_them(self) -> None:
        # The offset lands on a non-token byte with a run still ahead of it. The
        # walk must stop at that run rather than adopt it: `finditer` is lazy,
        # and adopting a run the hit is not in would report the wrong blob.
        window = b"\xff\xff\x00abc\x00"
        assert _run_containing(window, 1) is None

    def test_a_window_with_no_run_at_all_matches_none(self) -> None:
        assert _run_containing(b"\xff\xff\xff", 1) is None


class TestExportValuesAreNeverStrings:
    """An export's address is never inside the table of export names.

    The decoy these pin is the one that survives every other test in this file.
    Its delta is the image's real delta, its names are real export names, its
    entries all land on token starts, and it is longer than the real table --
    so run length, delta sanity and the naming floor all endorse it. Only the
    value half separates the two, and it separates them completely.
    """

    # ``prel32_v3`` is left out on purpose. Its third field is a namespace
    # offset that is zero for an ordinary export, so reading this decoy one
    # field out of phase turns the array's own value offsets into name offsets
    # and its zero namespaces into value offsets pointing at the array itself
    # -- a second, differently-shaped decoy that validates without ever putting
    # a value in the strings blob. It is not what this gate is for, and pinning
    # it here would pin the fixture rather than the rule.
    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", [LAYOUT_ABS64, LAYOUT_PREL32_V2])
    def test_a_pointer_array_into_the_blob_loses_to_a_shorter_real_table(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        built = _build(layout, arch, n=12)
        patches = dict(built.patches)
        patches[_RIVAL_TABLE_PHYS] = _strings_pointer_array(
            layout,
            arch,
            built.delta,
            n_entries=24,
            n_tokens=64,
            table_phys=_RIVAL_TABLE_PHYS,
        )
        passed = None if layout == LAYOUT_ABS64 else built.delta

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=passed)

        assert facts is not None
        assert facts.table_start == _TABLE_PHYS
        assert facts.entry_count == 12
        if layout == LAYOUT_ABS64:
            assert refusal is None
            assert dict(facts.symbols) == built.expected

    def test_the_gate_refuses_a_value_inside_the_blob_and_admits_one_beside_it(
        self,
    ) -> None:
        arch = X86_64Arch()
        blob = _StringsBlob(
            start=0x8_0000,
            end=0x8_1000,
            token_starts=frozenset({0x8_0000}),
            ordered_token_starts=(0x8_0000,),
            anchor_count=4,
        )
        gate = _value_gate((0, _DUMP_SIZE), arch, blob)
        floor = image_va_floor(arch)

        assert not gate(0x8_0000, floor)  # first byte of the blob
        assert not gate(0x8_0FFF, floor)  # last byte of the blob
        assert gate(0x7_FFFF, floor)  # one byte below it
        assert gate(0x8_1000, floor)  # one byte past its end

    def test_the_gate_still_refuses_a_value_outside_the_segment(self) -> None:
        arch = X86_64Arch()
        blob = _StringsBlob(
            start=0x8_0000,
            end=0x8_1000,
            token_starts=frozenset({0x8_0000}),
            ordered_token_starts=(0x8_0000,),
            anchor_count=4,
        )
        gate = _value_gate((0x1000, 0x2000), arch, blob)

        assert not gate(0x900, None)
        assert gate(0x1500, None)


class TestBoundedDeltaSearch:
    """The ``abs64`` delta search is bounded, and the bound must not decide.

    Deriving a delta per candidate is ``O(candidates x tokens)``: measured on a
    CentOS 7 image, 121,493 candidates against an 8,329-token blob, a projected
    25.7 minutes against a 5.4 s whole carve. The search now asks the image's
    one delta from a bounded, evenly strided sample and sweeps every candidate
    under it. What that must not cost is the answer, so these fixtures put the
    real table behind thousands of decoy candidates -- the position it occupies
    on a real image, where it begins at candidate 104,900 of 121,493.
    """

    def _built_with_noise(self, arch: ArchDefinition) -> tuple[_Built, dict[int, bytes]]:
        built = _build(LAYOUT_ABS64, arch, n=12)
        patches = dict(built.patches)
        patches[_LOW_TABLE_PHYS] = _plausible_noise(arch, n_pointers=5000)
        return built, patches

    def test_a_table_behind_thousands_of_decoy_candidates_is_still_found(
        self,
        tmp_path: Path,
    ) -> None:
        arch = X86_64Arch()
        built, patches = self._built_with_noise(arch)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=None)

        assert refusal is None
        assert facts is not None
        assert facts.table_start == _TABLE_PHYS
        assert dict(facts.symbols) == built.expected

    def test_a_prefix_sample_of_the_same_size_would_have_missed_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Spreading the sample is the whole of why the bound is affordable
        # without being blind. Replacing it with a prefix of identical size --
        # the obvious cheap sample, and the wrong one -- loses the table.
        arch = X86_64Arch()
        _, patches = self._built_with_noise(arch)
        monkeypatch.setattr(
            "pakunoda.recovery.ksymtab._strided_sample",
            lambda items, budget: items[:budget],
        )

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal is not None

    @pytest.mark.parametrize("budget", [_MAX_DELTA_PROBES, 10**9])
    def test_the_probe_budget_does_not_change_which_table_is_found(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        budget: int,
    ) -> None:
        # 10**9 is past any candidate population this fixture can produce, so
        # that leg is the unbounded search the bounded one has to agree with,
        # down to the delta.
        arch = X86_64Arch()
        built, patches = self._built_with_noise(arch)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._MAX_DELTA_PROBES", budget)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=None)

        assert refusal is None
        assert facts is not None
        assert facts.table_start == _TABLE_PHYS
        assert facts.entry_count == 12
        assert facts.va_pa_delta == built.delta
        assert dict(facts.symbols) == built.expected

    def test_one_probe_pair_is_enough_when_the_table_is_the_only_candidate(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        arch = X86_64Arch()
        built = _build(LAYOUT_ABS64, arch, n=12)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._MAX_DELTA_PROBES", 2)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal is None
        assert facts is not None
        assert dict(facts.symbols) == built.expected

    def test_a_budget_too_small_for_the_population_declines_rather_than_guesses(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # The price of the bound, pinned so it stays a known price. Four
        # sampled positions across five thousand candidates cannot reach a
        # twelve-entry table, and what that costs is the table -- not a wrong
        # one. Every run the sweep could still report has to clear `_MIN_RUN`,
        # the arithmetic naming bound and the authoritative floor, so a sample
        # that misses loses the answer and never invents one.
        arch = X86_64Arch()
        _, patches = self._built_with_noise(arch)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._MAX_DELTA_PROBES", 8)

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=None)

        assert facts is None
        assert refusal == KSYMTAB_NO_TABLE_WARNING.format(8)


class TestCandidateSampling:
    """The pieces the bounded search is built from, tested on their own."""

    def test_a_list_shorter_than_the_budget_is_returned_whole(self) -> None:
        assert _strided_sample([1, 2, 3], 8) == [1, 2, 3]
        assert _strided_sample([], 8) == []

    def test_a_budget_of_nothing_buys_nothing_rather_than_dividing_by_zero(
        self,
    ) -> None:
        assert _strided_sample([1, 2, 3], 0) == []
        assert _strided_sample([1, 2, 3], -1) == []

    def test_a_longer_list_is_sampled_evenly_across_its_whole_length(self) -> None:
        items = list(range(1000))

        sample = _strided_sample(items, 4)

        assert sample == [0, 250, 500, 750]

    def test_the_sample_never_exceeds_the_budget_and_starts_at_the_front(
        self,
    ) -> None:
        items = list(range(1000))

        sample = _strided_sample(items, 7)

        assert len(sample) == 7
        assert sample[0] == 0
        assert sample == sorted(sample)
        assert len(set(sample)) == 7

    def test_the_candidate_gate_keeps_a_plausible_pair_and_drops_the_rest(
        self,
    ) -> None:
        arch = X86_64Arch()
        ptr = struct.Struct(arch.pointer_format)
        floor = image_va_floor(arch)
        buf = (
            struct.pack("<QQ", 0, 0)  # zeros: neither is a VA
            + struct.pack("<QQ", floor + 0x10, floor + 0x20)  # a plausible entry
            + struct.pack("<QQ", 0x1000, floor + 0x20)  # value is a userspace VA
        )

        offsets = _abs64_candidate_offsets(arch, ptr, buf, 16)

        # The plausible entry starts at offset 16, past the two zero words. The
        # gate keeps it and drops every other aligned offset: 0 and 8 read a
        # zero as the value, 24 reads a userspace address as the name, and 32
        # reads one as the value.
        assert offsets == [16]


class TestNameGapPreFilter:
    """The exact, lossless test that keeps a delta probe off most tokens."""

    def test_the_gap_between_two_entries_names_is_returned_signed(self) -> None:
        arch = X86_64Arch()
        ptr = struct.Struct(arch.pointer_format)
        buf = struct.pack("<QQQQ", 0, 0x1000, 0, 0x0F00)

        assert _second_name_gap(ptr, buf, 16, 0x1000) == -0x100

    def test_a_following_entry_past_the_buffer_has_no_gap(self) -> None:
        arch = X86_64Arch()
        ptr = struct.Struct(arch.pointer_format)
        buf = struct.pack("<QQ", 0, 0x1000)

        assert _second_name_gap(ptr, buf, 16, 0x1000) is None


class TestArithmeticNamingBound:
    """The pure-arithmetic half of the naming floor, shared by both delta sites."""

    def test_a_run_that_can_only_spell_one_name_is_refused(self) -> None:
        def decode(p: int) -> tuple[int, int, int | None]:
            del p
            return 0x1000, 0x2000, 0x3000

        assert not _run_can_be_named(0, 15, 16, decode)

    def test_a_run_whose_entries_name_distinct_tokens_is_admitted(self) -> None:
        def decode(p: int) -> tuple[int, int, int | None]:
            return p, 0x2000, 0x3000

        assert _run_can_be_named(0, 15, 16, decode)

    def test_a_run_shorter_than_the_absolute_floor_is_refused(self) -> None:
        def decode(p: int) -> tuple[int, int, int | None]:
            return p, 0x2000, 0x3000

        assert not _run_can_be_named(0, 4, 16, decode)


# ---------------------------------------------------------------------------
# Real-dump integration: gated on PAKUNODA_TEST_DUMP, skipped by default
# ---------------------------------------------------------------------------

#: The corpus's only image whose ``__ksymtab`` is a PREL32 record, and the only
#: one whose strings blob ties: two copies, both 7,379 tokens and six anchors.
#: The tie-break to the lower address is what makes this record reproducible,
#: and the record is what the strings-exclusion value gate must not move --
#: measured before and after, both ``prel32_v2`` / 1,138 / ``0x4b2622b8``.
_REAL_PREL32_DUMP = "experiments/dumps/acquired/debian-10_4.19.0-27-amd64.lime"


@pytest.mark.skipif(
    not os.environ.get("PAKUNODA_TEST_DUMP"),
    reason="PAKUNODA_TEST_DUMP not set — skipping real-dump __ksymtab carve",
)
def test_the_real_prel32_corpus_dump_carves_its_measured_record() -> None:
    """Pin the one legitimate PREL32 ``__ksymtab`` record the corpus has.

    Three numbers, and each fails differently. The layout and the entry count
    are what the carve claims to have found; the table start is where it claims
    to have found it. A change to the value gate, to the blob tie-break, or to
    the run sweep that moves any of them is a change someone has to have made
    on purpose. The absence of symbols is part of the record too: this leg is
    carved with no delta, so the table is reported and deliberately not named.

    Locating this dump's strings blob costs about 96 seconds on its own, which
    is why the test is gated rather than merely slow-marked.
    """
    from pathlib import Path as _Path

    path = _Path(_REAL_PREL32_DUMP)
    if not path.exists():
        pytest.skip(f"{path.name} not available")

    with MemoryDump(path) as dump:
        facts, reason = carve_ksymtab(dump, X86_64Arch(), PakunodaConfig())

    assert facts is not None
    assert facts.layout == LAYOUT_PREL32_V2
    assert facts.entry_count == 1138
    assert facts.table_start == 0x4B2622B8
    assert facts.strings_start == 0x4B26BDC4
    assert facts.symbols == {}
    assert facts.percpu_symbols == {}
    assert reason == KSYMTAB_NO_DELTA_WARNING.format(1138, LAYOUT_PREL32_V2)


class _RegionRecordingDump:
    """A ``MemoryDump`` that records the regions each anchor sweep was given.

    Wrapping rather than subclassing, for `_MaxResultsRecordingDump`'s reason:
    ``MemoryDump.__init__`` opens a file and this needs the real one already
    open. Every sweep the search runs appends one entry, so the recording says
    both how many tiers ran and which bytes each of them was allowed to read.
    """

    def __init__(self, dump: MemoryDump) -> None:
        self._dump = dump
        self.sweeps: list[list[tuple[int, int]]] = []

    def scan_patterns(self, patterns: object, regions: object, max_results: int) -> list[int]:
        spans = [(r.start, r.end) for r in regions]  # type: ignore[attr-defined]
        self.sweeps.append(spans)
        return self._dump.scan_patterns(patterns, regions, max_results)  # type: ignore[arg-type]

    def __getattr__(self, name: str) -> object:
        return getattr(self._dump, name)

    def covers(self, phys: int) -> bool:
        """Whether any sweep so far was allowed to read *phys*."""
        return any(start <= phys < end for spans in self.sweeps for start, end in spans)


class TestBannerAnchoredSearch:
    """Where the anchor sweep looks first, and why it may stop looking there.

    The sweep is 91 % of this carve -- 79 s of an 88 s carve on an 8.5 GB
    image, and 210 s of that image's Ubuntu 18.04 sibling once 117,430 hits are
    expanded -- and almost all of it reads userspace. It need not: the banner,
    the vmlinux BTF, the kallsyms tables and ``__ksymtab_strings`` are all
    emitted into ``.rodata``, which FG_KASLR does not randomise, so the blob
    sits a few megabytes from a banner the pipeline has already found.
    Measured banner-to-blob distance on every corpus image where this carve
    locates a table: 3.29 MB, 3.31 MB, 2.42 MB, 4.02 MB and 0.50 MB.

    Speed is not the property these tests defend. A narrow sweep is a
    *different search*, because selection is an argmax and an argmax over a
    subset is not the argmax over the whole: a window holding a userspace
    ``.dynstr`` but not the kernel's table returns the ``.dynstr``. So the
    tiers are allowed to answer only above `_KERNEL_BLOB_TOKENS`, and the
    whole image is always the last tier. What is pinned here is that the
    narrow tier answers when it is right, stays silent when it is not, and
    never becomes the last word.
    """

    @staticmethod
    def _locate(
        tmp_path: Path,
        patches: dict[int, bytes],
        hints: Sequence[int],
    ) -> tuple[_StringsBlob | None, _RegionRecordingDump]:
        path = _write_dump(tmp_path, patches)
        with MemoryDump(path) as real:
            recording = _RegionRecordingDump(real)
            ranked = _rank_strings_blobs(
                recording,
                X86_64Arch(),
                hints,  # type: ignore[arg-type]
            )
        return (ranked[0] if ranked else None), recording

    def test_a_hint_finds_the_same_blob_the_whole_image_sweep_finds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The floor is lowered because no dump this file can write reaches
        # 1,024 tokens -- `_DUMP_SIZE` is 1 MiB -- so at the shipped value every
        # fixture falls through to the whole image and the narrow tier is
        # untestable. Lowering it tests the tier; the shipped value is pinned
        # separately below.
        monkeypatch.setattr("pakunoda.recovery.ksymtab._KERNEL_BLOB_TOKENS", 64)
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=140)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=100,
            anchors=("jiffies", "printk"),
        )
        patches = {**decoy, **built.patches}

        hinted, _ = self._locate(tmp_path, patches, [_STRINGS_PHYS])
        swept, _ = self._locate(tmp_path, patches, [])

        assert hinted is not None
        assert swept is not None
        assert (hinted.start, hinted.end) == (swept.start, swept.end)

    def test_a_satisfied_tier_never_reads_the_rest_of_the_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The saving is real only if the whole-image sweep does not still run."""
        monkeypatch.setattr("pakunoda.recovery.ksymtab._KERNEL_BLOB_TOKENS", 64)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._STRINGS_HINT_RADII", (0x8000,))
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=140)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=100,
            anchors=("jiffies", "printk"),
        )

        blob, recording = self._locate(tmp_path, {**decoy, **built.patches}, [_STRINGS_PHYS])

        assert blob is not None
        assert blob.start == _STRINGS_PHYS + 1
        assert len(recording.sweeps) == 1
        assert not recording.covers(_DECOY_STRINGS_PHYS)

    def test_a_hint_in_the_wrong_neighbourhood_widens_instead_of_answering(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The case the floor exists for: the window holds only the decoy.

        A non-canonical banner copy -- a printk ring-buffer or page-cache
        duplicate -- sits gigabytes from ``.rodata`` on real captures (5,463 MB
        on one Debian 10 image), so a hint can point at a neighbourhood the
        kernel's table is not in. The argmax inside that window is the decoy,
        and returning it would not merely pick a worse blob: nothing decodes as
        a table before it, so the carve would decline where it used to succeed.
        """
        monkeypatch.setattr("pakunoda.recovery.ksymtab._KERNEL_BLOB_TOKENS", 120)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._STRINGS_HINT_RADII", (0x2000, 0x4000))
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=140)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=100,
            anchors=("jiffies", "printk"),
        )

        blob, recording = self._locate(tmp_path, {**decoy, **built.patches}, [_DECOY_STRINGS_PHYS])

        assert blob is not None
        assert blob.start == _STRINGS_PHYS + 1  # the kernel table, not the decoy
        assert len(recording.sweeps) == 3  # two tiers refused, then the image

    def test_without_the_floor_that_same_hint_would_lose_the_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The counterfactual, so the floor is held in place by its own defect."""
        monkeypatch.setattr("pakunoda.recovery.ksymtab._KERNEL_BLOB_TOKENS", 64)
        monkeypatch.setattr("pakunoda.recovery.ksymtab._STRINGS_HINT_RADII", (0x2000,))
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=140)
        decoy = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=100,
            anchors=("jiffies", "printk"),
        )

        blob, _ = self._locate(tmp_path, {**decoy, **built.patches}, [_DECOY_STRINGS_PHYS])

        assert blob is not None
        assert blob.start == _DECOY_STRINGS_PHYS + 1

    def test_a_hint_outside_every_physical_range_is_harmless(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An out-of-range hint yields no windows, and no windows is not an answer."""
        monkeypatch.setattr("pakunoda.recovery.ksymtab._STRINGS_HINT_RADII", (0x2000,))
        built = _build(LAYOUT_PREL32_V2, X86_64Arch(), n=140)

        blob, recording = self._locate(tmp_path, built.patches, [_DUMP_SIZE * 4])

        assert blob is not None
        assert blob.start == _STRINGS_PHYS + 1
        assert recording.sweeps[0] == []  # the tier had nothing to read
        assert len(recording.sweeps) == 2

    def test_the_carve_answers_identically_with_and_without_a_hint(self, tmp_path: Path) -> None:
        """End to end, at the shipped floor, on the layout that self-derives.

        Nothing is monkeypatched here: at 1,024 tokens every fixture blob falls
        through to the whole-image tier, so this is the property that a hint is
        never load bearing -- the same table, the same layout, the same names.
        """
        arch = X86_64Arch()
        built = _build(LAYOUT_ABS64, arch, n=140)

        hinted, hint_refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=None,
            banner_phys_hints=[_STRINGS_PHYS],
        )
        swept, sweep_refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=None,
        )

        assert hint_refusal is None
        assert sweep_refusal is None
        assert hinted == swept

    def test_a_declining_dump_still_declines_when_it_is_hinted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The negative control's shape: one anchor, and a hint right at it.

        A hint must not turn "none of these" into an answer. The anchor floor
        is the only rule that can decline, and it applies inside a window
        exactly as it applies over the image.
        """
        monkeypatch.setattr("pakunoda.recovery.ksymtab._KERNEL_BLOB_TOKENS", 64)
        patches = _strings_only(
            strings_phys=_DECOY_STRINGS_PHYS,
            n_tokens=239,
            anchors=("jiffies",),
        )

        facts, refusal = _carve(
            tmp_path,
            patches,
            X86_64Arch(),
            va_pa_delta=None,
            banner_phys_hints=[_DECOY_STRINGS_PHYS],
        )

        assert facts is None
        assert refusal == KSYMTAB_NO_STRINGS_WARNING.format(_MIN_TOKENS, _MIN_ANCHORS)

    def test_the_tiers_widen_and_the_floor_sits_above_eligibility(self) -> None:
        """The two constants' shapes, which their measurements do not pin.

        Ascending radii, because a wider tier that ran first would make the
        narrow one dead code. And a floor strictly above `_MIN_TOKENS`: at or
        below it, every eligible blob would satisfy a tier and the whole-image
        argmax would never be reached for a dump whose window holds a decoy.
        """
        assert list(_STRINGS_HINT_RADII) == sorted(_STRINGS_HINT_RADII)
        assert len(set(_STRINGS_HINT_RADII)) == len(_STRINGS_HINT_RADII)
        assert _KERNEL_BLOB_TOKENS > _MIN_TOKENS


# ── sorted fixtures, for the run extension ───────────────────────────────────

#: Name families the sorted fixture draws from, in the order a table lays them
#: down. Each prefix sorts *below* the one before it (``s`` > ``g`` > ``a``), so
#: moving from one family to the next is exactly the lexicographic drop the
#: ``__ksymtab``/``__ksymtab_gpl`` boundary produces in a real image, while
#: names stay strictly ascending within a family.
_FAMILIES = ("sym_", "gpl_", "abc_")


def _sorted_names(n: int, resets_at: Sequence[int] = ()) -> list[str]:
    """*n* strictly ascending export names, dropping once per index in *resets_at*.

    The index is where the *next* family starts, so ``resets_at=(20,)`` spells
    one sorted array of 20 names followed by a second sorted array -- one drop,
    the shape a linker leaves behind when it emits two sorted sections
    back to back.
    """
    names = []
    family = 0
    for i in range(n):
        if i in resets_at:
            family += 1
        names.append(f"{_FAMILIES[family]}{i:04d}")
    return names


def _build_sorted(
    layout: str,
    arch: ArchDefinition,
    *,
    n: int = 40,
    off_ram: Sequence[int] = (),
    percpu: Mapping[int, int] | None = None,
    resets_at: Sequence[int] = (),
    names: Sequence[str] | None = None,
    table_phys: int = _TABLE_PHYS,
) -> _Built:
    """Lay out a table whose names ascend, which is what lets the run be extended.

    Distinct from `_build` in exactly one respect that matters: the names run in
    ascending order, so `_monotone_resets` admits the run and the extension is
    reachable. `_build`'s names are not sorted -- its blob opens with the four
    scan anchors, and ``system_wq`` precedes ``module_layout`` -- which is why
    every case built on it exercises the un-extended carve.

    *off_ram* names the entries whose value is a plausible kernel-image address
    that resolves past the end of the dump, which is this fixture's stand-in for
    an ``EXPORT_PER_CPU_SYMBOL``: the entry is a real table entry with a real
    name, and only its *value* is unreachable in the physical frame. Each one
    breaks the located run without ending the array, so where they sit decides
    which segment the sweep adopts and therefore which direction the extension
    has to walk.

    *percpu* is the real thing *off_ram* stands in for: ``{entry index:
    .data..percpu offset}``, laid down the way a linker lays down an
    ``EXPORT_PER_CPU_SYMBOL``. On ``abs64`` the offset is stored whole; on a
    PREL32 layout ``_encode_entry`` truncates the displacement to ``s32``,
    which is what makes the offset recoverable only modulo 2**32. Either way
    the entry fails the value gate, so it breaks the located run exactly as
    *off_ram* does and reaches the carve only through the extension.

    *names* overrides the generated sequence outright, for the case that has to
    be unsorted on purpose. The blob carries the four scan anchors so it can be
    found at all, plus padding to clear `_MIN_TOKENS`; neither is ever pointed
    at by an entry, so the sequence the table spells is exactly *names*.
    """
    offsets = dict(percpu or {})
    floor = image_va_floor(arch)
    delta = floor - _TABLE_PHYS
    entry_size = _entry_size(layout, arch)
    used = list(names) if names is not None else _sorted_names(n, resets_at)

    padding = [f"zzpad{i:04d}" for i in range(max(0, _MIN_TOKENS + 4 - len(used)))]
    tokens = list(_DEFAULT_ANCHORS) + used + padding
    blob, token_starts = _build_strings(tokens, _STRINGS_PHYS)
    name_phys = dict(zip(used, token_starts[len(_DEFAULT_ANCHORS) :], strict=False))

    expected: dict[str, int] = {}
    expected_percpu: dict[str, int] = {}
    table = bytearray()
    for i, name in enumerate(used):
        entry_phys = table_phys + i * entry_size
        value_va = floor + (i + 1) * 0x1000
        if i in off_ram:
            value_va = floor + _DUMP_SIZE  # in the image window, past real RAM
        elif i in offsets:
            value_va = offsets[i]  # a section offset, not an address at all
            expected_percpu[name] = offsets[i]
        else:
            expected[name] = value_va
        table += _encode_entry(
            layout,
            arch,
            "<",
            value_va=value_va,
            name_va=name_phys[name] + delta,
            value_phys=value_va - delta,
            name_phys=name_phys[name],
            entry_phys=entry_phys,
        )
    patches = {_STRINGS_PHYS: blob, table_phys: bytes(table)}
    return _Built(patches, delta, expected, len(used), expected_percpu)


class TestRunExtensionByNameOrder:
    """A located run is grown to the whole table on the linker's name order.

    Every case here asserts the extended ``entry_count`` *and* that no name the
    un-extended carve produced was lost or repriced, because those are the two
    ways an extension could be a regression rather than a gain. The value gate
    is never relaxed into a symbol: an entry it refuses is counted and left
    unnamed, which is what the 37 per-CPU exports of the measured 6.1 image do.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_the_run_grows_forward_past_the_entry_that_broke_it(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        # The break sits late, so the sweep adopts the 30 entries before it and
        # the 9 after it are reachable only by walking forward.
        built = _build_sorted(layout, arch, n=40, off_ram=(30,))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_the_run_grows_backward_before_the_start_the_sweep_found(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        # The break sits early, so the sweep adopts entries 10 to 39 and the
        # nine before it can only be recovered by walking backward -- which is
        # the direction that matters on the measured image, where the longest
        # run starts 1,293 entries into a 12,026-entry array.
        built = _build_sorted(layout, arch, n=40, off_ram=(9,))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        # Backward extension reached entry zero, so the reported start is the
        # array's own and not the run's.
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_one_name_reset_is_crossed_and_is_the_gpl_boundary(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Entries 0-18 spell one ascending family and 20-39 another, with the
        # break at 19 -- so the sweep adopts the *second* family and reaching
        # the first means walking backward across a lexicographic drop. That
        # drop is the one thing the extension is allowed to spend.
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, off_ram=(19,), resets_at=(20,))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        assert facts.table_start == _TABLE_PHYS

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_second_reset_stops_the_walk(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Three families now: 0-18, 20-29 and 30-39. The sweep adopts 20-39,
        # which already contains one drop of its own, so the drop the backward
        # walk would need at entry 19 is the second and the walk stops there.
        # Two drops is not a sorted array read across a boundary; it is a walk
        # that has left the array.
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, off_ram=(19,), resets_at=(20, 30))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 20
        assert set(facts.symbols) == set(_sorted_names(40, resets_at=(20, 30))[20:])

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_unnameable_value_extends_the_extent_and_emits_nothing(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # Two breaks, one on each side of the adopted run, so both walks have to
        # step over an entry whose value the frame cannot express. Both are
        # counted; neither is named, and neither may be published under a
        # guessed address.
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, off_ram=(9, 30))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert len(facts.symbols) == 38
        assert dict(facts.symbols) == built.expected
        names = _sorted_names(40)
        assert {names[9], names[30]}.isdisjoint(facts.symbols)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_unsorted_table_is_returned_un_extended_and_not_refused(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        """The self-gate, and the whole reason it is measured and not versioned.

        ``SORT(___ksymtab*+*)`` postdates 2.6.26: on Debian 5's i386 image the
        3,326 ``__ksymtab`` entries are in essentially random order, 1,485 of
        3,325 adjacent pairs increasing. A kernel like that must lose the
        extension it was never entitled to and nothing else -- no refusal, no
        shrink, no warning that reads as a failure. Gating on the run's own
        names delivers exactly that, and needs no kernel-version boundary.
        """
        names = _sorted_names(40)
        shuffled = [
            names[i]
            for i in (
                17,
                3,
                29,
                8,
                35,
                21,
                0,
                12,
                38,
                5,
                26,
                31,
                14,
                1,
                23,
                9,
                36,
                19,
                7,
                33,
                2,
                27,
                11,
                39,
                16,
                4,
                30,
                22,
                6,
                34,
                13,
                25,
                18,
                10,
                37,
                20,
                15,
                32,
                24,
                28,
            )
        ]
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, off_ram=(9,), names=shuffled)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        # The longest run is entries 10 to 39; nothing is added and nothing is
        # taken away.
        assert facts.entry_count == 30
        assert set(facts.symbols) == set(shuffled[10:])

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_walk_stops_at_the_strings_blob(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        """A forward walk may not take an entry that straddles the blob.

        The array runs up to ``__ksymtab_strings`` and never into it, and on
        ``prel32_v3`` the two are not the same statement: the decoder reads only
        the value and name offsets, the first eight bytes of a twelve-byte
        entry, so an entry whose namespace field lies inside the blob still
        decodes and still resolves a perfectly good name. The bound is the only
        thing that refuses it.

        The fixture puts entry 40 exactly there -- its eight readable bytes
        below ``strings_start``, its third field above -- and truncates the
        table at the blob so the two structures do not overlap on disk. Without
        the bound the walk takes that entry and reports 41.
        """
        entry_size = _PREL32_ENTRY[LAYOUT_PREL32_V3]
        blob_start = _STRINGS_PHYS + 1
        straddle = blob_start - 8 - (blob_start - 8) % _SCAN_STEP
        table_phys = straddle - 40 * entry_size
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=41, off_ram=(30,), table_phys=table_phys)
        patches = dict(built.patches)
        patches[table_phys] = patches[table_phys][: blob_start - table_phys]

        facts, refusal = _carve(tmp_path, patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.table_start == table_phys
        assert facts.entry_count == 40
        assert _sorted_names(41)[40] not in facts.symbols
        assert facts.table_start + facts.entry_count * entry_size <= facts.strings_start


class TestNameOrderPrimitives:
    """The two pure pieces the extension is built from, tested without a dump."""

    def test_an_ascending_sequence_spends_no_resets(self) -> None:
        assert _monotone_resets(["a", "b", "c", "d"]) == 0

    def test_one_drop_is_the_gpl_boundary_and_is_permitted(self) -> None:
        assert _monotone_resets(["b", "c", "a", "d"]) == _MAX_NAME_RESETS

    def test_two_drops_refuse_the_sequence_outright(self) -> None:
        assert _monotone_resets(["b", "c", "a", "d", "b"]) is None

    def test_a_repeated_name_counts_as_a_drop(self) -> None:
        # Every export has a distinct name, so an equal pair is not the sorted
        # array either -- and admitting it would let a run of one repeated
        # token extend without bound.
        assert _monotone_resets(["a", "a", "b"]) == 1
        assert _monotone_resets(["a", "a", "b", "b"]) is None

    def test_an_empty_sequence_is_refused_rather_than_called_sorted(self) -> None:
        assert _monotone_resets([]) is None

    def test_the_upper_bound_stops_a_forward_walk(self) -> None:
        # 104 + 4 > 104, so the second entry does not fit below the bound even
        # though it is a perfectly good entry.
        probe = _probes({100: ("b", 0x10), 104: ("c", 0x20)})

        taken = _walk_outward(100, 4, "a", 0, ascending=True, probe=probe, window=(0, 104))

        assert taken.count == 1
        assert dict(taken.symbols) == {"b": 0x10}

    def test_the_lower_bound_stops_a_backward_walk(self) -> None:
        probe = _probes({96: ("b", 0x10), 92: ("a", 0x20)})

        taken = _walk_outward(96, 4, "c", 0, ascending=False, probe=probe, window=(96, 1000))

        assert taken.count == 1
        assert dict(taken.symbols) == {"b": 0x10}

    def test_an_entry_the_prober_declines_ends_the_walk(self) -> None:
        # A gap is not a per-CPU entry: the prober answers None for an offset
        # that is not a table entry at all, and there is nothing past it to
        # believe in.
        probe = _probes({100: ("b", 0x10), 108: ("d", 0x20)})

        taken = _walk_outward(100, 4, "a", 0, ascending=True, probe=probe, window=(0, 1000))

        assert taken.count == 1

    def test_a_walk_carries_its_reset_spending_out(self) -> None:
        probe = _probes({100: ("b", 0x10), 104: ("a", 0x20), 108: ("c", 0x30)})

        taken = _walk_outward(100, 4, "a2", 0, ascending=True, probe=probe, window=(0, 1000))

        assert taken.count == 3
        assert taken.resets == 1


# ── per-CPU exports ──────────────────────────────────────────────────────────

#: ``__per_cpu_end`` on the 6.1 ``CONFIG_KALLSYMS=n`` image, which is the span
#: every measured offset in this section was checked against.
_MEASURED_PERCPU_SPAN = 0x2CF28

#: ``current_task``'s measured offset on that image, and the one this section
#: uses whenever it needs a plausible per-CPU value.
_CURRENT_TASK_OFFSET = 0x1AD00


class TestPerCpuExports:
    """An export whose value is a section offset is named from that offset.

    The entries these fixtures lay down are the ones the value gate has to
    refuse -- their value is a small number, not an address -- so each reaches
    the carve only through the run extension, and each is asserted against
    ``percpu_symbols`` rather than ``symbols``, the two never being mixed.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_a_per_cpu_export_is_named_from_its_offset(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        # abs64 stores the offset whole and PREL32 stores it truncated, so the
        # same assertion over all three layouts is the whole of the claim that
        # both readings land on the same number.
        built = _build_sorted(layout, arch, n=40, percpu={20: _CURRENT_TASK_OFFSET})

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=_MEASURED_PERCPU_SPAN,
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        assert dict(facts.percpu_symbols) == built.percpu

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_no_span_counts_the_entry_and_names_nothing(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        # The pre-existing behaviour, asserted as such: the extent is the same
        # 40 entries either way, and only the naming differs.
        built = _build_sorted(layout, arch, n=40, percpu={20: _CURRENT_TASK_OFFSET})

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        assert dict(facts.percpu_symbols) == {}

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_offset_at_or_past_the_span_is_not_named(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # The span is the only bound there is, so it has to be exclusive at the
        # top: ``__per_cpu_end`` is one past the last byte of the section.
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, percpu={20: _MEASURED_PERCPU_SPAN})

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=_MEASURED_PERCPU_SPAN,
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.percpu_symbols) == {}

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_entry_that_gates_normally_is_never_read_as_an_offset(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        """The architecture boundary, in the only form a fixture can state it.

        On aarch64, and on x86_64 from about 6.14, ``.data..percpu`` is linked
        at a real kernel address, no truncation happens, and every per-CPU
        entry gates like any other export. Nothing in the dump distinguishes
        that case: the only thing keeping the decode off those entries is that
        it runs after the value gate has failed. The span here is stretched to
        cover the low 32 bits of *every* export in the fixture, so an
        implementation that decoded first would move all 39 of them out of
        ``symbols``.
        """
        floor = image_va_floor(arch)
        span = floor % (1 << 32) + 41 * 0x1000
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40, percpu={20: 0x100})

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=span,
        )

        assert refusal is None
        assert facts is not None
        assert dict(facts.symbols) == built.expected
        assert dict(facts.percpu_symbols) == {_sorted_names(40)[20]: 0x100}

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_btf_disagreement_declines_that_entry_and_no_other(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        names = _sorted_names(40)
        built = _build_sorted(
            LAYOUT_PREL32_V3,
            arch,
            n=40,
            percpu={10: _CURRENT_TASK_OFFSET, 30: 0x2B400},
        )

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=_MEASURED_PERCPU_SPAN,
            percpu_vars={names[10]: 0xDEAD0, names[30]: 0x2B400},
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert dict(facts.symbols) == built.expected
        assert dict(facts.percpu_symbols) == {names[30]: 0x2B400}

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_name_btf_never_mentions_is_still_named(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # ``fixed_percpu_data`` is assembly-defined and has no BTF ``VAR``, so
        # an absence from the corroboration set cannot be grounds for refusal.
        names = _sorted_names(40)
        built = _build_sorted(
            LAYOUT_PREL32_V3,
            arch,
            n=40,
            percpu={10: _CURRENT_TASK_OFFSET, 30: 0x2B400},
        )

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=_MEASURED_PERCPU_SPAN,
            percpu_vars={names[30]: 0x2B400},
        )

        assert refusal is None
        assert facts is not None
        assert dict(facts.percpu_symbols) == built.percpu

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_unsorted_table_publishes_no_per_cpu_names_either(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
    ) -> None:
        # No extension, no probe, and so no per-CPU reading: the decode is
        # strictly downstream of the self-gate that lets the walk happen. The
        # descending sequence is the i386 2.6.26 case in its starkest form --
        # every adjacent pair is a reset, so `_monotone_resets` refuses it.
        built = _build_sorted(
            LAYOUT_PREL32_V3,
            arch,
            n=40,
            names=_sorted_names(40)[::-1],
            percpu={39: _CURRENT_TASK_OFFSET},
        )

        facts, refusal = _carve(
            tmp_path,
            built.patches,
            arch,
            va_pa_delta=built.delta,
            percpu_span=_MEASURED_PERCPU_SPAN,
        )

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 39
        assert dict(facts.percpu_symbols) == {}


class TestPercpuDecodePrimitives:
    """`_PercpuDecode` and its builder, away from any dump."""

    @staticmethod
    def _decode(layout: str, known: Mapping[str, int] | None = None) -> _PercpuDecode:
        built = _percpu_decode(layout, _MEASURED_PERCPU_SPAN, known)
        assert built is not None
        return built

    def test_abs64_reads_the_value_as_the_offset_untouched(self) -> None:
        # Measured on centos-7 3.10.0-1160: all 33 per-CPU exports store the
        # raw offset, matching the ground-truth ISF exactly.
        assert self._decode(LAYOUT_ABS64).offset_for("current_task", 0x10EC0) == 0x10EC0

    def test_prel32_recovers_the_offset_modulo_the_truncation(self) -> None:
        decode = self._decode(LAYOUT_PREL32_V3)
        assert decode.offset_for("current_task", (1 << 64) + _CURRENT_TASK_OFFSET) == (
            _CURRENT_TASK_OFFSET
        )

    def test_abs64_does_not_wrap_a_value_that_is_merely_congruent(self) -> None:
        # The distinction between the two layouts is load bearing: an abs64
        # entry holds a whole ``unsigned long``, so a value that is only
        # congruent to an offset is not one.
        assert self._decode(LAYOUT_ABS64).offset_for("x", (1 << 32) + 0x100) is None

    def test_an_offset_of_zero_is_a_real_offset(self) -> None:
        # ``fixed_percpu_data`` sits at 0 and must not be lost to a falsy test.
        assert self._decode(LAYOUT_ABS64).offset_for("fixed_percpu_data", 0) == 0

    def test_the_span_is_exclusive_at_the_top(self) -> None:
        decode = self._decode(LAYOUT_ABS64)
        assert decode.offset_for("x", _MEASURED_PERCPU_SPAN - 1) is not None
        assert decode.offset_for("x", _MEASURED_PERCPU_SPAN) is None

    def test_a_value_the_layout_could_not_resolve_names_nothing(self) -> None:
        assert self._decode(LAYOUT_PREL32_V3).offset_for("x", None) is None

    def test_a_corroborating_name_must_agree_exactly(self) -> None:
        decode = self._decode(LAYOUT_ABS64, {"x": 0x100})
        assert decode.offset_for("x", 0x100) == 0x100
        assert decode.offset_for("x", 0x104) is None

    def test_a_name_outside_the_corroboration_set_is_unaffected(self) -> None:
        assert self._decode(LAYOUT_ABS64, {"y": 0x100}).offset_for("x", 0x200) == 0x200

    def test_no_span_builds_no_decoder_at_all(self) -> None:
        assert _percpu_decode(LAYOUT_ABS64, None, None) is None

    def test_a_degenerate_span_builds_no_decoder_either(self) -> None:
        # A zero-width section can hold no export, so a span of zero is an
        # opinion that names nothing rather than one that names everything.
        assert _percpu_decode(LAYOUT_ABS64, 0, None) is None
        assert _percpu_decode(LAYOUT_ABS64, -1, None) is None


class TestOrderedNames:
    """The carve records every entry's name by table index, and the one run drop.

    `ordered_names` is what a sibling array laid down in the same ``SORT``
    order (``__kcrctab``) is paired against, so what matters is *position*:
    the sequence must be exactly ``entry_count`` long, in address order, and
    an entry the value gate refused must keep its slot rather than close it.
    `gpl_boundary` is the single lexicographic drop between the two sorted
    runs, and None whenever there is not exactly one.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_both_runs_are_recorded_in_order_with_their_boundary(
        self,
        tmp_path: Path,
        arch: ArchDefinition,
        layout: str,
    ) -> None:
        built = _build_sorted(layout, arch, n=40, resets_at=(20,))
        expected = tuple(_sorted_names(40, resets_at=(20,)))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.ordered_names == expected
        assert len(facts.ordered_names) == facts.entry_count
        assert facts.gpl_boundary == 20
        assert facts.ksymtab_names == expected[:20]
        assert facts.ksymtab_gpl_names == expected[20:]

    def test_a_single_sorted_run_has_no_boundary(self, tmp_path: Path) -> None:
        arch = _ARCHES[0]
        built = _build_sorted(LAYOUT_PREL32_V3, arch, n=40)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.ordered_names == tuple(_sorted_names(40))
        assert facts.gpl_boundary is None
        assert facts.ksymtab_names == facts.ordered_names
        assert facts.ksymtab_gpl_names == ()

    @pytest.mark.parametrize("layout", _ALL_LAYOUTS)
    def test_an_entry_the_value_gate_refused_keeps_its_slot(
        self,
        tmp_path: Path,
        layout: str,
    ) -> None:
        # Entry 30 names no address (its value is off-RAM) and reaches the
        # carve only through the extension -- yet its *name* is real and its
        # slot must stay at index 30, or every CRC after it would pair with
        # the wrong export.
        arch = _ARCHES[1]
        built = _build_sorted(layout, arch, n=40, off_ram=(30,))

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.entry_count == 40
        assert facts.ordered_names == tuple(_sorted_names(40))
        assert facts.ordered_names[30] == _sorted_names(40)[30]
        assert facts.ordered_names[30] not in facts.symbols

    def test_an_unsorted_table_is_recorded_in_address_order_without_a_boundary(
        self,
        tmp_path: Path,
    ) -> None:
        # `_build`'s entries name the blob's tokens in blob order, which opens
        # with the four scan anchors: ``system_wq`` > ``module_layout`` and
        # ``module_layout`` > ``exported_sym_0`` are two drops, so this is not
        # two sorted runs and no boundary is reported.
        arch = _ARCHES[0]
        built = _build(LAYOUT_PREL32_V3, arch, n=12)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=built.delta)

        assert refusal is None
        assert facts is not None
        assert facts.ordered_names == tuple(_tokens(64)[:12])
        assert _monotone_resets(facts.ordered_names) is None
        assert facts.gpl_boundary is None

    def test_an_unnamed_table_records_no_order(self, tmp_path: Path) -> None:
        # No delta: a PREL32 table is located but not named, and with no
        # names there is no order to record.
        arch = _ARCHES[0]
        built = _build(LAYOUT_PREL32_V2, arch, n=12)

        facts, refusal = _carve(tmp_path, built.patches, arch, va_pa_delta=None)

        assert refusal is not None
        assert facts is not None
        assert facts.ordered_names == ()
        assert facts.gpl_boundary is None

    def test_the_fields_default_empty_on_a_hand_built_facts(self) -> None:
        facts = KsymtabFacts(
            symbols={},
            entry_count=1,
            layout=LAYOUT_ABS64,
            strings_start=0,
            strings_end=0,
            table_start=0,
            va_pa_delta=None,
        )

        assert facts.ordered_names == ()
        assert facts.gpl_boundary is None
        assert facts.ksymtab_names == ()
        assert facts.ksymtab_gpl_names == ()


class TestSingleResetIndex:
    """`_single_reset_index` pins the one drop and refuses zero or several."""

    def test_empty_and_ascending_have_no_drop(self) -> None:
        assert _single_reset_index([]) is None
        assert _single_reset_index(["a"]) is None
        assert _single_reset_index(["a", "b", "c"]) is None

    def test_one_drop_names_the_index_it_lands_on(self) -> None:
        assert _single_reset_index(["a", "b", "c", "a2", "b2"]) == 3

    def test_a_tie_counts_as_a_drop(self) -> None:
        assert _single_reset_index(["a", "b", "b"]) == 2

    def test_two_drops_are_not_a_boundary(self) -> None:
        assert _single_reset_index(["b", "a", "c", "a"]) is None

    def test_unreadable_names_are_skipped_not_compared(self) -> None:
        # The index reported is the position in the *original* sequence, so
        # a consumer can slice `ordered_names` with it directly.
        assert _single_reset_index(["a", "", "b", "", "a2"]) == 4
        assert _single_reset_index(["", "", ""]) is None


class TestKernelSymbolSize:
    """`kernel_symbol_size` is the stride the facts were decoded at."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_each_layout_on_each_arch(self, arch: ArchDefinition) -> None:
        assert kernel_symbol_size(LAYOUT_ABS64, arch) == arch.pointer_size * 2
        assert kernel_symbol_size(LAYOUT_PREL32_V2, arch) == 8
        assert kernel_symbol_size(LAYOUT_PREL32_V3, arch) == 12
        for layout in _ALL_LAYOUTS:
            assert kernel_symbol_size(layout, arch) == _entry_size(layout, arch)

    def test_an_unknown_layout_is_refused(self) -> None:
        with pytest.raises(KeyError):
            kernel_symbol_size("bogus", _ARCHES[0])
