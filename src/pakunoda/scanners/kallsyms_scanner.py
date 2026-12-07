"""Kallsyms scanner — finds kernel symbol tables via the token-table heuristic.

Detection: find `kallsyms_token_table` (256 NUL-terminated printable
strings); cross-validate `kallsyms_token_index`, a u16[256] AFTER the token
table (searched forward); walk backward to `kallsyms_markers`,
`kallsyms_names` and `kallsyms_num_syms`; locate and auto-detect the address
array; decode names (ULEB128 lengths on 6.1+) with their real addresses.

Backward layout (low to high):
    [addresses] [num_syms] [names] [markers] [token_table] [token_index]
From 6.4 (404bad70fcf7) the address array follows `kallsyms_token_index`
instead.
`ContainerShape` is the authoritative list of shapes:

* ``backward_absolute_u64`` / ``backward_absolute_u32`` -- pre-4.6 whole VAs.
* ``backward_base_relative`` -- 4.6 through 6.3 (CONFIG_KALLSYMS_BASE_RELATIVE,
  2213e9a66bb8).
* ``forward_base_relative`` -- 6.4 through 6.19.
* ``forward_self_relative`` -- 7.0 (a081b5789255, "kallsyms: Get rid of
  kallsyms relative base"): each value is ``sym_addr - &offsets[i]``, and
  `kallsyms_relative_base` does not exist.
* ``forward_absolute_u32`` -- the ``!CONFIG_64BIT && !CONFIG_RELOCATABLE``
  arm of the same patch: bare u32 VAs in a forward `kallsyms_offsets`, read
  by `_read_forward_absolute_u32_address_table`. Exercised only by synthetic
  fixtures, and skipped on 64-bit images by its ``pointer_size == 4`` gate.
"""

from __future__ import annotations

import logging
import re as _re
import struct
from dataclasses import dataclass, field
from functools import partial
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Literal, NoReturn, TypedDict

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.arch.orientation import (
    is_valid_token_index,
    token_index_sweep_pattern,
)
from pakunoda.core.constants import (
    KALLSYMS_MAX_TOKEN_LEN,
    KALLSYMS_TOKEN_COUNT,
    KALLSYMS_TOKEN_INDEX_SIZE,
    KERNEL_BTF_MIN_TOTAL_SIZE,
    MAX_BTF_HINTS,
    VOL3_REQUIRED_SYMBOLS,
)
from pakunoda.core.deshift import CONTAINER_UNKNOWN, KALLSYMS_CONTAINER_KEY
from pakunoda.core.memory_dump import MemoryDump, read_pointer_bits
from pakunoda.core.scan_result import BTFHint, ScanResult
from pakunoda.core.symbol_invariants import is_plausible_relative_base
from pakunoda.core.vmcoreinfo import RunningKernelNote, note_agrees_with_table
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.base import (
    Scanner,
    has_min_metadata_value,
    ordered_scan_regions,
)
from pakunoda.scanners.kallsyms_directed import (
    PATH_SCAN,
    PATH_VMCOREINFO_DIRECTED,
    TABLE_PROVENANCE_KEY,
    NoteTableLocation,
    anchor_disagreement,
    locate_tables_from_note,
    provenance,
    stext_disagreement,
)
from pakunoda.scanners.kallsyms_regime import (
    KALLSYMS_REGIME_KEY,
    KallsymsRegime,
    text_only_view,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline

logger = logging.getLogger(__name__)

#: `ScanResult.metadata` key holding ``{kallsyms symbol name: physical dump
#: offset}`` for every table the decode located.
ANCHOR_PHYS_KEY = "anchor_phys"

#: `ScanResult.metadata` key holding how many entries the decode expanded --
#: the number the count the kernel stored at ``kallsyms_num_syms`` must match.
DECODED_ENTRIES_KEY = "decoded_entries"

#: `ScanResult.metadata` key set to True on a located table the running
#: kernel's vmcoreinfo note contradicts. Recorded only when a note exists, and
#: read by the scan's ranking and by the pipeline's warning.
CONTRADICTS_RUNNING_KERNEL_KEY = "contradicts_running_kernel"

#: The name the kernel gives its symbol-address array under
#: CONFIG_KALLSYMS_BASE_RELATIVE (4.6+), where the array holds i32 offsets
#: from ``kallsyms_relative_base``.
_OFFSETS_SYMBOL = "kallsyms_offsets"

#: The name the same array carries on the older absolute layout, where each
#: entry is a whole virtual address and there is no base word. Exactly one of
#: this and `_OFFSETS_SYMBOL` exists in any given kernel.
_ADDRESSES_SYMBOL = "kallsyms_addresses"

#: Which of the two address frames a decoded symbol table is expressed in.
#: A base read out of memory was written by the boot-time relocation, so its
#: addresses are where the kernel actually ran. A base taken from a link-time
#: constant yields addresses that are already de-shifted. Both are usable, but
#: only the runtime frame lets a KASLR shift be derived.
BaseFrame = Literal["runtime", "link"]

#: Which physical shape the symbol-address array had: word count and width,
#: whether a `kallsyms_relative_base` word exists, and which side of
#: `kallsyms_num_syms` the array sits on. Orthogonal to `ResolvedBase.strategy`
#: (how a base was obtained): `forward_inferred_kimage_vaddr` invents a base for
#: a `forward_base_relative` container whose base word holds the linker's zero.
#: So every reader states its container explicitly. A `Literal` rather than an
#: `Enum` because the strings are published verbatim into JSON metadata
#: (see `core.deshift`).
ContainerShape = Literal[
    "forward_base_relative",  # 6.4+: offsets after token_index, base after them
    "forward_self_relative",  # 7.0:  offsets after token_index, no base at all
    "forward_absolute_u32",  # 7.0, !64BIT && !RELOCATABLE: whole VAs, forward
    "backward_base_relative",  # 4.6+: offsets before num_syms, base before it
    "backward_absolute_u64",  # pre-4.6, 64-bit: whole VAs, no base
    "backward_absolute_u32",  # 32-bit: whole VAs, no base
]

CONTAINER_FORWARD_BASE_RELATIVE: ContainerShape = "forward_base_relative"
CONTAINER_FORWARD_SELF_RELATIVE: ContainerShape = "forward_self_relative"
CONTAINER_FORWARD_ABSOLUTE_U32: ContainerShape = "forward_absolute_u32"
CONTAINER_BACKWARD_BASE_RELATIVE: ContainerShape = "backward_base_relative"
CONTAINER_BACKWARD_ABSOLUTE_U64: ContainerShape = "backward_absolute_u64"
CONTAINER_BACKWARD_ABSOLUTE_U32: ContainerShape = "backward_absolute_u32"


def _assert_never(unhandled: NoReturn) -> NoReturn:
    """Fail at type-check time on a `ContainerShape` nobody handled.

    The 3.10 spelling of `typing.assert_never` (3.11+), without a
    `typing_extensions` dependency. Raising covers what mypy cannot see: a
    shape read back out of `ScanResult.metadata`.
    """
    raise AssertionError(f"unhandled container shape: {unhandled!r}")


#: How strongly a classification was earned -- a property of the
#: classification, not of the `ContainerShape` it named.
#:
#: ``single_word``: one pointer-sized word at
#: ``offsets_phys + align(num_syms * 4, ptr)`` passed `_is_acceptable_base`; on
#: a pre-6.4 image that offset lands in pointer-rich `.rodata`. ``bijection``:
#: `kallsyms_seqs_of_names` maps exhaustively onto ``range(num_syms)``.
#: ``anchor_agreement``: `_forward_absolute_phys_agrees` located a real anchor
#: and placed `kallsyms_offsets` inside the table's own span. Arbitrary
#: `.rodata` produces neither of the last two.
ClassificationEvidence = Literal[
    "single_word",  # forward_base_relative: one acceptable base word
    "bijection",  # forward_self_relative: seqs_of_names is a bijection
    "anchor_agreement",  # forward_absolute_u32: anchors imply one `va - pa`
]

EVIDENCE_SINGLE_WORD: ClassificationEvidence = "single_word"
EVIDENCE_BIJECTION: ClassificationEvidence = "bijection"
EVIDENCE_ANCHOR_AGREEMENT: ClassificationEvidence = "anchor_agreement"

#: Evidence strong enough that, when the classification's own readers all
#: decline, falling through to the backward reader could only manufacture a
#: false positive. `EVIDENCE_SINGLE_WORD` is absent: a one-word
#: misclassification is cheap only because the backward reader rescues it, so a
#: `forward_base_relative` classification still falls through.
_CONCLUSIVE_EVIDENCE: frozenset[ClassificationEvidence] = frozenset(
    {EVIDENCE_BIJECTION, EVIDENCE_ANCHOR_AGREEMENT}
)


def _shape_is_forward(shape: ContainerShape) -> bool:
    """Whether *shape* keeps its address array AFTER `kallsyms_token_index`.

    An exhaustive `match` rather than a ``startswith("forward_")`` test, so a
    new `ContainerShape` member without a position decision fails mypy here.
    `ContainerPlan.__post_init__` calls it to reject a plan naming a backward
    shape.
    """
    match shape:
        case "forward_base_relative" | "forward_self_relative" | "forward_absolute_u32":
            return True
        case "backward_base_relative" | "backward_absolute_u64" | "backward_absolute_u32":
            return False
        case _:
            _assert_never(shape)


# `CONTAINER_UNKNOWN` (the absence of a container, not a `ContainerShape`
# member) and `KALLSYMS_CONTAINER_KEY` live in `core.deshift`, because `core`
# never imports `scanners` and the de-shift carries the container forward.


@dataclass(frozen=True)
class ResolvedBase:
    """How a kallsyms address table's base was obtained, and in which frame.

    `value` is None for absolute address tables, which carry no separate base,
    and for the 7.0 self-relative layout, which has no `kallsyms_relative_base`
    word -- there `offsets_va` carries the frame instead.

    The physical fields say where the table lives. Only the reader knows which
    layout it matched, so it records them rather than the caller re-deriving.
    """

    value: int | None
    strategy: str
    frame: BaseFrame
    #: Physical dump offset of the address array itself.
    table_phys: int | None = None
    #: Physical dump offset of the ``kallsyms_relative_base`` word, or None on
    #: an absolute layout, which has no such word (pre-4.6, or
    #: CONFIG_KALLSYMS_BASE_RELATIVE=n -- only IA-64 and 64-bit TILE, and gone
    #: since 6.11's 64e166099b69).
    relative_base_phys: int | None = None
    #: Which kallsyms symbol names this array: `_OFFSETS_SYMBOL` for the
    #: base-relative layout the kernel gained in 4.6, `_ADDRESSES_SYMBOL` for
    #: the absolute one it had before. The two never coexist.
    table_symbol: str | None = None
    #: Virtual address of `kallsyms_offsets` itself, on the self-relative
    #: layout only. Each entry there is its distance from its own slot, so this
    #: is the number the whole table is expressed against.
    offsets_va: int | None = None
    #: Which physical shape the array had. Undefaulted (keyword-only), because
    #: no shape is right often enough to be a default.
    container: ContainerShape = field(kw_only=True)


#: What every address-table reader returns: the decoded address array together
#: with the `ResolvedBase` it was read against.
AddressTableReading = tuple[list[int], ResolvedBase]


@dataclass(frozen=True)
class MarkersReading:
    """What one backward walk over `kallsyms_markers` found.

    `gap` is the alignment padding between the end of the array and
    `kallsyms_token_table`, and `elem_size` the element width the walk
    matched: PTR-sized on kernels up to 4.19, u32 from 4.20 (commit
    80ffbaa5b1bd, "kallsyms: reduce size by ~50%"). Turning `count` back into
    the physical offset of `kallsyms_markers` needs all three.
    """

    count: int
    gap: int = 0
    elem_size: int = 4


@dataclass(frozen=True)
class TableAnchors:
    """Physical dump offsets of the kallsyms tables one decode actually read.

    Expanding a single symbol name requires locating every one of these.
    A field is None exactly when that table was never located -- never zero as
    a stand-in, because offset 0 is a legal dump offset.
    """

    num_syms: int | None = None
    names: int | None = None
    markers: int | None = None
    token_table: int | None = None
    token_index: int | None = None
    #: The symbol-address array as `(kallsyms symbol name, physical offset)`.
    #: The name is `_OFFSETS_SYMBOL` on a kernel built with
    #: CONFIG_KALLSYMS_BASE_RELATIVE (4.6+), which also has `relative_base`,
    #: and `_ADDRESSES_SYMBOL` on an older one, which does not.
    address_table: tuple[str, int] | None = None
    relative_base: int | None = None
    #: Entries this decode expanded. `kallsyms_anchors` compares it against
    #: the count the kernel stored at `num_syms` and publishes nothing unless
    #: the two agree -- a completeness gate on the decode, not by itself a
    #: confirmation of where `num_syms` is.
    decoded_entries: int = 0

    def as_symbol_offsets(self) -> dict[str, int]:
        """Map ``kallsyms_*`` symbol name to physical offset, omitting misses."""
        located: dict[str, int | None] = {
            "kallsyms_num_syms": self.num_syms,
            "kallsyms_names": self.names,
            "kallsyms_markers": self.markers,
            "kallsyms_token_table": self.token_table,
            "kallsyms_token_index": self.token_index,
        }
        if self.address_table is not None:
            located[self.address_table[0]] = self.address_table[1]
        located["kallsyms_relative_base"] = self.relative_base
        return {name: phys for name, phys in located.items() if phys is not None}


class _ContainerArgs(TypedDict):
    """Where the container is and what shape of machine wrote it.

    Every forward reader takes these three, so `_classify_forward_container`
    binds them once. A `TypedDict` so mypy checks the ``**`` unpack against
    each reader's signature.
    """

    offsets_phys: int
    num_syms: int
    arch: ArchDefinition


class _AnchoredContainerArgs(_ContainerArgs):
    """`_ContainerArgs` plus the offsets this decode already located.

    The two 7.0 readers cross-check their arrays against real anchors, so they
    take the decoded names and the `kallsyms_*` offsets as well.
    """

    all_decoded: Sequence[tuple[str, str]]
    anchors_phys: Mapping[str, int]


@dataclass(frozen=True)
class ContainerPlan:
    """Which container follows `kallsyms_token_index`, and how to read it.

    The shape the classifier recognised and the readers it selects, each
    already bound to its own arguments. `shape` is None when nothing was
    recognised: that is the state `forward_scan_fallback` (a base found
    elsewhere) and `forward_inferred_kimage_vaddr` (the base slot holds the
    linker's zero, which `_is_acceptable_base` rejects) serve. `readers` is an
    ordered fallback chain, run until one answers:

    ==============================  ==================  =================================
    what the classifier found       evidence            readers
    ==============================  ==================  =================================
    base word acceptable            single_word         ``(forward,)``
    self-relative bijection proved  bijection           ``(self_relative, forward)``
    forward absolute u32 proved     anchor_agreement    ``(absolute_u32, forward)``
    nothing decided                 None                ``(forward,)``, with `shape` None
    ==============================  ==================  =================================

    `evidence` (see `ClassificationEvidence`) decides downstream whether a
    plan whose readers all declined is worth the candidate.
    """

    shape: ContainerShape | None
    #: What the rung that named `shape` had to prove. None exactly when
    #: `shape` is None.
    evidence: ClassificationEvidence | None = None
    #: Zero-argument: each reader is bound to its parameters via `partial`.
    readers: tuple[Callable[[], AddressTableReading | None], ...] = ()

    def __post_init__(self) -> None:
        """Refuse a backward shape, or a shape without evidence (or vice versa)."""
        if self.shape is not None and not _shape_is_forward(self.shape):
            raise ValueError(
                f"ContainerPlan describes the forward container only, "
                f"but was given the backward shape {self.shape!r}"
            )
        if (self.shape is None) != (self.evidence is None):
            raise ValueError(
                f"a shape and the evidence that earned it are one decision: "
                f"got shape={self.shape!r}, evidence={self.evidence!r}"
            )

    def read(self) -> AddressTableReading | None:
        """Run the chosen readers in order; the first to answer wins."""
        for reader in self.readers:
            reading = reader()
            if reading is not None:
                return reading
        return None


@dataclass(frozen=True)
class _BackwardWindow:
    """The pre-`num_syms` bytes a caller already holds, when it holds them.

    The backward-scan path already has the buffer it found the candidate in;
    the direct-`num_syms` path has none and must read. Reusing the buffer
    avoids re-reading it, and an in-memory buffer cannot raise a read error.
    """

    data: bytes
    num_syms_offset: int
    data_phys: int


@dataclass(frozen=True)
class _RelativeTableSite:
    """Where a backward base-relative offsets table would sit in a buffer."""

    data: bytes
    table_start: int
    rb_offset: int
    data_phys: int
    num_syms: int
    endian: str

    def resolved_base(self, base: int, how: str, kind: BaseFrame) -> ResolvedBase:
        """The provenance of this table resolved against *base*."""
        return ResolvedBase(
            base,
            how,
            kind,
            table_phys=self.data_phys + self.table_start,
            relative_base_phys=self.data_phys + self.rb_offset,
            table_symbol=_OFFSETS_SYMBOL,
            container=CONTAINER_BACKWARD_BASE_RELATIVE,
        )


@dataclass(frozen=True)
class _AbsoluteLayout:
    """One absolute backward-table word layout: struct code, size and labels."""

    code: str
    size: int
    how: str
    container: ContainerShape


_BACKWARD_ABSOLUTE_U64 = _AbsoluteLayout(
    "Q", 8, "backward_absolute_u64", CONTAINER_BACKWARD_ABSOLUTE_U64
)
_BACKWARD_ABSOLUTE_U32 = _AbsoluteLayout(
    "I", 4, "backward_absolute_u32", CONTAINER_BACKWARD_ABSOLUTE_U32
)


@dataclass(frozen=True)
class _ForwardBaseFind:
    """The `kallsyms_relative_base` one forward-table strategy found.

    `offset` is where in the forward buffer the word was read; alignment
    padding makes it non-derivable from `num_syms` on a 64-bit kernel with an
    odd symbol count. The `ResolvedBase` is built only once the table has
    passed every validation gate.
    """

    value: int
    offset: int
    num_syms: int
    strategy: str
    frame: BaseFrame = "runtime"

    def resolved_base(self, offsets_phys: int) -> ResolvedBase:
        """The provenance of a forward table at *offsets_phys* based on this find."""
        return ResolvedBase(
            self.value,
            self.strategy,
            self.frame,
            table_phys=offsets_phys,
            relative_base_phys=offsets_phys + self.offset,
            table_symbol=_OFFSETS_SYMBOL,
            container=CONTAINER_FORWARD_BASE_RELATIVE,
        )


@dataclass(frozen=True)
class _BackwardSweep:
    """The bytes the backward num_syms sweep read, and their u32 reading.

    Read once per decode and shared by both of its num_syms ranges, so the
    8 MB window is neither re-read nor re-unpacked when the marker-constrained
    range comes up empty. `values` holds every whole u32 from `aligned_start`
    on, in order.
    """

    data: bytes
    data_phys: int
    aligned_start: int
    values: tuple[int, ...]


@dataclass(frozen=True)
class _TableSite:
    """What one decode learned about a token table before reading names.

    Where its token table and index are, the tokens it expands names with, and
    what the markers walk below it found. Built once per decode by
    `KallsymsScanner._table_site`.
    """

    token_table_phys: int
    token_index_phys: int
    tokens: list[str]
    markers: MarkersReading
    #: ``markers[1]``, the kernel's own byte offset of symbol 256, or None.
    first_block: int | None
    endian: str

    @property
    def markers_estimated_num_syms(self) -> int:
        """``markers.count * 256``, or 0 when no markers array was found."""
        return self.markers.count * 256 if self.markers.count > 0 else 0


@dataclass(frozen=True)
class _CandidateTable:
    """One num_syms candidate whose names decoded: where, and what they were."""

    num_syms: int
    num_syms_phys: int
    names_phys: int
    all_decoded: list[tuple[str, str]]


#: What `_emit_under_regime` returns: symbols, their type letters, and the
#: ``text_only`` fallback flag.
_EmittedSymbols = tuple[dict[str, int], dict[str, str], "bool | None"]


@dataclass(frozen=True)
class DecodedTable:
    """One decoded kallsyms table.

    `symbol_types` carries each emitted symbol's kallsyms type letter, which
    lets consumers such as `find_layout_anomalies` tell image addresses from
    per-CPU offsets.
    """

    symbols: dict[str, int]
    symbol_types: dict[str, str]
    #: None when the decode resolved no base; `_build_kallsyms_result` then
    #: reports the provenance as "unknown".
    base: ResolvedBase | None
    #: Where in the dump each table this decode read was found.
    anchors: TableAnchors = TableAnchors()
    #: Under the simulated ``text_only`` kallsyms regime, whether a text range
    #: fell back to type letters (`text_only_view`). None under ``full``.
    text_range_fallback: bool | None = None


#: Memo for `_try_decode_symbols`, keyed by `(token_table_phys,
#: allow_inferred_base, kallsyms_regime)`. The value is the whole `DecodedTable`
#: (or None), so a hit reports its own decode's base; the flag is in the key so
#: `_scan`'s second pass reuses the first pass's refusals. Each entry also
#: records whether its decode asked `_may_infer_base`, so a hit can replay it.
_DecodeKey = tuple[int, bool, KallsymsRegime]
_DecodeCache = dict[_DecodeKey, "tuple[DecodedTable | None, bool]"]


# Known kernel symbol names for validation, matched against the first 1000
# decoded names. `kallsyms_token_table` and `kallsyms_num_syms` never fire
# (they sit in `.rodata`, far above the first 1000 addresses, or are excluded
# by `scripts/kallsyms.c`); they stay because the set is scored by count and
# removing them would tighten the `known_found` gate.
_KNOWN_KERNEL_SYMBOLS = frozenset(
    {
        "startup_64",
        "_start",
        "start_kernel",
        "__init_begin",
        "kallsyms_token_table",
        "kallsyms_num_syms",
        "init_task",
        "swapper_pg_dir",
        "linux_banner",
        "_text",
        "_stext",
        "_etext",
    }
)

# Kernel virtual address lower bounds per pointer size, used for absolute
# address format detection when no arch is available.  These are
# conservative: any kernel VA should be above these thresholds.
# When an ArchDefinition is available, prefer arch.kernel_text_vaddr_range.
_KERNEL_VA_MIN_64 = 0xFFFF_0000_0000_0000
_KERNEL_VA_MIN_32 = 0xC000_0000

# Lookup table for fast printable ASCII validation (bytes.translate).
# Non-printable bytes (outside 0x20–0x7E) are mapped to None (deleted).
# If translate(data) is shorter than data, non-printable bytes were found.
_NON_PRINTABLE = bytes(b for b in range(256) if b < 32 or b > 126)

# Markers validation bounds (per 256-symbol block)
#: Symbols per `kallsyms_markers` entry. ``write_src`` in ``scripts/kallsyms.c``
#: records the running byte offset into ``kallsyms_names`` once every 256
#: symbols, so the array holds ``markers_cnt = ceil(num_syms / 256)`` entries
#: and ``markers[i]`` is the offset of symbol ``i * 256``.
_MARKER_BLOCK = 256
_MIN_MARKER_DIFF = 0x100  # min compressed names per 256 symbols
_MAX_MARKER_DIFF = 0x10_0000  # max compressed names per 256 symbols
_MAX_MARKER_VALUE = 100_000_000
#: How far below `kallsyms_token_table` the markers walk reads on its first
#: attempt. Enough for the >90 % of kernels whose `kallsyms_markers` sits
#: adjacent to the token table, and cheap.
_MARKERS_WINDOW = 262_144
#: The retry window. On 6.2 and 6.3 (`60443c88f3a8`; 6.4's `404bad70fcf7`
#: moved it last) `kallsyms_seqs_of_names` (``3 * num_syms`` bytes) sits
#: between `kallsyms_markers` and `kallsyms_token_table`, so the walk back
#: grows by ~3.016 bytes per symbol and `_MARKERS_WINDOW` stops reaching the
#: markers at about 86,900 symbols. This bound covers 650,000 symbols and is
#: read only when the narrow window failed.
_MARKERS_WINDOW_WIDE = 2_097_152
_MIN_NUM_SYMS_SCAN = 10_000  # min symbols for forward scan validation
#: Largest magnitude an i32 ``kallsyms_offsets`` entry may have. Not derived; the widest
#: ``_end - _text`` seen is 60.2 MiB on x86_64 (measurement ``image_span``).
_MAX_RELATIVE_OFFSET = 0x1000_0000  # 256 MB

#: Width of one `kallsyms_seqs_of_names` entry. The array is `3 * num_syms`
#: bytes of *big-endian* 24-bit indices regardless of the kernel's own byte
#: order -- `get_symbol_seq` in kernel/kallsyms.c builds each value with
#: `seq = (seq << 8) | byte` over three bytes.
_SEQS_OF_NAMES_ELEM = 3

#: Entries of `kallsyms_seqs_of_names` read for the cheap accept/reject gate.
#: A base-relative container has a pointer-sized kernel VA where this array
#: would start, whose leading three bytes read 0xFFFFFF -- larger than any real
#: `num_syms` -- so the wrong container is rejected on the very first entry and
#: this sample only ever bounds the cost of confirming a right one.
_SEQS_SAMPLE = 4096

#: Offset added to a candidate link base before asking `resolve_kimage` what
#: slide it implies, so the answer can be inverted into "the VA this symbol has
#: at zero slide". A probe at the base itself reads as a negative shift for
#: `_stext` on AArch64 (64 KiB `_TEXT_OFFSET` after `_text`), which every
#: `resolve_kaslr` rejects. 16 MiB clears that gap and is a multiple of every
#: modelled `kaslr_alignment`, so it perturbs the reading by exactly itself.
_ZERO_SHIFT_PROBE = 0x100_0000

#: Plausible span between the lowest and highest address a kernel image's
#: kallsyms table names. Below the floor the candidate is too small to be a
#: kernel; above the ceiling the offsets are not describing one image. Neither
#: bound is derived; the widest ``_end - _text`` seen is 60.2 MiB on x86_64
#: (measurement ``image_span``).
_MIN_IMAGE_SPAN = 1 << 20
_MAX_IMAGE_SPAN = 1 << 30

#: Anchor symbols for a self-relative table, best first. `_text` is preferred
#: because it is the link base on every architecture, while `_stext` is offset
#: from it by `_TEXT_OFFSET` on AArch64 (64 KiB) and by 0x10e8 on 2.6.26 i386.
#: On x86_64 the two are the same address, so either resolves.
_SELF_RELATIVE_ANCHOR_NAMES = ("_text", "_stext")

#: kallsyms type letters for a text symbol. A set, because membership in the
#: string `"Tt"` also accepts the empty string.
_TEXT_SYMBOL_TYPES = frozenset("Tt")

#: Byte offsets from `kallsyms_num_syms` at which `kallsyms_names` can begin.
#: The count is a u32, and the linker script `.balign 8`s the names on some
#: builds and not on others -- Linux 7.0 x86_64 puts them immediately at +4.
#: Widest first, which decides a tie in `_choose_names_start`'s fallback; with
#: markers the choice is exact.
_NAMES_START_CANDIDATES = (8, 4)

#: Cap on raw `token_index` sweep matches kept per region. It bounds a
#: prefilter, not an answer: every hit is still put to `is_valid_token_index`.
#: Sized above the worst whole-image match count seen (a non-Linux image), so
#: it does not truncate a real sweep.
_TOKEN_INDEX_SWEEP_CAP = 1 << 17
#: Entries inspected when deciding whether an offsets array uses the
#: ABSOLUTE_PERCPU signed encoding. One negative entry is proof, and
#: `ALL=n` tables are negative from index 0, so a head window suffices.
_PERCPU_DETECT_SAMPLE = 500

# Token-length bound of `_reconstruct_token_table_backward`'s NUL search;
# see `KALLSYMS_MAX_TOKEN_LEN` in `core.constants`.
_MAX_TOKEN_BYTE_LEN: int = KALLSYMS_MAX_TOKEN_LEN
# Widest alignment padding tried between a token table's end and its index.
_MAX_TOKEN_TABLE_GAP: int = 15
# Fraction of `token_index` steps a reconstructed token table must explain
# (``values[i+1] - values[i] == len(token_i) + 1``) to be accepted. Real
# tables explain all 255 (the kernel writes them back to back, with no suffix
# sharing); the slack is for capture damage, see
# `KallsymsScanner._token_steps_agree`.
_MIN_TOKEN_STEP_AGREEMENT: float = 0.9

# Slow-path chunking for _search_region. The advance STEP is a positive
# constant independent of the region span, so progress is guaranteed for any
# span. Each chunk over-reads by _SLOW_PATH_OVERLAP_BYTES so a token_table
# plus its 512-byte token_index is never split at a chunk boundary.
_SLOW_PATH_CHUNK_BYTES: int = 4 * 1024 * 1024
_SLOW_PATH_OVERLAP_BYTES: int = 8192
_SLOW_PATH_STEP_BYTES: int = _SLOW_PATH_CHUNK_BYTES - _SLOW_PATH_OVERLAP_BYTES

#: Granularity of the slow path's candidate pre-filter, in bytes. Any value at
#: or above the widest possible token table works; 4 KB is the smallest such
#: value that is also a page, which keeps a tile boundary aligned with the
#: zero-page runs the filter is most effective against.
_CANDIDATE_TILE_BYTES: int = 4096

#: Matches one printable-ASCII byte. A token table opens with a non-empty
#: token, so its first byte is printable -- the half of the pre-filter that
#: rejects a zero page, which the NUL-density half admits.
_PRINTABLE_BYTE = _re.compile(rb"[\x20-\x7e]")

# Kernel-sized num_symbols sanity gate (analogue of KERNEL_BTF_MIN_TOTAL_SIZE).
# Production kernels export 80k-300k symbols; well below 10k is almost
# certainly a false positive (partial decode, page-cache fragment). Gates the
# early exit in _scan() so a low-quality candidate inside a banner radius
# cannot suppress the broader fallback search.
_MIN_KERNEL_NUM_SYMBOLS = 10_000

#: How many *implausible* `kallsyms_num_syms` candidates the backward sweep
#: tries; candidates whose `kallsyms_relative_base` slot is plausible are not
#: bounded (see `_relative_base_slot_plausible`). On a 7.0 self-relative table,
#: which has no base word, the right candidate is implausible by that test and
#: was found at rank 12 of its partition, so the partition cannot be dropped;
#: 256 leaves ~20x headroom while keeping the worst case independent of the
#: window size.
_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES = 256

#: `KSYM_NAME_LEN` (include/linux/kallsyms.h): 128 before 6.1, 512 from 6.1.
#: A `kallsyms_names` entry stores the *compressed* token count, which is at
#: most the decoded length, so this bounds both. Anything larger is not a
#: symbol -- it is the ULEB128 branch reading machine code as a length.
#: Zero margin: if a future kernel raises `KSYM_NAME_LEN`, over-long entries
#: are silently dropped (a short or missing table, never a loud failure), so
#: raise this constant alongside the kernel.
_MAX_KALLSYMS_NAME_LEN = 512

#: Largest shift `_read_name_length` will consume a ULEB128 continuation byte
#: at. This bounds the *encoding* length, so a run of continuation bytes in
#: non-name data (an 0xFF page) cannot grow a bignum across the whole buffer
#: before `_MAX_KALLSYMS_NAME_LEN` can be applied. A real entry needs at most
#: two length bytes.
_MAX_ULEB128_SHIFT = 14

# Graduated radius search around each hint (banner or BTF). Banner, BTF,
# and kallsyms all live in .rodata — typically within single-digit MB
# of each other — but on ARM64 the canonical .rodata copy may be far
# from non-canonical banner copies (printk ringbuffer, page cache), so
# we widen progressively until a kernel-sized table appears. The largest
# banner-to-kallsyms distance seen is 6.6 MiB on x86_64 (measurement
# ``banner_to_kallsyms``).
_HINT_RADII: list[int] = [
    4 * 1024 * 1024,  # 4 MB  — typical .rodata span
    16 * 1024 * 1024,  # 16 MB — generous .rodata + padding
    64 * 1024 * 1024,  # 64 MB — wide .rodata + adjacent init/kallsyms
]


def hint_visit_order(hints: Sequence[int], anchor: int | None) -> list[int]:
    """The order Phase 1 visits its hints in: nearest *anchor* first.

    Without an anchor this is ascending physical address. An anchor is the
    running kernel's banner, picked by its vmcoreinfo note out of several
    releases. Ties keep ascending address, so the order stays deterministic.
    """
    unique = sorted(set(hints))
    if anchor is None:
        return unique
    return sorted(unique, key=lambda hint: abs(hint - anchor))


def _first_per_offset(results: Sequence[ScanResult]) -> list[ScanResult]:
    """*results* with every later hit at an already-seen offset dropped."""
    seen: set[int] = set()
    unique: list[ScanResult] = []
    for result in results:
        if result.offset not in seen:
            seen.add(result.offset)
            unique.append(result)
    return unique


def _has_kernel_sized_kallsyms(results: list[ScanResult]) -> bool:
    """True if any result decoded at least _MIN_KERNEL_NUM_SYMBOLS symbols."""
    return has_min_metadata_value(results, "num_symbols", _MIN_KERNEL_NUM_SYMBOLS)


def _padded_token_table(tokens: list[str]) -> list[str]:
    """*tokens* extended with ``"?"`` up to one entry per byte value.

    A compressed byte at or past ``len(tokens)`` decodes as ``"?"``, so
    padding once lets each name decode by plain indexing.
    """
    return tokens + ["?"] * (KALLSYMS_TOKEN_COUNT - len(tokens))


def _kernel_va_min(arch: ArchDefinition) -> int:
    """Return the minimum valid kernel VA for the given architecture."""
    return arch.kernel_text_vaddr_range[0]


def _anchor_implications(
    values: Sequence[int],
    all_decoded: Sequence[tuple[str, str]],
    anchors_phys: Mapping[str, int],
) -> list[tuple[str, int]]:
    """``(name, values[i] - anchor_phys)`` for each decoded anchor name, in table order.

    Walks `all_decoded` rather than a name-keyed dict, so a name appearing
    twice contributes twice; entries past the end of *values* are ignored.
    """
    implications: list[tuple[str, int]] = []
    for index, (_, name) in enumerate(all_decoded):
        if index >= len(values):
            break
        anchor_phys = anchors_phys.get(name)
        if anchor_phys is not None:
            implications.append((name, values[index] - anchor_phys))
    return implications


def _has_symbol_alphabet(tokens: Sequence[str]) -> bool:
    """Whether *tokens* hold the ``_`` and lowercase letters every real table has."""
    all_chars = "".join(tokens)
    return "_" in all_chars and any(c.islower() for c in all_chars)


def _all_ones(pointer_size: int) -> int:
    """Return the all-ones value for the given pointer size (implausible VA)."""
    return (1 << (pointer_size * 8)) - 1


def _align_up(value: int, to: int) -> int:
    """Round *value* up to the next multiple of *to*."""
    return ((value + to - 1) // to) * to


# Symbol type chars for global/exported symbols only
_EMIT_SYMBOL_TYPES = frozenset("TDBRAW")

# Safety net: always emit Vol3-required symbols regardless of type
_VOL3_REQUIRED_SET = frozenset(VOL3_REQUIRED_SYMBOLS)

# Compiler-generated junk patterns to exclude
_JUNK_SYMBOL_RE = _re.compile(
    r"^\.L"  # GCC local labels: .LC0, .L1, .LANCHOR0
    r"|^\.E_"  # GCC exception labels
    r"|^__pfx_"  # x86 prefix padding (kernel 6.2+)
    r"|^__cfi_"  # CFI jump table entries
    r"|^\$[a-z]$"  # ARM mapping symbols: $a, $d, $t, $x
    r"|^[0-9]+$"  # Purely numeric (debug artifacts)
    r"|^.?$"  # Empty or single-char names
)


def _should_emit_symbol(sym_type: str, sym_name: str) -> bool:
    """Return True if a kallsyms symbol should appear in ISF output."""
    if sym_name in _VOL3_REQUIRED_SET:
        return True
    if sym_type.upper() not in _EMIT_SYMBOL_TYPES:
        return False
    return not _JUNK_SYMBOL_RE.search(sym_name)


#: Kallsyms type letters that mark a symbol as global rather than file-static.
#: Not `str.isupper()`: `A` (absolute) says nothing about linkage -- an `A`
#: instance can hold a per-CPU offset (`cleanup_list` decodes as `A` and `b`).
#: `W` is left out because kallsyms emits no lowercase `w`, so preferring it
#: never decides a duplicate. Deliberately not derived from
#: `_EMIT_SYMBOL_TYPES` (`TDBRAW`, case-insensitive); `TestGlobalTypeLetterSet`
#: pins the difference.
_GLOBAL_SYMBOL_TYPES = frozenset("TDBR")


def _replaces_duplicate(incumbent: tuple[str, int], challenger: tuple[str, int]) -> bool:
    """Whether *challenger* should displace *incumbent* for the same name.

    Each argument is ``(kallsyms type letter, address)``.

    Two rules, in order. Prefer the global over the file-static: when exactly
    one of the pair carries a `TDBR` letter, that one is the symbol the name
    refers to. Otherwise take the highest address -- a convention, since two
    file-statics of one name cannot be told apart (dwarf2json's ISF collapses
    them too). Addresses are compared rather than trusting the table's
    ascending order.
    """
    incumbent_type, incumbent_addr = incumbent
    challenger_type, challenger_addr = challenger
    incumbent_global = incumbent_type in _GLOBAL_SYMBOL_TYPES
    challenger_global = challenger_type in _GLOBAL_SYMBOL_TYPES
    if incumbent_global != challenger_global:
        return challenger_global
    return challenger_addr > incumbent_addr


def _emit_decoded_symbols(
    all_decoded: Sequence[tuple[str, str]], addresses: Sequence[int]
) -> tuple[dict[str, int], dict[str, str]]:
    """Pair each emitted symbol with its address and its kallsyms type letter.

    The letter lets `core.symbol_invariants` tell an image address from a
    per-CPU offset. A name decoded more than once keeps the instance
    `_replaces_duplicate` prefers.
    """
    symbols: dict[str, int] = {}
    symbol_types: dict[str, str] = {}
    for idx, (sym_type, sym_name) in enumerate(all_decoded):
        if not sym_name or idx >= len(addresses) or addresses[idx] == 0:
            continue
        if not _should_emit_symbol(sym_type, sym_name):
            continue
        if sym_name not in symbols or _replaces_duplicate(
            (symbol_types[sym_name], symbols[sym_name]),
            (sym_type, addresses[idx]),
        ):
            symbols[sym_name] = addresses[idx]
            symbol_types[sym_name] = sym_type
    return symbols, symbol_types


def _emit_under_regime(
    all_decoded: Sequence[tuple[str, str]],
    addresses: Sequence[int],
    regime: KallsymsRegime,
) -> tuple[dict[str, int], dict[str, str], bool | None]:
    """`_emit_decoded_symbols` over the instances *regime* lets the table hold.

    Under ``text_only`` the instances are first cut to what a
    ``CONFIG_KALLSYMS_ALL=n`` build would store (`text_only_view`), before the
    emit filter and duplicate policy could favour a data instance. The third
    element is the view's `fallback_used` under ``text_only``, else None.
    """
    text_range_fallback: bool | None = None
    if regime == "text_only":
        view = text_only_view(all_decoded, addresses)
        all_decoded, addresses = view.decoded, view.addresses
        text_range_fallback = view.fallback_used
    symbols, symbol_types = _emit_decoded_symbols(all_decoded, addresses)
    return symbols, symbol_types, text_range_fallback


class KallsymsScanner(Scanner):
    """Find and decode kernel symbol tables from memory dumps."""

    def __init__(
        self,
        banner_phys_hints: Sequence[int] | None = None,
        btf_phys_hints: Sequence[BTFHint] | None = None,
        kernel_version: str | None = None,
        *,
        running_kernel: RunningKernelNote | None = None,
        running_anchor_phys: int | None = None,
        vmcoreinfo_note: RunningKernelNote | None = None,
        vmcoreinfo_directed: bool = True,
    ) -> None:
        """Record the search's anchors and the state its two passes share.

        *banner_phys_hints* are unranked (no signal separates banner copies);
        *btf_phys_hints* are ranked and capped by `_ranked_btf_hints`.
        *kernel_version* chooses between link bases no address test can
        separate ("" means unavailable). *running_kernel* is the running
        kernel's vmcoreinfo note: a table it contradicts belongs to another
        image and may neither end the search nor outrank an uncontradicted
        table. *running_anchor_phys* is that kernel's banner, visited first by
        `hint_visit_order`. *vmcoreinfo_note* (default *running_kernel*) only
        points `_scan_vmcoreinfo_directed` at tables; *vmcoreinfo_directed*
        False forces the search.

        Per-pass state: `_allow_inferred_base` is toggled by `_scan_by_search`
        between its strict and last-resort passes; `_decode_attempts` and
        `_base_inference_requests` let `_first_pass_is_final` skip a second
        pass that could only repeat the first. `_decoded_symbols_cache` lives
        for the scanner's lifetime (see `_DecodeCache`).
        """
        self._banner_hints = list(banner_phys_hints or [])
        self._btf_hints = self._ranked_btf_hints(btf_phys_hints)
        self._kernel_version = kernel_version or ""
        self._running_kernel = running_kernel
        self._running_anchor_phys = running_anchor_phys
        self._directing_note = vmcoreinfo_note or running_kernel
        self._vmcoreinfo_directed = vmcoreinfo_directed
        self._allow_inferred_base = True
        self._decoded_symbols_cache: _DecodeCache = {}
        self._decode_attempts = 0
        self._base_inference_requests = 0

    @staticmethod
    def _ranked_btf_hints(btf_phys_hints: Sequence[BTFHint] | None) -> list[int]:
        """BTF anchor offsets, kernel-sized first, capped at `MAX_BTF_HINTS`.

        Each hint multiplies the radius search, and a small program BTF is a
        useless kallsyms anchor, so kernel-sized blobs go first; the stable sort
        keeps the caller's order within each group.
        """
        return [
            hint.offset
            for hint in sorted(
                btf_phys_hints or [],
                key=lambda hint: hint.total_size < KERNEL_BTF_MIN_TOTAL_SIZE,
            )
        ][:MAX_BTF_HINTS]

    @property
    def name(self) -> str:
        return "kallsyms"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.PRIMARY

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """The table the running kernel's note locates, else the searched one.

        The note-directed table is accepted only on the terms
        `_scan_vmcoreinfo_directed` states; any refusal falls back to
        `_scan_by_search`, untouched, and the refusal is recorded on every
        result under `TABLE_PROVENANCE_KEY`.

        Under the simulated CONFIG_KALLSYMS=n regime (``none``) there is no
        table to direct to or to find, so neither path runs and no provenance
        is recorded.
        """
        if arch is None:
            return []
        if config.kallsyms_regime == "none":
            logger.info("Kallsyms regime 'none': table treated as absent")
            return []
        directed = self._directed_or_refusal(dump, arch, config, deadline)
        if isinstance(directed, ScanResult):
            return [self._with_directed_provenance(directed)]
        logger.info("Kallsyms vmcoreinfo-directed path declined: %s", directed)
        results = self._scan_by_search(dump, arch, config, deadline)
        for result in results:
            result.metadata[TABLE_PROVENANCE_KEY] = provenance(PATH_SCAN, directed)
        return results

    @staticmethod
    def _with_directed_provenance(directed: ScanResult) -> ScanResult:
        """*directed*, logged and stamped as located through the note."""
        logger.info(
            "Kallsyms table at %#x located through the vmcoreinfo note",
            directed.offset,
        )
        directed.metadata[TABLE_PROVENANCE_KEY] = provenance(PATH_VMCOREINFO_DIRECTED, None)
        return directed

    def _directed_or_refusal(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> ScanResult | str:
        """`_scan_vmcoreinfo_directed`, or the reason it was not attempted."""
        if not self._vmcoreinfo_directed:
            return "disabled"
        if self._directing_note is None:
            return "no running-kernel vmcoreinfo note"
        try:
            return self._scan_vmcoreinfo_directed(
                dump, arch, config, self._directing_note, deadline
            )
        except (OutOfBoundsError, OSError, struct.error) as exc:
            return f"note-located tables unreadable ({exc})"

    def _scan_vmcoreinfo_directed(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        note: RunningKernelNote,
        deadline: Deadline | None,
    ) -> ScanResult | str:
        """Decode the table the note locates, or say why it may not stand.

        The token table and index come from the note; everything after that is
        the search path's own decode (`_try_decode_symbols`), run in its first,
        no-inferred-base pass. The table is accepted only if every
        ``kallsyms_*`` table the decode located sits where the note says, its
        ``_stext`` is the note's, and it is decisive by the search's own test.
        """
        location = locate_tables_from_note(note, arch)
        if isinstance(location, str):
            return location
        tokens = self._read_directed_tokens(dump, location, arch)
        if isinstance(tokens, str):
            return tokens
        self._allow_inferred_base = False
        decoded = self._try_decode_symbols(
            dump,
            location.token_table,
            tokens,
            arch,
            config,
            token_index_phys=location.token_index,
            deadline=deadline,
        )
        if decoded is None or not decoded.symbols:
            return "decoder declined the note-located table"
        refusal = self._note_disagreement(note, location, decoded)
        if refusal is not None:
            return refusal
        return self._directed_result(location, decoded)

    @staticmethod
    def _note_disagreement(
        note: RunningKernelNote, location: NoteTableLocation, decoded: DecodedTable
    ) -> str | None:
        """Why *decoded* is not the table *note* locates, or None if it is.

        Every ``kallsyms_*`` table the decode located must sit where the note
        says, and its ``_stext`` must be the note's.
        """
        return anchor_disagreement(
            location.expected_phys, decoded.anchors.as_symbol_offsets()
        ) or stext_disagreement(note, decoded.symbols, decoded.base.frame if decoded.base else None)

    def _directed_result(
        self, location: NoteTableLocation, decoded: DecodedTable
    ) -> ScanResult | str:
        """*decoded* as a scan result, if the search would also stop on it."""
        result = self._build_kallsyms_result(
            location.token_table,
            decoded,
            ["vmcoreinfo_directed", "token_index_valid"],
        )
        self._record_running_kernel_verdict(result)
        if not self._is_decisive(result):
            return "note-located table is not decisive"
        return result

    def _read_directed_tokens(
        self, dump: MemoryDump, location: NoteTableLocation, arch: ArchDefinition
    ) -> list[str] | str:
        """The 256 tokens between the note's token table and index, or why not.

        Held to the search path's own tests: the index must pass
        `_is_valid_token_index_fast`, and the tokens `_read_tokens_at` and
        `_token_steps_agree`.
        """
        idx_data = dump.read(location.token_index, KALLSYMS_TOKEN_INDEX_SIZE)
        valid, values = self._is_valid_token_index_fast(idx_data, 0, arch.endianness.value)
        if not valid:
            return "note-located kallsyms_token_index is not a token index"
        span = location.token_index - location.token_table
        max_span = values[-1] + _MAX_TOKEN_BYTE_LEN + 1 + _MAX_TOKEN_TABLE_GAP
        if not 0 < span <= max_span:
            return "note-located token table and index are not adjacent"
        data = dump.read(location.token_table, span)
        tokens = self._read_tokens_at(data, 0, len(data), values)
        if tokens is None or self._token_steps_agree(tokens, values) is None:
            return "note-located kallsyms_token_table does not decode"
        return tokens

    def _scan_by_search(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """Locate the kallsyms table, preferring a copy that carries its own base.

        A dump often holds the live relocated image and an un-relocated boot copy
        whose `kallsyms_relative_base` may be zero. Without a running-kernel
        anchor, hints are visited in ascending physical order, so the stale copy
        comes first, and rebasing it on a guessed KIMAGE_VADDR would yield a
        shifted table. So the first pass refuses to invent a base; only if it
        finds nothing does the second allow one. A different build's copy can
        still carry a stored base; only the running kernel's note separates those
        (`_contradicts_running_kernel`), and a contradicted table is demoted,
        never discarded.
        """
        self._allow_inferred_base = False
        results = self._scan_for_table(dump, arch, config, deadline)
        if self._first_pass_is_final(results):
            return results
        logger.debug(
            "No uncontradicted table with a stored relative_base; retrying with inferred bases"
        )
        self._allow_inferred_base = True
        retried = self._scan_for_table(dump, arch, config, deadline)
        return self._ranked([*retried, *results])

    def _first_pass_is_final(self, results: list[ScanResult]) -> bool:
        """Whether `_scan_by_search` may stop after its strict first pass.

        A kernel-sized table the running kernel's note does not contradict ends
        the scan. The second pass only changes `_allow_inferred_base`, so if no
        candidate reached a decode, or no decode reached a base decision
        (`_may_infer_base`), it would repeat the first pass to the same answer --
        on a `CONFIG_KALLSYMS=n` image, a whole blind sweep -- and is skipped.
        """
        if self._has_uncontradicted_kernel_table(results):
            return True
        if self._decode_attempts == 0:
            logger.debug(
                "No candidate table reached a decode; second pass would "
                "repeat the same sweep, skipping it"
            )
            return True
        if self._base_inference_requests == 0:
            logger.debug(
                "No decode reached a base decision; second pass would "
                "reproduce the same failures, skipping it"
            )
            return True
        return False

    def _scan_for_table(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        """One pass of the search: hint radii first, then the arch regions.

        The decode memo is not cleared here: several hints often resolve to the
        same token table, and `_allow_inferred_base` is part of the key, so the
        two passes stay distinct while shared work is paid once. Only the two
        per-pass counters reset.

        A decisive hit in either phase (`_record_and_is_decisive`) ends the
        pass. Results are ranked, since callers take results[0]. Phase 2
        (`_search_fallback_regions`) is skipped only if an uncontradicted
        kernel-sized table exists: a table the running kernel's note
        contradicts must not stop the sweep that could find the running one.
        """
        self._decode_attempts = 0
        self._base_inference_requests = 0
        results: list[ScanResult] = []
        decisive = self._search_hints(dump, arch, config, deadline, results)
        if not decisive and not self._has_uncontradicted_kernel_table(results):
            self._search_fallback_regions(dump, arch, config, deadline, results)
        return self._ranked(results)

    def _search_hints(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
        results: list[ScanResult],
    ) -> bool:
        """Phase 1: graduated-radius search around hints; True if decisive.

        Banner and BTF offsets both anchor into .rodata (BTF is stronger on ARM64,
        where the banner has many copies). The radius loop stops widening once a
        hint yields an uncontradicted kernel-sized table. Known gap: Phase 1
        clips on `physical_ranges`, so on a `p_paddr`-less `/proc/kcore` a BTF
        hint in the vmalloc segment is silently dropped.
        """
        all_hints = hint_visit_order(
            [*self._banner_hints, *self._btf_hints], self._running_anchor_phys
        )
        phys_ranges = dump.format.physical_ranges()
        for radius in _HINT_RADII:
            for hint in all_hints:
                for scan_start, scan_end in self._hint_spans(hint, radius, phys_ranges):
                    result = self._search_region(
                        dump,
                        scan_start,
                        scan_end,
                        arch,
                        config,
                        fast_only=True,
                        deadline=deadline,
                    )
                    if self._record_and_is_decisive(result, results):
                        return True
            if self._has_uncontradicted_kernel_table(results):
                break  # kernel-sized table found at this radius — done
        return False

    @staticmethod
    def _hint_spans(
        hint: int, radius: int, phys_ranges: Sequence[tuple[int, int]]
    ) -> Iterator[tuple[int, int]]:
        """The *radius* window around *hint*, clipped to each physical range.

        Ranges the window does not overlap yield nothing.
        """
        hint_region = ScanRegion(
            start=max(0, hint - radius),
            end=hint + radius,
            alignment=4,
            description=f"hint {radius // (1024 * 1024)}MB around {hint:#x}",
        )
        for range_start, range_end in phys_ranges:
            scan_start = max(hint_region.start, range_start)
            scan_end = min(hint_region.end, range_end)
            if scan_start < scan_end:
                yield scan_start, scan_end

    def _record_and_is_decisive(self, result: ScanResult | None, results: list[ScanResult]) -> bool:
        """Keep *result* (with its verdict) in *results*; True if it is decisive.

        Early exit requires high confidence, a kernel-sized symbol count (so a
        partial-decode false positive cannot block the broader fallback), and
        no contradiction from the running kernel's note (`_is_decisive`).
        """
        if result is None:
            return False
        self._record_running_kernel_verdict(result)
        results.append(result)
        return self._is_decisive(result)

    def _search_fallback_regions(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
        results: list[ScanResult],
    ) -> None:
        """Phase 2: fall back to arch regions with slow path, into *results*.

        The arch regions alone cover only part of readable memory (x86_64's
        windows top out at 0x8000_0000), so `ordered_scan_regions` visits them
        first and then the rest of `readable_ranges`. Stops at the first
        decisive result.
        """
        for region in ordered_scan_regions(
            dump,
            arch.kallsyms_scan_regions,
            "kallsyms fallback: remaining mapped memory",
            alignment=4,
        ):
            result = self._search_region(
                dump,
                region.start,
                region.end,
                arch,
                config,
                deadline=deadline,
            )
            if self._record_and_is_decisive(result, results):
                return

    def _record_running_kernel_verdict(self, result: ScanResult) -> None:
        """Record on *result* whether the running kernel's note contradicts it.

        Computed once per located table (a table found again from a wider
        radius keeps its first verdict). Only a definite contradiction counts
        (`note_agrees_with_table` returns False); no symbol shared with the
        note is not evidence against a table. Without a note nothing is
        recorded.
        """
        note = self._running_kernel
        if note is None or CONTRADICTS_RUNNING_KERNEL_KEY in result.metadata:
            return
        symbols = result.metadata.get("symbols")
        contradicted = isinstance(symbols, dict) and note_agrees_with_table(note, symbols) is False
        result.metadata[CONTRADICTS_RUNNING_KERNEL_KEY] = contradicted
        if contradicted:
            logger.info(
                "Kallsyms table at %#x contradicts the running %s kernel's "
                "vmcoreinfo note; searching on for the running kernel's table",
                result.offset,
                note.osrelease,
            )

    @staticmethod
    def _contradicts_running_kernel(result: ScanResult) -> bool:
        """The verdict `_record_running_kernel_verdict` left on *result*."""
        return result.metadata.get(CONTRADICTS_RUNNING_KERNEL_KEY) is True

    def _is_uncontradicted_kernel_table(self, result: ScanResult) -> bool:
        """A kernel-sized table the running kernel's note does not contradict."""
        return _has_kernel_sized_kallsyms([result]) and not self._contradicts_running_kernel(result)

    def _has_uncontradicted_kernel_table(self, results: list[ScanResult]) -> bool:
        """Whether any of *results* is `_is_uncontradicted_kernel_table`.

        Without a running-kernel note this is `_has_kernel_sized_kallsyms`.
        """
        return any(self._is_uncontradicted_kernel_table(r) for r in results)

    def _is_decisive(self, result: ScanResult) -> bool:
        """Whether *result* may end the search early."""
        return (
            not self._contradicts_running_kernel(result)
            and result.confidence >= 0.6
            and _has_kernel_sized_kallsyms([result])
        )

    def _ranked(self, results: list[ScanResult]) -> list[ScanResult]:
        """The best three: uncontradicted tables first, then by confidence.

        Without a running-kernel note this is a stable confidence sort. A table
        found again from a wider radius or another hint is kept once, so a
        demoted table cannot fill the list with copies of itself.
        """
        unique = _first_per_offset(results)
        unique.sort(
            key=lambda r: (not self._contradicts_running_kernel(r), r.confidence),
            reverse=True,
        )
        return unique[:3]

    def _search_region(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        fast_only: bool = False,
        deadline: Deadline | None = None,
    ) -> ScanResult | None:
        """Search a physical memory region for a token table.

        Fast path: sweep for token_index (fixed 512-byte structure), then
        reconstruct token_table backward. Slow path: overlapping chunk scanning,
        skipped when *fast_only* (banner-hint regions, where it would scan
        unrelated memory).
        """
        result = self._search_token_index_fast(dump, start, end, arch, config, deadline=deadline)
        if result is not None:
            return result

        if fast_only:
            return None

        return self._search_region_slow(dump, start, end, arch, config, deadline=deadline)

    def _search_region_slow(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> ScanResult | None:
        """Fallback: overlapping fixed-step chunk scan over [start, end).

        Advances by the constant _SLOW_PATH_STEP_BYTES, so progress is guaranteed
        for any span. The deadline is checked per chunk, so a limit is honoured to
        within one 4 MB window.
        """
        for offset in range(start, end, _SLOW_PATH_STEP_BYTES):
            if deadline is not None:
                deadline.check("kallsyms slow-path chunk scan")
            data = self._read_slow_chunk(dump, offset, min(_SLOW_PATH_CHUNK_BYTES, end - offset))
            if data is None:
                continue
            result = self._find_token_table_in_chunk(
                data, offset, arch, config, dump, deadline=deadline
            )
            if result is not None:
                return result
        return None

    @staticmethod
    def _read_slow_chunk(dump: MemoryDump, offset: int, read_size: int) -> bytes | None:
        """The slow path's chunk at *offset*, or None (logged) if unmapped."""
        try:
            return dump.read_chunk(offset, read_size)
        except OutOfBoundsError:
            logger.debug(
                "kallsyms slow path: chunk at %#x (+%d) unmapped, skipping",
                offset,
                read_size,
            )
            return None

    def _search_token_index_fast(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> ScanResult | None:
        """Fast path: sweep for token_index, then reconstruct token_table backward.

        The sweep is a prefilter derived from
        `arch.orientation.is_valid_token_index`. The first hit that reconstructs a
        token table and decodes (`_decode_at_token_index`) is the region's answer;
        the deadline is checked per candidate.
        """
        endian = arch.endianness.value
        for phys_offset in self._token_index_sweep(dump, start, end, endian, deadline):
            if deadline is not None:
                deadline.check("kallsyms token-index candidate validation")
            result = self._decode_at_token_index(dump, phys_offset, start, arch, config, deadline)
            if result is not None:
                return result
        return None

    @staticmethod
    def _token_index_sweep(
        dump: MemoryDump,
        start: int,
        end: int,
        endian: str,
        deadline: Deadline | None,
    ) -> list[int]:
        """Raw `kallsyms_token_index` candidates in [start, end), one sweep.

        `token_index_sweep_pattern` constrains the first five entries and is
        built from `is_valid_token_index`'s own bounds, so it never rejects an
        index the predicate would accept.
        """
        pattern = token_index_sweep_pattern(endian)
        if pattern is None:
            return []
        region = ScanRegion(
            start=start,
            end=end,
            alignment=4,
            description="token-index-first scan",
        )
        if deadline is not None:
            deadline.check("kallsyms token-index sweep")
        return dump.scan_regex(pattern, [region], max_results=_TOKEN_INDEX_SWEEP_CAP)

    def _decode_at_token_index(
        self,
        dump: MemoryDump,
        token_index_phys: int,
        start: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> ScanResult | None:
        """Reconstruct the token table before *token_index_phys* and decode it.

        `_reconstruct_token_table_backward` already required the index steps
        to agree with the tokens (`_token_steps_agree`), so no separate
        ``values[1]`` check is needed here.
        """
        located = self._token_table_before_index(
            dump, token_index_phys, start, arch.endianness.value, config
        )
        if located is None:
            return None
        tokens, token_table_phys = located
        logger.info(
            "Fast path: token_index at %#x, token_table at %#x",
            token_index_phys,
            token_table_phys,
        )
        return self._decoded_result(
            dump,
            token_table_phys,
            tokens,
            arch,
            config,
            token_index_phys,
            deadline,
            ["token_index_first", "token_table_backward", "token_index_valid"],
        )

    def _decoded_result(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        tokens: list[str],
        arch: ArchDefinition,
        config: PakunodaConfig,
        token_index_phys: int,
        deadline: Deadline | None,
        evidence: list[str],
    ) -> ScanResult | None:
        """`_try_decode_symbols` at *token_table_phys*, as a result if it decoded."""
        decoded = self._try_decode_symbols(
            dump,
            token_table_phys,
            tokens,
            arch,
            config,
            token_index_phys=token_index_phys,
            deadline=deadline,
        )
        if decoded and decoded.symbols:
            return self._build_kallsyms_result(token_table_phys, decoded, evidence)
        return None

    def _token_table_before_index(
        self,
        dump: MemoryDump,
        token_index_phys: int,
        start: int,
        endian: str,
        config: PakunodaConfig,
    ) -> tuple[list[str], int] | None:
        """``(tokens, token_table_phys)`` read backward from a valid index.

        Table size is approximately values[255] + last_token_len + 1, so the
        read looks back that far plus 64 bytes -- generous: table size plus
        alignment padding -- clipped to the region *start*.
        """
        values = self._read_token_index_values(dump, token_index_phys, endian)
        if values is None:
            return None
        table_read_start = max(start, token_index_phys - (values[255] + 64))
        try:
            table_data = dump.read(table_read_start, token_index_phys - table_read_start)
        except Exception:
            return None
        if len(table_data) < values[255]:
            return None
        tokens, table_start_in_data = self._reconstruct_token_table_backward(
            table_data, len(table_data), values, config
        )
        if tokens is None:
            return None
        return tokens, table_read_start + table_start_in_data

    def _read_token_index_values(
        self, dump: MemoryDump, token_index_phys: int, endian: str
    ) -> list[int] | None:
        """The 256 index values at *token_index_phys*, or None if not an index."""
        try:
            idx_data = dump.read(token_index_phys, KALLSYMS_TOKEN_INDEX_SIZE)
        except Exception:
            return None
        if len(idx_data) < KALLSYMS_TOKEN_INDEX_SIZE:
            return None
        valid, values = self._is_valid_token_index_fast(idx_data, 0, endian)
        return values if valid else None

    def _inferred_base_candidates(self, arch: ArchDefinition) -> tuple[int, ...]:
        """Link bases admissible as an *inferred* `relative_base`, best first.

        Arches that model `KIMAGE_VADDR` give the release-gated subset
        (`select_kimage_vaddr_candidates`), which may be empty when the release is
        undecidable; others give `default_kernel_base`.
        """
        if not arch.kimage_vaddr_candidates:
            return (arch.default_kernel_base,)
        return arch.select_kimage_vaddr_candidates(self._kernel_version)

    @staticmethod
    def _is_acceptable_base(base: int, arch: ArchDefinition) -> bool:
        """Return True if *base* can be this architecture's `relative_base`.

        The kernel-VA floor alone is too weak on ARM64, where every link base
        clears it; `is_plausible_relative_base` adds that the base is at or above
        a known link base by a whole number of KASLR granules.
        """
        if base < _kernel_va_min(arch) or base == _all_ones(arch.pointer_size):
            return False
        return is_plausible_relative_base(base, arch)

    def _build_kallsyms_result(
        self,
        offset: int,
        decoded: DecodedTable,
        base_evidence: list[str],
    ) -> ScanResult:
        """Build a ScanResult with standard confidence scoring.

        *decoded* comes from the decode that produced the table, so the
        provenance reported here always describes this table.
        """
        symbols = decoded.symbols
        vol3_found = sum(1 for s in symbols if s in VOL3_REQUIRED_SYMBOLS)
        evidence = list(base_evidence)
        evidence.append("symbols_decoded")
        if vol3_found >= 2:
            evidence.append("vol3_symbols_found")
        confidence = min(0.5 + min(vol3_found * 0.05, 0.4), 0.95)
        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            artifact_type="kallsyms",
            metadata=self._result_metadata(decoded, vol3_found),
        )

    def _result_metadata(self, decoded: DecodedTable, vol3_found: int) -> dict[str, Any]:
        """The kallsyms `ScanResult.metadata` for *decoded*, in published order.

        ``symbol_types`` lets `core.symbol_invariants` classify per-CPU offsets;
        ``base_kernel_version`` is the release the base gate saw; `ANCHOR_PHYS_KEY`
        locates each kallsyms table; `DECODED_ENTRIES_KEY` counts every expanded
        entry, unlike the filtered ``num_symbols``.
        """
        metadata: dict[str, Any] = {
            "num_symbols": len(decoded.symbols),
            "vol3_symbols_found": vol3_found,
            "symbols": decoded.symbols,
            "symbol_types": decoded.symbol_types,
            **self._base_provenance(decoded.base),
            "base_kernel_version": self._kernel_version,
            ANCHOR_PHYS_KEY: decoded.anchors.as_symbol_offsets(),
            DECODED_ENTRIES_KEY: decoded.anchors.decoded_entries,
        }
        if decoded.text_range_fallback is not None:
            metadata[KALLSYMS_REGIME_KEY] = {
                "regime": "text_only",
                "text_range_fallback": decoded.text_range_fallback,
            }
        return metadata

    @staticmethod
    def _base_provenance(base: ResolvedBase | None) -> dict[str, Any]:
        """The base-provenance metadata keys, "unknown" when no base resolved.

        ``base_frame`` says whether a KASLR shift from these symbols is observed
        ("runtime") or an artefact of a link-time constant ("link").
        ``kallsyms_offsets_va`` is set only on the self-relative layout, which has
        no base word. `KALLSYMS_CONTAINER_KEY` is the array's shape.
        """
        if base is None:
            return {
                "relative_base": None,
                "kallsyms_offsets_va": None,
                "base_strategy": "unknown",
                "base_frame": "unknown",
                KALLSYMS_CONTAINER_KEY: CONTAINER_UNKNOWN,
            }
        return {
            "relative_base": base.value,
            "kallsyms_offsets_va": base.offsets_va,
            "base_strategy": base.strategy,
            "base_frame": base.frame,
            KALLSYMS_CONTAINER_KEY: base.container,
        }

    @staticmethod
    def _is_valid_token_index_fast(data: bytes, pos: int, endian: str) -> tuple[bool, list[int]]:
        """Validate 512 bytes as a kallsyms token_index (u16[256]).

        Returns (is_valid, values). The scanner's name for
        `arch.orientation.is_valid_token_index`, which lives in `arch` because
        byte-order detection needs it before any architecture is known.
        """
        return is_valid_token_index(data, pos, endian)

    @staticmethod
    def _reconstruct_token_table_backward(
        data: bytes,
        index_offset_in_data: int,
        values: list[int],
        config: PakunodaConfig,
    ) -> tuple[list[str] | None, int]:
        """Reconstruct 256 tokens by reading backward from token_index.

        The index values give each token's offset; small gaps (alignment padding)
        and extras (last token length + NUL) are tried. Tokens are read by direct
        lookup at values[i]. A misaligned start can read 256 printable fragments,
        so a start must pass `_token_steps_agree`; the winner has the most
        agreeing steps, then the most content. Each distinct start is read once,
        with the smallest gap (widest table_end) reaching it.

        Returns (tokens, table_start_offset_in_data) or (None, 0).
        """
        last_offset = values[255]
        max_extra = _MAX_TOKEN_BYTE_LEN + 1
        best: tuple[list[str], tuple[int, int], int] | None = None
        for span in range(1, max_extra + _MAX_TOKEN_TABLE_GAP + 1):
            table_end = index_offset_in_data - max(0, span - max_extra)
            table_start = index_offset_in_data - span - last_offset
            if table_start < 0:
                continue
            scored = KallsymsScanner._score_token_start(data, table_start, table_end, values)
            if scored is not None and (best is None or scored[1] > best[1]):
                best = (scored[0], scored[1], table_start)
        if best is None:
            return None, 0
        return best[0], best[2]

    @staticmethod
    def _score_token_start(
        data: bytes, table_start: int, table_end: int, values: list[int]
    ) -> tuple[list[str], tuple[int, int]] | None:
        """The tokens read at *table_start* and their rank, or None if refused.

        The rank is ``(agreeing index steps, total token content length)``;
        a start whose tokens do not decode, or whose steps fall below the
        agreement floor, is refused.
        """
        tokens = KallsymsScanner._read_tokens_at(data, table_start, table_end, values)
        if tokens is None:
            return None
        agreeing = KallsymsScanner._token_steps_agree(tokens, values)
        if agreeing is None:
            return None
        return tokens, (agreeing, len("".join(tokens)))

    @staticmethod
    def _read_tokens_at(
        data: bytes, table_start: int, table_end: int, values: list[int]
    ) -> list[str] | None:
        """The 256 NUL-terminated printable tokens *values* point at, or None.

        None when any token runs off *table_end*, lacks a NUL within
        `_MAX_TOKEN_BYTE_LEN` bytes or holds a non-printable byte, and when the
        whole set lacks the ``_`` and lowercase letters every real table has.
        """
        tokens: list[str] = []
        for value in values[:KALLSYMS_TOKEN_COUNT]:
            p = table_start + value
            if p < 0 or p >= table_end:
                return None
            scan_end = min(p + _MAX_TOKEN_BYTE_LEN + 1, table_end)
            null_rel = data[p:scan_end].find(b"\x00")
            if null_rel < 0:
                return None
            chunk = data[p : p + null_rel]
            if len(chunk.translate(None, _NON_PRINTABLE)) != len(chunk):
                return None
            tokens.append(chunk.decode("ascii"))
        if len(tokens) != KALLSYMS_TOKEN_COUNT or not _has_symbol_alphabet(tokens):
            return None
        return tokens

    @staticmethod
    def _token_steps_agree(tokens: list[str], values: list[int]) -> int | None:
        """How many index steps *tokens* explain, or None below the floor.

        `scripts/kallsyms.c` writes consecutive ``.asciz`` tokens with no suffix
        sharing, so on a real table each step equals ``len(tokens[i]) + 1``; a
        misaligned start matches only by coincidence. The floor tolerates a
        damaged captured byte.
        """
        agreeing = sum(
            1
            for i in range(KALLSYMS_TOKEN_COUNT - 1)
            if values[i + 1] - values[i] == len(tokens[i]) + 1
        )
        if agreeing < _MIN_TOKEN_STEP_AGREEMENT * (KALLSYMS_TOKEN_COUNT - 1):
            return None
        return agreeing

    def _find_token_table_in_chunk(
        self,
        data: bytes,
        base_offset: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        dump: MemoryDump,
        deadline: Deadline | None = None,
    ) -> ScanResult | None:
        """Look for a valid token table within a data chunk.

        `_candidate_spans` narrows the walk to byte ranges that could open a
        token table; `_walk_candidate_span` applies a two-token pre-check and
        hands survivors to `_token_table_at`, which reports where a failed
        parse broke so the walk skips ahead. `pos` is carried across spans, so
        the walk only moves forward.
        """
        try_at = partial(self._token_table_at, data, base_offset, arch, config, dump, deadline)
        limit = len(data) - KALLSYMS_TOKEN_INDEX_SIZE
        pos = 0
        for span_start, span_end in self._candidate_spans(data, config):
            if pos < span_start:
                pos = span_start
            result, pos = self._walk_candidate_span(
                data, pos, min(span_end, limit), config.token_max_length, try_at
            )
            if result is not None:
                return result
        return None

    @staticmethod
    def _walk_candidate_span(
        data: bytes,
        pos: int,
        end: int,
        max_tok: int,
        try_at: Callable[[int], tuple[ScanResult | None, int]],
    ) -> tuple[ScanResult | None, int]:
        """Walk [pos, end) with the cheap pre-checks; ``(result, pos)``.

        A position goes to *try_at* only when two consecutive non-empty printable
        tokens, each NUL-terminated within *max_tok* bytes, start there. *end*
        leaves room for a token_index; *try_at* returns the next position.
        """
        data_len = len(data)
        while pos < end:
            if not (32 <= data[pos] <= 126):
                pos += 1
                continue
            null1 = data.find(b"\x00", pos, pos + max_tok + 1)
            if null1 <= pos:
                pos = (null1 + 1) if null1 >= 0 else (pos + max_tok + 1)
                continue
            next_start = null1 + 1
            if (
                next_start >= data_len
                or not (32 <= data[next_start] <= 126)
                or (data.find(b"\x00", next_start, next_start + max_tok + 1) <= next_start)
            ):
                pos = next_start + 1
                continue
            result, pos = try_at(pos)
            if result is not None:
                return result, pos
        return None, pos

    def _token_table_at(
        self,
        data: bytes,
        base_offset: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        dump: MemoryDump,
        deadline: Deadline | None,
        pos: int,
    ) -> tuple[ScanResult | None, int]:
        """Try a full token table at *pos*: ``(result, next position)``.

        Attempts a full 256-token parse. On failure, skip_to tells us where
        the parse broke — we jump there instead of pos+1. A parsed table is
        then cross-validated against a token_index right after it
        (`_token_index_after`) before the decode is paid for.
        """
        tokens, table_end, skip_to = self._try_parse_token_table_ex(data, pos, config)
        if tokens is None:
            return None, max(pos + 1, skip_to)
        token_index_pos = self._token_index_after(data, table_end, tokens, arch.endianness.value)
        if token_index_pos is None:
            return None, pos + 1
        result = self._decoded_result(
            dump,
            base_offset + pos,
            tokens,
            arch,
            config,
            base_offset + token_index_pos,
            deadline,
            ["token_table_found", "token_index_valid"],
        )
        return result, pos if result is not None else pos + 1

    def _token_index_after(
        self, data: bytes, table_end: int, tokens: list[str], endian: str
    ) -> int | None:
        """Offset of a valid token_index after *table_end* (4- or 8-aligned)."""
        for align in (4, 8):
            candidate = ((table_end + align - 1) // align) * align
            if candidate + KALLSYMS_TOKEN_INDEX_SIZE > len(data):
                continue
            if self._validate_token_index(data, candidate, tokens, endian):
                return candidate
        return None

    @staticmethod
    def _candidate_spans(data: bytes, config: PakunodaConfig) -> list[tuple[int, int]]:
        """Positions in *data* at which a token table could begin, in C.

        Keeps the per-byte Python walk off pages that cannot hold a table. The
        test is a *necessary* condition, so an excluded position is one
        `_try_parse_token_table` could not accept:

        * A table is 256 NUL-terminated tokens of at most
          `config.token_max_length` bytes, so it fits in two adjacent tiles, which
          therefore hold at least 256 NULs between them.
        * The first token is non-empty and printable, so the first tile holds a
          printable byte.

        Together these reject zero pages and string tables. The final tile is
        admitted on the printable test alone; a table straddling the chunk end is
        caught on the next chunk via `_SLOW_PATH_OVERLAP_BYTES`.
        """
        table_span = KALLSYMS_TOKEN_COUNT * (config.token_max_length + 1)
        tile = max(_CANDIDATE_TILE_BYTES, table_span)
        data_len = len(data)
        nuls = KallsymsScanner._tile_nul_counts(data, tile)
        tile_count = len(nuls)
        spans: list[tuple[int, int]] = []
        for i in range(tile_count):
            start = i * tile
            end = min(start + tile, data_len)
            last = i + 1 >= tile_count
            if not last and nuls[i] + nuls[i + 1] < KALLSYMS_TOKEN_COUNT:
                continue
            if _PRINTABLE_BYTE.search(data, start, end) is None:
                continue
            KallsymsScanner._extend_spans(spans, start, end)
        return spans

    @staticmethod
    def _tile_nul_counts(data: bytes, tile: int) -> list[int]:
        """NUL bytes in each *tile*-sized tile of *data*, the last one short."""
        data_len = len(data)
        tile_count = (data_len + tile - 1) // tile
        return [
            data.count(b"\x00", i * tile, min((i + 1) * tile, data_len)) for i in range(tile_count)
        ]

    @staticmethod
    def _extend_spans(spans: list[tuple[int, int]], start: int, end: int) -> None:
        """Append [start, end) to *spans*, merging it into an abutting last span."""
        if spans and spans[-1][1] == start:
            spans[-1] = (spans[-1][0], end)
        else:
            spans.append((start, end))

    def _try_parse_token_table_ex(
        self,
        data: bytes,
        pos: int,
        config: PakunodaConfig,
    ) -> tuple[list[str] | None, int, int]:
        """Parse 256 tokens with fast-skip on failure.

        Returns (tokens, table_end, skip_to).  On failure, skip_to
        is the position past the byte that caused the failure, allowing
        the caller to jump ahead.
        """
        tokens, table_end = self._try_parse_token_table(data, pos, config)
        if tokens is not None:
            return tokens, table_end, 0
        return None, 0, self._parse_failure_skip(data, pos, config.token_max_length)

    @staticmethod
    def _parse_failure_skip(data: bytes, pos: int, max_len: int) -> int:
        """How far past *pos* a failed token-table parse lets the caller skip.

        Walks forward from pos through valid tokens to find where parsing
        actually broke, then skips past that point: past a missing NUL, an
        empty token, or the first non-printable byte.
        """
        p = pos
        for _ in range(KALLSYMS_TOKEN_COUNT):
            null = data.find(b"\x00", p, p + max_len + 1)
            if null < 0:
                return p + max_len
            if null == p:
                return p + 1
            chunk = data[p:null]
            if len(chunk.translate(None, _NON_PRINTABLE)) != len(chunk):
                for i in range(p, null):
                    if not (32 <= data[i] <= 126):
                        return i + 1
                return p + 1
            p = null + 1
        return p

    def _try_parse_token_table(
        self, data: bytes, pos: int, config: PakunodaConfig
    ) -> tuple[list[str] | None, int]:
        """Try to parse 256 consecutive null-terminated ASCII tokens.

        A single NUL after the first token is an empty token. Each token must
        be printable ASCII (checked at C speed via bytes.translate) and no
        longer than `token_max_length`, and the set must pass
        `_has_symbol_alphabet`.
        """
        tokens: list[str] = []
        p = pos
        max_len = config.token_max_length
        for _ in range(KALLSYMS_TOKEN_COUNT):
            null = data.find(b"\x00", p, p + max_len + 1)
            if null == p and tokens:
                tokens.append("")
                p = null + 1
                continue
            if null < 0 or null == p:
                return None, 0
            token = data[p:null]
            if len(token.translate(None, _NON_PRINTABLE)) != len(token) or len(token) > max_len:
                return None, 0
            tokens.append(token.decode("ascii"))
            p = null + 1
        if len(tokens) != KALLSYMS_TOKEN_COUNT or not _has_symbol_alphabet(tokens):
            return None, 0
        return tokens, p

    def _validate_token_index(self, data: bytes, pos: int, tokens: list[str], endian: str) -> bool:
        """Validate token_index u16[256] is monotonically non-decreasing.

        Args:
            data: Raw bytes containing the token index.
            pos: Offset into data where token_index starts.
            tokens: The parsed token strings (for cross-validation).
            endian: Struct endianness character ('<' or '>').
        """
        if pos + KALLSYMS_TOKEN_INDEX_SIZE > len(data):
            return False

        values = struct.unpack_from(f"{endian}256H", data, pos)
        if values[0] != 0:
            return False

        # Check monotonically non-decreasing
        for i in range(1, len(values)):
            if values[i] < values[i - 1]:
                return False

        # Cross-validate: second value should match first token length + 1
        expected_second = len(tokens[0]) + 1
        return bool(values[1] == expected_second)

    def _count_markers(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        endian: str,
        pointer_size: int = 4,
    ) -> MarkersReading:
        """Count `kallsyms_markers` entries below *token_table_phys*.

        Two attempts, narrow then wide: `kallsyms_seqs_of_names` pushes the
        array out of the narrow window on large kernels (see
        `_MARKERS_WINDOW_WIDE`). The wide read costs eight times the bytes, so
        it is paid only when the narrow one found nothing.
        """
        for read_size in (_MARKERS_WINDOW, _MARKERS_WINDOW_WIDE):
            reading = self._count_markers_within(
                dump, token_table_phys, endian, pointer_size, read_size
            )
            if reading.count > 0:
                return reading
        return MarkersReading(0)

    def _count_markers_within(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        endian: str,
        pointer_size: int,
        window: int,
    ) -> MarkersReading:
        """One markers walk, over the *window* bytes below *token_table_phys*.

        ``markers[i]`` is the byte offset of symbol ``i * 256`` in
        `kallsyms_names`: non-decreasing from 0, consecutive entries differing by
        a plausible block size. Elements are u32 from 4.20, PTR-sized up to 4.19
        on 64-bit; both are tried. On 6.2 and 6.3 `kallsyms_seqs_of_names` sits between
        markers and token_table, so `_count_markers` widens *window* when needed.

        Phase 1 (`_markers_adjacent`) tries small gaps; only if it finds nothing
        does Phase 2 (`_markers_anywhere`) scan the whole window. A `count` of 0
        means no array.
        """
        read_size = min(window, token_table_phys)
        try:
            data = dump.read(token_table_phys - read_size, read_size)
        except Exception:
            return MarkersReading(0)
        elem_sizes = [4, 8] if pointer_size == 8 else [4]
        adjacent = self._markers_adjacent(data, read_size, endian, elem_sizes)
        if adjacent.count > 0:
            return adjacent
        return self._markers_anywhere(data, read_size, endian, elem_sizes)

    @staticmethod
    def _markers_adjacent(
        data: bytes, read_size: int, endian: str, elem_sizes: Sequence[int]
    ) -> MarkersReading:
        """Phase 1: markers ending 0-63 bytes below the token table.

        This handles >90% of kernels, where markers are adjacent to
        token_table. For each element size and gap the walk runs backward
        (`_backward_marker_run`); the longest run of at least 50 entries that
        ends on the array's opening zero wins.
        """
        best = MarkersReading(0)
        for elem_size in elem_sizes:
            fmt = f"{endian}I" if elem_size == 4 else f"{endian}Q"
            for gap in range(0, 64):
                pos = read_size - elem_size - gap
                if pos < 0:
                    continue
                count, first_val = KallsymsScanner._backward_marker_run(data, pos, fmt, elem_size)
                if count >= 50 and first_val == 0 and count > best.count:
                    best = MarkersReading(count, gap, elem_size)
        return best

    @staticmethod
    def _backward_marker_run(data: bytes, pos: int, fmt: str, elem_size: int) -> tuple[int, float]:
        """Count markers walking down from *pos*; ``(count, lowest value)``.

        The walk stops at the first value that rises, reaches
        `_MAX_MARKER_VALUE`, or differs from its successor by an implausible
        block size. The lowest value is ``inf`` when nothing was counted.
        """
        count = 0
        prev_val: float = float("inf")
        while pos >= 0:
            val = struct.unpack_from(fmt, data, pos)[0]
            if val > prev_val or val >= _MAX_MARKER_VALUE:
                break
            if count > 0:
                diff = prev_val - val
                if diff < _MIN_MARKER_DIFF or diff > _MAX_MARKER_DIFF:
                    break
            prev_val = val
            count += 1
            pos -= elem_size
        return count, prev_val

    @staticmethod
    def _markers_anywhere(
        data: bytes, read_size: int, endian: str, elem_sizes: Sequence[int]
    ) -> MarkersReading:
        """Phase 2: scan the full buffer for marker arrays.

        Handles kernels with kallsyms_seqs_of_names (up to ~200KB gap).
        Strategy: find zero values that could be marker[0], walk forward to
        validate monotonically increasing sequence with diff constraints
        (`_best_forward_marker_run`).
        """
        best = MarkersReading(0)
        for elem_size in elem_sizes:
            best = KallsymsScanner._best_forward_marker_run(
                data, read_size, endian, elem_size, best
            )
        return best

    @staticmethod
    def _best_forward_marker_run(
        data: bytes,
        read_size: int,
        endian: str,
        elem_size: int,
        best: MarkersReading,
    ) -> MarkersReading:
        """*best*, or a longer run of *elem_size* markers starting at a zero.

        Markers are naturally aligned to their element size, so a zero at an
        unaligned offset is skipped. A run counts only from 50 entries up, and
        its gap is what remains of the window above its last element.
        """
        fmt = f"{endian}I" if elem_size == 4 else f"{endian}Q"
        zero_bytes = b"\x00" * elem_size
        limit = read_size - elem_size * 50
        search_pos = 0
        while search_pos < limit:
            idx = data.find(zero_bytes, search_pos, limit)
            if idx == -1:
                break
            if idx % elem_size != 0:
                search_pos = idx + 1
                continue
            search_pos = idx + elem_size
            if data[search_pos : search_pos + elem_size] == zero_bytes:
                continue  # 0 then 0 is a run of 1: the step is below _MIN_MARKER_DIFF
            count = KallsymsScanner._forward_marker_count(data, idx, fmt, elem_size, read_size)
            if count >= 50 and count > best.count:
                best = MarkersReading(count, read_size - (idx + count * elem_size), elem_size)
        return best

    @staticmethod
    def _forward_marker_count(
        data: bytes, idx: int, fmt: str, elem_size: int, read_size: int
    ) -> int:
        """Markers counted walking up from the zero at *idx*.

        walk_pos == idx on the first step, and idx came from
        data.find(zero_bytes, ...) with zero_bytes derived from this same
        elem_size, so the first unpack always yields the zero find() just
        matched; the guard is a backstop.
        """
        count = 0
        prev_val = -1
        walk_pos = idx
        while walk_pos + elem_size <= read_size:
            val = struct.unpack_from(fmt, data, walk_pos)[0]
            if count == 0:
                if val != 0:
                    break  # pragma: no cover — first val is always 0, see docstring
            elif (
                val < prev_val
                or val >= _MAX_MARKER_VALUE
                or not (_MIN_MARKER_DIFF <= val - prev_val <= _MAX_MARKER_DIFF)
            ):
                break
            prev_val = val
            count += 1
            walk_pos += elem_size
        return count

    @staticmethod
    def _markers_phys(token_table_phys: int, markers: MarkersReading) -> int | None:
        """Physical offset of `kallsyms_markers`, from the walk that found it.

        The array ends `markers.gap` bytes of alignment padding below
        `kallsyms_token_table` and holds `markers.count` elements of
        `markers.elem_size` bytes each.
        """
        if markers.count <= 0:
            return None
        return token_table_phys - markers.gap - markers.count * markers.elem_size

    @staticmethod
    def _read_marker_entries(
        dump: MemoryDump,
        markers_phys: int,
        count: int,
        elem_size: int,
        endian: str,
    ) -> tuple[int, ...] | None:
        """Read *count* marker elements at *markers_phys*, or None if unread.

        A short read and a failed read are the same answer here: the array the
        caller wants to check is not entirely in the dump, so it cannot be
        checked, and an unchecked marker address is not published.
        """
        try:
            data = dump.read(markers_phys, count * elem_size)
        except (OutOfBoundsError, OSError, ValueError):
            return None
        # `MemoryDump.read` raises rather than truncating, so this is a
        # backstop for a `DumpFormat` that does not.
        if len(data) < count * elem_size:  # pragma: no cover — see comment above
            return None
        fmt_char = "I" if elem_size == 4 else "Q"
        return tuple(struct.unpack_from(f"{endian}{count}{fmt_char}", data, 0))

    @staticmethod
    def _marker_values_failure(entries: tuple[int, ...] | None, names_size: int) -> str | None:
        """Why *entries* does not look like ``kallsyms_markers``, or None.

        ``scripts/kallsyms.c`` writes a running byte offset into
        ``kallsyms_names``, so the array starts at 0, never decreases, and
        never reaches the end of the names it indexes. A derived offset that
        lands anywhere but the array's first element fails one of the three.
        """
        if entries is None:
            return "the array is unreadable at the derived offset"
        if entries[0] != 0:
            return f"markers[0] is {entries[0]:#x}, not 0"
        if any(later < earlier for earlier, later in pairwise(entries)):
            return "the values are not monotonically non-decreasing"
        if entries[-1] >= names_size:
            return f"the last offset ({entries[-1]:#x}) runs past the end of kallsyms_names"
        if len(entries) > 1 and not 0 < entries[1] <= _MAX_MARKER_DIFF:
            return f"markers[1] ({entries[1]:#x}) is not a plausible block size"
        return None

    def _marker_names_failure(
        self, dump: MemoryDump, names_phys: int, first_block: int
    ) -> str | None:
        """Why ``markers[1]`` disagrees with ``kallsyms_names``, or None.

        ``markers[1]`` is the byte offset of symbol 256 and `_names_span`
        measures it from the names; sharing no read, they agree only when both
        offsets are right. The names read can fail on a gapped image (LiME, ELF)
        whose segment tail it crosses; no test drives that yet.
        """
        try:
            names = dump.read(names_phys, first_block)
        except (OutOfBoundsError, OSError, ValueError):  # pragma: no cover — see docstring
            return "kallsyms_names is unreadable at the derived offset"
        span = self._names_span(names, 0, _MARKER_BLOCK)
        if span != first_block:
            return (
                f"markers[1] ({first_block:#x}) is not the byte offset of "
                f"symbol {_MARKER_BLOCK} ({span})"
            )
        return None

    def _validated_markers_phys(
        self,
        dump: MemoryDump,
        *,
        token_table_phys: int,
        markers: MarkersReading,
        names_phys: int,
        num_syms: int,
        endian: str,
    ) -> int | None:
        """The publishable offset of ``kallsyms_markers``, or None to withhold.

        Volatility reads ``markers[index >> 8]`` with no way to tell a wrong
        array from a right one, so a wrong marker address is worse than none:
        the plugin resolves garbage names and still exits 0. `_markers_phys` is
        sound only if the walk began at the true array start, which is what
        this checks.
        """
        markers_phys = self._markers_phys(token_table_phys, markers)
        if markers_phys is None or markers_phys <= names_phys or num_syms <= 0:
            return None
        expected = (num_syms + _MARKER_BLOCK - 1) // _MARKER_BLOCK
        entries = self._read_marker_entries(dump, markers_phys, expected, markers.elem_size, endian)
        failure = self._marker_values_failure(entries, markers_phys - names_phys)
        if failure is None and entries is not None and len(entries) > 1:
            failure = self._marker_names_failure(dump, names_phys, entries[1])
        if failure is not None:
            logger.warning(
                "kallsyms_markers withheld: %s (derived offset %#x)",
                failure,
                markers_phys,
            )
            return None
        return markers_phys

    def _compute_num_syms_candidates(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        markers: MarkersReading,
        endian: str,
    ) -> list[tuple[int, int]]:
        """Find num_syms candidates from markers array position.

        The markers array sits immediately before token_table. The last
        marker value approximates the names section size. num_syms (u32)
        sits just before names.

        Returns list of (num_syms_value, num_syms_phys_addr) candidates,
        in ascending physical order.

        The caller guarantees `markers.count > 0`, so `_markers_phys` returns
        an offset; the assertion narrows the type.
        """
        markers_start = self._markers_phys(token_table_phys, markers)
        assert markers_start is not None
        estimate = self._names_start_estimate(dump, markers_start, markers, endian)
        if estimate is None:
            return []
        approx_names_start, extra_estimate = estimate
        return self._num_syms_values_near(
            dump, approx_names_start, extra_estimate, markers.count, endian
        )

    @staticmethod
    def _names_start_estimate(
        dump: MemoryDump, markers_start: int, markers: MarkersReading, endian: str
    ) -> tuple[int, int] | None:
        """``(approximate kallsyms_names start, extra_estimate)`` from markers.

        Reads the markers array (few KB, not 32MB). The last marker
        approximates the names section size: it undercounts by the last
        partial block of up to 255 symbols, typically ~200-1000 bytes, so the
        extra bytes of that block are estimated as one block's worth -- the
        average block size from the last two markers.
        """
        marker_elem_size = markers.elem_size
        markers_size = markers.count * marker_elem_size
        try:
            markers_data = dump.read(markers_start, markers_size)
        except Exception:
            return None
        if len(markers_data) < markers_size:
            return None
        mk_fmt = f"{endian}I" if marker_elem_size == 4 else f"{endian}Q"
        last_marker = struct.unpack_from(mk_fmt, markers_data, markers_size - marker_elem_size)[0]
        if last_marker == 0 or last_marker > 16 * 1024 * 1024:
            return None
        extra_estimate = 0
        if markers.count >= 2:
            extra_estimate = (
                last_marker
                - struct.unpack_from(mk_fmt, markers_data, markers_size - 2 * marker_elem_size)[0]
            )
        return markers_start - last_marker - extra_estimate, extra_estimate

    @staticmethod
    def _num_syms_values_near(
        dump: MemoryDump,
        approx_names_start: int,
        extra_estimate: int,
        markers_count: int,
        endian: str,
    ) -> list[tuple[int, int]]:
        """``(value, phys)`` of every plausible num_syms u32 near the estimate.

        Searches a window around the expected position, iterating at
        phys-4-byte-aligned offsets inside it. A plausible value lies in
        ``[markers_count * 256 - 255, markers_count * 256]``, floored at 1000.
        """
        search_start = max(0, approx_names_start - 512)
        search_size = 512 + extra_estimate + 256
        try:
            window = dump.read(search_start, search_size)
        except Exception:
            return []
        if len(window) < 8:
            return []
        expected_min = max(markers_count * 256 - 255, 1000)
        expected_max = markers_count * 256
        candidates: list[tuple[int, int]] = []
        for off in range((-search_start) & 3, len(window) - 3, 4):
            val = struct.unpack_from(f"{endian}I", window, off)[0]
            if expected_min <= val <= expected_max:
                candidates.append((val, search_start + off))
        return candidates

    @staticmethod
    def _assemble_anchors(
        *,
        token_table_phys: int,
        token_index_phys: int,
        markers_phys: int | None,
        num_syms_phys: int,
        names_phys: int,
        base: ResolvedBase,
        decoded_entries: int,
    ) -> TableAnchors:
        """Collect one decode's table offsets into the publishable anchor set.

        The address array is filed under whichever of the two mutually
        exclusive names the reader matched, so nothing downstream has to
        re-derive the layout from the base strategy string.
        """
        address_table = (
            None
            if base.table_symbol is None or base.table_phys is None
            else (base.table_symbol, base.table_phys)
        )
        return TableAnchors(
            num_syms=num_syms_phys,
            names=names_phys,
            markers=markers_phys,
            token_table=token_table_phys,
            # `token_index_phys=0` means "no index located"; report None, since
            # 0 is itself a legal dump offset.
            token_index=token_index_phys or None,
            address_table=address_table,
            relative_base=base.relative_base_phys,
            decoded_entries=decoded_entries,
        )

    @dataclass(frozen=True)
    class _NamesReading:
        """Where `kallsyms_names` begins, and what decoding from there gave."""

        start: int
        decoded: list[tuple[str, str]]
        resume_pos: int
        known: int
        vol3: int

    @staticmethod
    def _recognisability(decoded: Sequence[tuple[str, str]]) -> tuple[int, int]:
        """``(known kernel symbols, Vol3-required symbols)`` among *decoded*."""
        known = sum(1 for _, name in decoded if name in _KNOWN_KERNEL_SYMBOLS)
        vol3 = sum(1 for _, name in decoded if name in _VOL3_REQUIRED_SET)
        return known, vol3

    def _first_block_bytes(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        markers: MarkersReading,
        endian: str,
    ) -> int | None:
        """``markers[1]``: the kernel's own byte offset of symbol 256.

        Two entries are read rather than one so the array's opening zero is
        confirmed at the same time -- a window that does not start at zero is
        not `kallsyms_markers`, and its second entry means nothing.
        """
        if markers.count < 2:
            return None
        markers_phys = self._markers_phys(token_table_phys, markers)
        if markers_phys is None:
            return None
        entries = self._read_marker_entries(dump, markers_phys, 2, markers.elem_size, endian)
        if entries is None or entries[0] != 0 or entries[1] <= 0:
            return None
        return entries[1]

    @staticmethod
    def _relative_base_slot_plausible(
        data: bytes, num_syms_offset: int, arch: ArchDefinition, endian: str
    ) -> bool:
        """Could the word below `kallsyms_num_syms` be a `relative_base`?

        It must be a kernel VA (the full `is_kernel_va` range, not the text floor,
        which rejects AArch64 bases under the default x86_64 arch) or zero (an
        un-relocated AArch64 image holds the linker's 0). This partitions
        candidates rather than vetoing them: 7.0 has no base word there, so
        rejected candidates are still tried, capped at
        `_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES`.
        """
        if num_syms_offset < arch.pointer_size:
            return True
        fmt = f"{endian}Q" if arch.pointer_size == 8 else f"{endian}I"
        value = struct.unpack_from(fmt, data, num_syms_offset - arch.pointer_size)[0]
        return value == 0 or arch.is_kernel_va(value)

    def _choose_names_start(
        self,
        data: bytes,
        candidates: Sequence[int],
        *,
        first_block: int | None,
        tokens: list[str],
        num_syms: int,
    ) -> _NamesReading | None:
        """Decide where `kallsyms_names` begins, and decode a prefix from there.

        Names sit at `+8` or `+4` from `kallsyms_num_syms` (7.0 x86_64), and a
        start one byte off still decodes one garbage "symbol". With markers the
        choice is exact: ``markers[1]`` must equal `_names_span` over 256 names.
        Without markers, the most recognisable decode wins.
        """
        scored: list[tuple[tuple[int, int, int], KallsymsScanner._NamesReading]] = []
        for start in candidates:
            if (
                first_block is not None
                and self._names_span(data, start, _MARKER_BLOCK) == first_block
            ):
                reading = self._decode_from(data, start, tokens, num_syms)
                if reading is not None:
                    return reading
            reading = self._decode_from(data, start, tokens, num_syms)
            if reading is None:
                continue
            scored.append(((reading.known, reading.vol3, len(reading.decoded)), reading))
        if not scored:
            return None
        return max(scored, key=lambda entry: entry[0])[1]

    def _decode_from(
        self, data: bytes, start: int, tokens: list[str], num_syms: int
    ) -> _NamesReading | None:
        """Expand up to 1000 names from *start*, scored, or None if none came."""
        decoded, resume_pos = self._decode_first_n_symbols(data, start, tokens, min(1000, num_syms))
        if not decoded:
            return None
        known, vol3 = self._recognisability(decoded)
        return self._NamesReading(start, decoded, resume_pos, known, vol3)

    def _try_decode_symbols(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        tokens: list[str],
        arch: ArchDefinition,
        config: PakunodaConfig,
        token_index_phys: int = 0,
        deadline: Deadline | None = None,
    ) -> DecodedTable | None:
        """Decode the table at *token_table_phys*, recording what `_scan` needs.

        Two facts are recorded per pass: that a decode was attempted at all
        (`_decode_attempts`), and whether it reached a decision that
        `_allow_inferred_base` changes (`_base_inference_requests`). The second
        is replayed on a memo hit from the flag the entry carries (see
        `_DecodeCache`). The decode itself is `_decode_symbols_memoised`.
        """
        # Counted before the memo: `_scan` needs to know whether any candidate
        # table was reached at all.
        self._decode_attempts += 1
        memo = self._decoded_symbols_cache.get(
            (token_table_phys, self._allow_inferred_base, config.kallsyms_regime)
        )
        if memo is not None:
            decoded, asked_base = memo
            if asked_base:
                self._base_inference_requests += 1
            return decoded
        return self._decode_symbols_memoised(
            dump,
            token_table_phys,
            tokens,
            arch,
            config,
            token_index_phys,
            deadline,
        )

    def _may_infer_base(self) -> bool:
        """`_allow_inferred_base`, recording that a decode asked for it.

        Called only at the two points where a decode would invent a base, so a
        pass that never calls it is one the other pass would repeat verbatim.
        """
        self._base_inference_requests += 1
        return self._allow_inferred_base

    def _decode_symbols_memoised(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        tokens: list[str],
        arch: ArchDefinition,
        config: PakunodaConfig,
        token_index_phys: int = 0,
        deadline: Deadline | None = None,
    ) -> DecodedTable | None:
        """Walk backward from token_table to find and decode symbols.

        Layouts (see `ContainerShape`):

        backward:  [addresses] [num_syms] [names] [markers] [token_table] [token_index]
        forward:   [num_syms] [names] [markers] [token_table] [token_index] [offsets] [base]

        Find a plausible num_syms below token_table, validate it by decoding names,
        then read the address table on whichever side the container keeps it. The
        markers-derived path (`_decode_direct`) answers first and is not memoised;
        the backward sweep's answer or refusal is, including a failed read.
        """
        cache_key: _DecodeKey = (
            token_table_phys,
            self._allow_inferred_base,
            config.kallsyms_regime,
        )
        requests_before = self._base_inference_requests
        site = self._table_site(dump, token_table_phys, token_index_phys, tokens, arch)
        direct = self._decode_direct(dump, site, arch, config, deadline)
        if direct is not None:
            return direct
        decoded = self._decode_backward(dump, site, arch, config, deadline)
        return self._memoise(cache_key, decoded, requests_before)

    def _table_site(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        token_index_phys: int,
        tokens: list[str],
        arch: ArchDefinition,
    ) -> _TableSite:
        """Measure the markers below *token_table_phys* for one decode.

        Counts markers to estimate num_syms and reads ``markers[1]`` once for
        the whole decode. The array's publishable offset is derived later, per
        accepted decode, by `_validated_markers_phys`.
        """
        endian = arch.endianness.value
        markers = self._count_markers(dump, token_table_phys, endian, arch.pointer_size)
        first_block = self._first_block_bytes(dump, token_table_phys, markers, endian)
        site = _TableSite(token_table_phys, token_index_phys, tokens, markers, first_block, endian)
        if site.markers_estimated_num_syms > 0:
            logger.info(
                "Markers count: %d, estimated num_syms: ~%d",
                markers.count,
                site.markers_estimated_num_syms,
            )
        return site

    def _decode_direct(
        self,
        dump: MemoryDump,
        site: _TableSite,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> DecodedTable | None:
        """Fast path: compute num_syms directly from markers, or None.

        Each candidate reads up to 16 MB and expands up to 1000 names, so the
        deadline is checked per candidate.
        """
        if site.markers.count <= 0:
            return None
        for num_syms, num_syms_phys in self._compute_num_syms_candidates(
            dump, site.token_table_phys, site.markers, site.endian
        ):
            if deadline is not None:
                deadline.check("kallsyms direct num_syms candidate")
            logger.debug(
                "Trying direct num_syms candidate: %d at %#x",
                num_syms,
                num_syms_phys,
            )
            table = self._decode_direct_candidate(dump, site, num_syms, num_syms_phys, arch, config)
            if table is not None:
                return table
        return None

    def _decode_direct_candidate(
        self,
        dump: MemoryDump,
        site: _TableSite,
        num_syms: int,
        num_syms_phys: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> DecodedTable | None:
        """Decode the table whose `kallsyms_num_syms` sits at *num_syms_phys*.

        `_choose_names_start` decides where `kallsyms_names` begins. Addresses
        come from the forward container after token_index (6.4+), else the
        backward table; this path holds no buffer below `num_syms_phys`, so
        `backward` is None.
        """
        small_data = self._read_direct_window(dump, site.token_table_phys, num_syms_phys)
        if small_data is None:
            return None
        names_reading = self._choose_names_start(
            small_data,
            _NAMES_START_CANDIDATES,
            first_block=site.first_block,
            tokens=site.tokens,
            num_syms=num_syms,
        )
        if names_reading is None or (names_reading.known < 2 and names_reading.vol3 < 1):
            return None
        logger.info("Direct num_syms lookup: %d at %#x", num_syms, num_syms_phys)
        names_phys = num_syms_phys + names_reading.start
        decoded = self._complete_names(small_data, names_reading, site.tokens, num_syms)
        candidate = _CandidateTable(num_syms, num_syms_phys, names_phys, decoded)
        reading = self._candidate_addresses(dump, site, candidate, arch, None)
        if reading is None:
            return None
        emitted = _emit_under_regime(candidate.all_decoded, reading[0], config.kallsyms_regime)
        return self._decoded_table(dump, site, candidate, emitted, reading[1])

    @staticmethod
    def _read_direct_window(
        dump: MemoryDump, token_table_phys: int, num_syms_phys: int
    ) -> bytes | None:
        """Read only what the direct path needs: from num_syms to token_table.

        None when the span is empty or over 16 MB, when it holds fewer than 8
        bytes, and when the read fails (logged, so a segment-seam failure is
        visible).
        """
        small_size = token_table_phys - num_syms_phys
        if small_size <= 0 or small_size > 16 * 1024 * 1024:
            return None
        try:
            small_data = dump.read(num_syms_phys, small_size)
        except Exception as exc:
            logger.debug(
                "Direct num_syms candidate at %#x: read of %#x bytes failed (%s) -- skipping",
                num_syms_phys,
                small_size,
                exc,
            )
            return None
        return small_data if len(small_data) >= 8 else None

    def _complete_names(
        self,
        data: bytes,
        names_reading: _NamesReading,
        tokens: list[str],
        num_syms: int,
    ) -> list[tuple[str, str]]:
        """*names_reading*'s prefix plus the rest of the table's names."""
        remaining, _ = self._decode_first_n_symbols(
            data,
            names_reading.resume_pos,
            tokens,
            num_syms - len(names_reading.decoded),
        )
        return names_reading.decoded + remaining

    def _candidate_addresses(
        self,
        dump: MemoryDump,
        site: _TableSite,
        candidate: _CandidateTable,
        arch: ArchDefinition,
        backward: _BackwardWindow | None,
    ) -> AddressTableReading | None:
        """`_read_address_table_for_candidate` for *candidate* at *site*."""
        return self._read_address_table_for_candidate(
            dump,
            token_index_phys=site.token_index_phys,
            num_syms=candidate.num_syms,
            num_syms_phys=candidate.num_syms_phys,
            names_phys=candidate.names_phys,
            token_table_phys=site.token_table_phys,
            markers_estimated_num_syms=site.markers_estimated_num_syms,
            all_decoded=candidate.all_decoded,
            arch=arch,
            backward=backward,
        )

    def _decoded_table(
        self,
        dump: MemoryDump,
        site: _TableSite,
        candidate: _CandidateTable,
        emitted: _EmittedSymbols,
        base: ResolvedBase,
    ) -> DecodedTable | None:
        """The accepted table, with its anchors; None if nothing was emitted."""
        symbols, symbol_types, text_range_fallback = emitted
        if not symbols:
            return None
        anchors = self._candidate_anchors(dump, site, candidate, base)
        return DecodedTable(
            symbols, symbol_types, base, anchors, text_range_fallback=text_range_fallback
        )

    def _candidate_anchors(
        self,
        dump: MemoryDump,
        site: _TableSite,
        candidate: _CandidateTable,
        base: ResolvedBase,
    ) -> TableAnchors:
        """The anchor addresses of an accepted *candidate* table."""
        markers_phys = self._validated_markers_phys(
            dump,
            token_table_phys=site.token_table_phys,
            markers=site.markers,
            names_phys=candidate.names_phys,
            num_syms=candidate.num_syms,
            endian=site.endian,
        )
        return self._assemble_anchors(
            token_table_phys=site.token_table_phys,
            token_index_phys=site.token_index_phys,
            markers_phys=markers_phys,
            num_syms_phys=candidate.num_syms_phys,
            names_phys=candidate.names_phys,
            base=base,
            decoded_entries=len(candidate.all_decoded),
        )

    def _decode_backward(
        self,
        dump: MemoryDump,
        site: _TableSite,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> DecodedTable | None:
        """Fallback: sweep up to 8 MB below the token table for num_syms.

        Each range from `_num_syms_ranges` is tried in turn: the
        marker-constrained one first, then the unconstrained one.
        """
        sweep = self._backward_sweep(dump, site.token_table_phys, site.endian)
        if sweep is None:
            return None
        ranges = self._num_syms_ranges(site.markers_estimated_num_syms, config)
        for range_idx, num_syms_range in enumerate(ranges):
            candidates = self._range_candidates(sweep, range_idx, num_syms_range, arch, site.endian)
            if not candidates:
                continue
            table = self._first_backward_table(
                dump, site, sweep, candidates, range_idx, arch, config, deadline
            )
            if table is not None:
                return table
        return None

    def _range_candidates(
        self,
        sweep: _BackwardSweep,
        range_idx: int,
        num_syms_range: tuple[int, int],
        arch: ArchDefinition,
        endian: str,
    ) -> list[tuple[int, int]]:
        """`_backward_candidates` for the *range_idx*-th num_syms range.

        Empty for an invalid range (marker estimate too small).
        """
        num_syms_min, num_syms_max = num_syms_range
        if num_syms_min > num_syms_max:
            return []
        candidates = self._backward_candidates(sweep, num_syms_min, num_syms_max, arch, endian)
        if candidates and range_idx > 0:
            logger.info(
                "Marker-constrained search failed, retrying with "
                "unconstrained range [%d, %d] (%d candidates)",
                num_syms_min,
                num_syms_max,
                len(candidates),
            )
        return candidates

    @staticmethod
    def _backward_sweep(
        dump: MemoryDump, token_table_phys: int, endian: str
    ) -> _BackwardSweep | None:
        """Up to 8 MB below *token_table_phys*, read once, or None if unread.

        `data_phys` is the physical offset ``data[0]`` was read from; every
        offset the backward path reports is relative to it.
        """
        search_range = min(8 * 1024 * 1024, token_table_phys)
        backward_phys = token_table_phys - search_range
        try:
            backward_data = dump.read(backward_phys, search_range)
        except Exception as exc:
            logger.debug(
                "Backward num_syms sweep for token_table %#x: read of %#x bytes at %#x failed (%s)",
                token_table_phys,
                search_range,
                backward_phys,
                exc,
            )
            return None
        aligned_start = (max(search_range - 8 * 1024 * 1024, 0) + 3) // 4 * 4
        return _BackwardSweep(
            backward_data,
            backward_phys,
            aligned_start,
            KallsymsScanner._u32_values(backward_data, aligned_start, search_range, endian),
        )

    @staticmethod
    def _u32_values(data: bytes, aligned_start: int, end: int, endian: str) -> tuple[int, ...]:
        """Every whole u32 of ``data[aligned_start:end]``, in order."""
        slice_data = data[aligned_start:end]
        n_u32 = len(slice_data) // 4
        if n_u32 <= 0:
            return ()
        return struct.unpack_from(f"{endian}{n_u32}I", slice_data, 0)

    @staticmethod
    def _num_syms_ranges(
        markers_estimated_num_syms: int, config: PakunodaConfig
    ) -> list[tuple[int, int]]:
        """The num_syms value ranges the backward sweep tries, in order.

        With markers, a narrow range around ``markers.count * 256`` (+/-10 %, at
        least 512) comes first; the full configured range follows, covering a
        markers under-count (Phase 2's walk can stop early). An under-count does
        not move `_markers_phys`, whose `gap` and `count` cancel.
        """
        ranges_to_try: list[tuple[int, int]] = []
        if markers_estimated_num_syms > 0:
            margin = max(markers_estimated_num_syms // 10, 512)
            ranges_to_try.append(
                (
                    max(markers_estimated_num_syms - margin, config.kallsyms_num_syms_min),
                    min(markers_estimated_num_syms + margin, config.kallsyms_num_syms_max),
                )
            )
        ranges_to_try.append(
            (
                config.kallsyms_num_syms_min,
                config.kallsyms_num_syms_max,
            )
        )
        return ranges_to_try

    def _backward_candidates(
        self,
        sweep: _BackwardSweep,
        num_syms_min: int,
        num_syms_max: int,
        arch: ArchDefinition,
        endian: str,
    ) -> list[tuple[int, int]]:
        """``(offset, value)`` of each in-range u32, closest to the table first.

        Scans the sweep for 4-byte-aligned u32 values in range, starting from
        the end (closest to token_table) and working backward, then orders
        them by `_partition_by_base_slot`.
        """
        all_vals = sweep.values
        aligned_start = sweep.aligned_start
        candidate_offsets: list[tuple[int, int]] = []
        if all_vals:
            candidate_offsets = [
                (aligned_start + i * 4, all_vals[i])
                for i in range(len(all_vals) - 1, -1, -1)
                if num_syms_min <= all_vals[i] <= num_syms_max
            ]
        if not candidate_offsets:
            return []
        return self._partition_by_base_slot(sweep.data, candidate_offsets, arch, endian)

    def _partition_by_base_slot(
        self,
        data: bytes,
        candidate_offsets: list[tuple[int, int]],
        arch: ArchDefinition,
        endian: str,
    ) -> list[tuple[int, int]]:
        """Plausible-base-slot candidates first, then a capped implausible tail.

        Partitioned by `_relative_base_slot_plausible` rather than gated on it:
        the test is decisive on containers that have a base word and
        meaningless on Linux 7.0's, which has none. Every plausible candidate is
        tried; only the implausible tail is capped, at
        `_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES`. Within each half the order is
        the enumeration order (closest to `kallsyms_token_table` first).
        """
        plausible: list[tuple[int, int]] = []
        implausible: list[tuple[int, int]] = []
        for candidate in candidate_offsets:
            if self._relative_base_slot_plausible(data, candidate[0], arch, endian):
                plausible.append(candidate)
            else:
                implausible.append(candidate)
        if len(implausible) > _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES:
            logger.debug(
                "Backward sweep: %d candidates whose relative_base slot is "
                "implausible, trying the first %d",
                len(implausible),
                _MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES,
            )
        return plausible + implausible[:_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES]

    def _first_backward_table(
        self,
        dump: MemoryDump,
        site: _TableSite,
        sweep: _BackwardSweep,
        candidates: list[tuple[int, int]],
        range_idx: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        deadline: Deadline | None,
    ) -> DecodedTable | None:
        """The first of *candidates* that decodes into an accepted table.

        The unconstrained range can admit tens of thousands of u32s, each
        expanding up to 1000 names, so the deadline is checked per candidate.
        """
        for try_offset, num_syms in candidates:
            if deadline is not None:
                deadline.check("kallsyms backward num_syms candidate")
            table = self._decode_backward_candidate(
                dump, site, sweep, try_offset, num_syms, range_idx, arch, config
            )
            if table is not None:
                return table
        return None

    def _decode_backward_candidate(
        self,
        dump: MemoryDump,
        site: _TableSite,
        sweep: _BackwardSweep,
        try_offset: int,
        num_syms: int,
        range_idx: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> DecodedTable | None:
        """Decode the table whose `kallsyms_num_syms` is at *try_offset*.

        Addresses: new layout first (kernel 6.4+), then the old one with
        addresses BEFORE num_syms -- read out of the buffer this path already
        holds. A rejection discards the table and its base provenance together.
        """
        candidate = self._backward_names(sweep, site, try_offset, num_syms, range_idx)
        if candidate is None:
            return None
        window = _BackwardWindow(
            data=sweep.data, num_syms_offset=try_offset, data_phys=sweep.data_phys
        )
        reading = self._candidate_addresses(dump, site, candidate, arch, window)
        if reading is None:
            logger.debug(
                "num_syms=%d at offset %#x: address resolution failed", num_syms, try_offset
            )
            return None
        addresses, resolved_base = reading
        emitted = self._accepted_emit(candidate, addresses, range_idx, arch, config)
        if emitted is None:
            return None
        return self._decoded_table(dump, site, candidate, emitted, resolved_base)

    def _backward_names(
        self,
        sweep: _BackwardSweep,
        site: _TableSite,
        try_offset: int,
        num_syms: int,
        range_idx: int,
    ) -> _CandidateTable | None:
        """The names after the num_syms at *try_offset*, if they pass the gates.

        The names start is chosen by `_choose_names_start`, as on the fast
        path. The unconstrained retry requires stricter validation (>= 3
        known), and a table that decodes under 90 % of its num_syms is skipped.
        """
        names_reading = self._choose_names_start(
            sweep.data,
            [try_offset + step for step in _NAMES_START_CANDIDATES],
            first_block=site.first_block,
            tokens=site.tokens,
            num_syms=num_syms,
        )
        min_known = 2 if range_idx == 0 else 3
        if names_reading is None or not (
            names_reading.known >= min_known or names_reading.vol3 >= 1
        ):
            return None
        all_decoded = self._complete_names(sweep.data, names_reading, site.tokens, num_syms)
        if len(all_decoded) < num_syms * 0.90:
            logger.debug(
                "num_syms=%d but only decoded %d symbols (%.0f%%) — skipping",
                num_syms,
                len(all_decoded),
                100 * len(all_decoded) / num_syms,
            )
            return None
        names_phys = sweep.data_phys + names_reading.start
        return _CandidateTable(num_syms, sweep.data_phys + try_offset, names_phys, all_decoded)

    def _accepted_emit(
        self,
        candidate: _CandidateTable,
        addresses: list[int],
        range_idx: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> _EmittedSymbols | None:
        """The backward table's emitted symbols, or None if a gate rejects it."""
        all_decoded = candidate.all_decoded
        if self._stext_outside_kernel(all_decoded, addresses, arch, candidate.num_syms):
            return None
        if len(addresses) < len(all_decoded):
            logger.warning(
                "Address array (%d) shorter than decoded symbols (%d) "
                "— %d tail symbols will lack addresses",
                len(addresses),
                len(all_decoded),
                len(all_decoded) - len(addresses),
            )
        emitted = _emit_under_regime(all_decoded, addresses, config.kallsyms_regime)
        symbols = emitted[0]
        if not symbols or self._lacks_essential_symbols(symbols, range_idx, candidate.num_syms):
            return None
        return emitted

    @staticmethod
    def _stext_outside_kernel(
        all_decoded: Sequence[tuple[str, str]],
        addresses: list[int],
        arch: ArchDefinition,
        num_syms: int,
    ) -> bool:
        """Sanity gate: whether `_stext`'s address falls outside kernel VA."""
        stext_idx = next(
            (i for i, (_, n) in enumerate(all_decoded) if n == "_stext"),
            None,
        )
        if stext_idx is None or stext_idx >= len(addresses):
            return False
        stext_addr = addresses[stext_idx]
        if arch.is_kernel_va(stext_addr):
            return False
        logger.debug(
            "num_syms=%d: _stext addr %#x outside kernel VA — skipping",
            num_syms,
            stext_addr,
        )
        return True

    @staticmethod
    def _lacks_essential_symbols(symbols: dict[str, int], range_idx: int, num_syms: int) -> bool:
        """Quality gate: reject a marker-constrained table with no essentials.

        If essential symbols are missing and we're in the marker-constrained
        range, reject and retry with the unconstrained range. Marker
        miscounting can produce valid-looking but incomplete results. Note:
        CONFIG_KALLSYMS_ALL=n kernels legitimately lack init_task (data
        symbol), so accept if _stext or _text is present (always in text-only
        kallsyms) -- with a warning when init_task is absent.
        """
        _essential_syms = {"init_task", "_stext", "_text"}
        if range_idx == 0 and not (symbols.keys() & _essential_syms):
            logger.info(
                "num_syms=%d: no essential symbols in %d symbols "
                "— rejecting marker-constrained result",
                num_syms,
                len(symbols),
            )
            return True
        if "init_task" not in symbols:
            logger.warning(
                "init_task absent from %d kallsyms symbols "
                "(CONFIG_KALLSYMS_ALL=n?) — Vol3 may have "
                "limited functionality",
                len(symbols),
            )
        return False

    def _memoise(
        self,
        cache_key: _DecodeKey,
        decoded: DecodedTable | None,
        requests_before: int,
    ) -> DecodedTable | None:
        """Memo *decoded*, flagged with whether its decode asked for a base."""
        asked_base = self._base_inference_requests > requests_before
        self._decoded_symbols_cache[cache_key] = (decoded, asked_base)
        return decoded

    def _read_address_table_for_candidate(
        self,
        dump: MemoryDump,
        *,
        token_index_phys: int,
        num_syms: int,
        num_syms_phys: int,
        names_phys: int,
        token_table_phys: int,
        markers_estimated_num_syms: int,
        all_decoded: Sequence[tuple[str, str]],
        arch: ArchDefinition,
        backward: _BackwardWindow | None,
    ) -> AddressTableReading | None:
        """Resolve one candidate's addresses: forward container, then backward.

        Returns None when neither yields a table. A forward container identified
        with `_CONCLUSIVE_EVIDENCE` that no reader could read does not fall
        through: the backward reader would read the wrong side of
        `kallsyms_num_syms` and could only produce a false positive. A single-word
        `forward_base_relative` classification still falls through.
        """
        plan = self._forward_container_plan(
            dump,
            token_index_phys=token_index_phys,
            num_syms=num_syms,
            arch=arch,
            markers_estimated_num_syms=markers_estimated_num_syms,
            all_decoded=all_decoded,
            num_syms_phys=num_syms_phys,
            names_phys=names_phys,
            token_table_phys=token_table_phys,
        )
        reading = self._read_address_table_after_index(plan)
        if reading is not None:
            return reading
        if plan.evidence in _CONCLUSIVE_EVIDENCE:
            logger.warning(
                "kallsyms container at %#x classified as %s, but every reader "
                "for that shape declined — not falling back to the backward "
                "table, which sits on the other side of kallsyms_num_syms and "
                "cannot describe a forward container",
                token_index_phys,
                plan.shape,
            )
            return None
        return self._read_backward_address_table(dump, num_syms, num_syms_phys, arch, backward)

    def _read_backward_address_table(
        self,
        dump: MemoryDump,
        num_syms: int,
        num_syms_phys: int,
        arch: ArchDefinition,
        backward: _BackwardWindow | None,
    ) -> AddressTableReading | None:
        """The pre-6.4 table *before* `kallsyms_num_syms`, from *backward* or the dump.

        Without a buffer one is read; `num_syms_offset` is then `len(addr_data)`,
        since the read is clamped at the front of the dump. A read that leaves the
        mapped range means no backward table: None.
        """
        if backward is not None:
            return self._read_address_table(
                backward.data,
                backward.num_syms_offset,
                num_syms,
                arch,
                data_phys=backward.data_phys,
            )
        addr_size = num_syms * 4 + 64
        try:
            addr_start = max(0, num_syms_phys - addr_size)
            addr_data = dump.read(addr_start, addr_size)
            return self._read_address_table(
                addr_data,
                len(addr_data),
                num_syms,
                arch,
                data_phys=addr_start,
            )
        except (OutOfBoundsError, OSError, struct.error):
            return None

    def _read_address_table(
        self,
        data: bytes,
        num_syms_offset: int,
        num_syms: int,
        arch: ArchDefinition,
        *,
        data_phys: int,
    ) -> AddressTableReading | None:
        """Read the address table located before num_syms.

        Auto-detects the format: relative i32 with a base (4.6+), absolute u64
        (pre-4.6 64-bit), absolute u32 (32-bit archs).

        Args:
            data: The backward-read data buffer.
            num_syms_offset: Offset of num_syms within data.
            num_syms: Number of symbols.
            arch: Architecture definition (for pointer size, endianness).
            data_phys: Physical dump offset *data* was read from.

        Returns:
            `(addresses, base)`, or None on failure.
        """
        reading = self._read_backward_base_relative(
            data, num_syms_offset, num_syms, arch, data_phys
        )
        if reading is not None:
            return reading
        endian = arch.endianness.value
        va_min = _kernel_va_min(arch)
        if arch.pointer_size == 8:
            reading = self._read_backward_absolute(
                data,
                num_syms_offset,
                num_syms,
                endian,
                va_min,
                _BACKWARD_ABSOLUTE_U64,
                data_phys,
            )
            if reading is not None:
                return reading
        va_min_32 = va_min if arch.pointer_size == 4 else _KERNEL_VA_MIN_32
        return self._read_backward_absolute(
            data,
            num_syms_offset,
            num_syms,
            endian,
            va_min_32,
            _BACKWARD_ABSOLUTE_U32,
            data_phys,
        )

    def _read_backward_base_relative(
        self,
        data: bytes,
        num_syms_offset: int,
        num_syms: int,
        arch: ArchDefinition,
        data_phys: int,
    ) -> AddressTableReading | None:
        """Relative i32 with relative_base (CONFIG_KALLSYMS_BASE_RELATIVE, 4.6+ old layout).

        Memory layout reading low->high::

            [offsets: i32*N] [align-pad] [relative_base: PTR] [num_syms: ULONG]

        relative_base sits immediately before num_syms; the offsets array is
        padded to pointer-size alignment (the kernel's scripts/kallsyms.c
        emits `.balign 8` before each label). When num_syms is ODD on a 64-bit
        kernel, the offsets occupy num_syms*4 bytes + 4 padding bytes before
        relative_base. The base is judged by `_is_acceptable_base`; a stored
        zero base goes to `_read_inferred_relative` first.
        """
        pointer_size = arch.pointer_size
        rb_offset = num_syms_offset - pointer_size
        rel_table_start = rb_offset - _align_up(num_syms * 4, pointer_size)
        if rel_table_start < 0 or rb_offset + pointer_size > len(data):
            return None
        endian = arch.endianness.value
        rb_fmt = f"{endian}Q" if pointer_size == 8 else f"{endian}I"
        candidate_rb = struct.unpack_from(rb_fmt, data, rb_offset)[0]
        site = _RelativeTableSite(data, rel_table_start, rb_offset, data_phys, num_syms, endian)
        if candidate_rb == 0 and self._may_infer_base() and self._relative_offsets_plausible(site):
            reading = self._read_inferred_relative(site, arch)
            if reading is not None:
                return reading
        if self._is_acceptable_base(candidate_rb, arch) and self._relative_offsets_plausible(site):
            resolved = self._resolve_relative_table(site, candidate_rb, arch)
            if resolved:
                kind = "backward_stored_relative_base"
                return resolved, site.resolved_base(candidate_rb, kind, "runtime")
        return None

    def _read_inferred_relative(
        self, site: _RelativeTableSite, arch: ArchDefinition
    ) -> AddressTableReading | None:
        """The table resolved against an inferred base, its stored base being zero.

        A zero base marks an un-relocated copy (on AArch64 a RELA slot
        `__relocate_kernel` fills at boot), so the strict pass never calls this
        and the hint loop reaches the live image instead.
        """
        for inferred_rb in self._inferred_base_candidates(arch):
            if not self._is_acceptable_base(inferred_rb, arch):
                continue
            resolved = self._resolve_relative_table(site, inferred_rb, arch)
            if resolved:
                logger.info(
                    "Backward table: inferred relative_base=%#x (stored as 0), num_syms=%d",
                    inferred_rb,
                    site.num_syms,
                )
                kind = "backward_inferred_kimage_vaddr"
                return resolved, site.resolved_base(inferred_rb, kind, "link")
        return None

    def _relative_offsets_plausible(self, site: _RelativeTableSite) -> bool:
        """Whether the head of *site*'s i32 offsets are all small enough to be offsets."""
        return self._check_address_format(
            site.data,
            site.table_start,
            min(32, site.num_syms),
            site.endian,
            "i",
            4,
            lambda v: -_MAX_RELATIVE_OFFSET <= v <= _MAX_RELATIVE_OFFSET,
        )

    def _resolve_relative_table(
        self, site: _RelativeTableSite, relative_base: int, arch: ArchDefinition
    ) -> list[int] | None:
        """*site*'s offsets resolved against *relative_base*, if mostly kernel VAs."""
        offsets = self._read_typed_array(
            site.data, site.table_start, site.num_syms, site.endian, "i", 4
        )
        resolved = self._resolve_offsets(offsets, relative_base, arch)
        if resolved and self._mostly_in_kernel(resolved, _kernel_va_min(arch)):
            return resolved
        return None

    def _read_backward_absolute(
        self,
        data: bytes,
        num_syms_offset: int,
        num_syms: int,
        endian: str,
        va_floor: int,
        layout: _AbsoluteLayout,
        data_phys: int,
    ) -> AddressTableReading | None:
        """An absolute table of *layout* words ending at *num_syms_offset*.

        u64 is the pre-4.6 layout (no BASE_RELATIVE); u32 is 32-bit
        architectures. Sample the middle, not the head: pre-4.6 x86_64 SMP
        kernels built with CONFIG_KALLSYMS_ABSOLUTE_PERCPU pack a run of small,
        positive percpu addresses ahead of the real kernel VAs, so
        head-sampling sees nothing but percpu entries and rejects a table that
        is otherwise almost entirely valid (see `_mid_sample_window`).

        No post-decode validation is needed: an absolute value is the sampled
        value itself, and the `table_start >= 0` guard means the full table
        lies inside *data*.
        """
        table_start = num_syms_offset - num_syms * layout.size
        if table_start < 0:
            return None
        abs_start, abs_count = self._mid_sample_window(num_syms)
        if not self._check_address_format(
            data,
            table_start,
            abs_count,
            endian,
            layout.code,
            layout.size,
            lambda v: v >= va_floor,
            start_index=abs_start,
        ):
            return None
        resolved = self._read_typed_array(
            data, table_start, num_syms, endian, layout.code, layout.size
        )
        return resolved, ResolvedBase(
            None,
            layout.how,
            "runtime",
            table_phys=data_phys + table_start,
            table_symbol=_ADDRESSES_SYMBOL,
            container=layout.container,
        )

    def _read_address_table_after_index(self, plan: ContainerPlan) -> AddressTableReading | None:
        """Run *plan*: the forward container's whole answer, in one call.

        Kept separate from planning because the shape is still needed when the
        readers all decline; also the seam tests replace to inject a forward
        answer.
        """
        return plan.read()

    def _forward_container_plan(
        self,
        dump: MemoryDump,
        *,
        token_index_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        markers_estimated_num_syms: int,
        all_decoded: Sequence[tuple[str, str]],
        num_syms_phys: int,
        names_phys: int,
        token_table_phys: int,
    ) -> ContainerPlan:
        """Plan how to read whichever address array follows `kallsyms_token_index`.

        Three containers put one there: 6.4 base-relative, 7.0 self-relative and
        7.0 absolute u32 (`_classify_forward_container` picks). Every shape keeps
        the forward reader as its fallback. With no located index the plan is
        empty and does not suppress the backward fallback. `anchors_phys` (built
        via `TableAnchors`, without `kallsyms_markers`) feeds the cross-checks.
        """
        if token_index_phys <= 0:
            return ContainerPlan(shape=None)
        offsets_phys = token_index_phys + KALLSYMS_TOKEN_INDEX_SIZE
        anchors_phys = TableAnchors(
            num_syms=num_syms_phys,
            names=names_phys,
            token_table=token_table_phys,
            token_index=token_index_phys,
        ).as_symbol_offsets()
        return self._classify_forward_container(
            dump,
            offsets_phys=offsets_phys,
            num_syms=num_syms,
            arch=arch,
            markers_estimated_num_syms=markers_estimated_num_syms,
            all_decoded=all_decoded,
            anchors_phys=anchors_phys,
        )

    def _classify_forward_container(
        self,
        dump: MemoryDump,
        *,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        markers_estimated_num_syms: int,
        all_decoded: Sequence[tuple[str, str]],
        anchors_phys: Mapping[str, int],
    ) -> ContainerPlan:
        """Say which container follows `kallsyms_token_index`, or decline to.

        (1) An acceptable word at ``align(num_syms * 4, pointer_size)`` means
        `forward_base_relative`. (2) `forward_absolute_u32`, then (3)
        `forward_self_relative` (a seqs_of_names bijection): an absolute array
        read as i32 passes every self-relative gate, but not the converse. (4)
        Else `shape` is None and the forward reader tries all four strategies.
        `forward` is a `partial` over the bound method, so tests can substitute
        `_read_forward_address_table`.
        """
        base_word = self._container_base_word(dump, offsets_phys, num_syms, arch)
        container: _ContainerArgs = {
            "offsets_phys": offsets_phys,
            "num_syms": num_syms,
            "arch": arch,
        }
        anchored: _AnchoredContainerArgs = {
            **container,
            "all_decoded": all_decoded,
            "anchors_phys": anchors_phys,
        }
        forward = partial(
            self._read_forward_address_table,
            dump,
            **container,
            markers_estimated_num_syms=markers_estimated_num_syms,
        )
        if base_word is not None and self._is_acceptable_base(base_word, arch):
            return ContainerPlan(
                shape=CONTAINER_FORWARD_BASE_RELATIVE,
                evidence=EVIDENCE_SINGLE_WORD,
                readers=(forward,),
            )
        return self._classify_decoded_container(dump, anchored, forward)

    @staticmethod
    def _container_base_word(
        dump: MemoryDump, offsets_phys: int, num_syms: int, arch: ArchDefinition
    ) -> int | None:
        """The word where the 6.4 layout keeps `kallsyms_relative_base`, if readable.

        Unmasked: `mask_pointer` would sign-extend a stored zero (the linker's
        literal zero that strategy 4 exists for) into something that looks like
        a VA.
        """
        rb_offset = _align_up(num_syms * 4, arch.pointer_size)
        try:
            return read_pointer_bits(dump, arch, offsets_phys + rb_offset)
        except (OutOfBoundsError, OSError, struct.error):
            return None

    def _classify_decoded_container(
        self,
        dump: MemoryDump,
        anchored: _AnchoredContainerArgs,
        forward: Callable[[], AddressTableReading | None],
    ) -> ContainerPlan:
        """The rungs of `_classify_forward_container` that must decode the array.

        `forward_absolute_u32` before `forward_self_relative` (see
        `_classify_forward_container` for why). The values each rung decodes
        are bound into the reader it selects, so the array is read once.
        """
        absolute_u32 = self._forward_absolute_u32_values(dump, **anchored)
        if absolute_u32 is not None:
            reader = partial(
                self._read_forward_absolute_u32_address_table,
                dump,
                **anchored,
                values=absolute_u32,
            )
            evidence = EVIDENCE_ANCHOR_AGREEMENT
            return ContainerPlan(CONTAINER_FORWARD_ABSOLUTE_U32, evidence, (reader, forward))
        offsets = self._self_relative_offsets(
            dump, anchored["offsets_phys"], anchored["num_syms"], anchored["arch"]
        )
        if offsets is not None:
            reader = partial(
                self._read_self_relative_address_table, dump, **anchored, offsets=offsets
            )
            evidence = EVIDENCE_BIJECTION
            return ContainerPlan(CONTAINER_FORWARD_SELF_RELATIVE, evidence, (reader, forward))
        return ContainerPlan(shape=None, readers=(forward,))

    def _read_forward_address_table(
        self,
        dump: MemoryDump,
        *,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        markers_estimated_num_syms: int,
    ) -> AddressTableReading | None:
        """Read the address table located AFTER token_index (kernel 6.4+).

        Layout after token_index:
            [offsets: i32 * num_syms] [relative_base: PTR]

        `_find_forward_base` tries four strategies for relative_base; resolution
        uses the ABSOLUTE_PERCPU encoding on x86_64 SMP (< 6.15) and unsigned
        offsets elsewhere. Returns `(addresses, base)`, or None; the base is built
        only once every validation gate has passed.
        """
        pointer_size = arch.pointer_size
        best_estimate = max(num_syms, markers_estimated_num_syms)
        max_read = min(best_estimate * 4 + pointer_size + 1024, 8 * 1024 * 1024)
        try:
            data = dump.read(offsets_phys, max_read)
        except Exception:
            return None
        found = self._find_forward_base(data, num_syms, markers_estimated_num_syms, arch)
        if found is None or found.num_syms == 0:
            return None
        return self._resolve_forward_table(data, offsets_phys, num_syms, found, arch)

    def _find_forward_base(
        self,
        data: bytes,
        num_syms: int,
        markers_estimated_num_syms: int,
        arch: ArchDefinition,
    ) -> _ForwardBaseFind | None:
        """The first of the four strategies that finds `kallsyms_relative_base`.

        *data* starts at the offsets array and was read using the larger of
        the two num_syms estimates, so it holds the offsets and the base.
        """
        endian = arch.endianness.value
        rb_fmt = f"{endian}Q" if arch.pointer_size == 8 else f"{endian}I"
        found = self._forward_base_by_markers(data, markers_estimated_num_syms, rb_fmt, arch)
        if found is None and num_syms > 0:
            found = self._forward_base_at_num_syms(data, num_syms, rb_fmt, arch)
        if found is None:
            found = self._forward_base_by_scan(data, rb_fmt, arch)
        if found is None and num_syms > 0 and self._may_infer_base():
            found = self._forward_base_inferred(data, num_syms, arch)
        return found

    @staticmethod
    def _forward_base_word(
        data: bytes, candidate_n: int, rb_fmt: str, pointer_size: int
    ) -> tuple[int, int] | None:
        """``(offset, word)`` where a *candidate_n*-entry array's base would sit.

        The offset is `candidate_n * 4` aligned up to pointer size (the
        kernel's ALGN directive); None when the word is past *data*.
        """
        rb_offset = _align_up(candidate_n * 4, pointer_size)
        if rb_offset + pointer_size > len(data):
            return None
        return rb_offset, struct.unpack_from(rb_fmt, data, rb_offset)[0]

    def _forward_base_by_markers(
        self, data: bytes, markers_estimated_num_syms: int, rb_fmt: str, arch: ArchDefinition
    ) -> _ForwardBaseFind | None:
        """Strategy 1: direct lookup using the markers-estimated num_syms.

        Markers give count * 256; actual num_syms is in
        [count*256 - 255, count*256], so each candidate is tried. The found
        count is `candidate_n` directly,
        NOT rb_offset // 4: rb_offset includes pointer-alignment padding, so
        rb_offset // 4 can be larger than the real symbol count on ARM64
        (pointer_size=8) when N is odd.
        """
        if markers_estimated_num_syms <= 0:
            return None
        lowest = max(1, markers_estimated_num_syms - 256)
        for candidate_n in range(markers_estimated_num_syms, lowest - 1, -1):
            word = self._forward_base_word(data, candidate_n, rb_fmt, arch.pointer_size)
            if word is not None and self._is_acceptable_base(word[1], arch):
                logger.info(
                    "Forward table: direct lookup via markers, num_syms=%d, relative_base=%#x",
                    candidate_n,
                    word[1],
                )
                return _ForwardBaseFind(word[1], word[0], candidate_n, "forward_markers_num_syms")
        return None

    def _forward_base_at_num_syms(
        self, data: bytes, num_syms: int, rb_fmt: str, arch: ArchDefinition
    ) -> _ForwardBaseFind | None:
        """Strategy 2: direct lookup using the backward-walk num_syms.

        Reads the same word the classifier read, but out of the 8 MiB-capped
        *data* rather than the dump: that buffer is the bound this strategy
        must decline against.
        """
        word = self._forward_base_word(data, num_syms, rb_fmt, arch.pointer_size)
        if word is None or not self._is_acceptable_base(word[1], arch):
            return None
        logger.info(
            "Forward table: direct lookup via num_syms, num_syms=%d, relative_base=%#x",
            num_syms,
            word[1],
        )
        return _ForwardBaseFind(word[1], word[0], num_syms, "forward_backward_walk_num_syms")

    def _forward_base_by_scan(
        self, data: bytes, rb_fmt: str, arch: ArchDefinition
    ) -> _ForwardBaseFind | None:
        """Strategy 3: hardened forward scan (fallback with strict validation).

        Real kernels have at least `_MIN_NUM_SYMS_SCAN` symbols, and the i32
        preceding the base must be a valid offset.
        """
        endian = arch.endianness.value
        va_min, all_ones = _kernel_va_min(arch), _all_ones(arch.pointer_size)
        for off in range(0, len(data) - arch.pointer_size, 4):
            val = struct.unpack_from(rb_fmt, data, off)[0]
            if val < va_min or val == all_ones or not self._is_acceptable_base(val, arch):
                continue
            candidate_num = off // 4
            if candidate_num < _MIN_NUM_SYMS_SCAN:
                continue
            if off >= 4:
                prev = struct.unpack_from(f"{endian}i", data, off - 4)[0]
                if not (-_MAX_RELATIVE_OFFSET <= prev <= _MAX_RELATIVE_OFFSET):
                    continue
            logger.info(
                "Forward table: scan fallback, num_syms=%d, relative_base=%#x",
                candidate_num,
                val,
            )
            return _ForwardBaseFind(val, off, candidate_num, "forward_scan_fallback")
        return None

    def _forward_base_inferred(
        self, data: bytes, num_syms: int, arch: ArchDefinition
    ) -> _ForwardBaseFind | None:
        """Strategy 4: infer relative_base from a link-time constant.

        A relative_base stored as 0 means this copy of the image never booted
        (on AArch64 the slot is a RELA relocation `__relocate_kernel` fills at
        boot), so strategies 1-3 failing usually means the wrong copy was
        found. When a base is inferred anyway it comes from the release-gated
        `_inferred_base_candidates`: every candidate is a kernel VA, so no test
        over the resolved addresses can choose between them. The word exists
        (holding the linker's 0), so its offset is still reported.
        """
        sample = self._inference_sample(data, num_syms, arch.endianness.value)
        if sample is None:
            return None
        kimage = self._first_link_base(sample, arch)
        if kimage is None:
            logger.info(
                "Forward table: relative_base stored as 0 and no link base was accepted "
                "for kernel version %r — leaving the base unknown",
                self._kernel_version,
            )
            return None
        logger.info(
            "Forward table: inferred relative_base=%#x from a "
            "link-time constant (stored value was 0), num_syms=%d",
            kimage,
            num_syms,
        )
        rb_offset = _align_up(num_syms * 4, arch.pointer_size)
        strategy = "forward_inferred_kimage_vaddr"
        return _ForwardBaseFind(kimage, rb_offset, num_syms, strategy, "link")

    def _first_link_base(self, sample: Sequence[int], arch: ArchDefinition) -> int | None:
        """The first acceptable inferred base that keeps *sample* in kernel space."""
        all_ones, kernel_va_min = _all_ones(arch.pointer_size), _kernel_va_min(arch)
        for kimage in self._inferred_base_candidates(arch):
            if not self._is_acceptable_base(kimage, arch):
                continue
            test_resolved = [(kimage + (o & 0xFFFF_FFFF)) & all_ones for o in sample]
            if self._mostly_in_kernel(test_resolved, kernel_va_min):
                return kimage
        return None

    @staticmethod
    def _inference_sample(data: bytes, num_syms: int, endian: str) -> list[int] | None:
        """A mid-array sample of plausible relative offsets, or None.

        Valid offsets should be positive and monotonically increasing.
        """
        sample_n = min(32, num_syms)
        mid_off = (num_syms // 2) * 4
        if mid_off + sample_n * 4 > len(data):
            return None
        sample = list(struct.unpack_from(f"{endian}{sample_n}i", data, mid_off))
        mono_increasing = all(sample[i] < sample[i + 1] for i in range(len(sample) - 1))
        all_positive = all(0 <= s < _MAX_RELATIVE_OFFSET for s in sample)
        return sample if mono_increasing and all_positive else None

    @staticmethod
    def _forward_count_agrees(found: _ForwardBaseFind, num_syms: int) -> bool:
        """Cross-validate the found count against the caller's num_syms.

        A +-1 difference is alignment rounding; a larger gap means a
        false-positive relative_base (common on kernels without a forward table).
        """
        if num_syms > 0 and abs(found.num_syms - num_syms) > 1:
            logger.debug(
                "Forward table: actual_num_syms=%d vs caller num_syms=%d "
                "(delta=%d) — rejecting false-positive relative_base",
                found.num_syms,
                num_syms,
                found.num_syms - num_syms,
            )
            return False
        return True

    def _resolve_forward_table(
        self,
        data: bytes,
        offsets_phys: int,
        num_syms: int,
        found: _ForwardBaseFind,
        arch: ArchDefinition,
    ) -> AddressTableReading | None:
        """The offsets in *data* resolved against *found*'s base, if they validate.

        Uses the caller's num_syms when available: it comes from the
        kallsyms_num_syms field and matches the decoded symbol count. The
        found count is derived from offset/alignment arithmetic and can be off
        by 1 on ARM64 (pointer_size=8, odd symbol count).

        The base itself was already gated by `_is_acceptable_base` in
        whichever strategy resolved it; the validation here only confirms that
        adding the offsets to it keeps landing in kernel space.
        """
        if not self._forward_count_agrees(found, num_syms):
            return None
        read_count = num_syms if num_syms > 0 else found.num_syms
        if read_count * 4 > len(data):
            return None
        offsets = list(struct.unpack_from(f"{arch.endianness.value}{read_count}i", data, 0))
        resolved = self._resolve_offsets(offsets, found.value, arch)
        if not self._mostly_in_kernel(resolved, _kernel_va_min(arch)):
            logger.debug(
                "Forward table validation failed: mid-array sample of %d "
                "addresses left the kernel VA range (relative_base=%#x)",
                len(resolved),
                found.value,
            )
            return None
        return resolved, found.resolved_base(offsets_phys)

    def _read_self_relative_address_table(
        self,
        dump: MemoryDump,
        *,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        all_decoded: Sequence[tuple[str, str]],
        anchors_phys: Mapping[str, int],
        offsets: list[int] | None = None,
    ) -> AddressTableReading | None:
        """Read the self-relative `kallsyms_offsets` array Linux 7.0 introduced.

        ``addr(i) = &kallsyms_offsets[i] + kallsyms_offsets[i]``, so the table
        fixes addresses only relative to itself; the frame comes from
        `arch.link_text_bases` and the result is in the **link** frame. The KASLR
        shift is then unmeasurable from kallsyms alone (`LINK_FRAME_WARNING`).
        `anchors_phys` feeds `_self_relative_phys_agrees`; `offsets` is the
        classifier's decode, or None to decode here.
        """
        rel = offsets
        if rel is None:
            rel = self._self_relative_offsets(dump, offsets_phys, num_syms, arch)
        if rel is None or not self._self_relative_phys_agrees(
            rel, all_decoded, offsets_phys, anchors_phys
        ):
            return None
        anchored = self._anchor_self_relative_frame(rel, all_decoded, arch)
        if anchored is None:
            return None
        return self._resolve_self_relative(rel, anchored, offsets_phys, num_syms, arch)

    def _resolve_self_relative(
        self,
        rel: Sequence[int],
        anchored: tuple[int, str],
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
    ) -> AddressTableReading | None:
        """*rel* placed at the anchored `kallsyms_offsets` VA, if mostly kernel VAs."""
        offsets_va, strategy = anchored
        all_ones = _all_ones(arch.pointer_size)
        resolved = [(offsets_va + r) & all_ones for r in rel]
        if not self._mostly_in_kernel(resolved, _kernel_va_min(arch)):
            logger.debug(
                "Self-relative table rejected: mid-array sample left the "
                "kernel VA range (offsets_va=%#x)",
                offsets_va,
            )
            return None
        logger.info(
            "Self-relative kallsyms table: %d symbols, kallsyms_offsets at %#x (link frame), %s",
            num_syms,
            offsets_va,
            strategy,
        )
        return resolved, ResolvedBase(
            None,
            strategy,
            "link",
            table_phys=offsets_phys,
            relative_base_phys=None,
            table_symbol=_OFFSETS_SYMBOL,
            offsets_va=offsets_va,
            container=CONTAINER_FORWARD_SELF_RELATIVE,
        )

    def _read_forward_absolute_u32_address_table(
        self,
        dump: MemoryDump,
        *,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        all_decoded: Sequence[tuple[str, str]],
        anchors_phys: Mapping[str, int],
        values: list[int] | None = None,
    ) -> AddressTableReading | None:
        """Read 7.0's forward array of bare absolute u32 addresses.

        Exercised only by synthetic fixtures; no real image of this shape has been
        seen. The encoding is the pre-4.6 32-bit one, but the array sits after
        `kallsyms_token_index`. A ``!CONFIG_RELOCATABLE`` image cannot have been
        relocated, so ``"link"`` is reported. The symbol is `_OFFSETS_SYMBOL`:
        7.0 always emits the label `kallsyms_offsets`. `values` is the
        classifier's decode, or None to decode here.
        """
        addresses = values
        if addresses is None:
            addresses = self._forward_absolute_u32_values(
                dump,
                offsets_phys=offsets_phys,
                num_syms=num_syms,
                arch=arch,
                all_decoded=all_decoded,
                anchors_phys=anchors_phys,
            )
        if addresses is None:
            return None
        logger.info(
            "Forward absolute-u32 kallsyms table: %d symbols at %#x, %#x..%#x (link frame)",
            num_syms,
            offsets_phys,
            addresses[0],
            addresses[-1],
        )
        return addresses, ResolvedBase(
            None,
            "forward_absolute_u32",
            "link",
            table_phys=offsets_phys,
            relative_base_phys=None,
            table_symbol=_OFFSETS_SYMBOL,
            container=CONTAINER_FORWARD_ABSOLUTE_U32,
        )

    def _forward_absolute_u32_values(
        self,
        dump: MemoryDump,
        *,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        all_decoded: Sequence[tuple[str, str]],
        anchors_phys: Mapping[str, int],
    ) -> list[int] | None:
        """Return the forward absolute-`u32` array, or None if this is not one.

        Five gates, cheapest first:

        1. ``arch.pointer_size == 4``: the container exists only for
           ``!CONFIG_64BIT``, so nothing below runs on a 64-bit image.
        2. ``num_syms >= _MIN_KERNEL_NUM_SYMBOLS``.
        3. Non-decreasing values (kallsyms is address-sorted; aliases share an
           address).
        4. `_mostly_in_kernel`, sampled mid-array (see `_mid_sample_window`).
        5. `_forward_absolute_phys_agrees`, which must find a real anchor:
           gates 3 and 4 are satisfied by any sorted run of kernel pointers in
           `.rodata`, so here anchor agreement is the identification.
        """
        if arch.pointer_size != 4 or num_syms < _MIN_KERNEL_NUM_SYMBOLS:
            return None
        endian = arch.endianness.value
        try:
            data = dump.read(offsets_phys, num_syms * 4)
        except (OutOfBoundsError, OSError, struct.error):
            return None
        if len(data) < num_syms * 4:
            return None
        values = self._read_typed_array(data, 0, num_syms, endian, "I", 4)
        if any(earlier > later for earlier, later in pairwise(values)):
            return None
        if not self._mostly_in_kernel(values, _kernel_va_min(arch)):
            return None
        if not self._forward_absolute_phys_agrees(values, all_decoded, offsets_phys, anchors_phys):
            return None
        return values

    @staticmethod
    def _forward_absolute_phys_agrees(
        values: Sequence[int],
        all_decoded: Sequence[tuple[str, str]],
        offsets_phys: int,
        anchors_phys: Mapping[str, int],
    ) -> bool:
        """Whether *values* and the offsets this decode located share one map.

        Within the kernel image the virtual and physical maps differ by one
        constant, so every anchor must imply the same ``va - pa`` (duplicate
        names each count; see `_anchor_implications`). Unlike
        `_self_relative_phys_agrees`, which has a bijection behind it, a table
        naming no anchor is rejected. The constant must also place
        `kallsyms_offsets` itself (``va_minus_pa + offsets_phys``) inside the
        span the table describes, since the kallsyms tables live in the image's
        `.rodata`.
        """
        implications = _anchor_implications(values, all_decoded, anchors_phys)
        if not implications:
            logger.debug(
                "Forward absolute-u32 table rejected: it names none of the "
                "kallsyms tables this decode located, so nothing identifies it"
            )
            return False
        va_minus_pa = implications[0][1]
        for name, implied in implications[1:]:
            if implied != va_minus_pa:
                logger.debug(
                    "Forward absolute-u32 table rejected: %s implies "
                    "va - pa = %#x, an earlier anchor implied %#x",
                    name,
                    implied,
                    va_minus_pa,
                )
                return False
        return values[0] <= va_minus_pa + offsets_phys <= values[-1]

    def _self_relative_offsets(
        self,
        dump: MemoryDump,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
    ) -> list[int] | None:
        """Return `rel[j] = 4*j + offsets[j]`, or None if this is not that array.

        `rel` is the frame-free half of the decode, so every gate that does not
        need a frame is applied here. Gates, cheapest first: no acceptable base
        word (`_holds_forward_base_word`); a `kallsyms_seqs_of_names` sample
        whose entries index the table (`_SEQS_SAMPLE`); sorted and image-sized
        (`_sorted_self_relative`); and last, the whole seqs array is a bijection
        onto ``range(num_syms)``, as a sort order over the names must be.
        """
        if num_syms < _MIN_KERNEL_NUM_SYMBOLS:
            return None
        table_bytes = num_syms * 4
        data = self._read_self_relative_window(dump, offsets_phys, num_syms)
        if data is None or self._holds_forward_base_word(data, table_bytes, arch):
            return None
        if not self._seqs_entries_in_range(
            data, table_bytes, min(num_syms, _SEQS_SAMPLE), num_syms
        ):
            return None
        rel = self._sorted_self_relative(data, num_syms, arch.endianness.value)
        if rel is None or not self._seqs_is_a_permutation(data, table_bytes, num_syms):
            return None
        return rel

    @staticmethod
    def _read_self_relative_window(
        dump: MemoryDump, offsets_phys: int, num_syms: int
    ) -> bytes | None:
        """The offsets array plus the `kallsyms_seqs_of_names` after it, whole."""
        wanted = num_syms * 4 + num_syms * _SEQS_OF_NAMES_ELEM
        try:
            data = dump.read(offsets_phys, wanted)
        except (OutOfBoundsError, OSError, struct.error):
            return None
        if len(data) < wanted:
            return None
        return data

    def _holds_forward_base_word(self, data: bytes, table_bytes: int, arch: ArchDefinition) -> bool:
        """Whether an acceptable base sits where the base-relative layout keeps one.

        Asserting the base's absence makes the two forward layouts disjoint.
        `_classify_forward_container` applies the same test to the same word;
        this copy keeps `_self_relative_offsets` correct when called directly,
        and a test asserts the two never disagree.
        """
        pointer_size = arch.pointer_size
        rb_offset = _align_up(table_bytes, pointer_size)
        if rb_offset + pointer_size > len(data):
            return False
        endian = arch.endianness.value
        rb_fmt = f"{endian}Q" if pointer_size == 8 else f"{endian}I"
        return self._is_acceptable_base(struct.unpack_from(rb_fmt, data, rb_offset)[0], arch)

    @staticmethod
    def _sorted_self_relative(data: bytes, num_syms: int, endian: str) -> list[int] | None:
        """`rel[j] = 4*j + offsets[j]`, if sorted and image-sized; else None.

        kallsyms is address-sorted, so the sort test is exact. A base-relative
        array is sorted in its raw values; this one only after the slot
        distance is added.
        """
        offsets = struct.unpack_from(f"{endian}{num_syms}i", data, 0)
        rel = [4 * j + off for j, off in enumerate(offsets)]
        if any(earlier > later for earlier, later in pairwise(rel)):
            return None
        span = rel[-1] - rel[0]
        if not _MIN_IMAGE_SPAN <= span <= _MAX_IMAGE_SPAN:
            return None
        return rel

    @staticmethod
    def _seqs_entry(data: bytes, start: int, index: int) -> int:
        """One `kallsyms_seqs_of_names` entry: three **big-endian** bytes.

        Big-endian whatever the kernel's own byte order (see
        `_SEQS_OF_NAMES_ELEM`).
        """
        off = start + index * _SEQS_OF_NAMES_ELEM
        return int.from_bytes(data[off : off + _SEQS_OF_NAMES_ELEM], "big")

    @classmethod
    def _seqs_entries_in_range(cls, data: bytes, start: int, count: int, num_syms: int) -> bool:
        """Whether the first *count* entries could index this symbol table."""
        entries = cls._seqs_entries(data, start, count)
        return not entries or max(entries) < num_syms

    @classmethod
    def _seqs_is_a_permutation(cls, data: bytes, start: int, num_syms: int) -> bool:
        """Whether the whole array is a bijection onto ``range(num_syms)``."""
        entries = cls._seqs_entries(data, start, num_syms)
        return len(entries) == num_syms and set(entries) == set(range(num_syms))

    @classmethod
    def _seqs_entries(cls, data: bytes, start: int, count: int) -> list[int]:
        """The first *count* `kallsyms_seqs_of_names` entries, decoded once."""
        return [cls._seqs_entry(data, start, index) for index in range(count)]

    def _anchor_self_relative_frame(
        self,
        rel: Sequence[int],
        all_decoded: Sequence[tuple[str, str]],
        arch: ArchDefinition,
    ) -> tuple[int, str] | None:
        """Place a frame-free `rel` array in the link frame, or decline.

        Uses `arch.link_text_bases`, not `_inferred_base_candidates`: the latter
        falls back to `default_kernel_base`, the text *floor* (16 MiB below
        `_text` on x86_64), which would shift every symbol by a gap
        `_mostly_in_kernel` cannot notice.
        """
        anchor = self._self_relative_anchor_index(all_decoded)
        if anchor is None:
            logger.debug(
                "Self-relative table carries neither %s; no link anchor",
                " nor ".join(_SELF_RELATIVE_ANCHOR_NAMES),
            )
            return None
        index, name = anchor
        if index >= len(rel):
            return None
        candidates = arch.link_text_bases(self._kernel_version)
        if not candidates:
            logger.info(
                "Self-relative table found but %s models no link text base "
                "for kernel version %r — declining rather than guessing",
                type(arch).__name__,
                self._kernel_version,
            )
            return None
        return self._first_link_frame(name, candidates, rel, index, arch)

    def _first_link_frame(
        self,
        name: str,
        candidates: Sequence[int],
        rel: Sequence[int],
        index: int,
        arch: ArchDefinition,
    ) -> tuple[int, str] | None:
        """``(offsets_va, strategy)`` for the first link base that places *name*."""
        for link_base in candidates:
            offsets_va = self._offsets_va_for_link_base(name, link_base, rel, index, arch)
            if offsets_va is not None:
                strategy = f"forward_self_relative_link_{name.lstrip('_')}"
                return offsets_va, strategy
        return None

    def _offsets_va_for_link_base(
        self,
        name: str,
        link_base: int,
        rel: Sequence[int],
        index: int,
        arch: ArchDefinition,
    ) -> int | None:
        """Place `rel` so that *name* sits at *link_base* unslid, or decline.

        The frame must read back as zero slide with `kimage_vaddr ==
        link_base` (`deshift` re-reads these symbols), *name* must be a kernel
        image VA, and the whole array must land in the kernel text range.
        """
        link_va = self._zero_shift_va(name, link_base, arch)
        if link_va is None:
            return None
        reading = arch.resolve_kimage({name: link_va}, kernel_version=self._kernel_version)
        if reading is None or reading.kaslr_shift != 0:
            return None
        if reading.kimage_vaddr != link_base:
            return None
        if not arch.is_kernel_image_va(link_va, kernel_version=self._kernel_version):
            return None
        offsets_va = link_va - rel[index]
        low, high = arch.kernel_text_vaddr_range
        if not low <= offsets_va + rel[0] or offsets_va + rel[-1] > high:
            return None
        return offsets_va

    @staticmethod
    def _self_relative_anchor_index(
        all_decoded: Sequence[tuple[str, str]],
    ) -> tuple[int, str] | None:
        """Lowest index of the best available anchor symbol, with its name.

        Only text-type instances count. One pass over the table rather than one
        per candidate name.
        """
        found: dict[str, int] = {}
        for index, (sym_type, sym_name) in enumerate(all_decoded):
            if (
                sym_name in _SELF_RELATIVE_ANCHOR_NAMES
                and sym_type in _TEXT_SYMBOL_TYPES
                and sym_name not in found
            ):
                found[sym_name] = index
        for wanted in _SELF_RELATIVE_ANCHOR_NAMES:
            if wanted in found:
                return found[wanted], wanted
        return None

    def _zero_shift_va(self, name: str, link_base: int, arch: ArchDefinition) -> int | None:
        """The VA *name* holds when the kernel sits at *link_base* unslid.

        Every `resolve_kimage` is affine in its input, so one probe inverts it
        exactly and this reader never has to restate an architecture's own
        relationship between `_text`, `_stext` and its link base.
        """
        probe = link_base + _ZERO_SHIFT_PROBE
        reading = arch.resolve_kimage({name: probe}, kernel_version=self._kernel_version)
        if reading is None or reading.kimage_vaddr != link_base:
            return None
        return probe - reading.kaslr_shift

    def _self_relative_phys_agrees(
        self,
        rel: Sequence[int],
        all_decoded: Sequence[tuple[str, str]],
        offsets_phys: int,
        anchors_phys: Mapping[str, int],
    ) -> bool:
        """Cross-check `rel` against physical offsets this decode already knows.

        In the image, ``rel[idx(X)] == phys(X) - phys(kallsyms_offsets)`` for
        every anchor instance X; this catches names and offsets paired wrongly. A
        table naming no anchor passes (the `kallsyms_*` family may be excluded).
        """
        for index, (_, name) in enumerate(all_decoded):
            if index >= len(rel):
                break
            expected_phys = anchors_phys.get(name)
            if expected_phys is None:
                continue
            expected = expected_phys - offsets_phys
            if rel[index] != expected:
                logger.debug(
                    "Self-relative table rejected: %s sits at rel %+d but its "
                    "physical offset implies %+d",
                    name,
                    rel[index],
                    expected,
                )
                return False
        return True

    def _resolve_offsets(
        self,
        offsets: list[int],
        relative_base: int,
        arch: ArchDefinition,
    ) -> list[int]:
        """Resolve i32 offsets to virtual addresses, arch-aware.

        - x86_64: May use ABSOLUTE_PERCPU (kernel < 6.15).
          Positive = absolute percpu address, negative = relative_base - 1 - offset.
          See `_uses_absolute_percpu` for how the encoding is recognised.
        - All other archs: simple unsigned: addr = relative_base + (u32)offset.
        """
        mask = _all_ones(arch.pointer_size)

        if arch.has_absolute_percpu and self._uses_absolute_percpu(offsets):
            # ABSOLUTE_PERCPU: positive = absolute, negative = relative
            return [
                (off & mask) if off >= 0 else ((relative_base - 1 - off) & mask) for off in offsets
            ]

        # Default: simple unsigned offsets (all archs, or x86_64 >= 6.15)
        return [(relative_base + (off & 0xFFFF_FFFF)) & mask for off in offsets]

    @staticmethod
    def _uses_absolute_percpu(offsets: list[int]) -> bool:
        """Return True if *offsets* carry the ABSOLUTE_PERCPU signed encoding.

        A single negative entry settles it: unsigned offsets read negative only
        past 2 GiB. A positive (percpu) entry is not required, since a
        `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, all negative.
        """
        return any(off < 0 for off in offsets[:_PERCPU_DETECT_SAMPLE])

    # ------------------------------------------------------------------
    # Address format detection helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _mid_sample_window(n: int, cap: int = 32) -> tuple[int, int]:
        """Return `(start_index, count)` for a sample window centered on `n`.

        Centering on the middle rather than the head matters wherever a
        table's head is not representative of the whole: on x86_64 with
        CONFIG_KALLSYMS_ABSOLUTE_PERCPU, the first few hundred entries are
        percpu symbols with small positive addresses that would fail a
        kernel-VA check even though the table is otherwise valid.
        """
        mid = n // 2
        count = min(cap, n)
        start = max(0, mid - count // 2)
        return start, count

    @staticmethod
    def _mostly_in_kernel(resolved: list[int], va_min: int) -> bool:
        """Return True if a mid-array sample of *resolved* lands in kernel VA space.

        A sanity check on the offsets, not the base (every ARM64 link base is a
        kernel VA); see `_mid_sample_window` and `_is_acceptable_base`.
        """
        sample_start, sample_n = KallsymsScanner._mid_sample_window(len(resolved))
        sample = resolved[sample_start : sample_start + sample_n]
        return sum(1 for a in sample if a >= va_min) >= sample_n * 3 // 4

    @staticmethod
    def _check_address_format(
        data: bytes,
        table_start: int,
        sample_count: int,
        endian: str,
        fmt_char: str,
        elem_size: int,
        predicate: Callable[[int], bool],
        start_index: int = 0,
    ) -> bool:
        """Check if sampled values match the given address format predicate.

        Sampling begins at `table_start + start_index * elem_size`, so a
        caller can validate a window elsewhere than the head (see
        `_mid_sample_window`) without shifting `table_start` itself.
        """
        window_start = table_start + start_index * elem_size
        if window_start + sample_count * elem_size > len(data):
            return False
        plausible = 0
        for i in range(sample_count):
            val = struct.unpack_from(f"{endian}{fmt_char}", data, window_start + i * elem_size)[0]
            if predicate(val):
                plausible += 1
        return plausible >= sample_count * 3 // 4

    # ------------------------------------------------------------------
    # Address reading helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _read_typed_array(
        data: bytes,
        table_start: int,
        num_syms: int,
        endian: str,
        fmt_char: str,
        elem_size: int,
    ) -> list[int]:
        """Read an array of typed values from binary data."""
        fmt = f"{endian}{num_syms}{fmt_char}"
        needed = num_syms * elem_size
        if table_start + needed > len(data):
            needed = len(data) - table_start
            count = needed // elem_size
            fmt = f"{endian}{count}{fmt_char}"
        else:
            count = num_syms
        values = struct.unpack_from(fmt, data, table_start)
        return list(values[:count])

    @staticmethod
    def _read_name_length(data: bytes, pos: int) -> tuple[int, int]:
        """One ``kallsyms_names`` entry's length, and where its bytes start.

        A single byte below 128; a ULEB128 sequence from 6.1 (73bbb94466fd,
        "kallsyms: support "big" kernel symbols"). *pos* must be readable; at most
        four length bytes are read (`_MAX_ULEB128_SHIFT`).
        """
        name_len = data[pos]
        pos += 1
        if name_len & 0x80:
            # ULEB128 continuation
            name_len = name_len & 0x7F
            shift = 7
            while pos < len(data) and data[pos] & 0x80 and shift <= _MAX_ULEB128_SHIFT:
                name_len |= (data[pos] & 0x7F) << shift
                shift += 7
                pos += 1
            if pos < len(data):
                name_len |= (data[pos] & 0x7F) << shift
                pos += 1
        return name_len, pos

    @classmethod
    def _names_span(cls, data: bytes, names_start: int, count: int) -> int | None:
        """Bytes the first *count* entries of ``kallsyms_names`` occupy.

        This is the quantity the kernel records in ``kallsyms_markers``,
        computed from the names side with no shared read. None means the walk
        could not complete (truncated buffer, zero-length or over-long entry).
        """
        pos = names_start
        for _ in range(count):
            if pos >= len(data):
                return None
            name_len, pos = cls._read_name_length(data, pos)
            if name_len == 0 or name_len > _MAX_KALLSYMS_NAME_LEN or pos + name_len > len(data):
                return None
            pos += name_len
        return pos - names_start

    def _decode_first_n_symbols(
        self,
        data: bytes,
        names_start: int,
        tokens: list[str],
        count: int,
    ) -> tuple[list[tuple[str, str]], int]:
        """Decode the first N compressed symbol names.

        Decompression is one ``"".join`` per name: each byte of the entry
        indexes the token table, so expansion is O(n) in the name length.

        The ``"?"`` fallback serves only a tokens list shorter than
        KALLSYMS_TOKEN_COUNT, which every production token reader rejects. A
        byte indexes a 256-entry padded table, so the ``IndexError`` guard is a
        backstop for that invariant.
        """
        result: list[tuple[str, str]] = []
        lookup = _padded_token_table(tokens).__getitem__
        pos = names_start
        for _ in range(count):
            if pos >= len(data):
                break
            name_len, pos = self._read_name_length(data, pos)
            if name_len == 0 or name_len > _MAX_KALLSYMS_NAME_LEN or pos + name_len > len(data):
                break
            try:
                decoded = "".join(map(lookup, data[pos : pos + name_len]))
            except IndexError:  # pragma: no cover — the table is always 256 entries, see docstring
                break
            pos += name_len
            if len(decoded) >= 2:
                result.append((decoded[0], decoded[1:]))
        return result, pos
