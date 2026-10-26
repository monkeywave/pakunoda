"""Kallsyms scanner — finds kernel symbol tables via token table heuristic.

Detection algorithm:
1. Find token_table: 256 consecutive null-terminated printable ASCII strings
2. Cross-validate token_index: u16[256] AFTER token_table (not before!)
3. Walk backward to find markers, names, num_syms
4. Walk further backward past num_syms to find the address table
5. Auto-detect address format (relative i32, absolute u64, absolute u32)
6. Read real symbol addresses and store them in the result

Kernel memory layout (low to high address):
    [addresses] [num_syms] [names] [markers] [token_table] [token_index]

Fixes from prototype:
- token_index searched forward (AFTER token_table), not backward
- Addresses are BEFORE num_syms, not after token_index
- Supports base-relative i32 (4.6+), absolute u64 (pre-6.2), absolute u32 (32-bit)
- Auto-detects address format by sampling values
- Stores real symbol addresses (not placeholder 0)
- ULEB128 name lengths for kernel 6.1+
- Uses join() not string concatenation (O(n) not O(n^2))
- Passes arch endianness to token_index validation

Container shapes, and which kernel release introduced each
---------------------------------------------------------

The layout diagram above describes the *backward* container only, and the
"Addresses are BEFORE num_syms, not after token_index" line above is true of
that one alone -- 6.4 moved the array to the far side of `kallsyms_token_index`
and the diagram has not been redrawn. `ContainerShape` is the authoritative
list; this table records where each shape came from and how that edge is known.
Every "measured" row is a corpus dump this scanner decoded, reporting the named
`base_strategy`.

===========================  ==========  ============================================
container                    introduced  evidence
===========================  ==========  ============================================
backward_absolute_u64        pre-4.6     measured: centos7 3.10.0-1160 ->
                                         `backward_absolute_u64`
backward_absolute_u32        pre-4.6     32-bit form of the same shape
backward_base_relative       4.6         measured: ubuntu 5.15.0-173 ->
                                         `backward_stored_relative_base`; the release
                                         that added CONFIG_KALLSYMS_BASE_RELATIVE
forward_base_relative        6.4         measured: ubuntu 6.8.0-106 (aarch64),
                                         arch 6.19.11, opensuse tumbleweed 6.19.12,
                                         all -> `forward_markers_num_syms`
forward_self_relative        7.0         measured: ubuntu 7.0.0-30 ->
                                         `forward_self_relative_link_text`; cited
                                         below
forward_absolute_u32         7.0         **synthetic only -- no corpus image**; the
                                         `!CONFIG_64BIT && !CONFIG_RELOCATABLE` arm
                                         of the same patch, discussed below
===========================  ==========  ============================================

The 7.0 edge is the only one pinned to a patch rather than inferred from a
corpus gap. Ard Biesheuvel, "kallsyms: Get rid of kallsyms relative base"
(posted 2026-01-16, Reviewed-by Kees Cook, applied to kbuild-next as patch 2/2
of "Simplify kallsyms offset table generation"), makes `kallsyms_sym_address`
return `offset_to_ptr(kallsyms_offsets + idx)` and has `scripts/kallsyms.c` emit
`.long _text - . + (%d)`, so the stored value is `sym_addr - &offsets[i]`. It
deletes `kallsyms_relative_base` from `kallsyms_internal.h`, `vmcore_info.c` and
the generation scripts, and removes `record_relative_base()`. Corpus evidence
brackets it from below: 6.19.12 is still base-relative, and nothing in the
corpus sits between 6.19.12 and 7.0.0.

Two consequences of that patch are worth stating because neither is visible
from the 7.0 x86_64 image:

* `CONFIG_KALLSYMS_BASE_RELATIVE` no longer exists, so "base-relative" is not a
  config a modern kernel can turn off -- it is simply the shape 6.4 through 6.19
  used.
* For `!CONFIG_64BIT && !CONFIG_RELOCATABLE` the same patch keeps a bare
  absolute u32 in an array still *named* `kallsyms_offsets`. That is a sixth
  shape, `forward_absolute_u32`, and
  `_read_forward_absolute_u32_address_table` reads it (roadmap R160). The
  element encoding matches the pre-4.6 32-bit container, but the position does
  not -- `_read_address_table` looks backward, at
  ``num_syms_offset - abs32_table_size``, while 7.0 keeps the array forward, so
  the older reader can never reach it.

  **Synthetic-only -- no corpus image.** `CONFIG_RELOCATABLE` is default-y on
  x86 and the corpus holds no `!CONFIG_64BIT && !CONFIG_RELOCATABLE` kernel, so
  every gate that reader applies is asserted against a synthetic fixture and the
  reader has never seen a real dump. Say so plainly wherever it is quoted. What
  keeps it from costing anything on the images that *do* exist is its first
  gate, ``arch.pointer_size == 4``: on every 64-bit image the arm is skipped
  before a byte is read, so the classification of every corpus profile is
  byte-identical to what it was before this shape existed.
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
#: offset}`` for every table the decode located. The key is defined here, at
#: the producer, and imported by the consumer rather than spelled twice.
ANCHOR_PHYS_KEY = "anchor_phys"

#: `ScanResult.metadata` key holding how many entries the decode expanded --
#: the number the count the kernel stored at ``kallsyms_num_syms`` must match.
DECODED_ENTRIES_KEY = "decoded_entries"

#: `ScanResult.metadata` key set to True on a located table the running
#: kernel's vmcoreinfo note contradicts. Recorded once per table by
#: `KallsymsScanner._record_running_kernel_verdict`, only when a note exists,
#: and read by the scan's ranking and by the pipeline's warning.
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
#: constant yields addresses that are already de-shifted. Volatility wants the
#: link frame either way, so both are usable -- but only the runtime frame lets
#: a KASLR shift be measured, and reporting one for the other is a lie.
BaseFrame = Literal["runtime", "link"]

#: Which physical shape the symbol-address array had -- how many words it
#: stored, how wide they were, whether a `kallsyms_relative_base` word existed
#: at all, and which side of `kallsyms_num_syms` the array sat on.
#:
#: This is *orthogonal* to `ResolvedBase.strategy`, and the two must not be
#: derived from each other. The strategy says how a *base* was obtained; the
#: container says what *shape* the array had. The clearest case is
#: `forward_inferred_kimage_vaddr`: that strategy invents a base for a container
#: that unambiguously HAS a `kallsyms_relative_base` word -- one holding the
#: linker's literal zero -- so its container is `forward_base_relative` even
#: though nothing was read out of that word. A strategy-to-container lookup
#: would have to encode that exception, and would encode it in a table nobody
#: remembers to update when a seventh strategy arrives. Every reader therefore
#: states its own container explicitly at construction.
#:
#: Spelled as a `Literal` plus named constants rather than an `Enum`, for the
#: reason written down at `core/deshift.py:52-60`: these strings are published
#: verbatim into `ScanResult.metadata` and JSON-serialised, so an enum would
#: only have to be unwrapped again at every boundary, while a bare string
#: literal typo fails open -- an `== "forward_base_relatve"` test is simply
#: never true and the caller silently reads the wrong shape.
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
    """Fail *at type-check time* on a `ContainerShape` nobody handled.

    `typing.assert_never` is 3.11, and this project targets 3.10 with no
    runtime dependency beyond `click` and `jsonschema`, so `typing_extensions`
    is not available to import it from. A parameter annotated `NoReturn` is the
    pre-3.11 spelling of the same check and mypy treats it identically: a
    `match` whose arms do not narrow the argument to `Never` fails the call
    here, which is the whole point -- a seventh `ContainerShape` must not be
    able to ship without an answer.

    Raising rather than returning keeps the runtime honest for the case mypy
    cannot see, which is a shape read back out of `ScanResult.metadata`.
    """
    raise AssertionError(f"unhandled container shape: {unhandled!r}")


#: How strongly a classification was *earned*, which is a property of the
#: classification and not of the `ContainerShape` it named. The distinction is
#: not pedantic: it is contingent. If a later rung earned
#: `forward_base_relative` by anchor agreement instead of by one word, the
#: right answer here would flip while the shape stayed identical, so a `match`
#: over shape could not express it.
#:
#: ``single_word`` is all a `forward_base_relative` recognition costs: a
#: *single* pointer-sized word at ``offsets_phys + align(num_syms * 4, ptr)``
#: passing `_is_acceptable_base` -- and on a pre-6.2 image that offset lands in
#: arbitrary `.rodata`, which is full of kernel pointers.
#:
#: ``bijection`` is what a `forward_self_relative` recognition costs: an
#: exhaustive `kallsyms_seqs_of_names` bijection onto ``range(num_syms)``.
#: ``anchor_agreement`` is what a `forward_absolute_u32` recognition costs:
#: `_forward_absolute_phys_agrees`, which must locate a real anchor and place
#: `kallsyms_offsets` inside the span the table itself describes. Neither is
#: something arbitrary `.rodata` produces.
#:
#: Spelled as a `Literal` for the same reason `ContainerShape` is; see there.
ClassificationEvidence = Literal[
    "single_word",  # forward_base_relative: one acceptable base word
    "bijection",  # forward_self_relative: seqs_of_names is a bijection
    "anchor_agreement",  # forward_absolute_u32: anchors imply one `va - pa`
]

EVIDENCE_SINGLE_WORD: ClassificationEvidence = "single_word"
EVIDENCE_BIJECTION: ClassificationEvidence = "bijection"
EVIDENCE_ANCHOR_AGREEMENT: ClassificationEvidence = "anchor_agreement"

#: The evidence strengths worth a *candidate*: strong enough that when the
#: classification's own readers all decline, handing the candidate on to the
#: backward reader can only manufacture a false positive rather than rescue it.
#: `_read_address_table_for_candidate` reads this set and nothing else.
#:
#: `EVIDENCE_SINGLE_WORD` is deliberately absent. Staking a candidate on one
#: word would turn a cheap misclassification, which used to cost nothing
#: because the backward reader rescued it, into a lost table -- so a
#: `forward_base_relative` classification keeps falling through, exactly as it
#: did before R160.
_CONCLUSIVE_EVIDENCE: frozenset[ClassificationEvidence] = frozenset(
    {EVIDENCE_BIJECTION, EVIDENCE_ANCHOR_AGREEMENT}
)


def _shape_is_forward(shape: ContainerShape) -> bool:
    """Whether *shape* keeps its address array AFTER `kallsyms_token_index`.

    The one place the six shapes are enumerated rather than compared one at a
    time, and the reason it is a `match` with `assert_never` rather than a
    ``shape.startswith("forward_")`` test: a seventh member added to
    `ContainerShape` without a decision about which side of
    `kallsyms_num_syms` it lives on fails `mypy` here, at the point where that
    decision is load-bearing, instead of being answered by a string prefix
    nobody chose. `assert_never` is the only thing in this repository that
    makes a half-finished container a *type* error.

    `ContainerPlan.__post_init__` is the caller. Only `_classify_forward_container`
    ever builds a plan, so a plan naming a *backward* shape is a construction
    error and not a container -- checking it there is what keeps this guard on
    a path production runs, rather than one only its own tests reach.

    The question it answers is about *position*: which side of
    `kallsyms_num_syms` the address array lives on. How strongly a
    classification was earned is a separate question with a separate answer,
    `ClassificationEvidence`, because it is a property of the classification
    rather than of the shape.
    """
    match shape:
        case "forward_base_relative" | "forward_self_relative" | "forward_absolute_u32":
            return True
        case "backward_base_relative" | "backward_absolute_u64" | "backward_absolute_u32":
            return False
        case _:
            _assert_never(shape)


# `CONTAINER_UNKNOWN` -- the *absence* of a container, deliberately not a sixth
# `ContainerShape` member -- and `KALLSYMS_CONTAINER_KEY`, the
# `ScanResult.metadata` key holding one of the shapes above, are imported at the
# top of this module from `core.deshift` rather than defined here beside
# `ContainerShape`.
#
# They moved there when the de-shift started carrying the container through into
# the run's own metadata, because `core` imports only `core`, `arch` and
# `errors` -- never `scanners` -- so the producer cannot be the home of a name
# `core.deshift` needs. Still one spelling shared by producer and consumers,
# like `ANCHOR_PHYS_KEY`; only the direction of the import is reversed.


@dataclass(frozen=True)
class ResolvedBase:
    """How a kallsyms address table's base was obtained, and in which frame.

    `value` is None for absolute address tables, which carry no separate base,
    and for the self-relative layout Linux 7.0 introduced, which has no
    `kallsyms_relative_base` word at all -- there `offsets_va` carries the
    frame instead. Publishing a number under the name of a word that does not
    exist is the same misreport `relative_base_phys is None` already refuses.

    The three physical fields say *where the table this base belongs to lives*.
    A reader that resolved a base necessarily located the array it bases, so
    the offsets cost nothing extra -- and only the reader knows which of the
    three layouts it matched, which is why the caller cannot re-derive them
    without duplicating the reader's format detection.
    """

    value: int | None
    strategy: str
    frame: BaseFrame
    #: Physical dump offset of the address array itself.
    table_phys: int | None = None
    #: Physical dump offset of the ``kallsyms_relative_base`` word, or None on
    #: an absolute layout, which has no such word (pre-4.6, or
    #: CONFIG_KALLSYMS_BASE_RELATIVE=n).
    relative_base_phys: int | None = None
    #: Which kallsyms symbol names this array: `_OFFSETS_SYMBOL` for the
    #: base-relative layout the kernel gained in 4.6, `_ADDRESSES_SYMBOL` for
    #: the absolute one it had before. The two never coexist.
    table_symbol: str | None = None
    #: Virtual address of `kallsyms_offsets` itself, on the self-relative
    #: layout only. That layout stores each entry as its distance from its own
    #: slot, so this is the one number the whole table is expressed against --
    #: the structural counterpart of `value` on a base-relative table, but a
    #: property of the array rather than a word the kernel stored.
    offsets_va: int | None = None
    #: Which physical shape the array this base belongs to had. Undefaulted, so
    #: a newly written reader cannot ship without answering the question --
    #: there is no shape that is right often enough to be a default, and a
    #: wrong default would be published as fact. Keyword-only, so it can be
    #: undefaulted while sitting after the defaulted fields above, which keeps
    #: every existing three-positional `ResolvedBase(value, strategy, frame)`
    #: construction and every test compiling unchanged.
    container: ContainerShape = field(kw_only=True)


#: What every address-table reader returns: the decoded address array together
#: with the `ResolvedBase` it was read against. The five reader signatures below
#: spelled this tuple out one by one, and so did three test modules, which is
#: nine copies of one shape.
AddressTableReading = tuple[list[int], ResolvedBase]


@dataclass(frozen=True)
class MarkersReading:
    """What one backward walk over `kallsyms_markers` measured.

    `gap` is the alignment padding between the end of the array and
    `kallsyms_token_table`, and `elem_size` the element width the walk
    matched: PTR-sized on kernels up to 4.19, u32 from 4.20 (commit
    80ffbaa5b1bd, "kallsyms: reduce size by ~50%"). Turning `count` back into
    a physical offset needs all three, so they travel together rather than
    being stashed on the scanner for a later call to find -- the offset this
    triple yields is published as the address of `kallsyms_markers`.
    """

    count: int
    gap: int = 0
    elem_size: int = 4


@dataclass(frozen=True)
class TableAnchors:
    """Physical dump offsets of the kallsyms tables one decode actually read.

    Expanding a single symbol name requires locating every one of these, so
    each field is a measurement the decode already made and used to throw away.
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
    #: and `_ADDRESSES_SYMBOL` on an older one, which does not. Pairing the
    #: two makes it impossible to record both layouts at once, or to record
    #: an offset without saying which array it locates.
    address_table: tuple[str, int] | None = None
    relative_base: int | None = None
    #: Entries this decode expanded. `kallsyms_anchors` compares it against
    #: the count the kernel stored at `num_syms` and publishes nothing unless
    #: the two agree -- a completeness gate on the decode, not on its own a
    #: confirmation that `num_syms` is where the scan says it is; see that
    #: module's docstring for what does confirm the location.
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

    Every forward reader takes these three and takes them identically, so
    `_classify_forward_container` binds them once rather than retyping them
    into each arm's `functools.partial`. A `TypedDict` and not a plain `dict`
    because `mypy` checks a `**` unpack of one against the reader's signature
    exactly as it checks spelled-out keywords -- a plain `dict` would widen the
    values to `object` and quietly disable that check.
    """

    offsets_phys: int
    num_syms: int
    arch: ArchDefinition


class _AnchoredContainerArgs(_ContainerArgs):
    """`_ContainerArgs` plus the offsets this decode already measured.

    The two 7.0 readers cross-check their arrays against real anchors, so they
    take the decoded names and the `kallsyms_*` offsets as well. The forward
    reader does not; it takes `markers_estimated_num_syms` instead, which is
    why the shared part stops at three fields.
    """

    all_decoded: Sequence[tuple[str, str]]
    anchors_phys: Mapping[str, int]


@dataclass(frozen=True)
class ContainerPlan:
    """Which container follows `kallsyms_token_index`, and how to read it.

    The classifier's whole answer: the shape it recognised, and the readers
    that recognition selects, already bound to the evidence the classifier
    gathered. `shape` is None when nothing was recognised, which is not a gap
    waiting to be closed -- it is the state `forward_scan_fallback` and
    `forward_inferred_kimage_vaddr` exist to serve. Strategy 3 looks for a base
    somewhere other than the slot the classifier reads, and strategy 4 fires
    precisely when that slot holds the linker's literal zero, which
    `_is_acceptable_base` rejects. Naming a shape for those would make both
    unreachable, so `None` is what keeps the dispatch honest about recognising
    only three containers by sight.

    Carrying the *readers* rather than only the shape is what replaced the
    `ForwardTableContext` this class supersedes. That object existed because
    the two readers wanted different arguments and the dispatcher had nothing
    it could hand to both -- so it took the union of ten fields, which is the
    "no ScanContext grab-bag" shape this project's design principles forbid,
    and which `mypy` cannot check a reader against because every reader took
    the same type. Binding the arguments here, at the single site where the
    evidence was gathered, gives every reader back an explicit signature while
    still letting one caller run whichever of them the evidence chose.

    `readers` is a tuple and not a single reader because the fallback chain is
    load-bearing. Today's dispatch is not a pure choice: a self-relative
    recognition still falls back to the forward reader, and an unrecognised
    container goes to the forward reader because strategies 3 and 4 live
    there. Spelling that as a tuple keeps it a *sequence chosen by the
    evidence* rather than a growing ladder of ``if reading is None`` rungs:

    ==============================  ==================  =================================
    what the classifier found       evidence            readers
    ==============================  ==================  =================================
    base word acceptable            single_word         ``(forward,)``
    self-relative bijection proved  bijection           ``(self_relative, forward)``
    forward absolute u32 proved     anchor_agreement    ``(absolute_u32, forward)``
    nothing decided                 None                ``(forward,)``, with `shape` None
    ==============================  ==================  =================================

    `evidence` is here, beside the shape, because what a recognition *cost* is
    a property of this classification and not of the shape it named; see
    `ClassificationEvidence`. Downstream reads it to decide whether a plan
    whose readers all declined is worth the candidate.
    """

    shape: ContainerShape | None
    #: What the rung that named `shape` had to prove. None exactly when
    #: `shape` is None -- an unrecognised container was not earned by
    #: anything, so it has no strength to report.
    evidence: ClassificationEvidence | None = None
    #: Zero-argument because each reader is already bound to its own explicit
    #: parameters via `functools.partial`; the caller runs them without
    #: knowing what any of them needed.
    readers: tuple[Callable[[], AddressTableReading | None], ...] = ()

    def __post_init__(self) -> None:
        """Refuse a plan that is not a *forward* classification.

        Only `_classify_forward_container` builds plans, so this is not a
        defensive check against an imagined caller -- it is the place where
        `_shape_is_forward`'s exhaustive `match` is load-bearing on a path
        production runs. A seventh `ContainerShape` added without a decision
        about which side of `kallsyms_num_syms` it lives on fails `mypy` there,
        and reaches this constructor as an `AssertionError` for the case
        `mypy` cannot see.
        """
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

    The backward-scan path arrives at each candidate with `backward_data`
    already mapped -- that buffer is how it found the candidate in the first
    place -- and the fast direct-`num_syms` path arrives with nothing behind
    `num_syms_phys` at all. That is the *only* difference between the two
    fallback rungs, so it is the only thing
    `_read_address_table_for_candidate` takes as a parameter; everything else
    the two rungs did, they did identically.

    Handing the scan path's buffer over rather than letting the helper re-read
    the same bytes is deliberate: it keeps that path's I/O byte-for-byte what
    it is today, and it keeps the reason the scan path never needed the fast
    path's `except (OutOfBoundsError, OSError, struct.error)` wrapper -- a
    buffer already in memory cannot raise any of them.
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

    `offset` is where in the forward buffer the strategy read the word,
    recorded beside the value because only the strategy that matched knows
    where it looked: the pointer-alignment padding ahead of the word makes it
    non-derivable from `num_syms` alone on a 64-bit kernel with an odd symbol
    count. The `ResolvedBase` is built only from an accepted find, at the
    single point where the table has passed every validation gate, so a
    rejected table cannot ship a claim that its base was measured at runtime
    when it was inferred from a link-time constant.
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
    """What one decode measured about a token table before reading names.

    The located table itself -- where its token table and index are, the
    tokens it expands names with -- and what the markers walk below it found.
    One value object for one table, built once per decode by
    `KallsymsScanner._table_site`; the dump, architecture, configuration and
    deadline stay explicit parameters.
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

    `symbol_types` carries each emitted symbol's kallsyms type letter. Both
    decode paths always had the letter in hand and dropped it on the floor,
    which is why every symbol reached `find_layout_anomalies` looking like an
    image address -- including the per-CPU offsets that are not addresses at
    all. Keeping it here is also what Phase 1.7's duplicate-name policy needs.
    """

    symbols: dict[str, int]
    symbol_types: dict[str, str]
    #: None when the decode resolved no base at all. Both production paths do
    #: resolve one; the case is kept because `_build_kallsyms_result` reports it
    #: as "unknown" rather than omitting the provenance keys, and silently
    #: dropping the possibility would make that reporting untestable.
    base: ResolvedBase | None
    #: Where in the dump each table this decode read was found. Defaulted so a
    #: caller that only cares about the symbols -- every test predating the
    #: anchors -- constructs a `DecodedTable` unchanged.
    anchors: TableAnchors = TableAnchors()
    #: Under the simulated ``text_only`` kallsyms regime, whether a text range
    #: fell back to type letters (`text_only_view`). None under ``full``, which
    #: is what keeps a default run's metadata unchanged.
    text_range_fallback: bool | None = None


#: One memoised `_try_decode_symbols` result, or None for a table that did not
#: decode. Caching the whole result is what lets a cache hit report its own base
#: -- the earlier attribute-based version returned before the reset that cleared
#: it, so a hit carried whatever the previous table had left behind.
#: Memo for `_try_decode_symbols`, keyed by `(token_table_phys,
#: allow_inferred_base, kallsyms_regime)`.
#:
#: The value is the whole `DecodedTable`, not just its symbols, so a memo hit
#: reports the base its own decode resolved rather than inheriting whichever one
#: the first caller happened to get.
#:
#: The flag is part of the key rather than a reason to throw the memo away:
#: `_scan` makes two passes that differ only in whether a base may be invented,
#: and clearing between them made the second pass redo every decode the first
#: had already refused -- on a dump with no kallsyms at all, an entire second
#: blind sweep to reproduce a known negative.
#:
#: Each entry also says whether its decode asked `_may_infer_base`, so a memo
#: hit can replay that request: the memoised answer was reached through that
#: decision even though the hit does not re-make it.
_DecodeKey = tuple[int, bool, KallsymsRegime]
_DecodeCache = dict[_DecodeKey, "tuple[DecodedTable | None, bool]"]


# Known kernel symbol names for validation.
#
# Two of these can never fire, and saying so is worth more than pretending
# otherwise. `kallsyms_token_table` and `kallsyms_num_syms` are matched against
# the FIRST 1000 names a table decodes, which are the 1000 lowest addresses;
# both of those tables live in `.rodata`, tens of thousands of entries further
# up. And on kernels whose `scripts/kallsyms.c` excludes the `kallsyms_*`
# family from its own output -- it must, because those addresses still move
# between the generator's two passes -- they are absent from the table
# entirely, at any position. They are kept rather than removed because the set
# is scored by count and dropping members silently tightens the `known_found`
# gate; the family is now published from `TableAnchors`, which measures where
# the tables are instead of hoping the kernel named them.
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
#: Symbols per `kallsyms_markers` entry. ``scripts/kallsyms.c`` records the
#: running byte offset into ``kallsyms_names`` once every 256 symbols, so the
#: array holds ``ceil(num_syms / 256)`` entries and ``markers[i]`` is the
#: offset of symbol ``i * 256``.
_MARKER_BLOCK = 256
_MIN_MARKER_DIFF = 0x100  # min compressed names per 256 symbols
_MAX_MARKER_DIFF = 0x10_0000  # max compressed names per 256 symbols
_MAX_MARKER_VALUE = 100_000_000
#: How far below `kallsyms_token_table` the markers walk reads on its first
#: attempt. Enough for the >90 % of kernels whose `kallsyms_markers` sits
#: adjacent to the token table, and cheap.
_MARKERS_WINDOW = 262_144
#: The retry window, and the reason there has to be one. Since 6.2's
#: `60443c88f3a8` the array `kallsyms_seqs_of_names` -- ``3 * num_syms`` bytes
#: -- sits *between* `kallsyms_markers` and `kallsyms_token_table`, so the
#: distance to walk back grows with the symbol count:
#:
#:     3 * num_syms  (seqs_of_names)  +  4 * ceil(num_syms / 256)  (markers)
#:
#: which is 3.016 bytes per symbol. `_MARKERS_WINDOW` therefore stops reaching
#: the array at about 86,900 symbols, and every kernel above that silently lost
#: `kallsyms_markers` -- measured on the Pixel 7 image (6.1.134 Android GKI,
#: 101,664 symbols, seqs_of_names 304,992 bytes), and true of most current
#: distro kernels, not only that one. This bound covers 650,000 symbols, which
#: is comfortably past the largest table this project has measured, and is read
#: only when the narrow window found nothing.
_MARKERS_WINDOW_WIDE = 2_097_152
_MIN_NUM_SYMS_SCAN = 10_000  # min symbols for forward scan validation
_MAX_RELATIVE_OFFSET = 0x1000_0000  # 256 MB

#: Width of one `kallsyms_seqs_of_names` entry. The array is `3 * num_syms`
#: bytes of *big-endian* 24-bit indices regardless of the kernel's own byte
#: order -- `get_symbol_seq` in kernel/kallsyms.c builds each value with
#: `seq = (seq << 8) | byte` over three bytes, so the encoding is fixed by that
#: loop and not by the architecture.
_SEQS_OF_NAMES_ELEM = 3

#: Entries of `kallsyms_seqs_of_names` read for the cheap accept/reject gate.
#: A base-relative container has a pointer-sized kernel VA where this array
#: would start, whose leading three bytes read 0xFFFFFF -- larger than any real
#: `num_syms` -- so the wrong container is rejected on the very first entry and
#: this sample only ever bounds the cost of confirming a right one.
_SEQS_SAMPLE = 4096

#: Offset added to a candidate link base before asking `resolve_kimage` what
#: slide it implies, so the answer can be inverted into "the VA this symbol has
#: at zero slide". A probe *at* the base itself would read as shift 0 for
#: `_text` but as a negative shift for `_stext` on an architecture where the
#: two differ (AArch64 separates them by `_TEXT_OFFSET`, 64 KiB), and every
#: `resolve_kaslr` rejects a negative shift. 16 MiB clears that gap and is a
#: multiple of every `kaslr_alignment` this project models (2 MiB on x86,
#: 64 KiB on AArch64), so it perturbs the reading by exactly itself.
_ZERO_SHIFT_PROBE = 0x100_0000

#: Plausible span between the lowest and highest address a kernel image's
#: kallsyms table names. Below the floor the candidate is too small to be a
#: kernel; above the ceiling the offsets are not describing one image.
_MIN_IMAGE_SPAN = 1 << 20
_MAX_IMAGE_SPAN = 1 << 30

#: Anchor symbols for a self-relative table, best first. `_text` is preferred
#: because it is the link base on every architecture, while `_stext` is offset
#: from it by `_TEXT_OFFSET` on AArch64 (64 KiB) and by 0x10e8 on 2.6.26 i386.
#: On x86_64 the two are the same address, so either resolves.
_SELF_RELATIVE_ANCHOR_NAMES = ("_text", "_stext")

#: kallsyms type letters for a text symbol, upper and lower case. Spelled as a
#: set beside `_EMIT_SYMBOL_TYPES` and `_GLOBAL_SYMBOL_TYPES` rather than as
#: membership in the string `"Tt"`, which also accepts the empty string.
_TEXT_SYMBOL_TYPES = frozenset("Tt")

#: Byte offsets from `kallsyms_num_syms` at which `kallsyms_names` can begin.
#: The count is a u32, and the linker script `.balign 8`s the names on some
#: builds and not on others -- Linux 7.0 x86_64 puts them immediately at +4.
#: Ordered widest-first only so a tie in `_choose_names_start`'s fallback keeps
#: the historical answer; when markers exist the choice is exact and the order
#: does not matter.
_NAMES_START_CANDIDATES = (8, 4)

#: Cap on raw `token_index` sweep matches kept per region. It bounds a
#: prefilter, not an answer: every hit is still put to `is_valid_token_index`,
#: which rejects all but a few dozen. Sized above the worst whole-image count
#: measured (46,365, on the Windows negative control) so the cap cannot
#: silently truncate a sweep the way the old per-prefix 512 did.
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

# Slow-path chunking for _search_region.  The advance STEP is a positive
# constant, deliberately independent of the region span, so progress is
# guaranteed for any span (deriving it from the span makes it non-positive
# for small regions — see TestSearchRegionSlowPathTermination).  Each chunk
# over-reads by _SLOW_PATH_OVERLAP_BYTES so a token_table (256 tokens,
# <= 12 bytes each) plus its 512-byte token_index is never split at a
# chunk boundary.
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
# Production Linux kernels export 80k–300k symbols via kallsyms; anything
# meaningfully below 10k is almost certainly a false positive (partial
# decode, eBPF program BTF table, fragment in page cache, etc.).  Used to
# gate the early-exit in _scan() so that a low-quality candidate inside a
# banner radius cannot suppress the broader fallback search — the exact
# bug class that bit BTFScanner on ARM64 Ubuntu.
_MIN_KERNEL_NUM_SYMBOLS = 10_000

#: How many *implausible* `kallsyms_num_syms` candidates the backward sweep
#: will try (R163). Candidates whose `kallsyms_relative_base` slot is plausible
#: are **not** bounded by this and never will be -- see
#: `_relative_base_slot_plausible` for why that pre-filter stopped being a
#: veto, and `_scan_backward_candidates`' partition for what this number
#: applies to.
#:
#: **Measured, on the real Linux 7.0 image** -- Ubuntu 26.04 7.0.0-30-generic,
#: 2.1 GB LiME, the image `_relative_base_slot_plausible`'s demotion was made
#: for. Its markers fast path answers before the backward sweep is ever
#: entered, so the sweep was forced (by suppressing
#: `_compute_num_syms_candidates`) to measure it at all. Forced, the sweep
#: enumerates **1,513** candidates -- 183 plausible, 1,330 implausible -- and
#: the one that decodes the table is the **13th implausible candidate**, rank
#: 12 in that partition, reached 196 candidates into the walk. It yields the
#: full 159,002-symbol table via `forward_self_relative_link_text`, so the
#: whole implausible partition may not be culled away.
#:
#: 256 is that rank with ~20x of headroom. What it buys: the sweep's worst case
#: stops growing with the window. The Pixel 7 Android 16 image named in
#: `_relative_base_slot_plausible` offers 101,664 candidates, each decoding up
#: to 1,000 names at both `+8` and `+4`, and a donor run on an image where
#: nothing decodes walked all of them; the same run now walks at most every
#: plausible candidate plus 256.
_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES = 256

#: `KSYM_NAME_LEN` (include/linux/kallsyms.h): 128 before 6.1, 512 from 6.1.
#: A `kallsyms_names` entry stores the *compressed* token count, which is at
#: most the decoded length, so this bounds both. Anything larger is not a
#: symbol -- it is the ULEB128 branch reading machine code as a length.
#: There is zero margin here: 512 is both the largest legitimate value and the
#: accept/reject boundary. If a future kernel raises `KSYM_NAME_LEN` again, the
#: over-long entries are *silently dropped* -- `_names_span` returns None and
#: `_decode_first_n_symbols` stops early, both indistinguishable from a
#: genuinely bad candidate -- so the symptom is a short or missing symbol
#: table, never a loud failure. Raise this constant alongside the kernel.
_MAX_KALLSYMS_NAME_LEN = 512

#: Largest shift `_read_name_length` will consume a ULEB128 continuation byte
#: at. This bounds the *encoding* length -- at most four length bytes -- and
#: not the name length, which is what `_MAX_KALLSYMS_NAME_LEN` bounds. The two
#: are not redundant: a caller cannot apply the name-length bound until the
#: whole chain has been read, so a run of continuation bytes in non-name data
#: (an 0xFF-filled page, an MMIO hole) would first grow a bignum one byte at a
#: time across the entire run -- O(N^2) in buffers that reach 16 MB. 14 still
#: admits the full three-byte chain a 16384-byte length needs, and a real
#: entry, capped at `_MAX_KALLSYMS_NAME_LEN`, never needs more than two bytes.
_MAX_ULEB128_SHIFT = 14

# Graduated radius search around each hint (banner or BTF). Banner, BTF,
# and kallsyms all live in .rodata — typically within single-digit MB
# of each other — but on ARM64 the canonical .rodata copy may be far
# from non-canonical banner copies (printk ringbuffer, page cache), so
# we widen progressively until a kernel-sized table appears.
_HINT_RADII: list[int] = [
    4 * 1024 * 1024,  # 4 MB  — typical .rodata span
    16 * 1024 * 1024,  # 16 MB — generous .rodata + padding
    64 * 1024 * 1024,  # 64 MB — wide .rodata + adjacent init/kallsyms
]


def hint_visit_order(hints: Sequence[int], anchor: int | None) -> list[int]:
    """The order Phase 1 visits its hints in: nearest *anchor* first.

    Without an anchor this is ascending physical address, the order the scan
    has always used. An anchor is the running kernel's banner, and only exists
    when its vmcoreinfo note picked that banner out of several releases -- the
    one case where address order is known to reach the wrong kernel first.
    Ties keep ascending address, so the order stays deterministic.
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
    """Round *value* up to the next multiple of *to*.

    The kallsyms readers ask this of five different offsets -- where
    `kallsyms_relative_base` sits after the offsets array, where the array
    itself starts -- and each spelled the arithmetic out. One name is cheaper
    to read than `((v + n - 1) // n) * n` and cannot be got subtly wrong.
    """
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
#:
#: Strictly these four, and deliberately not `str.isupper()`. `A` (absolute) is
#: uppercase but says nothing about linkage: on four corpus dumps `cleanup_list`
#: decodes as `A` plus `b`, where the `A` instance holds `0x1dfc0` -- a per-CPU
#: offset, not an address. An `isupper()` rule prefers it and is wrong; `TDBR`
#: leaves it to the address tiebreak and is right.
#:
#: `W` (weak) is the only other uppercase letter the corpus contains, and it is
#: excluded on measurement rather than on the argument that weak-versus-strong
#: is a different distinction from global-versus-static -- true as that is.
#: Across the 13 dumps, all 2557 `W` instances belong to names that decode
#: exactly once, so there is no group in which preferring `W` would decide
#: anything: adding it changes 0 groups on 0 dumps. The mechanism is that
#: kallsyms emits no lowercase `w` at all, so a weak symbol can only collide
#: with a strong one, and empirically never does. That is a fact about this
#: corpus, not a proof, which is why the letter is left out rather than
#: included "harmlessly".
#:
#: Three other letter sets exist and none of them is this one. `_EMIT_SYMBOL_TYPES`
#: above is `TDBRAW` and is matched **case-insensitively** -- it asks which
#: section a symbol lives in, so it must admit the file-statics this set exists
#: to demote. `core.symbol_invariants` carries `_KERNEL_IMAGE_TYPE_LETTERS`
#: (`TtDdBbRr`) and `_ABSOLUTE_TYPE_LETTERS` (`Aa`) for address-class questions.
#: This set is deliberately *not* derived from any of them: `isupper()` over the
#: image letters would readmit `A` and reintroduce the failure above, and the
#: three-character difference from `_EMIT_SYMBOL_TYPES` is exactly the
#: measurement, not an oversight. `TestGlobalTypeLetterSet` pins that difference
#: so the obvious DRY cleanup fails a test rather than a dump.
_GLOBAL_SYMBOL_TYPES = frozenset("TDBR")


def _replaces_duplicate(incumbent: tuple[str, int], challenger: tuple[str, int]) -> bool:
    """Whether *challenger* should displace *incumbent* for the same name.

    Each argument is ``(kallsyms type letter, address)``.

    Two rules, in order. **Prefer the global over the file-static**: when
    exactly one of the pair carries a `TDBR` letter, that one is the symbol the
    name refers to, and the other is some translation unit's private copy.
    **Otherwise take the highest address.**

    The two rules have different standing, and the difference is the point.
    Preferring the global is a statement about the kernel and has a right
    answer; the address tiebreak is a convention for the case that does not.
    Two file-statics of one name cannot be told apart, and ground truth cannot
    either -- dwarf2json's ISF is also a collapsed dict -- so for that majority
    this agrees with a collapse rather than being correct.

    Only the first rule was ever in question, and it decides 1.23 % of the
    duplicate population while getting **338 of 338** of it right, on all 13
    dumps independently. The symbols it fixes are real globals that were losing
    to a translation unit's private copy: `user_read` and `user_destroy` on
    every dump, `ehci_setup` and `phy_exit` by roughly 2 GB, landing in `.init`
    or a module region instead of `.text`. No `VOL3_REQUIRED_SYMBOLS` or
    `PLUGIN_REQUIRED_SYMBOLS` name is ever duplicated, so nothing here fixes a
    broken plugin -- it is a recall figure, and saying so is the honest framing.

    Corpus-wide counts are in `dfrws_progress.md` rather than here, because they
    are results about 13 dumps and will go stale when the corpus grows; the
    rule and its counterexamples are what this function is obliged to state.

    The tiebreak compares addresses rather than trusting decode order. kallsyms
    is stored ascending and was measured so (0 descents across 1.75 M
    instances), which is exactly why the old bare assignment let the highest
    address win by accident; saying so explicitly keeps the rule true to its
    name if a table ever is not sorted.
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

    The two decode paths carried identical copies of this loop, each discarding
    the type letter it had just tested. The letter is the kernel's own statement
    about what the symbol is, and `core.symbol_invariants` needs it to tell an
    image address from a per-CPU offset that only looks like a bad one.

    A name can decode more than once, and which instance survives is decided by
    `_replaces_duplicate` rather than by whichever happens to be assigned last.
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

    Under ``text_only`` the instance list is cut to what a
    ``CONFIG_KALLSYMS_ALL=n`` build would have stored (`text_only_view`)
    *before* the emit filter, the duplicate policy and every ranking decision
    downstream, because `_should_emit_symbol` force-passes the Vol3 names and
    `_replaces_duplicate` can prefer a data instance over the text instance of
    the same name. Any other regime emits the table as decoded.

    The third element is `DecodedTable.text_range_fallback`: the view's
    `fallback_used` under ``text_only``, None otherwise.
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

        Attributes, as set here:

        ``_banner_hints``
            Banner anchors, taken as offsets and unranked. There is no size or
            shape signal that separates one banner copy from another -- which is
            exactly why BTF is the stronger anchor on ARM64 -- so there is
            nothing here to rank by and this parameter deliberately stays
            `Sequence[int]`.
        ``_btf_hints``
            BTF anchors, ranked *and* bounded here rather than at the caller;
            see `_ranked_btf_hints`.
        ``_kernel_version``
            Kernel release from the banner, used to choose between link bases
            that no test over the address bits can separate. Empty when the
            banner carried no version -- the banner scanner writes "" rather
            than None -- which the candidate gate treats as "unavailable".
        ``_running_kernel``
            The running kernel's own vmcoreinfo note, when the pipeline read one
            that names a release the banner scan found. A candidate table whose
            symbols it contradicts belongs to another kernel image in RAM and is
            neither allowed to end the search nor to outrank a table it does not
            contradict. None -- every caller without a note -- leaves the search
            exactly as it was.
        ``_running_anchor_phys``
            Physical offset of the running kernel's banner; Phase 1 visits the
            hints nearest to it first (`hint_visit_order`).
        ``_directing_note``
            The note whose ``SYMBOL(kallsyms_*)`` lines direct the decode
            (`_scan_vmcoreinfo_directed`). Separate from *running_kernel*, which
            also re-ranks the search and is set only on multi-release dumps;
            this one only points at tables, so a single-release run may carry
            it without changing anything the search does. Falls back to
            *running_kernel* when not given.
        ``_vmcoreinfo_directed``
            Whether `_scan` tries the note-located tables before searching
            memory. False only to force the search, which is how the two paths
            are compared.
        ``_allow_inferred_base``
            Scan-loop state, toggled by `_scan` between its strict and
            last-resort passes. When False, a table whose stored
            `kallsyms_relative_base` is absent or zero is rejected instead of
            being rebased on a guess -- see `_scan` for why that matters.
        ``_decoded_symbols_cache``
            Memoised `_try_decode_symbols` results (see `_DecodeCache`). Kept
            for the scanner's lifetime: `_scan` does not reset it. Declared here
            so the decoder can index it unconditionally.
        ``_decode_attempts``
            How many times `_try_decode_symbols` was entered in the current
            `_scan_for_table` pass. Zero means no candidate table was ever
            reached, which is what lets `_scan` skip its second pass.
        ``_base_inference_requests``
            How many times a decode in the current pass reached a point where
            `_allow_inferred_base` decides the outcome (`_may_infer_base`).
            Zero means the second pass would re-read the same bytes through the
            same predicates, so `_scan` skips it even when decodes were tried.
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

        Ranked *and* bounded here rather than at the caller. Every hint
        multiplies the graduated-radius search by `len(_HINT_RADII)`, and a
        dump with many loaded eBPF programs yields a validated candidate per
        program -- up to `max_scan_results_per_scanner`, i.e. 1024. Capping at
        the producer was tried first and is the wrong layer: three call sites
        build this list (`pipeline`'s BTF branch, its WS8 leg, and
        `profile_selector`) and only one of them would have been covered.

        The cap alone was not enough either (R162). Truncation keeps whatever
        order the caller built, and only the BTF branch ranked -- so the WS8
        leg kept the first four in *confidence* order, and a small program BTF
        is a real BTF blob and a useless kallsyms anchor. The 2.1 GB Ubuntu
        26.04 image yields 22 sub-kernel-sized blobs, so an ARM64 corrupt-BTF
        dump whose program BTFs outscore the vmlinux blob would have lost the
        `.rodata` anchor that is the point of passing BTF offsets at all.
        Taking hints rather than offsets is what moves the rank here, where
        all three producers reach it.

        `BTFHint` is what makes the rank meaningful rather than merely present.
        It carries `total_size` as a field, so a producer cannot construct one
        without stating the size, and the `btf_hint` adapter refuses a
        `ScanResult` that never published it. An earlier form of this parameter
        took whole `ScanResult`s and read the size out of `metadata`, a plain
        `dict[str, Any]`: that stopped bare offsets type-checking but left a
        producer that omitted the key ranking every entry equal, which --
        `sorted` being stable -- silently restored the pre-R162 truncation with
        mypy green.

        Rank-then-cap, kernel-sized first; the sort is stable, so within each
        group the caller's order -- confidence, for every producer today -- is
        what decides. The rank never becomes a search priority:
        `_scan_for_table` re-orders the surviving hints with `hint_visit_order`
        -- by address, or by distance to the running kernel's banner when a
        vmcoreinfo note named it.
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

        A dump routinely contains more than one copy of the kernel image: the
        live relocated one, and the un-relocated boot image left behind at a
        lower physical address. When both are the same build they are
        byte-identical in the offsets, names and num_syms, and differ only in
        `kallsyms_relative_base` -- zero in *some* copies that were never
        relocated. Without running-kernel evidence hints are visited in
        ascending physical order, so the stale copy is reached first, and
        rebasing it on a guessed KIMAGE_VADDR produced a whole symbol table
        shifted off the truth with no diagnostic.

        The zero-base premise does not hold in general: a non-running image of
        a *different* build can carry a stored, non-zero link-frame base
        (measured: an un-relocated 6.19.11 image beside the running 6.19.10 on
        ``arch_6.19.10-arch1-1.lime``, ``relative_base`` 0xffffffff81000000),
        which the first pass below accepts. Only the running kernel's own
        vmcoreinfo note separates the two; see ``running_kernel`` in
        `__init__` and `_contradicts_running_kernel`.

        So make two passes. The first refuses to invent a base, which rejects
        un-relocated copies and lets the search reach the live image. Only if
        that finds nothing does the second pass allow the old guessing
        behaviour, so a dump whose live copy genuinely cannot be found still
        yields the profile it did before.

        A contradicted first-pass table is demoted, never discarded: it is
        still the answer when the second pass finds nothing better.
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

        A kernel-sized table ends the scan unless the running kernel's note
        contradicts it: then it is another image's table, and the running one
        may be exactly the table with no stored base that only the second pass
        accepts. Without a note nothing is contradicted, so this is the plain
        kernel-size test it always was.

        The flag the second pass exists to flip is read in exactly two places,
        both inside `_try_decode_symbols`'s address-table readers. So when the
        first pass never entered that decoder, it never consulted the flag,
        and the second pass would re-read the same bytes with the same
        predicates and reach the same empty answer. On a `CONFIG_KALLSYMS=n`
        image that is not a marginal saving: no candidate table exists
        anywhere, so the pass costs a full blind sweep of the image to
        reproduce a negative already established.

        The finer form of the same argument: candidates were decoded, but
        every one failed before an address-table reader asked whether a base
        may be inferred -- names that would not decode, say, because the token
        table was wrong. Measured on Ubuntu 25.04's 6.14 before its 47-byte
        tokens were accepted: that repeat cost a second ~495 s sweep.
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

        Per-scan cache: _try_decode_symbols is expensive (~3 s per call) and
        gets invoked repeatedly for the same token_table_phys when multiple
        banner/BTF hints resolve into the same .rodata region. Memoising by
        token_table_phys cuts the ARM64 scan from ~50 s to under 15 s without
        changing semantics. Declared in `__init__` and deliberately *not*
        cleared here: `_allow_inferred_base` is part of the key, so the two
        passes of `_scan` stay semantically distinct while the work they
        genuinely share is paid once. Only the two per-pass counters reset.

        A decisive hit in either phase (`_record_and_is_decisive`) ends the
        pass. The results are ranked as Phase 2 ranks them: callers take
        results[0], so returning hint order would let a weaker earlier hit
        outrank the one that triggered the exit.

        Phase 2 (`_search_fallback_regions`) is gated like the radius loop's
        exit: a table the running kernel's note contradicts must not stop the
        sweep that could find the running one.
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

        Both banner and BTF offsets anchor into .rodata.  BTF is the
        stronger anchor on ARM64 because banner appears in many non-
        canonical copies (printk ringbuffer, /proc/version page cache,
        decompression scratch area), whereas the full vmlinux BTF blob
        is unambiguous.  We search around both and let the sanity gate
        on _MIN_KERNEL_NUM_SYMBOLS reject spurious matches. Every hit is
        appended to *results*; the radius loop stops widening as soon as any
        hint yields a kernel-sized table nothing contradicts.

        `physical_ranges` is resolved once for the whole phase rather than per
        (radius, hint) pair: `LiMEFormat.physical_ranges` rebuilds its list on
        every call, and this sat three loops deep. Every format fixes its
        segment list in `__init__` and nothing reachable from `_search_region`
        can reassign `dump.format`, so the list cannot move while the sweep
        runs and the answer is the one the old per-hint calls got. The only
        observable difference is arity: a hint-less scan now makes this call
        once where it made none.

        NOTE (not reconciled here, deliberately): Phase 1 clips on
        `physical_ranges` while Phase 2 bounds on `readable_ranges`. They
        differ only for a `p_paddr`-less `/proc/kcore`, where a hint in the
        vmalloc segment clips to empty and is dropped -- silently, since
        `_hint_spans` logs nothing. Only a BTF hint can land there; banner
        hints come from `physical_regions`, so they are inside
        `physical_ranges` by construction.

        What that costs is usually the *anchor* rather than coverage: Phase 2
        reaches every readable byte, so the table is normally found anyway --
        but only if Phase 2 runs. It is gated on no kernel-sized result
        existing yet, and the radius loop breaks as soon as any hint yields
        one. So a surviving banner hint that returns a kernel-sized but
        sub-0.6-confidence hit -- the un-relocated boot copy `_scan`'s
        docstring warns about -- suppresses Phase 2, and the dropped BTF
        hint's bytes are then never read at all. On the paths where Phase 2
        does run, a targeted 8 MB `fast_only` scan degrades into a full-image
        fast+slow sweep, run twice by `_scan`'s two `_allow_inferred_base`
        passes, and the search falls back to lowest-address-first order --
        the bias `_scan`'s docstring says adopting an un-relocated boot copy
        already caused.

        Phase 1 stays narrow because `arch.base.physical_regions` holds that
        an anchored core's vmalloc addresses are artefacts of the anchoring
        rather than facts about the machine, and a Phase 1 hit feeds the KASLR
        shift. Phase 2's widening now sits on the other side of that same
        policy, so the follow-up is to reconcile both phases against it, not
        to catch one up to the other. Latent on this corpus: the only
        `p_paddr`-less core carries no BTF, so `_btf_hints` is empty there and
        the clip never fires.

        No checkpoint in the span loop: `_search_region` reaches one inside
        `_search_token_index_fast` after only an attribute read and a
        `ScanRegion` construction, so a check there would tighten no bound and
        add a second activity name for the same instant.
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

        Early-exit requires high confidence, a kernel-sized symbol count, and
        no contradiction from the running kernel's note (`_is_decisive`).
        Without the size gate, a partial-decode false positive (<10k symbols)
        could prematurely terminate the search and block the broader fallback
        from finding the real table.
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

        Reading the arch regions raw and clipping to `physical_ranges` was a
        bound, and measured it is a large hole on the one tier that runs only
        after every hint-guided search has already failed: `X86_64Arch`'s
        windows top out at 0x8000_0000, which reached 33.08 % of the readable
        bytes of the 6 GB x86 capture, 49.61 % of `memory.vmem` and 66.16 % of
        the ubuntu-22.04-x86 LiME. `arm32`, `mips` and `x86_32` alias this
        property to `btf_scan_regions`, narrower still: 93.75 % on
        `victoria-v8.memdump.img`, 23.80 % on its ELF32 `/proc/kcore` twin.

        `ordered_scan_regions` recovers the rest; see its docstring for the
        order-not-set contract, why the hints are trimmed rather than appended
        to, and why the bound is `readable_ranges`.

        Measured on all seven corpus images x three arch region shapes: every
        span the old loop produced is still scanned, and still in the same
        relative visit order, so no hit this tier used to find can be lost.
        The old spans come back byte-identical on six of the seven; on
        `victoria-v8.kcore.img` -- the one image where `readable_ranges`
        exceeds `physical_ranges` -- a hint additionally claims the vmalloc
        segment the old bound could not reach, which is the widening this
        change exists for rather than a deviation from it.

        As in phase 1: `_search_region`'s own checkpoints are only an
        attribute read away, so the loop head needs none. Stops at the first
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
        radius keeps its first verdict) and said once, here. Only a definite
        contradiction counts (`note_agrees_with_table` returns False); no note,
        or no symbol shared with it, is not evidence against a table. Without
        a note nothing is recorded, so the metadata stays as it always was.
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

        Without a running-kernel note nothing is contradicted and this is the
        plain confidence sort the scan always returned (stable, as before).
        A table found again from a wider radius or another hint is kept once,
        so a demoted table cannot fill the list with copies of itself.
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

        Fast path: scan for token_index (fixed 512-byte structure) via
        mmap.find() at C speed, then reconstruct token_table backward.
        Slow path: overlapping chunk scanning.

        When fast_only is True, skip the slow path.  Used for banner-hint
        regions where the fast path is reliable enough and the slow path
        would waste seconds scanning unrelated memory.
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

        Advances by the constant _SLOW_PATH_STEP_BYTES and over-reads up to
        _SLOW_PATH_CHUNK_BYTES (clamped to the region end), so progress is
        guaranteed for any region span, including spans below the overlap.

        The finest-grained deadline check in the tool, and the one that earns
        the most: the loop runs about 1500 times on a 6 GB image, so a limit is
        honoured to within one 4 MB window. One `time.monotonic` per 4 MB of
        decoding is not measurable.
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
        """Fast path: find token_index via mmap pattern scan, then
        reconstruct token_table backward.

        The token_index is u16[256] = 512 bytes with a very distinctive
        signature, stated once in `arch.orientation.is_valid_token_index` and
        never restated here: first u16 is 0, every step is bounded, and the
        last value falls in a narrow range. The sweep below is a prefilter
        derived from that same predicate; every hit it yields is still put to
        the predicate itself.

        The token_index starts with u16 values[0]=0 and every later entry a
        bounded step above the one before, so `token_index_sweep_pattern` can
        express the opening of the array as one pattern and this becomes a
        single descent per region.

        Each raw hit is a candidate `kallsyms_token_index`; the first one that
        reconstructs a token table and decodes (`_decode_at_token_index`) is
        the region's answer. The deadline is checked per candidate rather than
        per prefix: `_try_decode_symbols` costs about 3 s for every candidate
        that survives validation, so this is where a fast-path region spends
        whatever time it spends.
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

        One sweep, not fifteen. The previous version issued one `scan_pattern`
        call per value of `values[1]` in 1..15, each a full descent of the
        region capped at 512 hits -- so on the blind tier the region was read
        fifteen times, and the cap kept the lowest-addressed 512 matches of
        each pass rather than the most promising ones.

        `token_index_sweep_pattern` constrains five entries instead of one and
        is built from `is_valid_token_index`'s own bounds, so it cannot admit
        less than the predicate does. Measured over whole images: 7,758 raw
        hits on ubuntu-26.04 x86_64 (16 valid), 2,106 on ubuntu-24.04 arm64
        (17 valid) and 46,365 on the Windows negative control (42 valid) --
        against the 10.6 million matches the bare two-byte-plus-one-entry
        prefixes were choosing among.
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
        to agree with the tokens (``values[i+1] - values[i] ==
        len(tokens[i]) + 1``, `_token_steps_agree`); the kernel writes the
        table as consecutive strings, so a real one agrees on all 255 and no
        separate ``values[1]`` check is needed here. The decode itself is the
        existing `_try_decode_symbols`.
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

        An architecture that models `KIMAGE_VADDR` gets the release-gated
        subset. How wide that subset is, and what an undecidable release
        yields, is each architecture's own call, because the cost of guessing
        differs: `AArch64Arch` returns nothing rather than choose between
        candidates 0x78000000 apart, so the base stays unknown -- which the
        caller reports -- instead of being resolved by declaration order.
        `X86_32Arch` narrows only its modern half and hands back both bases
        otherwise, because there the fallback is the long-standing behaviour
        rather than the defect.

        Note that everything this method feeds is a *relative*-offset table, so
        no kernel below 4.6 reaches it at all; a gate phrased over releases has
        that floor underneath it for free.

        An architecture that models no candidates keeps the single generic
        guess it used before.
        """
        if not arch.kimage_vaddr_candidates:
            return (arch.default_kernel_base,)
        return arch.select_kimage_vaddr_candidates(self._kernel_version)

    @staticmethod
    def _is_acceptable_base(base: int, arch: ArchDefinition) -> bool:
        """Return True if *base* can be this architecture's `relative_base`.

        The kernel-VA floor alone is far too weak on ARM64, where it sits at
        the linear map and every link-base candidate clears it trivially.
        `is_plausible_relative_base` adds the two structural facts that do
        discriminate: the base is at or above a known link base, and their
        difference is a whole number of KASLR granules.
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

        The whole `DecodedTable` is threaded in from the decode that produced
        it, so the provenance reported here always describes this table. The
        base used to be looked up in a dict keyed by table address, which was
        correct only because of an ordering invariant held by inspection rather
        than by construction.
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

        ``symbol_types`` holds each symbol's kallsyms type letter, keyed the
        same way as ``symbols``. `core.symbol_invariants.classify_kallsyms_symbols`
        turns these into address classes, which is what stops a per-CPU offset
        being judged against the kernel-image floor. The base provenance keys
        follow (`_base_provenance`).

        ``base_kernel_version`` is the release the candidate gate actually
        saw. The pipeline can re-select the banner after this scan, so the
        version reported at the end is not necessarily the one that chose the
        base.

        `ANCHOR_PHYS_KEY` says where in the dump each kallsyms table was found,
        keyed by the symbol name the kernel gives it. Published because
        `scripts/kallsyms.c` omits the whole `kallsyms_*` family from the table
        it generates on older kernels -- their addresses still move between its
        two passes -- so on those the decode is the only thing that knows where
        these tables are.

        `DECODED_ENTRIES_KEY` counts the entries the decode expanded, which is
        what the count stored at `kallsyms_num_syms` has to agree with. Not
        ``num_symbols``: that one counts what survived name deduplication and
        the emit filter, and is legitimately smaller.

        Only a simulated regime is recorded under `KALLSYMS_REGIME_KEY`; a
        ``full`` run's metadata is exactly what it was before regimes existed.
        ``text_range_fallback`` is non-None only under text_only: ``none``
        never decodes.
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

        ``base_frame`` tells the pipeline whether a KASLR shift computed from
        these symbols is a measurement ("runtime") or an artefact of having
        started from a link-time constant ("link").

        ``kallsyms_offsets_va`` is None on every container that stores a
        `kallsyms_relative_base`; on the self-relative layout, which stores
        none, it is the number the whole table is expressed against.
        Publishing it is what keeps ``relative_base: None`` from reading as
        "the base is unknown" rather than "there is no such word in this
        kernel".

        `KALLSYMS_CONTAINER_KEY` says what *shape* the address array had, as
        distinct from how its base was obtained. See `ContainerShape`: the two
        are orthogonal, so both are published rather than one being re-derived
        from the other downstream.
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

        Returns (is_valid, values).  Much faster than full token_table
        parsing since it operates on a fixed-size binary structure.

        The predicate itself now lives in `arch.orientation`, which needs it to
        guess a byte order before any architecture is known and cannot import a
        scanner to get it -- `arch` is imported by `scanners`, never the
        reverse. This stays as the scanner's own name for it so that every call
        site, here and in the tests, is unchanged by the move.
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

        The token_index values give byte offsets of each token within
        the token_table.  We try small gaps (alignment padding between
        table end and index start) and extras (last token length + NUL,
        up to the shared token-length bound).

        A start is accepted only when the tokens it reads agree with the
        index that located them (`_token_steps_agree`); among accepted starts
        the one with the most agreeing steps, then the most content, wins.

        Returns (tokens, table_start_offset_in_data) or (None, 0).

        Tokens are read by direct lookup at values[i] rather than by walking
        sequentially. `scripts/kallsyms.c` (write_src) never shares
        suffixes -- it emits each token as its own ``.asciz`` and records
        ``off += strlen(buf) + 1`` -- so on a real table the two readings
        coincide. Direct lookup is kept because it reads exactly what the
        index claims, which is what `_token_steps_agree` then checks. (An
        earlier note blamed "shared-suffix tokens" on Ubuntu 6.8 aarch64;
        the generator cannot produce them, and a misaligned start reads
        exactly such overlapping fragments.)

        Multiple (gap, extra) pairs can yield 256 "valid" tokens at
        different table_start positions — but only ONE gives the real
        token_table.  Wrong positions read fragments whose lengths do not
        match the index steps, so candidates are ranked by step agreement
        first and total non-empty content length second.

        table_start depends only on ``span = gap + extra``, so each distinct
        start is read once, with the smallest gap that reaches it. That gap
        gives the widest table_end, and `_read_tokens_at` is monotone in
        table_end: the NUL it finds inside a narrower window is the same
        first NUL inside a wider one, so any gap that accepts a start reads
        the same tokens the smallest gap does. Visiting spans in ascending
        order is the order the nested (gap, extra) loop first reached each
        start in, so the strict ``>`` keeps the same tie-break.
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

        `scripts/kallsyms.c` writes the table as consecutive ``.asciz``
        strings and records each one's offset, so on a real table every step
        ``values[i+1] - values[i]`` equals ``len(tokens[i]) + 1``. A start read
        at the wrong alignment returns fragments of neighbouring tokens whose
        lengths match the steps only by coincidence -- measured on Ubuntu
        25.04's 6.14, where such a start 29 bytes early still read 256
        printable "tokens" and, ranked on content length alone, won. Requiring
        `_MIN_TOKEN_STEP_AGREEMENT` of the steps turns that silent wrong start
        into a refusal. The kernel never shares token suffixes (see
        `_reconstruct_token_table_backward`), so the floor is below 1.0 only
        as tolerance for a damaged byte in the captured page -- a table read
        at the right start with one corrupted token still explains 254 steps,
        while a misaligned start explains a handful by coincidence.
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

        Uses a fast scan that minimises wasted work:
        - `_candidate_spans` narrows the walk to the byte ranges that could
          open a token table at all, so the per-byte Python loop below never
          runs over a zero page or a string table.
        - _try_parse_token_table returns the byte position where parsing
          failed, so the caller can skip ahead instead of advancing by 1.
        - A quick two-token pre-check filters out most positions before
          entering the expensive 256-token loop.

        `pos` is carried across spans rather than reset per span, so a
        `skip_to` that jumps past the end of one span is still honoured in the
        next -- the walk only ever moves forward, exactly as it did when the
        span was the whole chunk.

        Each span is walked by `_walk_candidate_span`, which hands every
        position passing the two-token pre-check to `_token_table_at`.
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

        *end* is the span's end already clipped so a token_index still fits
        after any position walked.

        The per-byte loop of the slow path, so every test is inline. A
        position is handed to *try_at* only when its first byte is printable
        ASCII, a NUL follows within *max_tok* bytes, and the second token also
        starts printable and ends with a NUL within *max_tok* bytes -- two
        consecutive token-like patterns. A `data.find` result is either -1 or
        at least its start, so ``<= start`` is "no NUL, or an empty token".
        *try_at* returns the next position, which on a failed parse is where
        the parse broke rather than ``pos + 1``.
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

        The loop above used to test every byte of every chunk in Python, and
        on a stripped kernel that is the whole bill: with `CONFIG_KALLSYMS=n`
        there is nothing to find, so the loop runs to completion over the
        entire image -- measured at 480.7 s of a 505.0 s run on a 4.29 GB
        capture of a purpose-built 6.1.128 build, 95 % of the wall clock spent
        proving a negative.

        What this returns is a *necessary* condition, evaluated with
        `bytes.count` and one compiled regex rather than a per-byte Python
        loop, so a position it excludes is one `_try_parse_token_table` could
        not have accepted anyway:

        * A table is 256 NUL-terminated tokens of at most
          `config.token_max_length` bytes each, so it spans at most
          `256 * (token_max_length + 1)` bytes and contains exactly 256 NULs.
          Tiles are sized at or above that span, so a table beginning in tile
          *i* lies wholly within tiles *i* and *i+1* and those two tiles
          therefore hold at least 256 NULs between them.
        * The first token is non-empty -- `_try_parse_token_table` returns
          `None` when the very first byte is a NUL -- and every token is
          printable ASCII, so tile *i* contains at least one printable byte.

        The NUL half alone admits a zero page and the printable half alone
        admits a string table; together they reject both, which is what makes
        the pair worth computing. Measured on the `nokallsyms` capture: 9.8 %
        of tiles admitted, 4.00 GiB of Python-loop work down to 401 MiB.

        The final tile has no successor to add NULs from, so it is admitted on
        the printable test alone. A table straddling the end of the chunk
        cannot be parsed out of this chunk in any case -- `data.find` runs off
        the end -- and `_SLOW_PATH_OVERLAP_BYTES` is what actually catches it,
        on the next chunk. Admitting rather than excluding keeps the soundness
        argument free of that reasoning.

        Rejected on measurement, and recorded so it is not re-proposed: a
        whole-image predicate on `kallsyms_token_index` -- the one structure
        both search paths require -- is sound but costs more than the scan it
        would skip. Sweeping the 31 admissible `\\x00\\x00`-prefixed forms and
        testing each hit for 256 non-decreasing u16 took 100 s via one regex
        alternation and 143 s via `mmap.find` per prefix, against 3.7 M raw
        prefix hits and 19 survivors. The cost is the hit count, not the
        validation, and no cheaper anchor for that structure exists.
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

        Two attempts, narrow then wide. The narrow one is what >90 % of
        kernels need and is what the corpus pays; the wide one exists because
        `kallsyms_seqs_of_names` pushes the array out of reach on any kernel
        past about 86,900 symbols -- see `_MARKERS_WINDOW_WIDE` for the
        arithmetic and the image it was measured on.

        Retry rather than one wide read, because the wide read is eight times
        the bytes and gives Phase 2 eight times as many zero-words to consider,
        on every dump, to help the ones that need it. Paid only when the cheap
        attempt found nothing, which cannot be a false negative: the walk
        either located an array or it did not.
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

        Markers are a u32 array where markers[i] = cumulative byte
        offset of the (i*256)-th symbol in the names section.  Values
        are monotonically non-decreasing, starting at 0.  Each pair
        of consecutive markers must differ by a plausible amount
        (256 symbols × 1..4096 compressed bytes each).

        On kernels <= 4.19 (x86_64), markers are PTR-sized (u64).
        On kernels >= 6.2, kallsyms_seqs_of_names (``3 * num_syms`` bytes) sits
        between markers and token_table, so *window* has to reach past it --
        304,992 bytes on the Pixel 7's 101,664 symbols, and more on a larger
        kernel. `_count_markers` owns that choice; this walks what it is given.

        Returns the walk's readings, whose `count` is 0 if invalid. The
        estimated num_syms is approximately `count * 256`, and `gap` and
        `elem_size` are what `_markers_phys` needs to place the array.

        Both u32 (kernel >= 4.20) and u64 (kernel <= 4.19 on 64-bit) elements
        are tried. Phase 1 (`_markers_adjacent`) tries small gaps, which
        handles >90% of kernels; only if it finds nothing does Phase 2
        (`_markers_anywhere`) scan the whole window.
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
        matched. R44: that guard is kept deliberately as a backstop, not
        deleted.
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
        # backstop for a `DumpFormat` that does not. R44: kept, not deleted.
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

        This is the check that carries the weight. ``markers[1]`` is the byte
        offset of symbol 256, and `_names_span` measures that same distance by
        walking the names from the other end of the region. The two share no
        read, so they agree only when both offsets are right.

        `_marker_values_failure` has already put `names_phys + first_block`
        below `markers_phys`, which the markers read proved is in the dump,
        so on a single-range image the names read cannot fail. It can on any
        image whose physical map has a hole, which is every LiME and ELF
        capture in the corpus: `MemoryDump.read` refuses a span that leaves the
        physical range it starts in rather than splicing across the join, so a
        derived offset that lands near a segment tail raises there instead of
        being answered with the next segment's bytes. R44: that handler is
        load-bearing on real captures, not a defensive shape kept for safety.
        Its pragma stays only because no kallsyms fixture drives a
        marker-derived offset across a segment tail -- not because none could:
        `tests/conftest.py`'s `lime_dump` builds real gapped images, and this
        suite simply does not yet use one. The line is uncovered by absence of
        a case, not by being unreachable, so the pragma is an IOU rather than
        a claim.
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

        Volatility reads ``markers[index >> 8]`` to find a symbol's name with
        no way to tell a wrong array from a right one, so a marker address it
        cannot use is worse than none: the plugin resolves garbage names and
        still exits 0. Every other anchor stands on its own, so withholding
        this one costs nothing the rest need.

        The offset itself is `_markers_phys`, which is sound whenever the walk
        that produced *markers* began at the true array start -- see the note
        on the marker-constrained search in `_try_decode_symbols`. What is not
        guaranteed is that the walk began there, and that is what this checks.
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
        ordered from closest-to-expected position outward.

        The only caller reaches this under `markers.count > 0`, which is
        exactly when `_markers_phys` returns an offset. Asserted rather than
        branched on: a `return []` here would advertise a call that cannot
        happen, and the assertion is also what narrows the type for mypy.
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
            # `_try_decode_symbols` takes `token_index_phys=0` as its default
            # for a caller that located no index. Both production callers do
            # supply one, and None is the honest report for a caller that does
            # not, since 0 is itself a legal dump offset.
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
        """How many decoded names this project recognises, by the two lists.

        Both decode paths score a candidate this way, and both used to spell
        the two comprehensions out. `VOL3_REQUIRED_SYMBOLS` is a *tuple*, so
        membership in it is a linear scan over 39 entries per name; the
        frozenset beside it exists for exactly this loop.
        """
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

        On `CONFIG_KALLSYMS_BASE_RELATIVE` (4.6+) that slot holds the base and
        must be a kernel VA. Zero counts: on AArch64 the slot is a RELA
        relocation, so an image that never booted carries the literal 0 the
        linker emitted, and treating that as implausible would demote
        un-relocated copies before the readers can classify them.

        The test is `is_kernel_va` -- the full kernel VA range, spanning every
        kernel mapping -- and deliberately not the narrower kernel *text* floor.
        This only asks whether the slot plausibly holds a kernel virtual address
        at all; `_is_acceptable_base` and `_mostly_in_kernel` downstream judge
        the table itself. Measured (defect A28) on the Pixel 7 Android 16 /
        kernel 6.1 image, whose `kallsyms_relative_base` is 0xffffffe027a00000:
        under the x86_64 arch -- what the cascade defaults to when it cannot
        identify the target -- the text floor 0xffffffff80000000 rejected every
        one of the 101,664 candidates, so `_read_address_table` was never
        reached once and the scanner reported "kallsyms not found" rather than a
        rejected table.

        It **partitions** candidates and no longer vetoes them. Linux 7.0
        removed `kallsyms_relative_base` entirely, so on that kernel the slot
        holds the tail of `linux_banner` and a veto here rejected the one true
        candidate on every dump of it.

        The two halves are bounded differently, which is what the partition
        says and a veto could not: every candidate this accepts is tried, and
        only the tail it rejects is capped, at
        `_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES`. So this answering False still
        costs a candidate nothing until 256 others have also been rejected --
        which on the measured 7.0 image is 244 more than the true candidate
        needs.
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

        `kallsyms_names` is `.balign 8` from `kallsyms_num_syms` in some builds
        and immediately adjacent in others -- Linux 7.0 x86_64 among the latter
        -- so both `+8` and `+4` have to be tried. What may not be done is
        take the first that decodes *anything*: starting one length byte inside
        the real names decodes a single enormous garbage "symbol" rather than
        nothing, and a first-non-empty rule therefore accepted the wrong start
        and never reached the right one. Measured on 7.0.0-30-generic,
        `+8` yielded 1 name with 0 known kernel symbols while `+4` yielded the
        table.

        When `kallsyms_markers` was found the question is settled *exactly*
        rather than scored: ``markers[1]`` is the kernel's own byte offset of
        symbol 256, and `_names_span` measures that same distance by walking
        the names. The two share no read, so they agree only when the start is
        right. Recognisability is the fallback for a decode that has no markers
        to appeal to.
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
        # Counted before the memo, because what `_scan` needs to know is
        # whether any candidate table was reached at all, not how much work
        # decoding it cost.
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

        Kernel memory layout varies by version:

        <= 6.1:  [addresses] [num_syms] [names] [markers] [token_table] [token_index]
        >= 6.2:  [num_syms] [names] [markers] [token_table] [token_index] [offsets] [relative_base]

        Strategy:
        1. Read backward from token_table, scan for plausible num_syms
        2. Validate by decoding symbol names after num_syms
        3. Read address table: try BEFORE num_syms (old layout),
           then AFTER token_index (new layout, kernel 6.2+)

        The direct, markers-derived path (`_decode_direct`) answers first and
        its answer is returned as is; only the backward sweep's answer, or its
        refusal, is memoised. A failed backward read is as final as a failed
        decode: the same token table read the same bytes and fails the same
        way for every hint, so it is memoised like the refusal. (A deadline
        expiry raises out of `deadline.check` instead and therefore never
        reaches the memo write.)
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

        Counts markers to estimate num_syms (robust cross-validation), and
        reads ``markers[1]`` once for the whole decode: both `names_start`
        decisions appeal to it, and it is two marker elements.

        The array's offset is deliberately *not* derived here. It is derived
        per accepted decode by `_validated_markers_phys`, which needs that
        decode's `num_syms` and `kallsyms_names` offset to check the array it
        lands on really is `kallsyms_markers` before anything publishes it.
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

        Each candidate reads up to 16 MB and expands up to 1000 symbol names
        in Python, and `_scan`'s only global bound is `scan_timeout_seconds`.
        Without a checkpoint per candidate that bound cannot reach this loop
        at all.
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

        Where `kallsyms_names` begins is decided once, by
        `_choose_names_start`, which both decode paths share; see its
        docstring for why it cannot be the first start that decodes anything.

        Addresses come from whichever array follows token_index (kernel
        6.4+), then the pre-6.2 backward table. `backward=None`: this path
        holds no buffer covering the bytes below `num_syms_phys`.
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
        bytes, and when the read fails. That last is still a skip, but a
        visible one: a silent `continue` here is how a segment-seam read
        failure hid the table.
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

        `data_phys` is the physical offset ``data[0]`` was read from. Every
        offset the backward path reports -- num_syms, names, the address
        array -- is relative to it, so it is named once rather than
        re-derived.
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

        Optimization: when markers are available, num_syms is in
        [markers.count*256 - 255, markers.count*256]. Instead of
        brute-forcing 2M offsets, the sweep scans for values in this narrow
        range — dramatically fewer candidates to test. The marker-constrained
        range is tried first; if that yields nothing, the full unconstrained
        range is retried. This handles kernels where _count_markers
        under-counts the array (e.g. debian-12-arm64 reports 170 blocks where
        the estimate wanted 575): its Phase 2 forward walk stops at the first
        pair of entries whose difference falls outside [_MIN_MARKER_DIFF,
        _MAX_MARKER_DIFF], which can be well before the array ends.

        An under-count corrupts `markers_estimated_num_syms` -- this range --
        and nothing else. It does NOT move the offset `_markers_phys` derives:
        `gap` and `count` come out of the same walk, so
        `token_table_phys - gap - count * elem_size` is that walk's starting
        position with `count` cancelled, whatever `count` turned out to be.
        (Measured: on debian-12_6.1.0-28-arm64, the dump this note names, all
        seven published anchors match the dwarf2json ground truth exactly,
        `kallsyms_markers` included.) What can move the offset is a walk that
        started somewhere other than the array's first element, and
        `_validated_markers_phys` is the gate for that.

        The unconstrained range is always added as the fallback.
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

        Partitioned by the `kallsyms_relative_base` pre-filter rather than
        gated on it. The pre-filter asks whether the pointer-sized word below
        `kallsyms_num_syms` could be a base -- which is decisive on every
        container that *has* one, and meaningless on Linux 7.0's, which does
        not: there those bytes are the tail of `linux_banner`, so a hard
        `continue` rejected the one true candidate on every dump of that
        kernel. Candidates that pass still go first and still win, so no dump
        that decodes today decodes differently; the rest are merely no longer
        unreachable.

        A partition rather than a sort, because the two halves are now bounded
        differently and a sort cannot say that (R163). Every plausible
        candidate is tried, however many there are -- that is the correctness
        half, untouched. Only the implausible tail is capped, at
        `_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES`, whose comment carries the
        measurement that sets it. Within each half the order is the
        enumeration order (closest to `kallsyms_token_table` first), exactly
        as the stable sort this replaced produced.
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

        The unconstrained range admits every u32 in an 8 MB window that falls
        between `kallsyms_num_syms_min` and `_max` -- tens of thousands on a
        real dump -- and each survivor expands up to 1000 names. This is the
        loop the timeout most needs to be able to interrupt, so the deadline
        is checked per candidate.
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
        holds.

        Unpacked per candidate. Every rejection discards this table *and* its
        provenance together, which is what the attribute-based version could
        not do: it wrote the base before the accept decision, so a table
        rejected by one of the gates left its base behind.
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

        The same question the fast path asks, asked the same way. This branch
        used to hard-code `align(try_offset + 8, 8)`, which on a 64-bit target
        is unconditionally +8 -- so on a Linux 7.0 kernel, whose names begin
        at +4, the backward route could not decode the table at all even once
        the address reader understood the container.

        The unconstrained retry requires stricter validation (>= 3 known), and
        a table that decodes under 90 % of its num_syms is skipped.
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

        Both decode paths asked this same two-part question -- whichever array
        follows `kallsyms_token_index` (6.4+ and 7.0 containers), and failing
        that the pre-6.2 table that sits *before* `kallsyms_num_syms` -- and
        both spelled it out rung by rung. `backward` is what separated them;
        see `_BackwardWindow`.

        Returns None when neither container yields a table, which both callers
        read as "this candidate is not it".

        A *positively identified* forward container that no reader could read
        is the one case that does not fall through. The backward reader looks
        at ``num_syms_offset - table_size``, on the other side of
        `kallsyms_num_syms` from where a forward container keeps its array, so
        on such a shape it is reading bytes that are not the address table --
        and anything it returns is a false positive rather than a rescue.
        Before R160 that combination produced no table and no word about it
        either; the warning is the whole of the fix.

        The gate reads `ContainerPlan.evidence`, not the plan's shape, and the
        difference is what a classification cost. `forward_base_relative` is
        recognised on a single word passing `_is_acceptable_base`, which
        arbitrary `.rodata` supplies readily, so suppressing on it would let a
        one-word misread destroy a candidate the backward reader would
        previously have decoded correctly. The two 7.0 shapes are recognised by
        a bijection and by anchor agreement respectively; those are the
        classifications strong enough to be worth a candidate -- the membership
        of `_CONCLUSIVE_EVIDENCE` -- and they are also the only ones that could
        mislead the backward reader in the first place.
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
        """The pre-6.2 table *before* `kallsyms_num_syms`, from *backward* or the dump.

        With no buffer behind `num_syms_phys`, one is read. `num_syms_offset`
        is `len(addr_data)` and not `addr_size`: the `max(0, ...)` clamp can
        start the read later than asked near the front of a dump, and then
        the buffer is shorter than the window requested.

        Walking backward from num_syms_phys can leave the range that holds the
        table; that just means no backward table here, so the result is None.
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

        Auto-detects the address format by sampling values:
        - Relative i32 (4 bytes each, kernel 4.6+): small signed integers
        - Absolute u64 (8 bytes each, pre-6.2 x86_64): kernel VA range values
        - Absolute u32 (4 bytes each, 32-bit archs): kernel VA range values

        Args:
            data: The backward-read data buffer.
            num_syms_offset: Offset of num_syms within data.
            num_syms: Number of symbols.
            arch: Architecture definition (for pointer size, endianness).
            data_phys: Physical dump offset *data* was read from, so the
                returned base can say where in the dump the array it bases
                actually sits.

        Returns:
            `(addresses, base)` where *base* records how the table's base was
            obtained, or None on failure. The base rides on the return value
            rather than on an attribute so it cannot outlive the call that
            produced it, and so a table the caller goes on to reject cannot
            leave its provenance behind for the next one to pick up.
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
        relative_base. The all-ones and kernel-VA-floor tests that used to live
        here moved into `_is_acceptable_base`, which also applies the link-base
        gate. A stored zero base goes to `_read_inferred_relative` first.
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

        A stored base of zero is the signature of an *un-relocated* copy of the
        kernel image. On AArch64 the in-image word really is zero: the address
        is a RELA relocation whose addend `__relocate_kernel` writes into this
        slot at boot. So a zero here means the copy never booted -- not, as an
        earlier comment claimed, that a boot-time relocation failed to persist
        to .rodata. Guessing a base silently adopts that dead copy, so the
        strict pass never calls this, and the hint loop reaches the live image
        instead.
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

        No post-decode validation is needed: the mid-window check already ran
        over the exact values this returns. For an absolute format the decoded
        value *is* the sampled value (no base arithmetic), and the
        `table_start >= 0` guard means `table_start + num_syms * size ==
        num_syms_offset <= len(data)`, so `_read_typed_array` reads the full,
        untruncated table -- the same `num_syms`-length array
        `_check_address_format` just sampled.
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

        One line, and deliberately a named one. `_read_address_table_for_candidate`
        asks two questions of the bytes after `kallsyms_token_index` -- *what
        shape is this* and *what does it decode to* -- and only the first has
        an answer worth keeping when the second comes back empty, which is why
        the plan is built there and executed here rather than both happening
        behind one call. This is also the seam both decode paths' tests
        replace when they want a forward answer without a forward container.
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

        Three containers put one there: the base-relative array the kernel
        gained in 6.4, which stores a `kallsyms_relative_base` after the
        offsets; the self-relative array of 7.0, which stores no base at all;
        and 7.0's `!CONFIG_64BIT && !CONFIG_RELOCATABLE` array of bare absolute
        `u32` addresses. `_classify_forward_container` says which one this is,
        and the readers are chosen on that classification rather than found by
        trying one and watching it decline. A fourth container becomes another
        arm there instead of another ``if reading is None`` rung.

        Two consequences, both deliberate. (a) A `forward_base_relative`
        classification never consults the self-relative reader. That is
        provably a no-op rather than a shortcut: the first gate inside
        `_self_relative_offsets` reads the same word at the same offset and
        declines on exactly the words that classification accepts, so the call
        could only ever have returned None. (b) Every classification that names
        a shape keeps the full forward reader as the second entry in its
        `readers` tuple, so a reader that then declines still falls through to
        it. The *set* of readers consulted is unchanged and no strategy became
        unreachable; only precedence changed.

        That precedence change is the one behaviour delta: on a
        `forward_self_relative` classification the self-relative reader now
        runs before the forward reader's strategies 3 and 4. Measured evidence
        that this is safe:

        Strategies 1 and 2 are not in the collision set at all. Strategy 2's
        test *is* the classifier's test -- the same word, the same offset, the
        same `_is_acceptable_base` -- so a container that reaches the
        self-relative reader is one strategy 2 had already refused. Strategy 1
        sweeps `candidate_n` down 256 from the markers estimate, but the
        cross-validation at the end of that reader rejects any
        ``|candidate_n - num_syms| > 1`` whenever ``num_syms > 0``, and both
        production callers pass ``num_syms > 0``.

        Strategy 4 is provably excluded on a genuine self-relative container.
        Its gate needs the mid-array raw `offsets` sample strictly increasing
        *and* every entry in ``[0, _MAX_RELATIVE_OFFSET)``, but on the
        self-relative layout `kallsyms_offsets` sits high in `.rodata`, so the
        middle symbol's offset is negative: the measured 7.0 container spans
        -30,616,384 to +35,674,383.

        Strategy 3 is the one that could in principle have fired first, and
        over the whole corpus this session neither it nor strategy 4 is used by
        a single dump. The six report `backward_stored_relative_base` (Ubuntu
        5.15), `forward_markers_num_syms` (Ubuntu 6.8 ARM64, Arch 6.19.11,
        Tumbleweed 6.19.12), `backward_absolute_u64` (CentOS 3.10) and
        `forward_self_relative_link_text` (Ubuntu 7.0). The precedence change
        therefore cannot reach any of them.

        When no container was located (``token_index_phys <= 0``), none was
        classified: an empty plan reads as None and, having no shape, does not
        suppress the backward fallback the way a recognised forward shape does.

        `anchors_phys` are the offsets this decode has already measured, named
        the way kallsyms names them -- free, because locating them is what got
        the decode this far. `TableAnchors` owns that name-to-offset mapping
        and is the same object `_assemble_anchors` publishes, so the
        cross-check it feeds and the published metadata cannot drift apart.
        `kallsyms_markers` is left out deliberately: confirming its offset
        costs a second read (`_validated_markers_phys`) and these four already
        over-determine the check they feed.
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

        Four rungs, cheapest first, and the return value is a `ContainerPlan`
        rather than a bare shape: the evidence each rung gathers is bound into
        the readers that rung selects, so nothing downstream has to be handed
        a union of everything any reader might want. `ContainerPlan` says why
        that replaced the context object this method used to take and return.

        One read of the word at ``align(num_syms * 4, pointer_size)`` -- where
        the 6.4 layout keeps `kallsyms_relative_base` -- tells the first two
        forward containers apart, and an acceptable base there is
        `forward_base_relative`. An unreadable word is simply no evidence, not
        a rejection.

        That one read is not a complete dispatch, which is why the later rungs
        exist. The word being unacceptable does not make the container
        self-relative: `forward_scan_fallback` looks for a base somewhere other
        than that slot, and `forward_inferred_kimage_vaddr` fires precisely
        when the slot holds the linker's literal zero, which
        `_is_acceptable_base` rejects. `forward_self_relative` therefore has to
        be *earned*, by `_self_relative_offsets` returning an array.

        That is what makes the classification evidence-backed rather than a
        default. `_self_relative_offsets` applies
        `num_syms >= _MIN_KERNEL_NUM_SYMBOLS`, a full read of the array and the
        `kallsyms_seqs_of_names` that follows it, its own base-absence gate,
        `_seqs_entries_in_range`, a non-decreasing `rel`, an image-sized span,
        and finally an exhaustive `_seqs_is_a_permutation` -- a bijection over
        every entry. The classification rests on that bijection, not on the
        absence of one word.

        `forward_absolute_u32` (R160) is tried **before** that, and the order
        matters: on a genuine `!CONFIG_64BIT && !CONFIG_RELOCATABLE` 7.0 image
        `kallsyms_seqs_of_names` does follow the array, and every gate in
        `_self_relative_offsets` is then satisfied by an array of absolute
        `u32` addresses read as `i32` -- sorted, image-sized span, a real
        bijection. Tried second, R160's reader was therefore unreachable on the
        only shape it exists for; it passed its tests only because the fixture
        wrote zeroes where the seqs array belongs. The fixture now writes a
        real one, and this ordering is what makes it decode.

        Reordering is safe in both directions because the two gates are
        asymmetric, not merely differently ordered.
        `_forward_absolute_u32_values` judges the **raw** `u32` words, and a
        self-relative array's raw words are image-sized distances from their
        own slots: small positive numbers for the symbols above
        `kallsyms_offsets` and negative ones for the symbols below it -- the
        measured 7.0 container spans -30,616,384 to +35,674,383. Read unsigned
        that array runs 0xFE.. down to 0x02.. and dies on the non-decreasing
        gate; an array with no negative entry dies on `_mostly_in_kernel`,
        being image-sized rather than kernel-VA-sized. The residue -- every
        entry negative, so every raw word above the 32-bit kernel floor -- dies
        on `_forward_absolute_phys_agrees`, because the self-relative encoding
        subtracts a different slot distance at each index: two anchors at
        indices `j1` and `j2` imply constants differing by exactly
        ``4 * (j1 - j2)``, which is non-zero for distinct anchors.

        The converse does not hold, and that asymmetry is the whole argument:
        the self-relative gate *does* accept an absolute container, because
        adding `4*j` to a sorted array leaves it sorted and the seqs bijection
        after it is real either way. One arm excludes the other's shape and the
        other does not, so the excluding one has to run first. Both directions
        are pinned by tests.

        `arch.pointer_size == 4`, the first gate inside
        `_forward_absolute_u32_values`, is what keeps this rung free on every
        64-bit image and therefore keeps the classification of every corpus
        profile byte-identical despite the reorder.

        When all three recognition rungs decline -- the fourth, which names no
        shape -- `shape` is None and the forward reader gets the container with
        all four of its strategies intact.

        `container` and `anchored` are named once rather than retyped into each
        arm's `partial`, so a field added to these readers is typed into one
        place; `mypy` checks the `**` unpack exactly as it checks spelled-out
        keywords.

        `forward` is bound once here rather than at each arm: every arm that
        names a forward shape keeps it as its fallback reader, which is the
        fallback chain the dispatcher used to spell out as ``if reading is
        None`` rungs. `functools.partial` over the bound method means a test
        that substitutes `_read_forward_address_table` on the scanner before
        classification still gets its substitute, exactly as it did when the
        dispatcher called the attribute directly.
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

        Unmasked, which is what `_is_acceptable_base` needs: it compares
        against a computed floor, and `mask_pointer` would re-assert the
        kernel sign extension over a stored zero -- the linker's literal zero
        that strategy 4 exists for -- making it look like a VA.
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

        Narrower gate first: `forward_absolute_u32` before
        `forward_self_relative`; the classifier's docstring proves the
        asymmetry that makes this ordering safe in both directions.

        The self-relative rung asks the same word, same offset, same test as
        the gate inside `_self_relative_offsets`; see the cross-reference there
        for why the duplicate is kept rather than hoisted. The decode each rung
        pays for rides into the reader it selects, so the array is read once.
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

        Uses two strategies to find relative_base:
        1. Direct lookup at known num_syms * 4 (from markers estimate)
        2. Hardened forward scan (fallback with strict validation)

        Address resolution is architecture-aware:
        - x86_64 SMP (kernel < 6.15): ABSOLUTE_PERCPU signed encoding
        - All other archs: simple unsigned offsets

        Returns `(addresses, base)`, or None on failure. The base is built only
        here, at the single point where the table has already passed every
        validation gate. Building it earlier -- at any of the four strategy
        sites, which set `base_frame` from a local defaulting to "runtime" --
        would let a table that is subsequently rejected ship a claim that its
        base was measured at runtime when it was inferred from a link-time
        constant. That is precisely the misreport the frame exists to prevent.

        Takes exactly the five things it reads and nothing else. It briefly
        took a `ForwardTableContext` -- the union of what this reader and the
        self-relative one wanted -- so that one object could be handed to
        either; `ContainerPlan` binds each reader's own arguments at the
        classifier instead, which is what let this signature come back.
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

        This is the most robust approach (mquire uses this). Markers give
        count * 256; actual num_syms is in [count*256 - 255, count*256], so
        each candidate is tried. The found count is `candidate_n` directly,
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

        Reads the same word, at the same offset, that
        `_classify_forward_container` read to reach its answer -- but out of
        `data` rather than the dump, and deliberately so. That 8 MiB-capped
        buffer, not the whole dump, is the bound this strategy must decline
        against, so taking the classifier's value would silently widen it.
        The duplicate read is the point; the classifier does not hand this
        word on for exactly that reason.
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

        A relative_base stored as 0 means this copy of the image never
        booted. On AArch64 the slot holds a RELA relocation: the in-image
        word is 0 by construction and `__relocate_kernel` writes the addend
        at boot, so zero is proof of a pre-boot image rather than, as an
        earlier comment here claimed, evidence that boot relocations do not
        persist to .rodata. Strategies 1-3 failing therefore usually means
        the wrong copy was found, not that the base must be invented.

        When a base is invented anyway, the candidate must come from the
        release-gated list. Every candidate is a kernel VA, so no test over
        the resolved addresses can choose between them: before the gate the
        first-declared one always won and every post-6.6 ARM64 kernel came
        out 0x78000000 low. The old unconditional `default_kernel_base`
        last resort is gone for architectures that model candidates -- on
        ARM64 it is the linear-map floor, below every link base, so
        `_is_acceptable_base` rejects it regardless; architectures that model
        none still get it, as the sole entry of the candidate list.

        The word is there, holding the literal 0 the linker emitted; only its
        value was inferred, so its offset is still reported.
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

        If the caller provided num_syms (from backward walk) and the found
        count disagrees significantly, reject. A small difference (+-1) is
        expected due to pointer-alignment rounding, but a large gap means a
        false-positive relative_base (common on pre-6.2 kernels where the
        forward table doesn't exist).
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

        The array stores each entry as the distance from *its own slot* to the
        symbol, so ``addr(i) = &kallsyms_offsets[i] + kallsyms_offsets[i]`` and
        `kallsyms_relative_base` is gone. That makes the table position
        independent, which is presumably the point -- and it also means the
        table fixes every address only *relative to itself*. There is no
        absolute reference anywhere in it.

        So the frame has to come from outside, and the only reference available
        to a scanner is a link-time constant: `arch.link_text_bases`. The
        addresses this reader returns are therefore in the **link** frame, which
        is the frame Volatility wants, and `frame="link"` says so.

        The honest cost is that a self-relative table cannot yield a *runtime*
        frame, so the KASLR shift becomes unmeasurable from kallsyms alone --
        `deshift` will read zero, and `LINK_FRAME_WARNING` is the only thing
        separating that from a kernel genuinely loaded at its link address.
        `forward_inferred_kimage_vaddr` already carries that weakness for the
        un-relocated-copy case; here it is the normal case. Recovering the slide
        on such a kernel needs vmcoreinfo `KERNELOFFSET` or a page-table walk.

        `anchors_phys` maps kallsyms symbol name to the physical offset this
        decode already measured for it, which buys a free consistency gate;
        see `_self_relative_phys_agrees`.

        `offsets` is the decode `_classify_forward_container` already paid for
        -- it reaches `forward_self_relative` *by* decoding this array -- bound
        in by the plan so production reads the array once. It defaults to None
        so the reader stays independently callable and independently correct,
        which is what lets a test drive it with no classification at all.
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
        """Read 7.0's forward array of bare absolute `u32` addresses (R160).

        **Synthetic-only -- no corpus image has ever reached this reader.**
        `CONFIG_RELOCATABLE` is default-y on x86 and the corpus holds no
        `!CONFIG_64BIT && !CONFIG_RELOCATABLE` kernel, so every claim made here
        is asserted against a synthetic fixture. Say so wherever it is quoted.

        The element encoding is the pre-4.6 32-bit one `_read_address_table`
        already reads -- whole virtual addresses, no base word -- but the array
        sits *after* `kallsyms_token_index` rather than before
        `kallsyms_num_syms`, and that reader looks only backward. So the
        position, not the encoding, is what needed a second reader.

        Frame: the stored values are whole VAs written by the linker into an
        image that, by ``!CONFIG_RELOCATABLE``, cannot have been relocated at
        boot. Runtime and link frame therefore coincide by construction, and
        `frame="link"` is the honest of the two -- claiming "runtime" would
        assert a measurement nobody made, which is the misreport
        `_read_self_relative_address_table` refuses for the same reason.

        `values` is the array `_forward_absolute_u32_values` already decoded on
        the classifier's behalf, bound in by the plan so production reads it
        once; it defaults to None so this reader stays independently callable,
        exactly as its self-relative sibling does.

        The table symbol is `_OFFSETS_SYMBOL`, even though the entries are
        absolute. On 7.0 the encoding and the array's *name* are decoupled:
        Biesheuvel's "kallsyms: Get rid of kallsyms relative base" leaves
        `scripts/kallsyms.c` emitting one label, `kallsyms_offsets`, and
        changes only what it fills that label with -- `.long _text - .` under
        `CONFIG_RELOCATABLE`, a bare `.long` without it. The older
        `kallsyms_addresses` spelling `_ADDRESSES_SYMBOL` holds is pre-6.2 and
        cannot exist on a kernel that has this container; see
        `vol3_contract.py`, which bounds that symbol at 5.10. Naming it here
        would publish an anchor for a symbol the image does not have and drop
        the one it does, which is the misreport `ResolvedBase` forbids.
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

        Five gates, cheapest first. The first is what makes this shape free on
        every image the corpus actually holds.

        1. ``arch.pointer_size == 4``. The container exists only for
           ``!CONFIG_64BIT``, so a 64-bit image is not merely unlikely to hold
           one -- it cannot. This gate alone guarantees the classification of
           every 64-bit corpus profile is byte-identical to what it was before
           R160, because nothing below it runs.
        2. ``num_syms >= _MIN_KERNEL_NUM_SYMBOLS``, as `_self_relative_offsets`
           applies: a table too small to be a kernel's is not one.
        3. Non-decreasing values. kallsyms is address-sorted, so this is exact
           rather than statistical. Non-*decreasing* and not strictly
           increasing: aliased symbols at one address are ordinary.
        4. `_mostly_in_kernel`, sampled mid-array for the reason
           `_mid_sample_window` gives.
        5. `_forward_absolute_phys_agrees` -- and this one must find a real
           anchor, not merely fail to find a contradiction. That is the whole
           difference from `_self_relative_phys_agrees`, which passes vacuously
           on a table naming no `kallsyms_*` symbol. It can afford to: it runs
           behind an exhaustive `kallsyms_seqs_of_names` bijection that
           positively identifies its container. A bare sorted array of
           addresses has no such fingerprint -- gates 3 and 4 are satisfied by
           any sorted run of kernel pointers, and `.rodata` is full of those --
           so here the anchor agreement *is* the identification and a vacuous
           pass would be an accept-anything rule.

        The values are read with the same helper the sibling absolute readers
        use for this exact shape; its overrun clip cannot fire here, the length
        bail-out having already guaranteed the full array is present.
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
        """Whether *values* and the offsets this decode measured share one map.

        Within the kernel image the virtual and physical maps differ by one
        constant, so every anchor must imply the same ``va - pa``. Walks
        `all_decoded` rather than building a name-keyed dict for the reason
        `_self_relative_phys_agrees` gives: a name appearing twice would
        collapse to one arbitrary index and silently weaken the gate.

        Two deliberate differences from that method, both because this
        container has no bijection standing behind it:

        * A table naming *no* anchor is rejected, not accepted. There is
          nothing else here that identifies the container, so a vacuous pass
          would accept any sorted run of kernel pointers in `.rodata`.
        * The constant one anchor fixes is then used, which is what keeps a
          single-anchor table from being a free pass: it places
          `kallsyms_offsets` itself at ``constant + offsets_phys``, and that VA
          has to fall inside the span this very table describes. The kallsyms
          tables live in `.rodata`, inside the image the table names from its
          first symbol to its last, so a pairing that survives this is one
          where the array agrees about where it is.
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

        `rel` is the frame-free half of the decode: it is what every address
        shares regardless of where the table turns out to live, so every gate
        that does not need the frame is applied here, before one is chosen.

        A self-relative container has no `kallsyms_relative_base`; see
        `_holds_forward_base_word` for the absence gate. `kallsyms_seqs_of_names`
        is then sampled: every entry is an index into the symbol table, and the
        layout this reader has to be told apart from keeps a pointer-sized
        kernel VA there, whose leading three bytes read 0xFFFFFF -- larger
        than any real `num_syms` -- so the wrong container dies on the first
        entry rather than after a sample. `_sorted_self_relative` applies the
        sort and span gates.

        The exhaustive check runs last, after the two gates that are cheaper
        *and* equally decisive have had their say. `kallsyms_seqs_of_names` is
        a sort order over the names, so it is a bijection onto
        `range(num_syms)`; that is the strongest statement available about
        this container, and it is also the most expensive, so only a candidate
        that has survived everything else pays for it.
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

        Asserting the base's *absence* is what makes the two layouts provably
        disjoint rather than merely tried in an order: if an acceptable base
        sits there, that layout's reader owns this table.

        `_classify_forward_container` reads the same word at the same offset
        and applies the same test, so under the dispatcher this gate is never
        the one that decides. It is kept anyway, and nothing is deleted: it is
        what makes `_self_relative_offsets` independently callable and
        independently correct, which several tests rely on, and it is the
        reason a `forward_base_relative` classification may skip the
        self-relative reader outright -- that reader could only ever have
        declined here. A test asserts the two never disagree, so the duplicate
        cannot drift silently.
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

        kallsyms is address-sorted, so the sort test is exact rather than
        statistical. It is also the cheapest statement of what makes this
        array self-relative: a base-relative array is sorted in its raw values,
        while this one is sorted only after the slot distance is added.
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

        Big-endian whatever the kernel's own byte order is. `get_symbol_seq` in
        kernel/kallsyms.c builds each value with ``seq = (seq << 8) | byte``
        over three bytes, so the encoding is fixed by that loop and not by the
        architecture -- which is why it is spelled once here rather than at
        each of the two places that read the array.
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

        Deliberately does *not* use `_inferred_base_candidates`. That reads
        `arch.default_kernel_base` on every architecture with no modelled
        candidates -- x86_64 among them -- and `default_kernel_base` is the text
        *floor*, 16 MiB below `_text` there. Anchoring on it would shift every
        symbol in the profile by that gap, and `_mostly_in_kernel` would not
        notice, because 16 MiB is far inside its only test. `link_text_bases`
        exists to answer this question and nothing else.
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

        Four things have to hold, and the first is the one that is easy to
        assume instead of checking: `deshift` re-reads these same symbols, so a
        frame that does not read back as *zero* slide would be published as a
        measurement nobody made.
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

        One pass over the table rather than one per candidate name: on a real
        kernel `all_decoded` is a quarter of a million entries, and the decline
        path -- a table naming neither -- would otherwise walk all of it twice
        before answering None.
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

        Within the kernel image the virtual and physical maps differ by one
        constant, so for any symbol X in the table
        ``rel[idx(X)] == phys(X) - phys(kallsyms_offsets)``. Both sides are
        frame-free, which is exactly why this cannot *choose* a frame -- the
        virtual slide and the physical load address are drawn independently on
        both x86 and arm64. What it does catch is a table whose names and
        offsets have been paired wrongly, which is the failure a wrong start
        alignment produces and which no bounds test would see.

        The rule is that every anchor present must agree -- *every* one, which
        is why this walks `all_decoded` rather than building a name-keyed dict
        first: a name appearing twice would collapse to one arbitrary index and
        silently weaken the gate. A table naming none of them passes:
        `_KNOWN_KERNEL_SYMBOLS` already records that the `kallsyms_*` family
        can be excluded from the table it describes, so requiring a hit would
        refuse healthy tables.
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

        A single negative entry settles it. Without the encoding the array
        holds *unsigned* offsets from `kallsyms_relative_base`, so an entry
        only reads back negative as i32 once it passes 2 GiB -- an image span
        no Linux build reaches, and one `_MAX_RELATIVE_OFFSET` (256 MB) rejects
        anyway. With the encoding, every non-percpu symbol is stored negative.

        The earlier rule also demanded a small positive entry as proof that
        percpu symbols were present. Measured on a purpose-built 6.1.128 pair
        differing only in `CONFIG_KALLSYMS_ALL`: with `ALL=n` the table holds
        text symbols only, so all 61,942 offsets are negative, no positive
        entry exists to find, and every address was resolved with the wrong
        formula -- `relative_base + (u32)offset` overflowed out of kernel VA
        space, the whole table was rejected, and the absolute-u32 reader then
        returned the raw i32 offsets as if they were 32-bit addresses
        (`_stext = 0xffffff9f`). Presence of percpu symbols is a property of
        `KALLSYMS_ALL`, not of the encoding, so it cannot gate the encoding.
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

        Samples the middle rather than the head; see `_mid_sample_window`.

        This is a sanity check on the *offsets*, not on the base: on ARM64
        every link-base candidate is itself a kernel VA, so any of them passes.
        Discriminating between bases is `_is_acceptable_base`'s job.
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

        The length is a single byte below 128 and a ULEB128 sequence from
        kernel 6.1 (commit 73bbb94466fd, "kallsyms: support "big" kernel
        symbols"), which is the same Rust-enablement series that raised
        `KSYM_NAME_LEN` from 128 to 512 -- the encoding and the bound
        `_MAX_KALLSYMS_NAME_LEN` records arrived together. Volatility 3's own
        kallsyms reader dates that commit the same way ("kernels >= 6.1",
        `framework/symbols/linux/kallsyms.py`). Reading it is the only thing
        `_names_span` and
        `_decode_first_n_symbols` share: one walks the entries to measure a
        byte span, the other to expand them, and both must agree on where the
        next entry begins or the two measurements are not comparable.

        *pos* must be a readable index; the callers check that first because
        each has its own answer for a walk that runs off the end. The chain
        itself is bounded by `_MAX_ULEB128_SHIFT`, so this reads at most four
        length bytes however many continuation bytes actually follow.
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

        This is the quantity the kernel records in ``kallsyms_markers``, so
        measuring it from the names side gives a value to check the markers
        array against that shares no read with it. None means the walk could
        not complete -- a truncated buffer or a zero-length entry -- which is
        not the same as a span that disagrees.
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

        The ``"?"`` fallback exists only for a tokens list shorter than
        KALLSYMS_TOKEN_COUNT (256), which no production path can produce: both
        _reconstruct_token_table_backward and _try_parse_token_table* reject
        any table whose length != KALLSYMS_TOKEN_COUNT before it ever reaches
        here. test_out_of_range_compressed_byte_decodes_as_question_mark
        reaches that branch only by passing a deliberately short 10-element
        list directly.

        ``data[pos + i]`` is a byte (0-255) and tokens is always exactly
        KALLSYMS_TOKEN_COUNT (256) entries in production (see the two
        construction sites above), so the indexing can never raise. R44: the
        ``IndexError`` guard is kept deliberately as a backstop against that
        256-token invariant being weakened, not deleted as dead code.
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
