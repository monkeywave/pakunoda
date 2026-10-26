"""Carve the kernel's ``__ksymtab`` exported-symbol table, profile-free.

A ``CONFIG_KALLSYMS=n`` kernel strips the kallsyms name table this package
otherwise leans on, and a pre-BTF kernel carries no BTF either -- yet every
such kernel still exports symbols to its modules, and the machinery that
records those exports survives both cuts. ``__ksymtab_strings`` is a dense run
of NUL-separated C identifiers in ``.rodata``, and ``__ksymtab`` is an array of
``struct kernel_symbol`` a few megabytes ahead of it in the same section, each
entry naming one export and its address. Neither depends on kallsyms, on BTF,
or on a working page-table translator, which is exactly why this carve reaches
kernels the rest of the package cannot.

The carve is translator-free because the kernel image is physically contiguous
in a memory dump. The modern ``struct kernel_symbol`` stores its value and name
as PREL32 self-relative offsets -- a signed 32-bit delta from the offset
field's own address -- and self-relative arithmetic that normally runs on
virtual addresses gives the identical answer on physical dump offsets, since
the constant virtual-to-physical delta cancels out of a difference. So the
table can be *found* with no knowledge of where the kernel is mapped: an entry
is real when its resolved name offset lands on a name inside the strings blob
and its value offset points into the kernel image.

A run of such entries is shorter than the table it belongs to, and always has
been. An export whose value the physical frame cannot express breaks the run
without ending the table, and per-CPU exports are exactly that case: from 5.4
the kernel encodes ``sym - .`` as a plain truncated ``s32``, so an
``EXPORT_PER_CPU_SYMBOL`` resolves by wrapping modulo 2**64 to a small
``.data..percpu`` offset -- a wrap the virtual frame performs and the physical
frame, whose addresses are nowhere near the modulus, cannot. Measured against a
6.1 vmlinux, 37 of 12,026 exports are per-CPU, and they chop the table into
runs whose longest is 2,136 entries.

The longest run is where the carve starts and no longer where it stops, because
the array carries one more invariant that no per-entry gate can see: the linker
emits the exports under ``SORT(___ksymtab*+*)``, so ``__ksymtab`` and
``__ksymtab_gpl`` are each laid down in ascending name order and, being
contiguous, read as one ascending array with exactly one drop at the boundary
between them. ``_extend_by_name_order`` walks outward from the located run in
both directions on that test alone, recovering the entries the value gate had
to break the run at. It is an extension and never a rejection: a kernel old
enough to predate the sort directive fails the invariant on the run's own
names, no extension is attempted, and the carve returns the longest run exactly
as before. The measurements behind all of that live with the function.

Three historical layouts of ``struct kernel_symbol`` are decoded, and the one
giving the longest run of consecutive valid entries wins:

- ``abs64`` (< 4.19): two absolute pointers, ``{ unsigned long value; const
  char *name; }``, entry size two pointers. Both fields are absolute virtual
  addresses, so testing a name against the physical strings blob needs the
  image's virtual-to-physical delta -- which this carve self-derives, by
  assuming a candidate's name address maps to some token and keeping the delta
  only if it makes a whole run of entries land on token boundaries.
- ``prel32_v2`` (4.19-5.3): two ``s32`` PREL32 offsets, entry size 8.
- ``prel32_v3`` (5.4+): three ``s32`` PREL32 offsets, entry size 12, the third
  a namespace offset that may be zero.

Producing the final ``{name: address}`` mapping is a separate question from
finding the table, and only the ``abs64`` layout answers it for free. The two
PREL32 layouts locate the table without a delta but cannot name a virtual
address without one, so when no ``va_pa_delta`` is supplied this module records
that the table exists -- its extent and entry count -- and declines to emit
symbols rather than guess an address it cannot stand behind.

Finding the strings blob is its own problem, and the hard part is not finding
one but choosing among many. ``__ksymtab_strings`` is unique in a kernel
*image*, but a memory *dump* also holds every userspace process, and a shared
library's ``.dynstr`` has the identical shape -- a dense NUL-separated run of C
identifiers. The blob is therefore selected, not stumbled on: every anchor hit
in the image is expanded and the candidates carrying at least ``_MIN_ANCHORS``
distinct kernel export names are ranked by density, ties going to the lowest
physical address (``_rank_strings_blobs``).

Density ranks them and cannot decide among them, because on any kernel built
with BTF the densest is the wrong one. A vmlinux's ``.BTF`` string section is
this module's shape exactly and names every symbol in the kernel, so it clears
the anchor floor and outscores the real table ten to one -- measured, 116,483
tokens against 11,564 on a 6.1 image. Nothing about the blob itself separates
the two. What separates them is that only one has an export table pointing into
it, which is what ``__ksymtab_strings`` *is*, so the ranked candidates are
walked and the one with the longest table before it wins
(``_best_blob_with_a_table``).

A name is not always a token start. From 5.4 the strings section is emitted
``aMS``, mergeable, and the linker stores a name that is a suffix of another
name only once: ``PageMovable`` lives inside ``__ClearPageMovable``. So on that
generation -- and only there, which is what ``_kernels_merge_name_tails``
decides -- an entry may name a token's tail, ``_StringsBlob.holds_name`` admits
one, and ``_names_are_mostly_token_starts`` is what stops that admission from
turning coincidental landings into runs.

An export's *value* is where the last decoy lives, and it is the one place a
delta cannot help. A kernel image carries arrays of ``char *`` into
``__ksymtab_strings``, and one of them read as ``abs64`` entries is a longer
consecutive run than the real ``__ksymtab``, every entry landing on a token
start under the image's genuinely correct delta and spelling a genuine export
name -- bound, though, to the name's own address rather than to the symbol's.
Right delta, wrong table, and no test on the delta can see it. ``_value_gate``
is where it dies: an export is a function or a data object, so its address is
never inside the table of export names.

Finding an ``abs64`` table means finding its delta, and the two are not the
same search. The delta is one property of the image, so it is derived once
from a bounded sample of candidates (``_sample_deltas``) and then swept over
every candidate (``_abs64_self_derive``), rather than re-derived per candidate
-- which on a real image is a billion hypotheses and twenty-five minutes.

Having a delta is not the same as having the right one, and a wrong delta is
worse than none: it names something. A delta that folds many entries onto a
single token satisfies every per-entry test while spelling one symbol, so the
run length that admits a table cannot also be what admits its names. Naming is
published only when the distinct names actually read back clear an absolute and
a fractional floor (``_naming_is_sufficient``), and a refuted delta takes the
whole candidate down with it whenever the run's own location was computed
through that delta in the first place (``_extent_rests_on_delta``).
"""

from __future__ import annotations

import logging
import re
from array import array
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from itertools import pairwise
from struct import Struct
from struct import error as struct_error
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import hint_local_regions, physical_regions
from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment, read_validated_ascii
from pakunoda.recovery._scan import UNCAPPED

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition, ScanRegion
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

__all__ = ["KsymtabFacts", "carve_ksymtab", "kernel_symbol_size", "name_located_ksymtab"]

#: Provenance tag for symbols this module resolves, carried into the ISF so a
#: reader can tell a ``__ksymtab`` carve apart from kallsyms or BTF.
PROVENANCE = "__ksymtab carve"

#: Layout names, stable identifiers a caller can branch on without re-deriving
#: the version boundary each encodes.
LAYOUT_ABS64 = "abs64"
LAYOUT_PREL32_V2 = "prel32_v2"
LAYOUT_PREL32_V3 = "prel32_v3"

#: Bytes one PREL32 ``struct kernel_symbol`` occupies, per layout: two ``s32``
#: fields (value, name) on v2, a third (namespace) on v3. A PREL32 field is a
#: ``signed int`` on every machine, so neither size moves with the pointer
#: width; ``abs64`` is two pointers and does, which is why it is computed in
#: `kernel_symbol_size` rather than tabulated here.
_PREL32_ENTRY_SIZES: Mapping[str, int] = MappingProxyType(
    {
        LAYOUT_PREL32_V2: 8,
        LAYOUT_PREL32_V3: 12,
    }
)


def kernel_symbol_size(layout: str, arch: ArchDefinition) -> int:
    """Bytes one ``struct kernel_symbol`` occupies in *layout* on *arch*.

    Public because a consumer of `KsymtabFacts` that walks the table by index
    -- the ``__kcrctab`` carve pairs CRC *i* with export *i* -- needs the stride
    the facts were decoded at, and ``layout`` is the only field that carries
    it. Raises ``KeyError`` on a layout name this module did not publish.
    """
    if layout == LAYOUT_ABS64:
        return arch.pointer_size * 2
    return _PREL32_ENTRY_SIZES[layout]


#: Near-universal exported-symbol names, each framed by NULs so a hit lands on
#: a token boundary rather than inside a longer identifier. One ``scan_patterns``
#: alternation over all of them is ~2.5x faster than one pass per name.
_STRINGS_ANCHORS = (
    b"\x00jiffies\x00",
    b"\x00printk\x00",
    b"\x00_printk\x00",  # printk was renamed _printk around 5.15
    b"\x00system_wq\x00",
    b"\x00__stack_chk_fail\x00",
    b"\x00kmalloc_caches\x00",
    b"\x00module_layout\x00",
)

#: The literal every ``linux_banner`` opens with; `_best_image_local_table`
#: seeds its banner-local tiers with the copies inside the running image.
_BANNER_PREFIX = b"Linux version "

#: The bytes a ``__ksymtab_strings`` token is built from: C identifier
#: characters, the dot that appears in names like ``.text``, and the colon of a
#: ``module:<name>`` symbol namespace. NUL separates tokens; two in a row ends
#: the blob.
#:
#: The colon is there because the blob holds namespaces as well as names: from
#: 5.4 (``EXPORT_SYMBOL_NS``) each entry's third PREL32 field points at its
#: namespace string, emitted into this same section beside the name. Most
#: namespaces are identifiers (``CXL``, ``DMA_BUF``), but a module-scoped one is
#: spelled ``module:kvm``, and without the colon the regex cut the blob there.
#: Measured on ubuntu-24.04 6.8.0-106, x86_64 and arm64 alike: the blob ended at
#: the first ``module:kvm`` and the carve named 54 exports instead of 14,996
#: and 14,338. Measured on the nine ``prel32_v3`` images of the corpus, every
#: export name stays inside the set above and the colon is the only byte any
#: namespace string adds to it. A namespace token is never
#: adopted as a *name*: only the second field is decoded as one, and
#: `_is_token` refuses the colon on every name read back.
_TOKEN_BYTE = rb"[A-Za-z0-9_.:]"

#: One maximal dense run of ``token\x00`` pairs -- a ``__ksymtab_strings`` blob.
_BLOB_RE = re.compile(rb"(?:" + _TOKEN_BYTE + rb"+\x00)+")

#: A blob with fewer distinct tokens than this is too small to be the export
#: string table and is more likely a coincidental ASCII run.
_MIN_TOKENS = 64

#: Distinct names from ``_STRINGS_ANCHORS`` a candidate blob must carry before
#: it is eligible at all. Two, and deliberately not more: ``module_layout``
#: needs ``CONFIG_MODVERSIONS``, ``__stack_chk_fail`` needs
#: ``CONFIG_STACKPROTECTOR``, and ``printk`` and ``_printk`` are mutually
#: exclusive across the 5.15 rename, so a perfectly legitimate export table
#: carrying two or three anchors is ordinary rather than suspicious. Nor would
#: a higher floor be safe: measured, a userspace blob on one Debian 10 image
#: reaches four. Two is what userspace string tables rarely reach -- 11 of the
#: 111 blobs on a CentOS 7 image -- while staying under any real table's count.
#:
#: The floor is also the whole of why a non-Linux image declines. A Windows
#: dump yields exactly one anchor hit, expanding to a 239-token libgcc symbol
#: list; ranking by density alone would return it, having nothing to compare.
_MIN_ANCHORS = 2

#: Consecutive valid entries a candidate ``__ksymtab`` must decode before it is
#: believed. Eight self-consistent PREL32 hits onto token boundaries is far past
#: what random bytes produce.
_MIN_RUN = 8

#: Distinct export names a located run must actually spell before its naming is
#: published. This is the absolute half of the two-part floor in
#: ``_naming_is_sufficient``; the fractional half lives there too. Deliberately
#: its own constant and not an alias of ``_MIN_RUN``: one is how much evidence
#: makes a table real, the other is how much makes its *names* real, and moving
#: either must not silently move the other.
_MIN_NAMED_EXPORTS = 8

#: Probes the ``abs64`` delta search is allowed, each costing one walk of the
#: strings blob's tokens. Two probes are spent per sampled candidate -- see
#: ``_sample_deltas`` on the entry-start phase -- so the sample is half as wide
#: as this number. It is a bound on *work* and not a guess at a population:
#: the probe count times the token count is the whole cost of deriving a
#: delta, so fixing the probe count fixes that cost independently of how large
#: the dump is or how many candidates survive the cheap gate. 512 keeps it at
#: the same order as the rest of the carve --
#: measured 0.8 ms per probe against the largest corpus blob, so ~0.4 s against
#: a 13.2 s whole carve of that image -- while leaving the sample dense enough
#: to be worth taking: it walks that image's 121,493 candidates in 256 strides
#: of 475, and the run the carve returns is 1,055 entries, of which the first
#: 1,048 each confirm the delta on their own -- measured, with no probe in that
#: run confirming any other delta.
#:
#: What the bound costs is completeness, and the shape of the loss is worth
#: stating. A genuine ``abs64`` table whose run is shorter than the stride can
#: fall between two probes and never be sampled, in which case no delta is
#: derived from it and the carve declines. That is a miss, not a fabrication:
#: the sample decides only *which deltas* are swept, and every run the sweep
#: then reports still has to clear ``_MIN_RUN``, the arithmetic naming bound,
#: and the authoritative floor in ``carve_ksymtab``. A short table is lost; a
#: wrong one is not gained.
_MAX_DELTA_PROBES = 512

#: Distinct deltas the sample may hand the sweep. An image has exactly one
#: virtual-to-physical delta, so a second is by construction a decoy and this
#: could be 1 -- it is 4 so that a sample dominated by one decoy family does
#: not cost the carve the real answer, since sweeping a wrong delta is merely
#: two seconds wasted and every run it produces faces the same floors. Were a
#: sample ever to confirm more than four distinct deltas with the image's own
#: outside the four most-voted, the carve would decline -- a miss, in the same
#: direction as the sample's own.
_MAX_DELTA_HYPOTHESES = 4

#: How far before the strings blob to search for the table. ``__ksymtab`` sits a
#: few megabytes ahead of ``__ksymtab_strings`` in the same ``.rodata``.
_TABLE_SEARCH_BACK = 16 << 20

#: Half-width of the *first* window read to expand a strings-anchor hit, and
#: the factor that width is multiplied by until the run's ends are proven.
#: Expansion used to read a fixed 4 MiB either side, and that read is dominated
#: by ``_BLOB_RE.finditer`` over it, so a radius sized for the largest plausible
#: export table is paid again on every coincidental ASCII run in userspace, of
#: which one image has thousands. Measured over all 128 anchor hits of a CentOS
#: 7 image: 90.7 ms per hit fixed against 1.9 ms grown, for byte-identical
#: blobs on all 128 -- and the real 159 KB export table, the one case the fixed
#: radius existed for, expands in 10.1 ms. Multiplying rather than adding keeps
#: the number of reads logarithmic in the blob's size, so a table an order of
#: magnitude larger than any seen costs two more passes, not a hundred.
_BLOB_PROBE_RADIUS = 64 << 10
_BLOB_GROWTH = 4

#: Unmatched bytes that must separate a matched run from a window edge before
#: that edge is accepted as the blob's own boundary. A gap alone proves nothing:
#: ``_BLOB_RE`` matches whole ``token\x00`` pairs, so a window cut in the middle
#: of a token ends its match short of the window end by that token's remaining
#: length. A gap longer than any C identifier does prove it. Without this the
#: growth loop stops early and silently returns a fragment -- a single 64 KiB
#: probe truncates a real 159 KB table to 3,987 of its 8,329 tokens, which then
#: loses the density argmax it should have won.
_BLOB_EDGE_MARGIN = 512

#: The cap ``_rank_strings_blobs`` passes to ``scan_patterns``: none. Selection
#: is an argmax over the candidate blobs, and an argmax over a truncated
#: candidate list is not an argmax -- on a CentOS 7 image the real
#: ``__ksymtab_strings`` anchors rank 119 to 124 of 128 hits, so the former cap
#: of 64 discarded the answer before scoring began. No finite number is safe
#: either, one Debian 10 image yielding 23,497 hits. The value itself is
#: ``_scan.UNCAPPED``, and this is its one production user: the sentinel lives
#: beside the sweeps rather than here so that the reading of ``scan_patterns``
#: it encodes is stated once, where the next carve tempted to re-derive
#: ``sys.maxsize`` will find it. ``utsname`` deliberately does *not* use it --
#: an unbounded record sweep is an OOM on a hostile image, and only an argmax
#: like this one genuinely cannot tolerate a bound.
_ANCHOR_HIT_CAP = UNCAPPED

#: Radii the anchor sweep tries around the banner before it reads the whole
#: image. ``__ksymtab_strings``, the banner and the kallsyms tables are all
#: emitted into ``.rodata``, and FG_KASLR does not randomise ``.rodata``, so
#: the blob is a few megabytes from the banner and the sweep does not have to
#: start by reading every byte of the dump. Measured distance from the verified
#: banner to the blob the whole-image sweep selects, on every corpus image that
#: selects one: 3.29 MB (CentOS 7 3.10.0-1062), 3.31 MB (CentOS 7 3.10.0-1160),
#: 2.42 MB (Debian 10 4.19.0-27), 4.02 MB (Ubuntu 18.04 4.15.0-213) and 0.50 MB
#: (Debian 5, i386 2.6.26). Eight megabytes is `arch.base.ORIENTATION_RADIUS`,
#: the same neighbourhood the architecture cascade probes and for the same
#: reason -- and on this carve it is nearly tight rather than generous:
#: ``debian-12-arm64``'s genuine export table, whose blob opens
#: ``system_state``, ``static_key_initialized``, ``reset_devices``, sits
#: **7.56 MB** from its banner. 64 MB is `kallsyms_scanner`'s widest hint
#: radius, which exists because a non-canonical banner copy -- a printk
#: ring-buffer or page-cache duplicate -- can sit far from the ``.rodata`` one,
#: and here it is the tier that catches a ``.rodata`` laid out one step wider
#: than any yet measured.
#: Both tiers are cheap enough to be worth trying before the image: the sweep
#: costs ~9.3 ns per byte, so 64 MB is ~0.6 s against ~79 s for an 8.5 GB image.
_STRINGS_HINT_RADII: tuple[int, ...] = (8 << 20, 64 << 20)

#: Tokens a banner-local candidate must spell before the search stops widening
#: and adopts it. Without a floor a narrow window is not merely faster than the
#: image, it is a *different* search: if the window holds a userspace
#: ``.dynstr`` and not the kernel's table -- the case a banner hint on a
#: non-canonical copy produces -- the argmax inside it returns the decoy, and
#: an argmax over a subset is not the argmax the whole-image sweep would have
#: reached. The floor is what makes a narrow tier either right or silent.
#: Measured on the three corpus images where this carve actually decodes a
#: table, the blob it decodes from spells 8,329 tokens (CentOS 7 3.10.0-1062),
#: 8,367 (CentOS 7 3.10.0-1160) and 7,379 (Debian 10), while the userspace
#: blobs that clear `_MIN_TOKENS` and `_MIN_ANCHORS` on those same images are
#: two orders of magnitude smaller -- a 138-token krb5 ``.dynstr``, a
#: 239-token libgcc list. 1,024 sits between the two populations and nearer
#: the decoys, at roughly an eighth of the smallest table measured and four
#: times the largest decoy. Being wrong high costs a table nothing: a real
#: table below the floor is not refused, the search merely widens and the
#: whole-image argmax answers for it exactly as it does today. Being wrong low
#: would cost correctness, which is why the gap is spent on this side.
_KERNEL_BLOB_TOKENS = 1024

#: Ranked strings-blob candidates the carve will look for a table before, and
#: the whole of what makes density a *ranking* rather than an answer.
#:
#: Density alone picks the wrong blob on any kernel that carries BTF. Measured
#: on a 6.1 ``CONFIG_KALLSYMS=n`` image, the two eligible blobs within 8 MB of
#: the banner are the ``.BTF`` section's string table -- 116,483 tokens, three
#: anchor names, and no ``__ksymtab`` anywhere before it -- and the real
#: ``__ksymtab_strings`` at 11,564 tokens and three anchors. BTF's string
#: section is exactly this module's shape (a dense NUL-separated run of C
#: identifiers) and names every kernel symbol, so it clears the anchor floor
#: and then outscores the real table ten to one. It cannot be excluded by any
#: property of the blob itself; what separates the two is that only one of them
#: has an export table pointing into it, which is the definition of
#: ``__ksymtab_strings`` and not a heuristic about it.
#:
#: So the argmax over density becomes a walk, and the candidate with the
#: longest table wins (`_best_blob_with_a_table`). Four is a bound on *work*:
#: every candidate examined costs one `_locate_table`, measured 9.3 s against
#: the 116,483-token BTF blob and 3.8 s against the real one on that image.
#: Four rather than the whole ranked list because the list is not short -- one
#: Debian 10 image expands 23,497 anchor hits into 18,110 blobs -- and because
#: the tiers of `_rank_strings_blobs` have already narrowed the search to a
#: window around the banner, where the measured eligible-candidate count is one
#: or two on every corpus image. The bound is therefore slack rather than
#: tight, and what it buys is that a pathological image cannot turn this walk
#: into the whole carve.
_MAX_TABLE_CANDIDATES = 4

#: Candidate table starts are stepped by this; a ``s32`` field is 4-aligned and
#: the ``abs64`` sweep tightens to pointer alignment on top of it.
_SCAN_STEP = 4

#: Lexicographic resets the whole extended table may contain, and the entire
#: content of what the linker's sort is allowed to assert.
#:
#: ``include/asm-generic/vmlinux.lds.h`` emits the export tables under
#: ``SORT(___ksymtab*+*)``, so each is laid down in ascending name order -- but
#: there are two of them, ``__ksymtab`` and ``__ksymtab_gpl``, contiguous in
#: ``.rodata`` and each sorted within itself. One array read across both is
#: therefore ascending with exactly one drop, at the boundary. Measured on a 6.1
#: image: 6,434 of 6,434 adjacent pairs inside ``__ksymtab`` strictly increasing,
#: and across all 19 ground-truth profiles in the corpus (3.10 to 6.11.4, x86_64
#: and aarch64, all three layouts) exactly one inversion each, always at that
#: boundary. One, not two: a second drop is the signal that the walk has left the
#: tables, which is the only thing stopping `_extend_by_name_order` from running
#: off the end of one.
_MAX_NAME_RESETS = 1

#: The modulus a PREL32 per-CPU export's value is recovered through. A PREL32
#: entry stores ``sym - .`` in an ``s32``, and on a kernel that links
#: ``.data..percpu`` at virtual zero -- every x86_64 build from 3.10 to at
#: least 6.8 -- ``sym`` is a small offset while ``.`` is a top-of-address-space
#: image address, so the difference is only expressible after truncation.
#: Adding it back to the entry's own address recovers the offset modulo this,
#: which is exactly `_PercpuDecode`.
_PREL32_VALUE_WRAP = 1 << 32

#: The per-CPU reading a carve publishes when it was given nothing to test one
#: against. Shared rather than rebuilt because it is immutable, and immutable
#: rather than a plain ``{}`` so that no caller can grow a fact it was handed.
_NO_PERCPU: Mapping[str, int] = MappingProxyType({})


@dataclass(frozen=True)
class KsymtabFacts:
    """What one ``__ksymtab`` carve yielded, and how much of it could be named.

    ``symbols`` is ``{export_name: value_va}`` when a virtual-to-physical delta
    was available (self-derived on ``abs64``, or passed in on a PREL32 layout)
    and empty otherwise. An empty mapping with a positive ``entry_count`` means
    the table was located but not named, which happens for two different reasons
    that the shape alone does not separate: either no delta was available at all
    (``KSYMTAB_NO_DELTA_WARNING``, ``va_pa_delta`` None), or one was available
    and its naming was refused (``KSYMTAB_BAD_DELTA_WARNING``, ``va_pa_delta``
    set to that refused delta). The accompanying reason string is what tells
    them apart. ``layout`` is one of ``LAYOUT_ABS64``, ``LAYOUT_PREL32_V2``,
    ``LAYOUT_PREL32_V3``. The ``strings_*`` and ``table_start`` fields are
    physical dump offsets; ``va_pa_delta`` is the image's ``VA - PA``, echoed
    back from the caller rather than endorsed on the refused outcome.

    ``percpu_symbols`` is ``{export_name: offset into .data..percpu}`` and is
    deliberately not merged into ``symbols``. The two are addresses in
    different spaces -- one a kernel virtual address, the other a byte offset
    from ``__per_cpu_start`` that only means anything once added to a CPU's
    ``__per_cpu_offset`` -- and a caller has to class them differently. Merging
    them would put a five-digit integer in a mapping every other consumer reads
    as a virtual address. It is empty unless the caller passed a
    ``percpu_span``; see `carve_ksymtab`.
    """

    symbols: Mapping[str, int]
    entry_count: int
    layout: str
    strings_start: int
    strings_end: int
    table_start: int
    va_pa_delta: int | None
    # `default_factory` rather than the bare constant, which reads as the
    # obvious spelling and is rejected outright on the two oldest Pythons this
    # project supports. CPython 3.10 and 3.11 refuse any dataclass default
    # whose class sets ``__hash__ = None``, and `mappingproxy` did until 3.12
    # gave it a real hash slot -- so the bare form raises ValueError at import,
    # taking `pipeline` and the whole CLI down with it on a declared-supported
    # interpreter. `core.vmcoreinfo` wraps the same constant the same way for
    # the same reason; the note beside it reasons from 3.14 alone and so reads
    # as though the bare form were merely a style choice. It is not.
    percpu_symbols: Mapping[str, int] = field(default_factory=lambda: _NO_PERCPU)
    #: Every entry's export name in table-index order -- index *i* is the name
    #: at ``table_start + i * kernel_symbol_size(layout, arch)`` -- so a
    #: consumer can pair the table positionally against a sibling array the
    #: linker laid down in the same ``SORT`` order (``__kcrctab``). An entry
    #: whose name would not read back is ``""`` rather than dropped, because
    #: the sequence is about *position* and a hole closed up would shift every
    #: later index. Empty on the two unnamed outcomes (no delta, refused
    #: delta): with no names there is no order to record.
    ordered_names: tuple[str, ...] = ()
    #: Index in ``ordered_names`` at which the ``__ksymtab_gpl`` run begins,
    #: or None. The linker sorts each run within itself, so across both the
    #: names ascend with exactly one drop, and that drop is the boundary.
    #: None means the carved run showed no single drop -- it covers one run
    #: only, or is not a sorted table at all -- and a consumer that needs the
    #: split must take it from kallsyms bounds instead.
    gpl_boundary: int | None = None

    @property
    def ksymtab_names(self) -> tuple[str, ...]:
        """The ``__ksymtab`` run of ``ordered_names``; all of them if unsplit."""
        if self.gpl_boundary is None:
            return self.ordered_names
        return self.ordered_names[: self.gpl_boundary]

    @property
    def ksymtab_gpl_names(self) -> tuple[str, ...]:
        """The ``__ksymtab_gpl`` run of ``ordered_names``; empty if unsplit."""
        if self.gpl_boundary is None:
            return ()
        return self.ordered_names[self.gpl_boundary :]

    @property
    def runtime_table_va(self) -> int | None:
        """``table_start`` as a **runtime**-frame VA, or None when it is not known.

        Only when the carve *named* exports: an empty ``symbols`` beside a set
        ``va_pa_delta`` is a refused delta echoed back, not an endorsed one, so
        the table's VA is withheld exactly as its names were.
        """
        if not self.symbols or self.va_pa_delta is None:
            return None
        return self.table_start + self.va_pa_delta


#: Recorded when no ``__ksymtab_strings`` blob was found to anchor the carve.
KSYMTAB_NO_STRINGS_WARNING = (
    "no __ksymtab_strings blob found (need >= {} tokens and >= {} anchor names)"
)

#: Recorded when the strings blob was found but no ``__ksymtab`` array decoded
#: a long enough run of valid entries before it.
KSYMTAB_NO_TABLE_WARNING = (
    "no __ksymtab array found before strings blob (need >= {} consecutive entries)"
)

#: Recorded when a PREL32 ``__ksymtab`` was found but no delta was available to
#: turn its self-relative offsets into virtual addresses.
KSYMTAB_NO_DELTA_WARNING = (
    "__ksymtab found ({} entries, {} layout) but no VA/PA delta to name symbols; pass va_pa_delta"
)

#: Recorded when a located table's names are refused but its location did not
#: rest on the refused delta -- a PREL32 run, whose names resolve self-relatively
#: (``_extent_rests_on_delta``). A naming refusal, not a location refusal.
KSYMTAB_BAD_DELTA_WARNING = (
    "__ksymtab found ({} entries, {} layout) but the supplied delta named only "
    "{} distinct symbols; naming declined"
)

#: Recorded when the delta that failed the naming floor is also the one the run
#: was located through, so extent, layout and delta are one refuted hypothesis
#: and nothing at all is published.
KSYMTAB_UNSOUND_DELTA_WARNING = (
    "__ksymtab candidate ({} entries, {} layout) rejected: the delta its location "
    "rests on named only {} distinct symbols"
)


@dataclass(frozen=True)
class _StringsBlob:
    """A located ``__ksymtab_strings`` run: its extent and its token boundaries.

    The same boundaries are carried in two shapes because two callers need two
    different things from them: ``token_starts`` answers the hot per-entry
    membership test in O(1), while ``ordered_token_starts`` gives the delta
    search a stable ascending walk. Both are built once, from one set, in
    ``_blob_from_run``.

    ``anchor_count`` is how many of ``_STRINGS_ANCHORS`` the run spells, and it
    is carried on the blob rather than recomputed at selection time because
    ``_blob_from_run`` already holds the run's bytes; scoring a candidate later
    would mean reading them back. It is what separates a kernel export table
    from a userspace one of the same density.
    """

    start: int
    end: int
    token_starts: frozenset[int]
    ordered_token_starts: tuple[int, ...]
    anchor_count: int

    def holds_name(self, phys: int) -> bool:
        """Whether *phys* begins a name this blob spells, merged tails included.

        A token start is the obvious case and was for a long time the only one.
        The other is a token's *suffix*, which is a real exported name rather
        than a coincidence: from 5.4 the kernel emits ``__ksymtab_strings`` as
        an ``aMS`` mergeable string section, so the linker stores a name that
        is a suffix of another name only once and points the shorter export
        into the middle of the longer string. ``PageMovable`` lives inside
        ``__ClearPageMovable``, ``__cond_resched`` inside
        ``__SCT__cond_resched``, ``_dev_info`` inside ``noop_backing_dev_info``.
        Measured against a 6.1 vmlinux, 470 of its 12,026 exports name a merged
        tail, and refusing those tails chopped the longest decodable run on its
        dump from 2,136 entries to 442.

        Accepting suffixes is a real loss of per-entry selectivity -- a 239 KB
        blob offers about twenty times as many interior positions as token
        starts -- so it is spent only where a kernel actually merges
        (`_kernels_merge_name_tails`) and paid back over a whole run by
        `_names_are_mostly_token_starts`. Both guards are load bearing:
        without the first, admitting tails cost two CentOS 7 images their
        tables outright, and without the second a decoy assembled from
        interiors is twenty times likelier per entry than one assembled from
        starts.

        A NUL is not a name. The byte before every token start is one, and so
        is the run's last byte; both are refused here rather than reported as
        an empty name downstream. That is also what makes the test cheap: the
        NUL positions are exactly ``{t - 1 for t in token_starts}`` plus the
        final byte, so membership needs no second copy of the blob's bytes.
        """
        if not self.start <= phys < self.end - 1:
            return False
        return phys + 1 not in self.token_starts

    def starts_name(self, phys: int) -> bool:
        """Whether *phys* is a token start, the pre-5.4 reading of a name.

        Every export named a whole token before ``__ksymtab_strings`` became
        mergeable, so on the two older layouts this is not merely the stricter
        test but the correct one, and `_name_gate` is where that is decided.
        """
        return phys in self.token_starts


@dataclass(frozen=True)
class _TableMatch:
    """The best ``__ksymtab`` candidate: where it starts, its layout, its length."""

    table_start: int
    layout: str
    entry_size: int
    entry_count: int
    delta: int | None


def carve_ksymtab(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
    banner_phys_hints: Sequence[int] = (),
    percpu_span: int | None = None,
    percpu_vars: Mapping[str, int] | None = None,
) -> tuple[KsymtabFacts | None, str | None]:
    """Carve ``__ksymtab`` and return its exported symbols, or decline.

    Returns ``(facts, None)`` on a fully resolved table and ``(None, reason)``
    when nothing validated or when what validated was refuted. Two partial
    outcomes return ``(facts, reason)`` with ``symbols`` empty, reporting a
    table's existence without naming it: ``KSYMTAB_NO_DELTA_WARNING`` for a
    PREL32 table located without a delta, and ``KSYMTAB_BAD_DELTA_WARNING`` for
    one located under a supplied delta whose names failed the floor
    (``_decline_naming``).

    *config* is accepted rather than read -- nothing here is tunable per run --
    so a caller iterating recoveries need not special-case this one's arity.

    *version_hint* is the captured kernel's release, and it settles which
    generation of the kernel-image window an export value is tested against.
    Every value gate in this carve asks `is_kernel_image_va`, and on an
    architecture whose image base moved between releases -- arm64 links its
    image 1.875 GiB higher on releases strictly above 6.7, that figure being
    the growth in `MODULES_VSIZE` from 128 MiB to 2 GiB rather than the 2 GiB
    itself -- the wrong generation puts a genuine export outside the window and
    loses the table. None means the release is not
    known, and the architecture then answers with the lowest of its candidate
    windows. Lowest, not narrowest: both candidates carry the same
    `_AARCH64_IMAGE_REACH` and are therefore exactly as wide as each other, so
    what makes the choice safe is that either one is narrower than the union
    spanning them, never that one is narrower than the other.

    *va_bits* is the kernel's virtual-address width, the other half of that
    same key: the release picks the link-base generation, and the width picks
    the layout the generation sits in. It is load bearing on arm64, where a
    39-bit build (Android GKI) links its image at ``0xffffffc008000000`` while
    the 48-bit default window sits at ``0xffff800008000000`` -- an export
    measured against the wrong width fails every value gate however right the
    release was. None means the architecture's default width, which is exactly
    the behaviour every caller had before this parameter existed.

    The residual error an *absent release* leaves is two-sided rather than
    conservative -- the width paragraph above is a separate half of the key, and
    this is about the release. On a
    post-6.6 image the release-free window sits a generation below the real
    link base, so it refuses a genuine export address -- failing closed, which
    loses the table -- while accepting a module address inside that same band
    as image, which fails open. Neither direction is reachable from the
    pipeline's own path, where the release is supplied, nor from a capture
    whose vmcoreinfo states a module region, which anchors the window on the
    measured `MODULES_END`. It bites on a dump that publishes neither, an
    Android GKI build being the case that actually exists.

    *kaslr_shift* is the measured image slide (vmcoreinfo ``KERNELOFFSET`` or
    the kallsyms-derived shift), the third half of that key. A value gate tests
    *runtime* addresses -- ``phys + delta`` or a raw ``abs64`` pointer -- and on
    arm64 KASLR moves the image up to 96 TiB above the 128 MiB link-frame
    window: sonic-master 6.1 runs at a slide of 0x20aa5ae00000, where every
    genuine export failed the gate and the carve declined. The window is read
    through `ArchDefinition.runtime_kernel_image_va_range`, which moves it only
    by a slide the architecture's `max_kaslr_offset` admits; None, or an
    architecture whose window already spans its KASLR range (x86_64), leaves
    the link-frame window every caller had before this parameter existed.

    *banner_phys_hints* are physical addresses of ``linux_banner`` copies the
    caller has already located, and they make the carve cheaper without making
    it weaker. ``__ksymtab_strings`` shares ``.rodata`` with the banner, so the
    anchor sweep tries banner-local windows before the image; see
    `_rank_strings_blobs` for the tiers and for why the whole-image sweep
    stays the last one. Passing none is the pre-existing behaviour exactly.

    *percpu_span* is the size of ``.data..percpu``, and it is what lets the
    carve name the exports it can otherwise only count. An
    ``EXPORT_PER_CPU_SYMBOL`` names a variable in a section linked at virtual
    zero, so its value is a small offset rather than an image address and
    fails every value gate by construction -- 37 of 12,026 on the 6.1
    ``CONFIG_KALLSYMS=n`` image, 33 of 8,367 on CentOS 7. Given a span, those
    entries are re-read as offsets and published in
    ``KsymtabFacts.percpu_symbols``; given None they are counted in
    ``entry_count`` and named nowhere, which is exactly the behaviour every
    caller had before this parameter existed. There is deliberately no
    fallback bound: a guessed section width used as grounds for *creating*
    symbols is worse than no check at all, which is the argument
    ``symbol_invariants`` already makes against guessing one as grounds for
    deleting them.

    *percpu_vars* is ``{name: offset}`` read out of BTF's ``.data..percpu``
    ``DATASEC``, and it corroborates rather than gates. A name it holds must
    agree with the decode exactly or that one entry is declined; a name it
    does not hold is still accepted, because the absences are real -- an
    assembly-defined export such as ``fixed_percpu_data`` gets no BTF ``VAR``.
    Measured on the 6.1 image: 36 of the 37 appear in the ``DATASEC``, all 36
    agree, and the one absentee is that assembly symbol.
    """
    del config  # unused; see docstring
    candidates = _rank_strings_blobs(dump, arch, banner_phys_hints)
    if not candidates:
        return None, KSYMTAB_NO_STRINGS_WARNING.format(_MIN_TOKENS, _MIN_ANCHORS)
    located = _locate_ksymtab(
        dump,
        arch,
        candidates,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )
    if located is None:
        return None, KSYMTAB_NO_TABLE_WARNING.format(_MIN_RUN)
    blob, match = located
    if match.delta is None:
        return _report_unnamed_table(match, blob)
    return _name_located_table(
        dump,
        arch,
        blob,
        match,
        delta_supplied=va_pa_delta is not None,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
        percpu_span=percpu_span,
        percpu_vars=percpu_vars,
    )


#: Recorded when the strings blob a located table was carved against no longer
#: rebuilds to the same extent, so naming it later would test entries against a
#: different token set than the one that located them.
KSYMTAB_BLOB_MOVED_WARNING = (
    "__ksymtab strings blob at phys {:#x} no longer rebuilds to its recorded "
    "extent; late naming declined"
)


def name_located_ksymtab(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    facts: KsymtabFacts,
    *,
    va_pa_delta: int,
    kaslr_shift: int | None,
    va_bits: int | None,
    version_hint: str | None,
) -> tuple[KsymtabFacts | None, str | None]:
    """Name a table an earlier carve located without a delta, now that one exists.

    The pipeline's no-BTF branch carves ``__ksymtab`` before it merges the
    vmcoreinfo note, so on a PREL32 kernel the carve locates the table and
    names nothing (``KSYMTAB_NO_DELTA_WARNING``). Measured on S2 6.8 x86_64
    ``CONFIG_KALLSYMS_ALL=n``: 2,124 entries located, ``init_task`` among
    them, none adopted. This names it once the note's delta arrives.

    It does not re-sweep the dump for strings blobs, which is the expensive
    half of a carve (96 s measured on a 4.19 image). The recorded blob is
    rebuilt from its own start and the table is re-located against that blob
    alone under the delta -- the bounded window `carve_ksymtab` itself walks,
    with the image-window value gate the delta now makes available, so the
    extent named is the one a delta-carrying carve would name rather than the
    looser delta-free one. Naming then goes through `_name_located_table`, so
    the naming floor and the order extension apply unchanged. No per-CPU span
    is taken: the no-BTF branch that calls this has none to give.

    Returns what `carve_ksymtab` returns for the same outcomes, plus
    ``KSYMTAB_BLOB_MOVED_WARNING`` when the blob will not rebuild to its
    recorded extent. *config* is accepted and unused, as there.
    """
    del config  # unused; see docstring
    blob = _rebuilt_blob(dump, facts)
    if blob is None:
        return None, KSYMTAB_BLOB_MOVED_WARNING.format(facts.strings_start)
    match = _locate_table(
        dump,
        arch,
        blob,
        containing_segment(dump, blob.start),
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )
    if match is None:
        return None, KSYMTAB_NO_TABLE_WARNING.format(_MIN_RUN)
    return _name_located_table(
        dump,
        arch,
        blob,
        match,
        delta_supplied=True,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
        percpu_span=None,
        percpu_vars=None,
    )


def _rebuilt_blob(dump: MemoryDump, facts: KsymtabFacts) -> _StringsBlob | None:
    """*facts*' strings blob, re-expanded from its recorded start, or None.

    `_expand_blob` takes the NUL that frames a token, which is the byte before
    the recorded start. None when the rebuilt run does not span exactly the
    recorded extent: the token set is what both gates test names against, so
    a different run is a different hypothesis and is not silently substituted.
    """
    if facts.strings_start <= 0:
        return None
    blob = _expand_blob(dump, facts.strings_start - 1)
    if blob is None or (blob.start, blob.end) != (facts.strings_start, facts.strings_end):
        return None
    return blob


def _locate_ksymtab(
    dump: MemoryDump,
    arch: ArchDefinition,
    candidates: Sequence[_StringsBlob],
    va_pa_delta: int | None,
    *,
    va_bits: int | None,
    version_hint: str | None,
    kaslr_shift: int | None,
) -> tuple[_StringsBlob, _TableMatch] | None:
    """The best blob-anchored table, falling back to an image-local one."""
    return _best_blob_with_a_table(
        dump,
        arch,
        candidates,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    ) or _best_image_local_table(
        dump,
        arch,
        candidates,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )


def _report_unnamed_table(
    match: _TableMatch, blob: _StringsBlob
) -> tuple[KsymtabFacts | None, str | None]:
    """Report a table located without a delta: counted, but naming nothing."""
    logger.debug(
        "__ksymtab found: %d entries, %s, phys %#x (no delta to name symbols)",
        match.entry_count,
        match.layout,
        match.table_start,
    )
    return _facts(match, blob, {}), KSYMTAB_NO_DELTA_WARNING.format(
        match.entry_count,
        match.layout,
    )


def _name_located_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    match: _TableMatch,
    *,
    delta_supplied: bool,
    va_bits: int | None,
    version_hint: str | None,
    kaslr_shift: int | None,
    percpu_span: int | None,
    percpu_vars: Mapping[str, int] | None,
) -> tuple[KsymtabFacts | None, str | None]:
    """Name a table located under a delta, declining a naming below the floor."""
    symbols = _emit_symbols(dump, arch, match)
    if not _naming_is_sufficient(len(symbols), match.entry_count):
        return _decline_naming(match, blob, symbols, delta_supplied=delta_supplied)
    match, symbols, percpu_symbols = _extend_by_name_order(
        dump,
        arch,
        blob,
        match,
        symbols,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
        percpu=_percpu_decode(match.layout, percpu_span, percpu_vars),
    )
    return _named_facts(dump, arch, blob, match, symbols, percpu_symbols), None


def _named_facts(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    match: _TableMatch,
    symbols: Mapping[str, int],
    percpu_symbols: Mapping[str, int],
) -> KsymtabFacts:
    """Log the resolved carve and assemble its facts, ordered names included."""
    logger.debug(
        "__ksymtab carve: %d/%d %s entries named (%d per-CPU), delta %#x, table phys %#x",
        len(symbols) + len(percpu_symbols),
        match.entry_count,
        match.layout,
        len(percpu_symbols),
        match.delta,
        match.table_start,
    )
    ordered = _ordered_names(dump, arch, match)
    return _facts(
        match,
        blob,
        symbols,
        percpu_symbols,
        ordered_names=ordered,
        gpl_boundary=_single_reset_index(ordered),
    )


def _best_blob_with_a_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    candidates: Sequence[_StringsBlob],
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> tuple[_StringsBlob, _TableMatch] | None:
    """The candidate with the longest export table before it, or None.

    Density ranks the candidates and this decides among them, because the
    property that actually defines ``__ksymtab_strings`` is not that it is the
    densest token run in ``.rodata`` -- on a BTF-carrying kernel it is not --
    but that a ``__ksymtab`` points into it.

    *Longest* table rather than the first candidate to produce one, and the
    difference is the whole of whether this works. Taking the first was tried
    and measured: on the 6.1 ``CONFIG_KALLSYMS=n`` image the BTF blob yields a
    bare eight-entry run -- BTF type records happen to decode, at a 12-byte
    stride, into a handful of entries whose ``name_off`` fields land in BTF's
    own string section, which is where they genuinely point -- and taking it
    ended the walk one rank above a 12,029-entry table. Eight against 12,029 is
    not a close call, and the same margin is what makes ranking by table length
    safe rather than merely better: a coincidence produces a run near
    ``_MIN_RUN`` because that is the floor it barely clears, while a real table
    produces one that is a substantial fraction of its blob's token count.

    Ties go to the earlier candidate, which is the denser blob, so the density
    ranking still settles what table length cannot.
    """
    best: tuple[_StringsBlob, _TableMatch] | None = None
    for rank, blob in enumerate(candidates[:_MAX_TABLE_CANDIDATES]):
        match = _locate_table(
            dump,
            arch,
            blob,
            containing_segment(dump, blob.start),
            va_pa_delta,
            va_bits=va_bits,
            version_hint=version_hint,
            kaslr_shift=kaslr_shift,
        )
        logger.debug(
            "__ksymtab_strings candidate %d of %d: %d tokens at phys %#x -> %s",
            rank + 1,
            len(candidates),
            len(blob.token_starts),
            blob.start,
            "no table" if match is None else f"{match.entry_count} {match.layout} entries",
        )
        if match is not None and (best is None or match.entry_count > best[1].entry_count):
            best = (blob, match)
    return best


def _best_image_local_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    tried: Sequence[_StringsBlob],
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> tuple[_StringsBlob, _TableMatch] | None:
    """Retry the table walk inside the image the supplied delta places, or None.

    A second chance, taken only after the ranked candidates all came back
    without a table, so a carve that already finds one is untouched by it. It
    exists because a dump can hold more than one copy of the kernel image and
    the banner the caller verified need not sit in the copy that is running.
    Measured on two arm64 captures under ``kallsyms_regime="none"``: fedora-40
    6.8.5 holds three byte-identical images and debian-12 6.1 at least two;
    on both the banner hint sat in a stale copy (phys ``0xb0c32e10`` and
    ``0x130a899b8``) while the vmcoreinfo-derived delta placed the running
    image at ``0x232600000`` and ``0x1d3c00000``. The banner-local tier then
    ends the search on the stale copy's blob, whose genuine-looking table fails
    every value gate because the delta is right about a different copy.

    The delta is the evidence here, not a guess: ``kernel_image_va_range``
    minus it is exactly the physical span the running image can occupy, and
    ``.rodata`` -- hence ``__ksymtab_strings`` -- is inside it. Inside that
    span the same banner-local tiers run first, seeded by the banners the span
    itself holds, because the whole span also holds ``.BTF``'s string section
    and walking that costs more than the rest of the carve (measured on
    fedora-40, both on a loaded host: the whole span walked four candidates
    and the carve took 99.6 s; banner-seeded it walked one and took 62.4 s,
    for the same 13,819 names). Blobs
    already tried are skipped, since walking one twice can only repeat its
    answer. No delta, or an architecture that cannot place its image, leaves
    nothing to retry against.
    """
    regions = _image_local_regions(
        dump, arch, va_pa_delta, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
    )
    if not regions:
        return None
    banners = dump.scan_patterns((_BANNER_PREFIX,), regions)
    ranked = _banner_local_blobs(dump, banners) or _ranked_blobs(dump, regions)
    tried_starts = {blob.start for blob in tried}
    fresh = [b for b in ranked if b.start not in tried_starts]
    logger.debug(
        "__ksymtab: retrying %d untried blobs inside the delta-implied image",
        len(fresh),
    )
    return _best_blob_with_a_table(
        dump,
        arch,
        fresh,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )


def _image_local_regions(
    dump: MemoryDump,
    arch: ArchDefinition,
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> tuple[ScanRegion, ...]:
    """The physical span ``kernel_image_va_range - va_pa_delta``, as scan regions."""
    if va_pa_delta is None:
        return ()
    window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=version_hint
    )
    if window is None:
        return ()
    phys_lo, phys_hi = window[0] - va_pa_delta, window[1] - va_pa_delta
    if phys_lo < 0 or phys_hi < phys_lo:
        return ()
    half = (phys_hi - phys_lo + 1) // 2
    return hint_local_regions(
        dump,
        (phys_lo + half,),
        half,
        alignment=1,
        description="ksymtab_strings (image-local)",
    )


def _decline_naming(
    match: _TableMatch,
    blob: _StringsBlob,
    symbols: Mapping[str, int],
    *,
    delta_supplied: bool,
) -> tuple[KsymtabFacts | None, str]:
    """Refuse a naming that fails the floor, keeping only what stands alone.

    How much survives is decided by ``_extent_rests_on_delta``. A run whose own
    location was computed through the refuted delta is one hypothesis with it,
    so extent, layout and delta fall together and nothing is published. A run
    that reached the floor on evidence the delta never touched keeps its extent,
    and only its names are withdrawn.
    """
    rests_on_delta = _extent_rests_on_delta(match, delta_supplied=delta_supplied)
    logger.debug(
        "__ksymtab naming declined: %d %s entries at phys %#x named only %d "
        "distinct symbols under delta %#x (location rests on it: %s)",
        match.entry_count,
        match.layout,
        match.table_start,
        len(symbols),
        match.delta or 0,
        rests_on_delta,
    )
    if rests_on_delta:
        return None, KSYMTAB_UNSOUND_DELTA_WARNING.format(
            match.entry_count,
            match.layout,
            len(symbols),
        )
    return _facts(match, blob, {}), KSYMTAB_BAD_DELTA_WARNING.format(
        match.entry_count,
        match.layout,
        len(symbols),
    )


def _extent_rests_on_delta(match: _TableMatch, *, delta_supplied: bool) -> bool:
    """Whether *match*'s location was itself computed through *match*'s delta.

    This, and not where the delta came from, is the axis on which a refuted
    naming does or does not take the whole table down with it. A self-derived
    delta and its run are one hypothesis -- the run is what confirmed the delta
    -- so the run can never outlive it. Under a *supplied* delta the answer is
    the layout, because the layouts differ in whether any evidence for the table
    bypassed the delta at all. An ``abs64`` entry's name resolves as
    ``name_va - delta`` before it is tested against the token set
    (``_abs64_decoder``), so every hit the run is made of passed through the
    delta and none of it survives the delta's refusal. A PREL32 entry's name
    resolves self-relatively (``_prel32_decoder``) and never sees the delta, so
    each admitted entry leaves one delta-free fact behind it: its name offset
    landed exactly on a token boundary.

    That delta-free fact is the whole of what survives, and it is less than "the
    extent is real". A supplied delta still reaches a PREL32 run through the
    other half of the gate, where ``_value_gate`` tests ``value_phys + delta``
    against the kernel-image window, so the delta decided which entries were
    admitted and, through ``_sweep``'s longest-run tie-break, which start won.
    The table's *existence* rests on evidence the delta never touched; its
    reported *extent* is only as good as the refuted delta made it.
    """
    return not delta_supplied or match.layout == LAYOUT_ABS64


def _facts(
    match: _TableMatch,
    blob: _StringsBlob,
    symbols: Mapping[str, int],
    percpu: Mapping[str, int] = _NO_PERCPU,
    *,
    ordered_names: tuple[str, ...] = (),
    gpl_boundary: int | None = None,
) -> KsymtabFacts:
    """Assemble the public facts from a table match and its resolved symbols."""
    return KsymtabFacts(
        symbols=symbols,
        entry_count=match.entry_count,
        layout=match.layout,
        strings_start=blob.start,
        strings_end=blob.end,
        table_start=match.table_start,
        va_pa_delta=match.delta,
        percpu_symbols=percpu,
        ordered_names=ordered_names,
        gpl_boundary=gpl_boundary,
    )


# ── strings-blob location ────────────────────────────────────────────────────


def _rank_strings_blobs(
    dump: MemoryDump,
    arch: ArchDefinition,
    banner_phys_hints: Sequence[int] = (),
) -> list[_StringsBlob]:
    """Candidate ``__ksymtab_strings`` blobs, densest first, or an empty list.

    Every anchor hit in the searched region is expanded, and those carrying at
    least ``_MIN_ANCHORS`` distinct anchor names and ``_MIN_TOKENS`` tokens are
    returned in descending density. This used to take the first sufficiently
    dense hit instead, on the reasoning that the strings table is unique in a
    kernel image -- true of an image, false of a dump, which also holds every
    userspace process's string tables, and a shared library's ``.dynstr`` is
    this same shape. Measured on a CentOS 7 image: the first hit is a krb5
    ``.dynstr`` of 138 tokens and one anchor, and the kernel's own table of
    8,329 tokens and six anchors does not surface until rank 119 of 128.

    Density is what separates them on every pre-BTF Linux image measured, and
    it is a *ranking* rather than an answer because on a BTF-carrying kernel it
    ranks the wrong blob first -- see `_MAX_TABLE_CANDIDATES`, and
    `_first_blob_with_a_table` for what settles it. Density is also not on its
    own a rule, because an ordering always has a first element. On a non-Linux
    image that first element is the densest coincidental ASCII run in the dump,
    which is why the anchor floor is a floor and not a tie-break: it is the
    only part of this that can answer "none of these".

    *banner_phys_hints* narrows *where* the candidates are drawn from first,
    and nothing else: each tier of `_STRINGS_HINT_RADII` runs the identical
    selection over a banner-local window, and only a window whose best blob
    passes `_KERNEL_BLOB_TOKENS` ends the search. The whole image is always the
    last tier, so a dump whose ``.rodata`` is nowhere near the banner it
    published, or that publishes no banner at all, gets exactly the search it
    got before this parameter existed -- the decline contract is the
    whole-image sweep's, not a window's. What the tiers buy is the common case:
    the anchor sweep is 91 % of this carve, 79 s of an 88 s carve on an 8.5 GB
    image, and it is reading 7.5 GB of userspace to re-derive a location
    ``.rodata`` fixed relative to a banner the pipeline already found.
    """
    del arch  # anchors are ASCII, identical on every architecture
    near_banner = _banner_local_blobs(dump, banner_phys_hints)
    if near_banner:
        return near_banner
    return _ranked_blobs(dump, physical_regions(dump, "ksymtab_strings"))


def _banner_local_blobs(dump: MemoryDump, banner_phys_hints: Sequence[int]) -> list[_StringsBlob]:
    """Candidates from the tightest banner window holding a kernel-sized blob.

    Empty means "keep looking", never "there is nothing": a window whose best
    blob is below `_KERNEL_BLOB_TOKENS` is a window that found a userspace
    string table, and answering with it would replace the whole-image ranking
    with a ranking over a subset. No hints is the same answer for the same
    reason -- nothing has been narrowed, so nothing has been decided.

    The floor is read off the window's *best* candidate and the whole ranked
    list is then returned, not just the blobs that clear it. A window good
    enough to answer at all is good enough to have found the kernel's
    ``.rodata``, and the runners-up in it are the fall-through
    `_first_blob_with_a_table` needs -- on the 6.1 image measured there, the
    kernel's own table is the runner-up behind BTF's.
    """
    if not banner_phys_hints:
        return []
    for radius in _STRINGS_HINT_RADII:
        windows = hint_local_regions(
            dump,
            banner_phys_hints,
            radius,
            alignment=1,
            description="ksymtab_strings (banner-local)",
        )
        ranked = _ranked_blobs(dump, windows)
        if ranked and len(ranked[0].token_starts) >= _KERNEL_BLOB_TOKENS:
            logger.debug(
                "__ksymtab_strings: %d candidate blobs within %d MB of a "
                "banner, densest %d tokens at phys %#x; whole-image sweep "
                "skipped",
                len(ranked),
                radius >> 20,
                len(ranked[0].token_starts),
                ranked[0].start,
            )
            return ranked
    return []


def _ranked_blobs(dump: MemoryDump, regions: Sequence[ScanRegion]) -> list[_StringsBlob]:
    """Every eligible blob anchored inside *regions*, densest first.

    One sweep, one expansion pass, one ordering -- the selection every tier of
    `_rank_strings_blobs` shares, extracted so that narrowing the region cannot
    quietly become a different rule than searching the whole image.
    """
    hits = dump.scan_patterns(_STRINGS_ANCHORS, regions, max_results=_ANCHOR_HIT_CAP)
    eligible = [
        blob
        for blob in _distinct_blobs(dump, hits)
        if len(blob.token_starts) >= _MIN_TOKENS and blob.anchor_count >= _MIN_ANCHORS
    ]
    return sorted(eligible, key=_blob_rank, reverse=True)


def _blob_rank(blob: _StringsBlob) -> tuple[int, int]:
    """Selection key: most tokens wins, ties going to the lowest address.

    The tie is not hypothetical. One Debian 10 image carries two copies of its
    ``__ksymtab_strings``, both 7,379 tokens and six anchors, an exact tie at
    the top of the argmax -- and the tables behind them are not the same table:
    1,138 entries behind the lower copy, 7,379 behind the higher. Lowest
    physical address is an arbitrary choice among equals, taken here so that it
    is at least the same arbitrary choice on every run rather than a consequence
    of whichever order the hits happened to arrive in.
    """
    return len(blob.token_starts), -blob.start


def _distinct_blobs(dump: MemoryDump, hits: list[int]) -> list[_StringsBlob]:
    """Expand each anchor hit, skipping any hit an expanded blob already covers.

    Anchors cluster by construction: the names this module looks for are
    exactly the ones a real export table carries several of, so one blob
    answers several hits. Expansion is the whole cost of location, and a hit
    inside a blob already expanded can only reproduce it, since ``_BLOB_RE``
    runs are maximal and two maximal runs sharing a byte are one run. Measured:
    23,497 Debian 10 hits collapse to 18,110 blobs, 128 CentOS 7 hits to 111.

    Only the most recent blob is checked, which is sufficient rather than
    sloppy: hits arrive in ascending physical order and blobs are disjoint, so
    a hit past one blob's end can never fall back inside an earlier one. Were
    that order ever to change the check would merely stop saving work -- a
    duplicate blob scores identically and cannot move the argmax.
    """
    blobs: list[_StringsBlob] = []
    for hit in hits:
        if blobs and blobs[-1].start <= hit + 1 < blobs[-1].end:
            continue
        blob = _expand_blob(dump, hit)
        if blob is not None:
            blobs.append(blob)
    return blobs


def _expand_blob(dump: MemoryDump, hit: int) -> _StringsBlob | None:
    """Grow an anchor hit into the dense token run that contains it, or None.

    The anchor matches at a leading NUL, so the token it framed begins one byte
    later; the returned blob is the maximal ``token\\x00`` run spanning that
    token, with a physical offset recorded for every token start inside it.

    The window is grown rather than fixed, because ``_BLOB_RE.finditer`` is
    essentially the entire cost of an expansion and a fixed radius makes every
    decoy pay for the largest table imaginable. Growing is only sound if it
    stops on a boundary it can prove, though: a probe that happens to cut the
    run returns a fragment, and a fragment is not refused anywhere downstream
    -- it is simply a lower token count, which quietly loses an argmax it
    should have won. ``_boundary_is_proven`` is what makes the loop stop for a
    reason instead of stopping when it feels finished.
    """
    segment = containing_segment(dump, hit)
    if segment is None:
        return None
    seg_start, seg_end = segment
    radius = _BLOB_PROBE_RADIUS
    while True:
        win_start = max(seg_start, hit - radius)
        win_end = min(seg_end, hit + radius)
        window = dump.read(win_start, win_end - win_start)
        run = _run_containing(window, (hit - win_start) + 1)
        if run is None:
            return None
        run_start, run_end = run
        edges = (win_start == seg_start, win_end == seg_end)
        if _run_is_bounded(run_start, len(window) - run_end, edges):
            return _blob_from_run(window, win_start, run_start, run_end)
        radius *= _BLOB_GROWTH


def _run_is_bounded(head_gap: int, tail_gap: int, at_segment_edges: tuple[bool, bool]) -> bool:
    """Whether both ends of a matched run are proven boundaries, head first.

    *head_gap* and *tail_gap* are the unmatched bytes between the run and the
    window's lower and upper edges; *at_segment_edges* says, per side, whether
    that window edge is also its segment's. The tail is only tested once the
    head has held, exactly as the inline conjunction this replaces did.
    """
    at_head_edge, at_tail_edge = at_segment_edges
    return _boundary_is_proven(head_gap, at_segment_edge=at_head_edge) and _boundary_is_proven(
        tail_gap, at_segment_edge=at_tail_edge
    )


def _run_containing(window: bytes, token_rel: int) -> tuple[int, int] | None:
    """Bounds of the dense run covering *token_rel* in *window*, or None.

    The walk stops at the first run starting past *token_rel* rather than
    finishing the window: ``finditer`` is lazy, so abandoning it there leaves
    the bytes beyond the answer unscanned.
    """
    for run in _BLOB_RE.finditer(window):
        if run.start() > token_rel:
            break
        if token_rel < run.end():
            return run.start(), run.end()
    return None


def _boundary_is_proven(gap: int, *, at_segment_edge: bool) -> bool:
    """Whether one end of a matched run is the blob's own end and not a cut.

    Either there is nothing further to read on that side, or the run stops far
    enough inside the window that the *gap* of unmatched bytes between it and
    the edge is too long to be the remainder of a token the window cut in half.
    """
    return at_segment_edge or gap >= _BLOB_EDGE_MARGIN


def _blob_from_run(window: bytes, win_start: int, run_start: int, run_end: int) -> _StringsBlob:
    """Build a ``_StringsBlob`` from one matched dense run within *window*."""
    starts: set[int] = {win_start + run_start}
    for nul_rel in _iter_nul_positions(window, run_start, run_end):
        next_start = nul_rel + 1
        if next_start < run_end:
            starts.add(win_start + next_start)
    ordered = tuple(sorted(starts))
    return _StringsBlob(
        start=win_start + run_start,
        end=win_start + run_end,
        token_starts=frozenset(ordered),
        ordered_token_starts=ordered,
        anchor_count=_count_anchors(window, run_start, run_end),
    )


def _count_anchors(window: bytes, run_start: int, run_end: int) -> int:
    """How many distinct ``_STRINGS_ANCHORS`` names one run spells.

    Counted here, where the run's bytes are already in hand, because a second
    read to score the candidate later would cost more than the count does:
    measured 113 us over a 159 KB export table and 6.1 us over a 2.3 KB decoy,
    against the ~90 ms ``finditer`` a fixed-radius expansion spent to produce
    that run in the first place. The search starts one byte early so the run's
    opening token is framed by the leading NUL every anchor carries, exactly as
    every later token is.
    """
    framed = max(0, run_start - 1)
    return sum(window.find(anchor, framed, run_end) != -1 for anchor in _STRINGS_ANCHORS)


def _iter_nul_positions(window: bytes, start: int, end: int) -> list[int]:
    """Window-relative offsets of every NUL separator inside ``[start, end)``."""
    positions: list[int] = []
    pos = window.find(b"\x00", start, end)
    while pos != -1:
        positions.append(pos)
        pos = window.find(b"\x00", pos + 1, end)
    return positions


# ── table location ───────────────────────────────────────────────────────────


def _locate_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    segment: tuple[int, int] | None,
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> _TableMatch | None:
    """Find the ``__ksymtab`` array before *blob*, best layout by longest run.

    *va_bits* and *version_hint* are carried untouched down to the value gates,
    which are the only things here that ask where the kernel image is. They
    travel together because they are one key: the width selects the layout, the
    release selects the link-base generation within it.
    """
    if segment is None:
        return None
    window = _search_window(dump, blob, segment[0])
    if window is None:
        return None
    search_start, buf = window

    best: _TableMatch | None = None
    for match in _candidate_tables(
        arch,
        buf,
        search_start,
        blob,
        segment,
        va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    ):
        if best is None or match.entry_count > best.entry_count:
            best = match
    return best


def _search_window(
    dump: MemoryDump, blob: _StringsBlob, seg_start: int
) -> tuple[int, bytes] | None:
    """Where the table search may look before *blob*, and those bytes, or None.

    ``__ksymtab`` sits a few megabytes ahead of ``__ksymtab_strings`` in the
    same ``.rodata``, and clamping to the segment keeps a LiME or ELF image's
    gaps out of the window. Two callers share the whole ladder -- the clamp,
    the empty-span refusal and the out-of-bounds refusal -- because they must
    agree on all three: `_locate_table` finds a run inside this window, and
    `_extend_by_name_order` may not grow that run past it.
    """
    base = max(seg_start, blob.start - _TABLE_SEARCH_BACK)
    span = blob.start - base
    if span <= 0:
        return None
    try:
        return base, dump.read(base, span)
    except OutOfBoundsError:
        return None


def _candidate_tables(
    arch: ArchDefinition,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    va_pa_delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> list[_TableMatch]:
    """Best ``_TableMatch`` for each of the three layouts, where one validated."""
    i32 = Struct(arch.struct_format("i"))
    ptr = Struct(arch.pointer_format)
    candidates = (
        _best_prel32(
            LAYOUT_PREL32_V3,
            kernel_symbol_size(LAYOUT_PREL32_V3, arch),
            arch,
            i32,
            buf,
            base,
            blob,
            segment,
            va_pa_delta,
            va_bits=va_bits,
            version_hint=version_hint,
            kaslr_shift=kaslr_shift,
        ),
        _best_prel32(
            LAYOUT_PREL32_V2,
            kernel_symbol_size(LAYOUT_PREL32_V2, arch),
            arch,
            i32,
            buf,
            base,
            blob,
            segment,
            va_pa_delta,
            va_bits=va_bits,
            version_hint=version_hint,
            kaslr_shift=kaslr_shift,
        ),
        _best_abs64(
            arch,
            ptr,
            buf,
            base,
            blob,
            segment,
            va_pa_delta,
            va_bits=va_bits,
            version_hint=version_hint,
            kaslr_shift=kaslr_shift,
        ),
    )
    return [match for match in candidates if match is not None]


def _best_prel32(
    layout: str,
    entry_size: int,
    arch: ArchDefinition,
    i32: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> _TableMatch | None:
    """Longest validated run for a PREL32 layout, swept over aligned starts."""
    decode = _prel32_decoder(i32, buf, base, delta)
    value_ok = _value_gate(
        segment, arch, blob, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
    )
    merged = _kernels_merge_name_tails(layout)
    return _sweep(
        buf,
        base,
        entry_size,
        _SCAN_STEP,
        layout,
        decode,
        value_ok,
        _name_gate(blob, layout),
        delta,
        run_ok=(_start_anchored_run_gate(entry_size, decode, blob) if merged else None),
    )


def _best_abs64(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    delta: int | None,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> _TableMatch | None:
    """Longest validated ``abs64`` run, using a passed or self-derived delta."""
    entry_size = kernel_symbol_size(LAYOUT_ABS64, arch)
    if delta is not None:
        decode = _abs64_decoder(ptr, buf, base, delta)
        value_ok = _value_gate(
            segment, arch, blob, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
        )
        return _sweep(
            buf,
            base,
            entry_size,
            arch.pointer_size,
            LAYOUT_ABS64,
            decode,
            value_ok,
            _name_gate(blob, LAYOUT_ABS64),
            delta,
        )
    return _abs64_self_derive(
        arch,
        ptr,
        buf,
        base,
        blob,
        segment,
        entry_size,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )


def _sweep(
    buf: bytes,
    base: int,
    entry_size: int,
    step: int,
    layout: str,
    decode: _Decoder,
    value_ok: _ValueGate,
    name_ok: _NameGate,
    delta: int | None,
    *,
    run_ok: _RunGate | None = None,
) -> _TableMatch | None:
    """Return the highest-count validated run over all aligned starts, or None.

    *run_ok* is an optional whole-run test applied only to a run that would
    otherwise become the new best, so its cost is paid a handful of times per
    sweep rather than once per aligned start. Two tests use it, and both are
    there because a per-entry gate cannot see the shape they refuse. A sweep
    run under a delta the caller derived rather than received needs the same
    arithmetic naming bound the derivation itself applied, or a degenerate run
    that folds many entries onto one token outscores the real table under the
    very delta that names the real table correctly (`_namable_run_gate`). And
    a sweep that admits merged tails needs the majority of its names to sit on
    token starts anyway, or the suffixes `_StringsBlob.holds_name` admits turn
    a coincidental landing inside the blob into a run
    (`_start_anchored_run_gate`). Neither applies to a layout that neither
    derives its own delta nor merges its names.
    """
    best: _TableMatch | None = None
    runs = _run_lengths(len(buf), base, entry_size, step, decode, value_ok, name_ok)
    for index, offset in enumerate(range(0, len(buf) - entry_size + 1, step)):
        start_p = base + offset
        count = runs[index]
        if count < _MIN_RUN or (best is not None and count <= best.entry_count):
            continue
        if run_ok is not None and not run_ok(start_p, count):
            continue
        best = _TableMatch(start_p, layout, entry_size, count, delta)
    return best


def _run_lengths(
    buf_len: int,
    base: int,
    entry_size: int,
    step: int,
    decode: _Decoder,
    value_ok: _ValueGate,
    name_ok: _NameGate,
) -> array[int]:
    """`_count_run` from every *step*-aligned offset of the buffer, in one pass.

    Index ``i`` holds the run length from ``base + i * step``. Counting each
    start independently re-walks the rest of a run from every offset inside
    it, which is quadratic in the table's length: measured on ubuntu-24.04
    arm64, once the colon let the carve see the whole 14,338-entry table, the
    three sweeps spent 111 M entry decodes over 10.5 M starts and the carve
    went from 4.6 s to 68 s; one pass brings it back to 5.3 s with identical
    output. A run from ``p`` is the entry at ``p`` plus the run from
    ``p + entry_size``, so walking the offsets backwards validates each entry
    exactly once and gives every start the same count `_count_run` would. The
    array is padded by one stride, so the entry past the last offset reads as
    the zero-length run it is. The grid covers every offset a decode can
    reach, not just every sweep start, because a run started early may step
    into the buffer's tail where a shorter read than one whole entry decodes.
    """
    if entry_size % step:
        return array(
            "I",
            (
                _count_run(base + offset, entry_size, decode, value_ok, name_ok)
                for offset in range(0, buf_len, step)
            ),
        )
    stride = entry_size // step
    n_offsets = -(-buf_len // step)
    runs = array("I", [0]) * (n_offsets + stride)
    for index in range(n_offsets - 1, -1, -1):
        if _entry_validates(base + index * step, decode, value_ok, name_ok):
            runs[index] = runs[index + stride] + 1
    return runs


def _entry_validates(p: int, decode: _Decoder, value_ok: _ValueGate, name_ok: _NameGate) -> bool:
    """Whether the entry at *p* decodes and passes both the name and value gate."""
    decoded = decode(p)
    if decoded is None:
        return False
    name_phys, value_phys, value_va = decoded
    return name_ok(name_phys) and value_ok(value_phys, value_va)


def _count_run(
    start_p: int,
    entry_size: int,
    decode: _Decoder,
    value_ok: _ValueGate,
    name_ok: _NameGate,
) -> int:
    """Count consecutive entries from *start_p* whose name and value validate."""
    count = 0
    p = start_p
    while _entry_validates(p, decode, value_ok, name_ok):
        count += 1
        p += entry_size
    return count


# ── the naming floor ─────────────────────────────────────────────────────────


def _naming_is_sufficient(named: int, entry_count: int) -> bool:
    """Whether *named* distinct symbols is enough to publish for *entry_count*.

    Two parts, absolute and fractional, because each catches a shape the other
    misses. A genuine ``__ksymtab`` under a correct delta names essentially every
    entry -- the kernel gives every export a unique name, and only a paging gap
    drops one -- so a majority is a bar a real table clears trivially. A wrong
    delta fails it in either of the two ways a wrong delta fails: it collapses
    many entries onto one token, which deflates *named* against a long run, or
    it scatters a handful of coincidental hits, which never reaches
    ``_MIN_NAMED_EXPORTS`` at all. Fifteen entries spelling one name is the
    shape that once published a glibc symbol into a kernel profile.
    """
    return named >= _MIN_NAMED_EXPORTS and 2 * named >= entry_count


def _run_can_be_named(start_p: int, count: int, entry_size: int, decode: _Decoder) -> bool:
    """Whether *count* entries from *start_p* could possibly spell enough names.

    The arithmetic half of the naming floor: ``_distinct_name_starts`` bounds
    the distinct names a run can spell without reading one, and the bound is
    fed to the same ``_naming_is_sufficient`` the authoritative check in
    ``carve_ksymtab`` uses. The two are deliberately not one call: this one is
    an upper bound that is safe to reject on and never safe to accept on, and
    it runs where an I/O round trip per hypothesis would be unaffordable, while
    ``carve_ksymtab`` decides on the names ``_emit_symbols`` really read back.
    Both delta-hypothesis sites -- the derivation in ``_derive_delta_run`` and
    the sweep that follows it -- share this one bound.
    """
    return _naming_is_sufficient(_distinct_name_starts(start_p, count, entry_size, decode), count)


def _namable_run_gate(entry_size: int, decode: _Decoder) -> _RunGate:
    """Bind ``_run_can_be_named`` to one decoder for use as a ``_sweep`` gate."""

    def run_ok(start_p: int, count: int) -> bool:
        return _run_can_be_named(start_p, count, entry_size, decode)

    return run_ok


def _names_are_mostly_token_starts(
    start_p: int, count: int, entry_size: int, decode: _Decoder, blob: _StringsBlob
) -> bool:
    """Whether a majority of *count* entries name a token start, not a suffix.

    The counterweight to `_StringsBlob.holds_name`, and the reason accepting
    merged tails does not simply make the per-entry name test twenty times
    easier to satisfy by accident. A merged tail is the exception in a real
    export table and the rule in a coincidence: measured against a 6.1
    vmlinux, 470 of 12,026 exports name a suffix and the longest run the carve
    decodes from its dump is 96 % token starts, while a run assembled from
    displacements that merely happen to land inside the blob is about 95 %
    suffixes, since the blob offers that many more interior positions than
    starts.

    A majority is the same fraction `_naming_is_sufficient` uses and is
    deliberately far below the 96 % measured. What is being excluded is a run
    made of interiors, not a run with more tails than some kernel has yet
    shown; leaving the gap on this side costs a real table nothing and costs a
    coincidental one everything.

    Like `_run_can_be_named` this is a whole-run test, applied by `_sweep` only
    to a run that would otherwise become the new best, so it costs one extra
    decode pass a handful of times per sweep rather than once per aligned
    start.
    """
    starts = 0
    p = start_p
    for _ in range(count):
        decoded = decode(p)
        if decoded is None:
            break
        starts += blob.starts_name(decoded[0])
        p += entry_size
    return 2 * starts >= count


def _start_anchored_run_gate(entry_size: int, decode: _Decoder, blob: _StringsBlob) -> _RunGate:
    """Bind ``_names_are_mostly_token_starts`` for use as a ``_sweep`` gate."""

    def run_ok(start_p: int, count: int) -> bool:
        return _names_are_mostly_token_starts(start_p, count, entry_size, decode, blob)

    return run_ok


def _name_gate(blob: _StringsBlob, layout: str) -> _NameGate:
    """Which of *blob*'s two name tests *layout*'s kernels justify.

    A layout whose kernels merge name tails must accept a token's suffix as a
    name; the others must not, and the two readings are not interchangeable --
    see `_kernels_merge_name_tails` for why the layout settles it and what
    admitting tails on the wrong one costs. The rule lives here rather than at
    each sweep that needs it, so a new caller cannot pick the wrong reading by
    copying the wrong neighbour.
    """
    return blob.holds_name if _kernels_merge_name_tails(layout) else blob.starts_name


def _kernels_merge_name_tails(layout: str) -> bool:
    """Whether *layout*'s kernels store one export name inside another.

    The mergeable ``__ksymtab_strings`` section and the three-field
    ``struct kernel_symbol`` arrived together, in the 5.4 series that rewrote
    ``___EXPORT_SYMBOL`` in assembly to add symbol namespaces: the same patch
    emits the section as ``"aMS",%progbits,1``, which is what lets the linker
    store a name that is a suffix of another name only once. So the layout is
    not a proxy for the merging -- it is the same kernel release, and
    ``prel32_v3`` is exactly the era in which a name may be a token's tail.

    Scoping matters because the relaxation is not free and the two older
    layouts would pay its whole cost for none of its benefit. Measured,
    admitting tails on every layout lost both CentOS 7 images: a 1,055-entry
    ``abs64`` run collapsed to 10 and a 1,060-entry one to 8, because
    `_derive_delta_run` keeps the first token hypothesis that reaches
    ``_MIN_RUN`` and twenty times as many name positions is twenty times as
    many hypotheses reaching it by accident. On the 6.1 image it lost the table
    outright: BTF type records decode as ``prel32_v2`` entries whose
    ``name_off`` fields point into BTF's own string section by construction, so
    with tails admitted ten of them in a row validated and the carve adopted
    that in place of the real table.
    """
    return layout == LAYOUT_PREL32_V3


def _distinct_name_starts(start_p: int, count: int, entry_size: int, decode: _Decoder) -> int:
    """Distinct token starts that *count* entries from *start_p* resolve to.

    This is an upper bound on how many distinct names those entries can spell:
    two entries pointing at one token always spell one name, while two entries
    pointing at different tokens may still spell the same identifier when the
    blob repeats it. The bound is therefore safe to *reject* on and never safe
    to accept on, which is exactly how it is used -- as a pure-arithmetic
    pre-filter during the delta search, where reading each name back from the
    dump would put an I/O round trip inside a hypothesis loop. The authority
    remains the count of names ``_emit_symbols`` really produces.
    """
    starts: set[int] = set()
    p = start_p
    for _ in range(count):
        decoded = decode(p)
        if decoded is None:
            break
        starts.add(decoded[0])
        p += entry_size
    return len(starts)


# ── entry decoders and gates ─────────────────────────────────────────────────

#: A decoded entry: (name_phys, value_phys, value_va). ``value_va`` is None when
#: no delta is known, leaving the value gate with only the physical half to test.
_Decoded = tuple[int, int, "int | None"]
_Decoder = Callable[[int], "_Decoded | None"]
_ValueGate = Callable[[int, "int | None"], bool]
#: A name test: does this physical offset begin a name the strings blob spells?
#: Which of `_StringsBlob`'s two answers a sweep uses is `_name_gate`'s call.
_NameGate = Callable[[int], bool]
#: A whole-run test: (start_phys, entry_count) -> whether the run is worth keeping.
_RunGate = Callable[[int, int], bool]
#: A single-entry test used only by the run extension: physical offset -> what
#: the entry says, or None when the offset is not a table entry at all.
_Prober = Callable[[int], "_ProbedEntry | None"]


def _prel32_decoder(i32: Struct, buf: bytes, base: int, delta: int | None) -> _Decoder:
    """A decoder for PREL32 entries reading from *buf* addressed at *base*."""

    def decode(p: int) -> _Decoded | None:
        i = p - base
        try:
            value_off = i32.unpack_from(buf, i)[0]
            name_off = i32.unpack_from(buf, i + 4)[0]
        except struct_error:
            return None
        value_phys = p + value_off
        name_phys = (p + 4) + name_off
        value_va = None if delta is None else value_phys + delta
        return name_phys, value_phys, value_va

    return decode


def _abs64_decoder(ptr: Struct, buf: bytes, base: int, delta: int) -> _Decoder:
    """A decoder for absolute-pointer entries, resolving name/value via *delta*."""

    def decode(p: int) -> _Decoded | None:
        i = p - base
        try:
            value_va = int(ptr.unpack_from(buf, i)[0])
            name_va = int(ptr.unpack_from(buf, i + ptr.size)[0])
        except struct_error:
            return None
        return name_va - delta, value_va - delta, value_va

    return decode


def _value_gate(
    segment: tuple[int, int],
    arch: ArchDefinition,
    blob: _StringsBlob,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> _ValueGate:
    """Return the value-plausibility test, applying every constraint available.

    An export value must satisfy all three of the things that are knowable
    about it, not whichever one is cheapest to reach. It must land inside the
    dump segment that carries the kernel image -- the image is physically
    contiguous with the ``.rodata`` this carve anchored on, so a value outside
    that segment is not an export address. It must land *outside* the strings
    blob the carve anchored on, because an export is a function or a data
    object and its address is never inside the table of export *names*. And,
    when a delta makes its virtual address knowable, that address must fall in
    the kernel image window. The known-delta case used to test only the virtual
    half, which let a self-derived delta place every export outside real memory
    unchallenged.

    The strings exclusion is what separates a table from the decoy that most
    resembles one. A kernel image carries arrays of ``char *`` pointing into
    ``__ksymtab_strings`` -- and one such array, read as ``abs64``
    ``{value, name}`` pairs, is a longer consecutive run than the real
    ``__ksymtab``: measured on a CentOS 7 image, 4,168 entries at physical
    ``0x3bd1cf98`` against 1,055 for the real table, every one of the 4,168
    landing exactly on a token start under the image's *correct* delta. No
    delta-sanity test can see that, because the delta is right and only the
    table is wrong; the naming floor cannot see it either, because the 4,168
    spell 4,165 genuine, distinct export names -- ``init_task``,
    ``loops_per_jiffy``, ``amd_pmu_enable_virt`` -- and clear it outright. What
    is wrong with them is that each name is bound to a *string* address rather
    than to the symbol's own, and that is visible here and nowhere else.

    *version_hint* is the captured kernel's release, and it chooses which
    generation of the image window the virtual half is tested against. The
    release does not vary across a carve, so neither does the window it keys,
    and both are resolved here rather than inside the returned closure --
    which is called on the order of a million times, and on arm64 pays a
    kernel-release parse and a candidate filter every time it asks the
    architecture afresh. None leaves the architecture free to answer with the
    lowest of its candidate windows -- lowest rather than narrowest, the
    candidates being equally wide -- whose error against the right generation
    runs both ways, as the entry-point docstring above sets out.

    *va_bits* is the width half of that key and is resolved into the same
    window on the same line, for the same reason: on arm64 the 39-bit and
    48-bit image windows are 0x7fc000000000 apart, so a width-less gate on a
    39-bit build refuses every genuine export before the release is even
    consulted.

    Resolving the window here means the bounds test is written out rather than
    delegated, so `mask_pointer` has to be applied by hand -- exactly the
    forgotten-masking hazard `is_kernel_image_va` warns about, which is why it
    is applied on the line below and not at any caller of this gate.
    """
    seg_start, seg_end = segment
    strings_start, strings_end = blob.start, blob.end
    mask_pointer = arch.mask_pointer
    image_lo, image_hi = _image_window_or_empty(
        arch, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
    )

    def gate(value_phys: int, value_va: int | None) -> bool:
        if not seg_start <= value_phys < seg_end:
            return False
        if strings_start <= value_phys < strings_end:
            return False
        return value_va is None or image_lo <= mask_pointer(value_va) <= image_hi

    return gate


def _image_window_or_empty(
    arch: ArchDefinition,
    *,
    va_bits: int | None,
    version_hint: str | None,
    kaslr_shift: int | None,
) -> tuple[int, int]:
    """The runtime image window as ``(lo, hi)``, or the empty interval.

    An architecture that cannot place its image refuses every virtual value,
    which is what `is_kernel_image_va` answers on the same None. An empty
    interval says that in the shape the gate already tests -- no integer
    satisfies ``1 <= x <= 0`` -- so the hot path stays one comparison rather
    than branching on a condition that is constant for the whole carve.
    """
    window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=version_hint
    )
    return window if window is not None else (1, 0)


# ── abs64 self-derivation ────────────────────────────────────────────────────


def _abs64_self_derive(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    segment: tuple[int, int],
    entry_size: int,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> _TableMatch | None:
    """Find an ``abs64`` table and its delta together, with no delta supplied.

    A candidate's first entry names an absolute VA; that VA must map to *some*
    token in the blob, so each token offers a delta hypothesis. A hypothesis is
    kept only when it makes a whole ``_MIN_RUN`` of entries land on token
    boundaries -- validating the layout and yielding the delta at once.

    Deriving a delta *per candidate* is what made that unaffordable, and it was
    never the right shape: an image has exactly one virtual-to-physical delta,
    a property of where the kernel is mapped and not of any one candidate. So
    the two questions are separated. A bounded sample of candidates is used to
    ask "what is this image's delta"; the answer, or the few answers the sample
    disagreed on, are then each swept over every aligned start to ask "where is
    the longest run under it". That turns ``O(candidates x tokens)`` into
    ``O(sample x tokens) + O(hypotheses x candidates)``. Measured on a CentOS 7
    image -- 121,493 gate-surviving candidates against an 8,329-token blob --
    the per-candidate form projects to 25.7 minutes; the sample settles on one
    delta and its sweep costs 2.3 s, inside a 13.2 s whole carve.

    The sweep is given the same arithmetic naming bound the derivation applied
    (``_namable_run_gate``), so a degenerate run cannot win the count argmax
    under a delta that names the real table correctly.

    *version_hint* and *va_bits* both reach both halves of that split -- the
    candidate filter and the value gate -- so the two agree on where the image
    is. Disagreeing would be worse than either being wrong alone: the sample
    would be drawn from candidates the sweep then refuses, and that is true of
    a width mismatch exactly as it is of a release mismatch.
    """
    value_ok = _value_gate(
        segment, arch, blob, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
    )
    offsets = _abs64_candidate_offsets(
        arch,
        ptr,
        buf,
        entry_size,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
    )
    best: _TableMatch | None = None
    for delta in _sample_deltas(ptr, buf, base, blob, value_ok, entry_size, offsets):
        decode = _abs64_decoder(ptr, buf, base, delta)
        match = _sweep(
            buf,
            base,
            entry_size,
            arch.pointer_size,
            LAYOUT_ABS64,
            decode,
            value_ok,
            _name_gate(blob, LAYOUT_ABS64),
            delta,
            run_ok=_namable_run_gate(entry_size, decode),
        )
        if match is not None and (best is None or match.entry_count > best.entry_count):
            best = match
    return best


def _abs64_candidate_offsets(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    entry_size: int,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
) -> list[int]:
    """Buffer offsets whose first ``abs64`` entry is shaped like a real one.

    Everything testable before a delta exists, and nothing that needs one: two
    unpacks and two virtual-address range tests per pointer-aligned offset. It
    is complete rather than sampled, and cheap enough to stay that way --
    measured 0.92 s over a 16 MiB window, cutting 2,097,151 aligned offsets to
    121,493. The bounded delta sample is drawn from what this returns, so the
    stride that sample walks is a stride over plausible entries rather than
    over raw bytes.

    *version_hint* narrows the image window the value half is tested against.
    The measured survivor count above was taken without one; supplying a
    release can only make the window smaller, so it can only cut harder, and
    the sample drawn from a shorter list is drawn from candidates that survive
    the same test the sweep will apply.

    *va_bits* is the width the release is read at, and unlike the release it
    can *move* the window rather than only narrow it: on a 39-bit arm64 build
    the whole window sits 0x7fc000000000 *above* the default -- 0xffffffc0...
    against 0xffff8000... -- so omitting it empties this list rather than
    lengthening it.

    The window is resolved once above the loop, because the release is fixed
    for the whole carve while the loop is not: asking the architecture per
    offset costs 1.63 us on arm64 against 0.14 us for the hoisted comparison,
    which over the 2,097,151 offsets measured above is three seconds spent
    re-deriving a constant. The masking `is_kernel_image_va` would have applied
    is applied here instead, for the same reason and with the same care.
    """
    window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=version_hint
    )
    if window is None:
        # The architecture cannot place its image at this width, so every value
        # would fail the test below. Declining here spares the sweep, and
        # matches what `is_kernel_image_va` answers on the same None.
        return []
    return _scan_abs64_offsets(arch, ptr, buf, entry_size, window)


def _scan_abs64_offsets(
    arch: ArchDefinition,
    ptr: Struct,
    buf: bytes,
    entry_size: int,
    window: tuple[int, int],
) -> list[int]:
    """The pointer-aligned offsets whose first entry passes both range tests.

    Image window first: hoisted it is both the cheaper test (0.14 us against
    0.19 us for `is_kernel_va` on arm64) and by far the more selective one, so
    it is what should short-circuit the pair.
    """
    image_lo, image_hi = window
    mask_pointer = arch.mask_pointer
    is_kernel_va = arch.is_kernel_va
    offsets: list[int] = []
    for offset in range(0, len(buf) - entry_size + 1, arch.pointer_size):
        first = _read_abs64_first(ptr, buf, offset)
        if first is None:
            continue
        value_va, name_va = first
        if image_lo <= mask_pointer(value_va) <= image_hi and is_kernel_va(name_va):
            offsets.append(offset)
    return offsets


def _sample_deltas(
    ptr: Struct,
    buf: bytes,
    base: int,
    blob: _StringsBlob,
    value_ok: _ValueGate,
    entry_size: int,
    offsets: list[int],
) -> list[int]:
    """The image's virtual-to-physical delta, as voted for by a bounded sample.

    Each sampled position is probed twice, at itself and one pointer past it,
    because an ``abs64`` entry is two pointers wide while the candidate gate
    steps one pointer at a time: a candidate is either an entry start or
    exactly half an entry off one, and only an entry start can begin a run.
    Which of the two a sampled position happens to be is luck, and a sample
    that depends on that luck is a sample that intermittently loses the table
    -- one measured 512-position stride over a fixture landed on the wrong
    phase both times it reached the real table. Probing the pair costs two of
    the ``_MAX_DELTA_PROBES`` token walks and removes the phase from the
    sample's luck entirely.

    Each probe that confirms a sound run contributes one vote for the delta it
    confirmed, and the most-voted deltas are returned, most votes first, ties
    going to the lower candidate offset. More than one distinct delta means the
    sample disagreed with itself, which one image cannot genuinely do, so the
    extras are decoys -- kept anyway, up to
    ``_MAX_DELTA_HYPOTHESES``, because the caller can afford to sweep a few and
    take the longest run rather than gamble the whole carve on the sample's
    plurality being right.
    """
    votes: dict[int, int] = {}
    for offset in _strided_sample(offsets, _MAX_DELTA_PROBES // 2):
        for probe in (offset, offset + ptr.size):
            first = _read_abs64_first(ptr, buf, probe)
            if first is None:
                continue
            found = _derive_delta_run(
                ptr, buf, base, base + probe, first[1], blob, value_ok, entry_size
            )
            if found is not None and found.delta is not None:
                votes[found.delta] = votes.get(found.delta, 0) + 1
    ranked = sorted(votes, key=lambda delta: -votes[delta])
    return ranked[:_MAX_DELTA_HYPOTHESES]


def _strided_sample(items: list[int], budget: int) -> list[int]:
    """At most *budget* of *items*, spread evenly over the whole list.

    A non-positive *budget* buys nothing and is answered with nothing, rather
    than dividing by it.

    Evenly, and not the first *budget*, because a real ``__ksymtab`` is not
    near the front: on the measured CentOS 7 image the run the carve returns
    begins at candidate 107,206 of 121,493, so any prefix short enough to be
    affordable misses it entirely. The sample is a deterministic function of
    the list's length, so the delta the carve derives does not depend on how
    the run is scheduled.
    """
    if budget <= 0:
        return []
    if len(items) <= budget:
        return items
    return [items[(i * len(items)) // budget] for i in range(budget)]


def _read_abs64_first(ptr: Struct, buf: bytes, offset: int) -> tuple[int, int] | None:
    """The (value_va, name_va) of an ``abs64`` entry at *offset*, or None if short."""
    try:
        value_va = int(ptr.unpack_from(buf, offset)[0])
        name_va = int(ptr.unpack_from(buf, offset + ptr.size)[0])
    except struct_error:
        return None
    return value_va, name_va


def _second_name_gap(ptr: Struct, buf: bytes, next_offset: int, name_va: int) -> int | None:
    """Signed distance from one entry's name pointer to the next entry's, or None.

    None when the following entry cannot be read at all, which is itself an
    answer: a run of fewer than two entries can never reach ``_MIN_RUN``.
    """
    following = _read_abs64_first(ptr, buf, next_offset)
    if following is None:
        return None
    return following[1] - name_va


def _derive_delta_run(
    ptr: Struct,
    buf: bytes,
    base: int,
    start_p: int,
    name_va: int,
    blob: _StringsBlob,
    value_ok: _ValueGate,
    entry_size: int,
) -> _TableMatch | None:
    """Try each token as the first entry's name, keeping the first sound run.

    Tokens are walked in ascending physical order, so "first" names a property
    of the image rather than of set iteration; the winner no longer depends on
    the blob's whole token population. Ascending order is not chosen because low
    addresses are better hypotheses -- among hypotheses that survive the gates
    the choice is arbitrary -- but because an arbitrary choice must still be the
    same one on every run.

    Reaching ``_MIN_RUN`` is necessary and not sufficient. A delta that folds
    every entry onto one token makes an arbitrarily long run of entries that all
    "validate", so a surviving hypothesis must additionally be able to name what
    it found; ``_run_can_be_named`` bounds that without touching the dump.

    Most tokens are eliminated before a decoder is built for them, by a test
    that costs one set lookup and loses nothing. Any run of two or more entries
    puts both the first and the second name on a token boundary, and the
    distance between those two names is fixed by the *entries*, not by the
    hypothesis: it is ``_second_name_gap``. So a token can only be the first
    name if that token plus the gap is also a token. The filter is exact rather
    than heuristic -- it rejects a token if and only if ``_count_run`` from that
    token would stop short of two entries -- and ``_MIN_RUN`` is 8, so nothing
    that could have been kept is dropped. Measured, it takes a probe over an
    8,329-token blob from 6.5 ms to 0.8 ms, which is what makes a sample large
    enough to be worth trusting also cheap enough to take.
    """
    gap = _second_name_gap(ptr, buf, (start_p - base) + entry_size, name_va)
    if gap is None:
        return None
    name_ok = _name_gate(blob, LAYOUT_ABS64)
    for token in blob.ordered_token_starts:
        if token + gap not in blob.token_starts:
            continue
        delta = name_va - token
        decode = _abs64_decoder(ptr, buf, base, delta)
        count = _count_run(start_p, entry_size, decode, value_ok, name_ok)
        if count < _MIN_RUN or not _run_can_be_named(start_p, count, entry_size, decode):
            continue
        return _TableMatch(start_p, LAYOUT_ABS64, entry_size, count, delta)
    return None


# ── symbol emission ──────────────────────────────────────────────────────────


def _emit_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    match: _TableMatch,
) -> dict[str, int]:
    """Read each entry's name string and pair it with its value VA."""
    assert match.delta is not None  # emission only runs with a known delta
    return {
        name: value_va
        for name, value_va in _decoded_entries(dump, arch, match)
        if name is not None and value_va is not None
    }


def _decoded_entries(
    dump: MemoryDump, arch: ArchDefinition, match: _TableMatch
) -> Iterator[tuple[str | None, int | None]]:
    """The located run's entries in address order, as ``(name, value VA)`` pairs.

    A None name is an entry whose name would not read back as a token; a None
    VA is one the layout could not resolve. Both are yielded rather than
    decided here, because the two consumers disagree about what a missing name
    means: `_emit_symbols` skips it and keeps going, since a symbol it cannot
    read is one symbol lost, while `_run_names` stops, since the sequence it is
    building is evidence about *adjacency* and a hole in it is not evidence at
    all. An entry that will not decode ends the walk for both.
    """
    decode = _entry_decoder(arch, buf_for=dump, match=match)
    p = match.table_start
    for _ in range(match.entry_count):
        decoded = decode(p)
        if decoded is None:
            return
        yield _read_token(dump, decoded[0]), decoded[2]
        p += match.entry_size


def _entry_decoder(
    arch: ArchDefinition,
    *,
    buf_for: MemoryDump,
    match: _TableMatch,
) -> _Decoder:
    """Rebuild the winning layout's decoder over a fresh read of the table span."""
    span = match.entry_size * match.entry_count
    buf = buf_for.read(match.table_start, span)
    return _decoder_over(arch, buf, match.table_start, match)


def _decoder_over(arch: ArchDefinition, buf: bytes, base: int, match: _TableMatch) -> _Decoder:
    """*match*'s layout decoder bound to an already-read *buf* addressed at *base*.

    Split out of `_entry_decoder` because the two readers of a located table
    want different windows over the same layout: emission reads exactly the
    run's own span, while `_extend_by_name_order` needs one that also covers
    the bytes on either side of it.
    """
    if match.layout == LAYOUT_ABS64:
        assert match.delta is not None
        return _abs64_decoder(Struct(arch.pointer_format), buf, base, match.delta)
    return _prel32_decoder(Struct(arch.struct_format("i")), buf, base, match.delta)


# ── per-CPU exports ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _PercpuDecode:
    """Reads an export value the frame could not express as a per-CPU offset.

    This fires only where `_value_gate` has already failed, and that ordering
    is the whole of what keeps it safe. On aarch64, and on x86_64 from roughly
    6.14, ``.data..percpu`` is linked at a real kernel virtual address rather
    than at zero: ``sym - .`` then fits in an ``s32`` with no truncation, the
    entry's value gates normally, and this is never consulted. Reinterpreting
    an entry that gated would take a genuine image address and republish it as
    a five-digit section offset, so the caller in `_entry_prober` asks only
    after the gate has said no.

    ``span`` is ``.data..percpu``'s size and is required, not defaulted: it is
    the only thing separating a real offset from an arbitrary 32-bit residue,
    and there is no honest guess at it. ``known`` is BTF's reading of the same
    section, and it decides only entries it actually covers -- a disagreement
    declines that entry, an absence does not, because assembly-defined exports
    such as ``fixed_percpu_data`` have no BTF ``VAR`` to disagree with.
    """

    layout: str
    span: int
    known: Mapping[str, int]

    def offset_for(self, name: str, value_va: int | None) -> int | None:
        """*name*'s ``.data..percpu`` offset, or None to leave it unnamed.

        The two layouts store the value differently and so are read
        differently. ``abs64`` holds a full ``unsigned long``, which expresses
        a small offset exactly, so the value is the offset. A PREL32 layout
        holds ``sym - .`` truncated to ``s32``, which cannot express one, so
        the offset is what adding the entry's own address back gives modulo
        ``_PREL32_VALUE_WRAP``.
        """
        if value_va is None:
            return None
        offset = value_va if self.layout == LAYOUT_ABS64 else value_va % _PREL32_VALUE_WRAP
        if not 0 <= offset < self.span:
            return None
        corroborated = self.known.get(name)
        if corroborated is not None and corroborated != offset:
            return None
        return offset


def _percpu_decode(
    layout: str, percpu_span: int | None, percpu_vars: Mapping[str, int] | None
) -> _PercpuDecode | None:
    """Bind the per-CPU reading to this carve, or None to decline it entirely.

    None -- a caller with no opinion on the span, or one stating a degenerate
    span -- is what makes ``percpu_span=None`` reproduce the carve exactly as
    it behaved before per-CPU exports could be named.
    """
    if percpu_span is None or percpu_span <= 0:
        return None
    return _PercpuDecode(layout, percpu_span, percpu_vars or _NO_PERCPU)


# ── run extension by name order ──────────────────────────────────────────────


@dataclass(frozen=True)
class _ProbedEntry:
    """One entry the run extension read: its name, and whichever value it has.

    ``value_va`` is set when the entry's value passed `_value_gate`, and
    ``percpu_offset`` when it failed that gate and then read back as a
    ``.data..percpu`` offset. Never both, and both None is an entry that
    belongs to the table and names no address this carve can stand behind --
    the pre-existing outcome for a per-CPU export, and still the outcome when
    no ``percpu_span`` was supplied to test one against.
    """

    name: str
    value_va: int | None
    percpu_offset: int | None


@dataclass(frozen=True)
class _Extension:
    """What one directional walk out of a located run took, and what it cost.

    ``symbols`` holds only the entries whose value the physical frame can
    express, which is strictly fewer than ``count``: a per-CPU export belongs
    to the table and extends its extent while naming no virtual address this
    carve can stand behind. ``percpu`` holds those of them a `_PercpuDecode`
    could read as section offsets instead, in an address space of their own
    and so never mixed into ``symbols``; it is empty when the carve was given
    no span. ``resets`` is the running total spent against `_MAX_NAME_RESETS`,
    carried out of the first walk and into the second so the budget is one
    across the whole extended table rather than one per direction.
    """

    count: int
    symbols: Mapping[str, int]
    percpu: Mapping[str, int]
    resets: int


def _unextended(
    match: _TableMatch, symbols: Mapping[str, int]
) -> tuple[_TableMatch, dict[str, int], dict[str, int]]:
    """The carve as located: no entries added, and so no per-CPU names either.

    Both the paths that attempt no extension and the one that walks an
    extension and then refuses it return exactly this. Naming it keeps those
    outcomes obviously identical rather than four spellings a reader has to
    compare.
    """
    return match, dict(symbols), {}


def _extend_by_name_order(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    match: _TableMatch,
    symbols: Mapping[str, int],
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
    percpu: _PercpuDecode | None = None,
) -> tuple[_TableMatch, dict[str, int], dict[str, int]]:
    """Grow *match* outward over the entries the linker's own sort vouches for.

    The located run is shorter than the table it belongs to and always has
    been, because `_count_run` ends at the first entry failing `_value_gate`
    and a per-CPU export fails it by construction -- its ``sym - .`` is a
    truncated ``s32`` that resolves, in the physical frame, nowhere near the
    image. Measured on a 6.1 ``CONFIG_KALLSYMS=n`` image: 37 of 12,026 exports
    are per-CPU, they chop the array into runs, and the longest is 2,136
    entries between ``current_task`` and ``irq_stat``. The published count was
    a floor under the table and not the table.

    What closes the gap is a property of the array the per-entry gates cannot
    see: ``SORT(___ksymtab*+*)`` lays the exports down in ascending name order,
    so an entry immediately past a run whose name continues that order is the
    next export and not a coincidence. Walking outward on that test recovers
    the entries the value gate had to drop, and both directions matter -- the
    best run on that image starts at index 1,294, so a forward-only walk would
    leave 1,293 entries behind it unrecovered.

    The sort is used only to *extend*, never to reject or to corroborate, and
    the reason is measured rather than cautious. The linker predates neither
    invariant uniformly: on Debian 5's i386 2.6.26 image the 3,326
    ``__ksymtab`` entries are in essentially random order, 1,485 of 3,325
    adjacent pairs increasing. So the gate is the run's *own* names
    (`_monotone_resets`): a table that is not sorted fails it, no extension is
    attempted, and the carve returns exactly what it returns today. No kernel
    version enters into it.

    Extension supplements the existing gates and replaces none of them. Every
    entry taken still has to resolve a name inside *blob* under the same
    `_name_gate` the sweep used, and still has to read back as a token. Only
    `_value_gate` is relaxed, and only to the extent of withholding a symbol:
    an entry whose value the frame cannot express joins the extent and names
    nothing. That relaxation cannot admit the 4,168-entry ``char *`` decoy
    `_value_gate` exists for, because a run is only ever *grown* here -- the
    decoy would have to have won the sweep first, where the gate is intact.

    The extension is reached only where a delta is, and that is by design
    rather than by where the call happens to sit. A PREL32 name offset is
    self-relative, so a delta-less walk could resolve every name it needs --
    but no value it took could be tested, because `_value_gate`'s virtual half
    is the whole of what corroborates a name-order extent. What that would
    publish into `KSYMTAB_NO_DELTA_WARNING` and `KsymtabFacts.entry_count` is a
    larger number with strictly less behind it, on the one corpus image whose
    figure is already reported. So the no-delta return in `carve_ksymtab`
    stands above this call and stays there.

    Reading the run's names back costs a second pass over the entries
    `_emit_symbols` just read. That is deliberate: it keeps emission's contract
    unchanged, and the pass is over the located run alone -- thousands of
    ``read_cstring`` calls against a carve measured in seconds.

    The third return is the per-CPU naming, and for the reason the first
    paragraph gives it can only ever come from here: no per-CPU export is ever
    inside the located run. It is empty when *percpu* is None.
    """
    segment = containing_segment(dump, blob.start)
    if segment is None:
        return _unextended(match, symbols)
    names = _run_names(dump, arch, match)
    resets = _monotone_resets(names)
    searched = None if resets is None else _search_window(dump, blob, segment[0])
    if resets is None or searched is None:
        return _unextended(match, symbols)
    base, buf = searched
    probe = _entry_prober(
        dump,
        arch,
        blob,
        segment,
        match,
        buf,
        base,
        va_bits=va_bits,
        version_hint=version_hint,
        kaslr_shift=kaslr_shift,
        percpu=percpu,
    )
    forward, backward = _walk_both_ways(match, names, resets, probe, (base, blob.start))
    return _adopt_extension(match, symbols, forward, backward)


def _run_names(dump: MemoryDump, arch: ArchDefinition, match: _TableMatch) -> list[str]:
    """The located run's export names, in address order, stopping at the first gap.

    Stopping rather than skipping, because the sequence this returns is the
    evidence `_monotone_resets` decides on and a skip would quietly strengthen
    it: removing an element from a sequence can only remove inversions, never
    add one, so a run sampled with holes looks more sorted than it is and biases
    the self-gate toward attempting a walk it has not earned. A contiguous
    prefix makes the invariant true by construction instead of by argument.

    On the naming path every entry in the run already passed `_name_gate` and
    resolves a token, so this is a guard rather than a case that fires.

    The caller's own ``symbols`` mapping is not a substitute for this pass even
    though its keys are in address order, because a mapping deduplicates and
    the sequence is being tested for order. Fifteen entries spelling one name
    would read back as a single sorted element and buy an extension the run
    never earned; the same fifteen read here spell fourteen resets and buy
    nothing.
    """
    names: list[str] = []
    for name, _value_va in _decoded_entries(dump, arch, match):
        if name is None:
            break
        names.append(name)
    return names


def _ordered_names(dump: MemoryDump, arch: ArchDefinition, match: _TableMatch) -> tuple[str, ...]:
    """Every entry's name in table-index order, ``""`` where one would not read.

    Unlike `_run_names` this never stops short: it is building a *positional*
    record, and an index lost to a hole would shift every name after it onto
    the wrong row of any array paired against it. The tuple is always exactly
    ``entry_count`` long, padded with ``""`` if the decode ended early.
    """
    names = [name or "" for name, _value_va in _decoded_entries(dump, arch, match)]
    names.extend("" for _ in range(match.entry_count - len(names)))
    return tuple(names)


def _single_reset_index(names: Sequence[str]) -> int | None:
    """The index where the one lexicographic drop in *names* lands, or None.

    None for zero drops as well as for two or more: in neither case is there a
    single ``__ksymtab``/``__ksymtab_gpl`` boundary to report. Ties count as
    drops, as in `_monotone_resets`. Unreadable (``""``) names are skipped,
    not compared -- they are holes, not evidence of order.
    """
    readable = [(i, name) for i, name in enumerate(names) if name]
    drops = [later_i for (_, earlier), (later_i, later) in pairwise(readable) if later <= earlier]
    return drops[0] if len(drops) == 1 else None


def _monotone_resets(names: Sequence[str]) -> int | None:
    """Lexicographic resets in *names*, or None once the budget is exceeded.

    None is the self-gate: it says this run is not a sorted one, which on a
    kernel predating ``SORT(___ksymtab*+*)`` is simply the truth and must cost
    the carve nothing but the extension it would not have been entitled to.
    Ties count as resets -- the linker gives every export a distinct name, so
    two equal names in address order are not the sorted array either.
    """
    if not names:
        return None
    resets = 0
    for earlier, later in pairwise(names):
        if later > earlier:
            continue
        resets += 1
        if resets > _MAX_NAME_RESETS:
            return None
    return resets


def _entry_prober(
    dump: MemoryDump,
    arch: ArchDefinition,
    blob: _StringsBlob,
    segment: tuple[int, int],
    match: _TableMatch,
    buf: bytes,
    base: int,
    *,
    va_bits: int | None = None,
    version_hint: str | None = None,
    kaslr_shift: int | None = None,
    percpu: _PercpuDecode | None = None,
) -> _Prober:
    """A one-entry test over the whole searched window, or None if unreadable.

    Returns a `_ProbedEntry` for an entry that belongs to the table, carrying
    a virtual address when the value gate accepted one, a ``.data..percpu``
    offset when *percpu* could read the rejected value as one, and neither
    otherwise -- so the caller can extend an extent without emitting a symbol.
    A plain None means *p* is not a table entry at all.

    *buf* is the `_search_window` the caller already read, addressed at *base*
    -- the same window `_locate_table` found the run in, so the probe cannot
    answer for an offset the location phase never looked at. Keeping the walk
    inside it is what makes the caller's bound do real work: a negative index
    into ``unpack_from`` counts from the end of a buffer in Python, so a walk
    that stepped below *base* would silently decode the far end of ``.rodata``.
    """
    decode = _decoder_over(arch, buf, base, match)
    name_ok = _name_gate(blob, match.layout)
    value_ok = _value_gate(
        segment, arch, blob, va_bits=va_bits, version_hint=version_hint, kaslr_shift=kaslr_shift
    )
    return _probe_over(dump, decode, name_ok, value_ok, percpu)


def _probe_over(
    dump: MemoryDump,
    decode: _Decoder,
    name_ok: _NameGate,
    value_ok: _ValueGate,
    percpu: _PercpuDecode | None,
) -> _Prober:
    """Bind the decoder and both gates into the one-entry `_Prober`."""

    def probe(p: int) -> _ProbedEntry | None:
        decoded = decode(p)
        if decoded is None:
            return None
        name_phys, value_phys, value_va = decoded
        if not name_ok(name_phys):
            return None
        name = _read_token(dump, name_phys)
        if name is None:
            return None
        if value_va is not None and value_ok(value_phys, value_va):
            return _ProbedEntry(name, value_va, None)
        offset = None if percpu is None else percpu.offset_for(name, value_va)
        return _ProbedEntry(name, None, offset)

    return probe


def _walk_both_ways(
    match: _TableMatch,
    names: Sequence[str],
    resets: int,
    probe: _Prober,
    window: tuple[int, int],
) -> tuple[_Extension, _Extension]:
    """Extend past the run's end and before its start, sharing one reset budget.

    Forward first, and then backward starting from whatever budget forward left,
    so the permitted reset is spent by whichever direction actually crosses the
    ``__ksymtab``/``__ksymtab_gpl`` boundary rather than by both.
    """
    size = match.entry_size
    forward = _walk_outward(
        match.table_start + size * match.entry_count,
        size,
        names[-1],
        resets,
        ascending=True,
        probe=probe,
        window=window,
    )
    backward = _walk_outward(
        match.table_start - size,
        size,
        names[0],
        forward.resets,
        ascending=False,
        probe=probe,
        window=window,
    )
    return forward, backward


def _walk_outward(
    start_p: int,
    size: int,
    anchor: str,
    resets: int,
    *,
    ascending: bool,
    probe: _Prober,
    window: tuple[int, int],
) -> _Extension:
    """Take entries from *start_p* outward while the name order holds.

    *anchor* is the run's own name at that end, and every entry taken becomes
    the anchor for the next, so the walk tests the sequence it is building and
    not merely its distance from the run. *window* is the region `_locate_table`
    searched, and both of its bounds are load bearing, one per direction: the
    lower keeps a backward walk from indexing a buffer from its far end, and
    the upper keeps a forward walk from taking an entry that overhangs the
    strings blob -- which a twelve-byte ``prel32_v3`` entry can do while still
    decoding, since only its first eight bytes are ever read.
    """
    gained: dict[str, int] = {}
    percpu: dict[str, int] = {}
    step = size if ascending else -size
    count, resets = _take_ordered_entries(
        start_p, size, step, anchor, resets, ascending, probe, window, gained, percpu
    )
    return _Extension(count, gained, percpu, resets)


def _take_ordered_entries(
    start_p: int,
    size: int,
    step: int,
    anchor: str,
    resets: int,
    ascending: bool,
    probe: _Prober,
    window: tuple[int, int],
    gained: dict[str, int],
    percpu: dict[str, int],
) -> tuple[int, int]:
    """Run the `_walk_outward` loop, filling *gained*/*percpu* in place.

    Returns ``(count, resets)``: how many entries were taken and the reset
    budget spent once the walk stopped.
    """
    lo, hi = window
    count, current, p = 0, anchor, start_p
    while lo <= p and p + size <= hi:
        probed = probe(p)
        if probed is None:
            break
        if not (probed.name > current if ascending else probed.name < current):
            if resets >= _MAX_NAME_RESETS:
                break
            resets += 1
        count += 1
        current = probed.name
        if probed.value_va is not None:
            gained[probed.name] = probed.value_va
        elif probed.percpu_offset is not None:
            percpu[probed.name] = probed.percpu_offset
        p += step
    return count, resets


def _adopt_extension(
    match: _TableMatch,
    symbols: Mapping[str, int],
    forward: _Extension,
    backward: _Extension,
) -> tuple[_TableMatch, dict[str, int], dict[str, int]]:
    """Fold both walks into one match, or keep the located run untouched.

    The located run's own names win every collision. An export name is unique
    within a kernel, so a name arriving from both the run and an extension is
    not a better reading of that export -- it is evidence the walk went
    somewhere it should not have, and the reading that passed the intact value
    gate is the one to keep.

    `_naming_is_sufficient` is re-applied to the extended pair and the whole
    extension is dropped if it fails, so growing a table can never turn a
    carve that publishes into a carve that declines. The per-CPU naming is
    withheld from that floor on purpose. The floor asks whether the *delta*
    named enough of the run to be believed, and a per-CPU offset is read
    without the delta and cannot answer that question; counting it would let a
    reading that owes the delta nothing vouch for it. So the floor sees the
    same numerator it saw before this decode existed, and no carve's
    accept-or-decline outcome moves because per-CPU exports became namable.
    """
    gained = forward.count + backward.count
    if gained == 0:
        return _unextended(match, symbols)
    kept = {**forward.symbols, **backward.symbols, **symbols}
    percpu = {**forward.percpu, **backward.percpu}
    entry_count = match.entry_count + gained
    if not _naming_is_sufficient(len(kept), entry_count):
        return _unextended(match, symbols)
    logger.debug(
        "__ksymtab run extended by name order: %d entries (%d before, %d after) "
        "added to %d, naming %d symbols and %d per-CPU offsets",
        gained,
        backward.count,
        forward.count,
        match.entry_count,
        len(kept),
        len(percpu),
    )
    return (
        replace(
            match,
            table_start=match.table_start - backward.count * match.entry_size,
            entry_count=entry_count,
        ),
        kept,
        percpu,
    )


def _read_token(dump: MemoryDump, name_phys: int) -> str | None:
    """Read the exported-symbol name at *name_phys*, or None if it is not a token.

    The read/decode/validate ladder is the shared ``read_validated_ascii``, the
    same one the ``kernel_tables`` and ``utsname`` carves use, rather than a
    fourth hand-rolled copy. Adopting it also adds a ``containing_segment``
    guard this path did not have: on the naming path *name_phys* is always a
    token start inside a located blob, so the guard never fires here, but it
    makes the primitive safe for any future caller.
    """
    return read_validated_ascii(dump, name_phys, 512, lambda name: bool(name) and _is_token(name))


def _is_token(name: str) -> bool:
    """Whether *name* is a bare C-identifier-plus-dot token, no separators."""
    return all(c.isalnum() or c in "_." for c in name)
