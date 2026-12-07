"""Carve the kernel's ``__ksymtab`` exported-symbol table, profile-free.

``__ksymtab_strings`` is a dense run of NUL-separated C identifiers in ``.rodata``, and
``__ksymtab`` is an array of ``struct kernel_symbol`` a few megabytes ahead of it, each entry
naming one export and its address. Both survive ``CONFIG_KALLSYMS=n`` and pre-BTF builds, and
finding them needs no page-table translator: the kernel image is physically contiguous in a dump,
and a PREL32 self-relative offset resolves identically on physical offsets and virtual addresses.

Three layouts of ``struct kernel_symbol`` are decoded; the longest run of valid entries wins:

- ``abs64`` (< 4.19): two absolute pointers. Testing a name against the physical blob needs the
  image's virtual-to-physical delta, which is derived once from a bounded sample of candidates
  (`_sample_deltas`) and then swept over every candidate (`_abs64_self_derive`).
- ``prel32_v2`` (4.19-5.3) and ``prel32_v3`` (5.4+): two or three ``s32`` PREL32 offsets, the
  third a namespace. Located without a delta, but named only under a supplied ``va_pa_delta``.

Three rules keep the answer sound. The strings blob is the anchor-carrying candidate with the
longest table before it (`_best_blob_with_a_table`), because a userspace ``.dynstr`` or a vmlinux
``.BTF`` string section has the same shape and can be denser. An export's value never lies inside
the export-name table (`_value_gate`), which rejects arrays of ``char *`` into the blob. A wrong
delta can fold many entries onto one token, so names are published only when the distinct names
clear an absolute and a fractional floor (`_naming_is_sufficient`), and a refuted delta discards
the whole candidate when the run was located through it (`_extent_rests_on_delta`). Per-CPU
exports break a run without ending the table, and the linker sorts exports by name, so
`_extend_by_name_order` extends the run outward while the names stay ascending.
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

__all__ = ["KsymtabFacts", "carve_ksymtab", "kernel_symbol_size"]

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

    Public so a consumer that walks `KsymtabFacts` by index (the ``__kcrctab``
    carve pairs CRC *i* with export *i*) can recover the stride. Raises
    ``KeyError`` on a layout name this module did not publish.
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

#: The bytes a ``__ksymtab_strings`` token is built from: C identifier characters, the dot of
#: names like ``.text``, and the colon of a ``module:<name>`` namespace. NUL separates tokens; two
#: in a row end the blob. From 5.4 (``EXPORT_SYMBOL_NS``) namespace strings share the section with
#: the names, so without the colon the blob would be cut at the first module-scoped namespace. A
#: namespace is never adopted as a name: only the name field is decoded as one, and `_is_token`
#: refuses the colon on every name read back.
_TOKEN_BYTE = rb"[A-Za-z0-9_.:]"

#: One maximal dense run of ``token\x00`` pairs -- a ``__ksymtab_strings`` blob.
_BLOB_RE = re.compile(rb"(?:" + _TOKEN_BYTE + rb"+\x00)+")

#: A blob with fewer distinct tokens than this is too small to be the export
#: string table and is more likely a coincidental ASCII run.
_MIN_TOKENS = 64

#: Distinct ``_STRINGS_ANCHORS`` names a candidate blob must carry to be eligible. Two, not more:
#: ``module_layout`` needs ``CONFIG_MODVERSIONS``, ``__stack_chk_fail`` needs
#: ``CONFIG_STACKPROTECTOR`` and ``printk``/``_printk`` are exclusive across the 5.15 rename, so a
#: real table may carry only two or three, while userspace blobs can reach four, so a higher floor
#: buys no safety. The floor is also why a non-Linux image declines: a lone userspace symbol list
#: would otherwise win the density ranking for want of a rival.
_MIN_ANCHORS = 2

#: Consecutive valid entries a candidate ``__ksymtab`` must decode before it is
#: believed. Eight self-consistent PREL32 hits onto token boundaries is far past
#: what random bytes produce.
_MIN_RUN = 8

#: Distinct export names a located run must spell before its naming is published: the absolute
#: half of the floor in `_naming_is_sufficient`. Kept separate from ``_MIN_RUN`` because one says
#: a table is real and the other that its *names* are.
_MIN_NAMED_EXPORTS = 8

#: Probes the ``abs64`` delta search may spend, each one walk of the blob's tokens; two are spent
#: per sampled candidate (see `_sample_deltas`), so the sample is half this wide. It bounds work,
#: independently of dump size: probe count times token count is the whole cost of deriving a
#: delta. The price is completeness: a genuine table shorter than the sampling stride can fall
#: between probes and the carve declines. That is a miss, not a fabrication, because every swept
#: run still faces ``_MIN_RUN``, the naming bound and the floor in `carve_ksymtab`.
_MAX_DELTA_PROBES = 512

#: Distinct deltas the sample may hand the sweep. An image has one virtual-to-physical delta, so
#: any other is a decoy; four keeps a sample dominated by one decoy family from crowding out the
#: real one, and sweeping a wrong delta only costs time because its runs face the same floors. A
#: real delta outside the four most-voted makes the carve decline, a miss rather than a wrong name.
_MAX_DELTA_HYPOTHESES = 4

#: How far before the strings blob to search for the table. ``__ksymtab`` sits a
#: few megabytes ahead of ``__ksymtab_strings`` in the same ``.rodata``.
_TABLE_SEARCH_BACK = 16 << 20

#: Half-width of the *first* window read to expand an anchor hit, and the factor it is multiplied
#: by until both ends of the run are proven. Most hits are short userspace runs, so starting small
#: keeps their cost low; growing geometrically keeps the number of reads logarithmic in blob size.
_BLOB_PROBE_RADIUS = 64 << 10
_BLOB_GROWTH = 4

#: Unmatched bytes that must separate a matched run from a window edge before that edge is accepted
#: as the blob's own boundary. ``_BLOB_RE`` matches whole ``token\x00`` pairs, so a window cut
#: mid-token ends its match short of the edge by that token's remainder; a gap longer than any C
#: identifier proves the run really ends. Without it the growth loop could return a fragment.
_BLOB_EDGE_MARGIN = 512

#: The cap ``_rank_strings_blobs`` passes to ``scan_patterns``: none. Selection is an argmax over
#: the candidate blobs, an argmax over a truncated list is not one, and the real blob's anchors can
#: come late among thousands of hits. Bounded sweeps elsewhere stay bounded; only an argmax cannot
#: tolerate a cap.
_ANCHOR_HIT_CAP = UNCAPPED

#: Radii the anchor sweep tries around the banner before it reads the whole image. The banner and
#: ``__ksymtab_strings`` both live in ``.rodata``, which FG_KASLR does not randomise, so the blob
#: is a few megabytes from the banner. 8 MB matches `arch.base.ORIENTATION_RADIUS` and is nearly
#: tight on arm64, where blob-to-banner distances approach it; 64 MB matches `kallsyms_scanner`'s
#: widest hint radius and covers a wider ``.rodata``. Both tiers cost a fraction of a whole-image
#: sweep.
_STRINGS_HINT_RADII: tuple[int, ...] = (8 << 20, 64 << 20)

#: Tokens a banner-local candidate must spell before the search stops widening and adopts it. An
#: argmax inside a narrow window is a different search from the whole-image one: if the window
#: holds a userspace ``.dynstr`` and not the kernel table, it returns the decoy. Real export tables
#: spell thousands of tokens and eligible userspace blobs a few hundred, so 1,024 sits between the
#: two, nearer the decoys. Too high costs nothing (the search widens to the whole image); too low
#: would cost correctness.
_KERNEL_BLOB_TOKENS = 1024

#: Ranked strings-blob candidates searched for a table; the candidate with the longest table wins
#: (`_best_blob_with_a_table`). Density alone is wrong on a BTF kernel, whose ``.BTF`` string
#: section has this shape, names every symbol and outscores the real blob, but has no export table
#: pointing into it. Each candidate costs one `_locate_table`, so four bounds the work; the
#: banner-local tiers of `_rank_strings_blobs` usually leave only one or two eligible candidates.
_MAX_TABLE_CANDIDATES = 4

#: Candidate table starts are stepped by this; a ``s32`` field is 4-aligned and
#: the ``abs64`` sweep tightens to pointer alignment on top of it.
_SCAN_STEP = 4

#: Lexicographic resets the whole extended table may contain. ``include/asm-generic/vmlinux.lds.h``
#: emits ``__ksymtab`` from ``SORT(___ksymtab+*)`` and ``__ksymtab_gpl`` from
#: ``SORT(___ksymtab_gpl+*)``, and ``__ksymtab`` and ``__ksymtab_gpl``
#: are contiguous and each sorted within itself, so one array read across both ascends with
#: exactly one drop, at the boundary. A second drop means the walk has left the tables, which is
#: what stops `_extend_by_name_order` from running off the end.
_MAX_NAME_RESETS = 1

#: The modulus a PREL32 per-CPU export's value is recovered through. A PREL32 entry stores
#: ``sym - .`` in an ``s32``; where ``.data..percpu`` is linked at virtual zero (x86_64, 3.10 to
#: at least 6.8), ``sym`` is a small offset and ``.`` a top-of-address-space address, so the
#: difference is only expressible truncated, and adding it back to the entry's own address
#: recovers the offset modulo this (`_PercpuDecode`).
_PREL32_VALUE_WRAP = 1 << 32

#: The per-CPU reading a carve publishes when given nothing to test one against; immutable so no
#: caller can grow a fact it was handed.
_NO_PERCPU: Mapping[str, int] = MappingProxyType({})


@dataclass(frozen=True)
class KsymtabFacts:
    """What one ``__ksymtab`` carve yielded, and how much of it could be named.

    ``symbols`` is ``{export_name: value_va}`` when a virtual-to-physical delta
    was available (self-derived on ``abs64``, passed in on a PREL32 layout) and
    empty otherwise. Empty ``symbols`` with a positive ``entry_count`` means the
    table was located but not named: either no delta was available
    (``KSYMTAB_NO_DELTA_WARNING``, ``va_pa_delta`` None) or naming under the
    supplied delta was refused (``KSYMTAB_BAD_DELTA_WARNING``, ``va_pa_delta``
    echoing that delta without endorsing it). ``layout`` is one of the
    ``LAYOUT_*`` names. ``strings_*`` and ``table_start`` are physical dump
    offsets; ``va_pa_delta`` is the image's ``VA - PA``.

    ``percpu_symbols`` is ``{export_name: offset into .data..percpu}``, kept
    apart from ``symbols`` because it is a byte offset from ``__per_cpu_start``,
    not a virtual address. It is empty unless the caller passed a
    ``percpu_span``; see `carve_ksymtab`.
    """

    symbols: Mapping[str, int]
    entry_count: int
    layout: str
    strings_start: int
    strings_end: int
    table_start: int
    va_pa_delta: int | None
    # `default_factory`, not the bare constant: CPython 3.11 refuses a dataclass
    # default whose class sets ``__hash__ = None``, as `mappingproxy` did until
    # 3.12, so the bare form raises ValueError at import there.
    percpu_symbols: Mapping[str, int] = field(default_factory=lambda: _NO_PERCPU)
    #: Every entry's export name in table-index order -- index *i* is the name
    #: at ``table_start + i * kernel_symbol_size(layout, arch)`` -- so a
    #: consumer can pair the table positionally with a sibling array in the
    #: same ``SORT`` order (``__kcrctab``). An unreadable name is ``""``, not
    #: dropped, so later indices do not shift. Empty when the table was not named.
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

    ``token_starts`` serves the hot per-entry membership test and
    ``ordered_token_starts`` gives the delta search a stable ascending walk;
    `_blob_from_run` builds both from one set. ``anchor_count`` is how many
    ``_STRINGS_ANCHORS`` the run spells, counted while its bytes are at hand;
    it separates a kernel export table from a userspace one of the same density.
    """

    start: int
    end: int
    token_starts: frozenset[int]
    ordered_token_starts: tuple[int, ...]
    anchor_count: int

    def holds_name(self, phys: int) -> bool:
        """Whether *phys* begins a name this blob spells, merged tails included.

        From 5.4 the section is mergeable (``aMS``), so a name that is a suffix of another is stored
        once inside it (``PageMovable`` in ``__ClearPageMovable``); `_kernels_merge_name_tails` and
        `_names_are_mostly_token_starts` limit what that admits. NUL bytes are refused: they are the
        byte before each token start plus the run's last byte, so no copy of the bytes is needed.
        """
        if not self.start <= phys < self.end - 1:
            return False
        return phys + 1 not in self.token_starts

    def starts_name(self, phys: int) -> bool:
        """Whether *phys* is a token start, the only reading of a name before 5.4.

        `_name_gate` picks this test on the two older layouts.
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

    Returns ``(facts, None)`` on a named table and ``(None, reason)`` when nothing validated or what
    validated was refuted. A located but unnamed table returns ``(facts, reason)`` with empty
    ``symbols``: ``KSYMTAB_NO_DELTA_WARNING`` (PREL32, no delta) or ``KSYMTAB_BAD_DELTA_WARNING``
    (the supplied delta's names failed the floor). *config* is accepted, not read, for a uniform
    recovery arity.

    *version_hint*, *va_bits* and *kaslr_shift* select the runtime image window every value gate
    tests (`ArchDefinition.runtime_kernel_image_va_range`); on arm64 the link base moved after 6.7,
    39-bit builds link elsewhere and KASLR slides the image far outside the link window. A wrong
    window loses the table, and with no release on a newer arm64 image whose vmcoreinfo states no
    module region it can also admit a module address. *banner_phys_hints* (physical addresses of
    ``linux_banner`` copies) only make the blob search cheaper. *percpu_span*, the size of
    ``.data..percpu``, lets per-CPU exports be named in ``percpu_symbols`` (no width is guessed);
    *percpu_vars*, BTF's ``{name: offset}`` for that section, vetoes only disagreeing names.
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

    What defines ``__ksymtab_strings`` is that a ``__ksymtab`` points into it, not its density.
    The longest table wins, not the first: a decoy such as BTF's string section can decode a bare
    run near ``_MIN_RUN``, while a real table runs to a large fraction of its blob's tokens. Ties
    go to the earlier, denser candidate.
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

    Taken only when no ranked candidate produced a table. A dump can hold several copies of the
    kernel image, and the verified banner may sit in a stale one whose table fails every value
    gate because the delta describes the running copy. ``kernel_image_va_range`` minus the delta
    is the physical span the running image occupies, and ``__ksymtab_strings`` lies inside it;
    banner-local tiers seeded from that span run first, because the span also holds ``.BTF``'s
    costly string section. Blobs already tried are skipped. No delta, or an architecture that
    cannot place its image, leaves nothing to retry against.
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

    A self-derived delta and its run are one hypothesis. Under a supplied delta, an ``abs64``
    name resolves as ``name_va - delta`` (`_abs64_decoder`), so the run depends on it; a PREL32
    name resolves self-relatively (`_prel32_decoder`), so the table's existence survives a refused
    delta, although its extent still went through `_value_gate`'s ``value_phys + delta`` test.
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

    Every anchor hit is expanded, and blobs with at least ``_MIN_ANCHORS`` anchors and
    ``_MIN_TOKENS`` tokens are returned by descending density. A dump also holds userspace
    ``.dynstr`` tables of the same shape, so this is a ranking that `_best_blob_with_a_table`
    settles; the anchor floor is what lets it answer "none". Banner-local windows
    (`_STRINGS_HINT_RADII`) are tried first, and the whole image is always the last tier, so the
    hints change cost, never the decline contract.
    """
    del arch  # anchors are ASCII, identical on every architecture
    near_banner = _banner_local_blobs(dump, banner_phys_hints)
    if near_banner:
        return near_banner
    return _ranked_blobs(dump, physical_regions(dump, "ksymtab_strings"))


def _banner_local_blobs(dump: MemoryDump, banner_phys_hints: Sequence[int]) -> list[_StringsBlob]:
    """Candidates from the tightest banner window holding a kernel-sized blob.

    Empty means "keep looking", never "nothing": a window whose best blob is below
    `_KERNEL_BLOB_TOKENS` found a userspace table. A window that passes returns its whole ranked
    list, because the runners-up are the fall-through `_best_blob_with_a_table` needs when BTF's
    string section outranks the real blob.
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

    The selection every tier of `_rank_strings_blobs` shares, so that narrowing the region cannot
    become a different rule from searching the whole image.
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

    A dump can hold two equal copies of ``__ksymtab_strings``; the lowest address is an arbitrary
    choice, made so that it is the same on every run rather than dependent on hit order.
    """
    return len(blob.token_starts), -blob.start


def _distinct_blobs(dump: MemoryDump, hits: list[int]) -> list[_StringsBlob]:
    """Expand each anchor hit, skipping any hit an expanded blob already covers.

    A real table carries several anchors, and ``_BLOB_RE`` runs are maximal, so a hit inside an
    expanded blob can only reproduce it. Checking only the latest blob suffices because hits
    arrive in ascending order and blobs are disjoint; a duplicate would not move the argmax anyway.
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

    The anchor matches at a leading NUL, so its token begins one byte later; the blob is the
    maximal ``token\\x00`` run spanning that token. The window grows geometrically, and stops
    only when `_boundary_is_proven` holds at both ends, because a fragment is not refused
    downstream and would quietly lose the density ranking.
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

    The search starts one byte early so the run's opening token is framed by the leading NUL
    every anchor carries, as every later token is.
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

    *va_bits*, *version_hint* and *kaslr_shift* pass untouched to the value gates, the only
    tests here that ask where the kernel image is.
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

    ``__ksymtab`` sits a few megabytes ahead of ``__ksymtab_strings``, and clamping to the segment
    keeps a LiME or ELF image's gaps out. `_locate_table` and `_extend_by_name_order` share this
    window so that an extension can never grow a run past the span it was found in.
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

    *run_ok* is an optional whole-run test, applied only to a run that would become the new best.
    It carries what a per-entry gate cannot see: the naming bound a self-derived delta needs
    (`_namable_run_gate`), or the token-start majority a tail-merging layout needs
    (`_start_anchored_run_gate`).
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

    Index ``i`` holds the run length from ``base + i * step``. A run from ``p`` is the entry at
    ``p`` plus the run from ``p + entry_size``, so walking offsets backwards validates each entry
    once, where counting every start independently is quadratic in the table's length. The array
    is padded by one stride so the entry past the last offset reads as a zero-length run, and the
    grid covers every offset a decode can reach, not just sweep starts. When *entry_size* is not a
    multiple of *step*, each start is counted directly.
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

    A genuine table under a correct delta names nearly every entry, so a majority is easy for it.
    A wrong delta either folds many entries onto one token, failing the fraction, or scatters a
    few coincidental hits, failing ``_MIN_NAMED_EXPORTS``.
    """
    return named >= _MIN_NAMED_EXPORTS and 2 * named >= entry_count


def _run_can_be_named(start_p: int, count: int, entry_size: int, decode: _Decoder) -> bool:
    """Whether *count* entries from *start_p* could possibly spell enough names.

    The arithmetic half of the naming floor: `_distinct_name_starts` is an upper bound, safe to
    reject on but never to accept on, so it filters delta hypotheses without I/O in
    `_derive_delta_run` and the sweep after it. `_name_located_table` decides on the names
    `_emit_symbols` really reads back.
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

    The counterweight to `_StringsBlob.holds_name`: in a real table merged tails are the
    exception, while a run built from coincidental landings inside the blob is mostly suffixes,
    since the blob has far more interior positions than token starts. A majority is far below
    what real tables show, so the gate costs a real table nothing. `_sweep` applies it only to a
    run that would become the new best.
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

    Tails are admitted only where kernels merge them (`_kernels_merge_name_tails`); the rule lives
    here so that no sweep can pick the wrong reading.
    """
    return blob.holds_name if _kernels_merge_name_tails(layout) else blob.starts_name


def _kernels_merge_name_tails(layout: str) -> bool:
    """Whether *layout*'s kernels store one export name inside another.

    The mergeable (``"aMS"``) ``__ksymtab_strings`` section and the three-field
    ``struct kernel_symbol`` arrived in the same 5.4 namespace rework, so ``prel32_v3`` is exactly
    the era in which a name may be a token's tail. On older layouts admitting tails only multiplies
    the positions a coincidence can hit, letting decoys such as BTF records reach ``_MIN_RUN``.
    """
    return layout == LAYOUT_PREL32_V3


def _distinct_name_starts(start_p: int, count: int, entry_size: int, decode: _Decoder) -> int:
    """Distinct token starts that *count* entries from *start_p* resolve to.

    An upper bound on the distinct names those entries spell: entries on one token spell one
    name, but different tokens may repeat an identifier. Safe to reject on, never to accept on;
    it is the I/O-free pre-filter of the delta search.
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

    An export value must land inside the dump segment carrying the kernel image, outside the
    strings blob, and, when a delta makes its VA knowable, inside the runtime kernel-image window.
    The strings exclusion rejects the closest decoy: an array of ``char *`` into
    ``__ksymtab_strings`` read as ``abs64`` pairs is a long run of genuine names under the correct
    delta, invisible to any delta test and to the naming floor, but each "value" is a string
    address, and an export is never inside the table of export names.

    The window is resolved once here rather than in the hot closure, so `mask_pointer` is applied
    by hand, standing in for the masking `is_kernel_image_va` would do.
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

    An architecture that cannot place its image refuses every virtual value, as
    `is_kernel_image_va` does on the same None; ``(1, 0)`` says so without a branch in the gate.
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

    A candidate's first entry names an absolute VA that must map to some token, so each token
    offers a delta hypothesis, kept only when a whole ``_MIN_RUN`` lands on token boundaries. An
    image has one delta, so it is derived from a bounded sample (`_sample_deltas`) and each
    surviving delta is swept over every start, rather than derived per candidate. The sweep
    applies the derivation's naming bound (`_namable_run_gate`), and both halves use the same
    image window, so the sample is drawn from candidates the sweep would accept.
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

    Everything testable before a delta exists: two unpacks and two VA range tests per
    pointer-aligned offset, over the whole buffer. The window is resolved once from *va_bits*,
    *version_hint* and *kaslr_shift*; the width can move it (39-bit arm64 links far above the
    48-bit default) as well as narrow it.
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

    The image-window test goes first: it is cheaper and far more selective than `is_kernel_va`.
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

    Each sampled offset is probed at itself and one pointer past it: the candidate gate steps one
    pointer while an entry is two, so only one of the pair can be an entry start. Each probe that
    confirms a sound run votes for its delta; the most-voted deltas are returned (ties to the
    first voted), up to ``_MAX_DELTA_HYPOTHESES``, so the caller can sweep a few and keep the
    longest run.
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
    """At most *budget* of *items*, spread evenly over the list; none if *budget* <= 0.

    Evenly rather than a prefix, because a real ``__ksymtab`` need not be near the front of the
    candidates; the sample depends only on the list, so the derived delta is deterministic.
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

    Tokens are walked in ascending physical order so that the choice among surviving hypotheses is
    the same on every run. Reaching ``_MIN_RUN`` is not sufficient: a delta that folds every entry
    onto one token validates an arbitrarily long run, so the run must also pass
    `_run_can_be_named`. A token is skipped unless token plus `_second_name_gap` is also a token;
    any run of two or more entries puts both names on token starts, so this drops only hypotheses
    whose run would stop short of two entries.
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

    A None name would not read back as a token; a None VA is one the layout could not resolve.
    Both are yielded because `_emit_symbols` skips a missing name while `_run_names` stops at it.
    An entry that will not decode ends the walk.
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

    Shared by emission, which reads the run's own span, and `_extend_by_name_order`, which needs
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

    Consulted only after `_value_gate` has failed, which is what keeps it safe: where
    ``.data..percpu`` is linked at a real kernel VA (aarch64, and x86_64 from roughly 6.14) the
    value gates normally, and reinterpreting it would republish a genuine image address as a
    section offset. ``span``, the section's size, is required because it alone separates a real
    offset from an arbitrary 32-bit residue. ``known`` is BTF's reading of the section: a
    disagreement declines that entry, an absence does not, because assembly-defined exports such
    as ``fixed_percpu_data`` have no BTF ``VAR``.
    """

    layout: str
    span: int
    known: Mapping[str, int]

    def offset_for(self, name: str, value_va: int | None) -> int | None:
        """*name*'s ``.data..percpu`` offset, or None to leave it unnamed.

        ``abs64`` stores a full ``unsigned long``, so the value is the offset; PREL32 stores
        ``sym - .`` truncated to ``s32``, so the offset is the value modulo ``_PREL32_VALUE_WRAP``.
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
    """Bind the per-CPU reading to this carve; None for a missing or degenerate span."""
    if percpu_span is None or percpu_span <= 0:
        return None
    return _PercpuDecode(layout, percpu_span, percpu_vars or _NO_PERCPU)


# ── run extension by name order ──────────────────────────────────────────────


@dataclass(frozen=True)
class _ProbedEntry:
    """One entry the run extension read: its name, and whichever value it has.

    ``value_va`` is set when the value passed `_value_gate`, ``percpu_offset`` when it failed and
    read back as a ``.data..percpu`` offset; never both. Both None is a table entry that names no
    address this carve can stand behind.
    """

    name: str
    value_va: int | None
    percpu_offset: int | None


@dataclass(frozen=True)
class _Extension:
    """What one directional walk out of a located run took, and what it cost.

    ``symbols`` holds only entries whose value the frame can express, so it can be smaller than
    ``count``; ``percpu`` holds per-CPU exports read as section offsets (empty with no span).
    ``resets`` is the running total against `_MAX_NAME_RESETS`, carried from the first walk into
    the second so that one budget covers the whole extended table.
    """

    count: int
    symbols: Mapping[str, int]
    percpu: Mapping[str, int]
    resets: int


def _unextended(
    match: _TableMatch, symbols: Mapping[str, int]
) -> tuple[_TableMatch, dict[str, int], dict[str, int]]:
    """The carve as located: no entries added, and so no per-CPU names either."""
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

    `_count_run` ends at the first entry failing `_value_gate`, and a per-CPU export fails it by
    construction, so the located run can be a fraction of the table. ``SORT(___ksymtab*+*)`` lays
    the exports down in ascending name order, so an entry just past the run whose name continues
    that order is the next export; walking both ways on that test recovers the dropped entries.

    The sort only extends, never rejects: the gate is the run's own names (`_monotone_resets`), so
    an unsorted older table attempts no extension and keeps the run as located. Every entry taken
    still passes `_name_gate` and reads back as a token; only `_value_gate` is relaxed, so far that
    an entry whose value the frame cannot express joins the extent but names nothing. That cannot
    admit the ``char *`` decoy `_value_gate` exists for, because a run is only grown here after
    winning the sweep with the gate intact. Extension runs only under a delta, since without one
    no value it took could be tested.

    Returns ``(match, symbols, percpu_symbols)``. Per-CPU names can only come from here, since no
    per-CPU export is inside the located run, and are empty when *percpu* is None.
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

    Stopping rather than skipping, because removing elements can only remove inversions, so a
    sequence with holes would look more sorted to `_monotone_resets` than it is. The ``symbols``
    mapping is no substitute: it deduplicates, and repeated names must count as resets.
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
    """A one-entry test over the searched window: a `_ProbedEntry`, or None for a non-entry.

    The entry carries a VA when the value gate accepted it, a ``.data..percpu`` offset when
    *percpu* could read the rejected value as one, and neither otherwise. *buf* is the
    `_search_window` the run was found in, addressed at *base*; callers keep the walk inside it,
    because a negative index into ``unpack_from`` would silently decode the buffer's far end.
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

    The located run's names win every collision: export names are unique, so a duplicate from an
    extension means the walk strayed, and the reading that passed the intact value gate is kept.
    `_naming_is_sufficient` is re-applied to the extended table and the extension dropped if it
    fails, so growing a table never turns a publishing carve into a declining one. Per-CPU names
    stay out of that floor: they are read without the delta and cannot vouch for it.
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

    Uses the shared `read_validated_ascii` ladder, including its ``containing_segment`` guard.
    """
    return read_validated_ascii(dump, name_phys, 512, lambda name: bool(name) and _is_token(name))


def _is_token(name: str) -> bool:
    """Whether *name* is a bare C-identifier-plus-dot token, no separators."""
    return all(c.isalnum() or c in "_." for c in name)
