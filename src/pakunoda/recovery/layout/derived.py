"""Four instances a text-only kallsyms does not name, derived from memory.

A ``CONFIG_KALLSYMS_ALL=n`` table -- every i386 image in the corpus, and the
S2 ``kallsyms_all_n`` bed -- names text only, so ``init_cred``,
``init_files``, ``kthreadd_task`` and ``init_mm`` are absent and the anchor
rules that target them, and the population rules that start from kthreadd,
have nothing to resolve. Three of the four addresses are nonetheless written
into ``init_task`` and are read out of its own words (rules C, D, E'); the
fourth, ``init_mm``, is found from the data side (rule F). Each is the unique
survivor of one structural rule, measured on four real beds (2026-10-19):

``init_cred`` (rule C). ``real_cred`` and ``cred`` are adjacent, declared
before ``comm``, and both initialised to ``&init_cred``, so the candidates are
adjacent equal non-zero in-image pointers below ``comm`` that do not point
into ``init_task`` itself. Two survive on every cred-era bed: that pair, and
``thread_node``, whose two words are ``&init_signals.thread_head`` (a
one-element list). The pointee's first word
separates them: ``cred.usage`` is a counter (it read 4 on all three beds)
while ``thread_head``'s first word points back into ``init_task``. A pre-cred
kernel (2.6.26) has no pair at all, and is refused as such.

kthreadd (rule D). ``init_task.tasks`` is a live list whose third node is
kthreadd (``init_task`` -> pid 1 -> kthreadd). Among the list heads whose two
words both point at slab (kernel VAs outside the image), the one whose second
hop lands on a task reading ``"kthreadd"`` at ``comm``, with that node's
``prev`` linking back to the first hop, is unique on 2.6.26 (+212), Debian 10
4.19 i686 (+748) and S2 6.8 x86_64 (+2256, out of 143 slab pairs). The hops
read slab, so they need Tier B; through Tier A every hop is unreadable and the
rule refuses rather than guesses.

``init_files`` (rule E'). ``files_struct`` embeds its first ``fdtable``
right after the ``fdt`` pointer, so ``init_files`` reads ``fdt == &fdtab``,
``fdtab.max_fds == NR_OPEN_DEFAULT == BITS_PER_LONG`` and ``fdtab.fd`` pointing
a little way further in (``&fd_array``). Of the in-image words of
``init_task``, exactly one pointee carries that signature within its first 64
bytes on every bed: ``task_struct.files`` at +732/+1208/+3080/+1456, with
``fdt`` at +4/+20/+32/+20.

``init_mm`` (rule F) cannot be read from ``init_task``: ``active_mm`` is NULL
or a borrowed user mm at capture on all four beds. It is found from the data
side instead. Its static initialiser sets ``pgd = swapper_pg_dir`` and
``setup_arch`` sets ``end_code = _etext`` at boot, so the one pointer-aligned
data word equal to the page-table root with ``_etext`` among the 64 words
from it is ``init_mm.pgd`` (the ``_etext`` test drops x86_64's ``tboot_mm``,
whose static initialiser also sets ``pgd = swapper_pg_dir`` but not
``end_code``). The base is some word before it, and every member ahead of
``pgd`` is NULL or small at capture, so the candidates stop at the first
kernel VA below the hit. Code names ``&init_mm`` far more often than any interior word:
a vote over the text picks the base (measured 26/2, 34/2, 48/2 and 35/10, the
10 being a neighbouring static the zero-prefix test already rejects). The root
it matches is the one the walker settled: a named one, one read from a named
``init_mm``, or -- with neither name -- the one page-aligned word among
`init_mm_pgd_shaped_words` that walks ``init_task`` (with the names hidden,
one root walks on S2 6.8 x86_64 and Debian 10 4.19 i686, 2026-11-05).

Every derivation is gap-only and every non-unique count is a refusal.
"""

from __future__ import annotations

import struct
import time
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple, Protocol

from pakunoda.arch.data_refs import no_decoder
from pakunoda.core.layout_claims import TASK_COMM_LEN
from pakunoda.recovery._scan import find_all
from pakunoda.recovery.layout.anchors import AnchorArch, _string_hits, instance_window
from pakunoda.recovery.layout.bodies import text_bounds as _text_bounds
from pakunoda.recovery.layout.reads import canonical_pointer
from pakunoda.recovery.layout.rules import IDLE_COMM_SPELLINGS

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.layout.anchors import Window
    from pakunoda.recovery.module_symbols import WordReads

DERIVED_SOURCE = "derived"

#: The comm the second hop must read, NUL included so a longer name never matches.
KTHREADD_COMM = b"kthreadd\x00"

# Every count refusal ends "found {found} <unit>"; ``found`` is `_found_tail`'s
# "{n} ({where}) of {considered}".
INIT_CRED_PREFIX = "init_cred: not in kallsyms and"
KTHREADD_PREFIX = "kthreadd: kthreadd_task not in kallsyms and"
NO_INIT_TASK_REFUSAL = "{prefix} init_task is not in kallsyms to derive it from"
INIT_CRED_REFUSAL = (
    INIT_CRED_PREFIX + " expected 1 adjacent equal in-image pointer pair in init_task below "
    "comm at +{comm:#x} whose pointee opens with a counter, found {found} pair(s) "
    "({candidates}){hint}"
)
INIT_CRED_COMM_REFUSAL = (
    INIT_CRED_PREFIX + " init_task's comm is not pinned (found {found} idle comm hit(s): "
    "{where}), so the real_cred/cred pair, declared just before comm, has no upper bound"
)
PRE_CRED_HINT = "; pre-cred kernel (< 2.6.29)?"
KTHREADD_COMM_REFUSAL = (
    KTHREADD_PREFIX + " expected 1 NUL-terminated idle comm ({spellings}) in init_task, "
    "found {found} ({where})"
)
KTHREADD_REFUSAL = (
    KTHREADD_PREFIX + ' expected 1 live list_head in init_task whose second hop reads "kthreadd" '
    "with a verified back-link, found {found} live list_head(s){hint}"
)
UNREADABLE_HINT = "; no candidate hop was readable"
INIT_FILES_PREFIX = "init_files: not in kallsyms and"
INIT_FILES_REFUSAL = (
    INIT_FILES_PREFIX + " expected 1 in-image pointer in init_task whose pointee holds the "
    "fdt -> fdtab signature (fdt == &fdtab, max_fds == BITS_PER_LONG, fd interior), "
    "found {found} in-image pointer(s)"
)
INIT_MM_PREFIX = "init_mm: not in kallsyms and"
INIT_MM_NO_DTB_REFUSAL = (
    INIT_MM_PREFIX + " the page-table root is not known: kallsyms (vmcoreinfo adoptions "
    "included) names no swapper_pg_dir or arch spelling, and the walker derived none "
    "(its reason is the walker report's)"
)
INIT_MM_NO_TEXT_REFUSAL = INIT_MM_PREFIX + " _stext/_text or _etext is not in kallsyms"
INIT_MM_HIT_REFUSAL = (
    INIT_MM_PREFIX + " expected 1 pointer-aligned data word == &swapper_pg_dir ({dtb:#x}) "
    "after _etext with _etext among its 64 words, found {found} hit(s)"
)
INIT_MM_BASE_REFUSAL = (
    INIT_MM_PREFIX + " no in-image base candidate before the pgd word at {hit:#x} "
    "(the word before it is a kernel VA or unreadable)"
)
INIT_MM_VOTE_REFUSAL = (
    INIT_MM_PREFIX + " expected a unique base with >= {min_votes} code references and the "
    "runner-up at most half, found best {best} ({best_va}) vs second {second} ({second_va}) "
    "by {method}"
)

#: How far past ``_etext`` the data scan for the pgd word reaches.
DATA_SCAN_CAP = 64 * 1024 * 1024
#: The most bytes one `ImageSpan.raw` call is asked for (Tier A's own bound).
CHUNK_BYTES = 64 * 1024
#: Words from the pgd hit that must hold ``_etext`` (``init_mm.end_code``).
END_CODE_WORDS = 64
#: Most words a base may sit below ``pgd`` (``pgd`` is never the first member).
MAX_PGD_WORDS = 48
#: Fewest code references the winning base needs; the runner-up gets at most half.
MIN_VOTES = 8
#: What ``fdtab`` may lie past ``files_struct``'s start; ``fd`` lies within this of ``fdt``.
FDT_REACH = 64
FD_ARRAY_REACH = 2048
#: The stop reason of an architecture without a decoder, as `no_decoder` spells it.
NO_DECODER_PREFIX = no_decoder("").stop_reason


class DerivationArch(AnchorArch, Protocol):
    """The anchor view plus rule F's: a word's `struct` format and a decoder sweep."""

    @property
    def pointer_format(self) -> str: ...

    def sweep_data_references(self, code: bytes, va: int) -> DecodedFunction: ...


class ImageSpan(Protocol):
    """Kernel-image reads by runtime VA (Tier A's `ImageReads` satisfies it).

    "In image" means `phys` places the VA.
    """

    @property
    def window(self) -> tuple[int, int]: ...

    def raw(self, va: int, length: int, /) -> bytes | None: ...

    def word(self, va: int, /) -> int | None: ...

    def phys(self, va: int, /) -> int | None: ...


@dataclass(frozen=True)
class Derivation:
    """One derived address and the single replayable line that found it.

    ``seconds`` is the wall time of a costly step (rule F's text vote), kept
    out of ``evidence`` so the evidence line stays stable across runs.
    """

    name: str
    address: int
    evidence: str
    seconds: float | None = None


@dataclass(frozen=True)
class DerivedInstances:
    """``names`` feeds the anchor/population ``derived=``; ``kthreadd`` feeds ``kthreadd=``."""

    names: Mapping[str, int]
    kthreadd: int | None
    records: tuple[Derivation, ...]
    refusals: tuple[str, ...]


@dataclass(frozen=True)
class _Hop:
    """One live list_head followed two nodes on; ``task`` is set only when it is kthreadd."""

    offset: int
    readable: bool
    task: int | None = None
    evidence: str = ""


def _plus(offsets: Iterable[int]) -> list[str]:
    return [f"+{offset:#x}" for offset in offsets]


def _offsets(offsets: Iterable[int]) -> str:
    return ", ".join(_plus(offsets)) or "none"


def _found_tail(where: Sequence[str], considered: int) -> str:
    """``"{n} ({where}) of {considered}"``: the tail every count refusal shares."""
    return f"{len(where)} ({', '.join(where) or 'none'}) of {considered}"


def _placed_words(window: Window, image: ImageSpan) -> frozenset[int]:
    """The window's word values the image places: "in image", asked once per window."""
    return frozenset(value for value in window.words.values() if image.phys(value) is not None)


# --------------------------------------------------------------------------
# comm: the anchor that tells the kthreadd rule where a task's name lives
# --------------------------------------------------------------------------


def _comm_pinned(window: Window) -> tuple[int | None, tuple[int, ...]]:
    """The one offset where ``init_task`` reads an idle comm NUL-terminated, and every hit.

    The same offset is ``comm`` in every task, which is what lets the kthreadd
    rule read a slab task's name without knowing ``task_struct``'s layout.
    The offset is None unless exactly one hit was found.
    """
    hits = tuple(sorted(hit.offset for hit in _string_hits(window, IDLE_COMM_SPELLINGS)))
    return (hits[0] if len(hits) == 1 else None), hits


# --------------------------------------------------------------------------
# rule C: init_cred
# --------------------------------------------------------------------------


def _in_image_words(
    window: Window, arch: DerivationArch, placed: frozenset[int]
) -> tuple[tuple[int, int], ...]:
    """``(offset, value)`` for non-zero in-image words pointing outside the window."""
    return tuple(
        (offset, value)
        for offset, value in window.words.items()
        if value
        and arch.is_kernel_va(value)
        and value in placed
        and value != window.base
        and not window.contains(value)
    )


def _equal_in_image_pairs(
    window: Window, arch: DerivationArch, placed: frozenset[int]
) -> tuple[tuple[int, int], ...]:
    """``(offset, value)``: adjacent equal non-zero in-image words pointing outside the window."""
    return tuple(
        (offset, value)
        for offset, value in _in_image_words(window, arch, placed)
        if window.word(offset + window.pointer_size) == value
    )


def _counter_word(reads: WordReads, arch: DerivationArch, va: int) -> int | None:
    """The pointee's first word when it reads and is not a kernel VA (a counter), else None."""
    first = reads.word(va)
    if first is None or arch.is_kernel_va(first):
        return None
    return first


def _cred_refusal(comm: int, pairs: tuple[tuple[int, int], ...], survivors: tuple[int, ...]) -> str:
    return INIT_CRED_REFUSAL.format(
        comm=comm,
        found=_found_tail(_plus(survivors), len(pairs)),
        candidates=_offsets(offset for offset, _ in pairs),
        hint=PRE_CRED_HINT if not pairs else "",
    )


def derive_init_cred(
    window: Window, *, arch: DerivationArch, placed: frozenset[int], reads: WordReads
) -> Derivation | str:
    """``&init_cred``: the one ``(real_cred, cred)``-shaped pair below ``comm`` whose pointee
    opens with a counter.

    ``real_cred`` and ``cred`` are declared just before ``comm`` on every
    kernel that has creds (the order `order.TASK_STRUCT_DECLARATION_ORDER`
    pins), so only pairs below ``comm`` count. The bound is load-bearing: a
    text-only table names nothing after ``init_task``, the window runs to the
    16 KiB cap, and on S2 6.8 five pairs past ``sizeof(task_struct)`` (from the
    statics that follow in ``.data``) survived beside the true +0xba8.
    ``thread_node`` is the in-struct decoy: its pointee opens with a pointer.
    """
    comm, hits = _comm_pinned(window)
    if comm is None:
        return INIT_CRED_COMM_REFUSAL.format(found=len(hits), where=_offsets(hits))
    pairs = tuple(p for p in _equal_in_image_pairs(window, arch, placed) if p[0] < comm)
    survivors = [
        (offset, value, first)
        for offset, value in pairs
        if (first := _counter_word(reads, arch, value)) is not None
    ]
    if len(survivors) != 1:
        return _cred_refusal(comm, pairs, tuple(offset for offset, _, _ in survivors))
    offset, value, first = survivors[0]
    evidence = (
        f"{window.instance}+{offset:#x}/+{offset + window.pointer_size:#x} == {value:#x} "
        f"(adjacent equal in-image pointers below comm at +{comm:#x}; "
        f"pointee word 0 = {first}, a counter)"
    )
    return Derivation("init_cred", value, evidence)


# --------------------------------------------------------------------------
# rule D: kthreadd
# --------------------------------------------------------------------------


def _live_list_offsets(
    window: Window, arch: DerivationArch, placed: frozenset[int]
) -> tuple[int, ...]:
    """Offsets whose two words both point at slab: kernel VAs outside the image."""

    def off_image(value: int | None) -> bool:
        return value is not None and arch.is_kernel_va(value) and value not in placed

    size = window.pointer_size
    return tuple(
        offset
        for offset, value in window.words.items()
        if off_image(value) and off_image(window.word(offset + size))
    )


def _read_ptr(reads: WordReads, arch: DerivationArch, va: int) -> int | None:
    value = reads.ptr(va)
    return None if value is None else canonical_pointer(arch, value)


def _follow(window: Window, offset: int, comm: int, arch: DerivationArch, reads: WordReads) -> _Hop:
    """Two hops from ``init_task+offset``; kthreadd when its back-link and comm both hold.

    The back-link is a word already on the page the hop read; the comm read
    is spent only on a hop whose ring closes.
    """
    first = window.words[offset]
    second = _read_ptr(reads, arch, first)
    if second is None:
        return _Hop(offset, readable=False)
    if _read_ptr(reads, arch, second + window.pointer_size) != first:
        return _Hop(offset, readable=True)
    task = second - offset
    if not (reads.raw(task + comm, TASK_COMM_LEN) or b"").startswith(KTHREADD_COMM):
        return _Hop(offset, readable=True)
    evidence = (
        f"{window.instance}+{offset:#x} -> {first:#x} -> {second:#x}: task {task:#x} reads "
        f'"kthreadd" at +{comm:#x} and its prev == {first:#x}'
    )
    return _Hop(offset, readable=True, task=task, evidence=evidence)


def _kthreadd_refusal(survivors: list[_Hop], hops: tuple[_Hop, ...]) -> str:
    unreadable = bool(hops) and not any(hop.readable for hop in hops)
    return KTHREADD_REFUSAL.format(
        found=_found_tail(_plus(hop.offset for hop in survivors), len(hops)),
        hint=UNREADABLE_HINT if unreadable else "",
    )


def _comm_refusal(hits: tuple[int, ...]) -> str:
    return KTHREADD_COMM_REFUSAL.format(
        spellings=", ".join(f'"{text}"' for text in IDLE_COMM_SPELLINGS),
        found=len(hits),
        where=_offsets(hits),
    )


def derive_kthreadd(
    window: Window, *, arch: DerivationArch, placed: frozenset[int], reads: WordReads
) -> Derivation | str:
    """kthreadd's ``task_struct`` as the third node of the one live ring that reaches it."""
    comm, hits = _comm_pinned(window)
    if comm is None:
        return _comm_refusal(hits)
    hops = tuple(
        _follow(window, offset, comm, arch, reads)
        for offset in _live_list_offsets(window, arch, placed)
    )
    survivors = [hop for hop in hops if hop.task is not None]
    if len(survivors) != 1:
        return _kthreadd_refusal(survivors, hops)
    hop = survivors[0]
    assert hop.task is not None  # survivors are exactly the hops that found a task
    return Derivation("kthreadd", hop.task, f"{hop.evidence} (1 of {len(hops)} live list_heads)")


# --------------------------------------------------------------------------
# rule E': init_files
# --------------------------------------------------------------------------


def _word_in(arch: DerivationArch, data: bytes, offset: int) -> int | None:
    """The unsigned pointer-sized word at ``offset`` in ``data``, or None past its end."""
    if offset < 0 or offset + arch.pointer_size > len(data):
        return None
    return int(struct.unpack_from(arch.pointer_format, data, offset)[0])


def _pointer_in(arch: DerivationArch, data: bytes, offset: int) -> int | None:
    """What ``_read_ptr`` returns for the word at ``offset``: NULL as 0, a non-kernel VA as None."""
    word = _word_in(arch, data, offset)
    if word is None:
        return None
    if word == 0:
        return 0
    value = arch.mask_pointer(word)
    return canonical_pointer(arch, value) if arch.is_kernel_va(value) else None


def _u32_in(arch: DerivationArch, data: bytes, offset: int) -> int | None:
    """The unsigned 32-bit value at ``offset``, in the byte order `pointer_format` opens with."""
    if offset < 0 or offset + 4 > len(data):
        return None
    return int(struct.unpack_from(f"{arch.pointer_format[0]}I", data, offset)[0])


def _fdtab_offset(reads: WordReads, arch: DerivationArch, pointee: int) -> int | None:
    """The first ``fdt`` offset (within `FDT_REACH`) where *pointee* reads files_struct's signature.

    ``fdt`` points at the very next word (the embedded ``fdtab``), whose
    ``max_fds`` is ``NR_OPEN_DEFAULT`` (``BITS_PER_LONG``) and whose ``fd``
    points a little way into the same object (``&fd_array``). One read
    covers every candidate ``fdt`` and the two words after it.
    """
    size = arch.pointer_size
    data = reads.raw(pointee, FDT_REACH + 3 * size) or b""
    for delta in range(0, FDT_REACH + 1, size):
        fdt = pointee + delta
        if _pointer_in(arch, data, delta) != fdt + size:
            continue
        if _u32_in(arch, data, delta + size) != 8 * size:
            continue
        fd = _pointer_in(arch, data, delta + 2 * size)
        if fd is not None and fdt < fd < fdt + FD_ARRAY_REACH:
            return delta
    return None


def derive_init_files(
    window: Window, *, arch: DerivationArch, placed: frozenset[int], reads: WordReads
) -> Derivation | str:
    """``&init_files``: the one in-image pointee of ``init_task`` that reads ``fdt -> fdtab``.

    No ``comm`` bound applies: ``files`` is declared after ``comm`` (``comm,
    fs, files, nsproxy``). Uniqueness was measured over the full 16 KiB window
    a text-only table yields, including the statics past ``init_task``: 1
    survivor of 145 in-image pointers on S2 6.8.
    """
    candidates = _in_image_words(window, arch, placed)
    survivors = [
        (offset, value, delta)
        for offset, value in candidates
        if (delta := _fdtab_offset(reads, arch, value)) is not None
    ]
    if len(survivors) != 1:
        where = _plus(offset for offset, _, _ in survivors)
        return INIT_FILES_REFUSAL.format(found=_found_tail(where, len(candidates)))
    offset, value, delta = survivors[0]
    evidence = (
        f"{window.instance}+{offset:#x} == {value:#x}: fdt at +{delta:#x} points at the next "
        f"word, max_fds == {8 * arch.pointer_size}, fd interior "
        f"(1 of {len(candidates)} in-image pointers)"
    )
    return Derivation("init_files", value, evidence)


# --------------------------------------------------------------------------
# rule F: init_mm from the data side
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Votes:
    """Code references per base candidate, and how they were counted."""

    counts: Mapping[int, int]
    method: str


@dataclass(frozen=True)
class _Span:
    """Image bytes read once from ``start``; `_span_word` answers only inside them."""

    start: int
    data: bytes


def _read_span(image: ImageSpan, start: int, stop: int) -> bytes:
    """``[start, stop)`` in `CHUNK_BYTES` reads, ending at the first short or failed read."""
    chunks: list[bytes] = []
    for va in range(start, stop, CHUNK_BYTES):
        want = min(CHUNK_BYTES, stop - va)
        chunk = image.raw(va, want)
        if chunk is None:
            break
        chunks.append(chunk)
        if len(chunk) < want:
            break
    return b"".join(chunks)


def _data_span(image: ImageSpan, etext: int) -> _Span:
    """The data side: from ``_etext`` to `DATA_SCAN_CAP` or the image window's end."""
    return _Span(etext, _read_span(image, etext, min(etext + DATA_SCAN_CAP, image.window[1] + 1)))


def _span_word(span: _Span, arch: DerivationArch, va: int) -> int | None:
    return _word_in(arch, span.data, va - span.start)


def _word_hits(arch: DerivationArch, data: bytes, start: int, value: int) -> tuple[int, ...]:
    """Pointer-aligned VAs in ``data`` (read from ``start``) whose word equals ``value``."""
    needle = struct.pack(arch.pointer_format, value)
    return tuple(
        start + position
        for position in find_all(data, needle)
        if (start + position) % arch.pointer_size == 0
    )


def _end_code_slot(span: _Span, arch: DerivationArch, hit: int, etext: int) -> int | None:
    """The VA of the first of the `END_CODE_WORDS` words from ``hit`` that equals ``_etext``."""
    for index in range(END_CODE_WORDS):
        va = hit + index * arch.pointer_size
        if _span_word(span, arch, va) == etext:
            return va
    return None


def _pgd_hits(
    span: _Span, arch: DerivationArch, dtb: int, etext: int
) -> tuple[tuple[int, ...], list[tuple[int, int]]]:
    """Every data word equal to ``dtb`` past ``_etext``, and those with an ``end_code`` slot."""
    hits = _word_hits(arch, span.data, span.start, dtb)
    kept = [(hit, slot) for hit in hits if (slot := _end_code_slot(span, arch, hit, etext))]
    return hits, kept


def init_mm_pgd_shaped_words(
    *, arch: DerivationArch, symbols: Mapping[str, int], image: ImageSpan
) -> tuple[int, ...]:
    """Distinct in-image words up to `END_CODE_WORDS` words before an ``_etext`` data word.

    Rule F's shape before the root is known: ``init_mm.pgd`` holds the root
    and ``init_mm.end_code`` (``_etext``) sits within `END_CODE_WORDS` words
    after it, so the root is one of these values. This side knows nothing of
    page tables: the walker (`reads.walker_reads_for`) keeps the page-aligned
    ones that reproduce ``init_task``'s mapping and believes only a unique one.
    Empty without text bounds. Order of first appearance, so a refusal replays.
    """
    text = _text_bounds(symbols)
    if text is None:
        return ()
    etext = text[1]
    span = _data_span(image, etext)
    found: dict[int, None] = {}
    for slot in _word_hits(arch, span.data, span.start, etext):
        for index in range(1, END_CODE_WORDS):
            value = _span_word(span, arch, slot - index * arch.pointer_size)
            if value is not None and image.phys(value) is not None:
                found.setdefault(value)
    return tuple(found)


def _base_candidates(
    span: _Span, image: ImageSpan, arch: DerivationArch, hit: int
) -> tuple[int, ...]:
    """Bases ``hit - k*ps`` (k = 1..48) with no kernel VA between base and the pgd word."""
    bases: list[int] = []
    for k in range(1, MAX_PGD_WORDS + 1):
        base = hit - k * arch.pointer_size
        value = _span_word(span, arch, base)
        if value is None or arch.is_kernel_va(value) or image.phys(base) is None:
            break
        bases.append(base)
    return tuple(bases)


def _body_starts(symbols: Mapping[str, int], stext: int, etext: int) -> list[int]:
    """Every distinct kallsyms address in ``[stext, etext)``, then ``etext`` to close the last."""
    return sorted({va for va in symbols.values() if stext <= va < etext}) + [etext]


def _decoder_votes(
    arch: DerivationArch, text: _Span, starts: list[int], bases: frozenset[int]
) -> _Votes | None:
    """Data references to each base over every text body; None when *arch* has no decoder."""
    counts: Counter[int] = Counter()
    bodies = 0
    for start, stop in zip(starts, starts[1:], strict=False):
        offset = start - text.start
        code = text.data[offset : offset + min(stop - start, CHUNK_BYTES)]
        if not code:
            continue
        swept = arch.sweep_data_references(code, start)
        if swept.stop_reason.startswith(NO_DECODER_PREFIX):
            return None
        bodies += 1
        counts.update(ref.target for ref in swept.refs if ref.target in bases)
    return _Votes(counts, f"decoder sweep over {bodies} bodies")


def _immediate_votes(arch: DerivationArch, text: bytes, bases: frozenset[int]) -> _Votes:
    """Pointer-sized immediates equal to each base in the text bytes (no decoder needed)."""
    counts = Counter({base: text.count(struct.pack(arch.pointer_format, base)) for base in bases})
    return _Votes(counts, f"immediate count over {len(text)} text bytes")


def _vote(
    image: ImageSpan,
    arch: DerivationArch,
    symbols: Mapping[str, int],
    text: tuple[int, int],
    bases: frozenset[int],
) -> _Votes:
    """The decoder vote over ``[_stext, _etext)``, read once; immediates without a decoder."""
    stext, etext = text
    code = _Span(stext, _read_span(image, stext, etext))
    decoded = _decoder_votes(arch, code, _body_starts(symbols, stext, etext), bases)
    return decoded if decoded is not None else _immediate_votes(arch, code.data, bases)


def _ranked(votes: _Votes, bases: tuple[int, ...]) -> list[tuple[int, int]]:
    """``(count, base)`` best first; a missing runner-up reads as ``(0, 0)``."""
    ranked = sorted(((votes.counts.get(base, 0), base) for base in bases), reverse=True)
    return ranked + [(0, 0)] * (2 - len(ranked))


def _hit_refusal(dtb: int, hits: tuple[int, ...], kept: list[tuple[int, int]]) -> str:
    where = [f"{hit:#x}" for hit, _ in kept]
    return INIT_MM_HIT_REFUSAL.format(dtb=dtb, found=_found_tail(where, len(hits)))


def _mm_verdict(
    votes: _Votes, bases: tuple[int, ...], hit: int, slot: int, seconds: float
) -> Derivation | str:
    """Accept the unique maximum at `MIN_VOTES` or more with the runner-up at most half."""
    (best, base), (second, runner) = _ranked(votes, bases)[:2]
    if best < MIN_VOTES or second * 2 > best:
        return INIT_MM_VOTE_REFUSAL.format(
            min_votes=MIN_VOTES,
            best=best,
            best_va=f"{base:#x}",
            second=second,
            second_va=f"{runner:#x}",
            method=votes.method,
        )
    evidence = (
        f"init_mm = {base:#x}: pgd word at +{hit - base:#x} equals &swapper_pg_dir, "
        f"end_code == _etext at +{slot - base:#x}, {best} code references to the base vs "
        f"{second} to the runner-up ({votes.method})"
    )
    return Derivation("init_mm", base, evidence, seconds)


def derive_init_mm(
    *,
    arch: DerivationArch,
    symbols: Mapping[str, int],
    image: ImageSpan,
    dtb_va: int | None,
) -> Derivation | str:
    """``&init_mm``: the base before the one ``pgd == swapper_pg_dir`` word that code names most."""
    text = _text_bounds(symbols)
    if dtb_va is None:
        return INIT_MM_NO_DTB_REFUSAL
    if text is None:
        return INIT_MM_NO_TEXT_REFUSAL
    data = _data_span(image, text[1])
    hits, kept = _pgd_hits(data, arch, dtb_va, text[1])
    if len(kept) != 1:
        return _hit_refusal(dtb_va, hits, kept)
    hit, slot = kept[0]
    bases = _base_candidates(data, image, arch, hit)
    if not bases:
        return INIT_MM_BASE_REFUSAL.format(hit=hit)
    started = time.monotonic()
    votes = _vote(image, arch, symbols, text, frozenset(bases))
    return _mm_verdict(votes, bases, hit, slot, time.monotonic() - started)


# --------------------------------------------------------------------------
# the gap-only entry point
# --------------------------------------------------------------------------


class _TaskRule(NamedTuple):
    """One ``init_task``-read rule: what it derives, the kallsyms name that makes it a gap."""

    name: str
    kallsyms_key: str
    derive: Callable[..., Derivation | str]
    prefix: str


_TASK_RULES = (
    _TaskRule("init_cred", "init_cred", derive_init_cred, INIT_CRED_PREFIX),
    _TaskRule("init_files", "init_files", derive_init_files, INIT_FILES_PREFIX),
    _TaskRule("kthreadd", "kthreadd_task", derive_kthreadd, KTHREADD_PREFIX),
)
#: The kallsyms names a derivation fills: a task rule whose name is its own kallsyms
#: key (kthreadd's address feeds ``kthreadd=`` instead), then rule F's ``init_mm``.
NAMED_DERIVATIONS = (
    *(rule.name for rule in _TASK_RULES if rule.name == rule.kallsyms_key),
    "init_mm",
)


def _task_derivations(
    reads: WordReads,
    arch: DerivationArch,
    symbols: Mapping[str, int],
    image: ImageSpan,
) -> tuple[Derivation | str, ...]:
    """The ``init_task``-read gaps, each derived, or all refused when ``init_task`` is unnamed."""
    gaps = tuple(rule for rule in _TASK_RULES if rule.kallsyms_key not in symbols)
    if not gaps:
        return ()
    if "init_task" not in symbols:
        return tuple(NO_INIT_TASK_REFUSAL.format(prefix=rule.prefix) for rule in gaps)
    window = instance_window(reads, arch, symbols, "init_task", "task_struct", symbols["init_task"])
    placed = _placed_words(window, image)
    return tuple(rule.derive(window, arch=arch, reads=reads, placed=placed) for rule in gaps)


def _collect(results: tuple[Derivation | str, ...]) -> DerivedInstances:
    records = tuple(result for result in results if isinstance(result, Derivation))
    refusals = tuple(result for result in results if isinstance(result, str))
    names = {r.name: r.address for r in records if r.name in NAMED_DERIVATIONS}
    kthreadd = next((r.address for r in records if r.name == "kthreadd"), None)
    return DerivedInstances(names, kthreadd, records, refusals)


def derive_instances(
    *,
    reads: WordReads,
    arch: DerivationArch,
    symbols: Mapping[str, int],
    image: ImageSpan,
    dtb_va: int | None,
) -> DerivedInstances:
    """``init_cred``, ``init_files``, kthreadd and ``init_mm``, each only when kallsyms lacks it.

    ``init_task`` is read exactly as the anchor solver reads it
    (`instance_window`), so the task rules see the window the anchors pinned
    ``comm`` and the list heads in; ``init_mm`` needs no ``init_task`` at all.
    ``dtb_va`` is the page-table root the caller settled (named or
    walker-derived); None refuses ``init_mm``, with no lookup of its own.
    """
    results = _task_derivations(reads, arch, symbols, image)
    if "init_mm" not in symbols:
        results += (derive_init_mm(arch=arch, symbols=symbols, image=image, dtb_va=dtb_va),)
    return _collect(results)
