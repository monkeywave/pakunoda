"""Kernel-function reads, swept bodies and text predicates for the data-symbol synthesis.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from bisect import bisect_right
from itertools import islice
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import MAX_SWEEP_BYTES
from pakunoda.core.translate import MapRegime, VirtualTranslator

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.swept_bodies import SweptBodies
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.readers import _VaReader

from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.symbol_sets import COMPLETION_TARGETS

#: Bytes read from the start of a text symbol for the code-anchored decoders.
#: The getters and per-net init functions they read are tens of bytes long;
#: 512 covers an inlined `lookup_mountpoint` in `get_mountpoint` with room to
#: spare, and a decode that does not reach a return in it reports itself
#: incomplete rather than guessing.
_FUNCTION_READ_LIMIT = 512


def _function_reader(
    symbols: Mapping[str, int],
    reshift: Callable[[int], int],
    reader: _VaReader,
) -> _KernelFunctions:
    """``name -> (code bytes, runtime VA)`` for a text symbol, or None if absent.

    A completion target is never looked up, whoever asks: the recipes name
    text symbols only, and refusing the rest structurally is what keeps this
    reader from ever consulting the kallsyms oracle for an answer it is meant
    to derive.

    The guard is by name, and only names can reach the oracle: a body read by
    address (`_KernelFunctions.at`) has its address from code or a pointer the
    dump holds, never from the symbol table, so it cannot.
    """

    def read_function(name: str) -> tuple[bytes, int] | None:
        if name in COMPLETION_TARGETS:
            return None
        link_va = symbols.get(name)
        if link_va is None:
            return None
        return read_at(reshift(link_va))

    def read_at(runtime_va: int) -> tuple[bytes, int] | None:
        code = reader.raw(runtime_va, _FUNCTION_READ_LIMIT)
        return None if not code else (code, runtime_va)

    return _KernelFunctions(
        read_function,
        reader.arch.decode_data_references,
        read_at,
        sweep_code=reader.arch.sweep_data_references,
        read_span_at=reader.raw,
    )


class _KernelFunctions:
    """Text-symbol code by name, each body read and decoded at most once per run.

    Callable like the ``read_function`` the code-anchored recipes take, and
    carries the matching memoized `decode`: the afinfo and seq_ops recipes
    name the same per-net init functions, and the log_buf, modules and mount
    hash recipes share none of the cost of decoding them again.
    """

    def __init__(
        self,
        read_code: Callable[[str], tuple[bytes, int] | None],
        decode_code: Callable[[bytes, int], DecodedFunction],
        read_code_at: Callable[[int], tuple[bytes, int] | None] | None = None,
        sweep_code: Callable[[bytes, int], DecodedFunction] | None = None,
        read_span_at: Callable[[int, int], bytes | None] | None = None,
    ) -> None:
        self._read_code = read_code
        self._decode_code = decode_code
        self._read_code_at = read_code_at
        self._sweep_code = sweep_code
        self._read_span_at = read_span_at
        # Kept apart from `_decoded` so the default decode's cache is untouched.
        self._swept: dict[tuple[int, int], DecodedFunction | None] = {}
        # One body cache, keyed by runtime VA; names only map to a VA, so a
        # body reached by name and again by address is read once.
        self._va_of: dict[str, int | None] = {}
        self._code_at: dict[int, tuple[bytes, int] | None] = {}
        self._decoded: dict[tuple[int, int], DecodedFunction] = {}

    def __call__(self, name: str) -> tuple[bytes, int] | None:
        if name not in self._va_of:
            body = self._read_code(name)
            self._va_of[name] = None if body is None else body[1]
            if body is not None and self._code_at.get(body[1]) is None:
                self._code_at[body[1]] = body
        va = self._va_of[name]
        return None if va is None else self._code_at[va]

    def at(self, va: int) -> tuple[bytes, int] | None:
        """(code bytes, *va*) of the body at runtime VA *va*, read by address.

        For a function reached through a pointer or a decoded reference rather
        than a name. None when unreadable, or when this reader was built
        without an address reader and no name has read the body yet.
        """
        if va not in self._code_at:
            if self._read_code_at is None:
                return None
            self._code_at[va] = self._read_code_at(va)
        return self._code_at[va]

    def decode(self, code: bytes, va: int) -> DecodedFunction:
        """`ArchDefinition.decode_data_references`, memoized per ``(va, len(code))``."""
        key = (va, len(code))
        if key not in self._decoded:
            self._decoded[key] = self._decode_code(code, va)
        return self._decoded[key]

    def sweep_at(self, va: int, limit: int) -> DecodedFunction | None:
        """`ArchDefinition.sweep_data_references` over *limit* bytes at runtime VA *va*.

        Opt-in and memoized per ``(va, limit)``, apart from `decode`. *limit*
        is clamped to `MAX_SWEEP_BYTES`, the decoders' own sweep cap; a caller
        that knows the next text symbol passes the body's extent. None when this reader was built
        without a sweep or a span reader, or nothing at *va* reads.
        """
        key = (va, min(limit, MAX_SWEEP_BYTES))
        if key not in self._swept:
            self._swept[key] = self._sweep_uncached(*key)
        return self._swept[key]

    def _sweep_uncached(self, va: int, limit: int) -> DecodedFunction | None:
        if self._sweep_code is None or self._read_span_at is None or limit <= 0:
            return None
        code = self._read_span_at(va, limit)
        return None if not code else self._sweep_code(code, va)


class _KernelSweptBodies:
    """The real `SweptBodies`: whole-body sweeps over a `_KernelFunctions`.

    A body runs from its start to the next known text symbol strictly above
    it, capped at `MAX_SWEEP_BYTES`; with no symbol above, the cap alone
    bounds it and the decoder's own end detection decides. The table carries
    no symbol types, so "text symbol" is every table VA the kernel text
    predicate accepts, re-shifted into the runtime frame. Name lookups resolve
    through the table like `_function_reader` and refuse completion targets
    the same way, without reading the body twice.
    """

    def __init__(
        self,
        functions: _KernelFunctions,
        symbols: Mapping[str, int],
        reshift: Callable[[int], int],
        is_text: Callable[[int], bool],
        arch: ArchDefinition,
    ) -> None:
        self._functions = functions
        self._symbols = symbols
        self._reshift = reshift
        self._is_text = is_text
        self._arch = arch
        self._text_vas: tuple[int, ...] = ()
        self._sorted_at_size = -1

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """`ArchDefinition.arg_registers` of the reader's architecture."""
        return self._arch.arg_registers

    @property
    def text_vas(self) -> tuple[int, ...]:
        """Ascending runtime VAs of the table's text symbols, aliases collapsed.

        Sorted once, and again only after the table has grown: the post-merge
        tiers share one of these and gap-fill (never overwrite) the table.
        """
        if self._sorted_at_size != len(self._symbols):
            runtime = (self._reshift(va) for va in self._symbols.values())
            self._text_vas = tuple(sorted({va for va in runtime if self._is_text(va)}))
            self._sorted_at_size = len(self._symbols)
        return self._text_vas

    def body_limit(self, va: int) -> int:
        """Bytes to sweep at runtime *va*: up to the next text VA above it, capped."""
        text_vas = self.text_vas
        following = bisect_right(text_vas, va)
        if following == len(text_vas):
            return MAX_SWEEP_BYTES
        return min(text_vas[following] - va, MAX_SWEEP_BYTES)

    def by_name(self, name: str, /) -> DecodedFunction | None:
        """The swept body of text symbol *name*; None for a completion target."""
        link_va = None if name in COMPLETION_TARGETS else self._symbols.get(name)
        return None if link_va is None else self.at(self._reshift(link_va))

    def at(self, va: int, /) -> DecodedFunction | None:
        """The swept body of the function starting at runtime *va*."""
        return self._functions.sweep_at(va, self.body_limit(va))


def _swept_bodies(
    read_function: _KernelFunctions | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    is_text: Callable[[int], bool],
    arch: ArchDefinition,
) -> SweptBodies | None:
    """The `SweptBodies` the R242 recoveries read, or None without a function reader."""
    if read_function is None or symbols is None:
        return None
    return _KernelSweptBodies(read_function, symbols, reshift, is_text, arch)


def _table_pointer_predicate(translator: VirtualTranslator) -> Callable[[int], bool]:
    """Whether a value can be a hash-table base: a non-image kernel mapping.

    `alloc_large_system_hash` returns memblock memory (the linear map) or, with
    ``hashdist``, vmalloc. The translator's live windows decide both rather
    than an address prefix, which LA57 and arm64 move. Where vmalloc bounds are
    unpublished `regime` names every non-linear, non-image kernel VA VMALLOC by
    elimination, so the predicate degrades to "kernel VA outside the image" --
    still excluding every static object, which is the confusion that matters.
    """

    def is_table_pointer(va: int) -> bool:
        if translator.in_image_window(va):
            return False
        return translator.regime(va) in (MapRegime.LINEAR, MapRegime.VMALLOC)

    return is_table_pointer


def _executable_predicate(translator: VirtualTranslator) -> Callable[[int], bool]:
    """Kernel VAs outside the linear map: image text or module/vmalloc space.

    Permissive on purpose. Identity k only asks whether a clocksource's
    ``read`` callback could be code, and on a GKI kernel that clocksource is a
    module's; a non-kernel VA or a linear-map (slab) address never is.
    """

    def is_executable(va: int) -> bool:
        # The image window, not ``regime is IMAGE``: on x86-32 the image lies
        # inside the linear window, so `regime` names every image VA LINEAR
        # (`VirtualTranslator.in_image_window`). Module space is VMALLOC.
        return translator.in_image_window(va) or translator.regime(va) is MapRegime.VMALLOC

    return is_executable


class _TextSymbolStarts:
    """Runtime VAs of the table's text symbols, as a membership test.

    Asked of at most a few dozen callbacks, so a query is de-shifted into the
    table's own frame rather than the whole table re-shifted into the runtime
    one; the link-frame value set is built on first use.
    """

    def __init__(
        self,
        symbols: Mapping[str, int],
        deshift: Callable[[int], int],
        is_text: Callable[[int], bool],
    ) -> None:
        self._symbols = symbols
        self._deshift = deshift
        self._is_text = is_text
        self._links: frozenset[int] | None = None

    def __contains__(self, va: object) -> bool:
        if not isinstance(va, int) or not self._is_text(va):
            return False
        if self._links is None:
            self._links = frozenset(self._symbols.values())
        return self._deshift(va) in self._links


#: tunable -- kernel-text symbols outside the ``__ksymtab`` exports that prove
#: a complete text-symbol tier (kallsyms, a System.map, a donor) filled the
#: table. Any such tier names tens of thousands of static functions (28,531
#: symbols on the 2.6.26 i386 floor, most of them text); a ``CONFIG_KALLSYMS=n``
#: table holds only the exports plus the handful of bounds the name-free tiers
#: place (``_text``, ``_stext``, ``_etext``). 256 sits far from both.
_TEXT_TIER_MIN_UNEXPORTED = 256


def _text_symbol_starts(
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
    is_text: Callable[[int], bool],
    ksymtab_values: Collection[int] | None,
) -> _TextSymbolStarts | None:
    """The symbol-start test for /proc/net callbacks, or None when the table cannot answer it.

    The test asks "is this callback the start of a named text symbol", which
    only a table naming *every* text symbol can answer. Under
    ``CONFIG_KALLSYMS=n`` the table is not None -- the ``__ksymtab`` carve
    supplies the exported functions -- but every static callback
    (``tcp4_seq_show``, ``unix_seq_start``) is absent from it, so the test
    refused all nine correct ``*_seq_ops`` by construction. The condition is
    the text-symbol provenance, read off the data: a ``__ksymtab`` carve ran
    (*ksymtab_values* not None) and fewer than `_TEXT_TIER_MIN_UNEXPORTED`
    kernel-text values in the table are not among its exports, so no complete
    text tier ran. Then None, which leaves in-image, non-NULL and
    in-kernel-text, exactly what the /proc/modules check
    (`seq_operations_refusal`) does without a table. With a text tier the test
    is kept, so a kallsyms, KALLSYMS_ALL=n or System.map run is unchanged.
    Without a carve (*ksymtab_values* None, as on the post-merge tier) the
    provenance is unknown and the test is kept, as before. The same object
    gates module-resident handlers that land in vmlinux
    (`ProcNetInputs.text_symbol_starts`), for the same reason.
    """
    if symbols is None:
        return None
    if ksymtab_values is not None and not _names_text_tier(
        symbols,
        frame,
        is_text,
        ksymtab_values,
    ):
        logger.debug(
            "/proc/net: the table names no text tier beyond the exports; no symbol-start test"
        )
        return None
    return _TextSymbolStarts(symbols, frame.deshift, is_text)


def _names_text_tier(
    symbols: Mapping[str, int],
    frame: _KaslrFrame,
    is_text: Callable[[int], bool],
    ksymtab_values: Collection[int],
) -> bool:
    """Whether *symbols* holds `_TEXT_TIER_MIN_UNEXPORTED` text values beyond the exports."""
    exports = frozenset(ksymtab_values)
    unexplained = (
        va for va in map(frame.reshift, symbols.values()) if va not in exports and is_text(va)
    )
    return _has_at_least(unexplained, _TEXT_TIER_MIN_UNEXPORTED)


def _has_at_least(items: Iterable[object], count: int) -> bool:
    """Whether *items* yields at least *count* (>= 1) elements, consuming no more."""
    missing = object()
    return next(islice(items, count - 1, None), missing) is not missing


def _kernel_text_predicate(
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    in_image: Callable[[int], bool],
    arch: ArchDefinition,
) -> Callable[[int], bool]:
    """``[_stext, _etext)`` when the table bounds it, else the arch text window."""
    start = None if symbols is None else symbols.get("_stext") or symbols.get("_text")
    end = None if symbols is None else symbols.get("_etext")
    if start is not None and end is not None and start < end:
        low, high = reshift(start), reshift(end)
        return lambda va: low <= va < high
    text_low, text_high = arch.kernel_text_vaddr_range
    return lambda va: in_image(va) and text_low <= va <= text_high
