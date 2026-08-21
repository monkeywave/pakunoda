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
- ULEB128 name lengths for kernel 6.6+
- Uses join() not string concatenation (O(n) not O(n^2))
- Passes arch endianness to token_index validation
"""

from __future__ import annotations

import logging
import re as _re
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    KALLSYMS_TOKEN_COUNT,
    KALLSYMS_TOKEN_INDEX_SIZE,
    VOL3_REQUIRED_SYMBOLS,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.symbol_invariants import is_plausible_relative_base
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.base import Scanner, has_min_metadata_value

logger = logging.getLogger(__name__)

#: Which of the two address frames a decoded symbol table is expressed in.
#: A base read out of memory was written by the boot-time relocation, so its
#: addresses are where the kernel actually ran. A base taken from a link-time
#: constant yields addresses that are already de-shifted. Volatility wants the
#: link frame either way, so both are usable -- but only the runtime frame lets
#: a KASLR shift be measured, and reporting one for the other is a lie.
BaseFrame = Literal["runtime", "link"]


@dataclass(frozen=True)
class ResolvedBase:
    """How a kallsyms address table's base was obtained, and in which frame.

    `value` is None for absolute address tables, which carry no separate base.
    """

    value: int | None
    strategy: str
    frame: BaseFrame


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


#: One memoised `_try_decode_symbols` result, or None for a table that did not
#: decode. Caching the whole result is what lets a cache hit report its own base
#: -- the earlier attribute-based version returned before the reset that cleared
#: it, so a hit carried whatever the previous table had left behind.
_DecodeCache = dict[int, "DecodedTable | None"]


# Known kernel symbol names for validation
_KNOWN_KERNEL_SYMBOLS = frozenset({
    "startup_64", "_start", "start_kernel", "__init_begin",
    "kallsyms_token_table", "kallsyms_num_syms",
    "init_task", "swapper_pg_dir", "linux_banner",
    "_text", "_stext", "_etext",
})

# Kernel virtual address lower bounds per pointer size, used for absolute
# address format detection when no arch is available.  These are
# conservative: any kernel VA should be above these thresholds.
# When an ArchDefinition is available, prefer arch.kernel_text_vaddr_range.
_KERNEL_VA_MIN_64 = 0xFFFF_0000_0000_0000
_KERNEL_VA_MIN_32 = 0xC000_0000

# Lookup table for fast printable ASCII validation (bytes.translate).
# Non-printable bytes (outside 0x20–0x7E) are mapped to None (deleted).
# If translate(data) is shorter than data, non-printable bytes were found.
_NON_PRINTABLE = bytes(
    b for b in range(256) if b < 32 or b > 126
)

# Markers validation bounds (per 256-symbol block)
_MIN_MARKER_DIFF = 0x100       # min compressed names per 256 symbols
_MAX_MARKER_DIFF = 0x10_0000   # max compressed names per 256 symbols
_MAX_MARKER_VALUE = 100_000_000
_MIN_NUM_SYMS_SCAN = 10_000    # min symbols for forward scan validation
_MAX_RELATIVE_OFFSET = 0x1000_0000  # 256 MB

# Internal upper bound on the length of a single token in
# kallsyms_token_table.  Real kernel tokens are typically 1–6 bytes but
# can reach ~20 bytes for long compound-literal fragments.  Keep this
# well above config.token_max_length (12) — that config value is used
# for other validation paths where tighter limits make sense.
_MAX_TOKEN_BYTE_LEN: int = 31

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

# Kernel-sized num_symbols sanity gate (analogue of KERNEL_BTF_MIN_TOTAL_SIZE).
# Production Linux kernels export 80k–300k symbols via kallsyms; anything
# meaningfully below 10k is almost certainly a false positive (partial
# decode, eBPF program BTF table, fragment in page cache, etc.).  Used to
# gate the early-exit in _scan() so that a low-quality candidate inside a
# banner radius cannot suppress the broader fallback search — the exact
# bug class that bit BTFScanner on ARM64 Ubuntu.
_MIN_KERNEL_NUM_SYMBOLS = 10_000

# Graduated radius search around each hint (banner or BTF). Banner, BTF,
# and kallsyms all live in .rodata — typically within single-digit MB
# of each other — but on ARM64 the canonical .rodata copy may be far
# from non-canonical banner copies (printk ringbuffer, page cache), so
# we widen progressively until a kernel-sized table appears.
_HINT_RADII: list[int] = [
    4 * 1024 * 1024,    # 4 MB  — typical .rodata span
    16 * 1024 * 1024,   # 16 MB — generous .rodata + padding
    64 * 1024 * 1024,   # 64 MB — wide .rodata + adjacent init/kallsyms
]


def _has_kernel_sized_kallsyms(results: list[ScanResult]) -> bool:
    """True if any result decoded at least _MIN_KERNEL_NUM_SYMBOLS symbols."""
    return has_min_metadata_value(results, "num_symbols", _MIN_KERNEL_NUM_SYMBOLS)


def _kernel_va_min(arch: ArchDefinition) -> int:
    """Return the minimum valid kernel VA for the given architecture."""
    return arch.kernel_text_vaddr_range[0]


def _all_ones(pointer_size: int) -> int:
    """Return the all-ones value for the given pointer size (implausible VA)."""
    return (1 << (pointer_size * 8)) - 1


# Symbol type chars for global/exported symbols only
_EMIT_SYMBOL_TYPES = frozenset("TDBRAW")

# Safety net: always emit Vol3-required symbols regardless of type
_VOL3_REQUIRED_SET = frozenset(VOL3_REQUIRED_SYMBOLS)

# Compiler-generated junk patterns to exclude
_JUNK_SYMBOL_RE = _re.compile(
    r"^\.L"           # GCC local labels: .LC0, .L1, .LANCHOR0
    r"|^\.E_"         # GCC exception labels
    r"|^__pfx_"       # x86 prefix padding (kernel 6.2+)
    r"|^__cfi_"       # CFI jump table entries
    r"|^\$[a-z]$"     # ARM mapping symbols: $a, $d, $t, $x
    r"|^[0-9]+$"      # Purely numeric (debug artifacts)
    r"|^.?$"          # Empty or single-char names
)


def _should_emit_symbol(sym_type: str, sym_name: str) -> bool:
    """Return True if a kallsyms symbol should appear in ISF output."""
    if sym_name in _VOL3_REQUIRED_SET:
        return True
    if sym_type.upper() not in _EMIT_SYMBOL_TYPES:
        return False
    if _JUNK_SYMBOL_RE.search(sym_name):
        return False
    return True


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


def _replaces_duplicate(
    incumbent: tuple[str, int], challenger: tuple[str, int]
) -> bool:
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


class KallsymsScanner(Scanner):
    """Find and decode kernel symbol tables from memory dumps."""

    def __init__(
        self,
        banner_phys_hints: Sequence[int] | None = None,
        btf_phys_hints: Sequence[int] | None = None,
        kernel_version: str | None = None,
    ) -> None:
        self._banner_hints = banner_phys_hints or []
        self._btf_hints = btf_phys_hints or []
        #: Kernel release from the banner, used to choose between link bases
        #: that no test over the address bits can separate. Empty when the
        #: banner carried no version -- the banner scanner writes "" rather
        #: than None -- which the candidate gate treats as "unavailable".
        self._kernel_version = kernel_version or ""
        #: Scan-loop state, toggled by `_scan` between its strict and
        #: last-resort passes. When False, a table whose stored
        #: `kallsyms_relative_base` is absent or zero is rejected instead of
        #: being rebased on a guess -- see `_scan` for why that matters.
        self._allow_inferred_base = True
        #: Memoised `_try_decode_symbols` results, reset per scan in `_scan`.
        #: Declared here so the decoder can index it unconditionally.
        self._decoded_symbols_cache: _DecodeCache = {}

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
    ) -> list[ScanResult]:
        """Locate the kallsyms table, preferring a copy that carries its own base.

        A dump routinely contains more than one copy of the kernel image: the
        live relocated one, and the un-relocated boot image left behind at a
        lower physical address. They are byte-identical in the offsets, names and
        num_syms, and differ only in `kallsyms_relative_base` -- zero in the copy
        that was never relocated. Because hints are visited in ascending physical
        order, the stale copy is reached first, and rebasing it on a guessed
        KIMAGE_VADDR produced a whole symbol table shifted off the truth with no
        diagnostic.

        So make two passes. The first refuses to invent a base, which rejects
        un-relocated copies and lets the search reach the live image. Only if
        that finds nothing does the second pass allow the old guessing
        behaviour, so a dump whose live copy genuinely cannot be found still
        yields the profile it did before.
        """
        if arch is None:
            return []

        self._allow_inferred_base = False
        results = self._scan_for_table(dump, arch, config)
        if _has_kernel_sized_kallsyms(results):
            return results

        logger.debug(
            "No table with a stored relative_base; retrying with inferred bases"
        )
        self._allow_inferred_base = True
        return self._scan_for_table(dump, arch, config)

    def _scan_for_table(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> list[ScanResult]:
        # Per-scan cache: _try_decode_symbols is expensive (~3 s per call)
        # and gets invoked repeatedly for the same token_table_phys when
        # multiple banner/BTF hints resolve into the same .rodata region.
        # Memoising by token_table_phys cuts the ARM64 scan from ~50 s to
        # under 15 s without changing semantics. Declared in `__init__`;
        # cleared here so the two passes of `_scan`, which differ in whether a
        # base may be inferred, do not reuse each other's decodes.
        self._decoded_symbols_cache = {}

        # --- Phase 1: graduated-radius search around hints ---
        # Both banner and BTF offsets anchor into .rodata.  BTF is the
        # stronger anchor on ARM64 because banner appears in many non-
        # canonical copies (printk ringbuffer, /proc/version page cache,
        # decompression scratch area), whereas the full vmlinux BTF blob
        # is unambiguous.  We search around both and let the sanity gate
        # on _MIN_KERNEL_NUM_SYMBOLS reject spurious matches.
        all_hints = sorted(set(self._banner_hints) | set(self._btf_hints))

        results: list[ScanResult] = []

        for radius in _HINT_RADII:
            for hint in all_hints:
                hint_region = ScanRegion(
                    start=max(0, hint - radius),
                    end=hint + radius,
                    alignment=4,
                    description=f"hint {radius // (1024*1024)}MB around {hint:#x}",
                )
                phys_ranges = dump.format.physical_ranges()
                for range_start, range_end in phys_ranges:
                    scan_start = max(hint_region.start, range_start)
                    scan_end = min(hint_region.end, range_end)
                    if scan_start >= scan_end:
                        continue

                    result = self._search_region(
                        dump, scan_start, scan_end, arch, config,
                        fast_only=True,
                    )
                    if result is not None:
                        results.append(result)
                        # Early-exit requires both high confidence AND a
                        # kernel-sized symbol count.  Without the size gate,
                        # a partial-decode false positive (<10k symbols)
                        # could prematurely terminate the search and block
                        # the broader fallback from finding the real table.
                        if (result.confidence >= 0.6
                                and _has_kernel_sized_kallsyms([result])):
                            # Sort as Phase 2 does: callers take results[0], so
                            # returning hint order here would let a weaker
                            # earlier hit outrank the one that triggered exit.
                            results.sort(key=lambda r: r.confidence, reverse=True)
                            return results[:3]
            if _has_kernel_sized_kallsyms(results):
                break  # kernel-sized table found at this radius — done

        # --- Phase 2: fall back to arch regions with slow path ---
        if not _has_kernel_sized_kallsyms(results):
            for region in list(arch.kallsyms_scan_regions):
                phys_ranges = dump.format.physical_ranges()
                for range_start, range_end in phys_ranges:
                    scan_start = max(region.start, range_start)
                    scan_end = min(region.end, range_end)
                    if scan_start >= scan_end:
                        continue

                    result = self._search_region(
                        dump, scan_start, scan_end, arch, config,
                    )
                    if result is not None:
                        results.append(result)
                        if (result.confidence >= 0.6
                                and _has_kernel_sized_kallsyms([result])):
                            results.sort(key=lambda r: r.confidence, reverse=True)
                            return results[:3]

        results.sort(key=lambda r: r.confidence, reverse=True)
        return results[:3]

    def _search_region(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        fast_only: bool = False,
    ) -> ScanResult | None:
        """Search a physical memory region for a token table.

        Fast path: scan for token_index (fixed 512-byte structure) via
        mmap.find() at C speed, then reconstruct token_table backward.
        Slow path: overlapping chunk scanning.

        When fast_only is True, skip the slow path.  Used for banner-hint
        regions where the fast path is reliable enough and the slow path
        would waste seconds scanning unrelated memory.
        """
        result = self._search_token_index_fast(
            dump, start, end, arch, config
        )
        if result is not None:
            return result

        if fast_only:
            return None

        return self._search_region_slow(dump, start, end, arch, config)

    def _search_region_slow(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> ScanResult | None:
        """Fallback: overlapping fixed-step chunk scan over [start, end).

        Advances by the constant _SLOW_PATH_STEP_BYTES and over-reads up to
        _SLOW_PATH_CHUNK_BYTES (clamped to the region end), so progress is
        guaranteed for any region span, including spans below the overlap.
        """
        for offset in range(start, end, _SLOW_PATH_STEP_BYTES):
            read_size = min(_SLOW_PATH_CHUNK_BYTES, end - offset)
            try:
                data = dump.read_chunk(offset, read_size)
            except OutOfBoundsError:
                logger.debug(
                    "kallsyms slow path: chunk at %#x (+%d) unmapped, skipping",
                    offset, read_size,
                )
                continue

            result = self._find_token_table_in_chunk(
                data, offset, arch, config, dump
            )
            if result is not None:
                return result

        return None

    def _search_token_index_fast(
        self,
        dump: MemoryDump,
        start: int,
        end: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
    ) -> ScanResult | None:
        """Fast path: find token_index via mmap pattern scan, then
        reconstruct token_table backward.

        The token_index is u16[256] = 512 bytes with a very distinctive
        signature: first u16 is 0, values are monotonically non-decreasing,
        last value is 300-2000, max step between consecutive values <= 20.
        We scan for distinctive 4-byte prefixes at 4-byte alignment
        (C-speed via mmap.find), then validate each candidate.

        The token_index starts with u16 values[0]=0 and values[1]=len(token0)+1.
        On little-endian: bytes are [0x00, 0x00, N, 0x00] where N in 1..15.
        We scan for each possible 4-byte prefix to avoid drowning in
        generic \\x00\\x00 matches from zeroed memory.
        """
        endian = arch.endianness.value

        # Scan for specific 4-byte token_index prefixes at 4-byte alignment.
        # token_index starts with u16 values[0]=0 and values[1]=N where
        # N = len(first_token) + 1, typically 2-6.  Using full 4-byte
        # prefixes instead of just \x00\x00 dramatically reduces false
        # hits (by ~65536x), keeping us well under max_results even in
        # large regions.
        region = ScanRegion(
            start=start, end=end, alignment=4,
            description="token-index-first scan",
        )
        raw_hits: list[int] = []
        for val1 in range(1, 16):
            if endian == "<":
                prefix = b"\x00\x00" + struct.pack("<H", val1)
            else:
                prefix = b"\x00\x00" + struct.pack(">H", val1)
            hits = dump.scan_pattern(prefix, [region], max_results=512)
            raw_hits.extend(hits)
        raw_hits.sort()

        for phys_offset in raw_hits:
            try:
                idx_data = dump.read(phys_offset, KALLSYMS_TOKEN_INDEX_SIZE)
            except Exception:
                continue
            if len(idx_data) < KALLSYMS_TOKEN_INDEX_SIZE:
                continue

            valid, values = self._is_valid_token_index_fast(
                idx_data, 0, endian
            )
            if not valid:
                continue

            # Read backward to reconstruct token_table.
            # Table size is approximately values[255] + last_token_len + 1.
            # Read extra for alignment padding search.
            lookback = values[255] + 64  # generous: table size + padding
            table_read_start = phys_offset - lookback
            if table_read_start < start:
                table_read_start = start
            actual_lookback = phys_offset - table_read_start

            try:
                table_data = dump.read(table_read_start, actual_lookback)
            except Exception:
                continue
            if len(table_data) < values[255]:
                continue

            tokens, table_start_in_data = self._reconstruct_token_table_backward(
                table_data, len(table_data), values, config
            )
            if tokens is None:
                continue

            token_table_phys = table_read_start + table_start_in_data
            token_index_phys = phys_offset

            logger.info(
                "Fast path: token_index at %#x, token_table at %#x",
                token_index_phys, token_table_phys,
            )

            # Note: we deliberately do NOT enforce
            #   values[1] == len(tokens[0]) + 1
            # Tokens in kallsyms_token_table may suffix-share, so the step
            # from values[0]=0 to values[1] can exceed len(token[0])+1.

            # Decode symbols using the existing method
            decoded = self._try_decode_symbols(
                dump, token_table_phys,
                tokens, arch, config,
                token_index_phys=token_index_phys,
            )

            if decoded and decoded.symbols:
                return self._build_kallsyms_result(
                    token_table_phys, decoded,
                    ["token_index_first", "token_table_backward", "token_index_valid"],
                )

        return None

    def _inferred_base_candidates(self, arch: ArchDefinition) -> tuple[int, ...]:
        """Link bases admissible as an *inferred* `relative_base`, best first.

        An architecture that models `KIMAGE_VADDR` gets the release-gated
        subset, which is empty -- deliberately -- when the release cannot
        decide between candidates 0x78000000 apart. Failing closed there leaves
        the base unknown, which the caller reports, instead of resolving it by
        declaration order and shifting the whole table by that gap.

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
        base = decoded.base
        vol3_found = sum(
            1 for s in symbols if s in VOL3_REQUIRED_SYMBOLS
        )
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
            metadata={
                "num_symbols": len(symbols),
                "vol3_symbols_found": vol3_found,
                "symbols": symbols,
                # Each symbol's kallsyms type letter, keyed the same way as
                # `symbols`. `core.symbol_invariants.classify_kallsyms_symbols`
                # turns these into address classes, which is what stops a
                # per-CPU offset being judged against the kernel-image floor.
                "symbol_types": decoded.symbol_types,
                # Provenance of the addresses above. `base_frame` tells the
                # pipeline whether a KASLR shift computed from these symbols
                # is a measurement ("runtime") or an artefact of having
                # started from a link-time constant ("link").
                "relative_base": base.value if base is not None else None,
                "base_strategy": base.strategy if base is not None else "unknown",
                "base_frame": base.frame if base is not None else "unknown",
                # The release the candidate gate actually saw. The pipeline can
                # re-select the banner after this scan, so the version reported
                # at the end is not necessarily the one that chose the base.
                "base_kernel_version": self._kernel_version,
            },
        )

    @staticmethod
    def _is_valid_token_index_fast(
        data: bytes, pos: int, endian: str
    ) -> tuple[bool, list[int]]:
        """Validate 512 bytes as a kallsyms token_index (u16[256]).

        Returns (is_valid, values).  Much faster than full token_table
        parsing since it operates on a fixed-size binary structure.
        """
        if pos + KALLSYMS_TOKEN_INDEX_SIZE > len(data):
            return False, []

        values = list(struct.unpack_from(f"{endian}256H", data, pos))

        if values[0] != 0:
            return False, values
        if not (1 <= values[1] <= 31):
            return False, values
        # Bounds widened after Ubuntu 6.8 aarch64 regression: observed
        # last_val=966, x86_64 5.15 goes up to ~2500; diff up to 22 bytes
        # for compound-literal tokens (old ceiling was 20).
        if not (200 <= values[255] <= 4000):
            return False, values
        for i in range(1, 256):
            diff = values[i] - values[i - 1]
            if diff < 1 or diff > 48:
                return False, values

        return True, values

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
        table end and index start) and small extras (last token length).

        Returns (tokens, table_start_offset_in_data) or (None, 0).
        """
        last_offset = values[255]

        # kallsyms_token_table uses suffix-sharing: token[i+1] may start
        # inside token[i]'s byte range, so tokens can overlap.  Reconstruct
        # by direct lookup at values[i] rather than walking sequentially
        # (the old "p += null + 1" approach breaks on overlap, producing
        # len(tokens)<256 on any kernel with shared-suffix tokens — which
        # includes Ubuntu 6.8 aarch64 where tokens like 'pound_literal.1'
        # and 'nd_literal.1' share the same byte sequence).
        #
        # Multiple (gap, extra) pairs can yield 256 "valid" tokens at
        # different table_start positions — but only ONE gives the real
        # token_table.  The wrong positions typically produce many empty
        # (single-null) tokens, so we score candidates by total non-empty
        # content length and return the highest-scoring one.
        best: tuple[list[str], int, int] | None = None
        # extra upper bound widened: some kernels have a last token up to
        # ~16 bytes long (e.g. 'compound_literal.1') so we need to try
        # enough values here; keep gap wider to cover alignment padding.
        for gap in range(0, 16):
            table_end = index_offset_in_data - gap

            for extra in range(1, 32):
                total_size = last_offset + extra
                table_start = table_end - total_size
                if table_start < 0:
                    continue

                tokens: list[str] = []
                valid = True
                for i in range(KALLSYMS_TOKEN_COUNT):
                    p = table_start + values[i]
                    if p < 0 or p >= table_end:
                        valid = False
                        break
                    scan_end = min(p + _MAX_TOKEN_BYTE_LEN + 1, table_end)
                    null_rel = data[p:scan_end].find(b"\x00")
                    if null_rel < 0:
                        valid = False
                        break
                    if null_rel > 0:
                        chunk = data[p : p + null_rel]
                        if len(chunk.translate(None, _NON_PRINTABLE)) != len(chunk):
                            valid = False
                            break
                    tokens.append(data[p : p + null_rel].decode("ascii"))

                if not valid or len(tokens) != KALLSYMS_TOKEN_COUNT:
                    continue

                all_chars = "".join(tokens)
                if "_" not in all_chars or not any(c.islower() for c in all_chars):
                    continue

                # Score by total content length — the CORRECT table_start
                # has the longest token content because wrong alignments
                # produce many degenerate empty or 1-char tokens.
                score = len(all_chars)
                if best is None or score > best[1]:
                    best = (tokens, score, table_start)

        if best is None:
            return None, 0
        return best[0], best[2]

    def _find_token_table_in_chunk(
        self,
        data: bytes,
        base_offset: int,
        arch: ArchDefinition,
        config: PakunodaConfig,
        dump: MemoryDump,
    ) -> ScanResult | None:
        """Look for a valid token table within a data chunk.

        Uses a fast scan that minimises wasted work:
        - _try_parse_token_table returns the byte position where parsing
          failed, so the caller can skip ahead instead of advancing by 1.
        - A quick two-token pre-check filters out most positions before
          entering the expensive 256-token loop.
        """
        endian = arch.endianness.value
        data_len = len(data)
        max_tok = config.token_max_length

        pos = 0
        while pos < data_len - KALLSYMS_TOKEN_INDEX_SIZE:
            # Quick pre-check: first byte must be printable ASCII
            if not (32 <= data[pos] <= 126):
                pos += 1
                continue

            # Quick pre-check: a null must follow within max_tok bytes
            null1 = data.find(b"\x00", pos, pos + max_tok + 1)
            if null1 < 0 or null1 == pos:
                pos = (null1 + 1) if null1 >= 0 else (pos + max_tok + 1)
                continue

            # Quick pre-check: the second token must also start with
            # printable ASCII and end with a null within max_tok bytes
            next_start = null1 + 1
            if (
                next_start >= data_len
                or not (32 <= data[next_start] <= 126)
            ):
                pos = next_start + 1
                continue
            null2 = data.find(b"\x00", next_start, next_start + max_tok + 1)
            if null2 < 0 or null2 == next_start:
                pos = next_start + 1
                continue

            # Two consecutive token-like patterns found.  Attempt a
            # full 256-token parse.  On failure, skip_to tells us
            # where the parse broke — we jump there instead of pos+1.
            tokens, table_end, skip_to = self._try_parse_token_table_ex(
                data, pos, config
            )
            if tokens is None:
                pos = max(pos + 1, skip_to)
                continue

            # Cross-validate token_index right after token_table
            token_index_pos = None
            for align in (4, 8):
                candidate = ((table_end + align - 1) // align) * align
                if candidate + KALLSYMS_TOKEN_INDEX_SIZE > data_len:
                    continue
                if self._validate_token_index(
                    data, candidate, tokens, endian
                ):
                    token_index_pos = candidate
                    break

            if token_index_pos is None:
                pos += 1
                continue

            phys_offset = base_offset + pos
            token_index_phys = base_offset + token_index_pos
            evidence = ["token_table_found", "token_index_valid"]

            decoded = self._try_decode_symbols(
                dump, phys_offset,
                tokens, arch, config,
                token_index_phys=token_index_phys,
            )

            if decoded and decoded.symbols:
                return self._build_kallsyms_result(
                    phys_offset, decoded, evidence,
                )

            pos += 1

        return None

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
        # On failure, try to figure out how far to skip.
        # Walk forward from pos through valid tokens to find where
        # parsing actually broke, then skip past that point.
        p = pos
        for _ in range(KALLSYMS_TOKEN_COUNT):
            null = data.find(b"\x00", p, p + config.token_max_length + 1)
            if null < 0:
                return None, 0, p + config.token_max_length
            if null == p:
                return None, 0, p + 1
            chunk = data[p:null]
            if len(chunk.translate(None, _NON_PRINTABLE)) != len(chunk):
                # Non-printable byte found — skip past it
                for i in range(p, null):
                    if not (32 <= data[i] <= 126):
                        return None, 0, i + 1
                return None, 0, p + 1
            p = null + 1
        return None, 0, p

    def _try_parse_token_table(
        self, data: bytes, pos: int, config: PakunodaConfig
    ) -> tuple[list[str] | None, int]:
        """Try to parse 256 consecutive null-terminated ASCII tokens."""
        tokens: list[str] = []
        p = pos

        for _ in range(KALLSYMS_TOKEN_COUNT):
            # Find null terminator
            null = data.find(b"\x00", p, p + config.token_max_length + 1)
            if null < 0 or null == p:
                if null == p and len(tokens) > 0:
                    # Empty token (single null byte)
                    tokens.append("")
                    p = null + 1
                    continue
                return None, 0

            token = data[p:null]
            # Validate: printable ASCII (C-speed via bytes.translate)
            if len(token.translate(None, _NON_PRINTABLE)) != len(token):
                return None, 0
            if len(token) > config.token_max_length:
                return None, 0

            tokens.append(token.decode("ascii"))
            p = null + 1

        if len(tokens) != KALLSYMS_TOKEN_COUNT:
            return None, 0

        # Heuristic: should contain underscore and lowercase letters
        all_chars = "".join(tokens)
        if "_" not in all_chars or not any(c.islower() for c in all_chars):
            return None, 0

        return tokens, p

    def _validate_token_index(
        self, data: bytes, pos: int, tokens: list[str], endian: str
    ) -> bool:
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
        if values[1] != expected_second:
            return False

        return True

    def _count_markers(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        endian: str,
        pointer_size: int = 4,
    ) -> int:
        """Count kallsyms_markers entries right before token_table.

        Markers are a u32 array where markers[i] = cumulative byte
        offset of the (i*256)-th symbol in the names section.  Values
        are monotonically non-decreasing, starting at 0.  Each pair
        of consecutive markers must differ by a plausible amount
        (256 symbols × 1..4096 compressed bytes each).

        On kernels <= 4.19 (x86_64), markers are PTR-sized (u64).
        On kernels >= 6.1 with CONFIG_KALLSYMS_ALL, kallsyms_seqs_of_names
        (3 bytes * num_syms, ~131KB) may sit between markers and token_table.

        Returns the number of markers found, or 0 if invalid.
        The estimated num_syms is approximately markers_count * 256.
        """
        # Read up to 256KB to handle large seqs_of_names gaps
        read_size = min(262144, token_table_phys)
        try:
            data = dump.read(token_table_phys - read_size, read_size)
        except Exception:
            return 0

        best_count = 0
        self._last_markers_gap = 0  # bytes between markers_end and token_table
        self._last_marker_elem_size = 4  # detected marker element size

        # Try both u32 (kernel >= 4.20) and u64 (kernel <= 4.19 on 64-bit)
        elem_sizes = [4]
        if pointer_size == 8:
            elem_sizes.append(8)

        # Phase 1: Try small gaps (0-63 bytes) for each element size.
        # This handles >90% of kernels where markers are adjacent to token_table.
        for elem_size in elem_sizes:
            fmt = f"{endian}I" if elem_size == 4 else f"{endian}Q"
            for gap in range(0, 64):
                pos = read_size - elem_size - gap
                if pos < 0:
                    continue
                count = 0
                prev_val = float("inf")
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
                if count >= 50 and prev_val == 0 and count > best_count:
                    best_count = count
                    self._last_markers_gap = gap
                    self._last_marker_elem_size = elem_size

        if best_count > 0:
            return best_count

        # Phase 2: Scan the full buffer for marker arrays.
        # Handles kernels with kallsyms_seqs_of_names (up to ~200KB gap).
        # Strategy: find zero values that could be marker[0], walk forward
        # to validate monotonically increasing sequence with diff constraints.
        for elem_size in elem_sizes:
            fmt = f"{endian}I" if elem_size == 4 else f"{endian}Q"
            zero_bytes = b"\x00" * elem_size

            search_pos = 0
            while search_pos < read_size - elem_size * 50:
                idx = data.find(zero_bytes, search_pos, read_size - elem_size * 50)
                if idx == -1:
                    break
                # Markers are naturally aligned to their element size
                if idx % elem_size != 0:
                    search_pos = idx + 1
                    continue

                # Walk forward from this zero to count markers
                count = 0
                prev_val = -1
                walk_pos = idx
                while walk_pos + elem_size <= read_size:
                    val = struct.unpack_from(fmt, data, walk_pos)[0]
                    if count == 0:
                        # walk_pos == idx here, and idx came from
                        # data.find(zero_bytes, ...) with zero_bytes derived
                        # from this same elem_size, so the first unpack always
                        # yields the zero find() just matched. R44: guard kept
                        # deliberately as a backstop, not deleted.
                        if val != 0:
                            break  # pragma: no cover — first val is always 0, see comment above
                    else:
                        if val < prev_val or val >= _MAX_MARKER_VALUE:
                            break
                        diff = val - prev_val
                        if diff < _MIN_MARKER_DIFF or diff > _MAX_MARKER_DIFF:
                            break
                    prev_val = val
                    count += 1
                    walk_pos += elem_size

                if count >= 50 and count > best_count:
                    markers_end = idx + count * elem_size
                    gap = read_size - markers_end
                    best_count = count
                    self._last_markers_gap = gap
                    self._last_marker_elem_size = elem_size

                search_pos = idx + elem_size

        return best_count

    def _compute_num_syms_candidates(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        markers_count: int,
        endian: str,
    ) -> list[tuple[int, int]]:
        """Find num_syms candidates from markers array position.

        The markers array (u32[markers_count]) sits immediately before
        token_table. The last marker value approximates the names
        section size. num_syms (u32) sits just before names.

        Returns list of (num_syms_value, num_syms_phys_addr) candidates,
        ordered from closest-to-expected position outward.
        """
        # Account for alignment padding between markers_end and token_table.
        # _count_markers stashes the detected gap and element size on self.
        gap = getattr(self, "_last_markers_gap", 0)
        marker_elem_size = getattr(self, "_last_marker_elem_size", 4)
        mk_fmt = f"{endian}I" if marker_elem_size == 4 else f"{endian}Q"
        markers_size = markers_count * marker_elem_size
        markers_start = token_table_phys - gap - markers_size

        # Read markers array (few KB, not 32MB)
        try:
            markers_data = dump.read(markers_start, markers_size)
        except Exception:
            return []
        if len(markers_data) < markers_size:
            return []

        # Last marker ≈ names section size (undercounts by the last
        # partial block of up to 255 symbols, typically ~200-1000 bytes)
        last_marker = struct.unpack_from(
            mk_fmt, markers_data, markers_size - marker_elem_size
        )[0]
        if last_marker == 0 or last_marker > 16 * 1024 * 1024:
            return []

        # Estimate extra bytes from the last partial block using the
        # average block size from the last two markers.
        extra_estimate = 0
        if markers_count >= 2:
            second_last = struct.unpack_from(
                mk_fmt, markers_data, markers_size - 2 * marker_elem_size
            )[0]
            avg_block_size = last_marker - second_last
            extra_estimate = avg_block_size  # ~1 block worth

        approx_names_start = markers_start - last_marker - extra_estimate

        # Search a window around the expected position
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

        # Iterate at phys-4-byte-aligned offsets inside the window.
        candidates: list[tuple[int, int]] = []
        align_skew = (-search_start) & 3
        for off in range(align_skew, len(window) - 3, 4):
            val = struct.unpack_from(f"{endian}I", window, off)[0]
            if expected_min <= val <= expected_max:
                candidates.append((val, search_start + off))

        return candidates

    def _try_decode_symbols(
        self,
        dump: MemoryDump,
        token_table_phys: int,
        tokens: list[str],
        arch: ArchDefinition,
        config: PakunodaConfig,
        token_index_phys: int = 0,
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
        """
        cache = self._decoded_symbols_cache
        if token_table_phys in cache:
            return cache[token_table_phys]

        endian = arch.endianness.value

        # Count markers to estimate num_syms (robust cross-validation)
        markers_count = self._count_markers(
            dump, token_table_phys, endian, arch.pointer_size
        )
        markers_estimated_num_syms = markers_count * 256 if markers_count > 0 else 0
        if markers_estimated_num_syms > 0:
            logger.info(
                "Markers count: %d, estimated num_syms: ~%d",
                markers_count, markers_estimated_num_syms,
            )

        # --- Fast path: compute num_syms directly from markers ---
        if markers_count > 0:
            candidates = self._compute_num_syms_candidates(
                dump, token_table_phys, markers_count, endian
            )
            for num_syms, num_syms_phys in candidates:
                logger.debug(
                    "Trying direct num_syms candidate: %d at %#x",
                    num_syms, num_syms_phys,
                )
                # Read only what we need: from num_syms to token_table
                small_size = token_table_phys - num_syms_phys
                if small_size <= 0 or small_size > 16 * 1024 * 1024:
                    continue
                try:
                    small_data = dump.read(num_syms_phys, small_size)
                except Exception:
                    continue
                if len(small_data) < 8:
                    continue

                # kallsyms_names is .balign 8-aligned in the linker script,
                # so 4 bytes of zero padding typically follow the u32
                # kallsyms_num_syms before names begin (observed on
                # Ubuntu 6.8 aarch64).  Try both names_start = 4 and 8
                # to cover distros that drop the alignment directive.
                decoded = None
                resume_pos = 0
                for names_start in (8, 4):
                    decoded, resume_pos = self._decode_first_n_symbols(
                        small_data, names_start, tokens, min(1000, num_syms)
                    )
                    if decoded:
                        break
                if not decoded:
                    continue

                known_found = sum(
                    1 for _, name in decoded
                    if name in _KNOWN_KERNEL_SYMBOLS
                )
                vol3_found = sum(
                    1 for _, name in decoded
                    if name in VOL3_REQUIRED_SYMBOLS
                )
                if known_found < 2 and vol3_found < 1:
                    continue

                logger.info(
                    "Direct num_syms lookup: %d at %#x", num_syms, num_syms_phys
                )
                remaining, _ = self._decode_first_n_symbols(
                    small_data, resume_pos, tokens,
                    num_syms - len(decoded),
                )
                all_decoded = decoded + remaining

                # Try forward address table (kernel 6.4+)
                reading = None
                if token_index_phys > 0:
                    reading = self._read_forward_address_table(
                        dump,
                        token_index_phys + KALLSYMS_TOKEN_INDEX_SIZE,
                        num_syms, arch,
                        markers_estimated_num_syms=markers_estimated_num_syms,
                    )

                # Fallback: backward address table
                if reading is None:
                    addr_size = num_syms * 4 + 64
                    try:
                        addr_start = max(0, num_syms_phys - addr_size)
                        addr_data = dump.read(addr_start, addr_size)
                        reading = self._read_address_table(
                            addr_data, len(addr_data), num_syms, arch
                        )
                    except (OSError, struct.error):
                        pass

                if reading is not None:
                    addresses, resolved_base = reading
                    fast_symbols, fast_types = _emit_decoded_symbols(
                        all_decoded, addresses
                    )
                    if fast_symbols:
                        return DecodedTable(
                            fast_symbols, fast_types, resolved_base
                        )

        # Walk backward up to 8 MB looking for num_syms (fallback)
        search_range = min(8 * 1024 * 1024, token_table_phys)

        try:
            backward_data = dump.read(
                token_table_phys - search_range, search_range
            )
        except Exception:
            return None

        # Try different positions for num_syms.
        # Optimization: when markers are available, num_syms is in
        # [markers_count*256 - 255, markers_count*256].  Instead of
        # brute-forcing 2M offsets, scan backward_data for values in
        # this narrow range — dramatically fewer candidates to test.
        # Build the list of num_syms candidate ranges to try.
        # First try the marker-constrained range; if that yields nothing,
        # retry with the full unconstrained range.  This handles kernels
        # where _count_markers returns a wildly wrong estimate (e.g.
        # debian-12-arm64 gets 170 blocks instead of 575).
        ranges_to_try: list[tuple[int, int]] = []
        if markers_estimated_num_syms > 0:
            margin = max(markers_estimated_num_syms // 10, 512)
            ranges_to_try.append((
                max(markers_estimated_num_syms - margin, config.kallsyms_num_syms_min),
                min(markers_estimated_num_syms + margin, config.kallsyms_num_syms_max),
            ))
        # Always add unconstrained range as fallback
        ranges_to_try.append((
            config.kallsyms_num_syms_min,
            config.kallsyms_num_syms_max,
        ))

        # Scan backward_data for 4-byte-aligned u32 values in range,
        # starting from the end (closest to token_table) and working backward.
        scan_start = max(search_range - 8 * 1024 * 1024, 0)
        aligned_start = (scan_start + 3) // 4 * 4
        slice_data = backward_data[aligned_start:search_range]
        n_u32 = len(slice_data) // 4
        all_vals: tuple[int, ...] = ()
        if n_u32 > 0:
            all_vals = struct.unpack_from(f"{endian}{n_u32}I", slice_data, 0)

        va_min = _kernel_va_min(arch)

        for range_idx, (num_syms_min_expected, num_syms_max_expected) in enumerate(ranges_to_try):
            if num_syms_min_expected > num_syms_max_expected:
                continue  # invalid range (marker estimate too small)

            candidate_offsets: list[tuple[int, int]] = []
            if all_vals:
                candidate_offsets = [
                    (aligned_start + i * 4, all_vals[i])
                    for i in range(n_u32 - 1, -1, -1)
                    if num_syms_min_expected <= all_vals[i] <= num_syms_max_expected
                ]
            if not candidate_offsets:
                continue

            if range_idx > 0:
                logger.info(
                    "Marker-constrained search failed, retrying with "
                    "unconstrained range [%d, %d] (%d candidates)",
                    num_syms_min_expected, num_syms_max_expected,
                    len(candidate_offsets),
                )

            for try_offset, num_syms in candidate_offsets:

                # Pre-filter (fast): on kernels with CONFIG_KALLSYMS_BASE_RELATIVE
                # (4.6+), relative_base sits 8 bytes before num_syms and must be
                # a kernel VA.  Zero is accepted too: on AArch64 the slot is a
                # RELA relocation, so an image that never booted still has the
                # literal 0 the linker emitted, and rejecting it here would skip
                # un-relocated copies before the readers can classify them.
                if try_offset >= arch.pointer_size:
                    rb_fmt = f"{endian}Q" if arch.pointer_size == 8 else f"{endian}I"
                    pre_val = struct.unpack_from(rb_fmt, backward_data, try_offset - arch.pointer_size)[0]
                    if pre_val != 0 and pre_val < va_min:
                        continue

                # Names start after num_syms, aligned to pointer size.
                names_start = try_offset + arch.pointer_size
                names_start = ((names_start + arch.pointer_size - 1) // arch.pointer_size) * arch.pointer_size
                if names_start >= len(backward_data):
                    continue

                decoded, resume_pos = self._decode_first_n_symbols(
                    backward_data, names_start, tokens, min(1000, num_syms)
                )
                if not decoded:
                    continue

                known_found = sum(
                    1 for _, name in decoded if name in _KNOWN_KERNEL_SYMBOLS
                )
                vol3_found = sum(
                    1 for _, name in decoded if name in VOL3_REQUIRED_SYMBOLS
                )

                # Unconstrained retry requires stricter validation (>= 3 known).
                min_known = 2 if range_idx == 0 else 3
                if known_found >= min_known or vol3_found >= 1:
                    remaining, _ = self._decode_first_n_symbols(
                        backward_data, resume_pos, tokens, num_syms - len(decoded)
                    )
                    all_decoded = decoded + remaining

                    if len(all_decoded) < num_syms * 0.90:
                        logger.debug(
                            "num_syms=%d but only decoded %d symbols (%.0f%%) — skipping",
                            num_syms, len(all_decoded),
                            100 * len(all_decoded) / num_syms,
                        )
                        continue

                    # Try new layout first (kernel 6.4+)
                    reading = None
                    if token_index_phys > 0:
                        reading = self._read_forward_address_table(
                            dump, token_index_phys + KALLSYMS_TOKEN_INDEX_SIZE,
                            num_syms, arch,
                            markers_estimated_num_syms=markers_estimated_num_syms,
                        )

                    # Fall back to old layout: addresses BEFORE num_syms
                    if reading is None:
                        reading = self._read_address_table(
                            backward_data, try_offset, num_syms, arch
                        )

                    if reading is None:
                        logger.debug(
                            "num_syms=%d at offset %#x: address resolution failed",
                            num_syms, try_offset,
                        )
                        continue

                    # Unpacked per candidate. Every `continue` below discards
                    # this table *and* its provenance together, which is what
                    # the attribute-based version could not do: it wrote the
                    # base before the accept decision, so a table rejected by
                    # one of the gates below left its base behind.
                    addresses, resolved_base = reading

                    # Sanity gate: verify _stext address is in kernel VA range.
                    stext_idx = next(
                        (i for i, (_, n) in enumerate(all_decoded) if n == "_stext"),
                        None,
                    )
                    if stext_idx is not None and stext_idx < len(addresses):
                        stext_addr = addresses[stext_idx]
                        if not arch.is_kernel_va(stext_addr):
                            logger.debug(
                                "num_syms=%d: _stext addr %#x outside kernel VA — skipping",
                                num_syms, stext_addr,
                            )
                            continue

                    if len(addresses) < len(all_decoded):
                        logger.warning(
                            "Address array (%d) shorter than decoded symbols (%d) "
                            "— %d tail symbols will lack addresses",
                            len(addresses), len(all_decoded),
                            len(all_decoded) - len(addresses),
                        )

                    symbols, symbol_types = _emit_decoded_symbols(
                        all_decoded, addresses
                    )

                    if not symbols:
                        continue

                    # Quality gate: if essential symbols are missing and we're
                    # in the marker-constrained range, reject and retry with
                    # unconstrained range. Marker miscounting can produce
                    # valid-looking but incomplete results.
                    # Note: CONFIG_KALLSYMS_ALL=n kernels legitimately lack
                    # init_task (data symbol), so accept if _stext or _text
                    # is present (always in text-only kallsyms).
                    _essential_syms = {"init_task", "_stext", "_text"}
                    if range_idx == 0 and not (symbols.keys() & _essential_syms):
                        logger.info(
                            "num_syms=%d: no essential symbols in %d symbols "
                            "— rejecting marker-constrained result",
                            num_syms, len(symbols),
                        )
                        continue
                    if "init_task" not in symbols:
                        logger.warning(
                            "init_task absent from %d kallsyms symbols "
                            "(CONFIG_KALLSYMS_ALL=n?) — Vol3 may have "
                            "limited functionality",
                            len(symbols),
                        )

                    decoded_table = DecodedTable(
                        symbols, symbol_types, resolved_base
                    )
                    cache[token_table_phys] = decoded_table
                    return decoded_table

        cache[token_table_phys] = None
        return None

    def _read_address_table(
        self,
        data: bytes,
        num_syms_offset: int,
        num_syms: int,
        arch: ArchDefinition,
    ) -> tuple[list[int], ResolvedBase] | None:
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

        Returns:
            `(addresses, base)` where *base* records how the table's base was
            obtained, or None on failure. The base rides on the return value
            rather than on an attribute so it cannot outlive the call that
            produced it, and so a table the caller goes on to reject cannot
            leave its provenance behind for the next one to pick up.
        """
        endian = arch.endianness.value
        pointer_size = arch.pointer_size
        sample_count = min(32, num_syms)
        va_min = _kernel_va_min(arch)
        # The all-ones and kernel-VA-floor tests that used to live here moved
        # into `_is_acceptable_base`, which also applies the link-base gate.
        rb_fmt = f"{endian}Q" if pointer_size == 8 else f"{endian}I"

        # Try relative i32 with relative_base (CONFIG_KALLSYMS_BASE_RELATIVE,
        # kernel 4.6+ old layout). Memory layout reading low→high:
        #     [offsets: i32*N] [align-pad] [relative_base: PTR] [num_syms: ULONG]
        # relative_base sits immediately before num_syms; the offsets array
        # is padded to pointer-size alignment (the kernel's scripts/kallsyms.c
        # emits `.balign 8` before each label). When num_syms is ODD on a
        # 64-bit kernel, the offsets occupy num_syms*4 bytes + 4 padding
        # bytes before relative_base.
        rb_offset = num_syms_offset - pointer_size
        offsets_byte_size = num_syms * 4
        # Round up to pointer-size alignment (matches kernel's ALGN directive)
        offsets_byte_size = (
            (offsets_byte_size + pointer_size - 1) // pointer_size
        ) * pointer_size
        rel_table_start = rb_offset - offsets_byte_size
        if rel_table_start >= 0 and rb_offset + pointer_size <= len(data):
            candidate_rb = struct.unpack_from(rb_fmt, data, rb_offset)[0]

            # A stored base of zero is the signature of an *un-relocated* copy
            # of the kernel image. On AArch64 the in-image word really is zero:
            # the address is a RELA relocation whose addend `__relocate_kernel`
            # writes into this slot at boot. So a zero here means the copy never
            # booted -- not, as an earlier comment claimed, that a boot-time
            # relocation failed to persist to .rodata. Guessing a base silently
            # adopts that dead copy, so on the strict pass reject it and let the
            # hint loop reach the live image instead.
            if candidate_rb == 0 and self._allow_inferred_base and self._check_address_format(
                data, rel_table_start, sample_count, endian,
                "i", 4,
                lambda v: -_MAX_RELATIVE_OFFSET <= v <= _MAX_RELATIVE_OFFSET,
            ):
                for inferred_rb in self._inferred_base_candidates(arch):
                    if not self._is_acceptable_base(inferred_rb, arch):
                        continue
                    offsets = self._read_typed_array(
                        data, rel_table_start, num_syms, endian, "i", 4
                    )
                    resolved = self._resolve_offsets(offsets, inferred_rb, arch)
                    if resolved and self._mostly_in_kernel(resolved, va_min):
                        logger.info(
                            "Backward table: inferred relative_base=%#x "
                            "(stored as 0), num_syms=%d",
                            inferred_rb, num_syms,
                        )
                        return resolved, ResolvedBase(
                            inferred_rb, "backward_inferred_kimage_vaddr", "link"
                        )

            if self._is_acceptable_base(candidate_rb, arch):
                if self._check_address_format(
                    data, rel_table_start, sample_count, endian,
                    "i", 4,
                    lambda v: -_MAX_RELATIVE_OFFSET <= v <= _MAX_RELATIVE_OFFSET,
                ):
                    offsets = self._read_typed_array(
                        data, rel_table_start, num_syms, endian, "i", 4
                    )
                    resolved = self._resolve_offsets(offsets, candidate_rb, arch)
                    if resolved and self._mostly_in_kernel(resolved, va_min):
                        return resolved, ResolvedBase(
                            candidate_rb, "backward_stored_relative_base", "runtime"
                        )

        # Both absolute strategies below sample the same middle window of
        # `num_syms` entries (see `_mid_sample_window`'s docstring for why
        # the middle, not the head); compute it once and reuse it. `num_syms`
        # is a parameter and is not reassigned anywhere in this method, so
        # the window is identical for both branches.
        abs_start, abs_count = self._mid_sample_window(num_syms)

        # Try absolute u64 format (pre-4.6 kernels, no BASE_RELATIVE)
        if pointer_size == 8:
            abs64_table_size = num_syms * 8
            abs64_table_start = num_syms_offset - abs64_table_size
            if abs64_table_start >= 0:
                # Sample the middle, not the head: pre-4.6 x86_64 SMP kernels
                # built with CONFIG_KALLSYMS_ABSOLUTE_PERCPU pack a run of
                # small, positive percpu addresses ahead of the real kernel
                # VAs, so head-sampling sees nothing but percpu entries and
                # rejects a table that is otherwise almost entirely valid.
                if self._check_address_format(
                    data, abs64_table_start, abs_count, endian,
                    "Q", 8, lambda v: v >= va_min,
                    start_index=abs_start,
                ):
                    # No post-decode validation needed here: the mid-window
                    # check above already ran over the exact values this
                    # returns. For an absolute format the decoded value
                    # *is* the sampled value (no base arithmetic), and the
                    # `abs64_table_start >= 0` guard means
                    # `abs64_table_start + num_syms * 8 == num_syms_offset
                    # <= len(data)`, so `_read_typed_array` reads the full,
                    # untruncated table -- the same `num_syms`-length array
                    # `_check_address_format` just sampled.
                    resolved = self._read_typed_array(
                        data, abs64_table_start, num_syms, endian, "Q", 8
                    )
                    return (
                        resolved,
                        ResolvedBase(None, "backward_absolute_u64", "runtime"),
                    )

        # Try absolute u32 format (32-bit architectures)
        abs32_table_size = num_syms * 4
        abs32_table_start = num_syms_offset - abs32_table_size
        if abs32_table_start >= 0:
            va_min_32 = va_min if pointer_size == 4 else _KERNEL_VA_MIN_32
            # Same ABSOLUTE_PERCPU rationale as the abs64 branch above:
            # sample the middle so a percpu-headed table is not rejected.
            if self._check_address_format(
                data, abs32_table_start, abs_count, endian,
                "I", 4, lambda v: v >= va_min_32,
                start_index=abs_start,
            ):
                # See the abs64 branch above: the mid-window check just ran
                # over these same values, and the `abs32_table_start >= 0`
                # guard means the table read below is the full, untruncated
                # `num_syms`-length array, not a shorter one.
                resolved = self._read_typed_array(
                    data, abs32_table_start, num_syms, endian, "I", 4
                )
                return (
                    resolved,
                    ResolvedBase(None, "backward_absolute_u32", "runtime"),
                )

        return None

    def _read_forward_address_table(
        self,
        dump: MemoryDump,
        offsets_phys: int,
        num_syms: int,
        arch: ArchDefinition,
        markers_estimated_num_syms: int = 0,
    ) -> tuple[list[int], ResolvedBase] | None:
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
        """
        endian = arch.endianness.value
        pointer_size = arch.pointer_size
        kernel_va_min = _kernel_va_min(arch)
        all_ones = _all_ones(pointer_size)
        rb_fmt = f"{endian}Q" if pointer_size == 8 else f"{endian}I"

        # Read enough data: need offsets + relative_base
        # Use the larger of the two num_syms estimates
        best_estimate = max(num_syms, markers_estimated_num_syms)
        max_read = min(best_estimate * 4 + pointer_size + 1024, 8 * 1024 * 1024)
        try:
            data = dump.read(offsets_phys, max_read)
        except Exception:
            return None

        relative_base: int | None = None
        actual_num_syms: int = 0
        base_strategy = "unknown"
        base_frame: BaseFrame = "runtime"

        # --- Strategy 1: Direct lookup using markers-estimated num_syms ---
        # This is the most robust approach (mquire uses this).
        if markers_estimated_num_syms > 0:
            # Markers give count * 256; actual num_syms is in
            # [count*256 - 255, count*256].  Try each candidate.
            for candidate_n in range(
                markers_estimated_num_syms,
                max(1, markers_estimated_num_syms - 256) - 1,
                -1,
            ):
                rb_offset = candidate_n * 4
                # Align to pointer size
                rb_offset = (
                    (rb_offset + pointer_size - 1) // pointer_size
                ) * pointer_size
                if rb_offset + pointer_size > len(data):
                    continue
                candidate_rb = struct.unpack_from(rb_fmt, data, rb_offset)[0]
                if self._is_acceptable_base(candidate_rb, arch):
                    relative_base = candidate_rb
                    base_strategy = "forward_markers_num_syms"
                    # Use candidate_n directly, NOT rb_offset // 4.
                    # rb_offset includes pointer-alignment padding, so
                    # rb_offset // 4 can be larger than the real symbol
                    # count on ARM64 (pointer_size=8) when N is odd.
                    actual_num_syms = candidate_n
                    logger.info(
                        "Forward table: direct lookup via markers, "
                        "num_syms=%d, relative_base=%#x",
                        actual_num_syms, relative_base,
                    )
                    break

        # --- Strategy 2: Direct lookup using backward-walk num_syms ---
        if relative_base is None and num_syms > 0:
            rb_offset = num_syms * 4
            rb_offset = (
                (rb_offset + pointer_size - 1) // pointer_size
            ) * pointer_size
            if rb_offset + pointer_size <= len(data):
                candidate_rb = struct.unpack_from(rb_fmt, data, rb_offset)[0]
                if self._is_acceptable_base(candidate_rb, arch):
                    relative_base = candidate_rb
                    base_strategy = "forward_backward_walk_num_syms"
                    actual_num_syms = num_syms
                    logger.info(
                        "Forward table: direct lookup via num_syms, "
                        "num_syms=%d, relative_base=%#x",
                        actual_num_syms, relative_base,
                    )

        # --- Strategy 3: Hardened forward scan (fallback) ---
        if relative_base is None:
            for off in range(0, len(data) - pointer_size, 4):
                val = struct.unpack_from(rb_fmt, data, off)[0]
                if not self._is_acceptable_base(val, arch):
                    continue
                candidate_num = off // 4
                # Real kernels have at least 10k symbols
                if candidate_num < _MIN_NUM_SYMS_SCAN:
                    continue
                # Verify preceding i32 is a valid offset
                if off >= 4:
                    prev = struct.unpack_from(f"{endian}i", data, off - 4)[0]
                    if not (-_MAX_RELATIVE_OFFSET <= prev <= _MAX_RELATIVE_OFFSET):
                        continue
                relative_base = val
                base_strategy = "forward_scan_fallback"
                actual_num_syms = candidate_num
                logger.info(
                    "Forward table: scan fallback, "
                    "num_syms=%d, relative_base=%#x",
                    actual_num_syms, relative_base,
                )
                break

        # --- Strategy 4: Infer relative_base from a link-time constant ---
        # A relative_base stored as 0 means this copy of the image never
        # booted. On AArch64 the slot holds a RELA relocation: the in-image
        # word is 0 by construction and `__relocate_kernel` writes the addend
        # at boot, so zero is proof of a pre-boot image rather than, as an
        # earlier comment here claimed, evidence that boot relocations do not
        # persist to .rodata. Strategies 1-3 failing therefore usually means
        # the wrong copy was found, not that the base must be invented.
        #
        # When a base is invented anyway, the candidate must come from the
        # release-gated list. Every candidate is a kernel VA, so no test over
        # the resolved addresses can choose between them: before the gate the
        # first-declared one always won and every post-6.6 ARM64 kernel came
        # out 0x78000000 low. The old unconditional `default_kernel_base`
        # last resort is gone for architectures that model candidates -- on
        # ARM64 it is the linear-map floor, below every link base, so
        # `_is_acceptable_base` rejects it regardless; architectures that model
        # none still get it, as the sole entry of the candidate list.
        if relative_base is None and num_syms > 0 and self._allow_inferred_base:
            # Check if data contains plausible relative offsets
            sample_n = min(32, num_syms)
            mid_off = (num_syms // 2) * 4
            if mid_off + sample_n * 4 <= len(data):
                sample = list(struct.unpack_from(
                    f"{endian}{sample_n}i", data, mid_off
                ))
                # Valid offsets should be positive and monotonically increasing
                mono_increasing = all(
                    sample[i] < sample[i + 1] for i in range(len(sample) - 1)
                )
                all_positive = all(0 <= s < _MAX_RELATIVE_OFFSET for s in sample)
                if mono_increasing and all_positive:
                    for kimage in self._inferred_base_candidates(arch):
                        if not self._is_acceptable_base(kimage, arch):
                            continue
                        test_resolved = [
                            (kimage + (o & 0xFFFF_FFFF)) & all_ones for o in sample
                        ]
                        if self._mostly_in_kernel(test_resolved, kernel_va_min):
                            relative_base = kimage
                            base_strategy = "forward_inferred_kimage_vaddr"
                            base_frame = "link"
                            actual_num_syms = num_syms
                            logger.info(
                                "Forward table: inferred relative_base=%#x from a "
                                "link-time constant (stored value was 0), num_syms=%d",
                                relative_base, actual_num_syms,
                            )
                            break
                    else:
                        logger.info(
                            "Forward table: relative_base stored as 0 and no "
                            "link base was accepted for kernel version %r "
                            "— leaving the base unknown",
                            self._kernel_version,
                        )

        if relative_base is None or actual_num_syms == 0:
            return None

        # Cross-validate: if the caller provided num_syms (from backward walk)
        # and our actual_num_syms disagrees significantly, reject.  A small
        # difference (±1) is expected due to pointer-alignment rounding, but
        # a large gap means we found a false-positive relative_base (common
        # on pre-6.2 kernels where the forward table doesn't exist).
        if num_syms > 0 and abs(actual_num_syms - num_syms) > 1:
            logger.debug(
                "Forward table: actual_num_syms=%d vs caller num_syms=%d "
                "(delta=%d) — rejecting false-positive relative_base",
                actual_num_syms, num_syms,
                actual_num_syms - num_syms,
            )
            return None

        # Use the caller's num_syms when available: it comes from the
        # kallsyms_num_syms field and matches the decoded symbol count.
        # actual_num_syms is derived from offset/alignment arithmetic and
        # can be off by 1 on ARM64 (pointer_size=8, odd symbol count).
        read_count = num_syms if num_syms > 0 else actual_num_syms
        if read_count * 4 > len(data):
            return None
        offsets = list(struct.unpack_from(
            f"{endian}{read_count}i", data, 0
        ))

        # Resolve offsets → virtual addresses (arch-aware)
        resolved = self._resolve_offsets(offsets, relative_base, arch)

        # Validate the offsets. The base itself was already gated by
        # `_is_acceptable_base` in whichever strategy resolved it; this only
        # confirms that adding the offsets to it keeps landing in kernel space.
        if not self._mostly_in_kernel(resolved, kernel_va_min):
            logger.debug(
                "Forward table validation failed: mid-array sample of %d "
                "addresses left the kernel VA range (relative_base=%#x)",
                len(resolved), relative_base,
            )
            return None

        return resolved, ResolvedBase(relative_base, base_strategy, base_frame)

    def _resolve_offsets(
        self,
        offsets: list[int],
        relative_base: int,
        arch: ArchDefinition,
    ) -> list[int]:
        """Resolve i32 offsets to virtual addresses, arch-aware.

        - x86_64: May use ABSOLUTE_PERCPU (kernel < 6.15).
          Detected by checking for a mix of positive and negative offsets.
          Positive = absolute percpu address, negative = relative_base - 1 - offset.
        - All other archs: simple unsigned: addr = relative_base + (u32)offset.
        """
        mask = _all_ones(arch.pointer_size)

        if arch.has_absolute_percpu:
            # Detect ABSOLUTE_PERCPU by sampling
            sample = offsets[:min(500, len(offsets))]
            has_negative = any(o < 0 for o in sample)
            has_small_positive = any(0 <= o < 0x10_0000 for o in sample)

            if has_negative and has_small_positive:
                # ABSOLUTE_PERCPU: positive = absolute, negative = relative
                return [
                    (off & mask) if off >= 0
                    else ((relative_base - 1 - off) & mask)
                    for off in offsets
                ]

        # Default: simple unsigned offsets (all archs, or x86_64 >= 6.15)
        return [(relative_base + (off & 0xFFFF_FFFF)) & mask for off in offsets]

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
        sample = resolved[sample_start:sample_start + sample_n]
        return sum(1 for a in sample if a >= va_min) >= sample_n * 3 // 4

    @staticmethod
    def _check_address_format(
        data: bytes, table_start: int, sample_count: int, endian: str,
        fmt_char: str, elem_size: int,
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
        data: bytes, table_start: int, num_syms: int, endian: str,
        fmt_char: str, elem_size: int,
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

    def _decode_first_n_symbols(
        self,
        data: bytes,
        names_start: int,
        tokens: list[str],
        count: int,
    ) -> tuple[list[tuple[str, str]], int]:
        """Decode the first N compressed symbol names."""
        result: list[tuple[str, str]] = []
        pos = names_start

        for _ in range(count):
            if pos >= len(data):
                break

            # Read name length — ULEB128 for 6.6+, but single byte for < 128
            name_len = data[pos]
            pos += 1
            if name_len & 0x80:
                # ULEB128 continuation
                name_len = name_len & 0x7F
                shift = 7
                while pos < len(data) and data[pos] & 0x80:
                    name_len |= (data[pos] & 0x7F) << shift
                    shift += 7
                    pos += 1
                if pos < len(data):
                    name_len |= (data[pos] & 0x7F) << shift
                    pos += 1

            if name_len == 0 or pos + name_len > len(data):
                break

            # Decompress: each byte indexes into token table (O(n) via join)
            try:
                decoded = "".join(
                    tokens[data[pos + i]]
                    if data[pos + i] < len(tokens)
                    # The "?" fallback exists only for a tokens list shorter
                    # than KALLSYMS_TOKEN_COUNT (256), which no production
                    # path can produce: both _reconstruct_token_table_backward
                    # and _try_parse_token_table* reject any table whose
                    # length != KALLSYMS_TOKEN_COUNT before it ever reaches
                    # here. test_out_of_range_compressed_byte_decodes_as_
                    # question_mark reaches this branch only by passing a
                    # deliberately short 10-element list directly.
                    else "?"
                    for i in range(name_len)
                )
            # data[pos + i] is a byte (0-255) and tokens is always exactly
            # KALLSYMS_TOKEN_COUNT (256) entries in production (see the two
            # construction sites above), so this indexing can never raise.
            # R44: guard kept deliberately as a backstop against that
            # 256-token invariant being weakened, not deleted as dead code.
            except IndexError:  # pragma: no cover — tokens is always 256 entries, see above
                break

            pos += name_len

            if len(decoded) >= 2:
                sym_type = decoded[0]
                sym_name = decoded[1:]
                result.append((sym_type, sym_name))

        return result, pos
