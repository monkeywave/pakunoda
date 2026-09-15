"""BTF blob scanner with 4-stage validation pipeline.

Finds BTF (BPF Type Format) blobs in raw memory dumps by scanning
for the magic bytes 0xEB9F, then progressively validating candidates
through increasingly expensive checks.
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Sequence
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScannerWave, ScanRegion
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    BTF_HDR_MAX_SIZE,
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
    KERNEL_BTF_FINGERPRINTS,
    KERNEL_BTF_MIN_TOTAL_SIZE,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.errors import CorruptedDataError, OutOfBoundsError, TruncatedDataError
from pakunoda.parsers.btf.header import BTFSections, decode_btf_sections
from pakunoda.parsers.btf.layout import layout_table_for
from pakunoda.parsers.btf.shape import find_type_section_defect
from pakunoda.scanners.base import (
    Scanner,
    has_min_metadata_value,
    ordered_scan_regions,
)

if TYPE_CHECKING:
    from pakunoda.core.deadline import Deadline

logger = logging.getLogger(__name__)


# Graduated radius search near banner locations.  Banner, BTF, and kallsyms
# typically live in .rodata within single-digit MB of each other on x86_64.
# The scanner widens the radius progressively; the full-dump fallback only
# triggers when no kernel-sized BTF is found at any radius (see
# has_kernel_sized_btf).  Hoisted to module level so tests can patch it.
_BANNER_RADII: list[int] = [
    4 * 1024 * 1024,    # 4 MB — covers typical .rodata span
    32 * 1024 * 1024,   # 32 MB — generous .rodata + padding
    128 * 1024 * 1024,  # 128 MB — wide fallback before full scan
]

#: Ceiling on the match list the blind full-dump scan materialises.
#:
#: A memory bound, not a working limit, and specifically not a bound on effort:
#: `scan_pattern` builds an eager list, so the dump is scanned to the end
#: regardless and this only caps how many offsets are held at once. Measured, a
#: whole-dump scan for the two-byte BTF magic yields 1821 matches on a 6.4 GB
#: x86_64 image and 4612 on an 8.58 GB ARM64 one, so 100k sits about 20x clear
#: of anything observed while keeping the pathological case to a few MB rather
#: than tens. Raising it is safe; lowering it below ~10k would restore the
#: cut-off this exists to avoid.
_BLIND_SCAN_MATCH_CEILING: int = 100_000

#: Match cap for the two window-bounded stages (narrowed regions, banner radii).
#:
#: Left as the literal it has always been, and named only so the three stages
#: read as one algorithm. It is not the same kind of number as the ceiling
#: above: those regions are bounded by construction -- explicit extents, or a
#: radius around a banner -- so a cap on matches within them is a limit on a
#: small window rather than a cut-off on the dump.
_WINDOWED_SCAN_CAP: int = 256


def has_kernel_sized_btf(results: list[ScanResult]) -> bool:
    """Return True if any result looks like a vmlinux BTF, not a program BTF."""
    return has_min_metadata_value(results, "total_size", KERNEL_BTF_MIN_TOTAL_SIZE)


def type_walk_rejection(
    blob: bytes, sections: BTFSections, endian: str
) -> str | None:
    """Why *blob*'s type section is not a run of type records, or None.

    A header copy inside a live `struct btf` tiles and passes every cheap
    probe, and a kernel-sized one used to end the banner-radius search before
    the real vmlinux BTF was reached. Walking the records is what tells them
    apart; see `pakunoda.parsers.btf.shape`.
    """
    try:
        layouts = layout_table_for(blob, sections, endian)
    except (CorruptedDataError, TruncatedDataError) as exc:
        return f"layout section unusable: {exc}"
    type_start = sections.hdr_len + sections.type_off
    type_end = type_start + sections.type_len
    if type_end > len(blob):
        return "type section extends beyond the blob"
    types = memoryview(blob)[type_start:type_end]
    defect = find_type_section_defect(types, layouts, endian)
    if defect is None:
        return None
    return (
        f"type_id {defect.type_id} at type-section offset {defect.offset:#x}: "
        f"{defect.reason}"
    )


def _log_type_walk_rejection(offset: int, total_size: int, rejection: str) -> None:
    """Log a type-walk rejection: INFO for a kernel-sized blob, DEBUG otherwise.

    A kernel-sized header that fails the walk is the decoy that once ended the
    search early, so an operator reading INFO should see it; the small blobs a
    two-byte magic sweep turns up by the dozen stay out of the way.
    """
    level = logging.INFO if total_size >= KERNEL_BTF_MIN_TOTAL_SIZE else logging.DEBUG
    logger.log(level, "BTF at %#x: rejected, %s", offset, rejection)


class BTFScanner(Scanner):
    """Locate BTF blobs in memory dumps via magic + validation.

    Validation pipeline (each stage filters cheaply before expensive reads):
    1. Magic check: 0xEB9F on 4-byte aligned offsets
    2. Header validation: version, flags, sizes, section consistency
    3. String section probe: null-start, printable ASCII
    4. Kernel fingerprint: known type names in string section
    5. Type walk: the type section tiles as sizeable, non-zero-kind records
    """

    def __init__(
        self,
        banner_phys_hints: Sequence[int] | None = None,
        narrowed_scan_regions: Sequence[tuple[int, int]] | None = None,
        *,
        exhaustive: bool = False,
        exclude_offsets: frozenset[int] = frozenset(),
    ) -> None:
        """*exhaustive* and *exclude_offsets* serve the pipeline's re-scan.

        A kernel-sized candidate normally ends the search, which is right
        until that candidate fails to parse: then the stop has hidden every
        candidate behind it. *exhaustive* runs every stage regardless, and
        *exclude_offsets* pre-seeds the dedup set so candidates already tried
        are neither re-validated nor returned. The defaults change nothing.
        """
        self._banner_hints = banner_phys_hints or []
        self._narrowed_regions = narrowed_scan_regions or []
        self._exhaustive = exhaustive
        self._exclude_offsets = exclude_offsets

    @property
    def name(self) -> str:
        return "btf"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.PRIMARY

    def can_run(
        self, dump: MemoryDump, arch: ArchDefinition | None
    ) -> bool:
        return True

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        # An architecture's regions order the blind sweep; they never bound it,
        # and without an architecture there is simply nothing to order by. Both
        # cases are the same sweep, so `ordered_scan_regions` bounds both on the
        # dump's own readable ranges.
        #
        # The test this replaces -- append a fallback only when the highest arch
        # region ends below `len(dump)` -- was wrong in both directions, because
        # it compared a *physical* end against a *file* length and because a
        # maximum end says nothing about the bytes below the lowest start.
        # Measured, it suppressed the fallback entirely on the ARM64 capture
        # (25.07 % of readable bytes scanned, and zero vmlinux BTF found where
        # the whole image holds three copies) and left x86 captures smaller than
        # the 1 GB top of `X86_64Arch.btf_scan_regions` missing their first
        # 16 MB: 93.75 % on `victoria-v8.memdump.img`, 98.47 % on the CentOS 7
        # LiME.
        if arch is not None:
            magic = arch.btf_magic_bytes()
            hints: Sequence[ScanRegion] = arch.btf_scan_regions
            fallback = "full dump fallback"
        else:
            magic = struct.pack("<H", BTF_MAGIC)
            hints = ()
            fallback = "full dump (no arch)"
        regions = ordered_scan_regions(dump, hints, fallback, alignment=4)

        # Stage 1a: Graduated radius search near banner locations.
        # Radius list hoisted to module level (_BANNER_RADII) so tests can
        # patch it; semantics match original behaviour.

        # Use max physical address (not file size) for clamping.
        # LiME dumps have physical addresses that can exceed file size.
        #
        # `default=0` rather than a bare `max()`, because a format is allowed
        # to declare no ranges at all: `detect_format` returns `ELFCoreFormat`
        # for anything beginning `\x7fELF` without checking that a PT_LOAD is
        # present, so an ordinary ET_REL object file or a truncated core parses
        # to zero segments. The bare call raised `ValueError: max() iterable
        # argument is empty` there -- a builtin, not a `PakunodaError`, which
        # `Pipeline.run`'s outermost `except Exception` reports as "Unexpected
        # error" after aborting the whole run, telling an operator nothing they
        # can act on.
        #
        # 0 is a decline, not a fallback. It clips both hint stages below to an
        # empty region, so each skips itself, and the blind sweep is untouched:
        # `ordered_scan_regions` bounds that on the dump's own
        # `readable_ranges`, which is the set `scan_pattern` would have
        # intersected against anyway. Deliberately not
        # `profile_probe.max_physical_address`, whose `default=len(dump)`
        # invents an end-of-RAM the format never claimed and bounds a physical
        # range by a file length; `init_task.synthesize_init_task_va` refuses
        # the same substitution at its own sibling site, for the same reason.
        phys_end = max((e for _, e in dump.format.physical_ranges()), default=0)
        # `phys_end == 0` rather than an emptiness test on the list, because 0
        # is the condition that actually empties both stages below and an
        # emptiness test is not: `RawFormat(0)` reports `[(0, 0)]`, which is
        # non-empty and still yields a zero ceiling. That particular format is
        # not reachable through `MemoryDump` -- it refuses an empty file with
        # `MemoryMapError` first -- so it is the clearest illustration rather
        # than the live case; the live one is the zero-segment `ELFCoreFormat`
        # below, where both spellings agree. The predicate is written for the
        # condition itself so a future format that reports a degenerate range
        # does not have to be noticed. (`synthesize_init_task_va`
        # does spell its own sibling guard as an emptiness test; on a
        # zero-length raw dump the two therefore disagree, benignly -- its
        # region is built and matches nothing. Noted rather than unified: they
        # answer the same predicate with deliberately different policies.)
        # Gated on a stage having been asked for, so a `BTFScanner()` with
        # neither hints nor narrowed regions does not warn about skipping two
        # searches it never had.
        #
        # The message deliberately does NOT say the full sweep will cover for
        # this. It will not: no format here can serve a byte the physical list
        # does not reach -- `RawFormat` and `LiMEFormat` return the identical
        # list from `readable_ranges`, and `ELFCoreFormat` derives both from
        # one `_segments` list -- so a dump whose ceiling is zero offers the
        # blind sweep nothing either. `test_the_format_declares_nothing` pins
        # that for the zero-segment case.
        if phys_end == 0 and (self._narrowed_regions or self._banner_hints):
            logger.warning(
                "%s dump declares no physical memory, so there is no "
                "end-of-RAM to clip a search window against; the "
                "banner-adjacent and research-narrowed BTF searches are "
                "skipped. A format in this state serves no bytes to the full "
                "sweep either, so a 'no BTF found' result here says nothing "
                "about the image -- it says the file declares no memory.",
                dump.format.name,
            )
        results: list[ScanResult] = []
        seen: set[int] = set(self._exclude_offsets)

        # Stage 0: Search research-narrowed regions first (Mode A)
        if self._narrowed_regions:
            for nr_start, nr_end in self._narrowed_regions:
                nr_start = max(0, nr_start)
                nr_end = min(phys_end, nr_end)
                if nr_start >= nr_end:
                    continue
                hint_region = ScanRegion(
                    start=nr_start,
                    end=nr_end,
                    alignment=4,
                    description=f"research-narrowed region [{nr_start:#x}, {nr_end:#x})",
                )
                self._collect_candidates(
                    dump, magic, hint_region, arch, config,
                    seen=seen, results=results, scan_cap=_WINDOWED_SCAN_CAP,
                    deadline=deadline,
                )
            # Only stop here when a kernel-sized BTF was found. A tiny
            # program BTF (eBPF prog) passing validation is not a hit -- the
            # same reason stage 1 gates on has_kernel_sized_btf instead of
            # `if results`: `if results` returns on the first candidate a
            # narrowed region produces, and a narrowed region has no reason
            # to contain the vmlinux BTF rather than some program's. Falling
            # through costs nothing extra -- results and seen are already
            # threaded into the stages below, so what was found here is kept,
            # not re-validated.
            if self._may_stop_at(results):
                logger.info(
                    "Found kernel-sized BTF among %d candidates in "
                    "research-narrowed regions",
                    len(results),
                )
                results.sort(key=lambda r: r.confidence, reverse=True)
                return results

        if self._banner_hints:
            for radius in _BANNER_RADII:
                for hint in self._banner_hints:
                    region_start = max(0, hint - radius)
                    region_end = min(phys_end, hint + radius)
                    if region_start >= region_end:
                        continue
                    hint_region = ScanRegion(
                        start=region_start,
                        end=region_end,
                        alignment=4,
                        description=f"banner-adjacent BTF at {hint:#x} (r={radius // (1024*1024)}MB)",
                    )
                    self._collect_candidates(
                        dump, magic, hint_region, arch, config,
                        seen=seen, results=results, scan_cap=_WINDOWED_SCAN_CAP,
                        deadline=deadline,
                    )

                # Only stop widening when a kernel-sized BTF was found. Tiny
                # program BTFs (eBPF progs) passing validation must not be
                # treated as a hit — on ARM64 the banner can be >128 MB from
                # the real vmlinux BTF, so we need the wider radii / full scan.
                if self._may_stop_at(results):
                    break

        # Full-dump scan when the banner-radius search did not find a
        # kernel-sized BTF (the real vmlinux BTF is outside every radius).
        if not self._may_stop_at(results):
            # The cap belongs on validated candidates, not on raw magic matches.
            #
            # `scan_pattern` returns the moment it has `max_results` hits, in
            # ascending physical order, so a cap applied there is a cut-off on
            # *looking*: everything past it is never validated, never ranked and
            # never seen by the caller. A kernel's BTF appears two or three
            # times in physical memory, the low-addressed copy typically torn,
            # an intact one higher up -- and the intact copy is exactly what the
            # old cut-off discarded. Measured, it is magic match 1707 of 1821 on
            # a 6.4 GB x86_64 dump and 3996 of 4612 on an 8.58 GB ARM64 one,
            # against a cap of 1024. Both intact copies also rank *higher* (0.6
            # against 0.5), so ranking would have chosen correctly had it ever
            # been given the chance, and `pipeline.py` already parses every
            # candidate and keeps the best -- it simply never received this one.
            #
            # What the ceiling is honestly worth: `scan_pattern` builds an eager
            # list, so the whole dump is scanned either way and this bounds the
            # length of that list, not the work of producing it. The break
            # bounds validation, which is the expensive part -- each candidate
            # is a read. Neither ever binds in practice: those two dumps yield 4
            # and 8 validated candidates from 1821 and 4612 matches.
            self._collect_candidates(
                dump, magic, regions, arch, config,
                seen=seen, results=results,
                scan_cap=_BLIND_SCAN_MATCH_CEILING,
                result_cap=config.max_scan_results_per_scanner,
                deadline=deadline,
            )

        logger.debug("BTF magic matches: %d", len(seen))

        # Sort by confidence (highest first)
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results

    def _may_stop_at(self, results: list[ScanResult]) -> bool:
        """Whether *results* end the search: a kernel-sized hit, unless exhaustive.

        Only a candidate whose blob was read counts. An unreadable kernel-sized
        header carries no data, so nothing downstream can parse it, and letting
        it end the search would hide every readable candidate behind it.
        """
        if self._exhaustive:
            return False
        return has_kernel_sized_btf([r for r in results if r.data is not None])

    def _collect_candidates(
        self,
        dump: MemoryDump,
        magic: bytes,
        regions: ScanRegion | Sequence[ScanRegion],
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        *,
        seen: set[int],
        results: list[ScanResult],
        scan_cap: int,
        result_cap: int | None = None,
        deadline: Deadline | None = None,
    ) -> None:
        """Validate every unseen magic match in *regions*, appending the hits.

        All three search stages do this, and used to do it in three places: the
        two windowed ones with a small cap over a region bounded by construction,
        the blind one over the whole dump. Keeping them apart meant the blind
        stage's cap-placement fix looked like a different algorithm from its two
        neighbours when it differs only by *result_cap*.

        *scan_cap* bounds the match list `scan_pattern` materialises;
        *result_cap*, when given, stops validating once that many candidates
        have survived. The distinction matters and is the whole of the fix at
        the call site above: a bound on matches is a bound on looking.

        *seen* is shared across stages on purpose -- the blind scan re-yields
        everything the windowed stages already examined, and skipping those
        avoids re-reading each one.

        *deadline* is checked once before the sweep and once per *unseen*
        match. The first is what bounds the windowed stages, which call this in
        a loop over radii and hints; the second bounds validation, which is a
        read each and the expensive half. Neither can interrupt `scan_pattern`
        itself: it materialises an eager list, so by the time the loop body
        runs first the whole window has already been swept.

        Below the `seen` skip rather than above it, because a skipped offset
        does no I/O: the blind sweep deliberately re-yields everything the
        windowed stages examined, and measured over 100,000 pre-seen matches a
        checkpoint above the skip costs 53-85 % on top of the 20 ns set lookup
        it would be guarding, for nothing worth interrupting.
        """
        if deadline is not None:
            deadline.check("BTF magic sweep")
        window = [regions] if isinstance(regions, ScanRegion) else list(regions)
        for offset in dump.scan_pattern(magic, window, max_results=scan_cap):
            if offset in seen:
                continue
            if deadline is not None:
                deadline.check("BTF candidate validation")
            seen.add(offset)
            result = self._validate_candidate(dump, offset, arch, config)
            if result is None:
                continue
            results.append(result)
            if result_cap is not None and len(results) >= result_cap:
                logger.info(
                    "BTF scan stopped at %d validated candidates "
                    "(%d magic matches validated so far)",
                    len(results), len(seen),
                )
                return

    def _validate_candidate(
        self,
        dump: MemoryDump,
        offset: int,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> ScanResult | None:
        """Run 4-stage validation on a BTF candidate."""
        endian = arch.endianness.value if arch else "<"
        evidence: list[str] = ["magic_ok"]

        # Stage 2: Header validation
        try:
            header_data = dump.read(offset, BTF_HDR_MIN_SIZE)
        except Exception:
            return None

        if len(header_data) < BTF_HDR_MIN_SIZE:
            return None

        # Parse header with unsigned hdr_len
        magic, version, flags = struct.unpack_from(f"{endian}HBB", header_data, 0)
        hdr_len = struct.unpack_from(f"{endian}I", header_data, 4)[0]

        # The version gate is deliberately *below* the structural checks, not
        # here where the field is read. The magic this scanner sweeps for is
        # two bytes, so most hits are ordinary data in which the third byte is
        # an arbitrary number -- and warning on each one buried a real run in
        # about 250 lines announcing versions 8, 110, 200 and 255 for bytes
        # that were never BTF. A candidate has to survive `hdr_len`, section
        # tiling and the size bounds before its version byte means anything.
        if hdr_len < BTF_HDR_MIN_SIZE or hdr_len > BTF_HDR_MAX_SIZE:
            return None

        # Re-read the whole header: from Linux 7.1 it is 32 bytes, and the
        # trailing pairs carry the kind-layout section this parser needs.
        if hdr_len > BTF_HDR_MIN_SIZE:
            try:
                header_data = dump.read(offset, hdr_len)
            # A header we cannot read whole is a header we cannot validate.
            except (OutOfBoundsError, OSError, struct.error):
                return None

        # Section consistency.  Generic over however many (off, len) pairs the
        # header declares, so a container that grows again does not need this
        # check rewritten -- the hard-coded version of it is what rejected
        # every 7.2 vmlinux BTF.  See parsers.btf.header.
        sections = decode_btf_sections(header_data, hdr_len, endian)
        if sections is None:
            return None

        type_off, type_len = sections.type_off, sections.type_len
        str_off, str_len = sections.str_off, sections.str_len

        total_size = sections.total_size
        if total_size < config.min_btf_size_bytes or total_size > config.max_btf_size_bytes:
            return None

        if type_len == 0 or str_len == 0:
            return None

        # Now the header fields are worth reporting: whatever this is, it has a
        # header whose declared sections tile a payload of plausible size, so a
        # version this parser does not implement is the interesting kind of
        # news rather than a coincidence in unrelated bytes. Both field checks
        # live here rather than one here and one at the read, so there is a
        # single rule about when a header field may be believed.
        if flags != 0:
            logger.debug(
                "BTF at %#x: non-zero flags %#x (future format?)", offset, flags
            )
        if version > BTF_VERSION:
            logger.warning(
                "BTF at %#x declares version %d; this parser implements "
                "version %d and will not guess at a newer container",
                offset, version, BTF_VERSION,
            )
        if version != BTF_VERSION:
            return None

        evidence.append("header_valid")
        if sections.has_layout:
            evidence.append("layout_section")
        if sections.extra:
            logger.debug(
                "BTF at %#x declares %d section(s) beyond types/strings/layout",
                offset, len(sections.extra),
            )

        # Neutralised, deliberately kept.  This block once read a u32 at
        # header offset 24 and called it `type_id_off`, treating a non-zero
        # value as a split-BTF marker.  No such field has ever existed in
        # `struct btf_header`, and from Linux 7.1 that u32 is `layout_off` --
        # non-zero exactly when the blob is the vmlinux BTF we are hunting, so
        # the block rejected the one candidate that mattered.
        #
        # The guard now admits only a 28-byte header, which no producer emits:
        # the container has been 24 bytes since 2018 and 32 since Linux 7.1.
        # It is not *unreachable* -- `hdr_len` comes from the image, and 28
        # passes the range gate above -- so a corrupt candidate can still land
        # here and be rejected on a field that means nothing. That costs one
        # junk candidate and is the price of keeping the block.  Split BTF is
        # really detected by the string-section probe below.
        if BTF_HDR_MIN_SIZE + 4 <= hdr_len < BTF_HDR_WITH_LAYOUT_SIZE:
            try:
                extra = dump.read(offset + BTF_HDR_MIN_SIZE, 4)
                type_id_off = struct.unpack_from(f"{endian}I", extra, 0)[0]
                if type_id_off != 0:
                    logger.debug("BTF at %#x: split BTF (module), skipping", offset)
                    return None
            # A candidate whose header runs off the end of its physical range
            # cannot be probed for split BTF; treat it as unmarked, not fatal.
            except (OutOfBoundsError, OSError, struct.error):
                pass

        # Stage 3: String section probe
        str_section_start = offset + hdr_len + str_off
        try:
            str_sample = dump.read(str_section_start, min(4096, str_len))
        # str_off/str_len come from an unverified header and can point past the
        # end of the range the header sits in — that is a rejected candidate,
        # not a failed scan.
        except (OutOfBoundsError, OSError, struct.error):
            return None

        if len(str_sample) == 0 or str_sample[0] != 0:
            # A base BTF's string section opens with the empty string, so that
            # name_off == 0 reads as "anonymous".  Split (per-module) BTF
            # continues the base blob's offsets and so does not, which is the
            # authoritative test -- the same one the kernel applies in
            # btf_parse_str_sec.  There is no header field that marks a blob
            # as split.
            logger.debug(
                "BTF at %#x: string section does not open with NUL "
                "(split/module BTF, or not a string section)", offset,
            )
            return None

        # Check printable ASCII ratio
        printable = sum(1 for b in str_sample if 32 <= b <= 126 or b == 0)
        ratio = printable / len(str_sample)
        if ratio < 0.9:
            return None

        evidence.append("string_section_valid")

        # Stage 4: Kernel fingerprint
        fingerprints_found = 0
        for fp in KERNEL_BTF_FINGERPRINTS:
            # Search with null terminators for exact match
            if fp + b"\x00" in str_sample or b"\x00" + fp + b"\x00" in str_sample:
                fingerprints_found += 1

        if fingerprints_found >= 1:
            evidence.append("kernel_fingerprint")
        if fingerprints_found >= 5:
            evidence.append("strong_kernel_fingerprint")

        # Compute confidence
        confidence = 0.3  # base: magic + header
        if "string_section_valid" in evidence:
            confidence += 0.2
        if fingerprints_found >= 1:
            confidence += 0.1
        if fingerprints_found >= 3:
            confidence += 0.1
        if fingerprints_found >= 5:
            confidence += 0.1
        if fingerprints_found >= 8:
            confidence += 0.1
        confidence = min(confidence, 0.99)

        # Extract full BTF blob
        try:
            btf_blob = dump.read(offset, total_size)
        except Exception:
            btf_blob = None

        # Stage 5: the type section must tile as type records. Done on the
        # blob just read rather than a second read; an unreadable blob keeps
        # the historical behaviour (reported, with no data).
        if btf_blob is not None:
            rejection = type_walk_rejection(btf_blob, sections, endian)
            if rejection is not None:
                _log_type_walk_rejection(offset, total_size, rejection)
                return None

        metadata: dict[str, object] = {
            "hdr_len": hdr_len,
            "type_off": type_off,
            "type_len": type_len,
            "str_off": str_off,
            "str_len": str_len,
            "layout_off": sections.layout_off,
            "layout_len": sections.layout_len,
            "extra_sections": sections.extra,
            "total_size": total_size,
            "fingerprints_found": fingerprints_found,
        }

        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            artifact_type="btf",
            data=btf_blob,
            metadata=dict(metadata),
        )
