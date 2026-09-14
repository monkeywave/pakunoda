"""Tests for `KallsymsScanner._read_forward_address_table`.

The forward table (kernel 6.4+) stores `[offsets: i32 * num_syms]
[relative_base: PTR]` immediately after `token_index`.  The method tries,
in order: (1) a direct lookup using the markers-derived symbol-count
estimate, (2) a direct lookup using the backward-walk symbol count,
(3) a hardened forward scan that verifies both the candidate base and the
i32 immediately preceding it, and (4) inferring the base from a link-time
KIMAGE_VADDR constant when the stored value is the literal zero of an
un-relocated image.  Each class below isolates one of those strategies, or
one of the two final gates (cross-validation against the caller's
`num_syms`, and the offset-resolution sanity check) that run after a
strategy has picked a candidate.

All four strategies read the same container shape: offsets after
token_index with a `kallsyms_relative_base` word after them.  The strategy
varies, the container does not, which is why every test below that reaches
a base asserts `base.container == CONTAINER_FORWARD_BASE_RELATIVE`.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    _MIN_NUM_SYMS_SCAN,
    CONTAINER_FORWARD_BASE_RELATIVE,
    FORWARD_UNDECIDED,
    ForwardTableContext,
    KallsymsScanner,
    ResolvedBase,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition

# The two ARM64 link bases the corpus has observed, and the release window
# that separates them -- see kallsyms_scanner.py's `_inferred_base_candidates`
# docstring and tests/unit/scanners/test_kallsyms_scanner.py's
# TestInferredBaseCandidates, which this file deliberately does not duplicate.
PRE_6_6_BASE = 0xFFFF_8000_0800_0000
POST_6_6_BASE = 0xFFFF_8000_8000_0000

#: Deliberately **not** `kallsyms_scanner.AddressTableReading`, which the two
#: sibling modules now import: the helpers below return the two halves
#: separately so a test can assert that a reader declined, so each element is
#: independently optional. Named apart so the difference is visible.
_PartialReading = tuple[list[int] | None, ResolvedBase | None]


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


def _write_sparse_temp(size: int, payloads: dict[int, bytes]) -> Path:
    """Temp file of `size` bytes with `payloads` written at given offsets.

    The gaps are filesystem holes, which mmap reads back as zeroes -- identical
    to a zero-filled buffer for these tests, without allocating or writing
    `size` bytes in Python.
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.truncate(size)
        for offset, payload in payloads.items():
            f.seek(offset)
            f.write(payload)
    return Path(f.name)


def resolve_forward_at_path(
    path: Path,
    *,
    num_syms: int,
    arch: ArchDefinition,
    markers_estimated_num_syms: int = 0,
    kernel_version: str = "",
    offsets_phys: int = 0,
    configure_scanner: Callable[[KallsymsScanner], None] | None = None,
) -> _PartialReading:
    """Drive `_read_forward_address_table` against an already-written dump.

    Public, and named for the reader it drives, because three test modules
    reach it: this file, and both forward-strategy classes in
    test_kallsyms_scanner.py.

    Shared by `_resolve` (which writes `data` verbatim to a temp file) and
    tests that build a sparse fixture directly via `_write_sparse_temp`. The
    base rides on the return value, so a failed read is normalised to
    `(None, None)` rather than leaving a stale base on the scanner. This is
    the one place the classify-then-read pairing is spelled out; the
    strategy-4 test below and `TestForwardTableInferredBase._resolve` in
    test_kallsyms_scanner.py both come through here.

    The context comes from the real `_classify_forward_container` rather than
    being hand-built, so the reader is driven with exactly what the dispatcher
    would hand it -- including on the inputs below whose verdict is
    `undecided`, which is the state strategies 3 and 4 exist to serve. What
    this file tests is unchanged: the forward reader in isolation, all four
    strategies, whatever the classifier made of the bytes.

    `configure_scanner` runs against the freshly built scanner before it is
    asked anything, which is what lets the strategy-4 test substitute its own
    `_inferred_base_candidates` without rebuilding the pairing.
    """
    with MemoryDump(path) as dump:
        scanner = KallsymsScanner(kernel_version=kernel_version)
        if configure_scanner is not None:
            configure_scanner(scanner)
        ctx = scanner._classify_forward_container(
            ForwardTableContext(
                dump=dump,
                offsets_phys=offsets_phys,
                num_syms=num_syms,
                arch=arch,
                markers_estimated_num_syms=markers_estimated_num_syms,
                all_decoded=(),
                anchors_phys={},
                verdict=FORWARD_UNDECIDED,
                base_word=None,
                self_relative_offsets=None,
            )
        )
        reading = scanner._read_forward_address_table(ctx)
        return reading if reading is not None else (None, None)


def _resolve(
    data: bytes,
    *,
    num_syms: int,
    arch: ArchDefinition,
    markers_estimated_num_syms: int = 0,
    kernel_version: str = "",
    offsets_phys: int = 0,
) -> _PartialReading:
    """Write *data* to a temp dump and drive `_read_forward_address_table`."""
    path = _write_temp(data)
    try:
        return resolve_forward_at_path(
            path,
            num_syms=num_syms,
            arch=arch,
            markers_estimated_num_syms=markers_estimated_num_syms,
            kernel_version=kernel_version,
            offsets_phys=offsets_phys,
        )
    finally:
        path.unlink()


class TestForwardTableUnreadableRegion:
    """`dump.read` raising must fail the whole read, not propagate.

    The `data = dump.read(...)` call is wrapped in a bare
    `except Exception: return None`.  A too-small dump makes `MemoryDump.read`
    raise `OutOfBoundsError` because `offsets_phys + max_read` runs past the
    file, which is the routine case for a hint that lands close to the end of
    a truncated capture.
    """

    def test_a_dump_too_small_for_max_read_yields_no_reading(self) -> None:
        # num_syms=0, markers_estimated_num_syms=0 => best_estimate=0, so
        # max_read = min(0*4 + 8 + 1024, 8 MiB) = 1032 bytes. A 16-byte dump
        # cannot satisfy dump.read(0, 1032), so MemoryDump.read raises
        # OutOfBoundsError before a single strategy runs.
        resolved, base = _resolve(b"\x00" * 16, num_syms=0, arch=AArch64Arch())

        assert resolved is None
        assert base is None


class TestForwardTableMarkersEstimateStrategy:
    """Strategy 1: direct lookup at the markers-derived candidate count.

    The loop walks `candidate_n` downward from the markers estimate. This is
    the only strategy whose buffer-length gate (`rb_offset + pointer_size >
    len(data)`) can actually fail, because `max_read` is otherwise always
    sized with headroom for the very estimate that seeds the loop -- except
    when that estimate is large enough to hit the method's hard 8 MiB read
    cap. Choosing an estimate exactly at the 2**21 boundary makes the top two
    candidates overflow the capped buffer before the third one lands on data.
    """

    def test_top_two_candidates_overflow_the_capped_buffer_then_the_third_hits(
        self,
    ) -> None:
        cap = 8 * 1024 * 1024
        markers_estimate = cap // 4  # 2_097_152

        # best_estimate = max(0, markers_estimate) = markers_estimate, so the
        # unclamped max_read would be markers_estimate*4 + 8 + 1024 =
        # cap + 1032, which the method clamps down to exactly `cap` bytes.
        # candidate_n = markers_estimate:      rb_offset = cap        -> cap+8  > cap  (continue)
        # candidate_n = markers_estimate - 1:  rb_offset rounds up to cap (same) -> continue
        # candidate_n = markers_estimate - 2:  rb_offset = cap - 8    -> cap    <= cap (fits)
        accepted_candidate_n = markers_estimate - 2
        rb_offset = accepted_candidate_n * 4  # 8_388_600, already 8-aligned
        payload = struct.pack("<Q", POST_6_6_BASE)  # 8 bytes: AArch64Arch().pointer_size
        path = _write_sparse_temp(cap, {rb_offset: payload})
        try:
            resolved, base = resolve_forward_at_path(
                path,
                num_syms=0,
                arch=AArch64Arch(),
                markers_estimated_num_syms=markers_estimate,
            )
        finally:
            path.unlink()

        assert resolved is not None
        assert base is not None
        assert base.value == POST_6_6_BASE
        assert base.strategy == "forward_markers_num_syms"
        assert base.container == CONTAINER_FORWARD_BASE_RELATIVE
        # num_syms was 0, so read_count fell back to actual_num_syms, which
        # is candidate_n itself -- proof the loop did NOT stop at either of
        # the two out-of-bounds candidates above it.
        assert len(resolved) == accepted_candidate_n
        # Every offset in the table is 0, so every address is bare relative_base.
        assert resolved[0] == POST_6_6_BASE
        assert resolved[-1] == POST_6_6_BASE


class TestForwardTableBackwardWalkStrategy:
    """Strategy 2: direct lookup at `num_syms * 4` (the backward-walk count).

    Unlike strategy 1 this is a plain `if`, not a loop -- there is exactly
    one candidate, and it either is or is not acceptable.
    """

    def test_accepts_the_base_at_the_caller_supplied_num_syms(self) -> None:
        num_syms = 64
        relative_base = 0xFFFF_FFFF_8100_0000
        offsets = [i * 0x1000 for i in range(num_syms)]
        body = struct.pack(f"<{num_syms}i", *offsets)
        body += struct.pack("<Q", relative_base)
        # max_read = num_syms*4 + pointer_size + 1024 = 1288, and dump.read
        # raises rather than truncating, so the dump must be at least that
        # long or the read never reaches this strategy at all.
        body += b"\x00" * 2000

        resolved, base = _resolve(body, num_syms=num_syms, arch=X86_64Arch())

        assert resolved is not None
        assert base is not None
        assert base.value == relative_base
        assert base.strategy == "forward_backward_walk_num_syms"
        assert base.container == CONTAINER_FORWARD_BASE_RELATIVE
        assert base.frame == "runtime"
        # addr = relative_base + (u32)offset, per _resolve_offsets' default arm.
        assert resolved[0] == relative_base
        assert resolved[10] == relative_base + 10 * 0x1000


def _build_scan_fallback_buffer(
    *,
    total_len: int,
    candidate_offset: int,
    base_value: int,
    prev_value: int,
    extra_marker_offset: int | None = None,
    extra_marker_value: int = 0,
) -> bytes:
    """Zero-filled buffer with one scan-fallback candidate, and optionally
    a second, smaller-index one meant to be rejected by the symbol-count
    floor before the real candidate is reached.
    """
    data = bytearray(total_len)
    data[candidate_offset - 4 : candidate_offset] = struct.pack("<i", prev_value)
    data[candidate_offset : candidate_offset + 8] = struct.pack("<Q", base_value)
    if extra_marker_offset is not None:
        data[extra_marker_offset : extra_marker_offset + 8] = struct.pack(
            "<Q", extra_marker_value
        )
    return bytes(data)


class TestForwardTableScanFallbackStrategy:
    """Strategy 3: the hardened forward scan used when strategies 1 and 2
    find nothing.

    `max_read` (and therefore how much of the dump the scan can even see) is
    `max(num_syms, markers_estimated_num_syms) * 4 + pointer_size + 1024`, so
    reaching a candidate near byte 40_000 needs one of those two counts to be
    large regardless of which strategy is under test. `MARKERS_ESTIMATE` is
    used for that here -- its own strategy-1 search window (top 257
    candidates below it) is chosen to sit above `CANDIDATE_OFFSET` so it
    finds nothing and falls through, leaving the scan to do the real work.
    """

    MARKERS_ESTIMATE = 10_300  # -> max_read = 10_300*4 + 8 + 1024 = 42_232
    TOTAL_LEN = 42_300
    CANDIDATE_OFFSET = 4 * _MIN_NUM_SYMS_SCAN  # byte 40_000, candidate_num == 10_000

    def test_a_candidate_below_the_symbol_count_floor_is_skipped(self) -> None:
        # A base-shaped value at byte 16 has candidate_num = 16 // 4 = 4,
        # under _MIN_NUM_SYMS_SCAN (10_000), so it must be passed over; the
        # real table starts at CANDIDATE_OFFSET (candidate_num == 10_000).
        data = _build_scan_fallback_buffer(
            total_len=self.TOTAL_LEN,
            candidate_offset=self.CANDIDATE_OFFSET,
            base_value=POST_6_6_BASE,
            prev_value=0,
            extra_marker_offset=16,
            extra_marker_value=POST_6_6_BASE,
        )

        resolved, base = _resolve(
            data,
            num_syms=0,
            arch=AArch64Arch(),
            markers_estimated_num_syms=self.MARKERS_ESTIMATE,
        )

        assert resolved is not None
        assert base is not None
        assert base.value == POST_6_6_BASE
        assert base.strategy == "forward_scan_fallback"
        assert base.container == CONTAINER_FORWARD_BASE_RELATIVE
        # If the byte-16 marker (candidate_num=4) had been accepted instead,
        # len(resolved) would be 4, not 10_000.
        assert len(resolved) == 10_000
        # Index 100 sits far from both markers, so its offset is the
        # zero-fill default: addr = relative_base + 0.
        assert resolved[100] == POST_6_6_BASE

    def test_an_implausible_preceding_offset_rejects_an_otherwise_valid_base(
        self,
    ) -> None:
        # Same base value, same position, but the i32 immediately before it
        # is far outside +/-_MAX_RELATIVE_OFFSET (0x1000_0000). The scan must
        # treat this as a false positive and keep scanning; since nothing
        # else in the buffer looks like a base, and num_syms=0 means
        # strategy 4 never activates, the whole read fails.
        data = _build_scan_fallback_buffer(
            total_len=self.TOTAL_LEN,
            candidate_offset=self.CANDIDATE_OFFSET,
            base_value=POST_6_6_BASE,
            prev_value=0x7FFF_FFFF,
        )

        resolved, base = _resolve(
            data,
            num_syms=0,
            arch=AArch64Arch(),
            markers_estimated_num_syms=self.MARKERS_ESTIMATE,
        )

        assert resolved is None
        assert base is None

    def test_cross_validation_rejects_a_scan_result_far_from_the_caller_count(
        self,
    ) -> None:
        # The scan finds a perfectly valid base at candidate_num=10_000, but
        # the caller's own num_syms (from the backward walk) says 3. A gap
        # that large means the scan found a false positive, so the result
        # must be discarded even though the base itself passed every other
        # gate. num_syms=3 does not affect max_read here because
        # markers_estimated_num_syms (10_300) is the larger of the two.
        data = _build_scan_fallback_buffer(
            total_len=self.TOTAL_LEN,
            candidate_offset=self.CANDIDATE_OFFSET,
            base_value=POST_6_6_BASE,
            prev_value=0,
        )

        resolved, base = _resolve(
            data,
            num_syms=3,
            arch=AArch64Arch(),
            markers_estimated_num_syms=self.MARKERS_ESTIMATE,
        )

        assert resolved is None
        assert base is None


class TestForwardTableInferredBaseSkipsUnacceptableCandidates:
    """Strategy 4's candidate loop must try the next candidate rather than
    give up when an earlier one fails `_is_acceptable_base`.

    Neither shipped ArchDefinition ever offers more than one candidate to
    this loop (AArch64's release gate returns a single base or none;
    x86_64 returns its one generic guess), so there is no real-world input
    that reaches the `continue` guarding
    `if not self._is_acceptable_base(kimage, arch)` inside that loop. The
    scanner's own
    `_inferred_base_candidates` is swapped out on the instance -- a plain
    attribute assignment, same technique as `_run_slow_path` in
    test_kallsyms_scanner.py -- to supply a synthetic two-candidate list.
    `_is_acceptable_base` itself is untouched, so the rejection of the first
    candidate is real, not mocked.
    """

    NUM_SYMS = 64

    def _dump_path(self) -> Path:
        # Forward layout with an un-relocated (zero) relative_base, so
        # strategies 1-3 all fail to find anything and strategy 4 runs.
        offsets = [i * 0x1000 for i in range(self.NUM_SYMS)]
        body = struct.pack(f"<{self.NUM_SYMS}i", *offsets)
        body += struct.pack("<Q", 0)
        body += b"\x00" * 4096
        return _write_temp(body)

    def test_first_candidate_rejected_second_candidate_used(self) -> None:
        arch = AArch64Arch()
        # The AArch64 linear-map floor: a real kernel VA, but below both
        # known link bases, so is_plausible_relative_base rejects it (see
        # TestIsAcceptableBase.test_rejects_the_linear_map_floor in
        # test_kallsyms_scanner.py).
        bad_candidate = 0xFFFF_0000_0000_0000
        good_candidate = POST_6_6_BASE

        def _use_the_two_candidates(scanner: KallsymsScanner) -> None:
            scanner._inferred_base_candidates = (  # type: ignore[method-assign]
                lambda _arch: (bad_candidate, good_candidate)
            )

        path = self._dump_path()
        try:
            resolved, base = resolve_forward_at_path(
                path,
                num_syms=self.NUM_SYMS,
                arch=arch,
                configure_scanner=_use_the_two_candidates,
            )
        finally:
            path.unlink()

        assert resolved is not None
        assert base is not None
        # If the `continue` guarding a rejected `_is_acceptable_base`
        # candidate were missing (or were a `break` instead), the loop would
        # stop at bad_candidate, fail _mostly_in_kernel, and
        # the for/else branch would leave relative_base unset -> None here.
        assert base.value == good_candidate
        assert base.strategy == "forward_inferred_kimage_vaddr"
        assert base.container == CONTAINER_FORWARD_BASE_RELATIVE
        assert base.frame == "link"
        assert resolved[0] == good_candidate
        assert resolved[10] == good_candidate + 10 * 0x1000


class TestForwardTableOffsetsExceedBuffer:
    """Strategy 4 sets `actual_num_syms = num_syms` unconditionally -- unlike
    strategies 1-3, nothing there bounds it against the data actually read.
    The bound is enforced afterwards, once, by a single
    `if read_count * 4 > len(data): return None` check.

    Reaching this requires num_syms large enough to hit the method's 8 MiB
    read cap (see TestForwardTableMarkersEstimateStrategy for why only the
    cap can make the buffer shorter than num_syms implies), which forces
    strategy 3 to exhaust the full capped buffer first. This is the one test
    in this file that scans a full 8 MiB, so it is slower than its
    neighbours by roughly a second.
    """

    def test_num_syms_past_the_8mib_cap_is_rejected_after_being_resolved(
        self,
    ) -> None:
        cap = 8 * 1024 * 1024
        num_syms = cap // 4 + 100_000  # comfortably past the cap boundary
        arch = AArch64Arch()

        # Strategy 4's own sanity gate (mono-increasing, all-positive) needs
        # a plausible-looking run of offsets at the middle of the (claimed)
        # num_syms array; give it one so the strategy actually fires instead
        # of leaving relative_base unset for an unrelated reason.
        mid_off = (num_syms // 2) * 4
        payload = struct.pack("<32i", *range(32))
        path = _write_sparse_temp(cap, {mid_off: payload})
        try:
            resolved, base = resolve_forward_at_path(
                path,
                num_syms=num_syms,
                arch=arch,
                kernel_version="6.8.0-106-generic",
            )
        finally:
            path.unlink()

        # Strategy 4 does resolve a base (candidate == POST_6_6_BASE, offsets
        # 0..31 are all in range) and sets actual_num_syms = num_syms, which
        # agrees with itself so cross-validation does not reject it. Only
        # the final read_count*4 > len(data) check catches that num_syms
        # claims more data than the capped 8 MiB buffer actually holds.
        assert resolved is None
        assert base is None


class TestForwardTableRejectsOffKernelResolution:
    """Even a fully accepted base and format must still be thrown out if
    resolving the offsets does not land in kernel space, per the final
    `if not self._mostly_in_kernel(resolved, kernel_va_min): return None`
    check.

    x86_64's ABSOLUTE_PERCPU encoding gives a concrete way to construct
    this: a positive i32 offset is read as an absolute (typically tiny,
    non-kernel) address, not added to relative_base. A table whose sampled
    middle is mostly percpu entries must fail `_mostly_in_kernel` even
    though the base itself was perfectly valid.
    """

    def test_a_mostly_percpu_middle_fails_the_kernel_range_check(self) -> None:
        relative_base = 0xFFFF_FFFF_8100_0000
        num_syms = 64
        # Indices 0-3: negative offsets, resolved via
        # relative_base - 1 - offset (always a kernel VA). Indices 4-63:
        # small positive percpu offsets, resolved as bare absolute
        # addresses -- far below any kernel VA.  _resolve_offsets' percpu
        # sniff looks at the whole table here (64 < the 500-sample cap), so
        # it sees both signs and switches into percpu mode.
        offsets = [-0x1000, -0x1010, -0x1020, -0x1030] + [
            0x100 + i * 0x10 for i in range(num_syms - 4)
        ]
        body = struct.pack(f"<{num_syms}i", *offsets)
        body += struct.pack("<Q", relative_base)
        # max_read = num_syms*4 + pointer_size + 1024 = 1288; pad past it.
        body += b"\x00" * 1200

        resolved, base = _resolve(body, num_syms=num_syms, arch=X86_64Arch())

        # _mostly_in_kernel samples the middle of the array (mid=32,
        # window [16:48)), which this layout fills entirely with the small
        # percpu offsets -- 0 of 32 samples clear the kernel VA floor, well
        # under the 3/4 threshold -- so the whole read is rejected even
        # though relative_base itself was accepted.
        assert resolved is None
        assert base is None
