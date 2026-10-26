"""Tests for `KallsymsScanner._read_address_table`'s absolute-format and
inferred-base branches.

`_read_address_table` decodes the old (pre-6.4), backward-read kallsyms
address table that sits immediately before `num_syms` in memory. It tries,
in order: (1) relative i32 offsets with a base *inferred* from a link-time
constant, when the stored base reads as the literal zero of an un-relocated
image (the "rebase loop"); (2) relative i32 offsets with a base read
straight from memory; (3) absolute u64 (pre-4.6 kernels, no
CONFIG_KALLSYMS_BASE_RELATIVE); (4) absolute u32 (32-bit architectures).

`TestReadAddressTableRelativeBase` and `TestBackwardTableBaseGate` in
test_kallsyms_scanner.py already cover strategy (2) and the common case of
strategy (1)'s offset resolution; this file covers the two absolute
strategies, the rebase loop inside strategy (1), and one documented defect
where none of the four strategies accept a percpu-shaped table even though a
real kernel produces exactly that shape.
"""

from __future__ import annotations

import struct

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.scanners.kallsyms_scanner import (
    _MAX_RELATIVE_OFFSET,
    CONTAINER_BACKWARD_ABSOLUTE_U32,
    CONTAINER_BACKWARD_ABSOLUTE_U64,
    CONTAINER_BACKWARD_BASE_RELATIVE,
    KallsymsScanner,
    ResolvedBase,
)


def _pack_table(
    addresses: list[int], fmt_char: str, elem_size: int, pad_len: int = 0
) -> tuple[bytes, int]:
    """Pack an address list into the on-disk backward-kallsyms tail shape.

    Lays out `pad_len` zero bytes, then `addresses` packed as little-endian
    `fmt_char` values, then `len(addresses)` (`num_syms`) as a little-endian
    u64 -- the mechanical tail every `_build_table` fixture below assembles,
    differing only in the address list itself, which is what documents each
    scenario and stays in each test class.

    Returns `(buf, num_syms_offset)`.
    """
    assert struct.calcsize(fmt_char) == elem_size
    num_syms = len(addresses)
    packed_addresses = struct.pack(f"<{num_syms}{fmt_char}", *addresses)
    packed_n = struct.pack("<Q", num_syms)
    pad = b"\x00" * pad_len
    buf = pad + packed_addresses + packed_n
    num_syms_offset = pad_len + len(packed_addresses)
    return buf, num_syms_offset


class TestBackwardAbsoluteU64Table:
    """Pre-4.6 x86_64 kernels (no CONFIG_KALLSYMS_BASE_RELATIVE) store the
    address table as bare 64-bit kernel VAs, with no separate base word.
    """

    NUM_SYMS = 64

    def _build_table(self) -> tuple[bytes, int, list[int]]:
        """8 bytes of leading pad, then NUM_SYMS ascending kernel VAs, then
        num_syms. The pad makes num_syms_offset non-zero and realistic, same
        as `TestReadAddressTableRelativeBase._build_table`.
        """
        addresses = [0xFFFF_FFFF_8100_0000 + i * 0x40 for i in range(self.NUM_SYMS)]
        buf, num_syms_offset = _pack_table(addresses, "Q", 8, pad_len=8)
        return buf, num_syms_offset, addresses

    def test_reads_absolute_u64_addresses_and_stamps_provenance(self) -> None:
        """The abs64 branch is reachable and its return is stamped correctly.

        Also pins the fall-through this table relies on to get there, not
        just the final result. Reading the word immediately before num_syms
        as a would-be `relative_base` yields the *last* packed address (a
        nonzero, in-range kernel VA), so the cheap floor test in
        `_is_acceptable_base` alone would wave it through. What actually
        stops strategy (2) is `_check_address_format` on the relative-i32
        offsets: a canonical kernel VA's low 32 bits, read as a signed i32,
        are a large negative value far outside the +/-256 MB window, so only
        the high 32-bit half of each packed Q (which decodes as -1, trivially
        in range) passes -- roughly half the 32-sample window, under the 75%
        bar -- so strategy (2) never fires and the abs64 branch is what
        actually answers.
        """
        buf, num_syms_offset, addresses = self._build_table()
        arch = X86_64Arch()

        pointer_size = arch.pointer_size
        rb_offset = num_syms_offset - pointer_size
        offsets_byte_size = self.NUM_SYMS * 4
        offsets_byte_size = ((offsets_byte_size + pointer_size - 1) // pointer_size) * pointer_size
        rel_table_start = rb_offset - offsets_byte_size
        candidate_rb = struct.unpack_from("<Q", buf, rb_offset)[0]

        # The candidate looks plausible under the floor test alone...
        assert candidate_rb != 0
        assert candidate_rb >= arch.kernel_text_vaddr_range[0]
        # ...but the relative-i32 format check on the same table rejects it,
        # which is what forces this input down to the abs64 branch below.
        assert not KallsymsScanner._check_address_format(
            buf,
            rel_table_start,
            min(32, self.NUM_SYMS),
            "<",
            "i",
            4,
            lambda v: -_MAX_RELATIVE_OFFSET <= v <= _MAX_RELATIVE_OFFSET,
        )

        scanner = KallsymsScanner()
        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            self.NUM_SYMS,
            arch,
            data_phys=0,
        )

        assert reading is not None
        resolved, base = reading
        assert resolved == addresses
        # The anchor offsets ride on the same return: the abs64 array starts
        # `NUM_SYMS * 8` bytes before num_syms, and an absolute layout names
        # it `kallsyms_addresses` with no `kallsyms_relative_base` at all.
        assert base == ResolvedBase(
            None,
            "backward_absolute_u64",
            "runtime",
            table_phys=num_syms_offset - self.NUM_SYMS * 8,
            table_symbol="kallsyms_addresses",
            container=CONTAINER_BACKWARD_ABSOLUTE_U64,
        )


class TestBackwardAbsoluteU32Table:
    """32-bit architectures store the address table as bare 32-bit kernel
    VAs. On a 64-bit `arch.pointer_size`, this table also has too little
    data before num_syms for either the relative or the abs64 strategy to
    even look at a non-negative table_start, so it is the only one that can
    return.
    """

    NUM_SYMS = 32

    def _build_table(self) -> tuple[bytes, int, list[int]]:
        addresses = [0xC010_0000 + i * 0x40 for i in range(self.NUM_SYMS)]
        buf, num_syms_offset = _pack_table(addresses, "I", 4)
        return buf, num_syms_offset, addresses

    def test_reads_absolute_u32_addresses_and_stamps_provenance(self) -> None:
        """The abs32 branch is reachable, even on a 64-bit arch, and its
        return is stamped correctly.

        With num_syms_offset = 128 on X86_64Arch's pointer_size=8:
        abs64_table_start = 128 - 32*8 = -128 (negative, abs64 skipped);
        rel_table_start = (128 - 8) - 128 = -8 (negative, relative skipped).
        Only abs32_table_start = 128 - 32*4 = 0 is non-negative, so abs32 is
        the only strategy with anywhere to read from.
        """
        buf, num_syms_offset, addresses = self._build_table()
        pointer_size = 8

        abs64_table_start = num_syms_offset - self.NUM_SYMS * 8
        rb_offset = num_syms_offset - pointer_size
        offsets_byte_size = self.NUM_SYMS * 4
        offsets_byte_size = ((offsets_byte_size + pointer_size - 1) // pointer_size) * pointer_size
        rel_table_start = rb_offset - offsets_byte_size
        abs32_table_start = num_syms_offset - self.NUM_SYMS * 4
        assert abs64_table_start < 0
        assert rel_table_start < 0
        assert abs32_table_start == 0

        scanner = KallsymsScanner()
        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            self.NUM_SYMS,
            X86_64Arch(),
            data_phys=0,
        )

        assert reading is not None
        resolved, base = reading
        assert resolved == addresses
        assert base == ResolvedBase(
            None,
            "backward_absolute_u32",
            "runtime",
            table_phys=abs32_table_start,
            table_symbol="kallsyms_addresses",
            container=CONTAINER_BACKWARD_ABSOLUTE_U32,
        )


class TestBackwardTableRejectsAbsolutePercpuShapedHead:
    """A table that is genuinely mostly-percpu is correctly rejected.

    R50 taught the absolute-format guards to sample the *middle* of the
    table instead of the head (see `_mid_sample_window` in
    kallsyms_scanner.py), because a real pre-4.6 x86_64 SMP kernel built
    with CONFIG_KALLSYMS_ABSOLUTE_PERCPU only ever has a few hundred percpu
    entries out of tens of thousands of symbols -- the percpu run is a small
    fraction of the table, not most of it.

    This fixture is 40 percpu entries followed by 24 kernel VAs (62.5%
    percpu), which is not representative of that real proportion. Even
    after the fix, the middle-sample window (entries 16-47 of 64) still
    contains 24 percpu entries and only 8 kernel VAs -- 25%, under the 75%
    bar -- so both absolute strategies still correctly reject it, and the
    relative-i32 strategy still falls through the same way it always did
    (its resolved addresses fail `_mostly_in_kernel`'s middle sample once
    ABSOLUTE_PERCPU mixed-sign resolution is applied). `_read_address_table`
    still returns None here, and that is the right answer: this fixture pins
    that the heuristic has a limit, not a defect. See
    `TestBackwardTableAcceptsRealisticPercpuProportion` below for the
    proportion a real kernel actually produces, which the fix does accept.
    """

    PERCPU_COUNT = 40
    VA_COUNT = 24

    def _build_table(self) -> tuple[bytes, int]:
        percpu = [0x1000 + i * 0x40 for i in range(self.PERCPU_COUNT)]
        vas = [0xFFFF_FFFF_8100_0000 + i * 0x40 for i in range(self.VA_COUNT)]
        addresses = percpu + vas
        buf, num_syms_offset = _pack_table(addresses, "Q", 8)
        return buf, num_syms_offset

    def test_percpu_shaped_head_yields_no_reading(self) -> None:
        buf, num_syms_offset = self._build_table()
        num_syms = self.PERCPU_COUNT + self.VA_COUNT
        scanner = KallsymsScanner()

        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            num_syms,
            X86_64Arch(),
            data_phys=0,
        )

        assert reading is None


class TestBackwardTableAcceptsRealisticPercpuProportion:
    """R50 fix: a realistically-proportioned ABSOLUTE_PERCPU table is accepted.

    Real kernels have a few hundred percpu entries out of roughly 87,000
    total symbols (~0.3%), nothing like the 62.5% fixture above. This table
    uses 64 percpu entries followed by 448 kernel VAs (512 total, 12.5%
    percpu -- still far denser than a real kernel, but enough to fill more
    than one 32-sample head window while leaving the middle clean).

    The middle-sample window for 512 entries is `_mid_sample_window(512)` =
    (240, 32): entries 240-271. Since the percpu run only occupies indices
    0-63, that window falls entirely within the kernel-VA run, so the abs64
    guard now sees 32/32 valid addresses and admits the table.

    Before the fix, `_check_address_format` sampled the head instead: entries
    0-31 for the abs64 guard, which are all percpu (small positive addresses,
    all under `va_min`), scoring 0/32 -- so the pre-fix code rejected this
    table outright and `_read_address_table` returned None for it. This was
    confirmed empirically by running this exact fixture through a
    `git show HEAD`-captured copy of the pre-fix module before this session's
    edits: it printed `None`, while the post-fix module printed
    `ResolvedBase(None, "backward_absolute_u64", "runtime")` with all 512
    addresses recovered unchanged.
    """

    PERCPU_COUNT = 64
    VA_COUNT = 448

    def _build_table(self) -> tuple[bytes, int, int, list[int]]:
        """8 bytes of leading pad (as in `TestBackwardAbsoluteU64Table`),
        then PERCPU_COUNT small percpu addresses, then VA_COUNT kernel VAs,
        then num_syms.
        """
        percpu = [0x1000 + i * 0x40 for i in range(self.PERCPU_COUNT)]
        vas = [0xFFFF_FFFF_8100_0000 + i * 0x40 for i in range(self.VA_COUNT)]
        addresses = percpu + vas
        num_syms = len(addresses)
        buf, num_syms_offset = _pack_table(addresses, "Q", 8, pad_len=8)
        return buf, num_syms_offset, num_syms, addresses

    def test_percpu_headed_table_with_realistic_proportion_is_accepted(
        self,
    ) -> None:
        buf, num_syms_offset, num_syms, addresses = self._build_table()
        scanner = KallsymsScanner()

        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            num_syms,
            X86_64Arch(),
            data_phys=0,
        )

        assert reading is not None
        resolved, base = reading
        assert resolved == addresses
        assert base == ResolvedBase(
            None,
            "backward_absolute_u64",
            "runtime",
            table_phys=num_syms_offset - num_syms * 8,
            table_symbol="kallsyms_addresses",
            container=CONTAINER_BACKWARD_ABSOLUTE_U64,
        )


class TestBackwardTableRebaseLoop:
    """Strategy (1)'s rebase loop: a stored `relative_base` of literal zero
    is the signature of an un-relocated kernel image (see the long comment
    above the `candidate_rb == 0` branch in kallsyms_scanner.py), so the
    scanner falls back to trying each of the architecture's known link-time
    bases in turn until one both clears `_is_acceptable_base` and resolves to
    addresses that are `_mostly_in_kernel`.

    No shipped ArchDefinition ever offers more than one candidate to this
    loop in a way that requires trying a second one: AArch64's release gate
    resolves to a single base or none, and x86_64 has no candidates at all.
    So there is no real-world input that reaches the `continue` guarding
    `if not self._is_acceptable_base(inferred_rb, arch)`. The scanner's own
    `_inferred_base_candidates` is swapped out on the instance -- a plain
    attribute assignment, the same technique used in
    test_kallsyms_forward_address_table.py's
    TestForwardTableInferredBaseSkipsUnacceptableCandidates -- to supply a
    synthetic two-candidate list. `_is_acceptable_base` itself is untouched,
    so the rejection of the first candidate is real, not mocked.
    """

    NUM_SYMS = 32
    # A real kernel VA (clears the AArch64 kernel-VA floor) that sits below
    # every known link base, so `is_plausible_relative_base` rejects it. Same
    # value as `bad_candidate` in the forward-table test this mirrors.
    REJECTED_CANDIDATE = 0xFFFF_0000_0000_0000
    ACCEPTED_CANDIDATE = 0xFFFF_8000_8000_0000  # POST_6_6_BASE

    def _build_table(self) -> tuple[bytes, int, list[int]]:
        """64 bytes of leading pad, then 32 ascending i32 offsets, then a
        *stored* relative_base of literal zero, then num_syms. The zero base
        is what routes decoding into the rebase loop instead of strategy (2).
        """
        offsets = [(i + 1) * 0x1000 for i in range(self.NUM_SYMS)]
        packed_offsets = struct.pack(f"<{self.NUM_SYMS}i", *offsets)
        packed_zero_rb = struct.pack("<Q", 0)
        packed_n = struct.pack("<Q", self.NUM_SYMS)
        pad = b"\x00" * 64
        buf = pad + packed_offsets + packed_zero_rb + packed_n
        num_syms_offset = len(pad) + len(packed_offsets) + len(packed_zero_rb)
        return buf, num_syms_offset, offsets

    def test_first_candidate_rejected_second_candidate_used(self) -> None:
        buf, num_syms_offset, offsets = self._build_table()
        arch = AArch64Arch()
        scanner = KallsymsScanner()
        scanner._inferred_base_candidates = (  # type: ignore[method-assign]
            lambda _arch: (self.REJECTED_CANDIDATE, self.ACCEPTED_CANDIDATE)
        )

        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            self.NUM_SYMS,
            arch,
            data_phys=0,
        )

        assert reading is not None
        resolved, base = reading
        # If the `continue` guarding a rejected `_is_acceptable_base`
        # candidate were missing (or were a `break`), the loop would stop at
        # REJECTED_CANDIDATE, fail `_mostly_in_kernel`, and fall through to
        # the absolute strategies instead of trying ACCEPTED_CANDIDATE.
        assert base == ResolvedBase(
            self.ACCEPTED_CANDIDATE,
            "backward_inferred_kimage_vaddr",
            "link",
            # 64 bytes of pad, then the i32 offsets, then the zero-valued
            # `kallsyms_relative_base` word immediately before num_syms.
            table_phys=64,
            relative_base_phys=num_syms_offset - arch.pointer_size,
            table_symbol="kallsyms_offsets",
            container=CONTAINER_BACKWARD_BASE_RELATIVE,
        )
        # Resolved against the *first* offset (0x1000), not the base itself.
        assert resolved[0] == self.ACCEPTED_CANDIDATE + offsets[0]


class TestBackwardTableAllNegativeAbsolutePercpu:
    """`CONFIG_KALLSYMS_ALL=n`: an ABSOLUTE_PERCPU table with no positive entry.

    Measured on a purpose-built pair of 6.1.128 x86_64 kernels built from one
    source tree and differing in exactly one config line, `KALLSYMS_ALL`
    (`experiments/dumps/acquired/ubuntu-22.04_6.1.128-pakunoda-kallsyms{all,n}.lime`).
    Both set `CONFIG_KALLSYMS_BASE_RELATIVE=y` and `CONFIG_ABSOLUTE_PERCPU=y`,
    so both store the signed encoding -- but percpu symbols are *data*
    symbols, so `ALL=n` drops every one of them and all 61,942 offsets come
    out negative.

    The old detector demanded a small positive entry as proof of the
    encoding, so on that image it fell through to `relative_base +
    (u32)offset`, which overflows out of kernel VA space; the whole table was
    then rejected and the absolute-u32 reader returned the raw i32 offsets as
    32-bit addresses (`_stext = 0xffffff9f`, and 61,180 symbols dropped as
    "not a kernel virtual address"). This pins the decode that image
    actually requires: every entry negative, resolved as
    `relative_base - 1 - offset`.
    """

    RELATIVE_BASE = 0xFFFF_FFFF_B740_0000
    NUM_SYMS = 64

    def _build_table(self) -> tuple[bytes, int, list[int]]:
        # Shaped like the real table: the first entries sit at the base
        # itself (offset -1) and the rest descend monotonically.
        offsets = [-1, -1, -1] + [-97 - i * 0x40 for i in range(self.NUM_SYMS - 3)]
        buf, num_syms_offset = _pack_table(offsets, "i", 4, pad_len=64)
        # `_pack_table` writes num_syms directly after the offsets; the real
        # layout has `kallsyms_relative_base` in between.
        head = buf[:num_syms_offset]
        tail = buf[num_syms_offset:]
        buf = head + struct.pack("<Q", self.RELATIVE_BASE) + tail
        return buf, num_syms_offset + 8, offsets

    def test_all_negative_offsets_still_decode_as_absolute_percpu(self) -> None:
        buf, num_syms_offset, offsets = self._build_table()
        scanner = KallsymsScanner()

        reading = scanner._read_address_table(
            buf,
            num_syms_offset,
            self.NUM_SYMS,
            X86_64Arch(),
            data_phys=0,
        )

        assert reading is not None
        resolved, base = reading
        assert base.value == self.RELATIVE_BASE
        assert base.strategy == "backward_stored_relative_base"
        assert resolved[0] == self.RELATIVE_BASE
        assert resolved[3] == self.RELATIVE_BASE + 96
        assert resolved == [self.RELATIVE_BASE - 1 - off for off in offsets]
        # The pre-fix failure mode: raw i32 offsets read back as u32.
        assert resolved[3] != 0xFFFF_FF9F

    def test_detector_reports_absolute_percpu_without_any_positive_entry(
        self,
    ) -> None:
        _, _, offsets = self._build_table()

        assert KallsymsScanner._uses_absolute_percpu(offsets)


class TestUsesAbsolutePercpuDetector:
    """The encoding test itself: one negative entry decides it."""

    def test_all_unsigned_offsets_are_not_absolute_percpu(self) -> None:
        assert not KallsymsScanner._uses_absolute_percpu([0x1000 + i * 0x40 for i in range(600)])

    def test_mixed_signs_are_absolute_percpu(self) -> None:
        assert KallsymsScanner._uses_absolute_percpu([0x100, 0x200, -0x1000])

    def test_empty_offsets_are_not_absolute_percpu(self) -> None:
        assert not KallsymsScanner._uses_absolute_percpu([])

    def test_only_the_head_window_is_inspected(self) -> None:
        """A negative entry past the sample window does not flip the verdict.

        The window exists so the check stays O(1) on a 100k-entry table; a
        real ABSOLUTE_PERCPU table is negative well inside it.
        """
        offsets = [0x1000] * 600 + [-1]

        assert not KallsymsScanner._uses_absolute_percpu(offsets)
