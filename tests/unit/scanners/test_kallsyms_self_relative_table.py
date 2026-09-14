"""The self-relative `kallsyms_offsets` array Linux 7.0 introduced.

Two containers now put an address array after `kallsyms_token_index`, and this
suite is about the boundary between them rather than about either one: the
base-relative array of 6.4 stores a `kallsyms_relative_base` after the offsets,
the self-relative array of 7.0 stores no base at all and encodes each entry as
the distance from its own slot. Both fixtures come out of one builder, so a
test that passes for one shape and fails for the other is testing the readers
and not two independently drifting fixtures.

The measured container this was written against is Ubuntu 26.04's
7.0.0-30-generic: 244,231 symbols, `kallsyms_offsets` at link VA
0xffffffff82d32b40, and `kallsyms_seqs_of_names` -- three big-endian bytes per
symbol -- immediately after it where the older layout keeps its base word.
"""

from __future__ import annotations

import struct
from contextlib import contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import MAX_BTF_HINTS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    CONTAINER_FORWARD_SELF_RELATIVE,
    FORWARD_BASE_RELATIVE,
    FORWARD_SELF_RELATIVE,
    FORWARD_UNDECIDED,
    ForwardTableContext,
    KallsymsScanner,
    MarkersReading,
)
from tests.fixtures.generate_fixtures import (
    SYNTHETIC_LINK_TEXT_BASE,
    KallsymsContainer,
    synthetic_kallsyms_container,
    write_kallsyms_container_dump,
)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

KERNEL_VERSION = "7.0.0-30-generic"

#: Above `_MIN_KERNEL_NUM_SYMBOLS` (10,000), which the reader applies before it
#: reads a byte -- a table too small to be a kernel's is not one, whatever it
#: decodes to -- and above 50 markers' worth (12,800), which is what
#: `_count_markers` needs before it will call a descending run an array.
NUM_SYMS = 13_000


def _decode(
    tmp_path: Path,
    container: KallsymsContainer,
    *,
    arch: ArchDefinition | None = None,
    kernel_version: str = KERNEL_VERSION,
) -> object:
    """Drive `_try_decode_symbols` over *container* and return what it decided."""
    path = write_kallsyms_container_dump(tmp_path, container)
    with MemoryDump(path) as dump:
        scanner = KallsymsScanner(kernel_version=kernel_version)
        return scanner._try_decode_symbols(
            dump,
            container.token_table_phys,
            container.tokens,
            arch or X86_64Arch(),
            PakunodaConfig(),
            token_index_phys=container.token_index_phys,
        )


@contextmanager
def _classified(
    tmp_path: Path,
    container: KallsymsContainer,
    *,
    num_syms: int = NUM_SYMS,
    arch: ArchDefinition | None = None,
    kernel_version: str = KERNEL_VERSION,
) -> Iterator[tuple[KallsymsScanner, ForwardTableContext]]:
    """Classify *container*'s forward array exactly as the dispatcher does.

    Yields the scanner alongside the context so a test can go on to drive a
    reader with it; the dump has to stay open for that, which is what makes
    this a context manager rather than a plain call.
    """
    path = write_kallsyms_container_dump(tmp_path, container)
    with MemoryDump(path) as dump:
        scanner = KallsymsScanner(kernel_version=kernel_version)
        yield scanner, scanner._classify_forward_container(
            ForwardTableContext(
                dump=dump,
                offsets_phys=container.offsets_phys,
                num_syms=num_syms,
                arch=arch or X86_64Arch(),
                markers_estimated_num_syms=0,
                all_decoded=(),
                anchors_phys={},
                verdict=FORWARD_UNDECIDED,
                base_word=None,
                self_relative_offsets=None,
            )
        )


def _patched(container: KallsymsContainer, at: int, payload: bytes) -> KallsymsContainer:
    """*container* with *payload* written into `data` at offset *at*.

    The blob grows if the payload runs past its end, which is how a word can
    be planted just *after* `kallsyms_relative_base` without the builder
    learning a parameter for it.
    """
    body = bytearray(container.data)
    if at + len(payload) > len(body):
        body += bytes(at + len(payload) - len(body))
    body[at : at + len(payload)] = payload
    return replace(container, data=bytes(body))


def _base_word_at(container: KallsymsContainer) -> int:
    """Offset into `data` of the `kallsyms_relative_base` word."""
    assert container.relative_base_phys is not None
    return container.relative_base_phys - container.num_syms_phys


class TestSelfRelativeContainerDecodes:
    """A 7.0-shaped container yields the addresses its offsets encode."""

    def test_every_seeded_symbol_lands_at_its_built_address(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        decoded = _decode(tmp_path, container)
        assert decoded is not None
        for name, address in container.symbols.items():
            assert decoded.symbols[name] == address, name

    def test_the_base_is_published_as_a_link_frame_reading(
        self, tmp_path: Path
    ) -> None:
        """`value` stays None: there is no `kallsyms_relative_base` to report.

        The frame matters downstream -- `base_provenance` raises
        `LINK_FRAME_WARNING` on a link-framed base with a zero shift, which is
        what stops a self-relative decode being read as a measured KASLR slide
        of zero.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        decoded = _decode(tmp_path, container)
        assert decoded is not None
        base = decoded.base
        assert base.frame == "link"
        assert base.value is None
        assert base.relative_base_phys is None
        assert base.table_symbol == "kallsyms_offsets"
        assert base.table_phys == container.offsets_phys
        assert base.strategy.startswith("forward_self_relative_link_")
        # The shape the array had, published beside the strategy that read it.
        assert base.container == CONTAINER_FORWARD_SELF_RELATIVE

    def test_the_offsets_array_virtual_address_is_recovered(
        self, tmp_path: Path
    ) -> None:
        """`offsets_va` is the one number the whole table is expressed against."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        decoded = _decode(tmp_path, container)
        assert decoded is not None
        expected = (
            container.offsets_phys
            + SYNTHETIC_LINK_TEXT_BASE
            - 0x1000  # SYNTHETIC_TEXT_PHYS: the image's one va - pa
        )
        assert decoded.base.offsets_va == expected

    def test_text_is_preferred_over_stext_as_the_anchor(
        self, tmp_path: Path
    ) -> None:
        """Only `_text` is the link base on every architecture.

        On x86_64 the two are the same address so either would do, which is
        exactly why the preference has to be pinned here rather than inferred
        from a passing decode.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        decoded = _decode(tmp_path, container)
        assert decoded is not None
        assert decoded.base.strategy.endswith("_text")


class TestTheTwoContainersAreDisjoint:
    """Neither reader may answer for the other's layout."""

    def test_a_base_relative_container_still_takes_the_forward_reader(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        decoded = _decode(tmp_path, container)
        assert decoded is not None
        assert "self_relative" not in decoded.base.strategy
        assert decoded.base.value == SYNTHETIC_LINK_TEXT_BASE
        assert decoded.base.relative_base_phys == container.relative_base_phys

    def test_the_classifier_refuses_to_call_a_base_relative_container_self_relative(
        self, tmp_path: Path
    ) -> None:
        """The base word's *presence* is the rejection, not a failed decode.

        Without this the two layouts would merely be tried in an order, and a
        base-relative table whose forward reader happened to fail would be
        re-read as self-relative and silently mis-framed.

        The assertion has moved to where the decision is now made: the verdict,
        rather than the reader\'s return value. It is the same rejection --
        `_classify_forward_container` reads the same word and applies the same
        `_is_acceptable_base` -- stated one step earlier.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        with _classified(tmp_path, container) as (_scanner, ctx):
            assert ctx.verdict == FORWARD_BASE_RELATIVE
            assert ctx.self_relative_offsets is None

    def test_the_forward_reader_declines_a_self_relative_container(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        with _classified(tmp_path, container) as (scanner, ctx):
            assert scanner._read_forward_address_table(ctx) is None


class TestTheReaderIsIndependentlyCallable:
    """The reader re-reads the array when it is handed a context without one.

    Under the dispatcher `self_relative_offsets` always arrives filled in --
    `_classify_forward_container` earns a `self_relative` verdict *by*
    decoding the array, and carries it -- so the reader's ``if rel is None``
    re-read is never taken in production. Its comment keeps it on the grounds
    that it lets the reader be driven with a context nobody classified, and
    these two tests are what back that claim: the contexts below are built by
    hand with ``self_relative_offsets=None``, and the reader has to reach the
    same answer the dispatcher's own path would have reached.
    """

    @staticmethod
    def _unclassified(
        dump: MemoryDump,
        container: KallsymsContainer,
        *,
        offsets: list[int] | None,
    ) -> ForwardTableContext:
        """A `self_relative` context assembled without the classifier.

        `all_decoded` carries the one symbol the frame is chosen against, as
        in the dispatch suite; `anchors_phys` is empty, which
        `_self_relative_phys_agrees` passes by design -- a table naming none
        of the anchors it knows is not evidence against that table.
        """
        return ForwardTableContext(
            dump=dump,
            offsets_phys=container.offsets_phys,
            num_syms=NUM_SYMS,
            arch=X86_64Arch(),
            markers_estimated_num_syms=0,
            all_decoded=[("T", "_text")],
            anchors_phys={},
            verdict=FORWARD_SELF_RELATIVE,
            base_word=None,
            self_relative_offsets=offsets,
        )

    def test_a_hand_built_context_without_the_decode_still_reads(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)

            reading = scanner._read_self_relative_address_table(
                self._unclassified(dump, container, offsets=None)
            )

            assert reading is not None
            resolved, base = reading
            assert len(resolved) == NUM_SYMS
            assert base.frame == "link"
            assert base.container == CONTAINER_FORWARD_SELF_RELATIVE
            assert base.strategy == "forward_self_relative_link_text"
            # `_text` opens the table in address order and is the anchor the
            # frame was chosen against, so it must read back at the link base.
            assert resolved[0] == SYNTHETIC_LINK_TEXT_BASE

    def test_the_re_read_matches_the_decode_a_classifier_would_carry(
        self, tmp_path: Path
    ) -> None:
        """The fallback is an optimisation's absence, not a second decode.

        Asserted as equality of the whole reading rather than of the array
        alone: the frame and the strategy are derived from `rel`, so a
        fallback that read a subtly different array could still agree on
        length and disagree on where the table sits.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            carried = scanner._self_relative_offsets(
                dump, container.offsets_phys, NUM_SYMS, X86_64Arch()
            )
            assert carried is not None

            assert scanner._read_self_relative_address_table(
                self._unclassified(dump, container, offsets=None)
            ) == scanner._read_self_relative_address_table(
                self._unclassified(dump, container, offsets=carried)
            )


class TestTheClassifier:
    """`_classify_forward_container` is where the container is decided.

    The dispatcher used to discover which reader owned a table by watching the
    first one decline, which is why a third container would have arrived as a
    fourth fall-through rung. These tests are about the verdict itself: what it
    says, what backs it, and -- the two below that matter most -- that it still
    says `undecided` on the inputs the forward reader\'s last two strategies
    exist to serve.
    """

    def test_a_self_relative_container_is_recognised_and_its_decode_carried(
        self, tmp_path: Path
    ) -> None:
        """The verdict is earned by a full decode, not by a missing word.

        `self_relative_offsets` riding along is what keeps the array read once
        rather than twice: the reader takes what the classifier already paid
        for.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        with _classified(tmp_path, container) as (_scanner, ctx):
            assert ctx.verdict == FORWARD_SELF_RELATIVE
            assert ctx.self_relative_offsets is not None
            assert len(ctx.self_relative_offsets) == NUM_SYMS

    def test_a_base_relative_container_reports_the_word_it_decided_on(
        self, tmp_path: Path
    ) -> None:
        """`base_word` is the evidence, so the verdict can be audited."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        with _classified(tmp_path, container) as (_scanner, ctx):
            assert ctx.verdict == FORWARD_BASE_RELATIVE
            assert ctx.base_word == SYNTHETIC_LINK_TEXT_BASE

    @pytest.mark.parametrize("self_relative", [True, False])
    def test_the_verdict_never_disagrees_with_the_readers_own_gate(
        self, tmp_path: Path, self_relative: bool
    ) -> None:
        """This equality is what licenses skipping a reader on a verdict.

        A `base_relative` verdict makes the dispatcher not call the
        self-relative reader at all, which is sound only because that reader\'s
        own first gate -- the base-absence test inside `_self_relative_offsets`
        -- would have declined on exactly the words the verdict accepted. The
        gate is deliberately left duplicated at both sites; this is what
        catches the duplicate drifting apart.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=self_relative
        )
        with _classified(tmp_path, container) as (scanner, ctx):
            own = scanner._self_relative_offsets(
                ctx.dump, container.offsets_phys, NUM_SYMS, X86_64Arch()
            )
            assert (ctx.verdict == FORWARD_SELF_RELATIVE) == (own is not None)

    def test_a_zeroed_base_word_stays_undecided_and_strategy_four_still_fires(
        self, tmp_path: Path
    ) -> None:
        """The test that fails if the dispatch is ever "simplified" to two ways.

        `forward_inferred_kimage_vaddr` exists precisely for a container whose
        `kallsyms_relative_base` holds the linker\'s literal zero -- a word
        `_is_acceptable_base` rejects. A two-way verdict would have to call
        that container self-relative, hand it to the wrong reader, and lose
        strategy 4 entirely. `undecided` is what keeps it reachable.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        zeroed = _patched(container, _base_word_at(container), bytes(8))
        with _classified(tmp_path, zeroed) as (scanner, ctx):
            assert ctx.base_word == 0
            assert ctx.verdict == FORWARD_UNDECIDED
            assert ctx.self_relative_offsets is None

            assert scanner._allow_inferred_base
            reading = scanner._read_forward_address_table(ctx)
            assert reading is not None
            _resolved, base = reading
            assert base.strategy == "forward_inferred_kimage_vaddr"
            assert base.frame == "link"

    def test_a_base_word_elsewhere_stays_undecided_and_strategy_three_still_fires(
        self, tmp_path: Path
    ) -> None:
        """The same argument for `forward_scan_fallback`.

        Strategy 3 looks for a base somewhere *other* than the slot the
        classifier reads, so an unacceptable word in that slot cannot be taken
        as proof of a self-relative container either. Here the real base sits
        four bytes past the slot, which is where a miscounted `num_syms` would
        leave it.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        at = _base_word_at(container)
        moved = _patched(
            _patched(container, at, bytes(8)),
            at + 4,
            struct.pack("<Q", SYNTHETIC_LINK_TEXT_BASE),
        )
        with _classified(tmp_path, moved) as (scanner, ctx):
            assert ctx.verdict == FORWARD_UNDECIDED
            reading = scanner._read_forward_address_table(ctx)
            assert reading is not None
            _resolved, base = reading
            assert base.strategy == "forward_scan_fallback"
            assert base.value == SYNTHETIC_LINK_TEXT_BASE


class TestSeqsOfNamesIsTheIdentification:
    """`kallsyms_seqs_of_names` is what positively identifies the container."""

    def test_an_out_of_range_index_rejects_the_container(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        body = bytearray(container.data)
        seqs_at = container.offsets_phys - container.num_syms_phys + 4 * NUM_SYMS
        # One index past the end of the symbol table: a sort order over the
        # names cannot name a symbol that does not exist.
        body[seqs_at : seqs_at + 3] = NUM_SYMS.to_bytes(3, "big")
        broken = KallsymsContainer(
            **{**container.__dict__, "data": bytes(body)}
        )
        assert _decode(tmp_path, broken) is None

    def test_a_repeated_index_rejects_the_container(self, tmp_path: Path) -> None:
        """The array is a bijection, so a duplicate is proof it is not one."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        body = bytearray(container.data)
        seqs_at = container.offsets_phys - container.num_syms_phys + 4 * NUM_SYMS
        first = bytes(body[seqs_at : seqs_at + 3])
        body[seqs_at + 3 : seqs_at + 6] = first
        broken = KallsymsContainer(
            **{**container.__dict__, "data": bytes(body)}
        )
        assert _decode(tmp_path, broken) is None

    def test_little_endian_seqs_entries_are_not_accepted(
        self, tmp_path: Path
    ) -> None:
        """`get_symbol_seq` shifts bytes in, so the array is big-endian always.

        Byte-swapping every entry of a table whose indices are small turns
        them into numbers far above `num_syms`, so a reader that guessed the
        kernel's own byte order here would be caught by its own range test --
        which is the point of asserting it rather than assuming it.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        body = bytearray(container.data)
        seqs_at = container.offsets_phys - container.num_syms_phys + 4 * NUM_SYMS
        for index in range(NUM_SYMS):
            at = seqs_at + 3 * index
            body[at : at + 3] = bytes(reversed(body[at : at + 3]))
        broken = KallsymsContainer(
            **{**container.__dict__, "data": bytes(body)}
        )
        assert _decode(tmp_path, broken) is None


class TestTheFrameAnchor:
    """Where the link frame comes from, and when the reader declines."""

    def test_an_architecture_with_no_link_text_base_declines(
        self, tmp_path: Path
    ) -> None:
        """Fail closed, not fall back on `default_kernel_base`.

        That property is the text *floor*, 16 MiB below `_text` on x86_64, and
        anchoring there would shift every symbol in the profile by that gap
        while leaving every bounds test satisfied.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )

        class _NoLinkBase(X86_64Arch):
            def link_text_bases(
                self, kernel_version: str | None = None
            ) -> tuple[int, ...]:
                return ()

        assert _decode(tmp_path, container, arch=_NoLinkBase()) is None

    def test_an_undecidable_aarch64_release_declines(
        self, tmp_path: Path
    ) -> None:
        """AArch64's two link bases are 0x78000000 apart and the release picks.

        Inside the 6.2--6.7 window it carries no information, and
        `select_kimage_vaddr_candidates` answers nothing -- which this reader
        must propagate rather than paper over by taking the first candidate.
        """
        arch = AArch64Arch()
        assert arch.link_text_bases("6.5.0-generic") == ()
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        assert _decode(
            tmp_path, container, arch=arch, kernel_version="6.5.0-generic"
        ) is None

    def test_a_disagreeing_physical_offset_rejects_the_table(
        self, tmp_path: Path
    ) -> None:
        """The image is one linear map, so `rel` and the offsets must agree.

        Moving a single offsets entry breaks that identity for the symbol it
        belongs to while leaving the array sorted and in range, which is the
        failure a wrong start alignment produces and which no bounds test sees.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            honest = scanner._self_relative_offsets(
                dump, container.offsets_phys, NUM_SYMS, X86_64Arch()
            )
            assert honest is not None
            decoded = [("T", "x")] * NUM_SYMS
            index = next(
                i for i, rel in enumerate(honest)
                if rel == container.token_table_phys - container.offsets_phys
            )
            decoded[index] = ("R", "kallsyms_token_table")
            anchors = {"kallsyms_token_table": container.token_table_phys}
            assert scanner._self_relative_phys_agrees(
                honest, decoded, container.offsets_phys, anchors
            )
            assert not scanner._self_relative_phys_agrees(
                honest, decoded, container.offsets_phys,
                {"kallsyms_token_table": container.token_table_phys + 4},
            )

    def test_a_table_naming_no_anchor_symbol_still_passes_the_check(
        self, tmp_path: Path
    ) -> None:
        """`_KNOWN_KERNEL_SYMBOLS` records that `kallsyms_*` can be absent.

        Requiring a hit would refuse healthy tables on those kernels, so the
        rule is "every anchor present must agree" and a table with none passes.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            rel = scanner._self_relative_offsets(
                dump, container.offsets_phys, NUM_SYMS, X86_64Arch()
            )
            assert rel is not None
            assert scanner._self_relative_phys_agrees(
                rel, [("T", "_text")], container.offsets_phys,
                {"kallsyms_num_syms": container.num_syms_phys},
            )


class TestLinkTextBases:
    """The architecture property the anchor reads."""

    def test_x86_64_answers_its_stext_and_not_its_kernel_base(self) -> None:
        """The 16 MiB gap this property exists to avoid, stated as a test."""
        arch = X86_64Arch()
        assert arch.link_text_bases() == (0xFFFF_FFFF_8100_0000,)
        assert arch.default_kernel_base == 0xFFFF_FFFF_8000_0000

    @pytest.mark.parametrize(
        "release, expected_count",
        [("6.1.0-generic", 1), ("6.8.0-generic", 1), ("6.5.0-generic", 0)],
    )
    def test_aarch64_is_release_gated(
        self, release: str, expected_count: int
    ) -> None:
        arch = AArch64Arch()
        assert len(arch.link_text_bases(release)) == expected_count
        assert arch.link_text_bases(release) == (
            arch.select_kimage_vaddr_candidates(release)
        )


class TestTheFrameFreeGates:
    """`_self_relative_offsets` decides everything it can before a frame exists.

    `rel[j] = 4*j + offsets[j]` is what every address shares whatever the table
    turns out to be anchored at, so a candidate that fails here fails without
    an architecture ever being consulted. Each test below is one of those
    rules, driven directly rather than through a decode, because a decode that
    returns None cannot say which rule stopped it.
    """

    @staticmethod
    def _offsets(
        tmp_path: Path, container: KallsymsContainer, *, num_syms: int = NUM_SYMS
    ) -> list[int] | None:
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            return KallsymsScanner(
                kernel_version=KERNEL_VERSION
            )._self_relative_offsets(
                dump, container.offsets_phys, num_syms, X86_64Arch()
            )

    def test_a_table_too_small_to_be_a_kernel_is_refused_unread(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        assert self._offsets(tmp_path, container, num_syms=9_999) is None

    def test_an_array_running_past_the_dump_is_refused(
        self, tmp_path: Path
    ) -> None:
        """A count larger than the image can hold is a wrong count, not a table."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        assert self._offsets(tmp_path, container, num_syms=5_000_000) is None

    def test_an_unsorted_array_is_refused(self, tmp_path: Path) -> None:
        """kallsyms is address-sorted, so this is exact and not statistical."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        body = bytearray(container.data)
        at = container.offsets_phys - container.num_syms_phys
        first, second = struct.unpack_from("<2i", body, at)
        struct.pack_into("<2i", body, at, second + 0x1000, first)
        broken = KallsymsContainer(**{**container.__dict__, "data": bytes(body)})
        assert self._offsets(tmp_path, broken) is None

    def test_a_span_too_narrow_to_be_an_image_is_refused(
        self, tmp_path: Path
    ) -> None:
        """Every symbol at one address is sorted, in range, and not a kernel."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        body = bytearray(container.data)
        at = container.offsets_phys - container.num_syms_phys
        struct.pack_into(
            f"<{NUM_SYMS}i", body, at, *(-4 * j for j in range(NUM_SYMS))
        )
        broken = KallsymsContainer(**{**container.__dict__, "data": bytes(body)})
        assert self._offsets(tmp_path, broken) is None


class TestTheAnchorSymbolChoice:
    """`_self_relative_anchor_index` picks what the frame is measured from."""

    def test_a_table_with_no_text_symbol_has_no_anchor(self) -> None:
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        assert scanner._self_relative_anchor_index(
            [("D", "init_task"), ("R", "linux_banner")]
        ) is None

    def test_a_data_symbol_named_text_is_not_an_anchor(self) -> None:
        """The type letter is the kernel's own statement about the symbol.

        A `D_text` is not the start of the text segment whatever it is called,
        and anchoring the whole profile on it would displace every address by
        wherever that object happens to live.
        """
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        assert scanner._self_relative_anchor_index([("D", "_text")]) is None

    def test_the_lowest_index_wins_when_a_name_repeats(self) -> None:
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        assert scanner._self_relative_anchor_index(
            [("T", "_stext"), ("T", "_text"), ("T", "_text")]
        ) == (1, "_text")


class TestTheZeroShiftInversion:
    """`_zero_shift_va` inverts `resolve_kimage` instead of restating it."""

    def test_it_recovers_the_link_va_of_the_anchor_symbol(self) -> None:
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        arch = X86_64Arch()
        assert scanner._zero_shift_va(
            "_text", arch.default_stext, arch
        ) == arch.default_stext

    def test_a_base_the_architecture_does_not_confirm_is_refused(self) -> None:
        """A probe that resolves to some *other* base says nothing about this one.

        Without the `kimage_vaddr` equality the inversion would silently adopt
        whichever base the architecture preferred, and the candidate loop above
        would stop being a loop over candidates.
        """
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        arch = X86_64Arch()
        assert scanner._zero_shift_va(
            "_text", arch.default_stext + 0x20_0000, arch
        ) is None


class TestBothDecodePathsAgreeOnWhereNamesBegin:
    """`_choose_names_start` is shared, and it has to be.

    The backward walk used to compute `align(num_syms + pointer_size, ptr)`,
    which on a 64-bit target is unconditionally `+8`. A Linux 7.0 container puts
    `kallsyms_names` at `+4`, so that path could not decode the table at all
    even once the address reader understood the container -- a gap the fast
    path's markers hid, because markers are what route a decode away from it.
    """

    @staticmethod
    def _decode_without_markers(
        tmp_path: Path, container: KallsymsContainer
    ) -> object:
        """Drive the decode with `_count_markers` stubbed to find nothing.

        That is what forces the backward walk, and it is also the regime the
        stub represents: a dump whose `kallsyms_markers` is unreadable still
        has to decode from the names alone.
        """
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            scanner._count_markers = (  # type: ignore[method-assign]
                lambda *_a, **_kw: MarkersReading(0)
            )
            return scanner._try_decode_symbols(
                dump,
                container.token_table_phys,
                container.tokens,
                X86_64Arch(),
                PakunodaConfig(),
                token_index_phys=container.token_index_phys,
            )

    def test_the_backward_walk_decodes_a_names_at_plus_four_container(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        decoded = self._decode_without_markers(tmp_path, container)
        assert decoded is not None
        assert decoded.symbols["_text"] == SYNTHETIC_LINK_TEXT_BASE
        assert decoded.anchors.names == container.names_phys

    def test_the_backward_walk_still_decodes_a_base_relative_container(
        self, tmp_path: Path
    ) -> None:
        """The shared chooser must not cost the older layout its decode."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        decoded = self._decode_without_markers(tmp_path, container)
        assert decoded is not None
        assert decoded.symbols["_text"] == SYNTHETIC_LINK_TEXT_BASE


class TestMarkersDecideNamesStartExactly:
    """When `kallsyms_markers` is present the question is not scored at all.

    ``markers[1]`` is the kernel's own byte offset of symbol 256, and
    `_names_span` measures that same distance by walking the names. The two
    share no read, so they agree only when the start is right -- an exact test
    where recognisability is a proxy.
    """

    def test_the_exact_test_picks_the_start_the_container_was_built_with(
        self, tmp_path: Path
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            markers = scanner._count_markers(
                dump, container.token_table_phys, "<", 8
            )
            first_block = scanner._first_block_bytes(
                dump, container.token_table_phys, markers, "<"
            )
            assert first_block is not None
            data = dump.read(
                container.num_syms_phys,
                container.token_table_phys - container.num_syms_phys,
            )
            reading = scanner._choose_names_start(
                data, (8, 4), first_block=first_block,
                tokens=container.tokens, num_syms=NUM_SYMS,
            )
            assert reading is not None
            assert reading.start == container.names_phys - container.num_syms_phys

    def test_without_markers_the_recognisable_start_still_wins(
        self, tmp_path: Path
    ) -> None:
        """The fallback, exercised on its own: no `first_block` to appeal to.

        `+8` lands one length byte inside the real names and decodes a single
        garbage entry, so a first-non-empty rule would stop there. Scoring is
        what reaches `+4`.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            data = dump.read(
                container.num_syms_phys,
                container.token_table_phys - container.num_syms_phys,
            )
            reading = scanner._choose_names_start(
                data, (8, 4), first_block=None,
                tokens=container.tokens, num_syms=NUM_SYMS,
            )
            assert reading is not None
            assert reading.start == 4
            assert reading.known >= 2


class TestTheScannerBoundsItsOwnHints:
    """`MAX_BTF_HINTS` is applied where every hint source converges.

    Three call sites build a BTF hint list -- the pipeline's BTF branch, its
    WS8 leg and `profile_selector` -- so capping at one producer would have
    left the other two able to reproduce the blowup the cap exists to stop.
    """

    def test_a_long_btf_hint_list_is_truncated(self) -> None:
        scanner = KallsymsScanner(btf_phys_hints=list(range(0, 1000, 8)))
        assert len(scanner._btf_hints) == MAX_BTF_HINTS
        assert scanner._btf_hints == [0, 8, 16, 24]

    def test_banner_hints_are_not_capped_here(self) -> None:
        """They carry their own per-version bound, applied at the pipeline."""
        hints = list(range(0, 100, 4))
        scanner = KallsymsScanner(banner_phys_hints=hints)
        assert scanner._banner_hints == hints
