"""The ``struct new_utsname`` carve, `recovery.utsname`.

Three properties carry the module and are pinned here. The decode is *shape*
recognition -- six 65-byte fields, a constant ``sysname``, a version-shaped
``release``, a ``#``-prefixed ``version`` and an open ``machine`` token -- so
the tests parametrise over architectures the file has never heard of to prove
the token really is open. The vote is over the three immutable fields only, so
a synthetic decoy carrying a different release must lose it rather than shift
it. And the static instance is chosen by residence in the kernel image, so
every way that choice can fail -- no image located, nothing of ours inside it,
two of ours inside it -- must abstain with its own reason instead of guessing.

The real-image assertions at the bottom are the ones with external ground
truth: two dumps whose paired ``System.map`` names ``init_uts_ns``, and a
Windows image that must yield nothing at all. They skip when the files are
absent so the suite still runs on a machine without the corpus.
"""

from __future__ import annotations

from contextlib import ExitStack
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import pytest

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery.utsname import (
    AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION,
    FIELD_LEN,
    FIELD_NAMES,
    FRAME_LEN,
    NO_ANCHOR_ABSTENTION,
    NO_CANDIDATE_ABSTENTION,
    NO_IMAGE_CANDIDATE_ABSTENTION,
    PROVENANCE,
    STATIC_NOT_SOUGHT_ABSTENTION,
    TIED_VOTE_ABSTENTION,
    TRUNCATED_SWEEP_ABSTENTION,
    UtsnameCandidate,
    UtsnameFacts,
    carve_utsname,
    find_image_anchors,
    resolve_name_va,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

ANCHOR = b"%s version %s (%s) (%s) %s\n\x00"

#: Images with external ground truth. Absent on a machine without the corpus,
#: so every test using one skips rather than fails.
VICTORIA = Path.home() / "Downloads/temp_extract_dir 2/Ulysses/victoria-v8.memdump.img"
CENTOS = Path.home() / "Downloads/temp_extract_dir 2/temp_extract_dir/dump.mem"
WINDOWS = Path.home() / "Downloads/mem.raw"


def utsname_bytes(
    sysname: str = "Linux",
    nodename: str = "victoria",
    release: str = "2.6.26-2-686",
    version: str = "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
    machine: str = "i686",
    domainname: str = "(none)",
) -> bytes:
    """A ``struct new_utsname`` image: six NUL-padded 65-byte fields."""
    fields = (sysname, nodename, release, version, machine, domainname)
    return b"".join(f.encode("ascii").ljust(FIELD_LEN, b"\x00") for f in fields)


class _FakeFormat:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _FakeDump:
    """One contiguous segment over *image*, based at physical *start*."""

    def __init__(self, image: bytes, start: int = 0) -> None:
        self._image = image
        self._start = start
        self.format = _FakeFormat([(start, start + len(image))])

    def read(self, phys: int, size: int) -> bytes:
        offset = phys - self._start
        if offset < 0 or offset + size > len(self._image):
            raise OutOfBoundsError(f"read [{phys:#x}, +{size}) outside the buffer")
        return self._image[offset : offset + size]

    def read_cstring(self, phys: int, max_len: int = 256) -> bytes:
        offset = phys - self._start
        if offset < 0 or offset >= len(self._image):
            raise OutOfBoundsError(f"read at {phys:#x} outside the buffer")
        window = self._image[offset : offset + max_len]
        null_pos = window.find(b"\x00")
        return window if null_pos < 0 else window[:null_pos]


class DumpFactory(Protocol):
    """Builds a zero-filled dump of *size* bytes holding each blob at its offset."""

    def __call__(self, *blobs: tuple[int, bytes], size: int = ...) -> MemoryDump: ...


@pytest.fixture
def dump_holding(tmp_path: Path) -> Iterator[DumpFactory]:
    """A factory for real `MemoryDump`s, so the tests drive the real scan path.

    Every image is written sparsely -- seek to each blob, write only the blob,
    truncate to *size* -- and read back through ``RawFormat``, where a file
    offset is its own physical address. The holes read as zeros, which is what
    the dense ``bytearray`` these tests used to build gave them, and the one
    64 MiB case costs no more disk than the blobs it plants. Each call gets its
    own file so a test may hold several dumps at once; every mmap is closed when
    the test ends.
    """
    with ExitStack() as stack:
        counter = count()

        def build(*blobs: tuple[int, bytes], size: int = 0x40000) -> MemoryDump:
            path = tmp_path / f"dump-{next(counter)}.raw"
            with path.open("wb") as image:
                for offset, blob in blobs:
                    image.seek(offset)
                    image.write(blob)
                image.truncate(size)
            return stack.enter_context(MemoryDump(path))

        yield build


class TestLayoutConstants:
    def test_field_length_is_new_uts_len_plus_one(self) -> None:
        assert FIELD_LEN == 65

    def test_frame_is_six_fields_in_declaration_order(self) -> None:
        assert FIELD_NAMES == (
            "sysname",
            "nodename",
            "release",
            "version",
            "machine",
            "domainname",
        )
        assert FRAME_LEN == 6 * FIELD_LEN


class TestDecode:
    def test_a_planted_record_is_carved_with_every_field_intact(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve_utsname(dump)
        assert len(facts.candidates) == 1
        found = facts.candidates[0]
        assert found.name_phys == 0x2000
        assert found.sysname == "Linux"
        assert found.nodename == "victoria"
        assert found.release == "2.6.26-2-686"
        assert found.machine == "i686"
        assert found.domainname == "(none)"

    def test_the_offset_returned_is_the_record_not_the_namespace(
        self, dump_holding: DumpFactory
    ) -> None:
        # &init_uts_ns.name, never init_uts_ns: the uts_namespace prologue is a
        # version-dependent distance earlier and this carve does not know it.
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        assert carve_utsname(dump).init_uts_ns_name_phys == 0x2000

    @pytest.mark.parametrize(
        "machine",
        [
            "x86_64",
            "i686",
            "i386",
            "i586",
            "aarch64",
            "armv7l",
            "armv6l",
            "riscv64",
            "ppc64",
            "ppc64le",
            "mips",
            "mips64el",
            "s390x",
            "loongarch64",
        ],
    )
    def test_machine_is_an_open_token_not_an_allowlist(
        self, machine: str, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes(machine=machine)), (0x1000, ANCHOR))
        facts = carve_utsname(dump)
        assert facts.machine == machine
        assert facts.init_uts_ns_name_phys == 0x2000

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("sysname", "Darwin"),
            ("sysname", "linux"),
            ("release", "unstable"),
            ("release", "6-generic"),
            ("version", "1 SMP"),
            ("machine", ""),
            ("machine", "x86 64"),
            ("machine", "-x86_64"),
        ],
    )
    def test_a_field_that_is_not_itself_refuses_the_whole_record(
        self, field: str, value: str, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes(**{field: value})), (0x1000, ANCHOR))
        assert carve_utsname(dump).candidates == ()

    @pytest.mark.parametrize("field", ["nodename", "domainname"])
    @pytest.mark.parametrize("value", ["", "(none)", "web-01.example.com", "a b c"])
    def test_the_two_mutable_fields_carry_no_shape_requirement(
        self, field: str, value: str, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes(**{field: value})), (0x1000, ANCHOR))
        assert len(carve_utsname(dump).candidates) == 1

    def test_a_field_with_no_terminator_in_65_bytes_is_refused(
        self, dump_holding: DumpFactory
    ) -> None:
        # `read_cstring` returns the full window when it finds no NUL, so the
        # over-long field arrives as 65 characters and the validator rejects it.
        blob = bytearray(utsname_bytes())
        blob[FIELD_LEN : 2 * FIELD_LEN] = b"h" * FIELD_LEN
        dump = dump_holding((0x2000, bytes(blob)), (0x1000, ANCHOR))
        assert carve_utsname(dump).candidates == ()

    def test_non_ascii_bytes_in_a_field_refuse_the_record(
        self, dump_holding: DumpFactory
    ) -> None:
        blob = bytearray(utsname_bytes())
        blob[FIELD_LEN] = 0xC3
        dump = dump_holding((0x2000, bytes(blob)), (0x1000, ANCHOR))
        assert carve_utsname(dump).candidates == ()

    def test_the_signature_must_land_on_a_field_boundary(
        self, dump_holding: DumpFactory
    ) -> None:
        # "Linux" inside a longer string carries no NUL after it, so the sweep
        # never even considers the bytes that follow.
        dump = dump_holding((0x2000, b"Linux version 6.1.0\x00"), (0x1000, ANCHOR))
        assert carve_utsname(dump).candidates == ()

    def test_a_record_at_a_former_chunk_boundary_is_still_found(
        self, dump_holding: DumpFactory
    ) -> None:
        # These two offsets were chosen when the sweep tiled the dump in
        # `SCAN_CHUNK` steps and a record could straddle the seam between two
        # of them. The in-place search has no seams, so the hazard is gone --
        # but the offsets are kept, and `SCAN_CHUNK` is still where they come
        # from, because a carve that ever tiles again must land here first.
        from pakunoda.recovery._scan import SCAN_CHUNK

        offset = SCAN_CHUNK - FRAME_LEN // 2
        dump = dump_holding(
            (offset, utsname_bytes()),
            (0x1000, ANCHOR),
            size=SCAN_CHUNK + 0x10000,
        )
        assert carve_utsname(dump).init_uts_ns_name_phys == offset

    def test_a_record_is_reported_once_however_the_sweep_reaches_it(
        self, dump_holding: DumpFactory
    ) -> None:
        # Double-reporting was a tiling defect: overlapping chunks could hand
        # the same record back twice. `scan_patterns` returns non-overlapping
        # matches, so what this now pins is that the replacement did not
        # reintroduce the duplicate by another route.
        from pakunoda.recovery._scan import SCAN_CHUNK

        dump = dump_holding(
            (SCAN_CHUNK - FRAME_LEN, utsname_bytes()),
            (0x1000, ANCHOR),
            size=SCAN_CHUNK + 0x10000,
        )
        assert len(carve_utsname(dump).candidates) == 1


class TestVote:
    def test_the_majority_identity_wins_and_unanimity_is_reported(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="one")),
            (0x3000, utsname_bytes(nodename="two")),
        )
        facts = carve_utsname(dump)
        assert facts.release == "2.6.26-2-686"
        assert facts.identity == (
            "2.6.26-2-686",
            "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
            "i686",
        )
        assert facts.unanimous is True

    def test_a_synthetic_decoy_does_not_win_the_vote(
        self, dump_holding: DumpFactory
    ) -> None:
        # Three genuine copies and one uts-shaped blob claiming another kernel.
        # The decoy is well-formed enough to be carved, and must still lose:
        # release, version and machine are memcpy'd by clone_uts_ns and never
        # edited, so the copies agree by construction and the odd one out is
        # outvoted rather than believed.
        decoy = utsname_bytes(
            nodename="decoy", release="9.9.9-evil", version="#666 FAKE", machine="vax"
        )
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, decoy),
            (0x4000, utsname_bytes(nodename="b")),
            (0x5000, utsname_bytes(nodename="c")),
        )
        facts = carve_utsname(dump)
        assert len(facts.candidates) == 4
        assert facts.release == "2.6.26-2-686"
        assert facts.machine == "i686"
        assert facts.unanimous is False

    def test_the_build_numberless_companion_record_is_outvoted(
        self, dump_holding: DumpFactory
    ) -> None:
        # Every corpus image carries a second new_utsname a few MiB before
        # init_uts_ns whose version has no build number -- "# SMP ..." against
        # the live "#1 SMP ...". It is inside the image window, so only the
        # vote keeps it out of the answer.
        companion = utsname_bytes(nodename="(none)", version="# SMP PREEMPT_DYNAMIC")
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, companion),
            (0x3000, utsname_bytes(nodename="host")),
            (0x4000, utsname_bytes(nodename="host")),
        )
        facts = carve_utsname(dump)
        assert facts.version == "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
        assert [c.name_phys for c in facts.image_resident] == [0x3000, 0x4000]

    def test_a_decoy_inside_the_image_window_cannot_be_published(
        self, dump_holding: DumpFactory
    ) -> None:
        # The vote runs before residence, so a decoy sitting in the image
        # window is dropped by the vote and never considered for the symbol.
        decoy = utsname_bytes(release="9.9.9-evil", version="#666 FAKE")
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, decoy),
            (0x3000, utsname_bytes(nodename="a")),
            (0x4000, utsname_bytes(nodename="b")),
        )
        facts = carve_utsname(dump)
        assert facts.release == "2.6.26-2-686"
        assert facts.init_uts_ns_name_phys != 0x2000

    def test_the_vote_returns_a_triple_that_actually_occurred(
        self, dump_holding: DumpFactory
    ) -> None:
        # Two records differing in two fields each; whichever wins, the winning
        # triple must be one some record carried, not a per-field assembly.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(release="5.10.0", machine="x86_64")),
            (0x3000, utsname_bytes(release="5.10.0", machine="x86_64")),
            (0x4000, utsname_bytes(release="6.1.0", machine="aarch64")),
        )
        facts = carve_utsname(dump)
        assert (facts.release, facts.machine) == ("5.10.0", "x86_64")


#: A second, entirely different kernel, for the tie tests below. Every field
#: the vote reads differs from `utsname_bytes`'s defaults, so two records built
#: from these two sets are two distinct identities rather than one.
OTHER_KERNEL = {"release": "6.1.0-21-amd64", "version": "#42 SMP", "machine": "x86_64"}


class TestTiedVote:
    """A vote with no single winner elects nobody.

    ``Counter.most_common`` answers a level vote as readily as a landslide, and
    what it answers is insertion order -- here, the order the sweep met the
    records in. An identity read off that is a statement about where the
    records sit in the dump, not about the kernel, so the carve withholds it
    the same way it withholds an address it cannot pin. The records themselves
    are still published: they were genuinely carved, and the tie is visible in
    them.
    """

    @pytest.mark.parametrize("swapped", [False, True])
    def test_a_level_vote_yields_no_identity_whichever_order_it_is_met_in(
        self, swapped: bool, dump_holding: DumpFactory
    ) -> None:
        # The defect itself: before this, the lower address won, so these two
        # dumps -- the same two kernels, planted the other way round -- named
        # different kernels.
        records = [utsname_bytes(), utsname_bytes(**OTHER_KERNEL)]
        if swapped:
            records.reverse()
        dump = dump_holding(
            (0x1000, ANCHOR), (0x2000, records[0]), (0x3000, records[1])
        )
        facts = carve_utsname(dump)
        assert facts.identity is None
        assert facts.release is None
        assert facts.version is None
        assert facts.machine is None
        assert facts.abstention == TIED_VOTE_ABSTENTION

    def test_the_tied_records_are_still_handed_over(
        self, dump_holding: DumpFactory
    ) -> None:
        # The identity is withheld, not the evidence. A caller that knows which
        # of two loaded images the page tables run can still settle the tie,
        # and should not have to sweep the dump again to see what it was.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes()),
            (0x3000, utsname_bytes(**OTHER_KERNEL)),
        )
        facts = carve_utsname(dump)
        assert facts.fired is True
        assert [c.name_phys for c in facts.candidates] == [0x2000, 0x3000]
        assert facts.unanimous is False
        assert facts.image_resident == ()
        assert facts.image_anchors == ()
        assert facts.init_uts_ns_name_phys is None

    def test_a_three_way_tie_abstains_as_well(
        self, dump_holding: DumpFactory
    ) -> None:
        # The check is "more than one triple at the top count", not "exactly
        # two", so three kernels seen once each is the same refusal.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes()),
            (0x3000, utsname_bytes(**OTHER_KERNEL)),
            (0x4000, utsname_bytes(release="5.10.0", version="#7 SMP", machine="ppc64")),
        )
        facts = carve_utsname(dump)
        assert len(facts.candidates) == 3
        assert facts.identity is None
        assert facts.abstention == TIED_VOTE_ABSTENTION

    def test_a_majority_of_one_still_decides(self, dump_holding: DumpFactory) -> None:
        # The regression guard for the whole change: refusing a tie must not
        # become refusing a vote. Two against one is a winner and is published.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(**OTHER_KERNEL)),
            (0x4000, utsname_bytes(nodename="b")),
        )
        facts = carve_utsname(dump)
        assert facts.release == "2.6.26-2-686"
        assert facts.machine == "i686"
        assert facts.abstention != TIED_VOTE_ABSTENTION

    def test_two_copies_each_of_two_kernels_is_a_tie_as_much_as_one_each_is(
        self, dump_holding: DumpFactory
    ) -> None:
        # A level vote is level at any height. Every other tie test here is
        # all-singletons, which a rule reading "tied only when the top count is
        # one" satisfies as readily as the real one; two against two is the
        # case that separates them, and it is the realistic one, since
        # `clone_uts_ns` gives a kernel its copies rather than leaving it with
        # a single record.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b", **OTHER_KERNEL)),
            (0x4000, utsname_bytes(nodename="c")),
            (0x5000, utsname_bytes(nodename="d", **OTHER_KERNEL)),
        )

        facts = carve_utsname(dump)

        assert len(facts.candidates) == 4
        assert facts.identity is None
        assert facts.release is None
        assert facts.version is None
        assert facts.machine is None
        assert facts.abstention == TIED_VOTE_ABSTENTION

    def test_three_against_two_elects_the_majority(
        self, dump_holding: DumpFactory
    ) -> None:
        # The other side of that boundary: refusing a level vote must not
        # become refusing any vote whose runner-up polled more than once.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b", **OTHER_KERNEL)),
            (0x4000, utsname_bytes(nodename="c")),
            (0x5000, utsname_bytes(nodename="d", **OTHER_KERNEL)),
            (0x6000, utsname_bytes(nodename="e")),
        )

        facts = carve_utsname(dump)

        assert len(facts.candidates) == 5
        assert facts.release == "2.6.26-2-686"
        assert facts.machine == "i686"
        assert facts.unanimous is False
        assert facts.abstention != TIED_VOTE_ABSTENTION

    def test_many_copies_of_one_identity_are_agreement_not_a_tie(
        self, dump_holding: DumpFactory
    ) -> None:
        # "Tie" counts distinct identities, never candidates. Five slab copies
        # of one kernel are `clone_uts_ns` doing what it does, and a vote that
        # called that undecided would abstain on every real dump.
        copies = [
            (0x2000 + index * 0x1000, utsname_bytes(nodename=f"host-{index}"))
            for index in range(5)
        ]
        facts = carve_utsname(dump_holding((0x1000, ANCHOR), *copies))
        assert len(facts.candidates) == 5
        assert facts.identity == (
            "2.6.26-2-686",
            "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
            "i686",
        )
        assert facts.unanimous is True


class TestImageAnchor:
    def test_the_proc_banner_format_string_is_located(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x1234, ANCHOR))
        assert find_image_anchors(dump) == (0x1234,)

    def test_a_rendered_proc_version_is_not_an_anchor(
        self, dump_holding: DumpFactory
    ) -> None:
        # The whole point of anchoring on the format string: a page-cache copy
        # of /proc/version holds the rendered text and no %s placeholders.
        rendered = b"Linux version 6.1.0 (gcc) (GCC) #1 SMP\n\x00"
        assert find_image_anchors(dump_holding((0x1234, rendered))) == ()

    def test_every_image_present_contributes_an_anchor(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x1000, ANCHOR), (0x9000, ANCHOR))
        assert find_image_anchors(dump) == (0x1000, 0x9000)


class TestStaticInstanceSelection:
    def test_an_injected_image_test_overrides_the_anchor_window(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding(
            (0x2000, utsname_bytes(nodename="slab")),
            (0x30000, utsname_bytes(nodename="image")),
        )
        facts = carve_utsname(dump, in_kernel_image=lambda phys: phys >= 0x30000)
        assert facts.init_uts_ns_name_phys == 0x30000
        assert facts.image_anchors == ()
        assert facts.abstention is None

    def test_an_injected_image_test_skips_the_anchor_sweep_entirely(
        self, dump_holding: DumpFactory
    ) -> None:
        # No linux_proc_banner is planted, so a carve that still fell back to
        # the anchor window would abstain instead of publishing.
        dump = dump_holding((0x30000, utsname_bytes()))
        assert carve_utsname(
            dump, in_kernel_image=lambda phys: True
        ).init_uts_ns_name_phys == (0x30000)

    def test_with_no_anchor_the_carve_declines_and_says_which_way(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()))
        facts = carve_utsname(dump)
        assert facts.fired is True
        assert facts.release == "2.6.26-2-686"
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == NO_ANCHOR_ABSTENTION

    def test_records_all_outside_the_image_decline_with_their_own_reason(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve_utsname(dump, in_kernel_image=lambda phys: False)
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == NO_IMAGE_CANDIDATE_ABSTENTION

    def test_two_records_inside_the_image_decline_rather_than_pick(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        facts = carve_utsname(dump)
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION

    def test_an_undecided_carve_still_hands_over_what_it_narrowed_to(
        self, dump_holding: DumpFactory
    ) -> None:
        # Two images of one build is the common kdump case; the carve cannot
        # say which one runs, but a caller that can should not have to sweep
        # the dump again to find out what the choice was between.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        resident = carve_utsname(dump).image_resident
        assert [c.name_phys for c in resident] == [0x2000, 0x3000]

    def test_a_record_before_the_anchor_is_outside_the_image_window(
        self, dump_holding: DumpFactory
    ) -> None:
        # .rodata precedes .data on every architecture, so a record at a lower
        # physical address than the anchor cannot be the anchor's init_uts_ns.
        dump = dump_holding((0x1000, utsname_bytes()), (0x2000, ANCHOR))
        facts = carve_utsname(dump)
        assert facts.image_resident == ()
        assert facts.abstention == NO_IMAGE_CANDIDATE_ABSTENTION

    def test_a_slab_copy_far_from_the_anchor_is_excluded(
        self, dump_holding: DumpFactory
    ) -> None:
        far = 0x4000000  # 64 MiB, past the window's forward reach
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="image")),
            (far, utsname_bytes(nodename="slab")),
            size=far + 0x10000,
        )
        assert carve_utsname(dump).init_uts_ns_name_phys == 0x2000


class TestIdentityOnlyCarve:
    """``locate_static=False``: the identity is wanted and the address is not.

    The anchor sweep is a second full pass over the image -- 1.1 s of a 3.3 s
    carve on 4.0 GB -- and a caller reading ``machine`` to pick an architecture
    needs none of it. So the flag has to actually *skip* that pass, not merely
    discard its answer, and the difference between those two is invisible in
    the returned facts: on a dump holding no anchor both produce an empty
    ``image_anchors``. The assertions below therefore watch the call, not the
    result, and the companion test proves the watch itself is wired up.
    """

    def test_the_identity_is_still_carved(self, dump_holding: DumpFactory) -> None:
        dump = dump_holding((0x1000, ANCHOR), (0x2000, utsname_bytes()))
        facts = carve_utsname(dump, locate_static=False)
        assert facts.fired is True
        assert facts.candidates != ()
        assert facts.identity == (
            "2.6.26-2-686",
            "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
            "i686",
        )
        assert facts.unanimous is True

    def test_no_address_is_published_and_the_abstention_says_which_way(
        self, dump_holding: DumpFactory
    ) -> None:
        # A request rather than a failure, and the reason has to distinguish
        # the two: nothing was looked for, so nothing being found is not news.
        dump = dump_holding((0x1000, ANCHOR), (0x2000, utsname_bytes()))
        facts = carve_utsname(dump, locate_static=False)
        assert facts.init_uts_ns_name_phys is None
        assert facts.image_anchors == ()
        assert facts.image_resident == ()
        assert facts.abstention == STATIC_NOT_SOUGHT_ABSTENTION

    def test_the_anchor_sweep_never_runs(
        self, dump_holding: DumpFactory, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Asserting `image_anchors == ()` would pass vacuously on a dump with
        # no anchor, so the anchor is planted and the sweep is counted instead.
        calls: list[object] = []
        monkeypatch.setattr(
            "pakunoda.recovery.utsname.find_image_anchors",
            lambda dump: calls.append(dump) or (0x1000,),
        )
        dump = dump_holding((0x1000, ANCHOR), (0x2000, utsname_bytes()))
        carve_utsname(dump, locate_static=False)
        assert calls == []

    def test_the_same_watch_sees_the_sweep_when_it_is_wanted(
        self, dump_holding: DumpFactory, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The control for the test above: a counter patched onto the wrong name
        # would record nothing either way, so prove it records when it should.
        calls: list[object] = []
        monkeypatch.setattr(
            "pakunoda.recovery.utsname.find_image_anchors",
            lambda dump: calls.append(dump) or (0x1000,),
        )
        dump = dump_holding((0x1000, ANCHOR), (0x2000, utsname_bytes()))
        carve_utsname(dump)
        assert len(calls) == 1

    def test_an_injected_image_test_does_not_override_the_request(
        self, dump_holding: DumpFactory
    ) -> None:
        # in_kernel_image would resolve the address for free -- no sweep, one
        # predicate call -- but the caller asked for the identity alone, and a
        # carve that answers a question it was told not to ask is still wrong.
        dump = dump_holding((0x1000, ANCHOR), (0x30000, utsname_bytes()))
        facts = carve_utsname(
            dump, in_kernel_image=lambda phys: True, locate_static=False
        )
        assert facts.init_uts_ns_name_phys is None
        assert facts.image_resident == ()
        assert facts.abstention == STATIC_NOT_SOUGHT_ABSTENTION


class TestSignatureHitCap:
    """``max_signature_hits``: a bound on the work an adversarial image can ask for.

    The cap is not a speed-up -- the sweep costs one pass over the image
    whatever it finds -- so its whole value is that a capped result says it was
    capped. A truncated sweep that reported ``hits_truncated=False`` would read
    as a dump that simply held fewer records, and every conclusion drawn from
    it, unanimity most of all, would be unanimity among what was looked at
    presented as unanimity among what is there.
    """

    def test_an_uncapped_carve_is_not_truncated(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        assert carve_utsname(dump).hits_truncated is False

    def test_a_cap_above_the_match_count_changes_nothing(
        self, dump_holding: DumpFactory
    ) -> None:
        blobs = (
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        uncapped = carve_utsname(dump_holding(*blobs))
        capped = carve_utsname(dump_holding(*blobs), max_signature_hits=64)
        assert capped.candidates == uncapped.candidates
        assert capped.init_uts_ns_name_phys == uncapped.init_uts_ns_name_phys
        assert capped.hits_truncated is False

    def test_a_cap_below_the_match_count_drops_the_later_records(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
            (0x4000, utsname_bytes(nodename="c")),
            (0x5000, utsname_bytes(nodename="d")),
        )
        facts = carve_utsname(dump, max_signature_hits=2)
        assert [c.name_phys for c in facts.candidates] == [0x2000, 0x3000]
        assert facts.hits_truncated is True

    def test_a_cap_equal_to_the_match_count_is_not_truncation(
        self, dump_holding: DumpFactory
    ) -> None:
        # The boundary is exact rather than conservative, and that is bought
        # rather than assumed: the sweep asks for one hit beyond the cap and
        # drops it, so "the dump held exactly this many" and "the dump held
        # more" are distinguishable. Reading `len(hits) >= cap` off a sweep
        # asked for exactly `cap` cannot tell them apart, and would abstain
        # from an address here for no reason.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
            (0x4000, utsname_bytes(nodename="c")),
        )
        facts = carve_utsname(dump, max_signature_hits=3)
        assert len(facts.candidates) == 3
        assert facts.hits_truncated is False

    def test_a_cap_that_binds_on_undecodable_matches_still_reports_truncation(
        self, dump_holding: DumpFactory
    ) -> None:
        # The empty result is the one most at risk of reading as fact: "no
        # Linux record here" is a conclusion a negative control depends on, and
        # a sweep that stopped after one match has not earned it. The bare
        # signature below is a "Linux\0" with no record behind it, so the carve
        # spends its whole budget and decodes nothing.
        dump = dump_holding(
            (0x800, ANCHOR),
            (0x1000, b"Linux\x00"),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        facts = carve_utsname(dump, max_signature_hits=1)
        assert facts.fired is False
        assert facts.candidates == ()
        assert facts.abstention == NO_CANDIDATE_ABSTENTION
        assert facts.hits_truncated is True

    def test_a_binding_cap_publishes_no_address_at_all(
        self, dump_holding: DumpFactory
    ) -> None:
        # The hazard the cap introduces, and why truncation is a refusal rather
        # than a note filed beside an answer. Residence names the static
        # instance by uniqueness -- exactly one agreeing record inside the image
        # -- so a sweep that saw only some of the records can find a spurious
        # "only one". This dump abstains uncapped because both records are in
        # the window; capped to one, an ungated carve publishes the first, which
        # is a confident wrong address under a well-known symbol's name.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="image")),
            (0x3000, utsname_bytes(nodename="slab")),
        )
        assert carve_utsname(dump).abstention == AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION
        capped = carve_utsname(dump, max_signature_hits=1)
        assert capped.hits_truncated is True
        assert capped.init_uts_ns_name_phys is None
        assert capped.abstention == TRUNCATED_SWEEP_ABSTENTION

    def test_a_truncated_sweep_still_reports_the_identity_it_did_read(
        self, dump_holding: DumpFactory
    ) -> None:
        # Truncation refuses the address, not the identity. The address rests on
        # a completeness claim the cap destroys; release/version/machine are a
        # reading of records actually seen, and stay a true statement about them
        # with `hits_truncated` saying how much was looked at.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="image")),
            (0x3000, utsname_bytes(nodename="slab")),
        )
        capped = carve_utsname(dump, max_signature_hits=1)
        assert capped.identity == (
            "2.6.26-2-686",
            "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
            "i686",
        )

    def test_an_over_full_anchor_set_refuses_the_address_too(
        self, dump_holding: DumpFactory, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The anchor sweep's half of the same bound, and the reason it is a
        # refusal rather than a silent clamp. A dump reporting more
        # `linux_proc_banner` copies than the bound has broken the premise that
        # an anchor delimits one kernel image, so the windows they imply are not
        # a set residence can run over -- and `_anchor_window` would otherwise
        # be asked one question per anchor per candidate.
        from pakunoda.recovery import utsname as uts

        monkeypatch.setattr(uts, "_MAX_SWEEP_HITS", 1)
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x9000, ANCHOR),
            (0x2000, utsname_bytes()),
        )
        facts = carve_utsname(dump)
        assert facts.machine == "i686"
        assert facts.init_uts_ns_name_phys is None
        assert facts.image_anchors == ()
        assert facts.abstention == TRUNCATED_SWEEP_ABSTENTION


class TestEmptyResult:
    def test_a_dump_with_no_record_fires_nothing_and_says_so(
        self, dump_holding: DumpFactory
    ) -> None:
        facts = carve_utsname(dump_holding((0x1000, b"nothing to see here\x00")))
        assert facts.fired is False
        assert facts.candidates == ()
        assert facts.release is None
        assert facts.unanimous is False
        assert facts.init_uts_ns_name_phys is None
        assert facts.image_resident == ()
        assert facts.identity is None
        assert facts.abstention == NO_CANDIDATE_ABSTENTION
        assert facts.provenance == PROVENANCE


class TestVirtualAddressResolution:
    def test_no_physical_offset_yields_no_virtual_address(
        self, dump_holding: DumpFactory
    ) -> None:
        facts = carve_utsname(dump_holding((0x2000, utsname_bytes())))
        assert resolve_name_va(facts, lambda phys: phys + 0xC0000000) is None

    def test_the_callers_translation_is_what_produces_the_address(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve_utsname(dump)
        assert resolve_name_va(facts, lambda phys: phys + 0xC0000000) == 0xC0002000

    def test_a_translation_that_refuses_is_passed_through(
        self, dump_holding: DumpFactory
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        assert resolve_name_va(carve_utsname(dump), lambda phys: None) is None


class TestCandidateIdentity:
    def test_identity_is_the_three_immutable_fields(self) -> None:
        candidate = UtsnameCandidate(
            0x2000, "Linux", "host", "6.1.0", "#1 SMP", "x86_64", "(none)"
        )
        assert candidate.identity == ("6.1.0", "#1 SMP", "x86_64")


def _carve_image(path: Path) -> UtsnameFacts:
    with MemoryDump(path) as dump:
        return carve_utsname(dump)


@pytest.mark.skipif(not VICTORIA.exists(), reason="ground-truth image not present")
class TestVictoriaGroundTruth:
    """Debian 2.6.26 i386, whose System.map has ``c034efa0 D init_uts_ns``."""

    #: `offsetof(uts_namespace, name)` on 2.6.26: a bare `struct kref`.
    NAME_OFFSET = 4
    PAGE_OFFSET = 0xC0000000
    INIT_UTS_NS_VA = 0xC034EFA0

    def test_the_carve_agrees_with_uname(self) -> None:
        facts = _carve_image(VICTORIA)
        assert facts.release == "2.6.26-2-686"
        assert facts.version == "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
        assert facts.machine == "i686"
        assert facts.unanimous is True

    def test_the_recovered_address_is_the_one_in_the_system_map(self) -> None:
        facts = _carve_image(VICTORIA)
        name_va = resolve_name_va(facts, lambda phys: phys + self.PAGE_OFFSET)
        assert name_va is not None
        assert name_va - self.NAME_OFFSET == self.INIT_UTS_NS_VA


@pytest.mark.skipif(not CENTOS.exists(), reason="ground-truth image not present")
class TestCentosGroundTruth:
    """CentOS 7 3.10 x86-64, whose System.map has ``ffffffff81c18280 D init_uts_ns``."""

    #: `offsetof(uts_namespace, name)` on 3.10: a bare `struct kref`.
    NAME_OFFSET = 4
    #: `__START_KERNEL_map + phys_base` for this capture; the kernel was loaded
    #: at 0x3a400000, which is why the delta is not the textbook one.
    KERNEL_MAP_DELTA = 0xFFFFFFFF81C18280 + NAME_OFFSET - 0x3C018284
    INIT_UTS_NS_VA = 0xFFFFFFFF81C18280

    def test_the_carve_agrees_with_uname(self) -> None:
        facts = _carve_image(CENTOS)
        assert facts.release == "3.10.0-1062.el7.x86_64"
        assert facts.machine == "x86_64"
        assert facts.unanimous is True

    def test_slab_copies_do_not_displace_the_static_instance(self) -> None:
        facts = _carve_image(CENTOS)
        assert len(facts.candidates) > 1
        assert facts.init_uts_ns_name_phys == 0x3C018284

    def test_the_recovered_address_is_the_one_in_the_system_map(self) -> None:
        facts = _carve_image(CENTOS)
        name_va = resolve_name_va(facts, lambda phys: phys + self.KERNEL_MAP_DELTA)
        assert name_va is not None
        assert name_va - self.NAME_OFFSET == self.INIT_UTS_NS_VA


@pytest.mark.skipif(not WINDOWS.exists(), reason="negative-control image not present")
class TestNegativeControl:
    def test_a_windows_image_yields_nothing_at_all(self) -> None:
        facts = _carve_image(WINDOWS)
        assert facts.candidates == ()
        assert facts.release is None
        assert facts.abstention == NO_CANDIDATE_ABSTENTION


class TestSignatureHitCapValidation:
    """A cap below 1 is refused rather than honoured.

    ``scan_patterns`` checks its budget after appending, so a cap of 0 comes
    back holding one hit and the sweep would then call itself truncated on a
    dump that holds nothing at all. Refusing the input is the only answer that
    cannot be mistaken for a measurement.
    """

    @pytest.mark.parametrize("cap", [0, -1])
    def test_a_cap_below_one_is_refused(
        self, dump_holding: DumpFactory, cap: int
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        with pytest.raises(ValueError, match="max_signature_hits"):
            carve_utsname(dump, max_signature_hits=cap)

    def test_a_cap_of_one_is_allowed(self, dump_holding: DumpFactory) -> None:
        # One is the smallest budget that means anything, and on a dump holding
        # exactly one match it is not a truncation either -- so the guard's
        # boundary admits it and the sweep still publishes.
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve_utsname(dump, max_signature_hits=1)
        assert facts.hits_truncated is False
        assert facts.init_uts_ns_name_phys == 0x2000
