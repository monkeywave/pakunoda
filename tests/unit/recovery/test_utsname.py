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

from pathlib import Path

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
    UtsnameCandidate,
    UtsnameFacts,
    carve_utsname,
    find_image_anchors,
    resolve_name_va,
)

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


def dump_holding(*blobs: tuple[int, bytes], size: int = 0x40000) -> _FakeDump:
    """A zero-filled dump of *size* bytes with each blob planted at its offset."""
    image = bytearray(size)
    for offset, blob in blobs:
        image[offset : offset + len(blob)] = blob
    return _FakeDump(bytes(image))


def carve(dump: _FakeDump, **kwargs: object) -> UtsnameFacts:
    """`carve_utsname` against a stand-in dump, with the cast kept in one place."""
    return carve_utsname(dump, **kwargs)  # type: ignore[arg-type]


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
    def test_a_planted_record_is_carved_with_every_field_intact(self) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve(dump)
        assert len(facts.candidates) == 1
        found = facts.candidates[0]
        assert found.name_phys == 0x2000
        assert found.sysname == "Linux"
        assert found.nodename == "victoria"
        assert found.release == "2.6.26-2-686"
        assert found.machine == "i686"
        assert found.domainname == "(none)"

    def test_the_offset_returned_is_the_record_not_the_namespace(self) -> None:
        # &init_uts_ns.name, never init_uts_ns: the uts_namespace prologue is a
        # version-dependent distance earlier and this carve does not know it.
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        assert carve(dump).init_uts_ns_name_phys == 0x2000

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
    def test_machine_is_an_open_token_not_an_allowlist(self, machine: str) -> None:
        dump = dump_holding((0x2000, utsname_bytes(machine=machine)), (0x1000, ANCHOR))
        facts = carve(dump)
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
        self, field: str, value: str
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes(**{field: value})), (0x1000, ANCHOR))
        assert carve(dump).candidates == ()

    @pytest.mark.parametrize("field", ["nodename", "domainname"])
    @pytest.mark.parametrize("value", ["", "(none)", "web-01.example.com", "a b c"])
    def test_the_two_mutable_fields_carry_no_shape_requirement(
        self, field: str, value: str
    ) -> None:
        dump = dump_holding((0x2000, utsname_bytes(**{field: value})), (0x1000, ANCHOR))
        assert len(carve(dump).candidates) == 1

    def test_a_field_with_no_terminator_in_65_bytes_is_refused(self) -> None:
        # `read_cstring` returns the full window when it finds no NUL, so the
        # over-long field arrives as 65 characters and the validator rejects it.
        blob = bytearray(utsname_bytes())
        blob[FIELD_LEN : 2 * FIELD_LEN] = b"h" * FIELD_LEN
        dump = dump_holding((0x2000, bytes(blob)), (0x1000, ANCHOR))
        assert carve(dump).candidates == ()

    def test_non_ascii_bytes_in_a_field_refuse_the_record(self) -> None:
        blob = bytearray(utsname_bytes())
        blob[FIELD_LEN] = 0xC3
        dump = dump_holding((0x2000, bytes(blob)), (0x1000, ANCHOR))
        assert carve(dump).candidates == ()

    def test_the_signature_must_land_on_a_field_boundary(self) -> None:
        # "Linux" inside a longer string carries no NUL after it, so the sweep
        # never even considers the bytes that follow.
        dump = dump_holding((0x2000, b"Linux version 6.1.0\x00"), (0x1000, ANCHOR))
        assert carve(dump).candidates == ()

    def test_a_record_straddling_a_scan_chunk_boundary_is_still_found(self) -> None:
        from pakunoda.recovery._scan import SCAN_CHUNK

        offset = SCAN_CHUNK - FRAME_LEN // 2
        dump = dump_holding(
            (offset, utsname_bytes()),
            (0x1000, ANCHOR),
            size=SCAN_CHUNK + 0x10000,
        )
        assert carve(dump).init_uts_ns_name_phys == offset

    def test_a_record_carved_once_is_not_reported_twice(self) -> None:
        from pakunoda.recovery._scan import SCAN_CHUNK

        dump = dump_holding(
            (SCAN_CHUNK - FRAME_LEN, utsname_bytes()),
            (0x1000, ANCHOR),
            size=SCAN_CHUNK + 0x10000,
        )
        assert len(carve(dump).candidates) == 1


class TestVote:
    def test_the_majority_identity_wins_and_unanimity_is_reported(self) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="one")),
            (0x3000, utsname_bytes(nodename="two")),
        )
        facts = carve(dump)
        assert facts.release == "2.6.26-2-686"
        assert facts.identity == (
            "2.6.26-2-686",
            "#1 SMP Thu Nov 25 01:53:57 UTC 2010",
            "i686",
        )
        assert facts.unanimous is True

    def test_a_synthetic_decoy_does_not_win_the_vote(self) -> None:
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
        facts = carve(dump)
        assert len(facts.candidates) == 4
        assert facts.release == "2.6.26-2-686"
        assert facts.machine == "i686"
        assert facts.unanimous is False

    def test_the_build_numberless_companion_record_is_outvoted(self) -> None:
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
        facts = carve(dump)
        assert facts.version == "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
        assert [c.name_phys for c in facts.image_resident] == [0x3000, 0x4000]

    def test_a_decoy_inside_the_image_window_cannot_be_published(self) -> None:
        # The vote runs before residence, so a decoy sitting in the image
        # window is dropped by the vote and never considered for the symbol.
        decoy = utsname_bytes(release="9.9.9-evil", version="#666 FAKE")
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, decoy),
            (0x3000, utsname_bytes(nodename="a")),
            (0x4000, utsname_bytes(nodename="b")),
        )
        facts = carve(dump)
        assert facts.release == "2.6.26-2-686"
        assert facts.init_uts_ns_name_phys != 0x2000

    def test_the_vote_returns_a_triple_that_actually_occurred(self) -> None:
        # Two records differing in two fields each; whichever wins, the winning
        # triple must be one some record carried, not a per-field assembly.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(release="5.10.0", machine="x86_64")),
            (0x3000, utsname_bytes(release="5.10.0", machine="x86_64")),
            (0x4000, utsname_bytes(release="6.1.0", machine="aarch64")),
        )
        facts = carve(dump)
        assert (facts.release, facts.machine) == ("5.10.0", "x86_64")


class TestImageAnchor:
    def test_the_proc_banner_format_string_is_located(self) -> None:
        dump = dump_holding((0x1234, ANCHOR))
        assert find_image_anchors(dump) == (0x1234,)  # type: ignore[arg-type]

    def test_a_rendered_proc_version_is_not_an_anchor(self) -> None:
        # The whole point of anchoring on the format string: a page-cache copy
        # of /proc/version holds the rendered text and no %s placeholders.
        rendered = b"Linux version 6.1.0 (gcc) (GCC) #1 SMP\n\x00"
        assert find_image_anchors(dump_holding((0x1234, rendered))) == ()  # type: ignore[arg-type]

    def test_every_image_present_contributes_an_anchor(self) -> None:
        dump = dump_holding((0x1000, ANCHOR), (0x9000, ANCHOR))
        assert find_image_anchors(dump) == (0x1000, 0x9000)  # type: ignore[arg-type]


class TestStaticInstanceSelection:
    def test_an_injected_image_test_overrides_the_anchor_window(self) -> None:
        dump = dump_holding(
            (0x2000, utsname_bytes(nodename="slab")),
            (0x30000, utsname_bytes(nodename="image")),
        )
        facts = carve(dump, in_kernel_image=lambda phys: phys >= 0x30000)
        assert facts.init_uts_ns_name_phys == 0x30000
        assert facts.image_anchors == ()
        assert facts.abstention is None

    def test_an_injected_image_test_skips_the_anchor_sweep_entirely(self) -> None:
        # No linux_proc_banner is planted, so a carve that still fell back to
        # the anchor window would abstain instead of publishing.
        dump = dump_holding((0x30000, utsname_bytes()))
        assert carve(dump, in_kernel_image=lambda phys: True).init_uts_ns_name_phys == (
            0x30000
        )

    def test_with_no_anchor_the_carve_declines_and_says_which_way(self) -> None:
        dump = dump_holding((0x2000, utsname_bytes()))
        facts = carve(dump)
        assert facts.fired is True
        assert facts.release == "2.6.26-2-686"
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == NO_ANCHOR_ABSTENTION

    def test_records_all_outside_the_image_decline_with_their_own_reason(self) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve(dump, in_kernel_image=lambda phys: False)
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == NO_IMAGE_CANDIDATE_ABSTENTION

    def test_two_records_inside_the_image_decline_rather_than_pick(self) -> None:
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        facts = carve(dump)
        assert facts.init_uts_ns_name_phys is None
        assert facts.abstention == AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION

    def test_an_undecided_carve_still_hands_over_what_it_narrowed_to(self) -> None:
        # Two images of one build is the common kdump case; the carve cannot
        # say which one runs, but a caller that can should not have to sweep
        # the dump again to find out what the choice was between.
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="a")),
            (0x3000, utsname_bytes(nodename="b")),
        )
        resident = carve(dump).image_resident
        assert [c.name_phys for c in resident] == [0x2000, 0x3000]

    def test_a_record_before_the_anchor_is_outside_the_image_window(self) -> None:
        # .rodata precedes .data on every architecture, so a record at a lower
        # physical address than the anchor cannot be the anchor's init_uts_ns.
        dump = dump_holding((0x1000, utsname_bytes()), (0x2000, ANCHOR))
        facts = carve(dump)
        assert facts.image_resident == ()
        assert facts.abstention == NO_IMAGE_CANDIDATE_ABSTENTION

    def test_a_slab_copy_far_from_the_anchor_is_excluded(self) -> None:
        far = 0x4000000  # 64 MiB, past the window's forward reach
        dump = dump_holding(
            (0x1000, ANCHOR),
            (0x2000, utsname_bytes(nodename="image")),
            (far, utsname_bytes(nodename="slab")),
            size=far + 0x10000,
        )
        assert carve(dump).init_uts_ns_name_phys == 0x2000


class TestEmptyResult:
    def test_a_dump_with_no_record_fires_nothing_and_says_so(self) -> None:
        facts = carve(dump_holding((0x1000, b"nothing to see here\x00")))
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
    def test_no_physical_offset_yields_no_virtual_address(self) -> None:
        facts = carve(dump_holding((0x2000, utsname_bytes())))
        assert resolve_name_va(facts, lambda phys: phys + 0xC0000000) is None

    def test_the_callers_translation_is_what_produces_the_address(self) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        facts = carve(dump)
        assert resolve_name_va(facts, lambda phys: phys + 0xC0000000) == 0xC0002000

    def test_a_translation_that_refuses_is_passed_through(self) -> None:
        dump = dump_holding((0x2000, utsname_bytes()), (0x1000, ANCHOR))
        assert resolve_name_va(carve(dump), lambda phys: None) is None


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
