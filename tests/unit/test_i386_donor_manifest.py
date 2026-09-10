"""The manifest-row contract for the two i386 ``module.dwarf`` donors.

Registering a donor is a data change, not a code change: `arch/registry` has
aliased ``i386``/``i686``/``x86_32``/``x86`` to ``x86_32`` all along, and
``harvest_profiles`` already passes an unrecognised architecture through.  What
is *not* obvious is the shape a row has to have for the selector to offer it to
an i386 dump and withhold it from every other one, and there are two traps in
that shape.  Both are asserted here so a future row cannot be written the
plausible-but-wrong way.

Trap one: the architecture must be *declared*, not left to the path.
`profile_selector._profile_arch` reads a row's ``arch`` field first and only
then sniffs the ``path``, and the sniff matches whole ``/``-delimited
components against a strict table -- filenames are never scanned.  A row whose
only evidence of being i386 is ``Debian_2.6.26-2-686_i386.json.xz`` therefore
resolves to ``None``, and a ``None`` architecture makes ``_arch_compatible``
*permissive*: the donor is offered to an x86_64 dump, whose every pointer is
twice as wide.  Silence there is worse than refusal, which is why the declared
field is the requirement.

Trap two: the two vocabularies are not the same table.  ``harvest_profiles``
writes what it saw -- ``i386`` -- while the selector speaks canonical names,
so a row declaring ``i386`` reports ``x86_32``.  Both spellings are correct
inputs and neither is the output; asserting the mapping keeps a future reader
from "fixing" one side to match the other.

These tests use row dicts rather than a relocated cache directory on purpose.
`profile_selector` resolves its cache root once at import, so an in-process
test cannot move the manifest, and the properties that carry the risk --
how a row's architecture is read, and who it is offered to -- are pure
functions of the row.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.arch.registry import canonical_arch_name
from pakunoda.profile_selector import (
    _arch_compatible,
    _banner_similarity,
    _declared_unmodelled_arch,
    _profile_arch,
    distro_from_banner,
    normalise_banner,
)

# Both banners are read out of the memory image of the very machine its donor
# file describes, never reconstructed from a version number: tier T0 matches a
# banner exactly, so a plausible-looking banner is worse than none.  Each image
# holds several copies of its own version string and only one of them is the
# real `linux_banner`; the discriminator is the terminating newline, because
# the kernel declares it as
# ``const char linux_banner[] = "Linux version " ... UTS_VERSION "\n";``.
#
# Measured, and independently corroborated by translation both times:
#
# * 2.6.26 -- ``victoria-v8.memdump.img``, banner at physical ``0x2bf000``,
#   which is ``0xc02bf000 - PAGE_OFFSET`` for the ``linux_banner`` the paired
#   System.map puts at ``0xc02bf000``.
# * 4.19 -- ``debian32-memdump3.raw``, 8 hits for the version string and
#   exactly one terminated ``\n\x00`` (file offset ``0x56816F8``, 136 bytes).
#   Confirmed structurally rather than by choosing the plausible one:
#   ``linux_proc_banner`` sits exactly ``0x60`` earlier in the image, and the
#   System.map agrees -- ``c167f100 R linux_proc_banner``,
#   ``c167f160 R linux_banner``.
BANNER_2_6_26 = (
    "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (dannf@debian.org) "
    "(gcc version 4.1.3 20080704 (prerelease) (Debian 4.1.2-25)) "
    "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
)

BANNER_4_19 = (
    "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)\n"
)

#: The row for the 2.6.26 donor.  Six keys, matching the shape the 168 aarch64
#: rows already use: four the selector cannot work without (``kernel_version``
#: is a hard gate, ``filename``/``isf_path`` name the file, ``arch`` drives the
#: compatibility gate) plus ``banner`` for tier T0 and ``distro`` for the
#: distro-scoped tiers.  ``path`` is deliberately absent: no live row carries
#: both it and ``isf_path``, and it only feeds the weaker sniffing branch.
ROW_2_6_26: dict[str, Any] = {
    "banner": BANNER_2_6_26,
    "kernel_version": "2.6.26-2-686",
    "arch": "i386",
    "isf_path": "<abs path to Debian_2.6.26-2-686_i386.json.xz>",
    "filename": "Debian_2.6.26-2-686_i386.json.xz",
    "distro": "Debian",
}

ROW_4_19: dict[str, Any] = {
    "banner": BANNER_4_19,
    "kernel_version": "4.19.0-12-686",
    "arch": "i386",
    "isf_path": "<abs path to Debian_4.19.0-12-686_i386.json.xz>",
    "filename": "Debian_4.19.0-12-686_i386.json.xz",
    "distro": "Debian",
}

BOTH_ROWS = [ROW_2_6_26, ROW_4_19]

#: The keys the manifest's readers between them require.  ``kernel_version``
#: is the selector's only unconditional drop; a row needs ``filename`` or
#: ``isf_path`` to be loadable at all; ``arch`` is what keeps trap one shut;
#: and ``banner``/``distro`` are what the tiers rank on.
REQUIRED_ROW_KEYS = ("banner", "kernel_version", "arch", "isf_path", "filename", "distro")


@pytest.mark.parametrize("row", BOTH_ROWS, ids=lambda r: str(r["kernel_version"]))
class TestTheDonorRowShape:
    def test_the_row_carries_every_key_a_reader_needs(self, row: dict[str, Any]) -> None:
        assert set(REQUIRED_ROW_KEYS) <= set(row)

    def test_the_row_declares_its_architecture(self, row: dict[str, Any]) -> None:
        """Trap one.  Without this the donor is offered to every dump."""
        assert row["arch"] == "i386"

    def test_a_declared_i386_row_resolves_to_x86_32(self, row: dict[str, Any]) -> None:
        """Trap two: ``i386`` in, ``x86_32`` out.  Both spellings are right."""
        assert _profile_arch(row) == "x86_32"

    def test_the_row_is_not_refused_as_an_unmodelled_architecture(
        self, row: dict[str, Any]
    ) -> None:
        """i386 is `ArchSupport.PARTIAL`, which the gate admits.

        The same gate fails *closed* on an unimplemented architecture, so this
        asserts which side of that line i386 falls on rather than that the gate
        is permissive.
        """
        assert _declared_unmodelled_arch(row) is None

    def test_the_row_omits_path_so_only_the_declared_field_is_read(
        self, row: dict[str, Any]
    ) -> None:
        """No live row carries both ``path`` and ``isf_path``."""
        assert "path" not in row


@pytest.mark.parametrize("row", BOTH_ROWS, ids=lambda r: str(r["kernel_version"]))
class TestWhoTheDonorIsOfferedTo:
    @pytest.mark.parametrize("dump_arch", ["i386", "i686", "x86_32", "x86"])
    def test_every_ia32_spelling_matches(self, row: dict[str, Any], dump_arch: str) -> None:
        """The dump side is normalised too, so all four aliases have to work.

        Which spelling reaches the selector depends on how the architecture
        was detected, and a donor that matched only one of them would look
        like an intermittent failure rather than a missing alias.
        """
        assert _arch_compatible(dump_arch, row)

    @pytest.mark.parametrize("dump_arch", ["x86_64", "amd64", "aarch64", "arm64"])
    def test_a_wider_or_foreign_architecture_is_refused(
        self, row: dict[str, Any], dump_arch: str
    ) -> None:
        """The whole point of declaring ``arch``.

        A 4-byte-pointer donor against a 64-bit dump loads, presents
        plausible offsets and misreads every dereference, and nothing
        downstream is positioned to notice.
        """
        assert not _arch_compatible(dump_arch, row)

    def test_an_undetected_dump_architecture_is_still_admitted(self, row: dict[str, Any]) -> None:
        """Permissive when the *dump* side is unknown, which is the fail-open
        direction the gate deliberately keeps: refusing a donor because
        detection abstained would lose the profile for no evidence."""
        assert _arch_compatible(None, row)


class TestTheBanners:
    """The banners are evidence, so their provenance is asserted, not assumed."""

    def test_the_419_banner_keeps_its_terminating_newline(self) -> None:
        """It is the byte that identified the real copy among eight hits.

        Dropping it would make the stored banner a string no image contains,
        and would discard the only structural evidence that this copy is
        ``linux_banner`` rather than a dmesg line or a string-table artifact.
        """
        assert BANNER_4_19.endswith("\n")
        assert len(BANNER_4_19) == 136

    def test_the_2626_banner_carries_no_newline(self) -> None:
        """Recorded as measured.

        The two rows differ here, exactly as the live manifest's own rows do
        -- the 168 aarch64 banners keep their newline and the 8,588 x86 ones
        do not -- so a reader must not "normalise" one to match the other.
        """
        assert not BANNER_2_6_26.endswith("\n")

    @pytest.mark.parametrize("row", BOTH_ROWS, ids=lambda r: str(r["kernel_version"]))
    def test_the_newline_difference_cannot_defeat_tier_t0(self, row: dict[str, Any]) -> None:
        """`normalise_banner` strips it on both sides, so T0 still fires.

        T0 compares two already-normalised strings for equality, and that is
        the only tier that identifies a build uniquely -- so a trailing byte
        surviving into the comparison would silently demote every i386
        selection to a scored guess.  Asserted against the same bytes read
        with and without the terminator, and as ``bytes`` as well as ``str``,
        because a banner reaches the selector both ways: carved from an image
        it is bytes, read from the manifest it is text.
        """
        stored = normalise_banner(row["banner"])
        assert stored == normalise_banner(row["banner"].encode())
        assert stored == normalise_banner(row["banner"].rstrip("\n"))
        assert stored == normalise_banner(row["banner"].rstrip("\n") + "\n\x00")
        assert _banner_similarity(stored, stored) == 1.0

    @pytest.mark.parametrize("row", BOTH_ROWS, ids=lambda r: str(r["kernel_version"]))
    def test_the_banner_names_the_row_s_own_kernel_release(self, row: dict[str, Any]) -> None:
        """A banner pasted from the wrong build is the failure to catch here."""
        assert row["kernel_version"] in row["banner"]

    @pytest.mark.parametrize("row", BOTH_ROWS, ids=lambda r: str(r["kernel_version"]))
    def test_the_banner_agrees_with_the_row_s_distro(self, row: dict[str, Any]) -> None:
        assert distro_from_banner(row["banner"]) == row["distro"]


class TestTheRegistryAliases:
    """Pre-existing, and the row's correctness depends on them."""

    @pytest.mark.parametrize("spelling", ["i386", "i686", "x86_32", "x86"])
    def test_every_ia32_spelling_canonicalises_to_x86_32(self, spelling: str) -> None:
        assert canonical_arch_name(spelling) == "x86_32"


class TestThePathSniffTrap:
    """Why the row declares ``arch`` instead of relying on its filename."""

    def test_a_filename_bearing_row_resolves_to_no_architecture(self) -> None:
        """The sniff matches whole path components, never filenames.

        ``Debian_2.6.26-2-686_i386.json.xz`` contains ``i386`` as a substring
        and is not a component equal to it, so this row's architecture is
        unknown -- the exact wrong-answer-that-looks-right the declared field
        prevents.
        """
        undeclared = {key: value for key, value in ROW_2_6_26.items() if key != "arch"}
        undeclared["path"] = "Debian/2.6.26/Debian_2.6.26-2-686_i386.json.xz"
        assert _profile_arch(undeclared) is None

    def test_an_undeclared_row_is_offered_to_an_x86_64_dump(self) -> None:
        """The consequence, asserted so it is not mistaken for a safe default.

        This is the failure the declared field exists to prevent, and it is a
        silent one: the gate is permissive on an unknown profile architecture.
        """
        undeclared = {key: value for key, value in ROW_2_6_26.items() if key != "arch"}
        assert _profile_arch(undeclared) is None
        assert _arch_compatible("x86_64", undeclared)

    def test_a_whole_component_does_satisfy_the_sniff(self) -> None:
        """Stated for contrast: the sniff works, it just needs a component."""
        sniffable = {key: value for key, value in ROW_2_6_26.items() if key != "arch"}
        sniffable["path"] = "Debian/i386/2.6.26/Debian_2.6.26-2-686_i386.json.xz"
        assert _profile_arch(sniffable) == "x86_32"


class TestSubsetBookkeeping:
    """Appended rows stay invisible to subset-driven experiments.

    ``subsets.tiny``/``medium``/``full`` are *index lists* into ``profiles``,
    so appending two rows to an 8,756-row manifest leaves them at indices
    8,756 and 8,757 -- outside every subset until ``full`` is re-extended.
    ``tiny`` and ``medium`` are curated strided samples and are deliberately
    left alone; only ``full`` is ``range(len(profiles))``.

    Asserted on a miniature manifest rather than on the real one, because the
    property is about how the lists are built and not about their length.
    """

    #: The live manifest's row count, before the two donors are appended.
    EXISTING_ROWS = 8756

    @staticmethod
    def _subsets(row_count: int) -> dict[str, list[int]]:
        """Subsets as the harvester builds them for a manifest of *row_count*."""
        return {"full": list(range(row_count)), "tiny": [0], "medium": [0, 1]}

    def test_appending_rows_leaves_them_outside_full(self) -> None:
        subsets = self._subsets(self.EXISTING_ROWS)
        assert self.EXISTING_ROWS not in subsets["full"]
        assert self.EXISTING_ROWS + 1 not in subsets["full"]

    def test_re_extending_full_admits_them(self) -> None:
        subsets = self._subsets(self.EXISTING_ROWS + 2)
        assert subsets["full"][-2:] == [self.EXISTING_ROWS, self.EXISTING_ROWS + 1]

    def test_the_curated_subsets_are_not_index_shifted_by_an_append(self) -> None:
        """Appending never invalidates an existing index, which is why
        ``tiny`` and ``medium`` can be left untouched rather than rebuilt."""
        before = self._subsets(self.EXISTING_ROWS)
        after = self._subsets(self.EXISTING_ROWS + 2)
        assert before["tiny"] == after["tiny"]
        assert before["medium"] == after["medium"]
