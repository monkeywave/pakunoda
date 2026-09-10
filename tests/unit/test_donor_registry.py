"""What a hand-registered donor may and may not do to the shared ISF cache.

`donor_registry` is the only code in ``src`` that writes the manifest
`profile_selector` reads, and every property worth pinning here is a property
about a *durable side effect on shared state*.  Three failure modes motivate
the tests below, and all three are silent.

The first is a row the selector cannot read.  An empty banner drops out of
tier T0, an empty ``kernel_version`` is the selector's only unconditional
drop, and -- worst of the three -- an architecture the registry cannot name
makes the compatibility gate *permissive*, so a 4-byte-pointer donor is
offered to an x86_64 dump.  `build_donor_row` must refuse each of those
rather than write a row that looks plausible and never matches, so the
refusals are asserted individually and not as a single "validation happens".

The second is a redraw of a curated sample.  ``subsets["tiny"]`` and
``subsets["medium"]`` are strided samples of the original 8,588-package
harvest and published numbers are measured on them; ``subsets["full"]`` is
``range(len(profiles))``.  An append that touched the first two would change
what every subset-driven experiment measures without changing any code, so
the test that they stay byte-identical across an append matters more than the
one that ``full`` grows.

The third is repetition.  Registering a donor is a harvest-time act an
operator may reasonably run twice -- after a failed conversion, or from a
script -- so dedup by ``isf_path`` + banner + release is what keeps the
manifest a function of the donors rather than of the number of invocations.
It is deliberately *not* by ``filename``: the live manifest holds 268
duplicate filenames, so that key drops real donors.  Idempotence is asserted
at the `append_donor` level and again end to end through a real file, because
the second one also exercises the round trip through `write_manifest` and
`load_manifest` that a second run actually takes.

Every filesystem write here goes to ``tmp_path``.  The live manifest under
``PAKUNODA_CACHE_DIR`` is shared mutable state and a test that appended to it
would leave the machine's donor corpus dependent on the test suite.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pakunoda.donor_registry import (
    DONOR_ROW_KEYS,
    DonorRegistryError,
    append_donor,
    build_donor_row,
    conflicting_row,
    empty_manifest,
    load_manifest,
    release_from_system_map_name,
    write_manifest,
)
from pakunoda.profile_selector import distro_from_banner

# The 2.6.26 donor's banner, read out of ``victoria-v8.memdump.img`` rather
# than reconstructed from its version number, and kept with its terminating
# newline: that byte is what identified the real `linux_banner` among several
# copies of the same version string.
BANNER = (
    "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (dannf@debian.org) "
    "(gcc version 4.1.3 20080704 (prerelease) (Debian 4.1.2-25)) "
    "#1 SMP Thu Nov 25 01:53:57 UTC 2010\n"
)
KERNEL_VERSION = "2.6.26-2-686"

# A second, unrelated donor, so the append tests can distinguish "a row" from
# "this row" and so ``by_distro`` has more than one label to sort.
OTHER_BANNER = (
    "Linux version 3.10.0-1062.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) "
    "(gcc version 4.8.5 20150623 (Red Hat 4.8.5-36) (GCC)) "
    "#1 SMP Wed Aug 7 18:08:02 UTC 2019\n"
)
OTHER_KERNEL_VERSION = "3.10.0-1062.el7.x86_64"

# A banner naming no distro this corpus labels, for the null-``distro`` path.
UNLABELLED_BANNER = (
    "Linux version 5.10.0-custom (build@localhost) #1 SMP Fri Jan 1 00:00:00 UTC 2021"
)


def _isf_file(directory: Path, name: str = "Debian_2.6.26-2-686_i386.json") -> Path:
    """An ISF-shaped file on disk, because `build_donor_row` insists on one."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps({"symbols": {}, "user_types": {}}), encoding="utf-8")
    return path


def _row(tmp_path: Path, name: str = "Debian_2.6.26-2-686_i386.json") -> dict[str, Any]:
    """The happy-path row for the 2.6.26 donor, backed by a real file."""
    return build_donor_row(
        banner=BANNER,
        kernel_version=KERNEL_VERSION,
        arch="i386",
        isf_path=_isf_file(tmp_path / "isf", name),
    )


class TestTheEmptyManifest:
    """A fresh cache must be the same shape as a harvested one to every reader.

    `append_donor` refreshes a derived figure only when the key is already
    there, so a missing key in the seed manifest is not a cosmetic difference
    -- it permanently disables that figure for the machine.
    """

    def test_it_carries_every_top_level_key_the_live_manifest_has(self) -> None:
        """A missing key would never be added later, only never refreshed."""
        assert set(empty_manifest()) == {"total_count", "profiles", "subsets", "stats"}

    def test_it_starts_with_no_rows_and_a_zero_count(self) -> None:
        document = empty_manifest()
        assert document["profiles"] == []
        assert document["total_count"] == 0

    def test_all_three_subset_lists_are_present_and_empty(self) -> None:
        """A reader distinguishes "no rows in ``tiny``" from "no subsets at all".

        Only the first is true of a fresh cache, and a reader that saw the
        second would have no index list to extend.
        """
        subsets = empty_manifest()["subsets"]
        assert set(subsets) == {"tiny", "medium", "full"}
        assert all(subsets[name] == [] for name in subsets)

    def test_the_stats_block_is_present_with_both_counted_keys(self) -> None:
        assert empty_manifest()["stats"] == {"by_distro": {}, "unique_versions": 0}

    def test_each_call_returns_an_independent_document(self) -> None:
        """Two registrations in one process must not share a profile list."""
        first, second = empty_manifest(), empty_manifest()
        first["profiles"].append({"filename": "x"})
        assert second["profiles"] == []


class TestLoadingAManifest:
    """An absent file is the fresh-cache case; a wrong shape is an error.

    Confusing the two either way is fatal: refusing an absent manifest makes
    the tool unusable on a new machine, and accepting a shape the selector
    cannot read round-trips a document its only consumer chokes on.
    """

    def test_an_absent_path_yields_the_empty_manifest_rather_than_an_error(
        self, tmp_path: Path
    ) -> None:
        """The first donor on a new machine has no manifest to append to."""
        assert load_manifest(tmp_path / "nothing-here.json") == empty_manifest()

    def test_a_well_formed_document_loads_verbatim(self, tmp_path: Path) -> None:
        document = empty_manifest()
        document["profiles"] = [{"filename": "a.json", "distro": "Debian"}]
        document["total_count"] = 1
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        assert load_manifest(path) == document

    def test_a_document_carrying_unmodelled_keys_keeps_them(self, tmp_path: Path) -> None:
        """The harvest owns keys this module does not model, so loading is not
        a normalising step -- dropping one would lose the harvest's own data."""
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps({"profiles": [], "version_range": "3.10--6.19"}), "utf-8")
        assert load_manifest(path)["version_range"] == "3.10--6.19"

    def test_a_bare_json_list_is_refused(self, tmp_path: Path) -> None:
        """The selector reads ``manifest.get("profiles", [])`` and nothing else.

        Accepting a list here would preserve, on the next write, a document
        that silently selects no donor at all.
        """
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps([{"filename": "a.json"}]), encoding="utf-8")
        with pytest.raises(DonorRegistryError, match="profiles"):
            load_manifest(path)

    def test_a_dict_without_a_profiles_list_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps({"total_count": 0}), encoding="utf-8")
        with pytest.raises(DonorRegistryError, match="profiles"):
            load_manifest(path)

    def test_a_profiles_key_that_is_not_a_list_is_refused(self, tmp_path: Path) -> None:
        """``{"profiles": {...}}`` is the plausible-but-wrong shape."""
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps({"profiles": {"a.json": {}}}), encoding="utf-8")
        with pytest.raises(DonorRegistryError, match="profiles"):
            load_manifest(path)

    def test_malformed_json_is_refused_rather_than_treated_as_a_fresh_cache(
        self, tmp_path: Path
    ) -> None:
        """A truncated manifest must not be silently replaced by an empty one.

        That would discard 8,756 rows on the next write, which is the one
        failure in this module that destroys data instead of adding a bad row.
        """
        path = tmp_path / "manifest.json"
        path.write_text('{"profiles": [', encoding="utf-8")
        with pytest.raises(DonorRegistryError, match="cannot read manifest"):
            load_manifest(path)

    def test_a_directory_is_refused(self, tmp_path: Path) -> None:
        """A directory exists, so the absent-file branch does not cover it."""
        directory = tmp_path / "manifest.json"
        directory.mkdir()
        with pytest.raises(DonorRegistryError, match="cannot read manifest"):
            load_manifest(directory)

    def test_an_unreadable_file_is_refused(self, tmp_path: Path) -> None:
        """A permission problem is an error, not an empty manifest."""
        path = tmp_path / "manifest.json"
        path.write_text(json.dumps(empty_manifest()), encoding="utf-8")
        path.chmod(0o000)
        try:
            with pytest.raises(DonorRegistryError, match="cannot read manifest"):
                load_manifest(path)
        finally:
            path.chmod(0o644)


class TestBuildingADonorRow:
    """The row is the contract; everything downstream only reads its keys."""

    def test_the_row_carries_exactly_the_keys_a_reader_needs(self, tmp_path: Path) -> None:
        """Extra keys are as much a problem as missing ones -- see ``path``."""
        assert set(_row(tmp_path)) == set(DONOR_ROW_KEYS)

    def test_the_row_omits_path_so_only_the_declared_arch_is_read(self, tmp_path: Path) -> None:
        """``path`` feeds the weaker sniffing branch of `_profile_arch`, which
        matches whole ``/``-delimited components and reads nothing at all out
        of a filename like ``Debian_2.6.26-2-686_i386.json``."""
        assert "path" not in _row(tmp_path)

    @pytest.mark.parametrize("spelling", ["i386", "i686", "x86_32", "x86"])
    def test_every_ia32_spelling_is_stored_as_x86_32(
        self, tmp_path: Path, spelling: str
    ) -> None:
        """One stored vocabulary, so no reader has to know the alias table.

        All four spellings are correct inputs and none of them is the output.
        """
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch=spelling,
            isf_path=_isf_file(tmp_path / "isf"),
        )
        assert row["arch"] == "x86_32"

    def test_arm64_is_stored_as_aarch64(self, tmp_path: Path) -> None:
        """The same canonicalisation on the architecture the 168 merged rows
        use, so a hand-registered ARM64 donor is indistinguishable from them."""
        row = build_donor_row(
            banner="Linux version 6.8.0-106-generic (Ubuntu 6.8.0-106) #1 SMP\n",
            kernel_version="6.8.0-106-generic",
            arch="arm64",
            isf_path=_isf_file(tmp_path / "isf"),
        )
        assert row["arch"] == "aarch64"

    def test_the_isf_path_is_stored_absolute_and_resolved(self, tmp_path: Path) -> None:
        """The selector takes ``isf_path`` verbatim, so a row carrying ``..``
        would keep working only from the directory it was registered in."""
        target = _isf_file(tmp_path / "isf")
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch="i386",
            isf_path=tmp_path / "isf" / ".." / "isf" / target.name,
        )
        assert row["isf_path"] == str(target.resolve())
        assert Path(row["isf_path"]).is_absolute()
        assert ".." not in row["isf_path"]

    def test_the_filename_is_the_isf_path_basename(self, tmp_path: Path) -> None:
        """Dedup is by ``filename``, so a mismatch here breaks idempotence."""
        row = _row(tmp_path, name="Debian_4.19.0-12-686_i386.json.xz")
        assert row["filename"] == "Debian_4.19.0-12-686_i386.json.xz"
        assert row["isf_path"].endswith("/Debian_4.19.0-12-686_i386.json.xz")

    def test_the_distro_defaults_to_the_banner_s_own_reading(self, tmp_path: Path) -> None:
        """Derived from the evidence rather than typed twice, so the label the
        distro-scoped tiers rank on cannot disagree with the banner."""
        row = _row(tmp_path)
        assert row["distro"] == distro_from_banner(BANNER) == "Debian"

    def test_an_explicit_distro_wins_over_the_banner(self, tmp_path: Path) -> None:
        """The corpus label is not always the one in the banner -- CloudLinux
        rows are filed as ``AlmaLinux`` -- so the operator can override."""
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch="i386",
            isf_path=_isf_file(tmp_path / "isf"),
            distro="KaliLinux",
        )
        assert row["distro"] == "KaliLinux"

    def test_a_banner_naming_no_known_distro_stores_a_null(self, tmp_path: Path) -> None:
        """The key is present because every reader may look for it, and a null
        is an honest answer where an invented label is not."""
        row = build_donor_row(
            banner=UNLABELLED_BANNER,
            kernel_version="5.10.0-custom",
            arch="x86_64",
            isf_path=_isf_file(tmp_path / "isf"),
        )
        assert "distro" in row
        assert row["distro"] is None

    def test_the_banner_is_stored_verbatim_including_its_newline(self, tmp_path: Path) -> None:
        """Stripping the terminator would store a string no image contains.

        It is also the byte that discriminated the real ``linux_banner`` from
        seven other copies of the same version string, so it is evidence.
        """
        row = _row(tmp_path)
        assert row["banner"] == BANNER
        assert row["banner"].endswith("\n")

    @pytest.mark.parametrize("banner", ["", "   ", "\n", "\t \n"])
    def test_an_empty_or_whitespace_banner_is_refused(
        self, tmp_path: Path, banner: str
    ) -> None:
        """Tier T0 matches a banner exactly, so a donor without one can never
        be selected by build -- it would sit in the manifest permanently."""
        with pytest.raises(DonorRegistryError, match="banner is empty"):
            build_donor_row(
                banner=banner,
                kernel_version=KERNEL_VERSION,
                arch="i386",
                isf_path=_isf_file(tmp_path / "isf"),
            )

    @pytest.mark.parametrize("kernel_version", ["", "  "])
    def test_an_empty_kernel_version_is_refused(
        self, tmp_path: Path, kernel_version: str
    ) -> None:
        """It is the selector's only unconditional drop."""
        with pytest.raises(DonorRegistryError, match="kernel_version is empty"):
            build_donor_row(
                banner=BANNER,
                kernel_version=kernel_version,
                arch="i386",
                isf_path=_isf_file(tmp_path / "isf"),
            )

    @pytest.mark.parametrize("arch", ["sparc64", "ia64", "riscv64", "", "amd 64"])
    def test_an_unrecognised_architecture_is_refused(self, tmp_path: Path, arch: str) -> None:
        """This is the refusal that carries the real risk.

        An unreadable ``arch`` makes `_arch_compatible` *permissive*, so the
        donor is offered to a dump of any width and misreads every
        dereference with nothing downstream positioned to notice.
        """
        with pytest.raises(DonorRegistryError, match="not an architecture"):
            build_donor_row(
                banner=BANNER,
                kernel_version=KERNEL_VERSION,
                arch=arch,
                isf_path=_isf_file(tmp_path / "isf"),
            )

    def test_an_isf_path_that_does_not_exist_is_refused(self, tmp_path: Path) -> None:
        """A dangling row poisons donor selection far from its cause."""
        with pytest.raises(DonorRegistryError, match="is not a file"):
            build_donor_row(
                banner=BANNER,
                kernel_version=KERNEL_VERSION,
                arch="i386",
                isf_path=tmp_path / "never-written.json",
            )

    def test_an_isf_path_that_is_a_directory_is_refused(self, tmp_path: Path) -> None:
        """``exists()`` is not the check; the row has to name a loadable file."""
        directory = tmp_path / "isf"
        directory.mkdir()
        with pytest.raises(DonorRegistryError, match="is not a file"):
            build_donor_row(
                banner=BANNER,
                kernel_version=KERNEL_VERSION,
                arch="i386",
                isf_path=directory,
            )

    def test_a_banner_that_does_not_name_the_kernel_version_is_refused(
        self, tmp_path: Path
    ) -> None:
        """The check that catches a banner pasted from the neighbouring build.

        Both halves are individually plausible there, so nothing else in the
        pipeline is in a position to notice the mismatch.
        """
        with pytest.raises(DonorRegistryError, match="does not name kernel version"):
            build_donor_row(
                banner=BANNER,
                kernel_version="2.6.26-2-486",
                arch="i386",
                isf_path=_isf_file(tmp_path / "isf"),
            )

    def test_require_file_false_accepts_a_path_not_yet_written(self, tmp_path: Path) -> None:
        """``--dry-run`` reports the row it would write before the ISF exists."""
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch="i386",
            isf_path=tmp_path / "isf" / "Debian_2.6.26-2-686_i386.json",
            require_file=False,
        )
        assert row["filename"] == "Debian_2.6.26-2-686_i386.json"
        assert row["arch"] == "x86_32"

    @pytest.mark.parametrize(
        ("banner", "kernel_version", "arch", "expected"),
        [
            ("", KERNEL_VERSION, "i386", "banner is empty"),
            (BANNER, "", "i386", "kernel_version is empty"),
            (BANNER, KERNEL_VERSION, "sparc64", "not an architecture"),
            (BANNER, "2.6.26-2-486", "i386", "does not name kernel version"),
        ],
    )
    def test_require_file_false_still_enforces_every_other_refusal(
        self, tmp_path: Path, banner: str, kernel_version: str, arch: str, expected: str
    ) -> None:
        """A dry run must reject exactly what a real one rejects, apart from
        the file it has not created yet -- otherwise it is not a rehearsal."""
        with pytest.raises(DonorRegistryError, match=expected):
            build_donor_row(
                banner=banner,
                kernel_version=kernel_version,
                arch=arch,
                isf_path=tmp_path / "isf" / "donor.json",
                require_file=False,
            )


class TestTheDonorSOwnRelease:
    """``System.map-<release>`` is the donor's only statement of identity.

    Every other input `build_donor_row` receives is read off the memory image
    -- the banner is carved from it, the release is read from that banner, the
    distro label from it a third time -- so this filename is the one channel
    that can *disagree*, and therefore the only one that can catch a
    ``module.dwarf`` from a different build. The contents cannot substitute:
    `recovery.system_map` parses address/type/name and nothing that names a
    kernel build.
    """

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            # All three are real: the 4.19 i386 Volatility 2 profile zip, the
            # CentOS 7 tree and the Debian lenny tree.
            ("System.map-4.19.0-12-686", "4.19.0-12-686"),
            ("System.map-3.10.0-1062.el7.x86_64", "3.10.0-1062.el7.x86_64"),
            ("System.map-2.6.26-2-686", "2.6.26-2-686"),
            # The whole release token, flavour included: a donor selected on
            # the X.Y.Z prefix alone is a different kernel, and `-686` versus
            # `-686-pae` is the PAE mix-up the identity check exists to stop.
            ("System.map-6.1.0-50-686-pae", "6.1.0-50-686-pae"),
        ],
    )
    def test_a_packaged_map_name_yields_its_release(
        self, name: str, expected: str
    ) -> None:
        assert release_from_system_map_name(Path("/boot") / name) == expected

    def test_only_the_basename_is_read(self, tmp_path: Path) -> None:
        """A directory that happens to name another release must not leak in."""
        path = tmp_path / "Debian_5.10.0-8-686" / "System.map-2.6.26-2-686"

        assert release_from_system_map_name(path) == "2.6.26-2-686"

    @pytest.mark.parametrize(
        "name",
        [
            "System.map",  # what the command's own worked example produced
            "System.map-old",  # prefixed, but the tail is not a release
            "System.map-",
            "system.map-2.6.26-2-686",  # not how any packager spells it
            "map-2.6.26-2-686",
            "module.dwarf",
        ],
    )
    def test_a_name_that_is_not_the_packaged_form_yields_none(self, name: str) -> None:
        """``None`` is *unverified*, never *agreed*.

        Degrading here rather than raising is deliberate: an operator who
        unzipped the map to a bare ``System.map`` has done nothing wrong, and
        refusing a legitimate registration over a filename would be a worse
        failure than the one being guarded. The caller warns instead.
        """
        assert release_from_system_map_name(Path(name)) is None


class TestTheDonorReleaseCheck:
    """The only check that compares the donor against the image.

    Without it `build_donor_row`'s ``kernel_version not in banner`` compares
    the banner to itself whenever the release was defaulted from that same
    banner -- which is the documented workflow -- so nothing at all verified
    that the ``module.dwarf`` described the kernel in the dump.
    """

    def test_an_agreeing_release_is_accepted(self, tmp_path: Path) -> None:
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch="i386",
            isf_path=_isf_file(tmp_path / "isf"),
            donor_release=KERNEL_VERSION,
        )

        assert row["kernel_version"] == KERNEL_VERSION

    def test_a_donor_from_another_build_is_refused(self, tmp_path: Path) -> None:
        """The defect this argument exists for, in its cheapest form.

        Both releases have to appear in the message: an operator holding two
        profile zips cannot act on "mismatch".
        """
        with pytest.raises(DonorRegistryError) as excinfo:
            build_donor_row(
                banner=BANNER,
                kernel_version=KERNEL_VERSION,
                arch="i386",
                isf_path=_isf_file(tmp_path / "isf"),
                donor_release="2.6.26-2-amd64",
            )

        message = str(excinfo.value)
        assert "2.6.26-2-amd64" in message
        assert KERNEL_VERSION in message
        assert "--banner" in message  # the honest cross-build registration

    def test_a_flavour_only_difference_is_still_a_different_build(
        self, tmp_path: Path
    ) -> None:
        """``-686`` versus ``-686-pae`` is the silent-wrong-answer case.

        A non-PAE donor registered against a PAE image becomes a tier-0
        exact-banner self-match, which sets ``flavour_certain`` and bypasses
        the ``carry_donor_pkmap_count`` gate; Volatility's stacker then picks
        ``LinuxIntel`` over ``LinuxIntelPAE`` and every address translates
        wrongly, without a word.
        """
        with pytest.raises(DonorRegistryError, match="different build"):
            build_donor_row(
                banner=BANNER,
                kernel_version=KERNEL_VERSION,
                arch="i386",
                isf_path=_isf_file(tmp_path / "isf"),
                donor_release=KERNEL_VERSION + "-pae",
            )

    def test_omitting_it_leaves_every_other_refusal_alone(self, tmp_path: Path) -> None:
        """The default is the pre-existing behaviour, unverified and quiet."""
        row = build_donor_row(
            banner=BANNER,
            kernel_version=KERNEL_VERSION,
            arch="i386",
            isf_path=_isf_file(tmp_path / "isf"),
        )

        assert row["kernel_version"] == KERNEL_VERSION


class TestSpottingAnOverwrite:
    """Two donors resolving to one ``isf_path`` is a write nothing reports.

    The ISF is written before the row is appended, so the second registration
    replaces the first donor's bytes; the append then finds the same path and
    a different identity. `conflicting_row` is what lets the caller refuse
    *before* the write rather than discover it afterwards.
    """

    @staticmethod
    def _document(profiles: list[dict[str, Any]]) -> dict[str, Any]:
        document = empty_manifest()
        document["profiles"] = list(profiles)
        return document

    def test_a_free_path_conflicts_with_nothing(self, tmp_path: Path) -> None:
        row = _row(tmp_path)
        assert conflicting_row(self._document([]), row) is None

    def test_the_same_donor_is_not_a_conflict(self, tmp_path: Path) -> None:
        """Re-registration must stay the documented no-op."""
        row = _row(tmp_path)
        assert conflicting_row(self._document([row]), row) is None

    def test_another_build_at_the_same_path_is_returned(self, tmp_path: Path) -> None:
        row = _row(tmp_path)
        other = dict(row, banner=OTHER_BANNER, kernel_version=OTHER_KERNEL_VERSION)

        clash = conflicting_row(self._document([other]), row)

        assert clash is not None
        assert clash["kernel_version"] == OTHER_KERNEL_VERSION

    def test_harvest_rows_without_an_isf_path_are_never_a_conflict(
        self, tmp_path: Path
    ) -> None:
        """8,588 of the 8,756 live rows carry ``path`` and no ``isf_path``.

        Keying those on the empty string would make every one of them collide
        with every other, and with any row whose ``isf_path`` was missing.
        """
        harvest = {"filename": "Debian_x.json", "kernel_version": "1.0", "path": "a/b"}

        assert conflicting_row(self._document([harvest]), _row(tmp_path)) is None


class TestAppendingADonor:
    """Appending must be idempotent, non-mutating, and blind to the samples."""

    @staticmethod
    def _document(profiles: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """A harvest-shaped document carrying *profiles*."""
        document = empty_manifest()
        document["profiles"] = list(profiles or [])
        return document

    @staticmethod
    def _stub(filename: str, distro: str | None = "Debian", version: str = "1.0") -> dict[str, Any]:
        """A minimal pre-existing row -- only the fields the refresh reads."""
        return {"filename": filename, "distro": distro, "kernel_version": version}

    def test_a_new_row_is_appended_with_its_index_and_total(self, tmp_path: Path) -> None:
        outcome = append_donor(self._document([self._stub("old.json")]), _row(tmp_path))
        assert outcome.appended is True
        assert outcome.index == 1
        assert outcome.total == 2
        assert outcome.document["profiles"][1]["filename"] == "Debian_2.6.26-2-686_i386.json"

    def test_re_appending_the_same_row_is_a_no_op(self, tmp_path: Path) -> None:
        """A second run of the registering command must not duplicate the row.

        Dedup is by ``isf_path`` + banner + release with first wins, so the
        reported index is the pre-existing one and the row count does not move.
        """
        row = _row(tmp_path)
        document = self._document([self._stub("first.json"), row])
        outcome = append_donor(document, row)
        assert outcome.appended is False
        assert outcome.index == 1
        assert outcome.total == 2
        assert len(outcome.document["profiles"]) == 2

    def test_a_row_naming_another_build_is_not_deduped_away(self, tmp_path: Path) -> None:
        """Two donors are two rows even when they share a ``filename``.

        This replaces a test that pinned the opposite -- first-wins on
        ``filename`` alone -- which was the defect and not a measured fact.
        Under that key the row below is reported "already registered", the
        manifest keeps a ``9.9.9`` identity for a 2.6.26 donor, and the
        selector then matches that donor's banner to the wrong build. The live
        8,756-row manifest disproves the key directly: it holds 268 duplicate
        ``filename`` values -- each a stock kernel and its ``+rt`` variant
        filed under one name -- and zero duplicates of the triple used here.
        """
        row = _row(tmp_path)
        stale = dict(row, banner="Linux version 9.9.9\n", kernel_version="9.9.9")
        outcome = append_donor(self._document([stale]), row)
        assert outcome.appended is True
        assert outcome.index == 1
        assert outcome.document["profiles"][1]["kernel_version"] == KERNEL_VERSION

    def test_the_same_donor_under_a_renamed_file_is_a_second_row(
        self, tmp_path: Path
    ) -> None:
        """``isf_path`` is part of the key, so two files are two rows.

        Both rows resolve and both are loadable, which is why this is an
        append rather than a refusal; `conflicting_row` is what refuses the
        case where the two would be *one* file.
        """
        first = _row(tmp_path, name="Debian_2.6.26-2-686_i386.json")
        second = _row(tmp_path, name="Debian_2.6.26-2-686_x86_32.json")
        outcome = append_donor(self._document([first]), second)
        assert outcome.appended is True
        assert outcome.total == 2

    def test_a_banner_that_only_gained_a_newline_still_dedups(
        self, tmp_path: Path
    ) -> None:
        """The key normalises the banner the way the selector does.

        The terminating newline is real evidence and is stored verbatim, but
        it must not make a re-registration of one donor look like two.
        """
        row = _row(tmp_path)
        respelled = dict(row, banner=row["banner"].rstrip("\n") + "\n\x00")
        outcome = append_donor(self._document([row]), respelled)
        assert outcome.appended is False
        assert outcome.index == 0
        assert outcome.total == 1

    def test_the_input_document_is_never_mutated(self, tmp_path: Path) -> None:
        """The caller still holds the loaded manifest and may write it.

        A shared profile list would make the on-disk result depend on whether
        the caller wrote the returned document or the one it passed in.
        """
        document = self._document()
        before = list(document["profiles"])
        outcome = append_donor(document, _row(tmp_path))
        assert document["profiles"] == before == []
        assert outcome.document["profiles"] is not document["profiles"]
        assert outcome.document is not document

    def test_total_count_is_refreshed(self, tmp_path: Path) -> None:
        outcome = append_donor(self._document([self._stub("old.json")]), _row(tmp_path))
        assert outcome.document["total_count"] == 2

    def test_a_stale_total_count_is_healed_even_when_nothing_is_appended(
        self, tmp_path: Path
    ) -> None:
        """Refreshing on the already-present path too means no separate
        normalise command is needed to repair an earlier tool's arithmetic."""
        row = _row(tmp_path)
        document = self._document([row])
        document["total_count"] = 4321
        outcome = append_donor(document, row)
        assert outcome.appended is False
        assert outcome.document["total_count"] == 1

    def test_subsets_full_is_re_extended_over_every_row(self, tmp_path: Path) -> None:
        """An unextended ``full`` left 168 ARM64 donors invisible to
        everything that samples by subset -- the bug this refresh exists for."""
        document = self._document([self._stub("old.json")])
        document["subsets"]["full"] = [0]
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["subsets"]["full"] == list(range(2))

    def test_the_curated_subsets_are_left_untouched(self, tmp_path: Path) -> None:
        """The important one.  ``tiny`` and ``medium`` are strided samples of
        the original corpus, and a donor registered by hand must not silently
        join the sample a published benchmark was measured on."""
        document = self._document([self._stub("old.json")])
        document["subsets"] = {"tiny": [0], "medium": [0], "full": [0]}
        outcome = append_donor(document, _row(tmp_path))
        subsets = outcome.document["subsets"]
        assert subsets["tiny"] == [0]
        assert subsets["medium"] == [0]
        assert 1 not in subsets["tiny"] + subsets["medium"]

    def test_a_non_dict_subsets_block_passes_through_untouched(self, tmp_path: Path) -> None:
        """Per-key discipline: a shape this module does not model is preserved
        rather than replaced by one it does."""
        document = self._document()
        document["subsets"] = ["tiny", "medium", "full"]
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["subsets"] == ["tiny", "medium", "full"]

    def test_a_subsets_block_without_full_passes_through_untouched(self, tmp_path: Path) -> None:
        """Inventing ``full`` would hand a reader an index list whose
        provenance is this tool rather than the harvest that owns the block."""
        document = self._document()
        document["subsets"] = {"tiny": [0]}
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["subsets"] == {"tiny": [0]}

    def test_by_distro_is_recounted_and_sorted_by_label(self, tmp_path: Path) -> None:
        """Sorted so a diff of two manifests shows row changes, not reordering."""
        document = self._document(
            [
                self._stub("u1.json", distro="Ubuntu"),
                self._stub("u2.json", distro="Ubuntu"),
                self._stub("c1.json", distro="CentOS"),
            ]
        )
        outcome = append_donor(document, _row(tmp_path))
        by_distro = outcome.document["stats"]["by_distro"]
        assert by_distro == {"CentOS": 1, "Debian": 1, "Ubuntu": 2}
        assert list(by_distro) == ["CentOS", "Debian", "Ubuntu"]

    def test_a_null_distro_row_is_left_uncounted(self, tmp_path: Path) -> None:
        """Filing it under a made-up label would put a row in a distro-scoped
        tier that the banner gives no evidence for."""
        document = self._document([self._stub("unknown.json", distro=None)])
        outcome = append_donor(document, _row(tmp_path))
        by_distro = outcome.document["stats"]["by_distro"]
        assert by_distro == {"Debian": 1}
        assert "None" not in by_distro
        assert sum(by_distro.values()) == 1

    def test_unique_versions_counts_distinct_non_empty_kernel_versions(
        self, tmp_path: Path
    ) -> None:
        """Distinct *builds*, so two packages of one release count once, and a
        row with no version is not a version."""
        document = self._document(
            [
                self._stub("a.json", version="5.15.0-173-generic"),
                self._stub("b.json", version="5.15.0-173-generic"),
                self._stub("c.json", version=""),
            ]
        )
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["stats"]["unique_versions"] == 2

    def test_a_non_dict_stats_block_passes_through_untouched(self, tmp_path: Path) -> None:
        document = self._document()
        document["stats"] = "not counted"
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["stats"] == "not counted"

    def test_only_the_stats_keys_already_present_are_refreshed(self, tmp_path: Path) -> None:
        """``version_range`` needs the harvest's version parsers, so it is
        preserved as-is and goes stale rather than being guessed at."""
        document = self._document()
        document["stats"] = {"by_distro": {}, "version_range": "2.6--6.19"}
        outcome = append_donor(document, _row(tmp_path))
        stats = outcome.document["stats"]
        assert stats["by_distro"] == {"Debian": 1}
        assert stats["version_range"] == "2.6--6.19"
        assert "unique_versions" not in stats

    def test_a_document_without_the_derived_keys_does_not_gain_them(
        self, tmp_path: Path
    ) -> None:
        """Inventing a figure would give it this tool's provenance rather than
        the harvest's, and a reader cannot tell the two apart afterwards."""
        outcome = append_donor({"profiles": []}, _row(tmp_path))
        assert set(outcome.document) == {"profiles"}

    def test_unmodelled_top_level_keys_survive_the_refresh(self, tmp_path: Path) -> None:
        document = self._document()
        document["generated_by"] = "harvest_profiles.py"
        outcome = append_donor(document, _row(tmp_path))
        assert outcome.document["generated_by"] == "harvest_profiles.py"


class TestWritingAManifest:
    """The write must be atomic, recoverable, and leave no litter behind."""

    def test_a_missing_parent_directory_is_created(self, tmp_path: Path) -> None:
        """The fresh-``PAKUNODA_CACHE_DIR`` case: the first registration on a
        new machine has no cache directory to write into."""
        path = tmp_path / "cache" / "pakunoda" / "manifest.json"
        write_manifest(path, empty_manifest())
        assert path.is_file()

    def test_the_document_round_trips_through_load_manifest(self, tmp_path: Path) -> None:
        """`write_manifest` and `load_manifest` are the only pair that touch
        the file, so a formatting divergence between them is undetectable."""
        document = append_donor(empty_manifest(), _row(tmp_path)).document
        path = tmp_path / "manifest.json"
        write_manifest(path, document)
        assert load_manifest(path) == document

    def test_the_first_write_leaves_no_backup(self, tmp_path: Path) -> None:
        """An empty ``.bak`` beside a real manifest is worse than no ``.bak``:
        it invites a restore that would destroy the manifest."""
        path = tmp_path / "manifest.json"
        write_manifest(path, empty_manifest())
        assert not (tmp_path / "manifest.json.bak").exists()
        assert list(tmp_path.glob("*.bak")) == []

    def test_a_second_write_backs_up_the_previous_content(self, tmp_path: Path) -> None:
        """The recovery path for a bad registration, so it has to hold the
        *previous* bytes and not a copy of what was just written."""
        path = tmp_path / "manifest.json"
        first = empty_manifest()
        write_manifest(path, first)
        second = append_donor(first, _row(tmp_path)).document
        write_manifest(path, second)
        backup = tmp_path / "manifest.json.bak"
        assert backup.is_file()
        assert json.loads(backup.read_text(encoding="utf-8")) == first
        assert load_manifest(path) == second

    def test_backup_false_writes_no_backup(self, tmp_path: Path) -> None:
        path = tmp_path / "manifest.json"
        write_manifest(path, empty_manifest())
        write_manifest(path, append_donor(empty_manifest(), _row(tmp_path)).document, backup=False)
        assert not (tmp_path / "manifest.json.bak").exists()

    def test_no_temp_file_is_left_behind(self, tmp_path: Path) -> None:
        """The temp file shares the manifest's directory so ``os.replace`` is
        atomic; a leaked one would accumulate in the operator's cache."""
        path = tmp_path / "manifest.json"
        write_manifest(path, empty_manifest())
        write_manifest(path, empty_manifest())
        assert list(tmp_path.glob("*.tmp")) == []
        assert sorted(p.name for p in tmp_path.iterdir()) == [
            "manifest.json",
            "manifest.json.bak",
        ]

    def test_the_file_ends_with_a_newline_at_harvest_indentation(self, tmp_path: Path) -> None:
        """``indent=2`` plus a trailing newline matches the harvest side, so a
        diff of a hand-registered manifest against a harvested one is a diff
        of rows rather than of whitespace."""
        path = tmp_path / "manifest.json"
        write_manifest(path, empty_manifest())
        text = path.read_text(encoding="utf-8")
        assert text.endswith("\n")
        assert '\n  "profiles": []' in text


class TestRegisteringTwoDonorsThroughTheFile:
    """The sequence an operator actually runs, through a real manifest file.

    Each of the three steps below is verified in isolation above; what this
    adds is the composition, because a second registration reads the document
    the first one *wrote* rather than the one it returned.  A serialisation
    difference -- a tuple that came back as a list, an int key stringified --
    would break idempotence here and nowhere else.
    """

    @staticmethod
    def _register(path: Path, row: dict[str, Any]) -> None:
        write_manifest(path, append_donor(load_manifest(path), row).document)

    def test_two_donors_land_in_full_and_a_third_run_changes_nothing(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "cache" / "manifest.json"
        first = _row(tmp_path, name="Debian_2.6.26-2-686_i386.json")
        second = build_donor_row(
            banner=OTHER_BANNER,
            kernel_version=OTHER_KERNEL_VERSION,
            arch="x86_64",
            isf_path=_isf_file(tmp_path / "isf", "CentOS_3.10.0-1062.el7.x86_64.json"),
        )

        self._register(path, first)
        self._register(path, second)
        after_two = load_manifest(path)

        assert len(after_two["profiles"]) == 2
        assert after_two["total_count"] == 2
        assert after_two["subsets"]["full"] == [0, 1]
        assert after_two["subsets"]["tiny"] == []
        assert after_two["subsets"]["medium"] == []
        assert after_two["stats"] == {
            "by_distro": {"CentOS": 1, "Debian": 1},
            "unique_versions": 2,
        }

        self._register(path, first)
        assert load_manifest(path) == after_two

    def test_running_the_whole_sequence_twice_gives_an_equal_document(
        self, tmp_path: Path
    ) -> None:
        """End-to-end idempotence: the manifest is a function of the donors,
        not of how many times the registering command was run."""
        path = tmp_path / "cache" / "manifest.json"
        rows = [
            _row(tmp_path, name="Debian_2.6.26-2-686_i386.json"),
            build_donor_row(
                banner=OTHER_BANNER,
                kernel_version=OTHER_KERNEL_VERSION,
                arch="x86_64",
                isf_path=_isf_file(tmp_path / "isf", "CentOS_3.10.0-1062.el7.x86_64.json"),
            ),
        ]
        for row in rows:
            self._register(path, row)
        once = load_manifest(path)
        for row in rows:
            self._register(path, row)
        assert load_manifest(path) == once
