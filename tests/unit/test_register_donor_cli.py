"""Tests for ``register-donor`` and the on-disk ``System.map`` parser.

``register-donor`` is the offline half of the pre-BTF leg: it converts a
Volatility 2 ``module.dwarf`` into an ISF and appends the manifest row without
which the conversion is a file nothing will ever select. Two writes happen at
the very end -- the ISF and one manifest row -- so every failure mode worth
asserting is about *what reaches disk* and *what the operator is told*, not
about the conversion, which `tests/unit/generators/test_dwarfdump_isf.py`
already pins.

The refusals are the point. Each one exists because the fact it guards would
otherwise go wrong far from its cause: an unreadable ``--arch`` makes the
selector's compatibility gate permissive rather than strict, a banner from the
neighbouring build silently demotes tier T0 from an equality match to a scored
guess, and a symbol-less donor produces a file, registers a row, and still
cannot be loaded. So each refusal test asserts the exit code *and* that the
message names the cause; an exit 7 with an unhelpful message is a regression
even though the code is right.

Cache hygiene, stated because it is easy to get wrong: `profile_selector`
resolves ``PAKUNODA_CACHE_DIR`` **once at import time** into ``CACHE_ROOT``,
``PROFILE_MANIFEST_PATH`` and ``ISF_CACHE_DIR``, so setting that environment
variable inside a test does nothing at all -- the module has already been
imported by the time any test body runs. The only reliable isolation is
therefore to pass ``--manifest`` and ``-o`` explicitly under ``tmp_path`` on
every single invocation, which every test here does. Nothing in this file may
write to the real ``~/.cache/pakunoda/``.

No memory image is opened anywhere here. ``--banner`` is the escape hatch
`_donor_banner` documents for an operator without the image in hand, and it is
also what keeps these tests at a few milliseconds each.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from pakunoda.arch.registry import get_arch
from pakunoda.cli import (
    _EXIT_DONOR_REFUSED,
    _donor_banner,
    _donor_isf_out,
    main,
)
from pakunoda.core.vol3_contract import mandatory_type_class_names
from pakunoda.donor_registry import DONOR_ROW_KEYS
from pakunoda.generators.dwarfdump_isf import (
    REQUIRED_TYPE_CLASSES,
    build_dwarfdump_type_store,
    missing_required_types,
)
from pakunoda.profile_selector import ISF_CACHE_DIR, _arch_compatible
from pakunoda.recovery.dwarfdump_profile import load_dwarfdump
from pakunoda.recovery.system_map import parse_system_map_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "dwarf"
DWARF_4_19 = FIXTURES / "debian_4_19_i686.dwarf"
DWARF_2_6_26 = FIXTURES / "debian_2_6_26_i386.dwarf"

RELEASE_4_19 = "4.19.0-12-686"
RELEASE_2_6_26 = "2.6.26-2-686"

#: The 2.6.26 donor's banner, read out of ``victoria-v8.memdump.img``. Used
#: only as a *second, different* donor, so the overwrite tests can tell one
#: registration from another. It carries no terminating newline, unlike the
#: 4.19 one -- see `tests/unit/test_i386_donor_manifest.py` on why that byte
#: differs between the two images and why it must not matter here.
BANNER_2_6_26 = (
    "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (dannf@debian.org) "
    "(gcc version 4.1.3 20080704 (prerelease) (Debian 4.1.2-25)) "
    "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
)

#: A real Debian banner for the 4.19 i686 donor, kept verbatim -- terminating
#: newline and all -- because `build_donor_row` stores it that way and the
#: selector normalises both sides before comparing.
BANNER_4_19 = (
    "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)\n"
)

#: Five lines of i386 ``System.map`` grammar: the four data symbols a loadable
#: donor needs plus one lowercase-``t`` local written with an 8-digit address
#: that has a leading zero, so the width branch is exercised by real content.
SYSTEM_MAP_TEXT = (
    "c1000000 T _stext\n"
    "c1234560 D init_task\n"
    "c1300000 R linux_banner\n"
    "c1400000 B modules\n"
    "00c15000 t local_only\n"
)


def _write_system_map(
    tmp_path: Path, text: str = SYSTEM_MAP_TEXT, name: str = "System.map"
) -> Path:
    """A ``System.map`` file under *tmp_path*, returning its path.

    The default name is deliberately the *unqualified* one, which is what the
    command's own worked example used to produce and what an operator who
    unzipped the map by hand most often has. It carries no release, so these
    tests exercise the degrade-with-a-warning path; the tests that care about
    the identity check pass ``name`` explicitly.
    """
    path = tmp_path / name
    path.write_text(text, encoding="ascii")
    return path


def _register_args(tmp_path: Path, *extra: str) -> list[str]:
    """The 4.19 donor registration, with both writes aimed at *tmp_path*.

    ``--manifest`` and ``-o`` are never optional in this file: see the module
    docstring on why ``PAKUNODA_CACHE_DIR`` cannot be used for isolation.
    """
    return [
        "register-donor",
        str(DWARF_4_19),
        "--arch",
        "i386",
        "--banner",
        BANNER_4_19,
        "--kernel-version",
        RELEASE_4_19,
        "--manifest",
        str(tmp_path / "manifest.json"),
        "-o",
        str(tmp_path / "x.json"),
        *extra,
    ]


@pytest.fixture
def runner() -> CliRunner:
    """Click's test runner. On Click 8.3 it keeps stdout and stderr apart."""
    return CliRunner()


class TestParseSystemMapFile:
    """The on-disk sibling of the page-cache carve.

    Both go through the same ``_LINE`` grammar and the same
    `_resolve_duplicates` policy, so what is asserted here is the *format*:
    two legal address widths, a duplicate rule that abstains rather than
    guesses, and an empty answer -- not an exception -- for a file that simply
    is not a symbol table.
    """

    def test_it_parses_addresses_of_both_legal_widths(self, tmp_path: Path) -> None:
        """Catches a grammar that accepts only 64-bit maps.

        An i386 ``System.map`` writes 8 hex digits and a 64-bit one writes 16;
        rejecting the narrow form silently loses every 32-bit donor.
        """
        path = _write_system_map(
            tmp_path,
            "c1000000 T thirty_two_wide\nffffffff81000000 T sixty_four_wide\n",
        )

        symbols = parse_system_map_file(path)

        assert symbols == {
            "thirty_two_wide": 0xC1000000,
            "sixty_four_wide": 0xFFFFFFFF81000000,
        }

    def test_it_maps_every_name_to_an_integer_address(self, tmp_path: Path) -> None:
        """Catches addresses handed back as the hex text they were parsed from."""
        symbols = parse_system_map_file(_write_system_map(tmp_path))

        assert symbols["init_task"] == 0xC1234560
        assert symbols["local_only"] == 0x00C15000
        assert all(isinstance(address, int) for address in symbols.values())

    def test_it_returns_an_empty_mapping_for_prose(self, tmp_path: Path) -> None:
        """Catches a parser that raises on a file that is not a System.map.

        The caller -- ``register-donor`` -- decides whether nothing is worth
        refusing over, so the parser must report emptiness rather than fail.
        """
        path = tmp_path / "notes.txt"
        path.write_text(
            "This file holds no symbol table.\nJust two lines of prose.\n",
            encoding="ascii",
        )

        assert parse_system_map_file(path) == {}

    def test_it_keeps_a_duplicate_with_one_global_instance(self, tmp_path: Path) -> None:
        """Catches a policy that abstains on a resolvable duplicate.

        Exactly one instance carries a letter from ``TDBR``, so the lowercase
        translation-unit-local copy is never the answer and the global one is.
        """
        path = _write_system_map(
            tmp_path,
            "c1000000 t resolvable\nc2000000 T resolvable\n",
        )

        assert parse_system_map_file(path) == {"resolvable": 0xC2000000}

    def test_it_omits_a_duplicate_with_two_global_instances(self, tmp_path: Path) -> None:
        """Catches resolving an ambiguous duplicate by address order.

        Two globally-linked instances are exactly as ambiguous as none: nothing
        the file says picks between them, and a confidently wrong address is
        worse than an absent one.
        """
        path = _write_system_map(
            tmp_path,
            "c3000000 T hopeless\nc4000000 D hopeless\nc5000000 T fine\n",
        )

        symbols = parse_system_map_file(path)

        assert "hopeless" not in symbols
        assert symbols == {"fine": 0xC5000000}

    def test_it_omits_a_duplicate_with_no_global_instance(self, tmp_path: Path) -> None:
        """Catches a fallback that resolves an all-local duplicate anyway.

        ``A`` is deliberately outside the global alphabet as well, so a name
        seen only as lowercase-local instances has no answer.
        """
        path = _write_system_map(
            tmp_path,
            "c6000000 t all_local\nc7000000 d all_local\n",
        )

        assert parse_system_map_file(path) == {}

    def test_it_raises_oserror_for_a_missing_path(self, tmp_path: Path) -> None:
        """Catches a parser that swallows a typo'd path into an empty mapping.

        An empty mapping means "no grammar lines"; a missing file is a
        different fact and must reach the caller as one.
        """
        with pytest.raises(OSError):
            parse_system_map_file(tmp_path / "absent" / "System.map")


class TestDonorIsfOut:
    """Where the converted donor ISF goes when the operator does not say."""

    def test_it_returns_an_explicit_path_unchanged(self, tmp_path: Path) -> None:
        """Catches a default that overrides an operator's own ``-o``."""
        explicit = tmp_path / "somewhere" / "Debian_4.19_i386.json"

        assert _donor_isf_out(explicit, RELEASE_4_19, "x86_32") == explicit

    def test_it_defaults_into_the_isf_cache_directory(self) -> None:
        """Catches a default that lands outside the selector's search path.

        `profile_selector` resolves a relative manifest ``isf_path`` against
        ``ISF_CACHE_DIR``, so a donor written anywhere else is a file nothing
        will find.
        """
        target = _donor_isf_out(None, RELEASE_4_19, "x86_32")

        assert target == ISF_CACHE_DIR / f"{RELEASE_4_19}_x86_32.json"
        assert target.parent == ISF_CACHE_DIR

    def test_the_distro_is_part_of_the_default_name(self) -> None:
        """Catches the default that silently overwrote another distro's donor.

        ``4.19.0-12-686_x86_32.json`` is the same file for a Debian donor and
        an Ubuntu one, so the second registration replaced the first's bytes
        while the manifest went on describing the first. All 8,756 corpus rows
        carry the distro in their filename and none of them begins with a
        digit, so this is the corpus's own spelling.
        """
        target = _donor_isf_out(None, RELEASE_4_19, "x86_32", distro="Debian")

        assert target == ISF_CACHE_DIR / f"Debian_{RELEASE_4_19}_x86_32.json"

    def test_an_unlabelled_banner_keeps_the_two_part_name(self) -> None:
        """No label is invented for a banner naming no corpus distro.

        `donor_registry.build_donor_row` stores a null ``distro`` in that
        case; a filename saying ``None_`` would be the same guess written
        where a reader cannot see it is one.
        """
        target = _donor_isf_out(None, RELEASE_4_19, "x86_32", distro=None)

        assert target == ISF_CACHE_DIR / f"{RELEASE_4_19}_x86_32.json"


class TestDonorBanner:
    """The banner the donor row stores, and the refusal when there is none.

    Called directly rather than through the CLI: the point of these two cases
    is that neither one opens a memory image, and one of them proves it by
    naming a path that does not exist.
    """

    def test_it_returns_an_explicit_banner_verbatim(self) -> None:
        """Catches a stray strip(). Tier T0 matches on the normalised banner,
        but the terminating newline is evidence, and `build_donor_row` stores
        the byte deliberately.
        """
        assert _donor_banner(None, BANNER_4_19, False) == BANNER_4_19

    def test_an_explicit_banner_beats_a_dump_and_never_reads_it(self) -> None:
        """Catches a precedence inversion that would open the image anyway.

        The dump path here does not exist, so a read attempt raises or refuses
        instead of returning the operator's banner.
        """
        never_read = Path("/nonexistent/pakunoda-should-not-open-this.raw")

        assert _donor_banner(never_read, BANNER_4_19, False) == BANNER_4_19

    def test_it_refuses_when_neither_dump_nor_banner_is_given(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Catches a silent empty banner, which no tier can ever select on.

        The message has to name both flags: ``--dump`` is the supported way and
        ``--banner`` is the escape hatch, and an operator told only about one
        of them cannot act on the refusal.
        """
        with pytest.raises(SystemExit) as excinfo:
            _donor_banner(None, None, False)

        assert excinfo.value.code == _EXIT_DONOR_REFUSED
        message = capsys.readouterr().err
        assert "--dump" in message
        assert "--banner" in message


class TestTrimmedFixturesSatisfyRequiredTypes:
    """Why the missing-required-types refusal is not exercised below.

    ``register-donor`` refuses with exit 7 when `missing_required_types` is
    non-empty, because Volatility 3 binds those names unconditionally during
    symbol-table construction. The committed fixtures are slices of real
    donors, but the emitter fills the names they do not define with size-0
    tombstones, so the required set is satisfied and the refusal is
    unreachable from them. This test pins that, so a change to the tombstone
    route shows up here rather than as a puzzling exit 7 in the happy-path
    tests.
    """

    @pytest.mark.parametrize("fixture", [DWARF_4_19, DWARF_2_6_26])
    def test_a_trimmed_fixture_defines_all_required_type_classes(
        self, fixture: Path
    ) -> None:
        """Catches a lost tombstone, which would make every donor unloadable."""
        arch = get_arch("i386")
        assert arch is not None
        store = build_dwarfdump_type_store(
            load_dwarfdump(fixture),
            arch,
            symbols=None,
            banner_bytes=BANNER_4_19.encode("ascii"),
            kernel_release=RELEASE_4_19,
        )

        assert missing_required_types(store) == ()
        # Named against the contract rather than as a count: this assertion
        # read ``== 23`` and stayed green while the set it guarded was stale
        # against the Volatility ``pyproject.toml`` pins, which is the defect
        # `mandatory_type_class_names` exists to make impossible.
        assert REQUIRED_TYPE_CLASSES == mandatory_type_class_names()  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
        assert "module_sect_attr" in REQUIRED_TYPE_CLASSES


class TestRegisterDonorRefusals:
    """Every way the command declines, and what it must say while declining.

    Each case asserts the exit code and that the message names the cause. The
    manifest is checked too where the refusal happens before any write: a
    refused registration that still left a row behind would be worse than no
    refusal at all.
    """

    def test_it_refuses_an_unknown_arch_and_names_it(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches an unreadable arch reaching the row.

        `_arch_compatible` is *permissive* on a row whose architecture it
        cannot read, so an undeclared donor gets offered to dumps it cannot
        describe. The message lists the known spellings because the operator's
        next move is to pick one.
        """
        args = _register_args(tmp_path)
        args[args.index("i386")] = "sparc64"

        result = runner.invoke(main, args)

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "unknown architecture" in result.output
        assert "sparc64" in result.output
        assert "x86_32" in result.output
        assert not (tmp_path / "manifest.json").exists()

    def test_it_refuses_when_neither_dump_nor_banner_is_given(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a registration with no banner, which no tier can select."""
        result = runner.invoke(
            main,
            [
                "register-donor",
                str(DWARF_4_19),
                "--arch",
                "i386",
                "--manifest",
                str(tmp_path / "manifest.json"),
                "-o",
                str(tmp_path / "x.json"),
            ],
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "--dump" in result.output
        assert "--banner" in result.output
        assert not (tmp_path / "manifest.json").exists()

    def test_it_refuses_a_banner_from_a_different_build(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a banner pasted from the neighbouring release.

        Tier T0 compares normalised banners for equality, so a banner that is
        one build away from the donor's own is worse than none: it looks
        correct in the manifest while demoting every selection for that build
        to a scored guess. Only the manifest is asserted absent -- the ISF is
        written before the row is built, on purpose, because
        `build_donor_row` refuses a row whose file does not exist.
        """
        args = _register_args(tmp_path)
        args[args.index(RELEASE_4_19)] = "5.10.0-8-686"

        result = runner.invoke(main, args)

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "does not name kernel version" in result.output
        assert "5.10.0-8-686" in result.output
        assert not (tmp_path / "manifest.json").exists()

    def test_it_refuses_a_module_dwarf_that_is_not_dwarfdump_text(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a junk input converted into an empty donor.

        A file that holds no DIE lines at all must be named as unconvertible
        here, not registered as a profile with no types in it.
        """
        junk = tmp_path / "module.dwarf"
        junk.write_text("this is not a dwarfdump listing\n", encoding="ascii")
        args = _register_args(tmp_path)
        args[1] = str(junk)

        result = runner.invoke(main, args)

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "cannot convert" in result.output
        assert "dwarfdump" in result.output
        assert str(junk) in result.output
        assert not (tmp_path / "manifest.json").exists()
        assert not (tmp_path / "x.json").exists()


class TestTheDonorIdentityCheck:
    """The check that the ``module.dwarf`` describes the kernel in the image.

    Nothing performed it before. ``--banner`` (or ``--dump``), ``--kernel-
    version`` and ``--distro`` are all read off the *image*, so
    `donor_registry.build_donor_row`'s ``kernel_version not in banner`` guard
    compared the banner to itself whenever the release was defaulted -- the
    documented workflow. Any donor registered that way became a tier-0
    exact-banner self-match for that image, which sets ``flavour_certain`` and
    bypasses the ``carry_donor_pkmap_count`` gate.

    ``System.map-<release>`` is the only channel that carries the donor's own
    identity: `recovery.system_map` parses address/type/name and names no
    build, so the packager's filename is all there is.
    """

    def test_a_map_from_another_build_is_refused_before_anything_is_written(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """The defect, end to end: a 5.10 donor against a 4.19 image.

        Both writes are asserted absent. The refusal has to arrive before the
        ISF, because the ISF write is what would leave a profile on disk for
        the operator to register by hand on a later run.
        """
        system_map = _write_system_map(tmp_path, name="System.map-5.10.0-8-686")

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "5.10.0-8-686" in result.output
        assert RELEASE_4_19 in result.output
        assert not (tmp_path / "manifest.json").exists()
        assert not (tmp_path / "x.json").exists()

    def test_a_pae_flavour_mismatch_is_refused(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """The silent-wrong-answer case, which differs only in the flavour.

        A non-PAE donor carried onto a PAE image hands Volatility's stacker
        the donor's ``pkmap`` count, it picks ``LinuxIntel`` over
        ``LinuxIntelPAE``, and every address translates wrongly with no
        diagnostic anywhere.
        """
        system_map = _write_system_map(
            tmp_path, name=f"System.map-{RELEASE_4_19}-pae"
        )

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "different build" in result.output

    def test_a_matching_map_registers_without_a_warning(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """The packaged name is the supported spelling and must stay quiet."""
        system_map = _write_system_map(tmp_path, name=f"System.map-{RELEASE_4_19}")

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == 0, result.output
        assert "System.map-<release>" not in result.stderr

    def test_a_renamed_map_warns_and_still_registers(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """A renamed map degrades, it does not refuse.

        Unzipping the map to a bare ``System.map`` is what the command's own
        worked example used to tell the operator to do, so hard-failing there
        would break legitimate registrations to catch a mistake nobody made.
        The operator is told the donor went in unverified instead.
        """
        system_map = _write_system_map(tmp_path)

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == 0, result.output
        assert "System.map-<release>" in result.stderr
        assert json.loads((tmp_path / "manifest.json").read_text())["profiles"]


class TestTheSilentOverwrite:
    """Two donors resolving to one ``isf_path``.

    The ISF is written before the row is appended, so the second registration
    replaced the first donor's bytes; ``append_donor`` then reported "already
    registered" -- under the old ``filename``-only key -- and the manifest kept
    the *first* donor's banner and distro for a file that no longer holds it.
    """

    def test_a_second_donor_aimed_at_one_path_is_refused(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        first = runner.invoke(
            main,
            _register_args(
                tmp_path, "--system-map", str(_write_system_map(tmp_path))
            ),
        )
        assert first.exit_code == 0, first.output
        before = (tmp_path / "x.json").read_bytes()

        second = runner.invoke(
            main,
            [
                "register-donor",
                str(DWARF_2_6_26),
                "--arch", "i386",
                "--banner", BANNER_2_6_26,
                "--kernel-version", RELEASE_2_6_26,
                "--manifest", str(tmp_path / "manifest.json"),
                "-o", str(tmp_path / "x.json"),
            ],
        )

        assert second.exit_code == _EXIT_DONOR_REFUSED
        assert RELEASE_4_19 in second.output
        assert "-o" in second.output
        # The first donor's bytes and its row both still stand.
        assert (tmp_path / "x.json").read_bytes() == before
        document = json.loads((tmp_path / "manifest.json").read_text())
        assert len(document["profiles"]) == 1
        assert document["profiles"][0]["kernel_version"] == RELEASE_4_19

    def test_two_donors_at_two_paths_are_two_rows(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """The old ``filename``-only key made this depend on the basenames.

        Distinct paths are the supported way to register two donors, and both
        rows have to survive: the live manifest holds 268 duplicate
        ``filename`` values, so a first-wins key on that field drops real
        donors.
        """
        first = runner.invoke(
            main,
            _register_args(
                tmp_path, "--system-map", str(_write_system_map(tmp_path))
            ),
        )
        second = runner.invoke(
            main,
            [
                "register-donor",
                str(DWARF_2_6_26),
                "--arch", "i386",
                "--banner", BANNER_2_6_26,
                "--kernel-version", RELEASE_2_6_26,
                "--manifest", str(tmp_path / "manifest.json"),
                "-o", str(tmp_path / "other" / "x.json"),
            ],
        )

        assert first.exit_code == 0, first.output
        assert second.exit_code == 0, second.output
        document = json.loads((tmp_path / "manifest.json").read_text())
        versions = [row["kernel_version"] for row in document["profiles"]]
        assert versions == [RELEASE_4_19, RELEASE_2_6_26]


class TestRegisterDonorHappyPath:
    """One full registration: the ISF, the row, and the second run's no-op."""

    def test_it_writes_a_typed_and_symbolised_isf(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a registration that emits a profile with half of itself.

        Types without symbols is the documented symbol-less failure mode; the
        ``--system-map`` half is what supplies the data symbols the dump's own
        kallsyms does not, so both blocks have to be non-empty.
        """
        system_map = _write_system_map(tmp_path)

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == 0, result.output
        isf = json.loads((tmp_path / "x.json").read_text(encoding="utf-8"))
        assert isf["user_types"]
        assert isf["symbols"]
        assert isf["symbols"]["init_task"]["address"] == 0xC1234560

    def test_it_appends_one_row_the_selector_can_read(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a row stored in a vocabulary the compatibility gate misreads.

        ``i386`` in has to become ``x86_32`` out, so the merged manifest speaks
        one spelling -- and the gate must then accept an i386 dump while
        refusing an x86_64 one. A permissive answer on the second is the defect
        that offers a 4-byte-pointer donor to a 64-bit dump.
        """
        system_map = _write_system_map(tmp_path)

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map))
        )

        assert result.exit_code == 0, result.output
        document = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
        assert len(document["profiles"]) == 1
        row = document["profiles"][0]
        assert row["arch"] == "x86_32"
        assert row["kernel_version"] == RELEASE_4_19
        assert _arch_compatible("i386", row) is True
        assert _arch_compatible("x86_64", row) is False

    def test_re_running_the_same_command_is_a_no_op(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a duplicate row on a second run.

        Dedup is by ``filename`` with first wins, which is what makes this
        command safe to leave in a script. A second row for the same donor
        would double its weight in every later selection.
        """
        system_map = _write_system_map(tmp_path)
        args = _register_args(tmp_path, "--system-map", str(system_map))

        first = runner.invoke(main, args)
        second = runner.invoke(main, args)

        assert first.exit_code == 0, first.output
        assert second.exit_code == 0, second.output
        assert "registered: x.json" in first.output
        assert "already registered" in second.output
        document = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
        assert len(document["profiles"]) == 1


class TestRegisterDonorReporting:
    """What the command tells the operator, on which stream, and in what shape."""

    def test_without_a_system_map_it_warns_on_stderr_and_emits_no_symbols(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches the one failure mode that still produces a registered file.

        A symbol-less donor writes an ISF and appends a row and *still* cannot
        be loaded: Volatility finds no ``linux_banner`` to stack on and no
        ``init_task`` for ``pslist``. Since the command cannot refuse it -- the
        dump's own metadata may supply both -- the warning is the only thing
        standing between the operator and a puzzling failure much later, so it
        has to be on stderr, where it cannot corrupt a ``--json`` payload.
        """
        result = runner.invoke(main, _register_args(tmp_path))

        assert result.exit_code == 0, result.output
        assert "no --system-map" in result.stderr
        assert "no symbols" in result.stderr
        assert "no --system-map" not in result.stdout
        isf = json.loads((tmp_path / "x.json").read_text(encoding="utf-8"))
        assert isf["symbols"] == {}

    def test_dry_run_reports_without_creating_either_file(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a dry run that writes anything at all.

        Both writes are at the end and both are skipped, yet the row is still
        fully validated -- so a dry run rejects exactly what a real one
        rejects apart from the file it has not created.
        """
        system_map = _write_system_map(tmp_path)

        result = runner.invoke(
            main,
            _register_args(tmp_path, "--system-map", str(system_map), "--dry-run"),
        )

        assert result.exit_code == 0, result.output
        assert "would register" in result.output
        assert not (tmp_path / "x.json").exists()
        assert not (tmp_path / "manifest.json").exists()

    def test_json_output_carries_the_whole_row_and_the_outcome(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        """Catches a payload a harness cannot check the registration against.

        Every field in the row is a selection input, and without ``appended``
        a caller cannot tell an append from a no-op without re-reading the
        manifest. Parsed from ``stdout`` alone: the warning above shares
        stderr with it, so the mixed stream is not what a consumer reads.
        """
        system_map = _write_system_map(tmp_path)

        result = runner.invoke(
            main, _register_args(tmp_path, "--system-map", str(system_map), "--json")
        )

        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["kind"] == "donor_registration"
        assert payload["dry_run"] is False
        assert payload["appended"] is True
        assert payload["index"] == 0
        assert payload["total"] == 1
        assert payload["manifest"] == str(tmp_path / "manifest.json")
        assert set(payload["row"]) == set(DONOR_ROW_KEYS)


def test_the_json_payload_survives_a_refusal(
    runner: CliRunner, tmp_path: Path
) -> None:
    """Catches an empty stdout for an input the harness could have rejected.

    Under ``--json`` a refusal still owes the caller a parseable payload, or a
    machine consumer sees only a non-zero exit and no reason.
    """
    args = _register_args(tmp_path, "--json")
    args[args.index("i386")] = "sparc64"

    result: Result = runner.invoke(main, args)

    assert result.exit_code == _EXIT_DONOR_REFUSED
    payload = json.loads(result.stdout)
    assert payload["kind"] == "error"
    assert "sparc64" in payload["error"]
