"""Packaging guards for the two data files that ship inside the wheel.

`generators/isf_validator.py` and `donor_index.py` both read a file out of
``src/pakunoda/vendor/`` at run time, and both degrade quietly when it is
absent: the schema loader falls back to Volatility's copy and then to None, and
`donor_index.load_index_profiles` returns an empty list. Quiet degradation is
right at run time and wrong in a test, because it means a wheel that shipped
neither file would still import, still run, and still pass
`tests/unit/test_isf_validator_vendored.py` -- which asserts only that the file
exists in the *source tree*.

The trap is specific and was nearly walked into. `.gitignore` carries a bare
``.xz`` and ``*.xz`` (lines 262-263), hatchling's sole inclusion rule is
``[tool.hatch.build.targets.wheel] packages = ["src/pakunoda"]``, and hatchling
omits VCS-ignored files. The donor index compresses to 228 KB as ``.xz`` against
708 KB as ``.gz``, so ``.xz`` is the obvious choice and would have vanished from
every wheel ever built, silently, with every source-tree test still green. The
format is ``.gz`` for that reason alone.

`tests/unit/test_repo_hygiene.py` is the precedent for shelling out to git here,
including its rule that an empty tool result must fail rather than pass.

**This module is the only place in the suite that parses the shipped bytes.**
Everything else runs under the autouse `conftest.bundled_donor_index_disabled`
fixture, which rebinds both `donor_index.BUNDLED_INDEX_PATH` and
`donor_index.CACHE_INDEX_PATH` away from the real file for the whole run -- so
``src/pakunoda/vendor/donor_index.json.gz`` could be replaced with an empty
catalogue, or with 22 bytes of garbage, and every other donor test would still
pass. The existence checks above do not close that hole either: they assert a
path is on disk and never open it. The census tests below open it, and they are
the only assertions standing between a regenerated-but-broken catalogue and a
release.
"""

from __future__ import annotations

import collections
import gzip
import json
import subprocess
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda import donor_index
from tests.conftest import NO_DONOR_INDEX

if TYPE_CHECKING:
    from collections.abc import Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Published paths, relative to the package root, that every wheel must carry.
#: Spelled as they appear inside the archive, which is what a released install
#: actually resolves -- not as they sit in ``src/``.
REQUIRED_WHEEL_MEMBERS = (
    "pakunoda/vendor/donor_index.json.gz",
    "pakunoda/vendor/isf_schema_6_2_0.json",
)

#: The same two files as they sit in the working tree.
REQUIRED_SOURCE_PATHS = (
    Path("src/pakunoda/vendor/donor_index.json.gz"),
    Path("src/pakunoda/vendor/isf_schema_6_2_0.json"),
)


@pytest.mark.parametrize("relative", REQUIRED_SOURCE_PATHS, ids=lambda p: p.name)
def test_shipped_data_file_exists(relative: Path) -> None:
    """The file is present in the source tree at the path the loader reads."""
    assert (REPO_ROOT / relative).is_file(), (
        f"{relative} is missing. `donor_index.load_index_profiles` returns an "
        "empty list rather than raising when it cannot read its file, so a "
        "missing index costs every no-BTF dump its donor without any error "
        "anyone would notice"
    )


@pytest.mark.parametrize("relative", REQUIRED_SOURCE_PATHS, ids=lambda p: p.name)
def test_shipped_data_file_is_not_gitignored(relative: Path) -> None:
    """`.gitignore` must not match it, or hatchling drops it from the wheel.

    ``git check-ignore`` exits 0 when a path IS ignored, 1 when it is not, and
    128 on a real error. Only 1 is a pass here: conflating 128 with "not
    ignored" would make this guard vacuous outside a checkout, which is the
    anti-vacuity rule `test_repo_hygiene.py` states for the same reason.
    """
    result = subprocess.run(
        ["git", "check-ignore", "-v", "--", str(relative)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in (0, 1), (
        f"`git check-ignore` failed for {relative} (exit {result.returncode}): "
        f"{result.stderr!r} -- this guard cannot verify anything without a "
        "working git checkout, so it fails rather than passing"
    )
    assert result.returncode == 1, (
        f"{relative} is ignored by {result.stdout.strip()!r}. hatchling omits "
        "VCS-ignored files from the wheel, so this file would be absent from "
        "every released install while every source-tree test stayed green. "
        "Rename it to an extension `.gitignore` does not match, or add a "
        "negation line"
    )


@pytest.mark.slow
def test_built_wheel_carries_the_shipped_data_files(tmp_path: Path) -> None:
    """Build a real wheel and look inside it.

    The only check here that measures the released artifact rather than a proxy
    for it. Everything above reasons about what hatchling *should* do; this
    reads what it did. Skipped when the build backend is unavailable, but a
    build that is attempted and fails is an error, never a skip.

    **Deselected by the project's default test command.** That command is
    ``pytest -m "not real_dump and not slow"``, and this test carries
    `pytest.mark.slow`, so a normal run never reaches it -- it has to be asked
    for by name: ``python3 -m pytest -m "slow"
    tests/unit/test_donor_index_packaging.py``. ``build`` is in the ``dev``
    extra so that when it *is* asked for it builds a wheel rather than quietly
    skipping; the `importorskip` stays for installs that took only the runtime
    dependencies.
    """
    build = pytest.importorskip("build", reason="`build` is not installed")
    assert build is not None

    result = subprocess.run(
        ["python3", "-m", "build", "--wheel", "--outdir", str(tmp_path), "."],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"wheel build failed (exit {result.returncode}):\n{result.stdout[-2000:]}"
        f"\n{result.stderr[-2000:]}"
    )

    wheels = sorted(tmp_path.glob("*.whl"))
    assert wheels, "the build reported success but produced no .whl"

    members = set(zipfile.ZipFile(wheels[-1]).namelist())
    missing = [name for name in REQUIRED_WHEEL_MEMBERS if name not in members]
    assert not missing, (
        f"{wheels[-1].name} is missing {missing}. The wheel imports and runs "
        "without them, which is exactly why this has to be asserted rather "
        "than discovered by a user whose no-BTF dump found no donor"
    )


# ---------------------------------------------------------------------------
# The shipped catalogue's contents
# ---------------------------------------------------------------------------
#
# Everything from here down opens ``src/pakunoda/vendor/donor_index.json.gz``
# and reads what is inside it. See the "only place in the suite" paragraph in
# the module docstring for why that is worth a section of its own.

#: Every architecture the shipped catalogue names, and how many rows carry it.
#:
#: Exact rather than a floor, and it is the exactness that does the work: the
#: row-count assertion below is a floor so that a regenerated, *larger*
#: catalogue does not fail spuriously, and a floor alone would be satisfied by a
#: catalogue that grew in one architecture while losing another. Measured
#: 2026-09-11 against the shipped bytes.
#:
#: There is no ``aarch64`` entry and that is upstream's shape, not an omission
#: here: `donor_index`'s own docstring counts 168 ARM64 rows in the operator's
#: *manifest*, which is a different corpus from this catalogue.
SHIPPED_ARCH_CENSUS = {"x86_64": 9870, "x86_32": 1253}

#: Every distribution the shipped catalogue names, and how many rows carry it.
#:
#: ``distro`` is the upstream *directory* name, not
#: `profile_selector.distro_from_banner` -- `donor_index._build_row` explains
#: why -- so this census is also the guard on that decision. A regeneration that
#: switched to reading the banner would move the 32 AlmaLinux and RockyLinux
#: rows whose banners name no distributor, and these numbers would move with it.
SHIPPED_DISTRO_CENSUS = {
    "Ubuntu": 6888,
    "Debian": 2822,
    "AlmaLinux": 800,
    "RockyLinux": 498,
    "KaliLinux": 115,
}

#: Rows in the shipped catalogue, as a floor.
SHIPPED_ROW_COUNT = 11123

#: Filenames that name more than one upstream path, and the rows involved.
#:
#: The AlmaLinux and RockyLinux generic-vs-``rt`` pairs, 400 names across 800
#: rows. A **deliberate hazard**, not a defect: it is the entire reason
#: `donor_index` records ``isf_path`` rather than keying a row on its filename,
#: and it is pinned here so that a regeneration which silently deduplicated the
#: pairs -- halving a real 800 rows down to 400 -- fails instead of looking
#: like a tidier catalogue.
SHIPPED_FILENAME_COLLISIONS = (400, 800)

#: Keys every row must carry. A floor: a later generator may add a field.
REQUIRED_ROW_KEYS = frozenset(
    {
        "arch",
        "banner",
        "blob_sha1",
        "distro",
        "filename",
        "isf_path",
        "kernel_version",
        "size",
    }
)


@pytest.fixture(autouse=True)
def bundled_donor_index_disabled() -> Iterator[None]:
    """Override `conftest.bundled_donor_index_disabled` with a no-op.

    The conftest fixture is ``autouse=True`` at the session root and points both
    `donor_index.BUNDLED_INDEX_PATH` and `donor_index.CACHE_INDEX_PATH` at
    `conftest.NO_DONOR_INDEX`, which is the right default for every other module
    -- roughly 22 sites assert "nothing was selected" and mean it about the
    manifest, not about 11,123 upstream rows answering on the manifest's behalf.

    It is the wrong default for exactly this module, whose subject *is* the
    shipped file. A same-named fixture in a test module replaces the conftest
    one for that module, which is pytest's documented override idiom and the
    reason this is spelled as a redefinition rather than as
    ``request.getfixturevalue``: asking for the fixture by hand would run the
    conftest body and rebind the constants, which is the opposite of what is
    wanted here.

    Nothing is monkeypatched back, so the constants stay at their real values
    for this module. `test_the_bundled_index_override_is_in_effect` asserts that
    empirically rather than trusting it, because an override that silently
    stopped working would turn every census below into a statement about
    `NO_DONOR_INDEX` -- which parses to zero rows and would fail loudly -- or,
    worse, into a statement about whatever a future conftest rebinds to.
    """
    yield


@pytest.fixture(scope="module")
def shipped_catalogue() -> dict[str, Any]:
    """The shipped catalogue, gunzipped and parsed once for the whole module.

    Module-scoped because 11,123 rows through gunzip plus `json.loads` costs
    tens of milliseconds -- the very cost `donor_index._load_index_rows` caches
    away -- and nine assertions below would each pay it.

    It reads the repository path directly with `gzip.open` rather than going
    through `donor_index`. Two reasons: a module-scoped fixture cannot depend on
    function-scoped `monkeypatch`, so it could not safely rebind anything even
    if it wanted to; and these tests are about the *bytes on disk*, so routing
    them through the loader under test would let a loader bug and a catalogue
    bug cancel each other out. `test_load_index_profiles_reads_the_shipped_
    catalogue` is the one test that deliberately goes the other way.
    """
    path = REPO_ROOT / "src" / "pakunoda" / "vendor" / "donor_index.json.gz"
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        document: dict[str, Any] = json.load(handle)
    return document


def test_the_bundled_index_override_is_in_effect() -> None:
    """This module really is looking at the vendored file, not at a stand-in.

    Every census in this module is vacuous if the conftest autouse fixture is
    still in force, so the override is asserted rather than assumed. The
    positive half (the path equals the vendored one) and the negative half (it
    is not `conftest.NO_DONOR_INDEX`) are both stated: the first alone would
    survive someone repointing `NO_DONOR_INDEX` at the vendored file, and the
    second alone would survive a rebind to any third path.
    """
    expected = REPO_ROOT / "src" / "pakunoda" / "vendor" / "donor_index.json.gz"
    assert expected == donor_index.BUNDLED_INDEX_PATH, (
        "the module-level `bundled_donor_index_disabled` override is not taking "
        f"effect -- BUNDLED_INDEX_PATH is {donor_index.BUNDLED_INDEX_PATH}, so "
        "every catalogue assertion in this module is measuring something else"
    )
    assert donor_index.BUNDLED_INDEX_PATH != NO_DONOR_INDEX


def test_shipped_catalogue_gunzips_and_parses(shipped_catalogue: dict[str, Any]) -> None:
    """The file is gzip, holds JSON, and that JSON is an object.

    `donor_index._load_index_rows` catches `gzip.BadGzipFile`,
    `json.JSONDecodeError` and a non-dict document and returns an empty tuple
    for each, logging at warning. That is correct at run time -- an unreadable
    catalogue must not abort an extraction -- and it is exactly why the shipped
    file has to be opened here: truncate it to 22 bytes and the tool keeps
    running, keeps importing and keeps passing its suite while every no-BTF dump
    silently loses its donor.
    """
    assert isinstance(shipped_catalogue, dict)


def test_shipped_catalogue_envelope_states_its_provenance(
    shipped_catalogue: dict[str, Any],
) -> None:
    """The envelope names the schema, the repository, the ref and the count.

    A **floor**, not an exact key set. `donor_index.index_document` may grow a
    field -- a generation timestamp is the obvious one it currently refuses --
    and a test asserting the five measured keys and nothing else would turn that
    addition into a failure in a module that has no opinion about it.

    ``schema_version`` is compared against `donor_index.INDEX_SCHEMA_VERSION`
    rather than the literal 1. That is the one place in this file where deriving
    the expected value is right: the literal is pinned separately, and against a
    hand-written envelope, in `tests/unit/test_donor_index_refusals.py`, so
    bumping the constant here would not silently widen what the reader accepts.
    ``repo`` and ``ref`` are literals for the opposite reason -- ``master``
    versus ``main`` is the exact fact `donor_index.REPO_REF` was written to stop
    anyone re-deriving from a wall of 404s, and deriving it from the constant
    would make this assertion agree with whatever that constant says.

    ``count`` is checked against ``len(profiles)`` rather than against 11,123,
    because a stale count beside a regenerated list is the failure this field
    can actually have.
    """
    assert shipped_catalogue["schema_version"] == donor_index.INDEX_SCHEMA_VERSION
    assert shipped_catalogue["repo"] == "Abyss-W4tcher/volatility3-symbols"
    assert shipped_catalogue["ref"] == "master"

    profiles = shipped_catalogue["profiles"]
    assert isinstance(profiles, list)
    assert shipped_catalogue["count"] == len(profiles), (
        "the envelope's `count` disagrees with the length of `profiles`, so the "
        "catalogue was edited without being regenerated"
    )


def test_shipped_catalogue_carries_at_least_the_measured_rows(
    shipped_catalogue: dict[str, Any],
) -> None:
    """At least 11,123 rows.

    A floor so that a regeneration picking up the kernels upstream gains weekly
    does not fail. The floor on its own would accept a catalogue that grew in
    one place and was truncated in another, which is what the two exact censuses
    below exist to catch; the three assertions are only meaningful together.
    """
    assert len(shipped_catalogue["profiles"]) >= SHIPPED_ROW_COUNT


def test_shipped_catalogue_arch_census_is_exact(shipped_catalogue: dict[str, Any]) -> None:
    """9,870 x86_64 rows and 1,253 x86_32 rows, exactly.

    `donor_index.load_index_profiles` narrows on the canonical ``arch`` spelling
    and returns nothing for an architecture it does not recognise, so a
    regeneration that stopped canonicalising -- storing ``amd64`` where
    ``x86_64`` is expected -- would empty the catalogue for every caller without
    changing its row count by one.
    """
    census = collections.Counter(row["arch"] for row in shipped_catalogue["profiles"])
    assert dict(census) == SHIPPED_ARCH_CENSUS


def test_shipped_catalogue_distro_census_is_exact(
    shipped_catalogue: dict[str, Any],
) -> None:
    """The five distributions, with their measured row counts."""
    census = collections.Counter(row["distro"] for row in shipped_catalogue["profiles"])
    assert dict(census) == SHIPPED_DISTRO_CENSUS


def test_shipped_catalogue_isf_paths_are_unique(shipped_catalogue: dict[str, Any]) -> None:
    """No two rows name the same upstream path.

    This is *the* guard the nested ``isf_path`` layout exists for. 400 upstream
    filenames name two different builds apiece -- the AlmaLinux and RockyLinux
    realtime kernels, ``.../5.14.0/X.json.xz`` beside ``.../5.14.0/rt/X.json.xz``
    -- and the ISF cache stores payload flat under ``ISF_CACHE_DIR/<filename>``.
    A catalogue keyed on filename therefore cannot tell those two builds apart,
    and the failure mode is the worst one available: an ``rt`` donor sitting
    where the generic build is expected while tier T0 reports ``exact_banner``,
    the strongest tier there is. Uniqueness of ``isf_path`` is what keeps the
    two rows distinct, so it is asserted over the whole corpus rather than
    spot-checked.
    """
    paths = [row["isf_path"] for row in shipped_catalogue["profiles"]]
    duplicates = sorted(
        path for path, seen in collections.Counter(paths).items() if seen > 1
    )
    assert len(set(paths)) == len(paths), (
        f"{len(paths) - len(set(paths))} rows share an `isf_path` "
        f"(for example {duplicates[:3]}). `isf_path` is the only field that "
        "separates the 400 generic/rt filename pairs, so a collision here lets "
        "one build be downloaded and reported as another at tier exact_banner"
    )


def test_shipped_catalogue_filenames_collide_exactly_as_measured(
    shipped_catalogue: dict[str, Any],
) -> None:
    """400 filenames appear twice, across 800 rows -- deliberately.

    Recorded as an assertion rather than a comment because both directions are
    interesting. More collisions than measured means upstream grew a new family
    of same-named builds and the flat ISF cache needs re-examining; *fewer*
    means a regeneration deduplicated on filename and threw away 400 real
    donors, which would read as a smaller, tidier catalogue rather than as data
    loss.
    """
    census = collections.Counter(row["filename"] for row in shipped_catalogue["profiles"])
    collisions = {name: n for name, n in census.items() if n > 1}
    assert (len(collisions), sum(collisions.values())) == SHIPPED_FILENAME_COLLISIONS


def test_every_shipped_row_can_be_fetched_and_verified(
    shipped_catalogue: dict[str, Any],
) -> None:
    """Every row carries a blob SHA-1, a size, and an upstream-prefixed path.

    ``blob_sha1`` and ``size`` are what `donor_index._build_row` records so that
    a later download is checked against bytes pinned inside the wheel instead of
    trusted from the wire; a row missing either is a row whose payload can only
    be accepted on faith. The `UPSTREAM_ISF_PREFIX` check is the same fact
    `donor_index.is_fetchable` tests, asserted here over the whole corpus: a row
    that lost the prefix is not merely mislabelled, it becomes unfetchable and
    invisible to the fetcher with no error anywhere.

    The key set is a floor, matching the envelope test above -- a later
    generator may add a field, and this module has no opinion about that.
    """
    for row in shipped_catalogue["profiles"]:
        missing = REQUIRED_ROW_KEYS - set(row)
        assert not missing, f"row {row.get('isf_path')!r} is missing {sorted(missing)}"
        assert isinstance(row["blob_sha1"], str) and row["blob_sha1"]
        assert isinstance(row["size"], int) and not isinstance(row["size"], bool)
        assert str(row["isf_path"]).startswith(donor_index.UPSTREAM_ISF_PREFIX)


def test_load_index_profiles_reads_the_shipped_catalogue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real loader, over the real file, answers with 9,870 x86_64 rows.

    The one test here that goes through `donor_index` rather than around it, so
    that the loader and the shipped bytes are measured as the pair an operator
    actually gets. Everything else in this module would still pass if
    `load_index_profiles` returned an empty list for every input.

    `CACHE_INDEX_PATH` -- and only that one -- is pointed at
    `conftest.NO_DONOR_INDEX`. `donor_index._index_path` prefers the cache copy
    over the bundled one, so on any machine where someone has run ``donor sync``
    this test would silently measure ``~/.cache/pakunoda/donor_index.json.gz``
    instead, and no test may read the operator's real cache. Rebinding it is
    what makes "the bundled catalogue" the subject rather than "whichever
    catalogue this developer happens to have".

    `clear_index_cache` runs on both sides. `_load_index_rows` is an
    `lru_cache`, so without the first call this could be served a parse of
    `NO_DONOR_INDEX` left by whatever ran before it, and without the second it
    would leave a parse of 11,123 real rows sitting in the cache for the next
    module -- which is the state the conftest autouse fixture exists to prevent.
    """
    monkeypatch.setattr(donor_index, "CACHE_INDEX_PATH", NO_DONOR_INDEX)
    donor_index.clear_index_cache()
    try:
        rows = donor_index.load_index_profiles("x86_64")
        assert len(rows) == SHIPPED_ARCH_CENSUS["x86_64"]
        assert all(row["arch"] == "x86_64" for row in rows)
    finally:
        donor_index.clear_index_cache()
