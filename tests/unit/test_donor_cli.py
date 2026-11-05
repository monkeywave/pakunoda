"""What the ``donor`` command group writes, refuses and reports.

The group spans the project's two donor stores and every test here is really
about keeping them apart: ``profile_manifest.json`` is *the donors this machine
has*, ``donor_index.json.gz`` is *the catalogue of donors that exist*, and the
bug this suite is built to catch is one command quietly writing the other's
file. ``donor sync`` in particular must never touch the manifest, so the test
that proves it reads the manifest's **bytes** before and after rather than its
row count -- a rewrite that happened to preserve the rows would still have
destroyed an operator's hand-registered corpus.

Cache hygiene, restated because it is the trap this file is most likely to fall
into. `profile_selector` resolves ``PAKUNODA_CACHE_DIR`` **once at import**
into ``CACHE_ROOT``, ``PROFILE_MANIFEST_PATH`` and ``ISF_CACHE_DIR``, so
setting that environment variable inside a test body does nothing at all: the
module was imported long before any test ran. The only reliable isolation is to
pass ``--manifest`` and ``-o`` explicitly under ``tmp_path`` on every single
invocation, exactly as `tests/unit/test_register_donor_cli.py` does, and to
rebind the two module constants with `monkeypatch.setattr` where a command
resolves a path internally. **Nothing here may write to ``~/.cache/pakunoda``.**

No socket is opened anywhere. `urllib.request.urlopen` is monkeypatched to
raise for the whole module, so an accidental real request fails the test rather
than slowing it down, and the two commands that can download are driven through
an injected fetcher whose call count is asserted -- an outcome alone cannot
tell "refused before connecting" from "connected, then refused", and only the
first is what makes ``--offline`` mean anything.

Every "did not happen" assertion is paired with a control showing the same run
*does* happen in the other configuration, for the reason
`tests/integration/test_i386_donor_frame_refusal.py` states at length: an
assertion that nothing was written passes just as well against a command that
never ran, so the control is not padding but the other half of the claim.
"""

from __future__ import annotations

import base64
import gzip
import json
import lzma
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner, Result

import pakunoda.donor_index as _di
import pakunoda.profile_selector as _ps
from pakunoda.cli import _EXIT_DONOR_REFUSED, main
from pakunoda.core.constants import encode_banner_constant_data
from pakunoda.donor_fetch import FETCH_REASONS, FetchReason, git_blob_sha1
from pakunoda.donor_registry import DONOR_ROW_KEYS
from pakunoda.generators.isf_validator import banner_text
from pakunoda.profile_selector import PROFILE_SOURCE_CACHE, PROFILE_SOURCE_INDEX
from tests.conftest import donor_catalogue as _catalogue
from tests.conftest import index_row, isf, lime_header, manifest_row

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

RELEASE = "4.19.0-12-686"
BANNER = (
    "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)\n"
)
#: A banner naming no architecture in any form `arch.detection` reads.
#:
#: `BANNER` names one -- its ``-686`` release flavour is an *anchored* rule --
#: so it can no longer stand in for "the profile says nothing". `BANNER_64`
#: is the other half of the distinction: its only architecture token is the
#: ``amd64`` in a Canonical build-host name, which is unanchored precisely
#: because it appears on kernels cross-built on an amd64 machine.
BANNER_NO_ARCH = (
    "Linux version 5.15.0-173-generic (builder@host) "
    "(gcc 11.4.0) #183 SMP Fri May 2 10:00:00 UTC 2025\n"
)
RELEASE_64 = "5.15.0-173-generic"
BANNER_64 = (
    "Linux version 5.15.0-173-generic (buildd@lcy02-amd64-021) "
    "(gcc 11.4.0) #183-Ubuntu SMP Fri May 2 10:00:00 UTC 2025\n"
)


# ---------------------------------------------------------------------------
# Fixtures and builders
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn any real network call in this module into a failure.

    Belt to the injected fetcher's braces: the fetcher proves the code under
    test asked *it*, and this proves nothing else in the call chain quietly
    asked GitHub instead.
    """

    def _refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("a test opened a socket")

    monkeypatch.setattr(urllib.request, "urlopen", _refuse)


@pytest.fixture
def isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the selector's cache directory at *tmp_path*.

    Needed by every command that resolves a path internally --
    `donor_fetch.fetch_donor` and `donor list`'s cached column both go through
    `profile_selector.resolve_profile_isf_path`, which joins ``ISF_CACHE_DIR``
    -- and it is the manoeuvre `tests/unit/test_cache_paths.py` exists to keep
    working.
    """
    cache = tmp_path / "isf_profiles"
    cache.mkdir()
    monkeypatch.setattr(_ps, "ISF_CACHE_DIR", cache)
    return cache


def _profile(banner: str | None = BANNER, *, pointer_size: int = 4) -> dict[str, Any]:
    """A minimal ISF, optionally carrying *banner* the way Volatility 3 does.

    The banner lives in ``linux_banner``'s ``constant_data`` as base64 of the
    bytes plus their terminator, which is the shape every upstream donor
    sampled carries and the shape `generators.isf_validator.banner_text`
    decodes.

    Encoded through `core.constants.encode_banner_constant_data` rather than by
    hand. The hand-rolled spelling this used to carry appended a bare ``\x00``,
    and the canonical terminator is `BANNER_CONSTANT_DATA_SUFFIX`, ``\n\x00``
    -- the bytes the kernel actually writes in ``.rodata`` and the only ones
    the arm64 fork's byte-exact banner check accepts. Both round-trip through
    `banner_text`, which stops at the first NUL, so the fixture was testing
    ``donor add``'s decode against a spelling no emitter here produces.
    """
    symbols: dict[str, Any] = {}
    if banner is not None:
        encoded = encode_banner_constant_data(banner.encode("ascii"))
        symbols["linux_banner"] = {
            "address": 0xC1300000,
            "type": {"kind": "base", "name": "char"},
            "constant_data": encoded,
        }
    return isf(
        symbols=symbols,
        base_types={
            "pointer": {
                "size": pointer_size,
                "signed": False,
                "kind": "int",
                "endian": "little",
            }
        },
    )


def _write_profile(path: Path, **kwargs: Any) -> Path:
    """Write `_profile` to *path*, creating its directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_profile(**kwargs)), encoding="utf-8")
    return path


def _run(*args: str) -> Result:
    """Invoke the CLI, keeping the traceback when something raises."""
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


def _payload(result: Result) -> dict[str, Any]:
    """The ``--json`` document a run printed."""
    document: dict[str, Any] = json.loads(result.output)
    return document


def _manifest_rows(path: Path) -> list[dict[str, Any]]:
    """The rows a manifest file holds, or ``[]`` when it does not exist."""
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = json.loads(path.read_text())["profiles"]
    return rows


# ---------------------------------------------------------------------------
# donor add
# ---------------------------------------------------------------------------


class TestDonorAdd:
    """Adopting a Volatility 3 ISF the operator already has."""

    def test_reads_the_banner_out_of_constant_data(self, tmp_path: Path) -> None:
        """No banner argument at all: identity comes from the profile itself.

        This is the normal case -- every upstream donor sampled carries
        ``constant_data`` -- and it is also the case that proves the pointer
        width alone can name an architecture: nothing here says ``i386``.
        """
        source = _write_profile(tmp_path / "donor.json")
        target = tmp_path / "cache" / "donor.json"
        manifest = tmp_path / "profile_manifest.json"

        result = _run(
            "donor",
            "add",
            str(source),
            "--manifest",
            str(manifest),
            "-o",
            str(target),
            "--json",
        )

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload["kind"] == "donor_add"
        assert payload["added"] == 1
        row = payload["results"][0]["row"]
        assert set(DONOR_ROW_KEYS) <= row.keys()
        assert row["banner"] == BANNER
        assert row["kernel_version"] == RELEASE
        assert row["arch"] == "x86_32"
        assert row["distro"] == "Debian"
        assert row["isf_path"] == str(target.resolve())
        assert target.is_file()
        assert _manifest_rows(manifest) == [row]

    def test_eight_byte_pointer_needs_an_explicit_arch(self, tmp_path: Path) -> None:
        """A 64-bit profile names x86_64 *and* aarch64, so it names neither.

        The control is the second half: the same file is adopted the moment the
        operator says which one, so the refusal is about the ambiguity and not
        about the profile being unreadable.
        """
        source = _write_profile(tmp_path / "d64.json", banner=BANNER_64, pointer_size=8)
        manifest = tmp_path / "profile_manifest.json"
        common = ["donor", "add", str(source), "--manifest", str(manifest)]

        refused = _run(*common, "-o", str(tmp_path / "a.json"))
        assert refused.exit_code == _EXIT_DONOR_REFUSED
        assert "--arch" in refused.output
        assert not manifest.exists()

        accepted = _run(*common, "-o", str(tmp_path / "b.json"), "--arch", "amd64", "--json")
        assert accepted.exit_code == 0, accepted.output
        assert _payload(accepted)["results"][0]["row"]["arch"] == "x86_64"

    def test_a_bannerless_profile_is_refused(self, tmp_path: Path) -> None:
        """No ``constant_data`` and no ``--banner``: `build_donor_row` says why.

        The message has to be the registry's own, because it is the one that
        explains *why* a banner-less donor is worthless -- tier T0 matches a
        banner exactly, so such a row can never be selected. The control adds
        the same file with ``--banner`` and shows it is otherwise fine, which
        is what makes this a refusal about the banner rather than about the
        profile.
        """
        source = _write_profile(tmp_path / "nameless.json", banner=None)
        manifest = tmp_path / "profile_manifest.json"
        common = ["donor", "add", str(source), "--manifest", str(manifest)]

        refused = _run(*common, "-o", str(tmp_path / "a.json"))
        assert refused.exit_code == _EXIT_DONOR_REFUSED
        assert "banner is empty" in refused.output
        assert "tier T0" in refused.output
        assert not manifest.exists()
        assert not (tmp_path / "a.json").exists()

        accepted = _run(*common, "-o", str(tmp_path / "b.json"), "--banner", BANNER)
        assert accepted.exit_code == 0, accepted.output
        assert len(_manifest_rows(manifest)) == 1

    def test_dry_run_writes_neither_the_copy_nor_the_row(self, tmp_path: Path) -> None:
        """``--dry-run`` reports the row it would write and writes nothing."""
        source = _write_profile(tmp_path / "donor.json")
        target = tmp_path / "cache" / "donor.json"
        manifest = tmp_path / "profile_manifest.json"
        common = ["donor", "add", str(source), "--manifest", str(manifest), "-o", str(target)]

        dry = _run(*common, "--dry-run", "--json")
        assert dry.exit_code == 0, dry.output
        assert _payload(dry)["dry_run"] is True
        assert _payload(dry)["results"][0]["row"]["kernel_version"] == RELEASE
        assert not target.exists()
        assert not manifest.exists()

        wet = _run(*common)
        assert wet.exit_code == 0, wet.output
        assert target.is_file()
        assert len(_manifest_rows(manifest)) == 1

    def test_re_adding_the_same_donor_is_a_no_op(self, tmp_path: Path) -> None:
        """A second run appends nothing: dedup is by path, banner and release."""
        source = _write_profile(tmp_path / "donor.json")
        args = (
            "donor",
            "add",
            str(source),
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "cache" / "donor.json"),
            "--json",
        )

        first = _payload(_run(*args))
        second = _payload(_run(*args))

        assert first["added"] == 1
        assert second["added"] == 0
        assert second["already_registered"] == 1
        assert len(_manifest_rows(tmp_path / "m.json")) == 1

    def test_a_directory_import_survives_one_refusal(self, tmp_path: Path) -> None:
        """One bad profile must not cost the walk the good ones.

        A directory import's whole value is partial progress, which is exactly
        where ``register-donor``'s fail-fast would be wrong. The control is the
        third run: a directory holding *only* the refused file exits 7, so the
        exit code still means "nothing was adopted" rather than "some file was
        bad".
        """
        good = _write_profile(tmp_path / "in" / "good.json")
        _write_profile(tmp_path / "in" / "bad.json", banner=None)
        manifest = tmp_path / "m.json"

        result = _run(
            "donor",
            "add",
            str(tmp_path / "in"),
            "--manifest",
            str(manifest),
            "-o",
            str(tmp_path / "out"),
            "--json",
        )

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload["added"] == 1
        assert payload["refused"] == 1
        assert {r["path"] for r in payload["results"]} == {
            str(good),
            str(tmp_path / "in" / "bad.json"),
        }
        assert len(_manifest_rows(manifest)) == 1
        assert (tmp_path / "out" / "Debian_4.19.0-12-686_x86_32.json").is_file()

        _write_profile(tmp_path / "only_bad" / "bad.json", banner=None)
        all_refused = _run(
            "donor",
            "add",
            str(tmp_path / "only_bad"),
            "--manifest",
            str(tmp_path / "m2.json"),
            "-o",
            str(tmp_path / "out2"),
        )
        assert all_refused.exit_code == _EXIT_DONOR_REFUSED


class TestIsfBanner:
    """The one decode `info`, `validate` and `donor add` share.

    `cli` carried a second copy of this until the two drifted: it stripped NUL
    padding from the right while the validator's stops at the first NUL, so a
    ``constant_data`` with an embedded NUL made ``info`` and ``validate``
    report different kernels for one file. These tests now pin the survivor.
    """

    def test_reads_padded_constant_data(self) -> None:
        assert banner_text(_profile()) == BANNER

    def test_a_profile_without_the_symbol_names_no_kernel(self) -> None:
        """``None`` and not ``""``: the two lead to different refusals."""
        assert banner_text(_profile(banner=None)) is None

    def test_unreadable_constant_data_is_not_a_crash(self) -> None:
        profile = _profile()
        profile["symbols"]["linux_banner"]["constant_data"] = "not base64 !!"
        assert banner_text(profile) is None

    def test_an_embedded_nul_ends_the_banner(self) -> None:
        """The drift that made two commands disagree, pinned on one file.

        The right-stripping copy returned everything up to the last NUL, so a
        trailing byte after an embedded one -- padding a producer left behind,
        or a second string sharing the symbol's bytes -- was read as part of
        the kernel's name. Volatility's own identifier stops at the first NUL.
        """
        profile = _profile()
        profile["symbols"]["linux_banner"]["constant_data"] = encode_banner_constant_data(
            BANNER.encode("ascii") + b"\x00trailing"
        )

        assert banner_text(profile) == BANNER

    def test_an_empty_constant_data_names_no_kernel(self) -> None:
        """``""`` is as fatal to Volatility's identifier as no field at all.

        ``LinuxIdentifier.get_identifier`` asks ``if linux_banner:``, so an
        empty value is absence. The `cli` copy decoded it to ``""`` and handed
        ``donor add`` a profile that looked as though it named a kernel.
        """
        profile = _profile()
        profile["symbols"]["linux_banner"]["constant_data"] = ""

        assert banner_text(profile) is None


# ---------------------------------------------------------------------------
# donor list
# ---------------------------------------------------------------------------


def _index_row(release: str, banner: str, *, arch: str = "x86_32") -> dict[str, Any]:
    """One catalogue row in the shape `donor_index._build_row` emits.

    Only ``isf_path`` is spelled out. Upstream lays its tree out by the
    distribution's own port name while the row stores the canonical
    architecture, so a real Debian i386 row carries ``arch: x86_32`` and a
    path segment ``i386`` -- and the download destination this module asserts
    on is derived from the path, not from the arch.
    """
    return index_row(
        release,
        distro="Debian",
        arch=arch,
        banner=banner,
        isf_path=f"{_di.UPSTREAM_ISF_PREFIX}Debian/i386/{release}.json.xz",
    )


class TestDonorList:
    """The census that makes a selection answerable without reading 4 MB of JSON."""

    @pytest.fixture
    def two_stores(self, tmp_path: Path, isolated_cache: Path) -> Iterator[Path]:
        """One manifest row whose file exists, one catalogue row whose does not.

        A yielding fixture because `tests.conftest.donor_catalogue` scopes the
        rebinding of both index constants to a block: the catalogue has to
        stay pointed at ``tmp_path`` for the duration of the test that uses
        this, and has to stop being pointed there afterwards.
        """
        on_disk = _write_profile(isolated_cache / "Debian_local.json")
        manifest = tmp_path / "m.json"
        manifest.write_text(
            json.dumps(
                {
                    "profiles": [
                        manifest_row(
                            RELEASE,
                            banner=BANNER,
                            arch="x86_32",
                            distro="Debian",
                            filename=on_disk.name,
                            isf_path=str(on_disk),
                            path=None,
                        )
                    ]
                }
            )
        )
        rows = [_index_row("4.19.0-13-686", BANNER.replace("-12-", "-13-"))]
        with _catalogue(tmp_path, rows):
            yield manifest

    def test_shows_both_sources_and_whether_the_file_is_here(self, two_stores: Path) -> None:
        """``source`` is `profile_selector`'s own vocabulary, not a second one.

        The label used to be ``manifest`` here and ``cache`` in the provenance
        an extraction stamps, for one distinction. The constants are now the
        single spelling, and the value is derived the way the stamp derives it
        -- `donor_index.is_fetchable` -- rather than from which list the row
        came out of.
        """
        result = _run("donor", "list", "--manifest", str(two_stores), "--json")

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload[PROFILE_SOURCE_CACHE] == 1
        assert payload[PROFILE_SOURCE_INDEX] == 1
        assert payload["cached"] == 1
        by_source = {row["source"]: row for row in payload["rows"]}
        assert by_source[PROFILE_SOURCE_CACHE]["cached"] is True
        assert by_source[PROFILE_SOURCE_INDEX]["cached"] is False

    def test_cached_only_keeps_what_would_load_without_a_fetch(self, two_stores: Path) -> None:
        """The control is the unfiltered run above: both rows are listed there."""
        result = _run("donor", "list", "--manifest", str(two_stores), "--cached-only", "--json")

        payload = _payload(result)
        assert payload["total"] == 1
        assert payload["rows"][0]["source"] == PROFILE_SOURCE_CACHE

    def test_human_output_names_both_stores(self, two_stores: Path) -> None:
        result = _run("donor", "list", "--manifest", str(two_stores))

        assert result.exit_code == 0, result.output
        assert PROFILE_SOURCE_CACHE in result.output
        assert PROFILE_SOURCE_INDEX in result.output
        assert "2 donors: 1 cache, 1 index; 1 on disk" in result.output
        # "on disk" and not "cached": beside a ``cache`` source column the
        # second word would read as a restatement of the first.
        assert "ON DISK" in result.output

    def test_filters_narrow_the_census(self, two_stores: Path) -> None:
        """A kernel filter that matches one row, and a control that matches none."""
        hit = _run(
            "donor", "list", "--manifest", str(two_stores), "--kernel", "4.19.0-13", "--json"
        )
        assert _payload(hit)["total"] == 1

        miss = _run("donor", "list", "--manifest", str(two_stores), "--arch", "x86_64", "--json")
        assert _payload(miss)["total"] == 0

    def test_an_unknown_architecture_is_refused(self, two_stores: Path) -> None:
        result = _run("donor", "list", "--manifest", str(two_stores), "--arch", "vax")
        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "unknown architecture" in result.output

    def test_a_donor_outside_the_cache_still_counts_as_on_disk(
        self, tmp_path: Path, isolated_cache: Path
    ) -> None:
        """The one case the single directory walk cannot answer by itself.

        The census stats nothing per row any more -- one ``os.walk`` of
        `profile_selector.ISF_CACHE_DIR` answers 19,879 rows -- but an
        **absolute** ``isf_path`` may name a donor kept outside that tree, and
        that spelling exists precisely for donors that live elsewhere. Such a
        file is not in the walk however present it is, so the resolved path
        falls back to one `Path.is_file` call. Rows inside the cache never
        reach it, which is what keeps the guaranteed misses free.
        """
        outside = _write_profile(tmp_path / "elsewhere" / "Debian_far_away.json")
        manifest = tmp_path / "m.json"
        manifest.write_text(
            json.dumps(
                {
                    "profiles": [
                        manifest_row(
                            RELEASE,
                            banner=BANNER,
                            arch="x86_32",
                            distro="Debian",
                            filename=outside.name,
                            isf_path=str(outside),
                            path=None,
                        )
                    ]
                }
            )
        )

        result = _run("donor", "list", "--manifest", str(manifest), "--json")

        assert result.exit_code == 0, result.output
        assert _payload(result)["cached"] == 1

    def test_a_non_string_isf_path_does_not_crash_the_census(
        self, tmp_path: Path, isolated_cache: Path
    ) -> None:
        """Resolution is the selector's, coercion included.

        The census used to hand ``isf_path`` to
        `profile_selector.resolve_profile_isf_path` uncoerced while the
        pipeline went through `_profile_isf_path`, which stringifies it -- so a
        row carrying a non-string value resolved differently in ``donor list``
        than in a run, and raised here. One resolution for both now.
        """
        manifest = tmp_path / "m.json"
        row = manifest_row(
            RELEASE,
            banner=BANNER,
            arch="x86_32",
            distro="Debian",
            filename="Debian_odd.json",
            isf_path=None,
            path=None,
        )
        row["isf_path"] = 12345
        manifest.write_text(json.dumps({"profiles": [row]}))

        result = _run("donor", "list", "--manifest", str(manifest), "--json")

        assert result.exit_code == 0, result.output
        assert _payload(result)["total"] == 1
        assert _payload(result)["cached"] == 0


# ---------------------------------------------------------------------------
# donor fetch
# ---------------------------------------------------------------------------


class _RecordingFetcher:
    """A `donor_fetch.Fetcher` that answers from a dict and counts its calls."""

    def __init__(self, payloads: dict[str, bytes]) -> None:
        self.payloads = payloads
        self.calls: list[str] = []

    def __call__(self, url: str, *, timeout: float) -> bytes:
        self.calls.append(url)
        return self.payloads[url]


@pytest.fixture
def upstream_donor(
    tmp_path: Path, isolated_cache: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Path, _RecordingFetcher, str]]:
    """A catalogue holding one fetchable donor, plus the fetcher that serves it.

    The payload is real: xz-compressed ISF bytes whose length and git blob hash
    are what the catalogue row pins, so `fetch_donor`'s three checks -- size,
    hash, parse -- all run for real rather than being short-circuited.
    """
    payload = lzma.compress(json.dumps(_profile()).encode("utf-8"))
    row = _index_row(RELEASE, BANNER)
    row["blob_sha1"] = git_blob_sha1(payload)
    row["size"] = len(payload)
    url = _di.RAW_URL_BASE + row["isf_path"][len(_di.UPSTREAM_ISF_PREFIX) :]
    fetcher = _RecordingFetcher({url: payload})
    monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: fetcher)
    manifest = tmp_path / "empty_manifest.json"
    manifest.write_text(json.dumps({"profiles": []}))
    with _catalogue(tmp_path, [row]):
        yield manifest, fetcher, url


class TestDonorFetch:
    """Warming the cache through the selector the pipeline itself uses."""

    def test_resolves_through_the_selector_and_reports_the_tier(
        self, upstream_donor: tuple[Path, _RecordingFetcher, str], isolated_cache: Path
    ) -> None:
        manifest, fetcher, url = upstream_donor

        result = _run(
            "donor",
            "fetch",
            "--kernel",
            RELEASE,
            "--banner",
            BANNER,
            "--manifest",
            str(manifest),
            "--json",
        )
        assert result.exit_code == _EXIT_DONOR_REFUSED, "two targets must be refused"

        result = _run(
            "donor",
            "fetch",
            "--banner",
            BANNER,
            "--arch",
            "i386",
            "--manifest",
            str(manifest),
            "--json",
        )

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload["kind"] == "donor_fetch"
        assert payload["tier"] == _ps.SELECTION_TIER_EXACT_BANNER
        assert payload["url"] == url
        assert payload["bytes"] == len(fetcher.payloads[url])
        assert payload["sha256"]
        assert fetcher.calls == [url]
        assert (isolated_cache / "upstream" / "Debian" / "i386" / f"{RELEASE}.json.xz").is_file()

    def test_offline_refuses_before_the_socket(
        self, upstream_donor: tuple[Path, _RecordingFetcher, str], isolated_cache: Path
    ) -> None:
        """The control is the test above, where the same row *is* downloaded.

        A call count of zero is the assertion that matters: the outcome alone
        cannot tell a refusal before connecting from one after.
        """
        manifest, fetcher, url = upstream_donor

        result = _run(
            "donor",
            "fetch",
            "--banner",
            BANNER,
            "--arch",
            "i386",
            "--manifest",
            str(manifest),
            "--offline",
            "--json",
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        payload = _payload(result)
        assert payload["reason"] == "offline"
        assert url in payload["detail"]
        assert fetcher.calls == []
        assert not list(isolated_cache.rglob("*.json.xz"))

    def test_a_kernel_nothing_matches_is_refused(
        self, upstream_donor: tuple[Path, _RecordingFetcher, str]
    ) -> None:
        manifest, fetcher, _ = upstream_donor

        result = _run("donor", "fetch", "--kernel", "9.9.9-1-generic", "--manifest", str(manifest))

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "no donor matches" in result.output
        assert fetcher.calls == []


# ---------------------------------------------------------------------------
# donor sync
# ---------------------------------------------------------------------------


def _upstream_documents(release: str = RELEASE) -> tuple[dict[str, Any], str]:
    """Upstream's two documents, holding exactly one Linux donor."""
    repo_path = f"Debian/i386/{release}.json.xz"
    banner_key = base64.b64encode(
        BANNER.replace(RELEASE, release).encode("ascii") + b"\x00"
    ).decode("ascii")
    banners = {
        "linux": {
            banner_key: [
                f"https://github.com/{_di.REPO_OWNER}/{_di.REPO_NAME}/raw/"
                f"{_di.REPO_REF}/{repo_path}"
            ]
        },
        "mac": {"ignored": ["also ignored"]},
    }
    tree = {
        "truncated": False,
        "tree": [
            {"path": repo_path, "type": "blob", "sha": "a" * 40, "size": 4096},
            {"path": "README.md", "type": "blob", "sha": "b" * 40, "size": 10},
        ],
    }
    return {"banners": banners, "tree": tree}, repo_path


@pytest.fixture
def sync_fetcher(monkeypatch: pytest.MonkeyPatch) -> _RecordingFetcher:
    """Serve upstream's two documents without a socket."""
    documents, _ = _upstream_documents()
    banners_url = _di.RAW_URL_BASE + "banners/banners.json"
    tree_url = (
        f"https://api.github.com/repos/{_di.REPO_OWNER}/{_di.REPO_NAME}"
        f"/git/trees/{_di.REPO_REF}?recursive=1"
    )
    fetcher = _RecordingFetcher(
        {
            banners_url: json.dumps(documents["banners"]).encode("utf-8"),
            tree_url: json.dumps(documents["tree"]).encode("utf-8"),
        }
    )
    monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: fetcher)
    return fetcher


class TestDonorSync:
    """Refreshing the catalogue, and never the manifest."""

    def test_writes_the_index_and_leaves_the_manifest_byte_identical(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sync_fetcher: _RecordingFetcher,
    ) -> None:
        """The manifest's *bytes*, not its row count: a rewrite that preserved
        the rows would still have destroyed a hand-registered corpus."""
        manifest = tmp_path / "profile_manifest.json"
        manifest.write_text(json.dumps({"profiles": [{"filename": "precious.json"}]}))
        before = manifest.read_bytes()
        index = tmp_path / "cache_index.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", index)
        monkeypatch.setattr(_ps, "PROFILE_MANIFEST_PATH", manifest)

        result = _run("donor", "sync", "--json")

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload["kind"] == "donor_sync"
        assert payload["rows"] == 1
        assert payload["by_arch"] == {"x86_32": 1}
        assert len(sync_fetcher.calls) == 2
        assert index.is_file()
        assert json.loads(gzip.decompress(index.read_bytes()))["count"] == 1
        assert manifest.read_bytes() == before
        assert not manifest.with_suffix(".json.bak").exists()

    def test_offline_refuses_and_writes_nothing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sync_fetcher: _RecordingFetcher,
    ) -> None:
        """The control is the test above, which writes the same index for real."""
        index = tmp_path / "cache_index.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", index)

        result = _run("donor", "sync", "--offline", "--json")

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "offline" in result.output
        assert sync_fetcher.calls == []
        assert not index.exists()


# ---------------------------------------------------------------------------
# register-donor is untouched
# ---------------------------------------------------------------------------


class TestRegisterDonorStillStandsAlone:
    """The converting command keeps its own name, its own exit codes, its own help."""

    def test_it_is_a_top_level_command_and_not_a_donor_subcommand(self) -> None:
        assert "register-donor" in main.commands
        donor_group = main.commands["donor"]
        assert set(donor_group.commands) == {"add", "fetch", "list", "sync"}  # type: ignore[attr-defined]
        assert "register-donor" not in donor_group.commands  # type: ignore[attr-defined]

    def test_its_help_points_at_donor_add(self) -> None:
        result = _run("register-donor", "--help")
        assert result.exit_code == 0
        assert "donor add" in result.output

    def test_it_still_refuses_a_missing_banner_with_its_own_message(self, tmp_path: Path) -> None:
        """Exit 7 and the same wording as before the group existed."""
        dwarf = tmp_path / "module.dwarf"
        dwarf.write_text("")

        result = _run(
            "register-donor", str(dwarf), "--arch", "i386", "--manifest", str(tmp_path / "m.json")
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "register-donor needs a banner" in result.output


# ---------------------------------------------------------------------------
# The reports an operator actually reads, and the remaining refusals
# ---------------------------------------------------------------------------


class TestHumanReports:
    """The non-``--json`` output, which is what an operator at a terminal sees."""

    def test_add_dry_run_says_nothing_was_written(self, tmp_path: Path) -> None:
        source = _write_profile(tmp_path / "donor.json")

        result = _run(
            "donor",
            "add",
            str(source),
            "--dry-run",
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "out.json"),
        )

        assert result.exit_code == 0, result.output
        assert "would register" in result.output
        assert "nothing was copied" in result.output
        assert not (tmp_path / "out.json").exists()

    def test_fetch_names_the_url_the_bytes_and_the_hash(
        self, upstream_donor: tuple[Path, _RecordingFetcher, str], isolated_cache: Path
    ) -> None:
        manifest, _, url = upstream_donor

        result = _run(
            "donor", "fetch", "--banner", BANNER, "--arch", "i386", "--manifest", str(manifest)
        )

        assert result.exit_code == 0, result.output
        assert f"tier {_ps.SELECTION_TIER_EXACT_BANNER}" in result.output
        assert url in result.output
        assert "sha256:" in result.output
        # `_format_size`, the module's own helper, not a raw byte count: the
        # exact integer is already in the ``--json`` payload.
        assert "size:" in result.output

    def test_sync_says_the_manifest_was_not_touched(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sync_fetcher: _RecordingFetcher,
    ) -> None:
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", tmp_path / "index.json.gz")

        result = _run("donor", "sync")

        assert result.exit_code == 0, result.output
        assert "rows:    1" in result.output
        assert "profile_manifest.json was not touched" in result.output

    def test_list_truncates_the_printed_rows_but_not_the_count(
        self, tmp_path: Path, isolated_cache: Path
    ) -> None:
        """``--limit`` may never change the answer to "how many donors are there"."""
        rows = [
            _index_row(f"4.19.0-{n}-686", BANNER.replace("-12-", f"-{n}-")) for n in (20, 21, 22)
        ]
        manifest = tmp_path / "absent.json"

        with _catalogue(tmp_path, rows):
            result = _run("donor", "list", "--manifest", str(manifest), "--limit", "1")

        assert result.exit_code == 0, result.output
        assert "3 donors: 0 cache, 3 index" in result.output
        assert "2 more not shown" in result.output


class TestRemainingRefusals:
    """The refusals no other test reaches, each with its message asserted."""

    def test_an_empty_directory_is_not_a_vacuous_success(self, tmp_path: Path) -> None:
        """The control is `TestDonorAdd`'s walk, where the same flags adopt a file."""
        (tmp_path / "empty").mkdir()

        result = _run(
            "donor", "add", str(tmp_path / "empty"), "--manifest", str(tmp_path / "m.json")
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "holds no profile" in result.output
        assert not (tmp_path / "m.json").exists()

    def test_a_file_that_is_not_a_profile_is_refused_by_name(self, tmp_path: Path) -> None:
        """Inside a walk, so the refusal is reported rather than raised."""
        _write_profile(tmp_path / "in" / "good.json")
        (tmp_path / "in" / "notes.json").write_text("this is not JSON at all")

        result = _run(
            "donor",
            "add",
            str(tmp_path / "in"),
            "--json",
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "out"),
        )

        payload = _payload(result)
        assert payload["added"] == 1
        assert payload["refused"] == 1
        refusal = next(r for r in payload["results"] if not r["ok"])
        assert "notes.json" in refusal["detail"]

    def test_two_donors_may_not_share_one_file(self, tmp_path: Path) -> None:
        """The second registration would replace the first one's bytes silently."""
        first = _write_profile(tmp_path / "first.json")
        second = _write_profile(tmp_path / "second.json", banner=BANNER_64)
        manifest = tmp_path / "m.json"
        target = tmp_path / "shared.json"

        assert (
            _run(
                "donor", "add", str(first), "--manifest", str(manifest), "-o", str(target)
            ).exit_code
            == 0
        )
        clash = _run(
            "donor",
            "add",
            str(second),
            "--manifest",
            str(manifest),
            "-o",
            str(target),
            "--arch",
            "x86_64",
        )

        assert clash.exit_code == _EXIT_DONOR_REFUSED
        assert "already registered to kernel" in clash.output
        assert len(_manifest_rows(manifest)) == 1
        assert json.loads(target.read_text()) == _profile()

    def test_fetch_needs_a_release_it_can_read(self, tmp_path: Path) -> None:
        result = _run(
            "donor",
            "fetch",
            "--banner",
            "not a kernel banner",
            "--manifest",
            str(tmp_path / "m.json"),
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "pass --kernel" in result.output

    def test_sync_refuses_an_upstream_that_changed_shape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A partial catalogue is worse than a failed sync: it looks like a good one."""
        index = tmp_path / "index.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", index)
        fetcher = _RecordingFetcher(
            {
                _di.RAW_URL_BASE + "banners/banners.json": b'{"mac": {}}',
            }
        )
        monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: fetcher)

        result = _run("donor", "sync")

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "no non-empty 'linux' section" in result.output
        assert not index.exists()


class TestEdgeCasesWorthPinning:
    """Four behaviours that are invisible until the day they are wrong."""

    def test_adopting_a_profile_that_is_already_at_its_destination(self, tmp_path: Path) -> None:
        """``-o`` naming the source itself must register it, not raise.

        `shutil.copy2` on a file and itself raises `SameFileError`, and an
        operator re-adding a donor that already lives in the cache is the case
        that would hit it. The control is the row: the file is left alone *and*
        the manifest gains it.
        """
        source = _write_profile(tmp_path / "donor.json")
        before = source.read_bytes()
        manifest = tmp_path / "m.json"

        result = _run(
            "donor", "add", str(source), "--manifest", str(manifest), "-o", str(source), "--json"
        )

        assert result.exit_code == 0, result.output
        assert source.read_bytes() == before
        assert _manifest_rows(manifest)[0]["isf_path"] == str(source.resolve())

    def test_a_pointer_base_type_with_no_size_names_no_architecture(self, tmp_path: Path) -> None:
        """Neither evidence answers, so the command asks rather than guesses.

        The banner is tried first and names nothing here; the pointer width is
        the fallback and is malformed. `donor_registry.build_donor_row` refuses
        an unreadable architecture because the selector's compatibility gate is
        *permissive* on a row whose arch it cannot read, so a wrong guess does
        not fail loudly -- it offers a 32-bit donor to a 64-bit dump.
        """
        profile = _profile(banner=BANNER_NO_ARCH)
        profile["base_types"]["pointer"]["size"] = "four"
        source = tmp_path / "odd.json"
        source.write_text(json.dumps(profile), encoding="utf-8")

        result = _run(
            "donor",
            "add",
            str(source),
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "out.json"),
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "--arch" in result.output

    def test_an_anchored_banner_answers_where_the_pointer_width_cannot(
        self, tmp_path: Path
    ) -> None:
        """The banner is the stronger evidence and is tried first.

        The same malformed ``pointer`` as above, with a banner that does name
        an architecture: ``-686`` is an anchored rule, so the donor is adopted
        as x86_32 instead of asking for ``--arch``. The control is the test
        above, where only the banner changes.
        """
        profile = _profile()
        profile["base_types"]["pointer"]["size"] = "four"
        source = tmp_path / "flavoured.json"
        source.write_text(json.dumps(profile), encoding="utf-8")

        result = _run(
            "donor",
            "add",
            str(source),
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "out.json"),
            "--json",
        )

        assert result.exit_code == 0, result.output
        assert _payload(result)["results"][0]["row"]["arch"] == "x86_32"

    def test_an_unanchored_amd64_token_does_not_answer(self, tmp_path: Path) -> None:
        """A build-host name is not an architecture statement.

        ``amd64`` in ``buildd@lcy02-amd64-021`` is `arch.detection`'s one
        unanchored rule that matters here: it appears on kernels cross-built on
        an amd64 machine whatever they were built for. Letting it answer would
        file a cross-built donor under x86_64 silently, so the pointer width
        stays the decider -- and at 8 bytes it names x86_64 *and* aarch64, so
        the command asks.
        """
        profile = _profile(banner=BANNER_64, pointer_size=8)
        source = tmp_path / "crossbuilt.json"
        source.write_text(json.dumps(profile), encoding="utf-8")

        result = _run(
            "donor",
            "add",
            str(source),
            "--manifest",
            str(tmp_path / "m.json"),
            "-o",
            str(tmp_path / "out.json"),
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "--arch" in result.output

    def test_the_distro_filter_narrows_and_can_exclude_everything(
        self, tmp_path: Path, isolated_cache: Path
    ) -> None:
        manifest = tmp_path / "absent.json"

        with _catalogue(tmp_path, [_index_row(RELEASE, BANNER)]):
            hit = _run("donor", "list", "--manifest", str(manifest), "--distro", "debian", "--json")
            miss = _run(
                "donor", "list", "--manifest", str(manifest), "--distro", "Ubuntu", "--json"
            )

        assert _payload(hit)["total"] == 1
        assert _payload(miss)["total"] == 0

    def test_fetch_without_manifest_uses_the_cache_the_selector_resolved(
        self,
        upstream_donor: tuple[Path, _RecordingFetcher, str],
        isolated_cache: Path,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """No ``--manifest``: the selector's own constant is left alone.

        Pointed at a nonexistent file here, so the run falls through to the
        catalogue -- which is the air-gapped preparation case this command
        exists for, and the one where a stray rebind would have gone unnoticed.
        """
        _, fetcher, url = upstream_donor
        untouched = tmp_path / "nothing.json"
        monkeypatch.setattr(_ps, "PROFILE_MANIFEST_PATH", untouched)

        result = _run("donor", "fetch", "--kernel", RELEASE, "--arch", "i386", "--json")

        assert result.exit_code == 0, result.output
        assert fetcher.calls == [url]
        assert untouched == _ps.PROFILE_MANIFEST_PATH

    def test_manifest_moves_the_catalogue_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_cache: Path
    ) -> None:
        """``--manifest X`` must not rank X's rows against another store's index.

        A selection reads **both** stores, so rebinding only
        `profile_selector.PROFILE_MANIFEST_PATH` left ``--manifest`` half
        applied: the manifest came from where the operator said and the
        catalogue came from this machine's cache, making the result depend on
        when ``donor sync`` last ran. `cli._selector_manifest` now relocates
        `donor_index.CACHE_INDEX_PATH` to the named manifest's sibling, which
        is where the two files sit in the real cache.

        Two catalogues holding two different kernels, so the assertion is about
        *which* store answered rather than about whether anything did. The
        second run is the control, and it is the sharper half: asked for the
        release only the un-named catalogue holds exactly, the command settles
        for the sibling's neighbouring build at ``nearest_build`` instead of
        finding the exact row. An exact match it never offers is the proof that
        the other store was not consulted at all.

        ``--offline`` throughout: the question is which rows were ranked, and
        no socket needs to open to answer it.
        """
        elsewhere = tmp_path / "elsewhere"
        beside = tmp_path / "beside"
        for directory in (elsewhere, beside):
            directory.mkdir()
        _di.write_index(
            elsewhere / "donor_index.json.gz",
            _di.index_document([_index_row("4.19.0-90-686", BANNER.replace("-12-", "-90-"))]),
        )
        _di.write_index(
            beside / "donor_index.json.gz",
            _di.index_document([_index_row("4.19.0-91-686", BANNER.replace("-12-", "-91-"))]),
        )
        manifest = beside / "profile_manifest.json"
        manifest.write_text(json.dumps({"profiles": []}))
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", elsewhere / "donor_index.json.gz")
        monkeypatch.setattr(_di, "BUNDLED_INDEX_PATH", tmp_path / "no-wheel-index.json.gz")
        _di.clear_index_cache()

        common = ("donor", "fetch", "--manifest", str(manifest), "--arch", "i386", "--offline")
        sibling = _run(*common, "--kernel", "4.19.0-91-686")
        other = _run(*common, "--kernel", "4.19.0-90-686")

        assert "selected: Debian_4.19.0-91-686_x86_32.json.xz" in sibling.output
        assert "selected: Debian_4.19.0-91-686_x86_32.json.xz" in other.output
        assert "4.19.0-90-686" not in other.output
        # The rebinding is undone, or every later selection in this process
        # would answer from a store named once.
        assert _di.CACHE_INDEX_PATH.parent == elsewhere


# ---------------------------------------------------------------------------
# The literals that may not be derived from the code under test
# ---------------------------------------------------------------------------


class TestContractConstantsAreSpelledOut:
    """The few constants this module must name literally rather than import.

    Every other test here imports the constant it asserts on --
    ``_EXIT_DONOR_REFUSED`` is compared against `cli._EXIT_DONOR_REFUSED`,
    URLs are built from `donor_index.REPO_REF`, reasons are compared against
    `FetchReason`'s attributes -- and that is the right shape for them: a test
    that respelled the exit code at all fourteen refusal sites would have to
    be edited fourteen times to change it, which is how a contract quietly
    becomes untested by being tedious.

    The cost is that a *derived* assertion cannot fail when the value moves.
    Set ``_EXIT_DONOR_REFUSED`` to ``0`` and all fourteen refusal tests still
    pass while the tool now reports every refusal as a success; change
    ``REPO_REF`` from ``master`` to ``main`` and every URL in this module
    changes with it, so the whole file stays green against a constant that
    404s on every real fetch. Both were confirmed by mutation, not assumed.

    This class is the other half. It is the one place in the module where each
    of these values is written out by hand, so the derived sites above have
    something anchoring them. Keep it small on purpose: a literal here is a
    second place to edit, and it earns that only for a value some other
    program -- the harness, an operator's URL, a ``--json`` consumer -- already
    depends on.
    """

    def test_the_donor_refusal_exit_code_is_seven(self) -> None:
        """Exit 7, spelled out, because a harness scores runs on the number.

        `experiments/ground_truth_harness.py` never inspects a refusal message.
        It records ``exit_code`` on `CascadeRun` -- "part of the measurement and
        not a control-flow detail", in its own words -- and
        ``_score_negative_control`` decides a dump was declined with
        ``run.exit_code != 0 or stdout.get("success") is not True``. A refusal
        that exited 0 and printed no ``--json`` payload would therefore be
        scored as a *decline* on the negative control and as an *acceptance*
        everywhere else, which is the worst of both: the Windows image would
        still look right while a refused donor registration looked like a
        successful one.

        Seven and not any other free number because `cli`'s own comment ties it
        to `_EXIT_NOT_AN_ISF` (5) and `_EXIT_UNREADABLE_DUMP` (6) as three
        different next steps for an operator. Renumbering is allowed; doing it
        without noticing that a harness elsewhere in the repository reads the
        number is not.
        """
        assert _EXIT_DONOR_REFUSED == 7

    def test_the_upstream_branch_is_master_and_never_main(self) -> None:
        """``master``. This exact mistake has already cost this project a day.

        `donor_index.REPO_REF`'s own comment records why it is written down:
        the repository has no ``main`` branch, and a stale helper that builds
        ``/main/`` URLs 404s on *every single fetch*, which an operator reads
        as "the corpus is gone" rather than "the branch name is wrong". A 404
        is the one HTTP failure `donor_fetch._refuse_http` attaches an operator
        action to, and that action -- run ``donor sync`` -- is useless when the
        cause is a branch name, so the wrong ref sends the operator in a circle.

        Nothing else in this module can catch it. ``sync_fetcher``,
        ``_upstream_documents`` and ``upstream_donor`` all *build* their URLs
        from this constant, so flipping it rewrites the fixtures and the
        assertions together and the file stays green.
        """
        assert _di.REPO_REF == "master"

    def test_the_upstream_repository_is_abyss_w4tchers(self) -> None:
        """Owner, repository and the two URL roots this module concatenates.

        Same derivation trap as the ref, three more constants deep:
        ``_upstream_documents`` interpolates `REPO_OWNER` and `REPO_NAME` into
        the banner URLs it serves *and* into the tree URL it is asked for, and
        ``_index_row`` builds every ``isf_path`` from `UPSTREAM_ISF_PREFIX`, so
        a renamed repository would move both sides of each comparison at once.

        `donor_index` records the owner for a reason worth restating here:
        ``volatilityfoundation/volatility3-symbols`` does not exist, and the
        corpus is Abyss-W4tcher's. `UPSTREAM_ISF_PREFIX` is pinned alongside
        because `donor_index.is_fetchable` keys the whole provenance rule on
        it -- an ``isf_path`` under that prefix may be downloaded and one
        outside it may not -- so changing the string silently changes which
        rows are allowed to reach a socket.
        """
        assert _di.REPO_OWNER == "Abyss-W4tcher"
        assert _di.REPO_NAME == "volatility3-symbols"
        assert _di.UPSTREAM_ISF_PREFIX == "upstream/"
        assert _di.RAW_URL_BASE == (
            "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/"
        )

    def test_every_fetch_reason_is_its_published_string(self) -> None:
        """`FetchReason`'s values are a JSON interface, not an internal enum.

        ``donor fetch --json`` prints ``outcome.reason`` straight into its
        payload -- ``TestDonorFetch::test_offline_refuses_before_the_socket``
        reads it as ``payload["reason"] == "offline"`` -- and
        `pipeline` stamps the same strings into provenance records that are
        written to disk and compared across runs. Anything reading those
        documents is matching on the literal text, so renaming a constant is a
        breaking change to a published format even though no Python identifier
        moved.

        `donor_fetch`'s own docstring says these are plain `str` rather than an
        `enum.Enum` precisely so they round-trip through JSON without anybody
        remembering ``.value``. That convenience is what removes the last place
        the string would otherwise have been written down, which is why it gets
        written down here.
        """
        assert FetchReason.OFFLINE == "offline"
        assert FetchReason.NOT_FETCHABLE == "not_fetchable"
        assert FetchReason.ALREADY_CACHED == "already_cached"
        assert FetchReason.HTTP_404 == "http_404"
        assert FetchReason.HTTP_ERROR == "http_error"
        assert FetchReason.NETWORK_ERROR == "network_error"
        assert FetchReason.SIZE_MISMATCH == "size_mismatch"
        assert FetchReason.HASH_MISMATCH == "hash_mismatch"
        assert FetchReason.NOT_AN_ISF == "not_an_isf"
        assert FetchReason.WRITE_FAILED == "write_failed"
        assert FetchReason.OK == "ok"

    def test_fetch_reasons_holds_exactly_the_constants_it_claims_to(self) -> None:
        """`FETCH_REASONS` is hand-written, and this is what makes that safe.

        The frozenset's own comment says it is "derived by hand rather than by
        reflection so adding a constant above without deciding whether callers
        must handle it is a visible omission here". That is a real design
        choice -- reflection would make a new reason silently exhaustive -- but
        it turns the set into a drift vector in the other direction: delete a
        member and nothing notices, because the only assertion the suite makes
        about it is `tests/unit/test_donor_fetch.py`'s
        ``assert seen <= FETCH_REASONS``, and a subset relation survives every
        deletion from the superset.

        Equality against the reflected attributes is the missing half. It does
        not replace the hand-written list; it proves the hand-written list is
        still complete, so "someone must think about this" stays a deliberate
        review step rather than an unenforced comment. The comprehension skips
        dunders and non-strings so the class's docstring and any future helper
        do not enter the set.
        """
        reflected = {
            value
            for name, value in vars(FetchReason).items()
            if not name.startswith("_") and isinstance(value, str)
        }

        assert reflected == set(FETCH_REASONS)
        assert len(reflected) == 11


# ---------------------------------------------------------------------------
# donor sync --ref / --url
# ---------------------------------------------------------------------------


def _tree_url(ref: str) -> str:
    """The recursive git-tree URL ``donor sync`` reads for *ref*."""
    return (
        f"https://api.github.com/repos/{_di.REPO_OWNER}/{_di.REPO_NAME}/git/trees/{ref}?recursive=1"
    )


def _fetcher_serving(ref: str, raw_base: str) -> _RecordingFetcher:
    """A fetcher that answers upstream's two documents at *raw_base* and *ref*.

    Deliberately narrow: it holds exactly the two URLs one configuration asks
    for and nothing else, so a run that reached for the other configuration's
    URL cannot quietly be served the same bytes. That is what lets the two
    halves of each test below stand as each other's control.
    """
    documents, _ = _upstream_documents()
    return _RecordingFetcher(
        {
            raw_base + "banners/banners.json": json.dumps(documents["banners"]).encode("utf-8"),
            _tree_url(ref): json.dumps(documents["tree"]).encode("utf-8"),
        }
    )


class TestDonorSyncSource:
    """Which upstream ``donor sync`` reads, when the operator names another.

    Both options exist for the same situation -- an operator who cannot reach
    ``raw.githubusercontent.com``, or who is indexing a pinned snapshot rather
    than today's ``master`` -- and both are invisible in the sync's own report
    except for the ``ref`` field. So the assertion that matters is not the exit
    code but *which URLs the fetcher was asked for*: a flag that was parsed,
    echoed and then dropped on the floor would pass every other check.
    """

    def test_ref_moves_both_documents_onto_that_ref(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--ref`` has to reach the tree URL *and* the raw-content root.

        Half-applying it is the failure this catches, and it is not
        hypothetical: the two documents are fetched by two different functions
        (`fetch_linux_banners` takes a base string, `fetch_tree_blobs` takes
        the ref itself), so a ref threaded into one and not the other would
        index ``master``'s file list against a snapshot's banners and produce a
        catalogue that is internally inconsistent while looking complete.

        The envelope is checked as well as the calls. ``ref`` and ``raw_base``
        are written into the catalogue because `upstream_url_for` reads the
        base back out of it at fetch time -- a catalogue whose hashes were
        measured against a snapshot but whose envelope still claimed ``master``
        would download ``master``'s bytes and refuse them at the hash check,
        which reads to an operator as "GitHub served me an error page" rather
        than as a disagreement about where upstream is.

        The control is the second run: the same command with no ``--ref`` asks
        for the ``master`` URLs instead, which proves the first run's URLs were
        moved by the flag rather than being what this fixture always serves.
        """
        pinned_index = tmp_path / "pinned.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", pinned_index)
        pinned_base = (
            f"https://raw.githubusercontent.com/{_di.REPO_OWNER}/{_di.REPO_NAME}/v6.6-snapshot/"
        )
        pinned = _fetcher_serving("v6.6-snapshot", pinned_base)
        monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: pinned)

        result = _run("donor", "sync", "--ref", "v6.6-snapshot", "--json")

        assert result.exit_code == 0, result.output
        assert _payload(result)["ref"] == "v6.6-snapshot"
        assert pinned.calls == [
            pinned_base + "banners/banners.json",
            _tree_url("v6.6-snapshot"),
        ]
        envelope = json.loads(gzip.decompress(pinned_index.read_bytes()))
        assert envelope["ref"] == "v6.6-snapshot"
        assert envelope["raw_base"] == pinned_base

        default_index = tmp_path / "default.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", default_index)
        default = _fetcher_serving(_di.REPO_REF, _di.RAW_URL_BASE)
        monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: default)

        control = _run("donor", "sync", "--json")

        assert control.exit_code == 0, control.output
        assert _payload(control)["ref"] == _di.REPO_REF
        assert default.calls == [
            _di.RAW_URL_BASE + "banners/banners.json",
            _tree_url(_di.REPO_REF),
        ]
        control_envelope = json.loads(gzip.decompress(default_index.read_bytes()))
        assert control_envelope["ref"] == _di.REPO_REF
        assert control_envelope["raw_base"] == _di.RAW_URL_BASE

    def test_url_moves_the_banners_document_and_leaves_the_api_alone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--url`` is a raw-content mirror, not a GitHub replacement.

        The asymmetry is the point and is easy to misread as a bug.
        ``banners.json`` is a file and can come from any mirror; the recursive
        git tree is an *API* answer, so it keeps going to ``api.github.com``
        even under ``--url``. An operator pointing this at an internal mirror
        therefore still needs the API reachable, and a future change that
        started deriving the tree URL from ``--url`` would ask a plain file
        server for ``/repos/.../git/trees/...`` and get a 404 that reads as a
        missing corpus.

        The control is the second run, which reaches ``raw.githubusercontent``
        for the same document -- so the first run's mirror URL is the flag's
        doing and not the fixture's.
        """
        mirror_index = tmp_path / "mirror.json.gz"
        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", mirror_index)
        mirror_base = "https://mirror.example/volatility3-symbols/"
        mirror = _fetcher_serving(_di.REPO_REF, mirror_base)
        monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: mirror)

        result = _run("donor", "sync", "--url", mirror_base, "--json")

        assert result.exit_code == 0, result.output
        assert _payload(result)["rows"] == 1
        assert mirror.calls == [
            mirror_base + "banners/banners.json",
            _tree_url(_di.REPO_REF),
        ]
        envelope = json.loads(gzip.decompress(mirror_index.read_bytes()))
        assert envelope["raw_base"] == mirror_base
        assert envelope["ref"] == _di.REPO_REF

        monkeypatch.setattr(_di, "CACHE_INDEX_PATH", tmp_path / "upstream.json.gz")
        default = _fetcher_serving(_di.REPO_REF, _di.RAW_URL_BASE)
        monkeypatch.setattr("pakunoda.donor_fetch.UrllibFetcher", lambda **kw: default)

        control = _run("donor", "sync", "--json")

        assert control.exit_code == 0, control.output
        assert default.calls[0] == _di.RAW_URL_BASE + "banners/banners.json"


# ---------------------------------------------------------------------------
# The two commands that read a memory image
# ---------------------------------------------------------------------------


#: The banner as it comes back *out of an image*, which is not the banner as it
#: is written into an ISF. `LinuxBannerScanner` reports the string up to but not
#: including its terminator, so a dump-derived identity never carries the
#: trailing newline that `_profile`'s ``constant_data`` does. Both spellings
#: reach `profile_selector`, and a test that assumed they were the same string
#: would be asserting the scanner's framing rather than the command's.
CARVED_BANNER = BANNER.rstrip("\n")


def _lime_image(path: Path, banner: str = BANNER) -> Path:
    """A one-segment LiME image carrying *banner* and nothing else.

    Built from `tests.conftest.lime_header` rather than by packing the struct
    here, for that helper's stated reason: the on-disk layout is spelled in
    several places already and a format change should be one edit. The NUL runs
    on either side give the scanner the clean termination it ranks on -- the
    discriminator the CentOS 7 decoy taught this project to rely on -- so this
    is a real scan and not a substring match.

    A synthetic image is enough here because both commands under test want
    exactly one thing from it: the banner. Neither parses BTF, walks a page
    table, or reads a symbol, so nothing is being faked that the command would
    otherwise have had to do for real.
    """
    payload = b"\x00" * 0x1000 + banner.encode("ascii") + b"\x00" * 0x1000
    path.write_bytes(lime_header(0, len(payload) - 1) + payload)
    return path


class TestDonorCommandsThatReadAnImage:
    """``donor add --dump`` and ``donor fetch --for``: identity from the image.

    Both exist so an operator never has to type a banner. That matters more
    than it sounds: tier T0 compares banners for *equality*, so a banner
    transcribed one byte wrong is worse than no banner at all -- it demotes
    every selection for that build to a scored guess while looking correct in
    the manifest. `cli._read_dump_banner` is the single carve both go through
    for exactly that reason, and these two tests are what keep them agreeing
    about one image.
    """

    def test_add_takes_the_donor_s_identity_from_the_image(self, tmp_path: Path) -> None:
        """``--dump`` names a bannerless profile's kernel without an operator.

        The profile here carries no ``linux_banner`` at all, which is the case
        ``donor add`` otherwise refuses outright -- so the run succeeding is
        itself the evidence that the image was read. The row is then checked
        field by field, because a banner that arrived but was not parsed into a
        release and a distro would leave a row that can only ever be selected
        at T0 and never by kernel version.

        The control is the second run: the same profile, the same flags,
        ``--dump`` removed, refused with the registry's own wording. That pairs
        "the image supplied the identity" with "nothing else did".
        """
        image = _lime_image(tmp_path / "target.lime")
        source = _write_profile(tmp_path / "nameless.json", banner=None)
        manifest = tmp_path / "m.json"

        result = _run(
            "donor",
            "add",
            str(source),
            "--dump",
            str(image),
            "--manifest",
            str(manifest),
            "-o",
            str(tmp_path / "cache" / "d.json"),
            "--json",
        )

        assert result.exit_code == 0, result.output
        row = _payload(result)["results"][0]["row"]
        assert row["banner"] == CARVED_BANNER
        assert row["kernel_version"] == RELEASE
        assert row["distro"] == "Debian"
        assert row["arch"] == "x86_32"
        assert _manifest_rows(manifest) == [row]

        bare = _run(
            "donor",
            "add",
            str(source),
            "--manifest",
            str(tmp_path / "m2.json"),
            "-o",
            str(tmp_path / "cache" / "e.json"),
        )
        assert bare.exit_code == _EXIT_DONOR_REFUSED
        assert "banner is empty" in bare.output
        assert not (tmp_path / "m2.json").exists()

    def test_fetch_for_an_image_downloads_what_that_image_would_select(
        self,
        tmp_path: Path,
        upstream_donor: tuple[Path, _RecordingFetcher, str],
        isolated_cache: Path,
    ) -> None:
        """``--for`` is the air-gap preparation case, end to end from an image.

        The whole command is a promise that the file it warms is the file the
        later extraction will choose, so the selection goes through
        `profile_selector` and the tier is printed. Asserting the tier and not
        merely the URL is what makes that promise checkable: one fetchable row
        would have been downloaded at *any* tier, and a T0 match is the only
        one that says the cache was warmed for this build rather than for a
        neighbouring one.

        The control is the second run, ``--for`` pointed at an image holding a
        banner for a kernel the catalogue does not carry: it refuses and the
        fetcher is never called, so the first run's download is attributable to
        the image's contents and not to the command downloading whatever it
        finds.
        """
        manifest, fetcher, url = upstream_donor
        image = _lime_image(tmp_path / "target.lime")

        result = _run(
            "donor",
            "fetch",
            "--for",
            str(image),
            "--arch",
            "i386",
            "--manifest",
            str(manifest),
            "--json",
        )

        assert result.exit_code == 0, result.output
        payload = _payload(result)
        assert payload["tier"] == _ps.SELECTION_TIER_EXACT_BANNER
        assert payload["row"]["kernel_version"] == RELEASE
        assert payload["url"] == url
        assert fetcher.calls == [url]
        assert (isolated_cache / "upstream" / "Debian" / "i386" / f"{RELEASE}.json.xz").is_file()

        stranger = _lime_image(
            tmp_path / "stranger.lime",
            BANNER.replace(RELEASE, "9.9.9-1-686").replace("4.19.152-1", "9.9.9-1"),
        )
        refused = _run(
            "donor",
            "fetch",
            "--for",
            str(stranger),
            "--arch",
            "i386",
            "--manifest",
            str(manifest),
        )

        assert refused.exit_code == _EXIT_DONOR_REFUSED
        assert "no donor matches" in refused.output
        assert fetcher.calls == [url]

    def test_an_image_holding_no_banner_is_refused_rather_than_guessed(
        self, tmp_path: Path
    ) -> None:
        """A dump that opens and says nothing is `_EXIT_DONOR_REFUSED`, not a crash.

        `_read_dump_banner` splits two failures an operator answers differently:
        an image that cannot be *opened* is `_EXIT_UNREADABLE_DUMP` -- re-acquire
        it -- while one that opens and holds no banner is this refusal, which
        the operator answers by stating ``--banner`` instead. A synthetic LiME
        image of NULs is precisely the second case, and it is the one a
        truncated capture produces.

        The control is the first run of the test above: the same builder, the
        same flags, an image that *does* carry a banner, adopted. So this
        refusal is about the image's contents and not about LiME, the builder
        or the flag.
        """
        empty = tmp_path / "silent.lime"
        empty.write_bytes(lime_header(0, 0x1FFF) + b"\x00" * 0x2000)
        source = _write_profile(tmp_path / "nameless.json", banner=None)
        manifest = tmp_path / "m.json"

        result = _run(
            "donor",
            "add",
            str(source),
            "--dump",
            str(empty),
            "--manifest",
            str(manifest),
            "-o",
            str(tmp_path / "d.json"),
        )

        assert result.exit_code == _EXIT_DONOR_REFUSED
        assert "no Linux banner" in result.output
        assert "--banner" in result.output
        assert not manifest.exists()


# ---------------------------------------------------------------------------
# Compressed donors
# ---------------------------------------------------------------------------


class TestCompressedDonorImport:
    """A ``.json.xz`` donor, which is the shape the upstream corpus ships in.

    Every one of the 8,588 harvest rows names a ``.json.xz`` payload, and
    `donor_fetch` writes those bytes into the cache compressed -- so the file an
    operator is most likely to hand ``donor add`` is compressed too, and the
    filed copy has to stay compressed. Two things can go wrong and neither is
    visible in an exit code: the copy could be filed under a ``.json`` name
    while still holding xz bytes, which makes `core.isf_io.sniff` pick the
    wrong reader on every later load, or the copy could be silently
    decompressed, which costs ten times the disk the cache was sized for.
    """

    def test_the_filed_copy_keeps_its_suffix_and_its_bytes(self, tmp_path: Path) -> None:
        """One directory, one ``.json.xz`` and one ``.json``, filed as themselves.

        Both files describe the same kernel, so they resolve to the same
        corpus-convention stem and differ only in suffix -- which is exactly
        the case that would collide if `_isf_suffix` ever returned a constant.
        The plain ``.json`` is therefore not padding: it is the control that
        makes "the compressed one kept ``.json.xz``" a statement about the
        source's suffix rather than about the directory holding one file.

        The bytes are checked by decompressing the filed copy and parsing it,
        not by comparing sizes, because a copy that had been decompressed and
        recompressed at another preset would still be an equally valid ISF of a
        different length and would pass anything weaker.
        """
        incoming = tmp_path / "in"
        incoming.mkdir()
        (incoming / "compressed.json.xz").write_bytes(
            lzma.compress(json.dumps(_profile()).encode("utf-8"))
        )
        _write_profile(incoming / "plain.json")
        manifest = tmp_path / "m.json"
        out = tmp_path / "out"

        result = _run(
            "donor",
            "add",
            str(incoming),
            "--manifest",
            str(manifest),
            "-o",
            str(out),
            "--json",
        )

        assert result.exit_code == 0, result.output
        assert _payload(result)["added"] == 2
        stem = f"Debian_{RELEASE}_x86_32"
        filed = out / f"{stem}.json.xz"
        assert filed.is_file()
        assert (out / f"{stem}.json").is_file()
        assert json.loads(lzma.decompress(filed.read_bytes())) == _profile()
        assert {row["filename"] for row in _manifest_rows(manifest)} == {
            f"{stem}.json.xz",
            f"{stem}.json",
        }

    def test_a_compressed_donor_is_read_for_its_identity_like_any_other(
        self, tmp_path: Path
    ) -> None:
        """The banner is decoded *through* the compression, not skipped.

        `read_isf` is what makes this work, and the risk is that a compressed
        donor quietly takes the fallback path a bannerless profile takes --
        registered with an empty banner, selectable at no tier, and indefinitely
        useless. So the assertion is on the row's identity fields rather than on
        the command succeeding.

        The control is the second half: the same compressed container holding a
        profile with no ``linux_banner`` is refused, which shows the identity in
        the first run came out of the compressed payload rather than from the
        filename, the suffix or a default.
        """
        good = tmp_path / "good.json.xz"
        good.write_bytes(lzma.compress(json.dumps(_profile()).encode("utf-8")))
        manifest = tmp_path / "m.json"

        result = _run(
            "donor",
            "add",
            str(good),
            "--manifest",
            str(manifest),
            "-o",
            str(tmp_path / "filed.json.xz"),
            "--json",
        )

        assert result.exit_code == 0, result.output
        row = _payload(result)["results"][0]["row"]
        assert row["banner"] == BANNER
        assert row["kernel_version"] == RELEASE

        nameless = tmp_path / "nameless.json.xz"
        nameless.write_bytes(lzma.compress(json.dumps(_profile(banner=None)).encode("utf-8")))
        refused = _run(
            "donor",
            "add",
            str(nameless),
            "--manifest",
            str(tmp_path / "m2.json"),
            "-o",
            str(tmp_path / "other.json.xz"),
        )

        assert refused.exit_code == _EXIT_DONOR_REFUSED
        assert "banner is empty" in refused.output
        assert not (tmp_path / "other.json.xz").exists()


# ---------------------------------------------------------------------------
# donor fetch: the architecture a missing --arch is read as (DOC-F2)
# ---------------------------------------------------------------------------


class TestDonorFetchInfersArch:
    """Without ``--arch`` the selector is asked what ``extract`` would ask it.

    The defect: an i386 image fetched without ``--arch`` was ranked against
    donors of every architecture and handed an amd64 one, which the later
    extraction would never have selected.
    """

    @pytest.fixture
    def amd64_only(self, tmp_path: Path, isolated_cache: Path) -> Iterator[Path]:
        """A catalogue holding a single amd64 donor one ABI step from `RELEASE`."""
        manifest = tmp_path / "empty_manifest.json"
        manifest.write_text(json.dumps({"profiles": []}))
        row = index_row("4.19.0-12-amd64", distro="Debian", arch="x86_64")
        with _catalogue(tmp_path, [row]):
            yield manifest

    def test_an_i386_image_is_not_handed_an_amd64_donor(
        self, tmp_path: Path, amd64_only: Path
    ) -> None:
        """The control is the explicit ``--arch x86_64`` run: the row is selectable."""
        image = _lime_image(tmp_path / "target.lime")

        inferred = _run("donor", "fetch", "--for", str(image), "--manifest", str(amd64_only))

        assert inferred.exit_code == _EXIT_DONOR_REFUSED
        assert "architecture: x86_32 (read from the banner)" in inferred.stderr
        assert "no donor matches kernel '4.19.0-12-686' on x86_32" in inferred.output

        explicit = _run(
            "donor", "fetch", "--for", str(image), "--arch", "x86_64",
            "--manifest", str(amd64_only), "--offline", "--json",
        )  # fmt: skip

        assert json.loads(explicit.stdout)["row"]["arch"] == "x86_64"
        assert "read from the banner" not in explicit.stderr

    def test_an_i386_image_without_arch_selects_its_i386_donor(
        self,
        tmp_path: Path,
        upstream_donor: tuple[Path, _RecordingFetcher, str],
        isolated_cache: Path,
    ) -> None:
        manifest, fetcher, url = upstream_donor
        image = _lime_image(tmp_path / "target.lime")

        result = _run("donor", "fetch", "--for", str(image), "--manifest", str(manifest), "--json")

        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["tier"] == _ps.SELECTION_TIER_EXACT_BANNER
        assert payload["row"]["arch"] == "x86_32"
        assert fetcher.calls == [url]
        assert result.stderr == "", "--json keeps the detected-arch note off stderr"

    def test_a_bare_kernel_release_falls_back_and_says_so(
        self, upstream_donor: tuple[Path, _RecordingFetcher, str]
    ) -> None:
        manifest, _, _ = upstream_donor

        result = _run(
            "donor", "fetch", "--kernel", RELEASE, "--manifest", str(manifest), "--offline",
        )  # fmt: skip

        assert "no banner names an architecture" in result.stderr
        assert "pass --arch" in result.stderr
        assert f"kernel: {RELEASE}" in result.stdout

    def test_infer_fetch_arch_reads_what_the_banner_states(self) -> None:
        from pakunoda.cli import _infer_fetch_arch

        runner = CliRunner()
        with runner.isolation() as (_, err, _):
            assert _infer_fetch_arch(BANNER, json_output=False) == "x86_32"
            assert _infer_fetch_arch(BANNER_NO_ARCH, json_output=True) is None
            assert _infer_fetch_arch(None, json_output=True) is None
            notes = err.getvalue().decode()
        assert notes.count("architecture: x86_32") == 1
        assert notes.count("no banner names an architecture") == 2
